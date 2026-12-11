"""Review, submit and reconcile project-scoped Hetzner Cloud Load Balancers."""

from __future__ import annotations

import asyncio
import hmac
import re
from copy import deepcopy
from hashlib import sha256
from typing import Any

from servonaut.services.hetzner_load_balancer_api import (
    LOAD_BALANCER_MARKER,
    action_arguments,
    action_target,
    action_view,
    certificate_view,
    listener_payload,
    load_balancer_view,
    read_resource,
    read_rows,
    require_no_load_balancer_action,
    status_target,
    type_view,
    write_request,
)
from servonaut.services.hetzner_load_balancer_recovery import LoadBalancerJournal, validate_marker
from servonaut.services.hetzner_network_api import read_members, read_server
from servonaut.services.hetzner_network_validation import _validate_attachment_ip, cidr, ip, positive_id
from servonaut.services.hetzner_recovery_dispositions import cloud_acknowledgement_account
from servonaut.utils.hetzner_recovery_acknowledgement import (
    acknowledgement_prepared_at, acknowledgement_review, append_acknowledgement_refusal,
    operator_disposition, verify_acknowledgement,
)

_BALANCERS = "/load_balancers"
_TYPES = "/load_balancer_types"
_CERTIFICATES = "/certificates"
_ACK_UNVERIFIED = "No Load Balancer receipt matches the supplied target and project connection."
_PROVIDER_REFUSALS = {
    400: {"invalid_input", "json_error"},
    401: {"unauthorized"},
    403: {"forbidden", "protected", "resource_limit_exceeded", "token_readonly"},
    404: {"not_found"},
    409: {"conflict", "uniqueness_error"},
    412: {"source_port_already_used"},
    422: {
        "invalid_input", "ip_not_available", "load_balancer_already_attached",
        "load_balancer_not_attached_to_network", "load_balancer_public_interface_disabled",
        "no_subnet_available", "resolve_cloud_private_targets_error", "resolve_cloud_public_targets_error",
        "source_port_already_used", "target_already_defined",
    },
    423: {"locked"},
    429: {"rate_limit_exceeded"},
}
_REJECTION_MESSAGES = {
    "ip_not_available": "The requested IP address is unavailable on the target network.",
    "invalid_input": "Hetzner rejected the Load Balancer settings. Check the selected values and review again.",
    "load_balancer_already_attached": "The Load Balancer already has a private network attachment.",
    "load_balancer_not_attached_to_network": "The Load Balancer is no longer attached to the reviewed network.",
    "no_subnet_available": "The selected network has no eligible subnet for this Load Balancer.",
    "protected": "Turn off Load Balancer deletion protection before trying again.",
    "rate_limit_exceeded": "Hetzner rate-limited this change. Wait before requesting a fresh review.",
    "source_port_already_used": "The requested listening port is already in use on this Load Balancer.",
    "target_already_defined": "The reviewed target is already attached to this Load Balancer.",
    "token_readonly": "The selected Hetzner credential has read-only access.",
    "uniqueness_error": "A Load Balancer with this identity already exists in the project.",
}


class HetznerLoadBalancerOperations:
    """Use the selected provider service for all resource and action reads."""

    async def list_load_balancers(self) -> list[dict[str, Any]]:
        def read() -> list[dict]:
            client = self._get_image_action_client()
            return [load_balancer_view(row) for row in read_rows(client, _BALANCERS, "load_balancers")]

        return await asyncio.to_thread(read)

    async def get_load_balancer(self, load_balancer_id: int) -> dict[str, Any]:
        identifier = positive_id(load_balancer_id, "Load Balancer ID")

        def read() -> dict:
            client = self._get_image_action_client()
            return load_balancer_view(read_resource(client, _BALANCERS, "load_balancer", identifier))

        return await asyncio.to_thread(read)

    async def list_load_balancer_types(self) -> list[dict[str, Any]]:
        def read() -> list[dict]:
            client = self._get_image_action_client()
            currency = _currency(client)
            return [type_view(row, currency) for row in read_rows(client, _TYPES, "load_balancer_types")]

        return await asyncio.to_thread(read)

    async def list_load_balancer_certificates(self) -> list[dict[str, Any]]:
        def read() -> list[dict]:
            client = self._get_image_action_client()
            return [certificate_view(row) for row in read_rows(client, _CERTIFICATES, "certificates")]

        return await asyncio.to_thread(read)

    def load_balancer_review_fingerprint(self, review: dict[str, Any]) -> str:
        return self._network_mac("hetzner-load-balancer-review-v1", review)

    def _load_balancer_journal(self) -> LoadBalancerJournal:
        from servonaut.config.manager import CONFIG_DIR

        scope = self._network_mac("hetzner-load-balancer-recovery-v1", {})
        project = self._recovery_project_key(self._config.recovery_scope_id)
        # The stable key is used only to carry the duplicate-billing warning.
        # Receipt access and acknowledgement still require the original connection.
        if project is not None:
            identity = f"hetzner-load-balancer-history-v1\0{self._canonical_project_endpoint()}\0{project}"
            project = sha256(identity.encode()).hexdigest()
        return LoadBalancerJournal(CONFIG_DIR / "hetzner-load-balancer-recovery", scope, project_key=project)

    async def prepare_load_balancer_action(
        self, operation: str, *, marker: str | None = None, **arguments: Any,
    ) -> dict[str, Any]:
        args = action_arguments(operation, arguments)
        validate_marker(marker)

        def prepare() -> dict:
            journal = self._load_balancer_journal()
            if marker is None:
                return journal.prepare(_preview(self._get_image_action_client(), operation, args))
            saved, _ = journal.reviewed(marker, operation, action_target(operation, args))
            if saved["arguments"] != args:
                raise ValueError("The Load Balancer marker belongs to a different review.")
            return saved

        return await asyncio.to_thread(prepare)

    async def apply_load_balancer_action(
        self, operation: str, *, expected: dict[str, Any], **arguments: Any,
    ) -> dict[str, Any]:
        args = action_arguments(operation, arguments)
        review = deepcopy(expected)
        marker = review.get("marker") if isinstance(review, dict) else None
        validate_marker(marker)
        if marker is None:
            raise ValueError("Use the marker from an exact Load Balancer review.")
        return await asyncio.to_thread(self._apply_load_balancer_review, operation, args, review)

    def _apply_load_balancer_review(self, operation: str, args: dict, expected: dict) -> dict:
        marker = expected["marker"]
        target = action_target(operation, args)
        journal = self._load_balancer_journal()
        reviewed, submitted = journal.reviewed(marker, operation, target)
        if reviewed["arguments"] != args or not hmac.compare_digest(
            self.load_balancer_review_fingerprint(expected), self.load_balancer_review_fingerprint(reviewed),
        ):
            raise ValueError("The Load Balancer confirmation does not match the saved review.")
        if submitted is not None:
            return self._read_load_balancer_receipt(journal, operation, target, marker)

        client = self._get_image_action_client()
        current = journal.repeat_warning({**_preview(client, operation, args), "marker": marker})
        if current != reviewed:
            raise ValueError("The Load Balancer, price, or affected resources changed. Review again.")
        return self._submit_load_balancer_review(journal, reviewed)

    def _submit_load_balancer_review(self, journal: LoadBalancerJournal, review: dict) -> dict:
        with journal.submission_lock(review["marker"]) as acquired:
            if not acquired:
                _, receipt = journal.find(review["operation"], review["target"], review["marker"])
                return receipt
            return self._dispatch_load_balancer_review(journal, review)

    def _dispatch_load_balancer_review(self, journal: LoadBalancerJournal, review: dict) -> dict:
        from hcloud import APIException
        from requests.exceptions import RequestException

        receipt = None
        response_status = None
        request_not_sent = False
        operation = review["operation"]

        def acknowledge(status: int) -> None:
            nonlocal receipt, response_status
            response_status = status
            if receipt is not None and (status == 201 or operation == "delete" and status == 204):
                receipt = journal.store(
                    receipt, {**receipt, "status": "pending", "accepted": True, "submission_observed": True},
                    from_submission=True,
                )

        def not_sent() -> None:
            nonlocal request_not_sent
            request_not_sent = True

        client = self._get_image_action_client(observe_write_status=acknowledge, observe_write_not_sent=not_sent)
        receipt, claimed = journal.claim(review, _initial_receipt(review))
        if not claimed:
            return self._check_load_balancer_receipt(journal, review, receipt)
        self._audit_load_balancer(receipt, "submitting")
        try:
            reply = write_request(client, review)
            result = _accept_response(receipt, review, reply, response_status)
        except (APIException, RequestException, AttributeError, KeyError, TypeError, ValueError) as exc:
            result = deepcopy(receipt)
            code = exc.code if isinstance(exc, APIException) else None
            # An HTTP error from an intermediary leaves submission unconfirmed.
            if request_not_sent and response_status is None:
                result.update(
                    status="failed", accepted=False, request_not_sent=True,
                    error="Could not connect to Hetzner. The Load Balancer request was not sent.",
                )
            elif isinstance(code, str) and code in _PROVIDER_REFUSALS.get(response_status, ()):
                result.update(
                    status="failed", accepted=False, provider_error_code=code,
                    error=_REJECTION_MESSAGES.get(code, f"Hetzner rejected the request ({code}, HTTP {response_status})."),
                )
            elif receipt["accepted"] is True:
                result["error"] = "Hetzner accepted the request. Check the saved receipt to verify completion."
            else:
                result["error"] = "Hetzner did not confirm the outcome. Check the saved receipt before retrying."
        result = journal.store(receipt, {**result, "submission_observed": True}, from_submission=True)
        if result["status"] == "pending":
            result = self._check_load_balancer_receipt(journal, review, result)
        self._audit_load_balancer(result, result["status"])
        return result

    async def list_pending_load_balancer_actions(self) -> list[dict[str, Any]]:
        def read() -> list[dict]:
            return self._load_balancer_journal().pending()

        return await asyncio.to_thread(read)

    async def prepare_load_balancer_acknowledgement(self, marker: str, *, account: str) -> dict:
        account = cloud_acknowledgement_account(self._config.label, account)

        def prepare() -> dict:
            journal = self._load_balancer_journal()
            with journal.submission_lock(_lb_ack_marker(marker)) as acquired:
                if not acquired:
                    raise ValueError(_ACK_UNVERIFIED)
                original, receipt = journal.pending_record(marker)
                return self._lb_ack_review(account, original, receipt)[0]

        return await asyncio.to_thread(prepare)

    async def acknowledge_load_balancer_receipt(
        self, marker: str, *, account: str, review: dict, confirmation: str, surface: str,
    ) -> dict:
        from servonaut.services.hetzner_service import HetznerError

        def acknowledge() -> dict:
            selected_account = cloud_acknowledgement_account(self._config.label, account)
            journal = self._load_balancer_journal()
            with journal.submission_lock(_lb_ack_marker(marker)) as acquired:
                if not acquired:
                    raise ValueError(_ACK_UNVERIFIED)
                prepared_at = acknowledgement_prepared_at(review)
                snapshot_review, snapshot_receipt = journal.pending_record(marker)
                fresh, evidence = self._lb_ack_review(
                    selected_account, snapshot_review, snapshot_receipt, prepared_at=prepared_at,
                )

                def build(original: dict, receipt: dict) -> dict:
                    if original != snapshot_review or receipt != snapshot_receipt:
                        raise ValueError("The Load Balancer receipt changed. Request a fresh acknowledgement review.")
                    # Include time spent waiting for the journal write lock in the expiry check.
                    verify_acknowledgement(review, fresh, confirmation)
                    ids = [identifier for identifier in (receipt["load_balancer_id"], receipt["action_id"])
                           if identifier is not None]
                    disposition = operator_disposition(fresh, receipt, surface=surface, provider_ids=ids)
                    if candidate := evidence.get("candidate"):
                        disposition["observed_ids"] = [candidate["id"]]
                    return disposition

                return journal.acknowledge(marker, build, audit_path=self._config.audit_path)

        try:
            return await asyncio.to_thread(acknowledge)
        except (ValueError, HetznerError):
            await asyncio.to_thread(
                append_acknowledgement_refusal, self._config.audit_path, family="load-balancer",
                operation=None, surface=surface if surface in ("cli", "tui") else None,
            )
            raise

    def _lb_ack_review(self, account: str, original: dict, receipt: dict, *, prepared_at: float | None = None):
        if not _lb_submitted(receipt) or (
            receipt["status"] not in {"pending", "unknown"} and receipt.get("requires_reconciliation") is not True
        ):
            raise ValueError(_ACK_UNVERIFIED)
        if receipt["action_id"] is not None and receipt["action_status"] not in {"success", "error"}:
            raise ValueError("Check the recorded Load Balancer action status before acknowledging this receipt.")
        read_statuses: list[int] = []
        client = self._get_image_action_client(observe_read_status=read_statuses.append)
        evidence = _lb_ack_evidence(client, original, receipt, read_statuses)
        if evidence.get("completion_verified"):
            raise ValueError("Check Load Balancer status to reconcile the completed provider action.")
        if receipt["action_id"] is None:
            require_no_load_balancer_action(client, receipt["operation"], receipt["load_balancer_id"])
        target, overview = _lb_ack_overview(original, evidence)
        review = acknowledgement_review(
            family="load-balancer", account=account, operation=receipt["operation"], target=target,
            marker=receipt["marker"], receipt=receipt, proof_mode="original_connection", evidence=evidence,
            credential=self._network_mac("hetzner-load-balancer-acknowledgement", {}), prepared_at=prepared_at,
            overview=overview,
        )
        return review, evidence

    async def get_load_balancer_action_status(
        self, operation: str, target: int | str, *, marker: str | None = None,
    ) -> dict[str, Any]:
        validate_marker(marker)
        target = status_target(operation, target)

        def read() -> dict:
            return self._read_load_balancer_receipt(self._load_balancer_journal(), operation, target, marker)

        return await asyncio.to_thread(read)

    def _read_load_balancer_receipt(
        self, journal: LoadBalancerJournal, operation: str, target: str, marker: str | None,
    ) -> dict:
        review, receipt = journal.find(operation, target, marker)
        with journal.submission_lock(receipt["marker"]) as acquired:
            if not acquired:
                return receipt
            review, receipt = journal.find(operation, target, receipt["marker"])
            return self._check_load_balancer_receipt(journal, review, receipt)

    def _check_load_balancer_receipt(self, journal: LoadBalancerJournal, review: dict, previous: dict) -> dict:
        from hcloud import APIException
        from requests.exceptions import RequestException

        if "operator_disposition" in previous or previous["status"] in {"absent", "partial"} or (
            previous["status"] == "failed" and not previous.get("requires_reconciliation")
        ):
            return previous
        result = deepcopy(previous)
        result.pop("error", None)
        try:
            read_statuses: list[int] = []
            client = self._get_image_action_client(observe_read_status=read_statuses.append)
            _observe(client, review, result, read_statuses)
        except (APIException, RequestException, AttributeError, KeyError, TypeError, ValueError):
            unavailable = {**previous, "error": "Hetzner status is unavailable. Check the saved receipt again."}
            # Secondary reads can fail after the exact recorded action settled.
            # Save only its verified status and keep the operation unresolved.
            if previous.get("action_status") == "running" and result.get("action_status") in {"success", "error"}:
                unavailable["action_status"] = result["action_status"]
                return journal.store(previous, unavailable)
            return unavailable
        return journal.store(previous, result)

    def _audit_load_balancer(self, receipt: dict, status: str) -> None:
        identifier = receipt["load_balancer_id"]
        create = receipt["operation"] == "create"
        self._audit(
            f"load_balancer_{receipt['operation']}", receipt["target"],
            success=status == "success", status=status,
            load_balancer_id=identifier, action_id=receipt["action_id"], marker=receipt["marker"],
            **(receipt["arguments"] if create else {}),
        )


def _lb_ack_marker(marker: str) -> str:
    validate_marker(marker)
    if marker is None:
        raise ValueError("Supply a valid Load Balancer recovery marker.")
    return marker


def _lb_submitted(receipt: dict) -> bool:
    # Only claimed reviews have a result. Legacy claims could have sent the
    # request before recording the response.
    return receipt.get("submission_started") is not False


def _lb_ack_overview(review: dict, evidence: dict) -> tuple[str, dict]:
    target = review["target"]
    overview = {"arguments": review["arguments"]}
    if review["operation"] == "create":
        overview["reviewed_price"] = review.get("price")
        overview["observed_load_balancer"] = evidence["candidate"]
        if candidate := evidence["candidate"]:
            target += f"/observed/{candidate['id']}/{candidate['name']}/{candidate['load_balancer_type']}"
        overview["load_balancer_with_reviewed_name"] = evidence["by_name"]
    else:
        overview["load_balancer"] = {
            key: evidence["load_balancer"][key] for key in ("id", "name", "load_balancer_type")
        }
    return target, overview


def _lb_ack_evidence(client: Any, review: dict, receipt: dict, read_statuses: list[int]) -> dict:
    from hcloud import APIException
    from requests.exceptions import RequestException

    identifier = receipt["load_balancer_id"]
    try:
        if review["operation"] == "create":
            return _lb_create_ack_evidence(client, review, receipt)
        raw = read_resource(client, _BALANCERS, "load_balancer", identifier)
        balancer = load_balancer_view(raw, include_health=False)
        completed = receipt["action_status"] == "success" and _applied(review, balancer)
        if completed and review["operation"] == "detach_network":
            completed = _network_detachment_confirmed(client, review, balancer, read_statuses)
        return {"load_balancer": balancer, "completion_verified": completed}
    except (APIException, RequestException, AttributeError, KeyError, TypeError, ValueError):
        raise ValueError("Could not verify this receipt using its original authenticated project connection.") from None


def _lb_create_ack_evidence(client: Any, review: dict, receipt: dict) -> dict:
    marker, target = review["marker"], review["target"]
    rows = read_rows(client, _BALANCERS, "load_balancers", label_selector=f"{LOAD_BALANCER_MARKER}={marker}")
    named = read_rows(client, _BALANCERS, "load_balancers", name=target)
    matches = [row for row in rows if (row.get("labels") or {}).get(LOAD_BALANCER_MARKER) == marker]
    names = [_lb_ack_identity(row) for row in named if row["name"].casefold() == target.casefold()]
    if len(matches) > 1 or len(names) > 1:
        raise ValueError("The Load Balancer create observation is ambiguous.")
    candidate = matches[0] if matches else None
    if candidate is not None and not _matches_create_binding(candidate, review):
        raise ValueError("The observed Load Balancer does not match the reviewed type and location.")
    snapshot = load_balancer_view(candidate, include_health=False) if candidate is not None else None
    identifier = receipt["load_balancer_id"]
    if identifier is not None:
        raw = read_resource(client, _BALANCERS, "load_balancer", identifier)
        if not _matches_create_binding(raw, review) or load_balancer_view(raw, include_health=False) != snapshot:
            raise ValueError("The observed Load Balancer changed during verification.")
    return {
        "candidate": _lb_ack_identity(candidate) if candidate is not None else None,
        "snapshot": snapshot, "by_name": names[0] if names else None,
        "completion_verified": receipt["action_status"] == "success" and _matches_create_identity(candidate, review),
    }


def _lb_ack_identity(raw: dict) -> dict:
    identity = {
        "name": raw["name"], "load_balancer_type": raw["load_balancer_type"]["name"],
        "location": raw["location"]["name"],
    }
    return {"id": positive_id(raw["id"], "Load Balancer ID"), **action_arguments("create", identity)}


def _currency(client: Any) -> str | None:
    from hcloud import APIException
    from requests.exceptions import RequestException

    try:
        value = client.request(method="GET", url="/pricing")["pricing"]["currency"]
    except (APIException, RequestException, KeyError, TypeError, ValueError):
        return None
    return value if isinstance(value, str) and re.fullmatch(r"[A-Z]{3}", value) else None


def _preview(client: Any, operation: str, args: dict) -> dict:
    review = {"operation": operation, "arguments": args, "target": action_target(operation, args)}
    if operation == "create":
        return {**review, **_preview_create(client, args)}
    raw = read_resource(client, _BALANCERS, "load_balancer", args["load_balancer_id"])
    balancer = load_balancer_view(raw, include_health=False)
    review["load_balancer"] = balancer
    if operation.endswith("_service"):
        review.update(_preview_listener(client, balancer, operation, args))
    elif operation.endswith("_target"):
        review.update(_preview_target(client, balancer, operation, args))
    elif operation.endswith("_network"):
        review.update(_preview_network(client, balancer, operation, args))
    elif balancer["delete_protected"] is not False:
        raise ValueError("Deletion protection must be disabled before deleting this Load Balancer.")
    else:
        review["impact"] = "Deleting this Load Balancer removes all its listeners and stops routing traffic."
    return review


def _preview_create(client: Any, args: dict) -> dict:
    if any(row["name"].casefold() == args["name"].casefold() for row in read_rows(
        client, _BALANCERS, "load_balancers", name=args["name"],
    )):
        raise ValueError("A Load Balancer with that name already exists in this project.")
    locations = read_rows(client, "/locations", "locations", name=args["location"])
    location = _exact_row(locations, "name", args["location"], "location")
    types = read_rows(client, _TYPES, "load_balancer_types", name=args["load_balancer_type"])
    chosen = _exact_row(types, "name", args["load_balancer_type"], "Load Balancer type")
    specification = type_view(chosen, _currency(client))
    prices = [row for row in specification["prices"] if row["location"] == location["name"]]
    if len(prices) > 1:
        raise ValueError("Hetzner returned conflicting prices for this location.")
    return {
        "load_balancer": {**args, "id": None, "network_zone": location.get("network_zone")},
        "price": prices[0] if prices else None,
        "impact": "Creating this Load Balancer incurs charges in the selected location.",
    }


def _exact_row(rows: list[dict], key: str, value: Any, description: str) -> dict:
    matching = [row for row in rows if row.get(key) == value]
    if len(matching) != 1:
        raise ValueError(f"Choose an available {description} in this Hetzner project.")
    return matching[0]


def _merge_fields(original: dict, changes: dict) -> dict:
    result = deepcopy(original)
    for field, value in changes.items():
        if isinstance(value, dict):
            result[field] = _merge_fields(result.get(field) or {}, value)
        else:
            result[field] = value
    return result


def _preview_listener(client: Any, balancer: dict, operation: str, args: dict) -> dict:
    service = args.get("service", {})
    port = args["listen_port"] if "listen_port" in args else service["listen_port"]
    listeners = [row for row in balancer["services"] if row["listen_port"] == port]
    if operation == "add_service":
        if listeners:
            raise ValueError("This Load Balancer already uses the listening port.")
        before, after = None, deepcopy(service)
    else:
        before = _exact_row(listeners, "listen_port", port, "listener")
        after = None if operation == "delete_service" else _merge_fields(before, service)
        if after == before:
            raise ValueError("The reviewed listener already has those settings.")
    selected_certificates = _listener_certificates(client, after, service)
    if after is not None:
        if after["protocol"] == "tcp":
            after.pop("http", None)
        elif after["protocol"] == "http" and after.get("http"):
            after["http"]["certificates"] = []
        health = after.get("health_check")
        if health and health.get("protocol") == "tcp":
            health.pop("http", None)
    return {
        "listener_before": before, "listener_after": after, "certificates": selected_certificates,
        "impact": f"This change affects traffic on listener port {port}.",
    }


def _listener_certificates(client: Any, after: dict | None, changes: dict) -> list[dict]:
    if after is None:
        return []
    http = after.get("http") or {}
    certificates = http.get("certificates") or []
    if after["protocol"] == "https" and not certificates:
        raise ValueError("Select an existing certificate for this HTTPS listener.")
    if after["protocol"] != "https" and (changes.get("http") or {}).get("certificates"):
        raise ValueError("Select certificates for an HTTPS listener.")
    if after["protocol"] == "tcp" and changes.get("http"):
        raise ValueError("HTTP listener settings require an HTTP or HTTPS listener.")
    if (changes.get("health_check") or {}).get("http") and (after["health_check"] or {}).get("protocol") != "http":
        raise ValueError("HTTP health check settings require an HTTP health check.")
    if after["protocol"] != "https":
        return []
    return [certificate_view(read_resource(client, _CERTIFICATES, "certificate", identifier))
            for identifier in certificates]


def _preview_target(client: Any, balancer: dict, operation: str, args: dict) -> dict:
    server_id = args["server_id"]
    matches = [row for row in balancer["targets"] if row["type"] == "server" and row.get("server_id") == server_id]
    if operation == "remove_target":
        from hcloud import APIException

        target = _exact_row(matches, "server_id", server_id, "direct server target")
        try:
            server = read_server(client, server_id)
        except APIException as exc:
            if exc.code != "not_found":
                raise
            server = {"id": server_id}
        return {"server": server, "target_before": target,
                "impact": "The selected target will stop receiving traffic from this Load Balancer."}
    if matches:
        raise ValueError("This server is already a direct target of this Load Balancer.")
    server = read_server(client, server_id)
    if not balancer["network_zone"] or server["network_zone"] != balancer["network_zone"]:
        raise ValueError("The target and Load Balancer must be in the same network zone.")
    if args["use_private_ip"]:
        memberships = _shared_memberships(client, balancer, server)
    else:
        if balancer["public_network_enabled"] is not True:
            raise ValueError("Enable the public interface or select a compatible private target.")
        public = (read_resource(client, "/servers", "server", server_id).get("public_net") or {}).get("ipv4") or {}
        if not public.get("ip") or public.get("blocked") is True:
            raise ValueError("The public target needs an available public IPv4 address.")
        server["public_ipv4"] = str(ip(public["ip"]))
        memberships = []
    return {"server": server, "shared_networks": memberships,
            "impact": "The selected target can receive traffic after its health checks pass."}


def _shared_memberships(client: Any, balancer: dict, server: dict) -> list[dict]:
    shared = []
    for attachment in balancer["private_networks"]:
        identifier = attachment["network_id"]
        if identifier not in server["networks"]:
            continue
        members = read_members(client, identifier)
        lb = _member(members, "load_balancer", balancer["id"])
        target = _member(members, "server", server["id"])
        if _ready(lb) and _ready(target) and lb["ip"] == attachment["ip"]:
            ip(lb["ip"])
            ip(target["ip"])
            shared.append({"network_id": identifier, "load_balancer": lb, "server": target})
    if not shared:
        raise ValueError("The private target and Load Balancer need ready memberships in a shared network.")
    return shared


def _member(members: list[dict], kind: str, identifier: int) -> dict | None:
    return next((row for row in members if row["type"] == kind and row["id"] == identifier), None)


def _ready(member: dict | None) -> bool:
    return member is not None and member["status"] == "ok" and bool(member.get("ip"))


def _preview_network(client: Any, balancer: dict, operation: str, args: dict) -> dict:
    identifier = args["network_id"]
    network = read_resource(client, "/networks", "network", identifier)
    members = read_members(client, identifier)
    current = _member(members, "load_balancer", balancer["id"])
    attached = any(row["network_id"] == identifier for row in balancer["private_networks"])
    if operation == "detach_network":
        if not attached or not _ready(current):
            raise ValueError("Wait for a ready Load Balancer membership before detaching.")
        if any(target.get("use_private_ip") is True for target in balancer["targets"]):
            raise ValueError("Remove private targets before detaching this network.")
    else:
        if balancer["private_networks"] or current is not None:
            raise ValueError("Detach the current private network before attaching another.")
        subnets = [row for row in network["subnets"] if row["type"] in {"cloud", "server"}
                   and row["network_zone"] == balancer["network_zone"]]
        if not balancer["network_zone"] or not subnets:
            raise ValueError("Choose a network with a cloud subnet in the Load Balancer's network zone.")
        if args["ip"] is not None:
            _validate_attachment_ip(ip(args["ip"]), cidr(network["ip_range"]), subnets, members)
    return {
        "network": {key: network[key] for key in ("id", "name", "ip_range", "subnets")},
        "network_member": current,
        "impact": "This changes the Load Balancer's private network attachment.",
    }


def _initial_receipt(review: dict) -> dict:
    return {
        **{key: review[key] for key in ("operation", "arguments", "target", "marker")},
        "status": "unknown", "accepted": None, "submission_started": True, "action_id": None, "action_status": None,
        "load_balancer_id": review["arguments"].get("load_balancer_id"), "load_balancer": None,
    }


def _accept_response(receipt: dict, review: dict, reply: dict, http_status: int | None) -> dict:
    operation = review["operation"]
    if operation == "delete" and http_status == 204:
        return receipt
    if not isinstance(reply, dict) or http_status != 201:
        raise ValueError("Hetzner returned an unexpected Load Balancer response.")
    identifier = receipt["load_balancer_id"]
    reported_id = _create_reply_id(reply.get("load_balancer")) if operation == "create" else None
    if reported_id is not None and _matches_create_identity(reply["load_balancer"], review, allow_omitted_marker=True):
        identifier = reported_id
    action = reply.get("action")
    try:
        fields = action_view(action, review, identifier or reported_id) if action is not None else {}
    except (KeyError, TypeError, ValueError):
        fields = {}
    return {**receipt, "load_balancer_id": identifier, **fields}


def _create_reply_id(raw: Any) -> int | None:
    identifier = raw.get("id") if isinstance(raw, dict) else None
    return identifier if type(identifier) is int and identifier > 0 else None


def _matches_create_identity(raw: Any, review: dict, *, allow_omitted_marker: bool = False) -> bool:
    return isinstance(raw, dict) and raw.get("name") == review["arguments"]["name"] and _matches_create_binding(
        raw, review, allow_omitted_marker=allow_omitted_marker,
    )


def _matches_create_binding(raw: dict, review: dict, *, allow_omitted_marker: bool = False) -> bool:
    args = review["arguments"]
    for field in ("load_balancer_type", "location"):
        part = raw.get(field)
        if not isinstance(part, dict) or part.get("name") != args[field]:
            return False
    if allow_omitted_marker and "labels" not in raw:
        return True
    labels = raw["labels"]
    return isinstance(labels, dict) and labels.get(LOAD_BALANCER_MARKER) == review["marker"]


def _observe(client: Any, review: dict, receipt: dict, read_statuses: list[int]) -> None:
    operation, identifier = review["operation"], receipt["load_balancer_id"]
    action_id = receipt["action_id"]
    if action_id is not None and receipt["action_status"] == "running":
        action = _read_optional(client, f"{_BALANCERS}/actions", "action", action_id, read_statuses)
        if action is not None:
            action_fields = action_view(action, review, identifier, action_id)
            reported_binding = action_fields.get("action_network_binding")
            if reported_binding is not None and reported_binding != receipt.get("action_network_binding"):
                raise ValueError("The Hetzner action changed its detach network evidence.")
            receipt.update(action_fields)
    if identifier is None:
        _observe_candidate(client, review, receipt)
        return
    raw = _read_optional(client, _BALANCERS, "load_balancer", identifier, read_statuses)
    receipt.pop("observed_load_balancer", None)
    if raw is not None and operation == "create" and not _matches_create_identity(raw, review):
        receipt["load_balancer"] = None
        receipt["error"] = "The created Load Balancer could not be matched to the original reviewed state."
        if _matches_create_binding(raw, review):
            receipt["observed_load_balancer"] = load_balancer_view(raw)
        return
    balancer = load_balancer_view(raw) if raw is not None else None
    receipt["load_balancer"] = balancer
    if operation == "delete" and balancer is None and action_id is None:
        require_no_load_balancer_action(client, operation, identifier)
    if receipt["action_status"] == "error":
        receipt.update(status="failed", error="Hetzner reported that the Load Balancer action failed.")
        receipt["requires_reconciliation"] = operation == "create" and balancer is not None
    elif receipt["accepted"] is True:
        if operation == "delete" and balancer is None and (action_id is None or receipt["action_status"] == "success"):
            receipt.update(status="success", observed="absent")
        elif balancer is not None and receipt["action_status"] == "success" and _applied(review, balancer) and (
            operation != "detach_network" or _network_detachment_confirmed(client, review, balancer, read_statuses)
        ):
            receipt["status"] = "success"
        elif balancer is None and receipt["action_status"] == "success":
            receipt.update(
                status="partial", observed="absent",
                error="The recorded action finished, but the Load Balancer is now absent from the original project.",
            )
    elif operation == "delete" and balancer is None and action_id is None and _lb_submitted(receipt):
        receipt.update(status="absent", observed="absent",
                       error="The reviewed Load Balancer is absent in the original project. The deletion outcome was not reported.")
    if balancer is not None and operation == "add_target":
        target = _server_target(balancer, review["arguments"]["server_id"])
        receipt["target_health"] = None if target is None else target["health_status"]


def _read_optional(client: Any, endpoint: str, field: str, identifier: int, read_statuses: list[int]) -> dict | None:
    from hcloud import APIException

    read_statuses.clear()
    try:
        return read_resource(client, endpoint, field, identifier)
    except APIException as exc:
        if exc.code != "not_found" or read_statuses != [404]:
            raise
        return None


def _observe_candidate(client: Any, review: dict, receipt: dict) -> None:
    marker = review["marker"]
    args = review["arguments"]
    rows = read_rows(client, _BALANCERS, "load_balancers", label_selector=f"{LOAD_BALANCER_MARKER}={marker}")
    matching = [load_balancer_view(raw) for raw in rows if (raw.get("labels") or {}).get(LOAD_BALANCER_MARKER) == marker]
    candidates = [row for row in matching if row["load_balancer_type"] == args["load_balancer_type"]
                  and row["location"] == args["location"]]
    if len(candidates) == 1:
        receipt["observed_load_balancer"] = candidates[0]
    else:
        receipt.pop("observed_load_balancer", None)
    if receipt["status"] == "unknown":
        receipt["error"] = "Hetzner did not confirm the outcome. Check the saved receipt before retrying."


def _server_target(balancer: dict, server_id: int) -> dict | None:
    return next((row for row in balancer["targets"] if row["type"] == "server" and row["server_id"] == server_id), None)


def _network_detachment_confirmed(
    client: Any, review: dict, balancer: dict, read_statuses: list[int],
) -> bool:
    network_id = positive_id(review["arguments"]["network_id"], "Network ID")
    network = _read_optional(client, "/networks", "network", network_id, read_statuses)
    return network is None or _member(read_members(client, network_id), "load_balancer", balancer["id"]) is None


def _matches_fields(observed: dict, desired: dict) -> bool:
    for field, value in desired.items():
        actual = observed.get(field)
        if isinstance(value, dict):
            if not isinstance(actual, dict) or not _matches_fields(actual, value):
                return False
        elif actual != value:
            return False
    return True


def _applied(review: dict, balancer: dict) -> bool:
    operation, args = review["operation"], review["arguments"]
    if operation == "create":
        return True
    if operation.endswith("_service"):
        port = args["listen_port"] if "listen_port" in args else args["service"]["listen_port"]
        listener = next((row for row in balancer["services"] if row["listen_port"] == port), None)
        if operation == "delete_service":
            return listener is None
        return listener is not None and _matches_fields(listener, listener_payload(review))
    if operation.endswith("_target"):
        target = _server_target(balancer, args["server_id"])
        if operation == "remove_target":
            return target is None
        return target is not None and target["use_private_ip"] is args["use_private_ip"]
    if operation.endswith("_network"):
        network = next((row for row in balancer["private_networks"] if row["network_id"] == args["network_id"]), None)
        if operation == "detach_network":
            return network is None
        return network is not None and bool(network["ip"]) and args.get("ip") in (None, network["ip"])
    return False
