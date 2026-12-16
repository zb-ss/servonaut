"""Reviewed mutations and read-only action receipts for Hetzner Cloud Firewalls."""
from __future__ import annotations

import asyncio
import hmac
import inspect
from copy import deepcopy
from secrets import token_hex
from typing import Any
from urllib.parse import urlsplit

from servonaut.config.hetzner_identity import valid_project_id
from servonaut.services.hetzner_firewall_deletes import (
    acknowledge_firewall_receipt,
    check_firewall_delete,
    checkpoint_firewall_delete,
    claim_firewall_delete,
    firewall_delete_candidate,
    firewall_delete_lock,
    firewall_disposition,
    load_firewall_delete,
)
from servonaut.services.hetzner_firewall_inventory import (
    affected_servers,
    firewall_view,
    read_firewall,
    read_pages,
    review_firewall,
    server_rows,
)
from servonaut.services.hetzner_firewall_rules import canonical, firewall_arguments, positive_id
from servonaut.services.hetzner_recovery_dispositions import require_no_pending_actions
from servonaut.utils.hetzner_recovery_acknowledgement import (
    acknowledgement_prepared_at,
    acknowledgement_review,
    append_acknowledgement_refusal,
    append_disposition_audit,
    operator_disposition,
    verify_acknowledgement,
)

_RESOURCE_ACTIONS = {
    "apply": ("apply_to_resources", "apply_to"),
    "remove": ("remove_from_resources", "remove_from"),
}
_ALLOWED_COMMANDS = {
    "create": {"set_firewall_rules", "create_firewall"},
    "set_rules": {"set_firewall_rules", "apply_firewall"},
    "apply": {"apply_firewall"},
    "remove": {"remove_firewall"},
    "delete": set(),
}
_DEFINITE_REJECTIONS = {400, 401, 403, 404, 405, 409, 412, 422, 423, 429}
_UNSIGNED_RECEIPT_FIELDS = {"verification", "account", "next_step", "operator_disposition"}
_REVIEW_CHANGED = "The firewall rules or affected servers changed. Review the operation again."
_NO_DELETE_RECEIPT = "No pending firewall deletion receipt for this project connection."
_NO_ACK_RECEIPT = "The original firewall and unresolved receipt could not be verified in this project connection."


class HetznerFirewallOperations:
    """Firewall methods on the same project-bound client as server commands."""

    async def list_firewalls(self) -> list[dict]:
        def read() -> list[dict]:
            client = self._get_image_action_client()
            return [firewall_view(row) for row in read_pages(client, "firewalls")]

        return await asyncio.to_thread(read)

    async def get_firewall(self, firewall_id: int) -> dict:
        positive_id(firewall_id, "Firewall")

        def read() -> dict:
            client = self._get_image_action_client()
            result = read_firewall(client, firewall_id)
            result["effective_servers"] = affected_servers(client, set(result["effective_server_ids"]))
            return result

        return await asyncio.to_thread(read)

    async def list_firewall_servers(self) -> list[dict]:
        return await asyncio.to_thread(lambda: server_rows(self._get_image_action_client()))

    def _firewall_mac(self, purpose: str, payload: dict) -> str:
        endpoint, credential = self._get_project_connection()
        data = canonical([purpose, _canonical_endpoint(endpoint), payload]).encode("utf-8")
        return hmac.digest(credential.encode("utf-8"), data, "sha256").hex()

    def firewall_review_fingerprint(self, preview: dict) -> str:
        payload = {key: value for key, value in preview.items() if key != "verification"}
        return self._firewall_mac("hetzner-firewall-review-v1", payload)

    def _delete_endpoint(self) -> str:
        endpoint, _credential = self._get_project_connection()
        return canonical(_canonical_endpoint(endpoint))

    async def prepare_firewall_action(self, operation: str, **arguments: Any) -> dict:
        args = firewall_arguments(operation, arguments)

        def prepare() -> dict:
            preview = review_firewall(self._get_image_action_client(), operation, args)
            if operation == "delete":
                check_firewall_delete(self._delete_endpoint(), args["firewall_id"])
            return {**preview, "verification": self.firewall_review_fingerprint(preview)}

        return await asyncio.to_thread(prepare)

    async def apply_firewall_action(
        self, operation: str, *, expected: dict, **arguments: Any,
    ) -> dict:
        """Re-read the reviewed topology and issue one request after it matches."""
        args = firewall_arguments(operation, arguments)
        if not isinstance(expected, dict):
            raise ValueError("Supply the full firewall review before applying the change.")
        reviewed = deepcopy(expected)

        def apply() -> dict:
            _verify_mac(reviewed, self.firewall_review_fingerprint(reviewed))
            write_statuses: list[int] = []
            read_statuses: list[int] = []
            client = self._get_image_action_client(
                observe_write_status=write_statuses.append, observe_read_status=read_statuses.append,
            )
            current = review_firewall(client, operation, args)
            current["verification"] = self.firewall_review_fingerprint(current)
            if current != reviewed:
                raise ValueError(_REVIEW_CHANGED)
            before = current["before"]
            if before is not None and read_firewall(client, before["id"]) != before:
                raise ValueError(_REVIEW_CHANGED)
            return self._submit_firewall(client, current, write_statuses, read_statuses)

        return await asyncio.to_thread(apply)

    def _submit_firewall(self, client: Any, preview: dict, write_statuses: list[int], read_statuses: list[int]) -> dict:
        operation, args = preview["operation"], preview["arguments"]
        receipt = {
            "operation": operation, "arguments": args, "firewall_id": args.get("firewall_id"),
            "actions": [], "status": "unknown", "acknowledged": False, "complete_actions": False,
            "terminal": False,
            "expected": preview["after"], "affected_server_ids": [row["id"] for row in preview["affected_servers"]],
            "before": preview["before"], "request_marker": token_hex(16),
        }
        if operation == "set_rules" and not any(preview["changes"].values()):
            observed = preview["before"]
            receipt.update(status="unchanged", terminal=True, observed=observed,
                           matches_review=_matches_firewall_review(observed, receipt))
            self._audit_firewall(receipt, "unchanged")
            return self._seal_firewall_receipt(receipt)
        if operation == "delete":
            marker = receipt["request_marker"]
            receipt["delete_claim"] = marker
            with firewall_delete_lock(marker) as held:
                if not held:
                    raise ValueError("A firewall deletion is already in progress.")
                claim_firewall_delete(
                    self._delete_endpoint(), args["firewall_id"], marker, self._seal_firewall_receipt(receipt),
                    self._recovery_project_key(self._config.recovery_scope_id),
                )
                return self._send_firewall(client, receipt, write_statuses, read_statuses)
        return self._send_firewall(client, receipt, write_statuses, read_statuses)

    def _send_firewall(self, client: Any, receipt: dict, write_statuses: list[int], read_statuses: list[int]) -> dict:
        from hcloud import APIException
        from requests.exceptions import RequestException

        from servonaut.services.hetzner_service import _connection_failed_before_send

        operation, args = receipt["operation"], receipt["arguments"]
        self._audit_firewall(receipt, "submitting")
        try:
            response = _perform_firewall(client, operation, args)
            if operation == "delete" and write_statuses != [204]:
                raise ValueError("Hetzner did not return the expected deletion acknowledgement.")
            receipt["acknowledged"] = True
            _record_firewall_reply(receipt, response)
        except (APIException, RequestException, AttributeError, KeyError, TypeError, ValueError, TimeoutError) as exc:
            if write_statuses:
                receipt["provider_http_status"] = write_statuses[-1]
            if write_statuses and write_statuses[-1] in _DEFINITE_REJECTIONS:
                receipt.update(status="failed", terminal=True,
                               error=f"Hetzner rejected the firewall request (HTTP {write_statuses[-1]}).")
            elif not write_statuses and _connection_failed_before_send(exc):
                receipt.update(status="failed", terminal=True, request_not_sent=True, error="The firewall request was not sent.")
            else:
                receipt["error"] = "Hetzner did not confirm the complete firewall result. Check status before trying again."
        if receipt["status"] != "failed":
            _observe_firewall_receipt(client, receipt, read_statuses, poll=False)
        self._checkpoint_firewall_delete(receipt)
        self._audit_firewall(receipt, receipt["status"])
        return self._seal_firewall_receipt(receipt)

    def _audit_firewall(self, receipt: dict, status: str) -> None:
        resource = receipt["arguments"].get("resource", {})
        self._audit(
            f"firewall_{receipt['operation']}", str(receipt["firewall_id"] or ""),
            success=status in {"success", "unchanged"}, status=status,
            firewall_id=receipt["firewall_id"], server_id=resource.get("server_id"),
            action_ids=[action["id"] for action in receipt["actions"]],
            marker=receipt.get("request_marker", receipt.get("delete_claim")), resolution=receipt.get("resolution"),
        )

    def _seal_firewall_receipt(self, receipt: dict) -> dict:
        verification = self._firewall_mac("hetzner-firewall-receipt-v1", receipt)
        return {**receipt, "verification": verification}

    def _checkpoint_firewall_delete(self, receipt: dict) -> None:
        marker = receipt.get("delete_claim")
        if marker:
            try:
                checkpoint_firewall_delete(
                    self._delete_endpoint(), receipt["firewall_id"], marker, self._seal_firewall_receipt(receipt),
                    terminal=receipt["terminal"],
                )
            except ValueError:
                receipt["error"] = "The firewall was checked, but the local deletion journal could not be updated."

    async def get_firewall_action_status(self, receipt: dict) -> dict:
        """Poll only authenticated receipt IDs and re-read the firewall."""
        if not isinstance(receipt, dict):
            raise ValueError("Supply the full firewall action receipt.")
        supplied = deepcopy(receipt)

        def check() -> dict:
            try:
                payload = self._verified_firewall_receipt(supplied)
            except ValueError:
                marker = supplied.get("delete_claim")
                if supplied.get("operation") != "delete" or not valid_project_id(marker):
                    raise
                firewall_id = positive_id(supplied.get("firewall_id"), "Firewall")
                return self._recover_firewall_delete(firewall_id, marker)
            return self._check_firewall_receipt(payload)

        return await asyncio.to_thread(check)

    async def get_firewall_delete_status(self, firewall_id: int, *, marker: str | None = None) -> dict:
        """Recover a pending deletion through the original or a verified rotated connection."""
        positive_id(firewall_id, "Firewall")
        if marker is not None and not valid_project_id(marker):
            raise ValueError(_NO_DELETE_RECEIPT)
        return await asyncio.to_thread(self._recover_firewall_delete, firewall_id, marker)

    def _recover_firewall_delete(self, firewall_id: int, marker: str | None) -> dict:
        endpoint = self._delete_endpoint()
        candidate = firewall_delete_candidate(endpoint, firewall_id, marker, include_resolved=True)
        if candidate is None:
            raise ValueError(_NO_DELETE_RECEIPT)
        supplied, project_slot = candidate
        if supplied.get("operation") != "delete" or supplied.get("firewall_id") != firewall_id:
            raise ValueError(_NO_DELETE_RECEIPT)
        try:
            payload = self._verified_firewall_receipt(supplied)
        except ValueError:
            if not self._verify_rotated_firewall(supplied, project_slot):
                raise ValueError(_NO_DELETE_RECEIPT) from None
            disposition = firewall_disposition(endpoint, firewall_id, supplied["delete_claim"])
            return {**supplied, "operator_disposition": disposition} if disposition is not None else supplied
        return self._check_firewall_receipt(payload)

    def _verified_firewall_receipt(self, supplied: dict) -> dict:
        payload = {key: value for key, value in supplied.items() if key not in _UNSIGNED_RECEIPT_FIELDS}
        _verify_mac(supplied, self._firewall_mac("hetzner-firewall-receipt-v1", payload))
        return payload

    def _check_firewall_receipt(self, payload: dict) -> dict:
        marker = payload.get("request_marker", payload.get("delete_claim"))
        if marker and payload["firewall_id"] is not None:
            with firewall_delete_lock(marker) as held:
                stored = load_firewall_delete(self._delete_endpoint(), payload["firewall_id"], marker=marker)
                if stored is not None:
                    payload = self._verified_firewall_receipt(stored)
                    disposition = firewall_disposition(self._delete_endpoint(), payload["firewall_id"], marker)
                    if disposition is not None:
                        return {**stored, "operator_disposition": disposition}
                if not held or payload.get("terminal"):
                    return self._seal_firewall_receipt(payload)
                return self._observe_firewall_status(payload)
        return self._observe_firewall_status(payload)

    def _observe_firewall_status(self, payload: dict) -> dict:
        previous = (payload["status"], payload["terminal"], payload.get("resolution"))
        if payload["status"] != "unchanged" and (payload["status"] != "failed" or payload["acknowledged"]):
            read_statuses: list[int] = []
            client = self._get_image_action_client(observe_read_status=read_statuses.append)
            _observe_firewall_receipt(client, payload, read_statuses, poll=True)
        self._checkpoint_firewall_delete(payload)
        if previous != (payload["status"], payload["terminal"], payload.get("resolution")):
            self._audit_firewall(payload, payload["status"])
        return self._seal_firewall_receipt(payload)

    async def prepare_firewall_acknowledgement(
        self, firewall_id: int, marker: str, *, receipt: dict | None = None,
    ) -> dict:
        return await asyncio.to_thread(self._firewall_acknowledgement, firewall_id, marker, receipt)

    async def acknowledge_firewall_action(
        self, review: dict, confirmation: str, *, surface: str, receipt: dict | None = None,
    ) -> dict:
        from servonaut.services.hetzner_service import HetznerError

        operation = review.get("operation") if isinstance(review, dict) else None
        try:
            if not isinstance(review, dict):
                raise ValueError(_NO_ACK_RECEIPT)
            return await asyncio.to_thread(
                self._firewall_acknowledgement, review.get("firewall_id"), review.get("marker"), receipt,
                expected=review, confirmation=confirmation, surface=surface,
            )
        except (ValueError, HetznerError):
            await asyncio.to_thread(
                append_acknowledgement_refusal, self._config.audit_path, family="firewalls",
                operation=operation if isinstance(operation, str) and operation in _ALLOWED_COMMANDS else None,
                surface=surface if isinstance(surface, str) and surface in ("cli", "tui") else None,
            )
            raise

    def _firewall_acknowledgement(
        self, firewall_id: int, marker: str, supplied: dict | None,
        *, expected: dict | None = None, confirmation: str = "", surface: str = "",
    ) -> dict:
        positive_id(firewall_id, "Firewall")
        if not valid_project_id(marker):
            raise ValueError(_NO_ACK_RECEIPT)
        endpoint = self._delete_endpoint()
        self._original_firewall_ack_receipt(endpoint, firewall_id, marker, supplied)
        with firewall_delete_lock(marker) as held:
            if not held:
                raise ValueError("This firewall submission is still in progress. Check status again.")
            receipt, same_credential = self._original_firewall_ack_receipt(endpoint, firewall_id, marker, supplied)
            return self._review_firewall_acknowledgement(receipt, same_credential, expected, confirmation, surface)

    def _original_firewall_ack_receipt(
        self, endpoint: str, firewall_id: int, marker: str, supplied: dict | None,
    ) -> tuple[dict, bool]:
        candidate = firewall_delete_candidate(endpoint, firewall_id, marker)
        if candidate is not None:
            receipt, project_slot = candidate
        elif isinstance(supplied, dict):
            receipt, project_slot = supplied, None
            if receipt.get("operation") == "delete":
                raise ValueError(_NO_ACK_RECEIPT)
        else:
            raise ValueError(_NO_ACK_RECEIPT)
        try:
            self._verified_firewall_receipt(receipt)
            same_credential = True
        except ValueError:
            same_credential = False
            if not self._verify_rotated_firewall(receipt, project_slot):
                raise ValueError(_NO_ACK_RECEIPT) from None
        if (
            receipt.get("firewall_id") != firewall_id or receipt.get("request_marker", receipt.get("delete_claim")) != marker
            or receipt.get("terminal") is not False or receipt.get("status") not in {"unknown", "pending", "partial"}
            or firewall_disposition(endpoint, firewall_id, marker) is not None
        ):
            raise ValueError(_NO_ACK_RECEIPT)
        return receipt, same_credential

    def _review_firewall_acknowledgement(
        self, original: dict, same_credential: bool, expected: dict | None, confirmation: str, surface: str,
    ) -> dict:
        prepared_at = acknowledgement_prepared_at(expected) if expected is not None else None
        receipt = {key: value for key, value in original.items() if key not in _UNSIGNED_RECEIPT_FIELDS}
        current = self._firewall_acknowledgement_evidence(receipt, same_credential)
        endpoint, credential = self._get_project_connection()
        review = acknowledgement_review(
            family="firewalls", account=self._config.label or "hetzner", operation=receipt["operation"],
            target=str(receipt["firewall_id"]), marker=receipt.get("request_marker", receipt.get("delete_claim")),
            receipt=receipt, proof_mode="original_credential" if same_credential else "verified_resource",
            evidence={"endpoint": _canonical_endpoint(endpoint), "resource": current}, credential=credential,
            prepared_at=prepared_at, overview={"Current firewall": current["firewall"]},
        )
        review["firewall_id"] = receipt["firewall_id"]
        if expected is None:
            return review
        verify_acknowledgement(expected, review, confirmation)
        disposition = operator_disposition(
            review, receipt, surface=surface, provider_ids=[receipt["firewall_id"], *(row["id"] for row in receipt["actions"])],
        )
        acknowledge_firewall_receipt(
            self._delete_endpoint(), receipt["firewall_id"], review["marker"], original, disposition,
            lambda event: append_disposition_audit(self._config.audit_path, event), delete=receipt["operation"] == "delete",
        )
        return {"status": receipt["status"], "operator_disposition": disposition}

    def _verify_rotated_firewall(self, receipt: dict, project_slot: str | None) -> bool:
        from hcloud import APIException
        from requests.exceptions import RequestException

        created = (receipt.get("before") or {}).get("created")
        if not created or not project_slot or project_slot != self._recovery_project_key(self._config.recovery_scope_id):
            return False
        try:
            observed = read_firewall(self._get_image_action_client(), receipt["firewall_id"])
        except (APIException, RequestException, AttributeError, KeyError, TypeError, ValueError, TimeoutError):
            return False
        return observed.get("created") == created

    def _firewall_acknowledgement_evidence(self, original: dict, same_credential: bool) -> dict:
        receipt = deepcopy(original)
        read_statuses: list[int] = []
        client = self._get_image_action_client(observe_read_status=read_statuses.append)
        _observe_firewall_receipt(client, receipt, read_statuses, poll=True)
        if same_credential and receipt["terminal"]:
            self._checkpoint_firewall_delete(receipt)
            self._audit_firewall(receipt, receipt["status"])
            raise ValueError("The provider outcome is now available. Check the firewall receipt status.")
        observed = receipt.get("observed")
        created = (original.get("before") or {}).get("created")
        if (
            read_statuses != [200] or observed is None
            or (not same_credential and not created) or (created and observed.get("created") != created)
            or any(action["status"] not in {"success", "error"} for action in receipt["actions"])
        ):
            raise ValueError(_NO_ACK_RECEIPT)
        from hcloud import APIException
        from requests.exceptions import RequestException

        try:
            require_no_pending_actions(lambda page: client.request(
                method="GET", url=f"/firewalls/{original['firewall_id']}/actions",
                params={"status": ["running"], "page": page},
            ))
        except (APIException, RequestException, AttributeError, KeyError, TypeError, TimeoutError):
            raise ValueError("The firewall action list could not be verified.") from None
        return {"firewall": observed, "actions": receipt["actions"]}


def _canonical_endpoint(endpoint: str | None) -> tuple[str, str, int, str]:
    if endpoint is None:
        from hcloud import Client

        endpoint = inspect.signature(Client).parameters["api_endpoint"].default
    parsed = urlsplit(endpoint)
    scheme = parsed.scheme.lower()
    port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
    return scheme, parsed.hostname or "", port, parsed.path.rstrip("/")


def _verify_mac(supplied: dict, expected: str) -> None:
    verification = supplied.get("verification")
    if not isinstance(verification, str) or not verification.isascii() or not hmac.compare_digest(verification, expected):
        raise ValueError("This firewall review or receipt does not match the current project connection.")


def _wire_rules(rules: list[dict]) -> list[dict]:
    from hcloud.firewalls.domain import FirewallRule

    return [FirewallRule(**rule).to_payload() for rule in rules]


def _wire_resource(resource: dict) -> dict:
    from hcloud.firewalls.domain import FirewallResource, FirewallResourceLabelSelector
    from hcloud.servers.domain import Server

    if resource["type"] == "server":
        return FirewallResource(type="server", server=Server(id=resource["server_id"])).to_payload()
    selector = FirewallResourceLabelSelector(selector=resource["selector"])
    return FirewallResource(type="label_selector", label_selector=selector).to_payload()


def _perform_firewall(client: Any, operation: str, args: dict) -> dict:
    # Read raw action envelopes so one malformed entry cannot discard other
    # valid action IDs when an SDK version builds the whole list at once.
    if operation == "create":
        return client.request(method="POST", url="/firewalls", json={
            "name": args["name"], "rules": _wire_rules(args["rules"]),
        })
    path = f"/firewalls/{args['firewall_id']}"
    if operation == "delete":
        client.request(method="DELETE", url=path)
        return {}
    if operation == "set_rules":
        return client.request(method="POST", url=f"{path}/actions/set_rules", json={"rules": _wire_rules(args["rules"])})
    command, field = _RESOURCE_ACTIONS[operation]
    return client.request(method="POST", url=f"{path}/actions/{command}", json={field: [_wire_resource(args["resource"])]})


def _record_firewall_reply(receipt: dict, response: dict) -> None:
    operation = receipt["operation"]
    if operation == "delete":
        receipt["complete_actions"] = True
        return
    if operation == "create":
        created = response["firewall"]
        if created["name"] != receipt["arguments"]["name"]:
            raise ValueError("Hetzner returned a different firewall than requested.")
        receipt["firewall_id"] = positive_id(created["id"], "Firewall")
    raw_actions = response.get("actions", [] if operation == "create" else None)
    if not isinstance(raw_actions, list):
        raise ValueError("Hetzner did not provide the complete firewall action list.")
    known: dict[int, dict] = {}
    duplicates: set[int] = set()
    complete = True
    for raw in raw_actions:
        try:
            action = _action_view(raw, receipt)
        except (ValueError, KeyError, TypeError, AttributeError):
            complete = False
            continue
        if action["id"] in known:
            duplicates.add(action["id"])
            complete = False
        known[action["id"]] = action
    receipt["actions"] = [known[action_id] for action_id in sorted(known.keys() - duplicates)]
    receipt["complete_actions"] = complete
    if not complete:
        receipt["error"] = "Some Hetzner firewall actions could not be verified."


def _action_view(raw: dict, receipt: dict) -> dict:
    action_id = positive_id(raw["id"], "Action")
    command, status = raw["command"], raw["status"]
    if command not in _ALLOWED_COMMANDS[receipt["operation"]] or status not in {"running", "success", "error"}:
        raise ValueError("Hetzner reported an unsupported firewall action.")
    resources = raw["resources"]
    _require_reviewed_resource_types(resources, receipt)
    firewall_ids = {positive_id(resource["id"], "Firewall") for resource in resources if resource["type"] == "firewall"}
    server_ids = sorted({positive_id(resource["id"], "Server") for resource in resources if resource["type"] == "server"})
    if firewall_ids != {receipt["firewall_id"]} or not set(server_ids).issubset(receipt["affected_server_ids"]):
        raise ValueError("The provider action targets different firewall resources than reviewed.")
    resource = receipt["arguments"].get("resource")
    if resource and resource["type"] == "server" and server_ids != [resource["server_id"]]:
        raise ValueError("The provider action does not target the reviewed direct server assignment.")
    selector_refs = _action_selector_refs(resources, receipt)
    result = {"id": action_id, "command": command, "status": status, "server_ids": server_ids}
    if selector_refs:
        result["selector_resources"] = selector_refs
    return result


def _require_reviewed_resource_types(resources: Any, receipt: dict) -> None:
    operation = receipt["operation"]
    allowed = {"firewall"}
    if operation in {"set_rules", "apply", "remove"}:
        allowed.add("server")
    selector = receipt["arguments"].get("resource", {}).get("type") == "label_selector"
    if operation == "set_rules" or selector:
        allowed.add("label_selector")
    if not isinstance(resources, list) or any(
        not isinstance(resource, dict) or resource.get("type") not in allowed for resource in resources
    ):
        raise ValueError("The provider action reports a resource type outside the firewall review.")


def _action_selector_refs(resources: list[dict], receipt: dict) -> list[dict]:
    target = receipt["arguments"].get("resource")
    if target:
        reviewed = {target["selector"]} if target["type"] == "label_selector" else set()
    else:
        reviewed = {
            assignment["selector"] for assignment in (receipt["expected"] or {}).get("assignments", [])
            if assignment["type"] == "label_selector"
        }
    details = set()
    for resource in resources:
        if resource["type"] != "label_selector":
            continue
        selector = resource.get("selector", resource.get("label_selector"))
        if isinstance(selector, dict):
            selector = selector.get("selector")
        identifier = resource.get("id")
        if identifier is not None:
            positive_id(identifier, "Label selector resource")
        if not reviewed or (selector is None and identifier is None):
            raise ValueError("The provider action does not identify a reviewed label selector.")
        if selector is not None and (not isinstance(selector, str) or selector not in reviewed):
            raise ValueError("The provider action does not target the reviewed label selector.")
        details.add((identifier, selector))
    return [
        {"id": identifier, "selector": selector}
        for identifier, selector in sorted(details, key=lambda pair: (pair[0] or 0, pair[1] or ""))
    ]


def _refresh_actions(client: Any, receipt: dict) -> None:
    from hcloud import APIException
    from requests.exceptions import RequestException

    for index, action in enumerate(receipt["actions"]):
        if action["status"] in {"success", "error"}:
            continue
        try:
            updated = _action_view(
                client.request(method="GET", url=f"/firewalls/actions/{action['id']}")["action"],
                receipt,
            )
            if any(updated[key] != action[key] for key in ("id", "command", "server_ids")):
                raise ValueError("The provider action no longer matches the receipt.")
            if action.get("selector_resources") and updated.get("selector_resources") != action["selector_resources"]:
                raise ValueError("The provider action no longer matches the original label selector resources.")
            receipt["actions"][index] = updated
        except (APIException, RequestException, AttributeError, KeyError, TypeError, ValueError, TimeoutError):
            receipt["error"] = "Some Hetzner firewall actions could not be refreshed."


def _observe_firewall_receipt(client: Any, receipt: dict, read_statuses: list[int], *, poll: bool) -> None:
    from hcloud import APIException
    from requests.exceptions import RequestException

    previous_status, previously_terminal = receipt["status"], receipt.get("terminal")
    if poll and receipt["complete_actions"]:
        receipt.pop("error", None)
    if poll:
        _refresh_actions(client, receipt)
    try:
        observed = _read_firewall_after_request(client, receipt, read_statuses)
        receipt["observed"] = observed
        receipt["matches_review"] = _matches_firewall_review(observed, receipt)
        state_available = True
    except (APIException, RequestException, AttributeError, KeyError, TypeError, ValueError, TimeoutError):
        receipt["error"] = "Hetzner firewall read-back is unavailable. Check this receipt again."
        state_available = False
    if previously_terminal is True:
        receipt["status"] = previous_status
    else:
        receipt["status"], receipt["terminal"] = _firewall_disposition(receipt, state_available=state_available)


def _read_firewall_after_request(client: Any, receipt: dict, read_statuses: list[int]) -> dict | None:
    from hcloud import APIException

    firewall_id = receipt["firewall_id"]
    if firewall_id is None:
        name = receipt["arguments"]["name"]
        candidates = [
            firewall_view(item) for item in read_pages(client, "firewalls", name=name) if item["name"] == name
        ]
        if len(candidates) > 1:
            raise ValueError("The possible firewall creation cannot be identified uniquely.")
        return candidates[0] if candidates else None
    read_statuses.clear()
    try:
        return read_firewall(client, firewall_id)
    except APIException as exc:
        if read_statuses != [404] or exc.code != "not_found":
            raise
        return None


def _matches_firewall_review(observed: dict | None, receipt: dict) -> bool:
    expected = receipt["expected"]
    if expected is None or observed is None:
        return expected is None and observed is None
    return (
        observed["id"] == receipt["firewall_id"]
        and observed["name"] == expected["name"]
        and observed["rules"] == expected["rules"]
        and observed["assignments"] == expected["assignments"]
    )


def _firewall_disposition(receipt: dict, *, state_available: bool) -> tuple[str, bool]:
    statuses = {action["status"] for action in receipt["actions"]}
    matches = state_available and receipt.get("matches_review")
    acknowledged = receipt["acknowledged"] and receipt["complete_actions"]
    if receipt["operation"] == "delete":
        if matches:
            if not acknowledged:
                receipt["resolution"] = "provider_state"
            return ("success" if acknowledged else "unknown"), True
        return ("pending" if acknowledged else "unknown"), False
    if (
        not receipt["acknowledged"] and not statuses and matches
        and receipt["operation"] in {"set_rules", "apply", "remove"}
        and (before := receipt.get("before")) is not None
        and before.get("created") and before["created"] == receipt["observed"].get("created")
        and not _matches_firewall_review(before, receipt)
    ):
        receipt["resolution"] = "provider_state"
        return "unknown", True
    if not acknowledged:
        return ("partial" if statuses & {"success", "error"} else "unknown"), False
    if "running" in statuses or not state_available:
        return ("partial" if "error" in statuses else "pending"), False
    if "error" in statuses:
        return ("partial" if "success" in statuses or matches else "failed"), True
    if matches:
        return "success", True
    return ("partial", True) if statuses == {"success"} else ("pending", False)
