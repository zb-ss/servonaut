"""Review and apply DNS changes through the selected Hetzner Cloud project."""
from __future__ import annotations

import asyncio
import hmac
import inspect
import math
import re
import uuid
from copy import deepcopy
from time import time
from typing import Any

from servonaut.config.schema import mutation_confirm_ttl_seconds
from servonaut.services.hetzner_action_inventory import require_no_matching_running_action
from servonaut.services.hetzner_dns_actions import (
    dns_write_request,
    matches_approved_dns_state,
    read_dns_result,
    review_dns_action,
)
from servonaut.services.hetzner_dns_api import (
    DNSConnection, DNSRequestError, dns_id, dns_pages, dns_rrset_view, dns_zone_view, read_rrset, read_zone,
)
from servonaut.services.hetzner_dns_receipts import DNSReceipts
from servonaut.services.hetzner_dns_rules import dns_arguments, dns_zone_name, rrset_identity, zone_selector
from servonaut.services.hetzner_recovery_dispositions import cloud_acknowledgement_account
from servonaut.services.hetzner_recovery_lock import receipt_submission_lock
from servonaut.utils.endpoints import EndpointOverrideError, endpoint_or_default
from servonaut.utils.hetzner_recovery_acknowledgement import (
    acknowledgement_prepared_at, acknowledgement_review, append_acknowledgement_refusal,
    operator_disposition, verify_acknowledgement,
)

# Only recognized status and code pairs from the submitted write may release the zone.
_COMMON_REJECTIONS = {
    (401, "unauthorized"), (401, "token_readonly"), (403, "forbidden"), (403, "token_readonly"),
    (405, "method_not_allowed"),
    (410, "deprecated_api_endpoint"), (429, "rate_limit_exceeded"),
}
_CREATE_REJECTIONS = {(403, "resource_limit_exceeded"), (409, "uniqueness_error")}
_EXISTING_RESOURCE_REJECTIONS = {(404, "not_found"), (409, "conflict"), (423, "locked")}
_RRSET_OPERATIONS = {
    "create_rrset", "delete_rrset", "set_records", "add_record", "edit_record", "remove_record",
    "set_rrset_ttl", "protect_rrset",
}
_PROTECTED_OPERATIONS = (_RRSET_OPERATIONS - {"create_rrset", "protect_rrset"}) | {"delete_zone"}
_UNREADABLE = (DNSRequestError, KeyError, TypeError, ValueError, AttributeError)
_UNSIGNED_RECEIPT_FIELDS = {"verification", "account", "next_step"}
_REVIEW_ID = re.compile(r"[0-9a-f]{32}")
_ACK_UNVERIFIED = "No eligible DNS receipt matches the supplied reference and project connection."
# The action command is determined by the outgoing request, never by the response.
_DNS_COMMANDS = {
    "create_zone": "create_zone", "set_zone_ttl": "change_ttl", "protect_zone": "change_protection",
    "delete_zone": "delete_zone", "create_rrset": "create_rrset", "set_records": "set_rrset_records",
    "add_record": "add_rrset_records", "edit_record": "set_rrset_records", "remove_record": "remove_rrset_records",
    "set_rrset_ttl": "change_rrset_ttl", "protect_rrset": "change_rrset_protection", "delete_rrset": "delete_rrset",
}
_UNVERIFIED_ACTION = "Hetzner returned an action that could not be tied to the reviewed DNS change."
_REJECTION_MESSAGES = {
    "conflict": "The DNS resource is already changing. Check its current state before requesting a fresh review.",
    "deprecated_api_endpoint": "Hetzner no longer accepts this DNS operation on the configured endpoint.",
    "forbidden": "The selected Hetzner credential does not have permission for this DNS change.",
    "incorrect_zone_mode": "This change requires a primary DNS zone.",
    "invalid_input": "Hetzner rejected the DNS values or settings. Check the record format and review again.",
    "json_error": "Hetzner rejected the DNS request format.",
    "locked": "Hetzner has locked the reviewed DNS resource. Check its status before making another change.",
    "method_not_allowed": "Hetzner does not support this DNS operation for the reviewed resource.",
    "not_found": "The reviewed DNS resource is no longer available in the original project.",
    "protected": "Remove the applicable DNS protection before changing this resource.",
    "rate_limit_exceeded": "Hetzner rate-limited this change. Wait before requesting a fresh review.",
    "resource_limit_exceeded": "The project has reached its limit for this DNS resource.",
    "token_readonly": "The selected Hetzner credential has read-only access.",
    "unauthorized": "Hetzner did not authenticate the selected DNS credential.",
    "uniqueness_error": "A DNS resource with this identity already exists.",
}


class DNSReviewChanged(ValueError):
    """The live DNS state has changed since the offered review."""


class HetznerDNSOperations:
    def _dns_connection(self) -> DNSConnection:
        from servonaut.services.hetzner_service import (
            HETZNER_API_URL_ENV, HetznerNotConfiguredError, HetznerSDKMissingError,
        )

        try:
            from hcloud import Client
        except ImportError as exc:
            raise HetznerSDKMissingError("Install the Hetzner extra to use Cloud DNS.") from exc
        try:
            default = inspect.signature(Client).parameters["api_endpoint"].default
            endpoint = endpoint_or_default(HETZNER_API_URL_ENV, default)
        except EndpointOverrideError as exc:
            raise HetznerNotConfiguredError(str(exc)) from exc
        timeout = self._request_timeout or self._config.image_request_timeout()
        return DNSConnection(endpoint, self.resolve_token(), timeout)

    async def dns_review_scope(self) -> str:
        """Let the UI discard separate reads if the selected connection changes."""
        return await asyncio.to_thread(lambda: self._dns_connection().fingerprint("dns-scope", []))

    async def list_dns_zones(self) -> list[dict]:
        def read() -> list[dict]:
            return [dns_zone_view(row) for row in dns_pages(self._dns_connection(), "/zones", "zones")]

        return await asyncio.to_thread(read)

    async def get_dns_zone(self, zone: int | str) -> dict:
        target = zone_selector(zone)
        return await asyncio.to_thread(lambda: read_zone(self._dns_connection(), target))

    async def list_dns_rrsets(self, zone: int | str) -> list[dict]:
        target = zone_selector(zone)

        def read() -> list[dict]:
            api = self._dns_connection()
            view = read_zone(api, target)
            return [dns_rrset_view(row, view) for row in dns_pages(api, f"/zones/{view['id']}/rrsets", "rrsets")]

        return await asyncio.to_thread(read)

    async def get_dns_rrset(self, zone: int | str, name: str, record_type: str) -> dict:
        target = zone_selector(zone)
        name, record_type = rrset_identity(name, record_type)

        def read() -> dict:
            api = self._dns_connection()
            result = read_rrset(api, read_zone(api, target), name, record_type)
            if result is None:
                raise ValueError("That DNS record set does not exist in the selected zone.")
            return result

        return await asyncio.to_thread(read)

    def dns_review_fingerprint(self, preview: dict) -> str:
        return _review_fingerprint(self._dns_connection(), preview)

    async def prepare_dns_action(self, operation: str, **arguments: Any) -> dict:
        args = dns_arguments(operation, arguments)

        def prepare() -> dict:
            api = self._dns_connection()
            preview = {
                **_dns_review_with_acknowledgement(api, _journal(api), operation, args), "review_id": uuid.uuid4().hex,
                "expires_at": time() + mutation_confirm_ttl_seconds(),
            }
            return {**preview, "verification": _review_fingerprint(api, preview)}

        return await asyncio.to_thread(prepare)

    async def apply_dns_action(self, operation: str, *, expected: dict, **arguments: Any) -> dict:
        args = dns_arguments(operation, arguments)
        if not isinstance(expected, dict):
            raise ValueError("Supply the complete DNS change review.")
        return await asyncio.to_thread(self._apply_dns_action, operation, deepcopy(expected), args)

    def _apply_dns_action(self, operation: str, expected: dict, args: dict) -> dict:
        api = self._dns_connection()
        _verify(expected, _review_fingerprint(api, expected))
        if expected.get("operation") != operation or expected.get("arguments") != args:
            raise ValueError("The DNS operation does not match the exact reviewed action.")
        review_id = expected.get("review_id")
        if not isinstance(review_id, str) or _REVIEW_ID.fullmatch(review_id) is None:
            raise ValueError("Request a fresh DNS review before confirming this change.")
        expires_at = expected.get("expires_at")
        _require_current_dns_review(expires_at)
        receipt = _initial_dns_receipt(expected)
        journal = _journal(api)
        with receipt_submission_lock(_dns_recovery_directory(), review_id) as acquired:
            if not acquired:
                raise DNSReviewChanged("This DNS review is already in use. Check Pending operations before trying again.")
            return self._submit_dns_action(api, journal, receipt, expected, args, expires_at)

    def _submit_dns_action(self, api: DNSConnection, journal: DNSReceipts, receipt: dict, expected: dict,
                           args: dict, expires_at: float) -> dict:
        review_id, operation = receipt["submission_id"], receipt["operation"]
        journal.claim(receipt, review_id, expires_at)
        try:
            actual = {**_dns_review_with_acknowledgement(api, journal, operation, args),
                      "review_id": review_id, "expires_at": expires_at}
            _require_current_dns_review(expires_at)
            if {**actual, "verification": _review_fingerprint(api, actual)} != expected:
                raise DNSReviewChanged("The DNS zone, values or comments changed. Request a fresh review.")
        except DNSReviewChanged:
            journal.abandon_unsubmitted(receipt)
            raise
        except ValueError as exc:
            journal.abandon_unsubmitted(receipt)
            raise DNSReviewChanged(f"{exc} Request a fresh DNS review.") from None
        except Exception:
            journal.abandon_unsubmitted(receipt)
            raise
        if actual["before"] == actual["after"]:
            result = {**receipt, "status": "unchanged", "observed": actual["before"], "accepted": False}
            journal.update(receipt, result)
            return _seal(api, result)
        started = {**receipt, "submission_started": True}
        if not journal.update(receipt, started):
            raise DNSReviewChanged("The DNS submission claim changed. Check Pending operations before trying again.")
        receipt = started
        self._audit_dns(receipt, "submitting")
        sent = {**_send_dns_request(api, actual, receipt), "submission_observed": True}
        journal.update(receipt, sent)
        result = _observe_dns_receipt(api, sent)
        journal.update(sent, result)
        self._audit_dns(result, result["status"])
        return _seal(api, result)

    def _audit_dns(self, receipt: dict, status: str) -> None:
        self._audit(
            f"dns_{receipt['operation']}", str(receipt["zone_id"] or ""),
            success=status in {"success", "unchanged"}, status=status,
            zone_id=receipt["zone_id"], zone_name=receipt["zone_key"].removeprefix("name/"),
            record_type=receipt["record_type"],
            action_ids=[action["id"] for action in receipt["actions"]],
        )

    async def get_dns_action_status(self, receipt: dict) -> dict:
        if not isinstance(receipt, dict):
            raise ValueError("Supply the complete DNS action receipt.")
        supplied = deepcopy(receipt)

        def read() -> dict:
            api = self._dns_connection()
            original = {key: value for key, value in supplied.items() if key not in _UNSIGNED_RECEIPT_FIELDS}
            _verify(supplied, api.fingerprint("dns-receipt", original))
            journal = _journal(api)
            with receipt_submission_lock(_dns_recovery_directory(), original["submission_id"]) as acquired:
                current = journal.latest(original)
                if not acquired or "operator_disposition" in current:
                    return _seal(api, current)
                if not _dns_submitted(current) and current["status"] == "unknown":
                    result = {
                        **current, "status": "failed", "accepted": False, "request_not_sent": True,
                        "error": "The DNS review stopped before submitting a provider request.",
                    }
                else:
                    result = _observe_dns_receipt(api, current)
                journal.update(current, result)
                return _seal(api, result)

        return await asyncio.to_thread(read)

    async def list_pending_dns_actions(self) -> list[dict]:
        def read() -> list[dict]:
            api = self._dns_connection()
            return [_seal(api, receipt) for receipt in _journal(api).pending()]

        return await asyncio.to_thread(read)

    async def prepare_dns_acknowledgement(self, marker: str, *, account: str) -> dict:
        account = cloud_acknowledgement_account(self._config.label, account)

        def prepare() -> dict:
            api = self._dns_connection()
            with receipt_submission_lock(_dns_recovery_directory(), _dns_ack_marker(marker)) as acquired:
                if not acquired:
                    raise ValueError(_ACK_UNVERIFIED)
                receipt = _journal(api).pending_record(marker)
                return _dns_ack_review(api, account, receipt)[0]

        return await asyncio.to_thread(prepare)

    async def acknowledge_dns_receipt(
        self, marker: str, *, account: str, review: dict, confirmation: str, surface: str,
    ) -> dict:
        from servonaut.services.hetzner_service import HetznerError

        def acknowledge() -> dict:
            selected_account = cloud_acknowledgement_account(self._config.label, account)
            api = self._dns_connection()
            with receipt_submission_lock(_dns_recovery_directory(), _dns_ack_marker(marker)) as acquired:
                if not acquired:
                    raise ValueError(_ACK_UNVERIFIED)
                prepared_at = acknowledgement_prepared_at(review)
                journal = _journal(api)
                snapshot = journal.pending_record(marker)
                fresh, evidence = _dns_ack_review(api, selected_account, snapshot, prepared_at=prepared_at)

                def build(receipt: dict) -> dict:
                    if receipt != snapshot:
                        raise ValueError("The DNS receipt changed. Request a fresh acknowledgement review.")
                    # Include time spent waiting for the journal write lock in the expiry check.
                    verify_acknowledgement(review, fresh, confirmation)
                    observed = evidence.get("zone")
                    ids = [receipt["zone_id"]] if receipt["zone_id"] is not None else []
                    disposition = operator_disposition(fresh, receipt, surface=surface, provider_ids=ids)
                    if observed is not None and not ids:
                        disposition["observed_ids"] = [observed["id"]]
                    return disposition

                return _seal(api, journal.acknowledge(marker, build, audit_path=self._config.audit_path))

        try:
            return await asyncio.to_thread(acknowledge)
        except (ValueError, HetznerError):
            await asyncio.to_thread(
                append_acknowledgement_refusal, self._config.audit_path, family="dns",
                operation=None, surface=surface if surface in ("cli", "tui") else None,
            )
            raise


def _journal(api: DNSConnection) -> DNSReceipts:
    return DNSReceipts(api.fingerprint("dns-scope", []), api.endpoint_id())


def _dns_recovery_directory():
    from servonaut.config.manager import CONFIG_DIR

    return CONFIG_DIR / "hetzner-dns-recovery"


def _dns_review_with_acknowledgement(api: DNSConnection, journal: DNSReceipts, operation: str, args: dict) -> dict:
    review = review_dns_action(api, operation, args)
    if journal.earlier_acknowledgement(review):
        review["repeat_warning"] = "The earlier DNS change may have happened. Verify the current record before proceeding."
    return review


def _dns_ack_marker(marker: str) -> str:
    if not isinstance(marker, str) or not _REVIEW_ID.fullmatch(marker):
        raise ValueError("Supply a valid DNS recovery reference.")
    return marker


def _dns_submitted(receipt: dict) -> bool:
    # Legacy claims could already have reached Hetzner before being saved again.
    return receipt.get("submission_started") is not False or receipt.get("accepted") is not None


def _dns_ack_review(api: DNSConnection, account: str, receipt: dict, *, prepared_at: float | None = None):
    if not _dns_submitted(receipt) or receipt["status"] not in {"pending", "unknown"}:
        raise ValueError(_ACK_UNVERIFIED)
    if receipt["actions"]:
        raise ValueError("Check the recorded DNS action status before acknowledging this receipt.")
    evidence = _dns_ack_evidence(api, receipt)
    _require_dns_action_finished(api, receipt)
    marker = receipt["submission_id"]
    missing_zone = evidence.get("zone_absence")
    overview = _dns_ack_overview(receipt)
    if missing_zone is not None:
        overview["original_zone"] = missing_zone
    review = acknowledgement_review(
        family="dns", account=account, operation=receipt["operation"], target=_dns_ack_target(api, receipt), marker=marker,
        receipt=receipt, proof_mode="original_connection_zone_absence" if missing_zone else "original_connection",
        evidence=evidence,
        credential=api.fingerprint("dns-acknowledgement", []), prepared_at=prepared_at,
        overview=overview, confirmation_suffix=f"zone-{missing_zone['id']}-absent" if missing_zone else None,
    )
    return review, evidence


def _dns_ack_target(api: DNSConnection, receipt: dict) -> str:
    zone_id, record_type = receipt["zone_id"], receipt["record_type"]
    # The DNS owner and zone names remain private while the phrase still binds
    # the operator to the exact record or not-yet-assigned zone.
    opaque = api.fingerprint("dns-acknowledgement-target", receipt["target"])[:12]
    if zone_id is None:
        return f"unassigned-zone/{opaque}"
    return str(zone_id) if record_type is None else f"{zone_id}/rrset/{record_type}/{opaque}"


def _dns_ack_overview(receipt: dict) -> dict:
    overview = {"zone": receipt["zone_key"].removeprefix("name/")}
    if receipt["record_type"] is not None:
        overview.update(record_name=receipt["name"], record_type=receipt["record_type"])
    expected = receipt["expected"]
    overview["expected"] = "absent" if expected is None else {
        key: expected[key] for key in ("mode", "ttl", "delete_protected", "change_protected", "records")
        if key in expected
    }
    return overview


def _require_dns_action_finished(api: DNSConnection, receipt: dict) -> None:
    try:
        require_no_matching_running_action(
            lambda page: api.request("GET", "/zones/actions", params={"status": "running", "page": page}),
            _DNS_COMMANDS[receipt["operation"]], "zone", receipt["zone_id"],
        )
    except DNSRequestError:
        raise ValueError("Could not verify the running DNS actions in the original project.") from None


def _dns_ack_evidence(api: DNSConnection, receipt: dict) -> dict:
    zone_id = receipt["zone_id"]
    rrset = None
    try:
        if zone_id is None:
            name = dns_zone_name(receipt["zone_key"].removeprefix("name/"))
            matches = [dns_zone_view(row) for row in dns_pages(api, "/zones", "zones", name=name)
                       if dns_zone_name(row["name"]) == name]
            if len(matches) > 1:
                raise ValueError("The DNS zone identity is ambiguous.")
            return {"zone": matches[0] if matches else None}
        zone = _read_dns_ack_zone(api, zone_id)
        if zone is not None:
            expected_name = dns_zone_name(receipt["zone_key"].removeprefix("name/"))
            if dns_zone_name(zone["name"]) != expected_name:
                raise ValueError("The original DNS zone does not match the receipt.")
            rrset = read_rrset(api, zone, receipt["name"], receipt["record_type"]) if receipt["record_type"] else None
    except _UNREADABLE:
        raise ValueError("Could not verify this DNS receipt using its original authenticated project connection.") from None
    if zone is None:
        if receipt["operation"] in {"delete_zone", "delete_rrset"}:
            raise ValueError("Check DNS action status to reconcile the absent zone.")
        return {"zone": None, "zone_absence": {"id": zone_id, "observation": "not_found"}}
    if rrset is None and receipt["operation"] == "delete_rrset":
        raise ValueError("Check DNS action status to reconcile the absent record set.")
    return {"zone": zone, "rrset": rrset}


def _read_dns_ack_zone(api: DNSConnection, zone_id: int) -> dict | None:
    if not dns_id(zone_id):
        raise ValueError("The original DNS zone ID could not be verified.")
    try:
        return read_zone(api, zone_id)
    except DNSRequestError as exc:
        if exc.resource_missing:
            return None
        raise


def _require_current_dns_review(expires_at: Any) -> None:
    if type(expires_at) not in (int, float) or not math.isfinite(expires_at) or time() >= expires_at:
        raise DNSReviewChanged("The DNS confirmation expired. Request a fresh review.")


def _review_fingerprint(api: DNSConnection, preview: dict) -> str:
    return api.fingerprint("dns-review", {key: value for key, value in preview.items() if key != "verification"})


def _verify(value: dict, expected: str) -> None:
    supplied = value.get("verification")
    if not isinstance(supplied, str) or not supplied.isascii() or not hmac.compare_digest(supplied, expected):
        raise ValueError("This DNS review or receipt does not match the original project and action.")


def _seal(api: DNSConnection, receipt: dict) -> dict:
    return {**receipt, "verification": api.fingerprint("dns-receipt", receipt)}


def _initial_dns_receipt(review: dict) -> dict:
    zone = review["zone"]
    args = review["arguments"]
    return {
        "operation": review["operation"], "target": review["target"], "zone_id": zone["id"] if zone else None,
        "name": args.get("name"), "record_type": args.get("record_type"), "status": "unknown",
        "accepted": None, "submission_started": False, "actions": [], "observed": None, "expected": review["after"],
        "submission_id": review["review_id"],
        # Address new and existing zones with the same lock key. A newly
        # assigned ID cannot bypass an earlier pending create.
        "zone_key": f"name/{zone['name'] if zone else args['name']}",
    }


def _send_dns_request(api: DNSConnection, preview: dict, receipt: dict) -> dict:
    method, path, body = dns_write_request(preview)
    try:
        reply = api.request(method, path, **({"json": body} if body is not None else {}))
    except DNSRequestError as exc:
        if exc.request_not_sent:
            return {**receipt, "accepted": False, "status": "failed", "request_not_sent": True,
                    "error": "Could not connect to Hetzner. The DNS request was not sent."}
        if _definite_rejection(preview["operation"], method, exc):
            return {**receipt, "accepted": False, "status": "failed", "provider_error_code": exc.code,
                    "error": _REJECTION_MESSAGES.get(exc.code, str(exc))}
        if exc.status is not None and 200 <= exc.status < 300:
            return {**receipt, "accepted": True, "status": "pending", "error": str(exc)}
        return {**receipt, "error": str(exc)}
    return _dns_response_receipt(receipt, reply)


def _definite_rejection(operation: str, method: str, error: DNSRequestError) -> bool:
    outcome = error.status, error.code
    return (
        outcome in _COMMON_REJECTIONS
        or method == "POST" and outcome in {(400, "json_error"), (422, "invalid_input")}
        or operation in {"create_zone", "create_rrset"} and outcome in _CREATE_REJECTIONS
        or operation != "create_zone" and outcome in _EXISTING_RESOURCE_REJECTIONS
        or operation in _PROTECTED_OPERATIONS and outcome == (423, "protected")
        or operation in _RRSET_OPERATIONS | {"set_zone_ttl"} and outcome == (422, "incorrect_zone_mode")
    )


def _dns_response_receipt(receipt: dict, reply: dict) -> dict:
    result = {**receipt, "accepted": True, "status": "pending"}
    operation = receipt["operation"]
    zone_id = result["zone_id"]
    if operation == "create_zone":
        zone = reply.get("zone")
        if (
            not isinstance(zone, dict) or not dns_id(zone.get("id"))
            or zone.get("name") != receipt["expected"]["name"] or zone.get("mode") != "primary"
        ):
            return {**result, "status": "unknown", "error": _UNVERIFIED_ACTION}
        zone_id = zone["id"]
        result["zone_id"] = zone_id
    if operation == "create_rrset":
        rrset = reply.get("rrset")
        if (
            not isinstance(rrset, dict) or not dns_id(rrset.get("zone")) or rrset["zone"] != zone_id
            or rrset.get("name") != receipt["name"] or rrset.get("type") != receipt["record_type"]
            or rrset.get("id") != f"{receipt['name']}/{receipt['record_type']}"
        ):
            return {**result, "status": "unknown", "error": _UNVERIFIED_ACTION}
    action = reply.get("action")
    action_id = action.get("id") if isinstance(action, dict) else None
    verified = _action_view(action, action_id, _DNS_COMMANDS[operation], zone_id)
    if verified is None:
        return {**result, "status": "unknown", "error": _UNVERIFIED_ACTION}
    return {**result, "zone_id": zone_id, "actions": [verified]}


def _action_view(action: object, action_id: int | None, command: str, zone_id: int | None) -> dict | None:
    if not isinstance(action, dict) or not dns_id(action_id) or not dns_id(zone_id):
        return None
    identity, status, resources = action.get("id"), action.get("status"), action.get("resources")
    if not dns_id(identity) or identity != action_id or action.get("command") != command:
        return None
    if status not in ("running", "success", "error") or not isinstance(resources, list) or len(resources) != 1:
        return None
    resource = resources[0]
    if not isinstance(resource, dict) or resource.get("type") != "zone" or not dns_id(resource.get("id")) or resource["id"] != zone_id:
        return None
    return {"id": action_id, "command": command, "status": status, "zone_id": zone_id}


def _observe_dns_receipt(api: DNSConnection, receipt: dict) -> dict:
    result = dict(receipt)
    actions = receipt["actions"]
    command = _DNS_COMMANDS[receipt["operation"]]
    action = actions[0] if actions else None
    if actions and (len(actions) != 1 or not _saved_action_matches(receipt, action, command)):
        return {**result, "status": "unknown", "actions": [], "error": _UNVERIFIED_ACTION}
    if receipt["status"] in {"success", "unchanged", "failed", "absent", "partial"}:
        if receipt["status"] == "success" and action is None:
            return {**result, "status": "unknown", "error": _UNVERIFIED_ACTION}
        return result
    if action and action["status"] == "running":
        action = _read_dns_action(api, result, action, command)
    try:
        if action and action["status"] == "error":
            result.update(status="failed", error="Hetzner reported that the DNS action failed.")
            return result
        read, observed = read_dns_result(api, result)
        result["observed"] = observed
        if read:
            if action and action["status"] == "success":
                if matches_approved_dns_state(observed, result):
                    result.update(status="success")
                    result.pop("error", None)
                else:
                    result.update(status="partial", error="The recorded DNS action finished, but the current DNS state differs from the review.")
            elif not actions and _dns_submitted(receipt) and observed is None and (
                receipt["operation"] in {"delete_zone", "delete_rrset"}
            ):
                _require_dns_action_finished(api, receipt)
                result.update(status="absent", error="The reviewed DNS resource is absent in the original project. The deletion outcome was not reported.")
    except _UNREADABLE:
        return result
    return result


def _read_dns_action(api: DNSConnection, result: dict, action: dict, command: str) -> dict | None:
    try:
        response = api.request("GET", f"/zones/actions/{action['id']}")["action"]
    except _UNREADABLE:
        result.update(status="unknown", error="The latest status of the reviewed DNS action could not be read.")
        return None
    verified = _action_view(response, action["id"], command, result["zone_id"])
    if verified is None:
        result.update(status="unknown", error=_UNVERIFIED_ACTION)
        return None
    result.update(status="pending", actions=[verified])
    result.pop("error", None)
    return verified


def _saved_action_matches(receipt: dict, action: object, command: str) -> bool:
    return (
        isinstance(action, dict) and dns_id(action.get("id")) and action.get("command") == command
        and action.get("status") in ("running", "success", "error")
        and dns_id(action.get("zone_id")) and action["zone_id"] == receipt["zone_id"]
    )
