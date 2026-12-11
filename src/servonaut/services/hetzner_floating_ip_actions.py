"""Reviewed Floating IP operations and causal provider reconciliation."""
from __future__ import annotations

from collections.abc import Callable
from typing import Any

from servonaut.services.hetzner_floating_ip_api import (
    FLOATING_IP_MARKER,
    FloatingIPConnection,
    FloatingIPRequestError,
    action_target,
    floating_ip_pricing,
    floating_ip_rows,
    floating_ip_view,
    get_floating_ip_server,
    get_floating_ip_view,
    positive_id,
)
from servonaut.services.hetzner_pagination import PaginationMessages, read_cloud_pages
from servonaut.services.hetzner_recovery_dispositions import require_no_pending_actions

_COMMANDS = {
    "allocate": "create_floating_ip", "assign": "assign_floating_ip",
    "unassign": "unassign_floating_ip", "protect": "change_protection",
}
_REJECTED_HTTP = {400, 401, 403, 404, 405, 409, 412, 422, 423, 429}
_UNAVAILABLE = (FloatingIPRequestError, KeyError, TypeError, ValueError, AttributeError)
_VERIFICATION_PAGES = PaginationMessages(
    invalid="Hetzner returned an invalid Floating IP listing.",
    changed="The Floating IP listing changed during verification.",
    incomplete="Hetzner returned an incomplete Floating IP listing.",
)


def review_action(api: FloatingIPConnection, operation: str, args: dict) -> dict:
    target = action_target(operation, args)
    review = {"operation": operation, "target": target, "arguments": args, "before": None,
              "current_server": None, "target_server": None}
    if operation == "allocate":
        locations = floating_ip_rows(api, "locations", name=args["home_location"])
        location = next((row for row in locations if row["name"] == args["home_location"]), None)
        if location is None or not location.get("network_zone"):
            raise ValueError("Choose an available Floating IP home location.")
        if any(row.get("name") == args["name"] for row in floating_ip_rows(api, "floating_ips", name=target)):
            raise ValueError("A Floating IP with that name already exists in the project.")
        review["pricing"] = floating_ip_pricing(api, args["family"], args["home_location"])
        review["network_zone"] = location["network_zone"]
        return review
    before = get_floating_ip_view(api, args["floating_ip_id"])
    validate_existing_ip(operation, before)
    review["before"] = before
    if before["server_id"] is not None:
        review["current_server"] = _read_current_server(api, before["server_id"])
    if operation in {"assign", "move"}:
        target_server = get_floating_ip_server(api, args["server_id"])
        if target_server["id"] == before["server_id"]:
            raise ValueError("This Floating IP is already assigned to the destination server.")
        if not before["network_zone"] or before["network_zone"] != target_server["network_zone"]:
            raise ValueError("The Floating IP and destination must be in the same network zone.")
        family = before["family"]
        if family not in ("ipv4", "ipv6") or not target_server[f"has_primary_{family}"]:
            raise ValueError("The destination needs a Primary IP of the same address family.")
        review["target_server"] = target_server
    return review


def _read_current_server(api: FloatingIPConnection, server_id: int) -> dict | None:
    try:
        return get_floating_ip_server(api, server_id)
    except FloatingIPRequestError as exc:
        if exc.status != 404 or exc.code != "not_found":
            raise
        return None


def validate_existing_ip(operation: str, before: dict) -> None:
    if not before["assignment_known"]:
        raise ValueError("Hetzner did not report whether the Floating IP is assigned.")
    assigned = before["server_id"] is not None
    if operation in {"assign", "move"} and before["blocked"] is not False:
        raise ValueError("The Floating IP is blocked or its availability is unknown.")
    if operation in {"assign", "release"} and assigned:
        raise ValueError("Unassign the Floating IP first.")
    if operation in {"move", "unassign"} and not assigned:
        raise ValueError("The Floating IP is already unassigned.")
    if operation == "release" and before["delete_protected"] is not False:
        raise ValueError("Remove deletion protection before releasing this Floating IP.")


def initial_receipt(review: dict) -> dict:
    operation, args, before = review["operation"], review["arguments"], review["before"]
    return {
        "operation": operation, "target": review["target"], "marker": review["marker"],
        "status": "unknown", "phase": "unassign" if operation == "move" else operation,
        "floating_ip_id": args.get("floating_ip_id"), "floating_ip": None,
        "current_server_id": before["server_id"] if before else None, "target_server_id": args.get("server_id"),
        "actions": [], "accepted": None,
    }


def _write(api: FloatingIPConnection, review: dict, phase: str) -> dict:
    args = review["arguments"]
    if phase == "allocate":
        return api.request("POST", "/floating_ips", json={
            "name": args["name"], "type": args["family"], "home_location": args["home_location"],
            "labels": {FLOATING_IP_MARKER: review["marker"]},
        })
    path = f"/floating_ips/{args['floating_ip_id']}"
    if phase == "release":
        return api.request("DELETE", path)
    if phase == "assign":
        return api.request("POST", path + "/actions/assign", json={"server": args["server_id"]})
    if phase == "protect":
        return api.request("POST", path + "/actions/change_protection", json={"delete": args["delete"]})
    return api.request("POST", path + "/actions/unassign")


def submit_action(api: FloatingIPConnection, review: dict, receipt: dict) -> dict:
    result = dict(receipt)
    phase = result["phase"]
    try:
        body = _write(api, review, phase)
    except FloatingIPRequestError as exc:
        result["error"] = str(exc)
        if exc.status is not None:
            result["provider_http_status"] = exc.status
        if exc.request_not_sent:
            result.update(accepted=False, status="failed", request_not_sent=True,
                          error="The Floating IP request was not sent.")
        elif exc.status in _REJECTED_HTTP:
            result.update(accepted=False, status="failed")
        elif exc.status is not None and 200 <= exc.status < 300:
            result.update(accepted=True, status="pending")
        return result
    result.update(accepted=True, status="pending")
    if phase == "allocate":
        resource = body.get("floating_ip")
        if isinstance(resource, dict) and positive_id(resource.get("id")):
            result["floating_ip_id"] = resource["id"]
        result["action_required"] = body.get("action") is not None
    action = body.get("action")
    if isinstance(action, dict) and phase in _COMMANDS:
        command = action.get("command")
        if (
            (command is not None and command != _COMMANDS[phase])
            or _reviewed_links(action, phase, result, review) is None
        ):
            result.update(status="unknown", action_conflicted=True,
                          error="The original provider reply does not match the reviewed action.")
        elif positive_id(action.get("id")):
            original = _matching_action(action, phase, result, review)
            result["actions"] = [original or {"id": action["id"], "command": _COMMANDS[phase], "status": "unknown"}]
            if phase == "allocate" and original and result["floating_ip_id"] is None:
                result["floating_ip_id"] = original["floating_ip_id"]
    return result


def _reviewed_links(action: dict, phase: str, receipt: dict, review: dict) -> dict[str, int] | None:
    expected = {"floating_ip": receipt["floating_ip_id"]}
    if phase == "assign":
        expected["server"] = review["arguments"]["server_id"]
    elif phase == "unassign":
        expected["server"] = review["before"]["server_id"]
    resources = action.get("resources")
    if resources is None:
        return {}  # The original action ID can be returned before resource links.
    if not isinstance(resources, list):
        return None
    links = {}
    for resource in resources:
        if not isinstance(resource, dict):
            return None
        kind, identity = resource.get("type"), resource.get("id")
        if (
            not isinstance(kind, str) or kind not in expected or kind in links
            or not positive_id(identity) or expected[kind] not in (None, identity)
        ):
            return None
        links[kind] = identity
    return links


def _matching_action(action: dict, phase: str, receipt: dict, review: dict) -> dict | None:
    if action.get("command") != _COMMANDS[phase] or action.get("status") not in ("running", "success", "error"):
        return None
    links = _reviewed_links(action, phase, receipt, review)
    if not links or "floating_ip" not in links:
        return None
    return {"id": action["id"], "command": action["command"], "status": action["status"],
            "floating_ip_id": links["floating_ip"]}


def _read_action(api: FloatingIPConnection, review: dict, receipt: dict) -> dict | None:
    if not receipt["actions"] or receipt.get("action_conflicted"):
        return None
    recorded = receipt["actions"][0]
    if recorded["status"] in {"success", "error"}:
        return recorded
    try:
        info = api.request("GET", f"/floating_ips/actions/{recorded['id']}")["action"]
        if type(info.get("id")) is not int or info["id"] != recorded["id"]:
            return None
        matched = _matching_action(info, receipt["phase"], receipt, review)
        original_ip = recorded.get("floating_ip_id")
        if matched and original_ip is not None and matched["floating_ip_id"] != original_ip:
            return None
        return matched
    except _UNAVAILABLE:
        return None


def _read_ip(api: FloatingIPConnection, target: int) -> tuple[bool, dict | None]:
    try:
        return True, get_floating_ip_view(api, target)
    except FloatingIPRequestError as exc:
        return exc.status == 404 and exc.code == "not_found", None
    except (KeyError, TypeError, ValueError, AttributeError):
        return False, None


def _observe_candidate(api: FloatingIPConnection, review: dict, receipt: dict) -> None:
    receipt.pop("observed_floating_ip", None)
    try:
        matches = floating_ip_rows(api, "floating_ips", label_selector=f"{FLOATING_IP_MARKER}={review['marker']}")
        candidates = [floating_ip_view(row) for row in matches if (
            (row.get("labels") or {}).get(FLOATING_IP_MARKER) == review["marker"]
        )]
    except _UNAVAILABLE:
        return
    if len(candidates) == 1:
        receipt["observed_floating_ip"] = candidates[0]


def _matches_allocation(observed: dict, args: dict) -> bool:
    return (
        bool(observed["address"]) and observed["name"] == args["name"] and observed["family"] == args["family"]
        and observed["home_location"] == args["home_location"]
        and observed["assignment_known"] is True and observed["server_id"] is None
    )


def observe_action(
    api: FloatingIPConnection, review: dict, receipt: dict, *,
    checkpoint: Callable[[dict], dict],
) -> dict:
    result = dict(receipt)
    phase, args = result["phase"], review["arguments"]
    if result.get("action_conflicted") or result.get("request_not_sent") or result["status"] == "reconciled":
        return result
    action = _read_action(api, review, result)
    if action:
        result["actions"] = [action]
        if phase == "allocate" and result["floating_ip_id"] is None:
            result["floating_ip_id"] = action["floating_ip_id"]
            # Publish the causal address fence before reading the address.
            result = dict(checkpoint(result))
            action = result["actions"][0] if result["actions"] else None
    ip_id = result["floating_ip_id"]
    verified, observed = _read_ip(api, ip_id) if ip_id is not None else (False, None)
    result["floating_ip"] = observed
    if observed is not None and observed["assignment_known"]:
        result["current_server_id"] = observed["server_id"]
    if result["status"] == "failed":
        if result.get("allocation_retained") and verified and observed is None:
            result["allocation_retained"] = False
        return result
    if phase == "allocate" and ip_id is None:
        _observe_candidate(api, review, result)
        return result
    if action and action["status"] == "error":
        result.update(status="failed", error="The provider reported that the Floating IP action failed.")
        if phase == "allocate" and ip_id is not None and (not verified or observed is not None):
            result["allocation_retained"] = True
        return result
    completed = action is not None and action["status"] == "success"
    if phase == "allocate" and (completed or result.get("action_required") is False):
        if observed and _matches_allocation(observed, args):
            result.update(status="success")
    elif phase == "release" and result["accepted"] is True and verified and observed is None:
        result.update(status="success")
    elif completed and observed is not None:
        _complete_address_action(review, result, observed)
    elif result["status"] in {"unknown", "pending"} and not result["actions"]:
        _reconcile_address_state(review, result, verified, observed)
    return result


def _reconcile_address_state(review: dict, result: dict, verified: bool, observed: dict | None) -> None:
    """Record the effect we can verify independently of the original reply."""
    before = review["before"]
    if not verified or before is None or not before["address"]:
        return
    if result["phase"] == "release":
        if observed is None:
            result.update(status="reconciled", resolution="provider_state")
        return
    if not matches_original_address(before, observed):
        return
    phase = result["phase"]
    if phase == "protect" and before["delete_protected"] is not (not review["arguments"]["delete"]):
        return
    _complete_address_action(review, result, observed)
    if result["status"] == "success":
        result.update(status="reconciled", resolution="provider_state")
    elif result["status"] == "partial":
        result["resolution"] = "provider_state"


def matches_original_address(before: dict | None, observed: dict | None) -> bool:
    identity = ("id", "address", "family", "home_location")
    return before is not None and observed is not None and all(before[key] and before[key] == observed[key] for key in identity)


def _read_allocation_candidates(api: FloatingIPConnection, **filters: str) -> list[dict]:
    return read_cloud_pages(
        lambda page: api.request("GET", "/floating_ips", params={**filters, "page": page}),
        "floating_ips", lambda row: floating_ip_view(row)["id"], _VERIFICATION_PAGES,
    )


def _allocation_evidence(
    api: FloatingIPConnection, review: dict, receipt: dict, *, allow_absence: bool,
) -> dict | None:
    rows = _read_allocation_candidates(api, label_selector=f"{FLOATING_IP_MARKER}={review['marker']}")
    if not rows and allow_absence and receipt["floating_ip_id"] is None and not receipt["actions"]:
        if not _read_allocation_candidates(api, name=review["target"]):
            return None
    if len(rows) != 1:
        raise ValueError("The allocation could not be verified.")
    candidate = floating_ip_view(rows[0])
    current = api.request("GET", f"/floating_ips/{candidate['id']}")["floating_ip"]
    args = review["arguments"]
    if (
        receipt["floating_ip_id"] not in (None, candidate["id"])
        or floating_ip_view(current) != candidate
        or (rows[0].get("labels") or {}).get(FLOATING_IP_MARKER) != review["marker"]
        or (current.get("labels") or {}).get(FLOATING_IP_MARKER) != review["marker"]
        or not candidate["address"] or not candidate["assignment_known"]
        or any(candidate[key] != args[key] for key in ("name", "family", "home_location"))
    ):
        raise ValueError("The allocation could not be verified.")
    return candidate


def _recorded_allocation_evidence(api: FloatingIPConnection, ip_id: int, arguments: dict) -> dict | None:
    confirmed, observed = _read_ip(api, ip_id)
    if not confirmed:
        raise ValueError("The recorded Floating IP could not be verified.")
    if observed is None:
        return None
    name = observed["name"]
    if (
        not observed["address"] or not observed["assignment_known"]
        or any(observed[key] != arguments[key] for key in ("family", "home_location"))
        or (name is not None and (not isinstance(name, str) or not name.isprintable()))
    ):
        raise ValueError("The recorded Floating IP could not be verified.")
    return observed


def receipt_resource(
    api: FloatingIPConnection, review: dict, receipt: dict, *, original_credential: bool = False,
) -> dict | None:
    """Verify the resource with proof appropriate to the connection and receipt."""
    try:
        if receipt["operation"] == "allocate":
            ip_id = receipt["floating_ip_id"]
            # Only the original provider reply or its recorded action sets this ID.
            # The marker-only inventory observation is a separate receipt field.
            if original_credential and positive_id(ip_id):
                return _recorded_allocation_evidence(api, ip_id, review["arguments"])
            return _allocation_evidence(api, review, receipt, allow_absence=original_credential)
        confirmed, observed = _read_ip(api, receipt["floating_ip_id"])
        if confirmed and matches_original_address(review["before"], observed):
            return observed
    except _UNAVAILABLE:
        pass
    raise ValueError("The original Floating IP could not be verified in this project connection.")


def acknowledgement_evidence(
    api: FloatingIPConnection, review: dict, receipt: dict, *, same_credential: bool,
) -> dict | None:
    if receipt.get("allocation_retained"):
        raise ValueError("The allocation remains billed. Check or release the original address.")
    if receipt.get("action_conflicted"):
        raise ValueError("The original Floating IP action could not be verified.")
    if receipt["actions"]:
        action = _read_action(api, review, receipt)
        if action is None or action["status"] == "running":
            raise ValueError("Check the original Floating IP action once its provider status is confirmed.")
    observed = receipt_resource(api, review, receipt, original_credential=same_credential)
    if observed is None:
        # The project-wide action list also covers allocations whose address is not yet visible.
        require_floating_ip_idle(api)
        observed = receipt_resource(api, review, receipt, original_credential=same_credential)
    if observed is not None:
        require_floating_ip_idle(api, observed["id"])
    return observed


def require_floating_ip_idle(api: FloatingIPConnection, floating_ip_id: int | None = None) -> None:
    path = "/floating_ips/actions" if floating_ip_id is None else f"/floating_ips/{floating_ip_id}/actions"
    try:
        require_no_pending_actions(lambda page: api.request("GET", path, params={"status": "running", "page": page}))
    except (FloatingIPRequestError, AttributeError, KeyError, TypeError):
        raise ValueError("The Floating IP action list could not be verified.") from None


def _complete_address_action(review: dict, result: dict, observed: dict) -> None:
    phase = result["phase"]
    if phase == "protect":
        if observed["delete_protected"] is review["arguments"]["delete"]:
            result.update(status="success")
    elif observed["assignment_known"]:
        desired_server = result["target_server_id"] if phase == "assign" else None
        if observed["server_id"] == desired_server:
            if result["operation"] == "move":
                result.update(status="partial", phase="unassigned")
            else:
                result.update(status="success")
