"""Shared local CLI and MCP review and recovery presentation."""
from __future__ import annotations

import hashlib
import hmac
import json
import re

FLOATING_IP_ERRORS = frozenset({"failed", "unknown", "partial"})
ALLOCATION_BILLING_WARNING = "Check for earlier allocations that may still be billed. A second address can add a recurring charge."
EARLIER_ALLOCATION_WARNING = (
    "An earlier allocation may already be billed under a different name. "
    "Check it in Hetzner before allocating again, since a new allocation may add a second recurring charge."
)
_TOKEN_FIELDS = re.compile(r"([a-f0-9]{32})@([a-f0-9]{64})")


def confirmation_target(account: str, operation: str, target: str) -> str:
    resource = f"name/{target}" if operation == "allocate" else target
    return f"{account}/floating-ip/{resource}/{operation}"


def floating_ip_review(account: str, preview: dict) -> dict:
    operation = preview["operation"]
    review = {
        **preview, "account": account,
        "confirmation_target": confirmation_target(account, operation, preview["target"]),
    }
    if operation == "allocate":
        review["billing"] = "Hetzner bills for the allocated Floating IP, including while it is unassigned."
        if not (preview.get("pricing") or {}).get("monthly_gross"):
            review["billing"] += " The monthly estimate is unavailable."
        if preview.get("earlier_allocation_uncertain"):
            review["warning"] = EARLIER_ALLOCATION_WARNING
        else:
            review["billing"] += f" {ALLOCATION_BILLING_WARNING}"
    if operation in {"assign", "move"}:
        review["guest_network"] = "Configure the Floating IP inside the destination OS separately."
    if operation == "move":
        review["effect"] = (
            "This first step unassigns the address. After unassignment is verified, "
            "review and separately confirm assignment to the destination."
        )
    return review


def cli_confirmation(account: str, preview: dict) -> str:
    target = confirmation_target(account, preview["operation"], preview["target"])
    content = json.dumps([account, preview], sort_keys=True, separators=(",", ":"), allow_nan=False)
    digest = hashlib.sha256(content.encode()).hexdigest()
    return f"{target}@{preview['marker']}@{digest}"


def cli_confirmation_marker(token: str, target: str) -> str:
    parts = token.rsplit("@", 2)
    match = _TOKEN_FIELDS.fullmatch("@".join(parts[1:]))
    if parts[0] != target or match is None:
        raise ValueError("Confirmation does not match this project and Floating IP. Request a fresh preview.")
    return match[1]


def cli_confirmation_matches(token: str, account: str, preview: dict) -> bool:
    return hmac.compare_digest(token.encode(), cli_confirmation(account, preview).encode())


def floating_ip_receipt(account: str, receipt: dict) -> dict:
    result = {**receipt, "account": account}
    status = result.get("status")
    if result.get("operator_disposition"):
        result["next_step"] = "The local write hold was acknowledged. Review any future change separately."
    elif (
        status == "partial" and result.get("phase") == "unassigned"
        and (result.get("floating_ip") or {}).get("assignment_known") and result["current_server_id"] is None
    ):
        result["next_step"] = "The address is unassigned. Review and separately confirm assignment to the destination."
    elif (
        status == "failed" and result.get("phase") == "assign"
        and (result.get("floating_ip") or {}).get("assignment_known")
    ):
        if result["current_server_id"] is None:
            result["next_step"] = "The address remains unassigned. Use a fresh assignment review to retry."
    elif status == "failed" and result.get("allocation_retained"):
        result["next_step"] = (
            "The original address may still be billed. Check it in the original project and separately "
            "review release if appropriate. Check this allocation again after the address disappears."
        )
    elif status in {"pending", "unknown"}:
        result["next_step"] = (
            "Check status in the original project with the operation, target, and marker before submitting again."
        )
        if result.get("observed_floating_ip"):
            result["next_step"] += " The matching address is a recovery clue. Check the original action in Hetzner."
    elif status == "reconciled":
        result["next_step"] = "The current state matches the review. Hetzner did not confirm the original action."
    return result
