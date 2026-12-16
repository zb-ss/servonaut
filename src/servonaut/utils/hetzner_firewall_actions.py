"""Review and receipt presentation shared by the local firewall surfaces."""
from __future__ import annotations

from typing import Any

FIREWALL_ACTION_ERRORS = frozenset({"failed", "unknown", "partial"})
FIREWALL_EXPOSURE_WARNING = "Removing this firewall may expose new ports if no other firewall protects these servers."


def servers_losing_firewall(preview: dict[str, Any]) -> list[dict]:
    if preview["operation"] != "remove":
        return []
    before = set(preview["before"]["effective_server_ids"])
    after = set(preview["after"]["effective_server_ids"])
    return [server for server in preview["affected_servers"] if server["id"] in before - after]


def firewall_confirmation_target(account: str, preview: dict[str, Any]) -> str:
    return f"{account}/{preview['target']}"


def firewall_review(account: str, preview: dict[str, Any]) -> dict[str, Any]:
    review = {
        **preview,
        "account": account,
        "confirmation_target": firewall_confirmation_target(account, preview),
    }
    if preview.get("no_inbound_rules"):
        review["warning"] = "An empty inbound rule set allows no new inbound connections through this firewall."
    if losing_firewall := servers_losing_firewall(preview):
        review["exposure_warning"] = FIREWALL_EXPOSURE_WARNING
        review["servers_losing_firewall"] = losing_firewall
    if preview["operation"] == "set_rules":
        review["effect"] = "This replaces the entire rule set, including inbound and outbound rules."
    return review


def firewall_receipt_account(receipt: object, selected: str | None) -> str:
    if not isinstance(receipt, dict):
        raise ValueError("Supply the firewall action receipt as a JSON object.")
    account = receipt.get("account")
    if not isinstance(account, str) or not account.strip():
        raise ValueError("The firewall action receipt must include its project account.")
    if selected is not None and selected.casefold() != account.casefold():
        raise ValueError("The account must match the project in the firewall action receipt.")
    verification = receipt.get("verification")
    if not isinstance(verification, str) or not verification.strip():
        raise ValueError("Use the full firewall action receipt including its verification field.")
    return account


def firewall_receipt(account: str, receipt: dict[str, Any]) -> dict[str, Any]:
    result = {**receipt, "account": account}
    if result.get("operator_disposition"):
        result["next_step"] = "The local write hold was acknowledged. Review any future change separately."
    elif result.get("terminal") is True and result.get("status") == "partial":
        result["next_step"] = "Inspect the observed state and request a fresh review before another change."
    elif result.get("resolution") == "provider_state" and result.get("operation") == "delete":
        result["next_step"] = "The firewall is absent in the original project. Hetzner did not acknowledge the deletion request."
    elif result.get("resolution") == "provider_state":
        result["next_step"] = "The current firewall matches the reviewed change. Hetzner did not confirm the original action."
    elif result.get("status") in {"pending", "unknown", "partial"}:
        result["next_step"] = (
            "Save the complete receipt and check status in the same project before submitting "
            "another change. Inspect any actions whose outcome stays unknown in the Hetzner Console."
        )
    return result
