"""Project-qualified DNS reviews and receipts shared by the operator surfaces."""
from __future__ import annotations

from typing import Any

DNS_ACTION_LABELS = {
    "create_zone": "Create primary zone",
    "set_zone_ttl": "Change zone TTL",
    "protect_zone": "Change zone deletion protection",
    "delete_zone": "Delete zone",
    "create_rrset": "Create record set",
    "set_records": "Replace all values",
    "add_record": "Add value",
    "edit_record": "Edit one value",
    "remove_record": "Remove one value",
    "set_rrset_ttl": "Change record-set TTL",
    "protect_rrset": "Change record-set protection",
    "delete_rrset": "Delete record set",
}
DNS_ACTION_ERRORS = {"unknown", "failed", "partial"}


def dns_target(account: str, preview: dict) -> str:
    return f"{account}/{preview['target']}"


def dns_receipt(account: str, result: dict) -> dict:
    receipt = {**result, "account": account}
    if (result.get("operator_disposition") or {}).get("fence_active") is False:
        receipt["next_step"] = "Acknowledged locally. Review any later change separately."
    elif result["status"] in {"pending", "unknown"}:
        receipt["next_step"] = "Check the complete receipt in the original project before retrying."
    return receipt


def dns_receipt_account(receipt: Any, account: str | None) -> str:
    if not isinstance(receipt, dict) or not isinstance(receipt.get("account"), str) or not receipt["account"].strip():
        raise ValueError("Supply the complete DNS receipt and its original project.")
    if account is not None and account != receipt["account"]:
        raise ValueError("Select the project from the original DNS receipt.")
    return receipt["account"]
