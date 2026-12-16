"""Present the same volume review and recovery details on headless surfaces."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any

VOLUME_OPERATIONS = ("create", "attach", "detach", "grow", "rename", "protect", "delete")
_HEX_MARKER = re.compile(r"[a-f0-9]{32}")


def volume_confirmation_target(account: str, operation: str, target: str) -> str:
    resource = "volume/name" if operation == "create" else "volume"
    return f"{account}/{resource}/{target}"


def volume_review(account: str, preview: dict[str, Any]) -> dict[str, Any]:
    """Add display fields without modifying the provider state used for consent."""
    operation = preview["operation"]
    review = {
        **preview,
        "account": account,
        "confirmation_target": volume_confirmation_target(account, operation, preview["target"]),
    }
    if operation in {"create", "grow"}:
        pricing = preview.get("pricing") or {}
        review["billing"] = "Hetzner bills for allocated volume storage, including while detached."
        if pricing.get("estimated_monthly_total_gross") is None:
            review["billing"] += " The monthly estimate is unavailable."
    if operation == "attach":
        review["effect"] = "The volume attaches without formatting."
    if operation == "detach":
        review["effect"] = "Unmount the filesystem in the guest before detaching the volume."
    if operation == "grow":
        review["effect"] = "Grow the guest filesystem separately after the allocation change."
    if operation == "delete":
        review["effect"] = "Deleting this volume permanently removes its data."
    return review


def canonical_volume_json(data: object) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False)


def volume_cli_token(account: str, preview: dict[str, Any]) -> str:
    """Bind the CLI confirmation to the full review, including its recovery marker."""
    target = volume_confirmation_target(account, preview["operation"], preview["target"])
    digest = hashlib.sha256(canonical_volume_json([account, preview]).encode()).hexdigest()
    return f"{target}@{preview['marker']}@{digest}"


def volume_cli_token_marker(token: str, target: str) -> str:
    parts = token.rsplit("@", 2)
    if (
        len(parts) != 3 or parts[0] != target or not _HEX_MARKER.fullmatch(parts[1])
        or len(parts[2]) != hashlib.sha256().digest_size * 2
    ):
        raise ValueError("Confirmation does not match this project and volume. Request a fresh preview.")
    return parts[1]


def volume_cli_token_matches(token: str, account: str, preview: dict[str, Any]) -> bool:
    return hmac.compare_digest(token.encode(), volume_cli_token(account, preview).encode())


def volume_receipt(account: str, result: dict[str, Any]) -> dict[str, Any]:
    receipt = {**result, "account": account}
    if result.get("operator_disposition"):
        receipt["next_step"] = "The receipt was acknowledged locally. Any future change needs a fresh review."
    elif result.get("status") in {"pending", "unknown"}:
        receipt["next_step"] = (
            "Check action status in this project with the operation, target, and marker "
            "before submitting another change."
        )
        if result.get("observed_volume"):
            receipt["next_step"] += " Check the matching volume and action history in the Hetzner Console."
    return receipt
