"""Holders who get no new vault key, and what is said about them."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .display import (
    NOT_ELIGIBLE_REASON as NOT_ELIGIBLE, REPORTED_REASON as REPORTED, UNCONFIRMED_REASON as UNCONFIRMED,
    member_label,
)


def held_back(entry: Mapping[str, Any], reason: str) -> dict[str, Any]:
    """The row of a member left out of a change or a grant run, by name."""
    return {"user_id": entry.get("user_id"), "reason": reason, "name": member_label(entry)}


def holds_key(entry: Mapping[str, Any]) -> bool:
    return entry.get("grant") is not None or entry.get("status") == "granted"
