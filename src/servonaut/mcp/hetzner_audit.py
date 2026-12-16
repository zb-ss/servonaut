"""Safe audit context for local Hetzner reviews and receipts."""

from __future__ import annotations

from collections.abc import Collection
from typing import Any


class ConfirmationDenied(ValueError):
    """A token was missing, expired, used, or did not approve this action."""


def audit_selected_id(value: Any) -> int | None:
    if isinstance(value, str) and 0 < len(value) <= 16 and value.isascii() and value.isdecimal():
        value = int(value)
    return value if type(value) is int and 0 < value <= (2**53 - 1) else None


def audit_ids(arguments: object, *fields: str) -> dict[str, int]:
    """Record only positive integer IDs from explicitly selected fields."""
    if not isinstance(arguments, dict):
        return {}
    return {key: arguments[key] for key in fields
            if type(arguments.get(key)) is int and audit_selected_id(arguments[key]) is not None}


def audit_operation(operation: Any, allowed: Collection[str]) -> dict[str, str]:
    return {"operation": operation} if isinstance(operation, str) and operation in allowed else {}
