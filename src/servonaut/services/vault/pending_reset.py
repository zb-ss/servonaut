"""A reset of the vault identity that waits for its e-mail, seen from another computer.

The reset's new device is listed as waiting like any other, but no computer
can approve it: the link in the e-mail finishes it.
"""
from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timedelta
from typing import Any, Optional

#: The status such a device is shown with here; the service says ``pending``.
AWAITING_RESET = "awaiting_reset"
#: The service names no device: it was made with the request, this close to it.
_SAME_REQUEST = timedelta(seconds=2)


def pending_reset(status: object) -> Optional[Mapping[str, Any]]:
    """The waiting reset an identity status names, else ``None``."""
    found = status.get("pending_reset") if isinstance(status, Mapping) else None
    return found if isinstance(found, Mapping) else None


def _moment(value: object) -> Optional[datetime]:
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


def _made_with(device: Mapping[str, Any], reset: Mapping[str, Any]) -> bool:
    named = reset.get("device_id")
    if isinstance(named, str) and named:
        return device.get("device_id") == named
    made, asked = _moment(device.get("created_at")), _moment(reset.get("requested_at"))
    return made is not None and asked is not None and abs(made - asked) <= _SAME_REQUEST


def with_reset_device(devices: object, status: object) -> list[Any]:
    """*devices* with the waiting reset's own device marked as such."""
    rows = list(devices) if isinstance(devices, list) else []
    reset = pending_reset(status)
    if reset is None:
        return rows
    return [
        {**row, "status": AWAITING_RESET}
        if isinstance(row, Mapping) and row.get("status") == "pending" and _made_with(row, reset) else row
        for row in rows
    ]


def as_listed(devices: object) -> list[Any]:
    """The rows for a script: the service's own status, and the mark beside it."""
    return [
        {**row, "status": "pending", "waiting_for_reset": True}
        if isinstance(row, Mapping) and row.get("status") == AWAITING_RESET else row
        for row in (devices if isinstance(devices, list) else [])
    ]
