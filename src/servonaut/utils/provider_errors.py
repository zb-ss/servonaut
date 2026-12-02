"""User-facing text for provider failures, never blank or the word "None"."""

from __future__ import annotations

from typing import Optional

_STATUS_ATTRIBUTES = ("status_code", "status", "http_status")


def _http_status(error: BaseException) -> Optional[int]:
    """The HTTP status an exception carries, on itself or its response."""
    holders = (error, getattr(error, "response", None))
    for holder in holders:
        for name in _STATUS_ATTRIBUTES:
            value = getattr(holder, name, None)
            if isinstance(value, int) and not isinstance(value, bool):
                return value
    return None


def describe_provider_error(error: BaseException) -> str:
    """The error's own text, or a fallback naming the status or the class.

    Some provider exceptions carry no message, so ``str()`` is empty or the
    literal "None"; showing that tells the user nothing.
    """
    try:
        text = str(error).strip()
    except Exception:  # noqa: BLE001 - a broken __str__ must not escape the caller's handler
        text = ""
    # python-ovh appends an "OVH-Query-ID:" line, so judge the first line only.
    first_line = text.splitlines()[0].strip() if text else ""
    if first_line and first_line != "None":
        return text
    status = _http_status(error)
    detail = f"HTTP {status}" if status is not None else type(error).__name__
    return f"the provider returned no details ({detail})"
