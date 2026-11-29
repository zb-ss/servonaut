"""Shared browser launch helper with honest failure notification."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any
import webbrowser


def open_browser_url(
    notify_fn: Callable[..., Any],
    url: str,
    *,
    opened_text: str | None = None,
) -> bool:
    """Open *url* in the user's browser and report accurately whether it launched."""
    try:
        opened = bool(webbrowser.open(url))
    except Exception:  # noqa: BLE001 - browser launchers fail in headless sessions
        opened = False
    if opened:
        notify_fn(opened_text or f"Opened {url}", markup=False)
    else:
        notify_fn(
            f"Open {url} in your browser.",
            severity="warning",
            markup=False,
        )
    return opened
