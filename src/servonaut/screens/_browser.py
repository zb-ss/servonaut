"""Shared browser launch helpers with honest failure notification."""

from __future__ import annotations

from collections.abc import Callable
import os
import sys
from typing import Any
import webbrowser

from servonaut.i18n import tr

# Text browsers Python's webbrowser falls back to where no desktop is
# reachable. Started from the TUI, one would take over its terminal.
_TERMINAL_BROWSERS = frozenset({"www-browser", "links", "links2", "elinks", "lynx", "w3m"})


def launch_browser(url: str) -> bool:
    """Open *url* in the user's browser; whether a browser started."""
    try:
        return bool(webbrowser.open(url))
    except Exception:  # noqa: BLE001 - browser launchers fail in headless sessions
        return False


def browser_window_available() -> bool:
    """Whether a page would open in a browser window rather than in this terminal.

    Checked before opening a page the person did not click: in an SSH
    session Python's webbrowser would start a text browser (lynx, w3m) in
    the terminal the TUI is drawing on.
    """
    chosen = os.environ.get("BROWSER", "").strip()
    if chosen:
        command = chosen.split(os.pathsep)[0].split()
        name = os.path.basename(command[0]) if command else ""
        return name not in _TERMINAL_BROWSERS
    if sys.platform in ("darwin", "win32"):
        return True
    return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))


def open_browser_url(
    notify_fn: Callable[..., Any],
    url: str,
    *,
    opened_text: str | None = None,
) -> bool:
    """Open *url* in the user's browser and report accurately whether it launched."""
    opened = launch_browser(url)
    if opened:
        notify_fn(opened_text or tr("Opened {url}", url=url), markup=False)
    else:
        notify_fn(
            tr("Open {url} in your browser.", url=url),
            severity="warning",
            markup=False,
        )
    return opened
