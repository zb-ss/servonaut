"""What the TUI and ``servonaut login`` share about a started device flow."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

# Upper bound on how long we wait for the user to approve in a browser.
# The server's device-code lifetime (``expires_in``) is the real budget;
# this only caps a pathologically large value.
MAX_DEVICE_FLOW_WAIT_SECONDS = 900

# Assumed lifetime when the server leaves ``expires_in`` out (RFC 8628
# makes it required, so this is only a fallback).
_DEFAULT_CODE_LIFETIME_SECONDS = 300

_DEFAULT_POLL_INTERVAL_SECONDS = 5


def poll_interval(flow: Mapping[str, Any]) -> int:
    """Seconds between token polls that the server asked for."""
    return int(flow.get("interval") or _DEFAULT_POLL_INTERVAL_SECONDS)


def wait_seconds(flow: Mapping[str, Any]) -> int:
    """How long to wait for approval: the code's lifetime, capped."""
    lifetime = int(flow.get("expires_in") or _DEFAULT_CODE_LIFETIME_SECONDS)
    return max(poll_interval(flow), min(lifetime, MAX_DEVICE_FLOW_WAIT_SECONDS))


def browser_url(flow: Mapping[str, Any]) -> str:
    """The page to open for *flow*, or ``""`` when none may be opened.

    Prefers the page with the code already filled in. Only an https address
    our own API returned is ever opened without the person typing it.
    """
    target = str(flow.get("verification_uri_complete") or flow.get("verification_uri") or "")
    return target if target.startswith("https://") else ""
