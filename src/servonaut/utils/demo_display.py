"""Demo-mode display helpers that services and widgets may import.

They live outside ``servonaut.screens`` (whose package import loads every
screen, and through them the services and widgets) so a service can use them
without a circular import. ``screens/_demo_resolve.py`` re-exports them.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, TypeVar

from textual.content import Content

from servonaut.i18n import tr
from servonaut.utils.markup import scrub

_T = TypeVar("_T", str, Content)


def connection_instance(app: Any, instance: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """The real record behind *instance*, or *instance* itself."""
    if not isinstance(instance, dict):
        return instance
    resolver = getattr(app, "connection_instance", None)
    if not callable(resolver):
        return instance
    try:
        resolved = resolver(instance)
    except Exception:  # noqa: BLE001 — a stand-in app must never break a screen
        return instance
    return resolved if isinstance(resolved, dict) else instance


def display_text(app: Any, text: _T) -> _T:
    """*text* as demo mode may show it (see ``ServonautApp.redact_display_text``).

    Content keeps its styling unless something was actually redacted.
    """
    if isinstance(text, Content):
        return scrub(text, lambda plain: display_text(app, plain))
    redact = getattr(app, "redact_display_text", None)
    if not callable(redact):
        return text
    try:
        shown = redact(text)
    except Exception:  # noqa: BLE001 — a stand-in app must never break a screen
        return text
    return shown if isinstance(shown, str) else text


def display_fingerprint(app: Any, value: str) -> str:
    """One key fingerprint as demo mode may show it; itself outside demo mode."""
    return _key_field(app, value, "redact_key_fingerprint")


def display_key_id(app: Any, value: str) -> str:
    """A provider's id of an SSH key as demo mode may show it."""
    return _key_field(app, value, "redact_key_id")


def _key_field(app: Any, value: str, method: str) -> str:
    if not value or not getattr(app, "demo_mode", False):
        return value
    redact = getattr(getattr(app, "redaction_service", None), method, None)
    shown = redact(value) if callable(redact) else None
    # Without a redactor the value is not shown at all.
    return shown if isinstance(shown, str) else tr("Hidden")


def team_rows(app: Any) -> List[Dict[str, Any]]:
    """The team shared servers of the fleet, as their real records.

    What a connection to one of the user's own servers may fall back to
    (see ``shared_servers.team_key_fallback``). Demo mode redacts
    ``app.instances``, so the pre-redaction copy is read then.
    """
    from servonaut.services.shared_servers import is_shared_row

    demo = bool(getattr(app, "demo_mode", False)) and getattr(app, "redaction_service", None) is not None
    rows = getattr(app, "_instances_pristine", None) if demo else getattr(app, "instances", None)
    return [dict(row) for row in rows or [] if isinstance(row, dict) and is_shared_row(row)]


def real_fleet_rows(app: Any) -> Optional[List[Dict[str, Any]]]:
    """The fleet for mutations, or None when demo rows have no real backing.

    An absent snapshot is different from a known empty fleet: treating it as
    empty could skip saved key-assignment checks or publish stand-in servers.
    """
    demo = bool(getattr(app, "demo_mode", False))
    rows = getattr(app, "_instances_pristine", None) if demo else getattr(app, "instances", None)
    if demo and (not isinstance(rows, list) or (not rows and getattr(app, "instances", None))):
        return None
    return [dict(row) for row in rows or [] if isinstance(row, dict)]


def fleet_rows(app: Any) -> List[Dict[str, Any]]:
    """Every server of the fleet, the user's own and the teams' shared ones, as real records.

    Where a connection rule's bastion is looked up (see
    ``ssh_credentials.bastion_row``). Empty when demo mode has no real
    records behind its rows: the hop then keeps the user's own setup rather
    than route through a stand-in.
    """
    return real_fleet_rows(app) or []
