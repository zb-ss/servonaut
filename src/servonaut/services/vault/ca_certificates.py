"""A team's issued SSH certificates as a list a person can read serials from.

Revoking takes a certificate's serial number. These helpers turn the rows of
the team's issued-certificate log into entries that name the holder, the
logins and the expiry, so the right serial can be found.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Mapping, Sequence

from .display import terminal_safe

# A team CA signs each login as ``svn:<server id>:<login>``.
_TEAM_PRINCIPAL = re.compile(r"^svn:([^:]+):(.+)$")

ACTIVE = "active"
EXPIRED = "expired"
REVOKED = "revoked"


def certificate_entry(row: Mapping[str, Any], now: datetime) -> dict[str, Any] | None:
    """One issued-log *row* as a listing entry; ``None`` when it has no usable serial."""
    try:
        serial = int(row.get("serial"))
    except (TypeError, ValueError):
        return None
    principals = row.get("principals")
    return {
        "serial": serial,
        "cert_type": str(row.get("cert_type") or ""),
        "user_id": row.get("user_id"),
        "key_id": str(row.get("key_id") or ""),
        "principals": (
            [str(principal) for principal in principals]
            if isinstance(principals, Sequence) and not isinstance(principals, str) else []
        ),
        "issued_at": row.get("issued_at"),
        "valid_before": row.get("valid_before"),
        "revoked_at": row.get("revoked_at"),
        "state": _state(row, now),
    }


def is_revocable(entry: Mapping[str, Any]) -> bool:
    """Whether revoking *entry* still changes anything.

    Host certificates are refreshed, not revoked, and an expired or revoked
    certificate already opens nothing.
    """
    return entry.get("cert_type") == "user" and entry.get("state") == ACTIVE


def member_names(team: Mapping[str, Any]) -> dict[str, str]:
    """Each accepted member's user id mapped to their email (or name), from ``GET /teams/{slug}``."""
    names: dict[str, str] = {}
    for member in team.get("members") or ():
        if not isinstance(member, Mapping):
            continue
        user = member.get("user") if isinstance(member.get("user"), Mapping) else {}
        user_id = user.get("id", member.get("user_id"))
        label = user.get("email") or user.get("name")
        if user_id is not None and label:
            names[str(user_id)] = str(label)
    return names


def server_names(servers: Sequence[Any]) -> dict[str, str]:
    """Each shared server's id mapped to its name, from ``GET /teams/{slug}/servers``."""
    names: dict[str, str] = {}
    for server in servers:
        if not isinstance(server, Mapping):
            continue
        server_id, name = server.get("id"), server.get("name")
        if server_id not in (None, "") and name:
            names[str(server_id)] = str(name)
    return names


def login_labels(principals: Sequence[str], servers: Mapping[str, str]) -> list[str]:
    """A user certificate's *principals* as ``<login> on <server>``.

    A principal in another format is kept as it is.
    """
    labels = []
    for principal in principals:
        match = _TEAM_PRINCIPAL.match(principal)
        if match is None:
            labels.append(principal)
            continue
        server_id, login = match.groups()
        labels.append(f"{login} on {servers.get(server_id) or f'server {server_id}'}")
    return labels


def certificate_line(entry: Mapping[str, Any]) -> str:
    """*entry* on one line: serial, holder, logins, expiry and, unless active, its state."""
    if entry.get("cert_type") == "host":
        names = ", ".join(terminal_safe(p) for p in entry.get("principals") or ()) or "none"
        parts = [f"#{entry.get('serial')}", "server certificate", f"host names: {names}"]
    else:
        logins = entry.get("logins") or entry.get("principals") or ()
        shown = ", ".join(terminal_safe(login) for login in logins) or "none"
        parts = [f"#{entry.get('serial')}", holder_label(entry), f"logins: {shown}"]
    parts.append(f"valid until {when_label(entry.get('valid_before'))}")
    state = entry.get("state")
    if state == REVOKED:
        parts.append(f"revoked {when_label(entry.get('revoked_at'))}")
    elif state == EXPIRED:
        parts.append("expired")
    return "  ".join(parts)


def holder_label(entry: Mapping[str, Any]) -> str:
    """Who holds *entry*'s certificate: the member, else the best identifier it carries."""
    if entry.get("member"):
        return terminal_safe(entry["member"])
    if entry.get("user_id") is not None:
        return f"member {terminal_safe(entry['user_id'])}"
    return terminal_safe(entry.get("key_id") or "unknown holder")


def _state(row: Mapping[str, Any], now: datetime) -> str:
    if row.get("revoked_at"):
        return REVOKED
    valid_before = _parse(row.get("valid_before"))
    if valid_before is not None and valid_before <= now:
        return EXPIRED
    return ACTIVE


def _parse(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def when_label(value: object) -> str:
    """An issued-log timestamp as ``YYYY-MM-DD HH:MM UTC``; other text is kept."""
    parsed = _parse(value)
    if parsed is None:
        return terminal_safe(value) if value else "unknown"
    return parsed.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
