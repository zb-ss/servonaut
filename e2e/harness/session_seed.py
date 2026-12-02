"""Seed a child home with a signed-in session and a relay-ready config.

:func:`seed_session` writes ``auth.json`` through the real ``AuthToken``
dataclass, holding the token pair FakeCloud currently accepts and the
entitlements it serves, so a journey can start signed in without running the
device flow; :func:`grant_dangerous_ai_tools` unlocks the dangerous AI tools
in it. :func:`seed_relay_config` points a home's relay at FakeCloud.
"""

from __future__ import annotations

import json
import time
from dataclasses import asdict
from pathlib import Path
from typing import Any, Optional


def auth_file(home: Path) -> Path:
    return home / ".servonaut" / "auth.json"


def seed_session(
    home: Path, fake_cloud: Any, *, expires_in: float = 3600.0, user_id: Optional[int] = None
) -> Path:
    """Sign *home* in with FakeCloud's current session; return ``auth.json``.

    As the added user *user_id* when given (``FakeCloud.add_user``).
    """
    from servonaut.services.auth_service import AuthToken

    access, refresh = fake_cloud.tokens() if user_id is None else fake_cloud.user_tokens(user_id)
    entitlements = fake_cloud.entitlements(user_id)
    now = time.time()
    token = AuthToken(
        access_token=access,
        refresh_token=refresh,
        expires_at=now + expires_in,
        plan=entitlements["plan"],
        email=entitlements.get("email", ""),
        entitlements=entitlements,
        entitlements_fetched_at=now,
        user_id=entitlements["user_id"],
    )
    path = auth_file(home)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(asdict(token), indent=2), encoding="utf-8")
    path.chmod(0o600)
    return path


def grant_dangerous_ai_tools(path: Path) -> None:
    """Give the session saved at *path* (``auth.json``) the dangerous AI tools.

    The team-admin entitlement goes in ``custom_limits``, where the service
    reports it. FakeCloud's entitlements leave the flag out, and a refresh
    keeps a flag the answer does not mention.
    """
    token = json.loads(path.read_text(encoding="utf-8"))
    token["entitlements"]["custom_limits"] = {"allow_dangerous_ai_tools": True}
    token["allow_dangerous_ai_tools"] = True
    path.write_text(json.dumps(token, indent=2), encoding="utf-8")


def read_session(home: Path) -> Optional[dict[str, Any]]:
    """The ``auth.json`` a home holds, or None when signed out."""
    path = auth_file(home)
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def seed_relay_config(
    seeder: Any, *, heartbeat_interval: Optional[int] = None,
    ai_tool_auto_approve: Optional[str] = None, **overrides: Any
) -> Any:
    """Save a config (through *seeder*, a ``HomeSeeder``) whose relay points at
    FakeCloud, optionally with a short heartbeat interval and a headless tier
    (``relay.ai_tool_auto_approve``; None keeps the default)."""
    relay_config = seeder.build_config().relay
    if heartbeat_interval is not None:
        relay_config.heartbeat_interval = heartbeat_interval
    if ai_tool_auto_approve is not None:
        relay_config.ai_tool_auto_approve = ai_tool_auto_approve
    return seeder.config(relay=relay_config, **overrides)
