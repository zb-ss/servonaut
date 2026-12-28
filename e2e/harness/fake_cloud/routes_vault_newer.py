"""A vault in the newer format, as the service answers an app that does not read it.

Only what such an app is sent: the reduced vault object, the list row and the
426. A test turns a vault with :meth:`VaultCloud.set_newer_format`; nothing of
the newer format itself is here.
"""
from __future__ import annotations

from typing import Any, Optional

from aiohttp import web

from e2e.harness.fake_cloud.routes_version_policy import _latest_versions
from e2e.harness.fake_cloud.state import ScenarioStore
from servonaut.services.version_policy import parse_client_signal

#: Route handlers refused for an upgraded vault the caller may otherwise use.
_REFUSED = frozenset({
    "grants", "rotate", "recipient_approve", "escrow_create", "escrow_challenge", "escrow_recover",
    "item_list", "item_read", "item_put",
})
_MANAGER_ONLY = frozenset({"grants", "rotate", "recipient_approve", "escrow_create", "item_put"})
_OWNER_ONLY = frozenset({"escrow_challenge", "escrow_recover"})


def refusal(store: ScenarioStore, request: web.Request) -> web.Response:
    scenario = store.snapshot()
    version, channel, _kind = parse_client_signal(
        request.headers.get("X-Servonaut-Client"), request.headers.get("User-Agent"))
    latest = _latest_versions(scenario).get("stable")
    headers = {"Cache-Control": "no-store"}
    if latest:
        headers["Upgrade"] = f"servonaut/{latest}"
    return web.json_response({"error": {
        "code": "client_update_required", "message": "Update Servonaut to do this.",
        "details": {
            "client_version": version or None, "minimum_version": latest, "latest_version": latest,
            "channel": channel or "stable", "update_url": scenario.client_update_url,
            "reason": "vault_format_2", "required_vault_format": 2,
        },
    }}, status=426, headers=headers)


def gate(cloud: Any, store: ScenarioStore, request: web.Request, name: str, user_id: int) -> Optional[web.Response]:
    """The 426 for a request about a newer vault; None where the plain handler answers."""
    vault = cloud._vaults.get(request.match_info.get("vault_id"))
    if vault is None:
        slug = request.match_info.get("slug")
        if name not in {"personal_create", "team_create"}:
            return None
        exists = any(
            cloud._newer.get(vault_id) and (
                (row.get("team") or {}).get("slug") == slug if slug
                else row["kind"] == "personal" and row["owner_user_id"] == user_id)
            for vault_id, row in cloud._vaults.items())
        return refusal(store, request) if exists else None
    created = cloud._newer.get(vault["vault_id"])
    role = cloud._role(vault, user_id)
    if created is None or role is None or role == "viewer":
        return None
    if created:
        return refusal(store, request)
    if (name in _MANAGER_ONLY and role not in {"owner", "admin"}) or (name in _OWNER_ONLY and role != "owner"):
        return None
    return refusal(store, request) if name in _REFUSED else None


def reduce(cloud: Any, answer: dict[str, Any]) -> None:
    """The vault object of an upgraded vault: the chain so far, nothing to do, no grant to open."""
    secrets = any(item.get("type") == "secret" and not item.get("deleted_at")
                  for item in cloud._items.get(answer["vault_id"], {}).values())
    for version in answer["versions"]:
        version.setdefault("format", 1)
        version.setdefault("key_commitment", None)
    answer.update({
        "format": 2, "capabilities": [*(cloud._capabilities or []), "vault_format_2"], "access_recovery": None, "escrow": [], "format_upgrade": None,
        "permissions": {name: False for name in answer["permissions"]},
        "rotation": {**answer["rotation"], "required": False, "required_since": None, "reasons": [],
                     "vault_required": False},
        "my_grant": {"version": answer["current_version"], "update_required": True} if secrets else None,
    })
