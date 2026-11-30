"""Fixtures for the journeys of the readers of memory a team shares.

The account belongs to the team Ops, which lists two servers: the team's copy
of the account's own ``app-1`` (the same server under the team's name) and
``db-1``, which only the team has. A teammate shared memory for both with the
account (probed modules and, for ``app-1``, a finding), sealed to the
account's Memory Sync key.

Nothing here carries a real name: the team, the servers, the addresses and
the markers are neutral fixtures.
"""

from __future__ import annotations

import json
from typing import Any, Mapping, Optional

from e2e.harness import fleet
from e2e.harness.vault_custody import seed_incoming_share

SLUG = "ops"
TEAM_NAME = "Ops"
TEAM = {"id": "team-ops", "slug": SLUG, "name": TEAM_NAME, "role": "member", "member_count": 2}
TEAMMATE_ID = 7001  # not the account's own id

# The team's name for the account's own app-1 (same recorded instance id).
APP_1_TWIN = {
    "id": "srv-2", "name": "app-1-team", "hostname": "app-1.example.com", "port": 22,
    "instance_id": fleet.APP_1.instance_id, "status": "active",
}
# A server only the team has: the account's own fleet does not list it.
DB_1 = {
    "id": "srv-9", "name": "db-1", "hostname": "db-1.example.com", "port": 22,
    "login_user": "deploy", "username": "deploy", "instance_id": "i-teammate-db-1", "status": "active",
}
DB_1_REFERENCE = f"{SLUG}/db-1"

APP_1_MARKER = "teammate-app-marker-3c7a"
DB_1_MARKER = "teammate-db-marker-8d21"
FINDING_ID = "team-finding-1"
FINDING_TITLE = "Nightly export fills the data disk"
FINDING_BODY = "The export job keeps three copies; prune two (verified by a teammate)."
SECTION_MARKER = "TEAM-SHARED DATA"

#: The teammates' names as the service gives them (``shared_by``), and the
#: labels their notes and findings carry: the person and the team.
TEAMMATE_NAME = "Teammate"
OPS_LABEL = f"{TEAMMATE_NAME} ({TEAM_NAME})"

#: Routes whose writes would mean a reader enrolled, uploaded or changed memory or a team.
_GUARDED_PREFIXES = ("/api/v1/memory", "/api/v1/teams", "/api/v1/keys")


#: A second team that shares the account's own app-1 too (notes and a finding).
SECOND_SLUG = "infra"
SECOND_TEAM_NAME = "Infra"
SECOND_TEAM = {
    "id": "team-infra", "slug": SECOND_SLUG, "name": SECOND_TEAM_NAME, "role": "member",
    "member_count": 2,
}
SECOND_TEAMMATE_ID = 7002
APP_1_SECOND_TWIN = {**APP_1_TWIN, "id": "srv-3", "name": "app-1-infra"}

OPS_NOTES_MARKER = "ops-notes-marker-61e2"
INFRA_NOTES_MARKER = "infra-notes-marker-0f4b"
INFRA_FINDING_TITLE = "Swap is disabled on purpose"
INFRA_LABEL = f"Teammate ({SECOND_TEAM_NAME})"


def share_teams(fake_cloud: Any, *, listed: bool = True, second_team: bool = False) -> None:
    """The account belongs to Ops, which lists the two shared servers.

    With ``listed=False`` the team lists no shared server at all: memory is
    shared by grants only. With ``second_team`` the account also belongs to
    Infra, which lists its own copy of the account's app-1.
    """
    fake_cloud.configure(plan="teams", mcp_connections=0)
    servers = [dict(APP_1_TWIN), dict(DB_1)] if listed else []
    teams = [TEAM]
    shared = {SLUG: servers}
    if second_team:
        teams.append(SECOND_TEAM)
        shared[SECOND_SLUG] = [dict(APP_1_SECOND_TWIN)]
    fake_cloud.account.configure(teams=teams, shared_servers=shared)


def seed_team_notes(fake_cloud: Any) -> None:
    """Ops and Infra each share notes of app-1, and Infra one finding of its own.

    The account's Memory Sync key must be enrolled, and :func:`seed_team_memory`
    must have run (it adds the account to Ops).
    """
    account = fake_cloud.entitlements()["user_id"]
    key = fake_cloud.memory.enrolled_key()
    fake_cloud.memory.add_team_member(SECOND_SLUG, account, key["public_key"])
    seed_incoming_share(
        fake_cloud, team_slug=SLUG, from_user_id=TEAMMATE_ID, instance_id=fleet.APP_1.instance_id,
        module="annotations", observed={},
        payload={"content": f"<!-- primer -->\nOps runbook {OPS_NOTES_MARKER}"},
    )
    infra = seed_incoming_share(
        fake_cloud, team_slug=SECOND_SLUG, from_user_id=SECOND_TEAMMATE_ID,
        instance_id=fleet.APP_1.instance_id, module="annotations", observed={},
        payload={"content": f"Infra runbook {INFRA_NOTES_MARKER}"},
    )["teammate_public_key"]
    seed_incoming_share(
        fake_cloud, team_slug=SECOND_SLUG, from_user_id=SECOND_TEAMMATE_ID,
        instance_id=fleet.APP_1.instance_id, module="findings", observed={},
        teammate_public_key_b64=infra,
        payload={"findings": [{
            "id": "team-finding-infra", "title": INFRA_FINDING_TITLE, "body": "verified",
            "confidence": 0.9, "tags": ["memory"], "source": "teammate",
            "created_at": "2026-10-02T00:00:00+00:00",
        }]},
    )


def seed_team_memory(
    fake_cloud: Any,
    *,
    app_1_observed: Optional[Mapping[str, Any]] = None,
    findings: Optional[list[dict[str, Any]]] = None,
    with_db: bool = True,
) -> None:
    """A teammate's shared memory for both servers (the account's key must be enrolled).

    ``with_db=False`` shares only the account's own ``app-1``.
    """
    key = fake_cloud.memory.enrolled_key()
    fake_cloud.memory.add_team_member(SLUG, fake_cloud.entitlements()["user_id"], key["public_key"])
    teammate = seed_incoming_share(
        fake_cloud, team_slug=SLUG, from_user_id=TEAMMATE_ID, instance_id=fleet.APP_1.instance_id,
        module="os", observed=dict(app_1_observed or {"distro": APP_1_MARKER}),
    )["teammate_public_key"]
    if findings is None:
        findings = [{
            "id": FINDING_ID, "title": FINDING_TITLE, "body": FINDING_BODY, "confidence": 0.9,
            "tags": ["disk"], "source": "teammate", "created_at": "2026-10-01T00:00:00+00:00",
        }]
    seed_incoming_share(
        fake_cloud, team_slug=SLUG, from_user_id=TEAMMATE_ID, instance_id=fleet.APP_1.instance_id,
        module="findings", observed={}, teammate_public_key_b64=teammate, payload={"findings": findings},
    )
    if with_db:
        seed_incoming_share(
            fake_cloud, team_slug=SLUG, from_user_id=TEAMMATE_ID, instance_id=DB_1["instance_id"],
            module="os", observed={"distro": DB_1_MARKER}, teammate_public_key_b64=teammate,
        )


async def vault_account_with_team_memory(
    *, tui: Any, fake_cloud: Any, journey: Any, servonaut_cmd: list[str], signed_in_home: Any,
    grants_only: bool = False, second_team: bool = False, **config: Any,
) -> Any:
    """A signed-in home with Memory Sync set up in the vault, and the team's memory shared with it.

    With *grants_only* the team lists no shared server and shares memory of
    the account's own ``app-1`` by grant alone.

    Memory Sync is unlocked afterwards by the vault's device key alone, which
    is how a child process (MCP server, CLI) reads the share without a
    passphrase. Returns the sandbox.
    """
    from e2e.harness.vault_custody import setup_vault
    from e2e.journeys.custody.wi12b_support import set_up_in_vault

    share_teams(fake_cloud, listed=not grants_only, second_team=second_team)
    signed_in_home(**config)
    setup_vault(journey, journey.ctx.sandbox, servonaut_cmd)
    async with tui() as t:
        await set_up_in_vault(t)
    assert fake_cloud.memory.enrolled_key()["custody"] == "vault"
    seed_team_memory(fake_cloud, with_db=not grants_only)
    if second_team:
        seed_team_notes(fake_cloud)
    return journey.ctx.sandbox


def guarded_writes_since(fake_cloud: Any, mark: int) -> list[str]:
    """Non-GET requests to memory, team or key routes after position *mark* of the request log."""
    return [
        f"{entry['method']} {entry['path']}"
        for entry in fake_cloud.requests()[mark:]
        if entry["method"] != "GET" and entry["path"].startswith(_GUARDED_PREFIXES)
    ]


def gets_since(fake_cloud: Any, mark: int, prefix: str) -> list[str]:
    """GET paths starting with *prefix* after position *mark* of the request log."""
    return [
        entry["path"] for entry in fake_cloud.requests()[mark:]
        if entry["method"] == "GET" and entry["path"].startswith(prefix)
    ]


def parse_json(text: str) -> Any:
    return json.loads(text)
