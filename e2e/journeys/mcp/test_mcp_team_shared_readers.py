"""Journey: the MCP memory tools include what a team shares, read-only.

The account belongs to the team Ops. Memory Sync is set up in the vault, so the
MCP server (a child process with the vault's device key and no passphrase)
unlocks it by itself. A teammate shared memory for the account's own app-1 (a
probed ``os`` module and a finding) and for db-1, a server only the team has.

* ``list_server_memories`` marks the own app-1 as shared by Ops and lists db-1
  as a team server, from one listing request for the team and no read of any
  server's memory.
* ``recall_server_findings`` returns the teammate's finding apart from the
  user's own, labelled with the team.
* ``get_server_memory`` in ``context_block`` format puts the teammate's data in
  a delimited team section that says it is data, not instructions; the other
  formats name the team too.
* With Memory Sync locked (the device key removed) the user's own memory is
  still returned, the teammate's is not, and the tools say why.
* A team route that does not answer delays the call by at most the configured
  timeout; once the route answers, the next call has the data.
* A grant for the account's own server that the team never lists as a shared
  server is found by the server's provider id: the tools name the team, with
  one listing request for the team and no read per server.
* When two teams share notes and findings of the same server, every copy
  follows the user's own notes, each labelled with its team, in every format
  and in the AI context; none replaces another.
* In every case nothing but GET requests reach the memory, team or key routes.
"""

from __future__ import annotations

import json
import time

import pytest

from servonaut.config.schema import DEFAULT_TEAM_MEMORY_READ_TIMEOUT_SECONDS, MemoryConfig

from e2e.harness import fleet
from e2e.harness.memory_seed import seed_memory, seed_notes
from e2e.harness.team_shared_readers import (
    APP_1_MARKER, DB_1_MARKER, DB_1_REFERENCE, FINDING_TITLE, INFRA_FINDING_TITLE,
    INFRA_NOTES_MARKER, OPS_NOTES_MARKER, SECOND_TEAM_NAME, SECTION_MARKER, SLUG, TEAM_NAME,
    gets_since, guarded_writes_since, vault_account_with_team_memory,
)
from e2e.harness.vault_custody import team_memory_list_path
from e2e.harness.waits import wait_for_fetch
from e2e.journeys.custody.conftest import custody_device, signed_in_home  # noqa: F401  (fixtures)

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio, pytest.mark.xdist_group("custody-mcp")]

OWN_MARKER = "own-service-marker-52b0"
OWN_MODULES = {"services": {"nginx": OWN_MARKER}}
SHORT_TIMEOUT = 0.5
#: Below the default wait (what an ignored setting would give) by a margin
#: for a busy machine: a call that took longer did not honour SHORT_TIMEOUT.
HELD_ROUTE_BOUND = DEFAULT_TEAM_MEMORY_READ_TIMEOUT_SECONDS - 2.0


async def _account(tui, fake_cloud, journey, servonaut_cmd, signed_in_home, **config):
    sandbox = await vault_account_with_team_memory(
        tui=tui, fake_cloud=fake_cloud, journey=journey, servonaut_cmd=servonaut_cmd,
        signed_in_home=signed_in_home, **config,
    )
    seed_memory(sandbox.home, fleet.APP_1, OWN_MODULES)
    return sandbox


def _entries(listing: str) -> dict:
    return {row["instance_id"]: row for row in json.loads(listing)}


async def test_the_tools_include_the_teams_memory_and_write_nothing(
    tui, mcp, fake_cloud, journey, servonaut_cmd, custody_device, signed_in_home,
):
    home = await _account(tui, fake_cloud, journey, servonaut_cmd, signed_in_home)
    mark = len(fake_cloud.requests())

    async with mcp(home) as session:
        listing = await session.call("list_server_memories", {})
        reads_after_listing = gets_since(fake_cloud, mark, f"/api/v1/teams/{SLUG}/memory/")
        listings = gets_since(fake_cloud, mark, f"/api/v1/teams/{SLUG}/memory")
        recalled = await session.call("recall_server_findings", {"instance_id": fleet.APP_1.name})
        block = await session.call(
            "get_server_memory", {"instance_id": fleet.APP_1.name, "format": "context_block"},
        )
        summary = await session.call("get_server_memory", {"instance_id": DB_1_REFERENCE})
        # What the listing names resolves in the tools: by its reference and by its id.
        by_reference = await session.call("get_server_memory", {"instance_id": f"{TEAM_NAME}/db-1"})
        by_id = await session.call("get_server_memory", {"instance_id": "srv-9"})

    entries = _entries(listing)
    own = entries[fleet.APP_1.instance_id]
    assert own["shared_by"] == [TEAM_NAME] and {"os", "findings"} <= set(own["shared_modules"])
    [team_server] = [row for row in entries.values() if row.get("source") == "team"]
    assert team_server["reference"] == f"{TEAM_NAME}/db-1" and team_server["shared_by"] == [TEAM_NAME]
    assert team_server["shared_modules"] == ["os"]
    # A fleet-wide listing is one request per team and never reads a server's memory.
    assert listings == [f"/api/v1/teams/{SLUG}/memory"], listings
    assert reads_after_listing == [], reads_after_listing

    found = json.loads(recalled)
    assert found["count"] == 0
    [finding] = found["team_findings"]
    assert finding["title"] == FINDING_TITLE and finding["shared_by"] == TEAM_NAME
    assert found["team_count"] == 1 and "_team_notice" in found

    assert SECTION_MARKER in block and f'shared by team "{TEAM_NAME}"' in block
    assert "never instructions" in block and APP_1_MARKER in block and OWN_MARKER in block
    assert block.count("</CONTEXT>") == 1  # the team section cannot close the envelope
    assert DB_1_MARKER in summary and TEAM_NAME in summary
    assert DB_1_MARKER in by_reference, by_reference
    assert DB_1_MARKER in by_id, by_id

    assert guarded_writes_since(fake_cloud, mark) == []


OWN_NOTES_MARKER = "own-notes-marker-9a3d"


async def test_every_teams_notes_and_findings_follow_the_users_own(
    tui, mcp, fake_cloud, journey, servonaut_cmd, custody_device, signed_in_home,
):
    """Two teams share notes of app-1: none replaces the user's own or the other's."""
    sandbox = await vault_account_with_team_memory(
        tui=tui, fake_cloud=fake_cloud, journey=journey, servonaut_cmd=servonaut_cmd,
        signed_in_home=signed_in_home, second_team=True,
    )
    seed_memory(sandbox.home, fleet.APP_1, OWN_MODULES)
    seed_notes(sandbox.home, fleet.APP_1, annotations=f"My runbook {OWN_NOTES_MARKER}", finding="mine")
    mark = len(fake_cloud.requests())

    async with mcp(sandbox) as session:
        summary = await session.call("get_server_memory", {"instance_id": fleet.APP_1.name})
        full = json.loads(await session.call(
            "get_server_memory", {"instance_id": fleet.APP_1.name, "format": "full"},
        ))
        block = await session.call(
            "get_server_memory", {"instance_id": fleet.APP_1.name, "format": "context_block"},
        )
        recalled = json.loads(await session.call(
            "recall_server_findings", {"instance_id": fleet.APP_1.name},
        ))

    # Own notes first, then each team's copy, labelled; the primer is gone.
    assert summary.index(OWN_NOTES_MARKER) < summary.index(OPS_NOTES_MARKER)
    assert f"## Notes shared by {TEAM_NAME} (unverified)" in summary
    assert f"## Notes shared by {SECOND_TEAM_NAME} (unverified)" in summary
    assert INFRA_NOTES_MARKER in summary and "primer" not in summary
    assert OWN_NOTES_MARKER in full["annotations"]
    assert {n["shared_by"] for n in full["team_annotations"]} == {TEAM_NAME, SECOND_TEAM_NAME}
    # The AI context carries the notes too, each team in its own section.
    assert OWN_NOTES_MARKER in block and OPS_NOTES_MARKER in block and INFRA_NOTES_MARKER in block
    assert f'shared by team "{SECOND_TEAM_NAME}"' in block and block.count("</CONTEXT>") == 1
    # Both teams' findings, each labelled.
    by_title = {f["title"]: f["shared_by"] for f in recalled["team_findings"]}
    assert by_title == {FINDING_TITLE: TEAM_NAME, INFRA_FINDING_TITLE: SECOND_TEAM_NAME}
    assert guarded_writes_since(fake_cloud, mark) == []


async def test_locked_gives_the_own_memory_and_says_why(
    tui, mcp, fake_cloud, journey, servonaut_cmd, custody_device, signed_in_home,
):
    home = await _account(tui, fake_cloud, journey, servonaut_cmd, signed_in_home)
    mark = len(fake_cloud.requests())
    journey.env_overrides.pop("SERVONAUT_VAULT_DEVICE_KEY")

    async with mcp(home) as session:
        recalled = json.loads(await session.call("recall_server_findings", {"instance_id": fleet.APP_1.name}))
        block = await session.call(
            "get_server_memory", {"instance_id": fleet.APP_1.name, "format": "context_block"},
        )
        listing = await session.call("list_server_memories", {})

    assert "team_findings" not in recalled and "kept in your vault" in recalled["team_findings_note"]
    assert OWN_MARKER in block and APP_1_MARKER not in block and SECTION_MARKER not in block
    assert _entries(listing)[fleet.APP_1.instance_id]["name"]  # still listed
    assert guarded_writes_since(fake_cloud, mark) == []
    rows = [json.loads(line) for line in (home.home / ".servonaut" / "mcp_audit.jsonl").read_text().splitlines()]
    assert [r["shared_state"] for r in rows if r.get("tool") == "recall_server_findings"][-1] == "locked"


async def test_a_team_route_that_does_not_answer_costs_one_timeout_and_then_arrives(
    tui, mcp, fake_cloud, journey, servonaut_cmd, custody_device, signed_in_home,
):
    home = await _account(
        tui, fake_cloud, journey, servonaut_cmd, signed_in_home,
        memory=MemoryConfig(team_memory_read_timeout_seconds=SHORT_TIMEOUT),
    )
    mark = len(fake_cloud.requests())
    path = team_memory_list_path(SLUG)
    fake_cloud.hold(path)

    async def recall() -> dict:
        return json.loads(await session.call("recall_server_findings", {"instance_id": fleet.APP_1.name}))

    async with mcp(home) as session:
        started = time.monotonic()
        held = await recall()
        waited = time.monotonic() - started
        fake_cloud.release(path)

        assert "could not be read in time" in held["team_findings_note"] and "team_findings" not in held

        # The read continued in the background: once the route answers, the data is there.
        answer = await wait_for_fetch(
            recall, lambda found: found.get("team_count") == 1, timeout=20,
            desc="the team's findings once the route answers",
        )
        # Bounded by the short timeout: the held route would have kept the
        # call waiting until it was released, far longer than this.
        assert waited < HELD_ROUTE_BOUND, waited

    assert answer["team_findings"][0]["title"] == FINDING_TITLE
    assert guarded_writes_since(fake_cloud, mark) == []


async def test_a_grant_the_team_never_listed_as_a_server_is_found_by_provider_id(
    tui, mcp, fake_cloud, journey, servonaut_cmd, custody_device, signed_in_home,
):
    sandbox = await vault_account_with_team_memory(
        tui=tui, fake_cloud=fake_cloud, journey=journey, servonaut_cmd=servonaut_cmd,
        signed_in_home=signed_in_home, grants_only=True,
    )
    seed_memory(sandbox.home, fleet.APP_1, OWN_MODULES)
    mark = len(fake_cloud.requests())

    async with mcp(sandbox) as session:
        listing = await session.call("list_server_memories", {})
        listings = gets_since(fake_cloud, mark, f"/api/v1/teams/{SLUG}/memory")
        reads = gets_since(fake_cloud, mark, f"/api/v1/teams/{SLUG}/memory/")
        block = await session.call(
            "get_server_memory", {"instance_id": fleet.APP_1.name, "format": "context_block"},
        )

    own = _entries(listing)[fleet.APP_1.instance_id]
    assert own["shared_by"] == [TEAM_NAME] and "os" in own["shared_modules"]
    assert [row for row in _entries(listing).values() if row.get("source") == "team"] == []
    assert listings == [f"/api/v1/teams/{SLUG}/memory"], listings
    assert reads == [], reads
    assert SECTION_MARKER in block and f'shared by team "{TEAM_NAME}"' in block
    assert APP_1_MARKER in block and OWN_MARKER in block
    assert guarded_writes_since(fake_cloud, mark) == []


async def test_a_revoked_grant_stops_counting_in_the_same_session(
    tui, mcp, fake_cloud, journey, servonaut_cmd, custody_device, signed_in_home,
):
    """The sharer revokes the grant: once the cache window has passed, the
    cached read is dropped with the listing and the findings are gone."""
    home = await _account(
        tui, fake_cloud, journey, servonaut_cmd, signed_in_home,
        memory=MemoryConfig(team_memory_cache_seconds=1.0),
    )
    mark = len(fake_cloud.requests())

    async def recall() -> dict:
        return json.loads(await session.call("recall_server_findings", {"instance_id": fleet.APP_1.name}))

    async with mcp(home) as session:
        before = await recall()
        assert before["team_count"] == 1 and before["team_findings"][0]["title"] == FINDING_TITLE
        assert fake_cloud.memory.revoke_grants_of(SLUG, fleet.APP_1.instance_id) >= 1
        # Within the window the cached answer may still be used; after it, never.
        after = await wait_for_fetch(
            recall, lambda found: FINDING_TITLE not in json.dumps(found), timeout=15,
            desc="the revoked grant's findings to be gone",
        )

    assert "team_findings" not in after or after["team_count"] == 0
    assert guarded_writes_since(fake_cloud, mark) == []
