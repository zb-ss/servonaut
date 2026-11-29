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
* In every case nothing but GET requests reach the memory, team or key routes.
"""

from __future__ import annotations

import asyncio
import json
import time

import pytest

from servonaut.config.schema import MemoryConfig

from e2e.harness import fleet
from e2e.harness.memory_seed import seed_memory
from e2e.harness.team_shared_readers import (
    APP_1_MARKER, DB_1_MARKER, DB_1_REFERENCE, FINDING_TITLE, SECTION_MARKER, SLUG, TEAM_NAME,
    gets_since, guarded_writes_since, vault_account_with_team_memory,
)
from e2e.harness.vault_custody import team_memory_list_path
from e2e.journeys.custody.conftest import custody_device, signed_in_home  # noqa: F401  (fixtures)

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio, pytest.mark.xdist_group("custody-mcp")]

OWN_MARKER = "own-service-marker-52b0"
OWN_MODULES = {"services": {"nginx": OWN_MARKER}}
SHORT_TIMEOUT = 0.5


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

    async with mcp(home) as session:
        started = time.monotonic()
        held = json.loads(await session.call("recall_server_findings", {"instance_id": fleet.APP_1.name}))
        waited = time.monotonic() - started
        fake_cloud.release(path)

        assert "could not be read in time" in held["team_findings_note"] and "team_findings" not in held
        assert waited < 15, waited  # bounded by the timeout, not by the held route

        # The read continued in the background: once the route answers, the data is there.
        deadline = time.monotonic() + 20
        while True:
            answer = json.loads(await session.call("recall_server_findings", {"instance_id": fleet.APP_1.name}))
            if answer.get("team_count") == 1:
                break
            assert time.monotonic() < deadline, answer
            await asyncio.sleep(0.2)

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
