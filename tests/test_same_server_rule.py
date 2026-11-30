"""One "same server" rule for team-shared memory: the one the server list uses.

A team's server is the user's own when the team recorded the server's id,
or when both rows have the same address and port, also a private address or
a local name. Every reader of team-shared memory uses that rule, so a
team's memory of such a server shows on the user's own server, and a note
or finding given for the team's row lands on the user's own record.
"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any, Dict
from unittest.mock import AsyncMock, MagicMock

import pytest

from servonaut.services.memory.shared_view import SharedMemoryReader

from servonaut.services.memory.shared_lookup import SharedMemoryLookup, SharedState
from servonaut.services.memory.shared_view import SharedMemory, share_candidates

NEW = "2026-10-20T08:00:00+00:00"
TEAM_MARKER = "team-distro-marker-41c9"

ADDRESSES = ["10.0.0.5", "db.local"]


def _own(address: str) -> Dict[str, Any]:
    return {"id": "custom-db-own", "name": "db-own", "provider": "custom", "is_custom": True,
            "public_ip": address, "port": 22, "username": "deploy"}


def _team_row(address: str) -> Dict[str, Any]:
    return {"id": "share-7", "name": "db-team", "provider": "Team Ops", "is_shared": True,
            "team_slug": "ops", "team_name": "Ops", "instance_id": "i-teammate-db",
            "public_ip": address, "port": 22, "state": "shared"}


def _team_copy() -> SharedMemory:
    return SharedMemory("ops", "Ops", {
        "os": {"observed": {"distro": TEAM_MARKER}, "declared": {}, "probed_at": NEW},
    })


def _reader():
    reader = MagicMock(spec=SharedMemoryReader)
    reader.is_unlocked.return_value = True
    reader.cache_seconds.return_value = 60.0
    reader.can_list.return_value = False
    reader.cached_listings.return_value = {}
    reader.read = AsyncMock(return_value=_team_copy())
    return reader


def run(coro):
    return asyncio.run(coro)


# ---------------------------------------------------------------------------
# (A) team memory reaches the own server matched by a private address or local name
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("address", ADDRESSES)
def test_the_memory_screen_finds_the_team_copy(address):
    found = share_candidates(_own(address), [_team_row(address)])
    assert [(c.team_slug, c.instance_id) for c in found] == [("ops", "i-teammate-db")]


@pytest.mark.parametrize("address", ADDRESSES)
def test_the_chat_lookup_reads_the_team_copy(address):
    reader = _reader()
    lookup = SharedMemoryLookup(
        lambda: reader, AsyncMock(return_value=[_team_row(address)]), lambda: None,
        lambda i, n: False, lambda: (2.0, 2.0),
    )
    found = run(lookup.for_server(_own(address)))
    assert found.state is SharedState.AVAILABLE
    assert found.shared.modules["os"]["observed"]["distro"] == TEAM_MARKER


@pytest.mark.parametrize("address", ADDRESSES)
def test_the_chat_context_carries_the_team_copy(address):
    from servonaut.config.schema import MemoryConfig
    from servonaut.services.ai_memory_injector import InstanceScope, build_memory_context

    reader = _reader()
    lookup = SharedMemoryLookup(
        lambda: reader, AsyncMock(return_value=[_team_row(address)]), lambda: None,
        lambda i, n: False, lambda: (2.0, 2.0),
    )
    found = run(lookup.for_server(_own(address)))
    memory = MagicMock()
    memory.get_all_modules.return_value = {}
    memory.read_annotations.return_value = ""
    memory.list_findings.return_value = []
    body, _t = build_memory_context(
        instances=[InstanceScope("custom-db-own", "db-own", "custom")], prompt="",
        memory_service=memory, config_memory=MemoryConfig(),
        shared={"custom-db-own": found.shared},
    )
    assert TEAM_MARKER in body


@pytest.mark.parametrize("address", ADDRESSES)
def test_mcp_get_server_memory_of_the_own_server_has_the_team_copy(address):
    from tests.test_memory_mcp_tools import _make_memory_service, _make_tools

    service = _make_memory_service(get_all_modules_return={})
    service.read_annotations = MagicMock(return_value="")
    service.list_findings = MagicMock(return_value=[])
    tools = _make_tools(memory_service=service, instance_to_find=_own(address))
    tools._shared_memory_reader = _reader()
    tools._shared_server_rows = AsyncMock(return_value=[_team_row(address)])
    tools._memory_target = AsyncMock(side_effect=lambda row: row)
    out = run(tools.get_server_memory("db-own", format="full"))
    assert TEAM_MARKER in out


# ---------------------------------------------------------------------------
# (B) a finding given for the team's row lands on the own record
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("address", ADDRESSES)
def test_a_finding_for_the_team_row_is_found_on_the_own_server(tmp_path: Path, address):
    from servonaut.config.schema import MemoryConfig
    from servonaut.services.memory.redaction import noop_redactor
    from servonaut.services.memory.service import MemoryService
    from servonaut.services.memory.store import MemoryStore
    from tests.test_memory_mcp_tools import _make_tools

    own, team = _own(address), _team_row(address)
    memory = MemoryService(store=MemoryStore(root=tmp_path, redactor=noop_redactor),
                           config=MemoryConfig(), probers=[])
    memory.enqueue_findings_for = MagicMock()
    tools = _make_tools(memory_service=memory, instance_to_find=None)
    tools._shared_server_rows = AsyncMock(return_value=[dict(team)])
    tools._directory = MagicMock(all_instances=AsyncMock(return_value=[dict(own)]))
    tools._merge_team_copies = AsyncMock()

    async def lookup_instance(_tool, _args, reference, **_kw):
        return {"ops/db-team": dict(team), "db-own": dict(own)}.get(reference), None

    tools._lookup_instance = lookup_instance
    tools._shared_memory_reader = None

    saved = run(tools.remember_server_finding(
        "ops/db-team", title="Backups run at 02:00", body="seen in cron",
    ))
    assert saved.startswith("finding_id:")

    recalled = json.loads(run(tools.recall_server_findings("db-own")))
    assert [f["title"] for f in recalled["findings"]] == ["Backups run at 02:00"]

    listing = json.loads(run(tools.list_server_memories()))
    assert [e["instance_id"] for e in listing] == ["custom-db-own"]

