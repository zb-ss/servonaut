"""Journey: the standalone MCP server uploads the findings an agent saves.

Memory Sync is set up in the vault, so the MCP server (a child process with
the vault's device key and no passphrase) can unlock it by itself.

* Without the device key Memory Sync stays locked there: ``remember_server_finding``
  saves the finding on this computer, says so on its ``sync:`` line, uploads
  nothing and never asks for anything.
* With the device key, the next saved finding is uploaded at once together
  with the one saved while locked (one findings envelope), the ``sync:`` line
  says so and nothing is left waiting.
"""

from __future__ import annotations

import json

import pytest

from e2e.harness import fleet
from e2e.harness.memory_seed import seed_memory
from e2e.harness.team_shared_readers import vault_account_with_team_memory
from e2e.journeys.custody.conftest import custody_device, signed_in_home  # noqa: F401  (fixtures)

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio, pytest.mark.xdist_group("custody-mcp")]

SYNC_PATH = "/api/v1/memory/sync"


def _outbox(home) -> dict:
    path = home / ".servonaut" / "memory" / "findings_outbox.json"
    return json.loads(path.read_text())["servers"] if path.exists() else {}


def _sync_line(answer: str) -> str:
    return next(line for line in answer.splitlines() if line.startswith("sync:"))


def _uploads(fake_cloud, mark: int) -> list:
    return [e for e in fake_cloud.requests()[mark:] if e["method"] == "POST" and e["path"] == SYNC_PATH]


async def _remember(mcp, sandbox, title: str) -> str:
    async with mcp(sandbox) as session:
        return await session.call("remember_server_finding", {
            "instance_id": fleet.APP_1.name, "title": title, "body": "verified in this session",
        })


async def test_a_finding_saved_while_locked_is_uploaded_with_the_next_one(
    tui, mcp, fake_cloud, journey, servonaut_cmd, custody_device, signed_in_home,
):
    sandbox = await vault_account_with_team_memory(
        tui=tui, fake_cloud=fake_cloud, journey=journey, servonaut_cmd=servonaut_cmd,
        signed_in_home=signed_in_home,
    )
    seed_memory(sandbox.home, fleet.APP_1, {"services": {"nginx": "own"}})
    device_key = journey.env_overrides.pop("SERVONAUT_VAULT_DEVICE_KEY")
    mark = len(fake_cloud.requests())

    locked = await _remember(mcp, sandbox, "Backups run at 02:00")

    assert locked.startswith("finding_id:"), locked
    line = _sync_line(locked)
    assert "Saved on this computer only for now" in line and "vault" in line, line
    assert _uploads(fake_cloud, mark) == []
    assert list(_outbox(sandbox.home)) != []  # waiting for the next unlocked run

    journey.env_overrides["SERVONAUT_VAULT_DEVICE_KEY"] = device_key
    before = fake_cloud.memory.envelopes(module="findings")
    uploaded = await _remember(mcp, sandbox, "Cron mails go to a dead address")

    assert _sync_line(uploaded).startswith("sync: uploaded to Memory Sync"), uploaded
    # One findings envelope: both findings, the one saved while locked included.
    after = fake_cloud.memory.envelopes(module="findings")
    assert len(after) == len(before) + 1, after
    assert _outbox(sandbox.home) == {}


async def test_two_mcp_servers_saving_at_once_both_upload_and_leave_nothing_waiting(
    tui, mcp, fake_cloud, journey, servonaut_cmd, custody_device, signed_in_home,
):
    import asyncio

    sandbox = await vault_account_with_team_memory(
        tui=tui, fake_cloud=fake_cloud, journey=journey, servonaut_cmd=servonaut_cmd,
        signed_in_home=signed_in_home,
    )
    seed_memory(sandbox.home, fleet.APP_1, {"services": {"nginx": "own"}})
    before = len(fake_cloud.memory.envelopes(module="findings"))

    first, second = await asyncio.gather(
        _remember(mcp, sandbox, "Backups run at 02:00"),
        _remember(mcp, sandbox, "Cron mails go to a dead address"),
    )

    assert _sync_line(first).startswith("sync: uploaded to Memory Sync"), first
    assert _sync_line(second).startswith("sync: uploaded to Memory Sync"), second
    assert len(fake_cloud.memory.envelopes(module="findings")) > before
    assert _outbox(sandbox.home) == {}
