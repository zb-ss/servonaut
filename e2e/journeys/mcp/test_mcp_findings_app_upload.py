"""Journey: a finding the MCP server could not upload goes up from the app.

Memory Sync is set up with a passphrase and not kept unlocked, so the
standalone MCP server cannot unlock it: ``remember_server_finding`` saves the
finding on this computer, says so on its ``sync:`` line and leaves it waiting.
It is uploaded when the user unlocks Memory Sync in the app and presses
"Sync all local memory"; nothing is left waiting afterwards.
"""

from __future__ import annotations

import json

import pytest

from e2e.harness import fleet
from e2e.harness.fake_cloud.routes_memory import SYNC_PATH
from e2e.harness.fake_cloud.wire import expected
from e2e.harness.memory_seed import seed_memory
from e2e.harness.memory_sync import open_memory_sync, sync_all, unlock, use_passphrase
from e2e.harness.session_seed import seed_session

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]

FIRST_RUN = expected("no secret store on file", "no keypair enrolled")
# The sync pulls the server's notes afterwards; there are none.
NO_NOTES_YET = ("GET", r"/api/v1/memory/[^/]+/annotations", 404)


def _outbox(home) -> dict:
    path = home / ".servonaut" / "memory" / "findings_outbox.json"
    return json.loads(path.read_text())["servers"] if path.exists() else {}


async def test_a_finding_saved_while_locked_is_uploaded_when_the_app_syncs(
    tui, mcp, seed, fake_cloud, journey, monkeypatch,
):
    fake_cloud.configure(mcp_connections=0)
    seed.config()
    seed.cache(fleet.cache_rows(), fresh=True)
    seed_session(seed.home, fake_cloud)
    seed_memory(seed.home, fleet.APP_1, {"os": {"distro": "Ubuntu 24.04 LTS"}})
    use_passphrase(monkeypatch)
    async with tui() as t:  # set Memory Sync up, then close the app
        await open_memory_sync(t)
        await unlock(t)

    sandbox = journey.ctx.sandbox
    mark = len(fake_cloud.requests())
    async with mcp(sandbox) as session:
        answer = await session.call("remember_server_finding", {
            "instance_id": fleet.APP_1.name, "title": "Backups run at 02:00",
            "body": "verified in this session",
        })
    line = next(line for line in answer.splitlines() if line.startswith("sync:"))
    assert "Saved on this computer only for now" in line, line
    assert "uploaded to Memory Sync" not in line
    uploads = [e for e in fake_cloud.requests()[mark:] if e["method"] == "POST" and e["path"] == SYNC_PATH]
    assert uploads == []
    assert list(_outbox(sandbox.home)) != []

    before = fake_cloud.memory.envelopes(module="findings")
    async with tui() as t:
        await open_memory_sync(t)
        await unlock(t)
        await sync_all(t)
    assert len(fake_cloud.memory.envelopes(module="findings")) > len(before)
    assert _outbox(sandbox.home) == {}
    fake_cloud.assert_no_unexpected_errors(*FIRST_RUN, NO_NOTES_YET)
