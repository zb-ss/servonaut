"""Journeys: an agent server and a connector installed from the marketplace.

A person installs on the command line; the agent server lists the connector's
servers, changes their power and calls its tools. A block reaches a server that
is already running, and no tool lets an agent install or update anything.
"""

from __future__ import annotations

import asyncio
import re

import pytest

from e2e.harness.fake_providers import contract
from e2e.harness.fake_registry import BLOCK_REASON, connector
from e2e.harness.market_world import MarketWorld

pytestmark = [pytest.mark.e2e_pr]


@pytest.fixture
def world(journey, fake_cloud, providers, cli, servonaut_cmd):
    from servonaut.config.schema import MCPConfig

    place = MarketWorld.open(
        journey, fake_cloud, providers, cli, servonaut_cmd,
        mcp=MCPConfig(guard_level="dangerous"),
    )
    place.install()
    place.add_account()
    yield place
    place.close()


def _mutations(world) -> list[str]:
    return [entry["api_path"] for entry in world.providers.mutations("contract")]


async def _tool(session, suffix: str) -> str:
    """Call the connector's tool ending in *suffix*, confirming when asked to."""
    (name,) = [n for n in await session.tool_names() if n.endswith(suffix)]
    answer = await session.call(name, {})
    found = re.search(r'confirm="([^"]+)"', answer)
    return await session.call(name, {"confirm": found[1]}) if found else answer


@pytest.mark.asyncio
async def test_list_power_and_read_tools_answer(world, mcp):
    async with mcp(world.sandbox) as session:
        names = await session.tool_names()
        listed = await session.call("list_instances")
        rebooted = await session.call("server_reboot", {"identifier": "lab/web-1"})
        read = await _tool(session, "list_snapshots")

    assert "web-1" in world.shown(listed) and "Warning" not in listed, listed
    assert "accepted the request to reboot" in rebooted, rebooted
    assert "snap-1 of web-1" in read, read
    assert _mutations(world) == [f"/servers/{contract.MAIN_WEB_1_ID}/actions/reboot"]
    assert not [n for n in names if "install" in n or "update_connector" in n]
    assert [n for n in names if n.startswith("connector")] == ["connector_tool_info"]


@pytest.mark.asyncio
async def test_a_running_agent_server_follows_a_block(world, mcp):
    async with mcp(world.sandbox) as session:
        assert "snap-1" in await _tool(session, "list_snapshots")
        (reader,) = [n for n in await session.tool_names() if n.endswith("list_snapshots")]

        assert "web-1" in world.shown(await session.call("list_instances"))

        # Another command fetches the list; the server is not restarted.
        world.market.registry.switch("block")
        checked = await asyncio.to_thread(world.run, "update", "--check")
        assert checked.returncode == 0, checked.describe()

        rebooted = await session.call("server_reboot", {"identifier": "lab/web-1"})
        read = await session.call(reader, {})
        offered = await session.tool_names()
        listed = await session.call("list_instances")

    assert "was blocked on" in rebooted and BLOCK_REASON in rebooted, rebooted
    assert reader not in offered and "snap-1" not in read, read
    assert "web-1" in world.shown(listed), "the last known servers went away"
    assert "Warning: the Journey Cloud inventory" in listed and "was blocked on" in listed, listed
    assert _mutations(world) == []
