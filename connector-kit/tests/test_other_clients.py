"""A connector in another MCP client: the SDK's own client and a plain environment."""

import asyncio
import os
import sys
from pathlib import Path

from conftest import EXAMPLES
from fake_examplecloud import FakeExampleCloud
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from servonaut_connector.testing import running

SOURCE = Path(__file__).parents[1] / "src"


async def use(parameters: StdioServerParameters) -> dict:
    async with stdio_client(parameters) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = [tool.name for tool in (await session.list_tools()).tools]
            listed = await session.call_tool("servonaut_list_servers", {})
            server = listed.structuredContent["servers"][0]["id"]
            one = {"id": server}
            before = await session.call_tool("servonaut_server_state", one)
            stopped = await session.call_tool("servonaut_power", {**one, "action": "stop"})
            after = await session.call_tool("servonaut_server_state", one)
    return {
        "tools": tools, "listed": listed.structuredContent, "stopped": stopped.structuredContent,
        "states": [before.structuredContent["state"], after.structuredContent["state"]],
    }


def test_the_stock_client_lists_reads_and_stops_a_server(tmp_path):
    with running(FakeExampleCloud()) as fake:
        # What a person adds in their client: the settings, here also the fake.
        env = {
            **fake.provider.accounts[0], "SERVONAUT_CONNECTOR_TEST_API": fake.url,
            "PYTHONPATH": f"{SOURCE}{os.pathsep}{EXAMPLES}", "HOME": str(tmp_path),
        }
        found = asyncio.run(use(StdioServerParameters(
            command=sys.executable, args=["-m", "servonaut_examplecloud"], env=env,
        )))
    assert "servonaut_power" in found["tools"]
    assert found["listed"]["complete"] and found["listed"]["servers"]
    assert found["stopped"] == {"accepted": True}
    assert found["states"][0] == "running"
    assert found["states"][1] in ("stopped", "shutting-down")
