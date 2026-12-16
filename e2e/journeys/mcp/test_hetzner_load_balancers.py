"""Exercise project and guard boundaries through the real local MCP server."""

from __future__ import annotations

import json

import pytest

from e2e.harness.load_balancer_fleet import EMPTY, PRIMARY, SECOND, SECOND_BALANCER, SECOND_CERTIFICATE, UNAVAILABLE, seed_load_balancers
from e2e.harness.seed import HomeSeeder
from servonaut.config.schema import MCPConfig

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]


async def test_local_mcp_load_balancer_guard_and_same_project_listener_review(mcp, journey, providers) -> None:
    sandbox = journey.new_sandbox()
    seed = HomeSeeder(sandbox.home)
    seed_load_balancers(seed, providers, guard_level="readonly")
    listener = {"protocol": "https", "listen_port": 443, "destination_port": 8080,
                "http": {"certificates": [SECOND_CERTIFICATE]}}
    arguments = {"load_balancer_id": SECOND_BALANCER, "service": listener, "account": SECOND}
    tool = "hetzner_add_load_balancer_service"
    async with mcp(sandbox) as session:
        [listed] = json.loads(await session.call("hetzner_list_load_balancers", {"account": SECOND}))
        assert listed["id"] == SECOND_BALANCER
        before = providers.requests("hetzner")
        blocked = await session.call(tool, arguments)
        assert blocked.startswith("Blocked:") and providers.requests("hetzner") == before

    seed.config(hetzner=seed.hetzner_config(accounts=[seed.hetzner_account(label) for label in (SECOND, EMPTY, UNAVAILABLE)]),
                mcp=MCPConfig(guard_level="dangerous"))
    async with mcp(sandbox) as session:
        reviewed = json.loads(await session.call(tool, arguments))
        assert reviewed["status"] == "confirmation_required"
        assert reviewed["target"] == f"{SECOND}/load-balancer/{SECOND_BALANCER}"
        assert reviewed["certificates"][0]["id"] == SECOND_CERTIFICATE
        wrong = await session.call(tool, {**arguments, "confirm": reviewed["confirm"], "account": PRIMARY})
        assert "project, tool, or arguments changed" in wrong
        assert providers.mutations("hetzner") == []
        reviewed = json.loads(await session.call(tool, arguments))
        applied = json.loads(await session.call(tool, {**arguments, "confirm": reviewed["confirm"]}))
        assert applied["status"] == "success"
        replay = await session.call(tool, {**arguments, "confirm": reviewed["confirm"]})
        assert "already used" in replay
        checked = json.loads(await session.call("hetzner_get_load_balancer_action_status", {
            "account": SECOND, "operation": "add_service", "target": str(SECOND_BALANCER), "marker": applied["marker"],
        }))
        assert checked["status"] == "success" and checked["load_balancer"]["services"][0]["listen_port"] == 443
        assert session.protocol_errors == []

    assert [(row["account"], row["api_path"], row["body"]) for row in providers.mutations("hetzner")] == [
        (SECOND, f"/load_balancers/{SECOND_BALANCER}/actions/add_service", listener),
    ]
