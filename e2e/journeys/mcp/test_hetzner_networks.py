"""Network inventory, guarded writes and receipts through the stdio MCP server."""

from __future__ import annotations

import json

import pytest

from e2e.harness import fleet as servers
from e2e.harness import network_fleet as fleet
from e2e.harness.bootstrap import Sandbox
from e2e.harness.seed import HomeSeeder
from servonaut.config.schema import MCPConfig

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]


def _home(journey, level: str) -> Sandbox:
    sandbox = journey.new_sandbox(f"mcp-networks-{level}")
    seed = HomeSeeder(sandbox.home, api_url=journey.fake_cloud.url)
    fleet.configure_projects(seed, mcp=MCPConfig(guard_level=level))
    return sandbox


async def test_readonly_network_inspection_and_write_refusal(mcp, journey, fake_cloud, providers) -> None:
    ids = fleet.seed_networks(providers)
    async with mcp(_home(journey, "readonly")) as session:
        listed = json.loads(await session.call("hetzner_list_networks", {"account": fleet.SECOND}))
        assert [(n["id"], n["ip_range"], n["account"]) for n in listed] == [
            (ids.second, fleet.SECOND_RANGE, fleet.SECOND),
        ]
        inspected = json.loads(await session.call(
            "hetzner_get_network", {"network_id": ids.primary, "account": fleet.PRIMARY},
        ))
        assert {member["ip"] for member in inspected["members"]} == {fleet.MEMBER_IP, fleet.LEGACY_IP}
        before = providers.requests("hetzner")
        for tool, args in (
            ("hetzner_delete_network", {"network_id": ids.primary}),
            ("hetzner_attach_network", {"network_id": ids.primary, "server": fleet.ATTACH_SERVER.name}),
        ):
            refused = await session.call(tool, args)
            assert refused.startswith("Blocked:"), refused
        assert providers.requests("hetzner") == before
        assert session.protocol_errors == []


async def test_review_binds_the_project_and_status_checks_are_readonly(
    mcp, journey, fake_cloud, providers,
) -> None:
    ids = fleet.seed_networks(providers)
    project = providers.hetzner_projects.get(fleet.SECOND)
    project.plan_network_attachment("pending")
    server = servers.HZ_SECOND_LB_1
    explicit_ip = "10.48.1.21"
    args = {"account": fleet.SECOND, "network_id": ids.second, "server": server.name, "ip": explicit_ip}
    async with mcp(_home(journey, "dangerous")) as session:
        preview = json.loads(await session.call("hetzner_attach_network", args))
        assert preview["account"] == fleet.SECOND and preview["status"] == "confirmation_required"
        assert preview["arguments"]["server_id"] == server.server_id
        switched = await session.call(
            "hetzner_attach_network", {**args, "account": fleet.PRIMARY, "confirm": preview["confirm"]},
        )
        assert "project, tool, or arguments changed" in switched, switched
        assert providers.mutations("hetzner") == []

        preview = json.loads(await session.call("hetzner_attach_network", args))
        confirmed = {**args, "confirm": preview["confirm"]}
        receipt = json.loads(await session.call("hetzner_attach_network", confirmed))
        assert receipt["status"] == "pending" and receipt["action_id"]
        assert receipt["member"]["status"] == "attaching"
        replayed = await session.call("hetzner_attach_network", confirmed)
        assert "already used" in replayed, replayed

    project.settle_network_attachment(ids.second, server.server_id, ready=True)
    async with mcp(_home(journey, "readonly")) as session:
        before = providers.requests("hetzner")
        rejected = await session.call(
            "hetzner_get_network_action_status", {"receipt": receipt, "account": fleet.PRIMARY},
        )
        assert "match the project" in rejected, rejected
        for edited in (
            {**receipt, "account": fleet.PRIMARY},
            {**receipt, "status": "success"},
        ):
            refused = await session.call("hetzner_get_network_action_status", {"receipt": edited})
            assert "cannot be verified" in refused, refused
        assert providers.requests("hetzner") == before
        checked = json.loads(await session.call("hetzner_get_network_action_status", {"receipt": receipt}))
        assert checked["status"] == "success" and checked["member"]["ip"] == explicit_ip
        assert checked["account"] == fleet.SECOND
        again = json.loads(await session.call("hetzner_get_network_action_status", {"receipt": checked}))
        assert (again["status"], again["network_id"]) == ("success", ids.second)

    mutations = providers.mutations("hetzner")
    assert [(r["account"], r["api_path"], r["body"]) for r in mutations] == [
        (fleet.SECOND, f"/servers/{server.server_id}/actions/attach_to_network", {
            "network": ids.second, "ip": explicit_ip,
        }),
    ]
