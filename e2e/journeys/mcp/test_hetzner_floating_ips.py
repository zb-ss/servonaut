"""Floating IP project boundaries, mutation guards, and durable MCP readback."""

from __future__ import annotations

import json

import pytest

from e2e.harness import hetzner_floating_ips as fleet
from e2e.harness.seed import HomeSeeder

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]

LIST = "hetzner_list_floating_ips"
DETAIL = "hetzner_get_floating_ip"
ALLOCATE = "hetzner_allocate_floating_ip"
ASSIGN = "hetzner_assign_floating_ip"
MOVE = "hetzner_move_floating_ip"
STATUS = "hetzner_get_floating_ip_action_status"
PENDING = "hetzner_list_pending_floating_ip_actions"


def _home(journey, fake_cloud, providers, level="readonly"):
    sandbox = journey.new_sandbox()
    fleet.seed_floating_ip_projects(HomeSeeder(sandbox.home, api_url=fake_cloud.url), providers, guard_level=level)
    return sandbox


async def _payload(session, tool, arguments):
    output = await session.call(tool, arguments)
    assert output.startswith("{"), output
    return json.loads(output)


async def _preview(session, tool, arguments):
    preview = await _payload(session, tool, arguments)
    assert preview["status"] == "confirmation_required" and preview["account"] == arguments["account"]
    return preview


async def test_mcp_readonly_reads_projects_and_blocks_mutations(mcp, journey, fake_cloud, providers):
    sandbox = _home(journey, fake_cloud, providers)
    async with mcp(sandbox) as session:
        assert {LIST, DETAIL, STATUS, PENDING} <= set(await session.tool_names())
        primary = await _payload(session, LIST, {"account": fleet.PRIMARY})
        staging = await _payload(session, LIST, {"account": fleet.STAGING})
        assert {row["id"] for row in primary["floating_ips"]} == {
            fleet.TRANSFER_IP, fleet.FREE_IPV6, fleet.PROTECTED_IP,
        }
        (staging_ip,) = staging["floating_ips"]
        assert (staging_ip["id"], staging_ip["name"]) == (fleet.STAGING_IP, fleet.SHARED_NAME)
        answer = await session.call(DETAIL, {"floating_ip_id": fleet.STAGING_IP, "account": fleet.PRIMARY})
        assert "not found" in answer.lower() or "HTTP 404" in answer
        assert (await _payload(session, LIST, {"account": fleet.EMPTY_PROJECT}))["floating_ips"] == []
        for tool, args in (
            (ALLOCATE, {"name": "guarded", "family": "ipv4", "home_location": "fsn1"}),
            (ASSIGN, {"floating_ip_id": fleet.FREE_IPV6, "server_id": fleet.TARGET.server_id}),
            (MOVE, {"floating_ip_id": fleet.TRANSFER_IP, "server_id": fleet.TARGET.server_id}),
            ("hetzner_release_floating_ip", {"floating_ip_id": fleet.FREE_IPV6}),
        ):
            blocked = await session.call(tool, {**args, "account": fleet.PRIMARY})
            assert blocked == f"Blocked: Tool '{tool}' not available in readonly mode"
    assert providers.mutations("hetzner") == []


async def test_mcp_move_status_survives_restart_and_requires_fresh_assignment(mcp, journey, fake_cloud, providers):
    sandbox = _home(journey, fake_cloud, providers, "dangerous")
    args = {"floating_ip_id": fleet.TRANSFER_IP, "server_id": fleet.TARGET.server_id, "account": fleet.PRIMARY}
    project = providers.hetzner
    project.script_floating_ip_action("unassign", "pending")
    async with mcp(sandbox) as session:
        first = await _preview(session, MOVE, args)
        wrong = await session.call(MOVE, {**args, "account": fleet.STAGING, "confirm": first["confirm"]})
        assert wrong.startswith("Error:"), wrong
        assert providers.mutations("hetzner") == []
        reviewed = await _preview(session, MOVE, args)
        pending = await _payload(session, MOVE, {**args, "confirm": reviewed["confirm"]})
        assert pending["status"] == "pending"
        (unassign,) = pending["actions"]
    (post,) = providers.mutations("hetzner")
    assert post["api_path"] == f"/floating_ips/{fleet.TRANSFER_IP}/actions/unassign"

    project.settle_floating_ip_action(unassign["id"])
    async with mcp(sandbox) as restarted:
        partial = await _payload(restarted, STATUS, {
            "operation": "move", "target": str(fleet.TRANSFER_IP), "marker": reviewed["marker"], "account": fleet.PRIMARY,
        })
        assert (partial["status"], partial["phase"], partial["current_server_id"]) == ("partial", "unassigned", None)
        assert providers.mutations("hetzner") == [post]
        unfinished = await _payload(restarted, PENDING, {"account": fleet.PRIMARY})
        assert [action["marker"] for action in unfinished["actions"]] == [reviewed["marker"]]
        remaining = await _preview(restarted, ASSIGN, args)
        result = await _payload(restarted, ASSIGN, {**args, "confirm": remaining["confirm"]})
        assert (result["status"], result["current_server_id"]) == ("success", fleet.TARGET.server_id)
        replay = await restarted.call(ASSIGN, {**args, "confirm": remaining["confirm"]})
        assert replay.startswith("Error:"), replay
        assert (await _payload(restarted, PENDING, {"account": fleet.PRIMARY}))["actions"] == []
    assert [(entry["account"], entry["api_path"], entry["body"]) for entry in providers.mutations("hetzner")] == [
        (fleet.PRIMARY, f"/floating_ips/{fleet.TRANSFER_IP}/actions/unassign", None),
        (fleet.PRIMARY, f"/floating_ips/{fleet.TRANSFER_IP}/actions/assign", {"server": fleet.TARGET.server_id}),
    ]


async def test_mcp_provider_readonly_token_refuses_reviewed_allocate(mcp, journey, fake_cloud, providers):
    sandbox = _home(journey, fake_cloud, providers, "dangerous")
    args = {"name": "available-only-to-read", "family": "ipv4", "home_location": "fsn1",
            "account": fleet.READONLY_PROJECT}
    async with mcp(sandbox) as session:
        before = await _payload(session, LIST, {"account": fleet.READONLY_PROJECT})
        assert [address["id"] for address in before["floating_ips"]] == [fleet.READONLY_IP]
        reviewed = await _preview(session, ALLOCATE, args)
        result = await _payload(session, ALLOCATE, {**args, "confirm": reviewed["confirm"]})
        assert result["status"] == "failed" and result["floating_ip_id"] is None
        assert await _payload(session, LIST, {"account": fleet.READONLY_PROJECT}) == before
    (attempt,) = providers.mutations("hetzner")
    assert (attempt["account"], attempt["api_path"], attempt["status"]) == (fleet.READONLY_PROJECT, "/floating_ips", 403)
