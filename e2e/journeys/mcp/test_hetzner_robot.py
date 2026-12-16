"""Run Robot schemas and account-scoped reset guards over real stdio."""

import json

import pytest

from e2e.harness.hetzner_robot import EMPTY, PRIMARY, SHARED_NUMBER, STAGING, seed_robot_projects
from e2e.harness.seed import HomeSeeder

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]


async def test_robot_sdk_registration_and_readonly_guard(journey, providers, mcp):
    sandbox = journey.new_sandbox()
    seed_robot_projects(HomeSeeder(sandbox.home), providers, cloud=False)
    calls = {"account": PRIMARY, "server_number": SHARED_NUMBER}
    async with mcp(sandbox) as session:
        names = await session.tool_names()
        assert "hetzner_robot_get_server" in names
        assert "hetzner_list_servers" not in names
        assert not any("acknowledge" in name for name in names if name.startswith("hetzner_robot_"))
        assert json.loads(await session.call("hetzner_robot_list_servers", {"account": EMPTY})) == []
        fleet = await session.call("list_instances", {"account": STAGING})
        assert f"{STAGING}/web-1" in fleet and "hetzner-robot-v2-" in fleet
        server = json.loads(await session.call("hetzner_robot_get_server", calls))
        assert server["runtime_state"] == "unknown"
        review = json.loads(await session.call("hetzner_robot_review_reset", {**calls, "method": "software"}))
        assert "verification" not in review
        response = json.loads(await session.call("hetzner_robot_reset_software", {
            **calls, "marker": review["marker"], "confirmation": review["confirmation"],
        }))
        assert response["error"]["code"] == "guard_denied"
    assert providers.robot_accounts.get(PRIMARY).resets == []


async def test_robot_sdk_reset_is_bound_to_one_review(journey, providers, mcp):
    sandbox = journey.new_sandbox()
    seed_robot_projects(HomeSeeder(sandbox.home), providers, guard_level="dangerous")
    calls = {"account": PRIMARY, "server_number": SHARED_NUMBER}
    async with mcp(sandbox) as session:
        review = json.loads(await session.call("hetzner_robot_review_reset", {**calls, "method": "hardware"}))
        reset = {**calls, "marker": review["marker"], "confirmation": review["confirmation"]}
        for tool, arguments in [
            ("hetzner_robot_reset_hardware", {**reset, "account": STAGING}),
            ("hetzner_robot_reset_software", reset),
            ("hetzner_robot_reset_hardware", {**reset, "confirmation": "yes"}),
        ]:
            response = json.loads(await session.call(tool, arguments))
            assert response["error"]["code"] == "robot_error"
        assert providers.robot_accounts.get(PRIMARY).resets == []

        result = json.loads(await session.call("hetzner_robot_reset_hardware", reset))
        assert result["status"] == "accepted"
        status = await session.call("hetzner_robot_get_reset_status", {**calls, "marker": result["marker"]})
        assert json.loads(status) == result
        response = json.loads(await session.call("hetzner_robot_reset_hardware", reset))
        assert response["error"]["code"] == "robot_error"
    assert providers.robot_accounts.get(PRIMARY).resets == [(SHARED_NUMBER, "hw")]
    assert providers.robot_accounts.get(STAGING).resets == []
    assert providers.mutations("hetzner") == []


async def test_running_mcp_revokes_robot_reviews_when_settings_change(journey, providers, mcp):
    from dataclasses import replace

    sandbox = journey.new_sandbox()
    seed = HomeSeeder(sandbox.home)
    config = seed_robot_projects(seed, providers, guard_level="dangerous")
    calls = {"account": PRIMARY, "server_number": SHARED_NUMBER}
    async with mcp(sandbox) as session:
        async def review_hardware():
            review = json.loads(await session.call("hetzner_robot_review_reset", {**calls, "method": "hardware"}))
            return {**calls, "marker": review["marker"], "confirmation": review["confirmation"]}

        before_disable = await review_hardware()
        seed.config(hetzner_robot=replace(config.hetzner_robot, enabled=False), mcp=config.mcp)
        disabled = json.loads(await session.call("hetzner_robot_reset_hardware", before_disable))
        assert disabled["error"]["code"] == "access_changed"
        assert "hetzner_robot_list_servers" not in await session.tool_names()

        seed.config(hetzner_robot=config.hetzner_robot, mcp=config.mcp)
        before_downgrade = await review_hardware()
        seed.config(hetzner_robot=config.hetzner_robot, mcp=replace(config.mcp, guard_level="standard"))
        denied = json.loads(await session.call("hetzner_robot_reset_hardware", before_downgrade))
        assert denied["error"]["code"] == "guard_denied"

        seed.config(hetzner_robot=config.hetzner_robot, mcp=config.mcp)
        stale = json.loads(await session.call("hetzner_robot_reset_hardware", before_downgrade))
        assert stale["error"]["code"] == "robot_error"
        assert providers.robot_accounts.get(PRIMARY).resets == []
        current = await review_hardware()
        accepted = json.loads(await session.call("hetzner_robot_reset_hardware", current))
        assert accepted["status"] == "accepted"
    assert providers.robot_accounts.get(PRIMARY).resets == [(SHARED_NUMBER, "hw")]
