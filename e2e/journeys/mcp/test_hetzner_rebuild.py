"""Local MCP requires a target-specific rebuild approval."""

from __future__ import annotations

import json

import pytest

from e2e.harness.fake_providers.hetzner import REBUILD_RESPONSE_PASSWORD
from e2e.harness.seed import HomeSeeder
from e2e.journeys.hetzner_images import REBUILD_IMAGE_ID, REBUILD_SERVER_ID, STAGING, seed_rebuild_target

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]


async def test_mcp_rebuild_token_binds_exact_target_and_is_single_use(mcp, journey, fake_cloud, providers):
    sandbox = journey.new_sandbox()
    seed_rebuild_target(HomeSeeder(sandbox.home, api_url=fake_cloud.url), providers, guard_level="dangerous")
    arguments = {"account": STAGING, "server_id": REBUILD_SERVER_ID, "image_id": REBUILD_IMAGE_ID}
    tool = "hetzner_rebuild_server"
    async with mcp(sandbox) as session:
        staged = json.loads(await session.call(tool, arguments))
        assert staged["status"] == "confirmation_required"
        assert staged["target"] == f"{STAGING}/server/{REBUILD_SERVER_ID}/rebuild/{STAGING}/image/{REBUILD_IMAGE_ID}"
        mismatched = await session.call(tool, {**arguments, "server_id": REBUILD_SERVER_ID + 1, "confirm": staged["confirm"]})
        assert mismatched.startswith("Error:")
        assert providers.mutations("hetzner") == []

        staged = json.loads(await session.call(tool, arguments))
        confirmed = {**arguments, "confirm": staged["confirm"]}
        response = await session.call(tool, confirmed)
        receipt = json.loads(response)
        assert receipt["status"] == "success" and receipt["marker"] == staged["marker"]
        looked_up = await session.call("hetzner_get_rebuild_status", {**arguments, "action_id": receipt["action_id"]})
        assert json.loads(looked_up)["status"] == "success"
        assert REBUILD_RESPONSE_PASSWORD not in response + looked_up
        replay = await session.call(tool, confirmed)
        assert replay.startswith("Error:")

    (request,) = providers.mutations("hetzner")
    assert request["account"] == STAGING and request["body"] == {"image": REBUILD_IMAGE_ID}
