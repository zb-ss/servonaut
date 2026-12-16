"""Storage Box local MCP guards, reviewed effects, and action recovery."""
from __future__ import annotations

import json

import pytest

from e2e.harness import hetzner_storage_boxes as fixtures
from e2e.harness.fake_providers.hetzner_storage_boxes import BoxOutcome
from e2e.harness.seed import HomeSeeder

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]
_TOOL = "hetzner_apply_storage_box_action"
_SNAP = {"operation": "snapshot_create", "arguments": {"box_id": fixtures.STAGING_BOX, "description": "Before maintenance"},
         "account": fixtures.STAGING}


async def test_readonly_mcp_can_inspect_boxes_and_never_stage_changes(mcp, journey, fake_cloud, providers):
    sandbox = journey.new_sandbox()
    fixtures.seed_box_projects(HomeSeeder(sandbox.home, api_url=fake_cloud.url), providers)
    async with mcp(sandbox) as session:
        primary = json.loads(await session.call("hetzner_get_storage_box", {"box_id": fixtures.PRIMARY_BOX}))
        staging = json.loads(await session.call("hetzner_get_storage_box", {"box_id": fixtures.STAGING_BOX, "account": fixtures.STAGING}))
        assert primary["storage_box"]["name"] == staging["storage_box"]["name"] == fixtures.NAME
        assert primary["storage_box"]["used_bytes"] != staging["storage_box"]["used_bytes"]
        subs = json.loads(await session.call("hetzner_list_storage_box_subaccounts", {"box_id": fixtures.PRIMARY_BOX}))
        assert subs["subaccounts"][0]["id"] == fixtures.PRIMARY_SUBACCOUNT
        assert "password" not in json.dumps(subs).lower()
        assert (await session.call(_TOOL, _SNAP)).startswith("Blocked:")
    assert providers.requests("hetzner", path="/storage_boxes.*") == []
    assert providers.mutations("hetzner-storage") == []


async def test_mcp_checks_the_same_box_action_after_restart(mcp, journey, fake_cloud, providers):
    sandbox = journey.new_sandbox()
    fixtures.seed_box_projects(HomeSeeder(sandbox.home, api_url=fake_cloud.url), providers, guard_level="dangerous")
    stage = providers.storage_box_projects.get(fixtures.STAGING)
    stage.next_outcome = BoxOutcome(running_reads=None)
    async with mcp(sandbox) as session:
        protected = await session.call(_TOOL, {"operation": "delete", "arguments": {"box_id": fixtures.PROTECTED_BOX}})
        assert protected.startswith("Error:") and "protection" in protected
        review = json.loads(await session.call(_TOOL, _SNAP))
        assert review["confirmation_target"] == f"{fixtures.STAGING}/storage-box/{fixtures.STAGING_BOX}"
        wrong = await session.call(_TOOL, {**_SNAP, "account": fixtures.PRIMARY, "confirm": review["confirm"]})
        assert wrong.startswith("Error:") and providers.mutations("hetzner-storage") == []
        review = json.loads(await session.call(_TOOL, _SNAP))
        confirmed = {**_SNAP, "confirm": review["confirm"]}
        pending = json.loads(await session.call(_TOOL, confirmed))
        assert pending["status"] == "pending" and pending["marker"] == review["marker"]
        assert (await session.call(_TOOL, confirmed)).startswith("Error:")
    stage.finish_action(pending["action_id"])

    async with mcp(sandbox) as restarted:
        lookup = {"operation": "snapshot_create", "target": fixtures.STAGING_BOX, "marker": pending["marker"], "account": fixtures.STAGING}
        wrong = await restarted.call("hetzner_get_storage_box_action_status", {**lookup, "account": fixtures.PRIMARY})
        assert wrong.startswith("Error:")
        saved = json.loads(await restarted.call("hetzner_list_pending_storage_box_actions", {"account": fixtures.STAGING}))
        assert saved["receipts"][0]["action_id"] == pending["action_id"]
        complete = json.loads(await restarted.call("hetzner_get_storage_box_action_status", lookup))
        assert complete["status"] == "success" and complete["action_id"] == pending["action_id"]
    (submitted,) = providers.mutations("hetzner-storage")
    assert (submitted["account"], submitted["api_path"]) == (fixtures.STAGING, f"/storage_boxes/{fixtures.STAGING_BOX}/snapshots")
    assert not providers.mutations("hetzner")
