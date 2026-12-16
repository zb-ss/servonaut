"""A local MCP DNS review is scoped, single-use and recoverable."""
from __future__ import annotations

import json

import pytest

from e2e.harness import hetzner_dns as fixtures
from e2e.harness.hetzner_dns_fixtures import STAGING, seed_projects
from e2e.harness.seed import HomeSeeder

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]
_TOOL = "hetzner_apply_dns_action"
_EDIT = {
    "account": STAGING, "operation": "edit_record",
    "arguments": {"zone": fixtures.STAGING_ZONE_ID, "name": "@", "record_type": "TXT",
                  "old_value": fixtures.STAGING_TXT["value"], "record": {"comment": "Approved change"}},
}


async def test_readonly_mcp_cannot_even_stage_a_dns_action(mcp, journey, fake_cloud, providers):
    sandbox = journey.new_sandbox()
    seed_projects(HomeSeeder(sandbox.home, api_url=fake_cloud.url), providers)
    async with mcp(sandbox) as session:
        result = json.loads(await session.call("hetzner_get_dns_rrset", {
            "zone": fixtures.STAGING_ZONE_ID, "name": "@", "record_type": "TXT", "account": STAGING,
        }))
        assert result["rrset"]["zone_id"] == fixtures.STAGING_ZONE_ID
        refused = await session.call(_TOOL, _EDIT)
        assert refused.startswith("Blocked:")
    assert providers.mutations("hetzner") == []


async def test_dns_confirmation_and_restart_use_the_original_action(mcp, journey, fake_cloud, providers):
    sandbox = journey.new_sandbox()
    seed_projects(HomeSeeder(sandbox.home, api_url=fake_cloud.url), providers, guard_level="dangerous")
    state = providers.hetzner_projects.get(STAGING).dns
    state.script_next_action("set_rrset_records", "running")
    async with mcp(sandbox) as session:
        review = json.loads(await session.call(_TOOL, _EDIT))
        assert review["status"] == "confirmation_required" and review["confirmation_target"].startswith(f"{STAGING}/")
        wrong = await session.call(_TOOL, {**_EDIT, "account": "hetzner", "confirm": review["confirm"]})
        assert wrong.startswith("Error:")
        assert providers.mutations("hetzner") == []
        review = json.loads(await session.call(_TOOL, _EDIT))
        confirm = {**_EDIT, "confirm": review["confirm"]}
        pending = json.loads(await session.call(_TOOL, confirm))
        assert pending["status"] == "pending"
        assert (await session.call(_TOOL, confirm)).startswith("Error:")

    (action,) = pending["actions"]
    state.finish_action(action["id"])
    async with mcp(sandbox) as restarted:
        saved = json.loads(await restarted.call("hetzner_list_pending_dns_actions", {"account": STAGING}))
        (receipt,) = saved["receipts"]
        assert receipt["actions"][0]["id"] == action["id"]
        wrong = await restarted.call("hetzner_get_dns_action_status", {"account": "hetzner", "receipt": receipt})
        assert wrong.startswith("Error:")
        done = json.loads(await restarted.call("hetzner_get_dns_action_status", {"receipt": receipt}))
        assert done["status"] == "success"
        assert fixtures.STAGING_SIBLING_TXT in done["observed"]["records"]
    (mutation,) = providers.mutations("hetzner")
    assert mutation["account"] == STAGING and mutation["api_path"].endswith("/actions/set_records")
