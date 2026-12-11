"""Local MCP firewall guard and cross-process read-only reconciliation."""

from __future__ import annotations

import json

import pytest

from e2e.harness import hetzner_firewalls as fixtures
from e2e.harness.seed import HomeSeeder
from e2e.journeys.hetzner_firewalls import seed_projects

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]

_PRIVATE_FIREWALL = {"account": fixtures.STAGING, "firewall_id": fixtures.UNUSED_FIREWALL_ID}


async def _stage(session, tool, arguments):
    response = await session.call(tool, arguments)
    assert response.startswith("{"), response
    preview = json.loads(response)
    assert preview["status"] == "confirmation_required"
    assert preview["account"] == arguments["account"]
    return preview


async def _apply(session, tool, arguments):
    preview = await _stage(session, tool, arguments)
    return json.loads(await session.call(tool, {**arguments, "confirm": preview["confirm"]}))


async def test_mcp_pending_and_partial_selector_application_preserve_all_actions(mcp, journey, fake_cloud, providers):
    sandbox = journey.new_sandbox()
    seed_projects(HomeSeeder(sandbox.home, api_url=fake_cloud.url), providers, guard_level="dangerous")
    project = providers.hetzner_projects.get(fixtures.STAGING)
    project.firewalls.script_next_action(("success", "running"), effective_server_ids=(fixtures.STAGING_DIRECT_SERVER_ID,))
    action_tool = "hetzner_apply_firewall"
    status_tool = "hetzner_get_firewall_action_status"
    arguments = {**_PRIVATE_FIREWALL, "resource": {"type": "label_selector", "selector": fixtures.FIREWALL_SELECTOR}}

    async with mcp(sandbox) as session:
        preview = await _stage(session, action_tool, arguments)
        assert {row["id"] for row in preview["affected_servers"]} == {
            fixtures.STAGING_DIRECT_SERVER_ID, fixtures.STAGING_SELECTED_SERVER_ID,
        }
        wrong_project = await session.call(action_tool, {**arguments, "account": fixtures.PRIMARY, "confirm": preview["confirm"]})
        assert wrong_project.startswith("Error:") and providers.mutations("hetzner") == []
        pending = await _apply(session, action_tool, arguments)
        assert pending["status"] == "pending" and [action["status"] for action in pending["actions"]] == ["success", "running"]
        assert pending["observed"]["effective_server_ids"] == [fixtures.STAGING_DIRECT_SERVER_ID]

    failed_action_id = pending["actions"][1]["id"]
    project.firewalls.finish_action(failed_action_id, status="error")
    async with mcp(sandbox) as restarted:
        unauthorized = await restarted.call(status_tool, {"receipt": pending, "account": fixtures.PRIMARY})
        assert unauthorized.startswith("Error:")
        tampered = {**pending, "actions": [dict(pending["actions"][0], id=failed_action_id + 1), pending["actions"][1]]}
        invalid = await restarted.call(status_tool, {"receipt": tampered})
        assert invalid.startswith("Error:")
        partial = json.loads(await restarted.call(status_tool, {"receipt": pending}))
        assert partial["status"] == "partial"
        assert [action["status"] for action in partial["actions"]] == ["success", "error"]
        assert partial["observed"]["effective_server_ids"] == [fixtures.STAGING_DIRECT_SERVER_ID]
        assert partial["observed"]["effective_server_ids"] != partial["expected"]["effective_server_ids"]

    (mutation,) = providers.mutations("hetzner")
    assert (mutation["account"], mutation["api_path"], mutation["body"]) == (
        fixtures.STAGING, f"/firewalls/{fixtures.UNUSED_FIREWALL_ID}/actions/apply_to_resources",
        {"apply_to": [{"type": "label_selector", "label_selector": {"selector": fixtures.FIREWALL_SELECTOR}}]},
    )
    polls = providers.requests("hetzner", method="GET", path=r"/firewalls/actions/\d+")
    assert [(poll["account"], poll["api_path"]) for poll in polls] == [(fixtures.STAGING, f"/firewalls/actions/{failed_action_id}")]


async def test_mcp_create_zero_actions_and_remove_only_the_reviewed_direct_assignment(mcp, journey, fake_cloud, providers):
    sandbox = journey.new_sandbox()
    seed_projects(HomeSeeder(sandbox.home, api_url=fake_cloud.url), providers, guard_level="dangerous")
    shared = {"account": fixtures.STAGING, "firewall_id": fixtures.SHARED_FIREWALL_ID}
    async with mcp(sandbox) as session:
        untouched = await _apply(session, "hetzner_create_firewall", {"account": fixtures.STAGING, "name": "example-policy", "rules": []})
        assert untouched["status"] == "success" and untouched["actions"] == []
        assert untouched["observed"]["assignments"] == []
        removed = await _apply(session, "hetzner_remove_firewall", {
            **shared, "resource": {"type": "server", "server_id": fixtures.STAGING_DIRECT_SERVER_ID},
        })
        assert removed["status"] == "success" and len(removed["actions"]) == 1
        assert removed["observed"]["effective_server_ids"] == [fixtures.STAGING_DIRECT_SERVER_ID, fixtures.STAGING_SELECTED_SERVER_ID]
        assert [entry["type"] for entry in removed["observed"]["assignments"]] == ["label_selector"]
        assigned = await session.call("hetzner_delete_firewall", shared)
        assert assigned.startswith("Error:")
        selector_removed = await _apply(session, "hetzner_remove_firewall", {
            **shared, "resource": {"type": "label_selector", "selector": fixtures.FIREWALL_SELECTOR},
        })
        assert selector_removed["status"] == "success"
        assert selector_removed["observed"]["assignments"] == selector_removed["observed"]["effective_server_ids"] == []
        deleted = await _apply(session, "hetzner_delete_firewall", {"account": fixtures.STAGING, "firewall_id": untouched["firewall_id"]})
        assert deleted["status"] == "success" and deleted["observed"] is None

    assert [mutation["method"] for mutation in providers.mutations("hetzner")] == ["POST", "POST", "POST", "DELETE"]


async def test_mcp_terminal_divergence_and_unverified_action_have_separate_dispositions(mcp, journey, fake_cloud, providers):
    sandbox = journey.new_sandbox()
    seed_projects(HomeSeeder(sandbox.home, api_url=fake_cloud.url), providers, guard_level="dangerous")
    argument = {"account": fixtures.STAGING, "firewall_id": fixtures.SHARED_FIREWALL_ID, "rules": []}
    stage = providers.hetzner_projects.get(fixtures.STAGING).firewalls
    tool = "hetzner_set_firewall_rules"
    async with mcp(sandbox) as session:
        stage.script_next_action(("success",), apply=False)
        partial = await _apply(session, tool, argument)
        assert partial["status"] == "partial" and partial.get("terminal") is True
        assert partial["actions"][0]["status"] == "success"
        assert partial["observed"]["rules"][0]["port"] == "443"
        stage.script_next_action(("success",), extra_action_resource={"type": "volume", "id": 120})
        reviewed = await _stage(session, tool, argument)
        confirmed = {**argument, "confirm": reviewed["confirm"]}
        unknown = json.loads(await session.call(tool, confirmed))
        assert unknown["status"] == "unknown" and unknown.get("terminal") is False and unknown["actions"] == []
        assert (await session.call(tool, confirmed)).startswith("Error:")
    assert len(providers.mutations("hetzner")) == 2


async def test_mcp_restart_cannot_resubmit_an_unresolved_firewall_delete(mcp, journey, fake_cloud, providers):
    sandbox = journey.new_sandbox()
    seed_projects(HomeSeeder(sandbox.home, api_url=fake_cloud.url), providers, guard_level="dangerous")
    stage = providers.hetzner_projects.get(fixtures.STAGING).firewalls
    stage.script_lost_delete_reply(fixtures.UNUSED_FIREWALL_ID, removed=False)
    tool = "hetzner_delete_firewall"
    async with mcp(sandbox) as session:
        receipt = await _apply(session, tool, _PRIVATE_FIREWALL)
        assert receipt["status"] == "unknown" and receipt.get("terminal") is False
    async with mcp(sandbox) as restarted:
        refused = await restarted.call(tool, _PRIVATE_FIREWALL)
        assert refused.startswith("Error:") and "unresolved" in refused
        stage.remove_for_readback(fixtures.UNUSED_FIREWALL_ID)
        resolved = json.loads(await restarted.call("hetzner_get_firewall_action_status", {"receipt": receipt}))
        assert resolved["terminal"] is True and resolved["observed"] is None
    (mutation,) = providers.mutations("hetzner")
    assert mutation["method"] == "DELETE" and mutation["account"] == fixtures.STAGING


async def test_readonly_mcp_recovers_earlier_firewall_delete_by_exact_id(mcp, journey, fake_cloud, providers, cli):
    sandbox = journey.new_sandbox()
    seed_projects(HomeSeeder(sandbox.home, api_url=fake_cloud.url), providers, guard_level="readonly")
    firewall_id = fixtures.UNUSED_FIREWALL_ID
    stage = providers.hetzner_projects.get(fixtures.STAGING).firewalls
    stage.script_lost_delete_reply(firewall_id, removed=False)
    command = ("hetzner", "firewalls", "delete", str(firewall_id), "--account", fixtures.STAGING, "--json")
    previewed = cli(sandbox, *command, "--preview")
    assert previewed.returncode == 0, previewed.describe()
    attempted = cli(sandbox, *command, "--confirm", json.loads(previewed.stdout)["confirm"])
    assert attempted.returncode == 1, attempted.describe()
    assert json.loads(attempted.stdout)["status"] == "unknown"

    async with mcp(sandbox) as session:
        tool = "hetzner_get_firewall_action_status"
        denied = await session.call(tool, {"firewall_id": firewall_id, "account": fixtures.PRIMARY})
        assert "No pending firewall deletion receipt" in denied
        present = json.loads(await session.call(tool, _PRIVATE_FIREWALL))
        assert present["status"] == "unknown" and present["terminal"] is False
        assert present["observed"]["id"] == firewall_id
        stage.remove_for_readback(firewall_id)
        resolved = json.loads(await session.call(tool, _PRIVATE_FIREWALL))
        assert resolved["status"] == "unknown" and resolved["terminal"] is True
        assert resolved["observed"] is None
        assert "not acknowledge" in resolved["next_step"]
    (mutation,) = providers.mutations("hetzner")
    assert mutation["method"] == "DELETE" and mutation["account"] == fixtures.STAGING
