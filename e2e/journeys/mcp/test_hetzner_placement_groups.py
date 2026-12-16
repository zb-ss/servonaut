"""Project, confirmation, and partial membership changes over local MCP."""
from __future__ import annotations

import asyncio
import json
import os
import signal

import pytest

from e2e.harness import placement_fleet as pf
from e2e.harness.fake_providers.hetzner_placement import ADD, REMOVE, PlacementOutcome
from e2e.harness.processes import armed_records
from e2e.harness.seed import HomeSeeder

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]

LIST = "hetzner_list_placement_groups"
DETAIL = "hetzner_get_placement_group"
CREATE = "hetzner_create_placement_group"
ADD_SERVER = "hetzner_add_server_to_placement_group"
REMOVE_SERVER = "hetzner_remove_server_from_placement_group"
STATUS = "hetzner_get_placement_group_action_status"
CREATE_SERVER = "hetzner_create_server"
LAUNCH_STATUS = "hetzner_get_grouped_server_create_status"
LAUNCH_MARKER = "servonaut-placement-launch"
DEPLOY_KEY = pf.DEPLOY_KEY


def _sandbox(journey, providers, guard_level):
    from servonaut.config.schema import MCPConfig

    pf.seed_placement_projects(providers)
    sandbox = journey.new_sandbox()
    seed = HomeSeeder(sandbox.home)
    seed.config(
        hetzner=seed.hetzner_config(accounts=[seed.hetzner_account(pf.STAGING)]),
        mcp=MCPConfig(guard_level=guard_level),
    )
    return sandbox, providers.hetzner_projects.get(pf.STAGING)


async def _review(session, tool, args):
    review = json.loads(await session.call(tool, args))
    assert review["status"] == "confirmation_required"
    return review["confirm"]


async def test_mcp_guard_and_inventory_use_the_selected_project(mcp, journey, providers):
    sandbox, _ = _sandbox(journey, providers, "readonly")
    async with mcp(sandbox) as session:
        listed = json.loads(await session.call(LIST, {"account": pf.STAGING}))
        assert {item["id"] for item in listed} == {pf.STAGING_TARGET.group_id, pf.STAGING_SOURCE.group_id}
        detail = json.loads(await session.call(
            DETAIL, {"account": pf.STAGING, "group_id": pf.STAGING_SOURCE.group_id},
        ))
        assert [member["id"] for member in detail["members"]] == [pf.STOPPED_GROUPED.server_id]
        refused = await session.call(CREATE, {"account": pf.STAGING, "name": "spread-blocked"})
        assert "Blocked:" in refused
    assert providers.mutations("hetzner") == []


async def test_mcp_create_confirm_cannot_be_moved_or_reused(mcp, journey, providers):
    sandbox, staging = _sandbox(journey, providers, "dangerous")
    args = {"account": pf.STAGING, "name": "spread-mcp"}
    async with mcp(sandbox) as session:
        confirm = await _review(session, CREATE, args)
        wrong = await session.call(CREATE, {**args, "account": pf.PRIMARY, "confirm": confirm})
        assert wrong.startswith("Error:")
        replay = await session.call(CREATE, {**args, "confirm": confirm})
        assert replay.startswith("Error:")
        assert providers.mutations("hetzner") == []
        confirm = await _review(session, CREATE, args)
        receipt = json.loads(await session.call(CREATE, {**args, "confirm": confirm}))
        assert receipt["status"] == "success"
        assert receipt["group_id"] in staging.placement_groups.groups
    posts = providers.requests("hetzner", method="POST", path="/placement_groups")
    assert [(item["account"], item["body"]) for item in posts] == [
        (pf.STAGING, {"name": args["name"], "type": "spread",
         "labels": {"servonaut-placement-group-request": receipt["marker"]}}),
    ]


async def test_mcp_move_keeps_successful_removal_when_destination_fails(mcp, journey, providers):
    sandbox, staging = _sandbox(journey, providers, "dangerous")
    staging.script_placement_outcome(ADD, PlacementOutcome(fails=True))
    args = {"account": pf.STAGING, "server": pf.STOPPED_GROUPED.server_id}
    remove = {**args, "group_id": pf.STAGING_SOURCE.group_id}
    add = {**args, "group_id": pf.STAGING_TARGET.group_id}
    async with mcp(sandbox) as session:
        first = await _review(session, REMOVE_SERVER, remove)
        released = json.loads(await session.call(REMOVE_SERVER, {**remove, "confirm": first}))
        assert released["status"] == "success"
        assert staging.server(pf.STOPPED_GROUPED.server_id)["placement_group"] is None

        second = await _review(session, ADD_SERVER, add)
        failed = json.loads(await session.call(ADD_SERVER, {**add, "confirm": second}))
        assert failed["status"] == "failed"
        refused = await session.call(STATUS, {"receipt": failed, "account": pf.PRIMARY})
        assert refused.startswith("Error:")
        moved = await session.call(STATUS, {"receipt": {**failed, "account": pf.PRIMARY}})
        assert moved.startswith("Error:")
        checked = json.loads(await session.call(STATUS, {"receipt": failed}))
        assert checked["status"] == "failed"
        assert staging.server(pf.STOPPED_GROUPED.server_id)["placement_group"] is None

    server_id = pf.STOPPED_GROUPED.server_id
    assert [(item["account"], item["api_path"], item["body"]) for item in providers.mutations("hetzner")] == [
        (pf.STAGING, f"/servers/{server_id}/actions/{REMOVE}", None),
        (pf.STAGING, f"/servers/{server_id}/actions/{ADD}", {"placement_group": pf.STAGING_TARGET.group_id}),
    ]


async def test_mcp_grouped_create_confirms_once_and_preserves_partial_server_id(mcp, journey, providers):
    sandbox, staging = _sandbox(journey, providers, "dangerous")
    key = staging.seed_ssh_key(*DEPLOY_KEY)
    group_id = pf.STAGING_TARGET.group_id
    args = {
        "account": pf.STAGING, "name": "web-mcp-partial", "server_type": "cx23",
        "image": "debian-12", "location": "nbg1", "ssh_keys": [DEPLOY_KEY[0]],
        "placement_group_id": group_id,
    }
    async with mcp(sandbox) as session:
        foreign = await session.call(CREATE_SERVER, {**args, "placement_group_id": pf.PRIMARY_GROUP.group_id})
        assert foreign.startswith("Error:")
        first = await _review(session, CREATE_SERVER, args)
        refused = await session.call(CREATE_SERVER, {**args, "account": pf.PRIMARY, "confirm": first})
        assert refused.startswith("Error:")
        assert providers.mutations("hetzner") == []

        second = await _review(session, CREATE_SERVER, args)
        staging.placement_groups.omit_next_server_membership = True
        created = json.loads(await session.call(CREATE_SERVER, {**args, "confirm": second}))
        server = staging.server_named(args["name"])
        assert server is not None and server["placement_group"] is None
        assert (created["status"], created["group_id"], created["server_id"]) == (
            "partial", group_id, server["id"],
        )
        replay = await session.call(CREATE_SERVER, {**args, "confirm": second})
        assert replay.startswith("Error:")

    posts = providers.requests("hetzner", method="POST", path="/servers")
    assert len(posts) == 1
    assert posts[0]["status"] == 201 and posts[0]["account"] == pf.STAGING
    assert posts[0]["body"]["placement_group"] == group_id
    assert posts[0]["body"]["ssh_keys"] == [key["id"]]


@pytest.mark.skipif(
    not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"),
    reason="requires a Linux PID handle to signal exactly the owned MCP child",
)
async def test_mcp_observes_interrupted_launch_after_external_rename(mcp, journey, providers):
    sandbox, staging = _sandbox(journey, providers, "dangerous")
    staging.seed_ssh_key(*DEPLOY_KEY)
    group_id = pf.STAGING_TARGET.group_id
    original, renamed = "web-mcp-interrupted", "web-mcp-renamed"
    args = {
        "account": pf.STAGING, "name": original, "server_type": "cx23",
        "image": "debian-12", "location": "nbg1", "ssh_keys": [DEPLOY_KEY[0]],
        "placement_group_id": group_id,
    }
    before = {record["pid"] for record in armed_records(journey.armed_log)}
    async with mcp(sandbox) as first:
        children = [
            record["pid"] for record in armed_records(journey.armed_log)
            if record["pid"] not in before and "--mcp" in record.get("cmdline", [])
        ]
        assert len(children) == 1 and children[0] > 1 and children[0] not in {os.getpid(), os.getppid()}
        child = os.pidfd_open(children[0])
        try:
            approval = await _review(first, CREATE_SERVER, args)
            async with mcp(sandbox) as independent:
                fresh = await _review(independent, CREATE_SERVER, args)
                pause = staging.pause_grouped_launch()
                submitted = asyncio.create_task(first.call(CREATE_SERVER, {**args, "confirm": approval}))
                try:
                    assert await asyncio.to_thread(pause.arrived.wait, 25)
                    accepted = staging.server_named(original)
                    assert accepted is not None
                    server_id = accepted["id"]
                    marker = accepted["labels"][LAUNCH_MARKER]
                    signal.pidfd_send_signal(child, signal.SIGKILL)
                    staging.rename_server(server_id, renamed)
                    staging.server_page_size = 1
                finally:
                    pause.release()
                    submitted.cancel()
                    await asyncio.gather(submitted, return_exceptions=True)

                # A valid, unused review issued by another process cannot submit again.
                held = await independent.call(CREATE_SERVER, {**args, "confirm": fresh})
                assert held.startswith("Error:")
        finally:
            os.close(child)

    async with mcp(sandbox) as restarted:
        # A new preview or an ungrouped launch with the original name cannot bypass the fence.
        for attempt in (args, {key: value for key, value in args.items() if key != "placement_group_id"}):
            refused = await restarted.call(CREATE_SERVER, attempt)
            assert "Check grouped launch status" in refused
        status = json.loads(await restarted.call(LAUNCH_STATUS, {"name": original, "account": pf.STAGING}))
        assert status["status"] == "unknown" and status["server_id"] is None and status["action_id"] is None
        assert (status["observed_server_id"], status["group_id"]) == (server_id, group_id)
        assert status["name"] == original and status["observed_name"] == renamed
        assert status["marker"] == marker
        held = await restarted.call(CREATE_SERVER, args)
        assert "Check grouped launch status" in held

    posts = providers.requests("hetzner", method="POST", path="/servers")
    assert [(item["account"], item["status"], item["body"]["placement_group"]) for item in posts] == [
        (pf.STAGING, 201, group_id),
    ]
