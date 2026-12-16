"""Journey: change project images through local MCP with explicit approval."""

from __future__ import annotations

import asyncio
import json
import os
import signal
from copy import deepcopy
from typing import Any

import pytest

from e2e.harness import fleet
from e2e.harness.fake_providers.hetzner import PRIMARY_LABEL
from e2e.harness.hetzner_images import (
    AVAILABLE_BACKUP_ID,
    PRIMARY_SNAPSHOT_ID,
    SECOND_SNAPSHOT_ID,
    seed_snapshot_mutation_cases,
)
from e2e.harness.processes import McpSession, armed_records, belongs_to_sandbox
from e2e.harness.seed import HomeSeeder
from e2e.journeys.hetzner_images import STAGING, seed_projects

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]


async def _stage(session: McpSession, tool: str, args: dict[str, Any]) -> dict[str, Any]:
    response = await session.call(tool, args)
    assert response.startswith("{"), response
    staged = json.loads(response)
    assert staged["status"] == "confirmation_required"
    assert staged["account"] == args["account"]
    return staged


async def _apply(session: McpSession, tool: str, args: dict[str, Any]) -> dict[str, Any]:
    staged = await _stage(session, tool, args)
    return json.loads(await session.call(tool, {**args, "confirm": staged["confirm"]}))


async def test_clone_observation_keeps_the_fence_when_the_confirming_mcp_server_dies(
    mcp, journey, fake_cloud, providers,
) -> None:
    sandbox = journey.new_sandbox()
    seed_projects(HomeSeeder(sandbox.home, api_url=fake_cloud.url), providers, guard_level="dangerous")
    project = providers.hetzner_projects.get(STAGING)
    create_tool = "hetzner_clone_snapshot"
    status_tool = "hetzner_get_clone_status"
    target = {"name": "snapshot-clone", "account": STAGING}
    args = {
        **target, "image_id": SECOND_SNAPSHOT_ID, "server_type": "cax11",
        "location": "fsn1", "ssh_keys": [], "allow_no_ssh_keys": True,
    }
    hold = providers.hold_next_accepted_post("hetzner", account=STAGING, path="/servers")
    before = len(armed_records(journey.armed_log))
    try:
        async with mcp(sandbox) as session:
            staged = await _stage(session, create_tool, args)
            assert providers.mutations("hetzner") == []
            (child,) = [
                record for record in armed_records(journey.armed_log)[before:]
                if "--mcp" in record["cmdline"]
            ]
            pid = child["pid"]
            assert belongs_to_sandbox(pid, sandbox.base)
            confirmed = {**args, "confirm": staged["confirm"]}
            submission = asyncio.create_task(session.call(create_tool, confirmed))
            try:
                accepted = await asyncio.to_thread(hold.accepted.wait, 15)
                assert accepted, "The fake never accepted the clone"
                assert not submission.done(), "MCP must still be waiting for the provider's reply"
                os.kill(pid, signal.SIGKILL)
            finally:
                submission.cancel()
                await asyncio.gather(submission, return_exceptions=True)
    finally:
        hold.release.set()

    (submitted,) = providers.mutations("hetzner")
    assert (submitted["account"], submitted["method"], submitted["api_path"], submitted["status"]) == (
        STAGING, "POST", "/servers", 201,
    )
    server = project.server_named(target["name"])
    assert server is not None
    assert providers.hetzner.server_named(target["name"]) is None
    marker = staged["marker"]
    assert marker in submitted["body"]["labels"].values()
    assert submitted["body"]["image"] == SECOND_SNAPSHOT_ID

    async with mcp(sandbox) as restarted:
        replay = await restarted.call(create_tool, confirmed)
        assert replay.startswith("Error:") and "confirmation token" in replay.lower(), replay
        restage = await restarted.call(create_tool, args)
        assert restage.startswith("Error:") and "status" in restage.lower(), restage
        assert providers.mutations("hetzner") == [submitted]
        by_target = json.loads(await restarted.call(status_tool, target))
        by_marker = json.loads(await restarted.call(status_tool, {**target, "marker": marker}))
        for receipt in (by_target, by_marker):
            _unknown_clone(receipt, marker, server["id"])

        # Replace the accepted server outside the app and copy its label and
        # source image. The new server still cannot provide the lost response.
        impostor = {**deepcopy(server), "id": server["id"] + 100}
        with project._lock:
            project.servers.pop(server["id"])
            project.servers[impostor["id"]] = impostor
        observed = json.loads(await restarted.call(
            status_tool, {**target, "marker": marker, "server_id": impostor["id"]},
        ))
        _unknown_clone(observed, marker, impostor["id"])
        with project._lock:
            project.servers.pop(impostor["id"])
        repeated = await restarted.call(create_tool, args)
        assert repeated.startswith("Error:") and "status" in repeated.lower()

    lookups = providers.requests("hetzner", method="GET", path="/servers", account=STAGING)
    assert any(marker in request["query"].get("label_selector", "") for request in lookups)
    assert providers.mutations("hetzner") == [submitted]


def _unknown_clone(receipt: dict[str, Any], marker: str, candidate_id: int) -> None:
    assert (receipt["status"], receipt["account"], receipt["marker"]) == ("unknown", STAGING, marker)
    assert receipt["server_id"] is receipt["action_id"] is receipt["accepted"] is None
    assert receipt["server"] is None
    assert receipt["observed_server_id"] == candidate_id


async def test_readonly_allows_snapshot_status_and_blocks_mutations(
    mcp, journey, fake_cloud, providers
) -> None:
    sandbox = journey.new_sandbox()
    seed_projects(HomeSeeder(sandbox.home, api_url=fake_cloud.url), providers)
    target = {"image_id": SECOND_SNAPSHOT_ID, "account": STAGING}
    writes = {
        "hetzner_create_snapshot": {
            "server_id": fleet.HZ_SECOND_WEB_1.server_id,
            "description": "Before maintenance",
            "account": STAGING,
        },
        "hetzner_update_image": {**target, "description": "After maintenance"},
        "hetzner_set_image_protection": {**target, "delete_protected": True},
        "hetzner_delete_image": target,
        "hetzner_convert_backup": target,
        "hetzner_clone_snapshot": {**target, "name": "clone-1"},
    }

    async with mcp(sandbox) as session:
        for tool, args in writes.items():
            refused = await session.call(tool, args)
            assert refused == f"Blocked: Tool '{tool}' not available in readonly mode"
        status = json.loads(await session.call("hetzner_get_snapshot_status", {
            "server_id": fleet.HZ_CACHE_1.server_id,
            "image_id": PRIMARY_SNAPSHOT_ID,
        }))

    assert status["status"] == "success"
    assert status["image_id"] == PRIMARY_SNAPSHOT_ID
    assert status["account"] == PRIMARY_LABEL
    assert providers.requests(
        "hetzner", method="GET", path=f"/images/{PRIMARY_SNAPSHOT_ID}", account=PRIMARY_LABEL,
    )
    assert providers.mutations("hetzner") == []


async def test_confirmed_image_edits_protection_and_conversion(mcp, journey, fake_cloud, providers) -> None:
    sandbox = journey.new_sandbox()
    seed = HomeSeeder(sandbox.home, api_url=fake_cloud.url)
    seed_projects(seed, providers, guard_level="dangerous")
    seed_snapshot_mutation_cases(providers)
    target = {"image_id": SECOND_SNAPSHOT_ID, "account": STAGING}
    description = "After maintenance"
    labels = {"purpose": "restore"}
    edit = {**target, "description": description, "labels": labels}

    async with mcp(sandbox) as session:
        staged = await _stage(session, "hetzner_update_image", edit)
        assert staged["target"] == f"{STAGING}/image/{SECOND_SNAPSHOT_ID}"
        switched = await session.call(
            "hetzner_update_image", {**edit, "account": PRIMARY_LABEL, "confirm": staged["confirm"]},
        )
        assert switched.startswith("Error:") and "project" in switched.lower()
        assert providers.mutations("hetzner") == []

        staged = await _stage(session, "hetzner_update_image", edit)
        confirmed = {**edit, "confirm": staged["confirm"]}
        updated = json.loads(await session.call("hetzner_update_image", confirmed))
        assert (updated["status"], updated["account"]) == ("success", STAGING)
        replayed = await session.call("hetzner_update_image", confirmed)
        assert replayed.startswith("Error:")

        protected = await _apply(
            session, "hetzner_set_image_protection", {**target, "delete_protected": True},
        )
        assert protected["status"] == "success"
        before = providers.mutations("hetzner")
        refused = await session.call("hetzner_delete_image", target)
        assert refused.startswith("Error:") and "protected" in refused.lower()
        assert providers.mutations("hetzner") == before

        unprotected = await _apply(
            session, "hetzner_set_image_protection", {**target, "delete_protected": False},
        )
        assert unprotected["status"] == "success"
        deleted = await _apply(session, "hetzner_delete_image", target)
        assert deleted["status"] == "success"

        conversion = {"image_id": AVAILABLE_BACKUP_ID, "account": PRIMARY_LABEL}
        staged = await _stage(session, "hetzner_convert_backup", conversion)
        assert "billed" in staged["billing"].lower()
        converted = json.loads(await session.call(
            "hetzner_convert_backup", {**conversion, "confirm": staged["confirm"]},
        ))
        assert converted["status"] == "success"
        assert converted["image_id"] == AVAILABLE_BACKUP_ID
        assert converted["image"]["type"] == "snapshot"

    image_path = f"/images/{SECOND_SNAPSHOT_ID}"
    mutations = providers.mutations("hetzner")
    assert [(event["account"], event["method"], event["api_path"]) for event in mutations] == [
        (STAGING, "PUT", image_path),
        (STAGING, "POST", f"{image_path}/actions/change_protection"),
        (STAGING, "POST", f"{image_path}/actions/change_protection"),
        (STAGING, "DELETE", image_path),
        (PRIMARY_LABEL, "PUT", f"/images/{AVAILABLE_BACKUP_ID}"),
    ]
    assert [event["body"] for event in mutations] == [
        {"description": description, "labels": labels},
        {"delete": True},
        {"delete": False},
        None,
        {"type": "snapshot"},
    ]
