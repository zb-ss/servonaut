"""Drive volume reviews, guards and status through the local MCP process."""

from __future__ import annotations

import json
from typing import Any

import pytest

from e2e.harness import fleet
from e2e.harness.fake_providers.hetzner import PRIMARY_LABEL
from e2e.harness.hetzner_volumes import ATTACHED_VOLUME, READONLY_PROJECT, SECOND_VOLUME
from e2e.harness.processes import McpSession
from e2e.journeys.hetzner_volumes import STAGING, command, payload, review, volume_home

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]

_CREATE = "hetzner_create_volume"
_ATTACH = "hetzner_attach_volume"
_STATUS = "hetzner_get_volume_action_status"


async def stage(session: McpSession, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
    response = await session.call(tool, arguments)
    assert response.startswith("{"), response
    preview = json.loads(response)
    assert preview["status"] == "confirmation_required"
    assert preview["account"] == arguments["account"]
    return preview


async def test_mcp_reads_legacy_assignees_and_existing_pending_actions_in_readonly(
    mcp, cli, journey, fake_cloud, providers,
) -> None:
    sandbox = volume_home(journey, providers, api_url=fake_cloud.url)
    staging = providers.hetzner_projects.get(STAGING)
    staging.script_next_volume(running_reads=None)
    create = ("create", "pending-storage", "--size", "24", "--location", "hel1")
    preview = review(cli, sandbox, *create, account=STAGING)
    pending = payload(command(cli, sandbox, *create, "--confirm", preview["confirm"], account=STAGING))
    assert pending["status"] == "pending"
    marker = pending["marker"]
    action_id = pending["action_id"]
    assert action_id
    (submitted,) = providers.mutations("hetzner")
    args = {"operation": "create", "target": "pending-storage", "account": STAGING}
    async with mcp(sandbox) as session:
        listed = json.loads(await session.call("hetzner_list_volumes", {"account": STAGING}))
        assert {row["id"] for row in listed["volumes"]} == {SECOND_VOLUME, pending["volume_id"]}
        legacy = json.loads(await session.call("hetzner_get_volume", {
            "volume_id": ATTACHED_VOLUME, "account": PRIMARY_LABEL,
        }))["volume"]
        assert legacy["assignee"] == {"id": fleet.HZ_CACHE_1.server_id, "type": "server"}
        unresolved = json.loads(await session.call("hetzner_list_pending_volume_actions", {"account": STAGING}))
        assert any(item["marker"] == marker for item in unresolved["actions"])
        status = json.loads(await session.call(_STATUS, args))
        assert (status["status"], status["marker"]) == ("pending", marker)

        for tool, attempted in (
            (_CREATE, {"name": "guarded", "size": 24, "location": "hel1"}),
            (_ATTACH, {"volume_id": SECOND_VOLUME, "server_id": fleet.HZ_SECOND_WEB_1.server_id}),
            ("hetzner_grow_volume", {"volume_id": SECOND_VOLUME, "size": 32}),
            ("hetzner_delete_volume", {"volume_id": SECOND_VOLUME}),
        ):
            blocked = await session.call(tool, {**attempted, "account": STAGING})
            assert blocked == f"Blocked: Tool '{tool}' not available in readonly mode"
        assert providers.mutations("hetzner") == [submitted]

    staging.settle_volume_action(action_id)
    async with mcp(sandbox) as restarted:
        status = json.loads(await restarted.call(_STATUS, {**args, "marker": marker}))
    assert (status["status"], status["account"], status["volume_id"]) == ("success", STAGING, pending["volume_id"])
    assert providers.mutations("hetzner") == [submitted]


async def test_mcp_exact_confirmation_attaches_once_with_a_typed_assignee(mcp, journey, fake_cloud, providers) -> None:
    sandbox = volume_home(journey, providers, guard_level="dangerous", api_url=fake_cloud.url)
    server_id = fleet.HZ_SECOND_WEB_1.server_id
    args = {"volume_id": SECOND_VOLUME, "server_id": server_id, "account": STAGING}
    async with mcp(sandbox) as session:
        preview = await stage(session, _ATTACH, args)
        assert str(SECOND_VOLUME) in preview["confirmation_target"]
        wrong = await session.call(
            _ATTACH, {**args, "account": PRIMARY_LABEL, "confirm": preview["confirm"]},
        )
        assert wrong.startswith("Error:")
        stale = await session.call(_ATTACH, {**args, "confirm": preview["confirm"]})
        assert stale.startswith("Error:")
        assert providers.mutations("hetzner") == []

        preview = await stage(session, _ATTACH, args)
        approved = {**args, "confirm": preview["confirm"]}
        receipt = json.loads(await session.call(_ATTACH, approved))
        assert (receipt["status"], receipt["account"]) == ("success", STAGING)
        assert receipt["volume"]["assignee"] == {"id": server_id, "type": "server"}
        second = await session.call(_ATTACH, approved)
        assert second.startswith("Error:"), second
    (post,) = providers.mutations("hetzner")
    assert (post["account"], post["method"], post["api_path"], post["body"]) == (
        STAGING, "POST", f"/volumes/{SECOND_VOLUME}/actions/attach",
        {"assignee": {"id": server_id, "type": "server"}, "automount": False},
    )


async def test_mcp_provider_rejection_with_a_readonly_token_preserves_volume_inventory(
    mcp, journey, fake_cloud, providers,
) -> None:
    sandbox = volume_home(journey, providers, guard_level="dangerous", api_url=fake_cloud.url)
    args = {"account": READONLY_PROJECT, "name": "storage-denied", "location": "fsn1", "size": 24}
    async with mcp(sandbox) as session:
        before = json.loads(await session.call("hetzner_list_volumes", {"account": args["account"]}))
        preview = await stage(session, _CREATE, args)
        refused = await session.call(_CREATE, {**args, "confirm": preview["confirm"]})
        assert refused.startswith("Error:") or json.loads(refused)["status"] == "failed", refused
        after = json.loads(await session.call("hetzner_list_volumes", {"account": args["account"]}))
    assert before == after
    (attempt,) = providers.mutations("hetzner")
    assert (attempt["account"], attempt["method"], attempt["api_path"], attempt["status"]) == (
        READONLY_PROJECT, "POST", "/volumes", 403,
    )
