"""Open one local MCP session with all Hetzner workspaces configured."""

from __future__ import annotations

import json

import pytest

from e2e.harness import (
    fleet,
    hetzner_dns,
    hetzner_firewalls,
    hetzner_floating_ips,
    hetzner_images,
    hetzner_robot,
    hetzner_storage_boxes,
    hetzner_volumes,
    load_balancer_fleet,
    network_fleet,
    placement_fleet,
)
from e2e.harness.cloudtrail_stub import CloudTrailStub
from e2e.sandbox.scenarios import ScenarioSeeder
from e2e.sandbox.state import MULTI_ACCOUNT

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio, pytest.mark.needs_sshd]


async def test_combined_hetzner_catalog_starts_and_serves_project_reads(
    mcp, journey, fake_cloud, providers, moto, sshd,
) -> None:
    sandbox = journey.new_sandbox()
    cloudtrail = CloudTrailStub().start()
    try:
        ScenarioSeeder(
            home=sandbox.home, moto=moto, cloudtrail=cloudtrail, providers=providers,
            world=sshd, api_url=fake_cloud.url, fake_cloud=fake_cloud,
        ).seed(MULTI_ACCOUNT)
    finally:
        cloudtrail.stop()

    staging = fleet.HETZNER_SECOND_ACCOUNT
    project_reads = {
        "hetzner_list_servers": str(fleet.HZ_SECOND_WEB_1.server_id),
        "hetzner_list_images": str(hetzner_images.SECOND_SNAPSHOT_ID),
        "hetzner_list_networks": network_fleet.NETWORK_NAME,
        "hetzner_list_placement_groups": str(placement_fleet.STAGING_TARGET.group_id),
        "hetzner_list_volumes": str(hetzner_volumes.SECOND_VOLUME),
        "hetzner_list_firewalls": hetzner_firewalls.SHARED_FIREWALL_NAME,
        "hetzner_list_floating_ips": str(hetzner_floating_ips.STAGING_IP),
        "hetzner_list_load_balancers": str(load_balancer_fleet.SECOND_BALANCER),
        "hetzner_list_dns_zones": str(hetzner_dns.STAGING_ZONE_ID),
        "hetzner_list_storage_boxes": str(hetzner_storage_boxes.STAGING_BOX),
    }
    async with mcp(sandbox) as session:
        names = set(await session.tool_names())
        assert project_reads.keys() <= names
        for tool, expected in project_reads.items():
            reply = await session.call(tool, {"account": staging})
            assert expected in reply, (tool, reply)

        cleanup = json.loads(await session.call("hetzner_preview_disposable_cleanup", {"account": staging}))
        assert cleanup["account"] == staging and cleanup["candidates"] == []
        for kind in ("snapshot", "rebuild"):
            receipt = await session.call(f"hetzner_get_{kind}_status", {
                "account": staging, "server_id": fleet.HZ_SECOND_WEB_1.server_id,
            })
            assert "receipt" in receipt.lower() and "Error:" in receipt

        robot = await session.call("hetzner_robot_list_servers", {"account": hetzner_robot.STAGING})
        assert str(hetzner_robot.STAGED_NUMBER) in robot
        assert str(hetzner_robot.SHARED_NUMBER) not in robot

    assert providers.mutations() == []
