"""Inspect and manage a private network with the Textual pilot."""

from __future__ import annotations

from ipaddress import IPv4Address, IPv4Network

import pytest

from e2e.harness import fleet as servers
from e2e.harness import network_fleet as fleet
from e2e.harness.controls import choose
from e2e.harness.hetzner_images import SECOND_SNAPSHOT_ID
from e2e.journeys.hetzner_images import IMAGES_BUTTON, PROJECT_SELECT, image_ids, seed_projects

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]

SCREEN = "HetznerNetworksScreen"
TABLE = "#hetzner_networks_table"
STATUS = "#hetzner_networks_status"
DETAIL = "#hetzner_networks_detail"
CHECK = "#btn_hetzner_networks_check"
ACTIONS = "#btn_hetzner_networks_actions"


async def test_manager_opens_both_inventories_with_project_scoped_reads(tui, seed, providers) -> None:
    seed_projects(seed, providers)
    fleet.seed_primary_networks(providers.hetzner)
    second = providers.hetzner_projects.get(fleet.SECOND)
    fleet.seed_second_network(second)
    manager_table = "#hetzner_mgr_table"
    second_server_id = str(servers.HZ_SECOND_WEB_1.server_id)

    async with tui(size=(100, 32)) as terminal:
        await terminal.nav("nav_hetzner_manage")
        await terminal.wait_for_screen("HetznerManagerScreen")
        await terminal.wait_until(
            lambda: any(second_server_id in row for row in terminal.table_rows(manager_table)),
            desc="a server from the second project",
        )
        row = next(i for i, cells in enumerate(terminal.table_rows(manager_table)) if second_server_id in cells)
        terminal.on_screen(manager_table).move_cursor(row=row)
        await terminal.press("w")
        await terminal.wait_for_screen(SCREEN)
        await terminal.wait_for_text(fleet.SECOND_RANGE, screen_only=True)
        await terminal.press("escape")
        await terminal.wait_for_screen("HetznerManagerScreen")

        await terminal.click(IMAGES_BUTTON)
        await terminal.wait_for_screen("HetznerImagesScreen")
        await choose(terminal, PROJECT_SELECT, fleet.SECOND)
        await terminal.wait_until(
            lambda: image_ids(terminal) == {SECOND_SNAPSHOT_ID}, desc="the second project's images",
        )
        await terminal.press("escape")
        await terminal.wait_for_screen("HetznerManagerScreen")

    assert providers.requests("hetzner", method="GET", path="/networks", account=fleet.SECOND)
    assert providers.requests("hetzner", method="GET", path="/images", account=fleet.SECOND)
    assert providers.mutations("hetzner") == []


async def test_network_review_and_attachment_readiness(tui, seed, providers) -> None:
    servers.seed_provider_fleet(providers, ovh=False)
    network_id, _ = fleet.seed_primary_networks(providers.hetzner)
    seed.config(hetzner=seed.hetzner_config())
    seed.cache(servers.cache_rows(servers.APP_1), fresh=True)
    providers.hetzner.plan_network_attachment("pending")

    async with tui() as terminal:
        await terminal.nav("nav_hetzner_networks")
        await terminal.wait_for_screen(SCREEN)
        await terminal.wait_until(lambda: len(terminal.table_rows(TABLE)) == 2, desc="network rows")
        await terminal.click("#btn_hetzner_networks_inspect")
        await terminal.wait_for_text(
            fleet.CLOUD_SUBNET, fleet.LEGACY_SUBNET, fleet.ROUTE_DESTINATION,
            fleet.MEMBER_ALIAS, fleet.LEGACY_IP, screen_only=True,
        )

        await terminal.click(ACTIONS)
        await terminal.wait_for_screen("HetznerNetworkActionsModal")
        await terminal.click("#btn_hetzner_network_delete")
        await terminal.wait_for_screen("HetznerNetworkConfirmation")
        await terminal.wait_for_text(
            "Affected members (2)", fleet.MEMBER_IP, fleet.LEGACY_IP, screen_only=True,
        )
        await terminal.press("escape")
        await terminal.wait_for_screen(SCREEN)
        assert providers.mutations("hetzner") == []

        await terminal.wait_until(lambda: not terminal.on_screen(ACTIONS).disabled, desc="actions enabled")
        await terminal.click(ACTIONS)
        await terminal.wait_for_screen("HetznerNetworkActionsModal")
        await terminal.click("#btn_hetzner_network_attach")
        await terminal.wait_for_screen("HetznerNetworkForm")
        await choose(terminal, "#hetzner_network_server_id", fleet.ATTACH_SERVER.name)
        await choose(terminal, "#hetzner_network_ip_range", fleet.LEGACY_SUBNET)
        await terminal.click("#btn_hetzner_network_review")
        await terminal.wait_for_screen("HetznerNetworkConfirmation")
        await terminal.wait_for_text(
            fleet.ATTACH_SERVER.name, "Automatic", fleet.LEGACY_SUBNET, screen_only=True,
        )
        await terminal.fill("#confirm_input", "attach")
        await terminal.click("#btn_confirm")
        await terminal.wait_for_screen(SCREEN)
        await terminal.wait_for_text("Network operation pending", screen_only=True)
        await terminal.wait_until(
            lambda: terminal.is_reachable(terminal.on_screen(CHECK))
            and not terminal.on_screen(ACTIONS).disabled,
            desc="status check and network actions available",
        )

        server_id = fleet.ATTACH_SERVER.server_id
        providers.hetzner.settle_network_attachment(network_id, server_id, ready=False)
        await terminal.click(CHECK)
        await terminal.wait_until(
            lambda: bool(providers.requests("hetzner", path="/servers/actions/\\d+")),
            desc="check after action completion",
        )
        await terminal.wait_until(lambda: not terminal.on_screen(CHECK).disabled, desc="check finished")
        assert "pending" in terminal.on_screen(STATUS).render().plain
        await terminal.wait_until(
            lambda: "attaching" in terminal.on_screen(DETAIL).render().plain,
            desc="membership still attaching after action completion",
        )

        providers.hetzner.settle_network_attachment(network_id, server_id, ready=True)
        await terminal.click(CHECK)
        await terminal.wait_for_text("Network operation completed", "Members (3)", screen_only=True)
        assert "attaching" not in terminal.on_screen(DETAIL).render().plain

    assert [request["body"] for request in providers.mutations("hetzner")] == [
        {"network": network_id, "ip_range": fleet.LEGACY_SUBNET},
    ]
    address = providers.hetzner.server(fleet.ATTACH_SERVER.server_id)["private_net"][0]["ip"]
    assert IPv4Address(address) in IPv4Network(fleet.LEGACY_SUBNET)
