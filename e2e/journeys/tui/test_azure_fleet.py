"""Journey: Azure servers in the fleet, over SSH and powered from the app.

Two accounts in two directories, three subscriptions and five servers are
listed: the first account signs in with the machine's Azure login, ``ops`` as
an app registration. SSH reaches ``web-1`` of the shop subscription through the
bastion. Stop asks first and deallocates; while Azure's listing still shows the
old state, the app takes it from the machine itself, and the released address
goes once the listing has caught up. A machine that was deleted and created
again under its name is never touched.
"""

from __future__ import annotations

from typing import Any

import pytest

from e2e.harness import azure_fleet, fleet
from e2e.harness.fake_providers import azure

pytestmark = [pytest.mark.e2e_pr, pytest.mark.needs_sshd, pytest.mark.asyncio]

EVERY_SERVER = (
    azure_fleet.SHOP_WEB_1, azure_fleet.SHOP_DB_1, azure_fleet.SHOP_BATCH_1,
    azure_fleet.LAB_WEB_1, azure_fleet.TOOLS_BUILD_1,
)


def seed_azure(seed, moto, providers, journey, **settings: Any) -> None:
    """One AWS server beside the Azure fleet; *settings* go to the config."""
    moto.seed_fleet([fleet.APP_1])
    seed.cache(fleet.cache_rows(fleet.APP_1), fresh=True)
    azure.seed_fleet(providers.azure)
    azure_fleet.install_az(journey.shims)
    settings.setdefault("azure", azure_fleet.azure_config())
    seed.config(
        aws=seed.aws_config(regions=[fleet.APP_1.region]),
        # The shortest wait between two state reads after a power action.
        power_poll_interval_seconds=0.2,
        **settings,
    )


def vm(providers, subscription: str, name: str) -> Any:
    return providers.azure.subscriptions[subscription].vm_named(name)


def rows(t: Any) -> dict[str, str]:
    """``{instance id: name}`` of the rows on screen, in the table's order."""
    from servonaut.widgets.instance_table import InstanceTable

    table = t.on_screen(InstanceTable)
    names = [row[1] for row in t.table_rows(InstanceTable)]
    return {
        instance["id"]: name
        for instance, name in zip(table._filtered_instances, names, strict=True)
    }


def instance(t: Any, instance_id: str) -> dict:
    return next(i for i in t.app.instances if i["id"] == instance_id)


async def wait_for_servers(t: Any, *wanted: str) -> None:
    await t.wait_until(
        lambda: set(wanted or EVERY_SERVER) <= set(rows(t)), desc="the Azure servers"
    )


def power_requests(providers) -> list[tuple[str, str]]:
    """``(machine, action)`` of every power request Azure received."""
    return [
        tuple(entry["api_path"].split("/")[-2:])
        for entry in providers.requests(
            "azure", method="POST", path=r".*/virtualMachines/[^/]+/(start|deallocate|restart)"
        )
    ]


def screen_words(t: Any) -> str:
    """What the screen's texts say, without the line breaks they are drawn with."""
    from textual.widgets import Static

    return " ".join(" ".join(str(s.render()) for s in t.screen.query(Static)).split())


async def _select(t: Any, instance_id: str) -> None:
    """Move the fleet cursor to a server by id: two of them share a name."""
    table = await t.focus_instance_table()
    target = list(rows(t)).index(instance_id)
    for _ in range(len(rows(t)) + 1):
        if table.cursor_row == target:
            break
        await t.press("down" if table.cursor_row < target else "up")
    await t.wait_until(
        lambda: table.get_selected_instance()["id"] == instance_id, desc=f"cursor on {instance_id}"
    )


async def _open_server(t: Any, instance_id: str) -> None:
    await wait_for_servers(t)
    await _select(t, instance_id)
    await t.press("enter")
    await t.wait_for_screen("ServerActionsScreen")
    await t.wait_until(lambda: t.find("#btn_power_start"), desc="the power card")


async def _back_to_fleet(t: Any) -> None:
    await t.nav("nav_list")
    await t.wait_for_screen("InstanceListScreen")


async def _ask(t: Any, action: str) -> str:
    """Press a power button; the question the app asks."""
    await t.wait_until(
        lambda: t.on_screen(f"#btn_power_{action}").disabled is False, desc=f"{action} enabled"
    )
    await t.click(f"#btn_power_{action}")
    await t.wait_for_screen("PowerActionConfirmModal")
    await t.wait_until(lambda: t.focused_id() == "btn_power_confirm_no", desc="No focused")
    return screen_words(t)


async def _confirm(t: Any) -> None:
    await t.click("#btn_power_confirm_yes")
    await t.wait_for_screen("ServerActionsScreen")


def _refreshed(t: Any) -> int:
    return sum(message.startswith("Azure refreshed") for _, message in t.toasts())


async def _refresh(t: Any) -> None:
    """List again and wait until the answer is in the table."""
    seen = _refreshed(t)
    await t.focus_instance_table()
    await t.press("r")
    await t.wait_until(lambda: _refreshed(t) > seen, desc="the refresh finished")


async def test_list_connect_and_power_azure_servers(
    tui, seed, moto, providers, sshd, journey
):
    from servonaut.screens.instance_list import FleetChip

    azure_fleet.install_ssh(sshd, seed.home)
    seed_azure(seed, moto, providers, journey, **azure_fleet.ssh_config())
    shop = providers.azure.subscriptions[azure.SHOP_SUBSCRIPTION]
    web_1 = vm(providers, azure.SHOP_SUBSCRIPTION, "web-1")
    lab_web_1 = vm(providers, azure.LAB_SUBSCRIPTION, "web-1")
    build_1 = vm(providers, azure.TOOLS_SUBSCRIPTION, "build-1")

    async with tui() as t:
        await wait_for_servers(t)
        await t.wait_for_text(azure_fleet.DB_1, azure_fleet.BUILD_1, azure_fleet.TITLE)
        assert len(rows(t)) == len(EVERY_SERVER) + 1  # and the AWS server

        chip = next(c for c in t.find(FleetChip) if (c.group, c.value) == ("provider", "azure"))
        await t.click(chip)
        await t.wait_until(
            lambda: sorted(rows(t).values()) == azure_fleet.NAMES, desc="only Azure's servers"
        )
        await t.focus_instance_table()
        await t.press("x")
        await wait_for_servers(t)

        await _select(t, azure_fleet.SHOP_WEB_1)
        await t.press("s")
        await t.wait_for_toast("SSH session launched for web-1")
        await t.wait_until(lambda: sshd.target.sessions("shell"), desc="a shell on the server")
        # The machine's own administrator wins over the account's SSH user.
        target = f"{web_1.admin_username}@{azure.SHOP_WEB_1_PRIVATE_IP}"
        assert any(target in call.argv for call in journey.shims.calls("ssh"))

        # Stop: Azure's listing keeps the old state and address for a while.
        shop.stale_graph = True
        await _open_server(t, azure_fleet.SHOP_WEB_1)
        await t.wait_for_text("Subscription", "Resource group", "shop-rg", screen_only=True)
        question = await _ask(t, "stop")
        assert "shop-rg" in question, question
        assert "Azure deallocates the server" in question, question
        assert "A dynamic public IP address is released" in question, question
        assert power_requests(providers) == []
        await _confirm(t)
        await t.wait_for_toast(rf"^Stopped {azure_fleet.WEB_1}\.$")
        assert (web_1.power, web_1.public_ip) == ("deallocated", None)

        await _back_to_fleet(t)
        await _refresh(t)
        stopped = instance(t, azure_fleet.SHOP_WEB_1)
        assert (stopped["state"], stopped["public_ip"]) == ("stopped", "9.9.9.9")

        shop.sync()
        await _refresh(t)
        stopped = instance(t, azure_fleet.SHOP_WEB_1)
        assert (stopped["state"], stopped["public_ip"]) == ("stopped", None)

        # Start of the deallocated server of the app registration's account.
        await _open_server(t, azure_fleet.TOOLS_BUILD_1)
        await _ask(t, "start")
        await _confirm(t)
        await t.wait_for_toast(rf"^Started {azure_fleet.BUILD_1}\.$")
        assert build_1.power == "running"
        await _back_to_fleet(t)

        # Reboot: the other web-1 only.
        await _open_server(t, azure_fleet.LAB_WEB_1)
        await _ask(t, "reboot")
        await _confirm(t)
        await t.wait_for_toast(rf"^Reboot sent to {azure_fleet.WEB_1}\.$")

        # Deleted and created again under the same name: the row is another machine.
        lab_web_1.recreate()
        await _ask(t, "stop")
        await _confirm(t)
        await t.wait_for_toast(
            rf"^Could not stop {azure_fleet.WEB_1}: This server no longer exists in Azure\.",
            severity="error",
        )
        assert lab_web_1.power == "running"

    assert power_requests(providers) == [
        ("web-1", "deallocate"), ("build-1", "start"), ("web-1", "restart"),
    ]
