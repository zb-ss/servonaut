"""Journey: Google Cloud servers in the fleet, over SSH and powered from the app.

Two accounts, three projects and four servers are listed: the first account
signs in with the machine's Google login, ``lab`` with a key file. The
provider's chip narrows the table to them. SSH reaches ``web-1`` of the shop
project through the bastion (a connection rule on the project) as the
account's user. Stop asks first and releases the temporary address, Reboot
resets the server, and Start resumes the suspended one.
"""

from __future__ import annotations

from typing import Any

import pytest

from e2e.harness import fleet, gcp_fleet
from e2e.harness.fake_providers import gcp

pytestmark = [pytest.mark.e2e_pr, pytest.mark.needs_sshd, pytest.mark.asyncio]


def _seed(seed, sshd, moto, providers) -> None:
    moto.seed_fleet([fleet.APP_1])
    seed.cache(fleet.cache_rows(fleet.APP_1), fresh=True)
    gcp.seed_fleet(providers.gcp)
    gcp_fleet.install_sign_ins(seed.home, providers)
    gcp_fleet.install_ssh(sshd, seed.home)
    seed.config(
        aws=seed.aws_config(regions=[fleet.APP_1.region]),
        gcp=gcp_fleet.gcp_config(),
        # The shortest wait between two state reads after a power action.
        power_poll_interval_seconds=0.2,
        **gcp_fleet.ssh_config(),
    )


def _rows(t: Any) -> dict[str, str]:
    """``{instance id: name}`` of the rows on screen, in the table's order."""
    from servonaut.widgets.instance_table import InstanceTable

    table = t.on_screen(InstanceTable)
    names = [row[1] for row in t.table_rows(InstanceTable)]
    return {
        instance["id"]: name
        for instance, name in zip(table._filtered_instances, names, strict=True)
    }


async def _wait_for_fleet(t: Any) -> None:
    wanted = {
        gcp_fleet.SHOP_WEB_1: gcp_fleet.WEB_1,
        gcp_fleet.SHOP_DB_1: gcp_fleet.DB_1,
        gcp_fleet.LAB_WEB_1: gcp_fleet.WEB_1,
        gcp_fleet.TOOLS_BUILD_1: gcp_fleet.BUILD_1,
    }
    await t.wait_until(
        lambda: wanted.items() <= _rows(t).items(), desc="the Google Cloud servers"
    )


async def _select(t: Any, instance_id: str) -> None:
    """Move the fleet cursor to a server by id: two of them share a name."""
    table = await t.focus_instance_table()
    target = list(_rows(t)).index(instance_id)
    for _ in range(len(_rows(t)) + 1):
        if table.cursor_row == target:
            break
        await t.press("down" if table.cursor_row < target else "up")
    await t.wait_until(
        lambda: table.get_selected_instance()["id"] == instance_id, desc=f"cursor on {instance_id}"
    )


async def _open_server(t: Any, instance_id: str) -> None:
    await _wait_for_fleet(t)
    await _select(t, instance_id)
    await t.press("enter")
    await t.wait_for_screen("ServerActionsScreen")
    await t.wait_until(lambda: t.find("#btn_power_start"), desc="the power card")


async def _back_to_fleet(t: Any) -> None:
    await t.nav("nav_list")
    await t.wait_for_screen("InstanceListScreen")


async def _power(t: Any, action: str) -> None:
    await t.wait_until(
        lambda: t.on_screen(f"#btn_power_{action}").disabled is False, desc=f"{action} enabled"
    )
    await t.click(f"#btn_power_{action}")
    await t.wait_for_screen("PowerActionConfirmModal")
    await t.wait_until(lambda: t.focused_id() == "btn_power_confirm_no", desc="No focused")
    await t.click("#btn_power_confirm_yes")
    await t.wait_for_screen("ServerActionsScreen")


def _power_calls(providers) -> list[tuple[str, str]]:
    """``(account, call)`` of every power request Google received."""
    calls = []
    for entry in providers.requests("gcp", method="POST"):
        parts = entry["api_path"].split("/")
        if "instances" in parts and parts[-1] in ("start", "stop", "reset", "resume"):
            calls.append((entry["account"], f"{parts[-2]}/{parts[-1]}"))
    return calls


async def test_list_filter_connect_and_power_google_cloud_servers(
    tui, seed, moto, providers, sshd, journey
):
    from servonaut.screens.instance_list import FleetChip

    _seed(seed, sshd, moto, providers)
    cloud = providers.gcp
    web_1 = cloud.projects[gcp.SHOP_PROJECT].instance_named("web-1")
    build_1 = cloud.projects[gcp.TOOLS_PROJECT].instance_named("build-1")

    async with tui() as t:
        await _wait_for_fleet(t)
        await t.wait_for_text(gcp_fleet.DB_1, gcp_fleet.BUILD_1, gcp_fleet.TITLE)
        assert len(_rows(t)) == 5  # and the AWS server

        chip = next(c for c in t.find(FleetChip) if (c.group, c.value) == ("provider", "gcp"))
        await t.click(chip)
        await t.wait_until(
            lambda: sorted(_rows(t).values()) == gcp_fleet.NAMES, desc="only Google Cloud's servers"
        )
        await t.focus_instance_table()
        await t.press("x")
        await _wait_for_fleet(t)

        # SSH: through the bastion, as the user of the account.
        await _select(t, gcp_fleet.SHOP_WEB_1)
        await t.press("s")
        await t.wait_for_toast("SSH session launched for web-1")
        await t.wait_until(lambda: sshd.target.sessions("shell"), desc="a shell on the server")
        target = f"{gcp_fleet.PRIMARY_SSH_USER}@{gcp.SHOP_WEB_1_PRIVATE_IP}"
        assert any(target in call.argv for call in journey.shims.calls("ssh"))
        logins = sshd.target.sessions("auth")
        assert logins and all(
            a["accepted"] and a["user"] == gcp_fleet.PRIMARY_SSH_USER for a in logins
        )

        # Stop: the temporary address is released.
        await _open_server(t, gcp_fleet.SHOP_WEB_1)
        await t.wait_for_text(gcp_fleet.TITLE)
        await _power(t, "stop")
        await t.wait_for_toast(rf"^Stopped {gcp_fleet.WEB_1}\.$")
        await t.wait_until(
            lambda: t.on_screen("#btn_power_start").disabled is False, desc="Start enabled"
        )
        assert (web_1.status, web_1.public_ip, web_1.released_ip) == ("TERMINATED", None, "9.9.9.9")
        await _back_to_fleet(t)
        await t.wait_until(
            lambda: _state(t, gcp_fleet.SHOP_WEB_1) == "stopped", desc="the row reads stopped"
        )

        # Reboot: a reset of the other web-1 only.
        await _open_server(t, gcp_fleet.LAB_WEB_1)
        await _power(t, "reboot")
        await t.wait_for_toast(rf"^Reboot sent to {gcp_fleet.WEB_1}\.$")
        await _back_to_fleet(t)

        # Start of a suspended server resumes it.
        await _open_server(t, gcp_fleet.TOOLS_BUILD_1)
        await _power(t, "start")
        await t.wait_for_toast(rf"^Started {gcp_fleet.BUILD_1}\.$")
        assert build_1.status == "RUNNING"

    assert _power_calls(providers) == [
        (gcp_fleet.PRIMARY, f"{gcp.SHOP_WEB_1_ID}/stop"),
        (gcp_fleet.PRIMARY, f"{gcp.LAB_WEB_1_ID}/reset"),
        (gcp_fleet.SECOND, f"{gcp.TOOLS_BUILD_1_ID}/resume"),
    ]


def _state(t: Any, instance_id: str) -> str:
    return next(i["state"] for i in t.app.instances if i["id"] == instance_id)
