"""Use the Robot workspace and settings in Textual's normal input flow."""

from dataclasses import replace

import pytest

from e2e.harness.hetzner_robot import (
    BAD_LOGIN,
    EMPTY,
    PRIMARY,
    SHARED_NUMBER,
    STAGED_NUMBER,
    STAGING,
    seed_robot_projects,
)

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]


async def test_robot_narrow_inventory_ssh_and_reset(tui, seed, providers):
    config = seed_robot_projects(seed, providers)
    account = providers.robot_accounts.get(PRIMARY)
    async with tui(size=(74, 28)) as t:
        await t.nav("nav_hetzner_robot")
        await t.wait_for_screen("HetznerRobotScreen")
        await t.wait_for_text("192.0.2.151")
        await t.wait_until(lambda: not t.on_screen("#robot_open").disabled, desc="Robot SSH action available")
        await t.click("#robot_open")
        await t.wait_for_screen("ServerActionsScreen")
        await t.wait_for_text("192.0.2.151")
        await t.press("escape")
        await t.wait_for_screen("HetznerRobotScreen")
        await t.click("#robot_show")
        await t.wait_until(lambda: not t.on_screen("#robot_hardware").disabled, desc="Robot reset methods loaded")
        t.on_screen("#robot_details").scroll_visible(animate=False, immediate=True)
        await t.wait_for_text("Runtime stopped", "Reset methods software, hardware")
        await t.click("#robot_software")
        await t.wait_for_screen("RobotResetConfirmModal")
        await t.wait_for_text("Software reset", "192.0.2.151", screen_only=True)
        await t.press("enter")
        await t.wait_for_screen("HetznerRobotScreen")
        await t.wait_for_text("Reset cancelled.")
        assert account.resets == []

        await t.click("#robot_software")
        await t.wait_for_screen("RobotResetConfirmModal")
        new_login = config.hetzner_robot.accounts[0]
        seed.config(
            hetzner=config.hetzner, mcp=config.mcp,
            hetzner_robot=replace(config.hetzner_robot, username=new_login.username, password=new_login.password),
        )
        await t.click("#btn_power_confirm_yes")
        await t.wait_for_text("Robot settings changed")
        assert account.resets == [] and providers.robot_accounts.get(STAGING).resets == []
        seed.config(hetzner=config.hetzner, hetzner_robot=config.hetzner_robot, mcp=config.mcp)

        await t.click("#robot_hardware")
        await t.wait_for_screen("RobotTypedConfirmModal")
        await t.fill("#confirm_input", f"{PRIMARY}/{SHARED_NUMBER}/hardware")
        await t.press("ctrl+e")
        await t.wait_for_screen("HetznerRobotScreen")
        shown = await t.wait_for_text("Reset cancelled.")
        assert f"{PRIMARY}/{SHARED_NUMBER}/hardware" not in shown
        assert account.resets == []
        await t.press("ctrl+e")
        await t.wait_until(lambda: not t.on_screen("#robot_hardware").disabled, desc="Robot restored from demo")

        account.script_reset("timeout")
        await t.click("#robot_hardware")
        await t.wait_for_screen("RobotTypedConfirmModal")
        await t.press("y", "enter")
        assert t.on_screen("#btn_confirm").disabled
        assert account.resets == []
        await t.fill("#confirm_input", f"{STAGING}/{SHARED_NUMBER}/hardware")
        assert t.on_screen("#btn_confirm").disabled
        await t.fill("#confirm_input", f"{PRIMARY}/{SHARED_NUMBER}/hardware")
        await t.wait_until(lambda: not t.on_screen("#btn_confirm").disabled, desc="exact Robot reset target entered")
        await t.press("enter")
        assert account.resets == []
        await t.click("#btn_confirm")
        await t.wait_for_text("Robot did not confirm the reset outcome")
        assert account.resets == [(SHARED_NUMBER, "hw")]
        assert t.on_screen("#robot_software").disabled
        assert t.on_screen("#robot_hardware").disabled
        marker = t.screen._receipt["marker"]
        await t.click("#robot_acknowledge")
        await t.wait_for_screen("RobotTypedConfirmModal")
        await t.fill("#confirm_input", "acknowledge")
        assert t.on_screen("#btn_confirm").disabled
        await t.fill("#confirm_input", f"{PRIMARY}/robot/hardware-reset/{SHARED_NUMBER}/{marker}/acknowledge")
        await t.wait_until(lambda: not t.on_screen("#btn_confirm").disabled, desc="original Robot receipt acknowledged")
        await t.click("#btn_confirm")
        await t.wait_for_screen("HetznerRobotScreen")
        await t.wait_until(
            lambda: bool(t.screen._receipt.get("disposition")),
            desc="the Robot acknowledgement is recorded",
        )
        t.on_screen("#robot_details").scroll_visible(animate=False, immediate=True)
        await t.wait_for_text("Acknowledged locally.", "remains unknown.")
        assert account.resets == [(SHARED_NUMBER, "hw")]
        assert t.on_screen("#robot_acknowledge").disabled
        assert t.screen._receipt["disposition"]["surface"] == "tui"


async def test_robot_settings_test_connection_hides_existing_login(tui, seed, providers):
    config = seed_robot_projects(seed, providers, cloud=False)
    config.hetzner_robot.enabled = False
    seed.config(hetzner=config.hetzner, hetzner_robot=config.hetzner_robot)
    async with tui(size=(100, 30)) as t:
        await t.show_navigation()
        assert not t.nav_reachable("nav_hetzner_robot")
        await _open_settings_panel(t, "hetzner")
        edit = t.on_screen("#btn_hetzner-robot_account_edit")
        edit.scroll_visible(animate=False, immediate=True)
        await t.click(edit)
        await t.wait_for_screen("RobotAccountScreen")
        await t.press("escape")
        await t.wait_for_screen("SettingsScreen")
        await t.wait_until(lambda: edit.has_focus, desc="Robot Settings edit button regains focus")
        await t.click(edit)
        await t.wait_for_screen("RobotAccountScreen")
        assert t.on_screen("#robot_username").value == ""
        assert t.on_screen("#robot_password").value == ""
        await t.click("#robot_test_connection")
        await t.wait_for_text("Robot connection succeeded. 3 dedicated servers.")
        await t.click("#robot_save_account")
        await t.wait_for_screen("SettingsScreen")
        await t.click("#hetzner_robot_enabled")
        await t.click("#save_hetzner")
        await t.wait_for_toast("Hetzner settings saved")
        assert seed.read_config()["hetzner_robot"]["enabled"] is True
        await t.wait_until(lambda: any(row.get("is_hetzner_robot") for row in t.app.instances), desc="Robot fleet refresh")
        hold = providers.robot_accounts.get(PRIMARY).hold_list()
        try:
            await t.nav("nav_hetzner_robot")
            await t.wait_for_screen("HetznerRobotScreen")
            await t.wait_until(hold.entered.is_set, desc="first Robot account loading")
            await t.wait_for_text("Loading Robot inventory…")
            await _pick_next_account(t, STAGING)
            text = await t.wait_for_text("192.0.2.154", str(STAGED_NUMBER), screen_only=True)
            assert "192.0.2.151" not in text
        finally:
            hold.release.set()
        await _pick_next_account(t, EMPTY)
        await t.wait_for_text("No dedicated servers in this Robot account.")
        assert t.on_screen("#robot_table").row_count == 0
        await _pick_next_account(t, BAD_LOGIN)
        await t.wait_for_text("Robot refused the web-service login.")
        assert t.on_screen("#robot_table").row_count == 0


async def test_robot_account_removed_before_setup_compose_can_go_back(tui, seed, providers):
    from servonaut.screens.settings.accounts import AccountRow
    from servonaut.screens.settings.hetzner_robot import RobotAccountScreen

    config = seed_robot_projects(seed, providers, cloud=False)
    config.hetzner_robot.enabled = False
    seed.config(hetzner=config.hetzner, hetzner_robot=config.hetzner_robot)
    async with tui(size=(100, 30)) as t:
        await _open_settings_panel(t, "hetzner")
        t.app.config_manager.get().hetzner_robot.accounts.clear()
        t.app.push_screen(RobotAccountScreen(AccountRow(STAGING, 0)))
        await t.wait_for_screen("RobotAccountScreen")
        await t.wait_for_text("The Robot account changed. Go back and reopen it.")
        assert len(t.screen.query("#robot_save_account")) == 0
        assert len(t.screen.query("#robot_test_connection")) == 0
        await t.press("escape")
        await t.wait_for_screen("SettingsScreen")


async def _open_settings_panel(t, panel_id: str) -> None:
    await t.nav("nav_settings")
    # Settings opens its first panel when it mounts: a panel asked for before
    # then is replaced by that one.
    await t.wait_for_screen("SettingsScreen")
    t.screen.show_panel(panel_id)
    await t.wait_for_settings_panel(panel_id)


async def _pick_next_account(t, label: str) -> None:
    select = t.on_screen("#robot_account")
    await t.click(select)
    await t.wait_until(lambda: select.expanded, desc="Robot accounts menu open")
    await t.press("down")
    await t.press("enter")
    await t.wait_until(lambda: select.value == label, desc="selected Robot account")


async def test_robot_demo_redraws_loaded_receipt_and_hides_incoming_error(tui, seed, providers, monkeypatch):
    from e2e.harness.fake_providers.hetzner_robot import SeedRobotServer
    from servonaut.services.hetzner_robot_api import RobotError
    from servonaut.services.hetzner_robot_service import HetznerRobotService

    seed_robot_projects(seed, providers, cloud=False)
    name, product, datacenter = "fixture-node-alpha", "fixture-product", "fixture-location"
    ipv6 = "fd12:3456::"
    providers.robot_accounts.get(PRIMARY).seed_servers([
        SeedRobotServer(SHARED_NUMBER, name, "192.0.2.151", ipv6, product, datacenter, operating_status="off"),
    ])
    detail, marker, error = "opaque-receipt-token", "opaque-marker-token", "opaque-inventory-error"

    async def apply_reset(self, number, method, **kwargs):
        assert number == SHARED_NUMBER
        assert method == "software"
        return {"server_number": number, "status": "unknown", "detail": detail, "marker": marker}

    async def list_servers(self):
        raise RobotError(error)

    monkeypatch.setattr(HetznerRobotService, "apply_reset", apply_reset)
    async with tui(size=(130, 42)) as t:
        await t.nav("nav_hetzner_robot")
        await t.wait_for_screen("HetznerRobotScreen")
        await t.wait_for_text(name, str(SHARED_NUMBER))
        await t.click("#robot_show")
        await t.wait_for_text(product, datacenter, ipv6, "Reset methods software, hardware")
        await t.click("#robot_software")
        await t.wait_for_screen("RobotResetConfirmModal")
        await t.click("#btn_power_confirm_yes")
        await t.wait_for_screen("HetznerRobotScreen")
        await t.wait_for_text(detail, marker)

        await t.press("ctrl+shift+d")
        shown = await t.wait_for_text("Reset unknown.", "(hidden in demo mode)", "Reset methods software, hardware")
        for raw in (name, product, datacenter, ipv6, str(SHARED_NUMBER), detail, marker):
            assert raw not in shown
        assert t.on_screen("#robot_software").disabled
        assert t.on_screen("#robot_open").disabled

        await t.press("ctrl+shift+d")
        await t.wait_for_text(name, ipv6, str(SHARED_NUMBER), detail, marker)
        await t.press("ctrl+shift+d")
        monkeypatch.setattr(HetznerRobotService, "list_servers_for_fleet", list_servers)
        await t.click("#robot_refresh")
        shown = await t.wait_for_text("Robot inventory unavailable.")
        assert error not in shown
        await t.press("ctrl+shift+d")
        await t.wait_for_text(error)
