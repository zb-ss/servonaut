"""The browser-hosted desktop uses the shared Robot account and reset UI."""

import pytest

from e2e.harness.desktop import click_widget, nav, open_session
from e2e.harness.hetzner_robot import PRIMARY, SHARED_NUMBER, STAGING, seed_robot_projects

pytestmark = [pytest.mark.e2e_pr, pytest.mark.needs_browser, pytest.mark.asyncio]


async def test_desktop_robot_account_selection_and_capabilities(desktop, seed, providers):
    seed_robot_projects(seed, providers)
    async with desktop.in_process() as app, desktop.browser() as browser:
        page = await open_session(browser, app)
        tui = app.tui
        await nav(page, app, "nav_hetzner_robot")
        await tui.wait_for_screen("HetznerRobotScreen")
        await page.wait_for_text("192.0.2.151")
        assert any(str(SHARED_NUMBER) in row for row in tui.table_rows("#robot_table"))
        await click_widget(page, app, tui.on_screen("#robot_show"))
        await page.wait_for_text("Reset methods software, hardware")

        select = tui.on_screen("#robot_account")
        await click_widget(page, app, select)
        await tui.wait_until(lambda: select.expanded, desc="Robot account menu")
        await page.press("ArrowDown")
        menu = select.query_one("SelectOverlay")
        await tui.wait_until(lambda: menu.highlighted == 1, desc="second Robot account highlighted")
        await page.press("Enter")
        await tui.wait_until(lambda: select.value == STAGING, desc="second Robot account selected")
        await tui.wait_until(
            lambda: any("192.0.2.154" in row for row in tui.table_rows("#robot_table")),
            desc="the selected Robot account's server appears in the active table",
        )
        await page.wait_for_text("192.0.2.154")
        assert all("192.0.2.151" not in row for row in tui.table_rows("#robot_table"))
        assert page.errors() == []


async def test_desktop_robot_demo_redraws_provider_error_and_receipt(desktop, seed, providers, monkeypatch):
    from e2e.harness.fake_providers.hetzner_robot import SeedRobotServer
    from servonaut.services.hetzner_robot_api import RobotError
    from servonaut.services.hetzner_robot_service import HetznerRobotService

    seed_robot_projects(seed, providers, cloud=False)
    name = "fixture-node-alpha"
    providers.robot_accounts.get(PRIMARY).seed_servers([SeedRobotServer(SHARED_NUMBER, name, "192.0.2.151")])
    detail, marker, error = "opaque-receipt-token", "opaque-marker-token", "opaque-capability-error"

    async def get_capabilities(self, number):
        raise RobotError(error)

    async def get_reset_status(self, number):
        assert number == SHARED_NUMBER
        return {"status": "failed", "reason": "rate_limited", "detail": detail, "marker": marker}

    monkeypatch.setattr(HetznerRobotService, "get_reset_capabilities", get_capabilities)
    monkeypatch.setattr(HetznerRobotService, "get_reset_status", get_reset_status)
    async with desktop.in_process() as app, desktop.browser() as browser:
        page = await open_session(browser, app)
        tui = app.tui
        await nav(page, app, "nav_hetzner_robot")
        await tui.wait_for_screen("HetznerRobotScreen")
        await page.wait_for_text(name)
        await click_widget(page, app, tui.on_screen("#robot_show"))
        await page.wait_for_text(error)

        since = page.output_mark()
        await page.press("Control+e")
        await page.wait_for_text("Robot server details unavailable.", since=since)
        for raw in (name, str(SHARED_NUMBER), error):
            assert raw not in tui.rendered_text()

        # Earlier terminal frames can still arrive while the browser is sending the key.
        since = page.output_mark()
        await click_widget(page, app, tui.on_screen("#robot_receipt"))
        await page.wait_for_text("Reset failed. Robot rate limit reached.", since=since)
        await page.wait_for_text("(hidden in demo mode)", since=since)
        for raw in (name, str(SHARED_NUMBER), error, detail, marker):
            assert raw not in tui.rendered_text()
            assert raw not in page.text(since)

        since = page.output_mark()
        await page.press("Control+e")
        await page.wait_for_text(name, since=since)
        await page.wait_for_text(detail, since=since)
        await page.wait_for_text(marker, since=since)
        assert page.errors() == []


async def test_desktop_robot_acknowledges_the_exact_unknown_receipt(desktop, seed, providers):
    seed_robot_projects(seed, providers, cloud=False)
    robot = providers.robot_accounts.get(PRIMARY)
    robot.script_reset("timeout")
    async with desktop.in_process() as app, desktop.browser() as browser:
        page = await open_session(browser, app)
        tui = app.tui
        await nav(page, app, "nav_hetzner_robot")
        await tui.wait_for_screen("HetznerRobotScreen")
        await page.wait_for_text("192.0.2.151")
        await click_widget(page, app, tui.on_screen("#robot_show"))
        await page.wait_for_text("Reset methods software, hardware")
        await click_widget(page, app, tui.on_screen("#robot_hardware"))
        await tui.wait_for_screen("RobotTypedConfirmModal")
        await page.type(f"{PRIMARY}/{SHARED_NUMBER}/hardware")
        await click_widget(page, app, tui.on_screen("#btn_confirm"))
        await page.wait_for_text("Robot did not confirm the reset outcome")
        assert robot.resets == [(SHARED_NUMBER, "hw")]

        marker = tui.screen._receipt["marker"]
        await click_widget(page, app, tui.on_screen("#robot_acknowledge"))
        await tui.wait_for_screen("RobotTypedConfirmModal")
        await page.type(f"{PRIMARY}/robot/hardware-reset/{SHARED_NUMBER}/{marker}/acknowledge")
        await click_widget(page, app, tui.on_screen("#btn_confirm"))
        await page.wait_for_text("The provider outcome remains unknown.")
        assert tui.screen._receipt["disposition"]["surface"] == "tui"
        assert robot.resets == [(SHARED_NUMBER, "hw")]
        assert page.errors() == []
