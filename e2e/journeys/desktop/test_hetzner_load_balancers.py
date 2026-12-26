"""Review regional pricing and typed confirmation through the browser desktop."""

from __future__ import annotations

import pytest

from e2e.harness.desktop import choose_option, click_widget, nav, open_session
from e2e.harness.load_balancer_fleet import SECOND, seed_load_balancers

pytestmark = [pytest.mark.e2e_pr, pytest.mark.needs_browser, pytest.mark.asyncio]


async def _create_review(page, app) -> None:
    tui = app.tui
    create = tui.on_screen("#btn_hetzner_load_balancers_create")
    await tui.wait_until(lambda: not create.disabled, desc="project inventory ready")
    await click_widget(page, app, create)
    await tui.wait_for_screen("HetznerLoadBalancerForm")
    name = tui.on_screen("#hetzner_load_balancer_name")
    await click_widget(page, app, name)
    await page.type("browser-edge")
    await tui.wait_until(lambda: name.value == "browser-edge", desc="load balancer name entered")
    await choose_option(page, app, "#hetzner_load_balancer_type", label="lb11", value="lb11")
    await choose_option(page, app, "#hetzner_load_balancer_location", label="hel1", value="hel1")
    mark = page.output_mark()
    await click_widget(page, app, tui.on_screen("#btn_hetzner_load_balancer_review"))
    await tui.wait_for_screen("HetznerLoadBalancerConfirmation")
    await page.wait_for_text("7.18 USD gross", since=mark)
    await tui.wait_for_text("Project · staging", "hel1", screen_only=True)


async def test_desktop_load_balancer_create_price_cancel_and_exact_project(desktop, seed, providers) -> None:
    seed_load_balancers(seed, providers)
    async with desktop.in_process() as app, desktop.browser() as browser:
        page = await open_session(browser, app)
        tui = app.tui
        await nav(page, app, "nav_hetzner_manage")
        await tui.wait_for_screen("HetznerManagerScreen")
        await click_widget(page, app, tui.on_screen("#btn_hetzner_mgr_load_balancers"))
        await tui.wait_for_screen("HetznerLoadBalancersScreen")
        await choose_option(page, app, "#hetzner_load_balancers_project_select", label=SECOND, value=SECOND)

        await _create_review(page, app)
        assert tui.on_screen("#btn_confirm").disabled
        await click_widget(page, app, tui.on_screen("#btn_cancel"))
        await tui.wait_for_screen("HetznerLoadBalancersScreen")
        assert providers.mutations("hetzner") == []

        await _create_review(page, app)
        await click_widget(page, app, tui.on_screen("#confirm_input"))
        await page.type("create")
        confirm = tui.on_screen("#btn_confirm")
        await tui.wait_until(lambda: not confirm.disabled, desc="exact create confirmation enabled")
        await click_widget(page, app, confirm)
        await tui.wait_for_screen("HetznerLoadBalancersScreen")
        await tui.wait_for_text("Create load balancer · success", screen_only=True)
        assert page.errors() == []

    [created] = providers.mutations("hetzner")
    assert (created["account"], created["api_path"]) == (SECOND, "/load_balancers")
    assert {key: created["body"][key] for key in ("name", "load_balancer_type", "location")} == {
        "name": "browser-edge", "load_balancer_type": "lb11", "location": "hel1",
    }
