"""Account screen: plan line with team coverage, the cancel offer, demo mode."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest
from textual.widgets import Static

from servonaut.services.plan_coverage import REDUNDANT_OFFER_TEXT, PlanCoverage
from servonaut.services.plan_labels import billing_url

from tests.test_login_screen import _WrapperApp, _make_auth_service

OPS = {"slug": "ops", "name": "Ops", "plan": "teams"}
INFRA = {"slug": "infra", "name": "Infra", "plan": "teams"}


def _auth(plan="solo", **coverage):
    auth = _make_auth_service(authenticated=True, plan=plan)
    auth.plan_coverage = PlanCoverage.from_entitlements(coverage)
    return auth


async def _open(app, pilot):
    await pilot.pause()
    await pilot.pause()
    screen = app.screen
    return (
        str(screen.query_one("#plan_info", Static).content),
        screen.query_one("#plan_offer", Static),
        screen.query_one("#btn_open_billing"),
    )


@pytest.mark.asyncio
async def test_solo_plus_team_names_the_team():
    app = _WrapperApp(auth_service=_auth(
        own_plan="solo", covered_by_team=OPS, coverage_teams=[OPS],
    ))
    async with app.run_test(headless=True) as pilot:
        plan, offer, button = await _open(app, pilot)
    assert "Solo, plus Teams through Ops" in plan
    assert offer.display is False and button.display is False


@pytest.mark.asyncio
async def test_free_member_and_several_teams():
    app = _WrapperApp(auth_service=_auth(
        plan="teams", own_plan="free", coverage_teams=[OPS, INFRA],
    ))
    async with app.run_test(headless=True) as pilot:
        plan, _, _ = await _open(app, pilot)
    assert "Free, plus Teams through Ops and Infra" in plan


@pytest.mark.asyncio
async def test_no_coverage_and_older_payload_show_the_plan_only():
    for coverage in ({}, {"own_plan": "teams"}):
        app = _WrapperApp(auth_service=_auth(plan="solo", **coverage))
        async with app.run_test(headless=True) as pilot:
            plan, offer, button = await _open(app, pilot)
        assert "plus Teams" not in plan
        assert offer.display is False and button.display is False


@pytest.mark.asyncio
async def test_redundant_shows_the_offer_and_billing_opens_the_site():
    app = _WrapperApp(auth_service=_auth(
        own_plan="solo", coverage_teams=[OPS], own_subscription_redundant=True,
    ))
    async with app.run_test(headless=True) as pilot:
        _, offer, button = await _open(app, pilot)
        assert offer.display is True and button.display is True
        assert str(offer.content) == REDUNDANT_OFFER_TEXT
        with patch("servonaut.screens._browser.webbrowser.open", return_value=True) as opener:
            button.press()
            await pilot.pause()
        opener.assert_called_once_with(billing_url())


@pytest.mark.asyncio
async def test_hostile_team_name_is_shown_literally():
    hostile = {"slug": "x", "name": "[bold red]Ops[/]\nsecond line"}
    app = _WrapperApp(auth_service=_auth(own_plan="solo", coverage_teams=[hostile]))
    async with app.run_test(headless=True) as pilot:
        plan, _, _ = await _open(app, pilot)
        rendered = app.screen.query_one("#plan_info", Static).render().plain
    assert "\n" not in plan.split("Plan:", 1)[1]
    assert "[bold red]Ops[/] second line" in rendered


@pytest.mark.asyncio
async def test_demo_mode_hides_team_names():
    app = _WrapperApp(auth_service=_auth(
        own_plan="solo", coverage_teams=[OPS, INFRA],
    ))
    app.demo_mode = True
    app.redaction_service = MagicMock()
    app.redaction_service.scrub_stream.side_effect = lambda text: text
    app.redaction_service.redact_name.side_effect = lambda name: "Demo Team"
    async with app.run_test(headless=True) as pilot:
        plan, _, _ = await _open(app, pilot)
    assert "Ops" not in plan and "Infra" not in plan
    assert "Demo Team" in plan
