"""The Account screen for a Solo member whose team covers everything in Solo."""

from __future__ import annotations

from typing import Any

import pytest

from servonaut.screens.login import LoginScreen
from servonaut.services.plan_coverage import PlanCoverage

from . import _harness


class _CoveredAccount:
    """A signed-in account: Solo, plus one team that covers all of it."""

    is_authenticated = True
    plan = "solo"
    _token = None

    plan_coverage = PlanCoverage.from_entitlements({
        "own_plan": "solo",
        "own_plan_source": "subscription",
        "covered_by_team": {"slug": "ops", "name": "Ops", "plan": "teams"},
        "coverage_teams": [{"slug": "ops", "name": "Ops", "plan": "teams"}],
        "own_subscription_redundant": True,
    })

    def _get_cached_entitlements(self) -> dict:
        return {"email": "member-account", "plan": "solo"}

    def get_plan_features(self) -> dict:
        return {"config_sync": True, "premium_ai": True, "team_vault": True}

    def has_feature(self, feature: str) -> bool:
        return self.get_plan_features().get(feature, False)

    async def validate_token(self) -> bool:
        return True


@pytest.mark.parametrize("size", list(_harness.SIZES))
def test_account_solo_plus_team_with_offer(screen_snapshot: Any, size: str) -> None:
    """Plan line names the team, the offer and Open billing sit under it."""

    async def scenario(pilot: Any) -> None:
        await _harness.wait_for_fleet(pilot)
        pilot.app.auth_service = _CoveredAccount()
        pilot.app.push_screen(LoginScreen())
        await _harness.wait_for_screen(pilot, "LoginScreen")
        screen = pilot.app.screen
        for _ in range(200):
            if screen.query_one("#btn_open_billing").display:
                break
            await pilot.pause(0.05)
        _harness.freeze_cursors(pilot.app)

    screen_snapshot(_harness.SnapshotApp(), _harness.SIZES[size], scenario)
