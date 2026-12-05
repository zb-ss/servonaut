"""Reading the plan and teams again while the app runs, and saying what changed."""

from __future__ import annotations

import time
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from servonaut.screens import _account_refresh
from servonaut.screens._account_refresh import (
    AccountView,
    account_check_due,
    describe_changes,
    refresh_account,
)
from servonaut.services.api_client import ClientUpdateRequiredError
from servonaut.services.plan_coverage import CoverageTeam, PlanCoverage

_FREE = AccountView("Free", (), frozenset())


@pytest.mark.parametrize(
    ("after", "expected"),
    [
        (
            AccountView("Solo", (), frozenset({"Vault & sync"})),
            "Your plan is now Solo. Vault & sync is now in the menu.",
        ),
        (
            AccountView("Free", (("ops", "Ops"),), frozenset({"Team"})),
            "You joined Ops. Team is now in the menu.",
        ),
        (_FREE, ""),
    ],
    ids=["bought-solo", "joined-a-team", "nothing-changed"],
)
def test_describe_changes(after, expected):
    assert describe_changes(_FREE, after) == expected


def test_describe_a_team_left():
    before = AccountView("Free", (("ops", "Ops"),), frozenset({"Team"}))
    assert describe_changes(before, _FREE) == "You are no longer in Ops. Team is no longer in the menu."


class _Auth:
    """An auth service whose next read of the plan and teams returns *then*."""

    def __init__(self, *, plan="free", features=(), teams=(), checked_ago=600.0):
        self.is_authenticated = True
        self._set(plan, features, teams)
        self.entitlements_fetched_at = time.time() - checked_ago
        self.then = None
        self.reads = 0
        self.teams_error = None

    def _set(self, plan, features, teams):
        self.plan = plan
        self.features = set(features)
        self.cached_teams = [{"slug": name.lower(), "name": name} for name in teams]
        self.plan_coverage = PlanCoverage(
            own_plan=plan,
            coverage_teams=tuple(CoverageTeam(slug=name.lower(), name=name) for name in teams),
        )

    def has_feature(self, feature):
        return feature in self.features

    async def fetch_entitlements(self):
        self.reads += 1
        if self.then is None:
            return None
        self._set(*self.then)
        self.entitlements_fetched_at = time.time()
        return {"plan": self.plan}

    async def list_teams_or_none(self, *, force_refresh=False):
        assert force_refresh
        if self.teams_error is not None:
            raise self.teams_error
        return list(self.cached_teams) if self.then is not None else None


def _app(auth, **extra):
    notes = []
    app = SimpleNamespace(
        auth_service=auth,
        config_manager=None,
        vault_available=False,
        vault_command_service=object(),
        _team_list_cache=("stale",),
        gates_refreshed=0,
        vault_starts=0,
        notes=notes,
        **extra,
    )
    app.notify = lambda message, **kwargs: notes.append((message, kwargs.get("severity", "information")))
    app._refresh_navigation_and_tab_gates = lambda: setattr(app, "gates_refreshed", app.gates_refreshed + 1)
    app._start_vault_background = lambda: setattr(app, "vault_starts", app.vault_starts + 1)
    return app


@pytest.mark.asyncio
async def test_a_plan_bought_elsewhere_is_named_and_vault_is_looked_for():
    auth = _Auth()
    auth.then = ("solo", {"config_sync", "personal_vault"}, ())
    app = _app(auth)

    assert await refresh_account(app, manual=False) is True

    assert app.notes == [("Your plan is now Solo. Vault & sync is now in the menu.", "information")]
    assert app.gates_refreshed == 1 and app._team_list_cache is None
    assert app.vault_starts == 1


@pytest.mark.asyncio
async def test_an_accepted_invitation_is_named():
    auth = _Auth()
    auth.then = ("free", {"team_workspaces"}, ("Ops",))
    app = _app(auth)

    assert await refresh_account(app, manual=False) is True

    assert app.notes == [("You joined Ops. Team is now in the menu.", "information")]
    assert app.vault_starts == 0


@pytest.mark.asyncio
async def test_demo_mode_hides_the_team_name():
    """As the Teams screen and the plan line do, the toast names a stand-in."""
    auth = _Auth()
    auth.then = ("free", {"team_workspaces"}, ("Ops",))
    stand_in = SimpleNamespace(redact_name=lambda name: f"demo-{len(name)}")
    app = _app(auth, demo_mode=True, redaction_service=stand_in)

    assert await refresh_account(app, manual=False) is True

    assert app.notes == [("You joined demo-3. Team is now in the menu.", "information")]


@pytest.mark.asyncio
async def test_opening_a_screen_reads_nothing_within_a_minute_of_the_last_check():
    auth = _Auth(checked_ago=30)
    auth.then = ("solo", set(), ())
    app = _app(auth)

    assert await refresh_account(app, manual=False) is False
    assert auth.reads == 0 and app.notes == []


@pytest.mark.asyncio
async def test_refresh_account_says_when_nothing_changed():
    auth = _Auth(checked_ago=5)
    auth.then = ("free", set(), ())
    app = _app(auth)

    assert await refresh_account(app, manual=True) is True
    assert app.notes == [("Your plan and teams are up to date.", "information")]


@pytest.mark.asyncio
async def test_refresh_account_says_when_the_check_failed():
    auth = _Auth()
    app = _app(auth)

    assert await refresh_account(app, manual=True) is False
    assert app.notes == [("Could not check your plan and teams. Try again in a moment.", "warning")]


@pytest.mark.asyncio
async def test_a_failed_check_on_opening_a_screen_says_nothing():
    auth = _Auth()
    app = _app(auth)

    assert await refresh_account(app, manual=False) is False
    assert app.notes == []


@pytest.mark.asyncio
async def test_a_team_list_that_needs_a_newer_client_counts_as_not_read():
    auth = _Auth()
    auth.then = ("free", set(), ())
    auth.teams_error = ClientUpdateRequiredError(
        code="client_update_required", message="update", status=426,
    )
    app = _app(auth)

    assert await refresh_account(app, manual=True) is False
    assert app.notes[-1][1] == "warning"


def test_account_check_due():
    now = 10_000.0
    auth = SimpleNamespace(is_authenticated=True, entitlements_fetched_at=now - 61)
    assert account_check_due(auth, now=now) is True
    auth.entitlements_fetched_at = now - 30
    assert account_check_due(auth, now=now) is False
    auth.entitlements_fetched_at = 0.0
    assert account_check_due(auth, now=now) is True
    auth.is_authenticated = False
    assert account_check_due(auth, now=now) is False
    # A service that cannot say when it last read the plan is left alone.
    assert account_check_due(MagicMock(is_authenticated=True), now=now) is False
    assert account_check_due(None, now=now) is False


def test_the_menu_sections_match_the_sidebar():
    """The toast names sections by the sidebar's titles and routes."""
    from servonaut.widgets import sidebar

    source = sidebar.Sidebar.compose.__code__
    names = set(source.co_consts)
    for title, routes in _account_refresh._MENU_SECTIONS:
        assert title in names
        assert set(routes) <= names
