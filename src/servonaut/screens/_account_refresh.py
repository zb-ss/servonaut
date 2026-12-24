"""Read the plan and teams again while the app runs, and say what changed.

The app reads both at start-up and keeps them an hour. A plan bought, or an
invitation accepted, with the app open would otherwise show only after a
restart, so the screens that show them read them again when they open.
"""

from __future__ import annotations

from collections.abc import Callable
import logging
import time
from dataclasses import dataclass
from typing import Any

from servonaut.i18n import tr
from servonaut.screens._team_share import clear_cached_teams
from servonaut.services.api_client import ClientUpdateRequiredError
from servonaut.services.plan_labels import plan_label
from servonaut.widgets.sidebar import is_nav_route_visible

logger = logging.getLogger(__name__)

# A screen that shows the plan or teams reads them again when it opens and
# the last check is older than this; Refresh account reads them at once.
RECHECK_AFTER_SECONDS = 60.0

# Menu sections a plan or team change can show or hide, with the routes in
# them: the sidebar shows a section when any of its routes is visible.
_MENU_SECTIONS = (
    ("Team", ("nav_teams",)),  # not-ui: section id
    ("Vault & sync", ("nav_vault", "nav_memory_sync", "nav_sync_config")),  # not-ui: section id
)
_NOW_IN_MENU = {
    "Team": tr("Team is now in the menu."),
    "Vault & sync": tr("Vault & sync is now in the menu."),
}
_NO_LONGER_IN_MENU = {
    "Team": tr("Team is no longer in the menu."),
    "Vault & sync": tr("Vault & sync is no longer in the menu."),
}

_VAULT_FEATURES = ("personal_vault", "team_vault")


@dataclass(frozen=True)
class AccountView:
    """What a person sees of their account: own plan, teams and menu sections."""

    plan: str
    teams: tuple[tuple[str, str], ...]  # (slug, name)
    menu: frozenset[str]


def account_view(app: Any) -> AccountView:
    auth = app.auth_service
    coverage = auth.plan_coverage
    shown = _team_name_shown(app)
    teams = sorted(
        (str(team.get("slug") or team.get("name")), shown(str(team.get("name") or team.get("slug"))))
        for team in auth.cached_teams
        if isinstance(team, dict) and (team.get("slug") or team.get("name"))
    )
    menu = frozenset(
        title for title, routes in _MENU_SECTIONS
        if any(is_nav_route_visible(app, route) for route in routes)
    )
    return AccountView(plan_label(coverage.own_plan or auth.plan), tuple(teams), menu)


def _team_name_shown(app: Any) -> Callable[[str], str]:
    """A team's name as the screens show it: a stand-in in demo mode."""
    redactor = getattr(app, "redaction_service", None)
    if getattr(app, "demo_mode", False) and redactor is not None:
        return redactor.redact_name
    return str


def describe_changes(before: AccountView, after: AccountView) -> str:
    """The text of one toast saying what changed, or ``""`` when nothing did."""
    sentences = []
    if after.plan != before.plan:
        sentences.append(tr("Your plan is now {plan}.", plan=after.plan))
    had = {slug for slug, _name in before.teams}
    has = {slug for slug, _name in after.teams}
    sentences += [tr("You joined {team}.", team=name) for slug, name in after.teams if slug not in had]
    sentences += [
        tr("You are no longer in {team}.", team=name)
        for slug, name in before.teams if slug not in has
    ]
    sentences += [
        _NOW_IN_MENU[title] for title, _routes in _MENU_SECTIONS
        if title in after.menu and title not in before.menu
    ]
    sentences += [
        _NO_LONGER_IN_MENU[title] for title, _routes in _MENU_SECTIONS
        if title in before.menu and title not in after.menu
    ]
    return " ".join(sentences)


def account_check_due(auth: Any, *, now: float | None = None) -> bool:
    """Whether a screen opening now should read the plan and teams again.

    Not when signed out, and not when the plan was read in the last
    RECHECK_AFTER_SECONDS; a service that cannot say when it last read the
    plan is left alone (only Refresh account asks it).
    """
    if auth is None or not getattr(auth, "is_authenticated", False):
        return False
    checked = getattr(auth, "entitlements_fetched_at", None)
    if isinstance(checked, bool) or not isinstance(checked, (int, float)):
        return False
    return (time.time() if now is None else now) - checked >= RECHECK_AFTER_SECONDS


async def refresh_account(app: Any, *, manual: bool) -> bool:
    """Read the plan and teams again and say what changed; whether both were read.

    Opening a screen (*manual* False) reads them only when
    :func:`account_check_due` says so, and speaks only of a change. Refresh
    account also says when nothing changed or the check failed.
    """
    auth = getattr(app, "auth_service", None)
    if auth is None or not auth.is_authenticated:
        return False
    if not manual and not account_check_due(auth):
        return False
    before = account_view(app)
    had_vault = _has_vault_feature(auth)
    read = await _read_plan_and_teams(auth)
    # The screens keep their own team list for a minute; it is out of date now.
    clear_cached_teams(app)
    refresh_gates = getattr(app, "_refresh_navigation_and_tab_gates", None)
    if callable(refresh_gates):
        refresh_gates()
    if not had_vault and _has_vault_feature(auth):
        _discover_vault(app)
    news = describe_changes(before, account_view(app))
    if news:
        app.notify(news, title=tr("Account"), timeout=10, markup=False)
    elif manual and read:
        app.notify(tr("Your plan and teams are up to date."), markup=False)
    elif manual:
        app.notify(
            tr("Could not check your plan and teams. Try again in a moment."),
            severity="warning",
            markup=False,
        )
    return read


async def _read_plan_and_teams(auth: Any) -> bool:
    entitlements = await auth.fetch_entitlements()
    try:
        teams = await auth.list_teams_or_none(force_refresh=True)
    except ClientUpdateRequiredError:
        # The update notice comes from the screens that need the teams.
        logger.info("Account refresh: the team list needs a newer client")
        teams = None
    return entitlements is not None and teams is not None


def _has_vault_feature(auth: Any) -> bool:
    return any(auth.has_feature(feature) for feature in _VAULT_FEATURES)


def _discover_vault(app: Any) -> None:
    """Look for Vault again: at start-up it was not part of the plan."""
    if getattr(app, "vault_available", False) or getattr(app, "vault_command_service", None) is None:
        return
    start = getattr(app, "_start_vault_background", None)
    if callable(start):
        start()
