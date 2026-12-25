"""The fleet table refreshes every provider and reports AWS changes truthfully."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from textual.worker import WorkerState

from servonaut.providers.asked import ASKED_BY_USER
from servonaut.screens.instance_list import InstanceListScreen

AWS_ROW = {"id": "i-1", "name": "app-1", "state": "running"}
CUSTOM_ROW = {"id": "custom-1", "name": "edge-1", "is_custom": True}
OVH_ROW = {"id": "vps-1", "name": "mail-1", "is_ovh": True}
HETZNER_ROW = {"id": "7", "name": "cache-1", "is_hetzner": True}


def _app(*, aws_fresh: bool, hetzner_fresh: bool = False, ovh_fresh: bool = True):
    """A stub app whose provider inventories are the ``*_service`` mocks.

    The screen reads each provider through ``app.provider_inventory(name)``
    (every account of the provider as one inventory). The lookup reads the
    attribute at call time, so a test sets ``app.ovh_service = None`` for a
    provider that is not configured.
    """
    app = MagicMock()
    app.demo_mode = False
    app.redaction_service = None
    app.instances = [dict(AWS_ROW)]
    # Signed out: no team shared servers to list (see the signed-in tests).
    app.team_service = None
    app.provider_inventory.side_effect = lambda provider: getattr(app, f"{provider.replace('-', '_')}_service")
    app.aws_service.is_cache_fresh.return_value = aws_fresh
    app.ovh_service.is_cache_fresh.return_value = ovh_fresh
    app.hetzner_service.is_cache_fresh.return_value = hetzner_fresh
    app.aws_service.last_fetch_error = None
    app.aws_service.last_fetch_partial = False
    app.hetzner_service.last_fetch_partial = False
    app.hetzner_robot_service = None
    # No Google Cloud account.
    app.gcp_service = None
    return app


def _screen(app) -> tuple[InstanceListScreen, list[str]]:
    """A screen whose widgets are stubs; returns it with the started worker names."""
    screen = InstanceListScreen()
    started: list[str] = []

    def run_worker(work, *, name="", **_kwargs):
        if hasattr(work, "close"):
            work.close()
        started.append(name)

    screen.run_worker = run_worker
    screen.query_one = MagicMock()
    screen.set_timer = MagicMock()
    screen.set_interval = MagicMock()
    screen._update_table = MagicMock()
    screen._update_status_bar = MagicMock()
    return screen, started


def _with_app(app):
    return patch.object(InstanceListScreen, "app", new=property(lambda self: app))


def test_fresh_aws_cache_still_loads_an_expired_hetzner_cache():
    app = _app(aws_fresh=True, hetzner_fresh=False)
    screen, started = _screen(app)
    with _with_app(app):
        screen.on_mount()
    assert "hetzner_refresh" in started
    assert "fetch_instances" not in started and "background_refresh" not in started


def test_fresh_aws_and_hetzner_caches_fetch_nothing():
    app = _app(aws_fresh=True, hetzner_fresh=True)
    screen, started = _screen(app)
    with _with_app(app):
        screen.on_mount()
    assert started == []


def _signed_in(app):
    app.team_service = MagicMock()
    app.auth_service.is_authenticated = True
    return app


def test_signed_in_the_team_shared_servers_are_listed_even_with_fresh_caches():
    # They are never cached: every start asks the teams again.
    app = _signed_in(_app(aws_fresh=True, hetzner_fresh=True))
    screen, started = _screen(app)
    with _with_app(app):
        screen.on_mount()
    assert started == ["shared_refresh"]


def test_the_refresh_key_lists_the_team_shared_servers_again():
    app = _signed_in(_app(aws_fresh=True))
    screen, started = _screen(app)
    with _with_app(app):
        screen.action_refresh()
    assert "shared_refresh" in started


def test_listed_shared_servers_fetch_the_same_teams_agent_rules():
    from servonaut.services.shared_servers import SharedServers

    app = _signed_in(_app(aws_fresh=True))
    teams = [{"id": "team-1", "slug": "ops-team", "name": "Ops", "role": "member"}]
    found = SharedServers(rows=[], teams=teams)
    screen, _ = _screen(app)
    worker = SimpleNamespace(name="shared_refresh", is_finished=True, error=None, result=found)
    with _with_app(app), patch(
        "servonaut.screens.instance_list.replace_instances", return_value=[],
    ):
        screen.on_worker_state_changed(SimpleNamespace(worker=worker, state=WorkerState.SUCCESS))

    app.refresh_team_policies.assert_called_once_with(teams)


def test_shared_servers_that_could_not_be_listed_fetch_no_rules():
    app = _signed_in(_app(aws_fresh=True))
    screen, _ = _screen(app)
    worker = SimpleNamespace(
        name="shared_refresh", is_finished=True, error=RuntimeError("offline"), result=None,
    )
    with _with_app(app):
        screen.on_worker_state_changed(SimpleNamespace(worker=worker, state=WorkerState.ERROR))

    app.refresh_team_policies.assert_not_called()


def test_signed_out_the_shared_rows_leave_the_list_without_a_request():
    app = _app(aws_fresh=True, hetzner_fresh=True)
    app.instances = [dict(AWS_ROW), {"id": "srv-1", "name": "server-1", "is_shared": True}]
    screen, started = _screen(app)
    with _with_app(app):
        screen.on_mount()
    assert started == []
    assert [row["name"] for row in app.instances] == ["app-1"]


def test_refresh_key_refreshes_every_provider():
    app = _app(aws_fresh=True)
    screen, started = _screen(app)
    with _with_app(app):
        screen.action_refresh()
    assert started == ["fetch_instances", "ovh_refresh", "hetzner_refresh"]
    app.aws_service.fetch_instances_cached.assert_called_once_with(force_refresh=True)


def test_refresh_also_fetches_configured_robot_inventory():
    app = _app(aws_fresh=True)
    app.hetzner_robot_service = MagicMock()
    screen, started = _screen(app)
    with _with_app(app):
        screen.action_refresh()
    assert started == ["fetch_instances", "ovh_refresh", "hetzner_refresh", "hetzner_robot_refresh"]
    app.hetzner_robot_service.fetch_instances_cached.assert_called_once_with(force_refresh=True)


def test_refresh_key_skips_providers_that_are_not_configured():
    app = _app(aws_fresh=True)
    app.ovh_service = None
    app.hetzner_service = None
    screen, started = _screen(app)
    with _with_app(app):
        screen.action_refresh()
    assert started == ["fetch_instances"]


def test_refresh_workers_report_errors_instead_of_closing_the_app():
    """A refused provider token with no cache raises inside the worker.

    Textual closes the app when a worker started with the default
    ``exit_on_error=True`` raises; the fleet handlers report the error
    themselves, so every refresh must opt out.
    """
    app = _app(aws_fresh=True)
    screen, _ = _screen(app)
    options: dict[str, dict] = {}

    def run_worker(work, *, name="", **kwargs):
        if hasattr(work, "close"):
            work.close()
        options[name] = kwargs

    screen.run_worker = run_worker
    with _with_app(app):
        screen.action_refresh()
        screen._background_refresh()
    assert set(options) == {
        "fetch_instances", "background_refresh", "ovh_refresh", "hetzner_refresh",
    }
    assert {name: kw.get("exit_on_error") for name, kw in options.items()} == {
        name: False for name in options
    }


def _finish_background_refresh(screen, app, aws_rows):
    worker = SimpleNamespace(
        name="background_refresh", is_finished=True, error=None, result=aws_rows,
    )
    with _with_app(app):
        screen.on_worker_state_changed(
            SimpleNamespace(worker=worker, state=WorkerState.SUCCESS)
        )
    messages = [c.args[0] for c in app.notify.call_args_list]
    assert len(messages) == 1, messages
    return messages[0]


@pytest.mark.parametrize(
    "aws_rows, expected",
    [
        ([AWS_ROW], "Refreshed: 1 instance (up to date)"),
        ([AWS_ROW, {"id": "i-2", "name": "app-2"}], "Refreshed: 2 instances (1 more)"),
    ],
)
def test_refresh_toast_counts_aws_rows_only(aws_rows, expected):
    app = _app(aws_fresh=False)
    app.custom_server_service.list_as_instances.return_value = [CUSTOM_ROW]
    app.ovh_service.get_cached_instances.return_value = [OVH_ROW]
    app.hetzner_service.get_cached_instances.return_value = [HETZNER_ROW]
    screen, _ = _screen(app)
    screen._instances = [AWS_ROW, CUSTOM_ROW, OVH_ROW, HETZNER_ROW]

    assert _finish_background_refresh(screen, app, [dict(r) for r in aws_rows]) == expected
    assert len(screen._instances) == len(aws_rows) + 3


def test_refresh_toast_reports_a_removed_aws_instance():
    app = _app(aws_fresh=False)
    app.custom_server_service.list_as_instances.return_value = [CUSTOM_ROW]
    app.ovh_service.get_cached_instances.return_value = []
    app.hetzner_service.get_cached_instances.return_value = []
    screen, _ = _screen(app)
    screen._instances = [AWS_ROW, {"id": "i-2", "name": "app-2"}, CUSTOM_ROW]

    message = _finish_background_refresh(screen, app, [dict(AWS_ROW)])
    assert message == "Refreshed: 1 instance (1 fewer)"


def _finish_provider_refresh(screen, app, name, rows):
    worker = SimpleNamespace(name=name, is_finished=True, error=None, result=rows)
    event = SimpleNamespace(worker=worker, state=WorkerState.SUCCESS)
    with _with_app(app):
        screen.on_worker_state_changed(event)
    return app.notify.call_args_list


@pytest.mark.parametrize("state", [WorkerState.PENDING, WorkerState.RUNNING])
@pytest.mark.parametrize("name", ["hetzner_refresh", "ovh_refresh"])
def test_a_queued_transition_of_a_finished_refresh_changes_nothing(name, state):
    app = _app(aws_fresh=True)
    screen, _ = _screen(app)
    screen._instances = [AWS_ROW]
    screen._replace_fleet = MagicMock()
    worker = SimpleNamespace(name=name, is_finished=True, error=None, result=[dict(HETZNER_ROW)])

    with _with_app(app):
        screen.on_worker_state_changed(SimpleNamespace(worker=worker, state=state))

    app.notify.assert_not_called()
    screen._replace_fleet.assert_not_called()


def test_one_provider_refresh_gives_one_toast():
    app = _app(aws_fresh=True)
    app.hetzner_service.last_fetch_error = None
    screen, _ = _screen(app)
    screen._instances = [AWS_ROW]
    worker = SimpleNamespace(name="hetzner_refresh", is_finished=True, error=None, result=[dict(HETZNER_ROW)])

    with _with_app(app):
        for state in (WorkerState.PENDING, WorkerState.RUNNING, WorkerState.SUCCESS):
            screen.on_worker_state_changed(SimpleNamespace(worker=worker, state=state))

    assert [c.args[0] for c in app.notify.call_args_list] == ["Hetzner refreshed: 1 instance"]


def test_failed_hetzner_refresh_is_reported_as_cached_rows():
    app = _app(aws_fresh=True)
    app.hetzner_service.last_fetch_error = "Failed to fetch Hetzner servers: unable to authenticate"
    screen, _ = _screen(app)
    screen._instances = [AWS_ROW, HETZNER_ROW]

    calls = _finish_provider_refresh(screen, app, "hetzner_refresh", [dict(HETZNER_ROW)])

    assert len(calls) == 1
    assert calls[0].args[0] == (
        "Hetzner refresh failed: Failed to fetch Hetzner servers: unable to "
        "authenticate. Showing cached instances."
    )
    assert calls[0].kwargs == {"severity": "warning", "markup": False}
    assert screen._instances == [AWS_ROW, HETZNER_ROW]


@pytest.mark.parametrize(
    "name, service, expected",
    [
        ("background_refresh", "aws_service",
         "AWS refresh failed: Unable to connect to the API."),
        ("hetzner_refresh", "hetzner_service",
         "Hetzner refresh failed: Unable to connect to the API. "
         "Showing cached instances."),
        ("ovh_refresh", "ovh_service",
         "OVH refresh failed: Unable to connect to the API. "
         "Showing cached instances."),
    ],
)
def test_a_failed_refresh_ends_with_one_full_stop(name, service, expected):
    """Provider errors often end in a full stop of their own: the toast adds none."""
    app = _app(aws_fresh=True)
    provider = getattr(app, service)
    provider.last_fetch_error = "Unable to connect to the API."
    provider.last_fetch_partial = False
    screen, _ = _screen(app)

    calls = _finish_provider_refresh(screen, app, name, [])

    assert [c.args[0] for c in calls] == [expected]


def test_successful_hetzner_refresh_reports_the_count():
    app = _app(aws_fresh=True)
    app.hetzner_service.last_fetch_error = None
    screen, _ = _screen(app)
    screen._instances = [AWS_ROW]

    calls = _finish_provider_refresh(screen, app, "hetzner_refresh", [dict(HETZNER_ROW)])

    assert [c.args[0] for c in calls] == ["Hetzner refreshed: 1 instance"]


@pytest.mark.parametrize(
    "name", ["fetch_instances", "background_refresh", "ovh_refresh", "hetzner_refresh"],
)
def test_a_cancelled_refresh_changes_nothing(name):
    """R cancels the refreshes in flight; their missing result is not an empty fleet."""
    app = _app(aws_fresh=True)
    screen, _ = _screen(app)
    rows = [AWS_ROW, OVH_ROW, HETZNER_ROW]
    screen._instances = list(rows)
    worker = SimpleNamespace(name=name, is_finished=True, error=None, result=None)

    with _with_app(app):
        screen.on_worker_state_changed(
            SimpleNamespace(worker=worker, state=WorkerState.CANCELLED)
        )

    assert screen._instances == rows
    app.notify.assert_not_called()
    screen._update_table.assert_not_called()


PARTIAL_OVH_ERROR = (
    "Could not list OVH dedicated servers (This call has not been granted); "
    "showing 1 cached row."
)


@pytest.mark.parametrize(
    "partial, demo, expected",
    [
        (True, False, f"OVH refresh incomplete. {PARTIAL_OVH_ERROR}"),
        (True, True,
         "OVH refresh incomplete: some sources could not be listed "
         "(details hidden in demo mode)."),
        (False, False, "OVH refresh failed: all 2 OVH source(s) failed: x. Showing cached instances."),
    ],
)
def test_ovh_refresh_warning_says_which_rows_are_cached(partial, demo, expected):
    app = _app(aws_fresh=True)
    app.demo_mode = demo
    app.redaction_service = MagicMock() if demo else None
    app.ovh_service.last_fetch_partial = partial
    app.ovh_service.last_fetch_error = (
        PARTIAL_OVH_ERROR if partial else "all 2 OVH source(s) failed: x"
    )
    screen, _ = _screen(app)
    screen._instances = [AWS_ROW]

    calls = _finish_provider_refresh(screen, app, "ovh_refresh", [dict(OVH_ROW)])

    assert [c.args[0] for c in calls] == [expected]
    assert calls[0].kwargs == {"severity": "warning", "markup": False}


@pytest.mark.parametrize(
    "name, row", [("ovh_refresh", OVH_ROW), ("hetzner_refresh", HETZNER_ROW)],
)
def test_a_finished_provider_load_folds_team_memory_again(name, row):
    # The shared rows may have arrived first: a twin that lands later still
    # has to be merged.
    app = _app(aws_fresh=True)
    screen, _ = _screen(app)
    screen._instances = [AWS_ROW]

    _finish_provider_refresh(screen, app, name, [dict(row)])

    app.reconcile_team_memory.assert_called_once_with()


def test_a_failed_provider_load_does_not_fold_team_memory():
    app = _app(aws_fresh=True)
    screen, _ = _screen(app)
    worker = SimpleNamespace(name="ovh_refresh", is_finished=True, error=RuntimeError("x"), result=None)
    with _with_app(app):
        screen.on_worker_state_changed(SimpleNamespace(worker=worker, state=WorkerState.ERROR))
    app.reconcile_team_memory.assert_not_called()


@pytest.mark.parametrize("asked", [True, False])
def test_a_provider_listing_knows_whether_the_user_asked_for_it(asked):
    seen: list[bool] = []

    async def listing(force_refresh: bool = False) -> list:
        seen.append(ASKED_BY_USER.get())
        return []

    app = _app(aws_fresh=True)
    app.hetzner_service.fetch_instances_cached = listing
    screen, _started = _screen(app)
    screen.run_worker = lambda work, **_kwargs: asyncio.run(work)
    with _with_app(app):
        screen._fetch_registered_instances("hetzner", asked=asked)
    assert seen == [asked]
    assert ASKED_BY_USER.get() is False
