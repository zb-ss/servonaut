from __future__ import annotations

import asyncio
import threading
import urllib.error
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from servonaut.distribution import TrustPolicy
from servonaut.runtime import DistributionKind
from servonaut.services.update_recheck import RecheckSchedule, check_incomplete
from servonaut.services.update_service import UpdateCheckResult
from servonaut.updates.state import Preferences
from servonaut.widgets.sidebar import Sidebar
from textual.widgets import Button
from tests.services.test_update_service_frozen import (  # noqa: F401 — linux_x64 is a fixture
    _RELEASES,
    _TEST_MANIFEST_URL,
    _FakeOpener,
    _MockResponse,
    _make_frozen_runtime,
    _make_manifest_with_signature,
    _no_manifest_override,
    _raw,
    linux_x64,
)
from tests.test_apt_detection import _make_runtime

PREFS = Preferences()
SCHEDULE = RecheckSchedule.from_preferences(PREFS)
NO_JITTER = lambda low, high: 0.0  # noqa: E731


def test_delay_after_a_completed_check_is_the_check_interval() -> None:
    assert SCHEDULE.next_delay(0, uniform=NO_JITTER) == PREFS.check_interval_seconds


def test_delay_doubles_per_incomplete_check_up_to_the_cap() -> None:
    cap = PREFS.check_retry_max_seconds
    assert SCHEDULE.next_delay(1, uniform=NO_JITTER) == min(PREFS.retry_base_seconds, cap)
    assert SCHEDULE.next_delay(2, uniform=NO_JITTER) == min(2 * PREFS.retry_base_seconds, cap)
    assert SCHEDULE.next_delay(5000, uniform=NO_JITTER) == cap


def test_jitter_is_at_most_the_configured_fraction() -> None:
    delay = SCHEDULE.next_delay(0, uniform=lambda low, high: high)
    assert delay == pytest.approx(PREFS.check_interval_seconds * (1 + PREFS.check_jitter_fraction))


@pytest.mark.parametrize("result", [
    UpdateCheckResult.OFFLINE, UpdateCheckResult.INVALID_MANIFEST,
    UpdateCheckResult.VERIFICATION_FAILED, UpdateCheckResult.VERSION_UNCOMPARABLE,
])
def test_incomplete_results_are_retried_sooner(result: UpdateCheckResult) -> None:
    assert check_incomplete(result)


@pytest.mark.parametrize("result", [
    UpdateCheckResult.UP_TO_DATE, UpdateCheckResult.UPDATE_AVAILABLE,
    UpdateCheckResult.NO_COMPATIBLE_ARTIFACT, UpdateCheckResult.OS_TOO_OLD, None,
])
def test_completed_results_are_not_retried_sooner(result: object) -> None:
    assert not check_incomplete(result)


def test_preferences_default_and_accept_a_jitter_fraction() -> None:
    assert Preferences.parse({}, "2.37.0").check_jitter_fraction == PREFS.check_jitter_fraction
    assert Preferences.parse({"check_jitter_fraction": 0.25}, "2.37.0").check_jitter_fraction == 0.25


@pytest.mark.parametrize("value", [5, 0, -1, "x"])
def test_preferences_reject_an_unusable_jitter_fraction(value: object) -> None:
    parsed = Preferences.parse({"check_jitter_fraction": value}, "2.37.0")
    assert parsed.check_jitter_fraction == PREFS.check_jitter_fraction


class FakeScheduler:
    def __init__(self) -> None:
        self.now = 0.0
        self.timers: list[tuple[float, object]] = []
        self.delays: list[float] = []
        self.jobs: list[object] = []

    def set_timer(self, delay: float, callback: object, **_: object) -> None:
        self.delays.append(delay)
        self.timers.append((self.now + delay, callback))

    def run_worker(self, job: object, **_: object) -> None:
        self.jobs.append(job)

    async def advance(self) -> None:
        self.timers.sort(key=lambda item: item[0])
        due, callback = self.timers.pop(0)
        self.now = due
        callback()
        jobs, self.jobs = self.jobs, []
        for job in jobs:
            await (job() if callable(job) else job)


def _host(tmp_path, monkeypatch, *, kind=DistributionKind.PACKAGED_DESKTOP):
    from servonaut.app import ServonautApp

    monkeypatch.setattr("servonaut.updates.apt.is_apt_probe_candidate", lambda _rt: False)
    monkeypatch.setattr("servonaut.updates.layout.UpdateLayout.detect", lambda: None)
    monkeypatch.delenv("SERVONAUT_SKIP_AUTO_APPLY", raising=False)
    app = ServonautApp()
    app.runtime_layout = _make_runtime(tmp_path, kind=kind)
    scheduler = FakeScheduler()
    notices: list[str] = []
    shown: list[str] = []
    app.set_timer = scheduler.set_timer
    app.run_worker = lambda job, **kw: scheduler.run_worker(job, **kw)
    app.notify = lambda message, **_: notices.append(message)
    app._show_update_button = shown.append
    return app, scheduler, notices, shown


_CURRENT = "2.26.3"


def _service(tmp_path, steps: list[object]):
    """A real UpdateService; each check consumes the next scripted network outcome.

    A step is a version (a signed manifest for it), OFFLINE, VERIFICATION_FAILED
    (a manifest signed by an untrusted key) or an exception raised by the transport.
    """
    from servonaut.services.update_service import UpdateService

    key = Ed25519PrivateKey.generate()
    policy = TrustPolicy(
        trusted_public_keys={"prod-key-1": key.public_key()},
        minimum_signatures=1,
        allowed_origin_prefixes=(f"{_RELEASES}/",),
    )
    responses: list[object] = []
    for step in steps:
        if step is UpdateCheckResult.OFFLINE:
            responses.append(urllib.error.URLError("Network is unreachable"))
        elif step is UpdateCheckResult.VERIFICATION_FAILED:
            other = Ed25519PrivateKey.generate()
            responses.append(_MockResponse(_raw(_make_manifest_with_signature(other, "prod-key-1"))))
        elif isinstance(step, Exception):
            responses.append(step)
        else:
            manifest = _make_manifest_with_signature(key, "prod-key-1", version=step)
            responses.append(_MockResponse(_raw(manifest)))
    opener = _FakeOpener(*responses)
    service = UpdateService(
        runtime=_make_frozen_runtime(tmp_path, version=_CURRENT),
        manifest_url=_TEST_MANIFEST_URL,
        trust_policy=policy,
        opener=opener,  # type: ignore[arg-type]
    )
    return service, opener


@pytest.fixture(autouse=True)
def _host_platform(linux_x64):
    yield


@pytest.mark.asyncio
async def test_a_running_packaged_desktop_app_picks_up_a_release_published_after_it_started(
    tmp_path, monkeypatch,
) -> None:
    app, scheduler, notices, shown = _host(tmp_path, monkeypatch)
    app.update_service, _ = _service(tmp_path, [_CURRENT, "2.37.0", "2.37.0"])

    await app._check_for_update()
    assert notices == []
    assert len(scheduler.timers) == 1
    low = PREFS.check_interval_seconds
    assert low <= scheduler.delays[0] <= low * (1 + PREFS.check_jitter_fraction)

    await scheduler.advance()
    assert app._latest_version == "2.37.0"
    assert shown == ["2.37.0"]
    assert notices == [f"Update available: v2.37.0 (you have v{_CURRENT})"]
    assert len(scheduler.timers) == 1

    await scheduler.advance()
    assert notices == [f"Update available: v2.37.0 (you have v{_CURRENT})"]
    assert shown == ["2.37.0", "2.37.0"]


def test_a_queued_recheck_that_never_starts_leaves_no_coroutine_behind(tmp_path, monkeypatch) -> None:
    # The app may close, or a newer recheck replace this one, before the worker
    # starts; a coroutine created up front would then never be awaited.
    import inspect

    app, scheduler, _, _ = _host(tmp_path, monkeypatch)
    app._queue_update_recheck(0)
    (job,) = scheduler.jobs
    assert callable(job)
    assert not inspect.isawaitable(job)


@pytest.mark.asyncio
async def test_rechecks_back_off_after_incomplete_checks_and_reset_after_a_completed_one(
    tmp_path, monkeypatch,
) -> None:
    monkeypatch.setattr("servonaut.services.update_recheck.random.uniform", lambda low, high: 0.0)
    app, scheduler, _, _ = _host(tmp_path, monkeypatch)
    app.update_service, _ = _service(tmp_path, [
        UpdateCheckResult.OFFLINE, UpdateCheckResult.OFFLINE, RuntimeError("boom"), _CURRENT,
    ])
    cap = PREFS.check_retry_max_seconds
    base = PREFS.retry_base_seconds

    await app._check_for_update()
    await scheduler.advance()
    await scheduler.advance()
    await scheduler.advance()
    assert scheduler.delays == [
        min(base, cap), min(2 * base, cap), min(4 * base, cap), PREFS.check_interval_seconds,
    ]


@pytest.mark.asyncio
async def test_no_recheck_when_auto_apply_is_skipped(tmp_path, monkeypatch) -> None:
    app, scheduler, _, _ = _host(tmp_path, monkeypatch)
    monkeypatch.setenv("SERVONAUT_SKIP_AUTO_APPLY", "1")
    app.update_service, opener = _service(tmp_path, [_CURRENT])
    await app._check_for_update()
    assert len(opener.requests) == 1
    assert scheduler.timers == []


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", [DistributionKind.PIP, DistributionKind.SOURCE])
async def test_no_recheck_for_other_runtime_kinds(tmp_path, monkeypatch, kind) -> None:
    app, scheduler, _, _ = _host(tmp_path, monkeypatch, kind=kind)
    app.update_service, opener = _service(tmp_path, [_CURRENT])
    await app._check_for_update()
    assert len(opener.requests) == 1
    assert scheduler.timers == []


class _Button:
    def __init__(self) -> None:
        self.classes: set[str] = set()

    def add_class(self, name: str) -> None:
        self.classes.add(name)


def _with_sidebar(app, monkeypatch):
    button = _Button()
    screen = SimpleNamespace(query_one=lambda *_a, **_k: button)
    monkeypatch.setattr(type(app), "screen_stack", property(lambda _self: [screen]), raising=False)
    return button


@pytest.mark.asyncio
async def test_a_startup_check_that_fails_is_recorded_and_retried_sooner(tmp_path, monkeypatch) -> None:
    app, scheduler, _, _ = _host(tmp_path, monkeypatch)
    app.update_service, _ = _service(tmp_path, [UpdateCheckResult.OFFLINE])
    await app._check_for_update()
    assert app.update_service.last_check_result is UpdateCheckResult.OFFLINE
    assert app.update_service.update_status
    assert app.update_service.last_checked_at is not None
    assert scheduler.delays[0] <= PREFS.retry_base_seconds * (1 + PREFS.check_jitter_fraction)


@pytest.mark.asyncio
async def test_a_network_failure_keeps_the_confirmed_offer_and_backs_off(tmp_path, monkeypatch) -> None:
    app, scheduler, notices, _ = _host(tmp_path, monkeypatch)
    app.update_service, _ = _service(tmp_path, ["2.37.1", UpdateCheckResult.OFFLINE])
    button = _with_sidebar(app, monkeypatch)
    await app._check_for_update()
    service = app.update_service
    target = service.target_artifact
    await scheduler.advance()
    assert service.last_check_result is UpdateCheckResult.OFFLINE
    assert service.latest_version == "2.37.1"
    assert service.target_artifact is target
    assert app._latest_version == "2.37.1"
    assert "hidden" not in button.classes
    assert len(notices) == 1
    assert scheduler.delays[-1] <= PREFS.retry_base_seconds * (1 + PREFS.check_jitter_fraction)


@pytest.mark.asyncio
async def test_a_failed_verification_is_recorded_and_withdraws_the_offer(tmp_path, monkeypatch) -> None:
    app, scheduler, _, _ = _host(tmp_path, monkeypatch)
    app.update_service, _ = _service(tmp_path, ["2.37.1", UpdateCheckResult.VERIFICATION_FAILED])
    button = _with_sidebar(app, monkeypatch)
    await app._check_for_update()
    await scheduler.advance()
    service = app.update_service
    assert service.last_check_result is UpdateCheckResult.VERIFICATION_FAILED
    assert service.latest_version is None
    assert service.target_artifact is None
    assert app._latest_version is None
    assert "hidden" in button.classes
    assert scheduler.delays[-1] <= PREFS.retry_base_seconds * (1 + PREFS.check_jitter_fraction)


@pytest.mark.asyncio
async def test_an_interactive_check_that_finds_the_app_up_to_date_hides_the_update_button(
    tmp_path, monkeypatch,
) -> None:
    app, _, _, _ = _host(tmp_path, monkeypatch)
    app.update_service, _ = _service(tmp_path, ["2.37.1", _CURRENT])
    button = _with_sidebar(app, monkeypatch)
    await app._check_for_update()
    assert app._latest_version == "2.37.1"

    # Check now runs the service directly, outside the background schedule.
    await asyncio.to_thread(app.update_service.check_for_update)

    assert app._latest_version is None
    assert "hidden" in button.classes


@pytest.mark.asyncio
async def test_a_different_newer_release_replaces_the_offer_with_one_notice(
    tmp_path, monkeypatch,
) -> None:
    app, scheduler, notices, shown = _host(tmp_path, monkeypatch)
    app.update_service, _ = _service(tmp_path, ["2.37.1", "2.37.2"])
    await app._check_for_update()
    await scheduler.advance()
    assert app._latest_version == "2.37.2"
    assert shown == ["2.37.1", "2.37.2"]
    assert notices == [
        f"Update available: v2.37.1 (you have v{_CURRENT})",
        f"Update available: v2.37.2 (you have v{_CURRENT})",
    ]


def test_overlapping_checks_run_in_turn_so_the_newest_verdict_wins(tmp_path) -> None:
    service, opener = _service(tmp_path, ["2.37.1", _CURRENT])
    entered, release = threading.Event(), threading.Event()
    original = opener.open
    opened: list[int] = []

    def slow_open(request, timeout=None):
        opened.append(1)
        entered.set()
        assert release.wait(5)
        return original(request, timeout)

    opener.open = slow_open  # type: ignore[method-assign]
    older = threading.Thread(target=service.check_for_update)
    newer = threading.Thread(target=service.check_for_update)
    older.start()
    assert entered.wait(5)
    newer.start()
    newer.join(0.1)
    assert newer.is_alive()
    assert len(opened) == 1

    release.set()
    older.join(5)
    newer.join(5)

    assert service.last_check_result is UpdateCheckResult.UP_TO_DATE
    assert service.latest_version is None
    assert len(opened) == 2


@pytest.mark.asyncio
async def test_a_requested_check_that_first_finds_a_release_shows_one_notice(tmp_path, monkeypatch) -> None:
    app, scheduler, notices, _ = _host(tmp_path, monkeypatch)
    app.update_service, _ = _service(tmp_path, [_CURRENT, "2.37.0"])
    await app._check_for_update()
    assert notices == []
    await app._check_legacy_update()
    assert notices == [f"Update available: v2.37.0 (you have v{_CURRENT})"]


@pytest.mark.asyncio
async def test_a_requested_check_that_refinds_the_announced_release_notifies_again(tmp_path, monkeypatch) -> None:
    app, scheduler, notices, _ = _host(tmp_path, monkeypatch)
    app.update_service, _ = _service(tmp_path, ["2.37.0", "2.37.0", "2.37.0"])
    await app._check_for_update()
    assert len(notices) == 1
    await app._check_legacy_update()
    assert len(notices) == 2
    await scheduler.advance()  # a background recheck stays quiet
    assert len(notices) == 2


def test_a_failing_reconcile_is_not_run_a_second_time(tmp_path, monkeypatch) -> None:
    app, _, _, _ = _host(tmp_path, monkeypatch)
    calls: list[int] = []

    def reconcile() -> None:
        calls.append(1)
        raise RuntimeError("boom")

    def call_from_thread(callback, *args):
        return callback(*args)

    app._reconcile_update_offer = reconcile
    app._loop = object()
    app._thread_id = -1
    app.call_from_thread = call_from_thread
    app._on_update_check_recorded()
    assert calls == [1]


@pytest.mark.asyncio
async def test_a_withdrawing_check_keeps_a_pending_restart_button(tmp_path, monkeypatch) -> None:
    app, scheduler, _, _ = _host(tmp_path, monkeypatch)
    app.update_service, _ = _service(tmp_path, ["2.37.1", _CURRENT])
    button = _with_sidebar(app, monkeypatch)
    await app._check_for_update()
    app.apt_upgrade_state = SimpleNamespace(restart_version="2.37.1", change=None)
    await scheduler.advance()
    assert app._latest_version is None
    assert "hidden" not in button.classes


@pytest.mark.asyncio
async def test_an_offline_check_that_withdraws_an_untrusted_offer_retracts_it_in_the_app(
    tmp_path, monkeypatch,
) -> None:
    import dataclasses

    app, scheduler, _, _ = _host(tmp_path, monkeypatch)
    app.update_service, _ = _service(tmp_path, ["2.37.1", UpdateCheckResult.OFFLINE])
    button = _with_sidebar(app, monkeypatch)
    await app._check_for_update()
    service = app.update_service
    assert app._latest_version == "2.37.1"

    # The kept manifest stops passing the trust policy, as it does once it expires.
    service._trust_policy = dataclasses.replace(
        service._trust_policy, allowed_origin_prefixes=("https://other.invalid/",),
    )
    await scheduler.advance()

    assert service.last_check_result is UpdateCheckResult.OFFLINE
    assert service.latest_version is None
    assert app._latest_version is None
    assert "hidden" in button.classes


@pytest.mark.asyncio
async def test_an_offer_found_under_a_modal_shows_on_the_sidebar_beneath_it() -> None:
    from textual.screen import ModalScreen
    from textual.widgets import Label

    from tests.test_sidebar_presentation import _SidebarHost

    class _Modal(ModalScreen[None]):
        def compose(self):
            yield Label("modal")

    app = _SidebarHost()
    async with app.run_test(size=(100, 30)) as pilot:
        sidebar = app.screen.query_one(Sidebar)
        update = sidebar.query_one("#nav_update", Button)
        assert update.has_class("hidden")

        app.push_screen(_Modal())
        await pilot.pause()
        app._latest_version = "9.8.7"
        app._show_update_button("9.8.7")
        await pilot.pause()

        app.pop_screen()
        await pilot.pause()
        assert app.screen.query_one(Sidebar) is sidebar
        assert not update.has_class("hidden")
        assert update.label.plain == "Update to v9.8.7"
