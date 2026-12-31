"""The app's wait for the e-mail of an identity reset, and the Vault screen beside it."""
from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from textual.screen import Screen
from textual.widgets import Button, Static
from textual.widgets._toast import Toast

from servonaut.app import ServonautApp
from servonaut.screens import _vault_reset_wait as reset_wait
from servonaut.screens.vault import VaultScreen
from servonaut.services.api_client import APIError
from servonaut.services.vault import platform_support
from tests._async_bounds import wait_until
from tests.test_vault_screen import _StyledVaultHost
from tests.test_vault_newer_status import _PERSONAL, _NewerService, _line, _loaded
from tests.test_vault_reset_screen import _Elsewhere

WAITS = "Next: Confirm the reset in the e-mail"
SAVED = "Your new vault identity is saved on this computer."
pytestmark = pytest.mark.usefixtures("navigation_open")


@pytest.fixture(autouse=True)
def _short_waits(monkeypatch) -> None:
    monkeypatch.setattr("servonaut.screens.vault._approval_poll_delay", lambda *_given: 0.02)


class _Service(_NewerService):
    """A service whose reset waits until a test names another answer."""

    def __init__(self, **options) -> None:
        super().__init__(**options)
        self.identity_reset_waiting = False
        self.answer: dict = {"state": "pending_reset"}
        self.failure: Exception | None = None
        self.polls = 0
        self.pollers: set = set()
        self.retired = self.abandoned = 0

    async def reset_impact(self, reason=None):
        raise RuntimeError("not asked here")

    async def reset_identity(self, *, reason, recovery_confirmation):
        self.identity_reset_waiting = True
        return {"state": "pending_reset"}

    async def poll_reset_identity(self):
        self.polls += 1
        self.pollers.add(asyncio.current_task())
        if self.failure is not None:
            raise self.failure
        if self.answer["state"] != "pending_reset":
            self.identity_reset_waiting = False
        return self.answer

    async def retire_unused_device(self) -> None:
        self.retired += 1

    def abandon_identity_reset(self) -> None:
        self.abandoned += 1
        self.identity_reset_waiting = False


def _next(screen) -> str:
    line = screen.query_one("#vault_next_step", Static)
    return str(line.render()) if line.has_class("-shown") else ""


def _toasts(app) -> list[str]:
    return [" ".join(str(toast.render()).split()) for toast in app.screen.query(Toast)]


async def _asked(app, pilot) -> VaultScreen:
    screen = await _loaded(app, pilot)
    screen.run_worker(screen._reset_identity(AsyncMock(return_value=True), "rotate"), group="vault")
    await wait_until(lambda: _next(screen) == WAITS and not screen._busy_work and app._vault_reset_wait.worker)
    return screen


@pytest.mark.asyncio
@pytest.mark.parametrize("on", [True, False], ids=["newer", "older"])
@pytest.mark.parametrize("size", [(100, 30), (160, 50)])
async def test_the_screen_stays_usable_while_the_reset_waits(on, size) -> None:
    service = _Service(on=on)
    app = _StyledVaultHost(service)
    async with app.run_test(size=size, notifications=True) as pilot:
        screen = await _asked(app, pilot)

        assert "keep it open; you can leave this screen" in _line(screen)
        status = screen.query_one("#vault_status", Static)
        await wait_until(lambda: status.content_size.height >= status.get_content_height(
            status.container_size, app.size, status.content_size.width))
        assert not screen._busy_work and not screen.query_one("#vault_refresh", Button).disabled
        reset = screen.query_one("#vault_reset", Button)
        assert reset.has_class("-reset-waits") and screen.check_action("press_button", ("vault_reset",)) is False
        asked = service.loads
        screen.action_refresh()
        await wait_until(lambda: service.loads > asked and not screen._busy_work and _next(screen) == WAITS)
        assert "you can leave this screen" in _line(screen)
        screen.action_items()
        await wait_until(lambda: screen._table_mode == "items" and not screen._busy_work)
        polled = service.polls
        await wait_until(lambda: service.polls > polled + 2)
        assert len(service.pollers) == 1 and not _toasts(app)


@pytest.mark.asyncio
async def test_a_view_left_open_is_reopened_while_the_reset_waits() -> None:
    service = _Service(on=True)
    service.identity_reset_waiting = True
    app = _StyledVaultHost(service)
    app.vault_last_view, app.vault_last_vault = "vault_items", _PERSONAL
    async with app.run_test(size=(100, 30), notifications=True) as pilot:
        await wait_until(lambda: isinstance(app.screen, VaultScreen) and app.screen._table_mode == "items"
                         and not app.screen._busy_work and service.polls > 2)
        assert _next(app.screen) == WAITS and not _toasts(app)


@pytest.mark.asyncio
@pytest.mark.parametrize("on", [True, False], ids=["newer", "older"])
async def test_a_confirmation_while_another_screen_is_open_is_said(on) -> None:
    service = _Service(on=on)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(100, 30), notifications=True) as pilot:
        screen = await _asked(app, pilot)
        screen.action_back()
        await wait_until(lambda: app.screen is not screen)
        assert not _toasts(app)
        polled = service.polls
        await wait_until(lambda: service.polls > polled + 2)

        service.answer = {"state": "confirmed", "device_id": "device-7"}

        await wait_until(lambda: _toasts(app) == [SAVED])
        await wait_until(lambda: 0 < app.screen.query(Toast).last().content_size.height <= 2)
        assert not reset_wait.running(app)


@pytest.mark.asyncio
@pytest.mark.parametrize(("state", "said"), [
    ("confirmed", "Identity reset confirmed."),
    ("saved_already", "Identity reset confirmed."),
    ("over", "The reset is over: it was cancelled, expired or replaced."),
    ("expired_unread", "The time to confirm the reset has passed."),
    ("device_gone", "The reset's device is no longer active."),
    ("not_verified", "its new identity could not be verified on this computer. Choose Recover"),
    ("not_saved", "the new identity could not be saved on this computer: "),
])
async def test_an_open_screen_reads_again_when_the_wait_ends(state, said) -> None:
    service = _Service(on=True)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(100, 30), notifications=True) as pilot:
        screen = await _asked(app, pilot)
        loads = service.loads

        service.answer = {"state": state, "error": OSError("disk is full")}
        if state == "expired_unread":
            said = "Choose Refresh to see where it stands."

        await wait_until(lambda: service.loads > loads and not screen._busy_work and said in _line(screen))
        assert "Identity reset requested" not in _line(screen) and _next(screen) != WAITS
        assert not screen.query_one("#vault_reset", Button).has_class("-reset-waits")
        await wait_until(lambda: len(_toasts(app)) == 1)
        if state in ("device_gone", "not_verified", "not_saved"):
            assert _line(screen).count("recovery key") == 1


@pytest.mark.asyncio
async def test_polls_that_keep_failing_are_named_quietly_and_asked_again() -> None:
    service = _Service(on=True)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(100, 30), notifications=True) as pilot:
        screen = await _asked(app, pilot)
        busy = screen.query_one("#vault_busy")
        service.failure = APIError(code="server_error", message="unavailable", status=503)

        await wait_until(lambda: "Cannot check the reset right now" in str(busy.render()))
        assert _next(screen) == WAITS and not _toasts(app) and not screen._busy_work

        service.failure = None
        await wait_until(lambda: "Waiting for you to confirm" in str(busy.render()))


def _signed_out(app, service) -> SimpleNamespace:
    """What the sign-out handlers of the app touch, around the wait of *app*."""
    return SimpleNamespace(
        _vault_reset_wait=app._vault_reset_wait, vault_command_service=service, relay_manager=None,
        workers=SimpleNamespace(cancel_group=lambda *_given: None), config_sync_service=None,
        memory_sync_service=None, _forget_bw_keys=lambda: None, notify=lambda *_given, **_more: None,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("handler", ["on_user_logout", "_on_sign_in_ended"])
async def test_signing_out_ends_the_wait_and_forgets_the_keys(handler) -> None:
    service = _Service(on=True)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(100, 30)) as pilot:
        await _asked(app, pilot)
        worker = app._vault_reset_wait.worker

        stub = _signed_out(app, service)
        told: list[str] = []
        stub.notify = lambda said, **_more: told.append(said)

        getattr(ServonautApp, handler)(stub)

        assert sum("this computer no longer holds its keys" in said for said in told) == 1

        await wait_until(lambda: worker.is_finished)
        assert service.abandoned == 1 and not reset_wait.running(app)


@pytest.mark.asyncio
async def test_closing_the_app_ends_the_wait_and_drops_the_keys() -> None:
    service = _Service(on=True)
    service.close = service.abandon_identity_reset
    app = _StyledVaultHost(service)
    async with app.run_test(size=(100, 30)) as pilot:
        await _asked(app, pilot)
        worker = app._vault_reset_wait.worker
        await ServonautApp.on_unmount(SimpleNamespace(
            team_policy=None, vault_command_service=service, relay_manager=None,
            _close_file_transfers=AsyncMock()))
        assert service.abandoned == 1 and not service.identity_reset_waiting

    assert worker.is_finished


@pytest.mark.asyncio
async def test_a_screen_opened_again_starts_no_second_wait() -> None:
    service = _Service(on=True)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(100, 30)) as pilot:
        screen = await _asked(app, pilot)
        worker = app._vault_reset_wait.worker

        app.push_screen(VaultScreen())
        await wait_until(lambda: app.screen is not screen
                         and getattr(app.screen, "_identity_state", "") == "ready" and not app.screen._busy_work)
        app.push_screen(Screen())
        polled = service.polls
        await wait_until(lambda: service.polls > polled + 3)

        assert app._vault_reset_wait.worker is worker and len(service.pollers) == 1


@pytest.mark.asyncio
async def test_a_load_retires_a_device_that_is_left_over() -> None:
    service = _Service(on=True)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(100, 30)) as pilot:
        screen = await _loaded(app, pilot)
        assert service.retired == 1

        screen.action_refresh()

        await wait_until(lambda: service.retired == 2 and not screen._busy_work)


@pytest.mark.asyncio
async def test_a_wait_ended_from_outside_is_said_once_and_leaves_the_screen() -> None:
    service = _Service(on=True)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(100, 30), notifications=True) as pilot:
        screen = await _asked(app, pilot)
        loads = service.loads

        reset_wait.stop(app)
        reset_wait.stop(app)

        await wait_until(lambda: service.loads > loads and not screen._busy_work and len(_toasts(app)) == 1)
        assert "this computer no longer holds its keys" in _toasts(app)[0]
        assert _next(screen) != WAITS and "Identity reset requested" not in _line(screen)
        assert not screen.query_one("#vault_reset", Button).has_class("-reset-waits")


@pytest.mark.asyncio
async def test_a_service_built_again_ends_the_wait(monkeypatch) -> None:
    service = _Service(on=True)
    service.close = lambda: None
    app = _StyledVaultHost(service)
    async with app.run_test(size=(100, 30)) as pilot:
        await _asked(app, pilot)
        stub = _signed_out(app, service)
        monkeypatch.setattr(platform_support, "vault_unsupported", lambda: True)

        ServonautApp._build_vault_service(stub)

        assert service.abandoned == 1 and not reset_wait.running(app)


class _LostComputer(_Elsewhere):
    """A computer without the identity whose own reset waits."""

    def __init__(self) -> None:
        super().__init__(used=True, waiting=True)
        self.identity_reset_waiting = True

    async def poll_reset_identity(self):
        return {"state": "pending_reset"}


@pytest.mark.asyncio
async def test_a_computer_without_the_identity_offers_no_second_reset() -> None:
    app = _StyledVaultHost(_LostComputer())
    async with app.run_test(size=(100, 30)) as pilot:
        await wait_until(lambda: isinstance(app.screen, VaultScreen) and not app.screen._busy_work
                         and _next(app.screen) == WAITS)
        screen = app.screen

        await pilot.pause()
        assert not screen.query_one("#vault_lost_devices", Button).display
        assert not screen.query_one("#vault_reset", Button).display
        assert screen.check_action("press_button", ("vault_lost_devices",)) is False
        summary = screen.query_one("#vault_identity_state", Static).render().plain
        assert "Reset waiting" in summary and "Add this device" not in summary


@pytest.mark.asyncio
async def test_a_reset_noted_here_names_the_recovery_key_shown_for_it() -> None:
    service = _Elsewhere(used=True, waiting=True)
    service.reset_asked_here = lambda _remote: True
    app = _StyledVaultHost(service)
    async with app.run_test(size=(100, 30)) as pilot:
        await wait_until(lambda: "requested from this computer" in _line(app.screen)
                         and not app.screen._busy_work)

        assert "shown for that request" in _line(app.screen)
        assert _next(app.screen) == WAITS


@pytest.mark.asyncio
@pytest.mark.parametrize("here", [True, False], ids=["keys-are-here", "keys-are-not"])
async def test_recover_asks_for_the_key_only_where_the_identity_is_missing(here) -> None:
    service = _Elsewhere(used=True, waiting=False)
    service.identity_already_here = AsyncMock(return_value=here)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(100, 30), notifications=True) as pilot:
        await wait_until(lambda: getattr(app.screen, "_identity_state", "") == "remote_identity"
                         and not app.screen._busy_work)
        screen = app.screen

        screen.action_recover()

        if here:
            await wait_until(lambda: _toasts(app) == ["Your vault identity is already on this computer."])
            assert app.screen is screen
        else:
            await wait_until(lambda: app.screen is not screen and bool(app.screen.query("#vault_secret_input")))


@pytest.mark.asyncio
@pytest.mark.parametrize("transfers", [False, True], ids=["reset-only", "with-transfers"])
async def test_quitting_while_a_reset_waits_asks_first(transfers) -> None:
    pushed: list = []
    summary = SimpleNamespace(running=1, queued=0)
    stub = SimpleNamespace(
        screen=None, push_screen=lambda screen, callback: pushed.append(screen),
        transfer_manager=SimpleNamespace(summary=lambda: summary), _transfers_active=lambda: transfers,
        _reset_waits=lambda: True, _refuse_navigation=lambda: False,
    )
    stub._ask_before_quit = lambda: ServonautApp._ask_before_quit(stub)

    await ServonautApp.action_quit(stub)

    assert len(pushed) == 1
    said = str(pushed[0]._description)
    assert "A vault identity reset waits for its e-mail" in said
    assert ("Transfers are not finished" in said) is transfers


@pytest.mark.asyncio
async def test_the_quit_question_shows_what_quitting_drops_on_a_short_terminal() -> None:
    app = _StyledVaultHost(_NewerService())
    async with app.run_test(size=(100, 30)) as pilot:
        stub = SimpleNamespace(
            screen=None, push_screen=lambda screen, callback: app.push_screen(screen, callback),
            _transfers_active=lambda: False, _reset_waits=lambda: True,
        )
        ServonautApp._ask_before_quit(stub)
        await wait_until(lambda: bool(app.screen.query("DialogBody .dialog-consequence")))
        await pilot.wait_for_scheduled_animations()

        body = app.screen.query_one("DialogBody")
        await wait_until(lambda: body.region.height > 0)
        dropped = app.screen.query_one("DialogBody .dialog-consequence")
        assert body.region.contains_region(dropped.region)
        assert not body.allow_vertical_scroll
