"""The Vault screen's next step and dialogs after an import, an approval or a new recovery key."""
from __future__ import annotations

import asyncio
from typing import Any

import pytest
from textual.widgets import Button, DataTable, Static

from servonaut.screens._vault_command_words import failure_words
from servonaut.screens._vault_reset import description_lines
from servonaut.screens.confirm_action import ConfirmActionScreen
from servonaut.screens.vault import VaultRecoveryConfirmModal
from servonaut.screens.vault_first_recipients import NamingConfirmScreen
from servonaut.services.api_client import APIError
from servonaut.services.vault.reset_impact import VaultAtStake
from tests._async_bounds import wait_until
from tests.test_vault_newer_status import _NewerService, _facts, _line, _loaded, _next, _note
from tests.test_vault_next_step import _KeylessService, _newer_row
from tests.test_vault_recovery_keys_screen import (
    _KeyService, _a_personal_key_is_worth_making, _dialog, _done, _key, _make, _open, _to_key_dialog, _type_remove,
)
from tests.test_vault_screen import _StyledVaultHost
from tests.test_vault_workspace_views import _ITEM_1, _PERSONAL, _TEAM

pytestmark = pytest.mark.usefixtures("navigation_open", "_a_personal_key_is_worth_making")

_SIZES = pytest.mark.parametrize("size", [(160, 50), (100, 30)], ids=["160x50", "100x30"])
_SWITCH = pytest.mark.parametrize("on", [True, False], ids=["newer", "older"])
_WAITING = [{"device_id": "d-1", "status": "active"}, {"device_id": "d-2", "status": "pending"}]


def _heading(dialog) -> str:
    return dialog.query_one("#consequences_label", Static).render().plain


async def _confirm_dialog(app, pilot) -> ConfirmActionScreen:
    await wait_until(lambda: isinstance(app.screen, ConfirmActionScreen) and app.screen.is_mounted)
    await pilot.pause()
    return app.screen


async def _items(app, pilot):
    screen = await _loaded(app, pilot)
    screen.action_items()
    await wait_until(lambda: screen._table_mode == "items" and not screen._busy_work)
    return screen


@pytest.mark.asyncio
@_SWITCH
async def test_the_reveal_hint_names_the_key_as_it_is_bound(on) -> None:
    app = _StyledVaultHost(_NewerService(on=on))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _items(app, pilot)

        assert _line(screen).endswith("press v to reveal."), _line(screen)


@pytest.mark.asyncio
@_SWITCH
@_SIZES
async def test_what_a_reveal_leaves_behind_is_not_listed_as_an_action(size, on) -> None:
    app = _StyledVaultHost(_NewerService(on=on))
    async with app.run_test(size=size) as pilot:
        screen = await _items(app, pilot)
        screen.action_reveal()
        dialog = await _confirm_dialog(app, pilot)

        assert _heading(dialog) == "Good to know:"
        assert dialog.query_one(".consequence_item").region.height


@pytest.mark.asyncio
@_SWITCH
@_SIZES
async def test_a_change_of_the_vault_key_shows_what_to_know_without_scrolling(size, on) -> None:
    app = _StyledVaultHost(_NewerService(on=on))
    async with app.run_test(size=size) as pilot:
        screen = await _loaded(app, pilot)
        screen.query_one("#vault_rotate", Button).press()
        await wait_until(lambda: isinstance(app.screen, NamingConfirmScreen) and app.screen.is_mounted)
        await pilot.pause()

        assert _heading(app.screen) == "Good to know:"
        await pilot.pause()
        dialog = app.screen
        shown = dialog.query_one("DialogBody")
        first = dialog.query(".consequence_item").first()
        assert shown.region.contains_region(first.region), (shown.region, first.region)


@pytest.mark.asyncio
@_SWITCH
@pytest.mark.parametrize(("imported", "which"), [(1, "this key"), (2, "these keys")])
async def test_after_an_import_only_one_line_says_next(on, imported, which) -> None:
    app = _StyledVaultHost(_NewerService(on=on))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        references = [{"source": "ssh", "type": "ssh_key"}] * imported

        await screen._refresh_imported_vault_metadata(_PERSONAL, imported, 0, references)

        assert _line(screen).endswith(
            f"Use Bind to server or Auto-bind keys to attach {which} to a server."), _line(screen)
        assert "Next:" not in _line(screen)


class _AddingService(_NewerService):
    """This computer asks to be added and nobody answers yet; *fails* ends the wait."""

    def __init__(self, *, on: bool = True) -> None:
        super().__init__(on=on)
        self.fails = False
        self.polled = 0

    async def status(self):
        return {"remote": {"identity": {"identity_id": "i", "trust_status": "confirmed"}}, "local_identity": None}

    async def add_device(self, **_kwargs):
        return {"identity": {"identity_id": "i"}, "expires_at": "2030-01-01T00:00:00Z"}

    async def poll_pending_device(self, **_kwargs):
        self.polled += 1
        if self.fails:
            raise RuntimeError("the request expired")
        return {"state": "pending"}

    def approval_poll_delay(self, attempt: int) -> float:
        return 0.01

    async def cancel_pending_device(self, **_kwargs):
        return None


@pytest.mark.asyncio
@_SIZES
@pytest.mark.parametrize("ending", ["stopped", "failed"])
async def test_while_a_computer_waits_the_next_step_is_the_approval(size, ending) -> None:
    service = _AddingService()
    app = _StyledVaultHost(service)
    async with app.run_test(size=size) as pilot:
        await wait_until(lambda: getattr(app.screen, "_identity_state", "") == "remote_identity"
                         and not app.screen._busy_work)
        screen = app.screen
        assert _next(screen) == "Next: Add device"

        screen._add_device_worker = screen.run_worker(screen._add_device("web-1"), group="vault", exclusive=True)
        await wait_until(lambda: service.polled > 1)

        assert _next(screen) == "Next: Approve this computer on a computer that opens your vaults"
        assert screen.query_one("#vault_next_step").region.height

        if ending == "stopped":
            screen._stop_add_device()
        else:
            service.fails = True
        await wait_until(lambda: not screen._busy_work and _next(screen) == "Next: Add device")


@pytest.mark.asyncio
async def test_the_older_format_keeps_its_next_step_while_a_computer_waits() -> None:
    service = _AddingService(on=False)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: getattr(app.screen, "_identity_state", "") == "remote_identity"
                         and not app.screen._busy_work)
        screen = app.screen
        screen._add_device_worker = screen.run_worker(screen._add_device("web-1"), group="vault", exclusive=True)
        await wait_until(lambda: service.polled > 1)

        assert _next(screen) == "Next: Add device"
        screen._stop_add_device()


class _WaitingDevice(_KeylessService):
    """A device waits for approval while a team vault has no recovery key."""

    def __init__(self, **options: Any) -> None:
        super().__init__(**options)
        self.approved = False
        self.list_fails = False
        self.approves_once = False

    async def status(self):
        status = await super().status()
        status["remote"]["devices"] = [dict(row) for row in _WAITING]
        return status

    async def list_devices(self):
        if self.approved and self.list_fails:
            raise RuntimeError("no list")
        return [
            {"device_id": "d-1", "name": "web-1", "platform": "linux", "status": "active"},
            {"device_id": "d-2", "name": "web-1", "platform": "linux",
             "status": "active" if self.approved else "pending"},
        ]

    async def approve_device(self, *, device_id, confirmation):
        self.approved = True
        return {}


@pytest.mark.asyncio
@_SIZES
async def test_a_device_that_waits_comes_before_a_recovery_key(size) -> None:
    app = _StyledVaultHost(_WaitingDevice())
    async with app.run_test(size=size) as pilot:
        screen = await _loaded(app, pilot)
        await pilot.pause(0.3)

        assert _next(screen) == "Next: Approve device in Devices"
        assert [button.id for button in screen.query("Button.-next-action")] == ["vault_devices"]

        screen.action_devices()
        await wait_until(lambda: screen._table_mode == "devices" and not screen._busy_work
                         and _next(screen) == "Next: Approve device")
        screen.query_one("#vault_table", DataTable).move_cursor(row=0)
        await wait_until(lambda: _next(screen) == "")


@pytest.mark.asyncio
@pytest.mark.parametrize("on", [True, False], ids=["newer", "older"])
@pytest.mark.parametrize("list_fails", [False, True], ids=["read-again", "unreadable"])
async def test_an_approved_device_no_longer_shows_as_waiting(list_fails, on) -> None:
    service = _WaitingDevice(on=on)
    service.list_fails = list_fails
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        screen.action_devices()
        await wait_until(lambda: screen._table_mode == "devices" and not screen._busy_work)

        screen.run_worker(screen._approve_device("d-2", None), group="vault", exclusive=True)
        await wait_until(lambda: service.approved and not screen._busy_work and screen._devices[1]["status"] == "active")
        await pilot.pause(0.3)

        assert _line(screen) == "Device approved: it can open your vaults now."
        assert screen.query_one("#vault_table", DataTable).cursor_row == 1
        assert "Approve device" not in _next(screen)
        assert screen.query_one("#vault_approve", Button).variant != "primary"


class _OwnDevice(_WaitingDevice):
    """Two devices of one name, the second of them this computer."""

    def __init__(self, **options: Any) -> None:
        super().__init__(**options)
        device = type("Device", (), {"device_id": "d-2"})()
        identity = type("Identity", (), {"device": device, "fingerprint": ""})()
        self.store = type("Store", (), {"identity": identity})()


@pytest.mark.asyncio
@_SWITCH
@_SIZES
async def test_the_row_of_this_computer_is_marked(size, on) -> None:
    app = _StyledVaultHost(_OwnDevice(on=on))
    async with app.run_test(size=size) as pilot:
        screen = await _loaded(app, pilot)
        screen.action_devices()
        await wait_until(lambda: screen._table_mode == "devices" and not screen._busy_work)
        table = screen.query_one("#vault_table", DataTable)

        assert [str(table.get_row_at(row)[0]) for row in range(2)] == ["web-1", "web-1 (this computer)"]
        table.move_cursor(row=1)
        await wait_until(lambda: _facts(screen).startswith("web-1 (this computer)"))
        table.move_cursor(row=0)
        await wait_until(lambda: "(this computer)" not in _facts(screen))


class _TeamKeys(_KeyService):
    """A team vault whose list of vaults follows the recovery keys made and removed."""

    async def list_vaults(self):
        rows = await super().list_vaults()
        return [rows[0], _newer_row(rows[1], escrow=[{"escrow_id": row["escrow_id"], "revoked_at": None}
                                                     for row in self.keys])]


@pytest.mark.asyncio
@_SIZES
async def test_the_next_step_follows_a_new_and_a_removed_recovery_key(size) -> None:
    app = _StyledVaultHost(_TeamKeys())
    async with app.run_test(size=size) as pilot:
        screen = await _open(app, pilot)
        assert screen._selected_vault_id == _TEAM
        assert _next(screen) == "Next: New recovery key"

        await _make(app, pilot, screen)
        await pilot.pause(0.3)
        assert _next(screen) == ""
        screen.action_roster()
        await wait_until(lambda: screen._table_mode == "roster" and not screen._busy_work)
        await pilot.pause(0.3)
        assert _next(screen) == ""

        screen.action_recovery_keys()
        await wait_until(lambda: screen._table_mode == "recovery_keys" and not screen._busy_work)
        await _type_remove(app, pilot, screen)
        screen.action_roster()
        await wait_until(lambda: screen._table_mode == "roster" and not screen._busy_work)
        await wait_until(lambda: _next(screen) == "Next: Recovery keys")


@pytest.mark.parametrize("newer", [True, False], ids=["newer", "older"])
@pytest.mark.parametrize("may_make", [True, False], ids=["may-make", "may-not"])
def test_a_recovery_key_is_offered_as_a_second_way_to_keep_a_vault(newer, may_make) -> None:
    vault = VaultAtStake("v", "Store", "Store", "web", (), False, may_make_recovery_key=may_make)
    from servonaut.services.vault.reset_impact import ResetImpact

    said = "\n".join(description_lines(ResetImpact((vault,)), vault, str, newer))

    assert "cancel and let somebody else in first with Process grants" in said
    assert ("or make a recovery key with New recovery key." in said) is (newer and may_make)


@pytest.mark.asyncio
@_SIZES
@pytest.mark.parametrize("kind", ["vault", "identity"])
async def test_what_is_typed_goes_into_the_first_field(size, kind) -> None:
    app = _StyledVaultHost(_KeyService())
    async with app.run_test(size=size) as pilot:
        screen = await _open(app, pilot)
        if kind == "vault":
            dialog = await _to_key_dialog(app, pilot, screen)
        else:
            app.push_screen(VaultRecoveryConfirmModal("SVRK1-" + "-".join(["AAAA"] * 13)))
            dialog = await _dialog(app, pilot, VaultRecoveryConfirmModal)
        first, second = (f"vault_recovery_group_{index}" for index in dialog._checks)

        await wait_until(lambda: dialog.focused is not None and dialog.focused.id == first)
        order = [dialog.focused.id]
        for _ in range(3):
            await pilot.press("tab")
            order.append(dialog.focused.id)
        assert order == [first, second, "vault_recovery_cancel", "vault_recovery_confirm"]
        dialog.query_one(f"#{first}").focus()
        await pilot.press("enter", "enter")
        assert app.screen is dialog, "Enter in an empty field confirms nothing"


@pytest.mark.parametrize("code, says", [
    ("identity_unconfirmed", "your vault identity is not confirmed yet"),
    ("no_identity", "this device does not hold your current vault identity"),
])
def test_the_app_and_the_command_line_say_why_a_vault_was_not_made(code, says, capsys) -> None:
    from servonaut.cli import vault as cli_vault
    from tests.test_cli_vault_answers import _parser

    refused = APIError(code=code, message="Refused", status=409)

    class Service:
        async def create_vault(self, **_kwargs):
            raise refused

    cli_vault.set_vault_service_factory(Service)
    try:
        assert cli_vault.handle_vault_command(_parser().parse_args(["vault", "create", "--name", "Personal"])) == 1
    finally:
        cli_vault.set_vault_service_factory(None)

    assert says in capsys.readouterr().err
    assert says in failure_words(None, refused)
