"""The Vault screen's view of recovery keys: the list, a new key and a removal."""
from __future__ import annotations

from typing import Any

import pytest
from textual.widgets import Button, DataTable, Input, Static

from servonaut.screens.vault import VaultRecoveryConfirmModal
from servonaut.screens.vault_recovery_keys import (
    NewRecoveryKeyModal,
    RemoveRecoveryKeyScreen,
    VaultRecoveryLabelModal,
)
from servonaut.services.api_client import APIError
from servonaut.services.vault import recovery_setup
from servonaut.services.vault.change_record import KeyChange
from servonaut.services.vault.crypto_v2 import format_vault_recovery_key
from servonaut.services.vault.errors import CONTACT_URL, VaultUserError, note_key_change
from servonaut.services.vault.recovery_key_admin import RemovalRefused
from servonaut.services.vault.recovery_keys import ShownRecoveryKey
from servonaut.services.vault.team_vault_client import (
    VaultKeyChangeSuperseded, VaultKeyChangeUnknown, VaultRotationBlockedError,
)
from tests._async_bounds import wait_until
from tests.test_vault_newer_status import _NewerService, _line, _loaded, _next, _reload
from tests.test_vault_screen import _StyledVaultHost
from tests.test_vault_workspace_views import _PERSONAL, _TEAM, _facts

pytestmark = pytest.mark.usefixtures("navigation_open")

_FIRST = "11111111-1111-4111-8111-111111111111"
_SECOND = "22222222-2222-4222-8222-222222222222"
_NEW = "33333333-3333-4333-8333-333333333333"
#: A key of the real form and length, from fixed bytes.
_PRINTED = format_vault_recovery_key(bytes(range(32)))
_BUTTONS = ("vault_new_recovery_key", "vault_remove_recovery_key")


def _wrapped(cause: Exception) -> Exception:
    """As a key change ends that removed another key before it stopped."""
    stopped = VaultRotationBlockedError(f"{cause} “Home” was already removed.")
    stopped.__cause__ = cause
    return stopped


def _answer_lost() -> Exception:
    """As a vault of the older format passes on that the service answered a sent key change with an error."""
    failure = APIError(status=500, code="server_error", message="oops")
    note_key_change(failure, KeyChange.SENT)
    return failure


def _key(escrow_id: str = _FIRST, label: str = "Office safe", **more: Any) -> dict[str, Any]:
    return {
        "id": escrow_id[:8], "escrow_id": escrow_id, "label": label, "added": "2026-03-04T10:00:00Z",
        "opens_current_vault_key": True, "state": "listed", "state_code": "listed", "day": "", **more,
    }


_AS_TODAY = recovery_setup.new_key_helps


@pytest.fixture(autouse=True)
def _a_personal_key_is_worth_making(monkeypatch) -> None:
    """These tests show the view's actions on the personal vault, as once a key of one helps after a reset."""
    monkeypatch.setattr(recovery_setup, "new_key_helps", lambda vault: True)


class _KeyService(_NewerService):
    """Stands in for the service's recovery key calls, with each answer it can give."""

    def __init__(self, keys=(), *, may_remove: bool = True, made=None, **options: Any) -> None:
        super().__init__(**options)
        self.keys = [dict(row) for row in keys]
        self.may_remove = may_remove
        #: Added to the answer of a new key; an exception is raised after the key was kept.
        self.made = made or {}
        self.remove_fails: Exception | None = None
        self.remove_stops_early: Exception | None = None
        self.rotate_fails: Exception | None = None
        self.list_fails: Exception | None = None
        self.sent: list[tuple[str, str]] = []
        self.on_removal = lambda: None
        #: Whether the removal of the listed keys was asked for before; ``None``: as the row says.
        self.asked_before: bool | None = None
        self.not_kept = VaultUserError("escrow recovery key was not confirmed")

    async def list_recovery_keys(self, *, vault_id):
        if self.list_fails:
            raise self.list_fails
        return {"vault_id": vault_id, "recovery_keys": [dict(row) for row in self.keys], "may_remove": self.may_remove}

    async def setup_escrow(self, *, vault_id, label, recovery_confirmation, ask, terminal):
        assert terminal is True and ask is not None
        if not await recovery_confirmation(ShownRecoveryKey(_PRINTED, _NEW[:8])):
            raise self.not_kept
        self.sent.append(("make", label))
        if isinstance(self.made, Exception):
            raise self.made
        answer = {
            "vault_id": vault_id, "escrow_id": _NEW, "label": label, "can_open_vault": True, "listed_as_made": True,
            **self.made,
        }
        if answer["listed_as_made"] is True:
            self.keys.append(_key(_NEW, label, opens_current_vault_key=answer["can_open_vault"]))
        return answer

    async def remove_recovery_key(self, *, vault_id, key, confirm):
        if self.remove_stops_early:
            raise self.remove_stops_early
        row = next(row for row in self.keys if row["escrow_id"] == key)
        asked_before = row.get("state_code") == "removed_listed" if self.asked_before is None else self.asked_before
        if not await confirm(row["label"], key[:8], len(self.keys) > 1, asked_before):
            return None
        self.sent.append(("remove", key))
        self.on_removal()
        if self.remove_fails:
            raise self.remove_fails
        self.keys.remove(row)
        return {"removed": row["label"], "id": key[:8], "vault_id": vault_id}

    async def rotate(self, *, vault_id, ask, recovery_key):
        self.sent.append(("rotate", vault_id))
        if self.rotate_fails:
            raise self.rotate_fails
        return {"current_version": 2, "vault": {"name": "Personal", "kind": "personal"}}


async def _open(app, pilot):
    screen = await _loaded(app, pilot)
    screen.action_recovery_keys()
    await wait_until(lambda: screen._table_mode == "recovery_keys" and not screen._busy_work)
    await pilot.pause()
    return screen


def _shown(screen) -> list[str]:
    return [button_id for button_id in _BUTTONS if screen.query_one(f"#{button_id}", Button).display]


def _cells(screen) -> list[list[str]]:
    table = screen.query_one("#vault_table", DataTable)
    return [[str(cell) for cell in table.get_row_at(row)] for row in range(table.row_count)]


async def _dialog(app, pilot, kind):
    await wait_until(lambda: isinstance(app.screen, kind) and app.screen.is_mounted)
    await pilot.pause()
    return app.screen


async def _done(screen) -> None:
    await wait_until(lambda: screen.app.screen is screen and not screen._busy_work)


async def _named_next(pilot, screen, step: str) -> None:
    """The next step is named and survives the facts that are redrawn a moment later."""
    await wait_until(lambda: _next(screen) == step)
    await pilot.pause(0.3)
    assert _next(screen) == step
    # Nothing takes the focus: the line that says why stays in view, and no Enter removes anything.
    assert not isinstance(screen.focused, Button) or screen.focused.id == "vault_recovery_keys"


async def _to_key_dialog(app, pilot, screen, label: str = "Office safe"):
    screen.action_new_recovery_key()
    first = await _dialog(app, pilot, VaultRecoveryLabelModal)
    first.query_one("#vault_key_label", Input).value = label
    await pilot.pause()
    await pilot.press("enter")
    return await _dialog(app, pilot, VaultRecoveryConfirmModal)


async def _keep(pilot, dialog) -> None:
    for index in dialog._checks:
        dialog.query_one(f"#vault_recovery_group_{index}", Input).value = dialog._groups[index]
    dialog.query_one("#vault_recovery_confirm", Button).press()
    await pilot.pause()


async def _make(app, pilot, screen, label: str = "Office safe") -> str:
    await _keep(pilot, await _to_key_dialog(app, pilot, screen, label))
    await _done(screen)
    return _line(screen)


async def _type_remove(app, pilot, screen):
    screen.action_remove_recovery_key()
    dialog = await _dialog(app, pilot, RemoveRecoveryKeyScreen)
    dialog.query_one("#confirm_input", Input).value = "REMOVE"
    await pilot.pause()
    dialog.query_one("#btn_confirm", Button).press()
    await _done(screen)


# The list -----------------------------------------------------------------


@pytest.mark.asyncio
async def test_the_list_says_what_each_key_does() -> None:
    keys = [
        _key(), _key(_SECOND, "Home", opens_current_vault_key=False),
        _key(_NEW, "Bank", opens_current_vault_key=None),
    ]
    app = _StyledVaultHost(_KeyService(keys))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _open(app, pilot)
        assert [row[:4] for row in _cells(screen)] == [
            ["Office safe", "11111111", "Yes", "2026-03-04"],
            ["Home", "22222222", "No: not given the vault key", "2026-03-04"],
            ["Bank", "33333333", "Not known", "2026-03-04"],
        ]
        assert _line(screen) == "Recovery keys loaded. 1 of 3 opens the vault now."
        assert screen.query_one("#vault_records_heading", Static).render().plain == "Recovery keys"
        assert _shown(screen) == list(_BUTTONS)
        assert "ID: 11111111 (the first 8 characters, as on the printed sheet)" in _facts(screen)


@pytest.mark.asyncio
async def test_the_hint_under_the_heading_belongs_to_the_view() -> None:
    app = _StyledVaultHost(_KeyService([_key()]))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _open(app, pilot)
        hint = screen.query_one("#vault_records_hint", Static)
        assert hint.render().plain.startswith("Printed keys that open this vault without a device.")
        screen.action_vaults()
        await _done(screen)
        assert hint.render().plain.startswith("Metadata only")


@pytest.mark.asyncio
async def test_with_the_format_off_the_hint_is_todays_in_every_view() -> None:
    app = _StyledVaultHost(_KeyService([_key()], on=False))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        hint = screen.query_one("#vault_records_hint", Static)
        today = "Metadata only · values require Reveal confirmation."
        assert hint.render().plain == today
        for view in (screen.action_items, screen.action_devices, screen.action_vaults):
            view()
            await _done(screen)
            assert hint.render().plain == today


@pytest.mark.asyncio
async def test_two_keys_that_open_are_counted_in_the_plural() -> None:
    app = _StyledVaultHost(_KeyService([_key(), _key(_SECOND, "Home")]))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _open(app, pilot)
        assert _line(screen) == "Recovery keys loaded. 2 of 2 open the vault now."


@pytest.mark.asyncio
async def test_somebody_who_is_not_the_owner_is_told_whom_to_ask() -> None:
    app = _StyledVaultHost(_KeyService([_key()], may_remove=False))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _open(app, pilot)
        assert _shown(screen) == []
        assert "Only the vault's owner makes and removes recovery keys." in _facts(screen)
        screen.action_new_recovery_key()
        screen.action_remove_recovery_key()
        await pilot.pause()
        assert app.screen is screen and not screen._busy_work


@pytest.mark.asyncio
async def test_a_vault_without_a_key_offers_a_new_one_only() -> None:
    app = _StyledVaultHost(_KeyService())
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _open(app, pilot)
        assert _line(screen) == "This vault has no recovery key."
        assert _shown(screen) == ["vault_new_recovery_key"]


@pytest.mark.asyncio
async def test_the_buttons_belong_to_the_view_only() -> None:
    app = _StyledVaultHost(_KeyService([_key()]))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        assert _shown(screen) == []
        screen.action_new_recovery_key()
        screen.action_remove_recovery_key()
        await pilot.pause()
        assert app.screen is screen
        screen = await _open(app, pilot)
        assert _shown(screen) == list(_BUTTONS)
        screen.action_vaults()
        await _done(screen)
        await pilot.pause()
        assert _shown(screen) == []
        screen.action_new_recovery_key()
        await pilot.pause()
        assert app.screen is screen


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("code", "may_remove", "says"),
    [
        ("removed_listed", True,
         f"Choose Remove key. If you did not expect this, report it at {CONTACT_URL}."),
        ("removed_listed", False, "Ask the vault's owner to remove it again."),
        ("removal_refused", True, "The service refused to remove this key on 2 May."),
        ("unreadable", True, "a removal note that cannot be read, so it gets no vault key."),
        ("kept_and_back", True, "You kept it after a removal, on 2 May."),
        ("back", True, "It was missing from the list before and is listed again."),
    ],
)
async def test_the_facts_say_what_a_keys_state_means(code, may_remove, says) -> None:
    app = _StyledVaultHost(_KeyService([_key(state_code=code, day="2 May")], may_remove=may_remove))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _open(app, pilot)
        assert says in _facts(screen), _facts(screen)


@pytest.mark.asyncio
async def test_a_removed_key_that_is_listed_again_leads() -> None:
    keys = [_key(), _key(_SECOND, "Home", state_code="removed_listed")]
    service = _KeyService(keys)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _open(app, pilot)
        assert screen.query_one("#vault_table", DataTable).cursor_row == 1
        assert _line(screen).startswith("A recovery key you removed on this computer is listed again: “Home”")
        await _named_next(pilot, screen, "Next: Remove key")
        assert _cells(screen)[1][2] == "Removed here, listed again"
        screen.action_vaults()
        await _done(screen)
        await _reload(screen, service)
        assert "is listed again: “Home” (22222222) of “Personal”." in _line(screen)


@pytest.mark.asyncio
async def test_a_list_that_cannot_be_read_says_so() -> None:
    service = _KeyService()
    service.list_fails = VaultUserError("The service did not answer.")
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        said: list[str] = []
        app.notify = lambda message, **kwargs: said.append(message)
        screen.action_recovery_keys()
        await wait_until(lambda: bool(said) and not screen._busy_work)
        assert said == ["Could not load the recovery keys (The service did not answer.)."]
        assert screen._table_mode == "vaults"


def _group_order(screen) -> list[str]:
    return [group.id for group in screen.query_one("#vault_actions").children]


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [(160, 50), (100, 30)])
async def test_the_views_own_group_comes_first_and_only_there(size) -> None:
    app = _StyledVaultHost(_KeyService([_key()]))
    async with app.run_test(size=size) as pilot:
        screen = await _loaded(app, pilot)
        before = _group_order(screen)
        assert before[0] != "vault_recovery_group"
        screen.action_recovery_keys()
        await wait_until(lambda: screen._table_mode == "recovery_keys" and not screen._busy_work)
        await pilot.pause()
        assert _group_order(screen) == ["vault_recovery_group", *(g for g in before if g != "vault_recovery_group")]
        screen.action_vaults()
        await _done(screen)
        await pilot.pause()
        assert _group_order(screen) == before


_ITEM_BUTTONS = ("vault_reveal", "vault_rename_key", "vault_delete_key", "vault_bind_key")


def _held(screen) -> list[bool]:
    return [screen.query_one(f"#{button_id}", Button).disabled for button_id in _ITEM_BUTTONS]


@pytest.mark.asyncio
async def test_actions_on_keys_and_items_are_off_in_this_view() -> None:
    app = _StyledVaultHost(_KeyService([_key()]))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        screen.action_items()
        await _done(screen)
        await pilot.pause(0.3)
        before = _held(screen)
        screen.action_recovery_keys()
        await wait_until(lambda: screen._table_mode == "recovery_keys" and not screen._busy_work)
        await pilot.pause(0.3)  # past the repaint that follows the cursor
        assert _held(screen) == [True] * 4
        assert screen.check_action("reveal", ()) is False
        screen.query_one("#vault_table", DataTable).focus()
        await pilot.press("v", "n", "x", "b")
        await pilot.pause()
        assert app.screen is screen and not screen._busy_work
        screen.action_items()
        await _done(screen)
        await pilot.pause(0.3)
        assert _held(screen) == before
        assert screen.check_action("reveal", ()) is not False


@pytest.mark.asyncio
async def test_the_facts_say_when_a_key_was_made_and_that_it_does_not_open() -> None:
    app = _StyledVaultHost(_KeyService([_key(opens_current_vault_key=False)]))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _open(app, pilot)
        facts = _facts(screen)
        assert "Office safe  does not open the vault yet" in facts, facts
        assert "Made: 2026-03-04" in facts, facts
        assert "Process grants finishes it." in facts, facts


# A new key ----------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [(160, 50), (100, 30)])
async def test_the_label_dialog_makes_nothing_until_it_is_continued(size) -> None:
    service = _KeyService()
    app = _StyledVaultHost(service)
    async with app.run_test(size=size) as pilot:
        screen = await _open(app, pilot)
        screen.action_new_recovery_key()
        dialog = await _dialog(app, pilot, VaultRecoveryLabelModal)
        go_on = dialog.query_one("#vault_key_label_continue", Button)
        field = dialog.query_one("#vault_key_label", Input)
        assert field.has_focus and go_on.disabled
        field.value = "   "
        await pilot.pause()
        assert go_on.disabled
        await pilot.press("enter")
        assert app.screen is dialog
        for button in dialog.query(Button):
            assert dialog.region.contains_region(button.region), button.id
        await pilot.press("escape")
        await _done(screen)
        assert service.sent == []


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [(160, 50), (100, 30)])
async def test_not_keeping_the_shown_key_makes_none(size) -> None:
    service = _KeyService()
    app = _StyledVaultHost(service)
    async with app.run_test(size=size) as pilot:
        screen = await _open(app, pilot)
        dialog = await _to_key_dialog(app, pilot, screen)
        cancel = dialog.query_one("#vault_recovery_cancel", Button)
        assert dialog.query_one(f"#vault_recovery_group_{dialog._checks[0]}", Input).has_focus
        assert dialog.region.contains_region(cancel.region)
        sheet = dialog.query_one("#vault_recovery_sheet", Static)
        assert sheet.render().plain == "Write on the sheet: Personal · Office safe · 33333333, then the key:"
        await pilot.press("escape")
        await _done(screen)
        assert _line(screen) == "No recovery key was made. The key that was shown is worthless."
        assert service.sent == [] and _cells(screen) == []


@pytest.mark.asyncio
async def test_work_that_is_stopped_closes_the_shown_key() -> None:
    service = _KeyService()
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _open(app, pilot)
        await _to_key_dialog(app, pilot, screen)
        for worker in list(app.workers):
            if worker.group == "vault":
                worker.cancel()
        await _done(screen)
        assert service.sent == []


@pytest.mark.asyncio
async def test_a_kept_key_is_said_to_open_the_vault_and_is_listed() -> None:
    service = _KeyService()
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _open(app, pilot)
        line = await _make(app, pilot, screen)
        assert line == "Recovery key “Office safe” (33333333) opens “Personal” now."
        assert service.sent == [("make", "Office safe")]
        assert _cells(screen)[0][:2] == ["Office safe", "33333333"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("made", "says", "never"),
    [
        ({"can_open_vault": False, "grant_error": "the service was busy"},
         "is registered but does not open the vault yet (the service was busy). Process grants finishes it.",
         "opens “Personal” now"),
        ({"listed_as_made": None},
         "The service took the recovery key, but the vault could not be read afterwards.", "opens “Personal” now"),
        ({"listed_as_made": False, "notes": ["The recovery key was not kept: throw the paper away."]},
         "The recovery key was not kept: throw the paper away.", "opens “Personal” now"),
        ({"listed_as_made": False},
         "is not listed as it was made: don't count on it.", "opens “Personal” now"),
        ({"notes": ["An earlier identity of yours was recognised.", "A second note."],
          "recovery_keys_line": "One recovery key opens this vault."},
         "An earlier identity of yours was recognised. A second note. One recovery key opens this vault.", None),
    ],
)
async def test_the_result_says_what_became_of_the_key(made, says, never) -> None:
    app = _StyledVaultHost(_KeyService(made=made))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _open(app, pilot)
        line = await _make(app, pilot, screen)
        assert says in line, line
        if never is not None:
            assert never not in line, line


@pytest.mark.asyncio
async def test_the_first_field_has_the_focus_from_the_first_moment(monkeypatch) -> None:
    focused: list[str | None] = []
    set_focus = NewRecoveryKeyModal.set_focus

    def noted(screen, widget, *args, **kwargs):
        focused.append(getattr(widget, "id", None))
        return set_focus(screen, widget, *args, **kwargs)

    monkeypatch.setattr(NewRecoveryKeyModal, "set_focus", noted)
    app = _StyledVaultHost(_KeyService())
    async with app.run_test(size=(160, 50)) as pilot:
        dialog = await _to_key_dialog(app, pilot, await _open(app, pilot))
        await wait_until(lambda: dialog.focused is not None)
        await pilot.pause()
        assert set(focused) == {f"vault_recovery_group_{dialog._checks[0]}"}, focused


@pytest.mark.asyncio
async def test_a_shown_key_that_failed_without_a_sentence_says_where_to_look() -> None:
    app = _StyledVaultHost(_KeyService(made=RuntimeError("x")))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _open(app, pilot)
        assert await _make(app, pilot, screen) == (
            "Making the new recovery key failed (RuntimeError). Look in the list whether it is there.")


@pytest.mark.asyncio
async def test_a_key_the_service_took_back_keeps_the_services_sentence() -> None:
    said = "The recovery key was not kept: the service didn't store its proof. Throw the paper away."
    app = _StyledVaultHost(_KeyService(made=VaultUserError(said)))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _open(app, pilot)
        assert await _make(app, pilot, screen) == said


# The next step of a notice ------------------------------------------------


def _marked(screen) -> list[str]:
    return [button.id for button in screen.query("Button.-next-action")]


def _usable(screen, button_id: str) -> bool:
    button = screen.query_one(f"#{button_id}", Button)
    return button.display and not button.disabled


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("kind", "inside", "button_id"),
    [
        ("owed", "Next: New recovery key", "vault_new_recovery_key"),
        ("listed_unwanted", "Next: Remove key", "vault_remove_recovery_key"),
        ("listed_again", "Next: Remove key", "vault_remove_recovery_key"),
    ],
)
@pytest.mark.parametrize("size", [(160, 50), (100, 30)])
async def test_a_notice_names_a_button_that_is_in_view(size, kind, inside, button_id) -> None:
    keys = [] if kind == "owed" else [_key(state_code="removed_listed" if kind == "listed_again" else "listed")]
    # Only a team vault is reminded of a missing key, and from the list its button is offered at once.
    noted = _TEAM if kind == "owed" else _PERSONAL
    notes = [] if kind == "listed_again" else [{"vault_id": noted, "code": kind, "key": _FIRST}]
    outside = ("Next: New recovery key", "vault_new_recovery_key") if kind == "owed" else (
        "Next: Recovery keys", "vault_recovery_keys")
    service = _KeyService(keys, notes=notes)
    app = _StyledVaultHost(service)
    async with app.run_test(size=size) as pilot:
        screen = await _loaded(app, pilot)
        if kind == "listed_again":  # learnt by reading the list, said on the next load
            screen = await _open(app, pilot)
            screen.action_vaults()
            await _done(screen)
            await _reload(screen, service)
        await pilot.pause(0.3)
        assert _next(screen) == outside[0]
        assert _marked(screen) == [outside[1]]
        assert _usable(screen, outside[1])
        screen.action_recovery_keys()
        await wait_until(lambda: screen._table_mode == "recovery_keys" and not screen._busy_work)
        await _named_next(pilot, screen, inside)
        assert "vault_recovery_keys" not in _marked(screen)
        assert _usable(screen, button_id)
        screen.action_vaults()
        await _done(screen)
        await pilot.pause(0.3)
        assert _next(screen) == outside[0] and _marked(screen) == [outside[1]]


@pytest.mark.asyncio
async def test_without_a_notice_no_view_is_marked() -> None:
    app = _StyledVaultHost(_KeyService([_key()]))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _open(app, pilot)
        screen.action_vaults()
        await _done(screen)
        await pilot.pause(0.3)
        assert _next(screen) == "" and _marked(screen) == []


# Removing one -------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("keys", "says"),
    [
        ([_key()], "No recovery key will open this vault afterwards."),
        ([_key(), _key(_SECOND, "Home")], "1 other recovery key still opens this vault."),
        ([_key(), _key(_SECOND, "Home"), _key(_NEW, "Bank")], "2 other recovery keys still open this vault."),
        ([_key(), _key(_SECOND, "Home", opens_current_vault_key=False)], "Another recovery key stays listed."),
    ],
)
async def test_the_removal_says_what_stays(keys, says) -> None:
    service = _KeyService(keys)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _open(app, pilot)
        screen.action_remove_recovery_key()
        dialog = await _dialog(app, pilot, RemoveRecoveryKeyScreen)
        text = dialog.query_one("#modal_description", Static).render().plain
        assert text.startswith("“Office safe” (11111111) of “Personal”."), text
        assert says in text, text
        await pilot.press("escape")
        await _done(screen)
        assert service.sent == [] and len(_cells(screen)) == len(keys)


class _AskedTwice(_KeyService):
    """The other recovery key leaves the vault while the first question is open."""

    async def remove_recovery_key(self, *, vault_id, key, confirm):
        for others_stay in (True, False):
            if not await confirm("Office safe", key[:8], others_stay, False):
                return None
        self.sent.append(("remove", key))
        self.keys.clear()
        return {"removed": "Office safe", "id": key[:8], "vault_id": vault_id}


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [(160, 50), (100, 30)])
@pytest.mark.parametrize("second", ["yes", "no"])
async def test_the_question_comes_again_when_no_other_key_stays(second, size) -> None:
    service = _AskedTwice([_key(), _key(_SECOND, "Home")])
    app = _StyledVaultHost(service)
    async with app.run_test(size=size) as pilot:
        screen = await _open(app, pilot)
        screen.action_remove_recovery_key()
        first = await _dialog(app, pilot, RemoveRecoveryKeyScreen)
        assert "1 other recovery key still opens this vault." in first.query_one("#modal_description", Static).render().plain
        first.query_one("#confirm_input", Input).value = "REMOVE"
        await pilot.pause()
        first.query_one("#btn_confirm", Button).press()
        await wait_until(lambda: app.screen is not first and isinstance(app.screen, RemoveRecoveryKeyScreen))
        again = await _dialog(app, pilot, RemoveRecoveryKeyScreen)
        assert "No recovery key will open this vault afterwards." in again.query_one("#modal_description", Static).render().plain
        assert service.sent == [] and again.query_one("#confirm_input", Input).value == ""
        if second == "yes":
            again.query_one("#confirm_input", Input).value = "REMOVE"
            await pilot.pause()
            again.query_one("#btn_confirm", Button).press()
        else:
            await pilot.press("escape")
        await _done(screen)
        assert [what for what, _ in service.sent] == (["remove", "rotate"] if second == "yes" else [])


@pytest.mark.asyncio
async def test_a_removed_key_is_locked_out_by_a_change_of_the_vault_key() -> None:
    service = _KeyService([_key(), _key(_SECOND, "Home")])
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _open(app, pilot)
        screen.query_one("#vault_table", DataTable).move_cursor(row=1)
        screen.action_remove_recovery_key()  # the row moved a moment ago
        dialog = await _dialog(app, pilot, RemoveRecoveryKeyScreen)
        dialog.query_one("#confirm_input", Input).value = "REMOVE"
        await pilot.pause()
        dialog.query_one("#btn_confirm", Button).press()
        await _done(screen)
        assert service.sent == [("remove", _SECOND), ("rotate", _PERSONAL)]
        assert _line(screen).startswith(
            "Recovery key “Home” (22222222) was removed."), _line(screen)
        assert len(_cells(screen)) == 1 and _next(screen) == ""


@pytest.mark.asyncio
async def test_removing_the_last_key_leads_to_a_new_one() -> None:
    app = _StyledVaultHost(_KeyService([_key()]))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _open(app, pilot)
        await _type_remove(app, pilot, screen)
        assert _line(screen).endswith("“Personal” has no recovery key."), _line(screen)
        await _named_next(pilot, screen, "Next: New recovery key")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("failure", "says", "next_step"),
    [
        (VaultUserError("The vault changed while this ran."),
         "was removed, but the vault key was not changed yet (The vault changed while this ran.).",
         "Next: Change vault key"),
        (VaultKeyChangeUnknown("It is not known whether the vault key changed."),
         "was removed. It is not known whether the vault key changed.", "Next: Refresh"),
        (VaultKeyChangeSuperseded("The key was changed by somebody else meanwhile."),
         "was removed. The key was changed by somebody else meanwhile.", "Next: Change vault key"),
        (_wrapped(VaultKeyChangeUnknown("The answer was lost.")),
         "was removed. The answer was lost. “Home” was already removed.", "Next: Refresh"),
        (_answer_lost(),
         "was removed. It is not known whether the vault key was changed (the Servonaut service had a problem",
         "Next: Refresh"),
    ],
)
async def test_a_change_that_stops_says_the_key_was_removed(failure, says, next_step) -> None:
    service = _KeyService([_key(), _key(_SECOND, "Home")])
    service.rotate_fails = failure
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _open(app, pilot)
        await _type_remove(app, pilot, screen)
        assert says in _line(screen), _line(screen)
        assert "was changed." not in _line(screen)
        await _named_next(pilot, screen, next_step)


@pytest.mark.asyncio
async def test_a_removal_that_stops_before_the_question_removes_nothing() -> None:
    service = _KeyService([_key()])
    service.remove_stops_early = VaultUserError("Only the vault's owner can do this.")
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _open(app, pilot)
        screen.action_remove_recovery_key()
        await _done(screen)
        await wait_until(lambda: "not removed" in _line(screen))
        assert _line(screen) == "The recovery key was not removed (Only the vault's owner can do this.)."
        assert service.sent == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("failure", "after", "next_step"),
    [
        (RemovalRefused("The recovery key was not removed: it still opens the vault."), {}, ""),
        (VaultUserError("The service did not confirm the removal."), {"state_code": "removed_listed"},
         "Next: Remove key"),
        (VaultUserError("The service did not confirm the removal."), None, "Next: Change vault key"),
    ],
)
async def test_a_removal_that_fails_keeps_its_reason(failure, after, next_step) -> None:
    service = _KeyService([_key(), _key(_SECOND, "Home")])
    service.remove_fails = failure
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _open(app, pilot)
        screen.action_remove_recovery_key()
        dialog = await _dialog(app, pilot, RemoveRecoveryKeyScreen)

        def listed_afterwards() -> None:
            # What the service lists once the removal was sent.
            if after is None:
                del service.keys[0]
            else:
                service.keys[0].update(after)

        service.on_removal = listed_afterwards
        dialog.query_one("#confirm_input", Input).value = "REMOVE"
        await pilot.pause()
        dialog.query_one("#btn_confirm", Button).press()
        await _done(screen)
        assert _line(screen) == str(failure)
        assert ("rotate", _PERSONAL) not in service.sent
        await _named_next(pilot, screen, next_step)


@pytest.mark.asyncio
async def test_a_key_removed_before_is_removed_again_without_a_question() -> None:
    service = _KeyService([_key(state_code="removed_listed")])
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _open(app, pilot)
        screen.action_remove_recovery_key()
        await _done(screen)
        await wait_until(lambda: "was removed" in _line(screen))
        assert service.sent == [("remove", _FIRST), ("rotate", _PERSONAL)]
        screen.action_vaults()
        await _done(screen)
        await _reload(screen, service)
        assert "listed again" not in _line(screen)


@pytest.mark.asyncio
async def test_removing_an_unwanted_key_ends_its_warning() -> None:
    service = _KeyService([_key()], notes=[{"vault_id": _PERSONAL, "code": "listed_unwanted", "key": _FIRST}])
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _open(app, pilot)
        service.notes = []  # the service gives this warning once
        await _type_remove(app, pilot, screen)
        screen.action_vaults()
        await _done(screen)
        await _reload(screen, service)
        assert "stays without a recovery key" not in _line(screen), _line(screen)
        assert _next(screen) == ""


@pytest.mark.asyncio
async def test_the_label_is_taken_without_the_blanks_around_it() -> None:
    service = _KeyService()
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _open(app, pilot)
        await _make(app, pilot, screen, "  Office safe  ")
        assert service.sent == [("make", "Office safe")]


# Demo mode ----------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_demo_toggle_redraws_the_names_in_each_dialog() -> None:
    service = _KeyService([_key()])
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _open(app, pilot)
        hidden = {"on": False}
        real = screen.scrub_text
        screen.scrub_text = lambda value: "hidden" if hidden["on"] else real(value)

        def redrawn(dialog, *ids) -> list[str]:
            hidden["on"] = True
            dialog.refresh_after_demo_toggle()
            texts = [dialog.query_one(f"#{widget}", Static).render().plain for widget in ids]
            hidden["on"] = False
            return texts

        screen.action_new_recovery_key()
        first = await _dialog(app, pilot, VaultRecoveryLabelModal)
        assert redrawn(first, "vault_key_label_heading") == ["New recovery key for “hidden”"]
        await pilot.press("escape")
        await _done(screen)
        second = await _to_key_dialog(app, pilot, screen)
        assert redrawn(second, "vault_recovery_sheet") == [
            "Write on the sheet: hidden · hidden · hidden, then the key:"]
        await pilot.press("escape")
        await _done(screen)
        screen.action_remove_recovery_key()
        third = await _dialog(app, pilot, RemoveRecoveryKeyScreen)
        assert redrawn(third, "modal_description")[0].startswith("“hidden” (hidden) of “hidden”.")
        await pilot.press("escape")
        await _done(screen)


@pytest.mark.asyncio
@pytest.mark.parametrize("keys", [[], [_key()]], ids=["none", "one"])
@pytest.mark.parametrize("size", [(160, 50), (100, 30)])
async def test_a_personal_vault_is_offered_no_new_key(size, keys, monkeypatch) -> None:
    monkeypatch.setattr(recovery_setup, "new_key_helps", _AS_TODAY)
    app = _StyledVaultHost(_KeyService(keys))
    async with app.run_test(size=size) as pilot:
        screen = await _open(app, pilot)

        assert _line(screen).endswith(
            "A recovery key can't open your personal vault after an identity reset yet. What brings it back on a "
            "new computer is your identity recovery key.")
        assert not screen.query_one("#vault_new_recovery_key", Button).display
        assert screen.query_one("#vault_remove_recovery_key", Button).display is bool(keys)


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [(160, 50), (100, 30)])
async def test_the_question_names_the_key_as_it_is_listed_now(size) -> None:
    service = _KeyService([_key(), _key(_SECOND, "Home")])
    app = _StyledVaultHost(service)
    async with app.run_test(size=size) as pilot:
        screen = await _open(app, pilot)
        service.keys[0]["label"] = "Bank vault"  # after the table was drawn
        screen.action_remove_recovery_key()
        dialog = await _dialog(app, pilot, RemoveRecoveryKeyScreen)
        asked = dialog.query_one("#modal_description", Static).render().plain
        assert asked.startswith("“Bank vault” (11111111) of “Personal”.")
        dialog.query_one("#confirm_input", Input).value = "REMOVE"
        await pilot.pause()
        dialog.query_one("#btn_confirm", Button).press()
        await _done(screen)
        assert _line(screen).startswith("Recovery key “Bank vault” (11111111) was removed.")


@pytest.mark.asyncio
@pytest.mark.parametrize("why", ["other public keys", "no other key stays any more"])
async def test_a_key_removed_before_is_asked_about_when_the_yes_was_for_something_else(why) -> None:
    service = _KeyService([_key(state_code="removed_listed"), _key(_SECOND, "Home")])
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _open(app, pilot)
        if why == "other public keys":
            service.asked_before = False
        else:
            del service.keys[1]
        screen.action_remove_recovery_key()
        dialog = await _dialog(app, pilot, RemoveRecoveryKeyScreen)
        await pilot.press("escape")
        await _done(screen)
        assert app.screen is not dialog and service.sent == []


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [(160, 50), (100, 30)])
async def test_what_was_done_before_a_key_that_is_not_kept_is_said(size) -> None:
    service = _KeyService()
    service.not_kept.done_before = ("The old key was removed and the vault key was changed.",)
    app = _StyledVaultHost(service)
    async with app.run_test(size=size) as pilot:
        screen = await _open(app, pilot)
        await _to_key_dialog(app, pilot, screen)
        await pilot.press("escape")
        await _done(screen)
        assert _line(screen) == (
            "No recovery key was made. The key that was shown is worthless. "
            "The old key was removed and the vault key was changed.")
