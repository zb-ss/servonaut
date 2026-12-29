"""With the newer vault format switched off, the Vault screen shows and does what it always did.

The switched-on position is checked beside it: no new control shows until the
part that owns it offers it, and every hook leaves today's behaviour alone.
"""
from __future__ import annotations

from types import SimpleNamespace

import pytest
from textual.widgets import Button, Input, Static

from servonaut.screens._vault_devices_part import NewerDevicesPart
from servonaut.screens._vault_key_change_part import KeyChangePart
from servonaut.screens._vault_recover_part import RecoverVaultPart
from servonaut.screens._vault_recovery_keys_part import RecoveryKeysPart
from servonaut.screens._vault_status_part import NewerStatusPart
from servonaut.screens._vault_upgrade_part import UpgradePart
from servonaut.screens.confirm_action import ConfirmActionScreen
from servonaut.screens.vault import VaultRecoveryConfirmModal, VaultScreen
from servonaut.services.format2_switch import Format2Switch
from servonaut.widgets.action_button import ActionButton
from servonaut.widgets.dialogs.frame import DialogBody
from tests._async_bounds import wait_until
from tests.test_vault_screen import _StyledVaultHost, _VaultStatusService
from tests.test_vault_workspace_views import _Service, _ready

pytestmark = pytest.mark.usefixtures("navigation_open")

_SIZES = [(160, 50), (100, 30)]
_NEW_IDS = (
    "vault_recovery_keys", "vault_new_recovery_key", "vault_remove_recovery_key",
    "vault_upgrade", "vault_recover_vault",
)
_NEW_KEYS = ("j", "h", "z", "U")
_NEW_ACTIONS = (
    "action_recovery_keys", "action_new_recovery_key", "action_remove_recovery_key",
    "action_upgrade", "action_recover_vault",
)
_PARTS = (KeyChangePart, UpgradePart, NewerStatusPart, RecoveryKeysPart, NewerDevicesPart, RecoverVaultPart)
# Every method the screen asks of a part while the newer format is on, and never while it is off.
_HOOKS = (
    "_confirm_key_change", "_change_key", "_grant_questions", "_newer_notice", "_newer_vault_facts",
    "_newer_member_facts", "_roster_status", "_apply_newer_state", "_newer_next_step",
    "_decide_differences", "_approval_dialog", "_say_left_out", "_reset_words", "_say_newer_refusal",
    "_adding_refused",
)
_NEWER_CALLS = ("check_own_keys", "identity_exposed", "recovery_key_notes", "list_recovery_keys")
# The words of the actions as they are released.
_OLDER_WORDS = {
    "vault_rotate": "Rotate vault key",
    "vault_recovery_rotate": "Rotate recovery key",
    "vault_rotate_exposure": "Rotate exposed SSH key",
    "vault_reset": "Reset identity",
    "vault_recover": "Recover",
}


def _empty_the_parts(monkeypatch) -> None:
    """As before any part had built its controls: nothing of theirs is shown."""
    for part in _PARTS:
        monkeypatch.setattr(part, "SHOWN", (), raising=False)


def _switch(on: bool) -> SimpleNamespace:
    return SimpleNamespace(_switch=Format2Switch(on, usable=lambda: True))


class _SwitchedService(_Service):
    """The views service with a switch of its own, recording what each call was given."""

    def __init__(self, *, on: bool) -> None:
        super().__init__()
        self.vaults = _switch(on)
        self.given: list[tuple[str, dict]] = []

    async def rotate(self, **kwargs):
        self.given.append(("rotate", kwargs))
        return {}

    async def process_grants(self, **kwargs):
        self.given.append(("process_grants", kwargs))
        return []

    async def check_own_keys(self, **_kwargs):
        self.calls.append("check_own_keys")

    async def identity_exposed(self, **_kwargs):
        self.calls.append("identity_exposed")

    async def recovery_key_notes(self, **_kwargs):
        self.calls.append("recovery_key_notes")

    async def list_recovery_keys(self, **_kwargs):
        self.calls.append("list_recovery_keys")


def _new_controls(screen: VaultScreen) -> list:
    return list(screen.query(".vault-newer"))


def _shown_controls(screen: VaultScreen) -> list[str]:
    return [node.id or type(node).__name__ for node in _new_controls(screen) if node.display]


def _status(screen: VaultScreen) -> str:
    return screen.query_one("#vault_status", Static).render().plain


async def _confirmation(app) -> ConfirmActionScreen:
    await wait_until(lambda: isinstance(app.screen, ConfirmActionScreen) and bool(app.screen.query("#btn_confirm")))
    return app.screen


async def _confirm_typed(app, pilot, word: str) -> None:
    dialog = await _confirmation(app)
    dialog.query_one(Input).value = word
    await wait_until(lambda: not dialog.query_one("#btn_confirm", Button).disabled)
    dialog.query_one("#btn_confirm", Button).press()


@pytest.mark.asyncio
@pytest.mark.parametrize("size", _SIZES)
async def test_no_new_control_is_shown(size) -> None:
    app = _StyledVaultHost(_SwitchedService(on=False))
    async with app.run_test(size=size) as pilot:
        screen = await _ready(app)
        await pilot.pause()
        assert not screen.has_class("-newer")
        assert set(_NEW_IDS) <= {node.id for node in _new_controls(screen)}
        assert _shown_controls(screen) == []
        assert not set(_NEW_IDS) & {widget.id for widget in screen.focus_chain}
        assert not set(_NEW_KEYS) & set(screen.active_bindings)


@pytest.mark.asyncio
async def test_no_new_control_is_shown_while_the_identity_waits_for_this_computer() -> None:
    """The stylesheet shows every enabled action then; the new ones stay away."""
    service = _VaultStatusService(remote_identity={"identity_id": "i"})
    service.vaults = _switch(False)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = app.screen
        await wait_until(lambda: screen._identity_state == "remote_identity" and not screen._busy_work)
        await pilot.pause()
        assert _shown_controls(screen) == []
        assert not set(_NEW_IDS) & {widget.id for widget in screen.focus_chain}


@pytest.mark.asyncio
@pytest.mark.parametrize("on", [False, True])
async def test_the_new_keys_do_nothing_while_no_new_control_shows(on, monkeypatch) -> None:
    pressed: list[str] = []
    for name in _NEW_ACTIONS:
        monkeypatch.setattr(VaultScreen, name, lambda self, _name=name: pressed.append(_name))
    if on:  # switched off, the built controls must stay away by themselves
        _empty_the_parts(monkeypatch)
    service = _SwitchedService(on=on)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _ready(app)
        status, calls, depth = _status(screen), list(service.calls), len(app.screen_stack)
        for key in _NEW_KEYS:
            await pilot.press(key)
        await pilot.pause()
        assert pressed == []
        assert (_status(screen), service.calls, len(app.screen_stack)) == (status, calls, depth)
        assert screen.check_action("recovery_keys", ()) is False


@pytest.mark.asyncio
async def test_the_key_change_and_the_grants_call_the_service_as_before() -> None:
    service = _SwitchedService(on=False)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _ready(app)
        vault_id = screen._vaults[0]["vault_id"]
        screen.action_rotate()
        await _confirm_typed(app, pilot, "ROTATE")
        await wait_until(lambda: service.given and not screen._busy_work)
        screen._selected_vault_id = screen._vaults[1]["vault_id"]
        await screen._process_grants(vault_id)
        assert [(name, sorted(kwargs)) for name, kwargs in service.given] == [
            ("rotate", ["vault_id"]), ("process_grants", ["approval", "vault_id"]),
        ]
        assert not set(_NEWER_CALLS) & set(service.calls)


@pytest.mark.asyncio
async def test_the_newer_hooks_are_not_asked(monkeypatch) -> None:
    asked: list[str] = []
    for name in _HOOKS:
        owner = next(part for part in _PARTS if name in part.__dict__)
        monkeypatch.setattr(owner, name, lambda *args, _name=name, **kwargs: asked.append(_name))
    service = _SwitchedService(on=False)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _ready(app)
        for key, view in (("m", "roster"), ("d", "devices"), ("l", "vaults")):
            await pilot.press(key)
            await wait_until(lambda: screen._table_mode == view and not screen._busy_work)
        screen._report_vault_failure(lambda reason: reason, RuntimeError("no"))
        await screen._approve_device("d-2", None)  # fails at once: the service has no approval
        screen.action_rotate()
        await _confirm_typed(app, pilot, "ROTATE")
        await wait_until(lambda: service.given and not screen._busy_work)
        await screen._process_grants(screen._vaults[0]["vault_id"])
        assert asked == []


@pytest.mark.asyncio
async def test_every_word_stays() -> None:
    app = _StyledVaultHost(_SwitchedService(on=False))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _ready(app)
        for button_id, words in _OLDER_WORDS.items():
            assert screen.query_one(f"#{button_id}", ActionButton).words == words
        screen.action_rotate()
        dialog = await _confirmation(app)
        shown = " ".join(str(node.render()) for node in dialog.query(Static))
        assert "Rotate vault key" in shown
        assert "A new vault key version will replace every current grant." in shown
        assert "Pending members may remain ungranted until verified." in shown
        assert str(app.screen.query_one("#btn_confirm", Button).label) == "Rotate"


@pytest.mark.asyncio
async def test_the_switched_on_screen_uses_the_newer_words_and_still_changes_the_key(monkeypatch) -> None:
    _empty_the_parts(monkeypatch)
    service = _SwitchedService(on=True)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _ready(app)
        assert screen.has_class("-newer")
        assert screen.query_one("#vault_rotate", ActionButton).words == "Change vault key"
        assert screen.query_one("#vault_recovery_rotate", ActionButton).words == "Replace identity recovery key"
        assert _shown_controls(screen) == []
        screen.action_rotate()
        await _confirm_typed(app, pilot, "CHANGE")
        await wait_until(lambda: service.given and not screen._busy_work)
        # With the newer format on, the change can ask.
        assert [(name, sorted(kwargs)) for name, kwargs in service.given] == [
            ("rotate", ["ask", "recovery_key", "vault_id"])]


def _fill_the_parts(monkeypatch) -> None:
    for part, ids in (
        (RecoveryKeysPart, _NEW_IDS[:3]), (UpgradePart, _NEW_IDS[3:4]), (RecoverVaultPart, _NEW_IDS[4:]),
    ):
        monkeypatch.setattr(part, "SHOWN", ids)
    # The recovery key buttons belong to their own view; here they are offered anywhere.
    for name in ("_offers_new_recovery_key", "_offers_remove_recovery_key"):
        monkeypatch.setattr(RecoveryKeysPart, name, lambda self, selected: True)
    monkeypatch.setattr(RecoverVaultPart, "_offers_recover_vault", lambda self, selected: True)
    # And the upgrade needs no offer from the service here.
    monkeypatch.setattr(UpgradePart, "_offers_upgrade", lambda self, selected: True)


@pytest.mark.asyncio
@pytest.mark.parametrize("on, remote, local, state", [
    (False, "fingerprint", "fingerprint", "ready"),
    (True, None, None, "remote_identity"),
])
async def test_a_working_control_still_needs_the_switch_and_a_ready_identity(
    on, remote, local, state, monkeypatch,
) -> None:
    _fill_the_parts(monkeypatch)
    identity = {"identity_id": "i", "fingerprint": remote}
    service = _VaultStatusService(remote_identity=identity, local_identity=local)
    service.vaults = _switch(on)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = app.screen
        await wait_until(lambda: screen._identity_state == state and not screen._busy_work)
        await pilot.pause()
        assert _shown_controls(screen) == []


@pytest.mark.asyncio
@pytest.mark.parametrize("size", _SIZES)
async def test_a_control_shows_once_its_part_offers_it(size, monkeypatch) -> None:
    _fill_the_parts(monkeypatch)
    pressed: list[str] = []
    for name in _NEW_ACTIONS:
        monkeypatch.setattr(VaultScreen, name, lambda self, _name=name: pressed.append(_name))
    app = _StyledVaultHost(_SwitchedService(on=True))
    async with app.run_test(size=size) as pilot:
        screen = await _ready(app)
        await pilot.pause()
        assert all(screen.query_one(f"#{button_id}", Button).display for button_id in _NEW_IDS)
        assert not screen.query_one("#vault_upgrade", Button).disabled
        for key in _NEW_KEYS:
            await pilot.press(key)
        await wait_until(lambda: len(pressed) == 4)
        assert pressed == list(_NEW_ACTIONS[:4])
        screen.query_one("#vault_recover_vault", Button).press()
        await wait_until(lambda: pressed == list(_NEW_ACTIONS))
        monkeypatch.setattr(UpgradePart, "_offers_upgrade", lambda self, selected: False)
        screen._apply_action_state()
        assert not screen.query_one("#vault_upgrade", Button).display
        assert screen.check_action("press_button", ("vault_upgrade",)) is False


_KEY = "SVTR2-" + "-".join(["ABCD"] * 20)


def _key_dialog_words(dialog) -> tuple[str, str, str]:
    return (
        str(dialog.query_one(".dialog-heading", Static).render()),
        str(dialog.query_one("#vault_recovery_cancel", Button).label),
        str(dialog.query_one("#vault_recovery_confirm", Button).label),
    )


@pytest.mark.asyncio
async def test_the_key_dialog_keeps_its_words_when_the_caller_gives_none() -> None:
    app = _StyledVaultHost(_SwitchedService(on=False))
    async with app.run_test(size=(100, 30)) as pilot:
        await _ready(app)
        dialog = VaultRecoveryConfirmModal(_KEY)
        await app.push_screen(dialog)
        await pilot.pause()
        heading, cancel, confirm = _key_dialog_words(dialog)
        assert heading == "Record this recovery key offline. It will not be shown again."
        assert cancel.startswith("Cancel") and confirm == "Confirm"
        assert not dialog.query("#vault_recovery_sheet")


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [*_SIZES, (100, 28), (100, 41), (100, 42)])
async def test_the_key_dialog_with_a_sheet_line_keeps_everything_in_view(size) -> None:
    app = _StyledVaultHost(_SwitchedService(on=True))
    async with app.run_test(size=size) as pilot:
        await _ready(app)
        dialog = VaultRecoveryConfirmModal(
            _KEY, cancel_hint="Cancel: no key is made.", heading="New key", cancel="Not now",
            sheet="Write on the sheet: Platform team · office safe · 1234abcd, then the key:",
            confirm="I have kept it",
        )
        await app.push_screen(dialog)
        await pilot.pause()
        heading, cancel, confirm = _key_dialog_words(dialog)
        assert (heading, confirm) == ("New key", "I have kept it")
        assert cancel.startswith("Not now")
        for selector in ("#vault_recovery_sheet", "#vault_recovery_key", "#vault_recovery_confirm"):
            widget = dialog.query_one(selector)
            assert widget.region.height > 0
            assert dialog.find_widget(widget).visible_region == widget.region, selector
        assert dialog.query_one(DialogBody).max_scroll_y == 0
