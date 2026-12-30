"""Demo mode on the vault screens: no real name, number or id is drawn anywhere.

Every view of the Vault screen and every screen of the vault modules is opened with
values that can't be mistaken for anything else, and all of its text is read back.
"""
from __future__ import annotations

import ast
import asyncio
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest
from textual.widgets import Button, Checkbox, DataTable, Input, Select, SelectionList, Static

import servonaut.screens
from servonaut.app import ServonautApp
from servonaut.screens.bw_vault_manager import _BwRefServerPickerModal, _VaultTargetPickerModal
from servonaut.screens.vault import (
    VaultAddDeviceModal, VaultCreateModal, VaultImportedReferenceModal, VaultImportedTeamBindingModal,
    VaultExposureActionModal, VaultMemberApprovalModal, VaultPendingDeviceModal, VaultSasConfirmModal,
    VaultSecretPromptModal, VaultServerTargetModal,
)
from servonaut.screens.vault_add_computer import VaultAddComputerConfirmModal, VaultDifferencesScreen
from servonaut.screens._vault_questions import VaultQuestions
from servonaut.screens.vault_auto_bind import VaultAutoBindReviewModal
from servonaut.screens.vault_import_modal import VaultImportModal
from servonaut.screens.vault_key_change import VaultKeepItemsScreen
from servonaut.screens.vault_recover import VaultRecoveryNoticeModal
from servonaut.screens.vault_start_over import VaultStartOverScreen
from servonaut.screens.vault_upgrade import VaultUpgradeScreen
from servonaut.services.vault.auto_bind import READY, AutoBindRow, KeyMatch
from servonaut.services.vault.key_change_questions import (
    ItemQuestion, KeyChangeQuestion, LeftOut, about_giver, about_items, about_recovery_key, about_returned_key,
)
from servonaut.services.vault.recovery_key_v2 import RecoveryKeyQuestion
from servonaut.services.vault.recovery_trust import GiverFacts
from servonaut.services.vault.removed_keys import ReturnedKey
from servonaut.services.vault.rewrap_rule import Question
from servonaut.screens.vault_recovery_keys import (
    NewRecoveryKeyModal, RemoveRecoveryKeyScreen, VaultRecoveryLabelModal,
)
from servonaut.screens.vault_rename_key_modal import VaultRenameKeyModal
from servonaut.services.redaction_service import RedactionService
from servonaut.services.vault import crypto, crypto_v2
from servonaut.services.vault.command_service import VaultCommandService
from servonaut.services.vault.display import IdentityApprovalRequest
from servonaut.services.vault.pins_blob import Conflict
from servonaut.utils.vault_demo import learned_names
from tests import _vault_drawn_questions as drawn_questions
from tests._async_bounds import wait_for_layout, wait_until
from tests._vault_upgrade_views import VAULT_ID as UPGRADE_VAULT_ID, UpgradeService
from tests.test_vault_start_over_screen import _Service as _StartOverService, review as start_over_review
from tests.test_vault_member_waits import _WaitingService
from tests.test_vault_newer_status import _loaded, _reload
from tests.test_vault_screen import _StyledVaultHost
from tests.test_vault_screen_progress import _Service as _AddingService

pytestmark = [pytest.mark.asyncio, pytest.mark.usefixtures("navigation_open")]

VAULT, TEAM, PERSON = "Kestrel vault", "Marlin crew", "Ingrid Falkenberg"
DEVICE, KEY, LABEL, SERVER = "quartz-lantern", "osprey deploy key", "Blue safe drawer", "tamarind-db"
FINGERPRINT = "SHA256:" + "Zk3q" * 10 + "Zk3"
IDENTITY = "7e1f9a2c" * 8
VAULT_ID = "5d0c1f2a-9b3e-4c7d-8a11-6f2e4b9c0d31"  # leak-guard:allow, an invented id
ITEM_ID = "a4b8c2d6-1e3f-4a5b-9c7d-0e2f4a6b8c1d"  # leak-guard:allow, an invented id
DEVICE_ID = "c9e1a3b5-7d2f-4e6a-8b0c-1d3f5a7b9c2e"  # leak-guard:allow, an invented id
ESCROW_ID = "1674d230-55aa-4f10-9c3b-7a8e2d4f6b01"  # leak-guard:allow, an invented id
NUMBER = "48213 07765 91402 33856 12094 67731 50218 84470 23915 76602 41389 09957"
#: What two computers compare: six digits, as each way of adding one makes them.
_UUID = "c9e1a3b5-7d2f-4e6a-8b0c-1d3f5a7b9c2e"  # leak-guard:allow, an invented id
SHORT_NUMBER = crypto.sas(_UUID, b"f" * 32, b"s" * 32, b"e" * 32, b"d" * 32, b"a" * 32)
SHORT_NUMBER_V2 = crypto_v2.sas(_UUID, b"f" * 32, b"s" * 32, b"e" * 32, b"k" * 1665, b"d" * 32, b"a" * 32)

#: Nothing of these may be drawn in demo mode: whole values and the starts screens cut them to.
SECRETS = (VAULT, TEAM, PERSON, DEVICE, KEY, LABEL, SERVER, FINGERPRINT[:19], IDENTITY[:8], VAULT_ID[:8],
           ITEM_ID[:8], DEVICE_ID[:8], ESCROW_ID[:8], NUMBER[:11],
           SHORT_NUMBER, SHORT_NUMBER_V2)


class _Host(_StyledVaultHost):
    """The styled host, scrubbing its toasts as the application does."""

    redact_display_text = ServonautApp.redact_display_text

    def __init__(self, service, *, demo: bool) -> None:
        super().__init__(service)
        self.demo_mode = demo
        self.redaction_service = RedactionService() if demo else None
        self.said: list[str] = []

    def _demo_known_identifiers(self):
        return SimpleNamespace(replace_known=lambda text: text)

    def notify(self, message, *, title="", **options):
        if self.demo_mode and self.redaction_service is not None:
            message, title = self.redact_display_text(message), self.redact_display_text(title)
        self.said.append(f"{title} {message}")
        super().notify(message, title=title, **options)


def _shown(widget, screen) -> bool:
    return all(node.display for node in (widget, *widget.ancestors) if node is not screen.app)


def drawn(screen) -> str:
    """All the text of *screen*, also what is scrolled out of view."""
    said: list[str] = []
    for widget in [screen, *screen.query("*")]:
        if not _shown(widget, screen):
            continue
        for title in (widget.border_title, widget.border_subtitle, widget.tooltip):
            said.append(str(title or ""))
        if isinstance(widget, DataTable):
            said += [str(column.label) for column in widget.columns.values()]
            said += [str(cell) for row in widget.rows for cell in widget.get_row(row)]
        elif isinstance(widget, Button):
            said.append(str(widget.label))
        elif isinstance(widget, Input):
            said += [widget.value, widget.placeholder]
        elif isinstance(widget, Select):
            said += [str(label) for label, _value in widget._options]
        elif isinstance(widget, SelectionList):
            said += [str(widget.get_option_at_index(i).prompt) for i in range(widget.option_count)]
        elif isinstance(widget, Static) or hasattr(widget, "render"):
            said.append(str(widget.render()))
    return " ".join(" ".join(said).split())


def assert_hidden(text: str, where: str) -> None:
    found = [secret for secret in SECRETS if secret in text]
    assert not found, (where, found, text)


class _Service:
    """A ready identity with one team vault that holds one of everything."""

    def __init__(self) -> None:
        self.calls: list[tuple] = []

    async def status(self):
        return {"remote": {"identity": {"identity_id": "i", "trust_status": "confirmed"}},
                "local_identity": IDENTITY, "fingerprint": IDENTITY}

    def can_create_personal_vault(self):
        return False

    async def list_vaults(self):
        return [{"vault_id": VAULT_ID, "kind": "team", "name": VAULT,
                 "team": {"name": TEAM, "slug": "mc"}, "my_role": "owner",
                 "my_grant": {"version": 1}, "counts": {"items": 1, "open_exposures": 1}}]

    async def list_items(self, **_kwargs):
        return {"data": [{"item_id": ITEM_ID, "type": "ssh_key", "revision": 3,
                          "public_fingerprint": FINGERPRINT}]}

    async def ssh_key_choices(self, **_kwargs):
        return [{"item_id": ITEM_ID, "name": KEY}]

    async def list_devices(self):
        return [{"device_id": DEVICE_ID, "name": DEVICE, "platform": "linux", "status": "pending"}]

    async def get_vault(self, **_kwargs):
        return {"roster": [{"user_id": "u-1", "display_name": PERSON, "role": "owner", "status": "active",
                            "identity": {"fingerprint": IDENTITY}}]}

    async def list_exposures(self, **_kwargs):
        return {"data": [{"exposure_id": "e-1", "item_id": ITEM_ID, "subject": KEY,
                          "reason": "shared in chat", "key_replaced": False}]}

    async def list_recovery_keys(self, **_kwargs):
        row = {"id": ESCROW_ID[:8], "escrow_id": ESCROW_ID, "label": LABEL, "added": "2026-03-04T10:00:00Z",
               "opens_current_vault_key": True, "state": "listed", "state_code": "listed", "day": ""}
        return {"vault_id": VAULT_ID, "recovery_keys": [row], "may_remove": True}


_VIEWS = {
    "vaults": "action_vaults", "items": "action_items", "devices": "action_devices",
    "roster": "action_roster", "recovery": "action_recovery_keys", "exposures": "action_exposures",
}


#: A real value each view draws outside demo mode.
_PLAIN = {"vaults": VAULT, "items": KEY, "devices": DEVICE, "roster": PERSON, "recovery": LABEL, "exposures": KEY}


async def _open_view(pilot, screen, view: str) -> None:
    getattr(screen, _VIEWS[view])()
    await wait_until(lambda: screen._table_mode.startswith(view) and not screen._busy_work
                     and screen.query_one("#vault_table", DataTable).row_count >= 1)
    await pilot.pause()


@pytest.mark.parametrize("size", [(160, 50), (100, 30)])
@pytest.mark.parametrize("view", list(_VIEWS))
async def test_no_view_draws_a_real_value_and_every_view_does_outside_demo_mode(view, size) -> None:
    for demo in (True, False):
        app = _Host(_Service(), demo=demo)
        async with app.run_test(size=size, notifications=True) as pilot:
            screen = app.screen
            await wait_until(lambda: screen._identity_state != "loading" and not screen._busy_work)
            await _open_view(pilot, screen, view)
            text = drawn(screen) + " " + " ".join(app.said)
            if demo:
                assert_hidden(text, view)
            else:
                assert _PLAIN[view] in text, (view, text)


# -- every screen of the vault modules ----------------------------------------------


def _vault_modules() -> list[Path]:
    return sorted(Path(servonaut.screens.__file__).parent.glob("*vault*.py"))


def _screen_classes() -> set[str]:
    """Every screen and dialog a vault module defines, read from the sources."""
    found = set()
    for path in _vault_modules():
        for node in ast.parse(path.read_text()).body:
            if isinstance(node, ast.ClassDef) and any(
                    part in ast.unparse(base) for base in node.bases for part in ("Screen", "Modal")):
                found.add(node.name)
    return found


def _switch(app, demo: bool) -> None:
    """Switch demo mode as the application does: a new redactor, then every screen redraws."""
    app.demo_mode = demo
    app.redaction_service = RedactionService() if demo else None
    if demo:
        learned_names(app)
    for screen in app.screen_stack:
        redraw = getattr(screen, "refresh_after_demo_toggle", None)
        if redraw is not None:
            redraw()


def _named(screen, value):
    return lambda: screen.scrub_text(value)


def _member(app, screen):
    request = IdentityApprovalRequest(
        {"user_id": 8, "display_name": PERSON, "email": "ingrid@example.com"}, retired=False, blocks_vault=True)
    return VaultMemberApprovalModal(request, NUMBER, True, VAULT)


def _differences(app, screen):
    conflicts = [Conflict("identity", "42", IDENTITY, "cd" * 32, earlier=2),
                 Conflict("vault", VAULT_ID, f"version 4, format 2, record {IDENTITY}",
                          f"version 3, format 2, record {'cd' * 32}", askable=False)]
    return VaultDifferencesScreen(
        conflicts, added=False, scrub=screen.scrub_text, person=screen._shown_person,
        vault_names={VAULT_ID: VAULT}, members={"42": (PERSON, "ingrid@example.com")})


def _remove_recovery_key(app, screen):
    dialog = RemoveRecoveryKeyScreen(
        vault=_named(screen, VAULT), label=_named(screen, LABEL), key=_named(screen, ESCROW_ID[:8]), others=1)
    dialog.name_first([{"name": PERSON, "safety_number": NUMBER}])
    return dialog


_DIALOGS = {
    "VaultMemberApprovalModal": _member,
    "VaultSasConfirmModal": lambda app, screen: VaultSasConfirmModal(SHORT_NUMBER),
    "VaultPendingDeviceModal": lambda app, screen: VaultPendingDeviceModal(
        {"device_id": DEVICE_ID, "device_name": DEVICE, "platform": "linux"}),
    "VaultImportedReferenceModal": lambda app, screen: VaultImportedReferenceModal(
        [{"name": KEY, "fingerprint": FINGERPRINT, "vault_item_id": ITEM_ID, "source_ref": "r"}]),
    "VaultImportedTeamBindingModal": lambda app, screen: VaultImportedTeamBindingModal(_Pickers()),
    "VaultCreateModal": lambda app, screen: VaultCreateModal(
        [{"team": "mc", "label": f"Team vault for {TEAM}", "team_name": TEAM}]),
    "VaultServerTargetModal": lambda app, screen: VaultServerTargetModal(
        [(screen._target_server_label({"name": SERVER}), {"name": SERVER})], label=screen._target_server_label),
    "VaultAddDeviceModal": lambda app, screen: VaultAddDeviceModal(DEVICE, key_file_missing=False),
    "VaultAddComputerConfirmModal": lambda app, screen: VaultAddComputerConfirmModal(
        SHORT_NUMBER_V2, name=DEVICE, platform="linux", scrub=screen.scrub_text),
    "VaultDifferencesScreen": _differences,
    "VaultImportModal": lambda app, screen: VaultImportModal(screen._service(), VAULT_ID, vault_name=VAULT),
    "VaultRecoveryLabelModal": lambda app, screen: VaultRecoveryLabelModal(_named(screen, VAULT), prefill=LABEL),
    "NewRecoveryKeyModal": lambda app, screen: NewRecoveryKeyModal(
        "SVRK1-AAAA-BBBB-CCCC", vault=_named(screen, VAULT), label=_named(screen, LABEL),
        key=_named(screen, ESCROW_ID[:8])),
    "RemoveRecoveryKeyScreen": _remove_recovery_key,
    "VaultRenameKeyModal": lambda app, screen: VaultRenameKeyModal(KEY),
    "_VaultTargetPickerModal": lambda app, screen: _VaultTargetPickerModal(
        [{"vault_id": VAULT_ID, "label": f"{VAULT} (team {TEAM})", "name": VAULT, "team_name": TEAM}]),
    "_BwRefServerPickerModal": lambda app, screen: _BwRefServerPickerModal(
        [{"id": "custom-tamarind", "name": SERVER}], item_name=KEY, mode="manage"),
    "VaultSecretPromptModal": lambda app, screen: VaultSecretPromptModal("Unlock the vault", "Passphrase:"),
    "VaultExposureActionModal": lambda app, screen: VaultExposureActionModal(rotation=False),
    "VaultRecoveryNoticeModal": lambda app, screen: VaultRecoveryNoticeModal(
        vault_name=_named(screen, VAULT), lines=[f"{PERSON} signed a key of {VAULT}: {IDENTITY}."],
        show=screen.scrub_text),
    "VaultAutoBindReviewModal": lambda app, screen: VaultAutoBindReviewModal(
        [AutoBindRow({"name": SERVER}, READY, match=KeyMatch(ITEM_ID, KEY, "server name"), host="host-a",
                     login="deploy", team="mc")],
        server_name_fn=lambda row: screen._target_server_label({"name": SERVER}), scrub_fn=screen.scrub_text,
        team="mc", team_name=TEAM),
}


class _Pickers:
    async def team_choices(self):
        return [{"slug": "mc", "label": f"{TEAM} (mc)", "name": TEAM}]

    async def shared_server_choices(self, *, team):
        return [{"server_id": "s-1", "label": f"{SERVER} (host-a)", "name": SERVER}]


async def _dialog_opens(app, pilot, name: str):
    screen = app.screen
    await wait_until(lambda: screen._identity_state != "loading" and not screen._busy_work)
    for view in _VIEWS:  # what the person has read before a dialog can open
        await _open_view(pilot, screen, view)
    dialog = _DIALOGS[name](app, screen)
    app.push_screen(dialog)
    await wait_until(lambda: app.screen is dialog and dialog.is_mounted)
    await wait_for_layout(dialog)
    await pilot.pause()
    return dialog


@pytest.mark.parametrize("size", [(160, 50), (100, 30)])
@pytest.mark.parametrize("name", list(_DIALOGS))
async def test_no_dialog_draws_a_real_value_also_when_demo_mode_is_switched_on_over_it(name, size) -> None:
    for start in (True, False):
        app = _Host(_Service(), demo=start)
        async with app.run_test(size=size, notifications=True) as pilot:
            dialog = await _dialog_opens(app, pilot, name)
            if not start:
                before = drawn(dialog)
                _switch(app, True)
                await pilot.pause()
                assert any(secret in before for secret in SECRETS) or name in _SHOW_NOTHING_REAL, (name, before)
            assert_hidden(drawn(dialog), name)


# -- the questions of a key change, and the two screens with a service of their own --


def _questions() -> dict:
    kept = ItemQuestion(
        Question("vault-1", ITEM_ID, "ssh_key", 1, b"d" * 32, "identity-7", 7, bytes([7]) * 32, True, False, False),
        KEY, PERSON, (), "not_member")
    returned = ReturnedKey(("A recovery key is listed again.",), "Keep it after all?", "back", ESCROW_ID, LABEL,
                           "", "", True)
    lost = RecoveryKeyQuestion(ESCROW_ID, LABEL, None, "owner_unknown", LABEL)
    giver = about_giver(
        GiverFacts("identity-7", 7, bytes([7]) * 32, None, NUMBER, PERSON, "owner", "member", False, False,
                   "none", False, True, identity=None),
        VAULT, others_can_help=False)
    left_out = KeyChangeQuestion(
        ("These people get no key of the new version:",), "Change the vault key?", kind="left_out",
        left_out=(LeftOut(f"{PERSON} <ingrid@example.com>", True, "waits_for_approval"),), alone=True)
    return {"items": about_items((kept,), reported=False), "returned key": about_returned_key(returned),
            "recovery key": about_recovery_key(lost), "giver": giver, "left out": left_out}


@pytest.mark.parametrize("size", [(160, 50), (100, 30)])
@pytest.mark.parametrize("kind", list(_questions()))
async def test_no_question_of_a_key_change_draws_a_real_value(kind, size) -> None:
    app = _Host(_Service(), demo=False)
    async with app.run_test(size=size, notifications=True) as pilot:
        screen = app.screen
        await wait_until(lambda: screen._identity_state != "loading" and not screen._busy_work)
        asking = VaultQuestions(app, vault_name=VAULT, show=screen.scrub_text)
        worker = screen.run_worker(asking.ask(_questions()[kind]))
        await wait_until(lambda: app.screen is not screen and app.focused is not None)
        dialog = app.screen
        await wait_for_layout(dialog)
        before = drawn(dialog)
        assert any(secret in before for secret in SECRETS), (kind, before)
        _switch(app, True)
        await pilot.pause()
        assert_hidden(drawn(dialog), kind)
        worker.cancel()


@pytest.mark.parametrize("size", [(160, 50), (100, 30)])
async def test_the_start_over_screen_draws_no_real_value(size) -> None:
    given = start_over_review(
        vault_name=VAULT, confirm_word=VAULT, give_up=("recovery_key",), recovery_key_labels=(LABEL,),
        servers=(SERVER,), ssh_key_fingerprints=(FINGERPRINT,))
    app = _Host(_StartOverService(given), demo=True)
    async with app.run_test(size=size, notifications=True) as pilot:
        await wait_until(lambda: app.screen._identity_state != "loading" and not app.screen._busy_work)
        app.push_screen(VaultStartOverScreen(VAULT_ID))
        await wait_until(lambda: isinstance(app.screen, VaultStartOverScreen) and app.screen._step == "review")
        await pilot.pause()
        assert_hidden(drawn(app.screen), "start over")
        _switch(app, False)
        await pilot.pause()
        assert VAULT in drawn(app.screen)


@pytest.mark.parametrize("size", [(160, 50), (100, 30)])
async def test_the_upgrade_screen_draws_no_real_value_and_offers_no_yes_past_a_hidden_number(size) -> None:
    real = ("Sam Roe", "sam@example.com", "build workstation", "Office safe", "1674d230", "Platform team")
    app = _Host(UpgradeService(), demo=True)
    async with app.run_test(size=size, notifications=True) as pilot:
        await wait_until(lambda: app.screen._identity_state != "loading" and not app.screen._busy_work)
        screen = VaultUpgradeScreen(UPGRADE_VAULT_ID, "Platform team")
        app.push_screen(screen)
        await wait_until(lambda: app.screen is screen and screen._step == "review")
        await wait_for_layout(screen)
        said = drawn(screen)
        assert not [value for value in real if value in said], said
        assert "nobody can be approved now" in said
        assert not screen.query_one("#vup_continue", Button).display
        _switch(app, False)
        await pilot.pause()
        assert screen.query_one("#vup_continue", Button).display
        assert "nobody can be approved now" not in drawn(screen)


#: Screens the walk above does not build, and where each one is checked instead.
_ELSEWHERE = {
    "VaultKeepItemsScreen": "asked below",
    "VaultReturnedKeyModal": "asked below",
    "VaultRecoveryKeyQuestionModal": "asked below",
    "VaultLeftOutModal": "asked below",
    "VaultRecoveryGiverScreen": "asked below",
    "VaultQuestionModal": "the base of the five above",
    "VaultUpgradeScreen": "opened below",
    "VaultStartOverScreen": "opened below",
    "NamingConfirmScreen": "the base of RemoveRecoveryKeyScreen",
    "VaultRevealModal": "shows what the person asked to have revealed",
    "VaultRecoveryConfirmModal": "shows the printed key to write down; the sheet line is NewRecoveryKeyModal's",
    "AutoBindFetchConfirmModal": "the app's own question, without a record of the vault",
    "VaultAutoBindScreen": "tests/test_vault_auto_bind_screen.py",
    "BwVaultManagerScreen": "lists Bitwarden items; its picker dialogs are walked",
}
#: Screens that draw no real value in either mode, or keep what they were filled with in a field.
_SHOW_NOTHING_REAL = {"VaultSasConfirmModal", "VaultSecretPromptModal", "VaultExposureActionModal"}


async def test_every_screen_of_the_vault_modules_is_walked() -> None:
    assert _screen_classes() == set(_DIALOGS) | set(_ELSEWHERE) | {"VaultScreen"}


# -- safety numbers -----------------------------------------------------------------


@pytest.mark.parametrize("number", [SHORT_NUMBER, SHORT_NUMBER_V2], ids=["older", "newer"])
async def test_a_waiting_computer_shows_its_number_only_outside_demo_mode(number) -> None:
    async def poll(**_kwargs):
        return {"state": "revealed", "safety_number": number}

    service = _AddingService(local=None)
    service.poll_pending_device = poll
    service.approval_poll_delay = lambda attempt: 0.01
    app = _Host(service, demo=True)
    async with app.run_test(size=(160, 50), notifications=True) as pilot:
        screen = app.screen
        await wait_until(lambda: screen._identity_state != "loading" and not screen._busy_work)
        status = lambda: str(screen.query_one("#vault_status", Static).render())
        screen.query_one("#vault_add_device", Button).press()
        await wait_until(lambda: isinstance(app.screen, VaultAddDeviceModal)
                         and bool(app.screen.query("#vault_add_device_start")))
        app.screen.query_one("#vault_add_device_start", Button).press()
        await wait_until(lambda: "Check that the other device" in status())
        assert number not in drawn(screen) and "(hidden)" in status()
        screen._refuse_while_busy()
        assert number not in " ".join(app.said)
        for demo in (False, True, False):
            _switch(app, demo)
            screen.refresh_after_demo_toggle()
            await pilot.pause()
            assert (number in status()) is not demo
        _switch(app, True)
        said = screen._status_raw
        screen.query_one("#vault_cancel_wait", Button).press()
        await wait_until(lambda: not screen._busy_work)
        screen._status(said)  # the sentence of the wait, drawn once more after its end
        assert "Check that the other device" in status() and number not in drawn(screen)


@pytest.mark.parametrize("make, yes, safe, number", [
    (lambda: VaultSasConfirmModal(SHORT_NUMBER), "#vault_sas_yes", "#vault_sas_no", SHORT_NUMBER),
    (lambda: VaultMemberApprovalModal({"user_id": 8, "display_name": PERSON}, NUMBER, False, VAULT),
     "#vault_member_approve", "#vault_member_skip", NUMBER[:11]),
    (lambda: VaultAddComputerConfirmModal(SHORT_NUMBER_V2, name=DEVICE, platform="linux", scrub=str),
     "#vault_add_match", "#vault_add_differ", SHORT_NUMBER_V2),
])
async def test_nobody_is_approved_from_a_hidden_number(make, yes, safe, number) -> None:
    app = _Host(_Service(), demo=True)
    answered: list = []
    async with app.run_test(size=(100, 30), notifications=True) as pilot:
        await wait_until(lambda: app.screen._identity_state != "loading" and not app.screen._busy_work)
        dialog = make()
        app.push_screen(dialog, answered.append)
        await wait_until(lambda: app.screen is dialog and app.focused is not None)
        await pilot.pause()
        button = dialog.query_one(yes, Button)
        assert not button.display
        assert app.focused is dialog.query_one(safe, Button)
        assert "nobody can be approved now" in drawn(dialog) and number not in drawn(dialog).replace("\n", " ")
        button.press()  # nor by a press that was already on its way
        await pilot.pause()
        assert app.screen is dialog and not answered
        _switch(app, False)
        await pilot.pause()
        assert button.display and "nobody can be approved now" not in drawn(dialog)
        assert number.split()[0] in drawn(dialog)
        _switch(app, True)
        await pilot.pause()
        assert not button.display


@pytest.mark.parametrize("size", [(160, 50), (100, 30)])
@pytest.mark.parametrize("numbered", [True, False])
async def test_no_items_are_kept_on_the_word_of_a_hidden_number(size, numbered) -> None:
    entries = drawn_questions.TWO_PEOPLE.items
    if not numbered:  # nothing to compare, so demo mode changes nothing
        entries = tuple(replace(entry, author_number="") for entry in entries)
    app = _Host(_Service(), demo=True)
    answered: list = []
    async with app.run_test(size=size, notifications=True) as pilot:
        await wait_until(lambda: app.screen._identity_state != "loading" and not app.screen._busy_work)
        dialog = VaultKeepItemsScreen(
            about_items(entries, reported=False), vault_name=lambda: "Platform", show=str)
        app.push_screen(dialog, answered.append)
        await wait_until(lambda: app.screen is dialog and app.focused is not None)
        await wait_for_layout(dialog)
        button = dialog.query_one("#vkc_continue", Button)
        later = dialog.query_one("#vkc_later", Button)
        hint = dialog.query_one("#vkc_hint", Static)
        sentence = "so these items can't be kept now"
        await wait_until(lambda: app.focused is later and button.display is not numbered)
        assert (sentence in str(hint.render())) is numbered
        if not numbered:
            return
        # Nothing of the sentence is cut, and nothing is pushed off the screen.
        assert dialog.find_widget(hint).visible_region.height == hint.outer_size.height
        assert hint.outer_size.height >= -(-len(str(hint.render())) // hint.content_size.width)
        assert dialog.region.contains_region(later.region)
        for box in dialog.query(Checkbox):
            box.value = True
        await pilot.pause()
        await pilot.press("ctrl+s")
        button.press()  # nor by a press that was already on its way
        await pilot.pause()
        assert app.screen is dialog and not answered
        assert any(sentence in said for said in app.said)
        _switch(app, False)
        # The notice stays up a while.
        await wait_until(lambda: button.display and sentence not in str(hint.render()))
        assert all(box.value for box in dialog.query(Checkbox))
        button.focus()
        _switch(app, True)
        await wait_until(lambda: not button.display and app.focused is later)
        assert sentence in str(hint.render()) and all(box.value for box in dialog.query(Checkbox))


async def test_the_line_about_somebody_who_waits_names_the_vault_by_its_stand_in() -> None:
    app = _StyledVaultHost(_WaitingService(3))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)
        said = lambda: str(screen.query_one("#vault_status", Static).render())
        assert "“Platform team”: 3 people wait" in said()

        for demo in (True, False):
            _switch(app, demo)
            screen.refresh_after_demo_toggle()
            await pilot.pause()
            assert ("Platform team" in said()) is not demo and "3 people wait" in said()
        _switch(app, True)
        await _reload(screen, screen._service())  # written anew while demo mode is on
        assert "Platform team" not in said() and "3 people wait" in said()


# -- one stand-in per thing ---------------------------------------------------------


def _collides_with(name: str) -> str:
    """Another name whose stand-in is the same as that of *name*."""
    wanted = RedactionService().redact_name(name)
    redactor = RedactionService()
    return next(other for other in (f"box-{number}" for number in range(10**6))
                if redactor.redact_name(other) == wanted)


@pytest.mark.parametrize("server_first", [True, False])
async def test_a_server_keeps_the_stand_in_of_the_fleet_list(server_first) -> None:
    server = _collides_with(VAULT)
    redactor = RedactionService()
    listed = redactor.redact_name(server) if server_first else RedactionService().redact_name(server)
    redactor.learn_names("vault", [VAULT])
    redactor.learn_names("server", [server])
    vault_shown = redactor.scrub_stream(VAULT)
    assert redactor.scrub_stream(server) == listed
    assert vault_shown not in (listed, VAULT)


async def test_a_server_learned_after_another_name_still_gets_the_plain_stand_in() -> None:
    server = _collides_with(VAULT)
    redactor = RedactionService()
    redactor.learn_names("vault", [VAULT])
    redactor.scrub_stream(VAULT)
    redactor.learn_names("server", [server])
    assert redactor.scrub_stream(server) == redactor.redact_name(server)


async def test_a_longer_name_wins_and_a_second_pass_changes_nothing() -> None:
    redactor = RedactionService()
    redactor.learn_names("vault", ["Kestrel", "Kestrel vault"])
    said = redactor.scrub_stream(f"Kestrel vault of Kestrel, kestrel, Kestrels, {FINGERPRINT}")
    assert "Kestrel vault" not in said and "kestrel" in said and "Kestrels" in said
    assert FINGERPRINT not in said and "SHA256:" in said
    assert redactor.scrub_stream(said) == said


async def test_an_image_digest_stays() -> None:
    digest = "sha256:" + "a1" * 32
    assert RedactionService().scrub_stream(digest) == digest


async def test_typed_short_and_given_names_stay_in_sentences() -> None:
    redactor = RedactionService()
    redactor.keep_as_authored("Heron box")
    redactor.learn_names("key", ["Heron box", "db", "2024", "Personal vault"])
    said = "Heron box db 2024 Personal vault"
    assert redactor.scrub_stream(said) == said


# -- what the pickers are told ------------------------------------------------------


async def test_pickers_are_handed_the_names_their_labels_are_made_of() -> None:
    """Demo mode learns from these, never by taking a label apart."""

    class Teams:
        async def list_teams(self):
            return [{"slug": "mc", "name": TEAM, "role": "owner"}]

        async def list_shared_servers(self, team):
            return [{"id": "s-1", "name": SERVER, "hostname": "host-a"}]

    service = SimpleNamespace(teams=Teams(), can_create_personal_vault=lambda: False)
    (team,) = await VaultCommandService.team_choices(service)
    (server,) = await VaultCommandService.shared_server_choices(service, team="mc")
    (option,) = await VaultCommandService.creatable_vaults(service, [])
    assert (team["name"], server["name"], option["team_name"]) == (TEAM, SERVER, TEAM)
