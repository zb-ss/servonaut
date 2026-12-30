"""The screen that upgrades a vault: what it shows, and that only one button upgrades."""
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from dataclasses import replace
from types import SimpleNamespace

import pytest
from textual.widgets import Button, Input, Static

from servonaut.screens.vault_recovery_keys import NewRecoveryKeyModal, VaultRecoveryLabelModal
from servonaut.screens.vault_upgrade import VaultUpgradeScreen
from servonaut.services.vault import upgrade
from servonaut.services.vault.format_upgrade import StepRefused
from servonaut.services.vault.safety_numbers import covering
from servonaut.services.vault.team_vault_client import (
    VaultKeyChangeUnknown,
    VaultRotationBlockedError,
)

from tests._async_bounds import wait_for_layout, wait_until
from tests._vault_upgrade_views import VAULT, VAULT_ID, UpgradeService, overview, short_overview
from tests.test_vault_screen import _StyledVaultHost
from tests.test_vault_workspace_views import _ready

pytestmark = pytest.mark.asyncio

_SIZES = [(160, 50), (100, 30)]
_HELD = "Wait for the vault changes to finish before leaving."
_ITEMS = "Some items need your decision first. Continue asks about them."


class _Open:
    def __init__(self, app, pilot, service, screen) -> None:
        self.app, self.pilot, self.service, self.screen = app, pilot, service, screen
        self.closed: list = []

    @property
    def step(self) -> str:
        return self.screen._step

    async def at(self, step: str) -> None:
        await wait_until(lambda: self.screen._step == step)
        await self.pilot.pause()

    def button(self, name: str) -> Button:
        return self.screen.query_one(f"#{name}", Button)

    def shown(self) -> list[str]:
        return [button.id for button in self.screen.query("#vup_actions Button") if button.display]

    def text(self) -> str:
        parts = []
        for static in self.screen.query("#vup_content Static").results(Static):
            if static.display and all(node.display for node in static.ancestors if node is not self.app):
                parts.append(str(static.render()))
        return "\n".join(parts)

    async def read_all(self) -> None:
        """Page through the boxes until the yes may be given."""
        for _ in range(60):
            if self.screen._read_to_end:
                return
            await self.pilot.press("pagedown")
            await self.pilot.pause()
        raise AssertionError("the end was never reached")

    async def press(self, name: str) -> None:
        await wait_until(lambda: self.button(name).display and not self.button(name).disabled)
        self.button(name).press()
        await self.pilot.pause()

    async def to_name(self) -> None:
        await self.at("review")
        await self.read_all()
        await self.press("vup_continue")
        await self.at("name")

    async def type_name(self, typed: str = VAULT) -> None:
        self.screen.query_one("#vup_name", Input).value = typed
        await self.pilot.pause()

    async def say_yes(self) -> None:
        await self.to_name()
        await self.type_name()
        await self.read_all()
        await self.press("vup_upgrade")


@asynccontextmanager
async def _open(service=None, size=(160, 50), *, demo_redactor=None, **options):
    service = service or UpgradeService()
    app = _StyledVaultHost(service)
    if demo_redactor is not None:
        app.demo_mode, app.redaction_service = False, demo_redactor
    async with app.run_test(size=size) as pilot:
        await _ready(app)
        screen = VaultUpgradeScreen(VAULT_ID, VAULT, **options)
        opened = _Open(app, pilot, service, screen)
        app.push_screen(screen, opened.closed.append)
        await wait_until(lambda: app.screen is screen and screen._step != "loading")
        await wait_for_layout(screen)
        await pilot.pause()
        yield opened


@pytest.mark.parametrize("size", _SIZES)
async def test_the_review_names_everybody_and_everything_that_changes(size) -> None:
    async with _open(size=size) as opened:
        said = opened.text()
        for expected in (
            f"Stronger encryption for “{VAULT}”",
            "Step 1 of 2 · Read what changes. Nothing changes until you type the vault's name.",
            "Cannot open it afterwards (4)", "Can open it afterwards (4)",
            '"Sam Roe <sam@example.com>" · Admin  until they update Servonaut · can open it today',
            '"Jo Park <jo@example.com>" · Member  until they update Servonaut',
            '"Pat Moreno <pat@example.com>" · Member  until you approve their new identity',
            '"Chris Okafor <chris@example.com>" · Member  their keys could not be checked',
            '"Alex Doe <alex@example.com>" · Owner (you)',
            '"Lee Tanaka <lee@example.com>" · Member (new: cannot open it today)',
            '"Noor Haddad <noor@example.com>" · Member (this computer sees their keys for the first time)',
            "You will be the only owner or admin who can open it",
            'until "Sam Roe <sam@example.com>" has updated.',
            "Update Servonaut on these first, or they can no longer open this vault: build workstation",
            "1 member has a computer that cannot open this vault until it is updated.",
            "3 named secrets", "1 emergency key",
            "“Office safe” (1674d230) stops working. You get a new one in the next step.",
            "The service counts differently",
            "Afterwards only a current Servonaut opens this vault. 4 people can. 4 cannot. "
            "Your own computers are among those that cannot. This cannot be undone.",
        ):
            assert expected in said, expected
        assert opened.shown() == ["vup_later", "vup_continue"]
        assert opened.screen.focused is opened.button("vup_later")
        # The harmless button is on screen without scrolling.
        assert opened.button("vup_later").region.bottom <= size[1]
        assert opened.button("vup_later").region.height > 0


@pytest.mark.parametrize("size", _SIZES)
async def test_continue_opens_only_after_every_row_was_on_screen(size) -> None:
    async with _open(size=size) as opened:
        scrolls = any(box.max_scroll_y > 0 for box in opened.screen._lists() if box.display)
        if scrolls:
            assert opened.button("vup_continue").disabled
            await opened.pilot.press("ctrl+s")
            await opened.pilot.pause()
            assert opened.step == "review"
            # A press that gets past the disabled button changes nothing either.
            opened.screen._continue()
            await opened.pilot.pause()
            assert opened.step == "review" and opened.service.calls.count("upgrade_vault") == 0
            # Jumping to the end leaves the rows in between unread.
            await opened.pilot.press("end")
            await opened.pilot.pause()
            await opened.pilot.press("home")
            await opened.pilot.pause()
            if size == (100, 30):  # where more lies between the two than a jump shows
                assert opened.button("vup_continue").disabled
        await opened.read_all()
        assert not opened.button("vup_continue").disabled
        assert opened.service.calls.count("upgrade_vault") == 0


async def test_on_a_narrow_screen_the_own_computers_come_first() -> None:
    async with _open(size=(100, 30)) as opened:
        boxes = [box.id for box in opened.screen.query_one("#vup_boxes").children]
        assert boxes == ["vup_side", "vup_main"]
    async with _open(size=(160, 50)) as opened:
        assert [box.id for box in opened.screen.query_one("#vup_boxes").children] == ["vup_main", "vup_side"]
    calm = UpgradeService(reviews=[overview(devices=(), sole=False)])
    async with _open(calm, size=(100, 30)) as opened:
        assert [box.id for box in opened.screen.query_one("#vup_boxes").children] == ["vup_main", "vup_side"]


@pytest.mark.parametrize("size", _SIZES)
async def test_the_scroll_hint_is_there_only_where_something_has_to_be_scrolled(size) -> None:
    async with _open(UpgradeService(reviews=[short_overview()]), size=size, personal=True) as opened:
        await wait_until(lambda: not opened.button("vup_continue").disabled)
        assert not opened.screen.query_one("#vup_hint").display
    async with _open(size=(100, 30)) as opened:
        await wait_until(lambda: opened.screen.query_one("#vup_hint").display)
        await opened.read_all()
        # Kept, so that nothing jumps when the last line was read.
        assert opened.screen.query_one("#vup_hint").display


@pytest.mark.parametrize("size", _SIZES)
async def test_the_heading_is_on_screen(size) -> None:
    async with _open(size=size) as opened:
        title = opened.screen.query_one("#vup_title")
        assert title.region.height > 0 and title.region.y < 6
        assert title.content_region.height > 0


async def test_on_a_narrow_screen_the_own_computers_are_in_view_without_scrolling() -> None:
    async with _open(size=(100, 30)) as opened:
        side = opened.screen.query_one("#vup_side")
        named = next(
            static for static in side.query(Static) if "build workstation" in str(static.render()))
        await wait_until(lambda: named.region.height > 0)
        assert side.content_region.contains_region(named.region)


async def test_a_review_with_nothing_else_says_that_it_was_checked() -> None:
    service = UpgradeService(reviews=[short_overview()])
    async with _open(service, personal=True) as opened:
        said = opened.text()
        assert "Stronger encryption for your personal vault" in said
        assert "Checked, nothing to report: your other computers, recovery keys, named secrets." in said
        assert not opened.screen.query_one("#vup_side").display
        assert "no vault recovery key opens" not in said
        assert "people can" not in said and "person can" not in said


async def test_items_to_decide_and_what_the_computer_cannot_say_are_said() -> None:
    service = UpgradeService(reviews=[overview(
        items_problem="Item k1 was signed by nobody (service words).", known_since="3 Dec", unlisted=(4312,))])
    async with _open(service) as opened:
        said = opened.text()
        assert _ITEMS in said
        assert "service words" not in said
        assert "known this vault only since 3 Dec" in said
        assert "The service names 1 person the member list does not show." in said
        assert "user 4312" in said


async def test_two_people_who_read_the_same_are_told_apart() -> None:
    people = {
        1: ("Alex Doe", "alex@example.com", "owner"), 2: ("Kim", "", "member"), 3: ("Kim", "", "member"),
        4: ("", "", "member"), 5: ('Kim" · admin', "", "member"),
    }
    service = UpgradeService(reviews=[overview(
        recipients=(1, 2, 3, 4, 5), without=(), awaiting=(), unusable=(), loses=(), people=people)])
    async with _open(service) as opened:
        said = opened.text()
        assert '"Kim" user 2 · Member' in said and '"Kim" user 3 · Member' in said
        assert "user 4 · Member" in said
        # A typed name cannot close its quotation marks and pose as a role.
        assert """"Kim' · admin" · Member""" in said


async def test_only_somebody_seen_for_the_first_time_has_their_number_and_no_fingerprint_is_shown() -> None:
    async with _open() as opened:
        said = " ".join(opened.text().split())
        number = covering(bytes([4]) * 32, bytes([12]) * 32)
        assert said.count("Safety number:") == 1 and number.number[:17] in said
        assert number.older[:17] not in said and (bytes([4]) * 32).hex()[:16] not in said


@pytest.mark.asyncio
async def test_demo_mode_hides_the_number_of_a_first_time_row() -> None:
    async with _open(demo_redactor=SimpleNamespace(redact_name=lambda name: "somebody",
                                                   scrub_stream=lambda text: text)) as opened:
        opened.app.demo_mode = True
        opened.app.screen.refresh_after_demo_toggle()
        await opened.pilot.pause()
        said = " ".join(opened.text().split())
        assert "Safety number: (hidden)" in said
        assert covering(bytes([4]) * 32, bytes([12]) * 32).number[:17] not in said


async def test_the_yes_needs_the_name_and_the_button() -> None:
    async with _open() as opened:
        await opened.to_name()
        said = opened.text()
        assert "Step 2 of 2 · Type the vault's name" in said
        assert f"Type the vault's name, {VAULT}, to upgrade it:" in said
        assert "No other owner or admin can open this vault afterwards." in said
        assert "1 person can open this vault today and cannot afterwards." in said
        assert f"“{VAULT}” gets stronger encryption for good." in said
        assert "4 people can open it afterwards. 4 cannot." in said
        assert opened.shown() == ["vup_back", "vup_upgrade"]
        assert opened.screen.focused is opened.screen.query_one("#vup_name", Input)
        await opened.read_all()
        for typed in ("", "Platform", VAULT.upper(), VAULT + " "):
            await opened.type_name(typed)
            assert opened.button("vup_upgrade").disabled, typed
        await opened.type_name()
        assert not opened.button("vup_upgrade").disabled
        await opened.pilot.press("enter")
        await opened.pilot.press("ctrl+s")
        await opened.pilot.pause()
        assert opened.step == "name" and opened.service.sent == []
        await opened.press("vup_upgrade")
        await wait_until(lambda: opened.service.sent == [VAULT_ID])
        assert opened.service.answers == [True]


async def test_back_from_the_name_keeps_the_service_waiting_and_forgets_what_was_typed() -> None:
    async with _open() as opened:
        await opened.to_name()
        await opened.type_name()
        await opened.pilot.press("escape")
        await opened.at("review")
        assert opened.service.answers == []
        assert opened.screen.navigation_hold_reason() is None
        await opened.read_all()
        await opened.press("vup_continue")
        await opened.at("name")
        assert opened.screen.query_one("#vup_name", Input).value == ""
        assert opened.button("vup_upgrade").disabled
        assert opened.service.calls.count("upgrade_vault") == 1


@pytest.mark.parametrize("how", ["esc", "button"])
async def test_not_now_before_the_first_yes_closes_without_asking_for_it(how) -> None:
    async with _open() as opened:
        if how == "esc":
            await opened.pilot.press("escape")
        else:
            await opened.press("vup_later")
        await wait_until(lambda: opened.closed == [None])
        assert opened.service.calls.count("upgrade_vault") == 0


async def test_not_now_while_the_service_waits_is_a_no_to_it() -> None:
    async with _open() as opened:
        await opened.to_name()
        await opened.pilot.press("escape")
        await opened.at("review")
        await opened.pilot.press("escape")
        await wait_until(lambda: opened.closed == [None])
        assert opened.service.answers == [False] and opened.service.sent == []


async def test_leaving_the_screen_while_the_service_waits_is_not_a_yes() -> None:
    async with _open() as opened:
        await opened.to_name()
        await opened.type_name()
        await opened.screen.dismiss(None)
        await opened.pilot.pause()
        assert opened.service.sent == [] and True not in opened.service.answers


async def test_quitting_while_the_service_waits_is_not_a_yes() -> None:
    service = UpgradeService()
    async with _open(service) as opened:
        await opened.to_name()
        await opened.type_name()
    assert service.sent == [] and True not in service.answers


async def test_a_vault_that_changed_is_read_again_before_the_name() -> None:
    changed = overview(without=(5,), recipients=(1, 2, 3, 4, 6))
    service = UpgradeService(reviews=[overview(), changed])
    async with _open(service) as opened:
        await opened.read_all()
        await opened.press("vup_continue")
        await opened.at("review")
        await wait_until(lambda: "This changed since you read it. Read it once more." in opened.text())
        assert "Can open it afterwards (5)" in opened.text()
        assert service.answers == []
        await opened.read_all()
        await opened.press("vup_continue")
        await opened.at("name")


async def test_after_the_item_questions_the_review_says_so() -> None:
    service = UpgradeService(reviews=[overview(items_problem="An item needs a decision."), overview()])
    async with _open(service) as opened:
        await opened.read_all()
        await opened.press("vup_continue")
        await opened.at("review")
        await wait_until(lambda: "You have decided about the items. This is what the upgrade does now."
                         in opened.text())
        assert _ITEMS not in opened.text()


async def test_leaving_an_item_question_as_not_now_changes_nothing() -> None:
    service = UpgradeService()

    async def stopped(ask):
        ask.__self__.declined = True
        raise VaultRotationBlockedError("The vault was not upgraded: an item is undecided.")

    service.before_confirm = stopped
    async with _open(service) as opened:
        await opened.read_all()
        await opened.press("vup_continue")
        await opened.at("failed")
        assert "Nothing was changed." in opened.text()
        assert "undecided" not in opened.text()


async def test_leaving_is_held_while_the_service_works() -> None:
    service = UpgradeService()
    release = asyncio.Event()
    service.after_yes = release.wait
    async with _open(service) as opened:
        await opened.say_yes()
        await opened.at("upgrading")
        assert opened.screen.navigation_hold_reason() == _HELD
        assert "Checking once more that nothing changed…" in opened.text()
        assert opened.shown() == []
        await opened.pilot.press("escape")
        await opened.pilot.pause()
        assert opened.app.screen is opened.screen and opened.closed == []
        release.set()
        # The new key comes next: its label.
        await wait_until(lambda: isinstance(opened.app.screen, VaultRecoveryLabelModal))


async def _label_dialog(opened) -> VaultRecoveryLabelModal:
    await opened.say_yes()
    await wait_until(lambda: isinstance(opened.app.screen, VaultRecoveryLabelModal)
                     and opened.app.screen.focused is not None)
    await wait_for_layout(opened.app.screen)
    return opened.app.screen


async def _key_dialog(opened) -> NewRecoveryKeyModal:
    label = await _label_dialog(opened)
    label.query_one("#vault_key_label_continue", Button).press()
    await wait_until(lambda: isinstance(opened.app.screen, NewRecoveryKeyModal)
                     and opened.app.screen.focused is not None)
    await wait_for_layout(opened.app.screen)
    return opened.app.screen


async def _keep(opened, dialog) -> None:
    groups = dialog._groups
    for index in dialog._checks:
        dialog.query_one(f"#vault_recovery_group_{index}", Input).value = groups[index]
    dialog.query_one("#vault_recovery_confirm", Button).press()
    await opened.at("done")


async def test_the_one_removed_keys_label_is_filled_in_and_the_new_key_is_named() -> None:
    async with _open() as opened:
        label = await _label_dialog(opened)
        assert label.query_one("#vault_key_label", Input).value == "Office safe"
        assert str(label.query_one("#vault_key_label_cancel", Button).label).startswith("Not now")
        assert "Not now: the vault has no recovery key. The Vault screen reminds you." in "\n".join(
            str(static.render()) for static in label.query(Static))
        label.query_one("#vault_key_label_continue", Button).press()
        await wait_until(lambda: isinstance(opened.app.screen, NewRecoveryKeyModal))
        dialog = opened.app.screen
        await wait_until(lambda: dialog.focused is not None)
        assert dialog.focused.id == f"vault_recovery_group_{dialog._checks[0]}"
        await _keep(opened, dialog)
        said = opened.text()
        assert f"“{VAULT}” now uses stronger encryption." in said
        assert "Recovery key that opens it now: “Office safe” (74d2309e)" in said
        assert "Can open it now (4): " in said and '"Alex Doe <alex@example.com>" (you)' in said
        assert "Cannot open it yet (4)" in said
        assert ('"Sam Roe <sam@example.com>", "Jo Park <jo@example.com>": until they update Servonaut') in said
        assert "Update Servonaut on build workstation." in said
        assert "Members shows them as “Waiting for update”." in said
        assert "SSH keys stored before today" in said
        assert opened.service.given == [("setup_escrow", {"label": "Office safe", "terminal": True})]
        assert opened.shown() == ["vup_close", "vup_members"]
        assert opened.screen.focused is opened.button("vup_close")
        await opened.pilot.press("m")
        await wait_until(lambda: opened.closed == ["members"])


async def test_no_label_is_filled_in_for_several_removed_keys() -> None:
    service = UpgradeService(reviews=[overview(removed=(("A", "a" * 32), ("B", "b" * 32)))])
    async with _open(service) as opened:
        assert "2 recovery keys stop working. You get one new key in the next step." in opened.text()
        label = await _label_dialog(opened)
        assert label.query_one("#vault_key_label", Input).value == ""
        assert label.query_one("#vault_key_label_continue", Button).disabled


@pytest.mark.parametrize("where", ["label", "key"])
async def test_not_now_for_the_new_key_says_the_vault_has_none(where) -> None:
    async with _open() as opened:
        if where == "label":
            await _label_dialog(opened)
        else:
            await _key_dialog(opened)
        await opened.pilot.press("escape")
        await opened.at("done")
        said = opened.text()
        assert "This vault has no recovery key. The Vault screen reminds you." in said
        assert "Recovery key that opens it now" not in said
        assert "now uses stronger encryption." in said


@pytest.mark.parametrize(("failure", "expected"), [
    (upgrade.VaultUserError("The key was not registered: no room."), "The key was not registered: no room."),
    (RuntimeError("x"), "Making the new recovery key failed (RuntimeError). Look under Recovery keys"),
])
async def test_a_new_key_that_could_not_be_registered_is_said(failure, expected) -> None:
    async with _open(UpgradeService(made=failure)) as opened:
        await _keep(opened, await _key_dialog(opened))
        said = opened.text()
        assert expected in said and "Recovery key that opens it now" not in said
        assert "now uses stronger encryption." in said


async def test_a_new_key_that_does_not_open_the_vault_yet_is_not_said_to_open_it() -> None:
    made = {"escrow_id": "74d2309e", "can_open_vault": False, "listed_as_made": True}
    async with _open(UpgradeService(made=made)) as opened:
        await _keep(opened, await _key_dialog(opened))
        said = opened.text()
        assert "is registered but does not open the vault yet" in said
        assert "Recovery key that opens it now" not in said


async def test_without_an_old_recovery_key_none_is_made() -> None:
    service = UpgradeService(reviews=[overview(removed=())], result={"recovery_key_owed": False})
    async with _open(service) as opened:
        await opened.say_yes()
        await opened.at("done")
        assert "This vault has no recovery key. The Vault screen reminds you." in opened.text()
        assert service.given == []


def _personal(**changes) -> UpgradeService:
    found = replace(short_overview(), **changes)
    return UpgradeService(reviews=[found], result={"recovery_key_owed": False})


@pytest.mark.parametrize("size", _SIZES)
async def test_a_personal_vault_is_not_said_to_lack_a_recovery_key(size) -> None:
    async with _open(_personal(), size=size) as opened:
        await opened.say_yes()
        await opened.at("done")
        said = opened.text()
        assert "Your identity recovery key opens it if you lose every device." in said
        assert "has no recovery key" not in said and "reminds you" not in said


@pytest.mark.parametrize("holds", [True, False], ids=["with-an-ssh-key", "without"])
async def test_replacing_ssh_keys_is_advised_only_where_the_vault_may_hold_one(holds) -> None:
    async with _open(_personal(holds_ssh_keys=holds)) as opened:
        await opened.say_yes()
        await opened.at("done")
        said = opened.text().splitlines()
        assert ("Next" in said) is holds
        assert any("SSH keys stored before today" in row for row in said) is holds


async def test_not_now_on_a_personal_vaults_new_key_promises_no_reminder() -> None:
    service = UpgradeService(reviews=[overview(personal=True, sole=False)])
    async with _open(service, personal=True) as opened:
        label = await _label_dialog(opened)
        said = "\n".join(str(static.render()) for static in label.query(Static))
        assert "Not now: your identity recovery key opens it if you lose every device." in said
        assert "reminds you" not in said


def _refused(code: str) -> upgrade.VaultUserError:
    """As the service raises a step it refuses."""
    error = upgrade.VaultUserError(f"The vault was not upgraded: {StepRefused.texts[code]}.")
    error.__cause__ = StepRefused(code)
    return error


_BLOCKERS = {
    "cannot_upgrade": "Only an owner or admin can upgrade this vault.",
    "recovery_key_owner_only": "This vault has a recovery key, so only its owner can upgrade it.",
    "own_keys_missing": "Your own keys for stronger encryption are not on the service yet.",
    "own_keys_damaged": "Your own keys for stronger encryption are damaged at the service.",
    "identity_exposed": "This vault identity was handed to an older Servonaut",
    "kem_unavailable": "one of its libraries is too old",
    "upgrades_unavailable": "The Servonaut service does not offer this upgrade yet.",
}


@pytest.mark.parametrize("code", sorted(_BLOCKERS))
async def test_every_blocker_says_why_and_offers_no_yes(code) -> None:
    for found in (overview(blockers=(code,)), _refused(code)):
        async with _open(UpgradeService(reviews=[found])) as opened:
            said = opened.text()
            assert f"“{VAULT}” cannot be upgraded from this computer now." in said
            assert _BLOCKERS[code] in said
            assert "Nothing was changed." in said
            assert opened.shown() == ["vup_close", "vup_retry"]
            assert opened.screen.focused is opened.button("vup_close")


@pytest.mark.parametrize("opens", [True, False])
async def test_the_reset_warning_depends_on_the_personal_vault(opens) -> None:
    service = UpgradeService(reviews=[overview(blockers=("identity_exposed",))])
    async with _open(service, personal_opens=opens) as opened:
        assert ("A reset makes what is in your personal vault unreadable" in opened.text()) is opens


async def test_a_blocker_that_names_somebody_is_shown_in_the_services_words() -> None:
    said = 'The vault was not upgraded: user 9 "Ann" can open this vault now and would be missing from the review.'
    error = upgrade.VaultUserError(said)
    error.__cause__ = StepRefused("access_unaccounted")
    async with _open(UpgradeService(reviews=[error])) as opened:
        assert opened.step == "blocked" and said in opened.text()


@pytest.mark.parametrize("failure", [
    TimeoutError("the service did not answer"), upgrade.ChangedMeanwhile("Somebody else changed the vault."),
])
async def test_a_failure_that_is_no_blocker_offers_to_try_again(failure) -> None:
    service = UpgradeService(reviews=[failure, overview()])
    async with _open(service) as opened:
        assert opened.step == "unread"
        assert "The vault could not be read" in opened.text()
        assert str(opened.button("vup_retry").label).startswith("Try again")
        assert opened.screen.focused is opened.button("vup_close")
        await opened.pilot.press("r")
        await opened.at("review")


async def test_a_vault_that_is_upgraded_already_is_not_a_failure() -> None:
    error = upgrade.AlreadyUpgraded("The vault was not upgraded: this vault has the newer format already.")
    async with _open(UpgradeService(reviews=[error])) as opened:
        await opened.at("done")
        assert f"“{VAULT}” uses stronger encryption already." in opened.text()
        assert "not upgraded" not in opened.text()
        assert opened.shown() == ["vup_close"]


@pytest.mark.parametrize(("failure", "expected"), [
    (upgrade.VaultUserError("The vault was not upgraded: something changed."),
     "The vault was not upgraded: something changed."),
    (OSError("disk trouble"), f"“{VAULT}” was not upgraded (OSError)."),
])
async def test_a_failure_after_the_yes_says_what_became_of_the_vault(failure, expected) -> None:
    service = UpgradeService()

    async def fail():
        raise failure

    service.after_yes = fail
    async with _open(service) as opened:
        await opened.say_yes()
        await opened.at("failed")
        assert expected in opened.text()
        assert "Nothing was changed." in opened.text()
        assert opened.shown() == ["vup_close", "vup_retry"]
        assert opened.screen.focused is opened.button("vup_close")


async def test_a_lost_answer_is_never_called_unchanged() -> None:
    service = UpgradeService()

    async def lost():
        raise VaultKeyChangeUnknown("The answer was lost, and it is not known yet whether it went through.")

    service.after_yes = lost
    async with _open(service) as opened:
        await opened.say_yes()
        await opened.at("failed")
        said = opened.text()
        assert "not known yet whether it went through" in said
        assert "Nothing was changed." not in said and "was not upgraded" not in said


class _Redactor:
    def redact_name(self, name: str) -> str:
        return "Stand-in"

    def scrub_stream(self, text: str) -> str:
        return text.replace(VAULT, "Demo vault").replace("@example.com", "@hidden.test")


async def test_demo_mode_hides_names_and_key_ids_also_after_a_toggle() -> None:
    async with _open(demo_redactor=_Redactor()) as opened:
        assert "Sam Roe" in opened.text()
        for demo in (True, False):
            opened.app.demo_mode = demo
            opened.screen.refresh_after_demo_toggle()
            await opened.pilot.pause()
            said = opened.text()
            for real in ("Sam Roe", "sam@example.com", "build workstation", "Office safe", "1674d230", VAULT):
                assert (real in said) is not demo, (real, demo)


async def test_in_demo_mode_the_shown_name_is_accepted_and_a_toggle_empties_the_field() -> None:
    # Nobody to be shown a number for: demo mode takes the yes away where there is one.
    reviews = [overview(recipients=(1, 2, 3))]
    async with _open(UpgradeService(reviews=reviews), demo_redactor=_Redactor()) as opened:
        await opened.to_name()
        await opened.type_name()
        opened.app.demo_mode = True
        opened.screen.refresh_after_demo_toggle()
        await opened.pilot.pause()
        assert opened.screen.query_one("#vup_name", Input).value == ""
        await opened.type_name("Demo vault")
        await opened.read_all()
        await opened.press("vup_upgrade")
        await wait_until(lambda: isinstance(opened.app.screen, VaultRecoveryLabelModal))
        # A real label is never put into a field in demo mode.
        assert opened.app.screen.query_one("#vault_key_label", Input).value == ""


# -- the button on the Vault screen ---------------------------------------------------


@asynccontextmanager
async def _vault_screen(service):
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _ready(app)
        await pilot.pause()
        yield app, screen, pilot


def _button(screen) -> Button:
    return screen.query_one("#vault_upgrade", Button)


async def test_the_button_opens_the_upgrade_and_members_comes_back() -> None:
    service = UpgradeService()
    async with _vault_screen(service) as (app, screen, pilot):
        await wait_until(lambda: _button(screen).display)
        await pilot.press("U")
        await wait_until(lambda: isinstance(app.screen, VaultUpgradeScreen))
        upgrade_screen = app.screen
        await wait_until(lambda: upgrade_screen._step == "review")
        upgrade_screen.dismiss("members")
        await wait_until(lambda: app.screen is screen and screen._table_mode == "roster")


@pytest.mark.parametrize(("upgrades", "permissions", "role"), [
    (None, {"rotate": True}, "owner"),
    (False, {"rotate": True}, "owner"),
    ("yes", {"rotate": True}, "owner"),
    (True, {"rotate": False}, "owner"),
    (True, None, "owner"),
    (True, {"rotate": True}, "member"),
])
async def test_without_the_services_offer_there_is_no_button_and_no_key(upgrades, permissions, role) -> None:
    service = UpgradeService()
    service.upgrades, service.permissions, service.role = upgrades, permissions, role
    async with _vault_screen(service) as (app, screen, pilot):
        assert not _button(screen).display
        await pilot.press("U")
        screen.action_upgrade()
        await pilot.pause()
        assert app.screen is screen


@pytest.mark.parametrize("role", ["owner", "admin"])
async def test_the_list_need_not_say_anything_about_upgrades(role) -> None:
    service = UpgradeService()
    service.role = role
    async with _vault_screen(service) as (app, screen, pilot):
        assert screen._selected_vault()["format_upgrade"] is None
        await wait_until(lambda: _button(screen).display)
        assert service.calls.count("get_vault") == 0  # nothing is asked per vault


async def test_a_vault_that_is_upgraded_already_has_no_button() -> None:
    service = UpgradeService()
    real = service.list_vaults

    async def newer():
        rows = await real()
        for row in rows:
            row["format"] = 2
        return rows

    service.list_vaults = newer
    async with _vault_screen(service) as (app, screen, pilot):
        assert not _button(screen).display
        screen.action_upgrade()
        await pilot.pause()
        assert app.screen is screen
