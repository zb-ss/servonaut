"""The drawn questions of a vault key change: what they show and what they answer."""
from __future__ import annotations

from contextlib import asynccontextmanager
from dataclasses import replace
from types import SimpleNamespace

import pytest
from textual.screen import Screen
from textual.widgets import Button, Checkbox, Static

from servonaut.screens._vault_questions import VaultQuestionModal, VaultQuestions
from servonaut.screens.vault_key_change import (
    VaultKeepItemsScreen,
    VaultLeftOutModal,
    VaultRecoveryKeyQuestionModal,
    VaultReturnedKeyModal,
)
from servonaut.services.vault.display import safety_number
from servonaut.services.vault.key_change_questions import LeftOut
from servonaut.services.vault.team_vault_client import VaultRotationBlockedError
from servonaut.widgets.dialogs import DialogBody

from tests import _vault_drawn_questions as drawn
from tests._async_bounds import wait_for_layout, wait_until
from tests.test_vault_key_change_questions import _Asking, _change, _done, _text
from tests.test_vault_newer_switch_off import _SwitchedService
from tests.test_vault_screen import _StyledVaultHost
from tests.test_vault_workspace_views import _ready

pytestmark = pytest.mark.asyncio

_SIZES = [(160, 50), (100, 30)]
# The safety number of the first sample author.
_NUMBER = safety_number((bytes([7]) * 32).hex())
_NOT_NOW = "Not now: nothing changes, and the vault key is not changed until you answer."
_KEEP = "Keep it: it stays a recovery key of this vault."
_REMOVE = "Remove it: the printed key stops working for good, and the vault key is changed right after."
_UNKNOWN_KEY = "Don't know it? Choose Not now, then Remove key under Recovery keys."
_READ_FIRST = "Scroll through the whole list before you continue."


class _Asked:
    """One open question, asked the way a worker asks it."""

    def __init__(self, app, screen, questions) -> None:
        self.app, self.screen, self.questions = app, screen, questions
        self.worker = self.dialog = None
        self.pilot = None

    async def ask(self, question, *, returned: bool = False, seen=()):
        answer = self.questions.returned if returned else self.questions.ask
        self.worker = self.screen.run_worker(answer(question))
        await wait_until(lambda: self.app.screen is not self.screen and self.app.screen not in seen
                         and self.app.screen.focused is not None)
        self.dialog = self.app.screen
        await wait_for_layout(self.dialog)
        await self.pilot.pause()
        return self.dialog

    async def answer(self):
        await self.worker.wait()
        return self.worker.result


@asynccontextmanager
async def _open(size=(160, 50), *, demo_redactor=None):
    app = _StyledVaultHost(_SwitchedService(on=True))
    if demo_redactor is not None:
        app.demo_mode, app.redaction_service = False, demo_redactor
    async with app.run_test(size=size) as pilot:
        screen = await _ready(app)
        asked = _Asked(app, screen, VaultQuestions(app, vault_name="Platform", show=screen.scrub_text))
        asked.pilot = pilot
        yield asked


def _all_text(screen) -> str:
    return "\n".join(str(static.render()) for static in screen.query(Static))


def _go(screen) -> Button:
    return screen.query_one("#vkc_continue", Button)


async def _tick_all(asked, screen) -> None:
    for box in screen.query(Checkbox):
        box.value = True
    await asked.pilot.pause()


async def _page_to_the_end(asked, screen) -> None:
    people = screen.query_one("#vkc_people")
    while people.scroll_y < people.max_scroll_y:
        before = people.scroll_y
        await asked.pilot.press("pagedown")
        await wait_until(lambda: people.scroll_y > before)


@pytest.mark.parametrize("question, kind", [
    (drawn.TWO_PEOPLE, VaultKeepItemsScreen), (drawn.REPORTED, VaultKeepItemsScreen),
    (drawn.recovery(), VaultRecoveryKeyQuestionModal), (drawn.LEFT_OUT, VaultLeftOutModal),
    (replace(drawn.TWO_PEOPLE, items=()), VaultQuestionModal),
    (replace(drawn.recovery(), kind="item_opens"), VaultQuestionModal),
])
async def test_each_kind_has_its_screen(question, kind) -> None:
    async with _open() as asked:
        dialog = await asked.ask(question)
        assert type(dialog) is kind
        assert dialog.focused.id in ("vkc_later", "vault_question_later")
        await asked.pilot.press("escape")
        await asked.answer()


# --- items -------------------------------------------------------------------

@pytest.mark.parametrize("size", _SIZES)
async def test_continue_waits_for_every_person_to_be_ticked(size) -> None:
    async with _open(size) as asked:
        screen = await asked.ask(drawn.TWO_PEOPLE)
        await _page_to_the_end(asked, screen)
        first, second = screen.query(Checkbox)
        first.value = True
        await asked.pilot.pause()
        assert _go(screen).disabled
        await asked.pilot.press("ctrl+s")
        assert asked.app.screen is screen
        second.value = True
        await wait_until(lambda: not _go(screen).disabled)
        second.value = False
        await wait_until(lambda: _go(screen).disabled)
        second.value = True
        await wait_until(lambda: not _go(screen).disabled)
        await asked.pilot.press("ctrl+s")
        assert await asked.answer() is True


@pytest.mark.parametrize("question, size", [(drawn.LONG_LIST, (160, 50)), (drawn.LONG_REPORTED, (100, 30))])
async def test_continue_waits_until_the_whole_list_was_on_screen(question, size) -> None:
    async with _open(size) as asked:
        screen = await asked.ask(question)
        await _tick_all(asked, screen)
        assert screen.query_one("#vkc_people").max_scroll_y > 0
        assert _go(screen).disabled
        assert _text(screen, "#vkc_hint") == "Scroll through the whole list before you continue."
        await _page_to_the_end(asked, screen)
        await wait_until(lambda: not _go(screen).disabled)
        assert _text(screen, "#vkc_hint") == ""


async def test_jumping_to_the_end_leaves_the_middle_unread() -> None:
    async with _open() as asked:
        screen = await asked.ask(drawn.LONG_LIST)
        await _tick_all(asked, screen)
        people = screen.query_one("#vkc_people")
        assert people.virtual_size.height > 2 * people.size.height
        await asked.pilot.press("end")
        await wait_until(lambda: people.scroll_y == people.max_scroll_y)
        await asked.pilot.pause()
        assert _go(screen).disabled


@pytest.mark.parametrize("leave", ["escape", "enter", "button"])
async def test_leaving_the_items_screen_is_not_now(leave) -> None:
    async with _open((100, 30)) as asked:
        screen = await asked.ask(drawn.TWO_PEOPLE)
        assert screen.focused.id == "vkc_later"
        for selector in ("#vkc_later", "#vkc_title", "#vkc_people"):
            assert screen.query_one(selector).region.area > 0
        assert screen.region.contains_region(screen.query_one("#vkc_later").region)
        if leave == "button":
            assert await asked.pilot.click("#vkc_later")
        else:
            await asked.pilot.press(leave)
        assert await asked.answer() is False
        assert asked.questions.declined


@pytest.mark.parametrize("way", ["pop", "switch"])
async def test_an_items_screen_closed_by_something_else_is_not_now(way) -> None:
    async with _open() as asked:
        await asked.ask(drawn.TWO_PEOPLE)
        if way == "pop":
            asked.app.pop_screen()
        else:
            asked.app.switch_screen(Screen())
        assert await asked.answer() is False


@pytest.mark.parametrize("covered", [False, True])
async def test_a_cancelled_worker_leaves_no_items_screen(covered) -> None:
    async with _open() as asked:
        screen = await asked.ask(drawn.TWO_PEOPLE)
        cover = Screen()
        if covered:
            await asked.app.push_screen(cover)
        asked.worker.cancel()
        await wait_until(lambda: screen.abandoned)
        if covered:
            assert asked.app.screen is cover
            asked.app.pop_screen()
        await wait_until(lambda: screen not in asked.app.screen_stack)


async def test_a_second_question_over_the_items_screen_is_not_now() -> None:
    async with _open() as asked:
        screen = await asked.ask(drawn.TWO_PEOPLE)
        other = VaultQuestions(asked.app, vault_name="v", show=str)
        assert await other.ask(drawn.LEFT_OUT) is False
        assert asked.app.screen is screen
        await asked.pilot.press("escape")
        await asked.answer()


async def test_the_sidebar_cannot_leave_a_waiting_question() -> None:
    async with _open() as asked:
        screen = await asked.ask(drawn.TWO_PEOPLE)
        assert screen.navigation_hold_reason() == "Answer the question first, or choose Not now."
        await asked.pilot.press("escape")
        await asked.answer()


async def test_people_are_grouped_and_described() -> None:
    async with _open() as asked:
        screen = await asked.ask(drawn.TWO_PEOPLE)
        assert len(_NUMBER.split()) == 12
        alex, sam = [_all_text(person) for person in screen.query(".vkc_person")]
        assert "Alex Example · is no longer a member · 2 items" in alex
        assert f"This computer has seen this identity before.\nSafety number: {_NUMBER}" in alex
        assert "07" * 32 not in alex
        assert "web-1 deploy · SSH key" in alex and "database password · named secret" in alex
        assert "Sam Example · is a viewer now · 1 item" in sam
        assert "has never seen this identity" in sam and "under another identity" in sam
        assert "emergency login · emergency key" in sam
        labels = [str(box.label) for box in screen.query(Checkbox)]
        assert labels == ["Keep these 2 items of Alex Example", "Keep this item of Sam Example"]
        assert "people who can't write to this vault any more" in _text(screen, "#vkc_step")
        assert not screen.query("#vkc_warning") and not screen.query_one("#vkc_notice").display
        await asked.pilot.press("escape")
        await asked.answer()


async def test_two_steps_and_what_the_button_says() -> None:
    async with _open() as asked:
        first = await asked.ask(drawn.OWN)
        step = _text(first, "#vkc_step")
        assert step.startswith("Step 1 of 2 · ") and "can't write" not in step
        assert "You, with an earlier vault identity · 1 item" in _all_text(first)
        assert str(first.query_one(Checkbox).label) == "Keep this item of yours"
        assert "Continue" in str(_go(first).label)
        await asked.pilot.press("escape")
        await asked.answer()

        second = await asked.ask(drawn.REPORTED, seen=[first])
        assert _text(second, "#vkc_step").startswith("Step 2 of 2 · 1 item of an identity that was reported")
        assert "Change the vault key" in str(_go(second).label)
        assert second.query_one("#vkc_warning").border_title == "Reported as compromised"
        warning = _text(second, "#vkc_warning_text")
        assert "Alex Example's identity was reported as compromised." in warning
        assert not second.query("#vkc_leave_out")
        assert str(second.query_one(Checkbox).label) == "Keep this item of Alex Example anyway"
        await asked.pilot.press("escape")
        await asked.answer()


async def test_a_report_is_only_claimed_of_a_marked_author() -> None:
    entry = drawn.item(1, compromised=None, standing="member")
    question = replace(drawn.REPORTED, items=(entry,))
    async with _open() as asked:
        screen = await asked.ask(question)
        assert "Step" not in _text(screen, "#vkc_step")
        assert "reported as compromised" not in _all_text(screen)
        assert not screen.query_one("#vkc_warning").border_title
        assert str(screen.query_one(Checkbox).label) == "Keep this item of Alex Example"
        await asked.pilot.press("escape")
        await asked.answer()


@pytest.mark.parametrize("count, words, box", [
    (1, ["may have written this item with", "Not sure it is what it should be? Don't keep it: delete it"],
     "Keep this item of Alex Example anyway"),
    (2, ["may have written these items with", "Not sure they are what they should be? Don't keep them: delete them"],
     "Keep these 2 items of Alex Example anyway"),
])
async def test_the_report_counts_one_item_as_one(count, words, box) -> None:
    entries = tuple(drawn.item(number, compromised=True, standing="member") for number in range(count))
    async with _open() as asked:
        screen = await asked.ask(replace(drawn.REPORTED, items=entries))
        warning = _text(screen, "#vkc_warning_text")
        assert all(part in warning for part in words)
        assert str(screen.query_one(Checkbox).label) == box
        await asked.pilot.press("escape")
        await asked.answer()


def _is_bold(dialog, selector: str) -> bool:
    static = dialog.query_one(selector, Static)
    drawn_text = [part for line in range(static.region.height) for part in static.render_line(line) if part.text.strip()]
    assert drawn_text
    return any(part.style.bold for part in drawn_text)


@pytest.mark.parametrize("question, returned", [
    (drawn.returned(), True), (drawn.returned("removed_listed"), True), (drawn.recovery(), False),
    (drawn.LEFT_OUT, False),
], ids=["returned", "removed_listed", "recovery", "left_out"])
async def test_not_now_is_said_plain(question, returned) -> None:
    async with _open() as asked:
        dialog = await asked.ask(question, returned=returned)
        assert not _is_bold(dialog, "#vault_question_prompt")
        await asked.pilot.press("escape")
        await asked.answer()


async def test_a_question_in_the_prompt_stays_bold() -> None:
    async with _open() as asked:
        dialog = await asked.ask(drawn.recovery("record_changed", type_to_keep=True))
        assert _is_bold(dialog, "#vault_question_prompt")
        await asked.pilot.press("escape")
        await asked.answer()


@pytest.mark.parametrize("question", [drawn.TWO_PEOPLE, drawn.recovery(), drawn.LEFT_OUT])
async def test_a_question_asked_again_says_so(question) -> None:
    async with _open() as asked:
        first = await asked.ask(question)
        assert "The vault changed while you were answering" not in _all_text(first)
        await asked.pilot.press("escape")
        await asked.answer()
        second = await asked.ask(question, seen=[first])
        assert "The vault changed while you were answering" in _all_text(second)
        await asked.pilot.press("escape")
        await asked.answer()


# --- returned and recovery keys ----------------------------------------------

@pytest.mark.parametrize("question, heading, said, unsaid", [
    (drawn.returned(), "A recovery key is listed again. Is it yours?",
     ["“office safe” (6f1c1a52) was missing from “Platform”", "Yes, keep it: it stays"], ["Only say yes"]),
    (drawn.returned(owner=False), "A recovery key is listed again. Is it yours?",
     ["Only say yes if the vault's owner told you two things"], ["Yes, keep it: it stays"]),
    (drawn.returned(label=""), "A recovery key is listed again. Is it yours?",
     ["A recovery key without a readable label (6f1c1a52)"], ["“”"]),
    (drawn.returned("removal_refused"), "You wanted this recovery key removed, and the service refused",
     ["“office safe” (6f1c1a52) of “Platform” is still listed", "Give it the new vault key only if"], []),
    (drawn.returned("removed_listed", confirmed="2026-05-04"), "A removed recovery key is listed again",
     ["The service confirmed on 2026-05-04", "Give it the new vault key only if"], ["You kept it"]),
    (drawn.returned("removed_listed"), "A removed recovery key is listed again",
     ["This computer noted “office safe” (6f1c1a52) as removed"], ["The service confirmed"]),
    (drawn.returned("kept_and_back", kept="2026-06-01"), "A removed recovery key is listed again",
     ["You kept it on 2026-06-01."], []),
    (drawn.returned("removal_refused", label=""), "You wanted this recovery key removed, and the service refused",
     ["The service's own sentence about the key.", "Give it the new vault key only if"], ["“”"]),
])
async def test_a_returned_key_is_told_by_its_kind(question, heading, said, unsaid) -> None:
    async with _open() as asked:
        dialog = await asked.ask(question, returned=True)
        assert type(dialog) is VaultReturnedKeyModal
        assert _text(dialog, "#vault_question_heading") == heading
        lines = _text(dialog, "#vault_question_lines")
        assert all(part in lines for part in said) and not any(part in lines for part in unsaid)
        assert _text(dialog, "#vault_question_prompt").startswith("Not now: nothing changes")
        assert not dialog.query("#vault_question_remove")
        assert await asked.pilot.click("#vault_question_yes")
        assert await asked.answer() is True


@pytest.mark.parametrize("problem, words", [
    (None, "Nothing shows that it was given the current vault key."),
    ("grant_proof_invalid", "The note of who gave it access is wrong."),
    ("recovery_record_invalid", "Its record cannot be checked."),
    ("record_changed", "It is listed with other keys than the ones this computer checked before."),
    ("owner_unknown", "No identity of the owner known here signed it."),
    ("listed_again", "This computer noted it as removed or gone, and the service lists it again."),
])
async def test_a_recovery_key_question_says_what_is_wrong(problem, words) -> None:
    async with _open() as asked:
        dialog = await asked.ask(drawn.recovery(problem))
        assert _text(dialog, "#vault_question_heading") == "What happens to this recovery key?"
        assert _text(dialog, "#vault_question_lines").startswith(
            f"Vault recovery key “office safe” (6f1c1a52).\n{words}")
        await asked.pilot.press("escape")
        assert await asked.answer() is None


async def test_a_recovery_key_nobody_saw_and_a_sentence_the_screen_does_not_know() -> None:
    question = drawn.recovery(known=None, label=None, said="Something only the service can say.", may_remove=False)
    async with _open() as asked:
        dialog = await asked.ask(question)
        assert _text(dialog, "#vault_question_lines") == (
            "Vault recovery key without a checked label (6f1c1a52).\n"
            "This computer has never seen this recovery key.\n"
            "Something only the service can say.")
        assert _text(dialog, "#vault_question_prompt") == "You can't answer this here."
        assert not dialog.query("#vault_question_remove")
        assert _text(dialog, "#vault_question_owner") == "Only the vault's owner can remove it."
        await asked.pilot.press("escape")
        await asked.answer()


async def test_a_typed_recovery_key_question_asks_for_the_paper() -> None:
    async with _open((100, 30)) as asked:
        dialog = await asked.ask(drawn.recovery("record_changed", type_to_keep=True, thrown_away=True))
        lines = _text(dialog, "#vault_question_lines")
        assert "You were told to throw its paper away." in lines and "Type its printed key" not in lines
        assert lines.endswith(f"{_KEEP}\n{_REMOVE}\n{_NOT_NOW}")
        assert _text(dialog, "#vault_question_prompt") == "To keep it, type its printed key."
        assert dialog.query_one("#vault_question_yes", Button).disabled
        assert await asked.pilot.click("#vault_question_remove")
        assert await asked.answer() is False
        assert asked.questions.removing


# --- who gets no key ---------------------------------------------------------

async def test_who_gets_no_key_is_listed_by_what_they_lose() -> None:
    async with _open() as asked:
        dialog = await asked.ask(drawn.LEFT_OUT)
        lines = _text(dialog, "#vault_question_lines")
        order = [
            "Nobody but you gets the new key",
            "They can open the vault now and can't afterwards:",
            "Alex Example <alex@example.com>: waits for your approval",
            "Sam Example <sam@example.com>: the service lists another vault identity",
            "They were waiting for access and still get none:",
            "Kim Example <kim@example.com>: can't be given a key as they are listed",
            "They get no access until they update Servonaut:",
            "Lee Example: update Servonaut to get access.",
            "2 more holders of the current key are not in the member list.",
        ]
        places = [lines.index(part) for part in order]
        assert places == sorted(places)
        assert str(dialog.query_one("#vault_question_yes", Button).label) == "Change the vault key"
        assert lines.endswith("Change the vault key: the people named here get no new key.")
        assert _text(dialog, "#vault_question_prompt") == _NOT_NOW
        await wait_until(lambda: not dialog.query_one("#vault_question_yes", Button).disabled)
        assert await asked.pilot.click("#vault_question_yes")
        assert await asked.answer() is True


_MANY = replace(drawn.LEFT_OUT, left_out=tuple(
    LeftOut(f"Person {number} <person{number}@example.com>", True, "waits_for_approval") for number in range(60)))


@pytest.mark.parametrize("size", _SIZES)
async def test_the_key_change_without_people_waits_until_all_of_them_were_on_screen(size) -> None:
    async with _open(size) as asked:
        dialog = await asked.ask(_MANY)
        yes, body = dialog.query_one("#vault_question_yes", Button), dialog.query_one(DialogBody)
        assert yes.disabled and body.max_scroll_y > body.scrollable_content_region.height
        assert _text(dialog, "#vault_question_hint") == _READ_FIRST
        assert dialog.query_one("#vault_question_hint").display
        await asked.pilot.press("end")
        await wait_until(lambda: body.scroll_y == body.max_scroll_y)
        await asked.pilot.pause()
        assert yes.disabled
        await asked.pilot.press("home")
        await wait_until(lambda: body.scroll_y == 0)
        while body.scroll_y < body.max_scroll_y:
            before = body.scroll_y
            await asked.pilot.press("pagedown")
            await wait_until(lambda: body.scroll_y > before)
        await wait_until(lambda: not yes.disabled)
        assert _text(dialog, "#vault_question_hint") == ""
        assert await asked.pilot.click("#vault_question_yes")
        assert await asked.answer() is True


async def test_the_yes_is_off_until_the_list_was_looked_at(monkeypatch: pytest.MonkeyPatch) -> None:
    """A click that lands before the first look must find nothing to press."""
    monkeypatch.setattr(VaultLeftOutModal, "_looked", lambda self: None)
    async with _open() as asked:
        dialog = await asked.ask(drawn.LEFT_OUT)
        assert dialog.query_one("#vault_question_yes", Button).disabled
        await asked.pilot.press("escape")
        await asked.answer()


async def test_a_short_list_of_people_needs_no_scrolling() -> None:
    async with _open() as asked:
        dialog = await asked.ask(drawn.LEFT_OUT)
        await wait_until(lambda: not dialog.query_one("#vault_question_yes", Button).disabled)
        assert not dialog.query_one("#vault_question_hint").display
        await asked.pilot.press("escape")
        assert await asked.answer() is False


@pytest.mark.parametrize("size", _SIZES)
@pytest.mark.parametrize("question, returned", [
    (drawn.returned(), True), (drawn.recovery(), False), (drawn.LEFT_OUT, False), (_MANY, False),
], ids=["returned", "recovery", "left_out", "long"])
async def test_a_dialog_is_as_high_as_its_text(question, returned, size) -> None:
    async with _open(size) as asked:
        dialog = await asked.ask(question, returned=returned)
        body, frame = dialog.query_one(DialogBody), dialog.query_one("#vault_question_modal")
        last = body.query(Static).last()
        if body.max_scroll_y == 0:  # no block of empty rows under the text
            assert 0 <= body.content_region.bottom - last.region.bottom <= 1
        else:
            assert frame.region.height >= size[1] * 0.7
        assert frame.region.bottom <= size[1]
        await asked.pilot.press("escape")
        await asked.answer()


@pytest.mark.parametrize("question, offered, unsaid", [
    (drawn.recovery(None), [_KEEP, _REMOVE], []),
    (drawn.recovery("owner_unknown"), [_REMOVE], [_KEEP]),
    (drawn.recovery(None, may_remove=False), [_KEEP], [_REMOVE]),
])
async def test_a_recovery_key_question_says_what_each_button_does(question, offered, unsaid) -> None:
    async with _open() as asked:
        dialog = await asked.ask(question)
        lines = _text(dialog, "#vault_question_lines")
        assert all(sentence in lines for sentence in offered)
        assert not any(sentence in lines for sentence in unsaid)
        assert _text(dialog, "#vault_question_prompt") == _NOT_NOW
        await asked.pilot.press("escape")
        await asked.answer()


@pytest.mark.parametrize("question, hinted", [
    (drawn.returned(), True), (drawn.returned(label=""), True), (drawn.returned(owner=False), False),
    (drawn.returned("removal_refused"), False), (drawn.returned("removed_listed"), False),
])
async def test_only_the_owner_is_told_where_to_remove_a_key_that_is_not_theirs(question, hinted) -> None:
    async with _open() as asked:
        dialog = await asked.ask(question, returned=True)
        assert (_UNKNOWN_KEY in _text(dialog, "#vault_question_lines")) is hinted
        await asked.pilot.press("escape")
        await asked.answer()


@pytest.mark.parametrize("question, kept", [
    (drawn.returned("removed_listed"), True), (drawn.returned("removed_listed", owner=False), False),
])
async def test_the_owner_of_a_removed_key_is_told_what_a_yes_does(question, kept) -> None:
    async with _open() as asked:
        dialog = await asked.ask(question, returned=True)
        assert ("Yes, keep it: it stays" in _text(dialog, "#vault_question_lines")) is kept
        await asked.pilot.press("escape")
        await asked.answer()


# --- demo mode ---------------------------------------------------------------

class _Redactor:
    def scrub_stream(self, text: str) -> str:
        for name, stand_in in (("Platform", "vault-1"), ("office safe", "key-1"), ("Example", "Person")):
            text = text.replace(name, stand_in)
        return text

    def redact_name(self, name: str) -> str:
        return "somebody"


@pytest.mark.parametrize("question, returned, private", [
    (drawn.TWO_PEOPLE, False, ["Platform", "Alex", "Sam", "web-1", "database password", _NUMBER]),
    (drawn.returned(), True, ["Platform", "office safe", "6f1c1a52"]),
    (drawn.recovery(), False, ["office safe", "6f1c1a52"]),
    (drawn.LEFT_OUT, False, ["Alex", "Sam", "Kim", "Lee Example"]),
])
async def test_turning_demo_mode_on_redraws_an_open_question(question, returned, private) -> None:
    async with _open(demo_redactor=_Redactor()) as asked:
        dialog = await asked.ask(question, returned=returned)

        def shown() -> str:
            return _all_text(dialog) + "".join(str(box.label) for box in dialog.query(Checkbox))

        assert all(value in shown() for value in private)
        asked.app.demo_mode = True
        dialog.refresh_after_demo_toggle()
        await asked.pilot.pause()
        assert not [value for value in private if value in shown()]
        await asked.pilot.press("escape")
        await asked.answer()


async def test_demo_mode_redraws_the_account_line_of_the_items_screen() -> None:
    async with _open(demo_redactor=_Redactor()) as asked:
        asked.app.auth_service = SimpleNamespace(
            account_email="alex@Example.com", has_feature=lambda *_args: False, is_authenticated=True)
        screen = await asked.ask(drawn.TWO_PEOPLE)
        assert _text(screen, "#vkc_account") == "Signed in as alex@Example.com"
        asked.app.demo_mode = True
        screen.refresh_after_demo_toggle()
        assert _text(screen, "#vkc_account") == "Signed in as alex@Person.com"  # leak-guard:allow, a stand-in
        await asked.pilot.press("escape")
        await asked.answer()


# --- after the answers -------------------------------------------------------

_NOT_GIVEN = VaultRotationBlockedError(
    "The vault key was not changed: Vault recovery key \"safe\" (6f1c1a52). Nothing was decided about it.")


async def test_three_wrong_typed_keys_end_with_a_next_step() -> None:
    service = _Asking(refusal=_NOT_GIVEN)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)):
        screen, _ = await _change(app, service)
        await _done(app, screen)
        await wait_until(lambda: "Three tries didn't give" in _text(screen, "#vault_status"))
        await wait_until(lambda: "Next: Change vault key" in _text(screen, "#vault_next_step"))
