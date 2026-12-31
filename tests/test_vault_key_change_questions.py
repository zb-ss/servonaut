"""The questions of a vault key change on the screen: shown before they are answered, "not now" otherwise."""

from __future__ import annotations

import asyncio

import pytest
from textual.screen import Screen
from textual.widgets import Button, Input, Static

from servonaut.services.redaction_service import RedactionService
from servonaut.screens._vault_questions import VaultQuestionModal, VaultQuestions
from servonaut.services.vault.key_change_questions import KeyChangeQuestion
from servonaut.services.vault.chain import VaultRefused
from servonaut.services.vault.change_record import KeyChange
from servonaut.services.vault.errors import key_change_of
from servonaut.services.vault.removed_keys import ReturnedKey
from servonaut.services.vault.team_vault_client import (
    VaultChangedMeanwhileError,
    VaultKeyChangeSuperseded,
    VaultKeyChangeUnknown,
    VaultRotationBlockedError,
)
from tests.test_vault_newer_switch_off import _SwitchedService
from tests.test_vault_recovery_keys_screen import _answer_lost
from tests.test_vault_workspace_views import _ready
from tests.test_vault_screen import _StyledVaultHost
from tests._async_bounds import wait_for_layout, wait_until

pytestmark = [pytest.mark.usefixtures("navigation_open"), pytest.mark.asyncio]

_SIZES = [(160, 50), (100, 30)]
_ESCROW = "0123456789abcdef0123456789abcdef"
_PLAIN = KeyChangeQuestion(("These items are kept only if you say so:", '    "deploy"'), "Keep them?", kind="items")
_RECOVERY = KeyChangeQuestion(
    ("Vault recovery key (abcd1234).", "Its record cannot be checked."), "Keep it or remove it?",
    removes_on_no=True, kind="recovery_key")
_TYPED = KeyChangeQuestion(
    ("Vault recovery key (abcd1234).", "Type its printed key to keep it."), "Printed key, r to remove:",
    removes_on_no=True, type_to_keep=True, kind="recovery_key")
_GIVER = KeyChangeQuestion(("Who gave the key.", "Safety number: 1111 2222 3333 4444"), "Go on?", kind="giver")
_UNKNOWN = KeyChangeQuestion(("Something new.", "A second line."), "Go on?", kind="something_new")
_RETURNED = ReturnedKey(
    ("A recovery key is listed again.",), "Keep it after all?", "back", _ESCROW, "safe", "", "", True)


class _Asking(_SwitchedService):
    """A key change that asks, and stops as the real one does when an answer is not a yes."""

    def __init__(self, *questions, returned=(), refusal=None) -> None:
        super().__init__(on=True)
        self.questions, self.listed_again, self.refusal = questions, returned, refusal
        self.answers: list = []

    async def rotate(self, *, vault_id, ask, recovery_key):
        for question in self.listed_again:
            self.answers.append(await recovery_key(question))
            if self.answers[-1] is not True:
                raise VaultRotationBlockedError("The vault key was not changed.")
        for question in self.questions:
            self.answers.append(await ask(question))
            if self.answers[-1] in (None, False) and not (question.removes_on_no and self.answers[-1] is False):
                raise VaultRotationBlockedError("The vault key was not changed. Run it in a terminal.")
        if self.refusal is not None:
            raise self.refusal
        return {"current_version": 3, "grants_created": 1, "vault": {"kind": "team", "name": "Deploy keys"}}


def _text(screen, selector: str) -> str:
    return str(screen.query_one(selector, Static).render())


async def _change(app, service):
    screen = await _ready(app)
    worker = screen.run_worker(screen._rotate(str(screen._vaults[0]["vault_id"])), group="vault", exclusive=True)
    return screen, worker


async def _asked(app, seen=()) -> VaultQuestionModal:
    await wait_until(lambda: isinstance(app.screen, VaultQuestionModal) and app.screen not in seen
                     and app.screen.focused is not None)
    dialog = app.screen
    await wait_for_layout(dialog)  # its buttons move on a later tick, and a click would miss them
    return dialog


async def _done(app, screen) -> None:
    await wait_until(lambda: app.screen is screen and not screen._busy_work)


@pytest.mark.parametrize("question, not_now", [
    (_PLAIN, False), (_RECOVERY, None), (_TYPED, None), (_GIVER, False), (_UNKNOWN, False),
])
@pytest.mark.parametrize("leave", ["escape", "enter", "button"])
async def test_leaving_a_question_answers_not_now(question, not_now, leave) -> None:
    service = _Asking(question)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen, _ = await _change(app, service)
        dialog = await _asked(app)
        assert dialog.focused.id == "vault_question_later"
        if leave == "button":
            await pilot.click("#vault_question_later")
        else:
            await pilot.press(leave)
        await _done(app, screen)
        assert service.answers == [not_now]
        assert _text(screen, "#vault_status").startswith("Nothing was decided, so the vault key of")
        await wait_until(lambda: "Next: Change vault key" in _text(screen, "#vault_next_step"))
        await wait_until(lambda: getattr(screen.focused, "id", None) == "vault_rotate")


@pytest.mark.parametrize("question", [_PLAIN, _GIVER, _UNKNOWN])
async def test_every_line_is_shown_before_a_yes(question) -> None:
    service = _Asking(question)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen, _ = await _change(app, service)
        dialog = await _asked(app)
        assert service.answers == []
        assert _text(dialog, "#vault_question_lines") == "\n".join(question.lines)
        assert _text(dialog, "#vault_question_prompt") == question.prompt
        assert screen._busy_work[-1].message == "Waiting for your answer…"
        await pilot.click("#vault_question_yes")
        await _done(app, screen)
        assert service.answers == [True]
        assert "Nothing was decided" not in _text(screen, "#vault_status")


async def test_removing_a_recovery_key_never_claims_that_nothing_was_sent() -> None:
    service = _Asking(_RECOVERY, refusal=VaultRotationBlockedError("The key was already removed."))
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen, _ = await _change(app, service)
        dialog = await _asked(app)
        assert str(dialog.query_one("#vault_question_yes", Button).label) == "Keep it"
        await pilot.click("#vault_question_remove")
        await _done(app, screen)
        assert service.answers == [False]
        said = _text(screen, "#vault_status")
        assert "already removed" in said and "Nothing was sent" not in said


async def test_a_person_who_may_not_remove_gets_no_remove_button() -> None:
    question = KeyChangeQuestion(("A key.",), "Keep it?", removes_on_no=True, may_remove=False, kind="recovery_key")
    service = _Asking(question)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen, _ = await _change(app, service)
        dialog = await _asked(app)
        assert not dialog.query("#vault_question_remove")
        assert _text(dialog, "#vault_question_owner") == "Only the vault's owner can remove it."
        await pilot.press("escape")
        await _done(app, screen)


async def test_keeping_by_typing_needs_the_typed_key_and_a_press() -> None:
    service = _Asking(_TYPED)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen, _ = await _change(app, service)
        dialog = await _asked(app)
        keep = dialog.query_one("#vault_question_yes", Button)
        assert keep.disabled
        assert _text(dialog, "#vault_question_prompt") == "To keep it, type its printed key."
        assert "r to remove" not in _text(dialog, "#vault_question_lines")
        field = dialog.query_one("#vault_question_typed", Input)
        field.value = "   "
        await pilot.pause()
        assert keep.disabled
        field.value = "SVTR2-ABCD"
        field.focus()
        await pilot.press("enter")
        assert dialog.focused is keep and service.answers == []
        await pilot.press("enter")
        await _done(app, screen)
        assert service.answers == ["SVTR2-ABCD"]


@pytest.mark.parametrize("press, answer", [("#vault_question_yes", True), ("#vault_question_later", False)])
async def test_a_key_listed_again_is_asked_about(press, answer) -> None:
    service = _Asking(returned=(_RETURNED,))
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen, _ = await _change(app, service)
        dialog = await _asked(app)
        assert "“safe”" in _text(dialog, "#vault_question_lines")
        assert not dialog.query("#vault_question_remove")
        assert await pilot.click(press)
        await _done(app, screen)
        assert service.answers == [answer]


@pytest.mark.parametrize("way", ["pop", "switch"])
async def test_a_dialog_closed_by_something_else_answers_not_now(way) -> None:
    service = _Asking(_PLAIN)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)):
        screen, _ = await _change(app, service)
        await _asked(app)
        if way == "pop":
            app.pop_screen()
        else:
            app.switch_screen(Screen())
        await wait_until(lambda: service.answers == [False])


@pytest.mark.parametrize("covered", [False, True])
async def test_a_cancelled_worker_answers_nothing_and_leaves_no_dialog(covered) -> None:
    service = _Asking(_PLAIN)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen, worker = await _change(app, service)
        dialog = await _asked(app)
        if covered:
            await app.push_screen(Screen())
        worker.cancel()
        await wait_until(lambda: not screen._busy_work)
        if covered:
            app.pop_screen()
        await wait_until(lambda: app.screen is screen and dialog not in app.screen_stack)
        assert service.answers == []


async def test_closing_the_app_never_answers_yes() -> None:
    service = _Asking(_PLAIN)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)):
        await _change(app, service)
        await _asked(app)
        app.exit()
    assert service.answers in ([], [False])


async def test_a_second_question_while_one_is_open_is_not_now() -> None:
    app = _StyledVaultHost(_Asking())
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _ready(app)
        first, second = (VaultQuestions(app, vault_name="v", show=screen.scrub_text) for _ in range(2))
        worker = screen.run_worker(first.ask(_PLAIN))
        dialog = await _asked(app)
        assert await asyncio.wait_for(second.ask(_RECOVERY), 5) is None
        assert second.declined and app.screen is dialog
        await pilot.click("#vault_question_yes")
        await worker.wait()
        assert worker.result is True and not first.declined


async def test_the_same_question_again_says_that_the_vault_changed() -> None:
    other = KeyChangeQuestion(("Another set.",), "Keep them?", kind="reported_items")
    service = _Asking(_PLAIN, other, _PLAIN)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen, _ = await _change(app, service)
        seen: list = []
        for again in (False, False, True):
            dialog = await _asked(app, seen)
            seen.append(dialog)
            assert bool(dialog.query("#vault_question_notice")) is again
            await pilot.click("#vault_question_yes")
        await _done(app, screen)


async def test_a_vault_that_changed_twice_is_said_as_that() -> None:
    service = _Asking(_PLAIN, refusal=VaultChangedMeanwhileError())
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen, _ = await _change(app, service)
        await _asked(app)
        await pilot.click("#vault_question_yes")
        await _done(app, screen)
        said = _text(screen, "#vault_status")
        assert "the vault changed while this ran, twice. Choose Change vault key to try again." in said
        assert "Nothing was sent" not in said
        await wait_until(lambda: "Next: Change vault key" in _text(screen, "#vault_next_step"))


async def test_another_failure_shows_the_reason() -> None:
    service = _Asking(refusal=VaultRotationBlockedError("A member cannot be approved as listed."))
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)):
        screen, _ = await _change(app, service)
        await wait_until(lambda: "cannot be approved" in _text(screen, "#vault_status"))
        assert "not changed" in _text(screen, "#vault_status")


async def test_process_grants_asks_through_the_same_dialog() -> None:
    class Granting(_Asking):
        async def process_grants(self, *, vault_id, approval, key_change):
            self.answers.append(await key_change(_PLAIN))
            return []

    service = Granting()
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _ready(app)
        screen.action_grants()
        dialog = await _asked(app)
        name = screen._vaults[0]["name"]
        assert _text(dialog, "#vault_question_heading") == f"“{name}”: your answer is needed"
        await pilot.press("escape")
        await _done(app, screen)
        assert service.answers == [False]


@pytest.mark.parametrize("size", _SIZES)
async def test_the_question_and_not_now_stay_in_view(size) -> None:
    long = KeyChangeQuestion(
        tuple(f"  A named secret written by {'Somebody With A Very Long Name ' * 3}({n})" for n in range(40)),
        "Keep them in the vault and give it to everybody who is listed here?", removes_on_no=True, kind="items")
    service = _Asking()
    app = _StyledVaultHost(service)
    async with app.run_test(size=size) as pilot:
        screen = await _ready(app)
        questions = VaultQuestions(app, vault_name="Platform team deploy keys " * 4, show=screen.scrub_text)
        screen.run_worker(questions.ask(long))
        dialog = await _asked(app)
        await pilot.pause()
        for selector in ("#vault_question_prompt", "#vault_question_later", "#vault_question_yes",
                         "#vault_question_remove"):
            widget = dialog.query_one(selector)
            assert widget.region.height > 0, selector
            assert dialog.find_widget(widget).visible_region == widget.region, selector
        assert dialog.query_one(".dialog-body").region.height >= 3
        await pilot.press("escape")


async def test_turning_demo_mode_on_hides_the_name_in_an_open_question() -> None:
    class Redactor:
        def scrub_stream(self, text: str) -> str:
            return text.replace("Night shift", "vault-1")

    app = _StyledVaultHost(_Asking())
    app.demo_mode = False
    app.redaction_service = Redactor()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _ready(app)
        question = KeyChangeQuestion(("Night shift has two owners.",), "Change Night shift?", kind="items")
        worker = screen.run_worker(VaultQuestions(app, vault_name="Night shift", show=screen.scrub_text).ask(question))
        dialog = await _asked(app)
        parts = ("#vault_question_heading", "#vault_question_lines", "#vault_question_prompt")
        assert all("Night shift" in _text(dialog, part) for part in parts)

        app.demo_mode = True
        dialog.refresh_after_demo_toggle()

        assert all("vault-1" in _text(dialog, part) and "Night" not in _text(dialog, part) for part in parts)
        await pilot.press("escape")
        await worker.wait()


async def test_demo_mode_shows_no_fingerprint() -> None:
    question = KeyChangeQuestion(
        (f"identity {_ESCROW}, never seen", "Safety number: 1111 2222 3333 4444"), "Go on?", kind="giver")
    service = _Asking(question)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        app.redaction_service = RedactionService()
        app.demo_mode = True
        screen, _ = await _change(app, service)
        dialog = await _asked(app)
        shown = _text(dialog, "#vault_question_lines")
        assert _ESCROW not in shown and "1111" not in shown and "(hidden)" in shown
        await pilot.press("escape")
        await _done(app, screen)


async def test_a_yes_is_not_lost_while_the_asking_screen_is_busy() -> None:
    service = _Asking(_PLAIN)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen, _ = await _change(app, service)
        dialog = await _asked(app)
        release = asyncio.Event()

        async def held() -> None:
            await release.wait()

        screen.call_next(held)
        try:
            dialog.query_one("#vault_question_yes", Button).press()
            await wait_until(lambda: dialog not in app.screen_stack)
            await wait_until(lambda: bool(service.answers))
        finally:
            release.set()
        assert service.answers == [True]
        await _done(app, screen)


async def test_a_given_up_dialog_under_another_screen_does_not_answer_the_next_question() -> None:
    app = _StyledVaultHost(_Asking())
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _ready(app)
        first, second = (VaultQuestions(app, vault_name="v", show=screen.scrub_text) for _ in range(2))
        given_up = screen.run_worker(first.ask(_PLAIN))
        old = await _asked(app)
        await app.push_screen(Screen())
        given_up.cancel()
        await wait_until(lambda: old.abandoned)
        worker = screen.run_worker(second.ask(_PLAIN))
        dialog = await _asked(app, [old])
        await pilot.click("#vault_question_yes")
        await worker.wait()
        assert worker.result is True
        app.pop_screen()
        await wait_until(lambda: old not in app.screen_stack)


async def test_a_wrongly_typed_key_is_said_as_that() -> None:
    again = KeyChangeQuestion(
        (*_TYPED.lines, "That is not the printed key of this recovery key."), _TYPED.prompt,
        removes_on_no=True, type_to_keep=True, kind="recovery_key")
    service = _Asking(_TYPED, again)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen, _ = await _change(app, service)
        dialog = await _asked(app)
        dialog.query_one("#vault_question_typed", Input).value = "SVTR2-WRONG"
        await pilot.pause()
        dialog.query_one("#vault_question_yes", Button).press()
        second = await _asked(app, [dialog])
        assert _text(second, "#vault_question_notice") == "That isn't the printed key of this recovery key."
        assert _text(second, "#vault_question_lines") == _TYPED.lines[0]
        await pilot.press("escape")
        await _done(app, screen)


def _after_removal(cause: Exception) -> VaultRotationBlockedError:
    """What the service raises when something stops the change after a key was removed."""
    stopped = VaultRotationBlockedError(f"{cause}. A recovery key was already removed, change the vault key.")
    stopped.__cause__ = cause
    return stopped


_UNKNOWN_OUTCOME = VaultKeyChangeUnknown("It is not known yet whether it went through.")


@pytest.mark.parametrize("refusal, next_step", [
    (_UNKNOWN_OUTCOME, "Next: Refresh"),
    (_after_removal(_UNKNOWN_OUTCOME), "Next: Refresh"),
    (VaultKeyChangeSuperseded("The key was changed by somebody else meanwhile."), ""),
    (_answer_lost(), "Next: Refresh"),
    (_after_removal(_answer_lost()), "Next: Refresh"),
    (_after_removal(VaultKeyChangeSuperseded("The key was changed by somebody else")), "Next: Change vault key"),
    (_after_removal(VaultRefused("malformed")), "Next: Change vault key"),
    (VaultRotationBlockedError("The vault key was not changed: an approval is missing."), ""),
])
async def test_what_became_of_the_key_and_what_comes_next(refusal, next_step) -> None:
    service = _Asking(refusal=refusal)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen, _ = await _change(app, service)
        unknown = key_change_of(refusal) is KeyChange.SENT
        await wait_until(lambda: ("is not known" if unknown else str(refusal)[:30]) in _text(screen, "#vault_status"))
        await pilot.pause()
        await pilot.pause()
        said = _text(screen, "#vault_status")
        if isinstance(refusal, (VaultKeyChangeUnknown, VaultKeyChangeSuperseded)):
            assert said == str(refusal)
        elif unknown:
            assert said.startswith("It is not known whether the vault key was changed (")
        elif refusal.__cause__ is None:
            assert said == str(refusal)  # it says "not changed" itself, so nothing is put in front
        else:
            assert "not changed" in said or str(refusal) in said
        step = _text(screen, "#vault_next_step")
        assert (next_step in step) if next_step else ("Change vault key" not in step and "Refresh" not in step)


async def test_the_reason_of_a_change_that_failed_twice_is_shown() -> None:
    service = _Asking(refusal=VaultChangedMeanwhileError("Vault item k-1 differed between two reads."))
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)):
        screen, _ = await _change(app, service)
        await wait_until(lambda: "twice. Vault item k-1 differed" in _text(screen, "#vault_status"))
