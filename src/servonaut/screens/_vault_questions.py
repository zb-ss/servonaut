"""How a worker of the Vault screen asks the person what a service call needs to know."""
from __future__ import annotations

import asyncio
import re
from collections.abc import Callable
from typing import Any, Optional

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical
from textual.screen import ModalScreen
from textual.widgets import Button, Footer, Input, Static

from servonaut.i18n import tr
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.screens._close_when_shown import CloseWhenShownMixin
from servonaut.utils.markup import literal
from servonaut.widgets.action_button import action_label
from servonaut.widgets.dialogs import (
    DIALOG_VERTICAL_BREAKPOINTS,
    DialogActions,
    DialogBody,
    DialogFrame,
    DialogNotificationSpace,
)
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.secret_input import SecretInput

# A run of hex this long is a fingerprint or an id; demo mode shows none of it.
_HEX = re.compile(r"\b[0-9a-fA-F]{8,}\b|\b[0-9a-fA-F]{4}(?:[ -][0-9a-fA-F]{4}){3,}\b")
_SAFETY_NUMBER = "Safety number:"  # not-ui: matches a service line
# The service's lines about typing a key: the screen says both in its own words.
_TYPE_IT = "Type its printed key to keep it."  # not-ui: matches a service line
_NOT_THAT_KEY = "That is not the printed key of this recovery key."  # not-ui: matches a service line


class VaultQuestionModal(ButtonKeysMixin, CloseWhenShownMixin, ModalScreen[Any]):
    """One question of a service in its own sentences; "Not now" unless the person says otherwise.

    Dismisses with ``"yes"``, ``"remove"``, the typed printed key, or ``None``.
    """

    DEFAULT_CLASSES = "dialog-screen"
    # The harmless button from the first moment, also where there is a field.
    AUTO_FOCUS = "#vault_question_later"
    VERTICAL_BREAKPOINTS = DIALOG_VERTICAL_BREAKPOINTS
    DEFAULT_CSS = """
    #vault_question_modal > .dialog-heading { max-height: 3; }
    #vault_question_notice { color: $warning; margin-bottom: 1; }
    #vault_question_prompt { text-style: bold; }
    /* A shorter terminal drops the heading's margin; there is still room for the empty row. */
    VaultQuestionModal.-dialog-tight #vault_question_modal > .dialog-body { padding-top: 1; }
    """
    # Escape is "Not now". A yes has no key: questions follow each other and a
    # repeated key must not answer one that was not read.
    BINDINGS = [Binding("escape", "press_button('vault_question_later')", tr("Not now"), show=False)]

    def __init__(
        self, question: Any, *, heading: Callable[[], str], show: Callable[[object], str], asked_again: bool = False,
        wrong_key: str = "", closed: Optional[Callable[[Any], None]] = None,
    ) -> None:
        super().__init__()
        self._question = question
        self._heading = heading
        self._show = show
        self._asked_again = asked_again
        #: Why the key typed last was not taken.
        self._wrong_key = wrong_key
        self._on_closed = closed
        #: Set when the work that asked is gone: the dialog closes as soon as it is on top.
        self.abandoned = False

    # --- What is shown ---------------------------------------------------

    def _offered(self) -> tuple[bool, bool]:
        """Whether a yes and a removal can be answered."""
        question = self._question
        if getattr(question, "returned", None) is not None:
            return True, False
        removes = bool(getattr(question, "removes_on_no", False))
        return (
            bool(getattr(question, "may_keep", True)),
            removes and bool(getattr(question, "may_remove", True)),
        )

    def _yes_words(self) -> str:
        question = self._question
        about_a_key = getattr(question, "removes_on_no", False) or getattr(question, "returned", None) is not None
        return tr("Keep it") if about_a_key else tr("Yes")

    def _shown(self, text: object) -> str:
        shown = self._show(text)
        if not getattr(self.app, "demo_mode", False):
            return shown
        if shown.startswith(_SAFETY_NUMBER):
            return f"{_SAFETY_NUMBER} {tr('(hidden)')}"
        return _HEX.sub(tr("(hidden)"), shown)

    def _lines(self) -> str:
        lines = list(self._question.lines)
        if getattr(self._question, "type_to_keep", False) and _TYPE_IT in lines:
            # The field's prompt says it; what follows is why an earlier try was not taken.
            lines = lines[:lines.index(_TYPE_IT)]
        return "\n".join(self._shown(line) for line in lines)

    def _notice(self) -> str:
        if self._wrong_key == _NOT_THAT_KEY:
            return tr("That isn't the printed key of this recovery key.")
        if self._wrong_key:
            return self._shown(self._wrong_key)
        if self._asked_again:
            return tr("The vault changed while you were answering. Look again: this may differ from what you saw.")
        return ""

    def _prompt(self) -> str:
        may_keep, may_remove = self._offered()
        if getattr(self._question, "type_to_keep", False) and may_keep:
            return tr("To keep it, type its printed key.")
        if not may_keep and not may_remove:
            return tr("You can't answer this here.")
        return self._shown(self._question.prompt)

    def compose(self) -> ComposeResult:
        question = self._question
        may_keep, may_remove = self._offered()
        typed = may_keep and getattr(question, "type_to_keep", False)
        body: list[Static] = []
        if notice := self._notice():
            body.append(Static(literal(notice), id="vault_question_notice"))
        body.append(Static(literal(self._lines()), id="vault_question_lines"))
        status: list[Any] = []
        if getattr(question, "removes_on_no", False) and not may_remove:
            status.append(Static(literal(tr("Only the vault's owner can remove it.")), id="vault_question_owner"))
        status.append(Static(literal(self._prompt()), id="vault_question_prompt"))
        if typed:
            status.append(SecretInput(placeholder=tr("The printed recovery key"), id="vault_question_typed"))
        buttons = [Button(action_label(tr("Not now"), "esc"), id="vault_question_later")]
        if may_remove:
            buttons.append(Button(tr("Remove it"), id="vault_question_remove", variant="error"))
        if may_keep:
            buttons.append(Button(self._yes_words(), id="vault_question_yes", variant="primary", disabled=typed))
        yield SafeHeader()
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(literal(self._heading()), id="vault_question_heading"),
            body=DialogBody(*body),
            status=Vertical(*status),
            actions=DialogActions(*buttons),
            size="large", id="vault_question_modal",
        )
        yield Footer()

    # --- Answering -------------------------------------------------------

    def on_unmount(self) -> None:
        # Closed by anything but its own buttons: nobody answered.
        if self._on_closed is not None:
            self._on_closed(None)

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "vault_question_typed":
            self.query_one("#vault_question_yes", Button).disabled = not event.value.strip()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        """Enter moves to "Keep it"; it never answers by itself."""
        event.stop()
        keep = self.query_one("#vault_question_yes", Button)
        if not keep.disabled:
            keep.focus()

    def _give(self, answer: Optional[str]) -> None:
        """Hand the answer over before closing: closing alone counts as "not now"."""
        if self._on_closed is not None:
            self._on_closed(answer)
        self.dismiss(answer)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        answer: Optional[str] = None
        if event.button.id == "vault_question_yes":
            typed = self.query("#vault_question_typed")
            if typed:
                answer = typed.first(Input).value.strip() or None
                if answer is None:
                    return
            else:
                answer = "yes"
        elif event.button.id == "vault_question_remove":
            answer = "remove"
        elif event.button.id != "vault_question_later":
            return
        event.stop()
        self._give(answer)

    def refresh_after_demo_toggle(self) -> None:
        self.query_one("#vault_question_heading", Static).update(literal(self._heading()))
        self.query_one("#vault_question_lines", Static).update(literal(self._lines()))
        for notice in self.query("#vault_question_notice"):
            notice.update(literal(self._notice()))
        self.query_one("#vault_question_prompt", Static).update(literal(self._prompt()))


class VaultQuestions:
    """Answers the questions of one service call; one object lives for one call.

    Anything but a yes leaves things as they are.  Every answer comes from a
    dialog that was shown; while one question is open, another is "not now".
    """

    #: Some question was left as "not now".
    declined = False
    #: A removal was answered: something may have been sent, whatever happens next.
    removing = False
    asked = 0

    def __init__(
        self, app: Any, *, vault_name: str, show: Callable[[object], str], work: Optional[Any] = None,
        key_change: bool = True,
    ) -> None:
        self._app = app
        self._vault_name = vault_name
        self._show = show
        self._work = work
        self._key_change = key_change
        # What was asked about, with the lines it was first shown with.
        self._seen: dict[tuple[str, str], tuple[str, ...]] = {}

    def _heading(self) -> str:
        name = self._show(self._vault_name)
        if self._key_change:
            return tr("Change the vault key of “{vault}”: your answer is needed", vault=name)
        return tr("“{vault}”: your answer is needed", vault=name)

    def _asked_before(self, question: Any) -> tuple[bool, str]:
        """Whether this run already showed a question about the same thing, and why a typed key was not taken.

        A refused key is asked for again with the reason after the lines.
        """
        about = getattr(question, "recovery", None) or getattr(question, "returned", None)
        subject = (str(getattr(question, "kind", "")), str(getattr(about, "escrow_id", "")))
        lines = tuple(question.lines)
        first = self._seen.get(subject)
        if first is None:
            self._seen[subject] = lines
            return False, ""
        if getattr(question, "type_to_keep", False) and len(lines) > len(first) and lines[:len(first)] == first:
            return False, lines[-1]
        return True, ""

    async def _answer(self, question: Any) -> Any:
        """Show the question and wait; ``None`` when it closes without an answer."""
        self.asked += 1
        app = self._app
        if any(isinstance(screen, VaultQuestionModal) and not screen.abandoned for screen in app.screen_stack):
            return None
        answered: asyncio.Future[Any] = asyncio.get_running_loop().create_future()

        def close(value: Any) -> None:
            if not answered.done():
                answered.set_result(value)

        asked_again, wrong_key = self._asked_before(question)
        dialog = VaultQuestionModal(
            question, heading=self._heading, show=self._show, asked_again=asked_again, wrong_key=wrong_key,
            closed=close,
        )
        message = getattr(self._work, "message", None)
        if message is not None:
            self._work.say(tr("Waiting for your answer…"))
        try:
            app.push_screen(dialog)
            return await answered
        finally:
            if not answered.done() or answered.cancelled():
                # The work was cancelled: the dialog must not stay with nobody to answer.
                dialog.abandoned = True
                dialog.dismiss_when_shown(None)
            if message is not None:
                self._work.say(message)

    async def ask(self, question: Any) -> bool | str | None:
        """Answer a question of a key change; "not now" unless the person says otherwise."""
        answer = await self._answer(question)
        removes = bool(getattr(question, "removes_on_no", False))
        typed = bool(getattr(question, "type_to_keep", False))
        if answer == "remove" and removes:
            self.removing = True
            return False
        if typed and answer not in (None, "remove"):
            return str(answer)
        if answer == "yes":
            return True
        self.declined = True
        # Where a "no" removes something, leaving things alone is ``None``.
        return None if removes or typed else False

    async def returned(self, question: Any) -> bool:
        """Whether a recovery key that is listed again is kept."""
        answer = await self._answer(_Returned(question))
        if answer == "yes":
            return True
        self.declined = True
        return False


class _Returned:
    """A listed-again recovery key in the shape every question has."""

    kind = "returned_key"

    def __init__(self, returned: Any) -> None:
        self.returned = returned
        self.lines = returned.lines
        self.prompt = returned.prompt
