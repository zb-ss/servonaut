"""How a worker of the Vault screen asks the person what a service call needs to know."""
from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import Any, Optional

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical
from textual.content import Content
from textual.screen import ModalScreen
from textual.widgets import Button, Footer, Input, Static

from servonaut.i18n import tr
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.screens._close_when_shown import CloseWhenShownMixin
from servonaut.screens._vault_command_words import said_words
from servonaut.services.vault.display import terminal_safe
from servonaut.services.vault.removed_keys import short_id
from servonaut.services.vault.safety_numbers import without_numbers
from servonaut.utils.markup import literal
from servonaut.utils.vault_demo import learn, learn_ids, stand_in, vault_id_stand_in, vault_text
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

# The service's lines about typing a key: the screen says both in its own words.
_TYPE_IT = "Type its printed key to keep it."  # not-ui: matches a service line
_NOT_THAT_KEY = "That is not the printed key of this recovery key."  # not-ui: matches a service line


class Answering(CloseWhenShownMixin):
    """What every question screen shares: one answer, handed over once, and "not now" without one."""

    #: Set when the work that asked is gone: the screen closes as soon as it is on top.
    abandoned = False
    _on_closed: Optional[Callable[[Any], None]] = None
    _show: Callable[[object], str]

    def _hidden_in_demo(self, number: str) -> str:
        """A safety number as it may be shown."""
        return tr("(hidden)") if getattr(self.app, "demo_mode", False) else number

    def _key_id(self, escrow_id: str) -> str:
        """The short id of a recovery key as it may be shown."""
        learn_ids(self.app, escrow_id, short_id(escrow_id))
        return vault_id_stand_in(self.app, short_id(escrow_id))

    def _as_name(self, value: object, kind: str = "key") -> str:
        """A name or label from the vault as it may be shown: inert, a stand-in in demo mode."""
        return stand_in(self.app, kind, value)

    def _said(self, sentence: str) -> str:
        """A line of the service's question as shown: a command in it names its button."""
        return self._shown(said_words(self.app, sentence))

    def _shown(self, text: object) -> str:
        """A sentence of the service as it may be shown."""
        shown = self._show(text)
        if not getattr(self.app, "demo_mode", False):
            return shown
        return vault_text(self.app, without_numbers(shown, tr("(hidden)")), loose=True)

    def _asked_again_notice(self) -> str:
        return tr("The vault changed while you were answering. Look again: this may differ from what you saw.")

    def on_unmount(self) -> None:
        # Closed by anything but its own buttons: nobody answered.
        if self._on_closed is not None:
            self._on_closed(None)

    def _give(self, answer: Optional[str]) -> None:
        """Hand the answer over before closing: closing alone counts as "not now"."""
        if self._on_closed is not None:
            self._on_closed(answer)
        self.dismiss(answer)  # type: ignore[attr-defined]


class VaultQuestionModal(ButtonKeysMixin, Answering, ModalScreen[Any]):
    """One question of a service in its own sentences; "Not now" unless the person says otherwise.

    Dismisses with ``"yes"``, ``"remove"``, the typed printed key, or ``None``.
    """

    DEFAULT_CLASSES = "dialog-screen"
    # The harmless button from the first moment, also where there is a field.
    AUTO_FOCUS = "#vault_question_later"
    VERTICAL_BREAKPOINTS = DIALOG_VERTICAL_BREAKPOINTS
    DEFAULT_CSS = """
    #vault_question_modal > .dialog-heading { max-height: 3; }
    #vault_question_notice { margin-bottom: 1; }
    #vault_question_prompt { text-style: bold; }
    /* A shorter terminal drops the heading's margin; there is still room for the empty row. */
    VaultQuestionModal.-dialog-tight #vault_question_modal > .dialog-body { padding-top: 1; }
    """
    #: The yes is not offered before a subclass says so.
    _HOLDS_YES = False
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

    def _heading_text(self) -> str:
        return self._heading()

    def _lines(self) -> str | Content:
        lines = list(self._question.lines)
        if getattr(self._question, "type_to_keep", False) and _TYPE_IT in lines:
            # The field's prompt says it; what follows is why an earlier try was not taken.
            lines = lines[:lines.index(_TYPE_IT)]
        return "\n".join(self._said(line) for line in lines)

    def _notice(self) -> str:
        if self._wrong_key == _NOT_THAT_KEY:
            return tr("That isn't the printed key of this recovery key.")
        if self._wrong_key:
            return self._said(self._wrong_key)
        if self._asked_again:
            return self._asked_again_notice()
        return ""

    def _prompt(self) -> str:
        may_keep, may_remove = self._offered()
        if getattr(self._question, "type_to_keep", False) and may_keep:
            return tr("To keep it, type its printed key.")
        if not may_keep and not may_remove:
            return tr("You can't answer this here.")
        return self._said(self._question.prompt)

    def _hint_text(self) -> str:
        """What still stands between the person and the yes."""
        return ""

    def _texts(self) -> dict[str, str | Content]:
        """Every text of the dialog by the id that shows it, for the first paint and every redraw."""
        texts: dict[str, str | Content] = {
            "vault_question_heading": self._heading_text(),
            "vault_question_notice": Content.styled(self._notice(), "$warning") if self._notice() else "",
            "vault_question_lines": self._lines(),
            "vault_question_hint": Content.styled(self._hint_text(), "$warning"),
            "vault_question_owner": "",
            "vault_question_prompt": self._prompt(),
        }
        if getattr(self._question, "removes_on_no", False) and not self._offered()[1]:
            texts["vault_question_owner"] = tr("Only the vault's owner can remove it.")
        return texts

    def compose(self) -> ComposeResult:
        may_keep, may_remove = self._offered()
        typed = may_keep and getattr(self._question, "type_to_keep", False)
        texts = {
            name: Static(text if isinstance(text, Content) else literal(text), id=name)
            for name, text in self._texts().items() if text or (name == "vault_question_hint" and self._HOLDS_YES)
        }
        if "vault_question_hint" in texts:
            texts["vault_question_hint"].display = False
        body = [texts[name] for name in ("vault_question_notice", "vault_question_lines") if name in texts]
        status: list[Any] = [
            texts[name] for name in ("vault_question_hint", "vault_question_owner", "vault_question_prompt")
            if name in texts
        ]
        if typed:
            status.append(SecretInput(placeholder=tr("The printed recovery key"), id="vault_question_typed"))
        buttons = [Button(action_label(tr("Not now"), "esc"), id="vault_question_later")]
        if may_remove:
            buttons.append(Button(tr("Remove it"), id="vault_question_remove", variant="error"))
        if may_keep:
            buttons.append(Button(self._yes_words(), id="vault_question_yes", variant="primary",
                                  disabled=typed or self._HOLDS_YES))
        yield SafeHeader()
        yield DialogNotificationSpace()
        frame = DialogFrame(
            heading=texts["vault_question_heading"],
            body=DialogBody(*body),
            status=Vertical(*status),
            actions=DialogActions(*buttons),
            size="standard", id="vault_question_modal",
        )
        # As wide as a large dialog, and only as high as its text.
        frame.styles.width = 86
        yield frame
        yield Footer()

    # --- Answering -------------------------------------------------------

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "vault_question_typed":
            self.query_one("#vault_question_yes", Button).disabled = not event.value.strip()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        """Enter moves to "Keep it"; it never answers by itself."""
        event.stop()
        keep = self.query_one("#vault_question_yes", Button)
        if not keep.disabled:
            keep.focus()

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
        texts = self._texts()
        for static in self.query(Static):
            if static.id in texts:
                text = texts[static.id]
                static.update(text if isinstance(text, Content) else literal(text))


class VaultQuestions:
    """Answers the questions of one service call; one object lives for one call.

    Anything but a yes leaves things as they are.  Every answer comes from a
    dialog that was shown; while one question is open, another is "not now".
    """

    #: Some question was left as "not now".
    declined = False
    #: A removal was answered: something may have been sent, whatever happens next.
    removing = False
    #: Items were asked about, so a question about reported ones is the second step.
    _asked_items = False
    asked = 0

    def __init__(
        self, app: Any, *, vault_name: str, show: Callable[[object], str], work: Optional[Any] = None,
        key_change: bool = True,
    ) -> None:
        self._app = app
        learn(app, "vault", vault_name)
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

    def _screen(
        self, question: Any, *, asked_again: bool, wrong_key: str, closed: Callable[[Any], None],
    ) -> Any:
        """The screen drawn for this kind of question, else the service's own sentences in a plain dialog."""
        from servonaut.screens import vault_key_change as drawn

        kind = getattr(question, "kind", "")
        given: dict[str, Any] = {"show": self._show, "asked_again": asked_again, "closed": closed}

        def vault_name() -> str:
            return self._show(self._vault_name)

        if kind == "giver" and getattr(question, "giver", None) is not None:
            from servonaut.screens.vault_recover import VaultRecoveryGiverScreen

            return VaultRecoveryGiverScreen(question, vault_name=vault_name, **given)
        if kind in ("items", "reported_items") and getattr(question, "items", None):
            step = None
            if kind == "items":
                self._asked_items = True
                step = (1, 2) if question.more_follow else None
            elif self._asked_items:
                step = (2, 2)
            return drawn.VaultKeepItemsScreen(question, vault_name=vault_name, step=step, **given)
        dialogs = {
            "returned_key": (drawn.VaultReturnedKeyModal, "returned"),
            "recovery_key": (drawn.VaultRecoveryKeyQuestionModal, "recovery"),
            "left_out": (drawn.VaultLeftOutModal, "left_out"),
        }
        dialog, data = dialogs.get(kind, (VaultQuestionModal, ""))
        if not data or not getattr(question, data, None):
            return VaultQuestionModal(question, heading=self._heading, wrong_key=wrong_key, **given)
        if dialog is drawn.VaultReturnedKeyModal:
            given["vault_name"] = vault_name
        return dialog(question, heading=self._heading, wrong_key=wrong_key, **given)

    async def _answer(self, question: Any) -> Any:
        """Show the question and wait; ``None`` when it closes without an answer."""
        self.asked += 1
        app = self._app
        if any(isinstance(screen, Answering) and not screen.abandoned for screen in app.screen_stack):
            return None
        answered: asyncio.Future[Any] = asyncio.get_running_loop().create_future()

        def close(value: Any) -> None:
            if not answered.done():
                answered.set_result(value)

        asked_again, wrong_key = self._asked_before(question)
        dialog = self._screen(question, asked_again=asked_again, wrong_key=wrong_key, closed=close)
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
        giver = getattr(question, "giver", None)  # named in the question's own sentences
        learn(self._app, "person", getattr(giver, "name", None), getattr(giver, "noted_name", None))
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
