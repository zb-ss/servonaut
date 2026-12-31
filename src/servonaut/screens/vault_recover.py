"""Screens of a recovery with a vault's printed recovery key."""
from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Any, Optional

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.content import Content
from textual.screen import ModalScreen
from textual.widgets import Button, Footer, Static

from servonaut.i18n import tr
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.screens._close_when_shown import CloseWhenShownMixin
from servonaut.screens._numbers_hidden import (
    numbers_hidden, numbers_hidden_sentence, refuse_hidden_numbers, sync_approval,
)
from servonaut.screens._read_through import ReadThrough
from servonaut.screens._vault_questions import Answering
from servonaut.screens.vault_add_computer import two_lines
from servonaut.services.vault.key_change_questions import REPORTED
from servonaut.services.vault.safety_numbers import NUMBER_LINES
from servonaut.utils.markup import literal
from servonaut.widgets.action_button import ActionButton, ActionRow, action_label
from servonaut.widgets.dialogs import (
    DIALOG_VERTICAL_BREAKPOINTS,
    DialogActions,
    DialogBody,
    DialogFrame,
    DialogNotificationSpace,
)
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace.controls import WorkspaceControls
from servonaut.widgets.workspace.screen import WorkspaceScreen

# The service's line with the number: the screen shows it in a block of its own.
_SAFETY_NUMBER = "Safety number:"  # not-ui: matches a service line


class VaultRecoveryNoticeModal(CloseWhenShownMixin, ButtonKeysMixin, ModalScreen[bool]):
    """What to know before the recovery key is typed; Cancel has the focus."""

    DEFAULT_CLASSES = "dialog-screen"
    AUTO_FOCUS = "#vault_notice_cancel"
    VERTICAL_BREAKPOINTS = DIALOG_VERTICAL_BREAKPOINTS
    BINDINGS = [Binding("escape", "press_button('vault_notice_cancel')", tr("Cancel"), show=False)]

    def __init__(self, *, vault_name: Callable[[], str], lines: Sequence[str], show: Callable[[object], str]) -> None:
        super().__init__()
        self._vault_name = vault_name
        self._said = list(lines)
        self._show = show

    def _heading_text(self) -> str:
        return tr("Recover “{vault}”", vault=self._vault_name())

    def _body_text(self) -> str:
        said = [self._show(line) for line in self._said]
        return "\n\n".join([*said, tr("Continue asks for the printed key. Cancel changes nothing.")])

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(literal(self._heading_text()), id="vault_notice_heading"),
            body=DialogBody(Static(literal(self._body_text()), id="vault_notice_lines")),
            actions=DialogActions(
                Button(action_label(tr("Cancel"), "esc"), id="vault_notice_cancel"),
                Button(tr("Continue"), id="vault_notice_continue", variant="primary"),
            ),
            size="standard", id="vault_notice_modal",
        )
        yield Footer()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        self.dismiss(event.button.id == "vault_notice_continue")

    def refresh_after_demo_toggle(self) -> None:
        self.query_one("#vault_notice_heading", Static).update(literal(self._heading_text()))
        self.query_one("#vault_notice_lines", Static).update(literal(self._body_text()))


class VaultRecoveryGiverScreen(ReadThrough, ButtonKeysMixin, Answering, WorkspaceScreen):
    """Whether to go on with a recovery, given who handed the vault key to the recovery key.

    Dismisses with ``"yes"`` or ``None``.  A yes has no key and opens only after
    everything was on screen.
    """

    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 64
    CONTENT_NARROW_WIDTH = 110
    AUTO_FOCUS = "#vrg_later"
    _LISTS = ("#vrg_text",)

    # The empty row above the title only where the number and the buttons keep their room.
    VERTICAL_BREAKPOINTS = [(0, "-short"), (40, "-tall")]

    DEFAULT_CSS = """
    VaultRecoveryGiverScreen #vrg_heading { height: auto; }
    VaultRecoveryGiverScreen.-tall #vrg_heading { margin-top: 1; }
    VaultRecoveryGiverScreen #vrg_notice { height: auto; }
    VaultRecoveryGiverScreen #vrg_text {
        height: 1fr; min-height: 5; border: round $border-blurred; padding: 0 1;
        border-subtitle-color: $text-muted;
    }
    VaultRecoveryGiverScreen #vrg_text > Static { height: auto; margin-bottom: 1; }
    VaultRecoveryGiverScreen #vrg_text > #vrg_number {
        width: auto; border: round $border; padding: 0 2;
    }
    VaultRecoveryGiverScreen #vrg_hint { height: auto; min-height: 1; }
    VaultRecoveryGiverScreen #vrg_actions { height: auto; }
    """

    BINDINGS = [
        Binding("escape", "press_button('vrg_later')", tr("Not now"), show=True),
        *ReadThrough._SCROLL_BINDINGS,
    ]

    def __init__(
        self, question: Any, *, vault_name: Callable[[], str], show: Callable[[object], str],
        asked_again: bool = False, closed: Optional[Callable[[Any], None]] = None,
    ) -> None:
        super().__init__()
        self._question = question
        self._vault_name = vault_name
        self._show = show
        self._asked_again = asked_again
        self._on_closed = closed

    # -- what is shown ---------------------------------------------------------

    def _read_first_hint(self) -> str:
        return tr("Read to the end before you continue.")

    def _hint(self) -> str:
        if numbers_hidden(self.app):
            return numbers_hidden_sentence()
        return "" if self._read_to_end else self._read_first_hint()

    def _sync_go_on(self) -> None:
        sync_approval(self, "#vrg_go_on", "#vrg_later", hidden=numbers_hidden(self.app))

    def _number(self) -> str:
        giver = self._question.giver
        hidden = getattr(self.app, "demo_mode", False)

        def shown(number: str) -> str:
            return tr("(hidden)") if hidden else two_lines(number)

        parts = [f"{tr('Safety number:')}\n{shown(giver.safety_number)}"]
        if giver.older_number:
            parts.append(f"{tr('Older Servonaut apps show:')}\n{shown(giver.older_number)}")
        return "\n".join(parts)

    def _paragraphs(self) -> tuple[list[str], list[str]]:
        """The service's sentences before and after the line with the number."""
        lines = list(self._question.lines)
        at = next((i for i, line in enumerate(lines) if line.startswith(_SAFETY_NUMBER)), len(lines))
        # The older number is in the block with the first one, so its line is not said again.
        after = [line for line in lines[at + 1:] if not line.startswith(NUMBER_LINES)]
        return [self._said(line) for line in lines[:at]], [self._said(line) for line in after]

    def _texts(self) -> dict[str, str | Content]:
        before, after = self._paragraphs()
        giver = self._question.giver
        first = before[:1]
        # Nothing to compare with: the screen's warning, not an error.
        nothing = giver.nothing_known and not giver.known_before
        return {
            "vrg_heading": Content.styled(tr("Recover “{vault}”", vault=self._vault_name()), "bold"),
            "vrg_notice": Content.styled(self._asked_again_notice() if self._asked_again else "", "$warning"),
            "vrg_first": Content.styled("\n".join(first), "$warning" if nothing else ""),
            # A report is the most important sentence of the page.
            "vrg_before": Content("\n\n").join(
                Content.styled(text, "$warning" if line == REPORTED else "")
                for line, text in zip(self._question.lines[1:], before[1:])),
            "vrg_number": self._number(),
            "vrg_after": "\n\n".join(after),
            "vrg_prompt": Content.styled(self._said(self._question.prompt), "bold"),
            "vrg_hint": Content.styled(self._hint(), "$warning"),
        }

    def compose(self) -> ComposeResult:
        texts = {
            name: Static(text if isinstance(text, Content) else literal(text), id=name)
            for name, text in self._texts().items()
        }
        texts["vrg_notice"].display = self._asked_again
        yield SafeHeader()
        yield WorkspaceControls(tr("Vault"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            with Vertical(classes="workspace-content", id="vrg_content"):
                yield texts["vrg_heading"]
                yield texts["vrg_notice"]
                with VerticalScroll(id="vrg_text"):
                    for name in ("vrg_first", "vrg_before", "vrg_number", "vrg_after", "vrg_prompt"):
                        yield texts[name]
                yield texts["vrg_hint"]
                with ActionRow(id="vrg_actions"):
                    yield ActionButton(tr("Not now"), "esc", id="vrg_later")
                    yield Button(tr("Go on with the recovery"), id="vrg_go_on", variant="primary", disabled=True)
        yield Footer()

    def on_mount(self) -> None:
        self._watch_lists()
        self._sync_go_on()

    def _looked(self) -> None:
        self.query_one("#vrg_go_on", Button).disabled = not self._read_to_end
        self.query_one("#vrg_hint", Static).update(self._texts()["vrg_hint"])

    # -- answering ---------------------------------------------------------------

    def navigation_hold_reason(self) -> str | None:
        """Leaving would strand the work that is waiting for the answer."""
        return tr("Answer the question first, or choose Not now.")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "vrg_later":
            event.stop()
            self._give(None)
        elif event.button.id == "vrg_go_on":
            event.stop()
            if not refuse_hidden_numbers(self.app):
                self._give("yes")

    def refresh_after_demo_toggle(self) -> None:
        for name, text in self._texts().items():
            self.query_one(f"#{name}", Static).update(text if isinstance(text, Content) else literal(text))
        self._sync_go_on()
        self._queue_look()
