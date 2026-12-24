"""Confirmation modals for AI-originated tool calls.

Two ModalScreen flavours, sized by the tool's ``guard_level``:

- :class:`ToolConfirmModal` — single y/n for ``standard`` tools
  (``run_command``, ``transfer_file``).
- :class:`DangerousToolConfirmModal` — typed-confirm "RUN" for
  ``dangerous`` tools (``deploy``, ``provision``, ``security_scan``).

Both present a brief blocking choice over the current screen; dismissing the
prompt returns to it. All user-influenced strings (tool names, arg values from
the model) are built as ``Content`` and never parsed as markup, so what the
user approves is exactly what the model sent.

The chat opens them through :func:`build_modal_confirm`. A request from an AI
agent outside the app arrives while the user may be doing something else, so
:func:`build_agent_call_ask` uses variants with a countdown, no focused
control, no letter keys, and controls that are only usable a moment after the
dialog appears and after any typing.
"""
from __future__ import annotations

import asyncio
import json
import logging
import math
import time
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple, Union

from textual.app import ComposeResult
from textual.binding import Binding
from textual.events import Key
from textual.containers import Vertical, VerticalScroll
from textual.content import Content
from textual.css.query import NoMatches
from textual.screen import ModalScreen
from textual.timer import Timer
from textual.widgets import Button, Footer, Input, Static

from servonaut.i18n import tr, trn
from servonaut.utils.markup import escape_markup as escape, literal
from servonaut.widgets.dialogs import (
    DIALOG_VERTICAL_BREAKPOINTS,
    DialogActions,
    DialogBody,
    DialogFrame,
    DialogNotificationSpace,
)
from servonaut.widgets.safe_header import SafeHeader

logger = logging.getLogger(__name__)


# How to reach the rest. The modal binds these keys itself, so they scroll the
# argument box whichever control has the focus.
_ARG_SCROLL_BINDINGS = [
    Binding("down", "scroll_args(1)", tr("Scroll"), show=False),
    Binding("up", "scroll_args(-1)", tr("Scroll"), show=False),
    Binding("pagedown", "page_args(1)", tr("Scroll"), show=False),
    Binding("pageup", "page_args(-1)", tr("Scroll"), show=False),
]


def _show_overflow_cue(screen: ModalScreen, prefix: str) -> None:
    """Say how much of the arguments is still below the box.

    What the user approves must be readable in full: a cut with no sign of it
    would let a long value hide its tail. The line keeps its row while the
    text is longer than the box, so scrolling never moves the layout.
    """
    try:
        scroll = screen.query_one(f"#{prefix}_confirm_scroll", VerticalScroll)
        cue = screen.query_one(f"#{prefix}_confirm_more", Static)
    except Exception:  # pragma: no cover - modal closed meanwhile
        return
    cue.display = scroll.max_scroll_y > 0
    remaining = math.ceil(scroll.max_scroll_y - scroll.scroll_y)
    if remaining > 0:
        cue.update(trn(
            "{count} more line below: Down or Page Down, or the mouse.",
            "{count} more lines below: Down or Page Down, or the mouse.",
            count=remaining,
        ))
    else:
        cue.update(tr("End of the text."))


def _follow_scroll(screen: ModalScreen, prefix: str) -> None:
    """Keep the cue in step with the scroll position (keys, wheel, scrollbar)."""
    try:
        scroll = screen.query_one(f"#{prefix}_confirm_scroll", VerticalScroll)
    except NoMatches:  # closed before it finished opening (cancelled or expired)
        return
    screen.watch(scroll, "scroll_y", lambda _old, _new: _show_overflow_cue(screen, prefix))
    screen.call_after_refresh(_show_overflow_cue, screen, prefix)


def _arguments_box(args: Dict[str, Any], prefix: str) -> DialogBody:
    """The frame-sized, scrolling argument text."""
    return DialogBody(
        Static(_format_args(args), id=f"{prefix}_confirm_args"),
        id=f"{prefix}_confirm_scroll",
    )


def _overflow_cue(prefix: str) -> Static:
    """The line, pinned beside the actions, that follows the scroll position."""
    return Static("", id=f"{prefix}_confirm_more", classes="dialog-scroll-cue")


class _ArgumentScrollMixin:
    """Scroll the argument box from the keyboard whatever has the focus."""

    _prefix = "tool"

    def _argument_box(self) -> VerticalScroll:
        return self.query_one(f"#{self._prefix}_confirm_scroll", VerticalScroll)  # type: ignore[attr-defined]

    def action_scroll_args(self, delta: int) -> None:
        self._argument_box().scroll_relative(y=delta, animate=False)

    def action_page_args(self, delta: int) -> None:
        box = self._argument_box()
        box.scroll_relative(y=delta * max(1, box.size.height - 1), animate=False)


# Typed-confirm magic word for dangerous tools. Match is case-sensitive;
# wrong values leave the modal open and show a correction hint.
_DANGEROUS_CONFIRM_WORD = "RUN"


def _format_args(args: Dict[str, Any]) -> Content:
    """Render an args dict as ``key: value`` lines, one per argument.

    Every value is shown in full: the user approves what is displayed, so
    nothing may be cut or hidden. The argument area scrolls. A string is
    shown between double quotes, as written (so the text ``false`` differs
    from the boolean ``false``); other values are JSON-serialised for compact
    display so a list of paths shows up without Python's repr noise.
    """
    if not args:
        return Content.styled(tr("<no arguments>"), "dim")
    lines = []
    for key, value in args.items():
        if isinstance(value, str):
            display = '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'
        else:
            try:
                display = json.dumps(value, default=str)
            except (TypeError, ValueError):
                display = str(value)
        lines.append(Content.assemble(literal(f"{key}:", "dim"), " ", literal(display)))
    return Content("\n").join(lines)


def _note_of(call: Any) -> str:
    note = getattr(call, "confirm_note", "")
    return note if isinstance(note, str) else ""


def _note_widgets(note: str, widget_id: str) -> List[Static]:
    """The optional one-line note under the dialog body; empty when no note."""
    if not note:
        return []
    return [Static(literal(note), id=widget_id, classes="tool_confirm_note")]


class _ExpiringPromptMixin:
    """A prompt that closes itself once nobody waits for its answer."""

    _expired = False

    def expire(self) -> None:
        """Close now, or as soon as the prompt is the active screen again.

        Dismissing pops the top screen, so a covered prompt has to wait:
        closing it now would close whatever the user opened over it.
        """
        self._expired = True
        self._close_if_expired()

    def on_screen_resume(self) -> None:
        self._close_if_expired()

    def _close_if_expired(self) -> None:
        stack = self.app.screen_stack  # type: ignore[attr-defined]
        # The stack is empty while the app closes.
        if self._expired and stack and stack[-1] is self:
            self.dismiss(False)  # type: ignore[attr-defined]


# ---------------------------------------------------------------------------
# Standard (single y/n) confirm modal
# ---------------------------------------------------------------------------


class ToolConfirmModal(_ArgumentScrollMixin, _ExpiringPromptMixin, ModalScreen[Any]):
    """Single-line y/n confirm for ``standard`` guard-level tools.

    Returns ``True`` when the user clicks "Confirm" or presses ``y``;
    ``False`` for "Cancel" / Escape / ``n``. With *offer_allow_all* (the
    chat with the user's own provider keys) it also offers an "Allow all for
    this chat" button, which returns ``ALLOW_ALL_FOR_CHAT``. It has no key on
    purpose: a key typed into the chat while the dialog opens must never
    grant approval for the rest of the chat.
    """

    BINDINGS = [
        Binding("escape", "deny", tr("Cancel"), show=True),
        Binding("y", "approve", tr("Yes"), show=True),
        Binding("n", "deny", tr("No"), show=True),
        *_ARG_SCROLL_BINDINGS,
    ]

    AUTO_FOCUS = "#btn_tool_cancel"
    VERTICAL_BREAKPOINTS = DIALOG_VERTICAL_BREAKPOINTS

    def __init__(
        self,
        tool: str,
        args: Optional[Dict[str, Any]] = None,
        note: str = "",
        *,
        offer_allow_all: bool = False,
        requester: str = "Servonaut AI",  # not-ui: product name
    ) -> None:
        super().__init__(classes="dialog-screen dialog-approval")
        self._tool = tool or tr("<unknown tool>")
        self._args = args or {}
        self._note = note
        self._offer_allow_all = offer_allow_all
        self._requester = requester

    def compose(self) -> ComposeResult:
        buttons = [Button(tr("Confirm"), id="btn_tool_confirm", variant="primary")]
        if self._offer_allow_all:
            buttons.append(Button(tr("Allow all for this chat"), id="btn_tool_allow_all"))
        buttons.append(Button(tr("Cancel"), id="btn_tool_cancel", variant="default"))
        yield SafeHeader()
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(
                literal(self._tool, "bold $text-accent"),
                id="tool_confirm_title",
            ),
            body=_arguments_box(self._args, "tool"),
            status=Vertical(
                *_note_widgets(self._note, "tool_confirm_note"),
                _overflow_cue("tool"),
                Static(self._question(), id="tool_confirm_body"),
                *self._extra_status(),
            ),
            actions=DialogActions(
                *buttons,
                id="tool_confirm_buttons",
            ),
            id="tool_confirm_container",
            overflow_hint=False,
        )
        yield Footer()

    def _question(self) -> str:
        """Who asks and how to answer, as markup."""
        requester = escape(self._requester)
        if self._offer_allow_all:
            return tr(
                "{requester} wants to run this tool. Press [bold]y[/bold] to confirm "
                "or [bold]n[/bold] to cancel. [bold]Allow all for this chat[/bold] "
                "runs every such tool without asking until this chat ends. Commands, "
                "dangerous tools and starting, stopping, rebooting or powering servers "
                "on or off still ask.",
                requester=requester,
            )
        return tr(
            "{requester} wants to run this tool. Press [bold]y[/bold] to confirm "
            "or [bold]n[/bold] to cancel.",
            requester=requester,
        )

    def _extra_status(self) -> List[Static]:
        """More lines under the question."""
        return []

    def on_mount(self) -> None:
        _follow_scroll(self, "tool")

    def on_resize(self) -> None:
        self.call_after_refresh(_show_overflow_cue, self, "tool")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn_tool_confirm":
            self.dismiss(True)
        elif event.button.id == "btn_tool_allow_all" and self._offer_allow_all:
            from servonaut.services.chat_tools import ALLOW_ALL_FOR_CHAT

            self.dismiss(ALLOW_ALL_FOR_CHAT)
        elif event.button.id == "btn_tool_cancel":
            self.dismiss(False)

    def action_approve(self) -> None:
        self.dismiss(True)


    def action_deny(self) -> None:
        self.dismiss(False)


# ---------------------------------------------------------------------------
# Dangerous (typed-confirm RUN) modal
# ---------------------------------------------------------------------------


class DangerousToolConfirmModal(
    _ArgumentScrollMixin, _ExpiringPromptMixin, ModalScreen[bool],
):
    """Typed-confirm "RUN" modal for ``dangerous`` guard-level tools.

    The user must type case-sensitive ``RUN``, with optional surrounding
    whitespace, for ``True``. Wrong or empty input shows a hint and keeps
    the modal open; Cancel and Escape return ``False``. This is additional
    confirmation; the server enforces the ``allow_dangerous_ai_tools``
    entitlement separately.
    """

    BINDINGS = [
        Binding("escape", "deny", tr("Cancel"), show=True),
        *_ARG_SCROLL_BINDINGS,
    ]

    _prefix = "dangerous"
    AUTO_FOCUS = "#dangerous_confirm_input"
    VERTICAL_BREAKPOINTS = DIALOG_VERTICAL_BREAKPOINTS

    DEFAULT_CSS = """
    DangerousToolConfirmModal #dangerous_confirm_error {
        color: $error;
        display: none;
    }

    DangerousToolConfirmModal #dangerous_confirm_error.visible {
        display: block;
    }

    """

    def __init__(
        self,
        tool: str,
        args: Optional[Dict[str, Any]] = None,
        note: str = "",
        *,
        requester: str = "Servonaut AI",  # not-ui: product name
    ) -> None:
        super().__init__(classes="dialog-screen dialog-approval")
        self._tool = tool or tr("<unknown tool>")
        self._args = args or {}
        self._note = note
        self._requester = requester

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(
                literal(tr("Dangerous tool: {tool}", tool=self._tool), "bold $text-error"),
                id="dangerous_confirm_title",
            ),
            body=_arguments_box(self._args, "dangerous"),
            status=Vertical(
                *_note_widgets(self._note, "dangerous_confirm_note"),
                _overflow_cue("dangerous"),
                Static(self._question(), id="dangerous_confirm_body"),
                *self._extra_status(),
                Input(
                    placeholder=tr("Type {word} to confirm", word=_DANGEROUS_CONFIRM_WORD),
                    id="dangerous_confirm_input",
                ),
                Static("", id="dangerous_confirm_error"),
            ),
            actions=DialogActions(
                Button(tr("Confirm"), id="btn_dangerous_confirm", variant="error"),
                Button(tr("Cancel"), id="btn_dangerous_cancel", variant="default"),
                id="dangerous_confirm_buttons",
            ),
            id="dangerous_confirm_container",
            overflow_hint=False,
            severity="danger",
        )
        yield Footer()

    def _question(self) -> str:
        """Who asks and how to answer, as markup."""
        return tr(
            "{requester} wants to run a [bold]potentially destructive[/bold] tool. "
            "Type [bold]{word}[/bold] below to confirm, or press Escape to cancel.",
            requester=escape(self._requester),
            word=_DANGEROUS_CONFIRM_WORD,
        )

    def _extra_status(self) -> List[Static]:
        """More lines under the question."""
        return []

    def on_resize(self) -> None:
        self.call_after_refresh(_show_overflow_cue, self, "dangerous")

    def on_mount(self) -> None:
        _follow_scroll(self, "dangerous")
        self._focus_on_open()

    def _focus_on_open(self) -> None:
        """Focus the input so the user can type immediately."""
        try:
            self.query_one("#dangerous_confirm_input", Input).focus()
        except Exception:  # pragma: no cover - defensive
            pass

    def _typed_run(self) -> bool:
        try:
            value = self.query_one("#dangerous_confirm_input", Input).value
        except Exception:  # pragma: no cover - defensive
            return False
        # Tolerate surrounding whitespace (a trailing space from the user
        # or a paste is not intent to cancel) but keep the word match
        # case-sensitive — the typed-confirm is a deliberate friction.
        return value.strip() == _DANGEROUS_CONFIRM_WORD

    def _confirm_or_reprompt(self) -> None:
        """Approve on an exact ``RUN``; otherwise keep the modal open.

        A wrong/empty value must NEVER silently dismiss the modal — Enter
        is the universal "submit" reflex and a silent cancel here looks
        like the confirm was lost. Only Escape / Cancel deny; everything
        else either confirms or re-prompts with a visible hint.
        """
        if self._typed_run():
            self.dismiss(True)
            return
        try:
            err = self.query_one("#dangerous_confirm_error", Static)
            err.update(tr(
                "Type [bold]{word}[/bold] exactly to confirm, or press Escape to cancel.",
                word=_DANGEROUS_CONFIRM_WORD,
            ))
            err.add_class("visible")
            self.query_one("#dangerous_confirm_input", Input).focus()
        except Exception:  # pragma: no cover - defensive
            pass

    def on_input_submitted(self, event: Input.Submitted) -> None:
        # Pressing Enter inside the input confirms on an exact match and
        # otherwise re-prompts — it does not deny.
        self._confirm_or_reprompt()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn_dangerous_confirm":
            self._confirm_or_reprompt()
        elif event.button.id == "btn_dangerous_cancel":
            self.dismiss(False)

    def action_deny(self) -> None:
        self.dismiss(False)


# ---------------------------------------------------------------------------
# Requests from AI agents outside the app
# ---------------------------------------------------------------------------


# The dialog opens without being asked for, maybe in the middle of typing. These
# keys would otherwise answer it, quit the app or open the help.
_IGNORED_KEY_BINDINGS = [
    Binding(key, "ignore_key", show=False) for key in ("y", "n", "q", "question_mark")
]


# How long the dialog's controls stay unusable after it appears, and after a key
# typed at nothing: a click or Enter meant for something else must not land.
_ARM_SECONDS = 1.0
_AGENT_CONTROLS = "Button, Input"  # not-ui: a selector


class _AgentAskMixin:
    """The countdown, the late arming and the way out of an agent's request."""

    #: Called when the dialog is removed without having been answered.
    on_lost: Optional[Callable[[], None]] = None
    _answered = False
    _arm_timer: Optional[Timer] = None
    _deadline = 0.0
    _clock: Callable[[], float] = staticmethod(time.monotonic)

    def _start_window(self, seconds: float, clock: Callable[[], float]) -> None:
        self._clock = clock
        self._deadline = clock() + seconds

    def _time_left(self) -> str:
        count = max(0, math.ceil(self._deadline - self._clock()))
        return trn(
            "{count} second left, then the request is refused.",
            "{count} seconds left, then the request is refused.",
            count=count,
        )

    def _extra_status(self) -> List[Static]:
        return [
            Static(self._time_left(), id="agent_ask_countdown", markup=False),
            Static(
                tr("To stop being asked, change the level in Settings > Relay."),
                id="agent_ask_setting",
                markup=False,
            ),
        ]

    def on_mount(self) -> None:
        self._disarm()
        self.app.bell()  # type: ignore[attr-defined]
        # More than once a second, so that no number is skipped.
        self.set_interval(0.25, self._show_time_left)  # type: ignore[attr-defined]

    def _show_time_left(self) -> None:
        try:
            line = self.query_one("#agent_ask_countdown", Static)  # type: ignore[attr-defined]
        except NoMatches:  # closing
            return
        line.update(self._time_left())

    def on_screen_resume(self) -> None:
        # Uncovered again: a second click on what was over it must not land.
        self._disarm()

    def on_key(self, event: Key) -> None:
        # Nothing is selected and keys arrive: somebody is still typing.
        if self.focused is None and (  # type: ignore[attr-defined]
            event.is_printable or event.key == "enter"
        ):
            self._disarm()

    def _disarm(self) -> None:
        for control in self.query(_AGENT_CONTROLS):  # type: ignore[attr-defined]
            control.disabled = True
        if self._arm_timer is not None:
            self._arm_timer.stop()
        self._arm_timer = self.set_timer(_ARM_SECONDS, self._arm)  # type: ignore[attr-defined]

    def _arm(self) -> None:
        for control in self.query(_AGENT_CONTROLS):  # type: ignore[attr-defined]
            control.disabled = False

    def dismiss(self, result: Any = None) -> Any:
        self._answered = True
        return super().dismiss(result)  # type: ignore[misc]

    def on_unmount(self) -> None:
        # Another screen closing itself pops whatever is on top, maybe this.
        if not self._answered and self.on_lost is not None:
            self.on_lost()

    def action_ignore_key(self) -> None:
        """Swallow a key that must not do anything here."""


class AgentToolConfirmModal(_AgentAskMixin, ToolConfirmModal):
    """Yes/no question for an agent's request; answered on purpose only."""

    BINDINGS = [
        *_IGNORED_KEY_BINDINGS,
        Binding("tab", "select_next", show=False),
        Binding("shift+tab", "select_previous", show=False),
    ]
    AUTO_FOCUS = ""

    def __init__(
        self,
        tool: str,
        args: Optional[Dict[str, Any]] = None,
        note: str = "",
        *,
        seconds: float,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        super().__init__(tool, args, note)
        self._start_window(seconds, clock)

    # Whichever way the keyboard enters the dialog, it reaches Cancel first.
    def action_select_next(self) -> None:
        if not self._select_cancel():
            self.focus_next()

    def action_select_previous(self) -> None:
        if not self._select_cancel():
            self.focus_previous()

    def _select_cancel(self) -> bool:
        if self.focused is not None:
            return False
        cancel = self.query_one("#btn_tool_cancel", Button)
        if cancel.disabled:
            return False
        cancel.focus()
        return True

    def _question(self) -> str:
        return tr(
            "An AI agent connected to your Servonaut account wants to run this tool. "
            "Nothing is selected: click a button, or use Tab and Enter. Escape refuses."
        )


class AgentDangerousToolConfirmModal(_AgentAskMixin, DangerousToolConfirmModal):
    """Typed ``RUN`` question for an agent's request."""

    BINDINGS = [*_IGNORED_KEY_BINDINGS]
    AUTO_FOCUS = ""

    def __init__(
        self,
        tool: str,
        args: Optional[Dict[str, Any]] = None,
        note: str = "",
        *,
        seconds: float,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        super().__init__(tool, args, note)
        self._start_window(seconds, clock)

    def _question(self) -> str:
        return tr(
            "An AI agent connected to your Servonaut account wants to run a "
            "[bold]potentially destructive[/bold] tool. To confirm, click the field "
            "or Tab to it and type [bold]{word}[/bold]. Escape refuses.",
            word=_DANGEROUS_CONFIRM_WORD,
        )

    def _focus_on_open(self) -> None:
        """Nothing: what is being typed must not land in the field."""


def _args_to_show(call: Any) -> Dict[str, Any]:
    """The arguments as they will run, which is what the user approves."""
    from servonaut.services.ai_tool_bridge import command_to_send

    shown_args = dict(call.args)
    checked = command_to_send(call)
    if isinstance(checked, str):
        # Show the text that will run, not the text the model wrote.
        shown_args["command"] = checked
    return shown_args


def _redacted(value: Any, redact: Callable[[str], str]) -> Any:
    """*value* with every text inside it passed through *redact*."""
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, dict):
        return {_redacted(k, redact): _redacted(v, redact) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redacted(item, redact) for item in value]
    return value


async def _ask_on_screen(app: Any, modal: ModalScreen) -> Any:
    """Show *modal* and wait for its answer; ``False`` when it cannot be shown.

    Cancelling the wait closes the prompt, so an answer given afterwards cannot
    look like it did anything.
    """
    try:
        return await app.push_screen_wait(modal)
    except asyncio.CancelledError:
        _close_prompt(app, modal)
        raise
    except Exception:  # pragma: no cover — defensive
        logger.exception("push_screen_wait failed for tool confirm")
        return False


async def _ask_agent_on_screen(app: Any, modal: ModalScreen) -> Optional[bool]:
    """Show *modal* and wait: the answer, or ``None`` when it closed without one.

    Raises when it cannot be shown, so that nobody is said to have declined.
    """
    lost: asyncio.Future = asyncio.get_running_loop().create_future()

    def _lost() -> None:
        if not lost.done():
            lost.set_result(None)

    modal.on_lost = _lost  # type: ignore[attr-defined]
    try:
        answered = app.push_screen(modal, wait_for_dismiss=True)
        await asyncio.wait({answered, lost}, return_when=asyncio.FIRST_COMPLETED)
        return answered.result() is True if answered.done() else None
    except asyncio.CancelledError:
        _close_prompt(app, modal)
        raise


# Requests that expire together while waiting for their turn share one notice.
_NOT_SHOWN_BATCH_SECONDS = 1.0


def build_agent_call_ask(
    app: Any,
) -> Tuple[
    Callable[[Any, float], Awaitable[Optional[bool]]], Callable[[Any, str], None],
]:
    """``(ask, on_notice)`` for requests of AI agents outside the app.

    ``ask(call, seconds)`` must be awaited from a worker; the caller cancels it
    when the time is up. ``on_notice(call, kind)`` tells the user afterwards
    about a request that was ``unanswered``, ``not_shown``, or about questions
    now ``paused``.
    """
    not_shown = 0

    def _warn(message: str) -> None:
        app.notify(message, severity="warning", timeout=10, markup=False)

    def _report_not_shown() -> None:
        nonlocal not_shown
        count, not_shown = not_shown, 0
        _warn(trn(
            "{count} request of an AI agent could not be shown in time, so "
            "nothing was run.",
            "{count} requests of an AI agent could not be shown in time, so "
            "nothing was run.",
            count=count,
        ))

    async def _ask(call: Any, seconds: float) -> Optional[bool]:
        redact = getattr(app, "redact_display_text", None) or str
        # Demo mode: only what is shown changes, not what runs.
        shown_args = {
            key: _redacted(value, redact) for key, value in _args_to_show(call).items()
        }
        kind = (
            AgentDangerousToolConfirmModal
            if call.guard_level == "dangerous"
            else AgentToolConfirmModal
        )
        modal = kind(call.tool, shown_args, note=redact(_note_of(call)), seconds=seconds)
        return await _ask_agent_on_screen(app, modal)

    # A narrow terminal shows two lines of a notice: keep these texts that short.
    def _on_notice(call: Any, kind: str) -> None:
        nonlocal not_shown
        if kind == "not_shown":
            not_shown += 1
            if not_shown == 1:
                app.set_timer(_NOT_SHOWN_BATCH_SECONDS, _report_not_shown)
        elif kind == "paused":
            _warn(tr(
                "AI agent requests are refused without asking for a minute, "
                "because you declined several."
            ))
        else:
            _warn(tr(
                "Nobody answered an AI agent in time. Not run: {tool}",
                tool=call.tool,
            ))

    return _ask, _on_notice


def build_modal_confirm(
    app: Any,
    *,
    offer_allow_all: Union[bool, Callable[[Any], bool]] = False,
    requester: str = "Servonaut AI",  # not-ui: product name
) -> Callable[[Any], Awaitable[Any]]:
    """Confirm callback that pushes the right modal and awaits the answer.

    With *offer_allow_all* (``True``, or a rule that decides per call) the
    yes/no dialog also offers "Allow all for this chat", whose answer
    (``ALLOW_ALL_FOR_CHAT``) is returned as it is; every other answer is a
    bool. *requester* names who asks in the dialog.

    Must be awaited from a worker (``push_screen_wait``). When the awaiting
    task is cancelled — the tool bridge's confirmation deadline passed, or
    the chat turn was cancelled — the prompt is closed so an answer given
    afterwards cannot look like it did anything.
    """

    async def _confirm(call: Any) -> bool:
        shown_args = _args_to_show(call)
        if call.guard_level == "dangerous":
            # Typed-RUN calls are asked one by one, always.
            offered = False
            modal: ModalScreen[Any] = DangerousToolConfirmModal(
                call.tool, shown_args, note=_note_of(call), requester=requester,
            )
        else:
            offered = bool(offer_allow_all(call) if callable(offer_allow_all) else offer_allow_all)
            modal = ToolConfirmModal(
                call.tool, shown_args, note=_note_of(call),
                offer_allow_all=offered, requester=requester,
            )
        result = await _ask_on_screen(app, modal)
        from servonaut.services.chat_tools import ALLOW_ALL_FOR_CHAT

        if offered and result == ALLOW_ALL_FOR_CHAT:
            return ALLOW_ALL_FOR_CHAT
        return result is True

    return _confirm


def _close_prompt(app: Any, modal: ModalScreen) -> None:
    """Close *modal*, at once or when it is on top again; never raises."""
    try:
        modal.expire()  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001 — best-effort cleanup
        logger.debug("Could not close an expired tool prompt", exc_info=True)


__all__ = [
    "ToolConfirmModal",
    "DangerousToolConfirmModal",
    "AgentToolConfirmModal",
    "AgentDangerousToolConfirmModal",
    "build_agent_call_ask",
    "build_modal_confirm",
]
