"""The screen that upgrades a vault to the newer format."""
from __future__ import annotations

import asyncio
import logging
from collections.abc import Mapping
from typing import Any, Optional

from textual import on
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.content import Content
from textual.css.query import NoMatches
from textual.widgets import Button, Footer, Input, Static

from servonaut.i18n import tr
from servonaut.screens._busy_work import BusyJob, BusyWork
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.screens._close_when_shown import CloseWhenShownMixin
from servonaut.screens._numbers_hidden import numbers_hidden_sentence, refuse_hidden_numbers
from servonaut.screens._read_through import ReadThrough, read_first_hint
from servonaut.screens._vault_command_words import failure_words, said_words
from servonaut.screens._vault_questions import VaultQuestions
from servonaut.screens._vault_recovery_keys_part import made_notes, made_sentence, not_made_sentence
from servonaut.screens._vault_upgrade_words import (
    Line,
    Words,
    blocker_words,
    gap,
    inset,
    is_blocker,
    line,
    worded_refusal,
)
from servonaut.services.vault import upgrade
from servonaut.services.vault.display import no_longer_listed_sentence, terminal_safe
from servonaut.services.vault.errors import VaultUserError, loggable_failure
from servonaut.services.vault.team_vault_client import (
    VaultKeyChangeSuperseded,
    VaultKeyChangeUnknown,
    VaultRotationBlockedError,
)
from servonaut.utils.markup import literal
from servonaut.utils.vault_demo import for_demo, learn, learn_ids, stand_in
from servonaut.widgets.action_button import ActionButton, ActionRow
from servonaut.widgets.busy_indicator import BusyIndicator
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace.controls import WorkspaceControls
from servonaut.widgets.workspace.screen import WorkspaceScreen

logger = logging.getLogger(__name__)

#: The buttons of each step, the harmless one first: it takes the focus.
_BUTTONS: dict[str, tuple[str, ...]] = {
    "loading": (),
    "unread": ("vup_close", "vup_retry"),
    "blocked": ("vup_close", "vup_retry"),
    "review": ("vup_later", "vup_continue"),
    "asking": (),
    "name": ("vup_back", "vup_upgrade"),
    "upgrading": (),
    "new_key": (),
    "done": ("vup_close", "vup_members"),
    "failed": ("vup_close", "vup_retry"),
}
#: Steps that leaving would cut off.
_HELD = ("asking", "upgrading", "new_key")


class _Waiting:
    """The busy line of one piece of work, as the question channel changes it."""

    def __init__(self, work: BusyWork) -> None:
        self._work = work
        self._job: Optional[BusyJob] = None

    @property
    def message(self) -> Optional[str]:
        return None if self._job is None else self._job.message

    def say(self, message: str) -> None:
        if self._job is None:
            self._job = self._work.begin(message)
        else:
            self._work.say(self._job, message)

    def stop(self) -> None:
        if self._job is not None:
            self._work.end(self._job)
            self._job = None


class VaultUpgradeScreen(CloseWhenShownMixin, ReadThrough, ButtonKeysMixin, WorkspaceScreen):
    """Review, confirmation and result of upgrading a vault.

    Dismisses with ``"members"`` to show the vault's members, else ``None``.
    Nothing is upgraded without "Upgrade vault": leaving in any other way,
    also while the service waits for the answer, is "not now".
    """

    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 64
    CONTENT_NARROW_WIDTH = 110

    DEFAULT_CSS = """
    VaultUpgradeScreen #vup_heading, VaultUpgradeScreen #vup_actions { height: auto; }
    VaultUpgradeScreen #vup_boxes { height: 1fr; }
    VaultUpgradeScreen #vup_boxes > VerticalScroll {
        border-title-color: $text-muted; border-subtitle-color: $text-muted;
    }
    VaultUpgradeScreen #vup_main { width: 1fr; height: 1fr; border: round $border-blurred; padding: 0 1; }
    VaultUpgradeScreen #vup_side { width: 56; height: 1fr; border: round $border-blurred; padding: 0 1; }
    VaultUpgradeScreen #vup_text, VaultUpgradeScreen #vup_more, VaultUpgradeScreen #vup_side_text { height: auto; }
    VaultUpgradeScreen .vup-line { height: auto; }
    VaultUpgradeScreen .vup-inset { padding-left: 2; }
    VaultUpgradeScreen #vup_fixed, VaultUpgradeScreen #vup_hint { height: auto; padding: 0 1; }
    VaultUpgradeScreen.-content-narrow #vup_boxes { layout: vertical; }
    VaultUpgradeScreen.-content-narrow #vup_side { width: 1fr; }
    VaultUpgradeScreen.-content-narrow #vup_step { margin-bottom: 0; }
    VaultUpgradeScreen.-content-narrow.-urgent #vup_side { height: 3fr; }
    VaultUpgradeScreen.-content-narrow.-urgent #vup_main { height: 2fr; }
    """

    BINDINGS = [
        Binding("escape", "back", tr("Back"), show=True),
        *ReadThrough._SCROLL_BINDINGS,
        Binding("ctrl+s", "press_button('vup_continue')", tr("Continue"), show=True),
        Binding("r", "press_button('vup_retry')", tr("Retry"), show=False),
        Binding("m", "press_button('vup_members')", tr("Members"), show=False),
    ]

    def __init__(self, vault_id: str, name: str, *, personal: bool = False, personal_opens: bool = True) -> None:
        """*name* is the vault's name as the Vault screen has it, not yet prepared for display."""
        super().__init__()
        self._vault_id, self._vault_title, self._personal = vault_id, name, personal
        self._personal_opens = personal_opens
        self._LISTS = ("#vup_main", "#vup_side")
        self._forget_read()
        self._step = "loading"
        self._overview: Optional[upgrade.Overview] = None
        #: The review the person last had in front of them.
        self._seen_code = ""
        #: The service waits here for yes or no; ``None`` outside of that.
        self._answer: Optional[asyncio.Future[bool]] = None
        self._said_no = False
        self._notice = ""
        #: What stopped it: the exception, or blocker codes.
        self._problem: Optional[BaseException] = None
        self._blockers: tuple[str, ...] = ()
        self._nothing_changed = True
        self._result: Optional[dict[str, Any]] = None
        self._already = False
        #: What became of the new recovery key; ``None`` if none was made.
        self._new_key: Optional[tuple[str, Any]] = None
        self._scrollable = False
        self._work = BusyWork(self, "#vup_busy", display=self._scrub)
        self._waiting = _Waiting(self._work)

    # -- words -----------------------------------------------------------------

    def _demo(self) -> bool:
        return bool(getattr(self.app, "demo_mode", False))

    def _scrub(self, value: object) -> str:
        from servonaut.screens.vault import scrub_for_demo

        return scrub_for_demo(self.app, value)

    def _hide_name(self, value: object) -> str:
        """A person's, device's or key's name as it may be shown."""
        return stand_in(self.app, "person", value)

    def _said(self, sentence: str) -> str:
        """A service sentence as this screen says it: the button instead of the command."""
        return said_words(self.app, sentence)

    def vault_names(self) -> list[str]:
        """The names this review holds: a command inside one is part of the name."""
        if self._overview is None:
            return [str(self._vault_title)]
        in_full = self._overview.in_full if isinstance(self._overview.in_full, Mapping) else {}
        people = [str(value) for row in in_full.get("people") or () for value in row[1:3] if value]
        keys = [str(key.label) for key in self._overview.review.removed_recovery_keys if key.label]
        return [str(self._vault_title), *people, *map(str, self._overview.devices.values()), *keys]

    def _shown_vault(self) -> str:
        return self._scrub(self._vault_title)

    def _learn_names(self) -> None:
        learn(self.app, "vault", str(self._vault_title))
        learn_ids(self.app, self._vault_id)
        if self._overview is None:
            return
        in_full = self._overview.in_full if isinstance(self._overview.in_full, Mapping) else {}
        learn(self.app, "person", *(row[1] for row in in_full.get("people") or ()))
        learn(self.app, "device", *map(str, self._overview.devices.values()))
        for key in self._overview.review.removed_recovery_keys:
            learn(self.app, "key", key.label)

    def _numbers_unread(self) -> bool:
        """A yes would rest on a safety number that demo mode hides."""
        return (self._demo() and self._overview is not None
                and any(person.first_sight for person in self._overview.review.recipients))

    def _words(self) -> Words:
        identity = getattr(getattr(self._service(), "store", None), "identity", None)
        return Words(
            self._overview, show=self._scrub, hide_name=self._hide_name,
            own_id=getattr(identity, "user_id", None), demo=self._demo(), said=self._said)

    # -- layout ----------------------------------------------------------------

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls(tr("Vault"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            with Vertical(id="vup_content", classes="workspace-content"):
                with Horizontal(id="vup_heading"):
                    yield Static("", id="vup_title", classes="screen-title", markup=False)
                    yield Static("", id="vup_account", classes="screen-status", markup=False)
                yield Static("", id="vup_notice", classes="screen-description", markup=False)
                yield Static("", id="vup_step", classes="screen-description", markup=False)
                yield BusyIndicator(id="vup_busy")
                with Horizontal(id="vup_boxes"):
                    with VerticalScroll(id="vup_main"):
                        yield Vertical(id="vup_text")
                        yield Input(id="vup_name")
                        yield Vertical(id="vup_more")
                    with VerticalScroll(id="vup_side"):
                        yield Vertical(id="vup_side_text")
                yield Static("", id="vup_fixed", markup=False)
                yield Static("", id="vup_hint", markup=False)
                with ActionRow(id="vup_actions"):
                    yield ActionButton(tr("Not now"), "esc", id="vup_later")
                    yield ActionButton(tr("Close"), "esc", id="vup_close")
                    yield ActionButton(tr("Back"), "esc", id="vup_back")
                    yield ActionButton(tr("Continue"), "ctrl+s", id="vup_continue")
                    yield ActionButton(tr("Read again"), "r", id="vup_retry")
                    yield Button(tr("Upgrade vault"), id="vup_upgrade", variant="warning")
                    yield ActionButton(tr("Members"), "m", id="vup_members")
        yield Footer()

    def on_mount(self) -> None:
        if self.is_being_dismantled():
            return
        self._watch_lists()
        self._load()

    # -- painting ----------------------------------------------------------------

    def _show(self, step: str) -> None:
        if not self.is_attached:
            return
        changed, self._step = step != self._step, step
        try:
            if changed:  # a new step is read from its beginning
                self._forget_read()
                for box in self._lists():
                    box.scroll_to(y=0, animate=False)
                if step == "name":
                    with self.prevent(Input.Changed):
                        self.query_one("#vup_name", Input).value = ""
            self._paint()
        except NoMatches:  # the screen is closing
            return
        self.refresh_bindings()
        self._focus_step()
        self._queue_look()

    def _paint(self) -> None:
        self._learn_names()
        step = self._step
        title = (tr("Stronger encryption for your personal vault") if self._personal
                 else tr("Stronger encryption for “{vault}”", vault=self._shown_vault()))
        self.query_one("#vup_title", Static).update(literal(title))
        self.query_one("#vup_account", Static).update(literal(self._account_line()))
        notice = self.query_one("#vup_notice", Static)
        notice.update(Content.styled(self._notice, "$warning"))
        notice.display = bool(self._notice) and step == "review"
        self.query_one("#vup_step", Static).update(literal(self._step_line()))
        for button in self.query("#vup_actions Button"):
            button.display = button.id in _BUTTONS[step]
            button.disabled = False
        if step == "done" and (self._personal or self._already):
            self.query_one("#vup_members", Button).display = False
        self.query_one("#vup_retry", ActionButton).set_text(
            tr("Try again") if step == "unread" else tr("Read again"))
        self.query_one("#vup_boxes").display = step != "loading"
        if self._numbers_unread():
            for button in self.query("#vup_continue, #vup_upgrade"):
                button.display = False
        field = self.query_one("#vup_name", Input)
        field.display = step == "name"
        field.placeholder = tr("Upgrade vault works once the name matches")
        self._paint_boxes()
        self.query_one("#vup_hint", Static).display = False  # until the new step was looked at
        self._say_numbers_hidden()
        fixed = self.query_one("#vup_fixed", Static)
        fixed.display = step == "review"
        if step == "review":
            fixed.update(self._words().fixed())
        self._gate()
        for row in self.query(ActionRow):
            row.request_fit()

    def _say_numbers_hidden(self) -> bool:
        """Say why there is no yes, where one is missing because demo mode hides the numbers."""
        if self._step not in ("review", "name") or not self._numbers_unread():
            return False
        hint = self.query_one("#vup_hint", Static)
        hint.update(Content.styled(numbers_hidden_sentence(), "$warning"))
        hint.display = True
        return True

    def _paint_boxes(self) -> None:
        title, main, more, side_title, side, urgent = self._boxes_content()
        self.query_one("#vup_main").border_title = title
        self.query_one("#vup_side").border_title = side_title
        for name, lines in (("#vup_text", main), ("#vup_more", more), ("#vup_side_text", side)):
            holder = self.query_one(name, Vertical)
            holder.remove_children()
            holder.mount_all([
                Static(row.content, classes="vup-line vup-inset" if row.inset else "vup-line", markup=False)
                for row in lines
            ])
            holder.display = bool(lines)
        self.query_one("#vup_side").display = bool(side)
        self._order_boxes(urgent)

    def _order_boxes(self, urgent: bool) -> None:
        """Where the boxes are stacked, what must not be missed comes first."""
        self.set_class(urgent, "-urgent")
        side_first = urgent and self.has_class("-content-narrow")
        first, second = ("#vup_side", "#vup_main") if side_first else ("#vup_main", "#vup_side")
        self.query_one("#vup_boxes").move_child(self.query_one(first), before=self.query_one(second))
        self._LISTS = (first, second)

    def _boxes_content(self) -> tuple[str, list[Line], list[Line], str, list[Line], bool]:
        """``(title, lines, lines under the field, side title, side lines, side first when stacked)``."""
        step = self._step
        if step == "review":
            words = self._words()
            who, other = words.who(), words.what_else()
            if not other:
                who += [gap(), words.nothing_else()]
            # A personal vault with nothing else to change needs no second box for this one line.
            box = who if words.overview.personal and not other else other
            for said in words.no_recovery_key():
                box += [*([gap()] if box else []), said]
            return tr("Who can open the vault"), who, [], tr("What else changes"), other, words.urgent()
        if step == "name":
            words = self._words()
            name = self._shown_vault()
            before, _mark, after = tr("Type the vault's name, {vault}, to upgrade it:", vault="\0").partition("\0")
            asked = Line(Content.assemble(before, (name, "bold"), after))
            return tr("Confirm"), [asked, *words.grave()], [], tr("What happens"), words.what_happens(name), False
        if step == "blocked":
            first = tr("“{vault}” cannot be upgraded from this computer now.", vault=self._shown_vault())
            lines = self._blocked_lines(line(first, "bold"), self._blockers, self._problem)
            return tr("Why not"), lines, [], "", [], False
        if step in ("unread", "failed"):
            return tr("Result"), self._failed_lines(), [], "", [], False
        if step == "done":
            return tr("Result"), self._done_lines(), [], "", [], False
        return tr("Progress"), self._progress_lines(), [], "", [], False

    def _progress_lines(self) -> list[Line]:
        if self._step == "asking":
            return [line(tr("Reading the vault…"))]
        if self._step == "upgrading":
            return [line(tr("Checking once more that nothing changed…")),
                    line(tr("Upgrading “{vault}”…", vault=self._shown_vault()))]
        if self._step == "new_key":
            return [line(tr("The vault was upgraded. Making its new recovery key…"))]
        return []

    def _blocked_lines(
        self, first: Line, codes: tuple[str, ...], problem: Optional[BaseException],
    ) -> list[Line]:
        """*first*, why each blocker stops the upgrade, and what can be done."""
        lines = [first]
        advice = []
        for code in codes:
            why, what = blocker_words(code, personal_opens=self._personal_opens, said=self._said)
            lines += [gap(), line(why, "$warning")]
            if what and what not in advice:
                advice.append(what)
        if problem is not None:
            lines += [gap(), line(self._scrub(failure_words(self.app, problem)), "$warning")]
        if advice:
            lines += [gap(), line(tr("What you can do"), "bold"), *(inset(what) for what in advice)]
        return lines

    def _failed_lines(self) -> list[Line]:
        exc = self._problem
        if exc is None:  # asked, and left as "not now"
            return [line(tr("Nothing was changed."))]
        code = worded_refusal(exc)
        if code:  # a blocker met only now is said as the blocked view says it
            return self._blocked_lines(line(tr("Nothing was changed.")), (code,), None)
        reason = self._scrub(failure_words(self.app, exc))
        if self._step == "unread":
            return [line(tr("The vault could not be read ({reason}).", reason=reason), "$warning")]
        # The service's own sentences say what became of the vault.
        if isinstance(exc, VaultUserError):
            return [line(reason, "$warning")]
        return [line(tr("“{vault}” was not upgraded ({reason}).", vault=self._shown_vault(), reason=reason), "$warning")]

    def _done_lines(self) -> list[Line]:
        if self._already:
            return [line(tr("“{vault}” uses stronger encryption already.", vault=self._shown_vault()), "$success")]
        words = self._words()
        steps = words.next_steps()
        lines = [
            line(tr("“{vault}” now uses stronger encryption.", vault=self._shown_vault()), "bold $success"),
            words.can_open_now(),
            *self._new_key_lines(words),
            *words.cannot_yet(),
            *([gap(), *steps] if steps else []),
        ]
        if gone := no_longer_listed_sentence(for_demo(self.app, (self._result or {}).get("no_longer_listed"))):
            lines += [gap(), line(self._scrub(gone), "$warning")]
        for key in ("reported_items_note", "earlier_change", "state_note"):
            if (self._result or {}).get(key):
                lines += [gap(), line(self._scrub(self._said(self._result[key])), "$warning")]
        return lines

    def _new_key_lines(self, words: Words) -> list[Line]:
        if words.overview.personal:  # it never has a vault recovery key, and nothing reminds of one
            none = line(tr("Your identity recovery key opens it if you lose every device."))
        else:
            none = line(tr("This vault has no recovery key. The Vault screen reminds you."), "$warning")
        if self._new_key is None:
            return [none]
        what, facts = self._new_key
        if what == "failed":
            exc, shown, questions = facts
            if shown and shown[0].was_cancelled:  # "Not now" on the key itself
                return [none]
            return [line(not_made_sentence(
                self.app, exc, shown, questions, self._scrub,
                check=tr("Look under Recovery keys to see whether it is listed.")), "$warning")]
        label, made = facts
        answer = made if isinstance(made, dict) else {}
        if answer.get("listed_as_made", True) is True and answer.get("can_open_vault") is True:
            said = tr("Recovery key that opens it now: “{label}” ({key})",
                      label=words.label(label), key=words.key_id(str(answer.get("escrow_id") or "")))
            return [line(said, "bold"), *(line(note) for note in made_notes(self.app, answer, self._scrub))]
        said = made_sentence(self.app, words.label(label), answer, vault=self._shown_vault(), scrub=self._scrub)
        return [line(said, "$warning")]

    def _step_line(self) -> str:
        if self._step == "review":
            return tr("Step 1 of 2 · Read what changes. Nothing changes until you type the vault's name.")
        if self._step == "name":
            return tr("Step 2 of 2 · Type the vault's name")
        if self._step == "blocked" or (self._step in ("unread", "failed") and self._nothing_changed):
            return tr("Nothing was changed.")
        if self._step == "done":
            return tr("Done")
        return ""

    def _account_line(self) -> str:
        email = getattr(getattr(self.app, "auth_service", None), "account_email", "")
        return tr("Signed in as {email}", email=self._scrub(terminal_safe(email))) if email else ""

    def refresh_after_demo_toggle(self) -> None:
        if self._step == "name":
            # What was typed may be the name the screen no longer shows.
            self.query_one("#vup_name", Input).value = ""
        self._forget_read()
        self._paint()
        self._work.redraw()
        self._queue_look()

    # -- reading it through ------------------------------------------------------

    def on_resize(self) -> None:
        if self._step in ("review", "name"):
            # The order of stacked boxes depends on the width.
            self.call_after_refresh(self._reorder)
        self._queue_look()

    def _reorder(self) -> None:
        if self._step == "review" and self._overview is not None:
            self._order_boxes(self._words().urgent())

    def _looked(self) -> None:
        """Say on a frame that there is more, and open the yes once everything was on screen."""
        scrollable = False
        for box in self._lists():
            more = box.display and box.allow_vertical_scroll and box.max_scroll_y > 0
            box.border_subtitle = tr("Scroll for all details") if more else ""
            scrollable = scrollable or more
        self._gate()
        hint = self.query_one("#vup_hint", Static)
        # Only where there is something to scroll; then kept, so that nothing jumps at the last line.
        if self._say_numbers_hidden():
            pass
        elif self._step in ("review", "name") and scrollable and not self._read_to_end:
            hint.update(Content.styled(read_first_hint(), "$warning"))
            hint.display = True
        if scrollable != self._scrollable:
            self._scrollable = scrollable
            self.refresh_bindings()

    def _gate(self) -> None:
        """Disable the yes until everything was read and, on the name step, the name matches."""
        step = self._step
        self.query_one("#vup_continue", Button).disabled = step == "review" and not self._read_to_end
        self.query_one("#vup_upgrade", Button).disabled = not (
            step == "name" and self._read_to_end and self._typed_matches())

    def _typed_matches(self) -> bool:
        # In demo mode the screen shows a stand-in, so typing what is shown counts.
        return self.query_one("#vup_name", Input).value in (self._vault_title, self._shown_vault())

    def on_input_changed(self, event: Input.Changed) -> None:
        self._gate()

    @on(Input.Submitted, "#vup_name")
    def _name_submitted(self) -> None:
        # Enter never upgrades by itself: it moves to the button, where a second Enter does.
        upgrade_button = self.query_one("#vup_upgrade", Button)
        if self._numbers_unread():
            refuse_hidden_numbers(self.app)
        elif not upgrade_button.disabled:
            upgrade_button.focus()

    def _focus_step(self) -> None:
        if self._step == "name":
            self.query_one("#vup_name", Input).focus()
            return
        for name in _BUTTONS[self._step]:
            self.query_one(f"#{name}", Button).focus()
            return
        self.set_focus(None)

    def action_press_button(self, button_id: str) -> None:
        if button_id == "vup_continue" and self._numbers_unread():
            refuse_hidden_numbers(self.app)  # the key answers where the button is away
            return
        super().action_press_button(button_id)

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        if action == "press_button" and parameters and parameters[0] not in _BUTTONS[self._step]:
            return False
        if action == "press_button" and parameters == ("vup_continue",) and self._numbers_unread():
            return True
        if action.startswith("scroll_") and not self._scrollable:
            return False
        return super().check_action(action, parameters)

    # -- leaving -----------------------------------------------------------------

    def navigation_hold_reason(self) -> str | None:
        """Leaving while the service works would cut it off halfway."""
        if self._step in _HELD:
            return tr("Wait for the vault changes to finish before leaving.")
        return None

    def action_back(self) -> None:
        if self._step in _HELD:
            self.app.notify(self.navigation_hold_reason() or "", severity="warning", markup=False)
        elif self._step == "name":
            self._show("review")
        elif self._step == "review":
            self._not_now()
        else:
            self.dismiss(None)

    def _waits(self) -> bool:
        return self._answer is not None and not self._answer.done()

    def _not_now(self) -> None:
        if self._waits():
            self._said_no = True
            self._answer.set_result(False)  # the service returns, then the screen closes
        else:
            self.dismiss(None)

    # -- service calls -----------------------------------------------------------

    def _service(self) -> Any:
        return getattr(self.app, "vault_command_service", None)

    def _load(self) -> None:
        self._notice, self._problem, self._blockers = "", None, ()
        self._nothing_changed = True
        self._show("loading")
        self.run_worker(self._read(), group="vault_upgrade", exclusive=True)

    async def _read(self) -> None:
        try:
            with self._work.running(tr("Reading the vault…")):
                overview = await self._service().review_upgrade(vault_id=self._vault_id)
        except Exception as exc:  # noqa: BLE001 - every failure is said on the screen
            self._not_read(exc)
            return
        self._overview = overview
        blockers = tuple(overview.review.blockers)
        if "already_upgraded" in blockers:
            self._already = True
            self._show("done")
        elif blockers:
            self._blockers = blockers
            self._show("blocked")
        else:
            self._seen_code = overview.code()
            self._show("review")

    def _not_read(self, exc: Exception) -> None:
        """A refusal is a blocker; anything else failed and may work the next time."""
        if isinstance(exc, upgrade.AlreadyUpgraded):
            self._already = True
            self._show("done")
            return
        code = getattr(exc.__cause__, "code", None)
        if is_blocker(code) and code != "access_unaccounted":  # that sentence names who
            self._blockers = (code,)
            self._show("blocked")
            return
        logger.warning("Could not review the upgrade (%s)", loggable_failure(exc))
        self._problem = exc
        refused = isinstance(exc, VaultUserError) and not isinstance(exc, upgrade.ChangedMeanwhile)
        self._show("blocked" if refused else "unread")

    async def _upgrade(self) -> None:
        questions = VaultQuestions(
            self.app, vault_name=self._vault_title, show=self._scrub, work=self._waiting, key_change=False)
        self._said_no = False
        try:
            self._waiting.say(tr("Reading the vault…"))
            result = await self._service().upgrade_vault(
                vault_id=self._vault_id, confirm=self._agree, ask=questions.ask)
        except upgrade.AlreadyUpgraded:
            self._already = True
            self._show("done")
        except Exception as exc:  # noqa: BLE001 - every failure is said on the screen
            logger.warning("Upgrading a vault failed (%s)", loggable_failure(exc))
            left_alone = questions.declined and isinstance(exc, VaultRotationBlockedError)
            self._problem = None if left_alone else exc
            self._nothing_changed = not isinstance(exc, (VaultKeyChangeUnknown, VaultKeyChangeSuperseded))
            self._show("failed")
        else:
            if result is None:
                if self._said_no:
                    self.dismiss_when_shown(None)
                else:
                    self._problem, self._nothing_changed = None, True
                    self._show("failed")
                return
            self._result = result
            self._waiting.stop()
            if result.get("recovery_key_owed"):
                await self._make_recovery_key()
            self._show("done")
        finally:
            self._waiting.stop()
            self._answer = None

    async def _agree(self, fresh: upgrade.Overview) -> bool:
        """Whether the person says yes to *fresh*; asked by the service, which waits for it."""
        if not self.is_attached:
            return False
        had_items = self._overview is not None and self._overview.items_problem is not None
        self._overview = fresh
        self._answer = asyncio.get_running_loop().create_future()
        self._waiting.stop()
        # A code is salted: two of the same review differ, so it is checked against the review.
        if not fresh.agreed_by(self._seen_code):
            self._seen_code = fresh.code()
            self._notice = (tr("You have decided about the items. This is what the upgrade does now.") if had_items
                            else tr("This changed since you read it. Read it once more."))
            self._show("review")
        else:
            self._show("name")
        said = await self._answer
        if said:
            self._waiting.say(tr("Checking once more that nothing changed…"))
            self._show("upgrading")
        return said

    async def _make_recovery_key(self) -> None:
        """A new recovery key right after the upgrade, which removed the old ones."""
        from servonaut.screens import vault_recovery_keys as dialogs  # it builds on the Vault screen

        self._show("new_key")
        removed = self._overview.review.removed_recovery_keys
        prefill = removed[0].label if len(removed) == 1 and removed[0].label and not self._demo() else ""
        not_now = tr("Not now")
        hint = (tr("Not now: your identity recovery key opens it if you lose every device.")
                if self._overview.personal
                else tr("Not now: the vault has no recovery key. The Vault screen reminds you."))
        self._waiting.stop()  # nothing runs while the person answers
        label = await dialogs.answer_of(self.app, dialogs.VaultRecoveryLabelModal(
            self._shown_vault, prefill=prefill, cancel=not_now, cancel_hint=hint))
        if label is None:
            return
        shown: list[Any] = []
        questions = VaultQuestions(
            self.app, vault_name=self._vault_title, show=self._scrub, work=self._waiting, key_change=False)

        async def confirm(printed: str) -> bool:
            key_id = getattr(printed, "short_id", "")
            dialog = dialogs.NewRecoveryKeyModal(
                printed, vault=self._shown_vault, label=lambda: self._scrub(label), key=lambda: self._scrub(key_id),
                cancel=not_now, cancel_hint=hint)
            shown.append(dialog)
            self._waiting.stop()
            kept = await dialogs.answer_of(self.app, dialog) is True
            if kept:
                self._waiting.say(tr("Registering the recovery key…"))
            return kept

        try:
            self._waiting.say(tr("The vault was upgraded. Making its new recovery key…"))
            made = await self._service().setup_escrow(
                vault_id=self._vault_id, label=label, recovery_confirmation=confirm, ask=questions.ask,
                terminal=True)
        except Exception as exc:  # noqa: BLE001 - the upgrade stands; only the key is missing
            logger.warning("Making the recovery key after an upgrade failed (%s)", loggable_failure(exc))
            self._new_key = ("failed", (exc, shown, questions))
        else:
            self._new_key = ("made", (label, made))

    # -- buttons -----------------------------------------------------------------

    @on(Button.Pressed, "#vup_later")
    def _later(self) -> None:
        self._not_now()

    @on(Button.Pressed, "#vup_close")
    def _close(self) -> None:
        self.dismiss(None)

    @on(Button.Pressed, "#vup_members")
    def _members(self) -> None:
        self.dismiss("members")

    @on(Button.Pressed, "#vup_back")
    def _previous(self) -> None:
        self._show("review")

    @on(Button.Pressed, "#vup_retry")
    def _retry(self) -> None:
        self._load()

    @on(Button.Pressed, "#vup_continue")
    def _continue(self) -> None:
        self._look()
        if self._numbers_unread():
            refuse_hidden_numbers(self.app)
            return
        if self._step != "review" or not self._read_to_end:
            return
        self._notice = ""
        if self._waits():
            self._show("name")
        else:
            self._show("asking")
            self.run_worker(self._upgrade(), group="vault_upgrade", exclusive=True)

    @on(Button.Pressed, "#vup_upgrade")
    def _yes(self) -> None:
        self._look()
        if self._numbers_unread():
            refuse_hidden_numbers(self.app)
            return
        if self._step == "name" and self._waits() and self._read_to_end and self._typed_matches():
            self._answer.set_result(True)
