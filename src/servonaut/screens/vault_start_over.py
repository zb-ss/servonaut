"""Start over: remove a personal vault nothing can open, and get an empty one.

The steps: read what is removed, give up whatever could still have opened it,
type the vault's name, then see what happened. Every fact comes from the same
service calls as ``servonaut vault start-over``; one that could not be read is
said, never guessed. Nothing is sent before the last button.
"""
from __future__ import annotations

import logging
import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Optional

from textual import on
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.css.query import NoMatches
from textual.widgets import Button, Checkbox, Footer, Input, Static

from servonaut.i18n import tr, trc, trn
from servonaut.screens._busy_work import BusyWork
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.screens._vault_command_words import failure_words, said_words
from servonaut.services.vault.display import terminal_safe
from servonaut.services.vault.errors import (
    EarlierRemovalFinished,
    StartOverRefused,
    loggable_failure,
)
from servonaut.services.vault.removed_keys import short_id
from servonaut.services.vault.start_over import (
    CONFIRM_PHRASE,
    RemovalCounts,
    StartOverConfirmation,
    StartOverResult,
    StartOverReview,
    held_ssh_keys,
)
from servonaut.utils import demo_display
from servonaut.utils.markup import literal
from servonaut.widgets.action_button import ActionButton, ActionRow
from servonaut.widgets.busy_indicator import BusyIndicator
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.tick_boxes import TickBox
from servonaut.widgets.workspace.controls import WorkspaceControls
from servonaut.widgets.workspace.screen import WorkspaceScreen

logger = logging.getLogger(__name__)

# What the Vault screen is asked to do once this screen closes.
IMPORT_SSH = "import_ssh"
MEMORY_SYNC = "memory_sync"


@dataclass(frozen=True)
class AfterStartOver:
    """The next action, and the vault it is meant for when it needs one."""

    action: str
    vault_id: Optional[str] = None


_TYPE_LABELS = (
    (("ssh_key",), tr("SSH keys")), (("secret",), tr("Secrets")),
    (("memory_key", "config_sync_key"), tr("Servonaut keys")), (("break_glass",), tr("Break-glass keys")),
)
_SECOND_FACTOR = ("mfa_required", "step_up_required")

# The buttons of each step, the one that changes nothing first: it gets the focus.
_BUTTONS = {
    "loading": ("vso_cancel",),
    "failed": ("vso_cancel", "vso_retry"),
    "review": ("vso_cancel", "vso_continue"),
    "give_up": ("vso_keep", "vso_without"),
    "name": ("vso_back", "vso_remove"),
    "removing": (),
    "done": ("vso_close", "vso_import", "vso_memory"),
    "not_created": ("vso_close", "vso_create"),
    "unknown": ("vso_retry", "vso_close"),
}
# The answers that leave it open whether the vault is still there.
_UNSETTLED = ("outcome_unknown", "outcome_pending")


class VaultStartOverScreen(ButtonKeysMixin, WorkspaceScreen):
    """Full-screen review, confirmation and result of starting over."""

    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 64
    CONTENT_NARROW_WIDTH = 110

    DEFAULT_CSS = """
    VaultStartOverScreen #vso_heading { height: auto; }
    VaultStartOverScreen #vso_keys { height: auto; margin: 1 0; }
    VaultStartOverScreen #vso_keys > Checkbox { width: 1fr; height: auto; }
    VaultStartOverScreen #vso_actions { height: auto; }
    VaultStartOverScreen #vso_boxes { height: 1fr; }
    VaultStartOverScreen #vso_boxes > VerticalScroll { border-subtitle-color: $text-muted; }
    VaultStartOverScreen #vso_main { width: 1fr; height: 1fr; border: round $border-blurred; padding: 0 1; }
    VaultStartOverScreen #vso_side { width: 52; height: 1fr; border: round $border-blurred; padding: 0 1; }
    VaultStartOverScreen.-content-narrow #vso_boxes { layout: vertical; }
    VaultStartOverScreen.-content-narrow #vso_side { width: 1fr; height: auto; max-height: 7; }
    """

    BINDINGS = [
        Binding("escape", "back", tr("Back"), show=True),
        # The arrows move through the boxes while the focus stays on a button.
        Binding("up", "scroll_body(-1)", tr("Scroll"), key_display="↑↓"),
        Binding("down", "scroll_body(1)", tr("Scroll"), show=False),
        Binding("pageup", "scroll_page(-1)", tr("Page up"), show=False),
        Binding("pagedown", "scroll_page(1)", tr("Page down"), show=False),
        Binding("home", "scroll_end(-1)", tr("Top"), show=False),
        Binding("end", "scroll_end(1)", tr("End"), show=False),
        Binding("ctrl+s", "press_button('vso_continue')", tr("Continue"), show=True),
        Binding("r", "press_button('vso_retry')", tr("Retry"), show=False),
        Binding("p", "press_button('vso_import')", tr("Import SSH"), show=False),
        Binding("m", "press_button('vso_memory')", tr("Memory Sync"), show=False),
        Binding("c", "press_button('vso_create')", tr("Create vault"), show=False),
    ]

    def __init__(self, vault_id: str) -> None:
        super().__init__()
        self._vault_id = vault_id
        self._step = "loading"
        self._review: Optional[StartOverReview] = None
        self._result: Optional[StartOverResult] = None
        self._gives_up = False
        # One per printed key asked about, each with its label: a newer vault only.
        self._ticks: list[tuple[Checkbox, Optional[tuple[str, str, str]]]] = []
        # An earlier request removed the vault: the notice says so already.
        self._finished_earlier = False
        self._was_covered = False
        # Whether a box holds more than it shows: the scroll keys are there only then.
        self._scrollable = False
        # A sentence above the step: why the person is back here.
        self._notice = ""
        self._failure = ""
        self._work = BusyWork(self, "#vso_busy", display=self._scrub)

    # -- layout ---------------------------------------------------------------

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls(tr("Vault"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            with Vertical(id="vso_content", classes="workspace-content"):
                with Horizontal(id="vso_heading"):
                    yield Static(tr("Start over with an empty vault"), classes="screen-title")
                    yield Static("", id="vso_account", classes="screen-status", markup=False)
                yield Static("", id="vso_step", classes="screen-description", markup=False)
                yield BusyIndicator(id="vso_busy")
                with Horizontal(id="vso_boxes"):
                    with VerticalScroll(id="vso_main"):
                        yield Static("", id="vso_text", markup=False)
                        yield Vertical(id="vso_keys")
                        yield Input(id="vso_name")
                        yield Static("", id="vso_more", markup=False)
                    with VerticalScroll(id="vso_side"):
                        yield Static("", id="vso_side_text", markup=False)
                with ActionRow(id="vso_actions"):
                    yield ActionButton(tr("Cancel"), "esc", id="vso_cancel")
                    yield ActionButton(tr("Keep the vault"), "esc", id="vso_keep")
                    yield ActionButton(tr("Back"), "esc", id="vso_back")
                    yield ActionButton(tr("Close"), "esc", id="vso_close")
                    yield ActionButton(tr("Continue"), "ctrl+s", id="vso_continue")
                    yield ActionButton(tr("Retry"), "r", id="vso_retry")
                    yield Button(tr("Start over without it"), id="vso_without", variant="error")
                    yield Button(tr("Remove vault and start over"), id="vso_remove", variant="error")
                    yield ActionButton(tr("Import SSH"), "p", id="vso_import")
                    yield ActionButton(tr("Memory Sync"), "m", id="vso_memory")
                    yield ActionButton(tr("Create vault"), "c", id="vso_create")
        yield Footer()

    def on_mount(self) -> None:
        if self.is_being_dismantled():
            return
        for box in (self.query_one("#vso_main"), self.query_one("#vso_side")):
            for measure in ("virtual_size", "show_vertical_scrollbar"):
                self.watch(box, measure, self._queue_scroll_hints)
        self._load()

    def _queue_scroll_hints(self) -> None:
        if self.is_attached:
            self.call_after_refresh(self._sync_scroll_hints)

    def _sync_scroll_hints(self) -> None:
        """A box that holds more than it shows says so on its frame."""
        scrollable = False
        for box in self.query("#vso_main, #vso_side"):
            more = box.allow_vertical_scroll and box.max_scroll_y > 0
            box.border_subtitle = tr("Scroll for all details") if more else ""
            scrollable = scrollable or more
        if scrollable != self._scrollable:
            self._scrollable = scrollable
            self.refresh_bindings()

    # -- scrolling -------------------------------------------------------------

    def _boxes(self, direction: int) -> list[VerticalScroll]:
        """The boxes as one text: down goes through the first, then the second; up goes back."""
        boxes = list(self.query("#vso_main, #vso_side").results(VerticalScroll))
        return boxes if direction > 0 else boxes[::-1]

    def _scroll_on(self, direction: int, rows: Optional[int] = None) -> None:
        for box in self._boxes(direction):
            left = box.max_scroll_y - box.scroll_y if direction > 0 else box.scroll_y
            if left > 0:
                step = rows or max(1, box.size.height - 1)
                box.scroll_relative(y=direction * step, animate=False)
                return

    def action_scroll_body(self, direction: int) -> None:
        self._scroll_on(direction, 2)

    def action_scroll_page(self, direction: int) -> None:
        self._scroll_on(direction)

    def action_scroll_end(self, direction: int) -> None:
        for box in self._boxes(direction):
            box.scroll_to(y=box.max_scroll_y if direction > 0 else 0, animate=False)

    def on_screen_suspend(self) -> None:
        self._was_covered = True

    def on_screen_resume(self) -> None:
        # Back from another screen: what was read before may be old.
        covered, self._was_covered = self._was_covered, False
        if covered and self._step == "review":
            self._load()

    # -- leaving --------------------------------------------------------------

    def action_back(self) -> None:
        if self._step == "removing":
            self.app.notify(self.navigation_hold_reason() or "", severity="warning", markup=False)
            return
        if self._step == "name":
            self._show("review")
            return
        self.dismiss(None)

    def navigation_hold_reason(self) -> str | None:
        """Leaving while the removal runs would cut it off halfway."""
        if self._step == "removing":
            return tr("Wait for the vault changes to finish before leaving.")
        return None

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        if action == "press_button" and parameters and parameters[0] not in _BUTTONS[self._step]:
            return False
        if action.startswith("scroll_") and not self._scrollable:
            return False
        return super().check_action(action, parameters)

    # -- service calls ---------------------------------------------------------

    def _service(self) -> Any:
        return getattr(self.app, "vault_command_service", None)

    def _load(self, *, then: str = "") -> None:
        self._show("loading")
        self.run_worker(self._read(then), group="vault_start_over", exclusive=True)

    async def _read(self, then: str) -> None:
        """Read the review; *then* ``continue`` goes on when nothing changed."""
        service = self._service()
        if service is None:
            self._fail(tr("Sign in to use the vault."))
            return
        shown = self._review
        try:
            with self._work.running(tr("Reading what would be removed…")):
                review = await service.start_over_review(
                    self._vault_id, servers=demo_display.real_fleet_rows(self.app) or [],
                )
        except EarlierRemovalFinished as finished:
            await self._finish_earlier(finished.result)
            return
        except Exception as exc:  # noqa: BLE001 - said on screen, with a way to try again
            logger.info("Could not read the vault to start over (%s)", loggable_failure(exc))
            if isinstance(exc, StartOverRefused) and exc.code in _UNSETTLED:
                # Still not known: the same step, with its way to look again.
                self._failure = self._unsettled_text(exc.code)
                self._show("unknown")
                return
            self._fail(self._refusal_text(exc, tr("Could not read what would be removed ({reason}).",
                                                  reason=failure_words(self.app, exc))))
            return
        self._review = review
        if then == "continue" and shown is not None and _removes(shown) != _removes(review):
            self._notice = tr("The vault changed while you were reading. Nothing was removed: read it again.")
            then = ""
        if then == "continue":
            self._gives_up = False
            # Of a newer vault the printed keys are asked about even where none is listed.
            self._show("give_up" if review.give_up or review.newer else "name")
        else:
            self._show("review")

    async def _finish_earlier(self, result: StartOverResult) -> None:
        """An earlier request did remove the vault: only the new one is owed."""
        self._notice = tr("Your old personal vault was already removed. Finishing on this computer.")
        self._result = result
        self._finished_earlier = True
        self._show("removing")
        await self._make_new_vault()

    async def _remove(self) -> None:
        service, review = self._service(), self._review
        if service is None or review is None:
            return
        typed = self.query_one("#vso_name", Input).value
        self._notice = ""
        self._show("removing")
        confirmation = StartOverConfirmation(
            vault_id=review.vault_id, version=review.version, record_hash=review.record_hash,
            would_remove=review.would_remove, items_by_type=review.items_by_type,
            ssh_key_fingerprints=review.ssh_key_fingerprints, give_up=review.give_up,
            recovery_key_labels=review.recovery_key_labels, gives_up=self._gives_up,
            lost_keys=review.recovery_keys if self._gives_up else (),
            typed_name=review.confirm_word if self._typed_matches(typed) else typed,
            # Made afterwards, so that the removal is known before anything else can fail.
            create_new_vault=False,
        )
        try:
            with self._work.running(tr("Removing the vault…")):
                self._result = await service.start_over(confirmation)
        except StartOverRefused as refused:
            logger.info("Starting over was refused (%s)", refused.code)
            if refused.code in _UNSETTLED:
                self._failure = self._unsettled_text(refused.code)
                self._show("unknown")
            elif refused.code == "version_conflict":
                self._notice = tr("The vault changed while you were reading. Nothing was removed: read it again.")
                self._load()
            else:
                self._fail(self._refusal_text(refused, tr("Starting over didn't happen: {reason}.",
                                                          reason=said_words(self.app, str(refused)))))
            return
        except Exception as exc:  # noqa: BLE001 - whether it was sent is not known here
            logger.warning("Starting over failed (%s)", loggable_failure(exc))
            self._failure = tr(
                "Could not tell what happened ({reason}). Look again: it checks first.",
                reason=failure_words(self.app, exc),
            )
            self._show("unknown")
            return
        await self._make_new_vault()

    async def _make_new_vault(self) -> None:
        service, result = self._service(), self._result
        with self._work.running(tr("Creating your new vault…")):
            try:
                self._result = await service.create_vault_after_start_over(result)
            except Exception as exc:  # noqa: BLE001 - the removal happened; only this is owed
                logger.warning("Could not create the new vault (%s)", loggable_failure(exc))
                self._result = StartOverResult(
                    vault_id=result.vault_id, outcome=result.outcome, removed=result.removed,
                    new_vault="failed", new_vault_error=failure_words(self.app, exc),
                )
        self._show("not_created" if self._result.new_vault == "failed" else "done")

    # -- buttons ---------------------------------------------------------------

    @on(Button.Pressed, "#vso_cancel, #vso_keep, #vso_close")
    def _close(self) -> None:
        self.dismiss(None)

    @on(Button.Pressed, "#vso_back")
    def _previous(self) -> None:
        self._show("review")

    @on(Button.Pressed, "#vso_continue")
    def _continue(self) -> None:
        self._notice = ""
        self._load(then="continue")

    @on(Button.Pressed, "#vso_retry")
    def _retry(self) -> None:
        self._notice = ""
        self._load()

    @on(Button.Pressed, "#vso_without")
    def _give_up(self) -> None:
        if self._step != "give_up" or not self._all_ticked():
            return
        self._gives_up = True
        self._show("name")

    @on(Checkbox.Changed)
    def _key_answered(self) -> None:
        if self._step == "give_up":
            self.query_one("#vso_without", Button).disabled = not self._all_ticked()

    def _all_ticked(self) -> bool:
        return all(box.value for box, _key in self._ticks)

    def _ask_about_keys(self) -> None:
        """One checkbox for each printed key, and one for any other: none is ticked."""
        review = self._review
        asked: list[Optional[tuple[str, str, str]]] = [*review.recovery_keys, None] if review.newer else []
        self._ticks = [(TickBox(literal(self._scrub(self._key_question(key)))), key) for key in asked]
        holder = self.query_one("#vso_keys", Vertical)
        holder.remove_children()
        holder.mount_all([box for box, _key in self._ticks])

    def _key_question(self, key: Optional[tuple[str, str, str]]) -> str:
        if key is None:
            if self._review.recovery_keys:
                return tr("I have no other printed recovery key for this vault (starts with SVTR2-)")
            return tr("I no longer have a printed recovery key for this vault (starts with SVTR2-)")
        escrow_id, _public, label = key
        shown = tr("(hidden)") if self._redactor() is not None else terminal_safe(short_id(escrow_id))
        if label:
            return tr("I no longer have the printed key of “{label}” ({id})", label=self._shown_name(label), id=shown)
        return tr("I no longer have the printed key with the ID {id}", id=shown)

    @on(Button.Pressed, "#vso_remove")
    def _confirm(self) -> None:
        if self._step == "name" and self._name_matches():
            self.run_worker(self._remove(), group="vault_start_over", exclusive=True)

    @on(Button.Pressed, "#vso_create")
    async def _create_again(self) -> None:
        if self._step != "not_created":  # a second press that was already on its way
            return
        self._show("removing")
        self.run_worker(self._make_new_vault(), group="vault_start_over", exclusive=True)

    @on(Button.Pressed, "#vso_import")
    def _import(self) -> None:
        self.dismiss(AfterStartOver(IMPORT_SSH, self._result.new_vault_id))

    @on(Button.Pressed, "#vso_memory")
    def _memory_sync(self) -> None:
        self.dismiss(AfterStartOver(MEMORY_SYNC))

    @on(Input.Changed, "#vso_name")
    def _name_changed(self) -> None:
        self.query_one("#vso_remove", Button).disabled = not self._name_matches()

    @on(Input.Submitted, "#vso_name")
    def _name_submitted(self) -> None:
        # Enter never removes by itself: it moves to the button, where a second Enter does.
        if self._name_matches():
            self.query_one("#vso_remove", Button).focus()

    def _name_matches(self) -> bool:
        review = self._review
        return review is not None and self._typed_matches(self.query_one("#vso_name", Input).value)

    # -- drawing ----------------------------------------------------------------

    def _fail(self, message: str) -> None:
        self._failure = message
        self._show("failed")

    def _show(self, step: str) -> None:
        if not self.is_attached:
            return
        if step == "name" and self._step != "name":
            with self.prevent(Input.Changed):
                self.query_one("#vso_name", Input).value = ""
        changed, self._step = step != self._step, step
        try:
            if changed and step == "give_up":
                self._ask_about_keys()
            if changed:  # a new step is read from its beginning
                for box in self._boxes(1):
                    box.scroll_to(y=0, animate=False)
            self._paint()
        except NoMatches:  # the screen is closing
            return
        self.refresh_bindings()
        self._focus_step()

    def _paint(self) -> None:
        step = self._step
        shown = _BUTTONS[step]
        for button in self.query("#vso_actions Button"):
            button.display = button.id in shown
            button.disabled = False
        if step == "review":
            self.query_one("#vso_continue", Button).disabled = self._needs_second_factor()
        if step == "name":
            self.query_one("#vso_remove", Button).disabled = not self._name_matches()
        if step == "give_up":
            self.query_one("#vso_without", Button).disabled = not self._all_ticked()
        if step == "done":
            self.query_one("#vso_memory", Button).display = self._memory_key_went()
            self.query_one("#vso_import", Button).display = self._can_import()
        self.query_one("#vso_name", Input).display = step == "name"
        self.query_one("#vso_keys").display = step == "give_up" and bool(self._ticks)
        for box, key in self._ticks:
            box.label = literal(self._scrub(self._key_question(key)))
        self.query_one("#vso_step", Static).update(literal(self._scrub(self._step_line())))
        self.query_one("#vso_account", Static).update(literal(self._scrub(self._account_line())))
        self.query_one("#vso_text", Static).update(literal(self._scrub("\n".join(self._lines()))))
        side = self._side_lines()
        self.query_one("#vso_side").display = bool(side)
        self.query_one("#vso_side_text", Static).update(literal(self._scrub("\n".join(side))))
        more = self._reminder_lines()
        below = self.query_one("#vso_more", Static)
        below.display = bool(more)
        below.update(literal(self._scrub("\n".join(more))))
        self._queue_scroll_hints()

    def _reminder_lines(self) -> list[str]:
        """Under the boxes of the printed keys, why they matter; where the name is typed, what is said again."""
        review = self._review
        if self._step == "give_up" and review is not None and review.newer:
            return self._newer_key_lines()
        if self._step != "name" or review is None:
            return []
        lines = []
        if review.would_remove.memory_key_retired:
            lines.append(tr("Memory Sync: its key is retired."))
        if review.new_vault_blocker == "identity_exposed":
            lines.append(tr("No new vault can be made with this vault identity."))
        elif review.new_vault_blocker:
            lines.append(tr("No new vault can be made just now."))
        elif not review.can_create_new_vault:
            lines.append(tr("Your plan has no personal vault: no new one is made."))
        if review.earlier_request_unanswered is not None:
            lines.append(tr("An earlier request may still be carried out."))
        return lines

    def _focus_step(self) -> None:
        if self.app.screen is not self:
            return
        if self._step == "name":
            target: Any = self.query_one("#vso_name", Input)
        elif _BUTTONS[self._step]:
            target = self.query_one(f"#{_BUTTONS[self._step][0]}", Button)
        else:
            return
        self.call_after_refresh(target.focus)

    def _scrub(self, text: str) -> str:
        """Redacted in demo mode; every name in *text* is already terminal-safe."""
        redactor = getattr(self.app, "redaction_service", None)
        if getattr(self.app, "demo_mode", False) and redactor is not None:
            return str(redactor.scrub_stream(text))
        return text

    def _redactor(self) -> Any:
        """The demo mode redactor while demo mode is on, else None."""
        return getattr(self.app, "redaction_service", None) if getattr(self.app, "demo_mode", False) else None

    def _shown_name(self, value: object) -> str:
        """A name or label as it may be shown: terminal-safe, a stand-in in demo mode."""
        name = terminal_safe(value)
        redactor = self._redactor()
        return redactor.redact_name(name) if redactor is not None and name else name

    def _server_name(self, value: object) -> str:
        """``name [group]``, with the name hidden in demo mode and the group kept."""
        name, bracket, rest = terminal_safe(value).partition(" [")
        return self._shown_name(name) + bracket + rest

    def _confirm_word(self) -> str:
        """The word as the screen shows it."""
        word = self._review.confirm_word
        return terminal_safe(word) if word == CONFIRM_PHRASE else self._shown_name(word)

    def _typed_matches(self, typed: str) -> bool:
        # In demo mode the screen shows a stand-in, so typing what is shown counts.
        return typed in (self._review.confirm_word, self._confirm_word())

    def refresh_after_demo_toggle(self) -> None:
        if self._step == "name":
            # What was typed may be the name the screen no longer shows.
            self.query_one("#vso_name", Input).value = ""
        self._paint()
        self._work.redraw()

    def _account_line(self) -> str:
        email = getattr(getattr(self.app, "auth_service", None), "account_email", "")
        return tr("Signed in as {email}", email=terminal_safe(email)) if email else ""

    def _step_line(self) -> str:
        if self._review is not None and self._review.newer:
            if self._step == "review":
                return tr("Step 1 of 2 · Read what is removed. Nothing is removed until you type {word}.",
                          word=CONFIRM_PHRASE)
            if self._step == "name":
                return tr("Step 2 of 2 · Type {word}", word=CONFIRM_PHRASE)
        if self._step == "review":
            return tr("Step 1 of 2 · Read what is removed. Nothing is removed until you type the vault's name.")
        if self._step == "give_up":
            return tr("Step 1 of 2 · What you give up")
        if self._step == "name":
            return tr("Step 2 of 2 · Type the vault's name")
        return ""

    def _lines(self) -> list[str]:
        lines = [self._notice, ""] if self._notice else []
        build = {
            "failed": lambda: [self._failure],
            "unknown": lambda: [self._failure],
            "review": self._review_lines,
            "give_up": self._give_up_lines,
            "name": self._name_lines,
            "done": self._done_lines,
            "not_created": self._not_created_lines,
        }.get(self._step)
        return [*lines, *(build() if build else [])]

    def _vault_name(self) -> str:
        return self._shown_name(self._review.vault_name) if self._review.vault_name else tr("Unnamed vault")

    def _review_lines(self) -> list[str]:
        review = self._review
        name = self._vault_name()
        if review.newer:
            why = tr('Your personal vault "{vault}" cannot be opened on this computer with your vault identity.',
                     vault=name)
        elif "recovery_key" in review.give_up:
            why = tr('Your personal vault "{vault}" can only be opened with its own recovery key.', vault=name)
        elif review.give_up:
            why = tr('Your personal vault "{vault}" cannot be opened by this version of Servonaut.', vault=name)
        else:
            why = tr('Your personal vault "{vault}" cannot be opened any more: as far as the Servonaut service '
                     "knows, no device and no recovery key holds its key.", vault=name)
        first: list[str] = []
        way_out: list[str] = []
        if review.newer:
            first = [tr("This computer could not check the vault. What follows is as the Servonaut service "
                        "reports it."), ""]
            # The way to keep what is in it comes before what a removal takes.
            keys = self._newer_key_lines()
            way_out = [*keys, ""] if keys else []
        return [
            *first, f"{why} {tr('Starting over removes it for good.')}", "", *way_out,
            *self._item_lines(), "", *self._server_lines(), "", *self._other_lines(),
        ]

    def _item_lines(self) -> list[str]:
        review = self._review
        lines = [tr("Items ({count}): lost, nobody can read them", count=review.would_remove.items)]
        left = dict(review.items_by_type)
        for types, label in _TYPE_LABELS:
            count = sum(left.pop(item_type, 0) for item_type in types)
            if not count:
                continue
            prints = "  ".join(
                tr("(hidden)") if self._redactor() is not None else terminal_safe(one)
                for one in review.ssh_key_fingerprints)
            lines.append(f"  {label}: {count}" + (f"  {prints}" if types == ("ssh_key",) and prints else ""))
        if sum(left.values()):
            lines.append(f"  {tr('Other items')}: {sum(left.values())}")
        if review.would_remove.items:
            lines.append("  " + tr("Names are encrypted, so only fingerprints can be shown."))
        return lines

    def _server_lines(self) -> list[str]:
        review = self._review
        count = review.would_remove.credential_bindings
        if review.servers is None:
            lines = [tr("Your servers that use a key from this vault ({count}): their names could not be read.",
                        count=count)]
        else:
            lines = [tr("Your servers that use a key from this vault ({count})", count=count)]
            lines += [f"  {self._server_name(server)}" for server in review.servers]
            if review.servers_may_be_incomplete:
                lines.append("  " + tr("This list may be incomplete: the service counts {count}, {listed} are "
                                       "listed.", count=count, listed=len(review.servers)))
        if count:
            lines.append("  " + tr(
                "They lose their chosen vault key. The old public keys stay in authorized_keys on the servers: "
                "remove them there if a lost device could still hold the private keys."))
        return lines

    def _other_lines(self) -> list[str]:
        review = self._review
        counts = review.would_remove
        lines = [
            tr("Config snapshots made with this vault's key ({count}): removed", count=counts.config_snapshots),
            tr("Open exposure warnings ({count}): removed", count=counts.open_exposures),
        ]
        if counts.memory_key_retired:
            lines.append(tr("Memory Sync: its key is retired. Memory already uploaded stays on the service, but "
                            "you can no longer open it."))
        lines += ["", self._afterwards_line()]
        if review.earlier_request_unanswered is not None:
            when = time.strftime("%Y-%m-%d %H:%M", time.localtime(review.earlier_request_unanswered))
            lines += ["", tr("A request to remove this vault was sent on {when} and got no answer. Your vault is "
                             "still there right now, but that request may still be carried out.", when=when)]
        return lines

    def _afterwards_line(self) -> str:
        review = self._review
        if review.new_vault_blocker == "identity_exposed":
            return tr("Afterwards: no new vault can be made with this vault identity. To have one, keep this "
                      "vault for now, choose Reset identity on the Vault screen and then start over.")
        if review.new_vault_blocker:
            return tr("Afterwards: a new personal vault cannot be made just now. Keep this vault and try again "
                      "later, or remove it and create the new one later.")
        if review.can_create_new_vault:
            return tr("Afterwards: a new empty personal vault is created for you.")
        return tr("Afterwards: your plan does not include a personal vault. You can remove the old one, but you "
                  "cannot create a new one.")

    def _newer_key_lines(self) -> list[str]:
        """What a printed key of a newer vault can and cannot do; nothing where none is at stake."""
        review = self._review
        lines = []
        if "recovery_key" in review.give_up:
            lines.append(tr(
                "This vault has its own recovery key. It starts with SVTR2- and was shown once, when it was set "
                "up. Servonaut cannot open this vault with that recovery key after an identity reset yet. A later "
                "version may be able to. If you want to wait for it, keep the vault. Removing the vault ends that "
                "chance for good."))
        if review.recovery_started:
            lines.append(tr("A recovery of this vault was started on this computer and its result is not known."))
        return lines

    def _side_lines(self) -> list[str]:
        review = self._review
        if self._step not in ("review", "name") or review is None:
            return []
        if self._step == "name":
            counts = review.would_remove
            return [tr('Removes your personal vault "{vault}" for good.', vault=self._vault_name()),
                    self._counts_line(counts)]
        lines = [
            tr("Can anything still open it?"),
            "  " + tr("Your devices: no"),
            "  " + (tr("Vault recovery key: one was set up") if "recovery_key" in review.give_up
                    else tr("Vault recovery key: none was set up")),
            "  " + (tr("This computer: holds a recovered key this version cannot use")
                    if "recovered" in review.give_up else tr("This computer: no")),
            tr("This cannot be undone."),
        ]
        if self._needs_second_factor():
            lines = [*self._second_factor_lines(), "", *lines]
        return lines

    def _needs_second_factor(self) -> bool:
        review = self._review
        return review is not None and "recovery_key" in review.give_up and review.mfa_required

    def _second_factor_lines(self) -> list[str]:
        lines = [tr("Removing it needs a recent second factor.")]
        if _uses_sync_passphrase(self.app):
            lines.append(tr("Signing out makes this computer forget your Memory Sync passphrase. Have it ready, "
                            "or leave this for later."))
        lines.append(tr("Open Account / login, choose Logout, then Login with servonaut.dev and confirm your "
                        "second factor in the browser. Then open this again."))
        return lines

    def _refusal_text(self, exc: BaseException, otherwise: str) -> str:
        if isinstance(exc, StartOverRefused) and exc.code in _SECOND_FACTOR:
            return "\n".join(self._second_factor_lines())
        if isinstance(exc, StartOverRefused) and exc.code == "no_local_identity":
            return tr("Nothing was removed. This computer has no vault identity yet. Close this page: the Vault "
                      "screen shows how to add this computer, recover or reset the identity.")
        # Where only the library is missing, the refusal itself says so.
        if isinstance(exc, StartOverRefused) and exc.code == "needs_update" and not exc.needs_library:
            return tr("Your personal vault uses the new vault format. Update Servonaut on this computer to open it.")
        return otherwise

    def _give_up_lines(self) -> list[str]:
        review = self._review
        if review.newer:  # the boxes come first, so that they are in view
            return [
                tr("Tick each line to go on. If you still have one of these printed keys, keep the vault."),
                tr("A printed key that starts with SVTR1- does not open this vault."),
            ]
        lines: list[str] = []
        if "recovery_key" in review.give_up:
            lines += [tr(
                "This vault has its own recovery key. It starts with SVTR1- and was shown once, when it was set "
                "up. Servonaut cannot yet open a personal vault with it after an identity reset. Keep the vault "
                "if you want to wait until it can. Starting over makes that key worthless."), ""]
        if "recovered" in review.give_up:
            lines += [tr(
                "Your vault identity holds a key to this vault that was recovered with a recovery key. This "
                "version of Servonaut cannot open it yet. Keep the vault if you want to wait for one that can."),
                ""]
        if review.recovery_key_labels:
            labels = ", ".join(self._shown_name(label) or tr("(no label)") for label in review.recovery_key_labels)
            lines.append(tr("Recovery keys of this vault: {labels}", labels=labels))
        return lines

    def _name_lines(self) -> list[str]:
        word = self._confirm_word()
        ask = (tr("Type {word} to continue:", word=word) if self._review.confirm_word == CONFIRM_PHRASE
               else tr('Type the vault\'s name, {word}, to continue:', word=word))
        return [ask, tr("The button works once it matches.")]

    @staticmethod
    def _counts_line(counts: RemovalCounts) -> str:
        return ", ".join((
            trn("{count} item", "{count} items", count=counts.items),
            trn("{count} server key choice", "{count} server key choices", count=counts.credential_bindings),
            trn("{count} config snapshot", "{count} config snapshots", count=counts.config_snapshots),
            trn("{count} exposure warning", "{count} exposure warnings", count=counts.open_exposures),
        )) + "."

    @staticmethod
    def _unsettled_text(code: str) -> str:
        if code == "outcome_pending":
            return tr("The Servonaut service did not answer. Your vault is still there right now, but the request "
                      "may still be carried out. Look again in a few minutes before you decide anything.")
        return tr("We could not tell whether your vault was removed: the Servonaut service did not answer. "
                  "Nothing else was changed on this computer. Look again: it checks first.")

    def _removed_line(self) -> str:
        result = self._result
        if result.outcome == "already_removed":
            return tr("Your personal vault was already removed.")
        if result.removed is None:
            return tr("Your personal vault was removed. The service's answer was lost, so how many things went "
                      "with it is unknown.")
        return tr("Removed: {counts}", counts=self._counts_line(result.removed))

    def _memory_key_went(self) -> bool:
        removed = self._result.removed if self._result else None
        return removed is None or bool(removed.memory_key_retired)

    def _can_import(self) -> bool:
        result = self._result
        return result.new_vault == "created" or (result.new_vault == "exists" and not result.new_vault_closed)

    def _done_lines(self) -> list[str]:
        result = self._result
        lines = [] if self._finished_earlier else [self._removed_line()]
        if result.new_vault == "created":
            lines += [tr("New vault: Personal (empty)"), "", trc("heading above the next steps", "Next"),
                      "  • " + tr("Import your SSH keys again, then choose a key for your servers.")]
        elif result.new_vault == "exists":
            lines += [tr('You already have a new personal vault: "{name}".',
                         name=self._shown_name(result.new_vault_name)), "", trc("heading above the next steps", "Next")]
            lines.append("  • " + (
                tr("Import your SSH keys into it, then choose a key for your servers.") if self._can_import()
                else tr("It can't be opened on this computer: see what the Vault screen says about it.")))
        else:
            if result.new_vault == "not_in_plan":
                lines.append(tr("Your plan does not include a personal vault, so none was created."))
            else:
                lines.append(tr("The new vault was not made: {reason}.",
                                reason=terminal_safe(result.new_vault_error or result.new_vault)))
            lines += ["", trc("heading above the next steps", "Next")]
        if self._memory_key_went():
            lines.append("  • " + tr("Memory Sync: set it up again; this computer then uploads its memory again."))
        if result.removed is None or result.removed.config_snapshots:
            lines.append("  • " + tr("Config sync: your next upload makes a new key."))
        lines += self._old_key_lines()
        return lines

    def _old_key_lines(self) -> list[str]:
        """Said whenever the removed vault held SSH keys, or nothing tells whether it did."""
        review = self._review
        if review is not None and not held_ssh_keys(review.items_by_type):
            return []
        servers = (review.servers or ()) if review is not None else ()
        names = ", ".join(self._server_name(server) for server in servers)
        if names:
            return ["  • " + tr("On {servers}: remove the old public keys from authorized_keys.", servers=names)]
        return ["  • " + tr("On your servers: remove the old public keys from authorized_keys.")]

    def _not_created_lines(self) -> list[str]:
        reason = terminal_safe(self._result.new_vault_error or "")
        return [
            *([] if self._finished_earlier else [self._removed_line(), ""]),
            tr("The old vault is removed, but the new one was not created yet ({reason}). Nothing else is lost "
               "by waiting.", reason=reason),
        ]


def _removes(review: StartOverReview) -> tuple[Any, ...]:
    """What the person agreed to: a change in any of it needs a new reading."""
    return (
        review.version, review.record_hash, review.would_remove, dict(review.items_by_type),
        sorted(review.ssh_key_fingerprints), set(review.give_up), sorted(review.recovery_key_labels),
        review.vault_name, review.servers, review.servers_may_be_incomplete, review.can_create_new_vault,
        sorted(review.recovery_keys), review.recovery_started, review.new_vault_blocker,
    )


def _uses_sync_passphrase(app: Any) -> bool:
    """Whether Memory Sync on this computer keeps its key under a passphrase."""
    try:
        if app.config_manager.get().memory.sync_disabled is True:
            return False
        sync = getattr(app, "memory_sync_service", None)
        if sync is None:
            return False
        if getattr(sync, "is_configured", False) is True:
            return getattr(sync, "key_source", None) != "vault"
        custody = getattr(app, "memory_key_custody", None)
        user_id = getattr(getattr(app, "auth_service", None), "user_id", None)
        if custody is not None and custody.marker_says_vault(user_id) is True:
            return False
        return sync.is_enrolled_locally() is True
    except Exception as exc:  # noqa: BLE001 - a warning that cannot be worked out is left out
        logger.info("Could not tell how Memory Sync keeps its key (%s)", loggable_failure(exc))
        return False
