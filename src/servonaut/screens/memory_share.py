"""ShareInstanceScreen — share a server memory instance with team members.

Tier-gated on ``memory_team_share``.  Allows selecting a team, role, and
module subset, then calls ``TeamMemoryService.share_instance``.

Before sharing, the form lists the members who will be able to read the
server. When the server is already shared with the chosen team it shows that
share instead, with Revoke, Share again and, behind a confirmation, a purge
of the members' copies.

Converted from a ModalScreen to a full Screen so the persistent sidebar
is visible during the workflow — the multi-step nature (team / role /
modules / member key fetch / share) felt out of place as a popup.
"""

from __future__ import annotations

import asyncio
import functools
import logging
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple, Union

from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.content import Content
from textual.containers import Container, Horizontal, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Footer, Label, Select, SelectionList, Static

from servonaut.i18n import tr, trc, trn
from servonaut.screens._binding_guard import check_action_passthrough
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.screens._close_when_shown import CloseWhenShownMixin
from servonaut.screens._demo_resolve import connection_instance
from servonaut.screens.memory_key_change import MemberKeyChangeScreen
from servonaut.services.memory.interfaces import MemoryBackendError
from servonaut.services.memory.shared_view import missing_authored
from servonaut.services.retry_after import is_rate_limited, retry_after_seconds, wait_text
from servonaut.styles import CSS_FILES
from servonaut.utils.markup import literal, message_content, scrub
from servonaut.widgets.action_button import action_label
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.tick_boxes import TickList
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen
from servonaut.widgets.dialogs import DialogActions, DialogBody, DialogFrame, DialogNotificationSpace

logger = logging.getLogger(__name__)

_ROLE_OPTIONS: List[tuple[str, str]] = [
    (tr("Viewer"), "viewer"),
    (tr("Member"), "member"),
    (tr("Admin"), "admin"),
]

# The role of a share as a sentence names it; an unknown one is shown as it is.
_ROLE_WORD = {
    "viewer": trc("role in a sentence", "viewer"),
    "member": trc("role in a sentence", "member"),
    "admin": trc("role in a sentence", "admin"),
}

# Probed modules ticked by default: exactly what earlier releases offered
# (minus a name the server never accepted). Every other module is offered
# UNTICKED, so a default share never exposes more than it used to; widening
# the default is a product decision, not a picker change.
_DEFAULT_SHARED_MODULES = frozenset({"os", "runtimes", "services", "git", "logs"})

# User- and agent-authored modules: notes and findings. Ticked by default,
# because they are what teammates (and their agents) need most; the form says
# what they hold, so the user can untick them. A share that already exists
# never gains them silently: the form offers to add them (one action).
_AUTHORED_MODULES = ["annotations", "findings"]

# Under the module list: what the notes and findings modules hold.
AUTHORED_MODULES_TEXT = tr(
    "annotations and findings are free text written by people and agents "
    "(notes and findings); untick them to keep that text out of the share."
)


# Under the readers: what happens for a member who sets up Memory Sync later.
LATER_MEMBERS_TEXT = tr(
    "Members who set up Memory Sync later can read the snapshots you upload after that; "
    "this form then offers to add them to the ones already shared."
)

# Placeholder values of the team picker; neither names a team.
_NO_TEAM_VALUES = frozenset({"__loading__", "__none__"})


def _shown_names(app: Any, names: List[str]) -> str:
    """Comma-separated names as plain text; stand-ins in demo mode."""
    redaction = getattr(app, "redaction_service", None)
    demo = bool(getattr(app, "demo_mode", False)) and redaction is not None
    separator = trc("between items of a list", ", ")
    return separator.join(redaction.redact_name(n) if demo else n for n in names)


# What the form says about a member the service did not add, by skip reason.
_SKIPPED_WORDING = {
    "key_changed": lambda who: tr(
        "Could not add {who}: their key changed meanwhile. "
        "Review the share to confirm the new key.",
        who=who,
    ),
    "no_memory_key": lambda who: tr(
        "Could not add {who}: no memory key at the moment. "
        "They need to set up Memory Sync again.",
        who=who,
    ),
    "not_eligible": lambda who: tr(
        "Could not add {who}: can no longer read this share.", who=who
    ),
    "unconfirmed": lambda who: tr(
        "Could not add {who}: the service did not confirm it; try again.", who=who
    ),
}


# Why an action failed, as one whole sentence per action and cause.
# A memory key that does not match its fingerprint:
_BAD_KEY_TEXT = {
    "check": lambda who: tr(
        "Could not check the share: the service sent a memory key for {who} that does not "
        "match its fingerprint. Nothing was changed.",
        who=who,
    ),
    "share": lambda who: tr(
        "Share failed: the service sent a memory key for {who} that does not "
        "match its fingerprint. Nothing was changed.",
        who=who,
    ),
    "revoke": lambda who: tr(
        "Revoke failed: the service sent a memory key for {who} that does not "
        "match its fingerprint. Nothing was changed.",
        who=who,
    ),
    "reshare": lambda who: tr(
        "Share again failed: the service sent a memory key for {who} that does not "
        "match its fingerprint. Nothing was changed.",
        who=who,
    ),
    "top_up": lambda who: tr(
        "Could not share the latest snapshots: the service sent a memory key for {who} that "
        "does not match its fingerprint. Nothing was changed.",
        who=who,
    ),
    "purge": lambda who: tr(
        "Could not delete the copies: the service sent a memory key for {who} that does not "
        "match its fingerprint. Nothing was changed.",
        who=who,
    ),
}
# Too many requests:
_RATE_LIMITED_TEXT = {
    "check": lambda wait: tr(
        "Could not check the share: the service is limiting requests; {wait}.", wait=wait
    ),
    "share": lambda wait: tr(
        "Share failed: the service is limiting requests; {wait}.", wait=wait
    ),
    "revoke": lambda wait: tr(
        "Revoke failed: the service is limiting requests; {wait}.", wait=wait
    ),
    "reshare": lambda wait: tr(
        "Share again failed: the service is limiting requests; {wait}.", wait=wait
    ),
    "top_up": lambda wait: tr(
        "Could not share the latest snapshots: the service is limiting requests; {wait}.",
        wait=wait,
    ),
    "purge": lambda wait: tr(
        "Could not delete the copies: the service is limiting requests; {wait}.", wait=wait
    ),
}
# Demo mode, where the service's wording is dropped:
_HIDDEN_REASON_TEXT = {
    "check": tr("Could not check the share. Turn demo mode off to see why."),
    "share": tr("Share failed. Turn demo mode off to see why."),
    "revoke": tr("Revoke failed. Turn demo mode off to see why."),
    "reshare": tr("Share again failed. Turn demo mode off to see why."),
    "top_up": tr("Could not share the latest snapshots. Turn demo mode off to see why."),
    "purge": tr("Could not delete the copies. Turn demo mode off to see why."),
}
# Anything else, with the service's own wording:
_FAILED_TEXT = {
    "check": lambda error: tr("Could not check the share: {error}", error=error),
    "share": lambda error: tr("Share failed: {error}", error=error),
    "revoke": lambda error: tr("Revoke failed: {error}", error=error),
    "reshare": lambda error: tr("Share again failed: {error}", error=error),
    "top_up": lambda error: tr("Could not share the latest snapshots: {error}", error=error),
    "purge": lambda error: tr("Could not delete the copies: {error}", error=error),
}


@dataclass(frozen=True)
class _ShareAction:
    """What one Share, Share again or Review click is about.

    Fixed when the button is pressed: a slow request, a key dialog and the
    retry after it all keep to this, whatever the form shows by then.
    ``modules`` is None for a share of every module.
    """

    team_slug: str
    instance_id: str
    role: str
    modules: Optional[Tuple[str, ...]]
    grant_id: Optional[str] = None


def _failure(exc: Exception) -> str:
    """The error's type (and HTTP status) for a log line; the service's text can name people."""
    status = getattr(exc, "status", None)
    name = type(exc).__name__
    return f"{name} (HTTP {status})" if isinstance(status, int) else name  # not-ui: log text


def _module_options() -> List[tuple[str, str, bool]]:
    """``(label, value, selected)`` rows for the module picker.

    Probed modules come from the prober registry so the picker can never
    drift from the module names the server accepts.
    """
    from servonaut.services.memory.modules import default_module_names

    probed = [
        (m, m, m in _DEFAULT_SHARED_MODULES) for m in default_module_names()
    ]
    authored = [(m, m, True) for m in _AUTHORED_MODULES]
    return probed + authored



class PurgeCopiesModal(ButtonKeysMixin, ModalScreen[bool]):
    """Asks before the members' copies of a shared server are deleted."""

    DEFAULT_CSS = """
    PurgeCopiesModal { align: center middle; }
    PurgeCopiesModal #purge-box {
        width: 64;
        height: auto;
        border: round $error;
        background: $surface;
        padding: 1 2;
    }
    PurgeCopiesModal #purge-btn-row { height: auto; align: center middle; margin-top: 1; }
    PurgeCopiesModal #purge-btn-row Button { margin: 0 1; }
    """

    BINDINGS = [
        Binding("escape", "dismiss(False)", tr("Cancel"), show=True),
        # Cancel stays focused: Enter on arrival never deletes.
        Binding("y", "press_button('purge-btn-confirm')", tr("Delete copies"), show=False),
    ]

    def compose(self) -> ComposeResult:
        self.add_class("dialog-screen")
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(tr("[bold]Delete the members' copies?[/bold]"), id="purge-title"),
            body=DialogBody(Static(
                tr(
                    "This stops the sharing and deletes the copies the team's "
                    "members hold. Your own memory is not touched. They cannot "
                    "read the server again until you share it again."
                ),
                id="purge-text",
            )),
            actions=DialogActions(
                Button(tr("Cancel"), id="purge-btn-cancel"),
                Button(action_label(tr("Delete copies"), "y"), variant="error", id="purge-btn-confirm"),
                id="purge-btn-row",
            ),
            id="purge-box", size="compact", severity="danger",
        )

    def on_mount(self) -> None:
        self.query_one("#purge-btn-cancel", Button).focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "purge-btn-confirm")


class ShareInstanceScreen(CloseWhenShownMixin, ButtonKeysMixin, WorkspaceScreen):
    """Screen for sharing a server memory instance with a team.

    Args:
        instance: Instance dict with ``id``, ``name``, ``provider`` keys.

    On success surfaces a notify and pops back to the previous screen
    (typically Fleet Memory). The grant dataclass is no longer returned
    via dismiss — the only existing caller didn't read it anyway.
    """

    CSS_PATH = CSS_FILES

    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 76
    CONTENT_NARROW_WIDTH = 96

    BINDINGS = [
        Binding("escape", "cancel", tr("Cancel"), show=True),
        # Both buttons sit in the "current share" panel, which shows only for a shared server.
        Binding("k", "press_button('share-btn-keys')", tr("Review keys"), show=True),
        Binding("V", "press_button('share-btn-purge')", tr("Revoke and delete copies"), show=True),
    ]

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        if action == "press_button":
            return super().check_action(action, parameters)
        if self.navigation_focused:
            return super().check_action(action, parameters)
        return check_action_passthrough(self, action, parameters)

    def __init__(self, instance: Dict[str, Any]) -> None:
        super().__init__()
        self._instance = instance
        self._teams: List[Dict[str, Any]] = []
        self._member_pubkeys: List[Any] = []
        self._keys_by_team: Dict[str, List[Any]] = {}
        self._grant: Any = None
        # Members of the live share whose changed key waits for confirmation.
        self._waiting: List[Any] = []
        # Members of the live share who cannot read its newest snapshots yet
        # and can be added without a confirmation (names).
        self._addable: List[str] = []
        # True while an error line is on show: a refresh must not wipe it.
        self._status_locked = False
        self._status_locked_team: Optional[str] = None
        self._observed_team: str = ""
        # The confirmation write in flight; the next one waits for it.
        self._pin_write: Optional["asyncio.Future[None]"] = None

    # ------------------------------------------------------------------
    # Compose
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        name = str(self._instance.get("name") or self._instance.get("id", "?"))
        yield SafeHeader()
        yield WorkspaceControls(tr("Share memory"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            yield Container(
                Container(
                    Container(
                        Static(
                            message_content(
                                tr("[bold]Share memory: {name}[/bold]", name="${name}"),
                                name=name,
                            ),
                            id="share-title",
                            classes="screen-title",
                        ),
                        Static("", id="share-status"),
                        id="share-context",
                    ),
                    VerticalScroll(
                        Horizontal(
                            Container(
                                Static(tr("Team access"), classes="memory-secondary-heading"),
                                Container(
                                    Label(tr("Team")),
                                    Select(
                                        options=[(tr("Loading..."), "__loading__")],
                                        value="__loading__",
                                        prompt=tr("Select"),
                                        id="share-team-select",
                                    ),
                                    classes="share-field-row",
                                ),
                                Container(
                                    Label(tr("Required role")),
                                    Select(
                                        options=_ROLE_OPTIONS,
                                        value="viewer",
                                        prompt=tr("Select"),
                                        id="share-role-select",
                                    ),
                                    classes="share-field-row",
                                ),
                                Static("", id="share-readers"),
                                id="share-access-panel",
                            ),
                            Container(
                                Label(tr("Modules to share"), classes="memory-secondary-heading"),
                                TickList(
                                    *_module_options(),
                                    id="share-modules-list",
                                ),
                                Static(AUTHORED_MODULES_TEXT, id="share-authored-hint"),
                                id="share-modules-panel",
                            ),
                            id="share-access-fields",
                        ),
                        Container(
                            Static(tr("Current share"), classes="memory-secondary-heading"),
                            Static("", id="share-existing-text"),
                            Container(
                                Button(tr("Share with them too"), id="share-btn-add"),
                                Button(
                                    tr("Also share notes and findings"),
                                    id="share-btn-add-authored",
                                ),
                                Button(action_label(tr("Review changed keys"), "k"), id="share-btn-keys"),
                                Button(tr("Share again"), id="share-btn-reshare"),
                                Button(tr("Revoke"), id="share-btn-revoke"),
                                Button(
                                    action_label(tr("Revoke and delete members' copies"), "V"),
                                    variant="error",
                                    id="share-btn-purge",
                                ),
                                id="share-existing-row",
                            ),
                            id="share-existing",
                        ),
                        id="share-form-scroll",
                    ),
                    Horizontal(
                        Button(tr("Cancel"), variant="default", id="share-btn-cancel"),
                        Button(
                            tr("Share"), variant="primary", id="share-btn-confirm", disabled=True,
                        ),
                        id="share-btn-row",
                    ),
                    id="share-container",
                ),
                id="share_outer",
                classes="workspace-content",
            )
        yield Footer()

    # ------------------------------------------------------------------
    # Mount
    # ------------------------------------------------------------------

    def on_mount(self) -> None:
        auth = getattr(self.app, "auth_service", None)
        if auth and not auth.has_feature("memory_team_share"):
            from servonaut.widgets.upsell_modal import UpsellModal
            self.app.pop_screen()
            self.app.push_screen(UpsellModal("memory_team_share"))
            return
        self.run_worker(self._load_teams, group="memory_fleet", name="share_load_teams")

    async def _load_teams(self) -> None:
        auth = getattr(self.app, "auth_service", None)
        if auth is None:
            return
        try:
            teams = await auth.list_teams()
            self._teams = teams or []
        except Exception as exc:
            logger.error("Failed to load teams: %s", exc)
            self._teams = []
        team_options = [
            (Text(self._team_label(t)), t.get("slug", "?"))
            for t in self._teams
        ] or [(tr("No teams available"), "__none__")]
        try:
            sel = self.query_one("#share-team-select", Select)
            sel.set_options(team_options)
            if team_options:
                sel.value = team_options[0][1]
        except Exception:
            pass
        if self._teams:
            self.query_one("#share-btn-confirm", Button).disabled = False

    def _team_label(self, team: Dict[str, Any]) -> str:
        """The team as the picker shows it (a stand-in in demo mode)."""
        name = str(team.get("name", team.get("slug", "?")))
        redaction = getattr(self.app, "redaction_service", None)
        if getattr(self.app, "demo_mode", False) and redaction is not None:
            return redaction.redact_name(name)
        return name

    def _say(self, widget: Static, markup: Union[str, Content]) -> None:
        """Write one status text (markup, or literal content).

        Service text never gets here in demo mode (see :meth:`_explain`);
        the scrub is the second line of defence for anything else.
        """
        redaction = getattr(self.app, "redaction_service", None)
        if getattr(self.app, "demo_mode", False) and redaction is not None:
            markup = scrub(markup, redaction.scrub_stream)
        widget.update(markup)

    def _explain(self, action: str, exc: Exception) -> str:
        """A one-line, plain-text reason why *action* failed.

        In demo mode the service's own wording is dropped: it may name a
        team, member or server, and nothing there can be redacted reliably.
        """
        from servonaut.services.memory.team_service import UnusableMemberKeyError

        if isinstance(exc, UnusableMemberKeyError):
            return _BAD_KEY_TEXT[action](_shown_names(self.app, exc.names))
        if is_rate_limited(exc):
            return _RATE_LIMITED_TEXT[action](wait_text(retry_after_seconds(exc)))
        if getattr(self.app, "demo_mode", False):
            return _HIDDEN_REASON_TEXT[action]
        return _FAILED_TEXT[action](exc)

    def _say_to(self, selector: str, markup: Union[str, Content]) -> None:
        self._say(self.query_one(selector, Static), markup)

    def refresh_after_demo_toggle(self) -> None:
        """Redraw the team names and the readers for the new demo mode."""
        if not self._teams:
            return
        select = self.query_one("#share-team-select", Select)
        chosen = select.value
        select.set_options([(Text(self._team_label(t)), t.get("slug", "?")) for t in self._teams])
        if isinstance(chosen, str):
            select.value = chosen
        self._render_form(self._selected_team(), None)

    # ------------------------------------------------------------------
    # Who can read it, and the share that exists
    # ------------------------------------------------------------------

    def _selected_team(self) -> str:
        value = self.query_one("#share-team-select", Select).value
        if not isinstance(value, str) or value in _NO_TEAM_VALUES:
            return ""
        return value

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id == "share-team-select":
            # The other team's share is not this one's: drop it at once.
            self._grant = None
            selected = self._selected_team()
            self._observed_team = selected
            # Keep an error already raised against this newly selected team when
            # Select.Changed arrives after the in-flight worker finishes.
            if not (self._status_locked and self._status_locked_team == selected):
                self._status_locked = False
                self._status_locked_team = None
            self._render_existing()
            self._start_refresh(reload=True)
        elif event.select.id == "share-role-select":
            self._start_refresh(reload=False)

    def _start_refresh(self, *, reload: bool) -> None:
        # A callable, not a coroutine: a newer exclusive worker cancels this one
        # before it starts, and a coroutine nobody awaits raises a RuntimeWarning.
        self.run_worker(
            functools.partial(self._refresh_form, reload),
            group="memory_share_form",
            name="share_refresh",
            exclusive=True,
        )

    async def _refresh_form(self, reload: bool) -> None:
        """Show who can read the share, and the share already in place."""
        team_memory_service = getattr(self.app, "team_memory_service", None)
        slug = self._selected_team()
        if team_memory_service is None or not slug:
            self._grant = None
            self._render_form(slug)
            return
        status = self.query_one("#share-status", Static)
        if reload or slug not in self._keys_by_team:
            if not self._status_locked:
                self._say(status, tr("[$text-warning]Checking who can read it…[/$text-warning]"))
            try:
                self._keys_by_team[slug] = await team_memory_service.list_team_member_keys(slug)
                self._grant = await team_memory_service.find_live_grant(slug, self._instance_id())
            except Exception as exc:  # noqa: BLE001 — a worker reports, never crashes the screen
                logger.error("Could not load the share state: %s", _failure(exc))
                self._grant = None
                self._waiting, self._addable = [], []
                self._keys_by_team.pop(slug, None)
                self._show_error(self._explain("check", exc))
                self._render_form(slug)
                return
            await self._load_waiting(team_memory_service, slug)
            if not self._status_locked:
                self._say(status, "")
            self._adopt_grant_settings()
        self._render_form(slug)

    async def _load_waiting(self, service: Any, slug: str) -> None:
        """Find the members of the live share who cannot read it yet.

        Those whose changed key waits for the user, and those who can be added
        right away (who set up Memory Sync after the share was made, say).
        A failure only costs the lines: the rest of the panel works without
        them. A share the service no longer knows is dropped from the form.
        """
        from servonaut.services.memory.team_service import ShareGoneError

        self._waiting, self._addable = [], []
        if self._grant is None:
            return
        try:
            coverage = await service.grant_coverage(slug, self._grant.id)
            self._waiting = service.waiting_key_changes(slug, coverage)
            modules = self._grant.modules
            self._addable = service.addable_members(
                slug, coverage, list(modules) if modules is not None else None
            )
        except ShareGoneError:
            self._grant = None
            self._show_error(tr("That share no longer exists. The form shows what is shared now."))
        except Exception as exc:  # noqa: BLE001 — the line is optional
            logger.warning("Could not read who can open the share: %s", type(exc).__name__)

    def _adopt_grant_settings(self) -> None:
        """Start the role and module controls from the share that exists.

        Share again then re-sends what is shared now unless the user changes
        it. Done once per load, so later edits are never overwritten.
        """
        grant = self._grant
        if grant is None:
            return
        role_select = self.query_one("#share-role-select", Select)
        modules = self.query_one("#share-modules-list", SelectionList)
        with self.prevent(Select.Changed):
            if grant.required_role in {value for _, value in _ROLE_OPTIONS}:
                role_select.value = grant.required_role
        if grant.modules is None:
            modules.select_all()
            return
        modules.deselect_all()
        known = {modules.get_option_at_index(i).value for i in range(modules.option_count)}
        for name in grant.modules:
            if name in known:
                modules.select(name)

    def _instance_id(self) -> str:
        """The server's real id: in demo mode the row shows a stand-in."""
        real = connection_instance(self.app, self._instance) or self._instance
        return str(real.get("id") or real.get("name", ""))

    def _render_form(self, slug: str, pending: Optional[List[Dict[str, Any]]] = None) -> None:
        """Draw the readers line and the existing-share panel."""
        role = str(self.query_one("#share-role-select", Select).value or "viewer")
        keys = self._keys_by_team.get(slug)
        readers = self.query_one("#share-readers", Static)
        if keys is None:
            self._say(readers, "")
        else:
            service = getattr(self.app, "team_memory_service", None)
            eligible = service.eligible_members(keys, role) if service else keys
            who = _shown_names(
                self.app, [m.name or tr("member {id}", id=m.user_id) for m in eligible]
            )
            line = (
                literal(tr(
                    "Will be able to read it ({number}): {names}",
                    number=len(eligible), names=who,
                ))
                if eligible
                else Content(tr("No member with a memory key has this role yet."))
            )
            line = Content.assemble(line, "\n", LATER_MEMBERS_TEXT)
            if pending:
                waiting = _shown_names(
                    self.app,
                    [str(p.get("name") or tr("member {id}", id=p.get("user_id"))) for p in pending],
                )
                line = Content.assemble(line, "\n", literal(tr(
                    "No memory key yet: {names}. Ask them to set up Memory Sync.",
                    names=waiting,
                )))
            self._say(readers, line)
        self._render_existing()

    def _render_existing(self) -> None:
        panel = self.query_one("#share-existing")
        grant = self._grant
        panel.set_class(grant is not None, "-shown")
        self.query_one("#share-btn-confirm", Button).disabled = bool(grant) or not self._teams
        waiting = bool(grant is not None and self._waiting)
        addable = bool(grant is not None and self._addable)
        self.query_one("#share-btn-keys", Button).display = waiting
        self.query_one("#share-btn-add", Button).display = addable
        missing = missing_authored(grant.modules) if grant is not None else []
        self.query_one("#share-btn-add-authored", Button).display = bool(missing)
        self.refresh_bindings()
        if grant is None:
            return
        separator = trc("between items of a list", ", ")
        role = _ROLE_WORD.get(grant.required_role, grant.required_role)
        text = Content(
            tr(
                "Already shared with this team: role {role}, modules {modules}.",
                role=role, modules=separator.join(grant.modules),
            )
            if grant.modules
            else tr("Already shared with this team: role {role}, modules all modules.", role=role)
        )
        if missing:
            note = tr(
                "Not shared: {modules} (notes and findings). "
                "Also share notes and findings to let the team read them; "
                "the share is sent again as it is, and members who can read it now "
                "also get their keys.",
                modules=separator.join(missing),
            )
            text = Content.assemble(text, f"\n{note}")
        if addable:
            who = _shown_names(self.app, list(self._addable))
            text = Content.assemble(text, "\n", literal(tr(
                "Cannot read it yet: {names}. "
                "Share with them too to let them read the latest snapshots.",
                names=who,
            )))
        if waiting:
            who = _shown_names(self.app, [self._member_label(c) for c in self._waiting])
            text = Content.assemble(text, "\n", literal(tr(
                "Key changed, waiting for your confirmation: {names}", names=who,
            )))
        self._say_to("#share-existing-text", text)

    @staticmethod
    def _member_label(change: Any) -> str:
        return change.name or tr("member {id}", id=change.user_id)

    def _gone(self, exc: Exception, team_slug: Optional[str] = None) -> bool:
        """True (after saying so) when the service no longer knows the share.

        A revoke or purge answered 404: the share was removed meanwhile, so
        the form is refreshed to what is shared now instead of showing a
        raw status. An action for a team the form no longer shows only says
        so and leaves the form alone.
        """
        from servonaut.services.api_client import APIError
        from servonaut.services.memory.team_service import ShareGoneError

        if not (isinstance(exc, ShareGoneError) or (isinstance(exc, APIError) and exc.status == 404)):
            return False
        if team_slug is not None and team_slug != self._selected_team():
            self.app.notify(tr("That share no longer exists."), markup=False)
            return True
        self._grant = None
        self._waiting, self._addable = [], []
        self._keys_by_team.pop(self._selected_team(), None)
        self._show_error(tr("That share no longer exists. The form shows what is shared now."))
        self._start_refresh(reload=True)
        return True

    def _show_error(self, message: str) -> None:
        self._status_locked = True
        self._status_locked_team = self._selected_team()
        self._say_to("#share-status", literal(message, "$text-error"))

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------

    def action_cancel(self) -> None:
        self.app.pop_screen()

    _pressed_button: Optional[str] = None

    def _share_worker_running(self) -> bool:
        """Whether a share, revoke or re-share is still running."""
        return any(w.group == "memory_share" and not w.is_finished for w in self.workers)

    def on_worker_state_changed(self, event: Any) -> None:
        """Keep the share buttons off while one action runs.

        Each action is an exclusive worker, so a second press would cancel the
        first between its revoke and its share and leave the server unshared.
        """
        if getattr(event.worker, "group", None) != "memory_share":
            return
        try:
            busy = self._share_worker_running()
            self.query_one("#share-existing-row").disabled = busy
            if not busy and self._pressed_button is not None:
                # Disabling the row dropped the focus: give it back.
                button = self.query_one(f"#{self._pressed_button}", Button)
                if button.display:
                    button.focus()
                self._pressed_button = None
        except Exception:  # noqa: BLE001 - the form may be closing
            pass

    def on_button_pressed(self, event: Button.Pressed) -> None:
        button_id = event.button.id
        if button_id != "share-btn-cancel" and self._share_worker_running():
            return  # one action at a time
        self._pressed_button = button_id if button_id != "share-btn-cancel" else None
        self._status_locked = False
        self._status_locked_team = None
        if button_id == "share-btn-confirm":
            self._start_action(self._do_share, name="share_execute")
        elif button_id == "share-btn-cancel":
            self.action_cancel()
        elif button_id == "share-btn-revoke":
            self.run_worker(self._do_revoke, group="memory_share", name="share_revoke", exclusive=True)
        elif button_id == "share-btn-reshare":
            self._start_action(self._do_reshare, name="share_again")
        elif button_id == "share-btn-keys":
            action = self._review_action()
            if action is not None:
                self._ask_keys(list(self._waiting), action, mode="catch_up")
        elif button_id == "share-btn-add-authored":
            action = self._add_authored_action()
            if action is not None:
                self.run_worker(
                    functools.partial(self._do_reshare, action),
                    group="memory_share", name="share_add_authored", exclusive=True,
                )
        elif button_id == "share-btn-add":
            action = self._review_action()
            if action is not None:
                self.run_worker(
                    functools.partial(self._top_up, action, confirmed_keys=False),
                    group="memory_share", name="share_add_readers", exclusive=True,
                )
        elif button_id == "share-btn-purge":
            self.app.push_screen(PurgeCopiesModal(), self._on_purge_answer)

    def _on_purge_answer(self, confirmed: Optional[bool]) -> None:
        if confirmed:
            self.run_worker(self._do_purge, group="memory_share", name="share_purge", exclusive=True)

    def _form_choices(self) -> Optional[tuple]:
        """``(team, role, modules)`` from the form, or None after saying why."""
        team_slug = self._selected_team()
        role = str(self.query_one("#share-role-select", Select).value or "viewer")
        # Always an explicit whitelist: an empty selection must never
        # widen into "share everything".
        modules = list(self.query_one("#share-modules-list", SelectionList).selected)
        if not modules:
            self._say_to("#share-status",
                tr("[$text-error]Select at least one module to share.[/$text-error]")
            )
            return None
        return team_slug, role, modules

    def _start_action(self, work: Any, *, name: str) -> None:
        """Run Share or Share again for the choices on the form right now."""
        choices = self._form_choices()
        if choices is None:
            return
        team_slug, role, modules = choices
        grant = self._grant
        action = _ShareAction(
            team_slug=team_slug, instance_id=self._instance_id(), role=role,
            modules=tuple(modules), grant_id=grant.id if grant is not None else None,
        )
        self.run_worker(
            functools.partial(work, action), group="memory_share", name=name, exclusive=True,
        )

    def _review_action(self) -> Optional[_ShareAction]:
        """The action behind the review button: the live share, as it is now."""
        grant = self._grant
        if grant is None:
            return None
        return _ShareAction(
            team_slug=self._selected_team(), instance_id=self._instance_id(),
            role=grant.required_role,
            modules=tuple(grant.modules) if grant.modules is not None else None,
            grant_id=grant.id,
        )

    def _add_authored_action(self) -> Optional[_ShareAction]:
        """The live share as it is, plus notes and findings."""
        action = self._review_action()
        if action is None or action.modules is None:
            return None
        missing = missing_authored(action.modules)
        if not missing:
            return None
        return _ShareAction(
            team_slug=action.team_slug, instance_id=action.instance_id, role=action.role,
            modules=(*action.modules, *missing), grant_id=action.grant_id,
        )

    def _key_race(self, team_slug: str) -> None:
        """Say that a member's key changed during the share, and read the keys again."""
        self._keys_by_team.pop(team_slug, None)
        self._start_refresh(reload=True)
        self._show_error(tr("A member's key changed while sharing. Nothing was shared; try again."))

    async def _do_share(self, action: _ShareAction) -> None:
        from servonaut.services.memory.team_service import (
            GrantAlreadyExistsError,
            InsufficientWrapsRequired,
            KeyChangedError,
        )

        team_memory_service = getattr(self.app, "team_memory_service", None)
        status = self.query_one("#share-status", Static)
        if team_memory_service is None:
            self._say(status, tr("[$text-error]Team memory service not available.[/$text-error]"))
            return
        try:
            self._say(status, tr("[$text-warning]Fetching member keys…[/$text-warning]"))
            member_keys = await team_memory_service.list_team_member_keys(action.team_slug)
            self._say(status, tr("[$text-warning]Sharing…[/$text-warning]"))
            grant = await team_memory_service.share_instance(
                team_slug=action.team_slug,
                instance_id=action.instance_id,
                required_role=action.role,
                modules=list(action.modules or ()),
                member_pubkeys=member_keys,
            )
        except KeyChangedError as exc:
            self._say(status, "")
            self._ask_keys(exc.changes, action, mode="share", again=False)
            return
        except GrantAlreadyExistsError:
            # Someone shared it meanwhile: show that share instead of failing.
            self._keys_by_team.pop(action.team_slug, None)
            self._start_refresh(reload=True)
            self._show_error(tr("This server is already shared with that team."))
            return
        except InsufficientWrapsRequired:
            self._key_race(action.team_slug)
            return
        except Exception as exc:  # noqa: BLE001 — shown to the user, not raised from a worker
            logger.error("Share failed: %s", _failure(exc))
            self._show_error(self._explain("share", exc))
            return
        self._finish_share(action.team_slug, grant)

    def _finish_share(self, team_slug: str, grant: Any) -> None:
        """Tell the user it worked; stay open when someone cannot read it yet."""
        pending = list(getattr(grant, "pending_recipients", None) or [])
        # Built from the labels the screen shows (stand-ins in demo mode),
        # never from the real id or slug.
        server = str(self._instance.get("name") or self._instance.get("id") or tr("the server"))
        team = next(
            (self._team_label(t) for t in self._teams if t.get("slug") == team_slug),
            tr("the team"),
        )
        self.app.notify(
            tr("Shared {server} with team {team}.", server=server, team=team),
            severity="information", markup=False,
        )
        if not pending:
            self.pop_when_shown()
            return
        if self._selected_team() != team_slug:
            return  # the form shows another team now; leave it alone
        self._grant = grant
        self._say_to("#share-status",
            tr("[$text-success]Shared successfully.[/$text-success]")
        )
        self._render_form(team_slug, pending)

    async def _do_revoke(self) -> None:
        grant, team_slug = self._grant, self._selected_team()
        service = getattr(self.app, "team_memory_service", None)
        if grant is None or service is None:
            return
        try:
            await service.revoke_grant(team_slug, grant.id)
        except Exception as exc:  # noqa: BLE001
            if self._gone(exc):
                return
            logger.error("Revoke failed: %s", _failure(exc))
            self._show_error(self._explain("revoke", exc))
            return
        self.app.notify(tr("Sharing stopped. Members can no longer read it."), markup=False)
        self._grant = None
        self._say_to("#share-status", "")
        self._render_form(team_slug)

    async def _do_reshare(self, action: _ShareAction) -> None:
        service = getattr(self.app, "team_memory_service", None)
        if action.grant_id is None or service is None:
            return
        from servonaut.services.memory.team_service import InsufficientWrapsRequired, KeyChangedError

        team_slug = action.team_slug
        status = self.query_one("#share-status", Static)
        try:
            self._say(status, tr("[$text-warning]Sharing again…[/$text-warning]"))
            member_keys = await service.list_team_member_keys(team_slug)
            new_grant = await service.reshare_instance(
                team_slug, action.grant_id, action.instance_id, action.role,
                list(action.modules or ()), member_keys,
            )
        except KeyChangedError as exc:
            # Raised before the revoke: nothing changed, the share is intact.
            self._say(status, "")
            self._ask_keys(exc.changes, action, mode="share", again=True)
            return
        except InsufficientWrapsRequired:
            # The revoke went through: the form shows what is shared now.
            self._key_race(team_slug)
            return
        except Exception as exc:  # noqa: BLE001
            if self._gone(exc, team_slug):
                return
            logger.error("Share again failed: %s", _failure(exc))
            # The revoke may have gone through: show what is true now.
            self._keys_by_team.pop(team_slug, None)
            self._start_refresh(reload=True)
            self._show_error(self._explain("reshare", exc))
            return
        self._keys_by_team[team_slug] = member_keys
        self._finish_share(team_slug, new_grant)

    def _ask_keys(
        self, changes: List[Any], action: _ShareAction, *, mode: str, again: bool = False
    ) -> None:
        """Open the confirmation for *changes*; act on the answer for *action*."""
        if self._selected_team() != action.team_slug:
            self._show_error(tr("The team changed while sharing; nothing was shared."))
            return

        def answered(confirmed: Optional[List[Any]]) -> None:
            if not confirmed:
                self._show_error(self._cancelled_keys(changes))
                return
            self.run_worker(
                functools.partial(self._after_confirmation, action, confirmed, mode, again),
                group="memory_share", name="share_confirm_keys", exclusive=True,
            )

        self.app.push_screen(MemberKeyChangeScreen(changes, mode=mode, again=again), answered)  # type: ignore[arg-type]

    def _cancelled_keys(self, changes: List[Any]) -> str:
        who = _shown_names(self.app, [self._member_label(c) for c in changes])
        return tr(
            "Nothing was changed. {who} cannot read it until you confirm the new key.", who=who
        )

    async def _after_confirmation(
        self, action: _ShareAction, confirmed: List[Any], mode: str, again: bool
    ) -> None:
        """Record the confirmed keys, then do what they were needed for."""
        service = getattr(self.app, "team_memory_service", None)
        if service is None:
            return
        try:
            await self._save_confirmed(service, action.team_slug, confirmed)
        except (OSError, ValueError, MemoryBackendError) as exc:
            logger.error("Could not save the confirmed keys: %s", type(exc).__name__)
            self._show_error(tr("Could not save the confirmed keys. Nothing was changed."))
            return
        if mode == "catch_up":
            await self._top_up(action)
        elif again:
            await self._do_reshare(action)
        else:
            await self._do_share(action)

    async def _save_confirmed(self, service: Any, team_slug: str, confirmed: List[Any]) -> None:
        """Write confirmed keys, one write at a time.

        Cancelling a worker does not stop the thread it is waiting on, so an
        older write could finish after a newer one and bring its pin back. A
        write is therefore kept running (shielded) when its worker is
        cancelled, and the next one starts only once it is done.
        """
        while self._pin_write is not None and not self._pin_write.done():
            await asyncio.wait([self._pin_write])
        write = asyncio.ensure_future(
            asyncio.to_thread(service.confirm_member_keys, team_slug, confirmed)
        )
        # Read the outcome even if the worker that started it was cancelled.
        write.add_done_callback(lambda done: done.cancelled() or done.exception())
        self._pin_write = write
        await asyncio.shield(write)

    async def _top_up(self, action: _ShareAction, *, confirmed_keys: bool = True) -> None:
        """Seal the latest snapshots for the members who cannot read them yet.

        After a key confirmation (*confirmed_keys*), or from "Share with them
        too" for members whose key needs none.
        """
        service = getattr(self.app, "team_memory_service", None)
        if action.grant_id is None or service is None:
            return
        team_slug = action.team_slug
        self._say_to(
            "#share-status", tr("[$text-warning]Sharing the latest snapshots…[/$text-warning]")
        )
        try:
            result = await service.top_up_grant(
                team_slug, action.grant_id, action.instance_id,
                list(action.modules) if action.modules is not None else None,
            )
        except Exception as exc:  # noqa: BLE001
            if self._gone(exc, team_slug):
                return
            logger.error("Top-up failed: %s", _failure(exc))
            self._show_error(self._explain("top_up", exc))
            return
        self._say_to("#share-status", "")
        if result.sealed_names:
            who = _shown_names(self.app, list(result.sealed_names))
            self.app.notify(
                tr("The latest snapshots are shared with {who} now.", who=who), markup=False
            )
        if result.skipped_names:
            self._show_error(self._skipped_text(result))
        elif not result.sealed_names:
            self.app.notify(
                tr("Keys confirmed. There was nothing to share right now.")
                if confirmed_keys
                else tr("There was nothing to share right now."),
                markup=False,
            )
        self._keys_by_team.pop(team_slug, None)
        self._start_refresh(reload=True)

    def _skipped_text(self, result: Any) -> str:
        """One sentence per skip reason; only a changed key points to the review."""
        by_reason: Dict[str, List[str]] = {}
        for name, reason in zip(result.skipped_names, result.skipped_reasons):
            by_reason.setdefault(reason, []).append(name)
        sentences = []
        for reason, names in by_reason.items():
            who = _shown_names(self.app, names)
            sentences.append(_SKIPPED_WORDING.get(reason, _SKIPPED_WORDING["unconfirmed"])(who))
        return " ".join(sentences)

    async def _do_purge(self) -> None:
        grant, team_slug = self._grant, self._selected_team()
        service = getattr(self.app, "team_memory_service", None)
        if grant is None or service is None:
            return
        try:
            deleted = await service.purge_grant(team_slug, grant.id)
        except Exception as exc:  # noqa: BLE001
            if self._gone(exc):
                return
            logger.error("Purge failed: %s", _failure(exc))
            self._show_error(self._explain("purge", exc))
            return
        self.app.notify(
            trn(
                "Sharing stopped and {count} member copy deleted.",
                "Sharing stopped and {count} member copies deleted.",
                count=deleted,
            ),
            markup=False,
        )
        self._grant = None
        self._say_to("#share-status", "")
        self._render_form(team_slug)


# Back-compat alias — the previous class name lives on so any cached
# import in a long-running session keeps working until the next reboot.
ShareInstanceModal = ShareInstanceScreen
