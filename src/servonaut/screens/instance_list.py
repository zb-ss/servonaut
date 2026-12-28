"""Instance list screen for Servonaut v2.0."""

from __future__ import annotations
from collections.abc import Mapping
import dataclasses
import time
from functools import partial
from datetime import timedelta
import logging
from typing import Any, Callable, Dict, List, Optional, Tuple

from rich.cells import cell_len
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.content import Content
from textual.css.query import NoMatches
from textual.containers import Container, Grid, Vertical, VerticalScroll, Horizontal
from textual.screen import ModalScreen
from textual.timer import Timer
from textual.message import Message
from textual.widgets import Button, Footer, Input, Label, Static, TextArea
from textual.worker import Worker, WorkerState

from servonaut.connectors import registration
from servonaut.connectors.hand_added import drop_hidden, hidden_twins
from servonaut.i18n import tr, trc, trn
from servonaut.providers.asked import asked_by_user
from servonaut.providers.descriptors import registered, title_for
from servonaut.providers.rows import ssh_hints
from servonaut.services.connection_service import hinted_login
from servonaut.utils.ssh_names import SSHRefusal

from servonaut.screens._binding_guard import check_action_passthrough
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.screens import _vault_bind
from servonaut.screens._vault_bind import (
    apply_vault_binding,
    format_vault_bind_error,
)
from servonaut.widgets.dialogs import (
    DialogActions,
    DialogBody,
    DialogFrame,
    DialogNotificationSpace,
)
from servonaut.screens._fleet_filter import (
    group_title, provider_label, state_label,
    ALL, STATES, STATE_LABELS, STATE_OTHER, STATE_RUNNING, STATE_STOPPED,
    FleetFacets, FleetFilter, facets, next_choice, provider_choices, row_provider, row_state,
    summary,
)
from servonaut.screens._fleet_load import FleetLoad, format_ago, render_load
from servonaut.screens._fleet_notes import (
    current_notes,
    provider_note,
    sync_listed_twice,
    sync_stopped,
)
from servonaut.screens.fleet_notes_dialog import REFRESH, FleetNotesModal
from servonaut.screens._footer_fit import fit_footer
from servonaut.widgets._layout_refit import LayoutRefitMixin
from servonaut.widgets.action_button import ActionButton, ActionRole, action_label
from servonaut.widgets.fleet_notes import FleetNotes, NoteRow
from servonaut.widgets.fleet_skeleton import FleetSkeleton
from servonaut.widgets.fleet_values import FleetValueLine, FleetValues, ValueRow, instance_values
from servonaut.widgets.link_button import LinkButton
from servonaut.widgets.instance_table import MARK_NEW, InstanceTable, mark_was
from servonaut.widgets.status_bar import StatusBar
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen

from typing import TYPE_CHECKING
from servonaut.screens._demo_resolve import (
    connection_instance,
    display_text,
    fleet_rows,
    real_fleet_rows,
    real_instance_id,
    reconcile_team_memory,
    refuse_unresolved,
    replace_instances,
    row_source,
    team_rows,
)
from servonaut.services.memory.provider import instance_provider
from servonaut.utils.lasting_notes import (
    INCOMPLETE,
    LISTED_TWICE,
    STOPPED,
    LastingNote,
    LastingNotes,
    NoteTarget,
)
from servonaut.utils.instance_resolver import display_name, is_aws_row, row_identity
from servonaut.utils.markup import literal
if TYPE_CHECKING:
    from servonaut.app import ServonautApp

def _is_aws_row(instance: dict) -> bool:
    """Whether a fleet-table row came from the AWS fetch."""
    return is_aws_row(instance)


def _sentence(text: str) -> str:
    """*text* without its closing full stop: provider errors often end in one."""
    return text.rstrip().rstrip(".")


# A registered provider's load worker is named after its family.
_PROVIDER_WORKER_PREFIX = "provider_refresh:"

def _refresh_error(provider: str, reason: str) -> str:
    return tr("{provider} refresh error: {reason}", provider=provider, reason=reason)


def _refresh_incomplete(provider: str, reason: str) -> str:
    return tr("{provider} refresh incomplete. {reason}", provider=provider, reason=reason)


def _refresh_fell_back(provider: str, reason: str) -> str:
    return tr(
        "{provider} refresh failed: {reason}. Showing cached instances.",
        provider=provider, reason=_sentence(reason),
    )


def _refreshed(provider: str, count: int) -> str:
    return trn(
        "{provider} refreshed: {count} instance", "{provider} refreshed: {count} instances",
        count=count, provider=provider,
    )


def _account_unavailable(provider: str, account: str, reason: str) -> str:
    return tr(
        "{provider} account {account} is not available: {reason}",
        provider=provider, account=account, reason=reason,
    )


def _no_selection_header() -> str:
    """The inspector's header while no server is selected."""
    return f"[bold]{tr('Selected server')}[/bold]\n[dim]{tr('No server selected')}[/dim]"


# The chips that count one of the app's own words; a provider chip is its name
# followed by the number.
_CHIP_COUNTS = {
    ("state", ALL): lambda total: tr("All {total}", total=total),
    ("state", STATE_RUNNING): lambda total: tr("Running {total}", total=total),
    ("state", STATE_STOPPED): lambda total: tr("Stopped {total}", total=total),
    ("state", STATE_OTHER): lambda total: tr("Other {total}", total=total),
    ("provider", "custom"): lambda total: tr("Custom {total}", total=total),
    ("provider", "shared"): lambda total: tr("Team {total}", total=total),
}

# The badge of a key or certificate, by kind, with and without an unlocked
# Vault identity.
_VAULT_READY = {
    "ca": lambda: tr("● SSH CA ready"),
    "team": lambda: tr("● team key ready"),
    "vault": lambda: tr("● vault key ready"),
}
_VAULT_NOT_READY = {
    "ca": lambda: tr("○ SSH CA · needs Vault setup"),
    "team": lambda: tr("○ team key · needs Vault setup"),
    "vault": lambda: tr("○ vault key · needs Vault setup"),
}


def _updated_ago(age: str) -> str:
    # TRANSLATORS: {age} is a complete phrase such as "just now" or "5 min ago".
    return tr("Updated {age}", age=age)


def _cached_ago(age: str) -> str:
    # TRANSLATORS: {age} is a complete phrase such as "just now" or "5 min ago".
    return tr("Cached {age}", age=age)


def _failed_with_cache(age: str) -> str:
    # TRANSLATORS: {age} is a complete phrase such as "just now" or "5 min ago".
    return tr("Refresh failed · cached {age}", age=age)


def _age_within(full: str, message) -> Optional[str]:
    """The age *full* holds when it is *message* about some age, else None."""
    before, _, after = message("\0").partition("\0")
    if not full.startswith(before) or not full.endswith(after):
        return None
    return full[len(before):len(full) - len(after)]


class FleetSearchInput(Input):
    """The fleet search box, which keeps the fleet shortcuts in the footer.

    Textual drops every binding for a printable key from the footer while an
    Input has focus, because the Input takes those keys as text. Here the
    fleet shortcuts stay listed: the screen's ``check_action`` reports them
    as disabled while the box has focus, so the footer shows them greyed
    out. Typing is unaffected: the box still receives every printable key,
    and a disabled action never runs.
    """

    def __init__(self, shortcut_characters: frozenset[str], **kwargs) -> None:
        super().__init__(**kwargs)
        self._shortcut_characters = shortcut_characters

    def check_consume_key(self, key: str, character: str | None) -> bool:
        if character is not None and character in self._shortcut_characters:
            return False
        return super().check_consume_key(key, character)


class FleetSummaryLine(LayoutRefitMixin, Static):
    """The summary under the table: the key reminder goes first when the line is too narrow."""

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._texts = ("", "")

    def set_texts(self, full: str, short: str) -> None:
        """Set the full wording and the shorter one used when the line is too narrow."""
        self._texts = (full, short)
        self._draw()

    def on_resize(self) -> None:
        """Choose the wording again for the new width."""
        self._draw()

    def _refit_for_layout(self) -> None:
        self._draw()

    def _draw(self) -> None:
        """Show the full wording when it fits, the short one otherwise."""
        self._mark_layout_fitted()
        full, short = self._texts
        width = self.size.width
        self.update(full if width == 0 or cell_len(full) <= width else short)


class FleetChip(Button):
    """A quick-filter chip: one state or provider choice, with its live count."""

    def __init__(self, group: str, value: str, label: str) -> None:
        key = "f" if group == "state" else "p"
        tooltip = tr("Filter the list; press {key} to cycle these choices", key=key)
        if group == "state" and value == ALL:
            # The chip row is tight: the key lives in the tooltip, not on the label.
            tooltip = tr(
                "Filter the list; press {key} to cycle these choices; "
                "press {all_key} to show every server",
                key=key, all_key="x",
            )
        super().__init__(
            Content(label), id=f"chip_{group}_{value}", classes="fleet-chip", compact=True,
            tooltip=tooltip,
        )
        self.group = group
        self.value = value
        self.base_label = label


class AddServerModal(ButtonKeysMixin, ModalScreen[Optional[str]]):
    """Choose whether to add a custom SSH host or launch a cloud server."""

    DEFAULT_CLASSES = "dialog-screen"
    BINDINGS = [
        Binding("escape", "cancel", tr("Cancel"), show=False),
        Binding("c", "press_button('add_server_custom')", trc("custom server", "Custom"), show=False),
        Binding("a", "press_button('add_server_aws')", "AWS", show=False),  # not-ui: product name
        Binding("h", "press_button('add_server_hetzner')", "Hetzner", show=False),  # not-ui: product name
        Binding("o", "press_button('add_server_ovh')", "OVH", show=False),  # not-ui: product name
        Binding("p", "press_button('add_srv_connect_provider')", tr("Connect provider"), show=False),
    ]
    DEFAULT_CSS = """
    AddServerModal #add_server_modal {
        width: 68;
        max-width: 92%;
        height: auto;
        max-height: 92%;
        border: round $primary;
        background: transparent;
        padding: 0 2;
    }
    AddServerModal #add_server_title { text-style: bold; }
    AddServerModal #add_server_text { height: auto; color: $text-muted; margin: 0 0 1 0; }
    AddServerModal #add_server_choices { height: auto; }
    AddServerModal #add_server_custom,
    AddServerModal #add_server_aws,
    AddServerModal #add_server_hetzner,
    AddServerModal #add_server_ovh,
    AddServerModal #add_srv_connect_provider {
        width: 100%;
        margin: 0;
    }
    AddServerModal #add_server_cancel { width: auto; min-width: 12; }
    """

    def compose(self) -> ComposeResult:
        from servonaut.widgets.sidebar import provider_ready

        has_aws = provider_ready(self.app, "aws")
        has_hetzner = provider_ready(self.app, "hetzner")
        has_ovh = provider_ready(self.app, "ovh")
        choices: list[Button] = [
            Button(action_label(tr("Custom SSH server"), "c"), variant="primary", id="add_server_custom", compact=True),
        ]
        if has_aws:
            choices.append(Button(action_label(tr("AWS EC2 instance"), "a"), id="add_server_aws", compact=True))
        if has_hetzner:
            choices.append(Button(action_label(tr("Hetzner Cloud server"), "h"), id="add_server_hetzner", compact=True))
        if has_ovh:
            choices.append(Button(action_label(tr("OVH Public Cloud instance"), "o"), id="add_server_ovh", compact=True))
        if not (has_aws and has_hetzner and has_ovh):
            choices.append(Button(action_label(tr("Connect cloud provider…"), "p"), id="add_srv_connect_provider", compact=True))
        yield SafeHeader()
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(tr("[bold]Add a server[/bold]"), id="add_server_title"),
            body=DialogBody(
                Static(
                    tr("Add an existing SSH host directly or launch a new cloud instance."),
                    id="add_server_text",
                ),
                Vertical(*choices, id="add_server_choices"),
            ),
            actions=DialogActions(Button(tr("Cancel"), id="add_server_cancel")),
            id="add_server_modal",
        )

    def on_mount(self) -> None:
        self.query_one("#add_server_custom", Button).focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        choices = {
            "add_server_custom": "custom",
            "add_server_aws": "aws",
            "add_server_hetzner": "hetzner",
            "add_server_ovh": "ovh",
            "add_srv_connect_provider": "connect_provider",
        }
        self.dismiss(choices.get(event.button.id or ""))

    def action_cancel(self) -> None:
        self.dismiss(None)


class InstanceListScreen(ButtonKeysMixin, WorkspaceScreen):
    """Screen displaying list of EC2 instances with search/filter."""

    DEFAULT_CSS = """
    InstanceListScreen #fleet_search_row {
        width: 100%;
        height: auto;
    }
    InstanceListScreen #fleet_add_server {
        width: auto;
        min-width: 0;
        margin: 0 0 0 1;
    }
    InstanceListScreen #empty_fleet_card {
        display: none;
        height: auto;
        margin: 1;
        padding: 1 2;
        border: round $border-blurred;
        background: transparent;
    }
    InstanceListScreen #empty_fleet_title {
        height: auto;
        margin-bottom: 1;
        color: $text;
    }
    InstanceListScreen #empty_fleet_text {
        height: auto;
        margin-bottom: 1;
        color: $text-muted;
    }
    InstanceListScreen #empty_fleet_actions {
        height: auto;
    }
    InstanceListScreen #btn_empty_add_custom,
    InstanceListScreen #btn_empty_cloud_settings,
    InstanceListScreen #btn_empty_teams {
        width: auto;
        margin-right: 1;
    }
    """

    @property
    def app(self) -> "ServonautApp":
        return super().app # type: ignore

    BINDINGS = [
        # Keys for the empty-fleet card and the "All" chip; they stay out of the
        # footer, which is already full.
        Binding("x", "press_button('chip_state_all')", tr("Show all"), show=False,
                tooltip=tr("Clear the state and provider filters")),
        Binding("C", "press_button('btn_empty_add_custom')", tr("Add custom server"), show=False),
        Binding("G", "press_button('btn_empty_cloud_settings')", tr("Cloud settings"), show=False),
        Binding("T", "press_button('btn_empty_teams')", tr("Teams"), show=False),
        # A tooltip shows on hovering the footer entry and is the key's
        # description on the help screen.
        Binding("r", "refresh", tr("Refresh"), show=True,
                tooltip=tr("Fetch the fleet again from every provider")),
        Binding("/", "focus_search", tr("Search"), show=True,
                tooltip=tr("Search instances and keyword scan results")),
        Binding("f", "filter_state", tr("State"), show=True,
                tooltip=tr("Cycle the state filter: all, running, stopped, other")),
        Binding("p", "filter_provider", tr("Provider"), show=True,
                tooltip=tr("Cycle the provider filter: all, then each provider in the list")),
        # The key is shown on the line itself, only while there is something to say.
        Binding("i", "notes_details", tr("Details"), show=False,
                tooltip=tr("Read what the line above the server list says, in full")),
        Binding("enter", "select_instance", tr("Actions"), show=True,
                tooltip=tr("Open the selected server's actions")),
        # Explicit footer-visible alternative — DataTable consumes Enter for
        # row-selected, which hides the Enter binding from the footer. ``o``
        # (for "Open") shows up in the footer so users can discover the
        # actions menu without needing to guess that Enter works.
        Binding("o", "select_instance", tr("Actions"), show=True,
                tooltip=tr("Open the selected server's actions")),
        Binding("s", "ssh_connect", "SSH", show=True,  # not-ui: protocol name
                tooltip=tr("SSH into the selected server in a new terminal window")),
        Binding("b", "open_files", tr("Files"), show=True,
                tooltip=tr("Open Files: this computer and the selected server side by side")),
        Binding("c", "open_console", tr("Console"), show=True,
                tooltip=tr("Run commands on the selected server")),
        Binding("t", "open_files", tr("Files"), show=False),
        Binding("l", "follow_log", tr("Logs"), show=True,
                tooltip=tr("Follow a log file of the selected server in Console")),
        Binding("a", "ai_analysis", tr("AI"), show=True,
                tooltip=tr("Analyse the selected server's logs with AI")),
        Binding("m", "open_memory", tr("Memory"), show=True,
                tooltip=tr("Open the selected server's memory (cached facts)")),
        Binding("D", "fleet_db_scan", tr("DB vault"), show=True,
                tooltip=tr("Scan the fleet for database credentials")),
        Binding("k", "manage_ssh_ref", tr("SSH ref"), show=True,
                tooltip=tr("Set the Bitwarden SSH key reference of the selected server")),
        Binding("u", "use_vault_key", tr("Vault key"), show=True,
                tooltip=tr("Bind a Vault SSH key to the selected server")),
        Binding("n", "add_server", tr("Add server"), show=True,
                tooltip=tr("Add a custom server or launch a cloud instance")),
        Binding("v", "verify_ssh", tr("Verify"), show=True,
                tooltip=tr("Check that the selected server's SSH key works")),
        Binding("y", "copy_row", tr("Copy row"), show=True,
                tooltip=tr("Copy the selected server's details")),
        Binding("Y", "copy_value", tr("Copy value"), show=True,
                tooltip=tr("Pick one value of the selected server to copy")),
        # The memory banner's keys work from the fleet table; they are capitals
        # because y and n above are Copy row and Add server.
        Binding("B", "press_button('memory_prompt_accept')", tr("Build memory"), show=False),
        Binding("N", "press_button('memory_prompt_dismiss')", tr("Not now"), show=False),
        # Only while providers are answering (see check_action); otherwise the
        # key goes on to the focused widget as before.
        Binding("escape", "cancel_slow_providers", tr("Cancel slow"), show=False,
                tooltip=tr("Stop waiting for the providers that have not answered")),
    ]

    # The screen opens on the fleet table, so the arrow keys and every
    # shortcut above work straight away; "/" moves to the search box.
    AUTO_FOCUS = "InstanceTable"
    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 64
    CONTENT_NARROW_WIDTH = 105
    HORIZONTAL_BREAKPOINTS = [(0, "-narrow"), (130, "-wide")]
    # Tall enough that outlined chips (three rows) do not starve the table.
    VERTICAL_BREAKPOINTS = [(0, "-short"), (44, "-tall")]

    # The footer lists as many shortcuts as fit on one line, in this order
    # of usefulness; the rest stay bound, and the help screen lists them all.
    FOOTER_PRIORITY = (
        "refresh",
        "focus_search",
        "filter_state",
        "filter_provider",
        "ssh_connect",
        "select_instance",
        "open_console",
        "open_files",
        "follow_log",
        "open_memory",
        "ai_analysis",
        "copy_row",
        "verify_ssh",
        "manage_ssh_ref",
        "fleet_db_scan",
        "add_server",
        "use_vault_key",
        "copy_value",
    )

    # Debounce delay for search input (seconds)
    _SEARCH_DEBOUNCE = 0.15

    class ConnectorsChanged(Message):
        """What keeps a connector from being started has changed."""

    # How long a refresh marks the servers it added or changed (seconds).
    _MARK_SECONDS = 6.0

    # How often the spinner turns and the providers' progress is read (seconds).
    _SPINNER_SECONDS = 0.15

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        if action == "press_button":
            # The mixin decides (button present, shown, enabled); the guard holds
            # a printable key back while typing; the rail check comes after.
            return super().check_action(action, parameters)
        if action == "use_vault_key" and (
            self._vault_binding
            or not getattr(self.app, "vault_available", False)
            or getattr(self.app, "vault_command_service", None) is None
        ):
            return False
        if action == "notes_details" and not self._notes().all():
            return False
        if action == "cancel_slow_providers":
            # While typing, Esc keeps its usual meaning.
            return self._load.active and not isinstance(self.focused, (Input, TextArea))
        if getattr(self, "_nodes", None) is not None and self.navigation_focused:
            return super().check_action(action, parameters)
        return check_action_passthrough(self, action, parameters)

    @property
    def active_bindings(self):
        """Active bindings, with the footer kept to the shortcuts that fit."""
        return fit_footer(
            self._without_inspector_keys(super().active_bindings), self, self.FOOTER_PRIORITY,
        )

    # Actions the inspector's buttons already show with their keys.
    _INSPECTOR_ACTIONS = frozenset({
        "open_files", "open_console", "follow_log", "open_memory", "ai_analysis",
    })

    def _without_inspector_keys(self, bindings: dict) -> dict:
        """*bindings* without the footer entries the visible inspector repeats."""
        try:
            if not self.query_one("#fleet_inspector").display:
                return bindings
        except NoMatches:
            return bindings
        return {
            key: (
                active._replace(binding=dataclasses.replace(active.binding, show=False))
                if active.node is self and active.binding.action in self._INSPECTOR_ACTIONS
                else active
            )
            for key, active in bindings.items()
        }

    def on_resize(self) -> None:
        """Re-fit the footer to the new width, and the notes to the new height."""
        self.refresh_bindings()
        self.call_after_refresh(self._sync_roomy)
        # One row or one per note: the -short class is set around this event.
        self.call_after_refresh(self._render_notes)

    def on_mouse_up(self) -> None:
        """A drag that began in a value may end anywhere: the value hands the focus back."""
        self.app.call_later(self._values_give_focus_back)

    def _values_give_focus_back(self) -> None:
        for row in self.query(ValueRow):
            row.give_focus_back()

    def _set_layout_class(self, name: str, enabled: bool) -> None:
        super()._set_layout_class(name, enabled)
        self._sync_roomy()

    def _sync_roomy(self) -> None:
        """Mark a terminal with room for outlined chips: wide, tall, nothing beside the table."""
        roomy = (
            self.has_class("-wide") and self.has_class("-tall")
            and not self.has_class("-content-narrow") and not self.has_class("-chat-open")
        )
        if self.has_class("-roomy") != roomy:
            self.set_class(roomy, "-roomy")
        # A compact chip keeps its border off in every theme, hovered or not;
        # the outlined pill is the non-compact one.
        for chip in self.query(FleetChip):
            chip.compact = not roomy
        self._sync_table_room()
        self.call_after_refresh(self._sync_fresh_layout)
        self.call_after_refresh(self._sync_memory_note)

    def _sync_table_room(self) -> None:
        """Tell the table whether the inspector sits beside it (its Details then cover Region and Type)."""
        beside = not (
            self.has_class("-narrow") or self.has_class("-content-narrow")
            or self.has_class("-chat-open")
        )
        try:
            table = self.query_one(InstanceTable)
        except NoMatches:
            return
        if table.inspector_beside != beside:
            table.inspector_beside = beside
            table.replan()

    def _sync_chip_layout(self) -> None:
        """Put the provider buttons under the state buttons when one row cannot
        hold both. Measured from the buttons, whose width does not depend on how
        the two groups are arranged."""
        try:
            filters = self.query_one("#fleet_filters")
        except NoMatches:
            return
        chips = [
            chip.outer_size.width + chip.styles.margin.width
            for chip in self.query(FleetChip) if chip.display
        ]
        if not chips or not filters.size.width:
            return
        # The divider between the groups takes a cell and a margin.
        stacked = sum(chips) + 2 > filters.size.width
        if filters.has_class("-chips-stacked") != stacked:
            filters.set_class(stacked, "-chips-stacked")
            self.call_after_refresh(self._sync_fresh_layout)

    def _sync_fresh_layout(self) -> None:
        """Put the freshness on the chip row only when it fits there, whole.

        Measured, not guessed from the width class: the chips take what they
        take, and the age and the Refresh link need their own cells. When they
        do not fit, they sit right-aligned on a row of their own.
        """
        try:
            filters = self.query_one("#fleet_filters")
            # The last chip's one-cell margin sits outside the row's own width.
            chips = self.query_one("#fleet_chip_row").outer_size.width + 1
            refresh = self.query_one("#fleet_refresh").outer_size.width
        except NoMatches:
            return
        stacked = (
            self.has_class("-narrow") or self.has_class("-content-narrow")
            or self.has_class("-chat-open")
        )
        self._sync_chip_layout()
        stacked = stacked or filters.has_class("-chips-stacked")
        inline_age = self._inline_age(self._updated_text())
        age = cell_len(f"{inline_age} ·") if inline_age else 0
        inline = not stacked and 0 < chips and chips + age + refresh <= filters.size.width
        if filters.has_class("-fresh-inline") != inline:
            filters.set_class(inline, "-fresh-inline")
        if inline != self._fresh_inline:
            self._fresh_inline = inline
            self._updated_shown = None
        self._sync_updated()

    def __init__(self, initial_search: str = "") -> None:
        """Initialize instance list screen.

        Args:
            initial_search: Optional pre-filled search query. Set by
                provider-section sidebar buttons (e.g. "Hetzner Servers"
                pre-fills ``"hetzner"`` so the table opens already
                filtered to that provider). Empty string disables.
        """
        super().__init__()
        self._instances: List[dict] = []
        self._search_debounce_timer: Optional[Timer] = None
        self._initial_search = initial_search
        # (provider, account) pairs already reported as configured twice.
        self._reported_duplicate_accounts: set = set()
        self._filter = FleetFilter()
        self._load = FleetLoad()
        # What the last refreshes did to each server, shown for a few seconds.
        self._marks: Dict[str, str] = {}
        self._marks_timer: Optional[Timer] = None
        self._load_timer: Optional[Timer] = None
        # The worker each provider's current load runs in: a worker replaced by
        # a newer refresh reports "cancelled" for a load that is still going.
        self._load_workers: Dict[str, Worker] = {}
        self._last_updated: Optional[float] = None
        self._refresh_failed = False
        # Whether the failures of a refresh get a notice (see _tell_failure).
        self._asked_refresh = True
        self._cache_written_at: Optional[float] = None
        self._updated_shown: Optional[str] = None
        self._fresh_inline = False
        self._updated_timer: Optional[Timer] = None
        # Used only by a host that keeps no notes of its own.
        self._own_notes = LastingNotes()
        # Whether the memory tip has something to say; a note may take its row.
        self._memory_tip_due = False

    def compose(self) -> ComposeResult:
        """Compose the instance list UI."""
        yield SafeHeader()
        yield WorkspaceControls(tr("Servers"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            with Vertical(id="instance_list_container", classes="workspace-content"):
                yield Static(tr("Search"), id="fleet_search_label", markup=False)
                with Horizontal(id="fleet_search_row"):
                    yield FleetSearchInput(
                        self._shortcut_characters(),
                        placeholder=tr("Search servers, IPs and keywords…"),
                        id="search_input",
                    )
                    add_srv = ActionButton(
                        tr("+ Add server"),
                        key="n",
                        id="fleet_add_server",
                        tooltip=tr("Add a custom server or launch a cloud instance"),
                    )
                    add_srv.can_focus = False
                    yield add_srv
                # Memory discoverability banner — only visible when no
                # instance has memory yet, so it stops nagging once the user
                # has engaged with the feature. One line, action first: on a
                # short terminal every row it takes is a row of servers less.
                banner = Static(
                    tr(
                        "[bold]🧠 New:[/bold] press [b]{key}[/b] on a row, or open "
                        "[b]Fleet memory[/b] in the sidebar, to cache each server's "
                        "facts for the chat panel and MCP clients.",
                        key="m",
                    ),
                    id="memory_discover_banner",
                    classes="hidden",
                )
                banner.tooltip = tr(
                    "Build a fact cache for every server so the chat panel and "
                    "MCP clients can answer OS / runtime / service questions "
                    "without an SSH round-trip."
                )
                yield banner
                yield Static("", id="fleet_load_status", markup=False)
                yield FleetNotes(id="fleet_notes")
                yield from self._compose_filters()
                with Horizontal(id="fleet_workspace_row", classes="fleet-workspace-row"):
                    with Vertical(id="fleet_table_column"):
                        yield InstanceTable()
                        with Vertical(id="empty_fleet_card"):
                            yield Static(tr("[bold]No servers in your fleet yet[/bold]"), id="empty_fleet_title")
                            yield Static(
                                tr("Add a custom SSH host, configure cloud providers, or open Teams for shared servers."),
                                id="empty_fleet_text",
                            )
                            with Horizontal(id="empty_fleet_actions"):
                                yield Button(
                                    action_label(tr("Add custom server"), "C"),
                                    variant="primary", id="btn_empty_add_custom",
                                )
                                yield Button(action_label(tr("Cloud settings"), "G"), id="btn_empty_cloud_settings")
                                yield Button(action_label(tr("Teams"), "T"), id="btn_empty_teams")
                        yield FleetSkeleton(id="fleet_skeleton")
                        yield FleetSummaryLine("", id="fleet_summary", markup=False)
                    with Vertical(id="fleet_inspector", classes="fleet-inspector"):
                        yield Static(
                            _no_selection_header(),
                            id="fleet_inspector_header",
                            classes="fleet-inspector-header",
                        )
                        yield self._inspector_button(
                            tr("SSH connect"), "s", "fleet_btn_ssh", role="primary",
                        )
                        with Container(id="fleet_inspector_grid", classes="fleet-inspector-grid"):
                            yield self._inspector_button(tr("Files"), "b", "fleet_btn_files")
                            yield self._inspector_button(tr("Console"), "c", "fleet_btn_console")
                            yield self._inspector_button(tr("Follow log"), "l", "fleet_btn_logs")
                            yield self._inspector_button(tr("Memory"), "m", "fleet_btn_memory")
                            yield self._inspector_button(tr("AI"), "a", "fleet_btn_ai")
                        yield self._inspector_button(tr("All actions"), "enter", "fleet_btn_actions")
                        with Horizontal(id="fleet_values_heading"):
                            yield Static(tr("Details"), id="fleet_values_title", markup=False)
                            yield self._copy_row_button("fleet_copy_row")
                        yield FleetValues(id="fleet_values", classes="fleet-values")
                        yield Static(
                            tr("Click a value to copy it"), id="fleet_values_hint", markup=False,
                        )
                yield Label(tr("[bold]Keyword matches:[/bold]"), id="keyword_matches_label")
                yield VerticalScroll(id="keyword_matches_container")
        with Vertical(id="fleet-bottom"):
            with Horizontal(id="fleet_value_bar"):
                yield self._copy_row_button("fleet_copy_row_line")
                yield FleetValueLine(id="fleet_value_line", classes="fleet-values")
            yield StatusBar()
            yield Footer()

    def _compose_filters(self) -> ComposeResult:
        """The chip rows and the summary line under the search box."""
        with Grid(id="fleet_filters"):
            with Horizontal(id="fleet_chip_row"):
                with Horizontal(id="fleet_state_chips"):
                    yield FleetChip("state", ALL, trc("short button label", "All"))
                    for state in STATES:
                        yield FleetChip("state", state, STATE_LABELS[state])
                with Horizontal(id="fleet_provider_chips"):
                    yield Static("│", classes="fleet-chip-divider", markup=False)
                    # One per registered provider: an account set up later
                    # needs its button too. A button with no rows stays hidden.
                    for provider in provider_choices():
                        yield FleetChip("provider", provider, group_title(provider))
            with Horizontal(id="fleet_fresh"):
                yield Static("", id="fleet_updated", markup=False)
                refresh = LinkButton(
                    tr("Refresh"), key="r", id="fleet_refresh",
                    tooltip=tr("Fetch the fleet again from every provider"),
                )
                refresh.can_focus = False
                yield refresh

    @staticmethod
    def _copy_row_button(button_id: str) -> Button:
        """The "Copy row" link beside the values (it keeps the Tab order)."""
        button = LinkButton(
            tr("Copy row"), key="y", id=button_id, classes="fleet-copy-row",
            disabled=True, tooltip=tr("Copy the selected server's details"),
        )
        button.can_focus = False
        return button

    @staticmethod
    def _inspector_button(
        text: str, key: str, button_id: str, role: ActionRole = "default",
    ) -> ActionButton:
        """A quick-action button with its key as a quiet hint; it keeps the Tab order."""
        button = ActionButton(text, key, role=role, id=button_id)
        button.can_focus = False
        return button

    @classmethod
    def _shortcut_characters(cls) -> frozenset[str]:
        """The single printable keys bound on this screen."""
        return frozenset(
            binding.key
            for binding in cls.BINDINGS
            if len(binding.key) == 1 and binding.key.isprintable()
        )

    def on_mount(self) -> None:
        """Start the loads; share-keyed memory uploads wait for all of them.

        The start-up itself counts as a load, so nothing is released before
        every load this run needs has registered itself.
        """
        # An exit, or a switch to another screen, during start-up (the desktop
        # window closed right after its first frame) dismantles the screen
        # before this handler runs.
        if self.is_being_dismantled():
            return
        self._notes().subscribe(self._render_notes)
        registration.subscribe(self._connectors_changed)
        self._expect_team_memory_load("startup")
        try:
            self._load_on_mount()
        finally:
            settle = getattr(self.app, "settle_team_memory_load", None)
            if callable(settle):
                settle("startup")
            self._release_team_memory_hold()

    def on_unmount(self) -> None:
        self._notes().unsubscribe(self._render_notes)
        registration.unsubscribe(self._connectors_changed)

    def on_screen_suspend(self) -> None:
        # The vault key dialog now covers the list: the note announcing it is done.
        if self._vault_binding:
            self._sync_memory_note()

    def on_screen_resume(self) -> None:
        """Refresh updated timer and reload fleet rows if mutated on a pushed screen."""
        if self.is_being_dismantled() or not self.is_attached:
            return
        if self._updated_timer is None:
            self._updated_timer = self.set_interval(1.0, self._sync_updated)
        self._sync_from_app_instances()
        # A choice made on the review screen or in Settings changes what is listed.
        if getattr(self.app, "listed_twice_generation", 0) != getattr(self, "_seen_review", 0):
            if self.query(InstanceTable):
                self._update_table()

    def _sync_from_app_instances(self) -> None:
        if self.is_being_dismantled() or not self.is_attached or not self.query(InstanceTable):
            return
        current_gen = getattr(self.app, "_fleet_generation", None)
        app_rows = list(getattr(self.app, "instances", None) or [])
        seen_gen = getattr(self, "_seen_fleet_generation", None)
        if seen_gen == current_gen and app_rows == getattr(self, "_instances", []):
            return
        self._seen_fleet_generation = current_gen
        self._instances = app_rows
        self._update_table()
        self._update_status_bar()
        self._sync_empty_fleet()

    def _load_on_mount(self) -> None:
        """Load instances using stale-while-revalidate strategy.

        1. If app already has cached data (loaded at startup), show it immediately
        2. If cache is still fresh, done — no AWS call needed
        3. If cache is stale or empty, fetch from AWS in the background
        """
        import logging
        logger = logging.getLogger(__name__)

        # Hide keyword panel until a search is performed
        self.query_one("#keyword_matches_label").display = False
        self.query_one("#keyword_matches_container").display = False
        self._restore_session_state()

        # Pre-fill search if requested by the caller (e.g. sidebar
        # "Hetzner Servers" button passes initial_search="hetzner").
        # Setting Input.value triggers on_input_changed → debounced
        # filter via the existing pipeline; no extra wiring needed.
        if self._initial_search:
            try:
                self.query_one("#search_input", Input).value = self._initial_search
            except Exception:
                pass

        # Use instances already loaded by app.on_mount(), or try cache directly
        if self.app.instances:
            self._instances = self.app.instances
            self._seen_fleet_generation = getattr(self.app, "_fleet_generation", None)
            self._update_table()
            self._update_status_bar()
            logger.info("Loaded %d instances from app cache (age: %s)",
                        len(self._instances), self.app.cache_service.get_age())
        else:
            aws = self.app.provider_inventory("aws")
            stale_data = aws.get_cached_instances() if aws is not None else []
            if stale_data:
                self._instances = replace_instances(self.app, None, stale_data)
                self._seen_fleet_generation = getattr(self.app, "_fleet_generation", None)
                self._update_table()
                self._update_status_bar()
                logger.info("Loaded %d instances from cache file (age: %s)",
                            len(stale_data), self.app.cache_service.get_age())
        self._seen_fleet_generation = getattr(self.app, "_fleet_generation", None)

        # Nobody asked for what starts here: the lasting line says what fails.
        self._asked_refresh = False
        # What a saved list left out is said from the first drawing on.
        self._sync_notes()
        self._sync_lasting_states()
        self._render_notes()

        # The teams' shared servers are never cached: listed on every start.
        self._fetch_shared_servers()

        # A fresh AWS cache skips the AWS fetch only: OVH and Hetzner keep
        # their own caches and are refreshed when theirs have expired. With
        # several accounts, a provider counts as fresh only when every one of
        # its accounts is.
        aws = self.app.provider_inventory("aws")
        if aws is None or aws.is_cache_fresh():
            logger.info("Cache is fresh, skipping AWS fetch")
            ovh = self.app.provider_inventory("ovh")
            if ovh is not None and not ovh.is_cache_fresh():
                self._fetch_ovh_instances()
            hetzner = self.app.provider_inventory("hetzner")
            if hetzner is not None and not hetzner.is_cache_fresh():
                self._fetch_hetzner_instances()
            robot = self.app.provider_inventory("hetzner-robot")
            if robot is not None and not robot.is_cache_fresh():
                self._fetch_hetzner_robot_instances()
            self._after_following(self._fetch_stale_registered)
            self._sync_empty_fleet()
            return

        # Cache is stale or empty — fetch in background or foreground
        if self._instances:
            self._background_refresh()
        else:
            self._fetch_instances()
            self._fetch_ovh_instances()
            self._fetch_hetzner_instances()
            self._fetch_hetzner_robot_instances()
            self._fetch_registered_providers()
        self._sync_empty_fleet()

    def _fetch_instances(self, force_refresh: bool = False) -> None:
        """Fetch instances from AWS via worker (blocking with progress indicator).

        Args:
            force_refresh: If True, bypass cache.
        """
        inventory = self.app.provider_inventory("aws")
        if inventory is None:
            return
        self._begin_load("aws")
        self._expect_team_memory_load("aws")
        self._run_load("aws",
            inventory.fetch_instances_cached(force_refresh=force_refresh),
            name="fetch_instances",
            exclusive=True,
            # Errors are reported by on_worker_state_changed; a failed fetch
            # must never close the app.
            exit_on_error=False,
        )

    def _background_refresh(self) -> None:
        """Refresh instances from AWS (and OVH if enabled) in the background.

        Shows a subtle notification instead of a blocking progress bar.
        """
        import logging
        logger = logging.getLogger(__name__)
        logger.info("Starting background refresh of instances")
        self.app.notify(tr("Refreshing instances in background..."), severity="information")

        inventory = self.app.provider_inventory("aws")
        if inventory is not None:
            self._begin_load("aws")
            self._expect_team_memory_load("aws")
            self._run_load("aws",
                inventory.fetch_instances_cached(force_refresh=True),
                name="background_refresh",
                exclusive=True,
                exit_on_error=False,
            )
        # Also refresh every other configured provider
        self._fetch_ovh_instances()
        self._fetch_hetzner_instances()
        self._fetch_hetzner_robot_instances()
        self._fetch_registered_providers()

    def _fetch_ovh_instances(self) -> None:
        """Refresh every OVH account's instances in background via worker."""
        inventory = self.app.provider_inventory("ovh")
        if inventory is None:
            return
        import logging
        logger = logging.getLogger(__name__)
        logger.info("Starting OVH instance refresh")
        self._begin_load("ovh")
        self._expect_team_memory_load("ovh")
        self._run_load("ovh",
            inventory.fetch_instances_cached(force_refresh=True),
            name="ovh_refresh",
            exclusive=False,
            exit_on_error=False,
        )

    def _fetch_hetzner_instances(self) -> None:
        """Refresh Hetzner Cloud instances in background via worker.

        Symmetric with :meth:`_fetch_ovh_instances`. Wired off the same
        ``_background_refresh`` trigger and the foreground fetch path so
        Hetzner servers appear at app startup and survive AWS refreshes.
        """
        inventory = self.app.provider_inventory("hetzner")
        if inventory is None:
            return
        import logging
        logger = logging.getLogger(__name__)
        logger.info("Starting Hetzner instance refresh")
        self._begin_load("hetzner")
        self._expect_team_memory_load("hetzner")
        self._run_load("hetzner",
            inventory.fetch_instances_cached(force_refresh=True),
            name="hetzner_refresh",
            exclusive=False,
            # A refused token with no cache raises; the handler reports it.
            exit_on_error=False,
        )

    def _fetch_hetzner_robot_instances(self) -> None:
        inventory = self.app.provider_inventory("hetzner-robot")
        if inventory is None:
            return
        self._robot_loading_inventory = inventory
        self._begin_load("hetzner-robot")
        self._expect_team_memory_load("hetzner-robot")
        self._run_load(
            "hetzner-robot", inventory.fetch_instances_cached(force_refresh=True),
            name="hetzner_robot_refresh", group="hetzner_robot_refresh", exclusive=True, exit_on_error=False,
        )

    def _after_following(self, fetch: Callable[[], None]) -> None:
        """Run *fetch* once the app has what is installed and blocked now."""
        follow = getattr(self.app, "follow_connectors", None)
        if not callable(follow) or not registration.may_have_connectors():
            fetch()
            return

        async def followed() -> None:
            gone = await follow()
            if self.is_being_dismantled() or not self.is_attached:
                return
            if gone is not None:
                unused = (
                    descriptor.id for descriptor in registered()
                    if self.app.provider_inventory(descriptor.id) is None
                )
                for family in (*gone, *unused):  # nothing lists their servers now
                    self._load.drop(family)
                    self._notes().discard(family, INCOMPLETE)
                self._sync_from_app_instances()
                self._sync_lasting_states()
                self._render_load()
            fetch()
            self._sync_empty_fleet()

        self.run_worker(followed(), group="connectors_follow", exit_on_error=False)

    def _fetch_stale_registered(self) -> None:
        for descriptor in registered():
            added = self.app.provider_inventory(descriptor.id)
            # No inventory: the loader says why no account can be used.
            if added is None or not added.is_cache_fresh():
                self._fetch_registered_instances(descriptor.id)

    def _fetch_registered_providers(self, *, asked: bool = False) -> None:
        """Refresh every registered provider's instances in background."""
        self._after_following(partial(self._fetch_listed, asked))

    def _fetch_listed(self, asked: bool) -> None:
        for descriptor in registered():
            self._fetch_registered_instances(descriptor.id, asked=asked)

    def _fetch_registered_instances(self, family: str, *, asked: bool = False) -> None:
        """Refresh every account of one registered provider via worker.

        A refresh still listing the same provider is replaced.

        Args:
            family: The registered provider.
            asked: The user asked for this refresh.
        """
        inventory = self.app.provider_inventory(family)
        if inventory is None:
            self._report_unavailable_accounts(family, asked=asked)
            return
        self._begin_load(family)
        self._expect_team_memory_load(family)
        name = _PROVIDER_WORKER_PREFIX + family
        listing = inventory.fetch_instances_cached(force_refresh=True)
        self._run_load(
            family, asked_by_user(listing) if asked else listing,
            # Its own group: an exclusive AWS restart must not cancel it.
            name=name, group=name, exclusive=True, exit_on_error=False,
        )

    def _report_unavailable_accounts(self, family: str, *, asked: bool) -> None:
        """Say why a registered provider with no usable account lists nothing.

        A notice only for a refresh the user asked for; the lasting line says it.
        """
        accounts = getattr(self.app, "accounts", None)
        if accounts is None:
            return
        for ref in accounts.configured_accounts(family):
            reason = accounts.unavailable_reason(ref)
            if reason and asked:
                self.app.notify(
                    _account_unavailable(title_for(family), ref.label, reason),
                    severity="warning",
                    markup=False,
                )

    def _registered_fleet_loaded(self, family: str, worker: Worker) -> None:
        """List what a registered provider's worker found, or report why it failed."""
        if self._load_workers.get(family) is not worker:
            # A newer refresh replaced this one after it had finished.
            self._release_team_memory_hold()
            return
        provider = title_for(family)
        stopped = self._is_stopped(family)
        if worker.error:
            self._release_team_memory_hold()
            if stopped:
                return  # the line above the list says it
            self._tell_failure(
                _refresh_error(provider, str(worker.error) or type(worker.error).__name__),
                severity="error",
            )
            return
        rows = worker.result or []
        self._replace_fleet(family, rows)
        self._update_table()
        self._update_status_bar()
        self._report_duplicate_accounts(family)
        self._reconcile_or_release()
        inventory = self.app.provider_inventory(family)
        fetch_error = getattr(inventory, "last_fetch_error", None)
        if stopped or getattr(inventory, "left_out", False) is True:
            return  # a lasting state: the line above the list says it
        if isinstance(fetch_error, str) and fetch_error:
            if getattr(inventory, "last_fetch_partial", False) is True:
                message = _refresh_incomplete(provider, fetch_error)
            else:
                message = _refresh_fell_back(provider, fetch_error)
            self._tell_failure(message)
        elif rows:
            self.app.notify(
                _refreshed(provider, len(rows)), severity="information", markup=False,
            )

    def _registered_rows(self) -> List[dict]:
        """The registered providers' rows, for a rebuild of the whole fleet.

        The rows already listed come first: an incomplete listing is never
        cached, so the cache alone would take its servers off the screen.
        """
        listed = getattr(self.app, "_instances_pristine", None)
        listed = listed if isinstance(listed, list) else []
        rows: List[dict] = []
        for descriptor in registered():
            inventory = self.app.provider_inventory(descriptor.id)
            if inventory is None:
                continue
            own = [row for row in listed if row_source(row) == descriptor.id]
            rows.extend(own or inventory.get_cached_instances())
        return rows

    def _fetch_shared_servers(self) -> None:
        """List the servers the user's teams share, in the background.

        Signed out, nothing is asked and any shared rows still listed leave
        the list. They are never cached on disk: a member removed from a
        team stops seeing its servers at the next start. Once listed, the
        same teams' agent rules are fetched too.
        """
        from servonaut.services.shared_servers import load_shared_servers

        team_service = getattr(self.app, "team_service", None)
        auth = getattr(self.app, "auth_service", None)
        if team_service is None or auth is None or not auth.is_authenticated:
            self._release_team_memory_hold()
            if any(row.get("is_shared") is True for row in self.app.instances or []):
                self._replace_fleet("shared", [])
                self._update_table()
                self._update_status_bar()
            return
        self._begin_load("shared")
        self._expect_team_memory_load("shared")
        self._run_load("shared",
            load_shared_servers(team_service),
            name="shared_refresh",
            group="shared_servers",
            exclusive=True,
            exit_on_error=False,
        )

    def _reconcile_team_memory(self) -> bool:
        """Fold the memory of team copies into the user's own servers (see the app).

        Returns whether the merge was started.
        """
        return reconcile_team_memory(self.app)

    def _expect_team_memory_load(self, name: str) -> None:
        """Tell the app an inventory load started: share-keyed uploads wait for it."""
        expect = getattr(self.app, "expect_team_memory_load", None)
        if callable(expect):
            expect(name)

    def _reconcile_or_release(self) -> None:
        """After a load: start the merge, or lift the upload hold when none runs."""
        if not self._reconcile_team_memory():
            self._release_team_memory_hold()

    _LOAD_NAMES = {
        "shared_refresh": "shared",
        "ovh_refresh": "ovh",
        "hetzner_refresh": "hetzner",
        "hetzner_robot_refresh": "hetzner-robot",
        "fetch_instances": "aws",
        "background_refresh": "aws",
    }

    def _load_key(self, worker_name: str) -> Optional[str]:
        """The provider whose load a worker of this name runs, if any."""
        if worker_name.startswith(_PROVIDER_WORKER_PREFIX):
            return worker_name[len(_PROVIDER_WORKER_PREFIX):]
        return self._LOAD_NAMES.get(worker_name)

    def _settle_team_memory_load(self, event: Worker.StateChanged) -> None:
        """An inventory load ended (rows, error or cancel): it no longer holds uploads back."""
        name = self._load_key(event.worker.name)
        finished = (WorkerState.SUCCESS, WorkerState.ERROR, WorkerState.CANCELLED)
        settle = getattr(self.app, "settle_team_memory_load", None)
        if name is not None and event.state in finished and callable(settle):
            settle(name)

    def _release_team_memory_hold(self) -> None:
        """No shared servers will fold: lift the hold on share-keyed uploads (see the app)."""
        release = getattr(self.app, "release_team_memory_hold", None)
        if callable(release):
            release()

    def _shared_servers_loaded(self, worker: Worker) -> None:
        """List what :meth:`_fetch_shared_servers` found."""
        import logging

        if worker.error:
            # No team plan, no network: the user's own servers are the list,
            # as before; nothing to warn about at every start.
            logging.getLogger(__name__).info(
                "Team shared servers not listed: %s", worker.error,
            )
            self._release_team_memory_hold()
            return
        from servonaut.screens._team_share import set_cached_teams

        found = worker.result
        set_cached_teams(self.app, getattr(self.app, "team_service", None), found.teams)
        # What agents may do on these servers: the same teams' signed rules.
        refresh_rules = getattr(self.app, "refresh_team_policies", None)
        if callable(refresh_rules):
            refresh_rules(found.teams)
        self._replace_fleet("shared", found.rows)
        self._update_table()
        self._update_status_bar()
        if not self._reconcile_team_memory():
            self._release_team_memory_hold()
        if found.problems:
            problems = trc("between list items that hold commas", "; ").join(found.problems)
            self.app.notify(
                tr("Some team servers could not be listed: {problems}", problems=problems),
                severity="warning",
                markup=False,
            )

    def on_worker_state_changed(self, event: Worker.StateChanged) -> None:
        """Handle worker state changes: list the rows, then report the provider's outcome.

        Args:
            event: Worker state changed event.
        """
        self._settle_team_memory_load(event)
        self._handle_worker_state(event)
        self._record_load_outcome(event)
        self._forget_finished_load_worker(event)

    def _handle_worker_state(self, event: Worker.StateChanged) -> None:
        """List what a finished inventory worker found (or report why it failed)."""
        if event.state == WorkerState.CANCELLED:
            # A cancelled worker counts as finished but has no result.
            # Pressing R cancels the refreshes still running and starts new
            # ones; reading the cancelled ones as empty would clear rows or
            # report "no instances" before the new results arrive.
            self._release_team_memory_hold()
            return
        if event.state not in (WorkerState.SUCCESS, WorkerState.ERROR):
            # PENDING and RUNNING events are queued per transition; a fast
            # worker is already finished when they are handled, so reading
            # the live worker would repeat the result once per event.
            return

        if event.worker.name.startswith(_PROVIDER_WORKER_PREFIX):
            if event.worker.is_finished:
                self._registered_fleet_loaded(self._load_key(event.worker.name), event.worker)
            return

        if event.worker.name == "shared_refresh" and event.worker.is_finished:
            self._shared_servers_loaded(event.worker)
            return

        if event.worker.name == "ovh_refresh" and event.worker.is_finished:
            if event.worker.error:
                self._release_team_memory_hold()
                self._tell_failure(
                    _refresh_error("OVH", event.worker.error),
                    severity="error",
                )
            else:
                new_ovh = event.worker.result or []
                # Keeps the real rows aside; lists them redacted in demo mode.
                self._replace_fleet("ovh", new_ovh)
                self._update_table()
                self._update_status_bar()
                self._report_duplicate_accounts("ovh")
                self._reconcile_or_release()
                fetch_error = getattr(
                    self.app.provider_inventory("ovh"), "last_fetch_error", None
                )
                if isinstance(fetch_error, str) and fetch_error:
                    self._tell_failure(
                        self._ovh_refresh_warning(fetch_error),
                    )
                elif new_ovh:
                    self.app.notify(
                        _refreshed("OVH", len(new_ovh)),
                        severity="information",
                    )
            return

        if event.worker.name == "hetzner_refresh" and event.worker.is_finished:
            if event.worker.error:
                self._release_team_memory_hold()
                self._tell_failure(
                    _refresh_error("Hetzner", event.worker.error),  # not-ui: product name
                    severity="error",
                )
            else:
                new_hetzner = event.worker.result or []
                # Keeps the real rows aside; lists them redacted in demo mode.
                self._replace_fleet("hetzner", new_hetzner)
                self._update_table()
                self._update_status_bar()
                self._report_duplicate_accounts("hetzner")
                self._reconcile_or_release()
                inventory = self.app.provider_inventory("hetzner")
                fetch_error = getattr(inventory, "last_fetch_error", None)
                if isinstance(fetch_error, str) and fetch_error:
                    # The failed account(s) returned their cache in place of
                    # the fetch. markup=False: the text carries an API error.
                    if getattr(inventory, "last_fetch_partial", False) is True:
                        message = _refresh_incomplete("Hetzner", fetch_error)  # not-ui: product name
                    else:
                        message = _refresh_fell_back("Hetzner", fetch_error)  # not-ui: product name
                    self._tell_failure(message)
                elif new_hetzner:
                    self.app.notify(
                        _refreshed("Hetzner", len(new_hetzner)),  # not-ui: product name
                        severity="information",
                        markup=False,
                    )
            return

        if event.worker.name == "hetzner_robot_refresh" and event.worker.is_finished:
            self._robot_fleet_loaded(event.worker)
            return

        if event.worker.name in ("fetch_instances", "background_refresh"):
            if event.worker.is_finished:
                is_background = event.worker.name == "background_refresh"

                if event.worker.error:
                    self._release_team_memory_hold()
                    self._handle_fetch_error(event.worker.error, is_background)
                else:
                    new_instances = event.worker.result or []
                    # The toast compares AWS with AWS: the table also holds
                    # custom, OVH and Hetzner rows that this fetch never sees.
                    old_count = sum(1 for i in self._instances if _is_aws_row(i))
                    # Re-merge custom servers, OVH and Hetzner instances
                    # with the fresh AWS instances.
                    custom = self.app.custom_server_service.list_as_instances()
                    ovh = self.app.provider_inventory("ovh")
                    ovh_instances = ovh.get_cached_instances() if ovh is not None else []
                    hetzner = self.app.provider_inventory("hetzner")
                    hetzner_instances = (
                        hetzner.get_cached_instances() if hetzner is not None else []
                    )
                    robot = self.app.provider_inventory("hetzner-robot")
                    robot_instances = robot.get_cached_instances() if robot is not None else []
                    # Keeps the real rows aside; lists them redacted in demo mode.
                    self._replace_fleet(
                        None,
                        new_instances + custom + ovh_instances + hetzner_instances
                        + robot_instances + self._registered_rows(),
                    )
                    self._update_table()
                    self._update_status_bar()
                    self._report_duplicate_accounts("aws")
                    self._reconcile_or_release()

                    aws = self.app.provider_inventory("aws")
                    fetch_error = getattr(aws, "last_fetch_error", None)
                    if isinstance(fetch_error, str) and fetch_error:
                        # The failed account(s) kept their previous cache; the
                        # rows on screen are stale, not the truth.
                        # markup=False: the text carries an SDK error string.
                        if getattr(aws, "last_fetch_partial", False) is True:
                            message = _refresh_incomplete("AWS", fetch_error)
                        elif new_instances:
                            message = _refresh_fell_back("AWS", fetch_error)
                        else:
                            message = tr(
                                "{provider} refresh failed: {reason}.",
                                provider="AWS", reason=_sentence(fetch_error),
                            )
                        self._tell_failure(message)
                    elif not new_instances and not getattr(aws, "credentials_missing", False):
                        self.app.notify(
                            tr("No EC2 instances found in any region."),
                            severity="information"
                        )
                    elif is_background and new_instances:
                        diff = len(new_instances) - old_count
                        if diff > 0:
                            message = trn(
                                "Refreshed: {count} instance ({change} more)",
                                "Refreshed: {count} instances ({change} more)",
                                count=len(new_instances), change=diff,
                            )
                        elif diff < 0:
                            message = trn(
                                "Refreshed: {count} instance ({change} fewer)",
                                "Refreshed: {count} instances ({change} fewer)",
                                count=len(new_instances), change=-diff,
                            )
                        else:
                            message = trn(
                                "Refreshed: {count} instance (up to date)",
                                "Refreshed: {count} instances (up to date)",
                                count=len(new_instances),
                            )
                        self.app.notify(message, severity="information", markup=False)

    def _report_duplicate_accounts(self, provider: str) -> None:
        """Say once per session when two accounts list the same servers.

        The fleet already lists each server once; the notice tells the user
        why an account shows no servers of its own (it is the same account
        configured twice, e.g. two AWS profiles for one account).
        """
        from servonaut.config.accounts import PROVIDER_TITLES

        inventory = self.app.provider_inventory(provider)
        duplicates = getattr(inventory, "duplicate_accounts", None) or {}
        for later, earlier in duplicates.items():
            if (provider, later) in self._reported_duplicate_accounts:
                continue
            self._reported_duplicate_accounts.add((provider, later))
            self.app.notify(
                tr(
                    "{provider} accounts '{later}' and '{earlier}' list the same servers; "
                    "they look like the same account configured twice.",
                    provider=PROVIDER_TITLES.get(provider) or title_for(provider),
                    later=later, earlier=earlier,
                ),
                severity="warning",
                markup=False,
            )

    def _robot_fleet_loaded(self, worker: Worker) -> None:
        inventory = self.app.provider_inventory("hetzner-robot")
        owns_read = self._load_workers.get("hetzner-robot") is worker
        if not owns_read or inventory is not getattr(self, "_robot_loading_inventory", None):
            self._release_team_memory_hold()
            return
        if worker.error:
            self._release_team_memory_hold()
            self._tell_failure(tr("Could not refresh Hetzner Robot servers."), severity="error")
            return
        self._replace_fleet("hetzner-robot", worker.result or [])
        self._update_table()
        self._update_status_bar()
        self._reconcile_or_release()

    def _ovh_refresh_warning(self, fetch_error: str) -> str:
        """Wording for an OVH refresh that failed in full or in part."""
        if getattr(self.app.provider_inventory("ovh"), "last_fetch_partial", False) is not True:
            return _refresh_fell_back("OVH", fetch_error)
        if self.app.demo_mode:
            # The details name Public Cloud project ids.
            return tr(
                "OVH refresh incomplete: some sources could not be listed "
                "(details hidden in demo mode)."
            )
        # Names the failed sources and how many of their rows are cached;
        # every other OVH row is fresh.
        return _refresh_incomplete("OVH", fetch_error)

    def _tell_failure(self, message: str, severity: str = "warning") -> None:
        """A notice of a failed refresh, when the user asked for that refresh.

        Never markup: the reason can hold text of a provider.
        """
        if self._asked_refresh:
            self.app.notify(message, severity=severity, markup=False)

    def _handle_fetch_error(self, error: BaseException, is_background: bool) -> None:
        """Handle AWS fetch errors with user-friendly messages.

        Args:
            error: The exception from the worker.
            is_background: Whether this was a background refresh.
        """
        import logging
        logger = logging.getLogger(__name__)
        logger.error("Failed to fetch instances: %s", error)

        error_msg = str(error)
        if "NoCredentialsError" in error_msg or "credentials" in error_msg.lower():
            self._tell_failure(
                tr("AWS credentials not found. Please configure AWS credentials."),
                severity="error"
            )
        elif "EndpointConnectionError" in error_msg or "timed out" in error_msg.lower():
            self._tell_failure(
                tr("Network error: Unable to connect to AWS. Check your connection."),
                severity="error"
            )
        elif "AccessDenied" in error_msg or "UnauthorizedOperation" in error_msg:
            self._tell_failure(
                tr("Access denied: Check your AWS IAM permissions for EC2."),
                severity="error"
            )
        else:
            self._tell_failure(
                tr("Error loading instances: {error}", error=error_msg),
                severity="error",
            )

        # Only clear data if foreground fetch with no existing data
        if not is_background and not self._instances:
            self._update_table()
            self._update_status_bar()

    def refresh_memory_status(self) -> None:
        """Redraw the memory line of the inspector after a fleet auto-scan.

        Called duck-typed by ``app._refresh_fleet_panels_after_scan`` when a
        background auto-scan cycle completes while this screen is mounted, so
        the status reflects freshly-probed servers in real time.
        """
        try:
            self._update_detail_panel()
        except NoMatches:
            return

    def refresh_after_demo_toggle(self) -> None:
        """Redraw the fleet, status bar and detail pane after a demo toggle."""
        self._instances = list(self.app.instances)
        self._update_table()
        self._update_status_bar()
        self._update_detail_panel()
        self._render_load()
        self._render_notes()

    def _update_table(self) -> None:
        """Update instance table with current data, preserving active filter."""
        table = self.query_one(InstanceTable)
        # The search text and the chips stay applied through a refresh, and
        # the table keeps the cursor on its server.
        table.configure_filters(
            self.query_one("#search_input", Input).value,
            lambda row: self._filter.matches(row, shared_ids=table._shared_by),
        )
        table.set_marks(self._marks, redraw=False)
        listed = self._listed_instances()
        table.set_also_known(self._hidden_names(listed))
        table.populate(listed)
        self._sync_lasting_states()
        self._sync_empty_fleet()
        self._sync_memory_banner()
        self._update_detail_panel()

    def _listed_instances(self) -> List[dict]:
        """The servers the table lists: all but the hand-added ones the user hid.

        ``app.instances`` keeps them, so that lookups by name or id still work.
        """
        manager = getattr(self.app, "config_manager", None)
        if manager is None:  # hosts without services
            return self._instances
        # The real records decide: demo mode's stand-ins match nothing.
        real = real_fleet_rows(self.app) if getattr(self.app, "demo_mode", False) else None
        self._twins = hidden_twins(real or self._instances, manager.get().connectors)
        hidden = set(self._twins)
        if not hidden:
            return self._instances
        return drop_hidden(
            self._instances, hidden, lambda shown: real_instance_id(self.app, shown),
        )

    def _hidden_names(self, listed: List[dict]) -> Dict[str, List[str]]:
        """The names of hidden entries, for the search to find their twins by."""
        twins = getattr(self, "_twins", None)
        if not twins:
            return {}
        identities = {
            str(real_instance_id(self.app, row.get("id"))): row_identity(row) for row in listed
        }
        names: Dict[str, List[str]] = {}
        for row in self._instances:
            twin = twins.get(str(real_instance_id(self.app, row.get("id"))))
            if twin and identities.get(twin):
                names.setdefault(identities[twin], []).append(str(row.get("name") or ""))
        return names

    def _sync_lasting_states(self) -> None:
        """The notes that follow from the rows and the connectors, not from a refresh."""
        sync_stopped(self.app)
        if getattr(self.app, "instances", None) is not None:
            sync_listed_twice(self.app)
        self._seen_review = getattr(self.app, "listed_twice_generation", 0)

    def _connectors_changed(self) -> None:
        """A sync found something else wrong; it may run on another thread."""
        self.post_message(self.ConnectorsChanged())

    def on_instance_list_screen_connectors_changed(self, event: Message) -> None:
        if self.is_being_dismantled() or not self.query(InstanceTable):
            return
        sync_stopped(self.app)

    def _sync_empty_fleet(self) -> None:
        """Show the onboarding card only when providers are idle and no servers exist."""
        try:
            card = self.query_one("#empty_fleet_card")
            table = self.query_one(InstanceTable)
            teams_btn = self.query_one("#btn_empty_teams", Button)
        except NoMatches:
            return
        load_indicator = getattr(self, "_load", None)
        empty_ready = not bool(getattr(load_indicator, "active", False)) and not bool(table._all_instances)
        auth = getattr(self.app, "auth_service", None)
        teams_btn.display = bool(
            auth is not None and getattr(auth, "is_authenticated", False) and auth.has_feature("team_workspaces")
        )
        card.display = empty_ready

    def _sync_memory_banner(self) -> None:
        """Show the memory-discoverability banner only when no server has memory.

        Once the operator has captured memory for at least one instance the
        feature has been discovered; keeping the banner up from then on
        would be clutter.
        """
        memory_service = getattr(self.app, "memory_service", None)
        try:
            banner = self.query_one("#memory_discover_banner")
        except Exception:
            return
        if memory_service is None or not self._instances:
            self._memory_tip_due = False
        else:
            try:
                self._memory_tip_due = not memory_service.list_all()
            except Exception:
                self._memory_tip_due = False  # Fail closed: hide the tip on lookup errors.
        self._place_memory_tip()

    def _place_memory_tip(self) -> None:
        """Show the tip when due; on a short terminal a lasting note takes its row."""
        try:
            banner = self.query_one("#memory_discover_banner")
        except NoMatches:
            return
        crowded = self.has_class("-short") and bool(self._notes().all())
        banner.display = self._memory_tip_due and not crowded

    def _notes(self) -> LastingNotes:
        notes = getattr(self.app, "lasting_notes", None)
        return notes if isinstance(notes, LastingNotes) else self._own_notes

    def _shown_note(self, note: LastingNote, *, full: bool) -> str:
        """A note's sentence as the screen may show it (demo mode hides names)."""
        text = note.full if full else note.short
        if getattr(self.app, "demo_mode", False):
            hidden = note.demo_full if full else note.demo_short
            return hidden or display_text(self.app, text)
        return text

    def _render_notes(self) -> None:
        """Draw the lasting notes; the table keeps its cursor and place."""
        try:
            line = self.query_one(FleetNotes)
        except NoMatches:
            return
        line.show(
            [
                NoteRow(
                    self._shown_note(note, full=False),
                    note.target.label if note.target is not None and note.target.in_line else "",
                    info=note.kind == LISTED_TWICE,
                )
                for note in self._notes().all()
            ],
            one_row=self.has_class("-short"),
        )
        self._place_memory_tip()
        self.refresh_bindings()

    def action_notes_details(self) -> None:
        notes = self._notes().all()
        if notes:
            self.app.push_screen(
                FleetNotesModal(
                    [(self._shown_note(note, full=True), note.target) for note in notes],
                    warning=any(note.kind != LISTED_TWICE for note in notes),
                ),
                self._notes_answered,
            )

    def _notes_answered(self, answer: object) -> None:
        if answer == REFRESH:
            self.action_refresh()
        elif isinstance(answer, NoteTarget):
            answer.open(self.app)

    def on_fleet_notes_details_asked(self, event: FleetNotes.DetailsAsked) -> None:
        self.action_notes_details()

    def on_fleet_notes_target_asked(self, event: FleetNotes.TargetAsked) -> None:
        notes = self._notes().all()
        if event.index < len(notes) and (target := notes[event.index].target) is not None:
            target.open(self.app)

    def _update_status_bar(self) -> None:
        """Refresh the cache age and the filter-driven parts of the screen."""
        # The cache age is shown once, next to the summary (see _updated_text);
        # reading it here also keeps the file off the once-a-second path.
        self._note_cache_age(self.app.cache_service.get_age())
        self._sync_filter_ui()

    def _note_cache_age(self, age: object) -> None:
        """Remember when the cache was written, to count its age without reading it again."""
        self._cache_written_at = (
            time.time() - age.total_seconds() if isinstance(age, timedelta) else None
        )

    def _restore_session_state(self) -> None:
        """Bring back the filters and the refresh time this session left behind."""
        state = getattr(self.app, "workspace_state", None)
        state_filter = getattr(state, "fleet_state_filter", None)
        provider_filter = getattr(state, "fleet_provider_filter", None)
        # A provider with no chip any more would filter with nothing to show it.
        if provider_filter not in self._provider_choices():
            provider_filter = ALL
        if isinstance(state_filter, str) and isinstance(provider_filter, str):
            self._filter = FleetFilter().with_state(state_filter).with_provider(provider_filter)
        updated = getattr(state, "fleet_updated_at", None)
        if isinstance(updated, float):
            self._last_updated = updated
        self._sync_filter_ui()

    def _remember_filter(self) -> None:
        state = getattr(self.app, "workspace_state", None)
        if state is not None:
            state.fleet_state_filter = self._filter.state
            state.fleet_provider_filter = self._filter.provider

    def _provider_choices(self) -> Tuple[str, ...]:
        """The providers the ``p`` key and a restored filter offer."""
        accounts = getattr(self.app, "accounts", None)
        return provider_choices(
            lambda family: accounts is not None and bool(accounts.configured_accounts(family)),
        )

    def _sync_filter_ui(self) -> None:
        """Show the chips, their counts and the summary line for what the table lists."""
        try:
            table = self.query_one(InstanceTable)
            shared_ids = frozenset(table._shared_by.keys())
            counts = facets(table.searched_rows(), self._filter, shared_ids=shared_ids)
            self._sync_chips(counts, table._all_instances, shared_ids=shared_ids)
            self._sync_summary(len(table._filtered_instances), len(table._all_instances))
        except NoMatches:
            return
        self._sync_updated()

    def _sync_chips(self, counts: FleetFacets, fleet: List[dict], *, shared_ids: frozenset[int] = frozenset()) -> None:
        """Label each chip with its count; show only the choices the fleet offers."""
        present = {row_provider(row) for row in fleet} | {row_state(row) for row in fleet}
        if shared_ids:
            present.add("shared")
        for chip in self.query(FleetChip):
            if chip.value == ALL:
                number, shown = counts.total, True
                active = not self._filter.is_active
            elif chip.group == "state":
                number = counts.states[chip.value]
                active = self._filter.state == chip.value
                shown = chip.value != STATE_OTHER or chip.value in present or active
            else:
                number = counts.providers[chip.value]
                active = self._filter.provider == chip.value
                shown = chip.value in present or active
            label = self._chip_label(chip, number)
            if label != chip.label:
                chip.label = label
                # The chip is as wide as its words: measure them again.
                chip.refresh(layout=True)
                self.call_after_refresh(self._sync_fresh_layout)
            chip.set_class(active, "--chosen")
            chip.display = shown

    @staticmethod
    def _chip_label(chip: FleetChip, number: int) -> Content:
        glyphs = {"running": ("●", "$text-success"), "stopped": ("●", "$text-error"),
                  STATE_OTHER: ("○", "$text-muted")}
        glyph = glyphs.get(chip.value) if chip.group == "state" else None
        counted = _CHIP_COUNTS.get((chip.group, chip.value))
        text = counted(number) if counted else f"{chip.base_label} {number}"
        if glyph is None:
            return Content(text)
        return Content.assemble(literal(glyph[0], glyph[1]), " ", text)

    def _sync_summary(self, shown: int, total: int) -> None:
        query = self.query_one("#search_input", Input).value.strip()
        self.query_one("#fleet_summary", FleetSummaryLine).set_texts(
            summary(shown, total, self._filter, query),
            summary(shown, total, self._filter, query, hint=False),
        )

    def _sync_updated(self) -> None:
        """Say how fresh the list is, redrawing only when the words change.

        On the chip row only the age fits; on its own row the full words show.
        """
        full = self._updated_text()
        text = self._inline_age(full) if self._fresh_inline else full
        if text == self._updated_shown:
            return
        try:
            label = self.query_one("#fleet_updated", Static)
            label.update(f"{text} ·" if text else "")
            label.tooltip = full or None
        except NoMatches:
            return
        self._updated_shown = text
        self.call_after_refresh(self._sync_fresh_layout)

    @staticmethod
    def _inline_age(full: str) -> str:
        """*full* cut down to the age alone: "5 min ago", or "Refresh failed".

        The words around the age are read from the translated messages
        themselves, so this holds in every language.
        """
        failed = tr("Refresh failed")
        if full == failed or _age_within(full, _failed_with_cache) is not None:
            return failed
        for message in (_updated_ago, _cached_ago):
            age = _age_within(full, message)
            if age is not None:
                return age
        return full

    def _cache_ago(self) -> str:
        if self._cache_written_at is None or not self._instances:
            return ""
        return format_ago(time.time() - self._cache_written_at)

    def _updated_text(self) -> str:
        """The freshness label; empty while the refresh line already says it."""
        if self._load.active and not self._load.first_run:
            return ""
        cached = self._cache_ago()
        if self._refresh_failed:
            return _failed_with_cache(cached) if cached else tr("Refresh failed")
        if self._last_updated is not None:
            return _updated_ago(format_ago(time.time() - self._last_updated))
        return _cached_ago(cached) if cached else ""

    def _set_filter(self, new_filter: FleetFilter) -> None:
        """Apply a new chip selection to the table, the inspector and the chips."""
        if new_filter == self._filter:
            return
        self._filter = new_filter
        self._remember_filter()
        table = self.query_one(InstanceTable)
        table.filter(
            self.query_one("#search_input", Input).value,
            lambda row: self._filter.matches(row, shared_ids=table._shared_by),
        )
        self._update_status_bar()
        self._update_detail_panel()

    def _present_in_fleet(self, value: str) -> bool:
        table = self.query_one(InstanceTable)
        rows = table._all_instances
        if value in STATES:
            return value != STATE_OTHER or any(row_state(r) == value for r in rows)
        if value == "shared" and table._shared_by:
            return True
        return any(row_provider(r) == value for r in rows)

    def action_filter_state(self) -> None:
        """Cycle the state filter: all, running, stopped, other."""
        choice = next_choice(self._filter.state, STATES, self._present_in_fleet)
        self._set_filter(self._filter.with_state(choice))

    def action_filter_provider(self) -> None:
        """Cycle the provider filter through the providers in the list."""
        choice = next_choice(self._filter.provider, self._provider_choices(), self._present_in_fleet)
        self._set_filter(self._filter.with_provider(choice))

    def _press_chip(self, chip: FleetChip) -> None:
        if chip.value == ALL:
            self._set_filter(FleetFilter())
        elif chip.group == "state":
            self._set_filter(self._filter.with_state(chip.value))
        else:
            self._set_filter(self._filter.with_provider(chip.value))

    # ------------------------------------------------------------------
    # Loading and refresh reporting
    # ------------------------------------------------------------------

    def _replace_fleet(self, source: Optional[str], rows: List[dict]) -> None:
        """List *rows* as *source*'s servers and remember what changed on screen."""
        before = {
            identity: (row_source(row), str(row.get("state") or ""))
            for row in self._instances
            if (identity := row_identity(row))
        }
        self._instances = replace_instances(self.app, source, rows)
        self._mark_changes(before)

    def _mark_changes(self, before: Dict[str, tuple]) -> None:
        """Mark servers that are new, or changed state, since *before*.

        A provider that listed nothing before is loading for the first time:
        everything it brings would be new, which says nothing, so none of it
        is marked.
        """
        had_rows = {source for source, _state in before.values()}
        marks: Dict[str, str] = {}
        for row in self._instances:
            identity = row_identity(row)
            if identity is None:
                continue
            known = before.get(identity)
            if known is None:
                if row_source(row) in had_rows:
                    marks[identity] = MARK_NEW
            elif known[1] and known[1] != str(row.get("state") or ""):
                marks[identity] = mark_was(known[1])
        if not marks:
            return
        self._marks.update(marks)
        if self._marks_timer is not None:
            self._marks_timer.stop()
        self._marks_timer = self.set_timer(self._MARK_SECONDS, self._clear_marks)

    def _clear_marks(self) -> None:
        self._marks = {}
        self._marks_timer = None
        try:
            self.query_one(InstanceTable).set_marks({})
        except NoMatches:
            return

    def _begin_load(self, key: str) -> None:
        """A provider started answering: say so (see ``_fleet_load``)."""
        inventory = self.app.provider_inventory(key) if key != "shared" else None
        accounts = len(getattr(inventory, "bindings", None) or ())
        self._load.start(
            key, accounts=accounts, has_rows=bool(self._instances),
            cached_age=self._cached_age_text(),
        )
        self._render_load()

    def _cached_age_text(self) -> str:
        return self._cache_ago()

    def _run_load(self, key: str, work, **kwargs) -> None:
        """Start *key*'s load in a worker and remember it as the one that owns the load."""
        self._load_workers[key] = self.run_worker(work, **kwargs)

    def _forget_finished_load_worker(self, event: Worker.StateChanged) -> None:
        """A load's worker ended: it no longer owns the provider's load."""
        # Not on a queued PENDING or RUNNING event: a fast worker is already
        # finished when that is handled, and its result is still to come.
        if event.state not in (WorkerState.SUCCESS, WorkerState.ERROR, WorkerState.CANCELLED):
            return
        key = self._load_key(event.worker.name)
        if key is not None and self._load_workers.get(key) is event.worker:
            del self._load_workers[key]

    def _record_load_outcome(self, event: Worker.StateChanged) -> None:
        """A provider's worker ended: record its count, or why its rows are stale."""
        key = self._load_key(event.worker.name)
        if key is None:
            return
        if event.state == WorkerState.CANCELLED:
            if self._load_workers.get(key) is event.worker:
                self._record_cancelled(key)
            return
        if event.state not in (WorkerState.SUCCESS, WorkerState.ERROR):
            return
        replaced = self._load_workers.get(key) is not event.worker
        if replaced and event.worker.name.startswith(_PROVIDER_WORKER_PREFIX):
            return
        if key == "shared":
            self._load.drop("shared")
        else:
            error = self._load_error(key, event.worker)
            count = sum(1 for row in self._instances if row_source(row) == key)
            if self._is_stopped(key):
                # The line says why there is nothing new; the report stays quiet.
                self._notes().discard(key, INCOMPLETE)
                self._load.drop(key)
            else:
                left_out, read = self._read_outcome(key, event.worker)
                self._load.finish(key, count=count, error=error, left_out=left_out, read=read)
                self._note_outcome(key, count, block_says=bool(error) and not left_out)
        if not self._load.active:
            self._cycle_ended()
        self._render_load()

    def _is_stopped(self, key: str) -> bool:
        sync_stopped(self.app)
        return any(note.key == (key, STOPPED) for note in self._notes().all())

    def _read_outcome(self, key: str, worker: Worker) -> Tuple[bool, Optional[bool]]:
        """Whether the list is fresh but misses servers, and whether any was read.

        None for the second when the first and the error already tell.
        """
        inventory = self.app.provider_inventory(key)
        left_out = not worker.error and getattr(inventory, "left_out", False) is True
        if worker.error:
            return left_out, False
        if getattr(inventory, "credentials_missing", False) is True:
            return left_out, False
        return left_out, True if getattr(inventory, "read_anything", False) is True else None

    def _note_outcome(self, key: str, count: int, *, block_says: bool) -> None:
        """Keep the lasting note of *key* in step with the refresh that just ended.

        While the first-run block is up it says why *key* failed, so that note
        waits for the end of the cycle.
        """
        note = provider_note(self.app, key, count)
        if note is None or (block_says and self._load.active and self._load.first_run):
            self._notes().discard(key, INCOMPLETE)
        else:
            self._notes().put(note)

    def _sync_notes(self) -> None:
        """Make the lasting notes say what every provider's list is missing now."""
        shown: Dict[str, int] = {}
        for row in self._instances:
            source = row_source(row)
            shown[source] = shown.get(source, 0) + 1
        self._notes().replace_kind(INCOMPLETE, current_notes(self.app, shown))

    def _record_cancelled(self, key: str) -> None:
        """A provider's worker was cancelled: its cached rows stay, marked stale."""
        if key == "shared":
            self._load.drop("shared")
        else:
            count = sum(1 for row in self._instances if row_source(row) == key)
            self._load.cancel(key, count=count)
        if not self._load.active:
            self._cycle_ended()
        self._render_load()

    def action_cancel_slow_providers(self) -> None:
        """Stop waiting for the providers that have not answered; the others keep their rows."""
        pending = {load.key for load in self._load.pending}
        for worker in list(self.workers):
            if self._load_key(worker.name) in pending and not worker.is_finished:
                worker.cancel()

    def _cycle_ended(self) -> None:
        """Claim "Updated" only if some provider really answered with fresh rows."""
        if self._load.delivered:
            self._last_updated = time.time()
            self._refresh_failed = False
            state = getattr(self.app, "workspace_state", None)
            if state is not None:
                state.fleet_updated_at = self._last_updated
        elif self._load.problems:
            self._refresh_failed = True
        self._sync_notes()
        self._sync_updated()

    def _load_error(self, key: str, worker: Worker) -> str:
        """Why a provider's rows are not fresh, or "" when they are."""
        if worker.error:
            reason = str(worker.error) or type(worker.error).__name__
        else:
            reported = getattr(self.app.provider_inventory(key), "last_fetch_error", None)
            reason = reported if isinstance(reported, str) else ""
        if reason and key == "ovh" and self.app.demo_mode:
            # Like the refresh toast: OVH details name Public Cloud project ids.
            return tr("could not refresh")
        return reason

    def _render_load(self) -> None:
        """Show the load report above the list, or hide it when there is none."""
        try:
            status = self.query_one("#fleet_load_status", Static)
        except NoMatches:
            return
        content = render_load(self._load, lambda text: display_text(self.app, text))
        status.display = content is not None
        # A cancel is one row, cut at the edge; what loads may use more.
        settled = not self._load.active
        status.styles.text_wrap = "nowrap" if settled else "wrap"
        status.styles.text_overflow = "ellipsis" if settled else "fold"
        if content is not None:
            status.update(content)
        self._sync_load_timer()
        self._sync_skeleton()
        self._sync_empty_fleet()
        self._sync_updated()

    def _sync_load_timer(self) -> None:
        """Turn the spinner while a provider is answering, and only then."""
        if self._load.active and self._load_timer is None:
            self._load_timer = self.set_interval(self._SPINNER_SECONDS, self._tick_load)
        elif not self._load.active and self._load_timer is not None:
            self._load_timer.stop()
            self._load_timer = None

    def _tick_load(self) -> None:
        """Turn the spinner one step and read where each provider's listing is."""
        moved = self.app.animation_level != "none"
        if moved:
            self._load.frame += 1
        for load in self._load.pending:
            inventory = self.app.provider_inventory(load.key) if load.key != "shared" else None
            progress = getattr(inventory, "load_progress", None)
            moved = self._load.note_progress(load.key, progress) or moved
        if moved:
            self._render_load()

    def _sync_skeleton(self) -> None:
        """Show placeholder rows below the servers while the first listing fills."""
        waiting = self._load.active and self._load.first_run
        try:
            self.query_one(FleetSkeleton).display = waiting
            self.query_one(InstanceTable).set_class(waiting, "--loading")
        except NoMatches:
            return

    def on_data_table_row_highlighted(self, event) -> None:
        """Update detail panel when table cursor moves."""
        self._update_detail_panel()

    def on_data_table_row_selected(self, event) -> None:
        """Open the actions menu when the user presses Enter or clicks a row.

        ``cursor_type="row"`` on InstanceTable makes DataTable post
        ``RowSelected`` for Enter key + double-click. Without this handler
        the events fall through to nothing — the screen-level ``enter``
        binding never fires because DataTable consumes the key first.
        """
        # Both clicks of a double-click on the highlighted row can reach the
        # table before the first one has opened the server: open it once.
        if self.app.screen is not self:
            return
        self.action_select_instance()

    def _update_detail_panel(self) -> None:
        """Show selected instance metadata in the detail panel and inspector."""
        table = self.query_one(InstanceTable)
        instance = table.get_selected_instance()
        for copy_row in self.query(".fleet-copy-row"):
            copy_row.disabled = not instance
        for values in self.query(".fleet-values"):
            values.set_instance(instance)
        self._update_inspector_panel(instance)
        self._sync_memory_note()

    def _update_inspector_panel(self, instance: Optional[dict]) -> None:
        """Update the right-hand Selected server quick-action inspector."""
        try:
            header = self.query_one("#fleet_inspector_header", Static)
        except NoMatches:
            return
        for btn in self.query("#fleet_inspector Button"):
            btn.disabled = not instance
        if not instance:
            header.update(_no_selection_header())
            return
        name = display_name(instance) or str(instance.get("id") or tr("Unnamed"))
        provider = provider_label(instance)
        address = str(
            instance.get("public_ip") or instance.get("private_ip") or instance.get("host")
            or ssh_hints(instance).hostname or "—"
        )
        # Server-sourced text is content, never markup: a name written like a
        # markup link must neither crash the screen nor run an action.
        parts: list[Any] = [
            literal(name, "bold $text-accent"),
            "  ",
            self._inspector_state_badge(instance),
            "\n",
            literal(f"{provider} · {address}", "dim"),
            "\n",
            self._memory_line(instance),
        ]
        key_badge = self._inspector_key_badge(instance)
        if key_badge is not None:
            parts.extend(("  ", key_badge))
        header.update(Content.assemble(*parts))

    def _matching_team_row(self, instance: Mapping[str, Any]) -> Optional[dict]:
        """Return matching shared team row for a personal/folded row, if any."""
        if instance.get("is_shared") is True:
            return None
        candidates = team_rows(self.app)
        if not candidates:
            return None
        from servonaut.services.shared_servers import as_shared_row, is_same_server

        real_own = connection_instance(self.app, dict(instance))
        for row in candidates:
            if is_same_server(as_shared_row(row), real_own):
                return row
        return None

    def _vault_identity_ready(self) -> bool:
        """Whether this computer's Servonaut Vault identity is unlocked (keys and certificates need it)."""
        return getattr(getattr(self.app, "vault_command_service", None), "is_unlocked", False) is True

    def _vault_key_badge(self, kind: str) -> Content:
        """The badge for a key or certificate that needs this computer's Vault identity.

        Ready only while the identity is unlocked; otherwise it says what is missing.
        """
        if self._vault_identity_ready():
            return literal(_VAULT_READY[kind](), "$text-success")
        return literal(_VAULT_NOT_READY[kind](), "dim")

    def _inspector_key_badge(self, instance: dict) -> Optional[Content]:
        binding = instance.get("credential_binding")
        if instance.get("is_shared") is True:
            if (instance.get("ssh_ca") or {}).get("enrolled"):
                return self._vault_key_badge("ca")
            if isinstance(binding, Mapping) and binding.get("source") == "servonaut_vault":
                return self._vault_key_badge("team")
            return literal(tr("○ Shared · local key"), "dim")
        if (instance.get("ssh_ca") or {}).get("enrolled"):
            return self._vault_key_badge("ca")
        real_id = str(real_instance_id(self.app, instance.get("id")) or instance.get("id") or "")
        personal_bound = getattr(self.app, "_personal_vault_bound_ids", ())
        if (
            isinstance(binding, Mapping) and binding.get("source") == "servonaut_vault"
        ) or (real_id and real_id in personal_bound):
            return self._vault_key_badge("vault")
        twin = self._matching_team_row(instance)
        if twin is not None:
            if (twin.get("ssh_ca") or {}).get("enrolled"):
                if self._vault_identity_ready():
                    return literal(tr("● SSH CA (via team)"), "$text-success")
                return literal(tr("○ SSH CA (via team) · needs Vault setup"), "dim")
            twin_binding = twin.get("credential_binding")
            if isinstance(twin_binding, Mapping) and twin_binding.get("source") == "servonaut_vault":
                return self._vault_key_badge("team")
            return literal(tr("○ Shared · local key"), "dim")
        return None

    def _sync_memory_note(self) -> None:
        """Say the selected server's memory status in the status bar while the inspector is hidden."""
        if not getattr(self, "is_attached", False):
            return
        try:
            hidden = not self.query_one("#fleet_inspector").display
            instance = self.query_one(InstanceTable).get_selected_instance()
            bar = self.query_one(StatusBar)
        except (NoMatches, AttributeError):
            return
        bar.set_note(self._memory_line(instance).plain if hidden and instance else "")

    def _memory_line(self, instance: dict) -> Content:
        """Whether the server's memory (cached facts) is fresh, stale, off or missing."""
        memory_service = getattr(self.app, "memory_service", None)
        if memory_service is None:
            return literal(tr("Memory unavailable"), "dim")
        from servonaut.screens.fleet_memory import (
            STATUS_FRESH, STATUS_OPT_OUT, STATUS_STALE, compute_memory_status,
        )
        try:
            status = compute_memory_status(instance, memory_service)
        except Exception:  # noqa: BLE001 - a broken memory store must not hide the server
            return literal(tr("Memory unavailable"), "dim")
        words = {
            STATUS_FRESH: (tr("● Memory fresh"), "$text-success"),
            STATUS_STALE: (tr("● Memory stale"), "$text-warning"),
            STATUS_OPT_OUT: (tr("⛔ Memory off"), "$text-error"),
        }
        text, style = words.get(status, (tr("○ No memory yet"), "dim"))
        return literal(text, style)

    @staticmethod
    def _inspector_state_badge(instance: dict) -> Content:
        """The state marker; a server without a state reads as unknown, not running."""
        state = state_label(instance).strip()
        if state == "running":
            return literal(f"● {state}", "$text-success")
        return literal(f"○ {state or trc('server state', 'unknown')}", "dim")

    def on_input_changed(self, event: Input.Changed) -> None:
        """Handle search input changes with debounce."""
        if event.input.id == "search_input":
            if self._search_debounce_timer is not None:
                self._search_debounce_timer.stop()
            value = event.value
            self._search_debounce_timer = self.set_timer(
                self._SEARCH_DEBOUNCE,
                lambda: self._apply_search_filter(value),
            )

    def _apply_search_filter(self, value: str) -> None:
        """Apply search filter and keyword search (called after debounce)."""
        table = self.query_one(InstanceTable)
        table.filter(value, lambda row: self._filter.matches(row, shared_ids=table._shared_by))
        self._update_status_bar()
        self._update_detail_panel()

        query = value.strip()
        if len(query) >= 2:
            self._search_keywords(query)
        else:
            self._clear_keyword_results()

    def _search_keywords(self, query: str) -> None:
        """Search keyword store and display matches."""
        try:
            matches = self.app.keyword_store.search(query)
        except Exception as e:
            self.app.notify(tr("Error searching keywords: {error}", error=e), severity="error", markup=False)
            matches = []

        self._display_keyword_matches(matches)

    def _display_keyword_matches(self, matches: List[dict]) -> None:
        """Display keyword search results in the panel."""
        label = self.query_one("#keyword_matches_label")
        container = self.query_one("#keyword_matches_container", VerticalScroll)
        container.remove_children()

        if not matches:
            label.display = False
            container.display = False
            return

        label.display = True
        container.display = True

        # Demo mode: keyword rows are raw scan output captured from real
        # servers (file listings, grep hits). Arbitrary strings in them
        # (project/brand names in filenames) defeat pattern scrubbing, so
        # hide the content entirely rather than half-redact it.
        if getattr(self.app, "demo_mode", False):
            container.mount(
                Static(f"[dim]{tr('{total} match(es) hidden in demo mode', total=len(matches))}[/dim]")
            )
            return

        for match in matches[:20]:
            server_id = match.get('server_id', '')
            source = match.get('source', '')
            content = match.get('content', '')

            if len(content) > 200:
                content = content[:200] + "..."

            # Scan output is raw text from the server: content, not markup.
            container.mount(Static(Content.assemble(
                literal(tr("Server: {server}", server=server_id), "bold"),
                "\n  ",
                literal(tr("Source: {source}", source=source)),
                "\n  ",
                literal(content, "dim"),
                "\n",
            )))

    def _clear_keyword_results(self) -> None:
        """Hide and clear keyword results panel."""
        self.query_one("#keyword_matches_label").display = False
        container = self.query_one("#keyword_matches_container", VerticalScroll)
        container.display = False
        container.remove_children()


    def action_refresh(self) -> None:
        """Force-refresh the instance list from every provider and the teams."""
        self._asked_refresh = True
        self._fetch_instances(force_refresh=True)
        self._fetch_ovh_instances()
        self._fetch_hetzner_instances()
        self._fetch_hetzner_robot_instances()
        self._fetch_registered_providers(asked=True)
        self._fetch_shared_servers()

    def action_focus_search(self) -> None:
        """Focus the search input."""
        search_input = self.query_one("#search_input", Input)
        search_input.focus()

    def action_select_instance(self) -> None:
        """Handle instance selection."""
        from servonaut.screens.server_actions import ServerActionsScreen

        table = self.query_one(InstanceTable)
        instance = table.get_selected_instance()

        if instance:
            self.app.push_screen(ServerActionsScreen(instance))
        else:
            self.app.notify(tr("No instance selected"), severity="warning")

    def action_manage_ssh_ref(self) -> None:
        """Open the BW SSH ref editor for the selected instance.

        Top-level shortcut so users can manage SSH refs without drilling
        into ServerActionsScreen. Loads the existing ref (if any) so the
        modal opens in edit mode when appropriate.
        """
        table = self.query_one(InstanceTable)
        instance = table.get_selected_instance()
        if not instance:
            self.app.notify(tr("No instance selected"), severity="warning")
            return
        if not getattr(self.app, "bw_ssh_config_service", None):
            self.app.notify(
                tr("BW SSH service unavailable — sign in to manage SSH refs"),
                severity="warning",
            )
            return
        self.run_worker(
            self._open_ssh_ref_editor(instance),
            group="ssh_ref_edit",
            exclusive=True,
        )

    async def _open_ssh_ref_editor(self, instance: dict) -> None:
        from servonaut.screens.ssh_ref_editor import SshRefEditorModal
        from servonaut.services.ssh_ref_keying import read_ref, ref_target
        target = ref_target(connection_instance(self.app, instance))
        existing = None
        try:
            stored = (
                await read_ref(self.app.bw_ssh_config_service, target)
                if target is not None
                else None
            )
            existing = stored.row if stored is not None else None
        except Exception as exc:
            # 404 → no ref yet (add mode). Any other error: log + assume add mode.
            import logging
            logging.getLogger(__name__).debug(
                "Failed to preload SSH ref: %s", type(exc).__name__,
            )
        saved = await self.app.push_screen_wait(
            SshRefEditorModal(instance, existing_ref=existing),
        )
        if saved and hasattr(self.app, "_refresh_ssh_verify_status"):
            self.run_worker(
                self.app._refresh_ssh_verify_status(),
                group="memory_io",
            )

    def action_verify_ssh(self) -> None:
        """Run the SSH verify probe for the selected instance.

        Top-level shortcut mirroring ServerActionsScreen's V binding so the
        user can probe a key without diving into the action menu.
        """
        from servonaut.screens.server_actions import ServerActionsScreen
        table = self.query_one(InstanceTable)
        instance = table.get_selected_instance()
        if not instance:
            self.app.notify(tr("No instance selected"), severity="warning")
            return
        # Delegate to ServerActionsScreen's existing verify flow so behaviour
        # stays in lockstep — push the screen, then trigger its action.
        screen = ServerActionsScreen(instance)
        self.app.push_screen(screen)
        # ServerActionsScreen.action_verify_ssh runs in a worker; calling it
        # right after push is safe (the screen mounts then the action fires).
        self.app.call_later(screen.action_verify_ssh)

    def _get_selected_running_instance(self) -> Optional[dict]:
        """Get the selected instance, validate it's connectable.

        Only EC2 instances are checked for state: the other providers' rows,
        custom servers and team shared servers have no AWS state.

        Returns:
            Instance dict if valid, None otherwise.
        """
        table = self.query_one(InstanceTable)
        instance = table.get_selected_instance()

        if not instance:
            self.app.notify(tr("No instance selected"), severity="warning")
            return None

        if _is_aws_row(instance) and instance.get('state') != 'running':
            self.app.notify(
                tr(
                    "Instance is {state}. Only running instances can connect.",
                    state=instance.get('state'),
                ),
                severity="warning", markup=False,
            )
            return None

        if refuse_unresolved(self.app, instance):
            return None
        return instance

    def action_ssh_connect(self) -> None:
        """Quick SSH connect to selected instance."""
        instance = self._get_selected_running_instance()
        if not instance:
            return
        display = instance
        # Demo mode redacts rows in place; connect to the real record.
        instance = connection_instance(self.app, display)

        try:
            profile = self.app.connection_service.resolve_profile(instance)
            host = self.app.connection_service.get_target_host(instance, profile)

            if not host:
                self.app.notify(tr("No IP address available for this instance."), severity="error")
                return

            proxy_args = []
            if profile:
                proxy_args = self.app.connection_service.get_proxy_args(profile)

            # Custom servers use their own username/port/key; OVH uses provider defaults; AWS uses config defaults
            if instance.get('is_shared') is True:
                # The team's login and port. The team's key (vault or SSH
                # certificate), when it has one, replaces the user's own
                # configured key when the session starts.
                username = (
                    (profile.username if profile else None)
                    or instance.get('username')
                    or self.app.config_manager.get().default_username
                )
                port = instance.get('port') or None
                key_path = self.app.ssh_service.get_key_path(instance['id'])
            elif instance.get('is_custom'):
                username = instance.get('username') or 'root'
                port = instance.get('port') or 22
                key_path = instance.get('ssh_key') or instance.get('key_name') or None
            elif instance.get('is_ovh'):
                # The OVH account's own default key and username, the same
                # ones the server actions and background reads use.
                ovh_options = self.app.connection_service.resolve_ovh_connection(instance)
                username = (profile.username if profile else None) or ovh_options["username"]
                port = None
                key_path = ovh_options["key_path"] or None
            elif instance.get('is_hetzner_robot'):
                username = (profile.username if profile else None) or instance.get('username') or 'root'
                port = None
                key_path = self.app.ssh_service.get_key_path(instance['id'], account_default=instance.get('ssh_key'))
            elif instance.get('is_hetzner'):
                username = (
                    (profile.username if profile else None)
                    or instance.get('username')
                    or 'root'
                )
                port = None
                key_path = (
                    instance.get('ssh_key')
                    or self.app.config_manager.get().default_key
                    or None
                )
            else:
                username = (
                    hinted_login(instance, profile)
                    or self.app.config_manager.get().default_username
                )
                port = ssh_hints(instance).port
                key_path = self.app.ssh_service.get_key_path(instance['id'])
                if not key_path and instance.get('key_name'):
                    key_path = self.app.ssh_service.discover_key(instance['key_name'])

            extra_options = self.app.connection_service.get_extra_options(instance, profile)
            conn = {
                "host": host, "username": username, "key_path": key_path,
                "proxy_args": proxy_args, "port": port, "extra_options": extra_options,
                "profile": profile,
            }
        except SSHRefusal as exc:
            logging.getLogger(__name__).warning("SSH launch refused: %s", exc)
            self.app.notify(str(exc), severity="error", markup=False)
            return
        except Exception as e:
            self.app.notify(tr("SSH error: {error}", error=e), severity="error", markup=False)
            return
        if self._ssh_connecting:
            self.app.notify(
                tr("Still preparing the SSH connection: wait for it to finish."),
                severity="warning",
                markup=False,
            )
            return
        if not self._ssh_needs_remote_lookup(instance):
            self._finish_ssh_launch(display, instance, conn)
            return
        label = display.get("name") or display.get("id", "instance")
        self._ssh_connecting = True
        self._set_action_busy_note(tr("Preparing the SSH connection for {server}…", server=label))
        self.run_worker(
            self._launch_ssh(display, instance, conn),
            group="ssh_connect", exclusive=True, exit_on_error=False,
        )

    def _has_team_twin(
        self,
        instance: Mapping[str, Any],
        rows: Optional[list[dict[str, Any]]] = None,
    ) -> bool:
        """True if *instance* is a team row or matches a shared row via :func:`is_same_server`."""
        if instance.get("is_shared") is True:
            return True
        candidates = rows if rows is not None else team_rows(self.app)
        if not candidates:
            return False
        from servonaut.services.shared_servers import as_shared_row, is_same_server

        return any(is_same_server(as_shared_row(row), instance) for row in candidates)

    def _ssh_needs_remote_lookup(self, instance: Mapping[str, Any]) -> bool:
        """Return False on a signed-out/offline row so SSH launches synchronously."""
        auth = getattr(self.app, "auth_service", None)
        is_auth = bool(auth and getattr(auth, "is_authenticated", False))
        vault_svc = getattr(self.app, "vault_command_service", None)
        bw_svc = getattr(self.app, "bw_ssh_config_service", None)
        if vault_svc is not None or getattr(self.app, "vault_available", False):
            return True
        if bw_svc is not None and is_auth:
            return True
        return self._has_team_twin(instance)

    def _finish_ssh_launch(
        self,
        display: dict,
        target: dict,
        conn: dict,
        *,
        via_team: str = "",
    ) -> None:
        """Build the final argv and open the SSH terminal."""
        from servonaut.services.ssh_credentials import ssh_identity_kwargs

        profile = conn.get("profile")
        try:
            ssh_cmd = self.app.ssh_service.build_ssh_command(
                host=conn["host"],
                username=conn["username"],
                key_path=conn.get("key_path"),
                proxy_args=conn.get("proxy_args") or [],
                port=conn.get("port"),
                extra_options=conn.get("extra_options") or [],
                **{key: value for key, value in ssh_identity_kwargs(conn).items() if value},
            )

            if self.app.terminal_service.launch_ssh_in_terminal(ssh_cmd):
                name = display.get("name") or display.get("id", "instance")
                if via_team:
                    launched = tr(
                        "SSH session launched for {server} with team {team}'s key",
                        server=name, team=via_team,
                    )
                elif profile and profile.bastion_host:
                    launched = tr(
                        "SSH session launched for {server} via {host}",
                        server=name, host=profile.bastion_host,
                    )
                else:
                    launched = tr("SSH session launched for {server}", server=name)
                self.app.notify(launched, markup=False)
                self._maybe_show_memory_prompt(display)
                try:
                    self._maybe_pull_annotations(target)
                except Exception:
                    pass
            else:
                terminal_error = getattr(self.app.terminal_service, "last_error", None)
                self.app.notify(
                    terminal_error
                    if isinstance(terminal_error, str) and terminal_error
                    else tr(
                        "No terminal emulator detected. Set '{setting}' in settings.",
                        setting="terminal_emulator",
                    ),
                    severity="error",
                    markup=False,
                )
        except SSHRefusal as exc:
            logging.getLogger(__name__).warning("SSH launch refused: %s", exc)
            self.app.notify(str(exc), severity="error", markup=False)
        except Exception as e:
            self.app.notify(tr("SSH error: {error}", error=e), severity="error", markup=False)

    async def _prepare_quick_ssh_conn(
        self,
        source_instance: dict,
        target: dict,
        base_conn: dict,
        *,
        allow_bastion: bool,
        is_native_vault: bool = False,
        vault_runtime: Any,
    ) -> Optional[dict]:
        """Resolve bastion vault leases and target connection fields for *target*."""
        from servonaut.screens.server_actions import scrub_for_display
        from servonaut.services.ssh_credentials import (
            VaultCredentialError,
            bastion_hop_hint,
            bastion_lease,
        )

        out = dict(base_conn)
        if target is not source_instance:
            profile = self.app.connection_service.resolve_profile(target)
            out["profile"] = profile
            out["host"] = (
                self.app.connection_service.get_target_host(target, profile)
                or target.get("public_ip")
                or target.get("private_ip")
                or target.get("host")
                or target.get("hostname")
                or out.get("host")
            )
            out["username"] = (
                (profile.username if profile else None)
                or target.get("username")
                or self.app.config_manager.get().default_username
                or "ubuntu"
            )
            out["port"] = target.get("port")
            out["extra_options"] = self.app.connection_service.get_extra_options(
                target, profile
            )
        else:
            profile = (
                out.get("profile")
                if out.get("profile") is not None
                else self.app.connection_service.resolve_profile(target)
            )
            out["profile"] = profile

        uses_rule_route = is_native_vault or (
            allow_bastion
            and not any(target.get(flag) for flag in (
                "is_ovh", "is_custom", "is_hetzner", "is_hetzner_robot",
            ))
        )
        hop = None
        if uses_rule_route:
            try:
                hop = await bastion_lease(
                    profile,
                    fleet_rows(self.app),
                    vault_runtime=vault_runtime,
                    connection_service=self.app.connection_service,
                    cache=getattr(self.app, "vault_lease_cache", None),
                )
            except VaultCredentialError as exc:
                self.app.notify(
                    scrub_for_display(self.app, str(exc)),
                    severity="error",
                    markup=False,
                )
                return None
            if hop is None:
                hint = bastion_hop_hint(profile, fleet_rows(self.app), vault_runtime)
                if hint is not None:
                    self.app.notify(
                        scrub_for_display(self.app, hint),
                        severity="warning",
                        markup=False,
                    )

        if uses_rule_route or target is not source_instance:
            try:
                if profile:
                    proxy_args = self.app.connection_service.get_proxy_args(profile, hop=hop)
                elif target is source_instance:
                    proxy_args = out.get("proxy_args") or []
                else:
                    proxy_args = []
                out["proxy_args"] = proxy_args
            except SSHRefusal as exc:
                self.app.notify(str(exc), severity="error", markup=False)
                return None

        if not out.get("host"):
            self.app.notify(tr("No IP address available for this instance."), severity="error")
            return None
        return out

    async def _launch_ssh(self, display: dict, instance: dict, conn: dict) -> None:
        """Resolve CA -> Vault -> Personal BW -> Team BW -> Local and open SSH."""
        from servonaut.screens._team_share import cached_teams_for, set_cached_teams
        from servonaut.screens.server_actions import (
            _NullBwService,
            _NullTeamService,
            scrub_for_display,
        )
        from servonaut.services.ssh_credentials import lost_team_key_hint
        from servonaut.services.ssh_ref_resolver import (
            SshRefResolver, native_failure_message, resolve_target, team_key_hint,
        )
        try:
            rows = team_rows(self.app)
            own_row = instance.get("is_shared") is not True
            bw_svc = getattr(self.app, "bw_ssh_config_service", None)
            team_svc = getattr(self.app, "team_service", None)
            vault_runtime = getattr(self.app, "vault_command_service", None)

            teams_supplier = None
            if team_svc is not None and self._has_team_twin(instance, rows):
                cached = cached_teams_for(self.app, team_svc)
                if cached is not None:
                    teams = cached
                else:
                    teams = []
                    try:
                        teams = await team_svc.list_teams()
                        set_cached_teams(self.app, team_svc, teams)
                    except Exception as exc:
                        logging.getLogger(__name__).warning(
                            "Could not load teams list for quick SSH: %s", exc
                        )
                teams_supplier = lambda: teams  # noqa: E731

            resolver = SshRefResolver(
                bw_ssh_config_service=bw_svc or _NullBwService(),
                team_service=team_svc or _NullTeamService(),
                ssh_service=self.app.ssh_service,
                teams_supplier=teams_supplier,
                vault_runtime=vault_runtime,
            )

            try:
                target, resolved = await resolve_target(resolver, instance, rows)
            except Exception as exc:
                logging.getLogger(__name__).warning(
                    "SSH credential resolution failed: %s", type(exc).__name__
                )
                self.app.notify(
                    scrub_for_display(self.app, native_failure_message(
                        exc, instance, rows, lead="The configured SSH credential could not be used",  # not-ui: the service joins it to an English reason
                        vault_advice=False,
                    )),
                    severity="error",
                    markup=False,
                )
                return

            if own_row:
                lost = lost_team_key_hint(instance, vault_runtime)
                if lost:
                    text = f"{lost} {tr('Connecting without it.')}" if resolved is not None else lost
                    self.app.notify(scrub_for_display(self.app, text), severity="warning", markup=False)

            team_via = ""
            if own_row and target.get("is_shared") is True:
                tname = target.get("team_name") or target.get("team_slug") or ""
                if tname:
                    team_via = str(tname)

            if resolved is not None and resolved.source in ("ca", "vault"):
                if (
                    not resolved.identity_agent
                    or not getattr(resolved, "identity_file", None)
                    or not resolved.known_hosts_path
                ):
                    self.app.notify(
                        tr("The configured Vault SSH credential is incomplete."),
                        severity="error",
                        markup=False,
                    )
                    return
                native_conn = await self._prepare_quick_ssh_conn(
                    instance,
                    target,
                    conn,
                    allow_bastion=True,
                    is_native_vault=True,
                    vault_runtime=vault_runtime,
                )
                if native_conn is None:
                    return
                native_conn.update(
                    {
                        "host": getattr(resolved.lease, "target_host", None) or native_conn["host"],
                        "username": resolved.login_user or native_conn["username"],
                        "key_path": None,
                        "port": getattr(resolved.lease, "target_port", None) or native_conn.get("port"),
                        "identity_agent": resolved.identity_agent,
                        "identity_file": resolved.identity_file,
                        "certificate_path": resolved.certificate_path,
                        "known_hosts_path": resolved.known_hosts_path,
                    }
                )
                self._finish_ssh_launch(display, target, native_conn, via_team=team_via)
                return

            if resolved is not None and resolved.source in ("personal", "team"):
                if not resolved.item_id:
                    self.app.notify(
                        tr("Bitwarden ref is missing item_id — re-register via Settings."),
                        severity="error",
                        markup=False,
                    )
                    return
                self._set_action_busy_note(tr("Reading the SSH key from Bitwarden…"))
                key_path = await _vault_bind.resolve_bw_ssh_key_path(self.app, resolved.item_id)
                if key_path is None:
                    return
                bw_conn = await self._prepare_quick_ssh_conn(
                    instance,
                    target,
                    conn,
                    allow_bastion=False,
                    vault_runtime=vault_runtime,
                )
                if bw_conn is None:
                    return
                bw_conn["key_path"] = key_path
                self._finish_ssh_launch(display, target, bw_conn, via_team=team_via)
                return

            if resolved is None:
                hint = team_key_hint(target, rows, vault_runtime, surface="tui")
                if hint:
                    self.app.notify(scrub_for_display(self.app, hint), severity="warning", markup=False)
                    return
                no_key_conn = await self._prepare_quick_ssh_conn(
                    instance,
                    target,
                    conn,
                    allow_bastion=True,
                    vault_runtime=vault_runtime,
                )
                if no_key_conn is None:
                    return
                self._finish_ssh_launch(display, target, no_key_conn, via_team=team_via)
                return

            local_conn = await self._prepare_quick_ssh_conn(
                instance,
                target,
                conn,
                allow_bastion=True,
                vault_runtime=vault_runtime,
            )
            if local_conn is None:
                return
            if resolved.local_key_path and not local_conn.get("key_path"):
                local_conn["key_path"] = resolved.local_key_path
            self._finish_ssh_launch(display, target, local_conn, via_team=team_via)
        finally:
            self._ssh_connecting = False
            self._sync_memory_note()

    def _maybe_show_memory_prompt(self, instance: dict) -> None:
        """Mount the first-connect memory-build banner for *instance*.

        Gated on:
            * App has a memory_service wired.
            * Instance not seen yet in this session.
            * ``memory_first_connect_dismissed_count < MAX_DISMISSALS``.
            * Memory is not opted-out for this specific server.
            * The server has no memory yet, or its snapshot is older than
              ``MemoryConfig.first_connect_reprompt_seconds`` — a recently
              probed server is never re-prompted.
        """
        try:
            from servonaut.config.schema import (
                DEFAULT_FIRST_CONNECT_REPROMPT_SECONDS,
            )
            from servonaut.screens.fleet_memory import snapshot_age_seconds
            from servonaut.widgets.memory_prompt import (
                MemoryPrompt, memory_needs_reprompt,
                should_show_first_connect_prompt,
            )

            app = self.app
            memory_service = getattr(app, "memory_service", None)
            if memory_service is None:
                return

            iid = instance.get("id") or instance.get("name", "")
            iname = instance.get("name", "")
            if not iid:
                return

            seen = getattr(app, "memory_first_connect_seen", None)
            if seen is None:
                seen = set()
                app.memory_first_connect_seen = seen
            if iid in seen:
                return

            config = app.config_manager.get() if app.config_manager else None
            if not should_show_first_connect_prompt(config):
                return
            if memory_service.is_memory_disabled(iid, iname):
                return

            # Suppress the banner for servers whose memory was probed
            # recently — only re-prompt when memory is missing entirely or
            # the snapshot has aged past the re-prompt threshold.
            provider = instance_provider(instance)
            try:
                modules = memory_service.get_all_modules(iid, provider)
            except Exception:  # noqa: BLE001 — never break SSH launch
                modules = {}
            reprompt_after = getattr(
                memory_service, "first_connect_reprompt_seconds", None
            )
            if not isinstance(reprompt_after, int) or isinstance(reprompt_after, bool):
                reprompt_after = DEFAULT_FIRST_CONNECT_REPROMPT_SECONDS
            age = snapshot_age_seconds(modules) if modules else None
            if not memory_needs_reprompt(age, reprompt_after):
                return

            seen.add(iid)

            # Mount the banner at the top of the instance list container —
            # after the search input but before the instance table.
            container = self.query_one("#instance_list_container")
            prompt = MemoryPrompt(instance)
            container.mount(prompt, after=self.query_one("#search_input"))
        except Exception as exc:  # noqa: BLE001 — UI helper must never break SSH launch
            import logging
            logging.getLogger(__name__).debug(
                "Could not show first-connect memory prompt: %s", exc
            )

    def _maybe_pull_annotations(self, instance: dict) -> None:
        """Kick off a best-effort annotation pull for *instance* on first connect.

        Runs once per instance per session (deduped via
        ``app.memory_annotations_pulled_seen``).  Requires Memory Sync to be
        configured; silently no-ops when it is not.  The actual pull runs in a
        Textual worker so it never blocks the UI.
        """
        app = self.app
        sync = getattr(app, "memory_sync_service", None)
        if sync is None or not getattr(sync, "is_configured", False):
            return

        iid = instance.get("id") or instance.get("name", "")
        if not iid:
            return

        pulled = getattr(app, "memory_annotations_pulled_seen", None)
        if pulled is None:
            pulled = set()
            app.memory_annotations_pulled_seen = pulled
        if iid in pulled:
            return
        pulled.add(iid)

        app.run_worker(
            self._pull_annotations_worker(instance),
            group="memory_annotations_pull",
            exclusive=False,
        )

    async def _pull_annotations_worker(self, instance: dict) -> None:
        """Worker coroutine that pulls memory (annotations + findings) for
        *instance* from the server on first connect. Best-effort; per-pull
        errors are swallowed so one unreachable instance can't break the flow."""
        app = self.app
        sync = getattr(app, "memory_sync_service", None)
        if sync is None:
            return
        iid = instance.get("id") or instance.get("name", "")
        name = instance.get("name", "")
        provider = instance_provider(instance)
        try:
            if await sync.pull_annotations(iid, name, provider) == "updated":
                app.notify(tr("Annotations updated for {server}", server=name), markup=False)
        except Exception:
            pass
        try:
            if await sync.pull_findings(iid, name, provider) == "updated":
                app.notify(tr("Findings updated for {server}", server=name), markup=False)
        except Exception:
            pass

    def action_open_files(self) -> None:
        """Open Files for the selected instance."""
        instance = self._get_selected_running_instance()
        if not instance:
            return
        from servonaut.screens.server_tools import open_files
        open_files(self.app, instance)

    def action_open_console(self) -> None:
        """Open Console (Run tab) for the selected instance."""
        instance = self._get_selected_running_instance()
        if not instance:
            return
        from servonaut.screens.server_tools import open_console
        open_console(self.app, instance)

    def action_follow_log(self) -> None:
        """Open Console and pick a log file to follow."""
        instance = self._get_selected_running_instance()
        if not instance:
            return
        from servonaut.screens.server_tools import open_console
        open_console(self.app, instance, pick_log=True)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        btn_id = event.button.id
        if isinstance(event.button, FleetChip):
            event.stop()
            self._press_chip(event.button)
        elif btn_id == "fleet_refresh":
            event.stop()
            self.action_refresh()
        elif btn_id == "fleet_add_server":
            event.stop()
            self.action_add_server()
        elif btn_id == "btn_empty_add_custom":
            event.stop()
            from servonaut.screens.custom_servers import CustomServersScreen

            self.app.push_screen(
                CustomServersScreen(open_add_form=True),
                callback=lambda _res: self._sync_from_app_instances(),
            )
        elif btn_id == "btn_empty_cloud_settings":
            event.stop()
            open_settings = getattr(self.app, "open_settings_screen", None)
            if callable(open_settings):
                open_settings("aws")
            else:
                from servonaut.screens.settings import SettingsScreen

                self.app.push_screen(SettingsScreen(initial_panel="aws"))
        elif btn_id == "btn_empty_teams":
            event.stop()
            from servonaut.screens.team_management import TeamManagementScreen

            self.app.switch_screen(TeamManagementScreen())
        elif btn_id in ("fleet_copy_row", "fleet_copy_row_line"):
            event.stop()
            self.action_copy_row()
        elif btn_id == "fleet_btn_ssh":
            event.stop()
            self.action_ssh_connect()
        elif btn_id == "fleet_btn_files":
            event.stop()
            self.action_open_files()
        elif btn_id == "fleet_btn_console":
            event.stop()
            self.action_open_console()
        elif btn_id == "fleet_btn_logs":
            event.stop()
            self.action_follow_log()
        elif btn_id == "fleet_btn_memory":
            event.stop()
            self.action_open_memory()
        elif btn_id == "fleet_btn_ai":
            event.stop()
            self.action_ai_analysis()
        elif btn_id == "fleet_btn_actions":
            event.stop()
            self.action_select_instance()

    def action_copy_value(self) -> None:
        """Move onto the selected server's values to copy one of them."""
        if not self.query_one(InstanceTable).get_selected_instance():
            self.app.notify(tr("No instance selected"), severity="warning")
            return
        values = self.query_one(
            "#fleet_values" if self.query_one("#fleet_inspector").display
            else "#fleet_value_line",
        )
        values.begin_walk()

    def action_copy_row(self) -> None:
        """Copy full selected instance row data to clipboard."""
        from servonaut.utils.platform_utils import CopyOutcome, copy_text

        table = self.query_one(InstanceTable)
        instance = table.get_selected_instance()

        if not instance:
            self.app.notify(tr("No instance selected"), severity="warning")
            return

        # The same values, in the same order, as the inspector lists them.
        text = "  ".join(instance_values(instance).values())

        name = instance.get('name') or instance.get('id', '')
        outcome = copy_text(self.app, text)
        if outcome is CopyOutcome.COPIED:
            self.app.notify(tr("Copied: {name}", name=name), markup=False)
        elif outcome is CopyOutcome.SENT_TO_TERMINAL:
            self.app.notify(tr("Sent to the terminal clipboard: {name}", name=name), markup=False)
        else:
            self.app.notify(tr("Clipboard not available"), severity="warning")

    def action_ai_analysis(self) -> None:
        """Open AI analysis for selected instance."""
        instance = self._get_selected_running_instance()
        if not instance:
            return
        from servonaut.screens.ai_analysis import AIAnalysisScreen
        self.app.push_screen(AIAnalysisScreen(instance=instance))

    def action_open_memory(self) -> None:
        """Open the per-instance Memory screen for the selected row.

        Memory opens without the running-state gate the SSH-driven actions
        use: operators should still be able to view a server's cached facts
        when the instance is stopped, and the memory screen itself handles
        refresh-while-offline with a clear warning.
        """
        table = self.query_one(InstanceTable)
        instance = table.get_selected_instance()
        if not instance:
            self.app.notify(tr("Select an instance first."), severity="warning")
            return
        from servonaut.screens.memory import MemoryScreen
        self.app.push_screen(MemoryScreen(instance))

    def action_fleet_db_scan(self) -> None:
        """Open the fleet DB-credential scan over all known instances (B3)."""
        instances = list(self.app.instances or [])
        if not instances:
            self.app.notify(tr("No instances to scan."), severity="warning")
            return
        from servonaut.screens.db_fleet_scan import DbFleetScanScreen
        self.app.push_screen(DbFleetScanScreen(instances))

    def action_add_server(self) -> None:
        """Open the Add server workflow picker (custom SSH or cloud instance)."""
        def _picked(choice: Optional[str]) -> None:
            if choice == "custom":
                from servonaut.screens.custom_servers import CustomServersScreen

                self.app.push_screen(
                    CustomServersScreen(open_add_form=True),
                    callback=lambda _res: self._sync_from_app_instances(),
                )
            elif choice == "aws":
                from servonaut.screens.aws_create import AWSCreateScreen

                self.app.push_screen(AWSCreateScreen())
            elif choice == "hetzner":
                from servonaut.screens.hetzner_create import HetznerCreateScreen

                self.app.push_screen(HetznerCreateScreen())
            elif choice == "ovh":
                from servonaut.screens.ovh_cloud_create import OVHCloudCreateScreen

                self.app.push_screen(OVHCloudCreateScreen())
            elif choice == "connect_provider":
                from servonaut.widgets.sidebar import provider_ready

                target_panel = next(
                    (
                        panel_id
                        for provider_id, panel_id in (
                            ("aws", "aws"),
                            ("hetzner", "hetzner"),
                            ("ovh", "ovh"),
                        )
                        if not provider_ready(self.app, provider_id)
                    ),
                    "aws",
                )
                self.app.open_settings_screen(target_panel)

        self.app.push_screen(AddServerModal(), callback=_picked)

    _ssh_connecting: bool = False
    _vault_binding: bool = False

    def action_use_vault_key(self) -> None:
        """Bind a Vault SSH key directly to the selected instance row."""
        if self._vault_binding:
            self.app.notify(
                tr("Vault key binding is already in progress."),
                severity="warning",
                markup=False,
            )
            return
        instance = self.query_one(InstanceTable).get_selected_instance()
        if not instance:
            self.app.notify(tr("No instance selected"), severity="warning")
            return
        if refuse_unresolved(self.app, instance):
            return
        service = getattr(self.app, "vault_command_service", None)
        if service is None:
            self.app.notify(tr("Vault services are unavailable."), severity="warning", markup=False)
            return
        real = connection_instance(self.app, instance)

        async def _flow() -> None:
            from servonaut.screens._vault_bind import remember_team_vault_binding
            from servonaut.screens.server_actions import VaultBindingModal

            self._vault_binding = True
            self._set_action_busy_note(tr("Opening vault key binding…"))
            try:
                values = await self.app.push_screen_wait(VaultBindingModal(service, real))
                if not values:
                    return
                self._set_action_busy_note(tr("Binding Vault SSH key…"))
                try:
                    result = await apply_vault_binding(self.app, service, real, values)
                except Exception as exc:
                    self.app.notify(
                        tr("Vault key binding failed: {error}", error=format_vault_bind_error(exc)),
                        severity="error",
                        markup=False,
                    )
                    return
                if values.get("team") and real.get("is_shared") is True:
                    binding = remember_team_vault_binding(self.app, real, result)
                    if binding is not None:
                        instance["credential_binding"] = binding
                self.app.notify(tr("Vault key bound."), markup=False)
                self._update_detail_panel()
            finally:
                self._vault_binding = False
                self._sync_memory_note()

        self.run_worker(_flow(), group="vault", exclusive=True)

    def _set_action_busy_note(self, text: str) -> None:
        """Show transient busy hint in StatusBar without adding layout chrome."""
        if not getattr(self, "is_attached", False):
            return
        try:
            self.query_one(StatusBar).set_note(text)
        except Exception:
            pass
