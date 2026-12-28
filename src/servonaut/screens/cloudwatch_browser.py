"""CloudWatch Logs browser screen for Servonaut.

With several AWS accounts configured an account picker leads the filters;
log groups and events are read from the chosen account.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from rich.cells import cell_len
from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, Vertical, VerticalScroll
from textual.content import Content
from textual.css.query import NoMatches

from servonaut.i18n import tr, trc, trn
from servonaut.utils.markup import literal, message_content
from servonaut.widgets._layout_refit import LayoutRefitMixin
from servonaut.widgets.action_button import ActionButton, ActionRow
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen
from textual.widgets import Button, DataTable, Footer, Input, Label, Select, Static

from servonaut.screens._binding_guard import check_action_passthrough
from servonaut.screens._fetch_focus import FetchFocusMixin
from servonaut.screens._provider_accounts import (
    cloudwatch_service,
    provider_accounts,
    show_account_labels,
)
from servonaut.services.cloudwatch_service import CloudWatchService
from servonaut.config.secrets import resolve_secret
from servonaut.services.ip_enrichment_service import (
    abuseipdb_base_url, abuseipdb_key_problem, ip_api_base_url,
)
from servonaut.widgets.account_picker import AccountPicker

logger = logging.getLogger(__name__)

_AWS_REGIONS = [
    (tr("US East (N. Virginia)"), "us-east-1"),
    (tr("US East (Ohio)"), "us-east-2"),
    (tr("US West (N. California)"), "us-west-1"),
    (tr("US West (Oregon)"), "us-west-2"),
    (tr("EU (Ireland)"), "eu-west-1"),
    (tr("EU (Frankfurt)"), "eu-central-1"),
    (tr("EU (London)"), "eu-west-2"),
    (tr("EU (Paris)"), "eu-west-3"),
    (tr("EU (Stockholm)"), "eu-north-1"),
    (tr("EU (Milan)"), "eu-south-1"),
    (tr("Asia Pacific (Tokyo)"), "ap-northeast-1"),
    (tr("Asia Pacific (Seoul)"), "ap-northeast-2"),
    (tr("Asia Pacific (Singapore)"), "ap-southeast-1"),
    (tr("Asia Pacific (Sydney)"), "ap-southeast-2"),
    (tr("Asia Pacific (Mumbai)"), "ap-south-1"),
    (tr("Asia Pacific (Hong Kong)"), "ap-east-1"),
    (tr("Canada (Central)"), "ca-central-1"),
    (tr("South America (São Paulo)"), "sa-east-1"),
    (tr("Middle East (Bahrain)"), "me-south-1"),
    (tr("Africa (Cape Town)"), "af-south-1"),
]

_TIME_RANGE_OPTIONS = [
    (tr("Last 1 min"), 1),
    (tr("Last 5 mins"), 5),
    (tr("Last 15 mins"), 15),
    (tr("Last 30 mins"), 30),
    (tr("Last 1 hour"), 60),
    (tr("Last 2 hours"), 120),
    (tr("Last 6 hours"), 360),
    (tr("Last 12 hours"), 720),
    (tr("Last 24 hours"), 1440),
    (tr("Last 48 hours"), 2880),
    (tr("Last 7 days"), 10080),
]

_PAGE_SIZE = 100

_EVENT_COLUMNS = (tr("Time"), tr("Stream"), tr("Message"))

# Widest a column of the events table grows; wider values end in an ellipsis
# (the full event is shown below the table when a row is selected).
_STREAM_COLUMN_MAX = 32

_TOP_IPS_HEADING = tr("Top IPs")


class _IpsHeader(LayoutRefitMixin, Horizontal):
    """The Top IPs header row; tells the screen when its own width is known or changes."""

    def on_resize(self) -> None:
        self._sync_header()

    def _refit_for_layout(self) -> None:
        self._sync_header()

    def _sync_header(self) -> None:
        self._mark_layout_fitted()
        fit = getattr(self.screen, "_fit_ips_header", None)
        if fit is not None:
            fit()

# What WAF did with an address's requests, as the action column words it.
_IP_ACTION_WORDS = {
    "blocked": trc("WAF result", "BLOCKED"),
    "allowed": trc("WAF result", "ALLOWED"),
    "mixed": trc("WAF result", "MIXED"),
}

# The Top IPs action column is as wide as its longest label.
_IP_ACTION_WIDTH = max(
    len("BLOCKED"), *(cell_len(word) for word in _IP_ACTION_WORDS.values())  # not-ui: width only
)

# The filter button's words for each filter id.
_IP_FILTER_WORDS = {
    "All": tr("Filter: all"),
    "Allowed": tr("Filter: allowed"),
    "Blocked": tr("Filter: blocked"),
}


def _column_width(label: str, cells: Sequence[str], cap: Optional[int] = None) -> int:
    """Cells needed to show *label* and every value in *cells*, at most *cap*."""
    width = max([cell_len(label), *(cell_len(cell) for cell in cells)])
    return min(width, cap) if cap else width


def _aligned(*labels: str) -> List[str]:
    """*labels* indented and padded so that the values after them line up."""
    width = max(cell_len(label) for label in labels) + 2
    return [f"  {label}{' ' * (width - cell_len(label))}" for label in labels]


def _reset_columns(table: DataTable, columns: Sequence[Tuple[str, int]]) -> None:
    """Replace the columns of *table* (and its rows) with fixed-width ones.

    The widths are worked out here from the rows about to be added, rather
    than left to the table: it measures new rows a frame after they arrive,
    and a frame drawn in between keeps the header-wide columns it was drawn
    with, cutting every value short until something else redraws the table.
    """
    table.clear(columns=True)
    for label, width in columns:
        table.add_column(label, width=width)


class CloudWatchBrowserScreen(FetchFocusMixin, WorkspaceScreen):
    """Screen for browsing AWS CloudWatch log groups and events."""

    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 80
    CONTENT_NARROW_WIDTH = 125

    BINDINGS = [
        Binding("escape", "back", tr("Back"), show=True),
        Binding("f5", "fetch", tr("Fetch"), show=True),
        Binding("y", "copy_output", trc("verb", "Copy"), show=True),
        Binding("b", "ban_ip", tr("Ban IP"), show=True),
        Binding("n", "next_page", tr("Next"), show=True),
        Binding("p", "prev_page", trc("short for previous page", "Prev"), show=True),
        Binding("f", "cycle_ip_filter", tr("Filter IPs"), show=True),
        Binding("i", "ip_info", tr("IP info"), show=True),
    ]

    _IP_FILTERS = ["All", "Allowed", "Blocked"]  # not-ui: filter ids

    # Filter columns follow the available workspace content width. Terminal
    # height still supplies -short / -tall for compact vertical spacing.
    HORIZONTAL_BREAKPOINTS = [(0, "-narrow"), (150, "-wide")]
    VERTICAL_BREAKPOINTS = [(0, "-short"), (40, "-tall")]

    # Label of the AWS account whose logs are read ("" = default).
    _account: str = ""
    FETCH_BUTTON_ID = "cw_btn_fetch"
    RESULTS_TABLE_ID = "cloudwatch_events_table"

    def __init__(self) -> None:
        super().__init__()
        self._events: List[Dict[str, Any]] = []
        self._top_ips: List[Dict[str, Any]] = []
        self._selected_event_row: Optional[int] = None
        self._selected_ip_row: Optional[int] = None
        self._fetch_error: Optional[str] = None
        self._current_page: int = 0
        self._ip_filter_index: int = 0  # Index into _IP_FILTERS

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        if self.navigation_focused:
            return super().check_action(action, parameters)
        return check_action_passthrough(self, action, parameters)

    @property
    def _total_pages(self) -> int:
        if not self._events:
            return 0
        return (len(self._events) + _PAGE_SIZE - 1) // _PAGE_SIZE

    @property
    def _page_events(self) -> List[Dict[str, Any]]:
        start = self._current_page * _PAGE_SIZE
        return self._events[start : start + _PAGE_SIZE]

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls(tr("CloudWatch logs"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            with Container(id="cloudwatch_outer", classes="workspace-content"):
                yield Horizontal(
                    Label(tr("[bold]CloudWatch logs[/bold]"), id="cloudwatch_title", classes="screen-title"),
                    Static(tr("No events loaded"), id="cloudwatch_context", classes="screen-status"),
                    id="cloudwatch_heading",
                )
                yield Container(
                    # Shown only when there are several AWS accounts; the
                    # stylesheet then gives the grid a column for it.
                    AccountPicker(provider_accounts(self.app, "aws"), id="cw_filter_account"),
                    Vertical(
                        Label(tr("Region")),
                        Select(
                            # The code first: a narrow control cuts the end off.
                            [(f"{value} — {label}", value) for label, value in _AWS_REGIONS],
                            prompt=tr("Select region"),
                            id="cw_select_region",
                            allow_blank=True,
                        ),
                        id="cw_filter_region",
                    ),
                    Vertical(
                        Label(tr("Log group")),
                        Select(
                            [],
                            prompt=tr("Select region first"),
                            id="cw_select_log_group",
                            allow_blank=True,
                        ),
                        id="cw_filter_log_group",
                    ),
                    Vertical(
                        Label(tr("Time range")),
                        Select(
                            _TIME_RANGE_OPTIONS,
                            value=60,
                            id="cw_select_time_range",
                            allow_blank=False,
                        ),
                        id="cw_filter_time_range",
                    ),
                    Vertical(
                        Label(tr("Filter pattern")),
                        Input(
                            placeholder=tr("e.g. ERROR"),
                            id="cw_input_filter_pattern",
                        ),
                        id="cw_filter_pattern",
                    ),
                    ActionRow(
                        ActionButton(tr("Fetch"), "f5", role="primary", id="cw_btn_fetch"),
                        ActionButton(tr("Back"), "esc", id="cw_btn_back"),
                        id="cw_filter_actions",
                    ),
                    id="cloudwatch_filter_bar",
                )
                with Horizontal(id="cloudwatch_main_content"):
                    yield Vertical(
                        DataTable(id="cloudwatch_events_table"),
                        Vertical(
                            Static("", id="cw_page_info"),
                            ActionRow(
                                ActionButton(
                                    tr("Previous"), "p", short=trc("short for previous page", "Prev"),
                                    compact=True, id="cw_btn_prev",
                                ),
                                ActionButton(tr("Next"), "n", compact=True, id="cw_btn_next"),
                                id="cw_page_controls",
                            ),
                            id="cloudwatch_pager",
                        ),
                        id="cloudwatch_events_panel",
                    )
                    with Vertical(id="cloudwatch_inspector"):
                        yield Vertical(
                            _IpsHeader(
                                Label(f"[bold]{_TOP_IPS_HEADING}[/bold]", id="cw_top_ips_label"),
                                ActionButton(_IP_FILTER_WORDS["All"], "f", compact=True, id="cw_btn_ip_filter"),
                                id="cw_top_ips_header",
                            ),
                            DataTable(id="cloudwatch_ips_table"),
                            ActionButton(tr("Ban selected IP"), "b", role="error", compact=True, id="cw_btn_ban_ip"),
                            id="cloudwatch_ips_panel",
                        )
                        yield VerticalScroll(
                            Static(
                                tr("Select a log event to view the full message."),
                                id="cloudwatch_detail_text",
                            ),
                            id="cloudwatch_detail",
                        )
        yield Footer()

    def _fit_ips_header(self) -> None:
        """Keep the header on one row: drop the heading when it cannot sit beside the button.

        Sized for the longest filter state, so cycling the filter never moves
        anything in the pane. The pane is titled "Source IPs" already.
        """
        try:
            header = self.query_one("#cw_top_ips_header")
            toggle = self.query_one("#cw_btn_ip_filter", ActionButton)
        except NoMatches:
            return
        width = header.size.width
        if not width:
            return
        widest = max(cell_len(_IP_FILTER_WORDS[name]) for name in self._IP_FILTERS)
        needed = (
            cell_len(_TOP_IPS_HEADING)
            + toggle.natural_width(short=False, hint=True)
            + widest - cell_len(toggle.words)
        )
        header.set_class(needed > width, "-no-heading")

    def on_mount(self) -> None:
        self.call_after_refresh(self._fit_ips_header)
        self.query_one("#cloudwatch_filter_bar").border_title = tr("Search logs")
        self.query_one("#cloudwatch_events_panel").border_title = tr("Log events")
        self.query_one("#cloudwatch_ips_panel").border_title = tr("Source IPs")
        self.query_one("#cloudwatch_detail").border_title = tr("Selected event / IP details")
        events_table = self.query_one("#cloudwatch_events_table", DataTable)
        _reset_columns(events_table, [(label, cell_len(label)) for label in _EVENT_COLUMNS])
        events_table.cursor_type = "row"

        ips_table = self.query_one("#cloudwatch_ips_table", DataTable)
        _reset_columns(ips_table, self._ip_columns([], []))
        ips_table.cursor_type = "row"

        self._update_pager()

        picker = self.query_one("#cw_filter_account", AccountPicker)
        self._account = picker.account
        show_account_labels(picker)
        self.query_one("#cloudwatch_filter_bar").set_class(
            picker.display, "-with-account"
        )

        config = self.app.config_manager.get()
        if config.cloudwatch_default_region:
            self.query_one("#cw_select_region", Select).value = (
                config.cloudwatch_default_region
            )

    def _update_pager(self) -> None:
        """Update pagination controls."""
        total = self._total_pages
        page_info = self.query_one("#cw_page_info", Static)
        prev_btn = self.query_one("#cw_btn_prev", Button)
        next_btn = self.query_one("#cw_btn_next", Button)
        loaded = len(self._events)
        self.query_one("#cloudwatch_context", Static).update(
            trn("{total} event loaded", "{total} events loaded", count=loaded, total=f"{loaded:,}")
            if loaded else tr("No events loaded")
        )

        if total <= 1:
            page_info.update(
                trn("[dim]{count} event total[/dim]", "[dim]{count} events total[/dim]", count=loaded)
                if loaded else ""
            )
            prev_btn.disabled = True
            next_btn.disabled = True
        else:
            page_info.update(
                trn(
                    "Page {page} of {total}  [dim]({count} event total)[/dim]",
                    "Page {page} of {total}  [dim]({count} events total)[/dim]",
                    count=loaded, page=self._current_page + 1, total=total,
                )
            )
            prev_btn.disabled = self._current_page == 0
            next_btn.disabled = self._current_page >= total - 1

    def _render_fetch_error(self) -> bool:
        """Render literally; withhold diagnostics if demo redaction is unavailable."""
        if self._fetch_error is None:
            return False
        message = self._fetch_error
        can_notify = True
        if self.app.demo_mode:
            try:
                message = (
                    self.app.redact_display_text(message)
                    if self.app.redaction_service is not None else None
                )
            except Exception:  # noqa: BLE001 - never fall back to raw private text
                message = None
            if not isinstance(message, str):
                message = tr("CloudWatch fetch failed: details unavailable in demo mode.")
                can_notify = False
        self.query_one("#cloudwatch_detail_text", Static).update(Text(message))
        return can_notify

    def refresh_after_demo_toggle(self) -> None:
        """Redraw the fetched events and their top IPs for the new mode."""
        show_account_labels(self.query_one("#cw_filter_account", AccountPicker))
        self._populate_events_table()
        if self._events:
            self._refresh_ips_table()
        self._render_fetch_error()

    def _populate_events_table(self) -> None:
        """Fill the events table with the current page."""
        events_table = self.query_one("#cloudwatch_events_table", DataTable)
        rows: List[Tuple[str, str, str]] = []
        for ev in self._page_events:
            ts = ev.get("timestamp", "")
            if hasattr(ts, "strftime"):
                ts = ts.strftime("%Y-%m-%d %H:%M:%S")
            msg = ev.get("message", "").replace("\n", " ")[:120]
            log_stream = ev.get("log_stream", "")
            if self.app.demo_mode and self.app.redaction_service:
                msg = self.app.redaction_service.scrub_stream(msg)
                log_stream = self.app.redaction_service.scrub_stream(log_stream)
            rows.append((str(ts), log_stream, msg))
        caps = (None, _STREAM_COLUMN_MAX, None)
        _reset_columns(
            events_table,
            [
                (label, _column_width(label, [row[index] for row in rows], caps[index]))
                for index, label in enumerate(_EVENT_COLUMNS)
            ],
        )
        for ts, log_stream, msg in rows:
            # Text, not str: a str cell is read as markup, and log lines are
            # full of square brackets.
            events_table.add_row(
                Text(ts),
                Text(log_stream, no_wrap=True, overflow="ellipsis"),
                Text(msg, no_wrap=True),
            )

    # ------------------------------------------------------------------
    # Pagination
    # ------------------------------------------------------------------

    def action_next_page(self) -> None:
        if self._current_page < self._total_pages - 1:
            self._current_page += 1
            self._populate_events_table()
            self._update_pager()

    def action_prev_page(self) -> None:
        if self._current_page > 0:
            self._current_page -= 1
            self._populate_events_table()
            self._update_pager()

    # ------------------------------------------------------------------
    # Account
    # ------------------------------------------------------------------

    def _cloudwatch(self):
        """The chosen account's CloudWatch Logs service.

        Raises:
            UnknownAccountError: The account was removed in Settings.
        """
        return cloudwatch_service(self.app, self._account)

    def on_account_picker_changed(self, event: AccountPicker.Changed) -> None:
        """Start over in the newly chosen account.

        Log groups, events and the addresses in them all belong to the
        previous account; the region and time range stay.
        """
        self._account = event.account
        for group in ("discover", "fetch"):
            self.workers.cancel_group(self, group)
        self._events = []
        self._top_ips = []
        self._selected_event_row = None
        self._selected_ip_row = None
        self._fetch_error = None
        self._current_page = 0
        events_table = self.query_one("#cloudwatch_events_table", DataTable)
        _reset_columns(events_table, [(label, cell_len(label)) for label in _EVENT_COLUMNS])
        _reset_columns(
            self.query_one("#cloudwatch_ips_table", DataTable), self._ip_columns([], [])
        )
        self._update_pager()
        self._finish_fetch()
        self.query_one("#cloudwatch_detail_text", Static).update(
            tr("Select a log event to view the full message.")
        )
        region = self.query_one("#cw_select_region", Select).value
        if region is not Select.NULL:
            self._discover_groups_for_region(str(region))

    # ------------------------------------------------------------------
    # Region / log group discovery
    # ------------------------------------------------------------------

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id == "cw_select_region":
            region = event.value
            if region is not Select.NULL:
                self._discover_groups_for_region(str(region))
            else:
                group_select = self.query_one("#cw_select_log_group", Select)
                group_select.set_options([])
                group_select.prompt = tr("Select region first")

    def _discover_groups_for_region(self, region: str) -> None:
        group_select = self.query_one("#cw_select_log_group", Select)
        group_select.set_options([])
        group_select.prompt = tr("Loading...")
        self.run_worker(
            self._load_log_groups(region),
            name="load_groups",
            group="discover",
            exclusive=True,
        )

    async def _load_log_groups(self, region: str) -> None:
        config = self.app.config_manager.get()
        prefix = config.cloudwatch_log_group_prefix

        try:
            groups = await self._cloudwatch().list_log_groups(
                prefix=prefix, region=region
            )
        except Exception as exc:
            self.app.notify(
                tr("Failed to load log groups: {error}", error=exc), severity="error", markup=False
            )
            self.query_one("#cw_select_log_group", Select).prompt = tr("Error loading")
            return

        group_select = self.query_one("#cw_select_log_group", Select)
        if not groups:
            group_select.set_options([])
            group_select.prompt = tr("No log groups found")
            self.app.notify(tr("No log groups found in this region."), severity="warning")
            return

        group_select.set_options([(literal(g["name"]), g["name"]) for g in groups])
        group_select.prompt = tr("Select log group")
        self.app.notify(trn("Found {count} log group.", "Found {count} log groups.", count=len(groups)))

    # ------------------------------------------------------------------
    # Fetch events
    # ------------------------------------------------------------------

    def on_button_pressed(self, event: Button.Pressed) -> None:
        btn_id = event.button.id
        if btn_id == "cw_btn_fetch":
            self.action_fetch()
        elif btn_id == "cw_btn_back":
            self.action_back()
        elif btn_id == "cw_btn_ban_ip":
            self.action_ban_ip()
        elif btn_id == "cw_btn_prev":
            self.action_prev_page()
        elif btn_id == "cw_btn_next":
            self.action_next_page()
        elif btn_id == "cw_btn_ip_filter":
            self._cycle_ip_filter()

    def action_back(self) -> None:
        self.app.pop_screen()

    def action_fetch(self) -> None:
        region_select = self.query_one("#cw_select_region", Select)
        group_select = self.query_one("#cw_select_log_group", Select)

        region = region_select.value
        if region is Select.NULL:
            self.app.notify(tr("Select a region first."), severity="warning")
            return

        log_group = group_select.value
        if log_group is Select.NULL:
            self.app.notify(tr("Select a log group first."), severity="warning")
            return

        time_select = self.query_one("#cw_select_time_range", Select)
        minutes = int(time_select.value) if time_select.value is not Select.NULL else 60
        # A bare term such as an address or path only matches when quoted;
        # apply the same rule the MCP tool uses.
        filter_pattern = CloudWatchService.normalize_filter_pattern(
            self.query_one("#cw_input_filter_pattern", Input).value.strip()
        )

        self._fetch_error = None
        self._hold_fetch()
        self.query_one("#cloudwatch_detail_text", Static).update(tr("Loading..."))
        self.query_one("#cloudwatch_events_table", DataTable).clear()
        self.query_one("#cloudwatch_ips_table", DataTable).clear()
        self._events = []
        self._top_ips = []
        self._selected_event_row = None
        self._selected_ip_row = None
        self._current_page = 0
        self._update_pager()

        self.run_worker(
            self._fetch_events(str(region), str(log_group), minutes, filter_pattern),
            name="cloudwatch_fetch",
            group="fetch",
            exclusive=True,
        )

    async def _fetch_events(
        self, region: str, log_group: str, minutes: int, filter_pattern: str
    ) -> None:
        config = self.app.config_manager.get()
        end_time = datetime.now(timezone.utc)
        start_time = end_time - timedelta(minutes=minutes)

        try:
            events = await self._cloudwatch().get_log_events(
                log_group=log_group,
                start_time=start_time,
                end_time=end_time,
                filter_pattern=filter_pattern,
                region=region,
                max_events=0,  # Fetch all
            )
        except Exception as exc:
            message = tr("CloudWatch fetch failed: {error}", error=exc)
            self._fetch_error = message
            if self._render_fetch_error():
                self.app.notify(message, severity="error", markup=False)
            self._finish_fetch()
            return

        self._fetch_error = None
        self._events = events

        # Extract and display Top IPs
        self._refresh_ips_table()

        # Populate first page of events
        self._current_page = 0
        self._populate_events_table()
        self._update_pager()

        self._finish_fetch(found=bool(events))
        count = len(events)
        if count == 0:
            self.query_one("#cloudwatch_detail_text", Static).update(tr("No events found."))
            # Say whether the filter or the window came up empty.
            reason = (
                tr(
                    "No events matched filter {filter} ({minutes}min window).",
                    filter=filter_pattern, minutes=minutes,
                )
                if filter_pattern
                else tr("No events in this log group ({minutes}min window).", minutes=minutes)
            )
            self.app.notify(reason, severity="warning", markup=False)
        else:
            self.query_one("#cloudwatch_detail_text", Static).update(
                tr("Select a log event to view the full message.")
            )
            self.app.notify(
                tr(
                    "Loaded {events} events ({minutes}min window), {addresses} unique IPs.",
                    events=count, minutes=minutes, addresses=len(self._top_ips),
                )
            )

    # ------------------------------------------------------------------
    # Top IPs filter
    # ------------------------------------------------------------------

    def action_cycle_ip_filter(self) -> None:
        self._cycle_ip_filter()

    def _cycle_ip_filter(self) -> None:
        """Cycle through All / Allowed / Blocked filter for Top IPs."""
        self._ip_filter_index = (self._ip_filter_index + 1) % len(self._IP_FILTERS)
        label = self._IP_FILTERS[self._ip_filter_index]
        toggle = self.query_one("#cw_btn_ip_filter", ActionButton)
        toggle.set_text(_IP_FILTER_WORDS[label], "f")
        toggle.set_role("error" if label == "Blocked" else "default")
        self._refresh_ips_table()

    def _refresh_ips_table(self) -> None:
        """Re-extract and populate the Top IPs table with current filter."""
        filter_label = self._IP_FILTERS[self._ip_filter_index]
        action_filter = None
        if filter_label == "Allowed":
            action_filter = "ALLOW"
        elif filter_label == "Blocked":
            action_filter = "BLOCK"

        self._top_ips = CloudWatchService.extract_top_ips(
            self._events, action_filter=action_filter
        )

        ips_table = self.query_one("#cloudwatch_ips_table", DataTable)
        self._selected_ip_row = None
        rows: List[Tuple[str, str, Content]] = []
        for entry in self._top_ips:
            display_ip = entry["ip"]
            if self.app.demo_mode and self.app.redaction_service:
                display_ip = self.app.redaction_service.redact_ip(display_ip)
            rows.append((display_ip, str(entry["count"]), self._ip_action_label(entry)))
        _reset_columns(
            ips_table,
            self._ip_columns([row[0] for row in rows], [row[1] for row in rows]),
        )
        for display_ip, count, action_label in rows:
            ips_table.add_row(Text(display_ip), Text(count), action_label)

    @staticmethod
    def _ip_columns(addresses: Sequence[str], counts: Sequence[str]) -> List[Tuple[str, int]]:
        """Top IPs columns, each as wide as its longest value."""
        address_title = tr("IP")
        count_title = trc("column heading", "Count")
        return [
            (address_title, _column_width(address_title, addresses)),
            (count_title, _column_width(count_title, counts)),
            (trc("column heading", "Action"), _IP_ACTION_WIDTH),
        ]

    @staticmethod
    def _ip_action_label(entry: Dict[str, Any]) -> Content:
        """What WAF did with an address's requests: all allowed, all blocked or both."""
        allowed = entry.get("allowed", 0)
        blocked = entry.get("blocked", 0)
        if blocked > 0 and allowed == 0:
            return Content.styled(_IP_ACTION_WORDS["blocked"], "$text-error")
        if allowed > 0 and blocked == 0:
            return Content.styled(_IP_ACTION_WORDS["allowed"], "$text-success")
        if blocked > 0 and allowed > 0:
            return Content.styled(_IP_ACTION_WORDS["mixed"], "$text-warning")
        return Content.styled("—", "$text-muted")

    # ------------------------------------------------------------------
    # Event detail / selection
    # ------------------------------------------------------------------

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        table_id = event.data_table.id
        if table_id == "cloudwatch_events_table":
            # Map table row to absolute event index
            abs_index = self._current_page * _PAGE_SIZE + event.cursor_row
            self._selected_event_row = abs_index
            self._show_event_detail(abs_index)
        elif table_id == "cloudwatch_ips_table":
            self._selected_ip_row = event.cursor_row
            self.action_ip_info()  # auto-show geo/abuse on select, like the events panel

    def _show_event_detail(self, index: int) -> None:
        if index < 0 or index >= len(self._events):
            return
        self._fetch_error = None
        event = self._events[index]
        ts = event.get("timestamp", "")
        if hasattr(ts, "strftime"):
            ts = ts.strftime("%Y-%m-%d %H:%M:%S")
        log_stream = event.get("log_stream", "")
        message = event.get("message", "")
        if self.app.demo_mode and self.app.redaction_service:
            log_stream = self.app.redaction_service.scrub_stream(log_stream)
            message = self.app.redaction_service.scrub_stream(message)
        from rich.text import Text
        detail = Text()
        time_label = tr("Time:")
        detail.append(f"{time_label} ", style="bold")
        detail.append(f"{ts}\n")
        stream_label = tr("Stream:")
        detail.append(f"{stream_label} ", style="bold")
        detail.append(f"{log_stream}\n\n")
        message_label = tr("Message:")
        detail.append(f"{message_label}\n", style="bold")
        detail.append(message)
        self.query_one("#cloudwatch_detail_text", Static).update(detail)

    # ------------------------------------------------------------------
    # Copy / Ban
    # ------------------------------------------------------------------

    def _is_ips_table_focused(self) -> bool:
        """Check if the IPs table currently has focus."""
        focused = self.focused
        return focused is not None and getattr(focused, "id", None) == "cloudwatch_ips_table"

    def action_copy_output(self) -> None:
        # _s: scrub PII (IPs, hostnames, ARNs) in demo mode before copying.
        # Mirror of the cloudtrail_browser.py action_copy_output pattern.
        def _s(x: str) -> str:
            if self.app.demo_mode and self.app.redaction_service:
                return self.app.redaction_service.scrub_stream(x)
            return x

        # If IPs table is focused, copy the selected IP
        if self._is_ips_table_focused():
            ip = self._get_selected_ip()
            if ip:
                ip = _s(ip)
                self._copy_text(ip, tr("IP copied to clipboard."))
            else:
                self.app.notify(tr("Select an IP first."), severity="warning")
            return

        if self._selected_event_row is not None and self._selected_event_row < len(
            self._events
        ):
            text = _s(self._events[self._selected_event_row].get("message", ""))
        else:
            text = "\n".join(_s(e.get("message", "")) for e in self._events)

        if not text:
            self.app.notify(tr("Nothing to copy."), severity="warning")
            return
        self._copy_text(text, tr("Copied to clipboard."))

    def _copy_text(self, text: str, message: str) -> None:
        from servonaut.utils.platform_utils import copy_to_clipboard
        if copy_to_clipboard(text):
            self.app.notify(message, markup=False)
        else:
            self.app.copy_to_clipboard(text)
            self.app.notify(message, markup=False)

    def action_ban_ip(self) -> None:
        ip = self._get_selected_ip()
        if not ip:
            self.app.notify(
                tr("Select an IP from the Top IPs table first."), severity="warning"
            )
            return
        from servonaut.screens.ip_ban import IPBanScreen
        # Pre-fill what the table shows; a ban of it targets the real address.
        shown = ip
        if self.app.demo_mode and self.app.redaction_service:
            shown = self.app.redaction_service.redact_ip(ip)
        self.app.push_screen(IPBanScreen(prefill_ip=shown, prefill_real_ip=ip))

    def action_ip_info(self) -> None:
        """Look up geolocation and abuse info for the selected IP."""
        ip = self._get_selected_ip()
        if not ip:
            self.app.notify(
                tr("Select an IP from the Top IPs table first."), severity="warning"
            )
            return
        self._fetch_error = None
        # display_ip is redacted for the UI; ip (raw) goes to the network call.
        display_ip = ip
        if self.app.demo_mode and self.app.redaction_service:
            display_ip = self.app.redaction_service.redact_ip(ip)
        self.query_one("#cloudwatch_detail_text", Static).update(
            message_content(
                tr("Looking up info for [bold]{address}[/bold]...", address="${address}"), address=display_ip
            )
        )
        self.run_worker(
            self._fetch_ip_info(ip),
            name="ip_info",
            group="ip_info",
            exclusive=True,
        )

    async def _fetch_ip_info(self, ip: str) -> None:
        """Fetch IP geolocation and abuse data from free APIs.

        ``ip`` is ALWAYS the raw (unredacted) IP for network calls.
        ``display_ip`` is used for all UI text so recordings stay safe.
        """
        import asyncio

        # Separate display_ip (redacted, for UI) from ip (raw, for httpx).
        display_ip = ip
        if self.app.demo_mode and self.app.redaction_service:
            display_ip = self.app.redaction_service.redact_ip(ip)

        title = tr("IP Info: {address}", address=display_ip)
        parts: List[Content] = [
            literal(f"{title}\n", "bold"),
            Content("─" * 40 + "\n"),
        ]

        def add(text: object, style: str = "") -> None:
            parts.append(literal(str(text), style))

        def add_line(message: str) -> None:
            parts.extend(["\n", Content.from_markup(message), "\n"])

        yes = tr("Yes")

        # ip-api.com — free, no key needed
        geo = await self._fetch_ip_geo(ip)
        # Demo-mode: geo data (country, city, ISP, org, AS, domain) reveals
        # real-world infrastructure location. Blanket-redact the entire block
        # rather than per-field: the geo taxonomy has no reliable redactor and
        # ISP/org strings are too varied for regex scrubbing.
        demo = self.app.demo_mode and self.app.redaction_service
        if demo:
            add_line(tr(
                "[bold $text-accent]Geolocation:[/bold $text-accent] "
                r"[dim]\[redacted in demo mode][/dim]"
            ))
        elif geo:
            heading = trc("IP info heading", "Geolocation")
            add(f"\n{heading}\n", "bold $text-accent")
            country, city, isp, org, asn, kind, proxy = _aligned(
                trc("IP info field", "Country:"),
                trc("IP info field", "City:"),
                trc("IP info field", "ISP:"),
                trc("IP info field", "Org:"),
                trc("IP info field", "AS:"),
                trc("IP info field", "Type:"),
                trc("IP info field", "Proxy:"),
            )
            add(f"{country}{geo.get('country', '?')} ({geo.get('countryCode', '')})\n")
            add(f"{city}{geo.get('city', '?')}, {geo.get('regionName', '?')}\n")
            add(f"{isp}{geo.get('isp', '?')}\n")
            add(f"{org}{geo.get('org', '?')}\n")
            add(f"{asn}{geo.get('as', '?')}\n")
            if geo.get("hosting"):
                add(kind, "bold")
                hosting = tr("Hosting/Datacenter")
                add(f"{hosting}\n", "$text-warning")
            if geo.get("proxy"):
                add(proxy, "bold")
                add(f"{yes}\n", "$text-error")
        else:
            add_line(tr(
                "[bold $text-accent]Geolocation:[/bold $text-accent] "
                "[$text-error]lookup failed[/$text-error]"
            ))

        # AbuseIPDB — only if API key configured
        abuse = await self._fetch_abuse_info(ip)
        # Demo-mode: AbuseIPDB response fields (isp, org, domain, usageType) can
        # reveal real-world infrastructure. Blanket-redact the entire block —
        # symmetric with the geo block above.
        if abuse is False:
            # No key: silent, unless one is configured and cannot be read.
            problem = abuseipdb_key_problem(self.app.config_manager.get())
            if problem and not demo:
                add("\nAbuseIPDB: ", "bold $text-accent")
                add(f"{problem}\n", "$text-error")
        elif demo and abuse is not None:
            add_line(tr(
                "[bold $text-accent]AbuseIPDB:[/bold $text-accent] "
                r"[dim]\[redacted in demo mode][/dim]"
            ))
        elif abuse is not None:
            score = abuse.get("abuseConfidenceScore", 0)
            total_reports = abuse.get("totalReports", 0)
            add("\nAbuseIPDB\n", "bold $text-accent")
            score_label, reports, usage, domain, provider, tor = _aligned(
                trc("IP info field", "Abuse score:"),
                trc("IP info field", "Total reports:"),
                trc("IP info field", "Usage type:"),
                trc("IP info field", "Domain:"),
                trc("IP info field", "ISP:"),
                trc("IP info field", "Tor exit:"),
            )
            add(score_label)
            score_style = (
                "$text-success" if score < 25
                else "$text-warning" if score < 75
                else "bold $text-error"
            )
            add(f"{score}%\n", score_style)
            add(f"{reports}{total_reports}\n")
            add(f"{usage}{abuse.get('usageType', '?')}\n")
            add(f"{domain}{abuse.get('domain', '?')}\n")
            add(f"{provider}{abuse.get('isp', '?')}\n")
            if abuse.get("isTor"):
                add(tor, "bold")
                add(f"{yes}\n", "$text-error")
        else:
            add_line(tr(
                "[bold $text-accent]AbuseIPDB:[/bold $text-accent] "
                "[$text-error]lookup failed[/$text-error]"
            ))

        detail = Content.assemble(*parts)
        self.query_one("#cloudwatch_detail_text", Static).update(detail)

    async def _fetch_ip_geo(self, ip: str) -> Optional[Dict[str, Any]]:
        """Fetch geolocation from ip-api.com (free, no key)."""
        try:
            import httpx
        except ImportError:
            return None
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                resp = await client.get(
                    f"{ip_api_base_url()}/json/{ip}",
                    params={"fields": "status,country,countryCode,regionName,city,isp,org,as,proxy,hosting"},
                )
                data = resp.json()
                if data.get("status") == "success":
                    return data
        except Exception as exc:
            logger.warning("ip-api.com lookup failed for %s: %s", ip, exc)
        return None

    async def _fetch_abuse_info(self, ip: str) -> Any:
        """Fetch abuse info from AbuseIPDB (requires API key in config).

        Returns dict on success, None on error, False if no API key configured.
        """
        config = self.app.config_manager.get()
        api_key = resolve_secret((getattr(config, "abuseipdb_api_key", None) or "").strip())

        if not api_key:
            return False

        try:
            import httpx
        except ImportError:
            return False
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                resp = await client.get(
                    f"{abuseipdb_base_url()}/check",
                    params={"ipAddress": ip, "maxAgeInDays": "90"},
                    headers={"Key": api_key, "Accept": "application/json"},
                )
                data = resp.json()
                return data.get("data")
        except Exception as exc:
            logger.warning("AbuseIPDB lookup failed for %s: %s", ip, exc)
        return None

    def _get_selected_ip(self) -> Optional[str]:
        if self._selected_ip_row is None:
            return None
        if self._selected_ip_row >= len(self._top_ips):
            return None
        return self._top_ips[self._selected_ip_row].get("ip")
