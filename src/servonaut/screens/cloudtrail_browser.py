"""CloudTrail event browser screen for Servonaut.

With several AWS accounts configured an account picker leads the filters;
events are read from the chosen account's trail.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from rich.cells import cell_len
from rich.text import Text

from textual.app import ComposeResult
from textual.binding import Binding
from textual.content import Content
from textual.containers import Container, Horizontal, Vertical, VerticalScroll

from servonaut.services.cloudtrail_service import event_time_order
from servonaut.i18n import tr, trc, trn
from servonaut.utils.markup import cell, inert_text, literal
from servonaut.widgets.action_button import ActionButton, ActionRow
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen
from servonaut.widgets.dialogs import (
    DialogActions, DialogBody, DialogFrame, DialogNotificationSpace,
)
from textual.screen import ModalScreen
from textual.widgets import Button, DataTable, Footer, Input, Label, Select, Static

from servonaut.screens._binding_guard import check_action_passthrough
from servonaut.screens._fetch_focus import FetchFocusMixin
from servonaut.screens._cloudtrail_columns import COLUMNS, HEADERS, fit_cell, plan_columns
from servonaut.screens._provider_accounts import (
    cloudtrail_service,
    provider_accounts,
    show_account_labels,
)
from servonaut.screens._table_cursor import keep_selected_row
from servonaut.widgets.account_picker import AccountPicker
from servonaut.widgets.planned_table import PlannedTable, plannable_width
import re

_EC2_ID_RE = re.compile(r"i-[0-9a-f]{8,17}")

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
    (tr("Last 1 hour"), 60),
    (tr("Last 2 hours"), 120),
    (tr("Last 6 hours"), 360),
    (tr("Last 12 hours"), 720),
    (tr("Last 24 hours"), 1440),
    (tr("Last 48 hours"), 2880),
    (tr("Last 7 days"), 10080),
    (tr("Last 14 days"), 20160),
    (tr("Last 30 days"), 43200),
    (tr("Last 90 days"), 129600),
]

# Chosen from the picker to type a value the loaded events do not contain.
_TYPE_A_VALUE = "\x00type-a-value"

# Picker id -> the parsed-event field it narrows.
_FILTER_FIELDS = (
    ("ct_select_event_name", "event_name"),
    ("ct_select_username", "username"),
    ("ct_select_resource_type", "resource_type"),
)
_PAGE_SIZE = 100

# The pager's line about the loaded events, per (narrowed by a filter, note).
_PAGER_SUMMARIES = {
    (False, ""): lambda shown, total: trn("{count} event", "{count} events", count=total),
    (True, ""): lambda shown, total: trn(
        "{shown} of {count} loaded event", "{shown} of {count} loaded events",
        count=total, shown=shown,
    ),
    (False, "loading"): lambda shown, total: trn(
        "{count} event - loading more...", "{count} events - loading more...", count=total,
    ),
    (True, "loading"): lambda shown, total: trn(
        "{shown} of {count} loaded event - loading more...",
        "{shown} of {count} loaded events - loading more...",
        count=total, shown=shown,
    ),
    (False, "more"): lambda shown, total: trn(
        "{count} event - more in this window, press Next",
        "{count} events - more in this window, press Next",
        count=total,
    ),
    (True, "more"): lambda shown, total: trn(
        "{shown} of {count} loaded event - more in this window, press Next",
        "{shown} of {count} loaded events - more in this window, press Next",
        count=total, shown=shown,
    ),
    (False, "cap"): lambda shown, total: trn(
        "{count} event (cap reached - narrow the range or filters, then Fetch)",
        "{count} events (cap reached - narrow the range or filters, then Fetch)",
        count=total,
    ),
    (True, "cap"): lambda shown, total: trn(
        "{shown} of {count} loaded event (cap reached - narrow the range or filters, then Fetch)",
        "{shown} of {count} loaded events (cap reached - narrow the range or filters, then Fetch)",
        count=total, shown=shown,
    ),
}


class FilterValueModal(ModalScreen[Optional[str]]):
    """Ask for a filter value the loaded events do not contain.

    The pickers can only offer what has been fetched, so a value further
    back in the window would be unreachable. A typed value is sent to the
    API, which searches the whole window for it.
    """

    BINDINGS = [Binding("escape", "cancel", tr("Cancel"), show=True)]

    def __init__(self, heading: str, example: str) -> None:
        super().__init__(classes="dialog-screen")
        self._heading = heading
        self._example = example

    def compose(self) -> ComposeResult:
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(
                f"[bold $text-accent]{self._heading}[/bold $text-accent]",
                id="ct_value_modal_title",
            ),
            body=DialogBody(Static(
                tr(
                    "[dim]Matched exactly, and case-sensitively, against the whole "
                    "time range.[/dim]"
                ),
                id="ct_value_modal_hint",
            )),
            status=Vertical(Input(placeholder=self._example, id="ct_value_input")),
            actions=DialogActions(
                Button(trc("verb", "Search"), variant="primary", id="btn_ct_value_ok"),
                Button(tr("Cancel"), id="btn_ct_value_cancel"),
                id="ct_value_modal_buttons",
            ),
            id="ct_value_modal",
            size="compact",
        )

    def on_mount(self) -> None:
        self.query_one("#ct_value_input", Input).focus()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self._submit()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn_ct_value_ok":
            self._submit()
        else:
            self.dismiss(None)

    def _submit(self) -> None:
        value = self.query_one("#ct_value_input", Input).value.strip()
        self.dismiss(value or None)

    def action_cancel(self) -> None:
        self.dismiss(None)


class CloudTrailBrowserScreen(FetchFocusMixin, WorkspaceScreen):
    """Screen for browsing and filtering AWS CloudTrail events."""

    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 80
    CONTENT_NARROW_WIDTH = 125

    BINDINGS = [
        Binding("escape", "back", tr("Back"), show=True),
        Binding("f5", "fetch", tr("Fetch"), show=True),
        Binding("y", "copy_output", trc("verb", "Copy"), show=True),
        Binding("n", "next_page", tr("Next"), show=True),
        Binding("p", "prev_page", trc("short for previous page", "Prev"), show=True),
    ]

    # Filter columns follow the available workspace content width; the
    # terminal breakpoints remain available for other screen presentation.
    HORIZONTAL_BREAKPOINTS = [(0, "-narrow"), (150, "-wide")]
    VERTICAL_BREAKPOINTS = [(0, "-short"), (40, "-tall")]

    # Label of the AWS account whose trail is read ("" = default).
    _account: str = ""
    FETCH_BUTTON_ID = "ct_btn_fetch"
    RESULTS_TABLE_ID = "cloudtrail_table"

    def __init__(self) -> None:
        super().__init__()
        self._events: List[Dict[str, Any]] = []
        self._visible: List[Dict[str, Any]] = []
        # The event the reader selected, kept by identity: the table shows
        # the filtered list, so a row number is not an index into _events.
        self._selected_event: Optional[Dict[str, Any]] = None
        self._fetch_error: Optional[str] = None
        self._current_page: int = 0
        self._cap_reached: bool = False
        self._fleet_names_cache: Optional[Dict[str, str]] = None
        self._next_token: Optional[Dict[str, str]] = None
        self._loading_more: bool = False
        self._fetch_args: Optional[Dict[str, Any]] = None
        # set_options() resets a Select and fires Changed; ignore those.
        self._suppress_filter_events: bool = False
        # The selections the visible list was last narrowed by, so a repost
        # of an unchanged selection can be told apart from a real one.
        self._applied_filters: Dict[str, str] = {}

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        if self.navigation_focused:
            return super().check_action(action, parameters)
        return check_action_passthrough(self, action, parameters)

    @property
    def _total_pages(self) -> int:
        if not self._visible:
            return 0
        return (len(self._visible) + _PAGE_SIZE - 1) // _PAGE_SIZE

    @property
    def _page_events(self) -> List[Dict[str, Any]]:
        start = self._current_page * _PAGE_SIZE
        return self._visible[start : start + _PAGE_SIZE]

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls(tr("CloudTrail events"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            with Container(id="cloudtrail_container", classes="workspace-content"):
                yield Horizontal(
                    Label(tr("[bold]CloudTrail events[/bold]"), id="cloudtrail_title", classes="screen-title"),
                    Static(tr("No events loaded"), id="cloudtrail_context", classes="screen-status"),
                    id="cloudtrail_heading",
                )
                yield Container(
                    # Shown only when there are several AWS accounts; the
                    # stylesheet then gives the grid a column for it.
                    AccountPicker(provider_accounts(self.app, "aws"), id="ct_filter_account"),
                    Vertical(
                        Label(tr("Region")),
                        Select(
                            [(f"{label} ({value})", value) for label, value in _AWS_REGIONS],
                            prompt=tr("All regions"),
                            id="ct_select_region",
                            allow_blank=True,
                        ),
                        id="ct_filter_region",
                    ),
                    Vertical(
                        Label(tr("Time range")),
                        Select(
                            _TIME_RANGE_OPTIONS,
                            value=1440,
                            id="ct_select_time_range",
                            allow_blank=False,
                        ),
                        id="ct_filter_time_range",
                    ),
                    Vertical(
                        Label(tr("Event")),
                        Select(
                            [],
                            prompt=tr("All events"),
                            id="ct_select_event_name",
                            allow_blank=True,
                        ),
                        id="ct_filter_event_name",
                    ),
                    Vertical(
                        Label(tr("User")),
                        Select(
                            [],
                            prompt=tr("All users"),
                            id="ct_select_username",
                            allow_blank=True,
                        ),
                        id="ct_filter_username",
                    ),
                    Vertical(
                        Label(tr("Resource type")),
                        Select(
                            [],
                            prompt=tr("All types"),
                            id="ct_select_resource_type",
                            allow_blank=True,
                        ),
                        id="ct_filter_resource_type",
                    ),
                    ActionRow(
                        ActionButton(tr("Fetch"), "f5", role="primary", id="ct_btn_fetch"),
                        ActionButton(tr("Back"), "esc", id="ct_btn_back"),
                        id="ct_filter_actions",
                    ),
                    id="cloudtrail_filters",
                )
                with Horizontal(id="cloudtrail_workspace"):
                    yield Vertical(
                        PlannedTable(id="cloudtrail_table"),
                        Horizontal(
                            ActionButton(
                                tr("Previous"), "p", short=trc("short for previous page", "Prev"),
                                compact=True, id="ct_btn_prev",
                            ),
                            Static("", id="ct_page_info"),
                            ActionButton(tr("Next"), "n", compact=True, id="ct_btn_next"),
                            id="cloudtrail_pager",
                        ),
                        id="cloudtrail_results",
                    )
                    yield VerticalScroll(
                        Static(
                            tr("Select an event to view details."),
                            id="event_detail_text",
                        ),
                        id="event_detail",
                    )
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#cloudtrail_filters").border_title = tr("Search activity")
        self.query_one("#cloudtrail_results").border_title = tr("Events")
        self.query_one("#event_detail").border_title = tr("Selected event")
        table = self.query_one("#cloudtrail_table", PlannedTable)
        table.cursor_type = "row"
        # The columns follow the room the table itself has.
        table.set_plan_handler(self._replan_table)
        self._populate_table()
        self._update_pager()
        picker = self.query_one("#ct_filter_account", AccountPicker)
        self._account = picker.account
        show_account_labels(picker)
        self.query_one("#cloudtrail_filters").set_class(picker.display, "-with-account")

        config = self.app.config_manager.get()
        if config.cloudtrail_default_region:
            self.query_one("#ct_select_region", Select).value = (
                config.cloudtrail_default_region
            )

    # ------------------------------------------------------------------
    # Account
    # ------------------------------------------------------------------

    def _cloudtrail(self):
        """The chosen account's CloudTrail service.

        Raises:
            UnknownAccountError: The account was removed in Settings.
        """
        return cloudtrail_service(self.app, self._account)

    def on_account_picker_changed(self, event: AccountPicker.Changed) -> None:
        """Read the newly chosen account's trail from scratch.

        The event, user and resource pickers only offer values seen in the
        previous account's events, so they start over too.
        """
        self._account = event.account
        self._next_token = None
        self._fetch_args = None
        self._loading_more = False
        self._cap_reached = False
        self._selected_event = None
        self._fetch_error = None
        self._fleet_names_cache = None
        self._suppress_filter_events = True
        try:
            for widget_id, _field in _FILTER_FIELDS:
                self.query_one(f"#{widget_id}", Select).set_options([])
        finally:
            self._suppress_filter_events = False
        self._applied_filters = self._filter_values()
        self.action_fetch()

    # ------------------------------------------------------------------
    # Pagination
    # ------------------------------------------------------------------

    def _filter_values(self) -> Dict[str, str]:
        """Current picker selections, keyed by the event field they filter."""
        values: Dict[str, str] = {}
        for widget_id, field in _FILTER_FIELDS:
            try:
                value = self.query_one(f"#{widget_id}", Select).value
            except Exception:  # noqa: BLE001 - screen may not be composed yet
                value = Select.NULL
            text = "" if value is Select.NULL else str(value)
            values[field] = "" if text == _TYPE_A_VALUE else text
        return values

    def _refresh_filter_options(self, skip: Optional[str] = None) -> None:
        """Offer the values present in the events the other pickers leave.

        Typing a filter meant guessing an exact, case-sensitive value that
        might not occur at all. Usernames are redacted for display only; the
        value behind the option stays real so the lookup still works. Each
        picker is counted over the events matching the OTHER pickers'
        selections; ``skip`` leaves one picker untouched (the one just changed).
        """
        selections = self._filter_values()
        for widget_id, field in _FILTER_FIELDS:
            if widget_id == skip:
                continue
            others = {f: v for f, v in selections.items() if v and f != field}
            subset = [
                ev
                for ev in self._events
                if all(str(ev.get(f) or "") == v for f, v in others.items())
            ]
            counts = Counter(str(ev.get(field) or "") for ev in subset)
            counts.pop("", None)
            select = self.query_one(f"#{widget_id}", Select)
            previous = select.value
            # Rich Text labels: Select's type-to-search skips Textual Content.
            options = [
                (
                    cell(
                        f"{self._username_label(value) if field == 'username' else value}"
                        f"  ({count})"
                    ),
                    value,
                )
                for value, count in sorted(
                    counts.items(), key=lambda item: (-item[1], item[0])
                )
            ]
            # The picker's own value stays listed: with a zero count when the
            # other pickers exclude it, "(typed)" when it is not loaded at all.
            if (
                previous is not Select.NULL
                and previous != _TYPE_A_VALUE
                and previous not in counts
            ):
                if any(str(ev.get(field) or "") == previous for ev in self._events):
                    shown = (
                        self._username_label(previous)
                        if field == "username"
                        else previous
                    )
                    options.append((cell(f"{shown}  (0)"), previous))
                else:
                    options.append((cell(tr("{value}  (typed)", value=previous)), previous))
            options.append((tr("Type a value..."), _TYPE_A_VALUE))
            self._suppress_filter_events = True
            try:
                select.set_options(options)
                if previous is not Select.NULL and previous != _TYPE_A_VALUE:
                    select.value = previous
            finally:
                self._suppress_filter_events = False

    _VALUE_PROMPTS = {
        "ct_select_event_name": (tr("Filter by event name"), tr("e.g. TerminateInstances")),
        "ct_select_username": (tr("Filter by user"), tr("an IAM user name or an instance ID")),
        "ct_select_resource_type": (
            tr("Filter by resource type"), tr("e.g. AWS::EC2::Instance"),
        ),
    }

    def _prompt_for_value(self, widget_id: str) -> None:
        """Ask for a value, then search the window for it."""
        heading, example = self._VALUE_PROMPTS.get(widget_id, (tr("Filter by value"), ""))
        select = self.query_one(f"#{widget_id}", Select)

        def _apply(value: Optional[str]) -> None:
            self._suppress_filter_events = True
            try:
                if not value:
                    select.value = Select.NULL
                    return
                options = [
                    (cell(str(text)), val)
                    for text, val in select._options
                    if val is not Select.NULL and val != _TYPE_A_VALUE
                ]
                if value not in [val for _, val in options]:
                    options.append((cell(tr("{value}  (typed)", value=value)), value))
                options.append((tr("Type a value..."), _TYPE_A_VALUE))
                select.set_options(options)
                select.value = value
            finally:
                self._suppress_filter_events = False
            if value:
                # A typed value is usually absent from the loaded events, so
                # narrowing locally would just empty the table; ask the API.
                self.action_fetch()

        self.app.push_screen(FilterValueModal(heading, example), _apply)

    def _apply_filters(self) -> None:
        """Narrow the loaded events to the current selections.

        Combining selections is a local pass, which the API cannot do: it
        honours one lookup attribute per call.
        """
        values = self._filter_values()
        self._applied_filters = values
        active = {f: v for f, v in values.items() if v}
        if not active:
            self._visible = list(self._events)
        else:
            self._visible = [
                ev
                for ev in self._events
                if all(str(ev.get(f) or "") == v for f, v in active.items())
            ]
        if self._selected_event is not None and not any(
            ev is self._selected_event for ev in self._visible
        ):
            self._selected_event = None
            self.query_one("#event_detail_text", Static).update(
                tr("Select an event to view details.")
            )

    def on_select_changed(self, event: Select.Changed) -> None:
        """Narrow the loaded events as soon as a picker changes."""
        if self._suppress_filter_events:
            return
        if event.select.id not in {widget_id for widget_id, _ in _FILTER_FIELDS}:
            return
        if event.value == _TYPE_A_VALUE:
            self._prompt_for_value(event.select.id)
            return
        if self._filter_values() == self._applied_filters:
            # set_options() posts Changed asynchronously, so the suppression
            # flag is already cleared by the time it lands. Nothing changed,
            # so re-narrowing would only throw the reader back to page one of
            # the list they were already paging through.
            return
        self._current_page = 0
        self._apply_filters()
        # After _apply_filters, so the Changed messages the rebuild posts hit
        # the unchanged-selection early return above.
        self._refresh_filter_options(skip=event.select.id)
        self._populate_table()
        self._update_pager()

    def _update_pager(self) -> None:
        total = self._total_pages
        page_info = self.query_one("#ct_page_info", Static)
        prev_btn = self.query_one("#ct_btn_prev", Button)
        next_btn = self.query_one("#ct_btn_next", Button)

        loaded = len(self._events)
        shown = len(self._visible)
        self.query_one("#cloudtrail_context", Static).update(
            trn(
                "{shown} of {total} event", "{shown} of {total} events",
                count=loaded, shown=f"{shown:,}", total=f"{loaded:,}",
            )
            if loaded else tr("No events loaded")
        )
        if self._loading_more:
            note = "loading"
        elif self._next_token:
            note = "more"
        elif loaded and self._cap_reached:
            note = "cap"
        else:
            note = ""
        if loaded:
            summary = _PAGER_SUMMARIES[shown != loaded, note](shown, loaded)
        elif note == "loading":
            summary = tr("loading more...")
        elif note == "more":
            tail = tr("- more in this window, press Next")
            summary = f" {tail}"
        else:
            summary = ""

        # Next also reads the next page when one exists, so it stays live on
        # the last page of what is loaded.
        more_available = bool(self._next_token) and not self._loading_more
        if total <= 1:
            page_info.update(f"[dim]{summary}[/dim]" if summary else "")
            prev_btn.disabled = True
            next_btn.disabled = not more_available
        else:
            position = tr("Page {page} of {total}", page=self._current_page + 1, total=total)
            page_info.update(f"{position}   [dim]{summary}[/dim]")
            prev_btn.disabled = self._current_page == 0
            next_btn.disabled = self._current_page >= total - 1 and not more_available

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
                message = tr("CloudTrail fetch failed: details unavailable in demo mode.")
                can_notify = False
        self.query_one("#event_detail_text", Static).update(Text(message))
        return can_notify

    def refresh_after_demo_toggle(self) -> None:
        """Redraw the fetched events for the new demo-mode state."""
        show_account_labels(self.query_one("#ct_filter_account", AccountPicker))
        self._populate_table()
        self._render_fetch_error()

    def _replan_table(self) -> None:
        """Redraw for a new table width, leaving the cursor on its event."""
        with keep_selected_row(self.query_one("#cloudtrail_table", DataTable)):
            self._populate_table()

    def _populate_table(self) -> None:
        table = self.query_one("#cloudtrail_table", DataTable)
        rows = [self._event_row(ev) for ev in self._page_events]
        widths = plan_columns(rows, plannable_width(table))
        table.clear(columns=True)
        for label, width in widths.items():
            table.add_column(HEADERS[label], width=width)
        for row in rows:
            shown = dict(zip(COLUMNS, row))
            table.add_row(
                *(cell(fit_cell(label, shown[label], width)) for label, width in widths.items())
            )

    def _event_row(self, ev: Dict[str, Any]) -> tuple[str, ...]:
        """One event's text per column, scrubbed and safe to draw."""
        # _s: scrub helper for PII fields; keeps taxonomy fields raw.
        def _s(x: str) -> str:
            if self.app.demo_mode and self.app.redaction_service:
                return self.app.redaction_service.scrub_stream(x)
            return x

        event_time = ev.get("event_time", "")
        if hasattr(event_time, "strftime"):
            event_time = event_time.strftime("%Y-%m-%d %H:%M:%S")
        values = (
            event_time,
            ev.get("event_name", ""),  # public taxonomy — NOT scrubbed
            self._username_label(ev.get("username", "")),
            _s(ev.get("source_ip", "")),
            _s(ev.get("resource_name", "") or ev.get("resource_type", "")),
            ev.get("region", ""),  # public taxonomy — NOT scrubbed
            ev.get("error_code", "") or "",  # public taxonomy — NOT scrubbed
        )
        return tuple(inert_text(str(value)) for value in values)

    def action_next_page(self) -> None:
        if self._current_page < self._total_pages - 1:
            self._current_page += 1
            self._populate_table()
            self._update_pager()
        elif self._next_token and not self._loading_more:
            # Past the end with more in the window: read the next page rather
            # than making the reader wait for the whole window up front.
            self._loading_more = True
            self._update_pager()
            self.run_worker(self._load_more(), name="cloudtrail_more",
                            group="fetch", exclusive=True)

    async def _load_more(self) -> None:
        """Append the next page of events and keep the reader's place."""
        args = dict(self._fetch_args or {})
        token = self._next_token
        if not args or not token:
            self._loading_more = False
            self._update_pager()
            return
        try:
            page = await self._cloudtrail().lookup_page(
                resume_from=token, **args,
            )
        except Exception as exc:  # noqa: BLE001 - surfaced to the operator
            self._loading_more = False
            self._update_pager()
            self.app.notify(
                tr("Could not load more CloudTrail events: {error}", error=exc),
                severity="error", markup=False,
            )
            return

        before = len(self._events)
        self._events = self._events + page.events
        self._events.sort(
            key=lambda e: event_time_order(e.get("event_time")), reverse=True,
        )
        self._next_token = page.next_token
        self._cap_reached = False
        self._fleet_names_cache = None
        self._refresh_filter_options()
        self._apply_filters()
        self._loading_more = False
        if self._current_page < self._total_pages - 1:
            self._current_page += 1
        self._populate_table()
        self._update_pager()
        added = len(self._events) - before
        self.app.notify(
            trn(
                "Loaded {count} more event ({total} total).",
                "Loaded {count} more events ({total} total).",
                count=added, total=len(self._events),
            )
            if added else tr("No further events in this window.")
        )

    def action_prev_page(self) -> None:
        if self._current_page > 0:
            self._current_page -= 1
            self._populate_table()
            self._update_pager()

    # ------------------------------------------------------------------
    # Buttons
    # ------------------------------------------------------------------

    def on_button_pressed(self, event: Button.Pressed) -> None:
        btn_id = event.button.id
        if btn_id == "ct_btn_fetch":
            self.action_fetch()
        elif btn_id == "ct_btn_back":
            self.action_back()
        elif btn_id == "ct_btn_prev":
            self.action_prev_page()
        elif btn_id == "ct_btn_next":
            self.action_next_page()

    # ------------------------------------------------------------------
    # Event detail / selection
    # ------------------------------------------------------------------

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        index = self._current_page * _PAGE_SIZE + event.cursor_row
        if not 0 <= index < len(self._visible):
            return
        self._selected_event = self._visible[index]
        self._show_event_detail(self._selected_event)

    def _show_event_detail(self, event: Dict[str, Any]) -> None:
        self._fetch_error = None
        event_time = event.get("event_time", "")
        if hasattr(event_time, "strftime"):
            event_time = event_time.strftime("%Y-%m-%d %H:%M:%S")
        # _s: scrub PII fields; keep taxonomy (event_name, region, error) raw.
        def _s(x: str) -> str:
            if self.app.demo_mode and self.app.redaction_service:
                return self.app.redaction_service.scrub_stream(x)
            return x

        raw_event = event.get("raw_event", "")
        fields = (
            (tr("Event:"), event.get("event_name", "")),
            (tr("Time:"), event_time),
            (tr("User:"), self._user_detail(event.get("username", ""))),
            (tr("Source IP:"), _s(event.get("source_ip", ""))),
            (tr("Resource type:"), _s(event.get("resource_type", ""))),
            (tr("Resource name:"), _s(event.get("resource_name", ""))),
            (tr("Region:"), event.get("region", "")),
            (tr("Error:"), event.get("error_code", "") or tr("(none)")),
        )
        lines = [
            Content.assemble(literal(name, "bold"), " ", literal(str(value)), "\n")
            for name, value in fields
        ]
        self.query_one("#event_detail_text", Static).update(Content.assemble(
            *lines, "\n", literal(tr("Raw event:"), "bold"), "\n", literal(str(_s(raw_event))),
        ))

    # ------------------------------------------------------------------
    # Copy
    # ------------------------------------------------------------------

    def action_copy_output(self) -> None:
        # _s: mirror the scrub helper from _show_event_detail — scrub PII
        # fields when demo_mode is on; pass through otherwise.
        def _s(x: str) -> str:
            if self.app.demo_mode and self.app.redaction_service:
                return self.app.redaction_service.scrub_stream(x)
            return x

        if self._selected_event is not None:
            event = self._selected_event
            event_time = event.get("event_time", "")
            if hasattr(event_time, "strftime"):
                event_time = event_time.strftime("%Y-%m-%d %H:%M:%S")
            fields = (
                (tr("Event:"), event.get("event_name", "")),
                (tr("Time:"), event_time),
                (tr("User:"), self._u(event.get("username", ""))),
                (tr("Source IP:"), _s(event.get("source_ip", ""))),
                (tr("Resource type:"), _s(event.get("resource_type", ""))),
                (tr("Resource name:"), _s(event.get("resource_name", ""))),
                (tr("Region:"), event.get("region", "")),
                (tr("Error:"), event.get("error_code", "") or tr("(none)")),
            )
            column = max(cell_len(name) for name, _ in fields) + 2
            lines = [
                f"{name}{' ' * (column - cell_len(name))}{value}" for name, value in fields
            ]
            raw = event.get("raw_event", "")
            if raw:
                lines.append("")
                lines.append(tr("Raw event:"))
                lines.append(_s(str(raw)))
            text = "\n".join(lines)
        else:
            text = "\n".join(
                f"{ev.get('event_name', '')} | {self._u(ev.get('username', ''))} | {_s(ev.get('source_ip', ''))}"
                for ev in self._events
            )

        if not text:
            self.app.notify(tr("Nothing to copy."), severity="warning")
            return

        from servonaut.utils.platform_utils import copy_to_clipboard

        if copy_to_clipboard(text):
            self.app.notify(tr("Copied to clipboard."))
        else:
            self.app.copy_to_clipboard(text)
            self.app.notify(tr("Copied to clipboard."))

    # ------------------------------------------------------------------
    # Fetch / Back
    # ------------------------------------------------------------------

    def _user_detail(self, username: str) -> str:
        """Name and id together, where there is room for both."""
        label = self._username_label(username)
        shown = self._u(username)
        return label if label == shown else f"{label} ({shown})"

    def _fleet_names(self) -> Dict[str, str]:
        """Real instance id to real instance name, from the fleet.

        Reads the pre-redaction snapshot when demo mode is on, so the
        lookup key is the real id CloudTrail reports.
        """
        if getattr(self, "_fleet_names_cache", None) is None:
            rows = (
                getattr(self.app, "_instances_pristine", None)
                or getattr(self.app, "instances", None)
                or []
            )
            names: Dict[str, str] = {}
            for row in rows:
                if not isinstance(row, dict):
                    continue
                instance_id = str(row.get("id") or "")
                name = str(row.get("name") or "")
                if instance_id and name:
                    names[instance_id] = name
            self._fleet_names_cache = names
        return self._fleet_names_cache

    def _username_label(self, username: str) -> str:
        """Name the machine behind an instance-role session.

        CloudTrail names those sessions after the instance id, which reads
        as noise in a picker; the fleet already knows what that id is
        called. Anything it cannot resolve keeps its own display rules.
        """
        name = self._fleet_names().get(username or "")
        if not name:
            return self._u(username)
        if self.app.demo_mode and self.app.redaction_service:
            return self.app.redaction_service.redact_name(name)
        return name

    def _u(self, username: str) -> str:
        """Demo-mode username: instance-role sessions carry the instance id
        (same fake as the fleet table); human IAM names get a pool name."""
        if not (self.app.demo_mode and self.app.redaction_service):
            return username
        svc = self.app.redaction_service
        if _EC2_ID_RE.fullmatch(username or ""):
            return svc.redact_instance_id(username)
        return svc.redact_username(username)

    def action_back(self) -> None:
        self.app.pop_screen()

    def action_fetch(self) -> None:
        region_select = self.query_one("#ct_select_region", Select)
        region = region_select.value
        if region is Select.NULL:
            region = ""

        time_select = self.query_one("#ct_select_time_range", Select)
        minutes = int(time_select.value) if time_select.value is not Select.NULL else 1440

        selections = self._filter_values()
        event_name = selections["event_name"]
        username = selections["username"]
        resource_type = selections["resource_type"]

        self._fetch_error = None
        self._hold_fetch()
        self.query_one("#event_detail_text", Static).update(tr("Loading..."))
        self.query_one("#cloudtrail_table", DataTable).clear()
        self._events = []
        self._visible = []
        self._selected_event = None
        self._current_page = 0
        self._update_pager()

        self.run_worker(
            self._fetch_events(str(region), minutes, event_name, username, resource_type),
            name="cloudtrail_fetch",
            group="fetch",
            exclusive=True,
        )

    async def _fetch_events(
        self,
        region: str,
        minutes: int,
        event_name: str,
        username: str,
        resource_type: str,
    ) -> None:
        end_time = datetime.now(timezone.utc)
        start_time = end_time - timedelta(minutes=minutes)

        try:
            # Honour the configured cap (0 = everything in the window); a
            # busy account can hold thousands of events per hour.
            config = self.app.config_manager.get()
            max_events = int(getattr(config, "cloudtrail_max_events", 0) or 0)
            self._fetch_args = {
                "region": region,
                "start_time": start_time,
                "end_time": end_time,
                "event_name": event_name,
                "username": username,
                "resource_type": resource_type,
                "max_results": max_events,
            }
            page = await self._cloudtrail().lookup_page(**self._fetch_args)
            events = page.events
        except Exception as exc:
            message = tr("CloudTrail fetch failed: {error}", error=exc)
            self._fetch_error = message
            if self._render_fetch_error():
                self.app.notify(message, severity="error", markup=False)
            self._finish_fetch()
            return

        self._fetch_error = None
        self._events = events
        self._next_token = page.next_token
        self._fleet_names_cache = None
        self._cap_reached = bool(max_events) and len(events) >= max_events
        self._refresh_filter_options()
        self._apply_filters()
        self._current_page = 0
        self._populate_table()
        self._update_pager()

        self._finish_fetch(found=bool(events))
        count = len(events)
        if count == 0:
            self.query_one("#event_detail_text", Static).update(tr("No events found."))
            self.app.notify(tr("No events found for the given filters."), severity="warning")
        else:
            self.query_one("#event_detail_text", Static).update(
                tr("Select an event to view details.")
            )
            self.app.notify(trn(
                "Loaded {count} CloudTrail event.", "Loaded {count} CloudTrail events.", count=count,
            ))
