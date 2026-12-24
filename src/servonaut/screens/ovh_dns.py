"""OVH DNS zone and record management screen for Servonaut.

Zones and reverse DNS belong to one OVH account: with several accounts
configured, a picker chooses the account shown and changed.
"""

from __future__ import annotations

import logging
from typing import List, Optional, TYPE_CHECKING

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, ScrollableContainer, Vertical
from textual.widgets import Button, DataTable, Footer, Input, Static

from rich.text import Text
from textual.content import Content

from servonaut.i18n import tr
from servonaut.screens._busy_work import BusyWork
from servonaut.utils.markup import cell, literal, message_content
from servonaut.utils.provider_errors import describe_provider_error
from servonaut.screens._binding_guard import check_action_passthrough
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.screens._demo_resolve import keep_cursor
from servonaut.screens._provider_accounts import (
    UnknownAccountError,
    ovh_services,
    registry_for,
    show_account_labels,
    with_account,
)
from servonaut.screens.confirm_action import ConfirmActionScreen
from servonaut.widgets.account_picker import AccountPicker
from servonaut.widgets.action_button import action_label
from servonaut.widgets.busy_indicator import BusyIndicator
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen
from servonaut.widgets.redrawn_table import RedrawnTable

if TYPE_CHECKING:
    from servonaut.app import ServonautApp

logger = logging.getLogger(__name__)


class OVHDNSScreen(ButtonKeysMixin, WorkspaceScreen):
    """OVH DNS Management — browse zones and manage DNS records."""

    DEFAULT_CSS = """
    OVHDNSScreen .workspace-content > BusyIndicator.read-loading {
        dock: top;
        height: 1;
    }
    """

    # The default would be the scroll container; a zone is picked first.
    AUTO_FOCUS = "#domains_table"
    CHAT_REFLOW = True
    # Container padding and scrollbar plus the zone and record columns beside
    # the chat column (as the provider managers).
    CHAT_MIN_CONTENT_WIDTH = 64
    # Keep the full action row only where labels, spacing and scrollbar fit.
    CONTENT_NARROW_WIDTH = 92

    BINDINGS = [
        Binding("escape", "back", tr("Back"), show=True),
        Binding("n", "press_button('btn_add')", tr("Add record"), show=True),
        Binding("e", "press_button('btn_edit')", tr("Edit"), show=True),
        Binding("d", "press_button('btn_delete')", tr("Delete"), show=True),
        Binding("r", "press_button('btn_refresh_zone')", tr("Refresh"), show=True),
        Binding("p", "press_button('btn_rdns_edit')", tr("Edit rDNS"), show=True),
        Binding("x", "press_button('btn_rdns_delete')", tr("Delete rDNS"), show=True),
        Binding("l", "press_button('btn_rdns_reload')", tr("Reload rDNS"), show=True),
    ]

    @property
    def app(self) -> "ServonautApp":
        return super().app  # type: ignore

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        if self.navigation_focused:
            return super().check_action(action, parameters)
        return check_action_passthrough(self, action, parameters)

    # ------------------------------------------------------------------
    # Internal state
    # ------------------------------------------------------------------

    # Label of the chosen account; "" is the default account.
    _account: str = ""
    _domains: List[str]
    _records: List[dict]
    _selected_zone: Optional[str] = None
    _edit_record_id: Optional[int]
    _edit_target_raw: str
    _edit_target_display: str
    _edit_subdomain_raw: str
    _edit_subdomain_display: str
    _rdns_entries: List[dict]
    _edit_rdns_ip_block: Optional[str]
    _edit_rdns_ip: Optional[str]
    _edit_rdns_hostname: str
    _edit_rdns_display_hostname: str

    # ------------------------------------------------------------------
    # Compose
    # ------------------------------------------------------------------

    def __init__(
        self, name: str | None = None, id: str | None = None,
        classes: str | None = None,
    ) -> None:
        super().__init__(name=name, id=id, classes=classes)
        self._read_loading = BusyWork(self, "#read_loading")

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls(tr("OVH DNS"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            yield ScrollableContainer(
                BusyIndicator(id="read_loading", classes="read-loading"),
                Horizontal(
                    Vertical(
                        Static(tr("OVH DNS management"), id="dns_title", classes="screen-title"),
                        Static(
                            tr(
                                "Select a domain to manage its zone records; reverse DNS "
                                "is listed separately."
                            ),
                            classes="resource-context",
                        ),
                        classes="provider-aux-heading",
                    ),
                    AccountPicker.for_provider(
                        registry_for(self.app, "ovh"), "ovh", id="dns_account",
                    ),
                    classes="provider-aux-heading-row",
                ),
                Horizontal(
                    Vertical(
                        Static(
                            f"[bold]{tr('Domains')}[/bold]", classes="section_header",
                            id="domains_section_header",
                        ),
                        RedrawnTable(id="domains_table"),
                        classes="resource-panel provider-dns-domains",
                    ),
                    Vertical(
                        Static(f"[bold]{tr('DNS records')}[/bold]", classes="section_header", id="records_section_header"),
                        Static("", id="selected_zone"),
                        RedrawnTable(id="records_table"),
                        Horizontal(
                            Button(action_label(tr("Add record"), "n"), variant="primary", id="btn_add"),
                            Button(action_label(tr("Edit record"), "e"), variant="default", id="btn_edit"),
                            Button(action_label(tr("Delete record"), "d"), variant="error", id="btn_delete"),
                            Button(action_label(tr("Refresh zone"), "r"), variant="default", id="btn_refresh_zone"),
                            Button(tr("Back"), variant="default", id="btn_back"),
                            id="dns_actions",
                        ),
                        Container(
                            Static(f"[bold]{tr('Record details')}[/bold]", classes="section_header"),
                            Input(placeholder="A, AAAA, CNAME, MX, TXT, SRV", id="input_type"),  # not-ui: record type names
                            Input(placeholder="www, mail, @", id="input_subdomain"),  # not-ui: example record names
                            Input(placeholder=tr("{address} or hostname", address="192.0.2.1"), id="input_target"),
                            Input(placeholder="3600", id="input_ttl"),
                            Horizontal(
                                Button(tr("Save record"), variant="primary", id="btn_save"),
                                Button(action_label(tr("Cancel"), "esc"), variant="default", id="btn_cancel_form"),
                                classes="add_row",
                            ),
                            id="record_form",
                        ),
                        classes="resource-panel provider-dns-records",
                    ),
                    classes="provider-dns-zones",
                ),
                Vertical(
                    Static(f"[bold $text-accent]{tr('Reverse DNS')}[/bold $text-accent]", classes="section_header", id="rdns_section_header"),
                    Static(f"[dim]{tr('PTR records for all IPs on this account')}[/dim]"),
                    RedrawnTable(id="rdns_table"),
                    Horizontal(
                        Button(action_label(tr("Edit rDNS"), "p"), variant="default", id="btn_rdns_edit"),
                        Button(action_label(tr("Delete rDNS"), "x"), variant="error", id="btn_rdns_delete"),
                        Button(action_label(tr("Reload rDNS"), "l"), variant="default", id="btn_rdns_reload"),
                        id="rdns_actions",
                    ),
                    Container(
                        Static(f"[bold]{tr('Reverse DNS details')}[/bold]", classes="section_header"),
                        Static("", id="rdns_form_ip_label"),
                        Input(placeholder="server.example.com", id="input_rdns_hostname"),  # not-ui: example hostname
                        Horizontal(
                            Button(tr("Save rDNS"), variant="primary", id="btn_rdns_save"),
                            Button(action_label(tr("Cancel"), "esc"), variant="default", id="btn_rdns_cancel"),
                            classes="add_row",
                        ),
                        id="rdns_form",
                    ),
                    classes="resource-panel provider-dns-reverse",
                ),
                id="dns_container",
                classes="workspace-content resource-workspace-content provider-aux-workspace",
            )
        yield Footer()

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def on_mount(self) -> None:
        self._domains = []
        self._records = []
        self._selected_zone = None
        self._edit_record_id = None
        self._rdns_entries = []
        self._rdns_loaded = False
        self._edit_rdns_ip_block = None
        self._edit_rdns_ip = None
        self._setup_tables()
        self._hide_form()
        self._hide_rdns_form()
        picker = self.query_one("#dns_account", AccountPicker)
        self._account = picker.account
        show_account_labels(picker)
        self.run_worker(self._load_domains(), exclusive=False)
        self.run_worker(self._load_rdns(), exclusive=False)

    def on_account_picker_changed(self, event: AccountPicker.Changed) -> None:
        """Another account was picked: show its zones and reverse DNS instead.

        Loads still running for the previous account notice the switch and
        drop what they fetched (see ``_still_showing``).
        """
        self._account = event.account
        self._domains = []
        self._records = []
        self._selected_zone = None
        self._edit_record_id = None
        self._rdns_entries = []
        self._rdns_loaded = False
        self._hide_form()
        self._hide_rdns_form()
        self._set_domains_status(None)
        self.query_one("#selected_zone", Static).update("")
        for selector in ("#domains_table", "#records_table", "#rdns_table"):
            self.query_one(selector, DataTable).clear()
        self.run_worker(self._load_domains(), exclusive=False)
        self.run_worker(self._load_rdns(), exclusive=False)

    def _still_showing(self, account: str) -> bool:
        """Whether *account* is still the chosen one (a load may outlive a switch)."""
        return account == self._account

    def _setup_tables(self) -> None:
        domains_tbl = self.query_one("#domains_table", DataTable)
        domains_tbl.cursor_type = "row"
        domains_tbl.add_columns(tr("Domain"))

        records_tbl = self.query_one("#records_table", DataTable)
        records_tbl.cursor_type = "row"
        records_tbl.add_columns(tr("Type"), tr("Subdomain"), tr("Target"), tr("TTL"))

        rdns_tbl = self.query_one("#rdns_table", DataTable)
        rdns_tbl.cursor_type = "row"
        rdns_tbl.add_columns(tr("IP address"), tr("Hostname"), tr("IP block"))

    # ------------------------------------------------------------------
    # Form visibility helpers
    # ------------------------------------------------------------------

    def _hide_form(self) -> None:
        self._hide_keeping_focus("#record_form", "#records_table")

    def _hide_rdns_form(self) -> None:
        self._hide_keeping_focus("#rdns_form", "#rdns_table")

    def _hide_keeping_focus(self, form_id: str, table_id: str) -> None:
        """Hide a form; a focus inside it moves to the form's table first."""
        form = self.query_one(form_id)
        # Hiding the focused control would pass the focus to another hidden one.
        if self.focused is not None and form in self.focused.ancestors_with_self:
            self.set_focus(self.query_one(table_id), scroll_visible=False)
        form.display = False

    def _show_rdns_form(self, ip: str, ip_block: str, current_hostname: str = "") -> None:
        self._edit_rdns_ip = ip
        self._edit_rdns_ip_block = ip_block
        self._edit_rdns_hostname = current_hostname
        self._edit_rdns_display_hostname = self.redact_rdns_host(current_hostname)
        self.query_one("#rdns_form_ip_label", Static).update(
            message_content(
                tr("[dim]IP: [/dim]{address}  [dim]Block: [/dim]{block}", address="${address}", block="${block}"),
                address=self.redact_rdns_host(ip),
                block=self.redact_rdns_host(ip_block),
            )
        )
        self.query_one("#input_rdns_hostname", Input).value = self._edit_rdns_display_hostname
        self.query_one("#rdns_form").display = True
        self.query_one("#input_rdns_hostname", Input).focus(scroll_visible=False)
        # The hidden form has no usable geometry until the next layout pass.
        self.call_after_refresh(
            self.query_one("#dns_container").scroll_end, animate=False,
        )

    def redact_rdns_host(self, value: str) -> str:
        """Render hosts consistently without changing provider operation targets."""
        if self.app.demo_mode and self.app.redaction_service:
            return self.app.redaction_service.redact_host(value)
        return value

    def _display_subdomain(self, sub_domain: str) -> str:
        """A record's zone-relative name; a demo-mode stand-in when redacted.

        Sub-domains are often single labels (``api``, a project name) that
        no host rule recognises, so they get the DNS-label redactor.
        """
        if self.app.demo_mode and self.app.redaction_service:
            return self.app.redaction_service.redact_dns_label(sub_domain)
        return sub_domain

    def refresh_after_demo_toggle(self) -> None:
        """Redraw zones, records and reverse DNS from what was fetched.

        Open forms hold values rendered for the previous mode, so they close.
        """
        show_account_labels(self.query_one("#dns_account", AccountPicker))
        self._hide_form()
        self._hide_rdns_form()
        with keep_cursor(self):
            self._render_domains()
            if self._selected_zone:
                self._render_records(self._selected_zone)
            if self._rdns_loaded:
                self._render_rdns()

    def _provider_error(self, error: Exception) -> str:
        """Provider diagnostics may contain identifiers outside the current row."""
        if self.app.demo_mode:
            return tr("Provider request failed. See logs for details.")
        return describe_provider_error(error)

    def _show_add_form(self) -> None:
        self._edit_record_id = None
        self.query_one("#input_type", Input).value = ""
        self.query_one("#input_subdomain", Input).value = ""
        self.query_one("#input_target", Input).value = ""
        self.query_one("#input_ttl", Input).value = "3600"
        self._open_record_form("#input_type")

    def _open_record_form(self, first_field: str) -> None:
        form = self.query_one("#record_form")
        form.display = True
        self.query_one(first_field, Input).focus(scroll_visible=False)
        # The hidden form has no usable geometry until the next layout pass.
        self.call_after_refresh(form.scroll_visible, animate=False, immediate=True)

    def _show_edit_form(self, record: dict) -> None:
        self._edit_record_id = record.get("id")
        self._edit_target_raw = str(record.get("target", ""))
        self._edit_target_display = self._display_record_target(record)
        self._edit_subdomain_raw = str(record.get("subDomain", ""))
        self._edit_subdomain_display = self._display_subdomain(self._edit_subdomain_raw)
        self.query_one("#input_type", Input).value = str(record.get("fieldType", ""))
        self.query_one("#input_subdomain", Input).value = self._edit_subdomain_display
        self.query_one("#input_target", Input).value = self._edit_target_display
        self.query_one("#input_ttl", Input).value = str(record.get("ttl", 3600))
        self._open_record_form("#input_target")

    def _display_record_target(self, record: dict) -> str:
        """Free-form DNS values may contain verification tokens or embedded hosts."""
        target = str(record.get("target", ""))
        if not self.app.demo_mode:
            return target
        if not self.app.redaction_service:
            return tr("Hidden")
        if record.get("fieldType") in {"A", "AAAA", "CNAME", "NS", "PTR"}:
            return self.redact_rdns_host(target)
        return tr("Hidden")

    # ------------------------------------------------------------------
    # Data helpers
    # ------------------------------------------------------------------

    def _services(self):
        """The chosen account's services, or None after telling the user why."""
        try:
            return ovh_services(self.app, self._account)
        except UnknownAccountError as exc:
            self.notify(str(exc), severity="error", markup=False)
            return None

    def _get_dns_service(self):
        services = self._services()
        return services.dns if services is not None else None

    def _get_selected_domain(self) -> Optional[str]:
        tbl = self.query_one("#domains_table", DataTable)
        row = tbl.cursor_row
        if tbl.row_count == 0 or row < 0 or row >= len(self._domains):
            return None
        return self._domains[row]

    def _get_selected_record(self) -> Optional[dict]:
        tbl = self.query_one("#records_table", DataTable)
        row = tbl.cursor_row
        if tbl.row_count == 0 or row < 0 or row >= len(self._records):
            return None
        return self._records[row]

    def _get_ip_service(self):
        services = self._services()
        return services.ip if services is not None else None

    def _get_selected_rdns(self) -> Optional[dict]:
        tbl = self.query_one("#rdns_table", DataTable)
        row = tbl.cursor_row
        if tbl.row_count == 0 or row < 0 or row >= len(self._rdns_entries):
            return None
        return self._rdns_entries[row]

    # ------------------------------------------------------------------
    # Workers — data loading
    # ------------------------------------------------------------------

    async def _load_domains(self) -> None:
        account = self._account
        svc = self._get_dns_service()
        tbl = self.query_one("#domains_table", DataTable)
        tbl.clear()

        if svc is None:
            self.notify(tr("OVH DNS service not available"), severity="error")
            return

        with self._read_loading.running(tr('Loading domains…')):
            try:
                domains = await svc.list_domains()
                if not self._still_showing(account):
                    return
                self._domains = domains
                self._render_domains()
                if domains:
                    self._set_domains_status(None)
                else:
                    # list_domains() swallows API errors and returns [] — an
                    # empty result might be a revoked credential, not zero zones.
                    services = self._services()
                    ovh_svc = services.ovh if services is not None else None
                    cred_error = (
                        await ovh_svc.check_credentials() if ovh_svc else None
                    )
                    if self._still_showing(account):
                        self._set_domains_status(cred_error)
            except Exception as exc:
                logger.error("_load_domains failed: %s", exc)
                self.notify(
                    tr("Error loading domains: {error}", error=self._provider_error(exc)),
                    severity="error", markup=False,
                )

    def _render_domains(self) -> None:
        tbl = self.query_one("#domains_table", DataTable)
        tbl.clear()
        for domain in self._domains:
            # Zone names are hostnames by definition -- the stream scrubber
            # has no bare-hostname rule, so they go through redact_host.
            tbl.add_row(cell(self.redact_rdns_host(domain)))

    def _set_domains_status(self, error: Optional[str]) -> None:
        """Show or clear an OVH credential error under the Domains header.

        Args:
            error: Classified error message, or None to restore the plain
                header (no credential problem).
        """
        try:
            header = self.query_one("#domains_section_header", Static)
        except Exception:  # pragma: no cover - defensive
            return
        if not error:
            header.update(f"[bold]{tr('Domains')}[/bold]")
            return
        if self.app.demo_mode and self.app.redaction_service:
            error = self.app.redaction_service.scrub_stream(error)
        header.update(Content.assemble((f"{tr('Domains')}\n", "bold"), literal(f"⚠ {error}", "$text-error")))

    async def _load_records(self, zone_name: str) -> None:
        account = self._account
        svc = self._get_dns_service()
        self.query_one("#records_table", DataTable).clear()
        self._records = []

        if svc is None:
            return

        self._render_records(zone_name)
        with self._read_loading.running(tr('Loading DNS records…')):
            try:
                records = await svc.list_records(zone_name)
                if not self._still_showing(account):
                    return
                self._records = records
                self._render_records(zone_name)
            except Exception as exc:
                logger.error("_load_records(%r) failed: %s", zone_name, exc)
                self.notify(tr("Error loading records: {error}", error=self._provider_error(exc)), severity="error", markup=False)

    def _render_records(self, zone_name: str) -> None:
        self.query_one("#selected_zone", Static).update(
            message_content(
                tr("Records for: [bold]{zone}[/bold]", zone="${zone}"),
                zone=self.redact_rdns_host(zone_name),
            )
        )
        tbl = self.query_one("#records_table", DataTable)
        tbl.clear()
        for rec in self._records:
            tbl.add_row(
                cell(rec.get("fieldType", "")),
                cell(self._display_subdomain(rec.get("subDomain") or "@")),
                cell(self._display_record_target(rec)),
                cell(rec.get("ttl", "")),
            )

    def _select_record(self, zone_name: str, record_id: object, fields: dict) -> None:
        """Put the cursor on a saved record: by id, else the last one with *fields*."""
        if zone_name != self._selected_zone:
            return
        rows = [i for i, rec in enumerate(self._records)
                if record_id is not None and rec.get("id") == record_id]
        if not rows and fields:
            rows = [i for i, rec in enumerate(self._records)
                    if all(str(rec.get(k, "")) == v for k, v in fields.items())]
        if not rows:
            return
        table = self.query_one("#records_table", DataTable)
        table.move_cursor(row=rows[-1])
        if self.focused is table:
            self.call_after_refresh(table.scroll_visible, animate=False, immediate=True)

    async def _load_rdns(self) -> None:
        """Load reverse DNS entries for all IP blocks on the account."""
        account = self._account
        ip_svc = self._get_ip_service()
        self.query_one("#rdns_table", DataTable).clear()
        self._rdns_entries = []
        self._rdns_loaded = False

        if ip_svc is None:
            return

        with self._read_loading.running(tr('Loading reverse DNS…')):
            try:
                ip_blocks = await ip_svc.list_ips()
            except Exception as exc:
                logger.error("_load_rdns: list_ips failed: %s", exc)
                return

            entries_found: List[dict] = []
            for ip_info in ip_blocks:
                ip_block = ip_info.get("ip", "")
                if not ip_block:
                    continue
                try:
                    entries = await ip_svc.list_reverse_dns(ip_block)
                    for entry in entries:
                        ip_addr = entry.get("ipReverse", "")
                        if ip_addr:
                            entries_found.append({
                                "ip": ip_addr,
                                "hostname": entry.get("reverse", ""),
                                "ip_block": ip_block,
                            })
                except Exception as exc:
                    logger.error("_load_rdns: list_reverse_dns(%r) failed: %s", ip_block, exc)

            if not self._still_showing(account):
                return
            self._rdns_entries = entries_found
            self._rdns_loaded = True
            self._render_rdns()

    def _render_rdns(self) -> None:
        tbl = self.query_one("#rdns_table", DataTable)
        tbl.clear()
        for record in self._rdns_entries:
            hostname = record.get("hostname", "")
            tbl.add_row(
                cell(self.redact_rdns_host(record.get("ip", ""))),
                cell(self.redact_rdns_host(hostname)) if hostname else Text.from_markup(f"[dim]{tr('not set')}[/dim]"),
                cell(self.redact_rdns_host(record.get("ip_block", ""))),
            )
        if not self._rdns_entries:
            tbl.add_row(f"[dim]{tr('No reverse DNS entries found')}[/dim]", "", "")

    # ------------------------------------------------------------------
    # Event handlers
    # ------------------------------------------------------------------

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.data_table.id == "domains_table":
            zone = self._get_selected_domain()
            if zone:
                self._selected_zone = zone
                self._hide_form()
                # A group of its own: picking a zone cancels an older records
                # load, never a record change that is still running.
                self.run_worker(
                    self._load_records(zone), group="ovh_dns_records", exclusive=True,
                )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        button_id = event.button.id or ""

        if button_id == "btn_back":
            self.action_back()
        elif button_id == "btn_add":
            self._action_add()
        elif button_id == "btn_edit":
            self._action_edit()
        elif button_id == "btn_delete":
            self._action_delete()
        elif button_id == "btn_refresh_zone":
            self._action_refresh_zone()
        elif button_id == "btn_save":
            self._action_save()
        elif button_id == "btn_cancel_form":
            self._hide_form()
        # Reverse DNS buttons
        elif button_id == "btn_rdns_edit":
            self._action_rdns_edit()
        elif button_id == "btn_rdns_delete":
            self._action_rdns_delete()
        elif button_id == "btn_rdns_reload":
            self.run_worker(self._load_rdns(), exclusive=False)
        elif button_id == "btn_rdns_save":
            self._action_rdns_save()
        elif button_id == "btn_rdns_cancel":
            self._hide_rdns_form()

    def action_back(self) -> None:
        if self._close_open_form():
            return
        self.app.pop_screen()

    def _close_open_form(self) -> bool:
        """Close an open record or rDNS form like its Cancel; False when none is open."""
        for form_id, hide, table_id in (
            ("record_form", self._hide_form, "records_table"),
            ("rdns_form", self._hide_rdns_form, "rdns_table"),
        ):
            if all(n.display for n in self.query_one(f"#{form_id}").ancestors_with_self):
                hide()
                self.query_one(f"#{table_id}").focus()
                return True
        return False

    # ------------------------------------------------------------------
    # Add record
    # ------------------------------------------------------------------

    def _action_add(self) -> None:
        if not self._selected_zone:
            self.notify(tr("Select a domain first"), severity="warning")
            return
        self._show_add_form()

    # ------------------------------------------------------------------
    # Edit record
    # ------------------------------------------------------------------

    def _action_edit(self) -> None:
        if not self._selected_zone:
            self.notify(tr("Select a domain first"), severity="warning")
            return
        record = self._get_selected_record()
        if record is None:
            self.notify(tr("No record selected"), severity="warning")
            return
        self._show_edit_form(record)

    # ------------------------------------------------------------------
    # Save (create or update)
    # ------------------------------------------------------------------

    def _action_save(self) -> None:
        if not self._selected_zone:
            self.notify(tr("No zone selected"), severity="warning")
            return

        field_type = self.query_one("#input_type", Input).value.strip().upper()
        sub_domain = self.query_one("#input_subdomain", Input).value.strip()
        target = self.query_one("#input_target", Input).value.strip()
        ttl_str = self.query_one("#input_ttl", Input).value.strip()

        if not field_type:
            self.notify(tr("Record type is required"), severity="error")
            self.query_one("#input_type", Input).focus()
            return
        if not target:
            self.notify(tr("Target is required"), severity="error")
            self.query_one("#input_target", Input).focus()
            return

        ttl = 3600
        if ttl_str:
            if not ttl_str.isdigit() or int(ttl_str) <= 0:
                self.notify(tr("TTL must be a positive integer"), severity="error")
                self.query_one("#input_ttl", Input).focus()
                return
            ttl = int(ttl_str)

        self._hide_form()

        if self._edit_record_id is not None:
            if target == self._edit_target_display:
                target = self._edit_target_raw
            if sub_domain == self._edit_subdomain_display:
                sub_domain = self._edit_subdomain_raw
            self.run_worker(
                self._update_record(
                    self._selected_zone,
                    self._edit_record_id,
                    sub_domain,
                    target,
                    ttl,
                ),
                exclusive=False,
            )
        else:
            self.run_worker(
                self._create_record(self._selected_zone, field_type, sub_domain, target, ttl),
                exclusive=False,
            )

    async def _create_record(
        self,
        zone_name: str,
        field_type: str,
        sub_domain: str,
        target: str,
        ttl: int,
    ) -> None:
        svc = self._get_dns_service()
        if svc is None:
            self.notify(tr("OVH DNS service not available"), severity="error")
            return
        try:
            created = await svc.create_record(zone_name, field_type, sub_domain, target, ttl)
            audit = getattr(self.app, "ovh_audit", None)
            if audit:
                audit.log_action(
                    "dns_create_record",
                    zone_name,
                    with_account(self.app, "ovh", self._account, {
                        "fieldType": field_type, "subDomain": sub_domain,
                        "target": target, "ttl": ttl,
                    }),
                    confirmed=True,
                )
            await svc.refresh_zone(zone_name)
            self.notify(tr("Record created in {zone}", zone=self.redact_rdns_host(zone_name)), severity="information", markup=False)
            await self._load_records(zone_name)
            self._select_record(
                zone_name,
                created.get("id") if isinstance(created, dict) else None,
                {"fieldType": field_type, "subDomain": sub_domain, "target": target},
            )
        except Exception as exc:
            logger.error("_create_record failed: %s", exc)
            self.notify(tr("Error creating record: {error}", error=self._provider_error(exc)), severity="error", markup=False)

    async def _update_record(
        self,
        zone_name: str,
        record_id: int,
        sub_domain: str,
        target: str,
        ttl: int,
    ) -> None:
        svc = self._get_dns_service()
        if svc is None:
            self.notify(tr("OVH DNS service not available"), severity="error")
            return
        try:
            await svc.update_record(zone_name, record_id, sub_domain=sub_domain, target=target, ttl=ttl)
            audit = getattr(self.app, "ovh_audit", None)
            if audit:
                audit.log_action(
                    "dns_update_record",
                    zone_name,
                    with_account(self.app, "ovh", self._account, {
                        "record_id": record_id, "subDomain": sub_domain,
                        "target": target, "ttl": ttl,
                    }),
                    confirmed=True,
                )
            await svc.refresh_zone(zone_name)
            zone = self.redact_rdns_host(zone_name)
            message = (
                tr("Record updated in {zone}", zone=zone) if self.app.demo_mode
                else tr("Record {record} updated in {zone}", record=record_id, zone=zone)
            )
            self.notify(message, severity="information", markup=False)
            await self._load_records(zone_name)
            self._select_record(zone_name, record_id, {})
        except Exception as exc:
            logger.error("_update_record failed: %s", exc)
            self.notify(tr("Error updating record: {error}", error=self._provider_error(exc)), severity="error", markup=False)

    # ------------------------------------------------------------------
    # Delete record
    # ------------------------------------------------------------------

    def _action_delete(self) -> None:
        if not self._selected_zone:
            self.notify(tr("Select a domain first"), severity="warning")
            return
        record = self._get_selected_record()
        if record is None:
            self.notify(tr("No record selected"), severity="warning")
            return

        zone_name = self._selected_zone
        record_id = record.get("id")
        raw_target = str(record.get("target", str(record_id)))
        confirm_text = self._display_record_target(record) if self.app.demo_mode else raw_target
        display_subdomain = self._display_subdomain(record.get("subDomain") or "@")

        async def _confirm_and_delete() -> None:
            confirmed = await self.app.push_screen_wait(
                ConfirmActionScreen(
                    title=tr("Delete DNS record"),
                    description=message_content(
                        tr(
                            "Permanently delete [bold]{type}[/bold] record [bold]{name}[/bold] "
                            "pointing to [bold]{target}[/bold].",
                            type="${type}", name="${name}", target="${target}",
                        ),
                        type=record.get('fieldType', ''), name=display_subdomain, target=confirm_text,
                    ),
                    consequences=[
                        tr("This record will be removed from the zone immediately after refresh"),
                        tr("DNS propagation may take time depending on upstream TTL caching"),
                    ],
                    confirm_text=confirm_text,
                    action_label=tr("Delete record"),
                    severity="warning",
                )
            )
            if confirmed:
                audit = getattr(self.app, "ovh_audit", None)
                if audit:
                    audit.log_action(
                        "dns_delete_record",
                        zone_name,
                        with_account(self.app, "ovh", self._account, {
                            "record_id": record_id, "target": raw_target,
                        }),
                        confirmed=True,
                    )
                await self._delete_record(zone_name, record_id)

        self.run_worker(_confirm_and_delete(), exclusive=False)

    async def _delete_record(self, zone_name: str, record_id: int) -> None:
        svc = self._get_dns_service()
        if svc is None:
            self.notify(tr("OVH DNS service not available"), severity="error")
            return
        try:
            await svc.delete_record(zone_name, record_id)
            await svc.refresh_zone(zone_name)
            self.notify(tr("Record deleted from {zone}", zone=self.redact_rdns_host(zone_name)), severity="information", markup=False)
            await self._load_records(zone_name)
        except Exception as exc:
            logger.error("_delete_record failed: %s", exc)
            self.notify(tr("Error deleting record: {error}", error=self._provider_error(exc)), severity="error", markup=False)

    # ------------------------------------------------------------------
    # Refresh zone
    # ------------------------------------------------------------------

    def _action_refresh_zone(self) -> None:
        if not self._selected_zone:
            self.notify(tr("Select a domain first"), severity="warning")
            return
        self.run_worker(self._do_refresh_zone(self._selected_zone), exclusive=False)

    async def _do_refresh_zone(self, zone_name: str) -> None:
        svc = self._get_dns_service()
        if svc is None:
            self.notify(tr("OVH DNS service not available"), severity="error")
            return
        try:
            await svc.refresh_zone(zone_name)
            self.notify(tr("Zone {zone} refreshed", zone=self.redact_rdns_host(zone_name)), severity="information", markup=False)
            await self._load_records(zone_name)
        except Exception as exc:
            logger.error("_do_refresh_zone(%r) failed: %s", zone_name, exc)
            self.notify(tr("Error refreshing zone: {error}", error=self._provider_error(exc)), severity="error", markup=False)

    # ------------------------------------------------------------------
    # Reverse DNS — edit
    # ------------------------------------------------------------------

    def _action_rdns_edit(self) -> None:
        entry = self._get_selected_rdns()
        if entry is None:
            self.notify(tr("No rDNS entry selected"), severity="warning")
            return
        self._hide_form()
        self._show_rdns_form(
            ip=entry.get("ip", ""),
            ip_block=entry.get("ip_block", ""),
            current_hostname=entry.get("hostname", ""),
        )

    def _action_rdns_save(self) -> None:
        if not self._edit_rdns_ip or not self._edit_rdns_ip_block:
            self.notify(tr("No rDNS entry selected for editing"), severity="warning")
            return

        hostname = self.query_one("#input_rdns_hostname", Input).value.strip()
        if not hostname:
            self.notify(tr("Hostname is required"), severity="error")
            self.query_one("#input_rdns_hostname", Input).focus()
            return

        # An unchanged demo alias is presentation, never a replacement PTR.
        if hostname == self._edit_rdns_display_hostname.strip():
            hostname = self._edit_rdns_hostname

        self._hide_rdns_form()
        self.run_worker(
            self._save_rdns(self._edit_rdns_ip_block, self._edit_rdns_ip, hostname),
            exclusive=False,
        )

    async def _save_rdns(self, ip_block: str, ip: str, hostname: str) -> None:
        ip_svc = self._get_ip_service()
        if ip_svc is None:
            self.notify(tr("OVH IP service not available"), severity="error")
            return
        try:
            await ip_svc.set_reverse_dns(ip_block, ip, hostname)
            audit = getattr(self.app, "ovh_audit", None)
            if audit:
                audit.log_action(
                    "rdns_set",
                    ip_block,
                    with_account(self.app, "ovh", self._account, {"ip": ip, "reverse": hostname}),
                    confirmed=True,
                )
            self.notify(tr("Reverse DNS set for {address}", address=self.redact_rdns_host(ip)), severity="information", markup=False)
            await self._load_rdns()
        except Exception as exc:
            logger.error("_save_rdns failed: %s", exc)
            self.notify(tr("Error setting rDNS: {error}", error=self._provider_error(exc)), severity="error", markup=False)

    # ------------------------------------------------------------------
    # Reverse DNS — delete
    # ------------------------------------------------------------------

    def _action_rdns_delete(self) -> None:
        entry = self._get_selected_rdns()
        if entry is None:
            self.notify(tr("No rDNS entry selected"), severity="warning")
            return

        ip = entry.get("ip", "")
        ip_block = entry.get("ip_block", "")
        hostname = entry.get("hostname", "")
        display_ip = self.redact_rdns_host(ip)
        display_hostname = self.redact_rdns_host(hostname)

        if display_hostname:
            description = message_content(
                tr(
                    "Remove reverse DNS for [bold]{address}[/bold] (currently [bold]{hostname}[/bold]).",
                    address="${address}", hostname="${hostname}",
                ),
                address=display_ip, hostname=display_hostname,
            )
        else:
            description = message_content(
                tr(
                    "Remove reverse DNS for [bold]{address}[/bold] (currently [bold]not set[/bold]).",
                    address="${address}",
                ),
                address=display_ip,
            )

        async def _confirm_and_delete_rdns() -> None:
            confirmed = await self.app.push_screen_wait(
                ConfirmActionScreen(
                    title=tr("Delete reverse DNS"),
                    description=description,
                    consequences=[
                        tr("The PTR record will be removed"),
                        tr("Mail servers may reject email from this IP without valid rDNS"),
                    ],
                    confirm_text=display_ip,
                    action_label=tr("Delete rDNS"),
                    severity="warning",
                )
            )
            if confirmed:
                audit = getattr(self.app, "ovh_audit", None)
                if audit:
                    audit.log_action(
                        "rdns_delete",
                        ip_block,
                        with_account(
                            self.app, "ovh", self._account, {"ip": ip, "hostname": hostname},
                        ),
                        confirmed=True,
                    )
                await self._do_delete_rdns(ip_block, ip)

        self.run_worker(_confirm_and_delete_rdns(), exclusive=False)

    async def _do_delete_rdns(self, ip_block: str, ip: str) -> None:
        ip_svc = self._get_ip_service()
        if ip_svc is None:
            self.notify(tr("OVH IP service not available"), severity="error")
            return
        try:
            await ip_svc.delete_reverse_dns(ip_block, ip)
            self.notify(tr("Reverse DNS deleted for {address}", address=self.redact_rdns_host(ip)), severity="information", markup=False)
            await self._load_rdns()
        except Exception as exc:
            logger.error("_do_delete_rdns failed: %s", exc)
            self.notify(tr("Error deleting rDNS: {error}", error=self._provider_error(exc)), severity="error", markup=False)
