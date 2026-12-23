"""Work with zones and record sets within a selected Hetzner project."""
from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import Any

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import Button, DataTable, Footer, Select, Static

from servonaut.config.accounts import HETZNER, primary_label
from servonaut.i18n import tr, trc, trn
from servonaut.screens._compact_actions import sync_compact_buttons
from servonaut.screens._hetzner_dns_dialogs import (
    DNSActionForm, DNSChoiceDialog, DNSReviewDialog, action_name, base_arguments, redact_dns, ttl_description,
    values_description,
)
from servonaut.screens._hetzner_receipt_acknowledgement import HetznerReceiptAcknowledgement
from servonaut.screens._provider_accounts import UnknownAccountError, account_service, provider_accounts, registry_for, show_account_labels
from servonaut.utils.markup import cell, literal, single_line_text
from servonaut.widgets.account_picker import AccountPicker
from servonaut.widgets.action_button import ActionButton, ActionRow
from servonaut.widgets.redrawn_table import RedrawnTable
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen

_ZONE_ACTIONS = ("set_zone_ttl", "protect_zone", "delete_zone", "create_rrset")
_RECORD_ACTIONS = ("edit_record", "add_record", "remove_record", "set_records", "set_rrset_ttl", "protect_rrset", "delete_rrset")
_DIRECT_ACTIONS = {"delete_zone", "delete_rrset", "protect_zone", "protect_rrset", "remove_record"}
_STATUS = {
    "unknown": tr("DNS outcome unknown. Check Pending operations before retrying."),
    "pending": tr("DNS change pending. Check Pending operations."),
    "failed": tr("Hetzner reported a DNS failure."),
    "success": tr("DNS change completed."),
    "unchanged": tr("The DNS state already matches the review."),
}
_PROVIDER_STATUS = {
    "unknown": trc("provider action status", "unknown"),
    "pending": trc("provider action status", "pending"),
    "failed": trc("provider action status", "failed"),
    "success": trc("provider action status", "success"),
    "unchanged": trc("provider action status", "unchanged"),
}
_ZONE_MODE = {"primary": trc("DNS zone mode", "primary"), "secondary": trc("DNS zone mode", "secondary")}
_ZONE_STATUS = {
    "ok": trc("DNS zone status", "ok"),
    "updating": trc("DNS zone status", "updating"),
    "error": trc("DNS zone status", "error"),
}


class HetznerDNSScreen(WorkspaceScreen):
    AUTO_FOCUS = "#hetzner_dns_zones"
    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 56
    CONTENT_NARROW_WIDTH = 104
    VERTICAL_BREAKPOINTS = [(0, "-short"), (32, "-tall")]
    BINDINGS = [Binding("escape", "back", tr("Back")), Binding("f5", "refresh", tr("Refresh"))]

    def __init__(self, account: str | None = None) -> None:
        super().__init__()
        self._account = account or ""
        self._request = 0
        self._view_scope: str | None = None
        self._zones: list[dict] = []
        self._zone: dict | None = None
        self._records: list[dict] = []
        self._busy = False
        self._status_text = ""
        self._status_error = False
        self._receipt: dict | None = None

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls(tr("Hetzner DNS"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            with Vertical(id="hetzner_dns_workspace", classes="workspace-content provider-inspect"):
                yield Static(tr("Hetzner DNS"), classes="screen-title")
                yield AccountPicker(provider_accounts(self.app, HETZNER), value=self._account,
                                    label=tr("Project"), id="hetzner_dns_project", always_show=True)
                yield ActionRow(
                    ActionButton(tr("Refresh"), "f5", id="btn_hetzner_dns_refresh"),
                    ActionButton(tr("Inspect zone"), short=tr("Inspect"), id="btn_hetzner_dns_inspect", disabled=True),
                    ActionButton(tr("New zone"), short=trc("short button label", "New"),
                                 id="btn_hetzner_dns_create", disabled=True),
                    ActionButton(tr("Zone actions"), short=trc("short button label", "Zone"),
                                 id="btn_hetzner_dns_zone_actions", disabled=True),
                    ActionButton(tr("Record actions"), short=trc("short button label", "Record"),
                                 id="btn_hetzner_dns_record_actions", disabled=True),
                    ActionButton(tr("Pending operations"), short=trc("short button label", "Pending"), id="btn_hetzner_dns_pending", disabled=True),
                    ActionButton(tr("Back"), "esc", id="btn_hetzner_dns_back"), id="hetzner_dns_actions",
                    classes="provider-inspect-copy",
                )
                yield Static(id="hetzner_dns_status", classes="provider-inspect-copy")
                with Horizontal(id="hetzner_dns_body", classes="provider-inspect-body provider-inspect-split"):
                    zones = RedrawnTable(id="hetzner_dns_zones", classes="provider-inspect-list", cursor_type="row", zebra_stripes=True)
                    zones.border_title = tr("Zones")
                    yield zones
                    with Vertical(id="hetzner_dns_inspector", classes="provider-inspect-panel dns-record-panel") as inspector:
                        inspector.border_title = tr("Record sets")
                        yield RedrawnTable(id="hetzner_dns_rrsets", classes="dns-record-table", cursor_type="row", zebra_stripes=True)
                        yield VerticalScroll(
                            Static(id="hetzner_dns_detail", classes="provider-inspect-copy"), id="hetzner_dns_detail_panel",
                        )
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#hetzner_dns_zones", DataTable).add_columns(tr("ID"), tr("Zone"), tr("Mode"))
        self.query_one("#hetzner_dns_rrsets", DataTable).add_columns(tr("Name"), tr("Type"), tr("Values"), tr("TTL"))
        picker = self.query_one(AccountPicker)
        self._account = picker.account
        show_account_labels(picker)
        self.action_refresh()

    def sync_workspace_controls(self) -> None:
        super().sync_workspace_controls()
        sync_compact_buttons(self)

    def on_account_picker_changed(self, event: AccountPicker.Changed) -> None:
        if event.account == event.picker.account:
            self._account = event.account
            self.action_refresh()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        callback = {
            "refresh": self.action_refresh, "inspect": self.action_inspect, "back": self.action_back,
            "create": lambda: self._start_review("create"), "zone_actions": lambda: self._start_review("zone"),
            "record_actions": lambda: self._start_review("record"), "pending": self.action_pending,
        }.get((event.button.id or "").removeprefix("btn_hetzner_dns_"))
        if callback is not None:
            callback()

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.data_table.id == "hetzner_dns_zones":
            event.stop()
            self.action_inspect()

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if self.is_attached and not self.is_being_dismantled():
            self._render_detail()
            self._sync_buttons()

    def action_back(self) -> None:
        self.app.pop_screen()

    def _service(self):
        if self._account and registry_for(self.app, HETZNER) is None:
            return None
        try:
            return account_service(self.app, HETZNER, self._account)
        except UnknownAccountError:
            return None

    def _selected(self, table_id: str, rows: list[dict]) -> dict | None:
        if not rows:
            return None
        index = self.query_one(f"#{table_id}", DataTable).cursor_row
        return rows[index] if 0 <= index < len(rows) else None

    def _selected_zone(self) -> dict | None:
        return self._selected("hetzner_dns_zones", self._zones)

    def _selected_record(self) -> dict | None:
        return self._selected("hetzner_dns_rrsets", self._records)

    def _current(self, account: str, service: Any, request: int) -> bool:
        if not self.is_attached or self.is_being_dismantled() or self._account != account or self._request != request:
            return False
        value = self.query_one("#hetzner_dns_project_select", Select).value
        return (value == account or (value is Select.NULL and not account)) and self._service() is service

    def action_refresh(self, *, receipt: dict | None = None) -> None:
        self._request += 1
        self._zones, self._zone, self._records = [], None, []
        self._view_scope = None
        self._receipt = receipt
        self._render_inventory()
        service = self._service()
        if service is None:
            self._set_status(tr("Hetzner project unavailable. Check Settings → Hetzner."), error=True)
            return
        self._set_status(tr("Loading DNS zones…"), receipt=receipt)
        self.run_worker(self._load(service, self._account, self._request, receipt), group="dns reads", exclusive=True)

    async def _load(self, service, account: str, request: int, receipt: dict | None) -> None:
        try:
            scope = await service.dns_review_scope()
            zones = await service.list_dns_zones()
            await self._verify_scope(service, scope)
        except Exception as exc:  # screen API boundary
            if self._current(account, service, request):
                self._set_status(str(exc), error=True, receipt=receipt)
            return
        if self._current(account, service, request):
            self._zones, self._view_scope = zones, scope
            self._render_inventory()
            self._set_status(
                trn("{count} DNS zone.", "{count} DNS zones.", count=len(zones)) if zones
                else tr("No DNS zones in this project."),
                receipt=receipt,
            )

    def action_inspect(self) -> None:
        zone, service = self._selected_zone(), self._service()
        if zone is None or service is None:
            return
        self._request += 1
        self._zone, self._records = None, []
        self._render_inventory()
        self._set_status(tr("Loading zone and record sets…"), receipt=self._receipt)
        self.run_worker(self._inspect(service, self._account, self._request, zone["id"]), group="dns reads", exclusive=True)

    @staticmethod
    async def _verify_scope(service, expected: str | None) -> None:
        if expected is None or await service.dns_review_scope() != expected:
            raise ValueError(tr("The Hetzner project connection changed. Refresh DNS and review again."))

    async def _inspect(self, service, account: str, request: int, zone_id: int) -> None:
        try:
            scope = self._view_scope
            await self._verify_scope(service, scope)
            zone, records = await asyncio.gather(service.get_dns_zone(zone_id), service.list_dns_rrsets(zone_id))
            await self._verify_scope(service, scope)
        except Exception as exc:  # screen API boundary
            if self._current(account, service, request):
                self._set_status(str(exc), error=True, receipt=self._receipt)
            return
        if self._current(account, service, request):
            self._zone, self._records = zone, records
            self._render_inventory()
            self._set_status(trn("{count} record set.", "{count} record sets.", count=len(records)), receipt=self._receipt)

    def _render_inventory(self) -> None:
        zones = self.query_one("#hetzner_dns_zones", DataTable)
        rrsets = self.query_one("#hetzner_dns_rrsets", DataTable)
        zone_index, record_index = zones.cursor_row, rrsets.cursor_row
        zones.clear()
        rrsets.clear()
        for zone in self._zones:
            zones.add_row(cell(redact_dns(self.app, zone["id"], identifier=True)), cell(redact_dns(self.app, zone["name"])),
                          cell(_ZONE_MODE.get(zone["mode"], zone["mode"])))
        for record in self._records:
            rrsets.add_row(cell(redact_dns(self.app, record["name"])), cell(record["record_type"]),
                           cell(str(len(record["records"]))), cell(ttl_description(record)))
        if self._zones:
            zones.move_cursor(row=min(zone_index, len(self._zones) - 1), animate=False)
        if self._records:
            rrsets.move_cursor(row=min(record_index, len(self._records) - 1), animate=False)
        self._render_detail()
        self._sync_buttons()

    def _render_detail(self) -> None:
        detail = self.query_one("#hetzner_dns_detail", Static)
        zone = self._zone
        if zone is None:
            detail.update(tr("Inspect a zone to see its record sets."))
            return
        status = zone.get("status")
        status_word = _ZONE_STATUS.get(status, status) if status else tr("Unknown")
        lines = [f"{redact_dns(self.app, zone['name'])} · {_ZONE_MODE.get(zone['mode'], zone['mode'])} · {status_word}",
                 tr("Zone ID {id} · TTL {ttl}", id=redact_dns(self.app, zone["id"], identifier=True),
                    ttl=ttl_description(zone))]
        if zone.get("delete_protected"):
            lines.append(tr("Deletion protected"))
        if zone["mode"] == "secondary":
            transfer = zone.get("transfer_status")
            lines.append(
                tr("Transfer status {status} · Records managed on the primary nameserver", status=transfer) if transfer
                else tr("Transfer status Unknown · Records managed on the primary nameserver")
            )
            lines.extend(tr("Primary nameserver {address}", address=redact_dns(self.app, server.get("address")))
                         for server in zone.get("primary_nameservers", []))
        record = self._selected_record()
        if record is not None:
            lines.append(f"{redact_dns(self.app, record['name'])} {record['record_type']} · {ttl_description(record)}")
            if record.get("change_protected"):
                lines.append(tr("Changes protected"))
            lines.extend(values_description(self.app, record["records"]))
        detail.update(literal("\n".join(lines)))

    def _sync_buttons(self) -> None:
        enabled = self._service() is not None and not self._busy
        zone = self._zone
        selected = self._selected_zone()
        primary = enabled and zone is not None and selected is not None and zone["id"] == selected["id"] and zone["mode"] == "primary"
        for key, allowed in (("inspect", enabled and bool(selected)), ("create", enabled and self._view_scope is not None), ("pending", enabled),
                             ("zone_actions", primary), ("record_actions", primary and self._selected_record() is not None)):
            self.query_one(f"#btn_hetzner_dns_{key}", Button).disabled = not allowed

    def _set_status(self, text: str, *, error: bool = False, receipt: dict | None = None) -> None:
        self._status_text, self._status_error, self._receipt = text, error, receipt
        self._redraw_status()

    def _redraw_status(self) -> None:
        text = self._status_text
        if self._status_error and getattr(self.app, "demo_mode", False):
            text = tr("DNS request failed in the selected project.")
        receipt = self._receipt
        if receipt is not None:
            if (receipt.get("operator_disposition") or {}).get("fence_active") is False:
                heading = tr("Receipt acknowledged locally. Provider status remains {status}.",
                             status=_PROVIDER_STATUS.get(receipt["status"], receipt["status"]))
            else:
                heading = _STATUS.get(receipt["status"], tr("Check this DNS receipt."))
            actions = trc("between items of a list", ", ").join(
                redact_dns(self.app, action["id"], identifier=True) for action in receipt.get("actions", [])
            )
            text = f"{heading} {text}".strip()
            if actions:
                text += f" {tr('Action IDs {ids}.', ids=actions)}"
            if receipt.get("error") and not getattr(self.app, "demo_mode", False):
                text += f" {receipt['error']}"
        self.query_one("#hetzner_dns_status", Static).update(literal(single_line_text(text)))

    def refresh_after_demo_toggle(self) -> None:
        show_account_labels(self.query_one(AccountPicker))
        self._render_inventory()
        self._redraw_status()

    def _start_review(self, area: str) -> None:
        service = self._service()
        if self._busy or service is None:
            return
        zone = self._zone if area != "create" else None
        rrset = self._selected_record() if area == "record" else None
        picked = self._selected_zone()
        if area != "create" and (zone is None or picked is None or picked["id"] != zone["id"] or zone["mode"] != "primary"):
            return
        if area == "record" and rrset is None:
            return
        self._busy = True
        self._sync_buttons()
        self.run_worker(self._review(service, self._account, self._request, area, zone, rrset), group="dns action")

    async def _review(self, service, account: str, request: int, area: str, zone: dict | None, rrset: dict | None) -> None:
        def current() -> bool:
            return self._current(account, service, request)

        try:
            scope = self._view_scope
            selected = await self._choose_arguments(area, zone, rrset, current)
            if selected is None or not current():
                return
            operation, arguments = selected
            self._set_status(tr("Checking the current DNS state…"))
            await self._verify_scope(service, scope)
            if not current():
                return
            preview = await service.prepare_dns_action(operation, **arguments)
            if not current():
                return
            await self._verify_scope(service, scope)
            if not current():
                return
            approved = await self.app.push_screen_wait(DNSReviewDialog(account, preview))
            if not current():
                return
            if not approved:
                self._set_status(tr("DNS review cancelled."))
                return
            self._set_status(tr("Submitting the DNS change…"))
            await self._verify_scope(service, scope)
            if not current():
                return
            receipt = await service.apply_dns_action(operation, expected=preview, **arguments)
            if current():
                self.action_refresh(receipt=receipt)
        except Exception as exc:  # screen API boundary
            if current():
                self._set_status(str(exc), error=True)
        finally:
            self._finish()

    def _finish(self) -> None:
        self._busy = False
        if self.is_attached and not self.is_being_dismantled():
            self._sync_buttons()

    async def _choose_arguments(self, area: str, zone: dict | None, rrset: dict | None, current) -> tuple[str, dict] | None:
        operation = "create_zone"
        if area != "create":
            operations = _RECORD_ACTIONS if rrset else _ZONE_ACTIONS
            if rrset and rrset.get("change_protected") is not False:
                operations = ("protect_rrset",)
            if not rrset and zone.get("delete_protected") is not False:
                operations = tuple(item for item in operations if item != "delete_zone")
            options = [(action_name(item), item) for item in operations]
            operation = await self.app.push_screen_wait(DNSChoiceDialog(tr("DNS actions"), lambda: options))
        if operation is None or not current():
            return None
        record = None
        if operation in {"edit_record", "remove_record"}:
            records = rrset["records"]
            index = await self.app.push_screen_wait(DNSChoiceDialog(tr("Choose a value"), lambda:list(zip(values_description(self.app, records), range(len(records))))))
            if index is None or not current():
                return None
            record = records[index]
        if operation in _DIRECT_ACTIONS:
            return operation, base_arguments(operation, zone, rrset, record)
        arguments = await self.app.push_screen_wait(DNSActionForm(operation, zone, rrset, record))
        return (operation, arguments) if arguments is not None else None

    def action_pending(self) -> None:
        service = self._service()
        if service is None or self._busy:
            return
        self._busy = True
        self._sync_buttons()
        self.run_worker(self._check_pending(service, self._account, self._request), group="dns action")

    async def _check_pending(self, service, account: str, request: int) -> None:
        def current() -> bool:
            return self._current(account, service, request)

        try:
            self._set_status(tr("Loading pending DNS operations…"))
            scope = await service.dns_review_scope()
            receipts = await service.list_pending_dns_actions()
            await self._verify_scope(service, scope)
            if not current():
                return
            if not receipts:
                self._set_status(tr("No pending DNS operations in this project."))
                return
            selected = await self.app.push_screen_wait(DNSChoiceDialog(tr("Pending DNS operations"), lambda: [
                (f"{action_name(row['operation'])} · {redact_dns(self.app, row['target'])}", index)
                for index, row in enumerate(receipts)
            ], allow_acknowledgement=True))
            if selected is None or not current():
                return
            if isinstance(selected, tuple):
                result = await self._acknowledge_pending(service, account, receipts[selected[0]], current)
                if result is not None and current():
                    self.action_refresh(receipt=result)
                elif current():
                    self._set_status(tr("DNS acknowledgement cancelled."))
                return
            self._set_status(tr("Checking DNS status…"))
            await self._verify_scope(service, scope)
            if not current():
                return
            receipt = await service.get_dns_action_status(receipts[selected])
            await self._verify_scope(service, scope)
            if current():
                self.action_refresh(receipt=receipt)
        except Exception as exc:  # screen API boundary
            if current():
                self._set_status(str(exc), error=True)
        finally:
            self._finish()

    async def _acknowledge_pending(self, service, account: str, receipt: dict, current: Callable[[], bool]) -> dict | None:
        if getattr(self.app, "demo_mode", False):
            return None
        account = account or primary_label(HETZNER, self.app.config_manager.get())
        marker = receipt["submission_id"]
        self._set_status(tr("Preparing DNS acknowledgement…"))
        review = await service.prepare_dns_acknowledgement(marker, account=account)
        if not current() or getattr(self.app, "demo_mode", False):
            return None
        confirmed = await self.app.push_screen_wait(HetznerReceiptAcknowledgement(
            review, repeat_warning=tr("Repeating this request may duplicate the earlier DNS change."),
        ))
        if not confirmed or not current() or getattr(self.app, "demo_mode", False):
            return None
        return await service.acknowledge_dns_receipt(
            marker, account=account, review=review, confirmation=review["confirmation_target"], surface="tui",
        )
