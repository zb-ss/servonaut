"""Project-scoped Storage Boxes, snapshots, subaccounts and action receipts."""
from __future__ import annotations

import asyncio
from typing import Any

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import Button, DataTable, Footer, Select, Static

from servonaut.config.accounts import HETZNER
from servonaut.i18n import tr, trc, trn
from servonaut.screens._compact_actions import sync_compact_buttons
from servonaut.screens._hetzner_receipt_acknowledgement import HetznerReceiptAcknowledgement
from servonaut.screens._hetzner_storage_box_dialogs import (
    BOX_LABELS, BoxActionForm, BoxChoiceDialog, BoxPasswordDialog, BoxReviewDialog,
    access_descriptions, capacity_label, redact_box, schedule_description, snapshot_label,
)
from servonaut.screens._provider_accounts import UnknownAccountError, account_service, provider_accounts, registry_for, show_account_labels
from servonaut.utils.markup import cell, literal, single_line_text
from servonaut.widgets.account_picker import AccountPicker
from servonaut.widgets.action_button import ActionButton, ActionRow
from servonaut.widgets.redrawn_table import RedrawnTable
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen

_BOX_ACTIONS = ("resize", "access", "protect", "password_reset", "delete")
_SUBACCOUNT_ACTIONS = ("subaccount_edit", "subaccount_access", "subaccount_home", "subaccount_password_reset", "subaccount_delete")
_DIRECT = {"protect", "delete", "password_reset", "snapshot_delete", "snapshot_rollback", "subaccount_delete", "subaccount_password_reset"}
_STATUS = {
    "success": tr("Storage Box operation completed."), "failed": tr("Hetzner reported a Storage Box failure."),
    "unknown": tr("Storage Box outcome unknown. Check Pending operations before retrying."),
    "pending": tr("Storage Box operation pending. Check Pending operations."),
    "observed_absent": tr("The reviewed resource is absent from the project."),
    "not_sent": tr("The Storage Box request was not sent."),
    "observed_state": tr("Hetzner shows the requested Storage Box state."),
}


class HetznerStorageBoxesScreen(WorkspaceScreen):
    AUTO_FOCUS = "#storage_boxes_table"
    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 56
    CONTENT_NARROW_WIDTH = 104
    VERTICAL_BREAKPOINTS = [(0, "-short"), (32, "-tall")]
    BINDINGS = [Binding("escape", "back", tr("Back")), Binding("f5", "refresh", tr("Refresh"))]

    def __init__(self, account: str | None = None) -> None:
        super().__init__()
        self._account = account or ""
        self._epoch = 0
        self._scope = None
        self._boxes: list[dict] = []
        self._box: dict | None = None
        self._snapshots: list[dict] = []
        self._subaccounts: list[dict] = []
        self._busy = False
        self._status = ""
        self._error = False
        self._receipt: dict | None = None

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls(tr("Hetzner Storage Boxes"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            with Vertical(id="storage_boxes_workspace", classes="workspace-content provider-inspect"):
                yield Static(tr("Hetzner Storage Boxes"), classes="screen-title")
                yield AccountPicker(
                    provider_accounts(self.app, HETZNER), value=self._account,
                    label=tr("Project"), id="storage_boxes_project", always_show=True,
                )
                yield ActionRow(
                    ActionButton(tr("Refresh"), "f5", id="btn_boxes_refresh"),
                    ActionButton(tr("Inspect"), id="btn_boxes_inspect", disabled=True),
                    ActionButton(tr("New box"), short=trc("short button label", "New"), id="btn_boxes_create", disabled=True),
                    ActionButton(tr("Actions"), id="btn_boxes_actions", disabled=True),
                    ActionButton(tr("Snapshots"), short=trc("short button label", "Snaps"), id="btn_boxes_snapshots", disabled=True),
                    ActionButton(tr("Subaccounts"), short=trc("short button label", "Users"), id="btn_boxes_subaccounts", disabled=True),
                    ActionButton(tr("Pending operations"), short=trc("short button label", "Pending"), id="btn_boxes_pending", disabled=True),
                    ActionButton(tr("Back"), "esc", id="btn_boxes_back"),
                    id="storage_boxes_actions", classes="provider-inspect-copy",
                )
                yield Static(id="storage_boxes_status", classes="provider-inspect-copy")
                with Horizontal(id="storage_boxes_body", classes="provider-inspect-body provider-inspect-split"):
                    table = RedrawnTable(id="storage_boxes_table", classes="provider-inspect-list", cursor_type="row", zebra_stripes=True)
                    table.border_title = tr("Storage Boxes")
                    yield table
                    details = VerticalScroll(
                        Static(id="storage_boxes_detail", classes="provider-inspect-copy"),
                        id="storage_boxes_details", classes="provider-inspect-panel",
                    )
                    details.border_title = tr("Storage Box details")
                    yield details
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#storage_boxes_table", DataTable).add_columns(tr("ID"), tr("Name"), tr("Usage"), tr("State"))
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
            "refresh": self.action_refresh, "inspect": self.action_inspect, "pending": self.action_pending,
            "back": self.action_back, "create": lambda: self._open_review("create"),
            "actions": lambda: self._open_review("actions"), "snapshots": lambda: self._open_review("snapshots"),
            "subaccounts": lambda: self._open_review("subaccounts"),
        }.get((event.button.id or "").removeprefix("btn_boxes_"))
        if callback is not None:
            callback()

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        event.stop()
        self.action_inspect()

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if self.is_attached and not self.is_being_dismantled():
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

    def _selection(self) -> dict | None:
        row = self.query_one("#storage_boxes_table", DataTable).cursor_row
        return self._boxes[row] if 0 <= row < len(self._boxes) else None

    def _current(self, service: Any, account: str, epoch: int) -> bool:
        if not self.is_attached or self.is_being_dismantled() or self._epoch != epoch or self._account != account:
            return False
        picker = self.query_one("#storage_boxes_project_select", Select)
        return (picker.value == account or (picker.value is Select.NULL and not account)) and self._service() is service

    @staticmethod
    async def _verify_scope(service, scope: str | None) -> None:
        if scope is None or await service.storage_box_review_scope() != scope:
            raise ValueError(tr("The Storage Box project connection changed. Refresh the inventory and review again."))

    def action_refresh(self, *, receipt: dict | None = None) -> None:
        self._epoch += 1
        self._scope, self._boxes, self._box, self._snapshots, self._subaccounts = None, [], None, [], []
        self._receipt = receipt
        self._render_inventory()
        service = self._service()
        if service is None:
            self._set_status(tr("Hetzner project unavailable. Check Settings → Hetzner."), error=True)
            return
        self._set_status(tr("Loading Storage Boxes…"), receipt=receipt)
        self.run_worker(self._load(service, self._account, self._epoch, receipt), group="storage box reads", exclusive=True)

    async def _load(self, service, account: str, epoch: int, receipt: dict | None) -> None:
        try:
            scope = await service.storage_box_review_scope()
            boxes = await service.list_storage_boxes()
            await self._verify_scope(service, scope)
        except Exception as exc:  # screen API boundary
            if self._current(service, account, epoch):
                self._set_status(str(exc), error=True, receipt=receipt)
            return
        if self._current(service, account, epoch):
            self._boxes, self._scope = boxes, scope
            self._render_inventory()
            text = (trn("{count} Storage Box.", "{count} Storage Boxes.", count=len(boxes))
                    if boxes else tr("No Storage Boxes in this project."))
            self._set_status(text, receipt=receipt)

    def action_inspect(self) -> None:
        box, service = self._selection(), self._service()
        if box is None or service is None or self._busy:
            return
        self._epoch += 1
        self._box, self._snapshots, self._subaccounts = None, [], []
        self._render_details()
        self._sync_buttons()
        self._set_status(tr("Loading usage, snapshots and subaccounts…"), receipt=self._receipt)
        self.run_worker(self._inspect(service, self._account, self._epoch, box["id"], self._scope), group="storage box reads", exclusive=True)

    async def _inspect(self, service, account: str, epoch: int, box_id: int, scope: str) -> None:
        try:
            await self._verify_scope(service, scope)
            box, snapshots, subaccounts = await asyncio.gather(
                service.get_storage_box(box_id), service.list_storage_box_snapshots(box_id), service.list_storage_box_subaccounts(box_id),
            )
            await self._verify_scope(service, scope)
        except Exception as exc:  # screen API boundary
            if self._current(service, account, epoch):
                self._set_status(str(exc), error=True, receipt=self._receipt)
            return
        if self._current(service, account, epoch):
            self._box, self._snapshots, self._subaccounts = box, snapshots, subaccounts
            self._render_details()
            self._sync_buttons()
            self._set_status("", receipt=self._receipt)

    def _render_inventory(self) -> None:
        table = self.query_one("#storage_boxes_table", DataTable)
        cursor = table.cursor_row
        table.clear()
        for box in self._boxes:
            usage = f"{capacity_label(box['used_bytes'])} / {capacity_label(box['capacity_bytes'])}"
            table.add_row(cell(redact_box(self.app, box["id"], identifier=True)), cell(redact_box(self.app, box["name"])),
                          cell(usage), cell(box["status"] or tr("Unknown")))
        if self._boxes:
            table.move_cursor(row=min(cursor, len(self._boxes) - 1), animate=False)
        self._render_details()
        self._sync_buttons()

    def _render_details(self) -> None:
        details = self.query_one("#storage_boxes_detail", Static)
        if self._box is None:
            details.update(tr("Inspect a Storage Box to see usage and access."))
            return
        details.update(literal(self._redact_box_details(self._box)))

    def _redact_box_details(self, box: dict) -> str:
        project_name = redact_box(self.app, box["name"])
        protection = {
            True: tr("Deletion protection On"), False: tr("Deletion protection Off"),
            None: tr("Deletion protection Unknown"),
        }[box["delete_protected"]]
        unknown = tr("Unknown")
        lines = [f"{project_name} · {box['status'] or unknown}",
                 tr("ID {identifier} · {type} · {location}", identifier=redact_box(self.app, box["id"], identifier=True),
                    type=box["type"] or unknown, location=box["location"] or unknown),
                 tr("Used {used} of {capacity}", used=capacity_label(box["used_bytes"]),
                    capacity=capacity_label(box["capacity_bytes"])),
                 tr("Data {data} · Snapshots {snapshots}", data=capacity_label(box["data_bytes"]),
                    snapshots=capacity_label(box["snapshot_bytes"])),
                 protection, tr("Server {server}", server=redact_box(self.app, box["server"])),
                 tr("Username {username}", username=redact_box(self.app, box["username"])),
                 *access_descriptions(box["access_settings"]),
                 tr("Automatic snapshots {schedule}", schedule=schedule_description(box["snapshot_plan"]))]
        lines.append(trn("Snapshots ({count})", "Snapshots ({count})", count=len(self._snapshots)))
        for row in self._snapshots:
            lines.append(f"  {snapshot_label(self.app, row)} · {capacity_label(row['size_bytes'])}")
        lines.append(trn("Subaccounts ({count})", "Subaccounts ({count})", count=len(self._subaccounts)))
        separator = trc("between items of a list", ", ")
        for row in self._subaccounts:
            lines.append(f"  {redact_box(self.app, row['name'])} · {redact_box(self.app, row['id'], identifier=True)}")
            lines.append(f"    {redact_box(self.app, row['username'])} · {redact_box(self.app, row['home_directory'])}")
            lines.append(f"    {separator.join(access_descriptions(row['access_settings']))}")
        return "\n".join(lines)

    def _sync_buttons(self) -> None:
        allowed = self._service() is not None and not self._busy
        selected = self._selection()
        inspected = allowed and selected is not None and self._box is not None and self._box["id"] == selected["id"]
        active = inspected and self._box["status"] == "active"
        for key, enabled in (("inspect", allowed and selected is not None), ("create", allowed and self._scope is not None),
                             ("actions", active), ("snapshots", active), ("subaccounts", active), ("pending", allowed)):
            self.query_one(f"#btn_boxes_{key}", Button).disabled = not enabled

    def _set_status(self, text: str, *, error: bool = False, receipt: dict | None = None) -> None:
        self._status, self._error, self._receipt = text, error, receipt
        self._redraw_status()

    def _redraw_status(self) -> None:
        receipt = self._receipt
        text = tr("Storage Box request failed in the selected project.") if self._error and self.app.demo_mode else self._status
        if receipt is not None:
            status = (tr("Acknowledged locally. The provider outcome remains unknown.") if receipt.get("operator_disposition")
                      else _STATUS.get(receipt["status"], tr("Check this receipt.")))
            text = f"{status} {text}".strip()
            identifier_lines = (
                ("box_id", lambda identifier: tr("Box ID {identifier}.", identifier=identifier)),
                ("action_id", lambda identifier: tr("Action ID {id}.", id=identifier)),
                ("resource_id", lambda identifier: tr("Resource ID {identifier}.", identifier=identifier)),
                ("marker", lambda identifier: tr("Reference {identifier}.", identifier=identifier)),
            )
            for key, line in identifier_lines:
                if receipt.get(key) is not None:
                    text += f" {line(redact_box(self.app, receipt[key], identifier=True))}"
            match_lines = (
                ("observed_box", lambda name, identifier: tr(
                    "Current inventory match {name} (ID {identifier}).", name=name, identifier=identifier)),
                ("observed_resource", lambda name, identifier: tr(
                    "Current child inventory match {name} (ID {identifier}).", name=name, identifier=identifier)),
            )
            for key, line in match_lines:
                if (candidate := receipt.get(key)) is not None:
                    name = redact_box(self.app, candidate["name"])
                    identity = redact_box(self.app, candidate["id"], identifier=True)
                    text += f" {line(name, identity)}"
            if receipt.get("observed_result") == "expected_state" and receipt.get("accepted") is not True:
                unconfirmed = tr("Hetzner shows the requested state. The original submission is unconfirmed.")
                text += f" {unconfirmed}"
        self.query_one("#storage_boxes_status", Static).update(literal(single_line_text(text)))

    def refresh_after_demo_toggle(self) -> None:
        show_account_labels(self.query_one(AccountPicker))
        self._render_inventory()
        self._redraw_status()

    def _open_review(self, area: str) -> None:
        service, selected = self._service(), self._selection()
        box = None if area == "create" else self._box
        if service is None or self._scope is None or self._busy:
            return
        if area != "create" and (box is None or selected is None or box["id"] != selected["id"] or box["status"] != "active"):
            return
        self._busy = True
        self._sync_buttons()
        self.run_worker(self._review(service, self._account, self._epoch, self._scope, area, box), group="storage box actions")

    def _finish(self) -> None:
        self._busy = False
        if self.is_attached and not self.is_being_dismantled():
            self._sync_buttons()

    async def _review(self, service, account: str, epoch: int, scope: str, area: str, box: dict | None) -> None:
        def current() -> bool:
            return self._current(service, account, epoch)

        secret = None
        try:
            choice = await self._choose_change(area, box, current)
            if choice is None or not current():
                return
            operation, args, subaccount = choice
            if operation not in _DIRECT:
                types = await self._load_types(service, operation, box, scope)
                if not current():
                    return
                args = await self.app.push_screen_wait(BoxActionForm(operation, args, box, subaccount, types))
                if args is None or not current():
                    return
            self._set_status(tr("Checking Storage Box details…"))
            await self._verify_scope(service, scope)
            preview = await service.prepare_storage_box_action(operation, **args)
            await self._verify_scope(service, scope)
            if not current():
                return
            approved = await self.app.push_screen_wait(BoxReviewDialog(account, preview))
            if not current():
                return
            if not approved:
                self._set_status(tr("Storage Box review cancelled."))
                return
            if preview["requires_password"]:
                secret = await self.app.push_screen_wait(BoxPasswordDialog(operation))
                if not current():
                    return
                if secret is None:
                    self._set_status(tr("Storage Box review cancelled."))
                    return
            self._set_status(tr("Submitting the Storage Box operation…"))
            await self._verify_scope(service, scope)
            if not current():
                return
            result = await service.apply_storage_box_action(operation, expected=preview, password=secret, **args)
            secret = None
            if current():
                self.action_refresh(receipt=result)
        except Exception as exc:  # screen API boundary
            if current():
                # Provider exceptions at the secret boundary stay outside the display.
                error = tr("Storage Box request failed. Check Pending operations.") if secret is not None else str(exc)
                self._set_status(error, error=True)
        finally:
            secret = None
            self._finish()

    async def _load_types(self, service, operation: str, box: dict | None, scope: str) -> list[dict]:
        if operation not in {"create", "resize"}:
            return []
        self._set_status(tr("Loading Storage Box types and pricing…"))
        await self._verify_scope(service, scope)
        types = await service.list_storage_box_types()
        if box is not None:
            types = [row for row in types if row["id"] != box["type_id"]]
        if not types:
            raise ValueError(tr("No eligible Storage Box types are available in this project."))
        return types

    async def _choose_change(self, area: str, box: dict | None, current) -> tuple[str, dict, dict | None] | None:
        if area == "create":
            return "create", {}, None
        base = {"box_id": box["id"]}
        if area == "actions":
            operations = tuple(op for op in _BOX_ACTIONS if op != "delete" or box["delete_protected"] is False)
            action = await self.app.push_screen_wait(BoxChoiceDialog(tr("Storage Box actions"), lambda: [(BOX_LABELS[op], op) for op in operations]))
            if action == "protect":
                base["delete"] = box["delete_protected"] is not True
            return (action, base, None) if action is not None else None
        return await self._choose_child(area, base, current)

    async def _choose_child(self, area: str, base: dict, current) -> tuple[str, dict, dict | None] | None:
        snapshots = area == "snapshots"
        rows = self._snapshots if snapshots else self._subaccounts
        first = ("snapshot_create", "snapshot_schedule") if snapshots else ("subaccount_create",)

        def options() -> list[tuple[str, str | int]]:
            items: list[tuple[str, str | int]] = [(BOX_LABELS[operation], operation) for operation in first]
            for row in rows:
                label = (snapshot_label(self.app, row) if snapshots else
                         f"{redact_box(self.app, row['name'])} · {redact_box(self.app, row['id'], identifier=True)}")
                items.append((label, row["id"]))
            return items

        chosen = await self.app.push_screen_wait(BoxChoiceDialog(tr("Snapshots") if snapshots else tr("Subaccounts"), options))
        if chosen is None or not current():
            return None
        if isinstance(chosen, str):
            return chosen, base, None
        child = next(row for row in rows if row["id"] == chosen)
        operations = ("snapshot_delete", "snapshot_rollback") if snapshots else _SUBACCOUNT_ACTIONS
        label = tr("Snapshot actions") if snapshots else tr("Subaccount actions")
        action = await self.app.push_screen_wait(BoxChoiceDialog(label, lambda: [(BOX_LABELS[op], op) for op in operations]))
        args = {**base, "snapshot_id" if snapshots else "subaccount_id": child["id"]}
        return (action, args, child if not snapshots else None) if action is not None else None

    def action_pending(self) -> None:
        service = self._service()
        if service is None or self._busy:
            return
        self._busy = True
        self._sync_buttons()
        self.run_worker(self._check_pending(service, self._account, self._epoch), group="storage box actions")

    async def _check_pending(self, service, account: str, epoch: int) -> None:
        try:
            self._set_status(tr("Loading pending Storage Box operations…"))
            scope = await service.storage_box_review_scope()
            receipts = await service.list_pending_storage_box_actions()
            await self._verify_scope(service, scope)
            if not self._current(service, account, epoch):
                return
            if not receipts:
                self._set_status(tr("No pending Storage Box operations in this project."))
                return
            choice = await self.app.push_screen_wait(BoxChoiceDialog(
                tr("Pending Storage Box operations"), lambda: self._receipt_choices(receipts),
            ))
            if choice is None or not self._current(service, account, epoch):
                return
            acknowledge = choice < 0
            index = -choice - 1 if acknowledge else choice
            receipt = receipts[index]
            self._set_status(tr("Checking Storage Box action status…"))
            await self._verify_scope(service, scope)
            if not self._current(service, account, epoch):
                return
            if acknowledge:
                result = await self._acknowledge_receipt(service, scope, account, epoch, receipt)
            else:
                result = await service.get_storage_box_action_status(
                    receipt["operation"], receipt["target"], marker=receipt["marker"],
                )
            await self._verify_scope(service, scope)
            if result is not None and self._current(service, account, epoch):
                self.action_refresh(receipt=result)
        except Exception as exc:  # screen API boundary
            if self._current(service, account, epoch):
                self._set_status(str(exc), error=True)
        finally:
            self._finish()

    def _receipt_choices(self, receipts: list[dict]) -> list[tuple[str, int]]:
        options = []
        for index, receipt in enumerate(receipts):
            label = f"{BOX_LABELS[receipt['operation']]} · {redact_box(self.app, receipt['target'])}"
            options.append((label, index))
            if not self.app.demo_mode and receipt["status"] in {"unknown", "pending"}:
                options.append((tr("Acknowledge · {operation}", operation=label), -index - 1))
        return options

    async def _acknowledge_receipt(self, service: Any, scope: str, account: str, epoch: int, receipt: dict) -> dict | None:
        if self.app.demo_mode:
            return None
        review = await service.prepare_storage_box_acknowledgement(receipt["operation"], receipt["target"], receipt["marker"])
        await self._verify_scope(service, scope)
        if not self._current(service, account, epoch) or self.app.demo_mode:
            return None
        confirmed = await self.app.push_screen_wait(HetznerReceiptAcknowledgement(review))
        await self._verify_scope(service, scope)
        if not confirmed or not self._current(service, account, epoch) or self.app.demo_mode:
            return None
        return await service.acknowledge_storage_box_action(review, review["confirmation_target"], surface="tui")
