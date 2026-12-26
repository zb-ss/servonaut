"""Inspect and change Hetzner block volumes within a selected project."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any, TYPE_CHECKING
from weakref import WeakKeyDictionary

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import Button, DataTable, Footer, Static

from servonaut.i18n import tr, trc, trn
from servonaut.screens._compact_actions import sync_compact_buttons
from servonaut.screens._hetzner_image_write import redact_resource
from servonaut.screens._hetzner_receipt_acknowledgement import HetznerReceiptAcknowledgement
from servonaut.screens._provider_accounts import (
    UnknownAccountError, account_service, provider_accounts, registry_for, show_account_labels,
)
from servonaut.screens.hetzner_volume_dialogs import (
    HetznerVolumeActions, HetznerVolumeConfirmation, HetznerVolumeForm,
    HetznerVolumePending, attachment_text, volume_action_reason, volume_identity, volume_operation_label,
)
from servonaut.utils.markup import cell, literal
from servonaut.widgets.account_picker import AccountPicker
from servonaut.widgets.action_button import ActionButton, ActionRow
from servonaut.widgets.busy_indicator import BusyIndicator
from servonaut.widgets.redrawn_table import RedrawnTable
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen

if TYPE_CHECKING:
    from textual.app import App
    from servonaut.services.hetzner_service import HetznerService


_PENDING = {"pending", "unknown"}
_UNAVAILABLE = tr("The selected Hetzner project is unavailable. Check Settings → Hetzner.")
_TARGET_BUSY = tr("A related volume operation is unresolved. Check its status before making another change.")


@dataclass(frozen=True)
class _Project:
    account: str
    service: HetznerService
    revision: int


@dataclass
class _VolumeSession:
    submitting: set[tuple[str, str]] = field(default_factory=set)
    receipts: dict[tuple[str, int, str], tuple[HetznerService, dict]] = field(default_factory=dict)


_SESSIONS: WeakKeyDictionary[App, _VolumeSession] = WeakKeyDictionary()


def _target_key(operation: str, target: str) -> str:
    return f"name:{target.casefold()}" if operation == "create" else f"id:{target}"


class HetznerVolumesScreen(WorkspaceScreen):
    """List volumes, review allocations and assignments, and recover interrupted writes."""

    AUTO_FOCUS = "#hetzner_volumes_table"
    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 56
    CONTENT_NARROW_WIDTH = 94
    VERTICAL_BREAKPOINTS = [(0, "-short"), (32, "-tall")]
    BINDINGS = [
        Binding("escape", "back", tr("Back")), Binding("f5", "refresh", tr("Refresh")),
        Binding("c", "create", trc("short button label", "New")), Binding("m", "manage", tr("Actions")),
    ]

    def __init__(self, account: str | None = None) -> None:
        super().__init__()
        self._account = account or ""
        self._initial_account = self._account
        self._revision = 0
        self._detail_request = 0
        self._volumes: list[dict] = []
        self._pending: list[dict] = []
        self._inventory_status = ""
        self._pending_error: str | None = None
        self._error: tuple[str, str] | None = None
        self._detail: dict | None = None
        self._detail_status = tr("Select a volume to inspect.")
        self._result: dict | None = None
        self._loading = False
        self._working = False

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls(tr("Hetzner volumes"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            with Vertical(id="hetzner_volumes_workspace", classes="workspace-content provider-inspect provider-inspect-rows"):
                yield Static(tr("Hetzner volumes"), classes="screen-title")
                yield AccountPicker(
                    provider_accounts(self.app, "hetzner"), value=self._account or None,
                    label=tr("Project"), id="hetzner_volumes_project", always_show=True,
                )
                yield ActionRow(
                    ActionButton(tr("Refresh"), "f5", id="btn_hetzner_volumes_refresh"),
                    ActionButton(tr("New volume"), "c", short=trc("short button label", "New"), role="primary", id="btn_hetzner_volumes_create"),
                    ActionButton(tr("Inspect"), "enter", id="btn_hetzner_volumes_inspect"),
                    ActionButton(tr("Actions"), "m", id="btn_hetzner_volumes_manage"),
                    ActionButton(tr("Pending operations"), short=trc("short button label", "Pending"), id="btn_hetzner_volumes_pending"),
                    ActionButton(tr("Back"), "esc", id="btn_hetzner_volumes_back"),
                    id="hetzner_volumes_actions", classes="provider-inspect-copy",
                )
                yield BusyIndicator(id="hetzner_volumes_busy")
                yield Static("", id="hetzner_volumes_status", classes="provider-inspect-copy")
                yield Static("", id="hetzner_volumes_result", classes="provider-inspect-copy")
                with Horizontal(id="hetzner_volumes_body", classes="provider-inspect-body"):
                    table = RedrawnTable(id="hetzner_volumes_table", classes="provider-inspect-list", zebra_stripes=True, cursor_type="row")
                    table.border_title = tr("Volume inventory")
                    yield table
                    panel = VerticalScroll(Static(id="hetzner_volumes_detail", classes="provider-inspect-copy"), id="hetzner_volumes_detail_panel", classes="provider-inspect-panel")
                    panel.border_title = tr("Volume details")
                    yield panel
        yield Footer()

    def on_mount(self) -> None:
        if not self._can_draw():
            return
        table = self.query_one("#hetzner_volumes_table", DataTable)
        table.add_column(tr("ID"))
        table.add_column(tr("Name"), width=18)
        table.add_columns("GB", tr("Location"))  # not-ui: GB is a unit
        picker = self.query_one(AccountPicker)
        self._account = self._initial_account or picker.account
        show_account_labels(picker)
        sync_compact_buttons(self)
        self.action_refresh()

    def sync_workspace_controls(self) -> None:
        super().sync_workspace_controls()
        sync_compact_buttons(self)

    def _can_draw(self) -> bool:
        return self.is_attached and not self.is_being_dismantled() and bool(self.query(AccountPicker))

    def _project(self) -> _Project | None:
        if self._account and registry_for(self.app, "hetzner") is None:
            return None
        try:
            service = account_service(self.app, "hetzner", self._account)
        except UnknownAccountError:
            return None
        return _Project(self._account, service, self._revision) if service is not None else None

    def _current(self, project: _Project) -> bool:
        current = self._project() if self._can_draw() else None
        return (current is not None and current.service is project.service and current.revision == project.revision
                and current.account == project.account == self.query_one(AccountPicker).account)

    def _session(self) -> _VolumeSession:
        return _SESSIONS.setdefault(self.app, _VolumeSession())

    def _receipts(self, project: _Project) -> list[dict]:
        saved = {row["marker"]: row for row in self._pending}
        local = {
            marker: row for (account, _, marker), (service, row) in self._session().receipts.items()
            if account == project.account and service is project.service
        }
        return list((saved | local).values())

    def _blocked(self, project: _Project, operation: str, target: str) -> bool:
        key = _target_key(operation, target)
        if (project.account, key) in self._session().submitting:
            return True
        for receipt in self._receipts(project):
            if key == _target_key(receipt["operation"], str(receipt["target"])):
                return True
            if operation != "create" and receipt.get("volume_id") is not None and str(receipt["volume_id"]) == target:
                if _failed_create_needs_cleanup(receipt):
                    continue
                return True
        return False

    def action_refresh(self) -> None:
        if not self._working:
            self._refresh(self._selected_id())

    def _refresh(self, preferred: int | None, *, result: dict | None = None) -> None:
        self._revision += 1
        self._detail_request += 1
        self._volumes, self._pending = [], []
        self._detail, self._result = None, result
        self._detail_status, self._inventory_status = tr("Select a volume to inspect."), ""
        self._error, self._pending_error = None, None
        self._render_table()
        project = self._project()
        self._loading = project is not None
        if project is None:
            self._inventory_status = _UNAVAILABLE
            self.query_one("#hetzner_volumes_busy", BusyIndicator).stop()
        else:
            self.query_one("#hetzner_volumes_busy", BusyIndicator).start(tr("Loading volumes…"))
            self.run_worker(self._load(project, preferred), group="hetzner_volumes_inventory", exclusive=True)
        self._redraw()

    async def _load(self, project: _Project, preferred: int | None) -> None:
        volumes, pending = await asyncio.gather(
            project.service.list_volumes(), project.service.list_pending_volume_actions(), return_exceptions=True,
        )
        if not self._current(project):
            return
        self._loading = False
        self.query_one("#hetzner_volumes_busy", BusyIndicator).stop()
        if isinstance(volumes, Exception):
            self._error = tr("Could not load volumes."), str(volumes)
        else:
            self._volumes = volumes
            self._inventory_status = (trn("{count} volume.", "{count} volumes.", count=len(volumes))
                                      if volumes else tr("No volumes in this project."))
        if isinstance(pending, Exception):
            self._pending_error = str(pending)
        else:
            self._pending = pending
        self._render_table(preferred)
        self._redraw()

    def _selected_id(self) -> int | None:
        index = self.query_one("#hetzner_volumes_table", DataTable).cursor_row
        return self._volumes[index]["id"] if 0 <= index < len(self._volumes) else None

    def _render_table(self, selected: int | None = None) -> None:
        table = self.query_one("#hetzner_volumes_table", DataTable)
        table.clear()
        for index, volume in enumerate(self._volumes):
            table.add_row(
                cell(redact_resource(self.app, volume["id"], identifier=True)),
                cell(redact_resource(self.app, volume["name"])),
                cell(volume.get("size", "")), cell(volume.get("location", "")),
            )
            if volume["id"] == selected:
                table.move_cursor(row=index)

    def refresh_after_demo_toggle(self) -> None:
        if not self._can_draw():
            return
        show_account_labels(self.query_one(AccountPicker))
        self._render_table(self._selected_id())
        self._redraw()

    def _redraw(self) -> None:
        status = self._inventory_status
        if self._error:
            message, error = self._error
            status = message if getattr(self.app, "demo_mode", False) else f"{message} {error}"
        if self._pending_error:
            unloaded = tr("Pending volume operations could not be loaded.")
            status += f" {unloaded}"
            if not getattr(self.app, "demo_mode", False):
                status += f" {self._pending_error}"
        self.query_one("#hetzner_volumes_status", Static).update(literal(status.strip()))
        self.query_one("#hetzner_volumes_result", Static).update(literal(self._result_text()))
        self.query_one("#hetzner_volumes_detail", Static).update(literal(self._detail_text()))
        self._sync_buttons()

    def _detail_text(self) -> str:
        volume = self._detail
        if volume is None:
            return self._detail_status
        protected = volume.get("delete_protected")
        if protected is True:
            protection = tr("Deletion protection · On")
        elif protected is False:
            protection = tr("Deletion protection · Off")
        else:
            protection = tr("Deletion protection · Unknown")
        device = redact_resource(self.app, volume.get("linux_device"))
        return "\n".join([
            volume_identity(self.app, volume),
            tr("Billed allocation · {size} GB", size=_value(volume.get("size"))),
            tr("Location · {location}", location=_value(volume.get("location"))),
            tr("State · {state}", state=_value(volume.get("status"))),
            tr("Attachment · {attachment}", attachment=attachment_text(self.app, volume)),
            protection,
            tr("Linux device · {device}", device=device),
            tr("Provider format · {format}", format=_value(volume.get("format"))),
        ])

    def _result_text(self) -> str:
        if self._result is None:
            return ""
        receipt = self._result
        statuses = {
            "success": trc("volume operation result", "completed"), "failed": trc("volume operation result", "failed"),
            "pending": trc("volume operation result", "pending"),
            "unknown": trc("volume operation result", "outcome unknown"),
            "observed_absent": trc("volume operation result", "absent from the project"),
            "not_sent": trc("volume operation result", "request not sent"),
            "observed_state": trc("volume operation result", "requested state verified"),
        }
        status = statuses["unknown"] if receipt.get("operator_disposition") else statuses[receipt["status"]]
        text = [f"{volume_operation_label(receipt)} · {status}"]
        identifier_fields = (
            ("volume_id", lambda identifier: tr("Volume ID {identifier}", identifier=identifier)),
            ("action_id", lambda identifier: tr("Action ID {id}", id=identifier)),
            ("marker", lambda identifier: tr("Recovery reference {reference}", reference=identifier)),
        )
        for field, line in identifier_fields:
            if value := receipt.get(field):
                text.append(line(redact_resource(self.app, value, identifier=True)))
        if volume := receipt.get("volume"):
            size = volume.get("size", trc("volume size", "Unknown"))
            observed_size = tr("Observed {size} GB", size=size)
            text.append(f"{observed_size} · {attachment_text(self.app, volume)}")
        if observed := receipt.get("observed_volume"):
            text.append(tr("Observed candidate {volume}. Creation is unconfirmed", volume=volume_identity(self.app, observed)))
        if receipt.get("observed_result") == "expected_state" and receipt.get("accepted") is not True:
            text.append(tr("Hetzner shows the requested state. The original submission is unconfirmed"))
        if receipt.get("operator_disposition"):
            text.append(tr("Acknowledged locally. The provider outcome remains unknown"))
        elif receipt["status"] in _PENDING:
            text.append(tr("Check status before retrying"))
        if receipt.get("error") and not getattr(self.app, "demo_mode", False):
            text.append(str(receipt["error"]))
        return " · ".join(text)

    def _sync_buttons(self) -> None:
        project = self._project()
        selected = self._selected_id()
        ready = project is not None and not self._working and not self._loading
        blocked = project is not None and selected is not None and self._blocked(project, "attach", str(selected))
        self.query_one(AccountPicker).disabled = self._working
        for selector, enabled in (
            ("#btn_hetzner_volumes_refresh", not self._working),
            ("#btn_hetzner_volumes_create", ready),
            ("#btn_hetzner_volumes_inspect", ready and selected is not None),
            ("#btn_hetzner_volumes_manage", ready and selected is not None and not blocked),
            ("#btn_hetzner_volumes_pending", ready and bool(project and self._receipts(project))),
        ):
            self.query_one(selector, Button).disabled = not enabled
        self.query_one("#btn_hetzner_volumes_manage", Button).tooltip = _TARGET_BUSY if blocked else None

    def on_account_picker_changed(self, event: AccountPicker.Changed) -> None:
        if event.account == event.picker.account:
            self._account = event.account
            self._refresh(None)

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if self._detail is not None and self._detail["id"] != self._selected_id():
            self._detail = None
            self._detail_status = tr("Select a volume to inspect.")
        self._redraw()

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        event.stop()
        self.action_inspect()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        handler = {
            "btn_hetzner_volumes_refresh": self.action_refresh,
            "btn_hetzner_volumes_create": self.action_create,
            "btn_hetzner_volumes_inspect": self.action_inspect,
            "btn_hetzner_volumes_manage": self.action_manage,
            "btn_hetzner_volumes_pending": self.action_pending,
            "btn_hetzner_volumes_back": self.action_back,
        }.get(event.button.id)
        if handler:
            handler()

    def action_back(self) -> None:
        if not self._working:
            self.dismiss()

    def action_inspect(self) -> None:
        project, identifier = self._project(), self._selected_id()
        if project is None or identifier is None or not self._current(project) or self._working:
            return
        self._detail_request += 1
        self._detail, self._detail_status = None, tr("Loading volume details…")
        self._redraw()
        self.run_worker(self._inspect(project, identifier, self._detail_request), group="hetzner_volume_detail", exclusive=True)

    async def _inspect(self, project: _Project, identifier: int, request: int) -> None:
        try:
            volume = await project.service.get_volume(identifier)
        except Exception:
            volume, status = None, tr("Could not load volume details.")
        else:
            status = "" if volume["id"] == identifier else tr("Hetzner returned a different volume. Refresh and select it again.")
            if status:
                volume = None
        if self._current(project) and request == self._detail_request and identifier == self._selected_id():
            self._detail, self._detail_status = volume, status
            self._redraw()

    def _start(self, work: Callable[..., Awaitable[None]], *args: Any) -> None:
        project = self._project()
        if self._working or self._loading or project is None or not self._current(project):
            return
        self._working = True
        self._error = None
        self._redraw()
        self.run_worker(work(project, *args), group="hetzner_volume_write")

    def action_create(self) -> None:
        self._start(self._manage, None)

    def action_manage(self) -> None:
        project, identifier = self._project(), self._selected_id()
        if project is not None and identifier is not None and not self._blocked(project, "attach", str(identifier)):
            self._start(self._manage, identifier)

    def action_pending(self) -> None:
        self._start(self._check_pending)

    async def _manage(self, project: _Project, identifier: int | None) -> None:
        result = None
        try:
            edit = await self._collect(project, identifier)
            if edit is None or not self._current(project):
                return
            operation, fields, arguments = edit
            target = str(identifier) if identifier is not None else arguments["name"]
            if self._blocked(project, operation, target):
                self._error = _TARGET_BUSY, ""
                return
            preview = await self._prepare(project, operation, arguments)
            if preview is None or not self._current(project):
                return
            if preview["operation"] != operation or str(preview["target"]) != target or not preview.get("marker"):
                raise ValueError(tr("The reviewed operation did not match the selected volume target."))
            confirmed = await self.app.push_screen_wait(HetznerVolumeConfirmation(project.account, fields, preview))
            if confirmed and self._current(project) and not self._blocked(project, operation, target):
                result = await self._submit(project, operation, target, arguments, preview)
        except Exception as exc:
            if self._current(project):
                self._error = tr("Could not complete the volume operation."), str(exc)
        finally:
            self._finish(project, identifier, result)

    async def _collect(self, project: _Project, identifier: int | None) -> tuple[str, str, dict] | None:
        volume = None
        locations = []
        args: dict[str, Any] = {}
        busy = self.query_one("#hetzner_volumes_busy", BusyIndicator)
        busy.start(tr("Loading project locations…") if identifier is None else tr("Loading reviewed volume…"))
        try:
            if identifier is None:
                fields = "create"
                locations = await project.service.list_locations()
            else:
                volume = await project.service.get_volume(identifier)
                args["volume_id"] = identifier
        finally:
            busy.stop()
        if not self._current(project):
            return None
        if volume is not None:
            if volume["id"] != identifier:
                raise ValueError(tr("Hetzner returned a different volume. Refresh and select it again."))
            fields = await self.app.push_screen_wait(HetznerVolumeActions(project.account, volume))
            if fields is None or not self._current(project) or volume_action_reason(volume, fields):
                return None
        if fields in {"create", "grow", "rename", "attach"}:
            values = await self.app.push_screen_wait(HetznerVolumeForm(project.account, fields, volume, locations))
            if values is None or not self._current(project):
                return None
            args = {**args, **values}
        if fields in {"protect", "unprotect"}:
            args["delete"] = fields == "protect"
            return "protect", fields, args
        return fields, fields, args

    async def _prepare(self, project: _Project, operation: str, arguments: dict) -> dict | None:
        busy = self.query_one("#hetzner_volumes_busy", BusyIndicator)
        busy.start(tr("Preparing volume review…"))
        try:
            if operation == "attach":
                identifier = arguments.pop("server")
                server = await project.service.get_volume_server(identifier)
                if not self._current(project):
                    return None
                arguments["server_id"] = server["id"]
            return await project.service.prepare_volume_action(operation, **arguments)
        finally:
            busy.stop()

    async def _submit(self, project: _Project, operation: str, target: str, arguments: dict, preview: dict) -> dict:
        busy = self.query_one("#hetzner_volumes_busy", BusyIndicator)
        busy.start(tr("Submitting the reviewed volume operation…"))
        session = self._session()
        key = project.account, _target_key(operation, target)
        session.submitting.add(key)

        async def apply() -> dict:
            try:
                result = await project.service.apply_volume_action(operation, expected=preview, **arguments)
                _remember(session, project, result)
                return result
            finally:
                session.submitting.discard(key)

        task = asyncio.create_task(apply())
        task.add_done_callback(_observe_submission)
        try:
            return await asyncio.shield(task)
        finally:
            busy.stop()

    async def _check_pending(self, project: _Project) -> None:
        identifier = self._selected_id()
        result = None
        try:
            receipts = self._receipts(project)
            if not receipts:
                return
            receipt = await self.app.push_screen_wait(HetznerVolumePending(project.account, receipts))
            if receipt is None or not self._current(project):
                return
            indicator = self.query_one("#hetzner_volumes_busy", BusyIndicator)
            indicator.start(tr("Checking volume action status…"))
            try:
                if receipt.get("review_acknowledgement"):
                    result = await self._acknowledge_receipt(project, receipt)
                else:
                    result = await project.service.get_volume_action_status(
                        receipt["operation"], receipt["target"], marker=receipt["marker"],
                    )
            finally:
                indicator.stop()
            if result is not None:
                _remember(self._session(), project, result)
        except Exception as exc:
            if self._current(project):
                self._error = tr("Could not check volume status."), str(exc)
        finally:
            self._finish(project, identifier, result)

    async def _acknowledge_receipt(self, project: _Project, receipt: dict) -> dict | None:
        if self.app.demo_mode:
            return None
        service = project.service
        review = await service.prepare_volume_acknowledgement(receipt["operation"], receipt["target"], receipt["marker"])
        if not self._current(project) or self.app.demo_mode:
            return None
        confirmed = await self.app.push_screen_wait(HetznerReceiptAcknowledgement(review))
        if not confirmed or not self._current(project) or self.app.demo_mode:
            return None
        return await service.acknowledge_volume_action(review, review["confirmation_target"], surface="tui")

    def _finish(self, project: _Project, preferred: int | None, result: dict | None) -> None:
        self._working = False
        if self._current(project) and result is not None:
            self._refresh(result.get("volume_id") or preferred, result=result)
        elif self._can_draw():
            self._redraw()


def _remember(session: _VolumeSession, project: _Project, result: dict) -> None:
    key = project.account, id(project.service), result["marker"]
    if not result.get("operator_disposition") and (result["status"] in _PENDING or _failed_create_needs_cleanup(result)):
        session.receipts[key] = project.service, result
    else:
        session.receipts.pop(key, None)


def _failed_create_needs_cleanup(receipt: dict) -> bool:
    return (receipt["operation"] == "create" and receipt["status"] == "failed"
            and receipt.get("action_status") == "error" and receipt.get("requires_reconciliation") is True)


def _value(value: object) -> str:
    return tr("Unknown") if value is None or value == "" else str(value)


def _observe_submission(task: asyncio.Task[dict]) -> None:
    if not task.cancelled():
        task.exception()
