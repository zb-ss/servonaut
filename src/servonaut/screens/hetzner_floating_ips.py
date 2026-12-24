"""List, review and reconcile Floating IPs in one Hetzner project."""

from __future__ import annotations

import asyncio
import logging
from typing import TYPE_CHECKING

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import Button, DataTable, Footer, Select, Static

from servonaut.config.accounts import HETZNER
from servonaut.i18n import tr, trc
from servonaut.screens._compact_actions import sync_compact_buttons
from servonaut.screens._hetzner_floating_ip_dialogs import (
    GUEST_SETUP,
    OPERATIONS,
    FloatingIPChoices,
    FloatingIPForm,
    FloatingIPPending,
    FloatingIPReview,
    address_lines,
    family_label,
    project_line,
    server_label,
    shown,
)
from servonaut.screens._provider_accounts import (
    UnknownAccountError,
    account_service,
    provider_accounts,
    registry_for,
    show_account_labels,
)
from servonaut.screens._hetzner_receipt_acknowledgement import HetznerReceiptAcknowledgement
from servonaut.services.hetzner_floating_ips import FloatingIPReviewChanged
from servonaut.utils.markup import cell, literal, single_line_text
from servonaut.widgets.account_picker import AccountPicker
from servonaut.widgets.action_button import ActionButton, ActionRow
from servonaut.widgets.redrawn_table import RedrawnTable
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen

if TYPE_CHECKING:
    from servonaut.app import ServonautApp
    from servonaut.services.hetzner_service import HetznerService


logger = logging.getLogger(__name__)
_TITLE = tr("Hetzner Floating IPs")
_STATUS = {
    "pending": tr("Provider action pending"),
    "unknown": tr("Outcome unknown"),
    "partial": tr("Partially completed"),
    "failed": tr("Provider action failed"),
    "success": tr("Verified"),
    "reconciled": tr("Current state verified"),
}
_PENDING = {"pending", "unknown", "partial"}


class HetznerFloatingIPsScreen(WorkspaceScreen):
    """Work with the selected project's addresses and provider action receipts."""

    AUTO_FOCUS = "#floating-ip-table"
    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 56
    CONTENT_NARROW_WIDTH = 108
    BINDINGS = [Binding("escape", "back", tr("Back")), Binding("f5", "refresh", tr("Refresh"))]
    DEFAULT_CSS = """
    HetznerFloatingIPsScreen #floating-ip-workspace { padding: 0 1 1 1; }
    HetznerFloatingIPsScreen #floating-ip-status,
    HetznerFloatingIPsScreen #floating-ip-detail { height: auto; }
    HetznerFloatingIPsScreen #floating-ip-body { height: 1fr; }
    HetznerFloatingIPsScreen #floating-ip-table,
    HetznerFloatingIPsScreen #floating-ip-detail-panel {
        height: 1fr;
        border: round $border-blurred;
        border-title-color: $text-accent;
        scrollbar-size: 1 1;
    }
    HetznerFloatingIPsScreen #floating-ip-table { width: 3fr; }
    HetznerFloatingIPsScreen #floating-ip-detail-panel { width: 2fr; margin-left: 1; padding: 0 1; }
    HetznerFloatingIPsScreen.-content-narrow #floating-ip-body { layout: vertical; }
    HetznerFloatingIPsScreen.-content-narrow #floating-ip-table,
    HetznerFloatingIPsScreen.-content-narrow #floating-ip-detail-panel { width: 1fr; margin-left: 0; }
    """

    @property
    def app(self) -> ServonautApp:  # type: ignore[override]
        return super().app  # type: ignore[return-value]

    def __init__(self, account: str = "") -> None:
        super().__init__()
        self._account = account
        self._request = 0
        self._service: HetznerService | None = None
        self._scope: str | None = None
        self._addresses: list[dict] = []
        self._servers: dict[int, dict] = {}
        self._pending: list[dict] = []
        self._receipt: dict | None = None
        self._destination: tuple[int, int] | None = None
        self._loading = False
        self._working = False
        self._status_sensitive = False
        self._can_write = False

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls(_TITLE)
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            with Vertical(id="floating-ip-workspace", classes="workspace-content"):
                yield Static(_TITLE, classes="screen-title")
                yield AccountPicker(provider_accounts(self.app, HETZNER), value=self._account,
                                    label=tr("Project"), id="floating-ip-project", always_show=True)
                yield ActionRow(
                    ActionButton(tr("Allocate"), role="primary", id="floating-ip-allocate", disabled=True),
                    ActionButton(tr("Manage"), "enter", id="floating-ip-manage", disabled=True),
                    ActionButton(tr("Pending operations"), short=trc("short button label", "Pending"), id="floating-ip-pending", disabled=True),
                    ActionButton(tr("Review destination"), role="primary", short=tr("Review move"),
                                 id="floating-ip-continue-move", disabled=True),
                    ActionButton(tr("Refresh"), "f5", id="floating-ip-refresh"),
                    ActionButton(tr("Back"), "esc", id="floating-ip-back"),
                    id="floating-ip-actions",
                )
                yield Static(tr("Loading Floating IPs…"), id="floating-ip-status")
                with Horizontal(id="floating-ip-body"):
                    table = RedrawnTable(id="floating-ip-table", zebra_stripes=True, cursor_type="row")
                    table.border_title = tr("Project addresses")
                    yield table
                    detail = VerticalScroll(
                        Static("", id="floating-ip-detail"),
                        id="floating-ip-detail-panel",
                    )
                    detail.border_title = tr("Assignment and protection")
                    yield detail
        yield Footer()

    def on_mount(self) -> None:
        if self.is_being_dismantled():
            return
        self.query_one(DataTable).add_columns(tr("Address"), tr("Family"), tr("Assignment"), tr("Protected"))
        picker = self.query_one(AccountPicker)
        self._account = picker.account
        show_account_labels(picker)
        self._refresh()

    def sync_workspace_controls(self) -> None:
        super().sync_workspace_controls()
        sync_compact_buttons(self)

    def _project(self) -> HetznerService | None:
        if self._account and registry_for(self.app, HETZNER) is None:
            return None
        try:
            return account_service(self.app, HETZNER, self._account)
        except UnknownAccountError:
            return None

    def _current(self, service: HetznerService, request: int) -> bool:
        if not self.is_attached or self.is_being_dismantled() or request != self._request:
            return False
        picking = self.query_one("#floating-ip-project_select", Select).value
        selected = self._account == picking or (picking is Select.NULL and not self._account)
        return selected and self._project() is service

    def _selected(self) -> dict | None:
        index = self.query_one(DataTable).cursor_row
        return self._addresses[index] if 0 <= index < len(self._addresses) else None

    def on_account_picker_changed(self, event: AccountPicker.Changed) -> None:
        if event.account != event.picker.account or event.account == self._account:
            return
        self._account = event.account
        self._receipt = None
        self._destination = None
        self._working = False
        self._refresh()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        action = str(event.button.id).removeprefix("floating-ip-")
        if action == "back":
            self.action_back()
        elif action == "refresh":
            self.action_refresh()
        elif action in {"allocate", "manage", "pending", "continue-move"}:
            self._start(action)

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if self.is_attached and not self.is_being_dismantled():
            self._render_detail()
            self._sync_buttons()

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        event.stop()
        self._start("manage")

    def action_back(self) -> None:
        if not self._working:
            self.app.pop_screen()

    def action_refresh(self) -> None:
        if not self._working:
            self._refresh()

    def _refresh(self) -> None:
        self._request += 1
        service = self._project()
        self._scope = self._receipt = self._destination = None
        self._service = service
        self._addresses, self._servers, self._pending = [], {}, []
        self._loading, self._can_write = service is not None, False
        self._draw()
        if service is None:
            self._status(tr("Hetzner project unavailable. Check Settings → Hetzner."), error=True)
            return
        self._status(tr("Loading Floating IPs…"))
        self.run_worker(self._load(service, self._request), group="floating IP inventory", exclusive=True)

    async def _load(self, service: HetznerService, request: int, selected: int | None = None) -> None:
        scope = await self._read_scope(service)
        if not self._current(service, request):
            return
        if scope is None or (self._scope is not None and scope != self._scope):
            self._clear_project_view()
            return
        addresses, servers, pending = await asyncio.gather(
            service.list_floating_ips(), service.list_floating_ip_servers(),
            service.list_pending_floating_ip_actions(), return_exceptions=True,
        )
        if not await self._check_scope(service, request, expected=scope):
            return
        self._scope = scope
        self._loading = False
        self._can_write = isinstance(addresses, list) and isinstance(pending, list)
        if isinstance(pending, list):
            self._pending = [item for item in pending if item.get("status") in _PENDING]
        if isinstance(servers, list):
            self._servers = {row["id"]: row for row in servers}
        if not isinstance(addresses, list):
            self._addresses, self._servers = [], {}
            self._status(tr("Could not load Floating IPs. Refresh to retry."), error=True)
        else:
            self._addresses = addresses
            if self._destination is not None and any(
                row["id"] == self._destination[0] and row["assignment_known"] and row["server_id"] is not None
                for row in addresses
            ):
                self._destination = None
            self._loaded_status(pending, servers)
        self._draw(selected)

    @staticmethod
    async def _read_scope(service: HetznerService) -> str | None:
        try:
            return await service.floating_ip_review_scope()
        except Exception as exc:  # noqa: BLE001 — optional SDK, credential and endpoint resolution
            logger.debug("Floating IP project scope unavailable (%s)", type(exc).__name__)
            return None

    async def _check_scope(
        self, service: HetznerService, request: int, *, expected: str | None = None,
    ) -> bool:
        scope = await self._read_scope(service)
        if not self._current(service, request):
            return False
        if scope is not None and scope == (expected or self._scope):
            return True
        self._clear_project_view()
        return False

    def _clear_project_view(self) -> None:
        self._addresses, self._servers, self._pending = [], {}, []
        self._scope = self._receipt = self._destination = None
        self._loading = self._working = self._can_write = False
        self._draw()
        self._status(tr("Could not verify this project's credentials. Refresh to load the current project."), error=True)

    def _loaded_status(self, pending: object, servers: object) -> None:
        if not isinstance(pending, list):
            self._status(tr("Could not verify pending operations. Refresh before making changes."), error=True)
        elif not isinstance(servers, list):
            self._status(tr("Could not load project servers. Refresh to show assignment names."), error=True)
        elif self._receipt:
            status = self._receipt["status"]
            if self._receipt.get("phase") == "unassigned" and self._destination_available():
                self._status(tr("Address unassigned. Review the destination to continue the move."))
            else:
                self._status(_STATUS.get(status, tr("Status unavailable")), error=status in {"unknown", "failed", "partial"})
        elif self._addresses:
            self._status(tr("Floating IPs · {total}", total=len(self._addresses)))
        else:
            self._status(tr("No Floating IPs in this project."))

    def _draw(self, selected: int | None = None) -> None:
        table = self.query_one(DataTable)
        table.clear()
        for address in self._addresses:
            assignment = server_label(self.app, self._servers.get(address["server_id"]), address["server_id"])
            if not address["assignment_known"]:
                assignment = tr("Unknown")
            protection = {True: tr("Yes"), False: tr("No")}.get(address["delete_protected"], tr("Unknown"))
            table.add_row(
                cell(shown(self.app, address["address"], "address")), cell(family_label(address["family"])),
                cell(assignment), cell(protection), key=str(address["id"]),
            )
        if selected is not None and any(row["id"] == selected for row in self._addresses):
            table.move_cursor(row=table.get_row_index(str(selected)), scroll=False)
        self._render_detail()
        self._sync_buttons()

    def _render_detail(self) -> None:
        row = self._selected()
        lines = [project_line(self.app, self._account)]
        if row is not None:
            lines.extend(address_lines(self.app, row, self._servers))
            lines.extend(("", GUEST_SETUP))
        elif not self._loading:
            lines.append(tr("Select an address to inspect its assignment."))
        if self._receipt is not None:
            lines.extend(("", *self._receipt_lines(self._receipt)))
        self.query_one("#floating-ip-detail", Static).update(literal("\n".join(lines)))

    def _receipt_lines(self, receipt: dict) -> list[str]:
        operation, status = receipt["operation"], receipt["status"]
        operation_label = OPERATIONS.get(operation, tr("Operation"))
        lines = [f"{operation_label} · {_STATUS.get(status, tr('Status unavailable'))}"]
        if receipt.get("floating_ip_id") is not None:
            lines.append(tr("Floating IP ID · {id}", id=shown(self.app, receipt["floating_ip_id"], "id")))
        if receipt.get("marker") and not self.app.demo_mode:
            lines.append(tr("Recovery marker · {marker}", marker=shown(self.app, receipt["marker"], "id")))
        for action in receipt.get("actions", []):
            action_id = shown(self.app, action.get("id"), "id")
            action_status = _action_status(action.get("status"))
            lines.append(tr("Provider action ID {id} · {status}", id=action_id, status=action_status))
        if receipt.get("operator_disposition"):
            lines.append(tr("Locally acknowledged. The original receipt remains available in receipt status."))
        elif status in _PENDING:
            lines.append(tr("Check Pending operations for a read-only status update."))
        if receipt.get("resolution") == "provider_state":
            lines.append(tr("The current state matches the review. Hetzner did not confirm the original action."))
        if self._destination is not None and self._destination_available():
            floating_ip_id, server_id = self._destination
            lines.extend((
                tr("Destination · {server}", server=server_label(self.app, self._servers.get(server_id), server_id)),
                tr("Floating IP ID {id} is unassigned. Review the destination before assigning.",
                   id=shown(self.app, floating_ip_id, "id")),
            ))
        candidate = receipt.get("observed_floating_ip")
        if candidate and receipt.get("floating_ip_id") is None:
            lines.append(tr("Hetzner returned an address that matches the review. Allocation is still unverified."))
        if address := receipt.get("floating_ip"):
            lines.extend(("", tr("Last provider observation"), *address_lines(self.app, address, self._servers)))
        return lines

    def _status(self, message: str, *, error: bool = False, sensitive: bool = False) -> None:
        self._status_sensitive = sensitive
        status = self.query_one("#floating-ip-status", Static)
        status.update(literal(message, "$text-error" if error else "dim"))

    def refresh_after_demo_toggle(self) -> None:
        if not self.is_attached or self.is_being_dismantled():
            return
        if self.app.demo_mode and self._status_sensitive:
            self._status(tr("Floating IP review unavailable."), error=True)
        show_account_labels(self.query_one(AccountPicker))
        row = self._selected()
        self._draw(row["id"] if row else None)

    def _sync_buttons(self) -> None:
        row = self._selected()
        ready = self._service is not None and not self._loading and not self._working
        writable = ready and self._can_write and not self.app.demo_mode
        enabled = {
            "allocate": writable,
            "manage": writable and row is not None,
            "pending": ready and bool(self._pending),
            "continue-move": writable and self._destination_available(),
            "refresh": not self._working,
            "back": not self._working,
        }
        for name, allowed in enabled.items():
            self.query_one(f"#floating-ip-{name}", Button).disabled = not allowed
        self.query_one("#floating-ip-continue-move", Button).display = self._destination_available()

    def _destination_available(self) -> bool:
        if self._destination is None:
            return False
        floating_ip_id, _server_id = self._destination
        if any(
            item["status"] in {"pending", "unknown"} and str(item["target"]) == str(floating_ip_id)
            for item in self._pending
        ):
            return False
        return any(
            row["id"] == floating_ip_id and row["assignment_known"] is True and row["server_id"] is None
            for row in self._addresses
        )

    def _start(self, action: str) -> None:
        service, request = self._service, self._request
        if service is None or not self._current(service, request) or self._working:
            return
        if self.query_one(f"#floating-ip-{action}", Button).disabled:
            return
        row = self._selected()
        self._working = True
        self._sync_buttons()
        self.run_worker(
            self._interact(action, service, request, row), name=f"floating IP {action}", group="floating IP operation",
        )

    async def _interact(self, action: str, service: HetznerService, request: int, row: dict | None) -> None:
        try:
            if not await self._check_scope(service, request):
                return
            if action == "pending":
                await self._check_pending(service, request)
            elif action == "continue-move":
                await self._continue_move(service, request)
            elif action == "allocate":
                await self._configure("allocate", service, request)
            elif row is not None:
                await self._manage(service, request, row["id"])
        except Exception as exc:  # noqa: BLE001 — provider, journal and transport failures
            logger.debug("Floating IP %s unavailable (%s)", action, type(exc).__name__)
            if await self._check_scope(service, request):
                self._status(tr("Could not complete this operation. Refresh or check Pending operations."), error=True)
        finally:
            if self._current(service, request):
                self._working = False
                self._sync_buttons()

    async def _manage(self, service: HetznerService, request: int, floating_ip_id: int) -> None:
        self._status(tr("Loading the latest Floating IP…"))
        address = await service.get_floating_ip(floating_ip_id)
        if not await self._check_scope(service, request) or self.app.demo_mode:
            return
        if address["id"] != floating_ip_id:
            raise ValueError("Hetzner returned a different Floating IP.")  # not-ui: caught, only the type is logged
        operation = await self.app.push_screen_wait(FloatingIPChoices(self._account, address))
        if operation and self._current(service, request) and not self.app.demo_mode:
            await self._configure(operation, service, request, address)
        elif self._current(service, request):
            self._status(tr("Operation cancelled."))

    async def _configure(
        self, operation: str, service: HetznerService, request: int, address: dict | None = None,
    ) -> None:
        self._status(tr("Loading review options…"))
        if operation == "allocate":
            options = await service.list_floating_ip_locations()
        elif operation in {"assign", "move"}:
            options = await service.list_floating_ip_servers()
        elif address is not None:
            arguments = {"floating_ip_id": address["id"]}
            if operation == "protect":
                arguments["delete"] = not address["delete_protected"]
            await self._review(operation, arguments, service, request)
            return
        else:
            return
        if not await self._check_scope(service, request) or self.app.demo_mode:
            return
        if not options:
            self._status(tr("No eligible locations or servers are available in this project."), error=True)
            return
        arguments = await self.app.push_screen_wait(FloatingIPForm(self._account, operation, options, address))
        if arguments and self._current(service, request) and not self.app.demo_mode:
            await self._review(operation, arguments, service, request, move_step=1 if operation == "move" else 0)
        elif self._current(service, request):
            self._status(tr("Operation cancelled."))

    async def _review(
        self, operation: str, arguments: dict, service: HetznerService, request: int, *, move_step: int = 0,
    ) -> None:
        changed = False
        while self._current(service, request) and not self.app.demo_mode:
            preview = await self._prepare(operation, arguments, service, request)
            if preview is None or not await self._check_scope(service, request) or self.app.demo_mode:
                return
            confirmed = await self.app.push_screen_wait(
                FloatingIPReview(self._account, preview, move_step=move_step, changed=changed),
            )
            if not await self._check_scope(service, request):
                return
            if not confirmed or self.app.demo_mode:
                self._status(tr("Operation cancelled."))
                return
            try:
                await self._submit(operation, arguments, preview, service, request)
            except FloatingIPReviewChanged:
                changed = True
            else:
                return

    async def _prepare(
        self, operation: str, arguments: dict, service: HetznerService, request: int,
    ) -> dict | None:
        if not self._current(service, request) or self.app.demo_mode:
            return None
        self._status(tr("Verifying current assignment and project…"))
        try:
            return await service.prepare_floating_ip_action(operation, **arguments)
        except ValueError as exc:
            if self._current(service, request):
                sensitive = not self.app.demo_mode
                message = single_line_text(str(exc)) if sensitive else tr("Floating IP review unavailable.")
                self._status(message, error=True, sensitive=sensitive)
            return None

    async def _submit(
        self, operation: str, arguments: dict, expected: dict, service: HetznerService, request: int,
    ) -> None:
        self._status(tr("Submitting the reviewed Floating IP operation…"))
        try:
            receipt = await service.apply_floating_ip_action(operation, expected=expected, **arguments)
        except FloatingIPReviewChanged:
            raise
        except ValueError:
            if await self._check_scope(service, request):
                self._status(tr("This review can no longer be applied. Refresh and review again."), error=True)
            return
        if not self._current(service, request):
            return
        await self._present(receipt, service, request)

    async def _check_pending(self, service: HetznerService, request: int) -> None:
        pending = list(self._pending)
        if not pending:
            return
        options = [literal(self._pending_label(receipt)) for receipt in pending]
        index = await self.app.push_screen_wait(FloatingIPPending(self._account, options))
        if isinstance(index, tuple) and isinstance(index[1], int):
            await self._acknowledge_pending(service, request, pending[index[1]])
            return
        if not isinstance(index, int) or not await self._check_scope(service, request):
            return
        item = pending[index]
        self._status(tr("Checking the provider's current action status…"))
        receipt = await service.get_floating_ip_action_status(
            item["operation"], item["target"], marker=item.get("marker"),
        )
        if self._current(service, request):
            await self._present(receipt, service, request)

    async def _acknowledge_pending(self, service: HetznerService, request: int, item: dict) -> None:
        if self.app.demo_mode or not await self._check_scope(service, request):
            return
        self._status(tr("Verifying the original Floating IP and receipt…"))
        try:
            review = await service.prepare_floating_ip_acknowledgement(item["operation"], item["target"], item["marker"])
            if self.app.demo_mode or not await self._check_scope(service, request):
                return
            confirmed = await self.app.push_screen_wait(HetznerReceiptAcknowledgement(review))
            if not confirmed or self.app.demo_mode or not await self._check_scope(service, request):
                return
            result = await service.acknowledge_floating_ip_action(review, review["confirmation_target"], surface="tui")
        except ValueError as exc:
            if await self._check_scope(service, request):
                sensitive = not self.app.demo_mode
                message = single_line_text(str(exc)) if sensitive else tr("Receipt acknowledgement unavailable.")
                self._status(message, error=True, sensitive=sensitive)
            return
        await self._present({**item, **result}, service, request)

    def _pending_label(self, receipt: dict) -> str:
        operation = OPERATIONS.get(receipt["operation"], tr("Operation"))
        target = shown(self.app, receipt["target"], "name" if receipt["operation"] == "allocate" else "id")
        return f"{operation} · {target} · {_STATUS.get(receipt['status'], tr('Status unavailable'))}"

    async def _present(self, receipt: dict, service: HetznerService, request: int) -> None:
        if not await self._check_scope(service, request):
            return
        self._receipt = receipt
        floating_ip_id = receipt.get("floating_ip_id")
        server_id = receipt.get("target_server_id")
        address = receipt.get("floating_ip")
        if (
            self._destination is not None and self._destination[0] == floating_ip_id
            and receipt["operation"] in {"assign", "release"} and receipt["status"] in {"success", "reconciled"}
        ):
            self._destination = None
        if (
            receipt["operation"] == "move" and receipt["status"] == "partial"
            and receipt.get("phase") == "unassigned"
            and isinstance(floating_ip_id, int) and isinstance(server_id, int)
            and receipt.get("current_server_id") is None
            and address and address.get("assignment_known") is True and address.get("server_id") is None
        ):
            self._destination = floating_ip_id, server_id
        self._status(_STATUS.get(receipt["status"], tr("Status unavailable")))
        self._loading = True
        self._render_detail()
        await self._load(service, request, selected=floating_ip_id)

    async def _continue_move(self, service: HetznerService, request: int) -> None:
        if self._destination is None:
            return
        floating_ip_id, server_id = self._destination
        await self._review(
            "assign", {"floating_ip_id": floating_ip_id, "server_id": server_id}, service, request, move_step=2,
        )


def _action_status(value: object) -> str:
    return {
        "success": tr("Succeeded"), "error": tr("Failed"),
        "running": trc("provider action status", "Running"), "pending": tr("Pending"),
    }.get(str(value), tr("Unknown"))
