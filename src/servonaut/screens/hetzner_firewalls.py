"""Inspect and review firewall changes within one selected Hetzner project."""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
from weakref import WeakKeyDictionary

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.content import Content
from textual.screen import ModalScreen
from textual.widget import Widget
from textual.widgets import Button, DataTable, Footer, Input, Select, Static

from servonaut.config.accounts import HETZNER
from servonaut.i18n import tr, trc
from servonaut.screens._compact_actions import sync_compact_buttons
from servonaut.screens._hetzner_firewall_dialogs import (
    ACTIONS,
    HetznerFirewallConfirmation,
    HetznerFirewallForm,
    action_lines,
    firewall_lines,
    shown,
)
from servonaut.screens._hetzner_receipt_acknowledgement import HetznerReceiptAcknowledgement
from servonaut.screens._provider_accounts import (
    UnknownAccountError,
    account_service,
    provider_accounts,
    registry_for,
    show_account_labels,
    shown_label,
)
from servonaut.utils.markup import cell, literal, single_line_text
from servonaut.widgets.account_picker import AccountPicker
from servonaut.widgets.action_button import ActionButton, ActionRow
from servonaut.widgets.dialogs import DialogActions, DialogBody, DialogFrame, DialogNotificationSpace
from servonaut.widgets.dialogs.frame import DIALOG_VERTICAL_BREAKPOINTS
from servonaut.widgets.redrawn_table import RedrawnTable
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen

if TYPE_CHECKING:
    from servonaut.app import ServonautApp
    from servonaut.services.hetzner_service import HetznerService


logger = logging.getLogger(__name__)
_UNAVAILABLE = tr("Hetzner project unavailable. Check Settings → Hetzner.")
_LOADING_DETAIL = tr("Loading firewall details…")
_CHECKABLE = {"pending", "unknown", "partial"}
_STATUS_LABEL = {
    "submitting": tr("Submitting…"), "unchanged": tr("Already in the reviewed state"),
    "pending": tr("Pending"), "unknown": tr("Outcome unknown"), "partial": tr("Partially applied"),
    "failed": tr("Failed"), "success": tr("Verified"),
}
_STALE_INVENTORY = {
    "unchanged": tr("Already in the reviewed state. Could not refresh the inventory."),
    "pending": tr("Pending. Could not refresh the inventory."),
    "unknown": tr("Outcome unknown. Could not refresh the inventory."),
    "partial": tr("Partially applied. Could not refresh the inventory."),
    "failed": tr("Failed. Could not refresh the inventory."),
    "success": tr("Verified. Could not refresh the inventory."),
}


@dataclass
class _Change:
    account: str
    service: HetznerService
    operation: str
    target: int | str
    receipt: dict | None = None
    recovered: bool = False

    @property
    def status(self) -> str:
        return self.receipt["status"] if self.receipt else "submitting"

    @property
    def blocks_retry(self) -> bool:
        return self.receipt is None or (
            self.status in _CHECKABLE and self.receipt.get("terminal") is not True
            and not self.receipt.get("operator_disposition")
        )

    @property
    def terminal_partial(self) -> bool:
        return self.receipt is not None and self.status == "partial" and self.receipt.get("terminal") is True

    def overlaps(self, target: int | str) -> bool:
        if target == self.target:
            return True
        return self.receipt is not None and target == self.receipt.get("firewall_id")


_CHANGES: WeakKeyDictionary[ServonautApp, list[_Change]] = WeakKeyDictionary()


def _result_lines(app: Any, change: _Change) -> list[str]:
    operation = ACTIONS[change.operation][0]
    target = shown(app, change.target, identifier=isinstance(change.target, int))
    lines = [f"{operation} · {target}", _STATUS_LABEL[change.status]]
    receipt = change.receipt
    if receipt is None:
        return lines
    if receipt.get("firewall_id") is not None:
        lines.append(tr("Firewall ID · {id}", id=shown(app, receipt["firewall_id"], identifier=True)))
    marker = receipt.get("request_marker", receipt.get("delete_claim"))
    if marker and not getattr(app, "demo_mode", False):
        lines.append(tr("Recovery marker · {marker}", marker=shown(app, marker, identifier=True)))
    actions = receipt["actions"]
    lines.append(tr("Provider actions returned · {total}", total=len(actions)))
    lines.extend(action_lines(app, actions))
    if receipt.get("complete_actions") is False and change.status in _CHECKABLE:
        lines.append(tr("Hetzner did not verify the full action list."))
    if change.status == "partial":
        lines.append(tr("Review each action and compare the latest observed firewall before making further changes."))
    if receipt.get("operator_disposition"):
        lines.append(tr("Locally acknowledged. This leaves the original provider outcome unchanged."))
    elif change.operation == "delete" and receipt.get("resolution") == "provider_state":
        lines.append(tr("The firewall is absent in the original project. Hetzner did not acknowledge the deletion request."))
    elif receipt.get("resolution") == "provider_state":
        lines.append(tr("The current firewall matches the reviewed change. Hetzner did not confirm the original action."))
    elif change.recovered and change.status == "unknown":
        lines.append(tr("Hetzner has not acknowledged this deletion."))
        if "observed" not in receipt:
            lines.append(tr("The current firewall state is unavailable."))
    if "observed" in receipt:
        candidate = receipt.get("firewall_id") is None and receipt["observed"]
        title = tr("Candidate firewall") if candidate else tr("Last observed firewall")
        lines.extend(("", title))
        if receipt.get("matches_review") is False:
            lines.append(tr("The observed configuration differs from the reviewed result."))
        lines.extend(firewall_lines(app, receipt["observed"]))
    return lines


class _FirewallChoices(ModalScreen[str | int | tuple[str, int] | None]):
    """Pick a mutation to review, or a submitted mutation to inspect."""

    VERTICAL_BREAKPOINTS = DIALOG_VERTICAL_BREAKPOINTS
    BINDINGS = [Binding("escape", "cancel", tr("Cancel")),
                Binding("ctrl+e,ctrl+shift+d", "demo", show=False, priority=True)]
    DEFAULT_CSS = """
    _FirewallChoices Select { width: 1fr; }
    _FirewallChoices DialogBody Button { width: 1fr; margin-bottom: 1; }
    """

    def __init__(self, account: str, *, firewall: dict | None = None, pending: list[_Change] | None = None) -> None:
        super().__init__(classes="dialog-screen")
        self._account = account
        self._firewall = firewall
        self._pending = pending

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield DialogNotificationSpace()
        pending = self._pending is not None
        yield DialogFrame(
            heading=Static(tr("Pending operations") if pending else tr("Manage firewall")),
            body=DialogBody(Static(self._scope(), id="hetzner_firewall_choices_scope"), *self._items()),
            actions=DialogActions(
                Button(tr("Back"), id="btn_hetzner_firewall_choices_cancel"),
                *([Button(tr("Acknowledge"), id="btn_hetzner_firewall_acknowledge", disabled=self.app.demo_mode),
                   Button(tr("Check status"), id="btn_hetzner_firewall_check_status", variant="primary")]
                  if self._pending else ()),
            ),
        )
        yield Footer()

    def _scope(self) -> Content:
        label = shown_label(self.app, self._account) if self._account else tr("Default")
        firewall = self._firewall
        if firewall:
            return literal(tr("Project · {project} · {name}", project=label, name=shown(self.app, firewall["name"])))
        return literal(tr("Project · {project}", project=label))

    def _items(self) -> tuple[Widget, ...]:
        if self._pending is not None:
            saved = (
                Select(self._pending_options(), allow_blank=False, id="hetzner_firewall_pending_receipt"),
            ) if self._pending else ()
            return (
                *saved,
                Static(tr("If a deletion receipt is missing, enter its firewall ID from this project.")),
                Input(
                    placeholder=tr("Firewall ID"), restrict=r"[0-9]*", max_length=19,
                    id="hetzner_firewall_recovery_id", password=self.app.demo_mode,
                ),
                Button(tr("Check deletion by ID"), id="btn_hetzner_firewall_recover_delete", disabled=True),
            )
        firewall = self._firewall
        assert firewall is not None
        assigned = bool(firewall["assignments"])
        in_use = assigned or bool(firewall["effective_server_ids"])
        return (
            Button(tr("Replace rules"), id="btn_hetzner_firewall_set_rules"),
            Button(tr("Apply"), id="btn_hetzner_firewall_apply"),
            Button(tr("Remove"), id="btn_hetzner_firewall_remove", disabled=not assigned),
            Button(tr("Delete"), id="btn_hetzner_firewall_delete", variant="error", disabled=in_use),
            Static(tr("Remove all assignments before deleting.") if in_use else ""),
        )

    def _pending_options(self) -> list[tuple[Content, int]]:
        return [
            (literal(" · ".join(_result_lines(self.app, change)[:2])), index)
            for index, change in enumerate(self._pending or [])
        ]

    def action_cancel(self) -> None:
        self.dismiss(None)

    def action_demo(self) -> None:
        self.app.action_toggle_demo()

    def refresh_after_demo_toggle(self) -> None:
        for scope in self.query("#hetzner_firewall_choices_scope").results(Static):
            scope.update(self._scope())
        for picker in self.query("#hetzner_firewall_pending_receipt").results(Select):
            selection = picker.value
            picker.set_options(self._pending_options())
            picker.value = selection
        for field in self.query("#hetzner_firewall_recovery_id").results(Input):
            field.password = self.app.demo_mode
        for button in self.query("#btn_hetzner_firewall_acknowledge").results(Button):
            button.disabled = self.app.demo_mode

    def on_input_changed(self, event: Input.Changed) -> None:
        valid = event.value.isascii() and event.value.isdecimal() and 0 < int(event.value) < 2**63
        for button in self.query("#btn_hetzner_firewall_recover_delete").results(Button):
            button.disabled = not valid

    def on_button_pressed(self, event: Button.Pressed) -> None:
        button = event.button.id
        if button == "btn_hetzner_firewall_choices_cancel":
            self.action_cancel()
        elif button == "btn_hetzner_firewall_check_status":
            self.dismiss(self.query_one("#hetzner_firewall_pending_receipt", Select).value)
        elif button == "btn_hetzner_firewall_acknowledge" and not self.app.demo_mode:
            selected = self.query_one("#hetzner_firewall_pending_receipt", Select).value
            if isinstance(selected, int):
                self.dismiss(("acknowledge", selected))
        elif button == "btn_hetzner_firewall_recover_delete" and not event.button.disabled:
            self.dismiss(self.query_one("#hetzner_firewall_recovery_id", Input).value)
        else:
            operation = str(button).removeprefix("btn_hetzner_firewall_")
            if operation in ACTIONS and not event.button.disabled:
                self.dismiss(operation)


class HetznerFirewallsScreen(WorkspaceScreen):
    """Inventory, review and read-only status for one exact project."""

    AUTO_FOCUS = "#hetzner_firewalls_table"
    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 56
    CONTENT_NARROW_WIDTH = 104
    VERTICAL_BREAKPOINTS = [(0, "-short"), (32, "-tall")]
    BINDINGS = [Binding("escape", "back", tr("Back")), Binding("f5", "refresh", tr("Refresh"))]

    def __init__(self, account: str = "") -> None:
        super().__init__()
        self._account = account
        self._request = 0
        self._firewalls: list[dict] = []
        self._selected_id: int | None = None
        self._detail: dict | None = None
        self._detail_status = tr("Select a firewall to inspect.")
        self._result: _Change | None = None
        self._working = False
        self._status_sensitive = False
        self._loading = False

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls(tr("Hetzner firewalls"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            with Vertical(id="hetzner_firewalls_workspace", classes="workspace-content provider-inspect provider-inspect-rows"):
                yield Static(tr("Hetzner firewalls"), classes="screen-title")
                yield AccountPicker(provider_accounts(self.app, HETZNER), value=self._account, label=tr("Project"),
                                    id="hetzner_firewalls_project", always_show=True)
                yield ActionRow(
                    ActionButton(tr("Create"), role="primary", id="btn_hetzner_firewalls_create", disabled=True),
                    ActionButton(tr("Inspect"), "enter", id="btn_hetzner_firewalls_inspect", disabled=True),
                    ActionButton(tr("Manage"), id="btn_hetzner_firewalls_manage", disabled=True),
                    ActionButton(tr("Pending operations"), short=trc("short button label", "Pending"),
                                 id="btn_hetzner_firewalls_pending", disabled=True),
                    ActionButton(tr("Refresh"), "f5", id="btn_hetzner_firewalls_refresh"),
                    ActionButton(tr("Back"), "esc", id="btn_hetzner_firewalls_back"),
                    id="hetzner_firewalls_actions", classes="provider-inspect-copy",
                )
                yield Static(tr("Loading firewalls…"), id="hetzner_firewalls_status", classes="provider-inspect-copy")
                with Horizontal(id="hetzner_firewalls_body", classes="provider-inspect-body"):
                    table = RedrawnTable(id="hetzner_firewalls_table", classes="provider-inspect-list", zebra_stripes=True, cursor_type="row")
                    table.border_title = tr("Project firewalls")
                    yield table
                    details = VerticalScroll(Static(id="hetzner_firewalls_detail", classes="provider-inspect-copy"), id="hetzner_firewalls_detail_panel", classes="provider-inspect-panel")
                    details.border_title = tr("Firewall details and actions")
                    yield details
        yield Footer()

    def on_mount(self) -> None:
        if self.is_being_dismantled():
            return
        self.query_one(DataTable).add_columns(tr("ID"), tr("Name"), tr("Rules"), tr("Servers"))
        picker = self.query_one(AccountPicker)
        if not self._account:
            self._account = picker.account
        show_account_labels(picker)
        self.action_refresh()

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

    def _current(self, request: int, service: HetznerService) -> bool:
        if not self.is_attached or self.is_being_dismantled() or request != self._request:
            return False
        pickers = list(self.query(AccountPicker).results(AccountPicker))
        return bool(pickers and pickers[0].account == self._account and self._project() is service)

    def _changes(self, service: HetznerService | None) -> list[_Change]:
        return [change for change in _CHANGES.get(self.app, [])
                if change.service is service and change.account == self._account]

    def _blocked(self, service: HetznerService | None, target: int | str | None) -> bool:
        return target is not None and any(change.blocks_retry and change.overlaps(target) for change in self._changes(service))

    def _previous_actions(self, service: HetznerService, target: int | str) -> list[dict]:
        latest = next((change for change in reversed(self._changes(service)) if change.overlaps(target)), None)
        if latest is None or latest.receipt is None or not latest.terminal_partial:
            return []
        return latest.receipt["actions"]

    def on_account_picker_changed(self, event: AccountPicker.Changed) -> None:
        if event.account != event.picker.account or event.account == self._account:
            return
        self._account = event.account
        self._working = False
        self._refresh()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        handler = {
            "btn_hetzner_firewalls_create": self.action_create,
            "btn_hetzner_firewalls_inspect": self.action_inspect,
            "btn_hetzner_firewalls_manage": self.action_manage,
            "btn_hetzner_firewalls_pending": self.action_pending,
            "btn_hetzner_firewalls_refresh": self.action_refresh,
            "btn_hetzner_firewalls_back": self.action_back,
        }.get(event.button.id)
        if handler is not None:
            handler()

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.data_table.id == "hetzner_firewalls_table":
            event.stop()
            self.action_inspect()

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.data_table.id != "hetzner_firewalls_table" or not self.is_attached or self.is_being_dismantled():
            return
        if self._selected_id is not None and self._selected_id != self._selected():
            self._reset_detail()
        self._sync_buttons()

    def action_back(self) -> None:
        self.app.pop_screen()

    def action_refresh(self) -> None:
        if not self._working:
            self._refresh()

    def _refresh(self) -> None:
        self._request += 1
        service = self._project()
        self._loading = service is not None
        self._firewalls = []
        self._reset_detail()
        self._render_table()
        if service is None:
            self._set_status(_UNAVAILABLE, error=True)
            return
        self._set_status(tr("Loading firewalls…"))
        self.run_worker(self._load(service, self._request), group="firewall inventory", exclusive=True)

    async def _load(self, service: HetznerService, request: int) -> None:
        try:
            rows = await service.list_firewalls()
        except Exception as exc:  # noqa: BLE001 — SDK and transport errors
            logger.debug("Loading firewalls failed (%s)", type(exc).__name__)
            if self._current(request, service):
                self._loading = False
                self._set_status(tr("Could not load firewalls. Refresh to retry."), error=True)
            return
        if self._current(request, service):
            self._loading = False
            self._firewalls = rows
            self._render_table()
            self._set_status(tr("Firewalls · {total}", total=len(rows)) if rows else tr("No firewalls in this project."))

    def _selected(self) -> int | None:
        idx = self.query_one(DataTable).cursor_row
        return self._firewalls[idx]["id"] if 0 <= idx < len(self._firewalls) else None

    def _reset_detail(self) -> None:
        self._selected_id = None
        self._detail = None
        self._result = None
        self._detail_status = tr("Select a firewall to inspect.")
        self._render_detail()

    def _render_table(self) -> None:
        table = self.query_one(DataTable)
        selected = self._selected()
        table.clear()
        for firewall in self._firewalls:
            table.add_row(cell(shown(self.app, firewall["id"], identifier=True)), cell(shown(self.app, firewall["name"])),
                          cell(len(firewall["rules"])), cell(len(firewall["effective_server_ids"])), key=str(firewall["id"]))
        if selected is not None:
            table.move_cursor(row=table.get_row_index(str(selected)), scroll=False)
        self._sync_buttons()

    def _render_detail(self) -> None:
        lines = [self._detail_status] if self._detail is None else firewall_lines(self.app, self._detail)
        if self._result is not None:
            lines = _result_lines(self.app, self._result)
        self.query_one("#hetzner_firewalls_detail", Static).update(literal("\n".join(lines)))

    def _set_status(self, message: str, *, error: bool = False, sensitive: bool = False) -> None:
        self._status_sensitive = sensitive
        self.query_one("#hetzner_firewalls_status", Static).update(literal(message, "$text-error" if error else "dim"))
        self._sync_buttons()

    def refresh_after_demo_toggle(self) -> None:
        if not self.is_attached or self.is_being_dismantled():
            return
        if self.app.demo_mode and self._status_sensitive:
            self._set_status(tr("Firewall review unavailable."), error=True)
        show_account_labels(self.query_one(AccountPicker))
        self._render_table()
        self._render_detail()

    def _sync_buttons(self) -> None:
        selected, service = self._selected(), self._project()
        blocked = self._blocked(service, selected)
        ready = service is not None and not self._working and not self._loading
        enabled = {
            "create": ready,
            "inspect": ready and selected is not None,
            "manage": ready and selected is not None and not blocked,
            "pending": service is not None and not self._working,
            "refresh": not self._working,
        }
        for name, usable in enabled.items():
            self.query_one(f"#btn_hetzner_firewalls_{name}", Button).disabled = not usable

    def action_inspect(self) -> None:
        self._start("inspect")

    def action_manage(self) -> None:
        self._start("manage")

    def action_create(self) -> None:
        self._start("create")

    def action_pending(self) -> None:
        self._start("pending")

    def _start(self, action: str) -> None:
        service = self._project()
        if service is None or not self._current(self._request, service) or self._working or (self._loading and action != "pending"):
            return
        target = self._selected()
        if action in {"inspect", "manage"} and target is None:
            return
        self._working = True
        self._sync_buttons()
        self.run_worker(
            self._interact(action, service, self._request, target), name=f"firewall {action}", group="firewall operation",
        )

    async def _interact(self, action: str, service: HetznerService, request: int, target: int | None) -> None:
        try:
            if action == "pending":
                await self._check_pending(service, request)
            elif action == "create":
                await self._configure("create", service, request)
            elif target is not None:
                await self._open_firewall(action, service, request, target)
        except Exception as exc:  # noqa: BLE001 — scope, SDK and transport errors
            logger.debug("Firewall %s unavailable (%s)", action, type(exc).__name__)
            if self._current(request, service):
                if self._detail_status == _LOADING_DETAIL:
                    self._detail_status = tr("Could not load firewall details. Inspect to retry.")
                    self._render_detail()
                self._set_status(tr("Firewall operation unavailable. Refresh and review the latest project state."), error=True)
        finally:
            if self._current(request, service):
                self._working = False
                self._sync_buttons()

    async def _open_firewall(self, action: str, service: HetznerService, request: int, target: int) -> None:
        self._selected_id = target
        self._detail = self._result = None
        self._detail_status = _LOADING_DETAIL
        self._render_detail()
        firewall = await service.get_firewall(target)
        if not self._current(request, service) or self._selected() != target:
            return
        if firewall["id"] != target:
            raise ValueError("Hetzner returned a different firewall.")  # not-ui: caught, only the type is logged
        self._detail = firewall
        self._detail_status = ""
        self._render_detail()
        self.query_one("#hetzner_firewalls_detail_panel", VerticalScroll).scroll_home(animate=False)
        if action == "manage":
            if self._blocked(service, target):
                self._set_status(tr("This firewall has an unresolved operation. Check Pending operations."), error=True)
                return
            operation = await self.app.push_screen_wait(_FirewallChoices(self._account, firewall=firewall))
            if operation and self._current(request, service):
                await self._configure(operation, service, request, firewall)

    async def _configure(self, operation: str, service: HetznerService, request: int, firewall: dict | None = None) -> None:
        self._set_status(tr("Loading the firewall review…"))
        if operation == "apply":
            self._set_status(tr("Loading eligible project servers…"))
        servers = await service.list_firewall_servers() if operation == "apply" else None
        if not self._current(request, service):
            return
        if operation == "delete" and firewall is not None:
            arguments = {"firewall_id": firewall["id"]}
        else:
            arguments = await self.app.push_screen_wait(HetznerFirewallForm(operation, self._account, firewall, servers=servers))
        if not self._current(request, service):
            return
        if arguments is None:
            self._set_status(tr("Change cancelled."))
            return
        target = arguments.get("firewall_id", arguments.get("name"))
        if not isinstance(target, (str, int)):
            raise ValueError("The review requires an exact firewall target.")  # not-ui: caught, only the type is logged
        if self._blocked(service, target):
            self._set_status(tr("This firewall has an unresolved operation. Check Pending operations."), error=True)
            return
        await self._review(service, request, operation, arguments, target)

    async def _review(self, service: HetznerService, request: int, operation: str, arguments: dict, target: int | str) -> None:
        preview = await self._prepare(service, operation, arguments)
        changed = False
        while preview is not None and self._current(request, service):
            review = HetznerFirewallConfirmation(
                self._account, preview, changed=changed, previous_actions=self._previous_actions(service, target),
            )
            confirmed = await self.app.push_screen_wait(review)
            if not self._current(request, service):
                return
            if not confirmed:
                self._set_status(tr("Change cancelled."))
                return
            self._set_status(tr("Verifying current rules and assignments…"))
            fresh = await self._prepare(service, operation, arguments)
            if fresh is None or not self._current(request, service):
                return
            if fresh == preview:
                await self._submit(service, request, operation, arguments, target, fresh)
                return
            preview, changed = fresh, True

    async def _prepare(self, service: HetznerService, operation: str, arguments: dict) -> dict | None:
        try:
            return await service.prepare_firewall_action(operation, **arguments)
        except ValueError as exc:
            if self.is_attached and not self.is_being_dismantled() and self._project() is service:
                sensitive = not self.app.demo_mode
                message = single_line_text(str(exc)) if sensitive else tr("Firewall review unavailable.")
                self._set_status(message, error=True, sensitive=sensitive)
            return None

    async def _submit(self, service: HetznerService, request: int, operation: str, arguments: dict,
                      target: int | str, reviewed: dict) -> None:
        if self._blocked(service, target):
            self._set_status(tr("This firewall has an unresolved operation. Check Pending operations."), error=True)
            return
        change = _Change(self._account, service, operation, target)
        changes = _CHANGES.setdefault(self.app, [])
        changes.append(change)
        self._set_status(tr("Submitting the reviewed firewall change…"))
        result = asyncio.create_task(self._apply(change, changes, reviewed, arguments))
        result.add_done_callback(_observe_submission)
        await asyncio.shield(result)
        if self._current(request, service):
            await self._present(change, request)

    async def _apply(self, change: _Change, changes: list[_Change], reviewed: dict, arguments: dict) -> None:
        try:
            change.receipt = await change.service.apply_firewall_action(change.operation, expected=reviewed, **arguments)
        except Exception:  # Service raises only for a failed preflight; writes return receipts.
            changes.remove(change)
            raise

    async def _present(self, change: _Change, request: int) -> None:
        service = change.service
        self._result = change
        self._selected_id = None
        self._render_detail()
        self.query_one("#hetzner_firewalls_detail_panel", VerticalScroll).scroll_home(animate=False)
        self._set_status(_STATUS_LABEL[change.status], error=change.status in {"failed", "partial", "unknown"})
        try:
            rows = await service.list_firewalls()
        except Exception as exc:  # noqa: BLE001 — receipt remains independent of list read
            logger.debug("Reloading firewall inventory failed (%s)", type(exc).__name__)
            if self._current(request, service):
                self._set_status(_STALE_INVENTORY[change.status], error=True)
            return
        if self._current(request, service):
            self._firewalls = rows
            self._render_table()

    async def _check_pending(self, service: HetznerService, request: int) -> None:
        pending = [change for change in self._changes(service) if change.blocks_retry and change.receipt is not None]
        choice = await self.app.push_screen_wait(_FirewallChoices(self._account, pending=pending))
        if choice is None or not self._current(request, service):
            return
        if isinstance(choice, tuple):
            await self._acknowledge_pending(service, request, pending[choice[1]])
            return
        self._set_status(tr("Checking provider status…"))
        if isinstance(choice, str):
            await self._recover_delete(service, request, int(choice))
            return
        change = pending[choice]
        change.receipt = await service.get_firewall_action_status(change.receipt)
        if self._current(request, service):
            await self._present(change, request)

    async def _acknowledge_pending(self, service: HetznerService, request: int, change: _Change) -> None:
        receipt = change.receipt
        if self.app.demo_mode or not receipt:
            return
        marker = receipt.get("request_marker", receipt.get("delete_claim"))
        try:
            review = await service.prepare_firewall_acknowledgement(receipt["firewall_id"], marker, receipt=receipt)
            if self.app.demo_mode or not self._current(request, service):
                return
            confirmed = await self.app.push_screen_wait(HetznerReceiptAcknowledgement(review))
            if not confirmed or self.app.demo_mode or not self._current(request, service):
                return
            result = await service.acknowledge_firewall_action(
                review, review["confirmation_target"], surface="tui", receipt=receipt,
            )
        except ValueError as exc:
            if self._current(request, service):
                sensitive = not self.app.demo_mode
                message = single_line_text(str(exc)) if sensitive else tr("Receipt acknowledgement unavailable.")
                self._set_status(message, error=True, sensitive=sensitive)
            return
        change.receipt = {**receipt, **result}
        if self._current(request, service):
            await self._present(change, request)

    async def _recover_delete(self, service: HetznerService, request: int, firewall_id: int) -> None:
        try:
            receipt = await service.get_firewall_delete_status(firewall_id)
        except ValueError:
            if self._current(request, service):
                self._set_status(tr("No pending deletion receipt for this firewall and project connection."), error=True)
            return
        if not self._current(request, service):
            return
        change = next((
            item for item in self._changes(service)
            if item.operation == "delete" and item.target == firewall_id and item.blocks_retry
        ), None)
        if change is None:
            change = _Change(self._account, service, "delete", firewall_id, recovered=True)
            _CHANGES.setdefault(self.app, []).append(change)
        change.receipt = receipt
        await self._present(change, request)


def _observe_submission(task: asyncio.Task) -> None:
    if not task.cancelled():
        task.exception()
