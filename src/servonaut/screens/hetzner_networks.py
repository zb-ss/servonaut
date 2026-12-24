"""Project-scoped Hetzner Cloud network inventory and operations."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass
from ipaddress import ip_address, ip_network
from typing import TYPE_CHECKING
from weakref import WeakKeyDictionary

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import Button, DataTable, Footer, Select, Static

from servonaut.i18n import tr, trc, trn
from servonaut.screens._compact_actions import sync_compact_buttons
from servonaut.screens._provider_accounts import (
    UnknownAccountError,
    account_service,
    provider_accounts,
    registry_for,
    show_account_labels,
)
from servonaut.screens.hetzner_network_dialogs import (
    HetznerNetworkActionsModal,
    HetznerNetworkConfirmation,
    HetznerNetworkForm,
    HetznerNetworkStatusModal,
    redact_network_address,
    redact_network_member,
    redact_network_subnet,
    redact_network_value,
)
from servonaut.services.hetzner_service import HetznerError
from servonaut.utils.markup import cell, literal, single_line_text
from servonaut.widgets.account_picker import AccountPicker
from servonaut.widgets.action_button import ActionButton, ActionRow
from servonaut.widgets.redrawn_table import RedrawnTable
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.sidebar import Sidebar
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen

if TYPE_CHECKING:
    from servonaut.app import ServonautApp
    from servonaut.services.hetzner_service import HetznerService


_UNAVAILABLE = tr("Hetzner project unavailable. Check Settings → Hetzner.")
_DETAIL_PROMPT = tr("Select a network to inspect.")
_LOADING_NETWORKS = tr("Loading networks…")
_PENDING = {"pending", "unknown"}


@dataclass(eq=False)
class _NetworkOperation:
    account: str
    service: HetznerService
    operation: str
    arguments: dict
    network_name: str
    receipt: dict | None = None

    @property
    def network_id(self) -> int | None:
        receipt = self.receipt or {}
        return self.arguments.get("network_id") or receipt.get("network_id") or receipt.get("observed_network_id")


_OPERATIONS: WeakKeyDictionary[ServonautApp, list[_NetworkOperation]] = WeakKeyDictionary()


class HetznerNetworksScreen(WorkspaceScreen):
    """Inspect ranges and membership and manage one project's private networks."""

    AUTO_FOCUS = "#hetzner_networks_table"
    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 56
    CONTENT_NARROW_WIDTH = 104
    DEFAULT_CSS = """
    HetznerNetworksScreen #hetzner_networks_workspace {
        padding: 0 1;
    }

    HetznerNetworksScreen #hetzner_networks_project {
        margin-bottom: 1;
    }

    HetznerNetworksScreen #hetzner_networks_actions,
    HetznerNetworksScreen #hetzner_networks_status,
    HetznerNetworksScreen #hetzner_networks_detail {
        height: auto;
    }

    HetznerNetworksScreen #hetzner_networks_body {
        height: 1fr;
    }

    HetznerNetworksScreen #hetzner_networks_table,
    HetznerNetworksScreen #hetzner_networks_detail_panel {
        height: 1fr;
        min-height: 4;
        border: round $border-blurred;
        border-title-color: $text-accent;
    }

    HetznerNetworksScreen #hetzner_networks_table {
        width: 2fr;
    }

    HetznerNetworksScreen #hetzner_networks_detail_panel {
        width: 3fr;
        margin-left: 1;
        padding: 0 1;
    }

    HetznerNetworksScreen.-content-narrow #hetzner_networks_body {
        layout: vertical;
    }

    HetznerNetworksScreen.-content-narrow #hetzner_networks_table,
    HetznerNetworksScreen.-content-narrow #hetzner_networks_detail_panel {
        width: 1fr;
        margin-left: 0;
    }
    """

    BINDINGS = [
        Binding("escape", "back", tr("Back")),
        Binding("f5", "refresh", tr("Refresh")),
    ]

    @property
    def app(self) -> ServonautApp:  # type: ignore[override]
        return super().app  # type: ignore[return-value]

    def __init__(self, account: str | None = None, *, from_manager: bool = False) -> None:
        super().__init__()
        self._initial_account = account
        self._from_manager = from_manager
        self._account = ""
        self._request = 0
        self._networks: list[dict] = []
        self._detail_id: int | None = None
        self._detail: dict | None = None
        self._detail_status = _DETAIL_PROMPT
        self._result: dict | None = None
        self._error: Exception | None = None
        self._busy = False

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls(tr("Hetzner networks"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            with Vertical(id="hetzner_networks_workspace", classes="workspace-content"):
                yield Static(tr("Hetzner networks"), classes="screen-title")
                yield AccountPicker(
                    provider_accounts(self.app, "hetzner"), value=self._initial_account, label=tr("Project"),
                    id="hetzner_networks_project", always_show=True,
                )
                yield ActionRow(
                    ActionButton(tr("Refresh"), "f5", id="btn_hetzner_networks_refresh"),
                    ActionButton(tr("New network"), short=trc("short button label", "New"), role="primary", id="btn_hetzner_networks_new"),
                    ActionButton(tr("Inspect"), "enter", id="btn_hetzner_networks_inspect", disabled=True),
                    ActionButton(tr("Actions"), id="btn_hetzner_networks_actions", disabled=True),
                    ActionButton(tr("Check status"), short=trc("short button label", "Check"), id="btn_hetzner_networks_check", classes="hidden"),
                    ActionButton(tr("Back"), "esc", id="btn_hetzner_networks_back"),
                    id="hetzner_networks_actions",
                )
                yield Static("", id="hetzner_networks_status", markup=False)
                with Horizontal(id="hetzner_networks_body"):
                    table = RedrawnTable(id="hetzner_networks_table", zebra_stripes=True, cursor_type="row")
                    table.border_title = tr("Private networks")
                    yield table
                    detail = VerticalScroll(
                        Static(_DETAIL_PROMPT, id="hetzner_networks_detail", markup=False),
                        id="hetzner_networks_detail_panel",
                    )
                    detail.border_title = tr("Network details")
                    yield detail
        yield Footer()

    def on_mount(self) -> None:
        self.query_one(DataTable).add_columns(tr("ID"), tr("Name"), trc("IP address range", "Range"))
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
            self._refresh_networks()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        action = {
            "btn_hetzner_networks_refresh": self.action_refresh,
            "btn_hetzner_networks_new": self.action_new,
            "btn_hetzner_networks_inspect": self.action_inspect,
            "btn_hetzner_networks_actions": self.action_manage,
            "btn_hetzner_networks_check": self.action_check,
            "btn_hetzner_networks_back": self.action_back,
        }.get(event.button.id)
        if action is not None:
            action()

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        event.stop()
        self.action_inspect()

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if self._detail_id is not None and self._detail_id != self._selected_id():
            self._set_detail(None)
        self._sync_actions()

    def action_back(self) -> None:
        if self._busy:
            return
        if self._from_manager:
            self.dismiss()
        else:
            self.app.post_message(Sidebar.NavigationRequested("nav_hetzner_manage"))

    def action_refresh(self) -> None:
        self._refresh_networks(selected_id=self._selected_id())

    def _refresh_networks(self, *, selected_id: int | None = None, result: dict | None = None) -> None:
        self._request += 1
        self._networks = []
        self._set_detail(None)
        self._render_table()
        service = self._project_service()
        if service is None:
            self._set_status(_UNAVAILABLE, error=True)
            return
        if result is None:
            self._set_status(_LOADING_NETWORKS)
        else:
            self._show_result(result)
        self.run_worker(
            self._load_networks(service, self._account, self._request, selected_id),
            group="hetzner_network_read", name="hetzner_networks_list", exclusive=True,
        )

    def action_inspect(self) -> None:
        network_id = self._selected_id()
        service = self._project_service()
        if network_id is None or service is None or not self._project_selected(self._account):
            return
        self._request += 1
        self._set_detail(network_id, status=tr("Loading network details…"))
        self.run_worker(
            self._load_detail(service, self._account, self._request, network_id),
            group="hetzner_network_read", name="hetzner_networks_detail", exclusive=True,
        )

    def _selected_id(self) -> int | None:
        index = self.query_one(DataTable).cursor_row
        return self._networks[index]["id"] if 0 <= index < len(self._networks) else None

    def _project_service(self) -> HetznerService | None:
        if self._account and registry_for(self.app, "hetzner") is None:
            return None
        try:
            return account_service(self.app, "hetzner", self._account)
        except UnknownAccountError:
            return None

    def _project_selected(self, account: str) -> bool:
        if not self.is_attached or self.is_being_dismantled() or self._account != account:
            return False
        selected = self.query_one("#hetzner_networks_project_select", Select).value
        return selected == account or (selected is Select.NULL and not account)

    def _same_project(self, account: str, service: HetznerService) -> bool:
        return self._project_selected(account) and self._project_service() is service

    def _is_current(self, account: str, service: HetznerService, request: int) -> bool:
        return request == self._request and self._same_project(account, service)

    async def _load_networks(
        self, service: HetznerService, account: str, request: int, selected_id: int | None,
    ) -> None:
        try:
            networks = await service.list_networks()
        except Exception:  # noqa: BLE001 — transport and optional SDK boundary
            if self._is_current(account, service, request):
                message = tr("Could not load networks. Press {key} to retry.", key="F5")
                if self._result is not None:
                    self.notify(message, severity="error", markup=False)
                elif self._status_text() == _LOADING_NETWORKS:
                    self._set_status(message, error=True)
            return
        if not self._is_current(account, service, request):
            return
        self._networks = networks
        self._render_table(selected_id)
        if self._result is None and self._status_text() == _LOADING_NETWORKS:
            self._set_status(_inventory_status(networks))
        if selected_id is not None and any(row["id"] == selected_id for row in networks):
            self._set_detail(selected_id, status=tr("Loading network details…"))
            await self._load_detail(service, account, request, selected_id)

    async def _load_detail(
        self, service: HetznerService, account: str, request: int, network_id: int,
    ) -> None:
        try:
            detail = await service.get_network(network_id)
            if detail["id"] != network_id:
                raise HetznerError("Hetzner returned a different network.")  # not-ui: caught below, never shown
            status = ""
        except Exception:  # noqa: BLE001 — transport and optional SDK boundary
            detail, status = None, tr("Could not load network details. Inspect the network to retry.")
        if self._is_current(account, service, request) and self._selected_id() == network_id:
            self._set_detail(network_id, detail, status)

    def _render_table(self, selected_id: int | None = None) -> None:
        table = self.query_one(DataTable)
        table.clear()
        for row in self._networks:
            network_id = redact_network_value(self.app, row["id"], identifier=True)
            name = redact_network_value(self.app, row["name"])
            ip_range = redact_network_address(self.app, row["ip_range"])
            table.add_row(cell(network_id), cell(name), cell(ip_range), key=str(row["id"]))
        if selected_id is not None and any(row["id"] == selected_id for row in self._networks):
            table.move_cursor(row=table.get_row_index(str(selected_id)), scroll=False)
        self._sync_actions()

    def _set_detail(self, network_id: int | None, detail: dict | None = None, status: str = _DETAIL_PROMPT) -> None:
        panel = self.query_one("#hetzner_networks_detail_panel", VerticalScroll)
        if self._detail_id != network_id:
            panel.scroll_home(animate=False)
        self._detail_id = network_id
        self._detail = detail
        self._detail_status = status
        self._render_detail()

    def _render_detail(self) -> None:
        widget = self.query_one("#hetzner_networks_detail", Static)
        if self._detail is None:
            widget.update(self._detail_status)
        else:
            widget.update(literal(self.redact_detail(self._detail)))

    def redact_detail(self, network: dict) -> str:
        ip_range = redact_network_address(self.app, network["ip_range"])
        protection = tr("Deletion protected: Yes") if network.get("delete_protected") else tr("Deletion protected: No")
        subnets = [redact_network_subnet(self.app, item) for item in network["subnets"]]
        routes = [
            tr(
                "{destination} via {gateway}",
                destination=redact_network_address(self.app, item["destination"]),
                gateway=redact_network_address(self.app, item["gateway"]),
            ) for item in network["routes"]
        ]
        members = [redact_network_member(self.app, member) for member in network["members"]]
        headers = [tr("Range: {range}", range=ip_range), protection]
        sections = (
            (trn("Subnets ({count})", "Subnets ({count})", count=len(subnets)), subnets),
            (trn("Routes ({count})", "Routes ({count})", count=len(routes)), routes),
            (trn("Members ({count})", "Members ({count})", count=len(members)), members),
        )
        for heading, values in sections:
            headers.extend(("", heading, *(values or [trc("empty list", "None")])))
        return "\n".join(headers)

    def refresh_after_demo_toggle(self) -> None:
        show_account_labels(self.query_one(AccountPicker))
        self._render_table(self._selected_id())
        self._render_detail()
        if self._result is not None:
            self._show_result(self._result)
        elif self._error is not None:
            self._show_error(self._error)

    def action_new(self) -> None:
        self._start_write(None)

    def action_manage(self) -> None:
        if (network_id := self._selected_id()) is not None:
            self._start_write(network_id)

    def _start_write(self, network_id: int | None) -> None:
        service = self._project_service()
        if self._busy or service is None or not self._project_selected(self._account):
            return
        if network_id is not None and self._pending_delete(network_id):
            return
        self._busy = True
        self._sync_actions()
        self.run_worker(self._review_and_write(service, self._account, network_id), group="hetzner_network_write")

    async def _review_and_write(self, service: HetznerService, account: str, network_id: int | None) -> None:
        request = self._request

        def is_current() -> bool:
            return self._is_current(account, service, request) and (
                network_id is None or self._selected_id() == network_id
            )

        try:
            if network_id is None:
                network, operation = None, "create"
            else:
                self._set_status(tr("Loading network actions…"))
                network = await service.get_network(network_id)
                if not is_current():
                    return
                if network["id"] != network_id:
                    raise HetznerError(tr("Hetzner returned a different network. Select the network again."))
                operation = await self.app.push_screen_wait(HetznerNetworkActionsModal(account, network))
            if operation is None or not is_current():
                return
            arguments = await self._collect_arguments(service, account, operation, network, is_current)
            if arguments is None or not is_current():
                return
            self._set_status(tr("Preparing network review…"))
            preview = await service.prepare_network_action(operation, **arguments)
            if preview["operation"] != operation or preview["network"].get("id") != network_id:
                raise HetznerError(tr("Hetzner returned a different network review. Select the network again."))
            if not is_current():
                return
            draft = _NetworkOperation(
                account, service, operation, preview["arguments"], preview["network"]["name"],
            )
            self._check_conflicts(draft)
            if not await self.app.push_screen_wait(HetznerNetworkConfirmation(account, preview)):
                return
            if not is_current():
                return
            self._set_status(tr("Submitting network operation…"))
            receipt = await self._submit(draft, preview, arguments)
            if self._same_project(account, service):
                self._record_result(receipt)
        except Exception as exc:  # noqa: BLE001 — screen API boundary
            if is_current():
                self._show_error(exc)
        finally:
            self._finish_operation(account, service)

    async def _collect_arguments(
        self, service: HetznerService, account: str, operation: str,
        network: dict | None, is_current: Callable[[], bool],
    ) -> dict | None:
        arguments = {"network_id": network["id"]} if network is not None else {}
        if operation == "delete":
            return arguments
        self._set_status(tr("Loading network form…"))
        choices = await _network_choices(service, operation, network)
        if not is_current():
            return None
        fields = await self.app.push_screen_wait(HetznerNetworkForm(account, operation, network, choices))
        return {**arguments, **fields} if fields is not None else None

    async def _submit(
        self, pending: _NetworkOperation, preview: dict, arguments: dict,
    ) -> dict:
        self._check_conflicts(pending)
        operations = _OPERATIONS.setdefault(self.app, [])
        operations.append(pending)

        async def submit_and_remember() -> dict:
            try:
                receipt = await pending.service.apply_network_action(pending.operation, expected=preview, **arguments)
                if receipt["status"] in _PENDING:
                    pending.receipt = receipt
                return receipt
            finally:
                if pending.receipt is None:
                    operations.remove(pending)

        task = asyncio.create_task(submit_and_remember())
        task.add_done_callback(_observe_submission)
        return await asyncio.shield(task)

    def _project_operations(self) -> list[_NetworkOperation]:
        return [entry for entry in _OPERATIONS.get(self.app, []) if entry.account == self._account]

    def _check_conflicts(self, draft: _NetworkOperation) -> None:
        if any(_conflicts(entry, draft) for entry in self._project_operations()):
            raise HetznerError(tr("A related network operation is still unresolved. Use Check status."))

    def _pending_delete(self, network_id: int) -> bool:
        return any(
            entry.network_id == network_id and entry.operation == "delete"
            for entry in self._project_operations()
        )

    def _sync_actions(self) -> None:
        selected_id = self._selected_id()
        deleting = selected_id is not None and self._pending_delete(selected_id)
        self.query_one("#btn_hetzner_networks_new", Button).disabled = self._busy or self._project_service() is None
        self.query_one("#btn_hetzner_networks_inspect", Button).disabled = selected_id is None
        self.query_one("#btn_hetzner_networks_actions", Button).disabled = self._busy or selected_id is None or deleting
        check = self.query_one("#btn_hetzner_networks_check", Button)
        available = any(operation.receipt is not None for operation in self._project_operations())
        visibility_changed = check.has_class("hidden") == available
        check.set_class(not available, "hidden")
        check.disabled = self._busy
        if visibility_changed:
            self.query_one("#hetzner_networks_actions", ActionRow).request_fit()

    def action_check(self) -> None:
        service = self._project_service()
        if self._busy or service is None or not self._project_selected(self._account):
            return
        choices = [(entry, entry.receipt) for entry in self._project_operations() if entry.receipt is not None]
        if choices:
            self._busy = True
            self._sync_actions()
            self.run_worker(self._check_status(service, self._account, choices), group="hetzner_network_status")

    async def _check_status(
        self, service: HetznerService, account: str, choices: list[tuple[_NetworkOperation, dict]],
    ) -> None:
        request = self._request
        try:
            index = 0 if len(choices) == 1 else await self.app.push_screen_wait(
                HetznerNetworkStatusModal(account, [
                    receipt if entry.service is service else {"operation": entry.operation}
                    for entry, receipt in choices
                ]),
            )
            if index is None or not self._is_current(account, service, request):
                return
            entry, original = choices[index]
            operations = _OPERATIONS.setdefault(self.app, [])
            if entry not in operations or entry.receipt is not original:
                return
            self._set_status(tr("Checking network status…"))
            result = await service.get_network_action_status(original)
            if entry not in operations or entry.receipt is not original:
                return
            if result["status"] in _PENDING:
                entry.service = service
                entry.receipt = result
            else:
                operations.remove(entry)
            if self._same_project(account, service):
                self._record_result(result)
        except Exception as exc:  # noqa: BLE001 — screen API boundary
            if self._is_current(account, service, request):
                self._show_error(exc)
        finally:
            self._finish_operation(account, service)

    def _finish_operation(self, account: str, service: HetznerService) -> None:
        self._busy = False
        if self.is_attached and not self.is_being_dismantled():
            self._sync_actions()
            if self._same_project(account, service) and self._status_text() in {
                tr("Loading network actions…"), tr("Loading network form…"), tr("Preparing network review…"),
            }:
                self._set_status(_inventory_status(self._networks))

    def _record_result(self, receipt: dict) -> None:
        if receipt["status"] in _PENDING or receipt["status"] == "success":
            network_id = receipt.get("network_id") or receipt.get("observed_network_id")
            self._refresh_networks(selected_id=network_id, result=receipt)
        else:
            self._show_result(receipt)

    def _show_result(self, result: dict) -> None:
        status = result["status"]
        message = {
            "pending": tr("Network operation pending. Use Check status to refresh."),
            "unknown": tr("Network outcome unknown. Use Check status before submitting again."),
            "success": tr("Network operation completed."),
            "failed": tr("Hetzner reported a network operation failure."),
        }[status]
        identifier_lines = (
            ("network_id", lambda identifier: tr("Network: {identifier}.", identifier=identifier)),
            ("action_id", lambda identifier: tr("Action: {id}.", id=identifier)),
        )
        for key, line in identifier_lines:
            if (value := result.get(key)) is not None:
                message += f" {line(redact_network_value(self.app, value, identifier=True))}"
        observation = self.redact_observation(result)
        if observation:
            if result.get("error") and status in _PENDING:
                observation = tr("Last known observation: {observation}", observation=observation)
            message += f" {observation}"
        if status == "failed" and result.get("error") and not self.app.demo_mode:
            message += f" {single_line_text(str(result['error']))}"
        self._set_status(message, error=status == "failed")
        self._result = result

    def redact_observation(self, result: dict) -> str:
        observed = result.get("observed")
        operation = result["operation"]
        target = "subnet" if operation.endswith("_subnet") else "route" if operation.endswith("_route") else "network"
        present = {
            "subnet": tr("The subnet is present."),
            "route": tr("The route is present."),
            "network": tr("The network is present."),
        }
        absent = {
            "subnet": tr("The subnet is absent."),
            "route": tr("The route is absent."),
            "network": tr("The network is absent."),
        }
        observation = {
            "network_present": tr("Matching network observed."),
            "network_changed": tr("A network with this name has a different range."),
            "present": present[target],
            "absent": absent[target],
        }.get(observed, "")
        if (observed_id := result.get("observed_network_id")) is not None:
            identifier = redact_network_value(self.app, observed_id, identifier=True)
            line = tr("Observed network ID: {identifier}.", identifier=identifier)
            observation = f"{observation} {line}".strip()
        if member := result.get("member"):
            line = tr("Observed member: {member}.", member=redact_network_member(self.app, member))
            observation = f"{observation} {line}".strip()
        elif "member" in result and not observed and not result.get("error"):
            observation = tr("No matching network membership observed.")
        return observation

    def _show_error(self, error: Exception) -> None:
        message = tr("Hetzner could not complete the network request.")
        if isinstance(error, (HetznerError, ValueError)) and not self.app.demo_mode:
            message = single_line_text(str(error))
        self._set_status(message, error=True)
        self._error = error

    def _set_status(self, message: str, *, error: bool = False) -> None:
        self._result = None
        self._error = None
        self.query_one("#hetzner_networks_status", Static).update(literal(message, "$text-error" if error else "dim"))

    def _status_text(self) -> str:
        return self.query_one("#hetzner_networks_status", Static).render().plain


def _inventory_status(networks: list[dict]) -> str:
    if not networks:
        return tr("No networks in this project.")
    return trn("{count} network.", "{count} networks.", count=len(networks))


def _conflicts(prior: _NetworkOperation, draft: _NetworkOperation) -> bool:
    first, second = prior.operation, draft.operation
    if first == second == "create":
        return prior.arguments["name"] == draft.arguments["name"]
    if {first, second} == {"create", "delete"} and prior.network_name == draft.network_name:
        return True
    if prior.network_id is None or prior.network_id != draft.network_id:
        return False
    if "delete" in (first, second):
        return True
    if "create" in (first, second):
        return False  # The current exact network was independently observed and reviewed.
    if first.endswith("_subnet") and second.endswith("_subnet"):
        return ip_network(prior.arguments["ip_range"]).overlaps(ip_network(draft.arguments["ip_range"]))
    if first.endswith("_route") and second.endswith("_route"):
        return ip_network(prior.arguments["destination"]).overlaps(ip_network(draft.arguments["destination"]))
    if first in {"attach", "detach"} and second in {"attach", "detach"}:
        if prior.arguments["server_id"] == draft.arguments["server_id"]:
            return True
        return bool(prior.arguments.get("ip") and prior.arguments["ip"] == draft.arguments.get("ip"))
    if first.endswith("_route") or second.endswith("_route"):
        route, other = (prior, draft) if first.endswith("_route") else (draft, prior)
        gateway = route.arguments["gateway"]
        if other.operation.endswith("_subnet"):
            return ip_address(gateway) in ip_network(other.arguments["ip_range"])
        member = (other.receipt or {}).get("member") or {}
        addresses = {member.get("ip"), other.arguments.get("ip"), *(member.get("alias_ips") or [])}
        addresses.discard(None)
        return not addresses or gateway in addresses
    return True  # A membership change can depend on the subnet being changed.


async def _network_choices(service: HetznerService, operation: str, network: dict | None) -> list[dict]:
    if network is None:
        return []
    if operation == "add_subnet":
        zones: dict[str, list[str]] = {}
        for location in await service.list_locations():
            if zone := location.get("network_zone"):
                zones.setdefault(zone, []).append(location["name"])
        return [{"network_zone": zone, "locations": locations} for zone, locations in sorted(zones.items())]
    if operation == "attach":
        attached = {str(member["id"]) for member in network["members"] if member["type"] == "server"}
        return [server for server in await service.fetch_instances() if str(server["id"]) not in attached]
    if operation == "detach":
        return [member for member in network["members"] if member["type"] == "server"]
    if operation == "delete_subnet":
        return network["subnets"]
    if operation == "delete_route":
        return network["routes"]
    return []


def _observe_submission(task: asyncio.Task[dict]) -> None:
    if not task.cancelled():
        task.exception()
