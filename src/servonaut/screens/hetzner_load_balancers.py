"""Project-scoped Load Balancer inventory, changes and status checks."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, DataTable, Footer, Select, Static

from servonaut.config.accounts import HETZNER, primary_label
from servonaut.i18n import tr, trc
from servonaut.screens._compact_actions import sync_compact_buttons
from servonaut.screens._provider_accounts import (
    UnknownAccountError, account_service, provider_accounts, registry_for, show_account_labels, shown_label,
)
from servonaut.screens._hetzner_receipt_acknowledgement import HetznerReceiptAcknowledgement
from servonaut.screens.hetzner_load_balancer_dialogs import (
    ACTION_LABELS, HetznerLoadBalancerConfirmation, HetznerLoadBalancerForm, load_balancer_text, shown, visible_json,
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
    from servonaut.services.hetzner_service import HetznerService


_PROMPT = tr("Select a load balancer to inspect.")
_UNAVAILABLE = tr("Hetzner project unavailable. Check Settings → Hetzner.")
_PROVIDER_STATUS = {
    "running": trc("provider action status", "running"),
    "success": trc("provider action status", "success"),
    "error": trc("provider action status", "error"),
    "pending": trc("provider action status", "pending"),
    "unknown": trc("provider action status", "unknown"),
    "failed": trc("provider action status", "failed"),
    "partial": trc("provider action status", "partial"),
    "unchanged": trc("provider action status", "unchanged"),
}


def _operation_label(receipt: dict) -> str:
    return ACTION_LABELS.get(receipt["operation"], tr("Load balancer change"))


def _status_word(status: str) -> str:
    return _PROVIDER_STATUS.get(status, status)


class HetznerLoadBalancerChoices(ModalScreen[str | int | tuple[int, str] | None]):
    VERTICAL_BREAKPOINTS = DIALOG_VERTICAL_BREAKPOINTS
    BINDINGS = [Binding("escape", "back", tr("Back")), Binding("ctrl+e,ctrl+shift+d", "demo", show=False, priority=True)]
    DEFAULT_CSS = """
    HetznerLoadBalancerChoices Select { width: 1fr; }
    HetznerLoadBalancerChoices DialogBody > Button { width: 1fr; }
    """

    def __init__(self, account: str, *, balancer: dict | None = None, pending: list[dict] | None = None) -> None:
        super().__init__(classes="dialog-screen")
        self._account = account
        self._balancer = balancer
        self._pending = pending

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield DialogNotificationSpace()
        pending = self._pending is not None
        yield DialogFrame(
            heading=Static(tr("Pending operations") if pending else tr("Manage load balancer")),
            body=DialogBody(Static(self._scope(), id="hetzner_load_balancer_choices_scope"), *self._options()),
            actions=DialogActions(Button(tr("Back"), id="btn_hetzner_load_balancer_back"),
                                  *([Button(tr("Acknowledge…"), id="btn_hetzner_load_balancer_acknowledge",
                                            disabled=getattr(self.app, "demo_mode", False)),
                                     Button(tr("Check status"), id="btn_hetzner_load_balancer_check_status",
                                            variant="primary")]
                                    if pending else ())),
        )
        yield Footer()

    def _scope(self):
        project = shown_label(self.app, self._account) if self._account else tr("Default")
        if self._balancer:
            return literal(tr("Project · {project} · {name}", project=project,
                              name=shown(self.app, self._balancer["name"])))
        return literal(tr("Project · {project}", project=project))

    def _pending_options(self) -> list[tuple]:
        return [(literal(f"{_operation_label(row)} · {shown(self.app, row['target'], identifier=True)} · "
                         f"{_status_word(row['status'])}"), index)
                for index, row in enumerate(self._pending or [])]

    def _options(self) -> tuple:
        if self._pending is not None:
            return (Select(self._pending_options(), allow_blank=False, id="hetzner_load_balancer_pending_receipt"),)
        balancer = self._balancer
        assert balancer is not None
        has_listener = bool(balancer["services"])
        has_network = bool(balancer["private_networks"])
        has_server = any(target["type"] == "server" for target in balancer["targets"])
        has_private_target = any(target.get("use_private_ip") is True for target in balancer["targets"])
        available = {
            "add_service": True, "update_service": has_listener, "delete_service": has_listener,
            "add_target": True, "remove_target": has_server, "attach_network": not has_network,
            "detach_network": has_network and not has_private_target, "delete": balancer["delete_protected"] is False,
        }
        choices = [Button(ACTION_LABELS[op], id=f"btn_hetzner_load_balancer_{op}", disabled=not enabled)
                   for op, enabled in available.items()]
        if has_private_target:
            choices.append(Static(tr("Remove private targets before detaching the network.")))
        if balancer["delete_protected"] is not False:
            choices.append(Static(tr("Deletion requires verified disabled protection.")))
        return tuple(choices)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        button = event.button.id or ""
        if button == "btn_hetzner_load_balancer_back":
            self.action_back()
        elif button == "btn_hetzner_load_balancer_check_status":
            self.dismiss(self.query_one("#hetzner_load_balancer_pending_receipt", Select).value)
        elif button == "btn_hetzner_load_balancer_acknowledge":
            if not event.button.disabled:
                index = self.query_one("#hetzner_load_balancer_pending_receipt", Select).value
                if type(index) is int:
                    self.dismiss((index, "acknowledge"))
        elif not event.button.disabled:
            self.dismiss(button.removeprefix("btn_hetzner_load_balancer_"))

    def action_back(self) -> None:
        self.dismiss(None)

    def action_demo(self) -> None:
        self.app.action_toggle_demo()

    def refresh_after_demo_toggle(self) -> None:
        for scope in self.query("#hetzner_load_balancer_choices_scope").results(Static):
            scope.update(self._scope())
        for picker in self.query("#hetzner_load_balancer_pending_receipt").results(Select):
            choice = picker.value
            picker.set_options(self._pending_options())
            picker.value = choice
        for button in self.query("#btn_hetzner_load_balancer_acknowledge").results(Button):
            button.disabled = getattr(self.app, "demo_mode", False)


class HetznerLoadBalancersScreen(WorkspaceScreen):
    AUTO_FOCUS = "#hetzner_load_balancers_table"
    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 56
    CONTENT_NARROW_WIDTH = 104
    VERTICAL_BREAKPOINTS = [(0, "-short"), (32, "-tall")]
    BINDINGS = [Binding("escape", "back", tr("Back")), Binding("f5", "refresh", tr("Refresh"))]

    def __init__(self, account: str | None = None) -> None:
        super().__init__()
        self._account = account or ""
        self._revision = 0
        self._working = self._loading = False
        self._rows: list[dict] = []
        self._pending: list[dict] = []
        self._detail: dict | None = None
        self._result: dict | None = None
        self._detail_status = _PROMPT
        self._error: tuple[str, str] | None = None
        self._status = tr("Loading load balancers…")

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls(tr("Hetzner load balancers"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            with Vertical(id="hetzner_load_balancers_workspace", classes="workspace-content provider-inspect provider-inspect-rows"):
                yield Static(tr("Hetzner load balancers"), classes="screen-title")
                yield AccountPicker(provider_accounts(self.app, HETZNER), value=self._account, label=tr("Project"),
                                    id="hetzner_load_balancers_project", always_show=True)
                yield ActionRow(
                    ActionButton(tr("Create"), role="primary", id="btn_hetzner_load_balancers_create", disabled=True),
                    ActionButton(tr("Inspect"), "enter", id="btn_hetzner_load_balancers_inspect", disabled=True),
                    ActionButton(tr("Manage"), id="btn_hetzner_load_balancers_manage", disabled=True),
                    ActionButton(tr("Pending operations"), short=trc("short button label", "Pending"),
                                 id="btn_hetzner_load_balancers_pending", disabled=True),
                    ActionButton(tr("Refresh"), "f5", id="btn_hetzner_load_balancers_refresh"),
                    ActionButton(tr("Back"), "esc", id="btn_hetzner_load_balancers_back"), id="hetzner_load_balancers_actions",
                    classes="provider-inspect-copy",
                )
                yield Static(self._status, id="hetzner_load_balancers_status", classes="provider-inspect-copy")
                with Horizontal(id="hetzner_load_balancers_body", classes="provider-inspect-body"):
                    table = RedrawnTable(
                        id="hetzner_load_balancers_table", zebra_stripes=True, cursor_type="row",
                        classes="provider-inspect-list",
                    )
                    table.border_title = tr("Project load balancers")
                    yield table
                    detail = VerticalScroll(
                        Static(id="hetzner_load_balancers_detail", classes="provider-inspect-copy"),
                        id="hetzner_load_balancers_detail_panel", classes="provider-inspect-panel",
                    )
                    detail.border_title = tr("Details and action status")
                    yield detail
        yield Footer()

    def on_mount(self) -> None:
        if self.is_being_dismantled():
            return
        self.query_one(DataTable).add_columns(tr("ID"), tr("Name"), tr("Location"), tr("Listeners"), tr("Targets"))
        picker = self.query_one(AccountPicker)
        if not self._account:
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

    def _current(self, service: HetznerService, revision: int) -> bool:
        if not self.is_attached or self.is_being_dismantled() or revision != self._revision:
            return False
        select = list(self.query(AccountPicker).results(AccountPicker))
        return bool(select and select[0].account == self._account and self._project() is service)

    def on_account_picker_changed(self, event: AccountPicker.Changed) -> None:
        if event.account == event.picker.account and event.account != self._account:
            self._account = event.account
            self._working = False
            self._refresh()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        name = (event.button.id or "").removeprefix("btn_hetzner_load_balancers_")
        if name == "back":
            self.action_back()
        elif name == "refresh":
            self.action_refresh()
        elif name in {"create", "inspect", "manage", "pending"}:
            self._start(name)

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.data_table.id == "hetzner_load_balancers_table":
            event.stop()
            self._start("inspect")

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if self.is_being_dismantled() or not self.is_attached:
            return
        if self._detail is not None and self._detail["id"] != self._selected():
            self._detail, self._detail_status = None, _PROMPT
            self._render_detail()
        self._sync_buttons()

    def action_back(self) -> None:
        self.app.pop_screen()

    def action_refresh(self) -> None:
        if not self._working:
            self._refresh()

    def _refresh(self, *, preferred: int | None = None, result: dict | None = None) -> None:
        self._revision += 1
        service = self._project()
        self._rows, self._pending = [], []
        self._detail, self._result = None, result
        self._detail_status, self._error = _PROMPT, None
        self._status = tr("Loading load balancers…") if service else _UNAVAILABLE
        self._loading = service is not None
        self._render_workspace(preferred)
        if service is not None:
            self.run_worker(self._load(service, self._revision, preferred), group="load-balancer inventory", exclusive=True)

    async def _load(self, service: HetznerService, revision: int, preferred: int | None) -> None:
        rows, pending = await asyncio.gather(service.list_load_balancers(), service.list_pending_load_balancer_actions(),
                                             return_exceptions=True)
        if not self._current(service, revision):
            return
        self._loading = False
        if isinstance(rows, Exception):
            self._error = (tr("Could not load load balancers. Refresh to retry."), str(rows))
        else:
            self._rows = rows
            self._status = (
                tr("Load balancers · {total}", total=len(rows)) if rows else tr("No load balancers in this project.")
            )
        if isinstance(pending, Exception):
            self._error = self._error or (tr("Could not read pending operations."), str(pending))
        else:
            self._pending = pending
        self._render_workspace(preferred)

    def _selected(self) -> int | None:
        row = self.query_one(DataTable).cursor_row
        return self._rows[row]["id"] if 0 <= row < len(self._rows) else None

    def _blocked(self, identifier: int | None) -> bool:
        return identifier is not None and any(
            row.get("load_balancer_id") == identifier and row.get("status") in {"pending", "unknown"}
            for row in self._pending
        )

    def _render_workspace(self, selected: int | None = None) -> None:
        table = self.query_one(DataTable)
        table.clear()
        for row in self._rows:
            table.add_row(cell(shown(self.app, row["id"], identifier=True)), cell(shown(self.app, row["name"])),
                          cell(row["location"]), cell(len(row["services"])), cell(len(row["targets"])), key=str(row["id"]))
        if selected is not None and any(row["id"] == selected for row in self._rows):
            table.move_cursor(row=table.get_row_index(str(selected)), scroll=False)
        self._redraw()

    def _redraw(self) -> None:
        status = self._status
        if self._error:
            headline, detail = self._error
            status = headline if self.app.demo_mode else f"{headline} {single_line_text(detail)}"
        self.query_one("#hetzner_load_balancers_status", Static).update(literal(status, "$text-error" if self._error else "dim"))
        self._render_detail()
        self._sync_buttons()

    def _render_detail(self) -> None:
        if self._result is not None:
            body = self._result_text(self._result)
        elif self._detail is not None:
            body = load_balancer_text(self.app, self._detail)
        else:
            body = self._detail_status
        self.query_one("#hetzner_load_balancers_detail", Static).update(literal(body))

    def _result_text(self, result: dict) -> str:
        state = result["status"]
        lines = [f"{_operation_label(result)} · {_status_word(state)}"]
        if (result.get("operator_disposition") or {}).get("fence_active") is False:
            lines.append(tr("Receipt acknowledged locally. Review any later change separately."))
        acknowledgement = {
            True: tr("Request · Accepted"), False: tr("Request · Rejected"), None: tr("Request · Unconfirmed"),
        }
        lines.append(acknowledgement[result.get("accepted")])
        if result["operation"] == "delete" and state == "pending":
            lines.append(tr("Deletion pending. Use Check status to verify resource removal."))
        if result.get("action_status") is not None:
            lines.append(tr("Provider action · {status}", status=_status_word(result["action_status"])))
        if "target_health" in result:
            health = result["target_health"]
            observed = visible_json(self.app, health) if health else tr("No observation available.")
            lines.extend(("", tr("Observed target health"), observed))
        if result.get("load_balancer_id") is not None:
            lines.append(tr("Load balancer ID · {id}", id=shown(self.app, result["load_balancer_id"], identifier=True)))
        if result.get("action_id") is not None:
            lines.append(tr("Action ID · {id}", id=shown(self.app, result["action_id"], identifier=True)))
        if result.get("marker") is not None:
            lines.append(tr("Recovery marker · {marker}", marker=shown(self.app, result["marker"], identifier=True)))
        if result.get("load_balancer") is not None:
            lines.extend(("", tr("Observed configuration"), load_balancer_text(self.app, result["load_balancer"])))
        elif result.get("observed_load_balancer") is not None:
            lines.extend(("", tr("Observed candidate"), load_balancer_text(self.app, result["observed_load_balancer"])))
        if result.get("error") and not self.app.demo_mode:
            lines.append(single_line_text(result["error"]))
        return "\n".join(lines)

    def _sync_buttons(self) -> None:
        selected = self._selected()
        ready = self._project() is not None and not (self._working or self._loading)
        enabled = {"create": ready, "inspect": ready and selected is not None,
                   "manage": ready and selected is not None and not self._blocked(selected),
                   "pending": ready and bool(self._pending), "refresh": not self._working}
        for action, active in enabled.items():
            self.query_one(f"#btn_hetzner_load_balancers_{action}", Button).disabled = not active

    def refresh_after_demo_toggle(self) -> None:
        if self.is_attached and not self.is_being_dismantled():
            show_account_labels(self.query_one(AccountPicker))
            self._render_workspace(self._selected())

    def _start(self, action: str) -> None:
        service = self._project()
        selected = self._selected()
        if service is None or self._working or self._loading or not self._current(service, self._revision):
            return
        self._working = True
        self._error = None
        self._status = tr("Loading project details…")
        self._redraw()
        self.run_worker(self._run_action(action, service, self._revision, selected), group="load-balancer operation")

    async def _run_action(self, action: str, service: HetznerService, revision: int, selected: int | None) -> None:
        result = None
        try:
            if action == "pending":
                result = await self._check_pending(service, revision)
            elif action == "create":
                result = await self._review("create", service, revision)
            elif selected is not None:
                result = await self._inspect(action, selected, service, revision)
        except Exception as exc:
            if self._current(service, revision):
                self._error = (tr("Could not complete the load balancer operation."), str(exc))
        finally:
            if self._current(service, revision):
                self._working = False
                if result is None:
                    self._status = (
                        tr("Load balancer details ready.") if self._detail is not None else tr("No change submitted.")
                    )
                    self._redraw()
                else:
                    self._refresh(preferred=result.get("load_balancer_id") or selected, result=result)

    async def _inspect(self, action: str, identifier: int, service: HetznerService, revision: int) -> dict | None:
        self._result, self._detail = None, None
        self._detail_status = tr("Loading load balancer…")
        self._render_detail()
        balancer = await service.get_load_balancer(identifier)
        if not self._current(service, revision) or self._selected() != identifier:
            return None
        if balancer["id"] != identifier:
            raise ValueError(tr("Hetzner returned a different load balancer."))
        self._detail = balancer
        self._render_detail()
        self.query_one("#hetzner_load_balancers_detail_panel", VerticalScroll).scroll_home(animate=False)
        if action != "manage" or self._blocked(identifier):
            return None
        operation = await self.app.push_screen_wait(HetznerLoadBalancerChoices(self._account, balancer=balancer))
        return await self._review(operation, service, revision, balancer) if operation else None

    async def _form_options(self, operation: str, service: HetznerService, balancer: dict | None) -> dict:
        if operation == "create":
            types, locations = await asyncio.gather(service.list_load_balancer_types(), service.list_locations())
            return {"types": types, "locations": locations}
        if operation in {"add_service", "update_service"}:
            return {"certificates": await service.list_load_balancer_certificates()}
        if operation.endswith("_network"):
            return {"networks": await service.list_networks()}
        if operation == "remove_target" and balancer is not None:
            identifiers = [row["server_id"] for row in balancer["targets"] if row.get("type") == "server"]
            rows = await asyncio.gather(*(service.get_network_server(server_id) for server_id in identifiers), return_exceptions=True)
            return {"target_servers": {row["id"]: row["name"] for row in rows if isinstance(row, dict)}}
        return {}

    async def _review(self, operation: str, service: HetznerService, revision: int, balancer: dict | None = None) -> dict | None:
        if not self._current(service, revision):
            return None
        if operation == "delete" and balancer is not None:
            arguments = {"load_balancer_id": balancer["id"]}
        else:
            options = await self._form_options(operation, service, balancer)
            if not self._current(service, revision):
                return None
            arguments = await self.app.push_screen_wait(HetznerLoadBalancerForm(self._account, operation, balancer, options=options))
        if arguments is None or not self._current(service, revision):
            return None
        if operation == "add_target":
            identifier = arguments.pop("server")
            server = await service.get_network_server(int(identifier) if identifier.isascii() and identifier.isdecimal() else identifier)
            arguments["server_id"] = server["id"]
        if not self._current(service, revision):
            return None
        self._status = tr("Preparing load balancer review…")
        self._redraw()
        preview = await service.prepare_load_balancer_action(operation, **arguments)
        if not self._current(service, revision):
            return None
        confirmed = await self.app.push_screen_wait(HetznerLoadBalancerConfirmation(self._account, preview))
        if not confirmed or not self._current(service, revision):
            return None
        self._status = tr("Submitting the reviewed load balancer change…")
        self._redraw()
        task = asyncio.create_task(service.apply_load_balancer_action(operation, expected=preview, **arguments))
        task.add_done_callback(_observe_submission)
        return await asyncio.shield(task)

    async def _check_pending(self, service: HetznerService, revision: int) -> dict | None:
        pending = self._pending
        if not pending:
            return None
        selection = await self.app.push_screen_wait(HetznerLoadBalancerChoices(self._account, pending=pending))
        if not self._current(service, revision):
            return None
        if isinstance(selection, tuple):
            return await self._acknowledge_pending(service, revision, pending[selection[0]])
        if not isinstance(selection, int):
            return None
        receipt = pending[selection]
        self._status = tr("Checking the provider action and current configuration…")
        self._redraw()
        return await service.get_load_balancer_action_status(receipt["operation"], receipt["target"], marker=receipt["marker"])

    async def _acknowledge_pending(self, service: HetznerService, revision: int, receipt: dict) -> dict | None:
        account = self._account or primary_label(HETZNER, self.app.config_manager.get())
        marker = receipt["marker"]

        def current() -> bool:
            return self._current(service, revision) and not getattr(self.app, "demo_mode", False)

        if not current():
            return None
        self._status = tr("Preparing load balancer acknowledgement…")
        self._redraw()
        review = await service.prepare_load_balancer_acknowledgement(marker, account=account)
        if not current():
            return None
        confirmed = await self.app.push_screen_wait(HetznerReceiptAcknowledgement(
            review, repeat_warning=tr("The earlier request may already have incurred charges. "
                                      "Repeating it could duplicate the change or add charges."),
        ))
        if not confirmed or not current():
            return None
        return await service.acknowledge_load_balancer_receipt(
            marker, account=account, review=review, confirmation=review["confirmation_target"], surface="tui",
        )


def _observe_submission(task: asyncio.Task) -> None:
    if not task.cancelled():
        task.exception()
