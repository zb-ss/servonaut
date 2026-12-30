"""Manage the spread placement groups in one Hetzner Cloud project."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Coroutine
from dataclasses import dataclass, field
from typing import Any, TYPE_CHECKING
from weakref import WeakKeyDictionary

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, ScrollableContainer, Vertical
from textual.content import Content
from textual.widgets import Button, Footer, Input, Label, Select, Static

from servonaut.i18n import tr, trn
from servonaut.screens._hetzner_placement_display import PlacementConfirmation, placement_display
from servonaut.screens._provider_accounts import (
    hetzner_token_problem,
    UnknownAccountError, account_service, registry_for, show_account_labels, shown_label,
)
from servonaut.utils.markup import inert_text, literal, message_content
from servonaut.widgets.account_picker import AccountPicker
from servonaut.widgets.action_button import ActionButton, ActionRow
from servonaut.widgets.busy_indicator import BusyIndicator
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen

if TYPE_CHECKING:
    from textual.app import App
    from servonaut.services.hetzner_service import HetznerService


_BUTTON_ACTIONS = {
    "btn_placement_create": "create",
    "btn_placement_add": "add_server",
    "btn_placement_remove": "remove_server",
    "btn_placement_delete": "delete",
}
_CONFIRM_LABELS = {
    "create": (tr("Create placement group"), "create", tr("Create group")),
    "add_server": (tr("Add server to placement group"), "add", tr("Add server")),
    "remove_server": (tr("Remove server from placement group"), "remove", tr("Remove server")),
    "delete": (tr("Delete empty placement group"), "delete", tr("Delete group")),
}
_RESULT_LABELS = {
    "create": tr("Group creation"), "add_server": tr("Server assignment"),
    "remove_server": tr("Server removal"), "delete": tr("Group deletion"),
}
_RESULT_SENTENCES = {
    "create": {
        "success": tr("Group creation completed."), "failed": tr("Group creation failed."),
        "pending": tr("Group creation is pending."), "unknown": tr("Group creation was not confirmed."),
        "reconciled": tr("Group creation matches the reviewed result in Hetzner."),
    },
    "add_server": {
        "success": tr("Server assignment completed."), "failed": tr("Server assignment failed."),
        "pending": tr("Server assignment is pending."), "unknown": tr("Server assignment was not confirmed."),
        "reconciled": tr("Server assignment matches the reviewed result in Hetzner."),
    },
    "remove_server": {
        "success": tr("Server removal completed."), "failed": tr("Server removal failed."),
        "pending": tr("Server removal is pending."), "unknown": tr("Server removal was not confirmed."),
        "reconciled": tr("Server removal matches the reviewed result in Hetzner."),
    },
    "delete": {
        "success": tr("Group deletion completed."), "failed": tr("Group deletion failed."),
        "pending": tr("Group deletion is pending."), "unknown": tr("Group deletion was not confirmed."),
        "reconciled": tr("Group deletion matches the reviewed result in Hetzner."),
    },
}
_PENDING = {"pending", "unknown"}


@dataclass(frozen=True, eq=False)
class _Project:
    account: str
    service: HetznerService

    def __hash__(self) -> int:
        return hash((self.account, id(self.service)))

    def __eq__(self, other: object) -> bool:
        return isinstance(other, _Project) and self.account == other.account and self.service is other.service


@dataclass(frozen=True)
class _ActionResult:
    receipt: dict
    prefix: str = ""
    check_error: str = ""


@dataclass(frozen=True)
class _Notice:
    message: str
    error: str = ""


@dataclass(eq=False)
class _Write:
    project: _Project
    operation: str
    group_id: int | None
    server_id: int | None
    source_id: int | None
    name: str
    result: _ActionResult | None = None
    submitting: bool = False
    worker_finished: bool = False

    @property
    def groups(self) -> set[int]:
        receipt = self.result.receipt if self.result is not None else {}
        identifiers = {self.group_id, self.source_id, receipt.get("group_id"), receipt.get("observed_group_id")}
        return {identifier for identifier in identifiers if identifier is not None}

    def overlaps(self, other: _Write) -> bool:
        if self.project.account != other.project.account:
            return False
        if self.server_id is not None and self.server_id == other.server_id:
            return True
        if self.name and other.name and self.name.casefold() == other.name.casefold():
            return True
        return "delete" in (self.operation, other.operation) and bool(self.groups & other.groups)


@dataclass
class _Session:
    results: dict[_Project, _Notice | _ActionResult] = field(default_factory=dict)
    writes: list[_Write] = field(default_factory=list)


_SESSIONS: WeakKeyDictionary[App, _Session] = WeakKeyDictionary()


class HetznerPlacementGroupsScreen(WorkspaceScreen):
    """Review group operations against the project currently on screen."""

    AUTO_FOCUS = "#placement_group"
    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 56
    CONTENT_NARROW_WIDTH = 76
    BINDINGS = [Binding("escape", "back", tr("Back")), Binding("f5", "refresh", tr("Refresh"))]

    def __init__(self, account: str | None = None) -> None:
        super().__init__()
        self._account = account or ""
        self._initial_account = self._account
        self._generation = 0
        self._loading = False
        self._working = False
        self._groups: list[dict] = []
        self._group: dict | None = None
        self._servers: list[dict] = []
        self._status = ""
        self._problem = ""

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls(tr("Hetzner placement groups"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            yield ScrollableContainer(
                Static(tr("Hetzner placement groups"), classes="screen-title"),
                AccountPicker.for_provider(registry_for(self.app, "hetzner"), "hetzner",
                                           value=self._account or None, id="placement_account"),
                BusyIndicator(id="placement_busy"),
                Static("", id="placement_status", markup=False),
                Static("", id="placement_result", markup=False),
                Select([], prompt=tr("Operation to check"), id="placement_pending"),
                Vertical(
                    Label(tr("Spread group")),
                    Select([], prompt=tr("Choose a group"), id="placement_group"),
                    Static("", id="placement_details", markup=False),
                    Label(tr("Server")),
                    Select([], prompt=tr("Choose a server"), id="placement_server"),
                    Static("", id="placement_eligibility", markup=False),
                    ActionRow(
                        ActionButton(tr("Add server"), id="btn_placement_add", role="primary"),
                        ActionButton(tr("Remove server"), id="btn_placement_remove"),
                        ActionButton(tr("Delete group"), id="btn_placement_delete", role="error"),
                        classes="placement-buttons",
                    ),
                    classes="placement-section",
                ),
                Vertical(
                    Label(tr("New spread group")),
                    Horizontal(
                        Input(placeholder=tr("Group name"), id="placement_name"),
                        ActionButton(tr("Create group"), id="btn_placement_create", role="primary"),
                        classes="placement-new-group",
                    ),
                    classes="placement-section",
                ),
                ActionRow(
                    ActionButton(tr("Refresh"), "f5", id="btn_placement_refresh"),
                    ActionButton(tr("Check status"), id="btn_placement_check"),
                    ActionButton(tr("Back"), "esc", id="btn_placement_back"),
                    classes="placement-buttons",
                ),
                id="placement_workspace", classes="workspace-content",
            )
        yield Footer()

    def on_mount(self) -> None:
        self._account = self._initial_account or self.query_one(AccountPicker).account
        self.refresh_after_demo_toggle()
        self.action_refresh()

    def _project(self) -> _Project | None:
        if self._account and registry_for(self.app, "hetzner") is None:
            return None
        try:
            service = account_service(self.app, "hetzner", self._account)
        except UnknownAccountError:
            return None
        return _Project(self._account, service) if service is not None else None

    def _session(self) -> _Session:
        return _SESSIONS.setdefault(self.app, _Session())

    def _pending(self) -> list[_Write]:
        return [entry for entry in self._session().writes if entry.project.account == self._account and entry.result]

    def _draft(self, project: _Project, operation: str) -> _Write:
        group_id = self._group["id"] if self._group else None
        server = self._selected_server() if operation in {"add_server", "remove_server"} else None
        source = server.get("placement_group_id") if server and operation == "add_server" else None
        name = self.query_one("#placement_name", Input).value.strip() if operation == "create" else ""
        return _Write(project, operation, group_id if not name else None, server["id"] if server else None, source, name)

    def _conflicts(self, draft: _Write) -> bool:
        return any(entry.overlaps(draft) for entry in self._session().writes)

    def _is_current(self, project: _Project) -> bool:
        if not self._can_draw():
            return False
        current = self._project()
        return (current is not None and current.service is project.service
                and self.query_one(AccountPicker).account == project.account == current.account)

    def _can_draw(self) -> bool:
        return self.is_attached and not self.is_being_dismantled() and bool(self.query(AccountPicker))

    def refresh_after_demo_toggle(self) -> None:
        show_account_labels(self.query_one(AccountPicker))
        self.query_one("#placement_name", Input).password = bool(getattr(self.app, "demo_mode", False))
        self._render_groups(self.query_one("#placement_group", Select).value)
        self._render_servers(self.query_one("#placement_server", Select).value)
        self._redraw()

    @staticmethod
    def _set_options(select: Select, options: list[tuple[Content, int]], value: Any) -> None:
        with select.prevent(Select.Changed):
            select.set_options(options)
            select.value = value if any(identifier == value for _, identifier in options) else Select.NULL

    def _render_groups(self, preferred: Any) -> None:
        options = [(literal(self._identity(row, "group")), row["id"]) for row in self._groups]
        self._set_options(self.query_one("#placement_group", Select), options, preferred)

    def _render_servers(self, preferred: Any = Select.NULL) -> None:
        options = [(literal(self._identity(row) + f" · {self._power(row)}"), row["id"]) for row in self._servers]
        self._set_options(self.query_one("#placement_server", Select), options, preferred)

    def _identity(self, item: dict, kind: str = "name") -> str:
        name = placement_display(self.app, item.get("name"), kind)
        identifier = placement_display(self.app, item.get("id"), "id")
        return tr("{name} (ID {id})", name=name, id=identifier)

    @staticmethod
    def _is_stopped(server: dict) -> bool:
        return server.get("status") in ("off", "stopped")

    @classmethod
    def _power(cls, server: dict) -> str:
        if cls._is_stopped(server):
            return tr("Stopped")
        return tr("Running") if server.get("status") == "running" else tr("Unavailable")

    def _selected_server(self) -> dict | None:
        selected = self.query_one("#placement_server", Select).value
        return next((server for server in self._servers if server["id"] == selected), None)

    def _result_text(self, result: _Notice | _ActionResult | None) -> str:
        if result is None:
            return ""
        if isinstance(result, _Notice):
            return self._error_text(result.message, result.error)
        receipt = result.receipt
        text = f"{result.prefix}{_RESULT_SENTENCES[receipt['operation']][receipt['status']]}"
        if receipt.get("action_id") is not None:
            line = tr("Action ID {id}.", id=placement_display(self.app, receipt["action_id"], "id"))
            text += f" {line}"
        if receipt.get("group_id") is not None:
            line = tr("Group ID {identifier}.", identifier=placement_display(self.app, receipt["group_id"], "id"))
            text += f" {line}"
        if receipt.get("observed_group_id") is not None:
            identifier = placement_display(self.app, receipt["observed_group_id"], "id")
            line = tr("Observed group ID {identifier}.", identifier=identifier)
            text += f" {line}"
        # Each pair is (seen by this check, seen by an earlier one).
        observations = {
            "absent": (tr("Observed no group."), tr("Last observed no group.")),
            "group_present": (tr("Observed the group exists."), tr("Last observed the group exists.")),
            "member_present": (
                tr("Observed the server belongs to the group."), tr("Last observed the server belongs to the group."),
            ),
            "member_absent": (
                tr("Observed the server is outside the group."), tr("Last observed the server is outside the group."),
            ),
        }
        if observed := observations.get(receipt.get("observed")):
            current, earlier = observed
            text += f" {earlier if result.check_error or receipt.get('error') else current}"
        if server := receipt.get("server"):
            line = tr("Server {server}.", server=self._identity(server))
            text += f" {line}"
            if server.get("placement_group_id") is not None:
                group = placement_display(self.app, server.get("placement_group_name"), "group")
                identifier = placement_display(self.app, server["placement_group_id"], "id")
                line = tr("Reported placement {group} (ID {identifier}).", group=group, identifier=identifier)
                text += f" {line}"
        if receipt["status"] in {"pending", "unknown"}:
            line = tr("Check status before retrying.")
            text += f" {line}"
        if receipt.get("resolution") == "provider_state":
            line = tr("Hetzner did not confirm the original request.")
            text += f" {line}"
        elif receipt.get("error") and not getattr(self.app, "demo_mode", False):
            text += f" {inert_text(str(receipt['error']))}"
        if result.check_error:
            text += " " + self._error_text(tr("Could not check placement group status."), result.check_error)
        return text

    def _redraw(self) -> None:
        project = self._project()
        result = self._session().results.get(project) if project is not None else None
        pending = self._pending()
        self._render_pending(pending, project)
        busy = self._working or self._loading
        members = self._group.get("members", []) if self._group else []
        self.query_one("#placement_status", Static).update("" if self._loading else self._error_text(self._status, self._problem))
        self.query_one("#placement_result", Static).update(self._result_text(result))
        details = "\n".join(f"{self._identity(member)} · {self._power(member)}" for member in members)
        group_details = tr("Choose a spread group to see its members.")
        if self._group:
            identity = self._identity(self._group, "group")
            if members:
                header = trn("{group} · {count} member", "{group} · {count} members", group=identity, count=len(members))
                group_details = f"{header}\n{details}"
            else:
                group_details = tr("{group} · no members", group=identity)
        self.query_one("#placement_details", Static).update(group_details)
        self._update_buttons(project, busy, bool(pending), members)

    def _render_pending(self, entries: list[_Write], project: _Project | None) -> None:
        picker = self.query_one("#placement_pending", Select)
        options = [(literal(self._pending_label(entry, project)), id(entry)) for entry in entries]
        current = picker.value if any(identifier == picker.value for _, identifier in options) else options[0][1] if options else Select.NULL
        self._set_options(picker, options, current)
        picker.display = bool(options)
        picker.disabled = self._working

    def _pending_label(self, entry: _Write, project: _Project | None) -> str:
        if entry.project != project or entry.result is None:
            return tr("Previous project operation")
        receipt = entry.result.receipt
        title = _RESULT_LABELS[receipt["operation"]]
        if entry.server_id is not None:
            field_text = tr("server {identifier}", identifier=placement_display(self.app, entry.server_id, "id"))
        elif entry.name:
            field_text = placement_display(self.app, entry.name, "group")
        else:
            field_text = tr("group {identifier}", identifier=placement_display(self.app, entry.group_id, "id"))
        return f"{title} · {field_text}"

    def _update_buttons(self, project: _Project | None, busy: bool, pending: bool, members: list[dict]) -> None:
        server = self._selected_server()
        member = bool(server and any(item["id"] == server["id"] for item in members))
        stopped = server is not None and self._is_stopped(server)
        if member:
            hint = tr("This server already belongs to this group.")
        elif server and not stopped:
            hint = tr("Stop this server before adding it to a group.")
        elif server and server.get("placement_group_id") is not None:
            hint = tr("Moving this server requires separate removal and assignment reviews.")
        elif members:
            hint = tr("Remove all members before deleting the group.")
        else:
            hint = ""
        self.query_one("#placement_eligibility", Static).update(hint)
        self.query_one(AccountPicker).disabled = self._working
        self.query_one("#placement_group", Select).disabled = busy or not self._groups
        self.query_one("#placement_server", Select).disabled = busy or not self._servers
        allowed = {
            "create": bool(self.query_one("#placement_name", Input).value.strip()),
            "add_server": bool(self._group and stopped and not member),
            "remove_server": bool(self._group and member),
            "delete": bool(self._group and not members),
        }
        for selector, operation in _BUTTON_ACTIONS.items():
            button = self.query_one(f"#{selector}", Button)
            overlaps = project is not None and allowed[operation] and self._conflicts(self._draft(project, operation))
            button.disabled = busy or not allowed[operation] or project is None or overlaps
            if overlaps:
                button.tooltip = tr("A related operation is unresolved. Use Check status.")
            elif operation == "delete" and members:
                button.tooltip = tr("Remove all members before deleting the group.")
            elif operation == "add_server" and server is not None and not stopped:
                button.tooltip = tr("Stop this server before adding it to a group.")
            else:
                button.tooltip = None
        self.query_one("#btn_placement_check", Button).disabled = busy or not pending
        self.query_one("#btn_placement_refresh", Button).disabled = self._working
        self.query_one("#btn_placement_back", Button).disabled = self._working

    def _error_text(self, message: str, error: str) -> str:
        return f"{message} {inert_text(error)}" if error and not getattr(self.app, "demo_mode", False) else message

    def _set_loading(self, message: str, error: str = "", *, loading: bool = False) -> None:
        self._status = message
        self._problem = error
        self._loading = loading
        indicator = self.query_one("#placement_busy", BusyIndicator)
        if loading:
            indicator.start(message)
        else:
            indicator.stop()
        self._redraw()

    def action_refresh(self) -> None:
        if not self._working:
            self._refresh(self.query_one("#placement_group", Select).value)

    def _refresh(self, preferred: Any = Select.NULL) -> None:
        self._generation += 1
        self._groups = []
        self._group = None
        self._servers = []
        self._render_groups(Select.NULL)
        self._render_servers()
        project = self._project()
        if project is None:
            self._set_loading(
                hetzner_token_problem(self.app) or tr("Hetzner Cloud is not configured. Set up a project in Settings."),
            )
            return
        self._set_loading(tr("Loading placement groups…"), loading=True)
        self.run_worker(self._load_groups(project, self._generation, preferred), group="placement_read", exclusive=True)

    async def _load_groups(self, project: _Project, generation: int, preferred: Any) -> None:
        try:
            groups = await project.service.list_placement_groups()
        except Exception as exc:
            if self._current_load(project, generation):
                self._set_loading(tr("Could not load placement groups."), str(exc))
            return
        if not self._current_load(project, generation):
            return
        self._groups = [group for group in groups if group["type"] == "spread"]
        choices = [row["id"] for row in self._groups]
        selected = preferred if preferred in choices else choices[0] if choices else Select.NULL
        self._render_groups(selected)
        if selected is Select.NULL:
            self._set_loading(tr("No placement groups in this project."))
        else:
            self._set_loading(tr("Loading group members and servers…"), loading=True)
            await self._load_details(project, generation, selected)

    async def _load_details(self, project: _Project, generation: int, identifier: int) -> None:
        try:
            group, servers = await asyncio.gather(
                project.service.get_placement_group(identifier), project.service.list_placement_group_candidates(identifier),
            )
        except Exception as exc:
            if self._current_load(project, generation):
                self._set_loading(tr("Could not load members and servers."), str(exc))
            return
        if self._current_load(project, generation):
            self._group, self._servers = group, servers
            self._render_servers()
            self._set_loading("" if servers else tr("No servers in this project."))

    def _current_load(self, project: _Project, generation: int) -> bool:
        return self._generation == generation and self._is_current(project)

    def on_account_picker_changed(self, event: AccountPicker.Changed) -> None:
        self._account = event.account
        self.query_one("#placement_name", Input).value = ""
        self._refresh()

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.value != event.value:
            return
        if event.select.id == "placement_server":
            self._redraw()
        elif event.select.id == "placement_group" and isinstance(event.value, int):
            project = self._project()
            if project is None:
                return
            self._generation += 1
            self._group, self._servers = None, []
            self._render_servers()
            self._set_loading(tr("Loading group members and servers…"), loading=True)
            self.run_worker(self._load_details(project, self._generation, event.value), group="placement_read", exclusive=True)

    def on_input_changed(self, event: Input.Changed) -> None:
        self._redraw()

    def action_back(self) -> None:
        if not self._working:
            self.dismiss()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        button = event.button.id
        if button == "btn_placement_back":
            self.action_back()
        elif button == "btn_placement_refresh":
            self.action_refresh()
        elif button == "btn_placement_check":
            self._start_worker(self._check_status)
        elif button in _BUTTON_ACTIONS and not event.button.disabled:
            project = self._project()
            if project is None or self._working or self._loading:
                return
            draft = self._draft(project, _BUTTON_ACTIONS[button])
            if not self._conflicts(draft):
                self._session().writes.append(draft)
                self._start_worker(self._mutate, draft)

    def _start_worker(self, work: Callable[..., Coroutine[Any, Any, None]], *arguments: Any) -> None:
        project = self._project()
        if self._working or self._loading or project is None:
            return
        self._working = True
        self._redraw()
        self.run_worker(work(project, *arguments), group="placement_write")

    async def _mutate(self, project: _Project, draft: _Write) -> None:
        operation = draft.operation
        selected = draft.group_id or Select.NULL
        prefix = ""
        try:
            if operation == "create":
                result = await self._review(draft, operation, {"name": draft.name})
            elif operation == "delete":
                result = await self._review(draft, operation, {"group_id": selected})
            else:
                if draft.server_id is None or selected is Select.NULL:
                    return
                source = draft.source_id
                moving = source is not None and source != selected
                if moving:
                    removal = await self._review(draft, "remove_server", {"group_id": source, "server_id": draft.server_id}, step=1)
                    if removal is None or removal["status"] != "success":
                        return
                    prefix = f"{tr('Removed from source group.')} "
                result = await self._review(draft, operation, {"group_id": selected, "server_id": draft.server_id}, step=2 if moving else 0)
            if result is not None and operation == "create" and result["status"] == "success":
                if self._is_current(project):
                    self.query_one("#placement_name", Input).value = ""
                selected = result.get("group_id") or selected
        except Exception as exc:
            if self._is_current(project):
                message = tr("Destination assignment could not be completed.") if prefix else tr("Placement group operation could not be completed.")
                self._session().results[project] = _Notice(prefix + message, str(exc))
        finally:
            draft.worker_finished = True
            self._retire(draft)
            self._finish_operation(project, selected)

    async def _review(self, draft: _Write, operation: str, arguments: dict, *, step: int = 0) -> dict | None:
        project = draft.project
        if not self._is_current(project):
            return None
        indicator = self.query_one("#placement_busy", BusyIndicator)
        indicator.start(tr("Preparing placement group review…"))
        try:
            expected = await project.service.prepare_placement_group_action(operation, **arguments)
        finally:
            indicator.stop()
        if not self._is_current(project):
            return None
        title, phrase, action = _CONFIRM_LABELS[operation]
        if step:
            progress = tr("Move step {step} of {total}", step=step, total=2)
            title = f"{progress} · {title}"
        consequences = [tr("Review the selected project and exact resources.")]
        if step == 1:
            consequences = [tr("Removal is immediate once accepted. The server may remain unassigned if the second step does not complete.")]
        confirmed = await self.app.push_screen_wait(PlacementConfirmation(
            lambda: self._describe(project, operation, arguments, expected), title=title,
            consequences=consequences, confirm_text=phrase, action_label=action,
            severity="danger" if operation == "delete" else "warning",
        ))
        if not confirmed or not self._is_current(project):
            return None
        indicator.start(tr("Applying reviewed placement group operation…"))
        try:
            draft.submitting = True
            task = asyncio.create_task(self._submit(draft, operation, arguments, expected, step))
            task.add_done_callback(_observe_submission)
            return await asyncio.shield(task)
        finally:
            indicator.stop()

    async def _submit(self, draft: _Write, operation: str, arguments: dict, expected: dict, step: int) -> dict:
        try:
            receipt = await draft.project.service.apply_placement_group_action(operation, expected=expected, **arguments)
            prefix = {
                1: f"{tr('Destination assignment was not started.')} ", 2: f"{tr('Removed from source group.')} ",
            }.get(step, "")
            result = _ActionResult(receipt, prefix)
            draft.result = result if receipt["status"] in _PENDING else None
            notice = (_Notice(tr("Removed from source group. Destination assignment was not submitted."))
                      if step == 1 and receipt["status"] == "success" else result)
            self._session().results[draft.project] = notice
            return receipt
        finally:
            draft.submitting = False
            self._retire(draft)

    def _retire(self, draft: _Write) -> None:
        writes = self._session().writes
        if draft.worker_finished and not draft.submitting and draft.result is None and draft in writes:
            writes.remove(draft)

    def _describe(self, project: _Project, operation: str, arguments: dict, preview: dict) -> Content:
        label = shown_label(self.app, project.account) or tr("Default")
        if operation == "create":
            message = tr("Create spread group [bold]{group}[/bold] in project [bold]{project}[/bold].",
                         group="${group}", project="${project}")
            return message_content(message, group=placement_display(self.app, arguments["name"], "group"), project=label)
        group = preview.get("group") or {"id": arguments["group_id"]}
        if operation == "delete":
            message = tr("Delete empty spread group [bold]{group}[/bold] in project [bold]{project}[/bold].",
                         group="${group}", project="${project}")
            return message_content(message, group=self._identity(group, "group"), project=label)
        server = preview.get("server") or {"id": arguments["server_id"]}
        if operation == "add_server":
            message = tr("Add [bold]{server}[/bold] to [bold]{group}[/bold] in project [bold]{project}[/bold].",
                         server="${server}", group="${group}", project="${project}")
        else:
            message = tr("Remove [bold]{server}[/bold] from [bold]{group}[/bold] in project [bold]{project}[/bold].",
                         server="${server}", group="${group}", project="${project}")
        return message_content(
            message, server=self._identity(server), group=self._identity(group, "group"), project=label,
        )

    async def _check_status(self, project: _Project) -> None:
        selected = self.query_one("#placement_pending", Select).value
        draft = next((entry for entry in self._pending() if id(entry) == selected), None)
        preferred = self.query_one("#placement_group", Select).value
        indicator = self.query_one("#placement_busy", BusyIndicator)
        indicator.start(tr("Checking placement group operation…"))
        try:
            if draft is None or draft.result is None:
                return
            if draft.project != project:
                self._session().results[project] = _Notice(tr("Use the original project connection to check this operation."))
                return
            original = draft.result
            receipt = await project.service.get_placement_group_action_status(original.receipt)
            if draft.result is original:
                result = _ActionResult(receipt, original.prefix)
                draft.result = result if receipt["status"] in _PENDING else None
                self._session().results[project] = result
                self._retire(draft)
        except Exception as exc:
            if draft is not None and draft.result is not None and draft.project == project:
                self._session().results[project] = _ActionResult(draft.result.receipt, draft.result.prefix, str(exc))
        finally:
            indicator.stop()
            self._finish_operation(project, preferred)

    def _finish_operation(self, project: _Project, preferred: Any) -> None:
        self._working = False
        if self._is_current(project):
            self._refresh(preferred)
        elif self._can_draw():
            self._redraw()


def _observe_submission(task: asyncio.Task[dict]) -> None:
    if not task.cancelled():
        task.exception()
