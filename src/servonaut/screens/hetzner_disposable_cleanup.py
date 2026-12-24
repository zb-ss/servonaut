"""Review and reconcile cleanup of explicitly opted-in Hetzner Cloud servers."""

from __future__ import annotations

import asyncio
import re
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any
from weakref import WeakKeyDictionary

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.content import Content
from textual.screen import ModalScreen
from textual.widgets import Button, Footer, Input, Static

from servonaut.config.accounts import HETZNER
from servonaut.i18n import tr, trc, trn
from servonaut.screens._compact_actions import sync_compact_buttons
from servonaut.screens._hetzner_image_write import redact_resource
from servonaut.screens._provider_accounts import (
    UnknownAccountError, account_service, provider_accounts, registry_for, show_account_labels, shown_label,
)
from servonaut.utils.markup import literal, single_line_text
from servonaut.widgets.account_picker import AccountPicker
from servonaut.widgets.action_button import ActionButton, ActionRow
from servonaut.widgets.dialogs import DialogActions, DialogBody, DialogFrame, DialogNotificationSpace
from servonaut.widgets.dialogs.frame import DIALOG_VERTICAL_BREAKPOINTS
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen

if TYPE_CHECKING:
    from servonaut.app import ServonautApp
    from servonaut.services.hetzner_service import HetznerService


_PLAN_ID = re.compile(r"[0-9a-f]{32}")
_DEMO_KEYS = [Binding("ctrl+e,ctrl+shift+d", "demo", show=False, priority=True)]
_START = tr("Preview a cleanup or open an existing plan by ID.")
_REASONS = {
    "no_creation_receipt": tr("No verified opted-in creation receipt"),
    "previous_deletion_unverified": tr("Previous deletion still needs verification"),
    "already_missing": tr("Server already absent"),
    "server_unverified": tr("Could not verify the current server"),
    "marker_changed": tr("Creation marker changed"),
    "creation_time_changed": tr("Creation time changed"),
    "delete_protected": tr("Deletion is protected"),
    "deletion_unverified": tr("Provider deletion is unverified"),
    "confirmed_absent": tr("Absence verified"),
    "deletion_failed": tr("Provider reported deletion failure"),
}
_STATUS_WORDS = {
    "ready": trc("cleanup result", "Ready"),
    "deleted": trc("cleanup result", "Deleted"),
    "failed": trc("cleanup result", "Failed"),
    "skipped": trc("cleanup result", "Skipped"),
    "unknown": trc("cleanup result", "Unknown"),
}
_LAST_PLAN: WeakKeyDictionary[ServonautApp, dict[tuple[str, HetznerService], str]] = WeakKeyDictionary()


def _shown(app: Any, value: object, *, identifier: bool = False) -> str:
    if app.demo_mode and app.redaction_service is None:
        return tr("Hidden")
    return single_line_text(str(redact_resource(app, value, identifier=identifier)))


def _project_label(app: Any, account: str) -> str:
    if account and app.demo_mode and app.redaction_service is None:
        return tr("Hidden")
    return shown_label(app, account) if account else tr("Default")


def _row_label(app: Any, row: dict) -> str:
    name = _shown(app, row.get("name") or tr("Unnamed"))
    return tr("{name} · ID {id}", name=name, id=_shown(app, row["id"], identifier=True))


def _reason(row: dict) -> str:
    reason = row.get("reason")
    return _REASONS.get(reason, reason.replace("_", " ").capitalize() if reason else "")


def _plan_lines(app: Any, account: str, plan: dict) -> list[str]:
    lines = [
        tr("Project · {project}", project=_project_label(app, account)),
        tr("Plan ID · {id}", id=_shown(app, plan["plan_id"], identifier=True)),
    ]
    expires = plan.get("expires_at")
    if expires is not None:
        expiry = datetime.fromtimestamp(expires, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")  # not-ui: date format
        lines.append(tr("Review expires · {time}", time=expiry))
    if "candidates" in plan:
        candidates = plan["candidates"]
        heading = trn("Servers to delete · {count}", "Servers to delete · {count}", count=len(candidates))
        lines.extend(("", heading))
        lines.extend(_row_label(app, row) for row in candidates)
    if "results" in plan:
        lines.extend(("", tr("Per-server results")))
        for row in plan["results"]:
            reason = _reason(row)
            status = _STATUS_WORDS.get(row["status"], row["status"].capitalize())
            lines.append(" · ".join([_row_label(app, row), status, *([reason] if reason else [])]))
            if row.get("action_id") is not None:
                action = tr("Action ID · {id}", id=_shown(app, row["action_id"], identifier=True))
                lines.append(f"  {action}")
    skipped = plan.get("skipped", [])
    heading = trn("Skipped during preview · {count}", "Skipped during preview · {count}", count=len(skipped))
    lines.extend(("", heading))
    lines.extend(f"{_row_label(app, row)} · {_reason(row)}" for row in skipped)
    return lines


def _can_apply(plan: dict) -> bool:
    return bool(plan.get("confirmation") and plan.get("candidates"))


class HetznerCleanupReview(ModalScreen[bool]):
    """Type the exact saved confirmation for the displayed eligible IDs."""

    VERTICAL_BREAKPOINTS = DIALOG_VERTICAL_BREAKPOINTS
    BINDINGS = [Binding("escape", "cancel", tr("Cancel")), *_DEMO_KEYS]

    def __init__(self, account: str, plan: dict) -> None:
        super().__init__(classes="dialog-screen")
        self._account = account
        self._plan = plan

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(tr("[bold]Delete reviewed disposable servers[/bold]")),
            body=DialogBody(Static(self._description(), id="hetzner_cleanup_review_detail")),
            status=Vertical(Static(self._confirmation_prompt(), id="hetzner_cleanup_confirmation"),
                            Input(id="confirm_input", password=self.app.demo_mode)),
            actions=DialogActions(Button(tr("Cancel"), id="btn_cancel"),
                                  Button(tr("Delete reviewed servers"), variant="error", id="btn_confirm",
                                         disabled=True)),
            severity="danger", size="large",
        )
        yield Footer()

    def _description(self) -> Content:
        lines = _plan_lines(self.app, self._account, self._plan)
        lines.insert(1, tr("Delete the reviewed server IDs permanently. Each server is rechecked before deletion."))
        return literal("\n".join(lines))

    def _confirmation_prompt(self) -> Content:
        prompt = (tr("Confirmation code hidden in demo mode.") if self.app.demo_mode
                  else tr("Type the exact confirmation code below\n{code}", code=self._plan["confirmation"]))
        return literal(prompt, "bold")

    def on_mount(self) -> None:
        for field in self.query("#confirm_input").results(Input):
            field.focus()

    def action_cancel(self) -> None:
        self.dismiss(False)

    def action_demo(self) -> None:
        self.app.action_toggle_demo()

    def on_input_changed(self, event: Input.Changed) -> None:
        self.query_one("#btn_confirm", Button).disabled = event.value != self._plan["confirmation"]

    def on_input_submitted(self, event: Input.Submitted) -> None:
        event.stop()
        button = self.query_one("#btn_confirm", Button)
        if not button.disabled:
            button.focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn_cancel":
            self.action_cancel()
        elif event.button.id == "btn_confirm" and self.query_one(Input).value == self._plan["confirmation"]:
            self.dismiss(True)

    def refresh_after_demo_toggle(self) -> None:
        for detail in self.query("#hetzner_cleanup_review_detail").results(Static):
            detail.update(self._description())
        for prompt in self.query("#hetzner_cleanup_confirmation").results(Static):
            prompt.update(self._confirmation_prompt())
        for field in self.query(Input).results(Input):
            field.password = self.app.demo_mode


class HetznerCleanupOpenPlan(ModalScreen[str | None]):
    VERTICAL_BREAKPOINTS = DIALOG_VERTICAL_BREAKPOINTS
    BINDINGS = [Binding("escape", "cancel", tr("Cancel")), *_DEMO_KEYS]

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(tr("Open a cleanup plan")),
            body=DialogBody(Static(tr("Enter the saved plan ID from this project.")),
                            Input(id="hetzner_cleanup_plan_id", password=self.app.demo_mode)),
            actions=DialogActions(Button(tr("Cancel"), id="btn_hetzner_cleanup_open_cancel"),
                                  Button(tr("Open plan"), id="btn_hetzner_cleanup_open_submit", variant="primary",
                                         disabled=True)),
        )
        yield Footer()

    def __init__(self) -> None:
        super().__init__(classes="dialog-screen")

    def action_cancel(self) -> None:
        self.dismiss(None)

    def action_demo(self) -> None:
        self.app.action_toggle_demo()

    def on_input_changed(self, event: Input.Changed) -> None:
        self.query_one("#btn_hetzner_cleanup_open_submit", Button).disabled = not _PLAN_ID.fullmatch(event.value.strip())

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn_hetzner_cleanup_open_cancel":
            self.action_cancel()
        elif event.button.id == "btn_hetzner_cleanup_open_submit":
            value = self.query_one(Input).value.strip()
            if _PLAN_ID.fullmatch(value):
                self.dismiss(value)

    def refresh_after_demo_toggle(self) -> None:
        for field in self.query(Input).results(Input):
            field.password = self.app.demo_mode


class HetznerDisposableCleanupScreen(WorkspaceScreen):
    """Preview one project's cleanup, check results and resume exact IDs."""

    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 56
    CONTENT_NARROW_WIDTH = 104
    AUTO_FOCUS = "#btn_hetzner_cleanup_preview"
    BINDINGS = [Binding("escape", "back", tr("Back"))]

    def __init__(self, account: str | None = None) -> None:
        super().__init__()
        self._account = account or ""
        self._generation = 0
        self._working = False
        self._deleted = False
        self._plan: dict | None = None
        self._status = _START
        self._error: str | None = None

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls(tr("Hetzner disposable cleanup"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            with Vertical(id="hetzner_cleanup_workspace", classes="workspace-content"):
                yield Static(tr("Hetzner disposable cleanup"), classes="screen-title")
                yield AccountPicker(provider_accounts(self.app, HETZNER), value=self._account, label=tr("Project"),
                                    id="hetzner_cleanup_project", always_show=True)
                yield ActionRow(
                    ActionButton(tr("Preview cleanup"), short=trc("verb", "Preview"), role="primary",
                                 id="btn_hetzner_cleanup_preview"),
                    ActionButton(tr("Apply reviewed"), short=trc("verb", "Apply"), id="btn_hetzner_cleanup_apply",
                                 disabled=True),
                    ActionButton(tr("Open plan"), id="btn_hetzner_cleanup_open"),
                    ActionButton(tr("Check status"), short=tr("Status"), id="btn_hetzner_cleanup_status",
                                 disabled=True),
                    ActionButton(tr("Resume remaining"), short=trc("verb", "Resume"),
                                 id="btn_hetzner_cleanup_resume", disabled=True),
                    ActionButton(tr("Back"), "esc", id="btn_hetzner_cleanup_back"),
                    id="hetzner_cleanup_actions",
                )
                yield Static(_START, id="hetzner_cleanup_status")
                details = VerticalScroll(Static(id="hetzner_cleanup_detail"), id="hetzner_cleanup_detail_panel")
                details.border_title = tr("Cleanup plan")
                yield details
        yield Footer()

    def on_mount(self) -> None:
        if self.is_being_dismantled():
            return
        picker = self.query_one(AccountPicker)
        if not self._account:
            self._account = picker.account
        show_account_labels(picker)
        self._restore()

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

    def _current(self, service: HetznerService, generation: int) -> bool:
        if not self.is_attached or self.is_being_dismantled() or self._generation != generation:
            return False
        pickers = list(self.query(AccountPicker).results(AccountPicker))
        return bool(pickers and pickers[0].account == self._account and self._project() is service)

    def _restore(self) -> None:
        self._generation += 1
        self._plan, self._error, self._working = None, None, False
        self._status = _START
        service = self._project()
        if service is None:
            self._status = tr("Hetzner project unavailable. Check Settings → Hetzner.")
        self._redraw()
        plan = _LAST_PLAN.get(self.app, {}).get((self._account, service)) if service is not None else None
        if plan:
            self._start("status", plan_id=plan)

    def on_account_picker_changed(self, event: AccountPicker.Changed) -> None:
        if event.account == event.picker.account and event.account != self._account:
            self._account = event.account
            self._restore()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        action = (event.button.id or "").removeprefix("btn_hetzner_cleanup_")
        if action == "back":
            self.action_back()
        elif action in {"preview", "apply", "open", "status", "resume"}:
            self._start(action)

    def action_back(self) -> None:
        self.dismiss(self._deleted)

    def _start(self, action: str, *, plan_id: str | None = None) -> None:
        service = self._project()
        if service is None or self._working or not self._current(service, self._generation):
            return
        self._working, self._error = True, None
        self._status = tr("Preparing cleanup review…") if action == "preview" else tr("Loading cleanup plan…")
        self._redraw()
        self.run_worker(self._operate(action, service, self._generation, plan_id))

    async def _operate(self, action: str, service: HetznerService, generation: int, plan_id: str | None) -> None:
        try:
            current_id = plan_id or (self._plan or {}).get("plan_id")
            plan = await self._read_or_apply(action, service, generation, current_id)
            if plan is not None and self._current(service, generation):
                self._show_plan(service, plan)
            elif self._current(service, generation):
                self._status = tr("No change submitted.")
        except Exception as exc:
            if self._current(service, generation):
                self._error = single_line_text(str(exc))
                self._status = tr("Could not complete the cleanup operation.")
        finally:
            if self._current(service, generation):
                self._working = False
                self._redraw()

    async def _read_or_apply(self, action: str, service: HetznerService, generation: int, plan_id: str | None) -> dict | None:
        if action == "preview":
            return await service.prepare_disposable_cleanup()
        if action == "open":
            plan_id = await self.app.push_screen_wait(HetznerCleanupOpenPlan())
        if not plan_id or not self._current(service, generation):
            return None
        if action in {"open", "status"}:
            return await service.get_disposable_cleanup_status(plan_id)
        if action == "resume":
            return await service.prepare_disposable_cleanup_resume(plan_id)
        if self._plan and _can_apply(self._plan):
            return await self._confirm_apply(service, generation, self._plan)
        return None

    async def _confirm_apply(self, service: HetznerService, generation: int, plan: dict) -> dict | None:
        approved = await self.app.push_screen_wait(HetznerCleanupReview(self._account, plan))
        if not approved or not self._current(service, generation):
            return None
        self._plan = {key: value for key, value in plan.items() if key != "confirmation"}
        self._status = tr("Deleting the reviewed server IDs…")
        self._redraw()
        task = asyncio.create_task(service.apply_disposable_cleanup(plan["plan_id"], confirmation=plan["confirmation"]))
        task.add_done_callback(_observe_submission)
        return await asyncio.shield(task)

    def _show_plan(self, service: HetznerService, plan: dict) -> None:
        self._plan = plan
        _LAST_PLAN.setdefault(self.app, {})[(self._account, service)] = plan["plan_id"]
        self._deleted = self._deleted or any(row["status"] == "deleted" for row in plan.get("results", []))
        if plan.get("confirmation") and plan.get("candidates"):
            self._status = tr("Review the exact server IDs before applying.")
        elif any(row["status"] == "unknown" for row in plan.get("results", [])):
            self._status = tr("Some deletions are unverified. Check their status for updates.")
        elif "results" in plan:
            states = [row["status"] for row in plan["results"]]
            self._status = tr(
                "Cleanup status · {deleted} deleted · {ready} ready · {failed} failed",
                deleted=states.count("deleted"), ready=states.count("ready"), failed=states.count("failed"),
            )
        else:
            self._status = tr("No servers are eligible for disposable cleanup.")
        self.query_one("#hetzner_cleanup_detail_panel", VerticalScroll).scroll_home(animate=False)

    def _redraw(self) -> None:
        message = self._status
        if self._error and not self.app.demo_mode:
            message = f"{message} {self._error}"
        self.query_one("#hetzner_cleanup_status", Static).update(literal(message, "$text-error" if self._error else "dim"))
        lines = _plan_lines(self.app, self._account, self._plan) if self._plan else [
            tr("Only opted-in servers with a verified creation receipt are eligible."),
        ]
        self.query_one("#hetzner_cleanup_detail", Static).update(literal("\n".join(lines)))
        self._sync_buttons()

    def _sync_buttons(self) -> None:
        ready = self._project() is not None and not self._working
        plan = self._plan or {}
        states = {row["status"] for row in plan.get("results", [])}
        active = {
            "preview": ready, "open": ready,
            "status": ready and bool(plan),
            "apply": ready and _can_apply(plan),
            "resume": ready and "ready" in states and not plan.get("confirmation"),
        }
        for action, enabled in active.items():
            self.query_one(f"#btn_hetzner_cleanup_{action}", Button).disabled = not enabled

    def refresh_after_demo_toggle(self) -> None:
        if self.is_attached and not self.is_being_dismantled():
            show_account_labels(self.query_one(AccountPicker))
            self._redraw()


def _observe_submission(task: asyncio.Task) -> None:
    if not task.cancelled():
        task.exception()
