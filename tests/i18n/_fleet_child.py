"""Open the server list, the server page and their neighbours and print the text.

Run as a child process with one of ``PARTS``: see ``tests/i18n/_child.py``. Every
state is set up through the fakes of ``tests/i18n/_fleet_samples.py``; nothing
outside the test is reached.
"""

from __future__ import annotations

import asyncio
import json
import sys
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, Mock

from tests.i18n._child import warnings

from textual.screen import Screen
from textual.widgets import Button, Input, OptionList, Tab

from servonaut.screens import login as login_module
from servonaut.screens.bug_report import BugReportScreen
from servonaut.screens.console import ConsoleScreen
from servonaut.screens.db_scan_roots import DbScanRootsScreen
from servonaut.screens.findings import FindingDetailScreen, FindingsScreen
from servonaut.screens.instance_list import AddServerModal, InstanceListScreen
from servonaut.screens.log_picker import (
    AddDirectoryModal, AddPathModal, BrowseRemoteScreen, EditPathModal, LogPickerModal, ManagePathsModal,
)
from servonaut.screens.login import LoginScreen, PassphraseModal
from servonaut.screens.memory_drift import DriftDiffScreen, MemoryDriftScreen
from servonaut.screens.server_actions import (
    ConfirmSshVerifyModal, OwnKeyUpdateModal, ServerActionsScreen, TeamTargetModal, VaultBindingModal,
    VaultBindingScopeModal,
)
from servonaut.services.api_client import APIError
from servonaut.services.bug_report_service import (
    BugReportConsent, BugReportPayload, BugReportReceipt, BugReportService, BugReportSubmissionError,
)
from servonaut.services.findings_service import FindingsService
from servonaut.services.memory.drift_service import DriftService
from servonaut.services.shared_servers import shared_row
from servonaut.utils.platform_utils import set_clipboard_writer
from servonaut.widgets.fleet_skeleton import FleetSkeleton
from servonaut.widgets.fleet_values import ValueRow
from servonaut.widgets.instance_table import InstanceTable
from tests.i18n._crawl import idle, shown_now
from tests.i18n._fleet_samples import (
    AWS_ROW, CUSTOM_ROW, HETZNER_ROW, OVH_ROW, SERVICE_WORDS, STAMP, STOPPED_ROW, TEAM, TEAM_SERVER, VALUES,
    Host, Inventory, _service, memory_service, team_service,
)
from tests.test_console_screen import Factory, submit

SHOWN: dict[str, dict] = {}


def _extras(screen: Screen) -> dict[str, list[str]]:
    """Texts that the shared helper does not read: lists, tabs and drawn widgets."""
    texts = [
        str(option.prompt) for menu in screen.query(OptionList) for option in menu._options
        if str(option.prompt).strip()
    ]
    texts += [str(tab.label) for tab in screen.query(Tab)]
    texts += [str(widget.render()) for widget in screen.query(FleetSkeleton) if widget.display]
    texts += [str(w.border_subtitle) for w in screen.query("*") if w.border_subtitle]
    bindings = vars(type(screen)).get("BINDINGS", ())
    texts += [b.tooltip for b in bindings if getattr(b, "tooltip", "")]
    return {"other": texts}


def grab(app: Host, name: str) -> None:
    screen = app.screen
    shown = shown_now(app)
    if type(screen) is not Screen:
        assert "buttons" in shown, f"{name}: {type(screen).__name__} is not on the converted list"
        shown = {**shown, **_extras(screen)}
        _as_cells(screen, shown)
    assert name not in SHOWN, name
    SHOWN[name] = shown


def _as_cells(screen: Screen, shown: dict) -> None:
    """The state and type beside a selected server are the table's cells again."""
    statics = list(shown.get("statics", []))
    cells = list(shown.get("cells", []))
    for row in screen.query(ValueRow):
        if row.field in ("state", "type", "provider") and row.value in statics:
            statics.remove(row.value)
            cells.append(row.value)
    shown["statics"], shown["cells"] = statics, cells


async def settle(pilot: Any, turns: int = 6) -> None:
    """For states with a fetch that never ends: give the screen a few turns."""
    for _ in range(turns):
        await pilot.pause()


async def open_screen(app: Host, pilot: Any, screen: Screen, *, waits: bool = True) -> Screen:
    await app.push_screen(screen)
    if waits:
        await idle(app, pilot)
    else:
        await settle(pilot)
    return screen


async def leave(app: Host, pilot: Any) -> None:
    app.workers.cancel_all()
    while len(app.screen_stack) > 2:
        await app.pop_screen()
    await settle(pilot, 3)


async def press(app: Host, pilot: Any, button: str, name: str) -> None:
    app.screen.query_one(f"#{button}", Button).press()
    await idle(app, pilot)
    grab(app, name)


async def show(app: Host, pilot: Any, screen: Screen, name: str) -> None:
    """Open a dialog or page, keep its text and close it again."""
    app.start_over()
    await open_screen(app, pilot, screen)
    grab(app, name)
    await leave(app, pilot)


# --- the server list -------------------------------------------------------

ALL_PROVIDERS = {"aws": [AWS_ROW, STOPPED_ROW], "hetzner": [HETZNER_ROW], "ovh": [OVH_ROW]}


def _fleet(app: Host, modes: dict[str, str], rows: dict | None = None, cached: bool = False) -> None:
    app.start_over()
    rows = ALL_PROVIDERS if rows is None else rows
    app.inventories = {
        provider: Inventory(found, cached=found if cached else [], mode=modes.get(provider, "ok"))
        for provider, found in rows.items()
    }
    app.instances = [dict(row) for found in rows.values() for row in found] if cached else []
    app.__dict__.pop("_instances_pristine", None)


async def _list(app: Host, pilot: Any, name: str, *, waits: bool = True) -> InstanceListScreen:
    screen = InstanceListScreen()
    await open_screen(app, pilot, screen, waits=waits)
    grab(app, name)
    return screen


async def list_loading(app: Host, pilot: Any) -> None:
    states = {
        "first run": ({"aws": "hold", "hetzner": "hold", "ovh": "hold"}, False),
        "first run, one answered": ({"aws": "hold", "ovh": "hold"}, False),
        "refreshing cached rows": ({"aws": "hold", "hetzner": "hold", "ovh": "hold"}, True),
        "first run, providers failed": ({"aws": "fail", "hetzner": "fail", "ovh": "hold"}, False),
        "cached rows, providers failed": ({"aws": "fail", "hetzner": "stale", "ovh": "stale"}, True),
        "cached rows, incomplete": ({"aws": "partial", "hetzner": "partial", "ovh": "hold"}, True),
    }
    for name, (modes, cached) in states.items():
        _fleet(app, modes, cached=cached)
        screen = await _list(app, pilot, name, waits="hold" not in modes.values())
        if name in ("first run", "refreshing cached rows"):
            await screen.run_action("cancel_slow_providers")
            await settle(pilot)
            grab(app, f"{name}, stopped waiting")
        await leave(app, pilot)


async def list_outcomes(app: Host, pilot: Any) -> None:
    for name, modes, cached in (
        ("every provider failed", {"aws": "fail", "hetzner": "fail", "ovh": "fail"}, False),
        ("aws incomplete", {"aws": "partial"}, False),
        ("aws from the cache", {"aws": "stale"}, False),
        ("loaded", {}, False),
        ("refreshed", {}, True),
    ):
        _fleet(app, modes, cached=cached)
        await _list(app, pilot, name)
        await leave(app, pilot)
    for name, rows in (("empty", {"aws": [], "hetzner": [], "ovh": []}), ("no provider", {})):
        _fleet(app, {}, rows)
        app.custom_server_service.list_as_instances.return_value = []
        await _list(app, pilot, name)
        await leave(app, pilot)
    for name, more in (("refreshed, more", 1), ("refreshed, fewer", -1)):
        _fleet(app, {}, {"aws": [AWS_ROW, STOPPED_ROW]}, cached=True)
        inventory = app.inventories["aws"]
        inventory.rows = [AWS_ROW, STOPPED_ROW, {**AWS_ROW, "id": "i-0123456789abcdef2", "name": "web-2"}][:2 + more]
        await _list(app, pilot, name)
        await leave(app, pilot)


def _full_fleet(app: Host) -> None:
    """Every kind of server, listed from fresh caches."""
    _fleet(app, {}, cached=True)
    for inventory in app.inventories.values():
        inventory.fresh = True
    app.instances.append(dict(CUSTOM_ROW))
    app.instances.append(shared_row(TEAM_SERVER, TEAM))
    app.team_service = team_service()
    app.memory_service = memory_service()


async def list_selected(app: Host, pilot: Any) -> None:
    _full_fleet(app)
    screen = await _list(app, pilot, "every kind of server")
    table = screen.query_one(InstanceTable)
    for row in range(table.row_count):
        table.move_cursor(row=row)
        await idle(app, pilot)
        grab(app, f"selected row {row + 1}")
        if row < 2:
            screen.action_copy_row()
            await idle(app, pilot)
            grab(app, f"selected row {row + 1}, copied")
    await leave(app, pilot)
    app.vault_available, app.vault_command_service = True, Mock()
    app.vault_command_service.store.identity = None
    await _list(app, pilot, "with vault keys")
    await leave(app, pilot)


async def list_filters(app: Host, pilot: Any) -> None:
    _full_fleet(app)
    screen = await _list(app, pilot, "before filtering")
    for action, turns in (("filter_state", 4), ("filter_provider", 7)):
        for turn in range(turns):
            await screen.run_action(action)
            await idle(app, pilot)
            grab(app, f"{action} {turn + 1}")
    for search in ("web", "keyword-1", "nothing-9"):
        screen.query_one("#search_input", Input).value = search
        await pilot.pause(0.4)
        await idle(app, pilot)
        grab(app, f"search {search}")
    app.keyword_store.search.side_effect = RuntimeError("note-1")
    screen.query_one("#search_input", Input).value = "web-2"
    await pilot.pause(0.4)
    await idle(app, pilot)
    grab(app, "search failed")
    await leave(app, pilot)
    await show(app, pilot, AddServerModal(), "add server")
    app.ready = set()
    await show(app, pilot, AddServerModal(), "add server, nothing connected")


# --- the server page -------------------------------------------------------

SERVERS = {
    "aws": AWS_ROW, "aws stopped": STOPPED_ROW, "hetzner": HETZNER_ROW, "ovh": OVH_ROW, "custom": CUSTOM_ROW,
    "team": shared_row(TEAM_SERVER, TEAM),
}


async def server_pages(app: Host, pilot: Any) -> None:
    for name, row in SERVERS.items():
        app.start_over()
        app.memory_service = memory_service()
        app.team_service = team_service()
        app.instances = [dict(row)]
        await open_screen(app, pilot, ServerActionsScreen(dict(row)))
        grab(app, f"page, {name}")
        for button in ("btn_copy_id", "btn_copy_summary"):
            if app.screen.query_one(f"#{button}", Button).display:
                await press(app, pilot, button, f"page, {name}, {button}")
        await leave(app, pilot)
    for name, disabled, error in (("memory off", True, None), ("memory unreadable", False, RuntimeError("note-1"))):
        app.start_over()
        app.memory_service = memory_service()
        app.memory_service.is_memory_disabled.return_value = disabled
        app.memory_service.get_all_modules.side_effect = error
        await open_screen(app, pilot, ServerActionsScreen(dict(AWS_ROW)))
        grab(app, name)
        await leave(app, pilot)
    app.start_over()
    await open_screen(app, pilot, ServerActionsScreen({**AWS_ROW, "public_ip": "", "private_ip": ""}))
    await press(app, pilot, "btn_files", "no address")
    await press(app, pilot, "btn_verify_ssh", "no address, verify")
    await leave(app, pilot)
    app.start_over()
    await open_screen(app, pilot, ServerActionsScreen(dict(STOPPED_ROW)))
    await press(app, pilot, "btn_console", "stopped, console")
    await leave(app, pilot)


def _vault_service(*, vaults: list, keys: list) -> Any:
    return SimpleNamespace(
        vault_choices=AsyncMock(return_value=vaults), list_vaults=AsyncMock(return_value=[]),
        creatable_vaults=AsyncMock(return_value=[{"team": None}, {"team": "team-one"}]), create_vault=AsyncMock(),
        ssh_key_choices=AsyncMock(return_value=keys), import_keys=AsyncMock(),
        personal_binding=AsyncMock(return_value=None), trusted_host_keys=AsyncMock(return_value=[]),
        ssh_login=Mock(return_value="user-1"), records_new_host_keys=Mock(return_value=True),
        visit_for_host_key=AsyncMock(return_value=None), store=SimpleNamespace(identity=None),
    )


async def server_dialogs(app: Host, pilot: Any) -> None:
    bound = {"source": "servonaut_vault"}
    teams = [
        {"team_slug": "team-one", "team_name": "team-1", "team_role": "owner"},
        {"team_slug": "team-two", "team_name": "team-2", "team_role": "owner", "credential_binding": bound},
        {"team_slug": "team-three", "team_name": "team-3", "team_role": "member"},
    ]
    VALUES.extend(["team-2", "team-3"])
    await show(app, pilot, VaultBindingScopeModal(teams), "who is the key for")
    await show(app, pilot, OwnKeyUpdateModal("note-1"), "update own key")
    for name, has_ref, vault in (("ref", True, False), ("no ref", False, False), ("vault", False, True)):
        await show(app, pilot, ConfirmSshVerifyModal("9.9.9.9", has_ref, vault=vault), f"verify, {name}")
    await show(app, pilot, TeamTargetModal([TEAM, {"name": "team-2", "slug": "team-two"}]), "share with a team")
    vaults = [{"vault_id": "vault-1", "label": "vault-1", "kind": "personal"}]
    keys = [{"item_id": "item-1", "label": "item-1 SHA256:aaaa"}]
    team_row = shared_row(TEAM_SERVER, TEAM)
    for name, row, found_vaults, found_keys in (
        ("own server", AWS_ROW, vaults, keys), ("team server", team_row, vaults, keys),
        ("no vault", AWS_ROW, [], []), ("no vault, team", team_row, [], []), ("no key", AWS_ROW, vaults, []),
    ):
        app.start_over()
        service = _vault_service(vaults=found_vaults, keys=found_keys)
        await open_screen(app, pilot, VaultBindingModal(service, dict(row)))
        grab(app, f"bind a key, {name}")
        if name in ("own server", "team server"):
            for box in ("vault_bind_vault_search", "vault_bind_item_search"):
                app.screen.query_one(f"#{box}", Input).value = "nothing-9"
            await idle(app, pilot)
            grab(app, f"bind a key, {name}, no match")
        if name == "own server":
            app.screen.query_one("#vault_bind_confirm", Button).press()
            await idle(app, pilot)
            grab(app, f"bind a key, {name}, sent")
            fetch = app.screen.query_one("#vault_bind_fetch_host_key", Button)
            fetch.press()
            await idle(app, pilot)
            grab(app, f"bind a key, {name}, host key fetched")
        await leave(app, pilot)


async def server_actions(app: Host, pilot: Any) -> None:
    """What the buttons of the page say when something is missing."""
    for button, name in (
        ("btn_use_vault_key", "vault key without vault"), ("btn_manage_ssh_ref", "Bitwarden without account"),
        ("btn_verify_ssh", "verify"), ("btn_ssh", "connect"), ("btn_scan", "keyword results"),
    ):
        app.start_over()
        app.memory_service = memory_service()
        await open_screen(app, pilot, ServerActionsScreen(dict(AWS_ROW)))
        app.screen.query_one(f"#{button}", Button).press()
        await idle(app, pilot)
        grab(app, f"action, {name}")
        await leave(app, pilot)


# --- console, log picker and scan directories ------------------------------

async def console(app: Host, pilot: Any) -> None:
    """The Run tab with a command running and ended, and a followed log."""
    ssh_refused = {"returncode": 255, "stderr": "note-1"}
    for name, result, steps in (
        ("running", {"lines": ["line-1", "line-2"], "ended": False, "returncode": None},
         ("close_tab", "toggle_pause", "toggle_pause", "filter_output", "escape", "copy_all", "copy_mode",
          "save_command", "stop")),
        ("ended", {"lines": ["line-1"]}, ("toggle_pause", "stop")),
        ("failed", {"returncode": 1}, ()),
        ("refused", ssh_refused, ()),
        ("no output", {}, ("copy_mode",)),
    ):
        app.start_over()
        app.instances = [dict(AWS_ROW)]
        factory = Factory(lambda _command, result=result: dict(result))
        screen = await open_screen(app, pilot, ConsoleScreen(dict(AWS_ROW), stream_factory=factory))
        if name == "running":
            grab(app, "console")
        await submit(pilot, screen, "uptime")
        await pilot.pause(0.5)
        grab(app, f"console, {name}")
        for number, action in enumerate(steps, start=1):
            app.notices.clear()
            await app.screen.run_action(action)
            await pilot.pause(0.3)
            grab(app, f"console, {name}, {number} {action}")
            if type(app.screen) is not ConsoleScreen:
                await app.pop_screen()
                await settle(pilot, 3)
        await leave(app, pilot)
    app.start_over()
    factory = Factory(lambda _command: {"lines": ["line-1"], "ended": False, "returncode": None})
    await open_screen(
        app, pilot, ConsoleScreen(dict(AWS_ROW), follow_path="/srv/app/app.log", stream_factory=factory),
        waits=False,
    )
    await pilot.pause(0.5)
    grab(app, "console, following a log")
    await app.screen.run_action("close_tab")
    await pilot.pause(0.3)
    grab(app, "console, log tab closed")
    await app.screen.run_action("follow_log")
    await pilot.pause(0.5)
    grab(app, "console, choose a log")
    await leave(app, pilot)


async def tools(app: Host, pilot: Any) -> None:
    app.start_over()
    app.instances = [dict(AWS_ROW), dict(HETZNER_ROW)]
    await console(app, pilot)
    log_service = app.log_viewer_service
    await show(app, pilot, LogPickerModal(
        ["/srv/app/app.log"], ["/srv/app/old.log"], "/srv/app/app.log", log_service.classify_log_file,
        dict(AWS_ROW), log_service,
    ), "log picker")
    await show(app, pilot, LogPickerModal([], []), "log picker, no files")
    app.start_over()
    await open_screen(app, pilot, LogPickerModal(["/srv/app/app.log"], [], instance=dict(AWS_ROW),
                                                 log_viewer_service=app.log_viewer_service))
    app.screen.query_one("#log_picker_search", Input).value = "nothing-9"
    await pilot.pause(0.4)
    grab(app, "log picker, no match")
    await leave(app, pilot)
    for name, dialog, field, submit, values in (
        ("add path", AddPathModal(), "add_path_input", "add_path_submit", ("", "line-1")),
        ("add directory", AddDirectoryModal(), "add_dir_input", "add_dir_submit", ("", "line-1")),
        ("edit path", EditPathModal("/var/log/app.log"), "edit_path_input", "edit_path_submit", ("", "line-1")),
    ):
        app.start_over()
        await open_screen(app, pilot, dialog)
        grab(app, name)
        for number, value in enumerate(values, start=1):
            app.screen.query_one(f"#{field}", Input).value = value
            await press(app, pilot, submit, f"{name}, refused {number}")
        await leave(app, pilot)
    await show(app, pilot, ManagePathsModal(["/var/log/app.log", "dir:/srv/app"], dict(AWS_ROW)), "manage paths")
    await show(app, pilot, ManagePathsModal([], dict(AWS_ROW)), "manage paths, none")
    app.start_over()
    await open_screen(app, pilot, ManagePathsModal(["/var/log/app.log"], None))
    await press(app, pilot, "manage_edit", "manage paths, nothing selected")
    await press(app, pilot, "manage_browse", "manage paths, cannot browse")
    app.screen.query_one("#manage_paths_list", OptionList).highlighted = 0
    await press(app, pilot, "manage_remove", "remove a path")
    await leave(app, pilot)
    app.start_over()
    await open_screen(app, pilot, BrowseRemoteScreen(dict(AWS_ROW)), waits=False)
    grab(app, "browse the server")
    await app.screen.run_action("select_as_file")
    await settle(pilot)
    grab(app, "browse the server, chosen")
    await leave(app, pilot)


async def scan_roots(app: Host, pilot: Any) -> None:
    for name, roots in (("scan directories", ["/srv/app"]), ("scan directories, none", [])):
        app.start_over()
        await open_screen(app, pilot, DbScanRootsScreen(dict(AWS_ROW), roots), waits=False)
        grab(app, name)
        if not roots:
            for button, case in (("db_roots_remove", "nothing to remove"), ("db_roots_add_browsed", "no directory")):
                app.screen.query_one(f"#{button}", Button).press()
                await settle(pilot)
                grab(app, f"{name}, {case}")
            for value, case in (("line-1", "relative"), ("/srv/app", "added"), ("/srv/app", "twice")):
                app.screen.query_one("#db_roots_input", Input).value = value
                app.screen.query_one("#db_roots_add_typed", Button).press()
                await settle(pilot)
                grab(app, f"{name}, {case}")
            app.config_manager.save.side_effect = OSError("note-1")
            app.screen.query_one("#db_roots_save", Button).press()
            await settle(pilot)
            grab(app, f"{name}, save failed")
        await leave(app, pilot)


# --- findings --------------------------------------------------------------

def _remediation(**more: Any) -> dict:
    return {"label": "note-1", "description": "note-1", "action": "action-1", "risk_tier": "tier-1",
            "reversible": True, **more}


def _finding(number: int, severity: str, status: str, **more: Any) -> dict:
    return {
        "id": f"finding-{number}", "severity": severity, "status": status, "detector": "detector-1", "rule": "rule-2",
        "title": "note-1", "description": "note-1", "evidence": ["line-1", "line-2"], "instance_id": AWS_ROW["id"],
        "detected_at": STAMP, "last_seen_at": STAMP, "remediations": [], **more,
    }


FINDINGS = [
    _finding(1, "critical", "detected", team_scoped=True, remediations=[
        _remediation(), _remediation(reversible=False, risk_tier=""), _remediation(automatable=False),
        _remediation(params=[{"name": "value-1", "required": True}]),
        _remediation(params=[{"name": "value-1", "required": True}, {"name": "value-2", "required": True}]),
    ]),
    _finding(2, "high", "acked", remediations=[_remediation(reversible=False), _remediation(risk_tier="")]),
    _finding(3, "medium", "remediating", remediations=[_remediation()]),
    _finding(4, "low", "resolved", last_remediation={"revert": {"executable": True}}),
    _finding(5, "info", "suppressed", title="", description="", evidence=[]),
]


def _findings(rows: list, error: Exception | None = None) -> Any:
    service = _service(
        FindingsService, list_findings={"findings": rows, "total": len(rows)},
        acknowledge={"status": "acked"}, resolve={"status": "resolved"}, suppress={"status": "suppressed"},
        scan={"findings": rows, "skipped": [{"detector": "detector-1", "reason": "note-1"}] * 5,
              "recon": {"profile_used": True, "skipped_by_recon": ["detector-1"]}},
    )
    service.list_findings.side_effect = error
    service.stream_scan.side_effect = RuntimeError("note-1")
    return service


async def findings(app: Host, pilot: Any) -> None:
    VALUES.extend(["value-1", "value-2", "tier-1", "action-1"])
    for name, service, signed_in, plan, instance in (
        ("findings", _findings(FINDINGS), True, True, None),
        ("findings of one server", _findings(FINDINGS), True, True, AWS_ROW),
        ("no findings", _findings([]), True, True, None),
        ("findings failed", _findings([], APIError(code="note-1", message="note-1", status=500)), True, True, None),
        ("findings without client", None, True, True, None),
        ("findings signed out", None, False, True, None),
        ("findings without plan", None, True, False, None),
    ):
        app.start_over()
        app.findings_service = service
        app.auth_service.is_authenticated, app.auth_service.has_feature.return_value = signed_in, plan
        app.instances = [dict(AWS_ROW)]
        await open_screen(app, pilot, FindingsScreen(dict(instance) if instance else None))
        grab(app, name)
        if name == "findings":
            for action in ("cycle_status", "cycle_severity", "scan_now"):
                await app.screen.run_action(action)
                await idle(app, pilot)
                grab(app, f"{name}, {action}")
        await leave(app, pilot)
    for number, finding in enumerate(FINDINGS, start=1):
        app.start_over()
        app.findings_service = _findings(FINDINGS)
        app.instances = [dict(AWS_ROW)]
        await open_screen(app, pilot, FindingDetailScreen(finding))
        grab(app, f"finding {number}")
        if number == 1:
            for action in ("ack", "resolve", "suppress"):
                await app.screen.run_action(action)
                await idle(app, pilot)
                grab(app, f"finding {number}, {action}")
        await leave(app, pilot)


# --- sign-in ---------------------------------------------------------------

def _auth(*, signed_in: bool) -> Any:
    auth = Mock()
    auth.is_authenticated, auth.plan = signed_in, "solo"
    auth._token = SimpleNamespace(email="owner@example.invalid")
    auth._get_cached_entitlements.return_value = None
    auth.has_feature.return_value = True
    auth.get_plan_features.return_value = {"config_sync": True, "premium_ai": False}
    auth.plan_coverage = None
    auth.validate_token = AsyncMock(return_value=True)
    auth.logout = AsyncMock()
    auth.start_device_flow = AsyncMock(return_value={
        "device_code": "note-1", "user_code": "CODE-1234", "verification_uri": "https://example.net/verify",
        "verification_uri_complete": "https://example.net/verify?code=CODE-1234", "expires_in": 600, "interval": 5,
    })

    async def never(*_args: Any, **_options: Any) -> bool:
        await asyncio.Event().wait()
        return False

    auth.poll_for_token = never
    return auth


async def account(app: Host, pilot: Any) -> None:
    for name, auth in (("signed out", _auth(signed_in=False)), ("signed in", _auth(signed_in=True)),
                       ("not available", None)):
        app.start_over()
        app.auth_service = auth
        app.config_sync_service = Mock()
        await open_screen(app, pilot, LoginScreen())
        grab(app, f"sign-in, {name}")
        if name == "signed in":
            for button in ("btn_logout", "btn_logout_local"):
                await press(app, pilot, button, f"sign-in, {button}")
                await app.pop_screen()
                await idle(app, pilot)
        await leave(app, pilot)
    for name, window, opened in (("no browser", False, False), ("browser opened", True, True),
                                 ("browser failed", True, False)):
        app.start_over()
        app.auth_service = _auth(signed_in=False)
        login_module.browser_window_available = lambda window=window: window
        login_module.launch_browser = lambda _url, opened=opened: opened
        await open_screen(app, pilot, LoginScreen())
        app.screen.query_one("#btn_login", Button).press()
        await pilot.pause(0.3)
        await settle(pilot)
        grab(app, f"sign-in, waiting, {name}")
        app.screen.query_one("#btn_copy_code", Button).press()
        await settle(pilot)
        grab(app, f"sign-in, waiting, {name}, copied")
        await leave(app, pilot)
    for name, confirm in (("passphrase", False), ("new passphrase", True)):
        app.start_over()
        await open_screen(app, pilot, PassphraseModal(confirm))
        grab(app, name)
        await press(app, pilot, "btn_passphrase_ok", f"{name}, too short")
        if confirm:
            app.screen.query_one("#input_passphrase", Input).value = "keyword-1-keyword-1"
            await press(app, pilot, "btn_passphrase_ok", f"{name}, different")
        await leave(app, pilot)


# --- bug report and memory drift -------------------------------------------

def _bug_service() -> Any:
    payload = BugReportPayload(
        servonaut_version="1.0", python_version="3.12", os_release="note-1", textual_version="8.0",
        install_method="pip", auth_state="signed-in", instance_count_by_provider={}, last_traceback=None,
        log_excerpt=None, config_snapshot=None, redacted_categories_found=["note-1"],
    )
    return _service(BugReportService, collect_diagnostics=payload, render_preview="line-1", submit=None)


async def bug_report(app: Host, pilot: Any) -> None:
    consent = BugReportConsent(True, True, True, "backend")
    for name, choice in (("collected", consent), ("collected, nothing shared",
                                                  BugReportConsent(False, False, False, "github"))):
        app.start_over()
        app.bug_report_service = _bug_service()
        await open_screen(app, pilot, BugReportScreen())
        if name == "collected":
            grab(app, "bug report, consent")
        app.screen.dismiss(choice)
        await idle(app, pilot)
        grab(app, f"bug report, {name}")
        await press(app, pilot, "submit", f"bug report, {name}, no title")
        await leave(app, pilot)
    for name, error, channel in (
        ("failed", BugReportSubmissionError("note-1"), "backend"), ("broke", RuntimeError("note-1"), "backend"),
        ("sent", None, "backend"), ("opened on GitHub", None, "github"),
    ):
        app.start_over()
        app.bug_report_service = _bug_service()
        app.bug_report_service.submit.side_effect = error
        app.bug_report_service.submit.return_value = BugReportReceipt(
            channel, "https://example.invalid/report/1", STAMP, "report-1",
        )
        await open_screen(app, pilot, BugReportScreen())
        app.screen.dismiss(consent)
        await idle(app, pilot)
        app.screen.query_one("#title", Input).value = "note-1"
        await press(app, pilot, "submit", f"bug report, {name}")
        await leave(app, pilot)
    app.start_over()
    app.bug_report_service = None
    await open_screen(app, pilot, BugReportScreen())
    app.screen.dismiss(consent)
    await idle(app, pilot)
    grab(app, "bug report, no service")
    await leave(app, pilot)


def _event(number: int, severity: str, acknowledged: bool, instance: str) -> Any:
    return SimpleNamespace(
        id=f"item-{number}", instance_id=instance, module="detector-1", severity=severity,
        acknowledged_at=STAMP if acknowledged else None, detected_at=STAMP, old_hash="aa11", new_hash="bb22",
        old_envelope_id="item-1", new_envelope_id="item-1",
    )


async def drift(app: Host, pilot: Any) -> None:
    events = [_event(1, "high", False, AWS_ROW["id"]), _event(2, "medium", True, "custom-edge-1"),
              _event(3, "low", False, "item-9")]
    VALUES.extend(["aa11", "bb22", "item-9"])
    for name, found, error, configured in (
        ("events", events, None, True), ("no events", [], None, True),
        ("events failed", [], RuntimeError("note-1"), True), ("sync not set up", [], None, False),
        ("no drift service", None, None, True),
    ):
        app.start_over()
        app.instances = [dict(AWS_ROW)]
        app.memory_service = memory_service()
        app.memory_sync_service = SimpleNamespace(is_configured=configured)
        app.drift_service = None if found is None else _service(DriftService, list_drift=found)
        if error:
            app.drift_service.list_drift.side_effect = error
        await open_screen(app, pilot, MemoryDriftScreen())
        grab(app, f"drift, {name}")
        if name in ("events", "no events"):
            for button in ("btn-drift-unack", "btn-drift-ack"):
                await press(app, pilot, button, f"drift, {name}, {button}")
        await leave(app, pilot)
    for name, retrieval in (("no service", None), ("loaded", SimpleNamespace(
            get_snapshot=AsyncMock(return_value=SimpleNamespace(plaintext={}))))):
        app.start_over()
        app.memory_service = memory_service()
        app.instances = [dict(AWS_ROW)]
        await open_screen(app, pilot, DriftDiffScreen(events[0], retrieval))
        grab(app, f"drift difference, {name}")
        await leave(app, pilot)
    for event in (events[1], events[2]):
        app.start_over()
        app.memory_service = memory_service()
        await open_screen(app, pilot, DriftDiffScreen(event, None))
        for action in ("open_server", "open_memory"):
            getattr(app.screen, f"action_{action}")()
            await idle(app, pilot)
            grab(app, f"drift difference, {event.instance_id}, {action}")
        await leave(app, pilot)


# --- the app's own shortcuts and command palette ----------------------------

def _closed(text: str) -> str:
    """The settings entries list the first words of one translated text, so the cut
    list has lost its closing mark."""
    return text + "⟧" * (text.count("⟦") - text.count("⟧"))


async def app_texts(app: Host, pilot: Any) -> None:
    """The names the app itself gives: its shortcuts and command palette entries."""
    app.instances = [dict(AWS_ROW)]
    app.team_service = team_service()
    bindings = [b for b in type(app).__mro__ if b.__name__ == "ServonautApp"][0].BINDINGS
    SHOWN["app shortcuts"] = {
        "shortcuts": [b.description for b in bindings],
        "tooltips": [b.tooltip for b in bindings if b.tooltip],
    }
    _full_fleet(app)
    screen = await open_screen(app, pilot, InstanceListScreen())
    # Textual's own palette entries are not ours to translate.
    from textual.app import App

    textual_own = {command.title for command in App.get_system_commands(app, screen)}
    commands = [c for c in app.get_system_commands(screen) if c.title not in textual_own]
    SHOWN["palette"] = {"statics": [c.title for c in commands] + [_closed(c.help) for c in commands]}
    await leave(app, pilot)


PARTS = {
    "list_loading": [list_loading], "list_outcomes": [list_outcomes], "list_selected": [list_selected],
    "list_filters": [list_filters], "server_pages": [server_pages], "server_dialogs": [server_dialogs],
    "server_actions": [server_actions], "tools": [tools], "scan_roots": [scan_roots], "findings": [findings],
    "account": [account], "bug_report": [bug_report], "drift": [drift], "app": [app_texts],
}


async def _collect(part: str) -> dict[str, object]:
    app = Host()
    async with app.run_test(size=(160, 50)) as pilot:
        for step in PARTS[part]:
            await step(app, pilot)
    return {"dialogs": SHOWN, "values": VALUES, "service_words": SERVICE_WORDS, "warnings": warnings}


async def _no_files(*_args: Any, **_options: Any) -> list:
    return []


if __name__ == "__main__":
    # Nothing outside the test is reached: no browser, clipboard or SSH.
    import subprocess
    import webbrowser

    from servonaut.widgets.remote_tree import RemoteTree

    webbrowser.open = lambda *_args, **_options: True
    set_clipboard_writer(lambda _text: False)  # the app keeps the text instead
    RemoteTree._fetch_directory_async = _no_files
    subprocess.Popen = Mock(side_effect=OSError("no processes in this test"))
    print(json.dumps(asyncio.run(_collect(sys.argv[1]))))
