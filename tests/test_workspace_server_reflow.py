"""Server tool adapters exercise native workspace reflow without infrastructure."""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Iterator
from unittest.mock import AsyncMock, Mock, patch

import pytest
from textual.pilot import Pilot
from textual.widgets import DataTable, Input, Static, TextArea

from servonaut.app import ServonautApp
from servonaut.screens.confirm_action import ConfirmActionScreen
from servonaut.screens.console import ConsoleScreen
from servonaut.screens.files import FilesScreen
from servonaut.screens.ovh_reinstall import OVHReinstallScreen
from servonaut.screens.ovh_resize import OVHResizeScreen
from servonaut.screens.scan_results import ScanResultsScreen
from servonaut.screens.server_actions import ServerActionsScreen
from servonaut.widgets.chat_panel import ChatPanel
from servonaut.widgets.file_pane import FilePane
from servonaut.widgets.instance_table import InstanceTable
from servonaut.widgets.sidebar import Sidebar
from servonaut.widgets.workspace import WorkspaceScreen
from tests._async_bounds import wait_until
from tests._native_actions import enter_navigation, press_inert_workspace_keys
from tests._workspace_reflow_conformance import (
    BoundarySample,
    ReflowCase,
    assert_essential_targets,
    assert_layout,
    assert_qualified_boundaries,
    assert_visibility_combinations,
    collapse_chat,
    content,
    one_layout_transition,
    open_case,
    open_chat,
    preserve_native_state,
    tab_to,
)
from tests.test_selection_copy import _Clipboard, _drag
from tests.test_selection_copy import clipboard as clipboard
from tests.test_workspace_reflow import _painted
from tests.test_workspace_server_screens import (  # noqa: F401
    _files_environment, _ServerWorkspaceApp, _server,
)

pytestmark = pytest.mark.usefixtures("navigation_open")


@pytest.fixture(autouse=True)
def _chat_key_on_files(monkeypatch: pytest.MonkeyPatch) -> None:
    """The shared chat helpers press F2; on Files F2 is Rename, so press Ctrl+G there.

    Every other workspace screen keeps F2 as the chat toggle. Ctrl+G toggles
    chat on all of them, Files included (test_files_binds_f2_to_rename_and_
    ctrl_g_still_toggles_chat covers that on the real screen).
    """
    original = Pilot.press

    async def press(self: Pilot, *keys: str) -> None:
        if isinstance(self.app.screen, FilesScreen):
            keys = tuple("ctrl+g" if key == "f2" else key for key in keys)
        await original(self, *keys)

    monkeypatch.setattr(Pilot, "press", press)


@pytest.fixture(autouse=True)
def _isolated_services(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    # Native widget events remain real; external work must never start here.
    monkeypatch.setattr(ChatPanel, "on_mount", lambda self: None)
    ssh = Mock(side_effect=AssertionError("Unexpected SSH operation"))
    monkeypatch.setattr("servonaut.services.remote_session.run_ssh", ssh)
    hosts: list[_ServerWorkspaceApp] = []
    original_init = _ServerWorkspaceApp.__init__

    def tracked_init(
        self: _ServerWorkspaceApp, navigation_visible: bool = True,
    ) -> None:
        original_init(self, navigation_visible)
        hosts.append(self)

    monkeypatch.setattr(_ServerWorkspaceApp, "__init__", tracked_init)
    yield
    ssh.assert_not_called()
    for app in hosts:
        app.scan_service.scan_server.assert_not_awaited()
        app.ovh_vps_service.upgrade.assert_not_awaited()
        app.ovh_vps_service.reinstall.assert_not_awaited()
        for name in ("build_upload_command", "build_download_command", "execute_transfer"):
            getattr(app.scp_service, name).assert_not_called()


def _app(navigation_visible: bool) -> _ServerWorkspaceApp:
    app = _ServerWorkspaceApp(navigation_visible)
    app.theme = "servonaut"
    # Read-only provider lists are the existing host's fixed AsyncMock data.
    app.scan_service.scan_server = AsyncMock(
        side_effect=AssertionError("Unexpected scan operation"),
    )
    app.ovh_vps_service.upgrade = AsyncMock(
        side_effect=AssertionError("Unexpected resize operation"),
    )
    app.ovh_vps_service.reinstall = AsyncMock(
        side_effect=AssertionError("Unexpected reinstall operation"),
    )
    app.scp_service = Mock()
    for name in ("build_upload_command", "build_download_command", "execute_transfer"):
        getattr(app.scp_service, name).side_effect = AssertionError(
            "Unexpected transfer operation",
        )
    return app


def _opener(
    screen_type: type[WorkspaceScreen],
) -> Callable[[ServonautApp, Pilot], Awaitable[WorkspaceScreen]]:
    async def open_screen(app: ServonautApp, pilot: Pilot) -> WorkspaceScreen:
        screen = screen_type(_server("web-1"))
        await app.push_screen(screen)
        return screen
    return open_screen


async def _ready(screen: WorkspaceScreen) -> None:
    if isinstance(screen, FilesScreen):
        remote = screen.query_one("#pane_remote", FilePane)
        await wait_until(lambda: screen._ends["remote"].conn is not None and len(remote.entries) == 3)
        return
    tables = list(screen.query(DataTable))
    if tables:
        await wait_until(lambda: tables[0].row_count == 1)


def _seed(screen: WorkspaceScreen) -> None:
    if isinstance(screen, FilesScreen):
        screen.query_one("#pane_remote", FilePane).toggle_mark_at(1, advance=False)
    elif isinstance(screen, ConsoleScreen):
        screen.query_one("#console_input", Input).value = "echo café Ω"
    else:
        screen.query_one(DataTable).move_cursor(row=0)


def _state(screen: WorkspaceScreen) -> object:
    if isinstance(screen, FilesScreen):
        local = screen.query_one("#pane_local", FilePane)
        remote = screen.query_one("#pane_remote", FilePane)
        return (local, remote, local.path, remote.path, tuple(sorted(remote.marked)),
                remote.table.cursor_row, screen._active_side)
    if isinstance(screen, ConsoleScreen):
        field = screen.query_one("#console_input", Input)
        return field, field.value, screen._working.path
    table = screen.query_one(DataTable)
    rows = tuple(tuple(table.get_row_at(i)) for i in range(table.row_count))
    data = getattr(screen, "_models", getattr(screen, "_images", None))
    return table, table.cursor_row, rows, repr(data)


# Native integer widths and exact CSS policy flags are independently measured.
BOUNDARIES = {
    'files': {
        ('chat-min', False): (
            BoundarySample((108, 40), 63, True, True),
            BoundarySample((109, 40), 64, False, True),
            BoundarySample((110, 40), 65, False, True),
        ),
        ('chat-min', True): (
            BoundarySample((146, 40), 63, True, True),
            BoundarySample((148, 40), 64, True, True),
            BoundarySample((149, 40), 65, False, True),
        ),
        ('content-narrow', False): (
            BoundarySample((173, 40), 109, False, True),
            BoundarySample((174, 40), 110, False, False),
            BoundarySample((175, 40), 111, False, False),
        ),
        ('content-narrow', True): (
            BoundarySample((198, 40), 109, False, True),
            BoundarySample((199, 40), 110, False, False),
            BoundarySample((200, 40), 111, False, False),
        ),
    },
    'console': {
        ('chat-min', False): (
            BoundarySample((108, 40), 63, True, True),
            BoundarySample((109, 40), 64, False, True),
            BoundarySample((110, 40), 65, False, True),
        ),
        ('chat-min', True): (
            BoundarySample((146, 40), 63, True, True),
            BoundarySample((148, 40), 64, True, True),
            BoundarySample((149, 40), 65, False, True),
        ),
        ('content-narrow', False): (
            BoundarySample((173, 40), 109, False, True),
            BoundarySample((174, 40), 110, False, False),
            BoundarySample((175, 40), 111, False, False),
        ),
        ('content-narrow', True): (
            BoundarySample((198, 40), 109, False, True),
            BoundarySample((199, 40), 110, False, False),
            BoundarySample((200, 40), 111, False, False),
        ),
    },
    'scan': {
        ('chat-min', False): (
            BoundarySample((92, 40), 47, True, True),
            BoundarySample((93, 40), 48, False, True),
            BoundarySample((94, 40), 49, False, True),
        ),
        ('chat-min', True): (
            BoundarySample((120, 40), 47, True, True),
            BoundarySample((121, 40), 48, True, True),
            BoundarySample((122, 40), 49, False, True),
        ),
        ('content-narrow', False): (
            BoundarySample((131, 40), 79, False, True),
            BoundarySample((133, 40), 80, False, True),
            BoundarySample((134, 40), 81, False, False),
        ),
        ('content-narrow', True): (
            BoundarySample((168, 40), 79, False, True),
            BoundarySample((169, 40), 80, False, False),
            BoundarySample((170, 40), 81, False, False),
        ),
    },
    'resize': {
        ('chat-min', False): (
            BoundarySample((96, 40), 51, True, True),
            BoundarySample((97, 40), 52, False, True),
            BoundarySample((98, 40), 53, False, True),
        ),
        ('chat-min', True): (
            BoundarySample((126, 40), 51, True, True),
            BoundarySample((128, 40), 52, True, True),
            BoundarySample((129, 40), 53, False, True),
        ),
        ('content-narrow', False): (
            BoundarySample((138, 40), 83, False, True),
            BoundarySample((140, 40), 84, False, False),
            BoundarySample((141, 40), 85, False, False),
        ),
        ('content-narrow', True): (
            BoundarySample((172, 40), 83, False, True),
            BoundarySample((173, 40), 84, False, False),
            BoundarySample((174, 40), 85, False, False),
        ),
    },
    'reinstall': {
        ('chat-min', False): (
            BoundarySample((100, 40), 55, True, True),
            BoundarySample((101, 40), 56, False, True),
            BoundarySample((102, 40), 57, False, True),
        ),
        ('chat-min', True): (
            BoundarySample((133, 40), 55, True, True),
            BoundarySample((135, 40), 56, False, True),
            BoundarySample((136, 40), 57, False, True),
        ),
        ('content-narrow', False): (
            BoundarySample((138, 40), 83, False, True),
            BoundarySample((140, 40), 84, False, False),
            BoundarySample((141, 40), 85, False, False),
        ),
        ('content-narrow', True): (
            BoundarySample((172, 40), 83, False, True),
            BoundarySample((173, 40), 84, False, False),
            BoundarySample((174, 40), 85, False, False),
        ),
    },
}

CASES = (
    ReflowCase(
        "files", _app, _opener(FilesScreen), _ready, "#pane_local .pane-table",
        ("#pane_local .pane-table", "#pane_remote .pane-table"), _seed, _state,
        (("#pane_remote .pane-table", "app.log"),),
        boundaries=BOUNDARIES["files"],
    ),
    ReflowCase(
        "console", _app, _opener(ConsoleScreen), _ready, "#console_input",
        ("#console_input", "#console_follow_log", "#console_open_files"),
        _seed, _state, (("#console_input", "echo café Ω"),),
        boundaries=BOUNDARIES["console"],
    ),
    ReflowCase(
        "scan", _app, _opener(ScanResultsScreen), _ready, "#scan_button",
        ("#scan_button", "#results_table"), _seed, _state,
        (("#results_table", "example.log"),),
        boundaries=BOUNDARIES["scan"],
    ),
    ReflowCase(
        "resize", _app, _opener(OVHResizeScreen), _ready, "#resize_container",
        ("#models_table", "#btn_upgrade", "#btn_back"), _seed, _state,
        (("#models_table", "larger"),),
        boundaries=BOUNDARIES["resize"],
    ),
    ReflowCase(
        "reinstall", _app, _opener(OVHReinstallScreen), _ready, "#reinstall_container",
        ("#images_table", "#btn_reinstall", "#btn_back"), _seed, _state,
        (("#images_table", "Linux"),),
        boundaries=BOUNDARIES["reinstall"],
    ),
)
CASE_IDS = [case.name for case in CASES]
COPY_TARGETS = {
    "files": "#files_title", "console": "#console_prompt",
    "scan": "#scan_banner", "resize": "#resize_title",
    "reinstall": "#reinstall_title",
}


@pytest.mark.asyncio
@pytest.mark.parametrize("case", CASES, ids=CASE_IDS)
@pytest.mark.parametrize("size", [(100, 30), (160, 50)])
async def test_server_workspace_visibility_combinations(
    case: ReflowCase, size: tuple[int, int],
) -> None:
    app = case.app_factory(False)
    async with app.run_test(size=size) as pilot:
        screen = await open_case(case, app, pilot)
        await assert_visibility_combinations(case, app, pilot, screen)


@pytest.mark.asyncio
@pytest.mark.parametrize("case", CASES, ids=CASE_IDS)
async def test_server_reflow_preserves_draft_domain_state_and_native_tab_targets(
    case: ReflowCase,
) -> None:
    app = case.app_factory(False)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_case(case, app, pilot)
        await preserve_native_state(case, app, pilot, screen)


@pytest.mark.asyncio
@pytest.mark.parametrize("case", CASES, ids=CASE_IDS)
async def test_server_native_static_copy_survives_replacement_and_restore(
    case: ReflowCase, clipboard: _Clipboard,
) -> None:
    app = case.app_factory(False)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_case(case, app, pilot)
        await open_chat(app, pilot, screen)
        await pilot.resize_terminal(100, 30)
        await pilot.pause()
        await collapse_chat(app, pilot, screen)
        label = screen.query_one(COPY_TARGETS[case.name], Static)
        label.scroll_visible(animate=False, immediate=True)
        await pilot.pause()
        rows = _painted(app, label).splitlines()
        row = next(i for i, text in enumerate(rows) if "web-1" in text)
        column = rows[row].index("web-1")
        origin_x = label.region.x - label.content_region.x + column
        origin_y = label.region.y - label.content_region.y + row
        # The drag end is inclusive: the prompt's colon follows "web-1" at once.
        span = 4 if case.name == "console" else 5
        await _drag(pilot, label, (origin_x, origin_y), (origin_x + span, origin_y))
        assert clipboard.calls == ["web-1"]


@pytest.mark.asyncio
@pytest.mark.parametrize("case", CASES, ids=CASE_IDS)
@pytest.mark.parametrize("navigation_visible", [False, True])
async def test_server_qualified_native_boundary_and_painted_fit(
    case: ReflowCase, navigation_visible: bool,
) -> None:
    samples = case.boundary_samples("chat-min", navigation_visible)
    app = case.app_factory(navigation_visible)
    async with app.run_test(size=samples[0].size) as pilot:
        screen = await open_case(case, app, pilot)
        await assert_qualified_boundaries(case, app, pilot, screen, navigation_visible)


@pytest.mark.asyncio
@pytest.mark.parametrize("case", CASES, ids=CASE_IDS)
async def test_server_navigation_reveal_modal_keeps_visible_origin_and_draft(
    case: ReflowCase,
) -> None:
    # Qualification must find a real crossing, rather than derive a terminal
    # width by adding the nominal sidebar width to a rounded content region.
    sample = case.boundary_samples("chat-min", True)[0]
    assert sample.expected_replace
    app = case.app_factory(False)
    async with app.run_test(size=sample.size) as pilot:
        screen = await open_case(case, app, pilot)
        panel = await open_chat(app, pilot, screen)
        editor = panel.query_one("#chat-input", TextArea)
        editor.load_text("Retain the tool draft")
        document = editor.document
        assert content(screen).display
        origin = screen.query_one(case.primary_focus_selector)
        await tab_to(pilot, origin)
        sidebar = await enter_navigation(pilot, screen)
        assert not content(screen).display
        modal = ConfirmActionScreen(
            "Review action", "No external operation is connected.",
            ["Keep this workspace intact"], "CONFIRM", "Confirm",
        )
        await app.push_screen(modal)
        await wait_until(lambda: app.focused is modal.query_one("#confirm_input"))
        assert not sidebar.navigation_mode and not sidebar.display
        assert content(screen).display and screen.focused is origin
        await press_inert_workspace_keys(pilot, modal, modal.query_one("#confirm_input"))
        await pilot.press("escape")
        await wait_until(lambda: app.screen is screen and app.focused is origin)
        assert editor.document is document and editor.text == "Retain the tool draft"


@pytest.mark.asyncio
@pytest.mark.parametrize("case,theme", [
    (CASES[0], "ansi-dark"), (CASES[1], "servonaut-light"),
    (CASES[4], "ansi-light"),
], ids=["files-ansi-dark", "console-light", "reinstall-ansi-light"])
async def test_server_representative_named_palettes_keep_native_targets(
    case: ReflowCase, theme: str,
) -> None:
    app = case.app_factory(True)
    app.theme = theme
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_case(case, app, pilot)
        await open_chat(app, pilot, screen)
        assert_layout(app, screen)
        await assert_essential_targets(case, app, pilot, screen)


@pytest.mark.asyncio
@pytest.mark.timeout(210)  # Measured 13 s normal, 67 s on two cores with coverage; a slow runner needs more.
async def test_nested_fleet_actions_files_retains_separate_chat_owners() -> None:
    app = _app(False)
    async with app.run_test(size=(160, 50)) as pilot:
        fleet = app.screen
        table = fleet.query_one(InstanceTable)
        table.move_cursor(row=1)
        fleet_panel = await open_chat(app, pilot, fleet)
        fleet_panel.query_one("#chat-input", TextArea).load_text("Fleet draft")
        await tab_to(pilot, table)
        await pilot.press("o")
        await wait_until(lambda: isinstance(app.screen, ServerActionsScreen))
        actions = app.screen
        actions_panel = await open_chat(app, pilot, actions)
        actions_panel.query_one("#chat-input", TextArea).load_text("Actions draft")
        await tab_to(pilot, actions.query_one("#btn_files"))
        await pilot.press("4")
        await wait_until(lambda: isinstance(app.screen, FilesScreen))
        tool = app.screen
        shown = tool._ends["remote"].instance if isinstance(tool, FilesScreen) else tool._instance
        assert shown["id"] == app.instances[1]["id"]
        tool_panel = await open_chat(app, pilot, tool)
        tool_panel.query_one("#chat-input", TextArea).load_text("Files draft")
        assert len({id(fleet_panel), id(actions_panel), id(tool_panel)}) == 3
        for expected, panel, draft in (
            (actions, actions_panel, "Actions draft"), (fleet, fleet_panel, "Fleet draft"),
        ):
            app.pop_screen()
            await wait_until(lambda: app.screen is expected)
            await pilot.pause()
            assert expected.query_one(ChatPanel) is panel
            assert panel.query_one("#chat-input", TextArea).text == draft
        assert table.cursor_row == 1
