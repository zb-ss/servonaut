"""Console log tabs keep their live tail, hotkeys and picker flows beside chat."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Iterator
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

import pytest
from textual.pilot import Pilot
from textual.widgets import RichLog, Static

from servonaut.app import ServonautApp
from servonaut.config.schema import AppConfig
from servonaut.screens.instance_list import InstanceListScreen
from servonaut.screens.log_picker import (
    AddPathModal, BrowseRemoteScreen, LogPickerModal, ManagePathsModal,
)
from servonaut.screens.console import ConsoleScreen
from servonaut.widgets.chat_panel import ChatPanel
from servonaut.widgets.sidebar import Sidebar
from servonaut.widgets.workspace import WorkspaceScreen
from tests._async_bounds import wait_for_click_target, wait_for_screen_ready, wait_until
from tests._workspace_reflow_conformance import (
    BoundarySample, ReflowCase, assert_essential_targets, assert_layout,
    assert_qualified_boundaries, assert_visibility_combinations,
    collapse_chat, content, one_layout_transition, open_case, open_chat, preserve_native_state,
)
from tests.test_console_screen import Factory
from tests.test_workspace_pilot import _Host, _click

pytestmark = pytest.mark.usefixtures("navigation_open")


LOGS = ["/var/log/syslog", "/var/log/app.log"]
# The first followed log is the screen's first stream tab.
FOLLOW_OUTPUT = "#console_tab_1-pane .console-output"


class _LogHost(_Host):
    """The accepted native workspace host with an inert log service and stream."""

    def __init__(self, navigation_visible: bool = True) -> None:
        super().__init__(navigation_visible=navigation_visible)
        config = AppConfig()

        def update(**changes: object) -> None:
            for key, value in changes.items():
                setattr(config, key, value)

        self.config_manager = SimpleNamespace(get=lambda: config, update=update, save=Mock())
        self.factory = Factory(lambda command: {"ended": False})
        self.log_viewer_service = SimpleNamespace(
            probe_log_paths=AsyncMock(return_value=list(LOGS)),
            scan_log_directories=AsyncMock(return_value=[]),
            classify_log_file=Mock(return_value="active"),
            get_read_command=Mock(side_effect=lambda path, lines: f"tail -n {lines} -F {path}"),
            resolve_connection=AsyncMock(return_value={
                "host": "192.0.2.10", "username": "admin", "key_path": None,
                "proxy_args": [], "port": 22, "extra_options": [],
            }),
            get_custom_paths=Mock(return_value=["/srv/app/custom.log"]),
            add_custom_path=Mock(return_value=True),
            remove_custom_path=Mock(return_value=True),
            last_probe_source=None, last_probe_probed_at=None,
        )
        self.ssh_service = SimpleNamespace(
            build_ssh_command=Mock(return_value=["ssh", "admin@192.0.2.10"]),
        )
        self.connection_service = SimpleNamespace(
            resolve_profile=Mock(return_value=None),
            get_target_host=Mock(return_value="192.0.2.10"),
            get_proxy_args=Mock(return_value=[]),
            get_extra_options=Mock(return_value=[]),
            get_target_port=Mock(return_value=22),
        )


@pytest.fixture(autouse=True)
def _inert_boundaries(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setattr("servonaut.config.manager.load_secrets_env", lambda: None)
    monkeypatch.setattr(ChatPanel, "on_mount", lambda self: None)
    # Console streams through the app's fake factory; every global process
    # start (Popen and run) and every network connection trips here.
    process = Mock(side_effect=AssertionError("Unexpected subprocess"))
    monkeypatch.setattr("subprocess.Popen", process)
    monkeypatch.setattr("subprocess.run", process)
    socket_connection = Mock(side_effect=AssertionError("Unexpected network"))
    monkeypatch.setattr("socket.create_connection", socket_connection)
    connection = AsyncMock(side_effect=AssertionError("Unexpected network"))
    monkeypatch.setattr(asyncio.BaseEventLoop, "create_connection", connection)
    yield
    process.assert_not_called()
    socket_connection.assert_not_called()
    connection.assert_not_awaited()


def _viewer_instance() -> dict:
    return {"id": "id-web-1", "name": "web-1", "is_custom": True, "username": "admin"}


def _opener(kind: str) -> Callable[[ServonautApp, Pilot], Awaitable[WorkspaceScreen]]:
    async def open_screen(app: ServonautApp, pilot: Pilot) -> WorkspaceScreen:
        await wait_until(lambda: isinstance(app.screen, InstanceListScreen))
        screen = (ConsoleScreen(_viewer_instance(), follow_path=LOGS[0], stream_factory=app.factory)
                  if kind == "viewer" else BrowseRemoteScreen(instance=_viewer_instance()))
        await app.push_screen(screen)
        return screen
    return open_screen


async def _ready(screen: WorkspaceScreen) -> None:
    if isinstance(screen, ConsoleScreen):
        await wait_until(lambda: LOGS[0] in screen._follow_tabs and bool(screen.app.factory.created))
        screen.app.factory.created[-1].push("first café line", "second Ω line")
        await wait_until(lambda: len(_followed(screen).lines) == 2)
    else:
        await wait_until(lambda: bool(screen.query("#browse_tree")))


def _followed(screen: ConsoleScreen):
    """The tab following the first log."""
    return screen._panes[screen._follow_tabs[LOGS[0]]]


def _seed(screen: WorkspaceScreen) -> None:
    return None


def _state(screen: WorkspaceScreen) -> object:
    if isinstance(screen, ConsoleScreen):
        pane = _followed(screen)
        return (screen._active_tab_id(), pane.paused, pane._timer,
                tuple(pane.lines), pane.controller)
    return (screen.query_one("#browse_tree"), screen.query_one("#browse_header", Static).render().plain)


# Derived native first focus: the followed tab's RichLog for the viewer and the mounted tree
# for the browser; open_case characterises both on the first native run.
# Qualified native columns and separately measured layout policy.
_MEASURED_BOUNDARIES = {
    'viewer': {
        ('chat-min', False): (
            BoundarySample((108, 50), 63, True, True),
            BoundarySample((109, 50), 64, False, True),
            BoundarySample((110, 50), 65, False, True),
        ),
        ('chat-min', True): (
            BoundarySample((146, 50), 63, True, True),
            BoundarySample((148, 50), 64, True, True),
            BoundarySample((149, 50), 65, False, True),
        ),
        # Capped chat makes these widths integral; the native test verifies them.
        ('content-narrow', False): (
            BoundarySample((173, 50), 109, False, True),
            BoundarySample((174, 50), 110, False, False),
            BoundarySample((175, 50), 111, False, False),
        ),
        ('content-narrow', True): (
            BoundarySample((198, 50), 109, False, True),
            BoundarySample((199, 50), 110, False, False),
            BoundarySample((200, 50), 111, False, False),
        ),
    },
    'browse': {
        ('chat-min', False): (
            BoundarySample((92, 50), 47, True, True),
            BoundarySample((93, 50), 48, False, True),
            BoundarySample((94, 50), 49, False, True),
        ),
        ('chat-min', True): (
            BoundarySample((120, 50), 47, True, True),
            BoundarySample((121, 50), 48, True, True),
            BoundarySample((122, 50), 49, False, True),
        ),
        ('content-narrow', False): (
            BoundarySample((131, 50), 79, False, True),
            BoundarySample((133, 50), 80, False, True),
            BoundarySample((134, 50), 81, False, False),
        ),
        ('content-narrow', True): (
            BoundarySample((168, 50), 79, False, True),
            BoundarySample((169, 50), 80, False, False),
            BoundarySample((170, 50), 81, False, False),
        ),
    },
}


CASES = (
    ReflowCase("viewer", _LogHost, _opener("viewer"), _ready, FOLLOW_OUTPUT,
               (FOLLOW_OUTPUT,), _seed, _state, ((FOLLOW_OUTPUT, "first café line"),), boundaries=_MEASURED_BOUNDARIES['viewer']),
    ReflowCase("browse", _LogHost, _opener("browse"), _ready, "#browse_tree",
               ("#browse_tree",), _seed, _state, (), boundaries=_MEASURED_BOUNDARIES['browse']),
)
IDS = [case.name for case in CASES]


@pytest.mark.asyncio
@pytest.mark.parametrize("case", CASES, ids=IDS)
@pytest.mark.parametrize("size", [(160, 50), (100, 30)])
async def test_log_workspace_pane_combinations(
    case: ReflowCase, size: tuple[int, int],
) -> None:
    app = case.app_factory(False)
    async with app.run_test(size=size) as pilot:
        screen = await open_case(case, app, pilot)
        await assert_visibility_combinations(case, app, pilot, screen)


@pytest.mark.asyncio
@pytest.mark.parametrize("case", CASES, ids=IDS)
async def test_log_workspace_native_state_survives_reflow(
    case: ReflowCase,
) -> None:
    app = case.app_factory(False)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_case(case, app, pilot)
        await preserve_native_state(case, app, pilot, screen)
        assert app._exception is None


@pytest.mark.asyncio
@pytest.mark.parametrize("case", CASES, ids=IDS)
@pytest.mark.parametrize("navigation_visible", [False, True])
async def test_log_workspace_uses_qualified_native_boundaries(
    case: ReflowCase, navigation_visible: bool,
) -> None:
    # Fails closed until qualified native samples exist (boundaries=None).
    samples = case.boundary_samples("chat-min", navigation_visible)
    app = case.app_factory(navigation_visible)
    async with app.run_test(size=samples[0].size) as pilot:
        screen = await open_case(case, app, pilot)
        await assert_qualified_boundaries(case, app, pilot, screen, navigation_visible)


async def _enter_rail(pilot: Pilot, screen: WorkspaceScreen) -> Sidebar:
    await pilot.press("shift+f6")
    sidebar = screen.query_one(Sidebar)
    await wait_until(lambda: sidebar.navigation_mode and sidebar.has_focus_within)
    return sidebar


@pytest.mark.asyncio
@pytest.mark.parametrize("kind,key", [
    ("viewer", "p"), ("viewer", "n"), ("viewer", "m"), ("viewer", "l"),
    ("viewer", "a"), ("viewer", "y"), ("viewer", "v"), ("viewer", "plus"),
    ("browse", "f"), ("browse", "d"),
])
@pytest.mark.parametrize("navigation_visible", [False, True])
async def test_rail_focused_log_keys_have_no_side_effects(
    kind: str, key: str, navigation_visible: bool,
) -> None:
    case = next(case for case in CASES if case.name == kind)
    app = case.app_factory(navigation_visible)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_case(case, app, pilot)
        app.copy_to_clipboard("retain clipboard sentinel")
        before = (case.state(screen), app.clipboard,
                  app.log_viewer_service.get_custom_paths.call_count)
        sidebar = await _enter_rail(pilot, screen)
        await pilot.press(key)
        await pilot.pause()
        # A dismissed browser or any pushed dialog would change the top screen.
        assert app.screen is screen
        assert (case.state(screen), app.clipboard,
                app.log_viewer_service.get_custom_paths.call_count) == before
        assert sidebar.navigation_mode and sidebar.has_focus_within
        await pilot.press("escape")
        await wait_until(lambda: not sidebar.navigation_mode)
        assert app.screen is screen and app._exception is None


@pytest.mark.asyncio
async def test_browse_priority_enter_stays_off_the_rail(
) -> None:
    case = next(case for case in CASES if case.name == "browse")
    app = case.app_factory(True)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_case(case, app, pilot)
        assert screen.check_action("select_node", ()) is True
        await _enter_rail(pilot, screen)
        # The rail button, not the tree action, owns Enter here.
        assert screen.check_action("select_node", ()) is None
        assert screen.check_action("select_as_file", ()) is None


@pytest.mark.asyncio
@pytest.mark.parametrize("key,expected", [("plus", AddPathModal), ("m", ManagePathsModal),
                                           ("l", LogPickerModal)])
async def test_log_keys_still_open_their_dialogs_from_content(
    key: str, expected: type,
) -> None:
    case = next(case for case in CASES if case.name == "viewer")
    app = case.app_factory(True)
    async with app.run_test(size=(160, 50)) as pilot:
        await open_case(case, app, pilot)
        await pilot.press(key)
        await wait_until(lambda: isinstance(app.screen, expected))


@pytest.mark.asyncio
async def test_pause_still_toggles_from_content() -> None:
    case = next(case for case in CASES if case.name == "viewer")
    app = case.app_factory(True)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_case(case, app, pilot)
        await pilot.press("p")
        await wait_until(lambda: _followed(screen).paused)
        await pilot.press("p")
        await wait_until(lambda: not _followed(screen).paused)


@pytest.mark.asyncio
async def test_f2_toggles_chat_on_console_but_manages_paths_in_picker(
) -> None:
    case = next(case for case in CASES if case.name == "viewer")
    app = case.app_factory(True)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_case(case, app, pilot)
        pane, timer = _followed(screen), _followed(screen)._timer
        await pilot.press("f2")
        await wait_until(lambda: bool(screen.query(ChatPanel)))
        assert not pane.paused and pane._timer is timer
        await collapse_chat(app, pilot, screen)
        await pilot.press("l")
        await wait_until(lambda: isinstance(app.screen, LogPickerModal))
        picker = app.screen
        await pilot.press("f2")
        await wait_until(lambda: isinstance(app.screen, ManagePathsModal))
        assert picker in app.screen_stack and not app.screen.query(ChatPanel)


@pytest.mark.asyncio
async def test_live_tail_keeps_streaming_through_chat_reflow(
) -> None:
    case = next(case for case in CASES if case.name == "viewer")
    app = case.app_factory(True)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_case(case, app, pilot)
        pane = _followed(screen)
        timer, controller = pane._timer, pane.controller
        await open_chat(app, pilot, screen)
        controller.push("beside chat")
        await wait_until(lambda: "beside chat" in pane.lines)
        await pilot.resize_terminal(100, 30)
        await pilot.pause()
        assert screen.has_class("-chat-replace") and not content(screen).display
        controller.push("while replaced")
        await wait_until(lambda: "while replaced" in pane.lines)
        await pilot.resize_terminal(160, 50)
        await collapse_chat(app, pilot, screen)
        assert pane._timer is timer and pane.controller is controller
        assert not pane.paused and controller.stop_calls == 0
        assert screen.query_one(FOLLOW_OUTPUT, RichLog).is_attached


@pytest.mark.asyncio
@pytest.mark.parametrize("route", ["manage-escape", "manage-close", "picker-escape"])
async def test_a_path_dialog_leaves_the_live_tail_running_whichever_way_it_closes(
    route: str,
) -> None:
    # Console tabs keep streaming under a dialog (background tabs do too), so
    # every close route must leave the tab streaming and not paused.
    case = next(case for case in CASES if case.name == "viewer")
    app = case.app_factory(True)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_case(case, app, pilot)
        pane = _followed(screen)
        controller = pane.controller
        await pilot.press("l" if route == "picker-escape" else "m")
        modal = LogPickerModal if route == "picker-escape" else ManagePathsModal
        if route == "manage-close":
            await wait_for_screen_ready(app, modal, required=("#manage_close",))
        else:
            await wait_until(lambda: isinstance(app.screen, modal))
        assert not pane.paused and pane._timer is not None
        controller.push("under the dialog")
        await wait_until(lambda: "under the dialog" in pane.lines)
        if route == "manage-close":
            await wait_for_click_target(app, "#manage_close")
            await _click(pilot, "#manage_close")
        else:
            await pilot.press("escape")
        await wait_until(lambda: app.screen is screen)
        await pilot.pause()
        assert not pane.paused and pane._timer is not None
        assert pane.controller is controller and controller.stop_calls == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("route", ["back", "rail-switch"])
async def test_nested_browse_from_manage_paths_characterises_stack_and_stream(
    route: str,
) -> None:
    # Option (a): the browser adopts the rail. This records what the nested
    # Manage -> Browse stack does on Back and on a rail switch; the safe
    # expectation is no orphaned dialog and a stream that is not left paused.
    case = next(case for case in CASES if case.name == "viewer")
    app = case.app_factory(True)
    async with app.run_test(size=(160, 50)) as pilot:
        viewer = await open_case(case, app, pilot)
        await pilot.press("m")
        await wait_for_screen_ready(app, ManagePathsModal, required=("#manage_browse",))
        manage = app.screen
        await wait_for_click_target(app, "#manage_browse")
        await _click(pilot, "#manage_browse")
        await wait_until(lambda: isinstance(app.screen, BrowseRemoteScreen))
        browse = app.screen
        if route == "back":
            await pilot.press("escape")
            await wait_until(lambda: app.screen is manage)
            assert browse not in app.screen_stack and not _followed(viewer).paused
            return
        sidebar = await _enter_rail(pilot, browse)
        target = sidebar.query_one("#nav_list")
        target.focus()
        await pilot.press("enter")
        await wait_until(lambda: browse not in app.screen_stack)
        stack = tuple(type(screen).__name__ for screen in app.screen_stack)
        assert manage not in app.screen_stack, stack
        assert not _followed(viewer).paused or viewer not in app.screen_stack, stack
