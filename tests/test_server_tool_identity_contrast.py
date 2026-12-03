"""Server identity in Files and Console stays correct, literal and readable."""

from __future__ import annotations

from collections.abc import Iterator
import io
import json
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import pytest
from rich.console import Console
from rich.style import Style
from textual.pilot import Pilot
from textual.widget import Widget
from textual.widgets import Button, Input, Static

from servonaut.screens.console import ConsoleScreen
from servonaut.screens.files import FilesScreen
from servonaut.styles.themes import SERVONAUT_ANSI_DARK, SERVONAUT_ANSI_LIGHT
from servonaut.utils.instance_resolver import display_name
from servonaut.widgets.chat_panel import ChatPanel
from servonaut.widgets.file_pane import FilePane
from servonaut.widgets.sidebar import Sidebar
from tests._async_bounds import wait_until
from tests._workspace_reflow_conformance import content, open_chat, tab_to
from tests.test_navigation_dialog_contrast import _assert_readable
from tests.test_files_screen import REMOTE_TREE
from tests.test_workspace_server_reflow import _chat_key_on_files  # noqa: F401  (F2 is Rename on Files)
from tests.test_workspace_server_screens import (  # noqa: F401
    _files_environment, _ServerWorkspaceApp, _server,
)

pytestmark = pytest.mark.usefixtures("navigation_open")


THEMES = ["servonaut", "servonaut-light", "ansi-dark", "ansi-light"]


@pytest.fixture(autouse=True)
def _no_external_operations(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    for name in ("NO_COLOR", "FORCE_COLOR", "TEXTUAL_THEME"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(ChatPanel, "on_mount", lambda self: None)
    refusals = []

    def refuse(*args: object, **kwargs: object) -> None:
        refusals.append("external operation")
        raise AssertionError("Unexpected external operation")

    monkeypatch.setattr("servonaut.services.remote_session.run_ssh", refuse)
    monkeypatch.setattr("socket.create_connection", refuse)
    monkeypatch.setattr("httpx.Client.send", refuse)
    monkeypatch.setattr("httpx.AsyncClient.send", refuse)
    yield
    assert not refusals


@pytest.fixture
def hosts() -> Iterator[list[_ServerWorkspaceApp]]:
    apps: list[_ServerWorkspaceApp] = []
    yield apps
    for app in apps:
        app.scan_service.scan_server.assert_not_awaited()
        app.ovh_vps_service.upgrade.assert_not_awaited()
        app.ovh_vps_service.reinstall.assert_not_awaited()
        assert app.transfer_manager.requests == []


def _host(
    hosts: list[_ServerWorkspaceApp], theme: str, navigation_visible: bool,
) -> _ServerWorkspaceApp:
    app = _ServerWorkspaceApp(navigation_visible)
    app.theme = theme
    app.vault_command_service = None
    app.ansi_theme_dark = SERVONAUT_ANSI_DARK
    app.ansi_theme_light = SERVONAUT_ANSI_LIGHT
    app.scan_service.scan_server = AsyncMock(side_effect=AssertionError("Unexpected scan"))
    app.ovh_vps_service.upgrade = AsyncMock(side_effect=AssertionError("Unexpected resize"))
    app.ovh_vps_service.reinstall = AsyncMock(side_effect=AssertionError("Unexpected reinstall"))
    hosts.append(app)
    return app


def _painted_rows(app: _ServerWorkspaceApp, widget: Widget) -> list[tuple[int, int, str]]:
    """Crop actual composed rows to the widget and the terminal viewport."""
    bounds = widget.region.intersection(app.screen.region)
    strips = app.screen._compositor.render_strips()
    return [
        (bounds.x, y, strips[y].crop(bounds.x, bounds.right).text)
        for y in range(bounds.y, bounds.bottom)
    ]


def _label_styles(app: _ServerWorkspaceApp, widget: Widget, label: str) -> list[Style]:
    for left, y, row in _painted_rows(app, widget):
        offset = row.find(label)
        if offset < 0:
            continue
        cells = range(left + offset, left + offset + len(label))
        if not all(app.get_widget_at(x, y)[0] is widget for x in cells):
            continue
        return [app.screen._compositor.get_style_at(x, y) for x in cells]
    pytest.fail(f"Complete {label!r} is not painted and hit-testable in {widget!r}")


def _text(app: _ServerWorkspaceApp, widget: Widget) -> str:
    return "\n".join(row for _, _, row in _painted_rows(app, widget))


def _capture(app: _ServerWorkspaceApp, directory: Path, name: str) -> None:
    """Keep the native frame before a paint assertion can fail."""
    console = Console(
        width=app.size.width, height=app.size.height, file=io.StringIO(),
        force_terminal=True, color_system="truecolor", record=True,
        legacy_windows=False, safe_box=False,
    )
    console.print(app.screen._compositor.render_update(
        full=True, screen_stack=app._background_screens, simplify=False,
    ))
    light = app.theme.endswith("light")
    palette = SERVONAUT_ANSI_LIGHT if light else SERVONAUT_ANSI_DARK
    directory.joinpath(f"{name}.svg").write_text(
        console.export_svg(title=name, theme=palette, clear=False), encoding="utf-8",
    )
    widgets = {}
    for selector in (
        "#workspace_context", "#files_title", "#pane_local", "#pane_remote",
        "#console_title", "#console_prompt", "#console_input",
    ):
        matches = list(app.screen.query(selector))
        if matches:
            widget = matches[0]
            widgets[selector] = {
                "region": list(widget.region), "display": widget.display,
                "scroll_offset": list(widget.scroll_offset),
                "painted": _text(app, widget),
            }
    directory.joinpath(f"{name}.json").write_text(json.dumps({
        "theme": app.theme, "viewport": list(app.size),
        "export_palette": "SERVONAUT_ANSI_LIGHT" if light else "SERVONAUT_ANSI_DARK",
        "navigation_visible": app.screen.query_one(Sidebar).display,
        "focused": app.focused.id if app.focused else None,
        "widgets": widgets,
    }, indent=2) + "\n", encoding="utf-8")


def _prefix(kind: str) -> str:
    return "Files" if kind == "files" else "Console"


async def _open(app: _ServerWorkspaceApp, pilot: Pilot, kind: str, row: dict | None = None):
    row = row if row is not None else app.instances[0]
    screen = FilesScreen(row) if kind == "files" else ConsoleScreen(row)
    await app.push_screen(screen)
    await pilot.pause()
    if kind == "files":
        remote = screen.query_one("#pane_remote", FilePane)
        await wait_until(lambda: screen._ends["remote"].conn is not None and not remote.is_loading)
    else:
        await wait_until(lambda: bool(screen.query("#console_input")))
    await pilot.pause()
    return screen


def _primary(screen: Any) -> Widget:
    if isinstance(screen, FilesScreen):
        return screen.query_one("#pane_local .pane-table")
    return screen.query_one("#console_input", Input)


def _state(screen: Any) -> tuple[object, ...]:
    if isinstance(screen, FilesScreen):
        local = screen.query_one("#pane_local", FilePane)
        remote = screen.query_one("#pane_remote", FilePane)
        return (local, remote, local.path, remote.path, tuple(sorted(remote.marked)),
                screen._active_side)
    field = screen.query_one("#console_input", Input)
    return field, field.value, screen._working.path


def _identity_surfaces(screen: Any) -> list[tuple[Widget, str]]:
    """Every widget that shows the server's name, with the text it must paint."""
    if isinstance(screen, FilesScreen):
        shown = screen._shown_name(screen._ends["remote"])
        return [
            (screen.query_one("#files_title", Static), shown),
            # The pane names the connection's own server, without the account.
            (
                screen.query_one("#pane_remote .pane-source", Button),
                screen.app.redact_display_text(
                    screen.app.connection_instance(screen._ends["remote"].instance)["name"],
                ),
            ),
        ]
    shown = screen._server_label()
    return [
        (screen.query_one("#console_server", Button), shown),
        (screen.query_one("#console_prompt"), shown),
    ]


async def _click(app: _ServerWorkspaceApp, pilot: Pilot, button: Button) -> None:
    await wait_until(lambda: not button.has_class("-active"))
    assert app.get_widget_at(*button.region.center)[0] is button
    assert await pilot.click(button)
    await pilot.pause()


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["files", "console"])
@pytest.mark.parametrize("theme", THEMES)
@pytest.mark.parametrize("navigation_visible,width", [(True, 149), (False, 109)])
async def test_identity_stays_painted_beside_chat_and_navigation_toggles(
    hosts: list[_ServerWorkspaceApp], tmp_path: Path,
    kind: str, theme: str, navigation_visible: bool, width: int,
) -> None:
    # The narrowest native samples that keep the content beside the chat
    # (see test_workspace_server_reflow).
    app = _host(hosts, theme, navigation_visible)
    async with app.run_test(size=(width, 40)) as pilot:
        screen = await _open(app, pilot, kind)
        panel = await open_chat(app, pilot, screen)
        assert content(screen).display and not screen.has_class("-chat-replace")
        await tab_to(pilot, _primary(screen))
        _capture(app, tmp_path, f"{kind}-native-with-chat")
        context = screen.query_one("#workspace_context", Static)
        _label_styles(app, context, f"{_prefix(kind)} · web-1")
        for widget, shown in _identity_surfaces(screen):
            _label_styles(app, widget, shown)
        baseline, focus = _state(screen), app.focused
        navigation = screen.query_one("#workspace_navigation", Button)
        await _click(app, pilot, navigation)
        await _click(app, pilot, navigation)
        assert screen.query_one(Sidebar).display is navigation_visible
        assert _state(screen) == baseline
        expected_focus = focus if navigation_visible else panel.query_one("#chat-input")
        assert app.focused is expected_focus
        _label_styles(app, context, f"{_prefix(kind)} · web-1")
        assert app._exception is None


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["files", "console"])
@pytest.mark.parametrize("size", [(160, 50), (100, 30)])
@pytest.mark.parametrize("navigation_visible", [False, True])
async def test_real_demo_key_refreshes_identity_without_rebuilding_the_screen(
    hosts: list[_ServerWorkspaceApp], tmp_path: Path,
    kind: str, size: tuple[int, int], navigation_visible: bool,
) -> None:
    app = _host(hosts, "servonaut", navigation_visible)
    row = app.instances[0]
    # Use a supported ID shape to exercise shown-ID redaction and real targeting.
    row.update(name="web-1", id="i-0123456789abcdef0", account="team", account_qualified=True)
    original_id = row["id"]
    async with app.run_test(size=size) as pilot:
        screen = await _open(app, pilot, kind, row)
        baseline, focus = _state(screen), app.focused
        workers = tuple(app.workers)
        context = screen.query_one("#workspace_context", Static)
        surfaces = [widget for widget, _ in _identity_surfaces(screen)]
        for demo in (True, False):
            await pilot.press("ctrl+shift+d")
            await pilot.pause()
            _capture(app, tmp_path, f"{kind}-demo-{demo}")
            assert app.demo_mode is demo
            shown = display_name(row)
            assert context.render().plain == f"{_prefix(kind)} · {shown}"
            for widget, expected in _identity_surfaces(screen):
                _label_styles(app, widget, expected)
            if demo:
                assert row["name"] != "web-1" and row["id"] != original_id
                painted = context.render().plain + "".join(
                    _text(app, widget) for widget in surfaces
                )
                assert "web-1" not in painted and "team" not in painted
            assert app.connection_instance(row)["id"] == original_id
            assert _state(screen) == baseline and app.focused is focus
            assert tuple(app.workers) == workers
            _label_styles(app, context, f"{_prefix(kind)} · {shown}")
        # The live hook must redraw the existing widgets, not replace them.
        assert [widget for widget, _ in _identity_surfaces(screen)] == surfaces
        _label_styles(app, context, f"{_prefix(kind)} · team/web-1")
        assert app._exception is None


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["files", "console"])
async def test_untrusted_server_name_is_literal_everywhere(
    hosts: list[_ServerWorkspaceApp], tmp_path: Path, kind: str,
) -> None:
    app = _host(hosts, "servonaut", False)
    row = app.instances[0]
    row["name"] = "web[/b]"
    async with app.run_test(size=(100, 30)) as pilot:
        screen = await _open(app, pilot, kind)
        _capture(app, tmp_path, f"{kind}-literal-name")
        context = screen.query_one("#workspace_context", Static)
        assert context.render().plain == f"{_prefix(kind)} · web[/b]"
        for widget, shown in _identity_surfaces(screen):
            assert shown == "web[/b]"
            _label_styles(app, widget, shown)
        if kind == "files":
            # The connection is opened for the real record, not for what is shown.
            assert app.server_connections.acquired == [row["id"]]
        assert app.focused is _primary(screen) and app._exception is None


@pytest.mark.asyncio
async def test_file_path_demo_toggle_redraws_without_mutating_operational_path(
    hosts: list[_ServerWorkspaceApp], monkeypatch: pytest.MonkeyPatch,
) -> None:
    app = _host(hosts, "servonaut", False)
    # Documentation-range IPs are already demo stand-ins, so use a neutral
    # public address to exercise actual address redaction.
    app.instances[0]["public_ip"] = "1.1.1.1"
    path = "/srv/web-1/1.1.1.1/[b]report[/b]"
    monkeypatch.setitem(REMOTE_TREE, path, [])
    async with app.run_test(size=(100, 30)) as pilot:
        screen = await _open(app, pilot, "files")
        remote = screen.query_one("#pane_remote", FilePane)
        await remote.go(path)
        await pilot.pause()
        shown = screen.query_one("#pane_remote .pane-path", Static)
        assert remote.path == path and shown.render().plain.strip() == path
        for demo in (True, False):
            await pilot.press("ctrl+shift+d")
            await pilot.pause()
            assert app.demo_mode is demo
            text = shown.render().plain.strip()
            assert text == app.redact_display_text(path)
            if demo:
                assert "web-1" not in text and "1.1.1.1" not in text
            assert remote.path == path and app.focused is _primary(screen)
        assert app._exception is None


@pytest.mark.asyncio
@pytest.mark.parametrize("navigation_visible", [False, True])
async def test_long_identity_and_path_never_squeeze_the_lists(
    hosts: list[_ServerWorkspaceApp], navigation_visible: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app = _host(hosts, "servonaut", navigation_visible)
    app.instances[0]["name"] = "server " + "segment " * 100
    path = "/srv/" + "nested/" * 130 + "visible-tail"
    monkeypatch.setitem(REMOTE_TREE, path, [])
    async with app.run_test(size=(100, 30)) as pilot:
        screen = await _open(app, pilot, "files")
        remote = screen.query_one("#pane_remote", FilePane)
        await remote.go(path)
        await pilot.pause()
        for side in ("local", "remote"):
            table = screen.query_one(f"#pane_{side} .pane-table")
            assert table.region.height >= 4
            assert app.get_widget_at(*table.region.center)[0] is table
        assert screen.query_one("#files_title", Static).region.height == 1
        assert screen.query_one("#pane_remote .pane-path").region.height == 1
        assert remote.path == path and app.focused is _primary(screen)
        assert app._exception is None


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["files", "console"])
@pytest.mark.parametrize("name,shown_id,expected", [
    ("web[/b]", "id-web", "web[/b]"),
    ("web\x1b\u202e-1", "id-web", "web\\x1b\\u202e-1"),
    ("", "id[/b]", "id[/b]"),
    ("", "", "server"),
])
async def test_context_uses_literal_terminal_safe_shown_identity(
    hosts: list[_ServerWorkspaceApp], kind: str, name: str, shown_id: str, expected: str,
) -> None:
    app = _host(hosts, "servonaut", False)
    app.instances[0].update(name=name, id=shown_id)
    async with app.run_test(size=(100, 30)) as pilot:
        await _open(app, pilot, kind)
        context = app.screen.query_one("#workspace_context", Static)
        assert context.render().plain == f"{_prefix(kind)} · {expected}"
        _label_styles(app, context, f"{_prefix(kind)} · {expected}")
        assert app._exception is None


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["files", "console"])
@pytest.mark.parametrize("theme", THEMES)
@pytest.mark.parametrize("size", [(160, 50), (100, 30)])
@pytest.mark.parametrize("navigation_visible", [False, True])
async def test_header_labels_have_readable_actual_paint(
    hosts: list[_ServerWorkspaceApp], tmp_path: Path,
    kind: str, theme: str, size: tuple[int, int], navigation_visible: bool,
) -> None:
    app = _host(hosts, theme, navigation_visible)
    async with app.run_test(size=size) as pilot:
        screen = await _open(app, pilot, kind)
        body = content(screen)
        row = screen.query_one("#main-layout")
        sidebar = screen.query_one(Sidebar)

        def layout_ready() -> bool:
            available = row.content_region.width - (
                sidebar.outer_size.width if sidebar.display else 0
            )
            return (
                available > 0
                and sidebar.display is navigation_visible
                and body.region.width == available
                and screen.has_class("-content-narrow")
                is (available < screen.CONTENT_NARROW_WIDTH)
            )

        await wait_until(layout_ready)
        _capture(app, tmp_path, f"{kind}-initial-header")
        narrow = screen.has_class("-content-narrow")
        # The established contrast helper resolves actual dim/reverse/default
        # paint against all six explicit export palettes, including both ANSI backgrounds.
        if kind == "files":
            labels = [
                ("#files_title", "Files"),
                ("#pane_local .pane-source", "Local" if narrow else "This computer"),
                ("#pane_remote .pane-source", "web-1"),
            ]
        else:
            labels = [
                ("#console_title", "Console"),
                ("#console_server", "web-1"),
                ("#console_prompt", "web-1:~ $"),
            ]
        for selector, label in labels:
            widget = screen.query_one(selector)
            _assert_readable(_label_styles(app, widget, label), context=f"{theme}/{label}")
        primary = _primary(screen)
        assert app.focused is primary
        assert app.get_widget_at(*primary.region.center)[0] is primary
        assert app._exception is None
