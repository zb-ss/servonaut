"""The Console Run tab keeps native input and output behavior across themes."""

from __future__ import annotations

import asyncio
import io
import shlex
import subprocess
import threading
from collections.abc import Iterator
from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, Mock, create_autospec

import pytest
from textual import events
from textual.screen import Screen
from textual.widgets import Input
from textual.widgets._toast import Toast

from servonaut.config.schema import AppConfig
from servonaut.screens.command_picker import CommandPickerModal, SaveCommandModal
from servonaut.screens.console import RUN_TAB_ID, ConsoleScreen
from servonaut.services.connection_service import ConnectionService
from servonaut.services.ssh_service import SSHService
from servonaut.services.ssh_stream import StreamController
from servonaut.styles.themes import SERVONAUT_THEMES
from tests._async_bounds import wait_for_screen_ready, wait_until
from tests._workspace_reflow_conformance import assert_button_label_painted
from tests.test_console_screen import Host
from tests.test_selection_copy import _Clipboard
from tests.test_selection_copy import clipboard as clipboard
from tests.test_workspace_reflow import _painted

pytestmark = pytest.mark.usefixtures("navigation_open")


THEMES = ("servonaut", "servonaut-light", "ansi-dark", "ansi-light")
SIZES = ((100, 30), (160, 50))
ROW = {"id": "id-web-1", "name": "web-1", "is_custom": True, "username": "operator"}
COMMAND = 'printf "café Ω"'
_TRIPS: list[str] = []


def _refuse(name: str) -> None:
    _TRIPS.append(name)
    raise AssertionError("Unexpected console boundary: " + name)


@dataclass
class _Run:
    lines: tuple[str, ...] = ("café [literal] Ω",)
    stderr: str = ""
    diagnostics: str = ""
    code: int = 0
    held: bool = False
    late: bool = False
    failure: Exception | None = None
    release: threading.Event = field(default_factory=threading.Event)
    closed: bool = False


class _Pipe:
    def __init__(self, run: _Run) -> None:
        self.run = run
        self.rows = iter(run.lines)
        self.released = False

    def readline(self) -> bytes:
        try:
            return (next(self.rows) + "\n").encode()
        except StopIteration:
            if self.run.held and not self.released:
                assert self.run.release.wait(5), "The fake process gate was not released"
                self.released = True
                if self.run.late:
                    return "late café Ω\n".encode()
            return b""

    def close(self) -> None:
        pass


class _Process:
    def __init__(self, run: _Run) -> None:
        self.run = run
        self.stdout = _Pipe(run)
        self.stderr = io.BytesIO(run.stderr.encode())
        self.stdin = None
        self.returncode: int | None = None
        self.terminated = 0

    def terminate(self) -> None:
        self.terminated += 1
        if not self.run.late:
            self.run.release.set()

    def kill(self) -> None:
        self.run.release.set()

    def poll(self) -> int | None:
        return self.returncode

    def wait(self, timeout: float | None = None) -> int:
        self.returncode = -15 if self.terminated else self.run.code
        return self.returncode


class _Log:
    """The real SshLog interface, with neither files nor environment reads."""

    def __init__(self, runner: _Runner) -> None:
        self.run = runner.next_run
        runner.runs.append(self.run)

    def command(self, argv: list[str]) -> list[str]:
        return argv

    def environment(self) -> dict[str, str]:
        return {}

    def read(self) -> str:
        return self.run.diagnostics

    def close(self) -> None:
        self.run.closed = True


class _Runner:
    def __init__(self) -> None:
        self.next_run = _Run()
        self.runs: list[_Run] = []
        self.processes: list[_Process] = []
        self.argv: list[list[str]] = []

    def popen(self, argv: list[str], **kwargs: object) -> _Process:
        if not argv or argv[0] != "fixture-ssh":
            _refuse("unrecognized Popen")
        # This fake accepts only the exact subprocess surface the stream uses.
        assert set(kwargs) == {"stdout", "stderr", "stdin", "env"}
        assert kwargs["stdout"] == kwargs["stderr"] == subprocess.PIPE
        assert kwargs["stdin"] == subprocess.DEVNULL
        assert kwargs["env"] == {}
        self.argv.append(list(argv))
        if self.next_run.failure:
            raise self.next_run.failure
        process = _Process(self.next_run)
        self.processes.append(process)
        return process


class _History:
    def __init__(self) -> None:
        self.commands = ["pwd", "printf older"]
        self.added: list[tuple[str, str]] = []
        self.saved: list[tuple[str, str]] = []

    def get_instance_history(self, instance_id: str) -> list[str]:
        assert instance_id == ROW["id"]
        return list(self.commands)

    def get_global_history(self) -> list[str]:
        return list(self.commands)

    def get_saved_commands(self) -> list[dict[str, str]]:
        return [{"name": "Example command", "command": COMMAND}]

    def add_to_history(self, instance_id: str, command: str) -> None:
        self.added.append((instance_id, command))
        self.commands.append(command)

    def save_command(self, name: str, command: str) -> None:
        self.saved.append((name, command))


def _real_stream(argv: list[str], *, scrub: Any = None) -> StreamController:
    return StreamController(argv, scrub=scrub)


class _Host(Host):
    """A workspace host whose services touch no file, key or network."""

    def __init__(self) -> None:
        super().__init__(_real_stream)
        for theme in SERVONAUT_THEMES:
            self.register_theme(theme)
        self.theme = "servonaut"
        self.animation_level = "none"
        self.demo_mode = False
        self.redaction_service = None
        self.instances = [dict(ROW)]
        self.command_history = _History()
        self.config_manager = SimpleNamespace(
            get=Mock(return_value=AppConfig()),
            save=Mock(side_effect=lambda *a, **kw: _refuse("config save")),
            # Only the app's own theme persistence calls this; it writes nothing here.
            update=Mock(),
        )
        self.connection_service = create_autospec(ConnectionService, instance=True)
        for name, value in {"resolve_profile": None, "get_target_host": "192.0.2.10",
                            "get_proxy_args": [], "get_extra_options": [], "get_target_port": 2222}.items():
            getattr(self.connection_service, name).return_value = value
        self.ssh_service = create_autospec(SSHService, instance=True)
        self.ssh_service.get_key_path.side_effect = lambda *a, **kw: _refuse("key discovery")
        self.ssh_service.discover_key.side_effect = lambda *a, **kw: _refuse("key discovery")
        self.ssh_service.build_ssh_command.side_effect = lambda **kw: ["fixture-ssh", kw["remote_command"]]
        self.vault_command_service = None
        self.vault_lease_cache = None

    def on_mount(self, event: events.Mount) -> None:
        event.prevent_default()
        self.push_screen(Screen())

    def connection_instance(self, instance: dict) -> dict:
        assert instance == ROW
        return dict(ROW)


@pytest.fixture(autouse=True)
def _inert_boundaries(monkeypatch: pytest.MonkeyPatch) -> Iterator[_Runner]:
    _TRIPS.clear()
    for name in ("NO_COLOR", "FORCE_COLOR", "TEXTUAL_THEME"):
        monkeypatch.delenv(name, raising=False)
    runner = _Runner()
    monkeypatch.setattr("servonaut.config.manager.load_secrets_env", lambda: None)
    monkeypatch.setattr("servonaut.services.ssh_stream.SshLog", lambda: _Log(runner))
    monkeypatch.setattr("servonaut.services.ssh_stream.background_process_kwargs", lambda: {})
    monkeypatch.setattr("servonaut.services.ssh_stream.track_background_process", lambda process: None)
    monkeypatch.setattr("servonaut.services.ssh_stream.subprocess.Popen", runner.popen)
    monkeypatch.setattr("subprocess.run", lambda *a, **kw: _refuse("subprocess run"))
    monkeypatch.setattr("asyncio.create_subprocess_exec", AsyncMock(side_effect=lambda *a, **kw: _refuse("async process")))
    monkeypatch.setattr("socket.create_connection", lambda *a, **kw: _refuse("network"))
    monkeypatch.setattr(asyncio.BaseEventLoop, "create_connection", AsyncMock(side_effect=lambda *a, **kw: _refuse("network")))
    monkeypatch.setattr("webbrowser.open", lambda *a, **kw: _refuse("browser"))
    for name in ("get_password", "set_password", "delete_password"):
        monkeypatch.setattr("keyring." + name, lambda *a, **kw: _refuse("keyring"))
    resolved = {"host": "192.0.2.10", "username": "operator", "key_path": None,
                "proxy_args": [], "extra_options": [], "port": 2222, "profile": None}
    monkeypatch.setattr("servonaut.services.ssh_credentials.resolve_with_vault", AsyncMock(return_value=resolved))
    yield runner
    for run in runner.runs:
        run.release.set()
    assert not _TRIPS


async def _open(app: _Host, pilot: Any) -> ConsoleScreen:
    console = ConsoleScreen(dict(ROW), stream_factory=_real_stream)
    await app.push_screen(console)
    field = console.query_one("#console_input", Input)
    await wait_until(lambda: console.is_mounted and console.query("#console_input"))
    field.focus()
    await wait_until(lambda: app.focused is field)
    await pilot.pause()
    return console


def _controls(app: _Host, console: ConsoleScreen) -> tuple:
    """The input is on screen, hit-testable and buttons paint their labels."""
    field = console.query_one("#console_input", Input)
    output = console._panes[RUN_TAB_ID].output
    assert console.region.contains_region(field.region)
    for row in range(field.region.y, field.region.bottom):
        assert app.get_widget_at(field.region.x + 2, row)[0] is field
    assert output.region.bottom <= field.region.y
    assert "web-1" in _painted(app, console.query_one("#console_prompt"))
    for button_id in ("console_follow_log", "console_open_files"):
        assert_button_label_painted(app, console.query_one(f"#{button_id}"))
    return tuple(field.region), tuple(output.region)


async def _submit(console: ConsoleScreen, pilot: Any, command: str) -> None:
    field = console.query_one("#console_input", Input)
    field.focus()
    await wait_until(lambda: console.app.focused is field)
    field.value = command
    await pilot.press("enter")


def _run_lines(console: ConsoleScreen) -> list[str]:
    return console._panes[RUN_TAB_ID].lines


@pytest.mark.asyncio
@pytest.mark.parametrize("theme", THEMES)
@pytest.mark.parametrize("size", SIZES)
async def test_console_native_tail_history_copy_stop_and_leave(theme: str, size: tuple[int, int], _inert_boundaries: _Runner, clipboard: _Clipboard) -> None:
    runner = _inert_boundaries
    app = _Host()
    app.theme = theme
    async with app.run_test(size=size) as pilot:
        base = app.screen
        console = await _open(app, pilot)
        positions = _controls(app, console)
        runner.next_run = _Run(lines=tuple(f"line {index}" for index in range(120)) + (" café [literal] Ω ",))
        await _submit(console, pilot, COMMAND)
        output = console._panes[RUN_TAB_ID].output
        await wait_until(lambda: any(line.startswith("✓ exit 0") for line in _run_lines(console)))
        await wait_until(lambda: output.max_scroll_y > 0 and output.scroll_y == output.max_scroll_y)
        assert _controls(app, console) == positions
        assert "café [literal] Ω" in _painted(app, output)
        assert console._history[-1] == COMMAND and app.command_history.added == [(ROW["id"], COMMAND)]
        field = console.query_one("#console_input", Input)
        await pilot.press("up")
        assert field.value == COMMAND
        await pilot.press("up")
        assert field.value == "printf older"
        await pilot.press("down", "down")
        assert field.value == ""
        output.focus()
        await wait_until(lambda: app.focused is output)
        await pilot.press("y")
        expected = console._panes[RUN_TAB_ID].visible_text()
        assert clipboard.calls == [expected] and " café [literal] Ω " in expected.splitlines()
        assert runner.argv == [["fixture-ssh", f"bash -ic {shlex.quote(COMMAND)}"]]
        app.ssh_service.build_ssh_command.assert_called_once_with(
            host="192.0.2.10", username="operator", key_path=None,
            remote_command=f"bash -ic {shlex.quote(COMMAND)}", proxy_args=[], port=2222,
            extra_options=[],
        )
        held = runner.next_run = _Run(lines=(), held=True)
        await _submit(console, pilot, "printf held")
        await wait_until(lambda: console._run_busy and runner.processes[-1].run is held)
        process = runner.processes[-1]
        await pilot.press("ctrl+c")
        await wait_until(lambda: held.closed and not console._run_busy)
        assert process.terminated == 1 and app.screen is console
        assert _controls(app, console) == positions
        output.focus()
        await wait_until(lambda: app.focused is output)
        await pilot.press("escape")
        await wait_until(lambda: app.screen is base)
        assert app._exception is None


@pytest.mark.asyncio
@pytest.mark.parametrize("native_writer", [False, True])
async def test_console_copy_keeps_exact_payload_and_input_printable_keys(native_writer: bool, _inert_boundaries: _Runner, clipboard: _Clipboard) -> None:
    clipboard.succeeds = native_writer
    app = _Host()
    async with app.run_test(size=(100, 30)) as pilot:
        console = await _open(app, pilot)
        await pilot.press("y", "v")
        assert console.query_one("#console_input", Input).value == "yv"
        assert clipboard.calls == []
        pane = console._panes[RUN_TAB_ID]
        pane.write_line("café [literal] Ω")
        pane.output.focus()
        await wait_until(lambda: app.focused is pane.output)
        expected = pane.visible_text()
        await pilot.press("y")
        assert clipboard.calls == [expected]
        if not native_writer:
            assert app.clipboard == expected


@pytest.mark.asyncio
@pytest.mark.parametrize("route", ["picker", "save"])
async def test_console_picker_fills_without_running_and_save_uses_trimmed_name(route: str, _inert_boundaries: _Runner) -> None:
    runner = _inert_boundaries
    app = _Host()
    async with app.run_test(size=(100, 30)) as pilot:
        console = await _open(app, pilot)
        field = console.query_one("#console_input", Input)
        if route == "picker":
            await pilot.press("ctrl+r")
            await wait_until(lambda: isinstance(app.screen, CommandPickerModal))
            await pilot.press("enter")
            await wait_until(lambda: app.screen is console)
            assert field.value == COMMAND and field.cursor_position == len(COMMAND)
            assert app.focused is field and runner.argv == []
        else:
            field.value = "  " + COMMAND + "  "
            await pilot.press("ctrl+s")
            await wait_for_screen_ready(app, SaveCommandModal, required=("#save_name_input",))
            app.screen.query_one("#save_name_input", Input).value = "  Example  "
            await pilot.press("enter")
            await wait_until(lambda: app.screen is console)
            assert app.command_history.saved == [("Example", COMMAND)]
            assert app.focused is field and runner.argv == []


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["spawn", "ssh"])
async def test_console_loading_and_terminal_failure_stay_literal_and_input_usable(failure: str, _inert_boundaries: _Runner) -> None:
    runner = _inert_boundaries
    app = _Host()
    async with app.run_test(size=(100, 30)) as pilot:
        console = await _open(app, pilot)
        positions = _controls(app, console)
        field = console.query_one("#console_input", Input)
        output = console._panes[RUN_TAB_ID].output
        run = runner.next_run = (_Run(failure=OSError("Connection refused")) if failure == "spawn"
                                else _Run(lines=(), stderr="operator@192.0.2.10: Permission denied (publickey).\n", code=255, held=True))
        await _submit(console, pilot, "printf failure")
        if failure == "ssh":
            await wait_until(lambda: console._run_busy and len(runner.processes) == 1)
            assert not run.closed and runner.processes[-1].returncode is None
            assert app.focused is field and not field.disabled
            await pilot.press("p", "w", "d")
            await wait_until(lambda: field.value == "pwd")
            assert _controls(app, console) == positions
            assert len(runner.argv) == 1
            run.release.set()
        expected = "Connection refused" if failure == "spawn" else "Permission denied (publickey)."
        await wait_until(lambda: any(expected in line for line in _run_lines(console)) and not console._run_busy)
        await wait_until(lambda: expected in _painted(app, output))
        assert not console._run_busy and app.screen is console
        assert app.focused is field and not field.disabled
        assert field.value == ("pwd" if failure == "ssh" else "")
        assert _controls(app, console) == positions
        assert app._exception is None


@pytest.mark.asyncio
async def test_console_escape_stops_process_and_late_worker_does_not_reopen_screen(_inert_boundaries: _Runner) -> None:
    runner = _inert_boundaries
    app = _Host()
    async with app.run_test(size=(100, 30)) as pilot:
        base = app.screen
        console = await _open(app, pilot)
        run = runner.next_run = _Run(lines=(), held=True, late=True)
        await _submit(console, pilot, "printf late")
        await wait_until(lambda: console._run_busy and len(runner.processes) == 1)
        process = runner.processes[-1]
        console._panes[RUN_TAB_ID].output.focus()
        await wait_until(lambda: app.focused is console._panes[RUN_TAB_ID].output)
        await pilot.press("escape")
        await wait_until(lambda: app.screen is base and not console.is_attached)
        assert process.terminated == 1
        run.release.set()
        await wait_until(lambda: run.closed)
        assert app.screen is base and not console.is_attached
        assert app._exception is None
        assert len(runner.argv) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("theme", THEMES)
@pytest.mark.parametrize("size", SIZES)
async def test_console_notification_never_obscures_input(theme: str, size: tuple[int, int]) -> None:
    app = _Host()
    app.theme = theme
    async with app.run_test(size=size, notifications=True) as pilot:
        console = await _open(app, pilot)
        positions = _controls(app, console)
        console.notify("Fixture command information", title="Command", timeout=30)
        # Measure only once the toast has been laid out; a toast that exists
        # but has no region yet covers nothing and would hide an overlap.
        await wait_until(lambda: any(toast.region.area for toast in app.screen.query(Toast)))
        assert _controls(app, console) == positions


@pytest.mark.asyncio
async def test_console_input_ctrl_c_stops_the_running_command(_inert_boundaries: _Runner) -> None:
    """Ctrl+C is a priority binding of the screen: it stops the command even from the input."""
    runner = _inert_boundaries
    app = _Host()
    async with app.run_test(size=(100, 30)) as pilot:
        console = await _open(app, pilot)
        run = runner.next_run = _Run(lines=(), held=True)
        await _submit(console, pilot, "printf held")
        await wait_until(lambda: console._run_busy and len(runner.processes) == 1)
        field = console.query_one("#console_input", Input)
        field.value = "native input selection"
        await pilot.press("ctrl+c")
        await wait_until(lambda: any(line.startswith("■ stopped") for line in _run_lines(console)))
        assert run.closed and runner.processes[-1].terminated == 1
        assert field.value == "native input selection"
