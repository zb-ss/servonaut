"""ConsoleScreen: Run tab, log tabs, keys, filter and lifecycle (no real SSH)."""
from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any, Callable, Dict, List, Optional
from unittest.mock import MagicMock

import pytest
from textual import events
from textual.screen import Screen
from textual.widgets import Button, Input, Label, Tabs

from servonaut.app import ServonautApp
from servonaut.config.schema import AppConfig
from servonaut.screens.console import FULL_SCREEN_MESSAGE, RUN_TAB_ID, ConsoleScreen
from servonaut.screens.log_picker import LogPickerModal
from servonaut.services.connection_service import ConnectionService
from servonaut.services.ssh_service import SSHService
from servonaut.services.ssh_stream import StreamBatch
from servonaut.styles import CSS_FILES
from tests._async_bounds import wait_until

SERVER = {
    "id": "id-web-1", "name": "web-1", "is_custom": True,
    "public_ip": "192.0.2.10", "state": "running", "type": "small",
    "private_ip": "10.0.0.1", "region": "local", "key_name": "",
}


class FakeController:
    """A StreamController stand-in that records its lifecycle."""

    def __init__(
        self, argv: List[str], *, scrub: Optional[Callable[[str], str]] = None,
        lines: List[str] = (), ended: bool = True, returncode: Optional[int] = 0,
        stderr: str = "", diagnostics: str = "", duration: float = 0.2,
    ) -> None:
        self.argv = argv
        self.pending = list(lines)
        self.ended = ended
        self.returncode = returncode
        self.stderr_text = diagnostics + stderr
        self.pending_errors = [line for line in stderr.splitlines() if line.strip()]
        self.dropped = 0
        self.diagnostics = diagnostics
        self.duration = duration
        self.paused = False
        self.running = False
        self.stopped_by_user = False
        self.start_calls = 0
        self.stop_calls = 0
        self._stopped = False

    @property
    def remote_command(self) -> str:
        return self.argv[-1]

    def start(self) -> None:
        self.start_calls += 1
        self.running = True

    def push(self, *lines: str) -> None:
        self.pending.extend(lines)

    def drain(self, max_lines: int = 10) -> StreamBatch:
        if self.paused:
            return StreamBatch([], False)
        take, self.pending = self.pending[:max_lines], self.pending[max_lines:]
        errors, self.pending_errors = self.pending_errors, []
        done = (self.ended or self._stopped) and not self.pending
        if done:
            self.running = False
        return StreamBatch(take, done, errors)

    def pause(self) -> None:
        self.paused = True

    def resume(self) -> None:
        self.paused = False

    def stop(self, timeout: float = 3.0) -> None:
        self.stop_calls += 1
        self._stopped = True
        self.stopped_by_user = True
        self.returncode = None
        self.pending = []
        self.paused = False
        self.running = False


class Factory:
    def __init__(self, script: Optional[Callable[[str], Dict[str, Any]]] = None) -> None:
        self.script = script or (lambda command: {})
        self.created: List[FakeController] = []

    def __call__(self, argv: List[str], *, scrub=None) -> FakeController:
        controller = FakeController(argv, scrub=scrub, **self.script(argv[-1]))
        self.created.append(controller)
        return controller

    def commands(self) -> List[str]:
        return [c.remote_command for c in self.created]


class FakeLogs:
    last_probe_source = None

    def __init__(self, available: List[str] = ("/var/log/syslog", "/var/log/app.log.1.gz")) -> None:
        self.available = list(available)
        self.custom: List[str] = []
        self.probes = 0

    async def probe_log_paths(self, instance, ssh, connection, rows=None):
        self.probes += 1
        return list(self.available)

    async def scan_log_directories(self, instance, ssh, connection, rows=None):
        return []

    def classify_log_file(self, path: str) -> str:
        return "compressed" if path.endswith(".gz") else "active"

    def get_read_command(self, path: str, lines: int) -> str:
        return f"tail -n {lines} -F {path}"

    async def resolve_connection(self, instance, ssh, connection, team_rows=None, rows=None):
        return {
            "host": "192.0.2.10", "username": "root", "key_path": None,
            "proxy_args": [], "port": None, "extra_options": [],
        }

    def get_custom_paths(self, instance_id: str) -> List[str]:
        return list(self.custom)

    def set_custom_paths(self, instance_id: str, paths: List[str]) -> None:
        self.custom = list(paths)


class FakeHistory:
    def __init__(self, items: List[str] = ()) -> None:
        self.items = list(items)

    def get_instance_history(self, instance_id: str) -> List[str]:
        return list(self.items)

    def add_to_history(self, instance_id: str, command: str) -> None:
        self.items.append(command)

    def get_saved_commands(self) -> List[dict]:
        return []

    def get_global_history(self) -> List[str]:
        return list(self.items)


class Host(ServonautApp):
    CSS_PATH = [str(path) for path in CSS_FILES]

    def __init__(self, factory: Factory, **screen_kwargs: Any) -> None:
        super().__init__()
        self.config_manager = MagicMock()
        self.config_manager.get.return_value = AppConfig()
        self.connection_service = ConnectionService(self.config_manager)
        self.ssh_service = SSHService(self.config_manager)
        self.log_viewer_service = FakeLogs()
        self.command_history = FakeHistory()
        self.vault_command_service = None
        self.vault_lease_cache = None
        self.bw_ssh_keys = None
        self.instances = [dict(SERVER)]
        self.factory = factory
        self.screen_kwargs = screen_kwargs

    def on_mount(self, event: events.Mount) -> None:
        event.prevent_default()
        self.push_screen(Screen())
        self.push_screen(ConsoleScreen(
            dict(SERVER), stream_factory=self.factory, **self.screen_kwargs,
        ))

    async def on_unmount(self, event: events.Unmount) -> None:
        event.prevent_default()


async def open_console(app: Host, pilot) -> ConsoleScreen:
    await wait_until(lambda: isinstance(app.screen, ConsoleScreen) and app.screen.is_mounted)
    screen = app.screen
    await wait_until(lambda: screen.query("#console_input") and not screen.is_being_dismantled())
    await pilot.pause()
    return screen


async def submit(pilot, screen: ConsoleScreen, command: str) -> None:
    field = screen.query_one("#console_input", Input)
    field.focus()
    field.value = command
    await pilot.press("enter")


def run_lines(screen: ConsoleScreen) -> List[str]:
    return screen._panes[RUN_TAB_ID].lines


def notes_of(screen: ConsoleScreen) -> List[str]:
    notes: List[str] = []
    screen.notify = lambda message, *a, **k: notes.append(str(message))  # type: ignore[method-assign]
    return notes


def label_text(screen: ConsoleScreen, selector: str) -> str:
    widget = screen.query_one(selector, Label)
    return str(widget.render())


def tab_ids(screen: ConsoleScreen) -> List[str]:
    return [tab.id for tab in screen.query_one("#console_tabs", Tabs).query("Tab")]


async def follow(screen: ConsoleScreen, path: str) -> str:
    screen.apply_request(follow_path=path)
    await wait_until(
        lambda: path in screen._follow_tabs
        and screen._active_tab_id() == screen._follow_tabs[path]
    )
    return screen._follow_tabs[path]


# ---------------------------------------------------------------------------
# Run tab
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_run_echoes_prompt_streams_and_prints_exit_line() -> None:
    factory = Factory(lambda command: {"lines": ["load average: 0.1"]})
    app = Host(factory)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_console(app, pilot)
        await submit(pilot, screen, "uptime")
        await wait_until(lambda: "✓ exit 0 · 0.2 s" in run_lines(screen))
        lines = run_lines(screen)
        assert "web-1:~ $ uptime" in lines
        assert "load average: 0.1" in lines
        assert lines.index("web-1:~ $ uptime") < lines.index("load average: 0.1")
        assert factory.created[0].remote_command.startswith("bash -ic ")
        assert screen.query_one("#console_input", Input).value == ""
        assert not screen._run_busy


@pytest.mark.asyncio
async def test_nonzero_exit_and_stderr_are_shown() -> None:
    factory = Factory(lambda c: {"returncode": 2, "stderr": "ls: cannot access 'x'\nbash: no job control"})
    app = Host(factory)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_console(app, pilot)
        await submit(pilot, screen, "ls x")
        await wait_until(lambda: "✗ exit 2 · 0.2 s" in run_lines(screen))
        assert "ls: cannot access 'x'" in run_lines(screen)
        assert not any("no job control" in line for line in run_lines(screen))


@pytest.mark.asyncio
async def test_cd_success_updates_prompt_and_wraps_later_commands() -> None:
    def script(command: str) -> Dict[str, Any]:
        return {"lines": ["/srv/app"]} if "pwd" in command else {"lines": ["a.txt"]}

    factory = Factory(script)
    app = Host(factory)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_console(app, pilot)
        await submit(pilot, screen, "cd /srv/app")
        await wait_until(lambda: "working folder is now /srv/app" in run_lines(screen))
        assert screen._working.path == "/srv/app"
        assert label_text(screen, "#console_prompt") == "web-1:/srv/app $"
        assert "cd -- " in factory.created[0].remote_command and "pwd" in factory.created[0].remote_command

        await submit(pilot, screen, "ls")
        await wait_until(lambda: "a.txt" in run_lines(screen))
        assert "web-1:/srv/app $ ls" in run_lines(screen)
        wrapped = factory.created[1].remote_command
        assert wrapped.startswith("bash -ic ") and "cd -- /srv/app && ls" in wrapped


@pytest.mark.asyncio
async def test_cd_failure_keeps_the_folder_and_shows_the_error() -> None:
    def script(command: str) -> Dict[str, Any]:
        if "pwd" in command:
            return {"returncode": 1, "stderr": "bash: cd: /nope: No such file or directory"}
        return {}

    app = Host(Factory(script))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_console(app, pilot)
        await submit(pilot, screen, "cd /nope")
        await wait_until(lambda: any("No such file" in line for line in run_lines(screen)))
        assert screen._working.path is None
        assert label_text(screen, "#console_prompt") == "web-1:~ $"
        assert not screen._run_busy


@pytest.mark.asyncio
async def test_full_screen_program_is_not_run_and_ssh_is_offered(monkeypatch) -> None:
    factory = Factory()
    app = Host(factory)
    opened: List[str] = []

    async def fake_open(self) -> None:
        opened.append("ssh")

    monkeypatch.setattr(ConsoleScreen, "_open_ssh_session", fake_open)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_console(app, pilot)
        await submit(pilot, screen, "vim /etc/hosts")
        await wait_until(lambda: any("needs a real terminal" in line for line in run_lines(screen)))
        assert factory.created == []
        assert "vim needs a real terminal and is not run here. Use SSH connect to open an SSH session." in run_lines(screen)
        assert screen.query_one("#console_ssh_connect", Button).display
        assert app.focused is screen._panes[RUN_TAB_ID].output
        await pilot.press("s")
        await wait_until(lambda: opened == ["ssh"])


@pytest.mark.asyncio
async def test_second_enter_while_running_is_refused() -> None:
    factory = Factory(lambda c: {"ended": False})
    app = Host(factory)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_console(app, pilot)
        await submit(pilot, screen, "sleep 100")
        await wait_until(lambda: len(factory.created) == 1 and factory.created[0].running)
        notes = notes_of(screen)
        await submit(pilot, screen, "ls")
        await wait_until(lambda: bool(notes))
        assert notes == ["A command is still running. Ctrl+C stops it; Ctrl+T runs this one in a new tab."]
        assert len(factory.created) == 1
        assert screen.query_one("#console_input", Input).value == "ls"


@pytest.mark.asyncio
async def test_ctrl_c_stops_the_command_and_prints_a_stopped_line() -> None:
    factory = Factory(lambda c: {"ended": False, "lines": ["tick"]})
    app = Host(factory)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_console(app, pilot)
        await submit(pilot, screen, "ping host")
        await wait_until(lambda: "tick" in run_lines(screen))
        await pilot.press("ctrl+c")
        await wait_until(lambda: any(line.startswith("■ stopped") for line in run_lines(screen)))
        assert factory.created[0].stop_calls == 1
        assert not screen._run_busy


@pytest.mark.asyncio
async def test_ctrl_t_runs_the_typed_command_in_a_new_tab() -> None:
    factory = Factory(lambda c: {"ended": False, "lines": ["x"]})
    app = Host(factory)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_console(app, pilot)
        field = screen.query_one("#console_input", Input)
        field.focus()
        field.value = "journalctl -f -u nginx.service --no-pager"
        await pilot.press("ctrl+t")
        await wait_until(lambda: len(screen._panes) == 2 and factory.created)
        new_id = next(i for i in screen._panes if i != RUN_TAB_ID)
        pane = screen._panes[new_id]
        assert pane.title == "journalctl -f -u ngi"
        await wait_until(lambda: "x" in pane.lines)
        assert pane.lines[0].endswith("$ journalctl -f -u nginx.service --no-pager")
        assert screen._active_tab_id() == new_id
        assert not screen._run_busy
        assert field.value == ""


@pytest.mark.asyncio
async def test_history_up_and_down() -> None:
    app = Host(Factory())
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_console(app, pilot)
        app.command_history.items[:] = ["one", "two"]
        screen._load_history()
        field = screen.query_one("#console_input", Input)
        field.focus()
        await pilot.press("up")
        assert field.value == "two"
        await pilot.press("up")
        assert field.value == "one"
        await pilot.press("down")
        assert field.value == "two"
        await pilot.press("down")
        assert field.value == ""


# ---------------------------------------------------------------------------
# Log tabs
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_l_opens_the_picker_and_a_pick_adds_a_tab() -> None:
    factory = Factory(lambda c: {"ended": False, "lines": ["boot"]})
    app = Host(factory)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_console(app, pilot)
        screen._panes[RUN_TAB_ID].output.focus()
        await pilot.press("l")
        await wait_until(lambda: isinstance(app.screen, LogPickerModal))
        await pilot.pause()
        app.screen.dismiss("/var/log/syslog")
        await wait_until(lambda: "/var/log/syslog" in screen._follow_tabs)
        tab_id = screen._follow_tabs["/var/log/syslog"]
        pane = screen._panes[tab_id]
        assert pane.title == "syslog" and pane.full_path == "/var/log/syslog"
        await wait_until(lambda: bool(factory.created))
        assert factory.created[0].remote_command == "tail -n 100 -F /var/log/syslog"
        await wait_until(lambda: pane.lines == ["boot"])
        assert screen._active_tab_id() == tab_id


@pytest.mark.asyncio
async def test_following_the_same_path_twice_activates_the_existing_tab() -> None:
    factory = Factory(lambda c: {"ended": False})
    app = Host(factory)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_console(app, pilot)
        first = await follow(screen, "/var/log/syslog")
        screen.apply_request()  # back to Run
        await wait_until(lambda: screen._active_tab_id() == RUN_TAB_ID)
        screen.apply_request(follow_path="/var/log/syslog")
        await wait_until(lambda: screen._active_tab_id() == first)
        assert len(screen._panes) == 2 and len(factory.created) == 1


@pytest.mark.asyncio
async def test_background_tab_counts_new_lines_and_resets_when_shown() -> None:
    factory = Factory(lambda c: {"ended": False})
    app = Host(factory)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_console(app, pilot)
        tab_id = await follow(screen, "/var/log/syslog")
        controller = factory.created[0]
        await wait_until(lambda: controller.running)
        screen.apply_request()  # Run tab in front, the log in the background
        await wait_until(lambda: screen._active_tab_id() == RUN_TAB_ID)
        controller.push(*[f"line {i}" for i in range(14)])
        pane = screen._panes[tab_id]
        await wait_until(lambda: pane.unread == 14)
        await wait_until(lambda: "+14" in screen.query_one("#console_tabs", Tabs).get_tab(tab_id).label_text)
        screen._show_tab(tab_id)
        await wait_until(lambda: pane.unread == 0)
        await wait_until(lambda: "+" not in screen.query_one("#console_tabs", Tabs).get_tab(tab_id).label_text)


@pytest.mark.asyncio
async def test_paused_tab_shows_the_pause_mark_and_button_reads_resume() -> None:
    factory = Factory(lambda c: {"ended": False, "lines": ["a"]})
    app = Host(factory)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_console(app, pilot)
        tab_id = await follow(screen, "/var/log/syslog")
        pane = screen._panes[tab_id]
        await wait_until(lambda: pane.lines == ["a"])
        pane.output.focus()
        await pilot.press("p")
        tab = screen.query_one("#console_tabs", Tabs).get_tab(tab_id)
        await wait_until(lambda: "⏸" in tab.label_text)
        assert pane.paused and factory.created[0].paused
        assert "Resume" in str(screen.query_one("#console_pause", Button).label)
        await pilot.press("p")
        await wait_until(lambda: "⏸" not in tab.label_text)
        assert "Pause" in str(screen.query_one("#console_pause", Button).label)


@pytest.mark.asyncio
async def test_filter_only_matching_counts_and_send_to_ai_sends_what_is_shown(monkeypatch) -> None:
    factory = Factory(lambda c: {"ended": False, "lines": ["ok one", "ERROR two", "ok three", "error four"]})
    app = Host(factory)
    sent: List[str] = []

    class FakeAI(Screen):
        def __init__(self, text: str, instance: dict) -> None:
            super().__init__()
            sent.append(text)

    monkeypatch.setattr("servonaut.screens.ai_analysis.AIAnalysisScreen", FakeAI)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_console(app, pilot)
        tab_id = await follow(screen, "/var/log/syslog")
        pane = screen._panes[tab_id]
        await wait_until(lambda: len(pane.lines) == 4)
        pane.output.focus()
        await pilot.press("slash")
        assert pane.filter_open
        pane.set_filter("error", only_matching=True)
        await pilot.pause()
        assert pane.visible_text() == "ERROR two\nerror four"
        assert str(pane.query_one(".console-filter-count", Label).render()) == "2 of 4"
        assert factory.created[0].running and not factory.created[0].paused  # never stops the stream
        pane.output.focus()
        await pilot.press("a")
        await wait_until(lambda: bool(sent))
        assert sent == ["ERROR two\nerror four"]
        assert pane.filter_open
        await pilot.press("escape")  # closes the AI stand-in first
        app.screen.dismiss(None) if app.screen is not screen else None


@pytest.mark.asyncio
async def test_escape_with_the_filter_open_closes_it_instead_of_going_back() -> None:
    app = Host(Factory(lambda c: {"ended": False}))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_console(app, pilot)
        tab_id = await follow(screen, "/var/log/syslog")
        pane = screen._panes[tab_id]
        pane.open_filter()
        await pilot.press("escape")
        assert not pane.filter_open
        assert app.screen is screen


@pytest.mark.asyncio
async def test_letter_keys_do_nothing_while_the_command_input_has_focus() -> None:
    factory = Factory()
    app = Host(factory)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_console(app, pilot)
        field = screen.query_one("#console_input", Input)
        field.focus()
        for key in "lpyvasn":
            await pilot.press(key)
        assert field.value == "lpyvasn"
        assert not isinstance(app.screen, LogPickerModal)
        assert factory.created == [] and len(screen._panes) == 1
        assert screen.check_action("follow_log", ()) is None
        assert screen.check_action("close_tab", ()) is None
        screen._panes[RUN_TAB_ID].output.focus()
        await pilot.pause()
        assert screen.check_action("follow_log", ()) is True


@pytest.mark.asyncio
async def test_ctrl_w_closes_a_log_tab_and_stops_its_controller() -> None:
    factory = Factory(lambda c: {"ended": False})
    app = Host(factory)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_console(app, pilot)
        tab_id = await follow(screen, "/var/log/syslog")
        controller = factory.created[0]
        await wait_until(lambda: controller.running)
        screen._panes[tab_id].output.focus()
        await pilot.press("ctrl+w")
        await wait_until(lambda: tab_id not in screen._panes)
        assert controller.stop_calls >= 1 and not controller.running
        assert tab_ids(screen) == [RUN_TAB_ID]
        assert "/var/log/syslog" not in screen._follow_tabs
        assert screen._active_tab_id() == RUN_TAB_ID


@pytest.mark.asyncio
async def test_the_run_tab_cannot_be_closed() -> None:
    app = Host(Factory())
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_console(app, pilot)
        notes = notes_of(screen)
        screen._panes[RUN_TAB_ID].output.focus()
        await pilot.press("ctrl+w")
        await wait_until(lambda: bool(notes))
        assert notes == ["The Run tab cannot be closed."]
        assert tab_ids(screen) == [RUN_TAB_ID]


@pytest.mark.asyncio
async def test_leaving_stops_every_controller_and_leaves_no_timers() -> None:
    factory = Factory(lambda c: {"ended": False})
    app = Host(factory)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_console(app, pilot)
        await follow(screen, "/var/log/syslog")
        await follow(screen, "/var/log/auth.log")
        screen.apply_request()
        await wait_until(lambda: screen._active_tab_id() == RUN_TAB_ID)
        await submit(pilot, screen, "sleep 100")
        await wait_until(lambda: len(factory.created) == 3 and all(c.running for c in factory.created))
        panes = list(screen._panes.values())
        screen._panes[RUN_TAB_ID].output.focus()
        await pilot.press("escape")  # focus is on the output: back
        await wait_until(lambda: app.screen is not screen)
        assert [c.stop_calls for c in factory.created] == [1, 1, 1] or all(c.stop_calls >= 1 for c in factory.created)
        assert all(not c.running for c in factory.created)
        assert screen._empty_timers == {}
        assert all(pane._timer is None for pane in panes)


@pytest.mark.asyncio
async def test_unmounting_stops_every_controller() -> None:
    factory = Factory(lambda c: {"ended": False})
    app = Host(factory)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_console(app, pilot)
        await follow(screen, "/var/log/syslog")
        await wait_until(lambda: factory.created and factory.created[0].running)
        panes = list(screen._panes.values())
        await app.pop_screen()
        await wait_until(lambda: all(not c.running for c in factory.created))
        assert all(c.stop_calls >= 1 for c in factory.created)
        assert screen._empty_timers == {}
        assert all(pane._timer is None for pane in panes)


# ---------------------------------------------------------------------------
# Requests, labels, output text
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_apply_request_variants() -> None:
    def script(command: str) -> Dict[str, Any]:
        return {"lines": ["/data/logs"]} if "pwd" in command else {"ended": False}

    factory = Factory(script)
    app = Host(factory)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_console(app, pilot)
        # follow_path adds a tab for the file
        await follow(screen, "/var/log/syslog")
        # working_folder shows Run and validates the folder on the server first
        screen.apply_request(working_folder="/data/logs")
        await wait_until(lambda: screen._working.path == "/data/logs")
        assert screen._active_tab_id() == RUN_TAB_ID
        assert "cd -- /data/logs" in factory.created[1].remote_command
        # pick_log opens the picker
        screen.apply_request(pick_log=True)
        await wait_until(lambda: isinstance(app.screen, LogPickerModal))
        await pilot.pause()
        app.screen.dismiss(None)
        await wait_until(lambda: app.screen is screen)


@pytest.mark.asyncio
async def test_a_rejected_initial_folder_is_not_set() -> None:
    app = Host(Factory(lambda c: {"returncode": 1, "stderr": "no such folder"}), working_folder="/nope")
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_console(app, pilot)
        await wait_until(lambda: any("no such folder" in line for line in run_lines(screen)))
        assert screen._working.path is None


@pytest.mark.asyncio
async def test_server_id_is_the_real_id() -> None:
    app = Host(Factory())
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_console(app, pilot)
        assert screen.server_id == "id-web-1"


@pytest.mark.asyncio
async def test_narrow_class_shortens_the_labels() -> None:
    app = Host(Factory())
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_console(app, pilot)
        assert str(screen.query_one("#console_follow_log", Button).label) == "+ Follow log"
        screen.set_class(True, "-content-narrow")
        screen._apply_narrow_labels()
        assert str(screen.query_one("#console_follow_log", Button).label) == "+"
        assert str(screen.query_one("#console_send_ai", Button).label) == "AI"
        assert str(screen.query_one("#console_pause", Button).label) == "Pause"
        screen.set_class(False, "-content-narrow")
        screen._apply_narrow_labels()
        # The command line has focus, so no letter is advertised yet.
        assert str(screen.query_one("#console_send_ai", Button).label) == "Send to AI"
        screen._panes[RUN_TAB_ID].output.focus()
        await wait_until(lambda: str(screen.query_one("#console_send_ai", Button).label) == "Send to AI · a")


@pytest.mark.asyncio
async def test_tool_buttons_advertise_letters_only_while_no_text_field_has_focus() -> None:
    app = Host(Factory())
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_console(app, pilot)
        tools = screen.query("#console_tools Button.console-tool")
        await wait_until(lambda: app.focused is screen.query_one("#console_input"))
        await wait_until(lambda: not any(" · " in str(b.label) for b in tools))
        screen._panes[RUN_TAB_ID].output.focus()
        await wait_until(lambda: any(" · " in str(b.label) for b in tools))
        screen.query_one("#console_input").focus()
        await wait_until(lambda: not any(" · " in str(b.label) for b in tools))
        assert "Press s" not in FULL_SCREEN_MESSAGE
        assert " · s" not in str(screen.query_one("#console_ssh_connect", Button).tooltip)


@pytest.mark.asyncio
async def test_a_narrow_terminal_gets_the_short_labels() -> None:
    app = Host(Factory())
    async with app.run_test(size=(100, 30)) as pilot:
        screen = await open_console(app, pilot)
        await wait_until(lambda: str(screen.query_one("#console_follow_log", Button).label) == "+")


@pytest.mark.asyncio
async def test_hostile_output_is_rendered_literally() -> None:
    hostile = "[bold red]boom[/] [link=https://example.invalid]x[/link] \x1b[8mhidden \x07bell"
    factory = Factory(lambda c: {"lines": [hostile]})
    app = Host(factory)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_console(app, pilot)
        await submit(pilot, screen, "cat evil")
        # Colour and hidden-text sequences are dropped; other controls show as text.
        inert = "[bold red]boom[/] [link=https://example.invalid]x[/link] hidden \\x07bell"
        await wait_until(lambda: inert in run_lines(screen))
        rendered = "\n".join(strip.text for strip in screen._panes[RUN_TAB_ID].output.lines)
        assert "[bold red]boom[/]" in rendered and "[link=https://example.invalid]x[/link]" in rendered
        assert "\x1b" not in rendered


@pytest.mark.asyncio
async def test_a_host_key_style_refusal_message_is_shown_without_starting_a_process() -> None:
    from servonaut.utils.ssh_names import SSHRefusal

    factory = Factory()
    app = Host(factory)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_console(app, pilot)
        app.ssh_service = SimpleNamespace(
            build_ssh_command=MagicMock(side_effect=SSHRefusal("refused: hostile [name]")),
            get_key_path=lambda _id: None,
            discover_key=lambda _name: None,
        )
        await submit(pilot, screen, "uptime")
        await wait_until(lambda: "refused: hostile [name]" in run_lines(screen))
        assert factory.created == [] and not screen._run_busy


@pytest.mark.asyncio
async def test_an_open_log_picker_gains_files_found_by_the_background_scan() -> None:
    found = "/srv/app/discovered-service.log"
    release = asyncio.Event()

    class SlowScanLogs(FakeLogs):
        async def scan_log_directories(self, instance, ssh, connection, rows=None):
            await release.wait()
            return [found]

    app = Host(Factory(lambda c: {"ended": False}))
    app.log_viewer_service = SlowScanLogs()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_console(app, pilot)
        screen._panes[RUN_TAB_ID].output.focus()
        await pilot.press("l")
        await wait_until(lambda: isinstance(app.screen, LogPickerModal))
        picker = app.screen
        search = picker.query_one("#log_picker_search", Input)
        await wait_until(lambda: app.focused is search)
        await pilot.press(*"discovered")
        await wait_until(lambda: "0 matches" in str(picker.query_one("#log_picker_count").render()))
        release.set()
        await wait_until(lambda: found in picker._option_map.values())
        assert "1 match" in str(picker.query_one("#log_picker_count").render())
        assert app.focused is search
