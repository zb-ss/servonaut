"""A server whose address carries shell syntax is refused with a message, never a crash.

A custom server, a teammate's shared server or a provider record can hold a
host such as ``web-1;x``. Every place that builds an ssh or scp command for it
must show the refusal and keep the app (or the service) running.
"""
from __future__ import annotations

import asyncio
import html
import json
import re
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from servonaut.app import ServonautApp
from servonaut.config.schema import AppConfig, MemoryConfig
from servonaut.services.host_key_recording import visit_for_host_key as record_host_key
from servonaut.services.memory import MemoryService
from servonaut.services.memory.store import MemoryStore
from servonaut.services.scan_service import ScanConnectionError, ScanService
from servonaut.utils.ssh_names import check_ssh_target
from tests._async_bounds import wait_until

BAD_HOST = "web-1;x"
MESSAGE = "Not connecting"


# ---------------------------------------------------------------------------
# Services
# ---------------------------------------------------------------------------

def test_a_scan_of_such_a_server_reports_the_refusal(tmp_path) -> None:
    from servonaut.config.manager import ConfigManager
    from servonaut.services.connection_service import ConnectionService
    from servonaut.services.ssh_service import SSHService

    manager = ConfigManager(config_path=tmp_path / "config.json")
    config = manager.get()
    config.default_scan_paths = ["/var/log"]
    manager.save(config)
    instance = {"id": "c-1", "name": "bad-1", "is_custom": True, "host": BAD_HOST,
                "public_ip": BAD_HOST, "username": "ubuntu", "port": 22}
    scanner = ScanService(manager)
    with pytest.raises(ScanConnectionError) as caught:
        asyncio.run(scanner.scan_server(instance, SSHService(manager), ConnectionService(manager)))
    assert caught.value.reason == "invalid host or user name"
    assert MESSAGE in caught.value.describe(redact=False)
    assert BAD_HOST not in caught.value.describe(redact=True)


def test_recording_a_host_key_returns_the_refusal_as_a_sentence() -> None:
    from servonaut.services.ssh_service import SSHService

    ssh = MagicMock(spec=SSHService)
    ssh.build_ssh_command.side_effect = lambda host, username, **kw: check_ssh_target(host, username)
    ssh.get_key_path.return_value = None
    connection = MagicMock()
    connection.resolve_profile.return_value = None
    connection.get_target_host.return_value = BAD_HOST
    connection.get_proxy_args.return_value = []
    connection.get_extra_options.return_value = []
    connection.get_target_port.return_value = 22
    sentence = asyncio.run(record_host_key(
        {"id": "c-1", "host": BAD_HOST, "public_ip": BAD_HOST, "username": "ubuntu"},
        connection, ssh, "ubuntu", timeout=1,
    ))
    assert sentence is not None and MESSAGE in sentence


def test_a_memory_build_reports_the_refusal(tmp_path) -> None:
    from tests.test_memory_ssh_connections import (
        FakeSsh, _Patches, _Prober, _connection_service, _fake_build, _no_wait, _patched, _row,
    )

    ssh = MagicMock()
    ssh.get_key_path.return_value = "/keys/k"

    def build(host, username, **kwargs):
        check_ssh_target(host, username)
        return _fake_build(host, username, **kwargs)

    ssh.build_ssh_command.side_effect = build
    connection = _connection_service(None)
    connection.get_target_host.return_value = BAD_HOST
    service = MemoryService(
        store=MemoryStore(root=tmp_path / "store"), config=MemoryConfig(),
        ssh_service=ssh, connection_service=connection,
    )
    service._probers = [_Prober(["a", "b"])]
    row = dict(_row(), private_ip=BAD_HOST)
    fake = FakeSsh()
    with _Patches(_patched(fake, _no_wait)):
        report = asyncio.run(service.build_report(row, ["os"]))
    assert not report.successes
    text = " ".join(f.message for f in report.failures)
    assert MESSAGE in text


# ---------------------------------------------------------------------------
# The real app
# ---------------------------------------------------------------------------

def _seed_home(home: Path) -> None:
    (home / ".servonaut").mkdir(parents=True, exist_ok=True)
    key = home / "k.pem"
    key.write_text("x")
    key.chmod(0o600)
    (home / ".servonaut" / "config.json").write_text(json.dumps({
        "version": 7,
        "custom_servers": [{"name": "bad-1", "host": BAD_HOST, "username": "ubuntu", "port": 22,
                            "ssh_key": str(key)}],
        "default_scan_paths": ["/var/log"],
    }))


def _toasts(app) -> list[str]:
    return [str(n.message) for n in app._notifications]


def _screen_text(app) -> str:
    return html.unescape(re.sub(r"<[^>]+>", "", app.export_screenshot())).replace("\xa0", " ")


def _refusal_visible(app) -> bool:
    return any(MESSAGE in toast for toast in _toasts(app)) or MESSAGE in _screen_text(app)


async def _drive(monkeypatch, tmp_path, action):
    from textual.app import App

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(App, "open_url", lambda self, url, *, new_tab=True: None)
    _seed_home(tmp_path)
    app = ServonautApp(config_path=tmp_path / ".servonaut" / "config.json")
    errors = []
    original = app._handle_exception
    app._handle_exception = lambda error: (errors.append(f"{type(error).__name__}: {error}"), original(error))
    async with app.run_test(size=(160, 50), notifications=True) as pilot:
        await wait_until(lambda: any(r.get("name") == "bad-1" for r in app.instances))
        row = next(r for r in app.instances if r.get("name") == "bad-1")
        await action(app, pilot, row)
        try:
            # The refusal arrives after a worker or a thread hop, so wait for it
            # rather than for a fixed time. On a timeout the caller's assertion
            # reports what was actually on screen.
            await wait_until(lambda: _refusal_visible(app))
        except (asyncio.TimeoutError, TimeoutError):
            pass
        await pilot.pause()
        toasts, shown = _toasts(app), _screen_text(app)
        return app.is_running, errors, toasts, shown


async def _console_follow_log(app, pilot, row):
    from servonaut.screens.console import ConsoleScreen

    screen = ConsoleScreen(row, follow_path="/var/log/syslog")
    app.push_screen(screen)
    await wait_until(lambda: app.screen is screen and _refusal_visible(app))


async def _console_open_log_picker(app, pilot, row):
    from servonaut.screens.console import ConsoleScreen

    screen = ConsoleScreen(row, pick_log=True)
    app.push_screen(screen)
    await wait_until(lambda: app.screen is screen)


async def _files_remote_listing(app, pilot, row):
    from servonaut.screens.files import FilesScreen

    screen = FilesScreen(row)
    app.push_screen(screen)
    await wait_until(lambda: app.screen is screen and screen.focused is not None)


async def _console_run(app, pilot, row):
    from textual.widgets import Input

    from servonaut.screens.console import ConsoleScreen

    screen = ConsoleScreen(row)
    app.push_screen(screen)
    await wait_until(lambda: app.screen is screen and bool(screen.query("#console_input")))
    field = screen.query_one("#console_input", Input)
    field.focus()
    field.value = "uptime"
    await pilot.press("enter")


async def _files_upload(app, pilot, row):
    from servonaut.screens.files import FilesScreen
    from servonaut.services.transfer_queue import TransferRequest

    screen = FilesScreen(row)
    app.push_screen(screen)
    await wait_until(lambda: app.screen is screen and screen.focused is not None)
    source = Path.home() / ".servonaut" / "config.json"
    app.transfer_manager.enqueue([TransferRequest(
        "upload", row, "bad-1", str(source), "/tmp", source.name, size=source.stat().st_size,
    )])
    await wait_until(lambda: any(item.state == "failed" for item in app.transfer_manager.items))
    assert MESSAGE in app.transfer_manager.items[0].error


async def _server_actions_connect(app, pilot, row):
    from servonaut.screens.server_actions import ServerActionsScreen

    screen = ServerActionsScreen(row)
    app.push_screen(screen)
    # on_mount focuses the first action button as its first step, so a focused
    # widget on the active screen means the key bindings are live.
    await wait_until(
        lambda: app.screen is screen and screen.query("#btn_ssh") and screen.focused is not None,
    )
    await pilot.press("3")


PATHS = {
    "console_follow_log": _console_follow_log,
    "console_open_log_picker": _console_open_log_picker,
    "files_remote_listing": _files_remote_listing,
    "console_run": _console_run,
    "files_upload": _files_upload,
    "server_actions_ssh": _server_actions_connect,
}


@pytest.mark.asyncio
@pytest.mark.parametrize("path", list(PATHS))
async def test_the_app_shows_the_refusal_and_keeps_running(monkeypatch, tmp_path, path) -> None:
    running, errors, toasts, shown = await _drive(monkeypatch, tmp_path, PATHS[path])
    assert running
    assert errors == []
    assert any(MESSAGE in toast for toast in toasts) or MESSAGE in shown


@pytest.mark.asyncio
async def test_a_vault_flow_gets_the_refusal_as_its_own_kind_of_error(tmp_path) -> None:
    from servonaut.services.vault.ca_enrollment import EnrollmentError
    from servonaut.services.vault.remote_executor import SshHostExecutor
    from tests.services.vault.test_remote_executor import _Connection, _Resolver

    class Ssh:
        def get_key_path(self, *_): return None
        def discover_key(self, *_): return None
        def build_ssh_command(self, **kwargs):
            check_ssh_target(kwargs["host"], kwargs["username"])
            return ["ssh"]

    pins = tmp_path / "known_hosts"
    pins.write_text("web ssh-ed25519 AAAA\n", encoding="ascii")
    pins.chmod(0o600)
    executor = SshHostExecutor(
        {"is_custom": True, "host": BAD_HOST, "username": "root", "port": 22},
        Ssh(), _Connection(), _Resolver(), known_hosts_path=pins,
    )
    with pytest.raises(EnrollmentError, match=MESSAGE):
        await executor._exec(("true",))
