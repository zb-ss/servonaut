"""Console shows, in demo mode, the login stand-in the server details show.

Console connects with the real login (from the real record or the connection
profile); what ssh quotes back on screen and in the copy buffer shows the same
stand-in the server details panel shows for that login.
"""
from __future__ import annotations

import copy
import io
from pathlib import Path
from typing import Any, List, Tuple
from unittest.mock import MagicMock

import pytest

from servonaut.config.schema import AppConfig, CustomServer
from servonaut.screens.console import RUN_TAB_ID
from servonaut.services.custom_server_service import CustomServerService
from servonaut.services.redaction_service import RedactionService
from servonaut.services.ssh_stream import StreamController
from tests._async_bounds import wait_until
from tests._console_support import ConsoleHost
from tests.test_console_screen import open_console, run_lines, submit

REAL_LOGIN = "deploy"


def _config_manager() -> MagicMock:
    manager = MagicMock()
    manager.get.return_value = AppConfig(default_username="ec2-user")
    return manager


def _custom_server() -> dict:
    server = CustomServer(name="web-1", host="10.0.0.5", username=REAL_LOGIN, port=22)
    return CustomServerService(_config_manager()).to_instance_dict(server)


def _aws_instance() -> dict:
    return {
        "id": "i-0abc1234", "name": "web-2", "state": "running",
        "public_ip": "9.9.9.9", "private_ip": "10.0.0.6", "region": "us-east-1",
        "key_name": "",
    }


class _FinishedSsh:
    """A finished ssh process whose pipes hold the given bytes."""

    def __init__(self, stdout: bytes, stderr: bytes, returncode: int) -> None:
        self.stdout, self.stderr = io.BytesIO(stdout), io.BytesIO(stderr)
        self.stdin = None
        self.returncode, self._exit = None, returncode

    def wait(self, timeout: Any = None) -> int:
        self.returncode = self._exit
        return self._exit

    def poll(self) -> int:
        return self.wait()

    def terminate(self) -> None:
        pass

    kill = terminate


def _ssh_saying(channel: str, text: str, *, argvs: List[List[str]] = None):
    """A spawn: ssh (or the remote command) prints *text* on *channel*."""
    def spawn(argv: Any, *args: Any, **kwargs: Any) -> _FinishedSsh:
        argv = [str(part) for part in argv]
        if argvs is not None:
            argvs.append(argv)
        if channel == "log":  # ssh's own messages go to its private log (-E)
            Path(argv[argv.index("-E") + 1]).write_text(text + "\n")
        data = (text + "\n").encode()
        return _FinishedSsh(
            stdout=data if channel == "stdout" else b"",
            stderr=data if channel == "stderr" else b"",
            returncode=255,
        )
    return spawn


class _SpawningFactory:
    """A stream factory building the real controller on a fake ssh spawn."""

    def __init__(self, spawn: Any) -> None:
        self._spawn = spawn
        self.created: List[StreamController] = []

    def __call__(self, argv: List[str], *, scrub: Any = None) -> StreamController:
        controller = StreamController(argv, scrub=scrub, spawn=self._spawn)
        self.created.append(controller)
        return controller


def _host(real: dict, *, demo: bool, factory: Any, config_manager: Any = None) -> ConsoleHost:
    """Shows *real* as the instance list does: redacted in place in demo mode."""
    row = copy.deepcopy(real)
    attributes: dict = {"demo_mode": demo}
    if demo:
        service = RedactionService()
        service.register_real_ids([real["id"]])
        service.redact_instance(row)
        attributes.update(
            redaction_service=service, _instances_pristine=[copy.deepcopy(real)],
        )
    attributes.update(instances=[row], console_instance=row)
    return ConsoleHost(
        real, factory=factory, config_manager=config_manager or _config_manager(), **attributes,
    )


async def _run_uptime(host: ConsoleHost) -> Tuple[List[str], List[str], str]:
    """The ssh argv, the copy buffer and the screen text after running ``uptime``."""
    argvs: List[List[str]] = []
    host.factory = _SpawningFactory(_ssh_saying("stdout", "load average: 0.1", argvs=argvs))
    async with host.run_test(headless=True, size=(160, 50)) as pilot:
        screen = await open_console(host, pilot)
        await submit(pilot, screen, "uptime")
        await wait_until(lambda: any(line.startswith("✗ exit") for line in run_lines(screen)))
        pane = screen._panes[RUN_TAB_ID]
        buffer, shown = list(pane.lines), pane.visible_text()
    return argvs[0], buffer, shown


@pytest.mark.asyncio
async def test_demo_mode_hides_the_real_login_but_ssh_still_uses_it() -> None:
    host = _host(_custom_server(), demo=True, factory=None)
    stand_in = host.console_instance["username"]  # what the server details panel shows
    assert stand_in != REAL_LOGIN

    argv, buffer, shown = await _run_uptime(host)

    assert f"{REAL_LOGIN}@" not in "\n".join(buffer) and f"{REAL_LOGIN}@" not in shown
    assert f"{REAL_LOGIN}@10.0.0.5" in argv  # ssh still logs in as the real user


@pytest.mark.asyncio
async def test_outside_demo_mode_the_real_login_is_used() -> None:
    host = _host(_custom_server(), demo=False, factory=None)

    argv, buffer, shown = await _run_uptime(host)

    assert f"{REAL_LOGIN}@10.0.0.5" in argv
    assert "web-1:~ $ uptime" in buffer and "web-1:~ $ uptime" in shown


@pytest.mark.asyncio
async def test_demo_mode_hides_a_login_from_the_connection_settings() -> None:
    # A cloud instance has no login of its own: it comes from the default
    # username (or a connection profile), which demo mode also hides.
    host = _host(_aws_instance(), demo=True, factory=None)
    stand_in = RedactionService().redact_username("ec2-user")
    assert stand_in != "ec2-user"

    argv, buffer, shown = await _run_uptime(host)

    assert "ec2-user@" not in shown and "ec2-user@" not in "\n".join(buffer)
    assert "ec2-user@9.9.9.9" in argv


@pytest.mark.asyncio
@pytest.mark.parametrize("channel", ["log", "stderr", "stdout"])
async def test_demo_mode_hides_the_login_ssh_quotes(channel: str) -> None:
    host = _host(_custom_server(), demo=True, factory=None)
    stand_in = host.console_instance["username"]
    refused = f"{REAL_LOGIN}@10.0.0.5: Permission denied (publickey)."
    host.factory = _SpawningFactory(_ssh_saying(channel, refused))

    async with host.run_test(headless=True, size=(160, 50)) as pilot:
        screen = await open_console(host, pilot)
        await submit(pilot, screen, "uptime")
        await wait_until(lambda: any(line.startswith("✗ exit") for line in run_lines(screen)))
        pane = screen._panes[RUN_TAB_ID]
        buffer, shown = "\n".join(pane.lines), pane.visible_text()

    assert "Permission denied" in buffer and "Permission denied" in shown
    assert f"{stand_in}@" in buffer and f"{stand_in}@" in shown
    assert f"{REAL_LOGIN}@" not in buffer and f"{REAL_LOGIN}@" not in shown
