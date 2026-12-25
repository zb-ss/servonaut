"""What ends the connectors when the app's entry points end."""

from __future__ import annotations

import contextlib
import sys
import threading
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

pytest.importorskip("mcp")

from servonaut.app import ServonautApp
from servonaut.connectors import host as host_module
from servonaut.connectors import registration
from servonaut.mcp import server as server_module

_HOST = "servonaut.connectors.host"


@contextlib.asynccontextmanager
async def _streams(**_kwargs):
    yield None, None


@contextlib.asynccontextmanager
async def _nothing(_policy):
    yield


@pytest.fixture
def server(monkeypatch):
    made = SimpleNamespace(
        run=AsyncMock(), create_initialization_options=MagicMock(),
        servonaut_tools=SimpleNamespace(team_policy=None),
        reconnect_hint=SimpleNamespace(close=AsyncMock()),
    )
    monkeypatch.setattr(server_module, "create_mcp_server", lambda: made)
    monkeypatch.setattr("mcp.server.stdio.stdio_server", _streams)
    monkeypatch.setattr("servonaut.services.team_policy_refresh.kept_fresh", _nothing)
    return made


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", [None, RuntimeError("the client went away")])
async def test_the_mcp_server_stops_the_connectors_when_it_ends(monkeypatch, server, failure):
    stopped = []
    monkeypatch.setattr(host_module, "shutdown_host", lambda: stopped.append(True))
    server.run.side_effect = failure
    with pytest.raises(RuntimeError) if failure else contextlib.nullcontext():
        await server_module.run_server()
    assert stopped == [True]


@pytest.mark.asyncio
async def test_the_end_does_not_load_the_host(monkeypatch, server):
    monkeypatch.delitem(sys.modules, _HOST)
    await server_module.run_server()
    assert _HOST not in sys.modules
    server.reconnect_hint.close.assert_awaited_once()


@pytest.mark.asyncio
async def test_a_failing_stop_does_not_stop_the_clean_up(monkeypatch, server, caplog):
    def broken():
        raise OSError("made-up detail")

    monkeypatch.setattr(host_module, "shutdown_host", broken)
    await server_module.run_server()
    server.reconnect_hint.close.assert_awaited_once()
    assert "could not be stopped: OSError" in caplog.text


@pytest.mark.asyncio
async def test_the_app_stops_the_connectors_off_its_own_loop(monkeypatch):
    threads, order = [], []

    def stop():
        threads.append(threading.current_thread())
        order.append("connectors")

    monkeypatch.setattr(host_module, "shutdown_host", stop)
    app = SimpleNamespace(
        team_policy=None, vault_command_service=None, _close_file_transfers=AsyncMock(),
        relay_manager=SimpleNamespace(
            stop=AsyncMock(side_effect=lambda **_: order.append("relay")),
        ),
    )
    await ServonautApp.on_unmount(app)
    assert order == ["connectors", "relay"]
    assert threads != [threading.current_thread()]


def test_shutdown_without_a_host_does_nothing(monkeypatch):
    monkeypatch.delitem(sys.modules, _HOST)
    registration.shutdown()
    assert _HOST not in sys.modules
