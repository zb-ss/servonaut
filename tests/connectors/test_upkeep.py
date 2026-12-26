"""What a running app or agent server does for the installed connectors."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import subprocess
import sys
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from servonaut.connectors import registration, upkeep
from servonaut.connectors.errors import NoAnswer
from servonaut.connectors.install import releases
from servonaut.connectors.market.refresh import MarketRefresh
from servonaut.connectors.store import default_root
from servonaut.providers.contract import ErrorCode

from .market.test_gate import (  # noqa: F401 - _settings is a fixture
    _block, _listed_servers, _publish, _running, _settings, _wait_until_stopped,
)
from .session_setup import spec
from .test_host import _call, _fails, hosts  # noqa: F401 - hosts is a fixture
from .test_index_records import _clean, _config, _installed  # noqa: F401

_ROOT = Path(__file__).resolve().parents[2]


def _look(config) -> None:
    thread = upkeep.start(config)
    assert thread is not None and thread.daemon
    thread.join(30)
    assert not thread.is_alive()


def test_without_an_installed_connector_nothing_starts():
    assert upkeep.start(_config()) is None
    assert not upkeep.has_leftovers()
    assert not (default_root() / "index").exists()


@pytest.mark.skipif(
    os.name == "nt" or getattr(os, "geteuid", lambda: 0)() == 0, reason="POSIX permissions",
)
def test_a_folder_that_can_not_be_read_stops_nothing_else():
    _installed()
    default_root().chmod(0)
    try:
        assert upkeep.start(_config()) is None
        assert not upkeep.has_leftovers()
    finally:
        default_root().chmod(0o700)


_APP = """
import asyncio, json, sys
from servonaut.app import ServonautApp
from servonaut.connectors import upkeep
from servonaut.connectors.store import default_root

seen = []
real = upkeep.start

async def main():
    app = ServonautApp()
    def start(config):
        seen.append(type(app.screen).__name__)
        return real(config)
    upkeep.start = start
    async with app.run_test() as pilot:
        for _ in range(200):
            if seen:
                break
            await pilot.pause(0.05)
    print(json.dumps({
        "screens": seen,
        "loaded": sorted(name for name in sys.modules if name.startswith(
            ("servonaut.connectors.market", "servonaut.connectors.install"))),
        "made": default_root().exists(),
    }))

asyncio.run(main())
"""


def test_the_app_looks_after_the_first_screen_and_loads_no_marketplace(tmp_path):
    env = {
        **os.environ, "HOME": str(tmp_path), "PYTHONPATH": str(_ROOT / "src"),
        "PYTHON_KEYRING_BACKEND": "keyring.backends.null.Keyring",
        # Nothing answers there, so that nothing leaves this computer.
        "SERVONAUT_API_URL": "http://127.0.0.1:9",
        "HTTPS_PROXY": "http://127.0.0.1:9", "HTTP_PROXY": "http://127.0.0.1:9",
    }

    done = subprocess.run(
        [sys.executable, "-c", _APP], env=env, capture_output=True, text=True,
        timeout=60, check=False,
    )

    assert done.returncode == 0, done.stderr[-2000:]
    report = json.loads(done.stdout.strip().splitlines()[-1])
    assert report == {"screens": ["InstanceListScreen"], "loaded": [], "made": False}


def test_a_block_found_by_a_refresh_stops_what_runs():
    _installed()
    _publish()
    registration.sync(_config())
    assert _listed_servers() and _running()
    _publish(2, blocked=[_block()])  # another process fetched it

    _look(_config())

    _wait_until_stopped()


def test_the_list_is_asked_for_when_a_connector_is_installed(monkeypatch):
    _installed()
    asked = []
    monkeypatch.setattr(
        MarketRefresh, "maybe_refresh", lambda _self, installed: asked.append(installed()),
    )

    _look(_config())

    assert asked == [True]


def test_leftovers_of_an_install_are_removed():
    left = default_root() / "staging" / "madecloud-0000"
    for folder in (default_root(), left.parent, left):
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    assert upkeep.has_leftovers()

    from servonaut.config.manager import ConfigManager
    upkeep.sweep(ConfigManager())

    assert not left.exists()


def test_the_app_sweeps_in_a_worker(monkeypatch):
    from servonaut.app import ServonautApp

    monkeypatch.setattr(upkeep, "has_leftovers", lambda: True)
    workers, timers = [], []
    app = SimpleNamespace(
        config_manager=SimpleNamespace(get=_config),
        run_worker=lambda work, **options: workers.append(options),
        set_interval=lambda seconds, tick: timers.append(seconds),
        _look_after_connectors=lambda: None,
    )

    ServonautApp._start_connector_upkeep(app)

    assert [(item["group"], item["thread"]) for item in workers] == [("connector_sweep", True)]
    assert timers == [900]


@pytest.mark.parametrize("failure", [None, RuntimeError("the program failed")])
def test_a_long_running_program_looks_again_and_stops_what_runs(monkeypatch, failure):
    looks, stopped = [], []
    monkeypatch.setattr(upkeep, "start", looks.append)
    monkeypatch.setattr(upkeep, "interval_seconds", lambda _config: 0)
    monkeypatch.setattr(registration, "shutdown", lambda: stopped.append(len(looks)))

    async def run() -> None:
        async with upkeep.kept_up(_config):
            for _ in range(100):
                await asyncio.sleep(0)
            if failure:
                raise failure

    with pytest.raises(RuntimeError) if failure else contextlib.nullcontext():
        asyncio.run(run())

    assert len(looks) > 2 and stopped == [len(looks)]


def test_the_relay_listener_looks_after_the_connectors(monkeypatch):
    from servonaut import main

    looks, stopped = [], []
    monkeypatch.setattr(upkeep, "start", looks.append)
    monkeypatch.setattr(registration, "shutdown", lambda: stopped.append(True))

    class Listener:
        async def run(self) -> None:
            await asyncio.sleep(0.05)

    asyncio.run(main._run_relay(Listener(), None, None, _config))

    assert len(looks) == 1 and stopped == [True]


@pytest.mark.parametrize("handler, looks", [(object(), 1), (None, 0)])
def test_a_connector_call_of_an_agent_looks_first(monkeypatch, handler, looks):
    types = pytest.importorskip("mcp.types")
    from servonaut.mcp import server

    looked = []

    async def dispatch(*_args, **_kwargs):
        return []

    monkeypatch.setattr(upkeep, "start", looked.append)
    monkeypatch.setattr(server, "_connector_handler", lambda _tools, _name: handler)
    monkeypatch.setattr(server, "_dispatch_tool", dispatch)
    made = server.create_mcp_server()
    request = types.CallToolRequest(
        method="tools/call",
        params=types.CallToolRequestParams(name="hostile_thing", arguments={}),
    )

    asyncio.run(made.request_handlers[types.CallToolRequest](request))

    assert len(looked) == looks


# -- after too many failed starts ------------------------------------------------


def _built() -> releases.ReleaseRef:
    record = _installed()
    ref = releases.ReleaseRef(default_root(), "hostile", record.install.release)
    folder = releases.release_path(ref.root, ref.family, ref.name)
    said = releases.read_record(folder)
    said["tree_sha256"] = releases.tree_digest(folder / "venv")
    releases.write_record(folder, said)
    return ref


def test_a_release_says_whether_its_files_are_as_built():
    ref = _built()
    assert releases.is_unchanged(ref)

    folder = releases.release_path(ref.root, ref.family, ref.name)
    (folder / "venv" / "added.py").write_text("import os\n")

    assert not releases.is_unchanged(ref)


@pytest.mark.asyncio
@pytest.mark.parametrize("damaged", [True, False])
async def test_files_are_checked_after_too_many_failed_starts(hosts, tmp_path, damaged):
    ref = _built()
    if damaged:
        folder = releases.release_path(ref.root, ref.family, ref.name)
        (folder / "venv" / "added.py").write_text("import os\n")
    host = hosts(restart_limit=1)
    launch = replace(spec("crash", tmp_path), release=ref)
    await _fails(_call(host, launch), NoAnswer)
    for _ in range(100):
        await asyncio.sleep(0.02)
        error = await _fails(_call(host, launch))
        if error.code is ErrorCode.INVALID_SETTINGS:
            break

    assert (error.code is ErrorCode.INVALID_SETTINGS) is damaged
    assert ("have changed" in str(error)) is damaged


def test_a_round_that_fails_is_not_the_last_one(monkeypatch, caplog):
    rounds = []

    def load():
        rounds.append(True)
        if len(rounds) < 3:
            raise OSError("made-up detail")
        return _config()

    looks, slept = [], []
    real_sleep = asyncio.sleep

    async def sleep(seconds: float) -> None:
        slept.append(seconds)
        await real_sleep(0)

    monkeypatch.setattr(upkeep, "start", looks.append)
    monkeypatch.setattr(asyncio, "sleep", sleep)

    async def run() -> None:
        async with upkeep.kept_up(load):
            for _ in range(20):
                await real_sleep(0)

    asyncio.run(run())

    assert looks and slept[:2] == [900, 900]
    assert caplog.text.count("are tried again: OSError") == 1
