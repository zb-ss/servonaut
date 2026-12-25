"""The app's transport to a connector, against one that misbehaves."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import signal
import subprocess
import shutil
import sys
import time
import tracemalloc
import venv
from dataclasses import dataclass, field, replace
from datetime import timedelta
from pathlib import Path
from typing import Mapping, Optional, Tuple

import anyio
import pytest
from mcp import ClientSession, McpError
from mcp import types
from mcp.shared.message import SessionMessage

import servonaut
from servonaut.config.schema import AppConfig, ConnectorAccount
from servonaut.connectors.launch import build_spec
from servonaut.connectors.limits import limits_from
from servonaut.connectors.store import ConnectorStore, Record
from servonaut.connectors.transport import (
    ProcessInfo,
    TransportLimit,
    TransportLimits,
    open_transport,
    start_command,
)

from servonaut.connectors import transport_posix

from .processes import alive as _alive
from .processes import kill as _kill
from .session_setup import MANIFEST

pytestmark = pytest.mark.asyncio

_HOSTILE = Path(__file__).with_name("hostile_connector.py")
# Where the package under test was imported from, for the helper app.
_SRC = Path(servonaut.__file__).resolve().parents[1]
# Generous, so that a loaded machine does not fail a passing run.
_BOUND = 20.0
_LIMITS = TransportLimits(stop_grace_seconds=1.0, kill_grace_seconds=2.0)
_posix_only = pytest.mark.skipif(
    sys.platform == "win32", reason="needs the supervisor, POSIX signals or a POSIX layout",
)
# Not strict: a connector that is slow to end is still there when the supervisor looks,
# and then the child is found.
_KNOWN_DAEMON_GAP = pytest.mark.xfail(
    sys.platform == "darwin", strict=False, raises=AssertionError,
    reason="macOS: a detached child whose parent has exited is not found",
)


def _environment(**env: str) -> dict:
    base = {"PATH": os.defpath}
    if "SYSTEMROOT" in os.environ:  # Python on Windows can't start without it
        base["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
    return {**base, **env}


@dataclass(frozen=True)
class _Spec:
    argv: Tuple[str, ...]
    env: Mapping[str, str] = field(default_factory=_environment)
    cwd: Optional[Path] = None


def _spec(case: str, **env: str) -> _Spec:
    return _Spec(start_command(sys.executable, str(_HOSTILE), case), _environment(**env))


async def _until(condition, message: str = "condition not reached") -> None:
    deadline = time.monotonic() + _BOUND
    while not condition():
        assert time.monotonic() < deadline, message
        await asyncio.sleep(0.01)


class _Pids:
    """The process ids the connectors of one test reported."""

    def __init__(self, folder: Path) -> None:
        self._folder = folder
        self._paths: list = []

    def path(self) -> str:
        path = self._folder / f"pids-{len(self._paths)}.json"
        self._paths.append(path)
        return str(path)

    def read(self, path: str) -> dict:
        pids = json.loads(Path(path).read_text(encoding="utf-8"))
        # Without a supervisor the connector's parent is the app: here, this
        # very test run, which must neither be waited for nor killed.
        return {name: pid for name, pid in pids.items() if pid != os.getpid()}

    async def reported(self, path: str) -> dict:
        await _until(Path(path).exists, "the connector did not start")
        return self.read(path)

    def all(self) -> list:
        return [
            pid for path in self._paths if path.exists()
            for pid in self.read(str(path)).values()
        ]


@pytest.fixture
def pids(tmp_path):
    reported = _Pids(tmp_path)
    yield reported
    left = [pid for pid in reported.all() if _alive(pid)]
    for pid in left:  # only ids that this test's connectors reported
        with contextlib.suppress(ProcessLookupError):
            _kill(pid)
    if sys.platform in ("linux", "win32"):
        assert left == [], "processes were left behind"


async def _all_gone(processes: dict) -> None:
    await _until(
        lambda: not any(map(_alive, processes.values())),
        f"still running: { {k: v for k, v in processes.items() if _alive(v)} }",
    )


def _surely_ended(processes: dict) -> dict:
    """*processes* without the one the known macOS gap may leave running."""
    if sys.platform != "darwin":
        return processes
    return {name: pid for name, pid in processes.items() if name != "daemon"}


@contextlib.asynccontextmanager
async def _connected(spec, limits=_LIMITS, info=None):
    info = info if info is not None else ProcessInfo()
    async with open_transport(spec, limits, info) as (read, write):
        async with ClientSession(read, write) as session:
            await asyncio.wait_for(session.initialize(), _BOUND)
            yield session, info


async def _call(session, name="servonaut_describe", arguments=None, timeout=_BOUND):
    return await asyncio.wait_for(
        session.call_tool(
            name, arguments or {},
            read_timeout_seconds=timedelta(seconds=timeout),
        ),
        _BOUND,
    )


async def _broken_call(case: str, limits: TransportLimits = _LIMITS, **env: str):
    """Call a connector that will break a limit; the failure and its info."""
    async with _connected(_spec(case, **env), limits) as (session, info):
        with pytest.raises(McpError, match="Connection closed"):
            await _call(session)
        await _until(lambda: not _alive(info.pid))
    return info


async def test_calls_are_answered():
    async with _connected(_spec("good")) as (session, info):
        described = await _call(session)
        listed = await _call(session, "servonaut_list_servers")
    assert described.structuredContent["family"] == "hostile"
    assert listed.structuredContent["servers"][0]["id"] == "srv-1"
    assert info.failure is None
    assert info.returncode == 0
    assert not _alive(info.pid)


@_posix_only
async def test_environment_and_handles_are_exactly_those_given(monkeypatch):
    spec = _spec("env_dump", DO_TOKEN="made-up", LANG="C")
    extra = os.open(os.devnull, os.O_RDONLY)
    os.set_inheritable(extra, True)
    monkeypatch.setenv("HOSTILE_PARENT_MARKER", "1")
    try:
        async with _connected(spec) as (session, _):
            dumped = (await _call(session)).structuredContent
    finally:
        os.close(extra)
    if sys.platform == "linux":
        assert dumped["env"] == dict(spec.env)
    assert "HOSTILE_PARENT_MARKER" not in dumped["env"]
    assert dumped["handles"] == [0, 1, 2]


async def test_working_folder(tmp_path):
    spec = replace(_spec("env_dump"), cwd=tmp_path)
    async with _connected(spec) as (session, _):
        dumped = (await _call(session)).structuredContent
    assert os.path.realpath(dumped["cwd"]) == os.path.realpath(tmp_path)


@pytest.mark.parametrize(("case", "limits", "code"), [
    ("flood_stdout", _LIMITS, "too_many_messages"),
    ("flood_line", replace(_LIMITS, max_message_bytes=1 << 20), "message_too_large"),
    ("flood_stderr", _LIMITS, "too_much_stderr"),
    ("junk", _LIMITS, "too_much_junk"),
])
async def test_floods_are_stopped_and_memory_stays_bounded(case, limits, code):
    tracemalloc.start()
    try:
        before = tracemalloc.get_traced_memory()[0]
        info = await _broken_call(case, limits)
        grown = tracemalloc.get_traced_memory()[1] - before
    finally:
        tracemalloc.stop()
    assert info.failure.code == code
    assert str(info.failure)
    assert len(info.stderr) <= limits.stderr_keep_bytes
    assert grown < 16 * 1024 * 1024


async def test_junk_up_to_the_limit_is_skipped():
    async with _connected(_spec("bad_utf8"), replace(_LIMITS, max_junk_lines=3)) as (s, info):
        for _ in range(2):
            assert (await _call(s)).structuredContent["contract"] == 1
        assert info.junk_lines >= 2
        assert info.failure is None


_ANSWER_OF_LENGTH = """
import json, sys
sys.stdin.readline()
answer = {"jsonrpc": "2.0", "id": 1, "result": {"pad": ""}}
answer["result"]["pad"] = "x" * (int(sys.argv[1]) - len(json.dumps(answer)))
sys.stdout.buffer.write(json.dumps(answer).encode() + b"\\n")
sys.stdout.flush()
sys.stdin.readline()
"""


@pytest.mark.parametrize(("length", "code"), [(1000, None), (1001, "message_too_large")])
async def test_line_length_limit(length, code):
    spec = _Spec((sys.executable, "-I", "-c", _ANSWER_OF_LENGTH, str(length)))
    info = ProcessInfo()
    limits = replace(_LIMITS, max_message_bytes=1000)
    ping = types.JSONRPCRequest(jsonrpc="2.0", id=1, method="ping")
    async with open_transport(spec, limits, info) as (read, write):
        await write.send(SessionMessage(types.JSONRPCMessage(ping)))
        answered = True
        try:
            await asyncio.wait_for(read.receive(), _BOUND)
        except anyio.EndOfStream:
            answered = False
    assert answered is (code is None)
    assert getattr(info.failure, "code", None) == code


async def _fails_to_start(spec, info, timeout: float = _BOUND) -> None:
    async with open_transport(spec, _LIMITS, info) as (read, write):
        async with ClientSession(read, write) as session:
            with pytest.raises((McpError, asyncio.TimeoutError)):
                await asyncio.wait_for(session.initialize(), timeout)


async def test_notifications_and_requests_do_not_reach_the_session():
    seen = []

    async def handler(message):
        seen.append(message)

    info = ProcessInfo()
    async with open_transport(_spec("flood_stdout"), _LIMITS, info) as (read, write):
        async with ClientSession(read, write, message_handler=handler) as session:
            await asyncio.wait_for(session.initialize(), _BOUND)
            with pytest.raises(McpError):
                await _call(session)
    assert seen == []


_UNASKED = """
import json, sys
for message in (
    {"method": "notifications/message", "params": {}},
    {"id": 7, "method": "sampling/createMessage", "params": {}},
    {"id": 9, "result": {}},
    {"id": 8, "method": "ping"},
):
    print(json.dumps({"jsonrpc": "2.0", **message}), flush=True)
sys.stdin.readline()
"""


async def test_of_what_nobody_asked_for_only_a_ping_is_passed_on():
    spec = _Spec((sys.executable, "-I", "-c", _UNASKED))
    info = ProcessInfo()
    async with open_transport(spec, _LIMITS, info) as (read, _):
        first = await asyncio.wait_for(read.receive(), _BOUND)
    assert first.message.root.method == "ping"
    assert info.failure is None


async def test_rates_start_again_each_minute(monkeypatch):
    now = [100.0]
    monkeypatch.setattr(time, "monotonic", lambda: now[0])
    rate = transport_posix._PerMinute(10)
    assert not rate.exceeded_by(10)
    now[0] += 59.0
    assert rate.exceeded_by(1)
    now[0] += 1.0
    assert not rate.exceeded_by(10)


async def test_stderr_tail_is_cleaned():
    async with _connected(_spec("stderr")) as (session, info):
        await _call(session)
        await _until(lambda: b"last" in info.stderr)
    assert info.stderr_tail(_LIMITS) == ["first", "[31mred line", "last"]
    assert info.stderr_tail(replace(_LIMITS, stderr_tail_lines=1)) == ["last"]
    assert info.stderr_tail(replace(_LIMITS, stderr_line_max_chars=2))[0] == "fi"


async def test_a_call_without_answer_ends_at_its_time_limit():
    async with _connected(_spec("hang")) as (session, info):
        with pytest.raises(McpError, match="Timed out"):
            await _call(session, timeout=0.5)
        assert info.failure is None
    await _until(lambda: not _alive(info.pid))


async def test_write_to_a_connector_that_does_not_read():
    limits = replace(_LIMITS, write_timeout_seconds=0.5)
    async with _connected(_spec("no_stdin_read"), limits) as (session, info):
        with pytest.raises(McpError):
            await _call(session, "servonaut_power", {"id": "x" * (4 << 20)})
        await _until(lambda: not _alive(info.pid))
    assert info.failure.code == "write_timeout"


async def test_write_to_a_connector_that_closed_its_input():
    code = "import os, time; os.close(0); print('closed', flush=True); time.sleep(60)"
    spec = _Spec((sys.executable, "-I", "-c", code))
    info = ProcessInfo()
    ping = types.JSONRPCRequest(jsonrpc="2.0", id=1, method="ping")
    async with open_transport(spec, _LIMITS, info) as (read, write):
        # The line it prints is not an MCP message: it shows as junk.
        await _until(lambda: info.junk_lines == 1)
        for _ in range(3):
            with contextlib.suppress(anyio.BrokenResourceError, anyio.ClosedResourceError):
                await write.send(SessionMessage(types.JSONRPCMessage(ping)))
        with contextlib.suppress(anyio.EndOfStream):
            await asyncio.wait_for(read.receive(), _BOUND)
    assert info.failure.code == "input_closed"


async def test_exit_during_a_call(pids):
    info = await _broken_call("crash")
    assert info.failure is None
    assert info.returncode == 3


async def test_exit_on_start():
    info = ProcessInfo()
    await _fails_to_start(_spec("exit_on_start"), info)
    assert info.returncode == 1
    assert info.stderr_tail(_LIMITS) == ["missing a library"]


async def test_stdout_held_open_after_the_exit(pids):
    path = pids.path()
    async with _connected(_spec("hold_stdout", HOSTILE_PIDS=path)) as (session, info):
        started = await pids.reported(path)
        with pytest.raises(McpError, match="Connection closed"):
            await _call(session)
        if sys.platform == "linux":
            await _all_gone(started)
    assert info.failure is None


@_posix_only
async def test_a_killed_supervisor_takes_the_connector_along(pids):
    path = pids.path()
    async with _connected(_spec("good", HOSTILE_PIDS=path)) as (_, info):
        started = await pids.reported(path)
        os.kill(info.pid, signal.SIGKILL)  # the process this test started
        await _all_gone(started)


@pytest.mark.parametrize("how", ["stop", "crash"])
async def test_grandchildren_are_gone(pids, how):
    path = pids.path()
    async with _connected(_spec("grandchild", HOSTILE_PIDS=path)) as (session, _):
        started = await pids.reported(path)
        supervisor = set() if sys.platform == "win32" else {"supervisor"}
        assert set(started) == {"connector", "child", "daemon"} | supervisor
        assert all(map(_alive, started.values()))
        if how == "crash":
            with pytest.raises(McpError):
                await _call(session)
            await _all_gone(_surely_ended(started))
    await _all_gone(_surely_ended(started))


_APP = """
import asyncio, sys
from mcp import ClientSession
from tests.connectors.test_transport import _call, _connected, _spec

async def main(case, pid_file):
    async with _connected(_spec(case, HOSTILE_PIDS=pid_file)) as (session, _):
        print("connected", flush=True)
        if case == "ignore_close":
            asyncio.ensure_future(_call(session))
        await asyncio.sleep(60)

asyncio.run(main(*sys.argv[1:]))
"""


@pytest.mark.parametrize("case", ["grandchild", "ignore_close"])
async def test_nothing_is_left_when_the_app_is_killed(pids, tmp_path, case):
    path = pids.path()
    env = {**os.environ, "PYTHONPATH": os.pathsep.join([str(_SRC), str(_HOSTILE.parents[2])]),
           "HOME": str(tmp_path), "USERPROFILE": str(tmp_path)}
    app = subprocess.Popen(
        [sys.executable, "-c", _APP, case, path], env=env, stdout=subprocess.PIPE,
    )
    try:
        line = await asyncio.wait_for(
            asyncio.get_running_loop().run_in_executor(None, app.stdout.readline), _BOUND,
        )
        assert line.rstrip() == b"connected"
        started = await pids.reported(path)
        assert all(map(_alive, started.values()))
    finally:
        app.kill()
        app.wait(timeout=10)
        app.stdout.close()
    await _all_gone(_surely_ended(started))


@_KNOWN_DAEMON_GAP
@pytest.mark.parametrize("how", ["stop", "crash"])
async def test_detached_child_on_macos(pids, how):
    if sys.platform == "linux":
        pytest.skip("Linux is covered above")
    path = pids.path()
    async with _connected(_spec("grandchild", HOSTILE_PIDS=path)) as (session, _):
        started = await pids.reported(path)
        if how == "crash":
            with pytest.raises(McpError):
                await _call(session)
    await _all_gone({"daemon": started["daemon"]})


async def test_a_connector_that_ignores_every_polite_stop(pids):
    path = pids.path()
    async with _connected(_spec("ignore_close", HOSTILE_PIDS=path)) as (_, info):
        started = await pids.reported(path)
    await _all_gone(started)
    assert info.returncode is not None


async def test_quitting_uses_the_short_grace():
    limits = replace(_LIMITS, stop_grace_seconds=60.0, quit_grace_seconds=0.1)
    info = ProcessInfo()
    began = time.monotonic()
    async with _connected(_spec("ignore_close"), limits, info):
        info.quitting = True
    assert time.monotonic() - began < 30
    assert not _alive(info.pid)


@pytest.mark.parametrize("delay", [0.0, 0.001, 0.02, 0.5])
async def test_stop_during_the_start(pids, delay):
    path = pids.path()
    info = ProcessInfo()

    async def start():
        async with _connected(_spec("hang_initialize", HOSTILE_PIDS=path), info=info):
            pytest.fail("this connector never finishes its start")

    task = asyncio.ensure_future(start())
    await asyncio.sleep(delay)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, _BOUND)
    if info.pid is not None:
        assert not _alive(info.pid)
    if Path(path).exists():
        await _all_gone(pids.read(path))


async def test_a_second_cancel_does_not_cut_the_stop_short(pids):
    path = pids.path()
    opened = asyncio.Event()

    async def hold():
        async with _connected(_spec("ignore_close", HOSTILE_PIDS=path)):
            opened.set()
            await asyncio.sleep(60)

    task = asyncio.ensure_future(hold())
    await asyncio.wait_for(opened.wait(), _BOUND)
    started = await pids.reported(path)
    task.cancel()
    await asyncio.sleep(0.2)  # the stop is now waiting out its grace
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, _BOUND)
    assert not any(map(_alive, started.values()))


@pytest.fixture
def signals(monkeypatch):
    if sys.platform == "win32":
        pytest.skip("Windows ends connectors by their job, not by signals")
    """Every signal the app process sends, as ``(function, number of the target)``."""
    sent: list = []
    for name in ("kill", "killpg"):
        def record(target, number, real=getattr(os, name), name=name):
            sent.append((name, target))
            real(target, number)

        monkeypatch.setattr(os, name, record)
    return sent


@pytest.mark.parametrize("case", ["crash", "junk"])
async def test_no_signal_is_sent_after_the_end(signals, case):
    """By then the number may be another program's."""
    info = ProcessInfo()
    async with open_transport(_spec(case), _LIMITS, info) as (read, write):
        async with ClientSession(read, write) as session:
            await asyncio.wait_for(session.initialize(), _BOUND)
            with pytest.raises(McpError, match="Connection closed"):
                await _call(session)
            # The group was dealt with before the session was told.
            assert signals.count(("killpg", info.pid)) == 1
            await _until(lambda: not _alive(info.pid))
            signals.clear()
    assert signals == []


async def test_a_connector_that_closes_its_output_and_lives_on():
    code = "import os, time; os.close(1); time.sleep(60)"
    spec = _Spec((sys.executable, "-I", "-c", code))
    info = ProcessInfo()
    async with open_transport(spec, _LIMITS, info) as (read, _):
        with pytest.raises(anyio.EndOfStream):
            await asyncio.wait_for(read.receive(), _BOUND)
        assert _alive(info.pid)
    assert not _alive(info.pid)


@_posix_only
async def test_packages_of_the_connector_do_not_run_in_the_supervisor(tmp_path):
    venv.EnvBuilder(with_pip=False, symlinks=True).create(tmp_path / "venv")
    python = tmp_path / "venv" / "bin" / "python"
    version = f"python{sys.version_info.major}.{sys.version_info.minor}"
    marker = tmp_path / "ran"
    # A line of a ``.pth`` file that starts with ``import`` is run by ``site``.
    (tmp_path / "venv" / "lib" / version / "site-packages" / "extra.pth").write_text(
        f"import os; open({str(marker)!r}, 'a').write(str(os.getpid()) + chr(10))\n",
        encoding="utf-8",
    )
    spec = _Spec((str(python), "-I", "-c", "pass"))
    info = ProcessInfo()
    async with open_transport(spec, _LIMITS, info) as (read, _):
        with pytest.raises(anyio.EndOfStream):
            await asyncio.wait_for(read.receive(), _BOUND)
    # The connector runs it (perhaps once per spelling of the folder); nothing else.
    ran_in = set(marker.read_text(encoding="utf-8").split())
    assert len(ran_in) == 1 and str(info.pid) not in ran_in


async def test_two_connectors_do_not_disturb_each_other():
    async with _connected(_spec("good")) as (good, good_info):
        async with _connected(_spec("junk")) as (bad, bad_info):
            results = await asyncio.gather(
                _call(bad), *(_call(good) for _ in range(20)), return_exceptions=True,
            )
        assert (await _call(good)).structuredContent["contract"] == 1
    assert isinstance(results[0], McpError)
    assert all(result.structuredContent["contract"] == 1 for result in results[1:])
    assert bad_info.failure.code == "too_much_junk"
    assert good_info.failure is None


async def test_missing_interpreter():
    with pytest.raises(OSError):
        async with open_transport(
            _Spec(("/nonexistent/python", "-m", "x")), _LIMITS, ProcessInfo(),
        ):
            pass


@pytest.mark.parametrize(("case", "expected"), [
    ("huge_page", lambda page: len(page["servers"]) == 501),
    ("huge_listing", lambda page: page["next_cursor"] == "1"),
    ("repeat_cursor", lambda page: page["next_cursor"] == "again"),
    ("long_cursor", lambda page: len(page["next_cursor"]) == 2000),
    ("bad_record", lambda page: "id" not in page["servers"][1]),
    ("markup", lambda page: "\x1b" in page["servers"][0]["name"]),
    ("lie_family", lambda page: page["family"] == "other"),
    ("wrong_contract", lambda page: page["contract"] == 2),
    ("no_structured", lambda page: page is None),
    ("echo_secret", lambda page: "made-up-token" in page["error"]["message"]),
])
async def test_cases_for_the_session_layer(case, expected):
    name = "servonaut_describe" if case in (
        "lie_family", "wrong_contract", "no_structured", "echo_secret",
    ) else "servonaut_list_servers"
    async with _connected(_spec(case, HOSTILE_TOKEN="made-up-token")) as (session, info):
        answer = await _call(session, name)
        assert expected(answer.structuredContent)
    assert info.failure is None


async def test_start_that_takes_too_long():
    info = ProcessInfo()
    await _fails_to_start(_spec("slow_start"), info, timeout=1.0)
    assert not _alive(info.pid)


@pytest.mark.parametrize(("case", "error"), [
    ("slow_drip", McpError), ("output_schema", RuntimeError),
])
async def test_answers_the_session_refuses(case, error):
    async with _connected(_spec(case)) as (session, info):
        with pytest.raises(error):
            await _call(session, timeout=1.0)
    assert not _alive(info.pid)


async def test_every_limit_code_has_a_message():
    for code, message in TransportLimit.MESSAGES.items():
        assert str(TransportLimit(code)) == message


async def test_no_handle_of_the_app_is_passed_on():
    read_end, write_end = os.pipe()
    os.set_inheritable(write_end, True)
    try:
        async with _connected(_spec("good")):
            os.close(write_end)
            write_end = None
            # Ends at once unless the connector holds the other end too.
            read = asyncio.get_running_loop().run_in_executor(None, os.read, read_end, 1)
            assert await asyncio.wait_for(asyncio.shield(read), _BOUND) == b""
    finally:
        if write_end is not None:
            os.close(write_end)
        os.close(read_end)


async def test_a_connector_starts_in_its_private_home_with_what_it_is_given(tmp_path):
    home = ConnectorStore(tmp_path / "connectors", 1.0).private_home("hostile", "0" * 32)
    record = Record(
        family="hostile", id="acme/hostile", title="Hostile", version="1.0.0",
        origin="folder", path=str(tmp_path), python=shutil.which("cmd" if os.name == "nt" else "sh"),
        module="hostile", manifest_sha256=MANIFEST.sha256, added_at="2026-01-01",
    )
    built = build_spec(
        record, MANIFEST, ConnectorAccount(uid="0" * 32, label="lab"),
        limits_from(AppConfig()), os.environ, home,
    )
    spec = _Spec(_spec("env_dump").argv, built.env, built.cwd)

    async with _connected(spec) as (session, info):
        dumped = (await _call(session)).structuredContent

    seen = {name.upper(): value for name, value in dumped["env"].items()}
    given = {name.upper(): value for name, value in built.env.items()}
    assert {name: seen.get(name) for name in given} == given
    # macOS and its frameworks add these of their own accord.
    added = {"__CF_USER_TEXT_ENCODING", "LC_CTYPE"} if sys.platform == "darwin" else set()
    assert set(seen) - set(given) <= added
    assert os.path.realpath(dumped["cwd"]) == os.path.realpath(home)
    assert seen["USERPROFILE" if os.name == "nt" else "HOME"] == str(home)
    assert info.failure is None


async def test_the_interpreter_of_a_virtual_environment(pids, tmp_path):
    # On Windows its python.exe is a launcher that starts the real one.
    venv.EnvBuilder(with_pip=False, symlinks=os.name != "nt").create(tmp_path / "venv")
    folder, name = ("Scripts", "python.exe") if os.name == "nt" else ("bin", "python")
    path = pids.path()
    argv = start_command(str(tmp_path / "venv" / folder / name), str(_HOSTILE), "grandchild")

    async with _connected(_Spec(argv, _environment(HOSTILE_PIDS=path, HOSTILE_STARTS="1"))) as (session, info):
        described = await _call(session)
        started = await pids.reported(path)

    assert described.structuredContent["family"] == "hostile"
    assert started["connector"] != info.pid
    await _all_gone(_surely_ended({**started, "launcher": info.pid}))

