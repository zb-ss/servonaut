"""The host: its thread, one process per account, restarts and shutdown."""

from __future__ import annotations

import asyncio
import concurrent.futures
import gc
import json
import logging
import os
import subprocess
import sys
import threading
import time
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

import servonaut
from servonaut.connectors import host as host_module
from servonaut.connectors.backend import ConnectorBackend
from servonaut.connectors.errors import NoAnswer
from servonaut.connectors.host import THREAD_NAME, ConnectorHost
from servonaut.connectors.transport import SUPERVISOR_PATH, ProcessInfo, TransportLimits
from servonaut.providers.asked import asked_by_user
from servonaut.providers.contract import ErrorCode, PowerAction, ProviderError

from .processes import alive, kill
from .session_setup import BOUND, CAPABILITIES, child_environment, limits, spec

pytestmark = [
    pytest.mark.asyncio,
]

_STATE = ("servonaut_server_state", {"id": "srv-1"})
_POWER = ("servonaut_power", {"id": "srv-1", "action": "stop"})


async def _until(condition, message: str = "condition not reached") -> None:
    deadline = time.monotonic() + BOUND
    while not condition():
        assert time.monotonic() < deadline, message
        await asyncio.sleep(0.01)


class _Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


class _Hosts:
    """The hosts of one test, and every process id they were seen to have."""

    def __init__(self) -> None:
        self.clock = _Clock()
        self.made: list = []
        self.pids: set = set()

    def __call__(self, **changes) -> ConnectorHost:
        host = ConnectorHost(limits(**changes), lambda: SUPERVISOR_PATH, clock=self.clock)
        self.made.append(host)
        return host

    def seen(self, host) -> list:
        pids = [state.pid for state in host.states() if state.pid is not None]
        self.pids.update(pids)
        return pids


@pytest.fixture
def hosts():
    made = _Hosts()
    yield made
    for host in made.made:
        made.seen(host)
        host.shutdown()
    deadline = time.monotonic() + BOUND
    while any(map(alive, made.pids)) and time.monotonic() < deadline:
        time.sleep(0.01)
    assert [pid for pid in made.pids if alive(pid)] == []


def _call(host, launch, call=_STATE, timeout: float = BOUND):
    return host.call(launch, *call, timeout)


async def _fails(awaitable, kind=ProviderError) -> ProviderError:
    with pytest.raises(kind) as caught:
        await asyncio.wait_for(awaitable, BOUND)
    return caught.value


def _counted(path: Path, tool: str = "servonaut_describe") -> int:
    return path.read_text().split().count(tool) if path.exists() else 0


def _gated(tmp_path, **env):
    """A connector whose first call after its start waits for ``gate``."""
    gate, calls = tmp_path / "gate", tmp_path / "calls"
    launch = spec(
        "late", tmp_path, HOSTILE_GATE=str(gate), HOSTILE_CALLS=str(calls), **env,
    )
    return launch, gate, calls


# -- threads and loops ----------------------------------------------------------


async def test_callers_on_their_own_loops_at_the_same_time(hosts, tmp_path):
    host, launch = hosts(), spec("good", tmp_path)

    def on_its_own_loop(_number):
        return asyncio.run(_call(host, launch))

    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        others = [
            asyncio.get_running_loop().run_in_executor(pool, on_its_own_loop, number)
            for number in range(20)
        ]
        here = [_call(host, launch) for _ in range(10)]
        answers = await asyncio.wait_for(asyncio.gather(*others, *here), BOUND * 2)
    assert answers == [{"state": "running"}] * 30
    assert len(hosts.seen(host)) == 1, "one process for the account"


async def test_the_host_cannot_call_itself(hosts, tmp_path):
    host, launch = hosts(), spec("good", tmp_path)
    await _call(host, launch)
    inside = asyncio.run_coroutine_threadsafe(_call(host, launch), host._loop)
    with pytest.raises(RuntimeError, match="itself"):
        await asyncio.wrap_future(inside)


# -- processes --------------------------------------------------------------------


async def test_one_process_per_account(hosts, tmp_path):
    host, first = hosts(), spec("good", tmp_path)
    second = replace(first, account="other")
    for launch in (first, second, first, second):
        await _call(host, launch)
    assert {state.account for state in host.states()} == {"lab", "other"}
    assert len(set(hosts.seen(host))) == 2


async def test_an_idle_process_is_stopped(hosts, tmp_path):
    host, launch = hosts(idle_stop_seconds=0.2), spec("good", tmp_path)
    await _call(host, launch)
    hosts.seen(host)
    await _until(lambda: not host.states())
    assert await _call(host, launch) == {"state": "running"}


async def test_a_changed_account_gets_a_new_process_after_the_old_ended(hosts, tmp_path):
    host, launch = hosts(), spec("good", tmp_path)
    await _call(host, launch)
    (old,) = hosts.seen(host)
    await _call(host, replace(launch, fingerprint="changed"))
    assert not alive(old)
    assert hosts.seen(host) != [old]


async def test_calls_in_flight_get_time_before_a_changed_process_ends(hosts, tmp_path):
    launch, gate, calls = _gated(tmp_path)
    host = hosts(transport=TransportLimits(stop_grace_seconds=BOUND))
    first = asyncio.ensure_future(_call(host, launch))
    await _until(lambda: _counted(calls, _STATE[0]) == 1)
    changed = replace(spec("good", tmp_path), fingerprint="changed")
    second = asyncio.ensure_future(_call(host, changed))
    await _until(lambda: any(s.status == "stopping" for s in host.states()) or
                 len(host.states()) == 1)
    assert not second.done()
    gate.touch()
    assert await first == await second == {"state": "running"}


async def test_reconcile_stops_what_no_account_asks_for(hosts, tmp_path):
    host, launch = hosts(), spec("good", tmp_path)
    kept = replace(launch, account="kept")
    await _call(host, launch)
    await _call(host, kept)
    hosts.seen(host)
    host.reconcile({("hostile", "kept"): kept.fingerprint})
    await _until(lambda: [s.account for s in host.states()] == ["kept"])


async def test_room_is_made_by_stopping_the_longest_idle(hosts, tmp_path):
    host = hosts(max_running_processes=2)
    launches = [replace(spec("good", tmp_path), account=name) for name in ("a", "b", "c")]
    for launch in launches:
        await _call(host, launch)
        hosts.seen(host)
    await _until(lambda: sorted(s.account for s in host.states()) == ["b", "c"])


async def test_no_room_while_all_are_busy(hosts, tmp_path):
    host = hosts(max_running_processes=1)
    launch, gate, calls = _gated(tmp_path)
    busy = asyncio.ensure_future(_call(host, launch))
    await _until(lambda: _counted(calls, _STATE[0]) == 1)
    error = await _fails(_call(host, replace(launch, account="other"), timeout=0.5))
    assert "Too many connectors" in error.message and not isinstance(error, NoAnswer)
    gate.touch()
    await busy


async def test_concurrent_calls_are_limited(hosts, tmp_path):
    host = hosts(max_concurrent_calls=1)
    launch, gate, calls = _gated(tmp_path)
    first = asyncio.ensure_future(_call(host, launch))
    await _until(lambda: _counted(calls, _STATE[0]) == 1)
    error = await _fails(_call(host, launch, timeout=0.5))
    assert "busy" in error.message and not isinstance(error, NoAnswer)
    assert _counted(calls, _STATE[0]) == 1
    gate.touch()
    await first
    hosts.seen(host)


# -- failures and restarts ----------------------------------------------------------


async def test_no_answer_stops_the_process_and_waits_before_the_next(hosts, tmp_path):
    host = hosts()
    calls = tmp_path / "calls"
    launch = spec("hang", tmp_path, HOSTILE_CALLS=str(calls))
    first = asyncio.ensure_future(_call(host, launch, timeout=1.0))
    await _until(lambda: _counted(calls, _STATE[0]) == 1)
    (pid,) = hosts.seen(host)
    await _fails(first, NoAnswer)
    await _until(lambda: not alive(pid))
    error = await _fails(_call(host, launch))
    assert error.code is ErrorCode.PROVIDER_UNAVAILABLE and error.retry_after_seconds == 2
    assert _counted(calls) == 1
    hosts.clock.now += 3
    await _fails(_call(host, launch, timeout=1.0), NoAnswer)
    assert _counted(calls) == 2


async def test_a_power_call_is_never_sent_again(hosts, tmp_path):
    host = hosts()
    calls = tmp_path / "calls"
    launch = spec("crash", tmp_path, HOSTILE_CALLS=str(calls))
    backend = ConnectorBackend("Hostile", lambda: launch, CAPABILITIES, limits(), host)
    error = await _fails(backend.power("srv-1", PowerAction.STOP))
    assert "not known whether the stop worked" in error.message
    hosts.clock.now += 100
    await _until(lambda: not host.states())
    assert _counted(calls, _POWER[0]) == 1


async def test_too_many_failures_suspend_the_account(hosts, tmp_path):
    host = hosts()
    calls = tmp_path / "calls"
    launch = spec("crash", tmp_path, HOSTILE_CALLS=str(calls))
    for wait in (3, 5, 0):
        await _fails(_call(host, launch), NoAnswer)
        hosts.clock.now += wait
    assert _counted(calls) == 3
    error = await _fails(_call(host, launch))
    assert error.retry_after_seconds == 600
    hosts.clock.now += 599
    await _fails(_call(host, launch))
    assert _counted(calls) == 3
    hosts.clock.now += 2
    await _fails(_call(host, launch), NoAnswer)
    assert _counted(calls) == 4


async def test_a_failed_start_counts_and_leaves_nothing(hosts, tmp_path, caplog):
    host = hosts()
    token = "made-up-token"
    launch = spec(
        "exit_on_start", tmp_path, secrets=(token,), notices=("HTTPS_PROXY was left out.",),
        HOSTILE_STDERR=f"key {token} " + "x" * 385 + token,
    )
    with caplog.at_level(logging.WARNING, "servonaut.connectors"):
        error = await _fails(_call(host, launch))
        await _until(lambda: not host.states())
    assert error.message.startswith("Hostile did not start.")
    assert "missing a library" in caplog.text and "HTTPS_PROXY was left out." in caplog.text
    assert "key <redacted>" in caplog.text and "made-up" not in caplog.text
    assert (await _fails(_call(host, launch))).retry_after_seconds == 2


async def test_a_refused_connector_is_not_started_again(hosts, tmp_path):
    host = hosts()
    calls = tmp_path / "calls"
    launch = spec("lie_family", tmp_path, HOSTILE_STARTS="", HOSTILE_CALLS=str(calls))
    for _ in range(3):
        error = await _fails(_call(host, launch))
        assert error.code is ErrorCode.INVALID_SETTINGS and "another connector" in error.message
        hosts.clock.now += 1000
    assert _counted(calls) == 1
    await _fails(_call(host, replace(launch, fingerprint="changed")))
    assert _counted(calls) == 2


async def test_a_process_that_dies_while_idle_counts_as_a_failure(hosts, tmp_path):
    host, launch = hosts(), spec("good", tmp_path)
    await _call(host, launch)
    (pid,) = hosts.seen(host)
    kill(pid)  # a process this test started
    await _until(lambda: not host.states())
    assert (await _fails(_call(host, launch))).retry_after_seconds == 2
    hosts.clock.now += 3
    assert await _call(host, launch) == {"state": "running"}


# -- one time for a read ------------------------------------------------------------------


async def test_a_read_does_not_outlast_its_time_and_the_start_goes_on(hosts, tmp_path):
    host = hosts()
    launch, gate, calls = _gated(tmp_path, HOSTILE_STARTS="")  # ``describe`` waits
    error = await _fails(_call(host, launch, timeout=0.3))
    assert "still starting" in error.message and not isinstance(error, NoAnswer)
    (process,) = host._processes.values()
    assert not process.stopping
    gate.touch()
    assert await _call(host, launch) == {"state": "running"}
    assert _counted(calls) == 1 and _counted(calls, _STATE[0]) == 1


async def test_start_and_answer_of_a_read_share_one_time(hosts, tmp_path):
    host = hosts(max_concurrent_calls=1)
    launch, gate, calls = _gated(tmp_path)
    first = asyncio.ensure_future(_call(host, launch))
    await _until(lambda: _counted(calls, _STATE[0]) == 1)
    began = time.monotonic()
    error = await _fails(_call(host, launch, timeout=0.6))
    assert "busy" in error.message and time.monotonic() - began < 1.1
    gate.touch()
    await first


async def test_a_slow_start_leaves_a_read_less_time_for_the_answer(hosts, tmp_path):
    host = hosts()
    real = host._session_of

    async def slow(*arguments):
        session = await real(*arguments)
        await asyncio.sleep(0.8)
        return session

    host._session_of = slow
    began = time.monotonic()
    await _fails(_call(host, spec("hang", tmp_path), timeout=1.2), NoAnswer)
    assert time.monotonic() - began < 1.8  # not the start's time and then all of its own
    await _until(lambda: not host.states())  # the request's own limit still ends it


async def test_a_power_call_waits_for_the_start_and_keeps_its_time(hosts, tmp_path):
    host = hosts()
    launch, gate, calls = _gated(tmp_path, HOSTILE_STARTS="")
    power = asyncio.ensure_future(_call(host, launch, _POWER, timeout=0.3))
    await _until(lambda: _counted(calls) == 1)
    await asyncio.wait([power], timeout=0.8)
    assert not power.done()
    gate.touch()
    await power
    assert _counted(calls, _POWER[0]) == 1


async def test_a_refusal_holds_when_nobody_waited_for_the_start(hosts, tmp_path):
    host = hosts()
    calls = tmp_path / "calls"
    launch = spec("lie_family", tmp_path, HOSTILE_STARTS="", HOSTILE_CALLS=str(calls))
    await _fails(_call(host, launch, timeout=0.001))
    await _until(lambda: not host.states())
    assert (await _fails(_call(host, launch))).code is ErrorCode.INVALID_SETTINGS
    assert _counted(calls) == 1


# -- what the user asked for --------------------------------------------------------------


async def test_the_user_may_try_once_while_others_wait(hosts, tmp_path):
    host = hosts(restart_limit=1)
    calls = tmp_path / "calls"
    launch = spec("crash", tmp_path, HOSTILE_CALLS=str(calls))
    await _fails(_call(host, launch), NoAnswer)
    assert (await _fails(_call(host, launch))).retry_after_seconds == 600
    await _fails(asked_by_user(_call(host, launch)), NoAnswer)
    assert _counted(calls) == 2
    # The automatic one still waits, the whole suspension.
    assert (await _fails(_call(host, launch))).retry_after_seconds == 600
    assert _counted(calls) == 2


async def test_a_refresh_after_a_lost_power_call_is_not_held_back(hosts, tmp_path):
    host = hosts()
    launch = spec("crash", tmp_path)
    await _fails(_call(host, launch, _POWER), NoAnswer)
    repaired = replace(launch, argv=spec("good", tmp_path).argv)  # same fingerprint
    assert (await _fails(_call(host, repaired))).retry_after_seconds == 2
    assert await asked_by_user(_call(host, repaired)) == {"state": "running"}


# -- a loop that does not answer --------------------------------------------------------


async def test_a_caller_is_answered_when_the_loop_is_stuck(hosts, tmp_path):
    host = hosts(
        start_timeout_seconds=0.1, shutdown_timeout_seconds=0.2,
        transport=TransportLimits(stop_grace_seconds=0.1, kill_grace_seconds=0.1),
    )
    release = threading.Event()
    host._running_loop().call_soon_threadsafe(release.wait, BOUND)
    try:
        error = await _fails(_call(host, spec("good", tmp_path), timeout=0.1), NoAnswer)
        assert "does not answer" in error.message
    finally:
        release.set()


# -- callers that are cancelled -------------------------------------------------------


async def test_cancelled_while_starting_leaves_no_process(hosts, tmp_path):
    host, launch = hosts(), spec("hang_initialize", tmp_path)
    call = asyncio.ensure_future(_call(host, launch))
    await _until(lambda: hosts.seen(host))
    (pid,) = hosts.seen(host)
    call.cancel()
    await asyncio.wait([call])
    await _until(lambda: not alive(pid) and not host.states())


async def test_cancelled_read_keeps_the_process(hosts, tmp_path):
    host = hosts(max_concurrent_calls=1)
    launch, gate, calls = _gated(tmp_path)
    call = asyncio.ensure_future(_call(host, launch))
    await _until(lambda: _counted(calls, _STATE[0]) == 1)
    (pid,) = hosts.seen(host)
    call.cancel()
    await asyncio.wait([call])
    gate.touch()
    assert await _call(host, launch) == {"state": "running"}
    assert hosts.seen(host) == [pid]


async def test_cancelled_power_call_is_carried_to_its_end(hosts, tmp_path):
    host = hosts(max_concurrent_calls=1)
    launch, gate, calls = _gated(tmp_path)
    call = asyncio.ensure_future(_call(host, launch, _POWER))
    await _until(lambda: _counted(calls, _POWER[0]) == 1)
    call.cancel()
    await asyncio.wait([call])
    # Its slot is still taken: the call goes on.
    await _fails(_call(host, launch, timeout=0.3))
    gate.touch()
    await _call(host, launch)
    assert _counted(calls, _POWER[0]) == 1 and len(hosts.seen(host)) == 1


# -- a call that was not sent can be taken back ----------------------------------------


def _process(host):
    (process,) = host._processes.values()
    return process


async def test_cancelled_while_waiting_for_a_slot_is_never_sent(hosts, tmp_path):
    host = hosts(max_concurrent_calls=1)
    launch, gate, calls = _gated(tmp_path)
    first = asyncio.ensure_future(_call(host, launch))
    await _until(lambda: _counted(calls, _STATE[0]) == 1)
    power = asyncio.ensure_future(_call(host, launch, _POWER))
    await _until(lambda: _process(host).in_flight == 2)
    power.cancel()
    await asyncio.wait([power])
    await _until(lambda: _process(host).in_flight == 1, "the call stayed in the queue")
    gate.touch()
    await first
    await _call(host, launch)  # the slot is free again
    assert _counted(calls, _POWER[0]) == 0


async def test_cancelled_while_the_process_starts_is_never_sent(hosts, tmp_path):
    host = hosts()
    launch, gate, calls = _gated(tmp_path, HOSTILE_STARTS="")  # ``describe`` waits
    read = asyncio.ensure_future(_call(host, launch))
    await _until(lambda: _counted(calls) == 1)
    power = asyncio.ensure_future(_call(host, launch, _POWER))
    await _until(lambda: _process(host).waiting == 2)
    power.cancel()
    await asyncio.wait([power])
    await _until(lambda: _process(host).waiting == 1)
    gate.touch()
    await read
    await _call(host, launch)
    assert _counted(calls, _POWER[0]) == 0
    hosts.seen(host)


async def test_a_queued_call_is_not_sent_to_a_replaced_process(hosts, tmp_path):
    host = hosts(max_concurrent_calls=1,
                 transport=TransportLimits(stop_grace_seconds=BOUND))
    launch, gate, calls = _gated(tmp_path)
    first = asyncio.ensure_future(_call(host, launch))
    await _until(lambda: _counted(calls, _STATE[0]) == 1)
    queued = asyncio.ensure_future(_call(host, launch, _POWER))
    await _until(lambda: _process(host).in_flight == 2)
    hosts.seen(host)
    host.reconcile({})  # the account is gone
    await _until(lambda: not host._processes)
    gate.touch()
    await first
    error = await _fails(queued)
    assert "settings changed" in error.message and not isinstance(error, NoAnswer)
    assert _counted(calls, _POWER[0]) == 0


# -- closing ---------------------------------------------------------------------------


async def test_a_call_made_while_the_app_closes_returns(hosts, tmp_path):
    host, launch = hosts(), spec("good", tmp_path)
    await _call(host, launch)
    inside, release = threading.Event(), threading.Event()
    real = host._running_loop

    def held():
        """A caller that has the loop and has not handed its work over yet."""
        loop = real()
        inside.set()
        release.wait(BOUND)
        return loop

    host._running_loop = held
    caller = asyncio.ensure_future(
        asyncio.to_thread(lambda: asyncio.run(asyncio.wait_for(_call(host, launch), BOUND))),
    )
    await _until(inside.is_set)
    closing = asyncio.ensure_future(asyncio.to_thread(host.shutdown))
    await asyncio.wait([closing], timeout=1.0)  # it has to wait for the caller
    release.set()
    await asyncio.wait([caller, closing], timeout=BOUND + 5)
    assert closing.done() and caller.done()
    failure = caller.exception()
    assert failure is None or isinstance(failure, ProviderError), repr(failure)
    assert host._loop.is_closed()


async def test_closing_logs_no_lost_error_for_a_caller_that_has_gone(hosts):
    host, lost = hosts(), []
    asyncio.get_running_loop().set_exception_handler(lambda _loop, context: lost.append(context))
    host._closed = True
    call = asyncio.ensure_future(host._tracked(asyncio.sleep(BOUND)))
    await asyncio.sleep(0)
    (work,) = host._tasks
    work.cancel()
    await asyncio.wait([call])
    del call, work
    gc.collect()
    assert lost == []


async def test_a_call_after_closing_is_refused(hosts, tmp_path):
    host, launch = hosts(), spec("good", tmp_path)
    await _call(host, launch)
    loop = host._loop
    await asyncio.to_thread(host.shutdown)
    host._running_loop = lambda: loop  # what a caller held who asked before
    assert "closing" in (await _fails(_call(host, launch))).message
    assert host.states() == []
    host.reconcile({})


async def test_shutdown_stops_everything_and_answers_every_caller(hosts, tmp_path):
    # With the default ``shutdown_timeout_seconds``.
    host = hosts()
    calls = tmp_path / "calls"
    deaf = replace(spec("ignore_close", tmp_path, HOSTILE_CALLS=str(calls)), account="deaf")
    waiting = asyncio.ensure_future(_call(host, deaf, _POWER))
    starting = asyncio.ensure_future(
        _call(host, replace(spec("hang_initialize", tmp_path), account="slow")),
    )
    await _until(lambda: _counted(calls, _POWER[0]) == 1 and len(hosts.seen(host)) == 2)
    pids = hosts.seen(host)
    await asyncio.to_thread(host.shutdown)
    assert not any(map(alive, pids))
    assert isinstance(await _fails(waiting), NoAnswer)
    await _fails(starting)
    assert THREAD_NAME not in {thread.name for thread in threading.enumerate()}
    assert "closing" in (await _fails(_call(host, deaf))).message
    host.shutdown()


async def test_shutdown_during_the_test_of_an_account(hosts, tmp_path):
    host, reported = hosts(), tmp_path / "pids"
    launch = spec("hang_initialize", tmp_path, HOSTILE_PIDS=str(reported))
    probe = asyncio.ensure_future(host.probe(launch))
    await _until(reported.exists)
    # Without a supervisor the connector's parent is this test run itself.
    hosts.pids.update(
        pid for pid in json.loads(reported.read_text()).values() if pid != os.getpid()
    )
    await asyncio.to_thread(host.shutdown)
    await _until(lambda: not any(map(alive, hosts.pids)))
    await asyncio.wait([probe], timeout=BOUND)
    assert probe.done()


_QUIT = """
import asyncio, sys
from servonaut.connectors import host
from tests.connectors.session_setup import BOUND, limits, spec
from pathlib import Path
made = host.get_host(limits())
launch = spec("ignore_close", Path.cwd())
launch = launch.__class__(**{**launch.__dict__, "argv": spec("good", Path.cwd()).argv})
asyncio.run(made.call(launch, "servonaut_server_state", {"id": "srv-1"}, BOUND))
print(made.states()[0].pid)
"""


def _run_apart(script: str, tmp_path: Path) -> subprocess.CompletedProcess:
    source = Path(servonaut.__file__).resolve().parents[1]
    tests = Path(__file__).resolve().parents[2]
    return subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, timeout=60,
        env=child_environment(tmp_path, source, tests),
        cwd=tmp_path, check=False,
    )


async def test_an_app_that_just_exits_leaves_no_process(tmp_path):
    done = _run_apart(_QUIT, tmp_path)
    assert done.returncode == 0, done.stderr[-2000:]
    pid = int(done.stdout.split()[-1])
    await _until(lambda: not alive(pid))


async def test_shutdown_without_an_answering_loop(hosts, tmp_path):
    host, launch = hosts(), spec("ignore_close", tmp_path)
    launch = replace(launch, argv=spec("good", tmp_path).argv)
    await _call(host, launch)
    (pid,) = hosts.seen(host)
    release = threading.Event()
    host._loop.call_soon_threadsafe(release.wait, BOUND)
    began = time.monotonic()
    await asyncio.to_thread(host.shutdown, 0.5)
    assert time.monotonic() - began < BOUND / 2
    await _until(lambda: not alive(pid))
    release.set()
    # The loop that answers again finishes the closing and ends.
    await _until(host._loop.is_closed)
    assert not host._all


async def test_the_module_keeps_one_host(monkeypatch, tmp_path):
    monkeypatch.setattr(host_module, "default_root", lambda: tmp_path / "connectors")
    assert host_module.host_if_started() is None
    host = host_module.get_host(limits())
    try:
        assert host_module.get_host(limits()) is host
        assert host.states() == []
        assert THREAD_NAME not in {thread.name for thread in threading.enumerate()}
        launch = spec("good", tmp_path)
        assert await host.call(launch, *_STATE, BOUND) == {"state": "running"}
        assert (tmp_path / "connectors" / "supervisor").is_dir()
    finally:
        host_module.shutdown_host()
    assert host_module.host_if_started() is None


# -- the test of an account ------------------------------------------------------------


async def test_probe_reports_and_leaves_nothing(hosts, tmp_path):
    host = hosts()
    report = await host.probe(spec("good", tmp_path))
    assert report.error is None and report.described.version == "1.0.0"
    assert [server.id for server in report.listing.servers] == ["srv-1"]
    assert host.states() == []


async def test_probe_says_why_and_a_success_ends_the_wait(hosts, tmp_path):
    host = hosts()
    broken = spec("exit_on_start", tmp_path)
    report = await host.probe(broken)
    assert report.error.message.startswith("Hostile did not start.")
    assert "missing a library" in report.stderr_tail and report.described is None
    await _fails(_call(host, broken))
    await _fails(_call(host, broken))  # waiting now
    mended = replace(broken, argv=spec("good", tmp_path).argv)
    assert (await host.probe(mended)).error is None
    assert await _call(host, mended) == {"state": "running"}


@pytest.mark.parametrize("case", ["lie_family", "hang_initialize"])
async def test_probe_of_a_connector_that_cannot_be_used(hosts, tmp_path, case):
    host = hosts(test_timeout_seconds=1.0)
    report = await host.probe(spec(case, tmp_path, HOSTILE_STARTS=""))
    assert report.error is not None and report.listing is None


# -- nothing before it is needed -----------------------------------------------------


_LAZY = """
import sys, threading
import servonaut.providers
import servonaut.services.accounts.registry
assert "servonaut.connectors.host" not in sys.modules
from servonaut.config.schema import AppConfig
from servonaut.connectors import host
from servonaut.connectors.backend import ConnectorBackend
from servonaut.connectors.limits import limits_from
limits = limits_from(AppConfig())
made = host.get_host(limits)
ConnectorBackend("X", lambda: None, frozenset(), limits, made)
made.states(); host.reconcile({}); host.shutdown_host()
loaded = [name for name in sys.modules if name == "mcp" or name.startswith("mcp.")
          or name == "servonaut.connectors.session"]
assert loaded == [], loaded
assert [thread.name for thread in threading.enumerate()] == ["MainThread"]
"""


async def test_without_a_call_no_thread_and_no_mcp(tmp_path):
    done = _run_apart(_LAZY, tmp_path)
    assert done.returncode == 0, done.stderr[-2000:]


async def test_a_stuck_loop_still_ends_the_jobs_at_quit():
    """Windows: there is no supervisor to signal, so the job is told itself."""
    ended = []
    connector_host = ConnectorHost(limits(), lambda: SUPERVISOR_PATH)
    connector_host._all = [SimpleNamespace(
        info=ProcessInfo(end_now=lambda: ended.append(True)),
    )]

    connector_host._signal_what_is_left()

    assert ended == [True]

