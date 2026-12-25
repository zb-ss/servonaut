"""The Windows transport.

The job and the creation flags only exist on Windows, so elsewhere a stand-in
takes their place and the rest runs as written. The last tests need Windows.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import signal
import subprocess
import sys
import time
from dataclasses import dataclass, field, replace
from datetime import timedelta
from pathlib import Path
from typing import Mapping, Optional, Tuple

import pytest
from mcp import ClientSession, McpError

from servonaut.connectors import transport, transport_windows
from servonaut.connectors.transport import ProcessInfo, TransportLimits, start_command
from servonaut.utils.windows_job import ProcessTreeError, create_kill_on_close_job

from .processes import alive

pytestmark = pytest.mark.asyncio

_HOSTILE = Path(__file__).with_name("hostile_connector.py")
# Generous, so that a loaded machine does not fail a passing run.
_BOUND = 20.0
_LIMITS = TransportLimits(stop_grace_seconds=1.0, kill_grace_seconds=2.0)


@dataclass(frozen=True)
class _Spec:
    argv: Tuple[str, ...]
    env: Mapping[str, str] = field(default_factory=dict)
    cwd: Optional[Path] = None


def _spec(case: str) -> _Spec:
    env = {"PATH": os.defpath}
    if "SYSTEMROOT" in os.environ:  # Python on Windows can't start without it
        env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
    return _Spec(start_command(sys.executable, str(_HOSTILE), case), env)


class _StandInJob:
    """Records what is asked of the job; a process group does the killing."""

    def __init__(self, events: list, *, refuse: bool = False) -> None:
        self.events = events
        self.pid: Optional[int] = None
        self._refuse = refuse

    def adopt(self, pid: int) -> None:
        self.events.append("adopt")
        self.pid = pid
        if self._refuse:
            raise ProcessTreeError("assign-job-failed:5")

    def terminate(self) -> None:
        self.events.append("terminate")
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(self.pid, signal.SIGKILL)

    def close(self) -> None:
        self.events.append("close")


@pytest.fixture
def jobs(monkeypatch):
    """Stand-in jobs in the order they were made; ``jobs.refuse`` fails them."""
    if sys.platform == "win32":
        pytest.skip("Windows runs the real job below")

    class Jobs(list):
        refuse = False

    made = Jobs()

    def new_job():
        made.append(_StandInJob([], refuse=made.refuse))
        return made[-1]

    monkeypatch.setattr(transport_windows, "_new_job", new_job)
    monkeypatch.setattr(transport_windows, "_spawn_options", lambda: {"start_new_session": True})
    return made


@contextlib.asynccontextmanager
async def _connected(case: str, limits: TransportLimits = _LIMITS, info=None):
    info = info if info is not None else ProcessInfo()
    async with transport_windows.open_windows(_spec(case), limits, info) as (read, write):
        async with ClientSession(
            read, write, read_timeout_seconds=timedelta(seconds=_BOUND),
        ) as session:
            await session.initialize()
            yield session, info


async def test_calls_are_answered_and_the_job_ends_with_the_session(jobs):
    async with _connected("good") as (session, info):
        answer = await session.call_tool("servonaut_describe", {})

    assert answer.structuredContent["family"] == "hostile"
    assert info.failure is None and info.returncode == 0 and not alive(info.pid)
    # Taken in before anything is said to it; ended and closed afterwards.
    assert jobs[0].events == ["adopt", "terminate", "close"]


async def test_a_connector_that_ignores_the_stop_is_terminated(jobs):
    async with _connected("ignore_close") as (_, info):
        pass

    assert not alive(info.pid) and info.returncode != 0
    assert jobs[0].events[-2:] == ["terminate", "close"]


@pytest.mark.parametrize(("case", "code"), [
    ("flood_stdout", "too_many_messages"), ("flood_stderr", "too_much_stderr"),
])
async def test_a_broken_limit_terminates_the_job(jobs, case, code):
    info = ProcessInfo()
    with contextlib.suppress(McpError, Exception):
        async with _connected(case, info=info) as (session, _):
            await session.call_tool("servonaut_describe", {})

    assert info.failure is not None and info.failure.code == code
    assert "terminate" in jobs[0].events and jobs[0].events[-1] == "close"
    assert not alive(info.pid)


async def test_a_process_that_gets_no_job_is_killed_and_the_start_fails(jobs):
    jobs.refuse = True

    with pytest.raises(OSError, match="could not be put in its job"):
        async with transport_windows.open_windows(_spec("good"), _LIMITS, ProcessInfo()):
            pass

    assert jobs[0].events == ["adopt", "close"]
    assert not alive(jobs[0].pid)


async def test_a_job_that_cannot_be_made_starts_nothing(monkeypatch):
    def refuse():
        raise ProcessTreeError("create-job-failed:8")

    monkeypatch.setattr(transport_windows, "_new_job", refuse)
    info = ProcessInfo()

    with pytest.raises(OSError, match="job could not be made"):
        async with transport_windows.open_windows(_spec("good"), _LIMITS, info):
            pass

    assert info.pid is None


async def test_a_missing_interpreter_closes_the_job(jobs, tmp_path):
    spec = replace(_spec("good"), argv=(str(tmp_path / "no-python"),))

    with pytest.raises(OSError):
        async with transport_windows.open_windows(spec, _LIMITS, ProcessInfo()):
            pass

    assert jobs[0].events == ["close"]


async def test_cancelling_the_start_leaves_nothing(jobs):
    async def use():
        async with transport_windows.open_windows(_spec("good"), _LIMITS, ProcessInfo()):
            await asyncio.sleep(_BOUND)

    task = asyncio.create_task(use())
    await asyncio.sleep(0)
    task.cancel()

    with pytest.raises(asyncio.CancelledError):
        await task
    assert jobs[0].events[-1] == "close" and not alive(jobs[0].pid)


async def test_the_connector_starts_suspended_without_a_window_in_its_own_group():
    suspended, new_group, no_window = 0x4, 0x200, 0x08000000

    assert transport_windows._spawn_options() == {
        "creationflags": suspended | new_group | no_window,
    }


async def test_windows_takes_the_job_transport(monkeypatch):
    taken = []
    monkeypatch.setattr(transport.sys, "platform", "win32")
    monkeypatch.setattr(
        transport_windows, "open_windows", lambda *args: taken.append(args) or "streams",
    )

    assert transport.open_transport(_spec("good"), _LIMITS, ProcessInfo()) == "streams"
    assert len(taken) == 1


# -- on Windows only ---------------------------------------------------------

_native = pytest.mark.skipif(sys.platform != "win32", reason="needs Windows Job Objects")


@_native
async def test_native_calls_are_answered_and_the_process_is_gone():
    async with _connected("good") as (session, info):
        answer = await session.call_tool("servonaut_describe", {})

    assert answer.structuredContent["family"] == "hostile"
    assert info.returncode == 0


@_native
async def test_native_a_connector_that_ignores_the_stop_is_terminated():
    async with _connected("ignore_close") as (_, info):
        pass

    assert info.returncode is not None and info.returncode != 0


@_native
async def test_native_closing_the_job_kills_what_its_process_started(tmp_path):
    pid_file = tmp_path / "grandchild.pid"
    # Starts its own child only once it is in the job.
    script = (
        "import subprocess, sys, time, pathlib\n"
        "sys.stdin.read(1)\n"
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(120)'])\n"
        "pathlib.Path(sys.argv[1]).write_text(str(child.pid))\n"
        "time.sleep(120)\n"
    )
    job = create_kill_on_close_job(allow_breakaway=False)
    parent = subprocess.Popen(
        [sys.executable, "-c", script, str(pid_file)], stdin=subprocess.PIPE,
    )
    try:
        job.assign(parent.pid)
        parent.stdin.write(b"g")
        parent.stdin.flush()
        deadline = time.monotonic() + _BOUND
        while not (pid_file.exists() and pid_file.read_text()):
            assert time.monotonic() < deadline, "the child was not started"
            await asyncio.sleep(0.02)
        grandchild = int(pid_file.read_text())
        assert alive(parent.pid) and alive(grandchild)

        job.close()

        parent.wait(timeout=_BOUND)
        while alive(grandchild):
            assert time.monotonic() < deadline, "the grandchild outlived the job"
            await asyncio.sleep(0.02)
    finally:
        job.close()
        parent.kill()


async def test_the_job_can_be_ended_from_outside_the_loop(jobs):
    async with _connected("good") as (_, info):
        info.end_now()
        assert jobs[0].events == ["adopt", "terminate"]

