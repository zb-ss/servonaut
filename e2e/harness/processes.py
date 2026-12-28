"""Run Servonaut as real child processes: CLI commands and the MCP server.

Every child gets an explicit environment from ``bootstrap.build_env`` (never
the test process's own) and a bounded timeout, and must report its guard as
armed (see ``child_site/sitecustomize.py``); a child that never armed is a
failure, because it ran unguarded. Output is kept for the failure artifacts.
"""

from __future__ import annotations

import contextlib
import os
import shutil
import signal
import subprocess
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from contextvars import ContextVar
from typing import Any, AsyncIterator, Iterator, Mapping, Optional, Sequence

from e2e.harness.bootstrap import load_guard

DEFAULT_TIMEOUT_SECONDS = 60.0


class UnguardedChildError(AssertionError):
    """A Python child finished without arming the e2e guard."""


_released_on_purpose: ContextVar[bool] = ContextVar("released_on_purpose", default=False)


@contextlib.contextmanager
def released_app_on_purpose() -> Iterator[None]:
    """For a journey that needs the app as released in a run that has the newer format on."""
    token = _released_on_purpose.set(True)
    try:
        yield
    finally:
        _released_on_purpose.reset(token)


# Journeys that do not follow the position of the switch, and why:
#   test_agent_cleanup_lifecycle.py: its nested run only starts an SSH agent.
def check_child_switch(argv: Sequence[str]) -> None:
    """In a run with the newer format on, a child started without it would prove nothing."""
    from tests.format2_position import SWITCHED_ON

    if SWITCHED_ON and not _released_on_purpose.get() and list(argv[1:3]) == ["-m", "servonaut.main"]:
        raise AssertionError(
            "this child would run with the newer vault format off: start it with servonaut_cmd, "
            "or inside released_app_on_purpose() where the released app is meant"
        )


@dataclass(frozen=True)
class CliResult:
    """Outcome of one CLI invocation."""

    argv: list[str]
    returncode: int
    stdout: str
    stderr: str
    duration: float

    def describe(self) -> str:
        return (
            f"$ {' '.join(self.argv)}\n[exit {self.returncode} after {self.duration:.1f}s]\n"
            f"--- stdout ---\n{self.stdout}\n--- stderr ---\n{self.stderr}\n"
        )


class ChildLog:
    """Collects the output of every child a journey runs (for artifacts)."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def append(self, text: str) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(text)
            if not text.endswith("\n"):
                handle.write("\n")


def armed_records(armed_log: Path) -> list[dict]:
    """Children that reported an armed guard."""
    return load_guard().read_log(armed_log)


def require_armed(armed_log: Path, *, pid: Optional[int] = None, marker: str = "") -> None:
    """Fail unless a child with *pid* (or with *marker* in its command) armed."""
    for record in armed_records(armed_log):
        if pid is not None and record.get("pid") == pid:
            return
        if marker and marker in record.get("cmdline", []):
            return
    raise UnguardedChildError(
        f"a child process (pid={pid}, marker={marker!r}) never armed the e2e guard"
    )


def run_cli(
    command: Sequence[str],
    *args: str,
    env: Mapping[str, str],
    cwd: Path,
    armed_log: Path,
    stdin: Optional[str] = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    log: Optional[ChildLog] = None,
) -> CliResult:
    """Run ``servonaut <args>`` to completion and capture its output."""
    argv = [*command, *args]
    check_child_switch(argv)
    started = time.monotonic()
    with subprocess.Popen(
        argv,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=dict(env),
        cwd=str(cwd),
    ) as process:
        try:
            stdout, stderr = process.communicate(input=stdin, timeout=timeout)
        except subprocess.TimeoutExpired:
            process.kill()
            stdout, stderr = process.communicate()
            raise
    result = CliResult(
        argv=argv,
        returncode=process.returncode,
        stdout=stdout,
        stderr=stderr,
        duration=time.monotonic() - started,
    )
    if log is not None:
        log.append(result.describe())
    require_armed(armed_log, pid=process.pid)
    return result


class McpSession:
    """A live MCP client session with a ``servonaut --mcp`` child.

    ``protocol_errors`` collects every line the server wrote to stdout that
    was not a valid JSON-RPC message: stdout is the protocol channel, so any
    stray output there corrupts it.
    """

    def __init__(
        self,
        session: Any,
        initialize_result: Any,
        stderr_path: Path,
        protocol_errors: Optional[list[Exception]] = None,
    ) -> None:
        self.session = session
        self.initialize_result = initialize_result
        self.stderr_path = stderr_path
        self.protocol_errors: list[Exception] = (
            protocol_errors if protocol_errors is not None else []
        )

    async def tool_names(self) -> list[str]:
        result = await self.session.list_tools()
        return [tool.name for tool in result.tools]

    async def tools(self) -> list[Any]:
        return list((await self.session.list_tools()).tools)

    async def call(
        self, name: str, arguments: Optional[dict] = None, *, timeout: float = 30.0
    ) -> str:
        """Call a tool and return its text content."""
        result = await self.session.call_tool(
            name, arguments or {}, read_timeout_seconds=timedelta(seconds=timeout)
        )
        parts = [getattr(item, "text", "") for item in result.content]
        return "\n".join(parts)


@asynccontextmanager
async def mcp_session(
    command: Sequence[str],
    *,
    env: Mapping[str, str],
    cwd: Path,
    stderr_path: Path,
    armed_log: Path,
) -> AsyncIterator[McpSession]:
    """Start ``servonaut --mcp`` over stdio and complete the MCP handshake."""
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    check_child_switch(command)
    params = StdioServerParameters(
        command=command[0],
        args=[*command[1:], "--mcp"],
        env=dict(env),
        cwd=str(cwd),
    )
    before = len(armed_records(armed_log))
    protocol_errors: list[Exception] = []

    async def on_message(message: Any) -> None:
        # The stdio client hands over unparseable stdout lines as exceptions.
        if isinstance(message, Exception):
            protocol_errors.append(message)

    stderr_path.parent.mkdir(parents=True, exist_ok=True)
    with stderr_path.open("w", encoding="utf-8") as errlog:
        async with stdio_client(params, errlog=errlog) as (read_stream, write_stream):
            async with ClientSession(
                read_stream, write_stream, message_handler=on_message
            ) as session:
                initialize_result = await session.initialize()
                yield McpSession(session, initialize_result, stderr_path, protocol_errors)
    started = [r for r in armed_records(armed_log)[before:] if "--mcp" in r.get("cmdline", [])]
    if not started:
        raise UnguardedChildError("the MCP server process never armed the e2e guard")


_PS_DIRS = "/bin:/usr/bin"
_PS_ENV = {"PATH": _PS_DIRS, "LC_ALL": "C", "TZ": "UTC"}


def _has_proc() -> bool:
    return os.path.isdir("/proc/self")


def _ps(pid: int, *options: str) -> Optional[str]:
    """``ps <options> -p <pid>`` for systems without /proc, or None.

    Runs the system's ``ps`` by path with a pinned environment, and outside
    the guard of this process, which refuses programs other than the fakes.
    """
    program = shutil.which("ps", path=_PS_DIRS)
    if program is None:
        return None
    try:
        with load_guard().suspended():
            output = subprocess.run(
                [program, *options, "-p", str(pid)], env=_PS_ENV,
                capture_output=True, text=True, timeout=10, check=False,
            ).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return None
    return output or None


def process_environment(pid: int) -> Optional[bytes]:
    """The environment of *pid* as bytes, or None when it cannot be read.

    Without /proc the text also holds the command line (``ps -E``).
    """
    if _has_proc():
        try:
            return Path(f"/proc/{pid}/environ").read_bytes()
        except OSError:
            return None
    # -ww: macOS ps truncates to 79 columns when stdout is not a terminal.
    output = _ps(pid, "-E", "-ww", "-o", "command=")
    return None if output is None else os.fsencode(output)


def process_state(pid: int) -> Optional[str]:
    """The ps state letters of *pid* (``Z`` for a zombie), or None if absent.

    For systems without /proc only; callers with /proc read it directly.
    """
    return _ps(pid, "-o", "stat=")


def belongs_to_sandbox(pid: int, sandbox_root: Path) -> bool:
    """True when the process's environment points into *sandbox_root*."""
    environ = process_environment(pid)
    return environ is not None and os.fsencode(str(sandbox_root)) in environ


def stop_pid_file(path: Path, *, sandbox_root: Path, timeout: float = 5.0) -> str:
    """Stop the process recorded in *path* if it is one of the sandbox's own.

    A PID file can outlive its process, and the number can be reused by an
    unrelated program, so nothing is signalled unless the process's
    environment points into *sandbox_root*. Returns what happened.
    """
    try:
        pid = int(path.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return "no pid file"
    return stop_sandbox_pid(pid, sandbox_root=sandbox_root, timeout=timeout)


def stop_sandbox_pid(pid: int, *, sandbox_root: Path, timeout: float = 5.0) -> str:
    """SIGTERM, then SIGKILL, *pid*, but only if it is a sandbox process.

    Never signals this process or its parent, whatever their environment.
    """
    if pid in (os.getpid(), os.getppid()) or pid <= 1:
        return f"skipped pid {pid}: the test process itself"
    if not belongs_to_sandbox(pid, sandbox_root):
        return f"skipped pid {pid}: not running, or not a sandbox process"
    deadline = time.monotonic() + timeout
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.kill(pid, sig)
        except (ProcessLookupError, PermissionError):
            return f"pid {pid} already gone"
        while time.monotonic() < deadline:
            if not belongs_to_sandbox(pid, sandbox_root):
                return f"stopped pid {pid}"
            time.sleep(0.05)
        deadline = time.monotonic() + timeout
    return f"pid {pid} did not stop"
