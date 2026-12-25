"""Run a connector, and end what it started.

Started by the app between itself and a connector (Linux and macOS)::

    <python> -I -X utf8 -u -B -S supervisor.py '<options>' -- <connector command>

``<options>`` is JSON: ``v`` (1), ``lifeline_fd``, ``grace`` in seconds and
``env``, the names of the variables the connector gets.

The processes below the connector are ended when the connector exits, when the
supervisor is told to stop, and when the app is gone for any reason: the app
holds the other end of the lifeline and never writes to it, so end of file
means it has died. On Linux the supervisor is a child subreaper, so a child
that started its own session is still found. macOS has no such thing: a child
that started its own session and outlived its parent is not found there. That
includes a normal stop, where the connector exits as soon as its input closes.

This clears up after accidents. It does not hold a connector that means to stay:
that one runs as the user and can stop or kill this process first.

It runs under the connector's interpreter, so it uses the standard library
only, is started without ``site`` and supports Python 3.10 and later.
"""

from __future__ import annotations

import json
import os
import select
import signal
import subprocess
import sys
import time
from typing import List, NamedTuple, Optional, Sequence, Tuple

_OPTIONS_VERSION = 1
_PR_SET_CHILD_SUBREAPER = 36
# By name: Windows, where this file never runs, has no SIGHUP to read it with.
_STOP_SIGNALS = tuple(
    getattr(signal, name) for name in ("SIGTERM", "SIGINT", "SIGHUP") if hasattr(signal, name)
)
# How long to sleep while waiting for something to happen.
_POLL_SECONDS = 0.02
# How long processes that were sent SIGKILL are waited for.
_KILL_SECONDS = 1.0
_EXIT_USAGE = 2
_EXIT_NOT_STARTED = 127


class Options(NamedTuple):
    lifeline_fd: int
    grace: float
    env_names: Tuple[str, ...]


class Process(NamedTuple):
    pid: int
    ppid: int
    pgid: int


def parse_arguments(arguments: Sequence[str]) -> Tuple[Options, List[str]]:
    """The options and the connector's command.

    Raises:
        ValueError: The arguments are not those described above.
    """
    if len(arguments) < 3 or arguments[1] != "--":
        raise ValueError("expected '<options>' -- <command>")
    data = json.loads(arguments[0])
    if not isinstance(data, dict) or data.get("v") != _OPTIONS_VERSION:
        raise ValueError("unknown options version")
    try:
        options = Options(
            int(data["lifeline_fd"]), float(data["grace"]), tuple(data["env"]),
        )
    except (KeyError, TypeError) as exc:
        raise ValueError("incomplete options") from exc
    return options, list(arguments[2:])


def parse_stat(pid: int, data: bytes) -> Process:
    """One ``/proc/<pid>/stat``; the name in it may hold spaces and brackets."""
    fields = data.rsplit(b")", 1)[1].split()
    return Process(pid, int(fields[1]), int(fields[2]))


def parse_ps(output: str) -> List[Process]:
    """The output of ``ps -axo pid=,ppid=,pgid=``."""
    rows = (line.split() for line in output.splitlines())
    return [Process(*map(int, row)) for row in rows if len(row) == 3]


def _list_proc(root: str = "/proc") -> List[Process]:
    found = []
    for name in os.listdir(root):
        if not name.isdigit():
            continue
        try:
            with open(os.path.join(root, name, "stat"), "rb") as handle:
                found.append(parse_stat(int(name), handle.read()))
        except OSError:
            continue  # it ended while the folder was read
    return found


def _list_ps() -> List[Process]:
    command = ["/bin/ps", "-axo", "pid=,ppid=,pgid="]
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as ps:
        output = ps.communicate()[0]
    # ps lists itself, as a child of ours that is already gone.
    return [row for row in parse_ps(output) if row.pid != ps.pid]


def list_processes() -> List[Process]:
    return _list_proc() if sys.platform == "linux" else _list_ps()


def select_victims(processes: Sequence[Process], me: int, leads_group: bool) -> List[int]:
    """What is below *me*, and what is in its group when it leads one."""
    children: dict = {}
    for process in processes:
        children.setdefault(process.ppid, []).append(process.pid)
    found, waiting = set(), [me]
    while waiting:
        new = [pid for pid in children.get(waiting.pop(), []) if pid not in found]
        found.update(new)
        waiting.extend(new)
    if leads_group:
        found.update(process.pid for process in processes if process.pgid == me)
    found.discard(me)
    return sorted(found)


def _become_subreaper() -> None:
    """Have orphaned descendants handed to this process instead of to init."""
    if sys.platform != "linux":
        return
    try:
        import ctypes

        failed = ctypes.CDLL(None).prctl(_PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0
    except (ImportError, OSError, AttributeError):
        failed = True
    if failed:
        sys.stderr.write("Detached child processes of this connector can't be tracked.\n")


def _watch_signals() -> int:
    """A file handle that gets one byte, the signal's number, per signal."""
    read_end, write_end = os.pipe()
    os.set_blocking(write_end, False)
    signal.set_wakeup_fd(write_end)
    for number in (*_STOP_SIGNALS, signal.SIGCHLD):
        signal.signal(number, lambda *_: None)
    return read_end


def _signal_all(pids: Sequence[int], number: int) -> None:
    for pid in pids:
        try:
            os.kill(pid, number)
        except (ProcessLookupError, PermissionError):
            continue


class Supervisor:
    def __init__(self, options: Options, command: Sequence[str]) -> None:
        self._options = options
        self._command = list(command)
        self._child: Optional[subprocess.Popen] = None
        # The connector's exit code, negative for a signal; None while it runs.
        self._status: Optional[int] = None

    def run(self) -> int:
        """Run the connector to its end and give the exit code to pass on."""
        # The connector must not hold the lifeline open.
        os.set_inheritable(self._options.lifeline_fd, False)
        _become_subreaper()
        signals = _watch_signals()
        if not self._start():
            return _EXIT_NOT_STARTED
        self._wait_for_end(signals)
        self._end_all()
        if self._status is None:
            return 1
        return self._status if self._status >= 0 else 128 - self._status

    def _start(self) -> bool:
        environment = {
            name: os.environ[name] for name in self._options.env_names if name in os.environ
        }
        try:
            self._child = subprocess.Popen(self._command, env=environment)
        except OSError as exc:
            sys.stderr.write(f"The connector could not be started: {exc.strerror}\n")
            return False
        # The pipes are the connector's alone, so the app sees when it closes them.
        null = os.open(os.devnull, os.O_RDWR)
        os.dup2(null, 0)
        os.dup2(null, 1)
        os.close(null)
        return True

    def _wait_for_end(self, signals: int) -> None:
        """Return when the connector exited, or a stop or the app's end came."""
        poller = select.poll()
        poller.register(self._options.lifeline_fd, select.POLLIN)
        poller.register(signals, select.POLLIN)
        while True:
            self._reap()
            if self._status is not None:
                return
            # No time limit: a child's end arrives as SIGCHLD on ``signals``.
            for handle, _ in poller.poll():
                data = os.read(handle, 512)
                if handle != signals and not data:
                    return
                if handle == signals and set(data) & set(_STOP_SIGNALS):
                    return

    def _reap(self) -> None:
        """Collect every child that ended, adopted ones too."""
        assert self._child is not None
        while True:
            try:
                pid, status = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                return
            if pid == 0:
                return
            if pid == self._child.pid:
                self._status = os.waitstatus_to_exitcode(status)
                self._child.returncode = self._status

    def _victims(self) -> List[int]:
        self._reap()
        leads_group = os.getpgrp() == os.getpid()
        try:
            return select_victims(list_processes(), os.getpid(), leads_group)
        except (OSError, ValueError):
            sys.stderr.write("The connector's processes could not be listed.\n")
            if leads_group:
                os.killpg(0, signal.SIGKILL)  # ends this process as well
            return []

    def _end_all(self) -> None:
        """Ask every process to end, then make the rest end."""
        remaining = self._victims()
        _signal_all(remaining, signal.SIGTERM)
        deadline = time.monotonic() + self._options.grace
        while remaining and time.monotonic() < deadline:
            time.sleep(_POLL_SECONDS)
            remaining = self._victims()
        deadline = time.monotonic() + _KILL_SECONDS
        while remaining and time.monotonic() < deadline:
            _signal_all(remaining, signal.SIGKILL)
            time.sleep(_POLL_SECONDS)
            remaining = self._victims()


def main(arguments: Sequence[str]) -> int:
    try:
        options, command = parse_arguments(arguments)
    except ValueError as exc:
        sys.stderr.write(f"The connector supervisor got wrong arguments: {exc}\n")
        return _EXIT_USAGE
    return Supervisor(options, command).run()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
