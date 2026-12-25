"""Run the commands of an install: the one place that starts processes.

Every command gets exactly the environment it is given, its own process group
(a Job Object on Windows), a time limit, a limit for doing nothing, a limit
for all commands together and a cancel flag. Whatever way it ends, everything
it started is killed. On Linux and macOS a small watcher does the same when
the app itself dies; on Windows the system does it with the job.
"""

from __future__ import annotations

import contextlib
import logging
import os
import select
import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Callable, Mapping, Optional, Sequence, Set, Tuple

from servonaut.connectors.download import Cancelled
from servonaut.connectors.errors import scrubbed_lines
from servonaut.connectors.install.tools import StepFailed
from servonaut.utils.credential_scrub import proxy_credentials, scrub_credentials
from servonaut.utils.process_cleanup import register_process_cleanup

logger = logging.getLogger(__name__)

FAILED = "failed"
TIMEOUT = "timeout"
STALLED = "stalled"
NOT_STARTED = "not_started"

_OUTPUT_TAIL_BYTES = 65_536
_READ_BYTES = 65_536
_POLL_SECONDS = 0.05
_REAP_SECONDS = 10.0
# Fires when its input closes, which the system does when the app is gone.
_WATCHER = 'read -r _; kill -s KILL -- "-$1" 2>/dev/null'


class StepError(StepFailed):
    """A command that did not end well.

    Attributes:
        kind: ``failed``, ``timeout``, ``stalled`` or ``not_started``.
        output: The end of what it wrote, cleaned and without credentials.
    """

    def __init__(self, kind: str, message: str, output: str = "") -> None:
        super().__init__(message)
        self.kind = kind
        self.ran = kind == FAILED
        self.output = output


@dataclass(frozen=True)
class StepLimits:
    command_seconds: float
    stall_seconds: float
    total_seconds: float  # of all commands of one runner, from its start


class _Tail:
    """The end of one pipe, read on a thread so that the command never blocks."""

    def __init__(self, stream: IO[bytes]) -> None:
        self._data = bytearray()
        self.last_output = time.monotonic()
        self._stream = stream
        self._thread = threading.Thread(target=self._read, daemon=True)
        self._thread.start()

    def _read(self) -> None:
        with contextlib.suppress(OSError, ValueError):
            while chunk := self._stream.read(_READ_BYTES):
                self._data += chunk
                del self._data[:-_OUTPUT_TAIL_BYTES]
                self.last_output = time.monotonic()

    def finish(self) -> str:
        self._thread.join(_REAP_SECONDS)
        if not self._thread.is_alive():  # else something escaped and holds it
            self._stream.close()
        return bytes(self._data).decode("utf-8", errors="replace")


class _Tree:
    """One command and everything it starts."""

    def __init__(self, command: Sequence[str], env: Mapping[str, str], cwd: Path) -> None:
        self._job = None
        self._watcher: Optional[subprocess.Popen] = None
        self._reaped = False
        self._queue = None  # macOS: tells of the end without collecting
        self._guard = threading.Lock()
        options = {
            "env": dict(env), "cwd": str(cwd), "stdin": subprocess.DEVNULL,
            "stdout": subprocess.PIPE, "stderr": subprocess.PIPE, "bufsize": 0,
        }
        if sys.platform == "win32":
            self._start_in_job(command, options)
        else:
            self.process = subprocess.Popen(command, start_new_session=True, **options)
            try:
                if not hasattr(os, "waitid"):
                    self._watch_exit()
                self._watcher = subprocess.Popen(
                    ["/bin/sh", "-c", _WATCHER, "sh", str(self.process.pid)],
                    stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL, start_new_session=True, env={},
                )
            except BaseException:
                self.end()
                raise

    def _start_in_job(self, command: Sequence[str], options: dict) -> None:
        # Suspended, into the job, then resumed, as a connector is started.
        from servonaut.connectors import transport_windows as windows

        self._job = windows.new_job()
        try:
            self.process = subprocess.Popen(
                command, creationflags=windows.CREATE_SUSPENDED
                | windows.CREATE_NEW_PROCESS_GROUP | windows.CREATE_NO_WINDOW, **options,
            )
            self._job.adopt(self.process.pid)
        except BaseException:
            if hasattr(self, "process"):
                self.process.kill()
            self._job.close()
            raise

    def _watch_exit(self) -> None:
        self._queue = select.kqueue()
        event = select.kevent(
            self.process.pid, select.KQ_FILTER_PROC, select.KQ_EV_ADD, select.KQ_NOTE_EXIT,
        )
        try:
            self._queue.control([event], 0)
        except ProcessLookupError:  # it has ended already
            self._queue.close()
            self._queue = None
            self.ended = lambda: True

    def ended(self) -> bool:
        """Whether the command is over, without collecting it.

        Uncollected, its number stays its own, so the group can still be
        killed by it.
        """
        if sys.platform == "win32":
            return self.process.poll() is not None
        if self._queue is not None:
            if not self._queue.control(None, 1, 0):
                return False
            self.ended = lambda: True  # the queue says it once
            return True
        options = os.WEXITED | os.WNOWAIT | os.WNOHANG
        return os.waitid(os.P_PID, self.process.pid, options) is not None

    def kill(self) -> None:
        with self._guard:
            if self._reaped:
                return  # its number may belong to another program by now
            if self._job is not None:
                self._job.terminate()
            elif sys.platform != "win32":
                with contextlib.suppress(ProcessLookupError, PermissionError):
                    os.killpg(self.process.pid, signal.SIGKILL)

    def end(self) -> None:
        """Kill what is left, collect the command and drop what held it."""
        self.kill()
        if self._watcher is not None:
            self._watcher.kill()  # before its input closes, which would fire it
            self._watcher.wait(_REAP_SECONDS)
            self._watcher.stdin.close()
        with self._guard:
            self._reaped = True  # from here on the number is not ours
        with contextlib.suppress(subprocess.TimeoutExpired):
            self.process.wait(_REAP_SECONDS)
        if self._queue is not None:
            self._queue.close()
        if self._job is not None:
            self._job.close()


_running: Set[_Tree] = set()
_running_guard = threading.Lock()


def kill_running_commands() -> None:
    """End every command still running; registered for the app's exit."""
    with _running_guard:
        trees = tuple(_running)
    for tree in trees:
        tree.kill()


def _fingerprint(folders: Sequence[Path]) -> Tuple[int, int]:
    """Entries and bytes below *folders*: a quiet download makes files grow."""
    entries = size = 0
    pending = [str(folder) for folder in folders]
    while pending:
        try:
            with os.scandir(pending.pop()) as found:
                for entry in found:
                    entries += 1
                    with contextlib.suppress(OSError):
                        if entry.is_dir(follow_symlinks=False):
                            pending.append(entry.path)
                        else:
                            size += entry.stat(follow_symlinks=False).st_size
        except OSError:
            continue
    return entries, size


class _Stall:
    """Nothing written and no file changed for the whole window."""

    def __init__(self, window: float, watch: Sequence[Path]) -> None:
        self._window, self._watch = window, watch
        self._since = time.monotonic()
        self._seen = _fingerprint(watch)

    def reached(self, now: float, last_output: float) -> bool:
        self._since = max(self._since, last_output)
        if now - self._since < self._window:
            return False
        seen = _fingerprint(self._watch)
        if seen == self._seen:
            return True
        self._seen, self._since = seen, now
        return False


class StepRunner:
    """Runs one command after the other; see :class:`~.tools.Run`."""

    def __init__(
        self, *, cwd: Path, env: Mapping[str, str], limits: StepLimits,
        cancel: Optional[threading.Event] = None, watch: Sequence[Path] = (),
    ) -> None:
        register_process_cleanup(kill_running_commands)
        self._cwd, self._env = cwd, dict(env)
        self._limits, self._cancel, self._watch = limits, cancel, tuple(watch)
        self._deadline = time.monotonic() + limits.total_seconds

    def check_cancelled(self) -> None:
        if self._cancel is not None and self._cancel.is_set():
            raise Cancelled("Cancelled.")

    def __call__(self, command: Sequence[str], env: Mapping[str, str]) -> str:
        """Run *command* with *env* added to the runner's; its standard output.

        Raises:
            StepError: It did not start, or did not end with status 0 in time.
            Cancelled: The cancel flag was set.
        """
        self.check_cancelled()
        full = {**self._env, **env}
        name = Path(command[0]).name
        try:
            tree = _Tree(command, full, self._cwd)
        except OSError as exc:
            raise StepError(NOT_STARTED, f"{name} could not be started: {exc}") from exc
        with _running_guard:
            _running.add(tree)
        stopped: Optional[StepError] = None
        try:
            out, err = _Tail(tree.process.stdout), _Tail(tree.process.stderr)
            try:
                stopped = self._wait(name, tree, lambda: max(out.last_output, err.last_output))
            finally:
                tree.end()
                texts = out.finish(), err.finish()
        finally:
            tree.end()
            with _running_guard:
                _running.discard(tree)
        return self._result(name, tree.process.returncode, stopped, texts, full)

    def _wait(
        self, name: str, tree: _Tree, last_output: Callable[[], float],
    ) -> Optional[StepError]:
        """Until the command ends; why it has to be stopped, if it has to."""
        command_end = time.monotonic() + self._limits.command_seconds
        stall = _Stall(self._limits.stall_seconds, self._watch)
        while not tree.ended():
            self.check_cancelled()
            now = time.monotonic()
            if now >= min(command_end, self._deadline):
                return StepError(TIMEOUT, f"{name} did not finish in time.")
            if stall.reached(now, last_output()):
                return StepError(STALLED, f"{name} stopped making progress.")
            time.sleep(_POLL_SECONDS)
        return None

    def _result(
        self, name: str, returncode: Optional[int], stopped: Optional[StepError],
        texts: Tuple[str, str], env: Mapping[str, str],
    ) -> str:
        self.check_cancelled()  # a kill at exit looks like a failure
        if stopped is None and returncode == 0:
            return texts[0]
        secrets = proxy_credentials(env)
        output = scrubbed_lines(scrub_credentials("\n".join(texts), secrets), secrets)
        logger.warning("%s failed:\n%s", name, output)
        if stopped is not None:
            stopped.output = output
            raise stopped
        failed = StepError(FAILED, f"{name} ended with status {returncode}.", output)
        # Ended by a signal: it did not get to say anything about what was asked.
        failed.ran = returncode is not None and returncode >= 0
        raise failed
