"""One streaming SSH subprocess with a reader thread, for Console tabs.

The controller owns the process, a daemon reader thread and a bounded line
buffer. The UI polls ``drain()`` from a timer (every ``FLUSH_INTERVAL``
seconds, at most ``MAX_LINES_PER_FLUSH`` lines) and calls ``stop()`` when the
tab closes or the screen unmounts. No Textual imports: it is plain threading.

Every line (stdout, stderr and ssh's own messages) is passed through the
optional ``scrub`` callable on the reader thread, before it is stored, so
unscrubbed text is never held (the demo-mode guarantee).
"""

from __future__ import annotations

import collections
import logging
import subprocess
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Deque, List, Optional

from servonaut.utils.ssh_utils import (
    SshLog,
    background_process_kwargs,
    track_background_process,
    with_diagnostics,
)

logger = logging.getLogger(__name__)

# UI timer interval and per-tick line cap for callers of drain().
FLUSH_INTERVAL = 0.10
MAX_LINES_PER_FLUSH = 10

# Default bound on lines buffered while the UI is paused or slow.
DEFAULT_MAX_BUFFERED_LINES = 10000

# Default grace period between terminate and kill.
DEFAULT_STOP_TIMEOUT = 3.0

_STDERR_KEEP_LINES = 200


@dataclass
class StreamBatch:
    """Lines returned by one ``drain()`` call."""

    lines: List[str] = field(default_factory=list)
    ended: bool = False
    # stderr lines, in arrival order; ``lines`` stays stdout only.
    errors: List[str] = field(default_factory=list)


class StreamController:
    """Run *argv* and stream its stdout lines to a polling UI."""

    def __init__(
        self,
        argv: List[str],
        *,
        scrub: Optional[Callable[[str], str]] = None,
        spawn: Optional[Callable[..., subprocess.Popen]] = None,
        max_buffered_lines: int = DEFAULT_MAX_BUFFERED_LINES,
    ) -> None:
        self._argv = list(argv)
        self._scrub = scrub
        self._spawn = spawn or subprocess.Popen
        self._max_buffered = max(1, int(max_buffered_lines))

        self._lock = threading.Lock()
        self._buffer: Deque[str] = collections.deque()
        self._error_buffer: Deque[str] = collections.deque(maxlen=self._max_buffered)
        self._dropped = 0
        self._eof = False
        self._paused = False

        self._process: Optional[subprocess.Popen] = None
        self._reader: Optional[threading.Thread] = None
        self._stderr_thread: Optional[threading.Thread] = None
        self._ssh_log: Optional[SshLog] = None
        self._stderr_lines: Deque[str] = collections.deque(maxlen=_STDERR_KEEP_LINES)
        self._diagnostics = ""

        self._started = False
        self._stop_requested = False
        self._stopped = False
        self._returncode: Optional[int] = None
        self._started_at: Optional[float] = None
        self._ended_at: Optional[float] = None

    # ------------------------------------------------------------------
    # State
    # ------------------------------------------------------------------

    @property
    def paused(self) -> bool:
        return self._paused

    @property
    def running(self) -> bool:
        """True from start() until the stream ended or was stopped."""
        return self._started and not self._eof and not self._stopped

    @property
    def returncode(self) -> Optional[int]:
        """Exit code once the stream ended on its own; None otherwise."""
        return self._returncode

    @property
    def started_at(self) -> Optional[float]:
        return self._started_at

    @property
    def duration(self) -> Optional[float]:
        """Seconds since start; frozen once the stream ended or was stopped."""
        if self._started_at is None:
            return None
        end = self._ended_at if self._ended_at is not None else time.monotonic()
        return end - self._started_at

    @property
    def stopped_by_user(self) -> bool:
        return self._stop_requested

    @property
    def dropped(self) -> int:
        """Lines discarded (oldest first) because the buffer bound was hit."""
        return self._dropped

    @property
    def diagnostics(self) -> str:
        """ssh's own messages (its private log), scrubbed; empty before the end."""
        return self._diagnostics

    @property
    def stderr_text(self) -> str:
        """The command's stderr preceded by ssh's own messages (scrubbed)."""
        return with_diagnostics(self._diagnostics, "\n".join(self._stderr_lines))

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def start(self) -> None:
        """Spawn the process and the reader thread. A second call is a no-op."""
        with self._lock:
            if self._started or self._stop_requested:
                return
            self._started = True
        self._started_at = time.monotonic()
        try:
            # ssh writes its own messages to a private log (see SshLog).
            self._ssh_log = SshLog()
            process = self._spawn(
                self._ssh_log.command(self._argv),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=subprocess.DEVNULL,
                env=self._ssh_log.environment(),
                # No terminal: ssh cannot prompt over the TUI.
                **background_process_kwargs(),
            )
        except (OSError, ValueError) as exc:
            logger.error("Failed to start stream process: %s", exc)
            message = self._scrubbed(f"Error starting stream: {exc}")
            self._stderr_lines.append(message)
            # Through the error buffer too: a tab that streams stderr live
            # shows it on the next drain instead of a bare "stopped".
            with self._lock:
                self._error_buffer.append(message)
            self._finish(None)
            return
        track_background_process(process)
        self._process = process
        self._stderr_thread = threading.Thread(
            target=self._stderr_loop, args=(process,), daemon=True,
        )
        self._reader = threading.Thread(
            target=self._reader_loop, args=(process,), daemon=True,
        )
        self._stderr_thread.start()
        self._reader.start()

    def stop(self, timeout: float = DEFAULT_STOP_TIMEOUT) -> None:
        """Terminate, then kill, close the pipes and join the reader. Never raises."""
        try:
            self._stop(timeout)
        except Exception:  # noqa: BLE001 - stop must never raise
            logger.debug("stream stop failed", exc_info=True)

    def _stop(self, timeout: float) -> None:
        with self._lock:
            already = self._stopped
            self._stop_requested = True
            self._stopped = True
            self._returncode = None
            if self._ended_at is None:
                self._ended_at = time.monotonic()
            self._paused = False
        if already:
            return
        process = self._process
        if process is not None:
            if process.poll() is None:
                try:
                    process.terminate()
                except OSError:
                    pass
                try:
                    process.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    try:
                        process.kill()
                    except OSError:
                        pass
                    try:
                        process.wait(timeout=timeout)
                    except subprocess.TimeoutExpired:
                        logger.warning("stream process did not exit after kill")
            for thread in (self._reader, self._stderr_thread):
                if thread is not None and thread is not threading.current_thread():
                    thread.join(timeout=timeout)
            for pipe in (process.stdout, process.stderr, process.stdin):
                if pipe is not None:
                    try:
                        pipe.close()
                    except (OSError, ValueError):
                        pass
        if self._ssh_log is not None:
            self._ssh_log.close()
            self._ssh_log = None
        with self._lock:
            self._buffer.clear()
            self._error_buffer.clear()
            self._eof = True

    # ------------------------------------------------------------------
    # Consumer API
    # ------------------------------------------------------------------

    def pause(self) -> None:
        """Hold lines back; the reader keeps buffering up to the bound."""
        self._paused = True

    def resume(self) -> None:
        self._paused = False

    def drain(self, max_lines: int = MAX_LINES_PER_FLUSH) -> StreamBatch:
        """Non-blocking: up to *max_lines* queued lines, ended once EOF drained."""
        with self._lock:
            if self._paused:
                return StreamBatch([], False)
            lines: List[str] = []
            while self._buffer and len(lines) < max(0, max_lines):
                lines.append(self._buffer.popleft())
            errors: List[str] = []
            while self._error_buffer and len(lines) + len(errors) < max(0, max_lines):
                errors.append(self._error_buffer.popleft())
            ended = self._eof and not self._buffer and not self._error_buffer
        return StreamBatch(lines, ended, errors)

    # ------------------------------------------------------------------
    # Threads
    # ------------------------------------------------------------------

    def _scrubbed(self, text: str) -> str:
        if self._scrub is None:
            return text
        try:
            return self._scrub(text)
        except Exception:  # noqa: BLE001 - never keep unscrubbed text
            return ""

    def _push(self, text: str) -> None:
        text = self._scrubbed(text)
        with self._lock:
            if self._stopped:
                return
            self._buffer.append(text)
            while len(self._buffer) > self._max_buffered:
                self._buffer.popleft()
                self._dropped += 1

    def _reader_loop(self, process: subprocess.Popen) -> None:
        try:
            stdout = process.stdout
            if stdout is not None:
                for raw_line in iter(stdout.readline, b""):
                    if self._stop_requested:
                        break
                    self._push(raw_line.decode("utf-8", errors="replace").rstrip("\r\n"))
        except (OSError, ValueError) as exc:
            if not self._stop_requested:
                logger.error("Reader thread error: %s", exc)
        finally:
            code: Optional[int] = None
            if not self._stop_requested:
                stderr_thread = self._stderr_thread
                if stderr_thread is not None:
                    stderr_thread.join(timeout=5)
                try:
                    code = process.wait()
                except (OSError, ValueError):
                    code = None
                ssh_log = self._ssh_log
                if ssh_log is not None:
                    self._diagnostics = self._scrubbed(ssh_log.read().strip())
            self._finish(code)

    def _stderr_loop(self, process: subprocess.Popen) -> None:
        stderr = process.stderr
        if stderr is None:
            return
        try:
            for raw_line in iter(stderr.readline, b""):
                text = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                if text.strip():
                    scrubbed = self._scrubbed(text)
                    self._stderr_lines.append(scrubbed)
                    with self._lock:
                        if not self._stopped:
                            self._error_buffer.append(scrubbed)
        except (OSError, ValueError):
            pass

    def _finish(self, code: Optional[int]) -> None:
        with self._lock:
            if self._ended_at is None:
                self._ended_at = time.monotonic()
            if not self._stop_requested:
                self._returncode = code
            self._eof = True
