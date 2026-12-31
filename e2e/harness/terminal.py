"""Run a full-screen program in a pseudo-terminal and read what it draws.

The in-process ``tui`` fixture drives the app from the checkout. An installed
console script runs in its own interpreter, so :func:`run_in_terminal` gives
it a real terminal instead: it starts the program on a pty of a fixed size,
collects the output, waits until the plain text (escape sequences removed)
satisfies a condition, then types keys (by default Ctrl+Q, quit) and waits for
the program to exit.
"""

from __future__ import annotations

import codecs
import fcntl
import os
import re
import select
import signal
import struct
import subprocess
import termios
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Mapping, Sequence

from e2e.harness.processes import check_child_switch

QUIT_KEYS = b"\x11"  # Ctrl+Q
DEFAULT_SIZE = (160, 50)
_ESCAPES = re.compile(
    rb"\x1b\[[0-?]*[ -/]*[@-~]"  # CSI
    rb"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"  # OSC
    rb"|\x1b[P^_][^\x1b]*\x1b\\"  # DCS, PM, APC
    rb"|\x1b[()][0-9A-Za-z]"  # charset selection
    rb"|\x1b[@-Z\\-_=>]"  # other two-byte sequences
)


class TerminalTimeout(RuntimeError):
    """The program never drew what the journey waited for, or never exited.

    Not an ``AssertionError``: a hung program is never the failure an
    expected-failure journey documents.
    """


@dataclass(frozen=True)
class TerminalRun:
    """What a program drew and how it ended."""

    argv: list[str]
    pid: int
    returncode: int
    text: str  # everything it wrote, as plain text


class _PlainText:
    """A program's output as plain text, built up as it arrives.

    Escape sequences are removed chunk by chunk; one cut off at the end of a
    read waits for the rest, and so does a multi-byte character.
    """

    def __init__(self) -> None:
        self.text = ""
        self._pending = b""
        self._decoder = codecs.getincrementaldecoder("utf-8")("replace")

    def feed(self, chunk: bytes) -> None:
        data = self._pending + chunk
        cut = data.rfind(b"\x1b")
        if cut != -1 and not _ESCAPES.match(data, cut):
            data, self._pending = data[:cut], data[cut:]
        else:
            self._pending = b""
        self.text += self._decoder.decode(_ESCAPES.sub(b"", data))


def run_in_terminal(
    argv: Sequence[str],
    *,
    env: Mapping[str, str],
    cwd: Path,
    until: Callable[[str], bool],
    description: str,
    keys: bytes = QUIT_KEYS,
    size: tuple[int, int] = DEFAULT_SIZE,
    timeout: float = 45.0,
) -> TerminalRun:
    """Run *argv* on a pty until *until(text)* holds, type *keys*, wait for exit."""
    process, master = _start_on_pty(argv, env=env, cwd=cwd, size=size)
    screen = _PlainText()
    try:
        if not _read_until(master, screen, until, time.monotonic() + timeout, description):
            raise TerminalTimeout(
                f"{description}: the program exited first; last output:\n{screen.text[-2000:]}"
            )
        os.write(master, keys)
        _read_until(master, screen, lambda _text: False, time.monotonic() + timeout, description)
        returncode = process.wait(timeout=timeout)
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=10)
        os.close(master)
    return TerminalRun(list(argv), process.pid, returncode, screen.text)


def _start_on_pty(
    argv: Sequence[str], *, env: Mapping[str, str], cwd: Path, size: tuple[int, int],
) -> tuple[subprocess.Popen, int]:
    check_child_switch(argv)
    master, slave = os.openpty()
    columns, rows = size
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", rows, columns, 0, 0))
    def claim_controlling_terminal() -> None:
        """Make ``/dev/tty`` refer to the pty used for interactive prompts."""
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)
        # As in a real terminal: a test run started in the background ignores
        # Ctrl+C, and its programs would inherit that.
        signal.signal(signal.SIGINT, signal.SIG_DFL)

    try:
        process = subprocess.Popen(
            list(argv),
            stdin=slave,
            stdout=slave,
            stderr=slave,
            env=dict(env),
            cwd=str(cwd),
            start_new_session=True,
            preexec_fn=claim_controlling_terminal,
            close_fds=True,
        )
    except OSError:
        os.close(master)
        raise
    finally:
        os.close(slave)
    return process, master


def _read_until(
    master: int, screen: _PlainText, done: Callable[[str], bool], deadline: float, what: str
) -> bool:
    """Read into *screen* until *done* holds (True) or the program closes the terminal."""
    while not done(screen.text):
        if time.monotonic() > deadline:
            raise TerminalTimeout(f"{what}: timed out; last output:\n{screen.text[-2000:]}")
        ready, _, _ = select.select([master], [], [], 0.2)
        if not ready:
            continue
        try:
            chunk = os.read(master, 65536)
        except OSError:  # EIO: the slave side is closed
            chunk = b""
        if not chunk:
            return False
        screen.feed(chunk)
    return True


class Conversation:
    """A program on a pty that asks several questions: read, answer, read on.

    ``text`` is everything it drew so far, as plain text. Use it as a context
    manager: what still runs at the end is killed.
    """

    def __init__(
        self, argv: Sequence[str], *, env: Mapping[str, str], cwd: Path,
        size: tuple[int, int] = DEFAULT_SIZE, timeout: float = 45.0,
    ) -> None:
        self._process, self._master = _start_on_pty(argv, env=env, cwd=cwd, size=size)
        self._screen = _PlainText()
        self._timeout = timeout
        self._seen = 0

    def __enter__(self) -> "Conversation":
        return self

    def __exit__(self, *exc_info: object) -> None:
        if self._process.poll() is None:
            os.killpg(self._process.pid, signal.SIGKILL)
            self._process.wait(timeout=10)
        os.close(self._master)

    @property
    def pid(self) -> int:
        return self._process.pid

    @property
    def text(self) -> str:
        return self._screen.text.replace("\r", "")

    def expect(self, wanted: str) -> None:
        """Wait for *wanted* in what has not been waited for yet."""
        def found(_text: str) -> bool:
            return wanted in self.text[self._seen:]

        if not self.read_until(found, f"waiting for {wanted!r}"):
            raise TerminalTimeout(f"the program ended before {wanted!r}:\n{self.text[-2000:]}")
        self._seen = self.text.index(wanted, self._seen) + len(wanted)

    def read_until(self, done: Callable[[str], bool], what: str) -> bool:
        """True once *done* holds; False when the program closed the terminal first."""
        deadline = time.monotonic() + self._timeout
        return _read_until(self._master, self._screen, done, deadline, what)

    def send(self, line: str) -> None:
        os.write(self._master, f"{line}\n".encode())

    def press(self, keys: bytes) -> None:
        os.write(self._master, keys)

    def kill(self) -> None:
        """End the program at once, as a crash would."""
        self._process.kill()
        self._process.wait(timeout=10)

    def finish(self) -> int:
        """Read what is left and return the exit code."""
        self.read_until(lambda _text: False, "waiting for the end")
        return self._process.wait(timeout=self._timeout)


# The number of the ``read`` system call, by machine (``/proc/<pid>/syscall``).
_READ_SYSCALL = {"x86_64": "0", "aarch64": "63"}


def _is_input(pid: int, descriptor: int) -> bool:
    if descriptor == 0:
        return True
    try:
        return os.readlink(f"/proc/{pid}/fd/{descriptor}") == "/dev/tty"
    except OSError:
        return False


def _wait_reading_terminal(pid: int, deadline: float, what: str) -> None:
    """Wait until *pid* is blocked reading its standard input or its terminal (``getpass`` opens it).

    A key the terminal turns into a signal (Ctrl+C) is lost when it arrives
    after a prompt is printed but before the program starts to read: Python
    notes the signal, then blocks in ``read`` until the next keystroke. A
    person never types that fast; a journey does, so it presses such a key
    only once the program waits. Returns at once where this cannot be seen
    (no ``/proc``, another machine type, not allowed to look).
    """
    number = _READ_SYSCALL.get(os.uname().machine)
    path = Path(f"/proc/{pid}/syscall")
    if number is None or not path.exists():
        return
    while True:
        try:
            fields = path.read_text(encoding="ascii").split()
        except OSError:
            return
        # "<number> <first argument, the descriptor> ...", or "running".
        if fields[:1] == [number] and len(fields) > 1 and _is_input(pid, int(fields[1], 16)):
            return
        if time.monotonic() > deadline:
            raise TerminalTimeout(f"{what}: the program never waited for input ({fields[:2]})")
        time.sleep(0.02)
