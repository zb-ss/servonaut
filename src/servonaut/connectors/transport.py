"""The app's own stdio connection to a connector process.

The MCP SDK's stdio client is not used: it adds variables to the environment,
reads without limits and leaves child processes behind. A transport here runs
a connector with exactly the environment it is given, stops it when it breaks
one of the limits, and gives the SDK's ``ClientSession`` a pair of streams.

A broken limit does not raise from the context: the connection closes, so calls
in flight fail, and :attr:`ProcessInfo.failure` says why.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import (
    Any, AsyncContextManager, Callable, List, Mapping, Optional, Protocol, Tuple,
)

from servonaut.connectors.text import outside_text

#: The interpreter options of every connector process: no variables, packages
#: or folders of the user, UTF-8 everywhere, nothing buffered or written.
INTERPRETER_FLAGS: Tuple[str, ...] = ("-I", "-X", "utf8", "-u", "-B")
SUPERVISOR_PATH = Path(__file__).with_name("supervisor.py")


def start_command(python: str, *target: str) -> Tuple[str, ...]:
    """The command that runs *target* (``-m``, module, or a script)."""
    return (python, *INTERPRETER_FLAGS, *target)


def supervisor_command(python: str, supervisor: Path) -> Tuple[str, ...]:
    """The command that runs the supervisor, to which its arguments are added.

    It needs the standard library only, so it also gets ``-S``: the ``.pth``
    files that a connector's packages bring must not run inside it.
    """
    return (python, *INTERPRETER_FLAGS, "-S", str(supervisor))


@dataclass(frozen=True)
class TransportLimits:
    """What a connector may do before it is stopped, and how long stopping takes."""

    max_message_bytes: int = 8_388_608
    max_junk_lines: int = 50
    max_unsolicited_messages_per_minute: int = 600
    stderr_keep_bytes: int = 65_536
    max_stderr_bytes_per_minute: int = 4_194_304
    stderr_tail_lines: int = 20
    stderr_line_max_chars: int = 400
    write_timeout_seconds: float = 5.0
    stop_grace_seconds: float = 2.0
    quit_grace_seconds: float = 0.5
    kill_grace_seconds: float = 2.0
    # How long output already written is still read after the process ended.
    exit_drain_seconds: float = 0.5


class ProcessSpec(Protocol):
    """What to start."""

    @property
    def argv(self) -> Tuple[str, ...]:
        """The connector's command; its first word is its Python interpreter."""

    @property
    def env(self) -> Mapping[str, str]:
        """The whole environment of the connector."""

    @property
    def cwd(self) -> Optional[Path]:
        """The private working folder."""


class TransportLimit(Exception):
    """Why the app stopped a connector."""

    MESSAGES = {
        "message_too_large": "The connector sent a message that is too large.",
        "too_much_junk": "The connector wrote too much that is not an MCP message.",
        "too_many_messages": "The connector sent too many messages nobody asked for.",
        "too_much_stderr": "The connector wrote too much to its error output.",
        "write_timeout": "The connector stopped reading what the app sends.",
        "input_closed": "The connector closed its input.",
    }

    def __init__(self, code: str) -> None:
        super().__init__(self.MESSAGES[code])
        self.code = code


@dataclass
class ProcessInfo:
    """What the transport knows about one connector process."""

    pid: Optional[int] = None
    returncode: Optional[int] = None
    failure: Optional[TransportLimit] = None
    junk_lines: int = 0
    messages: int = 0  # that answer nothing the app asked
    stderr_bytes: int = 0
    stderr: bytearray = field(default_factory=bytearray)
    # Set before leaving the context when the app is quitting.
    quitting: bool = False
    # Called when the connection ends by itself, or a limit ends it. It can
    # also come while the context is being left.
    on_end: Optional[Callable[[], None]] = None
    # Ends the processes from any thread, when the loop can't be asked to;
    # only Windows has a handle that allows it.
    end_now: Optional[Callable[[], None]] = None

    def stderr_tail(self, limits: TransportLimits) -> List[str]:
        """The last lines of the error output, fit to show.

        Secrets are not known here; the caller removes them.
        """
        lines = self.stderr.decode("utf-8", errors="replace").splitlines()
        cleaned = (outside_text(line, limits.stderr_line_max_chars) for line in lines)
        kept = [line for line in cleaned if line]
        return kept[max(len(kept) - limits.stderr_tail_lines, 0):]


def open_transport(
    spec: ProcessSpec, limits: TransportLimits, info: ProcessInfo, *,
    supervisor: Path = SUPERVISOR_PATH,
) -> AsyncContextManager[Tuple[Any, Any]]:
    """Start *spec* and give the ``(read, write)`` streams of an MCP session.

    Raises:
        OSError: The process could not be started.
    """
    if sys.platform == "win32":
        from servonaut.connectors.transport_windows import open_windows

        return open_windows(spec, limits, info)
    from servonaut.connectors.transport_posix import open_posix

    return open_posix(spec, limits, info, supervisor)
