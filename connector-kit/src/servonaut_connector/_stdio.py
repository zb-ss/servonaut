"""Keep standard output for MCP and keep secrets out of standard error."""

from __future__ import annotations

import os
import sys
import threading
import traceback
from types import TracebackType
from typing import BinaryIO

from servonaut_connector._errors import SetupError
from servonaut_connector._scrub import ScrubbingStream, scrubber

_streams: tuple[BinaryIO, BinaryIO] | None = None


def protect_if_starting() -> None:
    """Protect the streams when Python is starting a connector with ``-m``.

    While ``-m`` imports the package, and before it runs ``__main__``,
    ``sys.argv[0]`` is ``"-m"``. So this happens before the author's code, and
    not when a test or another program imports the connector.
    """
    if sys.argv[:1] == ["-m"]:
        protect()


def protect() -> tuple[BinaryIO, BinaryIO]:
    """The protocol's input and output; everything else is moved out of the way."""
    global _streams
    if _streams is None:
        sys.stdout.flush()
        _streams = (_keep(0, "rb"), _keep(1, "wb"))
        # Also for child processes and for code that writes to the numbers.
        os.dup2(2, 1)
        empty = os.open(os.devnull, os.O_RDONLY)
        os.dup2(empty, 0)
        os.close(empty)
        sys.stderr = ScrubbingStream(sys.stderr, scrubber)  # type: ignore[assignment]
        sys.stdout = sys.stderr
        sys.excepthook = _uncaught
        threading.excepthook = _uncaught_in_thread
    return _streams


def _keep(number: int, mode: str) -> BinaryIO:
    copy = os.dup(number)
    if os.name == "nt":  # pragma: no cover - Windows only
        import msvcrt

        msvcrt.setmode(copy, os.O_BINARY)
    return os.fdopen(copy, mode)


def place(trace: TracebackType | None, folder: str = "") -> str:
    """Where an error happened, without its text; ``folder`` is preferred."""
    frames = traceback.extract_tb(trace)
    # The real path: a traceback may name a file through a link or, on Windows,
    # by a short folder name.
    inside = os.path.join(os.path.realpath(folder), "") if folder else ""
    own = [f for f in frames if inside and os.path.realpath(f.filename).startswith(inside)]
    if not (own or frames):
        return "an unknown place"
    frame = (own or frames)[-1]
    return f"{os.path.basename(frame.filename)}, line {frame.lineno}, in {frame.name}"


def describe_error(error: BaseException, folder: str = "") -> str:
    """An error for the log: its type and place. Its text may hold anything."""
    if isinstance(error, SetupError):
        return str(error)
    name = type(error).__name__
    if isinstance(error, ModuleNotFoundError) and error.name:
        name = f"{name} ({error.name!r} is not installed)"
    return f"{name} at {place(error.__traceback__, folder)}"


def _uncaught(kind: type, error: BaseException, trace: object) -> None:
    sys.stderr.write(f"The connector stopped: {describe_error(error)}\n")


def _uncaught_in_thread(args: threading.ExceptHookArgs) -> None:
    if args.exc_value is not None:
        _uncaught(args.exc_type, args.exc_value, args.exc_traceback)
