"""Keep standard output for MCP and keep secrets out of standard error."""

from __future__ import annotations

import os
import sys
import threading
import time
import traceback
from types import TracebackType
from typing import BinaryIO

from servonaut_connector._errors import SetupError
from servonaut_connector._scrub import ScrubbingStream, scrubber

# How long the author's threads get to end after the protocol.
_THREADS_END_SECONDS = 1.0

_streams: tuple[BinaryIO, BinaryIO] | None = None


def protect_if_starting() -> None:
    """Protect the streams when Python is starting a connector with ``-m``.

    While ``-m`` imports the package, and before it runs ``__main__``,
    ``sys.argv[0]`` is ``"-m"``. So this happens before the author's code, and
    not when a test or another program imports the connector. It happens only
    for the package itself: a module inside it (``-m package.fake``) is a
    program of the author's own and keeps its input and output.
    """
    if sys.argv[:1] == ["-m"] and _starts_a_package(_module_target(sys.orig_argv)):
        protect()


def _starts_a_package(target: str) -> bool:
    return "." not in target or target.endswith(".__main__")


def _module_target(arguments: list[str]) -> str:
    """The name after ``-m`` in Python's own command line, "" if not found."""
    words = iter(arguments[1:])
    for word in words:
        if not word.startswith("-") or word.startswith("--"):
            continue
        for position, letter in enumerate(word[1:], start=1):
            if letter in "mcXW":  # these take the rest, or the next word
                value = word[position + 1:] or next(words, "")
                if letter == "m":
                    return value
                break
    return ""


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
        sys.unraisablehook = _unraisable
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


def _unraisable(args: "sys.UnraisableHookArgs") -> None:
    """An error Python can't raise: from ``__del__`` or a generator's end."""
    if args.exc_value is not None:
        sys.stderr.write(f"An error was ignored: {describe_error(args.exc_value)}\n")


def threads_left() -> bool:
    """Whether threads that keep Python running are still there after a moment."""
    others = [
        thread for thread in threading.enumerate()
        if thread is not threading.current_thread() and not thread.daemon
    ]
    deadline = time.monotonic() + _THREADS_END_SECONDS
    for thread in others:
        thread.join(max(deadline - time.monotonic(), 0.0))
    return any(thread.is_alive() for thread in others)


def leave(error: BaseException) -> None:
    """End with *error* although a thread of the author's still runs."""
    if threads_left():
        sys.excepthook(type(error), error, error.__traceback__)
        sys.stderr.flush()
        os._exit(1)
