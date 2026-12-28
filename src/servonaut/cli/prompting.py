"""Helpers for CLI questions, also ones asked while an asyncio event loop is running.

Answers are read through :func:`read_line` or :func:`read_hidden`, so that
Ctrl-C ends a question instead of being held back until the next Enter. The
few commands that call ``input()`` themselves do it inside
:func:`ctrl_c_interrupts`, or ask before any event loop runs.
"""
from __future__ import annotations

import getpass
import signal
import sys
import warnings
from collections.abc import Iterator
from contextlib import contextmanager
from typing import TextIO

#: What a command says for Ctrl-C at a question, where nothing was changed yet.
NOTHING_CHANGED = "Stopped. Nothing was changed."
#: The exit status of a command stopped with Ctrl-C (128 + SIGINT).
EXIT_STOPPED = 130


class StoppedAtQuestion(KeyboardInterrupt):
    """Ctrl-C while a question was waiting for its answer."""


@contextmanager
def ctrl_c_interrupts() -> Iterator[None]:
    """Make Ctrl-C raise KeyboardInterrupt while a prompt waits for input.

    A question asked from inside ``asyncio.run`` would otherwise get
    asyncio's handler, which (from Python 3.11) only cancels the running
    task: ``input()`` keeps waiting, and the next Enter is taken as an
    answer, so a question that defaults to "yes" goes ahead after Ctrl-C.
    Python's default handler raises at the prompt instead. The previous
    handler is restored afterwards.
    """
    try:
        previous = signal.signal(signal.SIGINT, signal.default_int_handler)
    except ValueError:
        # Only the main thread can set a handler. A question asked from another
        # thread is not interrupted until Enter, so questions are asked on the main one.
        yield
        return
    try:
        yield
    finally:
        if previous is not None:
            signal.signal(signal.SIGINT, previous)


@contextmanager
def _question() -> Iterator[None]:
    with ctrl_c_interrupts():
        try:
            yield
        except KeyboardInterrupt:
            raise StoppedAtQuestion from None


def read_line(prompt: str = "", *, stream: TextIO | None = None, limit: int = -1) -> str:
    """Ask *prompt* (on the error stream) and return the typed line with its ending.

    At most *limit* characters are read. Returns ``""`` at the end of input; Ctrl-C raises :class:`StoppedAtQuestion`.
    """
    out = stream or sys.stderr
    with _question():
        if prompt and out is not None:
            print(prompt, end="", file=out, flush=True)
        return sys.stdin.readline(limit) if limit >= 0 else sys.stdin.readline()


def yes_no(action: str) -> str:
    """*action*, as a refusal without a terminal names it, put as a question that defaults to no."""
    return f"{action}{'' if action.endswith('?') else '?'} [y/N] "


def read_hidden(prompt: str, *, stream: TextIO | None = None) -> str:
    """Like :func:`read_line` for a secret: ``getpass``, which does not show what is typed."""
    with _question():
        if sys.stdin is None or sys.stdin.isatty():
            return getpass.getpass(prompt) if stream is None else getpass.getpass(prompt, stream=stream)
        return _read_hidden_or_piped(prompt, stream)


def _read_hidden_or_piped(prompt: str, stream: TextIO | None) -> str:
    """``getpass`` where standard input is not a terminal, without its warning about echo.

    It asks the controlling terminal when there is one. Without one the answer is piped in: nothing is typed,
    so nothing can be echoed.
    """
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            return getpass.getpass(prompt) if stream is None else getpass.getpass(prompt, stream=stream)
        except getpass.GetPassWarning:
            pass
        except EOFError:
            # Only the controlling terminal can end here: somebody pressed Ctrl-D at the question.
            raise StoppedAtQuestion from None
    out = stream or sys.stderr
    print(prompt, end="", file=out, flush=True)
    line = sys.stdin.readline()
    if not line:
        print(file=out)
        raise EOFError
    return line.rstrip("\n")


def stopped(sentence: str = NOTHING_CHANGED) -> int:
    """Say *sentence* on a line of its own and return the exit status of a stopped command."""
    print(f"\n{sentence}", file=sys.stderr)
    return EXIT_STOPPED
