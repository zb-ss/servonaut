"""Time: how long a provider says to wait, and how long one request may take."""

from __future__ import annotations

import email.utils
import math
import threading
import time
from collections.abc import Callable
from datetime import datetime
from typing import TypeVar

T = TypeVar("T")


def within(seconds: float, work: Callable[[], T]) -> T:
    """``work()``, given up with ``TimeoutError`` after ``seconds``.

    A network library limits each read on its own, so a server that sends a
    few bytes at a time holds a request for as long as it likes. ``work`` runs
    in a thread of its own, which is left behind when the time is over.
    """
    if seconds <= 0:
        raise TimeoutError
    done = threading.Event()
    results: list[T] = []
    errors: list[BaseException] = []

    def run() -> None:
        try:
            results.append(work())
        except BaseException as error:  # noqa: B036 - raised again by the caller
            errors.append(error)
        finally:
            done.set()

    threading.Thread(target=run, daemon=True, name="api-request").start()
    if not done.wait(seconds):
        raise TimeoutError
    if errors:
        raise errors[0]
    return results[0]


def wait_seconds(value: str | None, form: str) -> float | None:
    """Seconds from a header that holds seconds, a date or a Unix time.

    ``None`` when it says none: also for a moment that is not in the future.
    """
    if not value:
        return None
    value = value.strip()
    try:
        number = float(value)
    except ValueError:
        moment = _moment(value)
        return None if moment is None else _until(moment)
    if not math.isfinite(number) or number < 0:
        return None
    if form == "seconds":
        return number
    if number > 1e11:  # milliseconds
        number /= 1000
    return _until(number)


def _until(moment: float) -> float | None:
    # A past moment says nothing: a clock that runs fast would ask at once.
    wait = moment - time.time()
    return wait if wait > 0 else None


def _moment(value: str) -> float | None:
    for parse in (email.utils.parsedate_to_datetime, datetime.fromisoformat):
        try:
            return parse(value).timestamp()
        except (TypeError, ValueError, OverflowError):
            continue
    return None
