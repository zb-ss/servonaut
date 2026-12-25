"""What a check is and what it says."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Awaitable, Callable

from servonaut.connectors.suite.bench import Bench

PASSED, FAILED, WARNING, SKIPPED = "passed", "failed", "warning", "skipped"


@dataclass(frozen=True)
class Outcome:
    status: str
    message: str = ""
    fix: str = ""  # only when it differs from the check's own


@dataclass(frozen=True)
class Check:
    """One named check; ``why`` and ``fix`` are printed when it fails."""

    name: str
    catches: str
    why: str
    fix: str
    run: Callable[[Bench], Awaitable[Outcome]]


def passed() -> Outcome:
    return Outcome(PASSED)


def failed(message: str, fix: str = "") -> Outcome:
    return Outcome(FAILED, message, fix)


def warning(message: str) -> Outcome:
    return Outcome(WARNING, message)


def skipped(message: str) -> Outcome:
    return Outcome(SKIPPED, message)
