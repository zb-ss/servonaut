"""What a check is and what it says."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Dict, List, Optional

from servonaut.connectors.errors import NoAnswer, NoAnswerInTime
from servonaut.connectors.session import ConnectorSession
from servonaut.connectors.suite.bench import Bench, Listed, Skip, Visit
from servonaut.providers.contract import ProviderError

PASSED, FAILED, WARNING, SKIPPED = "passed", "failed", "warning", "skipped"
#: Where a check runs: against the stand-in, with a real account, in ``connector run``.
FAKE, LIVE, RUN = "F", "L", "R"
_FINDINGS_KEPT = 5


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
    modes: str = FAKE


def passed(note: str = "") -> Outcome:
    """*note* says what a pass did not cover; it is printed under the line."""
    return Outcome(PASSED, note)


def failed(message: str, fix: str = "") -> Outcome:
    return Outcome(FAILED, message, fix)


def found(messages: List[str], fix: str = "") -> Outcome:
    """Failed with each of *messages*; passed when there is none."""
    if not messages:
        return passed()
    return Outcome(FAILED, "\n".join(messages[:_FINDINGS_KEPT]), fix)


async def visited(bench: Bench) -> Visit:
    """The first visit of a connector that started."""
    visit = await bench.visit()
    if not visit.started:
        raise Skip("It did not start.")
    return visit


async def first_listing(bench: Bench) -> Listed:
    visit = await visited(bench)
    if visit.listed is None:
        raise Skip('It does not declare "list".')
    return visit.listed


def warning(message: str) -> Outcome:
    return Outcome(WARNING, message)


def skipped(message: str) -> Outcome:
    return Outcome(SKIPPED, message)


@dataclass
class Reply:
    """What one call got, as the app reads it."""

    code: str = ""  # the error's code, or of a listing's first problem
    data: Dict[str, Any] = field(default_factory=dict)
    retry_after: Optional[float] = None
    lost: bool = False  # no answer to rely on
    timed_out: bool = False


async def ask(
    session: ConnectorSession, tool: str, arguments: Dict[str, Any], timeout: float,
) -> Reply:
    try:
        data = await session.call(tool, arguments, timeout)
    except NoAnswerInTime as exc:
        return Reply(exc.code.value, lost=True, timed_out=True)
    except ProviderError as exc:
        lost = isinstance(exc, NoAnswer) and exc.stop_process
        return Reply(exc.code.value, retry_after=exc.retry_after_seconds, lost=lost)
    problems = data.get("problems")
    first = problems[0] if isinstance(problems, list) and problems else None
    return Reply(str(first.get("code")) if isinstance(first, dict) else "", data)
