"""Run the checks of one project folder."""

from __future__ import annotations

from pathlib import Path
from typing import Callable, List, Optional, Sequence, Tuple

from servonaut.connectors.launch import LaunchSpec
from servonaut.connectors.limits import HostLimits
from servonaut.connectors.suite.bench import Bench, CouldNotRun, Skip, Visit
from servonaut.connectors.suite.checks import CHECKS
from servonaut.connectors.suite.checks.base import (
    FAILED, FAKE, LIVE, RUN, SKIPPED, WARNING, Check, Outcome,
)
from servonaut.connectors.suite.fake import FakeError
from servonaut.connectors.suite.project import Project, ProjectError, find_project
from servonaut.connectors.suite.report import Report, Result


def find_check(name: str) -> Optional[Check]:
    return next((check for check in CHECKS if check.name == name), None)


def _result(check: Check, outcome: Outcome) -> Result:
    told = outcome.status in (FAILED, WARNING)
    return Result(
        check.name, outcome.status, outcome.message,
        check.why if told else "", (outcome.fix or check.fix) if told else "",
    )


async def _one(check: Check, bench: Bench) -> Result:
    try:
        return _result(check, await check.run(bench))
    except Skip as exc:
        return _result(check, Outcome(SKIPPED, str(exc)))
    except (CouldNotRun, FakeError, ProjectError):
        raise
    except Exception as exc:  # noqa: BLE001 - a fault here is not the author's
        raise CouldNotRun(
            f"The check {check.name} stopped with an error of its own: "
            f"{type(exc).__name__}."
        ) from exc


async def run_group(bench: Bench, mode: str) -> List[Result]:
    """The checks of one mode, against a bench that is open."""
    return [await _one(check, bench) for check in CHECKS if mode in check.modes]


async def run_for_account(
    project: Project, spec: LaunchSpec, limits: HostLimits,
) -> Tuple[Visit, List[Result]]:
    """What ``connector run`` prints from: one visit with the account's settings."""
    async with Bench(project, limits=limits, spec=spec) as bench:
        visit = await bench.visit()
        return visit, await run_group(bench, RUN)


#: Told before each check: its number, how many there are, and its name.
Progress = Callable[[int, int, str], None]


async def run_checks(
    folder: Path, python: Optional[str] = None, only: Sequence[str] = (),
    limits: Optional[HostLimits] = None, progress: Optional[Progress] = None,
) -> Report:
    """Every check, or those named in *only*, against the folder's stand-in."""
    try:
        bench = Bench(find_project(folder), python, limits)
    except ProjectError as exc:
        return Report((), error=str(exc))
    return await _report(bench, _chosen(FAKE, only), "fake", bool(only), progress)


async def run_live(
    project: Project, spec: LaunchSpec, only: Sequence[str] = (),
    expect: Optional[int] = None, try_wrong: bool = False,
    progress: Optional[Progress] = None,
) -> Report:
    """The checks that only read, with a real account."""
    bench = Bench(project, spec=spec, live=True, expect=expect, try_wrong=try_wrong)
    return await _report(bench, _chosen(LIVE, only), "live", bool(only), progress)


def _chosen(mode: str, only: Sequence[str]) -> List[Check]:
    return [
        check for check in CHECKS
        if mode in check.modes and (not only or check.name in only)
    ]


def _blocker(check: Check, bench: Bench) -> str:
    """The earlier check whose failure left *check* with nothing to judge, or ""."""
    group = check.name.partition(".")[0]
    if check.name in ("package.layout", "package.manifest"):
        return ""
    if bench.manifest is None:
        return "package.manifest"
    visit = bench.first_visit
    if group == "package" or visit is None:
        return ""
    if not visit.started:
        return "" if check.name == "start.runs" else "start.runs"
    listing_failed = visit.listed is not None and visit.listed.listing is None
    if listing_failed and (group not in ("start", "process") or check.name == "process.twice"):
        return "" if check.name == "list.all-servers" else "list.all-servers"
    return ""


def _asked_for(check: Check, result: Result, bench: Bench) -> Result:
    """A check named with --only that could not run is not a pass."""
    blocker = "" if result.status in (FAILED, WARNING) else _blocker(check, bench)
    if not blocker:
        return result
    return Result(check.name, SKIPPED, f"Not run: {blocker} fails first.", blocked=True)


async def _report(
    bench: Bench, chosen: List[Check], mode: str, asked: bool,
    progress: Optional[Progress],
) -> Report:
    results: List[Result] = []
    error = ""
    try:
        async with bench:
            for number, check in enumerate(chosen, 1):
                if progress:
                    progress(number, len(chosen), check.name)
                result = await _one(check, bench)
                results.append(_asked_for(check, result, bench) if asked else result)
    except (CouldNotRun, FakeError, ProjectError) as exc:
        error = str(exc)
    return Report(tuple(results), bench.manifest, error, mode)
