"""Run the checks of one project folder."""

from __future__ import annotations

from pathlib import Path
from typing import List, Optional, Sequence

from servonaut.connectors.suite.bench import Bench, CouldNotRun, Skip
from servonaut.connectors.suite.checks import CHECKS
from servonaut.connectors.suite.checks.base import FAILED, SKIPPED, WARNING, Check, Outcome
from servonaut.connectors.suite.fake import FakeError
from servonaut.connectors.suite.project import ProjectError, find_project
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


async def run_checks(
    folder: Path, python: Optional[str] = None, only: Sequence[str] = (),
) -> Report:
    """Every check, or those named in *only*, against the folder's stand-in."""
    chosen = [check for check in CHECKS if not only or check.name in only]
    results: List[Result] = []
    error, manifest = "", None
    try:
        async with Bench(find_project(folder), python) as bench:
            manifest = bench.manifest
            for check in chosen:
                results.append(await _one(check, bench))
    except (CouldNotRun, FakeError, ProjectError) as exc:
        error = str(exc)
    return Report(tuple(results), manifest, error)
