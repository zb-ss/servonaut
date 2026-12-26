"""What a test run found, as text and as JSON."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from servonaut import __version__
from servonaut.connectors.manifest import Manifest
from servonaut.connectors.suite.checks import SUITE
from servonaut.connectors.suite.checks.base import FAILED, PASSED, SKIPPED, WARNING
from servonaut.providers.contract import CONTRACT_VERSION

NOT_RUN = "not_run"
# A real account's ids, names and output stay out of the JSON.
_LEFT_OUT = "What it found is in the error output."
EXIT_CODES = {PASSED: 0, FAILED: 1, NOT_RUN: 2}


@dataclass(frozen=True)
class Result:
    name: str
    status: str
    message: str = ""
    why: str = ""
    fix: str = ""
    blocked: bool = False  # asked for by name, and it could not run


@dataclass(frozen=True)
class Report:
    results: Tuple[Result, ...]
    manifest: Optional[Manifest] = None
    error: str = ""  # why the test could not run to its end
    mode: str = "fake"

    @property
    def result(self) -> str:
        if self.error:
            return NOT_RUN
        if any(item.status == FAILED for item in self.results):
            return FAILED
        return NOT_RUN if any(item.blocked for item in self.results) else PASSED

    @property
    def exit_code(self) -> int:
        return EXIT_CODES[self.result]

    def lines(self) -> List[str]:
        """One line per check; a failed one says what, why and what to do."""
        lines = []
        for item in self.results:
            lines.append(f"{item.status:<8} {item.name}")
            if item.status == FAILED:
                lines += [f"         {line}" for line in item.message.split("\n")]
                lines += [f"         Why: {item.why}", f"         Do: {item.fix}"]
            elif item.status in (WARNING, SKIPPED):
                lines += [f"         {line}" for line in item.message.split("\n")]
        counts = Counter(item.status for item in self.results)
        lines.append(", ".join(
            f"{counts[status]} {status}" for status in (PASSED, FAILED, WARNING, SKIPPED)
        ))
        if self.error:
            lines.append(f"The test could not run: {self.error}")
        return lines

    def _told(self, item: Result) -> str:
        found = item.status in (FAILED, WARNING)
        return _LEFT_OUT if self.mode == "live" and found else item.message

    def data(self) -> Dict[str, Any]:
        counts = Counter(item.status for item in self.results)
        manifest = self.manifest
        data: Dict[str, Any] = {
            "suite": SUITE, "contract": CONTRACT_VERSION, "servonaut": __version__,
            "mode": self.mode,
            "connector": None if manifest is None else {
                "id": manifest.id, "version": manifest.version,
                "manifest_sha256": manifest.sha256,
            },
            "result": self.result,
            "counts": {
                status: counts[status] for status in (PASSED, FAILED, WARNING, SKIPPED)
            },
            "checks": [
                {"name": item.name, "status": item.status, "message": self._told(item),
                 "fix": item.fix}
                for item in self.results
            ],
        }
        if self.error:
            data["error"] = _LEFT_OUT if self.mode == "live" else self.error
        return data
