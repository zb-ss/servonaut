"""Say which PyInstaller warnings stopped a qualification run.

    python -m scripts.standalone_cli.warning_summary --target <target> <warnings.json>

Prints nothing when the report lists no unknown or stale warning. The report is
one the run publishes, so only its code, module and importer names are repeated,
and the output is bounded.
"""

from __future__ import annotations

import argparse
import json
from collections.abc import Sequence
from pathlib import Path

_MAX_LINES = 40
_MAX_LINE_CHARS = 200
_MAX_REPORT_BYTES = 8 * 1024 * 1024


def summarize_unreviewed(report: object, target: str) -> list[str]:
    """The lines to print for *report*, at most ``_MAX_LINES`` of them."""
    if not isinstance(report, dict):
        return []
    rows = [
        _line(kind, row)
        for kind in ("unknown", "stale")
        for row in _rows(report.get(kind))
    ]
    if not rows:
        return []
    head = [
        "PyInstaller warnings need review. After looking at them, renew the approvals with:",
        f"python -m scripts.standalone_cli.warning_allowlist --target {target} "
        "--candidates warning-candidates.json --prune-stale --warnings warnings.json",
    ]
    room = _MAX_LINES - len(head)
    if len(rows) > room:
        rows = rows[: room - 1] + [f"and {len(rows) - room + 1} more in warnings.json"]
    return head + rows


def _rows(value: object) -> list[dict[str, object]]:
    return [row for row in value if isinstance(row, dict)] if isinstance(value, list) else []


def _line(kind: str, row: dict[str, object]) -> str:
    importers = ", ".join(str(item.get("module")) for item in _rows(row.get("importers")))
    text = f"{kind}: {row.get('code')} {row.get('module')} (imported by {importers or 'nothing'})"
    return "".join(char for char in text if char.isprintable())[:_MAX_LINE_CHARS]


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="List unreviewed PyInstaller warnings")
    parser.add_argument("--target", required=True)
    parser.add_argument("report", type=Path)
    arguments = parser.parse_args(argv)
    try:
        with arguments.report.open("rb") as stream:
            report = json.loads(stream.read(_MAX_REPORT_BYTES))
    except (OSError, ValueError):
        print("The PyInstaller warning report could not be read.")
        return 0
    for line in summarize_unreviewed(report, arguments.target):
        print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
