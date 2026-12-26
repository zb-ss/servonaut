"""The end-to-end harness refuses a folder its sockets do not fit in."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
# In a child process: importing the harness changes nothing, running it would.
_ASK = """
import sys
from e2e.harness import bootstrap
print(bootstrap.root_length_problem(sys.argv[1]) or "fits")
"""


def _ask(base: str) -> str:
    return subprocess.run(
        [sys.executable, "-c", _ASK, base], cwd=_ROOT, check=True,
        capture_output=True, text=True, timeout=60,
    ).stdout.strip()


def test_the_system_temp_folder_fits():
    assert _ask("/tmp") == "fits"


def test_a_long_folder_is_refused_with_the_length_to_stay_under():
    answer = _ask("/var/tmp/" + "long" * 20)

    assert "too long for the Unix sockets" in answer and "at most" in answer
