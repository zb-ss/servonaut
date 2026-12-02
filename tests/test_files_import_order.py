"""The Files services and widgets import cleanly in a fresh interpreter."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

MODULES = [
    "servonaut.services.transfer_queue",
    "servonaut.services.transfer_commands",
    "servonaut.widgets.transfer_queue_panel",
    "servonaut.widgets.file_pane",
]


@pytest.mark.parametrize("module", MODULES)
def test_module_imports_first_in_a_fresh_interpreter(module):
    # The screens package imports these modules back: a module that imports
    # the package first used to fail with a partially initialised module.
    src = str(Path(__file__).resolve().parents[1] / "src")
    env = {**os.environ, "PYTHONPATH": src}
    result = subprocess.run(
        [sys.executable, "-c", f"import {module}"],
        capture_output=True, text=True, timeout=120, env=env,
    )
    assert result.returncode == 0, result.stderr[-600:]
