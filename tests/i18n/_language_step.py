"""Record what is loaded when a start path reaches the language step."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

# Run in a fresh interpreter: what matters is which interface modules are
# loaded when the language step runs, and they all are in a used test process.
_RECORD = """
import json, sys
from unittest.mock import MagicMock
import servonaut.i18n

def record(config_path):
    loaded = sorted(
        name for name in sys.modules
        if name == "servonaut.app"
        or name.startswith(("servonaut.screens.", "servonaut.widgets."))
    )
    print(json.dumps({"config": config_path and str(config_path), "loaded": loaded}))
    raise SystemExit(0)

servonaut.i18n.install_configured_language = record
"""


def state_at_language_step(start: str, tmp_path: Path, *arguments: str) -> dict[str, object]:
    """Run the ``start`` code and return the config path and loaded modules."""
    source = Path(__file__).resolve().parents[2] / "src"
    env = {**os.environ, "HOME": str(tmp_path), "USERPROFILE": str(tmp_path),
           "PYTHONPATH": str(source)}
    completed = subprocess.run(
        [sys.executable, "-c", _RECORD + start, *arguments],
        cwd=tmp_path, env=env, capture_output=True, text=True, timeout=120,
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.strip(), "the language step was never reached"
    return json.loads(completed.stdout.splitlines()[-1])
