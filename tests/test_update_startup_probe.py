"""A new copy's startup check fails when its MCP server could not start.

Regression: the check only imported the MCP server module, which still
imports with the 2.x SDK, so a copy whose MCP server stopped at every start
was marked healthy and used.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from servonaut.updates import builder


# The source tree under test, so the child imports this checkout's code.
_SOURCE = str(Path(builder.__file__).resolve().parents[2])


def _probe(python_path: str = _SOURCE) -> subprocess.CompletedProcess[str]:
    environment = {**os.environ, "PYTHONPATH": python_path}
    return subprocess.run(
        [sys.executable, "-c", builder._IMPORT_PROBE],
        capture_output=True, text=True, timeout=120, env=environment,
    )


def _copy(tmp_path: Path, server_module: str) -> str:
    """A stand-in for another release's code, first on the import path."""
    package = tmp_path / "servonaut"
    (package / "mcp").mkdir(parents=True)
    for name in ("__init__.py", "app.py", "mcp/__init__.py"):
        (package / name).write_text("", encoding="utf-8")
    (package / "mcp" / "server.py").write_text(server_module, encoding="utf-8")
    return str(tmp_path)


@pytest.mark.parametrize(("server_module", "code"), [
    ("def unsupported_mcp_sdk():\n    return '2.3.0'\n", 1),
    ("def unsupported_mcp_sdk():\n    return None\n", 0),
    # A release from before the check still passes on its imports alone.
    ("", 0),
], ids=["unsupported-sdk", "supported-sdk", "release-without-the-check"])
def test_the_check_follows_the_copy_s_own_verdict(tmp_path, server_module, code):
    result = _probe(_copy(tmp_path, server_module))
    assert (result.returncode, result.stderr) == (code, "")


def test_this_release_passes_with_its_own_sdk():
    pytest.importorskip("mcp")
    result = _probe()
    assert (result.returncode, result.stderr) == (0, "")
