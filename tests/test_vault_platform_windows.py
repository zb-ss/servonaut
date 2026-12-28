"""The vault on native Windows: one plain sentence, and nothing is touched.

These run child processes so that, on a real Windows runner, the whole command
line is exercised. Elsewhere they are skipped: the platform can only be imitated
in process (see ``test_vault_platform_support.py``).
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from servonaut.services.vault.platform_support import (
    VAULT_UNSUPPORTED_CODE,
    VAULT_UNSUPPORTED_MESSAGE,
)

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="needs native Windows")

SRC = Path(__file__).resolve().parents[1] / "src"


def _run(home: Path, *arguments: str) -> subprocess.CompletedProcess[str]:
    env = dict(
        os.environ,
        HOME=str(home),
        USERPROFILE=str(home),
        PYTHONPATH=str(SRC),
        PYTHONUTF8="1",
        PYTHON_KEYRING_BACKEND="keyring.backends.null.Keyring",
    )
    return subprocess.run(
        [sys.executable, "-m", "servonaut.main", *arguments],
        env=env, capture_output=True, text=True, encoding="utf-8", timeout=90,
    )


@pytest.mark.parametrize("command", ["status", "setup"])
def test_the_command_says_so_and_writes_nothing_to_the_vault(tmp_path: Path, command: str) -> None:
    result = _run(tmp_path, "vault", command)

    assert result.returncode == 1, result.stderr
    assert VAULT_UNSUPPORTED_MESSAGE in result.stderr
    assert "Traceback" not in result.stderr
    assert not (tmp_path / ".servonaut" / "vault").exists()


def test_json_output_is_one_object_with_the_code(tmp_path: Path) -> None:
    result = _run(tmp_path, "vault", "status", "--json")

    assert result.returncode == 1, result.stderr
    assert json.loads(result.stdout) == {
        "error": VAULT_UNSUPPORTED_MESSAGE, "code": VAULT_UNSUPPORTED_CODE,
    }
