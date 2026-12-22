"""Choosing the language at start-up, and the config key behind it."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from servonaut.config.manager import ConfigManager
from servonaut.i18n import active_language, install_configured_language
from servonaut.i18n import _startup


def _config(tmp_path: Path, data: object) -> Path:
    path = tmp_path / "config.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def test_environment_wins_over_the_config_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = _config(tmp_path, {"language": "en"})
    monkeypatch.setenv("SERVONAUT_LANGUAGE", "x-test")
    assert install_configured_language(path) == "x-test"


def test_config_file_is_read_and_never_written(tmp_path: Path) -> None:
    path = _config(tmp_path, {"language": "x-test"})
    before = path.read_bytes()
    assert install_configured_language(path) == "x-test"
    assert path.read_bytes() == before
    assert list(tmp_path.iterdir()) == [path]


def test_default_config_path(tmp_path: Path) -> None:
    path = _config(tmp_path, {"language": "x-test"})
    with patch("servonaut.config.manager.CONFIG_PATH", path):
        assert install_configured_language(None) == "x-test"


@pytest.mark.parametrize("content", [
    None, b"", b"{", b"[1]", b"\xff\xfe", b'{"language": 5}', b'{"language": null}',
    b'{"language": "zz"}', b"[" * 100_000,
])
def test_unusable_config_means_english(tmp_path: Path, content: bytes | None) -> None:
    path = tmp_path / "config.json"
    if content is not None:
        path.write_bytes(content)
    assert install_configured_language(path) == "en"


def test_oversized_and_non_file_configs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert install_configured_language(tmp_path) == "en"
    path = _config(tmp_path, {"language": "x-test"})
    monkeypatch.setattr(_startup, "MAX_CONFIG_BYTES", 5)
    assert install_configured_language(path) == "en"
    assert active_language() == "en"


@pytest.mark.parametrize(("stored", "loaded"), [
    ({}, "en"), ({"language": "de"}, "de"), ({"language": 5}, "en"),
    ({"language": None}, "en"), ({"language": ["de"]}, "en"),
])
def test_config_loading_falls_back(tmp_path: Path, stored: dict, loaded: str) -> None:
    path = _config(tmp_path, {"version": 4, "default_username": "deploy", **stored})
    config = ConfigManager(config_path=path).get()
    assert config.language == loaded
    assert config.default_username == "deploy"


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
_TERMINAL = """
from servonaut.main import main
sys.argv = ["servonaut", "--config", sys.argv[1]]
main()
"""
_DESKTOP = """
from servonaut.desktop.host import DesktopHost
DesktopHost._default_app_factory(MagicMock(), MagicMock())
"""


@pytest.mark.parametrize(("start", "forwards_config"), [(_TERMINAL, True), (_DESKTOP, False)],
                         ids=["terminal", "desktop"])
def test_language_is_installed_before_any_interface_module(
    tmp_path: Path, start: str, forwards_config: bool,
) -> None:
    config = tmp_path / "config.json"
    source = Path(__file__).resolve().parents[2] / "src"
    env = {**os.environ, "HOME": str(tmp_path), "USERPROFILE": str(tmp_path),
           "PYTHONPATH": str(source)}
    completed = subprocess.run(
        [sys.executable, "-c", _RECORD + start, str(config)],
        cwd=tmp_path, env=env, capture_output=True, text=True, timeout=120,
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.strip(), "the language step was never reached"
    seen = json.loads(completed.stdout.splitlines()[-1])
    assert seen == {"config": str(config) if forwards_config else None, "loaded": []}
