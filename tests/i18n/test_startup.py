"""Choosing the language at start-up, and the config key behind it."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from servonaut.config.manager import ConfigManager
from servonaut.i18n import active_language, install_configured_language
from servonaut.i18n import _startup
from tests.i18n._language_step import state_at_language_step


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


_TERMINAL = """
from servonaut.main import main
sys.argv = ["servonaut", "--config", sys.argv[1]]
main()
"""


def test_language_is_installed_before_any_interface_module(tmp_path: Path) -> None:
    """The desktop start path has the same test in ``tests/desktop``."""
    config = str(tmp_path / "config.json")
    assert state_at_language_step(_TERMINAL, tmp_path, config) == {
        "config": config, "loaded": [],
    }
