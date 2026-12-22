"""The desktop start path sets the language before the interface loads."""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.i18n._language_step import state_at_language_step

pytest.importorskip("aiohttp")

_DESKTOP = """
from servonaut.desktop.host import DesktopHost
DesktopHost._default_app_factory(MagicMock(), MagicMock())
"""


def test_language_is_installed_before_any_interface_module(tmp_path: Path) -> None:
    assert state_at_language_step(_DESKTOP, tmp_path) == {"config": None, "loaded": []}
