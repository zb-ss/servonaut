"""The Console logs Settings panel, with its colours switch, at both sizes."""

from __future__ import annotations

from typing import Any

import pytest

from .test_screens import _capture, _settings


@pytest.mark.parametrize("size", ["160x50"])
def test_settings_console_logs(screen_snapshot: Any, size: str) -> None:
    """The Output section sits first in the Console logs panel (wide size).

    The 100x30 baseline is test_screens.py::test_settings_panel_narrow.
    """
    _capture(screen_snapshot, size, _settings("log_viewer"))
