"""Markers for tests that hold in one position of the format switch only."""
from __future__ import annotations

import pytest

from servonaut.services import format2_switch

SWITCHED_ON = format2_switch.FORMAT2_READY


def only_off(why: str) -> pytest.MarkDecorator:
    return pytest.mark.skipif(SWITCHED_ON, reason=f"holds with format 2 off only: {why}")


def only_on(why: str) -> pytest.MarkDecorator:
    return pytest.mark.skipif(not SWITCHED_ON, reason=f"holds with format 2 on only: {why}")
