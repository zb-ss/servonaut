"""Team-shared memory settings: defaults and hand-edited bad values."""
from __future__ import annotations

import pytest

from servonaut.config.schema import MemoryConfig


def test_defaults():
    config = MemoryConfig()
    assert config.team_memory_context_wait() == 3.0
    assert config.team_memory_read_wait() == 10.0
    assert config.team_memory_ai_context_enabled() is True


@pytest.mark.parametrize("bad", [True, False, -1, -0.5, float("nan"), float("inf"), "5", None, [3]])
def test_bad_timeouts_fall_back(bad):
    config = MemoryConfig(
        team_memory_context_timeout_seconds=bad, team_memory_read_timeout_seconds=bad
    )
    assert config.team_memory_context_wait() == 3.0
    assert config.team_memory_read_wait() == 10.0


def test_good_timeouts_are_used_and_zero_is_allowed():
    config = MemoryConfig(
        team_memory_context_timeout_seconds=0, team_memory_read_timeout_seconds=2.5
    )
    assert config.team_memory_context_wait() == 0.0
    assert config.team_memory_read_wait() == 2.5


@pytest.mark.parametrize("value, expected", [(False, False), (True, True), ("no", True), (0, True), (None, True)])
def test_ai_context_switch_only_turns_off_on_a_real_false(value, expected):
    assert MemoryConfig(team_memory_in_ai_context=value).team_memory_ai_context_enabled() is expected
