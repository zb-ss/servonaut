"""The memory screen shows list and dict values as text, not Python repr.

Pure formatter tests only; the mounted-screen tests are in
test_memory_value_screen.py."""
from __future__ import annotations

from typing import Any

import pytest

from servonaut.screens.memory import _observed_value_text, _value_text


@pytest.mark.parametrize(
    "value, expected",
    [
        (None, ""),
        ("abc", "abc"),
        (True, "True"),
        (3, "3"),
        (1.5, "1.5"),
        (["nginx", "ssh"], "nginx, ssh"),
        (("a", 2), "a, 2"),
        ({"b", "a"}, "a, b"),
        ([], "(none)"),
        ({}, "(none)"),
        ({"b": 1, "a": ["x"]}, '{"a": ["x"], "b": 1}'),
        ([["a"], "b"], '[["a"], "b"]'),
    ],
)
def test_value_text(value: Any, expected: str) -> None:
    assert _value_text(value) == expected


def test_pin_dialog_current_value_matches_the_table_text() -> None:
    data = {"observed": {"units": ["nginx", "ssh"], "name": "web-1"}}
    assert _observed_value_text(data, "units") == "nginx, ssh"
    assert _observed_value_text(data, "name") == "web-1"
    assert _observed_value_text(data, "missing") == ""
    assert _observed_value_text(None, "units") == ""
