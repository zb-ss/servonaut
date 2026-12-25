"""Unusable numbers in a config file fall back to the default."""

from __future__ import annotations

import pytest

from servonaut.utils.numbers import positive_float, positive_int

UNUSABLE = [None, "5", True, False, 0, -1, float("nan"), float("inf"), [5]]


@pytest.mark.parametrize("value", [*UNUSABLE, 10**400])
def test_an_unusable_duration_gives_the_default(value) -> None:
    assert positive_float(value, 20.0) == 20.0


@pytest.mark.parametrize("value,expected", [(5, 5.0), (0.5, 0.5)])
def test_a_usable_duration_is_a_float(value, expected) -> None:
    result = positive_float(value, 20.0)

    assert result == expected
    assert type(result) is float


@pytest.mark.parametrize("value", [*UNUSABLE, 2.0])
def test_an_unusable_count_gives_the_default(value) -> None:
    assert positive_int(value, 1000) == 1000


def test_a_count_is_kept_and_capped() -> None:
    assert positive_int(7, 1000) == 7
    assert positive_int(5000, 100, maximum=1000) == 1000
    assert positive_int("x", 5000, maximum=1000) == 1000
