"""Text rules: what manifest text may hold, and the cleaning of run-time text."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from servonaut.connectors import rules
from servonaut.connectors.text import outside_lines, outside_text

_CASES = json.loads(
    (Path(__file__).parent / "data" / "text_cases.json").read_text(encoding="ascii")
)["cases"]


@pytest.mark.parametrize("case", _CASES, ids=lambda case: case["name"])
def test_shared_case(case):
    check = rules.is_text if case["kind"] == "text" else rules.is_lines
    assert check(case["value"], case["max"]) is case["valid"]


def test_case_count():
    assert len(_CASES) == 228


@pytest.mark.parametrize("case", _CASES, ids=lambda case: case["name"])
def test_cleaned_text_is_always_allowed(case):
    cleaned = outside_text(case["value"], case["max"])
    assert cleaned == "" or rules.is_text(cleaned, case["max"])


@pytest.mark.parametrize("value", [None, 1, True, b"name", ["name"]])
def test_only_texts(value):
    assert outside_text(value, 10) == ""
    assert outside_lines(value, 10, 2) == ""


def test_control_and_direction_characters_are_removed():
    hostile = "\x1b]8;;x\x07we\u200bb\u202e-\U000e0041\ud8001\x00\x9b"
    assert outside_text(hostile, 100) == "]8;;xweb-1"


def test_one_line():
    assert outside_text(" a\r\nb\nc\td\u2028e \x85 f ", 100) == "a b c d e f"


def test_cut_to_the_limit_without_a_trailing_space():
    assert outside_text("abc def", 4) == "abc"
    assert outside_text("abc", 3) == "abc"
    assert outside_text("abc", 0) == ""
    assert outside_text("abc", -1) == ""


def test_markup_is_kept_as_text():
    assert outside_text("[red]web[/]", 100) == "[red]web[/]"


def test_lines_are_kept():
    value = "one\r\ntwo\rthree\u2029four\x1b\n  five  6"
    assert outside_lines(value, 100, 10) == "one\ntwo\nthree\nfour\n  five  6"


def test_lines_are_limited():
    assert outside_lines("\n\na\nb\nc\n", 100, 2) == "a\nb"
    assert outside_lines("abc\ndef", 4, 10) == "abc"
    assert outside_lines("abc", 0, 10) == ""
    assert outside_lines("abc", 10, 0) == ""
    assert outside_lines("abc", 10, -1) == ""
