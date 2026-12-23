"""Text without the characters a reader cannot see."""

from __future__ import annotations

import pytest

from servonaut.utils.invisible_text import strip_invisible, visible_text


@pytest.mark.parametrize("hidden", [
    "\u00ad", "\u034f", "\u061c", "\u115f", "\u180e", "\u200b", "\u2028", "\u2029", "\u2065",
    "\u2800", "\u3164", "\ufe0f", "\ufeff", "\uffa0", "\ufff0", "\U000e0041", "\U000e0100",
])
def test_a_character_that_shows_nothing_is_dropped(hidden: str) -> None:
    assert visible_text(f"web{hidden}-1") == "web-1"


@pytest.mark.parametrize("text", [
    "web-1", "", "a b\n", "\u6771\u4eac-\u30c7\u30fc\u30bf", "\ud55c\uae00", "caf\u00e9", "cafe\u0301", "\U0001f680 web",
])
def test_visible_text_is_kept(text: str) -> None:
    assert visible_text(text) == text


def test_the_narrow_form_keeps_line_separators() -> None:
    assert strip_invisible("a\u200bb\u2028c") == "ab\u2028c"
