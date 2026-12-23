"""``escape_markup`` shows a value as written in Textual and in Rich markup."""
from __future__ import annotations

import random
import re

import pytest
from rich.text import Text
from textual.content import Content

from servonaut.utils import markup_backstop
from servonaut.utils.markup import escape_markup

FIXED = [
    "",
    "web-1",
    "[INFO] ok",
    "list[0]",
    "[1%]x",
    "[ red]x",
    "[bold]word[/bold]",
    "[$text-error]word[/]",
    "[/]",
    "[",
    "]",
    "[open",
    "x=[a='b' c=\"d\"]",
    "line [one]\n[two]",
    "a\\[b",
    "a\\\\[b",
    "\\[",
    "trail\\",
    "trail\\\\",
    "\\",
    "C:\\temp\\file",
    "C:\\temp\\[1]",
]

_PIECES = [
    "[", "]", "[", "]", "\\", "\\", "'", '"', "/", "$", "%", "=", " ", "\n",
    "word", "INFO", "red", "bold", "1",
]
_BACKSLASHES = re.compile(r"\\+")


def _single_backslashes(text: str) -> str:
    """*text* with each run of backslashes as one: some runs show doubled."""
    return _BACKSLASHES.sub(lambda match: "\\", text)


def _generated(count: int) -> list[str]:
    source = random.Random(20260)
    return [
        "".join(source.choice(_PIECES) for _ in range(source.randint(1, 14)))
        for _ in range(count)
    ]


VALUES = FIXED + _generated(4000)


@pytest.fixture(autouse=True)
def upstream_parsers():
    """The parsers as shipped by Textual and Rich, without the app's safety net."""
    with markup_backstop.suspended():
        yield


def _textual(markup: str) -> tuple[str, list[str]]:
    content = Content.from_markup(markup)
    return content.plain, [str(span.style) for span in content.spans]


def _rich(markup: str) -> tuple[str, list[str]]:
    text = Text.from_markup(markup)
    return text.plain, [str(span.style) for span in text.spans]


@pytest.mark.parametrize("parse", [_textual, _rich], ids=["textual", "rich"])
@pytest.mark.parametrize(
    ("before", "after", "shown_after", "styles"),
    # Textual needs the space: see the note on ``escape_markup``.
    [("", "", "", set()), ("[bold]", " [/bold]", " ", {"bold"})],
    ids=["alone", "inside-style"],
)
def test_value_is_shown_as_written(parse, before, after, shown_after, styles) -> None:
    for value in VALUES:
        plain, found = parse(before + escape_markup(value) + after)

        assert set(found) <= styles, repr(value)
        assert _single_backslashes(plain) == _single_backslashes(value + shown_after), repr(value)


@pytest.mark.parametrize("parse", [_textual, _rich], ids=["textual", "rich"])
def test_two_values_side_by_side(parse) -> None:
    for first, second in zip(VALUES, reversed(VALUES)):
        plain, found = parse(escape_markup(first) + escape_markup(second))

        assert not found, repr((first, second))
        assert _single_backslashes(plain) == _single_backslashes(first + second), repr((first, second))


def test_value_directly_before_a_closing_tag_in_rich() -> None:
    for value in VALUES:
        plain, found = _rich("[bold]" + escape_markup(value) + "[/bold]")

        assert set(found) <= {"bold"}, repr(value)
        assert _single_backslashes(plain) == _single_backslashes(value), repr(value)


def test_long_run_of_backslashes() -> None:
    run = "\\" * 400_000

    assert escape_markup(run + "x[") == run + "x\\["


def test_text_without_brackets_or_a_final_backslash_is_unchanged() -> None:
    assert escape_markup("web-1 C:\\temp 50% = ok") == "web-1 C:\\temp 50% = ok"
