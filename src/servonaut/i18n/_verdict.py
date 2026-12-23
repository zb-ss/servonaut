"""Decide whether a translation is safe to show in place of the English text.

A translation is outside input: a damaged tag raises when the screen renders
it, and an added one can attach a click action the English text never had.
"""

from __future__ import annotations

import inspect
import re
import unicodedata
from collections import Counter
from functools import lru_cache

from ._fill import placeholder_names

# Every bracket and backslash run, without judging which of them a renderer
# would act on: the translation has to carry exactly the ones English has.
MARKUP_TOKEN = r"\\*\[[^\]]*\]?|\\+.?"
_TOKEN = re.compile(MARKUP_TOKEN, re.DOTALL)

# Bidirectional embeddings and overrides, and the Unicode line separators.
# The joiners and isolates that right-to-left languages need stay allowed.
_REFUSED = frozenset(map(chr, range(0x202A, 0x202F))) | {"\u2028", "\u2029"}


@lru_cache(maxsize=4096)
def is_usable(
    translation: str, one: str, many: str, optional: frozenset[str] = frozenset(),
) -> bool:
    """Compare a translation with its English form, or both plural forms.

    What both forms share is required and what neither has is refused. For a
    single message pass it as both ``one`` and ``many``. Names in ``optional``
    may be used or left out.
    """
    return (
        not _has_refused_characters(translation)
        and _names_match(translation, one, many, optional)
        and _tokens_match(translation, one, many)
        and not _adds_an_address(translation, one, many)
        and not _adds_a_dollar_sign(translation, one, many)
        and _renders_like_english(translation, one, many)
    )


def _has_refused_characters(translation: str) -> bool:
    return any(
        char in _REFUSED or (char != "\n" and unicodedata.category(char) == "Cc")
        for char in translation
    )


def _names_match(translation: str, one: str, many: str, optional: frozenset[str]) -> bool:
    first, second = placeholder_names(one), placeholder_names(many)
    used = placeholder_names(translation)
    return used <= first | second | optional and (first & second) - optional <= used


def _tokens_match(translation: str, one: str, many: str) -> bool:
    first, second = Counter(_TOKEN.findall(one)), Counter(_TOKEN.findall(many))
    used = Counter(_TOKEN.findall(translation))
    return not (first & second) - used and not used - (first | second)


def _adds_an_address(translation: str, one: str, many: str) -> bool:
    """A bare address becomes a clickable link where text is Markdown."""
    return "://" in translation and "://" not in one + many


def _adds_a_dollar_sign(translation: str, one: str, many: str) -> bool:
    """The renderer reads a dollar sign as the start of a value's name."""
    return translation.count("$") > max(one.count("$"), many.count("$"))


def _renders_like_english(translation: str, one: str, many: str) -> bool:
    """Tags in another order can still cross; let the renderer's parser judge.

    English that Textual cannot parse is drawn by another renderer, which also
    cares about order, so its tokens must then stay where they were.
    """
    if "[" not in translation:
        return True
    if _parses(one) and _parses(many):
        return _parses(translation)
    used = _TOKEN.findall(translation)
    return used in (_TOKEN.findall(one), _TOKEN.findall(many))


def _parses(markup: str) -> bool:
    # Imported here so English text never needs the renderer.
    import textual.markup

    # The app wraps the parser so it never raises; this asks the real one.
    try:
        inspect.unwrap(textual.markup.to_content)(markup)
    except textual.markup.MarkupError:
        return False
    return True
