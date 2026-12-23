"""Characters a reader cannot see, and text without them.

Two names that look the same must not count as different, and a word that is
looked for must not hide behind a character that shows nothing.

This module imports the standard library only, so that any layer can use it.
"""

from __future__ import annotations

import unicodedata

#: Characters that render as nothing or as blank: zero-width spaces and
#: joiners, word joiner and invisible operators, byte-order mark, soft hyphen,
#: combining grapheme joiner, Hangul fillers, Khmer inherent vowels,
#: Mongolian variation selectors, variation selectors and the braille blank.
INVISIBLE = (
    "\u00ad\u034f\u115f\u1160\u17b4\u17b5\u180b\u180c\u180d\u180e\u180f"
    "\u200b\u200c\u200d\u200e\u200f\u2060\u2061\u2062\u2063\u2064"
    "\u2800\u3164\ufeff\uffa0"
    + "".join(chr(c) for c in range(0xFE00, 0xFE10))
)
#: Variation selectors beyond the Basic Multilingual Plane.
_INVISIBLE_SUPPLEMENT = range(0xE0100, 0xE01F0)

_INVISIBLE_TABLE = {
    **{ord(ch): None for ch in INVISIBLE},
    **{code: None for code in _INVISIBLE_SUPPLEMENT},
}

# Format characters, and separators that break the line.
_UNSEEN_CATEGORIES = frozenset(("Cf", "Zl", "Zp"))
# Not assigned yet, but reserved by Unicode for characters that show nothing.
_RESERVED = frozenset((0x2065, *range(0xFFF0, 0xFFF9), *range(0xE0000, 0xE1000)))


def strip_invisible(text: str) -> str:
    """*text* without the characters that render as nothing (see :data:`INVISIBLE`)."""
    return text.translate(_INVISIBLE_TABLE)


def visible_text(text: str) -> str:
    """*text* reduced to what a reader sees of it.

    Like :func:`strip_invisible`, and also without every format character,
    line and paragraph separator, and code point reserved for more of them.
    """
    if text.isascii():
        return text
    return "".join(
        char for char in strip_invisible(text)
        if ord(char) not in _RESERVED and unicodedata.category(char) not in _UNSEEN_CATEGORIES
    )
