"""The generated test language.

It needs no catalogue file and shows at a glance which text on screen passes
through translation: letters are accented, text is about 40% longer, and each
message is wrapped in ⟦ ⟧.
"""

from __future__ import annotations

import re

from ._fill import PLACEHOLDER_PATTERN
from ._verdict import MARKUP_TOKEN

TEST_LANGUAGE = "x-test"

_GROWTH = 0.4
_PADDING_GROUP = 5

_ACCENTS = str.maketrans(
    "abcdeghiklnorstuwyzACDEGHIKLNORSTUWYZ",
    "áƀçðéĝĥíķļñöŕšţûŵýžÁÇÐÉĜĤÍĶĻÑÖŔŠŢÛŴÝŽ",
)

# Parts that must reach the screen unchanged, including everything the verdict
# on a translation compares.
_KEEP = re.compile(
    rf"""(
        \{{\{{ | \}}\}}
      | \\*{PLACEHOLDER_PATTERN.replace("(", "(?:")}
      | {MARKUP_TOKEN.replace("(", "(?:")}
      | `[^`]*`
      | \n
    )""",
    re.VERBOSE | re.DOTALL,
)


def _padding(length: int) -> str:
    """Return filler of ``length`` cells, in short groups so lines still wrap."""
    filler = ""
    while len(filler) < length:
        filler += " " + "~" * min(_PADDING_GROUP - 1, max(1, length - len(filler) - 1))
    return filler


def pseudo(message: str) -> str:
    """Return the test-language form of an English message."""
    parts = _KEEP.split(message)
    # re.split puts the kept parts at the odd positions.
    plain = parts[::2]
    parts[::2] = [part.translate(_ACCENTS) for part in plain]
    extra = round(sum(len(part) for part in plain) * _GROWTH)
    return f"⟦{''.join(parts)}{_padding(extra)}⟧"


class PseudoCatalogue:
    """Answers the gettext calls with generated text."""

    def gettext(self, message: str) -> str:
        return pseudo(message)

    def ngettext(self, one: str, many: str, count: int) -> str:
        return pseudo(one if count == 1 else many)

    def pgettext(self, context: str, message: str) -> str:
        return pseudo(message)
