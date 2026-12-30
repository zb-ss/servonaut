"""The way text from a running connector enters the app.

Names, messages and descriptions come from a provider's API, so they are never
refused for a character: what may not be shown is taken out. Manifest text is
the opposite case and is refused when wrong (see :mod:`.manifest`).

Rich markup is left as it is; screens and the CLI show the result literally.
"""

from __future__ import annotations

import re

from servonaut.connectors.rules import FORBIDDEN_IN_LINES, FORBIDDEN_IN_TEXT

# What ends a line or separates words; removing these would join the words.
_BREAKS = re.compile("\r\n|[\n\x0b\x0c\r\x1c-\x1e\x85\u2028\u2029]")
_SPACES = re.compile(" {2,}")


def outside_text(value: object, limit: int) -> str:
    """*value* as one line of at most *limit* code points.

    Anything that is not a text gives an empty text.
    """
    if not isinstance(value, str):
        return ""
    line = _BREAKS.sub(" ", value).replace("\t", " ")
    line = _SPACES.sub(" ", FORBIDDEN_IN_TEXT.sub("", line))
    return line.strip(" ")[:max(limit, 0)].rstrip(" ")


def outside_lines(value: object, max_chars: int, max_lines: int) -> str:
    """Like :func:`outside_text`, keeping at most *max_lines* lines."""
    if not isinstance(value, str):
        return ""
    text = _BREAKS.sub("\n", value).replace("\t", " ")
    text = FORBIDDEN_IN_LINES.sub("", text).strip(" \n")
    kept = "\n".join(text.split("\n")[:max(max_lines, 0)])
    return kept[:max(max_chars, 0)].rstrip(" \n")
