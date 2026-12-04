"""Per-line SGR (colour and text style) parsing for Console output.

The plain text returned here is always ``inert_text(strip_ansi(line))``, the
same text the Console has always stored. Styling is returned beside it as
spans for drawing only; every other escape sequence is dropped.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass, replace
from typing import List, Optional, Tuple

from servonaut.utils.markup import inert_text
from servonaut.utils.output_filter import ANSI_SEQUENCE, strip_ansi

MAX_SPANS_PER_LINE = 256
MAX_SGR_PARAMS = 32
MAX_SGR_DIGITS = 4  # longer numbers are never a real code; int() on huge ones raises

_SGR_ONLY = re.compile(r"(?:\x1b\[|\x9b)([0-9;]*)m")


@dataclass(frozen=True)
class SgrColour:
    kind: str  # 'basic' | 'indexed' | 'rgb'
    value: Tuple[int, ...]


@dataclass(frozen=True)
class SgrStyle:
    foreground: Optional[SgrColour] = None
    background: Optional[SgrColour] = None
    bold: bool = False
    dim: bool = False
    italic: bool = False
    underline: bool = False
    reverse: bool = False


SgrSpan = Tuple[int, int, SgrStyle]

_DEFAULT_STYLE = SgrStyle()
_FLAG_ON = {1: "bold", 2: "dim", 3: "italic", 4: "underline", 7: "reverse"}
_FLAG_OFF = {23: "italic", 24: "underline", 27: "reverse"}


def _extended_colour(params: List[int], index: int) -> Tuple[Optional[SgrColour], int]:
    """Colour for a 38/48 code at *index* and the index of the next code."""
    mode = params[index + 1] if index + 1 < len(params) else None
    if mode == 5 and index + 2 < len(params):
        number = params[index + 2]
        if 0 <= number <= 15:
            return SgrColour("basic", (number,)), index + 3
        if 16 <= number <= 255:
            return SgrColour("indexed", (number,)), index + 3
        return None, index + 3
    if mode == 2 and index + 4 < len(params):
        rgb = tuple(params[index + 2:index + 5])
        if all(0 <= part <= 255 for part in rgb):
            return SgrColour("rgb", rgb), index + 5
        return None, index + 5
    return None, len(params)


def _apply_simple(style: SgrStyle, code: int) -> SgrStyle:
    """*style* after one single-number code (unknown codes change nothing)."""
    if code == 0:
        return _DEFAULT_STYLE
    if code in _FLAG_ON:
        return replace(style, **{_FLAG_ON[code]: True})
    if code == 22:
        return replace(style, bold=False, dim=False)
    if code in _FLAG_OFF:
        return replace(style, **{_FLAG_OFF[code]: False})
    if 30 <= code <= 37:
        return replace(style, foreground=SgrColour("basic", (code - 30,)))
    if 90 <= code <= 97:
        return replace(style, foreground=SgrColour("basic", (code - 90 + 8,)))
    if 40 <= code <= 47:
        return replace(style, background=SgrColour("basic", (code - 40,)))
    if 100 <= code <= 107:
        return replace(style, background=SgrColour("basic", (code - 100 + 8,)))
    if code == 39:
        return replace(style, foreground=None)
    if code == 49:
        return replace(style, background=None)
    return style


def _apply_sgr(style: SgrStyle, body: str) -> SgrStyle:
    """*style* after the parameter text of one ``ESC [ ... m`` sequence."""
    parts = body.split(";") if body else [""]
    if len(parts) > MAX_SGR_PARAMS or any(len(part) > MAX_SGR_DIGITS for part in parts):
        return style
    params = [int(part) if part else 0 for part in parts]
    index = 0
    while index < len(params):
        code = params[index]
        if code in (38, 48):
            colour, index = _extended_colour(params, index)
            if colour is not None:
                field = "foreground" if code == 38 else "background"
                style = replace(style, **{field: colour})
            continue
        style = _apply_simple(style, code)
        index += 1
    return style


def _add_span(spans: List[SgrSpan], start: int, end: int, style: SgrStyle) -> None:
    if spans and spans[-1][1] == start and spans[-1][2] == style:
        spans[-1] = (spans[-1][0], end, style)
    elif len(spans) < MAX_SPANS_PER_LINE:
        spans.append((start, end, style))


def parse_sgr_segments(text: str) -> Tuple[str, str, Tuple[SgrSpan, ...]]:
    """``strip_ansi(text)``, its inert plain text and the SGR spans over that text.

    One tokenising pass over *text*; the stripped text is the pieces between
    the sequences joined, which is exactly what ``strip_ansi`` returns.
    """
    style = _DEFAULT_STYLE
    spans: List[SgrSpan] = []
    pieces: List[str] = []
    chunks: List[str] = []
    offset = 0
    position = 0
    for match in ANSI_SEQUENCE.finditer(text):
        start = match.start()
        if start > position:
            piece = text[position:start]
            pieces.append(piece)
            chunk = inert_text(piece)
            chunks.append(chunk)
            if style != _DEFAULT_STYLE:
                _add_span(spans, offset, offset + len(chunk), style)
            offset += len(chunk)
        position = match.end()
        sequence = match.group()
        if sequence[-1] == "m":
            sgr = _SGR_ONLY.fullmatch(sequence)
            if sgr:
                style = _apply_sgr(style, sgr.group(1))
    if position < len(text):
        piece = text[position:]
        pieces.append(piece)
        chunk = inert_text(piece)
        chunks.append(chunk)
        if style != _DEFAULT_STYLE:
            _add_span(spans, offset, offset + len(chunk), style)
    stripped = "".join(pieces)
    plain = inert_text(stripped)
    if "".join(chunks) != plain:  # a CR LF pair split by a sequence
        return stripped, plain, ()
    return stripped, plain, tuple(spans)


def parse_sgr_line(text: str) -> Tuple[str, Tuple[SgrSpan, ...]]:
    """The inert plain text of *text* and the SGR spans over that text."""
    _, plain, spans = parse_sgr_segments(text)
    return plain, spans


# A redacted value is replaced as a whole token: colour never survives on the
# part a placeholder happens to share with the real value (a shared prefix such
# as "10." would hint at the real one).
_TOKEN_BOUNDARY = frozenset(" \t\n\r\"'`()[]{}<>,;=|")


def _changed_region(before: str, after: str) -> Tuple[int, int]:
    """Start and end in *before* of the region redaction replaced, at token edges."""
    limit = min(len(before), len(after))
    prefix = 0
    while prefix < limit and before[prefix] == after[prefix]:
        prefix += 1
    suffix = 0
    while suffix < limit - prefix and before[-1 - suffix] == after[-1 - suffix]:
        suffix += 1
    start = prefix
    # Widen only when the change begins or ends inside a token.
    if start < len(before) and before[start] not in _TOKEN_BOUNDARY:
        while start > 0 and before[start - 1] not in _TOKEN_BOUNDARY:
            start -= 1
    end = len(before) - suffix
    if end > 0 and before[end - 1] not in _TOKEN_BOUNDARY:
        while end < len(before) and before[end] not in _TOKEN_BOUNDARY:
            end += 1
    return start, end


def remap_spans(spans: Tuple[SgrSpan, ...], before: str, after: str) -> Tuple[SgrSpan, ...]:
    """*spans* of *before* moved onto *after*, with no colour over the changed region."""
    if before == after:
        return spans
    start_changed, end_changed = _changed_region(before, after)
    delta = len(after) - len(before)
    result: List[SgrSpan] = []
    for start, end, style in spans:
        if start < start_changed:
            result.append((start, min(end, start_changed), style))
        if end > end_changed:
            result.append((max(start, end_changed) + delta, end + delta, style))
    return tuple(result)


def _channel_luminance(channel: int) -> float:
    value = channel / 255
    return value / 12.92 if value <= 0.03928 else math.pow((value + 0.055) / 1.055, 2.4)


def _luminance(colour: Tuple[int, int, int]) -> float:
    red, green, blue = (_channel_luminance(part) for part in colour)
    return 0.2126 * red + 0.7152 * green + 0.0722 * blue


def contrast_ratio(first: Tuple[int, int, int], second: Tuple[int, int, int]) -> float:
    """WCAG contrast ratio of two RGB colours (1.0 to 21.0)."""
    high, low = sorted((_luminance(first), _luminance(second)), reverse=True)
    return (high + 0.05) / (low + 0.05)
