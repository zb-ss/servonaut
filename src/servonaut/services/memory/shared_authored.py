"""Authored memory a team shares (notes and findings), normalised for use.

A teammate's notes and findings are written by someone else and are not
validated on the way in, so nothing here takes a record's shape on trust:
wrong types become empty values, and text meant for a model or a one-line
label is reduced to something that cannot forge structure around it.

Pure functions, no IO and no UI.
"""
from __future__ import annotations

import math
import re
import unicodedata
from typing import Any, Dict, List, Optional

from servonaut.utils.terminal_output import strip_controls

#: Longest one-line label (a team name) that may be shown or sent to a model.
LABEL_CAP = 80
#: Longest finding title handed to a model.
TITLE_CAP = 200
#: Most tags of one finding handed to a model, and the longest of them.
TAG_COUNT_CAP = 10
TAG_CAP = 40
#: Longest timestamp or reference (``created_at``, ``superseded_by``) handed on.
STAMP_CAP = 64
#: Longest finding body handed to a model.
BODY_CAP = 4000

#: Bounds on what one teammate-written value may carry: the longest string,
#: the most items of a list or keys of a mapping, and how deep values may
#: nest. Past the depth a value is replaced by an ellipsis, so a deeply nested
#: payload can neither fill an answer (indentation grows with depth) nor
#: depend on the interpreter's recursion limit.
TEAM_STRING_CAP = 2000
TEAM_ITEMS_CAP = 200
TEAM_DEPTH_CAP = 8

#: Characters that render as nothing or as blank: zero-width spaces and
#: joiners, word joiner and invisible operators, byte-order mark, soft hyphen,
#: combining grapheme joiner, Hangul fillers, Khmer inherent vowels,
#: Mongolian variation selectors, variation selectors and the braille blank.
_INVISIBLE = (
    "\u00ad\u034f\u115f\u1160\u17b4\u17b5\u180b\u180c\u180d\u180e\u180f"
    "\u200b\u200c\u200d\u200e\u200f\u2060\u2061\u2062\u2063\u2064"
    "\u2800\u3164\ufeff\uffa0"
    + "".join(chr(c) for c in range(0xFE00, 0xFE10))
)
#: Variation selectors beyond the Basic Multilingual Plane.
_INVISIBLE_SUPPLEMENT = range(0xE0100, 0xE01F0)


def _mark_ranges() -> str:
    """Every combining mark (categories Mn and Me) as regex class ranges.

    Read from the Unicode tables once, at import: marks live in the planes
    scanned here (the variation selectors above them are invisible already).
    """
    ranges: List[List[int]] = []
    for code in (*range(0x1F000), *range(0xE0000, 0xE1000)):
        if unicodedata.category(chr(code)) in ("Mn", "Me"):
            if ranges and ranges[-1][1] == code - 1:
                ranges[-1][1] = code
            else:
                ranges.append([code, code])
    return "".join(
        re.escape(chr(a)) if a == b else f"{re.escape(chr(a))}-{re.escape(chr(b))}"
        for a, b in ranges
    )


#: Combining marks: between ``<``, ``/`` and a word, or inside a marker, they
#: hide nothing a reader would miss, so the tag and marker checks skip them.
COMBINING_MARKS = _mark_ranges()
_COMBINING = COMBINING_MARKS
_GAP = f"[\\s{_INVISIBLE}{_COMBINING}\U000E0000-\U000E0FFF]*"

#: ``<CONTEXT`` or ``</CONTEXT`` (case-insensitive, also with spaces or
#: invisible characters between ``<``, ``/`` and the word): the opener of the
#: tag that frames a memory block. Only the opener matters for a break-out.
CONTEXT_OPENER_RE = re.compile(f"<{_GAP}(/?){_GAP}CONTEXT", flags=re.IGNORECASE)

_WHITESPACE = re.compile(r"\s+")


def neutralise_context_tags(text: str) -> str:
    """*text* with ``<CONTEXT`` and ``</CONTEXT`` made inert (``&lt;CONTEXT``)."""
    return CONTEXT_OPENER_RE.sub(lambda m: "&lt;" + m.group(1) + "CONTEXT", text)


_INVISIBLE_TABLE = {
    **{ord(ch): None for ch in _INVISIBLE},
    **{code: None for code in _INVISIBLE_SUPPLEMENT},
}


def strip_invisible(text: str) -> str:
    """*text* without the characters that render as nothing (see :data:`_INVISIBLE`)."""
    return text.translate(_INVISIBLE_TABLE)


def clean_text(text: Any) -> str:
    """Teammate text with only characters that show what they are.

    Normalised (NFKC, so look-alike characters become the plain ones the
    checks know), then control, format and invisible or blank characters
    removed (line breaks and tabs kept). Used for notes, finding titles and
    tags, and labels before they are checked or shown.
    """
    import unicodedata

    if not isinstance(text, str):
        return ""
    normal = strip_invisible(unicodedata.normalize("NFKC", text))
    # Control, format and unassigned characters (the unassigned ones include
    # code points reserved as invisible, such as U+2065 and U+FFF0-U+FFF8).
    return "".join(
        ch for ch in normal
        if ch in "\n\t" or unicodedata.category(ch) not in ("Cc", "Cf", "Cn")
    )


def inert_note_lines(text: Any) -> str:
    """Notes text made safe to place in a model's context, one quoted line each.

    Normalised (NFKC, so look-alike characters become the plain ones the
    checks know), invisible and control characters removed, every line
    prefixed with ``> `` (so a line can never read as a marker, a heading or
    a turn of the conversation), and ``<CONTEXT`` neutralised.
    """
    import unicodedata

    if not isinstance(text, str):
        return ""
    lines = [strip_controls(line).rstrip() for line in clean_text(text).splitlines()]
    return neutralise_context_tags("\n".join(f"> {line}" for line in lines if line.strip()))


def one_line(text: Any, cap: int) -> str:
    """*text* as a single line: controls stripped, whitespace collapsed, capped."""
    spaced = _WHITESPACE.sub(" ", clean_text(text))
    line = strip_controls(spaced).strip()
    return line if len(line) <= cap else line[: max(cap - 1, 0)].rstrip() + "…"


def safe_label(text: Any, cap: int = LABEL_CAP) -> str:
    """*text* (a team name) as an inert one-line label.

    Control and bidirectional characters are removed (terminal escapes, line
    breaks), whitespace is collapsed, ``<CONTEXT`` is neutralised, and quotes
    and brackets are replaced so the label cannot close a quoted attribute or
    be read as markup or a bracketed marker.
    """
    line = one_line(text, cap)
    line = line.replace('"', "'").replace("`", "'").replace("[", "(").replace("]", ")")
    return neutralise_context_tags(line)


def _text_or_none(value: Any) -> Optional[str]:
    return value if isinstance(value, str) and value else None


def _finite_confidence(value: Any) -> Optional[float]:
    """*value* as a finite number, or ``None`` (a finding's confidence is untrusted).

    ``float()`` of a huge integer raises ``OverflowError``, and NaN or
    Infinity must never be emitted (they are not valid JSON), so neither
    reaches a reader.
    """
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return number if math.isfinite(number) else None


def truncate(text: str, cap: int) -> str:
    """*text* cut to *cap* characters, with an ellipsis when it was longer."""
    return text if len(text) <= cap else text[: max(cap - 1, 0)].rstrip() + "…"


def stamp_text(value: Any) -> str:
    """A timestamp or reference as an inert one-line value of bounded length."""
    if not isinstance(value, str):
        return ""
    # Neutralised first (it can lengthen the text), cut to the cap last.
    return truncate(neutralise_context_tags(one_line(value, STAMP_CAP * 2)), STAMP_CAP)


def shared_notes_text(module: Optional[Dict[str, Any]]) -> str:
    """The notes text of a shared ``annotations`` module (``""`` if none)."""
    if not isinstance(module, dict):
        return ""
    content = module.get("content")
    if not isinstance(content, str):
        observed = module.get("observed")
        content = observed.get("note") if isinstance(observed, dict) else None
    return content if isinstance(content, str) else ""


def display_record(record: Any, *, team: str = "") -> Optional[Dict[str, Any]]:
    """*record* in the shape the panels read, or ``None`` when it is not a finding.

    Findings a team shares are written by someone else and not validated on
    the way in, so every field is checked: wrong types become empty values
    instead of breaking the screen.
    """
    if isinstance(record, str) and record.strip():
        record = {"title": record}
    if not isinstance(record, dict):
        return None
    confidence = _finite_confidence(record.get("confidence"))
    tags = record.get("tags")
    return {
        "id": _text_or_none(record.get("id")) or "",
        "title": str(record.get("title") or "") or "(untitled)",
        "body": record.get("body") if isinstance(record.get("body"), str) else "",
        "source": _text_or_none(record.get("source")) or "unknown",
        "confidence": confidence,
        "tags": [t for t in tags if isinstance(t, str)] if isinstance(tags, list) else [],
        "created_at": _text_or_none(record.get("created_at")) or "",
        "updated_at": _text_or_none(record.get("updated_at")) or "",
        "superseded_by": _text_or_none(record.get("superseded_by")),
        "shared_by": team,
    }


def shared_findings(module: Optional[Dict[str, Any]], team: str) -> List[Dict[str, Any]]:
    """The findings of a shared ``findings`` module, as display records."""
    if not isinstance(module, dict) or not isinstance(module.get("findings"), list):
        return []
    found = (display_record(record, team=team) for record in module["findings"])
    return [record for record in found if record is not None]


def model_finding(record: Any, team: str, scrub: bool = False) -> Optional[Dict[str, Any]]:
    """A teammate's finding as a record that is safe to hand to a model.

    Returns ``None`` when *record* is not a finding. The title is one line of
    at most :data:`TITLE_CAP` characters; tags are short strings (at most
    :data:`TAG_COUNT_CAP` of them); the body is at most :data:`BODY_CAP`
    characters; ``shared_by`` is the team's label. With *scrub* the title and
    body are redacted first, whole, so a secret spread over lines (a key
    block) is matched before anything is cut.
    """
    shown = display_record(record, team=safe_label(team))
    if shown is None:
        return None
    if scrub:
        from servonaut.services.memory.redaction import default_redactor

        shown["title"] = default_redactor(shown["title"])
        shown["body"] = default_redactor(shown["body"])
    shown["title"] = one_line(shown["title"], TITLE_CAP) or "(untitled)"
    shown["id"] = one_line(shown["id"], TAG_CAP * 2)
    shown["source"] = one_line(shown["source"], TAG_CAP) or "unknown"
    tags = (one_line(t, TAG_CAP) for t in shown["tags"])
    shown["tags"] = [t for t in tags if t][:TAG_COUNT_CAP]
    shown["body"] = truncate(clean_text(shown["body"]), BODY_CAP)
    for key in ("created_at", "updated_at"):
        shown[key] = stamp_text(shown[key])
    shown["superseded_by"] = stamp_text(shown["superseded_by"]) or None
    return shown


def bounded_value(value: Any, depth: int = 0) -> Any:
    """*value* with every string, list and mapping bounded (see the caps above)."""
    if isinstance(value, str):
        return value if len(value) <= TEAM_STRING_CAP else value[: TEAM_STRING_CAP - 1] + "…"
    if isinstance(value, (list, tuple)):
        if depth >= TEAM_DEPTH_CAP:
            return "…"
        return [bounded_value(item, depth + 1) for item in list(value)[:TEAM_ITEMS_CAP]]
    if isinstance(value, dict):
        if depth >= TEAM_DEPTH_CAP:
            return "…"
        return {
            (key if isinstance(key, str) else str(key))[:80]: bounded_value(item, depth + 1)
            for key, item in list(value.items())[:TEAM_ITEMS_CAP]
        }
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        # A huge integer cannot be written as JSON text at all.
        return value if value.bit_length() <= 63 else "…"
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    return str(value)[:TEAM_STRING_CAP]
