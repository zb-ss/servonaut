"""Literal, case-insensitive output filter for Console tabs."""
from __future__ import annotations

import re
from typing import List, Optional, Sequence, Tuple

# String sequences: OSC (window titles, OSC 8 hyperlinks) ends with BEL or ST;
# DCS (sixel and friends), SOS, PM and APC end with ST only. A string with no
# terminator runs to the end of the line, or to the next introducer (which
# aborts it, as in a terminal). Every body excludes all introducers and the
# terminators, so a body is never rescanned from another start position and
# nothing here can backtrack: matching is linear on any input.
_INTRODUCERS = "\x1b\x9b\x9d\x90\x98\x9e\x9f"
_ANSI_SEQUENCE = re.compile(
    r"(?:\x1b\]|\x9d)[^\x07\x9c" + _INTRODUCERS + r"]*(?:\x07|\x1b\\|\x9c)?"
    r"|(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[^\x9c" + _INTRODUCERS + r"]*(?:\x1b\\|\x9c)?"
    r"|(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]"
    r"|\x1b[()*+][0-9A-Za-z]"
    r"|\x1b[@-Z\\-_=>78]"
)
ANSI_SEQUENCE = _ANSI_SEQUENCE
_HAS_INTRODUCER = re.compile("[" + _INTRODUCERS + "]")

# bash -i job-control noise is not the command's output.
_SHELL_NOISE = ("no job control", "terminal process group")


def strip_ansi(text: str) -> str:
    """*text* without CSI (colours, cursor moves), OSC (titles, links) and DCS/SOS/PM/APC strings.

    Cosmetic only: nested input can leave a live sequence behind, so the result
    must always go through ``inert_text`` before it is displayed.
    """
    if not _HAS_INTRODUCER.search(text):
        return text
    return _ANSI_SEQUENCE.sub("", text)


def is_shell_noise(line: str) -> bool:
    """True for the interactive shell's own job-control warnings."""
    return any(noise in line for noise in _SHELL_NOISE)


class OutputFilter:
    """Matches lines against a query used literally (never as a regex)."""

    def __init__(self, query: str) -> None:
        self.query = query
        self._needle = query.lower()

    @property
    def active(self) -> bool:
        return bool(self.query)

    def matches(self, line: str) -> bool:
        return self.active and self._needle in line.lower()

    def spans(self, line: str) -> List[Tuple[int, int]]:
        """Match ranges in *line* (empty when lower-casing would shift offsets)."""
        hay = line.lower()
        if not self.active or len(hay) != len(line) or len(self._needle) != len(self.query):
            return []
        result: List[Tuple[int, int]] = []
        start = hay.find(self._needle)
        while start != -1:
            result.append((start, start + len(self._needle)))
            start = hay.find(self._needle, start + len(self._needle))
        return result

    def visible(self, lines: Sequence[str], only_matching: bool) -> List[str]:
        if only_matching and self.active:
            return [line for line in lines if self.matches(line)]
        return list(lines)

    def counts(self, lines: Sequence[str]) -> Tuple[int, int]:
        return sum(1 for line in lines if self.matches(line)), len(lines)

    def count_text(self, lines: Sequence[str]) -> str:
        matching, total = self.counts(lines)
        return f'{matching:,} of {total:,}'

    def hidden_text(self, lines: Sequence[str]) -> str:
        if not self.active:
            return ''
        matching, total = self.counts(lines)
        hidden = total - matching
        if hidden <= 0:
            return ''
        noun = 'line' if hidden == 1 else 'lines'
        return f'{hidden:,} {noun} hidden by the filter'


class MatchCursor:
    """Index of the current match, stepping with wrap-around (n / N)."""

    def __init__(self) -> None:
        self.current: Optional[int] = None

    def next(self, matching_indexes: Sequence[int]) -> Optional[int]:
        if not matching_indexes:
            self.current = None
            return None
        later = [i for i in matching_indexes if self.current is None or i > self.current]
        self.current = later[0] if later else matching_indexes[0]
        return self.current

    def previous(self, matching_indexes: Sequence[int]) -> Optional[int]:
        if not matching_indexes:
            self.current = None
            return None
        earlier = [i for i in matching_indexes if self.current is None or i < self.current]
        self.current = earlier[-1] if earlier else matching_indexes[-1]
        return self.current
