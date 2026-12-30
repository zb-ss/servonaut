"""Remove secrets, in the usual encodings, from everything that leaves.

``scrubber.add(token)`` once, ``scrubber.clean(text)`` before the text goes out.
"""

from __future__ import annotations

import base64
import json
import re
import threading
from collections import deque
from collections.abc import Callable, Iterator
from typing import Any, TextIO
from urllib.parse import quote, quote_plus

REDACTED = "***"
# Shorter values would match ordinary text everywhere.
_MIN_SECRET = 4
_MIN_DERIVED = 8
# Values made per request (signatures) are kept only for a while.
_PASSING_KEPT = 32
_DEPTH_MAX = 20
_PERCENT = re.compile(r"%[0-9A-F]{2}")
_BREAKS = re.compile("[\t\n\r\u2028\u2029]+")
_CONTROLS = re.compile("[\x00-\x1f\x7f-\x9f\ud800-\udfff]")


def _base64_forms(data: bytes) -> set[str]:
    """``data`` in base64, also when it is only a part of a longer encoded text."""
    found: set[str] = set()
    for encode in (base64.b64encode, base64.urlsafe_b64encode):
        full = encode(data).decode("ascii")
        found.update((full, full.rstrip("=")))
        for offset, skip in ((0, 0), (1, 2), (2, 3)):
            shifted = encode(b"\0" * offset + data).decode("ascii").rstrip("=")
            # The last character also holds bits of what follows.
            end = len(shifted) - (1 if (offset + len(data)) % 3 else 0)
            found.add(shifted[skip:end])
    return found


def _url_forms(text: str) -> set[str]:
    # A variable of bytes that are no UTF-8 must not stop the connector.
    upper = {
        quote(text, safe="", errors="replace"), quote(text, errors="replace"),
        quote_plus(text, errors="replace"),
    }
    return upper | {_PERCENT.sub(lambda match: match.group().lower(), item) for item in upper}


def _forms(value: str) -> set[str]:
    """Every way ``value`` is looked for."""
    data = value.encode("utf-8", "surrogatepass")
    derived = _base64_forms(data)
    derived.update((data.hex(), data.hex().upper()))
    derived.update(json.dumps(value, ensure_ascii=flag)[1:-1] for flag in (True, False))
    for item in (value, *list(derived)):
        derived.update(_url_forms(item))
    return {value} | {item for item in derived if len(item) >= _MIN_DERIVED}


def _binary_forms(data: bytes) -> set[str]:
    """The ways bytes that are not text can be written as text."""
    found = _base64_forms(data) | {data.hex(), data.hex().upper()}
    return {item for item in found if len(item) >= _MIN_DERIVED}


def _parts(value: str) -> set[str]:
    """A secret, and each longer line of one that has several."""
    lines = {line.strip() for line in value.splitlines()}
    long_lines = {line for line in lines if len(line) >= _MIN_DERIVED}
    return {item for item in {value, value.strip()} | long_lines if len(item) >= _MIN_SECRET}


def _texts(value: Any, depth: int = 0) -> Iterator[str]:
    """Every text in plain data."""
    if depth > _DEPTH_MAX:
        raise ValueError("The data is nested too deeply.")
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from _texts(item, depth + 1)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _texts(item, depth + 1)
    elif not (value is None or isinstance(value, (bool, int, float))):
        raise TypeError("Only text, numbers, true or false, lists and tables can be sent.")


def _copied(value: Any, clean: Callable[[str], str]) -> Any:
    """The same data with ``clean`` applied to texts that can be sent."""
    if isinstance(value, str):
        return clean(value.encode("utf-8", "replace").decode("utf-8"))
    if isinstance(value, dict):
        return {_copied(str(k), clean): _copied(v, clean) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_copied(item, clean) for item in value]
    return value


class Scrubber:
    """The secrets known so far."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._values: set[str] = set()
        self._fixed: set[str] = set()
        self._passing: deque[set[str]] = deque(maxlen=_PASSING_KEPT)
        self._ordered: tuple[str, ...] | None = None

    def add(self, value: str | bytes) -> None:
        """Remove ``value`` from now on."""
        if isinstance(value, (bytes, bytearray)):
            value = self._add_bytes(bytes(value))
        if not isinstance(value, str) or value in self._values:
            return
        with self._lock:
            self._values.add(value)
            for part in _parts(value):
                self._fixed |= _forms(part)
            self._ordered = None

    def _add_bytes(self, data: bytes) -> str | None:
        """Bytes that are text are hidden as text; gives that text."""
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError:
            with self._lock:
                self._fixed |= _binary_forms(data)
                self._ordered = None
            return None

    def add_passing(self, value: str) -> None:
        """Like :meth:`add`, for a value that only one request has."""
        if len(value) < _MIN_SECRET:
            return
        forms = _forms(value)
        with self._lock:
            if forms in self._passing:  # sent with every request: kept once
                return
            self._passing.append(forms)
            self._ordered = None

    def _needles(self) -> tuple[str, ...]:
        with self._lock:
            if self._ordered is None:
                every = self._fixed.union(*self._passing)
                self._ordered = tuple(sorted(every, key=len, reverse=True))
            return self._ordered

    def clean(self, text: str) -> str:
        """``text`` without any known secret."""
        for needle in self._needles():
            if needle in text:
                text = text.replace(needle, REDACTED)
        return text

    def line(self, text: str, limit: int) -> str:
        """``text`` as one clean line of at most ``limit`` characters."""
        # Cleaned before and after: removing a character can join a secret.
        flat = _BREAKS.sub(" ", self.clean(text))
        return self.clean(_CONTROLS.sub("", flat))[:limit].strip()

    def data(self, value: Any) -> Any:
        """A copy of plain data with every text cleaned."""
        # One search through everything at once: field by field costs much
        # more, and nearly all data holds no secret.
        joined = "\x00".join(_texts(value))
        hit = any(needle in joined for needle in self._needles())
        return _copied(value, self.clean if hit else str)


class ScrubbingStream:
    """A text stream that cleans what is written to it."""

    def __init__(self, stream: TextIO, secrets: Scrubber) -> None:
        self._stream = stream
        self._secrets = secrets

    def write(self, text: str) -> int:
        self._stream.write(self._secrets.clean(text))
        return len(text)

    def writelines(self, lines: list[str]) -> None:
        self.write("".join(lines))

    def __getattr__(self, name: str) -> Any:
        if name == "buffer":  # raw bytes would go around the cleaning
            raise AttributeError(name)
        return getattr(self._stream, name)


#: One per process: a process serves one account.
scrubber = Scrubber()
