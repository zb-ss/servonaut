"""The lock file of a connector: every dependency, pinned and hashed.

The file is a third party's, so only this narrow shape is read, and the
installer never gets its bytes: it reads what :func:`write_requirements` writes
from the pins::

    name==version ; marker \\
        --hash=sha256:<64 hex> \\
        --hash=sha256:<64 hex>

LF line ends, the marker optional, no comments, blank lines or options. A name
may stand more than once, as in a lock for several systems, when every pin of
it has a marker and no two have the same version. Should two of them apply on
one computer, the installer refuses and nothing is installed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path, PurePath
from typing import Dict, Iterable, List, Tuple

from servonaut.connectors import rules

LOCK_MAX_BYTES = 1_048_576
_MAX_NAME = _MAX_VERSION = 64
_MAX_MARKER = 300
_MAX_HASHES = 1000  # one a file: some packages have more than 150

TOO_LARGE = "lock_too_large"
UNREADABLE = "lock_unreadable"
INVALID = "lock_invalid"

_HASH_START = " \\\n    --hash=sha256:"
_PIN_RE = re.compile(
    r"(?P<name>[a-z0-9]+(?:-[a-z0-9]+)*)"
    r"==(?P<version>[0-9][0-9A-Za-z.+!]*)"
    r"(?: ; (?P<marker>[^\n\\]+?))?"
    r"(?P<hashes>(?: \\\n {4}--hash=sha256:[0-9a-f]{64})+)\n"
)
# Words with single spaces between them; nothing that could start an option or
# a comment on the installer's line.
_MARKER_WORD = r"[A-Za-z0-9_.'\"()<>=!~,]+"
_MARKER_RE = re.compile(rf"{_MARKER_WORD}(?: {_MARKER_WORD})*")
# Every quoted string is closed, or it would swallow what follows it.
_QUOTES_RE = re.compile(r"(?:[^'\"]|'[^']*'|\"[^\"]*\")*")
_SHA256_RE = re.compile(r"[0-9a-f]{64}")


class LockError(ValueError):
    """A lock file that is not used.

    Attributes:
        code: ``lock_too_large``, ``lock_unreadable`` or ``lock_invalid``.
    """

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class Pin:
    """One dependency at one version, with the files that may satisfy it."""

    name: str
    version: str
    marker: str
    hashes: Tuple[str, ...]


def _invalid(line: int) -> LockError:
    return LockError(INVALID, f"Line {line} of the lock file is not a pinned, hashed package.")


def _decode(data: bytes) -> str:
    if len(data) > LOCK_MAX_BYTES:
        raise LockError(TOO_LARGE, f"The lock file is larger than {LOCK_MAX_BYTES} bytes.")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise LockError(UNREADABLE, "The lock file is not UTF-8 text.") from None
    if text.startswith("\ufeff"):
        raise LockError(UNREADABLE, "The lock file starts with a byte-order mark.")
    return text


def _is_marker(marker: str) -> bool:
    return (
        len(marker) <= _MAX_MARKER
        and _MARKER_RE.fullmatch(marker) is not None
        and _QUOTES_RE.fullmatch(marker) is not None
    )


def _pin(found: "re.Match[str]", line: int) -> Pin:
    name, version, marker = found["name"], found["version"], found["marker"]
    hashes = tuple(found["hashes"].split(_HASH_START)[1:])
    if (
        len(name) > _MAX_NAME or len(version) > _MAX_VERSION
        or len(hashes) > _MAX_HASHES
        or (marker is not None and not _is_marker(marker))
    ):
        raise _invalid(line)
    return Pin(name, version, marker or "", hashes)


def _may_follow(pin: Pin, earlier: List[Pin]) -> bool:
    """Whether *pin* may stand beside the *earlier* pins of its name."""
    return not earlier or (
        bool(pin.marker)
        and all(other.marker and other.version != pin.version for other in earlier)
    )


def parse_lock(data: bytes, *, max_pins: int) -> Tuple[Pin, ...]:
    """The pins of the lock file *data*, in file order.

    Raises:
        LockError: The file is too large, not text, or holds anything but
            pinned and hashed packages, or repeats a name without markers that
            tell its versions apart.
    """
    text = _decode(data)
    pins: List[Pin] = []
    names: Dict[str, List[Pin]] = {}
    position, line = 0, 1
    while position < len(text):
        found = _PIN_RE.match(text, position)
        if found is None:
            raise _invalid(line)
        pin = _pin(found, line)
        earlier = names.setdefault(pin.name, [])
        if not _may_follow(pin, earlier) or len(pins) >= max_pins:
            raise _invalid(line)
        earlier.append(pin)
        pins.append(pin)
        position = found.end()
        line += found.group().count("\n")
    return tuple(pins)


def _requirement(name: str, marker: str, hashes: Iterable[str]) -> str:
    condition = f" ; {marker}" if marker else ""
    hashed = "".join(f" --hash=sha256:{value}" for value in hashes)
    return f"{name}{condition}{hashed}\n"


def normalised(name: str) -> str:
    """As an installer compares names (PEP 503): ``a__b`` is ``a-b``."""
    return re.sub(r"[-_.]+", "-", name).lower().strip("-")


def write_requirements(pins: Iterable[Pin], wheel_path: Path, wheel_sha256: str) -> str:
    """What the installer reads: one line a pin, then the connector's own wheel.

    Args:
        wheel_path: The absolute path of the verified wheel; its name begins
            with the connector's package.

    Raises:
        LockError: A pin names the connector's own package.
        ValueError: The path is not absolute or not a wheel's, or the hash is
            not a SHA-256.
    """
    module = PurePath(wheel_path).name.split("-", 1)[0]
    if not rules.MODULE_NAME_RE.fullmatch(module) or not _SHA256_RE.fullmatch(wheel_sha256):
        raise ValueError("not a verified wheel")
    own = normalised(module)
    lines = []
    for pin in pins:
        if normalised(pin.name) == own:
            raise LockError(INVALID, "The lock file pins the connector's own package.")
        lines.append(_requirement(f"{pin.name}=={pin.version}", pin.marker, pin.hashes))
    wheel = f"{module} @ {PurePath(wheel_path).as_uri()}"
    lines.append(_requirement(wheel, "", [wheel_sha256]))
    return "".join(lines)
