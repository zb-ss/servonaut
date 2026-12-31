"""The installer (``uv``) and the Python a release of the app installs with.

``runtime-pins.json`` names one version of each and, per system, where its
archive is and what its bytes hash to. A system whose entry is null is not
pinned: nothing is downloaded for it and connectors can't be installed there.
"""

from __future__ import annotations

import json
import platform
import re
import sys
import urllib.parse
from dataclasses import dataclass
from importlib import resources
from pathlib import Path, PurePosixPath
from typing import Any, Mapping, Optional

PINS_FILE = "runtime-pins.json"
_SCHEMA = 1
#: The systems a pin can be for.
TARGETS = (
    "linux-x64-glibc", "linux-arm64-glibc", "linux-x64-musl", "linux-arm64-musl",
    "macos-x64", "macos-arm64", "windows-x64", "windows-arm64",
)
_ARCHITECTURES = {"x86_64": "x64", "amd64": "x64", "aarch64": "arm64", "arm64": "arm64"}
_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_VERSION_RE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")


class PinsError(ValueError):
    """The pin file of this installation is damaged."""


@dataclass(frozen=True)
class UvPin:
    url: str
    sha256: str  # of the archive
    member: str  # the binary inside it
    binary_sha256: str


@dataclass(frozen=True)
class PythonPin:
    url: str
    sha256: str


@dataclass(frozen=True)
class TargetPins:
    uv: UvPin
    python: PythonPin


@dataclass(frozen=True)
class RuntimePins:
    """``uv`` and ``python`` hold the systems each is pinned for."""

    uv_version: str
    python_version: str
    uv: Mapping[str, UvPin]
    python: Mapping[str, PythonPin]

    def for_target(self, target: Optional[str]) -> Optional[TargetPins]:
        """Both pins of *target*, or None when it can't be installed on."""
        if target not in self.uv or target not in self.python:
            return None
        return TargetPins(self.uv[target], self.python[target])


def detect_target(
    system: Optional[str] = None, machine: Optional[str] = None,
    libc: Optional[str] = None, musl_loader: Optional[bool] = None,
) -> Optional[str]:
    """The target of this computer; None for one there can be no pin for.

    The arguments stand in for what would be asked of the system.
    """
    system = sys.platform if system is None else system
    architecture = _ARCHITECTURES.get((platform.machine() if machine is None else machine).lower())
    if architecture is None:
        return None
    if system == "darwin":
        return f"macos-{architecture}"
    if system == "win32":
        return f"windows-{architecture}"
    if system != "linux":
        return None
    if (platform.libc_ver()[0] if libc is None else libc) == "glibc":
        return f"linux-{architecture}-glibc"
    if any(Path("/lib").glob("ld-musl-*")) if musl_loader is None else musl_loader:
        return f"linux-{architecture}-musl"
    return None


def _require(condition: object, field: str) -> None:
    if not condition:
        raise PinsError(f"The installer pins are damaged: {field}.")


def _text(entry: Mapping[str, Any], key: str, pattern: "re.Pattern[str]", field: str) -> str:
    value = entry.get(key)
    _require(isinstance(value, str) and pattern.fullmatch(value), f"{field}.{key}")
    return value


def _url(entry: Mapping[str, Any], hosts: frozenset, field: str) -> str:
    value = entry.get("url")
    _require(isinstance(value, str), f"{field}.url")
    parts = urllib.parse.urlsplit(value)
    _require(
        parts.scheme == "https" and parts.netloc in hosts
        and not parts.query and not parts.fragment,
        f"{field}.url",
    )
    return value


def _member(entry: Mapping[str, Any], field: str) -> str:
    value = entry.get("member")
    _require(
        isinstance(value, str) and value and "\\" not in value and ":" not in value
        and not PurePosixPath(value).is_absolute() and ".." not in PurePosixPath(value).parts,
        f"{field}.member",
    )
    return value


def _section(document: Mapping[str, Any], name: str) -> tuple:
    """The version, the pinned targets and the hosts of ``uv`` or ``python``."""
    section = document.get(name)
    _require(isinstance(section, dict), name)
    version = _text(section, "version", _VERSION_RE, name)
    hosts = section.get("hosts")
    _require(isinstance(hosts, list) and all(isinstance(h, str) for h in hosts), f"{name}.hosts")
    targets = section.get("targets")
    _require(isinstance(targets, dict) and set(targets) == set(TARGETS), f"{name}.targets")
    pinned = {target: entry for target, entry in targets.items() if entry is not None}
    _require(all(isinstance(e, dict) for e in pinned.values()), f"{name}.targets")
    return version, pinned, frozenset(hosts)


def parse_pins(data: bytes) -> RuntimePins:
    """Read a pin file.

    Raises:
        PinsError: It is not one.
    """
    try:
        document = json.loads(data.decode("utf-8"))
    except (ValueError, RecursionError):
        raise PinsError("The installer pins are not readable.") from None
    _require(isinstance(document, dict) and document.get("schema_version") == _SCHEMA, "schema")
    uv_version, uv, uv_hosts = _section(document, "uv")
    python_version, python, python_hosts = _section(document, "python")
    return RuntimePins(
        uv_version, python_version,
        {
            target: UvPin(
                _url(entry, uv_hosts, target), _text(entry, "sha256", _SHA256_RE, target),
                _member(entry, target), _text(entry, "binary_sha256", _SHA256_RE, target),
            )
            for target, entry in uv.items() if entry.get("binary_sha256") is not None
        },
        {
            target: PythonPin(
                _url(entry, python_hosts, target),
                _text(entry, "sha256", _SHA256_RE, target),
            )
            for target, entry in python.items()
        },
    )


def load_pins() -> RuntimePins:
    """The pins shipped with the app."""
    try:
        data = resources.files(__package__).joinpath(PINS_FILE).read_bytes()
    except OSError as exc:
        raise PinsError("The installer pins are missing.") from exc
    return parse_pins(data)
