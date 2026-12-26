"""Build a connector as the registry packs it: the wheel, the lock and both hashes.

Files are read and written; nothing of the project is executed and nothing is
taken from the network. So the lock of a project with dependencies has to be
there already.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import secrets
import sys
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import List, Mapping, Optional, Set, Tuple
from urllib.parse import urlsplit

from servonaut import get_version
from servonaut.config.schema import AppConfig
from servonaut.connectors.install.pins import PinsError, load_pins
from servonaut.connectors.limits import MarketLimits, market_limits_from
from servonaut.connectors.manifest import Manifest, load_manifest
from servonaut.connectors.market.lockfile import LockError, normalised, parse_lock
from servonaut.connectors.market.wheel import WheelError, check_built_wheel
from servonaut.connectors.packer import (
    LOCK_FILE,
    Packed,
    pack_files,
    read_folder,
)
from servonaut.connectors.suite.project import PLACEHOLDER_SOURCE, find_project
from servonaut.connectors.titles import title_problem

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover - exercised on Python 3.10 only
    import tomli as tomllib

OUTPUT_FOLDER = "dist"
_MAKE_LOCK = (
    "uv pip compile pyproject.toml --universal --generate-hashes --no-annotate "
    f"--no-header -o {LOCK_FILE}"
)
_REQUIREMENT_NAME = re.compile(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
_TOO_LARGE = ("too_many_files", "unpacks_too_large")
# A private key, or what an editor or Python leaves beside the sources.
_UNWANTED = re.compile(r"(.*/)?(id_(rsa|dsa|ecdsa|ed25519)|[^/]*\.(pem|key|p12|pfx|pyc|orig))")


class BuildError(Exception):
    """Why a project can't be built, in words for the author."""


@dataclass(frozen=True)
class Built:
    wheel: Path
    size: int
    submission: str  # the text of the submission file, with both hashes
    made_lock: bool
    warnings: Tuple[str, ...]


def _project_table(root: Path) -> Mapping:
    path = root / "pyproject.toml"
    if not path.is_file():
        return {}
    try:
        table = tomllib.loads(path.read_text(encoding="utf-8")).get("project", {})
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise BuildError("pyproject.toml can't be read. Correct it.") from exc
    return table if isinstance(table, dict) else {}


def _dependencies(root: Path) -> Tuple[List[str], bool]:
    """The names a lock has to pin, and whether the project needs anything."""
    table = _project_table(root)
    declared = table.get("dependencies", [])
    if not isinstance(declared, list):
        raise BuildError("project.dependencies in pyproject.toml is not a list.")
    needed = "dependencies" in table.get("dynamic", [])
    names = []
    for line in map(str, declared):
        found = _REQUIREMENT_NAME.match(line)
        name = found[1] if found else line
        if "@" in line.partition(";")[0]:
            raise BuildError(
                f"The dependency {name} comes from a path or an address. A lock file "
                "pins packages of PyPI only; name it by its version there."
            )
        needed = True
        # One with a marker may apply nowhere and then stands in no lock.
        if ";" not in line:
            names.append(normalised(name))
    return names, needed


def _pinned(lock: bytes, limits: MarketLimits) -> Set[str]:
    """The names *lock* pins, read as the app reads it."""
    if b"\r" in lock:
        raise BuildError(
            f"{LOCK_FILE} has Windows line ends. Save it with LF line ends, and keep "
            "`* text=auto eol=lf` in .gitattributes so that Git leaves them."
        )
    try:
        pins = parse_lock(lock, max_pins=limits.lock_max_pins)
    except LockError as exc:
        raise BuildError(
            f"The app would refuse {LOCK_FILE}. {exc} Make it again with `{_MAKE_LOCK}`."
        ) from None
    return {normalised(pin.name) for pin in pins}


def _with_lock(
    root: Path, files: Mapping[str, bytes], manifest: Manifest, limits: MarketLimits,
) -> Mapping[str, bytes]:
    """*files* with a lock that fits the project's dependencies."""
    names, needed = _dependencies(root)
    lock = files.get(LOCK_FILE)
    if lock is None:
        if needed:
            raise BuildError(
                f"There is no {LOCK_FILE}, and the project has dependencies. Make "
                f"it in the project folder with `{_MAKE_LOCK}`."
            )
        return {**files, LOCK_FILE: b""}
    pinned = _pinned(lock, limits)
    if normalised(manifest.module) in pinned:
        raise BuildError(f"{LOCK_FILE} pins the connector's own package. Take that out.")
    missing = sorted(set(names) - pinned)
    if missing:
        raise BuildError(
            f"{LOCK_FILE} does not pin {', '.join(missing)}. Make it again with "
            f"`{_MAKE_LOCK}`."
        )
    return files


def _check_as_installed(
    packed: Packed, manifest: Manifest, limits: MarketLimits,
) -> None:
    """The check the app makes before it installs a wheel."""
    try:
        runtime = load_pins().python_version
        major, minor = runtime.split(".")[:2]
        check_built_wheel(
            packed.wheel, module=manifest.module, version=manifest.version,
            python=(int(major), int(minor)), max_files=limits.wheel_max_files,
            max_unpacked_bytes=limits.wheel_max_unpacked_bytes,
        )
    except PinsError as exc:
        raise BuildError(str(exc)) from None
    except WheelError as exc:
        if exc.reason == "python_too_new":
            raise BuildError(
                f"connector.toml asks for Python {exc.detail}, and Servonaut runs "
                f"connectors with {runtime}. Lower runtime.python."
            ) from None
        if exc.reason in _TOO_LARGE:
            raise BuildError(
                "The wheel is larger than Servonaut installs. Remove what the "
                "connector does not need."
            ) from None
        raise BuildError(f"The app would refuse the wheel: {exc.reason} {exc.detail!r}.") from None


def _repository_path(root: Path) -> str:
    """Where *root* lies in its Git repository; "" at its top or without one."""
    for folder in (root, *root.parents):
        if (folder / ".git").exists():
            return "/".join(root.relative_to(folder).parts)
    return ""


def _warnings(
    manifest: Manifest, files: Mapping[str, bytes], wheel: bytes,
) -> Tuple[str, ...]:
    with zipfile.ZipFile(io.BytesIO(wheel)) as archive:
        packed = archive.namelist()
    found = [
        f"{name} is packed into the wheel and looks like a key or a leftover. Remove "
        "it if it does not belong there."
        for name in packed if _UNWANTED.fullmatch(name)
    ]
    windows = sorted(path for path, data in files.items() if b"\r\n" in data)
    if windows:
        found.append(
            f"{PurePosixPath(windows[0])} has Windows line ends. The registry packs "
            "what the commit holds; if Git changed them here, its hash is another."
        )
    if urlsplit(manifest.source).hostname == PLACEHOLDER_SOURCE:
        found.append("source in connector.toml is still a made-up address.")
    return tuple(found)


def _submission(manifest: Manifest, root: Path, packed: Packed) -> str:
    rows = (
        ("source", manifest.source, ""),
        ("commit", "", "the 40 characters of `git rev-parse HEAD`, once pushed"),
        ("path", _repository_path(root), "the project's folder in the repository"),
        ("min_app_version", get_version(), "the oldest Servonaut you tested it with"),
        ("live_tested", False, "true only after a test with a real account"),
        ("notes", "", ""),
        ("wheel_sha256", hashlib.sha256(packed.wheel).hexdigest(), ""),
        ("lock_sha256", hashlib.sha256(packed.lock).hexdigest(), ""),
    )
    # json writes a string and a boolean as TOML reads them.
    return "".join(
        f"{key} = {json.dumps(value)}" + (f"  # {note}" if note else "") + "\n"
        for key, value, note in rows
    )


def _write(target: Path, data: bytes, what: str) -> None:
    """All of *data* at *target*, or what was there before.

    Raises:
        BuildError: It could not be written.
    """
    partial = target.with_name(f".{target.name}.{secrets.token_hex(8)}")
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            partial.write_bytes(data)
            os.replace(partial, target)
        finally:
            partial.unlink(missing_ok=True)
    except OSError as exc:
        raise BuildError(
            f"{what} could not be written to {target.parent}: {exc.strerror}. Name a "
            "folder you can write to, with room on its disk."
        ) from None


def build(folder: Path, out: Optional[Path] = None) -> Built:
    """Write the wheel of the connector in *folder* to *out*, or its ``dist``.

    Writes an empty lock file where a project without dependencies has none.

    Raises:
        BuildError, ManifestError, PackError, ProjectError: No file was left half
            written.
    """
    project = find_project(folder)
    manifest = load_manifest(project.manifest_path)
    refused = title_problem(manifest.title)
    if refused:
        raise BuildError(f"{refused} Give it another title in connector.toml.")
    limits = market_limits_from(AppConfig())  # what the app ships with
    found = read_folder(project.root)
    files = _with_lock(project.root, found, manifest, limits)
    packed = pack_files(files)
    _check_as_installed(packed, manifest, limits)
    target = (out or project.root / OUTPUT_FOLDER) / packed.name
    _write(target, packed.wheel, "The wheel")
    made_lock = LOCK_FILE not in found
    if made_lock:
        _write(project.root / LOCK_FILE, packed.lock, LOCK_FILE)
    return Built(
        target, len(packed.wheel), _submission(manifest, project.root, packed),
        made_lock, _warnings(manifest, files, packed.wheel),
    )
