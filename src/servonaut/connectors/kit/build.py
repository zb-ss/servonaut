"""Build a connector as the registry packs it: the wheel, the lock and both hashes.

Files are read and written; nothing of the project is executed and nothing is
taken from the network. So the lock of a project with dependencies has to be
there already.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import List, Mapping, Optional, Tuple
from urllib.parse import urlsplit

from servonaut import get_version
from servonaut.connectors.manifest import Manifest, load_manifest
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
_NAME_SEPARATORS = re.compile(r"[-_.]+")
_PIN_LINE = re.compile(r"^([a-z0-9-]+)==", re.MULTILINE)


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


def _normal(name: str) -> str:
    return _NAME_SEPARATORS.sub("-", name).lower()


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
            names.append(_normal(name))
    return names, needed


def _with_lock(root: Path, files: Mapping[str, bytes]) -> Mapping[str, bytes]:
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
    pinned = set(_PIN_LINE.findall(lock.decode("utf-8", "replace")))
    missing = sorted(set(names) - pinned)
    if missing:
        raise BuildError(
            f"{LOCK_FILE} does not pin {', '.join(missing)}. Make it again with "
            f"`{_MAKE_LOCK}`."
        )
    return files


def _repository_path(root: Path) -> str:
    """Where *root* lies in its Git repository; "" at its top or without one."""
    for folder in (root, *root.parents):
        if (folder / ".git").exists():
            return "/".join(root.relative_to(folder).parts)
    return ""


def _warnings(manifest: Manifest, files: Mapping[str, bytes]) -> Tuple[str, ...]:
    found = []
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


def build(folder: Path, out: Optional[Path] = None) -> Built:
    """Write the wheel of the connector in *folder* to *out*, or its ``dist``.

    Writes an empty lock file where a project without dependencies has none.

    Raises:
        BuildError, ManifestError, PackError, ProjectError: Nothing was written.
        OSError: A file could not be written.
    """
    project = find_project(folder)
    manifest = load_manifest(project.manifest_path)
    refused = title_problem(manifest.title)
    if refused:
        raise BuildError(f"{refused} Give it another title in connector.toml.")
    found = read_folder(project.root)
    files = _with_lock(project.root, found)
    packed = pack_files(files)
    target = (out or project.root / OUTPUT_FOLDER) / packed.name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(packed.wheel)
    made_lock = LOCK_FILE not in found
    if made_lock:
        (project.root / LOCK_FILE).write_bytes(packed.lock)
    return Built(
        target, len(packed.wheel), _submission(manifest, project.root, packed),
        made_lock, _warnings(manifest, files),
    )
