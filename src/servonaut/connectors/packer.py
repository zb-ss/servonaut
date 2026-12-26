"""Pack a connector wheel from its source files, the same bytes every time.

No build tool of the author runs. The wheel is a function of the files of the
one package, the lock file, the licence files and four values of the manifest.
Everything else in it (METADATA, WHEEL, RECORD, the zip records) is written
here in one fixed way, so every computer gets the same SHA-256.

Format "pack 1":

- entries: the package's files sorted by the bytes of their path, then
  ``<dist-info>/licenses/*`` sorted, ``METADATA``, ``WHEEL``, ``RECORD``
- every entry stored (method 0): no compression library decides a byte
- time 1980-01-01 00:00:00, made by Unix (3), version 20, mode 0100644
- names are ASCII; no flag, extra field, comment, folder entry, data
  descriptor or anything of zip64

A change of the bytes is a new format; "pack 1" never packs a tree differently.
The registry of connectors packs with this module too, so both get one hash.
It imports the standard library, the app's shared rules, and tomli below
Python 3.11.
"""

from __future__ import annotations

import base64
import hashlib
import os
import re
import stat
import struct
import sys
import zlib
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import NamedTuple

from servonaut.connectors import rules

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover - exercised on Python 3.10 only
    import tomli as tomllib

PACK_FORMAT = 1
LOCK_FILE = "requirements.lock"
#: The limits of format v1 for one wheel.
MAX_WHEEL_BYTES = 16 * 1024 * 1024
MAX_FILES = 5000

_NAME_PART = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9._+-]*[A-Za-z0-9_+-])?")
# Module and version are parts of file names, in the wheel and of the wheel.
_VERSION = re.compile(r"[0-9][0-9A-Za-z.+]{0,63}")
_LICENCE = re.compile(r"(LICEN[CS]E|COPYING|NOTICE)([._-][A-Za-z0-9._-]*)?")
_PIN = re.compile(r"([a-z0-9]+(?:-[a-z0-9]+)*)==([0-9][0-9A-Za-z.+!]*)(?: ; ([^\\\n]+))? \\")
_DOS_DATE, _DOS_TIME = 0x0021, 0  # 1980-01-01 00:00:00
_FILE_MODE = 0o100644 << 16


class PackError(ValueError):
    """The source files can't be packed as a connector wheel."""


class Packed(NamedTuple):
    name: str
    wheel: bytes
    lock: bytes


def wheel_name(module: str, version: str) -> str:
    return f"{module}-{version}-py3-none-any.whl"


def is_licence(path: str) -> bool:
    """Whether the project-relative *path* is a licence file that ships."""
    return "/" not in path and _LICENCE.fullmatch(path) is not None


def wanted(paths: Iterable[str]) -> list[str]:
    """Those of *paths* that packing looks at: the code, the lock, the licences."""
    every = set(paths)
    folders = {"src"} | {
        path.partition("/")[0] for path in every
        if path.count("/") == 1 and path.endswith("/connector.toml")
    }
    return sorted(
        path for path in every
        if path == LOCK_FILE or is_licence(path)
        or ("/" in path and path.partition("/")[0] in folders)
    )


def package_root(paths: Iterable[str], module: str) -> str:
    """``src/<module>/`` or ``<module>/``, whichever alone holds the package.

    Raises:
        PackError: Neither or both are there, or there is a second package.
    """
    every = set(paths)
    roots = [
        root for root in (f"src/{module}/", f"{module}/")
        if any(path.startswith(root) for path in every)
    ]
    if len(roots) != 1:
        raise PackError(f"Put the package in exactly one of src/{module}/ and {module}/.")
    for path in sorted(every):
        parts = path.split("/")
        manifest = parts[-1] == "connector.toml" and (
            len(parts) == 2 or (len(parts) == 3 and parts[0] == "src")
        )
        module_beside = len(parts) == 3 and parts[0] == "src" and parts[2] == "__init__.py"
        if (manifest or module_beside) and not path.startswith(roots[0]):
            raise PackError(f"There is a second package ({path}). Keep one package only.")
    return roots[0]


def find_root(files: Mapping[str, bytes]) -> str:
    """The folder of the one package, found by its ``connector.toml``.

    Raises:
        PackError: There is not exactly one package.
    """
    found = [
        path.split("/")[-2] for path in wanted(files)
        if path.endswith("/connector.toml")
        and len(path.split("/")) == (3 if path.startswith("src/") else 2)
    ]
    if not found:
        raise PackError("There is no package with a connector.toml. Add one.")
    return package_root(files, found[0])


def _check_part(name: str, part: str) -> None:
    """One folder or file of *name*: the same file on every system."""
    if part.startswith("."):
        raise PackError(
            f"The name {name!r} can't be packed: a name may not begin with a dot. "
            "Remove the file or rename it."
        )
    if part.split(".")[0].lower() in rules.WINDOWS_DEVICE_NAMES:
        raise PackError(
            f"The name {name!r} can't be packed: {part!r} is a device name on "
            "Windows. Rename it."
        )
    if _NAME_PART.fullmatch(part) is None:
        raise PackError(f"The name {name!r} can't be packed. Use letters, digits, _ . + -")


def _check_names(names: Iterable[str]) -> None:
    seen: set[str] = set()
    for name in names:
        parts = name.split("/")
        if "__pycache__" in parts:
            raise PackError(f"{name} is not source. Remove every __pycache__ folder.")
        for part in parts:
            _check_part(name, part)
        if name.lower() in seen:
            raise PackError(f"Two files are named {name!r} apart from case. Rename one.")
        seen.add(name.lower())
    folders = {
        "/".join(parts[:end])
        for parts in (name.split("/") for name in seen) for end in range(1, len(parts))
    }
    if folders & seen:
        raise PackError(f"{min(folders & seen)!r} is a file and a folder. Rename one.")


def _requires(lock: bytes) -> list[str]:
    """One Requires-Dist per pin: the wheel needs exactly what the lock pins."""
    lines = []
    for line in lock.decode("utf-8", "replace").split("\n"):
        if line.startswith("    --hash=sha256:") or not line:
            continue
        found = _PIN.fullmatch(line)
        if not found:
            raise PackError(f"{LOCK_FILE} has a line that is not a pin with hashes.")
        name, version, marker = found.groups()
        lines.append(f"Requires-Dist: {name}=={version}" + (f" ; {marker}" if marker else ""))
    return lines


def _metadata(module: str, values: tuple[str, str, str], lock: bytes) -> bytes:
    version, summary, requires_python = values
    lines = [
        "Metadata-Version: 2.1",
        f"Name: {module.replace('_', '-')}",
        f"Version: {version}",
        f"Summary: {summary}",
        f"Requires-Python: {requires_python}",
        *_requires(lock),
    ]
    return ("\n".join(lines) + "\n").encode("utf-8")


def _wheel_file() -> bytes:
    return (
        f"Wheel-Version: 1.0\nGenerator: servonaut-connector-pack {PACK_FORMAT}\n"
        "Root-Is-Purelib: true\nTag: py3-none-any\n"
    ).encode("ascii")


def _record(entries: list[tuple[str, bytes]], record_name: str) -> bytes:
    rows = []
    for name, content in entries:
        digest = base64.urlsafe_b64encode(hashlib.sha256(content).digest()).rstrip(b"=")
        rows.append(f"{name},sha256={digest.decode()},{len(content)}")
    rows.append(f"{record_name},,")
    return ("\n".join(rows) + "\n").encode("ascii")


def _zip(entries: list[tuple[str, bytes]]) -> bytes:
    body, directory = bytearray(), bytearray()
    for name, content in entries:
        raw = name.encode("ascii")
        crc, size, offset = zlib.crc32(content), len(content), len(body)
        body += struct.pack("<4s5H3L2H", b"PK\x03\x04", 20, 0, 0, _DOS_TIME, _DOS_DATE,
                            crc, size, size, len(raw), 0) + raw + content
        directory += struct.pack("<4s6H3L5H2L", b"PK\x01\x02", (3 << 8) | 20, 20, 0, 0,
                                 _DOS_TIME, _DOS_DATE, crc, size, size, len(raw), 0, 0, 0, 0,
                                 _FILE_MODE, offset) + raw
    end = struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, len(entries), len(entries),
                      len(directory), len(body), 0)
    return bytes(body + directory + end)


def _check_size(data_bytes: int, count: int) -> None:
    if data_bytes > MAX_WHEEL_BYTES or count > MAX_FILES:
        raise PackError(
            f"A wheel holds at most {MAX_FILES} files and {MAX_WHEEL_BYTES} bytes. "
            "Remove what the connector does not need."
        )


def _check_values(module: str, values: tuple[str, str, str]) -> None:
    if not rules.MODULE_NAME_RE.fullmatch(module):
        raise PackError("runtime.module has to be a Python package name in lower case.")
    if not _VERSION.fullmatch(values[0]):
        raise PackError("version has to be a number such as 1.0.0.")
    if not all(value and value.isprintable() for value in values):
        raise PackError("version, summary and runtime.python have to be one line each.")


def pack(
    files: Mapping[str, bytes], *, module: str, version: str, summary: str,
    requires_python: str,
) -> bytes:
    """The wheel of the connector whose project holds *files*.

    Args:
        files: Project-relative path to content; files that do not ship are
            left out, except that a second package is refused.

    Raises:
        PackError: The files can't be packed; nothing is repaired.
    """
    values = (version, summary, requires_python)
    _check_values(module, values)
    package = _package(files, module)
    if LOCK_FILE not in files:
        raise PackError(f"There is no {LOCK_FILE}. Add it, empty without dependencies.")
    licences = sorted(path for path in files if is_licence(path))
    _check_names([*package, *licences])
    dist_info = f"{module}-{version}.dist-info"
    entries = sorted(package.items())
    entries += [(f"{dist_info}/licenses/{name}", files[name]) for name in licences]
    entries.append((f"{dist_info}/METADATA", _metadata(module, values, files[LOCK_FILE])))
    entries.append((f"{dist_info}/WHEEL", _wheel_file()))
    _check_size(sum(len(data) for _, data in entries), len(entries) + 1)
    entries.append((f"{dist_info}/RECORD", _record(entries, f"{dist_info}/RECORD")))
    wheel = _zip(entries)
    _check_size(len(wheel), len(entries))
    return wheel


def _package(files: Mapping[str, bytes], module: str) -> dict[str, bytes]:
    """The package's files under their names in the wheel."""
    root = package_root(files, module)
    package = {
        f"{module}/{path[len(root):]}": data
        for path, data in files.items() if path.startswith(root)
    }
    for needed in (f"{module}/__main__.py", f"{module}/connector.toml"):
        if needed not in package:
            raise PackError(f"The package has no {needed}. Add it.")
    return package


def _listed(path: Path, root: Path) -> list[Path]:
    """The files at or under *path*; a link or a special file is refused."""
    mode = path.lstat().st_mode
    if stat.S_ISREG(mode):
        return [path]
    if not stat.S_ISDIR(mode):
        raise PackError(f"{path.relative_to(root).as_posix()} is a link or a special file.")
    found: list[Path] = []
    for child in sorted(path.iterdir()):
        # Every test run leaves these behind; they are not committed.
        if child.name == "__pycache__" and stat.S_ISDIR(child.lstat().st_mode):
            continue
        found += _listed(child, root)
        _check_size(0, len(found))
    return found


def read_folder(folder: Path) -> dict[str, bytes]:
    """The files of the project in *folder* that packing looks at.

    Raises:
        PackError: A link, a special file, too much to pack, or unreadable.
    """
    files: dict[str, bytes] = {}
    total = 0
    try:
        for child in sorted(folder.iterdir()):
            is_code = child.name == "src" or os.path.lexists(child / "connector.toml")
            if not (is_code or child.name == LOCK_FILE or is_licence(child.name)):
                continue
            for path in _listed(child, folder):
                total += path.lstat().st_size
                _check_size(total, len(files))
                files[path.relative_to(folder).as_posix()] = path.read_bytes()
    except OSError as exc:
        raise PackError(f"The folder could not be read: {exc.strerror}.") from exc
    return files


def _manifest_values(files: Mapping[str, bytes]) -> dict[str, str]:
    root = find_root(files)
    try:
        manifest = tomllib.loads(files[f"{root}connector.toml"].decode("utf-8"))
        values = {
            "module": manifest["runtime"]["module"], "version": manifest["version"],
            "summary": manifest["summary"],
            "requires_python": manifest["runtime"]["python"],
        }
    except (UnicodeDecodeError, tomllib.TOMLDecodeError, KeyError, TypeError) as exc:
        raise PackError("connector.toml is not valid. Run the manifest check.") from exc
    if not all(isinstance(value, str) for value in values.values()):
        raise PackError("connector.toml is not valid. Run the manifest check.")
    if root.split("/")[-2] != values["module"]:
        raise PackError("runtime.module is not the name of the package folder.")
    return values


def pack_files(files: Mapping[str, bytes]) -> Packed:
    """The wheel of the project that holds *files*, with its name and lock.

    Raises:
        PackError: The files can't be packed.
    """
    values = _manifest_values(files)
    wheel = pack(files, **values)
    return Packed(wheel_name(values["module"], values["version"]), wheel, files[LOCK_FILE])


def pack_folder(folder: Path) -> Packed:
    """:func:`pack_files` of the connector project in *folder*."""
    return pack_files(read_folder(folder))
