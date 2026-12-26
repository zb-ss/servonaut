"""Put the pinned installer and Python in place.

Nothing here downloads or starts a process by itself: the caller passes a
function for each, so the limits, the environment and the way a process is
stopped are decided in one place. Every file is checked against its pin here,
whatever the caller's download already checked.
"""

from __future__ import annotations

import errno
import hashlib
import logging
import os
import re
import secrets
import shutil
import sys
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Optional, Protocol, Sequence

from servonaut.connectors.download import WRONG_FILE as _WRONG_DOWNLOAD
from servonaut.connectors.download import DownloadError
from servonaut.connectors.install import releases
from servonaut.connectors.install.pins import PythonPin, UvPin
from servonaut.connectors.private_files import check_folder, private_folder
from servonaut.utils.pinned_asset import AssetRules, extract_pinned_member

logger = logging.getLogger(__name__)

DOWNLOAD_FAILED = "tool_download_failed"
WRONG_FILE = "tool_wrong_file"
PYTHON_FAILED = "python_failed"
_RELEASES = "/releases/download/"
_ASIDE = ".aside-"
_VERSION_SCRIPT = "import platform; print(platform.python_version())"
_DISK_FULL = (errno.ENOSPC, getattr(errno, "EDQUOT", errno.ENOSPC))


class ToolError(Exception):
    """A tool that could not be put in place.

    Attributes:
        code: ``tool_download_failed``, ``tool_wrong_file`` or
            ``python_failed``.
    """

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code


class StepFailed(RuntimeError):
    """What a :class:`Run` raises when its command fails.

    Attributes:
        ran: False when the command did not run to an end of its own: not
            started, or stopped for its time. It then says nothing about what
            was asked.
    """

    ran = True


class Fetch(Protocol):
    def __call__(
        self, url: str, destination: Path, *, sha256: str, max_bytes: int,
        deadline_seconds: float,
    ) -> None:
        """Write *url* to the new file *destination*; raise OSError or ValueError."""


class Run(Protocol):
    def __call__(self, command: Sequence[str], env: Mapping[str, str]) -> str:
        """Run *command* with *env* added; its output, or :class:`StepFailed`."""


@dataclass(frozen=True)
class ToolLimits:
    max_archive_bytes: int
    max_member_bytes: int  # of everything the archive holds
    download_seconds: float


class _ArchiveError(ValueError):
    """What the shared archive reader raises."""


def has_hash(path: Path, sha256: str) -> bool:
    """Whether *path* is a regular file, not a link, with these bytes."""
    try:
        if path.is_symlink() or not path.is_file():
            return False
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            while chunk := stream.read(1024 * 1024):
                digest.update(chunk)
    except OSError:
        return False
    return digest.hexdigest() == sha256


def _download(fetch: Fetch, url: str, sha256: str, to: Path, limits: ToolLimits) -> None:
    try:
        fetch(
            url, to, sha256=sha256, max_bytes=limits.max_archive_bytes,
            deadline_seconds=limits.download_seconds,
        )
    except OSError as exc:
        if exc.errno in _DISK_FULL:
            raise
        raise ToolError(DOWNLOAD_FAILED, url) from exc
    except DownloadError as exc:
        code = WRONG_FILE if exc.code == _WRONG_DOWNLOAD else DOWNLOAD_FAILED
        raise ToolError(code, url) from exc
    except ValueError as exc:
        raise ToolError(DOWNLOAD_FAILED, url) from exc
    if not has_hash(to, sha256):
        raise ToolError(WRONG_FILE, url)


# -- uv -----------------------------------------------------------------------


def _extract(archive: Path, pin: UvPin, binary: Path, max_bytes: int) -> None:
    """The pinned member of *archive* as *binary*; a full disk stays an OSError."""
    rules = AssetRules("The archive:", _ArchiveError, lambda url, is_redirect: None)
    kind = "zip" if pin.url.endswith(".zip") else "tar.gz"
    try:
        extract_pinned_member(rules, archive, kind, pin.member, binary, max_bytes)
    except _ArchiveError as exc:
        if isinstance(exc.__cause__, OSError) and exc.__cause__.errno in _DISK_FULL:
            raise exc.__cause__ from None
        raise ToolError(WRONG_FILE, pin.url) from exc


def _uv_name() -> str:
    return "uv.exe" if sys.platform == "win32" else "uv"


def ensure_uv(
    root: Path, work: Path, version: str, pin: UvPin, *, bundled: Optional[Path],
    fetch: Fetch, limits: ToolLimits,
) -> Path:
    """The pinned ``uv``: the bundled one, the stored one or a new download.

    Args:
        root: The connectors folder; the binary is kept below ``tools/``.
        work: An empty folder on the same disk for the download.
        bundled: The binary a desktop build ships, used only when it is the
            pinned one.

    Whoever runs the binary checks it with :func:`has_hash` first, every time.

    Raises:
        ToolError: The download failed, or a file is not the pinned one.
        OSError: The disk refused.
    """
    if bundled is not None and has_hash(bundled, pin.binary_sha256):
        return bundled
    tools = private_folder(private_folder(root) / "tools")
    folder = private_folder(tools / f"uv-{version}-{pin.binary_sha256[:16]}")
    target = folder / _uv_name()
    if has_hash(target, pin.binary_sha256):
        return target
    archive, binary = work / "uv-archive", work / _uv_name()
    _download(fetch, pin.url, pin.sha256, archive, limits)
    _extract(archive, pin, binary, limits.max_member_bytes)
    if not has_hash(binary, pin.binary_sha256):
        binary.unlink()
        raise ToolError(WRONG_FILE, pin.member)
    binary.chmod(0o700)
    os.replace(binary, target)
    archive.unlink()
    return target


# -- Python ---------------------------------------------------------------------


def _interpreter(folder: Path) -> Path:
    if sys.platform == "win32":
        return folder / "python.exe"
    return folder / "bin" / "python3"


def _installed_folders(pythons: Path, version: str) -> list:
    """uv's folders of exactly this version; its ``3.12`` links don't match."""
    found = []
    for folder in sorted(pythons.glob(f"cpython-{version}-*")):
        try:
            check_folder(folder)
        except OSError:
            continue
        found.append(folder)
    return found


def _answers(interpreter: Path, version: str, run: Run) -> bool:
    """Whether *interpreter* is of *version*.

    Raises:
        ToolError: Twice it could not be asked. Nothing is known about it.
    """
    command = [str(interpreter), "-I", "-S", "-c", _VERSION_SCRIPT]
    for attempt in (1, 2):
        try:
            return run(command, {}).strip() == version
        except (StepFailed, OSError) as exc:
            logger.warning("The managed Python did not answer: %s", exc)
            if isinstance(exc, StepFailed) and exc.ran:
                return False
            if attempt == 2:
                raise ToolError(PYTHON_FAILED, f"it could not be checked: {exc}") from exc
    return False


def put_back_asides(pythons: Path, version: str = "") -> None:
    """Give a Python its folder back where an install was killed while replacing it.

    Only where no folder of that name is there; for the install lock's holder.
    """
    prefix = re.compile(rf"{re.escape(_ASIDE)}[0-9a-f]{{8}}-(cpython-{re.escape(version)}.*)")
    for aside in sorted(pythons.glob(f"{_ASIDE}*")):
        found = prefix.fullmatch(aside.name)
        if found and not os.path.lexists(pythons / found[1]):
            _move_back([(aside, pythons / found[1])])


def find_python(pythons: Path, version: str, run: Run) -> Optional[Path]:
    """The managed interpreter of *version* below *pythons*, if one works.

    One whose files have changed since it was installed does not count.
    """
    put_back_asides(pythons, version)
    for folder in _installed_folders(pythons, version):
        interpreter = _interpreter(folder)
        if not interpreter.is_file():
            continue
        if releases.python_state(folder) == releases.CHANGED:  # before it is run
            logger.warning("The files of %s have changed.", folder.name)
            continue
        if _answers(interpreter, version, run):
            return interpreter
    return None


def _mirrored(mirror: Path, url: str) -> Path:
    """Where ``uv`` looks in a mirror for the archive published at *url*."""
    _, found, rest = urllib.parse.urlsplit(url).path.partition(_RELEASES)
    parts = urllib.parse.unquote(rest).split("/")
    if not found or any(part in ("", ".", "..") or "\\" in part for part in parts):
        raise ToolError(WRONG_FILE, url)
    return mirror.joinpath(*parts)


def ensure_python(
    root: Path, work: Path, version: str, pin: PythonPin, *, uv: Path, uv_sha256: str,
    fetch: Fetch, run: Run, limits: ToolLimits,
) -> Path:
    """The pinned Python, installed by ``uv`` from an archive fetched here.

    ``uv`` gets the archive through a folder given as its mirror, so it
    downloads nothing itself. A folder of this version that does not work, or
    has changed since it was installed, is replaced only once the new archive
    is here and checked, and it comes back when the install fails: every
    connector's environment points at it.

    Raises:
        ToolError: The download failed, a file is not the pinned one, an
            installed Python could not be checked, or ``uv`` did not leave one
            that runs.
        OSError: The disk refused.
    """
    pythons = private_folder(private_folder(root) / "python")
    found = find_python(pythons, version, run)
    if found is not None:
        return found
    mirror = work / "mirror"
    archive = _mirrored(mirror, pin.url)
    archive.parent.mkdir(parents=True)
    _download(fetch, pin.url, pin.sha256, archive, limits)
    if not has_hash(uv, uv_sha256):
        raise ToolError(WRONG_FILE, str(uv))
    aside = _set_aside(pythons, version)
    releases.forget_pythons(pythons, version)
    try:
        found = _install_python(pythons, mirror, version, uv, run)
    except BaseException:
        _put_back(pythons, version, aside)
        raise
    _note(pythons, version, found)  # first: nothing below changes what it holds
    shutil.rmtree(mirror)
    for old in pythons.glob(f"{_ASIDE}*"):
        releases.forget_python(old)
        shutil.rmtree(old, ignore_errors=True)
    return found


def _note(pythons: Path, version: str, interpreter: Path) -> None:
    """What ``verify`` compares with later; without it the Python still works."""
    for folder in _installed_folders(pythons, version):
        if _interpreter(folder) == interpreter:
            try:
                releases.note_python(folder)
            except OSError as exc:
                logger.warning("No note of what %s holds: %s", folder.name, exc)


def _set_aside(pythons: Path, version: str) -> list:
    """Move the folders of *version* out of ``uv``'s way, and say which."""
    moved: list = []
    try:
        for folder in _installed_folders(pythons, version):
            aside = pythons / f"{_ASIDE}{secrets.token_hex(4)}-{folder.name}"
            # The note first: a stop in between leaves none, never a wrong one.
            releases.move_python_note(folder, aside)
            try:
                os.rename(folder, aside)
            except BaseException:
                releases.move_python_note(aside, folder)
                raise
            moved.append((aside, folder))
    except BaseException:
        _move_back(moved)
        raise
    return moved


def _put_back(pythons: Path, version: str, moved: list) -> None:
    for partial in _installed_folders(pythons, version):
        shutil.rmtree(partial, ignore_errors=True)
    _move_back(moved)


def _move_back(moved: list) -> None:
    for aside, folder in moved:
        try:
            os.rename(aside, folder)
        except OSError:
            continue
        releases.move_python_note(aside, folder)


def _install_python(pythons: Path, mirror: Path, version: str, uv: Path, run: Run) -> Path:
    environment = {
        "UV_PYTHON_INSTALL_MIRROR": mirror.as_uri(),
        "UV_PYTHON_INSTALL_DIR": str(pythons),
        # Without these uv puts a launcher on the user's PATH, writes the
        # Windows registry and reads the user's configuration.
        "UV_PYTHON_INSTALL_BIN": "0",
        "UV_PYTHON_INSTALL_REGISTRY": "0",
        "UV_NO_CONFIG": "1",
    }
    try:
        # The byte-code is made now: no connector may write into this shared
        # folder, so each start would compile the standard library again.
        run([str(uv), "python", "install", version, "--compile-bytecode"], environment)
    except StepFailed as exc:
        raise ToolError(PYTHON_FAILED, str(exc)) from exc
    found = find_python(pythons, version, run)
    if found is None:
        raise ToolError(PYTHON_FAILED, f"no working Python {version} after the install")
    return found
