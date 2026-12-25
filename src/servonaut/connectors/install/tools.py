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
import shutil
import sys
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Optional, Protocol, Sequence

from servonaut.connectors.download import WRONG_FILE as _WRONG_DOWNLOAD
from servonaut.connectors.download import DownloadError
from servonaut.connectors.install.pins import PythonPin, UvPin
from servonaut.connectors.private_files import check_folder, private_folder
from servonaut.utils.pinned_asset import AssetRules, extract_pinned_member

logger = logging.getLogger(__name__)

DOWNLOAD_FAILED = "tool_download_failed"
WRONG_FILE = "tool_wrong_file"
PYTHON_FAILED = "python_failed"
_RELEASES = "/releases/download/"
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
    """What a :class:`Run` raises when its command fails."""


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
    command = [str(interpreter), "-I", "-S", "-c", _VERSION_SCRIPT]
    try:
        return run(command, {}).strip() == version
    except (StepFailed, OSError) as exc:
        logger.warning("The managed Python does not run: %s", exc)
        return False


def find_python(pythons: Path, version: str, run: Run) -> Optional[Path]:
    """The managed interpreter of *version* below *pythons*, if one works."""
    for folder in _installed_folders(pythons, version):
        interpreter = _interpreter(folder)
        if interpreter.is_file() and _answers(interpreter, version, run):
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
    downloads nothing itself. A folder of this version that does not work is
    removed first.

    Raises:
        ToolError: The download failed, a file is not the pinned one, or ``uv``
            did not leave a Python that runs.
        OSError: The disk refused.
    """
    pythons = private_folder(private_folder(root) / "python")
    found = find_python(pythons, version, run)
    if found is not None:
        return found
    for folder in _installed_folders(pythons, version):
        shutil.rmtree(folder)
    mirror = work / "mirror"
    archive = _mirrored(mirror, pin.url)
    archive.parent.mkdir(parents=True)
    _download(fetch, pin.url, pin.sha256, archive, limits)
    if not has_hash(uv, uv_sha256):
        raise ToolError(WRONG_FILE, str(uv))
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
        run([str(uv), "python", "install", version], environment)
    except StepFailed as exc:
        raise ToolError(PYTHON_FAILED, str(exc)) from exc
    shutil.rmtree(mirror)
    found = find_python(pythons, version, run)
    if found is None:
        raise ToolError(PYTHON_FAILED, f"no working Python {version} after the install")
    return found
