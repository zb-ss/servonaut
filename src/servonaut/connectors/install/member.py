"""One file out of a pinned archive; every other member has to be harmless too.

Standard library and :mod:`~servonaut.utils.archive_safety` only, so that the
pin script can use it too.
"""

from __future__ import annotations

import stat
import tarfile
import zipfile
import zlib
from pathlib import Path, PurePosixPath
from typing import BinaryIO

from servonaut.utils.archive_safety import UnsafeArchiveError, vetted_tar_members

_CHUNK_BYTES = 1024 * 1024


class MemberError(ValueError):
    """The archive is not what a pinned one looks like."""


def _copy(source: BinaryIO, output: BinaryIO, max_bytes: int) -> None:
    total = 0
    while chunk := source.read(_CHUNK_BYTES):
        total += len(chunk)
        if total > max_bytes:
            raise MemberError("The file in the archive is too large.")
        output.write(chunk)


def _from_tar(archive_path: Path, member: str, output: BinaryIO, max_bytes: int) -> None:
    with tarfile.open(archive_path, mode="r:gz") as archive:
        found = [item for item in vetted_tar_members(archive) if item.name == member]
        if len(found) != 1 or not found[0].isfile():
            raise MemberError("The archive does not hold the file once.")
        with archive.extractfile(found[0]) as source:
            _copy(source, output, max_bytes)


def _is_safe_zip_entry(info: zipfile.ZipInfo) -> bool:
    name = info.orig_filename
    path = PurePosixPath(name)
    return (
        "\\" not in name and ":" not in name and "\0" not in name
        and not path.is_absolute() and ".." not in path.parts
        # Windows records no file type; a link or a device would.
        and stat.S_IFMT(info.external_attr >> 16) in (0, stat.S_IFREG, stat.S_IFDIR)
        and not info.flag_bits & 0x1  # encrypted
    )


def _from_zip(archive_path: Path, member: str, output: BinaryIO, max_bytes: int) -> None:
    with zipfile.ZipFile(archive_path) as archive:
        entries = archive.infolist()
        if not all(map(_is_safe_zip_entry, entries)):
            raise MemberError("The archive holds an unsafe member.")
        found = [item for item in entries if item.orig_filename == member]
        if len(found) != 1 or found[0].is_dir():
            raise MemberError("The archive does not hold the file once.")
        with archive.open(found[0]) as source:
            _copy(source, output, max_bytes)


def extract_member(
    archive_path: Path, url: str, member: str, destination: Path, max_bytes: int,
) -> None:
    """Copy *member* into the new file *destination*.

    Args:
        url: Where the archive came from; its ending names the format.

    Raises:
        MemberError: The archive or the member is not as expected. Nothing is
            left at *destination*.
        OSError: The disk refused, or *destination* exists already.
    """
    extract = _from_zip if url.endswith(".zip") else _from_tar
    output = destination.open("xb")
    try:
        with output:
            extract(archive_path, member, output, max_bytes)
    except BaseException as exc:
        destination.unlink(missing_ok=True)
        if isinstance(exc, (
            UnsafeArchiveError, tarfile.TarError, zipfile.BadZipFile, zlib.error,
            EOFError, RuntimeError, NotImplementedError,
        )):
            raise MemberError("The archive is not safe or damaged.") from exc
        raise
