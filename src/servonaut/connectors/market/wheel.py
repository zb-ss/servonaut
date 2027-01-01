"""The check of a downloaded connector wheel, before anything is unpacked.

A wheel is a zip file. Unzippers differ on a crafted one: some go by the
directory at its end, some by the header before each file, and some take a
second directory that a zip64 record points at. So header and directory have to
say the same, files, directory and end record have to follow each other without
a gap or anything else, nothing of zip64 is taken, and every file is unpacked
here once, to the size it declares. Only then are the names and the manifest
looked at.

The caller has compared the bytes with the size and hash of the signed index.
"""

from __future__ import annotations

import io
import re
import stat
import struct
import unicodedata
import zipfile
import zlib
from dataclasses import dataclass
from typing import List, Set, Tuple

from servonaut.connectors.manifest import (
    MANIFEST_MAX_BYTES,
    Manifest,
    ManifestError,
    parse_manifest,
)
from servonaut.connectors.market.model import Connector, Version
from servonaut.connectors.rules import WINDOWS_DEVICE_NAMES as _WINDOWS_DEVICES

_LOCAL_HEADER = struct.Struct("<4s5H3L2H")
_END_RECORD = struct.Struct("<4s4H2LH")
_LOCAL_SIGNATURE, _END_SIGNATURE = b"PK\x03\x04", b"PK\x05\x06"
_CENTRAL_HEADER = struct.Struct("<4s6H3L5H2L")
_ZIP64_EXTRA = 0x0001
_ZIP64_LOCATOR_BYTES, _ZIP64_LOCATOR = 20, b"PK\x06\x07"
_ALL_ONES_16 = 0xFFFF
_ENCRYPTED, _SIZES_FOLLOW, _UTF8_NAME = 0x1, 0x8, 0x800
# A second name for a file, which some unzippers prefer to the first.
_UNICODE_PATH_EXTRA = 0x7075
_PYTHON_RE = re.compile(r">=3\.([0-9]+)")
# What a file name may not hold on one of the three systems; ":" covers drives.
_FORBIDDEN_IN_PART = re.compile(r'[\x00-\x1f\x7f\\:<>"|?*]')


class WheelError(ValueError):
    """A wheel that is not installed.

    Attributes:
        reason: A short code of what is wrong.
        detail: The file or field concerned, from the wheel: clean it before
            showing it.
    """

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(f"{reason} {detail!r}" if detail else reason)
        self.reason = reason
        self.detail = detail


@dataclass(frozen=True)
class CheckedWheel:
    manifest: Manifest
    manifest_bytes: bytes


# -- the zip file itself -----------------------------------------------------


def _extra_ids(extra: bytes) -> Set[int]:
    found, position = set(), 0
    while position + 4 <= len(extra):
        kind, length = struct.unpack_from("<2H", extra, position)
        found.add(kind)
        position += 4 + length
    return found


def _check_header(data: bytes, info: zipfile.ZipInfo) -> Tuple[int, int]:
    """Where the file's bytes start and end, if its header agrees with *info*."""
    start = info.header_offset
    fields = _LOCAL_HEADER.unpack_from(data, start)
    signature, _, flags, method, _, _, crc, packed, size, name_length, extra_length = fields
    name_at = start + _LOCAL_HEADER.size
    name = data[name_at:name_at + name_length]
    body = name_at + name_length + extra_length
    encoding = "utf-8" if flags & _UTF8_NAME else "ascii"
    if (
        signature != _LOCAL_SIGNATURE
        or flags != info.flag_bits or flags & (_ENCRYPTED | _SIZES_FOLLOW)
        or method != info.compress_type
        or (crc, packed, size) != (info.CRC, info.compress_size, info.file_size)
        or name.decode(encoding) != info.orig_filename
        or {_UNICODE_PATH_EXTRA, _ZIP64_EXTRA}
        & (_extra_ids(data[name_at + name_length:body]) | _extra_ids(info.extra))
    ):
        raise WheelError("broken_archive", info.orig_filename)
    return body, body + info.compress_size


def _unpack(packed: bytes, info: zipfile.ZipInfo) -> bytes:
    """The file, which has to be exactly as long as it says."""
    if info.compress_type == zipfile.ZIP_STORED:
        content = packed
    elif info.compress_type == zipfile.ZIP_DEFLATED:
        stream = zlib.decompressobj(-zlib.MAX_WBITS)
        content = stream.decompress(packed, info.file_size + 1)
        if not stream.eof or stream.unused_data or stream.unconsumed_tail:
            raise WheelError("broken_archive", info.orig_filename)
    else:
        raise WheelError("broken_archive", info.orig_filename)
    if len(content) != info.file_size or zlib.crc32(content) != info.CRC:
        raise WheelError("broken_archive", info.orig_filename)
    return content


def _check_directory(data: bytes, start: int, end: int, count: int) -> None:
    """What ``zipfile`` does not look at in the *count* entries from *start*."""
    position = start
    for _ in range(count):
        fields = _CENTRAL_HEADER.unpack_from(data, position)
        name_length, extra_length, comment_length, disk = fields[10:14]
        if disk:
            raise WheelError("broken_archive")
        position += _CENTRAL_HEADER.size + name_length + extra_length + comment_length
    # zipfile silently cuts a last name, extra field or comment that runs past the
    # directory, and another unzipper reads on. A zip64 locator is looked for right
    # before the end record, even inside the last entry's comment, and leads to
    # another directory.
    if position != end or data[end - _ZIP64_LOCATOR_BYTES:][:4] == _ZIP64_LOCATOR:
        raise WheelError("broken_archive")


def _check_layout(data: bytes, entries: List[zipfile.ZipInfo]) -> None:
    """Headers, files and directory follow each other, with nothing else."""
    end = 0
    for info in sorted(entries, key=lambda item: item.header_offset):
        if info.header_offset != end:
            raise WheelError("broken_archive", info.orig_filename)
        body, end = _check_header(data, info)
        _unpack(data[body:end], info)
    tail = len(data) - _END_RECORD.size
    signature, disk, first, here, total, size, offset, comment = _END_RECORD.unpack_from(
        data, tail,
    )
    if (
        signature != _END_SIGNATURE or disk or first or comment
        or here != len(entries) or total != len(entries)
        or total == _ALL_ONES_16
        or offset != end
        # zipfile reads the directory at ``tail - size``, others at ``offset``.
        or offset + size != tail
    ):
        raise WheelError("broken_archive")
    _check_directory(data, offset, tail, len(entries))


def _open(data: bytes, max_files: int, max_unpacked_bytes: int) -> List[zipfile.ZipInfo]:
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        entries = archive.infolist()
    if len(entries) > max_files:
        raise WheelError("too_many_files")
    if sum(info.file_size for info in entries) > max_unpacked_bytes:
        raise WheelError("unpacks_too_large")
    _check_layout(data, entries)
    return entries


# -- the names ----------------------------------------------------------------


def is_plain_part(part: str) -> bool:
    """Whether *part* names one file, the same one on every system."""
    # A final dot or space names the same file as without it on Windows.
    return (
        part not in ("", ".", "..")
        and part[-1] not in ". "
        and not _FORBIDDEN_IN_PART.search(part)
        # Windows opens the device also with an ending, such as "aux.py".
        and part.split(".")[0].rstrip(" ").casefold() not in _WINDOWS_DEVICES
    )


def _check_name(info: zipfile.ZipInfo, roots: Tuple[str, str]) -> str:
    """The name of *info* without a folder's final ``/``."""
    name = info.orig_filename
    mode = stat.S_IFMT(info.external_attr >> 16)
    if mode not in (0, stat.S_IFREG, stat.S_IFDIR):
        raise WheelError("link_or_special_file", name)
    is_folder = name.endswith("/")
    if is_folder and info.file_size:
        raise WheelError("bad_name", name)
    parts = name[:-1].split("/") if is_folder else name.split("/")
    if not all(map(is_plain_part, parts)):
        raise WheelError("bad_name", name)
    if parts[0] not in roots or (len(parts) == 1 and not is_folder):
        raise WheelError("outside_package", name)
    return "/".join(parts)


def _check_names(entries: List[zipfile.ZipInfo], roots: Tuple[str, str]) -> None:
    seen: Set[str] = set()
    files: Set[str] = set()
    folders: Set[str] = set()
    for info in entries:
        name = _check_name(info, roots)
        # As a system that folds case and forms of a letter would see it.
        folded = unicodedata.normalize("NFC", name).casefold()
        if folded in seen:
            raise WheelError("name_twice", info.orig_filename)
        seen.add(folded)
        parts = folded.split("/")
        folders.update("/".join(parts[:end]) for end in range(1, len(parts)))
        if not info.orig_filename.endswith("/"):
            files.add(folded)
    both = files & folders
    if both:
        raise WheelError("name_twice", sorted(both)[0])


# -- the manifest ---------------------------------------------------------------


def _manifest_bytes(data: bytes, entries: List[zipfile.ZipInfo], module: str) -> bytes:
    files = {info.orig_filename: info for info in entries}
    for name in (f"{module}/__main__.py", f"{module}/connector.toml"):
        if name not in files:
            raise WheelError("file_missing", name)
    info = files[f"{module}/connector.toml"]
    body, end = _check_header(data, info)
    return _unpack(data[body:end], info)


def _differences(manifest: Manifest, connector: Connector, version: Version) -> List[str]:
    """The fields in which the manifest says something else than the index."""
    release = version.release
    pairs = {
        "id": (manifest.id, connector.id),
        "family": (manifest.family, connector.family),
        "version": (manifest.version, version.version),
        "title": (manifest.title, connector.title),
        "summary": (manifest.summary, connector.summary),
        "license": (manifest.license, connector.license),
        "source": (manifest.source, connector.source),
        "contract": (manifest.contract, release.contract),
        "runtime.module": (manifest.module, release.module),
        "capabilities": (manifest.capabilities, release.capabilities),
        "hosts": (set(manifest.hosts), set(release.hosts)),
        "tools": (set(manifest.tools), set(release.tools)),
        "settings": (
            {(s.key, s.label, s.kind, s.required) for s in manifest.settings},
            {(s.key, s.label, s.kind, s.required) for s in release.settings},
        ),
    }
    return [name for name, (said, signed) in pairs.items() if said != signed]


def _parsed(content: bytes) -> Manifest:
    try:
        return parse_manifest(content)
    except ManifestError as exc:
        raise WheelError("manifest_wrong", exc.field or exc.code) from None


def _check_python(manifest: Manifest, python: Tuple[int, int]) -> None:
    minor = int(_PYTHON_RE.fullmatch(manifest.python_requires)[1])
    if (3, minor) > python:
        raise WheelError("python_too_new", manifest.python_requires)


def _read_manifest(
    data: bytes, module: str, version: str, max_files: int, max_unpacked_bytes: int,
) -> bytes:
    """The manifest of a wheel whose archive and names are sound."""
    try:
        entries = _open(data, max_files, max_unpacked_bytes)
        _check_names(entries, (module, f"{module}-{version}.dist-info"))
        return _manifest_bytes(data, entries, module)
    except WheelError:
        raise
    except (
        zipfile.BadZipFile, zlib.error, struct.error, NotImplementedError,
        RuntimeError, ValueError, EOFError, OSError, IndexError, OverflowError,
    ) as exc:
        raise WheelError("broken_archive") from exc


def _check_manifest(
    content: bytes, connector: Connector, version: Version, python: Tuple[int, int],
) -> Manifest:
    manifest = _parsed(content)
    different = _differences(manifest, connector, version)
    if different:
        raise WheelError("manifest_differs", different[0])
    _check_python(manifest, python)
    return manifest


def check_built_wheel(
    data: bytes, *, module: str, version: str, python: Tuple[int, int],
    max_files: int, max_unpacked_bytes: int,
) -> CheckedWheel:
    """:func:`check_wheel` for a wheel that no index entry describes yet.

    Its manifest is compared with *module* and *version*, which name its
    folders.

    Raises:
        WheelError: The wheel is not built the way a connector has to be.
    """
    content = _read_manifest(data, module, version, max_files, max_unpacked_bytes)
    manifest = _parsed(content)
    if (manifest.module, manifest.version) != (module, version):
        raise WheelError("manifest_differs", "version")
    _check_python(manifest, python)
    return CheckedWheel(manifest, content)


def check_wheel(
    data: bytes, connector: Connector, version: Version, *, python: Tuple[int, int],
    max_files: int, max_unpacked_bytes: int,
) -> CheckedWheel:
    """Check the wheel *data* against the index entry it was downloaded for.

    Args:
        version: A full version of *connector*.
        python: The minor version connectors run with, ``(3, 12)``.

    Raises:
        WheelError: The wheel is not built the way a connector has to be.
    """
    if version.release is None:
        raise ValueError("a version in short form can't be installed")
    content = _read_manifest(
        data, version.release.module, version.version, max_files, max_unpacked_bytes,
    )
    return CheckedWheel(_check_manifest(content, connector, version, python), content)
