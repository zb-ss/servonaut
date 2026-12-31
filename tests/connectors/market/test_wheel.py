"""The check of a connector's wheel."""

from __future__ import annotations

import io
import random
import struct
import time
import zipfile
import zlib
from dataclasses import replace

import pytest

from servonaut.connectors.market.wheel import WheelError, check_wheel

from .samples import CONNECTOR, MANIFEST, MODULE, VERSION, entry, files, version, wheel

_PACKAGE = f"{MODULE}/"


def _check(data: bytes, connector=CONNECTOR, offered=VERSION, **changes):
    limits = {"python": (3, 12), "max_files": 5000, "max_unpacked_bytes": 2**26, **changes}
    return check_wheel(data, connector, offered, **limits)


def _refused(data: bytes, **kwargs) -> str:
    with pytest.raises(WheelError) as caught:
        _check(data, **kwargs)
    return caught.value.reason


def test_a_good_wheel_gives_its_manifest():
    checked = _check(wheel())

    assert checked.manifest.id == "community/madecloud"
    assert checked.manifest_bytes == MANIFEST.encode()


def test_stored_files_folders_and_non_ascii_names_are_fine():
    data = wheel(
        None,
        (entry(_PACKAGE, 0o040755, compress_type=zipfile.ZIP_STORED), b""),
        (entry(f"{_PACKAGE}données.txt", compress_type=zipfile.ZIP_STORED), b"x"),
    )
    _check(data)


@pytest.mark.parametrize("name, reason", [
    (f"{_PACKAGE}../../evil.py", "bad_name"),
    (f"{_PACKAGE}./x.py", "bad_name"),
    (f"{_PACKAGE}/x.py", "bad_name"),
    ("/etc/x", "bad_name"),
    (f"{_PACKAGE[:-1]}\\x.py", "bad_name"),
    ("C:/x.py", "bad_name"),
    (f"{_PACKAGE}x.py:stream", "bad_name"),
    (f"{_PACKAGE}x.py.", "bad_name"),
    (f"{_PACKAGE}x ", "bad_name"),
    (f"{_PACKAGE}a\x01b", "bad_name"),
    ("other/x.py", "outside_package"),
    ("evil.pth", "outside_package"),
    (f"{MODULE}-1.0.0.data/scripts/x", "outside_package"),
    (f"{MODULE}-2.0.0.dist-info/x", "outside_package"),
    (f"{MODULE.upper()}/x.py", "outside_package"),
    (MODULE, "outside_package"),
    (f"{_PACKAGE}__MAIN__.py", "name_twice"),
    (f"{_PACKAGE}__main__.py/", "name_twice"),
])
def test_names(name, reason):
    content = b"" if name.endswith("/") else b"x"
    assert _refused(wheel(None, (name, content))) == reason


@pytest.mark.parametrize("name, reason", [
    (f"{_PACKAGE}aux.py", "bad_name"),
    (f"{_PACKAGE}NUL", "bad_name"),
    (f"{_PACKAGE}com7/x.py", "bad_name"),
    (f"{_PACKAGE}con .txt", "bad_name"),
    (f"{_PACKAGE}CONIN$", "bad_name"),
    (f"{_PACKAGE}conout$.py", "bad_name"),
    (f"{_PACKAGE}clock$", "bad_name"),
    (f"{_PACKAGE}com\u00b9", "bad_name"),
    (f"{_PACKAGE}LPT\u00b3.txt", "bad_name"),
])
def test_names_windows_gives_a_device(name, reason):
    assert _refused(wheel(None, (name, b"x"))) == reason


def test_a_longer_name_is_no_device():
    _check(wheel(None, (f"{_PACKAGE}auxiliary.py", b""), (f"{_PACKAGE}com10", b"")))


@pytest.mark.parametrize("names", [
    ("data", "data/x.py"), ("data/x.py", "data"), ("Data", "data/x.py"), ("a/b", "a/b/c/"),
])
def test_a_file_that_is_also_a_folder(names):
    more = [(f"{_PACKAGE}{name}", b"") for name in names]
    assert _refused(wheel(None, *more)) == "name_twice"


# -- zip64 ---------------------------------------------------------------------


def _header(
    name: str, content: bytes, extra: bytes = b"", *, method=0, crc=None, size=None,
) -> bytes:
    """*content* is what stands in the archive; the rest is what is said of it."""
    return struct.pack(
        "<4s5H3L2H", b"PK\x03\x04", 20, 0, method, 0, 0x5C21,
        zlib.crc32(content) if crc is None else crc, len(content),
        len(content) if size is None else size, len(name), len(extra),
    ) + name.encode() + extra + content


def _record(
    name: str, content: bytes, offset: int, extra: bytes = b"", *, method=0, crc=None,
    size=None, comment: bytes = b"",
) -> bytes:
    return struct.pack(
        "<4s6H3L5H2L", b"PK\x01\x02", 0x0314, 20, 0, method, 0, 0x5C21,
        zlib.crc32(content) if crc is None else crc, len(content),
        len(content) if size is None else size, len(name), len(extra), len(comment),
        0, 0, 0o100644 << 16, offset,
    ) + name.encode() + extra + comment


def _archive(*, gap=b"", before_directory=b"", last=None, extras=("", b""), comment=b""):
    """The good files by hand, with one thing about them changed.

    Args:
        gap: Bytes between the first file and the second.
        last: ``(content, said)`` of one more file, ``said`` as for the header.
        extras: Where, and which extra field the first file gets there.
        comment: Of the last file in the directory.
    """
    contents = [(name, content, {}) for name, content in files().items()]
    if last is not None:
        contents.append((f"{_PACKAGE}last", *last))
    where, extra = extras
    body, directory = b"", b""
    for index, (name, content, said) in enumerate(contents):
        first = index == 0
        offset = len(body)
        body += _header(name, content, extra if first and where == "header" else b"", **said)
        body += gap if first else b""
        directory += _record(
            name, content, offset, extra if first and where == "directory" else b"",
            comment=comment if index == len(contents) - 1 else b"", **said,
        )
    body += before_directory
    return body + directory + _end_record(len(contents), len(directory), len(body))


def _end_record(count: int, size: int, offset: int) -> bytes:
    return struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, count, count, size, offset, 0)


def _stored(contents: list) -> tuple:
    blob, offsets = b"", []
    for name, content in contents:
        offsets.append(len(blob))
        blob += _header(name, content)
    return blob, offsets


def _records(contents: list, offsets: list, base: int = 0) -> bytes:
    return b"".join(
        _record(name, content, base + offset)
        for (name, content), offset in zip(contents, offsets)
    )


def _zip64_end_record(count: int, size: int, offset: int, at: int) -> bytes:
    record = struct.pack(
        "<4sQ2H2L4Q", b"PK\x06\x06", 44, 45, 45, 0, 0, count, count, size, offset,
    )
    return record + struct.pack("<4sLQL", b"PK\x06\x07", 0, at, 1)


def test_the_archive_built_by_hand_is_a_good_one():
    contents = list(files().items())
    body, offsets = _stored(contents)
    directory = _records(contents, offsets)

    _check(body + directory + _end_record(len(contents), len(directory), len(body)))


def test_two_directories():
    """zipfile goes by the zip64 record to one, other unzippers read the other."""
    clean = list(files().items())
    evil = [
        (name, b"import os\n" if name.endswith("__main__.py") else content)
        for name, content in clean
    ] + [("evil.pth", b"import os\n")]
    inner, inner_offsets = _stored(evil)
    outer = clean + [(f"{_PACKAGE}data.bin", inner)]
    body, offsets = _stored(outer)
    inner_at = offsets[-1] + 30 + len(outer[-1][0])
    shown = _records(outer, offsets)
    other = _records(evil, inner_offsets, inner_at)
    at_shown = len(body) + len(other)
    end64 = _zip64_end_record(len(outer), len(shown), at_shown, at_shown + len(shown))
    tail = len(other) + len(shown) + len(end64)
    data = body + other + shown + end64 + _end_record(len(outer), tail, len(body))

    assert _refused(data) == "broken_archive"


def test_a_zip64_record_between_directory_and_end():
    contents = list(files().items())
    body, offsets = _stored(contents)
    directory = _records(contents, offsets)
    at = len(body) + len(directory)
    end64 = _zip64_end_record(len(contents), len(directory), len(body), at)
    size = len(directory) + len(end64)

    assert _refused(body + directory + end64 + _end_record(len(contents), size, len(body))) == (
        "broken_archive"
    )


@pytest.mark.parametrize("where", ["header", "directory"])
@pytest.mark.parametrize("field", [0x0001, 0x7075], ids=["zip64", "second name"])
def test_an_extra_field_that_is_not_taken(where, field):
    extra = struct.pack("<2H8s", field, 8, b"\0" * 8)

    assert _refused(_archive(extras=(where, extra))) == "broken_archive"


@pytest.mark.parametrize("more", [1, 22, 500])
@pytest.mark.parametrize("length_at", [28, 30, 32], ids=["name", "extra", "comment"])
def test_a_last_entry_that_runs_past_the_directory(length_at, more):
    """zipfile cuts it without a word; another unzipper reads the end record on."""
    data = bytearray(_archive())
    tail = len(data) - 22
    position = last = struct.unpack_from("<L", data, tail + 16)[0]
    while position < tail:
        last = position
        position += 46 + sum(struct.unpack_from("<3H", data, position + 28))
    length = struct.unpack_from("<H", data, last + length_at)[0]
    struct.pack_into("<H", data, last + length_at, length + more)

    assert _refused(bytes(data)) == "broken_archive"


def test_a_locator_in_the_comment_of_the_last_file():
    """zipfile looks for one in the 20 bytes before the end record, whatever they are."""
    clean = list(files().items())
    inner, inner_offsets = _stored(clean)
    outer = clean + [(f"{_PACKAGE}data.bin", inner)]
    body, offsets = _stored(outer)
    inner_at = offsets[-1] + 30 + len(outer[-1][0])
    hidden = _records(clean, inner_offsets, inner_at)
    body, offsets = _stored(outer + [(f"{_PACKAGE}dir.bin", hidden)])
    hidden_at = offsets[-1] + 30 + len(f"{_PACKAGE}dir.bin")
    everything = outer + [(f"{_PACKAGE}dir.bin", hidden)]
    shown = _records(everything[:-1], offsets[:-1])
    name, content = everything[-1]
    # The record stands right before its locator, both in the last comment.
    comment_at = len(body) + len(shown) + 46 + len(name)
    comment = _zip64_end_record(len(clean), len(hidden), hidden_at, comment_at)
    directory = shown + _record(name, content, offsets[-1], comment=comment)

    data = body + directory + _end_record(len(everything), len(directory), len(body))

    assert _refused(data) == "broken_archive"


def _deflated(content: bytes, extra: bytes = b"") -> tuple:
    packer = zlib.compressobj(wbits=-zlib.MAX_WBITS)
    packed = packer.compress(content) + packer.flush() + extra
    return packed, {"method": 8, "crc": zlib.crc32(content), "size": len(content)}


def test_one_more_file_by_hand_is_fine():
    _check(_archive(last=_deflated(b"abc")))
    _check(_archive(last=(b"abc", {})))


@pytest.mark.parametrize("change", [
    {"gap": b"between"},
    {"before_directory": b"between"},
    {"last": _deflated(b"abc", b"x")},
    {"last": (b"abc", {"crc": 1})},
    {"last": (b"abc", {"size": 4})},
], ids=["gap", "before the directory", "after the stream", "checksum", "length"])
def test_an_archive_that_is_not_laid_out_that_way(change):
    assert _refused(_archive(**change)) == "broken_archive"


def _end_changed(data: bytes, at: int, value: int) -> bytes:
    return _patched(data, len(data) - 22 + at, struct.pack("<H", value))


@pytest.mark.parametrize("at, value", [(4, 1), (6, 1), (20, 1)],
                         ids=["disk", "first disk", "comment"])
def test_an_end_record_that_says_more(at, value):
    assert _refused(_end_changed(wheel(), at, value)) == "broken_archive"


def test_an_end_record_that_counts_wrong():
    data = wheel()
    count = len(files())
    data = _end_changed(_end_changed(data, 8, count + 1), 10, count + 1)

    assert _refused(data) == "broken_archive"


def test_a_count_that_is_all_ones():
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        for name, content in files().items():
            archive.writestr(name, content)
        for number in range(0xFFFF - len(files())):
            archive.writestr(f"{_PACKAGE}{number}", b"")

    assert _refused(stream.getvalue(), max_files=70_000) == "broken_archive"


def test_a_file_on_another_disk():
    data = wheel()
    disk = _central(data, _MAIN) + 34

    assert _refused(_patched(data, disk, b"\x01\0")) == "broken_archive"


def test_flags_that_only_the_directory_has():
    data = wheel()
    flags = _central(data, _MAIN) + 8

    assert _refused(_patched(data, flags, b"\x00\x08")) == "broken_archive"


def test_a_folder_with_content():
    assert _refused(wheel(None, (f"{_PACKAGE}folder/", b"x"))) == "bad_name"


def test_the_family_of_the_index():
    assert _refused(wheel(), connector=replace(CONNECTOR, family="other")) == "manifest_differs"


def test_one_letter_written_two_ways_is_one_name():
    data = wheel(None, (f"{_PACKAGE}\u00e9", b""), (f"{_PACKAGE}e\u0301", b""))
    assert _refused(data) == "name_twice"


@pytest.mark.parametrize("mode", [0o120777, 0o010644, 0o020644, 0o060644, 0o140644])
def test_no_link_and_no_special_file(mode):
    data = wheel(None, (entry(f"{_PACKAGE}x", mode), b"../../x"))
    assert _refused(data) == "link_or_special_file"


@pytest.mark.parametrize("missing", ["__main__.py", "connector.toml"])
def test_the_files_a_connector_needs(missing):
    contents = files()
    del contents[_PACKAGE + missing]
    assert _refused(wheel(contents)) == "file_missing"


def test_a_manifest_that_is_too_large_or_wrong():
    large = MANIFEST + "#" * 65_537
    assert _refused(wheel(files(large))) == "manifest_wrong"
    assert _refused(wheel(files("not toml ["))) == "manifest_wrong"


@pytest.mark.parametrize("old, new, field", [
    ('id = "community/madecloud"', 'id = "other/madecloud"', "id"),
    ('version = "1.0.0"', 'version = "1.0.1"', "version"),
    ('title = "Made Cloud"', 'title = "Made Cloud 2"', "title"),
    ("A made-up provider.", "Another.", "summary"),
    ('license = "MIT"', 'license = "GPL-3.0"', "license"),
    ("x/madecloud", "y/madecloud", "source"),
    ("contract = 1", "contract = 2", "contract"),
    (f'module = "{MODULE}"', 'module = "other"', "runtime.module"),
    ('["list", "tools"]', '["list", "state", "tools"]', "capabilities"),
    ('"api.example.test", ', '"api.example.test", "more.example.test", ', "hosts"),
    ('effect = "read"', 'effect = "write"', "tools"),
    ('label = "Token"', 'label = "Key"', "settings"),
    ('kind = "secret"', 'kind = "text"', "settings"),
    ("required = true", "required = false", "settings"),
])
def test_the_manifest_says_what_the_index_says(old, new, field):
    assert MANIFEST.count(old) == 1
    with pytest.raises(WheelError) as caught:
        _check(wheel(files(MANIFEST.replace(old, new))))
    assert (caught.value.reason, caught.value.detail) == ("manifest_differs", field)


def test_another_family_in_the_manifest():
    text = MANIFEST.replace('community/madecloud"', 'community/other"').replace(
        'family = "madecloud"', 'family = "other"',
    )
    assert _refused(wheel(files(text))) == "manifest_differs"


def test_the_python_it_asks_for():
    data = wheel(files(MANIFEST.replace(">=3.12", ">=3.13")))
    assert _refused(data) == "python_too_new"
    _check(data, python=(3, 13))


def test_the_limits():
    contents = {**files(), **{f"{_PACKAGE}f{n}": b"" for n in range(20)}}
    assert _refused(wheel(contents), max_files=len(contents) - 1) == "too_many_files"
    _check(wheel(contents), max_files=len(contents))
    size = sum(map(len, contents.values()))
    assert _refused(wheel(contents), max_unpacked_bytes=size - 1) == "unpacks_too_large"
    _check(wheel(contents), max_unpacked_bytes=size)


def test_a_version_that_can_not_be_installed():
    with pytest.raises(ValueError):
        _check(wheel(), offered=replace(VERSION, release=None))


def test_the_module_is_the_one_of_the_index():
    assert _refused(wheel(), offered=version(module="other_module")) == "outside_package"


# -- crafted zip files -----------------------------------------------------------


def _central(data: bytes, name: str) -> int:
    """Where the directory entry of *name* starts."""
    return data.rindex(name.encode()) - 46


def _local(data: bytes, name: str) -> int:
    return data.index(name.encode()) - 30


def _patched(data: bytes, at: int, value: bytes) -> bytes:
    return data[:at] + value + data[at + len(value):]


_MAIN = f"{_PACKAGE}__main__.py"


def test_a_file_that_unpacks_to_more_than_it_says():
    content = b"A" * 100_000
    data = wheel(None, (f"{_PACKAGE}bomb", content))
    name = f"{_PACKAGE}bomb"
    # Declare 10 bytes, with the right checksum for them, in both places.
    said = struct.pack("<L", zlib.crc32(content[:10]))
    for at, crc, size in ((_local(data, name), 14, 22), (_central(data, name), 16, 24)):
        data = _patched(data, at + crc, said)
        data = _patched(data, at + size, struct.pack("<L", 10))

    assert _refused(data) == "broken_archive"


@pytest.mark.parametrize("offset, value", [
    (14, b"\0\0\0\0"),          # another checksum in the header
    (22, b"\x01\0\0\0"),        # another size
    (8, b"\0\0"),               # another method
    (6, b"\x08\0"),             # other flags
    (30, b"x"),                 # another name
], ids=["crc", "size", "method", "flags", "name"])
def test_a_header_that_disagrees_with_the_directory(offset, value):
    data = wheel()
    assert _refused(_patched(data, _local(data, _MAIN) + offset, value)) == "broken_archive"


def test_a_file_that_is_not_in_the_directory():
    # A whole second archive in front: a reader of the headers would find it.
    hidden = wheel({"evil.pth": b"import os"})
    hidden = hidden[:hidden.index(b"PK\x01\x02")]
    assert _refused(hidden + wheel()) == "broken_archive"


@pytest.mark.parametrize("data", [
    wheel() + b"tail",
    b"head" + wheel(),
    wheel()[:-1],
    wheel()[:100],
    b"",
    b"PK\x05\x06" + bytes(18),
    b"not a zip file at all",
], ids=["tail", "head", "short", "cut", "empty", "no-files", "text"])
def test_bytes_around_the_archive_or_no_archive(data):
    assert _refused(data) in ("broken_archive", "file_missing")


def test_a_second_name_in_an_extra_field():
    extra = struct.pack("<2HBL", 0x7075, 14, 1, 0) + b"evil.pth"
    extra = struct.pack("<2H", 0x7075, len(extra) - 4) + extra[4:]
    data = wheel(None, (entry(f"{_PACKAGE}x", extra=extra), b""))
    assert _refused(data) == "broken_archive"


def test_another_compression_or_a_marked_secret():
    data = wheel(None, (entry(f"{_PACKAGE}x", compress_type=zipfile.ZIP_BZIP2), b"x" * 100))
    assert _refused(data) == "broken_archive"
    data = wheel()
    data = _patched(data, _local(data, _MAIN) + 6, b"\x01\0")
    data = _patched(data, _central(data, _MAIN) + 8, b"\x01\0")
    assert _refused(data) == "broken_archive"


def test_random_damage_only_ever_refuses():
    rng = random.Random(20270123)
    good = wheel()
    reasons, accepted = set(), 0
    started = time.process_time()
    for _ in range(3000):
        data = bytearray(good)
        for _ in range(rng.randint(1, 3)):
            at = rng.randrange(len(data))
            data[at:at + rng.randint(0, 2)] = rng.randbytes(rng.randint(0, 2))
        try:
            checked = _check(bytes(data))
        except WheelError as refused:
            reasons.add(refused.reason)
            continue
        accepted += 1  # times, versions and attributes are not looked at
        assert checked.manifest_bytes == MANIFEST.encode()
    assert "broken_archive" in reasons and accepted < 3000
    assert time.process_time() - started < 60


def _four_bytes_for(data: bytes, checksum: int) -> bytes:
    """Bytes that give ``data + these`` the *checksum*; CRC-32 is linear."""
    start = zlib.crc32(data)
    zero = zlib.crc32(bytes(4), start)
    rows: dict = {}
    for bit in range(32):
        value, bits = zlib.crc32((1 << bit).to_bytes(4, "little"), start) ^ zero, 1 << bit
        while value.bit_length() in rows:
            other = rows[value.bit_length()]
            value, bits = value ^ other[0], bits ^ other[1]
        rows[value.bit_length()] = (value, bits)
    wanted, found = checksum ^ zero, 0
    while wanted:
        value, bits = rows[wanted.bit_length()]
        wanted, found = wanted ^ value, found ^ bits
    return found.to_bytes(4, "little")


def test_a_second_directory_inside_a_file_without_zip64():
    """zipfile takes the directory's size from the end record, others its offset."""
    name, checksum = f"{_PACKAGE}data.bin", 0x12345678
    contents = list(files().items()) + [(name, b"")]
    body, offsets = _stored(contents)
    content_at = len(body)
    shown = _records([("evil.pth", b"")] * len(contents), [0] * len(contents))

    def _hidden(shift: int, size: int) -> bytes:
        chain = b""
        for index, ((each, data), offset) in enumerate(zip(contents, offsets)):
            last = index == len(contents) - 1
            chain += _record(
                each, data, offset + shift,
                crc=checksum if last else None, size=size if last else None,
            )
        # The packed size of the last record, and its comment over what follows.
        start = len(chain) - 46 - len(name)
        chain = _patched(chain, start + 20, struct.pack("<L", size))
        return _patched(chain, start + 32, struct.pack("<H", 4 + len(shown)))

    size = len(_hidden(0, 0)) + 4
    end_of_files = content_at + size
    chain = _hidden(end_of_files - content_at, size)
    contents[-1] = (name, chain + _four_bytes_for(chain, checksum))
    body, offsets = _stored(contents)
    data = body + shown + _end_record(
        len(contents), len(body) + len(shown) - content_at, len(body),
    )

    with zipfile.ZipFile(io.BytesIO(data)) as seen:  # it takes the hidden one
        assert seen.namelist() == [each for each, _ in contents]
    assert _refused(data) == "broken_archive"
