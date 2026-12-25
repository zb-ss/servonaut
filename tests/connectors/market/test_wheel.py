"""The check of a connector's wheel."""

from __future__ import annotations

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
    started = time.perf_counter()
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
    assert time.perf_counter() - started < 60
