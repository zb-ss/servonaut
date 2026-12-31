"""The lock file of a connector and what the installer is given from it.

``data/lock_cases.json`` is shared with the other programs that read a lock
file, in the form of the index's test file.
"""

from __future__ import annotations

import base64
import hashlib
import json
import random
import time
from dataclasses import asdict
from pathlib import Path

import pytest

from servonaut.connectors.market.lockfile import (
    LOCK_MAX_BYTES,
    LockError,
    Pin,
    parse_lock,
    write_requirements,
)

_FILE = Path(__file__).parents[1] / "data" / "lock_cases.json"
_SHA256 = "af873635cec9fc756c571f64e1063fc35ef0c9fadd94c5ef97373eb9b523ae6c"
_SHARED = json.loads(_FILE.read_bytes())
_MAX_PINS = _SHARED["config"]["max_pins"]
_WHEEL_HASH = "c" * 64


def _bytes(value) -> bytes:
    if isinstance(value, str):
        return base64.b64decode(value)
    return b"".join(
        base64.b64decode(part) if isinstance(part, str)
        else base64.b64decode(part["repeat"]) * part["times"]
        for part in value["concat"]
    )


def _run(case: dict) -> dict:
    try:
        pins = parse_lock(_bytes(case["input"]), max_pins=_MAX_PINS)
    except LockError as error:
        assert str(error).endswith(".")
        return {"result": "refused", "error": error.code}
    if "pin_count" in case["expect"]:
        return {"result": "valid", "pin_count": len(pins)}
    return {"result": "valid", "pins": [{**asdict(p), "hashes": list(p.hashes)} for p in pins]}


def test_the_shared_file_is_the_published_one():
    assert hashlib.sha256(_FILE.read_bytes()).hexdigest() == _SHA256
    assert len({case["name"] for case in _SHARED["cases"]}) == len(_SHARED["cases"]) == 86
    assert _SHARED["revision"] == 3


@pytest.mark.parametrize("case", _SHARED["cases"], ids=lambda case: case["name"])
def test_shared_case(case):
    assert _run(case) == case["expect"], case["proves"]
    if "text" in case:
        assert case["text"].encode("utf-8") == _bytes(case["input"])


def test_a_lock_file_that_uv_wrote():
    """``uv pip compile --universal --generate-hashes``, as the author guide says."""
    pins = parse_lock((_FILE.parent / "uv_requirements.lock").read_bytes(), max_pins=_MAX_PINS)

    assert [(pin.name, pin.marker, len(pin.hashes)) for pin in pins] == [
        ("charset-normalizer", "", 172),
        ("colorama", "sys_platform == 'win32'", 2),
        ("idna", "", 2),
    ]


def test_the_pin_limit_is_the_callers():
    two = b"".join(
        f"{name}==1 \\\n    --hash=sha256:{'a' * 64}\n".encode() for name in ("a", "b")
    )
    assert len(parse_lock(two, max_pins=2)) == 2
    with pytest.raises(LockError):
        parse_lock(two, max_pins=1)


# -- what the installer reads ------------------------------------------------

_PINS = (
    Pin("anyio", "4.9.0", "", ("a" * 64, "b" * 64)),
    Pin("pywin32", "311", "sys_platform == 'win32'", ("d" * 64,)),
)


def _wheel(folder: Path, name: str = "made_up") -> Path:
    return folder / f"{name}-1.0.0-py3-none-any.whl"


def test_one_line_a_pin_and_the_wheel_last(tmp_path):
    wheel = _wheel(tmp_path / "a folder #1")

    written = write_requirements(_PINS, wheel, _WHEEL_HASH)

    assert written == (
        f"anyio==4.9.0 --hash=sha256:{'a' * 64} --hash=sha256:{'b' * 64}\n"
        f"pywin32==311 ; sys_platform == 'win32' --hash=sha256:{'d' * 64}\n"
        f"made_up @ {wheel.as_uri()} --hash=sha256:{_WHEEL_HASH}\n"
    )
    assert "%20" in written and "%23" in written  # no space or # left in the address
    assert write_requirements(_PINS, wheel, _WHEEL_HASH) == written


def test_the_pins_survive_being_written_and_read_again(tmp_path):
    written = write_requirements(_PINS, _wheel(tmp_path), _WHEEL_HASH)
    pins = "".join(written.splitlines(keepends=True)[:-1])

    again = pins.replace(" --hash", " \\\n    --hash").encode()

    assert parse_lock(again, max_pins=_MAX_PINS) == _PINS


@pytest.mark.parametrize("wheel, digest, error", [
    (Path("made_up-1.0.0-py3-none-any.whl"), _WHEEL_HASH, ValueError),  # not absolute
    (_wheel(Path("/x"), "Made Up"), _WHEEL_HASH, ValueError),
    (_wheel(Path("/x")), "c" * 63, ValueError),
    (_wheel(Path("/x")), f"{_WHEEL_HASH}\n--index-url x", ValueError),
    (_wheel(Path("/x"), "anyio"), _WHEEL_HASH, LockError),  # also pinned
])
def test_only_a_verified_wheel_is_written(wheel, digest, error):
    with pytest.raises(error):
        write_requirements(_PINS, wheel, digest)


# -- hostile input -----------------------------------------------------------


@pytest.mark.parametrize("data", [
    b"a" * LOCK_MAX_BYTES,
    b"a-" * (LOCK_MAX_BYTES // 2),
    b"a==1" + b" " * (LOCK_MAX_BYTES - 4),
    b"a==1 ; " + b"x " * (LOCK_MAX_BYTES // 2 - 4),
    b"a==1 ; " + b"'" * (LOCK_MAX_BYTES - 7),
    b"a==1" + (b" \\\n    --hash=sha256:" + b"a" * 64) * 12_000,
], ids=["name", "hyphens", "spaces", "marker", "quotes", "hashes"])
def test_a_file_of_the_full_size_is_refused_quickly(data):
    started = time.process_time()
    with pytest.raises(LockError):
        parse_lock(data[:LOCK_MAX_BYTES], max_pins=_MAX_PINS)
    assert time.process_time() - started < 5


def test_nothing_but_a_refusal_leaves_the_parser():
    rng = random.Random(20270122)
    good = (
        "anyio==4.9.0 ; os_name == 'nt' \\\n    --hash=sha256:" + "a" * 64 + "\n"
    ).encode() * 1
    scraps = (b"", b"\n", b"\r", b"\x00", b"\xff", b"'", b'"', b"#", b"-", b" ", b"\\",
              b"--index-url x ", b"@", b";")
    accepted = 0
    for _ in range(20_000):
        data = bytearray(good)
        for _ in range(rng.randint(1, 3)):
            at = rng.randrange(len(data) + 1)
            data[at:at + rng.randint(0, 3)] = rng.choice(scraps)
        try:
            pins = parse_lock(bytes(data), max_pins=_MAX_PINS)
        except LockError:
            continue
        accepted += 1
        for pin in pins:  # nothing that could become an option of the installer
            assert not {"-", "#", "\n", "\\"} & set(pin.marker)
    assert accepted


@pytest.mark.parametrize("module, name", [
    ("made__cloud", "made-cloud"), ("madecloud_", "madecloud"),
])
def test_the_own_package_in_another_spelling(tmp_path, module, name):
    wheel = tmp_path / f"{module}-1.0.0-py3-none-any.whl"

    with pytest.raises(LockError):
        write_requirements([Pin(name, "1.0", "", ("e" * 64,))], wheel, _WHEEL_HASH)
