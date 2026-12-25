"""The pins of the installer and Python."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from servonaut.connectors.install.pins import (
    PINS_FILE,
    TARGETS,
    PinsError,
    detect_target,
    load_pins,
    parse_pins,
)

_REPOSITORY = Path(__file__).parents[3]
_SHIPPED = _REPOSITORY / "src" / "servonaut" / "connectors" / "install" / PINS_FILE
_VOICE = json.loads(
    (_REPOSITORY / "packaging" / "desktop_shell" / "voice-runtime.json").read_text()
)
_HASH = "a" * 64


def _shipped() -> dict:
    return json.loads(_SHIPPED.read_text())


def _complete() -> dict:
    """The shipped file with made-up hashes for one system."""
    document = _shipped()
    document["uv"]["targets"]["linux-x64-glibc"]["binary_sha256"] = _HASH
    document["python"]["targets"]["linux-x64-glibc"] = {
        "url": "https://github.com/x/y/releases/download/1/python.tar.gz", "sha256": _HASH,
    }
    return document


def _parse(document: dict):
    return parse_pins(json.dumps(document).encode())


def test_the_versions_are_those_of_the_voice_pins():
    pins = load_pins()

    assert pins.uv_version == _VOICE["uv"]["version"]
    assert pins.python_version == _VOICE["python_version"]


def test_every_hash_held_comes_from_the_voice_pins():
    voice = {entry["url"]: entry for entry in _VOICE["uv"]["targets"].values()}
    document = _shipped()

    assert set(document["uv"]["targets"]) == set(TARGETS)
    for entry in filter(None, document["uv"]["targets"].values()):
        assert entry["sha256"] == voice[entry["url"]]["sha256"]
        assert entry["member"] == voice[entry["url"]]["member"]
    # Neither the binaries' hashes nor Python's are held anywhere yet.
    assert all(
        entry["binary_sha256"] is None
        for entry in filter(None, document["uv"]["targets"].values())
    )
    assert not any(document["python"]["targets"].values())


def test_no_system_is_supported_until_it_is_fully_pinned():
    assert all(load_pins().for_target(target) is None for target in (*TARGETS, None))


def test_a_system_with_both_pins_is_supported():
    pins = _parse(_complete())

    found = pins.for_target("linux-x64-glibc")
    assert found.uv.binary_sha256 == _HASH and found.python.sha256 == _HASH
    assert pins.for_target("macos-x64") is None


@pytest.mark.parametrize("part", ["uv", "python"])
def test_one_pin_is_not_enough(part):
    document = _complete()
    document[part]["targets"]["linux-x64-glibc"] = None
    assert _parse(document).for_target("linux-x64-glibc") is None


@pytest.mark.parametrize("facts, target", [
    (("linux", "x86_64", "glibc", False), "linux-x64-glibc"),
    (("linux", "x86_64", "glibc", True), "linux-x64-glibc"),
    (("linux", "aarch64", "", True), "linux-arm64-musl"),
    (("linux", "x86_64", "", False), None),
    (("linux", "riscv64", "glibc", False), None),
    (("linux", "i686", "glibc", False), None),
    (("darwin", "arm64", "", False), "macos-arm64"),
    (("darwin", "x86_64", "", False), "macos-x64"),
    (("win32", "AMD64", "", False), "windows-x64"),
    (("win32", "ARM64", "", False), "windows-arm64"),
    (("freebsd14", "amd64", "", False), None),
])
def test_which_system_this_is(facts, target):
    assert detect_target(*facts) == target


def test_this_computer_is_asked_when_nothing_is_given():
    assert detect_target() in (*TARGETS, None)


@pytest.mark.parametrize("change", [
    ("uv", "url", "http://github.com/a/releases/download/1/x.tar.gz"),
    ("uv", "url", "https://example.test/releases/download/1/x.tar.gz"),
    ("uv", "url", "https://github.com@example.test/x.tar.gz"),  # leak-guard:allow, a made-up URL
    ("uv", "url", "https://github.com/x.tar.gz?a=1"),
    ("uv", "sha256", "A" * 64),
    ("uv", "binary_sha256", "a" * 63),
    ("uv", "member", "../uv"),
    ("uv", "member", "/usr/bin/uv"),
    ("uv", "member", "a\\uv"),
    ("python", "url", "file:///x.tar.gz"),
    ("python", "sha256", None),
], ids=lambda change: f"{change[0]}-{change[1]}")
def test_a_damaged_pin_is_refused(change):
    part, key, value = change
    document = _complete()
    document[part]["targets"]["linux-x64-glibc"][key] = value

    with pytest.raises(PinsError):
        _parse(document)


@pytest.mark.parametrize("damage", [
    lambda d: d.update(schema_version=2),
    lambda d: d["uv"].update(version="latest"),
    lambda d: d["uv"].pop("hosts"),
    lambda d: d["uv"]["targets"].pop("macos-x64"),
    lambda d: d["uv"]["targets"].update({"plan9": None}),
    lambda d: d["python"]["targets"].update({"macos-x64": "soon"}),
])
def test_a_damaged_file_is_refused(damage):
    document = copy.deepcopy(_complete())
    damage(document)
    with pytest.raises(PinsError):
        _parse(document)


def test_not_json_is_refused():
    with pytest.raises(PinsError):
        parse_pins(b"\xff{")
