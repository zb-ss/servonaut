#!/usr/bin/env python3
"""Write the pins of the installer and Python that connectors are installed with.

``--from-voice-pins`` downloads nothing: it takes what the voice runtime already
pins and leaves every other hash null, which keeps that system unsupported.

Without it, the script reads the two releases from GitHub, refuses one younger
than the cooldown of the voice pins, DOWNLOADS every archive, checks it against
the release's own digest and hashes the ``uv`` binary inside. The ``uv`` and
Python versions are those of the voice pins, so that the binary a desktop build
bundles is the pinned one.

The whole run has ``build_download.timeout_seconds`` of the voice pins.

``--python-build`` must be the build that this ``uv`` version has in its own
list for this Python: ``uv`` asks a mirror only for that one, so pins of any
other build can't be installed.

    python scripts/connectors/update_runtime_pins.py --from-voice-pins
    python scripts/connectors/update_runtime_pins.py --python-build 20270101
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Optional, Sequence

_REPOSITORY = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_REPOSITORY / "src"))

from servonaut.connectors.install.pins import PINS_FILE, TARGETS, parse_pins  # noqa: E402
from servonaut.utils.pinned_asset import AssetRules, extract_pinned_member  # noqa: E402

_VOICE_PINS = _REPOSITORY / "packaging" / "desktop_shell" / "voice-runtime.json"
_OUTPUT = _REPOSITORY / "src" / "servonaut" / "connectors" / "install" / PINS_FILE
_HOST = "github.com"
_UV_REPOSITORY = "astral-sh/uv"
_PYTHON_REPOSITORY = "astral-sh/python-build-standalone"
_METADATA_MAX_BYTES = 8 * 1024 * 1024
_TRIPLES = {
    "linux-x64-glibc": "x86_64-unknown-linux-gnu",
    "linux-arm64-glibc": "aarch64-unknown-linux-gnu",
    "linux-x64-musl": "x86_64-unknown-linux-musl",
    "linux-arm64-musl": "aarch64-unknown-linux-musl",
    "macos-x64": "x86_64-apple-darwin",
    "macos-arm64": "aarch64-apple-darwin",
    "windows-x64": "x86_64-pc-windows-msvc",
    "windows-arm64": "aarch64-pc-windows-msvc",
}
#: The voice pin's names for the same builds of ``uv``.
_VOICE_TARGETS = {
    "linux-x64-glibc": "linux-x64-ubuntu-22.04",
    "macos-x64": "macos-x64",
    "macos-arm64": "macos-arm64",
    "windows-x64": "windows-x64",
}


class PinError(Exception):
    """The pins can't be written from what was found."""


def _uv_asset(target: str) -> tuple:
    """The archive name of ``uv`` for *target* and the binary's name in it."""
    triple = _TRIPLES[target]
    if target.startswith("windows"):
        return f"uv-{triple}.zip", "uv.exe"
    return f"uv-{triple}.tar.gz", f"uv-{triple}/uv"


def _python_asset(target: str, version: str, build: str) -> str:
    return f"cpython-{version}+{build}-{_TRIPLES[target]}-install_only_stripped.tar.gz"


def _release_url(repository: str, tag: str, name: str) -> str:
    return f"https://{_HOST}/{repository}/releases/download/{tag}/{urllib.parse.quote(name)}"


def _document(voice: dict, uv: Dict[str, Any], python: Dict[str, Any]) -> dict:
    return {
        "$comment": (
            "Written by scripts/connectors/update_runtime_pins.py. A null entry or "
            "hash is not pinned: connectors can't be installed on that system."
        ),
        "schema_version": 1,
        "minimum_release_age_days": voice["minimum_release_age_days"],
        "uv": {
            "version": voice["uv"]["version"], "hosts": [_HOST],
            "targets": {target: uv.get(target) for target in TARGETS},
        },
        "python": {
            "version": voice["python_version"], "hosts": [_HOST],
            "targets": {target: python.get(target) for target in TARGETS},
        },
    }


def from_voice_pins(voice: dict) -> dict:
    """What can be pinned without a download: the archives of the voice pins.

    They don't hold the hash of the binary inside, so no target is usable yet.
    """
    held = voice["uv"]["targets"]
    uv = {
        target: {
            "url": held[name]["url"], "sha256": held[name]["sha256"],
            "member": held[name]["member"], "binary_sha256": None,
        }
        for target, name in _VOICE_TARGETS.items() if name in held
    }
    return _document(voice, uv, {})


class _Source:
    """The releases, over the two addresses the script is given."""

    def __init__(self, api_base: str, download_base: str, limits: dict) -> None:
        self._api = api_base.rstrip("/")
        self._downloads = download_base.rstrip("/")
        self._limits = limits
        self._deadline = time.monotonic() + limits["timeout_seconds"]

    def _chunks(self, url: str):
        """The answer to *url* as it arrives, within the run's time."""
        timeout = self._limits["socket_timeout_seconds"]
        with urllib.request.urlopen(url, timeout=timeout) as answer:
            while chunk := answer.read1(1024 * 1024):
                if time.monotonic() > self._deadline:
                    raise PinError("The time for the whole run is up.")
                yield chunk

    def release(self, repository: str, tag: str, min_age_days: int) -> Dict[str, str]:
        """Asset name to SHA-256 of a release older than the cooldown."""
        url = f"{self._api}/repos/{repository}/releases/tags/{tag}"
        body = bytearray()
        for chunk in self._chunks(url):
            body += chunk
            if len(body) > _METADATA_MAX_BYTES:
                raise PinError(f"The description of {repository} {tag} is too large.")
        data = json.loads(bytes(body))
        published = datetime.fromisoformat(data["published_at"].replace("Z", "+00:00"))
        if datetime.now(timezone.utc) - published < timedelta(days=min_age_days):
            raise PinError(f"{repository} {tag} is younger than {min_age_days} days.")
        return {
            asset["name"]: asset["digest"].removeprefix("sha256:")
            for asset in data["assets"]
            if str(asset.get("digest") or "").startswith("sha256:")
        }

    def fetch(self, repository: str, tag: str, name: str, sha256: str, to: Path) -> None:
        url = f"{self._downloads}/{repository}/releases/download/{tag}/{urllib.parse.quote(name)}"
        digest, total = hashlib.sha256(), 0
        with to.open("xb") as stream:
            for chunk in self._chunks(url):
                total += len(chunk)
                if total > self._limits["max_archive_bytes"]:
                    raise PinError(f"{name} is too large.")
                digest.update(chunk)
                stream.write(chunk)
        if digest.hexdigest() != sha256:
            raise PinError(f"{name} is not the file the release describes.")


def _digest_of(assets: Dict[str, str], name: str) -> str:
    if name not in assets:
        raise PinError(f"The release has no {name} with a digest.")
    return assets[name]


def _uv_pin(source: _Source, version: str, target: str, assets: Dict[str, str],
            work: Path, max_member_bytes: int) -> dict:
    name, member = _uv_asset(target)
    sha256 = _digest_of(assets, name)
    archive, binary = work / name, work / f"{target}-binary"
    source.fetch(_UV_REPOSITORY, version, name, sha256, archive)
    rules = AssetRules(f"{name}:", PinError, lambda url, is_redirect: None)
    kind = "zip" if name.endswith(".zip") else "tar.gz"
    extract_pinned_member(rules, archive, kind, member, binary, max_member_bytes)
    pin = {
        "url": _release_url(_UV_REPOSITORY, version, name), "sha256": sha256,
        "member": member, "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
    }
    archive.unlink()
    binary.unlink()
    return pin


def _python_pin(source: _Source, version: str, build: str, target: str,
                assets: Dict[str, str], work: Path) -> dict:
    name = _python_asset(target, version, build)
    sha256 = _digest_of(assets, name)
    archive = work / name
    source.fetch(_PYTHON_REPOSITORY, build, name, sha256, archive)
    archive.unlink()
    return {"url": _release_url(_PYTHON_REPOSITORY, build, name), "sha256": sha256}


def from_releases(voice: dict, source: _Source, build: str, work: Path) -> dict:
    """Every target pinned, from the releases themselves."""
    age, version = voice["minimum_release_age_days"], voice["uv"]["version"]
    python = voice["python_version"]
    uv_assets = source.release(_UV_REPOSITORY, version, age)
    python_assets = source.release(_PYTHON_REPOSITORY, build, age)
    largest = voice["build_download"]["max_member_bytes"]
    return _document(
        voice,
        {t: _uv_pin(source, version, t, uv_assets, work, largest) for t in TARGETS},
        {t: _python_pin(source, python, build, t, python_assets, work) for t in TARGETS},
    )


def _arguments(argv: Optional[Sequence[str]]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    how = parser.add_mutually_exclusive_group(required=True)
    how.add_argument("--from-voice-pins", action="store_true", help="download nothing")
    how.add_argument(
        "--python-build",
        help=(
            "the python-build-standalone release tag; it must be the build the "
            "pinned uv version lists for the pinned Python, or uv won't install it"
        ),
    )
    parser.add_argument("--voice-pins", type=Path, default=_VOICE_PINS)
    parser.add_argument("--output", type=Path, default=_OUTPUT)
    parser.add_argument("--api-base", default="https://api.github.com")
    parser.add_argument("--download-base", default=f"https://{_HOST}")
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    options = _arguments(argv)
    voice = json.loads(options.voice_pins.read_text(encoding="utf-8"))
    try:
        if options.from_voice_pins:
            document = from_voice_pins(voice)
        else:
            source = _Source(options.api_base, options.download_base, voice["build_download"])
            with tempfile.TemporaryDirectory() as work:
                document = from_releases(voice, source, options.python_build, Path(work))
        text = json.dumps(document, indent=2) + "\n"
        parse_pins(text.encode("utf-8"))  # never write what the app can't read
    except (PinError, OSError, ValueError, KeyError) as exc:
        print(f"Pins not written: {exc}", file=sys.stderr)
        return 1
    options.output.write_text(text, encoding="utf-8", newline="\n")
    print(f"Wrote {options.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
