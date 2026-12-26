"""The script that writes the pins, against a server on this computer only."""

from __future__ import annotations

import functools
import hashlib
import io
import json
import tarfile
import threading
import urllib.parse
import zipfile
from datetime import datetime, timedelta, timezone
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from scripts.connectors import update_runtime_pins as script
from servonaut.connectors.install.pins import TARGETS, parse_pins

_SHIPPED = script._OUTPUT
_BUILD = "20270101"
_VOICE = json.loads(script._VOICE_PINS.read_text())


def test_without_a_download_it_writes_what_the_voice_pins_know(tmp_path, monkeypatch):
    def _no_network(*args, **kwargs):
        raise AssertionError("asked the network")

    monkeypatch.setattr(script.urllib.request, "urlopen", _no_network)
    out = tmp_path / "pins.json"

    assert script.main(["--from-voice-pins", "--output", str(out)]) == 0
    written, shipped = json.loads(out.read_text(encoding="utf-8")), json.loads(_SHIPPED.read_text(encoding="utf-8"))
    known = {target: entry for target, entry in written["uv"]["targets"].items() if entry}
    assert known and all(entry["binary_sha256"] is None for entry in known.values())
    assert all({**shipped["uv"]["targets"][target], "binary_sha256": None} == entry for target, entry in known.items())
    # Without a download no system is complete.
    assert not any(written["python"]["targets"].values())
    assert {**written, "uv": None, "python": None} == {**shipped, "uv": None, "python": None}


def _uv_archive(target: str) -> bytes:
    name, member = script._uv_asset(target)
    content, stream = f"uv for {target}".encode(), io.BytesIO()
    if name.endswith(".zip"):
        with zipfile.ZipFile(stream, "w") as archive:
            archive.writestr(member, content)
    else:
        with tarfile.open(fileobj=stream, mode="w:gz") as archive:
            info = tarfile.TarInfo(member)
            info.size = len(content)
            archive.addfile(info, io.BytesIO(content))
    return stream.getvalue()


def _publish(site: Path, repository: str, tag: str, files: dict, age_days: int) -> None:
    downloads = site / repository / "releases" / "download" / tag
    downloads.mkdir(parents=True)
    for name, content in files.items():
        (downloads / name).write_bytes(content)
    published = datetime.now(timezone.utc) - timedelta(days=age_days)
    metadata = site / "repos" / repository / "releases" / "tags"
    metadata.mkdir(parents=True)
    (metadata / tag).write_text(json.dumps({
        "published_at": published.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "assets": [
            {"name": name, "digest": f"sha256:{hashlib.sha256(content).hexdigest()}"}
            for name, content in files.items()
        ],
    }))


@pytest.fixture
def releases(tmp_path):
    """A server of the two releases; returns their folder and the arguments."""
    site = tmp_path / "site"
    handler = functools.partial(SimpleHTTPRequestHandler, directory=str(site))
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}"
    out = tmp_path / "pins.json"
    arguments = [
        "--python-build", _BUILD, "--output", str(out),
        "--api-base", base, "--download-base", base,
    ]
    yield site, arguments, out
    server.shutdown()
    server.server_close()


def _publish_both(site: Path, uv_age: int = 30, python_age: int = 30) -> None:
    _publish(
        site, script._UV_REPOSITORY, _VOICE["uv"]["version"],
        {script._uv_asset(t)[0]: _uv_archive(t) for t in TARGETS}, uv_age,
    )
    python = _VOICE["python_version"]
    _publish(
        site, script._PYTHON_REPOSITORY, _BUILD,
        {script._python_asset(t, python, _BUILD): f"python for {t}".encode() for t in TARGETS},
        python_age,
    )


def test_every_target_is_pinned_from_the_releases(releases):
    site, arguments, out = releases
    _publish_both(site)

    assert script.main(arguments) == 0

    pins = parse_pins(out.read_bytes())
    for target in TARGETS:
        found = pins.for_target(target)
        assert found.uv.binary_sha256 == hashlib.sha256(f"uv for {target}".encode()).hexdigest()
        assert found.python.sha256 == hashlib.sha256(f"python for {target}".encode()).hexdigest()
        for url in (found.uv.url, found.python.url):
            assert urllib.parse.urlsplit(url)[:2] == ("https", "github.com")
    assert "%2B" in pins.python["macos-x64"].url


@pytest.mark.parametrize("ages", [(6, 30), (30, 6)])
def test_a_release_inside_the_cooldown_is_not_pinned(releases, ages, capsys):
    site, arguments, out = releases
    _publish_both(site, *ages)

    assert script.main(arguments) == 1
    assert "younger than 7 days" in capsys.readouterr().err and not out.exists()


def test_a_file_that_is_not_the_releases_is_not_pinned(releases, capsys):
    site, arguments, out = releases
    _publish_both(site)
    name = script._uv_asset("linux-x64-glibc")[0]
    path = site / script._UV_REPOSITORY / "releases" / "download" / _VOICE["uv"]["version"]
    (path / name).write_bytes(b"changed")

    assert script.main(arguments) == 1
    assert "not the file" in capsys.readouterr().err and not out.exists()


def test_the_whole_run_has_a_time_limit(releases, tmp_path, capsys):
    site, arguments, out = releases
    _publish_both(site)
    voice = tmp_path / "voice.json"
    limits = {**_VOICE["build_download"], "timeout_seconds": 0}
    voice.write_text(json.dumps({**_VOICE, "build_download": limits}))

    assert script.main([*arguments, "--voice-pins", str(voice)]) == 1
    assert "time for the whole run" in capsys.readouterr().err and not out.exists()
