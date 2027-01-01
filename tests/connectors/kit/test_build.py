"""``connector build``: the registry's bytes, and nothing of the project run."""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
from dataclasses import replace

import pytest

from servonaut.connectors.kit import build as build_module
from servonaut.connectors.kit.build import BuildError, build
from servonaut.connectors.packer import pack_folder
from servonaut.main import main

from ..test_packer import FILES, write

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover - exercised on Python 3.10 only
    import tomli as tomllib

MANIFEST = b'''contract = 1
id = "acme/acme-cloud"
family = "acme-cloud"
title = "Acme Cloud"
version = "0.1.0"
summary = "Servers of an example."
license = "MIT"
source = "https://example.net/acme/servonaut-acme-cloud"
capabilities = ["list"]
hosts = ["api.example.net"]

[runtime]
python = ">=3.11"
module = "acme_cloud"
'''
TRAP = b"open(__file__ + '.ran', 'w').close()\n"
PROJECT = '[project]\nname = "servonaut-acme-cloud"\nversion = "0.1.0"\ndependencies = [{}]\n'


def project(folder, dependencies="", lock=None, **files):
    content = {
        **{name: data for name, data in FILES.items() if name != "requirements.lock"},
        "src/acme_cloud/connector.toml": MANIFEST,
        "src/acme_cloud/__init__.py": TRAP,
        "pyproject.toml": PROJECT.format(dependencies).encode(),
        "setup.py": TRAP,
        **files,
    }
    if lock is not None:
        content["requirements.lock"] = lock
    return write(folder, content)


def submitted(built):
    return tomllib.loads(built.submission)


def test_without_dependencies_the_empty_lock_is_written(tmp_path):
    built = build(project(tmp_path))
    assert built.made_lock and (tmp_path / "requirements.lock").read_bytes() == b""
    assert built.wheel == tmp_path / "dist" / "acme_cloud-0.1.0-py3-none-any.whl"
    packed = pack_folder(tmp_path)  # what the registry does with the commit
    assert built.wheel.read_bytes() == packed.wheel
    text = submitted(built)
    assert text["wheel_sha256"] == hashlib.sha256(packed.wheel).hexdigest()
    assert text["lock_sha256"] == hashlib.sha256(b"").hexdigest()
    assert text["source"].startswith("https://example.net/")
    assert (text["commit"], text["path"], text["live_tested"]) == ("", "", False)
    assert built.warnings == ()


def test_nothing_of_the_project_is_run(tmp_path):
    build(project(tmp_path))
    assert not list(tmp_path.rglob("*.ran"))


def test_a_second_build_gives_the_same_bytes(tmp_path):
    first = build(project(tmp_path / "a"), tmp_path / "out")
    again = build(tmp_path / "a", tmp_path / "out")
    assert (again.submission, again.made_lock) == (first.submission, False)


def test_the_folder_in_the_repository_is_named(tmp_path):
    (tmp_path / ".git").mkdir()
    built = build(project(tmp_path / "connectors" / "acme"))
    assert submitted(built)["path"] == "connectors/acme"


@pytest.mark.parametrize("dependencies, lock, message", [
    ('"examplehttp>=1"', None, "uv pip compile"),
    ('"examplehttp>=1", "Other_Lib"', FILES["requirements.lock"], "does not pin other-lib"),
    ('"servonaut-connector @ file:///nowhere"', None, "from a path or an address"),
])
def test_a_lock_that_does_not_fit_stops_it(tmp_path, dependencies, lock, message):
    with pytest.raises(BuildError, match=message):
        build(project(tmp_path, dependencies, lock))
    assert not (tmp_path / "dist").exists()


def test_a_lock_that_fits_is_taken(tmp_path):
    lock = FILES["requirements.lock"]
    built = build(project(tmp_path, '"ExampleHTTP>=1"', lock))
    assert submitted(built)["lock_sha256"] == hashlib.sha256(lock).hexdigest()


def test_a_title_the_app_refuses_stops_it(tmp_path):
    manifest = MANIFEST.replace(b'"Acme Cloud"', b'"Official Acme"')
    folder = project(tmp_path, **{"src/acme_cloud/connector.toml": manifest})
    with pytest.raises(BuildError, match="claims a review"):
        build(folder)
    assert not (folder / "requirements.lock").exists()


def test_windows_line_ends_and_a_made_up_source_are_said(tmp_path):
    manifest = MANIFEST.replace(b"example.net/acme", b"example.com/acme")
    folder = project(tmp_path, **{
        "src/acme_cloud/connector.toml": manifest,
        "src/acme_cloud/__main__.py": b"print(1)\r\n",
    })
    ends, source = build(folder).warnings
    assert "src/acme_cloud/__main__.py has Windows line ends" in ends
    assert "made-up address" in source


def test_the_command(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr("sys.argv", ["servonaut", "connector", "build", str(project(tmp_path))])
    with pytest.raises(SystemExit) as stopped:
        main()
    out = capsys.readouterr().out
    assert stopped.value.code == 0
    assert "Packed " in out and 'wheel_sha256 = "' in out and "Commit it." in out


def test_the_command_says_why_not(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr("sys.argv", ["servonaut", "connector", "build", str(tmp_path)])
    with pytest.raises(SystemExit) as stopped:
        main()
    assert stopped.value.code == 1
    assert "No connector.toml found" in capsys.readouterr().err


HASH = "b" * 64


@pytest.mark.parametrize("lock, message", [
    (b"# made by hand\n", "would refuse requirements.lock. Line 1"),
    (f"acme-cloud==1.0 \\\n    --hash=sha256:{HASH}\n".encode(), "its own package|own package"),
])
def test_a_lock_the_app_would_refuse_stops_it(tmp_path, lock, message):
    with pytest.raises(BuildError, match=message):
        build(project(tmp_path, lock=lock))
    assert not (tmp_path / "dist").exists()


def test_a_python_the_app_does_not_run_stops_it(tmp_path):
    manifest = MANIFEST.replace(b'">=3.11"', b'">=3.99"')
    folder = project(tmp_path, **{"src/acme_cloud/connector.toml": manifest})
    with pytest.raises(BuildError, match="runs connectors with 3"):
        build(folder)
    assert not (folder / "dist").exists()


def test_a_wheel_with_more_files_than_the_app_takes_stops_it(tmp_path, monkeypatch):
    limits = build_module.market_limits_from(build_module.AppConfig())
    monkeypatch.setattr(
        build_module, "market_limits_from",
        lambda config: replace(limits, wheel_max_files=3),
    )
    with pytest.raises(BuildError, match="larger than Servonaut installs"):
        build(project(tmp_path))


_STARTUP = """
import argparse, sys
from servonaut.cli.connector import add_connector_parser

parser = argparse.ArgumentParser()
add_connector_parser(parser.add_subparsers())
late = ("packer", "kit.build", "suite.project", "suite.runner", "market", "install")
print([name for name in late if f"servonaut.connectors.{name}" in sys.modules])
"""


def test_a_start_loads_neither_the_packer_the_checks_nor_the_list():
    ran = subprocess.run(
        [sys.executable, "-c", _STARTUP], capture_output=True, text=True,
        timeout=60, check=True,
    )
    assert ran.stdout.strip() == "[]"


def test_a_lock_with_windows_line_ends_is_named_as_such(tmp_path):
    lock = f"examplehttp==1.2.3 \\\r\n    --hash=sha256:{HASH}\r\n".encode()
    with pytest.raises(BuildError, match="requirements.lock has Windows line ends"):
        build(project(tmp_path, lock=lock))


@pytest.mark.parametrize("name", [
    "id_rsa", "id_ed25519", "server.pem", "api.key", "old.pyc", "__init__.py.orig",
])
def test_a_file_that_looks_like_a_key_or_a_leftover_is_said(tmp_path, name):
    (warning,) = build(project(tmp_path, **{f"src/acme_cloud/{name}": b""})).warnings
    assert warning.startswith(f"acme_cloud/{name} is packed into the wheel")


@pytest.mark.parametrize("name", ["keys.py", "id_rules.py", "monkey"])
def test_an_ordinary_name_is_not_said(tmp_path, name):
    assert build(project(tmp_path, **{f"src/acme_cloud/{name}": b""})).warnings == ()


def test_an_output_folder_that_is_a_file_is_said(tmp_path):
    (tmp_path / "out").write_text("keep")
    with pytest.raises(BuildError) as caught:
        build(project(tmp_path / "project"), tmp_path / "out")
    assert str(caught.value).startswith(f"The wheel could not be written to {tmp_path / 'out'}: ")
    assert "Errno" not in str(caught.value)
    assert (tmp_path / "out").read_text() == "keep"


def test_a_wheel_that_can_not_be_written_leaves_no_part_of_it(tmp_path, monkeypatch):
    def full(*args):
        raise OSError(28, "No space left on device")

    folder = project(tmp_path)
    monkeypatch.setattr(os, "replace", full)
    with pytest.raises(BuildError, match="No space left on device"):
        build(folder)
    assert list((folder / "dist").iterdir()) == []


def test_the_package_folder_can_be_named(tmp_path):
    project(tmp_path)
    assert build(tmp_path / "src" / "acme_cloud").wheel.parent == tmp_path / "dist"
