"""The processes of a run: what the stand-in gets, and how it is ended."""

from __future__ import annotations

import asyncio
import os
import signal
import subprocess
import sys
from types import SimpleNamespace

import pytest

from servonaut.connectors.suite.fake import FakeError, end_group, started_fake
from servonaut.connectors.suite.project import install_command


@pytest.mark.skipif(os.name != "posix", reason="process groups")
@pytest.mark.parametrize("returncode, alive, sent", [
    (None, True, ["SIGKILL"]),  # by name: Windows reads this line too and has no such signal
    (0, True, [0, "SIGKILL"]),
    (0, False, [0]),
])
def test_an_empty_group_of_an_ended_process_gets_no_signal(
    monkeypatch, returncode, alive, sent,
):
    signals = []

    def killpg(group, number):
        signals.append(number)
        if not alive:
            raise ProcessLookupError

    monkeypatch.setattr(os, "killpg", killpg)
    end_group(SimpleNamespace(pid=4242, returncode=returncode))
    assert signals == [getattr(signal, item) if item else 0 for item in sent]


_SEEN = (
    "import json, os, sys\n"
    "print(json.dumps({'url': 'http://127.0.0.1:1',\n"
    "    'accounts': [{'SEEN': ','.join(os.environ), 'HOME': os.environ['HOME']}]}))\n"
    "sys.stdout.flush()\n"
    "sys.stdin.read()\n"
)


@pytest.mark.skipif(os.name == "nt", reason="Windows passes a few more")
def test_the_stand_in_gets_no_variable_of_the_user(tmp_path, monkeypatch):
    monkeypatch.setenv("MADE_UP_CLOUD_TOKEN", "not-for-the-stand-in")
    script = tmp_path / "fake_api.py"
    script.write_text(_SEEN, encoding="utf-8")

    async def seen() -> dict:
        async with started_fake(sys.executable, script, tmp_path, 30) as fake:
            return fake.accounts[0]

    account = asyncio.run(seen())
    # Python itself sets LC_CTYPE when no locale is set, and macOS the other one.
    by_the_system = {"LC_CTYPE", "__CF_USER_TEXT_ENCODING"}
    assert set(account["SEEN"].split(",")) <= {"PATH", "HOME", "USERPROFILE"} | by_the_system
    assert account["HOME"] == str(tmp_path)


@pytest.mark.parametrize("code, told, not_told", [
    ("import a_module_nobody_has", "Python does not find the module a_module_nobody_has. Install", "Traceback"),
    ("raise SystemExit('made up')", "Its last lines: made up", "Install"),
])
def test_a_missing_package_is_answered_with_the_command_that_installs_it(tmp_path, code, told, not_told):
    script = tmp_path / "fake_api.py"
    script.write_text(code + "\n", encoding="utf-8")

    async def start() -> None:
        async with started_fake(sys.executable, script, tmp_path, 30, "py -m pip install -e ."):
            pass

    with pytest.raises(FakeError) as stopped:
        asyncio.run(start())
    assert told in str(stopped.value) and not_told not in str(stopped.value)
    assert ("`py -m pip install -e .`" in str(stopped.value)) is (not_told == "Traceback")


def _program(path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"#!/bin/sh\necho {path.name} \"$@\"\n", encoding="utf-8")
    path.chmod(0o700)


@pytest.mark.skipif(os.name == "nt", reason="typed into a POSIX shell here")
@pytest.mark.parametrize("place, shown", [
    ("a project/.venv/bin/the-python", ".venv/bin/the-python"),
    ("a project/the-python", "./the-python"),
    ("a project/my env/bin/the-python", "'my env/bin/the-python'"),
    ("else where/the-python", None),
])
def test_the_install_command_reaches_the_same_python_when_typed_in_the_project(tmp_path, place, shown):
    root, python = tmp_path / "a project", tmp_path / place
    root.mkdir()
    _program(python)
    command = install_command(root, str(python))
    assert shown is None or command.startswith(f"{shown} -m pip")
    said = subprocess.run(["/bin/sh", "-c", command], cwd=root, capture_output=True, text=True, timeout=30)
    assert (said.returncode, said.stdout) == (0, "the-python -m pip install -e .[test]\n"), said.stderr


def test_a_bare_program_name_stays_one_in_the_install_command(tmp_path):
    assert install_command(tmp_path, "python3.13").startswith("python3.13 -m pip install -e ")
