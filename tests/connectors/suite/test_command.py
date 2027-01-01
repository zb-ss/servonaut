"""``servonaut connector test``: its exit codes, output and what it leaves."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

import servonaut
from servonaut.cli import connector as connector_cli
from servonaut.cli.connector import add_connector_parser, handle_connector_command
from servonaut.connectors.suite.checks import CHECKS
from servonaut.connectors.suite.checks.base import FAKE

from ..processes import alive
from ..session_setup import child_environment
from .projects import Sloppy

FAKE_CHECKS = sum(FAKE in check.modes for check in CHECKS)


@pytest.fixture
def command(monkeypatch, capsys):
    def no_config(*args, **kwargs):
        raise AssertionError("the config was read")

    monkeypatch.setattr(connector_cli, "ConfigManager", no_config)

    def run(*words: str):
        parser = argparse.ArgumentParser()
        add_connector_parser(parser.add_subparsers(dest="subcommand"))
        code = handle_connector_command(parser.parse_args(["connector", "test", *words]))
        printed = capsys.readouterr()
        return code, printed.out, printed.err

    return run


def assert_all_ended(project: Sloppy) -> None:
    deadline = time.monotonic() + 10
    while any(alive(pid) for pid, _ in project.started()):
        assert time.monotonic() < deadline, "a process of the test is still running"
        time.sleep(0.05)


def test_it_passes_with_code_0_and_runs_nothing_in_itself(command, tmp_path):
    project = Sloppy(tmp_path)
    code, out, _ = command(str(project.folder))
    assert code == 0, out
    assert out.endswith(f"{FAKE_CHECKS} passed, 0 failed, 0 warning, 0 skipped\n")
    assert "sloppy" not in sys.modules
    ran = project.started()
    assert ran and os.getpid() not in [pid for pid, _ in ran]
    assert {Path(python).parent.parent for _, python in ran} == {project.folder / ".venv"}
    assert_all_ended(project)


def test_a_failed_check_is_code_1_with_three_lines(command, tmp_path):
    project = Sloppy(tmp_path, "version")
    code, out, _ = command(str(project.folder), "--only", "start.describe")
    assert code == 1
    assert out.splitlines() == [
        "failed   start.describe",
        "         It describes itself as version 9.9.9; connector.toml says 1.0.0.",
        "         Why: The app trusts connector.toml and refuses or ignores what differs.",
        "         Do: Keep one of the two and read it from there.",
        "0 passed, 1 failed, 0 warning, 0 skipped",
    ]


def test_the_json_shape(command, tmp_path):
    code, out, _ = command(str(Sloppy(tmp_path, "version").folder), "--json")
    data = json.loads(out)
    assert code == 1
    assert list(data) == [
        "suite", "contract", "servonaut", "mode", "connector", "result", "counts", "checks",
    ]
    assert (data["suite"], data["contract"], data["mode"], data["result"]) == (
        2, 1, "fake", "failed",
    )
    assert data["servonaut"] == servonaut.__version__
    assert list(data["connector"]) == ["id", "version", "manifest_sha256"]
    assert data["counts"] == {
        "passed": FAKE_CHECKS - 1, "failed": 1, "warning": 0, "skipped": 0,
    }
    assert {key for check in data["checks"] for key in check} == {
        "name", "status", "message", "fix",
    }


@pytest.mark.parametrize("break_it, said", [
    (lambda p: (p.folder / "tests" / "fake_api.py").unlink(), "There is no "),
    (lambda p: p.fake("import sys\nsys.exit('no port')\n"),
     "fake_api.py did not start. It ended without saying where it listens. "
     "Its last lines: no port"),
    (lambda p: p.fake("print('hello')\n"), "Its first line is not"),
    (lambda p: p.fake(
        "print('{\"url\": \"http://9.9.9.9:1\", \"accounts\": [{}]}')\n"
    ), "Its address is not http://127.0.0.1"),
    (lambda p: p.fake(
        "print('{\"url\": \"http://127.0.0.1:1\", "
        "\"accounts\": [{\"SLOPPY_TOKEN\": \"$HOME\"}]}')\n"
    ), "may not begin with $ or file:"),
])
def test_a_stand_in_that_can_not_be_used_is_code_2(command, tmp_path, break_it, said):
    project = Sloppy(tmp_path)
    break_it(project)
    code, out, _ = command(str(project.folder))
    assert code == 2 and said in out
    # The last line is the reason, with no count that reads like a pass.
    assert out.splitlines()[-1].startswith("The test could not run: ")
    assert "0 failed" not in out and "failed   start" not in out


@pytest.mark.parametrize("words, said", [
    (("--only", "nothing.here"), "there is no check nothing.here"),
    (("--explain", "nothing.here"), "there is no check nothing.here"),
])
def test_an_unknown_check_is_code_2(command, words, said):
    code, _, err = command(*words)
    assert code == 2 and said in err


def test_explain_says_what_a_check_is_about(command):
    code, out, _ = command("--explain", "process.ends")
    assert code == 0 and out.startswith("process.ends\nCatches: ") and "\nDo: " in out


def test_the_program_reads_no_config_of_the_user(tmp_path):
    project = Sloppy(tmp_path / "project")
    config = tmp_path / ".servonaut" / "config.json"
    config.parent.mkdir()
    config.write_text("not json")
    source = Path(servonaut.__file__).resolve().parents[1]
    done = subprocess.run(
        [sys.executable, "-m", "servonaut.main", "connector", "test", str(project.folder)],
        env=child_environment(tmp_path, source), capture_output=True, text=True,
        timeout=60, check=False,
    )
    assert done.returncode == 0, done.stdout + done.stderr[-2000:]
    assert config.read_text() == "not json"
    assert not (tmp_path / ".servonaut" / "connectors").exists()


def test_a_folder_without_a_project_is_code_2(command, tmp_path):
    code, out, _ = command(str(tmp_path), "--json")
    data = json.loads(out)
    assert (code, data["result"], data["connector"]) == (2, "not_run", None)
    assert data["error"].startswith("No connector.toml found. Looked for ")


def test_no_environment_is_code_2(command, tmp_path):
    project = Sloppy(tmp_path)
    (project.folder / ".venv" / "pyvenv.cfg").unlink()
    for name in ("python", "python.exe"):
        for path in (project.folder / ".venv").rglob(name):
            path.unlink()
    code, out, _ = command(str(project.folder))
    assert code == 2 and "The folder has no .venv" in out
    assert "passed   package.layout" in out


def test_a_fault_of_the_engine_is_not_a_failed_check(command, tmp_path, monkeypatch):
    from servonaut.connectors.suite import bench

    async def broken(self):
        raise KeyError("made up")

    monkeypatch.setattr(bench.Bench, "visit", broken)
    code, out, _ = command(str(Sloppy(tmp_path).folder))
    assert code == 2 and "failed" not in out.replace("0 failed", "")
    assert "The check start.runs stopped with an error of its own: KeyError." in out


def test_a_failed_start_leaves_nothing_running(command, tmp_path):
    project = Sloppy(tmp_path, "exit")
    assert command(str(project.folder))[0] == 1
    assert_all_ended(project)


@pytest.mark.skipif(sys.platform == "win32", reason="Ctrl+C is sent as a signal")
def test_ctrl_c_leaves_nothing_running(tmp_path):
    project = Sloppy(tmp_path, "hang")
    source = Path(servonaut.__file__).resolve().parents[1]
    # A test started in the background would otherwise inherit an ignored SIGINT.
    code = (
        "import signal, sys; signal.signal(signal.SIGINT, signal.default_int_handler); "
        "from servonaut.main import main; sys.argv = ['servonaut', *sys.argv[1:]]; main()"
    )
    process = subprocess.Popen(
        [sys.executable, "-c", code, "connector", "test", str(project.folder)],
        env=child_environment(tmp_path, source), stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, text=True,
    )
    try:
        deadline = time.monotonic() + 30
        while len(project.started()) < 2:  # the stand-in and the connector
            assert time.monotonic() < deadline and process.poll() is None
            time.sleep(0.05)
        process.send_signal(signal.SIGINT)
        _, errors = process.communicate(timeout=30)
    finally:
        process.kill()
        process.wait()
    assert process.returncode == 2, errors
    assert "Stopped." in errors and "Traceback" not in errors
    assert_all_ended(project)


def test_the_command_line_does_not_load_mcp_until_a_test_runs(tmp_path):
    source = Path(servonaut.__file__).resolve().parents[1]
    code = "import sys, servonaut.cli.connector; print('mcp' in sys.modules)"
    done = subprocess.run(
        [sys.executable, "-c", code], env=child_environment(tmp_path, source),
        capture_output=True, text=True, timeout=60, check=True,
    )
    assert done.stdout == "False\n"


@pytest.mark.skipif(sys.platform == "win32", reason="Windows allows no such folder name")
@pytest.mark.parametrize("words", [[], ["--live"]])
def test_text_from_outside_is_cleaned_in_an_error(capsys, tmp_path, words):
    folder = tmp_path / "bad\x1b[31mname"
    folder.mkdir()
    parser = argparse.ArgumentParser()
    add_connector_parser(parser.add_subparsers(dest="subcommand"))
    args = parser.parse_args(["connector", "test", str(folder), *words])
    assert handle_connector_command(args) == 2
    printed = capsys.readouterr()
    assert "No connector.toml found" in printed.out + printed.err
    assert "\x1b" not in printed.out + printed.err


@pytest.mark.skipif(sys.platform == "win32", reason="SIGTERM can't be sent there")
def test_a_kill_signal_leaves_no_temporary_folder(tmp_path):
    project = Sloppy(tmp_path / "project", "hang")
    temporary = tmp_path / "tmp"
    temporary.mkdir()
    source = Path(servonaut.__file__).resolve().parents[1]
    process = subprocess.Popen(
        [sys.executable, "-m", "servonaut.main", "connector", "test", str(project.folder)],
        env={**child_environment(tmp_path, source), "TMPDIR": str(temporary)},
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        deadline = time.monotonic() + 30
        while len(project.started()) < 2:  # the stand-in and the connector
            assert time.monotonic() < deadline and process.poll() is None
            time.sleep(0.05)
        process.send_signal(signal.SIGTERM)
        _, errors = process.communicate(timeout=30)
    finally:
        process.kill()
        process.wait()
    assert process.returncode == 2, errors
    assert "Stopped." in errors and "Traceback" not in errors
    assert_all_ended(project)
    assert not list(temporary.glob("servonaut-connector-*"))
