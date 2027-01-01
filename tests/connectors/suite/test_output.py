"""What an author sees of a test run: progress, shared lines and plain errors."""

from __future__ import annotations

import asyncio
import os
import re
import shutil
import sys

import pytest

from servonaut.connectors import trust_root
from servonaut.connectors.kit.new import QUESTIONS
from servonaut.connectors.suite.report import Report, Result
from servonaut.connectors.suite.runner import run_checks
from servonaut.main import main

from .test_checks import Sloppy


def command(monkeypatch, *args):
    monkeypatch.setattr("sys.argv", ["servonaut", "connector", *args])
    with pytest.raises(SystemExit) as stopped:
        main()
    return stopped.value.code


def test_the_run_says_which_check_runs(tmp_path):
    told = []
    asyncio.run(run_checks(
        Sloppy(tmp_path).folder, only=["package.layout", "package.names"],
        progress=lambda *step: told.append(step),
    ))
    assert told == [(1, 2, "package.layout"), (2, 2, "package.names")]


@pytest.mark.parametrize("terminal, flags, shown", [
    (True, [], True), (False, [], False), (True, ["--json"], False),
])
def test_the_progress_line_is_for_a_terminal(
    tmp_path, monkeypatch, capsys, terminal, flags, shown,
):
    monkeypatch.setattr(sys.stderr, "isatty", lambda: terminal, raising=False)
    folder = str(Sloppy(tmp_path).folder)
    command(monkeypatch, "test", folder, "--only", "package.layout", *flags)
    out, err = capsys.readouterr()
    assert ("\r1 of 1  package.layout" in err) is shown
    assert not shown or err.endswith(" \r")
    assert " of 1" not in out


def test_checks_skipped_for_one_reason_share_a_line():
    skips = [Result(f"list.{n}", "skipped", "It did not start.") for n in range(3)]
    two = [Result(f"ids.{n}", "skipped", "No server.") for n in range(2)]
    report = Report((*skips, *two))
    assert report.lines() == [
        "skipped  3 checks", "         It did not start.",
        "skipped  ids.0", "         No server.", "skipped  ids.1", "         No server.",
        "0 passed, 0 failed, 0 warning, 5 skipped",
    ]
    assert len(report.data()["checks"]) == 5


def test_nothing_run_gives_the_reason_only(tmp_path):
    report = asyncio.run(run_checks(tmp_path / "nowhere"))
    (line,) = report.lines()
    assert line.startswith("The test could not run: ")


def test_the_advice_installs_the_test_tools(tmp_path):
    project = Sloppy(tmp_path)
    shutil.rmtree(project.folder / ".venv", ignore_errors=True)
    report = asyncio.run(run_checks(project.folder))
    wanted = '".[test]"' if os.name == "nt" else "'.[test]'"
    assert f"pip install -e {wanted}" in report.error


def test_an_unknown_check_names_the_near_ones(monkeypatch, capsys):
    assert command(monkeypatch, "test", "--only", "list.state") == 2
    err = capsys.readouterr().err
    assert "Did you mean list.states" in err and "test --explain` lists" in err
    assert err.count(".") < 12  # not all of the names


def test_explain_without_a_name_lists_the_checks(monkeypatch, capsys):
    assert command(monkeypatch, "test", "--explain") == 0
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) > 40 and lines[0].startswith("package.layout  ")


_MARKET = ["search", "info", "install", "update", "verify"]


def listed(monkeypatch, capsys) -> list:
    """The commands `connector --help` has a line for, in its order."""
    command(monkeypatch, "--help")
    out = capsys.readouterr().out
    assert "{" not in out
    return re.findall(r"^    ([a-z]+)", out, re.MULTILINE)


def test_a_closed_marketplace_leaves_its_commands_out_of_the_help(monkeypatch, capsys):
    monkeypatch.setattr(trust_root, "RECOVERY_KEYS", {})
    assert listed(monkeypatch, capsys) == ["new", "test", "build", "run", "list", "account", "remove"]


def test_an_open_marketplace_lists_its_commands(monkeypatch, capsys):
    monkeypatch.setattr(trust_root, "RECOVERY_KEYS", {"made-up": bytes(32)})
    assert listed(monkeypatch, capsys) == [
        "new", "test", "build", "run", *_MARKET, "list", "account", "remove",
    ]


def test_no_address_in_an_option(monkeypatch, capsys):
    command(monkeypatch, "new", "--help")
    assert "http" not in capsys.readouterr().out
    assert "http" in next(item.text for item in QUESTIONS if item.key == "publisher")


@pytest.mark.parametrize("mode, told", [
    ("fake", "web-7 could not be read."),
    ("live", "What it found is in the error output."),
])
def test_the_error_of_a_real_account_stays_out_of_the_json(mode, told):
    report = Report((), error="web-7 could not be read.", mode=mode)
    assert report.data()["error"] == told
