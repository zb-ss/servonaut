"""Every check, against a connector that passes it and one that fails it."""

from __future__ import annotations

import asyncio
import os

import pytest

from servonaut.connectors.suite.checks import CHECKS
from servonaut.connectors.suite.runner import run_checks

from .projects import Sloppy

NAMES = [check.name for check in CHECKS]


def run(project: Sloppy, *only: str):
    report = asyncio.run(run_checks(project.folder, only=only))
    assert not report.error, report.error
    return {item.name: item for item in report.results}


def one(project: Sloppy, name: str):
    return run(project, name)[name]


def test_a_good_connector_passes_every_check(tmp_path):
    results = run(Sloppy(tmp_path))
    assert list(results) == NAMES
    assert {name: item.status for name, item in results.items()} == dict.fromkeys(NAMES, "passed")


@pytest.mark.parametrize("fault, name, message", [
    ("version", "start.describe",
     "It describes itself as version 9.9.9; connector.toml says 1.0.0."),
    ("capabilities", "start.describe",
     "It describes the capabilities list, tools; connector.toml says list, state, tools."),
    ("family", "start.describe", "Sloppy says it is another connector."),
    ("extra_tool", "start.tools",
     "It offers the tool wipe, which connector.toml does not list. Agents will not get it."),
    ("no_tool", "start.tools", "connector.toml lists the tool resize, which it does not offer."),
    ("schema", "start.tools", "A tool declares an output schema."),
    ("junk", "start.stdout",
     "It wrote 2 lines to standard output that are not MCP messages."),
    ("optional", "start.optional",
     "With the optional setting zone not set, listing failed."),
    ("shared", "process.twice",
     "Two copies ran at the same time and one failed afterwards: RuntimeError"),
    ("stays", "process.ends",
     "It was still running 2 s after the app closed the connection."),
])
def test_a_fault_fails_its_check(tmp_path, fault, name, message):
    result = one(Sloppy(tmp_path, fault), name)
    assert (result.status, result.message) == ("failed", message)
    assert result.why and result.fix


def test_an_optional_setting_the_stand_in_gives_is_named(tmp_path):
    project = Sloppy(tmp_path, "optional")
    fake = project.folder / "tests" / "fake_api.py"
    project.fake(fake.read_text().replace(
        '{"SLOPPY_TOKEN": TOKEN}', '{"SLOPPY_TOKEN": TOKEN, "SLOPPY_ZONE": "z1"}',
    ))
    result = one(project, "start.optional")
    assert result.message == "With the optional setting zone not set, listing failed."


def test_a_listing_that_always_fails_is_not_blamed_on_a_setting(tmp_path):
    project = Sloppy(tmp_path)
    project.fake(project.folder.joinpath("tests", "fake_api.py").read_text().replace(
        "ok = self.headers", "ok = False and self.headers",
    ))
    result = one(project, "start.optional")
    assert (result.status, result.message) == (
        "skipped", "Listing fails with the optional settings set, too.",
    )


def test_a_connector_that_does_not_start(tmp_path):
    project = Sloppy(tmp_path, "exit")
    results = run(project)
    python = project.folder / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    assert results["start.runs"].message == (
        f"The connector did not start. The app starts it as `{python} -I -X utf8 -u -B "
        "-m sloppy` in an empty folder with only its declared settings. Its last lines: "
        "missing a library: acme-sdk"
    )
    skipped = [name for name in NAMES[5:]]
    assert {results[name].status for name in skipped} == {"skipped"}


def test_a_slow_first_answer_is_a_warning(tmp_path):
    result = one(Sloppy(tmp_path, "slow"), "start.time")
    assert result.status == "warning"
    assert result.message.startswith("The first answer took 5.")


def test_a_file_written_into_the_package_is_found(tmp_path):
    result = one(Sloppy(tmp_path, "writes"), "process.package")
    assert result.message == "It wrote cache.json into its own package folder."


@pytest.mark.skipif(os.name == "nt", reason="the app's job object ends children on Windows")
def test_a_program_left_behind_is_found(tmp_path):
    result = one(Sloppy(tmp_path, "child"), "process.ends")
    assert result.message == "A program it had started was still running after it ended."


@pytest.mark.parametrize("name, change, message", [
    ("package.layout", "no_main", "There is no __main__.py next to connector.toml in {package}."),
    ("package.manifest", ('version = "1.0.0"', 'version = "one"'),
     "The field 'version' in connector.toml is missing or wrong."),
    ("package.names", ('module = "sloppy"', 'module = "other"'),
     "connector.toml names the module other and the package is sloppy."),
    ("package.names", "project", "The project is called tidy-cloud and the package sloppy."),
    ("package.title", ('title = "Sloppy"', 'title = "Sloppy Official"'),
     "The title 'Sloppy Official' claims a review or an origin it does not have."),
])
def test_a_wrong_package_fails_before_anything_runs(tmp_path, name, change, message):
    project = Sloppy(tmp_path)
    assert one(project, name).status == "passed"
    if change == "no_main":
        (project.package / "__main__.py").unlink()
    elif change == "project":
        project.write(project.folder / "pyproject.toml", '[project]\nname = "tidy-cloud"\n')
    else:
        project.manifest(*change)
    result = one(project, name)
    assert (result.status, result.message) == ("failed", message.format(package=project.package))
    assert project.started() == []


def test_a_secret_is_not_shown(tmp_path):
    report = asyncio.run(run_checks(Sloppy(tmp_path, "leak").folder, only=["start.runs"]))
    said = "\n".join(report.lines()) + str(report.data())
    assert "missing a library" in said and "<redacted>" in said
    assert "made-up-token" not in said and "bWFkZS11cC10b2tlbi" not in said
