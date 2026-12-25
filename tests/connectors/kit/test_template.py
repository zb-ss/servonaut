"""A new project is green before its author changes a line."""

from __future__ import annotations

import ast
import asyncio
import json
import os
import re
import subprocess
import sys
import sysconfig
import venv
from pathlib import Path

import pytest

from servonaut.connectors.kit import new
from servonaut.connectors.manifest import parse_manifest
from servonaut.connectors.suite.runner import CHECKS, run_checks

ROOT = Path(__file__).resolve().parents[3]
KIT = ROOT / "connector-kit"
# Set where packages can be downloaded: the helper and the project are then
# installed as an author installs them.
INSTALL = "SERVONAUT_TEMPLATE_INSTALL"
WAITING = {"error.hangs", "limit.reported", "limit.respected", "limit.calm", "power.refused"}
TITLE = 'Acme "Cloud" \\ {{family}} """ #1'


def files(family: str = "acme", helper=None, **given) -> dict:
    found = new.answers(family, given, yes=True, ask=None, tell=print)
    return new.project_files(found, new.helper_requirement(helper))


def toml(text: str) -> dict:
    tomllib = pytest.importorskip("tomllib" if sys.version_info >= (3, 11) else "tomli")
    return tomllib.loads(text)


def test_the_helper_version_is_the_helpers_current_minor():
    version = toml((KIT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
    assert new.HELPER_MINOR == ".".join(version.split(".")[:2])
    assert new.helper_requirement() == f"servonaut-connector>={new.HELPER_MINOR},<2"


@pytest.mark.parametrize("auth", new.AUTHS)
@pytest.mark.parametrize("address", new.ADDRESSES)
@pytest.mark.parametrize("power", ["yes", "no"])
def test_every_choice_makes_files_that_can_be_read(auth, address, power):
    made = files(auth=auth, address=address, power=power)
    manifest = parse_manifest(made["src/servonaut_acme/connector.toml"].encode())
    assert ("power.stop" in manifest.capabilities) == (power == "yes")
    for name, text in made.items():
        if name.endswith(".py"):
            ast.parse(text, name)
        elif name.endswith(".toml"):
            toml(text)
        elif name.endswith(".json"):
            json.loads(text)
        # No mark is left; "${{ ... }}" belongs to the workflow.
        assert not re.search(r"(?<!\$)\{\{[#^/]?[a-z_]+\}\}", text), name


@pytest.mark.parametrize("family", ["class", "json", "import", "1cloud", "lc", "ssl-hosting"])
def test_a_name_that_python_or_the_app_uses_makes_a_working_project(family):
    package = "servonaut_" + family.replace("-", "_")
    made = files(family)
    manifest = parse_manifest(made[f"src/{package}/connector.toml"].encode())
    assert manifest.module == package
    for name, text in made.items():
        if name.endswith(".py"):
            ast.parse(text, name)


def test_a_title_stays_text():
    made = files(title=TITLE)
    manifest = parse_manifest(made["src/servonaut_acme/connector.toml"].encode())
    assert manifest.title == TITLE
    assert toml(made["pyproject.toml"])["project"]["description"].startswith(f"Lists {TITLE} ")
    for name, text in made.items():
        if name.endswith(".py"):
            assert "Cloud" not in text, name


@pytest.mark.parametrize("given", ["a\nb", "https://x.test/a b", "nowhere"])
def test_a_helper_that_is_no_folder_and_no_address(given):
    with pytest.raises(new.NewError, match="--helper"):
        new.helper_requirement(given)


def test_a_helper_from_a_folder_or_an_address():
    made = toml(files(helper=str(KIT))["pyproject.toml"])
    assert made["project"]["dependencies"] == [f"servonaut-connector @ {KIT.as_uri()}"]
    assert made["tool"]["hatch"]["metadata"] == {"allow-direct-references": True}
    address = "git+https://example.com/repository@v1#subdirectory=connector-kit"
    assert f"servonaut-connector @ {address}" in files(helper=address)["pyproject.toml"]


def environment(folder: Path) -> str:
    """The project's ``.venv``, with the helper of this repository."""
    root = folder / ".venv"
    install = bool(os.environ.get(INSTALL))
    venv.EnvBuilder(with_pip=install, symlinks=os.name != "nt").create(root)
    python = str(root / ("Scripts/python.exe" if os.name == "nt" else "bin/python"))
    if install:
        for wanted in ([str(KIT)], ["-e", f"{folder}[test]"]):
            subprocess.run([python, "-m", "pip", "install", "-q", *wanted], check=True)
    else:
        borrow(folder, root)
    return python


def borrow(folder: Path, root: Path) -> None:
    """The helper's libraries from the tests' environment: nothing is downloaded."""
    paths = {"base": str(root), "platbase": str(root)}
    site = Path(sysconfig.get_path("purelib", vars=paths))
    libraries = [pytest.importorskip(name) for name in ("httpx", "mcp", "anyio", "pytest")]
    found = dict.fromkeys(str(Path(item.__file__).parents[1]) for item in libraries)
    lines = [str(folder / "src"), str(KIT / "src"), *found]
    (site / "project.pth").write_text("\n".join(lines) + "\n", encoding="utf-8")


PROJECTS = {
    "default": ("acme", {}),
    "signed-own-no-power": (
        "json", {"auth": "signed", "address": "own", "power": "no", "title": TITLE},
    ),
    "basic-no-power": ("class", {"auth": "basic", "power": "no"}),
    "header-own": ("1cloud", {"auth": "header", "address": "own"}),
}
# The whole suite takes most of a minute a project, so these two run everywhere.
ALWAYS_CHECKED = ("default", "signed-own-no-power")
needs_the_helper = pytest.mark.skipif(
    sys.version_info < (3, 11), reason="the helper needs 3.11",
)


def made_project(tmp_path: Path, name: str) -> tuple:
    family, choices = PROJECTS[name]
    folder = tmp_path / "project"
    new.write_project(folder, files(family, **choices))
    return folder, environment(folder)


@needs_the_helper
@pytest.mark.timeout(180)
@pytest.mark.parametrize("name", PROJECTS)
def test_a_new_project_passes_its_own_tests(tmp_path, name):
    folder, python = made_project(tmp_path, name)

    tests = subprocess.run(
        [python, "-m", "pytest", "-q", "-p", "no:cacheprovider"], cwd=folder,
        capture_output=True, text=True, timeout=60,
    )

    assert tests.returncode == 0, tests.stdout[-3000:] + tests.stderr[-1000:]


@needs_the_helper
@pytest.mark.timeout(180)  # the whole suite, with its waits
@pytest.mark.parametrize("name", PROJECTS)
def test_a_new_project_passes_the_checks(tmp_path, name):
    if name not in ALWAYS_CHECKED and not os.environ.get(INSTALL):
        pytest.skip(f"set {INSTALL}=1 to check this one too")
    folder, _python = made_project(tmp_path, name)
    # The checks that wait for the provider say nothing new about a choice.
    only = [
        check.name for check in CHECKS
        if name != "default" and check.name not in WAITING
    ]

    report = asyncio.run(run_checks(folder, only=only))

    assert not report.error, report.error
    wrong = [
        (item.name, item.status) for item in report.results
        if item.status in ("failed", "warning")
    ]
    # It still is the made-up provider.
    assert wrong == [("package.placeholders", "warning")], "\n".join(report.lines())
