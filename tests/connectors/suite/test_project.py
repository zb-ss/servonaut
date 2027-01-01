"""Finding a connector's package in the folder an author works in."""

from __future__ import annotations

from pathlib import Path

import pytest

from servonaut.connectors.interpreter import venv_python
from servonaut.connectors.suite.project import Project, ProjectError, find_project


def package(folder: Path, init: bool = True) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "connector.toml").write_text("")
    if init:
        (folder / "__init__.py").write_text("")
    return folder


def environment(folder: Path) -> None:
    python = venv_python(folder)
    python.parent.mkdir(parents=True)
    python.write_text("")


@pytest.mark.parametrize("where", ["src/acme", "acme"])
def test_the_package_is_found_below_the_project(tmp_path, where):
    package(tmp_path / where)
    assert find_project(tmp_path) == Project(tmp_path, tmp_path / where)


def test_a_folder_with_the_manifest_itself(tmp_path):
    package(tmp_path, init=False)
    assert find_project(tmp_path) == Project(tmp_path, tmp_path)


@pytest.mark.parametrize("where", ["src/acme", "acme"])
def test_the_package_folder_finds_its_project(tmp_path, where):
    package(tmp_path / where)
    environment(tmp_path)
    assert find_project(tmp_path / where) == Project(tmp_path, tmp_path / where)


def test_tests_and_hidden_folders_are_no_packages(tmp_path):
    for name in ("tests", ".venv", "build"):
        package(tmp_path / name)
    package(tmp_path / "acme")
    assert find_project(tmp_path).package == tmp_path / "acme"


def test_no_package_names_where_it_looked(tmp_path):
    with pytest.raises(ProjectError) as caught:
        find_project(tmp_path)
    assert str(caught.value) == (
        f"No connector.toml found. Looked for {tmp_path / 'connector.toml'}, "
        f"{tmp_path / 'src' / '*' / 'connector.toml'} and {tmp_path / '*' / 'connector.toml'}."
    )


def test_two_packages_name_both(tmp_path):
    first, second = package(tmp_path / "src" / "one"), package(tmp_path / "two")
    with pytest.raises(ProjectError) as caught:
        find_project(tmp_path)
    assert str(caught.value) == (
        f"There is more than one connector here: {first / 'connector.toml'} and "
        f"{second / 'connector.toml'}. Keep one."
    )


def test_a_file_is_not_a_project(tmp_path):
    with pytest.raises(ProjectError, match="is not a folder"):
        find_project(tmp_path / "nothing")


@pytest.mark.parametrize("where", ["src/acme", "acme"])
def test_the_package_folder_finds_its_project_without_an_environment(tmp_path, where):
    package(tmp_path / where)
    (tmp_path / "pyproject.toml").write_text("")
    assert find_project(tmp_path / where) == Project(tmp_path, tmp_path / where)


def test_a_project_without_src_is_its_own_project(tmp_path):
    (tmp_path / "pyproject.toml").write_text("")
    package(tmp_path / "flat")
    (tmp_path / "flat" / "pyproject.toml").write_text("")
    assert find_project(tmp_path / "flat").root == tmp_path / "flat"
