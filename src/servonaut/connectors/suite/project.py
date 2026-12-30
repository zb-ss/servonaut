"""Where a connector's parts are in the folder an author works in."""

from __future__ import annotations

import datetime
import os
import shlex
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

from servonaut.connectors.accounts import MANIFEST_NAME
from servonaut.connectors.interpreter import is_own_interpreter, venv_python
from servonaut.connectors.launch import system_variables
from servonaut.connectors.limits import HostLimits
from servonaut.connectors.manifest import Manifest
from servonaut.connectors.rules import ORIGIN_FOLDER
from servonaut.connectors.store import Record

PLACEHOLDER_SOURCE = "example.com"  # the source address of a new project
_NOT_PACKAGES = frozenset({"build", "dist", "node_modules", "tests"})
_MAKE_ENVIRONMENT = (
    "Make one in the connector's folder with `{python} -m venv .venv` and then "
    "`{install}`, or name another Python with --python."
)


class ProjectError(Exception):
    """Why a folder or its Python can't be used, in words for the author."""


@dataclass(frozen=True)
class Project:
    """A connector's project folder and the package inside it."""

    root: Path  # holds .venv and tests
    package: Path  # holds connector.toml

    @property
    def manifest_path(self) -> Path:
        return self.package / MANIFEST_NAME

    @property
    def fake_path(self) -> Path:
        return self.root / "tests" / "fake_api.py"


def _packages(folder: Path) -> List[Path]:
    found = [*folder.glob(f"src/*/{MANIFEST_NAME}"), *folder.glob(f"*/{MANIFEST_NAME}")]
    return sorted({
        item.parent for item in found
        if not item.parent.name.startswith(".")
        and item.parent.name not in _NOT_PACKAGES | {"src"}
    })


def _is_project(folder: Path) -> bool:
    return (folder / "pyproject.toml").is_file() or venv_python(folder).exists()


def _root_of(package: Path) -> Path:
    """The project of a package folder that was named itself.

    Its environment need not be there: packing works without one.
    """
    if _is_project(package) or not (package / "__init__.py").is_file():
        return package
    parent = package.parent
    project = parent.parent if parent.name == "src" else parent
    return project if _is_project(project) else package


def find_project(folder: Path) -> Project:
    """The project in *folder*, or the one whose package *folder* is.

    Raises:
        ProjectError: There is no package with a manifest, or more than one.
    """
    if not folder.is_dir():
        raise ProjectError(f"{folder} is not a folder.")
    if (folder / MANIFEST_NAME).exists():
        return Project(_root_of(folder), folder)
    packages = _packages(folder)
    if not packages:
        raise ProjectError(
            f"No {MANIFEST_NAME} found. Looked for {folder / MANIFEST_NAME}, "
            f"{folder / 'src' / '*' / MANIFEST_NAME} and {folder / '*' / MANIFEST_NAME}."
        )
    if len(packages) > 1:
        both = " and ".join(str(item / MANIFEST_NAME) for item in packages)
        raise ProjectError(f"There is more than one connector here: {both}. Keep one.")
    return Project(folder, packages[0])


def install_command(root: Path, python: str) -> str:
    """What installs the project and its packages into *python*, typed in *root*."""
    shown = python
    if os.path.dirname(python):  # a bare name is looked up in PATH and stays as it is
        path, folder = Path(os.path.abspath(python)), os.path.abspath(root)
        shown = str(path)
        if path.is_relative_to(folder):
            shown = str(path.relative_to(folder))
            if not os.path.dirname(shown):  # without a folder the shell would look in PATH
                shown = os.path.join(os.curdir, shown)
    if os.name == "nt":
        return (f'"{shown}"' if " " in shown else shown) + ' -m pip install -e ".[test]"'
    return f"{shlex.quote(shown)} -m pip install -e '.[test]'"


def find_interpreter(given: Optional[str], root: Path) -> str:
    """The Python named, else the one of the project's ``.venv``; never the app's."""
    default = venv_python(root)
    how = _MAKE_ENVIRONMENT.format(
        python="py" if os.name == "nt" else "python3", install=install_command(root, str(default)),
    )
    if not given and not os.path.isfile(default):
        raise ProjectError(f"The folder has no .venv. {how}")
    # Not resolved: only the link finds a virtual environment's packages.
    python = os.path.abspath(os.path.expanduser(given or str(default)))
    if not (os.path.isfile(python) and os.access(python, os.X_OK)):
        raise ProjectError(f"{python} is not a program that can be run.")
    if is_own_interpreter(python):
        raise ProjectError(
            f"{python} is the Python of Servonaut itself, and no connector may run in "
            f"it. {how}"
        )
    return python


def check_python_version(python: str, manifest: Manifest, limits: HostLimits) -> None:
    """The interpreter is at least what ``runtime.python`` (">=3.N") asks for."""
    command = [python, "-I", "-c", "import sys; print(*sys.version_info[:2])"]
    try:
        done = subprocess.run(
            command, capture_output=True, text=True, check=True,
            timeout=limits.start_timeout_seconds,
            env=system_variables(os.environ, os.name),
        )
        found = tuple(int(part) for part in done.stdout.split())
        if len(found) != 2:
            raise ValueError
    except (OSError, ValueError, subprocess.SubprocessError):
        raise ProjectError(f"The version of {python} could not be read.") from None
    wanted = manifest.python_requires.removeprefix(">=")
    if found < tuple(int(part) for part in wanted.split(".")):
        raise ProjectError(f"{manifest.title} needs Python {wanted} or newer.")


def new_record(package: Path, python: str, manifest: Manifest) -> Record:
    """The install record of a connector that runs from a folder."""
    now = datetime.datetime.now(datetime.timezone.utc)
    return Record(
        family=manifest.family, id=manifest.id, title=manifest.title,
        version=manifest.version, origin=ORIGIN_FOLDER, path=str(package),
        python=python, module=manifest.module, manifest_sha256=manifest.sha256,
        added_at=now.strftime("%Y-%m-%dT%H:%M:%SZ"),
    )
