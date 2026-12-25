"""What can be seen in the files, before anything runs."""

from __future__ import annotations

import re
import sys
from typing import Optional

from servonaut.connectors.manifest import MODULE_NAME_RE
from servonaut.connectors.suite.bench import Bench
from servonaut.connectors.suite.checks.base import (
    FAKE, LIVE, RUN, Check, Outcome, failed, passed, skipped,
)
from servonaut.connectors.titles import title_problem

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover - exercised on Python 3.10 only
    import tomli as tomllib

_SEPARATORS = re.compile(r"[-_.]+")
_PROJECT_MAX_BYTES = 1 << 20


async def layout(bench: Bench) -> Outcome:
    package = bench.project.package
    names = ("__init__.py", "__main__.py")
    if bench.real and not any((package / name).is_file() for name in names):
        return skipped("The package is installed from somewhere else.")
    for name in names:
        if not (package / name).is_file():
            return failed(f"There is no {name} next to connector.toml in {package}.")
    return passed()


async def manifest(bench: Bench) -> Outcome:
    return failed(bench.manifest_problem) if bench.manifest is None else passed()


def _project_name(bench: Bench) -> Optional[str]:
    path = bench.project.root / "pyproject.toml"
    try:
        with path.open("rb") as stream:
            data = tomllib.loads(stream.read(_PROJECT_MAX_BYTES).decode("utf-8"))
        name = data["project"]["name"]
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return None
    return name if isinstance(name, str) else None


async def names(bench: Bench) -> Outcome:
    declared = bench.need_manifest().module
    folder = bench.project.package.name
    # A folder that is not a package yet has no module name of its own.
    in_package = bench.project.package != bench.project.root
    if in_package and not MODULE_NAME_RE.fullmatch(folder):
        return failed(f"The package folder {folder} is not a module name like acme_cloud.")
    if in_package and folder != declared:
        return failed(
            f"connector.toml names the module {declared} and the package is {folder}."
        )
    project = _project_name(bench)
    if project is None:
        return passed() if in_package else skipped("There is no project name to compare.")
    if _SEPARATORS.sub("_", project).lower() != declared:
        return failed(
            f"The project is called {bench.clean(project, 100)} and the package {declared}."
        )
    return passed()


async def title(bench: Bench) -> Outcome:
    problem = title_problem(bench.need_manifest().title)
    return failed(problem) if problem else passed()


CHECKS = (
    Check(
        "package.layout", "The manifest or __main__.py not inside the package.",
        "The app runs the package with -m and reads connector.toml next to it.",
        "Put connector.toml, __init__.py and __main__.py together in src/<module>/.",
        layout, FAKE + LIVE + RUN,
    ),
    Check(
        "package.manifest", "Any field of connector.toml that breaks a rule.",
        "The app does not use a connector whose manifest it can't read.",
        "Correct the field. The documentation lists the rule of each one.", manifest,
        FAKE + LIVE + RUN,
    ),
    Check(
        "package.names", "A project, a package and a module that are named differently.",
        "An installed connector is found by these names.",
        "Use one name for all three; - and _ count as the same.", names, FAKE + LIVE + RUN,
    ),
    Check(
        "package.title", "A title that claims a review or starts like a built-in provider.",
        "The app refuses such a title, so that nobody takes the connector for its own.",
        "Choose a title without that word.", title, FAKE + LIVE + RUN,
    ),
)
