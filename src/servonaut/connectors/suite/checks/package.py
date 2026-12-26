"""What can be seen in the files, before anything runs."""

from __future__ import annotations

import re
import sys
from typing import List, Optional
from urllib.parse import urlsplit

from servonaut.connectors.guide import MANIFEST_RULES_URL
from servonaut.connectors.manifest import MODULE_NAME_RE
from servonaut.connectors.suite.bench import Bench
from servonaut.connectors.suite.checks.base import (
    FAKE, LIVE, RUN, Check, Outcome, failed, passed, skipped, warning,
)
from servonaut.connectors.suite.project import PLACEHOLDER_SOURCE
from servonaut.connectors.titles import title_problem

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover - exercised on Python 3.10 only
    import tomli as tomllib

_SEPARATORS = re.compile(r"[-_.]+")
_PROJECT_MAX_BYTES = 1 << 20
# What `connector new` writes for the made-up provider it starts from.
_MADE_UP_DOMAIN = ".test"
_MADE_UP_ROW = "made up"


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


def _project_table(bench: Bench) -> dict:
    """``[project]`` of pyproject.toml; empty when it can't be read."""
    path = bench.project.root / "pyproject.toml"
    try:
        with path.open("rb") as stream:
            data = tomllib.loads(stream.read(_PROJECT_MAX_BYTES).decode("utf-8"))
        table = data["project"]
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return {}
    return table if isinstance(table, dict) else {}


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
    project = _project_table(bench).get("name")
    if not isinstance(project, str):
        return passed() if in_package else skipped("There is no project name to compare.")
    if _SEPARATORS.sub("_", project).lower() != declared:
        return failed(
            f"The project is called {bench.clean(project, 100)} and the package {declared}."
        )
    return passed()


async def version(bench: Bench) -> Outcome:
    declared = bench.need_manifest().version
    built = _project_table(bench).get("version")
    if not isinstance(built, str):
        return skipped("pyproject.toml gives no version itself, so none can be compared.")
    if built != declared:
        return failed(
            f"pyproject.toml says version {bench.clean(built, 64)} and connector.toml "
            f"says {declared}."
        )
    return passed()


async def title(bench: Bench) -> Outcome:
    problem = title_problem(bench.need_manifest().title)
    return failed(problem) if problem else passed()


def _made_up_evidence(bench: Bench) -> bool:
    path = bench.project.root / "docs" / "evidence.md"
    if not path.is_file():
        return False
    try:
        with path.open("rb") as stream:
            text = stream.read(_PROJECT_MAX_BYTES).decode("utf-8", "replace")
    except OSError:
        return False
    # A whole cell: a row may also say which of its values are examples.
    return any(
        line.startswith("|")
        and any(cell.strip().lower() == _MADE_UP_ROW for cell in line.split("|"))
        for line in text.splitlines()
    )


def _direct_dependencies(bench: Bench) -> List[str]:
    """The names of the dependencies that come from a path or an address."""
    declared = _project_table(bench).get("dependencies", [])
    lines = declared if isinstance(declared, list) else []
    before_marker = (str(line).partition(";")[0] for line in lines)
    return [line.partition("@")[0].strip() for line in before_marker if "@" in line]


async def placeholders(bench: Bench) -> Outcome:
    manifest = bench.need_manifest()
    left: List[str] = [
        f"The host {bench.clean(host, 253)} in connector.toml is a made-up one (.test)."
        for host in manifest.hosts if host.endswith(_MADE_UP_DOMAIN)
    ]
    if urlsplit(manifest.source).hostname == PLACEHOLDER_SOURCE:
        left.append(f"source in connector.toml is still at {PLACEHOLDER_SOURCE}.")
    if _made_up_evidence(bench):
        left.append("docs/evidence.md still has rows whose source is made up.")
    left += [
        f"The dependency {bench.clean(name, 128)} in pyproject.toml comes from a path "
        "or an address. Give its version on PyPI."
        for name in _direct_dependencies(bench)
    ]
    return warning("\n".join(left)) if left else passed()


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
        f"Correct the field. Every field's rule: {MANIFEST_RULES_URL}", manifest,
        FAKE + LIVE + RUN,
    ),
    Check(
        "package.names", "A project, a package and a module that are named differently.",
        "An installed connector is found by these names.",
        "Use one name for all three; - and _ count as the same.", names, FAKE + LIVE + RUN,
    ),
    Check(
        "package.version", "Another version in pyproject.toml than in connector.toml.",
        "The package and the connector would be released under two versions.",
        "Write the same version in both files.", version, FAKE + LIVE + RUN,
    ),
    Check(
        "package.title", "A title that claims a review or starts like a built-in provider.",
        "The app refuses such a title, so that nobody takes the connector for its own.",
        "Choose a title without that word.", title, FAKE + LIVE + RUN,
    ),
    Check(
        "package.placeholders", "What is left of the made-up provider of a new project.",
        "A connector that still names it has not been built for a real provider.",
        "Use the provider's hosts and your source address, and give every row of "
        "docs/evidence.md its source.", placeholders, FAKE + LIVE + RUN,
    ),
)
