"""Pytest plugin that runs one part of the end-to-end suite.

Load it with ``-p e2e.harness.ci_shard`` and set ``SERVONAUT_E2E_SHARD=i/N``
(1-based). Without the variable the plugin does nothing.

Whole files go to a part, not single journeys: the journeys of a file share
servers, which a split by journey would start in every part. Files that name
the same ``xdist_group`` stay together too. The parts are balanced by the time
the files take, estimated as the number of collected journeys times a rate for
the folder. The rates are rough on purpose and need no upkeep: a new file gets
the rate of its folder, a new folder the default.

Every process of every part computes the same assignment from the same
collection, so together the parts run each journey exactly once.
"""

from __future__ import annotations

import os
from collections.abc import Iterable, Mapping

import pytest

from e2e.harness.bootstrap import ENV_SHARD
from tests._ci_shard import parse_shard

# Seconds one journey takes on a hosted runner, by the start of its path; the
# longest match counts. Read off the progress lines of a CI run.
SECONDS_PER_JOURNEY = {
    "e2e/journeys/test_": 2,
    "e2e/journeys/ai/": 6,
    "e2e/journeys/aws/": 6,
    "e2e/journeys/cli/": 10,
    "e2e/journeys/custody/": 9,
    "e2e/journeys/mcp/": 9,
    # Hundreds of short calls to one server per guard level.
    "e2e/journeys/mcp/test_mcp_handshake_and_guards.py": 1,
    "e2e/journeys/packaged/": 14,
    "e2e/journeys/relay/": 9,
    "e2e/journeys/tui/": 11,
    "e2e/journeys/vault/": 9,
    # The stand-in vault service on its own: no app is started.
    "e2e/journeys/vault/test_fake_vault": 1,
    "e2e/tests/": 6,
}
DEFAULT_SECONDS_PER_JOURNEY = 8


def seconds_per_journey(path: str) -> int:
    """The rate for the file at *path* (relative to the repository)."""
    matches = [prefix for prefix in SECONDS_PER_JOURNEY if path.startswith(prefix)]
    if not matches:
        return DEFAULT_SECONDS_PER_JOURNEY
    return SECONDS_PER_JOURNEY[max(matches, key=len)]


def assign_files(
    journeys: Mapping[str, int], groups: Mapping[str, Iterable[str]], count: int
) -> dict[str, int]:
    """The zero-based part of every file.

    *journeys* holds the number of journeys per file, *groups* the
    ``xdist_group`` names per file.
    """
    # Files that share a group, directly or through another file, are one unit.
    leader = {path: path for path in journeys}

    def find(path: str) -> str:
        while leader[path] != path:
            path = leader[path]
        return path

    first_of_group: dict[str, str] = {}
    for path in sorted(journeys):
        for name in sorted(groups.get(path, ())):
            leader[find(path)] = find(first_of_group.setdefault(name, path))

    units: dict[str, list[str]] = {}
    for path in sorted(journeys):
        units.setdefault(find(path), []).append(path)
    weights = {
        unit: sum(journeys[path] * seconds_per_journey(path) for path in paths)
        for unit, paths in units.items()
    }

    # Heaviest first, each into the part that has the least so far.
    loads = [0] * count
    parts: dict[str, int] = {}
    for unit in sorted(units, key=lambda unit: (-weights[unit], units[unit][0])):
        part = loads.index(min(loads))
        loads[part] += weights[unit]
        parts.update(dict.fromkeys(units[unit], part))
    return parts


def _file_of(item: pytest.Item) -> str:
    return item.nodeid.split("::", 1)[0]


# Last, so that only the journeys this run selected (``-m``) are weighed.
@pytest.hookimpl(trylast=True)
def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    value = os.environ.get(ENV_SHARD)
    if value is None:
        return
    index, count = parse_shard(value, ENV_SHARD)
    journeys: dict[str, int] = {}
    groups: dict[str, set[str]] = {}
    for item in items:
        path = _file_of(item)
        journeys[path] = journeys.get(path, 0) + 1
        for mark in item.iter_markers("xdist_group"):
            name = mark.args[0] if mark.args else mark.kwargs.get("name", "default")
            groups.setdefault(path, set()).add(name)
    parts = assign_files(journeys, groups, count)
    kept, dropped = [], []
    for item in items:
        (kept if parts[_file_of(item)] == index - 1 else dropped).append(item)
    if dropped:
        config.hook.pytest_deselected(items=dropped)
    items[:] = kept
