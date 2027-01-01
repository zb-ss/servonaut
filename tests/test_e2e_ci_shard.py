"""The end-to-end parts together run every journey exactly once.

The plugin is loaded for real, under pytest-xdist, in a small suite of its
own. That suite's conftest drops the part variable and brings it back only
when the end-to-end harness carries it into its clean environment, as the
harness does with everything it keeps.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from e2e.harness import bootstrap, ci_shard

ROOT = Path(__file__).resolve().parents[1]
PARTS = 3

_CONFTEST = """\
import os

from e2e.harness import bootstrap

value = os.environ.pop(bootstrap.ENV_SHARD, None)
if value is not None and bootstrap.ENV_SHARD in bootstrap._CARRIED_VARIABLES:
    os.environ[bootstrap.ENV_SHARD] = value
"""
_JOURNEYS = """\
import pytest

{mark}

@pytest.mark.parametrize("number", range({count}))
def test_journey(number):
    pass
"""
_LEFT_OUT = """\
import pytest


@pytest.mark.later
def test_journey():
    pass
"""
# File name -> (journeys, xdist group).
_SUITE = {
    "test_alone.py": (7, None),
    "test_big.py": (20, None),
    "test_one.py": (1, None),
    "test_shared_a.py": (3, "server"),
    "test_shared_b.py": (4, "server"),
    "test_small.py": (2, None),
}


def _write_suite(folder: Path) -> None:
    (folder / "pytest.ini").write_text(
        "[pytest]\nmarkers =\n    later: left out by the selection\n", encoding="utf-8"
    )
    (folder / "conftest.py").write_text(_CONFTEST, encoding="utf-8")
    for name, (count, group) in _SUITE.items():
        mark = f'pytestmark = pytest.mark.xdist_group("{group}")\n' if group else ""
        (folder / name).write_text(_JOURNEYS.format(mark=mark, count=count), encoding="utf-8")
    (folder / "test_left_out.py").write_text(_LEFT_OUT, encoding="utf-8")


def _run(folder: Path, part: str | None) -> list[str]:
    """The journeys one run executed, by id, with two workers."""
    env = {key: value for key, value in os.environ.items() if not key.startswith("PYTEST_")}
    env.pop(bootstrap.ENV_SHARD, None)
    env["PYTHONPATH"] = os.pathsep.join([str(ROOT), str(ROOT / "src")])
    if part is not None:
        env[bootstrap.ENV_SHARD] = part
    completed = subprocess.run(
        [
            sys.executable, "-m", "pytest", "-c", "pytest.ini", "-p", "e2e.harness.ci_shard",
            "-p", "no:cacheprovider", "-n", "2", "--dist", "loadgroup", "-m", "not later",
            "-rA", "--basetemp", str(folder / "base"),
        ],
        cwd=folder, env=env, capture_output=True, text=True, check=False, timeout=50,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
    return [
        line.removeprefix("PASSED ").split("@")[0]
        for line in completed.stdout.splitlines()
        if line.startswith("PASSED ")
    ]


def test_the_parts_run_every_journey_exactly_once(tmp_path: Path) -> None:
    _write_suite(tmp_path)
    everything = _run(tmp_path, None)
    assert len(everything) == sum(count for count, _ in _SUITE.values())

    parts = [_run(tmp_path, f"{index}/{PARTS}") for index in range(1, PARTS + 1)]

    assert all(parts), "no part may be empty"
    assert sorted(journey for part in parts for journey in part) == sorted(everything)
    files = [{journey.split("::")[0] for journey in part} for part in parts]
    assert sum(len(names) for names in files) == len(_SUITE), "a file is in one part only"
    assert any({"test_shared_a.py", "test_shared_b.py"} <= names for names in files)


def test_the_harness_keeps_the_part_in_its_clean_environment() -> None:
    assert bootstrap.ENV_SHARD in bootstrap._CARRIED_VARIABLES


def test_files_that_share_a_group_through_another_file_stay_together() -> None:
    journeys = dict.fromkeys(["e2e/a.py", "e2e/b.py", "e2e/c.py", "e2e/d.py"], 5)
    groups = {"e2e/a.py": ["one"], "e2e/b.py": ["one", "two"], "e2e/c.py": ["two"]}

    parts = ci_shard.assign_files(journeys, groups, 2)

    assert parts["e2e/a.py"] == parts["e2e/b.py"] == parts["e2e/c.py"] != parts["e2e/d.py"]


def test_the_parts_are_balanced_by_time_not_by_number() -> None:
    journeys = {
        "e2e/journeys/tui/test_a.py": 10,
        "e2e/journeys/tui/test_b.py": 10,
        "e2e/journeys/vault/test_fake_vault_a.py": 110,
        "e2e/journeys/vault/test_fake_vault_b.py": 110,
    }

    parts = ci_shard.assign_files(journeys, {}, 2)

    slow = [parts["e2e/journeys/tui/test_a.py"], parts["e2e/journeys/tui/test_b.py"]]
    assert sorted(slow) == [0, 1]


def test_an_unknown_file_gets_a_default_rate() -> None:
    assert ci_shard.seconds_per_journey("e2e/new/test_x.py") == ci_shard.DEFAULT_SECONDS_PER_JOURNEY


def test_the_longest_matching_path_gives_the_rate() -> None:
    fake = ci_shard.seconds_per_journey("e2e/journeys/vault/test_fake_vault_x.py")
    assert fake < ci_shard.seconds_per_journey("e2e/journeys/vault/test_x.py")


def test_every_rate_belongs_to_a_path_that_exists() -> None:
    files = [path.relative_to(ROOT).as_posix() for path in ROOT.glob("e2e/**/test_*.py")]
    for prefix in ci_shard.SECONDS_PER_JOURNEY:
        assert any(name.startswith(prefix) for name in files), prefix


@pytest.mark.parametrize("value", ["", "3", "0/3", "4/3"])
def test_a_malformed_part_is_a_usage_error(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv(bootstrap.ENV_SHARD, value)
    with pytest.raises(pytest.UsageError, match=re.escape(bootstrap.ENV_SHARD)):
        ci_shard.pytest_collection_modifyitems(None, [])
