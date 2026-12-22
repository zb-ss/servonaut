"""Every translation catalogue in the package reaches the frozen builds.

The build hooks list the data files they collect and drop the rest without an
error. No catalogue ships yet, so they do not list any; the first one has to
add ``locale/**/*.mo`` to both hooks and refresh the recorded build baselines.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_LAUNCHERS = ["desktop_shell", "standalone_cli"]


def _included_patterns(launcher: str) -> list[str]:
    hook = _ROOT / "packaging" / launcher / "hooks" / "hook-servonaut.py"
    collect = next(
        node for node in ast.walk(ast.parse(hook.read_text(encoding="utf-8")))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
        and node.func.id == "collect_data_files"
    )
    return ast.literal_eval(next(
        keyword.value for keyword in collect.keywords if keyword.arg == "includes"
    ))


def _uncollected_catalogues(package: Path, patterns: list[str]) -> set[Path]:
    collected = {path for pattern in patterns for path in package.glob(pattern)}
    return set(package.glob("locale/**/*.mo")) - collected


@pytest.mark.parametrize("launcher", _LAUNCHERS)
def test_shipped_catalogues_are_collected(launcher: str) -> None:
    package = _ROOT / "src" / "servonaut"
    assert _uncollected_catalogues(package, _included_patterns(launcher)) == set()


def test_the_check_sees_a_catalogue(tmp_path: Path) -> None:
    catalogue = tmp_path / "locale" / "xx" / "LC_MESSAGES" / "servonaut.mo"
    catalogue.parent.mkdir(parents=True)
    catalogue.write_bytes(b"")

    assert _uncollected_catalogues(tmp_path, ["*.tcss"]) == {catalogue}
    assert _uncollected_catalogues(tmp_path, ["*.tcss", "locale/**/*.mo"]) == set()
