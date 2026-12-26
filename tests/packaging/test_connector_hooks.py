"""The script that starts a connector reaches the frozen builds as a file.

A frozen build keeps its modules inside the program, and a connector's own
interpreter can't read them there. ``collect_data_files`` drops ``.py`` files
unless a hook asks for them.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize("launcher", ["desktop_shell", "standalone_cli"])
def test_the_supervisor_is_collected_and_no_other_source(launcher: str) -> None:
    hook = _ROOT / "packaging" / launcher / "hooks" / "hook-servonaut.py"
    collect = next(
        node for node in ast.walk(ast.parse(hook.read_text(encoding="utf-8")))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
        and node.func.id == "collect_data_files"
    )
    options = {item.arg: ast.literal_eval(item.value) for item in collect.keywords}

    assert options["include_py_files"] is True
    # With ``.py`` files allowed, only the list keeps the other sources out.
    sources = [pattern for pattern in options["includes"] if ".py" in pattern]
    assert sources == ["connectors/supervisor.py"]
    assert (_ROOT / "src" / "servonaut" / sources[0]).is_file()


@pytest.mark.parametrize("launcher", ["desktop_shell", "standalone_cli"])
def test_the_pins_of_an_install_are_collected(launcher: str) -> None:
    hook = _ROOT / "packaging" / launcher / "hooks" / "hook-servonaut.py"
    pins = "connectors/install/runtime-pins.json"

    assert f'"{pins}"' in hook.read_text(encoding="utf-8")
    assert (_ROOT / "src" / "servonaut" / pins).is_file()
