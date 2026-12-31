"""Only a change of the source switches the newer vault format on for people."""
from __future__ import annotations

import ast
from pathlib import Path

import servonaut

_PACKAGE = Path(servonaut.__file__).parent
_SWITCH = _PACKAGE / "services" / "format2_switch.py"
_NAME = "FORMAT2_READY"


def _writes(tree: ast.AST) -> list[ast.AST]:
    """Every place that gives the constant a value, by name or by ``setattr``."""
    found: list[ast.AST] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.Name, ast.Attribute)) and isinstance(node.ctx, ast.Store):
            if (node.id if isinstance(node, ast.Name) else node.attr) == _NAME:
                found.append(node)
        elif isinstance(node, ast.Call) and getattr(node.func, "id", None) == "setattr":
            if any(isinstance(arg, ast.Constant) and arg.value == _NAME for arg in node.args):
                found.append(node)
    return found


def test_the_app_gives_the_switch_its_value_in_one_place_only() -> None:
    writes = {
        path: found for path in _PACKAGE.rglob("*.py")
        if (found := _writes(ast.parse(path.read_text(encoding="utf-8"))))
    }

    assert list(writes) == [_SWITCH] and len(writes[_SWITCH]) == 1


def test_that_value_is_written_out_and_read_from_nowhere() -> None:
    tree = ast.parse(_SWITCH.read_text(encoding="utf-8"))
    (value,) = [
        node.value for node in tree.body
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and _writes(node)
    ]

    assert isinstance(value, ast.Constant) and type(value.value) is bool
