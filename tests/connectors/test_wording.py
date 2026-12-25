"""No text of the connector code says that a connector is held in."""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Iterator

import servonaut

_SOURCE = Path(servonaut.__file__).resolve().parent
_FILES = [
    *sorted((_SOURCE / "connectors").glob("*.py")),
    _SOURCE / "cli" / "connector.py",
    _SOURCE / "providers" / "asked.py",
]
# A connector runs with the user's own rights, so none of this may be said.
_WORDS = ("sandbox", "isolat")


def _texts(path: Path) -> Iterator[tuple[int, str]]:
    """The strings of *path* that are not docstrings."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    documented = (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)
    docstrings = {
        id(node.body[0].value) for node in ast.walk(tree)
        if isinstance(node, documented) and node.body and isinstance(node.body[0], ast.Expr)
    }
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if id(node) not in docstrings:
                yield node.lineno, node.value


def test_no_text_promises_that_a_connector_is_held_in():
    assert len(_FILES) > 10
    found = [
        f"{path.name}:{line}" for path in _FILES for line, text in _texts(path)
        if any(word in text.casefold() for word in _WORDS)
    ]
    assert found == []
