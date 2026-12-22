"""Text that agents and programs read is never translated."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

_PACKAGE = Path(__file__).resolve().parents[2] / "src" / "servonaut"
_UNTRANSLATED = ("services", "mcp", "cli", "providers")


def _imports_translation(source: str) -> bool:
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            names = [module, *(f"{module}.{alias.name}" for alias in node.names)]
        else:
            continue
        if any("i18n" in name.split(".") for name in names):
            return True
    return False


def test_services_and_interfaces_for_programs_do_not_translate() -> None:
    files = [
        path for name in _UNTRANSLATED for path in (_PACKAGE / name).rglob("*.py")
    ]
    assert files
    assert [
        str(path.relative_to(_PACKAGE)) for path in files
        if _imports_translation(path.read_text(encoding="utf-8"))
    ] == []


@pytest.mark.parametrize("source", [
    "import servonaut.i18n",
    "from servonaut.i18n import tr",
    "from servonaut import i18n",
    "from .. import i18n",
    "def f():\n    from ..i18n import trn",
])
def test_the_guard_sees_every_import_form(source: str) -> None:
    assert _imports_translation(source)
