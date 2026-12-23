"""The app escapes with ``escape_markup``, never with a markup library's ``escape``.

The libraries' ``escape`` leaves some bracketed text unescaped, so parts of a
name or message could disappear from the screen.
"""
from __future__ import annotations

import ast
from pathlib import Path

import pytest

SOURCE_ROOT = Path(__file__).resolve().parents[1] / "src" / "servonaut"

_MARKUP_MODULES = ("rich.markup", "textual.markup")
_HELPERS = frozenset({
    "escape", "escape_markup", "markup_escape", "markup_literal", "escape_cell",
    "_esc", "_markup_escape",
})
# Textual-only values: there a backslash before ``[`` alone is enough, and
# doubling backslashes would show them doubled.
_TEXTUAL_ONLY = {"services/vault/display.py"}


def _offenders(find) -> dict[str, list[int]]:
    found = {}
    for path in sorted(SOURCE_ROOT.rglob("*.py")):
        lines = find(path.read_text(encoding="utf-8"))
        if lines:
            found[path.relative_to(SOURCE_ROOT).as_posix()] = lines
    return found


def _dotted(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{_dotted(node.value)}.{node.attr}"
    return ""


def _module_names(tree: ast.AST) -> set[str]:
    """Every name under which *tree* can reach a markup module."""
    names = set(_MARKUP_MODULES)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(a.asname for a in node.names if a.name in _MARKUP_MODULES and a.asname)
        elif isinstance(node, ast.ImportFrom):
            names.update(
                a.asname or a.name
                for a in node.names
                if f"{node.module}.{a.name}" in _MARKUP_MODULES
            )
    # A second name given by assignment: ``m = rich.markup``.
    names.update(
        target.id
        for node in ast.walk(tree)
        if isinstance(node, ast.Assign) and _dotted(node.value) in names
        for target in node.targets
        if isinstance(target, ast.Name)
    )
    return names


def hand_written_escape_lines(source: str) -> list[int]:
    """Line numbers where *source* puts a backslash before ``[`` with ``replace``."""
    return sorted(
        node.lineno
        for node in ast.walk(ast.parse(source))
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "replace"
        and [getattr(arg, "value", None) for arg in node.args[:2]] == ["[", "\\["]
    )


def _is_markup_off(call: ast.Call) -> bool:
    return any(
        keyword.arg == "markup"
        and isinstance(keyword.value, ast.Constant)
        and keyword.value.value is False
        for keyword in call.keywords
    )


def escape_without_markup_lines(source: str) -> list[int]:
    """Lines escaping inside a ``markup=False`` call, which shows the backslash."""
    lines = set()
    for node in ast.walk(ast.parse(source)):
        if not (isinstance(node, ast.Call) and _is_markup_off(node)):
            continue
        lines.update(
            inner.lineno
            for inner in ast.walk(node)
            if isinstance(inner, ast.Call) and _dotted(inner.func) in _HELPERS
        )
    return sorted(lines)


def library_escape_lines(source: str) -> list[int]:
    """Line numbers where *source* imports or uses a markup library's ``escape``."""
    tree = ast.parse(source)
    modules = _module_names(tree)
    lines = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module in _MARKUP_MODULES:
            if any(alias.name in ("escape", "*") for alias in node.names):
                lines.append(node.lineno)
        elif isinstance(node, ast.Attribute) and node.attr == "escape":
            if _dotted(node.value) in modules:
                lines.append(node.lineno)
    return sorted(lines)


def test_no_source_file_uses_a_library_escape() -> None:
    assert not _offenders(library_escape_lines), (
        "use servonaut.utils.markup.escape_markup instead"
    )


def test_no_source_file_escapes_by_hand() -> None:
    assert set(_offenders(hand_written_escape_lines)) <= _TEXTUAL_ONLY


def test_no_source_file_escapes_text_shown_without_markup() -> None:
    assert not _offenders(escape_without_markup_lines)


def test_check_finds_a_planted_hand_written_escape() -> None:
    assert hand_written_escape_lines('name.replace("[", "\\\\[")\n')
    assert not hand_written_escape_lines('name.replace("[", "(")\n')


def test_check_finds_a_planted_escape_without_markup() -> None:
    assert escape_without_markup_lines('notify(f"{escape_markup(x)}", markup=False)\n')
    assert not escape_without_markup_lines('notify(f"{escape_markup(x)}")\n')
    assert not escape_without_markup_lines('notify(re.escape(x), markup=False)\n')


@pytest.mark.parametrize(
    "source",
    [
        "from rich.markup import escape\n",
        "from textual.markup import escape as quote\n",
        "from rich.markup import *\n",
        "def draw():\n    from rich.markup import escape as quote\n",
        "import rich.markup\nrich.markup.escape('x')\n",
        "import textual.markup as markup\nmarkup.escape('x')\n",
        "from rich import markup\nmarkup.escape('x')\n",
        "from textual import markup as m\nquote = m.escape\n",
        "import rich\nm = rich.markup\nm.escape('x')\n",
    ],
)
def test_check_finds_planted_uses(source: str) -> None:
    assert library_escape_lines(source)


@pytest.mark.parametrize(
    "source",
    [
        "from servonaut.utils.markup import escape_markup as escape\nescape('x')\n",
        "import re\nre.escape('x')\n",
        "from textual.markup import MarkupError\n",
        "import rich.markup\nrich.markup.render('x')\n",
        "import html\nhtml.escape('x')\n",
    ],
)
def test_check_allows_other_escapes(source: str) -> None:
    assert not library_escape_lines(source)
