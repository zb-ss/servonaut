"""Tables with auto-width columns use RedrawnTable, not a plain DataTable.

A plain DataTable keeps lines drawn before its columns were measured, so
cells can be cut to the header width. Every plain construction in the screens
and widgets must be listed here with the reason it is safe.
"""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Dict, Iterator, Set, Tuple

import servonaut

PACKAGE_ROOT = Path(servonaut.__file__).parent
SCANNED = ("screens", "widgets")

# (path relative to the package, id expression of the table, or "<unnamed at line N>") -> reason.
ALLOWED_PLAIN: Dict[Tuple[str, str], str] = {
    ("screens/cloudwatch_browser.py", "cloudwatch_events_table"): (
        "every column gets a fixed width worked out from its rows (_reset_columns)"
    ),
    ("screens/cloudwatch_browser.py", "cloudwatch_ips_table"): (
        "every column gets a fixed width worked out from its rows (_reset_columns)"
    ),
}


def _data_table_names(tree: ast.AST) -> Set[str]:
    """Local names bound to textual's DataTable, aliases included."""
    names = {"DataTable"}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            names.update(
                alias.asname or alias.name for alias in node.names if alias.name == "DataTable"
            )
    return names


def _refers_to_data_table(node: ast.expr, names: Set[str]) -> bool:
    """True for ``DataTable``, an alias, ``mod.DataTable`` or ``DataTable[...]``."""
    if isinstance(node, ast.Subscript):
        return _refers_to_data_table(node.value, names)
    if isinstance(node, ast.Name):
        return node.id in names
    return isinstance(node, ast.Attribute) and node.attr == "DataTable"


def _table_id(node: ast.Call) -> str:
    """The id expression as written, or the call's line when it has none.

    A non-literal id or a missing one must not collapse to one shared key, or
    one allowlist entry would cover every such table in the file.
    """
    for keyword in node.keywords:
        if keyword.arg == "id":
            if isinstance(keyword.value, ast.Constant):
                return str(keyword.value.value)
            return ast.unparse(keyword.value)
    return f"<unnamed at line {node.lineno}>"


def _parsed_sources() -> Iterator[Tuple[str, ast.AST]]:
    for folder in SCANNED:
        for path in sorted((PACKAGE_ROOT / folder).rglob("*.py")):
            relative = path.relative_to(PACKAGE_ROOT).as_posix()
            yield relative, ast.parse(path.read_text(encoding="utf-8"))


def _plain_tables() -> Set[Tuple[str, str]]:
    found: Set[Tuple[str, str]] = set()
    for relative, tree in _parsed_sources():
        names = _data_table_names(tree)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and _refers_to_data_table(node.func, names):
                found.add((relative, _table_id(node)))
    return found


def _plain_subclasses() -> Set[Tuple[str, str]]:
    found: Set[Tuple[str, str]] = set()
    for relative, tree in _parsed_sources():
        names = _data_table_names(tree)
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef) and any(
                _refers_to_data_table(base, names) for base in node.bases
            ):
                found.add((relative, node.name))
    return found


def test_no_unlisted_plain_data_table() -> None:
    unlisted = sorted(_plain_tables() - set(ALLOWED_PLAIN))
    assert not unlisted, (
        f"Construct RedrawnTable instead of DataTable for auto-width columns: {unlisted}"
    )


def test_allowlist_has_no_stale_entries() -> None:
    stale = sorted(set(ALLOWED_PLAIN) - _plain_tables())
    assert not stale, f"Remove entries that no longer construct a DataTable: {stale}"


def test_no_class_subclasses_the_plain_data_table() -> None:
    # redrawn_table.py defines the base itself and is outside the scan result.
    plain = sorted(
        entry for entry in _plain_subclasses()
        if entry[0] != "widgets/redrawn_table.py"
    )
    assert not plain, f"Subclass RedrawnTable instead of DataTable: {plain}"


def test_scan_sees_aliases_attributes_and_subscripts() -> None:
    tree = ast.parse(
        "from textual.widgets import DataTable as DT\n"
        "import textual.widgets as w\n"
        "DT(id=name)\n"
        "w.DataTable()\n"
        "class A(w.DataTable): ...\n"
        "class B(DT[int]): ...\n"
    )
    names = _data_table_names(tree)
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)]
    assert [_refers_to_data_table(c.func, names) for c in calls] == [True, True]
    assert [_table_id(c) for c in calls] == ["name", "<unnamed at line 4>"]
    classes = [n for n in ast.walk(tree) if isinstance(n, ast.ClassDef)]
    assert all(_refers_to_data_table(b, names) for c in classes for b in c.bases)
