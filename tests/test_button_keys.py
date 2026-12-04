"""Every button that shows a key has the binding for it, and shows it."""

from __future__ import annotations

import ast
import importlib
import inspect
import pkgutil
from pathlib import Path

import pytest

from tests import button_key_rows
from tests.button_key_rows import KeyRow, binding_entries, has_binding, load_class, press_button_target

ROOT = Path(__file__).resolve().parent.parent


def _area_modules() -> list[tuple[str, object]]:
    return [
        (info.name, importlib.import_module(f"{button_key_rows.__name__}.{info.name}"))
        for info in pkgutil.iter_modules(button_key_rows.__path__)
    ]


_ROWS = [
    pytest.param(row, id=f"{name}-{row.host.rpartition(':')[2]}-{row.button_id}-{row.key}")
    for name, module in _area_modules()
    for row in getattr(module, "ROWS", [])
]
_KEYLESS = [
    pytest.param(host, button_id, reason, id=f"{name}-{host.rpartition(':')[2]}-{button_id}")
    for name, module in _area_modules()
    for (host, button_id), reason in getattr(module, "KEYLESS", {}).items()
]


def label_shows_cap(source: str, button_id: str, cap: str) -> bool:
    """True when a call with ``id=<button_id>`` has the string *cap* somewhere inside it."""
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.Call):
            continue
        if not any(
            kw.arg == "id" and isinstance(kw.value, ast.Constant) and kw.value.value == button_id
            for kw in node.keywords
        ):
            continue
        if any(
            isinstance(inner, ast.Constant) and inner.value == cap
            for inner in ast.walk(node)
        ):
            return True
    return False


@pytest.mark.parametrize("row", _ROWS)
def test_row_has_binding_and_shows_its_key(row: KeyRow) -> None:
    host = load_class(row.host)
    assert has_binding(host, row), f"{row.host} has no binding {row.key!r} for {row.button_id}"
    if row.covered_by:
        path, _, test_name = row.covered_by.partition("::")
        assert f"def {test_name}" in (ROOT / path).read_text(), row.covered_by
        return
    module = importlib.import_module(row.source_module or host.__module__)
    source = inspect.getsource(module)
    assert label_shows_cap(source, row.button_id, row.shown), (
        f"no button with id {row.button_id!r} shows {row.shown!r} in {module.__name__}"
    )


@pytest.mark.parametrize(("host", "button_id", "reason"), _KEYLESS)
def test_keyless_button_has_no_press_button_binding(host: str, button_id: str, reason: str) -> None:
    assert reason.strip()
    for _key, action in binding_entries(load_class(host)):
        assert press_button_target(action) != button_id


def test_label_shows_cap_checker() -> None:
    source = (
        "ActionButton('Save', 'ctrl+s', id='save')\n"
        "Button(action_label('Add', 'n'), id='add')\n"
        "Button('Plain', id='plain')\n"
    )
    assert label_shows_cap(source, "save", "ctrl+s")
    assert label_shows_cap(source, "add", "n")
    assert not label_shows_cap(source, "plain", "n")
    assert not label_shows_cap(source, "save", "n")
    assert not label_shows_cap(source, "missing", "n")
