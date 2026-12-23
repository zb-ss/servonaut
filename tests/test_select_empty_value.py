"""Code that asks whether a ``Select`` is empty compares with ``Select.NULL``.

``Select.BLANK`` still exists, inherited from ``Widget``, but is ``False``:
a comparison with it never matches and the empty choice is taken as a value.
"""

from __future__ import annotations

import ast
from pathlib import Path

from textual.widgets import Select

_SOURCE = Path(__file__).resolve().parents[1] / "src" / "servonaut"
# These two never read it back as "nothing chosen": team management lists it as an
# entry of its own ("no servers available"), and the team picker of the server
# actions only names it for an empty list, with which it is never opened.
_OWN_ENTRY = {"screens/server_actions.py", "screens/team_management.py"}


def _uses_blank(path: Path) -> bool:
    return any(
        isinstance(node, ast.Attribute) and node.attr == "BLANK"
        and isinstance(node.value, ast.Name) and node.value.id == "Select"
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
    )


def test_an_empty_select_holds_null() -> None:
    assert Select([("One", 1)]).value is Select.NULL


def test_no_screen_compares_with_blank() -> None:
    users = {path.relative_to(_SOURCE).as_posix() for path in _SOURCE.rglob("*.py") if _uses_blank(path)}
    assert users <= _OWN_ENTRY
