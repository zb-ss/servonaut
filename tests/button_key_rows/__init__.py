"""Rows that name every button that has a key: the structural test checks them.

Each area adds a module here exporting ``ROWS`` (a list of :class:`KeyRow`)
and ``KEYLESS`` (``{(host, button_id): reason}`` for destructive buttons that
act without a confirm and so get no key).
"""

from __future__ import annotations

import importlib
from dataclasses import dataclass
from textual.actions import ActionError, parse


@dataclass(frozen=True)
class KeyRow:
    """One button that shows a key and the binding that presses it."""

    host: str  # "module.path:ClassName" of the class that owns the binding
    button_id: str
    key: str  # Textual binding key: "n", "X", "ctrl+s", "f4"
    cap: str | None = None  # keycap text; defaults to the key ("esc" for escape)
    action: str | None = None  # named action, when the binding is not press_button
    hint: str = "label"  # "label" or "tooltip"
    source_module: str | None = None  # module that builds the button, when not the host's
    covered_by: str | None = None  # "tests/file.py::test_name" when the cap is not a literal

    @property
    def shown(self) -> str:
        if self.cap is not None:
            return self.cap
        return "esc" if self.key == "escape" else self.key


def load_class(host: str) -> type:
    module_name, _, class_name = host.partition(":")
    return getattr(importlib.import_module(module_name), class_name)


def binding_entries(cls: type) -> list[tuple[str, str]]:
    """(key, action string) of every BINDINGS entry in the class and its bases."""
    entries: list[tuple[str, str]] = []
    for klass in cls.__mro__:
        for binding in klass.__dict__.get("BINDINGS", []):
            if isinstance(binding, tuple):
                entries.append((binding[0], binding[1]))
            else:
                entries.append((binding.key, binding.action))
    return entries


def press_button_target(action: str) -> str | None:
    """The button id of a ``press_button('id')`` action string, else None."""
    try:
        namespace, name, params = parse(action)
    except ActionError:
        return None
    if namespace or name != "press_button" or len(params) != 1:
        return None
    return str(params[0])


def has_binding(cls: type, row: KeyRow) -> bool:
    for key, action in binding_entries(cls):
        if key != row.key:
            continue
        if row.action is not None:
            try:
                if parse(action)[1] == row.action:
                    return True
            except ActionError:
                continue
        elif press_button_target(action) == row.button_id:
            return True
    return False
