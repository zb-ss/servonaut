"""Shared start of the child processes that mount screens and print their text.

The screens translate as they are imported, so the language has to be installed
before that, exactly as at start-up: import this module before any screen.
"""

from __future__ import annotations

import logging

from servonaut.i18n import install_configured_language

warnings: list[str] = []


class _Collect(logging.Handler):
    def emit(self, record: logging.LogRecord) -> None:
        warnings.append(record.getMessage())


logging.getLogger("servonaut.i18n").addHandler(_Collect())
install_configured_language(None)

from textual.widgets import Button, Static  # noqa: E402

import servonaut.app  # noqa: E402, F401
from servonaut.widgets.dialogs import DialogFrame  # noqa: E402
from servonaut.widgets.safe_header import SafeHeader  # noqa: E402


def widget_texts(root) -> dict[str, list[str]]:
    """What the widgets under *root* show: buttons, texts and titles."""
    own = [
        widget for widget in root.query("Static, Button")
        if not any(isinstance(node, SafeHeader) for node in widget.ancestors_with_self)
    ]
    return {
        "buttons": [str(w.label) for w in own if isinstance(w, Button)],
        "statics": [
            str(w.render()) for w in own
            if isinstance(w, Static) and str(w.render()).strip()
        ],
        "titles": [
            str(f.border_title) for f in root.query(DialogFrame) if f.border_title
        ],
    }


def screen_texts(screen) -> dict[str, list[str]]:
    """What *screen* shows: its buttons, texts, titles and own shortcuts."""
    # Textual's Screen adds bindings of its own, which are not ours to translate.
    keys = {binding.key for binding in type(screen).BINDINGS}
    return {
        **widget_texts(screen),
        "bindings": [
            active.binding.description
            for key, active in screen.active_bindings.items()
            if active.node is screen and key in keys
        ],
    }
