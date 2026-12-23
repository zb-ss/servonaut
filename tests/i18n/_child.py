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

from rich.text import Text  # noqa: E402
from textual.binding import Binding  # noqa: E402
from textual.widgets import Button, DataTable, Footer, Input, RichLog, Select, Static  # noqa: E402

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


def _drawn(value: object) -> str:
    """The text of a table cell as the table draws it: a plain string is markup."""
    return Text.from_markup(value).plain if isinstance(value, str) else str(value)


def page_texts(page) -> dict[str, list[str]]:
    """What *page* shows, with its fields, tables, tooltips and shortcuts."""
    widgets = [
        widget for widget in (page, *page.query("*"))
        # The header and the line with the shortcuts belong to the app.
        if not any(isinstance(node, (SafeHeader, Footer)) for node in widget.ancestors_with_self)
    ]
    tables = list(page.query(DataTable))
    return {
        **widget_texts(page),
        "placeholders": [w.placeholder for w in page.query(Input) if w.placeholder],
        "choices": [
            str(prompt) for select in page.query(Select) for prompt, _ in select._options
        ],
        "columns": [str(column.label) for table in tables for column in table.columns.values()],
        "cells": [
            _drawn(value) for table in tables for row in range(table.row_count)
            for value in table.get_row_at(row)
        ],
        "logs": [
            "\n".join(line.text.rstrip() for line in log.lines) for log in page.query(RichLog) if log.lines
        ],
        "tooltips": [str(w.tooltip) for w in widgets if w.tooltip],
        "borders": [str(w.border_title) for w in widgets if w.border_title],
        "shortcuts": [
            binding.description for w in widgets
            for binding in vars(type(w)).get("BINDINGS", ())
            if type(w).__module__.startswith("servonaut.") and isinstance(binding, Binding)
        ],
    }
