"""Placement-group descriptions that can be redrawn in demo mode."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from textual.content import Content
from textual.widgets import Static

from servonaut.i18n import tr
from servonaut.screens.confirm_action import ConfirmActionScreen
from servonaut.utils.markup import single_line_text


def placement_display(app: Any, value: object, kind: str = "name") -> str:
    text = str(value) if value is not None and value != "" else tr("Unknown")
    redactor = getattr(app, "redaction_service", None)
    if value not in (None, "") and getattr(app, "demo_mode", False) and redactor is not None:
        if kind == "id":
            text = redactor.redact_identifier(text)
        elif kind == "group":
            text = redactor.redact_group(text)
        else:
            text = redactor.redact_name(text)
    return single_line_text(text)


class PlacementConfirmation(ConfirmActionScreen):
    """Keep a reviewed target's labels current while demo mode is toggled."""

    def __init__(self, describe: Callable[[], Content], **kwargs: Any) -> None:
        self._describe = describe
        super().__init__(description=describe(), **kwargs)

    def refresh_after_demo_toggle(self) -> None:
        descriptions = self.query("#modal_description")
        if descriptions:
            descriptions.first(Static).update(self._describe())
