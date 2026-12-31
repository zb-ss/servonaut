"""The hand-added servers hidden for one connector, each with "Show again"."""

from __future__ import annotations

import logging
from typing import List

from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, Static

from servonaut.i18n import tr
from servonaut.screens._fleet_notes import sync_listed_twice
from servonaut.screens.settings.accounts import demo_redaction
from servonaut.utils.markup import literal

logger = logging.getLogger(__name__)


class HiddenServersSection(Vertical):
    """Shown only while something is hidden for this connector."""

    DEFAULT_CSS = """
    HiddenServersSection { height: auto; margin: 1 0 0 0; padding: 0 1; }
    HiddenServersSection Horizontal { height: auto; }
    HiddenServersSection .hidden-name { width: 1fr; height: auto; padding: 1 1 0 0; }
    """

    def __init__(self, family: str) -> None:
        super().__init__()
        self._family = family
        self._names: List[str] = []

    def compose(self) -> ComposeResult:
        yield Static("", classes="settings-group-title")
        yield Vertical(classes="hidden-rows")

    def on_mount(self) -> None:
        self.query_one(".hidden-rows").styles.height = "auto"
        self.query_one(".settings-group-title", Static).update(
            literal(tr("Hidden hand-added servers")))
        self.refresh_hidden()

    def on_show(self) -> None:
        self.refresh_hidden()

    def refresh_hidden(self) -> None:
        """Draw what the config holds now; no entry, no section."""
        entries = self.app.config_manager.get().connectors.hidden_custom_servers
        self._names = list(dict.fromkeys(
            entry.name for entry in entries if entry.family == self._family
        ))
        self.display = bool(self._names)
        rows = self.query_one(".hidden-rows", Vertical)
        rows.remove_children()
        rows.mount_all(
            Horizontal(
                Static(literal(self._shown(name)), classes="hidden-name"),
                Button(tr("Show again"), name=str(index), classes="hidden-show"),
            )
            for index, name in enumerate(self._names)
        )

    def _shown(self, name: str) -> str:
        """*name* on one line; demo mode's stand-in for it."""
        redaction = demo_redaction(self.app)
        return redaction.redact_name(name) if redaction is not None else " ".join(name.split())

    def refresh_after_demo_toggle(self) -> None:
        self.refresh_hidden()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if not event.button.has_class("hidden-show"):
            return
        event.stop()
        name = self._names[int(event.button.name or 0)]
        try:
            self.app.custom_server_service.show_again(name)
        except Exception as exc:  # noqa: BLE001 - whatever stops a save, nothing changed
            logger.warning("The choice could not be saved: %s", type(exc).__name__)
            self.app.notify(
                tr("Couldn't save your choice. Nothing was changed."),
                severity="error", markup=False,
            )
            return
        self.app.notify(
            tr("{name} is in the list again.", name=self._shown(name)), markup=False)
        sync_listed_twice(self.app)
        self.refresh_hidden()
