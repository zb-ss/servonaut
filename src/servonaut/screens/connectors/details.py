"""Everything about one connector, on a page of its own.

It changes nothing: the button pressed is handed back to the Connectors page,
which asks and does the work the same way for both.
"""

from __future__ import annotations

import asyncio
import logging
from typing import List, Optional

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.content import Content
from textual.widgets import Button, Footer, Static

from servonaut.connectors.market import catalog
from servonaut.i18n import tr
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.screens._close_when_shown import CloseWhenShownMixin
from servonaut.screens.connectors import _about, _text as text, links
from servonaut.utils.markup import literal
from servonaut.widgets.action_button import ActionButton, ActionRow
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen

logger = logging.getLogger(__name__)


class ConnectorDetailsScreen(CloseWhenShownMixin, ButtonKeysMixin, WorkspaceScreen):
    """Dismisses with ``update``, ``install``, ``remove`` or None."""

    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 60
    CONTENT_NARROW_WIDTH = 110
    AUTO_FOCUS = "#connectors_details_scroll"

    BINDINGS = [
        Binding("escape", "back", tr("Back")),
        Binding("u", "press_button('connectors_details_update')", tr("Update")),
        Binding("i", "press_button('connectors_details_install')", tr("Install")),
        Binding("d", "press_button('connectors_details_remove')", tr("Remove")),
        Binding("a", "press_button('connectors_details_settings')", tr("Accounts")),
    ]

    def __init__(
        self, entry: catalog.Entry, *, can_change: bool, from_settings: bool = False,
    ) -> None:
        """Args:
            can_change: Whether something may be installed or updated now.
            from_settings: Opened from the connector's settings page, which is
                below: going there is going back.
        """
        super().__init__()
        self._entry = entry
        self._can_change = can_change
        self._from_settings = from_settings
        self._done = False

    def _answer(self, wanted: Optional[str]) -> None:
        if not self._done:
            self._done = True
            self.dismiss(wanted)

    def compose(self) -> ComposeResult:
        entry = self._entry
        name = text.clean(entry.title)
        yield SafeHeader()
        yield WorkspaceControls(tr("Connectors › {name}", name=name))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            with Vertical(id="connectors_details", classes="workspace-content"):
                with VerticalScroll(id="connectors_details_scroll"):
                    yield from self._about_blocks()
                yield ActionRow(*self._actions(), id="connectors_details_actions")
        yield Footer()

    def _about_blocks(self) -> List[Static]:
        entry = self._entry
        connector = entry.connector
        version = None
        if connector is not None:
            version = next(
                (
                    item for item in connector.versions
                    if item.version == entry.version and item.release is not None
                ),
                catalog.newest(connector),
            )
        found: List[Static] = []
        if connector is not None and version is not None:
            found += [_about.title(connector, version.version), _about.who(connector, version)]
        else:
            found.append(_about.block(
                literal(f"{text.clean(entry.title)} {text.clean(entry.version)}", "bold"),
                literal(f"  ({text.clean(entry.id)})", "$text-muted"),
            ))
            found.append(_about.block(text.clean(entry.summary)))
        found += self._state_blocks()
        if version is not None:
            found += _about.may_do(version)
        found.append(_about.block(_about.warning()))
        found.append(_about.block(text.host_key_note()))
        return found

    def _state_blocks(self) -> List[Static]:
        entry = self._entry
        headline, explanation, _todo = text.stopped(entry)
        found: List[Static] = []
        if entry.installed:
            rows = self._installed_rows()
            block = _about.block(_about.lines(rows), classes="connector-state")
            block.id = "connectors_details_state"
            found.append(block)
        if headline or explanation:
            block = _about.block(_about.lines(self._stopped_rows()))
            block.id = "connectors_details_stopped"
            found.append(block)
        return found

    def _stopped_rows(self) -> list:
        headline, explanation, todo = text.stopped(self._entry)
        rows = [literal(headline, "bold $text-error")] if headline else []
        rows += explanation
        if todo:
            rows.append(_about.heading(tr("What to do")))
            rows += [f"{number}. {step}" for number, step in enumerate(todo, 1)]
        return rows

    def _installed_rows(self) -> list:
        entry = self._entry
        headline = text.stopped(entry)[0]
        marks = [literal(words, style) for words, style in text.marks(entry, not self._can_change)]
        accounts = literal(text.accounts_line(entry.accounts))
        if headline:  # the headline below says what the mark would
            rows = [accounts, *marks[1:]]
        else:
            rows = [Content.assemble(*marks[:1], literal(" · "), accounts), *marks[1:]]
        if entry.newer and entry.differs:
            rows.append(tr("This version differs from the one you have in what it may do."))
        return rows

    def _actions(self) -> List[ActionButton]:
        entry = self._entry
        buttons = []
        if entry.newer and self._can_change:
            buttons.append(ActionButton(
                tr("Update to {version}", version=text.clean(entry.newer)), "u",
                role="primary", id="connectors_details_update",
            ))
        if not entry.installed and not entry.against and self._can_change:
            buttons.append(ActionButton(
                tr("Install"), "i", role="primary", id="connectors_details_install",
            ))
        if links.settings_available(self.app, entry):
            buttons.append(ActionButton(
                tr("Accounts and settings"), "a", id="connectors_details_settings",
            ))
        if entry.installed:
            buttons.append(ActionButton(
                tr("Remove"), "d", role="error", id="connectors_details_remove",
            ))
        buttons.append(ActionButton(tr("Back"), "esc", id="connectors_details_back"))
        return buttons

    def on_button_pressed(self, event: Button.Pressed) -> None:
        wanted: Optional[str] = (event.button.id or "").removeprefix("connectors_details_")
        if wanted == "back":
            self.action_back()
        elif wanted in ("update", "install", "remove"):
            event.stop()
            self._answer(wanted)
        elif wanted == "settings":
            event.stop()
            if self._from_settings:
                self._answer(None)
            else:
                links.open_settings(self.app, self._entry.family)

    def on_screen_resume(self) -> None:
        super().on_screen_resume()
        if self.is_mounted and self._entry.installed:
            self.run_worker(
                self._reread(), group="connector_details", exclusive=True, exit_on_error=False,
            )

    async def _reread(self) -> None:
        """Accounts may have been added on the settings page meanwhile."""
        manager, family = self.app.config_manager, self._entry.family
        try:
            fresh, _ = await asyncio.to_thread(links.read_entry, manager, family)
            gone = fresh is None and await asyncio.to_thread(links.is_gone, manager, family)
        except Exception as exc:  # noqa: BLE001 - what is shown stays
            logger.warning("connector details: %s", type(exc).__name__)
            return
        if not self.is_attached:
            return
        if fresh is not None:
            self._entry = links.shown_entry(self.app, fresh)
            self._show_installed()
        elif gone and not self._done:
            self._done = True
            self.app.notify(
                tr("This connector is not installed any more."), severity="warning",
                markup=False,
            )
            self.dismiss_when_shown(None)  # never a screen lying over this one

    def _show_installed(self) -> None:
        for block in self.query("#connectors_details_state").results(Static):
            block.update(_about.lines(self._installed_rows()))
        for block in self.query("#connectors_details_stopped").results(Static):
            block.update(_about.lines(self._stopped_rows()))

    def refresh_after_demo_toggle(self) -> None:
        """Account labels are shown as demo mode has them."""
        self.run_worker(
            self._reread(), group="connector_details", exclusive=True, exit_on_error=False,
        )

    def action_back(self) -> None:
        self._answer(None)
