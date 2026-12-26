"""Everything about one connector, on a page of its own.

It changes nothing: the button pressed is handed back to the Connectors page,
which asks and does the work the same way for both.
"""

from __future__ import annotations

from typing import List, Optional

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.content import Content
from textual.widgets import Button, Footer, Static

from servonaut.connectors.market import catalog
from servonaut.i18n import tr
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.screens.connectors import _about, _text as text
from servonaut.utils.markup import literal
from servonaut.widgets.action_button import ActionButton, ActionRow
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen


class ConnectorDetailsScreen(ButtonKeysMixin, WorkspaceScreen):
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
    ]

    def __init__(self, entry: catalog.Entry, *, can_change: bool) -> None:
        """Args:
            can_change: Whether something may be installed or updated now.
        """
        super().__init__()
        self._entry = entry
        self._can_change = can_change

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
        headline, explanation, todo = text.stopped(entry)
        found: List[Static] = []
        if entry.installed:
            marks = [literal(words, style) for words, style in text.marks(entry, not self._can_change)]
            accounts = literal(text.accounts_line(entry.accounts))
            if headline:  # the headline below says what the mark would
                rows = [accounts, *marks[1:]]
            else:
                rows = [Content.assemble(*marks[:1], literal(" · "), accounts), *marks[1:]]
            if entry.newer and entry.differs:
                rows.append(tr("This version differs from the one you have in what it may do."))
            found.append(_about.block(_about.lines(rows), classes="connector-state"))
        if headline or explanation:
            rows = [literal(headline, "bold $text-error")] if headline else []
            rows += explanation
            if todo:
                rows.append(_about.heading(tr("What to do")))
                rows += [f"{number}. {step}" for number, step in enumerate(todo, 1)]
            found.append(_about.block(_about.lines(rows)))
        return found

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
            self.dismiss(wanted)

    def action_back(self) -> None:
        self.dismiss(None)
