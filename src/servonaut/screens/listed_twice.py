"""Servers listed twice: a hand-added entry and the same server from a connector.

Per pair the hand-added entry can be hidden (and shown again), or both can stay.
Hiding only changes what the list shows.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional, Set

from rich.cells import cell_len
from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.message import Message
from textual.widgets import DataTable, Footer, Static

from servonaut.connectors.hand_added import Pair
from servonaut.i18n import tr
from servonaut.providers.descriptors import title_for
from servonaut.screens._binding_guard import check_action_passthrough
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.screens._demo_resolve import display_text, real_instance_id
from servonaut.screens._fleet_notes import listed_pairs, pair_key, sync_listed_twice
from servonaut.utils.instance_resolver import display_name
from servonaut.utils.markup import literal
from servonaut.widgets.action_button import ActionButton, ActionRow
from servonaut.widgets.redrawn_table import RedrawnTable
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen

logger = logging.getLogger(__name__)

# The columns a narrow table gives up, first to go first. Never the two names.
_GIVE_WAY = ("address", "differs")
_NONE = "—"


class _Body(Vertical):
    """The content column, which says when its width is known or changes.

    The screen's own resize comes before this column is laid out.
    """

    class Resized(Message):
        pass

    def on_resize(self) -> None:
        self.post_message(self.Resized())


class ListedTwiceScreen(ButtonKeysMixin, WorkspaceScreen):
    """The pairs of one visit, and what to do about each."""

    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 70
    CONTENT_NARROW_WIDTH = 110
    AUTO_FOCUS = "#listed_twice_table"

    DEFAULT_CSS = """
    ListedTwiceScreen #listed_twice { padding: 0 2 1 2; }
    ListedTwiceScreen.-content-narrow #listed_twice { padding: 0 1 1 1; }
    ListedTwiceScreen #listed_twice_table { height: auto; max-height: 1fr; }
    ListedTwiceScreen #listed_twice_detail { height: auto; margin: 1 0 0 0; }
    ListedTwiceScreen #listed_twice_actions { height: auto; margin: 1 0 0 0; }
    ListedTwiceScreen #listed_twice_actions ActionButton { margin: 0 2 0 0; }
    """

    BINDINGS = [
        Binding("escape", "back", tr("Close")),
        Binding("h", "press_button('listed_twice_hide')", tr("Hide")),
        Binding("h", "press_button('listed_twice_show')", tr("Show again")),
        Binding("k", "press_button('listed_twice_keep')", tr("Keep both")),
    ]

    def __init__(self) -> None:
        super().__init__()
        self._pairs: List[Pair] = []
        self._hidden: Set[str] = set()
        self._decided = False
        self._dropped: List[str] = []

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls(tr("Servers listed twice"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            with _Body(id="listed_twice", classes="workspace-content"):
                yield Static(tr("Servers listed twice"), classes="screen-title")
                yield Static(
                    literal(tr(
                        "These servers are in your list twice: once added by hand, once from a "
                        "connector. Hiding only changes what the list shows. Notes, keys and "
                        "settings of the hand-added entry stay where they are, and you can show "
                        "it again at any time."
                    )),
                    id="listed_twice_about", classes="screen-description",
                )
                yield RedrawnTable(id="listed_twice_table", cursor_type="row")
                yield Static("", id="listed_twice_detail")
                with ActionRow(id="listed_twice_actions"):
                    yield ActionButton(
                        tr("Hide the hand-added entry"), "h", role="primary",
                        id="listed_twice_hide",
                    )
                    yield ActionButton(
                        tr("Show again"), "h", role="primary", id="listed_twice_show",
                    )
                    yield ActionButton(tr("Keep both"), "k", id="listed_twice_keep")
                    yield ActionButton(tr("Close"), "esc", id="listed_twice_close")
        yield Footer()

    async def on_mount(self) -> None:
        await super().on_mount()
        if self.is_being_dismantled():
            return
        self._pairs = listed_pairs(self.app)
        self._draw()

    @on(_Body.Resized)
    def _room_changed(self) -> None:
        self._draw()

    def check_action(self, action: str, parameters: tuple) -> Optional[bool]:
        if not check_action_passthrough(self, action):
            return False
        return super().check_action(action, parameters)

    # -- what is shown ------------------------------------------------------------

    def _shown_rows(self) -> Dict[str, dict]:
        """The app's rows (stand-ins in demo mode) by their real ids."""
        return {
            str(real_instance_id(self.app, row.get("id"))): row for row in self.app.instances
        }

    def _cells(self, pair: Pair, rows: Dict[str, dict]) -> Dict[str, str]:
        """One pair as it may be shown: in demo mode the stand-in rows speak."""
        demo = getattr(self.app, "demo_mode", False)
        custom = rows.get(f"custom-{pair.name}", {})
        twin = rows.get(pair.server_id, {})

        def shown(value: str) -> str:
            return display_text(self.app, value) if demo else value

        own_name = str(custom.get("name") or shown(pair.name))
        other = display_name(twin) if twin else shown(pair.row_name)
        differs = []
        if "name" in pair.differences:
            differs.append(tr("name"))
        if "username" in pair.differences:
            differs.append(tr("user") if demo else tr(
                "user: {yours} / {theirs}", yours=pair.username, theirs=pair.row_username,
            ))
        if pair_key(pair) in self._hidden:
            own_name = tr("{name} (hidden)", name=own_name)
        return {
            "own": " ".join(own_name.split()),
            "address": f"{custom.get('public_ip') or shown(pair.address)} :{pair.port}",
            "twin": " ".join(f"{other} · {title_for(pair.family)}".split()),
            "differs": ", ".join(differs) or _NONE,
        }

    def _draw(self) -> None:
        if not self.is_attached or not self.query(DataTable):
            return
        table = self.query_one(DataTable)
        rows = self._shown_rows()
        cells = [self._cells(pair, rows) for pair in self._pairs]
        headings = {
            "own": tr("Added by hand"), "address": tr("Address"),
            "twin": tr("From connector"), "differs": tr("Differs"),
        }
        columns = list(headings)
        room = self.query_one("#listed_twice").content_region.width
        widths = {
            key: max([cell_len(headings[key]), *(cell_len(row[key]) for row in cells)])
            + 2 * table.cell_padding
            for key in columns
        }
        for key in _GIVE_WAY:
            if room and sum(widths[column] for column in columns) > room:
                columns.remove(key)
        cursor = max(0, table.cursor_row)
        table.clear(columns=True)
        table.add_columns(*(headings[key] for key in columns))
        for row in cells:
            table.add_row(*(Text(row[key]) for key in columns))
        if cells:
            table.move_cursor(row=min(cursor, len(cells) - 1))
        self._dropped = [key for key in headings if key not in columns]
        self._follow_cursor()

    def _current(self) -> Optional[Pair]:
        row = self.query_one(DataTable).cursor_row
        return self._pairs[row] if 0 <= row < len(self._pairs) else None

    def _follow_cursor(self) -> None:
        """The buttons and the details of the selected pair."""
        pair = self._current()
        hidden = pair is not None and pair_key(pair) in self._hidden
        self.query_one("#listed_twice_hide", ActionButton).display = not hidden
        self.query_one("#listed_twice_show", ActionButton).display = hidden
        self.query_one("#listed_twice_hide", ActionButton).disabled = pair is None
        self.query_one("#listed_twice_keep", ActionButton).disabled = pair is None
        detail = self.query_one("#listed_twice_detail", Static)
        lines = []
        if pair is None:
            lines.append(tr("Nothing left to review."))
        elif self._dropped:
            cells = self._cells(pair, self._shown_rows())
            if "address" in self._dropped:
                lines.append(tr("Address: {address}", address=cells["address"]))
            if "differs" in self._dropped:
                lines.append(tr("Differs: {what}", what=cells["differs"]))
        detail.display = bool(lines)
        detail.update(literal("\n".join(lines)))
        self.refresh_bindings()

    @on(DataTable.RowHighlighted)
    def _row_highlighted(self) -> None:
        self._follow_cursor()

    def refresh_after_demo_toggle(self) -> None:
        self._draw()

    # -- what can be done ---------------------------------------------------------

    def _save(self, action: Any, *arguments: Any) -> bool:
        try:
            action(*arguments)
        except Exception as exc:  # noqa: BLE001 - whatever stops a save, nothing changed
            logger.warning("The choice could not be saved: %s", type(exc).__name__)
            self.app.notify(
                tr("Couldn't save your choice. Nothing was changed."),
                severity="error", markup=False,
            )
            return False
        self._decided = True
        sync_listed_twice(self.app)
        return True

    def on_button_pressed(self, event: ActionButton.Pressed) -> None:
        button = event.button.id
        if button == "listed_twice_close":
            self.action_back()
            return
        pair = self._current()
        if pair is None:
            return
        name = self._cells(pair, self._shown_rows())["own"]
        service = self.app.custom_server_service
        if button == "listed_twice_hide" and self._save(service.hide, pair):
            # One entry is hidden for one server: the same name's other rows follow it.
            self._hidden.add(pair_key(pair))
            self.app.notify(
                tr("Hidden: {name} (added by hand).", name=name), markup=False,
            )
        elif button == "listed_twice_show" and self._save(service.show_again, pair.name):
            self._hidden -= {pair_key(item) for item in self._pairs if item.name == pair.name}
            self.app.notify(
                tr("{name} is in the list again.", name=self._cells(pair, self._shown_rows())["own"]),
                markup=False,
            )
        elif button == "listed_twice_keep" and self._save(service.keep_both, pair):
            self._hidden.discard(pair_key(pair))
            self._pairs.remove(pair)
            self.app.notify(tr("Both stay in your list."), markup=False)
        self._draw()

    def action_back(self) -> None:
        if not self._decided:
            waved: Set[str] = getattr(self.app, "listed_twice_waved", set())
            waved.update(pair_key(pair) for pair in self._pairs)
            sync_listed_twice(self.app)
        self.app.pop_screen()
