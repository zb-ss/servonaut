"""The Connectors page: search, the list with the details beside it.

The page shows the stored list at once, then fetches a new one. Everything it
asks or changes goes through :class:`ConnectorMarket`, as the commands do, on
worker threads. While this release trusts no key it says that the marketplace
is not open, and asks for nothing.
"""

from __future__ import annotations

import asyncio
import logging
from functools import partial
from typing import Callable, List, Optional

from rich.table import Table
from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.content import Content
from textual.widgets import Button, Footer, Input, OptionList, Static
from textual.widgets.option_list import Option
from textual.worker import Worker

import servonaut
from servonaut.connectors import trust_root
from servonaut.connectors.limits import market_limits_from
from servonaut.connectors.market import catalog
from servonaut.connectors.market.service import (
    ConnectorMarket,
    ListProblem,
    MarketError,
    Offer,
    Removal,
)
from servonaut.connectors.store import default_root
from servonaut.i18n import tr, trn
from servonaut.screens._binding_guard import check_action_passthrough
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.screens._provider_accounts import shown_label
from servonaut.screens.confirm_action import ConfirmActionScreen
from servonaut.screens.connectors import _about, _text as text, links
from servonaut.screens.connectors.ask import ConnectorAskScreen
from servonaut.screens.connectors.details import ConnectorDetailsScreen
from servonaut.screens.connectors.progress import ConnectorProgressScreen
from servonaut.utils.markup import escape_markup, literal
from servonaut.utils.theme_text import themed_text
from servonaut.widgets.action_button import ActionButton, ActionRow
from servonaut.widgets.busy_indicator import BusyIndicator
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.sidebar import Sidebar
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen

logger = logging.getLogger(__name__)

_ALL, _INSTALLED, _UPDATES, _ATTENTION = "all", "installed", "updates", "attention"
_FILTERS = (_ALL, _INSTALLED, _UPDATES, _ATTENTION)


def _filter_words(name: str, count: int) -> str:
    words = {
        _ALL: lambda: trn("All {count}", "All {count}", count=count),
        _INSTALLED: lambda: trn("Installed {count}", "Installed {count}", count=count),
        _UPDATES: lambda: trn("Updates {count}", "Updates {count}", count=count),
        _ATTENTION: lambda: trn("Needs attention {count}", "Needs attention {count}", count=count),
    }
    return words[name]()


def _label(entry: catalog.Entry) -> str:
    """The word for the label, "" where a block stands beside it."""
    if entry.against == catalog.AGAINST_BLOCKED:
        return ""
    return text.label(entry.label)


class ConnectorsScreen(ButtonKeysMixin, WorkspaceScreen):
    """Find, install, update and remove connectors."""

    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 70
    CONTENT_NARROW_WIDTH = 110
    AUTO_FOCUS = "#connectors_list"

    BINDINGS = [
        Binding("escape", "back", tr("Back")),
        Binding("enter", "press_button('connectors_show_details')", tr("Details")),
        Binding("slash", "focus_search", tr("Search")),
        Binding("i", "press_button('connectors_install')", tr("Install")),
        Binding("u", "press_button('connectors_update')", tr("Update")),
        Binding("d", "press_button('connectors_remove')", tr("Remove")),
        Binding("r", "press_button('connectors_try_again')", tr("Try again")),
        Binding("r", "press_button('connectors_refresh')", tr("Refresh list")),
    ]

    def __init__(self, selected: str = "", then: str = "") -> None:
        """Args:
            selected: The id of the connector to start on.
            then: ``install``, ``update`` or ``remove``: what was asked for it
                on another screen. It is asked about once the list is read.
        """
        super().__init__()
        self._overview = catalog.Overview()
        self._loaded = False
        self._filter = _ALL
        self._selected = selected
        # Kept apart: the selection moves on when its entry leaves the list.
        self._asked = selected
        self._then = then
        self._problem: Optional[ListProblem] = None
        self._failure = ""
        self._removing = False
        # What is being done, for the busy line: several things can be at once.
        self._removing_name = ""
        self._reading = ""
        self._offering = False
        # The worker that fetches a new list, and whether to read once more as it ends.
        self._fetch: Optional[Worker] = None
        self._read_again = False

    def navigation_hold_reason(self) -> Optional[str]:
        if not self._removing:
            return None
        return tr("A connector is being removed. Wait until it has ended.")

    # -- building ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls(tr("Connectors"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            with Vertical(id="connectors", classes="workspace-content"):
                if not trust_root.RECOVERY_KEYS:
                    yield Static(text.not_open(), id="connectors_closed", markup=False)
                else:
                    yield from self._compose_page()
        yield Footer()

    def _compose_page(self) -> ComposeResult:
        with Horizontal(id="connectors_top"):
            yield Input(placeholder=tr("Search connectors…"), id="connectors_search")
            yield ActionButton(tr("Refresh list"), "r", compact=True, id="connectors_refresh")
        with Horizontal(id="connectors_filters"):
            for name in _FILTERS:
                yield Button(
                    _filter_words(name, 0), id=f"connectors_filter_{name}",
                    classes="connector-filter", compact=True,
                )
        with Horizontal(id="connectors_notice"):
            yield Static(id="connectors_notice_text", markup=False)
            yield ActionButton(tr("Try again"), "r", compact=True, id="connectors_try_again")
        yield BusyIndicator(id="connectors_busy")
        with Horizontal(id="connectors_columns"):
            with Vertical(id="connectors_main"):
                yield OptionList(id="connectors_list")
                yield Static(id="connectors_line", markup=False)
            with Vertical(id="connectors_pane"):
                with VerticalScroll(id="connectors_pane_scroll", can_focus=False):
                    yield Static(id="connectors_about", markup=False)
                yield ActionRow(
                    ActionButton(
                        tr("Update"), "u", role="primary", compact=True, id="connectors_update",
                    ),
                    ActionButton(
                        tr("Install"), "i", role="primary", compact=True,
                        id="connectors_install",
                    ),
                    ActionButton(
                        tr("Details"), "enter", compact=True, id="connectors_show_details",
                    ),
                    ActionButton(
                        tr("Remove"), "d", role="error", compact=True, id="connectors_remove",
                    ),
                    id="connectors_actions",
                )
                yield Static(text.runs_short(), id="connectors_runs_short", markup=False)

    async def on_mount(self) -> None:
        if not trust_root.RECOVERY_KEYS:
            return
        self.query_one("#connectors_notice").display = False
        self.query_one("#connectors_pane").display = False
        self.app.theme_changed_signal.subscribe(self, lambda _theme: self._show())
        self._load(refresh=True)

    def on_screen_resume(self) -> None:
        super().on_screen_resume()
        if self._loaded:
            self._load(refresh=False)

    # -- reading ---------------------------------------------------------------------

    def _market(self) -> ConnectorMarket:
        return ConnectorMarket(self.app.config_manager)

    def _market_limits(self):
        return market_limits_from(self.app.config_manager.get())

    def _load(self, *, refresh: bool) -> None:
        if not refresh and self._fetch is not None and not self._fetch.is_finished:
            # A new read would cancel the fetch, and its list would never be shown.
            self._read_again = True
            self.run_worker(
                self._read_once(self._market()), group="connector_reread", exclusive=True,
                exit_on_error=False,
            )
            return
        worker = self.run_worker(
            self._read(refresh), group="connector_market", exclusive=True, exit_on_error=False,
        )
        self._fetch = worker if refresh else None

    def _show_busy(self) -> None:
        """Say what is being done. The first to finish doesn't end the line."""
        busy = self.query_one("#connectors_busy", BusyIndicator)
        if self._removing:
            busy.start(tr("Removing {name}…", name=self._removing_name))
        elif self._offering:
            busy.start(tr("Looking at what would be installed…"))
        elif self._reading:
            busy.start(self._reading)
        else:
            busy.stop()

    async def _read(self, refresh: bool) -> None:
        self._reading = tr("Reading the list of connectors…")
        self._show_busy()
        try:
            market = self._market()
            await self._read_once(market)
            if refresh and self._market_limits().market_enabled:
                self._reading = tr("Fetching the list of connectors…")
                self._show_busy()
                self._problem = await asyncio.to_thread(market.refresh)
                await self._read_once(market)
                while self._read_again:  # something changed during the fetch
                    self._read_again = False
                    await self._read_once(market)
        except Exception:  # noqa: BLE001 — the page has to say something
            logger.exception("The connector list could not be shown")
            self._failure = tr(
                "The connectors could not be read. The details are in the log: {log}",
                log="~/.servonaut/logs/servonaut.log",
            )
        finally:
            self._reading = ""
            self._show_busy()
        self._loaded = True
        self._show()
        self._do_what_was_asked()

    def _do_what_was_asked(self) -> None:
        wanted, self._then = self._then, ""
        if wanted and self.app.screen is self and not self._failure:
            self._chosen(self._asked, wanted)

    async def _read_once(self, market: ConnectorMarket) -> None:
        try:
            self._overview = await asyncio.to_thread(market.overview)
            self._failure = ""
        except MarketError as exc:
            logger.warning("connector page: %s %r", exc.code, exc.detail)
            self._failure = text.error(exc, "", folder=str(default_root()))
        self._loaded = True
        self._show()
        follow = getattr(self.app, "follow_connectors", None)
        if callable(follow):  # installed, removed or blocked: the whole app follows
            await follow()
        for sidebar in self.query(Sidebar):
            sidebar.refresh_connector_count()

    # -- showing -----------------------------------------------------------------------

    def _can_change(self) -> bool:
        """Whether something may be installed or updated from what is shown."""
        overview = self._overview
        return overview.has_list and not overview.out_of_date

    def _matching(self, name: str) -> List[catalog.Entry]:
        overview = self._overview
        if name == _INSTALLED:
            return list(overview.installed())
        if name == _UPDATES:
            return list(overview.updates())
        if name == _ATTENTION:
            return list(overview.attention())
        return list(overview.entries)

    def _shown(self) -> List[catalog.Entry]:
        words = self.query_one("#connectors_search", Input).value.strip()
        return [item for item in self._matching(self._filter) if item.mentions(words)]

    def _show(self) -> None:
        if not self.is_attached or not self.query("#connectors_list"):
            return
        for name in _FILTERS:
            chip = self.query_one(f"#connectors_filter_{name}", Button)
            chip.label = _filter_words(name, len(self._matching(name)))
            chip.set_class(name == self._filter, "-chosen")
        self._show_notice()
        self._show_list()
        self._show_pane()

    def _show_notice(self) -> None:
        overview, problem = self._overview, self._problem
        rows: list = []
        if self._failure:
            rows.append(literal(self._failure, "bold $text-error"))
        elif not self._market_limits().market_enabled:
            rows.append(literal(text.switched_off(), "bold $text-warning"))
        elif problem is not None:
            happened, stays = text.list_problem(problem)
            rows.append(literal(happened, "bold $text-warning"))
            if overview.out_of_date:
                # A list that ran out doesn't "stay in use" for installing.
                rows += [literal(text.run_out(overview.expires_at)), literal(text.updates_off())]
            else:
                rows.append(literal(stays))
        elif overview.out_of_date:
            rows += [
                literal(text.run_out(overview.expires_at), "bold $text-warning"),
                literal(text.updates_off()),
            ]
        self.query_one("#connectors_notice").display = bool(rows)
        # "Try again" does the same: one button for one key.
        self.query_one("#connectors_refresh").display = not rows
        # Under a notice, a narrow screen's list keeps one row and gives up the rest.
        self.query_one("#connectors_columns").set_class(bool(rows), "-short")
        self.query_one("#connectors_notice_text", Static).update(Content(" ").join(rows))

    def _empty_words(self) -> str:
        if not self._loaded:
            return ""
        words = self.query_one("#connectors_search", Input).value.strip()
        if words:
            return tr("No connector matches “{words}”.", words=text.clean(words))
        if self._filter == _INSTALLED:
            return tr("No connector is installed.")
        if self._filter == _UPDATES:
            return tr("No update is waiting.")
        if self._filter == _ATTENTION:
            return tr("Nothing needs attention.")
        if self._overview.has_list:
            return tr("The list has no connectors.")
        return tr(
            "No list of connectors is on this computer yet. Refresh the list when you're "
            "online."
        )

    def _show_list(self) -> None:
        entries = self._shown()
        listing = self.query_one("#connectors_list", OptionList)
        ids = [item.id for item in entries]
        if self._selected not in ids:
            self._selected = ids[0] if ids else ""
        listing.clear_options()
        listing.add_options(Option(self._row(item), id=item.id) for item in entries)
        if ids:
            listing.highlighted = ids.index(self._selected)
        line = self.query_one("#connectors_line", Static)
        overview = self._overview
        if not entries:
            said = self._empty_words()
        elif overview.has_list:
            said = text.summary_line(overview.listed, overview.issued_at, overview.accepted_at)
        else:
            said = ""
        line.update(literal(said))

    def _row(self, entry: catalog.Entry) -> Table:
        app = self.app
        table = Table.grid(padding=(0, 2), expand=True)
        table.add_column(ratio=1, no_wrap=True, overflow="ellipsis")
        table.add_column(width=17, no_wrap=True, overflow="ellipsis")
        table.add_column(width=25, no_wrap=True, overflow="ellipsis")
        name = Text.assemble(
            themed_text(app, text.clean(entry.title), "bold"), " ",
            themed_text(app, text.clean(entry.version)),
        )
        marks = [
            themed_text(app, words, style)
            for words, style in text.marks(entry, self._overview.out_of_date)
        ]
        marks += [Text("")] * (2 - len(marks))
        table.add_row(name, themed_text(app, _label(entry) or "—"), marks[0])
        table.add_row(themed_text(app, text.clean(entry.summary), "dim"), Text(""), marks[1])
        return table

    def _entry(self) -> Optional[catalog.Entry]:
        return next(
            (item for item in self._overview.entries if item.id == self._selected), None,
        )

    def _show_pane(self) -> None:
        entry = self._entry() if self._selected else None
        pane = self.query_one("#connectors_pane")
        pane.display = entry is not None
        if entry is None:
            self.refresh_bindings()
            return
        self.query_one("#connectors_about", Static).update(
            _about.lines(self._pane_rows(links.shown_entry(self.app, entry)))
        )
        can = self._can_change() and not self._removing
        shown = {
            "connectors_update": bool(entry.newer) and can,
            "connectors_install": not entry.installed and not entry.against and can,
            "connectors_show_details": not entry.unreadable,
            "connectors_remove": entry.installed and not self._removing,
        }
        for button_id, visible in shown.items():
            self.query_one(f"#{button_id}", Button).display = visible
        self.query_one("#connectors_runs_short").display = not entry.needs_attention
        self.query_one("#connectors_pane_scroll", VerticalScroll).scroll_home(animate=False)
        self.refresh_bindings()

    def _pane_rows(self, entry: catalog.Entry) -> list:
        rows: list = [Content.assemble(
            literal(f"{text.clean(entry.title)} {text.clean(entry.version)}", "bold $text-accent"),
            " ", literal(text.clean(entry.id), "$text-muted"),
        )]
        headline, explanation, todo = text.stopped(entry)
        out_of_date = self._overview.out_of_date
        marks = [literal(words, style) for words, style in text.marks(entry, out_of_date)]
        if entry.needs_attention:
            rows.append(literal(headline, "bold $text-error"))
            rows += explanation
            if todo:
                rows.append(_about.heading(tr("What to do")))
                rows += [f"{number}. {step}" for number, step in enumerate(todo, 1)]
            return rows
        connector = entry.connector
        if connector is not None:
            rows.append(" · ".join(filter(None, (
                _label(entry), text.clean(connector.publisher.name),
                text.clean(connector.license),
            ))))
        rows.append(text.clean(entry.summary))
        if entry.installed:
            rows.append(Content.assemble(
                marks[0], " · ", literal(text.accounts_line(entry.accounts)),
            ))
            rows += marks[1:]
        else:
            rows += marks
        if entry.newer and entry.differs:
            rows.append(tr("This version differs from the one you have in what it may do."))
        if headline:
            rows.append(literal(headline, "bold $text-warning"))
        rows += explanation
        if out_of_date and (entry.newer or not entry.installed):
            rows.append(tr("Installing and updating are off until a current list arrives."))
        return rows

    def refresh_after_demo_toggle(self) -> None:
        if self.query("#connectors_list"):
            self._show()

    # -- events ------------------------------------------------------------------------

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "connectors_search":
            self._show_list()
            self._show_pane()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id == "connectors_search":
            self.query_one("#connectors_list", OptionList).focus()

    def on_option_list_option_highlighted(self, event: OptionList.OptionHighlighted) -> None:
        if event.option_id and event.option_id != self._selected:
            self._selected = event.option_id
            self._show_pane()

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        if event.option_id:
            self._selected = event.option_id
            self._details()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        button = event.button.id or ""
        actions: dict[str, Callable[[], None]] = {
            "connectors_refresh": partial(self._load, refresh=True),
            "connectors_try_again": partial(self._load, refresh=True),
            "connectors_show_details": self._details,
            "connectors_update": self._ask,
            "connectors_install": self._ask,
            "connectors_remove": self._ask_removal,
        }
        if button.startswith("connectors_filter_"):
            event.stop()
            self._filter = button.removeprefix("connectors_filter_")
            self._show()
        elif button in actions:
            event.stop()
            actions[button]()

    def action_focus_search(self) -> None:
        if search := self.query("#connectors_search"):
            search.first(Input).focus()

    def action_back(self) -> None:
        search = self.query("#connectors_search")
        if search and search.first(Input).has_focus:
            self.query_one("#connectors_list", OptionList).focus()
            return
        if reason := self.navigation_hold_reason():
            self.app.notify(reason, severity="warning", markup=False)
            return
        self.app.pop_screen()

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        # Enter belongs to whatever has the focus, unless that is the list.
        if action == "press_button" and parameters == ("connectors_show_details",):
            if not isinstance(self.focused, OptionList):
                return False
            return check_action_passthrough(self, action, parameters)
        return super().check_action(action, parameters)

    # -- asking and changing -------------------------------------------------------

    def _details(self) -> None:
        entry = self._entry()
        if entry is None or entry.unreadable:
            return
        self.app.push_screen(
            ConnectorDetailsScreen(
                links.shown_entry(self.app, entry), can_change=self._can_change(),
            ),
            partial(self._chosen, entry.id),
        )

    def _chosen(self, connector_id: str, wanted: Optional[str]) -> None:
        """Ask what was chosen on another screen, of that connector only."""
        if wanted not in ("install", "update", "remove"):
            return
        entry = next(
            (item for item in self._overview.entries if item.id == connector_id), None,
        )
        if entry is None:
            self._warn(tr("This connector is not in the list any more."))
        elif wanted == "remove" and not entry.installed:
            self._warn(tr("This connector is not installed any more."))
        elif wanted != "remove" and not self._can_change():
            self._warn(tr("Installing and updating are off until a current list arrives."))
        else:
            self._selected = entry.id
            self._ask_removal() if wanted == "remove" else self._ask()

    def _warn(self, message: str) -> None:
        self.app.notify(message, severity="warning", timeout=10, markup=False)

    def _ask(self) -> None:
        entry = self._entry()
        if entry is not None and not self._removing:
            # Its own group: looking something up must not cancel a fetch.
            self.run_worker(
                self._offer(entry), group="connector_offer", exclusive=True,
                exit_on_error=False,
            )

    async def _offer(self, entry: catalog.Entry) -> None:
        self._offering = True
        self._show_busy()
        market = self._market()
        try:
            offer: Offer = await asyncio.to_thread(market.offer, entry.id)
            python = await asyncio.to_thread(market.tools_to_download)
        except MarketError as exc:
            self._say(exc, entry)
            return
        except Exception as exc:  # noqa: BLE001 - the page has to say something
            logger.warning("connector page: the offer failed: %s", type(exc).__name__)
            self._warn(tr("That didn't work. Nothing was changed."))
            return
        finally:
            self._offering = False
            self._show_busy()
        if self.app.screen is not self:
            return  # the user went elsewhere meanwhile
        package_index = self._market_limits().package_index_url
        self.app.push_screen(
            ConnectorAskScreen(offer, package_index=package_index, python=python),
            partial(self._answered, market, offer, package_index, python),
        )

    def _answered(
        self, market: ConnectorMarket, offer: Offer, package_index: str, python: str,
        agreed: Optional[bool],
    ) -> None:
        if agreed:
            family = offer.plan.connector.family
            self.app.push_screen(
                ConnectorProgressScreen(
                    market, offer, package_index=package_index, python=python,
                ),
                partial(self._progress_closed, family),
            )

    def _progress_closed(self, family: str, wanted: Optional[str]) -> None:
        if wanted == "add_account":
            links.open_settings(self.app, family, add_account=True)

    def _say(self, exc: MarketError, entry: catalog.Entry) -> None:
        logger.warning("connector page: %s %r", exc.code, exc.detail)
        name = text.clean(entry.title)
        if exc.version:
            name = f"{name} {text.clean(exc.version)}"
        self.app.notify(
            text.error(exc, name, app=servonaut.__version__, folder=str(default_root())),
            severity="error", timeout=15, markup=False,
        )

    def _ask_removal(self) -> None:
        entry = self._entry()
        if entry is None or not entry.installed or self._removing:
            return
        try:
            gone = links.is_gone(self.app.config_manager, entry.family)
            seen = None if gone else self._market().removal(entry.family)
        except MarketError as exc:
            self._say(exc, entry)
            return
        except Exception as exc:  # noqa: BLE001 - the page has to say something
            logger.warning("connector page: the removal failed: %s", type(exc).__name__)
            self._warn(tr("That didn't work. Nothing was changed."))
            return
        if seen is None:  # removed meanwhile, in a terminal or another window
            self._warn(tr("This connector is not installed any more."))
            self._load(refresh=False)
            return
        record = seen.record
        if record is not None and (record.id, record.version) != (entry.id, entry.version):
            # The page is behind: asking now would name what is no longer there.
            self._warn(tr("This connector changed meanwhile. Look at it again."))
            self._load(refresh=False)
            return
        family = text.clean(entry.family)
        command = f"servonaut connector remove {family} --keep-settings"  # not-ui: a command
        accounts = [shown_label(self.app, label) for _uid, label in seen.accounts]
        removed = (
            tr(
                "Remove its accounts ({labels}) with their saved passwords and tokens, "
                "their cached servers and their private folders",
                labels=", ".join(text.clean(item) for item in accounts),
            )
            if accounts
            else tr("Remove its accounts, their cached servers and their private folders")
        )
        consequences = [tr("Remove the connector"), escape_markup(removed)]
        hidden = self.app.config_manager.get().connectors.hidden_custom_servers
        if any(item.family == entry.family for item in hidden):
            consequences.append(tr("Show your hidden hand-added servers in the list again"))
        self.app.push_screen(
            ConfirmActionScreen(
                # Read as markup there, and the name comes from the list.
                title=escape_markup(tr(
                    "Remove {title} {version}?", title=text.clean(entry.title),
                    version=text.clean(entry.version),
                )),
                description=literal(
                    tr("To keep the accounts' settings, use: {command}", command=command)
                ),
                consequences=consequences,
                confirm_text=entry.family,
                action_label=tr("Remove"),
            ),
            partial(self._removal_answered, entry, seen),
        )

    def _removal_answered(
        self, entry: catalog.Entry, seen: Removal, agreed: Optional[bool],
    ) -> None:
        if agreed and not self._removing:
            # Leaving now would end the worker, and the result would be lost.
            self._removing = True
            self._show_pane()
            self.run_worker(
                self._remove(entry, seen), group="connector_install", exclusive=True,
                exit_on_error=False,
            )

    async def _remove(self, entry: catalog.Entry, seen: Removal) -> None:
        name = self._removing_name = text.clean(entry.title)
        self._show_busy()
        try:
            await asyncio.to_thread(
                partial(self._market().remove, entry.family, expected=seen)
            )
        except MarketError as exc:
            self._say(exc, entry)
        except Exception as exc:  # noqa: BLE001 - the page has to say something
            logger.warning("connector page: the removal failed: %s", type(exc).__name__)
            self._warn(tr(
                "It isn't clear whether {name} was changed. Refresh the list.", name=name,
            ))
        else:
            self.app.notify(tr("Removed {name}.", name=name), markup=False)
        finally:
            self._removing = False
            self._show_busy()
        self._load(refresh=False)
