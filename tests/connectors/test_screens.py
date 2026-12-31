"""The Connectors page and its questions, against a signed list made here."""

from __future__ import annotations

import threading
import time
from dataclasses import replace
from types import MappingProxyType

import pytest
from textual.widgets import Button, Input, OptionList

from servonaut.config.manager import ConfigManager
from servonaut.config.schema import HiddenCustomServer
from servonaut.connectors import trust_root
from servonaut.connectors.market.service import (
    CODES,
    ConnectorMarket,
    ListProblem,
    MarketError,
)
from servonaut.screens.confirm_action import ConfirmActionScreen
from servonaut.screens.connectors import ConnectorsScreen, page
from servonaut.screens.connectors import _text as sentences
from servonaut.screens.connectors.ask import ConnectorAskScreen
from servonaut.screens.connectors.details import ConnectorDetailsScreen
from servonaut.screens.connectors.progress import ConnectorProgressScreen
from servonaut.widgets.busy_indicator import BusyIndicator
from tests._async_bounds import wait_until
from tests.test_sidebar_presentation import _SidebarHost

from .market.test_service import (  # noqa: F401 - the autouse ones are fixtures
    _FAMILY,
    _ID,
    _NOW,
    _clean,
    _publish,
    _record,
    _save_account,
    _trust,
    world,
)

SIZES = [(160, 50), (100, 30)]


class _Host(_SidebarHost):
    def __init__(self) -> None:
        super().__init__(all_providers=False)
        self.config_manager = ConfigManager()

    def on_mount(self, event) -> None:
        event.prevent_default()
        self.push_screen(ConnectorsScreen())


@pytest.fixture(autouse=True)
def _open(monkeypatch, world):
    monkeypatch.setattr(trust_root, "RECOVERY_KEYS", MappingProxyType({"test": b"0" * 32}))
    monkeypatch.setattr(page, "ConnectorMarket", lambda _manager: world.market)
    monkeypatch.setattr(ConnectorMarket, "refresh", lambda _self: None)


def _text(app) -> str:
    """What is painted, row by row."""
    return "\n".join(
        "".join(segment.text for segment in strip)
        for strip in app.screen._compositor.render_strips()
    )


def _words(app) -> str:
    """The text painted beside the navigation, with the wrapping taken out."""
    found = app.screen.query(".workspace-content")
    left = found.first().region.x if found else 0
    return " ".join(" ".join(row[left:] for row in _text(app).split("\n")).split())


async def _ready(app, pilot) -> ConnectorsScreen:
    await wait_until(lambda: isinstance(app.screen, ConnectorsScreen) and app.screen._loaded)
    await pilot.pause()
    return app.screen


def _visible(screen, button_id: str) -> bool:
    button = screen.query_one(f"#{button_id}", Button)
    return button.display and button.region.width > 0


def _inside(app, widget) -> bool:
    return app.screen.region.contains_region(widget.region) and widget.region.height > 0


async def _on(app, kind) -> None:
    await wait_until(lambda: isinstance(app.screen, kind) and app.screen.is_mounted)


@pytest.mark.asyncio
@pytest.mark.parametrize("size", SIZES)
async def test_the_list_offers_an_install_and_asks_before_it(world, size):
    _publish("1.0.0")
    app = _Host()
    async with app.run_test(size=size) as pilot:
        screen = await _ready(app, pilot)
        assert "Made Cloud 1.0.0" in _text(app) and "○ not installed" in _text(app)
        assert _visible(screen, "connectors_install")
        assert not _visible(screen, "connectors_remove")
        assert _inside(app, screen.query_one("#connectors_install"))

        await pilot.press("i")
        await _on(app, ConnectorAskScreen)
        await pilot.pause()
        ask = app.screen
        assert app.focused.id == "connectors_ask_cancel"
        said = _words(app)
        assert "It runs as you." in said
        for name in ("connectors_ask_cancel", "connectors_ask_yes", "connectors_runs"):
            assert _inside(app, ask.query_one(f"#{name}")), name
        body = ask.query_one("#connectors_ask_scroll")
        await pilot.press("pagedown", "pagedown", "pagedown", "pagedown")
        await wait_until(lambda: body.scroll_y == body.max_scroll_y)
        assert "from connectors.example.test and its packages from pypi.org" in _words(app)
        assert world.fetched == [] and _record() is None

        await pilot.press("escape")
        await _on(app, ConnectorsScreen)
        assert world.fetched == [] and _record() is None


@pytest.mark.asyncio
@pytest.mark.parametrize("size", SIZES)
async def test_install_update_block_and_remove(world, size):
    _publish("1.0.0")
    app = _Host()
    async with app.run_test(size=size) as pilot:
        screen = await _ready(app, pilot)
        await pilot.press("i")
        await _on(app, ConnectorAskScreen)
        app.screen.query_one("#connectors_ask_yes", Button).press()
        await _on(app, ConnectorProgressScreen)
        progress = app.screen
        await wait_until(lambda: not progress._at_work)
        await pilot.pause()
        assert _record().version == "1.0.0"
        assert "Installed Made Cloud 1.0.0." in _words(app)
        assert (
            "It lists no servers until it has an account. Add one now, or later in "
            "Settings under Cloud providers." in _words(app)
        )
        assert "connector account add" not in _words(app)
        # The next step is an account; Done is beside it.
        assert app.focused.id == "connectors_progress_add_account"
        assert _visible(progress, "connectors_progress_done")

        _save_account(panel="https://panel.example.test")
        world.market._manager.load()  # the app has one manager; this test two
        _publish("1.0.0", "1.1.0")
        await pilot.press("escape")
        screen = await _ready(app, pilot)
        await wait_until(lambda: "↑ update to 1.1.0" in _text(app))
        await wait_until(lambda: _visible(screen, "connectors_update"))

        await pilot.press("u")
        await _on(app, ConnectorAskScreen)
        await pilot.pause()
        said = _words(app)
        assert "Made Cloud 1.0.0 → 1.1.0" in said
        assert "This version may do exactly what the one you have may do." in said
        body = app.screen.query_one("#connectors_ask_scroll")
        body.scroll_end(animate=False)
        await wait_until(lambda: "Your account (lab)" in _words(app))
        assert app.focused.id == "connectors_ask_cancel"
        app.screen.query_one("#connectors_ask_yes", Button).press()
        await _on(app, ConnectorProgressScreen)
        progress = app.screen
        await wait_until(lambda: not progress._at_work)
        assert _record().version == "1.1.0"
        assert "Starting it once" in _text(app)
        await pilot.press("escape")
        screen = await _ready(app, pilot)

        _publish("1.0.0", "1.1.0", blocked=("1.1.0", "1.0.0"))
        await pilot.press("r")
        await wait_until(lambda: "× blocked · stopped" in _text(app))
        await pilot.pause()
        assert "Made-up reason." in _words(app)
        assert "Accounts: lab." in _words(app)
        await wait_until(lambda: _visible(screen, "connectors_remove"))
        assert not _visible(screen, "connectors_update")
        await wait_until(
            lambda: str(app.screen.query_one("#nav_connectors", Button).label) == "Connectors 1"
        )

        await pilot.press("d")
        await _on(app, ConfirmActionScreen)
        app.screen.query_one("#confirm_input", Input).value = _FAMILY
        await wait_until(lambda: not app.screen.query_one("#btn_confirm", Button).disabled)
        app.screen.query_one("#btn_confirm", Button).press()
        await wait_until(lambda: _record() is None)
        await _ready(app, pilot)
        await wait_until(lambda: "○ not installed" in _text(app) or "× blocked" in _text(app))


@pytest.mark.asyncio
@pytest.mark.parametrize("size", SIZES)
async def test_details_search_and_filters(world, size):
    _publish("1.0.0")
    app = _Host()
    async with app.run_test(size=size) as pilot:
        screen = await _ready(app, pilot)
        await pilot.press("enter")
        await _on(app, ConnectorDetailsScreen)
        await pilot.pause()
        assert "What it can do" in _text(app)
        assert _inside(app, app.screen.query_one("#connectors_details_install"))
        await pilot.press("escape")
        await _on(app, ConnectorsScreen)

        await pilot.press("slash", "z", "z")
        listing = screen.query_one("#connectors_list", OptionList)
        await wait_until(lambda: listing.option_count == 0)
        assert "No connector matches “zz”." in _words(app)
        screen.query_one("#connectors_search", Input).value = ""
        await wait_until(lambda: listing.option_count == 1)
        screen.query_one("#connectors_filter_installed", Button).press()
        await wait_until(lambda: listing.option_count == 0)
        assert "No connector is installed." in _words(app)


@pytest.mark.asyncio
@pytest.mark.parametrize("size", SIZES)
async def test_no_network_keeps_the_stored_list_and_says_so(world, monkeypatch, size):
    _publish("1.0.0")
    monkeypatch.setattr(ConnectorMarket, "refresh", lambda _self: ListProblem(
        "unreachable", "no connection", False, "connectors.example.test", "/x", "/x",
        "2027-01-20T09:00:00Z", "2027-02-03T09:00:00Z", True,
    ))
    app = _Host()
    async with app.run_test(size=size) as pilot:
        screen = await _ready(app, pilot)
        # The list is read once more between the failed fetch and the notice about it.
        await wait_until(lambda: "Could not reach connectors.example.test" in _words(app))
        said = _words(app)
        assert "Could not reach connectors.example.test (no connection)." in said
        assert "stays in use" in said
        assert _visible(screen, "connectors_try_again")
        assert _inside(app, screen.query_one("#connectors_list"))


@pytest.mark.asyncio
async def test_no_list_at_all(world):
    app = _Host()
    async with app.run_test(size=(100, 30)) as pilot:
        await _ready(app, pilot)
        assert "No list of connectors is on this computer yet." in _words(app)


@pytest.mark.asyncio
async def test_text_from_the_list_is_shown_as_it_is(world, monkeypatch):
    from .market import test_service

    real = test_service._connector

    def hostile(*args, **kwargs):
        kwargs.update(title="[b]Cloud[/b]", summary="[@click=app.quit]press[/]")
        return real(*args, **kwargs)

    monkeypatch.setattr(test_service, "_connector", hostile)
    _publish("1.0.0")
    app = _Host()
    async with app.run_test(size=(160, 50)) as pilot:
        await _ready(app, pilot)
        said = _words(app)
        assert "[b]Cloud[/b]" in said and "[@click=app.quit]press[/]" in said
        await pilot.press("i")
        await _on(app, ConnectorAskScreen)
        await pilot.pause()
        assert "[b]Cloud[/b]" in _words(app)


@pytest.mark.asyncio
async def test_without_a_key_there_is_no_entry_and_nothing_is_asked(monkeypatch, world):
    monkeypatch.setattr(trust_root, "RECOVERY_KEYS", MappingProxyType({}))
    app = _Host()
    async with app.run_test(size=(100, 30)) as pilot:
        await _on(app, ConnectorsScreen)
        await pilot.pause()
        assert "is not open yet in this version of Servonaut" in _words(app)
        assert not app.screen.query_one("#nav_connectors", Button).display
        assert not app.screen.query("#connectors_list")


def test_every_code_of_the_service_has_a_sentence():
    assert set(CODES) <= set(sentences.ERRORS)
    for code in CODES:
        said = sentences.error(MarketError(code, "detail", "1.0.0"), "Made Cloud 1.0.0",
                           app="1.0.0", folder="/x")
        assert said and "{" not in said, code


@pytest.mark.asyncio
async def test_cancel_stops_the_install_and_leaving_waits_for_it(world):
    _publish("1.0.0")
    reached, go_on = threading.Event(), threading.Event()

    def wait() -> None:
        reached.set()
        go_on.wait(20)

    world.during_fetch = wait
    app = _Host()
    async with app.run_test(size=(100, 30)) as pilot:
        await _ready(app, pilot)
        await pilot.press("i")
        await _on(app, ConnectorAskScreen)
        app.screen.query_one("#connectors_ask_yes", Button).press()
        await _on(app, ConnectorProgressScreen)
        progress = app.screen
        try:
            await wait_until(reached.is_set)
            assert progress.navigation_hold_reason()
            await pilot.press("escape")
            await wait_until(lambda: progress._cancel.is_set())
        finally:
            go_on.set()
        await wait_until(lambda: not progress._at_work)
        await pilot.pause()
        assert progress.navigation_hold_reason() is None
        assert _record() is None
        assert app.focused.id == "connectors_progress_done"


@pytest.mark.asyncio
async def test_leaving_waits_for_a_removal_that_is_running(world, monkeypatch):
    _publish("1.0.0")
    world.install()
    real = ConnectorMarket.remove
    go_on = threading.Event()

    def slow(market, *args, **named):
        go_on.wait(20)
        return real(market, *args, **named)

    monkeypatch.setattr(ConnectorMarket, "remove", slow)
    app = _Host()
    async with app.run_test(size=(100, 30)) as pilot:
        screen = await _ready(app, pilot)
        await pilot.press("d")
        await _on(app, ConfirmActionScreen)
        app.screen.query_one("#confirm_input", Input).value = _FAMILY
        await wait_until(lambda: not app.screen.query_one("#btn_confirm", Button).disabled)
        app.screen.query_one("#btn_confirm", Button).press()
        try:
            await wait_until(lambda: screen.navigation_hold_reason() is not None)
            assert not _visible(screen, "connectors_remove")
            # The page reads the list again as the question closes; that says
            # nothing over the removal.
            await wait_until(lambda: not any(
                worker.group == "connector_market" and not worker.is_finished
                for worker in app.workers
            ))
            busy = screen.query_one("#connectors_busy", BusyIndicator)
            assert busy.message == "Removing Made Cloud…"
            await pilot.press("escape")
            await pilot.pause()
            assert app.screen is screen
            assert app._navigation_hold_reason()  # the sidebar, palette and quit ask it
        finally:
            go_on.set()
        await wait_until(lambda: screen.navigation_hold_reason() is None)
        await wait_until(lambda: _record() is None)
        # The toast arrives a turn after the page has let go.
        await wait_until(
            lambda: any("Removed Made Cloud." in note.message for note in app._notifications)
        )


@pytest.mark.asyncio
async def test_the_remove_question_says_how_to_keep_the_settings(world):
    _publish("1.0.0")
    world.install()
    app = _Host()
    async with app.run_test(size=(100, 30)) as pilot:
        await _ready(app, pilot)
        await pilot.press("d")
        await _on(app, ConfirmActionScreen)
        await pilot.pause()
        said = " ".join(_text(app).split())
        assert "servonaut connector remove" in said and "--keep-settings" in said
        assert "Remove the connector" in said


@pytest.mark.asyncio
@pytest.mark.parametrize("blocked", [(), ("1.0.0",)])
async def test_a_whole_row_stays_under_a_tall_notice(world, monkeypatch, blocked):
    _publish("1.0.0")
    world.install()
    _publish("1.0.0", blocked=blocked)
    monkeypatch.setattr(time, "time", lambda: _NOW + 400 * 86400)
    monkeypatch.setattr(ConnectorMarket, "refresh", lambda _self: ListProblem(
        "unreachable", "no connection", False, "connectors.example.test", "/x", "/x",
        "2027-01-20T09:00:00Z", "2027-02-03T09:00:00Z", True,
    ))
    app = _Host()
    async with app.run_test(size=(100, 30)) as pilot:
        screen = await _ready(app, pilot)
        # The list is read once more between the failed fetch and the notice about it.
        await wait_until(lambda: "Could not reach connectors.example.test" in _words(app))
        listing = screen.query_one("#connectors_list", OptionList)
        assert listing.scrollable_content_region.height >= 2
        assert _inside(app, listing)
        assert _inside(app, screen.query_one("#connectors_remove"))
        said = _words(app)
        assert "ran out on" in said and "stays in use" not in said


@pytest.mark.asyncio
async def test_coming_back_to_the_page_does_not_stop_the_fetch(world, monkeypatch):
    """A new list still arrives when another screen was closed while it was fetched."""
    _publish("1.0.0")
    world.install()
    fetch = threading.Event()

    def slow(_market):
        fetch.wait(20)
        _publish("1.0.0", "1.1.0")

    monkeypatch.setattr(ConnectorMarket, "refresh", slow)
    app = _Host()
    async with app.run_test(size=(100, 30)) as pilot:
        screen = await _ready(app, pilot)
        await pilot.press("enter")
        await _on(app, ConnectorDetailsScreen)
        await pilot.press("escape")
        await _ready(app, pilot)
        await pilot.pause()
        busy = screen.query_one("#connectors_busy", BusyIndicator)
        assert busy.is_active
        fetch.set()
        await wait_until(lambda: "↑ update to 1.1.0" in _text(app))
        await wait_until(lambda: not busy.is_active)


@pytest.mark.asyncio
@pytest.mark.parametrize("first", ["offer", "fetch"])
async def test_an_install_can_be_looked_up_while_the_list_is_fetched(world, monkeypatch, first):
    """Neither cancels the other, and the busy line ends with the last of them."""
    _publish("1.0.0")
    fetch, look = threading.Event(), threading.Event()
    looked_up = threading.Event()
    real_offer = ConnectorMarket.offer

    def slow_fetch(_market):
        fetch.wait(20)
        _publish("1.0.0", "1.1.0")

    def slow_offer(market, *args, **named):
        offer = real_offer(market, *args, **named)
        looked_up.set()
        look.wait(20)
        return offer

    monkeypatch.setattr(ConnectorMarket, "refresh", slow_fetch)
    monkeypatch.setattr(ConnectorMarket, "offer", slow_offer)
    app = _Host()
    async with app.run_test(size=(100, 30)) as pilot:
        screen = await _ready(app, pilot)
        busy = screen.query_one("#connectors_busy", BusyIndicator)
        await pilot.press("i")
        await wait_until(looked_up.is_set)
        assert busy.message == "Looking at what would be installed…"
        if first == "offer":
            look.set()
            await _on(app, ConnectorAskScreen)
            assert busy.is_active and busy.message == "Fetching the list of connectors…"
            fetch.set()
        else:
            fetch.set()
            await wait_until(lambda: any(
                item.version == "1.1.0" for item in screen._overview.entries
            ))
            await pilot.pause()
            assert busy.is_active and busy.message == "Looking at what would be installed…"
            look.set()
            await _on(app, ConnectorAskScreen)
        await wait_until(lambda: not busy.is_active)
        await wait_until(lambda: any(
            item.version == "1.1.0" for item in screen._overview.entries
        ))
        # The question is about what was looked up, in all of its parts.
        await pilot.pause()
        said = _words(app)
        assert "1.0.0" in said and "1.1.0" not in said


@pytest.mark.asyncio
async def test_a_title_from_the_list_is_no_markup_in_the_remove_question(world):
    _publish("1.0.0")
    world.install()
    title = "[red]x[/red] [@click=app.quit]y[/]"
    app = _Host()
    async with app.run_test(size=(100, 30)) as pilot:
        screen = await _ready(app, pilot)
        await wait_until(lambda: screen._entry() is not None)
        entry = replace(screen._entry(), title=title)
        screen._overview = replace(screen._overview, entries=(entry,))
        screen._ask_removal()
        await _on(app, ConfirmActionScreen)
        await pilot.pause()
        assert title in " ".join(_text(app).replace("│", " ").split())


@pytest.mark.asyncio
@pytest.mark.parametrize("family", ["", _FAMILY, "anotherfamily"])
async def test_the_remove_question_names_hidden_hand_added_servers(world, family):
    _publish("1.0.0")
    world.install()
    if family:
        manager = ConfigManager()
        config = manager.get()
        config.connectors.hidden_custom_servers = [
            HiddenCustomServer(name="web-1", family=family, server_id="1"),
        ]
        manager.save(config)
    app = _Host()
    async with app.run_test(size=(100, 30)) as pilot:
        await _ready(app, pilot)
        await pilot.press("d")
        await _on(app, ConfirmActionScreen)
        # At this size the last line is below the fold, and the frame says so.
        said = [str(line.render()) for line in app.screen.query(".dialog-consequence")]
        assert any("hidden hand-added servers" in line for line in said) == (family == _FAMILY)
        assert len(said) == (3 if family == _FAMILY else 2)
