"""What the connector pages do when something changed under a question."""

from __future__ import annotations

import threading
from dataclasses import replace

import pytest
from textual.widgets import Button, Input

from servonaut.config.manager import ConfigManager
from servonaut.config.schema import ConnectorAccount
from servonaut.connectors.market.service import ConnectorMarket, MarketError
from servonaut.connectors.store import ConnectorStore, default_root
from servonaut.screens.confirm_action import ConfirmActionScreen
from servonaut.screens.connectors import ConnectorsScreen
from servonaut.screens.connectors.ask import ConnectorAskScreen
from servonaut.screens.connectors.details import ConnectorDetailsScreen
from servonaut.screens.connectors.progress import ConnectorProgressScreen
from servonaut.screens.settings import SettingsScreen
from servonaut.services.redaction_service import RedactionService
from tests._async_bounds import wait_until

from .market.test_service import (  # noqa: F401 - the autouse ones are fixtures
    _FAMILY,
    _ID,
    _clean,
    _publish,
    _record,
    _save_account,
    _trust,
    world,
)
from .test_screens import (  # noqa: F401 - the autouse one is a fixture
    SIZES,
    _Host,
    _on,
    _open,
    _ready,
    _text,
    _words,
)


class _AskedHost(_Host):
    """Opens the page the way another screen does, with something to ask."""

    def __init__(self, selected: str, then: str) -> None:
        super().__init__()
        self._selected, self._then = selected, then

    def on_mount(self, event) -> None:
        event.prevent_default()
        self.push_screen(ConnectorsScreen(selected=self._selected, then=self._then))


def _said(app) -> list:
    return [note.message for note in app._notifications]


def _demo_on(app) -> None:
    """What the app's toggle does for every screen on the stack."""
    app.redaction_service = RedactionService()
    app.redaction_service.register_account_labels(["lab"])
    app.demo_mode = True
    for screen in app.screen_stack:
        hook = getattr(screen, "refresh_after_demo_toggle", None)
        if callable(hook):
            hook()


def _add_account(label: str) -> None:
    """As another window or the command line adds one."""
    other = ConfigManager()
    config = other.load()
    config.connectors.providers[0].accounts.append(ConnectorAccount(
        uid="2" * 32, label=label, settings={"panel": "https://other.example.test"},
    ))
    other.save(config)


def _labels() -> list:
    return [
        account.label for section in ConfigManager().load().connectors.providers
        for account in section.accounts
    ]


def _install(world) -> None:
    _publish("1.0.0")
    world.install()
    _save_account(panel="https://panel.example.test")
    world.market._manager.load()


@pytest.mark.asyncio
@pytest.mark.parametrize("then", ["remove", "install"])
async def test_nothing_is_asked_about_a_connector_that_left_the_list(world, then):
    if then == "remove":
        _install(world)
    else:
        _publish("1.0.0")
    app = _AskedHost("someone/gone", then)
    async with app.run_test(size=(160, 50), notifications=True) as pilot:
        await _ready(app, pilot)
        await wait_until(lambda: "This connector is not in the list any more." in _said(app))
        await pilot.pause()
        assert [type(screen) for screen in app.screen_stack[1:]] == [ConnectorsScreen]


@pytest.mark.asyncio
async def test_a_choice_from_the_details_is_asked_about_that_connector_only(world):
    _install(world)
    app = _Host()
    async with app.run_test(size=(160, 50), notifications=True) as pilot:
        screen = await _ready(app, pilot)
        await pilot.press("enter")
        await _on(app, ConnectorDetailsScreen)
        screen._overview = replace(screen._overview, entries=())  # it left meanwhile
        app.screen.query_one("#connectors_details_remove", Button).press()
        await wait_until(lambda: "This connector is not in the list any more." in _said(app))
        assert not isinstance(app.screen, ConfirmActionScreen)


@pytest.mark.asyncio
async def test_settings_of_a_removed_connector_are_not_opened_in_silence(world):
    _install(world)
    app = _Host()
    async with app.run_test(size=(160, 50), notifications=True) as pilot:
        await _ready(app, pilot)
        await pilot.press("enter")
        await _on(app, ConnectorDetailsScreen)
        ConnectorStore(default_root(), 5).remove(_FAMILY)
        app.screen.query_one("#connectors_details_settings", Button).press()
        await wait_until(lambda: "This connector is not installed any more." in _said(app))
        assert not any(isinstance(screen, SettingsScreen) for screen in app.screen_stack)


@pytest.mark.asyncio
async def test_a_settings_page_asked_for_by_a_gone_connector_says_so(world):
    app = _Host()
    async with app.run_test(size=(160, 50), notifications=True) as pilot:
        await _ready(app, pilot)
        app.push_screen(SettingsScreen(f"connector_{_FAMILY}"))
        await wait_until(lambda: "This connector is not installed any more." in _said(app))


_UNREADABLE = (
    "The list of installed connectors can't be read. Fix or remove "
    "~/.servonaut/connectors/installed.json."
)


@pytest.mark.asyncio
@pytest.mark.parametrize("way", ["details", "after an install"])
async def test_an_unreadable_list_does_not_end_the_app_on_the_way_to_settings(world, way):
    if way == "details":
        _install(world)
    else:
        _publish("1.0.0")
    app = _Host()
    async with app.run_test(size=(160, 50), notifications=True) as pilot:
        await _ready(app, pilot)
        if way == "details":
            await pilot.press("enter")
            await _on(app, ConnectorDetailsScreen)
            button = "#connectors_details_settings"
        else:
            await pilot.press("i")
            await _on(app, ConnectorAskScreen)
            app.screen.query_one("#connectors_ask_yes", Button).press()
            await _on(app, ConnectorProgressScreen)
            await wait_until(lambda: not app.screen._at_work)
            button = "#connectors_progress_add_account"
        await pilot.pause()
        (default_root() / "installed.json").write_text("not a list", encoding="utf-8")
        app.screen.query_one(button, Button).press()
        await _on(app, SettingsScreen)
        await wait_until(lambda: _UNREADABLE in _said(app))
        await pilot.pause()
        assert _said(app).count(_UNREADABLE) == 1
        assert "This connector is not installed any more." not in _said(app)


@pytest.mark.asyncio
async def test_details_close_when_their_connector_was_removed(world):
    _install(world)
    app = _Host()
    async with app.run_test(size=(160, 50), notifications=True) as pilot:
        await _ready(app, pilot)
        await pilot.press("enter")
        await _on(app, ConnectorDetailsScreen)
        await pilot.pause()
        world.market.remove(_FAMILY)
        app.screen.refresh_after_demo_toggle()  # reads it again
        await wait_until(lambda: isinstance(app.screen, ConnectorsScreen))
        assert "This connector is not installed any more." in _said(app)


@pytest.mark.asyncio
async def test_the_update_question_hides_the_labels_when_demo_mode_is_switched_on(world):
    _install(world)
    _publish("1.0.0", "1.1.0")
    app = _Host()
    async with app.run_test(size=(160, 50)) as pilot:
        await _ready(app, pilot)
        await wait_until(lambda: "↑ update to 1.1.0" in _text(app))
        await pilot.press("u")
        await _on(app, ConnectorAskScreen)
        app.screen.query_one("#connectors_ask_scroll").scroll_end(animate=False)
        await wait_until(lambda: "Your account (lab)" in _words(app))
        _demo_on(app)
        await wait_until(lambda: "(lab)" not in _words(app))
        assert "Your account (" in _words(app)


@pytest.mark.asyncio
async def test_what_to_do_hides_the_labels_when_demo_mode_is_switched_on(world):
    _install(world)
    _publish("1.0.0", blocked=("1.0.0",))
    app = _Host()
    async with app.run_test(size=(160, 50)) as pilot:
        await _ready(app, pilot)
        await wait_until(lambda: "× blocked · stopped" in _text(app))
        await pilot.press("enter")
        await _on(app, ConnectorDetailsScreen)
        await wait_until(lambda: "Accounts: lab." in _words(app))
        _demo_on(app)
        await wait_until(lambda: "Accounts: lab." not in _words(app))
        assert "Accounts: " in _words(app) and "(lab)" not in _words(app)


async def _asked_to_remove(app, pilot) -> None:
    await _ready(app, pilot)
    await wait_until(lambda: "1 account (lab)" in _words(app))
    await pilot.press("d")
    await _on(app, ConfirmActionScreen)
    await pilot.pause()


async def _confirm(app) -> None:
    app.screen.query_one("#confirm_input", Input).value = _FAMILY
    await wait_until(lambda: not app.screen.query_one("#btn_confirm", Button).disabled)
    app.screen.query_one("#btn_confirm", Button).press()


@pytest.mark.asyncio
async def test_nothing_is_removed_when_an_account_came_during_the_question(world):
    _install(world)
    app = _Host()
    async with app.run_test(size=(160, 50), notifications=True) as pilot:
        await _asked_to_remove(app, pilot)
        _add_account("prod")
        await _confirm(app)
        await wait_until(lambda: (
            "Its accounts changed while you were asked. Nothing was removed." in _said(app)
        ))
        assert _record() is not None and _labels() == ["lab", "prod"]


@pytest.mark.parametrize("change, code", [
    ("account", "remove_accounts_changed"),
    ("update", "remove_other_version"),
    ("reinstall", "remove_reinstalled"),
])
def test_a_removal_takes_only_what_was_asked_about(world, change, code):
    _install(world)
    seen = world.market.removal(_FAMILY)
    if change == "account":
        _add_account("prod")
    elif change == "update":
        _publish("1.0.0", "1.1.0")
        world.install()
    else:
        again = world.market.offer(_ID, reinstall=True)
        world.market.install(again, lambda _question, _offer: True)
    with pytest.raises(MarketError) as refused:
        world.market.remove(_FAMILY, expected=seen)
    assert refused.value.code == code and _record() is not None
    assert "lab" in _labels()


def test_a_renamed_account_and_kept_accounts_do_not_stop_a_removal(world):
    _install(world)
    seen = world.market.removal(_FAMILY)
    _add_account("prod")
    world.market.remove(_FAMILY, keep_settings=True, expected=seen)
    assert _record() is None and _labels() == ["lab", "prod"]
    _install(world)
    seen = world.market.removal(_FAMILY)
    other = ConfigManager()
    config = other.load()
    config.connectors.providers[0].accounts[0].label = "renamed"
    other.save(config)
    world.market.remove(_FAMILY, expected=seen)
    assert _record() is None and _labels() == []


@pytest.mark.asyncio
@pytest.mark.parametrize("button", ["connectors_ask_yes", "connectors_ask_cancel"])
async def test_two_presses_answer_the_install_question_once(world, button):
    _publish("1.0.0")
    hold = threading.Event()
    world.during_fetch = lambda: hold.wait(20)
    app = _Host()
    async with app.run_test(size=(160, 50)) as pilot:
        await _ready(app, pilot)
        await pilot.press("i")
        await _on(app, ConnectorAskScreen)
        await pilot.pause()
        press = app.screen.query_one(f"#{button}", Button)
        press.press()
        press.press()
        top = ConnectorProgressScreen if button.endswith("yes") else ConnectorsScreen
        await _on(app, top)
        await pilot.pause()
        under = [ConnectorsScreen] if button.endswith("yes") else []
        assert [type(screen) for screen in app.screen_stack[1:]] == [*under, top]
        hold.set()
        if button.endswith("yes"):
            await wait_until(lambda: not app.screen._at_work)


@pytest.mark.asyncio
async def test_two_presses_leave_the_details_once(world):
    _publish("1.0.0")
    app = _Host()
    async with app.run_test(size=(160, 50)) as pilot:
        await _ready(app, pilot)
        await pilot.press("enter")
        await _on(app, ConnectorDetailsScreen)
        await pilot.pause()
        back = app.screen.query_one("#connectors_details_back", Button)
        back.press()
        back.press()
        await _on(app, ConnectorsScreen)
        await pilot.pause()
        assert [type(screen) for screen in app.screen_stack[1:]] == [ConnectorsScreen]


@pytest.mark.asyncio
@pytest.mark.parametrize("size", SIZES)
async def test_escape_says_why_while_an_install_is_stopping(world, size):
    _publish("1.0.0")
    hold = threading.Event()
    world.during_fetch = lambda: hold.wait(20)
    app = _Host()
    async with app.run_test(size=size, notifications=True) as pilot:
        await _ready(app, pilot)
        await pilot.press("i")
        await _on(app, ConnectorAskScreen)
        app.screen.query_one("#connectors_ask_yes", Button).press()
        await _on(app, ConnectorProgressScreen)
        progress = app.screen
        await pilot.press("escape")  # Cancel
        await wait_until(
            lambda: progress.query_one("#connectors_progress_cancel", Button).disabled
        )
        await pilot.press("escape")
        await wait_until(lambda: "It is stopping. Wait until it has ended." in _said(app))
        assert app.screen is progress
        hold.set()
        await wait_until(lambda: not progress._at_work)
        await pilot.press("escape")
        await _on(app, ConnectorsScreen)


@pytest.mark.asyncio
async def test_one_key_is_on_one_button_while_try_again_is_offered(world, monkeypatch):
    _publish("1.0.0")
    monkeypatch.setattr(ConnectorMarket, "overview", _unreadable)
    app = _Host()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _ready(app, pilot)
        assert screen.query_one("#connectors_notice").display
        assert screen.query_one("#connectors_try_again", Button).display
        assert not screen.query_one("#connectors_refresh", Button).display


def _unreadable(_market):
    raise MarketError("store_failed")


def _broken(*_args, **_named):
    raise RuntimeError("made-up trouble with a detail nobody should read")


@pytest.mark.asyncio
@pytest.mark.parametrize("key, method, said", [
    ("i", "offer", "That didn't work. Nothing was changed."),
    ("d", "remove", "It isn't clear whether Made Cloud was changed. Refresh the list."),
])
async def test_an_unexpected_failure_is_said(world, monkeypatch, caplog, key, method, said):
    if method == "remove":
        _install(world)
    else:
        _publish("1.0.0")
    monkeypatch.setattr(world.market, method, _broken)
    app = _Host()
    async with app.run_test(size=(160, 50), notifications=True) as pilot:
        await _ready(app, pilot)
        await pilot.press(key)
        if method == "remove":
            await _on(app, ConfirmActionScreen)
            await _confirm(app)
        await wait_until(lambda: said in _said(app))
        assert "RuntimeError" in caplog.text
        assert "nobody should read" not in caplog.text + " ".join(_said(app))
