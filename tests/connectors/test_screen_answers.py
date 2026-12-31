"""What the connector pages do when something changed under a question."""

from __future__ import annotations

import json
import threading
from dataclasses import replace

import pytest
from textual.widgets import Button, Input

from servonaut.app import ServonautApp
from servonaut.config.manager import ConfigManager
from servonaut.config.schema import ConnectorAccount
from servonaut.connectors import registration
from servonaut.connectors.market.service import ConnectorMarket, MarketError
from servonaut.connectors.store import ConnectorStore, default_root
from servonaut.screens._demo_resolve import replace_instances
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
    _OTHER,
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
async def test_a_choice_from_the_details_is_asked_about_that_connector_only(world, monkeypatch):
    _install(world)
    app = _Host()
    async with app.run_test(size=(160, 50), notifications=True) as pilot:
        screen = await _ready(app, pilot)
        await pilot.press("enter")
        await _on(app, ConnectorDetailsScreen)
        # It left meanwhile: every read from now on says so, and none from before is still under way.
        read = ConnectorMarket.overview
        monkeypatch.setattr(ConnectorMarket, "overview", lambda self: replace(read(self), entries=()))
        await wait_until(lambda: screen._fetch.is_finished)
        screen._overview = replace(screen._overview, entries=())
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
        await wait_until(lambda: "This connector is not installed any more." in _said(app))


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
@pytest.mark.parametrize("agreed", [True, False])
async def test_the_accounts_question_answered_twice_counts_once(world, monkeypatch, agreed):
    _save_account(panel="https://panel.example.test")
    _publish("1.0.0", other=("2.0.0",))
    world.install()
    world.market._manager.load()
    once = ConnectorAskScreen._accounts_answered

    def twice(screen, answer) -> None:
        once(screen, answer)
        once(screen, answer)

    monkeypatch.setattr(ConnectorAskScreen, "_accounts_answered", twice)
    app = _Host()
    answers: list = []
    async with app.run_test(size=(160, 50), notifications=True) as pilot:
        await _ready(app, pilot)
        offer = world.market.offer(_OTHER)
        app.push_screen(
            ConnectorAskScreen(offer, package_index="https://pypi.org/simple", python=""),
            answers.append,
        )
        await _on(app, ConnectorAskScreen)
        app.screen.query_one("#connectors_ask_yes", Button).press()
        await _on(app, ConfirmActionScreen)
        await pilot.pause()
        if agreed:
            app.screen.query_one("#confirm_input", Input).value = _FAMILY
            await wait_until(lambda: not app.screen.query_one("#btn_confirm", Button).disabled)
            app.screen.query_one("#btn_confirm", Button).press()
        else:
            app.screen.query_one("#btn_cancel", Button).press()
        await _on(app, ConnectorsScreen)
        await pilot.pause()
        assert answers == [agreed]
        refusals = [said for said in _said(app) if said.startswith("Nothing was changed.")]
        assert len(refusals) == (0 if agreed else 1)


@pytest.mark.asyncio
async def test_the_removal_question_answered_twice_removes_once(world, monkeypatch):
    _install(world)
    running, release = threading.Event(), threading.Event()
    removed: list = []
    remove = world.market.remove

    def slow(family, **named):
        removed.append(family)
        running.set()
        release.wait(20)
        remove(family, **named)

    monkeypatch.setattr(world.market, "remove", slow)
    once = ConnectorsScreen._removal_answered
    given: list = []

    def noted(screen, *answer) -> None:
        given.append((screen, answer))
        once(screen, *answer)

    monkeypatch.setattr(ConnectorsScreen, "_removal_answered", noted)
    app = _Host()
    async with app.run_test(size=(160, 50), notifications=True) as pilot:
        await _asked_to_remove(app, pilot)
        await _confirm(app)
        await wait_until(running.is_set)
        screen, answer = given[0]
        once(screen, *answer)  # the same answer again, while the first is at work
        await pilot.pause()
        release.set()
        await wait_until(lambda: "Removed Made Cloud." in _said(app))
        await wait_until(lambda: not screen._removing)
        assert removed == [_FAMILY]
        assert _said(app) == ["Removed Made Cloud."]


@pytest.mark.asyncio
async def test_no_removal_question_for_a_connector_removed_meanwhile(world):
    _install(world)
    app = _Host()
    async with app.run_test(size=(160, 50), notifications=True) as pilot:
        await _ready(app, pilot)
        world.market.remove(_FAMILY)  # in a terminal
        await pilot.press("d")
        await wait_until(lambda: "This connector is not installed any more." in _said(app))
        await wait_until(lambda: "○ not installed" in _text(app))
        assert not any(isinstance(screen, ConfirmActionScreen) for screen in app.screen_stack)


@pytest.mark.asyncio
async def test_a_record_damaged_meanwhile_can_still_be_removed(world):
    _install(world)
    app = _Host()
    async with app.run_test(size=(160, 50)) as pilot:
        await _ready(app, pilot)
        path = default_root() / "installed.json"
        stored = json.loads(path.read_text(encoding="utf-8"))
        stored["connectors"][0]["version"] = 7  # nothing the app can use
        path.write_text(json.dumps(stored), encoding="utf-8")
        await pilot.press("d")
        await _on(app, ConfirmActionScreen)
        await _confirm(app)
        await wait_until(
            lambda: json.loads(path.read_text(encoding="utf-8"))["connectors"] == []
        )


class _Follower:
    """What ``follow_connectors`` of the app works on."""

    follow_connectors = ServonautApp.follow_connectors
    _account_settings = ServonautApp._account_settings

    def __init__(self) -> None:
        self.config_manager = ConfigManager()
        self.config_manager.get()
        self.accounts = object()
        self._connector_families = (_FAMILY,)
        self._connector_generation = registration.generation()
        self._connector_accounts = self._account_settings()
        self.rebuilt = 0

    def rebuild_accounts(self) -> None:
        self.rebuilt += 1
        self._connector_families = ()
        self._connector_generation = registration.generation()
        self._connector_accounts = self._account_settings()


@pytest.mark.asyncio
async def test_following_keeps_everything_while_the_settings_cannot_be_read(world):
    _install(world)
    registration.sync(ConfigManager().get())
    app = _Follower()
    config = app.config_manager.get()
    config.theme = "a-change-nobody-saved"
    path = app.config_manager._config_path
    saved = path.read_bytes()
    path.write_text('{"half saved', encoding="utf-8")
    ConnectorStore(default_root(), 5).remove(_FAMILY)  # in a terminal

    assert await app.follow_connectors() is None

    assert app.rebuilt == 0 and app.config_manager.get() is config
    assert config.theme == "a-change-nobody-saved"
    assert [a.label for s in config.connectors.providers for a in s.accounts] == ["lab"]
    assert path.read_text(encoding="utf-8") == '{"half saved'

    path.write_bytes(saved)  # the next refresh, with the file whole again
    assert await app.follow_connectors() == {_FAMILY}
    assert app.rebuilt == 1 and app.config_manager.get().theme == "a-change-nobody-saved"


@pytest.mark.asyncio
async def test_following_takes_only_the_connectors_from_the_file(world):
    _install(world)
    registration.sync(ConfigManager().get())
    app = _Follower()
    app.config_manager.get().theme = "a-change-nobody-saved"
    _add_account("prod")  # in a terminal
    ConnectorStore(default_root(), 5).remove(_FAMILY)

    await app.follow_connectors()

    config = app.config_manager.get()
    assert config.theme == "a-change-nobody-saved"
    assert [a.label for s in config.connectors.providers for a in s.accounts] == ["lab", "prod"]


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["added", "removed", "edited", "nothing", "elsewhere"])
async def test_following_rebuilds_when_the_accounts_in_the_file_changed(world, change):
    _install(world)
    registration.sync(ConfigManager().get())
    app = _Follower()
    other = ConfigManager()
    config = other.load()
    accounts = config.connectors.providers[0].accounts
    if change == "added":
        _add_account("prod")
    elif change == "removed":
        accounts.clear()
        other.save(config)
    elif change == "edited":
        accounts[0].settings["panel"] = "https://moved.example.test"
        other.save(config)
    elif change == "elsewhere":
        config.theme = "another-theme"
        config.connectors.package_index_url = "https://packages.example.test/simple"
        other.save(config)

    followed = await app.follow_connectors()

    expected = 0 if change in ("nothing", "elsewhere") else 1
    assert app.rebuilt == expected and (followed is None) == (not expected)
    assert await app.follow_connectors() is None and app.rebuilt == expected


@pytest.mark.parametrize("step", ["ask", "remove"])
def test_a_removal_with_unreadable_settings_changes_nothing(world, step):
    _install(world)
    seen = world.market.removal(_FAMILY)
    path = world.market._manager._config_path
    path.write_text('{"half saved', encoding="utf-8")
    with pytest.raises(MarketError) as refused:
        if step == "ask":
            world.market.removal(_FAMILY)
        else:
            world.market.remove(_FAMILY, expected=seen)
    assert refused.value.code == "settings_unreadable" and _record() is not None
    assert path.read_text(encoding="utf-8") == '{"half saved'


@pytest.mark.asyncio
async def test_the_removal_question_names_the_unreadable_settings(world):
    _install(world)
    app = _Host()
    async with app.run_test(size=(160, 50), notifications=True) as pilot:
        await _ready(app, pilot)
        path = world.market._manager._config_path
        path.write_text('{"half saved', encoding="utf-8")
        await pilot.press("d")
        await wait_until(lambda: (
            "Servonaut's settings file (config.json) can't be read. Nothing was changed. "
            "Correct the file, then try again." in _said(app)
        ))
        assert not any(isinstance(screen, ConfirmActionScreen) for screen in app.screen_stack)
        assert path.read_text(encoding="utf-8") == '{"half saved'


def test_a_row_of_a_removed_connector_goes_and_others_with_its_label_stay(world):
    from types import SimpleNamespace

    gone = "somewhere"
    rows = [
        {"id": "custom-a", "is_custom": True, "provider": gone},
        {"id": "shared-a", "is_shared": True, "provider": gone},
        {"id": f"{gone}-1", "provider": gone},
        {"id": "lookalike", "provider": "ovh"},
    ]
    app = SimpleNamespace(instances=[], _instances_pristine=[], demo_mode=False)
    replace_instances(app, None, rows)
    replace_instances(app, gone, [])
    assert [row["id"] for row in app.instances] == ["custom-a", "shared-a", "lookalike"]
    replace_instances(app, "ovh", [])  # a built-in provider: as before
    assert [row["id"] for row in app.instances] == ["custom-a", "shared-a", "lookalike"]


@pytest.mark.asyncio
async def test_a_blocked_connector_that_is_not_installed_shows_no_label(world):
    _publish("1.0.0", blocked=("1.0.0",))
    app = _Host()
    async with app.run_test(size=(160, 50)) as pilot:
        await _ready(app, pilot)
        await wait_until(lambda: "× blocked" in _text(app))
        assert "Reviewed" not in _words(app)
        row = next(line for line in _text(app).split("\n") if "× blocked" in line)
        assert "—" in row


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
