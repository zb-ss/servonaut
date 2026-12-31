"""The ways between the Connectors page and a connector's settings page."""

from __future__ import annotations

import pytest
from textual.widgets import Button, Input, Static, Switch

from servonaut.screens.confirm_action import ConfirmActionScreen
from servonaut.screens.connectors import ConnectorsScreen
from servonaut.screens.connectors.ask import ConnectorAskScreen
from servonaut.screens.connectors.details import ConnectorDetailsScreen
from servonaut.screens.connectors.progress import ConnectorProgressScreen
from servonaut.screens.settings import SettingsScreen
from servonaut.screens.settings.connector_accounts import (
    ACCOUNT_GONE,
    PARTLY,
    TypedForm,
)
from servonaut.screens.settings.panels.connector import ConnectorPanel
from servonaut.services.redaction_service import RedactionService
from tests._async_bounds import wait_until

from .market.test_service import (  # noqa: F401 - the autouse ones are fixtures
    _FAMILY,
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
    _inside,
    _on,
    _open,
    _ready,
    _text,
    _words,
)


async def _page(app, pilot) -> ConnectorPanel:
    """The connector's settings page, with the list read."""
    await _on(app, SettingsScreen)
    await wait_until(lambda: bool(app.screen.query(ConnectorPanel)))
    panel = app.screen.query_one(ConnectorPanel)
    await wait_until(lambda: panel._loaded and not panel._reading)
    await pilot.pause()
    return panel


def _said(panel, selector: str) -> str:
    return " ".join(str(panel.query_one(selector, Static).render()).split())


def _label(panel) -> Input:
    return panel._accounts.query_one(f"#{panel._accounts._fields.label_id}", Input)


async def _to_settings(app, pilot) -> ConnectorPanel:
    """From the page's details, as a person goes there."""
    await _ready(app, pilot)
    await pilot.press("enter")
    await _on(app, ConnectorDetailsScreen)
    app.screen.query_one("#connectors_details_settings", Button).press()
    return await _page(app, pilot)


@pytest.mark.asyncio
@pytest.mark.parametrize("size", SIZES)
async def test_after_an_install_the_account_form_is_offered(world, size):
    _publish("1.0.0")
    app = _Host()
    async with app.run_test(size=size) as pilot:
        await _ready(app, pilot)
        await pilot.press("i")
        await _on(app, ConnectorAskScreen)
        app.screen.query_one("#connectors_ask_yes", Button).press()
        await _on(app, ConnectorProgressScreen)
        progress = app.screen
        await wait_until(lambda: not progress._at_work)
        await pilot.pause()
        add = progress.query_one("#connectors_progress_add_account", Button)
        assert add.display and _inside(app, add)
        assert _inside(app, progress.query_one("#connectors_progress_done"))

        await pilot.press("enter")
        panel = await _page(app, pilot)
        await wait_until(lambda: panel._accounts._form().display)
        await pilot.press("escape")  # the form
        await pilot.press("escape")  # the page
        await _ready(app, pilot)


@pytest.mark.asyncio
@pytest.mark.parametrize("size", SIZES)
async def test_both_pages_lead_to_each_other_and_back(world, size):
    _publish("1.0.0")
    world.install()
    app = _Host()
    async with app.run_test(size=size) as pilot:
        panel = await _to_settings(app, pilot)
        assert panel.TITLE == "Made Cloud"
        about = _said(panel, ".connector-about")
        assert about.startswith("Reviewed · version 1.0.0 · published by ")

        link = panel.query_one(".connector-about-link", Button)
        assert link.display
        link.press()
        await _on(app, ConnectorDetailsScreen)
        # The way back to the page below, not a second one above.
        app.screen.query_one("#connectors_details_settings", Button).press()
        await _on(app, SettingsScreen)
        assert sum(isinstance(screen, SettingsScreen) for screen in app.screen_stack) == 1

        await pilot.press("escape")
        await _on(app, ConnectorDetailsScreen)
        await pilot.press("escape")
        await _ready(app, pilot)


@pytest.mark.asyncio
async def test_no_settings_are_offered_for_what_is_not_installed_or_blocked(world):
    _publish("1.0.0")
    app = _Host()
    async with app.run_test(size=(100, 30)) as pilot:
        screen = await _ready(app, pilot)
        await pilot.press("enter")
        await _on(app, ConnectorDetailsScreen)
        assert not app.screen.query("#connectors_details_settings")
        await pilot.press("escape")

        world.install()
        world.market._manager.load()
        _publish("1.0.0", blocked=("1.0.0",))
        await _ready(app, pilot)
        screen._load(refresh=False)
        await wait_until(lambda: "× blocked" in _text(app))
        await pilot.press("enter")
        await _on(app, ConnectorDetailsScreen)
        assert not app.screen.query("#connectors_details_settings")


@pytest.mark.asyncio
async def test_a_blocked_connectors_settings_say_what_the_page_says(world):
    _publish("1.0.0")
    world.install()
    _publish("1.0.0", blocked=("1.0.0",))
    app = _Host()
    async with app.run_test(size=(160, 50)) as pilot:
        await _ready(app, pilot)
        app.push_screen(SettingsScreen("connector_madecloud"))
        panel = await _page(app, pilot)
        state = _said(panel, ".connector-state")
        assert "Made-up reason." in state
        assert "connector run" not in state
        assert not panel.query("#btn_madecloud_account_add")


@pytest.mark.asyncio
@pytest.mark.parametrize("size", SIZES)
async def test_a_settings_page_opens_with_what_stopped_the_connector(world, size):
    """Also when the first field gets the focus after the notice has appeared."""
    _publish("1.0.0")
    world.install()
    _publish("1.0.0", blocked=("1.0.0",))
    app = _Host()
    async with app.run_test(size=size) as pilot:
        await _ready(app, pilot)
        app.push_screen(SettingsScreen("connector_madecloud"))
        panel = await _page(app, pilot)
        state = panel.query_one(".connector-state", Static)

        def _in_first_field() -> bool:
            return app.focused is not None and panel in app.focused.ancestors

        await wait_until(lambda: _in_first_field() and state.region.height > 0)

        app.screen.set_focus(None)
        app.screen._focus_first_field(panel.PANEL_ID)
        await wait_until(_in_first_field)
        await pilot.pause()

        body = next(iter(panel.query(".panel-body")))
        assert body.scroll_offset.y == body.scroll_target_y == 0
        assert state.region.y >= body.region.y  # its first line, "Blocked on …", is in view


@pytest.mark.asyncio
async def test_an_update_is_hinted_at_on_the_settings_page(world):
    _publish("1.0.0")
    world.install()
    _publish("1.0.0", "1.1.0")
    app = _Host()
    async with app.run_test(size=(100, 30)) as pilot:
        await _ready(app, pilot)
        app.push_screen(SettingsScreen("connector_madecloud"))
        panel = await _page(app, pilot)
        state = _said(panel, ".connector-state")
        assert "1.1.0" in state and "See About this connector." in state


@pytest.mark.asyncio
async def test_missing_files_are_cured_by_installing_again(world):
    _publish("1.0.0")
    world.install()
    record = _record()
    app = _Host()
    import os

    os.remove(os.path.join(record.path, "connector.toml"))
    async with app.run_test(size=(100, 30)) as pilot:
        await _ready(app, pilot)
        app.push_screen(SettingsScreen("connector_madecloud"))
        panel = await _page(app, pilot)
        state = _said(panel, ".connector-state")
        assert "install it again" in state
        assert "servonaut connector remove madecloud --keep-settings" in state
        assert "connector run" not in state


@pytest.mark.asyncio
@pytest.mark.parametrize("size", SIZES)
async def test_the_remove_question_names_the_accounts(world, size):
    _publish("1.0.0")
    world.install()
    _save_account(panel="https://panel.example.test")
    world.market._manager.load()  # the app has one manager; this test two
    app = _Host()
    async with app.run_test(size=size) as pilot:
        await _ready(app, pilot)
        await pilot.press("d")
        await _on(app, ConfirmActionScreen)
        await pilot.pause()
        said = " ".join(_text(app).replace("│", " ").split())
        assert "(lab) with their saved passwords" in said
        assert _inside(app, app.screen.query_one("#btn_confirm"))


async def _typed_behind_the_page(app, pilot) -> ConnectorPanel:
    """A half-typed account, with the Connectors page on top of it."""
    await _ready(app, pilot)
    app.push_screen(SettingsScreen("connector_madecloud", add_account=True))
    panel = await _page(app, pilot)
    await wait_until(lambda: panel._accounts._form().display)
    _label(panel).value = "half"
    app.push_screen(ConnectorsScreen())
    await _ready(app, pilot)
    return panel


@pytest.mark.asyncio
async def test_a_removal_says_that_the_typed_account_was_not_saved(world):
    _publish("1.0.0")
    world.install()
    app = _Host()
    async with app.run_test(size=(160, 50)) as pilot:
        await _typed_behind_the_page(app, pilot)
        world.market.remove(_FAMILY)
        app.config_manager.load()
        app.pop_screen()
        await _on(app, SettingsScreen)
        await wait_until(lambda: not app.screen.query(ConnectorPanel))
        await wait_until(
            lambda: any("wasn't saved" in note.message for note in app._notifications)
        )
        # The notice comes first, then the pages are built again.
        await wait_until(lambda: not app.screen.query("#navbtn_connector_madecloud"))
        # The page it fell back to has finished loading.
        await wait_until(
            lambda: getattr(app.screen._current_panel(), "_loaded", False)
        )
        await pilot.pause()


@pytest.mark.asyncio
async def test_an_update_keeps_the_typed_account(world):
    _publish("1.0.0")
    world.install()
    app = _Host()
    async with app.run_test(size=(160, 50)) as pilot:
        old = await _typed_behind_the_page(app, pilot)
        _publish("1.0.0", "1.1.0")
        world.install()
        app.config_manager.load()
        app.pop_screen()
        await _on(app, SettingsScreen)
        await wait_until(
            lambda: bool(app.screen.query(ConnectorPanel))
            and app.screen.query_one(ConnectorPanel) is not old
        )
        panel = await _page(app, pilot)
        await wait_until(lambda: panel._accounts._form().display and _label(panel).value == "half")
        assert "version 1.1.0" in _said(panel, ".connector-about")


@pytest.mark.asyncio
async def test_demo_mode_hides_account_labels_on_both_pages(world):
    _publish("1.0.0")
    world.install()
    _save_account(panel="https://panel.example.test")
    world.market._manager.load()  # the app has one manager; this test two
    app = _Host()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _ready(app, pilot)
        app.demo_mode, app.redaction_service = True, RedactionService()
        screen.refresh_after_demo_toggle()
        await pilot.pause()
        assert "(lab)" not in _words(app)
        await pilot.press("enter")
        await _on(app, ConnectorDetailsScreen)
        await pilot.pause()
        assert "(lab)" not in _words(app)
        await pilot.press("escape")
        await _ready(app, pilot)
        await pilot.press("d")
        await _on(app, ConfirmActionScreen)
        await pilot.pause()
        assert "(lab)" not in _text(app)


def test_what_was_typed_is_not_in_the_repr():
    typed = TypedForm(None, "lab", {"token": "made-up-token-value"}, frozenset(("token",)))
    assert "made-up-token-value" not in repr(typed)


@pytest.mark.asyncio
async def test_an_update_keeps_the_unsaved_switch(world):
    _publish("1.0.0")
    world.install()
    app = _Host()
    async with app.run_test(size=(160, 50)) as pilot:
        await _ready(app, pilot)
        app.push_screen(SettingsScreen("connector_madecloud"))
        old = await _page(app, pilot)
        old.query_one("#connector_madecloud_enabled", Switch).value = False
        await pilot.pause()
        app.push_screen(ConnectorsScreen())
        await _ready(app, pilot)
        _publish("1.0.0", "1.1.0")
        world.install()
        app.config_manager.load()
        app.pop_screen()
        await _on(app, SettingsScreen)
        await wait_until(
            lambda: bool(app.screen.query(ConnectorPanel))
            and app.screen.query_one(ConnectorPanel) is not old
        )
        panel = await _page(app, pilot)
        await wait_until(
            lambda: not panel.query_one("#connector_madecloud_enabled", Switch).value
        )
        assert panel.has_unsaved_changes()


@pytest.mark.asyncio
async def test_what_no_longer_fits_is_said(world):
    _publish("1.0.0")
    world.install()
    app = _Host()
    async with app.run_test(size=(160, 50)) as pilot:
        await _ready(app, pilot)
        app.push_screen(SettingsScreen("connector_madecloud"))
        panel = await _page(app, pilot)
        gone = TypedForm("no-such-account", "lab", {})
        assert panel._accounts.restore_form(gone) == ACCOUNT_GONE
        dropped = TypedForm(None, "lab", {"no_such_field": "half"})
        panel._restore_typed(dropped)
        await wait_until(
            lambda: any("no longer fits" in note.message for note in app._notifications)
        )
        assert panel._accounts.restore_form(dropped) == PARTLY
        assert _label(panel).value == "lab"
