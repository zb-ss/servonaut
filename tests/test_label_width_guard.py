"""A button too narrow for its label is drawn without one; it does not end the app."""
from __future__ import annotations

from pathlib import Path

import pytest
from textual.app import App, ComposeResult
from textual.content import Content
from textual.widgets import Button

from servonaut.config.manager import ConfigManager
from servonaut.config.schema import AppConfig, ConnectionProfile
from servonaut.utils import label_width_guard
from tests.test_settings_presentation import _Host, _ready

# Textual pads a button's label by one cell on each side.
_NO_ROOM_FOR_A_LABEL = 2


@pytest.fixture(autouse=True)
def installed_guard():
    label_width_guard.install()
    yield
    label_width_guard.install()


class _OneButton(App):
    CSS = "Button { min-width: 0; }"

    def __init__(self, width: int, height: str) -> None:
        super().__init__()
        self._size = (width, height)

    def compose(self) -> ComposeResult:
        button = Button("Remove")
        button.styles.width, button.styles.height = self._size
        yield button


@pytest.mark.asyncio
@pytest.mark.parametrize("height", ["auto", "3"])
@pytest.mark.parametrize("width", range(7))
async def test_a_button_of_any_width_is_drawn(width: int, height: str) -> None:
    app = _OneButton(width, height)
    async with app.run_test(size=(40, 12)) as pilot:
        await pilot.pause()
        assert app.query_one(Button).outer_size.width == width


@pytest.mark.asyncio
async def test_textual_itself_still_needs_the_guard() -> None:
    """When this fails, Textual draws such a button on its own: remove the guard."""
    label_width_guard.uninstall()
    with pytest.raises(ValueError, match="must not be zero"):
        async with _OneButton(_NO_ROOM_FOR_A_LABEL, "auto").run_test(size=(40, 12)) as pilot:
            await pilot.pause()


@pytest.mark.parametrize("width", [1, 3, 6, 40])
def test_text_with_room_is_wrapped_by_textual_unchanged(width: int) -> None:
    text = Content("Remove the profile")
    guarded = [line.content.plain for line in text._wrap_and_format(width)]
    label_width_guard.uninstall()
    assert guarded == [line.content.plain for line in text._wrap_and_format(width)]


def test_a_textual_without_the_method_is_left_alone(monkeypatch: pytest.MonkeyPatch) -> None:
    before = Content._wrap_and_format
    monkeypatch.setattr(label_width_guard, "_upstream_wrap", None)
    label_width_guard.uninstall()
    label_width_guard.install()
    assert Content._wrap_and_format is before


@pytest.mark.asyncio
async def test_connection_settings_survive_a_shrinking_window(tmp_path: Path) -> None:
    """Three buttons share a row under each table; the window decides their width."""
    manager = ConfigManager(config_path=tmp_path / "config.json")
    manager.save(AppConfig(connection_profiles=[ConnectionProfile("plain")]))
    manager.load()
    label_width_guard.uninstall()  # the app installs it by itself
    app = _Host(manager, "connections")
    async with app.run_test(size=(100, 30)) as pilot:
        await _ready(app, pilot)
        remove = app.screen.query_one("#btn_profile_remove", Button)

        # A scroll bar that comes and goes leaves no room only while measuring.
        await pilot.resize_terminal(50, 30)
        await pilot.pause()

        # Here the final width leaves no room, so the button is drawn with it.
        await pilot.resize_terminal(52, 30)
        remove.scroll_visible(animate=False, immediate=True)
        await pilot.pause()
        assert remove.content_size.width == _NO_ROOM_FOR_A_LABEL
        assert app.screen.find_widget(remove).visible_region == remove.region

        await pilot.resize_terminal(100, 30)
        await pilot.pause()
        assert remove.content_size.width > len("Remove")
