"""ButtonKeysMixin presses a button as a click would, and only when a click could."""

from __future__ import annotations

import pytest
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal
from textual.screen import ModalScreen, Screen
from textual.widget import Widget
from textual.widgets import Button, Input

from servonaut.screens._button_keys import ButtonKeysMixin


class _KeyScreen(ButtonKeysMixin, Screen):
    BINDINGS = [
        Binding("n", "press_button('add')", "Add"),
        Binding("m", "press_button('missing')", "Missing"),
        Binding("h", "press_button('hidden')", "Hidden"),
        Binding("d", "press_button('off')", "Off"),
        Binding("c", "press_button('in_hidden')", "In hidden"),
        Binding("e", "press_button('in_off')", "In disabled"),
        Binding("x", "press_button('form_a')", "A"),
        Binding("x", "press_button('form_b')", "B"),
        Binding("ctrl+s", "press_button('save')", "Save"),
    ]

    def __init__(self) -> None:
        super().__init__()
        self.pressed: list[str | None] = []

    def compose(self) -> ComposeResult:
        yield Input(id="field")
        yield Button("Add", id="add")
        hidden = Button("Hidden", id="hidden")
        hidden.display = False
        yield hidden
        yield Button("Off", id="off", disabled=True)
        box = Horizontal(Button("In hidden", id="in_hidden"))
        box.display = False
        yield box
        yield Horizontal(Button("In off", id="in_off"), disabled=True)
        yield Button("A", id="form_a")
        yield Button("B", id="form_b")
        yield Button("Save", id="save")

    def on_mount(self) -> None:
        self.query_one("#form_a").display = False

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.pressed.append(event.button.id)


class _KeyApp(App):
    def on_mount(self) -> None:
        self.push_screen(_KeyScreen())


@pytest.mark.asyncio
async def test_key_presses_the_button_once_like_a_click() -> None:
    app = _KeyApp()
    async with app.run_test(size=(80, 60)) as pilot:
        screen = app.screen
        screen.set_focus(None)
        await pilot.press("n")
        assert screen.pressed == ["add"]
        await pilot.pause(0.4)  # let the first press finish its active flash
        await pilot.click("#add")
        await pilot.pause()
        assert screen.pressed == ["add", "add"]


@pytest.mark.asyncio
@pytest.mark.parametrize("key", ["m", "h", "d", "c", "e"])
async def test_key_is_a_no_op_when_the_button_cannot_be_clicked(key: str) -> None:
    app = _KeyApp()
    async with app.run_test() as pilot:
        screen = app.screen
        screen.set_focus(None)
        await pilot.press(key)
        assert screen.pressed == []


@pytest.mark.asyncio
async def test_same_key_presses_whichever_button_is_displayed() -> None:
    app = _KeyApp()
    async with app.run_test() as pilot:
        screen = app.screen
        screen.set_focus(None)
        await pilot.press("x")
        assert screen.pressed == ["form_b"]
        screen.query_one("#form_a").display = True
        screen.query_one("#form_b").display = False
        await pilot.press("x")
        assert screen.pressed == ["form_b", "form_a"]


@pytest.mark.asyncio
async def test_printable_key_types_in_a_field_and_ctrl_key_presses() -> None:
    app = _KeyApp()
    async with app.run_test() as pilot:
        screen = app.screen
        field = screen.query_one(Input)
        field.focus()
        await pilot.pause()
        await pilot.press("n")
        assert field.value == "n" and screen.pressed == []
        await pilot.press("ctrl+s")
        assert screen.pressed == ["save"]


@pytest.mark.asyncio
async def test_no_op_while_a_modal_is_on_top() -> None:
    app = _KeyApp()
    async with app.run_test() as pilot:
        screen = app.screen
        assert isinstance(screen, _KeyScreen)
        await app.push_screen(ModalScreen())
        await pilot.pause()
        screen.action_press_button("add")
        assert screen.pressed == []
        assert screen.pressable_button("add") is None


@pytest.mark.asyncio
async def test_check_action_reports_unavailable_buttons_as_hidden() -> None:
    app = _KeyApp()
    async with app.run_test() as pilot:
        screen = app.screen
        screen.set_focus(None)
        await pilot.pause()
        assert screen.check_action("press_button", ("add",)) is True
        assert screen.check_action("press_button", ("off",)) is False


class _KeyWidget(ButtonKeysMixin, Widget):
    BINDINGS = [Binding("n", "press_button('inner')", "Inner")]
    can_focus = True

    def __init__(self) -> None:
        super().__init__()
        self.pressed: list[str | None] = []

    def compose(self) -> ComposeResult:
        yield Button("Inner", id="inner")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.pressed.append(event.button.id)


class _WidgetApp(App):
    def compose(self) -> ComposeResult:
        yield _KeyWidget()


@pytest.mark.asyncio
async def test_mixin_works_on_a_plain_widget() -> None:
    app = _WidgetApp()
    async with app.run_test() as pilot:
        widget = app.query_one(_KeyWidget)
        widget.focus()
        await pilot.pause()
        await pilot.press("n")
        assert widget.pressed == ["inner"]


@pytest.mark.asyncio
async def test_lookup_follows_a_button_that_is_replaced_or_removed() -> None:
    """The remembered button is checked on every lookup, so a stale one is never pressed."""
    app = _KeyApp()
    async with app.run_test() as pilot:
        screen = app.screen
        screen.set_focus(None)
        await pilot.pause()
        first = screen.pressable_button("add")
        assert first is not None and first.id == "add"
        # The same button again, without a new search.
        assert screen.pressable_button("add") is first

        # Removed and mounted anew (a recompose does this): the new one is found.
        await first.remove()
        replacement = Button("Add", id="add")
        await screen.mount(replacement)
        await pilot.pause()
        assert screen.pressable_button("add") is replacement

        # Removed without a replacement: nothing to press.
        await replacement.remove()
        await pilot.pause()
        assert screen.pressable_button("add") is None
        assert screen.check_action("press_button", ("add",)) is False
