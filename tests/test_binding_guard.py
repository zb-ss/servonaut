"""The binding guard compares an action by name and parameters."""

from __future__ import annotations

import pytest
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.screen import Screen
from textual.widgets import Button, Input

from servonaut.screens._binding_guard import binding_matches, check_action_passthrough


class _GuardScreen(Screen):
    BINDINGS = [
        Binding("n", "press_button('a')", "A"),
        Binding("ctrl+s", "press_button('b')", "B"),
        Binding("y", "copy", "Copy"),
    ]

    def __init__(self) -> None:
        super().__init__()
        self.pressed: list[str | None] = []

    def compose(self) -> ComposeResult:
        yield Input(id="field")
        yield Button("A", id="a")
        yield Button("B", id="b")

    def action_press_button(self, button_id: str) -> None:
        self.query_one(f"#{button_id}", Button).press()

    def action_copy(self) -> None:
        self.pressed.append("copy")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.pressed.append(event.button.id)

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        return check_action_passthrough(self, action, parameters)


class _GuardApp(App):
    def on_mount(self) -> None:
        self.push_screen(_GuardScreen())


def test_binding_matches_parses_parameters() -> None:
    assert binding_matches("press_button('a')", "press_button", ("a",))
    assert not binding_matches("press_button('a')", "press_button", ("b",))
    assert not binding_matches("press_button('a')", "press_button")
    assert binding_matches("copy", "copy", ())
    assert not binding_matches("copy", "copy", ("x",))


def test_binding_matches_ignores_namespaced_actions() -> None:
    assert not binding_matches("app.quit", "quit", ())


def test_binding_matches_falls_back_to_the_string_for_unparsable_actions() -> None:
    assert binding_matches("not an action(", "not an action(", ())


@pytest.mark.asyncio
async def test_printable_press_button_is_held_back_while_typing() -> None:
    app = _GuardApp()
    async with app.run_test() as pilot:
        screen = app.screen
        assert isinstance(screen, _GuardScreen)
        screen.query_one(Input).focus()
        await pilot.pause()
        assert check_action_passthrough(screen, "press_button", ("a",)) is None
        assert check_action_passthrough(screen, "press_button", ("b",)) is True
        assert check_action_passthrough(screen, "copy", ()) is None
        screen.set_focus(None)
        assert check_action_passthrough(screen, "press_button", ("a",)) is True
        assert check_action_passthrough(screen, "copy", ()) is True


@pytest.mark.asyncio
async def test_printable_key_types_and_ctrl_key_presses() -> None:
    app = _GuardApp()
    async with app.run_test() as pilot:
        screen = app.screen
        assert isinstance(screen, _GuardScreen)
        field = screen.query_one(Input)
        field.focus()
        await pilot.pause()
        await pilot.press("n")
        assert field.value == "n"
        assert screen.pressed == []
        await pilot.press("ctrl+s")
        assert screen.pressed == ["b"]


class _TupleScreen(Screen):
    BINDINGS = [("n", "press_button('a')", "A"), ("ctrl+s", "press_button('b')", "B")]

    def compose(self) -> ComposeResult:
        yield Input()


@pytest.mark.asyncio
async def test_tuple_style_bindings_are_compared_too() -> None:
    class _TupleApp(App):
        def on_mount(self) -> None:
            self.push_screen(_TupleScreen())

    app = _TupleApp()
    async with app.run_test() as pilot:
        screen = app.screen
        screen.query_one(Input).focus()
        await pilot.pause()
        assert check_action_passthrough(screen, "press_button", ("a",)) is None
        assert check_action_passthrough(screen, "press_button", ("b",)) is True
