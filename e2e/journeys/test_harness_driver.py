"""Self-tests for the TUI driver's own observations and waits.

Each check drives a small app of its own, so it shows what the driver does
rather than what Servonaut does.
"""

from __future__ import annotations

import contextvars
from types import SimpleNamespace

import pytest
from rich.panel import Panel
from textual.app import App, ComposeResult
from textual.containers import Container, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Static

from e2e.harness.pilot import KEYS_KEPT, JourneyTimeout, TuiDriver

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]


class _Label(App):
    def compose(self) -> ComposeResult:
        # A Rich renderable, which Textual renders through the active app.
        yield Static(Panel("first draw"), id="label")


async def test_rendered_text_works_outside_the_apps_own_context(journey):
    app = _Label()
    async with app.run_test(size=(60, 10)) as pilot:
        t = TuiDriver(app, pilot, [], journey.staging)
        await t.wait_for_text("first draw")
        app.query_one("#label", Static).update(Panel("second draw"))
        # The desktop host runs the app in tasks of its own, so a journey
        # there reads the screen from a context without an active app, and
        # a widget not drawn since its last change is rendered right here.
        text = contextvars.Context().run(t.rendered_text)
        assert "second draw" in text


class _Card(App):
    """Mounts a card whose button only joins the screen when the card mounts."""

    def __init__(self) -> None:
        super().__init__()
        self.pressed: list[str] = []

    def compose(self) -> ComposeResult:
        yield VerticalScroll(id="body")

    def show_card(self) -> None:
        self.query_one("#body").mount(Container(Button("Go", id="go")))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.pressed.append(event.button.id or "")


async def test_a_click_waits_for_a_button_mounted_with_its_card(journey):
    app = _Card()
    async with app.run_test(size=(60, 10)) as pilot:
        t = TuiDriver(app, pilot, [], journey.staging)
        app.show_card()
        button = await t.wait_for_widget("#go", Button)
        assert button.is_mounted
        await t.click("#go")
        await t.wait_until(lambda: app.pressed == ["go"], desc="the press")


async def test_a_click_on_a_hidden_widget_fails_at_once(journey):
    app = _Card()
    async with app.run_test(size=(60, 10)) as pilot:
        t = TuiDriver(app, pilot, [], journey.staging)
        app.show_card()
        button = await t.wait_for_widget("#go", Button)
        button.display = False
        with pytest.raises(AssertionError, match="is hidden"):
            await t.click("#go")


class _Dialog(ModalScreen[None]):
    DEFAULT_CSS = """
    _Dialog { align: center middle; }
    _Dialog > Container { width: 30; height: 3; }
    """

    def compose(self) -> ComposeResult:
        yield Container(Static("Delete the server?"))


class _Behind(App):
    def compose(self) -> ComposeResult:
        yield Static("Server name: web-2")


async def test_screen_only_text_leaves_out_the_screen_behind_a_modal(journey):
    app = _Behind()
    async with app.run_test(size=(60, 12)) as pilot:
        t = TuiDriver(app, pilot, [], journey.staging)
        app.push_screen(_Dialog())
        await t.wait_for_screen("_Dialog")
        everything = await t.wait_for_text("Delete the server?", "Server name: web-2")
        own = await t.wait_for_text("Delete the server?", screen_only=True)
        assert "web-2" in everything
        assert "web-2" not in own


class _Form(App):
    def compose(self) -> ComposeResult:
        yield Input(id="name")
        yield Input(id="passphrase", password=True)


async def test_a_timeout_names_the_focus_and_the_last_keys(journey):
    app = _Form()
    async with app.run_test(size=(60, 10)) as pilot:
        t = TuiDriver(app, pilot, [], journey.staging)
        app.query_one("#name", Input).focus()
        await t.type("x" * KEYS_KEPT + "web")
        await pilot.press("tab")  # sent past the driver: noted all the same
        await t.type("zq")

        with pytest.raises(JourneyTimeout) as caught:
            await t.wait_until(lambda: False, timeout=0.1, desc="nothing")

    message = str(caught.value)
    assert "focus=Input#passphrase" in message
    # What went into the password field is not told, and only the last keys are.
    kept = ["x"] * (KEYS_KEPT - 6) + ["w", "e", "b", "tab", "*", "*"]
    assert f"last_keys={kept}" in message


async def test_a_pilot_that_presses_no_keys_still_gets_a_timeout_message(journey):
    """The desktop driver: its input comes from the browser."""
    app = _Form()
    async with app.run_test(size=(60, 10)) as pilot:
        t = TuiDriver(app, SimpleNamespace(pause=pilot.pause), [], journey.staging)
        app.query_one("#name", Input).focus()

        with pytest.raises(JourneyTimeout, match=r"focus=Input#name last_keys=\[\]"):
            await t.wait_until(lambda: False, timeout=0.1, desc="nothing")
