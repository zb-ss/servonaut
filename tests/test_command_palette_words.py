"""The palette's own words come from the message catalogue, and match Textual's in English."""

from __future__ import annotations

import ast
import inspect
import textwrap

import pytest
from textual.app import App, SystemCommand
from textual.command import CommandList
from textual.widgets import Input

from servonaut.app import ServonautApp
from servonaut.widgets import command_palette
from servonaut.widgets.command_palette import CommandPalette, built_in_command
from tests._async_bounds import wait_until


class _PaletteApp(App):
    def action_command_palette(self) -> None:
        self.push_screen(CommandPalette.for_commands())

    def search_themes(self) -> None:
        self.push_screen(CommandPalette.for_themes())


def _placeholder(app: App) -> str:
    return app.screen.query_one(Input).placeholder


@pytest.mark.asyncio
async def test_the_palette_reads_as_textuals_own_does():
    """Same hint, same line for an empty result; a changed Textual fails here."""

    async def shown(app: App) -> tuple[str, str]:
        async with app.run_test(size=(100, 30)) as pilot:
            app.action_command_palette()
            await wait_until(lambda: app.screen.query(CommandList))
            hint = _placeholder(app)
            app.screen.query_one(Input).value = "zzqqzz"
            results = app.screen.query_one(CommandList)
            await wait_until(lambda: results.option_count == 1 and results.get_option_at_index(0).disabled)
            line = results.get_option_at_index(0)
            await pilot.pause()
            return hint, f"{line.id} {line.prompt.renderable.plain}"

    assert await shown(_PaletteApp()) == await shown(App())


@pytest.mark.asyncio
async def test_the_line_for_an_empty_result_is_ours(monkeypatch):
    monkeypatch.setattr(command_palette, "tr", lambda text, **_values: f"<{text}>")
    app = _PaletteApp()
    async with app.run_test(size=(100, 30)):
        app.search_themes()
        await wait_until(lambda: app.screen.query(CommandList))
        assert _placeholder(app) == "<Search for themes…>"
        app.screen.query_one(Input).value = "zzqqzz"
        results = app.screen.query_one(CommandList)
        await wait_until(lambda: results.option_count == 1 and results.get_option_at_index(0).disabled)
        assert results.get_option_at_index(0).prompt.renderable.plain == "<No matches found>"


def test_every_built_in_command_is_known():
    """A command that a new Textual adds, or renames, has to be added to our list."""
    source = ast.parse(textwrap.dedent(inspect.getsource(App.get_system_commands)))
    words = {
        argument.value
        for call in ast.walk(source)
        if isinstance(call, ast.Call) and getattr(call.func, "id", "") == "SystemCommand"
        for argument in call.args[:2]
    }
    assert words == set(command_palette._BUILT_IN_WORDS)


def test_a_built_in_command_keeps_what_it_does():
    entry = SystemCommand("Theme", "Change the current theme", print, discover=False)
    assert built_in_command(entry) == entry
    assert built_in_command(entry._replace(title="Brand new")).title == "Brand new"


def test_the_footer_entry_matches_textuals():
    """Our binding replaces the one Textual adds; key, action and English words are the same."""
    ours = [b for b in ServonautApp.BINDINGS if b.action == "command_palette"]
    theirs = [b for _key, b in App()._bindings if b.action == "command_palette"]
    assert ours == theirs
