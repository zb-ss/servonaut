"""A button and the key printed on it run the same action; outside text stays literal."""

from __future__ import annotations

import pytest
from textual.app import App, ComposeResult
from textual.widgets import DataTable, Input, Static

from servonaut.widgets.memory_prompt import MemoryPrompt
from tests.test_selection_copy import clipboard as clipboard
from tests.test_memory_summary_ui import _INSTANCE, _MemorySummaryApp
from tests.test_workspace_security_reflow import (
    _SecurityHost,
    _fake_boundaries as _fake_boundaries,
    _opener,
)


@pytest.mark.asyncio
async def test_ip_ban_enter_in_the_table_and_the_button_use_the_selected_address() -> None:
    app = _SecurityHost(True)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _opener("ban")(app, pilot)
        table = screen.query_one("#banned_table", DataTable)
        field = screen.query_one("#ip_input", Input)
        table.focus()
        table.move_cursor(row=1)
        await pilot.pause()
        assert field.value == ""
        await pilot.press("enter")
        await pilot.pause()
        assert field.value == "8.8.8.8"

        field.value = ""
        table.move_cursor(row=0)
        await pilot.pause()
        assert await pilot.click("#ip_ban_use_selected")
        await pilot.pause()
        assert field.value == "1.1.1.1"


@pytest.mark.asyncio
async def test_server_memory_opens_for_a_markup_like_server_name(monkeypatch) -> None:
    hostile = "a [link=  x\\"
    monkeypatch.setitem(_INSTANCE, "name", hostile)
    app = _MemorySummaryApp()
    async with app.run_test(headless=True) as pilot:
        await pilot.pause(0.2)
        title = app.screen.query_one("#memory-title", Static)
        assert title.content.plain == f"Server memory: {hostile}"


class _PromptHost(App):
    def __init__(self) -> None:
        super().__init__()
        self.calls: list[str] = []

    def compose(self) -> ComposeResult:
        yield MemoryPrompt({"id": "i-1", "name": "web-1"})


@pytest.fixture
def prompt_calls(monkeypatch):
    calls: list[str] = []
    monkeypatch.setattr(MemoryPrompt, "_dispatch_build", lambda self: calls.append("build"))
    monkeypatch.setattr(MemoryPrompt, "_increment_dismissal", lambda self: calls.append("dismiss"))
    return calls


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("how", "expected"),
    [
        ("click-build", "build"), ("key-B", "build"),
        ("click-dismiss", "dismiss"), ("key-N", "dismiss"),
    ],
)
async def test_memory_prompt_buttons_and_keys_run_the_same_actions(
    prompt_calls, how: str, expected: str,
) -> None:
    app = _PromptHost()
    async with app.run_test(size=(100, 30)) as pilot:
        prompt = app.query_one(MemoryPrompt)
        if how.startswith("click"):
            target = "#memory_prompt_accept" if how == "click-build" else "#memory_prompt_dismiss"
            assert await pilot.click(target)
        else:
            prompt.focus()
            await pilot.press(how[-1])
        await pilot.pause()
        assert prompt_calls == [expected]


@pytest.mark.asyncio
async def test_ip_ban_row_click_keeps_typed_text_and_y_still_copies(clipboard) -> None:
    app = _SecurityHost(True)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _opener("ban")(app, pilot)
        field = screen.query_one("#ip_input", Input)
        table = screen.query_one("#banned_table", DataTable)
        field.value = "203"
        field.focus()
        await pilot.pause()
        # A click on a row only moves the cursor; the typed address survives.
        assert await pilot.click("#banned_table", offset=(2, 2))
        await pilot.pause()
        assert field.value == "203"
        assert app.focused is table
        await pilot.press("y")
        await pilot.pause()
        assert field.value == "203"
        assert clipboard.calls == ["8.8.8.8/32"]


@pytest.mark.asyncio
async def test_ip_ban_enter_still_works_after_row_clicks_and_arrow_keys() -> None:
    app = _SecurityHost(True)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _opener("ban")(app, pilot)
        field = screen.query_one("#ip_input", Input)
        assert await pilot.click("#banned_table", offset=(2, 2))
        await pilot.pause()
        assert field.value == ""
        await pilot.press("enter")
        await pilot.pause()
        assert field.value == "8.8.8.8"

        field.value = ""
        screen.query_one("#banned_table", DataTable).focus()
        await pilot.press("up", "enter")
        await pilot.pause()
        assert field.value == "1.1.1.1"
        field.value = ""
        screen.query_one("#banned_table", DataTable).focus()
        await pilot.press("down", "enter")
        await pilot.pause()
        assert field.value == "8.8.8.8"


@pytest.mark.usefixtures("navigation_open")
@pytest.mark.asyncio
@pytest.mark.parametrize("key, expected", [("B", "build"), ("N", "dismiss")])
async def test_banner_keys_work_from_the_fleet_table(monkeypatch, key, expected) -> None:
    from textual.widgets import Input

    from servonaut.screens.instance_list import InstanceListScreen
    from servonaut.widgets.instance_table import InstanceTable
    from tests.test_fleet_focus_and_footer import _FleetHost, _open_fleet

    calls: list[str] = []
    monkeypatch.setattr(MemoryPrompt, "_dispatch_build", lambda self: calls.append("build"))
    monkeypatch.setattr(MemoryPrompt, "_increment_dismissal", lambda self: calls.append("dismiss"))
    monkeypatch.setattr(InstanceListScreen, "action_copy_row", lambda self: calls.append("copy"))
    monkeypatch.setattr(InstanceListScreen, "action_add_server", lambda self: calls.append("add"))
    app = _FleetHost()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _open_fleet(pilot)
        container = screen.query_one("#instance_list_container")
        await container.mount(
            MemoryPrompt({"id": "id-app-1", "name": "app-1"}),
            after=screen.query_one("#search_input"),
        )
        table = screen.query_one(InstanceTable)
        table.focus()
        await pilot.pause()
        await pilot.press("y", "n")  # the table's own keys keep their meaning
        await pilot.pause()
        assert calls == ["copy", "add"]
        calls.clear()
        await pilot.press(key)
        await pilot.pause()
        assert calls == [expected]
        assert not screen.query(MemoryPrompt)
        # With the banner gone the keys do nothing.
        await pilot.press("B", "N")
        await pilot.pause()
        assert calls == [expected]
        # And a capital B typed in the search box is typed.
        search = screen.query_one("#search_input", Input)
        search.focus()
        await pilot.press("B")
        assert search.value == "B"
