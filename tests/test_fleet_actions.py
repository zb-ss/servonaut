"""The server list's actions: fixed names, one definition for the key, the footer and the buttons."""

from __future__ import annotations

import re

import pytest
from textual.widgets import Button, Input

from servonaut.screens._fleet_actions import (
    FLEET_ACTIONS, FOOTER_ORDER, INSPECTOR_ACTIONS, action_of_button, fleet_action,
)
from servonaut.screens.instance_list import FleetChip, InstanceListScreen
from servonaut.widgets.action_button import label_words
from tests._async_bounds import wait_until
from tests.test_fleet_focus_and_footer import _FleetHost

pytestmark = pytest.mark.usefixtures("navigation_open")

# What each button does: button id -> the screen's method.
_BUTTONS = {
    "btn_empty_add_custom": "action_add_custom_server",
    "btn_empty_cloud_settings": "action_cloud_settings",
    "btn_empty_teams": "action_open_teams",
    "fleet_refresh": "action_refresh",
    "fleet_btn_actions": "action_select_instance",
    "fleet_btn_ssh": "action_ssh_connect",
    "fleet_btn_files": "action_open_files",
    "fleet_btn_console": "action_open_console",
    "fleet_btn_logs": "action_follow_log",
    "fleet_btn_ai": "action_ai_analysis",
    "fleet_btn_memory": "action_open_memory",
    "fleet_add_server": "action_add_server",
    "fleet_copy_row": "action_copy_row",
    "fleet_copy_row_line": "action_copy_row",
}


def test_the_names_are_fixed() -> None:
    """A name stands for one action for good: add names here, never rename or reuse one."""
    assert {action.id for action in FLEET_ACTIONS} == {
        "clear_filters", "add_custom_server", "open_cloud_settings", "open_teams", "refresh_servers",
        "search", "filter_state", "filter_provider", "read_notices", "open_server", "connect_ssh",
        "open_files", "open_console", "follow_log", "open_ai_analysis", "open_memory",
        "scan_databases", "set_bitwarden_key", "bind_vault_key", "add_server", "verify_ssh",
        "copy_summary", "copy_value", "accept_memory_prompt", "dismiss_memory_prompt",
        "cancel_slow_providers",
    }
    assert len({action.id for action in FLEET_ACTIONS}) == len(FLEET_ACTIONS)
    assert all(re.fullmatch(r"[a-z][a-z0-9_]*", action.id) for action in FLEET_ACTIONS)


def test_no_two_actions_share_a_key_or_a_button() -> None:
    keys = [binding.key for action in FLEET_ACTIONS for binding in action.bindings()]
    buttons = [button for action in FLEET_ACTIONS for button in action.buttons]
    assert len(set(keys)) == len(keys) and len(set(buttons)) == len(buttons)


def test_every_action_does_something() -> None:
    for action in FLEET_ACTIONS:
        assert action.method or action.only_by_button, action.id
        assert action.buttons or not action.only_by_button, action.id
        if action.method:
            assert callable(getattr(InstanceListScreen, f"action_{action.method}")), action.id


def test_the_footer_ranks_exactly_the_actions_it_lists() -> None:
    assert len(set(FOOTER_ORDER)) == len(FOOTER_ORDER)
    assert set(FOOTER_ORDER) == {action.id for action in FLEET_ACTIONS if action.in_footer}
    assert set(INSPECTOR_ACTIONS) <= set(FOOTER_ORDER)


def test_a_button_without_a_name_is_no_action() -> None:
    assert action_of_button("something_else") is None
    assert action_of_button(None) is None


@pytest.mark.asyncio
async def test_every_button_of_the_list_is_a_named_action() -> None:
    app = _FleetHost()
    async with app.run_test(size=(160, 50)):
        screen = app.screen
        buttons = [
            button for button in screen.query("#instance_list_container Button, #fleet-bottom Button")
            if not isinstance(button, FleetChip) or button.id == "chip_state_all"
        ]
        found = {}
        for button in buttons:
            action = action_of_button(button.id)
            assert action is not None, button.id
            found[button.id] = action
            if not isinstance(button, FleetChip):
                assert label_words(button) == action.label, button.id
                cap = button.label.plain[len(action.label):]
                assert re.sub(r"[\W_]", "", cap) == action.key, button.id
                assert button.variant == action.role, button.id
        # The two memory buttons are there only while the tip is shown.
        drawn = {b for a in FLEET_ACTIONS for b in a.buttons} - set(found)
        assert drawn <= {"memory_prompt_accept", "memory_prompt_dismiss"}


@pytest.mark.asyncio
async def test_a_press_runs_the_action_even_while_typing(monkeypatch: pytest.MonkeyPatch) -> None:
    """The search box holds the letter keys back; it must not hold a button back."""
    assert set(_BUTTONS) == {b for action in FLEET_ACTIONS if action.method for b in action.buttons}
    ran: list[str] = []
    for method in set(_BUTTONS.values()):
        monkeypatch.setattr(InstanceListScreen, method, lambda _self, name=method: ran.append(name))
    app = _FleetHost()
    async with app.run_test(size=(160, 50)):
        search = app.screen.query_one("#search_input", Input)
        search.focus()
        await wait_until(lambda: app.focused is search)
        for button_id, method in _BUTTONS.items():
            ran.clear()
            button = app.screen.query_one(f"#{button_id}", Button)
            button.disabled, button.display = False, True
            button.press()
            await wait_until(lambda: bool(ran))
            assert ran == [method], button_id


@pytest.mark.asyncio
@pytest.mark.parametrize("name", ["add_custom_server", "open_cloud_settings", "open_teams"])
async def test_the_empty_list_shows_its_keys_and_they_work_only_there(
    name: str, monkeypatch: pytest.MonkeyPatch,
) -> None:
    action = fleet_action(name)
    ran: list[str] = []
    monkeypatch.setattr(InstanceListScreen, f"action_{action.method}", lambda _self: ran.append(name))
    app = _FleetHost()
    async with app.run_test(size=(160, 50)) as pilot:
        card = app.screen.query_one("#empty_fleet_card")
        button = app.screen.query_one(f"#{action.buttons[0]}", Button)
        button.display = True
        assert not card.display
        await pilot.press(action.key)
        await pilot.pause()
        assert ran == []
        card.display = True
        await wait_until(lambda: button.region.width > 0)
        assert action.key in button.label.plain[len(action.label):]
        await pilot.press(action.key)
        await wait_until(lambda: ran == [name])
