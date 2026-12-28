"""Tests for KeyManagementScreen instance override removal confirmation."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from textual.app import App
from textual.widgets import Button, DataTable, Input, Static
from textual.worker import WorkerState

from servonaut.screens.confirm_action import ConfirmActionScreen
from servonaut.screens.key_management import KeyManagementScreen
from servonaut.styles import CSS_FILES
from tests._async_bounds import wait_until
from tests._native_actions import click_action


class _KeyHostApp(App):
    CSS_PATH = CSS_FILES

    def __init__(self, instance_keys: dict[str, str]) -> None:
        super().__init__()
        self.demo_mode = False
        self.redaction_service = None
        self.config = SimpleNamespace(default_key="", instance_keys=dict(instance_keys))
        self.saved_configs: list[object] = []
        self.config_manager = MagicMock()
        self.config_manager.get.side_effect = lambda: self.config
        self.config_manager.save.side_effect = self.saved_configs.append
        self.ssh_service = MagicMock()
        self.ssh_service.check_ssh_agent.return_value = True
        self.ssh_service.list_available_keys.return_value = []
        self.notifications: list[tuple[str, str | None]] = []
        self.screen_under_test = KeyManagementScreen()

    def on_mount(self) -> None:
        self.push_screen(self.screen_under_test)

    def notify(self, message: str, *, severity: str | None = None, **kwargs: object) -> None:
        self.notifications.append((str(message), severity))


async def _open_remove_dialog(app: _KeyHostApp, pilot) -> KeyManagementScreen:
    await wait_until(lambda: isinstance(app.screen, KeyManagementScreen))
    screen = app.screen_under_test
    await wait_until(
        lambda: bool(screen.query("#btn_remove_mapping"))
        and not screen.query_one("#btn_remove_mapping", Button).disabled
    )
    await click_action(pilot, "#btn_remove_mapping")
    await wait_until(
        lambda: isinstance(app.screen, ConfirmActionScreen)
        and bool(app.screen.query("#confirm_input"))
        and bool(app.screen.query("#btn_confirm"))
    )
    return screen


async def _confirm_dialog(app: _KeyHostApp, pilot) -> None:
    await wait_until(
        lambda: isinstance(app.screen, ConfirmActionScreen)
        and bool(app.screen.query("#confirm_input"))
        and bool(app.screen.query("#btn_confirm"))
    )
    modal = app.screen
    assert isinstance(modal, ConfirmActionScreen)
    confirm_input = modal.query_one("#confirm_input", Input)
    confirm_input.value = "remove"
    await wait_until(lambda: not modal.query_one("#btn_confirm", Button).disabled)
    await click_action(pilot, "#btn_confirm")
    await wait_until(lambda: isinstance(app.screen, KeyManagementScreen))


@pytest.mark.asyncio
async def test_remove_mapping_still_removes_after_table_reload_while_confirm_open() -> None:
    app = _KeyHostApp({"i-0123456789abcdef0": "~/.ssh/web_key.pem"})
    async with app.run_test(size=(140, 44)) as pilot:
        screen = await _open_remove_dialog(app, pilot)
        # Reloading the overrides table replaces every DataTable RowKey.
        screen.refresh_after_demo_toggle()
        await _confirm_dialog(app, pilot)

        assert "i-0123456789abcdef0" not in app.config.instance_keys
        assert len(app.saved_configs) == 1
        assert screen.query_one("#btn_remove_mapping", Button).disabled is True
        assert any(
            severity == "information" and "Removed key mapping" in msg
            for msg, severity in app.notifications
        )


@pytest.mark.asyncio
async def test_remove_mapping_notifies_when_override_disappeared_before_confirm() -> None:
    app = _KeyHostApp({"i-0123456789abcdef0": "~/.ssh/web_key.pem"})
    async with app.run_test(size=(140, 44)) as pilot:
        screen = await _open_remove_dialog(app, pilot)
        app.config.instance_keys.clear()
        screen._load_instance_mappings()
        await _confirm_dialog(app, pilot)

        assert app.saved_configs == []
        assert screen.query_one("#instance_keys_table", DataTable).row_count == 1
        assert any(
            severity == "warning" and "i-0123456789abcdef0" in msg
            for msg, severity in app.notifications
        )


@pytest.mark.asyncio
async def test_a_name_with_square_brackets_is_shown_as_typed_when_its_override_is_removed() -> None:
    app = _KeyHostApp({"web [blue]": "~/.ssh/[web].pem"})
    async with app.run_test(size=(140, 44)) as pilot:
        screen = await _open_remove_dialog(app, pilot)
        row = screen.query_one("#instance_keys_table", DataTable).get_row_at(0)
        assert [str(cell) for cell in row] == ["web [blue]", "~/.ssh/[web].pem"]
        assert any(
            "Use the default key for web [blue] again?" in str(text.render())
            for text in app.screen.query(Static)
        )
        await _confirm_dialog(app, pilot)
        assert ("Removed key mapping for web [blue]", "information") in app.notifications


@pytest.mark.asyncio
async def test_ctrl_s_with_the_default_key_field_focused_saves_like_set_default(tmp_path) -> None:
    # Set default refuses a path that does not exist, so the key must be a real file.
    key_file = tmp_path / "example_key"
    key_file.write_text("key")
    app = _KeyHostApp({})
    async with app.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: isinstance(app.screen, KeyManagementScreen))
        screen = app.screen_under_test
        field = screen.query_one("#input_default_key", Input)
        field.focus()
        field.value = str(key_file)
        await pilot.pause()
        await pilot.press("ctrl+s")
        await wait_until(lambda: app.ssh_service.set_default_key.called)
        app.ssh_service.set_default_key.assert_called_once()


@pytest.mark.asyncio
async def test_a_letter_key_is_typed_and_the_delete_button_stays_keyless() -> None:
    app = _KeyHostApp({})
    async with app.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: isinstance(app.screen, KeyManagementScreen))
        field = app.screen_under_test.query_one("#input_mapping_key", Input)
        field.focus()
        await pilot.press("r", "d")
        assert field.value == "rd"
        remove = app.screen_under_test.query_one("#btn_remove_mapping", Button)
        assert not any(
            "press_button" in binding.action and "btn_remove_mapping" in binding.action
            for binding in KeyManagementScreen.BINDINGS
        )
        assert remove.label.plain.endswith("Del▌")


@pytest.mark.asyncio
@pytest.mark.parametrize("states, said", [
    ((WorkerState.PENDING, WorkerState.RUNNING, WorkerState.SUCCESS), 1),
    ((WorkerState.CANCELLED,), 0),
])
async def test_an_added_key_is_reported_once_and_a_replaced_job_not_at_all(states, said) -> None:
    app = _KeyHostApp({})
    async with app.run_test(headless=True) as pilot:
        await pilot.pause()
        app.notifications.clear()
        ended = SimpleNamespace(name="add_key", is_finished=True, error=None, result=True)
        for state in states:
            app.screen_under_test.on_worker_state_changed(SimpleNamespace(worker=ended, state=state))
        messages = [message for message, _severity in app.notifications]
    assert messages == ["Key added to SSH agent successfully"] * said
