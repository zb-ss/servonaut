"""Names and messages with square brackets appear in full on real screens."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from textual.app import App
from textual.widgets import Button, DataTable, Input, Select, Static
from textual.widgets._toast import Toast

from servonaut.app import ServonautApp
from servonaut.config.manager import ConfigManager
from servonaut.config.schema import AppConfig, ConnectionProfile, ConnectionRule
from servonaut.screens.ai_conversations_screen import AIConversationsScreen
from servonaut.screens.ai_fallback_prompt_modal import AIFallbackPromptModal
from servonaut.screens.aws_manager import AWSManagerScreen
from servonaut.screens.bw_vault_manager import _BwRefServerPickerModal, _VaultTargetPickerModal
from servonaut.screens.settings.panels import ip_ban
from servonaut.screens.text_editor_modal import TextEditorModal
from servonaut.services.redaction_service import RedactionService
from servonaut.widgets.chat_panel import ChatPanel
from tests._account_fixtures import build_registry
from tests._async_bounds import wait_for_screen_ready, wait_until
from tests.test_aws_screens_multi_account import Host as AWSHost, _registry, ec2 as ec2
from tests.test_fleet_workspace_layout import _LayoutHost, _open_chat
from tests.test_selection_copy import clipboard as clipboard
from tests.test_settings_presentation import _Host, _ready
from tests.test_workspace_team import (
    _TeamApp,
    _inert_boundaries as _inert_boundaries,
    _open_teams,
    _ready as _team_loaded,
)
from tests.test_workspace_remaining_reflow import (
    _RemainingHost,
    _no_external_services as _no_external_services,
    _opener,
)

pytestmark = [pytest.mark.asyncio, pytest.mark.usefixtures("navigation_open")]

NAME = "[INFO] ok list[0]"
SIZE = (160, 50)


def _painted(app: App) -> str:
    return "\n".join(strip.text for strip in app.screen._compositor.render_strips())


def _toasts(app: App) -> list[str]:
    return [toast.render().plain for toast in app.screen.query(Toast)]


async def _wait_for_toast(app: App, message: str) -> None:
    await wait_until(lambda: any(message in shown for shown in _toasts(app)))


@pytest.fixture
def manager(tmp_path: Path) -> ConfigManager:
    manager = ConfigManager(config_path=tmp_path / "config.json")
    manager.save(AppConfig(
        connection_profiles=[ConnectionProfile(NAME)],
        connection_rules=[ConnectionRule("web", {"name_contains": "web"}, NAME)],
    ))
    manager.load()
    return manager


async def test_settings_table_status_line_title_and_toast(manager: ConfigManager) -> None:
    app = _Host(manager, "connections")
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        panel = await _ready(app, pilot)
        table = panel.query_one("#conn_profiles_table", DataTable)
        table.scroll_visible(animate=False, immediate=True)
        await wait_until(lambda: NAME in _painted(app))

        # A second profile with the same name is refused in the status line.
        panel.query_one("#btn_profile_add", Button).press()
        await wait_until(lambda: panel.query_one("#profile_form").display)
        panel.query_one("#pf_name", Input).value = NAME
        panel.query_one("#btn_profile_save", Button).press()
        status = panel.query_one("#status_connections", Static)
        expected = f"A profile named '{NAME}' already exists"
        await wait_until(lambda: str(status.render()) == expected)

        table.move_cursor(row=0)
        panel.query_one("#btn_profile_edit", Button).press()
        title = panel.query_one("#profile_form_title", Static)
        await wait_until(lambda: str(title.render()) == f"Edit Profile: {NAME}")

        panel.query_one("#btn_profile_remove", Button).press()
        await _wait_for_toast(app, f"Profile '{NAME}' is used by rule(s): web.")


async def test_conversation_cell_confirm_dialog_and_toast() -> None:
    app = _RemainingHost()
    app.chat_service.list_sessions.return_value = [{
        "id": "session-one", "title": NAME, "message_count": 2,
        "updated_at": "2026-01-01T00:00:00Z", "last_provider": NAME,
        "remote_conversation_id": None,
    }]
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        screen = AIConversationsScreen()
        await app.push_screen(screen, _opener)
        await wait_for_screen_ready(app, screen)
        # The title column and the provider column.
        await wait_until(lambda: _painted(app).count(NAME) == 2)

        screen.action_delete()
        await wait_until(lambda: app.screen is not screen)
        await wait_until(lambda: f"Permanently delete {NAME}?" in _painted(app))
        await pilot.press("y")
        await wait_until(lambda: app.screen is screen)
        await _wait_for_toast(app, f"Deleted: {NAME}")


async def test_dialog_text_and_button_label() -> None:
    app = App()
    async with app.run_test(size=SIZE) as pilot:
        modal = AIFallbackPromptModal(
            ["ollama"], title="Title " + NAME, body="Body " + NAME, keep_label="Keep " + NAME,
        )
        await app.push_screen(modal)
        await pilot.pause()
        for expected in ("Title " + NAME, "Body " + NAME, "Keep " + NAME):
            await wait_until(lambda: expected in _painted(app))


SERVER = "web[1]"


def _use_demo_mode(app: App) -> None:
    app.redaction_service = RedactionService()
    app._instances_pristine = [{"id": "server-one", "name": SERVER}]
    app.demo_mode = True


async def test_demo_mode_toast_replaces_a_bracketed_server_name() -> None:
    app = _RemainingHost()
    app.chat_service.list_sessions.return_value = [{
        "id": "session-one", "title": SERVER, "message_count": 2,
        "updated_at": "2026-01-01T00:00:00Z", "last_provider": "Example",
        "remote_conversation_id": None,
    }]
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        _use_demo_mode(app)
        screen = AIConversationsScreen()
        await app.push_screen(screen, _opener)
        await wait_for_screen_ready(app, screen)
        screen.action_delete()
        await wait_until(lambda: app.screen is not screen)
        await wait_until(lambda: "Permanently delete" in _painted(app))
        await pilot.press("y")
        await wait_until(lambda: app.screen is screen)
        await _wait_for_toast(app, "Deleted: ")

        assert not any(SERVER in shown for shown in _toasts(app))


class _DemoAWSHost(AWSHost):
    """The AWS host with the app's own demo-mode replacement."""

    redact_display_text = ServonautApp.redact_display_text
    _demo_known_identifiers = ServonautApp._demo_known_identifiers
    _fleet_generation = 0
    _demo_known_cache = None


async def test_demo_mode_aws_status_line_replaces_a_bracketed_server_name(ec2) -> None:
    ec2["staging"].last_fetch_error = f"could not describe {SERVER}: denied"
    app = _DemoAWSHost(_registry(), AWSManagerScreen)
    _use_demo_mode(app)
    async with app.run_test(size=SIZE):
        screen = await wait_for_screen_ready(app, AWSManagerScreen, required=("#aws_mgr_status",))
        status = screen.query_one("#aws_mgr_status", Static)
        await wait_until(lambda: "Refresh incomplete" in str(status.render()))

        assert SERVER not in str(status.render())
        assert "could not describe" in str(status.render())


async def test_security_group_option(manager: ConfigManager, monkeypatch) -> None:
    ec2_client = MagicMock()
    ec2_client.get_paginator.return_value.paginate.return_value = [
        {"SecurityGroups": [{"GroupId": "sg-1", "GroupName": NAME}]},
    ]
    monkeypatch.setattr(ip_ban, "aws_client", lambda *args, **kwargs: ec2_client)
    app = _Host(manager, "ip_ban")
    app.accounts, _ = build_registry(monkeypatch, config=manager.get())
    app.cache_service = SimpleNamespace(
        is_fresh=lambda: True, get_age=lambda: None, load_any=lambda: [],
    )
    async with app.run_test(size=SIZE) as pilot:
        panel = await _ready(app, pilot)
        await panel._discover_security_groups("us-east-1")
        select = panel.query_one("#ipban_select_sg", Select)
        select.value = "sg-1"

        current = select.query_one("SelectCurrent #label", Static)
        await wait_until(lambda: str(current.render()) == f"{NAME} (sg-1)")


async def test_team_member_removed_toast() -> None:
    app = _TeamApp(navigation_visible=True)
    app.allowed_mutations.add("remove_member")
    app.team_service.remove_member = AsyncMock()
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        screen = await _open_teams(app, pilot)
        # A message sent while the screen is still being built can expire
        # before it is drawn.
        await _team_loaded(screen)
        await screen._do_remove_member("eng", "member-one", NAME)
        await _wait_for_toast(app, f"Removed {NAME}.")


async def test_chat_history_button(monkeypatch) -> None:
    monkeypatch.setattr(ChatPanel, "on_mount", lambda self: None)
    app = _LayoutHost(navigation_visible=False)
    app.chat_service = SimpleNamespace(list_sessions=lambda: [
        {"id": "session-one", "title": NAME, "updated_at": ""},
    ])
    async with app.run_test(size=SIZE) as pilot:
        panel = await _open_chat(app, pilot)
        panel._populate_history()
        await wait_until(lambda: bool(panel.query("#btn-session-session-one")))

        button = panel.query_one("#btn-session-session-one", Button)
        assert button.label.plain.strip() == NAME


async def test_border_title() -> None:
    app = App()
    async with app.run_test(size=SIZE) as pilot:
        await app.push_screen(TextEditorModal("notes", title=NAME, hint="Hint " + NAME))
        await pilot.pause()
        # The border title and the hint.
        await wait_until(lambda: "Hint " + NAME in _painted(app) and _painted(app).count(NAME) == 2)


@pytest.mark.parametrize(("dialog", "select_id"), [
    (lambda: _BwRefServerPickerModal([{"id": NAME, "name": NAME}], item_name="key", mode="attach"), "#bw_ref_picker_select"),
    (lambda: _VaultTargetPickerModal([{"label": NAME}]), "#bw_vault_target_select"),
])
async def test_bitwarden_server_and_vault_choices(dialog, select_id: str) -> None:
    app = App()
    async with app.run_test(size=SIZE):
        await app.push_screen(dialog())
        select = app.screen.query_one(select_id, Select)
        await wait_until(lambda: NAME in str(select.query_one("SelectCurrent #label", Static).render()))
