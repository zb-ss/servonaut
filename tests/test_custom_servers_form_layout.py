"""Style guard: the Custom Servers add form must not be clipped.

Screen tests that build their own wrapper app never load the stylesheet, so
this one mounts ``CSS_FILES`` and measures the real layout: the form has to
grow to its content (height auto) and every input must lie inside it, on a
47-row terminal as well as a tall one.
"""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest
from textual.app import App
from textual.widgets import Input

from servonaut.screens.custom_servers import CustomServersScreen
from servonaut.styles import CSS_FILES


class _Host(App):
    CSS_PATH = CSS_FILES

    def __init__(self) -> None:
        super().__init__()
        self.demo_mode = False
        self.redaction_service = None
        self.custom_server_service = MagicMock()
        self.custom_server_service.list_servers.return_value = []
        self.instances = []

    def on_mount(self) -> None:
        self.push_screen(CustomServersScreen())


@pytest.mark.parametrize("size", [(166, 47), (120, 40), (166, 70)])
@pytest.mark.asyncio
async def test_add_form_encloses_every_input(size) -> None:
    app = _Host()
    async with app.run_test(size=size) as pilot:
        await pilot.pause()
        await pilot.press("n")
        await pilot.pause()
        screen = app.screen
        form = screen.query_one("#add_form")
        assert str(form.styles.height) == "auto"
        bottom = form.region.y + form.region.height
        for widget in screen.query("#add_form Input"):
            assert widget.region.y + widget.region.height <= bottom, widget.id
        assert isinstance(app.focused, Input)


class _ServerHost(_Host):
    """Host whose custom-server service holds real, removable records."""

    def __init__(self, demo: bool = False) -> None:
        super().__init__()
        from types import SimpleNamespace

        from servonaut.services.redaction_service import RedactionService

        self.servers = [
            SimpleNamespace(
                name="web-1", host="198.51.100.7", port=22, username="root",
                ssh_key="", provider="", group="", extra_ssh_options=[],
            )
        ]
        self.custom_server_service.list_servers.side_effect = lambda: list(self.servers)

        def _remove(name):
            self.servers = [s for s in self.servers if s.name != name]
            return True

        self.custom_server_service.remove_server.side_effect = _remove
        if demo:
            self.demo_mode = True
            self.redaction_service = RedactionService()


@pytest.mark.asyncio
async def test_remove_key_asks_first_and_keeps_the_server_until_confirmed() -> None:
    from servonaut.screens.snapshot_manager import ConfirmModal

    app = _ServerHost()
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        app.screen.query_one("#custom_servers_table").focus()
        await pilot.press("d")
        await pilot.pause()
        assert isinstance(app.screen, ConfirmModal)
        assert app.focused.id == "btn_confirm_no"
        assert "web-1" in str(app.screen.query_one("#confirm_modal_message").render())
        await pilot.press("enter")  # the safe choice
        await pilot.pause()
        assert isinstance(app.screen, CustomServersScreen)
        app.custom_server_service.remove_server.assert_not_called()
        await pilot.press("d")
        await pilot.pause()
        await pilot.press("y")
        await pilot.pause()
        app.custom_server_service.remove_server.assert_called_once_with("web-1")


@pytest.mark.asyncio
async def test_remove_confirm_shows_the_redacted_name_in_demo_mode() -> None:
    app = _ServerHost(demo=True)
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        app.screen.query_one("#custom_servers_table").focus()
        await pilot.press("d")
        await pilot.pause()
        text = str(app.screen.query_one("#confirm_modal_message").render())
        assert "web-1" not in text
        assert app.redaction_service.redact_name("web-1") in text


@pytest.mark.asyncio
@pytest.mark.parametrize("name", ["[Prod] web", "x[/b", "a [link=b"])
async def test_remove_confirm_shows_bracketed_names_literally(name: str) -> None:
    app = _ServerHost()
    app.servers[0].name = name
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        app.screen.query_one("#custom_servers_table").focus()
        await pilot.press("d")
        await pilot.pause()
        assert name in str(app.screen.query_one("#confirm_modal_message").render())


@pytest.mark.asyncio
async def test_escape_closes_the_open_form_before_leaving() -> None:
    app = _ServerHost()
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        await pilot.press("n")
        await pilot.pause()
        screen = app.screen
        assert screen.query_one("#add_form").display
        await pilot.press("escape")
        await pilot.pause()
        assert app.screen is screen
        assert not screen.query_one("#add_form").display
        assert app.focused is screen.query_one("#custom_servers_table")
        await pilot.press("escape")
        await pilot.pause()
        assert app.screen is not screen


@pytest.mark.asyncio
async def test_ctrl_s_saves_while_a_field_has_focus_and_does_nothing_with_the_form_closed() -> None:
    app = _ServerHost()
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        screen = app.screen
        # Form closed: the key reaches no button.
        calls: list[str] = []
        screen._save_server = lambda: calls.append("save")
        await pilot.press("ctrl+s")
        await pilot.pause()
        assert calls == []
        await pilot.press("n")
        await pilot.pause()
        assert isinstance(app.focused, Input)
        await pilot.press("ctrl+s")
        await pilot.pause()
        assert calls == ["save"]


@pytest.mark.asyncio
async def test_printable_form_keys_type_into_the_field() -> None:
    app = _ServerHost()
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        await pilot.press("n")
        await pilot.pause()
        field = app.focused
        assert isinstance(field, Input)
        await pilot.press("o", "u", "S")
        assert field.value == "ouS"


@pytest.mark.asyncio
async def test_post_save_keys_act_only_after_a_save() -> None:
    from textual.widgets import Button

    app = _ServerHost()
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        screen = app.screen
        pressed: list[str] = []
        screen._open_saved_server = lambda: pressed.append("open")
        screen._bind_saved_server_vault = lambda: pressed.append("bind")
        screen._share_saved_server_team = lambda: pressed.append("share")
        screen.query_one("#custom_servers_table").focus()
        await pilot.press("o", "u", "S")
        await pilot.pause()
        assert pressed == []
        screen._show_post_save_row("web-1")
        await pilot.pause()
        assert screen.query_one("#btn_custom_open_server", Button).display
        await pilot.press("o")
        await pilot.pause()
        assert pressed == ["open"]


@pytest.mark.asyncio
async def test_rename_confirm_y_confirms_with_focus_on_cancel() -> None:
    from servonaut.screens.custom_servers import _CustomRenameConfirmModal

    class _Rename(App):
        def __init__(self) -> None:
            super().__init__()
            self.demo_mode = False
            self.redaction_service = None
            self.results: list = []

        def on_mount(self) -> None:
            self.push_screen(_CustomRenameConfirmModal("web-1", "web-2", ["stale"]), self.results.append)

    app = _Rename()
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        assert app.focused.id == "custom_rename_cancel"
        await pilot.press("y")
        await pilot.pause()
    assert app.results == [True]
