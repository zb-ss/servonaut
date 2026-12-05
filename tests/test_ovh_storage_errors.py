"""OVH storage notices never show a bare "None" when the provider gives no details."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, PropertyMock, patch

import pytest
from textual.app import App
from textual.widgets import Input, Static

from servonaut.screens.ovh_storage import OVHStorageScreen


def _provider_error() -> Exception:
    """The shape python-ovh raises: no message, query id taken from the response."""
    from ovh.exceptions import APIError

    response = SimpleNamespace(status_code=500, headers={"X-OVH-QUERYID": "EU.ext-1.example"})
    return APIError(None, response=response)


def test_storage_create_failure_never_says_none() -> None:
    screen = OVHStorageScreen()
    service = SimpleNamespace(create_volume=AsyncMock(side_effect=_provider_error()))
    app = MagicMock(demo_mode=False)
    with (
        patch.object(OVHStorageScreen, "app", new_callable=PropertyMock, return_value=app),
        patch.object(screen, "_get_storage_service", return_value=service),
    ):
        asyncio.run(screen._create_volume("proj", "vol", 10, "GRA11", "classic"))
    message = app.notify.call_args.args[0]
    assert message.startswith("Failed to create volume: ")
    assert not message.endswith(": None")
    assert "HTTP 500" in message


def test_firewall_toggle_failure_never_says_none() -> None:
    from servonaut.screens.ovh_firewall import OVHFirewallScreen

    screen = OVHFirewallScreen.__new__(OVHFirewallScreen)
    screen._ip = "9.9.9.9"
    service = SimpleNamespace(toggle_firewall=AsyncMock(side_effect=_provider_error()))
    app = MagicMock(demo_mode=False)
    with (
        patch.object(OVHFirewallScreen, "app", new_callable=PropertyMock, return_value=app),
        patch.object(screen, "_ovh_service", return_value=service),
    ):
        asyncio.run(screen._do_toggle_firewall(True))
    message = app.notify.call_args.args[0]
    assert message.startswith("Toggle failed: ")
    assert "None" not in message
    assert "HTTP 500" in message


class _KeyHost(App):
    demo_mode = False
    redaction_service = None

    def on_mount(self) -> None:
        self.push_screen(OVHStorageScreen())


@pytest.mark.asyncio
async def test_ctrl_s_presses_the_attach_submit_only_while_its_form_is_open() -> None:
    from servonaut.styles import CSS_FILES

    _KeyHost.CSS_PATH = CSS_FILES
    app = _KeyHost()
    with (
        patch.object(OVHStorageScreen, "workspace_sidebar", new=lambda self: Static(id="sidebar")),
        patch.object(OVHStorageScreen, "_start_load", new=lambda self: None),
        patch.object(OVHStorageScreen, "_submit_attach") as submit,
    ):
        async with app.run_test(size=(166, 47)) as pilot:
            await pilot.pause()
            screen = app.screen
            await pilot.press("ctrl+s")
            await pilot.pause()
            submit.assert_not_called()  # no form open: the button is hidden
            screen._show_attach_form()
            await pilot.pause()
            assert isinstance(app.focused, Input)  # works from a focused field
            await pilot.press("ctrl+s")
            await pilot.pause()
            submit.assert_called_once()
            # A printable key is typed into the field, not taken as a shortcut.
            await pilot.press("d")
            await pilot.pause()
            assert screen.query_one("#input_attach_instance_id", Input).value == "d"
