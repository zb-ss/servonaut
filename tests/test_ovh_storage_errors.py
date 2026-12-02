"""OVH storage notices never show a bare "None" when the provider gives no details."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, PropertyMock, patch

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
