"""Server actions for a server of a provider the app does not recognise.

Such a row gets no power card, and asking for a power action anyway reaches
no provider. EC2 and Hetzner rows keep their card.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from textual.widgets import Static

from servonaut.screens.power_confirm import PowerActionConfirmModal
from servonaut.screens.server_actions import ServerActionsScreen
from servonaut.services.aws_audit import AWSAuditLogger
from servonaut.services.hetzner_service import HetznerService
from servonaut.widgets.action_button import ActionButton
from tests._async_bounds import wait_until
from tests.test_workflow_navigation_bridges import _make_cloud_host

_LABELLED = {
    "id": "vm-7", "name": "web-9", "provider": "examplecloud",
    "state": "running", "public_ip": "9.9.9.9",
}
_UNLABELLED = {key: value for key, value in _LABELLED.items() if key != "provider"}
_UNKNOWN_ROWS = pytest.mark.parametrize(
    "row", [_LABELLED, _UNLABELLED], ids=["labelled", "unlabelled"],
)

_EC2_ROW = {
    "id": "i-0123456789abcdef0", "name": "web-1", "type": "t3.micro",
    "state": "running", "public_ip": "9.9.9.9", "region": "eu-west-1",
}
_HETZNER_ROW = {
    "id": "101", "name": "web-2", "type": "cx22", "state": "running",
    "public_ip": "9.9.9.9", "region": "fsn1", "provider": "hetzner", "is_hetzner": True,
}

_SERVICE_CALLS = ("start_instance", "stop_instance", "reboot_instance", "get_instance_state")


@asynccontextmanager
async def _server_actions(row: dict):
    app = _make_cloud_host(lambda: ServerActionsScreen(dict(row)))
    for method in _SERVICE_CALLS:
        setattr(app.aws_service, method, AsyncMock())
    app.hetzner_service = MagicMock(spec=HetznerService)
    app.aws_audit = MagicMock(spec=AWSAuditLogger)
    async with app.run_test(size=(160, 50)) as pilot:
        await wait_until(
            lambda: isinstance(app.screen, ServerActionsScreen) and app.screen.is_mounted
        )
        await pilot.pause()
        yield app, app.screen, pilot


def _assert_no_provider_was_reached(app) -> None:
    for method in _SERVICE_CALLS:
        getattr(app.aws_service, method).assert_not_awaited()
    assert app.hetzner_service.method_calls == []
    assert app.aws_audit.method_calls == []


@_UNKNOWN_ROWS
@pytest.mark.parametrize("state", ["running", "pending"])
@pytest.mark.asyncio
async def test_unknown_row_has_no_power_card(row: dict, state: str) -> None:
    async with _server_actions({**row, "state": state}) as (app, screen, _pilot):
        assert not screen.query("#sa-provider")
        assert not screen.query("#btn_power_start")
        _assert_no_provider_was_reached(app)


@pytest.mark.parametrize(
    "row, provider", [(_LABELLED, "examplecloud"), (_UNLABELLED, "Unknown")],
    ids=["labelled", "unlabelled"],
)
@pytest.mark.asyncio
async def test_info_panel_names_the_provider_it_knows(row: dict, provider: str) -> None:
    async with _server_actions(row) as (_app, screen, _pilot):
        heading = screen.query_one("#server_context", Static).content.plain
        assert f" · {provider}" in heading
        assert "AWS" not in heading


@_UNKNOWN_ROWS
@pytest.mark.parametrize("op", ["start", "stop", "reboot"])
@pytest.mark.asyncio
async def test_power_actions_are_refused_for_an_unknown_row(row: dict, op: str) -> None:
    confirm = AsyncMock(return_value=True)
    with patch("servonaut.screens.server_actions.confirm_power_action", confirm):
        async with _server_actions(row) as (app, screen, pilot):
            app.captured_notes.clear()

            screen._trigger_power_action(op)
            await pilot.pause()
            await screen._run_power_action(op)
            await pilot.pause()

            confirm.assert_not_awaited()
            assert not isinstance(app.screen, PowerActionConfirmModal)
            _assert_no_provider_was_reached(app)
            refusal = "Power actions are not available for this server."
            assert [message for message, _ in app.captured_notes] == [refusal, refusal]
            assert all(kwargs.get("markup") is False for _, kwargs in app.captured_notes)


@pytest.mark.parametrize(
    "row, title, extra_buttons",
    [
        (_EC2_ROW, "AWS", []),
        (_HETZNER_ROW, "Hetzner", ["btn_hetzner_snapshot_create"]),
    ],
    ids=["ec2", "hetzner"],
)
@pytest.mark.asyncio
async def test_powered_providers_keep_their_card(
    row: dict, title: str, extra_buttons: list,
) -> None:
    async with _server_actions(row) as (_app, screen, _pilot):
        await wait_until(lambda: bool(screen.query("#btn_power_start")))
        card = screen.query_one("#sa-provider")
        assert str(card.query_one(".sa-card-title", Static).content) == f"[bold]{title}[/bold]"
        assert [button.id for button in card.query(ActionButton)] == [
            "btn_power_start", "btn_power_stop", "btn_power_reboot", *extra_buttons,
        ]
