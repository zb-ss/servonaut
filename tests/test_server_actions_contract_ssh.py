"""SSH from the server actions screen to a registered provider's server.

The server here has a host name and no address, and suggests a login and a
port.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from textual.widgets import Button, Static

from servonaut.config.schema import ConnectionProfile, ConnectionRule
from servonaut.screens.server_actions import ServerActionsScreen
from servonaut.services.connection_service import ConnectionService
from servonaut.services.ssh_service import SSHService
from tests._async_bounds import wait_until
from tests._native_actions import click_action
from tests.contract_fakes import registered_fake  # noqa: F401 - fixture
from tests.test_workflow_navigation_bridges import _make_cloud_host

_HOST = "web-1.lab.example"


def _row(**changes) -> dict:
    row = {
        "id": "examplecloud-202", "native_id": "202", "name": "web-1",
        "type": "small", "state": "running", "region": "north-1",
        "public_ip": None, "private_ip": None, "key_name": "",
        "provider": "examplecloud", "hostname": _HOST, "username": "deploy",
        "port": 2222, "tags": {},
    }
    row.update(changes)
    return row


@pytest.fixture(autouse=True)
def _registered(registered_fake):
    """The row's provider is known for the length of each test."""


@asynccontextmanager
async def _server_actions(row: dict, rule_username: str = ""):
    app = _make_cloud_host(lambda: ServerActionsScreen(row))
    config = app.config_manager.get()
    if rule_username:
        config.connection_profiles = [ConnectionProfile(name="ops", username=rule_username)]
        config.connection_rules = [ConnectionRule(
            name="ops", match_conditions={"provider": "examplecloud"}, profile_name="ops",
        )]
    app.connection_service = ConnectionService(app.config_manager)
    app.ssh_service = MagicMock(spec=SSHService)
    app.ssh_service.build_ssh_command.return_value = ["ssh"]
    app.terminal_service = MagicMock()
    app.terminal_service.launch_ssh_in_terminal.return_value = True
    async with app.run_test(size=(160, 50)) as pilot:
        await wait_until(
            lambda: isinstance(app.screen, ServerActionsScreen) and app.screen.is_mounted
        )
        yield app, app.screen, pilot


async def _connect(app, screen, pilot, source: str = "local", **resolved) -> dict:
    """Press SSH connect; the arguments the ssh command was built from."""
    credential = SimpleNamespace(source=source, local_key_path=None, **resolved)

    async def _resolve(_resolver, instance, _rows):
        return instance, credential

    screen._ssh_ref_resolver = AsyncMock()
    with patch("servonaut.services.ssh_ref_resolver.resolve_target", _resolve):
        screen.query_one("#btn_ssh", Button).focus()
        await pilot.pause()
        await click_action(pilot, "#btn_ssh")
        await wait_until(lambda: app.terminal_service.launch_ssh_in_terminal.called)
    return app.ssh_service.build_ssh_command.call_args.kwargs


@pytest.mark.asyncio
async def test_ssh_uses_the_host_name_login_and_port_the_provider_suggests() -> None:
    async with _server_actions(_row()) as (app, screen, pilot):
        command = await _connect(app, screen, pilot)

    assert (command["host"], command["username"], command["port"]) == (_HOST, "deploy", 2222)


@pytest.mark.asyncio
async def test_a_connection_rules_username_wins() -> None:
    async with _server_actions(_row(), rule_username="operator") as (app, screen, pilot):
        command = await _connect(app, screen, pilot)

    assert (command["host"], command["username"], command["port"]) == (_HOST, "operator", 2222)


@pytest.mark.asyncio
async def test_the_bitwarden_path_connects_to_the_host_name() -> None:
    async with _server_actions(_row()) as (app, screen, pilot):
        with patch(
            "servonaut.screens.server_actions.resolve_bw_ssh_key_path",
            AsyncMock(return_value="/tmp/example.key"),
        ):
            command = await _connect(app, screen, pilot, source="personal", item_id="item-1")

    assert (command["host"], command["username"], command["port"]) == (_HOST, "deploy", 2222)


@pytest.mark.asyncio
async def test_a_vault_credential_connects_to_the_same_place() -> None:
    resolved = SimpleNamespace(
        identity_agent="/tmp/agent.sock", identity_file="/tmp/id.pub",
        known_hosts_path="/tmp/known_hosts", certificate_path=None,
        login_user=None, lease=None,
    )
    async with _server_actions(_row()) as (app, screen, _pilot):
        screen._native_ssh_command(_row(), resolved)
        command = app.ssh_service.build_ssh_command.call_args.kwargs

    assert (command["host"], command["username"], command["port"]) == (_HOST, "deploy", 2222)


@pytest.mark.asyncio
async def test_the_ssh_check_targets_the_host_name_login_and_port() -> None:
    probe = MagicMock(return_value=SimpleNamespace(returncode=0))
    async with _server_actions(_row()) as (_app, screen, _pilot):
        assert screen._display_host() == _HOST
        with patch("servonaut.screens.server_actions.run_ssh", probe):
            assert await screen._run_ssh_probe(None, _HOST) == "verified"

    command = probe.call_args.args[0]
    assert command[-2] == f"deploy@{_HOST}"
    assert command[command.index("-p") + 1] == "2222"


@pytest.mark.asyncio
async def test_a_server_with_no_address_and_no_host_name_is_refused() -> None:
    async with _server_actions(_row(hostname=None)) as (app, screen, _pilot):
        assert screen._validate_instance_connection() is False

    assert [message for message, _ in app.captured_notes] == [
        "Instance has no IP address available."
    ]


@pytest.mark.asyncio
async def test_the_overview_names_the_provider_and_the_host_name() -> None:
    async with _server_actions(_row()) as (_app, screen, _pilot):
        heading = screen.query_one("#server_context", Static).content.plain
        identity = screen.query_one("#server_identity", Static).content.plain
        connection = screen.query_one("#server_info", Static).content.plain

    assert "ExampleCloud" in heading and "north-1" in heading and "small" in heading
    assert "examplecloud-202" in identity
    assert f"Hostname: {_HOST}" in connection
    assert f"Target: {_HOST}" in connection
