"""The command line and relayed commands reach a contract provider's servers."""

from __future__ import annotations

import argparse
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from servonaut.cli import ssh as cli_ssh
from servonaut.config.schema import AppConfig
from servonaut.services.accounts import AccountRegistry
from servonaut.services.relay_executors import RelayExecutors
from servonaut.services.ssh_service import SSHService

from .contract_fakes import registered_fake  # noqa: F401


def _args(instance: str) -> argparse.Namespace:
    return argparse.Namespace(
        instance=instance, user=None, port=None, remote_command=["uptime"],
    )


@pytest.fixture
def run_ssh(monkeypatch) -> list:
    """``servonaut ssh`` with a local key, recording the command it would run."""
    commands: list = []

    def run(command):
        commands.append(command)
        return 0

    monkeypatch.setattr(cli_ssh, "run_ssh_attached", run)
    monkeypatch.setattr(cli_ssh, "_vault_runtime_for_cli", lambda: None)
    monkeypatch.setattr(
        SSHService, "get_key_path", lambda self, instance_id, account_default=None: "/keys/own",
    )
    return commands


def test_ssh_uses_the_hinted_user_port_and_host(
    run_ssh, registered_fake,  # noqa: F811
) -> None:
    assert cli_ssh.handle_ssh_command(_args("lab/web-1")) == 0

    command = run_ssh[0]
    assert "deploy@web-1.lab.example" in command  # leak-guard:allow (example host)
    assert command[command.index("-p") + 1] == "2222"


def test_a_name_in_both_accounts_lists_both(
    run_ssh, capsys, registered_fake,  # noqa: F811
) -> None:
    assert cli_ssh.handle_ssh_command(_args("web-1")) != 0

    listed = capsys.readouterr().err
    assert "prod/web-1" in listed and "lab/web-1" in listed
    assert run_ssh == []


def _relay(accounts) -> RelayExecutors:
    config_manager = MagicMock()
    config_manager.get.return_value.mcp.command_blocklist = []
    return RelayExecutors(
        config_manager, aws_service=MagicMock(),
        custom_server_service=SimpleNamespace(list_as_instances=lambda: []),
        ssh_service=MagicMock(), connection_service=MagicMock(),
        scp_service=MagicMock(), accounts=accounts,
    )


def test_relay_inventories_of_the_built_in_providers(registered_fake) -> None:  # noqa: F811
    assert tuple(_relay(None)._inventories()) == ("aws",)


def test_relay_inventories_include_registered_providers(registered_fake) -> None:  # noqa: F811
    inventories = _relay(AccountRegistry(AppConfig()))._inventories()
    assert tuple(inventories) == (
        "aws", "ovh", "hetzner", "hetzner-robot", "gcp", "examplecloud",
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("reference", ["lab/web-1", "examplecloud-202"])
async def test_a_relayed_command_finds_the_server(
    reference, registered_fake,  # noqa: F811
) -> None:
    found = await _relay(AccountRegistry(AppConfig()))._find_instance(reference)
    assert found["id"] == "examplecloud-202"
