"""Which servers ``fleet_health_snapshot`` probes, by their state."""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from servonaut.config.schema import AppConfig, CustomServer
from servonaut.mcp.guards import CommandGuard
from servonaut.mcp.tools import ServonautTools
from servonaut.services.custom_server_service import CustomServerService
from servonaut.utils.ssh_utils import SSHOutput

_PROBE = b"LOAD=0.10 0.10 0.10\nCPU=2\nMEM=1000 500 500\n"
_REFUSED = "ssh: connect to host 10.0.0.5 port 22: Connection refused"


def _config_manager() -> MagicMock:
    config = AppConfig()
    config.custom_servers = [CustomServer(name="web-1", host="10.0.0.5", username="root")]
    manager = MagicMock()
    manager.get.return_value = config
    return manager


def _row(name: str, state: str, **extra: object) -> dict:
    return {
        "id": f"id-{name}", "name": name, "state": state, "region": "eu",
        "public_ip": "9.9.9.9", "private_ip": "10.0.0.6", "key_name": "", **extra,
    }


def _by_hand(manager: MagicMock) -> dict:
    return CustomServerService(manager).list_as_instances()[0]


def _snapshot(rows_for, *, output: SSHOutput, **arguments: object) -> str:
    """The answer for the rows *rows_for* builds, when every ssh call ends as *output*."""
    manager = _config_manager()
    connection = MagicMock()
    connection.resolve_profile.return_value = None
    connection.get_proxy_args.return_value = []
    connection.get_target_host.return_value = "10.0.0.5"
    ssh = MagicMock()
    ssh.build_ssh_command.return_value = ["ssh", "10.0.0.5"]
    ssh.get_key_path.return_value = None
    ssh.discover_key.return_value = None
    tools = ServonautTools(
        config_manager=manager, aws_service=MagicMock(),
        custom_server_service=CustomServerService(manager), cache_service=MagicMock(),
        ssh_service=ssh, connection_service=connection, scp_service=MagicMock(),
        guard=CommandGuard(manager.get().mcp), audit=MagicMock(),
    )
    tools._gather_all_instances = AsyncMock(return_value=rows_for(manager))
    with patch("servonaut.mcp.tools.run_ssh_subprocess", new=AsyncMock(return_value=output)):
        return asyncio.run(tools.fleet_health_snapshot(**arguments))


_ANSWERS = SSHOutput(_PROBE, b"", 0)
_UNREACHABLE = SSHOutput(b"", _REFUSED.encode(), 255, _REFUSED)


@pytest.mark.parametrize(
    "rows_for",
    [
        lambda manager: [_by_hand(manager)],
        lambda _: [_row("db-1", "unknown", provider="Hetzner Robot", is_hetzner_robot=True)],
        lambda _: [_row("vm-1", "unknown", provider="GCP")],
        lambda _: [_row("vm-2", "", provider="Azure")],
    ],
    ids=["added-by-hand", "dedicated", "unknown-cloud-state", "no-state"],
)
def test_a_server_whose_state_nobody_knows_is_probed(rows_for) -> None:
    result = _snapshot(rows_for, output=_ANSWERS)

    assert "50%" in result
    assert "left out" not in result


@pytest.mark.parametrize("state", ["stopped", "pending", "stopping", "terminated"])
def test_the_answer_counts_the_servers_left_out(state) -> None:
    result = _snapshot(
        lambda manager: [_by_hand(manager), _row("old-1", state), _row("old-2", state)],
        output=_ANSWERS,
    )

    assert "web-1" in result and "old-1" not in result
    assert "2 server(s) left out because of their state" in result


def test_the_count_is_given_when_nothing_is_left_to_probe() -> None:
    result = _snapshot(lambda _: [_row("old-1", "stopped")], output=_ANSWERS)

    assert result.startswith("No instances to probe")
    assert "1 server(s) left out" in result


def test_every_server_is_probed_when_asked_for() -> None:
    result = _snapshot(
        lambda _: [_row("old-1", "stopped")], output=_ANSWERS, running_only=False,
    )

    assert "old-1" in result and "left out" not in result


def test_a_server_that_does_not_answer_is_listed_with_the_reason() -> None:
    result = _snapshot(lambda manager: [_by_hand(manager)], output=_UNREACHABLE)

    row = next(line for line in result.splitlines() if line.startswith("web-1"))
    assert "connection refused" in row
    assert "1 host(s) returned no data" in result
    assert "connected" not in row


def test_servers_with_one_name_are_told_apart_by_their_account() -> None:
    long_name = "customer-database-replica-01"
    result = _snapshot(
        lambda _: [
            _row("web-1", "running", account="prod", account_qualified=True),
            _row("web-1", "running", account="staging", account_qualified=True),
            _row(long_name, "running", account="staging", account_qualified=True),
            _row("only-1", "running", account="aws"),
        ],
        output=_ANSWERS,
    )

    rows = [line.split()[0] for line in result.splitlines()[2:] if line]
    assert sorted(rows) == sorted([
        "prod/web-1", "staging/web-1", f"staging/{long_name}", "only-1",
    ])
    header, _, *lines = result.splitlines()
    assert {line.index("0.10") for line in lines if line} == {header.index("Load(1m)")}
