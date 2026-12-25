"""A Hetzner Robot server is found where a bastion's vault key is looked up."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

from servonaut.mcp.tools import ServonautTools
from servonaut.services.relay_executors import RelayExecutors

ROBOT_ROW = {"id": "hetzner-robot-7", "name": "jump-1", "is_hetzner_robot": True}


async def _no_shared_rows():
    return []


def test_the_agent_tools_rows_include_robot_servers():
    tools = SimpleNamespace(
        _directory=SimpleNamespace(
            custom_rows=lambda: [],
            cached_provider_rows=lambda p: [ROBOT_ROW] if p == "hetzner-robot" else [],
        ),
        _shared_server_rows=_no_shared_rows,
    )

    _shared, fleet = asyncio.run(ServonautTools.connection_rows(tools))

    assert fleet == [ROBOT_ROW]


def test_the_relayed_commands_hop_looks_at_robot_servers():
    robot = SimpleNamespace(get_cached_instances=lambda: [dict(ROBOT_ROW)])
    executors = SimpleNamespace(
        _vault_runtime=MagicMock(),
        _connection_service=MagicMock(),
        _directory=SimpleNamespace(
            custom_rows=lambda: [], cached_provider_rows=lambda p: []),
        _accounts=SimpleNamespace(
            fleet=lambda p: robot if p == "hetzner-robot" else None),
        _shared_rows=_no_shared_rows,
    )
    executors._robot_rows = lambda: RelayExecutors._robot_rows(executors)
    conn = {"profile": SimpleNamespace(bastion_host="jump-1"), "proxy_args": []}
    lease = AsyncMock(return_value=None)

    with patch("servonaut.services.ssh_credentials.bastion_lease", lease):
        asyncio.run(RelayExecutors._bastion_hop(executors, conn))

    assert lease.await_args.args[1] == [ROBOT_ROW]
