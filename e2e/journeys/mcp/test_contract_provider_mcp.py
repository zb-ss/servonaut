"""Journey: an MCP client and a provider added through the provider contract.

``examplecloud`` is a fake provider with two accounts that each hold a server
named ``web-1``. The agent is offered the ``server_*`` power tools, lists both
servers and runs a command over SSH on one. ``server_reboot`` restarts that
account's server only; the bare shared name is refused, and so is a Hetzner
server, naming the Hetzner tool. When the listing fails right after the reboot,
the cached servers stay listed with a warning.
Every call leaves its audit row.
"""

from __future__ import annotations

import json

import pytest

from e2e.harness import fleet, remote_fleet
from e2e.harness.fake_providers import contract
from e2e.harness.seed import HomeSeeder

pytestmark = [pytest.mark.e2e_pr, pytest.mark.needs_sshd, pytest.mark.asyncio]

MAIN = f"{contract.PRIMARY_ACCOUNT}/web-1"
LAB = f"{contract.SECOND_ACCOUNT}/web-1"


def _home(journey, fake_cloud, sshd):
    from servonaut.config.schema import MCPConfig

    sandbox = journey.new_sandbox()
    sshd.install_client_key(sandbox.home, remote_fleet.WEB_1_KEY)
    seeder = HomeSeeder(sandbox.home, api_url=fake_cloud.url)
    seeder.cache(fleet.cache_rows(fleet.APP_1), fresh=True)
    seeder.config(
        mcp=MCPConfig(guard_level="standard"),
        hetzner=seeder.hetzner_config(),
        instance_keys={f"examplecloud-{contract.LAB_WEB_1_ID}": remote_fleet.WEB_1_KEY_PATH},
    )
    return sandbox


def _audit(sandbox) -> list[dict]:
    path = sandbox.home / ".servonaut" / "mcp_audit.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def _shown(listing: str) -> set[str]:
    return {line.split()[0] for line in listing.splitlines() if line.strip()}


async def test_list_run_and_reboot_a_server(
    mcp, journey, fake_cloud, providers, sshd, contract_provider
):
    providers.hetzner.seed_servers(fleet.HETZNER_FLEET)
    sandbox = _home(journey, fake_cloud, sshd)

    async with mcp(sandbox) as session:
        names = await session.tool_names()
        listed = await session.call("list_instances")
        ran = await session.call("run_command", {"instance_id": LAB, "command": "hostname"})
        shared = await session.call("server_reboot", {"identifier": "web-1"})
        rebooted = await session.call("server_reboot", {"identifier": LAB})
        hetzner = await session.call("server_reboot", {"identifier": fleet.HZ_CACHE_1.name})
        # The reboot marked that account's cache stale; its next listing fails.
        contract_provider.get(contract.SECOND_ACCOUNT).fail = True
        cached = await session.call("list_instances")

    assert {"server_start", "server_stop", "server_reboot"} <= set(names)
    assert {MAIN, LAB} <= _shown(listed) and "Warning" not in listed, listed
    assert "web-1" in ran.splitlines(), ran
    assert sshd.target.commands(user="deploy") == ["hostname"]
    assert shared.startswith("Error: 'web-1' matches 2 servers:"), shared
    assert MAIN in shared and LAB in shared
    assert rebooted == (
        f"ExampleCloud accepted the request to reboot {LAB}. The server's state is now pending."
    )
    assert "hetzner_reboot" in hetzner, hetzner
    assert [(e["account"], e["api_path"]) for e in providers.mutations("contract")] == [
        (contract.SECOND_ACCOUNT, f"/servers/{contract.LAB_WEB_1_ID}/actions/reboot")
    ]
    assert providers.mutations("hetzner") == []

    assert {MAIN, LAB} <= _shown(cached), cached
    assert "Warning: the ExampleCloud inventory" in cached, cached
    assert f"{contract.SECOND_ACCOUNT}: ExampleCloud answered 503" in cached, cached

    assert [(r["tool"], r["allowed"], r.get("reason") or "") for r in _audit(sandbox)] == [
        ("list_instances", True, ""),
        ("run_command", True, ""),
        ("server_reboot", False, "ambiguous_instance"),
        ("server_reboot", True, ""),
        ("server_reboot", False, "use_provider_tool"),
        ("list_instances", True, ""),
    ]
