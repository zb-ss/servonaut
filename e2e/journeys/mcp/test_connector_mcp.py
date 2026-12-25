"""Journeys: an MCP client and a connector's servers.

An agent lists the servers of a connector's two accounts and reboots one of
them through the connector. Ending the session ends the connector. When
``servonaut --mcp`` is killed instead, so that it cannot clean up, the
connector still ends, also one that does not stop when its input closes.
"""

from __future__ import annotations

import json

import pytest

from e2e.harness import fake_connector, fleet
from e2e.harness.fake_connector import forget_connectors  # noqa: F401 (fixture)
from e2e.harness.fake_providers import contract
from e2e.harness.interactive import InteractiveCli
from e2e.harness.seed import HomeSeeder

pytestmark = [pytest.mark.e2e_pr]

MAIN = f"{contract.PRIMARY_ACCOUNT}/web-1"
LAB = f"{contract.SECOND_ACCOUNT}/web-1"


def _home(journey, fake_cloud, providers, command, *settings):
    """A home with the connector added for both accounts."""
    from servonaut.config.schema import MCPConfig

    sandbox = journey.new_sandbox()
    seeder = HomeSeeder(sandbox.home, api_url=fake_cloud.url)
    seeder.cache(fleet.cache_rows(fleet.APP_1), fresh=True)
    seeder.config(mcp=MCPConfig(guard_level="standard"))
    contract.seed_fleet(providers.contract, ssh_port=22)
    python = fake_connector.install(journey.directory, journey.child_env(sandbox))
    for account in providers.contract.all():
        fake_connector.add_account(
            command, journey, sandbox, python, providers.contract_url, account, *settings
        )
    return sandbox


def _shown(listing: str) -> set[str]:
    return {line.split()[0] for line in listing.splitlines() if line.strip()}


@pytest.mark.asyncio
async def test_list_and_reboot_then_the_session_ends(
    mcp, journey, fake_cloud, providers, servonaut_cmd, forget_connectors  # noqa: F811
):
    sandbox = _home(journey, fake_cloud, providers, servonaut_cmd)

    async with mcp(sandbox) as session:
        names = await session.tool_names()
        listed = await session.call("list_instances")
        rebooted = await session.call("server_reboot", {"identifier": LAB})

    assert "server_reboot" in names
    assert {MAIN, LAB} <= _shown(listed) and "Warning" not in listed, listed
    assert f"accepted the request to reboot {LAB}" in rebooted, rebooted
    assert [(e["account"], e["api_path"]) for e in providers.mutations("contract")] == [
        (contract.SECOND_ACCOUNT, f"/servers/{contract.LAB_WEB_1_ID}/actions/reboot")
    ]
    audit = sandbox.home / ".servonaut" / "mcp_audit.jsonl"
    rows = [json.loads(line) for line in audit.read_text().splitlines()]
    assert [(r["tool"], r["allowed"]) for r in rows] == [
        ("list_instances", True), ("server_reboot", True),
    ]
    fake_connector.wait_until_gone(journey.armed_log, journey.ctx.root)


def _send(app: InteractiveCli, request_id, method: str, params: dict) -> None:
    message = {"jsonrpc": "2.0", "method": method, "params": params}
    if request_id is not None:
        message["id"] = request_id
    app.send(json.dumps(message))


def test_a_killed_app_leaves_no_connector_process(
    journey, fake_cloud, providers, cli, servonaut_cmd, forget_connectors  # noqa: F811
):
    sandbox = _home(journey, fake_cloud, providers, servonaut_cmd, "linger=true")
    before = len(fake_connector.started(journey.armed_log))

    with InteractiveCli.start(
        servonaut_cmd, "--mcp", env=journey.child_env(sandbox), cwd=sandbox.base,
        armed_log=journey.armed_log,
    ) as app:
        _send(app, 1, "initialize", {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "journey", "version": "1"},
        })
        app.expect(r'"id":\s*1\b')
        _send(app, None, "notifications/initialized", {})
        _send(app, 2, "tools/call", {"name": "list_instances", "arguments": {}})
        app.expect(r'"id":\s*2\b')
        assert LAB in app.output, app.output
        ours = fake_connector.started(journey.armed_log)[before:]
        assert len(ours) == 2, "one connector per account"
        assert len(fake_connector.running(ours, journey.ctx.root)) == 4

        app.kill()

        fake_connector.wait_until_gone(journey.armed_log, journey.ctx.root)
