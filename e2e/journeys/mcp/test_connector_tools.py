"""Journeys: an agent uses a connector's own tool over MCP.

The agent sees the tool in the list, reads what the connector says about it,
gets a confirmation for the first call and repeats the call with it. The
change arrives at the provider once, also when the agent sends the same
confirmation again. A call the provider refuses is reported as such. Every
step is in the audit trail, and ending the session ends the connector.
"""

from __future__ import annotations

import json
import re

import pytest

from e2e.harness import fake_connector
from e2e.harness.fake_connector import forget_connectors  # noqa: F401 (fixture)
from e2e.harness.fake_providers import contract
from e2e.harness.seed import HomeSeeder
from e2e.harness.terminal import run_in_terminal

pytestmark = [pytest.mark.e2e_pr]

TOOL = f"{fake_connector.FAMILY}_hard_restart"
_QUESTION = f"({fake_connector.FAMILY}) to continue:"


def _home(journey, fake_cloud, providers, cli, servonaut_cmd):
    """A home whose connector the user added and trusted in a terminal."""
    from servonaut.config.schema import MCPConfig

    sandbox = journey.new_sandbox()
    HomeSeeder(sandbox.home, api_url=fake_cloud.url).config(
        mcp=MCPConfig(guard_level="dangerous"),
    )
    contract.seed_fleet(providers.contract, ssh_port=22)
    python = fake_connector.install(journey.directory, journey.child_env(sandbox))
    account = providers.contract.get(contract.SECOND_ACCOUNT)
    token = sandbox.home / f"{account.label}.token"
    token.write_text(account.token, encoding="utf-8")
    added = run_in_terminal(
        [
            *servonaut_cmd, "connector", "run", str(fake_connector.FOLDER),
            "--python", str(python), "--keep", "--label", account.label,
            "--set", f"api_url={providers.contract_url}", "--set", f"token=file:{token}",
        ],
        env=journey.child_env(sandbox), cwd=sandbox.base,
        until=lambda text: _QUESTION in text, description="the question of trust",
        keys=f"{fake_connector.FAMILY}\r".encode(),
    )
    assert added.returncode == 0, added.text
    return sandbox


def _rows(sandbox) -> list[dict]:
    path = sandbox.home / ".servonaut" / "mcp_audit.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()]


def _changes(providers) -> list[tuple]:
    return [(e["account"], e["api_path"]) for e in providers.mutations("contract")]


def _token(preview: str) -> str:
    found = re.search(r'confirm="([^"]+)"', preview)
    assert found, preview
    return found.group(1)


@pytest.mark.asyncio
async def test_an_agent_confirms_a_tool_and_it_runs_once(
    mcp, journey, fake_cloud, providers, cli, servonaut_cmd,
    forget_connectors,  # noqa: F811
):
    sandbox = _home(journey, fake_cloud, providers, cli, servonaut_cmd)
    call = {"arguments": {"id": contract.LAB_WEB_1_ID}}

    async with mcp(sandbox) as session:
        names = await session.tool_names()
        about = await session.call("connector_tool_info", {"tool": TOOL})
        preview = await session.call(TOOL, call)
        before = _changes(providers)
        confirmed = {**call, "confirm": _token(preview)}
        done = await session.call(TOOL, confirmed)
        again = await session.call(TOOL, confirmed)

    assert {TOOL, "connector_tool_info"} <= set(names)
    assert "Restart a server without asking it." in about and '"inputSchema"' in about
    assert contract.LAB_WEB_1_ID in preview and before == []
    assert "Third-party data" in done and contract.LAB_WEB_1_ID in done, done
    assert "already used" in again, again
    assert _changes(providers) == [
        (contract.SECOND_ACCOUNT, f"/servers/{contract.LAB_WEB_1_ID}/actions/reboot")
    ]
    assert [(r["tool"], r["allowed"], r.get("reason", "")) for r in _rows(sandbox)] == [
        ("connector_tool_info", True, ""),
        (TOOL, False, "confirmation_required"),
        (TOOL, True, ""),
        (TOOL, False, "confirmation_invalid"),
    ]
    fake_connector.wait_until_gone(journey.armed_log, journey.ctx.root)


@pytest.mark.asyncio
async def test_a_call_the_provider_refuses_is_reported(
    mcp, journey, fake_cloud, providers, cli, servonaut_cmd,
    forget_connectors,  # noqa: F811
):
    sandbox = _home(journey, fake_cloud, providers, cli, servonaut_cmd)
    call = {"arguments": {"id": "no-such-server"}}

    async with mcp(sandbox) as session:
        preview = await session.call(TOOL, call)
        failed = await session.call(TOOL, {**call, "confirm": _token(preview)})

    assert failed.startswith("Error: the call failed.") and "404" in failed, failed
    assert _changes(providers) == [
        (contract.SECOND_ACCOUNT, "/servers/no-such-server/actions/reboot")
    ], "the request reaches the provider once, and is not repeated"
    row = _rows(sandbox)[-1]
    assert (row["tool"], row["allowed"], row["reason"]) == (
        TOOL, False, "provider_error:not_found",
    )
    fake_connector.wait_until_gone(journey.armed_log, journey.ctx.root)
