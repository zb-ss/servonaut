"""Journey: an MCP client and Google Cloud servers.

The ``server_*`` power tools are offered only once a Google Cloud account is
configured. The agent lists the servers and runs a command on one. A later
process stops it, finding its project and zone from the file the listing
wrote; without that file a further process searches the projects and starts
it again. An AWS server is refused, naming the AWS tool. Every call leaves its
audit row.
"""

from __future__ import annotations

import json

import pytest

from e2e.harness import fleet, gcp_fleet
from e2e.harness.fake_providers import gcp
from e2e.harness.seed import HomeSeeder

pytestmark = [pytest.mark.e2e_pr, pytest.mark.needs_sshd, pytest.mark.asyncio]

POWER_TOOLS = {"server_start", "server_stop", "server_reboot"}


def _home(journey, fake_cloud, providers, sshd, **overrides):
    from servonaut.config.schema import MCPConfig

    gcp.seed_fleet(providers.gcp)
    sandbox = journey.new_sandbox()
    gcp_fleet.install_sign_ins(sandbox.home, providers)
    gcp_fleet.install_ssh(sshd, sandbox.home)
    seeder = HomeSeeder(sandbox.home, api_url=fake_cloud.url)
    seeder.cache(fleet.cache_rows(fleet.APP_1), fresh=True)
    settings = dict(
        mcp=MCPConfig(guard_level="standard"), gcp=gcp_fleet.gcp_config(),
        **gcp_fleet.ssh_config(),
    )
    settings.update(overrides)
    seeder.config(**settings)
    return sandbox


def _audit(sandbox) -> list[dict]:
    path = sandbox.home / ".servonaut" / "mcp_audit.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def _instance_calls(providers) -> list[tuple[str, str]]:
    """``(account, id/call)`` of every power request."""
    return [
        (entry["account"], "/".join(entry["api_path"].split("/")[-2:]))
        for entry in providers.requests(
            "gcp", method="POST", path=r".*/instances/\d+/(start|stop|reset|resume)"
        )
    ]


def _listings(providers) -> int:
    return len(providers.requests("gcp", method="GET", path=r"/projects/.*/instances"))


async def test_no_power_tools_without_a_google_cloud_account(
    mcp, journey, fake_cloud, providers, sshd
):
    from servonaut.config.schema import GCPConfig

    sandbox = _home(journey, fake_cloud, providers, sshd, gcp=GCPConfig())

    async with mcp(sandbox) as session:
        names = set(await session.tool_names())
        listed = await session.call("list_instances")

    assert not names & POWER_TOOLS, names
    assert gcp_fleet.DB_1 not in listed, listed
    assert providers.requests("gcp") == []


async def test_list_run_stop_and_start_from_new_processes(
    mcp, journey, fake_cloud, providers, sshd
):
    sandbox = _home(journey, fake_cloud, providers, sshd)
    web_1 = providers.gcp.projects[gcp.SHOP_PROJECT].instance_named("web-1")

    async with mcp(sandbox) as session:
        names = set(await session.tool_names())
        listed = await session.call("list_instances")
        ran = await session.call(
            "run_command", {"instance_id": gcp_fleet.SHOP_WEB_1, "command": "hostname"}
        )

    assert POWER_TOOLS <= names
    for shown in (gcp_fleet.WEB_1, gcp_fleet.DB_1, gcp_fleet.BUILD_1):
        assert shown in listed, listed
    assert "web-1" in ran.splitlines(), ran
    assert sshd.target.commands(user=gcp_fleet.PRIMARY_SSH_USER) == ["hostname"]

    # A new process has only the cached rows and the file of places.
    places = sorted((sandbox.home / ".servonaut").glob("gcp_locations.*.json"))
    assert places
    listed_so_far = _listings(providers)
    async with mcp(sandbox) as session:
        stopped = await session.call("server_stop", {"identifier": gcp_fleet.SHOP_WEB_1})
        refused = await session.call("server_stop", {"identifier": fleet.APP_1.name})

    assert stopped == (
        f"Google Cloud accepted the request to stop {gcp_fleet.WEB_1}. "
        "The server's state is now stopped."
    )
    assert (web_1.status, web_1.released_ip) == ("TERMINATED", "9.9.9.9")
    assert "aws_stop_instance" in refused, refused
    assert _listings(providers) == listed_so_far, "the server was found without a search"

    # Without the file the projects are searched.
    for path in places:
        path.unlink(missing_ok=True)
    async with mcp(sandbox) as session:
        started = await session.call("server_start", {"identifier": gcp_fleet.SHOP_WEB_1})

    assert started == (
        f"Google Cloud accepted the request to start {gcp_fleet.WEB_1}. "
        "The server's state is now running."
    )
    assert web_1.status == "RUNNING"
    assert _listings(providers) > listed_so_far
    assert _instance_calls(providers) == [
        (gcp_fleet.PRIMARY, f"{gcp.SHOP_WEB_1_ID}/stop"),
        (gcp_fleet.PRIMARY, f"{gcp.SHOP_WEB_1_ID}/start"),
    ]

    assert [(r["tool"], r["allowed"], r.get("reason") or "") for r in _audit(sandbox)] == [
        ("list_instances", True, ""),
        ("run_command", True, ""),
        ("server_stop", True, ""),
        ("server_stop", False, "use_provider_tool"),
        ("server_start", True, ""),
    ]
