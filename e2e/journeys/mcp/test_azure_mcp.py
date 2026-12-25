"""Journey: an MCP client and Azure servers.

The ``server_*`` power tools are offered only once an Azure account is
configured. The agent lists the servers, of every account or of one, and runs
a command on one. A later process stops it, which deallocates it, and finds
its subscription and resource group in the file the listing wrote; without that
file a further process searches for it and starts it again. An AWS server is
refused, naming the AWS tool. At the read-only guard level nothing is sent, and
a refusal by Azure is named in the audit row.
"""

from __future__ import annotations

import json

import pytest

from e2e.harness import azure_fleet, fleet
from e2e.harness.fake_providers import azure
from e2e.harness.seed import HomeSeeder

pytestmark = [pytest.mark.e2e_pr, pytest.mark.needs_sshd, pytest.mark.asyncio]

POWER_TOOLS = {"server_start", "server_stop", "server_reboot"}


def _home(journey, fake_cloud, providers, sshd, *, guard_level="standard", **overrides):
    from servonaut.config.schema import MCPConfig

    azure.seed_fleet(providers.azure)
    # The loopback server has no account named like the seeded administrator.
    _web_1(providers).admin_username = "ec2-user"
    sandbox = journey.new_sandbox()
    azure_fleet.install_az(journey.shims)
    azure_fleet.install_ssh(sshd, sandbox.home)
    seeder = HomeSeeder(sandbox.home, api_url=fake_cloud.url)
    seeder.cache(fleet.cache_rows(fleet.APP_1), fresh=True)
    settings = dict(
        mcp=MCPConfig(guard_level=guard_level), azure=azure_fleet.azure_config(),
        **azure_fleet.ssh_config(),
    )
    settings.update(overrides)
    seeder.config(**settings)
    return sandbox


def _web_1(providers):
    return providers.azure.subscriptions[azure.SHOP_SUBSCRIPTION].vm_named("web-1")


def _audit(sandbox) -> list[dict]:
    path = sandbox.home / ".servonaut" / "mcp_audit.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def _outcomes(sandbox) -> list[tuple[str, bool, str]]:
    return [(r["tool"], r["allowed"], r.get("reason") or "") for r in _audit(sandbox)]


def _power_requests(providers) -> list[tuple[str, str]]:
    """``(login, machine/action)`` of every power request."""
    return [
        (entry["account"], "/".join(entry["api_path"].split("/")[-2:]))
        for entry in providers.requests(
            "azure", method="POST",
            path=r".*/virtualMachines/[^/]+/(start|deallocate|restart)",
        )
    ]


async def test_no_power_tools_without_an_azure_account(
    mcp, journey, fake_cloud, providers, sshd
):
    from servonaut.config.schema import AzureConfig

    sandbox = _home(journey, fake_cloud, providers, sshd, azure=AzureConfig())

    async with mcp(sandbox) as session:
        names = set(await session.tool_names())
        listed = await session.call("list_instances")

    assert not names & POWER_TOOLS, names
    assert azure_fleet.DB_1 not in listed, listed
    assert providers.requests("azure") == []


async def test_list_run_stop_and_start_from_new_processes(
    mcp, journey, fake_cloud, providers, sshd
):
    sandbox = _home(journey, fake_cloud, providers, sshd)
    web_1 = _web_1(providers)

    async with mcp(sandbox) as session:
        names = set(await session.tool_names())
        listed = await session.call("list_instances")
        of_one = await session.call("list_instances", {"account": azure_fleet.SECOND})
        ran = await session.call(
            "run_command", {"instance_id": azure_fleet.SHOP_WEB_1, "command": "hostname"}
        )

    assert POWER_TOOLS <= names
    for shown in (azure_fleet.WEB_1, azure_fleet.DB_1, azure_fleet.BUILD_1, fleet.APP_1.name):
        assert shown in listed, listed
    assert azure_fleet.BUILD_1 in of_one, of_one
    for other in (azure_fleet.DB_1, fleet.APP_1.name):
        assert other not in of_one, of_one
    assert "web-1" in ran.splitlines(), ran
    assert sshd.target.commands(user="ec2-user") == ["hostname"]

    # A new process has only the cached rows and the file of places.
    places = sorted((sandbox.home / ".servonaut").glob("azure_locations*.json"))
    assert places
    listed_so_far = len(providers.azure.queries)
    async with mcp(sandbox) as session:
        stopped = await session.call("server_stop", {"identifier": azure_fleet.SHOP_WEB_1})
        refused = await session.call("server_stop", {"identifier": fleet.APP_1.name})

    assert stopped == (
        f"Azure accepted the request to stop {azure_fleet.WEB_1}. "
        "The server's state is now stopped."
    )
    # Stopped means deallocated: a dynamic public address is given up.
    assert (web_1.power, web_1.released_ip) == ("deallocated", "9.9.9.9")
    assert "aws_stop_instance" in refused, refused
    assert len(providers.azure.queries) == listed_so_far, "no search was needed"

    # Without the file the subscriptions are searched.
    for path in places:
        path.unlink(missing_ok=True)
    async with mcp(sandbox) as session:
        started = await session.call("server_start", {"identifier": azure_fleet.SHOP_WEB_1})

    assert started == (
        f"Azure accepted the request to start {azure_fleet.WEB_1}. "
        "The server's state is now running."
    )
    assert web_1.power == "running"
    assert len(providers.azure.queries) > listed_so_far
    assert _power_requests(providers) == [
        (azure_fleet.PRIMARY, "web-1/deallocate"),
        (azure_fleet.PRIMARY, "web-1/start"),
    ]
    assert _outcomes(sandbox) == [
        ("list_instances", True, ""),
        ("list_instances", True, ""),
        ("run_command", True, ""),
        ("server_stop", True, ""),
        ("server_stop", False, "use_provider_tool"),
        ("server_start", True, ""),
    ]


async def test_the_read_only_level_sends_nothing(mcp, journey, fake_cloud, providers, sshd):
    sandbox = _home(journey, fake_cloud, providers, sshd, guard_level="readonly")

    async with mcp(sandbox) as session:
        await session.call("list_instances")
        refused = await session.call("server_stop", {"identifier": azure_fleet.SHOP_WEB_1})

    assert refused.startswith("Blocked: "), refused
    assert _web_1(providers).power == "running"
    assert _power_requests(providers) == []
    row = _audit(sandbox)[-1]
    assert (row["tool"], row["allowed"]) == ("server_stop", False)
    assert row["reason"], row


async def test_a_refusal_by_azure_is_named_in_the_audit_row(
    mcp, journey, fake_cloud, providers, sshd
):
    sandbox = _home(journey, fake_cloud, providers, sshd)
    providers.azure.machine_login.read_only = True

    async with mcp(sandbox) as session:
        await session.call("list_instances")
        failed = await session.call("server_stop", {"identifier": azure_fleet.SHOP_WEB_1})

    assert "may not start, stop or restart this server" in failed, failed
    assert _web_1(providers).power == "running"
    assert _outcomes(sandbox)[-1] == ("server_stop", False, "provider_error:permission_denied")


def _age_the_azure_cache(sandbox) -> None:
    """Make the next lookup ask Azure again."""
    for path in (sandbox.home / ".servonaut").glob("azure_cache*.json"):
        data = json.loads(path.read_text())
        data["timestamp"] = "2000-01-01T00:00:00"
        path.write_text(json.dumps(data))


async def test_a_name_is_not_acted_on_while_a_subscription_is_missing(
    mcp, journey, fake_cloud, providers, sshd
):
    sandbox = _home(journey, fake_cloud, providers, sshd)
    async with mcp(sandbox) as session:
        both = await session.call("server_stop", {"identifier": "web-1"})

    providers.azure.subscriptions[azure.LAB_SUBSCRIPTION].hidden = True
    _age_the_azure_cache(sandbox)
    async with mcp(sandbox) as session:
        await session.call("list_instances")
        by_name = await session.call("server_stop", {"identifier": "web-1"})
        missing = await session.call("server_stop", {"identifier": azure_fleet.LAB_WEB_1})
        sent_before_the_id = _power_requests(providers)
        by_id = await session.call("server_stop", {"identifier": azure_fleet.SHOP_WEB_1})

    assert "matches 2 servers" in both, both
    assert by_name.startswith("Error: nothing was sent. The Azure list is incomplete ("), by_name
    assert by_name.endswith(f"use its ID: {azure_fleet.SHOP_WEB_1}"), by_name
    assert missing.startswith(f"Instance not found: {azure_fleet.LAB_WEB_1}"), missing
    assert "Warning: the Azure inventory was only partly refreshed." in missing
    assert sent_before_the_id == []
    assert "accepted the request" in by_id, by_id
    assert _power_requests(providers) == [(azure_fleet.PRIMARY, "web-1/deallocate")]
    assert [row for row in _outcomes(sandbox) if row[0] == "server_stop"] == [
        ("server_stop", False, "ambiguous_instance"),
        ("server_stop", False, "partial_inventory"),
        ("server_stop", False, "instance_not_found"),
        ("server_stop", True, ""),
    ]
