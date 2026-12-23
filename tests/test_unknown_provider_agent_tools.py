"""Agent tools never make an AWS call for a server of an unrecognised provider."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from servonaut.config.schema import AppConfig, IPBanConfig, MCPConfig
from servonaut.mcp.guards import CommandGuard
from servonaut.mcp.tools import ServonautTools
from servonaut.services.aws_service import AWSService
from servonaut.services.ingress_path_service import IngressPathService
from servonaut.services.ip_ban_service import IPBanService
from servonaut.services.waf_management_service import (
    WAFManagementService,
    resolve_webacl,
)

LABELLED = {"id": "vm-7", "name": "web-1", "provider": "examplecloud",
            "region": "eu-west-1", "public_ip": "9.9.9.9", "private_ip": "10.0.0.7"}
UNLABELLED = {"id": "vm-8", "name": "web-2", "region": "eu-west-1",
              "public_ip": "8.8.8.8", "private_ip": "10.0.0.8"}
UNKNOWN_ROWS = [LABELLED, UNLABELLED]

by_row = pytest.mark.parametrize("row", UNKNOWN_ROWS, ids=["labelled", "unlabelled"])


def _run(coro):
    return asyncio.run(coro)


def _tools(rows=UNKNOWN_ROWS, aws_service=None, ip_ban_service=None):
    config = AppConfig(mcp=MCPConfig(guard_level="dangerous"))
    config_manager = MagicMock()
    config_manager.get.return_value = config
    if aws_service is None:
        aws_service = MagicMock(spec=AWSService)
    aws_service.fetch_instances_cached = AsyncMock(
        return_value=[dict(row) for row in rows])
    custom = MagicMock()
    custom.list_as_instances.return_value = []
    return ServonautTools(
        config_manager, aws_service, custom, MagicMock(), MagicMock(), MagicMock(),
        MagicMock(), CommandGuard(config.mcp), MagicMock(),
        ip_ban_service=ip_ban_service,
    )


def _ip_ban_service():
    config = AppConfig(ip_ban_configs=[
        IPBanConfig(name="waf-a", method="waf", ip_set_name="a", region="eu-west-1"),
    ])
    service = IPBanService(SimpleNamespace(get=lambda: config))
    service.ban_ip = AsyncMock(return_value={"success": True, "message": "banned"})
    service.unban_ip = AsyncMock(return_value={"success": True, "message": "unbanned"})
    return service


def _last_audit(tools):
    """``(success, reason)`` of the latest audit row."""
    args = tools._audit.log.call_args.args
    return args[3], args[4] if len(args) > 4 else ""


@pytest.fixture
def describe(monkeypatch):
    fake = AsyncMock(return_value={"load_balancers": []})
    monkeypatch.setattr(IngressPathService, "describe", fake)
    return fake


@pytest.fixture
def waf_writes(monkeypatch):
    add = AsyncMock(return_value={"applied": ["9.9.9.9/32"]})
    rule = AsyncMock(return_value={"applied": True})
    monkeypatch.setattr(WAFManagementService, "add_ip_to_block_ipset", add)
    monkeypatch.setattr(WAFManagementService, "set_rate_rule", rule)
    return add, rule


@by_row
def test_ssm_transport_is_refused(row):
    tools = _tools()
    tools._run_command_via_ssm = AsyncMock(return_value="ssm output")

    out = _run(tools.run_command(row["id"], "uptime", transport="ssm"))

    assert "AWS-only" in out
    tools._run_command_via_ssm.assert_not_awaited()
    assert _last_audit(tools) == (False, "ssm_non_aws")


@by_row
def test_a_failed_ssh_connection_does_not_fall_back_to_ssm(row):
    tools = _tools()
    tools._run_command_via_ssm = AsyncMock(return_value="ssm output")
    tools._run_command_via_ssh = AsyncMock(
        return_value=("Connection refused", True, False, None, None))

    out = _run(tools.run_command(row["id"], "uptime", transport="auto"))

    tools._run_command_via_ssh.assert_awaited_once()
    tools._run_command_via_ssm.assert_not_awaited()
    assert "AWS-only" in out
    assert _last_audit(tools) == (False, "ssh_conn_failed_non_aws")


@by_row
def test_resolve_webacl_names_the_family_and_walks_nothing(row, describe):
    find = AsyncMock(return_value=dict(row))

    acl = _run(resolve_webacl(row["id"], find_instance=find))

    assert acl["family"] == "unknown"
    assert "not an AWS instance" in acl["error"]
    describe.assert_not_awaited()


@by_row
def test_describe_ingress_path_is_refused(row, describe):
    tools = _tools()

    out = _run(tools.describe_ingress_path(row["id"]))

    assert "AWS-only" in out
    describe.assert_not_awaited()
    assert _last_audit(tools) == (False, "not_aws")


@by_row
def test_waf_tools_refuse_the_site(row, describe, waf_writes):
    add, rule = waf_writes
    tools = _tools(ip_ban_service=_ip_ban_service())

    banned = _run(tools.ip_ban_set(site=row["id"], ip_address="1.1.1.1"))
    limited = _run(tools.waf_rate_rule_set(row["id"]))

    assert "not an AWS instance" in banned
    assert "not an AWS instance" in limited
    describe.assert_not_awaited()
    add.assert_not_awaited()
    rule.assert_not_awaited()
    tools._ip_ban_service.ban_ip.assert_not_awaited()


@by_row
@pytest.mark.parametrize("action", ["block", "unblock"])
def test_block_ip_applies_no_ban_config(row, action, describe, waf_writes):
    ip_ban = _ip_ban_service()
    tools = _tools(ip_ban_service=ip_ban)

    out = _run(tools.block_ip("1.1.1.1", site=row["id"], action=action))

    ip_ban.ban_ip.assert_not_awaited()
    ip_ban.unban_ip.assert_not_awaited()
    waf_writes[0].assert_not_awaited()
    describe.assert_not_awaited()
    assert "layer_used: host" in out
    assert "provider is not recognised" in out
    assert _last_audit(tools) == (False, "unknown_provider")


def test_block_ip_on_a_known_non_aws_site_keeps_the_ban_config(describe):
    """The one-account shortcut still covers the built-in providers."""
    ip_ban = _ip_ban_service()
    row = {"id": "1", "name": "web-1", "is_hetzner": True, "public_ip": "9.9.9.9"}
    tools = _tools(rows=[row], ip_ban_service=ip_ban)

    _run(tools.block_ip("1.1.1.1", site="web-1"))

    ip_ban.ban_ip.assert_awaited_once_with("1.1.1.1", "waf-a")


@by_row
@pytest.mark.parametrize("key", ["id", "name"])
@pytest.mark.parametrize(
    "tool", ["aws_start_instance", "aws_stop_instance", "aws_reboot_instance"])
def test_ec2_lifecycle_tools_make_no_ec2_call(tool, key, row):
    # A real service, so its own id check is what stops the call.
    service = AWSService(MagicMock())
    service._client = MagicMock()
    tools = _tools(aws_service=service)

    out = _run(getattr(tools, tool)(row[key], "eu-west-1"))

    assert out.startswith("Error: Invalid EC2 instance ID")
    service._client.assert_not_called()
    success, reason = _last_audit(tools)
    assert success is False
    assert reason.startswith("validation:")
