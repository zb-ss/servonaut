"""AWS ban configurations are only used for servers that are on AWS.

A WAF IP set, security group or network ACL changes nothing on a server hosted
elsewhere, so applying one there and reporting success leaves it exposed.
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from servonaut.config.schema import AppConfig, IPBanConfig, MCPConfig
from servonaut.mcp.guards import CommandGuard
from servonaut.mcp.tools import ServonautTools
from servonaut.providers.contract import ServerRecord
from servonaut.providers.rows import record_to_row
from servonaut.screens.server_actions import ServerActionsScreen
from servonaut.services.accounts.registry import UnknownAccountError
from servonaut.services.aws_service import AWSService
from servonaut.services.ingress_path_service import IngressPathService
from servonaut.services.ip_ban_service import IPBanService, aws_bans_protect
from servonaut.services.relay_listener import REMEDIATION_SOURCE, RelayListener
from tests._account_fixtures import build_registry

NON_AWS_ROWS = [
    {"id": "101", "name": "web-1", "is_hetzner": True, "provider": "Hetzner",
     "public_ip": "9.9.9.9"},
    {"id": "hetzner-robot-7", "name": "web-1", "is_hetzner_robot": True,
     "provider": "Hetzner Robot"},
    {"id": "vps-1", "name": "web-1", "is_ovh": True, "provider": "OVH"},
    {"id": "custom-web-1", "name": "web-1", "is_custom": True, "provider": "aws"},
    {"id": "vm-7", "name": "web-1", "provider": "examplecloud"},
    # A team's record carries no provider flags; the recorded server id does.
    {"id": "31", "name": "web-1", "is_shared": True, "provider": "Team Example",
     "instance_id": "custom-web-1"},
]
AWS_ROWS = [
    {"id": "i-0123456789abcdef0", "name": "web-1"},
    {"id": "31", "name": "web-1", "is_shared": True, "provider": "Team Example",
     "instance_id": "i-0123456789abcdef0"},
]
NON_AWS_IDS = ["hetzner", "robot", "ovh", "custom", "unknown", "shared-custom"]
by_non_aws_row = pytest.mark.parametrize("row", NON_AWS_ROWS, ids=NON_AWS_IDS)


def _config():
    return AppConfig(
        mcp=MCPConfig(guard_level="dangerous"),
        ip_ban_configs=[
            IPBanConfig(name="waf-a", method="waf", ip_set_name="a", region="eu-west-1"),
        ],
    )


def _ip_ban_service():
    config = _config()
    service = IPBanService(SimpleNamespace(get=lambda: config))
    service.ban_ip = AsyncMock(return_value={"success": True, "message": "banned"})
    service.unban_ip = AsyncMock(return_value={"success": True, "message": "unbanned"})
    return service


def _tools(row, ip_ban):
    config = _config()
    config_manager = MagicMock()
    config_manager.get.return_value = config
    tools = ServonautTools(
        config_manager, MagicMock(spec=AWSService), MagicMock(), MagicMock(), MagicMock(),
        MagicMock(), MagicMock(), CommandGuard(config.mcp), MagicMock(),
        ip_ban_service=ip_ban,
    )
    tools._find_instance = AsyncMock(return_value=dict(row))  # type: ignore[method-assign]
    return tools


UNLISTED = "is not in the server list, so it is not certain that this protects it"


def _unlisted_tools(ip_ban):
    tools = _tools({}, ip_ban)
    tools._find_instance = AsyncMock(return_value=None)  # type: ignore[method-assign]
    return tools


def _last_audit(tools):
    args = tools._audit.log.call_args.args
    return args[3], args[4] if len(args) > 4 else ""


@pytest.fixture(autouse=True)
def no_load_balancer(monkeypatch):
    monkeypatch.setattr(
        IngressPathService, "describe", AsyncMock(return_value={"load_balancers": []}))


@by_non_aws_row
def test_no_aws_config_protects_a_server_outside_aws(row):
    assert not aws_bans_protect(row)
    with pytest.raises(UnknownAccountError, match="on the server itself"):
        _ip_ban_service().configs_for_server(dict(row))


@pytest.mark.parametrize("row", AWS_ROWS, ids=["ec2", "shared-ec2"])
def test_an_aws_server_keeps_every_config(row):
    configs, account = _ip_ban_service().configs_for_server(dict(row))

    assert [config.name for config in configs] == ["waf-a"]
    assert account == ""


@by_non_aws_row
@pytest.mark.parametrize("action", ["block", "unblock"])
def test_block_ip_offers_the_block_on_the_server_itself(row, action):
    ip_ban = _ip_ban_service()
    tools = _tools(row, ip_ban)

    out = asyncio.run(tools.block_ip("1.1.1.1", site="web-1", action=action))

    ip_ban.ban_ip.assert_not_awaited()
    ip_ban.unban_ip.assert_not_awaited()
    assert "layer_used: host" in out
    assert "applied: False" in out
    assert "on the server itself" in out
    command = "ufw delete deny" if action == "unblock" else "ufw insert 1 deny"
    assert f"{command} from 1.1.1.1" in out
    success, reason = _last_audit(tools)
    assert success is False
    assert reason in ("not_aws_server", "unknown_provider")


def test_block_ip_suggests_no_command_for_a_value_that_is_not_an_address():
    ip_ban = _ip_ban_service()
    tools = _tools(NON_AWS_ROWS[0], ip_ban)

    out = asyncio.run(tools.block_ip("1.1.1.1; reboot", site="web-1"))

    assert "Invalid IP" in out
    assert "ufw" not in out
    assert _last_audit(tools) == (False, "validation: invalid_ip")


@by_non_aws_row
@pytest.mark.parametrize("action", ["ban", "unban"])
def test_ip_ban_set_refuses_a_config_for_a_named_server_outside_aws(row, action):
    ip_ban = _ip_ban_service()
    tools = _tools(row, ip_ban)

    out = asyncio.run(tools.ip_ban_set(
        ip_address="1.1.1.1", config_name="waf-a", site="web-1", action=action))

    ip_ban.ban_ip.assert_not_awaited()
    ip_ban.unban_ip.assert_not_awaited()
    assert "on the server itself" in out
    assert _last_audit(tools) == (False, "not_aws_server")


@by_non_aws_row
def test_ip_ban_set_by_site_says_how_to_block_instead(row):
    ip_ban = _ip_ban_service()
    tools = _tools(row, ip_ban)

    out = asyncio.run(tools.ip_ban_set(ip_address="1.1.1.1", site="web-1"))

    ip_ban.ban_ip.assert_not_awaited()
    assert "on the server itself" in out


@pytest.mark.parametrize("row", AWS_ROWS[:1], ids=["ec2"])
def test_ip_ban_set_still_bans_for_a_named_ec2_server(row):
    ip_ban = _ip_ban_service()
    tools = _tools(row, ip_ban)

    asyncio.run(tools.ip_ban_set(ip_address="1.1.1.1", config_name="waf-a", site="web-1"))

    ip_ban.ban_ip.assert_awaited_once_with("1.1.1.1", "waf-a")


@by_non_aws_row
@pytest.mark.parametrize("verb", ["block_ip", "unblock_ip"])
def test_a_relayed_aws_ban_is_refused(row, verb):
    ip_ban = _ip_ban_service()
    executors = MagicMock()
    executors.find_instance = AsyncMock(return_value=dict(row))
    executors.ip_ban_service = ip_ban
    listener = RelayListener(
        executors=executors, base_url="https://app.example.com",
        mercure_url="https://hub.example.com/.well-known/mercure",
        auth_token="tok", user_id="user-1",
    )
    listener._post_result = AsyncMock()

    asyncio.run(listener._handle_event(json.dumps({
        "id": f"rmd-{verb}", "user_id": "user-1", "type": verb,
        "target_server_id": "web-1",
        "payload": {"finding_id": "fnd-1", "action": verb, "ip": "1.1.1.1",
                    "method": "waf", "dry_run": False, "applied_strategy": "waf",
                    "rule_id": "1.1.1.1/32"},
        "ttl_seconds": 300,
        "source": REMEDIATION_SOURCE,
    })))

    ip_ban.ban_ip.assert_not_awaited()
    ip_ban.unban_ip.assert_not_awaited()
    response = listener._post_result.await_args.args[0]
    assert response.status == "error"
    assert response.error_message.startswith(f"{verb}_config_missing: cannot choose")
    assert "on the server itself" in response.error_message


@by_non_aws_row
def test_several_aws_accounts_refuse_it_the_same_way(monkeypatch, row):
    registry, _ = build_registry(monkeypatch, aws={"aws": [], "prod": []})
    registry.config.ip_ban_configs = _config().ip_ban_configs
    service = IPBanService(
        SimpleNamespace(get=lambda: registry.config), accounts=registry)

    with pytest.raises(UnknownAccountError, match="on the server itself"):
        service.configs_for_server(dict(row))


@pytest.mark.parametrize("row,warned", [
    (NON_AWS_ROWS[0], True), (NON_AWS_ROWS[3], True), (AWS_ROWS[0], False),
], ids=["hetzner", "custom", "ec2"])
def test_the_server_page_warns_before_opening_the_ban_manager(row, warned):
    app = MagicMock(demo_mode=False)
    screen = SimpleNamespace(
        app=app, _instance=dict(row), _refuse_if_unresolved=lambda: False)

    ServerActionsScreen.action_action_8(screen)

    app.push_screen.assert_called_once()
    assert app.notify.called is warned
    if warned:
        said = app.notify.call_args.args[0]
        assert "listed AWS servers only" in said
        assert f"on {row['name']} itself" in said
        # Two rows of the notice area on a narrow terminal.
        assert len(said) <= 90


def test_block_ip_does_not_claim_an_unlisted_site_is_protected():
    ip_ban = _ip_ban_service()
    tools = _unlisted_tools(ip_ban)

    out = asyncio.run(tools.block_ip("1.1.1.1", site="web-9"))

    ip_ban.ban_ip.assert_awaited_once_with("1.1.1.1", "waf-a")
    assert f"web-9 {UNLISTED}" in out
    assert "applied to the AWS ban configuration 'waf-a'" in out
    assert _last_audit(tools) == (True, "unlisted_server")


def test_ip_ban_set_does_not_claim_an_unlisted_site_is_protected():
    ip_ban = _ip_ban_service()
    tools = _unlisted_tools(ip_ban)

    out = asyncio.run(tools.ip_ban_set(
        ip_address="1.1.1.1", config_name="waf-a", site="web-9"))

    ip_ban.ban_ip.assert_awaited_once_with("1.1.1.1", "waf-a")
    assert f"web-9 {UNLISTED}" in out
    assert _last_audit(tools) == (True, "unlisted_server")


def test_a_relayed_block_does_not_claim_an_unlisted_target_is_protected():
    ip_ban = _ip_ban_service()
    executors = MagicMock()
    executors.find_instance = AsyncMock(return_value=None)
    executors.ip_ban_service = ip_ban
    listener = RelayListener(
        executors=executors, base_url="https://app.example.com",
        mercure_url="https://hub.example.com/.well-known/mercure",
        auth_token="tok", user_id="user-1",
    )
    listener._post_result = AsyncMock()

    asyncio.run(listener._handle_event(json.dumps({
        "id": "rmd-1", "user_id": "user-1", "type": "block_ip",
        "target_server_id": "web-9",
        "payload": {"finding_id": "fnd-1", "action": "block_ip", "ip": "1.1.1.1",
                    "method": "waf", "dry_run": False},
        "ttl_seconds": 300,
        "source": REMEDIATION_SOURCE,
    })))

    ip_ban.ban_ip.assert_awaited_once_with("1.1.1.1", "waf-a", note="unlisted_server")
    result = json.loads(listener._post_result.await_args.args[0].output)
    assert f"web-9 {UNLISTED}" in result["stdout_tail"]


@pytest.mark.parametrize("verb", ["ban_ip", "unban_ip"])
def test_the_ban_audit_trail_keeps_the_note(tmp_path, verb):
    config = _config()
    config.ip_ban_audit_path = str(tmp_path / "audit.json")
    service = IPBanService(SimpleNamespace(get=lambda: config))
    service._strategies["waf"] = SimpleNamespace(
        ban_ip=AsyncMock(return_value={"success": True, "message": "ok"}),
        unban_ip=AsyncMock(return_value={"success": True, "message": "ok"}),
    )

    asyncio.run(getattr(service, verb)("1.1.1.1", "waf-a", note="unlisted_server"))

    assert "unlisted_server" in (tmp_path / "audit.json").read_text()


def test_a_block_for_an_azure_server_is_refused_with_the_advice():
    row = record_to_row("azure", ServerRecord(
        id="00000000-0000-4000-8000-000000000001",  # leak-guard:allow, a made-up ID
        name="web-1", state="running", public_ip="9.9.9.9",
    ))
    ip_ban = _ip_ban_service()
    tools = _tools(row, ip_ban)

    out = asyncio.run(tools.block_ip("1.1.1.1", site="web-1"))

    ip_ban.ban_ip.assert_not_awaited()
    ip_ban.unban_ip.assert_not_awaited()
    assert "applied: False" in out
    assert "ufw insert 1 deny from 1.1.1.1" in out
    assert _last_audit(tools) == (False, "not_aws_server")
