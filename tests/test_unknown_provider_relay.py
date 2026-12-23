"""Relayed bans never use an AWS config for a server of an unrecognised provider."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from servonaut.config.schema import AppConfig, IPBanConfig
from servonaut.services.ip_ban_service import IPBanService
from servonaut.services.relay_listener import RelayListener
from servonaut.services.remediation_executor import REMEDIATION_SOURCE

UNKNOWN_ROW = {"id": "vm-7", "name": "web-1", "provider": "examplecloud",
               "region": "eu-west-1", "public_ip": "1.1.1.1", "private_ip": "10.0.0.7"}


def _listener():
    config = AppConfig(ip_ban_configs=[
        IPBanConfig(name="waf-a", method="waf", ip_set_name="a", region="eu-west-1"),
    ])
    ip_ban = IPBanService(SimpleNamespace(get=lambda: config))
    ip_ban.ban_ip = AsyncMock(return_value={"success": True, "message": "banned"})
    ip_ban.unban_ip = AsyncMock(return_value={"success": True, "message": "unbanned"})
    executors = MagicMock()
    executors.find_instance = AsyncMock(return_value=dict(UNKNOWN_ROW))
    executors.ip_ban_service = ip_ban
    listener = RelayListener(
        executors=executors, base_url="https://app.example.com",
        mercure_url="https://hub.example.com/.well-known/mercure",
        auth_token="tok", user_id="user-1",
    )
    listener._post_result = AsyncMock()
    return listener, ip_ban


def _remediation(verb, method):
    return json.dumps({
        "id": f"rmd-{verb}", "user_id": "user-1", "type": verb,
        "target_server_id": "vm-7",
        "payload": {"finding_id": "fnd-1", "action": verb, "ip": "9.9.9.9",
                    "method": method, "dry_run": False, "applied_strategy": method,
                    "rule_id": "9.9.9.9/32"},
        "ttl_seconds": 300,
        "source": REMEDIATION_SOURCE,
    })


@pytest.mark.parametrize("verb", ["block_ip", "unblock_ip"])
def test_an_aws_method_is_refused(verb):
    listener, ip_ban = _listener()

    asyncio.run(listener._handle_event(_remediation(verb, "waf")))

    ip_ban.ban_ip.assert_not_awaited()
    ip_ban.unban_ip.assert_not_awaited()
    response = listener._post_result.await_args.args[0]
    assert response.status == "error"
    assert response.error_message.startswith(f"{verb}_config_missing: cannot choose")


@pytest.mark.parametrize("verb,handler", [
    ("block_ip", "_execute_onbox_block"), ("unblock_ip", "_execute_onbox_unblock"),
])
def test_an_on_box_method_still_runs(verb, handler):
    listener, ip_ban = _listener()
    onbox = AsyncMock(return_value=("success", "done", ""))
    setattr(listener, handler, onbox)

    asyncio.run(listener._handle_event(_remediation(verb, "ufw")))

    onbox.assert_awaited_once()
    assert onbox.await_args.args[2:] == ("9.9.9.9", "ufw")
    ip_ban.ban_ip.assert_not_awaited()
    ip_ban.unban_ip.assert_not_awaited()
