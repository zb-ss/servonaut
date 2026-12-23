"""Which way a finding's IP block goes, by the provider of the server it names.

Only an EC2 instance can be shielded at the AWS control plane. A server of an
unrecognised provider is banned on the box, like every other non-AWS server.
"""
from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from servonaut.screens.findings import FindingDetailScreen

EC2_ID = "i-0123456789abcdef0"


async def _resolve(instance_id: str, rows: list[dict]):
    """The method chosen for a finding on *instance_id* with one WAF plane configured."""
    ip_ban = MagicMock()
    ip_ban.get_configs.return_value = [SimpleNamespace(method="waf")]
    tools = MagicMock()
    tools.detect_onbox_firewall = AsyncMock(return_value="ufw")
    app = SimpleNamespace(
        instances=rows, demo_mode=False,
        ip_ban_service=ip_ban, servonaut_tools=tools,
    )
    screen = FindingDetailScreen({"id": "fnd_01abc", "instance_id": instance_id})
    with patch.object(FindingDetailScreen, "app", new=property(lambda self: app)):
        return await screen._resolve_block_ip_method(), tools.detect_onbox_firewall


@pytest.mark.asyncio
@pytest.mark.parametrize("row", [
    {"id": "srv-1", "name": "web-1", "provider": "examplecloud"},
    {"id": "srv-1", "name": "web-1"},
    {"id": "custom-web-1", "name": "web-1", "is_custom": True, "provider": "aws"},
    {
        "id": "hetzner-robot-1", "name": "web-1",
        "is_hetzner_robot": True, "provider": "Hetzner Robot",
    },
], ids=["labelled-unknown", "unlabelled-unknown", "custom-labelled-aws", "hetzner-robot"])
async def test_a_server_that_is_not_ec2_is_banned_on_the_box(row):
    resolved, detect = await _resolve(row["id"], [row])
    assert resolved == ("ufw", None)
    detect.assert_awaited_once_with(row["id"])


@pytest.mark.asyncio
@pytest.mark.parametrize("rows", [
    [{"id": EC2_ID, "name": "web-1"}],
    # A finding raised before the fleet list loads.
    [],
], ids=["ec2", "not-listed"])
async def test_ec2_and_unlisted_servers_keep_the_control_plane(rows):
    resolved, detect = await _resolve(EC2_ID, rows)
    assert resolved == ("waf", None)
    detect.assert_not_awaited()
