"""Instance list editor preload and verify badges for custom servers."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

from servonaut.app import ServonautApp
from servonaut.screens.instance_list import InstanceListScreen
from servonaut.services.vault.personal_targets import custom_binding_id

COLO = {
    "id": "custom-web-1", "name": "web-1", "provider": "Colo",
    "is_custom": True, "public_ip": "1.1.1.1",
}
LEGACY = {**COLO, "provider": "Hetzner"}
ROUTE_ID = custom_binding_id("web-1")


def _open_editor(instance, held):
    screen = InstanceListScreen()
    lookups = []

    async def _get(provider, instance_id):
        lookups.append((provider, instance_id))
        return held.get((provider, instance_id))

    app = MagicMock()
    app.bw_ssh_config_service = MagicMock()
    app.bw_ssh_config_service.get_personal_instance_ref = AsyncMock(side_effect=_get)
    app.push_screen_wait = AsyncMock(return_value=False)
    app.demo_mode = False
    captured = {}

    def _modal(inst, existing_ref=None):
        captured["existing_ref"] = existing_ref
        return MagicMock()

    with patch.object(type(screen), "app", property(lambda self: app)), patch(
        "servonaut.screens.ssh_ref_editor.SshRefEditorModal", side_effect=_modal
    ):
        asyncio.run(screen._open_ssh_ref_editor(dict(instance)))
    return lookups, captured["existing_ref"]


class TestEditorPreload:
    def test_custom_uses_route_key(self):
        row = {"ssh_credential_ref": {"item_id": "item-1"}}
        lookups, existing = _open_editor(COLO, {("custom", ROUTE_ID): row})
        assert lookups == [("custom", ROUTE_ID)]
        assert existing == row

    def test_legacy_label_falls_back(self):
        row = {"ssh_credential_ref": {"item_id": "item-1"}}
        lookups, existing = _open_editor(LEGACY, {("hetzner", "custom-web-1"): row})
        assert lookups == [("custom", ROUTE_ID), ("hetzner", "custom-web-1")]
        assert existing == row


def _badges(instances, rows):
    stand_in = SimpleNamespace(
        bw_ssh_config_service=SimpleNamespace(
            list_personal_instances=AsyncMock(return_value=rows)
        ),
        instances=instances,
        connection_instance=lambda row: row,
        screen=None,
    )
    asyncio.run(ServonautApp._refresh_ssh_verify_status(stand_in))
    return instances


class TestBadges:
    def test_custom_decorated_from_new_row(self):
        inst = dict(COLO)
        _badges([inst], [
            {"provider": "custom", "instance_id": ROUTE_ID, "ssh_verify_status": "verified"},
        ])
        assert inst["ssh_verify_status"] == "verified"

    def test_legacy_row_only(self):
        inst = dict(LEGACY)
        _badges([inst], [
            {"provider": "hetzner", "instance_id": "custom-web-1", "ssh_verify_status": "not_found"},
        ])
        assert inst["ssh_verify_status"] == "not_found"

    def test_new_row_wins_over_legacy(self):
        inst = dict(LEGACY)
        _badges([inst], [
            {"provider": "hetzner", "instance_id": "custom-web-1", "ssh_verify_status": "not_found"},
            {"provider": "custom", "instance_id": ROUTE_ID, "ssh_verify_status": "verified"},
        ])
        assert inst["ssh_verify_status"] == "verified"

    def test_cloud_provider_case_insensitive(self):
        inst = {"id": "i-1", "name": "db-1", "provider": "OVH"}
        _badges([inst], [
            {"provider": "ovh", "instance_id": "i-1", "ssh_verify_status": "verified"},
        ])
        assert inst["ssh_verify_status"] == "verified"

    def test_none_provider_does_not_raise(self):
        inst = {"id": "i-1", "name": "db-1", "provider": None}
        _badges([inst], [
            {"provider": "aws", "instance_id": "i-1", "ssh_verify_status": "verified"},
        ])
        assert inst["ssh_verify_status"] == "verified"
