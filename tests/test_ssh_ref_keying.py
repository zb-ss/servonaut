"""Tests for the shared personal-ref keying module."""

from __future__ import annotations

import asyncio
import json
from unittest.mock import AsyncMock, MagicMock

import pytest

from servonaut.services.api_client import APIClient, APIError
from servonaut.services.bw_ssh_config_service import BwSshConfigService
from servonaut.services.ssh_ref_keying import (
    CustomRefsUnsupportedError,
    RefKey,
    delete_ref,
    read_ref,
    ref_target,
    rollup_index,
    save_ref,
)
from servonaut.services.vault.personal_targets import custom_binding_id

COLO = {"id": "custom-web-1", "name": "web-1", "provider": "Colo", "is_custom": True}
LEGACY = {**COLO, "provider": "Hetzner"}
NEW_ID = custom_binding_id("web-1")
REF = {"item_id": "item-1"}
ROW = {"ssh_credential_provider": "bitwarden_pm", "ssh_credential_ref": REF}


def _run(coro):  # type: ignore[no-untyped-def]
    return asyncio.run(coro)


def _err(status: int) -> APIError:
    return APIError(code="x", message="boom", status=status)


@pytest.fixture
def api():
    mock = MagicMock(spec=APIClient)
    mock.get = AsyncMock(return_value=dict(ROW))
    mock.put = AsyncMock(return_value={})
    mock.post = AsyncMock(return_value={})
    mock.delete = AsyncMock(return_value={})
    return mock


@pytest.fixture
def mirror(tmp_path):
    return tmp_path / "bw_ssh_refs.json"


@pytest.fixture
def service(api, mirror):
    return BwSshConfigService(api, refs_cache_path=mirror)


def _path(provider: str, instance_id: str) -> str:
    return f"/api/v1/me/instances/{provider}/{instance_id}/ssh-ref"


class TestRefTarget:
    def test_custom_colo(self):
        t = ref_target(COLO)
        assert t.primary == ("custom", NEW_ID)
        assert t.legacy is None

    def test_custom_legacy_label(self):
        t = ref_target(LEGACY)
        assert t.primary == ("custom", NEW_ID)
        assert t.legacy == ("hetzner", "custom-web-1")
        assert t.keys == (t.primary, t.legacy)

    def test_custom_name_with_space(self):
        t = ref_target({"id": "custom-Web 1", "name": "Web 1", "provider": "aws", "is_custom": True})
        assert t.primary == ("custom", custom_binding_id("Web 1"))
        assert t.legacy is None

    def test_aws_without_provider(self):
        assert ref_target({"id": "i-0abc"}).primary == ("aws", "i-0abc")

    def test_an_id_alone_means_aws_only_when_it_is_an_ec2_id(self):
        assert ref_target({"id": "srv-1"}) is None

    @pytest.mark.parametrize("label", ["gcp", "azure"])
    def test_gcp_and_azure_cloud_rows(self, label):
        assert ref_target({"id": "x-1", "provider": label}).primary == (label, "x-1")

    def test_ovh_label_lowercased(self):
        assert ref_target({"id": "srv-1", "provider": "OVH"}).primary == ("ovh", "srv-1")

    @pytest.mark.parametrize("label", ["digitalocean", "examplecloud", "mystery"])
    def test_unsupported_cloud_provider(self, label):
        assert ref_target({"id": "x-1", "provider": label}) is None

    def test_custom_blank_name(self):
        assert ref_target({"id": "custom-", "name": " ", "provider": "aws", "is_custom": True}) is None

    def test_cloud_invalid_id(self):
        assert ref_target({"id": "bad id!", "provider": "aws"}) is None

    def test_non_mapping(self):
        assert ref_target("web-1") is None  # type: ignore[arg-type]

    def test_refkey_equals_tuple(self):
        assert RefKey("aws", "i-1") == ("aws", "i-1")


class TestReadRef:
    def test_new_key_hit_single_get(self, service, api):
        found = _run(read_ref(service, ref_target(LEGACY)))
        assert found.key == ("custom", NEW_ID)
        assert api.get.await_count == 1

    def test_new_404_then_legacy_hit(self, service, api):
        api.get.side_effect = [_err(404), dict(ROW)]
        found = _run(read_ref(service, ref_target(LEGACY)))
        assert found.key == ("hetzner", "custom-web-1")
        assert [c.args[0] for c in api.get.await_args_list] == [
            _path("custom", NEW_ID),
            _path("hetzner", "custom-web-1"),
        ]

    def test_both_404(self, service, api):
        api.get.side_effect = _err(404)
        assert _run(read_ref(service, ref_target(LEGACY))) is None

    def test_colo_one_get(self, service, api):
        api.get.side_effect = _err(404)
        assert _run(read_ref(service, ref_target(COLO))) is None
        assert api.get.await_count == 1

    def test_405_uses_legacy_mirror_entry(self, service, api, mirror):
        mirror.write_text(json.dumps({"hetzner/custom-web-1": ROW}))
        api.get.side_effect = _err(405)
        found = _run(read_ref(service, ref_target(LEGACY)))
        assert found.key == ("hetzner", "custom-web-1")
        assert found.row["ssh_credential_ref"]["item_id"] == "item-1"


class TestSaveRef:
    def _save(self, service, instance):
        return _run(save_ref(service, ref_target(instance), REF, "bitwarden_pm"))

    def test_colo(self, service, api, mirror):
        key = self._save(service, COLO)
        assert key == ("custom", NEW_ID)
        assert api.put.await_args.args[0] == _path("custom", NEW_ID)
        assert f"custom/{NEW_ID}" in json.loads(mirror.read_text())
        api.delete.assert_not_awaited()

    def test_legacy_removed(self, service, api, mirror):
        mirror.write_text(json.dumps({"hetzner/custom-web-1": ROW}))
        key = self._save(service, LEGACY)
        assert key == ("custom", NEW_ID)
        api.delete.assert_awaited_once_with(_path("hetzner", "custom-web-1"))
        cache = json.loads(mirror.read_text())
        assert f"custom/{NEW_ID}" in cache
        assert "hetzner/custom-web-1" not in cache

    def test_legacy_delete_failure_ignored(self, service, api):
        api.delete.side_effect = _err(500)
        assert self._save(service, LEGACY) == ("custom", NEW_ID)

    def test_put_404_colo_unsupported(self, service, api, mirror):
        api.put.side_effect = _err(404)
        with pytest.raises(CustomRefsUnsupportedError):
            self._save(service, COLO)
        assert api.put.await_count == 1
        assert not mirror.exists() or json.loads(mirror.read_text()) == {}

    def test_put_404_legacy_falls_back(self, service, api, mirror):
        api.put.side_effect = [_err(404), {}]
        key = self._save(service, LEGACY)
        assert key == ("hetzner", "custom-web-1")
        assert api.put.await_count == 2
        api.delete.assert_not_awaited()
        assert list(json.loads(mirror.read_text())) == ["hetzner/custom-web-1"]

    def test_put_402_propagates(self, service, api):
        api.put.side_effect = _err(402)
        with pytest.raises(APIError) as exc:
            self._save(service, LEGACY)
        assert exc.value.status == 402

    def test_cloud_404_propagates(self, service, api):
        api.put.side_effect = _err(404)
        with pytest.raises(APIError):
            self._save(service, {"id": "i-0abc"})


class TestDeleteRef:
    def test_both_paths(self, service, api):
        assert _run(delete_ref(service, ref_target(LEGACY))) is True
        assert [c.args[0] for c in api.delete.await_args_list] == [
            _path("custom", NEW_ID),
            _path("hetzner", "custom-web-1"),
        ]

    def test_first_failure_still_attempts_second(self, service, api):
        api.delete.side_effect = [_err(500), {}]
        with pytest.raises(APIError) as exc:
            _run(delete_ref(service, ref_target(LEGACY)))
        assert exc.value.status == 500
        assert api.delete.await_count == 2

    def test_colo_single_delete(self, service, api):
        _run(delete_ref(service, ref_target(COLO)))
        assert api.delete.await_count == 1


class TestRollupIndex:
    def test_lowercases_and_skips_non_dicts(self):
        rows = [{"provider": "Custom", "instance_id": "a-1"}, "junk", None]
        index = rollup_index(rows)
        assert list(index) == [("custom", "a-1")]


def test_a_shared_row_never_gets_a_personal_custom_key():
    from servonaut.services.shared_servers import shared_row

    record = {"id": "srv-1", "name": "web-1", "is_custom": True, "hostname": "10.0.0.5"}
    row = shared_row(record, {"slug": "team-a", "name": "Team A"})
    assert row["is_custom"] is True
    assert ref_target(row) is None


def _unlabelled(label):
    row = {"id": "custom-web-1", "name": "web-1", "is_custom": True}
    if label is not None:
        row["provider"] = label
    return row


UNLABELLED = [None, "", " ", "custom", "Custom", " CUSTOM "]


class TestUnlabelledCustomServer:
    """Released versions saved these under custom/custom-<name>."""

    @pytest.mark.parametrize("label", UNLABELLED)
    def test_keys(self, label):
        t = ref_target(_unlabelled(label))
        assert t.primary == ("custom", NEW_ID)
        assert t.legacy == ("custom", "custom-web-1")
        assert t.keys == (t.primary, t.legacy)

    def test_invalid_row_id_has_no_legacy(self):
        row = {**_unlabelled(""), "id": "bad id!"}
        t = ref_target(row)
        assert t.primary == ("custom", NEW_ID)
        assert t.legacy is None

    def test_other_label_keeps_no_legacy(self):
        assert ref_target(_unlabelled("Colo")).legacy is None

    @pytest.mark.parametrize("label", ["", "custom", "Custom"])
    def test_read_falls_back_to_legacy(self, service, api, label):
        api.get.side_effect = [_err(404), dict(ROW)]
        found = _run(read_ref(service, ref_target(_unlabelled(label))))
        assert found.key == ("custom", "custom-web-1")
        assert [c.args[0] for c in api.get.await_args_list] == [
            _path("custom", NEW_ID),
            _path("custom", "custom-web-1"),
        ]

    @pytest.mark.parametrize("label", ["", "custom", "Custom"])
    def test_save_moves_it(self, service, api, mirror, label):
        mirror.write_text(json.dumps({"custom/custom-web-1": ROW}))
        key = _run(save_ref(service, ref_target(_unlabelled(label)), REF, "bitwarden_pm"))
        assert key == ("custom", NEW_ID)
        assert api.put.await_args.args[0] == _path("custom", NEW_ID)
        api.delete.assert_awaited_once_with(_path("custom", "custom-web-1"))
        cache = json.loads(mirror.read_text())
        assert f"custom/{NEW_ID}" in cache
        assert "custom/custom-web-1" not in cache

    @pytest.mark.parametrize("label", ["", "custom", "Custom"])
    def test_put_404_is_unsupported_after_one_put(self, service, api, mirror, label):
        api.put.side_effect = _err(404)
        with pytest.raises(CustomRefsUnsupportedError):
            _run(save_ref(service, ref_target(_unlabelled(label)), REF, "bitwarden_pm"))
        assert api.put.await_count == 1
        api.delete.assert_not_awaited()
        assert not mirror.exists() or json.loads(mirror.read_text()) == {}

    @pytest.mark.parametrize("label", ["", "custom", "Custom"])
    def test_delete_removes_both(self, service, api, label):
        assert _run(delete_ref(service, ref_target(_unlabelled(label)))) is True
        assert [c.args[0] for c in api.delete.await_args_list] == [
            _path("custom", NEW_ID),
            _path("custom", "custom-web-1"),
        ]
