"""Stored SSH-reference and vault-binding keys, per kind of server row.

A key that moves orphans what a user saved under it, so each row shape is
pinned to the exact key it produces.
"""

from __future__ import annotations

import asyncio
from unittest.mock import MagicMock, call

import pytest

from servonaut.services.api_client import APIError
from servonaut.services.bw_ssh_config_service import BwSshConfigService
from servonaut.services.shared_servers import shared_row
from servonaut.services.ssh_ref_keying import (
    CustomRefsUnsupportedError,
    RefKey,
    RefTarget,
    delete_ref,
    read_ref,
    ref_target,
    save_ref,
)
from servonaut.services.vault.personal_targets import custom_binding_id, instance_target
from servonaut.utils.validation import ValidationError

_EC2_ID = "i-0123456789abcdef0"
_ROBOT_ID = "hetzner-robot-v2-0123456789abcdef0123-7"
_ROUTE_ID = custom_binding_id("web-1")

_AWS = {"id": _EC2_ID, "name": "web-1"}
_OVH = {"id": "srv-1", "name": "web-2", "provider": "OVH", "is_ovh": True}
_HETZNER = {"id": "1234567", "name": "web-3", "provider": "hetzner", "is_hetzner": True}
_ROBOT = {
    "id": _ROBOT_ID, "name": "web-4", "provider": "hetzner-robot", "is_hetzner_robot": True,
}
_CUSTOM = {"id": "custom-web-1", "name": "web-1", "provider": "custom", "is_custom": True}
_SHARED = shared_row(
    {"id": "srv-9", "name": "web-5", "hostname": "10.0.0.9"}, {"slug": "ops", "name": "Ops"},
)


@pytest.mark.parametrize(
    "row, expected",
    [
        (_AWS, RefTarget(RefKey("aws", _EC2_ID))),
        ({**_AWS, "provider": "aws"}, RefTarget(RefKey("aws", _EC2_ID))),
        ({"instance_id": _EC2_ID}, RefTarget(RefKey("aws", _EC2_ID))),
        (_OVH, RefTarget(RefKey("ovh", "srv-1"))),
        (_HETZNER, RefTarget(RefKey("hetzner", "1234567"))),
        (_ROBOT, RefTarget(RefKey("hetzner-robot", _ROBOT_ID))),
        (_CUSTOM, RefTarget(RefKey("custom", _ROUTE_ID), RefKey("custom", "custom-web-1"))),
        (_SHARED, None),
    ],
    ids=["aws", "aws-labelled", "aws-instance-id-key", "ovh", "hetzner", "robot", "custom", "shared"],
)
def test_ref_keys_of_the_built_in_rows(row, expected):
    assert ref_target(row) == expected


@pytest.mark.parametrize(
    "row, expected",
    [
        (_AWS, ("aws", _EC2_ID)),
        (_OVH, ("ovh", "srv-1")),
        (_HETZNER, ("hetzner", "1234567")),
        (_ROBOT, ("hetzner-robot", _ROBOT_ID)),
        (_CUSTOM, ("custom", _ROUTE_ID)),
    ],
    ids=["aws", "ovh", "hetzner", "robot", "custom"],
)
def test_vault_targets_of_the_built_in_rows(row, expected):
    assert instance_target(row) == expected


@pytest.mark.parametrize("row", [_SHARED], ids=["shared"])
def test_rows_that_cannot_hold_a_vault_binding(row):
    with pytest.raises(ValidationError):
        instance_target(row)


def test_a_row_of_no_known_provider_has_no_ref_key():
    assert ref_target({"id": "srv-1", "name": "web-1"}) is None


@pytest.mark.parametrize("label", ["gcp", "azure"])
def test_cloud_rows_of_the_newly_accepted_providers_have_a_key(label):
    row = {"id": "vm-1", "name": "web-1", "provider": label}

    assert ref_target(row) == RefTarget(RefKey(label, "vm-1"))


@pytest.mark.parametrize("label", ["gcp", "azure"])
class TestCustomServerLabelledAsACloud:
    """The label is free text: it must not add a key or a request."""

    @staticmethod
    def _target(label: str) -> RefTarget:
        target = ref_target({**_CUSTOM, "provider": label})
        assert target == RefTarget(RefKey("custom", _ROUTE_ID), None)
        return target

    @staticmethod
    def _service() -> MagicMock:
        service = MagicMock(spec=BwSshConfigService)
        service.get_personal_instance_ref.return_value = None
        service.delete_personal_instance_ref.return_value = True
        return service

    def test_read(self, label):
        service = self._service()

        assert asyncio.run(read_ref(service, self._target(label))) is None

        assert service.method_calls == [call.get_personal_instance_ref("custom", _ROUTE_ID)]

    def test_save(self, label):
        service = self._service()

        saved = asyncio.run(save_ref(service, self._target(label), {"item_id": "x"}, "bitwarden"))

        assert saved == RefKey("custom", _ROUTE_ID)
        assert service.method_calls == [
            call.put_personal_instance_ref(
                provider="custom", instance_id=_ROUTE_ID,
                ssh_credential_ref={"item_id": "x"}, ssh_credential_provider="bitwarden",
            ),
        ]

    def test_save_refused(self, label):
        service = self._service()
        service.put_personal_instance_ref.side_effect = APIError(status=404, code="not_found", message="no")

        with pytest.raises(CustomRefsUnsupportedError):
            asyncio.run(save_ref(service, self._target(label), {"item_id": "x"}, "bitwarden"))

        assert service.put_personal_instance_ref.await_count == 1

    def test_delete(self, label):
        service = self._service()

        assert asyncio.run(delete_ref(service, self._target(label))) is True

        assert service.method_calls == [
            call.delete_personal_instance_ref(provider="custom", instance_id=_ROUTE_ID),
        ]
