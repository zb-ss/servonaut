"""Vault binding targets of rows whose provider is not certain."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from servonaut.services.vault.auto_bind import (
    FETCH_FAILED,
    NO_HOST_KEYS,
    AutoBindRow,
    fetch_host_keys_for_rows,
    is_personal_server,
)
from servonaut.services.vault.personal_targets import instance_provider, instance_target
from servonaut.utils.validation import ValidationError

_UNKNOWN = {"id": "srv-1", "name": "web-1"}


def test_a_row_of_no_known_provider_is_not_bound_as_aws():
    assert instance_provider(_UNKNOWN) == ""
    with pytest.raises(ValidationError):
        instance_target(_UNKNOWN)


def test_a_row_of_no_known_provider_is_not_the_users_to_auto_bind():
    assert not is_personal_server(_UNKNOWN)


@pytest.mark.parametrize("label", ["gcp", "azure"])
def test_newly_accepted_providers_have_a_target(label):
    assert instance_target({"id": "vm-1", "provider": label}) == (label, "vm-1")


@pytest.mark.asyncio
async def test_no_ec2_console_read_for_a_row_of_no_known_provider():
    console_reads: list[object] = []

    async def visit_for_host_key(*_args: object, **_kwargs: object) -> str:
        return "unreachable"

    row = AutoBindRow(
        _UNKNOWN, status=NO_HOST_KEYS, host="10.0.0.1", port=22, login="admin",
    )

    await fetch_host_keys_for_rows(
        SimpleNamespace(visit_for_host_key=visit_for_host_key, instance_keys={}),
        [row],
        console_output_reader=lambda inst: console_reads.append(inst) or "",
    )

    assert console_reads == []
    assert row.status == FETCH_FAILED
