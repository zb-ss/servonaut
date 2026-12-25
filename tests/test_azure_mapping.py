"""Resource Graph rows as server records."""

from __future__ import annotations

import pytest

from servonaut.providers.contract import validate_record
from servonaut.services.azure.locations import Place
from servonaut.services.azure.mapping import (
    RESOURCE_GROUP_TAG,
    SUBSCRIPTION_TAG,
    VM_ID_RE,
    place_of,
    state_from_code,
    state_from_statuses,
    to_record,
)

SUB = "11111111-aaaa-bbbb-cccc-111111111111"  # leak-guard:allow, a made-up ID
VM_ID = "55555555-aaaa-bbbb-cccc-555555555555"  # leak-guard:allow, a made-up ID
OWN_TAGS = {SUBSCRIPTION_TAG: SUB, RESOURCE_GROUP_TAG: "web-rg"}


def _row(**changes: object) -> dict:
    row = {
        "id": f"/subscriptions/{SUB}/resourceGroups/web-rg/providers/x/web-1",
        "name": "web-1",
        "location": "westeurope",
        "subscriptionId": SUB.upper(),
        "resourceGroup": "web-rg",
        "tags": {"env": "test"},
        "vmId": VM_ID.upper(),
        "size": "Standard_B1s",
        "power": "PowerState/running",
        "adminUsername": "azureuser",
        "priority": "",
        "scaleSet": "",
        "privateIp": "10.0.0.4",
        "publicIp": "9.9.9.9",
        "fqdn": "web-1.westeurope.cloudapp.azure.com",
    }
    row.update(changes)
    return row


def _record(default_username: str = "", **changes: object):
    record = to_record(_row(**changes), default_username=default_username)
    assert record is not None
    # Every record must pass the contract, or the app does not list it.
    return validate_record(record)


def test_a_full_row() -> None:
    record = _record()
    assert (record.id, record.name, record.state) == (VM_ID, "web-1", "running")
    assert (record.type, record.region) == ("Standard_B1s", "westeurope")
    assert (record.public_ip, record.private_ip) == ("9.9.9.9", "10.0.0.4")
    assert record.hostname == "web-1.westeurope.cloudapp.azure.com"
    assert (record.ssh_username, record.ssh_port) == ("azureuser", None)
    assert record.tags == {**OWN_TAGS, "env": "test"}


@pytest.mark.parametrize("vm_id", [None, "", "web-1", 5, f"{VM_ID}\n"])
def test_a_row_without_a_machine_id_has_no_record(vm_id: object) -> None:
    assert to_record(_row(vmId=vm_id), default_username="") is None


@pytest.mark.parametrize("row", [None, "row", [], {}])
def test_a_row_that_cannot_be_read_has_no_record(row: object) -> None:
    assert to_record(row, default_username="") is None
    assert place_of(row) is None


@pytest.mark.parametrize("value", [None, "", "null", "fe80::1%eth0", "10.0.0.4, 10.0.0.5", ["x"]])
def test_a_server_without_a_usable_address_is_still_listed(value: object) -> None:
    record = _record(publicIp=value, privateIp=value, fqdn=value if value != "null" else "")
    assert (record.public_ip, record.private_ip, record.name) == (None, None, "web-1")


def test_an_ipv6_address_is_kept() -> None:
    assert _record(publicIp="2606:4700:4700::1111").public_ip == "2606:4700:4700::1111"


def test_rows_of_one_server_with_other_addresses_each_make_a_record() -> None:
    first, second = _record(privateIp="10.0.0.4"), _record(privateIp="10.0.1.4")
    assert first.id == second.id
    assert (first.private_ip, second.private_ip) == ("10.0.0.4", "10.0.1.4")


@pytest.mark.parametrize("fqdn", ["bad name", "-x.example.com", "a" * 254])
def test_an_unusable_dns_name_is_dropped(fqdn: str) -> None:
    assert _record(fqdn=fqdn).hostname is None


@pytest.mark.parametrize("code, state", [
    ("PowerState/running", "running"),
    ("PowerState/starting", "pending"),
    ("PowerState/stopping", "shutting-down"),
    ("PowerState/deallocating", "shutting-down"),
    ("PowerState/stopped", "stopped"),
    ("PowerState/deallocated", "stopped"),
    ("PowerState/hibernating", "unknown"),
    ("ProvisioningState/succeeded", "unknown"),
    ("", "unknown"),
    (None, "unknown"),
])
def test_states(code: object, state: str) -> None:
    assert state_from_code(code) == state
    assert _record(power=code).state == state


def test_the_state_of_an_instance_view() -> None:
    statuses = [{"code": "ProvisioningState/succeeded"}, {"code": "PowerState/deallocated"}]
    assert state_from_statuses(statuses) == "stopped"
    for unusable in (None, {}, [], ["x"], [{"code": 5}], statuses[:1]):
        assert state_from_statuses(unusable) == "unknown", unusable


@pytest.mark.parametrize("admin, default, expected", [
    ("azureuser", "deploy", "azureuser"),
    ("", "deploy", "deploy"),
    (None, "deploy", "deploy"),
    ("bad user", "deploy", "deploy"),
    ("-oProxyCommand=x", "", None),
    ("", "bad user", None),
])
def test_the_user_name(admin: object, default: str, expected: object) -> None:
    assert _record(default, adminUsername=admin).ssh_username == expected


def test_spot_and_scale_set_tags() -> None:
    record = _record(priority="Spot", scaleSet=f"/subscriptions/{SUB}/x/web-set")
    assert record.tags["azure-priority"] == "spot"
    assert record.tags["azure-scale-set"] == "web-set"
    assert "azure-priority" not in _record(priority="Regular").tags


def test_a_user_tag_never_takes_a_reserved_name() -> None:
    record = _record(tags={
        "Azure-Subscription": "other", "azure-resource-group": "other",
        "azure-priority": "spot", "azure-scale-set": "x", "team": "web", "count": 3,
    })
    assert record.tags == {**OWN_TAGS, "team": "web"}


def test_the_apps_tags_survive_very_many_user_tags() -> None:
    record = _record(tags={f"tag-{number}": "x" for number in range(150)})
    assert record.tags[SUBSCRIPTION_TAG] == SUB


@pytest.mark.parametrize("tags", [None, "x", ["a"]])
def test_unreadable_tags_leave_the_apps_own(tags: object) -> None:
    assert _record(tags=tags).tags == OWN_TAGS


def test_the_place_of_a_row() -> None:
    assert place_of(_row()) == Place(SUB, "web-rg", "web-1")


@pytest.mark.parametrize("changes", [
    {"subscriptionId": "x"}, {"resourceGroup": "a/b"}, {"name": ".."},
    {"name": "a/b"}, {"name": ""}, {"name": "a\nb"},
])
def test_a_row_that_cannot_be_addressed_has_no_place(changes: dict) -> None:
    assert place_of(_row(**changes)) is None


def test_the_machine_id_rule() -> None:
    assert VM_ID_RE.fullmatch(VM_ID)
    assert not VM_ID_RE.fullmatch("web-1")
