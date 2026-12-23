"""From Compute Engine instances to server records and rows."""

from __future__ import annotations

import pytest

from servonaut.providers import rows
from servonaut.providers.contract import validate_record
from servonaut.services.gcp.mapping import (
    state_of,
    to_record,
    unread_zones,
    zone_of_scope,
)
from tests.gcp_api_fakes import WEB_ID, ZONE_B, ZONE_C, instance


def _record(body: dict, username: str = ""):
    return to_record(body, project="example-shop", default_username=username)


@pytest.mark.parametrize("status, state", [
    ("RUNNING", "running"),
    ("PENDING", "pending"),
    ("PROVISIONING", "pending"),
    ("STAGING", "pending"),
    ("PENDING_STOP", "shutting-down"),
    ("STOPPING", "shutting-down"),
    ("SUSPENDING", "shutting-down"),
    ("DEPROVISIONING", "shutting-down"),
    ("TERMINATED", "stopped"),
    ("STOPPED", "stopped"),
    ("SUSPENDED", "stopped"),
    ("REPAIRING", "unknown"),
    ("SOMETHING_NEW", "unknown"),
    (None, "unknown"),
])
def test_every_status(status, state) -> None:
    assert state_of(status) == state


def test_a_row_as_the_fleet_sees_it() -> None:
    record = _record(instance(WEB_ID, "web-1", labels={"env": "test"}), "deploy")
    row = rows.record_to_row("gcp", validate_record(record))

    assert row == {
        "id": f"gcp-{WEB_ID}", "native_id": WEB_ID, "name": "web-1", "type": "e2-small",
        "state": "running", "public_ip": "9.9.9.9", "private_ip": "10.0.0.2",
        "region": ZONE_B, "key_name": "", "provider": "gcp", "hostname": None,
        "username": "deploy", "port": None,
        "tags": {"env": "test", "gcp-project": "example-shop"},
    }


def test_the_primary_interface_wins_over_the_order_of_the_list() -> None:
    body = instance(WEB_ID, "web-1", networkInterfaces=[
        {"name": "nic1", "networkIP": "10.1.0.9", "accessConfigs": [{"natIP": "1.1.1.1"}]},
        {"name": "nic0", "networkIP": "10.0.0.2", "accessConfigs": [{"natIP": "9.9.9.9"}]},
    ])

    assert (_record(body).public_ip, _record(body).private_ip) == ("9.9.9.9", "10.0.0.2")


def test_another_interface_gives_the_public_address_the_first_lacks() -> None:
    body = instance(WEB_ID, "web-1", networkInterfaces=[
        {"name": "nic0", "networkIP": "10.0.0.2"},
        {"name": "nic1", "networkIP": "10.1.0.9", "accessConfigs": [{"natIP": "1.1.1.1"}]},
    ])

    assert (_record(body).public_ip, _record(body).private_ip) == ("1.1.1.1", "10.0.0.2")


def test_ipv6_is_used_only_without_an_ipv4_address() -> None:
    v6 = {"ipv6AccessConfigs": [{"externalIpv6": "2001:db8::1"}]}
    body = instance(WEB_ID, "web-1", networkInterfaces=[{"name": "nic0", **v6}])
    assert _record(body).public_ip == "2001:db8::1"

    both = instance(WEB_ID, "web-1", networkInterfaces=[
        {"name": "nic0", **v6},
        {"name": "nic1", "accessConfigs": [{"natIP": "8.8.8.8"}]},
    ])
    assert _record(both).public_ip == "8.8.8.8"


def test_no_address_at_all() -> None:
    record = _record(instance(WEB_ID, "web-1", networkInterfaces=[{"name": "nic0"}]))

    assert (record.public_ip, record.private_ip) == (None, None)


def test_a_label_cannot_pass_for_the_project() -> None:
    record = _record(instance(WEB_ID, "web-1", labels={"gcp-project": "somewhere-else"}))

    assert record.tags == {"gcp-project": "example-shop"}


@pytest.mark.parametrize("bad", ["", "0", "web-1", "12/../3", "1" * 21, True, None])
def test_an_entry_without_a_numeric_id_is_skipped(bad) -> None:
    assert _record(instance(bad, "web-1")) is None


def test_an_invalid_user_name_is_no_hint() -> None:
    assert _record(instance(WEB_ID, "web-1"), "-oProxyCommand=x").ssh_username is None


def test_only_unread_zones_that_were_asked_for_count() -> None:
    unread = (f"zones/{ZONE_B}", f"zones/{ZONE_C}", f"projects/p/zones/{ZONE_C}", "regions/x")

    assert unread_zones(unread, ()) == (ZONE_B, ZONE_C, "regions/x")
    assert unread_zones(unread, (ZONE_B,)) == (ZONE_B, "regions/x")
    assert zone_of_scope("zones/../x") is None
