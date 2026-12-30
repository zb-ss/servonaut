"""The server list's facts: fixed names, one label each."""

from __future__ import annotations

import re

from servonaut.widgets.fleet_fields import FLEET_FIELDS, instance_values
from servonaut.widgets.instance_table import COLUMNS

AWS = {"id": "i-1", "name": "web-1", "type": "t3.micro", "state": "running", "region": "us-east-1"}


def test_the_names_are_fixed() -> None:
    """A name stands for one fact for good: add names here, never rename or reuse one."""
    assert [spec.id for spec in FLEET_FIELDS] == [
        "name", "public_ip", "private_ip", "hostname", "project", "region", "type", "id",
        "key_name", "state", "provider", "team", "team_login", "username", "port", "group",
        "account", "account_id",
    ]
    assert all(re.fullmatch(r"[a-z][a-z0-9_]*", spec.id) for spec in FLEET_FIELDS)


def test_a_column_for_a_fact_has_the_name_of_the_fact() -> None:
    # The row number and the result of the last key check are not in the details.
    assert {column.key for column in COLUMNS} - {spec.id for spec in FLEET_FIELDS} == {"index", "ssh_check"}


def test_a_fact_the_server_does_not_have_is_left_out() -> None:
    assert list(instance_values(AWS)) == ["name", "region", "type", "id", "state"]
    assert instance_values(None) == {} and instance_values({"name": ""}) == {}
    # A number is a value, also when it is zero.
    assert instance_values({"port": 0}) == {"port": "0"}
