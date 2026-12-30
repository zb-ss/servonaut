"""The server list's facts: fixed names, one label each, and the search by the words on screen."""

from __future__ import annotations

import re

import pytest
from textual.app import App, ComposeResult

from servonaut.widgets.fleet_fields import FLEET_FIELDS, instance_values
from servonaut.widgets.instance_table import COLUMNS, InstanceTable

AWS = {"id": "i-1", "name": "web-1", "type": "t3.micro", "state": "running", "region": "us-east-1"}
OVH = {"id": "2", "name": "db-1", "is_ovh": True, "provider": "OVH", "state": "ACTIVE"}
ROBOT = {
    "id": "3", "name": "big-1", "is_hetzner_robot": True, "provider": "hetzner-robot", "state": "stopped",
}
CUSTOM = {"id": "4", "name": "runner-1", "is_custom": True, "provider": "custom", "state": "unknown"}
SHARED = {
    "id": "5", "name": "app-1", "is_shared": True, "team_name": "Ops", "provider": "Team Ops",
    "state": "shared",
}
FLEET = [AWS, OVH, ROBOT, CUSTOM, SHARED]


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


class _Table(App):
    def compose(self) -> ComposeResult:
        yield InstanceTable()


async def _found(query: str) -> list[str]:
    app = _Table()
    async with app.run_test():
        table = app.query_one(InstanceTable)
        table.populate([dict(row) for row in FLEET])
        table.configure_filters(query, None)
        return [row["name"] for row in table.searched_rows()]


@pytest.mark.asyncio
@pytest.mark.parametrize(("query", "names"), [
    ("aws", ["web-1"]),
    ("OVH", ["db-1"]),
    ("Hetzner Robot", ["big-1"]),
    ("hetzner-robot", ["big-1"]),
    ("custom", ["runner-1"]),
    ("Team Ops", ["app-1"]),
    ("running", ["web-1"]),
    ("Stopped", ["big-1"]),
    ("active", ["db-1"]),
    # Part of a state is not a state: it looks for names.
    ("run", ["runner-1"]),
    ("activ", []),
    # The provider matches from the start of a word, not from its middle.
    ("robot", ["big-1"]),
    ("ws", []),
    ("other", ["db-1", "runner-1", "app-1"]),
])
async def test_the_search_finds_a_server_by_the_provider_or_state_on_screen(query: str, names: list[str]) -> None:
    assert await _found(query) == names
