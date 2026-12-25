"""Which provider a server row belongs to, on every surface that asks."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from servonaut.config.schema import AppConfig
from servonaut.providers import descriptors
from servonaut.screens import _fleet_filter
from servonaut.screens._demo_resolve import replace_instances, row_source
from servonaut.screens._provider_accounts import inventory, row_service
from servonaut.services.accounts.registry import (
    AccountRegistry,
    UnknownAccountError,
    row_provider,
)
from servonaut.utils.instance_resolver import describe_candidate, is_aws_row
from servonaut.utils.match_utils import matches_conditions

EC2_ID = "i-0123456789abcdef0"
EC2 = {"id": EC2_ID, "name": "web-1"}
LABELLED_UNKNOWN = {"id": "vm-7", "name": "web-9", "provider": "examplecloud"}
BARE_UNKNOWN = {"id": "vm-7", "name": "web-9"}
UNKNOWN_ROWS = [LABELLED_UNKNOWN, BARE_UNKNOWN]

FLAGGED = [
    ({"id": "1", "is_custom": True, "provider": "colo"}, "custom"),
    ({"id": "2", "is_ovh": True}, "ovh"),
    ({"id": "3", "is_hetzner": True}, "hetzner"),
    ({"id": "4", "is_hetzner_robot": True}, "hetzner-robot"),
    ({"id": "5", "is_shared": True, "provider": "ops"}, "shared"),
]
KNOWN = [(EC2, "aws"), *FLAGGED]


def _app() -> SimpleNamespace:
    return SimpleNamespace(
        aws_service=object(), hetzner_service=object(), ovh_service=object(),
    )


@pytest.mark.parametrize("row, family", KNOWN)
def test_every_surface_agrees_on_a_known_row(row: dict, family: str) -> None:
    assert descriptors.row_family(row) == family
    assert _fleet_filter.row_provider(row) == family
    assert row_source(row) == family
    # A shared row with no other flag mirrors an EC2 instance to the accounts.
    assert row_provider(row) == ("aws" if family == "shared" else family)
    assert is_aws_row(row) is (family == "aws")
    assert descriptors.is_legacy_row(row)


@pytest.mark.parametrize("row", UNKNOWN_ROWS)
def test_no_surface_takes_an_unrecognised_row_for_aws(row: dict) -> None:
    assert descriptors.row_family(row) == descriptors.UNKNOWN
    assert _fleet_filter.row_provider(row) == descriptors.UNKNOWN
    assert row_source(row) == descriptors.UNKNOWN
    assert row_provider(row) == descriptors.UNKNOWN
    assert not is_aws_row(row)
    assert not descriptors.is_legacy_row(row)
    assert descriptors.descriptor_for(row) is None
    assert not matches_conditions(row, {"provider": "AWS"})
    assert row_service(_app(), row) is None
    assert inventory(_app(), descriptors.UNKNOWN) is None


@pytest.mark.parametrize("row", UNKNOWN_ROWS)
def test_no_account_acts_on_an_unrecognised_row(row: dict) -> None:
    registry = AccountRegistry(AppConfig())

    with pytest.raises(UnknownAccountError, match="provider of web-9 is not recognised"):
        registry.service_for(row)
    with pytest.raises(UnknownAccountError):
        registry.account_for(row)


@pytest.mark.parametrize(
    "row, family",
    [
        ({"id": "vm-7", "provider": " AWS "}, "aws"),
        ({"id": "vm-7", "provider": "EC2"}, "aws"),
        ({"id": "vm-7", "provider": "Amazon"}, "aws"),
        ({"id": "vm-7", "provider": ""}, "unknown"),
        ({"id": EC2_ID, "provider": None}, "aws"),
        ({"id": EC2_ID, "provider": "examplecloud"}, "unknown"),
        # A flagged family is never taken from the label alone.
        ({"id": EC2_ID, "provider": "hetzner"}, "unknown"),
        ({"id": "vm-7", "provider": "ovhcloud"}, "unknown"),
        ({"id": "vm-7", "provider": "custom"}, "unknown"),
        ({}, "unknown"),
        ({"is_shared": True, "is_hetzner": True}, "shared"),
        # Only a real True marks a shared row.
        ({"id": EC2_ID, "is_shared": "yes"}, "aws"),
        ({"is_custom": True, "is_hetzner": True}, "custom"),
    ],
)
def test_row_family(row: dict, family: str) -> None:
    assert descriptors.row_family(row) == family


def test_titles() -> None:
    assert [descriptors.title_for(row) for row, _family in KNOWN] == [
        "AWS", "Custom", "OVH", "Hetzner", "Hetzner Robot", "Team",
    ]
    assert descriptors.title_for(LABELLED_UNKNOWN) == "examplecloud"
    assert descriptors.title_for(BARE_UNKNOWN) == "Unknown"
    assert descriptors.title_for("unknown") == "Unknown"
    assert _fleet_filter.provider_label(LABELLED_UNKNOWN) == "examplecloud"
    assert _fleet_filter.provider_label(BARE_UNKNOWN) == "Unknown"


def test_ambiguity_message_names_an_unrecognised_rows_own_label() -> None:
    assert describe_candidate(LABELLED_UNKNOWN) == "vm-7 (examplecloud)"
    assert describe_candidate(BARE_UNKNOWN) == "vm-7 (unknown)"


def test_table_is_consistent() -> None:
    known = descriptors.families()
    built_in = {"aws", "hetzner", "ovh", "hetzner-robot", "custom", "shared"}
    # The app's own contract providers follow, each under a name kept for it.
    assert set(known) == built_in | {"gcp", "azure"}
    assert built_in <= descriptors.NEVER_REGISTERED
    assert set(known) - built_in <= descriptors.BUILTIN_ONLY
    assert not descriptors.NEVER_REGISTERED & descriptors.BUILTIN_ONLY
    for family in known:
        assert set(descriptors.descriptor_for(family).aliases) <= descriptors.NEVER_REGISTERED


def test_a_provider_rule_still_matches_an_ec2_row() -> None:
    assert matches_conditions(EC2, {"provider": "AWS"})


def test_facets_count_an_unrecognised_row_without_a_chip() -> None:
    rows = [row for row, _family in KNOWN]
    without = _fleet_filter.facets(rows, _fleet_filter.FleetFilter())
    assert tuple(without.providers) == (*_fleet_filter.PROVIDERS, "gcp", "azure")

    with_unknown = _fleet_filter.facets([*rows, BARE_UNKNOWN], _fleet_filter.FleetFilter())

    assert with_unknown.providers == {**without.providers, "unknown": 1}


def test_an_aws_refresh_keeps_an_unrecognised_row() -> None:
    app = SimpleNamespace(instances=[dict(EC2), dict(LABELLED_UNKNOWN)])

    rows = replace_instances(app, "aws", [dict(EC2, name="web-2")])

    assert [row["name"] for row in rows] == ["web-2", "web-9"]
