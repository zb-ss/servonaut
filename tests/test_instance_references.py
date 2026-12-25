"""Instance references: ids, names and ``account/name`` across accounts."""

from __future__ import annotations

import pytest

from servonaut.utils.instance_resolver import (
    AmbiguousInstanceError,
    candidate_reference,
    describe_candidate,
    display_name,
    match_instances,
    qualified_reference,
    resolve_instance_from_lists,
    resolve_unique,
)

from .contract_fakes import registered_fake  # noqa: F401

PROD_WEB = {"id": "i-0aaa", "name": "web-1", "account": "prod", "account_qualified": True}
STAGING_WEB = {"id": "i-0bbb", "name": "web-1", "account": "staging", "account_qualified": True}
HETZNER_WEB = {"id": "42", "name": "web-1", "is_hetzner": True, "account": "hetzner"}
CUSTOM_EDGE = {"id": "custom-edge", "name": "edge", "is_custom": True}
OVH_CLOUD = {
    "id": "0123456789abcdef0123456789abcdef/5b1d", "name": "db-1",
    "is_ovh": True, "account": "eu", "account_qualified": True,
}
UNNAMED = {"id": "i-0ccc", "name": "", "account": "prod", "account_qualified": True}
FLEET = [PROD_WEB, STAGING_WEB, HETZNER_WEB, CUSTOM_EDGE, OVH_CLOUD, UNNAMED]


class TestDisplay:
    def test_rows_of_a_provider_with_several_accounts_show_their_account(self):
        assert display_name(PROD_WEB) == "prod/web-1"
        assert display_name(UNNAMED) == "prod/i-0ccc"

    def test_single_account_rows_show_their_plain_name(self):
        assert display_name(HETZNER_WEB) == "web-1"
        assert display_name(CUSTOM_EDGE) == "edge"

    def test_qualified_references(self):
        assert qualified_reference(HETZNER_WEB) == "hetzner/web-1"
        assert qualified_reference(CUSTOM_EDGE) == "custom/edge"
        assert qualified_reference(UNNAMED) == "prod/i-0ccc"

    def test_candidate_description_names_the_provider(self):
        assert describe_candidate(PROD_WEB) == "prod/web-1 (i-0aaa, AWS)"
        assert describe_candidate(CUSTOM_EDGE) == "custom/edge (custom-edge, custom)"


class TestResolution:
    @pytest.mark.parametrize(
        "reference, expected",
        [
            ("i-0bbb", STAGING_WEB),
            ("I-0BBB", STAGING_WEB),
            ("prod/web-1", PROD_WEB),
            ("STAGING/WEB-1", STAGING_WEB),
            ("prod/i-0aaa", PROD_WEB),
            ("hetzner/web-1", HETZNER_WEB),
            ("custom/edge", CUSTOM_EDGE),
            ("edge", CUSTOM_EDGE),
            ("db-1", OVH_CLOUD),
            # An OVH Public Cloud id carries a "/" of its own.
            ("0123456789abcdef0123456789abcdef/5b1d", OVH_CLOUD),
            ("eu/0123456789abcdef0123456789abcdef/5b1d", OVH_CLOUD),
            ("eu/db-1", OVH_CLOUD),
        ],
    )
    def test_references_that_pick_one_server(self, reference, expected):
        assert resolve_unique(reference, FLEET) is expected

    def test_a_shared_name_is_refused_with_every_candidate(self):
        with pytest.raises(AmbiguousInstanceError) as caught:
            resolve_unique("web-1", FLEET)
        error = caught.value
        assert {c["id"] for c in error.candidates} == {"i-0aaa", "i-0bbb", "42"}
        message = str(error)
        for ref in ("prod/web-1", "staging/web-1", "hetzner/web-1"):
            assert ref in message

    def test_hints_fall_back_to_ids_when_names_repeat_inside_an_account(self):
        # Two servers of one account sharing a Name tag (an auto-scaling group).
        first = {"id": "i-1", "name": "worker", "account": "aws"}
        second = {"id": "i-2", "name": "worker", "account": "aws"}
        with pytest.raises(AmbiguousInstanceError) as caught:
            resolve_unique("worker", [first, second])
        message = str(caught.value)
        assert "aws/worker" not in message
        assert "i-1 (AWS)" in message and "i-2 (AWS)" in message

    @pytest.mark.parametrize("reference", ["", "   ", "nope", "prod/nope", "nope/web-1", "/web-1"])
    def test_references_that_pick_nothing(self, reference):
        assert resolve_unique(reference, FLEET) is None

    def test_a_custom_server_named_like_a_qualified_reference_is_not_shadowed(self):
        lookalike = {"id": "custom-x", "name": "prod/web-1", "is_custom": True}
        matches = match_instances("prod/web-1", FLEET + [lookalike])
        assert {m["id"] for m in matches} == {"i-0aaa", "custom-x"}

    def test_an_unnamed_server_never_matches_an_empty_reference(self):
        assert match_instances("", [UNNAMED]) == []


# A registered provider chooses the text of its ids.
TAKEN = "examplecloud-1"
CONTRACT_ROW = {
    "id": TAKEN, "name": "runner", "provider": "examplecloud", "account": "lab",
}
OWN_SERVERS = [
    {"id": "i-0ddd", "name": TAKEN},
    {"id": "i-0eee", "name": TAKEN, "account": "prod"},
    {"id": "custom-x", "name": TAKEN, "is_custom": True},
]


@pytest.mark.parametrize("own", OWN_SERVERS, ids=["aws", "aws-account", "custom"])
@pytest.mark.parametrize("contract_name", ["runner", "", TAKEN])
def test_a_provider_id_never_hides_a_servers_name(
    registered_fake, own, contract_name,  # noqa: F811
) -> None:
    contract = {**CONTRACT_ROW, "name": contract_name}
    with pytest.raises(AmbiguousInstanceError) as caught:
        resolve_instance_from_lists(TAKEN.upper(), [own], [contract])
    candidates = caught.value.candidates
    assert len(candidates) == 2
    for row in candidates:
        reference = candidate_reference(row, candidates)
        assert reference in str(caught.value)
        assert resolve_unique(reference, candidates) is row


def test_a_provider_id_named_by_two_servers_of_its_account_stays_usable(
    registered_fake,  # noqa: F811
) -> None:
    twin = {**CONTRACT_ROW, "id": "examplecloud-2"}
    rows = [CONTRACT_ROW, twin, {"id": "custom-x", "name": TAKEN, "is_custom": True}]
    named = {**CONTRACT_ROW, "name": "runner"}
    with pytest.raises(AmbiguousInstanceError) as caught:
        resolve_unique(TAKEN, rows)
    reference = candidate_reference(named, rows)
    assert reference == f"lab/{TAKEN}"
    assert resolve_unique(reference, caught.value.candidates) is CONTRACT_ROW


def test_a_provider_id_alone_and_a_built_in_id_still_win(registered_fake) -> None:  # noqa: F811
    assert resolve_unique(TAKEN, [CONTRACT_ROW]) is CONTRACT_ROW
    ec2 = {"id": "i-0ddd", "name": "web-1"}
    lookalike = {**CONTRACT_ROW, "name": "i-0ddd"}
    assert resolve_unique("i-0ddd", [ec2, lookalike]) is ec2


def test_a_registered_providers_server_is_described_by_its_title(
    registered_fake,  # noqa: F811
) -> None:
    row = {"id": "examplecloud-101", "name": "web-1", "provider": "examplecloud", "account": "lab"}
    assert describe_candidate(row, [row]) == "lab/web-1 (examplecloud-101, ExampleCloud)"


def test_servers_sharing_a_name_are_told_apart_by_project_and_zone() -> None:
    def server(number: int, project: str) -> dict:
        return {
            "id": f"gcp-{number}", "native_id": str(number), "name": "web-1", "provider": "gcp",
            "account": "gcp", "region": "europe-west1-b", "tags": {"gcp-project": project},
        }

    rows = [server(1, "example-shop"), server(2, "example-lab")]
    with pytest.raises(AmbiguousInstanceError) as caught:
        resolve_unique("web-1", rows)
    assert "gcp-1 (Google Cloud, example-shop, europe-west1-b)" in str(caught.value)
    assert "gcp-2 (Google Cloud, example-lab, europe-west1-b)" in str(caught.value)
    # A name that picks one server needs no place.
    assert describe_candidate(rows[0], rows[:1]) == "gcp/web-1 (gcp-1, Google Cloud)"


def test_a_server_without_tags_or_zone_is_still_described() -> None:
    row = {"id": "gcp-1", "native_id": "1", "name": "web-1", "provider": "gcp", "account": "gcp"}
    assert describe_candidate(row, [row, {**row, "id": "gcp-2"}]) == "gcp-1 (Google Cloud)"


def test_the_google_cloud_project_tag_is_the_one_its_servers_carry() -> None:
    from servonaut.providers.builtin import GCP_DESCRIPTOR
    from servonaut.services.gcp.mapping import PROJECT_TAG

    assert GCP_DESCRIPTOR.project_tag == PROJECT_TAG


def _azure_server(number: int, group: str, **changes) -> dict:
    row = {
        "id": f"azure-{number}", "name": "web-1", "provider": "azure", "is_azure": True,
        "account": "azure", "region": "westeurope",
        "tags": {"azure-subscription": "sub-a", "azure-resource-group": group},
    }
    row.update(changes)
    return row


def test_azure_servers_alike_but_for_their_group_are_told_apart_by_it() -> None:
    rows = [_azure_server(1, "rg-web"), _azure_server(2, "rg-test")]

    assert [describe_candidate(row, rows) for row in rows] == [
        "azure-1 (Azure, sub-a, rg-web, westeurope)",
        "azure-2 (Azure, sub-a, rg-test, westeurope)",
    ]


@pytest.mark.parametrize("changes", [
    {"region": "northeurope"},
    {"tags": {"azure-subscription": "sub-b", "azure-resource-group": "rg-test"}},
])
def test_the_group_is_left_out_when_something_else_tells_them_apart(changes) -> None:
    rows = [_azure_server(1, "rg-web"), _azure_server(2, "rg-test", **changes)]

    assert describe_candidate(rows[0], rows) == "azure-1 (Azure, sub-a, westeurope)"


def test_the_azure_group_tag_is_the_one_its_servers_carry() -> None:
    from servonaut.providers.builtin import AZURE_DESCRIPTOR
    from servonaut.services.azure.mapping import RESOURCE_GROUP_TAG

    assert AZURE_DESCRIPTOR.group_tag == RESOURCE_GROUP_TAG
