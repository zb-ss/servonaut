"""Exercise the snapshot mutation fake with the installed hcloud SDK."""

from __future__ import annotations

import pytest
from hcloud import APIException, Client
from hcloud.images import Image
from hcloud.locations import Location
from hcloud.server_types import ServerType
from hcloud.servers import Server
from requests import ConnectionError

from e2e.harness import fleet, hetzner_images as images
from e2e.harness.fake_providers import FakeProviders
from e2e.harness.fake_providers.hetzner import PRIMARY_LABEL, token_for

pytestmark = pytest.mark.e2e_pr
SOURCE_ID = fleet.HZ_CACHE_1.server_id
CREATE_IMAGE_PATH = f"/servers/{SOURCE_ID}/actions/create_image"


@pytest.fixture
def projects(providers: FakeProviders) -> FakeProviders:
    fleet.seed_provider_fleet(providers, ovh=False)
    fleet.seed_second_accounts(providers, ovh=False)
    images.seed_images(providers)
    images.seed_snapshot_mutation_cases(providers)
    return providers


def _client(providers: FakeProviders, label: str = PRIMARY_LABEL) -> Client:
    return Client(token=token_for(label), api_endpoint=providers.hetzner_url)


@pytest.mark.parametrize("fails", [False, True])
def test_snapshot_action_moves_from_running_to_its_outcome(projects: FakeProviders, fails: bool) -> None:
    client = _client(projects)
    projects.hetzner.script_next_snapshot(running_reads=1, fails=fails)
    created = client.servers.create_image(Server(id=SOURCE_ID), description="Before maintenance")

    assert created.image.status == "creating"
    assert created.image.image_size is None
    assert created.action.status == "running"
    assert created.action.resources == [
        {"type": "server", "id": SOURCE_ID}, {"type": "image", "id": created.image.id},
    ]
    action_route = client.servers.actions.get_by_id
    assert action_route(created.action.id).status == "running"
    second = _client(projects, fleet.HETZNER_SECOND_ACCOUNT)
    with pytest.raises(APIException) as wrong_project:
        second.servers.actions.get_by_id(created.action.id)
    assert wrong_project.value.code == "not_found"
    terminal = action_route(created.action.id)
    if fails:
        assert terminal.status == "error"
        assert terminal.error["code"] == "action_failed"
        with pytest.raises(APIException) as missing:
            client.images.get_by_id(created.image.id)
        assert missing.value.code == "not_found"
    else:
        assert terminal.status == "success"
        available = client.images.get_by_id(created.image.id)
        assert available.status == "available"
        assert available.image_size == 2.5
        assert available.created_from.id == SOURCE_ID


def test_pending_snapshot_retains_its_ids_until_resumed(projects: FakeProviders) -> None:
    client = _client(projects)
    projects.hetzner.script_next_snapshot(running_reads=None)
    created = client.servers.create_image(Server(id=SOURCE_ID))
    action_id = created.action.id

    assert client.servers.actions.get_by_id(action_id).status == "running"
    projects.hetzner.finish_snapshot(action_id)
    fresh_client = _client(projects)
    assert fresh_client.servers.actions.get_by_id(action_id).status == "success"
    assert fresh_client.images.get_by_id(created.image.id).status == "available"
    assert len(projects.requests("hetzner", method="POST", path=CREATE_IMAGE_PATH)) == 1


def test_successful_snapshot_action_can_omit_its_image_resource(projects: FakeProviders) -> None:
    client = _client(projects)
    projects.hetzner.script_next_snapshot(running_reads=1, include_image_resource=False)
    created = client.servers.create_image(
        Server(id=SOURCE_ID), labels={"request-id": "server-resource-only"},
    )
    expected_resources = [{"type": "server", "id": SOURCE_ID}]
    assert created.action.resources == expected_resources
    assert client.servers.actions.get_by_id(created.action.id).status == "running"

    completed = client.servers.actions.get_by_id(created.action.id)
    assert completed.status == "success"
    assert completed.resources == expected_resources
    (recovered,) = client.images.get_all(
        type=["snapshot"], label_selector="request-id=server-resource-only",
    )
    assert recovered.created_from.id == SOURCE_ID
    assert (recovered.id, recovered.status) == (created.image.id, "available")
    assert len(projects.requests("hetzner", method="POST", path=CREATE_IMAGE_PATH)) == 1


def test_lost_snapshot_reply_recovers_one_image_via_exact_label(projects: FakeProviders) -> None:
    client = _client(projects)
    labels = {"request-id": "fixture-match"}
    client.images.update(
        Image(id=images.PRIMARY_SNAPSHOT_ID), labels={"request-id": "fixture-match-extra"}
    )
    projects.hetzner.script_next_snapshot(lose_response=True)
    with pytest.raises(ConnectionError):
        client.servers.create_image(Server(id=SOURCE_ID), description="Daily image", labels=labels)

    selector = "request-id=fixture-match"
    (recovered,) = client.images.get_all(type=["snapshot"], label_selector=selector)
    assert recovered.created_from.id == SOURCE_ID
    assert recovered.labels == labels
    assert recovered.status == "available"
    second = _client(projects, fleet.HETZNER_SECOND_ACCOUNT)
    assert second.images.get_all(type=["snapshot"], label_selector=selector) == []
    (submission,) = projects.requests("hetzner", method="POST", path=CREATE_IMAGE_PATH)
    assert submission["status"] == 201
    assert submission["body"]["labels"] == labels


def test_convert_update_and_protect_the_existing_image(projects: FakeProviders) -> None:
    client = _client(projects)
    with pytest.raises(APIException) as unavailable:
        client.images.update(Image(id=images.PRIMARY_BACKUP_ID), type="snapshot")
    assert unavailable.value.code == "invalid_input"

    backup = client.images.get_by_id(images.AVAILABLE_BACKUP_ID)
    assert backup.bound_to.id == fleet.HZ_BUILD_1.server_id
    converted = backup.update(type="snapshot", description="Kept", labels={"purpose": "retention"})
    assert (converted.id, converted.type, converted.bound_to) == (backup.id, "snapshot", None)
    assert converted.update(labels={}).labels == {}
    assert client.images.get_by_id(converted.id).description == "Kept"

    protected = converted.change_protection(delete=True)
    finished = client.images.actions.get_by_id(protected.id)
    assert finished.resources == [{"type": "image", "id": converted.id}]
    assert finished.status == "success"
    with pytest.raises(APIException) as refusal:
        converted.delete()
    assert refusal.value.code == "protected"
    assert client.images.get_by_id(converted.id).protection == {"delete": True}

    converted.change_protection(delete=False)
    assert converted.delete() is True
    with pytest.raises(APIException) as missing:
        client.images.get_by_id(converted.id)
    assert missing.value.code == "not_found"


def test_read_only_project_refuses_snapshot_mutations(projects: FakeProviders) -> None:
    client = _client(projects)
    projects.hetzner.read_only = True
    snapshot = client.images.get_by_id(images.PRIMARY_SNAPSHOT_ID)
    actions = (
        lambda: client.servers.create_image(Server(id=SOURCE_ID)),
        lambda: snapshot.update(description="Changed"),
        lambda: snapshot.change_protection(delete=False),
        snapshot.delete,
    )

    for action in actions:
        with pytest.raises(APIException) as denied:
            action()
        assert denied.value.code == "token_readonly"
    assert client.images.get_by_id(snapshot.id).description == snapshot.description
    assert {request["status"] for request in projects.mutations("hetzner")} == {403}


@pytest.mark.parametrize(("server_type", "location", "reason"), [
    ("cx23", "fsn1", "architecture"),
    ("cax11", "hel1", "location"),
])
def test_clone_rejects_incompatible_options(
    projects: FakeProviders, server_type: str, location: str, reason: str,
) -> None:
    client = _client(projects, fleet.HETZNER_SECOND_ACCOUNT)
    with pytest.raises(APIException, match=reason):
        client.servers.create(
            name="clone-1", server_type=ServerType(name=server_type),
            image=Image(id=images.SECOND_SNAPSHOT_ID), location=Location(name=location),
        )
    assert client.servers.get_by_name("clone-1") is None


def test_primary_ipv4_price_is_reported_only_for_fsn1(projects: FakeProviders) -> None:
    client = _client(projects)
    pricing = client.request("GET", "/pricing")["pricing"]
    (ipv4,) = [item for item in pricing["primary_ips"] if item["type"] == "ipv4"]
    (rate,) = ipv4["prices"]
    assert rate["location"] == "fsn1"
    assert rate["price_hourly"] == {"net": "0.0015000000", "gross": "0.0017850000"}
    assert rate["price_monthly"] == {"net": "1.0000000000", "gross": "1.1900000000"}


def test_clone_recovers_the_accepted_server_with_project_price_evidence(projects: FakeProviders) -> None:
    client = _client(projects, fleet.HETZNER_SECOND_ACCOUNT)
    project = projects.hetzner_projects.get(fleet.HETZNER_SECOND_ACCOUNT)
    server_type = client.server_types.get_by_name("cax11")
    assert server_type.architecture == "arm"
    assert {price["location"]: price["price_monthly"]["gross"] for price in server_type.prices} == {
        "fsn1": "3.7900000000",
    }
    x86 = client.server_types.get_by_name("cx32")
    assert {price["location"]: price["price_monthly"]["gross"] for price in x86.prices} == {
        "fsn1": "6.8000000000",
        "nbg1": "8.0000000000",
    }
    pricing = client.request("GET", "/pricing")["pricing"]
    assert pricing["currency"] == "EUR"
    assert pricing["image"]["price_per_gb_month"]["gross"] == "0.0238000000"

    project.lose_next_server_create_response = True
    with pytest.raises(ConnectionError):
        client.servers.create(
            name="clone-1", server_type=server_type, image=Image(id=images.SECOND_SNAPSHOT_ID),
            location=Location(name="fsn1"), labels={"request-id": "clone-fixture"},
        )
    selector = "request-id=clone-fixture"
    (recovered,) = client.servers.get_all(name="clone-1", label_selector=selector)
    assert recovered.image.id == images.SECOND_SNAPSHOT_ID
    assert _client(projects).servers.get_all(name="clone-1", label_selector=selector) == []
    (submission,) = projects.requests("hetzner", method="POST", path="/servers")
    assert (submission["account"], submission["status"]) == (project.label, 201)
    assert submission["body"]["location"] == "fsn1"
