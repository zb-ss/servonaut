"""Check the fake image API through the installed Hetzner Cloud SDK."""

from __future__ import annotations

import pytest
from hcloud import APIException, Client
from hcloud.images import Image
from hcloud.server_types import ServerType

from e2e.harness import fleet, hetzner_images as images
from e2e.harness.fake_providers import FakeProviders
from e2e.harness.fake_providers.hetzner import PRIMARY_LABEL, token_for

pytestmark = pytest.mark.e2e_pr
OWNED_TYPES = ["snapshot", "backup"]


@pytest.fixture
def inventory(providers: FakeProviders) -> FakeProviders:
    fleet.seed_provider_fleet(providers, ovh=False)
    fleet.seed_second_accounts(providers, ovh=False)
    images.seed_images(providers)
    return providers


def _client(providers: FakeProviders, label: str = PRIMARY_LABEL) -> Client:
    return Client(token=token_for(label), api_endpoint=providers.hetzner_url)


def test_inventory_is_paginated_and_project_scoped(inventory: FakeProviders) -> None:
    primary = _client(inventory)
    second = _client(inventory, fleet.HETZNER_SECOND_ACCOUNT)

    primary_images = primary.images.get_all(type=OWNED_TYPES)
    assert [image.id for image in primary_images] == [
        images.PRIMARY_SNAPSHOT_ID, images.PRIMARY_BACKUP_ID, images.UNKNOWN_SOURCE_SNAPSHOT_ID
    ]
    primary_reads = inventory.requests("hetzner", account=PRIMARY_LABEL, path="/images")
    assert [read["query"]["page"] for read in primary_reads] == ["1", "2", "3"]

    second_images = second.images.get_all(type=OWNED_TYPES)
    assert [image.id for image in second_images] == [images.SECOND_SNAPSHOT_ID]
    assert primary_images[0].description == second_images[0].description == "Daily image"
    with pytest.raises(APIException) as missing:
        primary.images.get_by_id(images.SECOND_SNAPSHOT_ID)
    assert missing.value.code == "not_found"
    assert inventory.mutations("hetzner") == []


def test_image_detail_carries_fields_when_source_server_is_gone(inventory: FakeProviders) -> None:
    second = _client(inventory, fleet.HETZNER_SECOND_ACCOUNT)
    snapshot = second.images.get_by_id(images.SECOND_SNAPSHOT_ID)

    assert snapshot.id == images.SECOND_SNAPSHOT_ID
    assert snapshot.type == "snapshot"
    assert snapshot.architecture == "arm"
    assert snapshot.status == "available"
    assert snapshot.image_size == 4.5
    assert snapshot.created_from.id == images.RETIRED_SERVER_ID
    assert snapshot.created_from.name == "retired-1"
    assert snapshot.protection == {"delete": False}
    assert inventory.requests("hetzner", path=r"/servers/\d+") == []
    with pytest.raises(APIException) as missing:
        second.servers.get_by_id(images.RETIRED_SERVER_ID)
    assert missing.value.code == "not_found"

    primary = _client(inventory)
    protected = primary.images.get_by_id(images.PRIMARY_SNAPSHOT_ID)
    assert protected.protection == {"delete": True}
    backup = primary.images.get_by_id(images.PRIMARY_BACKUP_ID)
    assert (backup.type, backup.status, backup.image_size) == ("backup", "creating", None)
    assert primary.images.get_by_id(images.UNKNOWN_SOURCE_SNAPSHOT_ID).created_from is None


def test_empty_and_unavailable_images(inventory: FakeProviders) -> None:
    empty = _client(inventory, images.EMPTY_PROJECT)
    unavailable = _client(inventory, images.UNAVAILABLE_PROJECT)

    assert empty.images.get_all(type=OWNED_TYPES) == []
    with pytest.raises(APIException) as failure:
        unavailable.images.get_all(type=OWNED_TYPES)
    assert failure.value.code == "unauthorized"
    with pytest.raises(APIException) as failure:
        unavailable.images.get_by_id(images.PRIMARY_SNAPSHOT_ID)
    assert failure.value.code == "unauthorized"
    stock = unavailable.images.get_all(type=["system"], architecture=["x86"])
    assert [image.name for image in stock] == ["ubuntu-22.04", "debian-12"]
    assert unavailable.images.get_by_id(201).name == "ubuntu-22.04"
    assert inventory.mutations("hetzner") == []


def test_read_only_token_can_inspect_images(inventory: FakeProviders) -> None:
    project = inventory.hetzner_projects.get(fleet.HETZNER_SECOND_ACCOUNT)
    project.read_only = True
    second = _client(inventory, project.label)

    listed = second.images.get_all(type=OWNED_TYPES)
    assert [image.id for image in listed] == [images.SECOND_SNAPSHOT_ID]
    assert second.images.get_by_id(images.SECOND_SNAPSHOT_ID).description == "Daily image"
    with pytest.raises(APIException) as denied:
        second.servers.delete(second.servers.get_by_id(fleet.HZ_SECOND_WEB_1.server_id))
    assert denied.value.code == "token_readonly"
    assert project.server(fleet.HZ_SECOND_WEB_1.server_id) is not None


@pytest.mark.parametrize("image_id", [201, images.PRIMARY_SNAPSHOT_ID])
def test_existing_server_create_accepts_numeric_images(
    inventory: FakeProviders, image_id: int
) -> None:
    primary = _client(inventory)
    created = primary.servers.create(
        name="web-2", server_type=ServerType(name="cx23"), image=Image(id=image_id)
    )

    assert created.server.image.id == image_id
