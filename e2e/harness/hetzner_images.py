"""Project image inventory shared by the Hetzner journeys and QA sandbox."""

from __future__ import annotations

from e2e.harness import fleet
from e2e.harness.fake_providers import FakeProviders
from e2e.harness.fake_providers.hetzner import SeedImage

PRIMARY_SNAPSHOT_ID = 4400001
PRIMARY_BACKUP_ID = 4400002
SECOND_SNAPSHOT_ID = 4400003
UNKNOWN_SOURCE_SNAPSHOT_ID = 4400004
AVAILABLE_BACKUP_ID = 4400005
RETIRED_SERVER_ID = 4300003
EMPTY_PROJECT = "images-empty"
UNAVAILABLE_PROJECT = "images-unavailable"
EXTRA_PROJECTS = (EMPTY_PROJECT, UNAVAILABLE_PROJECT)

PRIMARY_SNAPSHOT = SeedImage(
    PRIMARY_SNAPSHOT_ID,
    "snapshot",
    "Daily image",
    image_size=2.5,
    created_from=(fleet.HZ_CACHE_1.server_id, fleet.HZ_CACHE_1.name),
    delete_protected=True,
)
PRIMARY_BACKUP = SeedImage(
    PRIMARY_BACKUP_ID,
    "backup",
    "Nightly backup",
    status="creating",
    created_from=(fleet.HZ_BUILD_1.server_id, fleet.HZ_BUILD_1.name),
    bound_to=fleet.HZ_BUILD_1.server_id,
)
SECOND_SNAPSHOT = SeedImage(
    SECOND_SNAPSHOT_ID,
    "snapshot",
    "Daily image",
    architecture="arm",
    image_size=4.5,
    created_from=(RETIRED_SERVER_ID, "retired-1"),
)
UNKNOWN_SOURCE_SNAPSHOT = SeedImage(
    UNKNOWN_SOURCE_SNAPSHOT_ID,
    "snapshot",
    "Archived image",
    image_size=1.5,
)
AVAILABLE_BACKUP = SeedImage(
    AVAILABLE_BACKUP_ID,
    "backup",
    "Ready backup",
    image_size=3.5,
    created_from=(fleet.HZ_BUILD_1.server_id, fleet.HZ_BUILD_1.name),
    bound_to=fleet.HZ_BUILD_1.server_id,
    disk_size=80,
)


def seed_images(providers: FakeProviders, *, multi: bool = True) -> None:
    """Seed image cases after the corresponding provider fleet has been seeded."""
    providers.hetzner.seed_images((PRIMARY_SNAPSHOT, PRIMARY_BACKUP, UNKNOWN_SOURCE_SNAPSHOT))
    # Force SDK pagination without cluttering the inventory with fixture rows.
    providers.hetzner.image_page_size = 1
    if multi:
        providers.hetzner_projects.get(fleet.HETZNER_SECOND_ACCOUNT).seed_images((SECOND_SNAPSHOT,))
        providers.add_hetzner_project(EMPTY_PROJECT).read_only = True
        providers.add_hetzner_project(UNAVAILABLE_PROJECT).image_fail_with = "unauthorized"


def seed_snapshot_mutation_cases(providers: FakeProviders) -> None:
    """Add a completed backup alongside the read journeys' in-progress backup."""
    providers.hetzner.seed_images((AVAILABLE_BACKUP,))
