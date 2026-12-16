"""Synthetic volume fixtures shared by the SDK and UI journeys."""

from __future__ import annotations

from e2e.harness import fleet
from e2e.harness.fake_providers import FakeProviders
from e2e.harness.fake_providers.hetzner import PRIMARY_LABEL, HetznerState
from e2e.harness.fake_providers.hetzner_volumes import SeedVolume
from e2e.harness.seed import HomeSeeder
from servonaut.config.schema import MCPConfig

PRIMARY = PRIMARY_LABEL
STAGING = fleet.HETZNER_SECOND_ACCOUNT
EMPTY_PROJECT = "empty-volumes"
UNAVAILABLE_PROJECT = "refused-volumes"
READONLY_PROJECT = "readonly-volumes"
VOLUME_NAME = "data-1"
PRIMARY_VOLUME = 8100001
PROTECTED_VOLUME = 8100002
ATTACHED_VOLUME = 8100003
SECOND_VOLUME = 8200001
READONLY_VOLUME = 8300001
PRIMARY_PRICE = ("EUR", "0.0500", "0.0595")
SECOND_PRICE = ("USD", "0.0700", "0.0840")
ATTACHED_FILESYSTEM_GB = 30
COMPATIBLE_SERVER = fleet.HZ_CACHE_1
WRONG_LOCATION_SERVER = fleet.HZ_BUILD_1
STAGING_SERVER = fleet.HZ_SECOND_WEB_1


def seed_primary_volumes(project: HetznerState) -> None:
    project.seed_volumes([
        SeedVolume(PRIMARY_VOLUME, VOLUME_NAME, 20, COMPATIBLE_SERVER.location),
        SeedVolume(PROTECTED_VOLUME, "protected-data", 30, COMPATIBLE_SERVER.location, protected=True),
        SeedVolume(
            ATTACHED_VOLUME, "attached-data", ATTACHED_FILESYSTEM_GB, COMPATIBLE_SERVER.location,
            server_id=COMPATIBLE_SERVER.server_id, payload="legacy", filesystem_size=ATTACHED_FILESYSTEM_GB,
        ),
    ])
    project.pricing_currency, *project.volume_price = PRIMARY_PRICE
    project.volume_page_size = 1


def seed_staging_volumes(project: HetznerState) -> None:
    project.seed_volumes([SeedVolume(SECOND_VOLUME, VOLUME_NAME, 40, STAGING_SERVER.location)])
    project.pricing_currency, *project.volume_price = SECOND_PRICE


def seed_volume_projects(seed: HomeSeeder, providers: FakeProviders, *, guard_level: str = "readonly") -> None:
    """Set up real-SDK journeys with two filled and three edge-case projects."""
    fleet.seed_provider_fleet(providers, ovh=False)
    staging, _ = fleet.seed_second_accounts(providers, ovh=False)
    seed_primary_volumes(providers.hetzner)
    seed_staging_volumes(staging)
    providers.add_hetzner_project(EMPTY_PROJECT)
    providers.add_hetzner_project(UNAVAILABLE_PROJECT).volume_fail_with = "forbidden"
    readonly = providers.add_hetzner_project(READONLY_PROJECT)
    readonly.seed_volumes([SeedVolume(READONLY_VOLUME, "archive", 20, COMPATIBLE_SERVER.location)])
    readonly.read_only = True
    seed.config(
        hetzner=seed.hetzner_config(accounts=[
            seed.hetzner_account(label) for label in (STAGING, EMPTY_PROJECT, UNAVAILABLE_PROJECT, READONLY_PROJECT)
        ]),
        mcp=MCPConfig(guard_level=guard_level),
    )
    seed.cache(fleet.cache_rows(fleet.APP_1), fresh=True)
