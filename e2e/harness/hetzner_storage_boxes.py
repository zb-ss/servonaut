"""Synthetic Storage Box states shared by SDK, surface and sandbox checks."""

from __future__ import annotations

from e2e.harness import fleet
from e2e.harness.fake_providers import FakeProviders
from e2e.harness.fake_providers.hetzner import PRIMARY_LABEL, token_for
from e2e.harness.seed import HomeSeeder
from servonaut.config.schema import MCPConfig

PRIMARY = PRIMARY_LABEL
STAGING = fleet.HETZNER_SECOND_ACCOUNT
EMPTY = "boxes-empty"
UNAVAILABLE = "boxes-unavailable"
READONLY = "boxes-readonly"
EXTRA_PROJECTS = (EMPTY, UNAVAILABLE, READONLY)
NAME = "backup-box"
PRIMARY_BOX = 8500001
PROTECTED_BOX = 8500002
STAGING_BOX = 8500003
READONLY_BOX = 8500004
OLDER_SNAPSHOT = 8500011
LATEST_SNAPSHOT = 8500012
STAGING_SNAPSHOT = 8500013
PRIMARY_SUBACCOUNT = 8500021
SMALL_TYPE = 11
LARGE_TYPE = 21


def seed_box_fleet(providers: FakeProviders, *, multi: bool = True) -> None:
    primary = providers.storage_box_projects.get(PRIMARY)
    primary.page_size = 1
    primary.seed_box(PRIMARY_BOX, NAME, used=2 * 10**12)
    primary.seed_box(PROTECTED_BOX, "protected-box", type_id=SMALL_TYPE, protected=True)
    primary.seed_snapshot(
        PRIMARY_BOX, OLDER_SNAPSHOT, created="2026-01-02T08:00:00Z", description="Before maintenance",
    )
    primary.seed_snapshot(
        PRIMARY_BOX, LATEST_SNAPSHOT, created="2026-01-03T08:00:00Z", description="Daily archive", automatic=True,
    )
    primary.seed_subaccount(PRIMARY_BOX, PRIMARY_SUBACCOUNT, "archive-user")
    if multi:
        staging = providers.storage_box_projects.get(STAGING)
        staging.seed_box(STAGING_BOX, NAME, type_id=SMALL_TYPE, location="hel1", used=1000)
        staging.seed_snapshot(STAGING_BOX, STAGING_SNAPSHOT, created="2026-01-04T08:00:00Z")


def seed_box_projects(
    seed: HomeSeeder, providers: FakeProviders, *, guard_level: str = "readonly",
    primary_label: str = PRIMARY, staging_label: str = STAGING,
) -> None:
    fleet.seed_provider_fleet(providers, ovh=False)
    fleet.seed_second_accounts(providers, ovh=False)
    seed_box_fleet(providers)
    for label in EXTRA_PROJECTS:
        providers.add_hetzner_project(label)
    providers.storage_box_projects.get(UNAVAILABLE).fail_with = "forbidden"
    readonly = providers.storage_box_projects.get(READONLY)
    readonly.readonly = True
    readonly.seed_box(READONLY_BOX, "readonly-backups", type_id=SMALL_TYPE)
    seed.config(
        hetzner=seed.hetzner_config(label=primary_label, accounts=[
            seed.hetzner_account(staging_label, api_token=token_for(STAGING)),
            *(seed.hetzner_account(label) for label in EXTRA_PROJECTS),
        ]),
        mcp=MCPConfig(guard_level=guard_level),
    )
    seed.cache(fleet.cache_rows(fleet.APP_1), fresh=True)
