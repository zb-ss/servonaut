"""Project-qualified synthetic fleet for placement-group journeys and QA."""
from __future__ import annotations

from e2e.harness import fleet
from e2e.harness.fake_providers.hetzner import PRIMARY_LABEL
from e2e.harness.fake_providers.hetzner_placement import SeedPlacementGroup

PRIMARY = PRIMARY_LABEL
STAGING = fleet.HETZNER_SECOND_ACCOUNT
COLLIDING_GROUP_NAME = "spread-web"
DEPLOY_KEY = (
    "e2e-placement",
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIE2Edeployment00000000000000000000000 placement",
)
STOPPED_FREE = fleet.HetznerHost(4300011, "build-1", "off", "cx32", "nbg1", None)
STOPPED_GROUPED = fleet.HetznerHost(4300012, "worker-1", "off", "cx32", "nbg1", None)
RUNNING = fleet.HZ_SECOND_WEB_1
PRIMARY_GROUP = SeedPlacementGroup(4400001, COLLIDING_GROUP_NAME, (fleet.HZ_CACHE_1.server_id,))
PRIMARY_EMPTY = SeedPlacementGroup(4400002, "spread-empty")
STAGING_TARGET = SeedPlacementGroup(4400011, COLLIDING_GROUP_NAME)
STAGING_SOURCE = SeedPlacementGroup(4400012, "spread-workers", (STOPPED_GROUPED.server_id,))
STAGING_STOPPED = (STOPPED_FREE, STOPPED_GROUPED)


def seed_placement_fleet(providers, *, multi: bool = True) -> None:
    """Place groups on the baseline fleet, seeding stopped staging targets."""
    providers.hetzner.seed_placement_groups((PRIMARY_GROUP, PRIMARY_EMPTY))
    if multi:
        staging = providers.hetzner_projects.get(STAGING)
        staging.seed_servers(STAGING_STOPPED)
        staging.seed_placement_groups((STAGING_TARGET, STAGING_SOURCE))


def seed_placement_projects(providers) -> None:
    fleet.seed_provider_fleet(providers, ovh=False)
    fleet.seed_second_accounts(providers, ovh=False)
    seed_placement_fleet(providers)
