"""Shared network fixtures for the local Hetzner journeys."""

from __future__ import annotations

from dataclasses import dataclass

from e2e.harness import fleet
from e2e.harness.fake_providers import FakeProviders
from e2e.harness.fake_providers.hetzner import PRIMARY_LABEL, HetznerState
from e2e.harness.fake_providers.hetzner_networks import SeedNetworkMember
from e2e.harness.seed import HomeSeeder

PRIMARY = PRIMARY_LABEL
SECOND = fleet.HETZNER_SECOND_ACCOUNT
NETWORK_NAME = "private-fleet"
PRIMARY_RANGE = "10.32.0.0/16"
SECOND_RANGE = "10.48.0.0/16"
CLOUD_SUBNET = "10.32.1.0/24"
LEGACY_SUBNET = "10.32.2.0/24"
ZONE = "eu-central"
ROUTE_DESTINATION = "192.0.2.0/24"
MEMBER_IP = "10.32.1.10"
MEMBER_ALIAS = "10.32.1.11"
LEGACY_IP = "10.32.2.12"
SECOND_IP = "10.48.1.20"
SECONDARY_NETWORK_IP = "10.64.1.30"
ATTACH_SERVER = fleet.HZ_BUILD_1
LEGACY_MEMBER_ID = 4400001


@dataclass(frozen=True)
class NetworkIDs:
    primary: int
    second: int
    secondary: int


def seed_networks(providers: FakeProviders) -> NetworkIDs:
    """Colliding network names, multiple memberships and paginated project inventory."""
    providers.hetzner.seed_servers((*fleet.HETZNER_FLEET, fleet.HZ_WEB_1))
    second = providers.add_hetzner_project(SECOND)
    second.seed_servers(fleet.HETZNER_SECOND_FLEET)
    primary, secondary = seed_primary_networks(providers.hetzner)
    return NetworkIDs(primary, seed_second_network(second), secondary)


def seed_primary_networks(project: HetznerState) -> tuple[int, int]:
    """Add two networks to a project with the regular fleet already present."""
    primary = project.seed_network(
        NETWORK_NAME,
        PRIMARY_RANGE,
        subnets=[(CLOUD_SUBNET, ZONE, "cloud"), (LEGACY_SUBNET, ZONE, "server")],
        routes=[(ROUTE_DESTINATION, MEMBER_IP)],
        members=[
            SeedNetworkMember(
                fleet.HZ_CACHE_1.server_id, MEMBER_IP, CLOUD_SUBNET, alias_ips=(MEMBER_ALIAS,),
            ),
            SeedNetworkMember(LEGACY_MEMBER_ID, LEGACY_IP, LEGACY_SUBNET, type="load_balancer"),
        ],
    )
    # The SDK must follow the provider's pagination even if it requests a larger page.
    project.networks.member_page_size = 1
    secondary = project.seed_network(
        "maintenance",
        "10.64.0.0/16",
        subnets=[("10.64.1.0/24", ZONE, "cloud")],
        members=[SeedNetworkMember(fleet.HZ_CACHE_1.server_id, SECONDARY_NETWORK_IP, "10.64.1.0/24")],
    )
    return primary, secondary


def seed_second_network(project: HetznerState) -> int:
    return project.seed_network(
        NETWORK_NAME,
        SECOND_RANGE,
        subnets=[("10.48.1.0/24", ZONE, "cloud")],
        members=[SeedNetworkMember(fleet.HZ_SECOND_WEB_1.server_id, SECOND_IP, "10.48.1.0/24")],
    )


def configure_projects(seed: HomeSeeder, **overrides: object) -> None:
    """Point the journey's home at the two synthetic Hetzner projects."""
    seed.config(hetzner=seed.hetzner_config(accounts=[seed.hetzner_account(SECOND)]), **overrides)
