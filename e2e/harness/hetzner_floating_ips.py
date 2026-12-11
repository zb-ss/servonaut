"""Neutral Floating IP fixtures shared by SDK, CLI, MCP, and workspace journeys."""

from __future__ import annotations

from e2e.harness import fleet
from e2e.harness.fake_providers import FakeProviders
from e2e.harness.fake_providers.hetzner import PRIMARY_LABEL, HetznerState, SeedServer
from e2e.harness.fake_providers.hetzner_floating_ips import SeedFloatingIP
from e2e.harness.seed import HomeSeeder
from servonaut.config.schema import MCPConfig

PRIMARY = PRIMARY_LABEL
STAGING = fleet.HETZNER_SECOND_ACCOUNT
EMPTY_PROJECT = "empty-floating-ips"
UNAVAILABLE_PROJECT = "unavailable-floating-ips"
READONLY_PROJECT = "readonly-floating-ips"
SHARED_NAME = "shared-address"
TRANSFER_IP = 9100001
FREE_IPV6 = 9100002
PROTECTED_IP = 9100003
STAGING_IP = 9200001
READONLY_IP = 9300001
SOURCE = fleet.HZ_CACHE_1
TARGET = fleet.HZ_WEB_1
MISSING_IPV6 = fleet.HZ_BUILD_1
STAGING_TARGET = fleet.HZ_SECOND_WEB_1
INCOMPATIBLE_ZONE = SeedServer(4200004, "edge-sg", "running", "cx23", "fsn1", "192.0.2.75")
MISSING_IPV4 = SeedServer(4200005, "v6-only", "running", "cx23", "fsn1", None)


def _primary_ipv6(project: HetznerState, server_ids: list[int]) -> None:
    for server_id in server_ids:
        server = project.server(server_id)
        if server is not None:
            server["public_net"]["ipv6"] = {
                "id": server_id + 600000, "ip": f"2001:db8:60:{server_id % 10000:x}::/64",
                "blocked": False, "dns_ptr": [],
            }


def seed_primary_floating_ips(project: HetznerState) -> None:
    project.seed_servers([INCOMPATIBLE_ZONE, MISSING_IPV4])
    server = project.server(INCOMPATIBLE_ZONE.server_id)
    assert server is not None
    singapore = {**server["location"], "id": 24, "name": "sin", "description": "Singapore", "network_zone": "ap-southeast"}
    server["location"] = singapore
    server["datacenter"]["location"] = singapore
    _primary_ipv6(project, [SOURCE.server_id, TARGET.server_id, INCOMPATIBLE_ZONE.server_id, MISSING_IPV4.server_id])
    project.seed_floating_ips([
        SeedFloatingIP(TRANSFER_IP, SHARED_NAME, "192.0.2.40", "ipv4", "fsn1", SOURCE.server_id),
        SeedFloatingIP(FREE_IPV6, "available-v6", "2001:db8:40::/64", "ipv6", "fsn1"),
        SeedFloatingIP(PROTECTED_IP, "protected-address", "192.0.2.41", "ipv4", "fsn1", protected=True),
    ])
    project.floating_ips.page_size = 1
    project.floating_ips.guest_addresses[SOURCE.server_id] = ("192.0.2.40",)
    project.floating_ips.guest_addresses[TARGET.server_id] = ()


def seed_staging_floating_ips(project: HetznerState) -> None:
    _primary_ipv6(project, [STAGING_TARGET.server_id])
    project.seed_floating_ips([SeedFloatingIP(STAGING_IP, SHARED_NAME, "192.0.2.50", "ipv4", "hel1")])
    project.pricing_currency = "USD"


def seed_floating_ip_projects(seed: HomeSeeder, providers: FakeProviders, *, guard_level: str = "readonly") -> None:
    fleet.seed_provider_fleet(providers, ovh=False)
    staging, _ = fleet.seed_second_accounts(providers, ovh=False)
    assert staging is not None
    seed_primary_floating_ips(providers.hetzner)
    seed_staging_floating_ips(staging)
    providers.add_hetzner_project(EMPTY_PROJECT)
    providers.add_hetzner_project(UNAVAILABLE_PROJECT).floating_ips.fail_with = "forbidden"
    read_only = providers.add_hetzner_project(READONLY_PROJECT)
    read_only.seed_floating_ips([SeedFloatingIP(READONLY_IP, "archive-address", "192.0.2.60", "ipv4", "fsn1")])
    read_only.read_only = True
    seed.config(
        hetzner=seed.hetzner_config(accounts=[
            seed.hetzner_account(label) for label in (STAGING, EMPTY_PROJECT, UNAVAILABLE_PROJECT, READONLY_PROJECT)
        ]),
        mcp=MCPConfig(guard_level=guard_level),
    )
    seed.cache(fleet.cache_rows(fleet.APP_1), fresh=True)
