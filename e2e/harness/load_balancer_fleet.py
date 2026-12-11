"""Two synthetic Hetzner projects with independent Load Balancer resources."""

from __future__ import annotations

from dataclasses import dataclass

from e2e.harness.fake_providers import FakeProviders
from e2e.harness.fake_providers.hetzner import PRIMARY_LABEL
from e2e.harness.network_fleet import LEGACY_IP, LEGACY_MEMBER_ID, SECOND, seed_networks
from e2e.harness.seed import HomeSeeder
from servonaut.config.schema import MCPConfig

PRIMARY = PRIMARY_LABEL
EMPTY = "empty-balancers"
UNAVAILABLE = "unavailable-balancers"
BALANCER_NAME = "app-edge"
PRIMARY_BALANCER = LEGACY_MEMBER_ID
SECOND_BALANCER = 4_300_051
PRIMARY_CERTIFICATE = 4_200_051
SECOND_CERTIFICATE = 4_300_052


@dataclass(frozen=True)
class LoadBalancerFleet:
    primary_network: int
    second_network: int


def seed_load_balancers(seed: HomeSeeder, providers: FakeProviders, *, guard_level: str = "readonly") -> LoadBalancerFleet:
    networks = seed_networks(providers)
    seed_load_balancer_rows(providers, multi=True)
    providers.add_hetzner_project(EMPTY)
    providers.add_hetzner_project(UNAVAILABLE).load_balancers.fail_list = True
    seed.config(
        hetzner=seed.hetzner_config(accounts=[seed.hetzner_account(k) for k in (SECOND, EMPTY, UNAVAILABLE)]),
        mcp=MCPConfig(guard_level=guard_level),
    )
    return LoadBalancerFleet(networks.primary, networks.second)


def seed_load_balancer_rows(providers: FakeProviders, *, multi: bool) -> None:
    """Add Load Balancer fixtures to already-seeded projects without changing configuration."""
    primary = providers.hetzner
    primary.seed_load_balancer(BALANCER_NAME, load_balancer_id=PRIMARY_BALANCER)
    with primary._lock:
        membership = next((identifier for identifier, members in primary.networks.members.items()
                           if ("load_balancer", LEGACY_MEMBER_ID) in members), None)
        if membership is not None:
            primary.load_balancers.by_id[PRIMARY_BALANCER]["private_net"] = [
                {"network": membership, "ip": LEGACY_IP},
            ]
    primary.seed_load_balancer_certificate("app-cert", certificate_id=PRIMARY_CERTIFICATE, domains=["app.example.test"])
    primary.load_balancers.page_size = 1
    primary.seed_load_balancer("preview-edge", protected=True)

    if not multi:
        return
    second = providers.hetzner_projects.get(SECOND)
    second.seed_load_balancer(BALANCER_NAME, location="hel1", load_balancer_id=SECOND_BALANCER)
    second.seed_load_balancer_certificate("app-cert", certificate_id=SECOND_CERTIFICATE, domains=["app.example.test"])
    second.pricing_currency = "USD"
