"""Seed the firewall test projects into the selected harness home."""

from e2e.harness import fleet, hetzner_firewalls
from e2e.harness.fake_providers import FakeProviders
from e2e.harness.seed import HomeSeeder
from servonaut.config.schema import MCPConfig


def seed_projects(seed: HomeSeeder, providers: FakeProviders, *, multi: bool = True, guard_level: str = "readonly") -> None:
    fleet.seed_provider_fleet(providers, ovh=False)
    if multi:
        fleet.seed_second_accounts(providers, ovh=False)
    hetzner_firewalls.seed_firewalls(providers, multi=multi)
    labels = (hetzner_firewalls.STAGING, *hetzner_firewalls.EXTRA_PROJECTS) if multi else ()
    seed.config(
        hetzner=seed.hetzner_config(accounts=[seed.hetzner_account(label) for label in labels]),
        mcp=MCPConfig(guard_level=guard_level),
    )
    seed.cache(fleet.cache_rows(fleet.APP_1), fresh=True)
