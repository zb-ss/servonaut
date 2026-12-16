"""Shared factory for the DNS workshop and operator journeys."""
from __future__ import annotations

from e2e.harness import fleet
from e2e.harness.fake_providers import FakeProviders
from e2e.harness.hetzner_dns import seed_dns
from e2e.harness.seed import HomeSeeder
from servonaut.config.schema import MCPConfig

STAGING = fleet.HETZNER_SECOND_ACCOUNT
EMPTY_PROJECT = "dns-empty"
UNAVAILABLE_PROJECT = "dns-unavailable"
EXTRA_PROJECTS = (EMPTY_PROJECT, UNAVAILABLE_PROJECT)


def seed_project_dns(providers: FakeProviders, *, multi: bool) -> None:
    staging = providers.hetzner_projects.get(STAGING) if multi else None
    seed_dns(providers.hetzner, staging)
    if multi:
        providers.add_hetzner_project(EMPTY_PROJECT)
        providers.add_hetzner_project(UNAVAILABLE_PROJECT).dns.fail_with = 503


def seed_projects(seed: HomeSeeder, providers: FakeProviders, *, guard_level: str = "readonly") -> None:
    fleet.seed_provider_fleet(providers, ovh=False)
    fleet.seed_second_accounts(providers, ovh=False)
    seed_project_dns(providers, multi=True)
    seed.config(
        hetzner=seed.hetzner_config(accounts=[seed.hetzner_account(label) for label in (STAGING, *EXTRA_PROJECTS)]),
        mcp=MCPConfig(guard_level=guard_level),
    )
    seed.cache(fleet.cache_rows(fleet.APP_1), fresh=True)
