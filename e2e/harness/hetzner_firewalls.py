"""Deterministic firewall fixtures shared by journeys and the QA sandbox."""

from __future__ import annotations

from dataclasses import replace

from e2e.harness import fleet
from e2e.harness.fake_providers import FakeProviders
from e2e.harness.fake_providers.hetzner import PRIMARY_LABEL

PRIMARY = PRIMARY_LABEL
STAGING = fleet.HETZNER_SECOND_ACCOUNT
EMPTY_PROJECT = "firewall-empty"
UNAVAILABLE_PROJECT = "firewall-unavailable"
READONLY_PROJECT = "firewall-readonly"
EXTRA_PROJECTS = (EMPTY_PROJECT, UNAVAILABLE_PROJECT, READONLY_PROJECT)

SHARED_FIREWALL_ID = 4500001
UNUSED_FIREWALL_ID = 4500002
READONLY_FIREWALL_ID = 4500003
SHARED_FIREWALL_NAME = "edge-policy"
UNUSED_FIREWALL_NAME = "spare-policy"
READONLY_FIREWALL_NAME = "readonly-policy"
FIREWALL_SELECTOR = "role=edge"
STAGING_DIRECT_SERVER_ID = fleet.HZ_SECOND_WEB_1.server_id
STAGING_SELECTED_SERVER_ID = fleet.HZ_SECOND_LB_1.server_id
STAGING_FREE_SERVER_ID = 4300003
STAGING_FREE_SERVER_NAME = "web-2"
STAGING_FREE_SERVER = replace(
    fleet.HZ_SECOND_WEB_1, server_id=STAGING_FREE_SERVER_ID, name=STAGING_FREE_SERVER_NAME,
    public_ip="192.0.2.83", labels=(("role", "app"),),
)


def inbound_rule(port: str, cidr: str = "192.0.2.0/24") -> dict:
    return {"direction": "in", "protocol": "tcp", "port": port, "source_ips": [cidr], "destination_ips": []}


def seed_firewalls(providers: FakeProviders, *, multi: bool = True) -> None:
    """Seed after the provider fleet, so selector membership uses real fixture servers."""
    providers.hetzner.firewalls.seed(SHARED_FIREWALL_ID, SHARED_FIREWALL_NAME, rules=[inbound_rule("22")])
    if not multi:
        return
    providers.hetzner.seed_servers((replace(fleet.HZ_WEB_1, labels=(("role", "edge"),)),))
    staging = providers.hetzner_projects.get(STAGING)
    staging.seed_servers((
        replace(fleet.HZ_SECOND_WEB_1, labels=(("role", "edge"),)),
        replace(fleet.HZ_SECOND_LB_1, labels=(("role", "edge"),)),
        STAGING_FREE_SERVER,
    ))
    staging.server_page_size = 1
    staging.firewalls.page_size = 1
    staging.firewalls.seed(SHARED_FIREWALL_ID, SHARED_FIREWALL_NAME, rules=[inbound_rule("443")], assignments=[
        {"type": "server", "server": {"id": STAGING_DIRECT_SERVER_ID}},
        {"type": "label_selector", "label_selector": {"selector": FIREWALL_SELECTOR}},
    ])
    staging.firewalls.seed(UNUSED_FIREWALL_ID, UNUSED_FIREWALL_NAME, rules=[])
    providers.add_hetzner_project(EMPTY_PROJECT)
    providers.add_hetzner_project(UNAVAILABLE_PROJECT).firewalls.list_error = (401, "unauthorized")
    readonly = providers.add_hetzner_project(READONLY_PROJECT)
    readonly.read_only = True
    readonly.firewalls.seed(READONLY_FIREWALL_ID, READONLY_FIREWALL_NAME, rules=[inbound_rule("22")])
