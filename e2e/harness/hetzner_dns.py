"""Neutral, project-scoped examples for Console DNS journeys."""
from __future__ import annotations

from e2e.harness.fake_providers.hetzner import HetznerState
from e2e.harness.fake_providers.hetzner_dns import make_rrset, make_zone

ZONE_NAME = "example.net"
PRIMARY_ZONE_ID = 4_700_001
STAGING_ZONE_ID = 4_700_002
SECONDARY_ZONE_ID = 4_700_003
SECONDARY_ZONE_NAME = "example.org"
MAIN_TXT = {'value': '"service=primary"', "comment": "Primary value"}
STAGING_TXT = {'value': '"service=staging"', "comment": "Staging value"}
STAGING_SIBLING_TXT = {'value': '"purpose=sample"', "comment": "Preserve this sibling"}


def seed_dns(primary: HetznerState, staging: HetznerState | None = None) -> None:
    primary.dns.page_size = 1
    primary.dns.add_zone(make_zone(PRIMARY_ZONE_ID, ZONE_NAME, ttl=600), [
        make_rrset(PRIMARY_ZONE_ID, "@", "TXT", [MAIN_TXT]),
        make_rrset(PRIMARY_ZONE_ID, "www", "A", [{"value": "192.0.2.10", "comment": "Website"}], protected=True),
    ])
    secondary = make_zone(SECONDARY_ZONE_ID, SECONDARY_ZONE_NAME, mode="secondary")
    secondary["status"] = "updating"
    secondary["primary_nameservers"] = [{"address": "198.51.100.7", "port": 53}]
    primary.dns.add_zone(secondary, [
        make_rrset(SECONDARY_ZONE_ID, "@", "A", [{"value": "198.51.100.8"}]),
    ])
    if staging is not None:
        staging.dns.page_size = 1
        staging.dns.add_zone(make_zone(STAGING_ZONE_ID, ZONE_NAME, ttl=900), [
            make_rrset(STAGING_ZONE_ID, "@", "TXT", [STAGING_TXT, STAGING_SIBLING_TXT], ttl=120),
            make_rrset(STAGING_ZONE_ID, "www", "A", [{"value": "203.0.113.12"}]),
        ])
