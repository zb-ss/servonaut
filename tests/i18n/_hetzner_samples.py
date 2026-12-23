"""One small Hetzner project for the checks of the Hetzner screens and dialogs.

``VALUES`` holds what comes from outside the app; it is shown as it is in every
language. The words of Hetzner's API and of the services stay English for now:
``SERVICE_WORDS``, allowed in tables and texts, never as a column title or on a
button.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, Mock

from textual import events
from textual.screen import Screen

from servonaut.app import ServonautApp
from servonaut.config.accounts import AccountRef
from servonaut.config.schema import AppConfig, HetznerAccount
from servonaut.services.accounts.registry import AccountRegistry
from servonaut.services.hetzner_dns_rules import DNS_RECORD_TYPES
from servonaut.services.hetzner_service import HetznerServerLaunchReview
from servonaut.services.redaction_service import RedactionService

PROJECT = "project-1"
OTHER = "project-2"
MARKER = "b" * 32
SERVER = {
    "id": 801, "name": "web-1", "location": "fsn1", "region": "fsn1", "network_zone": "eu-central",
    "has_primary_ipv4": True, "has_primary_ipv6": False, "volume_ids": [71], "status": "running",
}
ROW = {
    "id": "801", "name": "web-1", "type": "cx22", "state": "running", "public_ip": "9.9.9.9",
    "private_ip": "10.0.0.2", "region": "fsn1", "provider": "hetzner", "is_hetzner": True, "key_name": "key-1",
}
NETWORK = {
    "id": 31, "name": "net-1", "ip_range": "10.0.0.0/16", "delete_protected": False,
    "subnets": [
        {"ip_range": "10.0.0.0/24", "type": "cloud", "network_zone": "eu-central", "gateway": "10.0.0.1"},
        {"ip_range": "10.0.1.0/24", "type": "vswitch", "network_zone": "eu-central", "gateway": "10.0.1.1",
         "vswitch_id": 41},
    ],
    "routes": [{"destination": "192.168.0.0/24", "gateway": "10.0.0.3"}],
    "members": [{"id": 801, "type": "server", "ip": "10.0.0.2", "alias_ips": ["10.0.0.8"],
                 "subnet": "10.0.0.0/24", "status": "ready"}],
}
RULE = {"direction": "in", "protocol": "tcp", "port": "443", "source_ips": ["10.0.0.0/8"],
        "destination_ips": [], "description": "rule-1"}
FIREWALL = {
    "id": 51, "name": "fw-1", "rules": [RULE, {**RULE, "direction": "out", "description": ""}],
    "no_inbound_rules": False, "effective_server_ids": [801], "effective_servers": [SERVER],
    "assignments": [
        {"type": "server", "server_id": 801, "effective_server_ids": [801]},
        {"type": "label_selector", "selector": "role=web", "effective_server_ids": []},
    ],
}
ADDRESS = {
    "id": 61, "name": "ip-1", "address": "9.9.9.10", "family": "ipv4", "home_location": "fsn1",
    "network_zone": "eu-central", "server_id": 801, "assignment_known": True, "delete_protected": False,
    "blocked": False,
}
VOLUME = {
    "id": 71, "name": "vol-1", "size": 20, "location": "fsn1", "status": "available", "assignee": None,
    "attachment_known": True, "delete_protected": False, "linux_device": "/dev/vol-1",
}
IMAGE = {
    "id": 81, "description": "image-1", "type": "snapshot", "architecture": "x86", "status": "available",
    "image_size": 2.5, "source_server_id": 801, "source_server_name": "web-1", "delete_protected": False,
    "labels": {"role": "web"},
}
BALANCER = {
    "id": 91, "name": "lb-1", "location": "fsn1", "load_balancer_type": "lb11", "delete_protected": False,
    "services": [{"protocol": "https", "listen_port": 443}],
    "targets": [{"type": "server", "server_id": 801}, {"type": "server", "server_id": 802}],
    "private_networks": [{"network_id": 31}],
}
ZONE = {"id": 101, "name": "example.net", "mode": "primary", "ttl": 600, "delete_protected": False, "status": "ok"}
RRSET = {"name": "www", "record_type": "A", "ttl": None, "change_protected": True,
         "records": [{"value": "9.9.9.9", "comment": "note-1"}]}
BOX = {
    "id": 111, "name": "box-1", "status": "active", "used_bytes": 2 * 10**9, "capacity_bytes": 10**12,
    "data_bytes": 10**9, "snapshot_bytes": 10**9, "location": "fsn1", "type": "bx11", "type_id": 11,
    "username": "user-1", "server": "box.example.net", "delete_protected": False,
    "access_settings": {"samba_enabled": True, "ssh_enabled": False, "webdav_enabled": None},
    "snapshot_plan": {"hour": 3, "minute": 0, "day_of_week": 1, "day_of_month": None, "max_snapshots": 7},
}
BOX_SNAPSHOT = {"id": 112, "name": "snap-1", "created": "2026-01-02T03:04:05Z", "size_bytes": 10**9}
SUBACCOUNT = {"id": 113, "name": "sub-1", "description": "note-1", "home_directory": "/home-1",
              "access_settings": {"readonly": True}, "username": "user-1-sub1"}
GROUP = {"id": 121, "name": "group-1", "type": "spread", "server_ids": [801], "members": [SERVER]}
ROBOT_ROW = {
    "name": "metal-1", "server_number": 131, "primary_ipv4": "9.9.9.11", "ipv6_network": "2a01:4f8::/64",
    "ips": ["9.9.9.11"], "subnets": [], "product": "AX41", "datacenter": "FSN1-DC1",
    "provisioning_status": "ready", "runtime_state": "unknown",
}
PRICE = {"currency": "EUR", "monthly_price_gross": "5.00", "hourly_price_gross": "0.01"}

VALUES = [
    PROJECT, OTHER, "robot-1", "web-1", "net-1", "fw-1", "ip-1", "vol-1", "image-1", "lb-1", "box-1", "snap-1",
    "sub-1", "user-1-sub1", "user-1", "group-1", "metal-1", "key-1", "note-1", "rule-1", "cert-1", "plan-1",
    "/home-1", "/dev/vol-1", "box.example.net", "example.net", "www", "role=web", "role", MARKER, "aa:bb",
    "2026-01-02T03:04:05Z", "2a01:4f8::/64", "ssh-ed25519", "AAAA... user@host", "root",
    # Places, sizes and products of the providers.
    "fsn1", "nbg1", "eu-central", "DE", "cx22", "cx23", "bx11", "bx21", "lb11", "AX41", "FSN1-DC1", "x86",
    "ubuntu-24.04", "ubuntu-22.04", "nbg1 — Nuremberg (Germany)", "fsn1 — Falkenstein (Germany)",
    "hel1 — Helsinki (Finland)", "AWS", "OVH", "Hetzner", "Robot", "CloudWatch", "CloudTrail",
    # Units, protocols and formats.
    "EUR", "GB", "TB", "IPv4", "IPv6", "TTL", "JSON", "SSH", "Samba", "WebDAV", "DNS", "HTTPS", "UTC",
    *DNS_RECORD_TYPES,
    # Paths of a resource, and the fields of the listener that is edited as JSON.
    "/dns/zone/", "/rrset/", "/storage-box/new/", "/storage-box/", '"protocol"', '"https"', '"listen_port"', '"type"',
    '"server"', '"server_id"', '"network_id"', '"id"',
    # Words to type before a change, the same in every language.
    "create", "delete", "update", "replace", "apply", "remove", "add", "attach", "detach", "grow", "rename",
    "protect", "unprotect",
    # A line of a menu that is made of Hetzner's own words.
    "server 801", "· cloud", "· vswitch", "· ready",
]
# States and kinds that the services and Hetzner's API answer.
SERVICE_WORDS = [
    "running", "off", "available", "snapshot", "backup", "server", "cloud", "vswitch", "spread", "ready",
    "unknown", "pending", "success", "error", "active", "primary", "ok", "tcp", "in", "out",
]


class _Service(SimpleNamespace):
    """The screens keep the state of a session per service object."""

    __hash__ = object.__hash__


def _project(label: str) -> _Service:
    """One Hetzner project that answers every list with one entry."""
    answers = {
        "fetch_instances": [ROW], "fetch_instances_cached": [ROW], "list_networks": [NETWORK], "get_network": NETWORK,
        "list_firewalls": [FIREWALL], "get_firewall": FIREWALL, "list_firewall_servers": [SERVER],
        "list_floating_ips": [ADDRESS], "get_floating_ip": ADDRESS, "list_floating_ip_servers": [SERVER],
        "list_volumes": [VOLUME], "get_volume": VOLUME, "get_volume_server": SERVER,
        "list_server_images": [IMAGE], "get_server_image": IMAGE,
        "list_load_balancers": [BALANCER], "get_load_balancer": BALANCER,
        "list_load_balancer_certificates": [{"id": 1, "name": "cert-1"}],
        "list_dns_zones": [ZONE], "get_dns_zone": ZONE, "list_dns_rrsets": [RRSET],
        "list_storage_boxes": [BOX], "get_storage_box": BOX, "list_storage_box_snapshots": [BOX_SNAPSHOT],
        "list_storage_box_subaccounts": [SUBACCOUNT],
        "list_placement_groups": [GROUP], "get_placement_group": GROUP, "list_placement_group_candidates": [SERVER],
        "list_server_types": [{"name": "cx22", "cores": 2, "memory_gb": 4, "disk_gb": 40, "architecture": "x86"}],
        "list_images": [{"name": "ubuntu-24.04", "architecture": "x86"}],
        "list_locations": [{"id": 1, "name": "fsn1", "city": "", "country": "DE", "network_zone": "eu-central"}],
        "list_ssh_keys": [{"name": "key-1", "id": 1, "fingerprint": "aa:bb"}],
        "get_server_launch_review": HetznerServerLaunchReview((1, 2, 3), ("4.20", "EUR"), None, None),
        "dns_review_scope": label, "storage_box_review_scope": label, "floating_ip_review_scope": label,
    }
    pending = ("image", "volume", "load_balancer", "dns", "storage_box", "floating_ip")
    answers.update({f"list_pending_{name}_actions": [] for name in pending})
    service = _Service(**{name: AsyncMock(return_value=value) for name, value in answers.items()})
    service.label, service.last_fetch_error = label, None
    service.is_cache_fresh = lambda: True
    service.get_cached_instances = lambda: [ROW]
    service._config = AppConfig().hetzner
    return service


class Host(ServonautApp):
    """The app's own styles and actions, with two projects and no start-up work."""

    def __init__(self) -> None:
        super().__init__()
        config = AppConfig()
        config.hetzner.enabled = True
        config.hetzner.accounts = [HetznerAccount(label=OTHER, api_token="$EXAMPLE_TOKEN")]
        self.config_manager = Mock()
        self.config_manager.get.return_value = config
        self.hetzner_service = _project(PROJECT)
        refs = {PROJECT: AccountRef("hetzner", PROJECT, True), OTHER: AccountRef("hetzner", OTHER, False)}
        services = {PROJECT: self.hetzner_service, OTHER: _project(OTHER), "robot-1": self._robot()}
        self.accounts = Mock(spec=AccountRegistry)
        self.accounts.accounts.side_effect = lambda provider: list(refs.values()) if provider == "hetzner" else []
        self.accounts.configured_accounts.side_effect = lambda _provider: [AccountRef("hetzner_robot", "robot-1", True)]
        self.accounts.account.side_effect = lambda _provider, label=None: refs[label or PROJECT]
        self.accounts.service.side_effect = lambda _provider, label=None: services[label or PROJECT]
        self.redaction_service = RedactionService()
        self.cache_service = SimpleNamespace(is_fresh=lambda: True, get_age=lambda: None, load_any=lambda: [])
        self.instances = [dict(ROW)]

    @staticmethod
    def _robot() -> _Service:
        capabilities = {"methods": ["software", "hardware"], "runtime_state": "unknown"}
        return _Service(
            list_servers_for_fleet=AsyncMock(return_value=[ROBOT_ROW]), list_pending_resets=AsyncMock(return_value=[]),
            get_server=AsyncMock(return_value=ROBOT_ROW), get_reset_capabilities=AsyncMock(return_value=capabilities),
            get_reset_status=AsyncMock(return_value=None),
        )

    def on_mount(self, event: events.Mount) -> None:
        event.prevent_default()
        self.push_screen(Screen())

    async def on_unmount(self, event: events.Unmount) -> None:
        event.prevent_default()

    def provider_inventory(self, provider: str) -> SimpleNamespace | None:
        return self.hetzner_service if provider == "hetzner" else None

    def provider_available(self, provider: str) -> bool:
        return provider == "hetzner"
