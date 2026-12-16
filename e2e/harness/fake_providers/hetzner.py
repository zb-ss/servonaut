"""Hetzner Cloud API stand-in (the subset Servonaut calls), under ``/hetzner/v1``.

Response bodies follow the public API reference closely enough for the
``hcloud`` SDK to build its models: servers, networks, SSH keys, server types,
locations, images and actions. Actions complete immediately by default.
Journeys can script pending or failed actions and lost responses.

Each project has its own API token. The primary project answers
:data:`PRIMARY_TOKEN` (the token ``HomeSeeder.hetzner_config`` writes), and
:meth:`HetznerProjects.add` creates further projects with their own tokens.
Journeys can add a read-only token to an existing project. Unknown tokens
are refused with 401.

Journeys seed a project through its :class:`HetznerState` and read back what
the product changed; the request log in ``FakeProviders`` records the calls
with the label of the project each one reached.
"""

from __future__ import annotations

import asyncio
import itertools
import threading
from copy import deepcopy
from dataclasses import dataclass, field
from functools import wraps
from ipaddress import AddressValueError, IPv4Network, NetmaskValueError
from typing import Any, Iterable, Literal, Optional

from aiohttp import web

from e2e.harness.fake_providers.accounts import ACCOUNT, bearer_token
from e2e.harness.fake_providers.hetzner_load_balancers import (
    LoadBalancerOutcome,
    LoadBalancers,
    routes as load_balancer_routes,
)
from e2e.harness.fake_providers.hetzner_networks import (
    MAX_NETWORK_PREFIX_LENGTH,
    NetworkProblem,
    Networks,
    SeedNetworkMember,
    network_json,
    subnet_json,
)
from e2e.harness.fake_providers.hetzner_placement import (
    MEMBERSHIP_ACTIONS, GroupedLaunchPause, PlacementGroups, PlacementOutcome, PlacementProblem, SeedPlacementGroup,
    change_membership, placement_routes,
)
from e2e.harness.fake_providers.hetzner_volumes import SeedVolume, VolumeOutcome, VolumeState, volume_routes
from e2e.harness.fake_providers.hetzner_firewalls import FirewallState, label_matches, routes as firewall_routes
from e2e.harness.fake_providers.hetzner_floating_ips import (
    FloatingIPListHold, FloatingIPState, SeedFloatingIP, floating_ip_prices, floating_ip_routes,
)

PREFIX = "/hetzner/v1"
CREATED_AT = "2026-01-05T10:00:00+00:00"
# The primary project, as the product labels it when nothing renames it.
PRIMARY_LABEL = "hetzner"
PRIMARY_TOKEN = "hz-fake-token"
# Ids the fake hands out (servers, SSH keys) start here in the primary
# project; each further project gets its own range, because ids are unique
# across all of Hetzner, not per project.
_FIRST_ID = 9000001
_ID_RANGE = 100000
# Action ids follow the same ranges, this far below.
_ACTION_ID_OFFSET = 2000000
_OWNED_IMAGE_TYPES = frozenset({"snapshot", "backup"})
_IMAGE_HOLD_TIMEOUT_SECONDS = 10
REBUILD_RESPONSE_PASSWORD = "synthetic-rebuild-response-only"

# Hetzner's own vocabulary: public taxonomy, not anybody's infrastructure.
LOCATIONS = (
    {"id": 1, "name": "fsn1", "description": "Falkenstein DC Park 1", "country": "DE",
     "city": "Falkenstein", "latitude": 50.47612, "longitude": 12.370071,
     "network_zone": "eu-central"},
    {"id": 2, "name": "nbg1", "description": "Nuremberg DC Park 1", "country": "DE",
     "city": "Nuremberg", "latitude": 49.452102, "longitude": 11.076665,
     "network_zone": "eu-central"},
    {"id": 3, "name": "hel1", "description": "Helsinki DC Park 1", "country": "FI",
     "city": "Helsinki", "latitude": 60.169855, "longitude": 24.938379,
     "network_zone": "eu-central"},
)


def _price(location: str, hourly: str, monthly: str) -> dict:
    return {
        "location": location,
        "price_hourly": {"net": hourly, "gross": hourly},
        "price_monthly": {"net": monthly, "gross": monthly},
        "included_traffic": 21990232555520,
        "price_per_tb_traffic": {"net": "1.0000000000", "gross": "1.1900000000"},
    }


SERVER_TYPES = (
    {"id": 101, "name": "cx23", "description": "CX23", "cores": 2, "memory": 4.0, "disk": 40,
     "deprecated": False, "prices": [_price("fsn1", "0.0060000000", "3.7900000000")],
     "storage_type": "local", "cpu_type": "shared", "architecture": "x86", "deprecation": None},
    {"id": 102, "name": "cx32", "description": "CX32", "cores": 4, "memory": 8.0, "disk": 80,
     "deprecated": False, "prices": [_price("fsn1", "0.0110000000", "6.8000000000"),
                                    _price("nbg1", "0.0130000000", "8.0000000000")],
     "storage_type": "local", "cpu_type": "shared", "architecture": "x86", "deprecation": None},
    {"id": 103, "name": "cax11", "description": "CAX11", "cores": 2, "memory": 4.0, "disk": 40,
     "deprecated": False, "prices": [_price("fsn1", "0.0060000000", "3.7900000000")],
     "storage_type": "local", "cpu_type": "shared", "architecture": "arm", "deprecation": None},
)

IMAGES = (
    {"id": 201, "type": "system", "status": "available", "name": "ubuntu-22.04",
     "description": "Ubuntu 22.04", "image_size": None, "disk_size": 5, "created": CREATED_AT,
     "created_from": None, "bound_to": None, "os_flavor": "ubuntu", "os_version": "22.04",
     "rapid_deploy": True, "protection": {"delete": False}, "deprecated": None,
     "deleted": None, "labels": {}, "architecture": "x86"},
    {"id": 202, "type": "system", "status": "available", "name": "debian-12",
     "description": "Debian 12", "image_size": None, "disk_size": 5, "created": CREATED_AT,
     "created_from": None, "bound_to": None, "os_flavor": "debian", "os_version": "12",
     "rapid_deploy": True, "protection": {"delete": False}, "deprecated": None,
     "deleted": None, "labels": {}, "architecture": "x86"},
    {"id": 203, "type": "system", "status": "available", "name": "ubuntu-24.04",
     "description": "Ubuntu 24.04", "image_size": None, "disk_size": 5, "created": CREATED_AT,
     "created_from": None, "bound_to": None, "os_flavor": "ubuntu", "os_version": "24.04",
     "rapid_deploy": True, "protection": {"delete": False}, "deprecated": None,
     "deleted": None, "labels": {}, "architecture": "arm"},
)

# A synthetic project quote, deliberately independent of real tariffs.
PRICING = {
    "currency": "EUR",
    "vat_rate": "19.0000000000",
    "image": {"price_per_gb_month": {"net": "0.0200000000", "gross": "0.0238000000"}},
    "primary_ips": [
        {
            "type": "ipv4",
            "prices": [
                {
                    "location": "fsn1",
                    "price_hourly": {"net": "0.0015000000", "gross": "0.0017850000"},
                    "price_monthly": {"net": "1.0000000000", "gross": "1.1900000000"},
                },
            ],
        },
    ],
}

# Server actions the fake accepts, and the status each one leaves behind.
POWER_ACTIONS = {
    "poweron": "running",
    "poweroff": "off",
    "shutdown": "off",
    "reboot": "running",
    "reset": "running",
}


def token_for(label: str) -> str:
    """The placeholder API token of the project labelled *label*."""
    return PRIMARY_TOKEN if label == PRIMARY_LABEL else f"{PRIMARY_TOKEN}-{label}"


@dataclass(frozen=True)
class SeedServer:
    """A server to put in the fake project before a journey starts."""

    server_id: int
    name: str
    status: str  # Hetzner vocabulary: running, off, initializing, ...
    server_type: str
    location: str
    public_ip: Optional[str]
    labels: tuple[tuple[str, str], ...] = ()
    rebuild_protected: bool = False
    volume_ids: tuple[int, ...] = ()


@dataclass(frozen=True)
class SeedImage:
    """A snapshot or backup and its optional source as reported by the API."""

    image_id: int
    image_type: str
    description: str
    architecture: str = "x86"
    status: str = "available"
    image_size: Optional[float] = None
    created_from: Optional[tuple[int, str]] = None
    bound_to: Optional[int] = None
    delete_protected: bool = False
    disk_size: int = 40
    labels: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class ImageListHold:
    """Coordinate a project switch while the previous image request is in flight."""

    entered: threading.Event = field(default_factory=threading.Event)
    release: threading.Event = field(default_factory=threading.Event)


@dataclass(frozen=True)
class SnapshotOutcome:
    running_reads: Optional[int] = 0
    fails: bool = False
    lose_response: bool = False
    include_image_resource: bool = True


@dataclass
class SnapshotProgress:
    image_id: int
    running_reads: Optional[int]
    fails: bool


@dataclass(frozen=True)
class RebuildOutcome:
    pending: bool = False
    lose_response: bool = False
    response_resources: list[Any] | None = None


class HetznerState:
    """One fake project: servers, SSH keys, images and actions.

    *label* names the project in the request log; *token* is the only API
    token it answers; *first_id* starts the ids the project hands out.
    """

    def __init__(
        self, label: str = PRIMARY_LABEL, token: str = PRIMARY_TOKEN, first_id: int = _FIRST_ID
    ) -> None:
        self.label = label
        self.token = token
        self._first_id = first_id
        self._lock = threading.Lock()
        self.reset()

    def reset(self) -> None:
        from e2e.harness.fake_providers.hetzner_dns import DNSState

        with self._lock:
            self.servers: dict[int, dict] = {}
            self.ssh_keys: dict[int, dict] = {}
            self.images: dict[int, dict] = {}
            self.actions: dict[int, dict] = {}
            self.networks = Networks()
            self.placement_groups = PlacementGroups(CREATED_AT)
            self._volumes = VolumeState()
            self.volumes = self._volumes.by_id
            self.volume_filesystem_sizes = self._volumes.filesystem_sizes
            self.volume_page_size: int | None = None
            self.volume_fail_with: str | None = None
            self.volume_price_available = True
            self.volume_price = ("0.0500", "0.0595")
            self.load_balancers = LoadBalancers()
            self.firewalls = FirewallState(self)
            self.floating_ips = FloatingIPState()
            self.dns = DNSState()
            self.created_payloads: list[dict] = []
            self._ids = itertools.count(self._first_id)
            self._action_ids = itertools.count(self._first_id - _ACTION_ID_OFFSET)
            # Set to an API error code (e.g. "unauthorized") to fail every
            # call made with this project's token.
            self.fail_with: Optional[str] = None
            self.read_only = False
            self.image_fail_with: Optional[str] = None
            self.image_page_size: Optional[int] = None
            self.image_list_delay = 0.0
            self._image_list_hold: Optional[ImageListHold] = None
            self._snapshot_outcome = SnapshotOutcome()
            self._snapshot_progress: dict[int, SnapshotProgress] = {}
            self._rebuild_outcome = RebuildOutcome()
            self._rebuilds: dict[int, tuple[int, int]] = {}
            self.lose_next_server_create_response = False
            self.reject_next_grouped_server_create = False
            self.pricing_currency = "EUR"
            self.pricing_currency_after_read: str | None = None
            self.server_page_size: int | None = None
            self.lose_next_server_delete_response = False
            self.next_server_delete_extra_links: list[dict] = []
            self.fail_next_server_read: set[int] = set()

    # ------------------------------------------------------------------
    # Seeding
    # ------------------------------------------------------------------

    def seed_volumes(self, seeds: Iterable[SeedVolume]) -> None:
        with self._lock:
            self._volumes.seed(self, seeds)

    def script_next_volume(
        self, *, running_reads: int | None = 0, fails: bool = False, lose_response: bool = False,
        extra_action_resources: tuple[tuple[str, int], ...] = (), omit_created_volume: bool = False,
        omit_created_volume_field: str | None = None,
    ) -> None:
        with self._lock:
            self._volumes.next_outcome = VolumeOutcome(
                running_reads, fails, lose_response, extra_action_resources, omit_created_volume, omit_created_volume_field,
            )

    def settle_volume_action(self, action_id: int) -> None:
        with self._lock:
            self._volumes.finish(self.actions[action_id], self._volumes.running.pop(action_id))

    def script_volume_absence(self, volume_id: int, *, status: int | None, code: str = "not_found") -> None:
        with self._lock:
            if status is None:
                self._volumes.absence_reply_overrides.pop(volume_id, None)
            else:
                self._volumes.absence_reply_overrides[volume_id] = (status, code)

    def volume(self, volume_id: int) -> dict | None:
        with self._lock:
            raw = self.volumes.get(volume_id)
            return self._volumes.wire(raw) if raw is not None else None

    def remove_volume(self, volume_id: int) -> None:
        """Simulate a change made outside Servonaut."""
        with self._lock:
            self._volumes.remove(self, volume_id)

    def seed_servers(self, servers: Iterable[SeedServer]) -> None:
        with self._lock:
            for seed in servers:
                server = _server_json(
                    seed.server_id,
                    seed.name,
                    seed.status,
                    _find(SERVER_TYPES, seed.server_type),
                    _find(LOCATIONS, seed.location),
                    seed.public_ip,
                    dict(seed.labels),
                )
                server["protection"]["rebuild"] = seed.rebuild_protected
                server["volumes"] = list(seed.volume_ids)
                self.servers[seed.server_id] = server

    def seed_ssh_key(self, name: str, public_key: str, key_id: Optional[int] = None) -> dict:
        with self._lock:
            key_id = key_id or next(self._ids)
            key = _ssh_key_json(key_id, name, public_key)
            self.ssh_keys[key_id] = key
            return key

    def seed_floating_ips(self, addresses: Iterable[SeedFloatingIP]) -> None:
        with self._lock:
            self.floating_ips.seed(self, addresses)

    def hold_floating_ip_list(self) -> FloatingIPListHold:
        """Hold the next unfiltered first page until the caller releases it."""
        hold = FloatingIPListHold()
        with self._lock:
            self.floating_ips.list_hold = hold
        return hold

    def script_floating_ip_action(self, operation: str, outcome: str) -> None:
        with self._lock:
            self.floating_ips.script(operation, outcome)

    def settle_floating_ip_action(self, action_id: int, *, failed: bool = False) -> None:
        with self._lock:
            self.floating_ips.settle(self, action_id, failed=failed)

    def seed_images(self, images: Iterable[SeedImage]) -> None:
        with self._lock:
            for seed in images:
                self.images[seed.image_id] = _image_json(seed)

    def script_next_snapshot(
        self, *, running_reads: Optional[int] = 0, fails: bool = False,
        lose_response: bool = False, include_image_resource: bool = True,
    ) -> None:
        """Set the outcome for one accepted create. None keeps the action running."""
        with self._lock:
            self._snapshot_outcome = SnapshotOutcome(
                running_reads=running_reads,
                fails=fails,
                lose_response=lose_response,
                include_image_resource=include_image_resource,
            )

    def finish_snapshot(self, action_id: int, *, fails: bool = False) -> None:
        """Resolve a running action externally, before a later status check."""
        with self._lock:
            self._finish_snapshot(self.actions[action_id], fails=fails)

    def script_next_rebuild(
        self, *, pending: bool = False, lose_response: bool = False, response_resources: list[Any] | None = None,
    ) -> None:
        with self._lock:
            self._rebuild_outcome = RebuildOutcome(pending, lose_response, response_resources)

    def finish_rebuild(
        self, action_id: int, *, fails: bool = False, response_resources: list[Any] | None = None,
    ) -> None:
        with self._lock:
            action = self.actions[action_id]
            self._finish_rebuild(action, fails=fails)
            if response_resources is not None:
                action["resources"] = response_resources

    def hold_image_list(self) -> ImageListHold:
        """Hold the next first page of owned images until the caller releases it."""
        hold = ImageListHold()
        with self._lock:
            self._image_list_hold = hold
        return hold

    async def _wait_for_image_list(self) -> None:
        with self._lock:
            hold, self._image_list_hold = self._image_list_hold, None
        if hold is not None:
            hold.entered.set()
            await asyncio.to_thread(hold.release.wait, _IMAGE_HOLD_TIMEOUT_SECONDS)
        if self.image_list_delay:
            await asyncio.sleep(self.image_list_delay)

    def seed_network(
        self, name: str, ip_range: str, *, subnets: Iterable[tuple[str, str, str]] = (),
        members: Iterable[SeedNetworkMember] = (), routes: Iterable[tuple[str, str]] = (),
    ) -> int:
        """Create a fixture with subnet (CIDR, zone, type) and route (CIDR, gateway) tuples."""
        with self._lock:
            network_id = next(self._ids)
            network = network_json(network_id, name, ip_range, CREATED_AT)
            network["subnets"] = [subnet_json(network, *subnet) for subnet in subnets]
            network["routes"] = [{"destination": d, "gateway": g} for d, g in routes]
            self.networks.add(network)
            self.networks.seed_members(network, members, self.servers)
            return network_id

    def plan_network_attachment(
        self, outcome: Literal["pending", "unknown", "unobserved", "rejected"],
    ) -> None:
        """Simulate an incomplete, unreadable or rejected attach response once."""
        with self._lock:
            self.networks.next_attach = outcome

    def settle_network_attachment(self, network_id: int, server_id: int, *, ready: bool) -> None:
        """Finish the action, optionally making the membership ready at the same time."""
        with self._lock:
            key = (network_id, server_id)
            action = self.actions[self.networks.pending_attach[key]]
            action.update(status="success", progress=100, finished=CREATED_AT)
            if ready:
                member = self.networks.members[network_id]["server", server_id]
                member["status"] = "ok"
                self.networks.publish_member(self.networks.by_id[network_id], self.servers[server_id], member)
                del self.networks.pending_attach[key]
    def seed_placement_groups(self, groups: Iterable[SeedPlacementGroup]) -> None:
        with self._lock:
            for group in groups:
                self.placement_groups.create(group.group_id, {"name": group.name, "type": "spread"})
                for server_id in group.server_ids:
                    self.placement_groups.set_server_group(self.servers[server_id], group.group_id)

    def script_placement_outcome(self, verb: str, outcome: PlacementOutcome) -> None:
        with self._lock:
            self.placement_groups.outcomes[verb] = outcome

    def finish_placement_action(self, action_id: int) -> None:
        with self._lock:
            action = self.actions[action_id]
            server = self.servers[action["resources"][0]["id"]]
            self.placement_groups.finish(action, server)

    def pause_grouped_launch(self, *, deliver: bool = True) -> GroupedLaunchPause:
        """Pause after a grouped create reaches the fake, optionally dropping it before mutation."""
        with self._lock:
            pause = GroupedLaunchPause(deliver=deliver)
            self.placement_groups.next_launch_pause = pause
            return pause

    def rename_server(self, server_id: int, name: str) -> None:
        """Rename a server externally while the app waits for a provider response."""
        with self._lock:
            self.servers[server_id]["name"] = name

    def seed_load_balancer(
        self, name: str, *, location: str = "fsn1", load_balancer_id: int | None = None,
        protected: bool = False, services: Iterable[dict] = (), labels: dict | None = None,
    ) -> int:
        with self._lock:
            identifier = load_balancer_id if load_balancer_id is not None else next(self._ids)
            resource = self.load_balancers.seed(
                identifier, name, _find(LOCATIONS, location), self.load_balancers.types()[0], CREATED_AT, labels=labels,
            )
            resource["protection"]["delete"] = protected
            resource["services"] = deepcopy(list(services))
            return identifier

    def seed_load_balancer_certificate(
        self, name: str, *, certificate_id: int | None = None, domains: Iterable[str] = (),
    ) -> int:
        with self._lock:
            identifier = certificate_id if certificate_id is not None else next(self._ids)
            self.load_balancers.certificates[identifier] = {
                "id": identifier, "name": name, "domain_names": list(domains),
                "type": "uploaded", "not_valid_after": "2030-01-01T00:00:00+00:00",
            }
            return identifier

    def plan_load_balancer_action(
        self, *, pending: bool = False, lose_response: bool = False, legacy_delete: bool = False,
        malformed_response: bool = False, reject: bool = False, intermediary_error: bool = False,
        extra_action_resource: dict | None = None, create_reply_fields: tuple[str, ...] | None = None,
        create_readback_overrides: dict | None = None,
    ) -> None:
        with self._lock:
            self.load_balancers.next_outcome = LoadBalancerOutcome(
                pending=pending, lose_response=lose_response, legacy_delete=legacy_delete,
                malformed_response=malformed_response, reject=reject, intermediary_error=intermediary_error,
                extra_action_resource=extra_action_resource, create_reply_fields=create_reply_fields,
                create_readback_overrides=create_readback_overrides,
            )

    def settle_load_balancer_action(self, action_id: int, *, failed: bool = False) -> None:
        with self._lock:
            self.load_balancers.settle(self, action_id, failed=failed)

    def set_load_balancer_target_health(
        self, load_balancer_id: int, server_id: int, port: int, status: str, *, detail: str | None = None,
    ) -> None:
        with self._lock:
            targets = self.load_balancers.by_id[load_balancer_id]["targets"]
            target = next(row for row in targets if row.get("server", {}).get("id") == server_id)
            health = next(row for row in target["health_status"] if row["listen_port"] == port)
            health.update(status=status, detail=detail)

    # ------------------------------------------------------------------
    # Reads for assertions
    # ------------------------------------------------------------------

    def server(self, server_id: int) -> Optional[dict]:
        with self._lock:
            return self.servers.get(server_id)

    def server_named(self, name: str) -> Optional[dict]:
        with self._lock:
            return next((s for s in self.servers.values() if s["name"] == name), None)

    def key_named(self, name: str) -> Optional[dict]:
        with self._lock:
            return next((k for k in self.ssh_keys.values() if k["name"] == name), None)

    def load_balancer(self, load_balancer_id: int) -> dict | None:
        with self._lock:
            return deepcopy(self.load_balancers.by_id.get(load_balancer_id))

    # ------------------------------------------------------------------
    # Mutations (called by the routes)
    # ------------------------------------------------------------------

    def _action(self, command: str, resource_id: int, resource_type: str = "server") -> dict:
        action_id = next(self._action_ids)
        action = {
            "id": action_id,
            "command": command,
            "status": "success",
            "progress": 100,
            "started": CREATED_AT,
            "finished": CREATED_AT,
            "resources": [{"id": resource_id, "type": resource_type}],
            "error": None,
        }
        self.actions[action_id] = action
        return action

    def _start_snapshot(self, server: dict, body: dict) -> tuple[dict, dict, bool]:
        outcome, self._snapshot_outcome = self._snapshot_outcome, SnapshotOutcome()
        image_id = next(self._ids)
        image_type = body.get("type", "snapshot")
        image = _image_json(SeedImage(
            image_id, image_type, body.get("description", f"Image of {server['name']}"),
            architecture=server["server_type"]["architecture"], status="creating",
            created_from=(server["id"], server["name"]),
            bound_to=server["id"] if image_type == "backup" else None,
            disk_size=server["server_type"]["disk"], labels=tuple(body.get("labels", {}).items()),
        ))
        self.images[image_id] = image
        action = self._action("create_image", server["id"])
        if outcome.include_image_resource:
            action["resources"].append({"id": image_id, "type": "image"})
        action.update(status="running", progress=0, finished=None)
        self._snapshot_progress[action["id"]] = SnapshotProgress(
            image_id, outcome.running_reads, outcome.fails,
        )
        if outcome.running_reads == 0:
            self._advance_snapshot(action)
        return action, image, outcome.lose_response

    def _advance_snapshot(self, action: dict) -> None:
        progress = self._snapshot_progress.get(action["id"])
        if progress is None or progress.running_reads is None:
            return
        if progress.running_reads > 0:
            progress.running_reads -= 1
            return
        self._finish_snapshot(action, fails=progress.fails)

    def _finish_snapshot(self, action: dict, *, fails: bool) -> None:
        progress = self._snapshot_progress.pop(action["id"])
        action.update(status="success", progress=100, finished=CREATED_AT)
        if fails:
            action.update(status="error", error={"code": "action_failed", "message": "Image creation failed"})
            self.images.pop(progress.image_id, None)
        else:
            self.images[progress.image_id].update(status="available", image_size=2.5)

    def _start_rebuild(self, server: dict, image: dict) -> tuple[dict, bool]:
        outcome, self._rebuild_outcome = self._rebuild_outcome, RebuildOutcome()
        action = self._action("rebuild_server", server["id"])
        action.update(status="running", progress=0, finished=None)
        if outcome.response_resources is not None:
            action["resources"] = outcome.response_resources
        server["status"] = "rebuilding"
        self._rebuilds[action["id"]] = (server["id"], image["id"])
        if not outcome.pending:
            self._finish_rebuild(action)
        return action, outcome.lose_response

    def _finish_rebuild(self, action: dict, *, fails: bool = False) -> None:
        server_id, image_id = self._rebuilds.pop(action["id"])
        server = self.servers[server_id]
        server["status"] = "off"
        if fails:
            action.update(status="error", finished=CREATED_AT, error={"code": "action_failed", "message": "Rebuild failed"})
        else:
            server["image"] = self.images[image_id]
            action.update(status="success", finished=CREATED_AT, progress=100)


class HetznerProjects:
    """Every fake project, found by the API token a request carries."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.primary = HetznerState()
        self._extra: dict[str, HetznerState] = {}
        self._readonly: dict[str, HetznerState] = {}
        self._additional_tokens: dict[str, HetznerState] = {}

    def reset(self) -> None:
        """Forget the extra projects and empty the primary one."""
        with self._lock:
            self._extra.clear()
            self._readonly.clear()
            self._additional_tokens.clear()
        self.primary.label, self.primary.token = PRIMARY_LABEL, PRIMARY_TOKEN
        self.primary.reset()

    def add(self, label: str, token: Optional[str] = None) -> HetznerState:
        """A further, empty project answering *token* (default :func:`token_for`)."""
        token = token or token_for(label)
        with self._lock:
            if token in self._readonly or token in self._additional_tokens or any(p.label == label or p.token == token for p in self._all()):
                raise ValueError(f"the Hetzner fake already has a project like {label!r}")
            first_id = _FIRST_ID + _ID_RANGE * (len(self._extra) + 1)
            project = HetznerState(label, token, first_id)
            self._extra[label] = project
            return project

    def add_readonly_token(self, label: str, token: str) -> None:
        """Register a second token that can only read the given project."""
        with self._lock:
            if not token or token in self._readonly or token in self._additional_tokens or any(p.token == token for p in self._all()):
                raise ValueError("the Hetzner fake needs a distinct read-only token")
            project = next((p for p in self._all() if p.label == label), None)
            if project is None:
                raise KeyError(f"the Hetzner fake has no project {label!r}")
            self._readonly[token] = project

    def get(self, label: str) -> HetznerState:
        with self._lock:
            for project in self._all():
                if project.label == label:
                    return project
        raise KeyError(f"the Hetzner fake has no project {label!r}")

    def for_token(self, token: Optional[str]) -> Optional[HetznerState]:
        authenticated = self.authenticate(token)
        return authenticated[0] if authenticated is not None else None

    def authenticate(self, token: str | None) -> tuple[HetznerState, bool] | None:
        """Resolve a token to its project and read-only flag."""
        if not token:
            return None
        with self._lock:
            if token in self._readonly:
                return self._readonly[token], True
            if token in self._additional_tokens:
                return self._additional_tokens[token], False
            project = next((p for p in self._all() if p.token == token), None)
            return (project, False) if project is not None else None

    def add_token(self, label: str, token: str) -> None:
        """Add another live credential to the same provider project and ledger."""
        with self._lock:
            projects = self._all()
            if not token or token in self._additional_tokens or token in self._readonly or any(project.token == token for project in projects):
                raise ValueError("the fake requires a new, nonempty token")
            project = next((project for project in projects if project.label == label), None)
            if project is None:
                raise KeyError(f"the Hetzner fake has no project {label!r}")
            self._additional_tokens[token] = project

    def rotate_token(self, label: str, token: str) -> None:
        """Revoke the old token while keeping the project's resources and actions."""
        with self._lock:
            projects = self._all()
            if not token or token in self._additional_tokens or token in self._readonly or any(project.token == token for project in projects):
                raise ValueError("the fake requires a new, nonempty token")
            project = next((project for project in projects if project.label == label), None)
            if project is None:
                raise KeyError(f"the Hetzner fake has no project {label!r}")
            project.token = token

    def _all(self) -> list[HetznerState]:
        return [self.primary, *self._extra.values()]


def _find(items: Iterable[dict], name: str) -> dict:
    for item in items:
        if item["name"] == name:
            return item
    raise KeyError(f"the Hetzner fake has no {name!r}")


def _server_json(
    server_id: int,
    name: str,
    status: str,
    server_type: dict,
    location: dict,
    public_ip: Optional[str],
    labels: dict,
    image: Optional[dict] = None,
) -> dict:
    ipv4 = (
        {"id": server_id + 500000, "ip": public_ip, "blocked": False, "dns_ptr": ""}
        if public_ip
        else None
    )
    return {
        "id": server_id,
        "name": name,
        "status": status,
        "created": CREATED_AT,
        "public_net": {"ipv4": ipv4, "ipv6": None, "floating_ips": [], "firewalls": []},
        "private_net": [],
        "server_type": server_type,
        # The API reports the location at the top level; the nested
        # datacenter object is deprecated but still sent.
        "location": location,
        "datacenter": {
            "id": location["id"],
            "name": f"{location['name']}-dc1",
            "description": location["description"],
            "location": location,
            "server_types": {"supported": [], "available": [], "available_for_migration": []},
        },
        "image": image or IMAGES[0],
        "iso": None,
        "rescue_enabled": False,
        "locked": False,
        "backup_window": None,
        "outgoing_traffic": 0,
        "ingoing_traffic": 0,
        "included_traffic": 21990232555520,
        "protection": {"delete": False, "rebuild": False},
        "labels": labels,
        "volumes": [],
        "load_balancers": [],
        "primary_disk_size": server_type["disk"],
        "placement_group": None,
    }


def _ssh_key_json(key_id: int, name: str, public_key: str) -> dict:
    return {
        "id": key_id,
        "name": name,
        "fingerprint": ":".join(f"{(key_id + i) % 256:02x}" for i in range(16)),
        "public_key": public_key,
        "labels": {},
        "created": CREATED_AT,
    }


def _image_json(seed: SeedImage) -> dict:
    source = seed.created_from
    return {
        "id": seed.image_id,
        "type": seed.image_type,
        "status": seed.status,
        "name": None,
        "description": seed.description,
        "image_size": seed.image_size,
        "disk_size": seed.disk_size,
        "created": CREATED_AT,
        "created_from": {"id": source[0], "name": source[1]} if source else None,
        "bound_to": seed.bound_to,
        "os_flavor": "ubuntu",
        "os_version": "22.04",
        "rapid_deploy": False,
        "protection": {"delete": seed.delete_protected},
        "deprecated": None,
        "deleted": None,
        "labels": dict(seed.labels),
        "architecture": seed.architecture,
    }


def error_response(status: int, code: str, message: str) -> web.Response:
    return web.json_response(
        {"error": {"code": code, "message": message, "details": {}}}, status=status
    )


def _page(key: str, items: list, page: int = 1, per_page: int | None = None) -> dict:
    per_page = per_page if per_page is not None else max(len(items), 25)
    last_page = max(1, (len(items) + per_page - 1) // per_page)
    return {
        key: items[(page - 1) * per_page:page * per_page],
        "meta": {
            "pagination": {
                "page": page,
                "per_page": per_page,
                "previous_page": page - 1 if page > 1 else None,
                "next_page": page + 1 if page < last_page else None,
                "last_page": last_page,
                "total_entries": len(items),
            }
        },
    }


def _query_page(request: web.Request, key: str, items: list[dict]) -> web.Response:
    def positive_integer(name: str, default: int) -> int:
        try:
            value = int(request.query.get(name, str(default)))
        except ValueError:
            return default
        return value if value >= 1 else default

    page = positive_integer("page", 1)
    per_page = positive_integer("per_page", 25)
    return web.json_response(_page(key, items, page, per_page if per_page <= 50 else 25))


def _by_id_or_name(items: Iterable[dict], ref: Any) -> Optional[dict]:
    if ref is None:
        return None
    for item in items:
        if item["id"] == ref or item["name"] == ref or str(item["id"]) == str(ref):
            return item
    return None


def _filter_items(request: web.Request, items: Iterable[dict]) -> list[dict]:
    selected = list(items)
    for field in ("type", "architecture", "name"):
        wanted = request.query.getall(field, [])
        if wanted:
            selected = [item for item in selected if str(item.get(field)) in wanted]
    return selected


def _filter_labels(request: web.Request, items: Iterable[dict]) -> list[dict]:
    selector = request.query.get("label_selector")
    if selector is None:
        return list(items)
    key, separator, value = selector.partition("=")
    return [item for item in items if separator and item.get("labels", {}).get(key) == value]


def _drop_response(request: web.Request, should_drop: bool) -> None:
    transport = request.transport
    if should_drop and transport is not None:
        transport.abort()


def _owns_action(action: dict, resource: Optional[str]) -> bool:
    return resource is None or any(
        resource == f"{entry['type']}s" for entry in action['resources']
    )


def _validate_clone(image: dict, server_type: dict, location: dict) -> Optional[web.Response]:
    if image["type"] not in _OWNED_IMAGE_TYPES:
        return None
    if image["status"] != "available":
        return error_response(422, "invalid_input", "image is still being created")
    if image["architecture"] != server_type["architecture"]:
        return error_response(422, "invalid_input", "image and server architecture do not match")
    if image["disk_size"] > server_type["disk"]:
        return error_response(422, "invalid_input", "server disk is too small for the image")
    if not any(price["location"] == location["name"] for price in server_type["prices"]):
        return error_response(422, "invalid_input", "server type is unavailable in this location")
    return None


def _image_page(
    request: web.Request, items: list[dict], page: int, page_size: Optional[int]
) -> web.Response:
    try:
        per_page = int(request.query.get("per_page", "25"))
    except ValueError:
        per_page = 0
    if per_page < 1:
        return error_response(400, "invalid_input", "per_page must be a positive integer")
    if page_size is not None:
        per_page = min(page_size, per_page)
    return web.json_response(_page("images", items, page=page, per_page=per_page))
def _register_server(
    state: HetznerState, body: dict, server_type: dict, image: dict, location: dict,
    group_id: int | None,
) -> web.Response:
    server_id = next(state._ids)
    server = _server_json(
        server_id, body["name"], "running", server_type, location,
        f"192.0.2.{server_id % 200 + 20}", body.get("labels") or {}, image,
    )
    if group_id is not None:
        state.placement_groups.place_created_server(server, group_id)
    state.servers[server_id] = server
    state.created_payloads.append(body)
    action = state._action("create_server", server_id)
    return web.json_response(
        {"server": server, "action": action, "next_actions": [], "root_password": None},
        status=201,
    )


def add_routes(app: web.Application, projects: HetznerProjects) -> None:
    """Register the Hetzner routes on *app*."""
    from e2e.harness.fake_providers.hetzner_dns import dns_routes

    def authenticated(handler: Any) -> Any:
        """Run *handler* for the project the request's token belongs to."""

        @wraps(handler)
        async def wrapper(request: web.Request) -> web.StreamResponse:
            authentication = projects.authenticate(bearer_token(request))
            if authentication is None:
                return error_response(401, "unauthorized", "unable to authenticate")
            state, readonly = authentication
            request[ACCOUNT] = state.label
            if state.fail_with:
                return error_response(401, state.fail_with, "unable to authenticate")
            if (state.read_only or readonly) and request.method not in {"GET", "HEAD"}:
                return error_response(403, "token_readonly", "the API token has read-only access")
            try:
                return await handler(request, state)
            except NetworkProblem as exc:
                return error_response(exc.status, exc.code, str(exc))
            except (AddressValueError, NetmaskValueError) as exc:
                return error_response(422, "invalid_input", str(exc))
            except PlacementProblem as exc:
                return error_response(exc.status, exc.code, str(exc))

        return wrapper

    async def list_servers(request: web.Request, state: HetznerState) -> web.Response:
        name = request.query.get("name")
        selector = request.query.get("label_selector")
        try:
            page = int(request.query.get("page", "1"))
            per_page = int(request.query.get("per_page", "25"))
            if min(page, per_page) < 1:
                raise ValueError
            if selector is not None:
                label_matches({}, selector)
        except ValueError:
            return error_response(422, "invalid_input", "invalid server filter or pagination")
        with state._lock:
            servers = [
                server for server in state.servers.values()
                if (name is None or server["name"] == name)
                and (selector is None or label_matches(server["labels"], selector))
            ]
        return web.json_response(_page("servers", servers, page=page, per_page=min(state.server_page_size or per_page, per_page)))

    async def get_server(request: web.Request, state: HetznerState) -> web.Response:
        server_id = int(request.match_info["server_id"])
        with state._lock:
            if server_id in state.fail_next_server_read:
                state.fail_next_server_read.remove(server_id)
                return error_response(503, "service_unavailable", "server details unavailable")
            server = state.servers.get(server_id)
        if server is None:
            return error_response(404, "not_found", "server not found")
        return web.json_response({"server": server})

    async def create_server(request: web.Request, state: HetznerState) -> web.Response:
        body = await request.json()
        with state._lock:
            if body.get("placement_group") and state.reject_next_grouped_server_create:
                state.reject_next_grouped_server_create = False
                return error_response(422, "invalid_input", "grouped server creation rejected")
            if any(s["name"] == body.get("name") for s in state.servers.values()):
                return error_response(409, "uniqueness_error", "server name is already used")
            server_type = _by_id_or_name(SERVER_TYPES, body.get("server_type"))
            image = _by_id_or_name((*IMAGES, *state.images.values()), body.get("image"))
            location = _by_id_or_name(LOCATIONS, body.get("location") or "fsn1")
            if server_type is None or image is None or location is None:
                return error_response(422, "invalid_input", "unknown server type, image or location")
            invalid_clone = _validate_clone(image, server_type, location)
            if invalid_clone is not None:
                return invalid_clone
            missing = [
                ref for ref in body.get("ssh_keys") or []
                if _by_id_or_name(state.ssh_keys.values(), ref) is None
            ]
            if missing:
                return error_response(422, "invalid_input", "unknown ssh key")
            group_id = body.get("placement_group")
            pause = None
            if group_id is not None:
                state.placement_groups.get(group_id)
                pause = state.placement_groups.next_launch_pause
                state.placement_groups.next_launch_pause = None
            if pause is not None and not pause.deliver:
                response = web.Response(status=503)
            else:
                response = _register_server(state, body, server_type, image, location, group_id)
            lose_response, state.lose_next_server_create_response = state.lose_next_server_create_response, False
        _drop_response(request, lose_response)
        if pause is not None:
            await pause.drop_reply(request)
        return response

    async def delete_server(request: web.Request, state: HetznerState) -> web.Response:
        server_id = int(request.match_info["server_id"])
        with state._lock:
            server = state.servers.get(server_id)
            if server is None:
                return error_response(404, "not_found", "server not found")
            if server["protection"]["delete"]:
                return error_response(403, "protected", "server is delete protected")
            action = state._action("delete_server", server_id)
            extra_links = state.next_server_delete_extra_links
            state.next_server_delete_extra_links = []
            if extra_links:
                action["resources"].extend(extra_links)
                action["status"] = "error"
                action["error"] = {"code": "action_failed", "message": "Deletion did not complete"}
            else:
                for address_id in list(server["public_net"]["floating_ips"]):
                    state.floating_ips.assign(state, state.floating_ips.rows[address_id], None)
                for volume_id in list(server["volumes"]):
                    state._volumes.detach(state, state.volumes[volume_id])
                for network_id, members in state.networks.members.items():
                    if ("server", server_id) in members:
                        state.networks.detach(state.networks.by_id[network_id], server)
                state.placement_groups.set_server_group(server, None)
                del state.servers[server_id]
            lose_response = state.lose_next_server_delete_response
            state.lose_next_server_delete_response = False
        _drop_response(request, lose_response)
        return web.json_response({"action": action})

    async def server_action(request: web.Request, state: HetznerState) -> web.Response:
        server_id = int(request.match_info["server_id"])
        verb = request.match_info["verb"]
        if verb in {"attach_to_network", "detach_from_network"}:
            return await change_server_network(request, state, server_id, verb)
        if verb in MEMBERSHIP_ACTIONS:
            return await change_membership(request, state, server_id, verb)
        if verb not in POWER_ACTIONS:
            return error_response(404, "not_found", f"action {verb} not provided by the fake")
        with state._lock:
            server = state.servers.get(server_id)
            if server is None:
                return error_response(404, "not_found", "server not found")
            server["status"] = POWER_ACTIONS[verb]
            action = state._action(f"{verb}_server", server_id)
        return web.json_response({"action": action}, status=201)

    async def create_image(request: web.Request, state: HetznerState) -> web.Response:
        server_id = int(request.match_info["server_id"])
        body = await request.json()
        if body.get("type", "snapshot") not in _OWNED_IMAGE_TYPES:
            return error_response(422, "invalid_input", "unsupported image type")
        with state._lock:
            server = state.servers.get(server_id)
            if server is None:
                return error_response(404, "not_found", "server not found")
            action, image, lose_response = state._start_snapshot(server, body)
        _drop_response(request, lose_response)
        return web.json_response({"image": image, "action": action}, status=201)

    async def rebuild_server(request: web.Request, state: HetznerState) -> web.Response:
        server_id = int(request.match_info["server_id"])
        body = await request.json()
        with state._lock:
            server = state.servers.get(server_id)
            image = state.images.get(body.get("image"))
            if server is None or image is None:
                return error_response(404, "not_found", "server or image not found")
            if server["protection"]["rebuild"]:
                return error_response(403, "protected", "rebuild is protected")
            if server["locked"] or server["status"] not in {"running", "off"}:
                return error_response(409, "locked", "server is busy")
            server_type = server["server_type"]
            if (image["status"] != "available" or image["architecture"] != server_type["architecture"]
                    or image["disk_size"] > server["primary_disk_size"]):
                return error_response(422, "invalid_input", "incompatible rebuild image")
            action, lose_response = state._start_rebuild(server, image)
        _drop_response(request, lose_response)
        return web.json_response({"action": action, "root_password": REBUILD_RESPONSE_PASSWORD}, status=201)

    async def get_action(request: web.Request, state: HetznerState) -> web.Response:
        resource = request.match_info.get("resource")
        with state._lock:
            action_id = int(request.match_info["action_id"])
            action = state.actions.get(action_id)
            if resource == "volumes":
                owned = action_id in state._volumes.scoped_actions
            elif resource == "load_balancers":
                owned = action_id in state.load_balancers.scoped_actions
            else:
                owned = action is not None and _owns_action(action, resource)
            owned = owned and action is not None
            if not owned:
                return error_response(404, "not_found", "action not found")
            state._advance_snapshot(action)
            state._volumes.advance(action)
            return web.json_response({"action": action})

    async def list_server_actions(request: web.Request, state: HetznerState) -> web.Response:
        wanted = request.query.getall("status", [])
        with state._lock:
            rows = [
                deepcopy(action) for action in state.actions.values()
                if _owns_action(action, "servers") and (not wanted or action["status"] in wanted)
            ]
        return _query_page(request, "actions", rows)

    async def list_networks(request: web.Request, state: HetznerState) -> web.Response:
        name = request.query.get("name")
        with state._lock:
            rows = [n for n in state.networks.by_id.values() if name is None or n["name"] == name]
            return _query_page(request, "networks", rows)

    async def get_network(request: web.Request, state: HetznerState) -> web.Response:
        with state._lock:
            network = state.networks.require(int(request.match_info["network_id"]))
            return web.json_response({"network": network})

    async def create_network(request: web.Request, state: HetznerState) -> web.Response:
        body = await request.json()
        with state._lock:
            if any(n["name"] == body["name"] for n in state.networks.by_id.values()):
                return error_response(409, "uniqueness_error", "network name is already used")
            ip_range = IPv4Network(body["ip_range"])
            if ip_range.prefixlen > MAX_NETWORK_PREFIX_LENGTH:
                raise NetworkProblem(f"the smallest network range is /{MAX_NETWORK_PREFIX_LENGTH}")
            network = network_json(next(state._ids), body["name"], str(ip_range), CREATED_AT)
            state.networks.add(network)
            return web.json_response({"network": network}, status=201)

    async def delete_network(request: web.Request, state: HetznerState) -> web.Response:
        with state._lock:
            network = state.networks.require(int(request.match_info["network_id"]))
            load_balancers = list(network["load_balancers"])
            state.networks.delete(network, state.servers)
            for identifier in load_balancers:
                resource = state.load_balancers.by_id.get(identifier)
                if resource is not None:
                    state.load_balancers.detach(state, resource, network["id"])
            return web.Response(status=204)

    async def list_network_members(request: web.Request, state: HetznerState) -> web.Response:
        with state._lock:
            network = state.networks.require(int(request.match_info["network_id"]))
            members = list(state.networks.members[network["id"]].values())
            for field in ("type", "subnet", "status"):
                wanted = request.query.getall(field, [])
                if wanted:
                    members = [member for member in members if member[field] in wanted]
            per_page = min(int(request.query.get("per_page", "25")), state.networks.member_page_size)
            page = int(request.query.get("page", "1"))
            response = _page("members", members, page=page, per_page=per_page)
            if state.networks.skip_member_page and page == 1:
                response["meta"]["pagination"]["next_page"] = 3
            return web.json_response(response)

    async def network_action(request: web.Request, state: HetznerState) -> web.Response:
        verb = request.match_info["verb"]
        body = await request.json()
        with state._lock:
            network = state.networks.require(int(request.match_info["network_id"]))
            if verb in {"add_subnet", "delete_subnet"}:
                state.networks.change_subnet(network, verb, body)
            else:
                state.networks.change_route(network, verb, body)
            action = state._action(verb, network["id"], "network")
            return web.json_response({"action": action}, status=201)

    async def change_server_network(
        request: web.Request, state: HetznerState, server_id: int, verb: str
    ) -> web.Response:
        body = await request.json()
        with state._lock:
            server = state.servers.get(server_id)
            if server is None:
                return error_response(404, "not_found", "server not found")
            network = state.networks.require(body["network"])
            if verb == "attach_to_network":
                return attach_server(state, network, server, body)
            if ("server", server_id) not in state.networks.members[network["id"]]:
                return error_response(422, "server_not_attached", "server is not attached")
            state.networks.detach(network, server)
            action = state._action(verb, server_id)
            action["resources"].append({"id": network["id"], "type": "network"})
            return web.json_response({"action": action}, status=201)

    def attach_server(state: HetznerState, network: dict, server: dict, body: dict) -> web.Response:
        seed = state.networks.attachment(network, server, body)
        outcome, state.networks.next_attach = state.networks.next_attach, "ready"
        if outcome == "rejected":
            return error_response(422, "resource_limit_exceeded", "network member limit reached")
        if outcome == "unobserved":
            # The accepted request has not become visible in project reads.
            return web.Response(status=201, text="unreadable action response")
        state.networks.add_member(network, seed, server, "ok" if outcome == "ready" else "attaching")
        action = state._action("attach_to_network", server["id"])
        action["resources"].append({"id": network["id"], "type": "network"})
        if outcome != "ready":
            state.networks.pending_attach[network["id"], server["id"]] = action["id"]
            action.update(status="running", progress=0, finished=None)
        if outcome == "unknown":
            # The write happened. An unreadable successful reply withholds the
            # action ID, exercising reconciliation without a second submission.
            return web.Response(status=201, text="unreadable action response")
        return web.json_response({"action": action}, status=201)

    async def get_pricing(request: web.Request, state: HetznerState) -> web.Response:
        if not state.volume_price_available or state.load_balancers.fail_price:
            return error_response(503, "unavailable", "pricing is temporarily unavailable")
        with state._lock:
            net, gross = state.volume_price
            currency = state.pricing_currency
            if state.pricing_currency_after_read is not None:
                state.pricing_currency = state.pricing_currency_after_read
                state.pricing_currency_after_read = None
        return web.json_response({"pricing": {
            **PRICING,
            "currency": currency,
            "load_balancer_types": state.load_balancers.types(),
            "floating_ips": floating_ip_prices(LOCATIONS),
            "server_types": [{"name": item["name"], "prices": item["prices"]} for item in SERVER_TYPES],
            "volume": {"price_per_gb_month": {"net": net, "gross": gross}},
        }})

    async def list_ssh_keys(request: web.Request, state: HetznerState) -> web.Response:
        name = request.query.get("name")
        with state._lock:
            keys = [k for k in state.ssh_keys.values() if name is None or k["name"] == name]
        return _query_page(request, "ssh_keys", keys)

    async def get_ssh_key(request: web.Request, state: HetznerState) -> web.Response:
        with state._lock:
            key = state.ssh_keys.get(int(request.match_info["key_id"]))
        if key is None:
            return error_response(404, "not_found", "ssh key not found")
        return web.json_response({"ssh_key": key})

    async def create_ssh_key(request: web.Request, state: HetznerState) -> web.Response:
        body = await request.json()
        with state._lock:
            if any(k["name"] == body.get("name") for k in state.ssh_keys.values()):
                return error_response(409, "uniqueness_error", "SSH key with the same name already exists")
            if any(k["public_key"] == body.get("public_key") for k in state.ssh_keys.values()):
                return error_response(409, "uniqueness_error", "SSH key with the same fingerprint already exists")
            key_id = next(state._ids)
            key = _ssh_key_json(key_id, body["name"], body["public_key"])
            state.ssh_keys[key_id] = key
        return web.json_response({"ssh_key": key}, status=201)

    async def delete_ssh_key(request: web.Request, state: HetznerState) -> web.Response:
        with state._lock:
            if state.ssh_keys.pop(int(request.match_info["key_id"]), None) is None:
                return error_response(404, "not_found", "ssh key not found")
        return web.Response(status=204)

    def static_list(key: str, items: tuple) -> Any:
        async def handler(request: web.Request, state: HetznerState) -> web.Response:
            return _query_page(request, key, _filter_items(request, items))

        return handler

    async def list_images(request: web.Request, state: HetznerState) -> web.Response:
        image_types = request.query.getall("type", [])
        owned = not image_types or bool(_OWNED_IMAGE_TYPES.intersection(image_types))
        if owned and state.image_fail_with:
            return error_response(401, state.image_fail_with, "image inventory is unavailable")
        try:
            page = int(request.query.get("page", "1"))
        except ValueError:
            page = 0
        if page < 1:
            return error_response(400, "invalid_input", "page must be a positive integer")
        if owned and page == 1:
            await state._wait_for_image_list()
        with state._lock:
            selected = _filter_items(request, (*IMAGES, *state.images.values()))
            selected = _filter_labels(request, selected)
        return _image_page(request, selected, page, state.image_page_size if owned else None)

    async def get_image(request: web.Request, state: HetznerState) -> web.Response:
        image_id = int(request.match_info["image_id"])
        stock = _by_id_or_name(IMAGES, image_id)
        if stock is not None:
            return web.json_response({"image": stock})
        if state.image_fail_with:
            return error_response(401, state.image_fail_with, "image inventory is unavailable")
        with state._lock:
            image = state.images.get(image_id)
        if image is None:
            return error_response(404, "not_found", "image not found")
        return web.json_response({"image": image})

    async def update_image(request: web.Request, state: HetznerState) -> web.Response:
        image_id = int(request.match_info["image_id"])
        body = await request.json()
        with state._lock:
            image = state.images.get(image_id)
            if image is None:
                return error_response(404, "not_found", "image not found")
            if "type" in body:
                if (image["type"], body["type"], image["status"]) != ("backup", "snapshot", "available"):
                    return error_response(422, "invalid_input", "only available backups can be converted")
                image.update(type="snapshot", bound_to=None)
            image.update({key: body[key] for key in ("description", "labels") if key in body})
            return web.json_response({"image": image})

    async def protect_image(request: web.Request, state: HetznerState) -> web.Response:
        image_id = int(request.match_info["image_id"])
        body = await request.json()
        with state._lock:
            image = state.images.get(image_id)
            if image is None:
                return error_response(404, "not_found", "image not found")
            if image["type"] != "snapshot":
                return error_response(422, "invalid_input", "only snapshots have deletion protection")
            image["protection"]["delete"] = body.get("delete", image["protection"]["delete"])
            action = state._action("change_protection", image_id, "image")
        return web.json_response({"action": action}, status=201)

    async def delete_image(request: web.Request, state: HetznerState) -> web.Response:
        image_id = int(request.match_info["image_id"])
        with state._lock:
            image = state.images.get(image_id)
            if image is None:
                return error_response(404, "not_found", "image not found")
            if image["protection"]["delete"]:
                return error_response(403, "protected", "image is protected from deletion")
            if image["status"] == "creating":
                return error_response(423, "locked", "image is still being created")
            del state.images[image_id]
        return web.Response(status=204)

    routes: list[tuple[str, str, Any]] = [
        ("GET", "/servers", list_servers),
        ("POST", "/servers", create_server),
        ("GET", "/servers/{server_id:\\d+}", get_server),
        ("DELETE", "/servers/{server_id:\\d+}", delete_server),
        ("POST", "/servers/{server_id:\\d+}/actions/create_image", create_image),
        ("POST", "/servers/{server_id:\\d+}/actions/rebuild", rebuild_server),
        ("POST", "/servers/{server_id:\\d+}/actions/{verb}", server_action),
        ("GET", "/actions/{action_id:\\d+}", get_action),
        ("GET", "/servers/actions", list_server_actions),
        ("GET", "/{resource:servers|images|networks|volumes|load_balancers}/actions/{action_id:\\d+}", get_action),
        ("GET", "/networks", list_networks),
        ("POST", "/networks", create_network),
        ("GET", "/networks/{network_id:\\d+}", get_network),
        ("DELETE", "/networks/{network_id:\\d+}", delete_network),
        ("GET", "/networks/{network_id:\\d+}/members", list_network_members),
        ("POST", "/networks/{network_id:\\d+}/actions/{verb:add_subnet|delete_subnet|add_route|delete_route}", network_action),
        ("GET", "/ssh_keys", list_ssh_keys),
        ("POST", "/ssh_keys", create_ssh_key),
        ("GET", "/ssh_keys/{key_id:\\d+}", get_ssh_key),
        ("DELETE", "/ssh_keys/{key_id:\\d+}", delete_ssh_key),
        ("GET", "/server_types", static_list("server_types", SERVER_TYPES)),
        ("GET", "/locations", static_list("locations", LOCATIONS)),
        ("GET", "/images", list_images),
        ("GET", "/images/{image_id:\\d+}", get_image),
        ("PUT", "/images/{image_id:\\d+}", update_image),
        ("DELETE", "/images/{image_id:\\d+}", delete_image),
        ("POST", "/images/{image_id:\\d+}/actions/change_protection", protect_image),
        ("GET", "/pricing", get_pricing),
        *placement_routes(),
    ]
    for method, path, handler in [*routes, *volume_routes(), *load_balancer_routes(), *firewall_routes(), *floating_ip_routes(), *dns_routes()]:
        app.router.add_route(method, f"{PREFIX}{path}", authenticated(handler))
