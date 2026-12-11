"""Synthetic project-local Floating IPs served over the real SDK wire."""

from __future__ import annotations

import asyncio
import json
import threading
from collections.abc import Callable, Iterable
from copy import deepcopy
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal

from aiohttp import web

if TYPE_CHECKING:
    from e2e.harness.fake_providers.hetzner import HetznerState


@dataclass(frozen=True)
class SeedFloatingIP:
    id: int
    name: str
    ip: str
    family: Literal["ipv4", "ipv6"]
    location: str
    server_id: int | None = None
    protected: bool = False


@dataclass(frozen=True)
class _PendingAction:
    address_id: int
    apply: Callable[[], None]


@dataclass(frozen=True)
class FloatingIPListHold:
    entered: threading.Event = field(default_factory=threading.Event)
    release: threading.Event = field(default_factory=threading.Event)


class FloatingIPProblem(ValueError):
    def __init__(self, message: str, *, code: str = "invalid_input", status: int = 422) -> None:
        super().__init__(message)
        self.code, self.status = code, status


class FloatingIPState:
    """The owning project holds its lock when reading or changing this state."""

    def __init__(self) -> None:
        self.rows: dict[int, dict] = {}
        self.pending: dict[int, _PendingAction] = {}
        self.outcomes: dict[str, str] = {}
        self.next_action_resources: dict[str, list[dict]] = {}
        self.actions: dict[int, int] = {}
        self.guest_addresses: dict[int, tuple[str, ...]] = {}
        self.page_size: int | None = None
        self.fail_with: str | None = None
        self.list_hold: FloatingIPListHold | None = None

    def seed(self, project: HetznerState, addresses: Iterable[SeedFloatingIP]) -> None:
        from e2e.harness.fake_providers.hetzner import LOCATIONS

        for seed in addresses:
            location = next(item for item in LOCATIONS if item["name"] == seed.location)
            row = self.add(seed, location, {})
            self.assign(project, row, seed.server_id)

    def add(self, seed: SeedFloatingIP, location: dict, labels: dict) -> dict:
        from e2e.harness.fake_providers.hetzner import CREATED_AT

        row = {
            "id": seed.id, "name": seed.name, "description": seed.name, "ip": seed.ip,
            "type": seed.family, "home_location": location, "server": None,
            "blocked": False, "protection": {"delete": seed.protected}, "labels": labels,
            "created": CREATED_AT, "dns_ptr": [],
        }
        self.rows[seed.id] = row
        return row

    def require(self, identifier: int) -> dict:
        if identifier not in self.rows:
            raise FloatingIPProblem("Floating IP not found", code="not_found", status=404)
        return self.rows[identifier]

    def require_unlocked(self, address_id: int) -> None:
        if any(operation.address_id == address_id for operation in self.pending.values()):
            raise FloatingIPProblem("Floating IP action is running", code="locked", status=423)

    @staticmethod
    def assign(project: HetznerState, address: dict, server_id: int | None) -> None:
        prior = project.servers.get(address["server"])
        if prior is not None:
            prior["public_net"]["floating_ips"].remove(address["id"])
        if server_id is not None:
            project.servers[server_id]["public_net"]["floating_ips"].append(address["id"])
        address["server"] = server_id

    def script(self, operation: str, outcome: str) -> None:
        if operation not in {"allocate", "assign", "unassign", "protect"}:
            raise ValueError(f"Unknown Floating IP operation: {operation}")
        if outcome not in {"pending", "rejected", "dropped", "failed"}:
            raise ValueError(f"Unknown Floating IP outcome: {outcome}")
        if operation == "allocate" and outcome == "failed":
            raise ValueError("Use a rejection or an explicitly pending allocation for the fake.")
        self.outcomes[operation] = outcome

    def start(
        self, project: HetznerState, verb: str, address_id: int, effect: Callable[[], None],
        *, server_id: int | None = None,
    ) -> tuple[dict, bool]:
        operation, command = {
            "assign": ("assign", "assign_floating_ip"), "unassign": ("unassign", "unassign_floating_ip"),
            "change_protection": ("protect", "change_protection"),
        }[verb]
        outcome = self.outcomes.pop(operation, None)
        _reject_if_scripted(outcome)
        action = project._action(command, address_id, "floating_ip")
        self.actions[action["id"]] = address_id
        if server_id is not None:
            action["resources"].append({"type": "server", "id": server_id})
        action["resources"].extend(self.next_action_resources.pop(operation, []))
        self.pending[action["id"]] = _PendingAction(address_id, effect)
        if outcome == "pending":
            action.update(status="running", progress=0, finished=None)
        else:
            self.settle(project, action["id"], failed=outcome == "failed")
        return action, outcome == "dropped"

    def settle(self, project: HetznerState, action_id: int, *, failed: bool) -> None:
        from e2e.harness.fake_providers.hetzner import CREATED_AT

        progress = self.pending.pop(action_id)
        action = project.actions[action_id]
        detail = {"code": "action_failed", "message": "Floating IP action failed"} if failed else None
        if not failed:
            progress.apply()
        action.update(status="error" if failed else "success", progress=100, finished=CREATED_AT, error=detail)


def _reject_if_scripted(outcome: str | None) -> None:
    if outcome == "rejected":
        raise FloatingIPProblem("Floating IP action refused", code="resource_unavailable")


def _drop_response(request: web.Request, should_drop: bool) -> None:
    if should_drop and request.transport is not None:
        request.transport.abort()


def _assignment(
    project: HetznerState, address: dict, verb: str, body: dict,
) -> tuple[Callable[[], None], int | None]:
    state = project.floating_ips
    if verb == "change_protection":
        protect = body.get("delete")
        if type(protect) is not bool:
            raise FloatingIPProblem("Pass a deletion protection flag")
        return lambda: address.update(protection={"delete": protect}), None
    if verb == "unassign":
        if address["server"] is None or body:
            raise FloatingIPProblem("Floating IP must be assigned and unassign takes no arguments")
        return lambda: state.assign(project, address, None), address["server"]
    server_id = body.get("server")
    server = project.servers.get(server_id) if type(server_id) is int else None
    if server is None:
        raise FloatingIPProblem("Server not found", code="not_found", status=404)
    if address["server"] is not None:
        raise FloatingIPProblem("Floating IP already assigned", code="ip_already_assigned")
    if not server["public_net"].get(address["type"]):
        raise FloatingIPProblem("Server lacks a matching Primary IP", code="server_missing_primary_ip")
    if server["location"]["network_zone"] != address["home_location"]["network_zone"]:
        raise FloatingIPProblem("Server is in a different network zone")
    return lambda: state.assign(project, address, server_id), server_id


def floating_ip_routes() -> list[tuple[str, str, Any]]:
    from e2e.harness.fake_providers.hetzner import LOCATIONS, _by_id_or_name, _page, error_response

    def guarded(handler: Callable) -> Callable:
        async def wrapper(request: web.Request, project: HetznerState) -> web.Response:
            try:
                return await handler(request, project)
            except FloatingIPProblem as exc:
                return error_response(exc.status, exc.code, str(exc))

        return wrapper

    async def listing(request: web.Request, project: HetznerState) -> web.Response:
        state = project.floating_ips
        if state.fail_with:
            return error_response(403, state.fail_with, "Floating IP inventory is unavailable")
        name = request.query.get("name")
        page = int(request.query.get("page", "1"))
        if page == 1 and name is None and "label_selector" not in request.query:
            with project._lock:
                hold, state.list_hold = state.list_hold, None
            if hold is not None:
                hold.entered.set()
                await asyncio.to_thread(hold.release.wait, 10)
        label, _, value = request.query.get("label_selector", "").partition("=")
        with project._lock:
            rows = [row for row in state.rows.values() if (name is None or name == row["name"])
                    and (not label or row["labels"].get(label) == value)]
            return web.json_response(_page("floating_ips", rows, page, state.page_size))

    async def detail(request: web.Request, project: HetznerState) -> web.Response:
        state = project.floating_ips
        if state.fail_with:
            return error_response(403, state.fail_with, "Floating IP inventory is unavailable")
        with project._lock:
            return web.json_response({"floating_ip": state.require(int(request.match_info["ip_id"]))})

    async def allocate(request: web.Request, project: HetznerState) -> web.Response:
        body = await request.json()
        name, family = body.get("name"), body.get("type")
        location = _by_id_or_name(LOCATIONS, body.get("home_location"))
        if not name or family not in {"ipv4", "ipv6"} or location is None or "server" in body:
            raise FloatingIPProblem("Allocate a named, unassigned address at a known home location")
        state = project.floating_ips
        with project._lock:
            outcome = state.outcomes.pop("allocate", None)
            _reject_if_scripted(outcome)
            # Separate generated IDs from the fixed cross-project seed addresses.
            identifier = next(project._ids) + 5000000
            address = f"198.51.100.{10 + identifier % 230}"
            if family == "ipv6":
                address = f"2001:db8:{identifier >> 16:x}:{identifier & 0xffff:x}::/64"
            row = state.add(SeedFloatingIP(identifier, name, address, family, location["name"]),
                            location, body.get("labels") or {})
            action = None
            if outcome == "pending":
                action = project._action("create_floating_ip", identifier, "floating_ip")
                action.update(status="running", progress=0, finished=None)
                state.actions[action["id"]] = identifier
                state.pending[action["id"]] = _PendingAction(identifier, lambda: None)
            result = {"floating_ip": deepcopy(row), "action": deepcopy(action)}
        _drop_response(request, outcome == "dropped")
        return web.json_response(result, status=201)

    async def mutate(request: web.Request, project: HetznerState) -> web.Response:
        data = await request.read()
        body = json.loads(data) if data else {}
        address_id = int(request.match_info["ip_id"])
        verb = request.match_info["verb"]
        state = project.floating_ips
        with project._lock:
            address = state.require(address_id)
            state.require_unlocked(address_id)
            effect, server_id = _assignment(project, address, verb, body)
            action, lose_response = state.start(project, verb, address_id, effect, server_id=server_id)
            result = {"action": deepcopy(action)}
        _drop_response(request, lose_response)
        return web.json_response(result, status=201)

    async def release(request: web.Request, project: HetznerState) -> web.Response:
        address_id = int(request.match_info["ip_id"])
        state = project.floating_ips
        with project._lock:
            address = state.require(address_id)
            state.require_unlocked(address_id)
            if address["protection"]["delete"]:
                raise FloatingIPProblem("Floating IP is protected", code="protected", status=423)
            if address["server"] is not None:
                raise FloatingIPProblem("Floating IP is assigned", code="resource_in_use")
            del state.rows[address_id]
        return web.Response(status=204)

    async def scoped_action(request: web.Request, project: HetznerState) -> web.Response:
        action_id = int(request.match_info["action_id"])
        address_id = request.match_info.get("ip_id")
        with project._lock:
            owner = project.floating_ips.actions.get(action_id)
            if owner is None or (address_id is not None and int(address_id) != owner):
                return error_response(404, "not_found", "Floating IP action not found")
            return web.json_response({"action": project.actions[action_id]})

    async def list_actions(request: web.Request, project: HetznerState) -> web.Response:
        ip_id = request.match_info.get("ip_id")
        address_id = int(ip_id) if ip_id is not None else None
        statuses = request.query.getall("status", [])
        with project._lock:
            state = project.floating_ips
            if address_id is not None:
                state.require(address_id)
            rows = [
                project.actions[action_id] for action_id, owner in state.actions.items()
                if (address_id is None or owner == address_id)
                and (not statuses or project.actions[action_id]["status"] in statuses)
            ]
            return web.json_response(_page("actions", rows, int(request.query.get("page", "1")), state.page_size))

    return [
        ("GET", "/floating_ips", guarded(listing)),
        ("POST", "/floating_ips", guarded(allocate)),
        ("GET", r"/floating_ips/{ip_id:\d+}", guarded(detail)),
        ("DELETE", r"/floating_ips/{ip_id:\d+}", guarded(release)),
        ("POST", r"/floating_ips/{ip_id:\d+}/actions/{verb:assign|unassign|change_protection}", guarded(mutate)),
        ("GET", "/floating_ips/actions", guarded(list_actions)),
        ("GET", r"/floating_ips/{ip_id:\d+}/actions", guarded(list_actions)),
        ("GET", r"/floating_ips/actions/{action_id:\d+}", scoped_action),
        ("GET", r"/floating_ips/{ip_id:\d+}/actions/{action_id:\d+}", scoped_action),
    ]


def floating_ip_prices(locations: Iterable[dict]) -> list[dict]:
    return [
        {
            "type": family,
            "prices": [
                {"location": location["name"], "price_monthly": {"net": net, "gross": gross}}
                for location in locations
            ],
        }
        for family, net, gross in (("ipv4", "3.00", "3.57"), ("ipv6", "1.00", "1.19"))
    ]
