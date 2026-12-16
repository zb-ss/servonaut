"""Synthetic Load Balancer HTTP routes and state for one fake Hetzner project."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from copy import deepcopy
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Network
from threading import Event
from typing import TYPE_CHECKING, Any

from aiohttp import web

from e2e.harness.fake_providers.hetzner_networks import NetworkProblem, SeedNetworkMember

if TYPE_CHECKING:
    from e2e.harness.fake_providers.hetzner import HetznerState


@dataclass(frozen=True)
class LoadBalancerOutcome:
    pending: bool = False
    lose_response: bool = False
    legacy_delete: bool = False
    malformed_response: bool = False
    reject: bool = False
    intermediary_error: bool = False
    extra_action_resource: dict | None = None
    create_reply_fields: tuple[str, ...] | None = None
    create_readback_overrides: dict | None = None


@dataclass(frozen=True)
class LoadBalancerListHold:
    name: str
    entered: Event = field(default_factory=Event)
    release: Event = field(default_factory=Event)


class LoadBalancers:
    def __init__(self) -> None:
        self.by_id: dict[int, dict] = {}
        self.certificates: dict[int, dict] = {}
        self.page_size = 25
        self.fail_list = False
        self.fail_price = False
        self.unverified_detail_absence = False
        self.detail_not_found_status: int | None = None
        self.action_list_error = False
        self.incomplete_action_list = False
        self._list_hold: LoadBalancerListHold | None = None
        self.next_outcome = LoadBalancerOutcome()
        self.pending: dict[int, Callable[[], None]] = {}
        self.scoped_actions: set[int] = set()

    def hold_next_named_list(self, name: str) -> LoadBalancerListHold:
        """Return the next matching inventory reply only after it is released."""
        self._list_hold = LoadBalancerListHold(name)
        return self._list_hold

    def require(self, identifier: int) -> dict:
        if identifier not in self.by_id:
            raise NetworkProblem("load balancer not found", code="not_found", status=404)
        return self.by_id[identifier]

    def types(self) -> list[dict]:
        from e2e.harness.fake_providers.hetzner import _price

        return [{
            "id": 301, "name": "lb11", "description": "LB11", "deprecation": None,
            "max_connections": 10000, "max_services": 5, "max_targets": 25, "max_assigned_certificates": 10,
            "prices": [_price("fsn1", "0.0080", "5.61"), _price("hel1", "0.0100", "7.18")],
        }]

    def seed(
        self, identifier: int, name: str, location: dict, kind: dict, created: str, *, labels: dict | None = None,
    ) -> dict:
        resource = {
            "id": identifier, "name": name, "location": deepcopy(location), "created": created,
            "load_balancer_type": deepcopy(kind), "labels": dict(labels or {}),
            "algorithm": {"type": "round_robin"}, "protection": {"delete": False},
            "public_net": {"enabled": True, "ipv4": {"ip": "192.0.2.151"}, "ipv6": {"ip": "2001:db8::/64"}},
            "private_net": [], "targets": [], "services": [],
        }
        self.by_id[identifier] = resource
        return resource

    def start(
        self, state: HetznerState, command: str, identifier: int, effect: Callable[[], None],
    ) -> tuple[dict, LoadBalancerOutcome]:
        outcome, self.next_outcome = self.next_outcome, LoadBalancerOutcome()
        if outcome.reject:
            raise NetworkProblem("load balancer change refused", code="invalid_input")
        action = state._action(command, identifier, "load_balancer")
        self.scoped_actions.add(action["id"])
        if outcome.extra_action_resource is not None:
            action["resources"].append(outcome.extra_action_resource)
        if outcome.pending:
            action.update(status="running", progress=0, finished=None)
            self.pending[action["id"]] = effect
        else:
            effect()
        return action, outcome

    def settle(self, state: HetznerState, action_id: int, *, failed: bool = False) -> None:
        from e2e.harness.fake_providers.hetzner import CREATED_AT

        effect = self.pending.pop(action_id)
        action = state.actions[action_id]
        if not failed:
            effect()
        action.update(status="error" if failed else "success", progress=100, finished=CREATED_AT)

    @staticmethod
    def detach(state: HetznerState, resource: dict, identifier: int) -> None:
        member_key = ("load_balancer", resource["id"])
        network = state.networks.by_id.get(identifier)
        if network is not None and member_key in state.networks.members[identifier]:
            del state.networks.members[identifier][member_key]
            network["load_balancers"].remove(resource["id"])
        resource["private_net"][:] = [row for row in resource["private_net"] if row["network"] != identifier]

    def delete(self, state: HetznerState, resource: dict) -> None:
        for membership in list(resource["private_net"]):
            self.detach(state, resource, membership["network"])
        del self.by_id[resource["id"]]


def _response(request: web.Request, body: dict, outcome: LoadBalancerOutcome) -> web.Response:
    if outcome.lose_response and request.transport is not None:
        request.transport.abort()
    if outcome.legacy_delete:
        return web.Response(status=204)
    if outcome.intermediary_error:
        return web.Response(status=400, text="invalid intermediary response")
    if outcome.malformed_response:
        body = {"action": {"id": None, "status": "success"}}
    return web.json_response(body, status=201)


def _scope_list(request: web.Request, items: list[dict], field: str, limit: int) -> web.Response:
    from e2e.harness.fake_providers.hetzner import _page

    name = request.query.get("name")
    selector = request.query.get("label_selector")
    if name is not None:
        items = [row for row in items if row["name"].casefold() == name.casefold()]
    if selector:
        label, _, value = selector.partition("=")
        items = [row for row in items if (row.get("labels") or {}).get(label) == value]
    return web.json_response(_page(field, items, page=int(request.query.get("page", 1)), per_page=limit))


async def _list(request: web.Request, state: HetznerState) -> web.Response:
    with state._lock:
        balancers = state.load_balancers
        if balancers.fail_list:
            raise NetworkProblem("load balancer inventory unavailable", status=403, code="forbidden")
        response = _scope_list(request, list(balancers.by_id.values()), "load_balancers", balancers.page_size)
        hold = balancers._list_hold
        if hold is not None and request.query.get("name") == hold.name:
            balancers._list_hold = None
        else:
            hold = None
    if hold is not None:
        hold.entered.set()
        await asyncio.to_thread(hold.release.wait, 15)
    return response


async def _get(request: web.Request, state: HetznerState) -> web.Response:
    with state._lock:
        if state.load_balancers.unverified_detail_absence:
            return web.Response(status=404, text="upstream route unavailable")
        if state.load_balancers.detail_not_found_status is not None:
            raise NetworkProblem(
                "load balancer detail unavailable", code="not_found",
                status=state.load_balancers.detail_not_found_status,
            )
        return web.json_response({"load_balancer": state.load_balancers.require(int(request.match_info["id"]))})


async def _types(request: web.Request, state: HetznerState) -> web.Response:
    return _scope_list(request, state.load_balancers.types(), "load_balancer_types", 25)


async def _actions(request: web.Request, state: HetznerState) -> web.Response:
    from e2e.harness.fake_providers.hetzner import _page

    with state._lock:
        provider = state.load_balancers
        if provider.action_list_error:
            raise NetworkProblem("load balancer actions unavailable", code="action_unavailable", status=503)
        statuses = request.query.getall("status", [])
        rows = [state.actions[identifier] for identifier in sorted(provider.scoped_actions)]
        rows = [action for action in rows if not statuses or action["status"] in statuses]
        payload = _page("actions", rows, int(request.query.get("page", "1")), provider.page_size)
        if provider.incomplete_action_list:
            del payload["meta"]
        return web.json_response(payload)


async def _certificates(request: web.Request, state: HetznerState) -> web.Response:
    with state._lock:
        return _scope_list(request, list(state.load_balancers.certificates.values()), "certificates", 25)


async def _certificate(request: web.Request, state: HetznerState) -> web.Response:
    with state._lock:
        certificate = state.load_balancers.certificates.get(int(request.match_info["id"]))
        if certificate is None:
            raise NetworkProblem("certificate not found", status=404, code="not_found")
        return web.json_response({"certificate": certificate})


async def _create(request: web.Request, state: HetznerState) -> web.Response:
    from e2e.harness.fake_providers.hetzner import CREATED_AT, LOCATIONS, _by_id_or_name

    body = await request.json()
    with state._lock:
        loads = state.load_balancers
        if loads.next_outcome.reject:
            loads.next_outcome = LoadBalancerOutcome()
            raise NetworkProblem("load balancer creation refused")
        if any(row["name"].casefold() == body["name"].casefold() for row in loads.by_id.values()):
            raise NetworkProblem("load balancer name is already used", code="uniqueness_error", status=409)
        kind = _by_id_or_name(loads.types(), body.get("load_balancer_type"))
        location = _by_id_or_name(LOCATIONS, body.get("location"))
        if kind is None or location is None:
            raise NetworkProblem("load balancer type or location not found")
        row = loads.seed(next(state._ids), body["name"], location, kind, CREATED_AT, labels=body.get("labels"))
        action, outcome = loads.start(state, "create_load_balancer", row["id"], lambda: None)
        result = {"load_balancer": deepcopy(row), "action": deepcopy(action)}
        if outcome.create_reply_fields is not None:
            result["load_balancer"] = {field: row[field] for field in outcome.create_reply_fields}
            if not result["load_balancer"]:
                del result["load_balancer"]
        if outcome.create_readback_overrides is not None:
            row.update(outcome.create_readback_overrides)
    return _response(request, result, outcome)


async def _delete(request: web.Request, state: HetznerState) -> web.Response:
    with state._lock:
        loads = state.load_balancers
        resource = loads.require(int(request.match_info["id"]))
        if resource["protection"]["delete"]:
            raise NetworkProblem("load balancer is protected", code="protected", status=403)
        action, outcome = loads.start(state, "delete_load_balancer", resource["id"],
                                      lambda: loads.delete(state, resource))
        result = {"action": deepcopy(action)}
    return _response(request, result, outcome)


def _merge(row: dict, changes: dict) -> dict:
    result = deepcopy(row)
    for key, value in changes.items():
        if isinstance(value, dict):
            result[key] = _merge(result.get(key) or {}, value)
        else:
            result[key] = value
    return result


def _rebuild_health(resource: dict) -> None:
    for target in resource["targets"]:
        by_port = {check["listen_port"]: check for check in target.get("health_status", [])}
        target["health_status"] = [by_port.get(service["listen_port"], {
            "listen_port": service["listen_port"], "status": "unhealthy",
            "detail": "layer4_no_connection", "http_status_code": None,
        }) for service in resource["services"]]


def _change_listener(state: HetznerState, resource: dict, verb: str, body: dict) -> Callable[[], None]:
    services = resource["services"]
    existing = next((row for row in services if row["listen_port"] == body["listen_port"]), None)
    if verb == "delete_service":
        if existing is None:
            raise NetworkProblem("listener not found")

        def remove() -> None:
            services.remove(existing)
            _rebuild_health(resource)

        return remove
    if (existing is not None) == (verb == "add_service"):
        raise NetworkProblem("listener port is already used or unknown", status=412)
    defaults = {"proxyprotocol": False, "http": None, "health_check": {"protocol": "tcp"}}
    updated = _merge(existing or defaults, body)
    certificates = (updated.get("http") or {}).get("certificates") or []
    if updated["protocol"] == "https" and (
        not certificates or any(identifier not in state.load_balancers.certificates for identifier in certificates)
    ):
        raise NetworkProblem("certificate not found", status=404, code="not_found")

    def save() -> None:
        if existing is not None:
            services.remove(existing)
        services.append(updated)
        _rebuild_health(resource)

    return save


def _change_target(state: HetznerState, resource: dict, verb: str, body: dict) -> Callable[[], None]:
    if body.get("type") != "server":
        raise NetworkProblem("fake expects server target type")
    identifier = body["server"]["id"]
    targets = resource["targets"]
    existing = next((row for row in targets if row.get("server", {}).get("id") == identifier), None)
    if verb == "remove_target":
        if existing is None:
            raise NetworkProblem("server target not found")
        return lambda: targets.remove(existing)
    server = state.servers.get(identifier)
    if server is None or existing is not None:
        raise NetworkProblem("server target is missing or already present")
    if type(body.get("use_private_ip")) is not bool:
        raise NetworkProblem("private target flag is required")
    if body["use_private_ip"] and not any(
        ("server", identifier) in state.networks.members[network["network"]] for network in resource["private_net"]
    ):
        raise NetworkProblem("target does not share a private network", code="resolve_cloud_private_targets_error")

    def add() -> None:
        targets.append(deepcopy(body))
        _rebuild_health(resource)

    return add


def _choose_ip(network: dict, subnet: IPv4Network, members: dict, supplied: str | None) -> str:
    used = {address for row in members.values() for address in (row["ip"], *row["alias_ips"])}
    gateway = str(IPv4Network(network["ip_range"]).network_address + 1)
    if supplied:
        if IPv4Address(supplied) not in subnet or supplied in used | {gateway}:
            raise NetworkProblem("requested private IP is unavailable")
        return supplied
    result = next((str(address) for address in subnet.hosts() if str(address) not in used | {gateway}), None)
    if result is None:
        raise NetworkProblem("subnet is full")
    return result


def _change_network(state: HetznerState, resource: dict, verb: str, body: dict) -> Callable[[], None]:
    identifier = body["network"]
    network = state.networks.require(identifier)
    members = state.networks.members[identifier]
    key = ("load_balancer", resource["id"])
    if verb == "detach_from_network":
        if key not in members:
            raise NetworkProblem("load balancer is not attached")
        return lambda: state.load_balancers.detach(state, resource, identifier)
    if resource["private_net"] or key in members:
        raise NetworkProblem("load balancer is already attached")
    supplied = body.get("ip")
    subnet = next((
        IPv4Network(row["ip_range"]) for row in network["subnets"]
        if row["network_zone"] == resource["location"]["network_zone"]
        and row["type"] in {"cloud", "server"}
        and (not supplied or IPv4Address(supplied) in IPv4Network(row["ip_range"]))
    ), None)
    if subnet is None:
        raise NetworkProblem("no compatible subnet")
    address = _choose_ip(network, subnet, members, supplied)

    def attach() -> None:
        state.networks.add_member(network, SeedNetworkMember(resource["id"], address, str(subnet), "load_balancer"),
                                  None, "ok")
        resource["private_net"].append({"network": identifier, "ip": address})

    return attach


_CHANGES = {
    "add_service": _change_listener, "update_service": _change_listener, "delete_service": _change_listener,
    "add_target": _change_target, "remove_target": _change_target,
    "attach_to_network": _change_network, "detach_from_network": _change_network,
}


async def _change(request: web.Request, state: HetznerState) -> web.Response:
    body = await request.json()
    verb = request.match_info["verb"]
    if verb not in _CHANGES:
        raise NetworkProblem("unknown load balancer action", status=404, code="not_found")
    with state._lock:
        resource = state.load_balancers.require(int(request.match_info["id"]))
        effect = _CHANGES[verb](state, resource, verb, body)
        action, outcome = state.load_balancers.start(state, verb, resource["id"], effect)
        result = {"action": deepcopy(action)}
    return _response(request, result, outcome)


def routes() -> list[tuple[str, str, Any]]:
    return [
        ("GET", "/load_balancers", _list),
        ("GET", "/load_balancers/actions", _actions),
        ("GET", r"/load_balancers/{id:\d+}", _get),
        ("POST", "/load_balancers", _create),
        ("DELETE", r"/load_balancers/{id:\d+}", _delete),
        ("POST", r"/load_balancers/{id:\d+}/actions/{verb}", _change),
        ("GET", "/load_balancer_types", _types),
        ("GET", "/certificates", _certificates),
        ("GET", r"/certificates/{id:\d+}", _certificate),
    ]
