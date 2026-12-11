"""Authenticated Hetzner Console DNS fake on the existing Cloud HTTP server."""
from __future__ import annotations

import asyncio
from collections import defaultdict, deque
from collections.abc import Callable
from copy import deepcopy
from typing import TYPE_CHECKING, Any

from aiohttp import web

if TYPE_CHECKING:
    from e2e.harness.fake_providers.hetzner import HetznerState


class DNSState:
    """Zones, record sets, and scripted DNS action outcomes for one token."""

    def __init__(self) -> None:
        self.zones: dict[int, dict] = {}
        self.rrsets: dict[int, dict[tuple[str, str], dict]] = {}
        self.actions: dict[int, dict] = {}
        self.page_size: int | None = None
        self.list_delay = 0.0
        self.next_action_reply: dict | None = None
        self.next_write_error: tuple[int, str | None] | None = None
        self.action_read_error: tuple[int, str | None] | None = None
        self.incomplete_action_list = False
        self.fail_with: int | None = None
        self.generic_missing = False
        self._next: dict[str, deque[str]] = defaultdict(deque)
        self._pending: dict[int, Callable[[], None]] = {}

    def add_zone(self, zone: dict, rrsets: list[dict]) -> None:
        zone_id = zone["id"]
        self.zones[zone_id] = deepcopy(zone)
        self.rrsets[zone_id] = {(rrset["name"], rrset["type"]): deepcopy(rrset) for rrset in rrsets}

    def script_next_action(self, command: str, outcome: str) -> None:
        if outcome not in {"running", "success", "error", "dropped", "running_dropped"}:
            raise ValueError("Use a known fake DNS action outcome.")
        self._next[command].append(outcome)

    def action(self, action_id: int, command: str, zone_id: int, run: Callable[[], None]) -> tuple[dict, bool]:
        outcome = self._next[command].popleft() if self._next[command] else "success"
        status = {"dropped": "success", "running_dropped": "running"}.get(outcome, outcome)
        action = {
            "id": action_id, "command": command, "status": status,
            "resources": [{"type": "zone", "id": zone_id}],
            "progress": 0 if status == "running" else 100, "error": None,
        }
        self.actions[action_id] = action
        if status == "success":
            run()
        elif status == "running":
            self._pending[action_id] = run
        else:
            action["error"] = {"code": "action_failed", "message": "Fake DNS action failed"}
        return deepcopy(action), outcome.endswith("dropped")

    def finish_action(self, action_id: int, status: str = "success") -> None:
        if status not in {"success", "error"}:
            raise ValueError("Use a terminal outcome for the fake action.")
        run = self._pending.pop(action_id)
        if status == "success":
            run()
        self.actions[action_id].update(status=status, progress=100)

    def zone(self, selector: str) -> dict | None:
        if selector.isascii() and selector.isdecimal():
            return self.zones.get(int(selector))
        return next((zone for zone in self.zones.values() if zone["name"] == selector), None)


def make_zone(zone_id: int, name: str, *, mode: str = "primary", ttl: int = 300, protected: bool = False) -> dict:
    assigned = ["ns1.example.net", "ns2.example.net", "ns3.example.net"]
    return {
        "id": zone_id, "name": name, "mode": mode, "ttl": ttl,
        "protection": {"delete": protected}, "status": "ok", "labels": {},
        "record_count": 0, "primary_nameservers": [],
        "authoritative_nameservers": {"assigned": assigned, "delegation_status": "valid"},
    }


def make_rrset(
    zone_id: int, name: str, record_type: str, records: list[dict], *, ttl: int | None = None, protected: bool = False,
) -> dict:
    return {
        "id": f"{name}/{record_type}", "zone": zone_id, "name": name, "type": record_type,
        "ttl": ttl, "protection": {"change": protected}, "records": deepcopy(records), "labels": {},
    }


def _current_zone(data: DNSState, zone: dict) -> dict:
    count = sum(len(rrset["records"]) for rrset in data.rrsets[zone["id"]].values())
    return {**zone, "record_count": count}


def _action_response(
    request: web.Request, state: HetznerState, zone_id: int, command: str, run: Callable[[], None],
    *, extra: dict | None = None, status: int = 201,
) -> web.Response:
    action, dropped = state.dns.action(next(state._action_ids), command, zone_id, run)
    if state.dns.next_write_error is not None:
        status, code = state.dns.next_write_error
        state.dns.next_write_error = None
        return _scripted_error(status, code)
    if state.dns.next_action_reply is not None:
        action = {**action, **state.dns.next_action_reply}
        state.dns.next_action_reply = None
    if dropped and request.transport is not None:
        request.transport.close()
    return web.json_response({**(extra or {}), "action": action}, status=status)


def _scripted_error(status: int, code: str | None) -> web.Response:
    from e2e.harness.fake_providers.hetzner import error_response

    if code is None:
        return web.Response(status=status, text="Test gateway could not confirm the request outcome")
    return error_response(status, code, "Test DNS request error")


def dns_routes() -> list[tuple[str, str, Any]]:
    from e2e.harness.fake_providers.hetzner import _page, error_response

    def listing(request: web.Request, state: HetznerState, key: str, rows: list[dict]) -> web.Response:
        if state.dns.fail_with:
            return error_response(state.dns.fail_with, "dns_unavailable", "DNS inventory is unavailable")
        page = int(request.query.get("page", 1))
        wanted = request.query.get("name")
        if wanted is not None:
            rows = [row for row in rows if row["name"] == wanted]
        return web.json_response(_page(key, rows, page, state.dns.page_size))

    def missing(state: HetznerState) -> web.Response:
        if state.dns.generic_missing:
            return web.Response(status=404, text="Test gateway route was not found")
        return error_response(404, "not_found", "DNS resource not found")

    async def zones(request: web.Request, state: HetznerState) -> web.Response:
        if request.method == "GET":
            if state.dns.list_delay and request.query.get("page", "1") == "1" and "name" not in request.query:
                await asyncio.sleep(state.dns.list_delay)
            with state._lock:
                return listing(request, state, "zones", [_current_zone(state.dns, row) for row in state.dns.zones.values()])
        payload = await request.json()
        with state._lock:
            if payload.get("mode") != "primary" or state.dns.zone(payload["name"]):
                return error_response(422, "invalid_input", "Expected a new primary DNS zone")
            zone = make_zone(next(state._ids), payload["name"], ttl=payload.get("ttl", 300))
            zone_id = zone["id"]
            defaults = [
                make_rrset(zone_id, "@", "NS", [{"value": f"ns{i}.example.net."} for i in range(1, 4)]),
                make_rrset(zone_id, "@", "SOA", [{"value": "ns1.example.net. hostmaster.example.net. 1 7200 1800 1209600 300"}]),
            ]
            return _action_response(
                request, state, zone_id, "create_zone", lambda: state.dns.add_zone(zone, defaults),
                extra={"zone": {**zone, "record_count": 4}},
            )

    async def zone_resource(request: web.Request, state: HetznerState) -> web.Response:
        body = await request.json() if request.method == "POST" else {}
        with state._lock:
            zone = state.dns.zone(request.match_info["zone"])
            if zone is None:
                return missing(state)
            data = state.dns
            zone_id = zone["id"]
            if request.method == "GET":
                return web.json_response({"zone": _current_zone(data, zone)})
            if zone["mode"] != "primary":
                return error_response(422, "incorrect_zone_mode", "The DNS zone is secondary")
            if request.method == "DELETE":
                if zone["protection"]["delete"]:
                    return error_response(423, "protected", "DNS zone is protected")
                def delete() -> None:
                    del data.zones[zone_id]
                    del data.rrsets[zone_id]
                return _action_response(request, state, zone_id, "delete_zone", delete, status=200)
            verb = request.match_info["verb"]
            if verb == "change_ttl":
                return _action_response(request, state, zone_id, "change_ttl", lambda: zone.update(ttl=body["ttl"]))
            if verb == "change_protection":
                return _action_response(
                    request, state, zone_id, "change_protection", lambda: zone["protection"].update(delete=body["delete"]),
                )
            return missing(state)

    async def rrsets(request: web.Request, state: HetznerState) -> web.Response:
        body = await request.json() if request.method == "POST" else {}
        with state._lock:
            zone = state.dns.zone(request.match_info["zone"])
            if zone is None:
                return missing(state)
            zone_id = zone["id"]
            sets = state.dns.rrsets[zone_id]
            if request.method == "GET":
                return listing(request, state, "rrsets", list(sets.values()))
            key = (body["name"], body["type"])
            if zone["mode"] != "primary" or key in sets or not body["records"]:
                return error_response(422, "invalid_input", "Expected a new nonempty primary record set")
            rrset = make_rrset(zone_id, *key, body["records"], ttl=body.get("ttl"))
            return _action_response(
                request, state, zone_id, "create_rrset", lambda: sets.update({key: rrset}),
                extra={"rrset": rrset},
            )

    async def rrset_resource(request: web.Request, state: HetznerState) -> web.Response:
        body = await request.json() if request.method == "POST" else {}
        with state._lock:
            zone = state.dns.zone(request.match_info["zone"])
            if zone is None:
                return missing(state)
            zone_id = zone["id"]
            sets = state.dns.rrsets[zone_id]
            key = (request.match_info["name"], request.match_info["record_type"])
            rrset = sets.get(key)
            if rrset is None:
                return missing(state)
            if request.method == "GET":
                return web.json_response({"rrset": rrset})
            verb = request.match_info.get("verb", "delete")
            if zone["mode"] != "primary" or (rrset["protection"]["change"] and verb != "change_protection"):
                return error_response(423, "protected", "This DNS record set is read-only")
            if verb == "delete":
                return _action_response(request, state, zone_id, "delete_rrset", lambda: sets.pop(key), status=200)
            fields = _rrset_changes(verb, body, rrset)
            if fields is None:
                return error_response(422, "invalid_input", "Unknown DNS record-set operation")
            command = {
                "set_records": "set_rrset_records", "add_records": "add_rrset_records",
                "remove_records": "remove_rrset_records", "change_ttl": "change_rrset_ttl",
                "change_protection": "change_rrset_protection",
            }[verb]
            return _action_response(request, state, zone_id, command, lambda: rrset.update(fields))

    async def action_status(request: web.Request, state: HetznerState) -> web.Response:
        with state._lock:
            if state.dns.action_read_error is not None:
                return _scripted_error(*state.dns.action_read_error)
            action = state.dns.actions.get(int(request.match_info["action_id"]))
            return missing(state) if action is None else web.json_response({"action": action})

    async def actions(request: web.Request, state: HetznerState) -> web.Response:
        with state._lock:
            provider = state.dns
            if provider.action_read_error is not None:
                return _scripted_error(*provider.action_read_error)
            statuses = request.query.getall("status", [])
            rows = [action for action in provider.actions.values() if not statuses or action["status"] in statuses]
            payload = _page("actions", rows, int(request.query.get("page", "1")), provider.page_size)
            if provider.incomplete_action_list:
                del payload["meta"]
            return web.json_response(payload)

    return [
        ("GET", "/zones", zones),
        ("POST", "/zones", zones),
        ("GET", "/zones/actions", actions),
        ("GET", r"/zones/actions/{action_id:\d+}", action_status),
        ("GET", "/zones/{zone}", zone_resource),
        ("DELETE", "/zones/{zone}", zone_resource),
        ("POST", "/zones/{zone}/actions/{verb}", zone_resource),
        ("GET", "/zones/{zone}/rrsets", rrsets),
        ("POST", "/zones/{zone}/rrsets", rrsets),
        ("GET", "/zones/{zone}/rrsets/{name}/{record_type}", rrset_resource),
        ("DELETE", "/zones/{zone}/rrsets/{name}/{record_type}", rrset_resource),
        ("POST", "/zones/{zone}/rrsets/{name}/{record_type}/actions/{verb}", rrset_resource),
    ]


def _rrset_changes(verb: str, body: dict, rrset: dict) -> dict | None:
    if verb == "change_ttl":
        return {"ttl": body["ttl"]}
    if verb == "change_protection":
        return {"protection": {"change": body["change"]}}
    if verb == "set_records":
        return {"records": body["records"]}
    if verb == "add_records":
        return {"records": [*rrset["records"], *body["records"]]}
    if verb == "remove_records":
        removed = {record["value"] for record in body["records"]}
        return {"records": [record for record in rrset["records"] if record["value"] not in removed]}
    return None
