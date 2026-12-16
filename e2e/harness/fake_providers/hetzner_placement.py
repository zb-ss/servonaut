"""Hetzner spread groups and scripted server membership actions for the fake."""
from __future__ import annotations

import asyncio
from threading import Event
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from aiohttp import web

if TYPE_CHECKING:
    from e2e.harness.fake_providers.hetzner import HetznerState

ADD = "add_to_placement_group"
REMOVE = "remove_from_placement_group"
MEMBERSHIP_ACTIONS = {ADD, REMOVE}


class PlacementProblem(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status = status
        self.code = code


@dataclass(frozen=True)
class SeedPlacementGroup:
    group_id: int
    name: str
    server_ids: tuple[int, ...] = ()


@dataclass(frozen=True)
class PlacementOutcome:
    pending: bool = False
    fails: bool = False
    lose_response: bool = False


class GroupedLaunchPause:
    """Hold a single grouped create at the fake provider's response boundary."""

    def __init__(self, *, deliver: bool):
        self.deliver = deliver
        self.arrived = Event()
        self._resume = Event()

    def release(self) -> None:
        self._resume.set()

    async def drop_reply(self, request: web.Request) -> None:
        self.arrived.set()
        await asyncio.to_thread(self._resume.wait, 45)
        if request.transport is not None:
            request.transport.close()


@dataclass(frozen=True)
class _Membership:
    server_id: int
    group_id: int | None
    fails: bool


class PlacementGroups:
    """State owned by one project and guarded by its existing state lock."""

    def __init__(self, created_at: str):
        self.groups: dict[int, dict] = {}
        self.created_at = created_at
        self.page_size: int | None = None
        self.outcomes: dict[str, PlacementOutcome] = {}
        self.pending: dict[int, _Membership] = {}
        self.omit_next_server_membership = False
        self.next_launch_pause: GroupedLaunchPause | None = None

    def get(self, group_id: int) -> dict:
        if type(group_id) is not int or group_id not in self.groups:
            raise PlacementProblem(404, "not_found", "placement group not found")
        return self.groups[group_id]

    def create(self, group_id: int, body: dict) -> dict:
        name = body.get("name")
        if not isinstance(name, str) or not name.strip() or body.get("type") != "spread":
            raise PlacementProblem(422, "invalid_input", "name and spread type required")
        if any(group["name"] == name for group in self.groups.values()):
            raise PlacementProblem(409, "uniqueness_error", "placement group name is already used")
        group = {
            "id": group_id, "name": name, "type": "spread", "labels": body.get("labels", {}),
            "created": self.created_at, "servers": [],
        }
        self.groups[group_id] = group
        return group

    def delete(self, group_id: int) -> None:
        group = self.get(group_id)
        if group["servers"]:
            raise PlacementProblem(409, "resource_in_use", "placement group still has servers")
        del self.groups[group_id]

    def set_server_group(self, server: dict, group_id: int | None) -> None:
        previous = server["placement_group"]
        group = self.get(group_id) if group_id is not None else None
        if previous is not None:
            previous["servers"].remove(server["id"])
        if group is not None:
            group["servers"].append(server["id"])
        server["placement_group"] = group

    def place_created_server(self, server: dict, group_id: int) -> None:
        omit = self.omit_next_server_membership
        self.omit_next_server_membership = False
        if not omit:
            self.set_server_group(server, group_id)

    def target_group(self, verb: str, server: dict, body: dict) -> int | None:
        if verb == ADD:
            group_id = body.get("placement_group")
            self.get(group_id)
            if server["status"] != "off":
                raise PlacementProblem(422, "server_not_stopped", "stop the server first")
            if server["placement_group"] is not None:
                raise PlacementProblem(409, "conflict", "server already belongs to a group")
            return group_id
        if server["placement_group"] is None:
            raise PlacementProblem(409, "conflict", "server has no current placement group")
        return None

    def start(
        self, action: dict, group_id: int | None, server: dict, outcome: PlacementOutcome,
    ) -> None:
        self.pending[action["id"]] = _Membership(server["id"], group_id, outcome.fails)
        action.update(status="running", progress=0, finished=None)
        if not outcome.pending:
            self.finish(action, server)

    def finish(self, action: dict, server: dict) -> None:
        pending = self.pending.pop(action["id"])
        if pending.fails:
            action.update(
                status="error", progress=100, finished=self.created_at,
                error={"code": "action_failed", "message": "placement membership change failed"},
            )
        else:
            self.set_server_group(server, pending.group_id)
            action.update(status="success", progress=100, finished=self.created_at)


def _placement_page(request: web.Request, groups: list[dict], page_size: int | None) -> dict:
    page = int(request.query.get("page", "1"))
    per_page = int(request.query.get("per_page", "25"))
    if page_size is not None:
        per_page = min(per_page, page_size)
    last_page = max(1, (len(groups) + per_page - 1) // per_page)
    return {
        "placement_groups": groups[(page - 1) * per_page:page * per_page],
        "meta": {"pagination": {
            "page": page, "per_page": per_page, "total_entries": len(groups), "last_page": last_page,
            "previous_page": page - 1 if page > 1 else None,
            "next_page": page + 1 if page < last_page else None,
        }},
    }


async def list_groups(request: web.Request, state: HetznerState) -> web.Response:
    names = request.query.getall("name", [])
    with state._lock:
        placement = state.placement_groups
        groups = [group for group in placement.groups.values() if not names or group["name"] in names]
        return web.json_response(_placement_page(request, groups, placement.page_size))


async def get_group(request: web.Request, state: HetznerState) -> web.Response:
    group_id = int(request.match_info["group_id"])
    with state._lock:
        return web.json_response({"placement_group": state.placement_groups.get(group_id)})


async def create_group(request: web.Request, state: HetznerState) -> web.Response:
    body = await request.json()
    with state._lock:
        placement = state.placement_groups
        group = placement.create(next(state._ids), body)
        outcome = placement.outcomes.pop("create", PlacementOutcome())
        return _accepted(request, {"placement_group": group}, outcome)


async def delete_group(request: web.Request, state: HetznerState) -> web.Response:
    with state._lock:
        state.placement_groups.delete(int(request.match_info["group_id"]))
    return web.Response(status=204)


async def change_membership(
    request: web.Request, state: HetznerState, server_id: int, verb: str,
) -> web.Response:
    if verb == REMOVE and request.can_read_body:
        raise PlacementProblem(422, "invalid_input", "remove expects no request body")
    body = await request.json() if verb == ADD else {}
    with state._lock:
        server = state.servers.get(server_id)
        if server is None:
            raise PlacementProblem(404, "not_found", "server not found")
        placement = state.placement_groups
        group_id = placement.target_group(verb, server, body)
        outcome = placement.outcomes.pop(verb, PlacementOutcome())
        # Published attach and detach examples report the server resource only.
        action = state._action(verb, server_id)
        placement.start(action, group_id, server, outcome)
        return _accepted(request, {"action": action}, outcome)


def _accepted(request: web.Request, payload: dict, outcome: PlacementOutcome) -> web.Response:
    if outcome.lose_response and request.transport is not None:
        request.transport.close()
    return web.json_response(payload, status=201)


def placement_routes() -> list[tuple[str, str, Any]]:
    return [
        ("GET", "/placement_groups", list_groups),
        ("POST", "/placement_groups", create_group),
        ("GET", "/placement_groups/{group_id:\\d+}", get_group),
        ("DELETE", "/placement_groups/{group_id:\\d+}", delete_group),
    ]
