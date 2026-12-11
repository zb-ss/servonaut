"""Firewall endpoints sharing the Hetzner fake's project and action scope."""

from __future__ import annotations

import asyncio
import re
from copy import deepcopy
from dataclasses import dataclass, field
from ipaddress import ip_network
from threading import Event
from typing import TYPE_CHECKING

from aiohttp import web

if TYPE_CHECKING:
    from e2e.harness.fake_providers.hetzner import HetznerState

_LABEL_KEY = r"[A-Za-z0-9_./-]+"
_TERM = re.compile(rf"^({_LABEL_KEY})\s*(.*?)\s*$")
_MEMBERSHIP = re.compile(r"(in|notin)\s*\(([^()]+)\)")
_EQUALS = re.compile(r"(==|!=|=)\s*([A-Za-z0-9_.-]*)")
_HOLD_TIMEOUT = 10
_ACTION_ERROR = {"code": "firewall_application_failed", "message": "The firewall could not be applied"}


def label_matches(labels: dict[str, str], selector: str) -> bool:
    """Match the equality, set and existence terms used by the provider."""
    terms = [part.strip() for part in re.split(r",(?![^()]*\))", selector)]
    return all([_matches_term(labels, term) for term in terms])


def _matches_term(labels: dict[str, str], term: str) -> bool:
    if term.startswith("!") and re.fullmatch(_LABEL_KEY, term[1:]):
        return term[1:] not in labels
    match = _TERM.fullmatch(term)
    if match is None:
        raise ValueError("invalid label selector")
    key, condition = match.groups()
    if not condition:
        return key in labels
    if match := _EQUALS.fullmatch(condition):
        operator, value = match.groups()
        return (labels.get(key) == value) != (operator == "!=")
    if match := _MEMBERSHIP.fullmatch(condition):
        operator, values = match.groups()
        in_set = labels.get(key) in {value.strip() for value in values.split(",")}
        return in_set != (operator == "notin")
    raise ValueError("invalid label selector")


@dataclass(frozen=True)
class FirewallReplyHold:
    entered: Event = field(default_factory=Event)
    release: Event = field(default_factory=Event)

    async def wait(self) -> None:
        self.entered.set()
        await asyncio.to_thread(self.release.wait, _HOLD_TIMEOUT)


@dataclass(frozen=True)
class FirewallOutcome:
    statuses: tuple[str, ...]
    apply: bool
    effective_server_ids: tuple[int, ...] | None
    rule_readback_members: dict[str, tuple[int, ...]] | None = None
    reported_selector: str | None = None
    extra_action_resource: dict | None = None


class FirewallState:
    """Deterministic rules, effective membership and outcomes in one project."""

    def __init__(self, project: HetznerState) -> None:
        self._project = project
        self._items: dict[int, dict] = {}
        self._effective: dict[tuple[int, str], tuple[int, ...]] = {}
        self._next_action: FirewallOutcome | None = None
        self._list_hold: FirewallReplyHold | None = None
        self._delete_holds: dict[int, FirewallReplyHold] = {}
        self._deleted_readback_errors: dict[int, tuple[int, str]] = {}
        self._lost_delete_replies: dict[int, bool] = {}
        self.list_error: tuple[int, str] | None = None
        self.page_size: int | None = None

    def seed(self, firewall_id: int, name: str, *, rules: list[dict], assignments: list[dict] | None = None) -> None:
        with self._project._lock:
            self._insert(firewall_id, name, rules, assignments or [], {})

    def get(self, firewall_id: int) -> dict | None:
        with self._project._lock:
            item = self._items.get(firewall_id)
            return self._snapshot(item) if item is not None else None

    def replace_rules(self, firewall_id: int, rules: list[dict]) -> None:
        """Simulate a separate operator changing the policy between reads."""
        with self._project._lock:
            self._items[firewall_id]["rules"] = deepcopy(rules)

    def hold_list(self) -> FirewallReplyHold:
        hold = FirewallReplyHold()
        with self._project._lock:
            self._list_hold = hold
        return hold

    async def wait_for_list(self) -> None:
        with self._project._lock:
            hold, self._list_hold = self._list_hold, None
        if hold:
            await hold.wait()

    def script_next_action(
        self, statuses: tuple[str, ...], *, apply: bool = True, effective_server_ids: tuple[int, ...] | None = None,
        rule_readback_members: dict[str, tuple[int, ...]] | None = None, reported_selector: str | None = None,
        extra_action_resource: dict | None = None,
    ) -> None:
        if set(statuses) - {"running", "success", "error"}:
            raise ValueError("invalid scripted firewall action status")
        with self._project._lock:
            self._next_action = FirewallOutcome(
                statuses, apply, effective_server_ids, rule_readback_members, reported_selector, extra_action_resource,
            )

    def script_deleted_readback(self, firewall_id: int, status: int, code: str) -> None:
        """Override the first detail read after deletion, keeping preflight intact."""
        with self._project._lock:
            self._deleted_readback_errors[firewall_id] = status, code

    def script_lost_delete_reply(self, firewall_id: int, *, removed: bool) -> None:
        with self._project._lock:
            self._lost_delete_replies[firewall_id] = removed

    def hold_delete_reply(self, firewall_id: int) -> FirewallReplyHold:
        """Pause after removing the firewall and before returning the acknowledgement."""
        hold = FirewallReplyHold()
        with self._project._lock:
            self._delete_holds[firewall_id] = hold
        return hold

    def remove_for_readback(self, firewall_id: int) -> None:
        """Make an earlier attempted deletion visible on the detail route."""
        with self._project._lock:
            self._items.pop(firewall_id, None)

    def finish_action(self, action_id: int, *, status: str = "success") -> None:
        if status not in {"success", "error"}:
            raise ValueError("a finished action must be terminal")
        with self._project._lock:
            action = self._project.actions[action_id]
            if not any(resource["type"] == "firewall" for resource in action["resources"]):
                raise ValueError("the action does not belong to a firewall")
            _set_action_status(action, status)

    def _insert(self, firewall_id: int, name: str, rules: list[dict], assignments: list[dict], labels: dict) -> dict:
        from e2e.harness.fake_providers.hetzner import CREATED_AT

        item = {
            "id": firewall_id, "name": name, "labels": dict(labels), "rules": deepcopy(rules),
            "applied_to": deepcopy(assignments), "created": CREATED_AT,
        }
        self._items[firewall_id] = item
        return item

    def _snapshot(self, item: dict) -> dict:
        snapshot = deepcopy(item)
        snapshot["rules"] = [
            {"description": None, "source_ips": [], "destination_ips": [], "port": None, **rule}
            for rule in snapshot["rules"]
        ]
        for assignment in snapshot["applied_to"]:
            if assignment["type"] != "label_selector":
                continue
            selector = assignment["label_selector"]["selector"]
            matches = self._effective.get((snapshot["id"], selector))
            if matches is None:
                matches = tuple(
                    server["id"] for server in self._project.servers.values()
                    if label_matches(server["labels"], selector)
                )
            assignment["applied_to_resources"] = [
                {"type": "server", "server": {"id": server_id}} for server_id in matches
            ]
        return snapshot

    def _take_outcome(self, *, unchanged: bool = False) -> FirewallOutcome:
        outcome, self._next_action = self._next_action, None
        return outcome or FirewallOutcome(() if unchanged else ("success",), True, None)

    def _actions(
        self, command: str, firewall_id: int, outcome: FirewallOutcome, targets: tuple[tuple[dict, ...], ...] = (),
    ) -> list[dict]:
        actions = []
        for index, status in enumerate(outcome.statuses):
            followup = command == "set_firewall_rules" and index > 0 and bool(targets)
            action = self._project._action("apply_firewall" if followup else command, firewall_id, "firewall")
            # Rule replacement reports its own action and can fan out to each server.
            if followup:
                action["resources"].extend(targets[min(index - 1, len(targets) - 1)])
            elif targets and command != "set_firewall_rules":
                action["resources"].extend(targets[min(index, len(targets) - 1)])
            if index == 0 and outcome.extra_action_resource is not None:
                action["resources"].append(deepcopy(outcome.extra_action_resource))
            _set_action_status(action, status)
            actions.append(action)
        return actions


def _set_action_status(action: dict, status: str) -> None:
    action.update(
        status=status, progress=0 if status == "running" else 100,
        finished=None if status == "running" else action["started"],
        error=_ACTION_ERROR if status == "error" else None,
    )


def routes():
    """Return firewall-only routes for registration by the shared authenticator."""
    return [
        ("GET", "/firewalls", _list),
        ("POST", "/firewalls", _create),
        ("GET", r"/firewalls/{firewall_id:\d+}", _get),
        ("DELETE", r"/firewalls/{firewall_id:\d+}", _delete),
        ("POST", r"/firewalls/{firewall_id:\d+}/actions/{verb}", _change),
        ("GET", r"/firewalls/{firewall_id:\d+}/actions", _list_actions),
        ("GET", r"/firewalls/actions/{action_id:\d+}", _get_action),
    ]


async def _list(request: web.Request, project: HetznerState) -> web.Response:
    from e2e.harness.fake_providers.hetzner import _page, error_response

    state = project.firewalls
    try:
        page = int(request.query.get("page", "1"))
        per_page = int(request.query.get("per_page", "25"))
        if min(page, per_page) < 1:
            raise ValueError
    except ValueError:
        return error_response(400, "invalid_input", "invalid firewall pagination")
    if page == 1:
        await state.wait_for_list()
    if state.list_error:
        status, code = state.list_error
        return error_response(status, code, "firewall inventory is unavailable")
    with project._lock:
        name = request.query.get("name")
        items = [state._snapshot(item) for item in state._items.values() if name is None or name == item["name"]]
    return web.json_response(_page("firewalls", items, page, min(state.page_size or per_page, per_page)))


async def _get(request: web.Request, project: HetznerState) -> web.Response:
    from e2e.harness.fake_providers.hetzner import error_response

    firewall_id = int(request.match_info["firewall_id"])
    state = project.firewalls
    with project._lock:
        item = state._items.get(firewall_id)
        if item is not None:
            return web.json_response({"firewall": state._snapshot(item)})
        scripted = state._deleted_readback_errors.pop(firewall_id, None)
    if scripted is not None:
        status, code = scripted
        return error_response(status, code, "firewall readback unavailable")
    return error_response(404, "not_found", "firewall not found")


async def _list_actions(request: web.Request, project: HetznerState) -> web.Response:
    from e2e.harness.fake_providers.hetzner import _page, error_response

    firewall_id = int(request.match_info["firewall_id"])
    statuses = request.query.getall("status", [])
    with project._lock:
        if firewall_id not in project.firewalls._items:
            return error_response(404, "not_found", "firewall not found")
        rows = [
            action for action in project.actions.values()
            if {"type": "firewall", "id": firewall_id} in action["resources"]
            and (not statuses or action["status"] in statuses)
        ]
        return web.json_response(_page("actions", rows, int(request.query.get("page", "1")), project.firewalls.page_size))


async def _create(request: web.Request, project: HetznerState) -> web.Response:
    from e2e.harness.fake_providers.hetzner import error_response

    state = project.firewalls
    body = await request.json()
    with project._lock:
        try:
            name = body["name"]
            if not isinstance(name, str) or not name:
                raise ValueError("invalid firewall name")
            rules = _checked_rules(body.get("rules", []))
            assignments = _checked_resources(body.get("apply_to", []), project)
        except (KeyError, TypeError, ValueError):
            return error_response(422, "invalid_input", "invalid firewall payload")
        if any(item["name"] == name for item in state._items.values()):
            return error_response(409, "uniqueness_error", "firewall name is already used")
        firewall_id = next(project._ids)
        outcome = state._take_outcome(unchanged=not assignments)
        # An accepted resource creation still has an ID when later application fails.
        item = state._insert(firewall_id, name, rules, assignments if outcome.apply else [], body.get("labels", {}))
        actions = state._actions("create_firewall", firewall_id, outcome)
        return web.json_response({"firewall": state._snapshot(item), "actions": actions}, status=201)


async def _delete(request: web.Request, project: HetznerState) -> web.Response:
    from e2e.harness.fake_providers.hetzner import error_response

    state = project.firewalls
    firewall_id = int(request.match_info["firewall_id"])
    with project._lock:
        item = state._items.get(firewall_id)
        if item is None:
            return error_response(404, "not_found", "firewall not found")
        if item["applied_to"]:
            return error_response(409, "resource_in_use", "remove firewall assignments first")
        lost = state._lost_delete_replies.pop(firewall_id, None)
        hold = state._delete_holds.pop(firewall_id, None)
        if lost is not False:
            del state._items[firewall_id]
    if hold is not None:
        await hold.wait()
    if lost is not None and request.transport is not None:
        request.transport.close()
    return web.Response(status=204)


def _checked_rules(rules: list[dict]) -> list[dict]:
    if not isinstance(rules, list):
        raise ValueError("expected a list of firewall rules")
    for rule in rules:
        if rule["direction"] not in {"in", "out"}:
            raise ValueError("invalid firewall direction")
        for key in ("source_ips", "destination_ips"):
            for cidr in rule.get(key) or []:
                ip_network(cidr, strict=True)
    return rules


def _checked_resources(resources: list[dict], project: HetznerState) -> list[dict]:
    if not isinstance(resources, list):
        raise ValueError("expected a list of firewall resources")
    for resource in resources:
        if resource["type"] == "server" and resource["server"]["id"] in project.servers:
            continue
        if resource["type"] == "label_selector":
            label_matches({}, resource["label_selector"]["selector"])
            continue
        raise ValueError("invalid firewall resource")
    return resources


async def _change(request: web.Request, project: HetznerState) -> web.Response:
    from e2e.harness.fake_providers.hetzner import error_response

    state = project.firewalls
    firewall_id = int(request.match_info["firewall_id"])
    verb = request.match_info["verb"]
    body = await request.json()
    with project._lock:
        item = state._items.get(firewall_id)
        if item is None:
            return error_response(404, "not_found", "firewall not found")
        try:
            if verb == "set_rules":
                actions = _set_rules(state, item, _checked_rules(body["rules"]))
            elif verb in {"apply_to_resources", "remove_from_resources"}:
                applying = verb == "apply_to_resources"
                field = "apply_to" if applying else "remove_from"
                actions = _assign(state, item, _checked_resources(body[field], project), apply=applying)
            else:
                return error_response(404, "not_found", "firewall action not available")
        except (KeyError, TypeError, ValueError):
            return error_response(422, "invalid_input", "invalid firewall action parameters")
        return web.json_response({"actions": actions}, status=201)


def _set_rules(state: FirewallState, item: dict, rules: list[dict]) -> list[dict]:
    outcome = state._take_outcome(unchanged=item["rules"] == rules)
    if outcome.apply:
        item["rules"] = deepcopy(rules)
        for selector, members in (outcome.rule_readback_members or {}).items():
            state._effective[item["id"], selector] = members
    server_ids = {
        server["server"]["id"]
        for assignment in state._snapshot(item)["applied_to"]
        for server in assignment.get("applied_to_resources", [assignment])
        if server["type"] == "server"
    }
    targets = tuple(({"type": "server", "id": server_id},) for server_id in sorted(server_ids))
    return state._actions("set_firewall_rules", item["id"], outcome, targets)


def _assign(state: FirewallState, item: dict, resources: list[dict], *, apply: bool) -> list[dict]:
    before = item["applied_to"]
    after = [*before, *(resource for resource in resources if resource not in before)] if apply else [
        resource for resource in before if resource not in resources
    ]
    outcome = state._take_outcome(unchanged=before == after)
    targets = []
    if outcome.apply:
        item["applied_to"] = after
    for resource in resources:
        if resource["type"] == "server":
            targets.append(({"type": "server", "id": resource["server"]["id"]},))
            continue
        selector = resource["label_selector"]["selector"]
        server_refs = [
            {"type": "server", "id": server["id"]} for server in state._project.servers.values()
            if label_matches(server["labels"], selector)
        ]
        if apply:
            selected = outcome.reported_selector or selector
            selector_ref = {"type": "label_selector", "label_selector": {"selector": selected}}
            targets.extend((server_ref, selector_ref) for server_ref in server_refs)
            if not server_refs:
                targets.append((selector_ref,))
        else:
            targets.extend((server_ref,) for server_ref in server_refs)
        if outcome.apply:
            key = (item["id"], selector)
            if apply and outcome.effective_server_ids is not None:
                state._effective[key] = outcome.effective_server_ids
            elif not apply:
                state._effective.pop(key, None)
    return state._actions("apply_firewall" if apply else "remove_firewall", item["id"], outcome, tuple(targets))


async def _get_action(request: web.Request, project: HetznerState) -> web.Response:
    from e2e.harness.fake_providers.hetzner import error_response

    with project._lock:
        action = project.actions.get(int(request.match_info["action_id"]))
        if action is None or not any(resource["type"] == "firewall" for resource in action["resources"]):
            return error_response(404, "not_found", "firewall action not found")
        return web.json_response({"action": action})
