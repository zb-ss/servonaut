"""Synthetic project-scoped Storage Boxes on a separate HTTP endpoint."""

from __future__ import annotations

import itertools
import json
import threading
from collections.abc import Callable
from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from aiohttp import web

from e2e.harness.fake_providers.accounts import ACCOUNT, bearer_token
from e2e.harness.fake_providers.hetzner import CREATED_AT, HetznerProjects, _page, error_response

PREFIX = "/hetzner-storage/v1"
REGIONS = ("fsn1", "hel1")
_ACCESS = ("reachable_externally", "samba_enabled", "ssh_enabled", "webdav_enabled", "zfs_enabled")
_SUB_ACCESS = (*_ACCESS[:-1], "readonly")


def _rate(location: str, hourly: str, monthly: str) -> dict:
    return {
        "location": location, "price_hourly": {"net": hourly, "gross": hourly},
        "price_monthly": {"net": monthly, "gross": monthly},
        "setup_fee": {"net": "0.0000", "gross": "0.0000"},
    }


def _model(identity: int, name: str, size: int, prices: tuple[tuple[str, str], ...]) -> dict:
    return {
        "id": identity, "name": name, "description": name.upper(),
        "size": size, "snapshot_limit": 10, "automatic_snapshot_limit": 10,
        "subaccounts_limit": 10, "deprecation": None,
        "prices": [_rate(region, *rate) for region, rate in zip(REGIONS, prices)],
    }


BOX_TYPES = (
    _model(11, "bx11", 10**12, (("0.0050", "4.0000"), ("0.0060", "5.0000"))),
    _model(21, "bx21", 5 * 10**12, (("0.0120", "12.0000"), ("0.0140", "14.0000"))),
)


@dataclass(frozen=True)
class BoxOutcome:
    running_reads: int | None = 0
    fails: bool = False
    lose_response: bool = False
    incomplete_reply: bool = False
    omit_action: bool = False
    extra_action_resources: tuple[tuple[str, int], ...] = ()
    substitute_error: tuple[int, str | None] | None = None


@dataclass
class _Progress:
    action: dict
    outcome: BoxOutcome
    update: Callable[[], None]
    remaining: int | None


class BoxFault(ValueError):
    def __init__(self, message: str, *, status: int = 422, code: str = "invalid_input") -> None:
        super().__init__(message)
        self.status, self.code = status, code


def _find(rows: dict[int, dict], identity: int) -> dict:
    if identity not in rows:
        raise BoxFault("The resource was not found.", status=404, code="not_found")
    return rows[identity]


class BoxProject:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.boxes: dict[int, dict] = {}
        self.snapshots: dict[int, dict[int, dict]] = {}
        self.subaccounts: dict[int, dict[int, dict]] = {}
        self.types = {row["id"]: deepcopy(row) for row in BOX_TYPES}
        self.actions: dict[int, _Progress] = {}
        self.ids = itertools.count(8500100)
        self.action_ids = itertools.count(8510100)
        self.next_outcome = BoxOutcome()
        self.page_size: int | None = None
        self.fail_with: str | None = None
        self.readonly = False

    def seed_box(
        self, identity: int, name: str, *, type_id: int = 21,
        location: str = "fsn1", used: int = 0, protected: bool = False,
    ) -> None:
        with self.lock:
            self.boxes[identity] = {
                "id": identity, "name": name, "storage_box_type": self.types[type_id],
                "location": {"id": REGIONS.index(location) + 1, "name": location},
                "access_settings": dict.fromkeys(_ACCESS, False), "snapshot_plan": None,
                "protection": {"delete": protected}, "labels": {}, "status": "active",
                "username": f"u{identity}", "server": f"box-{identity}.example.test", "system": "fixture",
                "created": CREATED_AT, "stats": {"size": used, "size_data": used, "size_snapshots": 0},
            }
            self.snapshots[identity] = {}
            self.subaccounts[identity] = {}

    def seed_snapshot(
        self, box_id: int, identity: int, *, created: str, description: str = "", automatic: bool = False,
    ) -> None:
        with self.lock:
            self.snapshots[box_id][identity] = {
                "storage_box": box_id, "id": identity, "name": f"snapshot-{identity}",
                "description": description, "labels": {}, "stats": {"size": 4096, "size_filesystem": 8192},
                "is_automatic": automatic, "created": created,
            }

    def seed_subaccount(self, box_id: int, identity: int, name: str, *, home_directory: str = "/archive") -> None:
        with self.lock:
            self.subaccounts[box_id][identity] = {
                "storage_box": box_id, "id": identity, "name": name, "home_directory": home_directory,
                "access_settings": dict.fromkeys(_SUB_ACCESS, False), "description": "", "labels": {},
                "username": f"u{box_id}-sub{identity}", "server": f"box-{box_id}.example.test", "created": CREATED_AT,
            }

    def box(self, identity: int) -> dict | None:
        with self.lock:
            return deepcopy(self.boxes.get(identity))

    def finish_action(self, action_id: int) -> None:
        with self.lock:
            self._finish(_find(self.actions, action_id))

    def _finish(self, progress: _Progress) -> None:
        action = progress.action
        if action["status"] != "running":
            return
        if progress.outcome.fails:
            action.update(status="error", error={"code": "action_failed", "message": "Fixture action failed"})
        else:
            progress.update()
            action["status"] = "success"
        action.update(progress=100, finished=CREATED_AT)

    def start(
        self, command: str, box_id: int, update: Callable[[], None], child: tuple[str, int] | None = None,
    ) -> tuple[dict, BoxOutcome]:
        outcome, self.next_outcome = self.next_outcome, BoxOutcome()
        identity = next(self.action_ids)
        resources = [{"type": "storage_box", "id": box_id}]
        if child is not None:
            resources.append({"type": f"storage_box_{child[0]}", "id": child[1]})
        resources.extend({"type": kind, "id": identity} for kind, identity in outcome.extra_action_resources)
        action = {
            "id": identity, "command": command, "resources": resources, "status": "running",
            "progress": 0, "started": CREATED_AT, "finished": None, "error": None,
        }
        self.actions[identity] = progress = _Progress(action, outcome, update, outcome.running_reads)
        if progress.remaining == 0:
            self._finish(progress)
        return action, outcome

    def action(self, identity: int) -> dict:
        progress = _find(self.actions, identity)
        if progress.remaining == 0:
            self._finish(progress)
        elif progress.remaining is not None:
            progress.remaining -= 1
        return progress.action

    def assert_available(self, box_id: int) -> None:
        if any(
            entry.action["status"] == "running" and entry.action["resources"][0]["id"] == box_id
            for entry in self.actions.values()
        ):
            raise BoxFault("A Storage Box action is still running.", status=423, code="locked")


class BoxProjects:
    def __init__(self, cloud: HetznerProjects) -> None:
        self.cloud = cloud
        self._lock = threading.Lock()
        self._projects: dict[str, BoxProject] = {}

    def get(self, label: str) -> BoxProject:
        with self._lock:
            if label not in self._projects:
                self._projects[label] = BoxProject()
            return self._projects[label]

    def reset(self) -> None:
        with self._lock:
            self._projects.clear()


def add_routes(app: web.Application, projects: BoxProjects) -> None:
    def register(method: str, path: str, handler: Callable) -> None:
        async def authenticated(request: web.Request) -> web.Response:
            cloud = projects.cloud.for_token(bearer_token(request))
            if cloud is None or cloud.fail_with:
                return error_response(401, "unauthorized", "Unable to authenticate the Box request.")
            request[ACCOUNT] = cloud.label
            state = projects.get(cloud.label)
            if state.fail_with:
                return error_response(403, state.fail_with, "Storage Box inventory unavailable.")
            if (cloud.read_only or state.readonly) and request.method not in ("GET", "HEAD"):
                return error_response(403, "forbidden", "The Storage Box project token is read-only.")
            try:
                content = await request.read()
                body = json.loads(content) if content else {}
                with state.lock:
                    return handler(state, request, body)
            except BoxFault as exc:
                return error_response(exc.status, exc.code, str(exc))
            except (KeyError, TypeError, ValueError):
                return error_response(422, "invalid_input", "Invalid Storage Box request.")

        app.router.add_route(method, PREFIX + path, authenticated)

    path = "/storage_boxes"
    box = path + "/{box_id:[0-9]+}"
    for method, route, handler in (
        ("GET", "/storage_box_types", _types), ("GET", "/storage_box_types/{type_id:[0-9]+}", _type),
        ("GET", path, _boxes), ("POST", path, _create),
        ("GET", box, _box), ("DELETE", box, _delete),
        ("GET", path + "/actions/{action_id:[0-9]+}", _action),
        ("GET", path + "/actions", _box_actions),
        ("GET", box + "/actions", _box_actions),
        ("POST", box + "/actions/{verb}", _box_action),
        ("GET", box + "/{collection:snapshots|subaccounts}", _children),
        ("POST", box + "/{collection:snapshots|subaccounts}", _create_child),
        ("GET", box + "/{collection:snapshots|subaccounts}/{child_id:[0-9]+}", _child),
        ("DELETE", box + "/{collection:snapshots|subaccounts}/{child_id:[0-9]+}", _delete_child),
        ("PUT", box + "/subaccounts/{child_id:[0-9]+}", _edit_subaccount),
        ("POST", box + "/subaccounts/{child_id:[0-9]+}/actions/{verb}", _subaccount_action),
    ):
        register(method, route, handler)


def _page_for(state: BoxProject, request: web.Request, key: str, rows: list[dict]) -> web.Response:
    name = request.query.get("name")
    selector = request.query.get("label_selector")
    if name is not None:
        rows = [row for row in rows if row["name"] == name]
    if selector:
        label, sep, value = selector.partition("=")
        rows = [row for row in rows if sep and row.get("labels", {}).get(label) == value]
    return web.json_response(_page(key, rows, int(request.query.get("page", "1")), state.page_size))


def _types(state: BoxProject, request: web.Request, body: dict) -> web.Response:
    return _page_for(state, request, "storage_box_types", list(state.types.values()))


def _type(state: BoxProject, request: web.Request, body: dict) -> web.Response:
    return web.json_response({"storage_box_type": _find(state.types, int(request.match_info["type_id"]))})


def _boxes(state: BoxProject, request: web.Request, body: dict) -> web.Response:
    return _page_for(state, request, "storage_boxes", list(state.boxes.values()))


def _box(state: BoxProject, request: web.Request, body: dict) -> web.Response:
    return web.json_response({"storage_box": _find(state.boxes, _box_id(request))})


def _box_id(request: web.Request) -> int:
    return int(request.match_info["box_id"])


def _action(state: BoxProject, request: web.Request, body: dict) -> web.Response:
    return web.json_response({"action": state.action(int(request.match_info["action_id"]))})


def _box_actions(state: BoxProject, request: web.Request, body: dict) -> web.Response:
    identity = _box_id(request) if "box_id" in request.match_info else None
    if identity is not None:
        _find(state.boxes, identity)
    status = request.query.get("status")
    rows = [entry.action for entry in state.actions.values()
            if identity in (None, entry.action["resources"][0]["id"]) and (status is None or entry.action["status"] == status)]
    return _page_for(state, request, "actions", rows)


def _password(body: dict) -> None:
    secret = body.pop("password", None)
    if not isinstance(secret, str) or len(secret) < 12:
        raise BoxFault("A valid local password is required.")


def _selected_type(state: BoxProject, value: str) -> dict:
    selected = next((item for item in state.types.values() if item["name"] == value), None)
    if selected is None:
        raise BoxFault("The Storage Box type is unknown.")
    return selected


def _accepted(
    request: web.Request, state: BoxProject, box_id: int, command: str,
    update: Callable[[], None], *, child: tuple[str, int] | None = None, extra: dict | None = None,
) -> web.Response:
    action, outcome = state.start(command, box_id, update, child)
    if outcome.lose_response and request.transport is not None:
        request.transport.close()
    if outcome.incomplete_reply:
        return web.Response(body=b"{", content_type="application/json", status=201)
    if outcome.substitute_error is not None:
        status, code = outcome.substitute_error
        if code is None:
            return web.Response(text="Intermediary error", status=status)
        return error_response(status, code, "Fixture replacement error")
    if outcome.omit_action:
        return web.json_response(extra or {}, status=201)
    return web.json_response({"action": action, **(extra or {})}, status=201)


def _create(state: BoxProject, request: web.Request, body: dict) -> web.Response:
    _password(body)
    model, name = _selected_type(state, body["storage_box_type"]), body["name"]
    if any(box["name"] == name for box in state.boxes.values()):
        raise BoxFault("The Storage Box name already exists.", status=409, code="uniqueness_error")
    identity = next(state.ids)
    state.seed_box(identity, name, type_id=model["id"], location=body["location"])
    box = state.boxes[identity]
    box.update(status="initializing", labels=body.get("labels", {}))
    box["access_settings"].update(body.get("access_settings", {}))
    return _accepted(request, state, identity, "create", lambda: box.update(status="active"), extra={"storage_box": box})


def _delete(state: BoxProject, request: web.Request, body: dict) -> web.Response:
    identity = _box_id(request)
    box = _find(state.boxes, identity)
    state.assert_available(identity)
    if box["protection"]["delete"]:
        raise BoxFault("The Storage Box is protected.", status=423, code="protected")

    def remove() -> None:
        del state.boxes[identity], state.snapshots[identity], state.subaccounts[identity]

    return _accepted(request, state, identity, "delete", remove)


def _box_action(state: BoxProject, request: web.Request, body: dict) -> web.Response:
    identity = _box_id(request)
    box = _find(state.boxes, identity)
    state.assert_available(identity)
    command = request.match_info["verb"]
    child = None
    if command == "change_type":
        model = _selected_type(state, body["storage_box_type"])
        if box["stats"]["size"] > model["size"]:
            raise BoxFault("The new type cannot hold current usage.")
        update = lambda: box.update(storage_box_type=model)
    elif command == "change_protection":
        update = lambda: box["protection"].update(delete=body["delete"])
    elif command == "update_access_settings":
        update = lambda: box["access_settings"].update(body)
    elif command in {"enable_snapshot_plan", "disable_snapshot_plan"}:
        plan = dict.fromkeys(("max_snapshots", "minute", "hour", "day_of_week", "day_of_month"))
        plan.update(body)
        update = lambda: box.update(snapshot_plan=plan if command == "enable_snapshot_plan" else None)
    elif command == "rollback_snapshot":
        rows = state.snapshots[identity]
        target = next((item for item in rows.values() if item["name"] == body["snapshot"]), None)
        if target is None:
            raise BoxFault("The rollback snapshot was not found.", status=404, code="not_found")
        child = ("snapshot", target["id"])

        def update() -> None:
            for row in list(rows.values()):
                if row["created"] > target["created"]:
                    del rows[row["id"]]
    elif command == "reset_password":
        _password(body)
        update = lambda: None
    else:
        raise BoxFault("Unknown Storage Box action.", status=404, code="not_found")
    return _accepted(request, state, identity, command, update, child=child)


def _collection(state: BoxProject, request: web.Request) -> tuple[str, dict[int, dict]]:
    identity = _box_id(request)
    _find(state.boxes, identity)
    name = request.match_info["collection"]
    return name[:-1], getattr(state, name)[identity]


def _children(state: BoxProject, request: web.Request, body: dict) -> web.Response:
    key, rows = _collection(state, request)
    values = list(rows.values())
    if selector := request.query.get("label_selector"):
        label, separator, value = selector.partition("=")
        values = [row for row in values if separator and row.get("labels", {}).get(label) == value]
    return web.json_response({f"{key}s": values})


def _child(state: BoxProject, request: web.Request, body: dict) -> web.Response:
    key, rows = _collection(state, request)
    return web.json_response({key: _find(rows, int(request.match_info["child_id"]))})


def _create_child(state: BoxProject, request: web.Request, body: dict) -> web.Response:
    key, rows = _collection(state, request)
    box_id, child_id = _box_id(request), next(state.ids)
    state.assert_available(box_id)
    if key == "subaccount":
        _password(body)
        home = body["home_directory"]
        name = body.get("name") or f"subaccount-{child_id}"

        def update() -> None:
            state.seed_subaccount(box_id, child_id, name, home_directory=home)
            rows[child_id]["access_settings"].update(body.get("access_settings", {}))
            rows[child_id].update(labels=body.get("labels", {}), description=body.get("description", ""))
    else:
        date = (datetime(2026, 2, 1, tzinfo=timezone.utc) + timedelta(seconds=child_id)).isoformat()

        def update() -> None:
            state.seed_snapshot(box_id, child_id, created=date, description=body.get("description", ""))
            rows[child_id]["labels"] = body.get("labels", {})

    return _accepted(
        request, state, box_id, f"create_{key}", update, child=(key, child_id),
        extra={key: {"id": child_id, "storage_box": box_id}},
    )


def _delete_child(state: BoxProject, request: web.Request, body: dict) -> web.Response:
    key, rows = _collection(state, request)
    box_id, child_id = _box_id(request), int(request.match_info["child_id"])
    state.assert_available(box_id)
    _find(rows, child_id)
    return _accepted(request, state, box_id, f"delete_{key}", lambda: rows.pop(child_id), child=(key, child_id))


def _edit_subaccount(state: BoxProject, request: web.Request, body: dict) -> web.Response:
    box_id, child_id = _box_id(request), int(request.match_info["child_id"])
    state.assert_available(box_id)
    account = _find(state.subaccounts[box_id], child_id)
    account.update({key: body[key] for key in ("name", "description") if key in body})
    return web.json_response({"subaccount": account})


def _subaccount_action(state: BoxProject, request: web.Request, body: dict) -> web.Response:
    box_id, child_id = _box_id(request), int(request.match_info["child_id"])
    state.assert_available(box_id)
    account = _find(state.subaccounts[box_id], child_id)
    command = request.match_info["verb"]
    if command == "change_home_directory":
        update = lambda: account.update(home_directory=body["home_directory"])
    elif command == "update_access_settings":
        update = lambda: account["access_settings"].update(body)
    elif command == "reset_subaccount_password":
        _password(body)
        update = lambda: None
    else:
        raise BoxFault("Unknown Storage Box subaccount action.", status=404, code="not_found")
    return _accepted(request, state, box_id, command, update, child=("subaccount", child_id))
