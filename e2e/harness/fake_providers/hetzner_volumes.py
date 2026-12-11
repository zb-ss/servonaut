"""Project-local state and HTTP shapes for the fake Hetzner Volumes API."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable
from copy import deepcopy
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal

from aiohttp import web

if TYPE_CHECKING:
    from e2e.harness.fake_providers.hetzner import HetznerState


@dataclass(frozen=True)
class SeedVolume:
    volume_id: int
    name: str
    size: int
    location: str
    server_id: int | None = None
    protected: bool = False
    payload: Literal["typed", "legacy", "both"] = "typed"
    filesystem_size: int | None = None
    labels: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class VolumeOutcome:
    running_reads: int | None = 0
    fails: bool = False
    lose_response: bool = False
    extra_action_resources: tuple[tuple[str, int], ...] = ()
    omit_created_volume: bool = False
    omit_created_volume_field: str | None = None


@dataclass
class _Progress:
    volume_id: int
    outcome: VolumeOutcome
    remaining: int | None
    apply: Callable[[], None]


class VolumeProblem(ValueError):
    def __init__(self, message: str, *, code: str = "invalid_input", status: int = 422) -> None:
        super().__init__(message)
        self.code, self.status = code, status


class VolumeState:
    """A project's volumes and guest state. The parent project owns the lock."""

    def __init__(self) -> None:
        self.by_id: dict[int, dict] = {}
        self.filesystem_sizes: dict[int, int | None] = {}
        self.payloads: dict[int, str] = {}
        self.next_outcome = VolumeOutcome()
        self.scoped_actions: set[int] = set()
        self.running: dict[int, _Progress] = {}
        self.absence_reply_overrides: dict[int, tuple[int, str]] = {}

    def require(self, volume_id: int) -> dict:
        try:
            return self.by_id[volume_id]
        except KeyError as exc:
            raise VolumeProblem("volume not found", code="not_found", status=404) from exc

    def wire(self, volume: dict) -> dict:
        result = deepcopy(volume)
        payload = self.payloads[volume["id"]]
        if payload == "legacy":
            del result["assignee"]
        elif payload == "typed":
            del result["server"]
        return result

    def seed(self, state: HetznerState, seeds: Iterable[SeedVolume]) -> None:
        for seed in seeds:
            volume = self.add(seed, labels=dict(seed.labels))
            if seed.server_id is not None:
                self.attach(state, volume, seed.server_id)

    def add(self, seed: SeedVolume, *, labels: dict | None = None) -> dict:
        from e2e.harness.fake_providers.hetzner import CREATED_AT, LOCATIONS, _find

        volume = {
            "id": seed.volume_id, "name": seed.name, "size": seed.size, "created": CREATED_AT,
            "location": _find(LOCATIONS, seed.location), "status": "available",
            "server": None, "assignee": None, "protection": {"delete": seed.protected},
            "linux_device": f"/dev/disk/by-id/scsi-0HC_Volume_{seed.volume_id}",
            "format": "ext4" if seed.filesystem_size is not None else None,
            "labels": labels or {},
        }
        self.by_id[seed.volume_id] = volume
        self.filesystem_sizes[seed.volume_id] = seed.filesystem_size
        self.payloads[seed.volume_id] = seed.payload
        return volume

    @staticmethod
    def attach(state: HetznerState, volume: dict, server_id: int) -> None:
        server = state.servers[server_id]
        server["volumes"].append(volume["id"])
        volume["server"] = server_id
        volume["assignee"] = {"type": "server", "id": server_id}

    @staticmethod
    def detach(state: HetznerState, volume: dict) -> None:
        server = state.servers.get(volume["server"])
        if server and volume["id"] in server["volumes"]:
            server["volumes"].remove(volume["id"])
        volume.update(server=None, assignee=None)

    def require_unlocked(self, volume: dict) -> None:
        if any(item.volume_id == volume["id"] for item in self.running.values()):
            raise VolumeProblem("a volume action is already running", code="locked", status=423)

    def remove(self, project: HetznerState, volume_id: int) -> None:
        volume = self.require(volume_id)
        self.detach(project, volume)
        del self.by_id[volume_id]
        del self.payloads[volume_id]
        del self.filesystem_sizes[volume_id]

    def start(
        self, state: HetznerState, command: str, volume_id: int, update: Callable[[], None],
        *, server_id: int | None = None,
    ) -> tuple[dict, bool]:
        outcome, self.next_outcome = self.next_outcome, VolumeOutcome()
        action = state._action(command, volume_id, "volume")
        self.scoped_actions.add(action["id"])
        if command == "detach_volume":
            # Hetzner's detached action example lists only the server.
            action["resources"] = []
        if server_id is not None:
            action["resources"].append({"type": "server", "id": server_id})
        action["resources"].extend({"type": kind, "id": identity} for kind, identity in outcome.extra_action_resources)
        progress = _Progress(volume_id, outcome, outcome.running_reads, update)
        if outcome.running_reads == 0:
            self.finish(action, progress)
        else:
            action.update(status="running", progress=0, finished=None)
            self.running[action["id"]] = progress
        return action, outcome.lose_response

    def advance(self, action: dict) -> None:
        progress = self.running.get(action["id"])
        if progress is None or progress.remaining is None:
            return
        if progress.remaining > 0:
            progress.remaining -= 1
            return
        self.finish(action, self.running.pop(action["id"]))

    def finish(self, action: dict, progress: _Progress) -> None:
        from e2e.harness.fake_providers.hetzner import CREATED_AT

        if progress.outcome.fails:
            action.update(status="error", progress=100, finished=CREATED_AT)
            action["error"] = {"code": "action_failed", "message": "Volume action failed"}
        else:
            progress.apply()
            action.update(status="success", progress=100, finished=CREATED_AT)


def volume_routes() -> list[tuple[str, str, Any]]:
    from e2e.harness.fake_providers.hetzner import LOCATIONS, _drop_response, _filter_labels, _page, error_response

    def guarded(handler: Callable) -> Callable:
        async def wrapper(request: web.Request, project: HetznerState) -> web.Response:
            try:
                return await handler(request, project)
            except VolumeProblem as exc:
                return error_response(exc.status, exc.code, str(exc))

        return wrapper

    async def list_volumes(request: web.Request, project: HetznerState) -> web.Response:
        if project.volume_fail_with:
            return error_response(403, project.volume_fail_with, "volume inventory is unavailable")
        name = request.query.get("name")
        with project._lock:
            rows = [v for v in project.volumes.values() if name is None or v["name"] == name]
            volumes = [project._volumes.wire(row) for row in _filter_labels(request, rows)]
            return web.json_response(_page(
                "volumes", volumes, int(request.query.get("page", "1")), project.volume_page_size,
            ))

    async def get_volume(request: web.Request, project: HetznerState) -> web.Response:
        if project.volume_fail_with:
            return error_response(403, project.volume_fail_with, "volume inventory is unavailable")
        with project._lock:
            volume_id = int(request.match_info["volume_id"])
            override = project._volumes.absence_reply_overrides.get(volume_id)
            if override is not None and volume_id not in project.volumes:
                status, code = override
                return error_response(status, code, "Fixture response while checking volume absence")
            volume = project._volumes.require(volume_id)
            return web.json_response({"volume": project._volumes.wire(volume)})

    async def create_volume(request: web.Request, project: HetznerState) -> web.Response:
        body = await request.json()
        name, size, location = body.get("name"), body.get("size"), body.get("location")
        if type(size) is not int or not 10 <= size <= 10240:
            raise VolumeProblem("allocation is outside 10–10240 GB")
        if not isinstance(name, str) or not name or location not in {item["name"] for item in LOCATIONS}:
            raise VolumeProblem("supply a name and a known location")
        if any(key in body for key in ("server", "assignee", "format", "automount")):
            raise VolumeProblem("this flow creates a detached, unformatted volume")
        with project._lock:
            if any(item["name"] == name for item in project.volumes.values()):
                raise VolumeProblem("volume name is already used", code="uniqueness_error", status=409)
            volume_id = next(project._ids)
            volume = project._volumes.add(
                SeedVolume(volume_id, name, size, location), labels=body.get("labels"),
            )
            volume["status"] = "creating"
            outcome = project._volumes.next_outcome
            action, drop = project._volumes.start(
                project, "create_volume", volume_id, lambda: volume.update(status="available"),
            )
            response = {"action": action, "next_actions": []}
            if not outcome.omit_created_volume:
                returned_volume = project._volumes.wire(volume)
                if outcome.omit_created_volume_field:
                    del returned_volume[outcome.omit_created_volume_field]
                response["volume"] = returned_volume
        _drop_response(request, drop)
        return web.json_response(response, status=201)

    async def list_volume_actions(request: web.Request, project: HetznerState) -> web.Response:
        identity = int(request.match_info["volume_id"]) if "volume_id" in request.match_info else None
        status = request.query.get("status")
        with project._lock:
            if identity is not None:
                project._volumes.require(identity)
            rows = [project.actions[action_id] for action_id, progress in project._volumes.running.items()
                    if identity in (None, progress.volume_id) and (status is None or status == "running")]
            return web.json_response(_page("actions", rows, int(request.query.get("page", "1")), project.volume_page_size))

    async def rename_volume(request: web.Request, project: HetznerState) -> web.Response:
        body = await request.json()
        name = body.get("name")
        with project._lock:
            volume = project._volumes.require(int(request.match_info["volume_id"]))
            project._volumes.require_unlocked(volume)
            if not isinstance(name, str) or not name:
                raise VolumeProblem("a volume name is required")
            if any(v["name"] == name and v is not volume for v in project.volumes.values()):
                raise VolumeProblem("volume name is already used", code="uniqueness_error", status=409)
            volume["name"] = name
            return web.json_response({"volume": project._volumes.wire(volume)})

    async def delete_volume(request: web.Request, project: HetznerState) -> web.Response:
        volume_id = int(request.match_info["volume_id"])
        with project._lock:
            volume = project._volumes.require(volume_id)
            project._volumes.require_unlocked(volume)
            if volume["protection"]["delete"]:
                raise VolumeProblem("volume is protected", code="protected", status=423)
            if volume["assignee"] is not None:
                raise VolumeProblem("volume is attached", code="resource_in_use")
            project._volumes.remove(project, volume_id)
            outcome, project._volumes.next_outcome = project._volumes.next_outcome, VolumeOutcome()
        _drop_response(request, outcome.lose_response)
        return web.Response(status=204)

    async def volume_action(request: web.Request, project: HetznerState) -> web.Response:
        volume_id = int(request.match_info["volume_id"])
        verb = request.match_info["verb"]
        raw = await request.read()
        body = json.loads(raw) if raw else {}
        with project._lock:
            volume = project._volumes.require(volume_id)
            project._volumes.require_unlocked(volume)
            command, change, server_id = _volume_change(project, volume, verb, body)
            action, drop = project._volumes.start(project, command, volume_id, change, server_id=server_id)
        _drop_response(request, drop)
        return web.json_response({"action": action}, status=201)

    return [
        ("GET", "/volumes", guarded(list_volumes)),
        ("POST", "/volumes", guarded(create_volume)),
        ("GET", r"/volumes/{volume_id:\d+}", guarded(get_volume)),
        ("PUT", r"/volumes/{volume_id:\d+}", guarded(rename_volume)),
        ("DELETE", r"/volumes/{volume_id:\d+}", guarded(delete_volume)),
        ("GET", "/volumes/actions", guarded(list_volume_actions)),
        ("GET", r"/volumes/{volume_id:\d+}/actions", guarded(list_volume_actions)),
        ("POST", r"/volumes/{volume_id:\d+}/actions/{verb:attach|detach|resize|change_protection}", guarded(volume_action)),
    ]


def _volume_change(
    project: HetznerState, volume: dict, verb: str, body: dict,
) -> tuple[str, Callable[[], None], int | None]:
    if verb == "attach":
        assignee = body.get("assignee") or {}
        server = project.servers.get(assignee.get("id"))
        if assignee.get("type") != "server" or "server" in body or "format" in body:
            raise VolumeProblem("attach requires the typed server assignee and no format")
        if body.get("automount") is not False:
            raise VolumeProblem("attach must explicitly disable automount in this flow")
        if server is None:
            raise VolumeProblem("server not found", code="not_found", status=404)
        if volume["assignee"] is not None:
            raise VolumeProblem("volume is already attached", code="resource_in_use")
        if server["location"]["id"] != volume["location"]["id"]:
            raise VolumeProblem("server is in a different location", code="invalid_input")
        server_id = server["id"]
        return "attach_volume", lambda: project._volumes.attach(project, volume, server_id), server_id
    if verb == "detach":
        if volume["server"] is None:
            raise VolumeProblem("volume is already detached")
        return "detach_volume", lambda: project._volumes.detach(project, volume), volume["server"]
    if verb == "resize":
        size = body.get("size")
        if type(size) is not int or not volume["size"] < size <= 10240:
            raise VolumeProblem("volume capacity can only grow up to 10240 GB")
        return "resize_volume", lambda: volume.update(size=size), None
    protected = body.get("delete")
    if type(protected) is not bool:
        raise VolumeProblem("provide a deletion protection flag")
    return "change_protection", lambda: volume.update(protection={"delete": protected}), None
