"""An in-process Compute Engine for unit tests of the Google Cloud backend.

It answers over ``httpx.MockTransport`` and records every request. Sign-in is
replaced by :class:`FakeTokens`.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any, Dict, List, Optional, Set, Tuple

import httpx

from servonaut.config.accounts import AccountRef
from servonaut.config.gcp_accounts import SIGN_IN_MACHINE, GcpAccountSettings
from servonaut.services.gcp.backend import GcpBackend, GcpLimits
from servonaut.services.gcp.locations import LocationStore

SHOP = "example-shop"
LAB = "example-lab"
ZONE_B = "europe-west1-b"
ZONE_C = "europe-west1-c"
WEB_ID = "4700000000000000001"
DB_ID = "4700000000000000002"
LAB_ID = "4700000000000000003"
_URL = "https://compute.googleapis.com/compute/v1"

ALL_POWER = (
    "compute.instances.start", "compute.instances.stop",
    "compute.instances.reset", "compute.instances.resume",
)


def instance(
    ident: str, name: str, zone: str = ZONE_B, status: str = "RUNNING", **extra: Any,
) -> Dict[str, Any]:
    body = {
        "id": ident,
        "name": name,
        "status": status,
        "zone": f"{_URL}/projects/p/zones/{zone}",
        "machineType": f"{_URL}/projects/p/zones/{zone}/machineTypes/e2-small",
        "networkInterfaces": [
            {"name": "nic0", "networkIP": "10.0.0.2", "accessConfigs": [{"natIP": "9.9.9.9"}]}
        ],
    }
    body.update(extra)
    return body


def error_body(message: str, reason: str) -> Dict[str, Any]:
    return {"error": {"message": message, "errors": [{"reason": reason, "message": message}]}}


API_OFF = (403, error_body("Compute Engine API is off", "accessNotConfigured"))
UNAVAILABLE = (503, error_body("Backend error", "backendError"))


class FakeTokens:
    """Stands in for a ``TokenSource``; every ``forget`` gives a new token."""

    def __init__(
        self, error: Optional[Exception] = None, project: Optional[str] = None,
        kind: str = SIGN_IN_MACHINE,
    ) -> None:
        self.error = error
        self.project = project
        self.kind = kind
        self.generation = 1
        self.forgets = 0

    async def token(self) -> str:
        if self.error is not None:
            raise self.error
        return f"token-{self.generation}"

    async def default_project(self) -> Optional[str]:
        return self.project

    def forget(self) -> None:
        self.forgets += 1
        self.generation += 1


class FakeCompute:
    """Projects and their servers, with switches for what can go wrong."""

    def __init__(self) -> None:
        self.projects: Dict[str, List[Dict[str, Any]]] = {}
        # project -> (status, body) or an exception to raise instead of answering
        self.failures: Dict[str, Any] = {}
        self.unreachable: Dict[str, List[str]] = {}
        self.slow: Set[str] = set()
        self.page_size: Optional[int] = None
        self.revoked: Set[str] = set()
        self.granted: Tuple[str, ...] = ALL_POWER
        # What operations report once done, how many looks that takes.
        self.operation_error: Optional[Dict[str, Any]] = None
        self.operation_looks = 1
        self.operation_denied = False
        self.power_failure: Any = None
        self.requests: List[httpx.Request] = []
        self.active = 0
        self.most_active = 0
        self._looks = 0

    @property
    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self._handle)

    def paths(self, method: Optional[str] = None) -> List[str]:
        return [
            request.url.path.removeprefix("/compute/v1/")
            for request in self.requests
            if method is None or request.method == method
        ]

    async def _handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.headers["Authorization"].removeprefix("Bearer ") in self.revoked:
            return httpx.Response(401, json=error_body("Invalid credentials", "authError"))
        parts = request.url.path.removeprefix("/compute/v1/").split("/")
        project = parts[1]
        self.active += 1
        self.most_active = max(self.most_active, self.active)
        try:
            await asyncio.sleep(30 if project in self.slow else 0.001)
        finally:
            self.active -= 1
        failure = self.failures.get(project)
        if isinstance(failure, Exception):
            raise failure
        if failure is not None:
            return httpx.Response(failure[0], json=failure[1])
        if parts[2] == "aggregated":
            return self._list(request, project)
        if parts[4] == "operations":
            return self._operation()
        found = next(
            (i for i in self.projects.get(project, ())
             if i["id"] == parts[5] and i["zone"].endswith(f"/{parts[3]}")),
            None,
        )
        if found is None:
            return httpx.Response(404, json=error_body("not found", "notFound"))
        if len(parts) == 6:
            return httpx.Response(200, json=found)
        if parts[6] == "testIamPermissions":
            asked = json.loads(request.content)["permissions"]
            held = [name for name in asked if name in self.granted]
            return httpx.Response(200, json={"permissions": held} if held else {})
        if self.power_failure is not None:
            return httpx.Response(self.power_failure[0], json=self.power_failure[1])
        return httpx.Response(200, json={"name": "operation-1", "status": "RUNNING"})

    def _list(self, request: httpx.Request, project: str) -> httpx.Response:
        unreachable = self.unreachable.get(project, [])
        servers = [
            server for server in self.projects.get(project, ())
            if server["zone"].rsplit("/", 1)[1] not in unreachable
        ]
        start = int(request.url.params.get("pageToken", "0"))
        size = self.page_size or len(servers) or 1
        items: Dict[str, Any] = {
            "zones/us-central1-a": {"warning": {"code": "NO_RESULTS_ON_PAGE"}},
        }
        for server in servers[start:start + size]:
            scope = "zones/" + server["zone"].rsplit("/", 1)[1]
            items.setdefault(scope, {"instances": []})["instances"].append(server)
        for zone in unreachable:
            items[f"zones/{zone}"] = {"warning": {"code": "UNREACHABLE"}}
        body: Dict[str, Any] = {"items": items}
        if unreachable:
            body["unreachables"] = [f"zones/{zone}" for zone in unreachable]
        if start + size < len(servers):
            body["nextPageToken"] = str(start + size)
        return httpx.Response(200, json=body)

    def _operation(self) -> httpx.Response:
        if self.operation_denied:
            return httpx.Response(403, json=error_body("Required permission", "forbidden"))
        self._looks += 1
        body: Dict[str, Any] = {"name": "operation-1", "status": "RUNNING"}
        if self._looks >= self.operation_looks:
            body["status"] = "DONE"
            if self.operation_error is not None:
                body["error"] = {"errors": [self.operation_error]}
        return httpx.Response(200, json=body)


def seeded() -> FakeCompute:
    """Two projects: web-1 and db-1 in the shop, web-2 in the lab."""
    compute = FakeCompute()
    compute.projects = {
        SHOP: [instance(WEB_ID, "web-1"), instance(DB_ID, "db-1", ZONE_C, "TERMINATED")],
        LAB: [instance(LAB_ID, "web-2")],
    }
    return compute


def settings(
    *projects: str, zones: Tuple[str, ...] = (), username: str = "deploy",
    sign_in: str = SIGN_IN_MACHINE, path: str = "",
) -> GcpAccountSettings:
    return GcpAccountSettings(
        ref=AccountRef("gcp", "gcp", True), project_ids=projects, sign_in=sign_in,
        credentials_path=path, zones=zones, default_username=username,
    )


def limits(**changes: Any) -> GcpLimits:
    values: Dict[str, Any] = {
        "request_timeout_seconds": 5.0, "sign_in_timeout_seconds": 5.0,
        "operation_wait_seconds": 2.0, "listing_timeout_seconds": 5.0,
        "page_size": 500, "max_parallel_projects": 4,
    }
    values.update(changes)
    return GcpLimits(**values)


def backend(
    compute: FakeCompute, *projects: str, tokens: Optional[FakeTokens] = None,
    locations: Optional[LocationStore] = None, zones: Tuple[str, ...] = (), **changes: Any,
) -> GcpBackend:
    return GcpBackend(
        settings(*(projects or (SHOP, LAB)), zones=zones), limits(**changes),
        tokens=tokens or FakeTokens(), transport=compute.transport, locations=locations,
    )
