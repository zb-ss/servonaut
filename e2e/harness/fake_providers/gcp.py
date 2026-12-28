"""Google Cloud stand-in (the subset Servonaut calls), under ``/gcp``.

Two parts, as at Google: the OAuth token endpoint (``/gcp/token``, for service
account keys and gcloud user logins) and Compute Engine v1
(``/gcp/compute/v1``: the aggregated instance list, instance reads, start,
stop, reset, resume, ``testIamPermissions`` and zone operations). Response and
error bodies follow the public API closely enough for the real sign-in library
and an HTTP client to treat them as Google's. The partial response ``fields``
parameter is applied, so a caller gets only what it asked for. Power actions
change the server at once; their operation still reads ``RUNNING`` once before
``DONE``.

The fake holds accounts and projects. An access token belongs to one account,
and an account reaches only its own projects. Journeys flip switches on the
objects while the application runs (see :class:`GcpAccount`,
:class:`GcpProject` and :class:`GcpInstance`).

JWT signatures are not verified: the fake reads the claims to find the
account. A made-up key file is therefore enough to sign in.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import itertools
import json
import threading
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Optional

from aiohttp import web

from e2e.harness.fake_providers.accounts import ACCOUNT, bearer_token

PROVIDER = "gcp"
PREFIX = "/gcp"
COMPUTE_PREFIX = f"{PREFIX}/compute/v1"
TOKEN_PATH = f"{PREFIX}/token"
PRIMARY_ACCOUNT = "gcp"
SECOND_ACCOUNT = "lab"
CLIENT_ID = "gcp-e2e-client.apps.googleusercontent.com"

JWT_GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer"
TOKEN_LIFETIME_SECONDS = 3599
MAX_RESULTS = 500
# Zones every project reports, with or without servers in them.
ZONES = ("europe-west1-b", "europe-west1-c", "us-central1-a")
# The only "public" addresses the harness uses; a started server gets one.
PUBLIC_ADDRESSES = ("9.9.9.9", "1.1.1.1", "8.8.8.8")

READ_PERMISSIONS = frozenset({"compute.instances.list", "compute.instances.get"})
POWER_PERMISSIONS = frozenset({
    "compute.instances.start",
    "compute.instances.stop",
    "compute.instances.reset",
    "compute.instances.resume",
    "compute.zoneOperations.get",
})

# Ids of the seeded fleet; unique across projects, as Google's are.
SHOP_WEB_1_ID = "4700000000000000001"
SHOP_DB_1_ID = "4700000000000000002"
LAB_WEB_1_ID = "4700000000000000003"
TOOLS_BUILD_1_ID = "4700000000000000004"
SHOP_PROJECT = "example-shop"
LAB_PROJECT = "example-lab"
TOOLS_PROJECT = "example-tools"
SHOP_WEB_1_PRIVATE_IP = "10.0.0.51"

_RESOURCE_BASE = "https://www.googleapis.com/compute/v1"
_TIMESTAMP = "2026-01-05T02:00:00.000-08:00"
_PROJECT_NUMBER = "100000000001"
_HOLD_TIMEOUT_SECONDS = 10
_STOPPED = frozenset({"TERMINATED", "STOPPED"})


def identity_for(label: str) -> str:
    """The service account e-mail that signs in as account *label*."""
    return "@".join((f"{label}-reader", f"{SHOP_PROJECT}.iam.gserviceaccount.com"))


def refresh_token_for(label: str) -> str:
    return f"gcp-e2e-refresh-{label}"


def client_secret_for(label: str) -> str:
    return f"gcp-e2e-client-secret-{label}"


# ---------------------------------------------------------------------------
# State
# ---------------------------------------------------------------------------


@dataclass
class GcpAccount:
    """One sign-in.

    ``invalid_grant`` is an expired or revoked login: no new token is given
    and the ones already issued stop working. ``read_only`` leaves only the
    permissions to list and read servers.
    """

    label: str
    invalid_grant: bool = False
    read_only: bool = False

    def permissions(self) -> frozenset[str]:
        return READ_PERMISSIONS if self.read_only else READ_PERMISSIONS | POWER_PERMISSIONS


@dataclass
class GcpInstance:
    """A server, in Google's vocabulary (``status`` as the API reports it)."""

    instance_id: str
    name: str
    zone: str
    status: str = "RUNNING"
    machine_type: str = "e2-small"
    private_ip: str = "10.0.0.2"
    public_ip: Optional[str] = None
    labels: dict[str, str] = field(default_factory=dict)
    metadata: dict[str, str] = field(default_factory=dict)
    # Stop is refused unless the caller says what to do with the local SSD.
    has_local_ssd: bool = False
    # Start and resume are accepted and then fail in their operation.
    start_fails_no_capacity: bool = False
    # The address the last stop or suspend released.
    released_ip: Optional[str] = None


@dataclass
class GcpProject:
    """One project of an account, with switches that make its calls fail.

    ``api_disabled``, ``forbidden``, ``not_found``, ``rate_limited`` and
    ``fail`` (503) answer with Google's error body. ``close_connection`` drops
    the connection without an answer. ``hold`` delays every answer until the
    event is set. ``unreachable_zones`` are reported as not read.
    ``page_size`` caps the servers on one page of the list.
    """

    project_id: str
    account: str
    instances: dict[str, GcpInstance] = field(default_factory=dict)
    api_disabled: bool = False
    forbidden: bool = False
    not_found: bool = False
    rate_limited: bool = False
    fail: bool = False
    close_connection: bool = False
    hold: Optional[threading.Event] = None
    unreachable_zones: set[str] = field(default_factory=set)
    page_size: Optional[int] = None

    def add(self, instance: GcpInstance) -> GcpInstance:
        self.instances[instance.instance_id] = instance
        return instance

    def instance_named(self, name: str) -> Optional[GcpInstance]:
        return next((i for i in self.instances.values() if i.name == name), None)

    def find(self, zone: str, ref: str) -> Optional[GcpInstance]:
        """The server *ref* (numeric id or name) of *zone*."""
        return next(
            (
                i for i in self.instances.values()
                if i.zone == zone and ref in (i.instance_id, i.name)
            ),
            None,
        )


@dataclass
class _Operation:
    name: str
    project: str
    zone: str
    action: str
    target_id: str
    target_name: str
    error: Optional[tuple[str, str]] = None
    reads: int = 0


class GcpCloud:
    """Every account and project of the fake; the primary account always exists."""

    def __init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        self.accounts: dict[str, GcpAccount] = {}
        self.projects: dict[str, GcpProject] = {}
        self.operations: dict[str, _Operation] = {}
        self.tokens: dict[str, str] = {}
        self._token_ids = itertools.count(1)
        self._operation_ids = itertools.count(1)
        self.primary = self.add_account(PRIMARY_ACCOUNT)

    def add_account(self, label: str) -> GcpAccount:
        if label in self.accounts:
            raise ValueError(f"the account {label!r} already exists")
        account = self.accounts[label] = GcpAccount(label)
        return account

    def add_project(self, project_id: str, account: str = PRIMARY_ACCOUNT) -> GcpProject:
        if project_id in self.projects:
            raise ValueError(f"the project {project_id!r} already exists")
        owner = self.accounts[account]
        project = self.projects[project_id] = GcpProject(project_id, owner.label)
        return project

    def issue_token(self, account: GcpAccount) -> str:
        token = f"gcp-e2e-access-{account.label}-{next(self._token_ids)}"
        self.tokens[token] = account.label
        return token

    def account_for_token(self, token: Optional[str]) -> Optional[GcpAccount]:
        label = self.tokens.get(token or "")
        return self.accounts.get(label) if label is not None else None

    def start_operation(
        self, project: GcpProject, instance: GcpInstance, action: str,
        error: Optional[tuple[str, str]] = None,
    ) -> _Operation:
        name = f"operation-{next(self._operation_ids):06d}"
        operation = _Operation(
            name, project.project_id, instance.zone, action,
            instance.instance_id, instance.name, error,
        )
        self.operations[name] = operation
        return operation


def seed_fleet(cloud: GcpCloud) -> None:
    """Two accounts, three projects, four servers.

    The first account has ``example-shop`` (a running ``web-1`` and a stopped
    ``db-1``) and ``example-lab`` (another ``web-1``, in another zone). The
    second has ``example-tools`` with a suspended ``build-1``. Journeys reach
    the first ``web-1`` over SSH by routing :data:`SHOP_WEB_1_PRIVATE_IP`
    through the sandbox bastion.
    """
    cloud.add_account(SECOND_ACCOUNT)
    shop = cloud.add_project(SHOP_PROJECT)
    shop.add(GcpInstance(
        SHOP_WEB_1_ID, "web-1", "europe-west1-b", private_ip=SHOP_WEB_1_PRIVATE_IP,
        public_ip="9.9.9.9", labels={"env": "test"},
    ))
    shop.add(GcpInstance(
        SHOP_DB_1_ID, "db-1", "europe-west1-c", status="TERMINATED", private_ip="10.0.0.52",
        machine_type="e2-medium",
    ))
    cloud.add_project(LAB_PROJECT).add(GcpInstance(
        LAB_WEB_1_ID, "web-1", "us-central1-a", private_ip="10.0.0.61", public_ip="1.1.1.1",
    ))
    cloud.add_project(TOOLS_PROJECT, SECOND_ACCOUNT).add(GcpInstance(
        TOOLS_BUILD_1_ID, "build-1", "europe-west1-b", status="SUSPENDED",
        private_ip="10.0.0.71",
    ))


# ---------------------------------------------------------------------------
# Error bodies
# ---------------------------------------------------------------------------


class GcpProblem(Exception):
    """A refusal, in the shape Compute Engine answers with."""

    def __init__(
        self, code: int, message: str, reason: str, *, domain: str = "global",
        status: Optional[str] = None, info: Optional[tuple[str, dict[str, str]]] = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.reason = reason
        self.domain = domain
        self.status = status
        self.info = info

    def response(self) -> web.Response:
        message = str(self)
        error: dict[str, Any] = {
            "code": self.code,
            "message": message,
            "errors": [{"message": message, "domain": self.domain, "reason": self.reason}],
        }
        if self.status:
            error["status"] = self.status
        if self.info:
            reason, metadata = self.info
            error["details"] = [{
                "@type": "type.googleapis.com/google.rpc.ErrorInfo",
                "reason": reason,
                "domain": "googleapis.com",
                "metadata": metadata,
            }]
        return web.json_response({"error": error}, status=self.code)


def not_found(resource: str) -> GcpProblem:
    return GcpProblem(404, f"The resource '{resource}' was not found", "notFound")


def _unauthenticated(token: Optional[str]) -> GcpProblem:
    info = None
    if token is None:
        info = ("CREDENTIALS_MISSING", {"service": "compute.googleapis.com"})
    return GcpProblem(
        401,
        "Request had invalid authentication credentials. Expected OAuth 2 access token, "
        "login cookie or other valid authentication credential.",
        "required" if token is None else "authError",
        status="UNAUTHENTICATED", info=info,
    )


def _permission_denied(permission: str, resource: str) -> GcpProblem:
    return GcpProblem(403, f"Required '{permission}' permission for '{resource}'", "forbidden")


def _api_disabled() -> GcpProblem:
    consumer = f"projects/{_PROJECT_NUMBER}"
    return GcpProblem(
        403,
        f"Compute Engine API has not been used in project {_PROJECT_NUMBER} before or it is "
        "disabled. Enable it by visiting https://console.developers.google.com/apis/api/"
        f"compute.googleapis.com/overview?project={_PROJECT_NUMBER} then retry. If you enabled "
        "this API recently, wait a few minutes for the action to propagate to our systems and "
        "retry.",
        "accessNotConfigured", domain="usageLimits", status="PERMISSION_DENIED",
        info=("SERVICE_DISABLED", {"service": "compute.googleapis.com", "consumer": consumer}),
    )


def _rate_limited() -> GcpProblem:
    return GcpProblem(
        403,
        "Quota exceeded for quota metric 'Read requests' and limit 'Read requests per minute' "
        f"of service 'compute.googleapis.com' for consumer 'project_number:{_PROJECT_NUMBER}'.",
        "rateLimitExceeded", domain="usageLimits", status="PERMISSION_DENIED",
        info=("RATE_LIMIT_EXCEEDED", {"service": "compute.googleapis.com"}),
    )


def _backend_error() -> GcpProblem:
    return GcpProblem(
        503, "The service is currently unavailable.", "backendError", status="UNAVAILABLE",
    )


def _not_ready(resource: str) -> GcpProblem:
    return GcpProblem(400, f"The resource '{resource}' is not ready", "resourceNotReady")


# ---------------------------------------------------------------------------
# Wire shapes
# ---------------------------------------------------------------------------


def _zone_url(project: str, zone: str) -> str:
    return f"{_RESOURCE_BASE}/projects/{project}/zones/{zone}"


def _instance_path(project: str, zone: str, name: str) -> str:
    return f"projects/{project}/zones/{zone}/instances/{name}"


def _instance_json(project: GcpProject, instance: GcpInstance) -> dict[str, Any]:
    zone = _zone_url(project.project_id, instance.zone)
    access: dict[str, Any] = {
        "kind": "compute#accessConfig", "type": "ONE_TO_ONE_NAT", "name": "External NAT",
        "networkTier": "PREMIUM",
    }
    if instance.public_ip:
        access["natIP"] = instance.public_ip
    body: dict[str, Any] = {
        "kind": "compute#instance",
        "id": instance.instance_id,
        "creationTimestamp": _TIMESTAMP,
        "name": instance.name,
        "status": instance.status,
        "zone": zone,
        "machineType": f"{zone}/machineTypes/{instance.machine_type}",
        "selfLink": f"{zone}/instances/{instance.name}",
        "networkInterfaces": [{
            "kind": "compute#networkInterface",
            "name": "nic0",
            "network": f"{_RESOURCE_BASE}/projects/{project.project_id}/global/networks/default",
            "networkIP": instance.private_ip,
            "accessConfigs": [access],
        }],
        "metadata": {"kind": "compute#metadata", "fingerprint": "ZTJlLWZha2U="},
    }
    if instance.labels:
        body["labels"] = dict(instance.labels)
    if instance.metadata:
        body["metadata"]["items"] = [
            {"key": key, "value": value} for key, value in instance.metadata.items()
        ]
    return body


def _operation_json(operation: _Operation, *, done: bool) -> dict[str, Any]:
    zone = _zone_url(operation.project, operation.zone)
    body: dict[str, Any] = {
        "kind": "compute#operation",
        "id": str(5700000000000000000 + int(operation.name.rsplit("-", 1)[1])),
        "name": operation.name,
        "zone": zone,
        "operationType": operation.action,
        "targetId": operation.target_id,
        "targetLink": f"{zone}/instances/{operation.target_name}",
        "status": "DONE" if done else "RUNNING",
        "progress": 100 if done else 0,
        "insertTime": _TIMESTAMP,
        "startTime": _TIMESTAMP,
        "selfLink": f"{zone}/operations/{operation.name}",
    }
    if done:
        body["endTime"] = _TIMESTAMP
        if operation.error:
            code, message = operation.error
            body["error"] = {"errors": [{"code": code, "message": message}]}
            body["httpErrorStatusCode"] = 503
            body["httpErrorMessage"] = "SERVICE UNAVAILABLE"
    return body


def _parse_fields(mask: str) -> dict:
    """A ``fields`` mask as a tree; an empty subtree selects everything below."""
    root: dict = {}
    stack = [root]
    node = root
    name = ""
    for char in mask + ",":
        if char not in ",()/":
            name += char
            continue
        if name.strip():
            node = node.setdefault(name.strip(), {})
        name = ""
        if char == "(":
            stack.append(node)
        elif char == ")":
            if len(stack) == 1:
                raise GcpProblem(400, f"Invalid field selection {mask}", "invalidParameter")
            stack.pop()
        if char != "/":
            node = stack[-1]
    if len(stack) != 1:
        raise GcpProblem(400, f"Invalid field selection {mask}", "invalidParameter")
    return root


def _select(value: Any, tree: dict) -> Any:
    if not tree:
        return value
    if isinstance(value, list):
        return [_select(item, tree) for item in value]
    if not isinstance(value, dict):
        return value
    return {
        key: _select(item, tree.get(key, tree.get("*", {})))
        for key, item in value.items()
        if key in tree or "*" in tree
    }


def _reply(request: web.Request, body: dict[str, Any]) -> web.Response:
    mask = request.query.get("fields")
    return web.json_response(_select(body, _parse_fields(mask)) if mask else body)


# ---------------------------------------------------------------------------
# Aggregated list
# ---------------------------------------------------------------------------


def _page_bounds(request: web.Request, project: GcpProject) -> tuple[int, int]:
    raw = request.query.get("maxResults", str(MAX_RESULTS))
    if not raw.isdigit() or int(raw) > MAX_RESULTS:
        raise GcpProblem(400, f"Invalid value for field 'maxResults': '{raw}'.", "invalid")
    size = int(raw) or MAX_RESULTS
    if project.page_size:
        size = min(size, project.page_size)
    token = request.query.get("pageToken")
    if not token:
        return 0, size
    try:
        offset = int(base64.urlsafe_b64decode(token.encode("ascii")).decode("ascii"))
    except (ValueError, binascii.Error):
        raise GcpProblem(400, f"Invalid value for field 'pageToken': '{token}'.", "invalid")
    return offset, size


def _scope_warning(code: str, zone: str, message: str) -> dict[str, Any]:
    return {"warning": {
        "code": code,
        "message": message,
        "data": [{"key": "scope", "value": f"zones/{zone}"}],
    }}


def _aggregated(request: web.Request, project: GcpProject) -> dict[str, Any]:
    unreachable = sorted(project.unreachable_zones)
    if unreachable and request.query.get("returnPartialSuccess") != "true":
        raise _backend_error()
    readable = sorted(
        (i for i in project.instances.values() if i.zone not in unreachable),
        key=lambda i: (i.zone, i.name),
    )
    offset, size = _page_bounds(request, project)
    page = readable[offset:offset + size]
    items: dict[str, Any] = {}
    for zone in sorted({*ZONES, *(i.zone for i in project.instances.values())}):
        found = [_instance_json(project, i) for i in page if i.zone == zone]
        if zone in unreachable:
            items[f"zones/{zone}"] = _scope_warning(
                "UNREACHABLE", zone, f"Scope 'zones/{zone}' is unreachable.",
            )
        elif found:
            items[f"zones/{zone}"] = {"instances": found}
        else:
            items[f"zones/{zone}"] = _scope_warning(
                "NO_RESULTS_ON_PAGE", zone,
                f"There are no results for scope 'zones/{zone}' on this page.",
            )
    body: dict[str, Any] = {
        "kind": "compute#instanceAggregatedList",
        "id": f"projects/{project.project_id}/aggregated/instances",
        "items": items,
        "selfLink": f"{_RESOURCE_BASE}/projects/{project.project_id}/aggregated/instances",
    }
    if unreachable:
        body["unreachables"] = [f"zones/{zone}" for zone in unreachable]
    if offset + size < len(readable):
        next_offset = str(offset + size).encode("ascii")
        body["nextPageToken"] = base64.urlsafe_b64encode(next_offset).decode("ascii")
    return body


# ---------------------------------------------------------------------------
# Power actions
# ---------------------------------------------------------------------------


def _release_address(instance: GcpInstance) -> None:
    """Stop and suspend give the ephemeral external address back."""
    instance.released_ip = instance.public_ip or instance.released_ip
    instance.public_ip = None


def _assign_address(instance: GcpInstance) -> None:
    if instance.released_ip is None:
        return
    instance.public_ip = next(a for a in PUBLIC_ADDRESSES if a != instance.released_ip)


def _no_capacity(project: GcpProject, zone: str) -> tuple[str, str]:
    return (
        "ZONE_RESOURCE_POOL_EXHAUSTED",
        f"The zone 'projects/{project.project_id}/zones/{zone}' does not have enough "
        "resources available to fulfill the request.  Try a different zone, or try again "
        "later.",
    )


def _apply_action(
    request: web.Request, project: GcpProject, instance: GcpInstance, action: str,
) -> Optional[tuple[str, str]]:
    """Change *instance* for *action*; the error its operation will report, if any."""
    path = _instance_path(project.project_id, instance.zone, instance.name)
    if action == "stop":
        if instance.has_local_ssd and "discardLocalSsd" not in request.query:
            raise GcpProblem(
                400,
                "VM has a Local SSD attached but an undefined value for `discard-local-ssd`. "
                "If using gcloud, please add `--discard-local-ssd=false` or "
                "`--discard-local-ssd=true` to your command.",
                "badRequest",
            )
        instance.status = "TERMINATED"
        _release_address(instance)
        return None
    if action == "reset":
        if instance.status != "RUNNING":
            raise _not_ready(path)
        return None
    # start resumes nothing, and resume starts nothing.
    refused = instance.status == "SUSPENDED" if action == "start" else instance.status != "SUSPENDED"
    if refused:
        raise _not_ready(path)
    if instance.start_fails_no_capacity:
        return _no_capacity(project, instance.zone)
    if instance.status in _STOPPED or instance.status == "SUSPENDED":
        instance.status = "RUNNING"
        _assign_address(instance)
    return None


# ---------------------------------------------------------------------------
# Token endpoint
# ---------------------------------------------------------------------------


def _jwt_claims(assertion: str) -> dict[str, Any]:
    try:
        payload = assertion.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except (IndexError, ValueError, binascii.Error):
        return {}
    return claims if isinstance(claims, dict) else {}


def _account_of_grant(cloud: GcpCloud, form: Any) -> Optional[GcpAccount]:
    """The account a token request proves it is; None when it proves nothing."""
    if form.get("grant_type") == JWT_GRANT:
        claims = _jwt_claims(str(form.get("assertion", "")))
        if not claims.get("scope") or claims.get("exp", 0) <= claims.get("iat", 0):
            return None
        return next(
            (a for a in cloud.accounts.values() if identity_for(a.label) == claims.get("iss")),
            None,
        )
    return next(
        (
            a for a in cloud.accounts.values()
            if form.get("refresh_token") == refresh_token_for(a.label)
            and form.get("client_secret") == client_secret_for(a.label)
            and form.get("client_id") == CLIENT_ID
        ),
        None,
    )


def _token_error(error: str, description: str) -> web.Response:
    return web.json_response({"error": error, "error_description": description}, status=400)


async def _token(request: web.Request, cloud: GcpCloud) -> web.Response:
    form = await request.post()
    if form.get("grant_type") not in (JWT_GRANT, "refresh_token"):
        return _token_error("unsupported_grant_type", "Invalid grant_type")
    account = _account_of_grant(cloud, form)
    if account is None:
        return _token_error("invalid_grant", "Invalid grant: account not found")
    request[ACCOUNT] = account.label
    if account.invalid_grant:
        return _token_error("invalid_grant", "Token has been expired or revoked.")
    return web.json_response({
        "access_token": cloud.issue_token(account),
        "expires_in": TOKEN_LIFETIME_SECONDS,
        "token_type": "Bearer",
    })


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

_Handler = Callable[[web.Request, GcpAccount, GcpProject], Awaitable[web.Response]]


def _authenticate(request: web.Request, cloud: GcpCloud) -> GcpAccount:
    token = bearer_token(request)
    account = cloud.account_for_token(token)
    if account is None:
        raise _unauthenticated(token)
    request[ACCOUNT] = account.label
    if account.invalid_grant:
        raise _unauthenticated(token)
    return account


async def _project_of(
    request: web.Request, cloud: GcpCloud, account: GcpAccount,
) -> GcpProject:
    """The requested project, after the failures its switches ask for."""
    project_id = request.match_info["project"]
    project = cloud.projects.get(project_id)
    if project is None:
        raise not_found(f"projects/{project_id}")
    if project.hold is not None:
        await asyncio.to_thread(project.hold.wait, _HOLD_TIMEOUT_SECONDS)
    if project.fail:
        raise _backend_error()
    if project.rate_limited:
        raise _rate_limited()
    if project.not_found:
        raise not_found(f"projects/{project_id}")
    if project.api_disabled:
        raise _api_disabled()
    if project.forbidden or project.account != account.label:
        raise _permission_denied("compute.instances.list", f"projects/{project_id}")
    return project


def _require(account: GcpAccount, permission: str, resource: str) -> None:
    if permission not in account.permissions():
        raise _permission_denied(permission, resource)


def _instance_of(request: web.Request, project: GcpProject) -> GcpInstance:
    zone = request.match_info["zone"]
    ref = request.match_info["instance"]
    if zone in project.unreachable_zones:
        raise _backend_error()
    instance = project.find(zone, ref)
    if instance is None:
        raise not_found(_instance_path(project.project_id, zone, ref))
    return instance


def add_routes(app: web.Application, cloud: GcpCloud) -> None:
    """Register the token endpoint and the Compute Engine routes on *app*."""

    def project_route(handler: _Handler) -> Callable[[web.Request], Awaitable[web.StreamResponse]]:
        async def wrapper(request: web.Request) -> web.StreamResponse:
            try:
                account = _authenticate(request, cloud)
                asked = cloud.projects.get(request.match_info["project"])
                if asked is not None and asked.close_connection and request.transport is not None:
                    request.transport.close()
                    return web.Response(status=503)  # never delivered
                project = await _project_of(request, cloud, account)
                return await handler(request, account, project)
            except GcpProblem as problem:
                return problem.response()

        return wrapper

    async def token(request: web.Request) -> web.Response:
        return await _token(request, cloud)

    async def aggregated(
        request: web.Request, account: GcpAccount, project: GcpProject
    ) -> web.Response:
        _require(account, "compute.instances.list", f"projects/{project.project_id}")
        return _reply(request, _aggregated(request, project))

    async def get_instance(
        request: web.Request, account: GcpAccount, project: GcpProject
    ) -> web.Response:
        instance = _instance_of(request, project)
        path = _instance_path(project.project_id, instance.zone, instance.name)
        _require(account, "compute.instances.get", path)
        return _reply(request, _instance_json(project, instance))

    async def power(
        request: web.Request, account: GcpAccount, project: GcpProject
    ) -> web.Response:
        action = request.match_info["action"]
        instance = _instance_of(request, project)
        path = _instance_path(project.project_id, instance.zone, instance.name)
        _require(account, f"compute.instances.{action}", path)
        error = _apply_action(request, project, instance, action)
        operation = cloud.start_operation(project, instance, action, error)
        return _reply(request, _operation_json(operation, done=False))

    async def test_permissions(
        request: web.Request, account: GcpAccount, project: GcpProject
    ) -> web.Response:
        _instance_of(request, project)
        try:
            body = await request.json()
            asked = [str(p) for p in body["permissions"]]
        except (ValueError, KeyError, TypeError):
            raise GcpProblem(400, "Invalid value for field 'permissions'.", "invalid")
        granted = [p for p in asked if p in account.permissions()]
        return _reply(request, {"permissions": granted} if granted else {})

    async def read_operation(
        request: web.Request, account: GcpAccount, project: GcpProject
    ) -> web.Response:
        zone = request.match_info["zone"]
        name = request.match_info["operation"]
        path = f"projects/{project.project_id}/zones/{zone}/operations/{name}"
        _require(account, "compute.zoneOperations.get", path)
        operation = cloud.operations.get(name)
        if operation is None or (operation.project, operation.zone) != (project.project_id, zone):
            raise not_found(path)
        operation.reads += 1
        return _reply(request, _operation_json(operation, done=operation.reads > 1))

    base = f"{COMPUTE_PREFIX}/projects/{{project}}"
    instance = f"{base}/zones/{{zone}}/instances/{{instance}}"
    operation = f"{base}/zones/{{zone}}/operations/{{operation}}"
    app.router.add_post(TOKEN_PATH, token)
    app.router.add_get(f"{base}/aggregated/instances", project_route(aggregated))
    app.router.add_get(instance, project_route(get_instance))
    app.router.add_post(f"{instance}/{{action:start|stop|reset|resume}}", project_route(power))
    app.router.add_post(f"{instance}/testIamPermissions", project_route(test_permissions))
    app.router.add_get(operation, project_route(read_operation))
    app.router.add_post(f"{operation}/wait", project_route(read_operation))
