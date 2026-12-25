"""Azure stand-in (the subset Servonaut calls), under ``/azure``.

Two parts, as at Azure. The sign-in host (``/azure/login``) answers the client
credentials request of an app registration. The management host (``/azure/arm``)
lists subscriptions, answers Resource Graph queries, reads a virtual machine,
starts, deallocates and restarts it, and reports the operation and the caller's
permissions. Bodies follow the public API closely enough for an HTTP client to
treat them as Azure's.

A third route, ``/azure/login/cli-token``, is not Azure's: the fake ``az``
(``e2e/harness/azure_cli_shim.py``) asks it for the token of the machine login.

The fake holds logins and subscriptions. A token belongs to one login, one
directory (tenant) and one scope; a login reaches the subscriptions of its
directory. Journeys flip switches on the objects while the application runs
(see :class:`FakeAzureLogin`, :class:`FakeAzureApp`,
:class:`FakeAzureSubscription` and :class:`FakeAzureVm`).

Resource Graph is not an interpreter: the fake recognises the listing query, a
query filtered by ``vmId`` and a counting query, reads the resource group and
``vmId`` filters from their text, and builds the rows itself. It cannot show
that a query is valid or joins correctly. Power actions change the server at
once; their operation still reads ``InProgress`` once before it ends.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import itertools
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Optional

from aiohttp import web

from e2e.harness.fake_providers.accounts import ACCOUNT, bearer_token

PROVIDER = "azure"
PREFIX = "/azure"
LOGIN_PREFIX = f"{PREFIX}/login"
ARM_PREFIX = f"{PREFIX}/arm"
CLI_TOKEN_PATH = f"{LOGIN_PREFIX}/cli-token"
# The management resource of the public cloud; a token names it whatever
# address the requests are sent to.
ARM_RESOURCE = "https://management.azure.com"
ARM_SCOPE = f"{ARM_RESOURCE}/.default"

COMPUTE_API_VERSION = "2025-04-01"
RESOURCE_GRAPH_API_VERSION = "2024-04-01"
SUBSCRIPTIONS_API_VERSION = "2022-12-01"
AUTHORIZATION_API_VERSION = "2022-04-01"

PRIMARY_LOGIN = "azure"
SECOND_APP = "ops"
# The only "public" addresses the harness uses; a started server gets one.
PUBLIC_ADDRESSES = ("9.9.9.9", "1.1.1.1", "8.8.8.8")
TOKEN_LIFETIME_SECONDS = 3599
MAX_ROWS = 1000
QUOTA_PER_WINDOW = 15
# How long a held subscription waits before it answers anyway.
_HOLD_TIMEOUT_SECONDS = 10
_RATE_LIMIT_SECONDS = 7

ACTIONS = ("start", "deallocate", "restart")
_POWER_PERMISSIONS = tuple(
    f"Microsoft.Compute/virtualMachines/{action}/action" for action in ACTIONS
)
_POWER_ROLE_ACTIONS = (
    "Microsoft.Compute/virtualMachines/read",
    "Microsoft.Compute/virtualMachines/instanceView/read",
    *_POWER_PERMISSIONS,
)


def made_up_id(group: int, number: int) -> str:
    """A UUID-shaped id that is visibly made up."""
    return f"{group:08x}-0000-4000-8000-{number:012d}"


PRIMARY_TENANT = made_up_id(0xA1, 1)
SECOND_TENANT = made_up_id(0xA1, 2)
SECOND_CLIENT_ID = made_up_id(0xC1, 1)


def secret_for(label: str) -> str:
    return f"azure-e2e-client-secret-{label}"


# ---------------------------------------------------------------------------
# State
# ---------------------------------------------------------------------------


@dataclass
class FakeAzureLogin:
    """One sign-in; on its own, the machine's ``az`` login.

    ``logged_out`` makes ``az`` answer that nobody is signed in. ``read_only``
    refuses power actions. ``no_role`` sees no subscription and may touch
    nothing. ``token_wrong_tenant`` answers every management call as for a
    token of another directory (the real subscription list would instead leave
    the subscription out; ``FakeAzureSubscription.hidden`` shows that).
    """

    label: str
    tenant_id: str
    logged_out: bool = False
    read_only: bool = False
    no_role: bool = False
    token_wrong_tenant: bool = False


@dataclass
class FakeAzureApp(FakeAzureLogin):
    """An app registration that signs in with a client secret.

    Each of the four switches refuses new tokens with its ``AADSTS`` number;
    tokens already issued keep working, as at Azure, until
    :meth:`AzureCloud.expire_tokens`.
    """

    client_id: str = ""
    client_secret: str = field(default="", repr=False)
    secret_invalid: bool = False
    secret_expired: bool = False
    app_missing: bool = False
    tenant_unknown: bool = False


@dataclass
class FakeAzureVm:
    """A virtual machine; ``power`` is the part after ``PowerState/``."""

    vm_id: str
    name: str
    resource_group: str
    location: str = "westeurope"
    size: str = "Standard_B2s"
    power: str = "running"
    admin_username: str = "azureuser"
    private_ip: str = "10.0.0.2"
    public_ip: Optional[str] = None
    fqdn: str = ""
    tags: dict[str, str] = field(default_factory=dict)
    # Listed and read without an id, as a machine still being created.
    missing_vm_id: bool = False
    # Deallocate releases the public address; start assigns another.
    dynamic_public_ip: bool = True
    spot: bool = False
    scale_set: str = ""
    # Start is accepted and then fails in its operation.
    start_fails_no_capacity: bool = False
    operation_stays_running: bool = False
    # Which header a 202 carries: "async", "location" or "foreign_origin".
    operation_header: str = "async"
    released_ip: Optional[str] = None
    # What Resource Graph still reports while the subscription is stale.
    graph_snapshot: Optional[tuple[str, Optional[str]]] = None

    def recreate(self) -> None:
        """Delete and create a machine of the same name: only its id changes."""
        head, _, number = self.vm_id.rpartition("-")
        self.vm_id = f"{head}-{int(number) + 1000:012d}"


@dataclass
class FakeAzureSubscription:
    """A subscription, with switches that make calls about it fail.

    ``hidden`` leaves it out of the subscription list and of query results, as
    for a login without a role. ``not_found``, ``fail`` (500),
    ``not_registered`` and ``rate_limited`` (that many 429 answers, each with
    ``Retry-After: retry_after``) answer with Azure's error body.
    ``quota_exhausted`` reports no query quota left. ``close_connection`` drops
    the connection. ``hold`` delays every answer until the event is set.
    ``page_size`` caps the rows of one query page and ``fail_after_pages``
    fails every page after that many. ``truncate`` cuts the result without a
    next page. ``stale_graph`` keeps the old power state and public address in
    query results until :meth:`sync`.
    """

    subscription_id: str
    display_name: str
    tenant_id: str
    state: str = "Enabled"
    vms: list[FakeAzureVm] = field(default_factory=list)
    hidden: bool = False
    not_found: bool = False
    rate_limited: int = 0
    retry_after: int = _RATE_LIMIT_SECONDS
    quota_exhausted: bool = False
    fail: bool = False
    not_registered: bool = False
    close_connection: bool = False
    hold: Optional[threading.Event] = None
    page_size: Optional[int] = None
    fail_after_pages: Optional[int] = None
    truncate: bool = False
    stale_graph: bool = False
    # Groups that exist without a machine; a machine's group always exists.
    empty_groups: set[str] = field(default_factory=set)

    def has_group(self, group: str) -> bool:
        names = [vm.resource_group for vm in self.vms] + list(self.empty_groups)
        return group.casefold() in (name.casefold() for name in names)

    def add(self, vm: FakeAzureVm) -> FakeAzureVm:
        self.vms.append(vm)
        return vm

    def vm_named(self, name: str, group: Optional[str] = None) -> Optional[FakeAzureVm]:
        """The machine *name*; Azure compares both names without case."""
        return next(
            (
                vm for vm in self.vms
                if vm.name.casefold() == name.casefold()
                and (group is None or vm.resource_group.casefold() == group.casefold())
            ),
            None,
        )

    def sync(self) -> None:
        """Resource Graph catches up with the machines."""
        for vm in self.vms:
            vm.graph_snapshot = None


@dataclass
class _Token:
    login: str
    tenant_id: str
    scope: str
    expires_at: float


@dataclass
class _Operation:
    error: Optional[tuple[str, str]]
    stays_running: bool
    login: str
    reads: int = 0

    def pending(self) -> bool:
        self.reads += 1
        return self.stays_running or self.reads < 2


class AzureCloud:
    """Every login and subscription of the fake; the machine login always exists.

    ``subscriptions_page_size`` pages the subscription list, and
    ``next_link_base`` puts another address in front of its ``nextLink``.
    ``queries`` holds the body of every Resource Graph request.
    """

    def __init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        self.machine_login = FakeAzureLogin(PRIMARY_LOGIN, PRIMARY_TENANT)
        self.logins: dict[str, FakeAzureLogin] = {PRIMARY_LOGIN: self.machine_login}
        self.subscriptions: dict[str, FakeAzureSubscription] = {}
        self.operations: dict[str, _Operation] = {}
        self.tokens: dict[str, _Token] = {}
        self.queries: list[dict[str, Any]] = []
        self.subscriptions_page_size: Optional[int] = None
        self.next_link_base: Optional[str] = None
        self._ids = itertools.count(1)

    def add_app(
        self, label: str, tenant_id: str, client_id: str, client_secret: str = "",
    ) -> FakeAzureApp:
        if label in self.logins:
            raise ValueError(f"the login {label!r} already exists")
        app = self.logins[label] = FakeAzureApp(
            label, tenant_id, client_id=client_id,
            client_secret=client_secret or secret_for(label),
        )
        return app

    def add_subscription(
        self, subscription_id: str, display_name: str, tenant_id: str = PRIMARY_TENANT,
    ) -> FakeAzureSubscription:
        if subscription_id in self.subscriptions:
            raise ValueError(f"the subscription {display_name!r} already exists")
        subscription = FakeAzureSubscription(subscription_id, display_name, tenant_id)
        self.subscriptions[subscription_id] = subscription
        return subscription

    def next_number(self) -> int:
        return next(self._ids)

    def issue_token(self, login: FakeAzureLogin, tenant_id: str, scope: str) -> str:
        token = f"azure-e2e-access-{login.label}-{self.next_number()}"
        self.tokens[token] = _Token(
            login.label, tenant_id, scope, time.time() + TOKEN_LIFETIME_SECONDS,
        )
        return token

    def expire_tokens(self) -> None:
        """Every token issued so far has expired."""
        for token in self.tokens.values():
            token.expires_at = 0.0


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class AzureProblem(Exception):
    """A refusal, in the shape Azure Resource Manager answers with."""

    def __init__(
        self, status: int, code: str, message: str, *, detail_code: str = "",
        headers: Optional[dict[str, str]] = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.detail_code = detail_code
        self.headers = headers or {}

    def response(self) -> web.Response:
        error: dict[str, Any] = {"code": self.code, "message": str(self)}
        if self.detail_code:
            error["details"] = [{"code": self.detail_code, "message": str(self)}]
        return web.json_response({"error": error}, status=self.status, headers=self.headers)


def not_found(path: str) -> AzureProblem:
    return AzureProblem(404, "NotFound", f"not provided by FakeProviders: {path}")


def _unauthorized(code: str, message: str) -> AzureProblem:
    return AzureProblem(401, code, message)


def _forbidden(login: FakeAzureLogin, action: str, scope: str) -> AzureProblem:
    return AzureProblem(
        403, "AuthorizationFailed",
        f"The client '{login.label}' does not have authorization to perform action "
        f"'{action}' over scope '{scope}' or the scope is invalid.",
    )


def _wrong_tenant(tenant_id: str) -> AzureProblem:
    return _unauthorized(
        "InvalidAuthenticationTokenTenant",
        "The access token is from the wrong issuer. It must match the tenant "
        f"'{tenant_id}' associated with this subscription.",
    )


def _subscription_not_found(subscription_id: str) -> AzureProblem:
    return AzureProblem(
        404, "SubscriptionNotFound",
        f"The subscription '{subscription_id}' could not be found.",
    )


def _server_error() -> AzureProblem:
    return AzureProblem(500, "InternalServerError", "Encountered internal server error.")


def _rate_limited(subscription: FakeAzureSubscription, call: str) -> AzureProblem:
    """Resource Graph's throttle, or the Compute provider's own."""
    headers = {"Retry-After": str(subscription.retry_after)}
    if call == "graph":
        return AzureProblem(
            429, "RateLimiting", "Client application has been throttled.",
            headers={**headers, **_quota_headers(remaining=0)},
        )
    return AzureProblem(
        429, "OperationNotAllowed", "The server rejected the request because too many "
        "requests have been received for this subscription.",
        detail_code="TooManyRequests", headers=headers,
    )


# ---------------------------------------------------------------------------
# Sign-in
# ---------------------------------------------------------------------------


def _login_refused(status: int, error: str, number: int, text: str) -> web.Response:
    """Entra's error body, ids and trace lines included."""
    trace = made_up_id(0xE1, number)
    stamp = "2026-01-05 10:00:00Z"
    description = (
        f"AADSTS{number}: {text}\r\nTrace ID: {trace}\r\nCorrelation ID: {trace}"
        f"\r\nTimestamp: {stamp}"
    )
    return web.json_response({
        "error": error,
        "error_description": description,
        "error_codes": [number],
        "timestamp": stamp,
        "trace_id": trace,
        "correlation_id": trace,
    }, status=status)


def _refusal(app: Optional[FakeAzureApp], secret: str) -> Optional[web.Response]:
    if app is None or app.app_missing:
        return _login_refused(
            400, "unauthorized_client", 700016,
            "Application with identifier was not found in the directory.",
        )
    if app.secret_expired:
        return _login_refused(
            400, "invalid_client", 7000222, "The provided client secret keys are expired.",
        )
    if app.secret_invalid or secret != app.client_secret:
        return _login_refused(400, "invalid_client", 7000215, "Invalid client secret provided.")
    return None


def _app_of(cloud: AzureCloud, tenant_id: str, client_id: str) -> tuple[bool, Optional[FakeAzureApp]]:
    """Whether the directory exists, and the app registration *client_id* in it."""
    apps = [a for a in cloud.logins.values() if isinstance(a, FakeAzureApp)]
    here = [a for a in apps if a.tenant_id.casefold() == tenant_id.casefold()]
    known = any(a.tenant_id.casefold() == tenant_id.casefold() for a in cloud.logins.values())
    app = next((a for a in here if a.client_id == client_id), None)
    return known and not any(a.tenant_unknown for a in here), app


async def _token(request: web.Request, cloud: AzureCloud) -> web.Response:
    form = await request.post()
    tenant_id = request.match_info["tenant"]
    if form.get("grant_type") != "client_credentials":
        return _login_refused(400, "unsupported_grant_type", 70003, "Unsupported grant type.")
    known, app = _app_of(cloud, tenant_id, str(form.get("client_id", "")))
    if not known:
        return _login_refused(400, "invalid_request", 90002, "Tenant not found.")
    refused = _refusal(app, str(form.get("client_secret", "")))
    if refused is not None:
        return refused
    scope = str(form.get("scope", ""))
    if scope != ARM_SCOPE:
        return _login_refused(400, "invalid_scope", 70011, "The provided scope is not valid.")
    request[ACCOUNT] = app.label
    return web.json_response({
        "token_type": "Bearer",
        "expires_in": TOKEN_LIFETIME_SECONDS,
        "ext_expires_in": TOKEN_LIFETIME_SECONDS,
        "access_token": cloud.issue_token(app, app.tenant_id, scope),
    })


async def _cli_token(request: web.Request, cloud: AzureCloud) -> web.Response:
    """What the fake ``az account get-access-token`` prints, or why it fails."""
    body = await request.json()
    login = cloud.machine_login
    tenant_id = str(body.get("tenant") or login.tenant_id)
    if login.logged_out or tenant_id.casefold() != login.tenant_id.casefold():
        return web.json_response(
            {"message": "ERROR: Please run 'az login' to set up an account."}, status=400,
        )
    request[ACCOUNT] = login.label
    token = cloud.issue_token(login, login.tenant_id, f"{body.get('resource')}/.default")
    expires_on = int(cloud.tokens[token].expires_at)
    return web.json_response({
        "accessToken": token,
        "expiresOn": time.strftime("%Y-%m-%d %H:%M:%S.000000", time.localtime(expires_on)),
        "expires_on": expires_on,
        "tenant": login.tenant_id,
        "tokenType": "Bearer",
    })


def _authenticate(request: web.Request, cloud: AzureCloud) -> tuple[FakeAzureLogin, str]:
    """The login and directory of the request's token."""
    value = bearer_token(request)
    if value is None:
        raise _unauthorized("AuthenticationFailed", "Authentication failed. The "
                            "'Authorization' header is missing.")
    token = cloud.tokens.get(value)
    if token is None:
        raise _unauthorized("InvalidAuthenticationToken", "The access token is invalid.")
    request[ACCOUNT] = token.login
    if token.expires_at <= time.time():
        raise _unauthorized("ExpiredAuthenticationToken", "The access token has expired.")
    if token.scope != ARM_SCOPE:
        raise _unauthorized("InvalidAuthenticationTokenAudience",
                            "The access token has been obtained for the wrong audience.")
    login = cloud.logins[token.login]
    if login.token_wrong_tenant:
        raise _wrong_tenant(SECOND_TENANT if token.tenant_id != SECOND_TENANT else PRIMARY_TENANT)
    return login, token.tenant_id


def _require_version(request: web.Request, version: str) -> None:
    asked = request.query.get("api-version")
    if asked is None:
        raise AzureProblem(400, "MissingApiVersionParameter",
                           "The api-version query parameter is required.")
    if asked != version:
        raise AzureProblem(400, "InvalidApiVersionParameter",
                           f"The api-version '{asked}' is invalid.")


def _visible(
    cloud: AzureCloud, login: FakeAzureLogin, tenant_id: str,
) -> list[FakeAzureSubscription]:
    if login.no_role:
        return []
    return [
        s for s in cloud.subscriptions.values()
        if s.tenant_id == tenant_id and not s.hidden and not s.not_found
    ]


async def _apply_switches(
    request: web.Request, subscription: FakeAzureSubscription, call: str,
) -> None:
    """The failures a subscription's switches ask for."""
    if subscription.close_connection and request.transport is not None:
        request.transport.close()
        raise _server_error()  # never delivered
    if subscription.hold is not None:
        await asyncio.to_thread(subscription.hold.wait, _HOLD_TIMEOUT_SECONDS)
    if subscription.fail:
        raise _server_error()
    if subscription.rate_limited > 0:
        subscription.rate_limited -= 1
        raise _rate_limited(subscription, call)
    if subscription.not_found:
        raise _subscription_not_found(subscription.subscription_id)


# ---------------------------------------------------------------------------
# Subscriptions
# ---------------------------------------------------------------------------


def _subscription_json(subscription: FakeAzureSubscription) -> dict[str, Any]:
    return {
        "id": f"/subscriptions/{subscription.subscription_id}",
        "subscriptionId": subscription.subscription_id,
        "displayName": subscription.display_name,
        "state": subscription.state,
        "tenantId": subscription.tenant_id,
    }


def _subscriptions_body(
    request: web.Request, cloud: AzureCloud, found: list[FakeAzureSubscription],
) -> dict[str, Any]:
    offset = _offset(request.query.get("$skiptoken"))
    size = cloud.subscriptions_page_size or len(found) or 1
    body: dict[str, Any] = {
        "value": [_subscription_json(s) for s in found[offset:offset + size]],
    }
    if offset + size < len(found):
        base = cloud.next_link_base or f"{request.scheme}://{request.host}{ARM_PREFIX}"
        body["nextLink"] = (
            f"{base}/subscriptions?api-version={SUBSCRIPTIONS_API_VERSION}"
            f"&$skiptoken={_skip_token(offset + size)}"
        )
    return body


def _skip_token(offset: int) -> str:
    return base64.urlsafe_b64encode(str(offset).encode("ascii")).decode("ascii")


def _offset(token: Optional[str]) -> int:
    if not token:
        return 0
    try:
        return int(base64.urlsafe_b64decode(token.encode("ascii")))
    except (ValueError, binascii.Error):
        raise AzureProblem(400, "BadRequest", "The skip token is not valid.")


# ---------------------------------------------------------------------------
# Resource Graph
# ---------------------------------------------------------------------------


_QUOTED = re.compile(r"'((?:[^'\\]|\\.)*)'")
# Group names may hold parentheses, so the list is matched name by name.
_GROUPS = re.compile(r"resourceGroup\s+in~\s*\(((?:\s*'[^']*'\s*,?)+)\)", re.IGNORECASE)
_VM_ID = re.compile(r"vmId\)?\s*(?:=~|==)\s*'([^']*)'", re.IGNORECASE)
_COUNT = re.compile(r"\|\s*(?:count\b|summarize\s+(?:(\w+)\s*=\s*)?count\(\))", re.IGNORECASE)
_PROJECT = re.compile(r"\|\s*project\b([^|]*)", re.IGNORECASE)
_UNPAGEABLE = re.compile(r"\|\s*(?:limit|take|sample)\b", re.IGNORECASE)


def _quota_headers(*, remaining: int = QUOTA_PER_WINDOW - 1) -> dict[str, str]:
    return {
        "x-ms-user-quota-remaining": str(remaining),
        "x-ms-user-quota-resets-after": "00:00:05",
    }


def _graph_row(subscription: FakeAzureSubscription, vm: FakeAzureVm) -> dict[str, Any]:
    power, public_ip = vm.graph_snapshot or (vm.power, vm.public_ip)
    return {
        "id": _vm_resource_id(subscription, vm),
        "name": vm.name,
        "location": vm.location,
        "subscriptionId": subscription.subscription_id,
        "resourceGroup": vm.resource_group,
        "tags": dict(vm.tags) or None,
        "vmId": "" if vm.missing_vm_id else vm.vm_id,
        "size": vm.size,
        "power": f"PowerState/{power}",
        "adminUsername": vm.admin_username,
        "priority": "Spot" if vm.spot else "",
        "scaleSet": _scale_set_id(subscription, vm),
        "privateIp": vm.private_ip,
        "publicIp": public_ip or "",
        "fqdn": vm.fqdn,
    }


def _matching_rows(query: str, subscriptions: list[FakeAzureSubscription]) -> list[dict[str, Any]]:
    """The rows of the listing query, after the filters its text names."""
    groups = _GROUPS.search(query)
    wanted = {g.casefold() for g in _QUOTED.findall(groups.group(1))} if groups else None
    vm_id = _VM_ID.search(query)
    rows = [
        _graph_row(subscription, vm)
        for subscription in subscriptions
        for vm in subscription.vms
        if wanted is None or vm.resource_group.casefold() in wanted
    ]
    if vm_id:
        rows = [r for r in rows if r["vmId"].casefold() == vm_id.group(1).casefold()]
    return sorted(rows, key=lambda row: row["id"])


def _pageable(query: str) -> bool:
    """Azure gives no next page to a limited query or one that drops ``id``."""
    projections = _PROJECT.findall(query)
    keeps_id = not projections or re.search(r"(?<![\w.])id(?![\w.])", projections[-1])
    return bool(keeps_id) and not _UNPAGEABLE.search(query)


def _page_size(options: dict[str, Any], subscriptions: list[FakeAzureSubscription]) -> int:
    top = options.get("$top", MAX_ROWS)
    if type(top) is not int or not 1 <= top <= MAX_ROWS:
        raise AzureProblem(400, "BadRequest", "$top must be between 1 and 1000.")
    return min([top, *(s.page_size for s in subscriptions if s.page_size)])


def _page(
    query: str, options: dict[str, Any], subscriptions: list[FakeAzureSubscription],
) -> dict[str, Any]:
    rows = _matching_rows(query, subscriptions)
    size = _page_size(options, subscriptions)
    offset = _offset(options.get("$skipToken"))
    for subscription in subscriptions:
        limit = subscription.fail_after_pages
        if limit is not None and offset >= limit * size:
            raise _server_error()
    more = offset + size < len(rows)
    truncated = any(s.truncate for s in subscriptions) or (more and not _pageable(query))
    data = rows[offset:offset + size]
    body: dict[str, Any] = {
        "totalRecords": len(rows),
        "count": len(data),
        "data": data,
        "resultTruncated": "true" if truncated else "false",
        "facets": [],
    }
    if more and not truncated:
        body["$skipToken"] = _skip_token(offset + size)
    return body


def _count_body(column: str, total: int) -> dict[str, Any]:
    return {
        "totalRecords": 1, "count": 1, "data": [{column: total}],
        "resultTruncated": "false", "facets": [],
    }


def _query_body(
    query: str, options: dict[str, Any], subscriptions: list[FakeAzureSubscription],
) -> dict[str, Any]:
    if "microsoft.compute/virtualmachines" not in query.lower():
        raise AzureProblem(400, "BadRequest", "The fake does not provide this query.",
                           detail_code="InvalidQuery")
    if options.get("resultFormat", "objectArray") != "objectArray":
        raise AzureProblem(400, "BadRequest", "The fake provides objectArray only.")
    counted = _COUNT.search(query)
    if counted:
        column = counted.group(1) or ("count_" if "summarize" in counted.group(0) else "Count")
        return _count_body(column, len(_matching_rows(query, subscriptions)))
    return _page(query, options, subscriptions)


async def _graph_body(request: web.Request) -> tuple[str, list[str], dict[str, Any]]:
    try:
        body = await request.json()
        query = body["query"]
        asked = [str(s).lower() for s in body["subscriptions"]]
        options = dict(body.get("options") or {})
    except (ValueError, KeyError, TypeError):
        raise AzureProblem(400, "BadRequest", "The request body is not valid.")
    if not isinstance(query, str) or not asked:
        raise AzureProblem(400, "BadRequest", "A query and subscriptions are required.")
    return query, asked, options


# ---------------------------------------------------------------------------
# Virtual machines
# ---------------------------------------------------------------------------


def _vm_resource_id(subscription: FakeAzureSubscription, vm: FakeAzureVm) -> str:
    return (
        f"/subscriptions/{subscription.subscription_id}/resourceGroups/{vm.resource_group}"
        f"/providers/Microsoft.Compute/virtualMachines/{vm.name}"
    )


def _scale_set_id(subscription: FakeAzureSubscription, vm: FakeAzureVm) -> str:
    if not vm.scale_set:
        return ""
    return (
        f"/subscriptions/{subscription.subscription_id}/resourceGroups/{vm.resource_group}"
        f"/providers/Microsoft.Compute/virtualMachineScaleSets/{vm.scale_set}"
    )


def _instance_view(vm: FakeAzureVm) -> dict[str, Any]:
    return {"statuses": [
        {"code": "ProvisioningState/succeeded", "level": "Info",
         "displayStatus": "Provisioning succeeded"},
        {"code": f"PowerState/{vm.power}", "level": "Info",
         "displayStatus": f"VM {vm.power}"},
    ]}


def _vm_json(
    subscription: FakeAzureSubscription, vm: FakeAzureVm, *, instance_view: bool,
) -> dict[str, Any]:
    nic = (
        f"/subscriptions/{subscription.subscription_id}/resourceGroups/{vm.resource_group}"
        f"/providers/Microsoft.Network/networkInterfaces/{vm.name}-nic"
    )
    properties: dict[str, Any] = {
        "hardwareProfile": {"vmSize": vm.size},
        "osProfile": {"computerName": vm.name, "adminUsername": vm.admin_username},
        "networkProfile": {"networkInterfaces": [{"id": nic, "properties": {"primary": True}}]},
        "provisioningState": "Succeeded",
    }
    if not vm.missing_vm_id:
        properties["vmId"] = vm.vm_id
    if vm.spot:
        properties["priority"] = "Spot"
    if vm.scale_set:
        properties["virtualMachineScaleSet"] = {"id": _scale_set_id(subscription, vm)}
    if instance_view:
        properties["instanceView"] = _instance_view(vm)
    body: dict[str, Any] = {
        "id": _vm_resource_id(subscription, vm),
        "name": vm.name,
        "type": "Microsoft.Compute/virtualMachines",
        "location": vm.location,
        "properties": properties,
    }
    if vm.tags:
        body["tags"] = dict(vm.tags)
    return body


def _release_address(vm: FakeAzureVm) -> None:
    if vm.dynamic_public_ip and vm.public_ip:
        vm.released_ip, vm.public_ip = vm.public_ip, None


def _assign_address(vm: FakeAzureVm) -> None:
    if vm.public_ip is None and vm.released_ip is not None:
        vm.public_ip = next(a for a in PUBLIC_ADDRESSES if a != vm.released_ip)


def _apply_action(vm: FakeAzureVm, action: str) -> Optional[tuple[str, str]]:
    """Change *vm* for *action*; the error its operation will report, if any."""
    if action == "deallocate":
        vm.power = "deallocated"
        _release_address(vm)
        return None
    if action == "restart":
        if vm.power != "running":
            raise AzureProblem(
                409, "OperationNotAllowed",
                f"Operation 'restart' is not allowed on VM '{vm.name}' in its current state.",
            )
        return None
    if vm.start_fails_no_capacity:
        return "SkuNotAvailable", "The requested VM size is currently not available."
    vm.power = "running"
    _assign_address(vm)
    return None


def _operation_headers(
    request: web.Request, cloud: AzureCloud, subscription: FakeAzureSubscription,
    vm: FakeAzureVm, name: str,
) -> dict[str, str]:
    host = "https://example.invalid" if vm.operation_header == "foreign_origin" else (
        f"{request.scheme}://{request.host}"
    )
    base = (
        f"{host}{ARM_PREFIX}/subscriptions/{subscription.subscription_id}"
        f"/providers/Microsoft.Compute/locations/{vm.location}"
    )
    query = f"?api-version={COMPUTE_API_VERSION}"
    if vm.operation_header == "location":
        return {"Location": f"{base}/operationResults/{name}{query}", "Retry-After": "10"}
    return {"Azure-AsyncOperation": f"{base}/operations/{name}{query}", "Retry-After": "10"}


def _operation_json(name: str, operation: _Operation, *, pending: bool) -> dict[str, Any]:
    body: dict[str, Any] = {"name": name, "startTime": "2026-01-05T10:00:00+00:00"}
    if pending:
        body["status"] = "InProgress"
        return body
    body["endTime"] = "2026-01-05T10:00:05+00:00"
    body["status"] = "Failed" if operation.error else "Succeeded"
    if operation.error:
        code, message = operation.error
        body["error"] = {"code": code, "message": message}
    return body


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


_Handler = Callable[[web.Request], Awaitable[web.Response]]


def _answering(handler: _Handler) -> _Handler:
    async def wrapper(request: web.Request) -> web.Response:
        try:
            return await handler(request)
        except AzureProblem as problem:
            return problem.response()

    return wrapper


async def _reached(
    request: web.Request, cloud: AzureCloud, call: str,
) -> tuple[FakeAzureLogin, FakeAzureSubscription]:
    """The caller and the subscription of a resource path, checked in Azure's order."""
    login, tenant_id = _authenticate(request, cloud)
    subscription_id = request.match_info["subscription"].lower()
    subscription = cloud.subscriptions.get(subscription_id)
    if subscription is None:
        raise _subscription_not_found(subscription_id)
    if subscription.tenant_id != tenant_id:
        raise _wrong_tenant(subscription.tenant_id)
    await _apply_switches(request, subscription, call)
    if login.no_role or subscription.hidden:
        action = "Microsoft.Compute/virtualMachines/read"
        raise _forbidden(login, action, f"/subscriptions/{subscription_id}")
    return login, subscription


def _vm_of(request: web.Request, subscription: FakeAzureSubscription) -> FakeAzureVm:
    group, name = request.match_info["group"], request.match_info["name"]
    vm = subscription.vm_named(name, group)
    if vm is None:
        raise AzureProblem(
            404, "ResourceNotFound",
            f"The Resource 'Microsoft.Compute/virtualMachines/{name}' under resource group "
            f"'{group}' was not found.",
        )
    return vm


def add_routes(app: web.Application, cloud: AzureCloud) -> None:
    """Register the sign-in and management routes on *app*."""
    _add_login_routes(app, cloud)
    _add_listing_routes(app, cloud)
    _add_machine_routes(app, cloud)


def _add_login_routes(app: web.Application, cloud: AzureCloud) -> None:
    async def token(request: web.Request) -> web.Response:
        return await _token(request, cloud)

    async def cli_token(request: web.Request) -> web.Response:
        return await _cli_token(request, cloud)

    app.router.add_post(CLI_TOKEN_PATH, cli_token)
    app.router.add_post(f"{LOGIN_PREFIX}/{{tenant}}/oauth2/v2.0/token", token)


def _add_listing_routes(app: web.Application, cloud: AzureCloud) -> None:
    async def subscriptions(request: web.Request) -> web.Response:
        login, tenant_id = _authenticate(request, cloud)
        _require_version(request, SUBSCRIPTIONS_API_VERSION)
        found = _visible(cloud, login, tenant_id)
        return web.json_response(_subscriptions_body(request, cloud, found))

    async def graph(request: web.Request) -> web.Response:
        login, tenant_id = _authenticate(request, cloud)
        _require_version(request, RESOURCE_GRAPH_API_VERSION)
        query, asked, options = await _graph_body(request)
        cloud.queries.append({"query": query, "subscriptions": asked, "options": options})
        named = [cloud.subscriptions[s] for s in asked if s in cloud.subscriptions]
        for subscription in named:
            await _apply_switches(request, subscription, "graph")
            if subscription.not_registered:
                raise AzureProblem(
                    409, "MissingSubscriptionRegistration",
                    "The subscription is not registered to use namespace "
                    "'Microsoft.ResourceGraph'.",
                )
        visible = _visible(cloud, login, tenant_id)
        readable = [s for s in named if s in visible]
        spent = any(s.quota_exhausted for s in named)
        headers = _quota_headers(remaining=0) if spent else _quota_headers()
        return web.json_response(_query_body(query, options, readable), headers=headers)

    app.router.add_get(f"{ARM_PREFIX}/subscriptions", _answering(subscriptions))
    app.router.add_post(
        f"{ARM_PREFIX}/providers/Microsoft.ResourceGraph/resources", _answering(graph),
    )


def _add_machine_routes(app: web.Application, cloud: AzureCloud) -> None:
    async def get_vm(request: web.Request) -> web.Response:
        _login, subscription = await _reached(request, cloud, "read")
        _require_version(request, COMPUTE_API_VERSION)
        vm = _vm_of(request, subscription)
        view = request.query.get("$expand") == "instanceView"
        return web.json_response(_vm_json(subscription, vm, instance_view=view))

    async def power(request: web.Request) -> web.Response:
        login, subscription = await _reached(request, cloud, "power")
        _require_version(request, COMPUTE_API_VERSION)
        vm = _vm_of(request, subscription)
        action = request.match_info["action"]
        if login.read_only:
            permission = f"Microsoft.Compute/virtualMachines/{action}/action"
            raise _forbidden(login, permission, _vm_resource_id(subscription, vm))
        before = (vm.power, vm.public_ip)
        error = _apply_action(vm, action)
        if subscription.stale_graph and vm.graph_snapshot is None:
            vm.graph_snapshot = before
        name = made_up_id(0xF1, cloud.next_number())
        cloud.operations[name] = _Operation(error, vm.operation_stays_running, login.label)
        headers = _operation_headers(request, cloud, subscription, vm, name)
        return web.Response(status=202, headers=headers)

    async def operation_status(request: web.Request) -> web.Response:
        name, operation = await _operation_of(request, cloud)
        return web.json_response(_operation_json(name, operation, pending=operation.pending()))

    async def operation_result(request: web.Request) -> web.Response:
        _name, operation = await _operation_of(request, cloud)
        if operation.pending():
            return web.Response(status=202, headers={"Location": str(request.url)})
        if operation.error:
            raise AzureProblem(409, *operation.error)
        return web.Response(status=200)

    async def permissions(request: web.Request) -> web.Response:
        login, subscription = await _reached(request, cloud, "read")
        _require_version(request, AUTHORIZATION_API_VERSION)
        group = request.match_info.get("group")
        if group is not None and not subscription.has_group(group):
            raise AzureProblem(
                404, "ResourceGroupNotFound", f"Resource group '{group}' could not be found.",
            )
        roles = [["*/read"]] + ([] if login.read_only else [list(_POWER_ROLE_ACTIONS)])
        return web.json_response({"value": [
            {"actions": actions, "notActions": [], "dataActions": [], "notDataActions": []}
            for actions in roles
        ]})

    subscription = f"{ARM_PREFIX}/subscriptions/{{subscription}}"
    machine = (
        f"{subscription}/resourceGroups/{{group}}/providers/Microsoft.Compute"
        "/virtualMachines/{name}"
    )
    compute = f"{subscription}/providers/Microsoft.Compute/locations/{{location}}"
    permission_path = "providers/Microsoft.Authorization/permissions"
    app.router.add_get(machine, _answering(get_vm))
    app.router.add_post(
        f"{machine}/{{action:{'|'.join(ACTIONS)}}}", _answering(power),
    )
    app.router.add_get(f"{compute}/operations/{{operation}}", _answering(operation_status))
    app.router.add_get(f"{compute}/operationResults/{{operation}}", _answering(operation_result))
    for scope in (subscription, f"{subscription}/resourceGroups/{{group}}", machine):
        app.router.add_get(f"{scope}/{permission_path}", _answering(permissions))


async def _operation_of(request: web.Request, cloud: AzureCloud) -> tuple[str, _Operation]:
    await _reached(request, cloud, "read")
    _require_version(request, COMPUTE_API_VERSION)
    name = request.match_info["operation"]
    operation = cloud.operations.get(name)
    if operation is None:
        raise AzureProblem(404, "NotFound", "The operation was not found.")
    return name, operation


# ---------------------------------------------------------------------------
# The seeded fleet
# ---------------------------------------------------------------------------


SHOP_SUBSCRIPTION = made_up_id(0xB1, 1)
LAB_SUBSCRIPTION = made_up_id(0xB1, 2)
TOOLS_SUBSCRIPTION = made_up_id(0xB1, 3)
SHOP_WEB_1_ID = made_up_id(0xD1, 1)
SHOP_DB_1_ID = made_up_id(0xD1, 2)
SHOP_BATCH_1_ID = made_up_id(0xD1, 3)
LAB_WEB_1_ID = made_up_id(0xD1, 4)
TOOLS_BUILD_1_ID = made_up_id(0xD1, 5)
SHOP_WEB_1_PRIVATE_IP = "10.0.0.81"


def seed_fleet(cloud: AzureCloud) -> None:
    """Two logins in two directories, three subscriptions, five servers.

    The machine login reaches ``shop`` (a running ``web-1``, a deallocated
    ``db-1`` and a stopped but still allocated ``batch-1``) and ``lab``
    (another ``web-1``). The app registration ``ops`` reaches ``tools`` with a
    deallocated ``build-1``. Journeys reach the first ``web-1`` over SSH by
    routing :data:`SHOP_WEB_1_PRIVATE_IP` through the sandbox bastion.
    """
    cloud.add_app(SECOND_APP, SECOND_TENANT, SECOND_CLIENT_ID)
    shop = cloud.add_subscription(SHOP_SUBSCRIPTION, "shop")
    shop.add(FakeAzureVm(
        SHOP_WEB_1_ID, "web-1", "shop-rg", private_ip=SHOP_WEB_1_PRIVATE_IP,
        public_ip="9.9.9.9", tags={"env": "test"},
    ))
    shop.add(FakeAzureVm(
        SHOP_DB_1_ID, "db-1", "data-rg", power="deallocated", private_ip="10.0.0.82",
        size="Standard_D2s_v5",
    ))
    shop.add(FakeAzureVm(
        SHOP_BATCH_1_ID, "batch-1", "shop-rg", power="stopped", private_ip="10.0.0.83",
    ))
    cloud.add_subscription(LAB_SUBSCRIPTION, "lab").add(FakeAzureVm(
        LAB_WEB_1_ID, "web-1", "lab-rg", location="northeurope", private_ip="10.0.0.91",
        public_ip="1.1.1.1",
    ))
    cloud.add_subscription(TOOLS_SUBSCRIPTION, "tools", SECOND_TENANT).add(FakeAzureVm(
        TOOLS_BUILD_1_ID, "build-1", "tools-rg", power="deallocated", private_ip="10.0.0.95",
    ))
