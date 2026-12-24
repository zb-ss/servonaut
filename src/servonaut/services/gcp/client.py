"""The few Compute Engine API calls Servonaut makes.

Every failure is raised as a :class:`~servonaut.services.gcp.errors.GcpError`.
A client keeps no connection: the caller opens a session per operation, as
the CLI may run several event loops in one process.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import (
    Any,
    Awaitable,
    Callable,
    Dict,
    List,
    Mapping,
    Optional,
    Sequence,
    Tuple,
    TypeVar,
    Union,
)
from urllib.parse import quote

import httpx

from servonaut.config.gcp_accounts import project_problem
from servonaut.providers.contract import ErrorCode
from servonaut.services.gcp.auth import TokenSource
from servonaut.services.gcp.errors import (
    CALL_INSTANCE,
    CALL_POWER,
    CALL_PROJECT,
    GcpError,
    GcpReason,
    from_response,
    from_transport,
)
from servonaut.services.memory.path_segments import check_segment
from servonaut.utils.endpoints import EndpointOverrideError, endpoint_or_default

API_URL_ENV = "SERVONAUT_GCP_API_URL"
GOOGLE_COMPUTE_URL = "https://compute.googleapis.com/compute/v1"
LIST_FIELDS = (
    "nextPageToken,unreachables,warning,items/*/warning,"
    "items/*/instances(id,name,status,zone,machineType,labels,"
    "networkInterfaces(name,networkIP,accessConfigs(natIP),"
    "ipv6AccessConfigs(externalIpv6)))"
)
# Only what it takes to find a server, and to know what was not read.
LOCATE_FIELDS = "nextPageToken,unreachables,items/*/warning,items/*/instances(id,zone)"
# A zone without servers is reported with a warning of its own.
IGNORED_WARNINGS = frozenset({"NO_RESULTS_ON_PAGE"})

# Pauses between looks at an operation that is still running.
_FIRST_POLL_PAUSE_SECONDS = 0.2
_LONGEST_POLL_PAUSE_SECONDS = 1.0

_Result = TypeVar("_Result")


@dataclass(frozen=True)
class Location:
    """Where a server is; Google addresses it by all three."""

    project: str
    zone: str
    instance_id: str


@dataclass(frozen=True)
class ProjectListing:
    """One project's servers; ``unread`` names the scopes that were not read."""

    project: str
    instances: Tuple[Mapping[str, Any], ...]
    unread: Tuple[str, ...]


class ComputeClient:
    """Requests to the Compute Engine API, signed with one account's token."""

    def __init__(
        self, tokens: TokenSource, *, timeout_seconds: float, page_size: int,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ) -> None:
        self._tokens = tokens
        self._timeout = timeout_seconds
        self._page_size = page_size
        self._transport = transport

    def session(self) -> httpx.AsyncClient:
        """A connection for one operation; use it with ``async with``."""
        try:
            return httpx.AsyncClient(timeout=self._timeout, transport=self._transport)
        except (OSError, ValueError, ImportError) as exc:  # a broken proxy or CA setting
            raise from_transport(exc) from exc

    async def aggregated_instances(
        self, http: httpx.AsyncClient, project: str, *, fields: str = LIST_FIELDS,
    ) -> ProjectListing:
        """Every server of *project*, across its zones and pages."""
        problem = project_problem(project)
        if problem is not None:
            raise GcpError(
                ErrorCode.INVALID_SETTINGS, problem,
                reason=GcpReason.PROJECT_NOT_FOUND, detail={"project": project},
            )
        url = self._url("projects", project, "aggregated", "instances")
        params = {
            "maxResults": str(self._page_size),
            "returnPartialSuccess": "true",
            "fields": fields,
        }
        instances: List[Mapping[str, Any]] = []
        unread: List[str] = []
        seen_pages = set()
        while True:
            page = await self._request(http, "GET", url, project=project, params=params)
            _collect(page, instances, unread, project)
            token = page.get("nextPageToken")
            if not token:
                return ProjectListing(project, tuple(instances), tuple(dict.fromkeys(unread)))
            if not isinstance(token, str) or token in seen_pages:
                raise _unexpected_answer(project)
            seen_pages.add(token)
            params = {**params, "pageToken": token}

    async def get_instance(
        self, http: httpx.AsyncClient, location: Location, *, fields: str,
    ) -> Mapping[str, Any]:
        return await self._request(
            http, "GET", self._instance_url(location), project=location.project,
            call=CALL_INSTANCE, params={"fields": fields},
        )

    async def post_action(
        self, http: httpx.AsyncClient, location: Location, action: str,
    ) -> Mapping[str, Any]:
        """Ask for *action* (``start``, ``stop``, ...); returns the operation.

        No parameters are ever sent, so nothing is discarded on the caller's
        behalf: Google refuses what would lose data.
        """
        return await self._request(
            http, "POST", f"{self._instance_url(location)}/{quote(action, safe='')}",
            project=location.project, call=CALL_POWER,
        )

    async def wait_operation(
        self, http: httpx.AsyncClient, location: Location, operation: str, *,
        timeout_seconds: float,
    ) -> Optional[Mapping[str, Any]]:
        """The finished operation, or None when it cannot be seen to finish.

        The action was accepted already, so failing to watch it (no permission
        to read operations, no answer, not done in time) is not a failure.
        """
        try:
            check_segment(operation, "operation name")
        except ValueError:
            return None
        url = self._url(
            "projects", location.project, "zones", location.zone,
            "operations", operation, "wait",
        )
        try:
            return await asyncio.wait_for(
                self._until_done(http, url, location.project), timeout_seconds
            )
        except (asyncio.TimeoutError, GcpError):
            return None

    async def granted(
        self, http: httpx.AsyncClient, location: Location, permissions: Sequence[str],
    ) -> Optional[Tuple[str, ...]]:
        """Which of *permissions* the sign-in has on a server; None if unknown."""
        try:
            body = await self._request(
                http, "POST", f"{self._instance_url(location)}/testIamPermissions",
                project=location.project, call=CALL_INSTANCE,
                json={"permissions": list(permissions)},
            )
        except GcpError:
            return None
        # Google leaves the key out when it grants nothing.
        held = body.get("permissions", [])
        if not isinstance(held, list):
            return None
        return tuple(name for name in held if isinstance(name, str))

    async def _until_done(
        self, http: httpx.AsyncClient, url: str, project: str,
    ) -> Mapping[str, Any]:
        pause = _FIRST_POLL_PAUSE_SECONDS
        while True:
            try:
                operation = await self._request(
                    http, "POST", url, project=project, call=CALL_INSTANCE
                )
            except GcpError as exc:
                # A wait can outlast the request time limit; ask again. The
                # caller's time limit bounds the whole watch.
                if exc.reason is not GcpReason.UNREACHABLE:
                    raise
            else:
                if operation.get("status") == "DONE":
                    return operation
            await asyncio.sleep(pause)
            pause = min(pause * 2, _LONGEST_POLL_PAUSE_SECONDS)

    def _url(self, *segments: str) -> str:
        try:
            base = endpoint_or_default(API_URL_ENV, GOOGLE_COMPUTE_URL)
        except EndpointOverrideError as exc:
            raise GcpError(
                ErrorCode.INVALID_SETTINGS, str(exc), reason=GcpReason.OTHER
            ) from None
        return "/".join([base, *(quote(segment, safe="") for segment in segments)])

    def _instance_url(self, location: Location) -> str:
        return self._url(
            "projects", location.project, "zones", location.zone,
            "instances", location.instance_id,
        )

    async def _request(
        self, http: httpx.AsyncClient, method: str, url: str, *, project: str,
        call: str = CALL_PROJECT, **options: Any,
    ) -> Mapping[str, Any]:
        response, token = await self._send(http, method, url, **options)
        if response.status_code == 401:
            # A token can be revoked before it expires: sign in once more.
            await self._discard(token)
            response, _ = await self._send(http, method, url, **options)
        try:
            body = response.json()
        except (ValueError, RecursionError):
            body = None
        if not 200 <= response.status_code < 300:
            raise from_response(
                response.status_code, body, response.headers, project=project, call=call
            )
        if not isinstance(body, Mapping):
            raise _unexpected_answer(project)
        return body

    async def _send(
        self, http: httpx.AsyncClient, method: str, url: str, **options: Any,
    ) -> Tuple[httpx.Response, str]:
        token = await self._tokens.token()
        headers = {"Authorization": f"Bearer {token}"}
        try:
            response = await http.request(
                method, url, headers=headers, timeout=self._timeout, **options
            )
        except (httpx.HTTPError, httpx.InvalidURL, OSError) as exc:
            raise from_transport(exc) from exc
        return response, token

    async def _discard(self, token: str) -> None:
        """Forget *token*, unless another request has already replaced it."""
        if await self._tokens.token() == token:
            self._tokens.forget()


async def each_project(
    projects: Sequence[str],
    read: Callable[[str], Awaitable[_Result]],
    *,
    parallel: int,
    timeout_seconds: float,
    stop: Optional[Callable[[_Result], bool]] = None,
) -> Dict[str, Union[_Result, GcpError]]:
    """What *read* returns or raises for every project, within one time limit.

    A project that is not finished when the time is up is reported as
    unanswered. With *stop*, the first result it accepts ends the rest, which
    are then left out.
    """
    gate = asyncio.Semaphore(parallel)

    async def one(project: str) -> Union[_Result, GcpError]:
        async with gate:
            try:
                return await read(project)
            except GcpError as exc:
                return exc

    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout_seconds
    tasks = {project: asyncio.ensure_future(one(project)) for project in projects}
    pending = set(tasks.values())
    stopped = False
    try:
        while pending and not stopped:
            done, pending = await asyncio.wait(
                pending, timeout=max(0.0, deadline - loop.time()),
                return_when=asyncio.FIRST_COMPLETED,
            )
            if not done:
                break
            stopped = stop is not None and any(
                not isinstance(task.result(), GcpError) and stop(task.result())
                for task in done
            )
    finally:
        for task in tasks.values():
            task.cancel()
        await asyncio.gather(*tasks.values(), return_exceptions=True)
    results: Dict[str, Union[_Result, GcpError]] = {}
    for project, task in tasks.items():
        if not task.cancelled():
            results[project] = task.result()
        elif not stopped:
            results[project] = _out_of_time(project)
    return results


def _collect(
    page: Mapping[str, Any], instances: List[Mapping[str, Any]], unread: List[str],
    project: str,
) -> None:
    """Add one page of the aggregated list to *instances* and *unread*."""
    scopes = page.get("items", {})
    unreachable = page.get("unreachables", [])
    if not isinstance(scopes, Mapping) or not isinstance(unreachable, list):
        raise _unexpected_answer(project)
    for scope, entry in scopes.items():
        if not isinstance(entry, Mapping):
            raise _unexpected_answer(project)
        warning = entry.get("warning")
        if isinstance(warning, Mapping) and warning.get("code") not in IGNORED_WARNINGS:
            unread.append(scope)
        listed = entry.get("instances", [])
        if not isinstance(listed, list):
            raise _unexpected_answer(project)
        instances.extend(item for item in listed if isinstance(item, Mapping))
    unread.extend(scope for scope in unreachable if isinstance(scope, str))


def _unexpected_answer(project: str) -> GcpError:
    return GcpError(
        ErrorCode.INTERNAL, "Google Cloud sent an answer that could not be read.",
        reason=GcpReason.OTHER, detail={"project": project},
    )


def _out_of_time(project: str) -> GcpError:
    return GcpError(
        ErrorCode.PROVIDER_UNAVAILABLE,
        f"Google Cloud did not answer in time for project {project}.",
        reason=GcpReason.UNREACHABLE, detail={"project": project},
    )
