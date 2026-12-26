"""One Google Cloud account as a provider backend.

A listing covers only the projects the account names. What Google answers
definitely about a project (API or billing off, no permission, no such
project) is reported, and the listing stays complete, so the other projects
are cached. Anything that got no usable answer makes it incomplete, and
nothing is saved over the cached servers.
"""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass
from typing import (
    Any,
    Awaitable,
    Callable,
    Dict,
    List,
    Mapping,
    Optional,
    Set,
    Tuple,
    TypeVar,
    Union,
)

import httpx

from servonaut.config.gcp_accounts import GcpAccountSettings, project_name
from servonaut.providers.contract import (
    ErrorCode,
    ListingProblem,
    PowerAction,
    ServerListing,
    ServerRecord,
)
from servonaut.services.gcp.auth import TokenSource
from servonaut.services.gcp.check import ConnectionReport, check_account
from servonaut.services.gcp.client import (
    LOCATE_FIELDS,
    ComputeClient,
    Location,
    ProjectListing,
    each_project,
)
from servonaut.services.gcp.errors import (
    CALL_POWER,
    GcpError,
    GcpReason,
    from_response,
)
from servonaut.services.gcp.locations import LocationStore
from servonaut.services.gcp.mapping import (
    INSTANCE_ID_RE,
    in_zones,
    instance_id,
    state_of,
    to_record,
    unread_zones,
    zone_of,
)

# Answers that stay the same when asked again: the listing is complete.
_DEFINITE_REASONS = frozenset((
    GcpReason.API_DISABLED,
    GcpReason.BILLING_DISABLED,
    GcpReason.PERMISSION_MISSING,
    GcpReason.PROJECT_NOT_FOUND,
))
_SERVER_GONE = "This server no longer exists at Google Cloud."
_ACTIONS = {PowerAction.STOP: "stop", PowerAction.REBOOT: "reset"}

_Result = TypeVar("_Result")


@dataclass(frozen=True)
class GcpLimits:
    """How long and how hard one account's calls may work."""

    request_timeout_seconds: float
    sign_in_timeout_seconds: float
    operation_wait_seconds: float
    listing_timeout_seconds: float
    page_size: int
    max_parallel_projects: int


class GcpBackend:
    """The Compute Engine servers of one account (a ``ProviderBackend``)."""

    def __init__(
        self, settings: GcpAccountSettings, limits: GcpLimits, *,
        tokens: Optional[TokenSource] = None,
        transport: Optional[httpx.AsyncBaseTransport] = None,
        locations: Optional[LocationStore] = None,
    ) -> None:
        """Remember how to reach the account; nothing is read or called here."""
        self._settings = settings
        self._limits = limits
        self._tokens = tokens or TokenSource(
            settings.credentials_path,
            sign_in=settings.sign_in,
            timeout_seconds=limits.sign_in_timeout_seconds,
            request_timeout_seconds=limits.request_timeout_seconds,
        )
        self._client = ComputeClient(
            self._tokens, timeout_seconds=limits.request_timeout_seconds,
            page_size=limits.page_size, transport=transport,
        )
        self._locations = locations or LocationStore()

    # ------------------------------------------------------------------
    # The contract
    # ------------------------------------------------------------------

    async def list_servers(self) -> ServerListing:
        projects = self._require_projects()
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self._limits.listing_timeout_seconds
        # A failed sign-in fails the listing as a whole, not once per project.
        await self._tokens.token()
        async with self._client.session() as http:
            results = await each_project(
                projects,
                lambda project: self._client.aggregated_instances(http, project),
                parallel=self._limits.max_parallel_projects,
                timeout_seconds=deadline - loop.time(),
            )
        return self._listing(results)

    async def server_state(self, native_id: str) -> str:
        async def read(http: httpx.AsyncClient, location: Location) -> str:
            found = await self._client.get_instance(http, location, fields="status")
            return state_of(found.get("status"))

        return await self._on_server(native_id, read)

    async def power(self, native_id: str, action: PowerAction) -> None:
        async def act(http: httpx.AsyncClient, location: Location) -> None:
            call = await self._call_for(http, location, action)
            operation = await self._client.post_action(http, location, call)
            await self._watch(http, location, operation)

        await self._on_server(native_id, act)

    async def check(self) -> ConnectionReport:
        """Try the account out, for Settings. Never raises."""
        return await check_account(self._settings, self._limits, self._tokens, self._client)

    # ------------------------------------------------------------------
    # Listing
    # ------------------------------------------------------------------

    def _require_projects(self) -> Tuple[str, ...]:
        if not self._settings.project_ids:
            raise GcpError(
                ErrorCode.INVALID_SETTINGS,
                "No project is set for this Google Cloud account. Add a project ID "
                "in Settings.",
                reason=GcpReason.NO_PROJECTS,
            )
        return self._settings.project_ids

    def _listing(self, results: Mapping[str, Union[ProjectListing, GcpError]]) -> ServerListing:
        """One listing out of every project's answer.

        Raises:
            GcpError: Every project failed, or nothing was read and something
                went unanswered: an empty list would hide the cached servers.
        """
        servers: List[ServerRecord] = []
        problems: List[ListingProblem] = []
        places: Dict[str, Location] = {}
        unanswered: List[GcpError] = []
        partly_read: Set[str] = set()
        for project, result in results.items():
            if isinstance(result, GcpError):
                partly_read.add(project)
                problems.append(ListingProblem(
                    project_name(self._settings.project_ids, project),
                    result.code, result.message,
                ))
                if result.reason not in _DEFINITE_REASONS:
                    unanswered.append(result)
                continue
            for zone in unread_zones(result.unread, self._settings.zones):
                partly_read.add(project)
                problems.append(ListingProblem(
                    f"{project}/{zone}", ErrorCode.PROVIDER_UNAVAILABLE,
                    "Google Cloud could not read this zone.",
                ))
                unanswered.append(_unread_zone(project))
            self._add_servers(result, servers, places, problems)
        failures = [result for result in results.values() if isinstance(result, GcpError)]
        if len(failures) == len(results):
            raise failures[0]
        if unanswered and not servers:
            raise unanswered[0]
        self._locations.replace(places, keep=partly_read)
        return ServerListing(tuple(servers), not unanswered, tuple(problems))

    def _add_servers(
        self, listing: ProjectListing, servers: List[ServerRecord],
        places: Dict[str, Location], problems: List[ListingProblem],
    ) -> None:
        for instance in listing.instances:
            zone = zone_of(instance)
            if not in_zones(zone, self._settings.zones):
                continue
            record = to_record(
                instance, project=listing.project,
                default_username=self._settings.default_username,
            )
            if record is None:
                problems.append(ListingProblem(
                    listing.project, ErrorCode.INTERNAL,
                    "A server with an invalid id is not listed.",
                ))
                continue
            servers.append(record)
            places[record.id] = Location(listing.project, zone, record.id)

    # ------------------------------------------------------------------
    # One server
    # ------------------------------------------------------------------

    async def _on_server(
        self, native_id: str,
        act: Callable[[httpx.AsyncClient, Location], Awaitable[_Result]],
    ) -> _Result:
        """Run *act* where the server is.

        A remembered place can be out of date, so a server missing there is
        searched for before it is called gone.
        """
        projects = self._require_projects()
        if not re.fullmatch(INSTANCE_ID_RE, native_id):
            raise _gone()
        async with self._client.session() as http:
            known = self._locations.get(native_id)
            if known is not None and known.project in projects:
                try:
                    return await act(http, known)
                except GcpError as exc:
                    if exc.reason is not GcpReason.SERVER_NOT_FOUND:
                        raise
                    self._locations.forget(native_id)
            return await act(http, await self._search(http, native_id))

    async def _search(self, http: httpx.AsyncClient, native_id: str) -> Location:
        """Look for the server in every project, stopping where it is found.

        Raises:
            GcpError: It was not found. When a project or a zone could not be
                read, that failure, since the server may well be there.
        """
        await self._tokens.token()
        results = await each_project(
            self._settings.project_ids,
            lambda project: self._client.aggregated_instances(
                http, project, fields=LOCATE_FIELDS
            ),
            parallel=self._limits.max_parallel_projects,
            timeout_seconds=self._limits.listing_timeout_seconds,
            stop=lambda listing: native_id in self._places(listing),
        )
        places: Dict[str, Location] = {}
        failures: List[GcpError] = []
        for project, result in results.items():
            if isinstance(result, GcpError):
                failures.append(result)
                continue
            places.update(self._places(result))
            if unread_zones(result.unread, self._settings.zones):
                failures.append(_unread_zone(project))
        self._locations.add(places)
        if native_id in places:
            return places[native_id]
        if failures:
            # No answer is the likelier reason than a lasting one elsewhere.
            raise min(failures, key=lambda failure: failure.reason in _DEFINITE_REASONS)
        raise _gone()

    def _places(self, listing: ProjectListing) -> Dict[str, Location]:
        places: Dict[str, Location] = {}
        for instance in listing.instances:
            native, zone = instance_id(instance), zone_of(instance)
            if native is not None and in_zones(zone, self._settings.zones):
                places[native] = Location(listing.project, zone, native)
        return places

    # ------------------------------------------------------------------
    # Power
    # ------------------------------------------------------------------

    async def _call_for(
        self, http: httpx.AsyncClient, location: Location, action: PowerAction,
    ) -> str:
        """The API method for *action*; a suspended server resumes, not starts."""
        if action is not PowerAction.START:
            return _ACTIONS[action]
        found = await self._client.get_instance(http, location, fields="status")
        return "resume" if found.get("status") == "SUSPENDED" else "start"

    async def _watch(
        self, http: httpx.AsyncClient, location: Location, operation: Mapping[str, Any],
    ) -> None:
        """Wait a moment for the operation, to report what Google refuses late.

        Raises:
            GcpError: The operation ended in an error.
        """
        if operation.get("status") != "DONE":
            name = operation.get("name")
            finished = await self._client.wait_operation(
                http, location, name if isinstance(name, str) else "",
                timeout_seconds=self._limits.operation_wait_seconds,
            )
            if finished is None:
                return
            operation = finished
        if operation.get("error"):
            # Worded and cleaned like any other refusal of a power call.
            raise from_response(
                400, {"error": {"message": _operation_message(operation["error"])}}, {},
                project=location.project, call=CALL_POWER,
            )


def _operation_message(error: Any) -> Any:
    entries = error.get("errors") if isinstance(error, Mapping) else None
    first = entries[0] if isinstance(entries, list) and entries else None
    if not isinstance(first, Mapping):
        return None
    return first.get("message") or first.get("code")


def _unread_zone(project: str) -> GcpError:
    return GcpError(
        ErrorCode.PROVIDER_UNAVAILABLE,
        f"Google Cloud could not read every zone of project {project}.",
        reason=GcpReason.UNREACHABLE, detail={"project": project},
    )


def _gone() -> GcpError:
    return GcpError(ErrorCode.NOT_FOUND, _SERVER_GONE, reason=GcpReason.SERVER_NOT_FOUND)
