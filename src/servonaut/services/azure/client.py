"""The few Azure management API calls Servonaut makes.

Every failure is raised as an
:class:`~servonaut.services.azure.errors.AzureError`. A client keeps no
connection: the caller opens a session per operation, as the CLI may run
several event loops in one process.

The token is sent to the origin of the management address only, also when an
answer names a next page or an operation elsewhere, and no redirect is
followed. Nothing is logged here: every address names a subscription.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import re
from dataclasses import dataclass
from typing import (
    Any,
    AsyncIterator,
    Dict,
    List,
    Mapping,
    Optional,
    Protocol,
    Sequence,
    Set,
    Tuple,
)
from urllib.parse import quote

import httpx

from servonaut.config.azure_accounts import AzureAccountSettings
from servonaut.providers.contract import ErrorCode
from servonaut.services.azure.auth import TokenSource
from servonaut.services.azure.endpoints import (
    AUTHORIZATION_API_VERSION,
    COMPUTE_API_VERSION,
    RESOURCE_GRAPH_API_VERSION,
    SUBSCRIPTIONS_API_VERSION,
    arm_url,
    same_origin,
)
from servonaut.services.azure.errors import (
    CALL_CHECK,
    CALL_LIST,
    CALL_POWER,
    CALL_READ,
    AzureError,
    AzureReason,
    azure_error,
    from_response,
    from_transport,
    tenant_is_ignored,
)
from servonaut.services.azure.locations import Place, checked_place
from servonaut.services.cloud_common.transport_errors import retry_after_header
from servonaut.utils.endpoints import EndpointOverrideError

POWER_ACTIONS = ("start", "deallocate", "restart")

# Sizes and counts no real answer reaches; they keep a broken or hostile one
# from filling the memory or running for ever.
_MAX_BODY_BYTES = 16 * 1024 * 1024
_MAX_SESSION_BYTES = 128 * 1024 * 1024
_MAX_PAGES = 1000
# How many subscriptions one Resource Graph request may name.
_MAX_SUBSCRIPTIONS_PER_QUERY = 1000
# Pauses between looks at an operation that is still running.
_FIRST_POLL_PAUSE_SECONDS = 0.2
_LONGEST_POLL_PAUSE_SECONDS = 1.0

_SCOPE_RE = re.compile(r"/subscriptions/([^/]+)(?:/resourceGroups/([^/]+))?")
_RESET_RE = re.compile(r"(\d{1,2}):(\d{2}):(\d{2})")
# A poll answered with one of these says nothing about the operation.
_NOT_WATCHABLE = frozenset((401, 403, 404))
# What a failed operation reports even with a status that would say otherwise.
_OPERATION_FAILURES = frozenset((AzureReason.NO_CAPACITY, AzureReason.SUBSCRIPTION_DISABLED))
_NO_ANSWER = frozenset((AzureReason.TIMEOUT, AzureReason.UNREACHABLE))


class ClientLimits(Protocol):
    """The configured limits this client keeps to."""

    request_timeout_seconds: float
    listing_timeout_seconds: float
    page_size: int


@dataclass(frozen=True)
class _Reply:
    status: int
    body: Any
    headers: Mapping[str, str]


class ArmClient:
    """Requests to the management API, signed with one account's token."""

    def __init__(
        self, settings: AzureAccountSettings, limits: ClientLimits, tokens: TokenSource, *,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ) -> None:
        self._settings = settings
        self._limits = limits
        self._tokens = tokens
        self._transport = transport

    @contextlib.asynccontextmanager
    async def session(self) -> AsyncIterator["ArmSession"]:
        """A connection for one operation.

        Raises:
            AzureError: The cloud or the address cannot be used.
        """
        base = self._base_url()
        try:
            http = httpx.AsyncClient(
                timeout=self._limits.request_timeout_seconds, transport=self._transport,
                follow_redirects=False,
            )
        except (OSError, ValueError, ImportError) as exc:  # a broken proxy or CA setting
            raise from_transport(exc) from None
        async with http:
            yield ArmSession(self._settings, self._limits, self._tokens, http, base)

    def _base_url(self) -> str:
        try:
            return arm_url(self._settings.cloud)
        except EndpointOverrideError as exc:
            raise from_transport(exc) from None
        except ValueError as exc:
            raise AzureError(
                ErrorCode.INVALID_SETTINGS, str(exc), reason=AzureReason.SETTINGS_PROBLEM,
            ) from None


class ArmSession:
    """The calls of one operation; get one from :meth:`ArmClient.session`."""

    def __init__(
        self, settings: AzureAccountSettings, limits: ClientLimits, tokens: TokenSource,
        http: httpx.AsyncClient, base_url: str,
    ) -> None:
        self._settings = settings
        self._limits = limits
        self._tokens = tokens
        self._http = http
        self._base = base_url
        self._received = 0

    async def subscriptions(self, *, deadline: Optional[float] = None) -> List[Dict[str, Any]]:
        """Every subscription the login can see.

        Args:
            deadline: The event loop time by which all pages must be there.
        """
        url = f"{self._base}/subscriptions?api-version={SUBSCRIPTIONS_API_VERSION}"
        return await self._collection(url, call=CALL_LIST, deadline=deadline or self._deadline())

    async def graph_rows(
        self, query: str, subscriptions: Sequence[str], *, deadline: float,
    ) -> Tuple[Dict[str, Any], ...]:
        """Every row of a Resource Graph query over *subscriptions*.

        All or nothing: a page that cannot be read fails the whole query.

        Args:
            deadline: The event loop time by which all pages must be there.
        """
        rows: List[Dict[str, Any]] = []
        wait: Optional[float] = None
        for start in range(0, len(subscriptions), _MAX_SUBSCRIPTIONS_PER_QUERY):
            batch = list(subscriptions[start:start + _MAX_SUBSCRIPTIONS_PER_QUERY])
            token: Optional[str] = None
            seen: Set[str] = set()
            while True:
                await self._await_quota(wait, deadline)
                reply = await self._graph_page(query, batch, token, deadline)
                page, token = _graph_page_content(reply.body)
                rows.extend(page)
                wait = _quota_wait(reply.headers)
                if token is None:
                    break
                _note_page(token, seen)
        return tuple(rows)

    async def vm(self, place: Place) -> Mapping[str, Any]:
        """The virtual machine with its instance view."""
        url = (
            f"{self._vm_url(place)}?api-version={COMPUTE_API_VERSION}&$expand=instanceView"
        )
        reply = await self._request(
            "GET", url, call=CALL_READ, subscription=place.subscription,
        )
        if not isinstance(reply.body, Mapping):
            raise _bad_answer()
        return reply.body

    async def vm_action(self, place: Place, action: str) -> Optional[str]:
        """Ask for *action*; the address of its operation, when one is named.

        It is sent once. A refused token, a limit, a timeout or a lost
        connection is raised and never retried: a restart sent twice restarts
        twice. After no answer the action may or may not have been accepted.

        Raises:
            ValueError: *action* is not one of ``POWER_ACTIONS``.
        """
        if action not in POWER_ACTIONS:
            raise ValueError("Not a power action.")
        url = f"{self._vm_url(place)}/{action}?api-version={COMPUTE_API_VERSION}"
        reply = await self._request(
            "POST", url, call=CALL_POWER, subscription=place.subscription, resend=False,
        )
        if reply.status != 202:
            return None
        return reply.headers.get("azure-asyncoperation") or reply.headers.get("location")

    async def wait_operation(self, url: str, *, wait_seconds: float) -> None:
        """Watch an accepted action for at most *wait_seconds*.

        Returning means that no failure was seen: the operation succeeded, is
        still running, or cannot be watched.

        Raises:
            AzureError: The operation failed, or its address is not one the
                token may go to. The action was accepted either way.
        """
        if not same_origin(url, self._base):
            raise _bad_answer()
        deadline = asyncio.get_running_loop().time() + wait_seconds
        try:
            failure = await asyncio.wait_for(self._watch(url, deadline), wait_seconds)
        except asyncio.TimeoutError:
            return
        if failure is not None:
            raise failure

    async def permissions(
        self, scope: str, *, deadline: Optional[float] = None,
    ) -> List[Dict[str, Any]]:
        """What the login may do at a subscription or resource group.

        Args:
            deadline: The event loop time by which all pages must be there.

        Raises:
            ValueError: *scope* is neither of the two.
        """
        found = _SCOPE_RE.fullmatch(scope)
        if found is None or checked_place(found[1], found[2] or "any", "any") is None:
            raise ValueError("Not a subscription or resource group scope.")
        path = "/".join(quote(part, safe="") for part in scope.strip("/").split("/"))
        url = (
            f"{self._base}/{path}/providers/Microsoft.Authorization/permissions"
            f"?api-version={AUTHORIZATION_API_VERSION}"
        )
        return await self._collection(
            url, call=CALL_CHECK, deadline=deadline or self._deadline(),
            subscription=found[1],
        )

    async def _collection(
        self, url: str, *, call: str, deadline: float, subscription: str = "",
    ) -> List[Dict[str, Any]]:
        """The entries of a paged ``value`` list."""
        entries: List[Dict[str, Any]] = []
        seen = {url}
        while True:
            reply = await self._request(
                "GET", url, call=call, deadline=deadline, subscription=subscription,
            )
            body = reply.body if isinstance(reply.body, Mapping) else {}
            value = body.get("value")
            if not isinstance(value, list):
                raise _bad_answer()
            entries.extend(entry for entry in value if isinstance(entry, dict))
            url = body.get("nextLink")
            if not url:
                return entries
            _note_page(url, seen)

    async def _graph_page(
        self, query: str, subscriptions: List[str], skip_token: Optional[str], deadline: float,
    ) -> _Reply:
        options: Dict[str, Any] = {
            "$top": self._limits.page_size, "resultFormat": "objectArray",
        }
        if skip_token is not None:
            options["$skipToken"] = skip_token
        url = (
            f"{self._base}/providers/Microsoft.ResourceGraph/resources"
            f"?api-version={RESOURCE_GRAPH_API_VERSION}"
        )
        return await self._request(
            "POST", url, call=CALL_LIST, deadline=deadline,
            subscription=subscriptions[0] if len(subscriptions) == 1 else "",
            body={"subscriptions": subscriptions, "query": query, "options": options},
        )

    async def _await_quota(self, wait: Optional[float], deadline: float) -> None:
        """Sit out a spent query quota, if the time limit allows it."""
        if wait is None:
            return
        if asyncio.get_running_loop().time() + wait >= deadline:
            raise azure_error(AzureReason.RATE_LIMITED, retry_after_seconds=wait)
        await asyncio.sleep(wait)

    async def _request(
        self, method: str, url: str, *, call: str, deadline: Optional[float] = None,
        subscription: str = "", body: Any = None, resend: bool = True,
    ) -> _Reply:
        """A successful answer, or the error it stands for."""
        reply = await self._exchange(method, url, deadline or self._deadline(), body, resend)
        if 200 <= reply.status < 300:
            return reply
        if 300 <= reply.status < 400:
            raise _bad_answer()
        raise self._refusal(reply, call, subscription)

    async def _exchange(
        self, method: str, url: str, deadline: float, body: Any, resend: bool,
    ) -> _Reply:
        """Send, and with *resend* once more after a 401 and after a 429."""
        forgotten = False
        may_wait = resend
        while True:
            reply, token = await self._send(method, url, deadline, body)
            if reply.status == 401 and not forgotten:
                await self._discard(token)
                forgotten = True
                if resend:
                    continue
            elif reply.status == 429 and may_wait:
                pause = retry_after_header(reply.headers)
                if pause is not None and asyncio.get_running_loop().time() + pause < deadline:
                    may_wait = False
                    await asyncio.sleep(pause)
                    continue
            return reply

    async def _send(
        self, method: str, url: str, deadline: float, body: Any,
    ) -> Tuple[_Reply, str]:
        """One request; also the token it carried."""
        if not same_origin(url, self._base):
            raise _bad_answer()
        token = await self._before(deadline, self._tokens.token())
        attempt = self._round_trip(method, url, token, body)
        reply = await self._before(
            deadline, attempt, self._limits.request_timeout_seconds,
        )
        return reply, token

    async def _before(
        self, deadline: float, awaitable: Any, limit: Optional[float] = None,
    ) -> Any:
        """The result of *awaitable*, if it comes in time.

        The limit is on the whole call: httpx only limits each read, so a
        trickling answer would otherwise never end.
        """
        remaining = deadline - asyncio.get_running_loop().time()
        if limit is not None:
            remaining = min(remaining, limit)
        try:
            return await asyncio.wait_for(awaitable, max(0.0, remaining))
        except asyncio.TimeoutError:
            raise azure_error(AzureReason.TIMEOUT) from None

    async def _round_trip(self, method: str, url: str, token: str, body: Any) -> _Reply:
        headers = {"Authorization": f"Bearer {token}"}
        options = {} if body is None else {"json": body}
        try:
            async with self._http.stream(method, url, headers=headers, **options) as response:
                content = await self._read(response)
                return _Reply(response.status_code, _decoded(content), response.headers)
        except (httpx.HTTPError, httpx.InvalidURL, OSError) as exc:
            failure = from_transport(exc)
        # Raised out here: the library's error holds the request and its token.
        raise failure

    async def _read(self, response: httpx.Response) -> Optional[bytes]:
        """The body; None for one too large, which only an error may have."""
        content = bytearray()
        async for chunk in response.aiter_bytes():
            content += chunk
            self._received += len(chunk)
            if len(content) > _MAX_BODY_BYTES or self._received > _MAX_SESSION_BYTES:
                if response.is_success:
                    raise _bad_answer()
                return None
        return bytes(content)

    async def _discard(self, token: str) -> None:
        """Forget *token*, unless another request has already replaced it."""
        if await self._tokens.token() == token:
            self._tokens.forget()

    async def _watch(self, url: str, deadline: float) -> Optional[AzureError]:
        """Why the operation failed; None when no failure can be seen."""
        pause = _FIRST_POLL_PAUSE_SECONDS
        while True:
            try:
                reply = await self._exchange("GET", url, deadline, None, True)
            except AzureError as exc:
                if exc.reason not in _NO_ANSWER:
                    return None
            else:
                finished, failure = self._outcome(reply)
                if finished:
                    return failure
                asked = retry_after_header(reply.headers)
                pause = pause if asked is None else asked
            pause = min(max(pause, _FIRST_POLL_PAUSE_SECONDS), _LONGEST_POLL_PAUSE_SECONDS)
            await asyncio.sleep(pause)
            pause *= 2

    def _outcome(self, reply: _Reply) -> Tuple[bool, Optional[AzureError]]:
        """Whether a poll answer ends the watch, and with which failure."""
        state = reply.body.get("status") if isinstance(reply.body, Mapping) else None
        if reply.status == 202:
            return False, None
        if 200 <= reply.status < 300:
            if state in ("Failed", "Canceled"):
                return True, self._refusal(reply, CALL_POWER, "")
            return (not isinstance(state, str) or state == "Succeeded"), None
        failure = self._refusal(reply, CALL_POWER, "")
        if failure.reason in _OPERATION_FAILURES:
            return True, failure
        if reply.status == 429 or reply.status >= 500:
            return False, None  # busy or broken for the moment: look again
        if reply.status < 400 or reply.status in _NOT_WATCHABLE:
            return True, None
        # An operation polled by its Location answers with its own failure.
        return True, failure

    def _refusal(self, reply: _Reply, call: str, subscription: str) -> AzureError:
        return from_response(
            reply.status, reply.body, reply.headers, call=call, subscription=subscription,
            tenant_ignored=tenant_is_ignored(self._settings.sign_in, self._settings.tenant_id),
        )

    def _vm_url(self, place: Place) -> str:
        if checked_place(place.subscription, place.resource_group, place.name) is None:
            raise _bad_answer()
        subscription, group, name = (
            quote(part, safe="")
            for part in (place.subscription, place.resource_group, place.name)
        )
        return (
            f"{self._base}/subscriptions/{subscription}/resourceGroups/{group}"
            f"/providers/Microsoft.Compute/virtualMachines/{name}"
        )

    def _deadline(self) -> float:
        return asyncio.get_running_loop().time() + self._limits.listing_timeout_seconds


def _decoded(content: Optional[bytes]) -> Any:
    if not content:
        return None
    try:
        return json.loads(content)
    except (ValueError, RecursionError):
        return None


def _graph_page_content(body: Any) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    """The rows of one page and the token of the next one."""
    if not isinstance(body, Mapping) or not isinstance(body.get("data"), list):
        raise _bad_answer()
    token = body.get("$skipToken") or None
    if token is None and str(body.get("resultTruncated")).lower() == "true":
        raise _bad_answer()  # there is more, and no way to get it
    return [row for row in body["data"] if isinstance(row, dict)], token


def _note_page(address: Any, seen: Set[str]) -> None:
    """Record the next page's token or link; one already seen would never end."""
    if not isinstance(address, str) or address in seen or len(seen) >= _MAX_PAGES:
        raise _bad_answer()
    seen.add(address)


def _quota_wait(headers: Mapping[str, str]) -> Optional[float]:
    """How long until the query quota is back, when the answer says it is spent."""
    if headers.get("x-ms-user-quota-remaining", "").strip() != "0":
        return None
    found = _RESET_RE.fullmatch(headers.get("x-ms-user-quota-resets-after", "").strip())
    if found is None:
        return None
    hours, minutes, seconds = (int(part) for part in found.groups())
    return float(hours * 3600 + minutes * 60 + seconds)


def _bad_answer() -> AzureError:
    return azure_error(AzureReason.BAD_ANSWER)
