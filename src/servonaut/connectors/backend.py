"""A connector's account as a provider backend.

It turns the contract's three operations into connector calls. A record's
fields are cut and cleaned here; whether a record can be used is decided by the
checks every provider's listing goes through (``providers.contract``).
"""

from __future__ import annotations

import json
import time
from itertools import islice
from typing import (
    Any,
    Callable,
    Dict,
    FrozenSet,
    List,
    Mapping,
    Optional,
    Protocol,
    Sequence,
)

from servonaut.connectors.errors import NoAnswer, error_code, hiding, shown, without
from servonaut.connectors.launch import LaunchError, LaunchSpec
from servonaut.connectors.limits import HostLimits
from servonaut.connectors.rules import FORBIDDEN_IN_TEXT
from servonaut.connectors.store import StoreError
from servonaut.connectors.text import outside_text
from servonaut.providers.contract import (
    SERVER_STATES,
    ErrorCode,
    ListingProblem,
    PowerAction,
    ProviderError,
    ServerListing,
    ServerRecord,
)

# The contract's lengths. A name, type or region is cut to its length; the
# other fields are kept one longer, so that the record's check still sees it.
_CUT = {"name": 255, "type": 128, "region": 128}
_REFUSE_ABOVE = {
    "id": 512, "state": 128, "public_ip": 128, "private_ip": 128,
    "hostname": 253, "ssh_username": 64,
}
_AS_IS = ("id", "hostname", "ssh_username")
_MAX_TAGS = 100
_TAGS_LOOKED_AT = 2 * _MAX_TAGS
# Raw characters read for each one kept, for what cleaning takes out.
_RAW_PER_KEPT = 4
_TAG_KEY_MAX = 512
_TAG_VALUE_MAX = 1024
_SCOPE_MAX = 128
_OUTCOME_UNKNOWN = (
    "{title} did not answer, so it is not known whether the {action} worked. "
    "Refresh the list and look at the server's state before you do anything else."
)


class ConnectorCaller(Protocol):
    """What runs a call: the connector host."""

    async def call(
        self, spec: LaunchSpec, tool: str, arguments: Dict[str, Any], timeout: float,
    ) -> dict: ...


class LaunchRefused(ProviderError):
    """The connector can't be started for this account.

    Attributes:
        launch_code: :attr:`LaunchError.code`.
    """

    def __init__(self, error: LaunchError) -> None:
        super().__init__(ErrorCode.INVALID_SETTINGS, str(error))
        self.launch_code = error.code


def _tags(value: Any, hidden: Sequence[str]) -> Any:
    """At most the contract's tags; False for what makes the record unusable."""
    if not isinstance(value, dict):
        return False
    tags: Dict[str, str] = {}
    for key, text in islice(value.items(), _TAGS_LOOKED_AT):
        if len(tags) >= _MAX_TAGS:
            break
        if not isinstance(key, str) or not isinstance(text, str):
            return False
        # Too long is left out before any work is done on it.
        if len(key) <= _TAG_KEY_MAX and len(text) <= _TAG_VALUE_MAX:
            name = without(key, hidden, _TAG_KEY_MAX, _TAG_KEY_MAX)
            tags[name] = without(text, hidden, _TAG_VALUE_MAX, _TAG_VALUE_MAX)
    return tags


def _field(name: str, value: Any, hidden: Sequence[str]) -> Any:
    if name == "tags":
        return _tags(value, hidden)
    if isinstance(value, (dict, list)):
        return False  # not a value of any field, and of any size
    if not isinstance(value, str):
        return value
    if name in _CUT:
        return without(value, hidden, _CUT[name], _CUT[name] * _RAW_PER_KEPT)
    value = value[:_REFUSE_ABOVE.get(name, 0) + 1]
    # These are used as they are, so a secret can't be taken out of one. An id
    # that hides something is refused too: two servers would look alike.
    if name in _AS_IS and any(needle in value for needle in hidden):
        return False
    if name == "id" and FORBIDDEN_IN_TEXT.search(value):
        return False
    return "unknown" if name == "state" and value not in SERVER_STATES else value


def _record(entry: Any, hidden: Sequence[str]) -> ServerRecord:
    """The known fields of *entry*, each of a bounded size."""
    known = (*_CUT, *_REFUSE_ABOVE, "ssh_port", "tags")
    values = entry if isinstance(entry, dict) else {}
    return ServerRecord.from_mapping({
        name: _field(name, values[name], hidden)
        for name in known if values.get(name) is not None
    })


def _unreadable(title: str, what: str) -> ProviderError:
    return ProviderError(ErrorCode.INTERNAL, f"{title} sent {what}.")


class _Listing:
    """The pages of one listing, put together within the limits."""

    def __init__(self, title: str, spec: LaunchSpec, limits: HostLimits) -> None:
        self._title = title
        self._spec = spec
        self._limits = limits
        self._cursors: set = set()
        self._servers: List[ServerRecord] = []
        self._problems: List[ListingProblem] = []
        self._complete = True
        self._bytes = 0
        self._hidden = hiding(spec.secrets)
        for notice in spec.notices:
            self.report(ErrorCode.INVALID_SETTINGS, notice)

    def report(self, code: ErrorCode, message: str, scope: str = "") -> None:
        if len(self._problems) < self._limits.max_listing_problems:
            self._problems.append(ListingProblem(scope, code, message))

    def add(self, page: Mapping[str, Any]) -> Optional[str]:
        """Take one page in; the cursor of the next one, if there is one."""
        self._count(page)
        servers = page.get("servers")
        if not isinstance(servers, list):
            raise _unreadable(self._title, "a page without a list of servers")
        total = len(self._servers) + len(servers)
        if (
            len(servers) > self._limits.max_page_servers
            or total > self._limits.max_listing_servers
        ):
            raise _unreadable(self._title, "more servers than the app accepts")
        self._servers.extend(_record(entry, self._hidden) for entry in servers)
        self._add_problems(page.get("problems"))
        self._complete = self._complete and page.get("complete") is True
        return self._next_cursor(page.get("next_cursor"))

    def _count(self, page: Mapping[str, Any]) -> None:
        """The pages may be only so large together."""
        text = json.dumps(page, ensure_ascii=False, separators=(",", ":"))
        self._bytes += len(text.encode("utf-8", "surrogatepass"))
        if self._bytes > self._limits.max_listing_bytes:
            raise _unreadable(self._title, "more data than the app accepts")

    def _add_problems(self, problems: Any) -> None:
        """Only as many entries are read as there is room to keep."""
        room = max(self._limits.max_listing_problems - len(self._problems), 0)
        for problem in problems[:room] if isinstance(problems, list) else []:
            if not isinstance(problem, dict):
                continue
            scope = shown(problem.get("scope"), self._spec.secrets)
            message = shown(problem.get("message"), self._spec.secrets)
            self.report(
                error_code(problem.get("code")), message, outside_text(scope, _SCOPE_MAX),
            )

    def _next_cursor(self, cursor: Any) -> Optional[str]:
        if cursor is None:
            return None
        usable = isinstance(cursor, str) and 0 < len(cursor) <= self._limits.max_cursor_chars
        if not usable or cursor in self._cursors:
            raise _unreadable(self._title, "a page cursor that can't be followed")
        self._cursors.add(cursor)
        return cursor

    def result(self) -> ServerListing:
        return ServerListing(tuple(self._servers), self._complete, tuple(self._problems))


def read_first_page(
    spec: LaunchSpec, limits: HostLimits, page: Mapping[str, Any],
) -> ServerListing:
    """One page, read as a listing's pages are; for the test of an account."""
    listing = _Listing(spec.manifest.title, spec, limits)
    listing.add(page)
    return listing.result()


class ConnectorBackend:
    """One account of one connector (a ``ProviderBackend``)."""

    def __init__(
        self, title: str, spec_factory: Callable[[], LaunchSpec],
        capabilities: FrozenSet[str], limits: HostLimits, caller: ConnectorCaller,
        rows_outdated: Callable[[], bool] = lambda: False,
    ) -> None:
        self._title = title
        self._spec_factory = spec_factory
        self._capabilities = capabilities
        self._limits = limits
        self._caller = caller
        #: Read by the cache: saved rows of a stopped connector are not fresh.
        self.rows_outdated = rows_outdated

    def _spec(self, capability: str) -> LaunchSpec:
        if capability not in self._capabilities:
            raise ProviderError(ErrorCode.UNSUPPORTED, f"{self._title} can't do this.")
        try:
            return self._spec_factory()
        except LaunchError as exc:
            raise LaunchRefused(exc) from None
        except StoreError as exc:
            raise ProviderError(ErrorCode.INVALID_SETTINGS, str(exc)) from None

    def _failure(self, spec: LaunchSpec, exc: ProviderError, message: str = "") -> ProviderError:
        """*exc* with what was left out of the start, which may be its cause."""
        text = " ".join([message or exc.message, *spec.notices])
        return ProviderError(exc.code, text, retry_after_seconds=exc.retry_after_seconds)

    async def list_servers(self) -> ServerListing:
        """All pages, or a failure: a part of them is never given out."""
        spec = self._spec("list")
        listing = _Listing(self._title, spec, self._limits)
        deadline = time.monotonic() + self._limits.listing_timeout_seconds
        cursor: Optional[str] = None
        for page_number in range(self._limits.max_listing_pages):
            if page_number:
                self._check_unchanged(spec)
            try:
                page = await self._page(spec, cursor, deadline)
            except ProviderError as exc:
                raise self._failure(spec, exc) from None
            cursor = listing.add(page)
            if cursor is None:
                return listing.result()
        raise _unreadable(self._title, "more pages than the app accepts")

    def _check_unchanged(self, spec: LaunchSpec) -> None:
        """Before a later page: the account is still what the first one had.

        With the old settings the host would start the old process again.
        """
        if self._spec("list").fingerprint != spec.fingerprint:
            raise ProviderError(
                ErrorCode.CONFLICT,
                "The account's settings changed while its servers were listed. "
                "Refresh the list.",
            )

    async def _page(self, spec: LaunchSpec, cursor: Optional[str], deadline: float) -> dict:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ProviderError(
                ErrorCode.PROVIDER_UNAVAILABLE,
                f"Listing the servers of {self._title} took too long.",
            )
        arguments = {} if cursor is None else {"cursor": cursor}
        timeout = min(self._limits.call_timeout_seconds, remaining)
        return await self._caller.call(spec, "servonaut_list_servers", arguments, timeout)

    async def server_state(self, native_id: str) -> str:
        spec = self._spec("state")
        try:
            answer = await self._caller.call(
                spec, "servonaut_server_state", {"id": native_id},
                self._limits.call_timeout_seconds,
            )
        except ProviderError as exc:
            raise self._failure(spec, exc) from None
        state = answer.get("state")
        if not isinstance(state, str):
            raise _unreadable(self._title, "no state")
        return state if state in SERVER_STATES else "unknown"

    async def power(self, native_id: str, action: PowerAction) -> None:
        """Ask for *action* once; a lost answer is reported, never retried."""
        spec = self._spec(f"power.{action.value}")
        unknown = _OUTCOME_UNKNOWN.format(title=self._title, action=action.value)
        try:
            answer = await self._caller.call(
                spec, "servonaut_power", {"id": native_id, "action": action.value},
                self._limits.power_timeout_seconds,
            )
        except NoAnswer as exc:
            raise self._failure(spec, exc, unknown) from None
        except ProviderError as exc:
            raise self._failure(spec, exc) from None
        if answer.get("accepted") is not True:
            raise self._failure(spec, ProviderError(ErrorCode.INTERNAL, unknown))
