"""One account of a contract provider, with its cache.

:class:`CachedProvider` gives a backend the inventory surface the built-in
provider services have (``fetch_instances_cached``, ``get_cached_instances``,
``last_fetch_error`` ...), so account fleets and every surface above them use
it unchanged.

``servonaut.services.accounts`` imports the provider descriptors, so what this
module needs from the services package is imported inside methods.
"""

from __future__ import annotations

import asyncio
import json
import logging
from datetime import datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any, FrozenSet, List, Mapping, Optional, Sequence

from servonaut.providers import rows
from servonaut.providers.contract import (
    SERVER_STATES,
    ErrorCode,
    ListingProblem,
    PowerAction,
    ProviderBackend,
    ProviderError,
    ServerListing,
    check_listing,
)
from servonaut.providers.descriptors import title_for
from servonaut.providers.scrub import scrub, secret_values

if TYPE_CHECKING:
    from servonaut.services.accounts.listing_record import ListingRecord

logger = logging.getLogger(__name__)


def _not_every_server(provider: str) -> str:
    return "Not every {provider} server could be listed.".format(provider=provider)


def _one_left_out(provider: str, problem: str) -> str:
    return "One {provider} server was left out of the list. {problem}".format(
        provider=provider, problem=problem,
    )


def _several_left_out(provider: str, count: int, problem: str) -> str:
    return (
        "{count} {provider} servers were left out of the list. "
        "The first problem: {problem}"
    ).format(count=count, provider=provider, problem=problem)


def _only_entry_rejected(provider: str, problem: str) -> str:
    return (
        "No {provider} server could be listed, because the only entry was rejected. "
        "{problem}"
    ).format(provider=provider, problem=problem)


def _all_entries_rejected(provider: str, count: int, problem: str) -> str:
    return (
        "No {provider} server could be listed, because all {count} entries were rejected. "
        "The first problem: {problem}"
    ).format(provider=provider, count=count, problem=problem)


class CachedProvider:
    """A backend's servers, cached on disk, plus its power actions."""

    def __init__(
        self,
        family: str,
        backend: ProviderBackend,
        *,
        cache_path: Path,
        cache_ttl_seconds: float,
        capabilities: FrozenSet[str],
        secrets: Sequence[str] = (),
    ) -> None:
        self.family = family
        self.capabilities = frozenset(capabilities)
        self._backend = backend
        self._cache_path = Path(cache_path).expanduser()
        self._cache_ttl_seconds = cache_ttl_seconds
        self._secrets = secret_values(secrets)
        # Why the last refresh could not be trusted, or None after a clean one.
        self.last_fetch_error: Optional[str] = None
        self.last_fetch_exception: Optional[BaseException] = None
        # True when the last listing left part of the account out.
        self.last_fetch_partial: bool = False

    def has(self, capability: str) -> bool:
        """Whether the provider declares *capability*."""
        return capability in self.capabilities

    # ------------------------------------------------------------------
    # Inventory surface
    # ------------------------------------------------------------------

    async def fetch_instances_cached(self, force_refresh: bool = False) -> List[dict]:
        """The account's servers, from the cache while it is fresh.

        A failed listing returns the cached rows, whatever their age, and
        raises only when there are none. An incomplete listing is returned
        but never saved: the cache would lose the servers it left out. A
        complete one with rejected records is saved and reported as partial;
        one whose every entry was rejected counts as failed.

        Raises:
            ConnectionError: The provider could not be reached and nothing
                is cached.
            ProviderError: Any other failure with nothing cached.
        """
        if not force_refresh:
            cached = self._load_cache()
            if cached is not None:
                return cached

        failure: Optional[ProviderError] = None
        try:
            listing, rejected = check_listing(self.family, await self._backend.list_servers())
        except Exception as exc:  # noqa: BLE001 - a backend is code we did not write
            failure = self._failure(exc)
        if failure is None and rejected and not listing.servers:
            failure = self._nothing_usable(rejected)
        if failure is not None:
            return self._cached_after(failure)

        listed = [rows.record_to_row(self.family, record) for record in listing.servers]
        problems = [self._problem_line(problem) for problem in listing.problems]
        for line in problems:
            logger.warning("%s listing: %s", title_for(self.family), line)
        self.last_fetch_exception = None
        if not listing.complete:
            self.last_fetch_error = self._scrub(
                "; ".join(problems) or _not_every_server(title_for(self.family))
            )
            self.last_fetch_partial = True
            return listed
        self.last_fetch_error = self._left_out(rejected) if rejected else None
        self.last_fetch_partial = bool(rejected)
        self._save_cache(listed, datetime.now())
        return listed

    def get_cached_instances(self) -> List[dict]:
        """Whatever is cached, regardless of age."""
        return self._load_cache(ignore_ttl=True) or []

    def has_cached_instances(self) -> bool:
        """Whether this account was listed on this machine (an empty list counts)."""
        return self._load_cache(ignore_ttl=True) is not None

    def is_cache_fresh(self) -> bool:
        return self._load_cache() is not None

    def listing_record(self) -> "ListingRecord":
        """Where a CLI lookup remembers a failed listing."""
        from servonaut.services.accounts.listing_record import ListingRecord

        return ListingRecord.beside(self._cache_path, self._cache_ttl_seconds)

    # ------------------------------------------------------------------
    # One server
    # ------------------------------------------------------------------

    def _require_own(self, row: Mapping[str, Any]) -> None:
        """Refuse another provider's row: its id could name a server of this one."""
        if str(row.get("provider") or "").strip().lower() != self.family:
            raise ProviderError(
                ErrorCode.UNSUPPORTED,
                "This is not a {provider} server.".format(provider=title_for(self.family)),
            )

    async def server_state(self, row: Mapping[str, Any]) -> str:
        """The server's state now, one of ``SERVER_STATES``.

        Raises:
            ProviderError: The provider does not report states, or the call failed.
        """
        if not self.has("state"):
            raise ProviderError(
                ErrorCode.UNSUPPORTED,
                "{provider} does not report the state of a server.".format(
                    provider=title_for(self.family),
                ),
            )
        self._require_own(row)
        native = rows.native_id(row)
        failure: Optional[ProviderError] = None
        try:
            state = await self._backend.server_state(native)
        except Exception as exc:  # noqa: BLE001 - see fetch_instances_cached
            failure = self._failure(exc)
        if failure is not None:
            raise failure
        return state if state in SERVER_STATES else "unknown"

    async def power(self, row: Mapping[str, Any], action: PowerAction) -> None:
        """Start, stop or reboot the server; returns once the provider accepts.

        Raises:
            ProviderError: The action is not supported, or the call failed.
        """
        self._require_own(row)
        if not self.has(f"power.{action.value}"):
            raise ProviderError(
                ErrorCode.UNSUPPORTED,
                "{provider} does not support the {action} action.".format(
                    provider=title_for(self.family), action=action.value,
                ),
            )
        native = rows.native_id(row)
        failure: Optional[ProviderError] = None
        try:
            await self._backend.power(native, action)
        except Exception as exc:  # noqa: BLE001 - see fetch_instances_cached
            failure = self._failure(exc)
        if failure is not None:
            raise failure
        self._expire_cache()

    # ------------------------------------------------------------------
    # Messages
    # ------------------------------------------------------------------

    def _scrub(self, text: str) -> str:
        """*text* as a message that holds none of the account's secrets."""
        return scrub(text, self._secrets)

    def _failure(self, exc: Exception) -> ProviderError:
        """*exc* as a ProviderError that is safe to show and log."""
        if isinstance(exc, ProviderError):
            code, message = exc.code, exc.message
            retry_after = exc.retry_after_seconds
        else:
            unreachable = isinstance(exc, (TimeoutError, asyncio.TimeoutError, ConnectionError))
            code = ErrorCode.PROVIDER_UNAVAILABLE if unreachable else ErrorCode.INTERNAL
            message, retry_after = str(exc) or type(exc).__name__, None
        # A new error: the original's text and traceback may hold a secret.
        return ProviderError(code, self._scrub(str(message)), retry_after_seconds=retry_after)

    def _problem_line(self, problem: ListingProblem) -> str:
        if not problem.scope:
            return self._scrub(problem.message)
        return self._scrub(
            "{scope}: {message}".format(scope=problem.scope, message=problem.message)
        )

    def _left_out(self, rejected: Sequence[ListingProblem]) -> str:
        provider, first = title_for(self.family), self._problem_line(rejected[0])
        if len(rejected) == 1:
            return self._scrub(_one_left_out(provider, first))
        return self._scrub(_several_left_out(provider, len(rejected), first))

    def _nothing_usable(self, rejected: Sequence[ListingProblem]) -> ProviderError:
        provider, first = title_for(self.family), self._problem_line(rejected[0])
        if len(rejected) == 1:
            message = _only_entry_rejected(provider, first)
        else:
            message = _all_entries_rejected(provider, len(rejected), first)
        return ProviderError(ErrorCode.INTERNAL, self._scrub(message))

    def _cached_after(self, failure: ProviderError) -> List[dict]:
        """The cached rows after a failed listing, or the failure itself."""
        error: BaseException = failure
        if failure.code == ErrorCode.PROVIDER_UNAVAILABLE:
            # Name lookups read a ConnectionError as "no answer" and try again
            # soon; any other failure is remembered for longer.
            error = ConnectionError(failure.message)
            error.__cause__ = failure
        self.last_fetch_error = failure.message
        self.last_fetch_exception = error
        self.last_fetch_partial = False
        stale = self._load_cache(ignore_ttl=True)
        if stale is None:
            raise error
        logger.warning(
            "%s listing failed (%s); showing the cached servers",
            title_for(self.family), failure.message,
        )
        return stale

    # ------------------------------------------------------------------
    # Cache (file backed, 0o600)
    # ------------------------------------------------------------------

    def _read_cache(self) -> Optional[dict]:
        try:
            data = json.loads(self._cache_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None
        except (OSError, ValueError) as exc:
            logger.debug("%s cache unreadable: %s", title_for(self.family), exc)
            return None
        return data if isinstance(data, dict) else None

    def _load_cache(self, ignore_ttl: bool = False) -> Optional[List[dict]]:
        data = self._read_cache()
        if data is None:
            return None
        timestamp, instances = data.get("timestamp"), data.get("instances")
        if not isinstance(timestamp, str) or not isinstance(instances, list):
            return None
        try:
            written_at = datetime.fromisoformat(timestamp)
        except ValueError:
            return None
        if not ignore_ttl:
            age = datetime.now(written_at.tzinfo) - written_at
            if age >= timedelta(seconds=self._cache_ttl_seconds):
                return None
        for row in instances:
            if not isinstance(row, dict) or not (row.get("id") and row.get("native_id")):
                return None
        return instances

    def _save_cache(self, instances: List[dict], written_at: datetime) -> None:
        from servonaut.utils.atomic_file import write_json_atomic

        data = {"timestamp": written_at.isoformat(), "instances": instances}
        try:
            write_json_atomic(self._cache_path, data, sweep_older_than=self._cache_ttl_seconds)
        except OSError as exc:
            logger.warning("Failed to save the %s cache: %s", title_for(self.family), exc)

    def _expire_cache(self) -> None:
        """Mark the cached rows stale but keep them.

        The next read lists again, and still has these rows to show if that
        listing fails.
        """
        cached = self._load_cache(ignore_ttl=True)
        if cached is not None:
            self._save_cache(cached, datetime.min)
