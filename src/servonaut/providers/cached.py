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
import math
import socket
from datetime import datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any, FrozenSet, List, Mapping, Optional, Sequence, Tuple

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
from servonaut.utils.network_errors import is_no_answer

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


def _no_reason(provider: str) -> str:
    return "{provider} gave no reason for the failure.".format(provider=provider)


def _has_own_problems(listing: ServerListing) -> bool:
    """Whether the backend itself reported problems with a checked listing.

    The check adds problems of its own, such as a repeated entry, which leave
    no server out.
    """
    told = listing.problems
    return isinstance(told, (tuple, list)) and any(
        isinstance(problem, ListingProblem) for problem in told
    )


def _error_code(value: Any) -> ErrorCode:
    """*value* as a code of the contract; a backend may pass any word, or none."""
    try:
        return ErrorCode(value)
    except (TypeError, ValueError):
        return ErrorCode.INTERNAL


def _text_of(value: Any) -> str:
    """``str(value)``, empty for None and for a value that cannot be written out."""
    try:
        return "" if value is None else str(value)
    except Exception:  # noqa: BLE001 - a class we did not write
        return ""


def _retry_after(value: Any) -> Optional[float]:
    """*value* as a wait in seconds, or None when it cannot be one."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        seconds = float(value)
    except OverflowError:
        return None
    return seconds if math.isfinite(seconds) and seconds >= 0 else None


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
        # The same as ``last_fetch_error`` for a listing that answered, one
        # ``(scope, message)`` per problem; a scope may be empty.
        self.last_fetch_gaps: List[Tuple[str, str]] = []
        # Counts power calls begun and ended: a listing that overlaps one may
        # hold the state from before it.
        self._power_changes = 0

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
        complete one with rejected records, or with problems the backend
        reports (a part it answered for definitely, such as one it may not
        read), is saved and reported as partial, also to whoever reads that
        cache; one whose every entry was rejected counts as failed. One that
        a power action overlapped is saved as stale.

        Raises:
            ConnectionError: The provider could not be reached and nothing
                is cached.
            ProviderError: Any other failure with nothing cached.
        """
        if not force_refresh:
            cached = self._load_entry()
            if cached is not None:
                # What the listing could not report holds for its rows too.
                instances, self.last_fetch_error = cached
                self.last_fetch_gaps = self._gaps_in(self._read_cache(), self.last_fetch_error)
                self.last_fetch_exception = None
                self.last_fetch_partial = self.last_fetch_error is not None
                return instances

        failure: Optional[ProviderError] = None
        power_changes = self._power_changes
        try:
            answer = await self._backend.list_servers()
            listing, rejected = check_listing(self.family, answer)
        except Exception as exc:  # noqa: BLE001 - a backend is code we did not write
            failure = self._failure(exc)
        if failure is None and rejected and not listing.servers:
            failure = self._nothing_usable(rejected)
        if failure is not None:
            return self._cached_after(failure)

        listed = [rows.record_to_row(self.family, record) for record in listing.servers]
        problems = self._report(listing, rejected)
        gaps = self._gaps(listing, rejected)
        self.last_fetch_exception = None
        if not listing.complete or _has_own_problems(answer):
            self.last_fetch_error = self._scrub(
                "; ".join(problems) or _not_every_server(title_for(self.family))
            )
            self.last_fetch_partial = True
            gaps = gaps or [("", _not_every_server(title_for(self.family)))]
        else:
            self.last_fetch_error = self._left_out(rejected) if rejected else None
            self.last_fetch_partial = bool(rejected)
            # Only rejected records leave servers out of this listing.
            gaps = gaps if rejected else []
        self.last_fetch_gaps = gaps
        if not listing.complete:
            return listed
        overlapped = power_changes != self._power_changes
        self._save_cache(
            listed, datetime.min if overlapped else datetime.now(), self.last_fetch_error,
            gaps,
        )
        return listed

    def _report(
        self, listing: ServerListing, rejected: Sequence[ListingProblem],
    ) -> List[str]:
        """Log what a listing could not report; returns the same sentences.

        The rejected records are told as one sentence, with their count.
        """
        skipped = {id(problem) for problem in rejected}
        lines = [
            self._problem_line(problem) for problem in listing.problems
            if id(problem) not in skipped
        ]
        if rejected:
            lines.append(self._left_out(rejected))
        for line in lines:
            logger.warning("%s listing: %s", title_for(self.family), line)
        return lines

    def _gaps(
        self, listing: ServerListing, rejected: Sequence[ListingProblem],
    ) -> List[Tuple[str, str]]:
        """What :meth:`_report` says, as ``(scope, message)`` pairs."""
        skipped = {id(problem) for problem in rejected}
        gaps = [
            (self._scrub(problem.scope or ""), self._scrub(problem.message))
            for problem in listing.problems if id(problem) not in skipped
        ]
        if rejected:
            gaps.append(("", self._left_out(rejected)))
        return gaps

    def get_cached_instances(self) -> List[dict]:
        """Whatever is cached, regardless of age."""
        return self._load_cache(ignore_ttl=True) or []

    def listed_at(self) -> Optional[datetime]:
        """When the cached rows were listed; None when that is not known."""
        timestamp = (self._read_cache() or {}).get("timestamp")
        try:
            written_at = datetime.fromisoformat(timestamp)
        except (TypeError, ValueError):
            return None
        # ``datetime.min`` marks rows as stale, not as listed long ago.
        return None if written_at.year == datetime.min.year else written_at

    def has_cached_instances(self) -> bool:
        """Whether this account was listed on this machine (an empty list counts)."""
        return self._load_cache(ignore_ttl=True) is not None

    def is_cache_fresh(self) -> bool:
        return self._load_cache() is not None

    def saved_problem(self) -> Optional[str]:
        """What the fresh saved list left out, or None. Reads the file only."""
        entry = self._load_entry()
        return None if entry is None else entry[1]

    def saved_gaps(self) -> List[Tuple[str, str]]:
        """:meth:`saved_problem`, one ``(scope, message)`` per problem."""
        problem = self.saved_problem()
        return self._gaps_in(self._read_cache(), problem) if problem else []

    @staticmethod
    def _gaps_in(data: Optional[dict], problem: Optional[str]) -> List[Tuple[str, str]]:
        """The pairs saved beside *problem*; the whole text where there are none."""
        if not problem:
            return []
        saved = data.get("gaps") if data else None
        if isinstance(saved, list) and saved and all(
            isinstance(pair, list) and len(pair) == 2 and all(isinstance(part, str) for part in pair)
            for pair in saved
        ):
            return [(scope, message) for scope, message in saved]
        return [("", problem)]

    @property
    def last_fetch_left_out(self) -> bool:
        """Whether the last listing answered, but without part of the account."""
        return self.last_fetch_partial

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

        Once the provider has been called the cached rows are stale, whatever
        the outcome: a call that failed or was cancelled may have taken effect.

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
        self._power_changes += 1
        try:
            await self._backend.power(native, action)
        except Exception as exc:  # noqa: BLE001 - see fetch_instances_cached
            failure = self._failure(exc)
        finally:
            self._power_changes += 1
            self._expire_cache()
        if failure is not None:
            raise failure

    # ------------------------------------------------------------------
    # Messages
    # ------------------------------------------------------------------

    def _scrub(self, text: str) -> str:
        """*text* as a message that holds none of the account's secrets."""
        return scrub(text, self._secrets)

    def _failure(self, exc: Exception) -> ProviderError:
        """*exc* as a ProviderError that is safe to show and log."""
        if isinstance(exc, ProviderError):
            code = _error_code(getattr(exc, "code", None))
            message = _text_of(getattr(exc, "message", None))
            retry_after = _retry_after(getattr(exc, "retry_after_seconds", None))
        else:
            # asyncio's timeout is a class of its own before Python 3.11.
            unreachable = is_no_answer(exc, also=(asyncio.TimeoutError, socket.gaierror))
            code = ErrorCode.PROVIDER_UNAVAILABLE if unreachable else ErrorCode.INTERNAL
            message, retry_after = _text_of(exc) or type(exc).__name__, None
        text = self._scrub(message)
        if not text.strip():
            text = _no_reason(title_for(self.family))
        # A new error: the original's text and traceback may hold a secret.
        return ProviderError(code, text, retry_after_seconds=retry_after)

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
        self.last_fetch_gaps = []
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

    def _rows_outdated(self) -> bool:
        """Whether the backend says saved rows must be asked for again, however new.

        Optional: a connector that may not run any more says so, so that the
        read fails and the user learns why, with the rows still shown.
        """
        outdated = getattr(self._backend, "rows_outdated", None)
        return bool(outdated and outdated())

    def _load_cache(self, ignore_ttl: bool = False) -> Optional[List[dict]]:
        entry = self._load_entry(ignore_ttl)
        return None if entry is None else entry[0]

    def _load_entry(
        self, ignore_ttl: bool = False,
    ) -> Optional[Tuple[List[dict], Optional[str]]]:
        """The cached rows and what their listing could not report, if anything."""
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
            if self._rows_outdated():
                return None
            age = datetime.now(written_at.tzinfo) - written_at
            if age >= timedelta(seconds=self._cache_ttl_seconds):
                return None
        for row in instances:
            if not isinstance(row, dict) or not (row.get("id") and row.get("native_id")):
                return None
        problem = data.get("problem")
        return instances, problem if isinstance(problem, str) and problem else None

    def _save_cache(
        self, instances: List[dict], written_at: datetime, problem: Optional[str],
        gaps: Sequence[Tuple[str, str]] = (),
    ) -> None:
        from servonaut.utils.atomic_file import write_json_atomic

        data = {"timestamp": written_at.isoformat(), "instances": instances}
        if problem:
            data["problem"] = problem
            if gaps:
                data["gaps"] = [list(pair) for pair in gaps]
        try:
            write_json_atomic(self._cache_path, data, sweep_older_than=self._cache_ttl_seconds)
        except OSError as exc:
            logger.warning("Failed to save the %s cache: %s", title_for(self.family), exc)

    def _expire_cache(self) -> None:
        """Mark the cached rows stale but keep them.

        The next read lists again, and still has these rows to show if that
        listing fails.
        """
        cached = self._load_entry(ignore_ttl=True)
        if cached is not None:
            instances, problem = cached
            gaps = self._gaps_in(self._read_cache(), problem)
            self._save_cache(instances, datetime.min, problem, gaps)
