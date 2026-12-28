"""One provider's instances across all of its accounts.

:class:`AccountFleet` has the same inventory surface as a single-account
provider service (``fetch_instances_cached``, ``get_cached_instances``,
``is_cache_fresh``, ``last_fetch_error``, ``last_fetch_partial``), so every
caller that used to read one service reads the whole provider instead.

Rows are copies tagged with their account; each account's own service still
writes its own cache, untagged, exactly as before.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Sequence, Tuple

from servonaut.config.accounts import AccountRef
from servonaut.services.load_progress import LoadProgress

logger = logging.getLogger(__name__)

# Row keys added to every provider row.
ACCOUNT_KEY = "account"
ACCOUNT_ID_KEY = "account_id"
# Present (True) only when the row's provider has more than one account:
# surfaces then show and accept the row as "<account>/<name>".
QUALIFIED_KEY = "account_qualified"


# What a problem of a refresh means for the servers it concerns.
LEFT_OUT = "left_out"  # the list is fresh, but they are not in it
KEPT = "kept"  # they are shown as the cache has them
PARTIAL = "partial"  # the account answered in part; the reason says what
UNREAD = "unread"  # nothing could be read and nothing is shown
UNAVAILABLE = "unavailable"  # the account cannot connect at all


class ListingGap(NamedTuple):
    """One thing a list is missing, or could not refresh."""

    # The account's label when the provider has several, else empty.
    account: str
    # What of the account (a project, say); may be empty.
    scope: str
    reason: str
    kind: str = LEFT_OUT


def _joined(errors: List[str]) -> str:
    """One line of the accounts' messages: only the last keeps its full stop."""
    return "; ".join([*(error.removesuffix(".") for error in errors[:-1]), *errors[-1:]])


@dataclass
class AccountBinding:
    """One account of a provider and the service that serves it."""

    ref: AccountRef
    service: Any
    # Blocking lookup of a provider-side account id (AWS); None when n/a.
    account_id: Optional[Callable[[], str]] = None


def tag_rows(
    rows: Sequence[dict], ref: AccountRef, *, qualified: bool, account_id: str = ""
) -> List[dict]:
    """Copies of *rows* carrying their account."""
    tagged: List[dict] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        copy = dict(row)
        copy[ACCOUNT_KEY] = ref.label
        if qualified:
            copy[QUALIFIED_KEY] = True
        else:
            copy.pop(QUALIFIED_KEY, None)
        if account_id:
            copy[ACCOUNT_ID_KEY] = account_id
        tagged.append(copy)
    return tagged


def _same_server(row: dict, other: dict) -> bool:
    """Whether two rows with one id describe one server."""
    return all(
        row.get(key) == other.get(key)
        for key in ("name", "public_ip", "private_ip", "hostname")
    )


class AccountFleet:
    """All accounts of one provider behind a single-service-like surface."""

    def __init__(
        self,
        provider: str,
        bindings: Sequence[AccountBinding],
        *,
        qualified: Optional[bool] = None,
        unavailable: Optional[Dict[str, str]] = None,
        report_repeats: bool = False,
    ):
        """Merge *bindings* (the usable accounts) into one inventory.

        Args:
            qualified: Whether rows name their account (``label/name``).
                Defaults to "more than one usable account"; the registry
                passes "more than one configured account", so a second
                account keeps its servers named while the other one is down.
            unavailable: Configured accounts that cannot connect, by label,
                with the reason; every refresh reports them.
            report_repeats: Whether a refresh also reports servers left out
                because an earlier account listed the same id. For providers
                whose ids are only required to be unique, not known to be.
        """
        if not bindings:
            raise ValueError(f"AccountFleet for {provider} needs at least one account")
        self.provider = provider
        self.bindings: List[AccountBinding] = list(bindings)
        self._qualified = len(self.bindings) > 1 if qualified is None else qualified
        self.unavailable: Dict[str, str] = dict(unavailable or {})
        # Why the last refresh could not be trusted (per account, labelled
        # when the provider has several accounts), or None after a clean one.
        self.last_fetch_error: Optional[str] = None
        # True when some rows are fresh and others are cached fallbacks.
        self.last_fetch_partial: bool = False
        # True when every row is fresh but some servers are missing.
        self.left_out: bool = False
        # What is missing then, one entry per problem.
        self.gaps: List[ListingGap] = []
        # Every problem of the last refresh, whatever it did to the servers,
        # and whether any account answered it with fresh servers.
        self.problems: List[ListingGap] = []
        self.read_anything: bool = False
        # The same messages by account key, for a listing of one account.
        self._account_errors: Dict[str, str] = {}
        # Accounts whose servers were already listed by an earlier account
        # (the same account configured twice): {later label: earlier label}.
        self.duplicate_accounts: Dict[str, str] = {}
        self._report_repeats = report_repeats
        # Servers left out for a repeated id, by (later, earlier) account,
        # not counting duplicate accounts.
        self._repeats: Dict[Tuple[str, str], int] = {}
        self._account_ids: Dict[str, str] = {}
        # Accounts that have answered in the refresh now running.
        self._answered: set[str] = set()

    # ------------------------------------------------------------------
    # Introspection
    # ------------------------------------------------------------------

    @property
    def credentials_missing(self) -> bool:
        """True when no account found credentials on the last refresh (AWS not set up here)."""
        return all(getattr(b.service, "credentials_missing", False) is True for b in self.bindings)

    @property
    def multi(self) -> bool:
        """True when this provider's servers name their account."""
        return self._qualified

    @property
    def refs(self) -> List[AccountRef]:
        return [b.ref for b in self.bindings]

    @property
    def load_progress(self) -> LoadProgress:
        """The account the running refresh is waiting on, and the region it lists."""
        waiting = [b for b in self.bindings if b.ref.key not in self._answered]
        total = len(self.bindings)
        if not waiting:
            return LoadProgress(total, total, "")
        region = getattr(waiting[0].service, "listing_region", "")
        return LoadProgress(
            total - len(waiting) + 1, total, region if isinstance(region, str) else "",
        )

    def binding(self, account: Optional[str] = None) -> Optional[AccountBinding]:
        """The binding for *account* (label, case-insensitive); None = default."""
        if not account:
            return self.bindings[0]
        wanted = account.strip().lower()
        for binding in self.bindings:
            if binding.ref.key == wanted:
                return binding
        return None

    # ------------------------------------------------------------------
    # Inventory surface
    # ------------------------------------------------------------------

    def get_cached_instances(self) -> List[dict]:
        """Every account's cached rows, tagged, regardless of age (sync)."""
        rows: List[dict] = []
        for binding in self.bindings:
            try:
                cached = binding.service.get_cached_instances() or []
            except Exception as exc:  # a broken cache never hides the others
                logger.warning("Reading %s cache failed: %s", binding.ref.title, exc)
                cached = []
            rows.extend(self._tag(binding, cached))
        return self._dedupe(rows)

    def is_cache_fresh(self) -> bool:
        """True only when every account's cache is within its TTL."""
        for binding in self.bindings:
            check = getattr(binding.service, "is_cache_fresh", None)
            try:
                if check is None or not check():
                    return False
            except Exception:
                return False
        return True

    def saved_problem(self) -> Optional[str]:
        """What the fresh saved lists left out, labelled like a refresh, or None.

        Reads files only; no provider is asked.
        """
        messages = []
        for binding in self.bindings:
            read = getattr(binding.service, "saved_problem", None)
            problem = read() if callable(read) else None
            if isinstance(problem, str) and problem:
                messages.append(self._labelled(binding, problem))
        return _joined(messages) or None

    def saved_gaps(self) -> List[ListingGap]:
        """:meth:`saved_problem`, one entry per problem."""
        found: List[ListingGap] = []
        for binding in self.bindings:
            read = getattr(binding.service, "saved_gaps", None)
            found.extend(self._as_gaps(binding, read() if callable(read) else []))
        return found

    def _as_gaps(
        self, binding: AccountBinding, pairs: object, kind: str = LEFT_OUT,
    ) -> List[ListingGap]:
        account = binding.ref.label if self.multi else ""
        if not isinstance(pairs, list):
            return []
        return [ListingGap(account, scope, reason, kind) for scope, reason in pairs]

    async def fetch_instances_cached(self, force_refresh: bool = False) -> List[dict]:
        """Refresh (or read the cache of) every account concurrently.

        One account failing never hides another: its own service falls back
        to its cache where it has one, and its error is reported under its
        label. Only when EVERY account raised does this raise too, with the
        first error, which is what a single-account provider always did.
        """
        self._answered = set()
        results = await asyncio.gather(
            *(self._fetch_one(b, force_refresh) for b in self.bindings),
            return_exceptions=True,
        )
        rows: List[dict] = []
        # A configured account that cannot connect is reported on every
        # refresh, so a missing primary account never goes unnoticed.
        errors: List[str] = [
            f"{label}: not available: {reason}" for label, reason in self.unavailable.items()
        ]
        partial = False
        # An error that is not a gap in a fresh listing: old or missing rows.
        fell_back = bool(errors)
        self._account_errors = {}
        gaps: List[ListingGap] = []
        problems = [
            ListingGap(label if self.multi else "", "", reason, UNAVAILABLE)
            for label, reason in self.unavailable.items()
        ]
        answered = False
        clean = 0
        raised: List[BaseException] = []
        for binding, result in zip(self.bindings, results):
            if isinstance(result, BaseException):
                if isinstance(result, asyncio.CancelledError):
                    raise result
                raised.append(result)
                self._account_errors[binding.ref.key] = self._labelled(
                    binding, str(result) or type(result).__name__)
                fell_back = True
                errors.append(self._account_errors[binding.ref.key])
                problems.extend(self._as_gaps(
                    binding, [("", str(result) or type(result).__name__)], UNREAD))
                continue
            rows.extend(result)
            error = getattr(binding.service, "last_fetch_error", None)
            if isinstance(error, str) and error:
                self._account_errors[binding.ref.key] = self._labelled(binding, error)
                errors.append(self._account_errors[binding.ref.key])
                if getattr(binding.service, "last_fetch_left_out", False) is not True:
                    fell_back = True
                    failed = getattr(binding.service, "last_fetch_exception", None)
                    if not isinstance(failed, BaseException):
                        kind, answered = PARTIAL, True
                    else:
                        kind = KEPT if result else UNREAD
                    problems.extend(self._as_gaps(binding, [("", error)], kind))
                else:
                    answered = True
                    pairs = getattr(binding.service, "last_fetch_gaps", None)
                    found = self._as_gaps(binding, pairs) or self._as_gaps(binding, [("", error)])
                    gaps.extend(found)
                    problems.extend(found)
            else:
                clean += 1
                if getattr(binding.service, "credentials_missing", False) is not True:
                    answered = True
            if getattr(binding.service, "last_fetch_partial", False) is True:
                partial = True

        self.last_fetch_error = _joined(errors) if errors else None
        self.left_out = False
        self.problems = problems
        self.read_anything = answered
        if raised and len(raised) == len(self.bindings):
            self.last_fetch_partial = False
            raise raised[0]

        # Some accounts refreshed cleanly while others failed: the fleet
        # mixes fresh rows with cached (or missing) ones.
        self.last_fetch_partial = partial or (bool(errors) and clean > 0)
        kept = self._dedupe(rows)
        if self._report_repeats and self._repeats:
            errors.extend(self.repeat_messages())
            self.last_fetch_error = _joined(errors)
            self.last_fetch_partial = True
        self.left_out = bool(errors) and not fell_back
        self.gaps = gaps + self._repeat_gaps() if self.left_out else []
        self.problems = problems + self._repeat_gaps()
        return kept

    def account_fetch_status(self, account: str) -> Tuple[Optional[str], bool]:
        """``(error, partial)`` of the last refresh, for *account* alone."""
        binding = self.binding(account)
        if binding is None:
            return None, False
        key = binding.ref.key
        messages = [self._account_errors.get(key), *self.repeat_messages(key)]
        partial = getattr(binding.service, "last_fetch_partial", False) is True
        return _joined([m for m in messages if m]) or None, partial or bool(self.repeat_messages(key))

    async def _fetch_one(self, binding: AccountBinding, force_refresh: bool) -> List[dict]:
        try:
            rows = await binding.service.fetch_instances_cached(force_refresh=force_refresh)
        finally:
            self._answered.add(binding.ref.key)
        if self.multi and binding.account_id is not None and binding.ref.key not in self._account_ids:
            account_id = await asyncio.to_thread(binding.account_id)
            if account_id:  # a failed lookup (expired SSO, say) is retried next time
                self._account_ids[binding.ref.key] = account_id
        return self._tag(binding, rows or [])

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _tag(self, binding: AccountBinding, rows: Sequence[dict]) -> List[dict]:
        return tag_rows(
            rows,
            binding.ref,
            qualified=self.multi,
            account_id=self._account_ids.get(binding.ref.key, ""),
        )

    def _labelled(self, binding: AccountBinding, message: str) -> str:
        return f"{binding.ref.label}: {message}" if self.multi else message

    def repeat_messages(self, account: Optional[str] = None) -> List[str]:
        """What the last read left out for a repeated id, one sentence per pair.

        Empty unless ``report_repeats`` is set. With *account* (a label, in
        lower case), only that account's servers.
        """
        return [
            f"{gap.account}: {gap.reason}" for gap in self._repeat_gaps()
            if account is None or gap.account.lower() == account
        ]

    def _repeat_gaps(self) -> List[ListingGap]:
        if not self._report_repeats:
            return []
        gaps = []
        for (later, earlier), count in self._repeats.items():
            template = (
                "1 server has the same id as a server of {earlier} and is not listed"
                if count == 1 else
                "{count} servers have the same id as servers of {earlier} and are not listed"
            )
            gaps.append(ListingGap(later, "", template.format(count=count, earlier=earlier)))
        return gaps

    def _dedupe(self, rows: List[dict]) -> List[dict]:
        """Drop rows whose id an earlier account already listed.

        Instance ids are unique per provider, so the first (primary-most)
        account keeps a repeated row. An account is reported as a duplicate
        only when EVERY one of its servers was already listed: that is the
        same account configured twice (two AWS profiles for one account).
        Two accounts may legitimately share some servers (two OVH accounts
        with access to one Public Cloud project), which is not reported.

        With ``report_repeats``, ids are not known to be unique, so an account
        is a duplicate only when each of its servers is the same server as one
        of a single earlier account: id, name, addresses and hostname.
        """
        seen: Dict[str, str] = {}
        first_rows: Dict[str, dict] = {}
        # Accounts with a repeated id that stands for another server.
        distinct: set[str] = set()
        kept: List[dict] = []
        repeated_from: Dict[str, str] = {}
        rows_of: Dict[str, int] = {}
        repeats_of: Dict[str, int] = {}
        pairs: Dict[Tuple[str, str], int] = {}
        for row in rows:
            instance_id = str(row.get("id") or "")
            owner = row.get(ACCOUNT_KEY, "")
            rows_of[owner] = rows_of.get(owner, 0) + 1
            if instance_id and instance_id in seen:
                if seen[instance_id] != owner:
                    repeats_of[owner] = repeats_of.get(owner, 0) + 1
                    repeated_from.setdefault(owner, seen[instance_id])
                    pair = (owner, seen[instance_id])
                    pairs[pair] = pairs.get(pair, 0) + 1
                    if not _same_server(row, first_rows[instance_id]):
                        distinct.add(owner)
                continue
            if instance_id:
                seen[instance_id] = owner
                first_rows[instance_id] = row
            kept.append(row)
        duplicates = {
            owner: earlier for owner, earlier in repeated_from.items()
            if repeats_of.get(owner) == rows_of.get(owner)
        }
        if self._report_repeats:
            duplicates = {
                owner: earlier for owner, earlier in duplicates.items()
                if owner not in distinct and sum(pair[0] == owner for pair in pairs) == 1
            }
        if duplicates and duplicates != self.duplicate_accounts:
            for later, earlier in duplicates.items():
                logger.warning(
                    "%s account %r lists the same servers as %r; it is probably "
                    "the same account configured twice",
                    self.provider, later, earlier,
                )
        self.duplicate_accounts = duplicates
        self._repeats = {
            pair: count for pair, count in pairs.items() if pair[0] not in duplicates
        }
        return kept
