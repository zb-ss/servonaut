"""One read-only lookup of team-shared memory for every surface.

The chat, the MCP tools and the CLI all need the same answer to "what do the
user's teams share of this server?", with the same guarantees:

* Nothing is written: no enrolment, upload, local store or sync queue.
* No passphrase prompt: a locked Memory Sync reads as ``LOCKED``.
* A server no team shares costs nothing: no unlock, no key lookup.
* A slow or failing team route delays a caller by at most its timeout, and
  by nothing on later calls inside the cache window.
* An instance opted out of memory (by id or by name) is never looked up.

The lookup does not draw anything: it returns a :class:`SharedLookup` whose
state tells the caller what to say.
"""
from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, field, replace
from enum import Enum
from typing import Any, Awaitable, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from servonaut.services.memory.headless_shared import (
    DEFAULT_SURFACE,
    LockReason,
    locked_hint,
)
from servonaut.services.memory.private_address import (
    PrivateMatch,
    ShareMatches,
    WithheldTeam,
    private_match_notice,
    resolve_shares,
)
from servonaut.services.memory.shared_view import (
    SharedListing,
    SharedMemory,
    combine_shared,
    grant_candidates,
    grant_instance_id,
    share_rows,
)

logger = logging.getLogger(__name__)

#: How many team reads of one multi-server lookup run at the same time.
_READ_CONCURRENCY = 4

_Key = Tuple[Any, ...]


class SharedState(str, Enum):
    """What a lookup found out."""

    #: Nothing is shared (or the instance is opted out): say nothing.
    NONE = "none"
    #: Teammates' memory was read.
    AVAILABLE = "available"
    #: A team shares this server, but Memory Sync is locked here.
    LOCKED = "locked"
    #: A team shares this server, but it could not be read in time.
    UNAVAILABLE = "unavailable"
    #: Signed out, or a plan without Memory Sync: there is no reader.
    NOT_WIRED = "not_wired"


@dataclass(frozen=True)
class SharedLookup:
    """The answer for one server.

    Attributes:
        shared: The combined teammate memory, only when ``state`` is
            ``AVAILABLE``.
        state: What the lookup found out.
        lock_reason: Why Memory Sync is locked, when ``state`` is ``LOCKED``.
        teams: Names of the teams involved (those that supplied data, or the
            ones that share the server when it could not be read).
        private_matches: Teams whose server is matched to this one by a
            private address only, and not answered yet (see
            :mod:`servonaut.services.memory.private_address`).
        withheld: Teams the user answered "different server" for: their
            memory is not read for this server.
    """

    shared: Optional[SharedMemory] = None
    state: SharedState = SharedState.NONE
    lock_reason: Optional[LockReason] = None
    teams: Tuple[str, ...] = ()
    private_matches: Tuple[PrivateMatch, ...] = ()
    withheld: Tuple[WithheldTeam, ...] = ()


@dataclass(frozen=True)
class SharedListings:
    """What the teams list as shared, without opening any server.

    Attributes:
        listings: ``{(team_slug, owner's instance id): SharedListing}`` of the
            teams in the rows asked about.
        state: ``AVAILABLE``, ``NONE`` (no team in the rows), ``UNAVAILABLE``
            (a team could not be listed in time) or ``NOT_WIRED``.
    """

    listings: Dict[Tuple[str, str], SharedListing] = field(default_factory=dict)
    state: SharedState = SharedState.NONE


_NONE = SharedLookup()


def opt_out_keys(row: Dict[str, Any], twin: Optional[Dict[str, Any]] = None) -> List[Tuple[str, str]]:
    """The ``(id, name)`` pairs an opt-out of *row*'s server may be filed under.

    A memory opt-out is keyed by the server's real id or by its name. A team's
    row carries the real id as ``instance_id`` and its own id as ``id``; the
    user's own row of the same server (*twin*) holds the id the opt-out is
    usually filed under. Every reader of team-shared memory asks all of them.
    """
    name = str(row.get("name") or "")
    keys = [(str(row.get("id") or ""), name)]
    recorded = str(row.get("instance_id") or "")
    if recorded:
        keys.append((recorded, name))
    if twin is not None:
        keys.append((str(twin.get("id") or ""), str(twin.get("name") or "")))
    return keys


@dataclass
class _Pending:
    """One target that has team candidates and waits for reads."""

    index: int
    candidates: list
    keys: List[_Key] = field(default_factory=list)


class SharedMemoryLookup:
    """Resolves the memory teams share of a server, read-only and bounded.

    Args:
        reader_provider: Returns the :class:`SharedMemoryReader`, or ``None``
            when none is wired (late-bound, so a reader pushed in later is
            used).
        rows_provider: Async callable returning the team-shared server rows.
        unlock_provider: Returns the async callable that says why Memory Sync
            is locked (``None`` when it is unlocked), or ``None`` when this
            process has no unlock of its own (the app): the lock is then read
            from the reader and never changed.
        is_disabled: ``(instance_id, instance_name) -> bool``, the opt-out
            check by id and by name.
        timeouts: Returns ``(context_seconds, read_seconds)``: how long an
            automatic AI request and an explicit read may wait.
        clock: Monotonic clock, replaceable in tests.
        answers: Returns the saved "is it the same server?" answers, as
            a list of ``TeamServerAnswer``, read fresh on every lookup (a headless process reads the file, never writes it).
    """

    def __init__(
        self,
        reader_provider: Callable[[], Any],
        rows_provider: Callable[[], Awaitable[Sequence[Dict[str, Any]]]],
        unlock_provider: Callable[[], Optional[Callable[[], Awaitable[Optional[LockReason]]]]],
        is_disabled: Callable[[str, str], bool],
        timeouts: Callable[[], Tuple[float, float]],
        clock: Callable[[], float] = time.monotonic,
        answers: Optional[Callable[[], Sequence[Any]]] = None,
    ) -> None:
        self._answers = answers
        self._reader_provider = reader_provider
        self._rows_provider = rows_provider
        self._unlock_provider = unlock_provider
        self._is_disabled = is_disabled
        self._timeouts = timeouts
        self._clock = clock
        self._inflight: Dict[_Key, "asyncio.Task[Any]"] = {}
        # A key that timed out is not waited for again until this time.
        self._skip_until: Dict[_Key, float] = {}
        # When the team grant listings were last refreshed through this lookup.
        self._grants_at: Optional[float] = None

    # -- configuration ---------------------------------------------------

    @property
    def context_timeout(self) -> float:
        """Seconds an automatic AI request may wait for team memory."""
        return self._timeouts()[0]

    @property
    def read_timeout(self) -> float:
        """Seconds an explicit read (an MCP tool, ``memory show``) may wait."""
        return self._timeouts()[1]

    # -- single server ---------------------------------------------------

    async def for_server(
        self,
        target: Dict[str, Any],
        requested: Optional[Dict[str, Any]] = None,
        *,
        timeout: Optional[float] = None,
        wait_for_grants: bool = True,
    ) -> SharedLookup:
        """What the teams share of *target*.

        Order: no reader -> ``NOT_WIRED`` (no IO); opted out (by id or name,
        for *target* and *requested*) -> ``NONE``; no team shares it ->
        ``NONE`` (no unlock, no key lookup); Memory Sync locked -> ``LOCKED``;
        then the reads, bounded by *timeout* (default :attr:`read_timeout`).
        Never raises.

        A team's server list is not the only way a server is shared: a team
        may hold a memory grant for the server's provider id without listing
        it as a shared server. Those grant listings are matched too, see
        :meth:`refresh_grants_soon`; *wait_for_grants* ``False`` uses only the
        listings already held and refreshes them in the background.
        """
        found = await self._lookup_many([(target, requested)], timeout, None, wait_for_grants)
        return found[0]

    # -- several servers -------------------------------------------------

    async def for_servers(
        self,
        targets: Sequence[Dict[str, Any]],
        *,
        timeout: Optional[float] = None,
        rows: Optional[Sequence[Dict[str, Any]]] = None,
        wait_for_grants: bool = True,
    ) -> List[SharedLookup]:
        """One answer per target, in order, sharing one rows read, one unlock
        check and one overall deadline (default :attr:`context_timeout`).

        Reads run a few at a time; whatever finished by the deadline is kept.
        *rows* replaces the read of the team-shared server rows (a caller that
        already holds them, or knows there are none, waits for nothing);
        *wait_for_grants* is as for :meth:`for_server`.
        """
        wait = self.context_timeout if timeout is None else timeout
        return await self._lookup_many([(t, None) for t in targets], wait, rows, wait_for_grants)

    # -- grant listings ---------------------------------------------------

    def has_grant_listings(self) -> bool:
        """Whether team grant listings are held and may be used (no IO)."""
        reader = self._reader_provider()
        return bool(
            reader is not None and self._can_list(reader) and self._held_listings(reader)
        )

    def refresh_grants_soon(self) -> bool:
        """Start refreshing every team's grant listing in the background.

        Never waits and never raises. It does nothing (and costs nothing)
        without a reader, when the plan has no team memory or the user is
        signed out, or while the last refresh is younger than the reader's
        cache window; otherwise it is one listing request per team, which the
        reader reuses for that window. Returns whether a refresh was started.
        """
        reader = self._reader_provider()
        if reader is None or not self._can_list(reader) or not hasattr(reader, "prefetch_all"):
            return False
        window = _cache_window(reader)
        if self._grants_fresh(window):
            return False
        try:
            return self._grants_task(reader, window) is not None
        except RuntimeError:  # no running loop: nothing to start it on
            return False

    # -- listings ---------------------------------------------------------

    async def team_listings(
        self, rows: Iterable[Dict[str, Any]], *, timeout: Optional[float] = None,
        grants: bool = False,
    ) -> SharedListings:
        """What every team in *rows* lists as shared: one request per team.

        Never opens a server (``reader.read`` is not called) and needs no key.
        With *grants* the teams the user is in are listed too (one request
        per team, reused for the cache window), so a grant for a server no
        team lists as shared is found; it costs nothing signed out or on a
        plan without team memory.
        """
        reader = self._reader_provider()
        if reader is None:
            return SharedListings(state=SharedState.NOT_WIRED)
        if grants and self._can_list(reader) and hasattr(reader, "prefetch_all"):
            return await self._all_team_listings(reader, rows, timeout)
        from servonaut.services.shared_servers import is_shared_row

        teams: Dict[str, str] = {}
        for row in rows or []:
            if isinstance(row, dict) and is_shared_row(row) and row.get("team_slug"):
                slug = str(row["team_slug"])
                teams.setdefault(slug, str(row.get("team_name") or slug))
        if not teams:
            return SharedListings()
        wait = self.read_timeout if timeout is None else timeout
        window = reader.cache_seconds() if hasattr(reader, "cache_seconds") else 0.0
        async def listing(slug: str, name: str) -> None:
            if await reader.prefetch_listing(slug, name) is False:
                # Not read: "unavailable", never "nothing shared".
                raise _GrantListingFailed(f"team {slug!r} could not be listed")

        tasks = [
            self._task(("listing", slug), lambda s=slug, n=name: listing(s, n))
            for slug, name in sorted(teams.items())
        ]
        skipped = any(t is None for t in tasks)
        done, waiting = await self._wait([t for t in tasks if t is not None], wait, window)
        failed = skipped or bool(waiting) or any(self._failed(t) for t in done)
        held = {
            key: listing for key, listing in reader.cached_listings().items()
            if key[0] in teams
        }
        return SharedListings(
            held, SharedState.UNAVAILABLE if failed else SharedState.AVAILABLE,
        )

    async def _all_team_listings(
        self, reader: Any, rows: Iterable[Dict[str, Any]], timeout: Optional[float],
    ) -> SharedListings:
        from servonaut.services.shared_servers import is_shared_row

        extra = sorted({
            str(row["team_slug"]) for row in rows or []
            if isinstance(row, dict) and is_shared_row(row) and row.get("team_slug")
        })
        window = _cache_window(reader)
        wait = self.read_timeout if timeout is None else timeout
        failed = False
        if not self._grants_fresh(window):
            task = self._grants_task(reader, window, extra)
            if task is None:
                failed = True
            else:
                done, waiting = await self._wait([task], wait, window)
                failed = bool(waiting) or any(self._failed(t) for t in done)
        held = self._held_listings(reader)
        if not held:
            return SharedListings(state=SharedState.UNAVAILABLE if failed else SharedState.NONE)
        return SharedListings(held, SharedState.UNAVAILABLE if failed else SharedState.AVAILABLE)

    # -- the sentence ------------------------------------------------------

    @staticmethod
    def notice(lookup: SharedLookup, surface: str = "mcp") -> str:
        """One short line for a lookup that could not give teammates' memory.

        Empty when there is nothing to say (``NONE``, ``AVAILABLE``, and
        ``NOT_WIRED``, which is true of every server of a signed-out user).
        *surface* is ``"app"``, ``"cli"`` or ``"mcp"`` and names what is
        reading in the lock hints.
        """
        if lookup.state is SharedState.LOCKED and lookup.lock_reason is not None:
            named = {"cli": "the Servonaut CLI", "mcp": DEFAULT_SURFACE}.get(surface, DEFAULT_SURFACE)
            return locked_hint(lookup.lock_reason, named)
        if lookup.state is SharedState.UNAVAILABLE:
            return (
                "Memory your team shares could not be read in time, so only "
                "this computer's memory is used."
            )
        return ""

    # -- internals ---------------------------------------------------------

    async def _lookup_many(
        self,
        items: Sequence[Tuple[Dict[str, Any], Optional[Dict[str, Any]]]],
        timeout: Optional[float],
        rows: Optional[Sequence[Dict[str, Any]]] = None,
        wait_for_grants: bool = True,
    ) -> List[SharedLookup]:
        results: List[SharedLookup] = [_NONE] * len(items)
        facts: Dict[int, ShareMatches] = {}
        try:
            found = await self._resolve(
                items, results, self.read_timeout if timeout is None else timeout,
                rows, wait_for_grants, facts,
            )
            return _with_facts(found, facts)
        except Exception as exc:  # noqa: BLE001 — a fallback must never fail its caller
            logger.debug("Shared memory not read (%s)", type(exc).__name__)
            return _with_facts(results, facts)

    def _saved_answers(self) -> Tuple[List[Any], bool]:
        """The saved same-server answers as of now, and whether they could be read."""
        if self._answers is None:
            return [], True
        try:
            return list(self._answers()), True
        except Exception as exc:  # noqa: BLE001 — what may say "different" is not guessed open
            logger.debug("Same-server answers not read (%s)", type(exc).__name__)
            return [], False

    async def _resolve(
        self,
        items: Sequence[Tuple[Dict[str, Any], Optional[Dict[str, Any]]]],
        results: List[SharedLookup],
        timeout: float,
        given_rows: Optional[Sequence[Dict[str, Any]]] = None,
        wait_for_grants: bool = True,
        facts: Optional[Dict[int, ShareMatches]] = None,
    ) -> List[SharedLookup]:
        facts = {} if facts is None else facts
        reader = self._reader_provider()
        if reader is None:
            return [SharedLookup(state=SharedState.NOT_WIRED)] * len(items)

        live = [i for i, (target, requested) in enumerate(items) if not self._opted_out(target, requested)]
        if not live:
            return results
        deadline = self._clock() + max(timeout, 0.0)
        window = float(reader.cache_seconds()) if hasattr(reader, "cache_seconds") else 0.0

        if given_rows is None:
            rows = await self._rows(deadline, window)
        else:
            rows = list(given_rows)
        # A server list that could not be read gives no row match at all (not
        # even for a target that is a team row): only grants may still say.
        rows_read = rows is not None
        grants, grants_failed = await self._grants_for(
            reader, items, live, deadline, window, wait_for_grants,
        )
        pending: List[_Pending] = []
        answers, readable = self._saved_answers()
        for index in live:
            target, requested = items[index]
            matched: list = []
            base = target
            fleet = rows if rows_read else None
            found = resolve_shares(base, fleet, answers, (), readable)
            if requested and not found.candidates and not found.withheld:
                base = requested
                found = resolve_shares(base, fleet, answers, (), readable)
            if rows_read:
                matched = share_rows(base, rows)
            # A team's grant for the server's own id counts too, and is held
            # to the same answers.
            found = resolve_shares(base, fleet, answers, [
                *grant_candidates(target, grants),
                *(grant_candidates(requested, grants) if requested else ()),
            ], readable)
            candidates = list(found.candidates)
            facts[index] = found
            if candidates and not self._candidates_opted_out(target, candidates, matched):
                pending.append(_Pending(index, candidates))
            elif not candidates and (
                (grants_failed and (
                    grant_instance_id(target) or (requested and grant_instance_id(requested))
                ))
                or (not rows_read and _names_a_team_row(target, requested))
            ):
                # What the teams share could not be read: say so, never
                # "nothing shared".
                results[index] = SharedLookup(state=SharedState.UNAVAILABLE)
        if not pending:
            return results

        locked = await self._lock_reason(reader, deadline, window)
        if locked is not _OPEN:
            state = SharedState.LOCKED if locked is not None else SharedState.UNAVAILABLE
            for p in pending:
                results[p.index] = SharedLookup(
                    state=state, lock_reason=locked or None, teams=_team_names(p),
                )
            return results

        return await self._read_all(reader, pending, results, deadline, window)

    def _opted_out(self, target: Dict[str, Any], requested: Optional[Dict[str, Any]]) -> bool:
        for row in (target, requested):
            if not isinstance(row, dict):
                continue
            for instance_id, name in opt_out_keys(row):
                try:
                    if self._is_disabled(instance_id, name):
                        return True
                except Exception as exc:  # noqa: BLE001 — unsure means opted out
                    logger.debug("Memory opt-out not checked (%s)", type(exc).__name__)
                    return True
        return False

    def _candidates_opted_out(
        self, target: Dict[str, Any], candidates: list, share_rows_found: Sequence[Dict[str, Any]] = (),
    ) -> bool:
        """Whether the server a team shares is opted out.

        Asked under the real id a team files the server under, and under every
        id and name of the team's own share row (its record id, its recorded
        instance id, the name the team gave it) with the user's own row of the
        server as its twin: the same keys the MCP listing asks.
        """
        name = str(target.get("name") or "")
        try:
            if any(self._is_disabled(c.instance_id, name) for c in candidates):
                return True
            return any(
                self._is_disabled(instance_id, row_name)
                for row in share_rows_found
                for instance_id, row_name in opt_out_keys(row, target)
            )
        except Exception as exc:  # noqa: BLE001 — unsure means opted out
            logger.debug("Memory opt-out not checked (%s)", type(exc).__name__)
            return True

    async def _rows(self, deadline: float, window: float) -> Optional[Sequence[Dict[str, Any]]]:
        task = self._task(("rows",), lambda: self._rows_provider())
        if task is None:
            return None
        done, _waiting = await self._wait([task], deadline - self._clock(), window)
        if task not in done or self._failed(task):
            return None
        return task.result() or []

    async def _grants_for(
        self,
        reader: Any,
        items: Sequence[Tuple[Dict[str, Any], Optional[Dict[str, Any]]]],
        live: List[int],
        deadline: float,
        window: float,
        wait: bool,
    ) -> Tuple[Dict[Tuple[str, str], SharedListing], bool]:
        """``(team grant listings to match, whether refreshing them failed)``.

        Only when a live target has a provider-assigned id and the plan has
        team memory. A stale or missing listing set is refreshed (one request
        per team) and waited for only when *wait* is set, within the deadline;
        a refresh that failed or did not finish in time counts as failed.
        """
        if not any(
            grant_instance_id(items[i][0]) or grant_instance_id(items[i][1]) for i in live
        ):
            return {}, False
        if not self._can_list(reader) or not hasattr(reader, "cached_listings"):
            return {}, False
        failed = False
        if hasattr(reader, "prefetch_all") and not self._grants_fresh(window):
            task = self._grants_task(reader, window)
            if wait:
                if task is None:
                    failed = True
                else:
                    done, waiting = await self._wait([task], deadline - self._clock(), window)
                    failed = bool(waiting) or any(self._failed(t) for t in done)
        return self._held_listings(reader), failed

    @staticmethod
    def _can_list(reader: Any) -> bool:
        probe = getattr(reader, "can_list", None)
        try:
            return True if probe is None else bool(probe())
        except Exception:  # noqa: BLE001 — unsure means no listing
            return False

    @staticmethod
    def _held_listings(reader: Any) -> Dict[Tuple[str, str], SharedListing]:
        try:
            return dict(reader.cached_listings())
        except Exception:  # noqa: BLE001 — a fallback must never fail its caller
            return {}

    def _grants_fresh(self, window: float) -> bool:
        return (
            window > 0 and self._grants_at is not None
            and self._clock() - self._grants_at < window
        )

    def _grants_task(
        self, reader: Any, window: float, extra: Sequence[str] = (),
    ) -> Optional["asyncio.Task[Any]"]:
        async def refresh() -> None:
            if extra:
                ok = await reader.prefetch_all(extra_slugs=list(extra))
            else:
                ok = await reader.prefetch_all()
            if ok is False:
                # Not fresh, and not "nothing shared": the next caller asks
                # again, and this one is told the teams could not be read.
                raise _GrantListingFailed("a team's shared-memory listing could not be read")
            self._grants_at = self._clock()

        return self._task(("grants",), refresh)

    async def _lock_reason(self, reader: Any, deadline: float, window: float) -> Any:
        """``_OPEN`` when readable, a ``LockReason`` when locked, ``None`` when unknown."""
        unlock = self._unlock_provider()
        if unlock is None:
            probe = getattr(reader, "is_unlocked", None)
            if probe is None or probe():
                return _OPEN
            return LockReason.LOCKED_IN_APP
        task = self._task(("unlock",), lambda: unlock())
        if task is None:
            return None
        done, _waiting = await self._wait([task], deadline - self._clock(), window)
        if task not in done or self._failed(task):
            return None
        reason = task.result()
        return _OPEN if reason is None else reason

    async def _read_all(
        self,
        reader: Any,
        pending: List[_Pending],
        results: List[SharedLookup],
        deadline: float,
        window: float,
    ) -> List[SharedLookup]:
        gate = asyncio.Semaphore(_READ_CONCURRENCY)

        def start(c: Any) -> Optional["asyncio.Task[Any]"]:
            async def read() -> Any:
                async with gate:
                    return await reader.read(c.team_slug, c.team_name, c.instance_id)

            return self._task(("read", c.team_slug, c.instance_id), read)

        tasks: Dict[Tuple[int, int], Optional["asyncio.Task[Any]"]] = {}
        for p in pending:
            for n, c in enumerate(p.candidates):
                tasks[(p.index, n)] = start(c)
        done, _waiting = await self._wait(
            [t for t in tasks.values() if t is not None], deadline - self._clock(), window,
        )

        for p in pending:
            found: List[Optional[SharedMemory]] = []
            missed = False
            for n in range(len(p.candidates)):
                task = tasks[(p.index, n)]
                if task is None or task not in done or self._failed(task):
                    missed = True
                else:
                    found.append(task.result())
            combined = combine_shared(found)
            if combined is not None:
                sources = tuple(dict.fromkeys([
                    *combined.sources.values(),
                    *(copy.label for copy in combined.authored),
                    combined.team_name,
                ]))
                # ``combined`` keeps one copy of each probed module and every
                # team's notes and findings (see shared_view.authored_copies).
                results[p.index] = SharedLookup(
                    combined, SharedState.AVAILABLE, teams=tuple(s for s in sources if s),
                )
            elif missed:
                results[p.index] = SharedLookup(state=SharedState.UNAVAILABLE, teams=_team_names(p))
        return results

    def _task(self, key: _Key, factory: Callable[[], Awaitable[Any]]) -> Optional["asyncio.Task[Any]"]:
        """The task for *key*, or ``None`` while an earlier timeout holds it back.

        A running task is shared (two callers wait on one request). A task is
        never cancelled when a caller stops waiting, so its answer still warms
        the reader's cache; until the cache window has passed the key is not
        waited for again (``None``), so a held route costs one timeout, not one
        per call.
        """
        loop = asyncio.get_running_loop()
        held_until = self._skip_until.get(key)
        if held_until is not None:
            if held_until > self._clock():
                return None
            del self._skip_until[key]
        existing = self._inflight.get(key)
        if existing is not None and (existing.done() or existing.get_loop() is not loop):
            existing = None
        if existing is not None:
            return existing
        task = loop.create_task(_as_coroutine(factory))
        task.add_done_callback(_consume)
        self._inflight[key] = task

        def forget(done: "asyncio.Task[Any]", key: _Key = key) -> None:
            if self._inflight.get(key) is done:
                del self._inflight[key]
                # A read that succeeded after its caller gave up has warmed
                # the reader's cache, so the key is free again. One that
                # failed keeps its hold: asking again at once would only
                # make the next caller wait a whole timeout for the same
                # failure.
                if not self._failed(done):
                    self._skip_until.pop(key, None)

        task.add_done_callback(forget)
        return task

    async def _wait(
        self, tasks: Iterable["asyncio.Task[Any]"], timeout: float, window: float,
    ) -> Tuple[set, set]:
        """``(done, still waiting)`` after *timeout*; the waiting keys are held back for *window*."""
        unique = set(tasks)
        if not unique:
            return set(), set()
        done, waiting = await asyncio.wait(unique, timeout=max(timeout, 0.0))
        if waiting:
            until = self._clock() + max(window, 0.0)
            for key, task in self._inflight.items():
                if task in waiting:
                    self._skip_until[key] = until
        return set(done), set(waiting)

    @staticmethod
    def _failed(task: "asyncio.Task[Any]") -> bool:
        return task.cancelled() or task.exception() is not None


def _with_facts(results: List[SharedLookup], facts: Dict[int, ShareMatches]) -> List[SharedLookup]:
    """*results* with what each server's matching found: the answers to ask for or that apply."""
    out = list(results)
    for index, found in facts.items():
        if index < len(out) and (found.private or found.withheld):
            current = replace(out[index], private_matches=found.private, withheld=found.withheld)
            out[index] = _with_private_notices(current)
    return out


def _with_private_notices(found: SharedLookup) -> SharedLookup:
    """*found* whose shared memory says, for every unanswered private match, that it may be another server.

    Every reader (AI context, MCP tools, the CLI) shows the notices of the
    shared memory, so the caveat reaches them without a field of its own.
    """
    if found.shared is None or not found.private_matches:
        return found
    notices = list(found.shared.notices)
    for match in found.private_matches:
        notice = private_match_notice(match)
        if notice not in notices:
            notices.append(notice)
    return replace(found, shared=replace(found.shared, notices=tuple(notices)))


#: Sentinel: Memory Sync is unlocked and the reads may go ahead.
_OPEN = object()


class _GrantListingFailed(Exception):
    """A team's grant listing could not be read (offline, rate limited, 5xx)."""


async def _as_coroutine(factory: Callable[[], Awaitable[Any]]) -> Any:
    return await factory()


def _cache_window(reader: Any) -> float:
    return float(reader.cache_seconds()) if hasattr(reader, "cache_seconds") else 0.0


def _names_a_team_row(*rows: Any) -> bool:
    """Whether one of *rows* is a team's shared server row."""
    from servonaut.services.shared_servers import is_shared_row

    return any(isinstance(row, dict) and is_shared_row(row) for row in rows)


def _team_names(pending: "_Pending") -> Tuple[str, ...]:
    return tuple(dict.fromkeys(c.team_name for c in pending.candidates))


def _consume(task: "asyncio.Task[Any]") -> None:
    """Mark a finished task's error as seen so it is not logged as unretrieved."""
    if not task.cancelled():
        task.exception()
