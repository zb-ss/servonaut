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
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Awaitable, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from servonaut.services.memory.headless_shared import (
    DEFAULT_SURFACE,
    LockReason,
    locked_hint,
)
from servonaut.services.memory.shared_view import (
    SharedListing,
    SharedMemory,
    combine_shared,
    share_candidates,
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
    """

    shared: Optional[SharedMemory] = None
    state: SharedState = SharedState.NONE
    lock_reason: Optional[LockReason] = None
    teams: Tuple[str, ...] = ()
    #: What each team supplied, before the teams were combined. ``shared``
    #: keeps one copy of each module, so a reader that needs every team's
    #: copy of one (the findings) reads it here.
    parts: Tuple[SharedMemory, ...] = ()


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
    """

    def __init__(
        self,
        reader_provider: Callable[[], Any],
        rows_provider: Callable[[], Awaitable[Sequence[Dict[str, Any]]]],
        unlock_provider: Callable[[], Optional[Callable[[], Awaitable[Optional[LockReason]]]]],
        is_disabled: Callable[[str, str], bool],
        timeouts: Callable[[], Tuple[float, float]],
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._reader_provider = reader_provider
        self._rows_provider = rows_provider
        self._unlock_provider = unlock_provider
        self._is_disabled = is_disabled
        self._timeouts = timeouts
        self._clock = clock
        self._inflight: Dict[_Key, "asyncio.Task[Any]"] = {}
        # A key that timed out is not waited for again until this time.
        self._skip_until: Dict[_Key, float] = {}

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
    ) -> SharedLookup:
        """What the teams share of *target*.

        Order: no reader -> ``NOT_WIRED`` (no IO); opted out (by id or name,
        for *target* and *requested*) -> ``NONE``; no team shares it ->
        ``NONE`` (no unlock, no key lookup); Memory Sync locked -> ``LOCKED``;
        then the reads, bounded by *timeout* (default :attr:`read_timeout`).
        Never raises.
        """
        found = await self._lookup_many([(target, requested)], timeout)
        return found[0]

    # -- several servers -------------------------------------------------

    async def for_servers(
        self,
        targets: Sequence[Dict[str, Any]],
        *,
        timeout: Optional[float] = None,
    ) -> List[SharedLookup]:
        """One answer per target, in order, sharing one rows read, one unlock
        check and one overall deadline (default :attr:`context_timeout`).

        Reads run a few at a time; whatever finished by the deadline is kept.
        """
        wait = self.context_timeout if timeout is None else timeout
        return await self._lookup_many([(t, None) for t in targets], wait)

    # -- listings ---------------------------------------------------------

    async def team_listings(
        self, rows: Iterable[Dict[str, Any]], *, timeout: Optional[float] = None,
    ) -> SharedListings:
        """What every team in *rows* lists as shared: one request per team.

        Never opens a server (``reader.read`` is not called) and needs no key.
        """
        reader = self._reader_provider()
        if reader is None:
            return SharedListings(state=SharedState.NOT_WIRED)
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
        tasks = [
            self._task(("listing", slug), lambda s=slug, n=name: reader.prefetch_listing(s, n))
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
    ) -> List[SharedLookup]:
        results: List[SharedLookup] = [_NONE] * len(items)
        try:
            return await self._resolve(items, results, self.read_timeout if timeout is None else timeout)
        except Exception as exc:  # noqa: BLE001 — a fallback must never fail its caller
            logger.debug("Shared memory not read (%s)", type(exc).__name__)
            return results

    async def _resolve(
        self,
        items: Sequence[Tuple[Dict[str, Any], Optional[Dict[str, Any]]]],
        results: List[SharedLookup],
        timeout: float,
    ) -> List[SharedLookup]:
        reader = self._reader_provider()
        if reader is None:
            return [SharedLookup(state=SharedState.NOT_WIRED)] * len(items)

        live = [i for i, (target, requested) in enumerate(items) if not self._opted_out(target, requested)]
        if not live:
            return results
        deadline = self._clock() + max(timeout, 0.0)
        window = float(reader.cache_seconds()) if hasattr(reader, "cache_seconds") else 0.0

        rows = await self._rows(deadline, window)
        if rows is None:
            return results
        pending: List[_Pending] = []
        for index in live:
            target, requested = items[index]
            candidates = share_candidates(target, rows) or (
                share_candidates(requested, rows) if requested else []
            )
            if candidates and not self._candidates_opted_out(target, candidates):
                pending.append(_Pending(index, candidates))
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

    def _candidates_opted_out(self, target: Dict[str, Any], candidates: list) -> bool:
        """Whether the real id a team files the server under is opted out."""
        name = str(target.get("name") or "")
        try:
            return any(self._is_disabled(c.instance_id, name) for c in candidates)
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
                sources = tuple(dict.fromkeys([*combined.sources.values(), combined.team_name]))
                results[p.index] = SharedLookup(
                    combined, SharedState.AVAILABLE, teams=tuple(s for s in sources if s),
                    parts=tuple(part for part in found if part is not None and part.modules),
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


#: Sentinel: Memory Sync is unlocked and the reads may go ahead.
_OPEN = object()


async def _as_coroutine(factory: Callable[[], Awaitable[Any]]) -> Any:
    return await factory()


def _team_names(pending: "_Pending") -> Tuple[str, ...]:
    return tuple(dict.fromkeys(c.team_name for c in pending.candidates))


def _consume(task: "asyncio.Task[Any]") -> None:
    """Mark a finished task's error as seen so it is not logged as unretrieved."""
    if not task.cancelled():
        task.exception()
