"""The shared-memory lookup: order of checks, bounds, dedupe, identity, read-only."""
from __future__ import annotations

import asyncio
import time
from unittest.mock import AsyncMock, MagicMock

import pytest

from servonaut.services.memory.headless_shared import LockReason
from servonaut.services.memory.shared_lookup import (
    SharedLookup,
    SharedMemoryLookup,
    SharedState,
)
from servonaut.services.memory.shared_view import SharedListing, SharedMemory, SharedMemoryReader

SHARED_ROW = {
    "id": "share-1", "name": "web-1", "provider": "Team A", "is_shared": True,
    "team_slug": "team-a", "team_name": "Team A", "instance_id": "i-owner-1",
    "public_ip": "9.9.9.9", "port": 22, "state": "shared",
}
OWN_ROW = {"id": "i-owner-1", "name": "web-1", "public_ip": "9.9.9.9", "port": 22}


def _memory(team="Team A", slug="team-a") -> SharedMemory:
    return SharedMemory(slug, team, {
        "os": {"observed": {"distro": "Debian 12"}, "probed_at": "2026-10-20T08:00:00+00:00"},
    })


class Reader:
    """A reader double: counts reads, can hold them."""

    def __init__(self, result=None, unlocked=True, hold: asyncio.Event = None, ttl=60.0):
        self.result = result if result is not None else _memory()
        self.unlocked = unlocked
        self.hold = hold
        self.ttl = ttl
        self.reads = []
        self.listed = []
        self.listings = {}
        self.entitled = True
        self.prefetches = 0
        self.prefetch_hold = None

    def is_unlocked(self):
        return self.unlocked

    def cache_seconds(self):
        return self.ttl

    async def read(self, slug, name, instance_id):
        self.reads.append((slug, instance_id))
        if self.hold is not None:
            await self.hold.wait()
        return self.result

    async def prefetch_listing(self, slug, name=""):
        self.listed.append(slug)
        if self.hold is not None:
            await self.hold.wait()

    def cached_listings(self):
        return dict(self.listings)

    def can_list(self):
        return self.entitled

    async def prefetch_all(self, extra_slugs=()):
        self.prefetches += 1
        if self.prefetch_hold is not None:
            await self.prefetch_hold.wait()


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def _lookup(reader, *, rows=None, unlock=None, disabled=lambda i, n: False,
            timeouts=(1.0, 2.0), clock=None):
    rows_provider = AsyncMock(return_value=[dict(SHARED_ROW)] if rows is None else rows)
    return SharedMemoryLookup(
        lambda: reader, rows_provider, lambda: unlock, disabled, lambda: timeouts,
        clock or time.monotonic,
    ), rows_provider


def run(coro):
    return asyncio.run(coro)


def test_no_reader_is_not_wired_and_does_no_io():
    lookup, rows = _lookup(None)
    found = run(lookup.for_server(dict(SHARED_ROW)))
    assert found.state is SharedState.NOT_WIRED
    rows.assert_not_awaited()


def test_available_names_the_team():
    reader = Reader()
    lookup, _ = _lookup(reader)
    found = run(lookup.for_server(dict(SHARED_ROW)))
    assert found.state is SharedState.AVAILABLE
    assert found.shared.modules["os"]["observed"] == {"distro": "Debian 12"}
    assert found.teams == ("Team A",)
    assert reader.reads == [("team-a", "i-owner-1")]


@pytest.mark.parametrize("by", ["id", "name"])
def test_opted_out_instance_gets_no_lookup(by):
    reader = Reader()
    disabled = (lambda i, n: i == "share-1") if by == "id" else (lambda i, n: n == "web-1")
    lookup, rows = _lookup(reader, disabled=disabled)
    found = run(lookup.for_server(dict(SHARED_ROW)))
    assert found == SharedLookup()
    rows.assert_not_awaited()
    assert reader.reads == []


def test_opt_out_of_the_requested_row_counts_too():
    reader = Reader()
    lookup, rows = _lookup(reader, disabled=lambda i, n: n == "alias")
    found = run(lookup.for_server(dict(OWN_ROW), {"id": "x", "name": "alias"}))
    assert found.state is SharedState.NONE and reader.reads == []
    rows.assert_not_awaited()


def test_a_failing_opt_out_check_reads_as_opted_out():
    def boom(i, n):
        raise RuntimeError("x")

    reader = Reader()
    lookup, _ = _lookup(reader, disabled=boom)
    assert run(lookup.for_server(dict(SHARED_ROW))).state is SharedState.NONE
    assert reader.reads == []


def test_no_candidates_means_no_unlock_and_no_read():
    unlock = AsyncMock(return_value=None)
    reader = Reader()
    lookup, _ = _lookup(reader, rows=[], unlock=unlock)
    found = run(lookup.for_server({"id": "i-unshared", "name": "db-1", "public_ip": "8.8.8.8"}))
    assert found.state is SharedState.NONE
    unlock.assert_not_awaited()
    assert reader.reads == []


def test_lock_reason_is_passed_through():
    unlock = AsyncMock(return_value=LockReason.NOT_KEPT)
    reader = Reader()
    lookup, _ = _lookup(reader, unlock=unlock)
    found = run(lookup.for_server(dict(SHARED_ROW)))
    assert found.state is SharedState.LOCKED
    assert found.lock_reason is LockReason.NOT_KEPT
    assert found.teams == ("Team A",)
    assert reader.reads == []
    assert "Servonaut" in SharedMemoryLookup.notice(found, "mcp")


def test_without_an_unlock_the_app_lock_is_read_never_changed():
    reader = Reader(unlocked=False)
    lookup, _ = _lookup(reader, unlock=None)
    found = run(lookup.for_server(dict(SHARED_ROW)))
    assert found.state is SharedState.LOCKED
    assert found.lock_reason is LockReason.LOCKED_IN_APP
    assert reader.reads == []


def test_timeout_returns_within_the_bound_and_a_second_call_returns_at_once():
    hold = asyncio.Event()
    reader = Reader(hold=hold)
    lookup, _ = _lookup(reader, timeouts=(0.1, 0.1))

    async def scenario():
        started = time.monotonic()
        first = await lookup.for_server(dict(SHARED_ROW), timeout=0.1)
        first_took = time.monotonic() - started
        started = time.monotonic()
        second = await lookup.for_server(dict(SHARED_ROW), timeout=5.0)
        second_took = time.monotonic() - started
        hold.set()
        await asyncio.sleep(0.05)
        return first, first_took, second, second_took

    first, first_took, second, second_took = run(scenario())
    assert first.state is SharedState.UNAVAILABLE and first.teams == ("Team A",)
    assert first_took < 1.0
    assert second.state is SharedState.UNAVAILABLE
    assert second_took < 0.05, "a held route must not delay later calls inside the window"
    assert len(reader.reads) == 1, "the held read is shared, not repeated"


def test_a_timed_out_read_still_finishes_and_a_later_call_gets_it():
    hold = asyncio.Event()
    reader = Reader(hold=hold)
    lookup, _ = _lookup(reader)

    async def scenario():
        first = await lookup.for_server(dict(SHARED_ROW), timeout=0.05)
        hold.set()
        await asyncio.sleep(0.05)  # the bare task finishes in the background
        second = await lookup.for_server(dict(SHARED_ROW), timeout=1.0)
        return first, second

    first, second = run(scenario())
    assert first.state is SharedState.UNAVAILABLE
    assert second.state is SharedState.AVAILABLE


def test_skip_ends_when_the_cache_window_passes():
    hold = asyncio.Event()
    reader = Reader(hold=hold, ttl=60.0)
    clock = Clock()
    lookup, _ = _lookup(reader, clock=clock)

    async def scenario():
        await lookup.for_server(dict(SHARED_ROW), timeout=0.05)
        clock.now += 61.0
        started = time.monotonic()
        again = await lookup.for_server(dict(SHARED_ROW), timeout=0.05)
        return again, time.monotonic() - started

    again, took = run(scenario())
    assert again.state is SharedState.UNAVAILABLE
    assert took >= 0.04, "after the window it waits (once) again"


def test_a_held_rows_read_does_not_delay_later_calls_either():
    hold = asyncio.Event()

    async def slow_rows():
        await hold.wait()
        return [dict(SHARED_ROW)]

    reader = Reader()
    lookup = SharedMemoryLookup(
        lambda: reader, slow_rows, lambda: None, lambda i, n: False, lambda: (1.0, 1.0),
    )

    async def scenario():
        await lookup.for_server(dict(SHARED_ROW), timeout=0.05)
        started = time.monotonic()
        found = await lookup.for_server(dict(SHARED_ROW), timeout=5.0)
        took = time.monotonic() - started
        hold.set()
        await asyncio.sleep(0.01)
        return found, took

    found, took = run(scenario())
    # Not "nothing shared": the team's server list could not be read.
    assert found.state is SharedState.UNAVAILABLE
    # Far from the 5 seconds it may wait, also on a busy machine.
    assert took < 2.5


def test_two_concurrent_callers_cause_one_read():
    hold = asyncio.Event()
    reader = Reader(hold=hold)
    lookup, _ = _lookup(reader)

    async def scenario():
        a = asyncio.ensure_future(lookup.for_server(dict(SHARED_ROW), timeout=2.0))
        b = asyncio.ensure_future(lookup.for_server(dict(SHARED_ROW), timeout=2.0))
        await asyncio.sleep(0.05)
        hold.set()
        return await asyncio.gather(a, b)

    a, b = run(scenario())
    assert a.state is b.state is SharedState.AVAILABLE
    assert len(reader.reads) == 1


def test_a_read_that_raises_is_unavailable_and_never_raises_out():
    reader = Reader()
    reader.read = AsyncMock(side_effect=RuntimeError("offline"))
    lookup, _ = _lookup(reader)
    assert run(lookup.for_server(dict(SHARED_ROW))).state is SharedState.UNAVAILABLE


def test_nothing_readable_is_none():
    reader = Reader()
    reader.read = AsyncMock(return_value=None)
    lookup, _ = _lookup(reader)
    assert run(lookup.for_server(dict(SHARED_ROW))).state is SharedState.NONE


def test_two_teams_are_combined_and_both_named():
    first = _memory("Team A", "team-a")
    second = SharedMemory("team-b", "Team B", {
        "services": {"observed": {"x": 1}, "probed_at": "2026-10-21T08:00:00+00:00"},
    })
    rows = [dict(SHARED_ROW), {**SHARED_ROW, "id": "share-2", "team_slug": "team-b", "team_name": "Team B"}]
    reader = Reader()
    reader.read = AsyncMock(side_effect=lambda slug, name, iid: first if slug == "team-a" else second)
    lookup, _ = _lookup(reader, rows=rows)
    found = run(lookup.for_server(dict(OWN_ROW)))
    assert found.state is SharedState.AVAILABLE
    assert set(found.teams) == {"Team A", "Team B"}
    assert set(found.shared.modules) == {"os", "services"}


# -- identity table ----------------------------------------------------------


@pytest.mark.parametrize(
    "own, expected",
    [
        ({"id": "i-owner-1", "name": "other", "public_ip": "1.1.1.1", "port": 22}, True),
        ({"id": "i-mine", "name": "other", "public_ip": "9.9.9.9", "port": 22}, True),
        ({"id": "i-mine", "name": "web-1", "public_ip": "1.1.1.1", "port": 22}, False),
        ({"id": "i-mine", "name": "other", "public_ip": "9.9.9.9", "port": 2222}, False),
        ({"id": "i-mine", "name": "other", "private_ip": "10.0.0.5", "port": 22}, False),
    ],
    ids=["id", "address+port", "name only", "other port", "private ip only"],
)
def test_identity_matching(own, expected):
    reader = Reader()
    lookup, _ = _lookup(reader, rows=[{**SHARED_ROW, "private_ip": "10.0.0.5"}])
    found = run(lookup.for_server(own))
    assert (found.state is SharedState.AVAILABLE) is expected
    assert bool(reader.reads) is expected


def test_the_requested_row_is_tried_when_the_target_matches_nothing():
    reader = Reader()
    lookup, _ = _lookup(reader)
    found = run(lookup.for_server({"id": "zzz", "name": "zzz"}, dict(OWN_ROW)))
    assert found.state is SharedState.AVAILABLE


# -- several servers -----------------------------------------------------------


def test_for_servers_reads_rows_and_unlock_once_and_keeps_order():
    unlock = AsyncMock(return_value=None)
    reader = Reader()
    lookup, rows = _lookup(reader, unlock=unlock)
    targets = [{"id": "i-unshared", "name": "db", "public_ip": "8.8.8.8"}, dict(OWN_ROW), dict(SHARED_ROW)]
    found = run(lookup.for_servers(targets))
    assert [f.state for f in found] == [SharedState.NONE, SharedState.AVAILABLE, SharedState.AVAILABLE]
    assert rows.await_count == 1
    assert unlock.await_count == 1
    assert len(reader.reads) == 1, "two targets of one server share one read"


def test_for_servers_keeps_partial_results_at_the_deadline():
    hold = asyncio.Event()
    reader = Reader()
    other = {**SHARED_ROW, "id": "share-9", "instance_id": "i-owner-9", "public_ip": "8.8.4.4"}

    async def read(slug, name, iid):
        if iid == "i-owner-9":
            await hold.wait()
        return _memory()

    reader.read = read
    lookup, _ = _lookup(reader, rows=[dict(SHARED_ROW), other])

    async def scenario():
        found = await lookup.for_servers([dict(SHARED_ROW), other], timeout=0.1)
        hold.set()
        await asyncio.sleep(0.02)
        return found

    found = run(scenario())
    assert found[0].state is SharedState.AVAILABLE
    assert found[1].state is SharedState.UNAVAILABLE


# -- listings -------------------------------------------------------------------


def test_team_listings_asks_once_per_team_and_never_reads():
    reader = Reader()
    listing = SharedListing("team-a", "Team A", 2, "", instance={"instance_id": "i-owner-1"})
    reader.listings = {("team-a", "i-owner-1"): listing, ("team-z", "x"): listing}
    lookup, _ = _lookup(reader)
    rows = [dict(SHARED_ROW), {**SHARED_ROW, "id": "share-2", "instance_id": "i-2"}, dict(OWN_ROW)]
    found = run(lookup.team_listings(rows))
    assert reader.listed == ["team-a"]
    assert reader.reads == []
    assert found.state is SharedState.AVAILABLE
    assert list(found.listings) == [("team-a", "i-owner-1")]


def test_team_listings_without_team_rows_does_nothing():
    reader = Reader()
    lookup, _ = _lookup(reader)
    found = run(lookup.team_listings([dict(OWN_ROW)]))
    assert found.state is SharedState.NONE and reader.listed == []


def test_team_listings_failure_is_unavailable():
    reader = Reader()
    reader.prefetch_listing = AsyncMock(side_effect=RuntimeError("down"))
    lookup, _ = _lookup(reader)
    assert run(lookup.team_listings([dict(SHARED_ROW)])).state is SharedState.UNAVAILABLE


def test_team_listings_timeout_is_unavailable_and_bounded():
    reader = Reader(hold=asyncio.Event())
    lookup, _ = _lookup(reader)

    async def scenario():
        started = time.monotonic()
        found = await lookup.team_listings([dict(SHARED_ROW)], timeout=0.05)
        return found, time.monotonic() - started

    found, took = run(scenario())
    assert found.state is SharedState.UNAVAILABLE and took < 1.0


def test_team_listings_without_a_reader_is_not_wired():
    lookup, _ = _lookup(None)
    assert run(lookup.team_listings([dict(SHARED_ROW)])).state is SharedState.NOT_WIRED


# -- read-only against the real reader ------------------------------------------


def test_the_real_reader_path_only_calls_read_methods():
    from servonaut.services.memory.team_service import TeamMemoryService

    team_service = MagicMock(spec=TeamMemoryService)
    team_service.is_unlocked.return_value = True
    team_service.list_shared_instances = AsyncMock(return_value=[])
    reader = SharedMemoryReader(team_service, lambda: 60.0)
    lookup, _ = _lookup(reader)
    run(lookup.for_server(dict(SHARED_ROW)))
    run(lookup.team_listings([dict(SHARED_ROW)]))
    called = {call[0] for call in team_service.method_calls}
    # Reads only: the caller's own id (to merge the listing) and every
    # sharer's copies are read methods too.
    assert called <= {"is_unlocked", "list_shared_instances", "read_shared_module",
                      "read_shared_copies", "caller_user_id"}, called
    assert "list_shared_instances" in called


def test_notice_lines():
    assert SharedMemoryLookup.notice(SharedLookup()) == ""
    assert SharedMemoryLookup.notice(SharedLookup(state=SharedState.NOT_WIRED)) == ""
    assert SharedMemoryLookup.notice(SharedLookup(state=SharedState.AVAILABLE)) == ""
    assert "could not be read" in SharedMemoryLookup.notice(SharedLookup(state=SharedState.UNAVAILABLE))
    locked = SharedLookup(state=SharedState.LOCKED, lock_reason=LockReason.LOCKED_IN_APP)
    assert SharedMemoryLookup.notice(locked, "app").startswith("Memory Sync is locked.")
    cli = SharedLookup(state=SharedState.LOCKED, lock_reason=LockReason.NOT_KEPT)
    assert "the Servonaut CLI" in SharedMemoryLookup.notice(cli, "cli")


# -- grants without a shared-server row -------------------------------------------

GRANT = SharedListing(
    "team-a", "Team A", 1, "2026-10-20T08:00:00+00:00", instance={"instance_id": "i-owner-1"},
    modules=("os",),
)
GRANTS = {("team-a", "i-owner-1"): GRANT}


def _control_matches(reader):
    """A valid server on a fresh lookup over the same reader: the grant is found.

    Pairs a negative case with its positive twin, so the negative cannot pass
    only because grants were never looked at.
    """
    lookup, _ = _lookup(reader, rows=[])
    found = run(lookup.for_server(dict(OWN_ROW)))
    assert found.state is SharedState.AVAILABLE and ("team-a", "i-owner-1") in reader.reads


def _grant_reader(**kwargs):
    reader = Reader(**kwargs)
    reader.listings = dict(GRANTS)
    return reader


def test_a_grant_with_no_shared_server_row_is_matched_by_provider_id():
    reader = _grant_reader()
    lookup, _ = _lookup(reader, rows=[])
    found = run(lookup.for_server(dict(OWN_ROW)))
    assert found.state is SharedState.AVAILABLE and found.teams == ("Team A",)
    assert reader.reads == [("team-a", "i-owner-1")]


def test_a_row_and_a_grant_of_the_same_team_read_once():
    reader = _grant_reader()
    lookup, _ = _lookup(reader)
    run(lookup.for_server(dict(OWN_ROW)))
    assert reader.reads == [("team-a", "i-owner-1")]
    assert reader.prefetches == 1, "the grant listing was looked at, and still one read"


def test_a_grant_of_another_team_is_added_to_the_row_match():
    reader = _grant_reader()
    reader.listings[("team-b", "i-owner-1")] = SharedListing(
        "team-b", "Team B", 1, "", instance={"instance_id": "i-owner-1"}, modules=("os",),
    )
    lookup, _ = _lookup(reader)
    run(lookup.for_server(dict(OWN_ROW)))
    assert sorted(reader.reads) == [("team-a", "i-owner-1"), ("team-b", "i-owner-1")]


@pytest.mark.parametrize(
    "target",
    [
        {"id": "custom-web-1", "name": "web-1", "provider": "custom", "is_custom": True},
        {"id": "custom-web-1", "name": "web-1"},
        {"id": "share-9", "name": "web-1", "is_shared": True, "team_slug": "team-z", "state": "shared"},
        {"id": "", "name": "web-1"},
    ],
    ids=["custom server", "custom id only", "team share record id", "no id"],
)
def test_only_provider_assigned_ids_match_a_grant(target):
    reader = Reader()
    reader.listings = {
        (slug, target["id"]): SharedListing(slug, "T", 1, "", modules=("os",)) for slug in ("team-a",)
    }
    reader.listings[("team-a", "i-owner-1")] = GRANT
    lookup, _ = _lookup(reader, rows=[])
    assert run(lookup.for_server(target)).state is SharedState.NONE
    assert reader.reads == []
    _control_matches(reader)


def test_a_name_that_equals_a_grants_id_does_not_match():
    reader = _grant_reader()
    lookup, _ = _lookup(reader, rows=[])
    assert run(lookup.for_server({"id": "i-other", "name": "i-owner-1"})).state is SharedState.NONE
    assert reader.reads == []
    _control_matches(reader)


def test_nothing_is_listed_or_read_signed_out_or_without_the_plan():
    reader = _grant_reader()
    reader.entitled = False
    lookup, rows = _lookup(reader, rows=[])
    assert run(lookup.for_server(dict(OWN_ROW))).state is SharedState.NONE
    assert reader.prefetches == 0 and reader.reads == []
    assert lookup.refresh_grants_soon() is False
    assert lookup.has_grant_listings() is False
    assert run(lookup.team_listings([], grants=True)).listings == {}
    assert reader.prefetches == 0
    reader.entitled = True
    assert run(_lookup(reader, rows=[])[0].for_server(dict(OWN_ROW))).state is SharedState.AVAILABLE
    assert reader.prefetches == 1


def test_listings_are_refreshed_once_per_cache_window():
    reader = _grant_reader()
    clock = Clock()
    lookup, _ = _lookup(reader, rows=[], clock=clock)
    for _ in range(3):
        run(lookup.for_server(dict(OWN_ROW)))
    assert reader.prefetches == 1
    clock.now += 61.0
    run(lookup.for_server(dict(OWN_ROW)))
    assert reader.prefetches == 2


def test_a_fleet_wide_call_makes_one_listing_and_reads_only_what_is_granted():
    reader = _grant_reader()
    lookup, _ = _lookup(reader, rows=[])
    targets = [{"id": f"i-other-{n}", "name": f"n{n}"} for n in range(25)] + [dict(OWN_ROW)]
    found = run(lookup.for_servers(targets))
    assert reader.prefetches == 1
    assert reader.reads == [("team-a", "i-owner-1")]
    assert [f.state for f in found].count(SharedState.AVAILABLE) == 1


def test_a_target_with_no_provider_id_does_not_trigger_a_listing():
    reader = _grant_reader()
    lookup, _ = _lookup(reader, rows=[])
    run(lookup.for_server({"id": "custom-x", "name": "x", "is_custom": True}))
    assert reader.prefetches == 0
    run(lookup.for_server(dict(OWN_ROW)))
    assert reader.prefetches == 1


def test_not_waiting_for_grants_uses_what_is_held_and_refreshes_behind_the_call():
    hold = asyncio.Event()
    reader = _grant_reader()
    reader.prefetch_hold = hold
    lookup, _ = _lookup(reader, rows=[])

    async def scenario():
        started = time.monotonic()
        found = await lookup.for_servers([dict(OWN_ROW)], timeout=5.0, rows=[], wait_for_grants=False)
        took = time.monotonic() - started
        await asyncio.sleep(0)
        started_refresh = reader.prefetches
        hold.set()
        await asyncio.sleep(0.01)
        return found, took, started_refresh

    found, took, started_refresh = run(scenario())
    assert found[0].state is SharedState.AVAILABLE, "the held listing is used"
    # Far from the 5 seconds it may wait, also on a busy machine.
    assert took < 2.5 and started_refresh == 1


def test_not_waiting_with_nothing_held_gives_nothing_at_once():
    hold = asyncio.Event()
    reader = Reader()
    reader.prefetch_hold = hold
    lookup, rows = _lookup(reader)

    async def scenario():
        started = time.monotonic()
        found = await lookup.for_servers([dict(OWN_ROW)], timeout=5.0, rows=[], wait_for_grants=False)
        took = time.monotonic() - started
        hold.set()
        await asyncio.sleep(0.01)
        return found, took

    found, took = run(scenario())
    assert found[0].state is SharedState.NONE and took < 0.5
    rows.assert_not_awaited()


def test_given_rows_replace_the_server_list_read():
    reader = _grant_reader()
    lookup, rows = _lookup(reader)
    run(lookup.for_servers([dict(OWN_ROW)], rows=[]))
    rows.assert_not_awaited()


def test_waiting_for_grants_is_bounded_by_the_timeout():
    hold = asyncio.Event()
    reader = Reader()
    reader.prefetch_hold = hold
    lookup, _ = _lookup(reader, rows=[])

    async def scenario():
        started = time.monotonic()
        found = await lookup.for_server(dict(OWN_ROW), timeout=0.1)
        took = time.monotonic() - started
        hold.set()
        await asyncio.sleep(0.01)
        return found, took

    found, took = run(scenario())
    # The grants could not be read in time: said, never "nothing shared".
    assert found.state is SharedState.UNAVAILABLE and took < 1.0
    assert reader.prefetches == 1, "the refresh was started and the call still returned in time"


def test_a_grant_of_an_opted_out_server_is_not_read():
    reader = _grant_reader()
    lookup, _ = _lookup(reader, rows=[], disabled=lambda i, n: n == "web-1")
    assert run(lookup.for_server(dict(OWN_ROW))).state is SharedState.NONE
    assert reader.reads == []
    _control_matches(reader)


def test_a_grant_never_reads_a_locked_key():
    reader = _grant_reader(unlocked=False)
    lookup, _ = _lookup(reader, rows=[], unlock=None)
    found = run(lookup.for_server(dict(OWN_ROW)))
    assert found.state is SharedState.LOCKED and reader.reads == []


# -- the opt-out keys of the team's own row ------------------------------------------


def test_opt_out_by_the_share_rows_own_id_is_honoured_for_an_own_server():
    reader = Reader()
    lookup, _ = _lookup(reader, disabled=lambda i, n: i == "share-1")
    own = {"id": "i-owner-1", "name": "other-name", "public_ip": "9.9.9.9", "port": 22}
    assert run(lookup.for_server(own)).state is SharedState.NONE
    assert reader.reads == []


def test_opt_out_by_the_name_the_team_gave_the_server_is_honoured():
    reader = Reader()
    row = {**SHARED_ROW, "name": "web-1 (team copy)"}
    lookup, _ = _lookup(reader, rows=[row], disabled=lambda i, n: n == "web-1 (team copy)")
    own = {"id": "i-owner-1", "name": "other-name", "public_ip": "9.9.9.9", "port": 22}
    assert run(lookup.for_server(own)).state is SharedState.NONE
    assert reader.reads == []


def test_other_names_and_ids_still_read():
    reader = Reader()
    lookup, _ = _lookup(reader, disabled=lambda i, n: i == "unrelated")
    own = {"id": "i-owner-1", "name": "other-name", "public_ip": "9.9.9.9", "port": 22}
    assert run(lookup.for_server(own)).state is SharedState.AVAILABLE
    assert reader.reads == [("team-a", "i-owner-1")]
