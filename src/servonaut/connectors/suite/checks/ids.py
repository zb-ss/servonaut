"""Whether a server keeps its id, and no two share one."""

from __future__ import annotations

from typing import Dict, List, Optional

from servonaut.connectors.suite.bench import Bench, Listed, Skip
from servonaut.connectors.suite.checks.base import (
    FAKE, LIVE, RUN, Check, Outcome, failed, first_listing, passed, skipped, warning,
)
from servonaut.connectors.suite.checks.listing import UNMATCHED, matching
from servonaut.connectors.transport import ProcessInfo
from servonaut.providers.contract import server_id

_EXAMPLES = 3


def _changed(
    bench: Bench, before: Listed, after: Listed, then: List[dict], now: List[dict],
    event: str,
) -> Optional[str]:
    """The sentence for the first server whose id is another one *event*."""
    for old, new in zip(then, now):
        first, second = matching(before.entries, old), matching(after.entries, new)
        if first and second and first.get("id") != second.get("id"):
            return (
                f"The server named {bench.clean(first.get('name'), 100)} had the id "
                f"{bench.clean(first.get('id'), 100)} and, {event}, "
                f"{bench.clean(second.get('id'), 100)}. An id must never change: keys, "
                "notes and memory are stored under it. Use the provider's permanent id."
            )
    return None


def _replaced(bench: Bench, before: Listed, after: Listed, event: str) -> Optional[str]:
    """The sentence for an id that is gone while a new one is listed *event*.

    Needs no match by name or address. A server that is only missing, or only
    added, is for other checks.
    """
    then, now = ({str(item.get("id")) for item in listed.entries} for listed in (before, after))
    gone, new = then - now, now - then
    if not gone or not new:
        return None
    return (
        f"{event.capitalize()}, the id {bench.clean(min(gone), 100)} is gone and the id "
        f"{bench.clean(min(new), 100)} is listed instead. An id must never change: keys, "
        "notes and memory are stored under it. Use the provider's permanent id."
    )


def _steps(first: str) -> List[tuple]:
    stopped, running = ({"state": {"id": first, "state": word}} for word in ("stopped", "running"))
    return [
        ("after a restart", []),
        ("after it was renamed", [{"rename": first}]),
        ("after it got a new address", [{"readdress": first}]),
        ("after the list came in another order", [{"reorder": True}]),
        ("after it was stopped and started", [stopped, running]),
    ]


def _by_name(listed: Listed) -> Dict[str, object]:
    """Name -> id, of the names only one server has."""
    names = [str(entry.get("name")) for entry in listed.entries]
    return {
        str(entry.get("name")): entry.get("id")
        for entry in listed.entries if names.count(str(entry.get("name"))) == 1
    }


async def _after_restart(bench: Bench, before: Listed) -> Outcome:
    """With a real account nothing is changed: it is only listed once more."""
    first, second = _by_name(before), _by_name(await bench.listed())
    for name, native in first.items():
        if name in second and second[name] != native:
            return failed(
                f"The server named {bench.clean(name, 100)} had the id "
                f"{bench.clean(native, 100)} and, after a restart, "
                f"{bench.clean(second[name], 100)}. An id must never change: keys, notes "
                "and memory are stored under it. Use the provider's permanent id."
            )
    return passed()


async def stable(bench: Bench) -> Outcome:
    before = await first_listing(bench)
    if bench.real:
        return await _after_restart(bench, before)
    async with bench.stand() as stand:
        servers = stand.world()["accounts"][0]["servers"]
    if not servers:
        return skipped("The stand-in has no server.")
    if not any(matching(before.entries, server) for server in servers):
        raise Skip(UNMATCHED)
    async with bench.session() as (spec, session):
        for event, changes in _steps(servers[0]["id"]):
            async with bench.stand() as stand:
                for change in changes:
                    stand.change(**change)
                by_id = {item["id"]: item for item in stand.world()["accounts"][0]["servers"]}
                after = (
                    await bench.list_in(spec, session, Listed(ProcessInfo()))
                    if changes else await bench.listed()  # a new start
                )
            now = [by_id[item["id"]] for item in servers]
            message = (
                _changed(bench, before, after, servers, now, event)
                or _replaced(bench, before, after, event)
            )
            if message:
                return failed(message)
    return passed()


async def accounts(bench: Bench) -> Outcome:
    await first_listing(bench)
    async with bench.stand() as stand:
        world = stand.world()["accounts"]
        if len(world) < 2:
            return skipped("The stand-in has one account only.")
        # Other names, so that an id made of the name is not found here as well.
        for server in world[1]["servers"]:
            stand.change(rename=server["id"])
        first, second = await bench.listed(), await bench.listed(account=1)
    shared = {str(entry.get("id")) for entry in first.entries} & {
        str(entry.get("id")) for entry in second.entries
    }
    if shared:
        return failed(
            f"Two accounts both have a server with the id {bench.clean(min(shared), 100)}. "
            "Make the id unique, for example with the project in front."
        )
    return passed()


async def plain(bench: Bench) -> Outcome:
    listed = await first_listing(bench)
    family = bench.need_manifest().family
    hashed: Dict[str, None] = {}
    for entry in listed.entries:
        name = entry.get("id")
        if isinstance(name, str) and name and server_id(family, name) != f"{family}-{name}":
            hashed[bench.clean(name, 100)] = None
    if hashed:
        return warning(
            f"The id {next(iter(hashed))} holds characters outside A-Z a-z 0-9 . _ -, or "
            "is too long. The app will show a hash instead."
        )
    return passed()


CHECKS = (
    Check(
        "list.ids-stable", "An id that changes with the name, address, order or state.",
        "Keys, notes and memory of a server are stored under its id.",
        "Use the provider's permanent id.", stable, FAKE + LIVE,
    ),
    Check(
        "list.ids-accounts", "The same id in two accounts.",
        "The app would take two servers for one.",
        "Put something of the account in front, for example the project.", accounts,
    ),
    Check(
        "list.ids-plain", "An id the app has to replace by a hash (a warning).",
        "Nobody can read or type such an id.",
        "Use an id of letters, digits, dot, underscore and dash.", plain,
        FAKE + LIVE + RUN,
    ),
)
