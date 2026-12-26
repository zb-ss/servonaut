"""Whether every server is listed, once, in pages the app takes."""

from __future__ import annotations

import json
from collections import Counter
from typing import Any, List, Optional

from servonaut.connectors.backend import read_first_page
from servonaut.connectors.suite.bench import Bench, Listed, Skip
from servonaut.connectors.suite.checks.base import (
    FAKE, LIVE, RUN, Check, Outcome, failed, first_listing, found, passed, skipped,
    warning,
)
from servonaut.connectors.transport import ProcessInfo
from servonaut.providers.contract import ProviderError, check_listing

#: More servers than one page of most providers, and more than one page of the app's.
MANY = 1203
_COUNTS = (0, 1, 101)
_EXAMPLES = 3


#: Said when nothing can be compared with the stand-in's servers.
UNMATCHED = (
    "The stand-in's servers could not be matched with the listed ones by name, "
    "address or host name, so nothing was compared. Give each listed server the "
    "provider's name or one of its addresses."
)


def matching(entries: List[dict], server: dict) -> Optional[dict]:
    """The listed entry of a server of the stand-in: by its name, else an address."""
    for field in ("name", "public_ip", "private_ip", "hostname"):
        wanted = server.get(field)
        for entry in entries:
            if wanted and entry.get(field) == wanted:
                return entry
    return None


def _lost(entries: List[dict], servers: List[dict]) -> List[dict]:
    names = {str(entry.get("name")) for entry in entries}
    addresses = {str(entry.get("public_ip")) for entry in entries}
    return [
        item for item in servers
        if item["name"] not in names and item["public_ip"] not in addresses
    ]


def _short(entries: List[dict], servers: List[dict]) -> str:
    """The sentence for servers that are not there; "" when all are."""
    listed = len({str(entry.get("id")) for entry in entries})
    lost = _lost(entries, servers) if listed < len(servers) else []
    if not lost:
        return ""
    ids = ", ".join(str(item["id"]) for item in lost[:_EXAMPLES])
    return (
        f"The provider has {len(servers)} servers and the connector listed {listed}. "
        f"Missing, for example: {ids}. A further page of the provider's list was "
        "probably not fetched."
    )


def _stopped_by(bench: Bench, listed: Listed) -> str:
    """The check that says why the listing was stopped, if one of them does."""
    if _page_problem(bench, listed):
        return "list.pages"
    failure = listed.info.failure
    if failure is not None and failure.code == "too_many_messages":
        return "list.quiet"
    if sum(map(_bytes, listed.pages)) > bench.limits.max_listing_bytes:
        return "list.size"
    return ""


def _count_problem(
    bench: Bench, listed: Listed, count: int, servers: List[dict],
) -> str:
    if listed.listing is None:
        cause = _stopped_by(bench, listed)
        if cause:
            return f"Listing {count} servers failed. See {cause}."
        return f"Listing {count} servers failed: {listed.error}"
    return _short(listed.entries, servers)


async def all_servers(bench: Bench) -> Outcome:
    await first_listing(bench)
    async with bench.session() as (spec, session):
        for count in _COUNTS:
            async with bench.stand(count) as stand:
                servers = stand.world()["accounts"][0]["servers"]
                listed = await bench.list_in(spec, session, Listed(ProcessInfo()))
            message = _count_problem(bench, listed, count, servers)
            if message:
                return failed(message)
    async with bench.stand(MANY) as stand:
        servers = stand.world()["accounts"][0]["servers"]
    message = _count_problem(bench, await bench.big(MANY), MANY, servers)
    return failed(message) if message else passed()


async def once(bench: Bench) -> Outcome:
    listings = [await first_listing(bench)]
    if not bench.real:
        # The first one may fit into one page of the provider.
        long = await bench.big(MANY)
        if long.listing is not None:  # else another check says why it stopped
            listings.append(long)
    messages: dict = {}
    for listed in listings:
        seen = Counter(str(entry.get("id")) for entry in listed.entries)
        messages.update(dict.fromkeys(
            f"The server {bench.clean(name, 100)} is listed twice."
            for name, count in seen.items() if count > 1
        ))
    return found(list(messages))


async def live_count(bench: Bench) -> Outcome:
    if bench.expect is None:
        return skipped("Give --expect-servers N to check the number.")
    listed = await first_listing(bench)
    count = len({str(entry.get("id")) for entry in listed.entries})
    if count != bench.expect:
        return failed(f"You said the account has {bench.expect} servers; {count} were listed.")
    return passed()


def _page_problem(bench: Bench, listed: Listed) -> str:
    seen: set = set()
    for page in listed.pages:
        servers, cursor = page.get("servers"), page.get("next_cursor")
        if isinstance(servers, list) and len(servers) > bench.limits.max_page_servers:
            return (
                f"One answer held {len(servers)} servers. At most "
                f"{bench.limits.max_page_servers} are allowed; give the rest with "
                "`next_cursor`."
            )
        if isinstance(cursor, str):
            if len(cursor) > bench.limits.max_cursor_chars:
                return (
                    f"A page cursor has {len(cursor)} characters; at most "
                    f"{bench.limits.max_cursor_chars} are allowed."
                )
            if cursor in seen:
                return "A page cursor was used twice."
            seen.add(cursor)
    failure = listed.info.failure
    if failure is not None and failure.code == "message_too_large":
        return "It sent one message that is too large. Give the servers in pages."
    return ""


async def pages(bench: Bench) -> Outcome:
    await first_listing(bench)
    problem = _page_problem(bench, await bench.big(MANY))
    return failed(problem) if problem else passed()


async def complete_stated(bench: Bench) -> Outcome:
    listed = await first_listing(bench)
    if any(not isinstance(page.get("complete"), bool) for page in listed.pages):
        return failed('A page of the server list has no "complete" that is true or false.')
    return passed()


async def partial_is_said(bench: Bench) -> Outcome:
    await first_listing(bench)
    healthy = await bench.big(MANY)
    if healthy.listing is None:
        raise Skip(f"Listing {MANY} servers fails without a fault, too.")
    async with bench.stand(MANY) as stand:
        stand.scenario("page2_fails")
        listed = await bench.listed()
        hit = any((item.get("status") or 0) >= 500 for item in stand.record())
    if not hit:
        return skipped("It asks for one page only, so no later one could fail.")
    if listed.said_complete and len(listed.entries) < len(healthy.entries):
        return failed(
            "The provider failed while the servers were listed, but the connector "
            f'answered "complete" with {len(listed.entries)} of '
            f"{len(healthy.entries)}. The app would then forget the missing servers. "
            'Fail the listing, or answer "complete": false with a problem.'
        )
    return passed()


async def part_fails(bench: Bench) -> Outcome:
    healthy = await first_listing(bench)
    async with bench.stand() as stand:
        world = stand.world()
        servers, parts = world["accounts"][0]["servers"], world["parts"]
        others = [item for item in servers if parts and item["part"] != parts[0]]
        if not others or len(others) == len(servers):
            return skipped("The stand-in has no second region.")
        down = str(parts[0])
        stand.scenario("part_down", part=down)
        listed = await bench.listed()
        hit = any((item.get("status") or 0) >= 500 for item in stand.record())
    if not hit:
        return skipped("It does not ask for one region after the other.")
    if listed.listing is None:
        return Outcome(
            "warning",
            f"The region {down} failed and the whole listing failed with it. List each "
            "part separately.",
        )
    if len(_lost(listed.entries, others)) > len(_lost(healthy.entries, others)):
        return failed(
            f"The region {down} failed and the connector lost the servers of the other "
            "regions as well. List each part separately."
        )
    if listed.said_complete and len(listed.entries) < len(healthy.entries):
        return failed(
            f'The region {down} failed and the connector answered "complete" without '
            'its servers. Answer "complete": false and name the region in a problem.'
        )
    return passed()


def _rejected(spec: Any, bench: Bench, entry: dict) -> str:
    """Why the app would leave this entry out, by the app's own reading of it."""
    try:
        listing = read_first_page(spec, bench.limits, {"servers": [entry], "complete": True})
        problems = check_listing(spec.family, listing)[1]
    except ProviderError as exc:
        return exc.message
    return problems[0].message if problems else ""


async def records(bench: Bench) -> Outcome:
    listed = await first_listing(bench)
    spec = await bench.spec()
    messages = []
    for entry in listed.entries[:MANY]:
        reason = _rejected(spec, bench, entry)
        if reason:
            name = bench.clean(entry.get("id"), 100)
            messages.append(f"The app would leave out the server {name}: {reason}")
    return found(messages)


async def addresses(bench: Bench) -> Outcome:
    entries = (await first_listing(bench)).entries
    fields = ("public_ip", "private_ip", "hostname")
    if entries and not any(entry.get(name) for entry in entries for name in fields):
        return warning(
            "No server has an address, so Servonaut can't connect to any of them over SSH."
        )
    return passed()


async def quiet(bench: Bench) -> Outcome:
    await first_listing(bench)
    info = (await bench.big(MANY)).info
    most = bench.limits.transport.max_unsolicited_messages_per_minute
    stopped = info.failure is not None and info.failure.code == "too_many_messages"
    if stopped or info.messages > most:
        return failed(
            f"It sent {info.messages} messages that are not answers while listing. "
            f"Above {most} a minute the app stops the connector."
        )
    return passed()


def _bytes(page: dict) -> int:
    """As the app counts a page."""
    text = json.dumps(page, ensure_ascii=False, separators=(",", ":"))
    return len(text.encode("utf-8", "surrogatepass"))


async def size(bench: Bench) -> Outcome:
    await first_listing(bench)
    listed = await bench.big(MANY)
    most = bench.limits.max_listing_bytes
    # The app stops at the page that goes over, so the whole size is not known.
    if sum(map(_bytes, listed.pages)) > most:
        return failed(
            f"The listing of {MANY} servers is larger than {most / 1e6:.3g} MB. Leave "
            "out what Servonaut has no field for."
        )
    return passed()


CHECKS = (
    Check(
        "list.all-servers", "Servers silently missing, mostly behind a further page.",
        "A server that is not listed can't be reached, and nothing says that it is gone.",
        "Follow the provider's pages to the last one.", all_servers,
    ),
    Check(
        "list.live-count", "Another number of servers than you know the account has.",
        "A server that is not listed can't be reached.",
        "Follow the provider's pages and list every region.", live_count, LIVE,
    ),
    Check(
        "list.once", "A server that is listed twice.",
        "The app keeps the first and reports the other as a problem.",
        "Give each server once.", once, FAKE + LIVE + RUN,
    ),
    Check(
        "list.pages", "An answer that is too large, or a cursor that can't be followed.",
        "The app refuses the whole listing.",
        "Give at most 500 servers in an answer and a new cursor for each page.", pages,
    ),
    Check(
        "list.complete-stated", "A page that does not say whether it is complete.",
        "The app shows such servers but does not save them.",
        'Say "complete": true or false on every page.', complete_stated,
        FAKE + LIVE + RUN,
    ),
    Check(
        "list.partial-is-said", "A part of the list given out as the whole.",
        "The app forgets the servers that a complete listing does not have.",
        "Let an error of a later page fail the listing.", partial_is_said,
    ),
    Check(
        "list.part-fails", "One region's failure that loses the others.",
        "The user sees no servers although most of them are there.",
        "List each region on its own and report the one that failed.", part_fails,
    ),
    Check(
        "list.records", "A server the app would leave out.",
        "The user does not see that server.",
        "Make the field fit the contract, or leave it empty.", records,
        FAKE + LIVE + RUN,
    ),
    Check(
        "list.addresses", "Servers without any address (a warning).",
        "SSH, file transfer and logs need an address.",
        "Give public_ip, private_ip or hostname.", addresses, FAKE + LIVE + RUN,
    ),
    Check(
        "list.quiet", "Messages for every server while listing.",
        "Above the limit the app stops the connector.",
        "Send no progress or log message for single servers.", quiet,
    ),
    Check(
        "list.size", "A listing that is larger than the app accepts.",
        "The app refuses the whole listing.",
        "Leave out long tags and fields.", size,
    ),
)
