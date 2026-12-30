"""Cut the author's servers into the contract's pages, and keep track of parts.

``listings.page(cursor, list_servers)`` gives one answer of the list tool.
"""

from __future__ import annotations

import contextlib
import json
import time
import uuid
from collections.abc import Callable, Iterable, Iterator

from servonaut_connector._errors import ACCOUNT_CODES, ProviderError, SetupError
from servonaut_connector._records import Fault, Server
from servonaut_connector._scrub import Scrubber

PAGE_SERVERS = 500
# The answer goes out twice (as data and as text) and may be 8 MiB at most.
PAGE_BYTES = 2_500_000
# The app limits how long a call may take: after this long, one answer holds
# what there is and the rest follows with the next cursor.
FILL_SECONDS = 5.0
_OPEN_LISTINGS = 4
_PROBLEMS_KEPT = 100
_BROKEN = "A page of the provider's list could not be read."


class _Listing:
    def __init__(self) -> None:
        self.source: Iterator[Server] | None = None
        self.held: dict | None = None
        self.problems: list[dict] = []
        self.reported = 0
        self.complete = True
        self.sent = 0
        self.parts_listed = 0
        self.first_failure: ProviderError | None = None
        self.left_out: dict[str, int] = {}  # what is wrong with the id: how many
        self.records: dict[str, dict] = {}  # id: what was listed under it

    def report(self, scope: str, code: str, message: str) -> None:
        if self.reported < _PROBLEMS_KEPT:
            self.reported += 1
            self.problems.append({"scope": scope, "code": code, "message": message})

    def report_left_out(self) -> None:
        for problem, number in self.left_out.items():
            what = "server is not listed: its" if number == 1 else "servers are not listed: their"
            self.report("", "internal", f"{number} {what} id {problem}.")
        self.left_out = {}

    def close(self) -> None:
        close = getattr(self.source, "close", None)
        if close is not None:
            close()


class Listings:
    """The listings that are open, at most four.

    ``on_faults`` is told about each server with values that don't fit.
    """

    def __init__(
        self, secrets: Scrubber, on_faults: Callable[[Server, list[Fault]], None],
    ) -> None:
        self._secrets = secrets
        self._on_faults = on_faults
        self._open: dict[str, _Listing] = {}
        self._current: _Listing | None = None

    def clear(self) -> None:
        for listing in self._open.values():
            listing.close()
        self._open.clear()

    @contextlib.contextmanager
    def scope(self, name: str) -> Iterator[None]:
        """One part of the listing: its failure does not lose the other parts.

        An error you catch yourself inside ``list_servers``, outside a scope,
        is not reported: the list would read as complete.
        """
        try:
            yield
        except ProviderError as error:
            listing = self._current
            if listing is None or error.code in ACCOUNT_CODES:
                raise
            listing.complete = False
            listing.first_failure = listing.first_failure or error
            listing.report(
                self._secrets.line(str(name), 128), error.code,
                self._secrets.line(error.message, 500),
            )
        else:
            if self._current is not None:
                self._current.parts_listed += 1

    def broken_paging(self) -> None:
        """A later page failed. Said even if the author's code swallows the error."""
        if self._current is not None:
            self._current.complete = False

    def page(self, cursor: str | None, start: Callable[[], Iterable[Server]]) -> dict:
        """The next page; a failure closes the listing."""
        listing = self._take(cursor)
        self._current = listing
        try:
            if listing.source is None:
                listing.source = _iterate(start())
            servers, more = self._fill(listing)
        finally:
            self._current = None
        if not more:
            listing.report_left_out()
            self._check_end(listing)
        answer: dict = {"servers": servers, "complete": listing.complete}
        answer["problems"], listing.problems = listing.problems, []
        if more:
            answer["next_cursor"] = self._keep(listing)
        return answer

    def _take(self, cursor: str | None) -> _Listing:
        if cursor is None:
            return _Listing()
        listing = self._open.pop(cursor, None)
        if listing is None:
            raise ProviderError("conflict", "This listing is no longer open. List again.")
        return listing

    def _keep(self, listing: _Listing) -> str:
        cursor = uuid.uuid4().hex  # new each time: a cursor may not repeat
        self._open[cursor] = listing
        while len(self._open) > _OPEN_LISTINGS:
            self._open.pop(next(iter(self._open))).close()
        return cursor

    def _fill(self, listing: _Listing) -> tuple[list[dict], bool]:
        """Records up to one page, and whether there may be more."""
        page: list[dict] = []
        size = 0
        taken = 0
        deadline = time.monotonic() + FILL_SECONDS
        while len(page) < PAGE_SERVERS:
            # Only between two servers, so that none is lost or read twice.
            if taken and time.monotonic() >= deadline:
                break
            record = listing.held or self._next(listing)
            listing.held = None
            if record is None:
                return page, False
            taken += 1
            if not record:  # the server was left out
                continue
            size += len(json.dumps(record, ensure_ascii=False).encode("utf-8"))
            if page and size > PAGE_BYTES:
                listing.held = record
                break
            page.append(record)
            listing.sent += 1
        return page, True

    def _next(self, listing: _Listing) -> dict | None:
        """The next record, ``{}`` for a server left out, ``None`` at the end."""
        assert listing.source is not None
        server = next(listing.source, None)
        if server is None:
            return None
        if not isinstance(server, Server):
            raise SetupError("list_servers must give Server objects, one for each server.")
        record, faults = server._record(self._secrets)
        if faults:
            self._on_faults(server, faults)
        if record is None:
            return _leave_out(listing, faults[0].problem)
        listed = listing.records.get(record["id"])
        if listed == record:  # seen on two pages of a list that moved
            return {}
        if listed is not None:  # one of the two is not the server it says
            return _leave_out(listing, "is listed already")
        listing.records[record["id"]] = record
        return record

    def _check_end(self, listing: _Listing) -> None:
        """A listing of which no part worked is a failure, not an empty list."""
        if listing.first_failure and not listing.parts_listed and not listing.sent:
            raise listing.first_failure
        if not listing.complete and not listing.reported:
            listing.report("", "provider_unavailable", _BROKEN)


def _leave_out(listing: _Listing, problem: str) -> dict:
    listing.complete = False
    listing.left_out[problem] = listing.left_out.get(problem, 0) + 1
    return {}


def _iterate(servers: Iterable[Server]) -> Iterator[Server]:
    if servers is None or isinstance(servers, (str, Server)):
        raise SetupError("list_servers must return or yield the servers.")
    return iter(servers)
