"""The ways providers cut long lists into pages.

``connector.api(url, paging=by_page(page="page", size="per_page"))``
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any

from servonaut_connector._errors import ProviderError

# (path or address, query) to (decoded answer, its "Link" header)
Fetch = Callable[[str, dict], tuple[Any, str]]
_MAX_PAGES = 10_000


def field_of(data: Any, path: str) -> Any:
    """``data["a"]["b"]`` for ``"a.b"``; ``None`` when a part is missing."""
    for part in path.split("."):
        data = data.get(part) if isinstance(data, dict) else None
    return data


def items_of(data: Any, field: str | None) -> list:
    found = data if field is None else field_of(data, field)
    if not isinstance(found, list):
        # Never an empty list instead: servers would be silently missing.
        where = f" '{field}'" if field else ""
        raise ProviderError("internal", f"The provider's answer has no list{where}.")
    return found


_HINT = (
    "If only the last page holds fewer items than asked for, set "
    "trust_short_pages=True; if the answers name a total, set total=\"field\"."
)
# What a provider may answer to a page past the end: 400 and 404.
_PAST_THE_END = ("internal", "not_found")


def _repeated(hint: str = "") -> ProviderError:
    return ProviderError("internal", f"The provider's list repeats a page. {hint}".strip())


def _too_long(pages: int) -> ProviderError:
    return ProviderError("internal", f"The provider's list did not end after {pages} pages.")


def _total_of(data: Any, field: str | None) -> int | None:
    value = field_of(data, field) if field else None
    if type(value) is int or (isinstance(value, str) and value.isdecimal()):
        return int(value)
    return None


@dataclass(frozen=True)
class Numbered:
    """Pages counted by number or by position."""

    param: str
    size: str | None
    per_page: int
    first: int
    by_position: bool
    trust_short_pages: bool
    max_pages: int
    total: str | None

    def pages(self, fetch: Fetch, path: str, params: dict, field: str | None) -> Iterator[list]:
        position, previous, count, total = self.first, None, 0, None
        for _ in range(self.max_pages):
            query = {**params, self.param: position}
            if self.size:
                query[self.size] = self.per_page
            data = self._page(fetch, path, query, previous is not None)
            found = items_of(data, field)
            named = _total_of(data, self.total)
            total = total if named is None else named
            if not found:
                _check_total(count, total)
                return
            if found == previous:
                raise _repeated(_HINT)
            yield found
            count += len(found)
            if total is not None and count >= total:
                return
            if total is None and self.trust_short_pages and len(found) < self.per_page:
                return
            position += len(found) if self.by_position else 1
            previous = found
        raise _too_long(self.max_pages)

    def _page(self, fetch: Fetch, path: str, query: dict, is_later: bool) -> Any:
        try:
            return fetch(path, query)[0]
        except ProviderError as error:
            if not is_later or error.code not in _PAST_THE_END:
                raise
            # Perhaps the end of the list, but nothing proves it.
            raise ProviderError(
                "internal", f"{error.message} This was a later page of the list. {_HINT}",
            ) from None


def _check_total(count: int, total: int | None) -> None:
    if total is not None and count < total:
        raise ProviderError(
            "internal", f"The provider names {total} items and its pages held {count}.",
        )


@dataclass(frozen=True)
class Following:
    """Pages where each answer says how to get the next one."""

    param: str | None  # None: the answer gives a whole address
    next_field: str | None  # None: the "Link" header
    size: str | None
    per_page: int
    max_pages: int

    def pages(self, fetch: Fetch, path: str, params: dict, field: str | None) -> Iterator[list]:
        query = dict(params)
        if self.size:
            query[self.size] = self.per_page
        seen: set[str] = set()
        for _ in range(self.max_pages):
            data, link = fetch(path, query)
            yield items_of(data, field)
            following = field_of(data, self.next_field) if self.next_field else _next_link(link)
            if following is None or following == "":
                return
            if not isinstance(following, (str, int)) or str(following) in seen:
                raise _repeated()
            seen.add(str(following))
            if self.param:
                query[self.param] = following
            else:  # the address has its own query
                path, query = str(following), {}
        raise _too_long(self.max_pages)


def _next_link(header: str) -> str | None:
    for part in header.split(","):
        address, _, attributes = part.partition(";")
        if 'rel="next"' in attributes.replace(" ", "").replace("rel=next", 'rel="next"'):
            return address.strip().strip("<>")
    return None


def by_page(
    page: str = "page", size: str | None = "per_page", per_page: int = 100, *,
    first: int = 1, trust_short_pages: bool = False, max_pages: int = _MAX_PAGES,
    total: str | None = None,
) -> Numbered:
    """Pages with a number: ``by_page(page="page", size="per_page", per_page=100)``.

    The list ends at the first empty page. Set ``trust_short_pages`` only when
    the documentation says that only the last page holds fewer than asked for.
    If an answer names the number of items, ``total="meta.total"`` is better.
    """
    return Numbered(page, size, per_page, first, False, trust_short_pages, max_pages, total)


def by_offset(
    offset: str = "offset", size: str | None = "limit", per_page: int = 100, *,
    trust_short_pages: bool = False, max_pages: int = _MAX_PAGES,
    total: str | None = None,
) -> Numbered:
    """Pages by position: ``by_offset(offset="offset", size="limit")``."""
    return Numbered(offset, size, per_page, 0, True, trust_short_pages, max_pages, total)


def by_cursor(
    param: str = "cursor", next_field: str = "next_cursor", size: str | None = None,
    per_page: int = 100, *, max_pages: int = _MAX_PAGES,
) -> Following:
    """Pages with a marker: ``by_cursor(param="marker", next_field="next_marker")``."""
    return Following(param, next_field, size, per_page, max_pages)


def by_link(
    next_field: str | None = None, size: str | None = None, per_page: int = 100, *,
    max_pages: int = _MAX_PAGES,
) -> Following:
    """The answer holds the next address: ``by_link("links.pages.next")``.

    Without ``next_field`` the ``Link`` header is used.
    """
    return Following(None, next_field, size, per_page, max_pages)
