"""The ways providers cut long lists into pages.

``connector.api(url, paging=by_page(page_param="page", size_param="per_page"))``
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any

import httpx

from servonaut_connector._errors import ProviderError, SetupError

# (path or address, query) to (decoded answer, its "Link" header, the address
# that answered)
Fetch = Callable[[str, dict], tuple[Any, str, httpx.URL]]
_MAX_PAGES = 10_000


def field_of(data: Any, path: str) -> Any:
    """``data["a"]["b"]`` for ``"a.b"``; ``None`` when a part is missing."""
    for part in path.split("."):
        data = data.get(part) if isinstance(data, dict) else None
    return data


def _is_null(data: Any, field: str) -> bool:
    """The list is there and says null: how some providers write an empty one."""
    parent, _, name = field.rpartition(".")
    holder = field_of(data, parent) if parent else data
    return isinstance(holder, dict) and name in holder and holder[name] is None


def items_of(data: Any, field: str | None) -> list:
    if field is not None and _is_null(data, field):
        return []
    found = data if field is None else field_of(data, field)
    if not isinstance(found, list):
        # Never an empty list instead: servers would be silently missing.
        where = f" '{field}'" if field else ""
        raise ProviderError("internal", f"The provider's answer has no list{where}.")
    return found


_HINT = (
    "If only the last page holds fewer items than the first one, set "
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
        first_length = 0  # the first page alone never proves the end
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
            if total is None and self.trust_short_pages and len(found) < first_length:
                return
            first_length = first_length or len(found)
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
            data, link, answered = fetch(path, query)
            yield items_of(data, field)
            following = field_of(data, self.next_field) if self.next_field else _next_link(link)
            if following in (None, "", False):  # False, and so 0, also end a list
                return
            if not isinstance(following, (str, int)):
                raise _repeated()
            # A next address is read from the page that names it.
            upcoming = str(following) if self.param else _resolve(answered, str(following))
            if upcoming in seen:
                raise _repeated()
            seen.add(upcoming)
            if self.param:
                query[self.param] = following
            else:  # the address has its own query
                path, query = upcoming, {}
        raise _too_long(self.max_pages)


def _resolve(current: httpx.URL, following: str) -> str:
    """The whole address of a next page; the client checks where it leads."""
    try:
        return str(current.join(following))
    except httpx.InvalidURL:
        raise ProviderError("internal", "The provider names an unusable next page.") from None


def _next_link(header: str) -> str | None:
    for part in header.split(","):
        address, _, attributes = part.partition(";")
        if 'rel="next"' in attributes.replace(" ", "").replace("rel=next", 'rel="next"'):
            return address.strip().strip("<>")
    return None


def _check_names(function: str, required: dict, optional: dict) -> None:
    """Names of parameters and fields are text; a number here is a mistake."""
    for name, value in {**required, **optional}.items():
        if value is None and name in optional:
            continue
        if not isinstance(value, str) or not value:
            raise SetupError(f"{function}: {name} must be a name, as text.")


def _check_numbers(function: str, **numbers: Any) -> None:
    for name, value in numbers.items():
        least = 0 if name == "first" else 1
        if type(value) is not int or value < least:
            raise SetupError(f"{function}: {name} must be a whole number, {least} or more.")


def _check_flag(function: str, value: Any) -> None:
    if not isinstance(value, bool):
        raise SetupError(f"{function}: trust_short_pages must be True or False.")


def by_page(
    page_param: str = "page", size_param: str | None = "per_page", per_page: int = 100, *,
    first: int = 1, trust_short_pages: bool = False, max_pages: int = _MAX_PAGES,
    total: str | None = None,
) -> Numbered:
    """Pages with a number: ``by_page(page_param="page", size_param="per_page")``.

    ``per_page`` is the size asked for. The list ends at the first empty page.
    Set ``trust_short_pages`` only when the documentation says that only the
    last page holds fewer items: the list then also ends at a page that is
    shorter than the first one. If an answer names the number of items,
    ``total="meta.total"`` is better: the number of all items, not of pages or
    of this page.
    """
    _check_names("by_page", {"page_param": page_param}, {"size_param": size_param, "total": total})
    _check_numbers("by_page", per_page=per_page, first=first, max_pages=max_pages)
    _check_flag("by_page", trust_short_pages)
    return Numbered(
        page_param, size_param, per_page, first, False, trust_short_pages, max_pages, total,
    )


def by_offset(
    offset_param: str = "offset", limit_param: str | None = "limit", per_page: int = 100, *,
    trust_short_pages: bool = False, max_pages: int = _MAX_PAGES,
    total: str | None = None,
) -> Numbered:
    """Pages by position: ``by_offset(offset_param="offset", limit_param="limit")``.

    ``trust_short_pages`` and ``total`` work as in :func:`by_page`.
    """
    _check_names(
        "by_offset", {"offset_param": offset_param},
        {"limit_param": limit_param, "total": total},
    )
    _check_numbers("by_offset", per_page=per_page, max_pages=max_pages)
    _check_flag("by_offset", trust_short_pages)
    return Numbered(
        offset_param, limit_param, per_page, 0, True, trust_short_pages, max_pages, total,
    )


def by_cursor(
    cursor_param: str = "cursor", next_field: str = "next_cursor",
    size_param: str | None = None, per_page: int = 100, *, max_pages: int = _MAX_PAGES,
) -> Following:
    """Pages with a marker: ``by_cursor(cursor_param="marker", next_field="next_marker")``."""
    _check_names(
        "by_cursor", {"cursor_param": cursor_param, "next_field": next_field},
        {"size_param": size_param},
    )
    _check_numbers("by_cursor", per_page=per_page, max_pages=max_pages)
    return Following(cursor_param, next_field, size_param, per_page, max_pages)


def by_link(
    next_field: str | None = None, size_param: str | None = None, per_page: int = 100, *,
    max_pages: int = _MAX_PAGES,
) -> Following:
    """The answer holds the next address: ``by_link("links.pages.next")``.

    Without ``next_field`` the ``Link`` header is used. A relative address is
    read from the address of the page that names it.
    """
    _check_names("by_link", {}, {"next_field": next_field, "size_param": size_param})
    _check_numbers("by_link", per_page=per_page, max_pages=max_pages)
    return Following(None, next_field, size_param, per_page, max_pages)
