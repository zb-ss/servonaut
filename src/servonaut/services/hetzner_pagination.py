"""Strict traversal for Cloud collections that use the same page metadata."""

from __future__ import annotations

import os
from collections.abc import Callable, Hashable
from dataclasses import dataclass


# The operator can raise the local request budget for a verified large project.
_PAGE_LIMIT_ENV = "SERVONAUT_HETZNER_PAGINATION_MAX_PAGES"
_DEFAULT_PAGE_LIMIT = 100


@dataclass(frozen=True)
class PaginationMessages:
    invalid: str
    changed: str
    incomplete: str


def _page_limit() -> int:
    value = os.environ.get(_PAGE_LIMIT_ENV, "").strip()
    if not value:
        return _DEFAULT_PAGE_LIMIT
    try:
        limit = int(value) if value.isascii() and value.isdecimal() else 0
    except ValueError:
        limit = 0
    if limit < 1:
        raise ValueError(f"Set {_PAGE_LIMIT_ENV} to a positive whole number of requests.")
    return limit


def _metadata(response: dict, messages: PaginationMessages) -> dict:
    meta = response.get("meta")
    if meta is not None and not isinstance(meta, dict):
        raise ValueError(messages.invalid)
    pagination = meta.get("pagination") if meta is not None else None
    if pagination is None:
        raise ValueError(messages.incomplete)
    if not isinstance(pagination, dict) or "next_page" not in pagination:
        raise ValueError(messages.invalid)
    return pagination


def _stable_count(reported: object, previous: int | None, minimum: int, error: str) -> int | None:
    value = previous if reported is None else reported
    if value is None:
        return None
    if type(value) is not int or value < minimum or previous not in (None, value):
        raise ValueError(error)
    return value


def _validate_progress(
    page: int, continued: bool, has_rows: bool, seen: int, last_page: int | None, total: int | None,
    per_page: int | None, error: str,
) -> None:
    if not has_rows and (continued or page > 1):
        raise ValueError(error)
    if last_page is not None and continued != (page < last_page):
        raise ValueError(error)
    if total is not None:
        if continued != (seen < total):
            raise ValueError(error)
        if last_page is not None:
            remaining_pages, remaining_rows = last_page - page, total - seen
            if remaining_rows < remaining_pages or (
                per_page is not None and remaining_rows > remaining_pages * per_page
            ):
                raise ValueError(error)


def read_cloud_pages(
    fetch_page: Callable[[int], dict], field: str, identify: Callable[[dict], Hashable],
    messages: PaginationMessages,
) -> list[dict]:
    """Read a complete collection within a local request budget."""
    limit = _page_limit()
    rows, identifiers = [], set()
    page, last_page, total, per_page, largest_page = 1, None, None, None, 0
    while True:
        response = fetch_page(page)
        batch = response.get(field) if isinstance(response, dict) else None
        if not isinstance(batch, list) or any(not isinstance(row, dict) for row in batch):
            raise ValueError(messages.invalid)
        for row in batch:
            identifier = identify(row)
            if identifier in identifiers:
                raise ValueError(messages.changed)
            rows.append(row)
            identifiers.add(identifier)

        pagination = _metadata(response, messages)
        current = pagination.get("page", page)
        next_page = pagination["next_page"]
        if type(current) is not int or current != page or (
            next_page is not None and (type(next_page) is not int or next_page != page + 1)
        ):
            raise ValueError(messages.invalid)
        largest_page = max(largest_page, len(batch))
        per_page = _stable_count(pagination.get("per_page"), per_page, max(1, largest_page), messages.invalid)
        last_page = _stable_count(pagination.get("last_page"), last_page, page, messages.invalid)
        total = _stable_count(pagination.get("total_entries"), total, len(rows), messages.changed)
        _validate_progress(page, next_page is not None, bool(batch), len(rows), last_page, total, per_page, messages.incomplete)
        if next_page is None:
            return rows
        if page >= limit or (last_page is not None and last_page > limit):
            raise ValueError(
                f"{messages.incomplete} The local pagination request limit is {limit}. "
                f"Verify the project inventory before raising {_PAGE_LIMIT_ENV}."
            )
        page = next_page
