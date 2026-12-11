"""Safety and compatibility checks for Cloud inventory pagination."""

from __future__ import annotations

import pytest

from servonaut.services.hetzner_pagination import PaginationMessages, read_cloud_pages


_FIELD = "volumes"
_LIMIT_ENV = "SERVONAUT_HETZNER_PAGINATION_MAX_PAGES"
_MESSAGES = PaginationMessages("invalid pagination", "inventory changed", "incomplete inventory")


def _page(page: int, ids: tuple[int, ...], *, next_page: int | None = None, **metadata: object) -> dict:
    return {
        _FIELD: [{"id": identifier} for identifier in ids],
        "meta": {"pagination": {"page": page, "next_page": next_page, **metadata}},
    }


def _read(fetch):
    return read_cloud_pages(fetch, _FIELD, lambda row: row["id"], _MESSAGES)


@pytest.mark.parametrize("ids", [(), (23,)])
def test_first_page_can_end_with_unknown_totals(ids):
    assert _read(lambda page: _page(page, ids)) == [{"id": identifier} for identifier in ids]


@pytest.mark.parametrize("metadata", [{}, {"meta": None}, {"meta": {}}, {"meta": {"pagination": None}}])
def test_first_page_without_pagination_cannot_prove_a_complete_inventory(metadata):
    with pytest.raises(ValueError, match="incomplete inventory"):
        _read(lambda page: {_FIELD: [], **metadata})


@pytest.mark.parametrize("metadata", [{}, {"last_page": None, "total_entries": None}, {"total_entries": 2}])
def test_optional_provider_bounds_do_not_discard_complete_inventory(metadata):
    pages = {
        1: _page(1, (23,), next_page=2, per_page=1, **metadata),
        2: _page(2, (27,)),
    }
    assert _read(pages.__getitem__) == [{"id": 23}, {"id": 27}]


@pytest.mark.parametrize("initial, following, reason", [
    ({"last_page": 3}, _page(2, (28,), next_page=3, last_page=4), "invalid pagination"),
    ({"total_entries": 3}, _page(2, (28,), next_page=3, total_entries=4), "inventory changed"),
    ({"total_entries": 2}, _page(2, (28, 29)), "inventory changed"),
    ({"per_page": 1}, _page(2, (28,), next_page=3, per_page=2), "invalid pagination"),
    ({"per_page": 1}, _page(2, (28, 29)), "invalid pagination"),
    ({"total_entries": 3}, _page(2, (), next_page=3), "incomplete inventory"),
    ({"total_entries": 3}, {_FIELD: [{"id": 28}]}, "incomplete inventory"),
    ({"total_entries": 3}, {_FIELD: [], "meta": {"pagination": {}}}, "invalid pagination"),
])
def test_inconsistent_or_empty_continuations_stop_before_another_read(initial, following, reason):
    calls = []
    pages = {1: _page(1, (23,), next_page=2, **initial), 2: following}

    def fetch(page):
        calls.append(page)
        return pages[page]

    with pytest.raises(ValueError, match=reason):
        _read(fetch)
    assert calls == [1, 2]


@pytest.mark.parametrize("ids, metadata, reason", [
    ((23,), {"total_entries": 1}, "incomplete inventory"),
    ((), {"total_entries": 1}, "incomplete inventory"),
    ((23,), {"per_page": 1, "last_page": 2, "total_entries": 3}, "incomplete inventory"),
    ((23,), {"per_page": False}, "invalid pagination"),
    ((23,), {"per_page": 0}, "invalid pagination"),
])
def test_invalid_metadata_or_exhausted_total_cannot_schedule_a_second_page(ids, metadata, reason):
    calls = []

    def fetch(page):
        calls.append(page)
        assert page == 1
        return _page(page, ids, next_page=2, **metadata)

    with pytest.raises(ValueError, match=reason):
        _read(fetch)
    assert calls == [1]


@pytest.mark.parametrize("limit, expected", [(None, 100), ("3", 3)])
@pytest.mark.parametrize("metadata", [{}, {"total_entries": 1000}])
def test_never_ending_progress_respects_the_local_request_limit(monkeypatch, limit, expected, metadata):
    if limit is None:
        monkeypatch.delenv(_LIMIT_ENV, raising=False)
    else:
        monkeypatch.setenv(_LIMIT_ENV, limit)
    calls = []

    def fetch(page):
        calls.append(page)
        assert page <= expected, "the helper made a request beyond its configured budget"
        return _page(page, (page,), next_page=page + 1, **metadata)

    with pytest.raises(ValueError, match=f"pagination request limit is {expected}"):
        _read(fetch)
    assert calls == list(range(1, expected + 1))


def test_terminal_page_at_the_configured_limit_is_returned(monkeypatch):
    monkeypatch.setenv(_LIMIT_ENV, "2")
    pages = {1: _page(1, (23,), next_page=2), 2: _page(2, (28,))}
    assert _read(pages.__getitem__) == [{"id": 23}, {"id": 28}]


def test_reported_last_page_cannot_expand_the_local_request_limit(monkeypatch):
    monkeypatch.setenv(_LIMIT_ENV, "3")
    pages = {1: _page(1, (23,), next_page=2, last_page=1000)}
    with pytest.raises(ValueError, match="pagination request limit is 3"):
        _read(pages.__getitem__)


@pytest.mark.parametrize("limit", ["0", "-1", "1.5", "infinity", "bad"])
def test_invalid_page_budget_fails_before_the_first_request(monkeypatch, limit):
    monkeypatch.setenv(_LIMIT_ENV, limit)

    def fetch(page):
        pytest.fail("invalid local pagination limit must prevent network reads")

    with pytest.raises(ValueError, match=f"Set {_LIMIT_ENV} to a positive whole number"):
        _read(fetch)
