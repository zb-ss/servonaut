"""Shared Cloud pagination through hcloud and the loopback project API."""

from __future__ import annotations

import pytest

from e2e.harness.fake_providers import hetzner as fake_hetzner
from e2e.harness.load_balancer_fleet import PRIMARY, PRIMARY_BALANCER, seed_load_balancers
from servonaut.config.schema import HetznerConfig
from servonaut.services.hetzner_service import HetznerService

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]


@pytest.fixture
def inventory(seed, providers):
    seed_load_balancers(seed, providers)
    return HetznerService(HetznerConfig(enabled=True, api_token=fake_hetzner.token_for(PRIMARY)), allow_ambient_token=False)


async def test_cloud_inventory_accepts_finite_pages_with_unknown_totals(inventory, providers, monkeypatch):
    original_page = fake_hetzner._page

    def unknown_totals(key, items, page=1, per_page=None):
        result = original_page(key, items, page, per_page)
        if key == "load_balancers":
            result["meta"]["pagination"].update(last_page=None, total_entries=None)
        return result

    monkeypatch.setattr(fake_hetzner, "_page", unknown_totals)
    result = await inventory.list_load_balancers()
    assert len(result) == 2 and result[0]["id"] == PRIMARY_BALANCER
    reads = providers.requests("hetzner", method="GET", path="/load_balancers", account=PRIMARY)
    assert [request["query"]["page"] for request in reads] == ["1", "2"]
    assert providers.mutations("hetzner") == []


async def test_cloud_inventory_never_follows_a_runaway_cursor_beyond_its_budget(inventory, providers, monkeypatch):
    original_page = fake_hetzner._page

    def endless(key, items, page=1, per_page=None):
        if key != "load_balancers":
            return original_page(key, items, page, per_page)
        return {
            key: [{**items[0], "id": 48_000 + page}],
            "meta": {"pagination": {
                "page": page, "per_page": 1, "last_page": None, "total_entries": None,
                # End the fixture on a fourth request to keep a failing regression bounded.
                "next_page": page + 1 if page <= 3 else None,
            }},
        }

    monkeypatch.setenv("SERVONAUT_HETZNER_PAGINATION_MAX_PAGES", "3")
    monkeypatch.setattr(fake_hetzner, "_page", endless)
    with pytest.raises(ValueError, match="pagination request limit is 3"):
        await inventory.list_load_balancers()
    reads = providers.requests("hetzner", method="GET", path="/load_balancers", account=PRIMARY)
    assert [request["query"]["page"] for request in reads] == ["1", "2", "3"]
    assert providers.mutations("hetzner") == []


async def test_cloud_create_review_requires_explicit_inventory_completion(inventory, providers, monkeypatch):
    original_page = fake_hetzner._page

    def missing_metadata(key, items, page=1, per_page=None):
        result = original_page(key, items, page, per_page)
        if key == "load_balancers":
            result.pop("meta")
        return result

    monkeypatch.setattr(fake_hetzner, "_page", missing_metadata)
    with pytest.raises(ValueError, match="incomplete inventory"):
        await inventory.prepare_load_balancer_action(
            "create", name="new-edge", load_balancer_type="lb11", location="hel1",
        )
    reads = providers.requests("hetzner", method="GET", path="/load_balancers", account=PRIMARY)
    assert [request["query"]["page"] for request in reads] == ["1"]
    assert providers.mutations("hetzner") == []
