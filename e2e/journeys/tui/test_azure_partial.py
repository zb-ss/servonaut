"""Journey: Azure answers for only part of an account.

The login loses its role on one subscription: the servers of the other are
listed, the notice names the subscription that could not be read, and what was
cached before stays cached. A machine that has no ID yet is left out with a
count and without its name, and a listing that comes in pages is read to the
end.
"""

from __future__ import annotations

import pytest

from e2e.harness import azure_fleet
from e2e.harness.fake_providers import azure
from e2e.journeys.tui.test_azure_fleet import (
    EVERY_SERVER,
    rows,
    seed_azure,
    vm,
    wait_for_servers,
)

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]

NO_ACCESS = "No access to this subscription"
WITHOUT_LAB = [i for i in EVERY_SERVER if i != azure_fleet.LAB_WEB_1]


async def test_a_refused_subscription_is_named_and_its_cached_server_kept(
    tui, seed, moto, providers, journey
):
    seed_azure(seed, moto, providers, journey)
    lab = providers.azure.subscriptions[azure.LAB_SUBSCRIPTION]

    async with tui() as t:
        await wait_for_servers(t)
        lab.hidden = True
        await t.focus_instance_table()
        await t.press("r")
        message = await t.wait_for_toast(r"^Azure refresh incomplete\.", severity="warning")
        assert NO_ACCESS in message and azure.LAB_SUBSCRIPTION in message, message
        await t.wait_until(
            lambda: azure_fleet.LAB_WEB_1 not in rows(t), desc="the refused server is not listed"
        )
        assert set(WITHOUT_LAB) <= set(rows(t))

    asked = len(providers.azure.queries)

    # An incomplete listing is not saved over the complete one.
    async with tui() as t:
        await wait_for_servers(t)
        assert len(providers.azure.queries) == asked, "rows came from the cache"


async def test_a_machine_without_an_id_and_a_paged_listing(
    tui, seed, moto, providers, journey
):
    seed_azure(seed, moto, providers, journey)
    providers.azure.subscriptions[azure.SHOP_SUBSCRIPTION].page_size = 1
    vm(providers, azure.SHOP_SUBSCRIPTION, "batch-1").missing_vm_id = True
    listed = [i for i in EVERY_SERVER if i != azure_fleet.SHOP_BATCH_1]

    async with tui() as t:
        await wait_for_servers(t, *listed)
        message = await t.wait_for_toast(r"^Azure refresh incomplete\.", severity="warning")
        assert "Virtual machines without an ID are not listed: 1." in message, message
        assert "batch-1" not in message
        await t.settle()
        assert azure_fleet.SHOP_BATCH_1 not in rows(t)
        assert len(rows(t)) == len(listed) + 1  # and the AWS server

    pages = [q for q in providers.azure.queries if "$skipToken" in q.get("options", {})]
    assert pages, providers.azure.queries
