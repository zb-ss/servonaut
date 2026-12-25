"""Journey: an Azure account stops answering while its servers are listed.

The app registration's client secret expires, then Azure hangs for its
subscription. Both times a refresh keeps that account's server listed and says
why, also in a restarted app, and the next refresh after the fault is gone
brings fresh rows again.
"""

from __future__ import annotations

import threading
from typing import Any

import pytest

from e2e.harness import azure_fleet
from e2e.harness.fake_providers import azure
from e2e.journeys.tui.test_azure_fleet import instance, rows, seed_azure, vm, wait_for_servers

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]

# Short enough that a hanging Azure does not hold the journey.
LISTING_SECONDS = 4.0


async def _failed_refresh(t: Any, reason: str) -> None:
    await t.focus_instance_table()
    await t.press("r")
    await t.wait_for_toast(
        rf"^Azure refresh incomplete\. .*{azure_fleet.SECOND}: {reason}",
        severity="warning",
    )
    await t.settle()
    assert azure_fleet.TOOLS_BUILD_1 in rows(t)


async def _fresh_state(t: Any, state: str) -> None:
    await t.focus_instance_table()
    await t.press("r")
    await t.wait_until(
        lambda: instance(t, azure_fleet.TOOLS_BUILD_1)["state"] == state,
        desc=f"build-1 read as {state}",
    )


async def test_the_cached_server_stays_with_the_reason_until_the_fault_is_gone(
    tui, seed, moto, providers, journey
):
    seed_azure(
        seed, moto, providers, journey,
        azure=azure_fleet.azure_config(listing_timeout_seconds=LISTING_SECONDS),
    )
    app_login = providers.azure.logins[azure.SECOND_APP]
    tools = providers.azure.subscriptions[azure.TOOLS_SUBSCRIPTION]
    build_1 = vm(providers, azure.TOOLS_SUBSCRIPTION, "build-1")

    async with tui() as t:
        await wait_for_servers(t)

    app_login.secret_expired = True
    providers.azure.expire_tokens()
    asked = len(providers.azure.queries)

    async with tui() as t:
        await wait_for_servers(t)
        assert len(providers.azure.queries) == asked, "rows came from the cache"
        await _failed_refresh(t, "The client secret has expired")

        app_login.secret_expired = False
        build_1.power = "running"
        await _fresh_state(t, "running")

        tools.hold = threading.Event()
        try:
            await _failed_refresh(t, "Azure did not answer")
            assert instance(t, azure_fleet.TOOLS_BUILD_1)["state"] == "running"
        finally:
            tools.hold.set()

        tools.hold = None
        build_1.power = "deallocated"
        await _fresh_state(t, "stopped")
