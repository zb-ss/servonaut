"""Journey: the Google logins stop working.

With servers cached, a refresh after both logins expired leaves every server
listed and says why, also in a restarted app. With nothing cached yet there is
an error for Google Cloud and no Google Cloud row; the rest of the fleet is
unaffected.
"""

from __future__ import annotations

from typing import Any

import pytest

from e2e.harness import fleet, gcp_fleet
from e2e.harness.fake_providers import gcp

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]

ROWS = sorted([fleet.APP_1.name, *gcp_fleet.NAMES])
# The first account is the machine's login, the second names a key file.
EXPIRED = "The Google login on this machine has expired or was withdrawn"
REFUSED = "Google refused the key file"


def _seed(seed, moto, providers) -> None:
    moto.seed_fleet([fleet.APP_1])
    seed.cache(fleet.cache_rows(fleet.APP_1), fresh=True)
    gcp.seed_fleet(providers.gcp)
    gcp_fleet.install_sign_ins(seed.home, providers)
    seed.config(aws=seed.aws_config(regions=[fleet.APP_1.region]), gcp=gcp_fleet.gcp_config())


def _expire(providers) -> None:
    for account in providers.gcp.accounts.values():
        account.invalid_grant = True


def _names(t: Any) -> list[str]:
    return sorted(row[1] for row in t.table_rows("InstanceTable"))


async def _wait_for_fleet(t: Any, names: list[str]) -> None:
    await t.wait_until(lambda: _names(t) == names, desc=f"the fleet {names}")


async def _details_name_both_logins(t: Any) -> None:
    """``i`` opens the whole reason, one line per account."""
    await t.focus_instance_table()
    await t.press("i")
    await t.wait_for_screen("FleetNotesModal")
    await t.wait_for_text("server list could not be refreshed", screen_only=True)
    full = " ".join(note.full for note in t.app.lasting_notes.all())
    assert f"• {gcp_fleet.PRIMARY}: {EXPIRED}" in full, full
    assert f"• {gcp_fleet.SECOND}: {REFUSED}" in full, full
    assert full.count("shown as they were last seen") == 2, full
    await t.press("escape")
    await t.wait_for_screen("InstanceListScreen")


async def test_cached_servers_stay_listed_with_the_reason(tui, seed, moto, providers):
    _seed(seed, moto, providers)

    async with tui() as t:
        await _wait_for_fleet(t, ROWS)

    _expire(providers)
    listed = len(providers.requests("gcp", method="GET"))

    async with tui() as t:
        await _wait_for_fleet(t, ROWS)
        assert len(providers.requests("gcp", method="GET")) == listed, "rows came from the cache"

        await t.focus_instance_table()
        await t.press("r")
        message = await t.wait_for_toast(
            r"^Google Cloud refresh failed: .*Showing cached instances\.$", severity="warning"
        )
        assert f"{gcp_fleet.PRIMARY}: {EXPIRED}" in message, message
        assert f"{gcp_fleet.SECOND}: {REFUSED}" in message, message
        await t.wait_for_text("Google Cloud · not refreshed: 2 of 2 accounts")
        await _details_name_both_logins(t)
        assert _names(t) == ROWS


async def test_without_a_cache_there_is_an_error_and_no_google_cloud_row(
    tui, seed, moto, providers
):
    _seed(seed, moto, providers)
    _expire(providers)

    async with tui() as t:
        await t.wait_for_text("Google Cloud · could not be listed: 2 of 2 accounts")
        await _wait_for_fleet(t, [fleet.APP_1.name])
        assert not any("refresh" in text for _, text in t.toasts())
        await t.focus_instance_table()
        await t.press("r")
        message = await t.wait_for_toast(r"^Google Cloud refresh error: ", severity="error")
        assert EXPIRED in message or REFUSED in message, message
        await t.settle()
        assert _names(t) == [fleet.APP_1.name]
