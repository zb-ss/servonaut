"""Journey: a personal vault that no longer opens, and one that was replaced.

After a vault identity reset the old personal vault has no grant for the new
identity. Memory Sync and config sync say so and point to the Vault screen
instead of failing. A computer that still remembers "the key is in my vault",
for an account that has no key any more, offers to set Memory Sync up again.
"""

from __future__ import annotations

import json

import pytest

from e2e.harness.fake_cloud.routes_memory import KEYS_PATH
from e2e.harness.memory_sync import open_memory_sync, plain, status
from e2e.harness.vault_custody import (
    open_config_snapshots,
    seed_unopenable_personal_vault,
    setup_vault,
)

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio, pytest.mark.xdist_group("custody-unopenable")]


async def _card(t) -> str:
    """The card's text; the screen builds the card again when its state changes."""
    return plain((await t.wait_for_widget("#msync_vault_body")).render())


async def test_memory_and_config_sync_say_the_personal_vault_cannot_be_opened(
    tui, seed, fake_cloud, journey, servonaut_cmd, custody_device, signed_in_home,
):
    signed_in_home()
    setup_vault(journey, journey.ctx.sandbox, servonaut_cmd)
    seed_unopenable_personal_vault(fake_cloud)

    async with tui() as t:
        await open_memory_sync(t)
        await t.wait_until(lambda: status(t) == "⚪ Locked", desc="locked")
        assert "so Memory Sync cannot read its key" in await _card(t)
        assert t.find("#msync_btn_open_vault") and not t.find("#msync_btn_setup")

        await open_config_snapshots(t)
        await t.press("p")
        await t.wait_for_screen("LabelInputModal")
        await t.click("#btn_label_save")
        await t.wait_for_toast(r"so config sync cannot read its key")

    assert fake_cloud.requests(KEYS_PATH, "POST") == []


async def test_a_replaced_vault_offers_memory_sync_set_up_again(
    tui, seed, fake_cloud, journey, servonaut_cmd, custody_device, signed_in_home,
):
    signed_in_home()
    setup_vault(journey, journey.ctx.sandbox, servonaut_cmd)
    marker = seed.home / ".servonaut" / "memory" / "key_custody.json"
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text(json.dumps({
        "user_id": fake_cloud.entitlements()["user_id"], "custody": "vault",
        "fingerprint": "a" * 64, "public_key": "", "checked_at": "2026-01-01T00:00:00+00:00",
    }))

    async with tui() as t:
        await open_memory_sync(t)
        await t.wait_until(lambda: status(t) == "⚪ Not set up yet", desc="set up is offered")
        assert "No passphrase needed" in await _card(t)
        assert t.find("#msync_btn_setup")

    assert not marker.exists()
    assert fake_cloud.requests(KEYS_PATH, "POST") == []
