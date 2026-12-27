"""Journey: from a blocked vault to a new one on the Vault screen, and the reset for lost devices."""
from __future__ import annotations

import pytest
from textual.widgets import Input, Static

from e2e.harness.vault_custody import seed_unopenable_personal_vault, setup_vault

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio, pytest.mark.xdist_group("custody-start-over")]


async def _vault_screen(t, state: str):
    await t.nav("nav_vault")
    screen = await t.wait_for_screen("VaultScreen")
    await t.wait_until(lambda: screen._identity_state == state and not screen._busy_work, desc=f"vault {state}")
    return screen


async def test_a_blocked_personal_vault_is_replaced_from_the_vault_screen(
    tui, fake_cloud, journey, servonaut_cmd, custody_device, signed_in_home,
):
    signed_in_home()
    fake_cloud.vault.set_capabilities(["discard_vault"])
    setup_vault(journey, journey.ctx.sandbox, servonaut_cmd)
    old = seed_unopenable_personal_vault(fake_cloud)["vault_id"]

    async with tui() as t:
        screen = await _vault_screen(t, "ready")
        await t.wait_for_text("Next: Start over (N)")
        await t.press("N")
        await t.wait_for_screen("VaultStartOverScreen")
        await t.wait_until(lambda: t.app.screen._step == "review", desc="the review")
        said = " ".join(str(t.app.screen.query_one("#vso_text", Static).render()).split())
        assert "Starting over removes it for good" in said
        await t.wait_for_text("Items (3)")
        await t.press("ctrl+s")
        await t.wait_until(lambda: t.app.screen._step == "name", desc="the name step")
        assert old in fake_cloud.vault._vaults
        await t.wait_until(lambda: isinstance(t.app.screen.focused, Input), desc="the name field has the focus")
        await t.type("Personal vault")
        await t.press("enter", "enter")
        await t.wait_until(lambda: t.app.screen._step == "done", desc="done")
        await t.wait_for_text("New vault: Personal (empty)")
        await t.press("escape")
        await t.wait_for_screen("VaultScreen")
        await t.wait_until(
            lambda: [vault.get("name") for vault in screen._vaults] == ["Personal"], desc="the new vault listed",
        )

    assert old not in fake_cloud.vault._vaults


async def test_a_removal_without_an_answer_is_finished_and_a_new_vault_can_be_created(
    tui, fake_cloud, journey, servonaut_cmd, custody_device, signed_in_home,
):
    signed_in_home()
    fake_cloud.vault.set_capabilities(["discard_vault"])
    setup_vault(journey, journey.ctx.sandbox, servonaut_cmd)
    old = seed_unopenable_personal_vault(fake_cloud)["vault_id"]
    fake_cloud.vault.lose_discard_answer_once(then_unreadable=True)

    async with tui() as t:
        screen = await _vault_screen(t, "ready")
        await t.wait_for_text("Next: Start over (N)")
        await t.press("N")
        await t.wait_for_screen("VaultStartOverScreen")
        await t.wait_until(lambda: t.app.screen._step == "review", desc="the review")
        await t.press("ctrl+s")
        await t.wait_until(lambda: isinstance(t.app.screen.focused, Input), desc="the name field has the focus")
        await t.type("Personal vault")
        await t.press("enter", "enter")
        await t.wait_until(lambda: t.app.screen._step == "unknown", desc="no answer")
        assert old not in fake_cloud.vault._vaults
        await t.press("escape")
        await t.wait_for_screen("VaultScreen")
        await t.wait_until(
            lambda: "You have no personal vault now" in str(screen.query_one("#vault_status", Static).render()),
            desc="told there is none",
        )
        await t.press("c")
        await t.wait_for_screen("VaultCreateModal")
        await t.press("ctrl+s")
        await t.wait_until(
            lambda: [vault.get("kind") for vault in screen._vaults] == ["personal"], desc="the new vault listed",
        )

    assert len(fake_cloud.vault._vaults) == 1


async def test_the_reset_for_lost_devices_names_them_and_gives_that_reason(
    tui, fake_cloud, custody_device, signed_in_home,
):
    signed_in_home()
    user_id = fake_cloud.entitlements()["user_id"]
    fake_cloud.vault.seed_identity(user_id, name="old laptop")

    async with tui() as t:
        await _vault_screen(t, "remote_identity")
        await t.click("#vault_lost_devices")
        await t.wait_for_screen("ConfirmActionScreen")
        await t.wait_for_text("1 device still holds your vault identity", "old laptop", screen_only=True)
        await t.click("#confirm_input")
        await t.type("RESET")
        await t.click("#btn_confirm")
        modal = await t.wait_for_screen("VaultRecoveryConfirmModal")
        for index in modal._checks:
            modal.query_one(f"#vault_recovery_group_{index}", Input).value = modal._groups[index]
        await t.click("#vault_recovery_confirm")
        await t.wait_until(lambda: fake_cloud.vault.pending_reset(user_id), desc="the reset is waiting")

    assert fake_cloud.vault.pending_reset(user_id)["reason"] == "lost_all_devices"
