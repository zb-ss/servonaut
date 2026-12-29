"""A team vault is upgraded on the Vault screen and gets a new recovery key."""
from __future__ import annotations

import pytest
from textual.widgets import Button, Input, Static

from e2e.harness.waits import wait_for_async
from e2e.journeys.vault.test_identity_approval import (
    OWNER_ID,
    TEAM_ID,
    TEAM_SLUG,
    Cast,
    _configure_test_custody,
    _teams_as,
)
from e2e.journeys.vault.test_identity_approval_tui import _VaultHost
from e2e.journeys.vault.test_vault_key_names import _native_service
from servonaut.screens.vault import VaultScreen
from servonaut.screens.vault_recovery_keys import NewRecoveryKeyModal, VaultRecoveryLabelModal
from servonaut.screens.vault_upgrade import VaultUpgradeScreen
from servonaut.styles import CSS_FILES
from tests.format2_position import only_on

pytestmark = [pytest.mark.e2e_pr]

MEMBER_ID = 4243


class _StyledHost(_VaultHost):
    """The product's styles: what fits on screen decides when the review counts as read."""

    CSS_PATH = CSS_FILES


@only_on("with the newer format off nothing is upgraded")
@pytest.mark.asyncio
async def test_the_upgrade_is_reviewed_confirmed_and_makes_a_new_recovery_key(
    journey, fake_cloud, cli, servonaut_cmd, account_home, monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_cloud.configure(plan="teams", mcp_connections=0)
    fake_cloud.account.configure(teams=[])
    fake_cloud.account.create_team(name="Example team", slug=TEAM_SLUG, team_id=TEAM_ID, owner_user_id=OWNER_ID)
    _configure_test_custody(journey)
    owner_home = account_home("owner")
    owner = _native_service(fake_cloud, owner_home.home, monkeypatch)
    cast = Cast(journey, fake_cloud, cli, servonaut_cmd, owner=owner_home)
    cast.vault_id = vault_id = (
        await owner.create_vault(team=TEAM_SLUG, name="Team vault", grant_policy="auto"))["vault_id"]
    await owner.setup_escrow(vault_id=vault_id, label="office safe", recovery_confirmation=lambda _key: True)

    fake_cloud.add_user(MEMBER_ID, email="member@example.com", name="Member")
    await _teams_as(fake_cloud.tokens()[0]).invite_member(TEAM_SLUG, "member@example.com", "member")
    assert fake_cloud.accept_invitation("member@example.com")["user"]["id"] == MEMBER_ID
    cast.join("m", MEMBER_ID)
    await owner.process_grants(vault_id=vault_id)
    # The vault and its recovery key are of the older format; now the service offers the upgrade.
    fake_cloud.vault.set_format2(publish_keys=True, upgrades=True)

    app = _StyledHost(owner)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await wait_for_async(
            lambda: app.screen if isinstance(app.screen, VaultScreen) else None, desc="the Vault screen")
        button = screen.query_one("#vault_upgrade", Button)
        await wait_for_async(lambda: (button.display and not button.disabled) or None, desc="the upgrade to be offered")
        await pilot.press("U")
        review = await wait_for_async(
            lambda: app.screen if isinstance(app.screen, VaultUpgradeScreen) else None, desc="the upgrade screen")

        def said() -> str:
            return "\n".join(str(static.render()) for static in review.query("#vup_content Static").results(Static))

        def offered(control: str):
            found = review.query_one(control, Button)
            return found if found.display and not found.disabled else None

        async def read_to_the_end(control: str) -> None:
            for _ in range(60):
                if offered(control):
                    return
                await pilot.press("pagedown")
                await pilot.pause()
            raise AssertionError(said())

        await wait_for_async(lambda: review._step == "review" or None, desc="the review", timeout=60)
        assert "member@example.com" in said(), said()
        assert "office safe" in said(), said()
        await read_to_the_end("#vup_continue")
        review.query_one("#vup_continue", Button).press()
        await wait_for_async(lambda: review._step == "name" or None, desc="the name to be asked for", timeout=60)
        assert int(fake_cloud.vault._vaults[vault_id]["current_version"]) == 1
        review.query_one("#vup_name", Input).value = "Team vault"
        await read_to_the_end("#vup_upgrade")
        review.query_one("#vup_upgrade", Button).press()

        label = await wait_for_async(
            lambda: app.screen if isinstance(app.screen, VaultRecoveryLabelModal)
            and app.screen.query("#vault_key_label") else None, desc="the new key's label", timeout=60)
        assert label.query_one("#vault_key_label", Input).value == "office safe"
        label.query_one("#vault_key_label_continue", Button).press()
        key = await wait_for_async(
            lambda: app.screen if isinstance(app.screen, NewRecoveryKeyModal)
            and app.screen.query("#vault_recovery_confirm") else None, desc="the new key", timeout=60)
        for index in key._checks:
            key.query_one(f"#vault_recovery_group_{index}", Input).value = key._groups[index]
        key.query_one("#vault_recovery_confirm", Button).press()

        await wait_for_async(lambda: review._step == "done" or None, desc="the result", timeout=60)
        assert "now uses stronger encryption." in said(), said()
        assert "Recovery key that opens it now: “office safe”" in said(), said()
        await pilot.press("escape")
        await wait_for_async(lambda: app.screen is screen and not screen._busy_work or None, desc="the Vault screen")
        await wait_for_async(lambda: not screen.query_one("#vault_upgrade", Button).display or None,
                             desc="the button to be gone")

    vault = await owner.get_vault(vault_id=vault_id)
    assert vault["format"] == 2 and len(vault["escrow"]) == 1
