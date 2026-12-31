"""A team vault's key is changed on the Vault screen, answering what it asks.

One recovery key is listed again, and one item was saved by somebody who was
never read on this computer and can only view now, or has left the team.
"""
from __future__ import annotations

import pytest
from textual.widgets import Button, Checkbox, Input, Static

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
from servonaut.screens.confirm_action import ConfirmActionScreen
from servonaut.screens.vault import VaultScreen
from servonaut.screens.vault_key_change import VaultKeepItemsScreen, VaultLeftOutModal, VaultReturnedKeyModal
from servonaut.styles import CSS_FILES
from tests.format2_position import only_on

pytestmark = [pytest.mark.e2e_pr]

AUTHOR_ID = 4243


class _StyledHost(_VaultHost):
    """The product's styles: what fits on screen decides when the list counts as read."""

    CSS_PATH = CSS_FILES


@only_on("with the newer format off the key change asks nothing")
@pytest.mark.asyncio
@pytest.mark.parametrize("became, said, who", [
    ("viewer", "· is a viewer now · 1 item", "Author <author@example.com>"),
    # The team lists no name for somebody who left it.
    ("removed", "user 4243 · is no longer a member · 1 item", "Keep this item of user 4243"),
], ids=["viewer", "removed"])
async def test_the_key_change_asks_and_the_answers_go_through(
    journey, fake_cloud, cli, servonaut_cmd, account_home, monkeypatch: pytest.MonkeyPatch,
    became: str, said: str, who: str,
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

    # An admin joins and saves an item, and may not write before this computer ever read it.
    fake_cloud.add_user(AUTHOR_ID, email="author@example.com", name="Author")
    await _teams_as(fake_cloud.tokens()[0]).invite_member(TEAM_SLUG, "author@example.com", "admin")
    assert fake_cloud.accept_invitation("author@example.com")["user"]["id"] == AUTHOR_ID
    author_home = cast.join("a", AUTHOR_ID)
    await owner.process_grants(vault_id=vault_id)
    item_id = cast.import_item(author_home, "deploy-key")
    member = next(row for row in fake_cloud.account.members(TEAM_SLUG) if row["invitation_email"] == "author@example.com")
    if became == "viewer":
        fake_cloud.account.change_role(TEAM_SLUG, OWNER_ID, member["id"], "viewer", fake_cloud.url)
    else:
        fake_cloud.account.remove_member(TEAM_SLUG, OWNER_ID, member["id"])
    fake_cloud.vault.require_rotation(vault_id)

    # The recovery key was listed here, then was not, and is listed again.
    await owner.get_vault(vault_id=vault_id)
    owner.state.note_listed_recovery_keys(vault_id, [], vault_format=1)
    assert owner.state.gone_recovery_keys(vault_id)

    app = _StyledHost(owner)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await wait_for_async(
            lambda: app.screen if isinstance(app.screen, VaultScreen) else None, desc="the Vault screen")
        rotate = screen.query_one("#vault_rotate", Button)
        await wait_for_async(lambda: not rotate.disabled or None, desc="Change vault key to be offered")
        rotate.press()
        confirm = await wait_for_async(
            lambda: app.screen if isinstance(app.screen, ConfirmActionScreen) and app.screen.is_mounted
            else None, desc="the typed confirmation")
        confirm.query_one(Input).value = "CHANGE"
        await wait_for_async(lambda: not confirm.query_one("#btn_confirm", Button).disabled or None, desc="Confirm")
        confirm.query_one("#btn_confirm", Button).press()

        def shown(kind: type, control: str):
            current = app.screen
            return current if isinstance(current, kind) and current.is_mounted and current.query(control) else None

        def status() -> str:
            return str(screen.query_one("#vault_status", Static).render())

        returned = await wait_for_async(
            lambda: shown(VaultReturnedKeyModal, "#vault_question_yes"),
            desc="the question about the recovery key", timeout=60)
        assert "office safe" in str(returned.query_one("#vault_question_lines", Static).render()), status()
        returned.query_one("#vault_question_yes", Button).press()

        items = await wait_for_async(
            lambda: shown(VaultKeepItemsScreen, "#vkc_keep_0"), desc="the question about the item", timeout=60)
        listed = " ".join(str(static.render()) for static in items.query(Static))
        assert said in listed, listed
        assert "deploy-key" in listed, listed
        assert who in listed + " ".join(str(box.label) for box in items.query(Checkbox)), listed
        for box in items.query(Checkbox):
            box.value = True
        accept = items.query_one("#vkc_continue", Button)
        # The list is read to its end first; the button waits for that.
        people = items.query_one("#vkc_people")
        while people.scroll_y < people.max_scroll_y:
            before = people.scroll_y
            await pilot.press("pagedown")
            await wait_for_async(lambda: people.scroll_y > before or None, desc="the list to move on")
        await wait_for_async(lambda: not accept.disabled or None, desc="Continue to be offered")
        accept.press()

        if became == "viewer":
            # A viewer gets no new key: that is said, and asked, before anything is sent.
            left_out = await wait_for_async(
                lambda: shown(VaultLeftOutModal, "#vault_question_yes"), desc="who gets no new key", timeout=60)
            assert "Author <author@example.com>" in str(left_out.query_one("#vault_question_lines", Static).render())
            assert int(fake_cloud.vault._vaults[vault_id]["current_version"]) == 1
            proceed = left_out.query_one("#vault_question_yes", Button)
            await wait_for_async(lambda: not proceed.disabled or None, desc="the list to count as read")
            proceed.press()

        await wait_for_async(
            lambda: app.screen is screen and not screen._busy_work or None, desc="the key change to end", timeout=60)
        assert int(fake_cloud.vault._vaults[vault_id]["current_version"]) == 2, status()
    assert not owner.state.gone_recovery_keys(vault_id)
    assert item_id in [row["item_id"] for row in (await owner.list_items(vault_id=vault_id))["data"]]
