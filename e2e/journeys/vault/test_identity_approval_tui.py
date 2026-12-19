"""A member whose vault is closed by an unapproved vault identity approves it from the Vault screen.

The team is set up with real CLI children (owner and admin), exactly as in
``test_identity_approval``; the member's Vault screen runs in this process on a
real vault service. The admin resets their Vault identity and rotates the vault
key, so the member's computer cannot open the vault until it compares the new
identity's safety number.
"""
from __future__ import annotations

from typing import Any

import pytest
from textual.app import App
from textual.widgets import Button, DataTable, Static

from e2e.harness.waits import wait_for_async
from e2e.journeys.vault.test_identity_approval import (
    ADMIN_ID,
    MEMBER_ID,
    _json,
    start_team,
)
from e2e.journeys.vault.test_native_import import _native_service
from servonaut.screens.vault import VaultMemberApprovalModal, VaultScreen

pytestmark = [pytest.mark.e2e_pr]

CLOSED_STATUS = (
    "This vault cannot be opened on this computer until a vault identity is approved. "
    "Choose Process grants (g) to compare its safety number."
)
TITLE = "Approve a changed vault identity?"


class _VaultHost(App):
    def __init__(self, service: Any) -> None:
        self.vault_command_service = service
        self.vault_available = True
        super().__init__()

    def on_mount(self) -> None:
        self.push_screen(VaultScreen())


def _status(screen: VaultScreen) -> str:
    return str(screen.query_one("#vault_status", Static).render())


def _dialog(app: App) -> Any:
    """The approval dialog once its buttons are mounted (a pushed screen composes later)."""
    screen = app.screen
    if not isinstance(screen, VaultMemberApprovalModal):
        return None
    return screen if screen.query("#vault_member_skip") and screen.query("#vault_member_approve") else None


def _text(widget: Static) -> str:
    return str(widget.render())


@pytest.mark.asyncio
async def test_the_vault_screen_approves_the_identity_that_closed_a_vault(
    journey, fake_cloud, cli, servonaut_cmd, monkeypatch: pytest.MonkeyPatch,
) -> None:
    cast = await start_team(
        journey, fake_cloud, cli, servonaut_cmd,
        invited={ADMIN_ID: ("admin@example.com", "admin"), MEMBER_ID: ("member@example.com", "member")},
    )
    vault_id = cast.vault_id
    cast.join("a", ADMIN_ID)
    # The member's screen runs here; their Vault identity exists before the owner grants access.
    member_home = cast.sign_in("m", MEMBER_ID)
    service = _native_service(fake_cloud, member_home.home, monkeypatch)
    granted = _json(cli(cast.owner, "vault", "grants", "process", "--yes", "--json"))
    assert sorted(g["recipient_user_id"] for run in granted for g in run["accepted"]) == [ADMIN_ID, MEMBER_ID]
    # Opening the vault once pins the admin's first identity on the member's computer.
    await service.vaults.get_vault(vault_id)

    new_admin = cast.reset("b", ADMIN_ID)
    cast.grant_as(cast.owner)
    cast.cloud.require_rotation(vault_id)
    _json(cli(new_admin, "vault", "grants", "process", "--yes", "--json"))
    assert cast.version() == 2

    app = _VaultHost(service)
    async with app.run_test(size=(160, 50)):
        screen = await wait_for_async(
            lambda: app.screen if isinstance(app.screen, VaultScreen) else None, desc="the Vault screen",
        )
        table = screen.query_one("#vault_table", DataTable)
        await wait_for_async(lambda: table.row_count == 1 or None, desc="the team vault row")
        items = screen.query_one("#vault_items", Button)
        await wait_for_async(lambda: not items.disabled or None, desc="the Items button")

        # Items of the closed vault: the status line says what to do, and nothing else is hidden.
        items.press()
        try:
            await wait_for_async(lambda: CLOSED_STATUS in _status(screen) or None, desc="the closed-vault status")
        except AssertionError as exc:
            raise AssertionError(f"{exc}; status {_status(screen)!r}; toasts {[str(n.message) for n in app._notifications]}") from exc

        # Process grants offers the identity, Skip being the default; skipping leaves the vault closed.
        grants = screen.query_one("#vault_grants", Button)
        grants.press()
        dialog = await wait_for_async(lambda: _dialog(app), desc="the approval dialog")
        # Skip is the default: nothing is approved by pressing Enter on a dialog that just opened.
        await wait_for_async(
            lambda: dialog.focused is not None and dialog.focused.id == "vault_member_skip" or None,
            desc="Skip to have the focus",
        )
        shown = " ".join(_text(widget) for widget in dialog.query(Static))
        assert TITLE in shown, shown
        assert "this vault cannot be opened on this computer" in shown
        assert _text(dialog.query_one("#vault_member_sas", Static)) == cast.own_safety_number(new_admin)
        dialog.query_one("#vault_member_skip", Button).press()
        await wait_for_async(lambda: app.screen is screen or None, desc="the Vault screen after skipping")
        await wait_for_async(
            lambda: "cannot be opened on this computer until a vault identity is approved" in _status(screen) or None,
            desc="the closed-vault summary",
        )

        # Approving opens the vault: its items load.
        again = screen.query_one("#vault_grants", Button)
        await wait_for_async(lambda: not again.disabled or None, desc="Process grants to be offered again")
        again.press()
        try:
            dialog = await wait_for_async(lambda: _dialog(app), desc="the approval dialog again")
        except AssertionError as exc:
            raise AssertionError(f"{exc}; status {_status(screen)!r}; screen {type(app.screen).__name__}") from exc
        dialog.query_one("#vault_member_approve", Button).press()
        await wait_for_async(lambda: app.screen is screen or None, desc="the Vault screen after approving")
        await wait_for_async(lambda: "Approved 1 vault identity." in _status(screen) or None, desc="the approval summary")

        screen.query_one("#vault_items", Button).press()
        await wait_for_async(lambda: "Items loaded." in _status(screen) or None, desc="the loaded items")
        assert table.row_count == 1 and CLOSED_STATUS not in _status(screen)
