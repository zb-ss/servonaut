"""Screenshot tests: the Azure settings panel.

The sign-in library is reported as installed (one test reports it missing)
and a connection test is answered by a stand-in, so what is drawn never
depends on the machine. Captured at both terminal sizes (see
``test_screens.py``).
"""

from __future__ import annotations

from typing import Any, Awaitable, Callable, Optional

import pytest
from textual.widgets import Button, DataTable, Input

from servonaut.config.schema import AzureAccount
from servonaut.services.azure import auth
from servonaut.services.azure import check as azure_check
from servonaut.services.azure.auth import IdentityKind
from servonaut.services.azure.check import ConnectionReport, SubscriptionCheck
from servonaut.services.azure.errors import AzureReason

from . import _harness

Scenario = Callable[[Any], Awaitable[None]]

sizes = pytest.mark.parametrize("size", list(_harness.SIZES))

_SHOP = "11111111-1111-1111-1111-111111111111"
_LAB = "66666666-7777-8888-9999-000000000000"  # leak-guard:allow, a made-up ID
_REPORT = ConnectionReport(
    sign_in_kind="client_secret",
    reason=None,
    message="",
    identity=IdentityKind.APP_REGISTRATION,
    subscriptions=(
        SubscriptionCheck(_SHOP, None, "", 3, True),
        SubscriptionCheck(_LAB, AzureReason.NO_SUBSCRIPTION_ACCESS, "No access.", None, None),
    ),
)


@pytest.fixture(autouse=True)
def _stand_ins(monkeypatch: pytest.MonkeyPatch) -> None:
    async def check_account(settings: Any, limits: Any) -> ConnectionReport:
        return _REPORT

    monkeypatch.setattr(auth, "sign_in_available", lambda: True)
    monkeypatch.setattr(azure_check, "check_account", check_account)


def _add_accounts(app: Any) -> None:
    manager = app.config_manager
    config = manager.get()
    config.azure.enabled = True
    config.azure.subscription_ids = [_SHOP, _LAB]
    config.azure.sign_in = "client_secret"
    config.azure.tenant_id = "contoso.example"
    config.azure.client_id = "11111111-1111-4111-8111-111111111111"
    config.azure.client_secret = "$AZURE_SHOP_SECRET"
    config.azure.default_username = "deploy"
    config.azure.accounts = [AzureAccount(label="staging", subscription_ids=[_LAB[::-1]])]
    manager.save(config)


def _panel(
    *, accounts: bool = True, edit_row: Optional[int] = None, test: bool = False,
    refused: bool = False, show: str = "",
) -> Scenario:
    async def scenario(pilot: Any) -> None:
        app = pilot.app
        if accounts:
            _add_accounts(app)
        app.open_settings_screen("azure")
        screen = await _harness.wait_for_screen(pilot, "SettingsScreen")
        await _harness.wait_until(
            pilot, lambda: screen.query_one("#panel_azure").display, "the Azure panel",
        )
        table = screen.query_one("#azure_accounts_table", DataTable)
        await _harness.wait_until(pilot, lambda: table.row_count > 0, "the accounts table")
        body = screen.query_one("#panel_azure .panel-body")
        target = None
        if edit_row is not None:
            table.move_cursor(row=edit_row)
            screen.query_one("#btn_azure_account_edit", Button).press()
            target = screen.query_one("#azure_account_form")
        if refused:
            await pilot.pause()
            screen.query_one("#azure_account_client_id", Input).value = "my-app"
            screen.query_one("#btn_azure_account_save", Button).press()
            await pilot.pause()
            target = None
        if test:
            table.move_cursor(row=0)
            screen.query_one("#btn_azure_account_test", Button).press()
            await pilot.pause()
            await app.workers.wait_for_complete()
            target = screen.query_one("#azure_test_result")
        await pilot.pause()
        if show:
            target = screen.query_one(show)
        if target is not None:
            body.scroll_to_widget(target, animate=False, top=True, immediate=True)
        await pilot.pause()

    return scenario


def _capture(screen_snapshot: Any, size: str, scenario: Scenario) -> None:
    async def run_before(pilot: Any) -> None:
        await _harness.wait_for_fleet(pilot)
        await scenario(pilot)
        await pilot.pause()
        _harness.freeze_cursors(pilot.app)

    screen_snapshot(_harness.SnapshotApp(), _harness.SIZES[size], run_before)


@sizes
def test_azure_off(screen_snapshot, size: str) -> None:
    """Switched off, with no subscription named yet."""
    _capture(screen_snapshot, size, _panel(accounts=False))


@sizes
def test_azure_unused_hint(screen_snapshot, size: str) -> None:
    """Scrolled to what a first account that was never set up says to do."""
    _capture(screen_snapshot, size, _panel(accounts=False, show="#azure_accounts_hint"))


@sizes
def test_azure_accounts(screen_snapshot, size: str) -> None:
    """Two accounts: an app registration and this computer's login."""
    _capture(screen_snapshot, size, _panel(show="#azure_accounts"))


@sizes
def test_azure_account_form(screen_snapshot, size: str) -> None:
    """Editing an app registration with a saved secret."""
    _capture(screen_snapshot, size, _panel(edit_row=0))


@sizes
def test_azure_account_form_end(screen_snapshot, size: str) -> None:
    """The rest of that form, down to its Save and Cancel buttons."""
    _capture(screen_snapshot, size, _panel(edit_row=0, show="#azure_account_form_actions"))


@sizes
def test_azure_account_refused(screen_snapshot, size: str) -> None:
    """A refused save: the reason right under its field."""
    _capture(screen_snapshot, size, _panel(edit_row=0, refused=True))


@sizes
def test_azure_connection_test(screen_snapshot, size: str) -> None:
    """One subscription that works and one without access."""
    _capture(screen_snapshot, size, _panel(test=True))


@sizes
def test_azure_without_sign_in_library(
    screen_snapshot, size: str, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An account on this computer's login: the install command is shown."""
    monkeypatch.setattr(auth, "sign_in_available", lambda: False)
    monkeypatch.setattr(auth, "install_hint", lambda: "pip install 'servonaut[azure]'")
    _capture(screen_snapshot, size, _panel())
