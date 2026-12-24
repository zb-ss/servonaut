"""Screenshot tests: the Google Cloud settings panel.

The sign-in library is reported as installed (one test reports it missing)
and a connection test is answered by a stand-in, so what is drawn never
depends on the machine. Captured at both terminal sizes (see
``test_screens.py``).
"""

from __future__ import annotations

from typing import Any, Awaitable, Callable, Optional

import pytest
from textual.widgets import Button, DataTable

from servonaut.config.schema import GCPAccount
from servonaut.services.gcp import accounts as gcp_service_accounts
from servonaut.services.gcp import auth
from servonaut.services.gcp.check import ConnectionReport, ProjectCheck
from servonaut.services.gcp.errors import GcpReason

from . import _harness

Scenario = Callable[[Any], Awaitable[None]]

sizes = pytest.mark.parametrize("size", list(_harness.SIZES))

_REPORT = ConnectionReport(
    sign_in_kind="key_file",
    identity="reader@example-shop.iam.gserviceaccount.com",
    reason=None,
    message="",
    projects=(
        ProjectCheck("example-shop", 12, True, None, ""),
        ProjectCheck(
            "example-lab", None, None, GcpReason.API_DISABLED,
            "The Compute Engine API is not enabled in project example-lab.",
        ),
    ),
)


class _Backend:
    async def check(self) -> ConnectionReport:
        return _REPORT


@pytest.fixture(autouse=True)
def _sign_in(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(auth, "sign_in_available", lambda: True)
    monkeypatch.setattr(
        gcp_service_accounts, "backend_for", lambda settings, config: _Backend(),
    )


def _add_accounts(app: Any) -> None:
    manager = app.config_manager
    config = manager.get()
    config.gcp.enabled = True
    config.gcp.project_ids = ["example-shop", "example-lab"]
    config.gcp.default_username = "deploy"
    config.gcp.accounts = [
        GCPAccount(
            label="lab", project_ids=["example-tools"], sign_in="key_file",
            credentials_path="~/keys/lab-reader.json",
        ),
    ]
    manager.save(config)


def _panel(
    *, accounts: bool = True, edit_row: Optional[int] = None, test: bool = False,
    show: str = "",
) -> Scenario:
    async def scenario(pilot: Any) -> None:
        app = pilot.app
        if accounts:
            _add_accounts(app)
        app.open_settings_screen("gcp")
        screen = await _harness.wait_for_screen(pilot, "SettingsScreen")
        await _harness.wait_until(
            pilot, lambda: screen.query_one("#panel_gcp").display, "the Google Cloud panel",
        )
        table = screen.query_one("#gcp_accounts_table", DataTable)
        await _harness.wait_until(pilot, lambda: table.row_count > 0, "the accounts table")
        body = screen.query_one("#panel_gcp .panel-body")
        target = None
        if edit_row is not None:
            table.move_cursor(row=edit_row)
            screen.query_one("#btn_gcp_account_edit", Button).press()
            target = screen.query_one("#gcp_account_form")
        if test:
            table.move_cursor(row=1)
            screen.query_one("#btn_gcp_account_test", Button).press()
            await pilot.pause()
            await app.workers.wait_for_complete()
            target = screen.query_one("#gcp_test_result")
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
def test_google_cloud_off(screen_snapshot, size: str) -> None:
    """Switched off, with no project named yet."""
    _capture(screen_snapshot, size, _panel(accounts=False))


@sizes
def test_google_cloud_accounts(screen_snapshot, size: str) -> None:
    """Two accounts: this machine's login and a key file."""
    _capture(screen_snapshot, size, _panel(show="#gcp_accounts"))


@sizes
def test_google_cloud_account_form(screen_snapshot, size: str) -> None:
    """Editing an account that signs in with a key file."""
    _capture(screen_snapshot, size, _panel(edit_row=1))


@sizes
def test_google_cloud_account_form_end(screen_snapshot, size: str) -> None:
    """The rest of that form, down to its Save and Cancel buttons."""
    _capture(screen_snapshot, size, _panel(edit_row=1, show="#gcp_account_form_actions"))


@sizes
def test_google_cloud_connection_test(screen_snapshot, size: str) -> None:
    """One project that works and one with the API switched off."""
    _capture(screen_snapshot, size, _panel(test=True))


@sizes
def test_google_cloud_without_sign_in_library(
    screen_snapshot, size: str, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The install command replaces the introduction, and there is no test."""
    monkeypatch.setattr(auth, "sign_in_available", lambda: False)
    monkeypatch.setattr(auth, "install_hint", lambda: "pip install 'servonaut[gcp]'")
    _capture(screen_snapshot, size, _panel())
