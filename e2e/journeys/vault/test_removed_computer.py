"""A computer removed as a device says so on the Vault screen and can be added again."""
from __future__ import annotations

import asyncio
from typing import Any

import pytest
from textual.widgets import Button, DataTable

from e2e.harness.interactive import InteractiveCli
from e2e.harness.waits import wait_for_async
from e2e.journeys.vault.test_cli_vault import _approve_device_with_sas
from e2e.journeys.vault.test_identity_approval import start_team
from e2e.journeys.vault.test_identity_approval_tui import _status, _VaultHost
from e2e.journeys.vault.test_native_import import _vault_config
from tests.format2_position import SWITCHED_ON
from servonaut.screens.vault import VaultScreen
from servonaut.services.api_client import APIClient
from servonaut.services.auth_service import AuthService
from servonaut.services.vault.command_service import VaultCommandService
from servonaut.services.vault.identity_store import IdentityStore

pytestmark = [pytest.mark.e2e_pr]


def _service_of(journey: Any, home: Any, monkeypatch: pytest.MonkeyPatch) -> VaultCommandService:
    """The computer's own vault service in this process, with the keys its commands stored."""
    import servonaut.services.auth_service as auth_module

    monkeypatch.setattr(auth_module, "AUTH_FILE", home.home / ".servonaut" / "auth.json")
    auth = AuthService()
    store = IdentityStore(
        home.home / ".servonaut" / "vault" / "vault_keys.json",
        environment_key=journey.env_overrides["SERVONAUT_VAULT_DEVICE_KEY"],
    )
    return VaultCommandService(APIClient(auth), auth, _vault_config(), store=store)


@pytest.mark.asyncio
async def test_a_removed_computer_is_added_again_from_the_vault_screen(
    journey, fake_cloud, cli, servonaut_cmd, monkeypatch: pytest.MonkeyPatch,
) -> None:
    if SWITCHED_ON:
        # The service knows the newer format before any app with it is released.
        fake_cloud.vault.set_format2()
    cast = await start_team(journey, fake_cloud, cli, servonaut_cmd, invited={})
    devices = fake_cloud.vault._devices
    second = cast.home("s", signed_in=True)
    with InteractiveCli.start(
        servonaut_cmd, "vault", "devices", "add", "--device-name", "second-device", "--platform", "linux",
        env={**journey.child_env(second), "PYTHONUNBUFFERED": "1"}, cwd=second.base,
        armed_log=journey.armed_log, log=journey.children,
    ) as added:
        first_id = added.expect(r"devices approve ([0-9a-f-]{36})").group(1)
        approved = _approve_device_with_sas(journey, cast.owner, servonaut_cmd, first_id)
        assert approved.returncode == 0, approved.text
    assert added.result is not None and added.result.returncode == 0, added.result.describe()

    fake_cloud.vault.revoke_device(first_id)
    service = _service_of(journey, second, monkeypatch)
    app = _VaultHost(service)
    async with app.run_test(size=(100, 30)):
        screen: Any = await wait_for_async(
            lambda: app.screen if isinstance(app.screen, VaultScreen) else None, desc="the Vault screen")
        await wait_for_async(
            lambda: "no longer one of your vault devices" in _status(screen) or None, desc="the removed status", timeout=60)
        add = screen.query_one("#vault_add_device", Button)
        assert not add.disabled and not screen.query_one("#vault_recover", Button).disabled

        add.press()
        start = await wait_for_async(
            lambda: next(iter(app.screen.query("#vault_add_device_start")), None), desc="the add-device dialog")
        start.press()
        new_id = await wait_for_async(
            lambda: next((key for key, device in devices.items() if device.status == "pending"), None),
            desc="the new device request")
        approved = await asyncio.to_thread(_approve_device_with_sas, journey, cast.owner, servonaut_cmd, new_id)
        assert approved.returncode == 0, approved.text

        table = screen.query_one("#vault_table", DataTable)
        await wait_for_async(lambda: table.row_count == 1 or None, desc="the team vault row")
        await wait_for_async(
            lambda: not screen.query_one("#vault_items", Button).disabled or None, desc="the Items button")
    assert devices[new_id].status == "active" and devices[first_id].status == "revoked"
