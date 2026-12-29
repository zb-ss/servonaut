"""Starting over on the Vault screen with a personal vault of the newer format.

The vault is made by the newer app in child processes, with a printed key, and
the next computer resets the identity. The screen then runs in this process on
that computer's identity, against the fake service.
"""
from __future__ import annotations

import base64
from typing import Any

import pytest
from textual.app import App
from textual.widgets import Button, Checkbox, Input

from e2e.harness.waits import wait_for_async
from e2e.journeys.vault.test_native_import import _vault_config
from e2e.journeys.vault.test_start_over_cli import _discards, _listed
from e2e.journeys.vault.test_start_over_newer_cli import _lost_computer, servonaut_cmd  # noqa: F401 - a fixture
from servonaut.screens.vault import VaultScreen
from servonaut.screens.vault_start_over import VaultStartOverScreen
from servonaut.services import format2_switch
from servonaut.services.api_client import APIClient
from servonaut.services.auth_service import AuthService
from servonaut.services.vault.command_service import VaultCommandService
from servonaut.services.vault.identity_store import IdentityStore

pytestmark = [pytest.mark.e2e_pr]


class _Host(App):
    def __init__(self, service: Any) -> None:
        self.vault_command_service = service
        self.vault_available = True
        super().__init__()

    def on_mount(self) -> None:
        self.push_screen(VaultScreen())


def _service_on(home: Any, monkeypatch: pytest.MonkeyPatch) -> VaultCommandService:
    """The newer app's own service on the computer *home*, with the identity it saved."""
    import servonaut.services.auth_service as auth_module

    monkeypatch.setattr(format2_switch, "FORMAT2_READY", True)
    monkeypatch.setenv("SERVONAUT_VAULT_DEVICE_KEY", base64.b64encode(b"\0" * 32).decode("ascii"))
    monkeypatch.setattr(auth_module, "AUTH_FILE", home / ".servonaut" / "auth.json")
    auth = AuthService()
    store = IdentityStore(home / ".servonaut" / "vault" / "vault_keys.json")
    return VaultCommandService(APIClient(auth), auth, _vault_config(), store=store)


async def _at(app: App, step: str) -> VaultStartOverScreen:
    await wait_for_async(
        lambda: isinstance(app.screen, VaultStartOverScreen) and app.screen._step == step,
        desc=f"the {step} step")
    return app.screen


@pytest.mark.asyncio
async def test_from_cannot_be_opened_to_a_new_empty_vault(
    journey, fake_cloud, cli, account_home, servonaut_cmd, monkeypatch,  # noqa: F811
):
    home, vault_id = _lost_computer(journey, fake_cloud, cli, account_home, servonaut_cmd)
    service = _service_on(home.home, monkeypatch)
    app = _Host(service)

    async with app.run_test(size=(160, 50)) as pilot:
        await wait_for_async(
            lambda: getattr(app.screen, "_identity_state", "") == "ready" and not app.screen._busy_work
            and app.screen.query_one("#vault_start_over", Button).display,
            desc="the Vault screen offers to start over")
        app.screen.query_one("#vault_start_over", Button).press()
        screen = await _at(app, "review")
        assert not _discards(fake_cloud)

        screen.query_one("#vso_continue", Button).press()
        screen = await _at(app, "give_up")
        boxes = list(screen.query("#vso_keys Checkbox").results(Checkbox))
        assert [str(box.label).split(" (")[0] for box in boxes] == [
            "I no longer have the printed key of “safe”", "I have no other printed recovery key for this vault"]
        for box in boxes:
            box.value = True
        await pilot.pause()
        screen.query_one("#vso_without", Button).press()
        screen = await _at(app, "name")

        screen.query_one("#vso_name", Input).value = "START OVER"
        await pilot.pause()
        screen.query_one("#vso_remove", Button).press()
        screen = await _at(app, "done")

    assert len(_discards(fake_cloud)) == 1 and vault_id not in fake_cloud.vault._vaults
    [vault] = _listed(cli, home)
    assert vault["vault_id"] != vault_id and vault["my_grant"] and not vault["counts"].get("items")
