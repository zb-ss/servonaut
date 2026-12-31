"""A computer that was not added: the status line gives the advice once."""
from __future__ import annotations

import pytest
from textual.widgets import Static

from servonaut.screens.vault import VaultAddDeviceModal
from servonaut.services.api_client import APIError
from servonaut.services.vault.errors import COMPUTER_NOT_ADDED, VaultUserError
from tests._async_bounds import wait_until
from tests.test_vault_screen_progress import _Host, _Service, _busy, _press, _settled, _status

pytestmark = [pytest.mark.asyncio, pytest.mark.usefixtures("navigation_open")]


def _inactive(status: str) -> APIError:
    return APIError(code="device_not_active", message="refused", status=403, details={"status": status})


@pytest.mark.parametrize(("failure", "cause"), [
    (_inactive("rejected"), "the other device rejected this registration"),
    (_inactive("expired"), "the approval window expired"),
    (_inactive("revoked"), "this device was revoked"),
    (VaultUserError(COMPUTER_NOT_ADDED), "the service no longer has it"),
], ids=["refused", "time ran out", "revoked", "gone"])
async def test_the_advice_is_given_once(failure, cause) -> None:
    service = _Service(local=None)

    async def poll_pending_device(**_kwargs):
        raise failure

    service.poll_pending_device = poll_pending_device
    app = _Host(service)
    async with app.run_test(size=(160, 50)):
        screen = await _settled(app, "Your vault identity is not on this computer")
        _press(screen, "vault_add_device")
        await wait_until(lambda: isinstance(app.screen, VaultAddDeviceModal)
                         and bool(app.screen.query("#vault_add_device_start")))
        _press(app.screen, "vault_add_device_start")
        await wait_until(lambda: "This computer was not added" in _status(screen) and _busy(screen) is None)

        assert _status(screen) == (
            f"This computer was not added ({cause}). Choose Add device to try again, or Recover.")
