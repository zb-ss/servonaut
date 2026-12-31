"""An old computer hears that the account has another vault identity now."""
from __future__ import annotations

from types import SimpleNamespace

import pytest
from textual.widgets import Static

from servonaut.services.api_client import APIError
from tests.test_vault_newer_status import _NewerService, _line
from tests.test_vault_screen import _StyledVaultHost
from tests._async_bounds import wait_until

pytestmark = [pytest.mark.asyncio, pytest.mark.usefixtures("navigation_open")]

_GONE = "This computer is no longer one of your vault devices."
_OTHER = "Your account now has another vault identity than the one this computer holds."


_USED = "2026-12-30T10:00:00Z"


class _Removed(_NewerService):
    def __init__(self, listed: str, *, devices=None, **options) -> None:
        super().__init__(**options)
        self.listed = listed
        self.devices = devices
        self.store = SimpleNamespace(identity=SimpleNamespace(fingerprint="ab" * 32, user_id=1, device=None))

    async def status(self):
        status = await super().status()
        status["remote"]["identity"]["fingerprint"] = self.listed
        if self.devices is not None:
            status["remote"]["devices"] = self.devices
        return status

    async def list_vaults(self):
        raise APIError(code="device_not_active", message="refused", status=403, details={"status": "revoked"})


@pytest.mark.parametrize("on", [True, False], ids=["newer", "older"])
@pytest.mark.parametrize("listed", ["cd" * 32, "ab" * 32], ids=["reset elsewhere", "only removed"])
async def test_the_screen_says_when_the_identity_was_replaced(on, listed) -> None:
    app = _StyledVaultHost(_Removed(listed, on=on))
    async with app.run_test(size=(160, 50)):
        await wait_until(lambda: _GONE in _line(app.screen))

        said = _line(app.screen)
        assert (_OTHER in said) is (listed != "ab" * 32)
        assert ("contact support" in said) is (listed != "ab" * 32)


@pytest.mark.parametrize("on", [True, False], ids=["newer", "older"])
@pytest.mark.parametrize(("last_seen", "step"), [(None, "Next: Recover"), (_USED, "Next: Add device")],
                         ids=["never used", "used elsewhere"])
async def test_recover_is_next_where_no_device_could_approve(on, last_seen, step) -> None:
    devices = [{"device_id": "d-2", "name": "laptop", "status": "active", "last_seen_at": last_seen},
               {"device_id": "d-1", "name": "laptop", "status": "revoked", "last_seen_at": _USED}]
    app = _StyledVaultHost(_Removed("cd" * 32, devices=devices, on=on))
    async with app.run_test(size=(100, 30)):
        await wait_until(lambda: _GONE in _line(app.screen))
        line = app.screen.query_one("#vault_next_step", Static)

        await wait_until(lambda: line.has_class("-shown") and str(line.render()) == step)
        assert ("Add device" in _line(app.screen)) is (last_seen is not None)
        assert _OTHER in _line(app.screen)
