"""An old computer hears that the account has another vault identity now."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from servonaut.services.api_client import APIError
from tests.test_vault_newer_status import _NewerService, _line
from tests.test_vault_screen import _StyledVaultHost
from tests._async_bounds import wait_until

pytestmark = [pytest.mark.asyncio, pytest.mark.usefixtures("navigation_open")]

_GONE = "This computer is no longer one of your vault devices."
_OTHER = "Your account now has another vault identity than the one this computer holds."


class _Removed(_NewerService):
    def __init__(self, listed: str, **options) -> None:
        super().__init__(**options)
        self.listed = listed
        self.store = SimpleNamespace(identity=SimpleNamespace(fingerprint="ab" * 32, user_id=1, device=None))

    async def status(self):
        status = await super().status()
        status["remote"]["identity"]["fingerprint"] = self.listed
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
