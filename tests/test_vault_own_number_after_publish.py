"""The screen shows the number that stands once the keys of this computer are published."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from servonaut.services.vault.own_keys import OwnKeysState
from servonaut.services.vault.safety_numbers import Numbers
from tests.test_vault_newer_status import _NewerService, _loaded
from tests.test_vault_screen import _StyledVaultHost

pytestmark = [pytest.mark.asyncio, pytest.mark.usefixtures("navigation_open")]


async def test_the_numbers_are_read_again_after_the_keys_went_up() -> None:
    service = _NewerService(on=True)
    service.own = OwnKeysState.PUBLISHED
    service.store = SimpleNamespace(identity=SimpleNamespace(fingerprint="ab" * 32, user_id=1, device=None))

    async def own_numbers(*, remote=None):
        return Numbers("after" if remote is None else "before")

    service.own_numbers = own_numbers
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)

        assert screen._own_numbers[1].number == "after"
