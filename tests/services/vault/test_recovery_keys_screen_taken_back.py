"""What the Vault screen says when the service's own code takes a recovery key back.

The setup runs as released code against a stand-in for the service's answers
only, so the sentences on the screen are the ones people would read.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from servonaut.services import format2_switch
from servonaut.services.vault import recovery_setup
from tests.services.vault.test_recovery_owner_tag import _TAKEN_BACK, _spoil, sent_and_lost
from tests.services.vault.test_recovery_setup import Maker
from tests.test_vault_recovery_keys_screen import _cells, _KeyService, _make, _open
from tests.test_vault_screen import _StyledVaultHost

pytestmark = pytest.mark.usefixtures("navigation_open")


class _RealSetup(_KeyService):
    def __init__(self, maker: Maker) -> None:
        super().__init__()
        self.maker = maker

    async def setup_escrow(self, *, vault_id, label, recovery_confirmation, ask, terminal):
        return await self.maker.make(label, confirm=recovery_confirmation, ask=ask, terminal=terminal)


async def _said_after_making(maker: Maker) -> str:
    app = _StyledVaultHost(_RealSetup(maker))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _open(app, pilot)
        line = await _make(app, pilot, screen)
        assert _cells(screen) == []
        return line


@pytest.fixture(autouse=True)
def newer_format(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(format2_switch, "FORMAT2_READY", True)
    # The vault here is a personal one, whose new key the screen does not offer yet.
    monkeypatch.setattr(recovery_setup, "new_key_helps", lambda vault: True)


@pytest.mark.asyncio
async def test_a_new_key_without_its_proof_is_never_said_to_be_made(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    _spoil(maker, lambda row: row.pop("owner_tags"))

    line = await _said_after_making(maker)

    assert _TAKEN_BACK in line and "was not kept" in line, line
    assert "opens" not in line and "registered" not in line, line


@pytest.mark.asyncio
async def test_a_kept_key_taken_back_on_the_way_is_said_beside_the_new_one(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    kept = await sent_and_lost(maker)

    line = await _said_after_making(maker)

    assert f'The recovery key “safe” ({kept[:8]}) was not kept' in line, line
    assert "so the vault key was changed." in line, line
    assert "opens “Personal” now." in line, line


@pytest.mark.asyncio
async def test_the_shown_key_comes_with_the_id_for_its_sheet(tmp_path: Path) -> None:
    maker = Maker(tmp_path)

    made = await maker.make()

    (shown,) = maker.shown
    assert shown.short_id == made["escrow_id"][:8]
    assert str(shown).startswith("SVTR2-") and shown.short_id not in str(shown)
