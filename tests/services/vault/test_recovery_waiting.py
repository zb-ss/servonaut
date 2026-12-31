"""Whether a recovery still waits for its key change, as the screen asks without a request."""
from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from servonaut.services import format2_switch
from servonaut.services.vault.team_vault_client import VaultRecoveryUnfinished

from test_formats import ALICE, BOB
from test_newer_grants import VAULT, keyed
from test_recovery_finish import recovered_elsewhere
from test_recovery_read import changed_by, left_unchanged, lost

pytestmark = pytest.mark.skipif(not format2_switch.FORMAT2_READY, reason="needs the newer format")


def _waiting(owner: Any) -> bool:
    sent = list(owner.service.sent)
    waiting = owner.client.recovery_waiting(VAULT)
    assert owner.service.sent == sent, "asked the service"
    return waiting


@pytest.mark.asyncio
async def test_a_recovery_of_this_computer_waits_until_its_key_change_went_through(tmp_path: Path) -> None:
    owner = await lost(tmp_path)
    changed_by(owner, BOB)
    assert not _waiting(owner)

    await left_unchanged(owner)
    owner.client._unfinished.clear()  # the note alone says so, without a read

    assert _waiting(owner)
    assert owner.client._state.rotation_owed(VAULT, ALICE.user_id) is not None


@pytest.mark.asyncio
async def test_one_sent_from_elsewhere_is_seen_at_the_read_that_stops(tmp_path: Path) -> None:
    owner = await recovered_elsewhere(tmp_path)
    owner.client._unfinished.clear()  # as on a computer that has read nothing
    assert not _waiting(owner)

    with pytest.raises(VaultRecoveryUnfinished):
        await owner.client.get_vault(VAULT)

    assert _waiting(owner)


@pytest.mark.asyncio
async def test_one_sent_from_elsewhere_is_seen_where_the_vault_opens_here(tmp_path: Path) -> None:
    owner = await recovered_elsewhere(tmp_path)
    owner.client._pins.observe(keyed(BOB))  # the maker is known here, so the read passes

    await owner.client.get_vault(VAULT)

    assert _waiting(owner)


@pytest.mark.asyncio
async def test_a_finished_recovery_waits_no_longer(tmp_path: Path) -> None:
    owner = await lost(tmp_path)
    changed_by(owner, BOB)

    await owner.recover(ask=lambda _question: True)
    await owner.client.get_vault(VAULT)

    assert not _waiting(owner)
