"""Adding a computer: the two questions, at both sizes."""
from __future__ import annotations

import pytest
from textual.widgets import Checkbox

from servonaut.screens.vault_add_computer import VaultAddComputerConfirmModal
from servonaut.services.vault.pins_blob import Conflict
from tests._async_bounds import wait_until
from tests.snapshots.test_vault_newer_status import _IDS, _SIZES, _picture
from tests.test_vault_add_computer_screen import _NUMBER, _NewcomerService, _Teams, _asked, _conflicts


def _show(screen_snapshot, size, then) -> None:
    service = _NewcomerService()

    async def scene(app, pilot, screen) -> None:
        app.team_service = _Teams()
        await then(app, pilot, screen)

    _picture(screen_snapshot, size, service, "Stronger encryption keys", scene)


@pytest.mark.parametrize("size", _SIZES, ids=_IDS)
def test_differences(screen_snapshot, size) -> None:
    async def asked(app, pilot, screen) -> None:
        dialog, _work = await _asked(app, screen, _conflicts())
        dialog.query_one("#vdf_take_0", Checkbox).value = True
        await pilot.pause(0.2)

    _show(screen_snapshot, size, asked)


@pytest.mark.parametrize("size", _SIZES, ids=_IDS)
def test_differences_of_newer_keys(screen_snapshot, size) -> None:
    conflicts = [
        Conflict("keys", "57", "12" * 32, "34" * 32, askable=False, fingerprint="ab" * 32),
        Conflict("identity", "42", "ab" * 32, "cd" * 32, keys_here="12" * 32),
    ]

    async def asked(app, pilot, screen) -> None:
        await _asked(app, screen, conflicts)
        await pilot.pause(0.2)

    _show(screen_snapshot, size, asked)


@pytest.mark.parametrize("size", _SIZES, ids=_IDS)
def test_approve(screen_snapshot, size) -> None:
    async def shown(app, pilot, screen) -> None:
        app.push_screen(VaultAddComputerConfirmModal(
            _NUMBER, name="build workstation", platform="linux", scrub=str))
        await wait_until(
            lambda: isinstance(app.screen, VaultAddComputerConfirmModal) and app.screen.focused is not None)
        await pilot.pause()

    _show(screen_snapshot, size, shown)
