"""Recovering with a printed key, and who gets a key for the first time, at both sizes."""
from __future__ import annotations

from typing import Any

import pytest

from servonaut.screens.vault_first_recipients import NamingConfirmScreen
from servonaut.screens.vault_recover import VaultRecoveryGiverScreen, VaultRecoveryNoticeModal
from servonaut.services.vault.key_change_questions import about_giver
from tests._async_bounds import wait_until
from tests.snapshots.test_vault_newer_status import _IDS, _SIZES, _picture
from tests.test_vault_recover_screen import _OLDER, _RecoverService, _facts_of, _people


def _show(screen_snapshot, size, service, then) -> None:
    async def scene(app, pilot, screen) -> None:
        await then(app, pilot, screen)
        await pilot.pause(0.3)

    _picture(screen_snapshot, size, service, "Stronger encryption keys", scene)


async def _on_top(app, kind: type) -> Any:
    await wait_until(lambda: isinstance(app.screen, kind) and app.screen.is_mounted)
    return app.screen


@pytest.mark.parametrize("size", _SIZES, ids=_IDS)
def test_notice(screen_snapshot, size) -> None:
    async def shown(app, pilot, screen) -> None:
        screen.action_recover_vault()
        await _on_top(app, VaultRecoveryNoticeModal)

    _show(screen_snapshot, size, _RecoverService(), shown)


@pytest.mark.parametrize("size", _SIZES, ids=_IDS)
def test_giver(screen_snapshot, size) -> None:
    async def shown(app, pilot, screen) -> None:
        facts = _facts_of(reported=True, older_number=_OLDER)
        question = about_giver(facts, "Platform team", others_can_help=True)
        app.push_screen(VaultRecoveryGiverScreen(question, vault_name=lambda: "Platform team", show=str))
        await _on_top(app, VaultRecoveryGiverScreen)

    _show(screen_snapshot, size, _RecoverService(), shown)


@pytest.mark.parametrize("size", _SIZES, ids=_IDS)
def test_first_recipients(screen_snapshot, size) -> None:
    async def shown(app, pilot, screen) -> None:
        screen.action_rotate()
        await _on_top(app, NamingConfirmScreen)

    _show(screen_snapshot, size, _RecoverService(access=None, grant=True, people=_people(10)), shown)
