"""The Vault screen's recovery keys: the list and the three dialogs, at both sizes."""
from __future__ import annotations

import secrets

import pytest
from textual.widgets import DataTable, Input

from servonaut.services.vault import recovery_setup
from servonaut.screens.vault_recovery_keys import NewRecoveryKeyModal, RemoveRecoveryKeyScreen, VaultRecoveryLabelModal
from tests._async_bounds import wait_until
from tests.snapshots.test_vault_newer_status import _IDS, _SIZES, _picture
from tests.test_vault_workspace_views import _facts
from tests.test_vault_recovery_keys_screen import _PRINTED, _SECOND, _key, _KeyService


class _FirstGroups:
    """The same two groups are asked for in every picture."""

    def sample(self, population, count):
        return list(population)[:count]


@pytest.fixture(autouse=True)
def _a_personal_key_is_worth_making(monkeypatch) -> None:
    """The pictures show the view's actions on the personal vault, as once a key of one helps after a reset."""
    monkeypatch.setattr(recovery_setup, "new_key_helps", lambda vault: True)


def _keys(**second):
    return [_key(), _key(_SECOND, "Home drawer", **second)]


async def _opened(app, pilot, screen) -> None:
    screen.action_recovery_keys()
    await wait_until(lambda: screen._table_mode == "recovery_keys" and not screen._busy_work)
    await pilot.pause(0.2)  # the facts follow the cursor a moment later


async def _labelled(app, pilot, screen) -> None:
    await _opened(app, pilot, screen)
    screen.action_new_recovery_key()
    await wait_until(lambda: isinstance(app.screen, VaultRecoveryLabelModal) and isinstance(app.focused, Input))
    app.screen.query_one("#vault_key_label", Input).value = "Office safe"
    await pilot.pause()


def _show(screen_snapshot, size, service, then) -> None:
    _picture(screen_snapshot, size, service, "Encryption: ", then)


@pytest.mark.parametrize("size", _SIZES, ids=_IDS)
def test_list(screen_snapshot, size) -> None:
    async def second(app, pilot, screen) -> None:
        await _opened(app, pilot, screen)
        screen.query_one("#vault_table", DataTable).move_cursor(row=1)
        await wait_until(lambda: "does not open the vault yet" in _facts(screen))
        await pilot.pause()

    _show(screen_snapshot, size, _KeyService(_keys(opens_current_vault_key=False)), second)


@pytest.mark.parametrize("size", _SIZES, ids=_IDS)
def test_make_label(screen_snapshot, size) -> None:
    _show(screen_snapshot, size, _KeyService(_keys()), _labelled)


# The next two dialogs wait inside running work, whose spinner never stops; the
# pictures open them over the loaded view without that work.


@pytest.mark.parametrize("size", _SIZES, ids=_IDS)
def test_make_key(screen_snapshot, size, monkeypatch) -> None:
    monkeypatch.setattr(secrets, "SystemRandom", _FirstGroups)

    async def shown(app, pilot, screen) -> None:
        await _opened(app, pilot, screen)
        app.push_screen(NewRecoveryKeyModal(
            _PRINTED, vault=lambda: "Personal", label=lambda: "Office safe", key=lambda: "309efc5a"))
        await wait_until(lambda: isinstance(app.screen, NewRecoveryKeyModal) and app.screen.focused is not None)
        await pilot.pause()

    _show(screen_snapshot, size, _KeyService(), shown)


@pytest.mark.parametrize("size", _SIZES, ids=_IDS)
def test_remove(screen_snapshot, size) -> None:
    async def asked(app, pilot, screen) -> None:
        await _opened(app, pilot, screen)
        app.push_screen(RemoveRecoveryKeyScreen(
            vault=lambda: "Personal", label=lambda: "Office safe", key=lambda: "11111111", others=1))
        await wait_until(lambda: isinstance(app.screen, RemoveRecoveryKeyScreen) and isinstance(app.focused, Input))
        await pilot.pause()

    _show(screen_snapshot, size, _KeyService(_keys()), asked)


@pytest.mark.parametrize("size", _SIZES, ids=_IDS)
def test_removed_and_listed_again(screen_snapshot, size) -> None:
    _show(screen_snapshot, size, _KeyService(_keys(state_code="removed_listed")), _opened)
