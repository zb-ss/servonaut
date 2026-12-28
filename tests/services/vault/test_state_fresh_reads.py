"""A decision taken from an earlier read is checked again when it is written."""
from __future__ import annotations

import errno
import logging
import os
import stat
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from servonaut.services.vault import state_lock as state_lock_module
from servonaut.services.vault.ca_pins import CaPinMismatchError, CaPins, CaPinStore
from servonaut.services.vault.identity_review import IdentityReview, RunAnswers
from servonaut.services.vault.local_state import (
    AUDIT_RAN_MEANWHILE,
    LocalStateChangedError,
    LocalStateError,
    VaultHeadMovedError,
    VaultLocalState,
)
from servonaut.services.vault.roster_pins import IdentityPinChangedError, RosterPins
from servonaut.services.vault.state_lock import LOCK_UNUSABLE, StateLockError, state_lock
from servonaut.services.vault.team_vault_client import PendingIdentity
from servonaut.utils.file_lock import FileLock, LockUnsupportedError

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="POSIX locks, modes and links")

_OLD, _SHOWN, _OTHER = "aa" * 32, "bb" * 32, "cc" * 32
_HEAD_A, _HEAD_B = "A" * 44, "B" * 44


@pytest.fixture
def state(tmp_path: Path) -> VaultLocalState:
    return VaultLocalState(tmp_path / "vault" / "state.json")


def test_a_head_is_only_recorded_over_the_one_it_was_checked_against(state) -> None:
    state.record_vault_head("v", 5, "five", None)
    state.record_vault_head("v", 6, "six", (5, "five"))

    with pytest.raises(VaultHeadMovedError):
        state.record_vault_head("v", 6, "six-fork", (5, "five"))
    with pytest.raises(VaultHeadMovedError):
        state.record_vault_head("v", 7, "seven-fork", (5, "five"))
    state.record_vault_head("v", 6, "six", (5, "five"))

    assert state.load()["vault_heads"]["v"] == {"version": 6, "record_hash": "six"}


def test_the_same_version_with_another_hash_is_refused(state) -> None:
    state.record_vault_head("v", 6, "six")

    with pytest.raises(LocalStateError, match="^Vault version rollback detected$"):
        state.record_vault_head("v", 6, "other", (6, "six"))


def test_an_audit_does_not_replace_a_head_recorded_while_it_ran(state) -> None:
    state.record_ca_audit_head("team-a", _HEAD_A, expected=None)

    with pytest.raises(LocalStateChangedError) as refused:
        state.record_ca_audit_head("team-a", _HEAD_B, expected=None)

    assert str(refused.value) == AUDIT_RAN_MEANWHILE
    assert state.load()["ca_audit_heads"] == {"team-a": _HEAD_A}


def _pins(stored: dict[str, str]) -> RosterPins:
    pins = RosterPins(lambda: stored, stored.update)
    pins.verify_identity = lambda identity: bytes.fromhex(identity["fp"])  # type: ignore[method-assign]
    return pins


@pytest.mark.parametrize("shown", [_OLD, None])
def test_consent_does_not_cover_a_pin_the_person_never_saw(shown) -> None:
    stored = {"7": _OTHER}

    with pytest.raises(IdentityPinChangedError):
        _pins(stored).observe({"user_id": 7, "fp": _SHOWN}, confirm_changed=True, shown=shown)

    assert stored == {"7": _OTHER}


@pytest.mark.asyncio
@pytest.mark.parametrize("second_answer", [True, False])
async def test_a_pin_changed_while_the_person_decides_is_asked_about_again(second_answer) -> None:
    stored: dict[str, str] = {}
    asked: list[bool] = []

    async def ask(changed: bool) -> bool:
        asked.append(changed)
        if len(asked) == 1:
            stored["7"] = _OTHER
            return True
        return second_answer

    accepted = await _pins(stored).observe_if_accepted({"user_id": 7, "fp": _SHOWN}, ask, changed=False)

    assert asked == [False, True]
    assert accepted is second_answer
    assert stored["7"] == (_SHOWN if second_answer else _OTHER)


@pytest.mark.asyncio
async def test_the_identity_review_asks_again_about_a_pin_changed_meanwhile() -> None:
    stored = {"7": _OLD}
    pins = _pins(stored)
    item = PendingIdentity(7, "identity-1", _SHOWN, False, True, replaces=_OLD)

    def approve(_vault, pending):
        pins.observe({"user_id": 7, "fp": _SHOWN}, confirm_changed=True, shown=pending.replaces)

    vaults = SimpleNamespace(
        approve_identity=approve,
        pending_identities=lambda _vault: [PendingIdentity(7, "identity-1", _SHOWN, False, True, stored["7"])],
    )

    def approval(*_args):
        if approvals.call_count == 1:
            stored["7"] = _OTHER
        return True

    approvals = AsyncMock(side_effect=approval)
    result = await IdentityReview(vaults).review({"vault_id": "v"}, [item], approvals, RunAnswers())

    assert approvals.call_count == 2 and len(result["approved"]) == 1
    assert stored["7"] == _SHOWN


def test_a_ca_is_not_replaced_over_a_pin_the_person_never_saw(tmp_path: Path) -> None:
    store = CaPinStore(tmp_path / "vault" / "ca_pins.json")
    store.verify_or_pin("team-a", CaPins("old", "host"))
    shown = store.pinned("team-a")
    store.replace_after_confirmation("team-a", CaPins("other", "host"), replacing=shown)

    for replacing in (shown, None):
        with pytest.raises(CaPinMismatchError):
            store.replace_after_confirmation("team-a", CaPins("new", "host"), replacing=replacing)

    assert store.pinned("team-a") == CaPins("other", "host")
    store.replace_after_confirmation("team-a", CaPins("other", "host"), replacing=shown)


@posix_only
@pytest.mark.parametrize("code", [errno.ENOLCK, errno.EOPNOTSUPP, errno.ENOSYS])
def test_a_file_system_without_locks_still_records_and_warns_once(
    state, tmp_path, monkeypatch, caplog, code,
) -> None:
    fcntl = pytest.importorskip("fcntl")

    def unsupported(*_args: object) -> None:
        raise OSError(code, "fixture: no locks here")

    monkeypatch.setattr(fcntl, "flock", unsupported)
    monkeypatch.setattr(state_lock_module, "_warned_unsupported", False)

    with pytest.raises(LockUnsupportedError):
        FileLock(tmp_path / "other.lock").acquire(2, 0.02)
    with caplog.at_level(logging.WARNING, logger=state_lock_module.__name__):
        state.record_item_revision("item-1", 1)
        state.record_item_revision("item-2", 1)

    assert set(state.load()["item_revisions"]) == {"item-1", "item-2"}
    assert [r.name for r in caplog.records].count(state_lock_module.__name__) == 1


@posix_only
def test_the_lock_folder_is_refused_as_a_link_and_tightened_when_loose(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.mkdir(mode=0o755)
    linked = tmp_path / "linked"
    linked.symlink_to(real)

    with pytest.raises(StateLockError), state_lock(linked / "state.json"):
        pass
    assert not list(real.iterdir())

    with state_lock(real / "state.json"):
        assert stat.S_IMODE(real.stat().st_mode) == 0o700


@posix_only
@pytest.mark.skipif(getattr(os, "geteuid", lambda: 1)() == 0, reason="root writes anyway")
@pytest.mark.parametrize("mode,kept", [(0o500, 0o500), (0o550, 0o500)])
def test_a_read_only_folder_is_not_made_writable(state, tmp_path, mode, kept) -> None:
    folder = tmp_path / "vault"
    folder.mkdir()
    folder.chmod(mode)
    try:
        with pytest.raises(StateLockError) as refused:
            state.record_item_revision("item-1", 1)
        assert str(refused.value) == LOCK_UNUSABLE
        assert stat.S_IMODE(folder.stat().st_mode) == kept
    finally:
        folder.chmod(0o700)


@posix_only
@pytest.mark.skipif(getattr(os, "geteuid", lambda: 1)() == 0, reason="root writes anyway")
def test_a_private_lock_folder_only_loses_rights(tmp_path: Path) -> None:
    folder = tmp_path / "locks"
    folder.mkdir()
    folder.chmod(0o550)
    try:
        with pytest.raises(OSError):
            FileLock(folder / "a.lock", private_dir=True).try_acquire()
        assert stat.S_IMODE(folder.stat().st_mode) == 0o500
    finally:
        folder.chmod(0o700)
