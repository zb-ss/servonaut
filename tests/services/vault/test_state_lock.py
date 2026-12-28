"""The lock around the vault's local files."""
from __future__ import annotations

import argparse
import json
import multiprocessing
import os
import stat
import sys
import threading
import types
from pathlib import Path
from types import SimpleNamespace

import pytest

from servonaut.cli import vault as vault_cli
from servonaut.services import relay_lock
from servonaut.services.vault import state_lock as state_lock_module
from servonaut.services.vault.ca_pins import CaPins, CaPinStore
from servonaut.services.vault.local_state import VaultLocalState
from servonaut.services.vault.roster_pins import IdentityPinChangedError, RosterPins
from servonaut.services.vault.state_lock import LOCK_BUSY, LOCK_UNUSABLE, StateLockError, state_lock

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes and links")


@pytest.fixture
def path(tmp_path: Path) -> Path:
    return tmp_path / "vault" / "state.json"


@pytest.fixture
def short_waits(monkeypatch):
    monkeypatch.setattr(state_lock_module, "LOCK_WAIT_SECONDS", 0.1)
    monkeypatch.setattr(state_lock_module, "EVENT_LOOP_WAIT_SECONDS", 0.1)


def _hold(path: str, held, release) -> None:
    with state_lock(Path(path)):
        held.set()
        release.wait(60)


@pytest.fixture
def holder(path: Path):
    """Another process that holds the lock of *path* until the test ends."""
    context = multiprocessing.get_context("spawn")
    held, release = context.Event(), context.Event()
    process = context.Process(target=_hold, args=(str(path), held, release))
    process.start()
    try:
        assert held.wait(30)
        yield process
    finally:
        # Setting an event that a killed process was waiting on never returns.
        if process.is_alive():
            release.set()
        process.join(10)
        if process.is_alive():
            process.kill()


def test_a_busy_lock_is_reported_on_the_command_line_and_changes_nothing(
    path, short_waits, holder, capsys,
) -> None:
    class Service:
        async def list_vaults(self):
            VaultLocalState(path).record_vault_head("vault-1", 1, "hash-1")
            return []

    vault_cli.set_vault_service_factory(Service)
    try:
        parser = argparse.ArgumentParser()
        vault_cli.add_vault_parser(parser.add_subparsers(dest="command"))
        code = vault_cli.handle_vault_command(parser.parse_args(["vault", "list"]))
    finally:
        vault_cli.set_vault_service_factory(None)

    assert code != 0
    assert capsys.readouterr().err.strip() == f"Vault operation failed ({LOCK_BUSY})."
    assert not path.exists()


def test_a_write_that_records_nothing_new_needs_no_lock_and_writes_nothing(path, short_waits) -> None:
    state = VaultLocalState(path)
    state.record_item_revision("item-1", 2)
    before = path.stat()

    with state_lock(path):
        other = threading.Thread(target=state.record_item_revision, args=("item-1", 2))
        other.start()
        other.join(10)
    state.record_item_revision("item-1", 2)

    assert not other.is_alive()
    assert (path.stat().st_ino, path.stat().st_mtime_ns) == (before.st_ino, before.st_mtime_ns)


def test_a_holder_that_dies_does_not_block_the_next_writer(path, holder) -> None:
    holder.kill()
    holder.join(10)

    VaultLocalState(path).record_item_revision("item-1", 1)

    assert VaultLocalState(path).load()["item_revisions"] == {"item-1": 1}


def test_threads_of_one_process_lose_nothing(path) -> None:
    barrier = threading.Barrier(4)
    failures: list[BaseException] = []

    def write(writer: int) -> None:
        state = VaultLocalState(path)
        try:
            for round_ in range(15):
                barrier.wait(30)
                state.record_item_revision(f"item-{writer}-{round_}", 1)
        except BaseException as exc:  # noqa: BLE001 - reported by the assertion below
            failures.append(exc)
            barrier.abort()

    threads = [threading.Thread(target=write, args=(writer,)) for writer in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(60)

    assert not failures
    assert len(VaultLocalState(path).load()["item_revisions"]) == 60


def test_taking_the_lock_again_in_the_same_thread_is_refused_at_once(path) -> None:
    with state_lock(path), pytest.raises(RuntimeError, match="already holds"):
        with state_lock(path):
            pass
    VaultLocalState(path).record_item_revision("item-1", 1)


@posix_only
def test_the_lock_file_is_private_and_stays(path) -> None:
    VaultLocalState(path).record_item_revision("item-1", 1)
    lock = path.parent / ".state.lock"

    assert stat.S_IMODE(lock.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


@posix_only
def test_a_linked_lock_file_is_refused_and_its_target_left_alone(path, tmp_path) -> None:
    path.parent.mkdir(mode=0o700)
    target = tmp_path / "target"
    target.write_text("keep")
    target.chmod(0o644)
    (path.parent / ".state.lock").symlink_to(target)

    with pytest.raises(StateLockError) as refused:
        VaultLocalState(path).record_item_revision("item-1", 1)

    assert str(refused.value) == LOCK_UNUSABLE
    assert not path.exists()
    assert target.read_text() == "keep" and stat.S_IMODE(target.stat().st_mode) == 0o644


def test_unknown_keys_and_the_file_format_are_kept(path) -> None:
    path.parent.mkdir(mode=0o700)
    # As an earlier release wrote it, plus a key from a later one.
    path.write_text('{"identity_pins":{},"item_revisions":{},"later":{"a":1},"v":1,"vault_heads":{}}')
    path.chmod(0o600)
    state = VaultLocalState(path)

    state.record_item_revision("item-1", 1)

    written = path.read_text()
    assert json.loads(written)["later"] == {"a": 1}
    assert written == json.dumps(json.loads(written), separators=(",", ":"), sort_keys=True)


def test_a_pin_taken_by_another_writer_is_not_replaced_without_consent(path) -> None:
    state = VaultLocalState(path)

    def update(change):
        # Another writer pins a different identity after this one has read.
        state.pin_identity(7, "bb" * 32)
        state.update(lambda document: change(document["identity_pins"]))

    pins = RosterPins(lambda: {}, update=update)
    pins.verify_identity = lambda _identity: b"\xaa" * 32  # type: ignore[method-assign]

    with pytest.raises(IdentityPinChangedError):
        pins.observe({"user_id": 7})

    assert state.load()["identity_pins"] == {"7": "bb" * 32}


def test_windows_locks_both_files_with_msvcrt(path, short_waits, monkeypatch) -> None:
    held: set[int] = set()
    calls: list[str] = []

    def locking(fd: int, mode: str, _length: int) -> None:
        inode = os.fstat(fd).st_ino
        calls.append(mode)
        if mode == "unlock":
            held.discard(inode)
        elif inode in held:
            raise OSError("locked")
        else:
            held.add(inode)

    msvcrt = types.ModuleType("msvcrt")
    msvcrt.LK_NBLCK, msvcrt.LK_UNLCK, msvcrt.locking = "lock", "unlock", locking
    monkeypatch.setitem(sys.modules, "msvcrt", msvcrt)
    monkeypatch.setattr(relay_lock, "sys", SimpleNamespace(platform="win32"))

    VaultLocalState(path).record_item_revision("item-1", 1)
    CaPinStore(path.with_name("ca_pins.json")).verify_or_pin("team-a", CaPins("user", "host"))

    assert calls == ["lock", "unlock", "lock", "unlock"]
    errors: list[BaseException] = []

    def second() -> None:
        try:
            VaultLocalState(path).record_item_revision("item-2", 1)
        except StateLockError as exc:
            errors.append(exc)

    with state_lock(path):
        thread = threading.Thread(target=second)
        thread.start()
        thread.join(10)

    assert [str(error) for error in errors] == [LOCK_BUSY]
