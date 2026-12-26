"""Writers of the vault's local files in separate processes lose nothing."""
from __future__ import annotations

import multiprocessing
import threading
from pathlib import Path

import pytest

from servonaut.services.vault.ca_pins import CaPins, CaPinStore
from servonaut.services.vault.local_state import LocalStateError, VaultLocalState

_ROUNDS = 40


def _write_many(directory: str, writer: int, barrier) -> None:
    state = VaultLocalState(Path(directory) / "state.json")
    pins = CaPinStore(Path(directory) / "ca_pins.json")
    for round_ in range(_ROUNDS):
        # Both writers start each round together, so that their writes overlap.
        barrier.wait(30)
        state.record_item_revision(f"item-{writer}-{round_}", 1)
        state.pin_identity(writer * 1000 + round_, f"fingerprint-{writer}")
        pins.verify_or_pin(f"team-{writer}-{round_}", CaPins("user", "host"))


def _record_late(path: str, has_read, may_write, result) -> None:
    """Record version 3 from a read taken before another writer recorded version 5."""
    state = VaultLocalState(Path(path))
    load = state.load

    def load_then_wait():
        document = load()
        if not has_read.is_set():
            has_read.set()
            may_write.wait(30)
        return document

    state.load = load_then_wait
    try:
        state.record_vault_head("vault-1", 3, "hash-3")
    except LocalStateError as exc:
        result.put(str(exc))
    else:
        result.put("recorded")


def _start(target, *args):
    process = multiprocessing.get_context("spawn").Process(target=target, args=args)
    process.start()
    return process


def _finish(*processes) -> None:
    for process in processes:
        process.join(60)
        if process.is_alive():
            process.kill()
        assert process.exitcode == 0


def test_two_processes_writing_different_changes_lose_none(tmp_path: Path) -> None:
    directory = tmp_path / "vault"
    directory.mkdir(mode=0o700)
    barrier = multiprocessing.get_context("spawn").Barrier(2)

    _finish(*[_start(_write_many, str(directory), writer, barrier) for writer in (1, 2)])

    state = VaultLocalState(directory / "state.json").load()
    assert len(state["item_revisions"]) == 2 * _ROUNDS
    assert len(state["identity_pins"]) == 2 * _ROUNDS
    pins = CaPinStore(directory / "ca_pins.json")
    assert all(pins.pinned(f"team-{writer}-{round_}") for writer in (1, 2) for round_ in range(_ROUNDS))


def test_a_slower_process_does_not_lower_a_newer_vault_version(tmp_path: Path) -> None:
    path = tmp_path / "vault" / "state.json"
    state = VaultLocalState(path)
    state.record_vault_head("vault-1", 2, "hash-2")
    context = multiprocessing.get_context("spawn")
    has_read, may_write, result = context.Event(), context.Event(), context.Queue()
    child = _start(_record_late, str(path), has_read, may_write, result)
    try:
        assert has_read.wait(30)
        state.record_vault_head("vault-1", 5, "hash-5")
    finally:
        may_write.set()
    assert result.get(timeout=30) == "Vault version rollback detected"
    _finish(child)
    assert state.load()["vault_heads"]["vault-1"] == {"version": 5, "record_hash": "hash-5"}


def test_a_slower_writer_does_not_lower_an_item_revision(tmp_path: Path) -> None:
    path = tmp_path / "vault" / "state.json"
    state = VaultLocalState(path)
    state.record_item_revision("item-1", 2)
    load = state.load

    def load_then_another_writes():
        document = load()
        state.load = load
        VaultLocalState(path).record_item_revision("item-1", 5)
        return document

    state.load = load_then_another_writes

    with pytest.raises(LocalStateError, match="^Vault item revision rollback detected$"):
        state.record_item_revision("item-1", 3)

    assert state.load()["item_revisions"] == {"item-1": 5}


def _pin_slowly(path: str, has_read, may_write) -> None:
    """Pin a team CA, waiting between the read and the write."""
    store = CaPinStore(Path(path))
    read = store._read

    def read_then_wait():
        document = read()
        has_read.set()
        may_write.wait(30)
        return document

    store._read = read_then_wait
    store.verify_or_pin("team-slow", CaPins("user", "host"))


def test_a_ca_pin_written_during_another_write_is_not_lost(tmp_path: Path) -> None:
    path = tmp_path / "vault" / "ca_pins.json"
    path.parent.mkdir(mode=0o700)
    context = multiprocessing.get_context("spawn")
    has_read, may_write = context.Event(), context.Event()
    child = _start(_pin_slowly, str(path), has_read, may_write)
    other = threading.Thread(target=CaPinStore(path).verify_or_pin, args=("team-fast", CaPins("user", "host")))
    try:
        assert has_read.wait(30)
        other.start()
        # Long enough for an unlocked writer to finish; a locked one still waits.
        other.join(1)
    finally:
        may_write.set()
    other.join(30)
    _finish(child)

    pins = CaPinStore(path)
    assert pins.pinned("team-slow") and pins.pinned("team-fast")
