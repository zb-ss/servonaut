"""Two processes keep one identity file: neither writes replaced keys back."""
from __future__ import annotations

import base64
import logging
import os
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

from servonaut.services.vault import identity_store as identity_module
from servonaut.services.vault.identity_store import IdentityStore, IdentityStoreError

_KEK = base64.b64encode(b"k" * 32).decode()


def _store(path: Path) -> IdentityStore:
    return IdentityStore(path, environment_key=_KEK)


def _set_up(path: Path) -> IdentityStore:
    store = _store(path)
    store.save_new(store.create(identity_id=str(uuid.uuid4()), user_id=1))
    return store


def _replace(path: Path, *, same_identity: bool = False) -> IdentityStore:
    """What a reset, or adding this computer again, does from another store."""
    other = _store(path)
    old = other.load()
    identity_id = old.identity_id if same_identity else str(uuid.uuid4())
    other.save(other.generate_identity(identity_id=identity_id, user_id=1))
    return other


@pytest.mark.parametrize("same_identity", [False, True], ids=["reset", "added again"])
def test_an_ssh_key_is_not_stored_over_a_replaced_identity(tmp_path, same_identity) -> None:
    path = tmp_path / "vault" / "vault_keys.json"
    first = _set_up(path)
    other = _replace(path, same_identity=same_identity)
    written = path.read_bytes()

    with pytest.raises(IdentityStoreError, match="changed by another Servonaut process"):
        first.store_device_ssh_private_key(b"first key")

    assert path.read_bytes() == written
    assert _store(path).load().device.device_id == other.identity.device.device_id


def test_an_ssh_key_is_not_stored_after_the_identity_was_removed(tmp_path) -> None:
    path = tmp_path / "vault" / "vault_keys.json"
    first = _set_up(path)
    _store(path).wipe()

    with pytest.raises(IdentityStoreError, match="changed by another Servonaut process"):
        first.store_device_ssh_private_key(b"first key")

    assert not path.exists()


def test_the_ssh_key_stored_first_is_the_one_both_use(tmp_path) -> None:
    path = tmp_path / "vault" / "vault_keys.json"
    first = _set_up(path)
    second = _store(path)
    second.load()

    second.store_device_ssh_private_key(b"second key")
    first.store_device_ssh_private_key(b"first key")

    assert first.get_device_ssh_private_key() == b"second key"
    assert _store(path).load().device_ssh_private_key == b"second key"
    first.store_device_ssh_private_key(b"new key")  # a deliberate change is still written
    assert _store(path).load().device_ssh_private_key == b"new key"


def test_a_first_set_up_never_writes_over_an_identity(tmp_path) -> None:
    path = tmp_path / "vault" / "vault_keys.json"
    late = _store(path)
    local = late.create(identity_id=str(uuid.uuid4()), user_id=1)
    first = _set_up(path)
    written = path.read_bytes()

    with pytest.raises(IdentityStoreError, match="already has vault keys"):
        late.save_new(local)
    late.wipe()  # what a failed set-up does next

    assert late.identity is None and path.read_bytes() == written
    assert _store(path).load().identity_id == first.identity.identity_id


def test_wiping_a_replaced_identity_leaves_the_new_one(tmp_path) -> None:
    path = tmp_path / "vault" / "vault_keys.json"
    first = _set_up(path)
    other = _replace(path)

    first.wipe()

    assert _store(path).load().identity_id == other.identity.identity_id
    other.wipe()
    assert not path.exists()


@pytest.mark.parametrize("same_device", [False, True])
def test_wiping_never_takes_the_keyring_entry_of_the_file_that_stays(tmp_path, monkeypatch, same_device) -> None:
    deleted: list[tuple[int, str]] = []
    monkeypatch.setattr(identity_module, "_delete_keyring_value", lambda *entry: deleted.append(entry))
    path = tmp_path / "vault" / "vault_keys.json"
    first = _set_up(path)
    device_id = first.identity.device.device_id
    other = _store(path)
    other.save(other.generate_identity(
        identity_id=str(uuid.uuid4()), user_id=1, device_id=device_id if same_device else None))

    first.wipe()

    assert path.exists() and deleted == ([] if same_device else [(1, device_id)])


def test_a_second_process_waits_and_then_sees_the_new_identity(tmp_path) -> None:
    """The write of one process cannot land between another's check and write."""
    path = tmp_path / "vault" / "vault_keys.json"
    first = _set_up(path)
    child = (
        "import sys, uuid\n"
        "from pathlib import Path\n"
        "from servonaut.services.vault.identity_store import IdentityStore\n"
        f"store = IdentityStore(Path(sys.argv[1]), environment_key={_KEK!r})\n"
        "store.load()\n"
        "print('loaded', flush=True)\n"
        "store.save(store.generate_identity(identity_id=str(uuid.uuid4()), user_id=1))\n"
    )
    write, unlocked_id = first._write, first.identity.identity_id

    def write_while_the_other_tries(identity) -> None:
        process = subprocess.Popen(
            [sys.executable, "-c", child, str(path)], stdout=subprocess.PIPE, env=os.environ.copy())
        started.append(process)
        assert process.stdout.readline().strip() == b"loaded"
        with pytest.raises(subprocess.TimeoutExpired):
            process.wait(0.5)
        write(identity)

    started: list[subprocess.Popen] = []
    first._write = write_while_the_other_tries
    try:
        first.store_device_ssh_private_key(b"first key")
        assert started[0].wait(30) == 0
    finally:
        for process in started:
            process.kill()
            process.wait()

    stored = _store(path).load()
    assert stored.identity_id != unlocked_id
    assert stored.device_ssh_private_key is None


@pytest.mark.parametrize("change", ["reset", "added again", "removed"])
def test_an_identity_replaced_or_removed_elsewhere_locks_this_process(tmp_path, caplog, change) -> None:
    path = tmp_path / "vault" / "vault_keys.json"
    first = _set_up(path)
    held = first.identity
    fingerprint, signer = held.fingerprint, first.signer()
    if change == "removed":
        _store(path).wipe()
    else:
        _replace(path, same_identity=change == "added again")

    with caplog.at_level(logging.WARNING):
        assert first.identity is None
        with pytest.raises(IdentityStoreError):
            first.signer()

    assert len(caplog.records) == 1
    assert held.identity_id not in caplog.text and fingerprint not in caplog.text
    # What a run still holds refuses with a sentence instead of signing with zeros.
    with pytest.raises(IdentityStoreError, match="locked on this computer"):
        signer.sign(b"request")
    with pytest.raises(IdentityStoreError, match="locked on this computer"):
        bytes(held.signing_seed)
    if change != "removed":
        assert first.load().device.device_id == _store(path).load().device.device_id
        assert first.signer().sign(b"request")


def test_locking_ends_a_run_that_still_holds_the_keys(tmp_path) -> None:
    first = _set_up(tmp_path / "vault" / "vault_keys.json")
    held, signer = first.identity, first.signer()

    first.lock()

    with pytest.raises(IdentityStoreError, match="locked on this computer"):
        signer.sign(b"request")
    with pytest.raises(IdentityStoreError, match="locked on this computer"):
        bytes(held.encryption_secret_key)


@pytest.mark.parametrize("trouble", ["not json", "too open"])
def test_a_file_that_cannot_be_read_keeps_the_unlocked_identity(tmp_path, caplog, trouble) -> None:
    path = tmp_path / "vault" / "vault_keys.json"
    first = _set_up(path)
    written = path.read_bytes()
    if trouble == "not json":
        path.write_bytes(b"{")
    else:
        path.chmod(0o644)
        os.utime(path, ns=(1, 1))

    with caplog.at_level(logging.WARNING):
        assert first.identity is not None
        assert first.signer().sign(b"request")

    assert len(caplog.records) == 1
    path.write_bytes(written)
    path.chmod(0o600)
    assert first.identity is not None


def test_an_unchanged_file_is_not_read_again(tmp_path, monkeypatch) -> None:
    first = _set_up(tmp_path / "vault" / "vault_keys.json")
    monkeypatch.setattr(identity_module, "_read_private_json", lambda _path: pytest.fail("read again"))

    assert first.identity is not None


def test_new_keys_not_yet_saved_do_not_lock_the_process_that_made_them(tmp_path) -> None:
    path = tmp_path / "vault" / "vault_keys.json"
    first = _set_up(path)
    replacement = first.generate_identity(identity_id=str(uuid.uuid4()), user_id=1)
    assert first.identity is not None
    first.save(replacement)
    assert first.identity is replacement

    unsaved = _store(tmp_path / "other" / "vault_keys.json")
    unsaved.create(identity_id=str(uuid.uuid4()), user_id=1)
    assert unsaved.identity is not None


def test_a_failed_set_up_never_removes_a_file_written_since(tmp_path) -> None:
    path = tmp_path / "vault" / "vault_keys.json"
    first = _set_up(path)
    other = _replace(path)
    assert first.identity is None  # noticed before the clean-up

    first.wipe()

    assert _store(path).load().identity_id == other.identity.identity_id
