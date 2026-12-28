"""Files a killed vault writer left behind go away at a later write, and nothing else does."""
from __future__ import annotations

import os
import tempfile
import time
from pathlib import Path

import pytest

from servonaut.services.vault import state_lock as state_lock_module
from servonaut.services.vault.ca_pins import CaPins, CaPinStore
from servonaut.services.vault.identity_store import _write_private_bytes
from servonaut.services.vault.local_state import VaultLocalState
from servonaut.services.vault.state_lock import STALE_TEMPORARY_SECONDS, remove_stale_temporaries

OLD = STALE_TEMPORARY_SECONDS + 60


def _aged(path: Path, seconds: float) -> Path:
    path.write_text("left behind", encoding="utf-8")
    os.chmod(path, 0o600)
    moment = time.time() - seconds
    os.utime(path, (moment, moment))
    return path


def _leftover(directory: Path, prefix: str, seconds: float = OLD) -> Path:
    """A temporary file named exactly as the writers name theirs."""
    fd, name = tempfile.mkstemp(dir=directory, prefix=prefix, suffix=".tmp")
    os.close(fd)
    return _aged(Path(name), seconds)


@pytest.fixture
def vault_dir(tmp_path: Path) -> Path:
    directory = tmp_path / "vault"
    directory.mkdir(mode=0o700)
    return directory


def _write_state(directory: Path) -> str:
    VaultLocalState(directory / "state.json").pin_identity(7, "abc")
    return ".state.json."


def _write_identity(directory: Path) -> str:
    _write_private_bytes(directory / "vault_keys.json", b"{}")
    return ".vault_keys.json."


def _write_pins(directory: Path) -> str:
    CaPinStore(directory / "ca_pins.json").verify_or_pin("devs", CaPins("user", "host"))
    return ".ca_pins."


@pytest.mark.parametrize("write", [_write_state, _write_identity, _write_pins])
def test_a_write_removes_the_old_leftovers_of_its_own_file(vault_dir: Path, write) -> None:
    prefix = {_write_state: ".state.json.", _write_identity: ".vault_keys.json.", _write_pins: ".ca_pins."}[write]
    old = _leftover(vault_dir, prefix)
    young = _leftover(vault_dir, prefix, seconds=60)
    other = _leftover(vault_dir, ".someone-else.")

    assert write(vault_dir) == prefix

    assert not old.exists()
    assert young.exists() and other.exists()


def test_only_the_exact_name_of_a_regular_file_is_removed(vault_dir: Path, tmp_path: Path) -> None:
    kept = [
        _aged(vault_dir / name, OLD) for name in (
            ".state.json.tmp", ".state.json.abc.tmp", ".state.json.abcdefgh.tmp.bak",
            ".state.json.ABCDEFGH.tmp", "state.json.abcdefgh.tmp",
        )
    ]
    target = _aged(tmp_path / "elsewhere", OLD)
    link = vault_dir / ".state.json.linklink.tmp"
    link.symlink_to(target)
    folder = vault_dir / ".state.json.folderab.tmp"
    folder.mkdir()
    os.utime(folder, (time.time() - OLD, time.time() - OLD))

    remove_stale_temporaries(vault_dir, ".state.json.")

    assert all(path.exists() for path in kept)
    assert link.is_symlink() and target.exists() and folder.is_dir()


def test_a_removal_that_fails_never_fails_the_write(vault_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    old = _leftover(vault_dir, ".state.json.")

    def refuse(_path: str) -> None:
        raise PermissionError("no")

    # ``os`` is shared with the rest of the process: undo before anything else removes files.
    with monkeypatch.context() as patched:
        patched.setattr(state_lock_module.os, "unlink", refuse)
        _write_state(vault_dir)

    assert old.exists()
    assert VaultLocalState(vault_dir / "state.json").load()["identity_pins"] == {"7": "abc"}
    remove_stale_temporaries(vault_dir / "missing", ".state.json.")
