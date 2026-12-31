"""Removing a vault takes every record this computer keeps about it, and no other."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from servonaut.services.vault.chain import FIRST_SIGHT, VaultRefused
from servonaut.services.vault.local_state import VaultLocalState

GONE = "11111111-1111-4111-8111-111111111111"  # leak-guard:allow, an invented id
KEPT = "22222222-2222-4222-8222-222222222222"  # leak-guard:allow, an invented id

#: Tables of the state file that are keyed by vault id.
PER_VAULT = (
    "vault_heads", "vault_heads_v2", "items_seen", "removed_recovery_keys", "had_recovery_key", "recovery_owed",
    "registered_recovery_keys", "removed_recovery_key_digests", "removal_owed", "known_recovery_keys", "reported_grants", "ask_before_access",
)
#: What is about people, this computer or other things; a removal leaves it.
NOT_PER_VAULT = (
    "identity_pins", "keys_pins", "identity_ids", "identity_id_proofs", "pin_names", "own_keys", "exposed",
    "compromised", "compromised_signing_keys", "exposed_signing_keys", "device_confirmation_owed",
    "item_revisions", "ca_audit_heads",
)


def removed(path: Path, before: dict[str, Any]) -> tuple[VaultLocalState, dict[str, Any]]:
    """The state with *before* in it, after the vault ``GONE`` was removed."""
    path.parent.mkdir(mode=0o700, exist_ok=True)
    path.write_text(json.dumps({"v": 1, **before}), encoding="utf-8")
    path.chmod(0o600)
    state = VaultLocalState(path)
    state.forget_vault(GONE)
    return state, state.load()


@pytest.mark.parametrize("table", PER_VAULT)
def test_a_record_of_the_removed_vault_goes(tmp_path: Path, table: str) -> None:
    _, after = removed(tmp_path / "vault" / "state.json", {table: {GONE: {"a": 1}, KEPT: {"a": 2}}})

    assert after.get(table) == {KEPT: {"a": 2}}
    assert after["discarded_vaults"] == [GONE]


@pytest.mark.parametrize("table", NOT_PER_VAULT)
def test_what_is_not_about_one_vault_stays(tmp_path: Path, table: str) -> None:
    value = {"name": "kept"}
    _, after = removed(tmp_path / "vault" / "state.json", {table: value})

    assert after[table] == value


def test_the_note_of_the_removal_goes_and_other_accounts_keep_theirs(tmp_path: Path) -> None:
    notes = {"7": {"vault_id": GONE}, "8": {"vault_id": KEPT}}
    _, after = removed(tmp_path / "vault" / "state.json", {"start_over_pending": notes})

    assert after["start_over_pending"] == {"8": {"vault_id": KEPT}}


def test_a_removed_vault_is_not_read_as_a_new_one(tmp_path: Path) -> None:
    state, _ = removed(tmp_path / "vault" / "state.json", {})

    with pytest.raises(VaultRefused) as caught:
        state.known_head(GONE)
    assert caught.value.code == "vault_removed"
    assert state.was_discarded(GONE) and state.known_head(KEPT) is FIRST_SIGHT
