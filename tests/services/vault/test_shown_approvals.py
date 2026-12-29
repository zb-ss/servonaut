"""What a yes keeps, below the paths that ask."""

from __future__ import annotations

import hashlib

import pytest

from e2e.harness.fake_cloud.routes_vault_format2 import signed_keys_record
from tests.format2_position import only_on
from tests.services.vault.test_reported_holder import FORMER, SAM, SAM_SEED, _Computer, _identity, _vault
from servonaut.services.vault import crypto, safety_numbers
from servonaut.services.vault.chain import VaultRefused
from servonaut.services.vault.local_state import VaultLocalState
from servonaut.services.vault.roster_pins import IdentityPinChangedError, RosterPins
from servonaut.services.vault.team_vault_client import VaultChangedMeanwhileError

pytestmark = only_on("the numbers that cover the published keys")

FINGERPRINT = bytes.fromhex(SAM["fingerprint"])


def keys_record(seed: bytes) -> dict:
    return signed_keys_record(
        SAM["identity_id"], SAM["user_id"], SAM_SEED, hashlib.sha256(seed).digest(), FINGERPRINT)


def listing(seed: bytes) -> dict:
    vault = _vault()
    record = {**SAM, "keys_v2": keys_record(seed)}
    vault["identities"][SAM["identity_id"]] = record
    vault["roster"][1]["identity"] = record
    return vault


def state_and_pins(path):
    state = VaultLocalState(path / "state.json")
    return state, RosterPins(
        lambda: state.load().get("identity_pins", {}),
        update=lambda change: state.update_identities(
            lambda data: change(data.setdefault("identity_pins", {}))))


def pin(pins: dict) -> None:
    pins[f"{SAM['user_id']}:{SAM['fingerprint']}"] = SAM["fingerprint"]


@pytest.mark.parametrize("second", [b"b" * 32, None])
def test_neither_pin_is_written_when_other_keys_are_pinned(tmp_path, second):
    state, _pins = state_and_pins(tmp_path)
    state.pin_approved(pin, SAM["user_id"], FINGERPRINT, b"a" * 32)

    with pytest.raises(VaultRefused, match="keys_changed|keys"):
        state.pin_approved(
            lambda pins: pins.update({str(SAM["user_id"]): SAM["fingerprint"]}),
            SAM["user_id"], FINGERPRINT, second)

    assert str(SAM["user_id"]) not in state.load()["identity_pins"]
    assert state.pinned_keys(SAM["user_id"], FINGERPRINT) == b"a" * 32


def test_the_identity_and_its_keys_are_stored_in_one_write(tmp_path, monkeypatch):
    state, _pins = state_and_pins(tmp_path)
    writes: list[int] = []
    update = state.update_identities
    monkeypatch.setattr(state, "update_identities", lambda change: writes.append(1) or update(change))

    state.pin_approved(pin, SAM["user_id"], FINGERPRINT, b"a" * 32)

    assert len(writes) == 1
    assert state.pinned_keys(SAM["user_id"], FINGERPRINT) == b"a" * 32


def test_other_keys_than_the_shown_ones_are_not_approved(tmp_path):
    computer, vault = _Computer(tmp_path), listing(b"one")
    pending = computer.client._reported_numbers(vault, SAM["identity_id"])
    assert pending is not None and pending.keys_fingerprint is not None
    with pytest.raises(Exception) as asked:
        computer.client.open_my_grant(vault)
    (shown,) = asked.value.identities
    assert shown.safety_number == pending.number != crypto.safety_number(FINGERPRINT)

    with pytest.raises(VaultChangedMeanwhileError):
        computer.client.approve_identity(listing(b"two"), shown)
    assert computer.note() is None

    computer.client.approve_identity(vault, shown)
    assert computer.note()["fingerprint"] == SAM["fingerprint"]


def test_an_approval_from_the_list_needs_the_keys_that_were_shown(tmp_path):
    earlier = _identity(b"g" * 32, b"h" * 32, "88888888-8888-4888-8888-888888888888", 2)  # leak-guard:allow
    computer = _Computer(tmp_path, pinned=(FORMER, earlier))
    vault = listing(b"one")
    vault["roster"][1].update(status="awaiting_grant", grant=None)
    vault["identities"][SAM["identity_id"]]["grantable"] = True
    pending = computer.client._candidates(vault)[SAM["identity_id"]][0]
    other = listing(b"two")
    other["roster"][1].update(status="awaiting_grant", grant=None)
    other["identities"][SAM["identity_id"]]["grantable"] = True
    before = computer.pins

    with pytest.raises(IdentityPinChangedError):
        computer.client.approve_identity(other, pending)

    assert computer.pins == before


def test_the_other_holder_is_named_with_the_keys_pinned_for_them(tmp_path, monkeypatch):
    computer = _Computer(tmp_path)
    state = computer.client._state
    state.pin_approved(pin, SAM["user_id"], FINGERPRINT, b"a" * 32)
    monkeypatch.setattr(state, "identity_id_holder", lambda _id: (SAM["user_id"], FINGERPRINT))
    monkeypatch.setattr(computer.client.roster, "other_holder", lambda _identity: SAM["user_id"])

    said = computer.client.roster.holder_number({"identity_id": SAM["identity_id"]})

    assert said == safety_numbers.crypto_v2.safety_number(FINGERPRINT, b"a" * 32)
