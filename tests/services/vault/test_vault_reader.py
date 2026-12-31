"""The verified read of a chain: stored heads, pinned creators and what a signature shows."""
from __future__ import annotations

import base64
from pathlib import Path
from typing import Any

import pytest

from servonaut.services.vault import chain, crypto
from servonaut.services.vault.chain import VaultRefused
from servonaut.services.vault.format_upgrade import StepRefused
from servonaut.services.vault.local_state import VaultLocalState
from servonaut.services.vault.recovery_key_v2 import require_may_write
from servonaut.services.vault.rewrap_rule import Signers
from servonaut.services.vault.roster_pins import RosterPins
from servonaut.services.vault.vault_reader import VaultReader

from test_formats import ALICE, BOB, ONE, SCOPE, V1, V2, VAULT_ID, b64, raw
from test_team_vault_client import _identity


def wire(who: chain.OwnIdentity) -> dict:
    return _identity(who.signing_seed, who.encryption_secret_key, who.identity_id, who.user_id, grantable=True)


def records() -> list[dict[str, Any]]:
    """The two first-format records of the frozen vectors, then the upgrade to the second."""
    old, new = V1["vault_versions"], V2["vault"]["upgraded_record"]
    listed = [{
        "version": number, "public_key": b64(raw(entry["tvk_public_key_hex"])),
        "prev_hash": b64(raw(entry["prev_hash_hex"])), "signature": b64(raw(entry["signature_hex"])),
        "record_hash": b64(raw(entry["record_hash_hex"])), "creator_identity_id": old["creator_identity_id"],
    } for number, entry in ((1, old["v1"]), (2, old["v2"]))]
    listed.append({
        "version": 3, "format": 2, "key_commitment": b64(raw(new["key_commitment_hex"])),
        "prev_hash": b64(raw(new["prev_hash_hex"])), "signature": b64(raw(new["signature_hex"])),
        "record_hash": b64(raw(new["record_hash_hex"])), "creator_identity_id": new["creator_identity_id"],
    })
    return listed


def vault(versions: int = 3) -> dict[str, Any]:
    return {"vault_id": VAULT_ID, "scope": SCOPE, "current_version": versions,
            "format": 2 if versions == 3 else 1, "versions": records()[:versions]}


PEOPLE = {BOB.identity_id: wire(BOB)}


class Reading:
    def __init__(self, path: Path, *, pinned: bool = True) -> None:
        self.state = VaultLocalState(path / "vault" / "state.json")
        self.pins = RosterPins(
            lambda: self.state.load().get("identity_pins", {}),
            update=lambda change: self.state.update_identities(lambda data: change(data.setdefault("identity_pins", {}))),
        )
        if pinned:
            self.pins.observe(wire(BOB))
        self.reader = VaultReader(self.state, self.pins)

    def read(self, value: dict, **changes: Any) -> chain.VerifiedChain:
        given: dict[str, Any] = {
            "vault_id": VAULT_ID, "identities": PEOPLE, "trusted_ids": {BOB.identity_id}, "me": None,
            "sent_header": True}
        given.update(changes)
        return self.reader.read(value, **given)


def refused(code: str, call, *args: Any, **kwargs: Any) -> VaultRefused:
    with pytest.raises(VaultRefused) as caught:
        call(*args, **kwargs)
    assert caught.value.code == code
    return caught.value


def test_a_read_stores_the_head_and_never_steps_back(tmp_path: Path) -> None:
    reading = Reading(tmp_path)
    first = reading.read(vault(2))
    assert first.format == 1 and reading.state.known_head(VAULT_ID) == first.known_head
    upgraded = reading.read(vault(3))
    assert upgraded.format == 2 and reading.state.known_head(VAULT_ID) == upgraded.known_head
    refused("rolled_back", reading.read, vault(2))
    assert reading.state.known_head(VAULT_ID) == upgraded.known_head


def test_a_creator_must_be_trusted_and_pinned(tmp_path: Path) -> None:
    unpinned = Reading(tmp_path / "a", pinned=False)
    refused("creator_not_pinned", unpinned.read, vault())
    pinned = Reading(tmp_path / "b")
    refused("creator_not_pinned", pinned.read, vault(), trusted_ids=set())
    # Another key under the same id is not the pinned person.
    other = {BOB.identity_id: _identity(ALICE.signing_seed, ALICE.encryption_secret_key, BOB.identity_id,
                                        BOB.user_id, grantable=True)}
    refused("creator_not_pinned", pinned.read, vault(), identities=other)
    assert pinned.state.known_head(VAULT_ID) is chain.FIRST_SIGHT


def test_our_own_key_counts_without_a_pin_or_a_listing(tmp_path: Path) -> None:
    reading = Reading(tmp_path, pinned=False)
    assert reading.read(vault(), identities={}, trusted_ids=set(), me=BOB).head.version == 3


def test_a_head_stored_meanwhile_is_checked_once_more(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    reading = Reading(tmp_path)
    real, moved = reading.state.record_known_head, []

    def raced(vault_id, head, *, known, also=None):
        if not moved:
            moved.append(True)
            real(vault_id, reading.read_quietly, known=known)
        real(vault_id, head, known=known, also=also)

    reading.read_quietly = Reading(tmp_path / "other").read(vault(2)).known_head
    monkeypatch.setattr(reading.state, "record_known_head", raced)
    assert reading.read(vault()).head.version == 3


def test_every_version_signature_of_a_pinned_key_shows_its_id(tmp_path: Path) -> None:
    reading = Reading(tmp_path)

    def signed(value: dict, identities: dict = PEOPLE, vault_id: str = VAULT_ID) -> frozenset[str]:
        return reading.reader.signed_ids(value, vault_id=vault_id, identities=identities)

    for number in (1, 3):  # one of each format, by itself
        assert signed({**vault(), "versions": [records()[number - 1]]}) == {BOB.identity_id}
    assert signed(vault()) == {BOB.identity_id}
    assert signed(vault(), {}) == frozenset()
    assert signed(vault(), vault_id="another") == frozenset()
    assert signed({**vault(), "scope": "team:other"}) == frozenset()
    other = {BOB.identity_id: _identity(ALICE.signing_seed, ALICE.encryption_secret_key, BOB.identity_id,
                                        BOB.user_id, grantable=True)}
    assert signed(vault(), other) == frozenset()
    damaged = [{**record, "signature": b64(b"s" * 64)} for record in records()]
    assert signed({**vault(), "versions": [None, {}, *damaged]}) == frozenset()


def test_a_waiting_creator_is_shown_and_nothing_is_stored(tmp_path: Path) -> None:
    reading = Reading(tmp_path, pinned=False)
    shown = reading.reader.unpinned(
        vault(), vault_id=VAULT_ID, identities=PEOPLE, offered_ids={BOB.identity_id}, me=None, sent_header=True)
    assert (shown.version, shown.format, shown.creator_identity_ids) == (3, 2, (BOB.identity_id,))
    assert reading.state.known_head(VAULT_ID) is chain.FIRST_SIGHT and not reading.pins.snapshot()
    refused("creator_not_pinned", reading.reader.unpinned, vault(), vault_id=VAULT_ID, identities=PEOPLE,
            offered_ids=set(), me=None, sent_header=True)


def test_a_discarded_vault_is_not_read_as_new(tmp_path: Path) -> None:
    reading = Reading(tmp_path)
    reading.state.discard_vault(VAULT_ID)
    refused("vault_removed", reading.read, vault())


def test_the_older_part_is_checked_against_the_last_first_format_head(tmp_path: Path) -> None:
    reading = Reading(tmp_path)
    reading.read(vault(2))
    newest = reading.read(vault(3)).known_head
    older = {**vault(2), "format": 2}

    assert reading.read(older, sent_header=False).update_needed
    assert reading.state.known_head(VAULT_ID) == newest
    refused("rolled_back", reading.read, {**vault(1), "format": 2}, sent_header=False)
    refused("rolled_back", reading.read, vault(2))  # with the header there is no older part


def test_an_older_part_never_seen_before_is_read_and_not_stored(tmp_path: Path) -> None:
    reading = Reading(tmp_path)
    newest = reading.read(vault(3)).known_head  # no first-format head was ever stored

    assert reading.read({**vault(2), "format": 2}, sent_header=False).update_needed
    assert reading.state.known_head(VAULT_ID) == newest


SILENT = [{"format": 1}, {}]


def silent(label: dict) -> dict[str, Any]:
    """The older part without any word about a newer format."""
    answer = vault(2)
    del answer["format"]
    return {**answer, **label}


@pytest.mark.parametrize("label", SILENT, ids=["says-one", "says-nothing"])
@pytest.mark.parametrize("seen_first", [True, False], ids=["first-head", "no-first-head"])
def test_an_older_part_that_could_be_written_under_is_a_step_back(
    tmp_path: Path, label: dict, seen_first: bool
) -> None:
    reading = Reading(tmp_path)
    if seen_first:
        reading.read(vault(2))
    newest = reading.read(vault(3)).known_head

    refused("rolled_back", reading.read, silent(label), sent_header=False)
    refused("rolled_back", reading.reader.unpinned, silent(label), vault_id=VAULT_ID, identities=PEOPLE,
            offered_ids={BOB.identity_id}, me=None, sent_header=False)
    assert reading.state.known_head(VAULT_ID) == newest


def test_an_older_part_that_reaches_the_newer_head_is_another_history(tmp_path: Path) -> None:
    reading = Reading(tmp_path)
    reading.read(vault(2))
    reading.read(vault(3))
    second = records()[1]
    previous = base64.b64decode(second["record_hash"])
    key = crypto.x25519_public(b"k" * 32)
    message = crypto.version_message(VAULT_ID, SCOPE, 3, key, previous, BOB.identity_id)
    signature = crypto.sign(BOB.signing_seed, message)
    third = {
        "version": 3, "public_key": b64(key), "prev_hash": b64(previous), "signature": b64(signature),
        "record_hash": b64(crypto.record_hash(message, signature)), "creator_identity_id": BOB.identity_id}
    forked = {**vault(2), "current_version": 3, "format": 2, "versions": [*records()[:2], third]}

    refused("rolled_back", reading.read, forked, sent_header=False)
    refused("rolled_back", reading.reader.unpinned, forked, vault_id=VAULT_ID, identities=PEOPLE,
            offered_ids={BOB.identity_id}, me=None, sent_header=False)


def test_nothing_is_made_under_the_older_part(tmp_path: Path) -> None:
    reading = Reading(tmp_path)
    reading.read(vault(3))
    older = {**vault(2), "format": 2}
    chain_read = reading.read(older, sent_header=False)
    shown = reading.reader.unpinned(
        older, vault_id=VAULT_ID, identities=PEOPLE, offered_ids={BOB.identity_id}, me=None, sent_header=False)
    assert shown.update_needed

    signers = Signers(me=BOB.public, compromised_fingerprints=frozenset(), compromised_signing_keys=frozenset())
    with pytest.raises(StepRefused) as caught:
        require_may_write(chain_read, signers, note=None, removal=None, exposed=False, writes_with_key=True)
    assert caught.value.code == "update_needed"
    refused("update_needed", ONE.seal_grant, b"k" * 32, chain_read.head, ALICE.public, BOB)
    refused("update_needed", ONE.seal_recovery_grant, b"k" * 32, chain_read.head, None, BOB)
