"""The second-format keys of an identity."""
from __future__ import annotations

import base64
import random

import pytest
from test_formats import forge

from servonaut.services.vault import crypto, crypto_v2, hybrid_kem, identity_keys
from servonaut.services.vault.chain import OwnIdentity, VaultRefused
from servonaut.services.vault.identity_keys import (
    OwnRecord,
    PeerState,
    check_own_record,
    is_exposed,
    learned_exposed,
    own_keys,
    peer_keys,
    require_new_use,
)

ME = OwnIdentity("0b6b1f3e-2c4d-4e5f-8a9b-0c1d2e3f4a5b", 42, b"\x11" * 32, b"\x12" * 32)
OTHER = OwnIdentity("1c7c2f4f-3d5e-4f60-9bac-1d2e3f4a5b6c", 43, b"\x21" * 32, b"\x22" * 32)


def b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


@pytest.fixture(scope="module")
def mine() -> identity_keys.OwnKeys:
    return own_keys(ME, exposed=False)


@pytest.fixture(scope="module")
def theirs() -> identity_keys.OwnKeys:
    return own_keys(OTHER, exposed=False)


def wire(who: OwnIdentity, record: dict | None) -> dict:
    return {
        "identity_id": who.identity_id, "user_id": who.user_id,
        "fingerprint": who.fingerprint.hex(), "keys_v2": record,
    }


def refuses(code: str, call) -> VaultRefused:
    with pytest.raises(VaultRefused) as caught:
        call()
    assert caught.value.code == code
    return caught.value



def test_our_record_verifies_and_names_the_derived_keys(mine: identity_keys.OwnKeys) -> None:
    assert mine.identity == ME.with_keys
    assert mine.record["suite"] == "svn-v2"
    assert mine.record["keys_fingerprint"] == ME.with_keys.keys_fingerprint.hex()
    assert set(mine.record) == {
        "suite", "kem_public_key", "dsa_public_key", "keys_fingerprint", "signature", "dsa_signature"}
    assert check_own_record(ME, wire(ME, mine.record), published=None) is OwnRecord.PUBLISHED


@pytest.mark.parametrize("exposed", [True, None, 0])
def test_an_exposed_identity_never_publishes(exposed) -> None:
    refuses("identity_exposed", lambda: own_keys(ME, exposed=exposed))


def test_keys_that_differ_between_two_derivations_are_not_published(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real = identity_keys._derive
    answers = iter([real(ME), real(OTHER)])
    monkeypatch.setattr(identity_keys, "_derive", lambda identity: next(answers))
    refuses("key_mismatch", lambda: own_keys(ME, exposed=False))


@pytest.mark.parametrize("name, replacement", [
    ("dsa_verify", lambda *args: False),
    ("open_sealed", lambda *args: b"\0" * 32),
])
def test_a_library_that_fails_the_try_out_publishes_nothing(
    monkeypatch: pytest.MonkeyPatch, name: str, replacement
) -> None:
    monkeypatch.setattr(hybrid_kem, name, replacement)
    refuses("key_mismatch", lambda: own_keys(ME, exposed=False))


def test_an_unpublished_record_is_told_apart_from_a_vanished_one(mine: identity_keys.OwnKeys) -> None:
    assert check_own_record(ME, wire(ME, None), published=None) is OwnRecord.NOT_PUBLISHED
    refuses("own_keys_vanished", lambda: check_own_record(
        ME, wire(ME, None), published=mine.identity.keys_fingerprint))


@pytest.mark.parametrize("field", ["kem_public_key", "dsa_public_key", "keys_fingerprint"])
def test_other_keys_for_us_are_an_alarm(
    mine: identity_keys.OwnKeys, theirs: identity_keys.OwnKeys, field: str
) -> None:
    record = {**mine.record, field: theirs.record[field]}
    refuses("own_keys_differ", lambda: check_own_record(ME, wire(ME, record), published=None))


def test_a_complete_record_of_somebody_else_is_an_alarm(
    mine: identity_keys.OwnKeys, theirs: identity_keys.OwnKeys
) -> None:
    for shown in (wire(ME, theirs.record), None,
                  {**wire(ME, mine.record), "user_id": 43},
                  wire(ME, {**mine.record, "suite": "zz"}), wire(ME, {})):
        refuses("own_keys_differ", lambda: check_own_record(ME, shown, published=None))
    refuses("own_keys_differ", lambda: check_own_record(
        ME, wire(ME, mine.record), published=b"\0" * 32))
    for other in ({**wire(ME, mine.record), "identity_id": OTHER.identity_id}, wire(OTHER, None)):
        refuses("not_this_identity", lambda: check_own_record(ME, other, published=None))


@pytest.mark.parametrize("field, size", [("signature", 64), ("dsa_signature", 4627)])
def test_our_keys_with_a_bad_signature_are_damaged(
    mine: identity_keys.OwnKeys, field: str, size: int
) -> None:
    record = {**mine.record, field: b64(b"s" * size)}
    assert check_own_record(ME, wire(ME, record), published=None) is OwnRecord.DAMAGED


def peer(record: dict | None, *, pinned: bytes | None = None, listed=None, who=OTHER):
    listed = identity_keys.NOT_GIVEN if listed is None else listed
    return peer_keys(wire(who, record), who.public, pinned=pinned, listed=listed)


def test_a_teammate_is_seen_first_and_then_pinned(theirs: identity_keys.OwnKeys) -> None:
    fingerprint = theirs.identity.keys_fingerprint
    listed = {"suite": "svn-v2", "keys_fingerprint": fingerprint.hex()}
    first = peer(theirs.record, listed=listed)
    assert (first.state, first.identity) == (PeerState.FIRST_SIGHT, theirs.identity)
    assert peer(theirs.record, pinned=fingerprint).state is PeerState.PINNED


def test_a_teammate_without_keys(theirs: identity_keys.OwnKeys) -> None:
    result = peer(None)
    assert (result.state, result.identity) == (PeerState.NO_KEYS, OTHER.public)
    # Keys the caller's identity happened to hold are not carried over.
    assert not peer_keys(wire(OTHER, None), theirs.identity, pinned=None).identity.has_keys
    refuses("keys_invalid", lambda: peer(None, listed={"suite": "svn-v2", "keys_fingerprint": "0" * 64}))


def test_a_changed_or_vanished_record_is_an_alarm(theirs: identity_keys.OwnKeys) -> None:
    changed = refuses("keys_changed", lambda: peer(theirs.record, pinned=b"\0" * 32))
    assert changed.identity_id == OTHER.identity_id
    vanished = refuses("keys_vanished", lambda: peer(None, pinned=b"\0" * 32))
    assert vanished.identity_id == OTHER.identity_id


@pytest.mark.parametrize("field, size", [("signature", 64), ("dsa_signature", 4627)])
def test_both_signatures_of_a_teammate_must_verify(
    theirs: identity_keys.OwnKeys, field: str, size: int
) -> None:
    record = {**theirs.record, field: b64(b"s" * size)}
    for pinned in (None, theirs.identity.keys_fingerprint):
        refuses("keys_invalid", lambda: peer(record, pinned=pinned))


def test_a_record_signed_with_another_identity_key_is_refused(theirs: identity_keys.OwnKeys) -> None:
    pinned = forge(OTHER.public, sig_public_key=ME.sig_public_key)
    shown = {**wire(OTHER, theirs.record), "fingerprint": pinned.fingerprint.hex()}
    refuses("keys_invalid", lambda: peer_keys(shown, pinned, pinned=None))


@pytest.mark.parametrize("field, value", [
    ("identity_id", ME.identity_id), ("user_id", 42), ("user_id", "43"), ("fingerprint", "0" * 64),
])
def test_the_identity_object_must_be_about_the_pinned_identity(
    theirs: identity_keys.OwnKeys, field: str, value
) -> None:
    for record in (theirs.record, None):
        shown = {**wire(OTHER, record), field: value}
        refuses("keys_invalid", lambda: peer_keys(shown, OTHER.public, pinned=None))


@pytest.mark.parametrize("listed", [
    {"suite": "svn-v2", "keys_fingerprint": "0" * 64}, {"suite": "zz"}, {}, "svn-v2",
])
def test_the_roster_entry_must_agree(theirs: identity_keys.OwnKeys, listed) -> None:
    refuses("keys_invalid", lambda: peer(theirs.record, listed=listed))
    other_suite = {"suite": "svn-v3", "keys_fingerprint": theirs.record["keys_fingerprint"]}
    refuses("keys_invalid", lambda: peer(theirs.record, listed=other_suite))


def test_a_newer_suite_is_not_used(theirs: identity_keys.OwnKeys) -> None:
    refuses("keys_unknown_suite", lambda: peer({**theirs.record, "suite": "svn-v3"}))


def test_random_damage_is_always_refused(theirs: identity_keys.OwnKeys) -> None:
    rng = random.Random(195)
    good = wire(OTHER, theirs.record)
    wrong = [None, True, 0, "", "x", [], {}, b64(b"z" * 64), "0" * 64, "\udc80"]
    fingerprint = theirs.identity.keys_fingerprint
    for _ in range(400):
        record = dict(theirs.record)
        shown = dict(good)
        name = rng.choice(sorted(record))
        if rng.random() < 0.5:
            data = bytearray(record[name], "ascii")
            data[rng.randrange(len(data) - 4)] ^= rng.choice((1, 2, 4))
            record[name] = data.decode("ascii", "replace")
        elif rng.random() < 0.5:
            record[name] = rng.choice(wrong)
        else:
            del record[name]
        shown["keys_v2"] = record if rng.random() < 0.9 else rng.choice(wrong[1:])
        if shown["keys_v2"] == theirs.record:
            continue
        try:
            result = peer_keys(shown, OTHER.public, pinned=fingerprint)
        except (VaultRefused, crypto.VaultCryptoError):
            continue
        # A fingerprint written in other capitals names the same record.
        assert result.identity == theirs.identity


MINE, FORMER = ME.fingerprint.hex(), OTHER.fingerprint.hex()


@pytest.mark.parametrize("kept, said, marked", [
    (None, None, False), (None, False, False), (None, True, True), (MINE, False, True),
    (MINE, None, True), (None, 0, True), (None, "false", True), (FORMER, False, False),
    (FORMER, True, True),
])
def test_the_mark_belongs_to_one_identity_and_stays_with_it(kept, said, marked: bool) -> None:
    shown = {"fingerprint": MINE, **({} if said is None else {"bundle_sent_v1": said})}
    assert learned_exposed(kept, ME.fingerprint, shown) == (MINE if marked else None)
    assert is_exposed(learned_exposed(kept, ME.fingerprint, shown), ME.fingerprint) is marked


def keys_of(identity) -> dict:
    return {"sig_public_key": base64.b64encode(identity.public.sig_public_key).decode("ascii"),
            "enc_public_key": base64.b64encode(identity.public.enc_public_key).decode("ascii")}


@pytest.mark.parametrize("claims", [{"fingerprint": FORMER}, {"fingerprint": MINE}, {}])
def test_an_object_with_the_keys_of_another_identity_marks_nothing(claims: dict) -> None:
    shown = {**claims, **keys_of(OTHER), "bundle_sent_v1": True}
    assert learned_exposed(None, ME.fingerprint, shown) is None
    assert learned_exposed(MINE, ME.fingerprint, shown) == MINE


@pytest.mark.parametrize("about", [
    keys_of(ME), {}, {"fingerprint": FORMER}, {"fingerprint": MINE.upper()},
    {**keys_of(OTHER), "enc_public_key": "!"}, {"sig_public_key": keys_of(OTHER)["sig_public_key"]},
], ids=["my keys", "nothing", "a claim only", "capitals", "a broken key", "one key only"])
def test_an_object_not_tied_to_another_identity_marks_this_one(about: dict) -> None:
    assert learned_exposed(None, ME.fingerprint, {**about, "bundle_sent_v1": True}) == MINE


@pytest.mark.parametrize("kept", [MINE.upper(), "true", "", MINE[:-1], MINE + "0", MINE + "\n"])
def test_a_stored_mark_that_is_no_fingerprint_is_not_dropped_quietly(kept: str) -> None:
    refuses("local_state", lambda: is_exposed(kept, ME.fingerprint))
    refuses("local_state", lambda: learned_exposed(kept, ME.fingerprint))


@pytest.mark.parametrize("kept", [True, False, 1, b"x"])
def test_a_stored_mark_of_another_type_is_not_read_as_one(kept) -> None:
    refuses("local_state", lambda: learned_exposed(kept, ME.fingerprint))


def test_exposed_keys_take_nothing_new_but_the_first_format_goes_on() -> None:
    refuses("identity_exposed", lambda: require_new_use(True, 2))
    refuses("identity_exposed", lambda: require_new_use(None, 3))
    require_new_use(True, 1)
    require_new_use(False, 2)


def test_stored_fingerprints_are_bytes_not_hex(theirs: identity_keys.OwnKeys) -> None:
    text = theirs.identity.keys_fingerprint.hex()
    refuses("local_state", lambda: peer(theirs.record, pinned=text))
    refuses("local_state", lambda: check_own_record(ME, wire(ME, None), published=text))


def test_a_roster_without_keys_contradicts_a_record(theirs: identity_keys.OwnKeys) -> None:
    refuses("keys_invalid", lambda: peer_keys(wire(OTHER, theirs.record), OTHER.public, pinned=None, listed=None))
    assert peer_keys(wire(OTHER, None), OTHER.public, pinned=None, listed=None).state is PeerState.NO_KEYS


def test_the_identity_object_needs_a_real_user_number(theirs: identity_keys.OwnKeys) -> None:
    one = forge(OTHER.public, user_id=1)
    shown = {**wire(OTHER, None), "user_id": True}
    refuses("keys_invalid", lambda: peer_keys(shown, one, pinned=None))
