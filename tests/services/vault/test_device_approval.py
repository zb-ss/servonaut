"""Adding a computer in the second vault format."""
from __future__ import annotations

import base64
import json
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from servonaut.services.vault import crypto, crypto_v2, device_approval, hybrid_kem
from servonaut.services.vault.chain import OwnIdentity, VaultRefused
from servonaut.services.vault.device_approval import (
    Action,
    DeviceRefused,
    HandOver,
    Joining,
    Stage,
    pin_registration,
    require_format2,
    Withdrawal,
    withdrawal_outcome,
)
from servonaut.services.vault.pins_blob import LocalAnchors

FIXTURES = Path(__file__).parents[2] / "fixtures" / "vault"
V1 = json.loads((FIXTURES / "vault-test-vectors-v1.json").read_text(encoding="utf-8"))
V2 = json.loads((FIXTURES / "vault-test-vectors-v2.json").read_text(encoding="utf-8"))
ALICE, OLD, NEW = V1["identity_alice"], V1["device_approval"], V2["device"]
USER = ALICE["user_id"]
OWN = OwnIdentity(ALICE["identity_id"], USER, bytes.fromhex(ALICE["sig_seed_hex"]),
                  bytes.fromhex(ALICE["enc_secret_key_hex"]))
BOB = OwnIdentity(V1["identity_bob"]["identity_id"], USER, bytes.fromhex(V1["identity_bob"]["sig_seed_hex"]),
                  bytes.fromhex(V1["identity_bob"]["enc_secret_key_hex"]))
APPROVER_DEVICE = NEW["approver_device_id"]
ANCHORS = LocalAnchors(identity_pins={"7": "ab" * 32})
NOW, LIMIT = 1000.0, 1600.0


def b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def hex64(value: str) -> str:
    return b64(bytes.fromhex(value))


def identity_wire(identity: OwnIdentity = OWN, **changes: Any) -> dict:
    message = crypto.self_signature_message(
        identity.identity_id, identity.user_id, identity.sig_public_key, identity.enc_public_key)
    return {
        "identity_id": identity.identity_id, "user_id": identity.user_id,
        "sig_public_key": b64(identity.sig_public_key), "enc_public_key": b64(identity.enc_public_key),
        "fingerprint": identity.fingerprint.hex(), "self_signature": identity.sign(message), **changes,
    }


def as_step0(body: dict, **changes: Any) -> dict:
    device = {name: body[name] for name in (
        "device_id", "name", "device_sig_public_key", "device_enc_public_key", "device_kem_public_key")}
    return {
        "state": "pending", "device": device, "commitment": body["commitment"],
        "registration_signature": body["registration_signature"], "device_nonce": None, **changes,
    }


class World:
    """An approval as an honest service carries it."""

    def __init__(self) -> None:
        self.new = Joining(USER)
        self.body = self.new.registration(name="laptop", platform="linux", client="cli")
        self.pinned = pin_registration(
            as_step0(self.body), device_id=self.body["device_id"], own=OWN, exposed=False)
        self.challenge = self.pinned.challenge()
        self.challenged = {
            "state": "challenged", "approver_nonce": self.challenge.body["approver_nonce"],
            "approver_device_id": APPROVER_DEVICE,
        }

    def revealed(self, **changes: Any) -> dict:
        body, _ = self.new.reveal(self.challenged, identity_wire())
        return as_step0(self.body, state="revealed", device_nonce=body["device_nonce"], **changes)

    def approved(self, *, anchors: LocalAnchors = ANCHORS) -> dict:
        comparison = self.challenge.compare(self.revealed())
        _, code = self.new.reveal(self.challenged, identity_wire())
        approval = comparison.approve(
            code, anchors=anchors, approver_device_id=APPROVER_DEVICE, exposed=False)
        return {"state": "approved", "approver_device_id": APPROVER_DEVICE, **approval.body}

    def receive(self, approval: dict, now: float = NOW):
        return self.new.receive(approval, now=now, limit=LIMIT)


def refuses(call, code: str, action: Action = Action.NONE) -> None:
    with pytest.raises(DeviceRefused) as caught:
        call()
    assert (caught.value.code, caught.value.action) == (code, action)


def test_the_identity_is_handed_over() -> None:
    world = World()
    body = world.body
    assert body["format"] == 2 and len(base64.b64decode(body["device_kem_public_key"])) == 1665
    approval = world.approved()
    assert set(approval) == {
        "state", "approver_device_id", "sealed_bundle", "endorsement_signature", "pins_blob"}
    assert len(base64.b64decode(approval["sealed_bundle"])) == 1751
    received = world.receive(approval)
    assert received.identity == OWN
    assert received.bundle == bytes.fromhex(ALICE["bundle_hex"])
    assert received.device == world.new.keys and not received.exposed
    assert [pin.user_id for pin in received.pins.identities] == [7]
    assert OWN.signing_seed.hex() not in repr(received) and "signing_seed" not in repr(received.device)


def published(monkeypatch: pytest.MonkeyPatch) -> Joining:
    """The new computer of the published vectors."""
    randoms = iter(bytes.fromhex(value) for value in (
        OLD["device_sig_seed_hex"], OLD["device_enc_secret_key_hex"], NEW["device_kem_seed_hex"],
        OLD["device_nonce_hex"]))
    monkeypatch.setattr(device_approval, "os", SimpleNamespace(urandom=lambda size: next(randoms)))
    monkeypatch.setattr(device_approval, "uuid", SimpleNamespace(uuid4=lambda: NEW["device_id"]))
    return Joining(USER)


def test_the_published_vectors(monkeypatch: pytest.MonkeyPatch) -> None:
    new = published(monkeypatch)
    body = new.registration(name="n", platform="linux", client="cli")
    assert body["commitment"] == hex64(NEW["commitment_hex"])
    assert body["registration_signature"] == hex64(NEW["registration_signature_hex"])
    challenged = {"state": "challenged", "approver_nonce": hex64(OLD["approver_nonce_hex"])}
    reveal, code = new.reveal(challenged, identity_wire())
    assert reveal == {"device_nonce": hex64(OLD["device_nonce_hex"])}
    # The worked example: both sides show 249175.
    assert code == NEW["sas"] == "249 175"
    received = new.receive({
        "state": "approved", "approver_device_id": APPROVER_DEVICE,
        "sealed_bundle": hex64(NEW["sealed_bundle_hex"]),
        "endorsement_signature": hex64(NEW["endorsement_signature_hex"]),
        "pins_blob": hex64(NEW["pins_blob_hex"]),
    }, now=NOW, limit=LIMIT)
    assert received.identity == OWN and len(received.pins.identities) == 2
    assert new.activation(OWN) == {
        "endorsement_signature": hex64(NEW["endorsement_signature_hex"]), "method": "recovery_key"}

    pinned_randoms = iter([bytes.fromhex(OLD["approver_nonce_hex"])])
    monkeypatch.setattr(
        device_approval, "os", SimpleNamespace(urandom=lambda size: next(pinned_randoms)))
    pinned = pin_registration(as_step0(body), device_id=NEW["device_id"], own=OWN, exposed=False)
    comparison = pinned.challenge().compare(
        as_step0(body, state="revealed", device_nonce=reveal["device_nonce"]))
    assert comparison.code == code


# --- Which format and who may take part --------------------------------------


@pytest.mark.parametrize("value", [1, None, "2", True, 3, 2.0])
def test_only_format_2_is_taken_part_in(value: Any) -> None:
    refuses(lambda: require_format2(value), "format1_approval")


def test_an_exposed_identity_is_never_sent() -> None:
    refuses(lambda: require_format2(2, exposed_sender=True), "identity_exposed")
    require_format2(2)
    world = World()
    refuses(lambda: pin_registration(
        as_step0(world.body), device_id=world.body["device_id"], own=OWN, exposed=True), "identity_exposed")
    for marked in ({"exposed": True, "anchors": ANCHORS}, {"exposed": None, "anchors": ANCHORS},
                   {"exposed": False, "anchors": replace(ANCHORS, exposed=OWN.fingerprint.hex())}):
        world = World()
        comparison = world.challenge.compare(world.revealed())
        refuses(lambda: comparison.approve(
            comparison.code, approver_device_id=APPROVER_DEVICE, **marked), "identity_exposed")


def test_a_request_shown_without_the_new_key_is_not_approved() -> None:
    world = World()
    step0 = as_step0(world.body)
    del step0["device"]["device_kem_public_key"]
    refuses(lambda: pin_registration(
        step0, device_id=world.body["device_id"], own=OWN, exposed=False), "format1_approval")


@pytest.mark.parametrize("changes", [
    {"pins_blob": None}, {"sealed_bundle": b64(b"x" * 117)},
    {"sealed_bundle": b64(b"x" * 117), "pins_blob": None},
])
def test_a_format_1_bundle_is_never_accepted(changes: dict) -> None:
    world = World()
    approval = {**world.approved(), **changes}
    refuses(lambda: world.receive(approval), "format1_approval", Action.REVOKE_RETIRED)
    assert world.new.over


def test_the_recovery_key_is_the_way_without_the_library(monkeypatch: pytest.MonkeyPatch) -> None:
    world = World()
    monkeypatch.setattr(hybrid_kem, "is_usable", lambda: False)
    refuses(lambda: Joining(USER), "approval_unavailable")
    refuses(lambda: pin_registration(
        as_step0(world.body), device_id=world.body["device_id"], own=OWN, exposed=False),
        "approval_unavailable")


def test_the_identity_keeps_its_mark() -> None:
    world = World()
    world.new.reveal(world.challenged, identity_wire(bundle_sent_v1=True))
    comparison = world.challenge.compare(world.revealed())
    approval = comparison.approve(
        comparison.code, anchors=ANCHORS, approver_device_id=APPROVER_DEVICE, exposed=False)
    received = world.receive(
        {"state": "approved", "approver_device_id": APPROVER_DEVICE, **approval.body})
    assert received.exposed


# --- The new computer reveals once -------------------------------------------


def test_the_code_is_the_same_until_the_answer_arrived() -> None:
    world = World()
    first = world.new.reveal(world.challenged, identity_wire())
    assert world.new.reveal(world.challenged, identity_wire(BOB)) == first
    body, code = world.new.reveal({**world.challenged, "state": "revealed"}, identity_wire())
    assert body is None and code == first[1]
    assert world.new.reveal({"state": "approved"}, identity_wire()) == (None, first[1])


@pytest.mark.parametrize("state", ["pending", "rejected", "expired", "banana", None])
def test_any_other_state_after_revealing_ends_the_request(state: Any) -> None:
    world = World()
    world.new.reveal(world.challenged, identity_wire())
    refuses(lambda: world.new.reveal({**world.challenged, "state": state}, identity_wire()),
            "registration_over", Action.REGISTER_AGAIN)
    refuses(lambda: world.new.reveal(world.challenged, identity_wire()),
            "registration_over", Action.REGISTER_AGAIN)
    refuses(lambda: world.receive({"state": "approved"}), "registration_over", Action.REGISTER_AGAIN)
    assert world.new._kem_seed == b""


def test_a_second_approver_nonce_is_never_answered() -> None:
    for state in ("challenged", "revealed"):
        world = World()
        world.new.reveal(world.challenged, identity_wire())
        other = {"state": state, "approver_nonce": b64(b"n" * 32)}
        refuses(lambda: world.new.reveal(other, identity_wire()),
                "registration_over", Action.REGISTER_AGAIN)


def test_waiting_for_a_challenge_ends_nothing() -> None:
    world = World()
    refuses(lambda: world.new.reveal({"state": "pending"}, identity_wire()), "out_of_order")
    refuses(lambda: world.receive({"state": "approved"}), "out_of_order")
    assert not world.new.over
    world.new.reveal(world.challenged, identity_wire())


@pytest.mark.parametrize("state", ["revealed", "approved"])
def test_a_reveal_this_computer_did_not_send_ends_it(state: str) -> None:
    world = World()
    refuses(lambda: world.new.reveal({**world.challenged, "state": state}, identity_wire()),
            "registration_over", Action.REGISTER_AGAIN)


@pytest.mark.parametrize("identity", [
    None, {}, identity_wire(user_id=USER + 1), identity_wire(identity_id=BOB.identity_id),
    identity_wire(fingerprint=BOB.fingerprint.hex()), identity_wire(sig_public_key=b64(b"k" * 32)),
    identity_wire(self_signature=b64(b"s" * 64)), identity_wire(fingerprint="zz"),
], ids=["none", "empty", "user", "id", "fingerprint", "key", "signature", "not-hex"])
def test_no_code_for_an_identity_that_does_not_verify(identity: Any) -> None:
    world = World()
    refuses(lambda: world.new.reveal(world.challenged, identity),
            "identity_invalid", Action.REGISTER_AGAIN)
    assert world.new.over


def test_a_damaged_challenge_ends_the_request() -> None:
    world = World()
    refuses(lambda: world.new.reveal({"state": "challenged", "approver_nonce": "AA=="}, identity_wire()),
            "registration_over", Action.REGISTER_AGAIN)


# --- A service in the middle -------------------------------------------------


def other_request() -> dict:
    return Joining(USER).registration(name="other", platform="linux", client="cli")


@pytest.mark.parametrize("field", [
    "device_id", "device_sig_public_key", "device_enc_public_key", "device_kem_public_key",
    "commitment", "registration_signature",
])
def test_no_field_of_a_request_can_be_swapped_before_pinning(field: str) -> None:
    world = World()
    other = other_request()
    step0 = as_step0(world.body)
    (step0["device"] if field in step0["device"] else step0)[field] = other[field]
    chosen = step0["device"]["device_id"]
    refuses(lambda: pin_registration(step0, device_id=chosen, own=OWN, exposed=False),
            "registration_invalid")


@pytest.mark.parametrize("field", [
    "device_id", "device_sig_public_key", "device_enc_public_key", "device_kem_public_key",
    "commitment", "registration_signature", "device_nonce",
])
def test_no_field_of_a_request_can_be_swapped_after_pinning(field: str) -> None:
    world = World()
    step4 = world.revealed()
    value = b64(b"n" * 32) if field == "device_nonce" else other_request()[field]
    (step4["device"] if field in step4["device"] else step4)[field] = value
    refuses(lambda: world.challenge.compare(step4), "registration_changed", Action.REJECT_MISMATCH)


def test_a_complete_other_request_is_refused_after_pinning() -> None:
    world = World()
    other = other_request()
    step4 = as_step0(other, state="revealed", device_nonce=b64(b"n" * 32))
    refuses(lambda: world.challenge.compare(step4), "registration_changed", Action.REJECT_MISMATCH)


def test_two_requests_cannot_be_exchanged() -> None:
    world = World()
    other = other_request()
    refuses(lambda: pin_registration(
        as_step0(other), device_id=world.body["device_id"], own=OWN, exposed=False), "registration_invalid")


def test_a_request_for_another_account_is_refused() -> None:
    new = Joining(USER + 1)
    body = new.registration(name="n", platform="linux", client="cli")
    refuses(lambda: pin_registration(
        as_step0(body), device_id=body["device_id"], own=OWN, exposed=False), "registration_invalid")


@pytest.mark.parametrize("changes", [
    {"state": "challenged"}, {"state": "revealed"}, {"device_nonce": b64(b"n" * 32)},
])
def test_a_request_that_was_challenged_before_is_not_pinned(changes: dict) -> None:
    world = World()
    refuses(lambda: pin_registration(
        as_step0(world.body, **changes), device_id=world.body["device_id"], own=OWN, exposed=False),
        "registration_over")


def test_a_replayed_request_shows_another_code() -> None:
    old = World()
    old_reveal = old.revealed()
    now = World()
    _, shown = now.new.reveal(now.challenged, identity_wire())
    # The service shows the old request to the approver instead of the new one.
    pinned = pin_registration(
        as_step0(old.body), device_id=old.body["device_id"], own=OWN, exposed=False)
    challenge = pinned.challenge()
    assert challenge.compare(old_reveal).code != shown


def codes_of(identity: dict, nonce: str | None = None) -> tuple[str, str]:
    """What both computers show if the new one is given these two values."""
    world = World()
    challenged = dict(world.challenged)
    if nonce is not None:
        challenged["approver_nonce"] = nonce
    reveal, shown = world.new.reveal(challenged, identity)
    step4 = as_step0(world.body, state="revealed", device_nonce=reveal["device_nonce"])
    return shown, world.challenge.compare(step4).code


def test_another_approver_nonce_or_identity_shows_another_code() -> None:
    assert len(set(codes_of(identity_wire()))) == 1
    assert len(set(codes_of(identity_wire(BOB)))) == 2
    assert len(set(codes_of(identity_wire(), b64(b"n" * 32)))) == 2


def test_the_name_is_not_part_of_the_code() -> None:
    world = World()
    step0 = as_step0(world.body)
    step0["device"]["name"] = "renamed by the service"
    pinned = pin_registration(step0, device_id=world.body["device_id"], own=OWN, exposed=False)
    reveal, shown = world.new.reveal(
        {"state": "challenged", "approver_nonce": (challenge := pinned.challenge()).body["approver_nonce"]},
        identity_wire())
    assert challenge.compare(
        as_step0(world.body, state="revealed", device_nonce=reveal["device_nonce"])).code == shown


# --- One comparison ----------------------------------------------------------


def test_one_challenge_and_one_comparison_per_request() -> None:
    world = World()
    refuses(world.pinned.challenge, "registration_over")
    refuses(lambda: world.challenge.compare({"state": "challenged"}), "out_of_order")
    step4 = world.revealed()
    comparison = world.challenge.compare(step4)
    refuses(lambda: world.challenge.compare(step4), "registration_over")
    refuses(lambda: comparison.approve(
        "000 000" if comparison.code != "000 000" else "111 111", anchors=ANCHORS,
        approver_device_id=APPROVER_DEVICE, exposed=False), "code_mismatch", Action.REJECT_MISMATCH)
    refuses(lambda: comparison.approve(
        comparison.code, anchors=ANCHORS, approver_device_id=APPROVER_DEVICE, exposed=False),
        "registration_over")


def test_no_confirmation_is_no_approval() -> None:
    for confirmed in (None, True, ""):
        world = World()
        comparison = world.challenge.compare(world.revealed())
        refuses(lambda: comparison.approve(
            confirmed, anchors=ANCHORS, approver_device_id=APPROVER_DEVICE, exposed=False),
            "code_mismatch", Action.REJECT_MISMATCH)


def test_checked_values_cannot_be_made_by_hand() -> None:
    world = World()
    registration = world.pinned.registration
    refuses(lambda: device_approval.PinnedRegistration(registration, OWN), "out_of_order")
    refuses(lambda: device_approval.Challenge(world.pinned, b"n" * 32), "out_of_order")
    refuses(lambda: device_approval.Comparison(world.challenge, "000 000"), "out_of_order")
    refuses(lambda: device_approval.Received(OWN, b"", world.new.keys, None, False), "out_of_order")


def test_a_key_that_cannot_be_sealed_to_is_not_approved() -> None:
    new = Joining(USER)
    new._public = replace(new._public, kem_public_key=b"\xff" * 1665)
    new._commitment = crypto_v2.device_commitment(
        new.keys.device_id, new._public.sig_public_key, new._public.enc_public_key,
        new._public.kem_public_key, new._nonce)
    body = new.registration(name="n", platform="linux", client="cli")
    pinned = pin_registration(as_step0(body), device_id=body["device_id"], own=OWN, exposed=False)
    comparison = pinned.challenge().compare(
        as_step0(body, state="revealed", device_nonce=b64(new._nonce)))
    refuses(lambda: comparison.approve(
        comparison.code, anchors=ANCHORS, approver_device_id=APPROVER_DEVICE, exposed=False),
        "registration_invalid", Action.REJECT_MISMATCH)


# --- What the new computer is sent -------------------------------------------


@pytest.mark.parametrize("field", ["sealed_bundle", "endorsement_signature", "pins_blob"])
def test_damaged_or_foreign_parts_store_nothing(field: str) -> None:
    other = World().approved()
    for value in (other[field], None, "AA==", 7):
        world = World()
        approval = {**world.approved(), field: value}
        # No pins at all, or a bundle of format 1 size, reads as the older format.
        older = (field, value) in (("pins_blob", None), ("sealed_bundle", "AA=="))
        code = "format1_approval" if older else "approval_invalid"
        refuses(lambda: world.receive(approval), code, Action.REVOKE_RETIRED)
        assert world.new.over


@pytest.mark.parametrize("approver", [BOB.identity_id, "no-uuid", "", None, "\udc80"])
def test_another_approver_device_stores_nothing(approver: Any) -> None:
    world = World()
    approval = {**world.approved(), "approver_device_id": approver}
    refuses(lambda: world.receive(approval), "approval_invalid", Action.REVOKE_RETIRED)


def forged_bundle(world: World, identity: OwnIdentity) -> dict:
    """What a service without the identity's keys could seal to the new computer."""
    device_id = world.body["device_id"]
    kem = base64.b64decode(world.body["device_kem_public_key"])
    return {"sealed_bundle": b64(crypto_v2.seal_bundle(
        crypto.encode_bundle(identity.signing_seed, identity.encryption_secret_key), kem,
        device_id=device_id, identity_id=OWN.identity_id, user_id=USER))}


def test_a_bundle_of_another_identity_is_refused() -> None:
    """A forgery that is consistent in itself: only the fingerprint of the code stops it."""
    world = World()
    approval = world.approved()
    device_id = world.body["device_id"]
    sig, enc, kem, commitment = (base64.b64decode(world.body[name]) for name in (
        "device_sig_public_key", "device_enc_public_key", "device_kem_public_key", "commitment"))
    approval.update(forged_bundle(world, BOB))
    approval["endorsement_signature"] = BOB.sign(crypto_v2.endorsement_message(
        OWN.identity_id, USER, device_id, sig, enc, kem))
    key = crypto_v2.pins_key(
        BOB.signing_seed, BOB.encryption_secret_key, OWN.identity_id, device_id, kem)
    aad = crypto_v2.pins_aad(
        OWN.identity_id, USER, device_id, kem, APPROVER_DEVICE, commitment,
        world.challenge.approver_nonce, base64.b64decode(approval["sealed_bundle"]))
    approval["pins_blob"] = b64(crypto_v2.seal_pins(
        key, crypto_v2.encode_pins(crypto_v2.Pins(False)), aad))
    refuses(lambda: world.receive(approval), "approval_invalid", Action.REVOKE_RETIRED)


def test_other_keys_over_the_same_commitment_are_refused_after_pinning() -> None:
    """The service knows the nonce by now and signs the old commitment with keys of its own."""
    world = World()
    step4 = world.revealed()
    other = Joining(USER)
    other._commitment = base64.b64decode(world.body["commitment"])
    body = other.registration(name="n", platform="linux", client="cli")
    forged = as_step0(
        {**body, "device_id": world.body["device_id"]}, state="revealed",
        device_nonce=step4["device_nonce"])
    forged["registration_signature"] = b64(crypto.sign(
        other.keys.signing_seed, crypto_v2.device_registration_message(
            world.body["device_id"], USER, other._public.sig_public_key,
            other._public.enc_public_key, other._public.kem_public_key, other._commitment)))
    refuses(lambda: world.challenge.compare(forged), "registration_changed", Action.REJECT_MISMATCH)


def test_the_endorsement_must_be_by_the_identity() -> None:
    world = World()
    approval = world.approved()
    approval["endorsement_signature"] = OWN.sign(b"something else")
    refuses(lambda: world.receive(approval), "approval_invalid", Action.REVOKE_RETIRED)


def test_pins_that_do_not_read_store_nothing() -> None:
    world = World()
    approval = world.approved()
    kem = base64.b64decode(world.body["device_kem_public_key"])
    device_id = world.body["device_id"]
    key = crypto_v2.pins_key(
        OWN.signing_seed, OWN.encryption_secret_key, OWN.identity_id, device_id, kem)
    aad = crypto_v2.pins_aad(
        OWN.identity_id, USER, device_id, kem, APPROVER_DEVICE,
        base64.b64decode(world.body["commitment"]), world.challenge.approver_nonce,
        base64.b64decode(approval["sealed_bundle"]))
    approval["pins_blob"] = b64(crypto_v2.seal_pins(key, b"not pins", aad))
    refuses(lambda: world.receive(approval), "approval_invalid", Action.REVOKE_RETIRED)


# --- Reading again, and the limit --------------------------------------------


def test_the_same_content_twice_is_fine_and_other_content_ends_it() -> None:
    world = World()
    approval = world.approved()
    assert world.receive(approval).bundle == world.receive(approval).bundle
    other = {**approval, "endorsement_signature": b64(b"s" * 64)}
    refuses(lambda: world.receive(other), "approval_changed", Action.REVOKE_RETIRED)
    assert world.new.over


def test_after_storing_the_approval_is_not_read_again() -> None:
    world = World()
    approval = world.approved()
    world.receive(approval)
    world.new.handover = world.new.handover.stored()
    refuses(lambda: world.receive(approval), "out_of_order")
    assert world.new.handover.must_confirm


def test_nothing_is_asked_at_the_limit() -> None:
    world = World()
    approval = world.approved()
    refuses(lambda: world.receive(approval, now=LIMIT), "approval_over", Action.STOP)
    assert world.new.over


def test_what_was_read_in_time_can_still_be_stored() -> None:
    world = World()
    approval = world.approved()
    world.receive(approval)
    refuses(lambda: world.receive(approval, now=LIMIT), "approval_over", Action.STOP)
    assert world.new.handover.stored().must_confirm


def test_a_wiped_bundle_is_not_interference() -> None:
    world = World()
    world.approved()
    empty = {"state": "approved", "sealed_bundle": None, "pins_blob": None,
             "endorsement_signature": b64(b"e" * 64)}
    refuses(lambda: world.receive(empty), "approval_over", Action.STOP)


@pytest.mark.parametrize("now", [0, LIMIT])
def test_after_the_recovery_key_no_time_has_passed_and_nothing_is_owed(now: float) -> None:
    world = World()
    approval = world.approved()
    world.new.activation(OWN)
    empty = {"state": "approved", "sealed_bundle": None, "pins_blob": None,
             "endorsement_signature": b64(b"e" * 64)}
    for answer in (empty, approval):
        refuses(lambda: world.receive(answer, now=now), "out_of_order", Action.NONE)
    assert not world.new.over and not world.new.handover.may_read(now=0, limit=LIMIT)
    stored = world.new.handover.stored()
    assert stored.may_send_other_requests and not stored.must_confirm


def test_the_hand_over_states() -> None:
    start = HandOver()
    assert start.may_read(now=NOW, limit=LIMIT) and not start.may_send_other_requests
    assert not start.may_read(now=LIMIT, limit=LIMIT)
    refuses(start.stored, "out_of_order")
    refuses(start.confirmed, "out_of_order")
    read = start.read(b"a", now=NOW, limit=LIMIT)
    assert read.stage is Stage.READ and read.may_read(now=NOW, limit=LIMIT)
    assert not read.may_send_other_requests and not read.must_confirm
    assert read.read(b"a", now=NOW, limit=LIMIT) == read
    refuses(lambda: read.read(b"b", now=NOW, limit=LIMIT), "approval_changed", Action.REVOKE_RETIRED)
    refuses(lambda: read.read(b"a", now=LIMIT, limit=LIMIT), "approval_over", Action.STOP)
    stored = read.stored()
    assert stored.may_send_other_requests and stored.must_confirm
    assert not stored.may_read(now=NOW, limit=LIMIT)
    refuses(lambda: stored.read(b"a", now=NOW, limit=LIMIT), "out_of_order")
    refuses(stored.storing_failed, "out_of_order")
    refuses(stored.recovery_wrap_fetched, "out_of_order")
    done = stored.confirmed()
    assert done.stage is Stage.CONFIRMED and done.confirmed() == done and not done.must_confirm
    over = start.over()
    assert not over.may_read(now=NOW, limit=LIMIT) and not over.may_send_other_requests
    refuses(lambda: over.read(b"a", now=NOW, limit=LIMIT), "out_of_order")


def test_storing_that_fails() -> None:
    for start in (HandOver(), HandOver().read(b"a", now=NOW, limit=LIMIT)):
        ended, action = start.storing_failed()
        assert (ended.stage, action) == (Stage.OVER, Action.CANCEL)
        ended, action = start.storing_failed(activated=True)
        assert (ended.stage, action) == (Stage.OVER, Action.REVOKE_RETIRED)


def test_the_recovery_wrap_counts_as_a_read() -> None:
    fetched = HandOver().recovery_wrap_fetched()
    assert fetched.stage is Stage.READ
    assert fetched.stored().must_confirm


@pytest.mark.parametrize("status, code, outcome", [
    (200, None, Withdrawal.DONE), (204, None, Withdrawal.DONE),
    (403, "device_not_active", Withdrawal.DONE),
    (409, "approval_in_progress", Withdrawal.REMOVE_INSTEAD),
    (404, "not_found", Withdrawal.REMOVE_INSTEAD),
    (403, "forbidden", Withdrawal.TRY_LATER), (409, "device_not_active", Withdrawal.TRY_LATER),
    (404, None, Withdrawal.TRY_LATER), (500, None, Withdrawal.TRY_LATER),
])
def test_what_an_answer_to_a_withdrawal_means(status: int, code: str | None, outcome: Withdrawal) -> None:
    assert withdrawal_outcome(status, code) is outcome


def test_the_refusals_are_vault_refusals() -> None:
    assert isinstance(DeviceRefused("code_mismatch"), VaultRefused)
    assert str(DeviceRefused("code_mismatch")).startswith("the codes do not match")
