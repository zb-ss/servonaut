"""Second vault format: test vectors, input binding and strict parsing.

The message layouts are written out again here, so a changed layout fails even
if the vector file is rebuilt with the changed code.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from servonaut.services.vault import crypto, crypto_v2 as v2, hybrid_kem, known_answer


TESTS = Path(__file__).parents[2]
VECTOR_PATH = TESTS / "fixtures" / "vault" / "vault-test-vectors-v2.json"
VECTORS = json.loads(VECTOR_PATH.read_text(encoding="utf-8"))
V1 = json.loads((TESTS / "fixtures" / "vault" / "vault-test-vectors-v1.json").read_text(encoding="utf-8"))
IDENTITY = VECTORS["identity_keys"]
RECORD = VECTORS["vault"]["upgraded_record"]
GRANT = VECTORS["grant"]
ITEM = VECTORS["item"]
DEVICE = VECTORS["device"]
RECOVERY = VECTORS["recovery_key"]
ALICE, BOB = V1["identity_alice"], V1["identity_bob"]

msg, lst, u64, H = crypto.msg, crypto.lst, crypto.u64, crypto.sha256
S = b"svn-v2"


def raw(value: str) -> bytes:
    return bytes.fromhex(value)


def a(value: str) -> bytes:
    return value.encode("utf-8")


OWNER_PATH = TESTS / "fixtures" / "vault" / "vault-recovery-owner-vectors-v2.json"
#: The file is copied from the service's repository and never changes.
OWNER_SHA256 = "45c4dfabfb43006bb9477a696e742aa5b94dc8daf2a53a87b754fa4032a09ac9"
OWNER_CASES = json.loads(OWNER_PATH.read_text(encoding="utf-8"))["cases"]


def _owner_fields(case: dict[str, Any]) -> dict[str, Any]:
    fields = {name: case[name] for name in ("vault_id", "scope", "escrow_id", "user_id", "identity_id")}
    return {
        **fields, "fingerprint": raw(case["fingerprint_hex"]),
        "keys_fingerprint": raw(case["keys_fingerprint_hex"]),
    }


def _generator():
    spec = importlib.util.spec_from_file_location(
        "generate_vault_vectors_v2", TESTS / "tools" / "generate_vault_vectors_v2.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


VAULT_ID, SCOPE, VERSION = RECORD["vault_id"], RECORD["scope"], RECORD["version"]
VAULT_KEY = raw(RECORD["vault_key_hex"])
COMMITMENT = raw(RECORD["key_commitment_hex"])
KEYS_FP = raw(IDENTITY["keys_fingerprint_hex"])
FINGERPRINT = raw(IDENTITY["fingerprint_hex"])
KEM_PK = raw(IDENTITY["kem_public_key_hex"])
DSA_PK = raw(IDENTITY["dsa_public_key_hex"])
KEM_SEED = raw(IDENTITY["kem_seed_hex"])
SIG_SEED, ENC_SK = raw(ALICE["sig_seed_hex"]), raw(ALICE["enc_secret_key_hex"])
SIG_PK = raw(ALICE["sig_public_key_hex"])
D_SIG = raw(DEVICE["device_sig_public_key_hex"])
D_ENC = raw(DEVICE["device_enc_public_key_hex"])
D_KEM = raw(DEVICE["device_kem_public_key_hex"])
D_KEM_SEED = raw(DEVICE["device_kem_seed_hex"])
D_NONCE = raw(DEVICE["device_nonce_hex"])
A_NONCE = raw(DEVICE["approver_nonce_hex"])
D_ID, A_DEVICE = DEVICE["device_id"], DEVICE["approver_device_id"]
USER, IDENTITY_ID = ALICE["user_id"], ALICE["identity_id"]
BUNDLE = raw(DEVICE["bundle_hex"])
SEALED_BUNDLE = raw(DEVICE["sealed_bundle_hex"])
SEALED_KEY = raw(GRANT["sealed_key_hex"])
E_ID = RECOVERY["escrow_id"]
E_PK = raw(RECOVERY["kem_public_key_hex"])
E_PROOF_PK = raw(RECOVERY["proof_public_key_hex"])
E_SEALED = raw(RECOVERY["sealed_key_hex"])
E_KEM_SEED = raw(RECOVERY["kem_seed_hex"])
CHALLENGE = raw(RECOVERY["challenge_hex"])
OTHER_ID = "11111111-1111-1111-1111-111111111111"


# --- Vectors -----------------------------------------------------------------


def test_identity_keys_vector() -> None:
    ikm = SIG_SEED + ENC_SK
    assert raw(IDENTITY["ikm_hex"]) == ikm
    kem_seed, dsa_seed = v2.identity_key_seeds(SIG_SEED, ENC_SK, IDENTITY_ID)
    assert (kem_seed.hex(), dsa_seed.hex()) == (IDENTITY["kem_seed_hex"], IDENTITY["dsa_seed_hex"])
    assert hybrid_kem.public_key(kem_seed) == KEM_PK
    assert hybrid_kem.dsa_public_key(dsa_seed) == DSA_PK
    assert v2.keys_fingerprint(FINGERPRINT, KEM_PK, DSA_PK) == KEYS_FP
    assert KEYS_FP == H(msg("svn-vi-keys-fp-v2", FINGERPRINT, S, KEM_PK, DSA_PK))
    message = v2.keys_message(IDENTITY_ID, USER, FINGERPRINT, KEM_PK, DSA_PK)
    assert message == msg("svn-vi-keys-v2", a(IDENTITY_ID), u64(USER), FINGERPRINT, S, KEM_PK, DSA_PK)
    assert message.hex() == IDENTITY["keys_message_hex"]
    assert crypto.sign(SIG_SEED, message).hex() == IDENTITY["signature_hex"]
    assert v2.verify_keys_record(**_keys_record())
    assert hybrid_kem.dsa_verify(DSA_PK, message, hybrid_kem.dsa_sign(dsa_seed, message))


def test_safety_number_vector() -> None:
    digest = hashlib.sha512(msg("svn-vi-sn-v2", FINGERPRINT, KEYS_FP)).digest()
    expected = " ".join(
        "%05d" % (int.from_bytes(digest[5 * i : 5 * i + 5], "big") % 100000) for i in range(12)
    )
    assert v2.safety_number(FINGERPRINT, KEYS_FP) == expected == IDENTITY["safety_number"]


def test_recipient_approval_vector() -> None:
    approval = IDENTITY["approval"]
    message = v2.recipient_approval_message(
        approval["vault_id"], USER, IDENTITY_ID, FINGERPRINT, KEYS_FP, BOB["identity_id"]
    )
    assert message == msg(
        "svn-vi-approve-v2", S, a(approval["vault_id"]), u64(USER), a(IDENTITY_ID), FINGERPRINT, KEYS_FP,
        a(BOB["identity_id"]),
    )
    assert message.hex() == approval["message_hex"]
    assert crypto.sign(raw(BOB["sig_seed_hex"]), message).hex() == approval["signature_hex"]


@pytest.mark.parametrize("name", ["upgraded_record", "first_record"])
def test_version_record_vector(name: str) -> None:
    record = VECTORS["vault"][name]
    vault_id, scope, version = record["vault_id"], record["scope"], record["version"]
    key, previous = raw(record["vault_key_hex"]), raw(record["prev_hash_hex"])
    context = (a(vault_id), a(scope), u64(version), S)
    commitment = v2.key_commitment(key, vault_id, scope, version)
    # HKDF-Expand for one block is a single HMAC with the key as the PRK.
    for derived, domain, stored in (
        (commitment, "svn-tv-key-commitment-v2", "key_commitment_hex"),
        (v2.wrap_key(key, vault_id, scope, version), "svn-tv-wrap-key-v2", "wrap_key_hex"),
    ):
        assert derived == hmac_sha256(key, msg(domain, *context) + b"\x01")
        assert derived.hex() == record[stored]
    message = v2.version_message(
        vault_id, scope, version, commitment, previous, record["creator_identity_id"]
    )
    assert message == msg(
        "svn-tv-version-v2", a(vault_id), a(scope), u64(version), S, commitment, previous,
        a(record["creator_identity_id"]),
    )
    assert message.hex() == record["message_hex"]
    signature = crypto.sign(raw(BOB["sig_seed_hex"]), message)
    assert signature.hex() == record["signature_hex"]
    assert crypto.record_hash(message, signature).hex() == record["record_hash_hex"]


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    import hmac

    return hmac.new(key, data, hashlib.sha256).digest()


def test_the_hash_chain_continues_across_the_change_of_format() -> None:
    vault = VECTORS["vault"]
    last = vault["last_format1_record"]
    assert last["record_hash_hex"] == V1["vault_versions"]["v2"]["record_hash_hex"]
    assert vault["upgraded_record"]["prev_hash_hex"] == last["record_hash_hex"]
    assert vault["first_record"]["prev_hash_hex"] == "00" * 32


def test_grant_vector() -> None:
    info = v2.grant_seal_info(VAULT_ID, SCOPE, VERSION, COMMITMENT, IDENTITY_ID, KEYS_FP)
    assert info == msg(
        "svn-tv-grant-seal-v2", S, a(VAULT_ID), a(SCOPE), u64(VERSION), COMMITMENT, a(IDENTITY_ID), KEYS_FP
    )
    assert info.hex() == GRANT["info_hex"]
    assert len(SEALED_KEY) == 1714 and SEALED_KEY[:1] == b"\x02"
    message = v2.grant_message(**_grant_message_args())
    assert message == msg(
        "svn-tv-grant-v2", a(VAULT_ID), a(SCOPE), u64(VERSION), S, COMMITMENT, u64(USER), a(IDENTITY_ID),
        FINGERPRINT, KEYS_FP, H(SEALED_KEY), a(BOB["identity_id"]),
    )
    assert message.hex() == GRANT["message_hex"]
    assert crypto.sign(raw(BOB["sig_seed_hex"]), message).hex() == GRANT["signature_hex"]


@pytest.mark.parametrize("name", ["sealed_key_hex", "sealed_key_second_implementation_hex"])
def test_stored_grants_open(name: str) -> None:
    """The second one was sealed by the cross-check program, not by this library."""
    assert v2.open_grant(raw(GRANT[name]), KEM_SEED, **_grant_open_args()) == VAULT_KEY


def test_item_wrap_vector() -> None:
    bindings = _item_bindings()
    aad = v2.item_wrap_aad(**bindings)
    assert aad == msg(
        "svn-vault-item-wrap-aad-v2", S, a(VAULT_ID), a(ITEM["item_id"]), u64(ITEM["revision"]),
        u64(ITEM["key_version"]),
    )
    assert aad.hex() == ITEM["aad_hex"]
    wrap, item_key = raw(RECORD["wrap_key_hex"]), raw(ITEM["item_key_hex"])
    wrapped = v2.wrap_item_key(wrap, item_key, nonce=raw(ITEM["nonce_hex"]), **bindings)
    assert len(wrapped) == 73 and wrapped.hex() == ITEM["wrapped_item_key_hex"]
    assert v2.unwrap_item_key(wrap, wrapped, **bindings) == item_key
    ciphertext = raw(V1["item"]["ciphertext_hex"])
    message = v2.item_wrap_message(
        wrapped_item_key=wrapped, ciphertext=ciphertext, wrapper_identity_id=IDENTITY_ID, **bindings
    )
    assert message == msg(
        "svn-vault-item-wrap-v2", S, a(VAULT_ID), a(ITEM["item_id"]), u64(ITEM["revision"]),
        u64(ITEM["key_version"]), H(wrapped), H(ciphertext), a(IDENTITY_ID),
    )
    assert message.hex() == ITEM["message_hex"]
    assert crypto.sign(SIG_SEED, message).hex() == ITEM["signature_hex"]


def test_item_contents_are_not_encrypted_again() -> None:
    item = V1["item"]
    aad = crypto.item_aad(item["vault_id"], item["item_id"], item["type"], item["revision"])
    item_key = v2.unwrap_item_key(
        raw(RECORD["wrap_key_hex"]), raw(ITEM["wrapped_item_key_hex"]), **_item_bindings()
    )
    plaintext = crypto.decrypt_item(item_key, raw(item["nonce_hex"]), raw(item["ciphertext_hex"]), aad)
    assert plaintext.decode() == item["payload_utf8"]


def test_device_vectors() -> None:
    keys = (D_SIG, D_ENC, D_KEM)
    assert hybrid_kem.public_key(D_KEM_SEED) == D_KEM
    commitment = v2.device_commitment(D_ID, *keys, D_NONCE)
    assert commitment == H(msg("svn-dev-commit-v2", S, a(D_ID), *keys, D_NONCE))
    assert commitment.hex() == DEVICE["commitment_hex"]
    registration = v2.device_registration_message(D_ID, USER, *keys, commitment)
    assert registration == msg("svn-dev-reg-v2", S, a(D_ID), u64(USER), *keys, commitment)
    assert registration.hex() == DEVICE["registration_message_hex"]
    device_seed = raw(V1["device_approval"]["device_sig_seed_hex"])
    assert crypto.sign(device_seed, registration).hex() == DEVICE["registration_signature_hex"]
    endorsement = v2.endorsement_message(IDENTITY_ID, USER, D_ID, *keys)
    assert endorsement == msg("svn-dev-endorse-v2", S, a(IDENTITY_ID), u64(USER), a(D_ID), *keys)
    assert endorsement.hex() == DEVICE["endorsement_message_hex"]
    assert crypto.sign(SIG_SEED, endorsement).hex() == DEVICE["endorsement_signature_hex"]


def test_short_authentication_string_example() -> None:
    message = msg("svn-dev-sas-v2", S, a(D_ID), FINGERPRINT, D_SIG, D_ENC, D_KEM, D_NONCE, A_NONCE)
    assert message.hex() == DEVICE["sas_message_hex"]
    assert len(message) == 1917
    assert H(message).hex() == "69284e57c589b6090b5a1b4ad7ed0884e8453d105dd7459821354a293125975b"
    assert v2.sas(D_ID, FINGERPRINT, D_SIG, D_ENC, D_KEM, D_NONCE, A_NONCE) == "249 175" == DEVICE["sas"]


def test_bundle_vector() -> None:
    info = v2.bundle_seal_info(D_ID, IDENTITY_ID, USER, D_KEM)
    assert info == msg("svn-dev-bundle-seal-v2", S, a(D_ID), a(IDENTITY_ID), u64(USER), H(D_KEM))
    assert info.hex() == DEVICE["bundle_info_hex"]
    assert len(SEALED_BUNDLE) == 1751
    assert v2.open_bundle(SEALED_BUNDLE, D_KEM_SEED, **_bundle_args()) == BUNDLE


def _pins_from_json() -> v2.Pins:
    stored = DEVICE["pins"]
    return v2.Pins(
        stored["exposed"],
        tuple(
            v2.IdentityPin(
                pin["user_id"], raw(pin["fingerprint_hex"]), pin["current"],
                tuple(v2.KeysPin(key["suite"], raw(key["keys_fingerprint_hex"])) for key in pin["keys"]),
            )
            for pin in stored["identities"]
        ),
        tuple(
            v2.VaultHeadPin(pin["vault_id"], pin["version"], raw(pin["record_hash_hex"]), pin["format"])
            for pin in stored["vault_heads"]
        ),
        tuple(
            v2.CaPin(
                pin["team_slug"], pin["user_ca_fingerprint"], pin["host_ca_fingerprint"],
                pin["user_ca_generation"], pin["next_user_ca_fingerprint"],
                tuple(pin["retired_user_ca_fingerprints"]),
            )
            for pin in stored["ca_pins"]
        ),
    )


def _layout_of(pins: v2.Pins) -> bytes:
    identities = [
        msg(
            "svn-dev-pin-identity-v2", u64(pin.user_id), pin.fingerprint, u64(int(pin.current)),
            lst([msg("svn-dev-pin-keys-v2", a(key.suite), key.keys_fingerprint) for key in pin.keys]),
        )
        for pin in pins.identities
    ]
    heads = [
        msg("svn-dev-pin-vault-v2", a(pin.vault_id), u64(pin.version), pin.record_hash, u64(pin.format))
        for pin in pins.vault_heads
    ]
    cas = [
        msg(
            "svn-dev-pin-ca-v2", a(pin.team_slug), a(pin.user_ca_fingerprint), a(pin.host_ca_fingerprint),
            b"" if pin.user_ca_generation is None else u64(pin.user_ca_generation),
            b"" if pin.next_user_ca_fingerprint is None else a(pin.next_user_ca_fingerprint),
            lst([a(value) for value in pin.retired_user_ca_fingerprints]),
        )
        for pin in pins.ca_pins
    ]
    return msg("svn-dev-pins-v2", u64(int(pins.exposed)), lst(identities), lst(heads), lst(cas))


def test_pins_vector() -> None:
    pins = _pins_from_json()
    plain = v2.encode_pins(pins)
    assert plain == _layout_of(pins)
    assert plain.hex() == DEVICE["pins_plain_hex"]
    assert v2.decode_pins(plain) == pins
    key = v2.pins_key(SIG_SEED, ENC_SK, IDENTITY_ID, D_ID, D_KEM)
    assert key.hex() == DEVICE["pins_key_hex"]
    # HKDF extract and one expand block, written out.
    info = msg("svn-dev-pins-key-v2", S, a(D_ID), H(D_KEM))
    assert key == hmac_sha256(hmac_sha256(a(IDENTITY_ID), SIG_SEED + ENC_SK), info + b"\x01")
    aad = v2.pins_aad(**_aad_args())
    assert aad == msg(
        "svn-dev-pins-aad-v2", S, a(IDENTITY_ID), u64(USER), a(D_ID), H(D_KEM), a(A_DEVICE),
        raw(DEVICE["commitment_hex"]), A_NONCE, H(SEALED_BUNDLE),
    )
    assert aad.hex() == DEVICE["pins_aad_hex"]
    blob = v2.seal_pins(key, plain, aad, raw(DEVICE["pins_nonce_hex"]))
    assert blob[:1] == b"\x02" and blob.hex() == DEVICE["pins_blob_hex"]
    assert v2.open_pins(key, blob, aad) == plain


def test_recovery_key_vector() -> None:
    entropy = raw(RECOVERY["recovery_key_hex"])
    display = v2.format_vault_recovery_key(entropy)
    assert display == RECOVERY["display"] and display.startswith("SVTR2-")
    assert v2.parse_vault_recovery_key(display) == entropy
    with pytest.raises(crypto.VaultCryptoError):
        v2.parse_vault_recovery_key(display.replace("SVTR2", "SVTR1"))
    kem_seed, proof_seed = v2.recovery_key_seeds(entropy, E_ID)
    assert (kem_seed.hex(), proof_seed.hex()) == (RECOVERY["kem_seed_hex"], RECOVERY["proof_seed_hex"])
    assert v2.recovery_public_keys(entropy, E_ID) == (E_PK, E_PROOF_PK)
    owner = BOB["identity_id"]
    registration = v2.escrow_message(VAULT_ID, E_ID, RECOVERY["label"], E_PK, E_PROOF_PK, owner)
    assert registration == msg(
        "svn-tv-escrow-v2", S, a(VAULT_ID), a(E_ID), a(RECOVERY["label"]), E_PK, E_PROOF_PK, a(owner)
    )
    assert registration.hex() == RECOVERY["registration_message_hex"]
    assert crypto.verify(
        raw(BOB["sig_public_key_hex"]), registration, raw(RECOVERY["registration_signature_hex"])
    )
    info = v2.escrow_seal_info(VAULT_ID, SCOPE, VERSION, COMMITMENT, E_ID, E_PK)
    assert info == msg(
        "svn-tv-escrow-seal-v2", S, a(VAULT_ID), a(SCOPE), u64(VERSION), COMMITMENT, a(E_ID), H(E_PK)
    )
    assert info.hex() == RECOVERY["info_hex"]
    assert v2.open_escrow_grant(E_SEALED, E_KEM_SEED, **_escrow_open_args()) == VAULT_KEY
    grant = v2.escrow_grant_message(**_escrow_message_args())
    assert grant == msg(
        "svn-tv-escrow-grant-v2", S, a(VAULT_ID), a(SCOPE), u64(VERSION), COMMITMENT, a(E_ID), H(E_PK),
        H(E_SEALED), a(owner),
    )
    assert grant.hex() == RECOVERY["grant_message_hex"]
    assert crypto.verify(raw(BOB["sig_public_key_hex"]), grant, raw(RECOVERY["grant_signature_hex"]))
    proof = v2.escrow_proof_message(**_proof_args())
    assert proof == msg(
        "svn-tv-escrow-proof-v2", S, a(VAULT_ID), u64(VERSION), a(E_ID), u64(USER), a(IDENTITY_ID), KEYS_FP,
        CHALLENGE,
    )
    assert proof.hex() == RECOVERY["proof_message_hex"]
    assert crypto.verify(E_PROOF_PK, proof, raw(RECOVERY["proof_signature_hex"]))


def test_generator_check_accepts_the_file_and_names_a_changed_value(tmp_path: Path) -> None:
    generator = _generator()
    assert generator.check() == []
    changed = json.loads(VECTOR_PATH.read_text(encoding="utf-8"))
    changed["device"]["sas"] = "000 000"
    path = tmp_path / "vectors.json"
    path.write_text(json.dumps(changed), encoding="utf-8")
    assert generator.check(path) == ["device.sas"]


@pytest.mark.parametrize(
    "section,name",
    [
        ("identity_keys", "dsa_signature_hex"),
        ("grant", "sealed_key_hex"),
        ("device", "sealed_bundle_hex"),
        ("recovery_key", "sealed_key_hex"),
    ],
)
def test_generator_check_refuses_a_damaged_random_value(tmp_path: Path, section: str, name: str) -> None:
    changed = json.loads(VECTOR_PATH.read_text(encoding="utf-8"))
    value = bytearray(raw(changed[section][name]))
    value[-1] ^= 1
    changed[section][name] = bytes(value).hex()
    path = tmp_path / "vectors.json"
    path.write_text(json.dumps(changed), encoding="utf-8")
    with pytest.raises(ValueError):
        _generator().check(path)


def _go() -> str | None:
    binary = shutil.which("go") or shutil.which("go", path="/usr/local/go/bin:/snap/bin")
    if binary is None:
        return None
    result = subprocess.run([binary, "env", "GOVERSION"], capture_output=True, text=True, timeout=30)
    match = result.stdout.strip().removeprefix("go").split(".")
    try:
        return binary if (int(match[0]), int(match[1])) >= (1, 27) else None
    except (IndexError, ValueError):
        return None


def _second_implementation(*arguments: str) -> str:
    """Run the Go program.  Where Go is required, its absence fails the test."""
    go = _go()
    if go is None:
        if os.environ.get("SERVONAUT_REQUIRE_GO") == "1":
            pytest.fail("Go 1.27 or newer is required here")
        pytest.skip("needs Go 1.27 or newer")
    result = subprocess.run(
        [go, "run", ".", *arguments],
        cwd=TESTS / "tools" / "vault_v2_crosscheck",
        capture_output=True,
        text=True,
        timeout=240,
    )
    assert result.returncode == 0, result.stderr
    return result.stdout.strip()


def test_second_implementation_agrees_with_the_vectors() -> None:
    assert _second_implementation(str(VECTOR_PATH)).endswith("checks passed")


def test_the_known_answer_is_one_the_second_implementation_reads_and_writes() -> None:
    expected = f"{known_answer.KEM_PUBLIC_KEY_SHA256} {known_answer.DSA_PUBLIC_KEY_SHA256}"
    stored = _second_implementation("-open-known-answer", known_answer.SEALED.hex())
    assert stored.splitlines()[-1] == expected
    fresh = bytes.fromhex(_second_implementation("-known-answer"))
    assert len(fresh) == len(known_answer.SEALED)
    opened = hybrid_kem.open_sealed(fresh, known_answer.SEED, known_answer.INFO, len(known_answer.PLAINTEXT))
    assert opened == known_answer.PLAINTEXT


# --- Every input matters ------------------------------------------------------


def _keys_record() -> dict[str, Any]:
    return {
        "identity_sig_public_key": SIG_PK,
        "identity_id": IDENTITY_ID,
        "user_id": USER,
        "fingerprint": FINGERPRINT,
        "kem_public_key": KEM_PK,
        "dsa_public_key": DSA_PK,
        "record_fingerprint": KEYS_FP,
        "signature": raw(IDENTITY["signature_hex"]),
        "dsa_signature": raw(IDENTITY["dsa_signature_hex"]),
    }


def _grant_open_args() -> dict[str, Any]:
    return {
        "vault_id": VAULT_ID,
        "scope": SCOPE,
        "version": VERSION,
        "commitment": COMMITMENT,
        "recipient_identity_id": IDENTITY_ID,
        "recipient_keys_fingerprint": KEYS_FP,
    }


def _grant_message_args() -> dict[str, Any]:
    return {
        "vault_id": VAULT_ID,
        "scope": SCOPE,
        "version": VERSION,
        "commitment": COMMITMENT,
        "recipient_user_id": USER,
        "recipient_identity_id": IDENTITY_ID,
        "recipient_fingerprint": FINGERPRINT,
        "recipient_keys_fingerprint": KEYS_FP,
        "sealed_key": SEALED_KEY,
        "granter_identity_id": BOB["identity_id"],
    }


def _item_bindings() -> dict[str, Any]:
    return {
        "vault_id": VAULT_ID,
        "item_id": ITEM["item_id"],
        "revision": ITEM["revision"],
        "key_version": ITEM["key_version"],
    }


def _bundle_args() -> dict[str, Any]:
    return {"device_id": D_ID, "identity_id": IDENTITY_ID, "user_id": USER}


def _aad_args() -> dict[str, Any]:
    return {
        "identity_id": IDENTITY_ID,
        "user_id": USER,
        "device_id": D_ID,
        "device_kem_public_key": D_KEM,
        "approver_device_id": A_DEVICE,
        "commitment": raw(DEVICE["commitment_hex"]),
        "approver_nonce": A_NONCE,
        "sealed_bundle": SEALED_BUNDLE,
    }


def _escrow_open_args() -> dict[str, Any]:
    return {
        "vault_id": VAULT_ID,
        "scope": SCOPE,
        "version": VERSION,
        "commitment": COMMITMENT,
        "escrow_id": E_ID,
    }


def _escrow_message_args() -> dict[str, Any]:
    return {
        "vault_id": VAULT_ID,
        "scope": SCOPE,
        "version": VERSION,
        "commitment": COMMITMENT,
        "escrow_id": E_ID,
        "kem_public_key": E_PK,
        "sealed_key": E_SEALED,
        "granter_identity_id": BOB["identity_id"],
    }


def _proof_args() -> dict[str, Any]:
    return {
        "vault_id": VAULT_ID,
        "version": VERSION,
        "escrow_id": E_ID,
        "user_id": USER,
        "identity_id": IDENTITY_ID,
        "identity_keys_fingerprint": KEYS_FP,
        "challenge": CHALLENGE,
    }


def _device_key_args() -> dict[str, Any]:
    return {"sig_public_key": D_SIG, "enc_public_key": D_ENC, "kem_public_key": D_KEM}


# name -> (function, arguments)
FUNCTIONS: dict[str, tuple[Callable[..., Any], Callable[[], dict[str, Any]]]] = {
    "identity_key_seeds": (
        v2.identity_key_seeds,
        lambda: {"signing_seed": SIG_SEED, "encryption_secret_key": ENC_SK, "identity_id": IDENTITY_ID},
    ),
    "keys_fingerprint": (
        v2.keys_fingerprint,
        lambda: {"fingerprint": FINGERPRINT, "kem_public_key": KEM_PK, "dsa_public_key": DSA_PK},
    ),
    "keys_message": (
        v2.keys_message,
        lambda: {
            "identity_id": IDENTITY_ID,
            "user_id": USER,
            "fingerprint": FINGERPRINT,
            "kem_public_key": KEM_PK,
            "dsa_public_key": DSA_PK,
        },
    ),
    "verify_keys_record": (v2.verify_keys_record, _keys_record),
    "safety_number": (v2.safety_number, lambda: {"fingerprint": FINGERPRINT, "record_fingerprint": KEYS_FP}),
    "recipient_approval_message": (
        v2.recipient_approval_message,
        lambda: {
            "vault_id": VAULT_ID,
            "recipient_user_id": USER,
            "recipient_identity_id": IDENTITY_ID,
            "recipient_fingerprint": FINGERPRINT,
            "recipient_keys_fingerprint": KEYS_FP,
            "approver_identity_id": BOB["identity_id"],
        },
    ),
    "key_commitment": (
        v2.key_commitment,
        lambda: {"vault_key": VAULT_KEY, "vault_id": VAULT_ID, "scope": SCOPE, "version": VERSION},
    ),
    "wrap_key": (
        v2.wrap_key,
        lambda: {"vault_key": VAULT_KEY, "vault_id": VAULT_ID, "scope": SCOPE, "version": VERSION},
    ),
    "check_vault_key": (
        v2.check_vault_key,
        lambda: {
            "vault_key": VAULT_KEY,
            "vault_id": VAULT_ID,
            "scope": SCOPE,
            "version": VERSION,
            "commitment": COMMITMENT,
        },
    ),
    "reuses_key": (
        v2.reuses_key,
        lambda: {
            "previous_vault_key": VAULT_KEY,
            "vault_id": VAULT_ID,
            "scope": SCOPE,
            "version": VERSION,
            "commitment": COMMITMENT,
        },
    ),
    "version_message": (
        v2.version_message,
        lambda: {
            "vault_id": VAULT_ID,
            "scope": SCOPE,
            "version": VERSION,
            "commitment": COMMITMENT,
            "prev_hash": raw(RECORD["prev_hash_hex"]),
            "creator_identity_id": BOB["identity_id"],
        },
    ),
    "grant_seal_info": (v2.grant_seal_info, _grant_open_args),
    "open_grant": (
        v2.open_grant,
        lambda: {"sealed_key": SEALED_KEY, "recipient_kem_seed": KEM_SEED, **_grant_open_args()},
    ),
    "grant_message": (v2.grant_message, _grant_message_args),
    "item_wrap_aad": (v2.item_wrap_aad, _item_bindings),
    "wrap_item_key": (
        v2.wrap_item_key,
        lambda: {
            "key": raw(RECORD["wrap_key_hex"]),
            "item_key": raw(ITEM["item_key_hex"]),
            "nonce": raw(ITEM["nonce_hex"]),
            **_item_bindings(),
        },
    ),
    "unwrap_item_key": (
        v2.unwrap_item_key,
        lambda: {
            "key": raw(RECORD["wrap_key_hex"]),
            "wrapped_item_key": raw(ITEM["wrapped_item_key_hex"]),
            **_item_bindings(),
        },
    ),
    "item_wrap_message": (
        v2.item_wrap_message,
        lambda: {
            "wrapped_item_key": raw(ITEM["wrapped_item_key_hex"]),
            "ciphertext": b"ciphertext",
            "wrapper_identity_id": IDENTITY_ID,
            **_item_bindings(),
        },
    ),
    "item_wrap_message_from_hash": (
        v2.item_wrap_message_from_hash,
        lambda: {
            "wrapped_item_key": raw(ITEM["wrapped_item_key_hex"]),
            "ciphertext_sha256": H(b"ciphertext"),
            "wrapper_identity_id": IDENTITY_ID,
            **_item_bindings(),
        },
    ),
    "device_commitment": (
        v2.device_commitment,
        lambda: {"device_id": D_ID, "device_nonce": D_NONCE, **_device_key_args()},
    ),
    "device_registration_message": (
        v2.device_registration_message,
        lambda: {"device_id": D_ID, "user_id": USER, "commitment": COMMITMENT, **_device_key_args()},
    ),
    "sas": (
        v2.sas,
        lambda: {
            "device_id": D_ID,
            "identity_fingerprint": FINGERPRINT,
            "device_nonce": D_NONCE,
            "approver_nonce": A_NONCE,
            **_device_key_args(),
        },
    ),
    "endorsement_message": (
        v2.endorsement_message,
        lambda: {"identity_id": IDENTITY_ID, "user_id": USER, "device_id": D_ID, **_device_key_args()},
    ),
    "bundle_seal_info": (v2.bundle_seal_info, lambda: {"device_kem_public_key": D_KEM, **_bundle_args()}),
    "open_bundle": (
        v2.open_bundle,
        lambda: {"sealed_bundle": SEALED_BUNDLE, "device_kem_seed": D_KEM_SEED, **_bundle_args()},
    ),
    "pins_key": (
        v2.pins_key,
        lambda: {
            "signing_seed": SIG_SEED,
            "encryption_secret_key": ENC_SK,
            "identity_id": IDENTITY_ID,
            "device_id": D_ID,
            "device_kem_public_key": D_KEM,
        },
    ),
    "pins_aad": (v2.pins_aad, _aad_args),
    "seal_pins": (
        v2.seal_pins,
        lambda: {
            "key": raw(DEVICE["pins_key_hex"]),
            "pins_plain": raw(DEVICE["pins_plain_hex"]),
            "aad": raw(DEVICE["pins_aad_hex"]),
            "nonce": raw(DEVICE["pins_nonce_hex"]),
        },
    ),
    "open_pins": (
        v2.open_pins,
        lambda: {
            "key": raw(DEVICE["pins_key_hex"]),
            "pins_blob": raw(DEVICE["pins_blob_hex"]),
            "aad": raw(DEVICE["pins_aad_hex"]),
        },
    ),
    "recovery_key_seeds": (
        v2.recovery_key_seeds,
        lambda: {"recovery_key": raw(RECOVERY["recovery_key_hex"]), "escrow_id": E_ID},
    ),
    "recovery_public_keys": (
        v2.recovery_public_keys,
        lambda: {"recovery_key": raw(RECOVERY["recovery_key_hex"]), "escrow_id": E_ID},
    ),
    "escrow_message": (
        v2.escrow_message,
        lambda: {
            "vault_id": VAULT_ID,
            "escrow_id": E_ID,
            "label": RECOVERY["label"],
            "kem_public_key": E_PK,
            "proof_public_key": E_PROOF_PK,
            "owner_identity_id": BOB["identity_id"],
        },
    ),
    "escrow_seal_info": (
        v2.escrow_seal_info,
        lambda: {"kem_public_key": E_PK, **_escrow_open_args()},
    ),
    "open_escrow_grant": (
        v2.open_escrow_grant,
        lambda: {"sealed_key": E_SEALED, "kem_seed": E_KEM_SEED, **_escrow_open_args()},
    ),
    "escrow_grant_message": (v2.escrow_grant_message, _escrow_message_args),
    "escrow_proof_message": (v2.escrow_proof_message, _proof_args),
}


def _changed(value: Any) -> Any:
    if isinstance(value, bool):
        return not value
    if isinstance(value, int):
        return value + 1
    if isinstance(value, str):
        # Keeps a UUID a UUID, so the change reaches the message itself.
        return value[:-1] + ("0" if value[-1] != "0" else "1")
    flipped = bytearray(value)
    flipped[len(flipped) // 2] ^= 1
    return bytes(flipped)


def _outcome(function: Callable[..., Any], arguments: dict[str, Any]) -> Any:
    try:
        return ("value", function(**arguments))
    except crypto.VaultCryptoError:
        return ("refused", None)


@pytest.mark.parametrize(
    "name,argument",
    [(name, argument) for name, (_, build) in FUNCTIONS.items() for argument in build()],
)
def test_each_input_changes_the_result_or_is_refused(name: str, argument: str) -> None:
    function, build = FUNCTIONS[name]
    arguments = build()
    original = function(**arguments)
    arguments[argument] = _changed(arguments[argument])
    assert _outcome(function, arguments) != ("value", original)


FIXED_LENGTH = {
    "signing_seed", "encryption_secret_key", "fingerprint", "kem_public_key", "dsa_public_key",
    "record_fingerprint", "vault_key", "previous_vault_key", "commitment",
    "prev_hash", "recipient_fingerprint", "recipient_keys_fingerprint", "sealed_key", "recipient_kem_seed",
    "key", "item_key", "nonce", "wrapped_item_key", "ciphertext_sha256", "sig_public_key", "enc_public_key",
    "device_nonce", "identity_fingerprint", "approver_nonce", "device_kem_public_key", "device_kem_seed",
    "sealed_bundle", "recovery_key", "proof_public_key", "kem_seed", "identity_keys_fingerprint",
    "challenge",
}


@pytest.mark.parametrize(
    "name,argument",
    [
        (name, argument)
        for name, (_, build) in FUNCTIONS.items()
        for argument in build()
        if argument in FIXED_LENGTH
    ],
)
@pytest.mark.parametrize("extra", [-1, 1])
def test_wrong_lengths_are_refused(name: str, argument: str, extra: int) -> None:
    function, build = FUNCTIONS[name]
    arguments = build()
    value = arguments[argument]
    arguments[argument] = value[:-1] if extra < 0 else value + b"\0"
    with pytest.raises(crypto.VaultCryptoError) as refusal:
        function(**arguments)
    # Refused for its length, before any cryptography runs on it.
    assert not isinstance(refusal.value, crypto.IntegrityError)


@pytest.mark.parametrize("extra", [-1, 1])
def test_signature_or_signing_key_of_wrong_length_does_not_verify(extra: int) -> None:
    for argument in ("signature", "dsa_signature", "identity_sig_public_key"):
        record = _keys_record()
        record[argument] = record[argument][:-1] if extra < 0 else record[argument] + b"\0"
        assert not v2.verify_keys_record(**record)


UUID_ARGUMENTS = [
    (name, argument)
    for name, (_, build) in FUNCTIONS.items()
    for argument, value in build().items()
    if isinstance(value, str) and re.fullmatch(r"[0-9a-f-]{36}", value)
]


@pytest.mark.parametrize("name,argument", UUID_ARGUMENTS)
def test_identifiers_must_be_lowercase_uuids(name: str, argument: str) -> None:
    function, build = FUNCTIONS[name]
    good = build()[argument]
    for value in ("A" + good[1:], good.replace("-", ""), good + "\n", "", 7):
        with pytest.raises(crypto.VaultCryptoError) as refusal:
            function(**{**build(), argument: value})
        assert not isinstance(refusal.value, crypto.IntegrityError)


ALL_ARGUMENTS = [(name, argument) for name, (_, build) in FUNCTIONS.items() for argument in build()]


@pytest.mark.parametrize("name,argument", ALL_ARGUMENTS)
def test_a_value_of_the_wrong_type_is_a_vault_error(name: str, argument: str) -> None:
    function, build = FUNCTIONS[name]
    original = build()[argument]
    wrong: list[object] = [[0] * 32, 3.5]
    if argument != "nonce":  # None asks for a random nonce
        wrong.append(None)
    if isinstance(original, str):
        wrong += [b"team:x", 7, "team:\ud800"]
    elif isinstance(original, bytes):
        wrong += ["x" * len(original), len(original)]
    for value in wrong:
        with pytest.raises(crypto.VaultCryptoError):
            function(**{**build(), argument: value})


@pytest.mark.parametrize("value", [None, b"SVTR2-AAAAA", 5])
def test_recovery_key_text_and_bytes_are_type_checked(value: object) -> None:
    with pytest.raises(crypto.VaultCryptoError):
        v2.parse_vault_recovery_key(value)
    if value != b"SVTR2-AAAAA":
        with pytest.raises(crypto.VaultCryptoError):
            v2.format_vault_recovery_key(value)
    with pytest.raises(crypto.VaultCryptoError):
        v2.decode_pins(value if value is None or isinstance(value, int) else "pins")


@pytest.mark.parametrize("prefix", ["SVRK1", "SVTR1", "SVTR2"])
def test_a_very_long_recovery_key_is_refused_before_decoding(
    monkeypatch: pytest.MonkeyPatch, prefix: str
) -> None:
    shown = crypto.format_recovery_key(bytes(32), prefix)
    spaced = "  " + shown.replace("-", " - ").replace(" - ", "-", 1) + "\n"
    assert crypto.parse_recovery_key(spaced, prefix) == bytes(32)

    def decoding(*_args: object, **_kwargs: object) -> bytes:
        raise AssertionError("decoded a text that is too long")

    monkeypatch.setattr(crypto, "crockford_decode", decoding)
    with pytest.raises(crypto.VaultCryptoError, match="invalid length"):
        crypto.parse_recovery_key(prefix + "-" + "0" * 196, prefix)


def test_values_without_a_given_nonce_never_repeat_it() -> None:
    wrap = {"key": raw(RECORD["wrap_key_hex"]), "item_key": raw(ITEM["item_key_hex"]), **_item_bindings()}
    pins = (raw(DEVICE["pins_key_hex"]), raw(DEVICE["pins_plain_hex"]), raw(DEVICE["pins_aad_hex"]))
    for first, second in (
        (v2.wrap_item_key(**wrap), v2.wrap_item_key(**wrap)),
        (v2.seal_pins(*pins), v2.seal_pins(*pins)),
    ):
        assert first[1:25] != second[1:25]


def test_decode_pins_has_its_own_size_limit() -> None:
    with pytest.raises(crypto.VaultCryptoError, match="size"):
        v2.decode_pins(bytes(v2.MAX_PINS_PLAIN_BYTES + 1))


@pytest.mark.parametrize("aad", [b"", None])
def test_pins_are_never_sealed_without_context(aad: object) -> None:
    key = raw(DEVICE["pins_key_hex"])
    for call in (
        lambda: v2.seal_pins(key, b"pins", aad),
        lambda: v2.open_pins(key, raw(DEVICE["pins_blob_hex"]), aad),
    ):
        with pytest.raises(crypto.VaultCryptoError, match="context") as refusal:
            call()
        # Refused as missing context, before any decryption.
        assert not isinstance(refusal.value, crypto.IntegrityError)


# --- Sealing and moving values -------------------------------------------------


def test_sealing_functions_bind_their_arguments() -> None:
    grant_args = {k: v for k, v in _grant_open_args().items() if k != "commitment"}
    sealed = v2.seal_grant(VAULT_KEY, KEM_PK, **grant_args)
    assert len(sealed) == v2.SEALED_VAULT_KEY_BYTES == 1714
    assert v2.open_grant(sealed, KEM_SEED, **_grant_open_args()) == VAULT_KEY
    assert sealed != v2.seal_grant(VAULT_KEY, KEM_PK, **grant_args)

    bundle = v2.seal_bundle(BUNDLE, D_KEM, **_bundle_args())
    assert len(bundle) == v2.SEALED_BUNDLE_BYTES == 1751
    assert v2.open_bundle(bundle, D_KEM_SEED, **_bundle_args()) == BUNDLE

    escrow_args = {k: v for k, v in _escrow_open_args().items() if k != "commitment"}
    escrow = v2.seal_escrow_grant(VAULT_KEY, E_PK, **escrow_args)
    assert len(escrow) == 1714
    assert v2.open_escrow_grant(escrow, E_KEM_SEED, **_escrow_open_args()) == VAULT_KEY
    for short in (VAULT_KEY[:-1], VAULT_KEY + b"\0"):
        with pytest.raises(crypto.VaultCryptoError):
            v2.seal_grant(short, KEM_PK, **grant_args)
        with pytest.raises(crypto.VaultCryptoError):
            v2.seal_escrow_grant(short, E_PK, **escrow_args)
    with pytest.raises(crypto.VaultCryptoError):
        v2.seal_bundle(BUNDLE[:-1], D_KEM, **_bundle_args())


@pytest.mark.parametrize(
    "change",
    [
        {"vault_id": OTHER_ID},
        {"scope": "user:4242"},
        {"version": VERSION + 1},
        {"recipient_identity_id": BOB["identity_id"]},
        {"recipient_keys_fingerprint": H(b"other keys")},
    ],
)
def test_a_grant_moved_elsewhere_does_not_open(change: dict[str, Any]) -> None:
    # The commitment is recomputed for the new place, so the seal itself must refuse.
    args = {**_grant_open_args(), **change}
    args["commitment"] = v2.key_commitment(VAULT_KEY, args["vault_id"], args["scope"], args["version"])
    with pytest.raises(crypto.IntegrityError, match="sealed value"):
        v2.open_grant(SEALED_KEY, KEM_SEED, **args)


@pytest.mark.parametrize(
    "change", [{"vault_id": OTHER_ID}, {"version": VERSION + 1}, {"escrow_id": OTHER_ID}]
)
def test_a_recovery_key_grant_moved_elsewhere_does_not_open(change: dict[str, Any]) -> None:
    args = {**_escrow_open_args(), **change}
    args["commitment"] = v2.key_commitment(VAULT_KEY, args["vault_id"], args["scope"], args["version"])
    with pytest.raises(crypto.IntegrityError, match="sealed value"):
        v2.open_escrow_grant(E_SEALED, E_KEM_SEED, **args)


def test_a_grant_and_a_recovery_key_grant_are_not_interchangeable() -> None:
    args = {k: v for k, v in _escrow_open_args().items() if k != "commitment"}
    escrow = v2.seal_escrow_grant(VAULT_KEY, KEM_PK, **{**args, "escrow_id": IDENTITY_ID})
    with pytest.raises(crypto.IntegrityError):
        v2.open_grant(escrow, KEM_SEED, **_grant_open_args())


def test_a_sealed_key_of_another_vault_key_is_refused_by_the_commitment() -> None:
    info = v2.grant_seal_info(VAULT_ID, SCOPE, VERSION, COMMITMENT, IDENTITY_ID, KEYS_FP)
    forged = hybrid_kem.seal(H(b"another vault key"), KEM_PK, info)
    with pytest.raises(crypto.IntegrityError, match="version record"):
        v2.open_grant(forged, KEM_SEED, **_grant_open_args())
    escrow_info = v2.escrow_seal_info(VAULT_ID, SCOPE, VERSION, COMMITMENT, E_ID, E_PK)
    forged = hybrid_kem.seal(H(b"another vault key"), E_PK, escrow_info)
    with pytest.raises(crypto.IntegrityError, match="version record"):
        v2.open_escrow_grant(forged, E_KEM_SEED, **_escrow_open_args())


def test_key_reuse_is_noticed() -> None:
    args = (VAULT_ID, SCOPE, VERSION, COMMITMENT)
    assert v2.reuses_key(VAULT_KEY, *args)
    assert not v2.reuses_key(H(b"previous key"), *args)


@pytest.mark.parametrize(
    "change",
    [{"vault_id": OTHER_ID}, {"item_id": OTHER_ID}, {"revision": 9}, {"key_version": 9}],
)
def test_an_item_wrap_moved_elsewhere_does_not_open(change: dict[str, Any]) -> None:
    with pytest.raises(crypto.IntegrityError):
        v2.unwrap_item_key(
            raw(RECORD["wrap_key_hex"]),
            raw(ITEM["wrapped_item_key_hex"]),
            **{**_item_bindings(), **change},
        )


@pytest.mark.parametrize(
    "change", [{"device_id": OTHER_ID}, {"identity_id": OTHER_ID}, {"user_id": USER + 1}]
)
def test_a_bundle_moved_elsewhere_does_not_open(change: dict[str, Any]) -> None:
    with pytest.raises(crypto.IntegrityError):
        v2.open_bundle(SEALED_BUNDLE, D_KEM_SEED, **{**_bundle_args(), **change})


@pytest.mark.parametrize(
    "opener",
    [
        lambda value: v2.open_grant(value, KEM_SEED, **_grant_open_args()),
        lambda value: v2.open_bundle(value, D_KEM_SEED, **_bundle_args()),
    ],
)
def test_a_value_without_the_format_byte_is_refused(opener: Callable[[bytes], bytes]) -> None:
    value = SEALED_KEY
    with pytest.raises(crypto.VaultCryptoError):
        opener(b"\x01" + value[1:])


@pytest.mark.parametrize("name", ["pins_blob_hex", "wrapped"])
def test_the_format_byte_of_symmetric_values_is_checked(name: str) -> None:
    if name == "wrapped":
        value = raw(ITEM["wrapped_item_key_hex"])
        with pytest.raises(crypto.VaultCryptoError, match="unknown format"):
            v2.unwrap_item_key(raw(RECORD["wrap_key_hex"]), b"\x01" + value[1:], **_item_bindings())
    else:
        value = raw(DEVICE[name])
        with pytest.raises(crypto.VaultCryptoError, match="unknown format"):
            v2.open_pins(raw(DEVICE["pins_key_hex"]), b"\x01" + value[1:], raw(DEVICE["pins_aad_hex"]))


# --- Pins ----------------------------------------------------------------------


def test_pins_size_limits() -> None:
    key, aad = raw(DEVICE["pins_key_hex"]), raw(DEVICE["pins_aad_hex"])
    smallest = v2.seal_pins(key, b"x", aad)
    assert len(smallest) == v2.MIN_PINS_BLOB_BYTES == 42
    largest = v2.seal_pins(key, bytes(262_144 - 41), aad)
    assert len(largest) == 262_144
    assert v2.open_pins(key, largest, aad) == bytes(262_144 - 41)
    for plain in (b"", bytes(262_144 - 40)):
        with pytest.raises(crypto.VaultCryptoError, match="size"):
            v2.seal_pins(key, plain, aad)
    for blob in (smallest[:-1], largest + b"\0"):
        with pytest.raises(crypto.VaultCryptoError, match="size"):
            v2.open_pins(key, blob, aad)


def test_empty_pins_round_trip_and_order_is_kept() -> None:
    empty = v2.Pins(exposed=True)
    assert v2.decode_pins(v2.encode_pins(empty)) == empty
    pins = _pins_from_json()
    turned = replace(pins, identities=pins.identities[::-1])
    assert v2.decode_pins(v2.encode_pins(turned)) == turned
    assert v2.encode_pins(turned) != v2.encode_pins(pins)


def test_every_truncation_and_extension_of_pins_is_refused() -> None:
    plain = raw(DEVICE["pins_plain_hex"])
    for length in range(len(plain)):
        with pytest.raises(crypto.VaultCryptoError):
            v2.decode_pins(plain[:length])
    with pytest.raises(crypto.VaultCryptoError, match="trailing"):
        v2.decode_pins(plain + b"\0")


def test_damaged_pins_never_read_as_the_original() -> None:
    plain = raw(DEVICE["pins_plain_hex"])
    original = _pins_from_json()
    for index in range(len(plain)):
        damaged = bytearray(plain)
        damaged[index] ^= 1
        try:
            assert v2.decode_pins(bytes(damaged)) != original, index
        except crypto.VaultCryptoError:
            pass


def _identity_entry(*fields: bytes, label: str = "svn-dev-pin-identity-v2") -> bytes:
    return msg(label, *fields)


def _whole(exposed: bytes = u64(0), identities=(), heads=(), cas=(), label="svn-dev-pins-v2", extra=()) -> bytes:
    return msg(label, exposed, lst(list(identities)), lst(list(heads)), lst(list(cas)), *extra)


GOOD_IDENTITY = (u64(1), bytes(32), u64(0), lst([]))
HEAD = (a(OTHER_ID), u64(1), bytes(32), u64(1))
CA = (b"team", b"user", b"host", b"", b"", lst([]))


@pytest.mark.parametrize(
    "data",
    [
        _whole(label="svn-dev-pins-v1"),
        _whole(extra=(b"",)),
        msg("svn-dev-pins-v2", u64(0), lst([]), lst([])),
        _whole(exposed=u64(2)),
        _whole(exposed=b"\x01"),
        _whole(identities=[_identity_entry(*GOOD_IDENTITY, label="svn-dev-pin-vault-v2")]),
        _whole(identities=[_identity_entry(*GOOD_IDENTITY, b"")]),
        _whole(identities=[_identity_entry(*GOOD_IDENTITY[:3])]),
        _whole(identities=[_identity_entry(u64(1), bytes(31), u64(0), lst([]))]),
        _whole(identities=[_identity_entry(u64(1), bytes(32), u64(2), lst([]))]),
        _whole(identities=[_identity_entry(u64(1), bytes(32), u64(0), lst([msg("svn-dev-pin-keys-v2", S)]))]),
        _whole(
            identities=[
                _identity_entry(u64(1), bytes(32), u64(0), lst([msg("svn-dev-pin-keys-v2", S, bytes(33))]))
            ]
        ),
        _whole(identities=[_identity_entry(u64(1), bytes(32), u64(0), lst([]) + b"\0")]),
        _whole(heads=[msg("svn-dev-pin-vault-v2", b"not-a-uuid", *HEAD[1:])]),
        _whole(heads=[msg("svn-dev-pin-vault-v2", HEAD[0], HEAD[1], bytes(31), HEAD[3])]),
        _whole(heads=[msg("svn-dev-pin-vault-v2", *HEAD[:3], u64(0))]),
        _whole(cas=[msg("svn-dev-pin-ca-v2", *CA[:5])]),
        _whole(cas=[msg("svn-dev-pin-ca-v2", b"\xff", *CA[1:])]),
        _whole(cas=[msg("svn-dev-pin-ca-v2", *CA[:3], b"\x01", b"", lst([]))]),
        msg("svn-dev-pins-v2", u64(0), b"\xff\xff\xff\xff", lst([]), lst([])),
    ],
)
def test_pins_that_are_not_exactly_the_layout_are_refused(data: bytes) -> None:
    with pytest.raises(crypto.VaultCryptoError):
        v2.decode_pins(data)


def test_the_hand_written_pins_are_otherwise_valid() -> None:
    data = _whole(
        identities=[_identity_entry(*GOOD_IDENTITY)],
        heads=[msg("svn-dev-pin-vault-v2", *HEAD)],
        cas=[msg("svn-dev-pin-ca-v2", *CA)],
    )
    assert v2.encode_pins(v2.decode_pins(data)) == data


@pytest.mark.parametrize(
    "pins",
    [
        v2.Pins(exposed=1),
        v2.Pins(False, identities=(v2.IdentityPin(1, bytes(32), 1),)),
        v2.Pins(False, identities=(v2.IdentityPin(1, bytes(31), True),)),
        v2.Pins(False, identities=(v2.IdentityPin(1, bytes(32), True, (v2.KeysPin("svn-v2", bytes(31)),)),)),
        v2.Pins(False, vault_heads=(v2.VaultHeadPin(OTHER_ID, 1, bytes(31), 1),)),
        v2.Pins(False, vault_heads=(v2.VaultHeadPin("A" + OTHER_ID[1:], 1, bytes(32), 1),)),
        v2.Pins(False, vault_heads=(v2.VaultHeadPin(OTHER_ID, 1, bytes(32), 0),)),
        v2.Pins(False, vault_heads=(v2.VaultHeadPin(OTHER_ID, 1, bytes(32), True),)),
        v2.Pins(False, ca_pins=(v2.CaPin("team", "user", "host", next_user_ca_fingerprint=""),)),
        v2.Pins(False, identities=None),
        v2.Pins(False, ca_pins=(v2.CaPin("team", "user", "host", retired_user_ca_fingerprints=None),)),
        v2.Pins(False, ca_pins=(v2.CaPin("team", "user", "host", retired_user_ca_fingerprints="abc"),)),
    ],
)
def test_invalid_pins_are_not_encoded(pins: v2.Pins) -> None:
    with pytest.raises(crypto.VaultCryptoError):
        v2.encode_pins(pins)


# --- The owner tag of a recovery key -----------------------------------------


def test_the_owner_tag_file_is_the_copied_one() -> None:
    assert hashlib.sha256(OWNER_PATH.read_bytes()).hexdigest() == OWNER_SHA256
    assert len(OWNER_CASES) == 4


@pytest.mark.parametrize("case", OWNER_CASES, ids=lambda case: case["name"])
def test_the_owner_key_and_tag_match_the_vectors(case: dict[str, Any]) -> None:
    secret, fields = raw(case["recovery_key_hex"]), _owner_fields(case)
    assert v2.recovery_owner_key(secret, case["escrow_id"]).hex() == case["owner_key_hex"]
    message = v2.recovery_owner_message(**fields)
    assert message == msg(
        "svn-tv-escrow-owner-v2", S, a(case["vault_id"]), a(case["scope"]), a(case["escrow_id"]),
        u64(case["user_id"]), a(case["identity_id"]), fields["fingerprint"], fields["keys_fingerprint"],
    )
    assert message.hex() == case["message_hex"]
    tag = v2.recovery_owner_tag(secret, **fields)
    assert tag.hex() == case["owner_tag_hex"]
    assert v2.recovery_owner_tag_verifies(secret, tag, **fields)


def test_the_owner_key_is_neither_of_the_two_seeds() -> None:
    case = OWNER_CASES[0]
    secret = raw(case["recovery_key_hex"])
    seeds = v2.recovery_key_seeds(secret, case["escrow_id"])
    assert v2.recovery_owner_key(secret, case["escrow_id"]) not in seeds


@pytest.mark.parametrize(("name", "other"), [
    ("vault_id", "11111111-1111-4111-8111-111111111111"),
    ("scope", "user:4243"),
    ("escrow_id", "22222222-2222-4222-8222-222222222222"),
    ("user_id", 4243),
    ("identity_id", "33333333-3333-4333-8333-333333333333"),
    ("fingerprint", bytes(32)),
    ("keys_fingerprint", bytes(32)),
    ("recovery_key", bytes(32)),
])
def test_a_tag_fits_no_other_value(name: str, other: Any) -> None:
    case = OWNER_CASES[0]
    secret, fields = raw(case["recovery_key_hex"]), _owner_fields(case)
    tag = raw(case["owner_tag_hex"])
    if name == "recovery_key":
        secret = other
    else:
        fields[name] = other
    assert not v2.recovery_owner_tag_verifies(secret, tag, **fields)


@pytest.mark.parametrize("length", [0, 31, 33])
def test_a_short_or_long_tag_never_verifies(length: int) -> None:
    case = OWNER_CASES[0]
    tag = (raw(case["owner_tag_hex"]) + b"\0")[:length]
    assert not v2.recovery_owner_tag_verifies(raw(case["recovery_key_hex"]), tag, **_owner_fields(case))


@pytest.mark.parametrize("case", OWNER_CASES, ids=lambda case: case["name"])
def test_the_fake_services_reading_gives_the_same_tag(case: dict[str, Any]) -> None:
    from e2e.harness.fake_cloud import vault_wire

    fields = _owner_fields(case)
    computed = vault_wire.recovery_owner_tag(
        raw(case["recovery_key_hex"]), fields["vault_id"], fields["scope"], fields["escrow_id"], fields["user_id"],
        fields["identity_id"], fields["fingerprint"], fields["keys_fingerprint"])
    assert computed.hex() == case["owner_tag_hex"]


def test_generator_check_accepts_the_owner_tag_file_and_names_a_changed_value(tmp_path: Path) -> None:
    generator = _generator()
    assert generator.check_owner() == []
    changed = json.loads(OWNER_PATH.read_text(encoding="utf-8"))
    changed["cases"][1]["owner_tag_hex"] = "00" * 32
    path = tmp_path / "owner.json"
    path.write_text(json.dumps(changed), encoding="utf-8")
    assert generator.check_owner(path) == ["earlier identity: owner_tag_hex"]


def test_second_implementation_agrees_with_the_owner_tag_file() -> None:
    assert _second_implementation("-owner", str(OWNER_PATH)).endswith("checks passed")
