"""Build the test vectors of the second vault format.

    PYTHONPATH=src python tests/tools/generate_vault_vectors_v2.py          # write the file
    PYTHONPATH=src python tests/tools/generate_vault_vectors_v2.py --check  # verify it

``--check`` also computes the cases of the owner tag's own file.  That file is
copied from the service's repository byte for byte and is never written here.

Every new key and nonce is SHA-256 of a visible label.  The identities, the
device and the format 1 records are read from the format 1 vectors.  Sealed
values and ML-DSA signatures are random: they are stored once, then checked by
opening or verifying them.  Everything else must be reproduced byte for byte.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

from servonaut.services.vault import crypto, crypto_v2, hybrid_kem


FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "vault"
V1_PATH = FIXTURES / "vault-test-vectors-v1.json"
V2_PATH = FIXTURES / "vault-test-vectors-v2.json"
OWNER_PATH = FIXTURES / "vault-recovery-owner-vectors-v2.json"

NEW_VAULT_ID = "11111111-1111-4111-8111-111111111111"
ESCROW_ID = "e1d2c3b4-a596-4877-8695-a4b3c2d1e0f9"
APPROVER_DEVICE_ID = "c2a4e6f8-1b3d-4f5a-9c7e-0a2b4c6d8e1f"

# Written by the cross-check program; this script can only keep and open it.
SECOND_IMPLEMENTATION_KEY = "sealed_key_second_implementation_hex"


def seed(label: str) -> bytes:
    return hashlib.sha256(b"svn-test-vector:" + label.encode("ascii")).digest()


def _random_value(stored: dict[str, Any], section: str, name: str, fresh) -> bytes:
    value = stored.get(section, {}).get(name)
    return fresh() if value is None else bytes.fromhex(value)


def _identity(v1: dict[str, Any], stored: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    alice, bob = v1["identity_alice"], v1["identity_bob"]
    sig_seed = bytes.fromhex(alice["sig_seed_hex"])
    enc_sk = bytes.fromhex(alice["enc_secret_key_hex"])
    fingerprint = bytes.fromhex(alice["fingerprint_hex"])
    identity_id, user_id = alice["identity_id"], alice["user_id"]
    kem_seed, dsa_seed = crypto_v2.identity_key_seeds(sig_seed, enc_sk, identity_id)
    kem_pk = hybrid_kem.public_key(kem_seed)
    dsa_pk = hybrid_kem.dsa_public_key(dsa_seed)
    keys_fp = crypto_v2.keys_fingerprint(fingerprint, kem_pk, dsa_pk)
    message = crypto_v2.keys_message(identity_id, user_id, fingerprint, kem_pk, dsa_pk)
    dsa_signature = _random_value(
        stored, "identity_keys", "dsa_signature_hex", lambda: hybrid_kem.dsa_sign(dsa_seed, message)
    )
    approval = crypto_v2.recipient_approval_message(
        v1["vault_versions"]["vault_id"], user_id, identity_id, fingerprint, keys_fp, bob["identity_id"]
    )
    section = {
        "user_id": user_id,
        "identity_id": identity_id,
        "fingerprint_hex": fingerprint.hex(),
        "ikm_hex": (sig_seed + enc_sk).hex(),
        "kem_seed_hex": kem_seed.hex(),
        "dsa_seed_hex": dsa_seed.hex(),
        "kem_public_key_hex": kem_pk.hex(),
        "dsa_public_key_hex": dsa_pk.hex(),
        "keys_fingerprint_hex": keys_fp.hex(),
        "keys_message_hex": message.hex(),
        "signature_hex": crypto.sign(sig_seed, message).hex(),
        "dsa_signature_hex": dsa_signature.hex(),
        "safety_number": crypto_v2.safety_number(fingerprint, keys_fp),
        "approval": {
            "vault_id": v1["vault_versions"]["vault_id"],
            "approver_identity_id": bob["identity_id"],
            "message_hex": approval.hex(),
            "signature_hex": crypto.sign(bytes.fromhex(bob["sig_seed_hex"]), approval).hex(),
        },
    }
    keys = {
        "sig_seed": sig_seed,
        "enc_sk": enc_sk,
        "fingerprint": fingerprint,
        "kem_seed": kem_seed,
        "kem_pk": kem_pk,
        "dsa_seed": dsa_seed,
        "dsa_pk": dsa_pk,
        "keys_fp": keys_fp,
        "message": message,
        "dsa_signature": dsa_signature,
    }
    return section, keys


def _version_record(
    vault_id: str, scope: str, version: int, vault_key: bytes, prev_hash: bytes, creator: dict[str, Any]
) -> dict[str, Any]:
    commitment = crypto_v2.key_commitment(vault_key, vault_id, scope, version)
    message = crypto_v2.version_message(
        vault_id, scope, version, commitment, prev_hash, creator["identity_id"]
    )
    signature = crypto.sign(bytes.fromhex(creator["sig_seed_hex"]), message)
    return {
        "vault_id": vault_id,
        "scope": scope,
        "version": version,
        "creator_identity_id": creator["identity_id"],
        "vault_key_hex": vault_key.hex(),
        "key_commitment_hex": commitment.hex(),
        "wrap_key_hex": crypto_v2.wrap_key(vault_key, vault_id, scope, version).hex(),
        "prev_hash_hex": prev_hash.hex(),
        "message_hex": message.hex(),
        "signature_hex": signature.hex(),
        "record_hash_hex": crypto.record_hash(message, signature).hex(),
    }


def _vault(v1: dict[str, Any]) -> dict[str, Any]:
    versions = v1["vault_versions"]
    creator = v1["identity_bob"]
    vault_id, scope = versions["vault_id"], versions["scope"]
    last_v1 = versions["v2"]
    return {
        "last_format1_record": {
            "version": 2,
            "message_hex": last_v1["message_hex"],
            "signature_hex": last_v1["signature_hex"],
            "record_hash_hex": last_v1["record_hash_hex"],
        },
        "upgraded_record": _version_record(
            vault_id, scope, 3, seed("tv3-key-v2"), bytes.fromhex(last_v1["record_hash_hex"]), creator
        ),
        "first_record": _version_record(
            NEW_VAULT_ID, scope, 1, seed("new-vault-key-v2"), crypto.ZERO_HASH, creator
        ),
    }


def _grant(
    v1: dict[str, Any], vault: dict[str, Any], keys: dict[str, Any], stored: dict[str, Any]
) -> dict[str, Any]:
    record = vault["upgraded_record"]
    alice, bob = v1["identity_alice"], v1["identity_bob"]
    vault_id, scope, version = record["vault_id"], record["scope"], record["version"]
    vault_key = bytes.fromhex(record["vault_key_hex"])
    commitment = bytes.fromhex(record["key_commitment_hex"])
    sealed = _random_value(
        stored,
        "grant",
        "sealed_key_hex",
        lambda: crypto_v2.seal_grant(
            vault_key,
            keys["kem_pk"],
            vault_id=vault_id,
            scope=scope,
            version=version,
            recipient_identity_id=alice["identity_id"],
            recipient_keys_fingerprint=keys["keys_fp"],
        ),
    )
    message = crypto_v2.grant_message(
        vault_id, scope, version, commitment, alice["user_id"], alice["identity_id"],
        keys["fingerprint"], keys["keys_fp"], sealed, bob["identity_id"],
    )
    section = {
        "version": version,
        "recipient_user_id": alice["user_id"],
        "recipient_identity_id": alice["identity_id"],
        "granter_identity_id": bob["identity_id"],
        "info_hex": crypto_v2.grant_seal_info(
            vault_id, scope, version, commitment, alice["identity_id"], keys["keys_fp"]
        ).hex(),
        "sealed_key_hex": sealed.hex(),
        "message_hex": message.hex(),
        "signature_hex": crypto.sign(bytes.fromhex(bob["sig_seed_hex"]), message).hex(),
    }
    second = stored.get("grant", {}).get(SECOND_IMPLEMENTATION_KEY)
    if second is not None:
        section[SECOND_IMPLEMENTATION_KEY] = second
    return section


def _item(v1: dict[str, Any], vault: dict[str, Any]) -> dict[str, Any]:
    item, alice = v1["item"], v1["identity_alice"]
    record = vault["upgraded_record"]
    bindings = {
        "vault_id": record["vault_id"],
        "item_id": item["item_id"],
        "revision": item["revision"],
        "key_version": record["version"],
    }
    nonce = seed("item-wrap-nonce-v2")[:24]
    wrapped = crypto_v2.wrap_item_key(
        bytes.fromhex(record["wrap_key_hex"]), bytes.fromhex(item["item_key_hex"]), nonce=nonce, **bindings
    )
    message = crypto_v2.item_wrap_message(
        wrapped_item_key=wrapped,
        ciphertext=bytes.fromhex(item["ciphertext_hex"]),
        wrapper_identity_id=alice["identity_id"],
        **bindings,
    )
    return {
        **bindings,
        "wrapper_identity_id": alice["identity_id"],
        "item_key_hex": item["item_key_hex"],
        "ciphertext_sha256_hex": item["ciphertext_sha256_hex"],
        "aad_hex": crypto_v2.item_wrap_aad(**bindings).hex(),
        "nonce_hex": nonce.hex(),
        "wrapped_item_key_hex": wrapped.hex(),
        "message_hex": message.hex(),
        "signature_hex": crypto.sign(bytes.fromhex(alice["sig_seed_hex"]), message).hex(),
    }


def _pins(v1: dict[str, Any], vault: dict[str, Any], keys: dict[str, Any]) -> crypto_v2.Pins:
    """One pin of every kind, with and without the optional values."""
    alice, bob = v1["identity_alice"], v1["identity_bob"]
    record = vault["upgraded_record"]
    return crypto_v2.Pins(
        exposed=False,
        identities=(
            crypto_v2.IdentityPin(
                alice["user_id"], keys["fingerprint"], True, (crypto_v2.KeysPin(crypto_v2.SUITE, keys["keys_fp"]),)
            ),
            crypto_v2.IdentityPin(bob["user_id"], bytes.fromhex(bob["fingerprint_hex"]), False),
        ),
        vault_heads=(
            crypto_v2.VaultHeadPin(
                record["vault_id"], record["version"], bytes.fromhex(record["record_hash_hex"]), 2
            ),
        ),
        ca_pins=(
            crypto_v2.CaPin(
                "example-team",
                "SHA256:user-ca-example",
                "SHA256:host-ca-example",
                2,
                "SHA256:next-user-ca-example",
                ("SHA256:retired-user-ca-example",),
            ),
            crypto_v2.CaPin("second-team", "SHA256:second-user-ca", "SHA256:second-host-ca"),
        ),
    )


def _pins_json(pins: crypto_v2.Pins) -> dict[str, Any]:
    return {
        "exposed": pins.exposed,
        "identities": [
            {
                "user_id": pin.user_id,
                "fingerprint_hex": pin.fingerprint.hex(),
                "current": pin.current,
                "keys": [
                    {"suite": key.suite, "keys_fingerprint_hex": key.keys_fingerprint.hex()} for key in pin.keys
                ],
            }
            for pin in pins.identities
        ],
        "vault_heads": [
            {
                "vault_id": pin.vault_id,
                "version": pin.version,
                "record_hash_hex": pin.record_hash.hex(),
                "format": pin.format,
            }
            for pin in pins.vault_heads
        ],
        "ca_pins": [
            {
                "team_slug": pin.team_slug,
                "user_ca_fingerprint": pin.user_ca_fingerprint,
                "host_ca_fingerprint": pin.host_ca_fingerprint,
                "user_ca_generation": pin.user_ca_generation,
                "next_user_ca_fingerprint": pin.next_user_ca_fingerprint,
                "retired_user_ca_fingerprints": list(pin.retired_user_ca_fingerprints),
            }
            for pin in pins.ca_pins
        ],
    }


def _device(
    v1: dict[str, Any], vault: dict[str, Any], keys: dict[str, Any], stored: dict[str, Any]
) -> dict[str, Any]:
    device, alice = v1["device_approval"], v1["identity_alice"]
    device_id, user_id, identity_id = device["device_id"], device["user_id"], alice["identity_id"]
    sig_pk = bytes.fromhex(device["device_sig_public_key_hex"])
    enc_pk = bytes.fromhex(device["device_enc_public_key_hex"])
    device_nonce = bytes.fromhex(device["device_nonce_hex"])
    approver_nonce = bytes.fromhex(device["approver_nonce_hex"])
    kem_seed = seed("device2-kem")
    kem_pk = hybrid_kem.public_key(kem_seed)
    commitment = crypto_v2.device_commitment(device_id, sig_pk, enc_pk, kem_pk, device_nonce)
    registration = crypto_v2.device_registration_message(device_id, user_id, sig_pk, enc_pk, kem_pk, commitment)
    sas_digits = crypto_v2.sas(
        device_id, keys["fingerprint"], sig_pk, enc_pk, kem_pk, device_nonce, approver_nonce
    )
    sas_message = crypto.msg(
        "svn-dev-sas-v2", crypto_v2.SUITE.encode(), device_id.encode(), keys["fingerprint"], sig_pk, enc_pk,
        kem_pk, device_nonce, approver_nonce,
    )
    endorsement = crypto_v2.endorsement_message(identity_id, user_id, device_id, sig_pk, enc_pk, kem_pk)
    bundle = bytes.fromhex(alice["bundle_hex"])
    sealed_bundle = _random_value(
        stored,
        "device",
        "sealed_bundle_hex",
        lambda: crypto_v2.seal_bundle(
            bundle, kem_pk, device_id=device_id, identity_id=identity_id, user_id=user_id
        ),
    )
    pins_key = crypto_v2.pins_key(keys["sig_seed"], keys["enc_sk"], identity_id, device_id, kem_pk)
    pins_aad = crypto_v2.pins_aad(
        identity_id, user_id, device_id, kem_pk, APPROVER_DEVICE_ID, commitment, approver_nonce, sealed_bundle
    )
    pins = _pins(v1, vault, keys)
    pins_plain = crypto_v2.encode_pins(pins)
    nonce = seed("pins-nonce-v2")[:24]
    return {
        "device_id": device_id,
        "user_id": user_id,
        "identity_id": identity_id,
        "approver_device_id": APPROVER_DEVICE_ID,
        "device_sig_public_key_hex": sig_pk.hex(),
        "device_enc_public_key_hex": enc_pk.hex(),
        "device_kem_seed_hex": kem_seed.hex(),
        "device_kem_public_key_hex": kem_pk.hex(),
        "device_nonce_hex": device_nonce.hex(),
        "approver_nonce_hex": approver_nonce.hex(),
        "identity_fingerprint_hex": keys["fingerprint"].hex(),
        "commitment_hex": commitment.hex(),
        "registration_message_hex": registration.hex(),
        "registration_signature_hex": crypto.sign(
            bytes.fromhex(device["device_sig_seed_hex"]), registration
        ).hex(),
        "sas_message_hex": sas_message.hex(),
        "sas": sas_digits,
        "endorsement_message_hex": endorsement.hex(),
        "endorsement_signature_hex": crypto.sign(keys["sig_seed"], endorsement).hex(),
        "bundle_hex": bundle.hex(),
        "bundle_info_hex": crypto_v2.bundle_seal_info(device_id, identity_id, user_id, kem_pk).hex(),
        "sealed_bundle_hex": sealed_bundle.hex(),
        "pins": _pins_json(pins),
        "pins_key_hex": pins_key.hex(),
        "pins_aad_hex": pins_aad.hex(),
        "pins_plain_hex": pins_plain.hex(),
        "pins_nonce_hex": nonce.hex(),
        "pins_blob_hex": crypto_v2.seal_pins(pins_key, pins_plain, pins_aad, nonce).hex(),
    }


def _recovery_key(
    v1: dict[str, Any], vault: dict[str, Any], keys: dict[str, Any], stored: dict[str, Any]
) -> dict[str, Any]:
    alice, owner = v1["identity_alice"], v1["identity_bob"]
    record = vault["upgraded_record"]
    vault_id, scope, version = record["vault_id"], record["scope"], record["version"]
    commitment = bytes.fromhex(record["key_commitment_hex"])
    recovery_key = seed("vault-recovery-v2")
    label = "offline recovery key"
    kem_seed, proof_seed = crypto_v2.recovery_key_seeds(recovery_key, ESCROW_ID)
    kem_pk, proof_pk = crypto_v2.recovery_public_keys(recovery_key, ESCROW_ID)
    registration = crypto_v2.escrow_message(vault_id, ESCROW_ID, label, kem_pk, proof_pk, owner["identity_id"])
    sealed = _random_value(
        stored,
        "recovery_key",
        "sealed_key_hex",
        lambda: crypto_v2.seal_escrow_grant(
            bytes.fromhex(record["vault_key_hex"]),
            kem_pk,
            vault_id=vault_id,
            scope=scope,
            version=version,
            escrow_id=ESCROW_ID,
        ),
    )
    grant = crypto_v2.escrow_grant_message(
        vault_id, scope, version, commitment, ESCROW_ID, kem_pk, sealed, owner["identity_id"]
    )
    challenge = seed("recovery-challenge-v2") + seed("recovery-challenge-v2-tail")[:8]
    proof = crypto_v2.escrow_proof_message(
        vault_id, version, ESCROW_ID, alice["user_id"], alice["identity_id"], keys["keys_fp"], challenge
    )
    owner_seed = bytes.fromhex(owner["sig_seed_hex"])
    return {
        "vault_id": vault_id,
        "escrow_id": ESCROW_ID,
        "label": label,
        "owner_identity_id": owner["identity_id"],
        "recovery_key_hex": recovery_key.hex(),
        "display": crypto_v2.format_vault_recovery_key(recovery_key),
        "kem_seed_hex": kem_seed.hex(),
        "proof_seed_hex": proof_seed.hex(),
        "kem_public_key_hex": kem_pk.hex(),
        "proof_public_key_hex": proof_pk.hex(),
        "registration_message_hex": registration.hex(),
        "registration_signature_hex": crypto.sign(owner_seed, registration).hex(),
        "info_hex": crypto_v2.escrow_seal_info(
            vault_id, scope, version, commitment, ESCROW_ID, kem_pk
        ).hex(),
        "sealed_key_hex": sealed.hex(),
        "grant_message_hex": grant.hex(),
        "grant_signature_hex": crypto.sign(owner_seed, grant).hex(),
        "user_id": alice["user_id"],
        "identity_id": alice["identity_id"],
        "keys_fingerprint_hex": keys["keys_fp"].hex(),
        "challenge_hex": challenge.hex(),
        "proof_message_hex": proof.hex(),
        "proof_signature_hex": crypto.sign(proof_seed, proof).hex(),
    }


def build(stored: dict[str, Any]) -> dict[str, Any]:
    """Recompute all vectors, taking the random values from *stored* when present."""
    v1 = json.loads(V1_PATH.read_text(encoding="utf-8"))
    identity, keys = _identity(v1, stored)
    vault = _vault(v1)
    return {
        "version": 2,
        "note": "Test vectors of the second vault format (svn-v2). All keys are public test values; "
        "nothing here is secret. Binary values are lowercase hex.",
        "seed_rule": "seed(label) = SHA-256(ascii('svn-test-vector:') || ascii(label))",
        "identity_keys": identity,
        "vault": vault,
        "grant": _grant(v1, vault, keys, stored),
        "item": _item(v1, vault),
        "device": _device(v1, vault, keys, stored),
        "recovery_key": _recovery_key(v1, vault, keys, stored),
    }


def check_random_values(vectors: dict[str, Any]) -> None:
    """Open every sealed value and verify every ML-DSA signature."""
    identity, grant = vectors["identity_keys"], vectors["grant"]
    record = vectors["vault"]["upgraded_record"]
    device, recovery = vectors["device"], vectors["recovery_key"]
    if not hybrid_kem.dsa_verify(
        bytes.fromhex(identity["dsa_public_key_hex"]),
        bytes.fromhex(identity["keys_message_hex"]),
        bytes.fromhex(identity["dsa_signature_hex"]),
    ):
        raise ValueError("stored ML-DSA signature does not verify")
    grant_bindings = {
        "vault_id": record["vault_id"],
        "scope": record["scope"],
        "version": record["version"],
        "commitment": bytes.fromhex(record["key_commitment_hex"]),
        "recipient_identity_id": grant["recipient_identity_id"],
        "recipient_keys_fingerprint": bytes.fromhex(identity["keys_fingerprint_hex"]),
    }
    for name in ("sealed_key_hex", SECOND_IMPLEMENTATION_KEY):
        if name not in grant:
            continue
        opened = crypto_v2.open_grant(
            bytes.fromhex(grant[name]), bytes.fromhex(identity["kem_seed_hex"]), **grant_bindings
        )
        if opened.hex() != record["vault_key_hex"]:
            raise ValueError(f"grant {name} holds another key")
    bundle = crypto_v2.open_bundle(
        bytes.fromhex(device["sealed_bundle_hex"]),
        bytes.fromhex(device["device_kem_seed_hex"]),
        device_id=device["device_id"],
        identity_id=device["identity_id"],
        user_id=device["user_id"],
    )
    if bundle.hex() != device["bundle_hex"]:
        raise ValueError("sealed bundle holds another value")
    opened = crypto_v2.open_escrow_grant(
        bytes.fromhex(recovery["sealed_key_hex"]),
        bytes.fromhex(recovery["kem_seed_hex"]),
        vault_id=record["vault_id"],
        scope=record["scope"],
        version=record["version"],
        commitment=bytes.fromhex(record["key_commitment_hex"]),
        escrow_id=recovery["escrow_id"],
    )
    if opened.hex() != record["vault_key_hex"]:
        raise ValueError("recovery key grant holds another key")


def differences(expected: Any, actual: Any, path: str = "") -> list[str]:
    """Name the entries that differ, without printing their values."""
    if isinstance(expected, dict) and isinstance(actual, dict):
        return [
            found
            for key in sorted(set(expected) | set(actual))
            for found in differences(expected.get(key), actual.get(key), f"{path}.{key}" if path else key)
        ]
    return [] if expected == actual else [path]


def check(path: Path = V2_PATH) -> list[str]:
    """Return what is wrong with the file at *path*; empty means it is right."""
    stored = json.loads(path.read_text(encoding="utf-8"))
    changed = differences(build(stored), stored)
    check_random_values(stored)
    return changed


def check_owner(path: Path = OWNER_PATH) -> list[str]:
    """The values of the owner tag file that the app computes differently."""
    stored = json.loads(path.read_text(encoding="utf-8"))
    wrong = [] if stored.get("cases") else ["cases"]
    for case in stored.get("cases", []):
        secret = bytes.fromhex(case["recovery_key_hex"])
        fields = {name: case[name] for name in ("vault_id", "scope", "escrow_id", "user_id", "identity_id")}
        fields["fingerprint"] = bytes.fromhex(case["fingerprint_hex"])
        fields["keys_fingerprint"] = bytes.fromhex(case["keys_fingerprint_hex"])
        computed = {
            "owner_key_hex": crypto_v2.recovery_owner_key(secret, case["escrow_id"]),
            "message_hex": crypto_v2.recovery_owner_message(**fields),
            "owner_tag_hex": crypto_v2.recovery_owner_tag(secret, **fields),
        }
        wrong += [f"{case['name']}: {name}" for name, value in computed.items() if value.hex() != case[name]]
    return wrong


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="verify the file instead of writing it")
    args = parser.parse_args(argv)
    if args.check:
        changed = check() + check_owner()
        for name in changed:
            print(f"differs: {name}")
        print("vectors are wrong" if changed else "vectors are right")
        return 1 if changed else 0
    stored = json.loads(V2_PATH.read_text(encoding="utf-8")) if V2_PATH.exists() else {}
    vectors = build(stored)
    check_random_values(vectors)
    V2_PATH.write_text(json.dumps(vectors, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {V2_PATH.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
