"""Canonical cryptography of the second Team Vault format (``svn-v2``).

Pure functions over bytes and primitive wire values: no I/O and no state.
Every message layout is literal; the position of the suite name differs
between layouts on purpose.  Fingerprints and hashes are raw bytes here.
Item contents, their AAD and signatures are those of :mod:`.crypto`.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
from dataclasses import dataclass

import nacl.bindings
import nacl.exceptions
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand

from . import hybrid_kem
from .crypto import (
    FINGERPRINT_BYTES,
    KEY_BYTES,
    NONCE_BYTES,
    IntegrityError,
    VaultCryptoError,
    format_recovery_key,
    lst,
    msg,
    parse_recovery_key,
    public_from_seed,
    sha256,
    u64,
    verify,
)


# The KEM of this suite is pinned to draft-ietf-hpke-pq-05. A later draft or an RFC
# that changes it needs a new suite name, never a silent change.
SUITE = "svn-v2"
VAULT_KEY_BYTES = 32
ITEM_KEY_BYTES = 32
IDENTITY_BUNDLE_BYTES = 69
SEALED_VAULT_KEY_BYTES = hybrid_kem.SEALED_OVERHEAD + VAULT_KEY_BYTES
SEALED_BUNDLE_BYTES = hybrid_kem.SEALED_OVERHEAD + IDENTITY_BUNDLE_BYTES
_TAG_BYTES = nacl.bindings.crypto_aead_xchacha20poly1305_ietf_ABYTES
WRAPPED_ITEM_KEY_BYTES = 1 + NONCE_BYTES + ITEM_KEY_BYTES + _TAG_BYTES
MIN_PINS_BLOB_BYTES = 1 + NONCE_BYTES + 1 + _TAG_BYTES
MAX_PINS_BLOB_BYTES = 262_144
MAX_PINS_PLAIN_BYTES = MAX_PINS_BLOB_BYTES - (MIN_PINS_BLOB_BYTES - 1)
CHALLENGE_BYTES = 40
RECOVERY_KEY_PREFIX = "SVTR2"
#: The fixed first group of every kind of recovery key: no proof that somebody kept one.
RECOVERY_KEY_PREFIXES = ("SVRK1", "SVTR1", RECOVERY_KEY_PREFIX)
_PREFIX = b"\x02"
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


# Stricter than the first format's helpers: values arrive from the service, so a
# wrong type must be a vault error like any other malformed value.
def _require_length(value: bytes, length: int, name: str) -> bytes:
    return hybrid_kem.require_bytes(value, name, length)


def _text(value: str, name: str = "text value") -> bytes:
    if not isinstance(value, str):
        raise VaultCryptoError(f"{name} must be text")
    try:
        return value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise VaultCryptoError(f"{name} is not valid text") from exc


def _uuid(value: str, name: str) -> bytes:
    if not isinstance(value, str) or not _UUID.fullmatch(value):
        raise VaultCryptoError(f"{name} must be a lowercase UUID")
    return value.encode("ascii")


def _hash32(value: bytes, name: str) -> bytes:
    return _require_length(value, FINGERPRINT_BYTES, name)


def _kem_public(value: bytes, name: str) -> bytes:
    return _require_length(value, hybrid_kem.PUBLIC_KEY_BYTES, name)


def _suite() -> bytes:
    return _text(SUITE)


def _hkdf(ikm: bytes, salt: str, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=KEY_BYTES, salt=_text(salt), info=info).derive(ikm)


def _xchacha_seal(key: bytes, plaintext: bytes, aad: bytes, nonce: bytes | None) -> bytes:
    nonce = os.urandom(NONCE_BYTES) if nonce is None else _require_length(nonce, NONCE_BYTES, "nonce")
    return _PREFIX + nonce + nacl.bindings.crypto_aead_xchacha20poly1305_ietf_encrypt(plaintext, aad, nonce, key)


def _xchacha_open(key: bytes, blob: bytes, aad: bytes, name: str) -> bytes:
    if not blob.startswith(_PREFIX):
        raise VaultCryptoError(f"{name} has an unknown format")
    nonce, ciphertext = blob[1 : 1 + NONCE_BYTES], blob[1 + NONCE_BYTES :]
    try:
        return nacl.bindings.crypto_aead_xchacha20poly1305_ietf_decrypt(ciphertext, aad, nonce, key)
    except nacl.exceptions.CryptoError as exc:
        raise IntegrityError(f"{name} authentication failed") from exc


# --- Identity keys ---------------------------------------------------------


def _identity_ikm(signing_seed: bytes, encryption_secret_key: bytes) -> bytes:
    return _require_length(signing_seed, KEY_BYTES, "signing seed") + _require_length(
        encryption_secret_key, KEY_BYTES, "X25519 secret key"
    )


def identity_key_seeds(
    signing_seed: bytes, encryption_secret_key: bytes, identity_id: str
) -> tuple[bytes, bytes]:
    """Derive ``(kem_seed, dsa_seed)`` from the identity bundle's two secrets."""
    ikm = _identity_ikm(signing_seed, encryption_secret_key)
    _uuid(identity_id, "identity id")
    return (
        _hkdf(ikm, identity_id, b"svn-vi-kem-seed-v2"),
        _hkdf(ikm, identity_id, b"svn-vi-dsa-seed-v2"),
    )


def keys_fingerprint(fingerprint: bytes, kem_public_key: bytes, dsa_public_key: bytes) -> bytes:
    return sha256(
        msg(
            "svn-vi-keys-fp-v2",
            _hash32(fingerprint, "identity fingerprint"),
            _suite(),
            _kem_public(kem_public_key, "identity KEM public key"),
            _require_length(dsa_public_key, hybrid_kem.DSA_PUBLIC_KEY_BYTES, "identity ML-DSA public key"),
        )
    )


def keys_message(
    identity_id: str, user_id: int, fingerprint: bytes, kem_public_key: bytes, dsa_public_key: bytes
) -> bytes:
    """The identity keys record, signed by both the Ed25519 and the ML-DSA key."""
    return msg(
        "svn-vi-keys-v2",
        _uuid(identity_id, "identity id"),
        u64(user_id),
        _hash32(fingerprint, "identity fingerprint"),
        _suite(),
        _kem_public(kem_public_key, "identity KEM public key"),
        _require_length(dsa_public_key, hybrid_kem.DSA_PUBLIC_KEY_BYTES, "identity ML-DSA public key"),
    )


def verify_keys_record(
    *,
    identity_sig_public_key: bytes,
    identity_id: str,
    user_id: int,
    fingerprint: bytes,
    kem_public_key: bytes,
    dsa_public_key: bytes,
    record_fingerprint: bytes,
    signature: bytes,
    dsa_signature: bytes,
) -> bool:
    """Check a published record against the identity's pinned signing key.

    The caller passes the pinned signing key and fingerprint and the verified
    identity, checks that the record names this suite, and refuses a changed or
    older record.  A library without ML-DSA raises: the record is unverified.
    """
    identity_sig_public_key = hybrid_kem.require_bytes(identity_sig_public_key, "identity signing key")
    signature = hybrid_kem.require_bytes(signature, "signature")
    dsa_signature = hybrid_kem.require_bytes(dsa_signature, "ML-DSA signature")
    message = keys_message(identity_id, user_id, fingerprint, kem_public_key, dsa_public_key)
    expected = keys_fingerprint(fingerprint, kem_public_key, dsa_public_key)
    return (
        hmac.compare_digest(expected, _hash32(record_fingerprint, "keys fingerprint"))
        and verify(identity_sig_public_key, message, signature)
        and hybrid_kem.dsa_verify(dsa_public_key, message, dsa_signature)
    )


def safety_number(fingerprint: bytes, record_fingerprint: bytes) -> str:
    """Format the 12 five-digit groups of an identity that has a keys record."""
    message = msg(
        "svn-vi-sn-v2",
        _hash32(fingerprint, "identity fingerprint"),
        _hash32(record_fingerprint, "keys fingerprint"),
    )
    digest = hashlib.sha512(message).digest()[:60]
    return " ".join(
        f"{int.from_bytes(digest[index : index + 5], 'big') % 100_000:05d}" for index in range(0, 60, 5)
    )


def recipient_approval_message(
    vault_id: str,
    recipient_user_id: int,
    recipient_identity_id: str,
    recipient_fingerprint: bytes,
    recipient_keys_fingerprint: bytes,
    approver_identity_id: str,
) -> bytes:
    return msg(
        "svn-vi-approve-v2",
        _suite(),
        _uuid(vault_id, "vault id"),
        u64(recipient_user_id),
        _uuid(recipient_identity_id, "recipient identity id"),
        _hash32(recipient_fingerprint, "recipient fingerprint"),
        _hash32(recipient_keys_fingerprint, "recipient keys fingerprint"),
        _uuid(approver_identity_id, "approver identity id"),
    )


# --- Vault key and version record ------------------------------------------


def _context(vault_id: str, scope: str, version: int) -> tuple[bytes, bytes, bytes, bytes]:
    return _uuid(vault_id, "vault id"), _text(scope), u64(version), _suite()


def _expand(vault_key: bytes, info: bytes) -> bytes:
    # Expand only: the vault key is already a uniformly random pseudorandom key.
    return HKDFExpand(algorithm=hashes.SHA256(), length=KEY_BYTES, info=info).derive(
        _require_length(vault_key, VAULT_KEY_BYTES, "vault key")
    )


def key_commitment(vault_key: bytes, vault_id: str, scope: str, version: int) -> bytes:
    return _expand(vault_key, msg("svn-tv-key-commitment-v2", *_context(vault_id, scope, version)))


def wrap_key(vault_key: bytes, vault_id: str, scope: str, version: int) -> bytes:
    """The key that wraps the item keys written under this vault version."""
    return _expand(vault_key, msg("svn-tv-wrap-key-v2", *_context(vault_id, scope, version)))


def check_vault_key(vault_key: bytes, vault_id: str, scope: str, version: int, commitment: bytes) -> None:
    """Refuse a key that does not match the signed commitment of its version."""
    actual = key_commitment(vault_key, vault_id, scope, version)
    if not hmac.compare_digest(actual, _hash32(commitment, "key commitment")):
        raise IntegrityError("vault key does not match its version record")


def reuses_key(previous_vault_key: bytes, vault_id: str, scope: str, version: int, commitment: bytes) -> bool:
    """Whether a new version commits to the previous version's key.

    The commitment comes from a verified record.  Call this at every rotation
    and at the upgrade, and treat True as an alarm.
    """
    actual = key_commitment(previous_vault_key, vault_id, scope, version)
    return hmac.compare_digest(actual, _hash32(commitment, "key commitment"))


def version_message(
    vault_id: str, scope: str, version: int, commitment: bytes, prev_hash: bytes, creator_identity_id: str
) -> bytes:
    """A version record; it is hashed with :func:`.crypto.record_hash` like the first format.

    Signature, pinned creator, version order, previous hash and no step back in
    format are the caller's to check over the whole chain.
    """
    return msg(
        "svn-tv-version-v2",
        _uuid(vault_id, "vault id"),
        _text(scope),
        u64(version),
        _suite(),
        _hash32(commitment, "key commitment"),
        _hash32(prev_hash, "previous record hash"),
        _uuid(creator_identity_id, "creator identity id"),
    )


# --- Grants ----------------------------------------------------------------


def grant_seal_info(
    vault_id: str,
    scope: str,
    version: int,
    commitment: bytes,
    recipient_identity_id: str,
    recipient_keys_fingerprint: bytes,
) -> bytes:
    return msg(
        "svn-tv-grant-seal-v2",
        _suite(),
        _uuid(vault_id, "vault id"),
        _text(scope),
        u64(version),
        _hash32(commitment, "key commitment"),
        _uuid(recipient_identity_id, "recipient identity id"),
        _hash32(recipient_keys_fingerprint, "recipient keys fingerprint"),
    )


def seal_grant(
    vault_key: bytes,
    recipient_kem_public_key: bytes,
    *,
    vault_id: str,
    scope: str,
    version: int,
    recipient_identity_id: str,
    recipient_keys_fingerprint: bytes,
) -> bytes:
    commitment = key_commitment(vault_key, vault_id, scope, version)
    info = grant_seal_info(
        vault_id, scope, version, commitment, recipient_identity_id, recipient_keys_fingerprint
    )
    return hybrid_kem.seal(vault_key, recipient_kem_public_key, info)


def open_grant(
    sealed_key: bytes,
    recipient_kem_seed: bytes,
    *,
    vault_id: str,
    scope: str,
    version: int,
    commitment: bytes,
    recipient_identity_id: str,
    recipient_keys_fingerprint: bytes,
) -> bytes:
    """Open a grant and check the key against the verified version record.

    The caller first verifies the grant signature against a pinned granter who
    may grant, takes the commitment from a verified version record and passes
    its own identity values, never ones taken from the service.
    """
    info = grant_seal_info(
        vault_id, scope, version, commitment, recipient_identity_id, recipient_keys_fingerprint
    )
    vault_key = hybrid_kem.open_sealed(sealed_key, recipient_kem_seed, info, VAULT_KEY_BYTES)
    check_vault_key(vault_key, vault_id, scope, version, commitment)
    return vault_key


def grant_message(
    vault_id: str,
    scope: str,
    version: int,
    commitment: bytes,
    recipient_user_id: int,
    recipient_identity_id: str,
    recipient_fingerprint: bytes,
    recipient_keys_fingerprint: bytes,
    sealed_key: bytes,
    granter_identity_id: str,
) -> bytes:
    return msg(
        "svn-tv-grant-v2",
        _uuid(vault_id, "vault id"),
        _text(scope),
        u64(version),
        _suite(),
        _hash32(commitment, "key commitment"),
        u64(recipient_user_id),
        _uuid(recipient_identity_id, "recipient identity id"),
        _hash32(recipient_fingerprint, "recipient fingerprint"),
        _hash32(recipient_keys_fingerprint, "recipient keys fingerprint"),
        sha256(_require_length(sealed_key, SEALED_VAULT_KEY_BYTES, "sealed vault key")),
        _uuid(granter_identity_id, "granter identity id"),
    )


# --- Items -----------------------------------------------------------------


def item_wrap_aad(vault_id: str, item_id: str, revision: int, key_version: int) -> bytes:
    return msg(
        "svn-vault-item-wrap-aad-v2",
        _suite(),
        _uuid(vault_id, "vault id"),
        _uuid(item_id, "item id"),
        u64(revision),
        u64(key_version),
    )


def wrap_item_key(
    key: bytes,
    item_key: bytes,
    *,
    vault_id: str,
    item_id: str,
    revision: int,
    key_version: int,
    nonce: bytes | None = None,
) -> bytes:
    """Wrap an item key under the wrap key of version *key_version*."""
    return _xchacha_seal(
        _require_length(key, KEY_BYTES, "wrap key"),
        _require_length(item_key, ITEM_KEY_BYTES, "item key"),
        item_wrap_aad(vault_id, item_id, revision, key_version),
        nonce,
    )


def unwrap_item_key(
    key: bytes, wrapped_item_key: bytes, *, vault_id: str, item_id: str, revision: int, key_version: int
) -> bytes:
    """Unwrap an item key with the wrap key of *key_version*.

    The caller first verifies the item's wrap signature and that this vault may
    still be read under that key version.
    """
    blob = _require_length(wrapped_item_key, WRAPPED_ITEM_KEY_BYTES, "wrapped item key")
    return _xchacha_open(
        _require_length(key, KEY_BYTES, "wrap key"),
        blob,
        item_wrap_aad(vault_id, item_id, revision, key_version),
        "wrapped item key",
    )


def item_wrap_message(
    vault_id: str,
    item_id: str,
    revision: int,
    key_version: int,
    wrapped_item_key: bytes,
    ciphertext: bytes,
    wrapper_identity_id: str,
) -> bytes:
    return item_wrap_message_from_hash(
        vault_id,
        item_id,
        revision,
        key_version,
        wrapped_item_key,
        sha256(hybrid_kem.require_bytes(ciphertext, "item ciphertext")),
        wrapper_identity_id,
    )


def item_wrap_message_from_hash(
    vault_id: str,
    item_id: str,
    revision: int,
    key_version: int,
    wrapped_item_key: bytes,
    ciphertext_sha256: bytes,
    wrapper_identity_id: str,
) -> bytes:
    """Build an item-wrap message from list-safe ciphertext metadata."""
    return msg(
        "svn-vault-item-wrap-v2",
        _suite(),
        _uuid(vault_id, "vault id"),
        _uuid(item_id, "item id"),
        u64(revision),
        u64(key_version),
        sha256(_require_length(wrapped_item_key, WRAPPED_ITEM_KEY_BYTES, "wrapped item key")),
        _hash32(ciphertext_sha256, "item ciphertext hash"),
        _uuid(wrapper_identity_id, "wrapper identity id"),
    )


# --- Device registration and approval --------------------------------------


def _device_keys(sig_public_key: bytes, enc_public_key: bytes, kem_public_key: bytes) -> tuple[bytes, bytes, bytes]:
    return (
        _require_length(sig_public_key, KEY_BYTES, "device signing public key"),
        _require_length(enc_public_key, KEY_BYTES, "device encryption public key"),
        _kem_public(kem_public_key, "device KEM public key"),
    )


def device_commitment(
    device_id: str, sig_public_key: bytes, enc_public_key: bytes, kem_public_key: bytes, device_nonce: bytes
) -> bytes:
    return sha256(
        msg(
            "svn-dev-commit-v2",
            _suite(),
            _uuid(device_id, "device id"),
            *_device_keys(sig_public_key, enc_public_key, kem_public_key),
            _require_length(device_nonce, 32, "device nonce"),
        )
    )


def device_registration_message(
    device_id: str,
    user_id: int,
    sig_public_key: bytes,
    enc_public_key: bytes,
    kem_public_key: bytes,
    commitment: bytes,
) -> bytes:
    return msg(
        "svn-dev-reg-v2",
        _suite(),
        _uuid(device_id, "device id"),
        u64(user_id),
        *_device_keys(sig_public_key, enc_public_key, kem_public_key),
        _hash32(commitment, "device commitment"),
    )


def sas(
    device_id: str,
    identity_fingerprint: bytes,
    sig_public_key: bytes,
    enc_public_key: bytes,
    kem_public_key: bytes,
    device_nonce: bytes,
    approver_nonce: bytes,
) -> str:
    """The six digits both computers show during an approval."""
    digest = sha256(
        msg(
            "svn-dev-sas-v2",
            _suite(),
            _uuid(device_id, "device id"),
            _hash32(identity_fingerprint, "identity fingerprint"),
            *_device_keys(sig_public_key, enc_public_key, kem_public_key),
            _require_length(device_nonce, 32, "device nonce"),
            _require_length(approver_nonce, 32, "approver nonce"),
        )
    )
    digits = f"{int.from_bytes(digest[:4], 'big') % 1_000_000:06d}"
    return digits[:3] + " " + digits[3:]


def endorsement_message(
    identity_id: str,
    user_id: int,
    device_id: str,
    sig_public_key: bytes,
    enc_public_key: bytes,
    kem_public_key: bytes,
) -> bytes:
    return msg(
        "svn-dev-endorse-v2",
        _suite(),
        _uuid(identity_id, "identity id"),
        u64(user_id),
        _uuid(device_id, "device id"),
        *_device_keys(sig_public_key, enc_public_key, kem_public_key),
    )


def bundle_seal_info(device_id: str, identity_id: str, user_id: int, device_kem_public_key: bytes) -> bytes:
    return msg(
        "svn-dev-bundle-seal-v2",
        _suite(),
        _uuid(device_id, "device id"),
        _uuid(identity_id, "identity id"),
        u64(user_id),
        sha256(_kem_public(device_kem_public_key, "device KEM public key")),
    )


def seal_bundle(
    bundle: bytes, device_kem_public_key: bytes, *, device_id: str, identity_id: str, user_id: int
) -> bytes:
    bundle = _require_length(bundle, IDENTITY_BUNDLE_BYTES, "identity bundle")
    info = bundle_seal_info(device_id, identity_id, user_id, device_kem_public_key)
    return hybrid_kem.seal(bundle, device_kem_public_key, info)


def open_bundle(
    sealed_bundle: bytes, device_kem_seed: bytes, *, device_id: str, identity_id: str, user_id: int
) -> bytes:
    """Open the identity bundle sealed to this device.

    Opening proves no sender.  The caller decodes the bundle, recomputes the
    fingerprint, compares it with the one shown during the approval and checks
    the identity's self-signature before using it.
    """
    info = bundle_seal_info(device_id, identity_id, user_id, hybrid_kem.public_key(device_kem_seed))
    return hybrid_kem.open_sealed(sealed_bundle, device_kem_seed, info, IDENTITY_BUNDLE_BYTES)


# --- Pins handed to a new device -------------------------------------------


@dataclass(frozen=True)
class KeysPin:
    suite: str
    keys_fingerprint: bytes


@dataclass(frozen=True)
class IdentityPin:
    user_id: int
    fingerprint: bytes
    current: bool
    keys: tuple[KeysPin, ...] = ()


@dataclass(frozen=True)
class VaultHeadPin:
    vault_id: str
    version: int
    record_hash: bytes
    format: int


@dataclass(frozen=True)
class CaPin:
    team_slug: str
    user_ca_fingerprint: str
    host_ca_fingerprint: str
    user_ca_generation: int | None = None
    next_user_ca_fingerprint: str | None = None
    retired_user_ca_fingerprints: tuple[str, ...] = ()


@dataclass(frozen=True)
class Pins:
    exposed: bool
    identities: tuple[IdentityPin, ...] = ()
    vault_heads: tuple[VaultHeadPin, ...] = ()
    ca_pins: tuple[CaPin, ...] = ()


def pins_key(
    signing_seed: bytes,
    encryption_secret_key: bytes,
    identity_id: str,
    device_id: str,
    device_kem_public_key: bytes,
) -> bytes:
    """Only a holder of the identity bundle can make this key."""
    ikm = _identity_ikm(signing_seed, encryption_secret_key)
    _uuid(identity_id, "identity id")
    info = msg(
        "svn-dev-pins-key-v2",
        _suite(),
        _uuid(device_id, "device id"),
        sha256(_kem_public(device_kem_public_key, "device KEM public key")),
    )
    return _hkdf(ikm, identity_id, info)


def pins_aad(
    identity_id: str,
    user_id: int,
    device_id: str,
    device_kem_public_key: bytes,
    approver_device_id: str,
    commitment: bytes,
    approver_nonce: bytes,
    sealed_bundle: bytes,
) -> bytes:
    return msg(
        "svn-dev-pins-aad-v2",
        _suite(),
        _uuid(identity_id, "identity id"),
        u64(user_id),
        _uuid(device_id, "device id"),
        sha256(_kem_public(device_kem_public_key, "device KEM public key")),
        _uuid(approver_device_id, "approver device id"),
        _hash32(commitment, "device commitment"),
        _require_length(approver_nonce, 32, "approver nonce"),
        sha256(_require_length(sealed_bundle, SEALED_BUNDLE_BYTES, "sealed bundle")),
    )


def seal_pins(key: bytes, pins_plain: bytes, aad: bytes, nonce: bytes | None = None) -> bytes:
    pins_plain = hybrid_kem.require_bytes(pins_plain, "pins")
    if not pins_plain or len(pins_plain) > MAX_PINS_PLAIN_BYTES:
        raise VaultCryptoError("pins do not fit the allowed size")
    aad = hybrid_kem.require_context(aad, "pins context")
    return _xchacha_seal(_require_length(key, KEY_BYTES, "pins key"), pins_plain, aad, nonce)


def open_pins(key: bytes, pins_blob: bytes, aad: bytes) -> bytes:
    """Open the pins with the key and context built from the caller's own values.

    If this fails, the caller stores nothing and revokes the device.
    """
    pins_blob = hybrid_kem.require_bytes(pins_blob, "pins")
    aad = hybrid_kem.require_context(aad, "pins context")
    if not MIN_PINS_BLOB_BYTES <= len(pins_blob) <= MAX_PINS_BLOB_BYTES:
        raise VaultCryptoError("pins do not fit the allowed size")
    return _xchacha_open(_require_length(key, KEY_BYTES, "pins key"), pins_blob, aad, "pins")


def _flag(value: bool, name: str) -> bytes:
    if not isinstance(value, bool):
        raise VaultCryptoError(f"{name} must be true or false")
    return u64(int(value))


def _vault_format(value: int) -> bytes:
    # A format newer than this version knows is carried on as it is.
    if type(value) is not int or value < 1:
        raise VaultCryptoError("vault format must be a positive number")
    return u64(value)


def _optional_text(value: str | None, name: str) -> bytes:
    if value == "":
        raise VaultCryptoError(f"{name} must not be empty")
    return b"" if value is None else _text(value)


def _entries(value: tuple, name: str) -> tuple:
    # A str would pass as a sequence of its characters.
    if not isinstance(value, (tuple, list)):
        raise VaultCryptoError(f"{name} must be a list")
    return value


def _encode_identity_pin(pin: IdentityPin) -> bytes:
    keys = [
        msg("svn-dev-pin-keys-v2", _text(key.suite), _hash32(key.keys_fingerprint, "keys fingerprint"))
        for key in _entries(pin.keys, "identity keys")
    ]
    return msg(
        "svn-dev-pin-identity-v2",
        u64(pin.user_id),
        _hash32(pin.fingerprint, "identity fingerprint"),
        _flag(pin.current, "current"),
        lst(keys),
    )


def _encode_vault_head(pin: VaultHeadPin) -> bytes:
    return msg(
        "svn-dev-pin-vault-v2",
        _uuid(pin.vault_id, "vault id"),
        u64(pin.version),
        _hash32(pin.record_hash, "record hash"),
        _vault_format(pin.format),
    )


def _encode_ca_pin(pin: CaPin) -> bytes:
    generation = b"" if pin.user_ca_generation is None else u64(pin.user_ca_generation)
    return msg(
        "svn-dev-pin-ca-v2",
        _text(pin.team_slug),
        _text(pin.user_ca_fingerprint),
        _text(pin.host_ca_fingerprint),
        generation,
        _optional_text(pin.next_user_ca_fingerprint, "next user CA fingerprint"),
        lst([_text(value) for value in _entries(pin.retired_user_ca_fingerprints, "retired CA fingerprints")]),
    )


def encode_pins(pins: Pins) -> bytes:
    """Build the pins plaintext, keeping the caller's order."""
    return msg(
        "svn-dev-pins-v2",
        _flag(pins.exposed, "exposed"),
        lst([_encode_identity_pin(pin) for pin in _entries(pins.identities, "identity pins")]),
        lst([_encode_vault_head(pin) for pin in _entries(pins.vault_heads, "vault heads")]),
        lst([_encode_ca_pin(pin) for pin in _entries(pins.ca_pins, "CA pins")]),
    )


class _Reader:
    """Read length-prefixed values, refusing truncated and left-over bytes."""

    def __init__(self, data: bytes) -> None:
        self._data = data
        self._offset = 0

    def take(self, length: int) -> bytes:
        end = self._offset + length
        if end > len(self._data):
            raise VaultCryptoError("pins are truncated")
        value = self._data[self._offset : end]
        self._offset = end
        return value

    def u32(self) -> int:
        return int.from_bytes(self.take(4), "big")

    def value(self) -> bytes:
        return self.take(self.u32())

    def finish(self) -> None:
        if self._offset != len(self._data):
            raise VaultCryptoError("pins have unexpected trailing bytes")


def _parse_message(data: bytes, domain: str, field_count: int) -> list[bytes]:
    reader = _Reader(data)
    if reader.value() != domain.encode("ascii"):
        raise VaultCryptoError("pins have an unknown label")
    fields = [reader.value() for _ in range(field_count)]
    reader.finish()
    return fields


def _parse_list(data: bytes) -> list[bytes]:
    reader = _Reader(data)
    # A false count ends at the first missing entry; nothing is allocated up front.
    entries = [reader.value() for _ in range(reader.u32())]
    reader.finish()
    return entries


def _parse_u64(value: bytes) -> int:
    return int.from_bytes(_require_length(value, 8, "pinned number"), "big")


def _parse_flag(value: bytes) -> bool:
    number = _parse_u64(value)
    if number not in (0, 1):
        raise VaultCryptoError("pins have an invalid flag")
    return number == 1


def _parse_text(value: bytes) -> str:
    try:
        return value.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise VaultCryptoError("pins hold text that is not UTF-8") from exc


def _parse_uuid(value: bytes) -> str:
    text = _parse_text(value)
    _uuid(text, "pinned id")
    return text


def _decode_keys_pin(data: bytes) -> KeysPin:
    suite, fingerprint = _parse_message(data, "svn-dev-pin-keys-v2", 2)
    return KeysPin(_parse_text(suite), _hash32(fingerprint, "keys fingerprint"))


def _decode_identity_pin(data: bytes) -> IdentityPin:
    user_id, fingerprint, current, keys = _parse_message(data, "svn-dev-pin-identity-v2", 4)
    return IdentityPin(
        _parse_u64(user_id),
        _hash32(fingerprint, "identity fingerprint"),
        _parse_flag(current),
        tuple(_decode_keys_pin(entry) for entry in _parse_list(keys)),
    )


def _decode_vault_head(data: bytes) -> VaultHeadPin:
    vault_id, version, record_hash, vault_format = _parse_message(data, "svn-dev-pin-vault-v2", 4)
    number = _parse_u64(vault_format)
    _vault_format(number)
    return VaultHeadPin(
        _parse_uuid(vault_id), _parse_u64(version), _hash32(record_hash, "record hash"), number
    )


def _decode_ca_pin(data: bytes) -> CaPin:
    slug, user_ca, host_ca, generation, next_user_ca, retired = _parse_message(data, "svn-dev-pin-ca-v2", 6)
    return CaPin(
        _parse_text(slug),
        _parse_text(user_ca),
        _parse_text(host_ca),
        _parse_u64(generation) if generation else None,
        _parse_text(next_user_ca) if next_user_ca else None,
        tuple(_parse_text(entry) for entry in _parse_list(retired)),
    )


def decode_pins(data: bytes) -> Pins:
    """Read pins strictly: anything unexpected refuses the whole value.

    Only the layout is checked.  The caller handles repeated or conflicting
    entries and unknown suite names, and escapes every text before showing it.
    """
    data = hybrid_kem.require_bytes(data, "pins")
    if len(data) > MAX_PINS_PLAIN_BYTES:
        raise VaultCryptoError("pins do not fit the allowed size")
    exposed, identities, vault_heads, ca_pins = _parse_message(data, "svn-dev-pins-v2", 4)
    return Pins(
        _parse_flag(exposed),
        tuple(_decode_identity_pin(entry) for entry in _parse_list(identities)),
        tuple(_decode_vault_head(entry) for entry in _parse_list(vault_heads)),
        tuple(_decode_ca_pin(entry) for entry in _parse_list(ca_pins)),
    )


# --- Vault recovery key ----------------------------------------------------


def format_vault_recovery_key(recovery_key: bytes) -> str:
    return format_recovery_key(_require_length(recovery_key, KEY_BYTES, "recovery key"), RECOVERY_KEY_PREFIX)


def parse_vault_recovery_key(value: str) -> bytes:
    _text(value, "recovery key")
    return parse_recovery_key(value, RECOVERY_KEY_PREFIX)


def recovery_key_seeds(recovery_key: bytes, escrow_id: str) -> tuple[bytes, bytes]:
    """Derive ``(kem_seed, proof_seed)`` for one registered recovery key."""
    recovery_key = _require_length(recovery_key, KEY_BYTES, "recovery key")
    _uuid(escrow_id, "recovery key id")
    return (
        _hkdf(recovery_key, escrow_id, b"svn-tv-escrow-kem-seed-v2"),
        _hkdf(recovery_key, escrow_id, b"svn-tv-escrow-proof-seed-v2"),
    )


def recovery_owner_key(recovery_key: bytes, escrow_id: str) -> bytes:
    """The key of one recovery key's owner tags."""
    recovery_key = _require_length(recovery_key, KEY_BYTES, "recovery key")
    _uuid(escrow_id, "recovery key id")
    return _hkdf(recovery_key, escrow_id, b"svn-tv-escrow-owner-key-v2")


def recovery_owner_message(
    *,
    vault_id: str,
    scope: str,
    escrow_id: str,
    user_id: int,
    identity_id: str,
    fingerprint: bytes,
    keys_fingerprint: bytes,
) -> bytes:
    return msg(
        "svn-tv-escrow-owner-v2",
        _suite(),
        _uuid(vault_id, "vault id"),
        _text(scope),
        _uuid(escrow_id, "recovery key id"),
        u64(user_id),
        _uuid(identity_id, "identity id"),
        _hash32(fingerprint, "fingerprint"),
        _hash32(keys_fingerprint, "keys fingerprint"),
    )


def recovery_owner_tag(recovery_key: bytes, **fields: object) -> bytes:
    """What shows, with the printed key alone, that an identity is its owner's.

    A MAC, not a signature: only the holder of the printed key makes or checks
    it.  *fields* are those of :func:`recovery_owner_message`.
    """
    key = recovery_owner_key(recovery_key, fields["escrow_id"])
    return hmac.new(key, recovery_owner_message(**fields), hashlib.sha256).digest()


def recovery_owner_tag_verifies(recovery_key: bytes, tag: bytes, **fields: object) -> bool:
    """Whether *tag* is the tag of these values; anything of another length is not."""
    expected = recovery_owner_tag(recovery_key, **fields)
    return isinstance(tag, bytes) and hmac.compare_digest(expected, tag)


def escrow_message(
    vault_id: str,
    escrow_id: str,
    label: str,
    kem_public_key: bytes,
    proof_public_key: bytes,
    owner_identity_id: str,
) -> bytes:
    return msg(
        "svn-tv-escrow-v2",
        _suite(),
        _uuid(vault_id, "vault id"),
        _uuid(escrow_id, "recovery key id"),
        _text(label),
        _kem_public(kem_public_key, "recovery KEM public key"),
        _require_length(proof_public_key, KEY_BYTES, "recovery proof public key"),
        _uuid(owner_identity_id, "owner identity id"),
    )


def escrow_seal_info(
    vault_id: str, scope: str, version: int, commitment: bytes, escrow_id: str, kem_public_key: bytes
) -> bytes:
    return msg(
        "svn-tv-escrow-seal-v2",
        _suite(),
        _uuid(vault_id, "vault id"),
        _text(scope),
        u64(version),
        _hash32(commitment, "key commitment"),
        _uuid(escrow_id, "recovery key id"),
        sha256(_kem_public(kem_public_key, "recovery KEM public key")),
    )


def seal_escrow_grant(
    vault_key: bytes,
    kem_public_key: bytes,
    *,
    vault_id: str,
    scope: str,
    version: int,
    escrow_id: str,
) -> bytes:
    commitment = key_commitment(vault_key, vault_id, scope, version)
    info = escrow_seal_info(vault_id, scope, version, commitment, escrow_id, kem_public_key)
    return hybrid_kem.seal(vault_key, kem_public_key, info)


def open_escrow_grant(
    sealed_key: bytes,
    kem_seed: bytes,
    *,
    vault_id: str,
    scope: str,
    version: int,
    commitment: bytes,
    escrow_id: str,
) -> bytes:
    """Open the recovery key's grant and check the key against the version record.

    The caller first verifies the grant signature against a pinned granter who
    may grant, and takes the commitment from a verified version record.
    """
    info = escrow_seal_info(
        vault_id, scope, version, commitment, escrow_id, hybrid_kem.public_key(kem_seed)
    )
    vault_key = hybrid_kem.open_sealed(sealed_key, kem_seed, info, VAULT_KEY_BYTES)
    check_vault_key(vault_key, vault_id, scope, version, commitment)
    return vault_key


def escrow_grant_message(
    vault_id: str,
    scope: str,
    version: int,
    commitment: bytes,
    escrow_id: str,
    kem_public_key: bytes,
    sealed_key: bytes,
    granter_identity_id: str,
) -> bytes:
    sealed = _require_length(sealed_key, SEALED_VAULT_KEY_BYTES, "sealed vault key")
    return escrow_grant_message_of_hash(
        vault_id, scope, version, commitment, escrow_id, kem_public_key, sha256(sealed),
        granter_identity_id,
    )


def escrow_grant_message_of_hash(
    vault_id: str,
    scope: str,
    version: int,
    commitment: bytes,
    escrow_id: str,
    kem_public_key: bytes,
    sealed_key_sha256: bytes,
    granter_identity_id: str,
) -> bytes:
    """The same message for whoever holds only the hash of the sealed key."""
    return msg(
        "svn-tv-escrow-grant-v2",
        _suite(),
        _uuid(vault_id, "vault id"),
        _text(scope),
        u64(version),
        _hash32(commitment, "key commitment"),
        _uuid(escrow_id, "recovery key id"),
        sha256(_kem_public(kem_public_key, "recovery KEM public key")),
        _hash32(sealed_key_sha256, "sealed vault key hash"),
        _uuid(granter_identity_id, "granter identity id"),
    )


def escrow_proof_message(
    vault_id: str,
    version: int,
    escrow_id: str,
    user_id: int,
    identity_id: str,
    identity_keys_fingerprint: bytes,
    challenge: bytes,
) -> bytes:
    """What a recovery signs: never the challenge alone."""
    return msg(
        "svn-tv-escrow-proof-v2",
        _suite(),
        _uuid(vault_id, "vault id"),
        u64(version),
        _uuid(escrow_id, "recovery key id"),
        u64(user_id),
        _uuid(identity_id, "identity id"),
        _hash32(identity_keys_fingerprint, "keys fingerprint"),
        _require_length(challenge, CHALLENGE_BYTES, "recovery challenge"),
    )


def recovery_public_keys(recovery_key: bytes, escrow_id: str) -> tuple[bytes, bytes]:
    """Return the ``(kem_public_key, proof_public_key)`` to register."""
    kem_seed, proof_seed = recovery_key_seeds(recovery_key, escrow_id)
    return hybrid_kem.public_key(kem_seed), public_from_seed(proof_seed)
