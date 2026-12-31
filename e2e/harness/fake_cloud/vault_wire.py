"""Encoding and answer helpers shared by the vault fake's modules.

Loads without the web server's package, because unit tests use the encodings.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import json
import struct
import uuid
from typing import TYPE_CHECKING, Any, Optional

from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

if TYPE_CHECKING:
    from aiohttp import web

UUID = uuid.UUID
KEY_BYTES = 32


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def _approval_expiry() -> str:
    """A real future deadline for client-side pending-device validation."""
    return (dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=15)).isoformat()


def _b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def json_dumps(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _decode(value: object, size: Optional[int] = None) -> Optional[bytes]:
    if not isinstance(value, str) or not value:
        return None
    try:
        decoded = base64.b64decode(value, validate=True)
    except (ValueError, TypeError):
        return None
    return decoded if size is None or len(decoded) == size else None


def _uuid(value: object) -> Optional[str]:
    if not isinstance(value, str):
        return None
    try:
        parsed = UUID(value)
    except (ValueError, AttributeError):
        return None
    return value if str(parsed) == value and parsed.version == 4 else None


def _fingerprint(value: object) -> Optional[bytes]:
    """The identity fingerprint is a lowercase hexadecimal wire value."""
    if not isinstance(value, str) or len(value) != KEY_BYTES * 2:
        return None
    try:
        decoded = bytes.fromhex(value)
    except ValueError:
        return None
    return decoded if decoded.hex() == value else None


def _lp(*values: object) -> bytes:
    """Contract §3.1 length-prefix encoding."""
    encoded: list[bytes] = []
    for value in values:
        if isinstance(value, str):
            raw = value.encode("utf-8")
        elif isinstance(value, bytes):
            raw = value
        elif isinstance(value, int):
            raw = struct.pack(">Q", value)
        else:
            raise TypeError(f"cannot LP encode {type(value)!r}")
        encoded.append(struct.pack(">I", len(raw)) + raw)
    return b"".join(encoded)


def _digest(*values: object) -> bytes:
    return hashlib.sha256(_lp(*values)).digest()


def _error(code: str, message: str, status: int, /, **details: Any) -> web.Response:
    from aiohttp import web

    error: dict[str, Any] = {"code": code, "message": message}
    if details:
        error["details"] = details
    return web.json_response({"error": error}, status=status)


def _refusal(status: int, code: str, message: str, /, **details: Any) -> tuple[int, dict[str, Any]]:
    """The (status, body) form of :func:`_error`, for state methods shared with controls."""
    error: dict[str, Any] = {"code": code, "message": message}
    if details:
        error["details"] = details
    return status, {"error": error}


def _verify(public_key: Optional[bytes], message: bytes, signature: bytes) -> bool:
    if public_key is None:
        return False
    try:
        VerifyKey(public_key).verify(message, signature)
    except (BadSignatureError, ValueError):
        return False
    return True


# ---------------------------------------------------------------------------
# Format 2 (``svn-v2``): what a server can build and check. Written from the
# wire format on its own, so it is a second reading of the client's encoding.
# ---------------------------------------------------------------------------

SUITE = "svn-v2"
FORMAT2_HEADER = "X-Servonaut-Vault-Format"
FORMAT2_HANDOVER_BYTE = 0x02
KEM_PUBLIC_BYTES = 1665
DSA_PUBLIC_BYTES = 2592
DSA_SIGNATURE_BYTES = 4627
ED25519_SIGNATURE_BYTES = 64
KEY_COMMITMENT_BYTES = 32
SEALED_GRANT_BYTES = 1714
SEALED_BUNDLE_BYTES = 1751
ITEM_WRAP_BYTES = 73
FORMAT1_ITEM_WRAP_BYTES = 80
FORMAT1_SEALED_KEY_BYTES = 80
FORMAT1_BUNDLE_BYTES = 117
PINS_MIN_BYTES = 42
PINS_MAX_BYTES = 262_144
RECOVERY_CHALLENGE_BYTES = 40


def _sha256(value: bytes) -> bytes:
    return hashlib.sha256(value).digest()


def keys_fingerprint(fingerprint: bytes, kem_public: bytes, dsa_public: bytes) -> bytes:
    return _digest("svn-vi-keys-fp-v2", fingerprint, SUITE, kem_public, dsa_public)


def keys_message(identity_id: str, user_id: int, fingerprint: bytes, kem_public: bytes, dsa_public: bytes) -> bytes:
    return _lp("svn-vi-keys-v2", identity_id, user_id, fingerprint, SUITE, kem_public, dsa_public)


def approval_message(vault_id: str, user_id: int, identity_id: str, fingerprint: bytes,
                     keys_fp: bytes, approver_identity_id: str) -> bytes:
    return _lp("svn-vi-approve-v2", SUITE, vault_id, user_id, identity_id, fingerprint, keys_fp, approver_identity_id)


def version_message(vault_id: str, scope: str, version: int, commitment: bytes, prev_hash: bytes,
                    creator_identity_id: str) -> bytes:
    return _lp("svn-tv-version-v2", vault_id, scope, version, SUITE, commitment, prev_hash, creator_identity_id)


def record_hash(message: bytes, signature: bytes) -> bytes:
    """The chain hash of a version record; one domain for both formats."""
    return _digest("svn-tv-version-hash-v1", message, signature)


def grant_message(vault_id: str, scope: str, version: int, commitment: bytes, user_id: int, identity_id: str,
                  fingerprint: bytes, keys_fp: bytes, sealed: bytes, granter_identity_id: str) -> bytes:
    return _lp("svn-tv-grant-v2", vault_id, scope, version, SUITE, commitment, user_id, identity_id,
               fingerprint, keys_fp, _sha256(sealed), granter_identity_id)


def item_wrap_message(vault_id: str, item_id: str, revision: int, key_version: int, wrapped: bytes,
                      ciphertext_hash: bytes, wrapper_identity_id: str) -> bytes:
    return _lp("svn-vault-item-wrap-v2", SUITE, vault_id, item_id, revision, key_version,
               _sha256(wrapped), ciphertext_hash, wrapper_identity_id)


def item_content_message(vault_id: str, item_id: str, item_type: str, revision: int, nonce: bytes,
                         ciphertext_hash: bytes, public_fingerprint: Optional[str], author_identity_id: str) -> bytes:
    """The content signature of an item; the same bytes in both formats."""
    return _lp("svn-vault-item-content-v1", vault_id, item_id, item_type, revision, nonce, ciphertext_hash,
               public_fingerprint or "", author_identity_id)


def item_tombstone_message(vault_id: str, item_id: str, revision: int, deleter_identity_id: str) -> bytes:
    """The signature of a delete; the same bytes in both formats."""
    return _lp("svn-vault-item-delete-v1", vault_id, item_id, revision, deleter_identity_id)


def device_commitment(device_id: str, sig_key: bytes, enc_key: bytes, kem_key: bytes, nonce: bytes) -> bytes:
    return _digest("svn-dev-commit-v2", SUITE, device_id, sig_key, enc_key, kem_key, nonce)


def device_registration_message(device_id: str, user_id: int, sig_key: bytes, enc_key: bytes,
                                kem_key: bytes, commitment: bytes) -> bytes:
    return _lp("svn-dev-reg-v2", SUITE, device_id, user_id, sig_key, enc_key, kem_key, commitment)


def device_endorsement_message(identity_id: str, user_id: int, device_id: str, sig_key: bytes,
                               enc_key: bytes, kem_key: bytes) -> bytes:
    return _lp("svn-dev-endorse-v2", SUITE, identity_id, user_id, device_id, sig_key, enc_key, kem_key)


def format1_recovery_key_message(vault_id: str, escrow_id: str, enc_public: bytes, label: str,
                                 owner_identity_id: str) -> bytes:
    return _lp("svn-tv-escrow-v1", vault_id, escrow_id, enc_public, label, owner_identity_id)


def format1_recovery_grant_message(vault_id: str, scope: str, version: int, public_key: bytes, escrow_id: str,
                                   enc_public: bytes, sealed: bytes, granter_identity_id: str) -> bytes:
    # A recovery key is the recipient "user 0" of the first format.
    return _lp("svn-tv-grant-v1", vault_id, scope, version, public_key, 0, escrow_id,
               _sha256(enc_public), _sha256(sealed), granter_identity_id)


def recovery_key_message(vault_id: str, escrow_id: str, label: str, kem_public: bytes, proof_public: bytes,
                         owner_identity_id: str) -> bytes:
    return _lp("svn-tv-escrow-v2", SUITE, vault_id, escrow_id, label, kem_public, proof_public, owner_identity_id)


def recovery_grant_message(vault_id: str, scope: str, version: int, commitment: bytes, escrow_id: str,
                           kem_public: bytes, sealed: bytes, granter_identity_id: str) -> bytes:
    return _lp("svn-tv-escrow-grant-v2", SUITE, vault_id, scope, version, commitment, escrow_id,
               _sha256(kem_public), _sha256(sealed), granter_identity_id)


def recovery_owner_tag(recovery_key: bytes, vault_id: str, scope: str, escrow_id: str, user_id: int,
                       identity_id: str, fingerprint: bytes, keys_fp: bytes) -> bytes:
    """The owner tag as a second reading of its encoding computes it.

    The service holds no recovery key and never does this; journeys compare what
    the app sent with it.
    """
    salt = escrow_id.encode("ascii")
    pseudo_random = hmac.new(salt, recovery_key, hashlib.sha256).digest()
    key = hmac.new(pseudo_random, b"svn-tv-escrow-owner-key-v2" + b"\x01", hashlib.sha256).digest()
    message = _lp("svn-tv-escrow-owner-v2", SUITE, vault_id, scope, escrow_id, user_id, identity_id,
                  fingerprint, keys_fp)
    return hmac.new(key, message, hashlib.sha256).digest()


def recovery_proof_message(vault_id: str, version: int, escrow_id: str, user_id: int, identity_id: str,
                           keys_fp: bytes, challenge: bytes) -> bytes:
    return _lp("svn-tv-escrow-proof-v2", SUITE, vault_id, version, escrow_id, user_id, identity_id,
               keys_fp, challenge)
