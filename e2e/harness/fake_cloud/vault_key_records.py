"""The published format 2 keys of an identity, derived and signed as its own app does it.

Loads without the web server's package, because unit tests use it too.
"""

from __future__ import annotations

import hashlib
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from nacl.signing import SigningKey

from e2e.harness.fake_cloud import vault_wire as wire
from e2e.harness.fake_cloud.vault_wire import _b64, _now

try:  # Older releases of the library have neither.
    from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
except ImportError:  # pragma: no cover - depends on the installed library
    mldsa = mlkem = None

# Order of the P-384 group, for the key pair of a seeded teammate.
P384_ORDER = int(
    "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973", 16
)


def public_keys_from_bundle(identity_id: str, ikm: bytes) -> tuple[bytes, bytes]:
    """The format 2 public keys an identity bundle derives (``sig_seed || enc_sk``)."""

    def seed(info: str) -> bytes:
        return HKDF(hashes.SHA256(), 32, identity_id.encode("ascii"), info.encode("ascii")).derive(ikm)

    expanded = hashlib.shake_256(seed("svn-vi-kem-seed-v2")).digest(112)
    scalar = int.from_bytes(expanded[64:], "big")
    if not 0 < scalar < P384_ORDER:
        raise ValueError("this seed gives no key")
    kem = mlkem.MLKEM1024PrivateKey.from_seed_bytes(expanded[:64]).public_key().public_bytes_raw()
    point = ec.derive_private_key(scalar, ec.SECP384R1()).public_key().public_bytes(
        Encoding.X962, PublicFormat.UncompressedPoint)
    dsa = mldsa.MLDSA87PrivateKey.from_seed_bytes(seed("svn-vi-dsa-seed-v2"))
    return kem + point, dsa.public_key().public_bytes_raw()


def signed_keys_record(identity_id: str, user_id: int, sig_seed: bytes, enc_sk: bytes,
                       fingerprint: bytes) -> dict[str, Any]:
    """A complete, well-signed keys record, as that identity's own app would publish it."""
    kem, dsa_public = public_keys_from_bundle(identity_id, sig_seed + enc_sk)
    message = wire.keys_message(identity_id, user_id, fingerprint, kem, dsa_public)
    dsa_seed = HKDF(hashes.SHA256(), 32, identity_id.encode("ascii"), b"svn-vi-dsa-seed-v2").derive(sig_seed + enc_sk)
    return {
        "suite": wire.SUITE, "kem_public_key": _b64(kem), "dsa_public_key": _b64(dsa_public),
        "keys_fingerprint": wire.keys_fingerprint(fingerprint, kem, dsa_public).hex(),
        "signature": _b64(SigningKey(sig_seed).sign(message).signature),
        "dsa_signature": _b64(mldsa.MLDSA87PrivateKey.from_seed_bytes(dsa_seed).sign(message)),
        "created_at": _now(),
    }
