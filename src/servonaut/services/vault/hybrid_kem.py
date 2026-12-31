"""The public-key primitives of the second vault format.

Sealing uses HPKE (RFC 9180) with the ML-KEM-1024 and P-384 hybrid; signing
uses ML-DSA-87.  Everything that needs a recent ``cryptography`` build lives
here and is imported only when used, so importing this module works with an
older library.  :func:`is_usable` says whether this installation can do it.
"""

from __future__ import annotations

import functools
import hashlib
import logging
from typing import Any, NamedTuple

from . import known_answer
from .crypto import IntegrityError, VaultCryptoError


SEED_BYTES = 32
# An ML-KEM-1024 key or ciphertext (1,568) followed by an uncompressed P-384 point (97).
PUBLIC_KEY_BYTES = 1665
ENCAPSULATION_BYTES = 1665
SEAL_PREFIX = b"\x02"
SEALED_OVERHEAD = len(SEAL_PREFIX) + ENCAPSULATION_BYTES + 16
DSA_PUBLIC_KEY_BYTES = 2592
DSA_SIGNATURE_BYTES = 4627

_ML_KEM_SEED_BYTES = 64
_ML_KEM_PUBLIC_BYTES = 1568
_P384_SCALAR_BYTES = 48
_P384_ORDER = int(
    "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf"
    "581a0db248b0a77aecec196accc52973",
    16,
)
_UNAVAILABLE = "this installation's cryptography library cannot use the newer vault format"

logger = logging.getLogger(__name__)


class _Unavailable(VaultCryptoError):
    """This library cannot do it: asking again gives the same answer."""

    def __init__(self) -> None:
        super().__init__(_UNAVAILABLE)


class _DifferentAnswer(Exception):
    """The library works, but not like other clients of this format."""


def require_bytes(value: bytes | bytearray, name: str, length: int | None = None) -> bytes:
    """Refuse anything but bytes, of *length* if given, and return them as ``bytes``."""
    if not isinstance(value, (bytes, bytearray)):
        raise VaultCryptoError(f"{name} must be bytes")
    if length is not None and len(value) != length:
        raise VaultCryptoError(f"{name} must be {length} bytes")
    return bytes(value)


def require_context(value: bytes, name: str) -> bytes:
    """Context that binds a sealed value: never missing and never empty."""
    value = require_bytes(value, name)
    if not value:
        raise VaultCryptoError(f"{name} must not be empty")
    return value


class _Library(NamedTuple):
    hpke: Any
    mlkem: Any
    mldsa: Any
    ec: Any
    serialization: Any
    suite: Any
    unsupported: type[Exception]
    invalid_tag: type[Exception]
    invalid_signature: type[Exception]


def _library() -> _Library:
    from cryptography.exceptions import InvalidSignature, InvalidTag, UnsupportedAlgorithm

    try:
        from cryptography.hazmat.primitives import hpke, serialization
        from cryptography.hazmat.primitives.asymmetric import ec, mldsa, mlkem

        suite = hpke.Suite(hpke.KEM.MLKEM1024_P384, hpke.KDF.HKDF_SHA384, hpke.AEAD.AES_256_GCM)
    except (ImportError, AttributeError, UnsupportedAlgorithm) as exc:
        raise _Unavailable from exc
    return _Library(
        hpke, mlkem, mldsa, ec, serialization, suite, UnsupportedAlgorithm, InvalidTag, InvalidSignature
    )


def split_seed(seed: bytes) -> tuple[bytes, int]:
    """Expand a key seed into the ML-KEM seed and the P-384 private number."""
    expanded = hashlib.shake_256(require_bytes(seed, "key seed", SEED_BYTES)).digest(
        _ML_KEM_SEED_BYTES + _P384_SCALAR_BYTES
    )
    scalar = int.from_bytes(expanded[_ML_KEM_SEED_BYTES:], "big")
    _require_p384_scalar(scalar)
    return expanded[:_ML_KEM_SEED_BYTES], scalar


def _require_p384_scalar(scalar: int) -> None:
    # No retry with further output: another client must either derive the same key or none.
    if not 0 < scalar < _P384_ORDER:
        raise VaultCryptoError("key seed gives no valid P-384 key")


def _private_key(library: _Library, seed: bytes) -> Any:
    kem_seed, scalar = split_seed(seed)
    try:
        return library.hpke.MLKEM1024P384PrivateKey(
            library.mlkem.MLKEM1024PrivateKey.from_seed_bytes(kem_seed),
            library.ec.derive_private_key(scalar, library.ec.SECP384R1()),
        )
    except library.unsupported as exc:
        raise _Unavailable from exc


def public_key(seed: bytes) -> bytes:
    """Return the 1,665-byte hybrid public key: ML-KEM first, then the P-384 point."""
    library = _library()
    kem_seed, scalar = split_seed(seed)
    try:
        kem_public = library.mlkem.MLKEM1024PrivateKey.from_seed_bytes(kem_seed).public_key()
    except library.unsupported as exc:
        raise _Unavailable from exc
    point = library.ec.derive_private_key(scalar, library.ec.SECP384R1()).public_key().public_bytes(
        library.serialization.Encoding.X962, library.serialization.PublicFormat.UncompressedPoint
    )
    return kem_public.public_bytes_raw() + point


def _load_public_key(library: _Library, value: bytes) -> Any:
    value = require_bytes(value, "hybrid public key", PUBLIC_KEY_BYTES)
    # 97 bytes can only be the uncompressed form; the library refuses any other.
    point = value[_ML_KEM_PUBLIC_BYTES:]
    try:
        return library.hpke.MLKEM1024P384PublicKey(
            library.mlkem.MLKEM1024PublicKey.from_public_bytes(value[:_ML_KEM_PUBLIC_BYTES]),
            library.ec.EllipticCurvePublicKey.from_encoded_point(library.ec.SECP384R1(), point),
        )
    except library.unsupported as exc:
        raise _Unavailable from exc
    except ValueError as exc:
        raise VaultCryptoError("hybrid public key is malformed") from exc


def seal(plaintext: bytes, recipient_public_key: bytes, info: bytes) -> bytes:
    """Seal to a hybrid public key.  All context goes into *info*; the AAD is empty."""
    plaintext = require_bytes(plaintext, "plaintext")
    info = require_context(info, "seal context")
    library = _library()
    key = _load_public_key(library, recipient_public_key)
    try:
        return SEAL_PREFIX + library.suite.encrypt(plaintext, key, info=info)
    except library.unsupported as exc:
        raise _Unavailable from exc


def open_sealed(sealed: bytes, seed: bytes, info: bytes, plaintext_length: int) -> bytes:
    """Open a value of the expected plaintext length with the key of *seed*."""
    if not isinstance(plaintext_length, int) or plaintext_length < 0:
        raise VaultCryptoError("plaintext length must be a whole number")
    sealed = require_bytes(sealed, "sealed value", SEALED_OVERHEAD + plaintext_length)
    info = require_context(info, "seal context")
    if not sealed.startswith(SEAL_PREFIX):
        raise VaultCryptoError("sealed value has an unknown format")
    library = _library()
    key = _private_key(library, seed)
    try:
        return library.suite.decrypt(sealed[len(SEAL_PREFIX) :], key, info=info)
    except library.unsupported as exc:
        raise _Unavailable from exc
    except (library.invalid_tag, ValueError) as exc:
        raise IntegrityError("sealed value authentication failed") from exc


def _dsa_private_key(library: _Library, seed: bytes) -> Any:
    seed = require_bytes(seed, "ML-DSA seed", SEED_BYTES)
    try:
        return library.mldsa.MLDSA87PrivateKey.from_seed_bytes(seed)
    except library.unsupported as exc:
        raise _Unavailable from exc


def dsa_public_key(seed: bytes) -> bytes:
    return _dsa_private_key(_library(), seed).public_key().public_bytes_raw()


def dsa_sign(seed: bytes, message: bytes) -> bytes:
    """Sign with ML-DSA-87 and an empty context.  Signatures differ on every call."""
    message = require_bytes(message, "message")
    return _dsa_private_key(_library(), seed).sign(message)


def dsa_verify(public_key_bytes: bytes, message: bytes, signature: bytes) -> bool:
    """Return whether an ML-DSA-87 signature verifies.

    A library without ML-DSA raises instead: that is not a bad signature.
    """
    public_key_bytes = require_bytes(public_key_bytes, "ML-DSA public key")
    signature = require_bytes(signature, "ML-DSA signature")
    message = require_bytes(message, "message")
    library = _library()
    if len(public_key_bytes) != DSA_PUBLIC_KEY_BYTES or len(signature) != DSA_SIGNATURE_BYTES:
        return False
    try:
        library.mldsa.MLDSA87PublicKey.from_public_bytes(public_key_bytes).verify(signature, message)
    except library.unsupported as exc:
        raise _Unavailable from exc
    except (library.invalid_signature, ValueError):
        return False
    return True


def _require(matches: bool) -> None:
    if not matches:
        raise _DifferentAnswer


@functools.lru_cache(maxsize=None)
def _warn_once(kind: str) -> None:
    logger.warning("The newer vault format is not usable here (%s)", kind)


@functools.lru_cache(maxsize=1)
def _check() -> bool:
    """One verdict for the process.  A failure that may pass is raised, not kept."""
    seed = known_answer.SEED
    info = known_answer.INFO
    plaintext = known_answer.PLAINTEXT
    try:
        kem_public = public_key(seed)
        _require(hashlib.sha256(kem_public).hexdigest() == known_answer.KEM_PUBLIC_KEY_SHA256)
        dsa_public = dsa_public_key(seed)
        _require(hashlib.sha256(dsa_public).hexdigest() == known_answer.DSA_PUBLIC_KEY_SHA256)
        _require(open_sealed(known_answer.SEALED, seed, info, len(plaintext)) == plaintext)
        sealed = seal(plaintext, kem_public, info)
        _require(open_sealed(sealed, seed, info, len(plaintext)) == plaintext)
        _require(dsa_verify(dsa_public, info, dsa_sign(seed, info)))
    except (_Unavailable, _DifferentAnswer, IntegrityError, AttributeError) as exc:
        _warn_once(type(exc).__name__)
        return False
    return True


def is_usable() -> bool:
    """Whether this installation does the format as others do; never raises.

    A version number is not enough: the algorithms also depend on the OpenSSL
    the library was built against, and a library that works may still build
    the hybrid KEM differently.
    """
    try:
        return _check()
    except Exception as exc:  # it may pass, so the next call tries again
        _warn_once(type(exc).__name__)
        return False
