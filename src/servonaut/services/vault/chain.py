"""Verification of a vault's version chain, and the facts that result from it.

No I/O and no state.  A vault's format is decided here and only here: it is the
layout the creator's signature verifies under, never a label the service adds.
Everything the rest of the app may trust about a vault version, a teammate or a
recovery key is one of the frozen values of this module.
"""

from __future__ import annotations

import base64
import hmac
from collections.abc import Mapping
from dataclasses import dataclass, field
from functools import cached_property
from typing import Any

from . import crypto, crypto_v2, hybrid_kem
from .errors import VaultUserError

FORMAT_ONE = 1
FORMAT_TWO = 2

_PERSONAL_PREFIX = "user:"

# The codes are stable; callers match on them.  The texts are shown as they are.
_MESSAGES = {
    "malformed": "the vault data from the Servonaut service is damaged or incomplete",
    "vault_mismatch": "the Servonaut service answered with another vault",
    "key_fields": "a vault version does not say clearly which kind of key it has",
    "numbering": "a version number in the vault data does not fit its history",
    "prev_hash": "the vault's version history does not link up",
    "creator_not_pinned": "the vault data was signed by an identity this computer does not trust here",
    "signature": "a signature in the vault data does not verify",
    "record_hash": "a vault version does not match its own record",
    "format_label": "the Servonaut service describes this vault differently from its signed records",
    "format_step_back": "the vault's history returns to an older format",
    "rolled_back": "the vault's history is older than, or differs from, what this computer has seen",
    "current_version": "the vault's current version does not match its signed history",
    "kind_scope": "the Servonaut service describes the wrong kind of vault",
    "personal_owner": "this personal vault does not belong to your current vault identity",
    "server_fault": "the Servonaut service sent an answer that does not fit this app; nothing was changed",
    "unverified": "vault data was used before it was verified",
    "wrong_format": "that does not belong to the format of this vault version",
    "key_mismatch": "the vault key does not match its version record",
    "key_reused": "a new vault version kept the previous vault key",
    "no_keys": "this person has not published the keys that this vault needs",
    "not_sole_owner": "a personal vault can only be shared with yourself",
    "keys_invalid": "the published keys of a person cannot be verified",
    "keys_unknown_suite": "a person has keys of a newer kind; update the app",
    "keys_changed": "the keys pinned for a person were replaced; do not share anything with them",
    "keys_vanished": "the keys pinned for a person are no longer there; do not share anything with them",
    "own_keys_differ": "the service shows other keys for you than this computer makes; do not use this vault format",
    "own_keys_vanished": "your published keys are no longer on the service; do not use this vault format",
    "identity_exposed": "your identity was handed over without the newer protection; make a new identity first",
    "pins_invalid": "the trusted keys and vault states cannot be handed to another computer as they are",
    "pins_too_large": "there are too many trusted keys and vault states to hand to another computer",
    "creator_left": "the vault key was last changed by someone who may no longer do that; rotate it first",
    "not_own_keys": "the keys given for your own vault identity are not yours",
}


class VaultRefused(crypto.IntegrityError, VaultUserError):
    """Vault data that must not be used.  ``code`` says why; no value of it is in the text."""

    def __init__(self, code: str, *, identity_id: str | None = None) -> None:
        self.code = code
        self.identity_id = identity_id
        super().__init__(_MESSAGES[code])


def require(condition: bool, code: str) -> None:
    if not condition:
        raise VaultRefused(code)


def wire_bytes(value: Any, length: int | None = None) -> bytes:
    """A strict base64 field of the service, of exactly *length* bytes when given."""
    require(isinstance(value, str), "malformed")
    try:
        raw = base64.b64decode(value, validate=True)
    except ValueError:
        raise VaultRefused("malformed") from None
    require(length is None or len(raw) == length, "malformed")
    return raw


def wire_int(value: Any) -> int:
    require(isinstance(value, int) and not isinstance(value, bool) and value >= 1, "malformed")
    return value


def wire_text(value: Any) -> str:
    require(isinstance(value, str) and bool(value), "malformed")
    return value


@dataclass(frozen=True)
class TrustedIdentity:
    """A person's public keys, after the self-signature and the pin were checked.

    The caller checks those, and for the keys of the second format also the keys
    record, before building this.  Both fingerprints are computed from the keys
    held here, so neither can name other keys.
    """

    identity_id: str
    user_id: int
    sig_public_key: bytes
    enc_public_key: bytes
    kem_public_key: bytes | None = None
    dsa_public_key: bytes | None = None

    def __post_init__(self) -> None:
        wire_text(self.identity_id)
        wire_int(self.user_id)
        lengths = [(self.sig_public_key, crypto.KEY_BYTES), (self.enc_public_key, crypto.KEY_BYTES)]
        require((self.kem_public_key is None) == (self.dsa_public_key is None), "malformed")
        if self.kem_public_key is not None:
            lengths.append((self.kem_public_key, hybrid_kem.PUBLIC_KEY_BYTES))
            lengths.append((self.dsa_public_key, hybrid_kem.DSA_PUBLIC_KEY_BYTES))
        for value, length in lengths:
            require(isinstance(value, bytes) and len(value) == length, "malformed")

    @property
    def has_keys(self) -> bool:
        return self.kem_public_key is not None

    @property
    def fingerprint(self) -> bytes:
        return crypto.identity_fingerprint(self.sig_public_key, self.enc_public_key)

    @property
    def keys_fingerprint(self) -> bytes:
        require(self.has_keys, "no_keys")
        return crypto_v2.keys_fingerprint(self.fingerprint, self.kem_public_key, self.dsa_public_key)


@dataclass(frozen=True)
class OwnIdentity:
    """The unlocked identity of this computer.  Every public value is derived from it."""

    identity_id: str
    user_id: int
    signing_seed: bytes = field(repr=False)
    encryption_secret_key: bytes = field(repr=False)

    def __post_init__(self) -> None:
        wire_text(self.identity_id)
        wire_int(self.user_id)
        for value in (self.signing_seed, self.encryption_secret_key):
            require(isinstance(value, bytes) and len(value) == crypto.KEY_BYTES, "malformed")

    @cached_property
    def sig_public_key(self) -> bytes:
        return crypto.public_from_seed(self.signing_seed)

    @cached_property
    def enc_public_key(self) -> bytes:
        return crypto.x25519_public(self.encryption_secret_key)

    @property
    def fingerprint(self) -> bytes:
        return crypto.identity_fingerprint(self.sig_public_key, self.enc_public_key)

    def sign(self, message: bytes) -> str:
        """The base64 Ed25519 signature, as it goes on the wire."""
        return base64.b64encode(crypto.sign(self.signing_seed, message)).decode("ascii")

    # The keys of the second format are derived only when asked for: an install
    # without the newer cryptography keeps working on the first format.
    @cached_property
    def kem_seed(self) -> bytes:
        return crypto_v2.identity_key_seeds(self.signing_seed, self.encryption_secret_key, self.identity_id)[0]

    @cached_property
    def with_keys(self) -> TrustedIdentity:
        """This identity as a recipient of the second format."""
        kem_seed, dsa_seed = crypto_v2.identity_key_seeds(
            self.signing_seed, self.encryption_secret_key, self.identity_id
        )
        return TrustedIdentity(
            self.identity_id, self.user_id, self.sig_public_key, self.enc_public_key,
            hybrid_kem.public_key(kem_seed), hybrid_kem.dsa_public_key(dsa_seed),
        )

    @property
    def public(self) -> TrustedIdentity:
        """This identity as a recipient of the first format."""
        return TrustedIdentity(self.identity_id, self.user_id, self.sig_public_key, self.enc_public_key)


@dataclass(frozen=True)
class VerifiedVersion:
    """One vault version, from a chain whose signatures and links were checked."""

    vault_id: str
    scope: str
    version: int
    format: int
    public_key: bytes | None
    key_commitment: bytes | None
    prev_hash: bytes
    record_hash: bytes
    creator_identity_id: str

    @property
    def personal(self) -> bool:
        return self.scope.startswith(_PERSONAL_PREFIX)


@dataclass(frozen=True)
class KnownHead:
    """The newest version this computer has verified for a vault."""

    version: int
    record_hash: bytes
    format: int


@dataclass(frozen=True)
class VerifiedChain:
    vault_id: str
    scope: str
    versions: tuple[VerifiedVersion, ...]

    @property
    def head(self) -> VerifiedVersion:
        return self.versions[-1]

    @property
    def format(self) -> int:
        return self.head.format

    @property
    def known_head(self) -> KnownHead:
        return KnownHead(self.head.version, self.head.record_hash, self.head.format)

    def version(self, number: Any) -> VerifiedVersion:
        require(wire_int(number) <= len(self.versions), "numbering")
        return self.versions[number - 1]


@dataclass(frozen=True)
class VerifiedRecoveryKey:
    """A registered vault recovery key whose owner signature was checked."""

    vault_id: str
    escrow_id: str
    format: int
    label: str
    public_key: bytes
    proof_public_key: bytes | None
    owner_identity_id: str


def verify_chain(
    vault: Mapping[str, Any],
    *,
    vault_id: str,
    creator_keys: Mapping[str, bytes],
    known: KnownHead | None = None,
    me: OwnIdentity | None = None,
) -> VerifiedChain:
    """Verify every version record of a vault object and return what they prove.

    *vault_id* is the vault that was asked for.  *creator_keys* maps identity ids
    to the Ed25519 keys this computer trusts; for a personal vault only *me*
    counts.  Every refusal is a :class:`VaultRefused`.
    """
    try:
        return _verify_chain(vault, vault_id, creator_keys, known, me)
    except VaultRefused:
        raise
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
        # A null or a wrong type anywhere is a refusal like any other.
        raise VaultRefused("malformed") from None


def _verify_chain(
    vault: Mapping[str, Any],
    vault_id: str,
    creator_keys: Mapping[str, bytes],
    known: KnownHead | None,
    me: OwnIdentity | None,
) -> VerifiedChain:
    require(isinstance(vault, Mapping) and isinstance(creator_keys, Mapping), "malformed")
    require(vault.get("vault_id") == wire_text(vault_id), "vault_mismatch")
    scope = wire_text(vault.get("scope"))
    keys = _trusted_creators(vault, scope, creator_keys, me)
    records = vault.get("versions")
    require(isinstance(records, list) and bool(records), "malformed")
    versions: list[VerifiedVersion] = []
    previous_hash = crypto.ZERO_HASH
    for expected, record in enumerate(records, start=1):
        previous = versions[-1] if versions else None
        verified = _verify_record(record, vault_id, scope, expected, previous_hash, keys)
        require(previous is None or verified.format >= previous.format, "format_step_back")
        versions.append(verified)
        previous_hash = verified.record_hash
    chain = VerifiedChain(vault_id, scope, tuple(versions))
    require(wire_int(vault.get("current_version")) == chain.head.version, "current_version")
    # A label the service adds is checked last: it never decides anything.
    require("format" not in vault or _is_int(vault["format"], chain.format), "format_label")
    _refuse_update_request(vault)
    if known is not None:
        _check_known_head(chain, known)
    return chain


def _is_int(value: Any, expected: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value == expected


def _trusted_creators(
    vault: Mapping[str, Any], scope: str, creator_keys: Mapping[str, bytes], me: OwnIdentity | None
) -> Mapping[str, bytes]:
    """The keys that may have signed this vault's versions, by what its signed scope says it is."""
    personal = scope.startswith(_PERSONAL_PREFIX)
    require("kind" not in vault or vault["kind"] == ("personal" if personal else "team"), "kind_scope")
    if not personal:
        return creator_keys
    # Whose vault it is comes from the signed scope; no key of the service counts.
    require(isinstance(me, OwnIdentity) and scope == f"{_PERSONAL_PREFIX}{me.user_id}", "personal_owner")
    return {me.identity_id: me.sig_public_key}


def _verify_record(
    record: Any,
    vault_id: str,
    scope: str,
    expected: int,
    previous_hash: bytes,
    keys: Mapping[str, bytes],
) -> VerifiedVersion:
    require(isinstance(record, Mapping), "malformed")
    # A field that is present but null belongs to the other format.
    public_key = record.get("public_key")
    commitment = record.get("key_commitment")
    require((public_key is None) != (commitment is None), "key_fields")
    number = wire_int(record.get("version"))
    require(number == expected, "numbering")
    prev_hash = wire_bytes(record.get("prev_hash"), crypto.FINGERPRINT_BYTES)
    require(prev_hash == previous_hash, "prev_hash")
    creator = wire_text(record.get("creator_identity_id"))
    if creator not in keys:
        raise VaultRefused("creator_not_pinned", identity_id=creator)
    if commitment is None:
        layout, public_key = FORMAT_ONE, wire_bytes(public_key, crypto.KEY_BYTES)
        message = crypto.version_message(vault_id, scope, number, public_key, prev_hash, creator)
    else:
        layout, commitment = FORMAT_TWO, wire_bytes(commitment, crypto.FINGERPRINT_BYTES)
        message = crypto_v2.version_message(vault_id, scope, number, commitment, prev_hash, creator)
    signature = wire_bytes(record.get("signature"), crypto.SIGNATURE_BYTES)
    require(crypto.verify(keys[creator], message, signature), "signature")
    record_hash = crypto.record_hash(message, signature)
    require(hmac.compare_digest(record_hash, wire_bytes(record.get("record_hash"))), "record_hash")
    require("format" not in record or _is_int(record["format"], layout), "format_label")
    return VerifiedVersion(
        vault_id, scope, number, layout, public_key, commitment, prev_hash, record_hash, creator
    )


def _refuse_update_request(vault: Mapping[str, Any]) -> None:
    """``update_required`` is meant for older apps; this one announced that it needs no update."""
    grant = vault.get("my_grant")
    if isinstance(grant, Mapping):
        require(grant.get("update_required") in (None, False), "server_fault")


def _check_known_head(chain: VerifiedChain, known: KnownHead) -> None:
    require(isinstance(known, KnownHead), "unverified")
    require(wire_int(known.version) <= chain.head.version, "rolled_back")
    seen = chain.version(known.version)
    require(seen.record_hash == known.record_hash and seen.format == known.format, "rolled_back")
