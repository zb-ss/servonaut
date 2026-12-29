"""Verification of a vault's version chain, and the facts that result from it.

No I/O and no state.  A vault's format is decided here and only here: it is the
layout the creator's signature verifies under, never a label the service adds.
Everything the rest of the app may trust about a vault version, a teammate or a
recovery key is one of the frozen values of this module.
"""

from __future__ import annotations

import base64
import enum
import hmac
import re
from collections.abc import Iterable, Mapping
from dataclasses import InitVar, dataclass, field, fields
from functools import cached_property, lru_cache
from typing import Any

from . import crypto, crypto_v2, hybrid_kem
from .errors import VaultUserError

FORMAT_ONE = 1
FORMAT_TWO = 2

_PERSONAL_PREFIX = "user:"
_SCOPE = re.compile(
    r"user:[1-9][0-9]*|team:[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}"
)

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
    "format_step_back": (
        "the vault's history returns to an older format: nothing was opened or changed; "
        "tell the vault's owner and do not use this vault"
    ),
    "rolled_back": "the vault's history is older than, or differs from, what this computer has seen",
    "head_moved": "another Servonaut window has a newer state of this vault; read the vault again",
    "vault_removed": "this vault was removed for good, but the Servonaut service shows it again",
    "vault_discarded": "this vault was removed for good; nothing was asked of the service or changed",
    "current_version": "the vault's current version does not match its signed history",
    "kind_scope": "the Servonaut service describes the wrong kind of vault",
    "personal_owner": "this personal vault does not belong to your current vault identity",
    "server_fault": "the Servonaut service sent an answer that does not fit this app; nothing was changed",
    "unverified": "vault data was used before it was verified",
    "wrong_format": "that does not belong to the format of this vault version",
    "key_mismatch": (
        "the vault key does not match its version record: nothing was opened; "
        "ask an owner or admin of the vault to give you access again"
    ),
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
    "pins_invalid": "the trusted keys and vault states that were handed over are damaged",
    "local_state": "what this computer has stored about trusted keys and vaults cannot be read",
    "update_app": "this vault was used with a newer app on this computer; update the app",
    "identity_invalid": "the identity of a person cannot be verified",
    "identity_mismatch": "these are not the keys pinned for this person",
    "identity_id_changed": "this person's identity has another id than the one seen here; approve it first",
    "other_identity": "that was signed by another identity than the one given",
    "grant_proof_invalid": "the proof that a recovery key was given the vault key is wrong",
    "not_this_identity": "your vault identity was changed elsewhere; add this computer again",
    "pins_too_large": "there are too many trusted keys and vault states to hand to another computer; "
        "use the recovery key on the new computer",
    "creator_left": "the vault key was last changed by someone who may no longer do that; rotate it first",
    "not_own_keys": "the keys given for your own vault identity are not yours",
    "update_needed": "update the app before changing this vault",
}


# What the service or a person sent contradicts what is signed or pinned.  Only
# these are integrity errors; the others say that something cannot be done.
_CONTRADICTIONS = frozenset({
    "malformed", "vault_mismatch", "key_fields", "numbering", "prev_hash", "signature", "record_hash",
    "format_label", "format_step_back", "rolled_back", "current_version", "kind_scope", "personal_owner",
    "server_fault", "key_mismatch", "key_reused", "keys_invalid", "keys_changed", "keys_vanished",
    "own_keys_differ", "own_keys_vanished", "pins_invalid", "not_own_keys", "identity_invalid",
    "identity_mismatch",
    "grant_proof_invalid", "vault_removed",
})


class VaultRefused(VaultUserError):
    """Vault data that must not be used.  ``code`` says why; no value of it is in the text.

    A code of ``contradictions`` makes the error a :class:`.crypto.IntegrityError` too.
    """

    contradictions = _CONTRADICTIONS

    def __init_subclass__(cls, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        # A subclass adds to what its bases call contradictions; it never replaces them.
        own = frozenset(cls.__dict__.get("contradictions", ()))
        cls.contradictions = own.union(*(getattr(base, "contradictions", ()) for base in cls.__bases__))

    def __new__(cls, code: str, *args: Any, **kwargs: Any) -> VaultRefused:
        if code in cls.contradictions and not issubclass(cls, crypto.IntegrityError):
            cls = _contradicting(cls)
        return super().__new__(cls, code)

    def __init__(
        self, code: str, *, identity_id: str | None = None, identity_ids: tuple[str, ...] = ()
    ) -> None:
        self.code = code
        self.identity_id = identity_id
        #: Every creator that is not pinned, not only the first one.
        self.identity_ids = identity_ids
        super().__init__(_MESSAGES[code])

    def __reduce__(self) -> Any:
        # The class made for a contradiction has no importable name: rebuild from the declared one.
        declared = type(self).__dict__.get("declared", type(self))
        return (_rebuilt, (declared, self.code), dict(self.__dict__))


def _rebuilt(kind: type, code: str) -> VaultRefused:
    return kind(code)


@lru_cache(maxsize=None)
def _contradicting(kind: type) -> type:
    return type(f"{kind.__name__}Contradiction", (kind, crypto.IntegrityError), {"declared": kind})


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


# --- Values that exist only after their checks -------------------------------

_CHECKED = object()


class Checked:
    """A value that only the function which checked it can make.

    The token is not stored, so ``dataclasses.replace`` does not carry it over,
    and nothing here can be pickled.  Python cannot forbid more than that; the
    point is that a shortcut fails loudly.
    """

    def __init_subclass__(cls, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        if cls.__bases__ != (Checked,):
            raise TypeError("a checked value cannot be subclassed")

    def __reduce__(self) -> Any:
        raise TypeError("a checked value cannot be serialised")

    def __copy__(self) -> Checked:
        return self

    def __deepcopy__(self, memo: dict) -> Checked:
        return self


def checked(cls: type, *args: Any, **kwargs: Any) -> Any:
    """Build a checked value.  For the modules of this package, after their checks."""
    return cls(*args, token=_CHECKED, **kwargs)


def require_checked(token: object) -> None:
    require(token is _CHECKED, "unverified")


class _Unknown(enum.Enum):
    FIRST_SIGHT = "first_sight"


#: Say this where no head of a vault is stored yet; there is no silent default.
FIRST_SIGHT = _Unknown.FIRST_SIGHT


@dataclass(frozen=True)
class TrustedIdentity(Checked):
    """A person's public keys, after the self-signature and the pin were checked.

    Made by :func:`trust_identity`, with the keys of the second format by
    :func:`.identity_keys.peer_keys`, or from our own identity.  Both
    fingerprints are computed from the keys held here, so neither can name other
    keys.
    """

    identity_id: str
    user_id: int
    sig_public_key: bytes
    enc_public_key: bytes
    kem_public_key: bytes | None = None
    dsa_public_key: bytes | None = None
    token: InitVar[object] = None

    def __post_init__(self, token: object) -> None:
        require_checked(token)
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
class OfferedIdentity(Checked):
    """An identity whose self-signature verified and which nothing pins.

    Good for showing a person who wrote something, never for trusting it.
    """

    identity_id: str
    user_id: int
    sig_public_key: bytes
    enc_public_key: bytes
    token: InitVar[object] = None

    def __post_init__(self, token: object) -> None:
        require_checked(token)

    @property
    def fingerprint(self) -> bytes:
        return crypto.identity_fingerprint(self.sig_public_key, self.enc_public_key)


def offered_identity(wire: Any) -> OfferedIdentity:
    """An identity object of the service whose self-signature verifies."""
    require(isinstance(wire, Mapping), "identity_invalid")
    try:
        identity_id, user_id = wire_text(wire.get("identity_id")), wire_int(wire.get("user_id"))
        keys = [wire_bytes(wire.get(name), crypto.KEY_BYTES) for name in ("sig_public_key", "enc_public_key")]
        signature = wire_bytes(wire.get("self_signature"), crypto.SIGNATURE_BYTES)
        verified = wire.get("fingerprint") == crypto.identity_fingerprint(*keys).hex() and crypto.verify(
            keys[0], crypto.self_signature_message(identity_id, user_id, *keys), signature
        )
    except (VaultRefused, ValueError):
        raise VaultRefused("identity_invalid") from None
    require(verified, "identity_invalid")
    return checked(OfferedIdentity, identity_id, user_id, *keys)


def trust_identity(
    wire: Any, *, user_id: int, pinned: bytes, bound_ids: frozenset[str], approved_id: str | None = None
) -> TrustedIdentity:
    """An identity of the service that is the one pinned for *user_id* as *pinned* (its fingerprint).

    The fingerprint covers the two keys only, so who the object says it is must
    be compared too: anyone can sign an object with another person's user id.
    The identity id is not in the fingerprint either.  *bound_ids* are the ids
    stored beside the pin, empty before the first sight.  Another id is for a
    person to approve; *approved_id* is the one they said yes to.
    """
    shown = offered_identity(wire)
    require(type(user_id) is int and isinstance(pinned, bytes), "local_state")
    require(isinstance(bound_ids, frozenset), "local_state")
    require(shown.user_id == user_id, "identity_mismatch")
    require(hmac.compare_digest(shown.fingerprint, pinned), "identity_mismatch")
    if bound_ids and shown.identity_id not in bound_ids and shown.identity_id != approved_id:
        raise VaultRefused("identity_id_changed", identity_id=shown.identity_id)
    return checked(
        TrustedIdentity, shown.identity_id, shown.user_id, shown.sig_public_key, shown.enc_public_key
    )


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
        return checked(
            TrustedIdentity, self.identity_id, self.user_id, self.sig_public_key, self.enc_public_key,
            hybrid_kem.public_key(kem_seed), hybrid_kem.dsa_public_key(dsa_seed),
        )

    @property
    def public(self) -> TrustedIdentity:
        """This identity as a recipient of the first format."""
        return checked(
            TrustedIdentity, self.identity_id, self.user_id, self.sig_public_key, self.enc_public_key
        )


@dataclass(frozen=True)
class VerifiedVersion(Checked):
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
    #: Of a chain that is only the older part of the vault: nothing is written under it.
    update_needed: bool = False
    token: InitVar[object] = None

    def __post_init__(self, token: object) -> None:
        require_checked(token)

    @property
    def personal(self) -> bool:
        return self.scope.startswith(_PERSONAL_PREFIX)


@dataclass(frozen=True)
class KnownHead:
    """The newest version this computer has verified for a vault."""

    version: int
    record_hash: bytes
    format: int

    def __post_init__(self) -> None:
        for number in (self.version, self.format):
            require(type(number) is int and number >= 1, "local_state")
        require(
            isinstance(self.record_hash, bytes) and len(self.record_hash) == crypto.FINGERPRINT_BYTES,
            "local_state",
        )


@dataclass(frozen=True)
class VerifiedChain(Checked):
    """A chain whose creators are pinned or accepted at a recovery.

    The provisional read of a recovery hands out one more: its makers are still
    to be asked about, and nothing of it is stored.
    """

    vault_id: str
    scope: str
    versions: tuple[VerifiedVersion, ...]
    #: The service shows an app without the newer format only the older part;
    #: nothing may be written under such a chain.
    update_needed: bool = False
    token: InitVar[object] = None

    def __post_init__(self, token: object) -> None:
        require_checked(token)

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
class UnpinnedChain:
    """A chain that verifies under keys which are not all pinned.

    Only for asking a person to approve them; it holds nothing that a key could
    be opened or a signature checked with.
    """

    vault_id: str
    scope: str
    version: int
    format: int
    creator_identity_ids: tuple[str, ...]
    update_needed: bool = False


@dataclass(frozen=True)
class VerifiedRecoveryKey(Checked):
    """A registered vault recovery key that was checked."""

    vault_id: str
    escrow_id: str
    format: int
    label: str
    public_key: bytes
    proof_public_key: bytes | None
    owner_identity_id: str | None
    #: False if no signature of a pinned owner was checked, only possession of the key:
    #: the label is then the service's, and no owner is named.
    owner_verified: bool = True
    token: InitVar[object] = None

    def __post_init__(self, token: object) -> None:
        require_checked(token)


@dataclass(frozen=True)
class AcceptedRecord:
    """One exact version record a person accepted at a recovery, with the key that signed it.

    It counts for that record of that vault and for nothing else: it is no identity.
    """

    vault_id: str
    version: int
    record_hash: bytes
    identity_id: str
    sig_public_key: bytes


@dataclass(frozen=True)
class RecoveryChain:
    """A chain read to ask a person about a recovery.  Nothing of it is stored."""

    chain: VerifiedChain
    #: The records that only a key nothing pins has verified.
    only_offered: tuple[AcceptedRecord, ...]


def verify_chain(
    vault: Mapping[str, Any],
    *,
    vault_id: str,
    creators: Iterable[TrustedIdentity],
    known: KnownHead | _Unknown,
    sent_header: bool,
    held: tuple[int, bytes] | None,
    me: OwnIdentity | None = None,
    accepted: Iterable[AcceptedRecord] = (),
) -> VerifiedChain:
    """Verify every version record of a vault object and return what they prove.

    *vault_id* is the vault that was asked for.  *creators* are the identities
    this computer has pinned that may have made a version; for a personal vault
    only *me* counts.  *known* is the stored head or :data:`FIRST_SIGHT`, and *sent_header*
    whether this app told the service that it knows the newer format.  *held*
    is the version and key this computer holds from before, ``None`` if it
    holds none: no later version may commit to that key again.  *accepted* are
    single records a person accepted whose maker is not in *creators*.  Every
    refusal is a :class:`VaultRefused`.
    """
    keys = _creator_keys(creators, TrustedIdentity)
    noted = {record.version: record for record in accepted if record.vault_id == vault_id}
    chain = _checked_chain(vault, vault_id, keys, known, sent_header, me, noted)
    if held is not None:
        _refuse_held_key(chain, held)
    return chain


def verify_chain_for_recovery(
    vault: Mapping[str, Any],
    *,
    vault_id: str,
    creators: Iterable[TrustedIdentity],
    candidates: Iterable[OfferedIdentity],
    known: KnownHead | _Unknown,
    sent_header: bool,
    me: OwnIdentity | None,
) -> RecoveryChain:
    """The checks of :func:`verify_chain`, where *candidates* may also have made versions.

    Only for asking about a recovery: what a candidate signed is shown to have
    that signature, never to be right.  The caller stores nothing and opens
    nothing but what the recovery key was given.
    """
    trusted = _creator_keys(creators, TrustedIdentity)
    offered = _creator_keys(candidates, OfferedIdentity)
    keys = {**offered, **trusted}
    chain = _checked_chain(vault, vault_id, keys, known, sent_header, me)
    only = tuple(
        AcceptedRecord(vault_id, version.version, version.record_hash, version.creator_identity_id,
                       offered[version.creator_identity_id])
        for version in chain.versions
        if version.creator_identity_id not in trusted and version.creator_identity_id in offered)
    return RecoveryChain(chain, only)


def _refuse_held_key(chain: VerifiedChain, held: tuple[int, bytes]) -> None:
    from .formats import format_for  # the formats are built on this module

    require(isinstance(held, tuple) and len(held) == 2, "local_state")
    version_held, key = held
    require(type(version_held) is int and isinstance(key, bytes), "local_state")
    for version in chain.versions:
        if version.version > version_held:
            format_for(version).refuse_reused_key(key, version)


def _creator_keys(identities: Iterable[Any], kind: type) -> dict[str, bytes]:
    """The signing keys by identity id, of identities that only their factory can make."""
    require(isinstance(identities, Iterable), "unverified")
    keys: dict[str, bytes] = {}
    for identity in identities:
        require(isinstance(identity, kind), "unverified")
        # With two keys under one id one of them would silently win.
        require(keys.setdefault(identity.identity_id, identity.sig_public_key) == identity.sig_public_key,
                "unverified")
    return keys


def _checked_chain(
    vault: Mapping[str, Any],
    vault_id: str,
    keys: Mapping[str, bytes],
    known: KnownHead | _Unknown,
    sent_header: bool,
    me: OwnIdentity | None,
    accepted: Mapping[int, AcceptedRecord] | None = None,
) -> VerifiedChain:
    try:
        return _verify_chain(vault, vault_id, keys, known, sent_header, me, accepted or {})
    except VaultRefused:
        raise
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
        # A null or a wrong type anywhere is a refusal like any other.
        raise VaultRefused("malformed") from None


def check_unpinned_chain(
    vault: Mapping[str, Any],
    *,
    vault_id: str,
    candidates: Iterable[OfferedIdentity],
    known: KnownHead | _Unknown,
    sent_header: bool,
    me: OwnIdentity | None = None,
) -> UnpinnedChain:
    """The same checks with identities a person has yet to approve."""
    keys = _creator_keys(candidates, OfferedIdentity)
    chain = _checked_chain(vault, vault_id, keys, known, sent_header, me)
    creators = tuple(dict.fromkeys(version.creator_identity_id for version in chain.versions))
    return UnpinnedChain(
        chain.vault_id, chain.scope, chain.head.version, chain.format, creators, chain.update_needed)


def _verify_chain(
    vault: Mapping[str, Any],
    vault_id: str,
    creator_keys: Mapping[str, bytes],
    known: KnownHead | _Unknown,
    sent_header: bool,
    me: OwnIdentity | None,
    accepted: Mapping[int, AcceptedRecord],
) -> VerifiedChain:
    require(isinstance(vault, Mapping) and isinstance(creator_keys, Mapping), "malformed")
    require(vault.get("vault_id") == wire_text(vault_id), "vault_mismatch")
    require(sent_header is True or sent_header is False, "unverified")
    scope = wire_text(vault.get("scope"))
    require_scope(scope)
    keys = _trusted_creators(vault, scope, creator_keys, me)
    records = vault.get("versions")
    require(isinstance(records, list) and bool(records), "malformed")
    unpinned = _unpinned_creators(records, keys, accepted)
    versions: list[VerifiedVersion] = []
    previous_hash = crypto.ZERO_HASH
    for expected, record in enumerate(records, start=1):
        previous = versions[-1] if versions else None
        verified = _verify_record(
            record, vault_id, scope, expected, previous_hash, keys, unpinned, accepted.get(expected))
        require(previous is None or verified.format >= previous.format, "format_step_back")
        versions.append(verified)
        previous_hash = verified.record_hash
    head = versions[-1]
    require(wire_int(vault.get("current_version")) == head.version, "current_version")
    # Labels the service adds are checked last: they never decide anything.
    update_needed = _update_needed(vault, head.format, sent_header)
    if update_needed:
        versions = [_never_written(version) for version in versions]
    chain = checked(VerifiedChain, vault_id, scope, tuple(versions), update_needed)
    if known is not FIRST_SIGHT:
        _check_known_head(chain, known)
    return chain


def _never_written(version: VerifiedVersion) -> VerifiedVersion:
    values = {entry.name: getattr(version, entry.name) for entry in fields(version)}
    return checked(VerifiedVersion, **{**values, "update_needed": True})


def require_scope(scope: Any) -> None:
    require(isinstance(scope, str) and _SCOPE.fullmatch(scope) is not None, "malformed")


def _unpinned_creators(
    records: list, keys: Mapping[str, bytes], accepted: Mapping[int, AcceptedRecord],
) -> tuple[str, ...]:
    """The creators without a trusted key, of the records that were not accepted one by one."""
    named = (
        record.get("creator_identity_id") for number, record in enumerate(records, start=1)
        if isinstance(record, Mapping) and not _names(accepted.get(number), record))
    return tuple(dict.fromkeys(
        creator for creator in named if isinstance(creator, str) and creator and creator not in keys
    ))


def _names(noted: AcceptedRecord | None, record: Mapping[str, Any]) -> bool:
    return noted is not None and record.get("creator_identity_id") == noted.identity_id \
        and record.get("record_hash") == base64.b64encode(noted.record_hash).decode("ascii")


def _update_needed(vault: Mapping[str, Any], layout: int, sent_header: bool) -> bool:
    """A newer label or ``update_required`` is what an app without the header is shown.

    An app that sent it needs no update, so for it either is a fault.
    """
    grant = vault.get("my_grant")
    asked = grant.get("update_required") if isinstance(grant, Mapping) else None
    newer = False
    if "format" in vault and not _is_int(vault["format"], layout):
        label = vault["format"]
        require(
            not sent_header and layout == FORMAT_ONE and type(label) is int and label > layout,
            "format_label",
        )
        newer = True
    if asked is not None and asked is not False:
        require(not sent_header and layout == FORMAT_ONE and asked is True, "server_fault")
        newer = True
    return newer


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
    unpinned: tuple[str, ...],
    noted: AcceptedRecord | None = None,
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
    signer = keys.get(creator)
    by_record = signer is None and noted is not None and noted.identity_id == creator
    if by_record:
        signer = noted.sig_public_key
    if signer is None:
        raise VaultRefused("creator_not_pinned", identity_id=creator, identity_ids=unpinned)
    if commitment is None:
        layout, public_key = FORMAT_ONE, wire_bytes(public_key, crypto.KEY_BYTES)
        message = crypto.version_message(vault_id, scope, number, public_key, prev_hash, creator)
    else:
        layout, commitment = FORMAT_TWO, wire_bytes(commitment, crypto.FINGERPRINT_BYTES)
        message = crypto_v2.version_message(vault_id, scope, number, commitment, prev_hash, creator)
    signature = wire_bytes(record.get("signature"), crypto.SIGNATURE_BYTES)
    require(crypto.verify(signer, message, signature), "signature")
    record_hash = crypto.record_hash(message, signature)
    if by_record and not hmac.compare_digest(record_hash, noted.record_hash):
        raise VaultRefused("creator_not_pinned", identity_id=creator, identity_ids=unpinned or (creator,))
    require(hmac.compare_digest(record_hash, wire_bytes(record.get("record_hash"))), "record_hash")
    require("format" not in record or _is_int(record["format"], layout), "format_label")
    return checked(
        VerifiedVersion, vault_id, scope, number, layout, public_key, commitment, prev_hash, record_hash,
        creator,
    )


def _check_known_head(chain: VerifiedChain, known: KnownHead) -> None:
    require(isinstance(known, KnownHead), "unverified")
    require(known.format <= FORMAT_TWO, "update_app")
    require(known.version <= chain.head.version, "rolled_back")
    seen = chain.version(known.version)
    require(seen.record_hash == known.record_hash and seen.format == known.format, "rolled_back")
