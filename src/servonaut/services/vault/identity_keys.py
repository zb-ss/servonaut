"""The second-format keys of an identity: our own record and a teammate's.

The keys are derived from the identity bundle, so only their public record is
published.  A record from the service is never believed on its own: our own is
compared with what this computer derives, a teammate's needs both signatures
under a signing key that is pinned already, and the fingerprint seen first stays
pinned.  Pass identity objects only, never anything an error answer carries.
Nothing is sent or stored here.
"""

from __future__ import annotations

import base64
import enum
import hmac
import re
import secrets
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from . import crypto, crypto_v2, hybrid_kem
from .chain import OwnIdentity, TrustedIdentity, VaultRefused, checked, require, wire_bytes

_TEST_INFO = b"servonaut identity keys self test"

_MARK = re.compile(r"[0-9a-f]{64}")


class _Roster(enum.Enum):
    NOT_GIVEN = "not_given"


#: No roster entry to compare with; ``None`` means that the roster shows no keys.
NOT_GIVEN = _Roster.NOT_GIVEN


@dataclass(frozen=True)
class OwnKeys:
    """What to publish, and this identity as the recipient it makes us."""

    identity: TrustedIdentity
    record: dict[str, str]


class OwnRecord(enum.Enum):
    NOT_PUBLISHED = "not_published"
    PUBLISHED = "published"
    #: The right keys with a bad signature: publishing again repairs it.
    DAMAGED = "damaged"


class PeerState(enum.Enum):
    NO_KEYS = "no_keys"
    FIRST_SIGHT = "first_sight"
    PINNED = "pinned"


@dataclass(frozen=True)
class PeerKeys:
    """A teammate with the keys that may be used; on first sight, pin them."""

    identity: TrustedIdentity
    state: PeerState


def _b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _derive(identity: OwnIdentity) -> tuple[bytes, bytes, bytes, bytes]:
    kem_seed, dsa_seed = crypto_v2.identity_key_seeds(
        identity.signing_seed, identity.encryption_secret_key, identity.identity_id
    )
    return kem_seed, dsa_seed, hybrid_kem.public_key(kem_seed), hybrid_kem.dsa_public_key(dsa_seed)


def own_keys(identity: OwnIdentity, *, exposed: bool) -> OwnKeys:
    """Derive, sign and try out our keys record.  An exposed identity never publishes."""
    require(exposed is False, "identity_exposed")
    kem_seed, dsa_seed, kem_public, dsa_public = first = _derive(identity)
    require(_derive(identity) == first, "key_mismatch")
    record_fingerprint = crypto_v2.keys_fingerprint(identity.fingerprint, kem_public, dsa_public)
    message = crypto_v2.keys_message(
        identity.identity_id, identity.user_id, identity.fingerprint, kem_public, dsa_public
    )
    signature = crypto.sign(identity.signing_seed, message)
    dsa_signature = hybrid_kem.dsa_sign(dsa_seed, message)
    require(
        crypto.verify(identity.sig_public_key, message, signature)
        and hybrid_kem.dsa_verify(dsa_public, message, dsa_signature),
        "key_mismatch",
    )
    probe = secrets.token_bytes(32)
    sealed = hybrid_kem.seal(probe, kem_public, _TEST_INFO)
    opened = hybrid_kem.open_sealed(sealed, kem_seed, _TEST_INFO, len(probe))
    require(hmac.compare_digest(opened, probe), "key_mismatch")
    record = {
        "suite": crypto_v2.SUITE,
        "kem_public_key": _b64(kem_public),
        "dsa_public_key": _b64(dsa_public),
        "keys_fingerprint": record_fingerprint.hex(),
        "signature": _b64(signature),
        "dsa_signature": _b64(dsa_signature),
    }
    trusted = checked(
        TrustedIdentity, identity.identity_id, identity.user_id, identity.sig_public_key,
        identity.enc_public_key, kem_public, dsa_public,
    )
    return OwnKeys(trusted, record)


@dataclass(frozen=True)
class _Record:
    kem_public_key: bytes
    dsa_public_key: bytes
    fingerprint: bytes
    signature: bytes
    dsa_signature: bytes


def _hex32(value: Any) -> bytes:
    require(isinstance(value, str) and len(value) == 64, "keys_invalid")
    try:
        return bytes.fromhex(value)
    except ValueError:
        raise VaultRefused("keys_invalid") from None


def _parse(record: Any) -> _Record:
    require(isinstance(record, Mapping), "keys_invalid")
    require(record.get("suite") == crypto_v2.SUITE, "keys_unknown_suite")
    try:
        return _Record(
            wire_bytes(record.get("kem_public_key"), hybrid_kem.PUBLIC_KEY_BYTES),
            wire_bytes(record.get("dsa_public_key"), hybrid_kem.DSA_PUBLIC_KEY_BYTES),
            _hex32(record.get("keys_fingerprint")),
            wire_bytes(record.get("signature"), crypto.SIGNATURE_BYTES),
            wire_bytes(record.get("dsa_signature"), hybrid_kem.DSA_SIGNATURE_BYTES),
        )
    except VaultRefused as exc:
        if exc.code != "malformed":
            raise
        raise VaultRefused("keys_invalid") from None


def _names(wire: Any, identity_id: str, user_id: int, fingerprint: bytes) -> bool:
    """Whether an identity object is about exactly this identity."""
    return (
        isinstance(wire, Mapping)
        and wire.get("identity_id") == identity_id
        and type(wire.get("user_id")) is int
        and wire.get("user_id") == user_id
        and wire.get("fingerprint") == fingerprint.hex()
    )


def _signed(record: _Record, identity: TrustedIdentity | OwnIdentity) -> bool:
    return crypto_v2.verify_keys_record(
        identity_sig_public_key=identity.sig_public_key,
        identity_id=identity.identity_id,
        user_id=identity.user_id,
        fingerprint=identity.fingerprint,
        kem_public_key=record.kem_public_key,
        dsa_public_key=record.dsa_public_key,
        record_fingerprint=record.fingerprint,
        signature=record.signature,
        dsa_signature=record.dsa_signature,
    )


def check_own_record(identity: OwnIdentity, wire: Any, *, published: bytes | None) -> OwnRecord:
    """Compare our identity as the service shows it with what we derive ourselves.

    *wire* is the identity object with the complete record and *published* the
    fingerprint kept from the first time the record was read back.
    """
    require(published is None or isinstance(published, bytes), "local_state")
    if isinstance(wire, Mapping):
        # Another identity of ours is a reset elsewhere, not a substituted key.
        shown = (wire.get("identity_id"), wire.get("fingerprint"))
        ours = (identity.identity_id, identity.fingerprint.hex())
        require(
            not all(isinstance(value, str) for value in shown) or shown == ours, "not_this_identity"
        )
    require(
        _names(wire, identity.identity_id, identity.user_id, identity.fingerprint), "own_keys_differ"
    )
    if wire.get("keys_v2") is None:
        require(published is None, "own_keys_vanished")
        return OwnRecord.NOT_PUBLISHED
    try:
        record = _parse(wire["keys_v2"])
    except VaultRefused:
        raise VaultRefused("own_keys_differ") from None
    _, _, kem_public, dsa_public = _derive(identity)
    expected = crypto_v2.keys_fingerprint(identity.fingerprint, kem_public, dsa_public)
    require(
        record.kem_public_key == kem_public
        and record.dsa_public_key == dsa_public
        and record.fingerprint == expected
        and published in (None, expected),
        "own_keys_differ",
    )
    return OwnRecord.PUBLISHED if _signed(record, identity) else OwnRecord.DAMAGED


def shown_keys_fingerprint(wire: Mapping[str, Any], shown: Any) -> bytes | None:
    """The keys fingerprint of an offered identity whose keys record it signed; ``None``: it has none."""
    if wire.get("keys_v2") is None:
        return None
    record = _parse(wire["keys_v2"])
    if not _signed(record, shown):
        raise VaultRefused("keys_invalid", identity_id=shown.identity_id)
    return record.fingerprint


def _require_listed(listed: Any, fingerprint: bytes) -> None:
    """The short form of a roster entry, where one is given, names the record's fingerprint."""
    if listed is not NOT_GIVEN:
        require(
            isinstance(listed, Mapping)
            and listed.get("suite") == crypto_v2.SUITE
            and listed.get("keys_fingerprint") == fingerprint.hex(),
            "keys_invalid",
        )


def declared_keys_fingerprint(record: Any, *, listed: Any = NOT_GIVEN) -> bytes | None:
    """What a teammate's keys record declares, where no signature can be checked.

    The rules of :func:`peer_keys` that need no signature: the record has its
    shape, and it is there exactly as the roster entry shows it.
    """
    if record is None:
        require(listed is None or listed is NOT_GIVEN, "keys_invalid")
        return None
    fingerprint = _parse(record).fingerprint
    _require_listed(listed, fingerprint)
    return fingerprint


def peer_keys(
    wire: Any, trusted: TrustedIdentity, *, pinned: bytes | None, listed: Any = NOT_GIVEN
) -> PeerKeys:
    """The keys of a teammate whose signing key is pinned as *trusted*.

    *wire* is the identity object with the complete record, *listed* the short
    form of a roster entry (or :data:`NOT_GIVEN`) and *pinned* the keys fingerprint kept from before.
    A record that changed or vanished refuses: there is no way back to the first
    format for a pinned person.
    """
    require(isinstance(trusted, TrustedIdentity), "unverified")
    require(pinned is None or isinstance(pinned, bytes), "local_state")
    who = trusted.identity_id
    plain = checked(
        TrustedIdentity, who, trusted.user_id, trusted.sig_public_key, trusted.enc_public_key
    )
    require(_names(wire, who, trusted.user_id, trusted.fingerprint), "keys_invalid")
    if wire.get("keys_v2") is None:
        if pinned is not None:
            raise VaultRefused("keys_vanished", identity_id=who)
        require(listed is None or listed is NOT_GIVEN, "keys_invalid")
        return PeerKeys(plain, PeerState.NO_KEYS)
    record = _parse(wire["keys_v2"])
    if not _signed(record, plain):
        raise VaultRefused("keys_invalid", identity_id=who)
    _require_listed(listed, record.fingerprint)
    if pinned is not None and not hmac.compare_digest(pinned, record.fingerprint):
        raise VaultRefused("keys_changed", identity_id=who)
    keyed = checked(
        TrustedIdentity, who, trusted.user_id, trusted.sig_public_key, trusted.enc_public_key,
        record.kem_public_key, record.dsa_public_key,
    )
    return PeerKeys(keyed, PeerState.FIRST_SIGHT if pinned is None else PeerState.PINNED)


# --- The exposed mark -------------------------------------------------------


def is_exposed(kept: str | None, fingerprint: bytes) -> bool:
    """Whether the stored mark is about the identity with this fingerprint.

    This is the one way to read the mark.  *kept* is ``None`` or the 64 hex
    digits, lower case, of the identity that is exposed.
    """
    require(kept is None or (isinstance(kept, str) and _MARK.fullmatch(kept) is not None), "local_state")
    return kept == fingerprint.hex()


def _names_another(wire: Mapping[str, Any], fingerprint: bytes) -> bool:
    """Whether the object's keys make another identity; without both keys that is not known."""
    try:
        shown = crypto.identity_fingerprint(
            wire_bytes(wire.get("sig_public_key"), crypto.KEY_BYTES),
            wire_bytes(wire.get("enc_public_key"), crypto.KEY_BYTES))
    except (VaultRefused, ValueError):
        return False
    return shown != fingerprint


def learned_exposed(kept: str | None, fingerprint: bytes, wire: Any = None) -> str | None:
    """The mark to store: the hex fingerprint of an exposed identity, or ``None``.

    *kept* is the stored mark, ``None`` if the state has none, *fingerprint* that
    of our identity now and *wire* our own identity object.  An object whose keys
    are another identity's says nothing about this one; anything there but false or nothing at all
    counts as the mark.  Once known it stays for that identity, whatever is said
    later; only a new identity ends it.
    """
    marked = is_exposed(kept, fingerprint)
    mine = fingerprint.hex()
    if isinstance(wire, Mapping) and not _names_another(wire, fingerprint):
        said = wire.get("bundle_sent_v1")
        marked = marked or not (said is None or said is False)
    return mine if marked else None


def require_new_use(exposed: bool, vault_format: int) -> None:
    """No new grant and no new secret under exposed keys; reading is never asked here."""
    require(exposed is False or vault_format == 1, "identity_exposed")
