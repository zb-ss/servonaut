"""A vault's own recovery key in the second format: making it and using it.

A key is shown to a person only after everything that can be known to fail was
checked.  In a recovery, the typed key decides which registered key is asked
for a challenge, and the proof is built here from values of this computer.
Nothing is sent or stored.
"""

from __future__ import annotations

from collections.abc import Collection, Iterable, Mapping
from dataclasses import InitVar, dataclass, field
from typing import Any

from . import crypto, crypto_v2, hybrid_kem
from .chain import (
    FORMAT_TWO,
    Checked,
    OwnIdentity,
    TrustedIdentity,
    VaultRefused,
    VerifiedChain,
    VerifiedRecoveryKey,
    wire_bytes,
)
from .format_upgrade import StepRefused
from .formats import TWO, is_label
from .identity_keys import OwnRecord
from .rewrap_rule import Signers, require_current_creator

_IDENTITY_PREFIX = "SVRK1"
_PREFIXES = {1: "SVTR1", 2: crypto_v2.RECOVERY_KEY_PREFIX}


class RecoveryRefused(StepRefused):
    contradictions = frozenset({
        "recovery_record_invalid", "recovery_grant_invalid", "recovery_challenge_invalid",
    })
    texts = {
        **StepRefused.texts,
        "owner_only": "only the owner of the vault can do this",
        "older_format": "this vault has the older format; use its own recovery steps",
        "label_invalid": "a label has 1 to 100 characters, no control characters and no blanks at its ends",
        "identity_recovery_key_typed": "this is the recovery key of your identity (SVRK1); it adds a computer, "
                                       "it does not open a vault",
        "format1_recovery_key_typed": "this is a recovery key of the older format (SVTR1); this vault was "
                                      "upgraded and takes only its new recovery key (SVTR2)",
        "format2_recovery_key_typed": "this is a recovery key of the newer format (SVTR2); this vault has the "
                                      "older format and takes a key that starts with SVTR1",
        "recovery_key_unreadable": "this is not a complete recovery key; check what you typed",
        "recovery_key_wrong": "this recovery key does not belong to this vault",
        "recovery_key_removed": "this is a recovery key of this vault, but the vault does not have it any more",
        "recovery_record_invalid": "the record of this recovery key cannot be verified",
        "recovery_not_current": "this recovery key does not open the current version of the vault",
        "recovery_challenge_invalid": "the service's challenge is not what this recovery expects",
        "recovery_granter_unknown": "the vault key was given to the recovery key by someone this computer "
                                    "does not know",
        "recovery_grant_invalid": "what the recovery key was given cannot be verified",
        "rotate_first": "rotate the vault key before anything else is written",
    }


def _require(condition: object, code: str) -> None:
    if not condition:
        raise RecoveryRefused(code)


_CHECKED = object()


def _require_able(
    chain: VerifiedChain, me: OwnIdentity, is_owner: bool, own_record: OwnRecord, exposed: bool
) -> None:
    """Everything known before a key is made or used."""
    _require(isinstance(chain, VerifiedChain) and isinstance(me, OwnIdentity), "not_checked")
    _require(not chain.update_needed, "update_needed")
    _require(chain.format == FORMAT_TWO, "older_format")
    _require(is_owner is True, "owner_only")
    if chain.head.personal:
        _require(chain.scope == f"user:{me.user_id}", "owner_only")
    _require(hybrid_kem.is_usable(), "kem_unavailable")
    _require(exposed is False, "identity_exposed")
    _require(own_record is OwnRecord.PUBLISHED, "own_keys_missing")


# --- Making one -------------------------------------------------------------


@dataclass(frozen=True)
class MadeRecoveryKey:
    """What to send, and the key to show once."""

    printed: str = field(repr=False)
    registration: dict[str, Any]
    #: For ``escrow_grants``, right after the registration.
    grant: dict[str, str]
    facts: VerifiedRecoveryKey


def make_recovery_key(
    chain: VerifiedChain,
    *,
    vault_key: bytes,
    label: str,
    me: OwnIdentity,
    is_owner: bool,
    own_record: OwnRecord,
    exposed: bool,
    signers: Signers,
) -> MadeRecoveryKey:
    """A new recovery key with its registration and its grant of the current version."""
    _require_able(chain, me, is_owner, own_record, exposed)
    _require(is_label(label), "label_invalid")
    require_current_creator(chain.head, signers)
    made = TWO.new_recovery_key(vault_id=chain.vault_id, label=label, owner=me)
    grant = TWO.seal_recovery_grant(vault_key, chain.head, made.facts, me)
    return MadeRecoveryKey(made.display, made.body, grant, made.facts)


# --- Using one --------------------------------------------------------------


def typed_key(text: str, *, vault_format: int) -> bytes:
    """The secret of a typed vault recovery key; a key of another kind says which it is."""
    _require(isinstance(text, str) and vault_format in _PREFIXES, "recovery_key_unreadable")
    prefix = text.strip().upper().split("-", 1)[0]
    _require(prefix != _IDENTITY_PREFIX, "identity_recovery_key_typed")
    wanted = _PREFIXES[vault_format]
    for other_format, other in _PREFIXES.items():
        _require(prefix != other or other == wanted, f"format{other_format}_recovery_key_typed")
    try:
        return crypto.parse_recovery_key(text, prefix=wanted)
    except ValueError:
        raise RecoveryRefused("recovery_key_unreadable") from None


@dataclass(frozen=True)
class FoundRecoveryKey(Checked):
    """The registered key a typed key belongs to: only now is a challenge asked for."""

    recovery: VerifiedRecoveryKey
    chain: VerifiedChain
    me: OwnIdentity
    secret: bytes = field(repr=False)
    token: InitVar[object] = None

    def __post_init__(self, token: object) -> None:
        _require(token is _CHECKED, "not_checked")

    @property
    def escrow_id(self) -> str:
        return self.recovery.escrow_id


def _belongs(secret: bytes, record: Any) -> bool:
    """Whether the typed key makes the public key a record names, verified or not."""
    try:
        public = wire_bytes(record.get("kem_public_key"), hybrid_kem.PUBLIC_KEY_BYTES)
        return TWO.recovery_public_key(secret, record.get("escrow_id")) == public
    except (AttributeError, TypeError, ValueError):
        return False


def find_recovery_key(
    text: str,
    *,
    chain: VerifiedChain,
    records: Iterable[Any],
    me: OwnIdentity,
    is_owner: bool,
    own_record: OwnRecord,
    exposed: bool,
    owners: Iterable[TrustedIdentity] = (),
    remembered: Iterable[VerifiedRecoveryKey] = (),
    usable_ids: Collection[str] | None = None,
) -> FoundRecoveryKey:
    """Find which of the vault's recovery keys was typed.

    *records* is the vault object's list.  The typed key itself proves the
    registered one, so *owners*, the pinned identities of the owner, earlier ones
    included, only add a check; without the right one the label of the result is
    not verified.  *remembered* the recovery keys this computer
    verified before and *usable_ids* those the service says open the current
    version, if it says.
    """
    _require_able(chain, me, is_owner, own_record, exposed)
    secret = typed_key(text, vault_format=FORMAT_TWO)
    pinned = {owner.identity_id: owner for owner in owners}
    matching = [record for record in records if _belongs(secret, record)]
    if not matching:
        for known in remembered:
            if known.vault_id == chain.vault_id and known.format == FORMAT_TWO:
                _require(TWO.recovery_public_key(secret, known.escrow_id) != known.public_key,
                         "recovery_key_removed")
        raise RecoveryRefused("recovery_key_wrong")
    record = matching[0]
    _require(record.get("revoked_at") is None, "recovery_key_removed")
    owner = pinned.get(str(record.get("owner_identity_id")))
    try:
        recovery = TWO.proved_recovery_key(record, vault_id=chain.vault_id, secret=secret, owner=owner)
    except (VaultRefused, crypto.VaultCryptoError):
        raise RecoveryRefused("recovery_record_invalid") from None
    _require(usable_ids is None or recovery.escrow_id in usable_ids, "recovery_not_current")
    return FoundRecoveryKey(recovery, chain, me, secret, _CHECKED)


@dataclass(frozen=True)
class Recovery(Checked):
    """The body of the recover request.  A rotation follows before anything else is written."""

    body: dict[str, Any]
    version: int
    vault_key: bytes = field(repr=False)
    token: InitVar[object] = None

    def __post_init__(self, token: object) -> None:
        _require(token is _CHECKED, "not_checked")


def answer_challenge(
    found: FoundRecoveryKey, response: Any, *, pinned: Mapping[str, TrustedIdentity]
) -> Recovery:
    """Check the service's answer to the challenge request and build the proof and the grant.

    *pinned* are the identities this computer trusts, one of which must have
    given the vault key to the recovery key.
    """
    _require(isinstance(found, FoundRecoveryKey), "not_checked")
    head = found.chain.head
    _require(
        isinstance(response, Mapping) and response.get("escrow_id") == found.escrow_id,
        "recovery_challenge_invalid",
    )
    grant, challenge = response.get("escrow_grant"), response.get("challenge")
    _require(isinstance(grant, Mapping) and isinstance(challenge, Mapping), "recovery_challenge_invalid")
    for version in (response.get("version"), grant.get("version")):
        _require(type(version) is int and version == head.version, "recovery_not_current")
    try:
        wire_bytes(challenge.get("value"), crypto_v2.CHALLENGE_BYTES)
    except VaultRefused:
        raise RecoveryRefused("recovery_challenge_invalid") from None
    granter = pinned.get(str(grant.get("granter_identity_id")))
    _require(granter is not None, "recovery_granter_unknown")
    try:
        vault_key = TWO.open_recovery_grant(grant, head, found.recovery, granter, found.secret)
    except (VaultRefused, crypto.VaultCryptoError, crypto.IntegrityError):
        raise RecoveryRefused("recovery_grant_invalid") from None
    body: dict[str, Any] = dict(
        TWO.recovery_proof(challenge, head, found.recovery, found.secret, found.me)
    )
    body["grant"] = TWO.seal_grant(vault_key, head, found.me.with_keys, found.me)
    return Recovery(body, head.version, vault_key, _CHECKED)


def require_rotated_since(recovery: Recovery, chain: VerifiedChain) -> None:
    """Before any write after a recovery: the key was rotated."""
    _require(isinstance(recovery, Recovery) and isinstance(chain, VerifiedChain), "not_checked")
    _require(chain.head.version > recovery.version, "rotate_first")
