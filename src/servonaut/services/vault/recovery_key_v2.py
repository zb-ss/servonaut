"""A vault's own recovery key in the second format: making it and using it.

A key is shown to a person only after everything that can be known to fail was
checked.  In a recovery, the typed key decides which registered key is asked
for a challenge, and the proof is built here from values of this computer.
Nothing is sent or stored.
"""

from __future__ import annotations

import base64
import enum
import hashlib
import hmac
import json
import uuid
from collections.abc import Collection, Iterable, Mapping
from dataclasses import InitVar, dataclass, field
from typing import Any

from . import crypto, crypto_v2, hybrid_kem
from .chain import (
    FORMAT_ONE,
    FORMAT_TWO,
    Checked,
    OfferedIdentity,
    OwnIdentity,
    TrustedIdentity,
    VaultRefused,
    VerifiedChain,
    VerifiedRecoveryKey,
    checked,
    require,
    wire_bytes,
)
from .format_upgrade import StepRefused, require_no_step_back
from .formats import TWO, is_label, recovery_keys_digest
from .identity_keys import OwnRecord, require_new_use
from .owner_tags import own_tag
from .removed_keys import Revocation, revocation
from .rewrap_rule import Signers, require_current_creator

_IDENTITY_PREFIX = "SVRK1"
_PREFIXES = {1: "SVTR1", 2: crypto_v2.RECOVERY_KEY_PREFIX}
#: Who may give the vault key to a recovery key.
_GRANTERS = frozenset({"owner", "admin"})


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
        "vault_moved_on": "the vault was changed since it was read here; read the vault again",
        "other_vault": "this belongs to another vault",
        "recovery_challenge_invalid": "the service's challenge is not what this recovery expects",
        "recovery_granter_unknown": "the vault key was given to the recovery key by someone this computer "
                                    "does not know",
        "recovery_grant_invalid": "what the recovery key was given cannot be verified",
        "rotate_first": "rotate the vault key before anything else is written",
        "owner_unknown": "this computer can't check who made this recovery key; it may have been made under an "
                         "earlier identity of the owner that this computer has not seen",
        "owner_compromised": "This recovery key was registered with a vault identity that was reported as lost "
                             "or stolen. Keep it only if its owner made it and still has the printed key; "
                             "otherwise it has to be removed.",
        "record_changed": "the service lists other keys under this recovery key's ID than the ones this computer "
                          "knows",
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


def require_able(
    chain: VerifiedChain, me: OwnIdentity, is_owner: bool, own_record: OwnRecord, exposed: bool
) -> None:
    """Whether this person can use a recovery key here: said before one is typed."""
    _require_able(chain, me, is_owner, own_record, exposed)


def uncheckable_keys(
    chain: VerifiedChain, records: Iterable[Any], owners: Iterable[TrustedIdentity], *,
    recorded: Collection[str] = (), unrecorded_owners: Collection[str] | None = None,
) -> list[Mapping[str, Any]]:
    """The live records that no identity of the owner known here signed.

    *unrecorded_owners*, if given, are the only owners believed about a key
    that is not in *recorded*, the keys this computer has a record of.
    """
    pinned = {owner.identity_id: owner for owner in owners}
    found = []
    for escrow_id, record, differing in _live(records):
        if differing:
            continue
        owner = _owner_of(record, chain, pinned)[0]
        if owner is None or _not_believed(owner, escrow_id in recorded, unrecorded_owners):
            found.append(record)
    return found


def _not_believed(owner: TrustedIdentity, recorded: bool, unrecorded_owners: Collection[str] | None) -> bool:
    return not recorded and unrecorded_owners is not None and owner.identity_id not in unrecorded_owners


# --- Before writing ---------------------------------------------------------


def require_may_write(
    chain: VerifiedChain,
    signers: Signers,
    *,
    note: RotationOwed | None,
    removal: RemovalOwed | None,
    exposed: bool,
    writes_with_key: bool,
    value_format: int | None = None,
) -> None:
    """The one check before anything is written to a vault.

    Not for the change of the vault key itself, which is what several of these
    refusals ask for.  *note* and *removal* are what the state holds for this
    vault, *exposed* what this computer keeps about the own identity and
    *value_format* the format of a grant, wrap or recovery key that is about to
    be built.  *writes_with_key* is false for a delete or a removal: nothing is
    sealed to the vault key, and the change of that key may need one first.
    """
    _require(isinstance(chain, VerifiedChain) and isinstance(signers, Signers), "not_checked")
    _require(not chain.update_needed, "update_needed")
    if value_format is not None:
        require_no_step_back(chain.format, value_format)
    require_new_use(exposed, chain.format)
    _require(isinstance(writes_with_key, bool), "not_checked")
    if not writes_with_key:
        _require(value_format is None, "not_checked")
        return
    for owed_note in (note, removal):
        require_no_rotation_owed(owed_note, chain)
    require_current_creator(chain.head, signers)


# --- Making one -------------------------------------------------------------


@dataclass(frozen=True)
class MadeRecoveryKey:
    """What to send, and the key to show once."""

    printed: str = field(repr=False)
    registration: dict[str, Any]
    #: For ``escrow_grants``, right after the registration.
    grant: dict[str, str]
    facts: VerifiedRecoveryKey

    @property
    def short_id(self) -> str:
        """Shown beside the printed key, so that a later question names the sheet."""
        return self.facts.escrow_id[:8]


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
    note: RotationOwed | None,
    removal: RemovalOwed | None,
) -> MadeRecoveryKey:
    """A new recovery key with its registration and its grant of the current version."""
    _require_able(chain, me, is_owner, own_record, exposed)
    _require(is_label(label), "label_invalid")
    require_may_write(chain, signers, note=note, removal=removal, exposed=exposed, writes_with_key=True)
    made = TWO.new_recovery_key(vault_id=chain.vault_id, label=label, owner=me)
    grant = TWO.seal_recovery_grant(vault_key, chain.head, made.facts, me)
    # Tried with the text the person will keep, before anybody sees it.
    # Opening checks the result against the version's commitment and raises.
    secret = typed_key(made.display, vault_format=FORMAT_TWO)
    TWO.open_recovery_grant(
        {**grant, "version": chain.head.version, "granter_identity_id": me.identity_id},
        chain.head, made.facts, me.public, secret,
    )
    tag = own_tag(
        secret, vault_id=chain.vault_id, scope=chain.head.scope, escrow_id=made.facts.escrow_id, me=me)
    registration = {**made.body, "owner_tag": base64.b64encode(tag).decode("ascii")}
    return MadeRecoveryKey(made.display, registration, grant, made.facts)


# --- Using one --------------------------------------------------------------


def typed_key(text: str, *, vault_format: int) -> bytes:
    """The secret of a typed vault recovery key; a key of another kind says which it is."""
    _require(isinstance(text, str) and vault_format in _PREFIXES, "recovery_key_unreadable")
    # The kind is in the first characters, however the rest was typed.
    start = crypto.normalize_recovery_key(text)
    _require(not start.startswith(_IDENTITY_PREFIX), "identity_recovery_key_typed")
    wanted = _PREFIXES[vault_format]
    for other_format, other in _PREFIXES.items():
        _require(other == wanted or not start.startswith(other), f"format{other_format}_recovery_key_typed")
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
    #: ``owner_compromised``: to be said; the typed key proves the record all the same.
    problem: str | None = None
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
    except (VaultRefused, AttributeError, TypeError, ValueError):
        return False


def tagged_identity(identity: OfferedIdentity) -> TrustedIdentity:
    """An earlier identity of one's own whose tag the typed key verified.

    Good for the signature of that key's record, and nothing else.
    """
    return checked(
        TrustedIdentity, identity.identity_id, identity.user_id, identity.sig_public_key, identity.enc_public_key)


def find_recovery_key(
    text: str,
    *,
    chain: VerifiedChain,
    records: Iterable[Any],
    me: OwnIdentity,
    is_owner: bool,
    own_record: OwnRecord,
    exposed: bool,
    signers: Signers,
    owners: Iterable[TrustedIdentity] = (),
    remembered: Iterable[VerifiedRecoveryKey] = (),
    usable_ids: Collection[str] | None = None,
) -> FoundRecoveryKey:
    """Find which of the vault's recovery keys was typed.

    *records* is the vault object's list.  The typed key itself proves the
    registered one, so *owners*, the pinned identities of the owner, earlier ones
    included, only add a check; without the right one the label of the result is
    not verified, and so is one signed with an identity marked compromised.
    *remembered* the recovery keys this computer
    verified before and *usable_ids* those the service says open the current
    version, if it says.
    """
    _require_able(chain, me, is_owner, own_record, exposed)
    _require(isinstance(signers, Signers), "not_checked")
    secret = typed_key(text, vault_format=FORMAT_TWO)
    pinned = {owner.identity_id: owner for owner in owners}
    matching = [record for record in records if _belongs(secret, record)]
    if not matching:
        for known in remembered:
            if known.vault_id == chain.vault_id and known.format == FORMAT_TWO:
                _require(TWO.recovery_public_key(secret, known.escrow_id) != known.public_key,
                         "recovery_key_removed")
        raise RecoveryRefused("recovery_key_wrong")
    # The revocation is not signed: a record is verified first, and a live copy wins.
    proven, compromised = [], set()
    for record in matching:
        owner, signed_as = _owner_of(record, chain, pinned)
        if owner is not None and _is_compromised(owner, signers):
            compromised.add(record.get("escrow_id"))
            owner, signed_as = None, record
        try:
            proven.append((record, TWO.proved_recovery_key(
                signed_as, version=chain.head, secret=secret, owner=owner)))
        except (VaultRefused, crypto.VaultCryptoError):
            continue
    _require(proven, "recovery_record_invalid")
    live = [recovery for record, recovery in proven if revocation(record) is Revocation.LIVE]
    if not live:
        removed = any(revocation(record) is Revocation.REMOVED for record, _ in proven)
        raise RecoveryRefused("recovery_key_removed" if removed else "recovery_record_invalid")
    # A copy under the pinned owner's signature goes before one whose label is nobody's word.
    recovery = max(live, key=lambda found: found.owner_verified)
    _require(usable_ids is None or recovery.escrow_id in usable_ids, "recovery_not_current")
    problem = None
    if not recovery.owner_verified and recovery.escrow_id in compromised:
        problem = "owner_compromised"
    return FoundRecoveryKey(recovery, chain, me, secret, problem, _CHECKED)


@dataclass(frozen=True)
class RotationOwed:
    """Written to the state before a recover request is sent.

    Until a newer version of the vault is verified, nothing else is written.
    """

    vault_id: str
    version: int
    escrow_id: str
    keys_digest: bytes
    #: The account that recovered: the note counts for it only.
    user_id: int


@dataclass(frozen=True)
class RemovalOwed:
    """Written to the state before a recovery key is removed.

    The removed key only stops working once this computer has changed the vault
    key: a version that another computer made meanwhile may be sealed to it.
    """

    vault_id: str
    version: int
    #: The account that removed: the note counts for it only.
    user_id: int
    #: The keys removed since the vault key was last changed here.
    escrow_ids: frozenset[str]
    #: The newest version seen once they were gone from the list; only a later one
    #: was made without them.  ``None``: not seen yet.
    removed_at: int | None = None


def require_note(note: Any) -> None:
    """A note this computer wrote is whole; anything else is its own damage."""
    require(isinstance(note, (RotationOwed, RemovalOwed)), "local_state")
    require(isinstance(note.vault_id, str) and bool(note.vault_id), "local_state")
    require(type(note.version) is int and note.version >= 1, "local_state")
    require(type(note.user_id) is int and note.user_id >= 1, "local_state")
    if isinstance(note, RemovalOwed):
        require(
            isinstance(note.escrow_ids, frozenset) and bool(note.escrow_ids)
            and all(isinstance(escrow_id, str) and escrow_id for escrow_id in note.escrow_ids),
            "local_state",
        )
        require(note.removed_at is None or (type(note.removed_at) is int and note.removed_at >= 1), "local_state")
    if isinstance(note, RotationOwed):
        require(isinstance(note.escrow_id, str) and bool(note.escrow_id), "local_state")
        require(
            isinstance(note.keys_digest, bytes) and len(note.keys_digest) == crypto.FINGERPRINT_BYTES,
            "local_state",
        )


def require_no_rotation_owed(note: RotationOwed | RemovalOwed | None, chain: VerifiedChain) -> None:
    """At every write to a vault but the rotation itself: none is owed.

    After a recovery any newer version settles that.  After a removal nothing
    does but dropping the note, whatever the version.
    """
    _require(isinstance(chain, VerifiedChain), "not_checked")
    if note is None:
        return
    require_note(note)
    _require(note.vault_id == chain.vault_id, "other_vault")
    _require(isinstance(note, RotationOwed) and chain.head.version > note.version, "rotate_first")


@dataclass(frozen=True)
class Recovery(Checked):
    """The body of the recover request.  A rotation follows before anything else is written."""

    body: dict[str, Any]
    #: Write this to the state before the body is sent.
    owed: RotationOwed
    vault_key: bytes = field(repr=False)
    token: InitVar[object] = None

    def __post_init__(self, token: object) -> None:
        _require(token is _CHECKED, "not_checked")

    @property
    def vault_id(self) -> str:
        return self.owed.vault_id

    @property
    def version(self) -> int:
        return self.owed.version


@dataclass(frozen=True)
class OpenedGrant:
    """The vault key a recovery key was given, and by whom: one answer to one challenge."""

    giver_id: str
    version: int
    sealed_key_sha256: bytes
    vault_key: bytes = field(repr=False)
    challenge: Mapping[str, Any] = field(repr=False)


def open_challenge(
    found: FoundRecoveryKey, response: Any, *, givers: Mapping[str, TrustedIdentity | OfferedIdentity]
) -> OpenedGrant:
    """Check the service's answer to the challenge request and open what the recovery key was given.

    *givers* hold the signing key of the identity the grant may come from.  That
    the signature verifies says nothing about whether that identity may be
    believed: the caller decides this before anything is built from the result.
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
        _require(type(version) is int, "recovery_not_current")
        _require(version <= head.version, "vault_moved_on")
        _require(version == head.version, "recovery_not_current")
    try:
        wire_bytes(challenge.get("value"), crypto_v2.CHALLENGE_BYTES)
    except VaultRefused:
        raise RecoveryRefused("recovery_challenge_invalid") from None
    giver = givers.get(str(grant.get("granter_identity_id")))
    _require(giver is not None, "recovery_granter_unknown")
    try:
        vault_key = TWO.open_recovery_grant(grant, head, found.recovery, giver, found.secret)
        sealed = wire_bytes(grant.get("sealed_private_key"))
    except (VaultRefused, crypto.VaultCryptoError, crypto.IntegrityError):
        raise RecoveryRefused("recovery_grant_invalid") from None
    return OpenedGrant(giver.identity_id, head.version, crypto.sha256(sealed), vault_key, challenge)


def build_recovery(found: FoundRecoveryKey, opened: OpenedGrant) -> Recovery:
    """The proof, our own grant and the note of the key change, from one opened grant."""
    _require(isinstance(found, FoundRecoveryKey) and isinstance(opened, OpenedGrant), "not_checked")
    head = found.chain.head
    body: dict[str, Any] = dict(
        TWO.recovery_proof(opened.challenge, head, found.recovery, found.secret, found.me)
    )
    body["grant"] = TWO.seal_grant(opened.vault_key, head, found.me.with_keys, found.me)
    tag = own_tag(found.secret, vault_id=head.vault_id, scope=head.scope, escrow_id=found.escrow_id, me=found.me)
    body["owner_tag"] = base64.b64encode(tag).decode("ascii")
    owed = RotationOwed(
        head.vault_id, head.version, found.escrow_id,
        recovery_keys_digest(found.recovery.public_key, found.recovery.proof_public_key),
        found.me.user_id,
    )
    return Recovery(body, owed, opened.vault_key, _CHECKED)


# --- At a rotation ------------------------------------------------------------


class RotationStep(enum.Enum):
    #: Rotate, sealing the new key to ``seal``, after every key in ``left_out`` is removed.
    ROTATE = "rotate"
    #: Ask about ``questions`` first.
    ASK = "ask"
    #: The owner said no: remove ``declined``, then rotate.
    REMOVE_FIRST = "remove_first"
    #: An admin said no: nothing is rotated; only the owner can remove a key.
    ASK_OWNER = "ask_owner"
    #: A key removed here is listed again and an admin may not remove it: ask the team owner.
    OWNER_MUST_REMOVE = "owner_must_remove"


@dataclass(frozen=True)
class KnownRecoveryKey:
    """A recovery key whose owner's signature this computer once verified."""

    label: str
    #: The day of the first time.
    first_verified: str
    #: :func:`.formats.recovery_keys_digest` of what was verified.
    keys_digest: bytes


@dataclass(frozen=True)
class RecoveryKeyQuestion:
    """A live recovery key a person has to decide about.

    An answer is given for this very question: it holds for what was shown, and
    another record under the same id is another question.

    Without *problem* nothing shows that it was given the current vault key, and
    a yes seals the new one to it; so too with ``grant_proof_invalid``, where the
    key is the owner's and only the note of who gave it access is wrong, and with
    ``owner_compromised``, where the record verifies but the identity behind it
    was reported as lost or stolen (see :func:`compromised_key_question`).  With
    any other problem it cannot be checked: it is never sealed to, a yes changes
    nothing, and only removing it goes on.
    """

    escrow_id: str
    #: ``None`` if the owner's signature on the record does not verify.
    label: str | None
    #: As the service says it; not signed, so no part of what an answer is for.
    created_at: str | None = field(compare=False)
    #: ``None``: nothing is wrong with it that this computer could tell; or
    #: ``grant_proof_invalid``, ``recovery_record_invalid``, ``record_changed``,
    #: ``owner_compromised``, ``owner_unknown`` or ``listed_again``.
    problem: str | None = None
    #: The label this computer verified for this id before; ``None``: it never did.
    known_label: str | None = None
    #: What names the public keys listed now, also where they can't be read.
    keys_digest: bytes | None = None
    #: The identity whose signature on the record was checked; ``None``: none was.
    signed_by: str | None = None


def compromised_key_question(question: RecoveryKeyQuestion, owner_name: str | None = None) -> str:
    """What to ask about an ``owner_compromised`` key; no *owner_name*: the owner is asked."""
    said = "This recovery key was registered with a vault identity that was reported as lost or stolen."
    holds = "you made it and still have" if owner_name is None else f"{owner_name} made it and still has"
    return (
        f"{said} Say yes only if {holds} the printed key; otherwise it has to be removed. You are asked "
        "every time until a new recovery key is made and this one is removed."
    )


@dataclass(frozen=True)
class RecoveryRotation:
    step: RotationStep
    seal: tuple[VerifiedRecoveryKey, ...] = ()
    questions: tuple[RecoveryKeyQuestion, ...] = ()
    declined: tuple[str, ...] = ()
    #: Keys this computer removed that are still listed; removed again before a rotation.
    left_out: tuple[str, ...] = ()
    #: Keys the state remembers: verified under a pinned owner just now and either
    #: sealed to or known already.
    verified: tuple[VerifiedRecoveryKey, ...] = ()
    #: Listed with other keys than the printed ones that were typed or used: removed, not asked about.
    other_keys: tuple[str, ...] = ()
    #: Typed or used keys that are kept although the identity that registered them was reported.
    reported_typed: frozenset[str] = frozenset()
    #: Those of ``seal`` that have the current vault key already, by a proof that was checked.
    proven: frozenset[str] = frozenset()


def _proven(record: Mapping[str, Any], chain: VerifiedChain, key: VerifiedRecoveryKey, signers: Signers) -> bool:
    proof = record.get("grant_proof")
    if proof is None:
        return False
    named = proof.get("granter_identity_id") if isinstance(proof, Mapping) else None
    require(isinstance(named, str), "grant_proof_invalid")
    member = signers.current(chain.head).get(named)
    if (
        member is None or member.role not in _GRANTERS or named in signers.compromised()
        or (not chain.head.personal and member.identity.user_id in signers.awaiting_approval)
    ):
        return False  # could not have made the grant: the same as no proof
    return TWO.verify_grant_proof(record, chain.head, key, member.identity)


def proven_recovery_keys(
    chain: VerifiedChain, *, keys: Iterable[VerifiedRecoveryKey], records: Iterable[Any], signers: Signers
) -> frozenset[str]:
    """The ids of those *keys* whose record proves a grant of the current version.

    The granter is a current owner or admin of the vault, not marked
    compromised and not waiting for approval.
    """
    _require(isinstance(chain, VerifiedChain) and isinstance(signers, Signers), "not_checked")
    by_id = {key.escrow_id: key for key in keys if key.vault_id == chain.vault_id and key.format == FORMAT_TWO}
    return frozenset(
        record["escrow_id"] for record in records
        if isinstance(record, Mapping) and isinstance(record.get("escrow_id"), str)
        and record["escrow_id"] in by_id and revocation(record) is Revocation.LIVE
        and _proven(record, chain, by_id[record["escrow_id"]], signers)
    )


def owner_verified_keys(
    chain: VerifiedChain, records: Iterable[Any], owners: Iterable[TrustedIdentity],
) -> list[VerifiedRecoveryKey]:
    """The listed keys whose record verifies under one of the owner's identities."""
    pinned = {owner.identity_id: owner for owner in owners}
    found = []
    for _, record, differing in _live(records):
        owner, signed_as = _owner_of(record, chain, pinned)
        key = None if differing else _verified(signed_as, chain, owner)
        if key is not None:
            found.append(key)
    return found


def kept_keys_as_made(
    chain: VerifiedChain, records: Iterable[Any], me: OwnIdentity, registered_here: Mapping[str, bytes],
) -> frozenset[str]:
    """The ids of the noted keys listed exactly as this computer made them, under its own signature."""
    return frozenset(
        escrow_id for escrow_id, record, differing in _live(records)
        if not differing and escrow_id in registered_here and _listed_digest(record) == registered_here[escrow_id]
        and _verified(record, chain, me.with_keys) is not None
    )


def listed_digests(records: Iterable[Any]) -> dict[str, bytes]:
    """What names the public keys each live record lists, signed or not; see :func:`_listed_digest`."""
    return {escrow_id: _listed_digest(record) for escrow_id, record, _ in _live(records)}


def listed_recovery_keys(records: Iterable[Any]) -> frozenset[str]:
    """The ids of the recovery keys a vault still lists."""
    return frozenset(escrow_id for escrow_id, _, _ in _live(records))


def _listed_digest(record: Mapping[str, Any]) -> bytes:
    """What names the public keys a record lists, signed or not.

    Keys that can't be read are named by the fields as they are listed: an
    answer about them is for no others.  That never equals a digest of keys.
    """
    if (digest := readable_digest(record)) is not None:
        return digest
    fields = [record.get(name) for name in ("kem_public_key", "proof_public_key", "enc_public_key")]
    return hashlib.sha256(
        crypto.msg("recovery-key-unreadable", json.dumps(fields, sort_keys=True, default=str).encode())).digest()


def readable_digest(record: Mapping[str, Any]) -> bytes | None:
    """The digest of the public keys a record lists; ``None``: they can't be read."""
    try:
        return recovery_keys_digest(
            wire_bytes(record.get("kem_public_key"), hybrid_kem.PUBLIC_KEY_BYTES),
            wire_bytes(record.get("proof_public_key"), crypto.KEY_BYTES),
        )
    except VaultRefused:
        return None


def _is_compromised(owner: TrustedIdentity, signers: Signers) -> bool:
    return (
        owner.identity_id in signers.compromised()
        or owner.fingerprint in signers.compromised_fingerprints
        or owner.sig_public_key in signers.compromised_signing_keys
    )


def _owner_of(
    record: Mapping[str, Any], chain: VerifiedChain, pinned: Mapping[str, TrustedIdentity]
) -> tuple[TrustedIdentity | None, Mapping[str, Any]]:
    """The pinned identity of the owner behind a record, and the record as that one signed it.

    The named owner id is not signed by anything but the record itself, so before
    a record counts as unknown it is tried against every pinned identity.
    """
    named = pinned.get(str(record.get("owner_identity_id")))
    if named is not None:
        return named, record
    for owner in pinned.values():
        signed_as = {**record, "owner_identity_id": owner.identity_id}
        if _verified(signed_as, chain, owner) is not None:
            return owner, signed_as
    return None, record


def _live(records: Iterable[Any]) -> list[tuple[str, Mapping[str, Any], bool]]:
    """Id, record and whether it is unusable as listed, for every key that is not removed."""
    live: dict[str, Mapping[str, Any]] = {}
    differing: set[str] = set()
    for record in records:
        _require(isinstance(record, Mapping), "recovery_record_invalid")
        revoked = revocation(record)
        if revoked is Revocation.REMOVED:
            continue
        # Without an id there is nothing that could be removed.
        _require(_is_id(record.get("escrow_id")), "recovery_record_invalid")
        # Two records under one id would leave the choice to the order of the list.
        if live.setdefault(record["escrow_id"], record) != record or revoked is Revocation.UNREADABLE:
            differing.add(record["escrow_id"])
    return [(escrow_id, live[escrow_id], escrow_id in differing) for escrow_id in sorted(live)]


def _is_id(value: Any) -> bool:
    try:
        return isinstance(value, str) and str(uuid.UUID(value)) == value
    except ValueError:
        return False


def _verified(
    record: Mapping[str, Any], chain: VerifiedChain, owner: TrustedIdentity | None
) -> VerifiedRecoveryKey | None:
    """The record under its pinned owner's signature, or ``None``."""
    if owner is None:
        return None
    try:
        return TWO.verify_recovery_key(record, vault_id=chain.vault_id, owner=owner)
    except (VaultRefused, crypto.VaultCryptoError):
        return None


def _question(
    record: Mapping[str, Any], label: str | None, problem: str | None,
    known: KnownRecoveryKey | None, keys_digest: bytes | None, *,
    signed_by: str | None = None,
) -> RecoveryKeyQuestion:
    made = record.get("created_at")
    return RecoveryKeyQuestion(
        record["escrow_id"], label, made if isinstance(made, str) else None, problem,
        None if known is None else known.label, keys_digest, signed_by)


def _not_as_removed(listed: bytes | None, noted: bytes | None) -> str | None:
    """Why a removed key is asked about before it is removed again; ``None``: it lists the very keys noted then."""
    if listed is None:
        return "recovery_record_invalid"
    if noted is None:
        return "listed_again"
    return None if hmac.compare_digest(listed, noted) else "record_changed"


def another_than_declined(answers: Mapping[RecoveryKeyQuestion, bool], escrow_id: str, keys_digest: bytes) -> bool:
    """Whether a no was for other public keys under this id than these, and nobody was asked about these."""
    asked = {question.keys_digest: answer for question, answer in answers.items() if question.escrow_id == escrow_id}
    return False in asked.values() and keys_digest not in asked


def _said_no(answers: Mapping[RecoveryKeyQuestion, bool], escrow_id: str, keys_digest: bytes) -> bool:
    """A no counts for these keys whatever else holds, also once the question would read differently."""
    return any(
        answer is False and (asked.escrow_id, asked.keys_digest) == (escrow_id, keys_digest)
        for asked, answer in answers.items()
    )


def _require_answers(answers: Mapping[Any, Any] | None) -> Mapping[RecoveryKeyQuestion, bool]:
    answers = {} if answers is None else answers
    require(all(isinstance(asked, RecoveryKeyQuestion) for asked in answers), "local_state")
    return answers


def recovery_keys_at_rotation(
    chain: VerifiedChain,
    *,
    records: Iterable[Any],
    owners: Iterable[TrustedIdentity],
    signers: Signers,
    may_remove: bool,
    removed_ids: Collection[str],
    removed_as: Mapping[str, bytes] | None = None,
    known: Mapping[str, KnownRecoveryKey],
    answers: Mapping[RecoveryKeyQuestion, bool] | None = None,
    note: RotationOwed | None,
    registered_here: Mapping[str, bytes] | None = None,
    own_identity_id: str | None = None,
    typed: Mapping[str, bytes] | None = None,
    unrecorded_owners: Collection[str] | None = None,
) -> RecoveryRotation:
    """Which recovery keys a new version of the vault key is sealed to.

    Unasked only to a key with a proof of the current grant, and to the key just
    used for a recovery (*note*, while it is about this version).  *owners* are the
    pinned identities of the current owner, earlier ones included.  *may_remove*
    is whether this person may remove a recovery key.  *removed_ids* this computer
    remembers as removed; they are never sealed to, and are removed again unasked
    only while the very public keys noted in *removed_as* are listed: anything else
    under such an id is asked about, also where none were noted or can be read.
    *answers* holds the person's yes or no to the questions returned before; a no
    counts whatever else holds.
    *known* is what this computer verified before.  A key in *registered_here*,
    made and kept on this computer and not yet proven, is sealed to unasked when
    *own_identity_id* signed its record and it lists the public keys noted then;
    the caller leaves out any whose removal was asked for.  A key that cannot be checked,
    that an identity not among *owners* registered, or that is listed with other
    keys than the known ones, is never sealed to: it is asked about, and only a no
    moves past it, so that one bad record does not keep the vault key from ever
    being changed.  A verified key of an identity marked compromised is sealed to
    after a yes only: neither a grant proof nor its use just now is enough.

    *unrecorded_owners*, if given, are the only owners believed about a key this
    computer has no record of (``None``: everybody among *owners* counts).
    """
    _require(isinstance(chain, VerifiedChain) and isinstance(signers, Signers), "not_checked")
    _require(not chain.update_needed, "update_needed")
    _require(chain.format == FORMAT_TWO, "older_format")
    # A caller's mistake in the signers is said here, not taken for a record's.
    signers.current(chain.head)
    if note is not None:
        require(isinstance(note, RotationOwed), "local_state")
        require_note(note)
        _require(note.vault_id == chain.vault_id, "other_vault")
        # A note about an earlier version has been settled by a change of the key.
        note = note if note.version == chain.head.version else None
    pinned = {owner.identity_id: owner for owner in owners}
    answers = _require_answers(answers)
    seal, questions, declined, left_out, signed_keys = [], [], [], [], []
    other_keys, reported_typed, proven = [], set(), set()
    for escrow_id, record, differing in _live(records):
        used = note is not None and escrow_id == note.escrow_id
        digest, before = _listed_digest(record), known.get(escrow_id)
        readable = None if differing else readable_digest(record)
        if escrow_id in removed_ids:
            problem = _not_as_removed(readable, (removed_as or {}).get(escrow_id))
            if problem is None:
                left_out.append(escrow_id)
            elif _said_no(answers, escrow_id, digest):
                declined.append(escrow_id)
            else:
                questions.append(_question({"escrow_id": escrow_id}, None, problem, before, digest, signed_by=None))
            continue
        owner, signed_as = _owner_of(record, chain, pinned)
        recorded = used or before is not None or escrow_id in (registered_here or {})
        if owner is not None and _not_believed(owner, recorded, unrecorded_owners):
            owner = None
        signed = None if differing else _verified(signed_as, chain, owner)
        key, label, problem, unasked = None, None, None, False
        # Of a key typed in this run, or used for the recovery this change follows.
        printed = (typed or {}).get(escrow_id) or (note.keys_digest if used else None)
        if differing:
            problem = "recovery_record_invalid"
        elif printed is not None:
            # The printed key proves these public keys and no others, whatever is listed.
            if not hmac.compare_digest(digest, printed):
                other_keys.append(escrow_id)
                continue
            label = None if signed is None else signed.label
            try:
                key = TWO.noted_recovery_key(record, vault_id=chain.vault_id, keys_digest=printed)
                key, unasked = signed or key, True
                if str(record.get("owner_identity_id")) in signers.compromised() or (
                        owner is not None and _is_compromised(owner, signers)):
                    reported_typed.add(escrow_id)
            except (VaultRefused, crypto.VaultCryptoError):
                problem = "recovery_record_invalid"
        elif owner is not None and _is_compromised(owner, signers) and signed is None:
            problem = "recovery_record_invalid"
        elif before is not None and readable is not None and readable != before.keys_digest:
            label, problem = None if signed is None else signed.label, "record_changed"
        elif owner is not None and _is_compromised(owner, signers):
            # A proof only shows that somebody's app sealed to it, perhaps before
            # the report: always a person's decision.
            key, label, problem = signed, signed.label, "owner_compromised"
        elif owner is None:
            problem = "owner_unknown"
        elif signed is None:
            problem = "recovery_record_invalid"
        else:
            key, label = signed, signed.label
            try:
                if unasked := _proven(signed_as, chain, key, signers):
                    proven.add(escrow_id)
            except (VaultRefused, crypto.VaultCryptoError):
                # The key is the owner's; only the note of who gave it access is wrong.
                problem = "grant_proof_invalid"
            noted = (registered_here or {}).get(escrow_id)
            unasked = unasked or (
                noted is not None and noted == digest and owner.identity_id == own_identity_id)
        # With no owner to check against, no label and no date is anybody's word.
        shown = {"escrow_id": escrow_id} if problem == "owner_unknown" else record
        question = _question(
            shown, label, problem, before, digest,
            signed_by=None if signed is None else signed.owner_identity_id)
        if _said_no(answers, escrow_id, digest):
            declined.append(escrow_id)
        elif key is not None and (unasked or answers.get(question) is True):
            seal.append(key)
        else:
            questions.append(question)
        sound = problem in (None, "grant_proof_invalid", "owner_compromised")
        if signed is not None and sound and escrow_id not in declined:
            signed_keys.append(signed)
    if questions:
        step = RotationStep.ASK
    elif may_remove is True:
        step = RotationStep.REMOVE_FIRST if declined or other_keys else RotationStep.ROTATE
    elif declined or other_keys:
        step = RotationStep.ASK_OWNER
    else:
        step = RotationStep.OWNER_MUST_REMOVE if left_out else RotationStep.ROTATE
    sealed = tuple(seal) if step is RotationStep.ROTATE else ()
    # A key that was only shown is never one this computer "verified before".
    kept = {key.escrow_id for key in sealed}
    verified = tuple(key for key in signed_keys if key.escrow_id in kept or key.escrow_id in known)
    return RecoveryRotation(
        step, sealed, tuple(questions), tuple(declined), tuple(left_out), verified, tuple(other_keys),
        frozenset(reported_typed), frozenset(proven & {key.escrow_id for key in sealed}))


def require_rotated_since(recovery: Recovery, chain: VerifiedChain) -> None:
    """Before any write after a recovery: the key of that vault was rotated."""
    _require(isinstance(recovery, Recovery), "not_checked")
    require_no_rotation_owed(recovery.owed, chain)


# --- At an opening by the owner ---------------------------------------------


class Owed(enum.Enum):
    NOTHING = "nothing"
    #: Make a recovery key.
    REGISTER = "register"
    #: Give the current vault key to ``grant``.
    GRANT = "grant"
    #: Ask about ``questions`` first: a yes gives the key the vault key, a no removes it.
    ASK = "ask"
    #: Remove ``declined`` and change the vault key.
    REMOVE = "remove"


@dataclass(frozen=True)
class OwedRecovery:
    step: Owed
    grant: tuple[str, ...] = ()
    questions: tuple[RecoveryKeyQuestion, ...] = ()
    declined: tuple[str, ...] = ()
    #: Of each of ``grant``: its id, the digest of the public keys, and the signing identity a
    #: person said yes to (``None``: made and noted on this computer).
    sealable: tuple[tuple[str, bytes, str | None], ...] = field(default=(), compare=False)


def owed_recovery_key(
    chain: VerifiedChain,
    *,
    me: OwnIdentity,
    is_owner: bool,
    had_recovery_key: bool | None,
    records: Iterable[Any],
    my_identity_ids: Collection[str] = (),
    owners: Iterable[TrustedIdentity],
    signers: Signers,
    removed_ids: Collection[str],
    registered_here: Mapping[str, bytes],
    known: Mapping[str, KnownRecoveryKey],
    answers: Mapping[RecoveryKeyQuestion, bool] | None = None,
    note: RotationOwed | None,
    removal: RemovalOwed | None,
    every_unfinished: bool = False,
    unrecorded_owners: Collection[str] | None = None,
) -> OwedRecovery:
    """What an upgraded vault still owes its owner; asked at every opening.

    *had_recovery_key* is what this computer noted at the upgrade, ``None`` on a
    computer that did not see it, which asks too.  *records* is the vault
    object's list.  *my_identity_ids* are the earlier identities of the owner:
    their keys are still the owner's; *owners* are those identities as pinned.
    A key that none of the pinned identities signed is asked about, and so is one
    this computer has no record of unless its owner is in *unrecorded_owners*
    (``None``: everybody pinned counts).
    *removed_ids* were removed here: they get nothing and are no way back.  Only
    a key in *registered_here*, made on this computer and not yet proven, with
    the digest noted then, gets the vault key unasked; such a key is finished
    whatever the history of the vault.  *known* is what this computer verified
    before.  *note* and *removal* refuse everything while a change of the vault
    key is owed.  *every_unfinished* is for a person making a key: then every
    own key without a proof counts, also where nothing is owed for an upgrade.
    """
    _require(isinstance(chain, VerifiedChain) and isinstance(me, OwnIdentity), "not_checked")
    _require(isinstance(signers, Signers), "not_checked")
    for owed_note in (note, removal):
        require_no_rotation_owed(owed_note, chain)
    if is_owner is not True:
        return OwedRecovery(Owed.NOTHING)
    signers.current(chain.head)
    owner_ids = {me.identity_id, *my_identity_ids}
    pinned = {owner.identity_id: owner for owner in (*owners, me.with_keys)}
    mine = {}
    for escrow_id, record, differing in _live(records):
        if differing or escrow_id in removed_ids:
            continue
        owner, signed_as = _owner_of(record, chain, pinned)
        recorded = escrow_id in known or escrow_id in registered_here
        if owner is not None and _not_believed(owner, recorded, unrecorded_owners):
            owner = None
        key = _verified(signed_as, chain, owner)
        if owner is None or (key is not None and owner.identity_id in owner_ids):
            mine[escrow_id] = (record, signed_as, owner, key)
    upgraded = chain.format >= FORMAT_TWO and any(version.format == FORMAT_ONE for version in chain.versions)
    if not every_unfinished and (not upgraded or had_recovery_key is False):
        # Nothing is owed for the upgrade; a registration begun here still is.
        mine = {escrow_id: found for escrow_id, found in mine.items() if escrow_id in registered_here}
        if not mine:
            return OwedRecovery(Owed.NOTHING)
    elif not mine:
        return OwedRecovery(Owed.REGISTER if upgraded else Owed.NOTHING)
    answers = _require_answers(answers)
    grant, sealable, questions, declined = [], [], [], []
    for escrow_id, (record, signed_as, owner, key) in sorted(mine.items()):
        digest = _listed_digest(record)
        before = known.get(escrow_id)
        noted = registered_here.get(escrow_id)
        problem, granted = None, False
        if owner is None:
            problem = "owner_unknown"
        elif any(other is not None and other != digest
                 for other in (noted, None if before is None else before.keys_digest)):
            problem = "record_changed"
        else:
            problem = "owner_compromised" if _is_compromised(owner, signers) else None
            try:
                granted = _proven(signed_as, chain, key, signers)
            except (VaultRefused, crypto.VaultCryptoError):
                pass
        question = _question(
            {"escrow_id": escrow_id}, None if key is None else key.label, problem, before, digest,
            signed_by=None if key is None else key.owner_identity_id)
        if _said_no(answers, escrow_id, digest):
            declined.append(escrow_id)
        elif problem in (None, "owner_compromised") and granted:
            continue
        elif problem is None and noted == digest and owner.identity_id == me.identity_id:
            grant.append(escrow_id)
            sealable.append((escrow_id, digest, None))
        elif problem in (None, "owner_compromised") and answers.get(question) is True:
            grant.append(escrow_id)
            sealable.append((escrow_id, digest, key.owner_identity_id))
        else:
            questions.append(question)
    if questions:
        return OwedRecovery(Owed.ASK, questions=tuple(questions), declined=tuple(declined))
    if declined:
        return OwedRecovery(Owed.REMOVE, declined=tuple(declined))
    if not grant:
        return OwedRecovery(Owed.NOTHING)
    return OwedRecovery(Owed.GRANT, grant=tuple(grant), sealable=tuple(sealable))
