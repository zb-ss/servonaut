"""A vault's own recovery key in the second format: making it and using it.

A key is shown to a person only after everything that can be known to fail was
checked.  In a recovery, the typed key decides which registered key is asked
for a challenge, and the proof is built here from values of this computer.
Nothing is sent or stored.
"""

from __future__ import annotations

import enum
import uuid
from collections.abc import Collection, Iterable, Mapping
from dataclasses import InitVar, dataclass, field
from typing import Any

from . import crypto, crypto_v2, hybrid_kem
from .chain import (
    FORMAT_ONE,
    FORMAT_TWO,
    Checked,
    OwnIdentity,
    TrustedIdentity,
    VaultRefused,
    VerifiedChain,
    VerifiedRecoveryKey,
    require,
    wire_bytes,
)
from .format_upgrade import StepRefused, require_no_step_back
from .formats import TWO, is_label, recovery_keys_digest
from .identity_keys import OwnRecord, require_new_use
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


# --- Before writing ---------------------------------------------------------


def require_may_write(
    chain: VerifiedChain,
    signers: Signers,
    *,
    note: RotationOwed | None,
    removal: RemovalOwed | None,
    exposed: bool,
    value_format: int | None = None,
) -> None:
    """The one check before anything is written under the current vault key.

    For every write, grant and recovery key registration; not for the change of
    the vault key itself, which is what several of these refusals ask for.
    *note* and *removal* are what the state holds for this vault, *exposed* what
    this computer keeps about the own identity and *value_format* the format of
    a grant, wrap or recovery key that is about to be built.
    """
    _require(isinstance(chain, VerifiedChain) and isinstance(signers, Signers), "not_checked")
    _require(not chain.update_needed, "update_needed")
    if value_format is not None:
        require_no_step_back(chain.format, value_format)
    require_new_use(exposed, chain.format)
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
    require_may_write(chain, signers, note=note, removal=removal, exposed=exposed)
    made = TWO.new_recovery_key(vault_id=chain.vault_id, label=label, owner=me)
    grant = TWO.seal_recovery_grant(vault_key, chain.head, made.facts, me)
    # Tried with the text the person will keep, before anybody sees it.
    # Opening checks the result against the version's commitment and raises.
    TWO.open_recovery_grant(
        {**grant, "version": chain.head.version, "granter_identity_id": me.identity_id},
        chain.head, made.facts, me.public, typed_key(made.display, vault_format=FORMAT_TWO),
    )
    return MadeRecoveryKey(made.display, made.body, grant, made.facts)


# --- Using one --------------------------------------------------------------


def typed_key(text: str, *, vault_format: int) -> bytes:
    """The secret of a typed vault recovery key; a key of another kind says which it is."""
    _require(isinstance(text, str) and vault_format in _PREFIXES, "recovery_key_unreadable")
    # The kind is in the first characters, however the rest was typed.
    start = text.strip().upper()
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
    # The revocation is not signed: a record is verified first, and a live copy wins.
    proven = []
    for record in matching:
        owner = pinned.get(str(record.get("owner_identity_id")))
        try:
            proven.append((record, TWO.proved_recovery_key(
                record, version=chain.head, secret=secret, owner=owner)))
        except (VaultRefused, crypto.VaultCryptoError):
            continue
    _require(proven, "recovery_record_invalid")
    live = [recovery for record, recovery in proven if _revocation(record) is _Revocation.LIVE]
    if not live:
        removed = any(_revocation(record) is _Revocation.REMOVED for record, _ in proven)
        raise RecoveryRefused("recovery_key_removed" if removed else "recovery_record_invalid")
    # A copy under the pinned owner's signature goes before one whose label is nobody's word.
    recovery = max(live, key=lambda found: found.owner_verified)
    _require(usable_ids is None or recovery.escrow_id in usable_ids, "recovery_not_current")
    return FoundRecoveryKey(recovery, chain, me, secret, _CHECKED)


@dataclass(frozen=True)
class RotationOwed:
    """Written to the state before a recover request is sent.

    Until a newer version of the vault is verified, nothing else is written.
    """

    vault_id: str
    version: int
    escrow_id: str
    keys_digest: bytes


@dataclass(frozen=True)
class RemovalOwed:
    """Written to the state before a recovery key is removed.

    The removed key only stops working once this computer has changed the vault
    key: a version that another computer made meanwhile may be sealed to it.
    """

    vault_id: str
    version: int


def require_note(note: Any) -> None:
    """A note this computer wrote is whole; anything else is its own damage."""
    require(isinstance(note, (RotationOwed, RemovalOwed)), "local_state")
    require(isinstance(note.vault_id, str) and bool(note.vault_id), "local_state")
    require(type(note.version) is int and note.version >= 1, "local_state")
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


def recovery_key_for_rotation(record: Any, *, note: RotationOwed) -> VerifiedRecoveryKey:
    """The key that was just used, for the rotation that follows, without a pinned owner.

    Its public keys are the ones noted at the recovery.  The label is not verified.
    """
    require(isinstance(note, RotationOwed), "local_state")
    require_note(note)
    _require(
        isinstance(record, Mapping) and record.get("escrow_id") == note.escrow_id,
        "recovery_record_invalid",
    )
    revoked = _revocation(record)
    _require(revoked is not _Revocation.REMOVED, "recovery_key_removed")
    _require(revoked is _Revocation.LIVE, "recovery_record_invalid")
    try:
        return TWO.noted_recovery_key(record, vault_id=note.vault_id, keys_digest=note.keys_digest)
    except (VaultRefused, crypto.VaultCryptoError):
        raise RecoveryRefused("recovery_record_invalid") from None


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


def answer_challenge(
    found: FoundRecoveryKey, response: Any, *, pinned: Mapping[str, TrustedIdentity]
) -> Recovery:
    """Check the service's answer to the challenge request and build the proof and the grant.

    *pinned* are the pinned identities of those who may give the vault key to a
    recovery key: the vault's owner, earlier identities included, and its
    admins.  One of them must have done so.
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
    owed = RotationOwed(
        head.vault_id, head.version, found.escrow_id,
        recovery_keys_digest(found.recovery.public_key, found.recovery.proof_public_key),
    )
    return Recovery(body, owed, vault_key, _CHECKED)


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


@dataclass(frozen=True)
class KnownRecoveryKey:
    """A recovery key whose owner's signature this computer once verified."""

    label: str
    #: The day of the first time.
    first_verified: str


@dataclass(frozen=True)
class RecoveryKeyQuestion:
    """A live recovery key a person has to decide about.

    Without *problem* nothing shows that it was given the current vault key, and
    a yes seals the new one to it; so too with ``grant_proof_invalid``, where the
    key is the owner's and only the note of who gave it access is wrong.  With
    any other problem it cannot be checked: it is never sealed to, a yes changes
    nothing, and only removing it goes on.
    """

    escrow_id: str
    #: ``None`` if the owner's signature on the record does not verify.
    label: str | None
    #: As the service says it; not signed.
    created_at: str | None
    #: ``None``, ``grant_proof_invalid``, ``recovery_record_invalid`` or
    #: ``owner_unknown``: nothing is wrong with it that this computer could tell.
    problem: str | None = None
    #: The label this computer verified for this id before; ``None``: it never did.
    known_label: str | None = None


@dataclass(frozen=True)
class RecoveryRotation:
    step: RotationStep
    seal: tuple[VerifiedRecoveryKey, ...] = ()
    questions: tuple[RecoveryKeyQuestion, ...] = ()
    declined: tuple[str, ...] = ()
    #: Keys this computer removed that are still listed; removed again before a rotation.
    left_out: tuple[str, ...] = ()
    #: Keys whose record verified under a pinned owner just now; the state remembers them.
    verified: tuple[VerifiedRecoveryKey, ...] = ()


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
        and record["escrow_id"] in by_id and _revocation(record) is _Revocation.LIVE
        and _proven(record, chain, by_id[record["escrow_id"]], signers)
    )


class _Revocation(enum.Enum):
    LIVE = "live"
    REMOVED = "removed"
    UNREADABLE = "unreadable"


def _revocation(record: Mapping[str, Any]) -> _Revocation:
    """Whether the list says a key is removed: nothing is live, a date is removed."""
    said = record.get("revoked_at")
    if said is None:
        return _Revocation.LIVE
    return _Revocation.REMOVED if isinstance(said, str) and said else _Revocation.UNREADABLE


def _live(records: Iterable[Any]) -> list[tuple[str, Mapping[str, Any], bool]]:
    """Id, record and whether it is unusable as listed, for every key that is not removed."""
    live: dict[str, Mapping[str, Any]] = {}
    differing: set[str] = set()
    for record in records:
        _require(isinstance(record, Mapping), "recovery_record_invalid")
        revoked = _revocation(record)
        if revoked is _Revocation.REMOVED:
            continue
        # Without an id there is nothing that could be removed.
        _require(_is_id(record.get("escrow_id")), "recovery_record_invalid")
        # Two records under one id would leave the choice to the order of the list.
        if live.setdefault(record["escrow_id"], record) != record or revoked is _Revocation.UNREADABLE:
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
    known: KnownRecoveryKey | None,
) -> RecoveryKeyQuestion:
    made = record.get("created_at")
    return RecoveryKeyQuestion(
        record["escrow_id"], label, made if isinstance(made, str) else None, problem,
        None if known is None else known.label)


def recovery_keys_at_rotation(
    chain: VerifiedChain,
    *,
    records: Iterable[Any],
    owners: Iterable[TrustedIdentity],
    signers: Signers,
    is_owner: bool,
    removed_ids: Collection[str],
    known: Mapping[str, KnownRecoveryKey],
    answers: Mapping[str, bool] | None = None,
    note: RotationOwed | None = None,
) -> RecoveryRotation:
    """Which recovery keys a new version of the vault key is sealed to.

    Unasked only to a key with a proof of the current grant, and to the key just
    used for a recovery (*note*, while it is about this version).  *owners* are the
    pinned identities of the current owner, earlier ones included.  *removed_ids*
    this computer remembers as removed; they are never sealed to.  *answers* holds
    the person's yes or no by recovery key id; a no counts whatever else holds.
    *known* is what this computer verified before, for the questions.  A
    key that cannot be checked, or that an identity not among *owners* registered,
    is asked about, and only a no moves past it: one bad record must not keep the
    vault key from ever being changed.
    """
    _require(isinstance(chain, VerifiedChain) and isinstance(signers, Signers), "not_checked")
    _require(not chain.update_needed, "update_needed")
    _require(chain.format == FORMAT_TWO, "older_format")
    if note is not None:
        require(isinstance(note, RotationOwed), "local_state")
        require_note(note)
        _require(note.vault_id == chain.vault_id, "other_vault")
        # A note about an earlier version has been settled by a change of the key.
        note = note if note.version == chain.head.version else None
    pinned = {owner.identity_id: owner for owner in owners}
    answers = {} if answers is None else answers
    seal, questions, declined, left_out, verified = [], [], [], [], []
    for escrow_id, record, differing in _live(records):
        owner = pinned.get(str(record.get("owner_identity_id")))
        used = note is not None and escrow_id == note.escrow_id
        if escrow_id in removed_ids:
            left_out.append(escrow_id)
            continue
        signed = None if differing else _verified(record, chain, owner)
        if signed is not None:
            verified.append(signed)
        answer = answers.get(escrow_id)
        if answer is False:
            declined.append(escrow_id)
            continue
        if owner is None and not used and not differing:
            # No label and no date: nothing on the record is anybody's word here.
            questions.append(_question({"escrow_id": escrow_id}, None, "owner_unknown", known.get(escrow_id)))
            continue
        key, label, problem = None, None, "recovery_record_invalid"
        if not differing and used:
            label = None if signed is None else signed.label
            try:
                key, problem = recovery_key_for_rotation(record, note=note), None
            except RecoveryRefused:
                pass
        elif signed is not None:
            key, label, problem = signed, signed.label, None
            try:
                proven = _proven(record, chain, key, signers)
            except (VaultRefused, crypto.VaultCryptoError):
                # The key is the owner's; only the note of who gave it access is wrong.
                proven, problem = False, "grant_proof_invalid"
            if not (proven or answer is True):
                key = None
        if key is not None:
            seal.append(key)
        else:
            questions.append(_question(record, label, problem, known.get(escrow_id)))
    if questions:
        step = RotationStep.ASK
    elif declined:
        step = RotationStep.REMOVE_FIRST if is_owner is True else RotationStep.ASK_OWNER
    else:
        step = RotationStep.ROTATE
    return RecoveryRotation(
        step, tuple(seal) if step is RotationStep.ROTATE else (), tuple(questions), tuple(declined),
        tuple(left_out), tuple(verified),
    )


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


def owed_recovery_key(
    chain: VerifiedChain,
    *,
    me: OwnIdentity,
    is_owner: bool,
    had_recovery_key: bool | None,
    verified_recovery_keys: Iterable[VerifiedRecoveryKey],
    granted: Collection[str] = (),
    my_identity_ids: Collection[str] = (),
    removed_ids: Collection[str] = (),
    registered_here: Collection[str] = (),
    answers: Mapping[str, bool] | None = None,
    note: RotationOwed | None = None,
    removal: RemovalOwed | None = None,
) -> OwedRecovery:
    """What an upgraded vault still owes its owner; asked at every opening.

    *had_recovery_key* is what this computer noted at the upgrade, ``None`` on a
    computer that did not see it, which asks too.  *verified_recovery_keys* are
    the live ones of the vault and *granted* those with a proof of a grant of the
    current version (:func:`proven_recovery_keys`); what the service only says
    does not count.  *my_identity_ids* are the earlier identities of the owner:
    their keys are still the owner's.  *removed_ids* were removed here: they get
    nothing and are no way back.  Only a key in *registered_here*, made on this
    computer and not yet proven, gets the vault key unasked.  *note* and
    *removal* refuse everything while a change of the vault key is owed.
    """
    _require(isinstance(chain, VerifiedChain) and isinstance(me, OwnIdentity), "not_checked")
    for owed_note in (note, removal):
        require_no_rotation_owed(owed_note, chain)
    upgraded = chain.format >= FORMAT_TWO and any(version.format == FORMAT_ONE for version in chain.versions)
    if not upgraded or is_owner is not True or had_recovery_key is False:
        return OwedRecovery(Owed.NOTHING)
    owner_ids = {me.identity_id, *my_identity_ids}
    mine = {key.escrow_id: key for key in verified_recovery_keys
            if key.vault_id == chain.vault_id and key.format == FORMAT_TWO
            and key.owner_identity_id in owner_ids and key.escrow_id not in removed_ids}
    if not mine:
        return OwedRecovery(Owed.REGISTER)
    answers = {} if answers is None else answers
    grant, questions, declined = [], [], []
    for escrow_id, key in sorted(mine.items()):
        answer = answers.get(escrow_id)
        if answer is False:
            declined.append(escrow_id)
        elif escrow_id in granted:
            continue
        elif escrow_id in registered_here or answer is True:
            grant.append(escrow_id)
        else:
            questions.append(RecoveryKeyQuestion(escrow_id, key.label, None))
    if questions:
        return OwedRecovery(Owed.ASK, questions=tuple(questions), declined=tuple(declined))
    if declined:
        return OwedRecovery(Owed.REMOVE, declined=tuple(declined))
    return OwedRecovery(Owed.GRANT, grant=tuple(grant)) if grant else OwedRecovery(Owed.NOTHING)

