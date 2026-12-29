"""Who a recovery with a printed key may take a key from without asking.

The rules are pure: what this computer knew is noted while the vault is read
(:meth:`.format2_state.Format2State.note_baseline`), and everything here only
judges what it is handed.
"""

from __future__ import annotations

import enum
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from . import crypto, crypto_v2
from .chain import AcceptedRecord, OfferedIdentity, TrustedIdentity, VaultRefused, offered_identity
from .display import member_label, terminal_safe
from .identity_keys import shown_keys_fingerprint
from .identity_map import identities_of
from .owner_tags import record_of, tag_state
from .recovery_key_v2 import tagged_identity
from .roster_pins import decode_b64

if TYPE_CHECKING:
    from .team_vault_client import TeamVaultClient

#: Roles whose identity, known before, gives without a question.
_TRUSTED_ROLES = frozenset({"owner", "admin"})


@dataclass(frozen=True)
class Baseline:
    """The identities this computer had pinned when it first found itself without access to a vault."""

    day: str
    #: ``first_sight`` or ``no_grant``.
    why: str
    #: Identity id to identity fingerprint and pinned keys fingerprint, hex; ``""``: no keys were pinned.
    known: Mapping[str, tuple[str, str]] = field(default_factory=dict)


def fingerprints_of(identity: Any) -> tuple[bytes, bytes | None] | None:
    """Identity and keys fingerprint of an identity object, computed from its keys; ``None``: unreadable."""
    try:
        fingerprint = crypto.identity_fingerprint(
            decode_b64(identity["sig_public_key"], "sig_public_key"),
            decode_b64(identity["enc_public_key"], "enc_public_key"))
        record = identity.get("keys_v2")
        if record is None:
            return fingerprint, None
        return fingerprint, crypto_v2.keys_fingerprint(
            fingerprint, decode_b64(record["kem_public_key"], "kem_public_key"),
            decode_b64(record["dsa_public_key"], "dsa_public_key"))
    except (crypto.VaultCryptoError, crypto.IntegrityError, KeyError, TypeError, ValueError, AttributeError):
        return None


def known_before(baseline: Baseline | None, wire: Any) -> bool:
    """Whether the note lists exactly this identity: its id, its keys and the keys pinned for it."""
    if baseline is None or not isinstance(wire, Mapping):
        return False
    noted = baseline.known.get(str(wire.get("identity_id")))
    shown = fingerprints_of(wire)
    if noted is None or shown is None:
        return False
    fingerprint, keys = noted
    return shown[0].hex() == fingerprint and (not keys or (shown[1] is not None and shown[1].hex() == keys))


# --- who gave the vault key to the recovery key --------------------------------


class Standing(enum.Enum):
    SILENT = "silent"
    ASK = "ask"
    REFUSE = "refuse"


@dataclass(frozen=True)
class GiverFacts:
    """What is known about an identity that signed something a recovery relies on."""

    identity_id: str
    user_id: int
    #: Computed from the listed keys, never read from a field.
    fingerprint: bytes
    keys_fingerprint: bytes | None
    safety_number: str
    name: str
    #: The role of that person on the team today; ``""``: no longer a member.
    role: str
    #: ``own_now``, ``own_earlier``, ``owner_or_admin``, ``member``, ``earlier`` (one
    #: somebody on the team has since replaced) or ``gone``.
    whose: str
    known_before: bool
    reported: bool
    #: ``none``, ``verified``, ``missing`` or ``wrong``; only an identity of one's own can have a tag.
    tag: str
    registered_the_key: bool
    #: This computer knew nobody before it lost access.
    nothing_known: bool
    #: The keys the signature is checked with: listed and self-signed, or our own.
    identity: OfferedIdentity | TrustedIdentity = field(repr=False, compare=False)
    #: What this computer first called that person; ``""``: it never noted a name.
    noted_name: str = ""
    #: The member list shows an identity of that person, so an ``earlier`` one has a successor.
    newer_listed: bool = False
    #: The number an older Servonaut shows for this identity; ``""``: it shows the same one.
    older_number: str = ""


def standing(facts: GiverFacts) -> Standing:
    """Whether a recovery takes the vault key from this giver silently, after a yes, or not at all."""
    if facts.whose == "own_now":
        return Standing.REFUSE if facts.reported else Standing.SILENT
    if facts.reported:
        return Standing.ASK
    if facts.whose == "own_earlier":
        return Standing.SILENT if facts.tag == "verified" else Standing.ASK
    if facts.whose == "owner_or_admin" and facts.known_before:
        return Standing.SILENT
    return Standing.ASK


def _listed_identity(wire: Any, identity_id: str) -> tuple[OfferedIdentity, bytes | None] | None:
    """A listed identity whose own signatures verify, with its keys fingerprint."""
    try:
        if not isinstance(wire, Mapping) or str(wire.get("identity_id")) != identity_id:
            return None
        identity = offered_identity(wire)
        return identity, shown_keys_fingerprint(wire, identity)
    except (VaultRefused, crypto.VaultCryptoError, ValueError):
        return None


def _reported(client: TeamVaultClient, case: Any, listed: Mapping[str, Any], identity_id: str) -> bool:
    return (
        identity_id in case.signers().compromised() | client.roster.reported(case.vault, listed)
        or client.roster.gone(case.vault).get(identity_id) == "compromised")


def _own_tag_state(
    case: Any, record: Mapping[str, Any], secret: bytes, escrow_id: str, identity: OfferedIdentity,
    keys: bytes | None,
) -> str:
    return tag_state(
        record, secret, vault_id=case.vault_id, scope=case.chain.head.scope, escrow_id=escrow_id,
        user_id=case.me.user_id, identity_id=identity.identity_id, fingerprint=identity.fingerprint,
        keys_fingerprint=keys)


def tagged_owners(client: TeamVaultClient, case: Any, secret: bytes) -> list[TrustedIdentity]:
    """Earlier identities of one's own that the typed key shows to have registered it.

    Each is good for the signature of that key's record, and nothing else; a
    reported one is not taken.
    """
    listed = identities_of(case.vault) or {}
    owners = []
    for record in case.records():
        if not isinstance(record, Mapping):
            continue
        owner_id, escrow_id = str(record.get("owner_identity_id")), str(record.get("escrow_id"))
        shown = _listed_identity(listed.get(owner_id), owner_id)
        if owner_id == case.me.identity_id or shown is None or shown[0].user_id != case.me.user_id:
            continue
        identity, keys = shown
        if _own_tag_state(case, record, secret, escrow_id, identity, keys) != "verified":
            continue
        if not _reported(client, case, listed, owner_id):
            owners.append(tagged_identity(identity))
    return owners


def giver_facts(
    client: TeamVaultClient, case: Any, found: Any, giver_id: str, baseline: Baseline | None,
) -> GiverFacts | None:
    """``None``: the answer shows no keys this computer can check for *giver_id*."""
    me = case.me
    listed = identities_of(case.vault) or {}
    wire = listed.get(giver_id)
    own_now = giver_id == me.identity_id
    if own_now:
        identity = me.public  # our own keys: there is no signature to check
        keys = me.with_keys.keys_fingerprint
    else:
        shown = _listed_identity(wire, giver_id)
        if shown is None:
            return None
        identity, keys = shown
    roster = [entry for entry in case.vault.get("roster") or () if isinstance(entry, Mapping)]
    row = next((entry for entry in roster if entry.get("user_id") == identity.user_id), None)
    role = "" if row is None else str(row.get("role"))
    if own_now:
        whose = "own_now"
    elif identity.user_id == me.user_id:
        whose = "own_earlier"
    elif row is None:
        whose = "gone"
    elif str((row.get("identity") or {}).get("identity_id")) != giver_id:
        whose = "earlier"
    else:
        whose = "owner_or_admin" if role in _TRUSTED_ROLES else "member"
    reported = _reported(client, case, listed, giver_id)
    noted = terminal_safe(client._state.known_name(identity.user_id) or "")
    name = member_label(row) if row is not None else noted or f"user {identity.user_id}"
    number = crypto.safety_number(identity.fingerprint) if keys is None \
        else crypto_v2.safety_number(identity.fingerprint, keys)
    record = record_of(case.records(), found.escrow_id)
    tag = "none"
    if whose == "own_earlier":
        tag = _own_tag_state(case, record, found.secret, found.escrow_id, identity, keys)
    return GiverFacts(
        identity_id=giver_id, user_id=identity.user_id, fingerprint=identity.fingerprint,
        keys_fingerprint=keys, safety_number=number, name=name, role=role, whose=whose,
        known_before=own_now or (known_before(baseline, wire) and not client.roster.waits(wire)),
        reported=reported, tag=tag, registered_the_key=record.get("owner_identity_id") == giver_id,
        nothing_known=baseline is None or not baseline.known, identity=identity, noted_name=noted,
        newer_listed=bool(row is not None and (row.get("identity") or {}).get("identity_id")))


# --- what a yes is for ----------------------------------------------------------


@dataclass(frozen=True)
class Binding:
    """Everything a yes was given for; anything else is another question."""

    vault_id: str
    escrow_id: str
    giver_id: str
    fingerprint: bytes
    keys_fingerprint: bytes | None
    version: int
    sealed_key_sha256: bytes


@dataclass(frozen=True)
class AcceptedRecovery:
    """What a recovery went on with, kept from before the request is sent."""

    binding: Binding
    head_hash: bytes
    #: ``yes``, ``tag`` or ``known``.
    by: str
    reported: bool
    day: str
    #: The version records that only this recovery accepts, one by one.
    records: tuple[AcceptedRecord, ...] = ()
    #: ``recover`` was refused for the second factor alone: the next run need not ask again.
    second_factor_only: bool = False
    #: Safety numbers of identities a tag alone let through, which still have to be said.
    say: tuple[str, ...] = ()
