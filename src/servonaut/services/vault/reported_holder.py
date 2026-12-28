"""The one exception that lets a reported vault identity's grant be opened.

A team owner with a new vault identity can be left with a single member who
still holds the vault key, and that member's identity was reported as lost or
compromised.  Such an identity is trusted for nothing.  To keep the vault from
being lost, its grant (and only its grant) may be opened under the conditions
checked in :func:`reported_grant`, all of them against the answer this computer
verified.  Nothing is pinned: the note written after the person's approval is
the whole approval, and the app writes nothing with that vault key until the
key was changed on this computer.
"""
from __future__ import annotations

from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Optional

from .identity_map import identities_of
from .display import member_label, member_reported, reported_as_lost_or_stolen, terminal_safe
from .errors import CONTACT_URL

REPORTED_STATUS = "identity_compromised"
_GRANTING_ROLES = frozenset({"owner", "admin"})
_NAMED_ITEMS = 5

_SUPPORT = f"if nobody can, contact support at {CONTACT_URL}; keep the vault until then"
_NOT_OWNER = (
    "only the team's owner can take access from a member whose vault identity was reported; ask the owner "
    "to do that and then to give you access"
)
_OTHERS_HOLD = (
    "somebody else still holds the vault key with an identity that was not reported; ask them for access"
)
_NOT_A_GRANTER = (
    f"the member who granted it can no longer give access in this team; ask an owner or admin who has access, and {_SUPPORT}"
)
_OLD_KEY = f"it is for an earlier vault key; ask somebody who has the current key for access, and {_SUPPORT}"
_THEIR_KEY = f"the vault key itself was changed with that identity; {_SUPPORT}"


@dataclass(frozen=True)
class ReportedGrant:
    """A grant for this person that a reported identity signed."""

    fingerprint: str
    identity_id: str
    user_id: int
    version: int
    # Why this grant cannot be accepted at all; None when the person may approve it.
    refusal: Optional[str]
    approved: bool = False


def reported_grant(
    vault: Mapping[str, Any], *, user_id: int, note: Optional[Mapping[str, Any]],
    fingerprint_of: Callable[[Mapping[str, Any]], bytes], remembered: Collection[str] = (),
) -> Optional[ReportedGrant]:
    """Judge this person's grant when a reported identity signed it; None when none did.

    The caller has verified the version chain of *vault* and still has to check
    the grant's signature.  A grant may be accepted only when all of this holds:
    a team vault; the reader is its team's owner; no other person with an
    identity that was not reported holds the key; the signer is a current owner
    or admin; no version of the key was signed with the reported identity; the
    grant is for the current version.  ``approved`` then says whether the person
    approved exactly this identity for this version.  *remembered* are the ids
    of identities this computer saw reported before; they count as reported.
    """
    grant = vault.get("my_grant")
    identities = identities_of(vault)
    if not isinstance(grant, Mapping) or not isinstance(identities, Mapping):
        return None
    granter_id = str(grant.get("granter_identity_id"))
    signer = identities.get(granter_id)
    roster = [entry for entry in vault.get("roster") or [] if isinstance(entry, Mapping)]
    entries = [entry for entry in roster if _identity_id(entry) == granter_id]
    def is_reported(entry: Mapping[str, Any]) -> bool:
        return entry.get("status") == REPORTED_STATUS or _identity_id(entry) in remembered

    if not isinstance(signer, Mapping) or not (granter_id in remembered or any(map(is_reported, entries))):
        return None
    fingerprint = fingerprint_of(signer).hex()
    current = vault.get("current_version")
    refusal = None
    if str(vault.get("scope", "")).startswith("user:") or vault.get("kind") != "team" \
            or [entry.get("role") for entry in roster if entry.get("user_id") == user_id] != ["owner"]:
        refusal = _NOT_OWNER
    elif any(_holds_key(entry) and not is_reported(entry)
             for entry in roster if entry.get("user_id") != user_id):
        refusal = _OTHERS_HOLD
    elif not _is_granter(entries, signer, granter_id):
        refusal = _NOT_A_GRANTER
    elif any(str(version.get("creator_identity_id")) == granter_id
             for version in vault.get("versions") or [] if isinstance(version, Mapping)):
        refusal = _THEIR_KEY
    elif grant.get("version") != current:
        refusal = _OLD_KEY
    reported_user = int(signer["user_id"])
    approved = refusal is None and note is not None and (
        note.get("user_id"), note.get("reported_user_id"), note.get("fingerprint"), note.get("version")
    ) == (user_id, reported_user, fingerprint, current)
    return ReportedGrant(
        fingerprint, granter_id, reported_user, int(grant.get("version", 0)), refusal, approved,
    )


def reported_identity_ids(vault: Mapping[str, Any]) -> set[str]:
    """The identities a report is listed for: with the identity itself, or in the row of its member."""
    identities = vault.get("identities")
    listed = identities.items() if isinstance(identities, Mapping) else ()
    rows = [entry for entry in vault.get("roster") or [] if isinstance(entry, Mapping) and member_reported(entry)]
    in_rows = {_identity_id(entry) or entry.get("identity_id") for entry in rows}
    return {
        str(identity_id) for identity_id, identity in listed
        if isinstance(identity, Mapping) and reported_as_lost_or_stolen(identity)
    } | {str(identity_id) for identity_id in in_rows if identity_id}


def approval_stands(vault: Mapping[str, Any], approval: Any) -> bool:
    """Whether a member's recorded approval can still be relied on; True without one.

    An approval made on the web names no identity.  One made in Servonaut must
    name an identity the vault lists and that was not reported: the roster
    cannot say this, since a reset shows the approver's new identity there.
    """
    if approval is None:
        return True
    if not isinstance(approval, Mapping):
        return False
    if approval.get("via") == "web":
        return True
    identities = identities_of(vault)
    approver = identities.get(str(approval.get("approver_identity_id"))) if isinstance(identities, Mapping) else None
    return isinstance(approver, Mapping) and approver.get("trust_status") != "compromised"


def signed_key_refusal(vault: Mapping[str, Any], unknown: set[str], *, later: bool = False) -> Optional[str]:
    """What is left to do when a version of the key was made with a reported identity; else None.

    *unknown* holds the version creators this computer cannot vouch for.  Such a
    version is never accepted, whoever asks.  *later* also names what ends the
    refusal for a computer that never saw that identity.
    """
    reported = [
        entry for entry in vault.get("roster") or [] if isinstance(entry, Mapping)
        and _identity_id(entry) in unknown and entry.get("status") == REPORTED_STATUS
    ]
    if not reported:
        return None
    lead = (
        "a version of this vault's key was made with a vault identity that was reported as lost or "
        "compromised, so it is not accepted here. Ask another owner or admin who still has access"
    )
    if not later:
        return (
            f"{lead}, or use a computer where you approved that member's identity before. If neither exists, "
            f"contact support at {CONTACT_URL}; keep the vault until then."
        )
    return (
        f"{lead}, use a computer where you approved that member's identity before, or wait until "
        f"{terminal_safe(member_label(reported[0]))} has set up a new vault identity; this computer then asks "
        f"you to confirm the earlier one. If none of these works, contact support at {CONTACT_URL}; keep the "
        "vault until then."
    )


def _identity_id(entry: Mapping[str, Any]) -> Optional[str]:
    identity = entry.get("identity")
    return str(identity.get("identity_id")) if isinstance(identity, Mapping) else None


def _holds_key(entry: Mapping[str, Any]) -> bool:
    return entry.get("grant") is not None or entry.get("status") == "granted"


def _is_granter(entries: list[Mapping[str, Any]], signer: Mapping[str, Any], granter_id: str) -> bool:
    """Exactly one current owner or admin, listed with the very identity that signed."""
    if len(entries) != 1 or str(signer.get("identity_id")) != granter_id:
        return False
    entry = entries[0]
    return (
        entry.get("role") in _GRANTING_ROLES
        and entry.get("user_id") == signer.get("user_id")
        and str(entry["identity"].get("fingerprint")) == str(signer.get("fingerprint"))
    )


# -- items of a reported signer --------------------------------------------
# Everything this exception decides about items is here.  An item saved under
# the reported identity is read and re-wrapped exactly as it was before: the
# exception accepts nothing more from that identity, and refusing its items
# would leave the vault unusable.  The person is told which items those are.
# Its signature as a re-wrapper alone is not enough while the note exists.


def counts_as_wrapper(identity_id: str, note: Optional[Mapping[str, Any]]) -> bool:
    """Whether a re-wrap signed by *identity_id* can make an item trusted."""
    return note is None or note.get("identity_id") != identity_id


def others_wait_sentence(names: Sequence[str]) -> Optional[str]:
    """Who was not given a changed key and how they are asked about; None without any."""
    if not names:
        return None
    return (
        f"Not given the new key yet: {', '.join(names)}. Run `servonaut vault grants process`: it asks you "
        "about each of them before they get access."
    )


def saved_under(
    rows: Sequence[Mapping[str, Any]], identity_id: str, names: Mapping[str, Any] = MappingProxyType({}),
) -> list[str]:
    """What the listed live items last saved under *identity_id* are called, from what is loaded."""
    found = []
    for row in rows:
        signers = (str(row.get("author_identity_id")), str(row.get("wrapper_identity_id")))
        if row.get("deleted") is True or identity_id not in signers:
            continue
        item_id = str(row.get("item_id"))
        found.append(terminal_safe(row.get("name") or names.get(item_id) or f"{row.get('type')} {item_id}"))
    return found


def saved_under_sentence(labels: Sequence[str]) -> Optional[str]:
    """The note about those items for people; None without any."""
    if not labels:
        return None
    shown, more = ", ".join(labels[:_NAMED_ITEMS]), len(labels) - _NAMED_ITEMS
    if more > 0:
        shown = f"{shown} and {more} more"
    subject = "1 item was" if len(labels) == 1 else f"{len(labels)} items were"
    return (
        f"{subject} last saved under the reported vault identity: {shown}. This computer cannot tell whether "
        "that member saved them; check them before you use them."
    )
