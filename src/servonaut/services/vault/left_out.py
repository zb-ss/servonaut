"""Who has access to a vault and gets no key of the next version, taken from the grants that are sent."""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from . import listed_identity
from .display import (
    NOT_ELIGIBLE_REASON, REPORTED_REASON, UNCONFIRMED_REASON, UNKNOWN_STATUS_REASON, UNLISTED_IDENTITY_REASON,
    KeyWithheld, ServiceSaid, member_label, terminal_safe,
)
from .grant_processor import ACCESS_STATUSES, NO_ACCESS_STATUSES
from .held_back import holds_key
from .key_change_questions import KeyChangeQuestion, LeftOut

_ROLES = frozenset({"member", "admin", "owner"})
# The row reason for each thing the service lists against an identity.
_REASONS = {
    "reported": REPORTED_REASON, "retired": "identity_retired", "erased": "identity_erased", "twice": "listed_twice",
}
_WAITS = "waits_for_approval"
_OTHER_IDENTITY = "other_identity_listed"
# What the reasons of an answer to a key change say, after "because".
_ANSWERED = {
    "not_eligible": "they are not allowed to have it",
    "identity_mismatch": "their vault identity changed",
    "approval_required": "their vault identity waits for approval",
    "identity_unconfirmed": "their vault identity is not confirmed",
    "identity_compromised": "their vault identity is reported",
}
NOT_CONFIRMED = "The vault key was not changed: it was not confirmed."
_APPROVALS_KEPT = "The approvals you gave are kept."
# How much of a reason of the service's is kept in a result.
_REASON_LENGTH = 200


@dataclass(frozen=True)
class Unkeyed:
    """One row of the member list: it has access and no grant in the request."""

    entry: Mapping[str, Any]
    reason: str
    words: str
    #: Holds a key now; otherwise it was waiting for one.
    holds: bool


def why_barred(client: Any, vault: Mapping[str, Any], entry: Mapping[str, Any]) -> tuple[str, str]:
    """The row reason and the words for somebody whose identity may not be given a key."""
    identity = entry.get("identity") or {}
    found = listed_identity.about(
        client, vault, str(identity.get("identity_id")), entry.get("user_id"), what="their vault identity")
    if found is not None and found.code in _REASONS:
        return _REASONS[found.code], found.words
    if entry.get("status") == REPORTED_REASON:  # the row's own state is the service's listing
        return REPORTED_REASON, "the service lists their vault identity as reported lost or stolen"
    return "list_disagrees", "the service's list of members doesn't agree with itself about them"


def _why(
    client: Any, vault: Mapping[str, Any], entry: Mapping[str, Any], may: Callable[[Mapping[str, Any]], bool],
    held_for_approval: bool,
) -> tuple[str, str]:
    """In the order in which the recipients are chosen; the words name only what is listed."""
    status = str(entry.get("status", ""))
    identity = entry.get("identity")
    if str(entry.get("role")) not in _ROLES or status == NOT_ELIGIBLE_REASON:
        return NOT_ELIGIBLE_REASON, "the service no longer lists them as somebody who may have it"
    if not isinstance(identity, Mapping):
        return "no_identity_listed", "the service lists them without a vault identity"
    if not may(identity) or status == REPORTED_REASON:
        return why_barred(client, vault, entry)
    if identity.get("grantable") is not True:
        return UNCONFIRMED_REASON, "the service lists their vault identity as not confirmed"
    waits = _WAITS, "their vault identity waits for approval on this computer"
    if client.roster.waits(identity):
        return waits
    if client.roster.unlisted(vault, identity):
        return UNLISTED_IDENTITY_REASON, "the service does not list their vault identity with the vault's identities"
    if status not in ACCESS_STATUSES:
        if status in NO_ACCESS_STATUSES:
            return "no_reason", "the service gives no reason"
        return UNKNOWN_STATUS_REASON, "the service lists them with a state this version does not know"
    if held_for_approval:
        return waits
    if identity.get("user_id") not in (None, entry.get("user_id")):
        return _OTHER_IDENTITY, "this app gives them none: the identity listed for them belongs to somebody else"
    return "no_reason", "the service gives no reason"


def unkeyed(
    client: Any, vault: Mapping[str, Any], grants: Sequence[Mapping[str, Any]], *,
    held_for_approval: Sequence[Mapping[str, Any]] = (), named_apart: Sequence[Mapping[str, Any]] = (),
) -> list[Unkeyed]:
    """Every member row with access now for which *grants*, as they are sent, hold no grant.

    A grant counts for one row only, so of two rows for one person the other is
    named.  *named_apart* are rows the question names in its own words.
    """
    if str(vault.get("scope", "")).startswith("user:"):
        return []
    # The first grant is the reader's own, who is never somebody with none.
    own = grants[0] if grants else {}
    given = Counter((grant.get("recipient_user_id"), str(grant.get("recipient_identity_id"))) for grant in grants)
    rows = [entry for entry in vault.get("roster") or () if isinstance(entry, Mapping)]
    keyed: set[int] = set()
    for entry in sorted(rows, key=lambda row: not holds_key(row)):  # who holds a key takes a grant first
        identity = entry.get("identity")
        if isinstance(identity, Mapping):
            slot = (entry.get("user_id"), str(identity.get("identity_id")))
            if given[slot]:
                given[slot] -= 1
                keyed.add(id(entry))
    may = client.roster.gate(vault)
    apart = {id(entry) for entry in named_apart}
    held = {id(entry) for entry in held_for_approval}
    found = []
    for entry in rows:
        holds = holds_key(entry)
        if id(entry) in keyed or id(entry) in apart or not (holds or entry.get("status") in ACCESS_STATUSES):
            continue
        identity = entry.get("identity")
        listed = identity.get("identity_id") if isinstance(identity, Mapping) else None
        if listed is not None and str(listed) == str(own.get("recipient_identity_id")):
            if entry.get("user_id") == own.get("recipient_user_id"):
                continue  # the reader's own row, listed again
            why = _OTHER_IDENTITY, "this app gives them none: the service lists your own vault identity for them"
        elif entry.get("user_id") == own.get("recipient_user_id"):
            continue
        else:
            why = _why(client, vault, entry, may, id(entry) in held)
        found.append(Unkeyed(entry, *why, holds))
    once: dict[Any, Unkeyed] = {}  # each person once, a row that holds the key first
    for row in sorted(found, key=lambda row: not row.holds):
        once.setdefault(row.entry.get("user_id"), row)
    return [row for row in found if once[row.entry.get("user_id")] is row]


def unnamed_holders(
    vault: Mapping[str, Any], grants: Sequence[Mapping[str, Any]], found: list[Unkeyed], *,
    named_apart: Sequence[Mapping[str, Any]] = (),
) -> int:
    """How many identities hold the current key, get none and are named by no line.

    They are listed under an account that another line or a grant already stands for.
    """
    if str(vault.get("scope", "")).startswith("user:"):
        return 0
    # The first grant is the reader's own, so their identity counts as seen to.
    said = {str(grant.get("recipient_identity_id")) for grant in grants}
    said |= {_listed_id(row) for row in [*(one.entry for one in found), *named_apart]}
    holders = {
        _listed_id(entry) for entry in vault.get("roster") or ()
        if isinstance(entry, Mapping) and _holds_current(entry, vault.get("current_version"))
    }
    return len(holders - said - {""})


def _listed_id(entry: Mapping[str, Any]) -> str:
    identity = entry.get("identity")
    return str(identity.get("identity_id") or "") if isinstance(identity, Mapping) else ""


def _holds_current(entry: Mapping[str, Any], version: Any) -> bool:
    grant = entry.get("grant")
    of_another = isinstance(grant, Mapping) and grant.get("version") not in (None, version)
    return holds_key(entry) and not of_another


def unnamed_line(count: int) -> str | None:
    if count < 1:
        return None
    if count == 1:
        return ("1 more vault identity with access is listed under an account that is already named. "
                "It gets no key.")
    return (f"{count} more vault identities with access are listed under an account that is already named. "
            "They get no key.")


def replace_rows(left_out: list[dict[str, Any]], found: list[Unkeyed]) -> list[dict[str, Any]]:
    """The result rows, with these people once each and for the reason the question gives."""
    users = {row.entry.get("user_id") for row in found}
    kept = [row for row in left_out if row.get("user_id") not in users]
    return kept + [
        KeyWithheld(row.words, user_id=row.entry.get("user_id"), reason=row.reason, name=member_label(row.entry))
        for row in found]


def answered_rows(rows: Any, vault: Mapping[str, Any], ours: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The rows of the service's answer to a key change, said as its word.

    Names come from the verified member list; somebody already named is not repeated.
    """
    listed = {
        entry.get("user_id"): entry for entry in vault.get("roster") or () if isinstance(entry, Mapping)}
    seen = {row.get("user_id") for row in ours}
    said = []
    for row in rows or ():
        user_id = row.get("user_id") if isinstance(row, Mapping) else None
        if type(user_id) is not int or user_id in seen:
            continue
        seen.add(user_id)
        reason = str(row.get("reason", ""))[:_REASON_LENGTH]
        words = _ANSWERED.get(reason, "it gives no reason this version knows" if reason else "it gives no reason")
        said.append(ServiceSaid(
            words, user_id=user_id, reason=reason, name=member_label(listed.get(user_id, {"user_id": user_id}))))
    return said


def question(
    vault_id: str, without: list[str], found: list[Unkeyed], names: Callable[[Mapping[str, Any]], str], *,
    nobody_else: bool, unnamed: str | None = None, unnamed_count: int = 0,
) -> KeyChangeQuestion:
    """One question for all of them; *without* are the lines of those with no published keys yet."""
    lines: list[str] = []
    alone = nobody_else and (unnamed is not None or any(row.holds for row in found))
    if alone:
        lines.append("Nobody but your own vault identity gets the new key, although others have access now.")
    for holds, heading in (
        (True, "These people have access now and get no key of the new version:"),
        (False, "These people were waiting for access and still get none:"),
    ):
        if rows := [row for row in found if row.holds is holds]:
            lines += [heading, *(f"  {names(row.entry)}: {row.words}." for row in rows)]
    if unnamed:
        lines.append(unnamed)
    if any(row.reason == _WAITS for row in found):
        lines.append(
            f"Process grants, or `servonaut vault grants process --vault {terminal_safe(vault_id)}`, asks about them.")
    if without:
        lines += ["These people get no access to the new vault key until they update Servonaut:", *without]
    about = sorted(f"{terminal_safe(row.entry.get('user_id'))} {row.reason} {row.holds}" for row in found)
    people = [LeftOut(names(row.entry), row.holds, row.reason) for row in found]
    people += [LeftOut(line.strip(), False, "no_keys") for line in without]
    return KeyChangeQuestion(
        tuple(lines), "Change the vault key?", about=("no access", alone, unnamed, *about, *sorted(without)),
        kind="left_out", left_out=tuple(people), alone=alone, unnamed=unnamed_count)


def refusal(approvals: Sequence[object]) -> str:
    """What is said after a no; an approval that was given stays given."""
    return f"{NOT_CONFIRMED} {_APPROVALS_KEPT}" if approvals else NOT_CONFIRMED
