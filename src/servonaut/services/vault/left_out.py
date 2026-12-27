"""Who has access to a vault now and gets no key of the next version, named before the yes."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

from . import listed_identity
from .display import (
    NOT_ELIGIBLE_REASON, REPORTED_REASON, UNCONFIRMED_REASON, UNKNOWN_STATUS_REASON, UNLISTED_IDENTITY_REASON,
    terminal_safe,
)
from .grant_processor import ACCESS_STATUSES, NO_ACCESS_STATUSES
from .held_back import holds_key
from .key_change_questions import KeyChangeQuestion

_ROLES = frozenset({"member", "admin", "owner"})
# The row reason for each thing the service lists against an identity.
_REASONS = {
    "reported": REPORTED_REASON, "retired": "identity_retired", "erased": "identity_erased", "twice": "listed_twice",
}


def why_barred(client: Any, vault: Mapping[str, Any], entry: Mapping[str, Any]) -> tuple[str, str]:
    """The row reason and the words for somebody whose identity may not be given a key."""
    identity = entry.get("identity") or {}
    found = listed_identity.about(
        client, vault, str(identity.get("identity_id")), entry.get("user_id"), what="their vault identity")
    if found is None or found.code not in _REASONS:
        return REPORTED_REASON, "the service lists their vault identity as reported lost or stolen"
    return _REASONS[found.code], found.words


def holders(client: Any, vault: Mapping[str, Any], own_identity_id: str) -> list[tuple[Mapping[str, Any], str, str]]:
    """Each with the row reason and the words, decided as the choice of recipients decides it."""
    if str(vault.get("scope", "")).startswith("user:"):
        return []
    may: Callable[[Mapping[str, Any]], bool] = client.roster.gate(vault)
    found = []
    for entry in vault.get("roster") or ():
        if not isinstance(entry, Mapping):
            continue
        identity = entry.get("identity")
        if isinstance(identity, Mapping) and str(identity.get("identity_id")) == own_identity_id:
            continue
        status = str(entry.get("status", ""))
        if str(entry.get("role")) not in _ROLES or status == NOT_ELIGIBLE_REASON:
            if holds_key(entry):
                found.append((entry, NOT_ELIGIBLE_REASON, "the service no longer lists them as somebody who may have it"))
            continue
        if not isinstance(identity, Mapping):
            continue
        reported = not may(identity) or status == REPORTED_REASON
        had_access = holds_key(entry) or status in ACCESS_STATUSES
        if reported:
            if had_access:
                found.append((entry, *why_barred(client, vault, entry)))
        elif identity.get("grantable") is not True:
            if holds_key(entry):
                found.append((entry, UNCONFIRMED_REASON, "the service lists their vault identity as not confirmed"))
        elif client.roster.waits(identity) or not holds_key(entry):
            continue
        elif client.roster.unlisted(vault, identity):
            found.append((entry, UNLISTED_IDENTITY_REASON,
                          "the service does not list their vault identity with the vault's identities"))
        elif status not in ACCESS_STATUSES and status not in NO_ACCESS_STATUSES:
            found.append((entry, UNKNOWN_STATUS_REASON,
                          "the service lists them with a state this version does not know"))
    return found


#: The reasons the choice of recipients can give for somebody named here.
NAMED_REASONS = frozenset({NOT_ELIGIBLE_REASON, UNCONFIRMED_REASON, *_REASONS.values()})


def question(
    without: list[str], held: list[tuple[Mapping[str, Any], str, str]], names: Callable[[Mapping[str, Any]], str],
) -> KeyChangeQuestion:
    """One question for all of them; *without* are the lines of those with no published keys yet."""
    lines: list[str] = []
    if held:
        lines.append("These people have access now and get no key of the new version:")
        lines += [f"  {names(entry)}: {words}." for entry, _reason, words in held]
    if without:
        lines += ["These people get no access to the new vault key until they update Servonaut:", *without]
    about = sorted(terminal_safe(entry.get("user_id")) + " " + reason for entry, reason, _words in held)
    return KeyChangeQuestion(tuple(lines), "Change the vault key?", about=("no access", *about, *sorted(without)))
