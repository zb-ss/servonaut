"""Why the service's data keeps an identity from counting, in words that are the service's.

Everything here is what the service lists, or listed before.  It is never said
as a fact about a person or their identity.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from .display import terminal_safe
from .identity_map import identities_of
from .reported_holder import reported_identity_ids

#: The roles whose holders may write.
_WRITERS = frozenset({"member", "admin", "owner"})


@dataclass(frozen=True)
class Listed:
    """One reason: a stable ``code`` and the sentence's words, without capital or full stop."""

    code: str
    words: str


def about(
    client: Any, vault: Mapping[str, Any], identity_id: str, user_id: Any, *, what: str,
) -> Listed | None:
    """Why *identity_id* of user *user_id* does not count; None when nothing listed says so.

    *what* names the identity in the sentence.  Only what is true of this
    identity is said of it: a report on another row of the same user is said as
    that user being listed twice.
    """
    rows = [entry for entry in vault.get("roster") or () if isinstance(entry, Mapping)]
    copies = [(identities_of(vault) or {}).get(identity_id)]
    copies += [entry.get("identity") for entry in rows]
    copies = [wire for wire in copies if isinstance(wire, Mapping)
              and str(wire.get("identity_id", identity_id)) == identity_id]
    states = {wire.get("trust_status") for wire in copies}
    if "compromised" in states or identity_id in reported_identity_ids(vault):
        return Listed("reported", f"the service lists {what} as reported lost or stolen")
    if any(identity_id in client.roster.reported(vault, {identity_id: wire}) for wire in copies):
        return Listed("reported", f"the service has listed {what} as reported lost or stolen")
    for state in ("retired", "erased"):
        if state in states:
            return Listed(state, f"the service lists {what} as {state}")
    if str(vault.get("scope", "")).startswith("user:"):
        return None
    person = f"user {terminal_safe(user_id)}"
    theirs = [entry for entry in rows if entry.get("user_id") == user_id]
    if len(theirs) > 1:
        return Listed("twice", f"the service lists {person} twice")
    if not theirs:
        return Listed("absent", "the service no longer lists the person who saved it")
    if theirs[0].get("role") not in _WRITERS:
        return Listed("role", f"the service does not list {person} as somebody who may write")
    shown = theirs[0].get("identity")
    if not isinstance(shown, Mapping) or str(shown.get("identity_id")) != identity_id:
        return Listed("other_identity", f"the service lists {person} under another vault identity")
    return None
