"""Which vault recovery keys open the current vault key, in one line.

A key is named only when this computer saw it get this version: it sealed to it
itself, or the record carries a proof of that grant that verifies here.  What
the service merely says about the others is counted, never named.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from .chain import VerifiedRecoveryKey
from .display import shown_text, unquoted
from .removed_keys import live_keys

NONE_OPENS = "No recovery key opens this vault."


def line_for(named: Iterable[VerifiedRecoveryKey], unchecked: int = 0) -> str:
    """The sentence for the keys *named* and *unchecked* more that cannot be checked here."""
    names, sealed = [], 0
    for key in named:
        if key.owner_verified and key.label:
            names.append(f'"{unquoted(shown_text(key.label))}"')
        else:  # it got the key here; only its name is nobody's word
            sealed += 1
    more = ""
    if sealed:
        keys = "one recovery key" if sealed == 1 else f"{sealed} recovery keys"
        more = f" {keys[0].upper()}{keys[1:]} whose name this computer cannot check got it here too."
    # Only the service says that the others open it: said as its word.
    number = "one" if unchecked == 1 else str(unchecked)
    if not names:
        if not unchecked:
            if not sealed:
                return NONE_OPENS
            keys = "One recovery key opens" if sealed == 1 else f"{sealed} recovery keys open"
            return f"{keys} this vault; this computer cannot check the name."
        keys = "recovery key opens" if unchecked == 1 else "recovery keys open"
        return f"The service says {number} {keys} this vault; this computer cannot check that.{more}"
    listed = names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]
    if unchecked:
        listed += f", and, the service says, {number} more that this computer cannot check"
    return f"Recovery keys that open this vault now: {listed}.{more}"


def current_line(
    vault: Mapping[str, Any], named: Iterable[VerifiedRecoveryKey], version: int,
) -> str:
    """The line for a vault that was just read; *named* are the keys proven for *version*."""
    named = list(named)
    ids = {key.escrow_id for key in named}
    unchecked = sum(
        1 for row in live_keys(vault)
        if str(row.get("escrow_id")) not in ids and type(row.get("granted_version")) is int
        and row["granted_version"] >= version)
    return line_for(named, unchecked)
