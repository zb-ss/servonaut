"""Which safety number a person has, and what a yes to it covers.

The one place that decides it.  A person has the number of the newer format
when their keys record is pinned here, or when the read lists one that their
identity signed and this computer can check.  Everybody else has the number of
their identity alone.  With the newer format switched off that is the only
number there is.
"""
from __future__ import annotations

import enum
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from . import crypto, crypto_v2
from .chain import TrustedIdentity, VaultRefused, trust_identity
from .identity_keys import NOT_GIVEN, PeerState, declared_keys_fingerprint, peer_keys

#: While apps without the newer format are in use, their number is shown too.
SHOW_OLDER_NUMBER = True

LABEL = "Safety number"
OWN_LABEL = "Your safety number"
OLDER_LABEL = "Older Servonaut apps show"

UNCHECKED_SENTENCE = (
    "This computer can't check this person's newer keys, so this number doesn't cover them."
)
UNCHECKED_REASON = (
    "This installation of Servonaut can't use the encryption the new vault format needs, because its "
    "encryption library is too old or was built without it."
)
WRONG_SENTENCE = (
    "The keys the service lists for this person don't check out. No safety number is shown and "
    "nothing can be approved."
)
#: Under a question that shows two numbers.
COMPARE_FIRST = "Compare the first number. If their Servonaut is older, it shows the second one."
OWN_UNCHECKED_SENTENCE = (
    "This computer can't show your current safety number. Read it on another computer of yours."
)


class State(enum.Enum):
    #: One number: there is no keys record to cover.
    PLAIN = "plain"
    #: The number covers the keys record too.
    KEYED = "keyed"
    #: A record is listed that this installation cannot check.
    UNCHECKED = "unchecked"
    #: What is listed does not check out: there is no number to approve.
    WRONG = "wrong"
    #: Our own record is listed and this installation cannot check it.
    OWN_UNCHECKED = "own_unchecked"
    #: Our own keys differ or are gone; the alarm says so.
    OWN_ALARM = "own_alarm"


@dataclass(frozen=True)
class Numbers:
    """What to compare for one identity.

    ``number`` is ``""`` where nothing may be shown, ``older`` the number an
    older app shows beside it, and ``keys_fingerprint`` what a yes pins and
    approves together with the identity.
    """

    number: str
    older: str = ""
    keys_fingerprint: bytes | None = None
    state: State = State.PLAIN
    #: A code saying why, for ``WRONG``.
    reason: str = ""
    #: The listed identity with the keys that were checked for this number; a grant is sealed to these.
    recipient: TrustedIdentity | None = field(default=None, compare=False, repr=False)

    @property
    def approvable(self) -> bool:
        return bool(self.number)


def roster_form(vault: Mapping[str, Any], identity_id: str) -> Any:
    """What the roster shows of an identity's keys; :data:`NOT_GIVEN` if no entry names it."""
    for entry in vault.get("roster") or ():
        identity = entry.get("identity") if isinstance(entry, Mapping) else None
        if isinstance(identity, Mapping) and str(identity.get("identity_id")) == identity_id:
            return identity.get("keys_v2")
    return NOT_GIVEN


def plain(fingerprint: bytes) -> Numbers:
    """The number of an identity alone: the only one there is with the newer format off."""
    return Numbers(crypto.safety_number(fingerprint))


def of_hex(fingerprint: Any) -> str:
    """The number of an identity alone, by its fingerprint in hex; ``""`` where it is not one."""
    try:
        raw = bytes.fromhex(fingerprint)
        return plain(raw).number if len(raw) == 32 else ""
    except (TypeError, ValueError):
        return ""


def covering(fingerprint: bytes, keys_fingerprint: bytes | None) -> Numbers:
    """The numbers of an identity and of the keys record already checked for it, if it has one."""
    return plain(fingerprint) if keys_fingerprint is None else _keyed(fingerprint, keys_fingerprint)


def json_fields(numbers: Numbers | None) -> dict[str, str | None]:
    """What `--json` adds beside ``safety_number``; only ever said with the newer format on."""
    keys = None if numbers is None else numbers.keys_fingerprint
    return {
        "safety_number_older": None if numbers is None else numbers.older or None,
        "keys_fingerprint": None if keys is None else keys.hex(),
    }


def older_line(older: str) -> str:
    return f"{OLDER_LABEL}: {older}"


def of_listed(client: Any, wire: Mapping[str, Any], *, listed: Any = NOT_GIVEN) -> Numbers:
    """The numbers of a person in a verified read.  Nothing is stored.

    *wire* is the listed identity with the complete record and *listed* the short
    form of their roster entry.
    """
    fingerprint = client._pins.verify_identity(wire)
    first = plain(fingerprint)
    if not client._switch.ready:
        return first
    pinned = client._state.pinned_keys(wire["user_id"], fingerprint)
    if not client._switch.usable():
        return _unchecked(first, fingerprint, wire, listed, pinned)
    try:
        trusted = trust_identity(wire, user_id=wire["user_id"], pinned=fingerprint, bound_ids=frozenset())
        seen = peer_keys(wire, trusted, pinned=pinned, listed=listed)
    except VaultRefused as exc:
        return Numbers("", state=State.WRONG, reason=exc.code)
    if seen.state is PeerState.NO_KEYS:
        return first
    return _keyed(fingerprint, seen.identity.keys_fingerprint, seen.identity)


def of_pinned(switch: Any, state: Any, user_id: int, fingerprint: bytes) -> Numbers:
    """The number of an identity that is only stored here, so nothing about it can be approved."""
    pinned = state.pinned_keys(user_id, fingerprint) if switch.ready else None
    if pinned is None:
        return plain(fingerprint)
    return Numbers(
        crypto_v2.safety_number(fingerprint, pinned), keys_fingerprint=pinned, state=State.KEYED)


def own(switch: Any, state: Any, fingerprint: bytes, *, listed_record: Any = None, alarm: bool = False) -> Numbers:
    """Our own numbers, from what this computer stored; an answer never supplies them.

    *listed_record* is the keys record the service lists for us, and *alarm*
    says that our keys were found to differ or to be gone.
    """
    first = plain(fingerprint)
    if not switch.ready:
        return first
    if alarm:
        return Numbers("", state=State.OWN_ALARM)
    published = state.published_keys(fingerprint)
    if published is not None:
        return _keyed(fingerprint, published)
    if listed_record is not None and not switch.usable():
        older = first.number if SHOW_OLDER_NUMBER else ""
        return Numbers("", older=older, state=State.OWN_UNCHECKED)
    return first


#: How a line that is one person's number begins.
NUMBER_LINES = (f"{OWN_LABEL}:", f"{OLDER_LABEL}:", f"{LABEL}:")
# A number inside another sentence, or on two lines: twelve groups of five digits.
_A_NUMBER = re.compile(r"\b[0-9]{5}(?:\s[0-9]{5}){11}\b")


def numbers_masked(text: str, hidden: str) -> str:
    """*text* with each safety number replaced; the sentence around it stays."""
    return _A_NUMBER.sub(hidden, text)


def without_numbers(line: str, hidden: str) -> str:
    """*line* with no safety number in it, for a screen that is being recorded."""
    for prefix in NUMBER_LINES:
        if line.startswith(prefix):
            return f"{prefix} {hidden}"
    return _A_NUMBER.sub(hidden, line)


def lines(numbers: Numbers, label: str = LABEL) -> list[str]:
    """The English lines that show *numbers*; nothing for an alarm, which has its own text."""
    said = [f"{label}: {numbers.number}"] if numbers.number else []
    if numbers.older:
        said.append(older_line(numbers.older))
    if numbers.state is State.UNCHECKED:
        said += [UNCHECKED_SENTENCE, UNCHECKED_REASON]
    elif numbers.state is State.WRONG:
        said.append(WRONG_SENTENCE)
    elif numbers.state is State.OWN_UNCHECKED:
        said.append(OWN_UNCHECKED_SENTENCE)
    return said


def _keyed(fingerprint: bytes, keys_fingerprint: bytes, recipient: TrustedIdentity | None = None) -> Numbers:
    older = crypto.safety_number(fingerprint) if SHOW_OLDER_NUMBER else ""
    return Numbers(
        crypto_v2.safety_number(fingerprint, keys_fingerprint), older=older,
        keys_fingerprint=keys_fingerprint, state=State.KEYED, recipient=recipient,
    )


def _unchecked(
    first: Numbers, fingerprint: bytes, wire: Mapping[str, Any], listed: Any, pinned: bytes | None,
) -> Numbers:
    """Where signatures cannot be checked: everything else a capable installation refuses still refuses."""
    record = wire.get("keys_v2")
    if pinned is not None and record is None:
        return Numbers("", state=State.WRONG, reason="keys_vanished")
    try:
        declared = declared_keys_fingerprint(record, listed=listed)
    except VaultRefused as exc:
        return Numbers("", state=State.WRONG, reason=exc.code)
    if pinned is not None:
        if declared != pinned:
            return Numbers("", state=State.WRONG, reason="keys_changed")
        return _keyed(fingerprint, pinned)
    return first if declared is None else Numbers(first.number, state=State.UNCHECKED)
