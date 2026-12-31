"""What one change of a vault key did at the service so far.

Every way out of the change says from here what was done: this computer's notes
can be of an earlier run, and they can fail to be read.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Why(Enum):
    """Why a recovery key is removed."""

    #: Somebody said no to it, in this run or in one before.
    ASKED = "asked"
    #: It is listed with other keys than the printed ones.
    OTHER_KEYS = "other_keys"
    #: It was made here and is listed without the proof of which identity made it.
    NO_TAG = "no_tag"


class KeyChange(Enum):
    """How far the change of the vault key itself is."""

    NOT_SENT = "not_sent"
    SENT = "sent"
    MADE = "made"


@dataclass
class Removal:
    """One request to remove a recovery key."""

    escrow_id: str
    #: The key as sentences name it.
    named: str
    label: str
    why: Why = Why.ASKED
    #: The request went out and was not clearly refused.
    sent: bool = False
    #: The service confirmed it.
    confirmed: bool = False


@dataclass
class ChangeRecord:
    """Kept across the attempts of one run."""

    removals: list[Removal] = field(default_factory=list)
    #: What is said of the keys that lack the proof of who made them.
    taken_back: list[str] = field(default_factory=list)
    #: What is said of removals this computer could not note.
    unnoted: list[str] = field(default_factory=list)
    key: KeyChange = KeyChange.NOT_SENT

    def removal(self, escrow_id: str, named: str, label: str, why: Why = Why.ASKED) -> Removal:
        """A removal about to be asked for."""
        self.removals.append(Removal(escrow_id, named, label, why))
        return self.removals[-1]

    def last(self, escrow_id: str) -> Removal | None:
        """The last removal of this key that went out."""
        return next((one for one in reversed(self.removals) if one.escrow_id == escrow_id and one.sent), None)

    def removed_ids(self) -> list[str]:
        ids = {one.escrow_id for one in self.removals}
        return sorted(key for key in ids if (last := self.last(key)) is not None and last.confirmed)

    def removed_names(self) -> list[str]:
        """The removed keys as sentences name them; those somebody said no to first."""
        gone = sorted((one for one in self.removals if one.confirmed), key=lambda one: one.why is not Why.ASKED)
        return list(dict.fromkeys(one.named for one in gone))

    def listed_with_other_keys(self) -> list[Removal]:
        """The removed keys that were listed with other keys than the printed ones."""
        return [one for one in self.removals if one.confirmed and one.why is Why.OTHER_KEYS]

    def paper_may_be_void(self) -> bool:
        """Whether a key whose paper somebody has may be gone, without their no."""
        return any(one.sent and one.why is not Why.ASKED for one in self.removals)
