"""What one change of a vault key did at the service so far.

Every way out of the change says from here what was done: this computer's notes
can be of an earlier run, and they can fail to be read.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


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
    #: It went out, and nobody knows yet whether it was made.
    SENT = "sent"
    #: It went out and was not made: somebody else changed the vault key meanwhile.
    OVERTAKEN = "overtaken"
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
    #: The least a change that was made reports: which vault, and its new version.
    done: dict[str, Any] = field(default_factory=dict)

    def made(self, **done: Any) -> None:
        """The vault key was changed."""
        self.key, self.done = KeyChange.MADE, done

    def result_without(self, unfinished: str) -> dict[str, Any]:
        """The result of a change that was made where the rest of it could not be put together."""
        result = {**self.done, "state_note": " ".join(dict.fromkeys([*self.unnoted, unfinished]))}
        if self.taken_back:
            result["recovery_key_change_notes"] = list(dict.fromkeys(self.taken_back))
        return result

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
