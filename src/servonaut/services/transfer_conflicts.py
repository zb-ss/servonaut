"""Deciding what to do when a copy lands on names that already exist (pure)."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional


@dataclass(frozen=True)
class SourceEntry:
    name: str
    path: str
    is_dir: bool
    size: Optional[int] = None
    mtime: Optional[float] = None


@dataclass(frozen=True)
class DestStat:
    size: Optional[int] = None
    mtime: Optional[float] = None
    is_dir: bool = False


@dataclass(frozen=True)
class ConflictRow:
    name: str
    is_dir: bool
    source_size: Optional[int]
    source_mtime: Optional[float]
    dest_size: Optional[int]
    dest_mtime: Optional[float]
    newer: str  # 'source' | 'destination' | 'same'


@dataclass
class CopyPlan:
    new: List[SourceEntry] = field(default_factory=list)
    conflicts: List[ConflictRow] = field(default_factory=list)


class ConflictAnswer(Enum):
    CANCEL = "cancel"
    SKIP_EXISTING = "skip_existing"
    OVERWRITE_ALL = "overwrite_all"
    OVERWRITE_IF_NEWER = "overwrite_if_newer"


def _newer(source: Optional[float], dest: Optional[float]) -> str:
    if source is None or dest is None:
        return "same"
    if source > dest:
        return "source"
    if source < dest:
        return "destination"
    return "same"


def plan_copy(sources: List[SourceEntry], existing: Dict[str, DestStat]) -> CopyPlan:
    """Split *sources* into new names and names that already exist in the destination."""
    plan = CopyPlan()
    for entry in sources:
        found = existing.get(entry.name)
        if found is None:
            plan.new.append(entry)
            continue
        plan.conflicts.append(ConflictRow(
            name=entry.name,
            is_dir=entry.is_dir,
            source_size=entry.size,
            source_mtime=entry.mtime,
            dest_size=found.size,
            dest_mtime=found.mtime,
            newer=_newer(entry.mtime, found.mtime),
        ))
    return plan


def apply_answer(
    sources: List[SourceEntry], plan: CopyPlan, answer: ConflictAnswer,
) -> List[SourceEntry]:
    """The entries to transfer for *answer*, in their original order.

    scp copies a folder as a whole, so a file inside an existing folder cannot
    be judged by its date: 'overwrite if newer' is only offered for files, and
    a folder conflict that reaches it anyway (a remembered answer) is skipped
    rather than overwritten.
    """
    if answer is ConflictAnswer.CANCEL:
        return []
    conflicts = {row.name: row for row in plan.conflicts}
    chosen: List[SourceEntry] = []
    for entry in sources:
        row = conflicts.get(entry.name)
        if row is None:
            chosen.append(entry)
        elif answer is ConflictAnswer.OVERWRITE_ALL:
            chosen.append(entry)
        elif answer is ConflictAnswer.OVERWRITE_IF_NEWER and not row.is_dir and row.newer == "source":
            chosen.append(entry)
    return chosen
