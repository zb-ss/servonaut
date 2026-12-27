"""What a change of the vault key asks a person, through one callback."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from .display import terminal_safe
from .recovery_key_v2 import RecoveryKeyQuestion
from .removed_keys import short_id
from .rewrap_rule import Question


@dataclass(frozen=True)
class ItemQuestion:
    """One item a person is asked about, with what they need to know."""

    question: Question
    item_name: str
    author_name: str


@dataclass(frozen=True)
class KeyChangeQuestion:
    """One question: what to show and what an answer may be.

    ``True`` is a yes.  Where *removes_on_no* is set the question is about a
    recovery key: ``False`` removes it, and *may_keep* says whether a yes can do
    anything and *may_remove* whether this person can remove it.  ``None``
    leaves everything as it is.
    """

    lines: tuple[str, ...]
    prompt: str
    removes_on_no: bool = False
    may_keep: bool = True
    may_remove: bool = True
    items: tuple[ItemQuestion, ...] = ()
    recovery: RecoveryKeyQuestion | None = None


KeyChangeAnswer = Callable[[KeyChangeQuestion], "bool | None | Awaitable[bool | None]"]


def about_items(entries: tuple[ItemQuestion, ...], *, reported: bool) -> KeyChangeQuestion:
    """One set of items; a yes counts for all of them."""
    lines = [
        "These items were written, or last given a new vault key, by a vault identity reported as lost or stolen:"
        if reported else "The people who wrote these items may no longer write to this vault:"
    ]
    for entry in entries:
        question = entry.question
        seen = "seen on this computer before" if question.author_seen_before else "never seen on this computer"
        lines.append(
            f'  "{entry.item_name}" ({terminal_safe(question.item_type)}), written by {entry.author_name}, '
            f"identity {question.author_fingerprint.hex()}, {seen}")
        if question.identity_here_differs:
            lines.append("    This computer knows that person under another identity: the name is not confirmed.")
        if question.author_compromised is None and not reported:
            lines.append("    Whether that identity was ever reported is not known.")
    return KeyChangeQuestion(tuple(lines), "Keep them in the vault?", items=entries)


_PROBLEMS = {
    None: "Nothing shows that it was given the current vault key.",
    "grant_proof_invalid": "The note of who gave it access is wrong.",
    "recovery_record_invalid": "Its record cannot be checked.",
    "record_changed": "It is listed with other keys than the ones this computer checked before.",
    "owner_unknown": "No identity of the owner known here signed it.",
}
_SOUND = frozenset({None, "grant_proof_invalid", "owner_compromised"})


def about_recovery_key(
    question: RecoveryKeyQuestion, said: str | None = None, *, may_remove: bool = True,
) -> KeyChangeQuestion:
    """A live recovery key somebody has to decide about; *said* replaces the usual reason."""
    name = question.label if question.label is not None else question.known_label
    label = f'"{terminal_safe(name)}"' if name else "without a checked label"
    seen = "" if question.known_label is not None else ", never seen on this computer"
    keep = question.problem in _SOUND
    lines = (
        f"Vault recovery key {label} ({short_id(question.escrow_id)}){seen}.",
        said if said is not None else _PROBLEMS.get(question.problem, _PROBLEMS["recovery_record_invalid"]),
    )
    if not may_remove:
        prompt = "Keep it and give it the new vault key?"
    else:
        prompt = "Keep it and give it the new vault key, or remove it?" if keep else "Remove it?"
    return KeyChangeQuestion(
        lines, prompt, removes_on_no=True, may_keep=keep, may_remove=may_remove, recovery=question)


def about_returned_key(label: str, key: str) -> KeyChangeQuestion:
    named = f'"{label}" ({key})' if label else f"({key})"
    return KeyChangeQuestion(
        (f"Vault recovery key {named} was no longer listed for this vault, and now it is again.",),
        "Do you still have this key and want to keep it?")


async def answer_of(ask: Callable[[KeyChangeQuestion], Any], question: KeyChangeQuestion) -> Any:
    answer = ask(question)
    return await answer if hasattr(answer, "__await__") else answer
