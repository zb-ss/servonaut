"""What a change of the vault key asks a person, through one callback."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from .display import terminal_safe
from .recovery_key_v2 import RecoveryKeyQuestion
from .removed_keys import ReturnedKey, quoted_label, short_id
from .rewrap_rule import Question


@dataclass(frozen=True)
class ItemQuestion:
    """One item a person is asked about, with what they need to know."""

    question: Question
    item_name: str
    author_name: str
    #: Why the person is asked, as sentences; what only the service says is said as that.
    reasons: tuple[str, ...] = ()
    #: Where the author stands: ``own``, ``own_earlier``, ``viewer``, ``member`` or ``not_member``.
    standing: str = field(default="", compare=False)


@dataclass(frozen=True)
class LeftOut:
    """One person who gets no new vault key."""

    name: str
    #: Holds a key now; otherwise they were waiting for one, or never had one.
    holds: bool
    reason: str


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
    #: Exactly what an answer is for, so that it can stand for the same thing
    #: asked again in the same vault; empty: it is asked again every time.
    about: tuple[object, ...] = ()
    #: A yes is the printed recovery key, typed: the answer is that text.
    type_to_keep: bool = False
    # What a screen shows beside the sentences; an answer does not depend on any of it.
    kind: str = field(default="", compare=False)
    #: Another set of items is asked about after this one.
    more_follow: bool = field(default=False, compare=False)
    returned: ReturnedKey | None = field(default=None, compare=False)
    left_out: tuple[LeftOut, ...] = field(default=(), compare=False)
    #: Nobody but the person asked gets the new key, although others have access.
    alone: bool = field(default=False, compare=False)
    #: Identities with access that no line names.
    unnamed: int = field(default=0, compare=False)


KeyChangeAnswer = Callable[[KeyChangeQuestion], "bool | str | None | Awaitable[bool | str | None]"]


def about_items(
    entries: tuple[ItemQuestion, ...], *, reported: bool, more_follow: bool = False,
) -> KeyChangeQuestion:
    """One set of items; a yes counts for all of them."""
    # The heading speaks of a report only over items that each say what the service lists of one.
    listed = reported and all(any("reported lost or stolen" in reason for reason in entry.reasons) for entry in entries)
    lines = [
        "These items are kept only if you say so. What the service lists as a report of a lost or stolen vault "
        "identity touches them:"
        if listed else "These items are kept only if you say so:"
    ]
    for entry in entries:
        question = entry.question
        seen = "seen on this computer before" if question.author_seen_before else "never seen on this computer"
        # The name comes last, alone: no text of an item stands in front of what the app says.
        lines.append(
            f"  A {terminal_safe(question.item_type)} item written by {entry.author_name}, "
            f"identity {question.author_fingerprint.hex()}, {seen}:")
        if question.identity_here_differs:
            lines.append("    This computer knows that person under another identity: the name is not confirmed.")
        if question.author_compromised is None and not reported:
            lines.append("    Whether that identity was ever reported is not known.")
        lines.extend(f"    {reason}" for reason in entry.reasons)
        lines.append(f'    "{entry.item_name}"')
    return KeyChangeQuestion(
        tuple(lines), "Keep them in the vault?", items=entries,
        about=("items", *((entry.question, entry.reasons) for entry in entries)),
        kind="reported_items" if reported else "items", more_follow=more_follow)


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
    opens_now: bool = False, thrown_away: bool = False, type_to_keep: bool = False, may_keep: bool = True,
) -> KeyChangeQuestion:
    """A live recovery key somebody has to decide about; *said* replaces the usual reason.

    *opens_now*: no key change is being made; a yes gives it the current key.
    """
    name = question.label if question.label is not None else question.known_label
    label = f'"{quoted_label(name)}"' if name else "without a checked label"
    seen = "" if question.known_label is not None else ", never seen on this computer"
    keep = may_keep and question.problem in _SOUND
    lines = (
        f"Vault recovery key {label} ({short_id(question.escrow_id)}){seen}.",
        said if said is not None else _PROBLEMS.get(question.problem, _PROBLEMS["recovery_record_invalid"]),
    )
    if thrown_away:  # the registration was refused here: nobody has the paper
        lines += ("You were told to throw its paper away.",)
    if type_to_keep:
        return KeyChangeQuestion(
            (*lines, "Type its printed key to keep it."),
            "Printed recovery key to keep it, r to remove it, Enter = not now:", removes_on_no=True, recovery=question,
            type_to_keep=True, kind="recovery_key")
    if opens_now:
        prompt = "Keep it and let it open the vault, or remove it?" if keep else "Remove it?"
    elif not may_remove:
        prompt = "Keep it and give it the new vault key?"
    else:
        prompt = "Keep it and give it the new vault key, or remove it?" if keep else "Remove it?"
    return KeyChangeQuestion(
        lines, prompt, removes_on_no=True, may_keep=keep, may_remove=may_remove, recovery=question,
        about=("recovery key", question), kind="recovery_key")


def about_returned_key(question: ReturnedKey) -> KeyChangeQuestion:
    """A key of ``removed_keys.returned_keys``."""
    return KeyChangeQuestion(question.lines, question.prompt, kind="returned_key", returned=question)


async def answer_of(ask: Callable[[KeyChangeQuestion], Any], question: KeyChangeQuestion) -> Any:
    answer = ask(question)
    return await answer if hasattr(answer, "__await__") else answer
