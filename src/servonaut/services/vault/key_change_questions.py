"""What a change of the vault key asks a person, through one callback."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from .display import terminal_safe
from .safety_numbers import COMPARE_FIRST, of_hex, older_line
from .recovery_key_v2 import RecoveryKeyQuestion
from .recovery_trust import GiverFacts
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
    #: The author's safety number; ``None``: that of the identity alone, ``""``: none to compare.
    author_number: str | None = field(default=None, compare=False)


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
    #: Who gave the vault key to a recovery key, when the question is about going on with it.
    giver: GiverFacts | None = None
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


def author_safety_number(entry: ItemQuestion) -> str:
    """The number the author of an item is compared by; ``""`` where there is none to compare."""
    number = entry.author_number
    return of_hex(entry.question.author_fingerprint.hex()) if number is None else number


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
        number = author_safety_number(entry)
        said = f"safety number {number}" if number else "no safety number to compare"
        lines.append(
            f"  A {terminal_safe(question.item_type)} item written by {entry.author_name}, {said}, {seen}:")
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
    "listed_again": "This computer noted it as removed or gone, and the service lists it again.",
}
#: Problems of a key this computer saw before, whatever label it knew.
SEEN_BEFORE = frozenset({"record_changed", "listed_again"})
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
    # "Never seen" would contradict that it lists other keys than before, or is listed again.
    seen = "" if question.known_label is not None or question.problem in SEEN_BEFORE else (
        ", never seen on this computer")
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


_GIVER_KNOWN = (
    'Vault "{vault}": before you\'re let back in, check who gave the vault key to this recovery key.')
_GIVER_NOTHING_TO_COMPARE = (
    'Vault "{vault}": this computer knows nobody there from well before it lost access, so it can\'t check who '
    "gave the vault key to this recovery key.")
#: Who gave the key, where this computer knew them: by ``GiverFacts.whose``.
_KNOWN_HERE = {
    "own_earlier": "It was an earlier vault identity of yours, which this computer approved before.",
    "gone": "It was {name}, who is no longer a member. This computer knew their vault identity before.",
    "member": "It was {name}, a member of this team who is no owner or admin.",
    "earlier": "It was an earlier vault identity of {name}, {role} of this team.",
}
_KNOWN_OWNER_OR_ADMIN = "It was {name}, {role} of this team. This computer knew their vault identity before."
#: The same where only the service says who it was.
_SAID_BY_THE_SERVICE = {
    "own_earlier": (
        "The service says it was an earlier vault identity of yours. This computer doesn't know it from before "
        "it lost access."),
    "gone": (
        "The service says it was somebody who is no longer a member (user {user_id}). This computer doesn't know "
        "their vault identity from before it lost access."),
    "earlier": (
        "The service says it was an earlier vault identity of {name}, {role} of this team. This computer doesn't "
        "know it from before it lost access."),
}
_SAID_OF_A_MEMBER = (
    "The service says it was {name}, {role} of this team. This computer first saw their vault identity shortly "
    "before it lost access, or after that.")
REPORTED = (
    "That identity was reported as lost or stolen. Whoever had it may have read or changed items in this vault. "
    "You're shown every item saved with it before it's kept.")
_NOT_REPORTED = "No report about that identity is known here."
_ANOTHER_ADMIN = (
    "Another owner or admin can still let you back in. That's the better way: it needs no yes about this.")
_INCOMPLETE_RECORD = (
    "The service showed an incomplete record of this recovery key: it doesn't show which of your identities made it.")
_WRONG_RECORD = (
    "The service showed a wrong record of this recovery key: its proof for this identity doesn't hold.")
_CONFIRMED_AS_YOURS = "This recovery key confirms that the identity was yours."
_COMPARE = (
    "Compare it with a note or a device from before the loss. With nothing to compare it with, your yes rests on "
    "the service's word alone.")
_COMPARE_IF_NOTED = "If you wrote that number down before the loss, compare it now."
_NOT_NOTED = (
    "If you didn't, your yes rests on the service's word alone: the vault and its items are then whatever the "
    "service shows.")
_WHAT_A_YES_DOES = (
    "A yes lets you back in and changes the vault key right away. It counts for this recovery only and approves "
    "nobody.")
_ALSO_VERSIONS = " It also accepts the changes of the vault key that identity made, in this vault only."
_WITHOUT_A_YES = "Without a yes nothing is changed, and you can run this again."


def _who_gave(giver: GiverFacts) -> str:
    """Who it was, saying apart what this computer knew and what only the service says."""
    if not giver.known_before:
        return _SAID_BY_THE_SERVICE.get(giver.whose, _SAID_OF_A_MEMBER).format(
            name=giver.name, role=terminal_safe(giver.role), user_id=giver.user_id)
    # Whom this computer knew, it names as it noted them.
    name = giver.noted_name or giver.name
    said = _KNOWN_HERE.get(giver.whose, _KNOWN_OWNER_OR_ADMIN).format(name=name, role=terminal_safe(giver.role))
    if giver.whose == "earlier" and giver.newer_listed:
        said = f"{said} They have a newer one now."
    if giver.whose != "own_earlier" and name != giver.name and giver.role:
        said = f"{said} The service now calls them {giver.name}."
    return said


def about_giver(
    giver: GiverFacts, vault_name: str, *, others_can_help: bool, made_versions: bool = False,
) -> KeyChangeQuestion:
    """Whether to go on with a recovery whose vault key came from *giver*.

    *made_versions*: *giver* also made versions that only this yes accepts.
    """
    nothing = giver.nothing_known and not giver.known_before
    lines = [(_GIVER_NOTHING_TO_COMPARE if nothing else _GIVER_KNOWN).format(vault=vault_name), _who_gave(giver)]
    lines.append(REPORTED if giver.reported else _NOT_REPORTED)
    if giver.tag == "wrong":
        lines.append(_WRONG_RECORD)
    elif giver.tag == "missing" and giver.registered_the_key:
        lines.append(_INCOMPLETE_RECORD)
    if giver.reported and giver.tag == "verified":
        lines.append(_CONFIRMED_AS_YOURS)
    lines.append(f"Safety number: {giver.safety_number}")
    if giver.older_number:
        lines.extend((older_line(giver.older_number), COMPARE_FIRST))
    lines.extend((_COMPARE_IF_NOTED, _NOT_NOTED) if nothing else (_COMPARE,))
    if others_can_help:
        lines.append(_ANOTHER_ADMIN)
    lines.extend((_WHAT_A_YES_DOES + (_ALSO_VERSIONS if made_versions else ""), _WITHOUT_A_YES))
    return KeyChangeQuestion(tuple(lines), "Go on with the recovery?", giver=giver, kind="giver")


async def answer_of(ask: Callable[[KeyChangeQuestion], Any], question: KeyChangeQuestion) -> Any:
    answer = ask(question)
    return await answer if hasattr(answer, "__await__") else answer
