"""Telling apart the people of a review: who reads like somebody else."""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from .display import NAME_LENGTH, compared, shown_text


@dataclass(frozen=True)
class Forms:
    """One person's name and address, each as it would be shown and then folded."""

    name: str
    #: The name cut as late as an address is, to compare the two.
    wide: str
    mail: str
    #: Name and address as one, the way an earlier list showed a person.
    label: str


def forms(name: str, email: str) -> Forms:
    both = f"{name} <{email}>" if name and email else ""
    return Forms(
        compared(shown_text(name, limit=NAME_LENGTH)), compared(shown_text(name)), compared(shown_text(email)),
        compared(shown_text(both, limit=NAME_LENGTH)))


def noted_forms(label: str, parts: tuple[str, str] | None) -> list[Forms]:
    """A person this computer knew before.  An old note is one line: both readings of it count."""
    if parts is not None:
        return [forms(*parts)]
    whole = forms(label, "")
    if label.endswith(">") and " <" in label:
        name, _, email = label[:-1].rpartition(" <")
        return [whole, forms(name, email)]
    return [whole, forms("", label)] if "@" in label else [whole]


def _same_name(one: Forms, other: Forms) -> bool:
    return bool(one.name) and one.name in (other.name, other.label) or bool(other.name) and other.name == one.label


def _same_address(one: Forms, other: Forms) -> bool:
    return (bool(one.mail) and one.mail in (other.mail, other.wide)) or (bool(other.mail) and other.mail == one.wide)


def alike(user_id: int, person: Forms, others: Iterable[tuple[int, Forms]]) -> list[str]:
    """The marks of a person who reads like somebody else."""
    names: set[int] = set()
    addresses: set[int] = set()
    for other, theirs in others:
        if other == user_id:
            continue
        if _same_name(person, theirs):
            names.add(other)
        if _same_address(person, theirs):
            addresses.add(other)
    return [
        f"{what} as user {', '.join(map(str, sorted(found)))}"
        for what, found in (("same name", names), ("same e-mail address", addresses)) if found
    ]


def known_people(
    labels: Mapping[int, str], parts: Mapping[int, tuple[str, str]],
) -> list[tuple[int, Forms]]:
    return [(user_id, found) for user_id, label in labels.items()
            for found in noted_forms(label, parts.get(user_id))]
