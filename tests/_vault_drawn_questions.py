"""Questions of a vault key change as the drawn screens get them."""
from __future__ import annotations

from servonaut.services.vault.key_change_questions import (
    ItemQuestion,
    KeyChangeQuestion,
    LeftOut,
    about_items,
    about_recovery_key,
    about_returned_key,
)
from servonaut.services.vault.recovery_key_v2 import RecoveryKeyQuestion
from servonaut.services.vault.removed_keys import ReturnedKey
from servonaut.services.vault.rewrap_rule import Question

ESCROW = "6f1c1a52-0b1e-4c6e-9f5e-2a1d3c4b5e6f"  # leak-guard:allow, an invented id


def item(
    number: int, *, user: int = 7, author: str = "Alex Example", standing: str = "not_member",
    kind: str = "ssh_key", seen: bool = True, compromised: bool | None = False, differs: bool = False,
    reasons: tuple[str, ...] = (), name: str = "",
) -> ItemQuestion:
    question = Question(
        "vault-1", f"item-{number}", kind, 1, b"d" * 32, f"identity-{user}", user, bytes([user]) * 32, seen,
        compromised, differs)
    return ItemQuestion(question, name or f"deploy-{number}", author, reasons, standing)


TWO_PEOPLE = about_items((
    item(1, name="web-1 deploy"),
    item(2, name="database password", kind="secret"),
    item(3, user=8, author="Sam Example", standing="viewer", kind="break_glass", seen=False, differs=True,
         name="emergency login"),
), reported=False)
LONG_LIST = about_items(tuple(item(n) for n in range(60)), reported=False)
LONG_REPORTED = about_items(
    tuple(item(n, compromised=True, standing="member") for n in range(30)), reported=True)
REPORTED = about_items((
    item(1, compromised=True, standing="member", name="web-1 deploy",
         reasons=("The service lists the vault identity it was saved with as reported lost or stolen.",)),
), reported=True)
OWN = about_items((item(1, standing="own_earlier", name="old laptop key"),), reported=False, more_follow=True)


def returned(kind: str = "back", *, owner: bool = True, label: str = "office safe", confirmed: str = "",
             kept: str = "") -> ReturnedKey:
    return ReturnedKey(
        ("The service's own sentence about the key.",), "Keep it after all?", kind, ESCROW, label, confirmed, kept,
        owner)


def returned_question(*args: object, **kwargs: object) -> KeyChangeQuestion:
    return about_returned_key(returned(*args, **kwargs))


def recovery(
    problem: str | None = "owner_unknown", *, known: str | None = "office safe", label: str | None = "office safe",
    said: str | None = None, **asked: object,
) -> KeyChangeQuestion:
    question = RecoveryKeyQuestion(ESCROW, label, None, problem, known)
    return about_recovery_key(question, said, **asked)


LEFT_OUT = KeyChangeQuestion(
    ("These people have access now and get no key of the new version:",), "Change the vault key?", kind="left_out",
    left_out=(
        LeftOut("Alex Example <alex@example.com>", True, "waits_for_approval"),
        LeftOut("Sam Example <sam@example.com>", True, "other_identity_listed"),
        LeftOut("Kim Example <kim@example.com>", False, "something_else"),
        LeftOut("Lee Example: update Servonaut to get access.", False, "no_keys"),
    ), alone=True, unnamed=2)
