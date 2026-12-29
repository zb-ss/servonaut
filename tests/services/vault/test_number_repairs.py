"""What is reported after a yes, copies of a shown number, and questions that cannot be put."""

from __future__ import annotations

import copy
import dataclasses
import pickle
from types import SimpleNamespace

import pytest

from tests.services.vault.test_safety_numbers import F, ID, K, USER, V2, _client, _record, _wire
from servonaut.services.vault import identity_review, newer_grants, safety_numbers
from servonaut.services.vault.display import grant_summary
from servonaut.services.vault.identity_approval import Shown, ShownNumber
from servonaut.services.vault.identity_review import IdentityReview
from servonaut.services.vault.team_vault_client import PendingIdentity, VaultIdentityApprovalNeeded

FIRST = safety_numbers.covering(F, K)
SECOND = safety_numbers.covering(F, b"l" * 32)
WRONG = safety_numbers.Numbers("", state=safety_numbers.State.WRONG, reason="keys_invalid")


def pending(numbers: safety_numbers.Numbers, **changes: object) -> PendingIdentity:
    return PendingIdentity(
        user_id=USER, identity_id=ID, fingerprint=F.hex(), retired=False, blocks_vault=True, numbers=numbers,
        **changes)


class Review(IdentityReview):
    """The review alone: what is asked about, and what was approved."""

    def __init__(self) -> None:
        self.approved: list[PendingIdentity] = []
        super().__init__(SimpleNamespace(approve_identity=lambda _vault, item: self.approved.append(item)))

    def request_for(self, vault, item):
        return {"user_id": item.user_id}


async def reviewed(monkeypatch: pytest.MonkeyPatch, *listed: safety_numbers.Numbers, yes=lambda _asked: True):
    """A review of an identity asked about with the first number, while *listed* are read after each yes."""
    answers = iter(listed)

    async def listed_now(_client, _vault_id, shown):
        return {}, Shown(shown.user_id, shown.identity_id, shown.fingerprint, next(answers))

    monkeypatch.setattr(identity_review, "listed_now", listed_now)
    asked: list[str] = []
    review = Review()
    outcome = await review.review({}, [pending(FIRST)], lambda _r, number, _c: asked.append(number) or yes(asked))
    return outcome, asked, review.approved


@pytest.mark.asyncio
async def test_a_review_reports_the_number_the_yes_was_given_to(monkeypatch):
    outcome, asked, approved = await reviewed(monkeypatch, SECOND, SECOND)

    assert asked == [FIRST.number, SECOND.number]
    [row] = outcome["approved"]
    assert (row["safety_number"], row["keys_fingerprint"]) == (SECOND.number, SECOND.keys_fingerprint.hex())
    assert approved[0].numbers is SECOND


@pytest.mark.asyncio
async def test_a_no_to_the_second_question_is_reported_with_its_number(monkeypatch):
    outcome, _asked, approved = await reviewed(monkeypatch, SECOND, yes=lambda asked: len(asked) == 1)

    [row] = outcome["pending"]
    assert row["safety_number"] == SECOND.number and "reason" not in row and approved == []


@pytest.mark.asyncio
async def test_keys_that_never_hold_still_are_said_to_have_changed(monkeypatch):
    outcome, _asked, approved = await reviewed(monkeypatch, SECOND, FIRST)

    [row] = outcome["pending"]
    assert row["reason"] == "keys_changed" and approved == []


@pytest.mark.parametrize("copied", [
    copy.copy, copy.deepcopy, lambda said: pickle.loads(pickle.dumps(said)),
    lambda said: dataclasses.asdict(SimpleNamespace_(said))["said"],
], ids=["copy", "deepcopy", "pickle", "asdict"])
def test_a_shown_number_can_be_copied(copied):
    keyed = safety_numbers.of_listed(_client(), _wire(_record()))
    assert keyed.recipient is not None

    said = copied(ShownNumber(keyed, again=True))

    assert (str(said), said.numbers, said.again) == (V2, keyed, True)


@dataclasses.dataclass
class SimpleNamespace_:
    said: str


def test_a_vault_closed_by_keys_that_do_not_check_out_offers_no_approval():
    stopped = VaultIdentityApprovalNeeded("v", [pending(WRONG, seen_for=None)])

    assert safety_numbers.WRONG_SENTENCE in str(stopped) and "approve" not in str(stopped).split(".")[0]


def test_a_summary_says_why_a_row_has_no_number():
    row = {"user_id": USER, "identity_changed": False, "safety_number": ""}

    assert safety_numbers.WRONG_SENTENCE in grant_summary([{"pending_confirmation": [row]}])
    assert safety_numbers.WRONG_SENTENCE not in grant_summary([{"pending_confirmation": [{**row, "safety_number": V2}]}])


@pytest.mark.parametrize("role, user_id, may", [("member", USER, True), ("viewer", USER, False), ("member", 9, False)])
def test_who_a_yes_lets_the_key_be_sealed_to(role, user_id, may):
    to = SimpleNamespace(user_id=USER)

    assert newer_grants.may_be_sealed_to({"role": role, "user_id": user_id}, to) is may
    assert not newer_grants.may_be_sealed_to({"role": role, "user_id": user_id}, None)
