"""What a recovery with a printed key asks about again, and what it takes on trust."""
from __future__ import annotations

import secrets
from pathlib import Path
from typing import Any

import pytest

from servonaut.services.api_client import APIError
from servonaut.services.vault import recovery_setup, recovery_use
from servonaut.services.vault.chain import OwnIdentity
from servonaut.services.vault.display import member_approval_lines
from servonaut.services.vault.identity_review import IdentityReview
from servonaut.services.vault.rotation import RotationService
from servonaut.services.vault.command_service import VaultCommandService
from servonaut.services.vault.formats import TWO
from servonaut.services.vault.team_vault_client import VaultUserError

from test_formats import ALICE, BOB
from test_newer_grants import VAULT, entry, keyed
from test_newer_items import BASE, Here
from test_recovery_use import Loser, command, says_yes

_EARLIER_ID = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"  # leak-guard:allow, an invented id
_NOTE_FIRST = "rotate the vault key"


def add_member(owner: Loser, role: str = "admin", *, approved: bool = False) -> None:
    owner.service.answer["identities"][BOB.identity_id] = keyed(BOB)
    row = entry(BOB, "granted", role)
    if approved:
        row["approval"] = {"approver_identity_id": ALICE.identity_id}
    owner.service.answer["roster"].append(row)


def recipients(owner: Loser) -> list[int]:
    *_, body = [body for _method, path, body in owner.service.sent if path == f"{BASE}/rotate"]
    return sorted(row["recipient_user_id"] for row in body["grants"])


def grant_by(owner: Loser, granter: Any) -> dict[str, Any]:
    """Our grant of the first vault key, as made by *granter*."""
    made = owner.team.made
    return {**TWO.seal_grant(made.vault_key, made.facts, ALICE.with_keys, granter), "version": 1,
            "granter_identity_id": granter.identity_id}


def mark(owner: Loser) -> Any:
    return owner.state.load().get("ask_before_access", {}).get(VAULT)


@pytest.mark.asyncio
@pytest.mark.parametrize("approved", [False, True], ids=["no record", "with a record"])
@pytest.mark.parametrize("when", ["listed before", "listed after"])
@pytest.mark.parametrize("role", ["admin", "member"])
async def test_a_listed_member_gets_the_new_key_only_after_a_yes(
    tmp_path: Path, role: str, when: str, approved: bool,
) -> None:
    owner = Loser(tmp_path)
    await owner.lose()
    if when == "listed before":
        add_member(owner, role, approved=approved)
        await owner.client.get_vault(VAULT)  # a read pins whoever is listed
    else:
        await owner.client.get_vault(VAULT)
        add_member(owner, role, approved=approved)
    said = await recovery_use.notice(owner.client, VAULT)
    assert any("has not confirmed 1 of the members: that member" in line for line in said), said
    asked: list[Any] = []

    done = await owner.recover(ask=says_yes(asked))

    assert done["vault_key_changed"] is True, done
    assert recipients(owner) == [ALICE.user_id]
    assert any("These people have access" in " ".join(question.lines) for question in asked), [q.lines for q in asked]
    assert mark(owner) == {"user_id": ALICE.user_id, "confirmed": []}

    owner.service.answer["roster"][-1]["status"] = "awaiting_grant"  # as the service lists who got no new key
    owner.service.answer.update(my_role="owner", permissions={"grant": True})
    answer = owner.service.request_signed

    async def with_approvals(method: str, path: str, **kwargs: Any) -> dict:
        if path.endswith("/approve"):
            return {}
        if method == "POST" and path == f"{BASE}/grants":
            owner.service.sent.append((method, path, kwargs["json"]))
            return {"accepted": [], "skipped": []}
        return await answer(method, path, **kwargs)

    owner.service.request_signed = with_approvals
    shown: list[str] = []
    owner.service.sent.clear()
    await VaultCommandService.process_grants(
        command(owner), vault_id=VAULT, approval=lambda _entry, number, _changed: shown.append(number) or True)

    assert len(shown) == 1, shown
    (body,) = [body for _method, path, body in owner.service.sent if path == f"{BASE}/grants"]
    assert [row["recipient_user_id"] for row in body["grants"]] == [BOB.user_id]


@pytest.mark.asyncio
async def test_a_recovery_request_that_is_refused_takes_the_mark_back(tmp_path: Path) -> None:
    owner = Loser(tmp_path)
    await owner.lose()
    owner.service.fail[("POST", "recover")] = (APIError(status=403, code="forbidden", message="no"), False)

    with pytest.raises(APIError):
        await owner.recover(ask=says_yes([]))

    assert mark(owner) is None


@pytest.mark.asyncio
@pytest.mark.parametrize("then", ["refused", "goes through"])
async def test_the_mark_of_a_request_without_an_answer_is_settled_by_the_next_try(
    tmp_path: Path, then: str,
) -> None:
    owner = Loser(tmp_path)
    await owner.lose()
    owner.service.fail[("POST", "recover")] = (ConnectionError("gone"), False)
    with pytest.raises(ConnectionError):
        await owner.recover(ask=says_yes([]))
    assert mark(owner) == {"user_id": ALICE.user_id, "confirmed": [], "unanswered": 1}

    if then == "refused":
        owner.service.fail[("POST", "recover")] = (APIError(status=409, code="conflict", message="no"), False)
        with pytest.raises(APIError):
            await owner.recover(ask=says_yes([]))
        assert mark(owner) is None
    else:
        await owner.recover(ask=says_yes([]))
        assert mark(owner) == {"user_id": ALICE.user_id, "confirmed": []}


@pytest.mark.asyncio
async def test_a_mark_that_was_there_before_stays_when_the_recovery_is_refused(tmp_path: Path) -> None:
    owner = Loser(tmp_path)
    await owner.lose()
    before = {"user_id": ALICE.user_id, "confirmed": ["ab"]}
    owner.state.update(lambda state: state.update(ask_before_access={VAULT: dict(before)}))
    owner.service.fail[("POST", "recover")] = (APIError(status=403, code="forbidden", message="no"), False)

    with pytest.raises(APIError):
        await owner.recover(ask=says_yes([]))

    assert mark(owner) == before


@pytest.mark.asyncio
@pytest.mark.parametrize("granter", [BOB.identity_id, ALICE.identity_id], ids=["by somebody else", "by oneself"])
async def test_the_mark_of_an_unanswered_request_goes_once_somebody_else_let_us_in(
    tmp_path: Path, granter: str,
) -> None:
    owner = Loser(tmp_path)
    await owner.lose()
    add_member(owner)
    owner.service.fail[("POST", "recover")] = (ConnectionError("gone"), False)
    with pytest.raises(ConnectionError):
        await owner.recover(ask=says_yes([]))
    owner.service.answer["my_grant"] = grant_by(owner, ALICE if granter == ALICE.identity_id else BOB)

    await owner.client.get_vault(VAULT)

    assert (mark(owner) is None) is (granter == BOB.identity_id)


def person(tail: str) -> OwnIdentity:
    return OwnIdentity(_EARLIER_ID[:-1] + tail, ALICE.user_id, secrets.token_bytes(32), secrets.token_bytes(32))


class Reset(Loser):
    """The owner on a new computer with a new vault identity; the old one is retired."""

    def __init__(self, path: Path) -> None:
        super().__init__(path)
        self.home = path

    async def lose(self) -> str:
        paper = await super().lose()
        self.new = person("d")
        answer = self.service.answer
        answer["identities"][ALICE.identity_id] = {
            **keyed(ALICE), "trust_status": "retired", "grantable": False, "retired_at": "2030-01-02T10:00:00+00:00"}
        answer["identities"][self.new.identity_id] = keyed(self.new)
        answer["roster"][0] = entry(self.new, "awaiting_grant", "owner")
        self.service.me = {"identity": keyed(self.new)}
        self.service.actor = self.new
        self.first = self.here
        self.here = Here(self.home / "new", self.team, me=self.new, service=self.service)
        self.rotation = RotationService(self.here.vaults, self.here.items)
        self.state = self.here.vaults._state
        self.client = self.here.vaults
        self.service.sent.clear()
        answered = self.service.request_signed

        async def granted_to_the_new_one(method: str, path: str, **kwargs: Any) -> dict:
            got = await answered(method, path, **kwargs)
            if method == "POST" and path.endswith("/recover"):
                answer["my_grant"]["granter_identity_id"] = self.new.identity_id
            return got

        self.service.request_signed = granted_to_the_new_one
        return paper

    async def approve_earlier(self) -> list[str]:
        vault = await self.client.fetch_vault(VAULT)
        (pending,) = self.client.pending_identities(vault)
        request = IdentityReview(self.client).request_for(vault, pending)
        said = member_approval_lines(request, pending.safety_number, True)
        self.client.approve_identity(vault, pending)
        return said


@pytest.mark.asyncio
async def test_an_earlier_identity_that_was_only_replaced_is_not_called_reported(tmp_path: Path) -> None:
    owner = Reset(tmp_path)
    await owner.lose()

    said = " ".join(await owner.approve_earlier())

    assert "your account, which was replaced on 2030-01-02." in said
    assert "computer or a note" in said
    assert "reported" not in said and "lost" not in said and "unapproved" not in said


@pytest.mark.asyncio
async def test_no_write_goes_under_the_old_key_after_a_recovery_without_its_key_change(tmp_path: Path) -> None:
    owner = Reset(tmp_path)
    await owner.lose()
    await owner.approve_earlier()
    owner.service.fail[("POST", "rotate")] = (APIError(status=500, code="server_error", message="oops"), False)
    done = await owner.recover(ask=says_yes([]))
    assert done["recovered"] is True and done["vault_key_changed"] is False, done
    second = Here(tmp_path / "second", owner.team, me=owner.new, service=owner.service)
    second.vaults._pins.observe(keyed(ALICE), confirm_changed=False)

    # The note says it on the computer that recovered, the old maker of the key on the other one.
    for computer, said in ((owner.here, _NOTE_FIRST), (second, "rotate it first")):
        owner.service.sent.clear()
        with pytest.raises(Exception) as refused:  # noqa: PT011
            await computer.save()
        assert said in str(refused.value), refused.value
        assert not [method for method, _path, _ in owner.service.sent if method != "GET"]


@pytest.mark.asyncio
@pytest.mark.parametrize("marked", [True, False], ids=["marked", "no mark"])
async def test_a_key_of_an_earlier_identity_of_ones_own_is_typed_in_a_marked_vault(
    tmp_path: Path, marked: bool,
) -> None:
    owner = Reset(tmp_path)
    await owner.lose()
    await owner.approve_earlier()
    await owner.recover(ask=says_yes([]))
    made = TWO.new_recovery_key(vault_id=VAULT, label="safe", owner=ALICE)
    owner.keys().append({
        **made.body, "owner_identity_id": ALICE.identity_id, "revoked_at": None, "grant_proof": None,
        "granted_version": None})
    # Not even a yes recorded for that identity makes its word count again.
    number = owner.client._pins.verify_identity(keyed(ALICE)).hex()
    mark_now = {"user_id": ALICE.user_id, "confirmed": [number]} if marked else None
    owner.state.update(lambda state: state.update(ask_before_access={VAULT: mark_now} if mark_now else {}))
    asked: list[Any] = []

    await owner.rotation.rotate(VAULT, ask=says_yes(asked, False))

    assert [question.type_to_keep for question in asked] == [marked]


@pytest.mark.asyncio
async def test_a_recovery_asks_for_the_paper_of_a_key_an_approved_earlier_identity_signed(tmp_path: Path) -> None:
    owner = Reset(tmp_path)
    await owner.lose()
    await owner.approve_earlier()
    made = TWO.new_recovery_key(vault_id=VAULT, label="safe", owner=ALICE)
    owner.keys().append({
        **made.body, "owner_identity_id": ALICE.identity_id, "revoked_at": None, "grant_proof": None,
        "granted_version": None})
    asked: list[Any] = []

    await owner.recover(ask=says_yes(asked, False))

    assert [question.type_to_keep for question in asked] == [True]


@pytest.mark.asyncio
@pytest.mark.parametrize("own", [True, False], ids=["own account", "somebody else"])
async def test_a_giver_nobody_here_knows_is_named_by_a_number(tmp_path: Path, own: bool) -> None:
    owner = Reset(tmp_path)
    await owner.lose()
    await owner.approve_earlier()
    other = person("e") if own else BOB
    owner.service.answer["identities"][other.identity_id] = keyed(other)
    answered = owner.service.request_signed

    async def by_another(method: str, path: str, **kwargs: Any) -> dict:
        got = await answered(method, path, **kwargs)
        if path.endswith("recovery-challenge"):
            got["escrow_grant"]["granter_identity_id"] = other.identity_id
        return got

    owner.service.request_signed = by_another

    with pytest.raises(VaultUserError, match="somebody this computer does not know") as said:
        await owner.recover(ask=says_yes([]))

    assert other.identity_id[:8] in str(said.value)
    assert ("grants process" in str(said.value)) is own and ("safety number" in str(said.value)) is own


@pytest.mark.asyncio
@pytest.mark.parametrize("role", ["member", "viewer", "off the list"])
async def test_who_gave_the_key_counts_whatever_their_role_is_today(tmp_path: Path, role: str) -> None:
    owner = Loser(tmp_path)
    await owner.lose()
    if role == "off the list":
        owner.service.answer["identities"][BOB.identity_id] = keyed(BOB)
        owner.client._pins.observe(keyed(BOB))
    else:
        add_member(owner, role)
    case = await recovery_setup.read_case(owner.client, VAULT)

    assert BOB.identity_id in recovery_use._givers(owner.client, case)

    owner.service.answer["identities"][BOB.identity_id]["trust_status"] = "compromised"
    case = await recovery_setup.read_case(owner.client, VAULT)
    assert BOB.identity_id not in recovery_use._givers(owner.client, case)


@pytest.mark.asyncio
@pytest.mark.parametrize("step", ["recovery-challenge", "recover"])
async def test_already_given_without_a_grant_that_opens_is_not_a_recovery(tmp_path: Path, step: str) -> None:
    owner = Loser(tmp_path)
    await owner.lose()
    owner.service.fail[("POST", step)] = (APIError(status=409, code="already_granted", message="held"), False)

    with pytest.raises(VaultUserError, match="nothing was recovered"):
        await owner.recover(ask=says_yes([]))

    assert "rotate" not in owner.asked_for()
