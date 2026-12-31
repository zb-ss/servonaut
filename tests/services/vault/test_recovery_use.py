"""Getting back into a vault of the newer format with its printed recovery key."""
from __future__ import annotations

import secrets
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from servonaut.services import format2_switch
from servonaut.services.api_client import APIError
from servonaut.services.vault import key_change_items, recovery_use, rotation2
from servonaut.services.vault.command_service import VaultCommandService
from servonaut.services.vault.display import grant_summary
from servonaut.services.vault.errors import done_before
from servonaut.services.vault.formats import TWO
from servonaut.services.vault.grant_processor import GrantProcessor
from servonaut.services.vault.identity_review import IdentityReview
from servonaut.services.vault.removed_keys import another_stays, short_id
from servonaut.services.vault.team_vault_client import (
    VaultRecoveryUnknown, VaultRotationBlockedError, VaultUserError,
)

from test_formats import ALICE, BOB
from test_newer_grants import VAULT, keyed
from test_newer_items import BASE
from test_newer_rotation import b64
from test_recovery_setup import Maker, Registrar

OLD_PAPER = "older format"
NOT_OPEN = "not one item of the vault opens"


class Recovery(Registrar):
    """A service that also answers the challenge and takes the recovery."""

    async def request_signed(self, method: str, path: str, *, json: dict, device: Any) -> dict:
        tail = path.partition("?")[0].removeprefix(BASE).strip("/").split("/")
        if method == "POST" and tail == ["grants"] and "escrow_grants" in (json or {}):
            for grant in json["escrow_grants"]:
                self.sealed[grant["escrow_id"]] = {**grant, "version": json["version"]}
        if method == "POST" and tail == ["rotate"]:
            for grant in json["escrow_grants"]:
                self.sealed[grant["escrow_id"]] = {**grant, "version": json["version"]["version"]}
        if method != "POST" or tail[-1] not in ("recovery-challenge", "recover"):
            return await super().request_signed(method, path, json=json, device=device)
        planned = self.fail.pop((method, tail[-1]), None)
        self.sent.append((method, path, json))
        if planned is not None and not planned[1]:
            raise planned[0]
        answer: dict[str, Any] = {}
        if tail[-1] == "recovery-challenge":
            if self.answer.get("my_grant"):
                raise APIError(status=409, code="already_granted", message="held")
            grant = self.sealed[tail[1]]
            answer = {
                "escrow_id": tail[1], "version": self.answer["current_version"],
                "escrow_grant": {"granter_identity_id": ALICE.identity_id, **grant},
                "challenge": {"value": b64(secrets.token_bytes(40))},
            }
        else:
            self.answer["my_grant"] = {
                **json["grant"], "version": self.answer["current_version"],
                "granter_identity_id": ALICE.identity_id}
            self.answer["access_recovery"] = None
            record = next(row for row in self.answer["escrow"] if row["escrow_id"] == tail[1])
            record["owner_tags"] = [
                *(entry for entry in record.get("owner_tags", ()) if entry["identity_id"] != ALICE.identity_id),
                {"identity_id": ALICE.identity_id, "owner_tag": json["owner_tag"]}]
        if planned is not None:
            raise planned[0]
        return answer


def long_ago(state: Any) -> None:
    """Date the note of whom this computer knew so that the access since then has lasted."""
    def age(stored: dict[str, Any]) -> None:
        for notes in stored.get("recovery_baseline", {}).values():
            for note in notes.values():
                note["opened"] = "2000-01-01"

    state.update(age)


class Loser(Maker):
    """An owner with a recovery key who can no longer open the vault."""

    def __init__(self, path: Path) -> None:
        super().__init__(path)
        self.service.__class__ = Recovery
        self.service.sealed = {}

    async def lose(self) -> str:
        await self.here.save()
        await self.make()
        self.paper = self.shown[-1]
        self.key = self.keys()[-1]["escrow_id"]
        long_ago(self.state)
        self.service.answer["my_grant"] = None
        self.service.answer["access_recovery"] = {"state": "escrow", "escrow_ids": [self.key]}
        self.service.sent.clear()
        return self.paper

    async def recover(self, printed: str | None = None, ask: Any = None) -> dict[str, Any]:
        async def no_refusal(_vault_id: str) -> None:
            return None

        facade = SimpleNamespace(vaults=self.client, rotation=self.rotation, escrow_recovery_refusal=no_refusal)
        return await VaultCommandService.recover_escrow(
            facade, vault_id=VAULT, escrow_key=printed or self.paper, ask=ask)

    def asked_for(self) -> list[str]:
        return [path.removeprefix(BASE).rsplit("/", 1)[-1] for method, path, _ in self.service.sent
                if method != "GET"]

    def other_key(self, label: str = "the other one") -> tuple[str, str]:
        """A listed key of an identity this computer does not know; its paper and id."""
        made = TWO.new_recovery_key(vault_id=VAULT, label=label, owner=BOB)
        self.keys().append({
            **made.body, "owner_identity_id": BOB.identity_id, "revoked_at": None, "grant_proof": None,
            "granted_version": None})
        self.service.answer["identities"][BOB.identity_id] = keyed(BOB)
        return made.display, made.facts.escrow_id


def says_yes(asked: list[Any], paper: str | bool = True) -> Any:
    def ask(question: Any) -> Any:
        asked.append(question)
        return paper if question.type_to_keep else True

    return ask


@pytest.mark.asyncio
async def test_the_typed_key_opens_the_vault_and_the_vault_key_is_changed_at_once(tmp_path: Path) -> None:
    owner = Loser(tmp_path)
    paper = await owner.lose()

    done = await owner.recover(ask=says_yes([]))

    assert done["recovered"] is True and done["vault_key_changed"] is True, done
    assert owner.asked_for() == ["recovery-challenge", "recover", "rotate"]
    assert owner.service.answer["current_version"] == 2
    (row,) = owner.keys()
    assert row["grant_proof"]["version"] == 2
    assert paper not in owner.state_text() and paper.replace("-", "") not in owner.state_text()


@pytest.mark.asyncio
@pytest.mark.parametrize(("typed", "said"), [
    ("SVTR1-AAAA-BBBB", "older format"), ("SVRK1-AAAA-BBBB", "identity"), ("SVTR2-AAAA", "not a complete"),
], ids=["older", "identity", "short"])
async def test_a_key_of_another_kind_is_named_and_nothing_is_sent(tmp_path: Path, typed: str, said: str) -> None:
    owner = Loser(tmp_path)
    await owner.lose()

    with pytest.raises(VaultUserError, match=said):
        await owner.recover(typed)

    assert owner.asked_for() == []


@pytest.mark.asyncio
async def test_the_paper_of_a_replaced_key_is_called_that(tmp_path: Path) -> None:
    owner = Loser(tmp_path)
    paper = await owner.lose()
    owner.state.remember_removed_recovery_key(VAULT, owner.key, confirmed_on="2030-01-02")
    owner.keys().clear()

    with pytest.raises(VaultUserError, match="replaced on 2030-01-02; it opens nothing any more"):
        await owner.recover(paper)


@pytest.mark.asyncio
@pytest.mark.parametrize("after", [False, True], ids=["not made", "answer lost"])
async def test_a_key_change_that_fails_leaves_the_recovery_and_the_next_run_finishes(
    tmp_path: Path, after: bool,
) -> None:
    owner = Loser(tmp_path)
    await owner.lose()
    owner.service.fail[("POST", "rotate")] = (APIError(status=500, code="server_error", message="oops"), after)

    first = await owner.recover(ask=says_yes([]))

    # A change that went through with a lost answer is found again.
    assert first["recovered"] is True and first["vault_key_changed"] is (True if after else None), first
    if not after:  # it may still be on its way; the note stays until a newer version is seen
        assert "next" not in first
        assert first["reason"].endswith(
            f"If the vault key was not changed, run `servonaut vault rotate --vault {VAULT}`.")
        assert owner.state.rotation_owed(VAULT, ALICE.user_id) is not None
        owner.service.sent.clear()
        done = await owner.recover(ask=says_yes([]))
        assert done["vault_key_changed"] is True
        assert owner.asked_for() == ["rotate"]


@pytest.mark.asyncio
async def test_a_lost_answer_of_the_recovery_counts_when_it_went_through(tmp_path: Path) -> None:
    owner = Loser(tmp_path)
    await owner.lose()
    owner.service.fail[("POST", "recover")] = (ConnectionError("gone"), True)
    with pytest.raises(VaultRecoveryUnknown):
        await owner.recover(ask=says_yes([]))

    done = await owner.recover(ask=says_yes([]))

    assert done["vault_key_changed"] is True and owner.service.answer["current_version"] == 2


_LOST = [ConnectionError("gone"), APIError(status=500, code="server_error", message="oops"),
         APIError(status=408, code="request_timeout", message="slow")]


@pytest.mark.asyncio
@pytest.mark.parametrize("went_through", [True, False])
@pytest.mark.parametrize("failure", _LOST, ids=["no answer", "500", "408"])
async def test_after_a_lost_answer_the_same_command_finishes(
    tmp_path: Path, failure: Exception, went_through: bool,
) -> None:
    owner = Loser(tmp_path)
    await owner.lose()
    owner.service.fail[("POST", "recover")] = (failure, went_through)

    with pytest.raises(VaultRecoveryUnknown) as caught:
        await owner.recover(ask=says_yes([]))

    assert caught.value.__cause__ is failure and "Run it again" in str(caught.value)
    assert owner.client._state.recovery_accepted(VAULT, ALICE.user_id) is not None

    done = await owner.recover(ask=says_yes([]))

    assert done["vault_key_changed"] is True and owner.service.answer["current_version"] == 2


@pytest.mark.asyncio
async def test_a_refused_recovery_is_said_as_the_service_said_it(tmp_path: Path) -> None:
    owner = Loser(tmp_path)
    await owner.lose()
    refusal = APIError(status=403, code="forbidden", message="no")
    owner.service.fail[("POST", "recover")] = (refusal, False)

    with pytest.raises(APIError) as caught:
        await owner.recover(ask=says_yes([]))

    assert caught.value is refusal
    assert owner.client._state.recovery_accepted(VAULT, ALICE.user_id) is None


@pytest.mark.asyncio
async def test_a_stop_at_a_question_of_the_key_change_says_what_was_done_and_is_reminded_of(tmp_path: Path) -> None:
    from servonaut.cli.prompting import StoppedAtQuestion
    from servonaut.services.vault import recovery_reminder

    async def stopped(*_given: Any) -> Any:
        raise StoppedAtQuestion("Stopped. Nothing more was changed.")

    owner = Loser(tmp_path)
    await owner.lose()
    rotate = f"`servonaut vault rotate --vault {VAULT}`"

    with pytest.raises(StoppedAtQuestion) as caught:
        await recovery_use.recover(owner.rotation, VAULT, owner.paper, ask=says_yes([]), key_change=stopped)

    assert str(caught.value) == (
        f"Stopped. The vault was recovered, but its key was not changed yet. Change it with {rotate}.")
    (line,) = await recovery_reminder.lines(owner.client)
    assert "was not changed yet after its recovery" in line and rotate in line

    await owner.rotate()

    assert await recovery_reminder.lines(owner.client) == []


@pytest.mark.asyncio
async def test_an_older_note_of_a_removal_says_nothing_about_the_keys_listed_now(tmp_path: Path) -> None:
    owner = Loser(tmp_path)
    await owner.lose()
    owner.state.owe_removal_rotation(VAULT, owner.key, version=1, user_id=ALICE.user_id)
    owner.service.fail[("POST", "rotate")] = (APIError(status=500, code="server_error", message="oops"), False)

    done = await owner.recover(ask=says_yes([]))

    assert (done["recovered"], done["vault_key_changed"]) == (True, False)
    assert owner.key in owner.state.removal_rotation_owed(VAULT, ALICE.user_id).escrow_ids
    assert "on your paper" not in " ".join(done.get("notes", ())), done
    assert "recovery_keys_removed" not in done
    assert rotation2.DO_NOT_RESET in done["reason"]  # that removal may still go through


@pytest.mark.asyncio
async def test_the_next_grant_run_makes_the_key_change_that_is_left(tmp_path: Path) -> None:
    owner = Loser(tmp_path)
    await owner.lose()
    owner.service.fail[("POST", "rotate")] = (APIError(status=500, code="server_error", message="oops"), False)
    await owner.recover(ask=says_yes([]))

    client = owner.client
    assert recovery_use.key_change_owed(client, await client.get_vault(VAULT)) is True

    await owner.rotate()

    assert recovery_use.key_change_owed(client, await client.get_vault(VAULT)) is False


@pytest.mark.asyncio
async def test_a_vault_that_opens_here_is_not_recovered(tmp_path: Path) -> None:
    owner = Loser(tmp_path)
    await owner.make()

    with pytest.raises(VaultUserError, match="can be opened here already"):
        await owner.recover(owner.shown[-1])


@pytest.mark.asyncio
async def test_a_key_that_opens_no_item_changes_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    owner = Loser(tmp_path)
    await owner.lose()

    def unreadable(*_args: Any) -> bytes:
        raise recovery_use.VaultCryptoError("no")

    monkeypatch.setattr(recovery_use, "newer_items", SimpleNamespace(unwrap=unreadable))

    done = await owner.recover(ask=says_yes([]))

    assert done["vault_key_changed"] is False and NOT_OPEN in done["reason"]
    assert owner.asked_for() == ["recovery-challenge", "recover"]


@pytest.mark.asyncio
@pytest.mark.parametrize("answer", [None, True], ids=["nobody to ask", "yes"])
async def test_an_empty_vault_proves_nothing_and_is_asked_about(
    tmp_path: Path, answer: bool | None, monkeypatch: pytest.MonkeyPatch,
) -> None:
    owner = Loser(tmp_path)
    await owner.lose()

    async def nothing(*_args: Any) -> list:
        return []

    monkeypatch.setattr(owner.rotation, "_all_item_metadata", nothing)
    asked: list[Any] = []

    done = await owner.recover(ask=None if answer is None else says_yes(asked))

    assert done["vault_key_changed"] is (answer is True)
    assert answer is None or "no items" in asked[0].lines[0]


@pytest.mark.asyncio
async def test_without_anybody_to_ask_about_another_key_nothing_is_sent(tmp_path: Path) -> None:
    owner = Loser(tmp_path)
    await owner.lose()
    _paper, other = owner.other_key()

    with pytest.raises(VaultUserError, match=other[:8]) as said:
        await owner.recover()

    assert "vault escrow recover" in str(said.value) and owner.asked_for() == []


@pytest.mark.asyncio
@pytest.mark.parametrize("keeps", [True, False], ids=["typed", "enter"])
async def test_another_key_stays_only_when_its_paper_is_typed(tmp_path: Path, keeps: bool) -> None:
    owner = Loser(tmp_path)
    await owner.lose()
    paper, other = owner.other_key()
    asked: list[Any] = []

    done = await owner.recover(ask=says_yes(asked, paper if keeps else False))

    assert done["vault_key_changed"] is True, done
    assert [question.type_to_keep for question in asked] == [True]
    assert "No identity of the owner known here signed it." in asked[0].lines
    listed = {row["escrow_id"]: row["grant_proof"]["version"] for row in owner.keys() if not row["revoked_at"]}
    assert listed == ({owner.key: 2, other: 2} if keeps else {owner.key: 2})
    assert done.get("recovery_keys_removed") == (None if keeps else [other])


@pytest.mark.asyncio
@pytest.mark.parametrize(("answers", "kept"), [
    (["SVTR2-AAAA", "paper"], True), ([False], False),
], ids=["a slip, then the key", "enter"])
async def test_a_key_change_asks_for_the_paper_of_a_key_it_cannot_check(
    tmp_path: Path, answers: list[Any], kept: bool,
) -> None:
    owner = Loser(tmp_path)
    await owner.make()
    paper, other = owner.other_key()
    asked: list[Any] = []
    given = [paper if answer == "paper" else answer for answer in answers]

    def ask(question: Any) -> Any:
        asked.append(question)
        return given.pop(0)

    await owner.rotation.rotate(VAULT, ask=ask)

    assert (other in [row["escrow_id"] for row in owner.keys() if not row["revoked_at"]]) is kept
    assert not kept or "not a complete recovery key" in asked[-1].lines[-1]


@pytest.mark.asyncio
async def test_a_plain_yes_does_not_keep_a_key_that_cannot_be_checked(tmp_path: Path) -> None:
    owner = Loser(tmp_path)
    await owner.make()
    owner.other_key()

    with pytest.raises(VaultUserError, match="Nothing was decided"):
        await owner.rotation.rotate(VAULT, ask=lambda _question: True)


@pytest.mark.parametrize(("granter", "creator", "listed", "owed"), [
    ("me", "gone", [], True),
    ("me", "teammate", ["teammate"], True),
    ("me", "me", [], False),
    ("other", "gone", [], False),
], ids=["recovered", "recovered, a teammate made it", "changed", "approved"])
def test_a_key_change_is_owed_after_a_recovery_also_without_its_note(
    monkeypatch: pytest.MonkeyPatch, granter: str, creator: str, listed: list[str], owed: bool,
) -> None:
    monkeypatch.setattr(recovery_use, "own_identity", lambda _client: SimpleNamespace(identity_id="me", user_id=7))
    chain = SimpleNamespace(head=SimpleNamespace(creator_identity_id=creator, version=2))
    state = SimpleNamespace(rotation_owed=lambda *_args: None)
    client = SimpleNamespace(newer_chain=lambda _vault_id: chain, _state=state)
    vault = {
        "vault_id": VAULT, "current_version": 2, "my_grant": {"version": 2, "granter_identity_id": granter},
        "versions": [{"version": 2, "creator_identity_id": creator}],
        "roster": [{"role": "admin", "identity": {"identity_id": who}} for who in listed],
    }

    assert recovery_use.key_change_owed(client, vault) is owed


@pytest.mark.parametrize(("pinned", "which"), [
    (True, "an earlier vault identity of yours"), (False, "a vault identity this computer does not know"),
], ids=["pinned", "unknown"])
def test_an_item_of_an_earlier_identity_of_ones_own_is_not_called_somebody_elses(
    monkeypatch: pytest.MonkeyPatch, pinned: bool, which: str,
) -> None:
    monkeypatch.setattr(key_change_items.listed_identity, "about", lambda *_args, **_kwargs: None)
    change = object.__new__(key_change_items._Change)
    change.client = SimpleNamespace(_switch=SimpleNamespace(ready=True))
    change.vault = {}
    former = [SimpleNamespace(identity=SimpleNamespace(identity_id="earlier"))] if pinned else []
    change.signers = SimpleNamespace(me=SimpleNamespace(identity_id="now", user_id=7), former=former)
    question = SimpleNamespace(author_identity_id="earlier", author_user_id=7, wrapper_compromised=False)

    (said,) = change.reasons(question)

    assert said == f"It was saved earlier under your account, with {which}."


@pytest.mark.asyncio
@pytest.mark.parametrize(("switch", "said"), [
    (True, "never goes back to the older format"), (False, None),
], ids=["on", "off"])
async def test_a_newer_key_for_an_older_vault_is_a_step_back(switch: bool, said: str | None) -> None:
    async def nothing(_vault_id: str) -> None:
        return None

    async def vault(_vault_id: str) -> dict:
        return {"vault_id": VAULT}

    service = SimpleNamespace(
        escrow_recovery_refusal=nothing, store=None,
        vaults=SimpleNamespace(get_vault=vault, _switch=SimpleNamespace(ready=switch),
                               require_own_not_reported=lambda *_args: None))
    with pytest.raises(Exception) as caught:
        await VaultCommandService.recover_escrow(service, vault_id=VAULT, escrow_key="SVTR2-AAAA")

    assert (said in str(caught.value)) if said else "never goes back" not in str(caught.value)


def command(owner: Loser) -> Any:
    """The command facade over the fake, for a grant run of this one vault."""
    client = owner.client
    return SimpleNamespace(
        store=SimpleNamespace(identity=ALICE), vaults=client, rotation=owner.rotation, items=owner.here.items,
        grants=GrantProcessor(client), identity_review=IdentityReview(client),
        config=SimpleNamespace(vault=SimpleNamespace(auto_grant=True)))


@pytest.mark.asyncio
@pytest.mark.parametrize("through", ["vault rotate", "vault grants process"])
async def test_no_key_change_is_advised_or_made_with_a_key_that_opens_nothing(
    tmp_path: Path, through: str, monkeypatch: pytest.MonkeyPatch,
) -> None:
    owner = Loser(tmp_path)
    await owner.lose()

    def unreadable(*_args: Any) -> bytes:
        raise recovery_use.VaultCryptoError("no")

    monkeypatch.setattr(recovery_use, "newer_items", SimpleNamespace(unwrap=unreadable))
    done = await owner.recover(ask=says_yes([]))
    assert NOT_OPEN in done["reason"] and "next" not in done
    owner.service.sent.clear()

    if through == "vault rotate":
        with pytest.raises(VaultRotationBlockedError, match=NOT_OPEN):
            await owner.rotation.rotate(VAULT)
    else:
        # A run over one vault by id asks the released switch whether this app opens it.
        monkeypatch.setattr(format2_switch, "FORMAT2_READY", True)
        said = grant_summary(await VaultCommandService.process_grants(command(owner), vault_id=VAULT))
        assert "The vault key was not changed: " + NOT_OPEN in said

    assert owner.asked_for() == [] and owner.service.answer["current_version"] == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("keeps", [True, False], ids=["kept", "removed"])
async def test_an_answer_at_a_recovery_is_for_the_keys_listed_then(tmp_path: Path, keeps: bool) -> None:
    owner = Loser(tmp_path)
    await owner.lose()
    _paper, other = owner.other_key()
    answer, asked = owner.service.request_signed, []

    async def then_another(method: str, path: str, **kwargs: Any) -> Any:
        given = await answer(method, path, **kwargs)
        if method == "POST" and path.endswith("/recover"):
            owner.list_another_under(other)
            next(row for row in owner.keys() if row["escrow_id"] == other)["grant_proof"] = None
        return given

    def ask(question: Any) -> bool:
        asked.append(question)
        return False if question.type_to_keep else keeps

    owner.service.request_signed = then_another
    done = await owner.recover(ask=ask)

    first, second = (question.recovery for question in asked)
    assert (first.escrow_id, second.escrow_id, second.label) == (other, other, "another paper")
    assert first.keys_digest != second.keys_digest
    assert done["vault_key_changed"] is True, done
    assert done.get("recovery_keys_removed") == (None if keeps else [other])
    assert (other in [row["escrow_id"] for row in owner.keys() if not row["revoked_at"]]) is keeps


@pytest.mark.asyncio
async def test_a_declined_key_that_was_not_removed_is_not_reported_as_removed(tmp_path: Path) -> None:
    owner = Loser(tmp_path)
    await owner.lose()
    _paper, other = owner.other_key()
    answer = owner.service.request_signed

    async def then_another(method: str, path: str, **kwargs: Any) -> Any:
        given = await answer(method, path, **kwargs)
        if method == "POST" and path.endswith("/recover"):
            owner.list_another_under(other)  # one that has the vault key already
        return given

    owner.service.request_signed = then_another
    done = await owner.recover(ask=lambda question: False if question.type_to_keep else pytest.fail("asked"))

    assert done["vault_key_changed"] is True and "recovery_keys_removed" not in done, done
    assert "DELETE" not in [method for method, _ in owner.service.requests()]
    assert another_stays(other) in done["notes"]


@pytest.mark.asyncio
@pytest.mark.parametrize("how", [KeyboardInterrupt(), APIError(status=503, code="unavailable", message="oops")])
async def test_a_key_removed_after_a_recovery_is_named_when_the_change_stops(tmp_path: Path, how: Any) -> None:
    owner = Loser(tmp_path)
    await owner.lose()
    _paper, other = owner.other_key()
    answer = owner.service.request_signed

    async def stopped(method: str, path: str, **kwargs: Any) -> Any:
        if method == "POST" and path.endswith("/rotate"):
            raise how
        return await answer(method, path, **kwargs)

    owner.service.request_signed = stopped
    if isinstance(how, KeyboardInterrupt):
        with pytest.raises(KeyboardInterrupt) as caught:
            await owner.recover(ask=lambda _question: False)
        said = " ".join(done_before(caught.value))
    else:
        done = await owner.recover(ask=lambda _question: False)
        assert done["vault_key_changed"] is None and done["recovery_keys_removed"] == [other]
        said = done["reason"]
    assert f"(id {short_id(other)}) was already removed" in said, said
