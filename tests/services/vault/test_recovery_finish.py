"""A recovery finished from elsewhere, a kept yes, and the narrow edges of both."""
from __future__ import annotations

import base64
from dataclasses import replace
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import pytest

from servonaut.cli import vault as cli_vault
from servonaut.services import format2_switch
from servonaut.services.api_client import APIError
from servonaut.services.vault import chain, recovery_read, recovery_setup, team_vault_client
from servonaut.services.vault.command_service import VaultCommandService
from servonaut.services.vault.format2_state import RotationOwed
from servonaut.services.vault.local_state import LocalStateError
from servonaut.services.vault.team_vault_client import (
    VaultIdentityApprovalNeeded, VaultRecoveryUnfinished, VaultStateError, VaultUserError,
)

from test_formats import ALICE, BOB
from test_newer_grants import CAROL, VAULT, entry, keyed
from test_recovery_baseline import closed_on
from test_recovery_giver import granted_by, listed, lost as locked_out, recovered
from test_recovery_read import changed_by, giver_questions, left_unchanged, lost, stored
from test_recovery_use import says_yes
from test_sealed_as_asked import grant_run

pytestmark = pytest.mark.skipif(not format2_switch.FORMAT2_READY, reason="needs the newer format")

#: Bob again, with the vault identity they set up later.
BOB_LATER = chain.OwnIdentity("88888888-8888-4888-8888-888888888888", BOB.user_id, b"k" * 32, b"l" * 32)  # leak-guard:allow
_FINISH = f"servonaut vault escrow recover --vault {VAULT}"


async def recovered_elsewhere(path: Path) -> Any:
    """Recovered, the key change failed, and this computer holds no note of it."""
    owner = await lost(path)
    changed_by(owner, BOB)
    await left_unchanged(owner)
    owner.service.fail.clear()
    owner.service.sent.clear()

    def forget(state: dict[str, Any]) -> None:
        for table in ("recovery_accepted", "recovery_owed", "ask_before_access", "recovery_baseline"):
            state.pop(table, None)

    owner.state.update(forget)
    return owner


# --- finishing from elsewhere -------------------------------------------------


@pytest.mark.asyncio
async def test_a_recovery_sent_from_elsewhere_is_asked_about_here_and_finished(tmp_path: Path) -> None:
    owner = await recovered_elsewhere(tmp_path)
    asked: list[Any] = []

    done = await owner.recover(ask=says_yes(asked))

    assert done["vault_key_changed"] is True, done
    assert len(giver_questions(asked)) == 1
    assert "It also accepts the changes of the vault key that identity made" in "\n".join(asked[0].lines)
    assert owner.asked_for() == ["rotate"] and owner.service.answer["current_version"] == 3


def forget_the_maker(owner: Any) -> None:
    """As on a computer that has the maker pinned: a later read does not stop."""
    owner.client._pins.observe(keyed(BOB))


@pytest.mark.asyncio
@pytest.mark.parametrize("command", ["rotate", "a read"])
async def test_the_stop_keeps_who_can_be_approved_and_names_the_way_to_finish(tmp_path: Path, command: str) -> None:
    owner = await recovered_elsewhere(tmp_path)

    with pytest.raises(VaultRecoveryUnfinished) as said:
        if command == "rotate":
            await owner.rotation.rotate(VAULT, ask=says_yes([]))
        else:
            await owner.client.get_vault(VAULT)

    text = str(said.value)
    assert [pending.identity_id for pending in said.value.identities] == [BOB.identity_id]
    assert "Process grants" in text and _FINISH in text and ".." not in text
    assert text.index("Process grants") < text.index("The service shows this vault as recovered")
    assert owner.asked_for() == []


@pytest.mark.asyncio
async def test_with_nobody_to_approve_only_the_way_to_finish_is_said(tmp_path: Path, monkeypatch: Any) -> None:
    owner = await recovered_elsewhere(tmp_path)
    monkeypatch.setattr(owner.client, "_blocking", lambda *_args: [])
    vault = await owner.client.fetch_vault(VAULT)

    with pytest.raises(VaultRecoveryUnfinished) as said:
        owner.client.access_blockers(vault)

    assert str(said.value).startswith("The service shows this vault as recovered") and _FINISH in str(said.value)


@pytest.mark.asyncio
async def test_approving_the_maker_leads_to_the_key_change(tmp_path: Path) -> None:
    owner = await recovered_elsewhere(tmp_path)
    vault = await owner.client.fetch_vault(VAULT)
    (pending,) = owner.client.access_blockers(vault)

    owner.client.approve_identity(vault, pending)
    assert owner.client.access_blockers(vault) == []
    done = await owner.recover(ask=says_yes([]))

    assert done["vault_key_changed"] is True, done
    assert owner.asked_for() == ["rotate"] and owner.service.answer["current_version"] == 3


@pytest.mark.asyncio
async def test_a_vault_that_opens_here_with_the_change_owed_is_not_called_done(tmp_path: Path) -> None:
    owner = await recovered_elsewhere(tmp_path)
    # A listed admin made the key: this computer takes them at first sight and the vault opens.
    owner.service.answer["roster"].append(entry(BOB, "granted", "admin"))
    await owner.client.get_vault(VAULT)

    done = await owner.recover(ask=says_yes([]))

    assert done["vault_key_changed"] is True, done
    assert owner.asked_for() == ["rotate"] and owner.service.answer["current_version"] == 3


@pytest.mark.asyncio
async def test_a_maker_who_is_not_the_giver_has_to_be_approved_first(tmp_path: Path) -> None:
    owner = await lost(tmp_path, BOB, CAROL)
    owner.client._pins.observe(keyed(BOB))
    changed_by(owner, BOB, gives=CAROL)
    await left_unchanged(owner)
    owner.service.fail.clear()
    owner.service.sent.clear()
    for table in ("recovery_accepted", "recovery_owed", "ask_before_access", "recovery_baseline"):
        owner.state.update(lambda state, name=table: state.pop(name, None))
    owner.state.update(lambda state: [
        state["identity_pins"].pop(name) for name in list(state["identity_pins"])
        if name.partition(":")[0] == str(BOB.user_id)])
    asked: list[Any] = []

    with pytest.raises(VaultUserError) as said:
        await owner.recover(ask=says_yes(asked))

    assert "approve who changed this vault's key: `servonaut vault grants process`" in str(said.value)
    assert "escrow recover" not in str(said.value)
    assert asked == [] and owner.asked_for() == [] and stored(owner) is None
    assert owner.state.rotation_owed(VAULT, ALICE.user_id) is None


@pytest.mark.asyncio
async def test_an_approval_is_advised_only_where_it_leads_on(tmp_path: Path, monkeypatch: Any) -> None:
    owner = await recovered_elsewhere(tmp_path)
    monkeypatch.setattr(recovery_read, "makers_not_covered", lambda _case, _covered: {CAROL.identity_id})

    with pytest.raises(VaultUserError) as said:  # Bob waits for an approval, but it is Carol who is not covered
        await owner.recover(ask=says_yes([]))

    assert "can't check who gave this recovery key" in str(said.value) and "approve who" not in str(said.value)
    assert owner.asked_for() == []


@pytest.mark.asyncio
async def test_a_key_change_that_fails_again_is_remembered_on_this_computer_too(tmp_path: Path) -> None:
    owner = await recovered_elsewhere(tmp_path)
    vault = await owner.client.fetch_vault(VAULT)
    (pending,) = owner.client.access_blockers(vault)
    owner.client.approve_identity(vault, pending)
    owner.service.fail[("POST", "rotate")] = (APIError(status=500, code="server_error", message="oops"), False)

    done = await owner.recover(ask=says_yes([]))

    assert done["vault_key_changed"] is False, done
    owed = owner.state.rotation_owed(VAULT, ALICE.user_id)
    assert (owed.version, owed.escrow_id) == (2, owner.key)
    assert owner.state.ask_before_access(VAULT) == {"user_id": ALICE.user_id, "confirmed": []}


@pytest.mark.asyncio
async def test_a_bare_claim_of_a_grant_to_ourselves_asks_nothing(tmp_path: Path) -> None:
    owner = await lost(tmp_path)
    changed_by(owner, BOB)
    owner.service.answer["my_grant"] = {
        "version": 2, "granter_identity_id": ALICE.identity_id, "sealed_private_key": "AAAA",
        "signature": "AAAA"}
    asked: list[Any] = []

    with pytest.raises(Exception) as stopped:
        await owner.recover(ask=says_yes(asked))

    assert not isinstance(stopped.value, VaultIdentityApprovalNeeded)
    assert asked == [] and stored(owner) is None and owner.asked_for() == []
    assert owner.state.rotation_owed(VAULT, ALICE.user_id) is None


@pytest.mark.asyncio
async def test_without_a_yes_the_recovery_from_elsewhere_stays_as_it_was(tmp_path: Path) -> None:
    owner = await recovered_elsewhere(tmp_path)

    with pytest.raises(VaultUserError, match="Nothing was recovered and nothing was changed."):
        await owner.recover(ask=lambda _question: False)

    assert owner.asked_for() == [] and stored(owner) is None
    assert owner.state.rotation_owed(VAULT, ALICE.user_id) is None


@pytest.mark.asyncio
@pytest.mark.parametrize("missing", ["no proof", "an older proof", "a wrong proof"])
async def test_without_the_record_of_who_gave_the_key_the_reading_stops(tmp_path: Path, missing: str) -> None:
    owner = await recovered_elsewhere(tmp_path)
    row = next(row for row in owner.keys() if row["escrow_id"] == owner.key)
    if missing == "no proof":
        row["grant_proof"] = None
    elif missing == "an older proof":
        row["grant_proof"] = {**row["grant_proof"], "version": 1}
    else:
        row["grant_proof"] = {**row["grant_proof"], "sealed_key_sha256": row["grant_proof"]["signature"][:43] + "="}
    asked: list[Any] = []

    with pytest.raises(Exception) as stopped:
        await owner.recover(ask=says_yes(asked))

    if missing == "a wrong proof":
        assert type(stopped.value).__name__ == "VaultRefusedContradiction"
    else:
        assert str(stopped.value).startswith("This computer can't check who gave this recovery key")
        assert "escrow recover" not in str(stopped.value)
    assert asked == [] and owner.asked_for() == [] and stored(owner) is None


@pytest.mark.asyncio
async def test_a_vault_that_shows_a_grant_of_somebody_else_sends_nothing(tmp_path: Path) -> None:
    owner = await lost(tmp_path)
    changed_by(owner, BOB)
    owner.service.answer["my_grant"] = {"version": 2, "granter_identity_id": BOB.identity_id}
    asked: list[Any] = []

    with pytest.raises(VaultIdentityApprovalNeeded):
        await owner.recover(ask=says_yes(asked))

    assert asked == [] and owner.asked_for() == []


# --- a replaced identity of somebody else ---------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(("known", "said"), [
    (True, "It was an earlier vault identity of person {}, admin of this team. They have a newer one now."),
    (False, "The service says it was an earlier vault identity of person {}, admin of this team. This computer "
            "doesn't know it from before it lost access."),
], ids=["known", "not known"])
async def test_a_replaced_identity_of_an_admin_is_asked_about(tmp_path: Path, known: bool, said: str) -> None:
    owner = await locked_out(tmp_path, *((BOB, "admin") if known else ()))
    if not known:
        listed(owner, BOB, "admin")
    granted_by(owner, BOB)
    owner.service.answer["roster"][1] = entry(BOB_LATER, "granted", "admin")
    listed(owner, BOB_LATER)
    owner.service.answer["identities"][BOB.identity_id]["trust_status"] = "retired"

    text = await recovered(owner, [])

    assert said.format(BOB.user_id) in text


# --- the names a question uses --------------------------------------------------


@pytest.mark.asyncio
async def test_somebody_known_is_named_as_noted_here_and_as_the_service_calls_them_now(tmp_path: Path) -> None:
    owner = await locked_out(tmp_path, BOB, "member")
    owner.service.answer["roster"][1]["display_name"] = "somebody else"
    granted_by(owner, BOB)

    text = await recovered(owner, [])

    assert f"It was person {BOB.user_id}, a member of this team" in text
    assert "The service now calls them somebody else." in text


# --- the yes kept for the second factor -----------------------------------------


def _edit_note(owner: Any, edit: Any) -> None:
    owner.state.update(lambda state: edit(state["recovery_accepted"][VAULT][str(ALICE.user_id)]))


_OTHERWISE = {
    "nothing": lambda note: None,
    "another day": lambda note: note.update(day=(date.today() - timedelta(days=1)).isoformat()),
    "another head": lambda note: note.update(head_hash="0" * 64),
    "another version": lambda note: note.update(version=2),
    "another sealed key": lambda note: note.update(sealed_key_sha256="0" * 64),
    "another identity fingerprint": lambda note: note["giver"].update(fingerprint="0" * 64),
    "another keys fingerprint": lambda note: note["giver"].update(keys_fingerprint="0" * 64),
    "another report": lambda note: note["giver"].update(reported=True),
}


@pytest.mark.asyncio
@pytest.mark.parametrize("changed", sorted(_OTHERWISE))
async def test_a_kept_yes_counts_only_for_exactly_what_it_was_given_for(tmp_path: Path, changed: str) -> None:
    owner = await locked_out(tmp_path)
    listed(owner, BOB, "admin")
    granted_by(owner, BOB)
    owner.service.fail[("POST", "recover")] = (
        APIError(status=401, code="step_up_required", message="sign in again"), False)
    asked: list[Any] = []
    with pytest.raises(APIError):
        await owner.recover(ask=says_yes(asked))
    owner.service.fail.clear()
    _edit_note(owner, _OTHERWISE[changed])

    await owner.recover(ask=says_yes(asked))

    assert len(giver_questions(asked)) == (1 if changed == "nothing" else 2)


# --- who counts as known, and whose version counts ------------------------------


@pytest.mark.asyncio
async def test_an_identity_that_waits_for_an_approval_is_not_known(tmp_path: Path, monkeypatch: Any) -> None:
    owner = await locked_out(tmp_path, BOB, "admin")
    granted_by(owner, BOB)
    waits = owner.client.roster.waits
    monkeypatch.setattr(
        owner.client.roster, "waits",
        lambda wire: wire.get("identity_id") == BOB.identity_id or waits(wire))

    assert await recovered(owner, [])


@pytest.mark.asyncio
async def test_a_maker_pinned_only_as_an_earlier_identity_is_not_believed_for_the_question(tmp_path: Path) -> None:
    owner = await lost(tmp_path, CAROL)
    listed(owner, BOB, "admin")
    owner.client._pins.observe(keyed(BOB_LATER))
    owner.client._pins.approve_retired(keyed(BOB))
    changed_by(owner, BOB, gives=CAROL)
    asked: list[Any] = []

    with pytest.raises(VaultIdentityApprovalNeeded):
        await owner.recover(ask=says_yes(asked))

    assert asked == [] and "recover" not in owner.asked_for()


@pytest.mark.parametrize("scope", ["user:4242"])
def test_a_personal_vault_gets_no_provisional_reading(scope: str, tmp_path: Path, monkeypatch: Any) -> None:
    from test_recovery_use import Loser

    owner = Loser(tmp_path)
    stop = VaultStateError("the reading stopped")
    monkeypatch.setattr(owner.client, "stopped_read", lambda _vault: {"scope": scope, "versions": []})
    monkeypatch.setattr(owner.client, "stopped_makers", lambda _vault: frozenset())
    monkeypatch.setattr(owner.client._reader, "for_recovery", lambda *_a, **_k: pytest.fail("read anyway"))

    with pytest.raises(VaultStateError) as said:
        recovery_read.provisional(owner.client, VAULT, stop)

    assert said.value is stop


@pytest.mark.asyncio
async def test_while_the_question_is_open_only_the_recovery_requests_go_out(tmp_path: Path) -> None:
    owner = await lost(tmp_path)
    changed_by(owner, BOB)
    case = await recovery_read.read(owner.client, VAULT)
    base = f"/api/v1/vaults/{VAULT}"

    with owner.client.recovering(case.chain):
        owner.client.refuse_change("POST", f"{base}/escrow/{owner.key}/recovery-challenge")
        owner.client.refuse_change("POST", f"{base}/escrow/{owner.key}/recover")
        for method, path in (("POST", "/grants"), ("POST", "/rotate"), ("PUT", "/items/x"), ("POST", "/escrow")):
            with pytest.raises(Exception):
                owner.client.refuse_change(method, base + path)


@pytest.mark.parametrize("other", ["vault", "recovery key"])
@pytest.mark.asyncio
async def test_a_recovery_is_noted_only_with_its_own_key_change(tmp_path: Path, other: str) -> None:
    owner = await lost(tmp_path)
    changed_by(owner, BOB)
    await left_unchanged(owner)
    accepted = stored(owner)
    name = "99999999-9999-4999-8999-999999999999"  # leak-guard:allow
    owed = RotationOwed(
        name if other == "vault" else VAULT, 2, name if other == "recovery key" else owner.key, b"d" * 32,
        ALICE.user_id)

    with pytest.raises(LocalStateError, match="one recovery as another"):
        owner.state.accept_recovery(accepted, owed)


@pytest.mark.asyncio
async def test_an_accepted_record_counts_only_under_the_identity_noted_with_it(tmp_path: Path) -> None:
    owner = await lost(tmp_path, BOB, CAROL)
    changed_by(owner, BOB)
    await left_unchanged(owner)
    await owner.client.get_vault(VAULT)

    _edit_note(owner, lambda note: note["records"][0].update(identity_id=CAROL.identity_id))

    with pytest.raises(VaultIdentityApprovalNeeded):
        await owner.client.get_vault(VAULT)


@pytest.mark.asyncio
async def test_only_the_note_that_was_read_is_dropped(tmp_path: Path) -> None:
    owner = await lost(tmp_path)
    changed_by(owner, BOB)
    await left_unchanged(owner)
    read = stored(owner).records
    older = tuple(replace(record, version=record.version + 1) for record in read)

    owner.state.drop_recovery_accepted(VAULT, ALICE.user_id, only=older)
    assert stored(owner) is not None
    owner.state.drop_recovery_accepted(VAULT, ALICE.user_id, only=read)
    assert stored(owner) is None


@pytest.mark.asyncio
@pytest.mark.parametrize("maker", [ALICE, BOB], ids=["our own identity", "somebody else"])
async def test_only_a_key_change_of_our_own_closes_the_note_of_whom_we_knew(
    tmp_path: Path, maker: chain.OwnIdentity,
) -> None:
    owner = await locked_out(tmp_path, BOB, "admin")
    await recovery_setup.read_case(owner.client, VAULT)  # locked out: the note is open
    owner.state.owe_rotation(RotationOwed(VAULT, 1, owner.key, b"d" * 32, ALICE.user_id))
    changed_by(owner, maker)
    case = await recovery_setup.read_case(owner.client, VAULT)

    owner.state.settle_rotation(case.chain, me=case.me, records=case.records())

    assert owner.state.rotation_owed(VAULT, ALICE.user_id) is None
    assert (closed_on(owner.state) is not None) is (maker is ALICE)


# --- the command line -------------------------------------------------------------


@pytest.mark.parametrize("reason", ["Recovered, but the vault key was not changed: why.", "the service said no."])
def test_the_command_heads_a_reason_only_where_it_does_not_say_it_itself(reason: str, capsys: Any) -> None:
    cli_vault._say_recovered({"vault_key_changed": False, "reason": reason})

    out, err = capsys.readouterr()
    assert reason in err
    assert ("changing the vault key did not finish" in out) is (not reason.startswith("Recovered"))


# --- what the service alone says ----------------------------------------------------


@pytest.mark.parametrize(("maker", "scope", "said"), [
    (BOB, "team", True), (ALICE, "team", False), (BOB, "user", False),
], ids=["made by somebody else", "made by us", "a personal vault"])
def test_only_a_team_key_somebody_else_made_counts_as_recovered(
    maker: chain.OwnIdentity, scope: str, said: bool, tmp_path: Path, monkeypatch: Any,
) -> None:
    from test_newer_grants import Api, Team, client

    team, reading = Team((BOB, "granted", True)), client(tmp_path, Api())
    team.answer["my_grant"] = {"version": 1, "granter_identity_id": ALICE.identity_id}
    team.answer["versions"][0]["creator_identity_id"] = maker.identity_id
    if scope == "user":
        team.answer["scope"], team.answer["kind"] = f"user:{ALICE.user_id}", "personal"

    def stop(*_args: Any, **_kwargs: Any) -> Any:
        raise VaultIdentityApprovalNeeded(VAULT, ())

    monkeypatch.setattr(team_vault_client, "read_newer", stop)

    with pytest.raises(VaultIdentityApprovalNeeded) as stopped:
        reading.verify_vault(team.answer)

    assert isinstance(stopped.value, VaultRecoveryUnfinished) is said


@pytest.mark.asyncio
async def test_a_recovery_from_elsewhere_counts_as_a_loss_and_is_noted_at_that_read(tmp_path: Path) -> None:
    owner = await recovered_elsewhere(tmp_path)
    assert owner.state.baseline(VAULT, ALICE.user_id) is None

    with pytest.raises(VaultRecoveryUnfinished):
        await owner.client.get_vault(VAULT)

    assert owner.state.baseline(VAULT, ALICE.user_id).why == "no_grant"


@pytest.mark.asyncio
async def test_the_note_taken_from_elsewhere_holds_the_sealed_key_of_the_proof(tmp_path: Path) -> None:
    owner = await recovered_elsewhere(tmp_path)
    proof = next(row for row in owner.keys() if row["escrow_id"] == owner.key)["grant_proof"]

    owner.service.fail[("POST", "rotate")] = (APIError(status=500, code="server_error", message="oops"), False)
    await owner.recover(ask=says_yes([]))

    assert stored(owner).binding.sealed_key_sha256 == base64.b64decode(proof["sealed_key_sha256"])


@pytest.mark.asyncio
@pytest.mark.parametrize("listed_now", [True, False], ids=["a newer one listed", "none listed"])
async def test_a_successor_is_named_only_when_the_member_list_shows_one(tmp_path: Path, listed_now: bool) -> None:
    owner = await locked_out(tmp_path, BOB, "admin")
    granted_by(owner, BOB)
    row = owner.service.answer["roster"][1] = entry(BOB_LATER, "granted", "admin")
    listed(owner, BOB_LATER)
    if not listed_now:
        row["identity"] = None
    owner.service.answer["identities"][BOB.identity_id]["trust_status"] = "retired"

    text = await recovered(owner, [])

    assert "It was an earlier vault identity of" in text
    assert ("They have a newer one now." in text) is listed_now
