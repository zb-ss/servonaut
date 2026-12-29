"""A recovery of a vault whose ordinary reading stops at who made a version."""
from __future__ import annotations

import re
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from servonaut.services import format2_switch
from servonaut.services.api_client import APIError
from servonaut.services.vault import chain, crypto, key_change_items, recovery_setup, recovery_use
from servonaut.services.vault.chain import VaultRefused
from servonaut.services.vault.command_service import VaultCommandService
from servonaut.services.vault.formats import TWO
from servonaut.services.vault.grant_processor import GrantProcessor
from servonaut.services.vault.team_vault_client import VaultIdentityApprovalNeeded, VaultRecoveryUnknown

from test_formats import ALICE, BOB
from test_newer_grants import CAROL, SCOPE, VAULT, keyed
from test_newer_items import ITEM
from test_newer_rotation import b64
from test_recovery_giver import listed, recovery_record, text_of
from test_recovery_use import Loser, says_yes

pytestmark = pytest.mark.skipif(not format2_switch.FORMAT2_READY, reason="needs the newer format")

OTHER_VAULT = "77777777-7777-4777-8777-777777777777"  # leak-guard:allow


def changed_by(owner: Loser, who: chain.OwnIdentity, *, gives: chain.OwnIdentity | None = None) -> Any:
    """*who* changes the vault key; *gives* (else *who*) gives the new one to the recovery key."""
    facts, key = getattr(owner, "newest", (owner.team.made.facts, owner.team.made.vault_key))
    made = TWO.new_version(vault_id=VAULT, scope=SCOPE, creator=who, previous=facts, previous_key=key)
    owner.newest = (made.facts, made.vault_key)
    answer = owner.service.answer
    answer["versions"].append({
        **made.record, "record_hash": b64(made.facts.record_hash), "creator_identity_id": who.identity_id})
    answer["current_version"] = made.facts.version
    giver = who if gives is None else gives
    recovery = recovery_record(owner)
    sealed = TWO._seal_recovery(made.vault_key, made.facts, recovery)
    message = TWO.recovery_grant_message(made.facts, recovery, sealed, giver.identity_id)
    number = made.facts.version
    owner.service.sealed[owner.key] = {
        "escrow_id": owner.key, "sealed_private_key": b64(sealed), "signature": giver.sign(message),
        "version": number, "granter_identity_id": giver.identity_id}
    row = next(row for row in owner.keys() if row["escrow_id"] == owner.key)
    row.update(granted_version=number, grant_proof={
        "version": number, "granter_identity_id": giver.identity_id,
        "sealed_key_sha256": b64(crypto.sha256(sealed)), "signature": giver.sign(message)})
    return made.facts


async def lost(path: Path, *who: chain.OwnIdentity) -> Loser:
    """An owner locked out; *who* are listed only after that, and so were never seen here."""
    owner = Loser(path)
    await owner.lose()
    # A change made by hand here wraps no item again, so the vault holds none.
    owner.service.items.clear()
    for identity in who or (BOB,):
        listed(owner, identity)
    return owner


def giver_questions(asked: list[Any]) -> list[Any]:
    return [question for question in asked if question.giver is not None]


def stored(owner: Loser) -> Any:
    return owner.state.recovery_accepted(VAULT, ALICE.user_id)


async def left_unchanged(owner: Loser) -> None:
    """Recover, with the key change that follows failing."""
    owner.service.fail[("POST", "rotate")] = (APIError(status=500, code="server_error", message="oops"), False)
    done = await owner.recover(ask=says_yes([]))
    assert done["recovered"] is True and done["vault_key_changed"] is False, done


@pytest.mark.asyncio
async def test_a_vault_whose_key_was_last_changed_by_the_giver_is_recovered_after_the_yes(tmp_path: Path) -> None:
    owner = await lost(tmp_path)
    changed_by(owner, BOB)
    with pytest.raises(VaultIdentityApprovalNeeded):
        await owner.client.get_vault(VAULT)
    asked: list[Any] = []

    done = await owner.recover(ask=says_yes(asked))

    assert done["vault_key_changed"] is True, done
    assert len(giver_questions(asked)) == 1
    assert "It also accepts the changes of the vault key that identity made, in this vault only." in text_of(asked)
    assert owner.service.answer["current_version"] == 3


@pytest.mark.asyncio
@pytest.mark.parametrize("role", ["admin", "member"])
async def test_a_reported_maker_who_is_the_giver_is_a_question_and_not_the_stop_of_the_reading(
    tmp_path: Path, role: str,
) -> None:
    owner = await lost(tmp_path, CAROL)
    listed(owner, BOB, role, trust_status="compromised")
    changed_by(owner, BOB)
    asked: list[Any] = []

    done = await owner.recover(ask=says_yes(asked))

    assert done["vault_key_changed"] is True, done
    assert "was reported as lost or stolen" in text_of(asked)


@pytest.mark.asyncio
async def test_a_maker_first_seen_by_the_stopped_reading_counts_for_the_recovery(tmp_path: Path) -> None:
    owner = await lost(tmp_path, BOB, CAROL)
    listed(owner, BOB, "admin")
    listed(owner, CAROL, "admin", trust_status="compromised")
    changed_by(owner, BOB)
    changed_by(owner, CAROL)
    asked: list[Any] = []

    said = await recovery_use.notice(owner.client, VAULT)
    done = await owner.recover(ask=says_yes(asked))

    assert said is not None and done["vault_key_changed"] is True, done
    assert len(giver_questions(asked)) == 1


@pytest.mark.asyncio
async def test_a_maker_who_is_neither_known_nor_the_giver_stops_and_nothing_is_asked(tmp_path: Path) -> None:
    owner = await lost(tmp_path, BOB, CAROL)
    changed_by(owner, CAROL, gives=BOB)
    asked: list[Any] = []

    with pytest.raises(VaultIdentityApprovalNeeded):
        await owner.recover(ask=says_yes(asked))

    assert asked == [] and "recover" not in owner.asked_for() and stored(owner) is None


@pytest.mark.asyncio
async def test_two_makers_nobody_can_answer_for_stop_before_anything_is_sent(tmp_path: Path) -> None:
    owner = await lost(tmp_path, BOB, CAROL)
    changed_by(owner, CAROL)
    changed_by(owner, BOB)

    with pytest.raises(VaultIdentityApprovalNeeded):
        await owner.recover(ask=says_yes([]))

    assert owner.asked_for() == []


@pytest.mark.asyncio
async def test_the_provisional_reading_stores_no_head_and_no_pin(tmp_path: Path) -> None:
    owner = await lost(tmp_path)
    changed_by(owner, BOB)
    with pytest.raises(VaultIdentityApprovalNeeded):
        await owner.client.get_vault(VAULT)
    before = owner.state_text()

    with pytest.raises(Exception, match="Nothing was recovered and nothing was changed."):
        await owner.recover(ask=lambda _question: False)

    assert owner.state_text() == before


@pytest.mark.asyncio
async def test_the_yes_accepts_exactly_the_records_of_the_chain_that_was_read(tmp_path: Path) -> None:
    owner = await lost(tmp_path)
    facts = changed_by(owner, BOB)

    await left_unchanged(owner)

    (record,) = stored(owner).records
    assert (record.version, record.record_hash, record.identity_id) == (2, facts.record_hash, BOB.identity_id)
    assert record.sig_public_key == BOB.sig_public_key


@pytest.mark.asyncio
async def test_a_later_reading_accepts_those_records_and_no_other_of_the_same_identity(tmp_path: Path) -> None:
    owner = await lost(tmp_path)
    changed_by(owner, BOB)
    await left_unchanged(owner)

    await owner.client.get_vault(VAULT)
    changed_by(owner, BOB)

    with pytest.raises(VaultIdentityApprovalNeeded):
        await owner.client.get_vault(VAULT)


@pytest.mark.asyncio
async def test_an_accepted_record_counts_in_no_other_vault_and_for_no_other_record(tmp_path: Path) -> None:
    owner = await lost(tmp_path)
    changed_by(owner, BOB)
    await left_unchanged(owner)
    (record,) = stored(owner).records
    vault = await owner.client.fetch_vault(VAULT)

    def verify(accepted: Any) -> Any:
        return chain.verify_chain(
            vault, vault_id=VAULT, creators=[ALICE.public], known=chain.FIRST_SIGHT, sent_header=True, held=None,
            accepted=accepted)

    assert verify([record]).head.version == 2
    for other in (
        chain.AcceptedRecord(OTHER_VAULT, 2, record.record_hash, record.identity_id, record.sig_public_key),
        chain.AcceptedRecord(VAULT, 2, b"x" * 32, record.identity_id, record.sig_public_key),
        chain.AcceptedRecord(VAULT, 1, record.record_hash, record.identity_id, record.sig_public_key),
    ):
        with pytest.raises(VaultRefused) as caught:
            verify([other])
        assert caught.value.code == "creator_not_pinned"
    assert owner.state.accepted_records(OTHER_VAULT, ALICE.user_id) == ()


@pytest.mark.asyncio
async def test_a_grant_signed_by_the_accepted_identity_is_still_refused(tmp_path: Path) -> None:
    owner = await lost(tmp_path)
    facts = changed_by(owner, BOB)
    await left_unchanged(owner)
    made = TWO.seal_grant(owner.newest[1], facts, ALICE.with_keys, BOB)
    owner.service.answer["my_grant"] = {**made, "version": 2, "granter_identity_id": BOB.identity_id}
    vault = await owner.client.fetch_vault(VAULT)

    with pytest.raises(VaultIdentityApprovalNeeded):
        owner.client.open_my_grant(vault, for_newer=True)


@pytest.mark.asyncio
async def test_the_accepted_identity_signs_nothing_else_that_counts(tmp_path: Path) -> None:
    owner = await lost(tmp_path)
    changed_by(owner, BOB)
    await left_unchanged(owner)

    signers = key_change_items.signers_for_change(owner.client, await owner.client.get_vault(VAULT))

    trusted = [entry.identity.identity_id for entry in (*signers.members, *signers.former)]
    assert BOB.identity_id not in trusted
    assert BOB.identity_id in [identity.identity_id for identity in signers.offered]


@pytest.mark.asyncio
async def test_a_recovery_key_record_of_the_accepted_identity_is_still_asked_for_on_paper(tmp_path: Path) -> None:
    owner = await lost(tmp_path)
    paper, other = owner.other_key()
    changed_by(owner, BOB)
    asked: list[Any] = []

    done = await owner.recover(ask=says_yes(asked, paper))

    assert done["vault_key_changed"] is True, done
    assert [question.recovery.escrow_id for question in asked if question.type_to_keep] == [other]


@pytest.mark.asyncio
async def test_a_new_version_of_the_same_identity_before_the_key_change_says_to_run_again(tmp_path: Path) -> None:
    owner = await lost(tmp_path)
    changed_by(owner, BOB)
    answer = owner.service.request_signed
    once = [True]

    async def changed_meanwhile(method: str, path: str, **kwargs: Any) -> dict:
        got = await answer(method, path, **kwargs)
        if path.endswith("/recover") and once:
            once.clear()
            changed_by(owner, BOB)
        return got

    owner.service.request_signed = changed_meanwhile
    asked: list[Any] = []

    first = await owner.recover(ask=says_yes(asked))

    assert first["vault_key_changed"] is False and "next" not in first, first
    assert "it was changed again while you were recovering" in first["reason"]
    assert f"servonaut vault escrow recover --vault {VAULT}" in first["reason"]

    owner.service.answer.update(my_grant=None, access_recovery={"state": "escrow", "escrow_ids": [owner.key]})
    done = await owner.recover(ask=says_yes(asked))

    assert done["vault_key_changed"] is True, done
    assert len(giver_questions(asked)) == 2


@pytest.mark.asyncio
async def test_a_later_run_finishes_the_key_change_and_asks_nothing_about_the_giver(tmp_path: Path) -> None:
    owner = await lost(tmp_path)
    changed_by(owner, BOB)
    await left_unchanged(owner)
    asked: list[Any] = []

    done = await owner.recover(ask=says_yes(asked))

    assert done["vault_key_changed"] is True and giver_questions(asked) == [], done


@pytest.mark.asyncio
async def test_a_lost_answer_of_recover_is_finished_with_the_note(tmp_path: Path) -> None:
    owner = await lost(tmp_path)
    changed_by(owner, BOB)
    owner.service.fail[("POST", "recover")] = (ConnectionError("gone"), True)
    with pytest.raises(VaultRecoveryUnknown):
        await owner.recover(ask=says_yes([]))
    asked: list[Any] = []

    done = await owner.recover(ask=says_yes(asked))

    assert done["vault_key_changed"] is True and giver_questions(asked) == [], done


@pytest.mark.asyncio
async def test_a_clearly_refused_recover_accepts_no_record(tmp_path: Path) -> None:
    owner = await lost(tmp_path)
    changed_by(owner, BOB)
    owner.service.fail[("POST", "recover")] = (APIError(status=403, code="forbidden", message="no"), False)

    with pytest.raises(APIError):
        await owner.recover(ask=says_yes([]))

    assert owner.state.accepted_records(VAULT, ALICE.user_id) == ()
    with pytest.raises(VaultIdentityApprovalNeeded):
        await owner.client.get_vault(VAULT)


@pytest.mark.asyncio
async def test_a_recover_that_never_arrived_is_asked_about_again_and_keeps_the_records(tmp_path: Path) -> None:
    owner = await lost(tmp_path)
    changed_by(owner, BOB)
    owner.service.fail[("POST", "recover")] = (ConnectionError("gone"), False)
    with pytest.raises(VaultRecoveryUnknown):
        await owner.recover(ask=says_yes([]))
    asked: list[Any] = []

    done = await owner.recover(ask=says_yes(asked))

    assert done["vault_key_changed"] is True and len(giver_questions(asked)) == 1, done
    assert len(stored(owner).records) == 1


@pytest.mark.asyncio
async def test_a_second_factor_asked_for_after_the_question_does_not_ask_it_again(tmp_path: Path) -> None:
    owner = await lost(tmp_path)
    changed_by(owner, BOB)
    owner.service.fail[("POST", "recover")] = (APIError(status=403, code="mfa_required", message="no"), False)
    with pytest.raises(APIError):
        await owner.recover(ask=says_yes([]))
    asked: list[Any] = []

    done = await owner.recover(ask=says_yes(asked))

    assert done["vault_key_changed"] is True and giver_questions(asked) == [], done


async def no_key_change() -> None:
    raise RuntimeError("the vault key is not changed here")


@pytest.mark.asyncio
async def test_nothing_is_written_under_an_accepted_version_before_the_key_is_changed(tmp_path: Path) -> None:
    owner = await lost(tmp_path)
    changed_by(owner, BOB)
    await left_unchanged(owner)
    before = len(owner.service.sent)

    vault = await owner.client.get_vault(VAULT)
    with pytest.raises(Exception, match="rotate the vault key"):
        owner.client.require_may_write(vault)
    with pytest.raises(Exception, match="rotate the vault key"):
        await owner.here.items.write_item(
            VAULT, ITEM, "secret", {"name": "db", "value": "v"}, expected_revision=0, retry_stale_once=False)

    with pytest.raises(Exception, match="rotate the vault key"):
        await GrantProcessor(owner.client).process_auto_grants(vault, approval=says_yes([]))
    with pytest.raises(Exception):
        await recovery_setup.make(
            owner.client, VAULT, "one more", confirm=lambda _printed: True, ask=None, terminal=True,
            key_change=no_key_change)

    assert [method for method, _path, _body in owner.service.sent[before:] if method != "GET"] == []


@pytest.mark.asyncio
async def test_the_note_of_another_account_or_a_damaged_one_accepts_nothing(tmp_path: Path) -> None:
    owner = await lost(tmp_path)
    changed_by(owner, BOB)
    await left_unchanged(owner)
    assert owner.state.accepted_records(VAULT, ALICE.user_id + 1) == ()

    owner.state.update(lambda state: state["recovery_accepted"][VAULT][str(ALICE.user_id)].update(records="all"))

    assert stored(owner) is None
    with pytest.raises(VaultIdentityApprovalNeeded):
        await owner.client.get_vault(VAULT)


@pytest.mark.asyncio
async def test_after_the_key_change_the_vault_reads_without_a_question(tmp_path: Path) -> None:
    owner = await lost(tmp_path)
    changed_by(owner, BOB)
    await owner.recover(ask=says_yes([]))

    await recovery_setup.read_case(owner.client, VAULT)

    assert str(BOB.user_id) not in owner.state.load()["identity_pins"]
    assert len(stored(owner).records) == 1


@pytest.mark.asyncio
async def test_the_note_goes_once_the_identity_is_approved_the_ordinary_way(tmp_path: Path) -> None:
    owner = await lost(tmp_path)
    changed_by(owner, BOB)
    await owner.recover(ask=says_yes([]))
    owner.client._pins.approve_retired(keyed(BOB))

    await owner.client.get_vault(VAULT)

    assert stored(owner) is None


@pytest.mark.asyncio
async def test_the_command_reaches_the_question_although_its_first_readings_stop(tmp_path: Path) -> None:
    owner = await lost(tmp_path)
    changed_by(owner, BOB)

    async def no_refusal(_vault_id: str) -> None:
        return None

    service = SimpleNamespace(vaults=owner.client, rotation=owner.rotation, escrow_recovery_refusal=no_refusal)
    said = await VaultCommandService.recovery_notice(service, VAULT)
    asked: list[Any] = []
    done = await VaultCommandService.recover_escrow(
        service, vault_id=VAULT, escrow_key=owner.paper, ask=says_yes(asked))

    assert "The vault key is changed right after the recovery." in said
    assert done["vault_key_changed"] is True and len(giver_questions(asked)) == 1, done


def test_only_one_place_reads_a_chain_with_makers_nobody_pinned() -> None:
    root = Path(chain.__file__).parents[2]
    called = {
        name: {path.name for path in root.rglob("*.py") if re.search(pattern, path.read_text(encoding="utf-8"))}
        for name, pattern in (
            ("check", r"(?<!def )verify_chain_for_recovery\("), ("read", r"\.for_recovery\("),
        )
    }

    assert called == {"check": {"vault_reader.py"}, "read": {"recovery_read.py"}}
