"""The vault key goes to the public keys that were made, noted or asked about, never to an id alone."""
from __future__ import annotations

import secrets
from pathlib import Path
from typing import Any

import pytest

from servonaut.services.api_client import APIError
from servonaut.services.vault import chain, recovery_setup
from servonaut.services.vault.chain import VerifiedRecoveryKey, checked
from servonaut.services.vault.formats import TWO

from test_formats import ALICE
from test_newer_grants import VAULT, keyed
from test_recovery_setup import Maker, kept_without_the_vault_key

EARLIER = chain.OwnIdentity("77777777-7777-4777-8777-777777777771", ALICE.user_id, b"o" * 32, b"p" * 32)  # leak-guard:allow, an invented id
OTHER_KEY = "with another key than the one made here"


def of_the_earlier_identity(maker: Maker, state: str | None) -> None:
    wire = keyed(EARLIER)
    maker.client._pins.observe(wire)
    maker.service.answer["identities"][EARLIER.identity_id] = {
        **wire, **({"trust_status": state} if state else {})}


def swap(maker: Maker) -> None:
    """The service lists another secret under the id, signed with the earlier identity."""
    mine = maker.keys()[-1]
    key, label, secret = mine["escrow_id"], mine["label"], secrets.token_bytes(32)
    facts = checked(
        VerifiedRecoveryKey, VAULT, key, TWO.number, label, TWO.recovery_public_key(secret, key),
        TWO._proof_public_key(secret, key), EARLIER.identity_id)
    body = TWO._registration_body(facts)
    body["signature"] = EARLIER.sign(TWO._registration_message(facts))
    maker.keys()[-1] = {
        **body, "owner_identity_id": EARLIER.identity_id, "revoked_at": None, "grant_proof": None,
        "granted_version": None}


def swap_on(maker: Maker, wanted: str, at: int = 1) -> None:
    answer = maker.service.request_signed
    seen = [0]

    async def swapping(method: str, path: str, **kwargs: Any) -> dict:
        result = await answer(method, path, **kwargs)
        if f"{method} {path.partition('?')[0]}".endswith(wanted):
            seen[0] += 1
            if seen[0] == at:
                swap(maker)
        return result

    maker.service.request_signed = swapping


def sealed_to(maker: Maker) -> list[str]:
    return [grant["escrow_id"] for method, path, body in maker.service.sent
            if method == "POST" and path.endswith("/grants") for grant in body.get("escrow_grants", [])]


@pytest.mark.asyncio
@pytest.mark.parametrize("state", [None, "retired", "compromised"], ids=["listed", "retired", "reported"])
async def test_a_record_swapped_at_the_registration_gets_nothing(tmp_path: Path, state: str | None) -> None:
    maker = Maker(tmp_path)
    of_the_earlier_identity(maker, state)
    swap_on(maker, "POST /api/v1/vaults/" + VAULT + "/escrow")

    result = await maker.make()

    assert sealed_to(maker) == [] and result["can_open_vault"] is False
    assert any(OTHER_KEY in note for note in result["notes"])
    assert maker.noted() == [result["escrow_id"]] and "safe" not in result["recovery_keys_line"]


@pytest.mark.asyncio
@pytest.mark.parametrize("state", [None, "retired", "compromised"], ids=["listed", "retired", "reported"])
async def test_a_record_swapped_between_the_reads_of_a_later_run_gets_nothing(
    tmp_path: Path, state: str | None,
) -> None:
    maker = Maker(tmp_path)
    of_the_earlier_identity(maker, state)
    kept = await kept_without_the_vault_key(maker)
    swap_on(maker, "GET /api/v1/vaults/" + VAULT)

    said = await recovery_setup.finish_noted(maker.client, VAULT)

    assert sealed_to(maker) == [kept]  # only the try that the service never answered
    assert said.get("recovery_keys_granted") is None and said["recovery_keys_failed"] == 1
    assert any(OTHER_KEY in note for note in said["recovery_key_notes"]) and maker.noted() == [kept]


@pytest.mark.asyncio
async def test_a_record_swapped_after_a_yes_gets_nothing(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    of_the_earlier_identity(maker, None)
    half = maker.recovery_key("old sheet", proven=False)

    def yes_then_swapped(question: Any) -> bool:
        swap(maker)
        return True

    result = await maker.make(ask=yes_then_swapped)

    assert half not in sealed_to(maker) and result["can_open_vault"] is True
    assert any(OTHER_KEY in note for note in result["notes"])


@pytest.mark.asyncio
@pytest.mark.parametrize("applied", [True, False], ids=["listed as made", "not listed"])
async def test_a_clear_refusal_is_checked_against_the_vault(tmp_path: Path, applied: bool) -> None:
    maker = Maker(tmp_path)
    refusal = APIError(status=403, code="forbidden", message="no")
    maker.service.fail[("POST", "escrow")] = (refusal, applied)

    if applied:
        assert (await maker.make())["can_open_vault"] is True
        return
    with pytest.raises(Exception, match="throw it away"):
        await maker.make()
    (thrown,) = maker.state.thrown_away_recovery_keys(VAULT)
    assert maker.noted() == []

    # Listed all the same, later: the question says what was told, and it is never kept unasked.
    body = next(body for method, path, body in maker.service.sent if path.endswith("/escrow"))
    maker.keys().append({
        **body, "owner_identity_id": ALICE.identity_id, "revoked_at": None, "grant_proof": None,
        "granted_version": None})
    asked: list = []
    with pytest.raises(Exception):
        await maker.rotate(ask=lambda question: asked.append(question))

    assert body["escrow_id"] == thrown
    assert "You were told to throw its paper away." in asked[0].lines


@pytest.mark.asyncio
async def test_a_kept_key_that_is_hidden_keeps_its_note_until_the_vault_key_changes(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    kept = await kept_without_the_vault_key(maker)
    maker.keys().clear()

    first = await recovery_setup.finish_noted(maker.client, VAULT)
    second = await recovery_setup.finish_noted(maker.client, VAULT)

    (note,) = first["recovery_key_notes"]
    assert "Unless it appears later, its paper opens nothing" in note
    assert f"`servonaut vault escrow setup --vault {VAULT} --label " in note
    assert second == {} and maker.noted() == [kept]

    await maker.rotate()
    await recovery_setup.finish_noted(maker.client, VAULT)

    assert maker.noted() == []


@pytest.mark.asyncio
async def test_not_wanted_said_again_warns_again(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    maker.state.mark_recovery_key_unwanted(VAULT, True)
    maker.recovery_key("there")
    assert len(await maker.reminders()) == 1 and await maker.reminders() == []

    maker.state.mark_recovery_key_unwanted(VAULT, True)

    assert len(await maker.reminders()) == 1


@pytest.mark.asyncio
async def test_a_reminder_names_rotate_for_a_key_listed_otherwise(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    of_the_earlier_identity(maker, None)
    await kept_without_the_vault_key(maker)
    (line,) = await maker.reminders()
    assert "grants process" in line
    swap(maker)

    (line,) = await maker.reminders()

    assert "`servonaut vault rotate --vault " in line and "grants process" not in line


@pytest.mark.asyncio
async def test_with_the_own_identity_reported_the_kept_key_is_said_to_wait(tmp_path: Path, monkeypatch) -> None:
    maker = Maker(tmp_path)
    kept = await kept_without_the_vault_key(maker)
    monkeypatch.setattr(maker.client.roster, "gone", lambda *_: {ALICE.identity_id: "compromised"})

    (line,) = await maker.reminders()
    (said,) = recovery_setup.waiting_for_identity(maker.client, VAULT)

    assert "waits" in line and "grants process" not in line
    assert kept[:8] in said and "the service lists your vault identity" in said
