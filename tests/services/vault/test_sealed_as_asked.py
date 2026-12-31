"""The vault key goes to the public keys that were made, noted or asked about, never to an id alone."""
from __future__ import annotations

import asyncio
import secrets
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from servonaut.cli.vault import _say_made_recovery_key
from servonaut.services import format2_switch
from servonaut.services.api_client import APIError
from servonaut.services.vault import chain, recovery_setup
from servonaut.services.vault.chain import VerifiedRecoveryKey, checked
from servonaut.services.vault.command_service import VaultCommandService, _catch_up_recovery_keys
from servonaut.services.vault.errors import VaultUserError
from servonaut.services.vault.grant_processor import GrantProcessor
from servonaut.services.vault.newer_items import VaultItemRefused
from servonaut.services.vault.identity_review import IdentityReview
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
    assert any("otherwise than when you were asked about it. It got no vault key." in note for note in result["notes"])
    assert not any(OTHER_KEY in note for note in result["notes"])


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


OTHER = "33333333-3333-4333-8333-333333333333"  # leak-guard:allow, an invented id


async def hidden_kept_key(tmp_path: Path) -> tuple[Maker, str]:
    maker = Maker(tmp_path)
    kept = await kept_without_the_vault_key(maker)
    maker.keys().clear()
    return maker, kept


def told(maker: Maker, kept: str) -> bool:
    return maker.state.unlisted_recovery_key_note(VAULT, kept)[1]


@pytest.mark.asyncio
@pytest.mark.parametrize("stop", ["not confirmed", "refused", "lost"])
async def test_what_a_stopped_run_did_not_hand_over_is_said_again(tmp_path: Path, stop: str) -> None:
    maker, kept = await hidden_kept_key(tmp_path)
    confirm = (lambda _printed: False) if stop == "not confirmed" else maker.keep
    if stop == "refused":
        maker.service.fail[("POST", "escrow")] = (APIError(status=403, code="forbidden", message="no"), False)
    if stop == "lost":
        maker.service.fail[("POST", "escrow")] = (ConnectionError("gone"), False)

    with pytest.raises(Exception):
        await maker.make(confirm=confirm)

    assert not told(maker, kept)
    said = await recovery_setup.finish_noted(maker.client, VAULT)
    assert any("Unless it appears later" in note for note in said["recovery_key_notes"]) and told(maker, kept)


@pytest.mark.asyncio
async def test_a_kept_key_is_dropped_only_after_an_earlier_run_said_it(tmp_path: Path) -> None:
    maker, kept = await hidden_kept_key(tmp_path)
    await maker.rotate()

    first = await recovery_setup.finish_noted(maker.client, VAULT)

    assert first["recovery_key_notes"] and maker.noted() == [kept]
    assert await recovery_setup.finish_noted(maker.client, VAULT) == {}
    assert maker.noted() == []


@pytest.mark.asyncio
async def test_a_reminder_for_a_key_that_waits_for_an_answer_does_not_say_it_changed(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    kept = await kept_without_the_vault_key(maker)
    maker.state.owe_removal_rotation(VAULT, kept, version=1, user_id=ALICE.user_id)

    (line,) = await maker.reminders()

    assert "does not get the vault key without your answer" in line and "listed otherwise" not in line
    assert f"`servonaut vault rotate --vault {VAULT}`" in line


@pytest.mark.asyncio
@pytest.mark.parametrize("listed", ["not at all", "otherwise"])
async def test_a_taken_key_that_is_not_listed_as_made_is_not_called_registered(
    tmp_path: Path, listed: str, capsys: pytest.CaptureFixture[str],
) -> None:
    maker = Maker(tmp_path)
    of_the_earlier_identity(maker, None)
    answer = maker.service.request_signed

    async def taking(method: str, path: str, **kwargs: Any) -> dict:
        result = await answer(method, path, **kwargs)
        if method == "POST" and path.endswith("/escrow"):
            if listed == "not at all":
                maker.keys().pop()
            else:
                swap(maker)
        return result

    async def refusing(method: str, path: str, **kwargs: Any) -> dict:
        if method == "POST" and path.endswith("/grants"):
            raise APIError(status=422, code="invalid", message="no")
        return await taking(method, path, **kwargs)

    maker.service.request_signed = refusing if listed == "not at all" else taking

    result = await maker.make()
    _say_made_recovery_key(result, False)

    assert result["can_open_vault"] is False and result["listed_as_made"] is False
    out = capsys.readouterr()
    assert "is registered" not in out.out
    assert ("does not list it" if listed == "not at all" else OTHER_KEY) in out.err


@pytest.mark.asyncio
async def test_a_retired_own_identity_is_said_as_replaced(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    maker.service.answer["identities"][ALICE.identity_id]["trust_status"] = "retired"

    with pytest.raises(Exception) as refused:
        await maker.make()

    assert "replaced by a newer one" in str(refused.value) and "reported" not in str(refused.value)


@pytest.mark.asyncio
@pytest.mark.parametrize("state", ["retired", "compromised"])
async def test_the_grant_run_says_waits_for_whatever_gets_nothing_sealed(tmp_path: Path, state: str) -> None:
    maker = Maker(tmp_path)
    await kept_without_the_vault_key(maker)
    maker.service.answer["identities"][ALICE.identity_id]["trust_status"] = state
    vault = await maker.client.get_vault(VAULT)
    service = SimpleNamespace(vaults=maker.client, store=maker.client._identity_store)

    said = await _catch_up_recovery_keys(service, vault, SimpleNamespace(recovery_refusal=None, untold=[]), reread=False)

    (line,) = await maker.reminders()
    assert "waits" in line and "waits" in said["recovery_key_notes"][0]


@pytest.mark.asyncio
async def test_one_who_is_not_the_owner_has_no_half_made_keys_to_settle(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    maker.service.answer["my_role"] = "admin"
    maker.service.answer["roster"][0]["role"] = "admin"

    assert await recovery_setup._settle(maker.client, VAULT, None, maker.rotate, []) == ([], [])


def grant_run(maker: Maker, second: BaseException | None) -> Any:
    """The real grant run over this vault and, where *second* is given, one that fails with it."""
    client = maker.client
    fetch = client.fetch_vault

    async def listed() -> list[dict]:
        return [{"vault_id": VAULT}, *([{"vault_id": OTHER}] if second is not None else [])]

    async def fetching(vault_id: str, *args: Any, **kwargs: Any) -> dict:
        if vault_id == OTHER:
            raise second
        return await fetch(vault_id, *args, **kwargs)

    client.list_vaults, client.fetch_vault = listed, fetching
    return SimpleNamespace(
        store=client._identity_store, vaults=client, rotation=maker.rotation, items=maker.here.items,
        grants=GrantProcessor(client), identity_review=IdentityReview(client),
        config=SimpleNamespace(vault=SimpleNamespace(auto_grant=True)))


@pytest.mark.asyncio
@pytest.mark.parametrize("second", [
    APIError(status=401, code="unauthenticated", message="signed out"), asyncio.CancelledError(),
], ids=["signed out", "cancelled"])
async def test_a_grant_run_that_stops_at_a_later_vault_marks_nothing(tmp_path: Path, second: BaseException) -> None:
    maker, kept = await hidden_kept_key(tmp_path)

    with pytest.raises(type(second)):
        await VaultCommandService.process_grants(grant_run(maker, second))

    assert not told(maker, kept)


@pytest.mark.asyncio
async def test_a_grant_run_of_one_vault_marks_only_when_nothing_failed_after(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The vault is in the newer format, as the maker's own client reads it; a run over one vault by id
    # asks the released switch whether this app opens it.
    monkeypatch.setattr(format2_switch, "FORMAT2_READY", True)
    maker, kept = await hidden_kept_key(tmp_path)
    service = grant_run(maker, None)
    taken = maker.client.take_earlier_change

    def full(_vault_id: str) -> None:
        raise OSError(28, "no space")

    maker.client.take_earlier_change = full
    with pytest.raises(OSError):
        await VaultCommandService.process_grants(service, vault_id=VAULT)
    assert not told(maker, kept)

    maker.client.take_earlier_change = taken
    (run,) = await VaultCommandService.process_grants(service, vault_id=VAULT)
    assert run["recovery_key_notes"] and told(maker, kept)


@pytest.mark.asyncio
@pytest.mark.parametrize("swapped", [False, True])
async def test_nothing_is_called_registered_when_the_last_read_fails(
    tmp_path: Path, swapped: bool, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    maker = Maker(tmp_path)
    of_the_earlier_identity(maker, None)
    grant, read = recovery_setup.grant, recovery_setup.read_case
    granted: list[bool] = []

    async def granting(*args: Any, **kwargs: Any) -> Any:
        if swapped:
            swap(maker)
        done = await grant(*args, **kwargs)
        granted.append(True)
        return done

    async def reading(*args: Any) -> Any:
        if granted:
            raise APIError(status=500, code="server_error", message="oops")
        return await read(*args)

    monkeypatch.setattr(recovery_setup, "grant", granting)
    monkeypatch.setattr(recovery_setup, "read_case", reading)

    result = await maker.make()
    _say_made_recovery_key(result, False)

    assert result["listed_as_made"] is (False if swapped else None)
    out = capsys.readouterr()
    assert "is registered" not in out.out
    assert ("could not be read afterwards" in out.err) is not swapped


@pytest.mark.asyncio
async def test_a_report_about_the_own_identity_holds_only_while_it_is_listed(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    await maker.here.save()  # signed with the identity the report is about
    own = maker.service.answer["identities"][ALICE.identity_id]
    before = own.get("trust_status")
    own["trust_status"] = "compromised"
    with pytest.raises(VaultUserError, match="reported compromised"):
        await maker.make()
    with pytest.raises(VaultItemRefused):  # not read while the report is listed
        await maker.here.read()

    own["trust_status"] = before

    assert (await maker.here.read())["name"] == "db"
    assert (await maker.make())["can_open_vault"] is True
