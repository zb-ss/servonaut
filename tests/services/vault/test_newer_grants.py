"""Access in a vault of the newer format: opening it, giving it, and making such a vault."""
from __future__ import annotations

import base64
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from servonaut.services.format2_switch import Format2Switch
from servonaut.services.vault import chain, crypto, grant_processor
from servonaut.services.vault.chain import VaultRefused
from servonaut.services.vault.display import grant_summary
from servonaut.services.vault.formats import TWO
from servonaut.services.vault.grant_processor import GrantProcessor
from servonaut.services.vault.identity_keys import own_keys
from servonaut.services.vault.local_state import VaultLocalState
from servonaut.services.vault.roster_pins import RosterPins
from servonaut.services.vault.team_vault_client import TeamVaultClient, VaultIdentityApprovalNeeded

from test_formats import ALICE, BOB
from test_vault_reader import wire

ON = Format2Switch(True, usable=lambda: True)
OFF = Format2Switch(False)
VAULT = "22222222-2222-4222-8222-222222222222"
SCOPE = "team:33333333-3333-4333-8333-333333333333"
CAROL = chain.OwnIdentity("44444444-4444-4444-8444-444444444444", 99, b"c" * 32, b"d" * 32)


def b64(value: bytes) -> str:
    return base64.b64encode(value).decode()


def keyed(who: chain.OwnIdentity, *, keys: bool = True) -> dict[str, Any]:
    return {**wire(who), "keys_v2": own_keys(who, exposed=False).record if keys else None}


def entry(who: chain.OwnIdentity, status: str, role: str = "member", *, keys: bool = True) -> dict[str, Any]:
    identity = keyed(who, keys=keys)
    if keys:
        identity["keys_v2"] = {name: identity["keys_v2"][name] for name in ("suite", "keys_fingerprint")}
    return {"user_id": who.user_id, "role": role, "status": status, "identity": identity,
            "name": f"person {who.user_id}"}


class Team:
    """A team vault made in the newer format by ALICE, who is this computer."""

    def __init__(self, *others: tuple[chain.OwnIdentity, str, bool]) -> None:
        self.made = TWO.new_version(vault_id=VAULT, scope=SCOPE, creator=ALICE)
        record = {**self.made.record, "record_hash": b64(self.made.facts.record_hash),
                  "creator_identity_id": ALICE.identity_id}
        grant = TWO.seal_grant(self.made.vault_key, self.made.facts, ALICE.with_keys, ALICE)
        self.answer: dict[str, Any] = {
            "vault_id": VAULT, "scope": SCOPE, "kind": "team", "format": 2, "current_version": 1,
            "versions": [record], "my_role": "owner",
            "my_grant": {**grant, "version": 1, "granter_identity_id": ALICE.identity_id},
            "identities": {ALICE.identity_id: keyed(ALICE)}, "roster": [entry(ALICE, "granted", "owner")],
        }
        for who, status, keys in others:
            self.answer["identities"][who.identity_id] = keyed(who, keys=keys)
            self.answer["roster"].append(entry(who, status, keys=keys))


class Api:
    def __init__(self, switch: Format2Switch = ON) -> None:
        self.format2 = switch
        self.sent: list[tuple[str, str, dict]] = []
        self.answer: dict[str, Any] = {}
        self.me: dict[str, Any] = {}
        self.vault: dict[str, Any] = {}  # what a read of the vault answers

    async def request_signed(self, method: str, path: str, *, json: dict, device: Any) -> dict:
        if method == "GET" and self.vault:
            return dict(self.vault)
        self.sent.append((method, path, json))
        return dict(self.answer)

    async def get(self, path: str) -> dict:
        return self.me


def client(path: Path, api: Api, me: chain.OwnIdentity = ALICE) -> TeamVaultClient:
    state = VaultLocalState(path / "vault" / "state.json")
    pins = RosterPins(
        lambda: state.load().get("identity_pins", {}),
        update=lambda change: state.update_identities(lambda data: change(data.setdefault("identity_pins", {}))),
    )
    local = SimpleNamespace(
        identity_id=me.identity_id, user_id=me.user_id, signing_seed=me.signing_seed,
        encryption_secret_key=me.encryption_secret_key, fingerprint=me.fingerprint.hex(), device=None)
    store = SimpleNamespace(identity=local, signer=lambda: None)
    return TeamVaultClient(api, store, pins, state)


def granted_to(api: Api) -> list[int]:
    return [row["recipient_user_id"] for method, path, body in api.sent if path.endswith("/grants")
            for row in body["grants"]]


def test_the_key_is_opened_only_for_the_one_who_can_use_it(tmp_path: Path) -> None:
    team, reading = Team(), client(tmp_path, Api())

    assert reading.open_my_grant(team.answer, for_newer=True) == team.made.vault_key
    with pytest.raises(Exception, match="cannot change its vault key"):
        reading.open_my_grant(team.answer)


def test_a_key_that_is_not_the_one_of_the_version_is_refused(tmp_path: Path) -> None:
    team, reading = Team(), client(tmp_path, Api())
    other = b"o" * 32
    sealed = TWO._seal_grant(other, team.made.facts, ALICE.with_keys)
    message = TWO.grant_message(team.made.facts, ALICE.with_keys, sealed, ALICE.identity_id)
    team.answer["my_grant"].update(sealed_private_key=b64(sealed), signature=ALICE.sign(message))
    reading.verify_vault(team.answer)
    before = reading._state.load()

    with pytest.raises(VaultRefused) as caught:
        reading.open_my_grant(team.answer, for_newer=True)

    assert caught.value.code == "key_mismatch"
    assert reading._state.load() == before


@pytest.mark.asyncio
async def test_access_goes_to_those_who_can_hold_it_and_the_others_are_named(tmp_path: Path) -> None:
    carol = chain.OwnIdentity("55555555-5555-4555-8555-555555555555", 98, b"e" * 32, b"f" * 32)
    team = Team((BOB, "awaiting_grant", True), (CAROL, "awaiting_update", False), (carol, "awaiting_grant", False))
    api = Api()
    reading = client(tmp_path, api)

    run = await GrantProcessor(reading).process_auto_grants(team.answer)

    method, path, body = api.sent[-1]
    assert (body["format"], body["version"]) == (2, 1)
    assert granted_to(api) == [BOB.user_id]
    [row] = body["grants"]
    assert TWO.open_grant(
        {**row, "version": 1, "granter_identity_id": ALICE.identity_id}, team.made.facts, ALICE.public, BOB
    ) == team.made.vault_key
    assert [(left["user_id"], left["reason"]) for left in run["skipped"]] == [
        (CAROL.user_id, "app_update_needed"), (98, "app_update_needed")]
    said = grant_summary([run])
    assert "person 99" in said and "person 98" in said and "update Servonaut" in said
    assert "app_update_needed" not in said


@pytest.mark.asyncio
async def test_a_member_the_service_skips_for_missing_keys_is_named(tmp_path: Path) -> None:
    team, api = Team((BOB, "awaiting_grant", True)), Api()
    api.answer = {"accepted": [], "skipped": [{"recipient_user_id": BOB.user_id, "reason": "identity_keys_missing"}]}

    run = await GrantProcessor(client(tmp_path, api)).process_auto_grants(team.answer)

    assert run["skipped"] == [
        {"user_id": BOB.user_id, "reason": "app_update_needed", "name": f"person {BOB.user_id}"}]


@pytest.mark.asyncio
async def test_a_skipped_person_outside_the_roster_keeps_their_id(tmp_path: Path) -> None:
    team, api = Team((BOB, "awaiting_grant", True)), Api()
    api.answer = {"accepted": [], "skipped": [{"recipient_user_id": 4711, "reason": "identity_keys_missing"}]}

    run = await GrantProcessor(client(tmp_path, api)).process_auto_grants(team.answer)

    assert run["skipped"] == [{"user_id": 4711, "reason": "app_update_needed", "name": "user 4711"}]
    assert "user 4711" in grant_summary([run])


_ODD = [None, True, 5, "x", {"a": 1}, [None, 5, "x", []], [{"recipient_user_id": [], "reason": {}, "name": []}],
        [{"recipient_user_id": {}, "reason": "identity_keys_missing"}]]


@pytest.mark.asyncio
@pytest.mark.parametrize("value", _ODD, ids=repr)
async def test_a_grants_answer_of_another_shape_stops_nothing(tmp_path: Path, value: Any) -> None:
    team, api = Team((BOB, "awaiting_grant", True)), Api()
    api.answer = dict.fromkeys(
        ("accepted", "skipped", "escrow_accepted", "rotation_blocked", "reported_recovery_keys", "earlier_change",
         "recovery_keys_failed", "recovery_key_notes", "vault_failed", "recovery_keys_line"), value)

    run = await GrantProcessor(client(tmp_path, api)).process_auto_grants(team.answer)

    assert set(run) == {"accepted", "skipped", "pending_confirmation", "vault", "granted_members", "access_counts"}
    assert run["accepted"] == [] and granted_to(api) == [BOB.user_id]
    assert grant_summary([run])


@pytest.mark.parametrize("value", [*_ODD, [{"recipient_user_id": 5, "grant_id": "g"}]], ids=repr)
def test_only_rows_about_a_person_are_read_from_a_grants_answer(value: Any) -> None:
    read = grant_processor._answered({"accepted": value, "skipped": value, "rotation_blocked": "said by the service"})

    assert set(read) == {"accepted", "skipped"}
    assert [row["recipient_user_id"] for row in read["accepted"]] == (
        [5] if value == [{"recipient_user_id": 5, "grant_id": "g"}] else [])
    assert all(isinstance(row, dict) for row in read["skipped"])
    assert grant_processor._answered(value if isinstance(value, dict) else {}) == {"accepted": [], "skipped": []}


@pytest.mark.asyncio
@pytest.mark.parametrize("how", ["status", "trust", "remembered"])
async def test_a_reported_identity_gets_no_access(tmp_path: Path, how: str) -> None:
    team, api = Team((BOB, "awaiting_grant", True)), Api()
    reading = client(tmp_path, api)
    if how == "status":
        team.answer["roster"][1]["status"] = "identity_compromised"
    elif how == "trust":
        team.answer["identities"][BOB.identity_id]["trust_status"] = "compromised"
    else:
        reading._state.remember_compromised([BOB.public.fingerprint], signing_keys=[BOB.sig_public_key])

    await GrantProcessor(reading).process_auto_grants(team.answer)

    assert granted_to(api) == []


@pytest.mark.asyncio
async def test_a_person_who_has_to_be_approved_is_approved_with_their_keys(tmp_path: Path) -> None:
    team, api = Team((BOB, "awaiting_approval", True)), Api()
    api.vault = team.answer

    await GrantProcessor(client(tmp_path, api), strict_verification=True).process_auto_grants(
        team.answer, approval=lambda *_: True)

    (_m, approve_path, approve), (_m2, _path, _body) = api.sent
    assert approve_path.endswith(f"/recipients/{BOB.user_id}/approve")
    assert set(approve) == {"identity_id", "fingerprint", "keys_fingerprint", "approval_signature"}
    assert granted_to(api) == [BOB.user_id]


def owe_after_removal(reading: TeamVaultClient) -> None:
    reading._state.owe_removal_rotation(VAULT, "recovery-key", version=1, user_id=ALICE.user_id)


def mark_exposed(reading: TeamVaultClient) -> None:
    reading._state.mark_exposed(ALICE.public.fingerprint, signing_key=ALICE.sig_public_key)


@pytest.mark.asyncio
@pytest.mark.parametrize("spoil, code", [
    (owe_after_removal, "rotate_first"), (mark_exposed, "identity_exposed"),
], ids=["change owed", "exposed"])
async def test_nothing_is_sealed_when_the_write_check_refuses(tmp_path: Path, spoil: Any, code: str) -> None:
    team, api = Team((BOB, "awaiting_grant", True)), Api()
    reading = client(tmp_path, api)
    spoil(reading)

    with pytest.raises(Exception) as caught:
        await GrantProcessor(reading).process_auto_grants(team.answer)

    assert getattr(caught.value, "code", None) == code and api.sent == []


def let_in_by_alice(team: Team, path: Path) -> TeamVaultClient:
    reading = client(path, Api(), me=BOB)
    grant = TWO.seal_grant(team.made.vault_key, team.made.facts, BOB.with_keys, ALICE)
    team.answer["my_grant"] = {**grant, "version": 1, "granter_identity_id": ALICE.identity_id}
    return reading


@pytest.mark.parametrize("later", ["left", "a member", "a viewer"])
def test_access_stays_when_who_gave_it_left_or_has_another_role(tmp_path: Path, later: str) -> None:
    team = Team((BOB, "granted", True))
    reading = let_in_by_alice(team, tmp_path)
    reading._pins.observe(keyed(ALICE))
    if later == "left":
        del team.answer["roster"][0]
    else:
        team.answer["roster"][0]["role"] = later.split()[1]

    assert reading.open_my_grant(team.answer, for_newer=True) == team.made.vault_key


def test_access_from_somebody_who_left_and_was_never_seen_here_is_not_used(tmp_path: Path) -> None:
    team = Team((BOB, "granted", True))
    reading = let_in_by_alice(team, tmp_path)
    del team.answer["roster"][0]

    with pytest.raises(VaultIdentityApprovalNeeded):
        reading.open_my_grant(team.answer, for_newer=True)


def test_access_pinned_before_the_report_opens_but_writes_nothing(tmp_path: Path) -> None:
    team = Team((BOB, "granted", True))
    reading = let_in_by_alice(team, tmp_path)
    reading._pins.observe(keyed(ALICE))
    reading._state.remember_compromised([ALICE.public.fingerprint], signing_keys=[ALICE.sig_public_key])

    assert reading.open_my_grant(team.answer, for_newer=True) == team.made.vault_key
    with pytest.raises(Exception, match="reported as lost or compromised"):
        reading.require_may_write(team.answer)


def test_a_creator_who_left_has_to_be_followed_by_a_new_key(tmp_path: Path) -> None:
    team = Team((BOB, "granted", True))
    reading = client(tmp_path, Api(), me=BOB)
    reading._pins.observe(keyed(ALICE))
    grant = TWO.seal_grant(team.made.vault_key, team.made.facts, BOB.with_keys, ALICE)
    team.answer["my_grant"] = {**grant, "version": 1, "granter_identity_id": ALICE.identity_id}
    del team.answer["roster"][0]

    reading.verify_vault(team.answer)
    with pytest.raises(VaultRefused) as caught:
        reading.require_may_write(team.answer)

    assert caught.value.code == "creator_left"


@pytest.mark.asyncio
async def test_a_stop_at_any_write_leaves_a_state_to_go_on_from(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real = VaultLocalState.update
    for stop_at in range(1, 30):
        team, api = Team((BOB, "awaiting_approval", True)), Api()
        api.vault = team.answer
        reading = client(tmp_path / str(stop_at), api)
        writes: list[None] = []

        def update(self: VaultLocalState, change: Any) -> Any:
            writes.append(None)
            if len(writes) == stop_at:
                raise OSError("stopped here")
            return real(self, change)

        processor = GrantProcessor(reading, strict_verification=True)
        with monkeypatch.context() as patch:
            patch.setattr(VaultLocalState, "update", update)
            try:
                await processor.process_auto_grants(team.answer, approval=lambda *_: True)
                stopped = False
            except OSError:
                stopped = True
        api.sent.clear()
        again = GrantProcessor(client(tmp_path / str(stop_at), api), strict_verification=True)
        await again.process_auto_grants(team.answer, approval=lambda *_: True)
        assert granted_to(api) == [BOB.user_id], stop_at
        if not stopped:
            assert stop_at > 2
            return
    raise AssertionError("more writes than expected")


def me_answer(*, upgrades: bool = True, keys: bool = True) -> dict[str, Any]:
    return {"settings": {"format2": {"upgrades_enabled": upgrades}},
            "identity": {**keyed(ALICE, keys=keys), "trust_status": "confirmed"}}


@pytest.mark.asyncio
@pytest.mark.parametrize("made_newer, answer, switch", [
    (True, me_answer(), ON),
    (False, me_answer(upgrades=False), ON),
    (False, me_answer(keys=False), ON),
    (False, me_answer(), OFF),
], ids=["asked for", "service does not take it", "keys not published", "switched off"])
async def test_a_new_vault_is_of_the_newer_format_when_both_can(
    tmp_path: Path, made_newer: bool, answer: dict, switch: Format2Switch,
) -> None:
    api = Api(switch)
    api.me = answer
    reading = client(tmp_path, api)

    await reading.create_personal("Personal")

    [(method, path, body)] = api.sent
    assert (method, path) == ("POST", "/api/v1/vault/personal")
    assert (body["version"].get("format") == 2) is made_newer
    assert set(body["version"]) == (
        {"version", "format", "key_commitment", "prev_hash", "signature"} if made_newer
        else {"version", "public_key", "prev_hash", "signature"})
    if made_newer:
        scope = f"user:{ALICE.user_id}"
        record = {**body["version"], "creator_identity_id": ALICE.identity_id}
        message = TWO._version_message(
            body["vault_id"], scope, 1, base64.b64decode(record["key_commitment"]), crypto.ZERO_HASH,
            ALICE.identity_id)
        record["record_hash"] = b64(crypto.record_hash(message, base64.b64decode(record["signature"])))
        verified = chain.verify_chain(
            {"vault_id": body["vault_id"], "scope": scope, "current_version": 1, "versions": [record]},
            vault_id=body["vault_id"], creators=[ALICE.public], known=chain.FIRST_SIGHT, sent_header=True, held=None, me=ALICE)
        key = TWO.open_grant(
            {**body["grants"][0], "version": 1, "granter_identity_id": ALICE.identity_id},
            verified.head, ALICE.public, ALICE)
        assert len(key) == 32
