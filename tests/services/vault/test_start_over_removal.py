"""Removing an unopenable personal vault: what is refused, what is sent, what is forgotten."""

from __future__ import annotations

import base64
import json
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from servonaut.services.api_client import APIClient, APIError
from servonaut.services.vault import crypto
from servonaut.services.vault.command_service import VaultCommandService
from servonaut.services.vault.errors import StartOverRefused
from servonaut.services.vault.items import VaultItemService
from servonaut.services.vault.local_state import VaultLocalState
from servonaut.services.vault.removal import StartOverFlow
from servonaut.services.vault.start_over import (
    CONFIRM_PHRASE,
    RemovalCounts,
    StartOverConfirmation,
    UnreadableAnswer,
    confirm_word,
)
from servonaut.services.vault.team_vault_client import TeamVaultClient

VECTORS = json.loads(
    (Path(__file__).parents[2] / "fixtures" / "vault" / "vault-discard-vectors-v1.json").read_text()
)
USER = 7
SEED = bytes(range(32))
ENC_SECRET = bytes(range(32, 64))
IDENTITY_ID = "11111111-1111-4111-8111-111111111111"
EARLIER_ID = "22222222-2222-4222-8222-222222222222"
VAULT_ID = "33333333-3333-4333-8333-333333333333"
OTHER_ID = "44444444-4444-4444-8444-444444444444"
SCOPE = f"user:{USER}"


def b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


# -- signed message -----------------------------------------------------------


@pytest.mark.parametrize("name", ["vault_discard", "vault_discard_recovery_key_lost"])
def test_discard_message_and_signature_match_the_published_vectors(name):
    vector = VECTORS[name]
    message = crypto.discard_message(
        vector["vault_id"], vector["vault_version"], bytes.fromhex(vector["record_hash_hex"]),
        vector["identity_id"], vector["recovery_key_lost"],
    )
    assert message.hex() == vector["message_hex"]
    assert b64(crypto.sign(bytes.fromhex(vector["sig_seed_hex"]), message)) == vector["signature_b64"]


# -- the two requests -----------------------------------------------------------


def counts(**changes):
    return {"items": 3, "credential_bindings": 1, "open_exposures": 0, "config_snapshots": 2,
            "memory_key_retired": True, **changes}


def preview_body(chain_head: str, **changes):
    return {
        "vault_id": VAULT_ID, "version": 1, "record_hash": chain_head, "blocked_by": None,
        "escrow_ids": [], "mfa_required": False, "would_remove": counts(),
        "items_by_type": {"ssh_key": 1}, "ssh_key_fingerprints": ["SHA256:abc"], **changes,
    }


def client_answering(answer):
    api = MagicMock(spec=APIClient)
    api.request_signed = AsyncMock(return_value=answer)
    store = MagicMock()
    return TeamVaultClient(api, store, MagicMock(), MagicMock()), api


@pytest.mark.asyncio
async def test_preview_is_a_signed_read():
    client, api = client_answering(preview_body(b64(bytes(32))))
    preview = await client.discard_preview(VAULT_ID)
    assert api.request_signed.await_args.args == ("GET", f"/api/v1/vaults/{VAULT_ID}/discard")
    assert preview.would_remove == RemovalCounts(3, 1, 0, 2, True)
    assert preview.blocked_by is None and preview.ssh_key_fingerprints == ("SHA256:abc",)


@pytest.mark.asyncio
@pytest.mark.parametrize("changes", [
    {"vault_id": OTHER_ID}, {"version": 0}, {"version": "1"}, {"version": True},
    {"record_hash": "short"}, {"record_hash": None}, {"blocked_by": "something_new"}, {"blocked_by": []},
    {"escrow_ids": ["x"]}, {"escrow_ids": None}, {"mfa_required": "no"},
    {"would_remove": counts(items=-1)}, {"would_remove": counts(open_exposures=None)},
    {"would_remove": counts(memory_key_retired=1)}, {"would_remove": None},
    {"items_by_type": {"ssh_key": -1}}, {"items_by_type": []},
    {"ssh_key_fingerprints": ["\x1b[2J"]}, {"ssh_key_fingerprints": "SHA256:abc"},
])
async def test_an_odd_preview_is_not_read(changes):
    client, _api = client_answering(preview_body(b64(bytes(32)), **changes))
    with pytest.raises(UnreadableAnswer):
        await client.discard_preview(VAULT_ID)


@pytest.mark.asyncio
@pytest.mark.parametrize("name", [
    "vault_id", "version", "record_hash", "blocked_by", "escrow_ids", "mfa_required",
    "would_remove", "items_by_type", "ssh_key_fingerprints",
])
async def test_a_preview_with_a_field_missing_is_not_read(name):
    body = preview_body(b64(bytes(32)))
    del body[name]
    client, _api = client_answering(body)
    with pytest.raises(UnreadableAnswer):
        await client.discard_preview(VAULT_ID)


@pytest.mark.asyncio
async def test_discard_sends_version_statement_and_signature():
    client, api = client_answering({"vault_id": VAULT_ID, "discarded": True, "removed": counts()})
    removed = await client.discard(VAULT_ID, version=4, recovery_key_lost=False, signature=b"s" * 64)
    assert api.request_signed.await_args.args == ("POST", f"/api/v1/vaults/{VAULT_ID}/discard")
    assert api.request_signed.await_args.kwargs["json"] == {
        "version": 4, "recovery_key_lost": False, "signature": b64(b"s" * 64),
    }
    assert removed.items == 3


@pytest.mark.asyncio
@pytest.mark.parametrize("answer", [
    {"vault_id": OTHER_ID, "discarded": True, "removed": counts()},
    {"vault_id": VAULT_ID, "discarded": False, "removed": counts()},
    {"vault_id": VAULT_ID, "discarded": True},
    {"success": True},
])
async def test_an_odd_discard_answer_is_not_read(answer):
    client, _api = client_answering(answer)
    with pytest.raises(UnreadableAnswer):
        await client.discard(VAULT_ID, version=1, recovery_key_lost=False, signature=b"s" * 64)


@pytest.mark.parametrize("name, word", [
    ("Personal", "Personal"), ("", CONFIRM_PHRASE), (None, CONFIRM_PHRASE), (" padded ", CONFIRM_PHRASE),
    ("x" * 65, CONFIRM_PHRASE), ("a\x1b[31mb", CONFIRM_PHRASE), ("a\u202eb", CONFIRM_PHRASE),
    ("x" * 64, "x" * 64),
])
def test_what_has_to_be_typed(name, word):
    assert confirm_word(name) == word


# -- the flow ---------------------------------------------------------------------


def version_record(number: int, previous: bytes, creator: str) -> tuple[dict, bytes]:
    public_key = bytes([number]) * 32
    message = crypto.version_message(VAULT_ID, SCOPE, number, public_key, previous, creator)
    signature = crypto.sign(bytes(32), message)
    record = crypto.record_hash(message, signature)
    return {
        "version": number, "public_key": b64(public_key), "prev_hash": b64(previous),
        "record_hash": b64(record), "creator_identity_id": creator, "signature": b64(signature),
    }, record


def locked_vault(**changes):
    first, first_hash = version_record(1, bytes(32), EARLIER_ID)
    return {
        "vault_id": VAULT_ID, "kind": "personal", "scope": SCOPE, "owner_user_id": USER,
        "name": "Personal", "current_version": 1, "versions": [first], "my_grant": None,
        "access_recovery": {"state": "locked_out", "escrow_ids": []},
        "capabilities": ["discard_vault"], **changes,
    }


def status_of(**changes):
    identity = {
        "identity_id": IDENTITY_ID, "user_id": USER, "trust_status": "confirmed",
        "sig_public_key": b64(crypto.public_from_seed(SEED)),
        "enc_public_key": b64(crypto.x25519_public(ENC_SECRET)),
    }
    identity.update(changes.pop("identity", {}))
    return {"local_identity": True, "remote": {"identity": identity, "pending_reset": None, **changes}}


class World:
    """The command service's parts, with the service side scripted."""

    def __init__(self, tmp_path: Path, vault: dict | None = None, **preview) -> None:
        self.vault = locked_vault() if vault is None else vault
        self.preview = preview_body(self.vault["versions"][-1]["record_hash"], **preview)
        self.api = MagicMock(spec=APIClient)
        self.api.request_signed = AsyncMock(side_effect=self._signed)
        self.api.get = AsyncMock(return_value={"data": []})
        identity = SimpleNamespace(
            identity_id=IDENTITY_ID, user_id=USER, signing_seed=SEED, encryption_secret_key=ENC_SECRET,
        )
        store = SimpleNamespace(identity=identity, signer=lambda: MagicMock(), current_identity=lambda: identity)
        self.state = VaultLocalState(tmp_path / "vault" / "state.json")
        vaults = TeamVaultClient(self.api, store, MagicMock(), self.state)
        vaults.fetch_vault = AsyncMock(side_effect=lambda vault_id: self._fetch(vault_id))
        vaults.list_vaults = AsyncMock(side_effect=lambda: [] if self.gone else [self.vault])
        self.gone = False
        self.posted: list[dict] = []
        self.post_outcome = None
        self.forgotten: list[tuple] = []
        self.service = SimpleNamespace(
            api=self.api, store=store, vaults=vaults, items=VaultItemService(self.api, vaults),
            state=self.state, status=AsyncMock(return_value=status_of()),
            _user_id=AsyncMock(return_value=USER), can_create_personal_vault=lambda: True,
            create_vault=AsyncMock(return_value={"vault_id": OTHER_ID}),
            forget_removed_vault=self._forget,
        )
        self.flow = StartOverFlow(self.service)

    async def _signed(self, method, path, **kwargs):
        if method == "GET":
            return self.preview
        self.posted.append(kwargs["json"])
        self.note_at_post = self.state.start_over_note()
        if self.post_outcome is not None:
            raise self.post_outcome
        self.gone = True
        return {"vault_id": VAULT_ID, "discarded": True, "removed": counts()}

    def _fetch(self, vault_id):
        if self.gone:
            raise APIError(code="not_found", message="", status=404)
        return self.vault

    def _forget(self, vault_id, user_id):
        self.forgotten.append((vault_id, user_id))
        self.state.forget_vault(vault_id)

    def answers(self, **changes):
        fields = {
            "vault_id": VAULT_ID, "version": self.preview["version"],
            "record_hash": self.preview["record_hash"], "typed_name": "Personal",
            "recovery_key_lost": False, "create_new_vault": False,
        }
        return StartOverConfirmation(**{**fields, **changes})


async def refused(world: World, code: str, **answers) -> str:
    with pytest.raises(StartOverRefused) as caught:
        await world.flow.start(world.answers(**answers))
    assert caught.value.code == code, str(caught.value)
    return str(caught.value)


@pytest.mark.asyncio
async def test_success_signs_what_was_reviewed_and_forgets_the_vault(tmp_path):
    world = World(tmp_path)
    world.state.record_vault_head(VAULT_ID, 1, base64.b64decode(world.preview["record_hash"]).hex())
    world.state.record_vault_head(OTHER_ID, 2, "ab" * 32)

    result = await world.flow.start(world.answers())

    [body] = world.posted
    message = crypto.discard_message(
        VAULT_ID, 1, base64.b64decode(world.preview["record_hash"]), IDENTITY_ID, False)
    assert crypto.verify(crypto.public_from_seed(SEED), message, base64.b64decode(body["signature"]))
    assert body["recovery_key_lost"] is False and body["version"] == 1
    assert world.note_at_post == {
        "user_id": USER, "vault_id": VAULT_ID, "version": 1, "record_hash": world.preview["record_hash"]}
    assert (result.outcome, result.new_vault, result.removed.items) == ("removed", "not_asked", 3)
    assert world.forgotten == [(VAULT_ID, USER)]
    assert list(world.state.load()["vault_heads"]) == [OTHER_ID]
    assert world.state.start_over_note() is None
    world.service.create_vault.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_statement_nobody_needs_is_not_sent(tmp_path):
    world = World(tmp_path)
    await world.flow.start(world.answers(recovery_key_lost=True))
    assert world.posted[0]["recovery_key_lost"] is False


@pytest.mark.asyncio
@pytest.mark.parametrize("how", ["blocked_by", "escrow_ids", "access_recovery"])
async def test_a_recovery_key_needs_its_own_statement(tmp_path, how):
    vault, preview = locked_vault(), {}
    if how == "blocked_by":
        preview["blocked_by"] = "recovery_key_exists"
    elif how == "escrow_ids":
        preview["escrow_ids"] = [OTHER_ID]
    else:
        vault["access_recovery"] = {"state": "escrow", "escrow_ids": [OTHER_ID]}
    world = World(tmp_path, vault, **preview)

    review = await world.flow.review(VAULT_ID, [])
    assert review.needs_lost_statement
    await refused(world, "recovery_key_exists")
    assert world.posted == []

    await world.flow.start(world.answers(recovery_key_lost=True))
    assert world.posted[0]["recovery_key_lost"] is True


@pytest.mark.asyncio
async def test_a_stale_second_factor_stops_before_sending(tmp_path):
    world = World(tmp_path, blocked_by="recovery_key_exists", mfa_required=True)
    message = await refused(world, "mfa_required", recovery_key_lost=True)
    assert "servonaut login" in message and message.startswith("nothing was removed")
    assert world.posted == []


@pytest.mark.asyncio
@pytest.mark.parametrize("typed", ["", "personal", "Personal ", CONFIRM_PHRASE])
async def test_the_name_has_to_be_typed_exactly(tmp_path, typed):
    world = World(tmp_path)
    await refused(world, "name_mismatch", typed_name=typed)
    assert world.posted == []


@pytest.mark.asyncio
@pytest.mark.parametrize("answers", [{"version": 2}, {"record_hash": b64(b"x" * 32)}])
async def test_answers_for_another_state_of_the_vault_send_nothing(tmp_path, answers):
    world = World(tmp_path)
    await refused(world, "version_conflict", **answers)
    assert world.posted == []


@pytest.mark.asyncio
@pytest.mark.parametrize("preview, code", [
    ({"version": 2}, "version_conflict"),
    ({"record_hash": b64(b"x" * 32)}, "version_conflict"),
    ({"vault_id": OTHER_ID}, "unreadable_answer"),
    ({"blocked_by": "vault_still_openable"}, "vault_still_openable"),
])
async def test_a_preview_that_does_not_fit_the_vault(tmp_path, preview, code):
    world = World(tmp_path, **preview)
    await refused(world, code)
    assert world.posted == []


def _relabelled_team():
    return locked_vault(scope=f"team:{OTHER_ID}", owner_user_id=None)


def _broken_chain(**changes):
    vault = locked_vault()
    vault["versions"][0].update(changes)
    return vault


@pytest.mark.asyncio
@pytest.mark.parametrize("vault, code", [
    (_relabelled_team(), "not_personal"),
    (locked_vault(owner_user_id=USER + 1), "not_personal"),
    (locked_vault(kind="team"), "not_personal"),
    (locked_vault(access_recovery=None), "state_unknown"),
    (locked_vault(access_recovery={"state": "something_new"}), "state_unknown"),
    (locked_vault(capabilities=[]), "capability_missing"),
    (locked_vault(access_recovery=None, my_grant={"version": 1}), "vault_still_openable"),
    (locked_vault(current_version=2), "vault_unverified"),
    (locked_vault(versions=[]), "vault_unverified"),
    (_broken_chain(record_hash=b64(b"x" * 32)), "vault_unverified"),
    (_broken_chain(prev_hash=b64(b"x" * 32)), "vault_unverified"),
    (_broken_chain(version=2), "vault_unverified"),
    (_broken_chain(public_key="!"), "vault_unverified"),
])
async def test_a_vault_that_may_not_be_removed(tmp_path, vault, code):
    world = World(tmp_path, vault) if vault["versions"] else World(tmp_path)
    world.vault = vault
    await refused(world, code)
    assert world.posted == []


@pytest.mark.asyncio
@pytest.mark.parametrize("stored", [(2, "ab" * 32), (1, "ab" * 32)])
async def test_a_head_seen_before_has_to_be_on_the_chain(tmp_path, stored):
    world = World(tmp_path)
    world.state.record_vault_head(VAULT_ID, *stored)
    await refused(world, "vault_unverified")
    assert world.posted == []


@pytest.mark.asyncio
async def test_a_grant_on_a_version_this_identity_signed_wins_over_the_service(tmp_path):
    first, _hash = version_record(1, bytes(32), IDENTITY_ID)
    world = World(tmp_path, locked_vault(versions=[first], my_grant={"version": 1}))
    await refused(world, "vault_still_openable")
    assert world.posted == []


@pytest.mark.asyncio
async def test_a_grant_that_opens_wins_over_the_service(tmp_path):
    world = World(tmp_path, locked_vault(my_grant={"version": 1}))
    world.service.vaults.open_my_grant = MagicMock(return_value=b"key")
    await refused(world, "vault_still_openable")
    assert world.posted == []


@pytest.mark.asyncio
async def test_a_grant_that_does_not_open_is_no_reason_to_refuse(tmp_path):
    world = World(tmp_path, locked_vault(my_grant={"version": 1}))
    world.service.vaults.open_my_grant = MagicMock(side_effect=crypto.IntegrityError("no"))
    assert (await world.flow.start(world.answers())).outcome == "removed"


@pytest.mark.asyncio
@pytest.mark.parametrize("status, code", [
    (status_of(identity={"identity_id": OTHER_ID}), "identity_not_ready"),
    (status_of(identity={"sig_public_key": b64(b"k" * 32)}), "identity_not_ready"),
    (status_of(identity={"enc_public_key": b64(b"k" * 32)}), "identity_not_ready"),
    (status_of(identity={"trust_status": "pending"}), "identity_unconfirmed"),
    (status_of(identity={"trust_status": "compromised"}), "identity_compromised"),
    (status_of(pending_reset={"identity_id": OTHER_ID}), "reset_pending"),
    (status_of(identity={"identity_id": OTHER_ID}, pending_reset={"identity_id": OTHER_ID}), "reset_pending"),
    ({"remote": None}, "identity_not_ready"),
])
async def test_only_the_accounts_own_confirmed_identity_removes(tmp_path, status, code):
    world = World(tmp_path)
    world.service.status.return_value = status
    await refused(world, code)
    assert world.posted == []


@pytest.mark.asyncio
async def test_a_store_of_another_account_removes_nothing(tmp_path):
    world = World(tmp_path)
    world.service._user_id.return_value = USER + 1
    await refused(world, "identity_not_ready")
    assert world.posted == []


@pytest.mark.asyncio
async def test_an_unreadable_vault_or_preview_refuses(tmp_path):
    for broken in ("status", "fetch", "preview"):
        world = World(tmp_path / broken)
        error = APIError(code="boom", message="", status=500)
        if broken == "status":
            world.service.status.side_effect = error
        elif broken == "fetch":
            world.service.vaults.fetch_vault.side_effect = error
        else:
            world.service.vaults.discard_preview = AsyncMock(side_effect=error)
        message = await refused(world, "could_not_check")
        assert message.startswith("nothing was removed") and world.posted == []


@pytest.mark.asyncio
async def test_server_names_that_cannot_be_read_are_said_to_be_missing(tmp_path):
    world = World(tmp_path)
    world.api.get.side_effect = APIError(code="boom", message="", status=500)
    assert (await world.flow.review(VAULT_ID, [])).servers is None


@pytest.mark.asyncio
@pytest.mark.parametrize("status, code, expected", [
    (409, "vault_still_openable", "vault_still_openable"),
    (409, "recovery_key_exists", "recovery_key_exists"),
    (409, "version_conflict", "version_conflict"),
    (422, "invalid_signature", "invalid_signature"),
    (409, "no_identity", "no_identity"),
    (409, "identity_unconfirmed", "identity_unconfirmed"),
    (409, "identity_compromised", "identity_compromised"),
    (403, "mfa_required", "mfa_required"),
    (503, "vault_read_only", "vault_read_only"),
    (503, "feature_disabled", "feature_disabled"),
    (429, "rate_limited", "rate_limited"),
    (400, "something_new", "refused"),
])
async def test_a_refusal_removes_nothing_and_is_not_retried(tmp_path, status, code, expected):
    world = World(tmp_path)
    world.post_outcome = APIError(code=code, message="secret words of the service", status=status)
    message = await refused(world, expected)
    assert message.startswith("nothing was removed") and "secret words" not in message
    assert len(world.posted) == 1 and world.forgotten == []
    assert world.state.start_over_note() is None


@pytest.mark.asyncio
@pytest.mark.parametrize("cause", [
    ConnectionError("no answer"), APIError(code="boom", message="", status=500),
    APIError(code="not_found", message="", status=404),
    APIError(code="unknown", message="", status=408), APIError(code="unknown", message="", status=499),
])
async def test_no_usable_answer_and_the_vault_is_still_there(tmp_path, cause):
    world = World(tmp_path)
    world.post_outcome = cause
    await refused(world, "not_removed")
    assert len(world.posted) == 1 and world.forgotten == []
    assert world.state.start_over_note() is None


@pytest.mark.asyncio
@pytest.mark.parametrize("cause, outcome", [
    (ConnectionError("no answer"), "removed"),
    (APIError(code="not_found", message="", status=404), "already_removed"),
    (APIError(code="unknown", message="", status=408), "removed"),
    (APIError(code="unknown", message="", status=499), "removed"),
])
async def test_no_usable_answer_and_the_vault_is_gone(tmp_path, cause, outcome):
    world = World(tmp_path)

    async def gone_without_answer(method, path, **kwargs):
        if method == "GET":
            return world.preview
        world.posted.append(kwargs["json"])
        world.gone = True
        raise cause

    world.api.request_signed.side_effect = gone_without_answer
    result = await world.flow.start(world.answers())
    assert (result.outcome, result.removed) == (outcome, None)
    assert len(world.posted) == 1 and world.forgotten == [(VAULT_ID, USER)]


@pytest.mark.asyncio
async def test_gone_by_id_but_still_listed_is_not_gone(tmp_path):
    world = World(tmp_path)
    world.post_outcome = ConnectionError("no answer")
    world.service.vaults.fetch_vault.side_effect = [world.vault, APIError(code="not_found", message="", status=404)]
    await refused(world, "not_removed")
    assert world.forgotten == []


@pytest.mark.asyncio
async def test_no_answer_and_nothing_readable_keeps_the_note_for_the_next_run(tmp_path):
    world = World(tmp_path)
    world.post_outcome = ConnectionError("no answer")
    world.service.vaults.fetch_vault.side_effect = [world.vault, ConnectionError("still none")]
    message = await refused(world, "outcome_unknown")
    assert "could not tell" in message and world.forgotten == []
    assert world.state.start_over_note()["vault_id"] == VAULT_ID

    world.service.vaults.fetch_vault.side_effect = ConnectionError("still none")
    with pytest.raises(StartOverRefused):
        await world.flow.finish_pending()
    assert world.state.start_over_note() is not None and len(world.posted) == 1


def _note(user_id=USER, vault_id=VAULT_ID):
    return {"user_id": user_id, "vault_id": vault_id, "version": 1, "record_hash": "x"}


@pytest.mark.asyncio
async def test_a_note_about_a_vault_that_is_still_there_is_dropped(tmp_path):
    world = World(tmp_path)
    world.state.set_start_over_note(_note())
    assert await world.flow.finish_pending() is None
    assert world.state.start_over_note() is None and world.posted == [] and world.forgotten == []


@pytest.mark.asyncio
async def test_another_accounts_note_is_left_alone(tmp_path):
    world = World(tmp_path)
    world.gone = True
    world.state.set_start_over_note(_note(user_id=USER + 1))
    assert await world.flow.finish_pending() is None
    world.state.set_start_over_note(_note())
    world.service._user_id.return_value = USER + 1  # signed in as another account than the key store's
    assert await world.flow.finish_pending() is None
    assert world.state.start_over_note() == _note() and world.forgotten == []


@pytest.mark.asyncio
async def test_a_new_vault_only_when_asked_and_in_the_plan(tmp_path):
    world = World(tmp_path / "made")
    result = await world.flow.start(world.answers(create_new_vault=True))
    assert (result.new_vault, result.new_vault_id) == ("created", OTHER_ID)

    world = World(tmp_path / "plan")
    world.service.can_create_personal_vault = lambda: False
    result = await world.flow.start(world.answers(create_new_vault=True))
    assert result.new_vault == "not_in_plan"
    world.service.create_vault.assert_not_awaited()

    world = World(tmp_path / "failed")
    world.service.create_vault.side_effect = APIError(code="boom", message="", status=500)
    result = await world.flow.start(world.answers(create_new_vault=True))
    assert (result.outcome, result.new_vault) == ("removed", "failed")
    assert result.new_vault_error and result.to_dict()["removed"]["items"] == 3


@pytest.mark.asyncio
async def test_without_the_note_nothing_is_sent(tmp_path):
    world = World(tmp_path)
    world.state.set_start_over_note = MagicMock(side_effect=OSError("disk full"))
    await refused(world, "could_not_check")
    assert world.posted == []


# -- what this computer forgets -----------------------------------------------------


def test_forgetting_a_vault_keeps_everything_else(tmp_path):
    state = VaultLocalState(tmp_path / "vault" / "state.json")
    state.record_vault_head(VAULT_ID, 1, "ab" * 32)
    state.record_vault_head(OTHER_ID, 1, "cd" * 32)
    stored = state.load()
    stored["something_newer"] = {"kept": True}
    state.save(stored)
    state.set_start_over_note(_note(vault_id=OTHER_ID))

    state.forget_vault(VAULT_ID)

    assert list(state.load()["vault_heads"]) == [OTHER_ID]
    assert state.load()["something_newer"] == {"kept": True}
    assert state.start_over_note() == _note(vault_id=OTHER_ID)
    state.clear_start_over_note(VAULT_ID)
    assert state.start_over_note() is not None
    state.forget_vault(OTHER_ID)
    assert state.start_over_note() is None


def test_the_command_service_drops_what_it_remembered_of_the_vault():
    heard: list[int] = []
    service = SimpleNamespace(
        state=MagicMock(), binding_reads=MagicMock(), _binding_generation=0,
        _key_names={(VAULT_ID, "a", 1): "old", (OTHER_ID, "b", 1): "kept"},
        _secret_references={"old": {"vault_id": VAULT_ID}, "kept": {"vault_id": OTHER_ID}},
        _removal_listeners=[MagicMock(side_effect=RuntimeError("broken")), heard.append],
    )

    VaultCommandService.forget_removed_vault(service, VAULT_ID, USER)

    service.state.forget_vault.assert_called_once_with(VAULT_ID)
    assert list(service._key_names) == [(OTHER_ID, "b", 1)]
    assert list(service._secret_references) == ["kept"]
    service.binding_reads.forget_all.assert_called_once_with()
    assert service._binding_generation == 1 and heard == [USER]


@pytest.mark.asyncio
async def test_starting_over_again_finishes_the_earlier_removal_without_a_second_request(tmp_path):
    world = World(tmp_path)
    world.gone = True
    world.state.set_start_over_note(_note())
    result = await world.flow.start(world.answers(create_new_vault=True))
    assert (result.outcome, result.new_vault) == ("already_removed", "created")
    assert world.posted == [] and world.forgotten == [(VAULT_ID, USER)]
