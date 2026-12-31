"""Removing an unopenable personal vault: what is refused, what is sent, what is forgotten."""

from __future__ import annotations

import base64
import json
import time
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from servonaut.services.api_client import APIClient, APIError, VaultFormatRequiredError
from servonaut.services.format2_switch import Format2Switch
from servonaut.services.memory.key_custody import MemoryKeyCustody
from servonaut.services.vault import crypto, removal
from servonaut.services.vault.command_service import VaultCommandService
from servonaut.services.vault.errors import EarlierRemovalFinished, StartOverRefused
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
    removed = await client.discard_vault(VAULT_ID, version=4, recovery_key_lost=False, signature=b"s" * 64)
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
        await client.discard_vault(VAULT_ID, version=1, recovery_key_lost=False, signature=b"s" * 64)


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


def grant_sealed_to(secret: bytes) -> dict:
    """A grant of version 1 holding that version's key, sealed to *secret*'s identity."""
    version_secret = b"v" * 32
    return {"version": 1, "sealed_private_key": b64(crypto.seal(version_secret, crypto.x25519_public(secret)))}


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
        self.note_at_post = self.state.start_over_note(USER)
        if self.post_outcome is not None:
            raise self.post_outcome
        self.gone = True
        return {"vault_id": VAULT_ID, "discarded": True, "removed": counts()}

    def _fetch(self, vault_id):
        if self.gone:
            raise APIError(code="not_found", message="", status=404)
        return self.vault

    def _forget(self, vault_id, user_id, *, memory_key_retired=None):
        self.forgotten.append((vault_id, user_id))
        self.retired = memory_key_retired
        self.state.forget_vault(vault_id)

    def answers(self, **changes):
        fields = {
            "vault_id": VAULT_ID, "version": self.preview["version"],
            "record_hash": self.preview["record_hash"], "typed_name": "Personal",
            "would_remove": RemovalCounts(**self.preview["would_remove"]),
            "items_by_type": dict(self.preview["items_by_type"]),
            "ssh_key_fingerprints": tuple(self.preview["ssh_key_fingerprints"]),
            "give_up": (), "recovery_key_labels": (), "gives_up": False, "create_new_vault": False,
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
    note = dict(world.note_at_post)
    assert abs(note.pop("sent_at") - time.time()) < 60
    assert abs(note.pop("last_sent_at") - time.time()) < 60
    assert note == {
        "user_id": USER, "vault_id": VAULT_ID, "version": 1, "record_hash": world.preview["record_hash"]}
    assert (result.outcome, result.new_vault, result.removed.items) == ("removed", "not_asked", 3)
    assert world.forgotten == [(VAULT_ID, USER)]
    assert list(world.state.load()["vault_heads"]) == [OTHER_ID]
    assert world.state.start_over_note(USER) is None and world.retired is True
    world.service.create_vault.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_statement_nobody_needs_is_not_sent(tmp_path):
    world = World(tmp_path)
    await world.flow.start(world.answers(gives_up=True))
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
    assert review.give_up == ("recovery_key",)
    await refused(world, "recovery_key_exists", give_up=("recovery_key",))
    assert world.posted == []

    await world.flow.start(world.answers(gives_up=True, give_up=("recovery_key",)))
    assert world.posted[0]["recovery_key_lost"] is True


@pytest.mark.asyncio
async def test_a_stale_second_factor_stops_before_sending(tmp_path):
    world = World(tmp_path, blocked_by="recovery_key_exists", mfa_required=True)
    message = await refused(world, "mfa_required", gives_up=True, give_up=("recovery_key",))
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
    world = World(tmp_path, locked_vault(my_grant=grant_sealed_to(b"e" * 32)))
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
    (409, "concurrent_change", "concurrent_change"),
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
    assert world.state.start_over_note(USER) is None


@pytest.mark.asyncio
@pytest.mark.parametrize(("headers", "when"), [
    ({"retry-after": "30"}, "try again in 30 s"),
    ({"retry-after": "600"}, "try again in 10 min"),
    (None, "try again later"),
])
async def test_a_used_up_limit_says_when_to_start_over_again(tmp_path, headers, when):
    world = World(tmp_path)
    world.post_outcome = APIError(code="rate_limited", message="", status=429, response_headers=headers)

    message = await refused(world, "rate_limited")

    assert message == f"nothing was removed: too many requests; {when}"


@pytest.mark.asyncio
@pytest.mark.parametrize("cause", [
    ConnectionError("no answer"), APIError(code="boom", message="", status=500),
    APIError(code="not_found", message="", status=404),
    APIError(code="unknown", message="", status=408), APIError(code="unknown", message="", status=499),
])
async def test_no_usable_answer_and_the_vault_is_still_there(tmp_path, cause):
    world = World(tmp_path)
    world.post_outcome = cause
    message = await refused(world, "outcome_pending")
    assert "may still be carried out" in message and "nothing was removed" not in message
    assert len(world.posted) == 1 and world.forgotten == []
    assert world.state.start_over_note(USER)["vault_id"] == VAULT_ID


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
async def test_gone_by_id_but_still_listed_is_not_known(tmp_path):
    world = World(tmp_path)
    world.post_outcome = ConnectionError("no answer")
    world.service.vaults.fetch_vault.side_effect = [world.vault, APIError(code="not_found", message="", status=404)]
    await refused(world, "outcome_unknown")
    assert world.forgotten == [] and world.state.start_over_note(USER) is not None


@pytest.mark.asyncio
async def test_no_answer_and_nothing_readable_keeps_the_note_for_the_next_run(tmp_path):
    world = World(tmp_path)
    world.post_outcome = ConnectionError("no answer")
    world.service.vaults.fetch_vault.side_effect = [world.vault, ConnectionError("still none")]
    message = await refused(world, "outcome_unknown")
    assert "could not tell" in message and world.forgotten == []
    assert world.state.start_over_note(USER)["vault_id"] == VAULT_ID

    world.service.vaults.fetch_vault.side_effect = ConnectionError("still none")
    with pytest.raises(StartOverRefused):
        await world.flow.finish_pending()
    assert world.state.start_over_note(USER) is not None and len(world.posted) == 1


def _note(user_id=USER, vault_id=VAULT_ID, age=0):
    sent_at = int(time.time()) - age
    return {"user_id": user_id, "vault_id": vault_id, "version": 1, "record_hash": "x",
            "sent_at": sent_at, "last_sent_at": sent_at}


@pytest.mark.asyncio
@pytest.mark.parametrize("age, kept", [(0, True), (23 * 3600, True), (25 * 3600, False)])
async def test_a_note_about_a_vault_that_is_still_there_is_kept_for_a_day(tmp_path, age, kept):
    world = World(tmp_path)
    world.state.set_start_over_note(_note(age=age))
    assert await world.flow.finish_pending() is None
    assert (world.state.start_over_note(USER) is not None) is kept
    assert world.posted == [] and world.forgotten == []


@pytest.mark.asyncio
@pytest.mark.parametrize("age, kept", [(0, True), (25 * 3600, False)])
async def test_a_vault_in_a_format_this_version_cannot_read_is_still_there(tmp_path, age, kept):
    world = World(tmp_path)
    world.state.set_start_over_note(_note(age=age))
    world.service.vaults.fetch_vault.side_effect = VaultFormatRequiredError(
        code="upgrade_required", message="", status=426)
    assert await world.flow.finish_pending() is None
    assert (world.state.start_over_note(USER) is not None) is kept
    assert world.posted == [] and world.forgotten == []


@pytest.mark.asyncio
async def test_another_accounts_note_is_left_alone(tmp_path):
    world = World(tmp_path)
    world.gone = True
    world.state.set_start_over_note(_note(user_id=USER + 1))
    assert await world.flow.finish_pending() is None
    assert world.state.start_over_note(USER + 1) is not None
    world.state.set_start_over_note(_note())
    world.service._user_id.return_value = USER + 1  # signed in as another account than the key store's
    assert await world.flow.finish_pending() is None
    assert world.state.start_over_note(USER) is not None and world.forgotten == []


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
    world.state.record_start_over_sent = MagicMock(side_effect=OSError("disk full"))
    await refused(world, "could_not_check")
    assert world.posted == []


# -- what this computer forgets -----------------------------------------------------


def test_forgetting_a_vault_keeps_everything_else(tmp_path):
    state = VaultLocalState(tmp_path / "vault" / "state.json")
    state.record_vault_head(VAULT_ID, 1, "ab" * 32)
    state.record_vault_head(OTHER_ID, 1, "cd" * 32)
    stored = state.load()
    stored["something_newer"] = {"kept": True}
    state._write(stored)
    state.set_start_over_note(_note(vault_id=OTHER_ID))

    state.forget_vault(VAULT_ID)

    assert list(state.load()["vault_heads"]) == [OTHER_ID]
    assert state.load()["something_newer"] == {"kept": True}
    assert state.start_over_note(USER)["vault_id"] == OTHER_ID
    state.forget_vault(OTHER_ID)
    assert state.start_over_note(USER) is None


def test_the_command_service_drops_what_it_remembered_of_the_vault():
    heard: list[int] = []
    service = SimpleNamespace(
        state=MagicMock(), binding_reads=MagicMock(), _binding_generation=0,
        _key_names={(VAULT_ID, "a", 1): "old", (OTHER_ID, "b", 1): "kept"},
        _secret_references={"old": {"vault_id": VAULT_ID}, "kept": {"vault_id": OTHER_ID}},
        _removal_listeners=[MagicMock(side_effect=RuntimeError("broken")), lambda user_id, _retired: heard.append(user_id)],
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


@pytest.mark.asyncio
async def test_a_review_of_a_vault_removed_from_here_says_it_is_gone(tmp_path):
    world = World(tmp_path)
    del world.service.vaults.fetch_vault  # the real one
    world.state.forget_vault(VAULT_ID)

    with pytest.raises(StartOverRefused) as caught:
        await world.flow.review(VAULT_ID, [])

    assert caught.value.code == "vault_gone"
    world.api.request_signed.assert_not_awaited()
    world.api.get.assert_not_awaited()


# -- a request without an answer -------------------------------------------------------


@pytest.mark.asyncio
async def test_an_answer_that_is_late_is_finished_by_the_next_review(tmp_path):
    world = World(tmp_path)

    async def slow(method, path, **kwargs):
        if method == "GET":
            return world.preview
        raise TimeoutError("still working on it")

    world.api.request_signed.side_effect = slow
    await refused(world, "outcome_pending")
    assert (await world.flow.review(VAULT_ID, [])).vault_id == VAULT_ID  # still there: nothing is in the way
    assert world.state.start_over_note(USER) is not None

    world.gone = True  # the service carries it out now
    with pytest.raises(EarlierRemovalFinished) as finished:
        await world.flow.review(VAULT_ID, [])
    assert (finished.value.result.outcome, finished.value.result.vault_id) == ("already_removed", VAULT_ID)
    assert world.forgotten == [(VAULT_ID, USER)] and world.state.start_over_note(USER) is None


@pytest.mark.asyncio
async def test_a_second_request_while_the_first_still_runs_is_settled_as_removed(tmp_path):
    world = World(tmp_path)
    world.state.set_start_over_note(_note())

    async def first_one_lands(method, path, **kwargs):
        if method == "GET":
            return world.preview
        world.gone = True
        raise APIError(code="not_found", message="", status=404)

    world.api.request_signed.side_effect = first_one_lands
    result = await world.flow.start(world.answers())
    assert (result.outcome, result.removed) == ("already_removed", None)
    assert world.forgotten == [(VAULT_ID, USER)]


@pytest.mark.asyncio
async def test_a_refused_second_request_leaves_the_first_ones_note(tmp_path):
    world = World(tmp_path)
    earlier = _note(age=60)
    world.state.set_start_over_note(earlier)
    world.post_outcome = APIError(code="rate_limited", message="", status=429)
    await refused(world, "rate_limited")
    assert world.state.start_over_note(USER) == earlier


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [403, 500])
async def test_only_a_missing_vault_counts_as_gone_by_id(tmp_path, status):
    world = World(tmp_path)
    world.post_outcome = ConnectionError("no answer")
    world.service.vaults.fetch_vault.side_effect = [world.vault, APIError(code="boom", message="", status=status)]
    world.service.vaults.list_vaults = AsyncMock(return_value=[])
    await refused(world, "outcome_unknown")
    assert world.forgotten == []


@pytest.mark.asyncio
async def test_a_note_is_not_acted_on_with_another_accounts_key_store(tmp_path):
    world = World(tmp_path)
    world.gone = True
    world.state.set_start_over_note(_note())
    world.service.store.identity.user_id = USER + 1
    assert await world.flow.finish_pending() is None
    assert world.forgotten == [] and world.state.start_over_note(USER) is not None


@pytest.mark.asyncio
async def test_a_finished_note_does_not_answer_for_another_vault(tmp_path):
    world = World(tmp_path)
    world.state.set_start_over_note(_note(vault_id=OTHER_ID))
    world.service.vaults.fetch_vault.side_effect = lambda vault_id: (
        _gone() if vault_id == OTHER_ID else world._fetch(vault_id))
    result = await world.flow.start(world.answers())
    assert (result.vault_id, result.outcome) == (VAULT_ID, "removed") and len(world.posted) == 1


def _gone():
    raise APIError(code="not_found", message="", status=404)


def test_each_account_keeps_its_own_note(tmp_path):
    state = VaultLocalState(tmp_path / "vault" / "state.json")
    state.set_start_over_note(_note())
    state.set_start_over_note(_note(user_id=USER + 1, vault_id=OTHER_ID))
    assert state.start_over_note(USER)["vault_id"] == VAULT_ID
    state.clear_start_over_note(USER + 1)
    assert state.start_over_note(USER) is not None and state.start_over_note(USER + 1) is None


@pytest.mark.parametrize("changes", [
    {"vault_id": "not-a-uuid"}, {"vault_id": 7}, {"version": "1"}, {"version": True},
    {"record_hash": None}, {"user_id": str(USER)},
])
def test_a_malformed_note_is_dropped_and_said(tmp_path, caplog, changes):
    state = VaultLocalState(tmp_path / "vault" / "state.json")
    stored = state.load()
    stored["start_over_pending"] = {str(USER): {**_note(), **changes}}
    state._write(stored)
    assert state.start_over_note(USER) is None
    assert "start_over_pending" not in state.load() and "unreadable note" in caplog.text


# -- what was shown is what is confirmed -------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("changes", [
    {"would_remove": counts(items=43)}, {"would_remove": counts(credential_bindings=9)},
    {"items_by_type": {"ssh_key": 43}}, {"ssh_key_fingerprints": ["SHA256:other"]},
])
async def test_more_than_was_shown_is_not_removed(tmp_path, changes):
    world = World(tmp_path)
    confirmation = world.answers()
    world.preview.update(changes)
    with pytest.raises(StartOverRefused) as caught:
        await world.flow.start(confirmation)
    assert caught.value.code == "version_conflict" and world.posted == []


# -- recovery keys and grants ----------------------------------------------------------


@pytest.mark.asyncio
async def test_a_live_key_in_the_vaults_own_list_takes_the_statement(tmp_path):
    escrow = [{"escrow_id": OTHER_ID, "label": "Office\x1b[2J safe", "revoked_at": None},
              {"escrow_id": IDENTITY_ID, "label": "Old", "revoked_at": "2026-01-01T00:00:00Z"}]
    world = World(tmp_path, locked_vault(escrow=escrow))
    review = await world.flow.review(VAULT_ID, [])
    [label] = review.recovery_key_labels
    assert review.give_up == ("recovery_key",) and label.startswith("Office") and "\x1b" not in label
    await refused(world, "recovery_key_exists", give_up=("recovery_key",), recovery_key_labels=review.recovery_key_labels)
    await world.flow.start(world.answers(gives_up=True, give_up=("recovery_key",), recovery_key_labels=review.recovery_key_labels))
    assert world.posted[0]["recovery_key_lost"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize("escrow", [None, {}, "none"])
async def test_a_recovery_key_list_that_cannot_be_read_refuses(tmp_path, escrow):
    world = World(tmp_path, locked_vault(escrow=escrow))
    await refused(world, "unreadable_answer")
    assert world.posted == []


@pytest.mark.asyncio
async def test_an_own_signed_version_refuses_without_a_grant_too(tmp_path):
    first, _hash = version_record(1, bytes(32), IDENTITY_ID)
    world = World(tmp_path, locked_vault(versions=[first]))
    await refused(world, "vault_still_openable")
    assert world.posted == []


def _recovered_vault(**changes):
    """A grant holding the key for this identity, which the chain cannot vouch for."""
    vault = locked_vault(my_grant=grant_sealed_to(ENC_SECRET), **changes)
    vault["versions"][0]["public_key"] = b64(crypto.x25519_public(b"v" * 32))
    version = vault["versions"][0]
    message = crypto.version_message(VAULT_ID, SCOPE, 1, crypto.x25519_public(b"v" * 32), bytes(32), EARLIER_ID)
    signature = crypto.sign(bytes(32), message)
    version["signature"] = b64(signature)
    version["record_hash"] = b64(crypto.record_hash(message, signature))
    return vault


@pytest.mark.asyncio
async def test_a_recovered_key_takes_a_statement_that_is_not_sent_as_a_lost_key(tmp_path):
    world = World(tmp_path, _recovered_vault(), mfa_required=True)
    world.service.vaults.open_my_grant = MagicMock(side_effect=crypto.IntegrityError("unknown signer"))
    assert (await world.flow.review(VAULT_ID, [])).give_up == ("recovered",)
    message = await refused(world, "recovered_key_exists", give_up=("recovered",))
    assert "cannot open it yet" in message and world.posted == []

    await world.flow.start(world.answers(gives_up=True, give_up=("recovered",)))
    assert world.posted[0]["recovery_key_lost"] is False


@pytest.mark.asyncio
async def test_a_grant_that_cannot_be_read_refuses(tmp_path):
    world = World(tmp_path, locked_vault(my_grant={"version": 1}))
    world.service.vaults.open_my_grant = MagicMock(side_effect=crypto.IntegrityError("no"))
    await refused(world, "vault_unverified")


@pytest.mark.asyncio
async def test_any_other_failure_opening_the_grant_is_no_proof_that_it_is_closed(tmp_path):
    world = World(tmp_path, locked_vault(my_grant=grant_sealed_to(b"e" * 32)))
    world.service.vaults.open_my_grant = MagicMock(side_effect=RuntimeError("a bug"))
    await refused(world, "could_not_check")
    assert world.posted == []


@pytest.mark.asyncio
@pytest.mark.parametrize("answer", ["no", "yes", 1])
async def test_only_true_gives_anything_up(tmp_path, answer):
    world = World(tmp_path, blocked_by="recovery_key_exists")
    await refused(world, "recovery_key_exists", gives_up=answer, give_up=("recovery_key",))
    assert world.posted == []


# -- the rest --------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("stored", [[1, "ab" * 32], "ab" * 32, 7])
async def test_a_stored_head_of_another_shape_refuses(tmp_path, stored):
    world = World(tmp_path)
    state = world.state.load()
    state["vault_heads"][VAULT_ID] = stored
    world.state._write(state)
    await refused(world, "vault_unverified")
    assert world.posted == []


@pytest.mark.asyncio
async def test_an_identity_that_changed_after_the_checks_signs_nothing(tmp_path):
    world = World(tmp_path)
    preview = world.service.vaults.discard_preview

    async def swapped(vault_id):
        result = await preview(vault_id)
        world.service.store.identity = SimpleNamespace(identity_id=OTHER_ID, user_id=USER + 1)
        return result

    world.service.vaults.discard_preview = swapped
    await refused(world, "identity_not_ready")
    assert world.posted == []


@pytest.mark.asyncio
@pytest.mark.parametrize("rows, incomplete", [(0, True), (1, False), (2, True)])
async def test_a_server_list_that_does_not_add_up_is_said(tmp_path, monkeypatch, rows, incomplete):
    world = World(tmp_path)
    targets = [("custom", f"web-{number}") for number in range(rows)]
    monkeypatch.setattr(removal, "servers_using_vault", AsyncMock(return_value=targets))
    review = await world.flow.review(VAULT_ID, [])
    assert len(review.servers) == rows and review.servers_may_be_incomplete is incomplete


@pytest.mark.parametrize("retired", [True, None, False])
def test_listeners_hear_whether_the_memory_key_went(retired):
    heard: list[tuple] = []
    service = SimpleNamespace(
        state=MagicMock(), binding_reads=MagicMock(), _binding_generation=0, _key_names={},
        _secret_references={}, _removal_listeners=[lambda *told: heard.append(told)],
    )
    VaultCommandService.forget_removed_vault(service, VAULT_ID, USER, memory_key_retired=retired)
    assert heard == [(USER, retired)]


@pytest.mark.parametrize("retired, forgotten, asked", [(True, 1, 0), (None, 0, 1), (False, 0, 1)])
def test_only_a_key_the_service_retired_is_dropped(retired, forgotten, asked):
    custody = MemoryKeyCustody.__new__(MemoryKeyCustody)
    custody.forget_vault_key, custody.ask_again = MagicMock(), MagicMock()
    custody.vault_removed(USER, retired)
    assert (custody.forget_vault_key.call_count, custody.ask_again.call_count) == (forgotten, asked)


# -- while an earlier request has had no answer ------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("answers, code", [
    ({"typed_name": "no"}, "name_mismatch"), ({"version": 2}, "version_conflict"),
])
async def test_no_refusal_says_nothing_was_removed_while_a_request_is_open(tmp_path, answers, code):
    world = World(tmp_path)
    world.state.set_start_over_note(_note(age=60))
    message = await refused(world, code, **answers)
    assert "nothing was removed" not in message and "may still be carried out" in message


@pytest.mark.asyncio
async def test_a_refused_second_request_says_the_first_may_still_happen(tmp_path):
    world = World(tmp_path)
    world.state.set_start_over_note(_note(age=60))
    world.post_outcome = APIError(code="rate_limited", message="", status=429)
    message = await refused(world, "rate_limited")
    assert "nothing was removed" not in message and "may still be carried out" in message


@pytest.mark.asyncio
async def test_a_new_request_over_an_open_one_keeps_the_earliest_time(tmp_path):
    world = World(tmp_path)
    earlier = _note(age=3600)
    world.state.set_start_over_note(earlier)
    world.post_outcome = ConnectionError("no answer")
    await refused(world, "outcome_pending")
    assert world.state.start_over_note(USER)["sent_at"] == earlier["sent_at"]


@pytest.mark.asyncio
async def test_the_review_says_that_an_earlier_request_is_open(tmp_path):
    world = World(tmp_path)
    assert (await world.flow.review(VAULT_ID, [])).earlier_request_unanswered is None
    earlier = _note(age=60)
    world.state.set_start_over_note(earlier)
    assert (await world.flow.review(VAULT_ID, [])).earlier_request_unanswered == earlier["sent_at"]


@pytest.mark.parametrize("sent_at", [None, "today", True, float("nan")])
def test_a_note_without_a_readable_time_counts_as_sent_now(tmp_path, sent_at):
    state = VaultLocalState(tmp_path / "vault" / "state.json")
    state.set_start_over_note({**_note(), "sent_at": sent_at})
    assert abs(state.start_over_note(USER)["sent_at"] - time.time()) < 60


# -- both reasons, and a grant for an earlier version --------------------------------------


@pytest.mark.asyncio
async def test_an_entry_that_cannot_be_read_counts_as_a_live_key(tmp_path):
    world = World(tmp_path, locked_vault(escrow=[None]))
    review = await world.flow.review(VAULT_ID, [])
    assert review.give_up == ("recovery_key",) and review.recovery_key_labels == ("",)


@pytest.mark.asyncio
async def test_both_reasons_are_named_and_given_up_together(tmp_path):
    escrow = [{"escrow_id": OTHER_ID, "label": "Safe", "revoked_at": None}]
    world = World(tmp_path, _recovered_vault(escrow=escrow))
    world.service.vaults.open_my_grant = MagicMock(side_effect=crypto.IntegrityError("unknown signer"))
    assert (await world.flow.review(VAULT_ID, [])).give_up == ("recovery_key", "recovered")
    message = await refused(world, "recovery_and_recovered_key_exist", give_up=("recovery_key", "recovered"), recovery_key_labels=("Safe",))
    assert "give up both" in message
    await world.flow.start(world.answers(gives_up=True, give_up=("recovery_key", "recovered"), recovery_key_labels=("Safe",)))
    assert world.posted[0]["recovery_key_lost"] is True


@pytest.mark.asyncio
async def test_a_grant_for_an_earlier_version_that_decrypts_counts(tmp_path):
    first, first_hash = version_record(1, bytes(32), EARLIER_ID)
    first["public_key"] = b64(crypto.x25519_public(b"v" * 32))
    message = crypto.version_message(VAULT_ID, SCOPE, 1, crypto.x25519_public(b"v" * 32), bytes(32), EARLIER_ID)
    signature = crypto.sign(bytes(32), message)
    first["signature"], first_hash = b64(signature), crypto.record_hash(message, signature)
    first["record_hash"] = b64(first_hash)
    second, _hash = version_record(2, first_hash, EARLIER_ID)
    vault = locked_vault(versions=[first, second], current_version=2, my_grant=grant_sealed_to(ENC_SECRET))
    world = World(tmp_path, vault, version=2)
    world.service.vaults.open_my_grant = MagicMock(side_effect=crypto.IntegrityError("unknown signer"))
    assert (await world.flow.review(VAULT_ID, [])).give_up == ("recovered",)


# -- what was shown, both times of an open request, and what no test noticed ------------


@pytest.mark.asyncio
@pytest.mark.parametrize("shown", [
    {"give_up": ("recovery_key",), "recovery_key_labels": ("Safe",)},
    {"give_up": ("recovery_key", "recovered"), "recovery_key_labels": ()},
])
async def test_a_reason_or_key_the_person_never_saw_is_not_given_up(tmp_path, shown):
    escrow = [{"escrow_id": OTHER_ID, "label": "Safe", "revoked_at": None}]
    world = World(tmp_path, _recovered_vault(escrow=escrow))
    world.service.vaults.open_my_grant = MagicMock(side_effect=crypto.IntegrityError("unknown signer"))
    await refused(world, "version_conflict", gives_up=True, **shown)
    assert world.posted == []


@pytest.mark.asyncio
async def test_the_day_runs_from_the_last_request(tmp_path, caplog):
    world = World(tmp_path)
    world.state.set_start_over_note({**_note(age=25 * 3600), "last_sent_at": int(time.time()) - 60})
    assert await world.flow.finish_pending() is None
    assert world.state.start_over_note(USER) is not None

    world.state.set_start_over_note({**_note(age=50 * 3600), "last_sent_at": int(time.time()) - 25 * 3600})
    assert await world.flow.finish_pending() is None
    assert world.state.start_over_note(USER) is None and "no longer waited for" in caplog.text
    assert VAULT_ID not in caplog.text


@pytest.mark.asyncio
async def test_a_new_request_moves_only_the_last_time(tmp_path):
    world = World(tmp_path)
    world.state.set_start_over_note({**_note(age=3600), "last_sent_at": int(time.time()) - 3600})
    world.post_outcome = ConnectionError("no answer")
    await refused(world, "outcome_pending")
    note = world.state.start_over_note(USER)
    assert time.time() - note["sent_at"] > 3000 and time.time() - note["last_sent_at"] < 60


@pytest.mark.asyncio
async def test_a_refused_request_takes_back_only_its_own_time(tmp_path):
    world = World(tmp_path)
    earlier = {**_note(age=60), "last_sent_at": int(time.time()) - 30}
    world.state.set_start_over_note(earlier)
    world.post_outcome = APIError(code="rate_limited", message="", status=429)
    await refused(world, "rate_limited")
    assert world.state.start_over_note(USER) == earlier


@pytest.mark.parametrize("sent_at", [None, "today", time.time() + 86_400 * 300], ids=["missing", "text", "ahead"])
def test_an_unreadable_or_future_time_is_stored_as_now(tmp_path, sent_at):
    state = VaultLocalState(tmp_path / "vault" / "state.json")
    state.set_start_over_note({**_note(), "sent_at": sent_at, "last_sent_at": sent_at})
    state.start_over_note(USER)
    stored = state.load()["start_over_pending"][str(USER)]
    assert all(abs(stored[key] - time.time()) < 60 for key in ("sent_at", "last_sent_at"))


@pytest.mark.asyncio
async def test_a_locked_key_store_still_says_that_a_request_is_open(tmp_path):
    world = World(tmp_path)
    world.state.set_start_over_note(_note(age=60))
    world.service.store.identity = None
    world.service.store.has_persisted_identity = lambda: True  # locked, not missing
    message = await refused(world, "identity_not_ready")
    assert "may still be carried out" in message and "nothing was removed" not in message


@pytest.mark.asyncio
async def test_a_refused_review_says_that_a_request_is_open(tmp_path):
    world = World(tmp_path, locked_vault(capabilities=[]))
    world.state.set_start_over_note(_note(age=60))
    with pytest.raises(StartOverRefused) as caught:
        await world.flow.review(VAULT_ID, [])
    assert "may still be carried out" in str(caught.value)


@pytest.mark.asyncio
async def test_the_review_tells_of_a_finished_removal_of_another_vault(tmp_path):
    world = World(tmp_path)
    world.state.set_start_over_note(_note(vault_id=OTHER_ID))
    world.service.vaults.fetch_vault.side_effect = lambda vault_id: (
        _gone() if vault_id == OTHER_ID else world._fetch(vault_id))
    with pytest.raises(EarlierRemovalFinished) as finished:
        await world.flow.review(VAULT_ID, [])
    assert finished.value.result.vault_id == OTHER_ID


@pytest.mark.parametrize("revoked_at", [False, "", 0, True, 1])
def test_only_a_revocation_time_ends_a_recovery_key(revoked_at):
    assert removal.recovery_key_labels({"escrow": [{"label": "Safe", "revoked_at": revoked_at}]}) == ("Safe",)
    assert removal.recovery_key_labels({"escrow": [{"revoked_at": "2026-01-01T00:00:00Z"}]}) == ()


@pytest.mark.asyncio
@pytest.mark.parametrize("grant", [None, {"version": 1}])
async def test_a_refusal_for_a_vault_signed_here_says_whether_a_grant_is_listed(tmp_path, grant):
    world = World(tmp_path)
    identity = world.service.store.identity
    vault = {"versions": [{"creator_identity_id": identity.identity_id}], "my_grant": grant}
    with pytest.raises(StartOverRefused) as caught:
        world.flow._holds_recovered_key(vault, identity)
    assert caught.value.opens_here is (grant is not None)


@pytest.mark.asyncio
@pytest.mark.parametrize("code, says", [
    ("concurrent_change", "changed at the same moment; try again"),
    ("identity_compromised", "has to be reset first; `servonaut vault status` says what to do before that"),
])
async def test_the_answers_to_the_removal_itself_say_what_to_do(tmp_path, code, says):
    world = World(tmp_path)
    world.post_outcome = APIError(code=code, message="", status=409)
    assert says in await refused(world, code)


@pytest.mark.asyncio
async def test_an_identity_reported_before_the_new_vault_was_made(tmp_path):
    world = World(tmp_path)
    world.service.create_vault.side_effect = APIError(code="identity_compromised", message="", status=409)
    result = await world.flow.start(world.answers(create_new_vault=True))
    assert (result.outcome, result.new_vault) == ("removed", "identity_reported")
    assert "`servonaut vault status`" in result.new_vault_error


@pytest.mark.parametrize("name", [
    "Ops\u200bStore", "Ops\u00a0Store", "\uff2f\uff50\uff53", "Ops\u2800", "y", "Yes", "no",
])
def test_a_name_that_cannot_be_typed_as_it_looks_is_not_the_word_to_type(name):
    assert confirm_word(name) == CONFIRM_PHRASE


def test_a_noted_removal_is_known_without_asking_the_service(tmp_path):
    world = World(tmp_path)
    held = SimpleNamespace(user_id=USER)
    noted = VaultCommandService.start_over_unsettled
    service = SimpleNamespace(store=SimpleNamespace(identity=held), state=world.state)

    assert noted(service) is False
    world.state.record_start_over_sent({
        "user_id": USER, "vault_id": VAULT_ID, "version": 1, "record_hash": "00", "last_sent_at": int(time.time()),
    })
    assert noted(service) is True
    service.store.identity = SimpleNamespace(user_id=USER + 1)
    assert noted(service) is False
    service.store.identity = None
    assert noted(service) is False


def _made_elsewhere(world, **changes):
    row = {"vault_id": OTHER_ID, "kind": "personal", "scope": f"user:{USER}", "owner_user_id": USER,
           "name": "Made elsewhere", "my_grant": {"version": 1}}
    world.service.vaults.list_vaults = AsyncMock(return_value=[{**row, **changes}])


@pytest.mark.asyncio
@pytest.mark.parametrize("grant, closed", [({"version": 1}, False), (None, True)], ids=["open", "closed"])
async def test_a_personal_vault_made_meanwhile_is_not_created_again(tmp_path, grant, closed):
    world = World(tmp_path)
    world.gone = True
    _made_elsewhere(world, my_grant=grant)

    result = await world.flow.add_new_vault(StartOverFlow._result(VAULT_ID, "already_removed", None))

    assert (result.new_vault, result.new_vault_id, result.new_vault_name, result.new_vault_closed) == (
        "exists", OTHER_ID, "Made elsewhere", closed)
    world.service.create_vault.assert_not_awaited()


@pytest.mark.asyncio
async def test_an_unreadable_list_leaves_the_new_vault_to_be_tried(tmp_path):
    world = World(tmp_path)
    world.service.vaults.list_vaults = AsyncMock(side_effect=ConnectionError("offline"))

    result = await world.flow.add_new_vault(StartOverFlow._result(VAULT_ID, "removed", None))

    assert result.new_vault == "created"
    world.service.create_vault.assert_awaited_once()


@pytest.mark.asyncio
async def test_a_vault_of_the_newer_format_takes_the_fixed_word(tmp_path):
    world = World(tmp_path, locked_vault(format=2))
    world.service.vaults._switch = Format2Switch(True)

    # What has to be typed is the fixed word: the name is only the service's.
    await refused(world, "name_mismatch")

    assert world.posted == []
