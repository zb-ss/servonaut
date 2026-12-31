"""Changing the key of a vault of the newer format, and removing its recovery keys."""
from __future__ import annotations

import argparse
import base64
import copy
import logging
import time
import uuid
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from servonaut.cli import vault as cli_vault
from servonaut.cli.vault import _say_owed_key_changes
from servonaut.services.api_client import APIError
from servonaut.services.vault import crypto, newer_grants, rotation2
from servonaut.services.vault.chain import VaultRefused
from servonaut.services.vault.command_service import VaultCommandService, _owes_removal_change
from servonaut.services.vault.errors import VaultUserError, done_before
from servonaut.services.vault.formats import TWO
from servonaut.services.vault.key_change_items import chain_for
from servonaut.services.vault.newer_vault import own_identity
from servonaut.services.vault.recovery_key_admin import remove_key
from servonaut.services.vault.rewrap_rule import may_write_under
from servonaut.services.vault.rotation import RotationService
from servonaut.services.vault.recovery_key_v2 import listed_digests
from servonaut.services.vault.removed_keys import another_stays
from servonaut.services.vault.team_vault_client import (
    VaultChangedMeanwhileError,
    VaultReportedHolderApprovalNeeded,
    VaultRotationBlockedError,
)

from tests.services.vault.fake_state import no_reset
from test_formats import ALICE, BOB
from test_newer_grants import CAROL, SCOPE, VAULT, Team, keyed
from test_newer_items import BASE, ITEM, VALUE, Here, Service


def b64(value: bytes) -> str:
    return base64.b64encode(value).decode()


class Keeper(Service):
    """A service that also takes a new version, removes recovery keys and lists no ciphertext."""

    def __init__(self, team: Team) -> None:
        super().__init__(team)
        self.answer.setdefault("escrow", [])
        #: Who makes the next version.
        self.actor = ALICE
        #: Method and end of path, to raise instead of answering; ``after`` applies the request first.
        self.fail: dict[tuple[str, str], tuple[BaseException, bool]] = {}

    async def request_signed(self, method: str, path: str, *, json: dict, device: Any) -> dict:
        tail = path.partition("?")[0].removeprefix(BASE).strip("/").split("/")
        planned = self.fail.pop((method, tail[0]), None)
        if planned is not None and not planned[1]:
            self.sent.append((method, path, json))
            raise planned[0]
        if method == "POST" and tail == ["rotate"]:
            self.sent.append((method, path, json))
            self._change(json)
            answer: dict[str, Any] = {}
        elif method == "DELETE" and tail[0] == "escrow":
            self.sent.append((method, path, json))
            self.answer["escrow"] = [row for row in self.answer["escrow"] if row["escrow_id"] != tail[1]]
            answer = {}
        else:
            answer = await super().request_signed(method, path, json=json, device=device)
            if tail == ["items"]:
                for row in answer["data"]:
                    row.pop("ciphertext", None)
        if planned is not None:
            raise planned[0]
        return answer

    def _change(self, body: dict[str, Any]) -> None:
        vault, record = self.answer, body["version"]
        assert body["expected_version"] == vault["current_version"]
        message = TWO._version_message(
            VAULT, SCOPE, record["version"], base64.b64decode(record["key_commitment"]),
            base64.b64decode(record["prev_hash"]), self.actor.identity_id)
        hashed = crypto.record_hash(message, base64.b64decode(record["signature"]))
        vault["versions"] = [
            *vault["versions"], {**record, "record_hash": b64(hashed), "creator_identity_id": self.actor.identity_id}]
        vault["current_version"] = record["version"]
        mine = next(row for row in body["grants"] if row["recipient_identity_id"] == self.actor.identity_id)
        vault["my_grant"] = {**mine, "version": record["version"], "granter_identity_id": self.actor.identity_id}
        for row in body["item_rewraps"]:
            self.items[row["item_id"]].update(
                wrapped_item_key=row["wrapped_item_key"], wrap_signature=row["wrap_signature"],
                key_version=record["version"], wrapper_identity_id=self.actor.identity_id)
        sealed = {row["escrow_id"]: row for row in body["escrow_grants"]}
        for escrow in vault["escrow"]:
            row = sealed.get(escrow["escrow_id"])
            escrow["grant_proof"] = None if row is None else {
                "version": record["version"], "granter_identity_id": self.actor.identity_id,
                "sealed_key_sha256": b64(crypto.sha256(base64.b64decode(row["sealed_private_key"]))),
                "signature": row["signature"]}

    def requests(self) -> list[tuple[str, str]]:
        """What changes something, in order."""
        return [(method, path.removeprefix(BASE)) for method, path, _ in self.sent if method != "GET"]


class Owner:
    def __init__(self, path: Path, *others: tuple[Any, str, bool]) -> None:
        self.team = Team(*others)
        self.service = Keeper(self.team)
        self.here = Here(path, self.team, service=self.service)
        self.rotation = RotationService(self.here.vaults, self.here.items)
        self.state = self.here.vaults._state
        self.asked: list[Any] = []
        self.made: dict[str, Any] = {}

    def recovery_key(self, label: str = "paper", *, proven: bool = True) -> str:
        made = TWO.new_recovery_key(vault_id=VAULT, label=label, owner=ALICE)
        row = {**made.body, "owner_identity_id": ALICE.identity_id, "revoked_at": None, "grant_proof": None}
        self.service.answer["escrow"].append(row)
        self.made[made.facts.escrow_id] = made.facts
        if proven:
            self.give_vault_key(made.facts.escrow_id)
        return made.facts.escrow_id

    def give_vault_key(self, key: str) -> None:
        """The service shows from now on that *key* was given the vault key."""
        grant = TWO.seal_recovery_grant(self.team.made.vault_key, self.team.made.facts, self.made[key], ALICE)
        row = next(row for row in self.service.answer["escrow"] if row["escrow_id"] == key)
        row["grant_proof"] = {
            "version": 1, "granter_identity_id": ALICE.identity_id,
            "sealed_key_sha256": b64(crypto.sha256(base64.b64decode(grant["sealed_private_key"]))),
            "signature": grant["signature"]}

    def list_another_under(self, key: str) -> None:
        """From now on the service lists another key, one that has the vault key, under the id of *key*."""
        rows = self.service.answer["escrow"]
        self.service.answer["escrow"] = []
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(uuid, "uuid4", lambda: uuid.UUID(key))
            self.recovery_key("another paper")
        (another,) = self.service.answer["escrow"]
        self.service.answer["escrow"] = [another if row["escrow_id"] == key else row for row in rows]

    def lose_access_after(self, method: str) -> None:
        """The person's access ends with the first request of this kind."""
        answer = self.service.request_signed

        async def then_gone(sent: str, path: str, **kwargs: Any) -> Any:
            given = await answer(sent, path, **kwargs)
            if sent == method:
                self.service.answer["my_grant"] = None
            return given

        self.service.request_signed = then_gone

    def answering(self, *answers: Any) -> Any:
        given = list(answers)

        def ask(question: Any) -> Any:
            self.asked.append(question)
            return given.pop(0)

        return ask

    def body(self) -> dict[str, Any]:
        return next(body for method, path, body in self.service.sent if path == f"{BASE}/rotate")

    def removal_owed(self) -> Any:
        return self.state.removal_rotation_owed(VAULT, ALICE.user_id)

    async def rotate(self, **kwargs: Any) -> dict[str, Any]:
        return await self.rotation.rotate(VAULT, **kwargs)

    async def refused(self, said: str, **kwargs: Any) -> str:
        with pytest.raises(VaultRotationBlockedError) as caught:
            await self.rotate(**kwargs)
        assert said in str(caught.value) and VALUE not in str(caught.value)
        return str(caught.value)


@pytest.mark.asyncio
async def test_the_key_is_changed_and_the_items_stay_readable(tmp_path: Path) -> None:
    owner = Owner(tmp_path, (BOB, "granted", True))
    await owner.here.save()
    key = owner.recovery_key()

    result = await owner.rotate()

    assert [person["user_id"] for person in result.pop("first_recipients")] == [BOB.user_id]
    assert result == {
        "vault_id": VAULT, "version": 2,
        "recovery_keys_line": 'Recovery keys that open this vault now: "paper".'}
    body = owner.body()
    assert body["version"]["format"] == 2 and body["expected_version"] == 1
    assert sorted(row["recipient_user_id"] for row in body["grants"]) == sorted([ALICE.user_id, BOB.user_id])
    assert [row["escrow_id"] for row in body["escrow_grants"]] == [key]
    assert (await owner.here.read())["value"] == VALUE
    assert key in owner.state.known_recovery_keys(VAULT)


@pytest.mark.asyncio
async def test_a_member_without_published_keys_is_left_out_and_named(tmp_path: Path) -> None:
    owner = Owner(tmp_path, (BOB, "awaiting_update", False))

    result = await owner.rotate()

    assert [row["recipient_user_id"] for row in owner.body()["grants"]] == [ALICE.user_id]
    assert [(row["user_id"], row["name"]) for row in result["skipped"]] == [(BOB.user_id, f"person {BOB.user_id}")]


@pytest.mark.asyncio
async def test_one_question_names_everybody_who_gets_no_new_key(tmp_path: Path) -> None:
    owner = Owner(tmp_path, (BOB, "granted", True))
    row = next(row for row in owner.service.answer["roster"] if row["user_id"] == BOB.user_id)
    row["identity"] = {**row["identity"], "trust_status": "compromised"}
    asked: list = []

    with pytest.raises(VaultRotationBlockedError, match="was not confirmed"):
        await owner.rotate(ask=lambda question: asked.append(question) or False)

    [question] = asked
    assert question.lines[:2] == (
        "Nobody but your own vault identity gets the new key, although others have access now.",
        "These people have access now and get no key of the new version:")
    assert question.lines[2].endswith("the service lists their vault identity as reported lost or stolen.")
    assert ("POST", "/rotate") not in owner.service.requests()


@pytest.mark.asyncio
async def test_a_recovery_key_without_a_proof_is_asked_about_before_anything_is_sent(tmp_path: Path) -> None:
    owner = Owner(tmp_path)
    owner.recovery_key(proven=False)

    await owner.refused("in a terminal")
    await owner.refused("Nothing was decided", ask=owner.answering(None))

    assert owner.service.requests() == []
    assert owner.asked[0].removes_on_no and owner.asked[0].may_keep


@pytest.mark.asyncio
async def test_a_kept_recovery_key_gets_the_new_key(tmp_path: Path) -> None:
    owner = Owner(tmp_path)
    key = owner.recovery_key(proven=False)

    await owner.rotate(ask=owner.answering(True))

    assert [row["escrow_id"] for row in owner.body()["escrow_grants"]] == [key]
    assert owner.service.requests() == [("POST", "/rotate")]


@pytest.mark.asyncio
async def test_a_declined_recovery_key_is_removed_first(tmp_path: Path) -> None:
    owner = Owner(tmp_path)
    key = owner.recovery_key(proven=False)

    await owner.rotate(ask=owner.answering(False))

    assert owner.service.requests() == [("DELETE", f"/escrow/{key}"), ("POST", "/rotate")]
    assert owner.body()["escrow_grants"] == []
    assert owner.removal_owed() is None and key in owner.state.removed_recovery_keys(VAULT)


@pytest.mark.asyncio
async def test_no_key_is_removed_when_the_access_ends_during_the_question(tmp_path: Path) -> None:
    owner = Owner(tmp_path)
    key = owner.recovery_key(proven=False)

    def ask(_question: Any) -> bool:
        owner.service.answer["my_grant"] = None
        return False

    with pytest.raises(VaultUserError, match="can't open this vault any more"):
        await owner.rotate(ask=ask)

    assert owner.service.requests() == []
    assert [row["escrow_id"] for row in owner.service.answer["escrow"]] == [key]


@pytest.mark.asyncio
async def test_an_admin_is_offered_no_removal(tmp_path: Path) -> None:
    owner = Owner(tmp_path)
    owner.recovery_key(proven=False)
    owner.service.answer["my_role"] = "admin"

    await owner.refused("Ask the owner", ask=owner.answering(False))

    assert not owner.asked[0].may_remove and owner.service.requests() == []


@pytest.mark.asyncio
async def test_a_second_key_stays_when_the_access_ends_after_the_first_removal(tmp_path: Path) -> None:
    owner = Owner(tmp_path)
    keys = [owner.recovery_key(label, proven=False) for label in ("one", "two")]
    owner.lose_access_after("DELETE")

    said = await owner.refused("can't open this vault any more", ask=owner.answering(False, False))

    ((method, path),) = owner.service.requests()
    gone = path.removeprefix("/escrow/")
    assert method == "DELETE" and gone in keys
    assert [row["escrow_id"] for row in owner.service.answer["escrow"]] == [key for key in keys if key != gone]
    assert f"(id {gone[:8]}) was already removed, and the vault key still has to be changed" in said


@pytest.mark.asyncio
async def test_a_no_is_not_for_another_key_listed_under_the_same_id(tmp_path: Path) -> None:
    owner = Owner(tmp_path)
    key = owner.recovery_key(proven=False)
    asked = []

    def ask(question: Any) -> bool:
        asked.append(question)
        owner.list_another_under(key)
        return False

    await owner.rotate(ask=ask)

    assert len(asked) == 1 and owner.service.requests() == [("POST", "/rotate")]
    assert [row["escrow_id"] for row in owner.body()["escrow_grants"]] == [key]
    assert [row["label"] for row in owner.service.answer["escrow"]] == ["another paper"]


@pytest.mark.asyncio
@pytest.mark.parametrize("tried_again", [False, True], ids=["one attempt", "two attempts"])
async def test_a_no_stands_when_the_key_is_given_the_vault_key_meanwhile(tmp_path: Path, tried_again: bool) -> None:
    owner = Owner(tmp_path)
    key = owner.recovery_key(proven=False)
    client, asked = owner.here.vaults, []
    read = client.get_vault

    async def changed_once(_vault_id: str) -> Any:
        client.get_vault = read
        raise VaultChangedMeanwhileError()

    def ask(question: Any) -> bool:
        asked.append(question)
        owner.give_vault_key(key)
        if tried_again:
            client.get_vault = changed_once
        return False

    await owner.rotate(ask=ask)

    assert len(asked) == 1 and owner.body()["escrow_grants"] == []
    assert owner.service.requests() == [("DELETE", f"/escrow/{key}"), ("POST", "/rotate")]


@pytest.mark.asyncio
async def test_no_key_is_removed_when_two_are_listed_under_its_id_by_then(tmp_path: Path) -> None:
    owner = Owner(tmp_path)
    key = owner.recovery_key(proven=False)

    def ask(_question: Any) -> bool:
        asked_about = owner.service.answer["escrow"]
        owner.list_another_under(key)
        owner.service.answer["escrow"] = [*asked_about, *owner.service.answer["escrow"]]
        return False

    await owner.refused("two recovery keys under one ID", ask=ask)

    assert owner.service.requests() == [] and len(owner.service.answer["escrow"]) == 2


@pytest.mark.parametrize("keep", [True, False], ids=["nothing decided", "removed"])
@pytest.mark.asyncio
async def test_another_key_under_a_removed_id_goes_only_after_a_question(tmp_path: Path, keep: bool) -> None:
    owner = Owner(tmp_path)
    key = owner.recovery_key()
    owner.service.fail[("DELETE", "escrow")] = (APIError(status=500, code="server_error", message="oops"), False)
    with pytest.raises(VaultUserError):
        await removed(owner, key)
    owner.service.fail.clear()
    owner.list_another_under(key)
    before = len(owner.service.requests())

    if keep:
        await owner.refused("Nothing was decided about it", ask=owner.answering(True))
        assert "It is listed with other keys than the ones this computer checked before." in owner.asked[0].lines
        await owner.refused("Nothing was decided about it")  # nobody to ask: said again
        assert owner.service.requests()[before:] == [] and len(owner.service.answer["escrow"]) == 1
    else:
        await owner.rotate(ask=owner.answering(False))
        assert [method for method, _path in owner.service.requests()[before:]] == ["DELETE", "POST"]
        assert owner.body()["escrow_grants"] == []
    assert len(owner.asked) == 1


@pytest.mark.asyncio
async def test_a_removal_from_before_a_key_was_kept_does_not_count_any_more(tmp_path: Path) -> None:
    owner = Owner(tmp_path)
    key = owner.recovery_key()
    (row,) = owner.service.answer["escrow"]
    lost = (APIError(status=500, code="server_error", message="oops"), False)
    owner.service.fail[("DELETE", "escrow")] = lost
    with pytest.raises(VaultUserError):
        await removed(owner, key)
    owner.state.keep_removed_recovery_key(VAULT, key, day="2030-01-02")
    owner.service.answer["escrow"] = [{**row, "kem_public_key": "?"}]
    owner.service.fail[("DELETE", "escrow")] = lost
    with pytest.raises(VaultUserError):
        await owner.rotate(ask=owner.answering(False))
    owner.service.answer["escrow"] = [row]
    owner.service.fail.clear()
    before = len(owner.service.requests())

    await owner.refused("Nothing was decided about it", ask=owner.answering(True))

    assert "This computer noted it as removed or gone, and the service lists it again." in owner.asked[-1].lines
    assert owner.service.requests()[before:] == [] and owner.service.answer["escrow"] == [row]


@pytest.mark.asyncio
async def test_a_key_missing_from_one_read_is_still_known_by_its_keys(tmp_path: Path) -> None:
    owner = Owner(tmp_path)
    key = owner.recovery_key(proven=False)
    (row,) = owner.service.answer["escrow"]
    digest = listed_digests([row])[key]
    owner.service.fail[("DELETE", "escrow")] = (APIError(status=500, code="server_error", message="oops"), False)

    def ask(_question: Any) -> bool:
        owner.service.answer["escrow"] = []
        return False

    with pytest.raises(VaultUserError):
        await owner.rotate(ask=ask)
    owner.service.answer["escrow"] = [row]
    owner.service.fail.clear()

    assert owner.state.removed_as(VAULT) == {key: digest}
    await owner.rotate(ask=owner.answering())
    assert owner.asked == [] and owner.service.answer["escrow"] == [] and owner.body()["escrow_grants"] == []


async def removed(owner: Owner, key: str) -> Any:
    return await remove_key(
        owner.here.vaults, VAULT, key, confirm=lambda *_: True, reset_waits=no_reset)


@pytest.mark.asyncio
async def test_a_removal_owes_the_change_of_the_key(tmp_path: Path) -> None:
    owner = Owner(tmp_path)
    key = owner.recovery_key()

    await removed(owner, key)

    assert owner.removal_owed().escrow_ids == {key}
    await owner.rotate()
    assert owner.removal_owed() is None and owner.body()["escrow_grants"] == []


@pytest.mark.asyncio
async def test_a_removal_the_service_forbids_owes_nothing(tmp_path: Path) -> None:
    owner = Owner(tmp_path)
    key = owner.recovery_key()
    owner.service.fail[("DELETE", "escrow")] = (APIError(status=403, code="forbidden", message="no"), False)

    with pytest.raises(VaultUserError, match="was not removed: it still opens the vault"):
        await removed(owner, key)

    assert owner.removal_owed() is None and key not in owner.state.removed_recovery_keys(VAULT)
    assert key in owner.state.refused_recovery_removals(VAULT)


@pytest.mark.parametrize("applied", [False, True], ids=["never-sent", "answer-lost"])
@pytest.mark.parametrize(
    "stop", [APIError(status=500, code="server_error", message="no"), KeyboardInterrupt()], ids=["error", "stopped"])
@pytest.mark.asyncio
async def test_a_removal_that_stops_is_finished_by_the_next_change(
    tmp_path: Path, applied: bool, stop: BaseException,
) -> None:
    owner = Owner(tmp_path)
    key = owner.recovery_key()
    owner.service.fail[("DELETE", "escrow")] = (stop, applied)

    with pytest.raises(BaseException):
        await removed(owner, key)

    assert owner.removal_owed().escrow_ids == {key}
    if not applied:
        owner.service.sent.clear()
        await owner.refused("still listed")
        assert owner.service.requests() == []
    await owner.rotate(ask=owner.answering())
    assert owner.removal_owed() is None and owner.service.answer["escrow"] == []
    assert owner.body()["escrow_grants"] == []


@pytest.mark.parametrize("applied", [False, True], ids=["never-sent", "answer-lost"])
@pytest.mark.asyncio
async def test_a_change_that_stops_after_a_removal_stays_owed(tmp_path: Path, applied: bool) -> None:
    owner = Owner(tmp_path)
    await removed(owner, owner.recovery_key())
    owner.service.fail[("POST", "rotate")] = (KeyboardInterrupt(), applied)

    with pytest.raises(BaseException):
        await owner.rotate()

    assert owner.removal_owed() is not None
    await owner.rotate()
    assert owner.removal_owed() is None


async def left_behind(path: Path) -> Owner:
    """An item that BOB wrote, who is gone and whose item this computer never read."""
    owner = Owner(path / "alice", (BOB, "granted", True))
    theirs = Here(path / "bob", owner.team, BOB, owner.service)
    theirs.vaults._pins.observe(keyed(ALICE))
    mine = owner.service.answer["my_grant"]
    owner.service.answer["my_grant"] = {
        **TWO.seal_grant(owner.team.made.vault_key, owner.team.made.facts, BOB.with_keys, ALICE),
        "version": 1, "granter_identity_id": ALICE.identity_id}
    await theirs.save()
    owner.service.answer["my_grant"] = mine
    await owner.here.vaults.get_vault(VAULT)
    owner.service.answer["roster"] = [
        row for row in owner.service.answer["roster"] if row["user_id"] != BOB.user_id]
    owner.service.sent.clear()
    return owner


@pytest.mark.asyncio
async def test_an_item_of_somebody_who_left_is_asked_about(tmp_path: Path) -> None:
    owner = await left_behind(tmp_path)

    said = await owner.refused("no new members")
    assert ITEM in said and '"db"' in said
    await owner.refused("was not confirmed", ask=owner.answering(False))
    assert owner.service.requests() == []

    await owner.rotate(ask=owner.answering(True))

    assert [entry.item_name for entry in owner.asked[-1].items] == ["db"]
    assert [row["item_id"] for row in owner.body()["item_rewraps"]] == [ITEM]


@pytest.mark.asyncio
async def test_no_secret_reaches_the_state_or_a_log(tmp_path: Path, caplog: Any) -> None:
    owner = Owner(tmp_path)
    await owner.here.save()
    caplog.set_level(logging.DEBUG)
    await removed(owner, owner.recovery_key())

    await owner.rotate()

    kept = (tmp_path / "vault" / "state.json").read_text()
    for secret in (VALUE, owner.team.made.vault_key.hex(), b64(owner.team.made.vault_key)):
        assert secret not in kept and secret not in caplog.text


def given_by_bob(path: Path, status: str) -> Owner:
    """The owner's access was signed by BOB, an admin, and nobody else holds the key."""
    owner = Owner(path, (BOB, status, True))
    owner.service.answer["roster"][1]["role"] = "admin"
    grant = TWO.seal_grant(owner.team.made.vault_key, owner.team.made.facts, ALICE.with_keys, BOB)
    owner.service.answer["my_grant"] = {**grant, "version": 1, "granter_identity_id": BOB.identity_id}
    return owner


@pytest.mark.parametrize("how", ["reported-now", "remembered"])
@pytest.mark.asyncio
async def test_access_from_a_reported_signer_is_accepted_once_and_the_key_changed(
    tmp_path: Path, how: str,
) -> None:
    owner = given_by_bob(tmp_path, "identity_compromised" if how == "reported-now" else "granted")
    if how == "remembered":
        owner.state.remember_compromised([BOB.public.fingerprint], signing_keys=[BOB.sig_public_key])

    with pytest.raises(VaultReportedHolderApprovalNeeded) as caught:
        await owner.rotate()
    assert owner.service.requests() == []
    owner.here.vaults.approve_identity(await owner.here.vaults.get_vault(VAULT), caught.value.identities[0])
    assert owner.here.vaults.key_change_due(VAULT)

    await owner.rotate()

    assert [row["recipient_user_id"] for row in owner.body()["grants"]] == [ALICE.user_id]
    assert not owner.here.vaults.key_change_due(VAULT)


def aged(owner: Owner, sent_at: float = 0.0) -> None:
    """The note of the sent change, as if it had been written at *sent_at*."""
    version, sent, _at = owner.state.sent_key_change(VAULT, ALICE.user_id)
    owner.state.note_sent_key_change(
        VAULT, user_id=ALICE.user_id, version=version, record_hash=sent, sent_at=sent_at)


@pytest.mark.parametrize("applied", [False, True], ids=["never-sent", "answer-lost"])
@pytest.mark.parametrize(
    "stop", [APIError(status=500, code="server_error", message="no"), KeyboardInterrupt()], ids=["error", "stopped"])
@pytest.mark.asyncio
async def test_a_change_with_a_lost_answer_is_looked_up_and_said_once(
    tmp_path: Path, applied: bool, stop: BaseException,
) -> None:
    owner = Owner(tmp_path)
    owner.service.fail[("POST", "rotate")] = (stop, applied)
    if applied and isinstance(stop, APIError):
        assert "went through" in (await owner.rotate())["earlier_change"]  # seen by the read in the same run
        return
    with pytest.raises(BaseException):
        await owner.rotate()
    aged(owner)

    said = (await owner.rotate())["earlier_change"]

    assert ("did not go through" in said) is not applied
    assert owner.state.sent_key_change(VAULT, ALICE.user_id) is None
    assert "earlier_change" not in await owner.rotate()


@pytest.mark.asyncio
async def test_a_refused_change_leaves_nothing_to_look_up(tmp_path: Path) -> None:
    owner = Owner(tmp_path)
    owner.service.fail[("POST", "rotate")] = (APIError(status=403, code="forbidden", message="no"), False)

    with pytest.raises(APIError):
        await owner.rotate()

    assert owner.state.sent_key_change(VAULT, ALICE.user_id) is None


@pytest.mark.asyncio
async def test_a_removal_makes_the_change_owed_for_the_background_run(tmp_path: Path) -> None:
    owner = Owner(tmp_path)
    assert not owner.here.vaults.removal_change_owed(VAULT)

    await removed(owner, owner.recovery_key())

    await owner.here.vaults.get_vault(VAULT)
    assert owner.here.vaults.removal_change_owed(VAULT)
    await owner.rotate()
    assert not owner.here.vaults.removal_change_owed(VAULT)


@pytest.mark.parametrize("applied", [False, True], ids=["still-the-old-one", "went-through"])
@pytest.mark.asyncio
async def test_a_lost_answer_is_read_once_in_the_same_run(tmp_path: Path, applied: bool) -> None:
    owner = Owner(tmp_path)
    owner.service.fail[("POST", "rotate")] = (APIError(status=502, code="bad_gateway", message="no"), applied)

    if applied:
        assert "went through" in (await owner.rotate())["earlier_change"]
    else:
        with pytest.raises(VaultUserError, match="not known yet"):
            await owner.rotate()

    assert (owner.state.sent_key_change(VAULT, ALICE.user_id) is None) is applied


@pytest.mark.asyncio
async def test_nothing_is_sent_when_the_change_cannot_be_noted(tmp_path: Path, monkeypatch: Any) -> None:
    owner = Owner(tmp_path)

    def full(*args: Any, **kwargs: Any) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(owner.state, "note_sent_key_change", full)
    with pytest.raises(OSError):
        await owner.rotate()

    assert owner.service.requests() == []


def as_admin(path: Path, owner: Owner) -> Owner:
    """BOB, an admin, who pinned ALICE, the owner, before she reported her identity."""
    admin = Owner(path, (BOB, "granted", True))
    admin.service = Keeper(admin.team)
    admin.service.actor = BOB
    admin.here = Here(path / "bob", admin.team, BOB, admin.service)
    admin.rotation = RotationService(admin.here.vaults, admin.here.items)
    admin.state = admin.here.vaults._state
    admin.here.vaults._pins.observe(keyed(ALICE))
    grant = TWO.seal_grant(admin.team.made.vault_key, admin.team.made.facts, BOB.with_keys, ALICE)
    admin.service.answer["my_grant"] = {**grant, "version": 1, "granter_identity_id": ALICE.identity_id}
    admin.service.answer["my_role"] = "admin"
    admin.service.answer["roster"][1]["role"] = "admin"
    return admin


@pytest.mark.parametrize("how", ["reported-now", "remembered"])
@pytest.mark.asyncio
async def test_access_pinned_before_the_report_opens_but_nothing_is_written_under_it(
    tmp_path: Path, how: str,
) -> None:
    admin = as_admin(tmp_path, Owner(tmp_path / "unused"))
    await admin.here.vaults.get_vault(VAULT)
    if how == "reported-now":
        admin.service.answer["roster"][0]["status"] = "identity_compromised"
    else:
        admin.state.remember_compromised([ALICE.public.fingerprint], signing_keys=[ALICE.sig_public_key])
    vault = await admin.here.vaults.get_vault(VAULT)

    assert admin.here.vaults.open_my_grant(vault, for_newer=True) == admin.team.made.vault_key
    with pytest.raises(VaultUserError, match="change the vault key first"):
        await admin.here.save()
    assert admin.service.requests() == []
    vault["my_role"] = "member"
    with pytest.raises(VaultUserError, match="ask an owner or admin"):
        admin.here.vaults.require_may_write(vault)


@pytest.mark.parametrize("granted", ["granted", "awaiting_update"], ids=["holds-the-key", "never-had-it"])
@pytest.mark.asyncio
async def test_only_somebody_who_never_had_the_key_is_left_out(tmp_path: Path, granted: str) -> None:
    owner = Owner(tmp_path, (BOB, granted, False))

    if granted == "granted":
        with pytest.raises(VaultRefused) as caught:
            await owner.rotate()
        assert caught.value.code == "keys_vanished" and owner.service.requests() == []
    else:
        await owner.refused("not confirmed", ask=owner.answering(False))
        assert owner.service.requests() == []
        await owner.rotate(ask=owner.answering(True))
        assert f"person {BOB.user_id}" in owner.asked[-1].lines[1]


@pytest.mark.asyncio
async def test_an_admin_given_access_by_a_reported_owner_changes_the_key(tmp_path: Path) -> None:
    admin = as_admin(tmp_path, Owner(tmp_path / "unused"))
    await admin.here.vaults.get_vault(VAULT)
    admin.service.answer["roster"][0]["status"] = "identity_compromised"
    admin.service.sent.clear()

    await admin.rotate()

    assert admin.service.requests() == [("POST", "/rotate")]


@pytest.mark.parametrize("listed", [
    "still", "with a field it does not use", "no more", "another", "under another owner before", "nobody could look",
    "as before the change"])
@pytest.mark.parametrize("arrives", [None, "with the change", "at the last question", "before it"])
@pytest.mark.asyncio
async def test_a_report_that_arrives_during_the_key_change_is_said(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, arrives: str | None, listed: str,
) -> None:
    """The recovery key of the reported identity has the new vault key by then."""
    admin = as_admin(tmp_path, Owner(tmp_path / "unused"))
    key = admin.recovery_key()
    await admin.here.vaults.get_vault(VAULT)
    send, last_question = admin.service.request_signed, rotation2._confirm_left_out

    changed: list[Any] = []

    async def request(method: str, path: str, **kwargs: Any) -> Any:
        if changed and listed == "nobody could look":
            raise ConnectionError("no route")
        if changed and method == "GET" and path == BASE and listed == "as before the change":
            return copy.deepcopy(changed[0])
        before = copy.deepcopy(admin.service.answer)
        answer = await send(method, path, **kwargs)
        if path.endswith("/rotate"):
            changed.append(before)
            if arrives == "with the change":
                admin.service.answer["roster"][0]["status"] = "identity_compromised"
            if listed == "no more":
                admin.service.answer["escrow"] = []
            elif listed == "another":
                admin.list_another_under(key)
            elif listed == "as before the change":
                before["roster"][0]["status"] = admin.service.answer["roster"][0]["status"]
            elif listed == "with a field it does not use":
                admin.service.answer["escrow"][0]["enc_public_key"] = "AA=="
            else:
                admin.service.answer["escrow"][0]["owner_identity_id"] = ALICE.identity_id
        return answer

    async def confirm(*args: Any) -> None:
        await last_question(*args)
        if arrives == "at the last question":
            admin.state.remember_compromised([ALICE.public.fingerprint], signing_keys=[ALICE.sig_public_key])

    admin.service.request_signed = request
    monkeypatch.setattr(rotation2, "_confirm_left_out", confirm)
    if arrives == "before it":
        admin.service.answer["roster"][0]["status"] = "identity_compromised"
    if listed == "under another owner before":  # her signature is what counts
        admin.service.answer["escrow"][0]["owner_identity_id"] = BOB.identity_id

    result = await admin.rotate(ask=admin.answering(True))

    assert [row["escrow_id"] for row in admin.body()["escrow_grants"]] == [key]
    named = [(row["escrow_id"], row["label"]) for row in result.get("reported_recovery_keys", ())]
    learned = arrives == "at the last question" or arrives == "with the change" and listed != "nobody could look"
    assert named == ([(key, "paper")] if learned else [])
    # A command naming the key by its ID must not reach another one.
    again = f"`servonaut vault rotate --vault {VAULT}`" if listed in ("no more", "another") else None
    look = f"`servonaut vault escrow list --vault {VAULT}`" if listed in (
        "nobody could look", "as before the change") else None
    assert [(row.get("change_command"), row.get("check_command"), row["remove_command"])
            for row in result.get("reported_recovery_keys", ())] == [(again, look, "")] * len(named)
    # What was known before was asked about, and is not said a second time.
    assert [question.recovery.problem for question in admin.asked] == (
        ["owner_compromised"] if arrives == "before it" else [])


@pytest.mark.parametrize("arrives,unreadable_from", [
    ("with the change", "the last read"), ("at the last question", "the last read"),
    ("at the last question", "the change")])
@pytest.mark.asyncio
async def test_a_report_is_said_where_the_notes_cannot_be_read_after_the_change(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, arrives: str, unreadable_from: str,
) -> None:
    admin = as_admin(tmp_path, Owner(tmp_path / "unused"))
    key = admin.recovery_key()
    await admin.here.vaults.get_vault(VAULT)
    send, last_question, settle = admin.service.request_signed, rotation2._confirm_left_out, rotation2._settle_after

    def unreadable(*_args: Any) -> Any:
        raise PermissionError(13, "Permission denied")

    def notes_fail(now: str) -> None:
        if now == unreadable_from:
            monkeypatch.setattr(type(admin.here.vaults.roster), "reported", unreadable)

    async def settled(*args: Any) -> str | None:
        said = await settle(*args)
        notes_fail("the last read")
        return said

    async def request(method: str, path: str, **kwargs: Any) -> Any:
        answer = await send(method, path, **kwargs)
        if path.endswith("/rotate"):
            if arrives == "with the change":
                admin.service.answer["roster"][0]["status"] = "identity_compromised"
            notes_fail("the change")
        return answer

    async def confirm(*args: Any) -> None:
        await last_question(*args)
        if arrives == "at the last question":
            admin.state.remember_compromised([ALICE.public.fingerprint], signing_keys=[ALICE.sig_public_key])

    admin.service.request_signed = request
    monkeypatch.setattr(rotation2, "_confirm_left_out", confirm)
    monkeypatch.setattr(rotation2, "_settle_after", settled)

    result = await admin.rotate(ask=admin.answering(True))

    assert [row["escrow_id"] for row in result["reported_recovery_keys"]] == [key]
    assert result["state_note"]


@pytest.mark.asyncio
async def test_a_key_that_does_not_match_is_refused_whoever_signed_the_grant(tmp_path: Path) -> None:
    admin = as_admin(tmp_path, Owner(tmp_path / "unused"))
    await admin.here.vaults.get_vault(VAULT)
    other = TWO.new_version(vault_id=VAULT, scope=SCOPE, creator=ALICE)
    grant = TWO.seal_grant(other.vault_key, other.facts, BOB.with_keys, ALICE)
    admin.service.answer["my_grant"] = {**grant, "version": 1, "granter_identity_id": ALICE.identity_id}
    admin.service.answer["roster"][0]["status"] = "identity_compromised"
    admin.service.sent.clear()

    with pytest.raises(VaultRefused):
        await admin.rotate()

    assert admin.service.requests() == []


@pytest.mark.parametrize("status,code", [(429, "rate_limited"), (503, "feature_disabled")])
@pytest.mark.asyncio
async def test_a_busy_or_switched_off_service_leaves_the_change_owed(
    tmp_path: Path, status: int, code: str,
) -> None:
    owner = Owner(tmp_path)
    await removed(owner, owner.recovery_key())
    owner.service.fail[("POST", "rotate")] = (APIError(status=status, code=code, message="no"), False)

    with pytest.raises(Exception):
        await owner.rotate()

    assert owner.removal_owed() is not None


@pytest.mark.parametrize("applied", [False, True], ids=["still-listed", "gone"])
@pytest.mark.asyncio
async def test_the_background_run_finishes_only_once_the_removed_key_is_gone(
    tmp_path: Path, applied: bool,
) -> None:
    owner = Owner(tmp_path)
    owner.service.fail[("DELETE", "escrow")] = (KeyboardInterrupt(), applied)
    with pytest.raises(BaseException):
        await removed(owner, owner.recovery_key())
    vault = await owner.here.vaults.get_vault(VAULT)
    service = SimpleNamespace(vaults=owner.here.vaults)

    assert await _owes_removal_change(service, vault) is applied
    assert await _owes_removal_change(service, {**vault, "scope": SCOPE, "my_role": "admin"}) is False


@pytest.mark.asyncio
async def test_a_change_owed_is_said_and_not_started(tmp_path: Path, capsys: Any) -> None:
    owner = Owner(tmp_path)
    await removed(owner, owner.recovery_key())
    owner.service.sent.clear()
    commands = SimpleNamespace(
        auth=SimpleNamespace(user_id=ALICE.user_id), vaults=owner.here.vaults, state=owner.state)

    _say_owed_key_changes(SimpleNamespace(
        owed_key_changes=lambda: VaultCommandService.owed_key_changes(commands)),
        [{"vault_id": VAULT, "name": "Team vault"}])

    said = capsys.readouterr().err
    assert '"Team vault"' in said and f"servonaut vault rotate --vault {VAULT}" in said
    assert owner.service.sent == []


@pytest.mark.parametrize("how", ["reported-now", "remembered"])
@pytest.mark.asyncio
async def test_nothing_may_be_written_under_a_version_a_reported_member_made(tmp_path: Path, how: str) -> None:
    admin = as_admin(tmp_path, Owner(tmp_path / "unused"))
    client = admin.here.vaults
    vault = await client.get_vault(VAULT)
    me = own_identity(client)
    assert may_write_under(chain_for(client, vault).head, newer_grants.signers(client, vault, me))

    if how == "reported-now":
        admin.service.answer["roster"][0]["status"] = "identity_compromised"
    else:
        admin.state.remember_compromised([ALICE.public.fingerprint], signing_keys=[ALICE.sig_public_key])
    vault = await client.get_vault(VAULT)

    assert not may_write_under(chain_for(client, vault).head, newer_grants.signers(client, vault, me))


async def changed_by_bob(path: Path, *others: tuple[Any, str, bool]) -> tuple[Owner, Here]:
    """ALICE's vault whose key BOB, an admin she pinned, changed; she has not seen that version."""
    owner = Owner(path / "alice", (BOB, "granted", True), *others)
    owner.service.answer["roster"][1]["role"] = "admin"
    await owner.here.save()
    theirs = Here(path / "bob", owner.team, BOB, owner.service)
    theirs.vaults._pins.observe(keyed(ALICE))
    for who, _status, _keys in others:
        theirs.vaults._pins.observe(keyed(who))
    mine = owner.service.answer["my_grant"]
    grant = TWO.seal_grant(owner.team.made.vault_key, owner.team.made.facts, BOB.with_keys, ALICE)
    owner.service.answer.update(
        my_grant={**grant, "version": 1, "granter_identity_id": ALICE.identity_id}, my_role="admin")
    owner.service.actor = BOB
    await RotationService(theirs.vaults, theirs.items).rotate(VAULT)
    body = next(body for _method, sent, body in owner.service.sent if sent == f"{BASE}/rotate")
    row = next(row for row in body["grants"] if row["recipient_identity_id"] == ALICE.identity_id)
    owner.service.answer.update(
        my_grant={**row, "version": 2, "granter_identity_id": BOB.identity_id}, my_role="owner")
    owner.service.actor = ALICE
    owner.service.history = list(owner.service.sent)
    owner.service.sent.clear()
    return owner, theirs


def report_bob(owner: Owner) -> None:
    next(row for row in owner.service.answer["roster"] if row["user_id"] == BOB.user_id)["status"] = \
        "identity_compromised"


@pytest.mark.asyncio
async def test_a_version_by_a_reported_member_is_read_and_replaced(tmp_path: Path) -> None:
    owner, _theirs = await changed_by_bob(tmp_path)
    report_bob(owner)

    assert (await owner.here.read())["value"] == VALUE
    with pytest.raises(VaultUserError, match="last changed with a vault identity that was reported"):
        await owner.here.save()
    assert owner.service.requests() == []
    await owner.rotate(ask=owner.answering(True))

    assert [row["recipient_user_id"] for row in owner.body()["grants"]] == [ALICE.user_id]
    assert [row["item_id"] for row in owner.body()["item_rewraps"]] == [ITEM]
    owner.service.sent.clear()
    await owner.here.save(revision=1)
    assert owner.service.requests() == [("PUT", f"/items/{ITEM}")]


@pytest.mark.asyncio
async def test_an_item_a_reported_member_wrote_and_wrapped_is_asked_about(tmp_path: Path) -> None:
    owner, theirs = await changed_by_bob(tmp_path)
    body = next(body for _method, sent, body in owner.service.history if sent == f"{BASE}/rotate")
    mine = owner.service.answer["my_grant"]
    row = next(row for row in body["grants"] if row["recipient_identity_id"] == BOB.identity_id)
    owner.service.answer["my_grant"] = {**row, "version": 2, "granter_identity_id": BOB.identity_id}
    await theirs.save(revision=1)  # never read on ALICE's computer
    owner.service.answer["my_grant"] = mine
    report_bob(owner)
    owner.service.sent.clear()

    said = await owner.refused("no new members")
    assert ITEM in said
    await owner.refused("was not confirmed", ask=owner.answering(False))
    assert [entry.item_name for entry in owner.asked[-1].items] == ["db"]
    assert owner.service.requests() == []


@pytest.mark.asyncio
async def test_a_recovery_key_proved_by_a_reported_member_is_asked_about(tmp_path: Path) -> None:
    owner = Owner(tmp_path / "alice", (BOB, "granted", True))
    owner.service.answer["roster"][1]["role"] = "admin"
    key = owner.recovery_key(proven=False)
    await owner.here.vaults.get_vault(VAULT)
    facts = owner.team.made.facts
    record = next(row for row in owner.service.answer["escrow"] if row["escrow_id"] == key)
    public = TWO.verify_recovery_key(record, vault_id=VAULT, owner=ALICE.with_keys)
    grant = TWO.seal_recovery_grant(owner.team.made.vault_key, facts, public, BOB)
    record["grant_proof"] = {
        "version": 1, "granter_identity_id": BOB.identity_id,
        "sealed_key_sha256": b64(crypto.sha256(base64.b64decode(grant["sealed_private_key"]))),
        "signature": grant["signature"]}
    report_bob(owner)

    await owner.refused("in a terminal")
    assert owner.service.requests() == []


@pytest.mark.asyncio
async def test_the_change_grants_somebody_the_replaced_version_left_out(tmp_path: Path) -> None:
    owner, _theirs = await changed_by_bob(tmp_path, (CAROL, "granted", True))
    report_bob(owner)
    next(row for row in owner.service.answer["roster"] if row["user_id"] == CAROL.user_id).update(
        status="awaiting_grant", grant_status="awaiting_grant", grant=None)

    await owner.rotate(ask=owner.answering(True))

    assert sorted(row["recipient_user_id"] for row in owner.body()["grants"]) == sorted(
        [ALICE.user_id, CAROL.user_id])


@pytest.mark.asyncio
async def test_items_a_reported_member_wrote_are_named_after_the_change(tmp_path: Path) -> None:
    owner, theirs = await changed_by_bob(tmp_path)
    body = next(body for _method, sent, body in owner.service.history if sent == f"{BASE}/rotate")
    mine = owner.service.answer["my_grant"]
    row = next(row for row in body["grants"] if row["recipient_identity_id"] == BOB.identity_id)
    owner.service.answer["my_grant"] = {**row, "version": 2, "granter_identity_id": BOB.identity_id}
    await theirs.save(revision=1)
    owner.service.answer["my_grant"] = mine
    report_bob(owner)

    result = await owner.rotate(ask=owner.answering(True))

    assert '1 item was last saved with a vault identity reported as lost' in result["reported_items_note"]
    assert '"db"' in result["reported_items_note"] and VALUE not in result["reported_items_note"]


@pytest.mark.asyncio
async def test_items_a_reported_member_only_wrapped_are_not_named(tmp_path: Path) -> None:
    owner, _theirs = await changed_by_bob(tmp_path)
    report_bob(owner)

    assert "reported_items_note" not in await owner.rotate(ask=owner.answering(True))


@pytest.mark.asyncio
async def test_a_reader_whose_own_identity_was_reported_is_told_to_reset_it_first(tmp_path: Path) -> None:
    owner = Owner(tmp_path, (BOB, "granted", True))
    await owner.here.vaults.get_vault(VAULT)
    owner.service.answer["roster"][0]["status"] = "identity_compromised"

    with pytest.raises(VaultUserError) as caught:
        await owner.here.save()

    assert "has to be reset first" in str(caught.value) and "vault rotate" not in str(caught.value)


@pytest.mark.parametrize("at", ["now", "long-ago", "in-the-future"])
@pytest.mark.asyncio
async def test_a_request_that_may_still_be_on_its_way_is_not_called_lost(tmp_path: Path, at: str) -> None:
    owner = Owner(tmp_path)
    owner.service.fail[("POST", "rotate")] = (KeyboardInterrupt(), False)
    with pytest.raises(BaseException):
        await owner.rotate()
    if at != "now":
        aged(owner, 0.0 if at == "long-ago" else time.time() + 3600)

    await owner.here.vaults.get_vault(VAULT)

    told = owner.here.vaults.take_untold_changes()
    assert bool(told) is (at != "now")
    assert (owner.state.sent_key_change(VAULT, ALICE.user_id) is None) is (at != "now")


@pytest.mark.parametrize("status", [None, 403], ids=["went-through", "refused"])
@pytest.mark.asyncio
async def test_a_note_that_cannot_be_dropped_changes_no_outcome(
    tmp_path: Path, monkeypatch: Any, status: int | None,
) -> None:
    owner = Owner(tmp_path)
    if status is not None:
        owner.service.fail[("POST", "rotate")] = (APIError(status=status, code="forbidden", message="no"), False)

    def full(*args: Any, **kwargs: Any) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(owner.state, "forget_sent_key_change", full)

    if status is None:
        assert (await owner.rotate())["version"] == 2
    else:
        with pytest.raises(APIError):
            await owner.rotate()


@pytest.mark.asyncio
async def test_listing_items_says_what_became_of_a_lost_answer(tmp_path: Path, monkeypatch: Any, capsys: Any) -> None:
    owner = Owner(tmp_path)
    owner.service.fail[("POST", "rotate")] = (KeyboardInterrupt(), True)
    with pytest.raises(BaseException):
        await owner.rotate()

    async def list_items(*, vault_id: str, **_: Any) -> dict[str, Any]:
        await owner.here.vaults.get_vault(vault_id)
        return {"data": []}

    services = SimpleNamespace(list_items=list_items, untold_key_changes=owner.here.vaults.take_untold_changes)
    monkeypatch.setattr(cli_vault, "_services", lambda: services)
    monkeypatch.setattr(cli_vault, "_vault_id", lambda _services, value: _same(value))

    parser = argparse.ArgumentParser()
    cli_vault.add_vault_parser(parser.add_subparsers())
    await cli_vault._handle(parser.parse_args(["vault", "items", "--vault", VAULT, "--json"]))

    shown = capsys.readouterr()
    assert "went through" in shown.err and "went through" not in shown.out


async def _same(value: str) -> str:
    return value


@pytest.mark.asyncio
async def test_many_refused_items_are_named_by_five(tmp_path: Path) -> None:
    owner, theirs = await changed_by_bob(tmp_path)
    body = next(body for _method, sent, body in owner.service.history if sent == f"{BASE}/rotate")
    mine = owner.service.answer["my_grant"]
    row = next(row for row in body["grants"] if row["recipient_identity_id"] == BOB.identity_id)
    owner.service.answer["my_grant"] = {**row, "version": 2, "granter_identity_id": BOB.identity_id}
    others = [f"77777777-7777-4777-8777-77777777777{n}" for n in range(6)]  # leak-guard:allow, an invented id
    for item_id in others:
        await theirs.save(item_id)
    owner.service.answer["my_grant"] = mine
    report_bob(owner)

    said = await owner.refused("no new members")

    assert "and 1 more" in said or "and 2 more" in said
    assert said.count('"db"') == 5


@pytest.mark.parametrize("who", ["names-changed", "granted-without-keys"])
@pytest.mark.asyncio
async def test_nobody_is_only_listed_as_left_out_after_the_yes(tmp_path: Path, monkeypatch: Any, who: str) -> None:
    owner = Owner(tmp_path, (BOB, "granted", True))
    asked: list[Any] = []

    def ask(question: Any) -> bool:
        asked.append(question)
        return True

    if who == "granted-without-keys":
        monkeypatch.setattr(newer_grants, "recipient", lambda *_: None)
    else:
        real = rotation2._never_had_keys
        later = [[], [owner.service.answer["roster"][1]]]
        monkeypatch.setattr(rotation2, "_never_had_keys", lambda run: later.pop(0) if later else real(run))

    if who == "names-changed":
        await owner.rotate(ask=ask)  # the second try names them
        assert owner.service.requests() == [("POST", "/rotate")]
    else:
        with pytest.raises(VaultChangedMeanwhileError):
            await owner.rotate(ask=ask)
        assert owner.service.requests() == []


@pytest.mark.asyncio
async def test_a_damaged_fingerprint_is_the_usual_refusal(tmp_path: Path) -> None:
    owner = Owner(tmp_path, (BOB, "awaiting_update", False))
    run = SimpleNamespace(
        vault={"scope": SCOPE, "roster": [{
            "user_id": BOB.user_id, "role": "member", "status": "awaiting_update",
            "identity": {"identity_id": BOB.identity_id, "fingerprint": "not hex"}}]},
        me=ALICE, client=owner.here.vaults)

    with pytest.raises(VaultRefused):
        rotation2._never_had_keys(run)


@pytest.mark.asyncio
async def test_two_recovery_keys_under_one_id_stop_before_any_question(tmp_path: Path) -> None:
    owner = Owner(tmp_path)
    owner.recovery_key()
    owner.service.answer["escrow"].append({**owner.service.answer["escrow"][0], "label": "other"})

    await owner.refused("two recovery keys under one ID", ask=owner.answering())

    assert owner.asked == [] and owner.service.requests() == []


@pytest.mark.asyncio
@pytest.mark.parametrize("then", ["the same keys", "other keys", "keys that cannot be read"])
async def test_the_question_says_whether_these_very_keys_were_to_be_removed_before(tmp_path: Path, then: str) -> None:
    owner = Owner(tmp_path)
    key = owner.recovery_key("paper")
    shown: list[tuple[Any, ...]] = []

    async def remove() -> None:
        await remove_key(
            owner.here.vaults, VAULT, key, confirm=lambda *said: shown.append(said) or True, reset_waits=no_reset)

    owner.service.fail[("DELETE", "escrow")] = (APIError(status=500, code="server_error", message="oops"), False)
    with pytest.raises(VaultUserError):
        await remove()
    if then == "other keys":
        owner.list_another_under(key)
    elif then == "keys that cannot be read":
        owner.service.answer["escrow"][0]["kem_public_key"] = "?"
    await remove()

    label = "another paper" if then == "other keys" else "paper"
    assert [(said[0], said[3]) for said in shown] == [("paper", False), (label, then == "the same keys")]


@pytest.mark.asyncio
async def test_a_key_whose_note_of_its_removal_cannot_be_read_ends_the_change(tmp_path: Path) -> None:
    owner = Owner(tmp_path)
    owner.recovery_key(proven=False)
    answer, reads = owner.service.request_signed, []

    async def keeps_listing(method: str, path: str, **kwargs: Any) -> Any:
        if method == "GET":
            reads.append(path)
            if len(reads) >= 60:  # it would go on for ever
                raise RuntimeError("stopped by the test")
        rows = [dict(row) for row in owner.service.answer["escrow"]]
        given = await answer(method, path, **kwargs)
        if method == "DELETE":
            owner.service.answer["escrow"] = [{**row, "revoked_at": 5} for row in rows]
        return given

    owner.service.request_signed = keeps_listing
    with pytest.raises(VaultRotationBlockedError):
        await owner.rotate(ask=owner.answering(False))

    sent = [method for method, _ in owner.service.requests()]
    assert len(reads) < 60 and set(sent) == {"DELETE"} and len(sent) <= 2, sent


@pytest.mark.asyncio
async def test_ctrl_c_after_a_removal_leaves_a_note_of_it(tmp_path: Path) -> None:
    owner = Owner(tmp_path)
    owner.recovery_key("paper", proven=False)
    answer = owner.service.request_signed

    async def stopped(method: str, path: str, **kwargs: Any) -> Any:
        if method == "POST":
            raise KeyboardInterrupt
        return await answer(method, path, **kwargs)

    owner.service.request_signed = stopped
    with pytest.raises(KeyboardInterrupt) as caught:
        await owner.rotate(ask=owner.answering(False))

    (note,) = done_before(caught.value)
    assert note.startswith('The vault recovery key "paper" (id ') and "was already removed" in note


@pytest.mark.asyncio
@pytest.mark.parametrize("asked_again", [False, True], ids=["it has the vault key", "a yes to it"])
async def test_another_key_that_stays_after_a_no_is_named_once_nobody_was_asked(
    tmp_path: Path, asked_again: bool,
) -> None:
    owner = Owner(tmp_path)
    key = owner.recovery_key("paper", proven=False)
    asked: list[Any] = []

    def ask(question: Any) -> bool:
        asked.append(question)
        if len(asked) == 1:
            owner.list_another_under(key)
            if asked_again:
                owner.service.answer["escrow"][0]["grant_proof"] = None
            return False
        return True

    result = await owner.rotate(ask=ask)

    assert len(asked) == (2 if asked_again else 1)
    assert (another_stays(key) in result.get("recovery_key_change_notes", ())) is not asked_again
    assert [method for method, _ in owner.service.requests()] == ["POST"]
