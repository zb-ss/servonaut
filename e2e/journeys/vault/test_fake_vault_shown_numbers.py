"""A yes to a safety number covers what was shown, on every path that asks."""

from __future__ import annotations

import base64
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from e2e.harness.fake_cloud import vault_wire as wire
from e2e.harness.fake_cloud.routes_vault_format2 import signed_keys_record
from e2e.journeys.vault.test_fake_vault_first_recipients import THIRD, computer, join, shared
from e2e.journeys.vault.test_fake_vault_format2 import MEMBER, OWNER, World
from servonaut.services.api_client import APIError
from servonaut.services.format2_switch import Format2Switch
from servonaut.services.vault import crypto, safety_numbers
from servonaut.services.vault.chain import VaultRefused
from servonaut.services.vault.grant_processor import GrantProcessor
from servonaut.services.vault.identity_review import IdentityReview, RunAnswers
from servonaut.services.vault.items import VaultItemService
from servonaut.services.vault.local_state import VaultLocalState
from servonaut.services.vault.roster_pins import RosterPins
from servonaut.services.vault.rotation import RotationService
from servonaut.services.vault.team_vault_client import TeamVaultClient
from tests.format2_position import only_on

pytestmark = [pytest.mark.e2e_pr, only_on("the numbers that cover the published keys")]

FORMATS = pytest.mark.parametrize("vault_format", [1, 2])
GRANT_RUN, KEY_CHANGE = "grant run", "key change"
PATHS = pytest.mark.parametrize("path", [GRANT_RUN, KEY_CHANGE])


async def waiting_member(fake_cloud: Any, vault_format: int) -> tuple[World, str, Any]:
    """A team whose third member has published keys and waits for an approval."""
    world = World(fake_cloud)
    vault_id, here = await shared(world, vault_format)
    join(world, vault_id, status="awaiting_approval")
    if vault_format == 1:
        world.publish(THIRD)
    return world, vault_id, here


def replace_keys(world: World, user_id: int = THIRD) -> None:
    """The service lists another, validly signed keys record for the same identity."""
    identity = world.identity(user_id)
    signing_seed, _encryption_secret = world.cloud._fixture_keys[user_id]
    world.cloud._keys_records[identity["identity_id"]] = signed_keys_record(
        identity["identity_id"], user_id, signing_seed, os.urandom(32), bytes.fromhex(identity["fingerprint"]))


def numbers_of(world: World, user_id: int) -> tuple[str, str]:
    fingerprint = bytes.fromhex(world.identity(user_id)["fingerprint"])
    return (
        safety_numbers.crypto_v2.safety_number(fingerprint, world.keys_fp(user_id)),
        crypto.safety_number(fingerprint),
    )


class Asked:
    """Answers each question in turn and keeps what it showed."""

    def __init__(self, *answers: bool, before: Any = None) -> None:
        self.answers = list(answers)
        self.before = before
        self.numbers: list[str] = []

    def __call__(self, entry: Any, number: str, changed: bool) -> bool:
        self.numbers.append(str(number))
        if self.before is not None and len(self.numbers) == 1:
            self.before()
        return self.answers.pop(0) if self.answers else False


def sent(here: Any) -> list[dict[str, Any]]:
    """The approvals this computer sent."""
    return here.approvals


def recording(here: Any) -> Any:
    here.approvals = []
    send = here.api.request_signed

    async def noting(method: str, path: str, **more: Any) -> Any:
        if path.endswith("/approve"):
            here.approvals.append(more.get("json"))
        return await send(method, path, **more)

    here.api.request_signed = noting
    return here


async def run(path: str, here: Any, vault_id: str, approval: Any) -> Any:
    if path == GRANT_RUN:
        return await GrantProcessor(here.vaults).process_auto_grants(
            await here.vaults.get_vault(vault_id), approval=approval)
    return await here.rotation.rotate(vault_id, approval=approval)


def pinned_identity(here: Any, world: World) -> bool:
    fingerprint = world.identity(THIRD)["fingerprint"]
    return f"{THIRD}:{fingerprint}" in here.vaults._state.load().get("identity_pins", {})


def pinned_keys(here: Any, world: World, user_id: int = THIRD) -> bytes | None:
    return here.vaults._state.pinned_keys(user_id, bytes.fromhex(world.identity(user_id)["fingerprint"]))


def signed_pair(world: World, vault_id: str, body: dict[str, Any], user_id: int = THIRD) -> bool:
    identity = world.identity(user_id)
    message = wire.approval_message(
        vault_id, user_id, identity["identity_id"], bytes.fromhex(identity["fingerprint"]),
        world.keys_fp(user_id), world.identity(OWNER)["identity_id"])
    return crypto.verify(
        base64.b64decode(world.identity(OWNER)["sig_public_key"]), message,
        base64.b64decode(body["approval_signature"]))


@FORMATS
@PATHS
@pytest.mark.asyncio
async def test_a_yes_pins_and_sends_the_pair_that_was_shown(fake_cloud, path, vault_format):
    world, vault_id, here = await waiting_member(fake_cloud, vault_format)
    shown, older = numbers_of(world, THIRD)
    asked = Asked(True)

    await run(path, recording(here), vault_id, asked)

    assert asked.numbers == [shown] and shown != older
    [body] = sent(here)
    assert body["keys_fingerprint"] == world.keys_fp(THIRD).hex()
    assert signed_pair(world, vault_id, body)
    assert pinned_identity(here, world) and pinned_keys(here, world) == world.keys_fp(THIRD)


@FORMATS
@PATHS
@pytest.mark.asyncio
async def test_keys_replaced_during_the_question_are_neither_sent_nor_pinned(fake_cloud, path, vault_format):
    """The read before the question pinned the keys that were then shown; others can only stop the vault."""
    world, vault_id, here = await waiting_member(fake_cloud, vault_format)
    first, _older = numbers_of(world, THIRD)
    shown_keys = world.keys_fp(THIRD)
    asked = Asked(True, True, before=lambda: replace_keys(world))

    try:
        await run(path, recording(here), vault_id, asked)
    except VaultRefused as exc:
        assert exc.code == "keys_changed"

    assert asked.numbers == [first]
    assert sent(here) == []
    assert pinned_keys(here, world) == shown_keys
    with pytest.raises(VaultRefused, match="keys_changed|keys"):
        await here.vaults.get_vault(vault_id)


@FORMATS
@pytest.mark.asyncio
async def test_a_no_keeps_nothing(fake_cloud, vault_format):
    world, vault_id, here = await waiting_member(fake_cloud, vault_format)

    result = await run(GRANT_RUN, recording(here), vault_id, Asked(False))

    assert [row["safety_number"] for row in result["pending_confirmation"]] == [numbers_of(world, THIRD)[0]]
    assert sent(here) == []


@FORMATS
@PATHS
@pytest.mark.asyncio
async def test_keys_that_do_not_check_out_ask_nothing(fake_cloud, path, vault_format):
    world, vault_id, here = await waiting_member(fake_cloud, vault_format)
    record = world.cloud._keys_records[world.identity(THIRD)["identity_id"]]
    record["signature"] = base64.b64encode(bytes(64)).decode()
    asked = Asked(True)

    try:
        result = await run(path, recording(here), vault_id, asked)
    except Exception as exc:  # a vault of the newer format may stop, as it did before
        result = exc

    assert asked.numbers == [] and sent(here) == []
    assert pinned_keys(here, world) is None
    if path == GRANT_RUN and not isinstance(result, Exception):
        [row] = result["pending_confirmation"]
        assert row["safety_number"] == "" and row["reason"]


@pytest.mark.asyncio
async def test_without_the_algorithms_the_identity_alone_is_approved(fake_cloud, monkeypatch):
    world, vault_id, here = await waiting_member(fake_cloud, 1)
    monkeypatch.setattr(Format2Switch, "usable", lambda _self: False)
    asked = Asked(True)

    await run(GRANT_RUN, recording(here), vault_id, asked)

    assert asked.numbers == [numbers_of(world, THIRD)[1]]
    [body] = sent(here)
    assert "keys_fingerprint" not in body
    assert pinned_identity(here, world) and pinned_keys(here, world) is None


@PATHS
@pytest.mark.asyncio
async def test_an_earlier_approval_is_not_asked_again_once_keys_are_published(fake_cloud, path):
    world = World(fake_cloud)
    vault_id, here = await shared(world, 1)
    join(world, vault_id, status="awaiting_approval")
    await run(GRANT_RUN, recording(here), vault_id, Asked(True))
    [body] = sent(here)
    assert "keys_fingerprint" not in body
    world.publish(THIRD)
    asked = Asked(True)

    await run(path, here, vault_id, asked)

    assert asked.numbers == []
    entry = next(row for row in (await here.vaults.get_vault(vault_id))["roster"] if row["user_id"] == THIRD)
    assert here.vaults.approved_by_me(vault_id, entry, bytes.fromhex(world.identity(THIRD)["fingerprint"]))


async def changed_member(fake_cloud: Any) -> tuple[World, str, Any, Any]:
    """A member who set up a new identity, with published keys, seen by this computer."""
    world = World(fake_cloud)
    vault_id, here = await shared(world, 1)
    await here.vaults.get_vault(vault_id)  # the first identity is pinned
    vault = world.cloud._vaults[vault_id]
    vault["grants"].pop(MEMBER, None)
    world.cloud._identities.pop(MEMBER)
    world.cloud.seed_identity(MEMBER)
    world.publish(MEMBER)
    new = world.identity(MEMBER)
    for entry in vault["roster"]:
        if entry["user_id"] == MEMBER:
            entry.update(identity_id=new["identity_id"], fingerprint=new["fingerprint"],
                         identity=world.cloud._public_identity(new), status="awaiting_grant",
                         grant_status="awaiting_grant")
    return world, vault_id, here, new


async def review(here: Any, vault_id: str, approval: Any) -> dict[str, Any]:
    vault = await here.vaults.get_vault(vault_id)
    pending = here.vaults.pending_identities(vault)
    return await IdentityReview(here.vaults).review(vault, pending, approval)


@PATHS
@pytest.mark.asyncio
async def test_a_changed_identity_is_asked_about_again_when_its_keys_are_replaced(fake_cloud, path):
    world, vault_id, here, new = await changed_member(fake_cloud)
    first, _older = numbers_of(world, MEMBER)
    asked = Asked(True, False, before=lambda: replace_keys(world, MEMBER))

    await run(path, recording(here), vault_id, asked)

    assert asked.numbers == [first, numbers_of(world, MEMBER)[0]]
    assert sent(here) == []
    assert pinned_keys(here, world, MEMBER) is None
    assert f"{MEMBER}:{new['fingerprint']}" not in here.vaults._state.load()["identity_pins"]


@pytest.mark.asyncio
async def test_an_approved_identity_has_its_keys_pinned_with_it(fake_cloud):
    world, vault_id, here, _new = await changed_member(fake_cloud)
    shown, _older = numbers_of(world, MEMBER)
    asked: list[str] = []

    result = await review(here, vault_id, lambda _request, number, _changed: asked.append(str(number)) or True)

    assert asked == [shown]
    assert [row["user_id"] for row in result["approved"]] == [MEMBER]
    assert pinned_keys(here, world, MEMBER) == world.keys_fp(MEMBER)
    replace_keys(world, MEMBER)
    with pytest.raises(Exception, match="keys_changed|keys"):
        await here.vaults.get_vault(vault_id)


@pytest.mark.asyncio
async def test_a_review_asks_again_about_keys_replaced_meanwhile(fake_cloud):
    world, vault_id, here, new = await changed_member(fake_cloud)
    first, _older = numbers_of(world, MEMBER)
    asked: list[str] = []

    def approval(_request: Any, number: str, _changed: bool) -> bool:
        asked.append(str(number))
        if len(asked) == 1:
            replace_keys(world, MEMBER)
            return True
        return False

    result = await review(here, vault_id, approval)

    assert asked == [first, numbers_of(world, MEMBER)[0]]
    assert result["approved"] == []
    assert pinned_keys(here, world, MEMBER) is None
    assert f"{MEMBER}:{new['fingerprint']}" not in here.vaults._state.load()["identity_pins"]


def test_a_no_is_kept_for_that_number_only():
    answers = RunAnswers()
    answers.record("vault", THIRD, "identity", "one", False)
    assert answers.asked(THIRD, "identity", "one")
    assert not answers.asked(THIRD, "identity", "two")


def refused_once(world: World, here: Any) -> Any:
    """The service holds other keys at the moment of the first approval, and these again after it."""
    identity_id = world.identity(THIRD)["identity_id"]
    send = here.api.request_signed
    refused: list[int] = []

    async def meanwhile(method: str, path: str, **more: Any) -> Any:
        if not path.endswith("/approve") or refused:
            return await send(method, path, **more)
        kept = world.cloud._keys_records[identity_id]
        replace_keys(world)
        try:
            return await send(method, path, **more)
        finally:
            refused.append(1)
            world.cloud._keys_records[identity_id] = kept

    here.api.request_signed = meanwhile
    return here


@FORMATS
@PATHS
@pytest.mark.asyncio
async def test_an_approval_refused_for_changed_keys_is_read_again_and_asked_anew(fake_cloud, path, vault_format):
    world, vault_id, here = await waiting_member(fake_cloud, vault_format)
    shown, _older = numbers_of(world, THIRD)
    asked = Asked(True, True)

    await run(path, refused_once(world, recording(here)), vault_id, asked)

    assert asked.numbers == [shown, shown]
    assert len(sent(here)) == 2
    assert world.cloud._vaults[vault_id]["approvals"][THIRD]["keys_fingerprint"] == world.keys_fp(THIRD).hex()


@pytest.mark.asyncio
async def test_a_yes_to_a_changed_identity_pins_its_keys_before_anything_is_sent(fake_cloud):
    world, vault_id, here, _new = await changed_member(fake_cloud)
    recording(here)
    send = here.api.request_signed
    pinned: list[bytes | None] = []

    async def noting(method: str, path: str, **more: Any) -> Any:
        if path.endswith("/approve"):
            pinned.append(pinned_keys(here, world, MEMBER))
        return await send(method, path, **more)

    here.api.request_signed = noting

    await run(GRANT_RUN, here, vault_id, Asked(True))

    assert pinned == [world.keys_fp(MEMBER)]


@pytest.mark.asyncio
async def test_a_changed_identity_with_a_wrong_record_waits_with_the_reason(fake_cloud):
    world, vault_id, here, new = await changed_member(fake_cloud)
    world.cloud._keys_records[new["identity_id"]]["signature"] = base64.b64encode(bytes(64)).decode()
    asked = Asked(True)

    result = await run(GRANT_RUN, recording(here), vault_id, asked)

    [row] = result["pending_confirmation"]
    assert row["safety_number"] == "" and row["reason"]
    assert asked.numbers == [] and sent(here) == []


def second_admin(world: World, vault_id: str) -> Any:
    """Another admin of the team at their own computer, running an app without the newer format."""
    world.cloud.set_member_role(vault_id, MEMBER, "admin")
    identity = world.identity(MEMBER)
    signing_seed, encryption_secret = world.cloud._fixture_keys[MEMBER]
    local = SimpleNamespace(
        identity_id=identity["identity_id"], user_id=MEMBER, signing_seed=signing_seed,
        encryption_secret_key=encryption_secret, fingerprint=identity["fingerprint"], device=None)
    state = VaultLocalState(Path.home() / "second" / "state.json")
    pins = RosterPins(
        lambda: state.load().get("identity_pins", {}),
        update=lambda change: state.update(lambda data: change(data.setdefault("identity_pins", {}))))

    class Api:
        format2 = Format2Switch(False)

        async def request_signed(self, method: str, path: str, *, json: dict, device: Any) -> dict:
            signed_in = world.cloud._user_id
            world.cloud._user_id = lambda: MEMBER  # the service takes the caller from the sign-in
            try:
                response = world.call(
                    method, path, None if method == "GET" else json, header=None, persona=world.member)
            finally:
                world.cloud._user_id = signed_in
            answer = response.json()
            if response.status_code >= 400:
                error = answer["error"]
                raise APIError(code=error["code"], message="refused", status=response.status_code,
                               details=error.get("details"))
            return answer

    api = Api()
    vaults = TeamVaultClient(api, SimpleNamespace(identity=local, signer=lambda: None), pins, state)
    return SimpleNamespace(vaults=vaults, api=api, rotation=RotationService(vaults, VaultItemService(api, vaults)))


def waiting_as(world: World, vault_id: str, status: str) -> None:
    """The third member has no key and is listed with *status*."""
    vault = world.cloud._vaults[vault_id]
    vault["grants"].pop(THIRD, None)
    for entry in vault["roster"]:
        if entry["user_id"] == THIRD:
            entry.update(status=status, grant_status=status)


WAITING = pytest.mark.parametrize("status", ["awaiting_approval", "identity_changed"])


@WAITING
@pytest.mark.asyncio
async def test_an_approval_with_the_pair_counts_for_an_app_without_the_newer_format(fake_cloud, status):
    """The service holds the approval; another admin, the format off, can then hand over the key."""
    world, vault_id, here = await waiting_member(fake_cloud, 1)
    await run(GRANT_RUN, recording(here), vault_id, Asked(True))
    assert sent(here)[0]["keys_fingerprint"] == world.keys_fp(THIRD).hex()
    waiting_as(world, vault_id, status)
    there = recording(second_admin(world, vault_id))
    listed = next(row for row in (await there.vaults.get_vault(vault_id))["roster"] if row["user_id"] == THIRD)
    assert listed["status"] == status and listed["approval"]["keys_fingerprint"] == world.keys_fp(THIRD).hex()
    asked = Asked(True)

    result = await run(GRANT_RUN, there, vault_id, asked)

    # It asks a person of its own, with the number it knows, and sends its own approval.
    assert asked.numbers == [numbers_of(world, THIRD)[1]]
    assert ["keys_fingerprint" in body for body in sent(there)] == [False]
    assert [row["recipient_user_id"] for row in result["accepted"]] == [THIRD]
    stored = world.cloud._vaults[vault_id]["approvals"][THIRD]
    assert stored["keys_fingerprint"] == world.keys_fp(THIRD).hex()  # the pair is kept


@WAITING
@pytest.mark.asyncio
async def test_the_service_takes_no_key_for_a_member_nobody_approved(fake_cloud, status):
    world, vault_id, _here = await waiting_member(fake_cloud, 1)
    waiting_as(world, vault_id, status)
    grant = {"recipient_user_id": THIRD, "recipient_identity_id": world.identity(THIRD)["identity_id"]}

    answer = world.call("POST", f"/api/v1/vaults/{vault_id}/grants", {"version": 1, "grants": [grant]}, header=None)

    assert answer.status_code == 422 and answer.json()["error"]["details"]["reason"] == "approval_required"
