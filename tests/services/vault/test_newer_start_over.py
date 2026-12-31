"""Starting over with a personal vault of the newer format that an earlier identity signed."""

from __future__ import annotations

import base64
import uuid
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from servonaut.services.format2_switch import Format2Switch
from servonaut.services.vault import crypto, format2_state, onboarding, removal
from servonaut.services.vault.chain import OwnIdentity, VaultRefused
from servonaut.services.vault.crypto import UnknownSignerError
from servonaut.services.vault.errors import StartOverRefused, VaultUserError
from servonaut.services.vault.format2_state import RotationOwed
from servonaut.services.vault.formats import TWO
from servonaut.services.vault.items import VaultItemService
from servonaut.services.vault.start_over import CONFIRM_PHRASE, is_closed, offer

from tests.format2_position import SWITCHED_ON
from tests.test_cli_vault_start_over import Service, marker, one_object, run  # noqa: F401 - marker is a fixture
from tests.services.vault.test_newer_vault import ALICE, client, personal
from tests.services.vault.test_start_over_removal import (
    EARLIER_ID, ENC_SECRET, IDENTITY_ID, OTHER_ID, SCOPE, SEED, USER, VAULT_ID, World, locked_vault, status_of,
    version_record,
)

ON = Format2Switch(True)
ME = OwnIdentity(IDENTITY_ID, USER, SEED, ENC_SECRET)
EARLIER = OwnIdentity(EARLIER_ID, USER, b"s" * 32, b"e" * 32)
KEY_ID = "55555555-5555-4555-8555-555555555555"


def b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def newer_vault(creator: OwnIdentity = EARLIER, **changes):
    """A vault whose only version *creator* signed; without ``record_hash`` the service sends none."""
    made = TWO.new_version(vault_id=VAULT_ID, scope=SCOPE, creator=creator)
    record = dict(made.record)
    record.setdefault("creator_identity_id", creator.identity_id)
    record.setdefault("record_hash", b64(made.facts.record_hash))
    vault = locked_vault(versions=[record], format=2)
    vault.update(changes)
    return vault, made


def granted_to_me(**changes):
    vault, made = newer_vault(**changes)
    vault["my_grant"] = TWO.seal_grant(made.vault_key, made.facts, ME.with_keys, ME)
    vault["my_grant"].setdefault("version", 1)
    return vault


def world_of(tmp_path: Path, vault=None, **preview) -> World:
    world = World(tmp_path, newer_vault()[0] if vault is None else vault, **preview)
    world.service.vaults._switch = ON
    world.service.known_head = world.state.known_head
    return world


def keys_listed(*labels: str) -> list[dict]:
    return [{"escrow_id": KEY_ID, "label": label, "kem_public_key": "public", "revoked_at": None}
            for label in labels]


def word(world: World, **changes):
    return world.answers(typed_name=CONFIRM_PHRASE, **changes)


async def refused(world: World, code: str, **answers) -> None:
    with pytest.raises(StartOverRefused) as caught:
        await world.flow.start(word(world, **answers))
    assert caught.value.code == code, str(caught.value)
    assert world.posted == []


@pytest.mark.asyncio
async def test_a_vault_nobody_here_can_open_is_reviewed_as_unchecked_and_removed(tmp_path):
    world = world_of(tmp_path)

    review = await world.flow.review(VAULT_ID, [])
    assert (review.newer, review.confirm_word, review.give_up, review.recovery_keys) == (True, CONFIRM_PHRASE, (), ())
    assert review.to_dict()["checked"] is False and "recovery_keys" not in review.to_dict()

    result = await world.flow.start(word(world))

    [body] = world.posted
    head = base64.b64decode(world.vault["versions"][-1]["record_hash"])
    assert crypto.verify(
        crypto.public_from_seed(SEED), crypto.discard_message(VAULT_ID, 1, head, IDENTITY_ID, False),
        base64.b64decode(body["signature"]))
    assert result.outcome == "removed" and world.state.was_discarded(VAULT_ID)


@pytest.mark.asyncio
@pytest.mark.parametrize("access", [None, {"state": "locked_out", "escrow_ids": []}], ids=["silent", "locked-out"])
async def test_a_vault_this_identity_signed_is_never_removed(tmp_path, access):
    vault, _made = newer_vault(ME, access_recovery=access or {"state": "locked_out", "escrow_ids": []})
    world = world_of(tmp_path, vault)

    await refused(world, "vault_still_openable")


@pytest.mark.asyncio
@pytest.mark.parametrize("break_it", [
    lambda row: row.update(record_hash=b64(bytes(32))),
    lambda row: row.update(prev_hash=b64(b"x" * 32)),
    lambda row: row.update(version=2),
    lambda row: row.update(key_commitment=b64(b"c" * 32)),
], ids=["hash", "link", "number", "commitment"])
async def test_a_chain_that_does_not_fit_together_is_not_removed(tmp_path, break_it):
    world = world_of(tmp_path)
    break_it(world.vault["versions"][0])

    await refused(world, "vault_unverified")


@pytest.mark.asyncio
async def test_a_stored_head_has_to_fit(tmp_path):
    world = world_of(tmp_path)
    head = base64.b64decode(world.vault["versions"][-1]["record_hash"])

    world.state.update(lambda state: state.update(
        vault_heads_v2={VAULT_ID: {"version": 1, "record_hash": head.hex(), "format": 2}}))
    assert (await world.flow.review(VAULT_ID, [])).newer

    for stored in ({"version": 1, "record_hash": "ab" * 32, "format": 2},
                   {"version": 2, "record_hash": head.hex(), "format": 2}):
        world.state.update(lambda state: state.update(vault_heads_v2={VAULT_ID: stored}))
        await refused(world, "vault_unverified")


@pytest.mark.asyncio
async def test_a_preview_of_another_record_stops(tmp_path):
    world = world_of(tmp_path, record_hash=b64(b"o" * 32))

    await refused(world, "version_conflict")


@pytest.mark.asyncio
@pytest.mark.parametrize("access", [None, {"state": "locked_out", "escrow_ids": []}], ids=["silent", "locked-out"])
async def test_a_newer_vault_whose_key_is_held_here_is_never_removed(tmp_path, access):
    vault = granted_to_me(access_recovery=access or {"state": "locked_out", "escrow_ids": []})
    world = world_of(tmp_path, vault)

    with pytest.raises(StartOverRefused, match="cannot use it. Update Servonaut") as caught:
        await world.flow.review(VAULT_ID, [])
    assert caught.value.code == "vault_key_held" and str(caught.value).startswith("nothing was removed")

    await refused(world, "vault_key_held", give_up=("recovered",), gives_up=True)


@pytest.mark.asyncio
async def test_a_key_the_access_answer_alone_names_is_asked_about(tmp_path):
    vault, _made = newer_vault(access_recovery={"state": "escrow", "escrow_ids": [KEY_ID]})

    review = await world_of(tmp_path, vault).flow.review(VAULT_ID, [])

    assert [row[0] for row in review.recovery_keys] == [KEY_ID] and review.give_up == ("recovery_key",)


@pytest.mark.asyncio
async def test_a_key_that_is_counted_but_cannot_be_named_stops_the_review(tmp_path):
    world = world_of(tmp_path, blocked_by="recovery_key_exists", escrow_ids=[])

    with pytest.raises(StartOverRefused) as caught:
        await world.flow.review(VAULT_ID, [])

    assert caught.value.code == "unreadable_answer"


@pytest.mark.asyncio
async def test_the_key_of_a_recovery_started_here_is_asked_about(tmp_path):
    world = world_of(tmp_path)
    world.state.owe_rotation(RotationOwed(VAULT_ID, 1, KEY_ID, bytes(32), USER))

    review = await world.flow.review(VAULT_ID, [])

    assert review.recovery_started and review.give_up == ("recovery_key",)
    assert [row[0] for row in review.recovery_keys] == [KEY_ID]


@pytest.mark.asyncio
@pytest.mark.parametrize("newer", [True, False], ids=["newer", "older"])
async def test_a_later_unsigned_version_does_not_make_my_own_vault_removable(tmp_path, newer):
    if newer:
        vault, made = newer_vault(ME)
        second = TWO.new_version(
            vault_id=VAULT_ID, scope=SCOPE, creator=EARLIER, previous=made.facts, previous_key=made.vault_key)
        later = {"creator_identity_id": EARLIER_ID, "record_hash": b64(second.facts.record_hash), **second.record}
    else:
        first, head = version_record(1, bytes(32), IDENTITY_ID)
        vault = locked_vault(versions=[first])
        later, _hash = version_record(2, head, EARLIER_ID)
    vault.update(current_version=2, versions=[*vault["versions"], later])
    world = world_of(tmp_path, vault) if newer else World(tmp_path, vault)

    with pytest.raises(StartOverRefused) as caught:
        await world.flow.review(VAULT_ID, [])

    assert caught.value.code == "vault_still_openable"


@pytest.mark.asyncio
async def test_every_recovery_key_has_to_be_answered_for(tmp_path):
    vault, _made = newer_vault(escrow=keys_listed("paper"))
    other = "66666666-6666-4666-8666-666666666666"  # leak-guard:allow, an invented id
    gone = "77777777-7777-4777-8777-777777777777"  # leak-guard:allow, an invented id
    removed = {"escrow_id": gone, "label": "gone", "revoked_at": "2026-01-01"}
    vault["escrow"].append(removed)
    world = world_of(tmp_path, vault, escrow_ids=[KEY_ID, other])

    review = await world.flow.review(VAULT_ID, [])
    assert [row[0] for row in review.recovery_keys] == [KEY_ID, other]
    answers = {"give_up": ("recovery_key",), "gives_up": True, "recovery_key_labels": ("paper",)}

    await refused(world, "recovery_key_exists", **answers)
    await refused(world, "recovery_key_exists", lost_keys=review.recovery_keys[:1], **answers)

    await world.flow.start(word(world, lost_keys=review.recovery_keys, **answers))
    assert world.posted[0]["recovery_key_lost"] is True


@pytest.mark.asyncio
async def test_a_relabelled_key_is_asked_about_again(tmp_path):
    vault, _made = newer_vault(escrow=keys_listed("paper"))
    world = world_of(tmp_path, vault)
    review = await world.flow.review(VAULT_ID, [])
    vault["escrow"][0]["kem_public_key"] = "another"

    await refused(world, "recovery_key_exists", give_up=("recovery_key",), gives_up=True,
                  recovery_key_labels=("paper",), lost_keys=review.recovery_keys)


@pytest.mark.asyncio
async def test_a_lost_answer_is_believed_only_at_the_next_start(tmp_path, monkeypatch):
    world = world_of(tmp_path)

    async def lost(method, path, **kwargs):
        if method == "GET":
            return world.preview
        world.gone = True
        raise ConnectionError("no answer")

    world.api.request_signed = AsyncMock(side_effect=lost)
    kept: list = []
    world.service.forget_removed_vault = lambda vault_id, user_id, **given: (
        kept.append(given.get("keep_records", False)),
        None if given.get("keep_records") else world.state.forget_vault(vault_id))

    assert (await world.flow.start(word(world))).outcome == "removed"
    assert kept == [True] and not world.state.was_discarded(VAULT_ID)
    assert removal.seen_gone_in_this_run(world.state.start_over_note(USER))
    assert await world.flow.finish_pending() is None and kept == [True]

    monkeypatch.setattr(removal, "_RUN", "the next start")
    assert await world.flow.finish_pending() is None
    assert world.state.was_discarded(VAULT_ID) and world.state.start_over_note(USER) is None


@pytest.mark.asyncio
async def test_a_vault_that_is_back_at_the_next_start_stays_on_record(tmp_path, monkeypatch):
    world = world_of(tmp_path)
    world.state.update(lambda state: state.update(start_over_pending={str(USER): {
        "user_id": USER, "vault_id": VAULT_ID, "version": 1, "record_hash": "x", "newer": True,
        "seen_gone": "an earlier start", "sent_at": 1, "last_sent_at": 1}}))

    assert await world.flow.finish_pending() is None

    assert not world.state.was_discarded(VAULT_ID) and world.state.start_over_note(USER) is None


@pytest.mark.asyncio
@pytest.mark.parametrize("switch", [ON, Format2Switch(False)], ids=["on", "off"])
async def test_a_removed_vault_is_asked_nothing(tmp_path, switch):
    world = world_of(tmp_path)
    vaults = world.service.vaults
    vaults._switch = switch
    del vaults.fetch_vault  # the real one
    world.state.forget_vault(VAULT_ID)
    items = VaultItemService(world.api, vaults)

    calls = (
        lambda: vaults.fetch_vault(VAULT_ID),
        lambda: vaults._signed("POST", f"/api/v1/vaults/{VAULT_ID}/rotate", {}),
        lambda: vaults._signed("GET", f"/api/v1/vaults/{VAULT_ID}/exposures?limit=1"),
        lambda: vaults.discard_preview(VAULT_ID),
        lambda: items._signed("GET", f"/api/v1/vaults/{VAULT_ID}/items"),
    )
    for call in calls:
        with pytest.raises(VaultRefused) as caught:
            await call()
        assert caught.value.code == "vault_discarded"
        # Nothing was answered, so there is nothing to contradict.
        assert not isinstance(caught.value, crypto.IntegrityError)
    with pytest.raises(VaultRefused) as shown:  # an answer in hand that shows it again
        vaults.verify_vault(world.vault)
    assert shown.value.code == "vault_removed"
    world.api.request_signed.assert_not_awaited()


def test_nothing_kept_per_vault_is_left(tmp_path):
    world = world_of(tmp_path)
    world.state.update(lambda state: state.update(
        {key: {VAULT_ID: {}, OTHER_ID: {}} for key in format2_state._PER_VAULT}))

    world.state.forget_vault(VAULT_ID)

    left = world.state.load()
    assert all(VAULT_ID not in left.get(key, {}) for key in format2_state._PER_VAULT)


@pytest.mark.asyncio
async def test_a_removed_id_is_not_taken_for_the_new_vault(tmp_path):
    world = world_of(tmp_path)
    world.gone = True
    world.service.create_vault = AsyncMock(return_value={"vault_id": VAULT_ID})

    result = await world.flow.add_new_vault(removal.StartOverFlow._result(VAULT_ID, "removed", None))

    assert result.new_vault == "failed" and "removed vault" in result.new_vault_error


@pytest.mark.asyncio
async def test_an_account_that_used_the_newer_format_gets_no_older_personal_vault(tmp_path):
    world = world_of(tmp_path)
    vaults = world.service.vaults
    world.state.note_newer_account(USER)
    world.service.store.identity.fingerprint = "ab" * 32

    with pytest.raises(VaultUserError, match="used the new vault format"):
        await vaults.create_personal("Personal", world.service.store.identity)

    world.api.request_signed.assert_not_awaited()


@pytest.mark.asyncio
async def test_the_review_says_when_the_new_vault_cannot_be_made(tmp_path):
    world = world_of(tmp_path)
    world.state.note_newer_account(USER)
    world.api.get = AsyncMock(return_value={"settings": {"format2": {"upgrades_enabled": False}}})

    review = await world.flow.review(VAULT_ID, [])

    assert (review.can_create_new_vault, review.new_vault_blocker) == (False, "newer_unavailable")


@pytest.mark.parametrize("switch, closed", [(ON, False), (Format2Switch(False), True)], ids=["on", "off"])
def test_what_the_service_says_about_access_does_not_close_a_newer_vault(switch, closed):
    row = {**locked_vault(format=2), "my_grant": {"version": 1}}

    assert is_closed(row, switch) is closed
    assert offer(row, status_of(), switch).kind == "not_offered"


def test_a_newer_vault_without_a_grant_is_offered_as_the_list_says():
    assert offer(locked_vault(format=2), status_of(), ON).kind == "start_over"


def test_the_printed_key_of_a_newer_vault_is_named_by_its_start():
    vault = locked_vault(format=2, access_recovery={"state": "escrow", "escrow_ids": [KEY_ID]})

    step = onboarding.problem_step("keep_vault_recovery_key", vault)

    assert "SVTR2-" in step.message and "SVTR1-" not in step.message


# The limit the words about a printed key state. The day a personal vault can be
# read across an identity reset, this test changes, and so must those words.
def test_after_a_reset_a_newer_personal_vault_cannot_be_verified(tmp_path):
    later = type(ALICE)(str(uuid.uuid4()), ALICE.user_id, b"z" * 32, b"y" * 32)

    with pytest.raises(UnknownSignerError, match="not pinned") as caught:
        client(tmp_path, me=later).verify_vault(personal(ALICE))

    # Not a question about somebody's identity that a person could answer with an approval.
    assert type(caught.value) is UnknownSignerError


@pytest.mark.parametrize("newer", [True, False], ids=["newer", "older"])
@pytest.mark.parametrize("argv", [(), ("--dry-run",), ("--json",), ("--dry-run", "--json")],
                         ids=["plain", "dry-run", "json", "dry-run-json"])
def test_an_open_vault_has_nothing_to_start_over(tmp_path, monkeypatch, capsys, argv, newer):
    if newer and not SWITCHED_ON:
        pytest.skip("an app that does not read the newer format says to update instead")
    if newer:
        row = granted_to_me(creator=ME, access_recovery=None)
        world = world_of(tmp_path, row)
    else:
        first, _head = version_record(1, bytes(32), IDENTITY_ID)
        row = locked_vault(versions=[first], access_recovery=None, my_grant={"version": 1})
        world = World(tmp_path, row)
    service = Service()

    async def review(vault_id, *, servers=()):
        return await world.flow.review(vault_id, servers)

    service.start_over_review = review

    status, out, err = run(service, monkeypatch, capsys, *argv, typed=f"{CONFIRM_PHRASE}\n")

    said = " ".join((out + err).split())
    assert status == 1, said  # the same for both formats
    assert "does not say" not in said and "pdate Servonaut" not in said, said
    if "--json" in argv:
        assert one_object(out)["code"] == "vault_still_openable"
    else:
        assert "opens with your vault identity. There is nothing to start over." in said, said
    assert service.confirmations == [] and world.posted == []
