"""The key change that ends the exception: who gets the new key, what may be removed, what settles it."""
from __future__ import annotations

import base64
from unittest.mock import AsyncMock

import pytest

from tests.format2_position import only_off, only_on
from servonaut.services.vault import crypto
from servonaut.services.vault.chain import VaultRefused
from servonaut.services.vault.grant_processor import GrantProcessor
from servonaut.services.vault.items import VaultItemService
from servonaut.services.vault.local_state import VaultLocalState
from servonaut.services.vault.reported_holder import approval_stands, saved_under
from servonaut.services.vault.rotation import RotationService
from servonaut.services.vault.team_vault_client import VaultKeyChangeDue, VaultStateError
from tests.services.vault import test_reported_holder as base

VAULT_ID = base.VAULT_ID
STRANGER_ID = "99999999-9999-4999-8999-999999999999"  # leak-guard:allow — neutral placeholder id
KIM_ID = "88888888-8888-4888-8888-888888888888"  # leak-guard:allow — neutral placeholder id
STRANGER_SEED = b"s" * 32
NEW_KEY = b"n" * 32


class _Sent(BaseException):
    """Stops the run at the request; an Exception would be read as a lost answer."""


def _stranger(user_id=9, identity_id=STRANGER_ID):
    return base._identity(STRANGER_SEED, b"t" * 32, identity_id, user_id)


def _with_member(vault, status="awaiting_grant", **extra):
    kim = base._identity(b"g" * 32, b"h" * 32, KIM_ID, 3)
    vault["identities"][KIM_ID] = kim
    vault["roster"].append(base._entry(3, "member", kim, status, display_name="Kim", **extra))
    return vault


async def _rotate(computer, vault, item=None, approval=None):
    """Run the key change up to the request; what was about to be sent."""
    client, sent = computer.client, {}

    async def signed(_method, _path, body=None):
        sent.update(body)
        raise _Sent()

    client._signed = signed
    client.get_vault = AsyncMock(return_value=vault)
    items = VaultItemService(None, client)
    rows = [] if item is None else [{key: value for key, value in item.items() if key != "ciphertext"}]
    items.list_items = AsyncMock(return_value={"data": rows, "meta": {}})
    items.get_item = AsyncMock(return_value=item)
    with pytest.raises(_Sent):
        await RotationService(client, items).rotate(VAULT_ID, approval=approval)
    return sent


def _users(sent):
    return sorted(grant["recipient_user_id"] for grant in sent["grants"])


# -- H1: the removal a key change asks for ---------------------------------


@pytest.mark.asyncio
async def test_only_the_removal_of_an_unverified_item_passes_while_the_change_is_due(tmp_path):
    computer, vault = base._Computer(tmp_path), base._vault()
    base._approve(computer, vault)
    computer.client.get_vault = computer.client.fetch_vault = AsyncMock(return_value=vault)
    items = VaultItemService(None, computer.client)
    items._signed = AsyncMock(return_value={})

    with pytest.raises(VaultKeyChangeDue):
        await items.delete_item(VAULT_ID, base.ITEM_ID, 1)
    await items.delete_item(VAULT_ID, base.ITEM_ID, 1, unverified=True)

    assert items._signed.await_count == 1


# -- the note ---------------------------------------------------------------


@pytest.mark.parametrize("field, other", [
    ("version", 2), ("user_id", 4), ("reported_user_id", 3), ("fingerprint", "0" * 64),
])
def test_the_approval_holds_for_exactly_what_was_approved(tmp_path, field, other):
    computer, vault = base._Computer(tmp_path), base._vault()
    base._approve(computer, vault)
    state = VaultLocalState(computer.state_path)
    note = state.reported_grant_note(VAULT_ID)
    state.set_reported_grant_note(VAULT_ID, {**note, field: other})
    computer.local.user_id = note["user_id"]

    verdict = computer.client._judge_reported_grant(vault, 1)

    assert verdict.approved is False


def test_the_note_names_the_signer_of_the_grant_not_what_was_passed_in(tmp_path):
    computer, vault = base._Computer(tmp_path), base._vault()
    base._approve(computer, vault)

    note = computer.note()

    assert (note["identity_id"], note["reported_user_id"], note["user_id"]) == (base.SAM_ID, 2, 1)


def test_the_vault_is_verified_before_the_note_is_written(tmp_path):
    computer, vault = base._Computer(tmp_path), base._vault()
    (pending,) = computer.client.access_blockers(vault)
    vault["versions"][0]["signature"] = base._b64(b"0" * 64)

    with pytest.raises(Exception):
        computer.client.approve_identity(vault, pending)

    assert computer.note() is None


def test_the_note_is_not_another_accounts_business(tmp_path):
    computer, vault = base._Computer(tmp_path), base._vault()
    base._approve(computer, vault)

    computer.local.user_id = 3

    assert computer.client.key_change_due(VAULT_ID) is False
    assert computer.client.key_change_due_ids() == []
    computer.local.user_id = 1
    assert computer.client.key_change_due_ids() == [VAULT_ID]


def test_only_a_newer_version_than_the_approved_one_settles(tmp_path):
    computer, vault = base._Computer(tmp_path), base._vault()
    # This person made the current version, and then lost the grant to it.
    vault["versions"] = [base._version(1, crypto.ZERO_HASH, base.OWNER_ID, base.OWNER_SEED, base.SECRET)]
    base._approve(computer, vault)

    computer.client.verify_vault(vault)

    assert computer.note() is not None


@pytest.mark.asyncio
@pytest.mark.parametrize("damage", [
    {"version": "1"}, {"identity_id": None}, {"reported_user_id": 0}, {"replaced_by": None, "user_id": None},
])
async def test_a_damaged_note_approves_nothing_and_keeps_the_change_due(tmp_path, damage):
    computer, vault = base._Computer(tmp_path), base._vault()
    base._approve(computer, vault)
    state = VaultLocalState(computer.state_path)
    state.set_reported_grant_note(VAULT_ID, {**state.reported_grant_note(VAULT_ID), **damage})

    assert computer.client.key_change_due(VAULT_ID)
    assert computer.client.reported_grant_note(VAULT_ID) == {"damaged": True}
    base._approve(computer, vault)  # asked again, and the note is whole
    assert computer.note()["version"] == 1
    assert computer.client.open_my_grant(vault) == base.SECRET


def test_a_damaged_note_goes_once_the_key_and_the_grant_are_this_persons(tmp_path):
    computer, vault = base._Computer(tmp_path), base._vault()
    VaultLocalState(computer.state_path).set_reported_grant_note(VAULT_ID, {"version": "x"})

    computer.client.verify_vault(vault)
    assert computer.note() == {"damaged": True}

    computer.client.verify_vault(base._changed(vault))
    assert computer.note() is None


@pytest.mark.parametrize("stored", [["x"], "x", {VAULT_ID: "x"}])
def test_an_unreadable_store_never_stops_forgetting_the_vault(tmp_path, stored):
    computer = base._Computer(tmp_path)
    state = VaultLocalState(computer.state_path)
    data = state.load()
    data["reported_grants"] = data["ask_before_access"] = stored
    state._write(data)

    assert state.reported_grant_note(VAULT_ID) == {"damaged": True}
    state.forget_vault(VAULT_ID)
    assert state.reported_grant_note(VAULT_ID) is None and state.ask_before_access(VAULT_ID) is None


def test_forgetting_a_vault_drops_the_note_and_the_mark(tmp_path):
    computer, vault = base._Computer(tmp_path), base._vault()
    base._approve(computer, vault)
    state = VaultLocalState(computer.state_path)
    state.settle_reported_grant("other", 1, state.reported_grant_note("other"))
    state.forget_vault(VAULT_ID)

    assert state.reported_grant_note(VAULT_ID) is None
    state.forget_vault("other")
    assert state.ask_before_access("other") is None


# -- H3: the exclusion rests on what this computer wrote down ---------------


def _no_longer_reported(vault, *, usable):
    sam = {**base.SAM, "grantable": usable}
    return {**vault, "identities": {**vault["identities"], base.SAM_ID: sam},
            "roster": [vault["roster"][0], {**vault["roster"][1], "status": "granted", "identity": sam}]}


@only_off("with format 2 on a report once seen is remembered")
@pytest.mark.asyncio
async def test_the_accepted_report_counts_until_the_key_was_changed(tmp_path):
    computer, vault = base._Computer(tmp_path), base._vault()
    base._approve(computer, vault)
    pins = dict(computer.pins)
    later = _no_longer_reported(vault, usable=True)

    with pytest.raises(VaultStateError, match="run it again|changed"):
        computer.client.open_my_grant(later)

    assert computer.note() is not None and computer.pins == pins


@only_on("a report once seen is remembered, so a later answer without it changes nothing")
@pytest.mark.asyncio
async def test_a_report_the_service_takes_back_is_still_counted(tmp_path):
    computer, vault = base._Computer(tmp_path), base._vault()
    base._approve(computer, vault)
    later = _no_longer_reported(vault, usable=True)

    assert computer.client.open_my_grant(later) == base.SECRET

    assert computer.note() is not None
    with pytest.raises(VaultRefused, match="rotate it first"):
        computer.client.require_may_write(later)


@pytest.mark.asyncio
async def test_the_key_change_seals_to_the_owner_only(tmp_path):
    computer, vault = base._Computer(tmp_path), _with_member(base._vault())
    base._approve(computer, vault)
    asked = []

    sent = await _rotate(computer, vault, approval=lambda *args: asked.append(args) or True)

    assert _users(sent) == [1] and asked == []


@pytest.mark.asyncio
async def test_a_member_let_in_before_waits_too_and_is_named(tmp_path):
    computer = base._Computer(tmp_path)
    vault = _with_member(base._vault())
    computer.client._pins.observe(vault["identities"][KIM_ID])
    base._approve(computer, vault)

    client = computer.client
    client.get_vault = AsyncMock(return_value=vault)
    client._signed = AsyncMock(return_value={})
    items = VaultItemService(None, client)
    items.list_items = AsyncMock(return_value={"data": [], "meta": {}})
    result = await RotationService(client, items).rotate(VAULT_ID)

    assert "Kim" in result["others_wait_note"] and "vault grants process" in result["others_wait_note"]
    assert _users(client._signed.await_args.args[2]) == [1]


@pytest.mark.parametrize("usable", [True, False])
def test_a_reported_identity_is_never_pinned_at_first_sight(tmp_path, usable):
    computer, vault = base._Computer(tmp_path), base._vault()
    sam = {**base.SAM, "grantable": usable}
    vault["identities"][base.SAM_ID] = vault["roster"][1]["identity"] = sam

    computer.client.verify_vault(vault)

    assert "2" not in computer.pins


# -- H2: who is asked afterwards, and about which approvals -----------------


def _after_the_change(tmp_path, **entry):
    computer = base._Computer(tmp_path)
    vault = _with_member(base._vault(), **entry)
    base._approve(computer, vault)
    newer = base._changed(vault)
    computer.client.verify_vault(newer)
    newer["roster"][1]["status"] = "identity_compromised"
    newer["roster"][0]["status"] = "granted"
    computer.client._signed = AsyncMock(return_value={"accepted": []})
    return computer, newer


async def _grant_run(computer, vault, answer=None):
    asked = []

    def approval(entry, _number, _changed):
        asked.append(entry["user_id"])
        return answer

    run = await GrantProcessor(computer.client).process_auto_grants(
        vault, approval=None if answer is None else approval,
    )
    return run, asked


@pytest.mark.asyncio
async def test_after_the_change_nobody_is_let_in_without_a_question(tmp_path):
    computer, vault = _after_the_change(tmp_path)
    computer.client._pins.observe(vault["identities"][KIM_ID])  # let in before

    run, _asked = await _grant_run(computer, vault)
    assert [entry["user_id"] for entry in run["pending_confirmation"]] == [3]
    computer.client._signed.assert_not_awaited()

    run, asked = await _grant_run(computer, vault, answer=True)
    assert asked == [3]
    paths = [call.args[1] for call in computer.client._signed.await_args_list]
    assert paths[0].endswith("/recipients/3/approve") and paths[-1].endswith("/grants")
    # Confirmed once, not asked again.
    _run, asked = await _grant_run(computer, vault, answer=True)
    assert asked == []


KNOWN_GOOD = {"via": "cli", "approver_identity_id": base.OWNER_ID}


@pytest.mark.parametrize("approval, stands", [
    (None, True),
    ({"via": "web", "approver_identity_id": None, "approved_by_user_id": 1}, True),
    (KNOWN_GOOD, True),
    ({"via": "cli", "approver_identity_id": base.SAM_ID}, False),
    ({"via": "cli", "approver_identity_id": None}, False),
    ({"via": "cli", "approver_identity_id": STRANGER_ID}, False),
    ("yes", False),
])
def test_which_recorded_approvals_can_be_relied_on(approval, stands):
    vault = base._vault()
    vault["identities"][base.SAM_ID] = {**base.SAM, "trust_status": "compromised"}
    # The roster shows a new, sound identity of the approver; only the map tells.
    vault["roster"][1]["status"] = "granted"

    assert approval_stands(vault, approval) is stands


DOUBTFUL = {"via": "cli", "approver_identity_id": base.SAM_ID}


def _approved_by_the_reported(tmp_path):
    computer = base._Computer(tmp_path)
    vault = _with_member(base._vault(), approval=DOUBTFUL)
    vault["identities"][base.SAM_ID] = {**base.SAM, "trust_status": "compromised"}
    vault["roster"][1]["status"] = "identity_compromised"
    vault["my_grant"] = base._grant(granter_id=base.FORMER_ID, seed=base.FORMER_SEED)
    vault["roster"][0]["status"] = "granted"
    computer.client._signed = AsyncMock(return_value={"accepted": []})
    return computer, vault


@only_off("with format 2 on the key has to be changed first")
@pytest.mark.asyncio
async def test_members_are_confirmed_again_after_a_report(tmp_path):
    computer, vault = _approved_by_the_reported(tmp_path)

    run, _asked = await _grant_run(computer, vault)

    assert [entry["user_id"] for entry in run["pending_confirmation"]] == [3]
    computer.client._signed.assert_not_awaited()


@only_on("nobody gets access under a key last changed by a reported identity")
@pytest.mark.asyncio
async def test_no_member_is_asked_about_before_the_key_was_changed(tmp_path):
    computer, vault = _approved_by_the_reported(tmp_path)

    with pytest.raises(VaultRefused, match="rotate it first"):
        await _grant_run(computer, vault)

    computer.client._signed.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_key_change_waits_for_members_to_be_confirmed_again(tmp_path):
    computer, vault = _approved_by_the_reported(tmp_path)

    sent = await _rotate(computer, vault)

    assert _users(sent) == [1]


# -- M2: recovery keys -------------------------------------------------------


def _with_recovery_key(vault, identity_id, seed, label):
    enc_key = crypto.x25519_public(label.encode().ljust(32, b"r"))
    escrow_id = "aaaaaaaa-aaaa-4aaa-8aaa-%012d" % len(vault.get("escrow", []))  # leak-guard:allow
    vault.setdefault("escrow", []).append({
        "escrow_id": escrow_id, "label": label, "enc_public_key": base._b64(enc_key),
        "owner_identity_id": identity_id,
        "signature": base._b64(crypto.sign(
            seed, crypto.escrow_message(VAULT_ID, escrow_id, enc_key, label, identity_id))),
    })
    return escrow_id


def test_an_owner_seals_the_vault_key_to_no_recovery_key_of_another_account(tmp_path):
    computer, vault = base._Computer(tmp_path), base._vault()
    vault["roster"][1]["role"] = "owner"
    _with_recovery_key(vault, base.SAM_ID, base.SAM_SEED, "theirs")

    # A team has one owner: where that is this person, nobody else's recovery key gets the vault key.
    assert RotationService(computer.client, None)._checked_escrows(vault, computer.local) == []


def _admin_of_a_reported_owner(tmp_path):
    computer, vault = base._Computer(tmp_path), base._vault()
    vault["roster"][0]["role"], vault["roster"][1]["role"] = "admin", "owner"
    escrow_id = _with_recovery_key(vault, base.SAM_ID, base.SAM_SEED, "theirs")
    return computer, vault, escrow_id


@pytest.mark.asyncio
async def test_a_key_change_covers_every_live_recovery_key(tmp_path):
    computer, vault, escrow_id = _admin_of_a_reported_owner(tmp_path)
    vault["my_grant"] = base._grant(granter_id=base.FORMER_ID, seed=base.FORMER_SEED)

    sent = await _rotate(computer, vault)

    # The service refuses a change that leaves a live recovery key out.
    assert [grant["escrow_id"] for grant in sent["escrow_grants"]] == [escrow_id]


def test_after_taking_the_key_back_only_confirmed_recovery_keys_are_covered(tmp_path):
    computer, vault = base._Computer(tmp_path), base._vault()
    # Only the owner can take a key back, so the note comes before the roles change.
    base._approve(computer, vault)
    vault["roster"][0]["role"], vault["roster"][1]["role"] = "admin", "owner"
    _with_recovery_key(vault, base.SAM_ID, base.SAM_SEED, "theirs")

    assert RotationService(computer.client, None)._checked_escrows(vault, computer.local) == []


def test_after_taking_the_key_back_only_the_own_recovery_keys_get_it(tmp_path):
    computer, vault = base._Computer(tmp_path), _with_member(base._vault())
    vault["roster"][2]["role"] = "owner"
    base._approve(computer, vault)
    own = _with_recovery_key(vault, base.OWNER_ID, base.OWNER_SEED, "mine")
    _with_recovery_key(vault, KIM_ID, b"g" * 32, "another")

    kept = RotationService(computer.client, None)._checked_escrows(vault, computer.local)

    assert [escrow_id for escrow_id, _key in kept] == [own]


EARLIER_ID = "77777777-7777-4777-8777-777777777777"  # leak-guard:allow — neutral placeholder id
EARLIER_SEED = b"i" * 32


def _with_an_earlier_own_key(tmp_path, *, approved_here, key_change_due):
    """A recovery key registered with an identity the reader had before this one."""
    computer, vault = base._Computer(tmp_path), base._vault()
    earlier = base._identity(EARLIER_SEED, b"j" * 32, EARLIER_ID, 1, grantable=False)
    vault["identities"][EARLIER_ID] = earlier
    if key_change_due:
        base._approve(computer, vault)
    if approved_here:
        computer.client._pins.approve_retired(earlier)
    escrow_id = _with_recovery_key(vault, EARLIER_ID, EARLIER_SEED, "earlier")
    return computer, vault, escrow_id


@pytest.mark.parametrize("key_change_due", [False, True], ids=["ordinary", "taken-back"])
def test_an_approved_earlier_recovery_key_of_the_owner_gets_the_new_key(tmp_path, key_change_due):
    computer, vault, escrow_id = _with_an_earlier_own_key(
        tmp_path, approved_here=True, key_change_due=key_change_due)

    kept = RotationService(computer.client, None)._checked_escrows(vault, computer.local)

    assert [kept_id for kept_id, _key in kept] == [escrow_id]


def test_after_taking_the_key_back_an_unapproved_earlier_recovery_key_is_left_out(tmp_path):
    computer, vault, _escrow_id = _with_an_earlier_own_key(tmp_path, approved_here=False, key_change_due=True)

    assert RotationService(computer.client, None)._checked_escrows(vault, computer.local) == []


# -- H4: nothing the reading path refuses is signed --------------------------


def _unconfirmed_item():
    """An item of somebody never approved here, wrapped again by the reported identity."""
    return base._wrapped_by(base._item(_stranger(), STRANGER_SEED), base.SAM, base.SAM_SEED)


def test_the_key_change_signs_nothing_that_only_that_identity_vouches_for(tmp_path):
    computer, vault = base._Computer(tmp_path), base._vault()
    vault["identities"][STRANGER_ID] = _stranger()
    base._approve(computer, vault)

    with pytest.raises(VaultStateError):
        VaultItemService(None, computer.client).verify_for_rewrap(vault, _unconfirmed_item())


def test_the_item_list_names_what_that_identity_saved_or_wrapped():
    rows = [
        {"item_id": "a", "name": "written", "author_identity_id": base.SAM_ID},
        {"item_id": "b", "name": "wrapped", "author_identity_id": "x", "wrapper_identity_id": base.SAM_ID},
        {"item_id": "c", "name": "neither", "author_identity_id": "x", "wrapper_identity_id": "x"},
    ]

    assert saved_under(rows, base.SAM_ID) == ["written", "wrapped"]


def test_what_counts_as_holding_the_key_is_either_field(tmp_path):
    for fields in ({"status": "granted", "grant": None}, {"status": "awaiting_grant", "grant": {"version": 1}}):
        computer, vault = base._Computer(tmp_path / str(len(fields["status"]))), _with_member(base._vault())
        vault["roster"][2].update(fields)
        with pytest.raises(VaultStateError, match="somebody else still holds"):
            computer.client.open_my_grant(vault)


@pytest.mark.parametrize("change", [{"kind": "personal"}, {"kind": None}])
def test_only_an_answer_about_a_team_vault_can_use_the_exception(tmp_path, change):
    computer, vault = base._Computer(tmp_path), base._vault()
    vault.update(change)

    verdict = computer.client._judge_reported_grant(vault, 1)

    assert verdict.refusal is not None


@pytest.mark.asyncio
async def test_the_changed_vault_is_read_again_so_that_the_note_goes(tmp_path):
    computer, vault = base._Computer(tmp_path), base._vault()
    base._approve(computer, vault)
    newer = base._changed(vault)
    client = computer.client
    client.get_vault = AsyncMock(side_effect=[vault, newer])
    client._signed = AsyncMock(return_value={})
    items = VaultItemService(None, client)
    items.list_items = AsyncMock(return_value={"data": [], "meta": {}})

    await RotationService(client, items).rotate(VAULT_ID)

    assert computer.note() is None


# -- the owner's two computers ----------------------------------------------


async def _approved_on_the_first_computer(tmp_path):
    first, vault = _after_the_change(tmp_path / "first")
    await _grant_run(first, vault, answer=True)
    body = next(call.args[2] for call in first.client._signed.await_args_list
                if call.args[1].endswith("/recipients/3/approve"))
    vault["roster"][2]["approval"] = {
        "via": "cli", "approver_identity_id": base.OWNER_ID, "approval_signature": body["approval_signature"],
    }
    return vault


def _second_computer(tmp_path, vault):
    """Took the same key back, saw it changed, and was never asked about anybody."""
    computer = base._Computer(tmp_path / "second")
    state = VaultLocalState(computer.state_path)
    state.settle_reported_grant(VAULT_ID, 1, state.reported_grant_note(VAULT_ID))
    computer.client._signed = AsyncMock(return_value={"accepted": []})
    return computer


@pytest.mark.asyncio
async def test_who_the_owner_confirmed_on_the_other_computer_is_not_asked_about_again(tmp_path):
    vault = await _approved_on_the_first_computer(tmp_path)
    second = _second_computer(tmp_path, vault)

    run, asked = await _grant_run(second, vault, answer=True)
    assert asked == [] and run["pending_confirmation"] == []
    assert second.client._signed.await_args.args[1].endswith("/grants")

    third = _second_computer(tmp_path / "rotating", vault)
    assert _users(await _rotate(third, vault)) == [1, 3]


@pytest.mark.parametrize("change", [
    {"approval_signature": None},
    {"approval_signature": base._b64(b"0" * 64)},
    {"approver_identity_id": base.SAM_ID},
    {"via": "cli", "approval_signature": "not base64"},
])
@pytest.mark.asyncio
async def test_only_a_signature_of_this_persons_identity_counts_as_confirmed(tmp_path, change):
    vault = await _approved_on_the_first_computer(tmp_path)
    vault["roster"][2]["approval"].update(change)
    second = _second_computer(tmp_path, vault)

    run, _asked = await _grant_run(second, vault)

    assert [entry["user_id"] for entry in run["pending_confirmation"]] == [3]
    second.client._signed.assert_not_awaited()


def test_an_approval_of_another_identity_of_that_member_does_not_count(tmp_path):
    computer = base._Computer(tmp_path)
    signature = crypto.sign(base.OWNER_SEED, crypto.recipient_approval_message(
        VAULT_ID, 3, KIM_ID, b"1" * 32, base.OWNER_ID))
    entry = {"user_id": 3, "identity": {"identity_id": KIM_ID}, "approval": {
        "approver_identity_id": base.OWNER_ID, "approval_signature": base._b64(signature)}}

    assert computer.client.approved_by_me(VAULT_ID, entry, b"1" * 32) is True
    assert computer.client.approved_by_me(VAULT_ID, entry, b"2" * 32) is False
    assert computer.client.approved_by_me("another", entry, b"1" * 32) is False
