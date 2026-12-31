"""With the newer protection on, a key change refuses no less carefully than without it.

A vault that changed while it was being judged is never taken for a bad item,
and no removal is advised for an item that may be sound.
"""
from __future__ import annotations

import copy

from types import SimpleNamespace

import pytest

from tests.format2_position import only_off
from servonaut.services.format2_switch import Format2Switch
from servonaut.services.vault import key_change_items
from servonaut.services.vault.items import VaultItemService, one_run_of_removals
from servonaut.services.vault.local_state import VaultLocalState
from servonaut.services.vault.rewrap_rule import Outcome
from servonaut.services.vault.roster_pins import RosterPins
from servonaut.services.vault.rotation import RotationService, _ReadWaits
from servonaut.services.vault.team_vault_client import (
    TeamVaultClient,
    VaultChangedMeanwhileError,
    VaultRotationBlockedError,
)

from test_rotation_items import (
    ADMIN,
    ITEM_ID,
    MEMBER,
    OTHER_ITEM_ID,
    OWNER,
    VAULT_ID,
    VAULT_KEY,
    _b64,
    _item,
    _Person,
    _Service,
)


def switched_on(service: _Service, tmp_path) -> _Service:
    service.format2 = Format2Switch(True, usable=lambda: True)
    state = VaultLocalState(tmp_path / "state.json")

    def update_pins(change) -> None:
        state.update_identities(lambda held: change(held.setdefault("identity_pins", {})))

    async def get(_path: str) -> dict:
        return {}

    service.get = get
    store = SimpleNamespace(identity=OWNER, signer=lambda: "device")
    pins = RosterPins(lambda: state.load().get("identity_pins", {}), update=update_pins)
    service.client = TeamVaultClient(service, store, pins, state)
    service.item_service = VaultItemService(service, service.client)
    service.rotation = RotationService(service.client, service.item_service)
    return service


def first_time_only(service: _Service, change) -> None:
    """Every answer of the first attempt goes through *change*."""
    answer = service.request_signed

    async def changed(method, path, **kwargs):
        route = path.split("?")[0]
        result = await answer(method, path, **kwargs)
        return change(route, result) if service.listed <= 1 else result

    service.request_signed = changed


async def change_of(service: _Service) -> key_change_items._Change:
    vault = await service.client.get_vault(VAULT_ID)
    return key_change_items._Change(service.rotation, vault, VAULT_KEY, _ReadWaits())


@pytest.mark.asyncio
async def test_a_key_changed_meanwhile_is_tried_again_and_names_no_item(tmp_path) -> None:
    service = switched_on(_Service([_item(MEMBER)]), tmp_path)

    def newer_key(route, result):
        if route.endswith("/items"):
            return {**result, "data": [{**row, "key_version": 2} for row in result["data"]]}
        return {**result, "key_version": 2} if "/items/" in route else result

    first_time_only(service, newer_key)

    await service.rotation.rotate(VAULT_ID)

    assert len(service.rotations) == 1 and service.listed == 2


@pytest.mark.asyncio
async def test_an_author_the_vault_did_not_list_yet_is_not_taken_for_a_bad_item(tmp_path) -> None:
    """The item list can be newer than the vault: somebody joined and saved in between."""
    service = switched_on(_Service([_item(MEMBER)]), tmp_path)
    answer = service.request_signed
    vault_reads = []

    async def late(method, path, **kwargs):
        result = await answer(method, path, **kwargs)
        if path.split("?")[0].endswith(f"/vaults/{VAULT_ID}"):
            vault_reads.append(1)
            if len(vault_reads) == 1:
                result["identities"].pop(MEMBER.identity_id)
                result["roster"] = [row for row in result["roster"] if row["user_id"] != MEMBER.user_id]
        return result

    service.request_signed = late

    await service.rotation.rotate(VAULT_ID)

    assert len(service.rotations) == 1 and service.listed == 2


@pytest.mark.asyncio
async def test_a_name_that_cannot_be_read_because_the_vault_moved_is_not_left_out_silently() -> None:
    async def moved(_item):
        raise VaultChangedMeanwhileError()

    change = SimpleNamespace(
        signers=SimpleNamespace(compromised=lambda: frozenset({"gone"})), vault={}, complete=moved, item_name=str,
        client=SimpleNamespace(roster=SimpleNamespace(reported=lambda *_: frozenset())))

    with pytest.raises(VaultChangedMeanwhileError):
        await key_change_items._Change.reported_note(change, [{"item_id": ITEM_ID, "author_identity_id": "gone"}])


@pytest.mark.asyncio
async def test_an_earlier_refusal_is_not_repeated_about_a_vault_that_moved(tmp_path) -> None:
    service = switched_on(_Service([{**_item(MEMBER), "key_version": 2}]), tmp_path)
    vault = await service.client.get_vault(VAULT_ID)

    with pytest.raises(VaultChangedMeanwhileError):
        await service.rotation._verifies_now(vault, VAULT_ID, ITEM_ID, _ReadWaits())


@pytest.mark.parametrize("kind, item_type, advised, asked", [
    ("team", "secret", True, True), ("personal", "secret", True, False), ("personal", "memory_key", False, False),
], ids=["team", "personal", "app-key"])
@pytest.mark.asyncio
async def test_other_content_under_one_revision_advises_removal_only_where_it_works(
    kind, item_type, advised, asked, tmp_path,
) -> None:
    item = _item(MEMBER if kind == "team" else OWNER, item_type=item_type)
    service = switched_on(_Service([item], kind=kind), tmp_path)
    change = await change_of(service)

    said = change.refusal(item, SimpleNamespace(outcome=Outcome.ALARM, reason="other_content"))

    assert ("vault delete" in said) is advised and ("Ask your team" in said) is asked
    assert said.startswith("Key rotation did not run: " if not advised else "The vault key was not changed: ")


@pytest.mark.asyncio
async def test_a_question_names_a_person_with_the_number_first(tmp_path) -> None:
    service = switched_on(_Service([_item(MEMBER)]), tmp_path)
    service.vault["roster"][2].update(display_name='Eve" [ok] “x', email="eve@example.com")

    change = await change_of(service)

    assert change.person_name(3) == """user 3 "Eve' [ok] 'x <eve@example.com>\""""
    assert change.person_name(44) == "user 44"
    assert key_change_items.shown_name("a “b” \"c\"") == "a 'b' 'c'"



@pytest.mark.asyncio
async def test_an_item_that_does_not_open_advises_no_removal(tmp_path) -> None:
    """Its signatures hold, so the removal command would refuse it."""
    service = switched_on(_Service([_item(MEMBER)]), tmp_path)
    change = await change_of(service)
    change.old_key = b"w" * 32

    with pytest.raises(VaultRotationBlockedError) as stopped:
        change.item_name(service.items[ITEM_ID])

    assert "Report a bug" in str(stopped.value) and "vault delete" not in str(stopped.value)


# With the switch on a removal reads and verifies the whole vault instead of this format check.
@only_off("it counts the reads of the released app's format check")
@pytest.mark.asyncio
async def test_one_run_of_removals_reads_each_vault_once() -> None:
    reads: list[str] = []
    client = TeamVaultClient(SimpleNamespace(), SimpleNamespace(identity=OWNER), RosterPins(dict, lambda _pins: None),
                             SimpleNamespace(reported_grant_note=lambda _vault: None, load=dict))
    client.key_change_due = lambda _vault: False

    async def fetch(vault_id: str) -> dict:
        reads.append(vault_id)
        return {"vault_id": vault_id, "versions": [{"version": 1}]}

    async def signed(*_args, **_kwargs) -> dict:
        return {}

    client.fetch_vault = fetch
    items = VaultItemService(SimpleNamespace(), client)
    items._signed = signed

    async def remove_two() -> None:
        for item_id in (ITEM_ID, OTHER_ITEM_ID):
            await items.delete_item(VAULT_ID, item_id, 1)

    with one_run_of_removals():
        await remove_two()
    assert reads == [VAULT_ID]
    with one_run_of_removals():
        await remove_two()
    await remove_two()  # outside a run every removal reads
    assert reads == [VAULT_ID] * 4


def report(service: _Service, person, status: str = "compromised") -> None:
    """*person*'s identity is listed as *status*, as the roster and the identity list show it."""
    wire = {**person.wire, "trust_status": status, "grantable": False}
    service.vault["identities"][person.identity_id] = wire
    for row in service.vault["roster"]:
        if row["user_id"] == person.user_id:
            row.update(identity=wire, status="identity_compromised" if status == "compromised" else "not_eligible")


async def asked_then_kept(service: _Service) -> str:
    """Nobody to ask: the change stops with the question; a yes lets it run.  Returns what was asked."""
    with pytest.raises(VaultRotationBlockedError, match="somebody has to say whether to keep") as stopped:
        await service.rotation.rotate(VAULT_ID)
    assert "approve" not in str(stopped.value) and service.rotations == []
    asked = []

    def yes(question) -> bool:
        asked.append("\n".join(question.lines))
        return True

    await service.rotation.rotate(VAULT_ID, ask=yes)
    assert len(service.rotations) == 1
    return "\n".join(asked)


@pytest.mark.parametrize("status", ["compromised", "retired", "erased"])
@pytest.mark.asyncio
async def test_an_identity_nobody_can_approve_never_stops_the_change(status: str, tmp_path) -> None:
    service = switched_on(_Service([_item(MEMBER)]), tmp_path)
    report(service, MEMBER, status)

    said = await asked_then_kept(service)

    assert ("reported lost or stolen" in said) is (status == "compromised")
    assert [grant["recipient_user_id"] for grant in service.rotations[0]["grants"]] == [1, 2]


@pytest.mark.asyncio
async def test_a_report_this_computer_only_remembers_does_not_stop_the_change(tmp_path) -> None:
    service = switched_on(_Service([_item(MEMBER)]), tmp_path)
    report(service, MEMBER)
    await service.client.get_vault(VAULT_ID)
    service.vault["identities"][MEMBER.identity_id] = {**MEMBER.wire, "grantable": False}
    service.vault["roster"][2].update(identity=service.vault["identities"][MEMBER.identity_id], status="granted")

    assert "reported lost or stolen" in await asked_then_kept(service)


@pytest.mark.asyncio
async def test_two_reported_members_do_not_stop_the_change(tmp_path) -> None:
    items = [_item(MEMBER), _item(ADMIN, item_id=OTHER_ITEM_ID)]
    service = switched_on(_Service(items), tmp_path)
    report(service, MEMBER)
    report(service, ADMIN)

    said = await asked_then_kept(service)

    assert ITEM_ID not in said and said.count("item written by") == 2


@pytest.mark.asyncio
async def test_a_new_identity_that_waits_stops_the_change_and_names_both_ways_out(tmp_path) -> None:
    service = switched_on(_Service([_item(MEMBER)]), tmp_path)
    old = _Person(3, "g", OTHER_ITEM_ID)
    service.client._pins.observe(old.wire)
    wire = {**MEMBER.wire, "grantable": False}
    service.vault["identities"][MEMBER.identity_id] = wire
    service.vault["roster"][2].update(identity=wire)

    with pytest.raises(VaultRotationBlockedError) as stopped:
        await service.rotation.rotate(VAULT_ID)

    assert "approve" in str(stopped.value) and "remove them from the team instead" in str(stopped.value)
    service.leaves(MEMBER)  # the second way works
    await service.rotation.rotate(VAULT_ID, ask=lambda _question: True)
    assert len(service.rotations) == 1


@pytest.mark.asyncio
async def test_a_reported_identity_and_a_new_one_waiting_stops_without_advising_the_reported_one(tmp_path) -> None:
    old = _Person(3, "g", OTHER_ITEM_ID)
    service = switched_on(_Service([_item(old)]), tmp_path)
    service.vault["identities"][old.identity_id] = {**old.wire, "trust_status": "compromised", "grantable": False}
    wire = {**MEMBER.wire, "grantable": False}
    service.vault["identities"][MEMBER.identity_id] = wire
    service.vault["roster"][2].update(identity=wire)

    with pytest.raises(VaultRotationBlockedError) as stopped:
        await service.rotation.rotate(VAULT_ID)

    said = str(stopped.value)
    assert "approve user 3" in said and "remove them from the team instead" in said
    assert "earlier identity" not in said and service.rotations == []


@pytest.mark.asyncio
async def test_a_broken_item_of_a_reported_identity_never_advises_approving_it(tmp_path) -> None:
    service = switched_on(_Service([{**_item(MEMBER), "content_signature": _b64(b"\x01" * 64)}]), tmp_path)
    report(service, MEMBER)

    with pytest.raises(VaultRotationBlockedError) as stopped:
        await service.rotation.rotate(VAULT_ID)

    assert "approve" not in str(stopped.value).lower() and "vault delete" in str(stopped.value)


def second_read_differs(service: _Service, change) -> None:
    """Every second answer about the vault is changed by *change*."""
    answer, reads = service.request_signed, []

    async def varying(method, path, **kwargs):
        result = await answer(method, path, **kwargs)
        if method == "GET" and path.split("?")[0].endswith(f"/vaults/{VAULT_ID}"):
            reads.append(1)
            if not len(reads) % 2:
                result = copy.deepcopy(result)
                change(result)
        return result

    service.request_signed = varying


@pytest.mark.parametrize("change", [
    lambda vault: vault["roster"][0].update(role="admin"),
    lambda vault: vault["roster"].append({"user_id": 777, "role": "viewer"}),
], ids=["another-role", "another-row"])
@pytest.mark.asyncio
async def test_a_change_that_is_nothing_to_the_item_does_not_hide_it(change, tmp_path) -> None:
    service = switched_on(_Service([{**_item(MEMBER), "content_signature": _b64(b"\x01" * 64)}]), tmp_path)
    second_read_differs(service, change)

    with pytest.raises(VaultRotationBlockedError, match=ITEM_ID):
        await service.rotation.rotate(VAULT_ID)


@pytest.mark.asyncio
async def test_twice_a_difference_about_the_item_names_it_and_advises_no_removal(tmp_path) -> None:
    service = switched_on(_Service([{**_item(MEMBER), "content_signature": _b64(b"\x01" * 64)}]), tmp_path)
    second_read_differs(service, lambda vault: vault["roster"][2].update(role="viewer"))

    with pytest.raises(VaultChangedMeanwhileError) as stopped:
        await service.rotation.rotate(VAULT_ID)

    said = str(stopped.value)
    assert ITEM_ID in said and "entry in the member list" in said and "vault delete" not in said


@pytest.mark.parametrize("copy_of", ["row", "list"])
@pytest.mark.parametrize("status", ["compromised", "retired", "erased"])
@pytest.mark.asyncio
async def test_one_copy_that_says_an_identity_is_gone_is_enough(status, copy_of, tmp_path) -> None:
    service = switched_on(_Service([_item(MEMBER)]), tmp_path)
    wire = {**MEMBER.wire, "grantable": False}
    service.vault["identities"][MEMBER.identity_id] = wire
    service.vault["roster"][2].update(identity=wire)
    if copy_of == "row":
        service.vault["roster"][2]["identity"] = {**wire, "trust_status": status}
    else:
        service.vault["identities"][MEMBER.identity_id] = {**wire, "trust_status": status}

    said = await asked_then_kept(service)

    assert ("reported lost or stolen" in said) is (status == "compromised")
    assert MEMBER.identity_id not in [grant["recipient_identity_id"] for grant in service.rotations[0]["grants"]]


@pytest.mark.asyncio
async def test_a_waiting_owner_is_not_to_be_removed_from_the_team(tmp_path) -> None:
    service = switched_on(_Service([_item(MEMBER)]), tmp_path)
    service.client._pins.observe(_Person(3, "g", OTHER_ITEM_ID).wire)
    wire = {**MEMBER.wire, "grantable": False}
    service.vault["identities"][MEMBER.identity_id] = wire
    service.vault["roster"][2].update(identity=wire, role="owner")

    with pytest.raises(VaultRotationBlockedError) as stopped:
        await service.rotation.rotate(VAULT_ID)

    assert "ask support: https://" in str(stopped.value) and "remove them" not in str(stopped.value)


@pytest.mark.asyncio
async def test_a_user_id_that_is_no_number_is_an_answer_that_does_not_fit(tmp_path) -> None:
    service = switched_on(_Service([_item(MEMBER)]), tmp_path)
    service.client._pins.observe(_Person(3, "g", OTHER_ITEM_ID).wire)
    wire = {**MEMBER.wire, "grantable": False}
    service.vault["identities"][MEMBER.identity_id] = wire
    service.vault["roster"][2].update(identity=wire, user_id="three")

    with pytest.raises(Exception) as stopped:
        await service.rotation.rotate(VAULT_ID)

    assert "int()" not in str(stopped.value) and "does not fit" in str(stopped.value)
