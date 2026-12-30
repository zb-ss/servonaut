"""Who is named as getting a vault key for the first time, with the app's own code against the vault fake."""

from __future__ import annotations

import base64
import json
from datetime import date
from types import SimpleNamespace
from typing import Any

import pytest

from e2e.journeys.vault.test_fake_vault_format2 import MEMBER, OWNER, World
from e2e.journeys.vault.test_fake_vault_reported_owner_app import admin_computer, upgrade
from e2e.journeys.vault.test_cli_vault import (
    _assert_only_getpass_tty_access,
    _configure_test_custody,
    _setup_with_recovery_confirmation,
)
from e2e.journeys.vault.test_fake_vault_upgrade_app import team, upgraded
from e2e.journeys.vault.test_newer_recovery_cli import _MEMBER, _at_terminal, servonaut_cmd  # noqa: F401
from e2e.journeys.vault.test_start_over_newer_cli import TEAM_ID, TEAM_SLUG
from servonaut.services.api_client import APIError
from servonaut.services.format2_switch import Format2Switch
from servonaut.services.vault import crypto, crypto_v2, newer_grants
from servonaut.services.vault.command_service import (
    VaultCommandService,
    _ApprovalCounter,
    _process_vault_grants,
    _retry_blocked_rotations,
    _run_vaults,
)
from servonaut.services.vault.display import grant_summary
from servonaut.services.vault.grant_processor import GrantProcessor
from servonaut.services.vault.identity_review import IdentityReview
from servonaut.services.vault.items import VaultItemService
from servonaut.services.vault.rotation import RotationService
from servonaut.services.vault.team_vault_client import (
    VaultKeyChangeUnknown,
    VaultRotationBlockedError,
    identity_signing_seed,
)

pytestmark = [pytest.mark.e2e_pr]

THIRD = 4244
FORMATS = pytest.mark.parametrize("vault_format", [1, 2])


def computer(world: World, name: str = "here") -> SimpleNamespace:
    vaults, api = admin_computer(world, name)

    async def get(path: str) -> dict[str, Any]:
        return world.call("GET", path).json()

    api.get = get
    items = VaultItemService(api, vaults)
    return SimpleNamespace(vaults=vaults, api=api, items=items, rotation=RotationService(vaults, items))


async def shared(world: World, vault_format: int) -> tuple[str, SimpleNamespace]:
    """The owner's team vault with one other member who holds the key, and this computer."""
    vault_id = world.team()
    if vault_format == 2:
        world.publish(OWNER)
        world.publish(MEMBER)
        await upgrade(world, vault_id)
    return vault_id, computer(world)


def join(world: World, vault_id: str, user_id: int = THIRD, *, status: str = "awaiting_grant") -> None:
    """One more member, without access yet."""
    world.cloud.seed_identity(user_id)
    if world.cloud._vaults[vault_id]["versions"][-1].get("format", 1) == 2:
        world.publish(user_id)
    world.cloud.add_waiting_member(vault_id, user_id, approved_by=OWNER)
    vault = world.cloud._vaults[vault_id]
    vault["roster"][-1].update(status=status, grant_status=status)
    if status == "awaiting_approval":
        vault["grant_policy"] = "approval"
        vault["approval_records"].pop(user_id)


async def change(here: SimpleNamespace, vault_id: str, **more: Any) -> dict[str, Any]:
    return await here.rotation.rotate(vault_id, **more)


def named(result: dict[str, Any]) -> list[int]:
    return [person["user_id"] for person in result["first_recipients"]]


async def look(here: SimpleNamespace, vault_id: str) -> list[int]:
    service = SimpleNamespace(vaults=here.vaults, rotation=here.rotation)
    return [person["user_id"] for person in await VaultCommandService.first_recipients(service, vault_id=vault_id)]


def noted(here: SimpleNamespace, vault_id: str) -> frozenset[str]:
    return here.vaults._state.named_recipients(vault_id, OWNER)


def answering(here: SimpleNamespace, before: Any = None, after: Any = None) -> None:
    """Fail the request that changes the key, before or after the service applies it."""
    send = here.api.request_signed

    async def request(method: str, path: str, **more: Any) -> Any:
        if not path.endswith("/rotate"):
            return await send(method, path, **more)
        here.api.request_signed = send
        if before is not None:
            raise before
        await send(method, path, **more)
        raise after

    here.api.request_signed = request


@FORMATS
@pytest.mark.asyncio
async def test_the_first_change_names_everybody_else_and_the_next_one_nobody(fake_cloud, vault_format):
    world = World(fake_cloud)
    vault_id, here = await shared(world, vault_format)

    assert await look(here, vault_id) == [MEMBER]
    assert noted(here, vault_id) == frozenset()  # looking notes nothing
    first = await change(here, vault_id)
    second = await change(here, vault_id)

    fingerprint = bytes.fromhex(world.identity(MEMBER)["fingerprint"])
    (person,) = first["first_recipients"]
    assert person["user_id"] == MEMBER and person["name"]
    number = crypto.safety_number(fingerprint) if vault_format == 1 else crypto_v2.safety_number(
        fingerprint, world.keys_fp(MEMBER))  # the number covers the keys where they are published
    assert person["safety_number"] == number
    assert second["first_recipients"] == [] and await look(here, vault_id) == []

    join(world, vault_id)
    assert await look(here, vault_id) == [THIRD]
    assert named(await change(here, vault_id)) == [THIRD]


@FORMATS
@pytest.mark.asyncio
async def test_the_day_first_seen_stays_after_somebody_is_no_longer_new(fake_cloud, vault_format):
    world = World(fake_cloud)
    vault_id, here = await shared(world, vault_format)
    await here.vaults.get_vault(vault_id)

    def long_ago(data: dict[str, Any]) -> None:
        data["pin_days"] = {str(MEMBER): "2020-01-02"}

    here.vaults._state.update_identities(long_ago)

    (person,) = (await change(here, vault_id))["first_recipients"]

    assert person["first_seen"] == "2020-01-02" and person["new_since"] is None


@pytest.mark.asyncio
async def test_somebody_who_joined_after_the_first_read_is_new_here(fake_cloud):
    world = World(fake_cloud)
    vault_id, here = await shared(world, 1)
    await change(here, vault_id)
    join(world, vault_id)

    (person,) = (await change(here, vault_id))["first_recipients"]

    assert person["new_since"] == person["first_seen"] == date.today().isoformat()


@FORMATS
@pytest.mark.asyncio
async def test_the_result_is_taken_from_what_was_sealed(fake_cloud, vault_format):
    world = World(fake_cloud)
    vault_id, here = await shared(world, vault_format)
    assert await look(here, vault_id) == [MEMBER]

    join(world, vault_id)  # the list changes between the look and the change

    assert sorted(named(await change(here, vault_id))) == sorted([MEMBER, THIRD])


@FORMATS
@pytest.mark.asyncio
async def test_a_new_identity_is_named_again(fake_cloud, vault_format):
    world = World(fake_cloud)
    vault_id, here = await shared(world, vault_format)
    await change(here, vault_id)

    # The same person, set up anew; the pin is moved here without a yes for this vault.
    world.cloud._identities.pop(MEMBER)
    world.cloud.seed_identity(MEMBER)
    if vault_format == 2:
        world.publish(MEMBER)
    new = world.identity(MEMBER)
    for entry in world.cloud._vaults[vault_id]["roster"]:
        if entry["user_id"] == MEMBER:
            entry.update(identity_id=new["identity_id"], fingerprint=new["fingerprint"],
                         identity=world.cloud._public_identity(new), status="awaiting_grant",
                         grant_status="awaiting_grant")
    here.vaults._pins.observe(world.cloud._public_identity(new), confirm_changed=True)

    assert named(await change(here, vault_id)) == [MEMBER]


@FORMATS
@pytest.mark.asyncio
async def test_somebody_approved_here_is_not_named(fake_cloud, vault_format):
    world = World(fake_cloud)
    vault_id, here = await shared(world, vault_format)
    join(world, vault_id, status="awaiting_approval")
    asked: list[Any] = []

    def yes(entry: Any, number: str, changed: bool) -> bool:
        asked.append(entry["user_id"])
        return True

    result = await change(here, vault_id, approval=yes)

    assert asked == [THIRD]
    assert named(result) == [MEMBER]


@FORMATS
@pytest.mark.asyncio
async def test_a_refused_change_notes_nothing(fake_cloud, vault_format):
    world = World(fake_cloud)
    vault_id, here = await shared(world, vault_format)
    answering(here, before=APIError(status=403, code="forbidden", message="no"))

    with pytest.raises((APIError, VaultRotationBlockedError)):
        await change(here, vault_id)

    assert noted(here, vault_id) == frozenset()
    assert named(await change(here, vault_id)) == [MEMBER]


@FORMATS
@pytest.mark.asyncio
async def test_a_lost_answer_that_went_through_is_noted(fake_cloud, vault_format):
    world = World(fake_cloud)
    vault_id, here = await shared(world, vault_format)
    answering(here, after=ConnectionError("gone"))

    assert named(await change(here, vault_id)) == [MEMBER]
    assert named(await change(here, vault_id)) == []


@FORMATS
@pytest.mark.asyncio
async def test_a_lost_answer_looked_up_later_is_noted_then(fake_cloud, vault_format):
    world = World(fake_cloud)
    vault_id, here = await shared(world, vault_format)
    read = here.vaults.get_vault

    async def unreachable(_vault_id: str) -> Any:
        raise ConnectionError("still gone")

    lose = ConnectionError("gone")
    answering(here, after=lose)
    send = here.api.request_signed

    async def then_unreachable(method: str, path: str, **more: Any) -> Any:
        if path.endswith("/rotate"):
            here.vaults.get_vault = unreachable
        return await send(method, path, **more)

    here.api.request_signed = then_unreachable
    with pytest.raises(VaultKeyChangeUnknown):
        await change(here, vault_id)
    assert noted(here, vault_id) == frozenset()

    here.vaults.get_vault = read
    await read(vault_id)

    assert noted(here, vault_id)
    assert await look(here, vault_id) == []


@FORMATS
@pytest.mark.asyncio
async def test_whoever_a_grant_run_let_in_is_not_named_later(fake_cloud, vault_format):
    world = World(fake_cloud)
    vault_id, here = await shared(world, vault_format)
    await change(here, vault_id)
    join(world, vault_id)

    run = await GrantProcessor(here.vaults).process_auto_grants(await here.vaults.get_vault(vault_id))

    assert [row["recipient_user_id"] for row in run["accepted"]] == [THIRD]
    assert named(await change(here, vault_id)) == []


@pytest.mark.asyncio
async def test_whoever_an_upgrade_sealed_to_is_not_named_later(fake_cloud):
    world = World(fake_cloud)
    vault_id, here = await team(world)

    assert await upgraded(here, vault_id)

    assert (await here.service.rotate(vault_id))["first_recipients"] == []


async def _changed_nothing(*_args: Any, **_more: Any) -> dict[str, Any]:
    return {}


def grant_run(here: SimpleNamespace, *, auto_grant: bool = True) -> SimpleNamespace:
    return SimpleNamespace(
        vaults=here.vaults, identity_review=IdentityReview(here.vaults), rotation=here.rotation,
        grants=GrantProcessor(here.vaults), store=here.vaults._identity_store,
        config=SimpleNamespace(vault=SimpleNamespace(auto_grant=auto_grant)))


@FORMATS
@pytest.mark.asyncio
async def test_a_key_change_of_a_grant_run_names_them_in_its_entry(fake_cloud, vault_format):
    world = World(fake_cloud)
    vault_id, here = await shared(world, vault_format)
    world.cloud._vaults[vault_id]["rotation"]["required"] = True

    run = await _process_vault_grants(
        grant_run(here, auto_grant=False), await here.vaults.get_vault(vault_id), None, _ApprovalCounter(None), {})

    assert named(run) == [MEMBER]


@FORMATS
@pytest.mark.asyncio
async def test_a_key_change_tried_again_after_an_approval_names_them_too(fake_cloud, vault_format):
    world = World(fake_cloud)
    vault_id, here = await shared(world, vault_format)
    runs = [{"vault": {"vault_id": vault_id}}]
    blocked = {vault_id: VaultRotationBlockedError("waits")}

    await _retry_blocked_rotations(
        grant_run(here), runs, blocked, every_vault=False, rotating=lambda _vault_id: {})

    assert named(runs[0]) == [MEMBER]


@pytest.mark.asyncio
async def test_with_the_newer_format_switched_off_nothing_is_said_or_noted(fake_cloud):
    world = World(fake_cloud)
    vault_id = world.team()
    here = computer(world)
    here.api.format2 = Format2Switch(False)
    here.vaults._switch = here.api.format2
    join(world, vault_id)

    assert await look(here, vault_id) == []
    await GrantProcessor(here.vaults).process_auto_grants(await here.vaults.get_vault(vault_id))
    join(world, vault_id, THIRD + 1)
    result = await change(here, vault_id)
    world.cloud._vaults[vault_id]["rotation"]["required"] = True
    reads: list[str] = []
    fetch = here.vaults.fetch_vault

    async def read(of: str) -> Any:
        reads.append(of)
        return await fetch(of)

    vault = await here.vaults.get_vault(vault_id)
    here.vaults.fetch_vault = read
    service = grant_run(here, auto_grant=False)
    service.rotation = SimpleNamespace(rotate=_changed_nothing)
    await _process_vault_grants(service, vault, None, _ApprovalCounter(None), {})

    assert reads == []  # switched off, the run reads no more than before
    assert "first_recipients" not in result
    assert "named_recipients" not in here.vaults._state.load()


def also_answering(here: SimpleNamespace, suffix: str, change: Any) -> None:
    """Let *change* alter what the service answers to requests whose path ends in *suffix*."""
    send = here.api.request_signed

    async def request(method: str, path: str, **more: Any) -> Any:
        answer = await send(method, path, **more)
        return change(answer) if path.endswith(suffix) else answer

    here.api.request_signed = request


@FORMATS
@pytest.mark.asyncio
async def test_looking_writes_nothing(fake_cloud, vault_format):
    world = World(fake_cloud)
    vault_id, here = await shared(world, vault_format)
    join(world, vault_id)
    vault = await here.vaults.get_vault(vault_id)

    def forget_the_new_member(data: dict[str, Any]) -> None:
        """So that a look that pinned them would show."""
        for table in ("identity_pins", "keys_pins"):
            for name in [name for name in data.get(table, {}) if name.split(":")[0] == str(THIRD)]:
                del data[table][name]

    here.vaults._state.update_identities(forget_the_new_member)
    before = here.vaults._state.load()

    people = await here.rotation.first_recipients(vault)

    assert sorted(person["user_id"] for person in people) == sorted([MEMBER, THIRD])
    assert here.vaults._state.load() == before


@pytest.mark.asyncio
async def test_there_is_no_list_for_somebody_who_may_not_change_the_key(fake_cloud):
    world = World(fake_cloud)
    vault_id, here = await shared(world, 1)
    vault = await here.vaults.get_vault(vault_id)

    assert await here.rotation.first_recipients(
        {**vault, "my_role": "member", "permissions": {"rotate": False}}) == []


@FORMATS
@pytest.mark.asyncio
async def test_somebody_this_person_let_in_earlier_for_this_vault_is_not_named(fake_cloud, vault_format):
    world = World(fake_cloud)
    vault_id, here = await shared(world, vault_format)
    fingerprint = world.identity(MEMBER)["fingerprint"]
    here.vaults._state.update(lambda data: data.setdefault("ask_before_access", {}).__setitem__(
        vault_id, {"user_id": OWNER, "confirmed": [fingerprint]}))

    assert named(await change(here, vault_id)) == []


async def approved_earlier(world: World, here: SimpleNamespace, vault_id: str) -> None:
    """The third member is approved here, and the change that asked never goes through."""
    join(world, vault_id, status="awaiting_approval")
    send = here.api.request_signed

    async def refused(method: str, path: str, **more: Any) -> Any:
        if path.endswith("/rotate"):
            raise APIError(status=403, code="forbidden", message="no")
        return await send(method, path, **more)

    here.api.request_signed = refused
    with pytest.raises((APIError, VaultRotationBlockedError)):
        await change(here, vault_id, approval=lambda *_: True)
    here.api.request_signed = send
    # With the approval recorded, the service lists them as waiting for the key only.
    world.cloud._vaults[vault_id]["roster"][-1].update(status="awaiting_grant", grant_status="awaiting_grant")


@FORMATS
@pytest.mark.asyncio
async def test_an_approval_of_this_person_that_the_vault_lists_counts(fake_cloud, vault_format):
    world = World(fake_cloud)
    vault_id, here = await shared(world, vault_format)
    await approved_earlier(world, here, vault_id)

    result = await change(here, vault_id)

    assert named(result) == [MEMBER]
    assert any(mark.startswith(f"{THIRD}:") for mark in noted(here, vault_id))  # sealed to, and not named


@FORMATS
@pytest.mark.asyncio
async def test_an_earlier_approval_spares_the_question_after_a_recovery(fake_cloud, vault_format):
    world = World(fake_cloud)
    vault_id, here = await shared(world, vault_format)
    await approved_earlier(world, here, vault_id)
    confirmed = [world.identity(MEMBER)["fingerprint"]]
    here.vaults._state.update(lambda data: data.setdefault("ask_before_access", {}).__setitem__(
        vault_id, {"user_id": OWNER, "confirmed": confirmed}))
    asked: list[int] = []

    def no(entry: Any, number: str, changed: bool) -> bool:
        asked.append(entry["user_id"])
        return False

    result = await change(here, vault_id, approval=no)

    assert asked == []
    assert any(mark.startswith(f"{THIRD}:") for mark in noted(here, vault_id))  # sealed to without a question
    assert named(result) == []  # one was let in since the recovery, the other approved here


async def approval_of_the_newer_format(fake_cloud) -> tuple[World, str, SimpleNamespace, dict, dict, bytes]:
    world = World(fake_cloud)
    vault_id, here = await shared(world, 2)
    await approved_earlier(world, here, vault_id)
    vault = await here.vaults.get_vault(vault_id)
    entry = next(row for row in vault["roster"] if row["user_id"] == THIRD)
    fingerprint = bytes.fromhex(entry["identity"]["fingerprint"])
    assert here.vaults.approved_by_me(vault_id, entry, fingerprint, vault=vault) is True
    return world, vault_id, here, vault, entry, fingerprint


@pytest.mark.asyncio
async def test_an_approval_counts_only_for_what_it_was_given_over(fake_cloud):
    world, vault_id, here, vault, entry, fingerprint = await approval_of_the_newer_format(fake_cloud)

    def counts(row: dict, of: str = vault_id, print_: bytes = fingerprint) -> bool:
        return here.vaults.approved_by_me(of, row, print_, vault=vault)

    approval = entry["approval"]
    member = next(row for row in vault["roster"] if row["user_id"] == MEMBER)
    member_print = bytes.fromhex(member["identity"]["fingerprint"])

    assert not counts(entry, of="0" * 8 + vault_id[8:])  # another vault
    assert not counts({**member, "approval": approval}, print_=member_print)  # another member
    assert not counts({**entry, "approval": {**approval, "approver_identity_id": member["identity"]["identity_id"]}})
    assert not counts({**entry, "approval": {**approval, "approval_signature": "not base64"}})
    assert not counts({**entry, "approval": {**approval, "approval_signature": None}})
    assert not counts(entry, print_=member_print)  # not the identity that is being sealed to
    assert here.vaults.approved_by_me(vault_id, entry, fingerprint) is False  # the older message only


@pytest.mark.asyncio
async def test_an_approval_of_the_newer_format_waits_for_the_switch(fake_cloud):
    world, vault_id, here, vault, entry, fingerprint = await approval_of_the_newer_format(fake_cloud)

    here.vaults._switch = Format2Switch(False)

    assert here.vaults.approved_by_me(vault_id, entry, fingerprint, vault=vault) is False


def recovered(here: SimpleNamespace, world: World, vault_id: str) -> None:
    """The key was taken back since; only the first member was let in again."""
    confirmed = [world.identity(MEMBER)["fingerprint"]]
    here.vaults._state.update(lambda data: data.setdefault("ask_before_access", {}).__setitem__(
        vault_id, {"user_id": OWNER, "confirmed": confirmed}))


async def approved_over_both_keys(world: World, here: SimpleNamespace, vault_id: str) -> None:
    """In a format 1 vault: the third member publishes keys and is approved over both fingerprints."""
    world.publish(OWNER)
    world.publish(MEMBER)
    join(world, vault_id)
    world.publish(THIRD)
    vault = await here.vaults.get_vault(vault_id)
    entry = next(row for row in vault["roster"] if row["user_id"] == THIRD)
    member = newer_grants.recipient(here.vaults, vault, entry, pin=False)
    local = here.vaults._identity_store.identity
    message = crypto_v2.recipient_approval_message(
        vault_id, THIRD, member.identity_id, member.fingerprint, member.keys_fingerprint, str(local.identity_id))
    await here.vaults._signed("POST", f"/api/v1/vaults/{vault_id}/recipients/{THIRD}/approve", {
        "identity_id": member.identity_id, "fingerprint": member.fingerprint.hex(),
        "keys_fingerprint": member.keys_fingerprint.hex(),
        "approval_signature": base64.b64encode(crypto.sign(identity_signing_seed(local), message)).decode()})


@pytest.mark.asyncio
async def test_a_grant_run_does_not_ask_again_after_an_approval_of_the_newer_format(fake_cloud):
    world = World(fake_cloud)
    vault_id, here = await shared(world, 1)
    await approved_over_both_keys(world, here, vault_id)
    recovered(here, world, vault_id)
    asked: list[int] = []

    run = await GrantProcessor(here.vaults).process_auto_grants(
        await here.vaults.get_vault(vault_id), approval=lambda entry, *_: asked.append(entry["user_id"]))

    assert asked == [] and THIRD in [row["recipient_user_id"] for row in run["accepted"]]


@pytest.mark.asyncio
async def test_an_upgrade_does_not_wait_for_an_approval_already_given(fake_cloud):
    world = World(fake_cloud)
    vault_id, here = await team(world)
    await approved_over_both_keys(world, here, vault_id)
    recovered(here, world, vault_id)
    seen: list[Any] = []

    await upgraded(here, vault_id, confirm=lambda overview: seen.append(overview) and False)

    (overview,) = seen
    assert THIRD not in overview.review.awaiting_approval
    assert THIRD in [person.user_id for person in overview.review.recipients]


@FORMATS
@pytest.mark.asyncio
async def test_a_right_lost_with_the_change_stops_the_grants_of_that_run(fake_cloud, vault_format):
    world = World(fake_cloud)
    vault_id, here = await shared(world, vault_format)
    world.cloud._vaults[vault_id]["rotation"]["required"] = True
    fetch = here.vaults.fetch_vault

    async def narrowed(of: str) -> Any:
        vault = await fetch(of)
        return {**vault, "permissions": {**vault["permissions"], "grant": False}}

    here.vaults.fetch_vault = narrowed
    vault = await fetch(vault_id)

    run = await _process_vault_grants(grant_run(here), vault, None, _ApprovalCounter(None), {})

    assert run["grants_processed"] is False and named(run) == [MEMBER]


@pytest.mark.asyncio
async def test_an_approval_over_other_keys_counts_for_nothing(fake_cloud):
    world, vault_id, here, vault, entry, fingerprint = await approval_of_the_newer_format(fake_cloud)
    local = here.vaults._identity_store.identity
    message = crypto_v2.recipient_approval_message(
        vault_id, THIRD, entry["identity"]["identity_id"], fingerprint, b"\x01" * 32, str(local.identity_id))
    signature = base64.b64encode(crypto.sign(identity_signing_seed(local), message)).decode()
    other = {**entry, "approval": {**entry["approval"], "approval_signature": signature}}
    before = here.vaults._state.load()

    assert here.vaults.approved_by_me(vault_id, other, fingerprint, vault=vault) is False
    assert here.vaults._state.load() == before  # asking pins nothing


@pytest.mark.asyncio
async def test_an_approval_counts_only_while_the_keys_are_the_ones_pinned_here(fake_cloud):
    world, vault_id, here, vault, entry, fingerprint = await approval_of_the_newer_format(fake_cloud)

    def other_keys(data: dict[str, Any]) -> None:
        data["keys_pins"] = {name: "00" * 32 for name in data["keys_pins"]}

    here.vaults._state.update_identities(other_keys)

    assert here.vaults.approved_by_me(vault_id, entry, fingerprint, vault=vault) is False


@pytest.mark.asyncio
async def test_an_approval_by_an_earlier_identity_of_mine_counts_for_nothing(fake_cloud):
    world, vault_id, here, vault, entry, fingerprint = await approval_of_the_newer_format(fake_cloud)
    local = here.vaults._identity_store.identity
    other = SimpleNamespace(**{name: getattr(local, name) for name in dir(local) if not name.startswith("__")})
    other.identity_id = "11111111-1111-4111-8111-111111111111"
    here.vaults._identity_store = SimpleNamespace(identity=other)

    assert here.vaults.approved_by_me(vault_id, entry, fingerprint, vault=vault) is False


@FORMATS
@pytest.mark.asyncio
async def test_a_grant_run_that_changes_the_key_goes_on_with_the_new_one(fake_cloud, vault_format):
    world = World(fake_cloud)
    vault_id, here = await shared(world, vault_format)
    join(world, vault_id)
    world.cloud._vaults[vault_id]["rotation"]["required"] = True

    runs, stopped = await _run_vaults(
        grant_run(here), [{"vault_id": vault_id}], None, _ApprovalCounter(None), {})

    (run,) = runs
    assert stopped is None and "vault_failed" not in run
    assert run["grants_processed"] is True and run["access_counts"] == {"granted": 3}
    assert sorted(named(run)) == [MEMBER, THIRD]


@FORMATS
@pytest.mark.parametrize("status", [401, 409])
@pytest.mark.asyncio
async def test_a_read_that_fails_after_the_key_change_still_says_the_change(fake_cloud, vault_format, status):
    world = World(fake_cloud)
    vault_id, here = await shared(world, vault_format)
    join(world, vault_id)
    world.cloud._vaults[vault_id]["rotation"]["required"] = True
    service = grant_run(here)
    rotate, fetch = here.rotation.rotate, here.vaults.fetch_vault
    failing: list[str] = []

    async def rotated(*args: Any, **more: Any) -> Any:
        result = await rotate(*args, **more)
        failing.append("now")
        return result

    async def read(of: str) -> Any:
        if failing:
            raise APIError(status=status, code="gone", message="That did not work")
        return await fetch(of)

    service.rotation = SimpleNamespace(rotate=rotated)
    here.vaults.fetch_vault = read

    runs, stopped = await _run_vaults(
        service, [{"vault_id": vault_id}, {"vault_id": vault_id}], None, _ApprovalCounter(None), {})

    run = runs[0]
    assert run["vault_failed"]["key_changed"] is True and run["grants_processed"] is False
    assert sorted(named(run)) == [MEMBER, THIRD]
    said = grant_summary(runs[:1])
    assert "was changed, but the run stopped after that" in said and f"HTTP {status}" in said
    assert "For the first time from this computer:" in said
    assert (stopped is not None) is (status == 401)  # a refused session is not asked again


@pytest.mark.asyncio
async def test_a_grant_run_notes_only_those_the_service_took(fake_cloud):
    world = World(fake_cloud)
    vault_id, here = await shared(world, 1)
    await change(here, vault_id)
    join(world, vault_id)
    also_answering(here, "/grants", lambda answer: {**answer, "accepted": []})
    before = noted(here, vault_id)

    await GrantProcessor(here.vaults).process_auto_grants(await here.vaults.get_vault(vault_id))

    assert noted(here, vault_id) == before


@pytest.mark.asyncio
async def test_a_note_that_cannot_be_written_does_not_stop_a_grant_run(fake_cloud, monkeypatch):
    world = World(fake_cloud)
    vault_id, here = await shared(world, 1)
    join(world, vault_id)

    def full(*_args: Any, **_kwargs: Any) -> None:
        raise OSError("no space left")

    monkeypatch.setattr(here.vaults._state, "note_named_recipients", full)

    run = await GrantProcessor(here.vaults).process_auto_grants(await here.vaults.get_vault(vault_id))

    assert [row["recipient_user_id"] for row in run["accepted"]] == [THIRD]


@pytest.mark.parametrize("switched_on", [True, False])
@pytest.mark.asyncio
async def test_only_this_app_says_who_is_new(fake_cloud, switched_on):
    """A field of that name in an answer of the service is not passed on."""
    world = World(fake_cloud)
    vault_id = world.team()
    here = computer(world)
    if not switched_on:
        here.api.format2 = here.vaults._switch = Format2Switch(False)
    join(world, vault_id)
    foreign = [{"user_id": 1, "name": "from elsewhere"}]
    also_answering(here, "/grants", lambda answer: {**answer, "first_recipients": foreign})
    also_answering(here, "/rotate", lambda answer: {**answer, "first_recipients": foreign})

    run = await _process_vault_grants(
        grant_run(here), await here.vaults.get_vault(vault_id), None, _ApprovalCounter(None), {})
    result = await change(here, vault_id)

    assert "first_recipients" not in run
    assert result.get("first_recipients") != foreign


def test_a_change_a_new_member_and_a_change_again_at_the_command_line(
    journey, fake_cloud, cli, account_home, servonaut_cmd,
):
    """Real commands: nobody new, then the member who joined, then nobody."""
    _configure_test_custody(journey)
    fake_cloud.configure(plan="teams", mcp_connections=0)
    fake_cloud.account.configure(teams=[])
    fake_cloud.account.create_team(
        name="Example team", slug=TEAM_SLUG, team_id=TEAM_ID, owner_user_id=fake_cloud.entitlements()["user_id"])
    vault = fake_cloud.vault
    vault.set_format2(publish_keys=True, upgrades=True)
    home = account_home("first-recipients")
    setup, _key = _setup_with_recovery_confirmation(journey, home, servonaut_cmd)
    assert setup.returncode == 0, setup.text
    _assert_only_getpass_tty_access(journey)
    created = cli(home, "vault", "create", "--team", TEAM_SLUG, "--name", "Team vault", "--json")
    assert created.returncode == 0, created.describe()
    vault_id = json.loads(created.stdout)["vault_id"]
    command = ["vault", "rotate", "--vault", vault_id]
    heading = "These people get this vault's key from this computer for the first time:"

    code, alone = _at_terminal(journey, home, servonaut_cmd, *command)
    assert code == 0 and heading not in alone and "For the first time" not in alone, alone

    vault.seed_identity(_MEMBER)
    vault.seed_keys_record(_MEMBER)
    fake_cloud.account.join_team(TEAM_SLUG, user_id=_MEMBER, role="member", email="member@example.com")

    changed = cli(home, *command, "--yes", "--json")
    assert changed.returncode == 0, changed.describe()
    (person,) = json.loads(changed.stdout)["first_recipients"]
    assert person["user_id"] == _MEMBER and person["safety_number"], changed.describe()
    assert heading in changed.stderr and f"(user {_MEMBER})  safety number {person['safety_number']}" in changed.stderr
    assert heading not in changed.stdout

    code, again = _at_terminal(journey, home, servonaut_cmd, *command)
    assert code == 0 and heading not in again and "For the first time" not in again, again
