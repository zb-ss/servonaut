"""Upgrading a vault with the app's own code against the vault fake."""

from __future__ import annotations

import ast
import copy
import errno
import inspect
import time
from types import SimpleNamespace
from typing import Any

import pytest

from e2e.journeys.vault.test_fake_vault_format2 import MEMBER, OWNER, World
from e2e.journeys.vault.test_fake_vault_reported_owner_app import admin_computer, own, reset_identity
from servonaut.services.api_client import APIError
from servonaut.services.vault import key_change_items, recovery_key_admin, rotation, upgrade
from servonaut.services.vault.format_upgrade import StepRefused
from servonaut.services.vault.formats import ONE
from servonaut.services.vault.items import VaultItemService
from servonaut.services.vault.key_change_questions import KeyChangeQuestion
from servonaut.services.vault.rotation import RotationService
from servonaut.services.vault.team_vault_client import VaultRotationBlockedError, VaultUserError

pytestmark = [pytest.mark.e2e_pr]

ITEM = "66666666-6666-4666-8666-666666666666"  # leak-guard:allow, an invented id


class Stopped(Exception):
    """The run is ended here."""


async def no_devices() -> list[dict[str, Any]]:
    return []


def computer(world: World, name: str) -> SimpleNamespace:
    vaults, api = admin_computer(world, name)

    async def get(path: str) -> dict[str, Any]:
        return world.call("GET", path).json()

    api.get = get
    items = VaultItemService(api, vaults)
    return SimpleNamespace(vaults=vaults, api=api, items=items, service=RotationService(vaults, items))


async def team(world: World, *, member_publishes: bool = True) -> tuple[str, SimpleNamespace]:
    vault_id = world.team()
    world.publish(OWNER)
    if member_publishes:
        world.publish(MEMBER)
    here = computer(world, "here")
    await here.items.write_item(vault_id, ITEM, "secret", {"name": "db", "value": "kept"}, expected_revision=0)
    return vault_id, here


async def upgraded(here: SimpleNamespace, vault_id: str, confirm: Any = lambda overview: True, **more: Any) -> Any:
    return await upgrade.upgrade(here.service, vault_id, devices=no_devices, confirm=confirm, **more)


def stored(world: World, vault_id: str) -> dict[str, Any]:
    return world.cloud._vaults[vault_id]


def is_newer(world: World, vault_id: str) -> bool:
    return stored(world, vault_id)["versions"][-1].get("format", 1) == 2


def recovery_key(world: World, vault_id: str, label: str) -> None:
    made = ONE.new_recovery_key(vault_id=vault_id, label=label, owner=own(world, OWNER))
    status, answer = world.cloud.register_recovery_key(vault_id, made.body, OWNER)
    assert status in (200, 201), answer


@pytest.mark.asyncio
async def test_the_review_changes_nothing(fake_cloud):
    world = World(fake_cloud)
    vault_id, here = await team(world)
    recovery_key(world, vault_id, "safe")

    overview = await upgrade.review(here.service, vault_id, devices=no_devices)

    assert overview.review.blockers == ()
    assert [entry.user_id for entry in overview.review.recipients] == sorted([OWNER, MEMBER])
    assert {"sole_holder", "recovery_keys_removed", "holds_secrets_or_emergency_keys"} <= set(
        overview.review.warnings)
    text = "\n".join(upgrade.describe(overview))
    assert '"safe"' in text and "only person" in text and "cannot be undone" in text
    assert not is_newer(world, vault_id)
    assert here.vaults._state.had_recovery_key(vault_id) is None


@pytest.mark.asyncio
async def test_a_no_sends_nothing(fake_cloud):
    world = World(fake_cloud)
    vault_id, here = await team(world)

    assert await upgraded(here, vault_id, confirm=lambda overview: False) is None

    assert not is_newer(world, vault_id)


@pytest.mark.parametrize("with_recovery_key", [False, True])
@pytest.mark.asyncio
async def test_a_yes_upgrades_and_says_what_changed(fake_cloud, with_recovery_key):
    world = World(fake_cloud)
    vault_id, here = await team(world)
    if with_recovery_key:
        recovery_key(world, vault_id, "safe")

    result = await upgraded(here, vault_id)

    assert is_newer(world, vault_id) and result["version"] == 2
    assert len(result["recipients"]) == 2 and result["lost_access"] == []
    assert result["removed_recovery_keys"] == (['"safe"'] if with_recovery_key else [])
    assert here.vaults._state.had_recovery_key(vault_id) is with_recovery_key
    assert here.vaults._state.sent_key_change(vault_id, OWNER) is None
    vault = await here.vaults.get_vault(vault_id)
    assert here.items.read_item(vault, await here.items.get_item(vault_id, ITEM))["value"] == "kept"
    assert "No vault recovery key can" in upgrade.describe_done(result)[-1]
    with pytest.raises(VaultUserError, match="newer format already"):
        await upgraded(here, vault_id)


@pytest.mark.asyncio
async def test_a_holder_without_keys_is_named_as_losing_access(fake_cloud):
    world = World(fake_cloud)
    vault_id, here = await team(world, member_publishes=False)

    overview = await upgrade.review(here.service, vault_id, devices=no_devices)
    assert overview.review.loses_access == (MEMBER,) and overview.review.without_keys == (MEMBER,)
    assert "LOSE ACCESS" in "\n".join(upgrade.describe(overview))

    result = await upgraded(here, vault_id)
    assert len(result["recipients"]) == 1 and result["lost_access"] == result["update_needed"]
    assert stored(world, vault_id)["grants"].get(MEMBER, {}).get("version") != 2


@pytest.mark.asyncio
async def test_published_keys_that_are_gone_stop_it(fake_cloud):
    world = World(fake_cloud)
    vault_id, here = await team(world)
    identity = world.identity(MEMBER)
    here.vaults._state.pin_keys(MEMBER, bytes.fromhex(identity["fingerprint"]), world.keys_fp(MEMBER))
    del world.cloud._keys_records[identity["identity_id"]]

    with pytest.raises(VaultUserError, match="not upgraded"):
        await upgrade.review(here.service, vault_id, devices=no_devices)


@pytest.mark.parametrize("owed", ["service", "removal", "lost_answer"])
@pytest.mark.asyncio
async def test_no_upgrade_while_a_change_of_the_key_is_open(fake_cloud, owed):
    world = World(fake_cloud)
    vault_id, here = await team(world)
    state = here.vaults._state
    if owed == "service":
        stored(world, vault_id)["rotation"]["required"] = True
    elif owed == "removal":
        state.owe_removal_rotation(vault_id, user_id=OWNER, escrow_id=ITEM, version=1)
    else:
        state.note_sent_key_change(vault_id, user_id=OWNER, version=2, record_hash="AA==", sent_at=time.time())

    with pytest.raises(VaultUserError, match="not upgraded"):
        await upgraded(here, vault_id)
    assert not is_newer(world, vault_id)


@pytest.mark.parametrize("who", ["switched_off", "plain_member"])
@pytest.mark.asyncio
async def test_offered_only_where_the_service_allows_it(fake_cloud, who):
    world = World(fake_cloud)
    vault_id, here = await team(world)
    if who == "switched_off":
        world.cloud.set_format2(publish_keys=True, upgrades=False)
    else:
        world.cloud.set_member_role(vault_id, OWNER, "member")

    with pytest.raises(VaultUserError, match="not upgraded"):
        await upgraded(here, vault_id)
    assert not is_newer(world, vault_id)


@pytest.mark.asyncio
async def test_a_change_after_the_yes_sends_nothing(fake_cloud):
    world = World(fake_cloud)
    vault_id, here = await team(world)

    def confirm(overview: Any) -> bool:
        world.cloud.set_member_role(vault_id, MEMBER, "admin")
        return True

    with pytest.raises(VaultUserError, match="changed since you looked"):
        await upgraded(here, vault_id, confirm)
    assert not is_newer(world, vault_id)


@pytest.mark.parametrize("other", ["upgrade", "key_change"])
@pytest.mark.parametrize("when", ["after_the_yes", "at_the_send"])
@pytest.mark.asyncio
async def test_of_two_changes_at_once_exactly_one_goes_through(fake_cloud, other, when):
    world = World(fake_cloud)
    vault_id, here = await team(world)
    there = computer(world, "there")

    async def the_other() -> None:
        if other == "upgrade":
            assert await upgraded(there, vault_id)
        else:
            await there.service.rotate(vault_id)

    async def confirm(overview: Any) -> bool:
        if when == "after_the_yes":
            await the_other()
        return True

    if when == "at_the_send":
        send = here.vaults._signed

        async def late(method: str, path: str, payload: Any = None) -> Any:
            if path.endswith("/rotate"):
                await the_other()
            return await send(method, path, payload)

        here.vaults._signed = late

    with pytest.raises(VaultUserError, match="newer format already|changed"):
        await upgraded(here, vault_id, confirm)

    assert stored(world, vault_id)["current_version"] == 2
    assert is_newer(world, vault_id) is (other == "upgrade")
    assert here.vaults._state.sent_key_change(vault_id, OWNER) is None


def _raise(*_args: Any, **_more: Any) -> Any:
    raise Stopped()


@pytest.mark.parametrize("step", [
    "confirm", "second_read", "pin_identity", "had_key", "note", "before_the_send",
    "after_the_send", "settle",
])
@pytest.mark.asyncio
async def test_a_stop_at_every_step_can_be_taken_up_again(fake_cloud, step):
    world = World(fake_cloud)
    vault_id, here = await team(world)
    recovery_key(world, vault_id, "safe")
    state, send = here.vaults._state, here.vaults._signed
    put_back: list[tuple[Any, str]] = []

    def broken(target: Any, name: str, stand_in: Any = _raise) -> None:
        setattr(target, name, stand_in)
        put_back.append((target, name))

    async def cut(method: str, path: str, payload: Any = None) -> Any:
        if not path.endswith("/rotate"):
            return await send(method, path, payload)
        if step == "after_the_send":
            await send(method, path, payload)
        raise Stopped()

    def confirm(overview: Any) -> bool:
        if step == "confirm":
            raise Stopped()
        if step == "second_read":
            broken(here.vaults, "get_vault")
        if step == "settle":
            broken(state, "settle_rotation")
        return True

    if step == "pin_identity":
        broken(here.vaults._pins, "observe")
    elif step == "had_key":
        broken(state, "record_had_recovery_key")
    elif step == "note":
        broken(state, "note_sent_key_change")
    elif step in ("before_the_send", "after_the_send"):
        broken(here.vaults, "_signed", cut)

    went_through = step in ("after_the_send", "settle")
    if went_through:
        assert await upgraded(here, vault_id, confirm)
    else:
        with pytest.raises((Stopped, VaultUserError)):
            await upgraded(here, vault_id, confirm)
    assert is_newer(world, vault_id) is went_through

    for target, name in put_back:
        delattr(target, name)
    if went_through:
        assert state.had_recovery_key(vault_id) is True
        vault = await here.vaults.get_vault(vault_id)
        assert here.vaults.open_my_grant(vault, for_newer=True)
    elif step == "before_the_send":
        # A request that may still be on its way is waited for, then forgotten.
        with pytest.raises(VaultUserError, match="not known"):
            await upgraded(here, vault_id)
        state.forget_sent_key_change(vault_id, user_id=OWNER)
        assert await upgraded(here, vault_id)
    else:
        assert await upgraded(here, vault_id)
    assert is_newer(world, vault_id)


@pytest.mark.asyncio
async def test_your_own_devices_that_need_an_update_are_named(fake_cloud):
    world = World(fake_cloud)
    vault_id, here = await team(world)

    async def devices() -> list[dict[str, Any]]:
        return [
            {"device_id": "old", "name": "Old laptop", "status": "active", "max_vault_format": 1},
            {"device_id": "new", "name": "New laptop", "status": "active", "max_vault_format": 2},
            {"device_id": "gone", "name": "Lost phone", "status": "revoked"},
        ]

    overview = await upgrade.review(here.service, vault_id, devices=devices)

    assert [overview.devices[key] for key in overview.review.own_devices_outdated
            if key in overview.devices] == ["Old laptop"]
    assert "Lost phone" not in "\n".join(upgrade.describe(overview))


@pytest.mark.asyncio
async def test_reading_again_asks_nothing_that_was_not_asked(fake_cloud):
    asked: list[str] = []

    def ask(question: Any) -> bool:
        asked.append(question.prompt)
        return True

    answers = upgrade._Answers(ask)
    first, second = KeyChangeQuestion(("one",), "One?"), KeyChangeQuestion(("two",), "Two?")
    assert await answers.ask(first) is True

    answers.closed = True
    assert await answers.ask(first) is True and asked == ["One?"]
    with pytest.raises(StepRefused, match="changed since you looked"):
        await answers.ask(second)
    assert upgrade._Answers(None).ask is None


@pytest.mark.asyncio
async def test_a_personal_vault_is_upgraded_without_the_only_holder_warning(fake_cloud):
    world = World(fake_cloud)
    here = computer(world, "here")
    # Made before the keys are published, so it has the first format.
    local = here.vaults._identity_store.identity
    vault_id = (await here.vaults.create_personal("Mine", local))["vault_id"]
    world.publish(OWNER)

    overview = await upgrade.review(here.service, vault_id, devices=no_devices)
    assert "sole_holder" not in overview.review.warnings
    result = await upgraded(here, vault_id)

    assert is_newer(world, vault_id) and len(result["recipients"]) == 1


@pytest.mark.asyncio
async def test_an_item_that_cannot_be_wrapped_again_is_shown_and_stops_the_upgrade(fake_cloud):
    world = World(fake_cloud)
    vault_id, here = await team(world)
    item = world.cloud._items[vault_id][ITEM]
    item["wrap_signature"] = item["content_signature"]

    overview = await upgrade.review(here.service, vault_id, devices=no_devices)

    assert overview.items_problem and overview.items_problem in upgrade.describe(overview)
    with pytest.raises(VaultUserError, match="not upgraded.*then upgrade again"):
        await upgraded(here, vault_id)
    assert not is_newer(world, vault_id)


def test_an_item_question_nobody_can_answer_names_the_upgrade():
    said = upgrade._reworded(
        "The vault key was not changed: somebody has to say whether to keep it. Run `servonaut vault rotate "
        "--vault v` in a terminal. Until somebody has answered, the vault takes no item changes and no new members.")

    assert said == "somebody has to say whether to keep it. Run `servonaut vault upgrade --vault v` in a terminal."


@pytest.mark.parametrize("with_key", [False, True])
@pytest.mark.asyncio
async def test_a_lost_answer_keeps_whether_there_was_a_recovery_key(fake_cloud, with_key):
    world = World(fake_cloud)
    vault_id, here = await team(world)
    if with_key:
        recovery_key(world, vault_id, "safe")
    send, read = here.vaults._signed, here.vaults.get_vault

    async def unreachable(_vault_id: str) -> Any:
        raise ConnectionError("gone")

    async def lost(method: str, path: str, payload: Any = None) -> Any:
        answer = await send(method, path, payload)
        if path.endswith("/rotate"):
            here.vaults.get_vault = unreachable
            raise ConnectionError("gone")
        return answer

    here.vaults._signed = lost
    with pytest.raises(VaultUserError, match="not known"):
        await upgraded(here, vault_id)

    assert is_newer(world, vault_id)
    assert here.vaults._state.had_recovery_key(vault_id) is with_key
    here.vaults.get_vault = read
    await here.vaults.get_vault(vault_id)
    assert here.vaults._state.sent_key_change(vault_id, OWNER) is None
    assert "went through" in here.vaults.take_earlier_change(vault_id)


@pytest.mark.asyncio
async def test_a_recovery_key_added_since_a_refused_try_is_not_forgotten(fake_cloud):
    world = World(fake_cloud)
    vault_id, here = await team(world)
    here.vaults._state.record_had_recovery_key(vault_id, False)
    recovery_key(world, vault_id, "added elsewhere")

    await here.vaults.get_vault(vault_id)

    assert here.vaults._state.had_recovery_key(vault_id) is True


@pytest.mark.parametrize("owed, reason", [
    ("removal", "a recovery key was removed"), ("service", "due to be changed"),
])
@pytest.mark.asyncio
async def test_what_stops_the_owed_change_too_is_said_at_once(fake_cloud, owed, reason):
    world = World(fake_cloud)
    vault_id, here = await team(world)
    if owed == "removal":
        here.vaults._state.owe_removal_rotation(vault_id, user_id=OWNER, escrow_id=ITEM, version=1)
    else:
        stored(world, vault_id)["rotation"]["required"] = True

    def blocked(*_args: Any) -> Any:
        raise VaultRotationBlockedError("Key rotation did not run: remove it with `servonaut vault escrow remove`.")

    here.service._checked_escrows = blocked

    with pytest.raises(VaultUserError) as refused:
        await upgraded(here, vault_id)

    said = str(refused.value)
    assert reason in said and "stopped as well: remove it with `servonaut vault escrow remove`." in said


@pytest.mark.asyncio
async def test_what_the_yes_is_told_about_recovery_keys_and_a_personal_vault(fake_cloud):
    world = World(fake_cloud)
    here = computer(world, "here")
    vault_id = (await here.vaults.create_personal("Mine", here.vaults._identity_store.identity))["vault_id"]
    world.publish(OWNER)

    async def devices() -> list[dict[str, Any]]:
        return [{"device_id": "old", "name": "Old laptop", "status": "active", "max_vault_format": 1}]

    text = "\n".join(upgrade.describe(await upgrade.review(here.service, vault_id, devices=devices)))

    assert "After the upgrade no vault recovery key opens this vault." in text
    assert "Memory Sync and config sync stop on them" in text and text.count("Old laptop") == 1


@pytest.mark.asyncio
async def test_the_only_holder_warning_says_there_is_no_recovery_key(fake_cloud):
    world = World(fake_cloud)
    vault_id, here = await team(world)

    overview = await upgrade.review(here.service, vault_id, devices=no_devices)
    accepted = dict(upgrade.grave(overview))

    assert "no vault recovery key opens this vault" in accepted["sole_holder"]
    text = upgrade.describe(overview)
    assert sum("no vault recovery key opens this vault" in line for line in text) == 1


@pytest.mark.parametrize("source", [key_change_items, rotation], ids=["items", "rotation"])
def test_no_refusal_of_a_key_change_is_left_unreworded(source):
    said = []
    for node in ast.walk(ast.parse(inspect.getsource(source))):
        if isinstance(node, ast.JoinedStr):
            said.append("".join(part.value if isinstance(part, ast.Constant) else "X" for part in node.values))
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            said.append(node.value)
    assert any("rotate again" in sentence or "change the vault key again" in sentence for sentence in said)

    for sentence in map(upgrade._reworded, said):
        for left in ("rotate again", "change the vault key again", "vault rotate", "The vault key was not changed",
                     "Key rotation did not run"):
            # The bare start of a sentence is what is taken off.
            assert left not in sentence or sentence.strip().rstrip(":") == left, sentence


@pytest.mark.asyncio
async def test_an_old_recovery_key_that_stops_the_owed_change_is_no_circle(fake_cloud):
    world = World(fake_cloud)
    # The other person made the vault's key; the signed-in one owns the team and the recovery key.
    vault_id = world.cloud.seed_team(MEMBER, OWNER)["vault_id"]
    world.cloud.set_member_role(vault_id, MEMBER, "admin")
    world.cloud.set_member_role(vault_id, OWNER, "owner")
    recovery_key(world, vault_id, "from before")
    reset_identity(world, vault_id, OWNER)
    world.publish(MEMBER)
    world.cloud.grant_from(vault_id, MEMBER, OWNER)
    stored(world, vault_id)["rotation"]["required"] = True
    here = computer(world, "new-computer")
    escrow_id = (await here.vaults.get_vault(vault_id))["escrow"][0]["escrow_id"]

    with pytest.raises(VaultUserError) as refused:
        await upgraded(here, vault_id)
    assert "servonaut vault rotate" in str(refused.value) and "escrow remove" in str(refused.value)
    with pytest.raises(VaultRotationBlockedError, match="escrow remove"):
        await here.service.rotate(vault_id)

    await recovery_key_admin.remove_key(here.vaults, vault_id, escrow_id, confirm=lambda *_shown: True)
    await here.service.rotate(vault_id)

    assert await upgraded(here, vault_id)
    assert is_newer(world, vault_id)


@pytest.mark.asyncio
async def test_somebody_never_seen_here_is_marked_and_the_vault_is_named(fake_cloud):
    world = World(fake_cloud)
    vault_id, here = await team(world)
    fresh = computer(world, "fresh")

    first = await upgrade.review(fresh.service, vault_id, devices=no_devices)
    known = await upgrade.review(here.service, vault_id, devices=no_devices)

    assert first.unseen == {MEMBER} and not known.unseen
    assert "never seen on this computer before" in "\n".join(upgrade.describe(first))
    assert "never seen" not in "\n".join(upgrade.describe(known))
    assert first.vault == f'"{stored(world, vault_id)["name"]}" ({vault_id})'


def test_the_grave_lines_stand_next_to_the_question_and_long_lists_are_cut():
    lines = upgrade.describe_done({
        "vault": "v", "version": 2, "recipients": [f"p{number}" for number in range(9)], "lost_access": [],
        "update_needed": [], "own_devices_to_update": [], "removed_recovery_keys": []})

    assert lines[1] == "Can open it: p0, p1, p2, p3, p4 and 4 more."


@pytest.mark.asyncio
async def test_what_weighs_most_is_shown_last(fake_cloud):
    world = World(fake_cloud)
    vault_id, here = await team(world, member_publishes=False)
    recovery_key(world, vault_id, "safe")

    lines = upgrade.describe(await upgrade.review(here.service, vault_id, devices=no_devices))

    start = next(number for number, line in enumerate(lines) if line.startswith("LOSE ACCESS"))
    assert len(lines) - start <= 6 and '"safe"' in "\n".join(lines[start:])


@pytest.mark.asyncio
async def test_a_report_remembered_from_a_read_keeps_that_person_out_of_the_upgrade(fake_cloud):
    world = World(fake_cloud)
    vault_id, here = await team(world)
    before = copy.deepcopy((world.cloud._vaults[vault_id], world.cloud._identities[MEMBER]))
    world.cloud.report_identity_compromised(MEMBER)
    await here.vaults.get_vault(vault_id)
    # The service takes the report back.
    world.cloud._vaults[vault_id], world.cloud._identities[MEMBER] = before

    result = await upgraded(here, vault_id)

    assert len(result["recipients"]) == 1 and len(result["lost_access"]) == 1
    assert stored(world, vault_id)["grants"].get(MEMBER, {}).get("version") != 2


@pytest.mark.asyncio
async def test_an_upgrade_ends_a_refused_removal_without_asking(fake_cloud, monkeypatch):
    world = World(fake_cloud)
    vault_id, here = await team(world)
    recovery_key(world, vault_id, "safe")
    listed = (await here.vaults.get_vault(vault_id))["escrow"][0]["escrow_id"]

    signed = here.vaults._signed

    async def forbidden(method: str, *args: Any, **kwargs: Any) -> Any:
        if method != "DELETE":
            return await signed(method, *args, **kwargs)
        raise APIError(status=403, code="forbidden", message="not you")

    with monkeypatch.context() as patched:
        patched.setattr(here.vaults, "_signed", forbidden)
        with pytest.raises(recovery_key_admin.RemovalRefused):
            await recovery_key_admin.remove_key(here.vaults, vault_id, listed, confirm=lambda *_shown: True)
    assert listed in here.vaults._state.refused_recovery_removals(vault_id)

    result = await upgraded(here, vault_id)

    assert result["removed_recovery_keys"] == ['"safe"']
    assert here.vaults._state.refused_recovery_removals(vault_id) == {}


@pytest.mark.parametrize("what", ["every-write", "ending-the-mark"])
@pytest.mark.asyncio
async def test_an_upgrade_this_computer_cannot_note_is_made_and_says_so(fake_cloud, monkeypatch, what):
    world = World(fake_cloud)
    vault_id, here = await team(world)
    state = here.vaults._state
    send = here.vaults.send_key_change

    def full(*_args: Any, **_kwargs: Any) -> None:
        raise OSError(errno.ENOSPC, "No space left on device")

    async def then_full(*args: Any, **kwargs: Any) -> Any:
        answer = await send(*args, **kwargs)
        monkeypatch.setattr(state, "_write" if what == "every-write" else "end_refused_removals", full)
        return answer

    monkeypatch.setattr(here.vaults, "send_key_change", then_full)

    result = await upgraded(here, vault_id)

    assert is_newer(world, vault_id)
    assert result["state_note"].startswith("The key was changed; this computer could not note it")
    assert result["state_note"] in upgrade.describe_done(result)

