"""Upgrading a vault with the app's own code against the vault fake."""

from __future__ import annotations

import ast
import asyncio
import base64
import copy
import errno
import inspect
import re
import time
from datetime import date, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from e2e.journeys.vault.test_fake_vault_format2 import MEMBER, OWNER, World
from e2e.journeys.vault.test_fake_vault_reported_owner_app import admin_computer, own, reset_identity
from e2e.journeys.vault.test_reported_holder_cli import _write_item
from servonaut.services.api_client import APIError
from servonaut.services.format2_switch import Format2Switch
from servonaut.services.vault.grant_processor import GrantProcessor
from servonaut.services.vault import (
    key_change_items,
    recovery_key_admin,
    recovery_reminder,
    recovery_setup,
    rotation,
    upgrade,
)
from servonaut.services.vault.errors import done_before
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


async def _no_reset() -> bool:
    return False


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
    assert '"safe"' in text and "you are the only owner or admin." in text and "cannot be undone" in text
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

    assert "Your identity recovery key opens it if you lose every device." in text
    assert "no vault recovery key opens" not in text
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

    await recovery_key_admin.remove_key(
        here.vaults, vault_id, escrow_id, confirm=lambda *_shown: True, reset_waits=_no_reset)
    await here.service.rotate(vault_id)

    assert await upgraded(here, vault_id)
    assert is_newer(world, vault_id)


@pytest.mark.asyncio
async def test_somebody_new_on_this_computer_stays_marked_however_often_it_reads(fake_cloud, monkeypatch):
    world = World(fake_cloud)
    vault_id, here = await team(world)
    added_since(here, vault_id, MEMBER)
    today = date.today()
    mark = f"[new on this computer since {today.day} {today:%b}] "

    for _read in range(3):
        overview = await upgrade.review(here.service, vault_id, devices=no_devices)
        line = next(line for line in upgrade.describe(overview) if f'user {MEMBER} "' in line)
        assert line.startswith(f"  {mark}")
    assert OWNER not in overview.marks
    assert overview.vault == f'"{stored(world, vault_id)["name"]}" ({vault_id})'

    monkeypatch.setattr(upgrade, "_today", lambda: today + timedelta(days=30))
    later = await upgrade.review(here.service, vault_id, devices=no_devices)
    assert later.marks == {}


@pytest.mark.asyncio
async def test_a_person_pinned_before_the_day_was_noted_has_no_mark(fake_cloud):
    world = World(fake_cloud)
    vault_id, here = await team(world)
    here.vaults._state.update(lambda state: state.pop("pin_days", None))

    overview = await upgrade.review(here.service, vault_id, devices=no_devices)

    assert overview.marks == {}


def added_since(here: SimpleNamespace, vault_id: str, user_id: int) -> None:
    """As if the first reading of this vault here had not shown them."""
    def forget(state: dict[str, Any]) -> None:
        state["first_vault_reads"][vault_id]["user_ids"].remove(user_id)

    here.vaults._state.update(forget)


def rows_of(world: World, vault_id: str) -> dict[int, dict[str, Any]]:
    return {row["user_id"]: row for row in stored(world, vault_id)["roster"]}


@pytest.mark.parametrize("copied", ["", " ", "\u200b", "capitals"], ids=["same", "spaces", "invisible", "capitals"])
@pytest.mark.asyncio
async def test_two_people_under_one_name_are_both_marked(fake_cloud, copied):
    world = World(fake_cloud)
    vault_id, here = await team(world)
    rows = rows_of(world, vault_id)
    name = "Grace Example"
    rows[OWNER]["display_name"] = name
    rows[MEMBER]["display_name"] = name.upper() if copied == "capitals" else f"{name[:2]}{copied.strip()}{name[2:]}{copied}"

    overview = await upgrade.review(here.service, vault_id, devices=no_devices)

    assert f"same name as user {OWNER}" in overview.marks[MEMBER]


@pytest.mark.asyncio
async def test_a_name_this_computer_noted_for_another_user_is_marked(fake_cloud):
    world = World(fake_cloud)
    vault_id, here = await team(world)
    here.vaults._state.remember_names({999: "Grace Example <grace@example.com>"})
    rows_of(world, vault_id)[MEMBER]["display_name"] = "Grace Example"

    overview = await upgrade.review(here.service, vault_id, devices=no_devices)

    assert "same name as user 999" in overview.marks[MEMBER]


@pytest.mark.asyncio
async def test_a_name_cannot_stand_for_lines_of_the_review_and_no_id_of_the_hint_is_shown(
    fake_cloud, monkeypatch,
):
    world = World(fake_cloud)
    vault_id, here = await team(world)
    padded = "Old" + " " * 90 + "No access until they update Servonaut:" + "\u2003" * 90 + "Intern"
    rows_of(world, vault_id)[MEMBER]["display_name"] = padded
    read = here.vaults.get_vault

    async def with_a_hint(wanted: str) -> Any:
        vault = await read(wanted)
        vault["format_upgrade"] = {"enabled": True, "own_devices_outdated": ["\x1b[2J\nevil"]}
        return vault

    monkeypatch.setattr(here.vaults, "get_vault", with_a_hint)

    async def hinted(*_args: Any) -> list[dict[str, Any]]:
        return []

    overview = await upgrade.review(here.service, vault_id, devices=hinted)
    lines = upgrade.describe(overview)

    assert not any("\x1b" in line or "\n" in line or "evil" in line for line in lines)
    assert "  one more device the service names" in lines
    line = next(line for line in lines if f'user {MEMBER} "' in line)
    assert "  " not in line.strip() and len(line) < 220


@pytest.mark.asyncio
async def test_the_code_of_a_review_is_good_for_exactly_that_review(fake_cloud):
    world = World(fake_cloud)
    vault_id, here = await team(world)
    recovery_key(world, vault_id, "safe")
    shown = await upgrade.review(here.service, vault_id, devices=no_devices)
    code, other_code = shown.code(), shown.code()

    again = await upgrade.review(here.service, vault_id, devices=no_devices)
    assert again.agreed_by(code) and again.agreed_by(code.lower()) and code != other_code
    assert not again.agreed_by("") and not again.agreed_by("AAAAAAAA-AAAAAAAA-AAAAAAAA-AAAAAAAA")
    assert re.fullmatch(r"(?:[A-Z2-7]{8}-){3}[A-Z2-7]{8}", code)

    # A change of a name past the point where it is cut shows nowhere and still counts.
    row = rows_of(world, vault_id)[MEMBER]
    row["display_name"] = "Long " * 20
    long = await upgrade.review(here.service, vault_id, devices=no_devices)
    code = long.code()
    row["display_name"] = "Long " * 20 + "tail"
    changed = await upgrade.review(here.service, vault_id, devices=no_devices)
    assert upgrade.describe(changed) == upgrade.describe(long) and not changed.agreed_by(code)

    result = await upgraded(here, vault_id, confirm=lambda overview: overview.agreed_by(changed.code()))
    assert result["lost_access_user_ids"] == []
    assert [person["user_id"] for person in result["recipient_details"]] == sorted([OWNER, MEMBER])
    assert all(len(person["safety_number"].split()) == 12 for person in result["recipient_details"])


@pytest.mark.asyncio
async def test_somebody_who_holds_the_key_and_would_drop_out_is_named_with_a_way_out(fake_cloud):
    world = World(fake_cloud)
    vault_id, here = await team(world)
    world.cloud.set_member_role(vault_id, MEMBER, "viewer")
    rows_of(world, vault_id)[MEMBER].update(status="granted", grant_status="granted")

    with pytest.raises(VaultUserError) as caught:
        await upgraded(here, vault_id)
    assert f'user {MEMBER} "User {MEMBER}' in str(caught.value) and "(Viewer)" in str(caught.value)
    assert "(user" not in str(caught.value) and "servonaut vault rotate" in str(caught.value)

    await here.service.rotate(vault_id)
    assert rows_of(world, vault_id)[MEMBER]["status"] == "not_eligible"
    result = await upgraded(here, vault_id)

    assert [person["user_id"] for person in result["recipient_details"]] == [OWNER]


@pytest.mark.parametrize("when", ["looking", "before-the-request"])
@pytest.mark.asyncio
async def test_notes_that_cannot_be_written_send_nothing_and_say_so(fake_cloud, monkeypatch, when):
    world = World(fake_cloud)
    vault_id, here = await team(world)
    state = here.vaults._state

    def full(*_args: Any, **_kwargs: Any) -> None:
        raise OSError(errno.ENOSPC, "No space left on device")

    def yes(_overview: Any) -> bool:
        monkeypatch.setattr(state, "_write", full)
        return True

    if when == "looking":
        monkeypatch.setattr(state, "_write", full)
    with pytest.raises(VaultUserError, match="Nothing was sent"):
        await upgraded(here, vault_id, confirm=yes)

    assert not is_newer(world, vault_id)


@pytest.mark.parametrize("before", [None, True], ids=["nothing-noted", "noted"])
@pytest.mark.asyncio
async def test_a_clear_no_puts_back_what_was_noted_about_a_recovery_key(fake_cloud, monkeypatch, before):
    world = World(fake_cloud)
    vault_id, here = await team(world)
    if before is not None:
        here.vaults._state.record_had_recovery_key(vault_id, before)

    signed = here.vaults._signed

    async def refused(method: str, path: str, *args: Any, **kwargs: Any) -> Any:
        if not path.endswith("/rotate"):
            return await signed(method, path, *args, **kwargs)
        raise APIError(status=409, code="stale_version", message="changed")

    monkeypatch.setattr(here.vaults, "_signed", refused)
    with pytest.raises((VaultUserError, APIError)):
        await upgraded(here, vault_id)

    assert here.vaults._state.had_recovery_key(vault_id) is before


@pytest.mark.parametrize("status, code, said, clear", [
    (503, "feature_disabled", "The vault was not upgraded", True),
    (503, "vault_read_only", "", True),
    (408, "timeout", "not known yet whether it went through", False),
], ids=["switched-off", "read-only", "timed-out"])
@pytest.mark.asyncio
async def test_an_upgrade_tells_a_clear_no_from_a_lost_answer(fake_cloud, monkeypatch, status, code, said, clear):
    world = World(fake_cloud)
    vault_id, here = await team(world)
    signed = here.vaults._signed

    async def answered(method: str, path: str, *args: Any, **kwargs: Any) -> Any:
        if not path.endswith("/rotate"):
            return await signed(method, path, *args, **kwargs)
        raise APIError(status=status, code=code, message="not now")

    monkeypatch.setattr(here.vaults, "_signed", answered)
    with pytest.raises((VaultUserError, APIError), match=said) as caught:
        await upgraded(here, vault_id)

    assert ("lost" in str(caught.value)) is not clear
    sent = here.vaults._state.sent_key_change(vault_id, OWNER)
    assert (sent is None) is clear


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
            await recovery_key_admin.remove_key(
                here.vaults, vault_id, listed, confirm=lambda *_shown: True, reset_waits=_no_reset)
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



def older_computer(world: World, name: str) -> SimpleNamespace:
    """The owner's other computer, its app without the newer format."""
    here = computer(world, name)
    api = here.api
    api.format2 = Format2Switch(False)

    async def request_signed(method: str, path: str, *, json: dict, device: Any) -> dict:
        response = world.call(method, path, None if method == "GET" else json, header=None)
        answer = response.json()
        if response.status_code >= 400:
            error = answer.get("error") if isinstance(answer.get("error"), dict) else answer
            raise APIError(code=str(error.get("code")), message="refused", status=response.status_code,
                           details=error.get("details"))
        return answer

    async def get(path: str) -> dict[str, Any]:
        return world.call("GET", path, header=None).json()

    api.request_signed, api.get = request_signed, get
    here.vaults._switch = Format2Switch(False)
    return here


#: Sharing, custody, import and a new recovery key open the grant first, as "open" does below.
DOORS = {
    "write": lambda here, vault_id: here.items.write_item(
        vault_id, ITEM, "secret", {"name": "db", "value": "old"}, expected_revision=1),
    "key-change": lambda here, vault_id: here.service.rotate(vault_id),
}


@pytest.mark.parametrize("secret", [True, False], ids=["with-a-secret", "without"])
@pytest.mark.asyncio
async def test_the_app_without_the_newer_format_says_update_at_every_door(fake_cloud, secret):
    world = World(fake_cloud)
    vault_id = world.team()
    world.publish(OWNER)
    world.publish(MEMBER)
    here = computer(world, "here")
    if secret:
        await here.items.write_item(vault_id, ITEM, "secret", {"name": "db", "value": "kept"}, expected_revision=0)
    await upgraded(here, vault_id)
    old = older_computer(world, "old")

    async def open_grant() -> None:
        old.vaults.open_my_grant(await old.vaults.get_vault(vault_id))

    async def grant_run() -> None:
        await GrantProcessor(old.vaults).process_auto_grants(await old.vaults.get_vault(vault_id))

    for name, door in (("open", open_grant), ("grant-run", grant_run)):
        with pytest.raises(Exception) as caught:
            await door()
        assert "update Servonaut" in str(caught.value), (name, repr(caught.value))
    for name, call in DOORS.items():
        with pytest.raises(Exception) as caught:
            await call(old, vault_id)
        assert "update Servonaut" in str(caught.value), (name, repr(caught.value))


STRANGER = 5555


def add_stranger(world: World, vault_id: str, name: str, email: str = "mallory@example.test") -> None:  # leak-guard:allow
    """A row the service adds, with an identity and keys of its own."""
    world.cloud.seed_identity(STRANGER)
    world.publish(STRANGER)
    world.cloud.add_waiting_member(vault_id, STRANGER, approved_by=OWNER)
    rows_of(world, vault_id)[STRANGER].update(display_name=name, name=name, email=email, status="awaiting_grant")


@pytest.mark.parametrize("name, email, said", [
    ("User 4243\u3164", "user-4243@example.test", "same name as user 4243"),  # leak-guard:allow
    ("User 4243\ufe0f", "mallory@example.test", "same name as user 4243"),  # leak-guard:allow
    ("User\u28004243\u034f", "mallory@example.test", "same name as user 4243"),  # leak-guard:allow
    ("Robert", "user-4243@example.test", "same e-mail address as user 4243"),  # leak-guard:allow
    ("user-4243@example.test", "mallory@example.test", "same e-mail address as user 4243"),  # leak-guard:allow
    ("User 4243 <user-4243@example.test>", "mallory@example.test", "same name as user 4243"),  # leak-guard:allow
], ids=["filler", "variant", "blank", "address", "address-as-name", "label-as-name"])
@pytest.mark.asyncio
async def test_somebody_who_reads_like_a_member_is_marked(fake_cloud, name, email, said):
    world = World(fake_cloud)
    vault_id, here = await team(world)
    add_stranger(world, vault_id, name, email)

    overview = await upgrade.review(here.service, vault_id, devices=no_devices)

    assert said in overview.marks[STRANGER]


@pytest.mark.parametrize("name", ['" [checked on this computer] "', "\u201d [checked] \u201e", "\u00bb ok \u02ba"],
                         ids=["plain", "curly", "angle"])
@pytest.mark.asyncio
async def test_everything_before_the_first_quotation_mark_is_ours(fake_cloud, name):
    world = World(fake_cloud)
    vault_id, here = await team(world)
    add_stranger(world, vault_id, name)

    overview = await upgrade.review(here.service, vault_id, devices=no_devices)
    line = next(line for line in upgrade.describe(overview) if f'user {STRANGER} "' in line)

    ours, foreign = line.split('"', 1)
    assert ours.startswith("  ") and ours.endswith(f"user {STRANGER} ") and "checked" not in ours
    assert foreign.count('"') == 1 and foreign.endswith('"') and foreign.count("'") >= 2


@pytest.mark.asyncio
async def test_who_the_first_reading_showed_is_not_marked_as_new(fake_cloud, monkeypatch):
    world = World(fake_cloud)
    vault_id, here = await team(world)
    add_stranger(world, vault_id, "Robert")
    today = date.today()

    overview = await upgrade.review(here.service, vault_id, devices=no_devices)
    lines = upgrade.describe(overview)

    assert overview.marks[STRANGER] == (f"new on this computer since {today.day} {today:%b}",)
    assert MEMBER not in overview.marks
    sentence = f"This computer has known this vault only since {today.day} {today:%b}, so it cannot say"
    assert any(line.startswith(sentence) for line in lines)
    monkeypatch.setattr(upgrade, "_today", lambda: today + timedelta(days=30))
    later = await upgrade.review(here.service, vault_id, devices=no_devices)
    assert later.marks == {} and later.known_since == ""


@pytest.mark.asyncio
async def test_a_vault_known_before_goes_by_the_day_of_the_pin(fake_cloud):
    world = World(fake_cloud)
    vault_id, here = await team(world)
    here.vaults._state.update(lambda state: state.pop("first_vault_reads", None))

    overview = await upgrade.review(here.service, vault_id, devices=no_devices)

    assert any(mark.startswith("new on this computer") for mark in overview.marks[MEMBER])
    assert overview.known_since == ""


def turned_round(vault: dict[str, Any], which: str) -> dict[str, Any]:
    changed = copy.deepcopy(vault)
    if which == "people":
        changed["roster"].reverse()
    elif which == "recovery-keys":
        changed["escrow"].reverse()
    else:
        for value in changed["format_upgrade"].values():
            if isinstance(value, list):
                value.reverse()
    return changed


@pytest.mark.parametrize("which", ["people", "recovery-keys", "hint", "items", "devices"])
@pytest.mark.asyncio
async def test_the_code_does_not_depend_on_the_order_of_an_answer(fake_cloud, monkeypatch, which):
    world = World(fake_cloud)
    vault_id, here = await team(world)
    add_stranger(world, vault_id, "Robert")
    recovery_key(world, vault_id, "first")
    recovery_key(world, vault_id, "second")
    await here.items.write_item(
        vault_id, ITEM.replace("6", "7"), "secret", {"name": "web", "value": "kept"}, expected_revision=0)
    rows = [{"device_id": f"device-{number}", "status": "active", "name": f"laptop {number}"} for number in (1, 2)]
    turned = False

    async def devices() -> list[dict[str, Any]]:
        return rows[::-1] if turned and which == "devices" else rows

    read, listing = here.vaults.get_vault, here.service._all_item_metadata

    async def get_vault(wanted: str, **more: Any) -> Any:
        vault = await read(wanted, **more)
        return turned_round(vault, which) if turned and which in ("people", "recovery-keys", "hint") else vault

    async def items(*args: Any) -> Any:
        found = await listing(*args)
        return found[::-1] if turned and which == "items" else found

    monkeypatch.setattr(here.vaults, "get_vault", get_vault)
    monkeypatch.setattr(here.service, "_all_item_metadata", items)
    code = (await upgrade.review(here.service, vault_id, devices=devices)).code()
    turned = True

    assert (await upgrade.review(here.service, vault_id, devices=devices)).agreed_by(code)


@pytest.mark.asyncio
async def test_a_note_that_cannot_be_put_back_keeps_the_refusal(fake_cloud, monkeypatch):
    world = World(fake_cloud)
    vault_id, here = await team(world)
    signed = here.vaults._signed

    def full(*_args: Any) -> None:
        raise OSError(errno.ENOSPC, "No space left on device")

    async def refused(method: str, path: str, *args: Any, **kwargs: Any) -> Any:
        if not path.endswith("/rotate"):
            return await signed(method, path, *args, **kwargs)
        monkeypatch.setattr(here.vaults._state, "restore_had_recovery_key", full)
        raise APIError(status=403, code="forbidden", message="not you")

    monkeypatch.setattr(here.vaults, "_signed", refused)
    with pytest.raises(VaultUserError) as caught:
        await upgraded(here, vault_id)

    assert "not upgraded" in str(caught.value) and "could not put its note" in str(caught.value)


OLD_DOORS = {
    "review": lambda here, vault_id: upgrade.review(here.service, vault_id, devices=no_devices),
    "upgrade": lambda here, vault_id: upgraded(here, vault_id),
    "list-recovery-keys": lambda here, vault_id: recovery_key_admin.list_keys(here.vaults, vault_id),
    "delete-item": lambda here, vault_id: here.items.delete_item(vault_id, ITEM, 1),
    "remove-recovery-key": lambda here, vault_id: recovery_key_admin.remove_key(
        here.vaults, vault_id, "safe", confirm=lambda *_shown: True, reset_waits=_no_reset),
}


@pytest.mark.parametrize("door", OLD_DOORS)
@pytest.mark.asyncio
async def test_an_app_without_the_newer_format_says_to_update(fake_cloud, door):
    world = World(fake_cloud)
    vault_id, here = await team(world)
    recovery_key(world, vault_id, "safe")
    assert await upgraded(here, vault_id)
    old = older_computer(world, "old")

    with pytest.raises(VaultUserError, match="update Servonaut"):
        await OLD_DOORS[door](old, vault_id)

    assert not stored_item(world, vault_id).get("deleted_at")


def stored_item(world: World, vault_id: str) -> dict[str, Any]:
    return world.cloud._items[vault_id][ITEM]


def changed_rows(here: SimpleNamespace, monkeypatch, change: Any, *, attempts: int = 99) -> list[int]:
    """The item list goes through *change* for the first *attempts* listings; returns their count."""
    listing = here.items.list_items
    listed: list[int] = []

    async def changed(*args: Any, **more: Any) -> Any:
        page = await listing(*args, **more)
        listed.append(1)
        if len(listed) > attempts:
            return page
        return {**page, "data": [change(dict(row)) for row in page["data"]]}

    monkeypatch.setattr(here.items, "list_items", changed)
    return listed


@pytest.mark.parametrize("attempts, done", [(1, True), (99, False)], ids=["once", "again-and-again"])
@pytest.mark.asyncio
async def test_a_vault_that_changed_while_it_was_read_is_read_once_more(fake_cloud, monkeypatch, attempts, done):
    world = World(fake_cloud)
    vault_id, here = await team(world)
    changed_rows(here, monkeypatch, lambda row: {**row, "key_version": row["key_version"] + 1}, attempts=attempts)

    if done:
        assert await upgraded(here, vault_id)
    else:
        with pytest.raises(VaultUserError, match="changed the vault meanwhile") as caught:
            await upgraded(here, vault_id)
        assert ITEM not in str(caught.value) and "delete" not in str(caught.value)
    assert is_newer(world, vault_id) is done


@pytest.mark.asyncio
async def test_an_answer_about_another_item_never_advises_removal(fake_cloud, monkeypatch):
    world = World(fake_cloud)
    vault_id, here = await team(world)
    changed_rows(here, monkeypatch, lambda row: {key: value for key, value in row.items() if key != "wrap_signature"})
    fetch = here.items.get_item

    async def another(*args: Any) -> Any:
        return {**await fetch(*args), "item_id": ITEM.replace("6", "7")}

    monkeypatch.setattr(here.items, "get_item", another)

    with pytest.raises(VaultUserError, match="not upgraded.*Report a bug") as caught:
        await upgraded(here, vault_id)

    assert "vault delete" not in str(caught.value) and not is_newer(world, vault_id)


@pytest.mark.asyncio
async def test_a_listed_row_that_does_not_check_out_is_decided_by_the_item(fake_cloud, monkeypatch):
    world = World(fake_cloud)
    vault_id, here = await team(world)

    def stale(row: dict[str, Any]) -> dict[str, Any]:
        row.pop("ciphertext", None)  # a listed row carries no content; the fake's does
        return {**row, "wrap_signature": base64.b64encode(bytes(64)).decode()}

    changed_rows(here, monkeypatch, stale)

    assert await upgraded(here, vault_id)
    assert is_newer(world, vault_id)


@pytest.mark.asyncio
async def test_a_reported_member_never_seen_here_is_asked_about_and_does_not_stop_the_upgrade(fake_cloud):
    world = World(fake_cloud)
    vault_id = world.team()
    world.publish(OWNER)
    world.publish(MEMBER)
    theirs = "99999999-9999-4999-8999-999999999999"  # leak-guard:allow, an invented id
    world.cloud.set_member_role(vault_id, MEMBER, "admin")
    _write_item(world.cloud, vault_id, world.member, theirs)
    world.cloud.report_identity_compromised(MEMBER)
    stored(world, vault_id)["rotation"] = {**stored(world, vault_id)["rotation"], "required": False}  # already changed
    here = computer(world, "here")  # it never held the reported identity
    asked: list[str] = []

    with pytest.raises(VaultUserError, match="somebody has to say whether to keep") as stopped:
        await upgraded(here, vault_id)
    assert "approve" not in str(stopped.value) and not is_newer(world, vault_id)

    def keep(question: KeyChangeQuestion) -> bool:
        asked.append("\n".join(question.lines))
        return True

    result = await upgraded(here, vault_id, ask=keep)

    assert "reported lost or stolen" in "\n".join(asked)
    assert is_newer(world, vault_id)
    assert len(result["recipients"]) == 1
    assert stored(world, vault_id)["grants"].get(MEMBER, {}).get("version") != 2


async def made_recovery_key(here: SimpleNamespace, vault_id: str, label: str) -> tuple[dict[str, Any], str]:
    shown: list[str] = []

    def keep(printed: str) -> bool:
        shown.append(printed)
        return True

    result = await recovery_setup.make(
        here.vaults, vault_id, label, confirm=keep, ask=None, terminal=True,
        key_change=lambda: here.service.rotate(vault_id))
    return result, shown[0]


@pytest.mark.asyncio
async def test_after_an_upgrade_a_new_recovery_key_is_made_named_and_kept_through_a_key_change(fake_cloud):
    world = World(fake_cloud)
    vault_id, here = await team(world)
    recovery_key(world, vault_id, "old sheet")
    result = await upgraded(here, vault_id)
    assert result["recovery_key_owed"] is True
    assert result["recovery_keys_line"] == "No recovery key opens this vault."
    (owed,) = await recovery_reminder.lines(here.vaults)
    assert f"`servonaut vault escrow setup --vault {vault_id}" in owed

    made, printed = await made_recovery_key(here, vault_id, "new sheet")

    assert made["can_open_vault"] is True and printed.startswith("SVTR2-")
    assert made["recovery_keys_line"] == 'Recovery keys that open this vault now: "new sheet".'
    assert await recovery_reminder.lines(here.vaults) == []
    rotated = await here.service.rotate(vault_id)
    assert rotated["recovery_keys_line"] == made["recovery_keys_line"]
    state = Path(here.vaults._state._path).read_text(encoding="utf-8")
    assert printed not in state and printed not in str(made) and printed not in str(rotated)


@pytest.mark.asyncio
async def test_a_stop_before_the_grant_is_finished_by_the_next_run(fake_cloud):
    world = World(fake_cloud)
    vault_id, here = await team(world)
    await upgraded(here, vault_id)
    send = here.vaults._signed

    async def stopping(method: str, path: str, *args: Any, **kwargs: Any) -> Any:
        if path.endswith("/grants"):
            raise KeyboardInterrupt
        return await send(method, path, *args, **kwargs)

    here.vaults._signed = stopping
    with pytest.raises(KeyboardInterrupt):
        await made_recovery_key(here, vault_id, "sheet")
    here.vaults._signed = send
    (half,) = await recovery_reminder.lines(here.vaults)
    assert f"`servonaut vault grants process --vault {vault_id}`" in half

    assert await recovery_setup.finish_noted(here.vaults, vault_id) == {"recovery_keys_granted": 1}
    assert await recovery_reminder.lines(here.vaults) == []


# -- a refused step comes before any change is sent ---------------------------------


def _writes(world: World) -> list[str]:
    """Every request from now on that is not a read."""
    sent: list[str] = []
    call = world.call

    def noted(method: str, path: str, *args: Any, **more: Any) -> Any:
        if method != "GET":
            sent.append(f"{method} {path}")
        return call(method, path, *args, **more)

    world.call = noted
    return sent


@pytest.mark.parametrize("point", [
    "kem_unavailable", "already_upgraded", "upgrades_unavailable", "a_blocker", "review_changed",
    "a_new_question", "access_unaccounted",
])
@pytest.mark.asyncio
async def test_a_refused_step_leaves_the_service_without_a_single_write(fake_cloud, monkeypatch, point):
    world = World(fake_cloud)
    confirm: Any = lambda overview: True
    ask: Any = None
    if point == "a_blocker":  # the reader's own keys were never published
        vault_id = world.team()
        world.publish(MEMBER)
        here = computer(world, "here")
    else:
        vault_id, here = await team(world, member_publishes=point != "review_changed")
    if point == "kem_unavailable":
        monkeypatch.setattr(Format2Switch, "usable", lambda switch: False)
    elif point == "already_upgraded":
        await upgraded(here, vault_id)
    elif point == "upgrades_unavailable":
        world.cloud.set_format2(publish_keys=True, upgrades=False)
    elif point == "review_changed":  # a member turns up with keys between the yes and the second reading
        def confirm(overview: Any) -> bool:
            world.publish(MEMBER)
            return True
    elif point == "a_new_question":  # an item needs a decision that the first reading did not ask for
        def confirm(overview: Any) -> bool:
            theirs = "77777777-7777-4777-8777-777777777777"  # leak-guard:allow, an invented id
            world.cloud.set_member_role(vault_id, MEMBER, "admin")
            _write_item(world.cloud, vault_id, world.member, theirs)
            world.cloud.report_identity_compromised(MEMBER)
            stored(world, vault_id)["rotation"] = {**stored(world, vault_id)["rotation"], "required": False}
            return True

        def ask(question: KeyChangeQuestion) -> bool:
            return True
    elif point == "access_unaccounted":
        def unaccounted(*args: Any, **facts: Any) -> Any:
            raise StepRefused("access_unaccounted", user_id=MEMBER)

        monkeypatch.setattr(upgrade, "review_upgrade", unaccounted)
    sent = _writes(world)

    with pytest.raises(VaultUserError) as refused:
        await upgraded(here, vault_id, confirm=confirm, ask=ask)

    cause = refused.value.__cause__
    assert isinstance(cause, StepRefused), refused.value
    assert sent == []


@pytest.mark.asyncio
async def test_a_stop_after_the_upgrade_says_that_the_vault_was_upgraded(fake_cloud):
    world = World(fake_cloud)
    vault_id, here = await team(world)
    send, sent = here.vaults._signed, []

    async def signed(method: str, path: str, payload: Any = None) -> Any:
        if sent:
            raise asyncio.CancelledError
        answer = await send(method, path, payload)
        if path.endswith("/rotate"):
            sent.append(path)
        return answer

    fetch = here.vaults.fetch_vault

    async def fetching(*args: Any, **more: Any) -> Any:
        if sent:
            raise asyncio.CancelledError
        return await fetch(*args, **more)

    here.vaults._signed, here.vaults.fetch_vault = signed, fetching
    with pytest.raises(asyncio.CancelledError) as stopped:
        await upgraded(here, vault_id)

    assert is_newer(world, vault_id)
    assert done_before(stopped.value) == ("The vault was upgraded.",)
