"""A key change names who held the key when last read here and is not listed at all any more."""
from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any

import pytest

from servonaut.services.vault import key_holders, upgrade
from servonaut.services.vault.display import grant_summary, rotation_summary, vault_key_rotated_first
from servonaut.services.vault.grant_processor import GrantProcessor
from servonaut.services.vault.local_state import VaultLocalState

from test_formats import BOB
from test_key_change_refusals import switched_on
from test_newer_grants import CAROL, Api, Team, client
from test_newer_rotation import Owner
from test_rotation_items import ADMIN, MEMBER, OWNER, VAULT_ID, _b64, _Service

_LINE = "Had access when this computer last read the vault, is no longer listed and gets no new key: "


def _team(tmp_path: Path) -> _Service:
    service = switched_on(_Service([]), tmp_path)
    for row, name in zip(service.vault["roster"], ("Olive", "Ada", "Milo")):
        row.update(display_name=name, email=f"{name.lower()}@example.com")
    return service


def _held(service_or_state: Any, vault_id: str = VAULT_ID) -> dict[str, Any]:
    state = getattr(service_or_state, "client", None)
    state = service_or_state if state is None else state._state
    return state.load().get(key_holders.SECTION, {}).get(vault_id, {})


def _ids(held: dict[str, Any]) -> set[str]:
    return set(held.get("people", {}))


@pytest.mark.asyncio
@pytest.mark.parametrize("reads_after", [0, 2], ids=["the change reads first", "read twice since"])
async def test_somebody_gone_from_the_list_is_named_in_the_result(tmp_path: Path, reads_after: int) -> None:
    service = _team(tmp_path)
    await service.client.get_vault(VAULT_ID)
    service.leaves(MEMBER)
    for _ in range(reads_after):
        await service.client.get_vault(VAULT_ID)

    result = await service.rotation.rotate(VAULT_ID)

    assert result["no_longer_listed"] == [
        {"user_id": MEMBER.user_id, "display_name": "Milo", "email": "milo@example.com"}]
    assert f"{_LINE}Milo <milo@example.com>." in rotation_summary(result)
    held = _held(service)
    assert held["version"] == 2 and _ids(held) == {str(OWNER.user_id), str(ADMIN.user_id)}


@pytest.mark.asyncio
async def test_a_computer_that_never_read_the_vault_says_nothing(tmp_path: Path) -> None:
    service = _team(tmp_path)
    service.leaves(MEMBER)

    result = await service.rotation.rotate(VAULT_ID)

    assert "no_longer_listed" not in result and "Had access" not in rotation_summary(result)


@pytest.mark.asyncio
async def test_somebody_still_listed_without_access_is_not_named_twice(tmp_path: Path) -> None:
    service = _team(tmp_path)
    await service.client.get_vault(VAULT_ID)
    service.vault["roster"][2].update(status="not_eligible", role="viewer")

    result = await service.rotation.rotate(VAULT_ID)

    assert "no_longer_listed" not in result


@pytest.mark.asyncio
async def test_a_key_changed_elsewhere_meanwhile_starts_the_list_anew(tmp_path: Path) -> None:
    service = _team(tmp_path)
    await service.client.get_vault(VAULT_ID)
    vault = service.vault
    service.leaves(MEMBER)
    before = service.client._state.load()[key_holders.SECTION]
    key_holders.note_change(service.client._state, vault, 2, [OWNER.user_id], {"skipped_recipients": []})

    assert before[VAULT_ID]["version"] == 1
    assert key_holders.no_longer_listed(service.client._state, {**vault, "current_version": 2}, 1) == []


@pytest.mark.asyncio
async def test_somebody_the_service_made_no_grant_for_is_never_named(tmp_path: Path) -> None:
    """Taken off the team while the change waited for an answer: the new key never reached them."""
    service = _team(tmp_path)
    service.skips = [{"user_id": MEMBER.user_id, "status": "not_eligible"}]

    result = await service.rotation.rotate(VAULT_ID)

    assert MEMBER.user_id in {grant["recipient_user_id"] for grant in service.rotations[0]["grants"]}
    held = _held(service)
    assert held["version"] == 2 and _ids(held) == {str(OWNER.user_id), str(ADMIN.user_id)}
    service.leaves(MEMBER)
    now = {**service.vault, "current_version": 2}
    assert key_holders.no_longer_listed(service.client._state, now, OWNER.user_id) == []
    assert "no_longer_listed" not in result


@pytest.mark.asyncio
@pytest.mark.parametrize("skips", [None, "nobody", [1], [{"user": 7}], [{"user_id": "7"}]], ids=repr)
async def test_an_answer_that_does_not_say_who_was_left_out_leaves_it_to_the_next_read(tmp_path: Path, skips) -> None:
    service = _team(tmp_path)
    await service.client.get_vault(VAULT_ID)
    service.skips = skips

    await service.rotation.rotate(VAULT_ID)

    assert _held(service)["version"] == 1


@pytest.mark.asyncio
async def test_a_read_since_the_change_stands(tmp_path: Path) -> None:
    service = _team(tmp_path)
    state, before = service.client._state, {**service.vault, "roster": [dict(row) for row in service.vault["roster"]]}
    people = {str(OWNER.user_id): {"name": "Olive", "email": ""}}
    state.update(lambda document: document.update(
        {key_holders.SECTION: {VAULT_ID: {"version": 2, "people": people}}}))

    key_holders.note_change(state, before, 2, [ADMIN.user_id, MEMBER.user_id], {"skipped_recipients": []})

    assert _held(service)["people"] == people


@pytest.mark.parametrize(
    ("number", "end"), [(5, "Person 5 (user 5)."), (6, "Person 5 (user 5) and 1 more."), (500, " and 495 more.")])
def test_a_long_list_is_counted_and_kept_whole_in_the_data(number: int, end: str) -> None:
    gone = [{"user_id": at, "display_name": f"Person {at}", "email": ""} for at in range(1, number + 1)]

    said = rotation_summary({"current_version": 2, "no_longer_listed": gone})

    assert end in said and len(said) < 400


@pytest.mark.asyncio
async def test_a_refused_read_stores_nothing(tmp_path: Path) -> None:
    service = _team(tmp_path)
    service.vault["versions"][0]["record_hash"] = _b64(b"x" * 32)

    with pytest.raises(Exception) as refused:
        await service.client.get_vault(VAULT_ID)

    assert refused.value is not None and _held(service) == {}


@pytest.mark.asyncio
async def test_the_newer_format_names_them_too(tmp_path: Path) -> None:
    owner = Owner(tmp_path, (BOB, "granted", True), (CAROL, "granted", True))
    for row in owner.service.answer["roster"]:
        row["display_name"] = f"Person {row['user_id']}"
    await owner.here.vaults.get_vault(owner.service.answer["vault_id"])
    owner.service.answer["roster"] = [
        row for row in owner.service.answer["roster"] if row["user_id"] != CAROL.user_id]

    result = await owner.rotate()

    assert [row["user_id"] for row in result["no_longer_listed"]] == [CAROL.user_id]
    held = _held(owner.state, owner.service.answer["vault_id"])
    assert _ids(held) == {str(row["user_id"]) for row in owner.service.answer["roster"]}


def test_a_grant_run_and_an_ssh_key_change_say_the_line() -> None:
    gone = [{"user_id": 7, "display_name": "Sam", "email": ""}]
    run = {"vault": {"kind": "team", "name": "Ops"}, "no_longer_listed": gone, "grants_processed": False}

    assert f"{_LINE}Sam (user 7)." in grant_summary([run])
    assert f'In the vault "Ops": {_LINE}Sam (user 7).' in grant_summary([run, {**run, "no_longer_listed": []}])
    assert f"{_LINE}Sam (user 7)." in vault_key_rotated_first({"vault_key_rotated": True, "no_longer_listed": gone})


def _released_app() -> Any:
    source = Path(__file__).parents[2] / "fixtures" / "vault" / "state_store_2_38_0.py"
    spec = importlib.util.spec_from_file_location("state_store_2_38_0", source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _rows(count: int) -> list[dict[str, Any]]:
    return [{"user_id": number, "status": "granted", "display_name": "n" * 1000} for number in range(1, count + 1)]


def test_what_is_kept_is_bounded_and_an_app_without_it_keeps_it(tmp_path: Path) -> None:
    state = VaultLocalState(tmp_path / "vault" / "state.json")
    vault = {"vault_id": VAULT_ID, "scope": "team:t", "current_version": 1,
             "roster": _rows(key_holders.MAX_PEOPLE + 5)}

    state.record_vault_head(VAULT_ID, 1, "aa", also=key_holders.noting(VAULT_ID, vault, 1))
    # A released app that does not know the section writes the file with its own changes.
    old = _released_app().VaultLocalState(tmp_path / "vault" / "state.json")
    old.record_item_revision("item", 1)

    people = _held(state)["people"]
    assert len(people) == key_holders.MAX_PEOPLE
    assert max(len(person["name"]) for person in people.values()) == 200
    state.forget_vault(VAULT_ID)
    assert _held(state) == {}


def test_a_head_that_is_refused_takes_no_list_with_it(tmp_path: Path) -> None:
    state = VaultLocalState(tmp_path / "vault" / "state.json")
    state.record_vault_head(VAULT_ID, 2, "bb")
    vault = {"vault_id": VAULT_ID, "scope": "team:t", "current_version": 1, "roster": _rows(1)}

    with pytest.raises(Exception, match="rollback"):
        state.record_vault_head(VAULT_ID, 1, "aa", also=key_holders.noting(VAULT_ID, vault, 1))

    assert _held(state) == {}


def test_an_upgrade_says_the_line() -> None:
    result = {"vault": "the vault", "version": 2, "recipients": ["you"], "own_user_id": 1, "personal": False,
              "no_longer_listed": [{"user_id": 7, "display_name": "Sam", "email": ""}]}

    assert f"{_LINE}Sam (user 7)." in upgrade.describe_done(result)


@pytest.mark.asyncio
async def test_somebody_listed_without_access_at_the_last_read_is_not_named_later(tmp_path: Path) -> None:
    service = _team(tmp_path)
    await service.client.get_vault(VAULT_ID)
    service.vault["roster"][2].update(grant=None, status="pending")
    await service.client.get_vault(VAULT_ID)
    assert str(MEMBER.user_id) not in _ids(_held(service))
    service.leaves(MEMBER)

    result = await service.rotation.rotate(VAULT_ID)

    assert "no_longer_listed" not in result


@pytest.mark.asyncio
@pytest.mark.parametrize("taken", [True, False], ids=["granted", "refused by the service"])
async def test_somebody_granted_access_here_counts_before_the_next_read(tmp_path: Path, taken: bool) -> None:
    team = Team((BOB, "awaiting_grant", True))
    api = Api()
    here = client(tmp_path, api)
    vault_id = team.answer["vault_id"]
    here.verify_vault(team.answer)
    row = {"recipient_user_id": BOB.user_id}
    api.answer = {"accepted": [row], "skipped": []} if taken else {
        "accepted": [], "skipped": [{**row, "reason": "not_eligible"}]}

    await GrantProcessor(here).process_auto_grants(team.answer)

    assert (str(BOB.user_id) in _ids(_held(here._state, vault_id))) is taken


@pytest.mark.asyncio
async def test_somebody_granted_access_here_stays_noted_when_the_same_list_is_looked_at_again(tmp_path: Path) -> None:
    """As a grant run does before it gives the key to a recovery key too."""
    team = Team((BOB, "awaiting_grant", True))
    api = Api()
    api.answer = {"accepted": [{"recipient_user_id": BOB.user_id}], "skipped": []}
    here = client(tmp_path, api)
    await GrantProcessor(here).process_auto_grants(team.answer)

    here.verify_vault(team.answer)

    vault_id = team.answer["vault_id"]
    assert str(BOB.user_id) in _ids(_held(here._state, vault_id))
    gone = {**team.answer, "roster": [row for row in team.answer["roster"] if row["user_id"] != BOB.user_id]}
    [row] = key_holders.no_longer_listed(here._state, gone, 1)
    assert row["user_id"] == BOB.user_id and set(row) == {"user_id", "display_name", "email"}


def test_a_grant_changes_nobody_elses_entry_and_nothing_after_a_newer_read(tmp_path: Path) -> None:
    state, vault = VaultLocalState(tmp_path / "state.json"), {"vault_id": VAULT_ID, "roster": _rows(3)}
    state.update(key_holders.noting(VAULT_ID, {"roster": _rows(2)}, 1))
    before = _ids(_held(state))

    key_holders.note_granted(state, vault, 1, [3])
    assert _ids(_held(state)) == before | {"3"}
    key_holders.note_granted(state, vault, 2, [1])  # made with a version this computer has not read
    assert _ids(_held(state)) == before | {"3"} and _held(state)["version"] == 1
    key_holders.note_granted(state, vault, 1, [])
    assert _ids(_held(state)) == before | {"3"}
