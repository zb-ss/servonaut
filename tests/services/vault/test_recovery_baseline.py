"""Whom this computer knew before it found itself without access to a vault."""
from __future__ import annotations

import threading
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import pytest

from servonaut.services.api_client import APIError
from servonaut.services.vault import recovery_setup
from servonaut.services.vault.format2_state import RotationOwed
from servonaut.services.vault.identity_approval import approve_if_accepted
from servonaut.services.vault.local_state import VaultLocalState
from servonaut.services.vault.recovery_trust import known_before

from test_formats import ALICE, BOB
from test_newer_grants import CAROL, OFF, ON, VAULT, Api, Team, client, keyed
from test_recovery_use import Loser, long_ago, says_yes

pytestmark = pytest.mark.skipif(not ON.ready, reason="needs the newer format")


def locked_out(team: Team) -> Team:
    team.answer["my_grant"] = None
    return team


def admin_team() -> Team:
    team = Team((BOB, "granted", True))
    team.answer["roster"][1]["role"] = "admin"
    return team


def note_of(reading: Any) -> Any:
    return reading._state.baseline(VAULT, ALICE.user_id)


def closed_on(state: Any) -> str | None:
    note = state.load()["recovery_baseline"][VAULT][str(ALICE.user_id)]
    return note.get("opened")


def pins_of(reading: Any) -> dict[str, str]:
    return reading._state.load().get("identity_pins", {})


def test_the_first_read_of_a_vault_notes_whom_this_computer_knew_before_it_pins_anybody(tmp_path: Path) -> None:
    team, reading = locked_out(admin_team()), client(tmp_path, Api())

    reading.verify_vault(team.answer)

    assert note_of(reading).why == "first_sight" and note_of(reading).known == {}
    assert str(BOB.user_id) in pins_of(reading)  # the same read pinned the roster
    assert not known_before(note_of(reading), team.answer["identities"][BOB.identity_id])


def test_a_read_that_shows_no_grant_notes_the_people_pinned_until_then(tmp_path: Path) -> None:
    team, reading = admin_team(), client(tmp_path, Api())
    reading.verify_vault(team.answer)
    long_ago(reading._state)

    reading.verify_vault(locked_out(team).answer)

    note = note_of(reading)
    assert note.why == "no_grant" and list(note.known) == [BOB.identity_id]
    assert known_before(note, team.answer["identities"][BOB.identity_id])


def test_a_second_read_never_replaces_the_note(tmp_path: Path) -> None:
    team, reading = locked_out(admin_team()), client(tmp_path, Api())
    reading.verify_vault(team.answer)
    first = note_of(reading)

    reading.verify_vault(team.answer)

    assert note_of(reading) == first and first.known == {}


def test_two_processes_reading_at_once_leave_the_note_of_the_first(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    first, second = VaultLocalState(path), VaultLocalState(path)
    listed = [(BOB.identity_id, BOB.user_id, BOB.public.fingerprint)]
    writing, go_on = threading.Event(), threading.Event()
    write = first._write

    def slow(state: dict[str, Any]) -> None:
        writing.set()
        assert go_on.wait(10)
        write(state)

    first._write = slow
    one = threading.Thread(target=lambda: first.note_baseline(
        VAULT, ALICE.user_id, why="first_sight", listed=listed, day="2030-01-01"))
    two = threading.Thread(target=lambda: second.note_baseline(
        VAULT, ALICE.user_id, why="no_grant", listed=listed, day="2030-01-02"))
    one.start()
    assert writing.wait(10)
    two.start()  # waits for the lock of the first
    go_on.set()
    one.join(10)
    two.join(10)

    assert second.baseline(VAULT, ALICE.user_id).day == "2030-01-01"


def test_an_identity_with_other_keys_under_a_known_id_is_not_known(tmp_path: Path) -> None:
    team, reading = admin_team(), client(tmp_path, Api())
    reading.verify_vault(team.answer)
    reading._state.pin_keys(BOB.user_id, BOB.public.fingerprint, BOB.with_keys.keys_fingerprint)
    long_ago(reading._state)
    reading.verify_vault(locked_out(team).answer)
    note = note_of(reading)

    assert known_before(note, keyed(BOB))
    assert not known_before(note, {**keyed(CAROL), "identity_id": BOB.identity_id})
    assert not known_before(note, {**keyed(BOB), "keys_v2": keyed(CAROL)["keys_v2"]})
    assert not known_before(note, keyed(BOB, keys=False))
    assert not known_before(None, keyed(BOB))


def test_an_identity_approved_by_safety_number_while_locked_out_is_added(tmp_path: Path) -> None:
    team, reading = locked_out(admin_team()), client(tmp_path, Api())
    reading.verify_vault(team.answer)
    carol = keyed(CAROL)
    team.answer["identities"][CAROL.identity_id] = carol
    (pending,) = [item for item, _identity in reading._candidates(team.answer).values()]

    reading.approve_identity(team.answer, pending)

    assert known_before(note_of(reading), carol)
    assert not known_before(note_of(reading), keyed(BOB))


def test_an_ordinary_member_who_opens_the_vault_keeps_no_note(tmp_path: Path) -> None:
    team, reading = admin_team(), client(tmp_path, Api())

    reading.open_my_grant(team.answer, for_newer=True)

    assert closed_on(reading._state) == date.today().isoformat()


def test_a_member_who_waits_for_approval_keeps_the_note_until_the_grant_opens(tmp_path: Path) -> None:
    team, reading = admin_team(), client(tmp_path, Api())
    grant, team.answer["my_grant"] = team.answer["my_grant"], None
    reading.verify_vault(team.answer)
    reading.verify_vault(team.answer)
    assert closed_on(reading._state) is None

    team.answer["my_grant"] = grant
    reading.open_my_grant(team.answer, for_newer=True)

    assert closed_on(reading._state) is not None


@pytest.mark.asyncio
async def test_the_note_is_closed_when_the_vault_opens_again_and_with_a_settled_recovery(tmp_path: Path) -> None:
    owner = Loser(tmp_path)
    await owner.lose()
    owner.service.fail[("POST", "rotate")] = (APIError(status=500, code="server_error", message="oops"), False)

    first = await owner.recover(ask=says_yes([]))
    assert first["vault_key_changed"] is False, first
    case = await recovery_setup.read_case(owner.client, VAULT)
    owner.client.open_my_grant(case.vault, for_newer=True)
    # The vault opens again, but its key change is still owed.
    assert closed_on(owner.state) is None

    done = await owner.recover(ask=says_yes([]))

    assert done["vault_key_changed"] is True, done
    await recovery_setup.read_case(owner.client, VAULT)
    assert closed_on(owner.state) == date.today().isoformat()


def test_the_note_goes_with_a_discarded_vault(tmp_path: Path) -> None:
    team, reading = locked_out(admin_team()), client(tmp_path, Api())
    reading.verify_vault(team.answer)

    reading._state.discard_vault(VAULT)

    assert VAULT not in reading._state.load()["recovery_baseline"]


def test_a_note_without_its_shape_lists_nobody(tmp_path: Path) -> None:
    reading = client(tmp_path, Api())
    reading._state.update(lambda state: state.update(
        recovery_baseline={VAULT: {str(ALICE.user_id): {"known": "everybody"}}}))

    assert note_of(reading) is None


def test_nothing_is_noted_with_the_switch_off(tmp_path: Path) -> None:
    team, reading = locked_out(admin_team()), client(tmp_path, Api(OFF))
    team.answer.pop("format")

    try:
        reading.verify_vault(team.answer)
    except Exception:  # an app without the newer format cannot read this vault
        pass

    assert "recovery_baseline" not in reading._state.load()


@pytest.mark.parametrize(("closed_for", "open_again"), [(0, True), (29, True), (-2, True), (30, False), (400, False)])
def test_losing_access_again_soon_brings_the_earlier_note_back(
    tmp_path: Path, closed_for: int, open_again: bool,
) -> None:
    team, reading = locked_out(admin_team()), client(tmp_path, Api())
    reading.verify_vault(team.answer)  # nobody is known yet; this read pins the admin
    day = date.today() - timedelta(days=closed_for)
    reading._state.close_baseline(VAULT, ALICE.user_id, day=day.isoformat())
    reading._state.update(lambda state: state.setdefault("vault_heads_v2", {}).clear())

    reading._state.note_baseline(
        VAULT, ALICE.user_id, why="no_grant", day=date.today().isoformat(),
        listed=[(BOB.identity_id, BOB.user_id, BOB.public.fingerprint)])

    assert closed_on(reading._state) is None
    assert list(note_of(reading).known) == ([] if open_again else [BOB.identity_id])


def test_a_read_that_opens_the_vault_leaves_a_closed_note_closed(tmp_path: Path) -> None:
    team, reading = admin_team(), client(tmp_path, Api())
    reading.open_my_grant(team.answer, for_newer=True)

    reading.verify_vault(team.answer)

    assert closed_on(reading._state) is not None


def test_a_note_stays_open_while_a_key_change_is_owed(tmp_path: Path) -> None:
    team, reading = locked_out(admin_team()), client(tmp_path, Api())
    reading.verify_vault(team.answer)
    owed = RotationOwed(VAULT, 1, "44444444-4444-4444-8444-444444444444", b"d" * 32, ALICE.user_id)  # leak-guard:allow
    reading._state.owe_rotation(owed)

    reading._state.close_baseline(VAULT, ALICE.user_id, day=date.today().isoformat())

    assert closed_on(reading._state) is None


@pytest.mark.parametrize("approved", [True, False], ids=["approved by safety number", "only seen"])
def test_at_the_first_sight_of_a_vault_only_a_compared_identity_is_known(tmp_path: Path, approved: bool) -> None:
    team, reading = locked_out(admin_team()), client(tmp_path, Api())
    reading._pins.observe(team.answer["identities"][BOB.identity_id])  # pinned by another vault
    if approved:
        reading.note_compared(team.answer["identities"][BOB.identity_id])

    reading.verify_vault(team.answer)

    assert list(note_of(reading).known) == ([BOB.identity_id] if approved else [])


def test_a_grant_that_opened_in_another_vault_is_no_comparison(tmp_path: Path) -> None:
    opened, reading = admin_team(), client(tmp_path, Api())
    reading.verify_vault(opened.answer)
    reading.open_my_grant(opened.answer, for_newer=True)
    listed = [(ALICE.identity_id, ALICE.user_id, ALICE.public.fingerprint)]

    reading._state.note_baseline(
        "77777777-7777-4777-8777-777777777777",  # leak-guard:allow
        ALICE.user_id, why="first_sight", day=date.today().isoformat(), listed=listed)

    other = reading._state.baseline("77777777-7777-4777-8777-777777777777", ALICE.user_id)  # leak-guard:allow
    assert other is not None and not other.known
    assert "identities_compared_here" not in reading._state.load()


@pytest.mark.parametrize("way", ["on the approval list", "where a grant waits for it"])
@pytest.mark.asyncio
async def test_both_ways_of_approving_make_an_identity_compared(tmp_path: Path, way: str) -> None:
    api = Api()
    team, reading = locked_out(admin_team()), client(tmp_path, api)
    api.answer = team.answer  # read again after a yes
    carol = keyed(CAROL)
    team.answer["identities"][CAROL.identity_id] = carol
    if way == "on the approval list":
        reading.verify_vault(team.answer)
        (pending,) = [item for item, _identity in reading._candidates(team.answer).values()]
        reading.approve_identity(team.answer, pending)
    else:
        assert await approve_if_accepted(
            reading, team.answer, carol, lambda _number, _changed: True, changed=False)

    pin = f"{CAROL.user_id}:{CAROL.public.fingerprint.hex()}"
    assert pin in reading._state.load()["identities_compared_here"]


def test_an_approval_is_added_to_a_closed_note(tmp_path: Path) -> None:
    team, reading = locked_out(admin_team()), client(tmp_path, Api())
    reading.verify_vault(team.answer)
    reading._state.close_baseline(VAULT, ALICE.user_id, day=date.today().isoformat())

    reading._state.add_to_baseline(VAULT, ALICE.user_id, (BOB.identity_id, BOB.user_id, BOB.public.fingerprint))

    assert list(note_of(reading).known) == [BOB.identity_id]
    assert closed_on(reading._state) == date.today().isoformat()


def test_a_note_is_closed_once(tmp_path: Path) -> None:
    team, reading = locked_out(admin_team()), client(tmp_path, Api())
    reading.verify_vault(team.answer)

    reading._state.close_baseline(VAULT, ALICE.user_id, day="2030-01-01")
    reading._state.close_baseline(VAULT, ALICE.user_id, day="2031-06-01")

    assert closed_on(reading._state) == "2030-01-01"


def test_a_closing_day_that_cannot_be_read_keeps_the_note(tmp_path: Path) -> None:
    team, reading = locked_out(admin_team()), client(tmp_path, Api())
    reading.verify_vault(team.answer)
    reading._state.close_baseline(VAULT, ALICE.user_id, day="not a day")

    reading._state.note_baseline(
        VAULT, ALICE.user_id, why="no_grant", day=date.today().isoformat(),
        listed=[(BOB.identity_id, BOB.user_id, BOB.public.fingerprint)])

    assert closed_on(reading._state) is None and note_of(reading).known == {}
