"""Whom this computer knew before it found itself without access to a vault."""
from __future__ import annotations

import threading
from pathlib import Path
from typing import Any

import pytest

from servonaut.services.api_client import APIError
from servonaut.services.vault import recovery_setup
from servonaut.services.vault.local_state import VaultLocalState
from servonaut.services.vault.recovery_trust import known_before

from test_formats import ALICE, BOB
from test_newer_grants import CAROL, OFF, ON, VAULT, Api, Team, client, keyed
from test_recovery_use import Loser, says_yes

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
    reading._state.drop_baseline(VAULT, ALICE.user_id)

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
    reading._state.drop_baseline(VAULT, ALICE.user_id)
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

    assert note_of(reading) is None


def test_a_member_who_waits_for_approval_keeps_the_note_until_the_grant_opens(tmp_path: Path) -> None:
    team, reading = admin_team(), client(tmp_path, Api())
    grant, team.answer["my_grant"] = team.answer["my_grant"], None
    reading.verify_vault(team.answer)
    reading.verify_vault(team.answer)
    assert note_of(reading) is not None

    team.answer["my_grant"] = grant
    reading.open_my_grant(team.answer, for_newer=True)

    assert note_of(reading) is None


@pytest.mark.asyncio
async def test_the_note_goes_when_the_vault_opens_again_and_with_a_settled_recovery(tmp_path: Path) -> None:
    owner = Loser(tmp_path)
    await owner.lose()
    owner.service.fail[("POST", "rotate")] = (APIError(status=500, code="server_error", message="oops"), False)

    first = await owner.recover(ask=says_yes([]))
    assert first["vault_key_changed"] is False, first
    case = await recovery_setup.read_case(owner.client, VAULT)
    owner.client.open_my_grant(case.vault, for_newer=True)
    # The vault opens again, but its key change is still owed.
    assert owner.state.baseline(VAULT, ALICE.user_id) is not None

    done = await owner.recover(ask=says_yes([]))

    assert done["vault_key_changed"] is True, done
    await recovery_setup.read_case(owner.client, VAULT)
    assert owner.state.baseline(VAULT, ALICE.user_id) is None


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
