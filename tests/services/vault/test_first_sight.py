"""What a read remembers about other people: all of it once the vault is accepted, else nothing."""
from __future__ import annotations

import asyncio
import base64
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from servonaut.services.vault.errors import VaultUserError
from servonaut.services.format2_switch import Format2Switch
from servonaut.services.vault import chain, crypto
from servonaut.services.vault.command_service import VaultCommandService
from servonaut.services.vault.identity_review import IdentityReview
from servonaut.services.vault.local_state import VaultLocalState
from servonaut.services.vault.roster_pins import RosterPins
from servonaut.services.vault.team_vault_client import (
    TeamVaultClient, VaultIdentityApprovalNeeded, VaultRecoveryUnfinished, VaultStateError,
)

from test_command_service import _config
from test_formats import ALICE, BOB
from test_newer_grants import CAROL, keyed
from test_team_vault_client import _identity, _team_vault
from test_vault_reader import VAULT_ID, Reading, vault, wire

ON = Format2Switch(True, usable=lambda: True)
OFF = Format2Switch(False)
# Everything a state file holds about other people's identities.
TABLES = ("identity_pins", "identity_ids", "identity_id_proofs", "keys_pins", "pin_names", "pin_days", "pin_parts")

_OWNER_ID = "11111111-1111-4111-8111-111111111111"
_MEMBER_ID = "44444444-4444-4444-8444-444444444444"
_OTHER_ID = "55555555-5555-4555-8555-555555555555"  # leak-guard:allow — neutral placeholder id
_FORMER_ID = "66666666-6666-4666-8666-666666666666"  # leak-guard:allow — neutral placeholder id


def client(path: Path, switch: Format2Switch = ON, me: Any = None) -> TeamVaultClient:
    """As the app wires it: the pins live in the client's own state."""
    state = VaultLocalState(path / "vault" / "state.json")
    pins = RosterPins(
        lambda: state.load().get("identity_pins", {}),
        update=lambda change: state.update_identities(
            lambda data: change(data.setdefault("identity_pins", {}))),
    )
    local = None if me is None else SimpleNamespace(
        identity_id=me.identity_id, user_id=me.user_id, signing_seed=me.signing_seed,
        encryption_secret_key=me.encryption_secret_key)
    return TeamVaultClient(SimpleNamespace(format2=switch), SimpleNamespace(identity=local), pins, state)


def stored(reading: TeamVaultClient) -> bytes:
    """The identity tables of the state file, byte for byte."""
    path = reading._state._path
    data = json.loads(path.read_text()) if path.exists() else {}
    return json.dumps({table: data.get(table, {}) for table in TABLES}).encode()


def identity_writes(reading: TeamVaultClient, monkeypatch: pytest.MonkeyPatch) -> list[bytes]:
    """The identity tables after each write that changed them."""
    seen: list[bytes] = []
    last = [stored(reading)]
    write = reading._state._write

    def counted(state: dict[str, Any]) -> None:
        write(state)
        now = stored(reading)
        if now != last[0]:
            last[0] = now
            seen.append(now)

    monkeypatch.setattr(reading._state, "_write", counted)
    return seen


def person(identity_id: str, user_id: int, *, grantable: bool = True, **changes: Any) -> dict[str, Any]:
    seed = bytes([user_id]) * 32
    return {**_identity(seed, bytes([user_id + 100]) * 32, identity_id, user_id, grantable=grantable), **changes}


def team(*, creator: str = _OWNER_ID, creator_seed: int = 1, former: tuple[dict, ...] = (), **people: Any) -> dict:
    """A vault of the first format with an owner and a member; *creator* made its key."""
    listed = [person(_OWNER_ID, 1, **people.get("owner", {})), person(_MEMBER_ID, 2)]
    identities = {entry["identity_id"]: entry for entry in (*listed, *former)}
    answer = _team_vault(
        creator_seed=bytes([creator_seed]) * 32, creator_id=creator, identities=identities,
        roster_ids=[entry["identity_id"] for entry in listed])
    # A row carries the whole identity, so that a changed one can be offered for approval.
    return {**answer, "roster": [{"user_id": entry["user_id"], "identity": entry} for entry in listed]}


def newer(**changes: Any) -> dict[str, Any]:
    """A vault of the second format listing its maker and one more member."""
    listed = [wire(BOB), person(_OTHER_ID, 9)]
    return {**vault(), "kind": "team", "identities": {entry["identity_id"]: entry for entry in listed},
            "roster": [{"user_id": entry["user_id"], "identity": entry} for entry in listed], **changes}


def _signature_of_another_record(answer: dict) -> dict:
    answer["versions"][-1]["signature"] = base64.b64encode(bytes(64)).decode()
    return answer


FORMER = person(_FORMER_ID, 3)
REPORTED = {"trust_status": "compromised"}

STOPS = {
    "bad signature": lambda: _signature_of_another_record(team()),
    "wrong current version": lambda: {**team(), "current_version": 2},
    "a maker to approve": lambda: team(creator=_FORMER_ID, creator_seed=3, former=(FORMER,)),
    "a reported maker": lambda: team(owner=REPORTED),
    "an unknown maker": lambda: team(owner={"grantable": False}),
}


@pytest.mark.parametrize("switch", [ON, OFF], ids=["format 2 on", "format 2 off"])
@pytest.mark.parametrize("stop", STOPS)
def test_a_read_that_stops_stores_no_identity(tmp_path: Path, switch: Format2Switch, stop: str) -> None:
    reading = client(tmp_path, switch)
    reading._pins.observe(person(_OTHER_ID, 7))  # from an earlier vault
    before = stored(reading)

    with pytest.raises((crypto.VaultCryptoError, VaultIdentityApprovalNeeded, ValueError, RuntimeError)):
        reading.verify_vault(STOPS[stop]())

    assert stored(reading) == before


@pytest.mark.parametrize("answer", [
    lambda: _signature_of_another_record(newer()),
    lambda: newer(current_version=2),
], ids=["bad signature", "read over a rotation"])
def test_a_refused_newer_vault_stores_no_identity(tmp_path: Path, answer) -> None:
    reading = client(tmp_path, me=ALICE)
    before = stored(reading)

    with pytest.raises(Exception):
        reading.verify_vault(answer())

    assert stored(reading) == before


@pytest.mark.parametrize("switch", [ON, OFF], ids=["format 2 on", "format 2 off"])
def test_an_accepted_vault_stores_everybody_in_one_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, switch: Format2Switch,
) -> None:
    reading = client(tmp_path, switch)
    writes = identity_writes(reading, monkeypatch)

    assert reading.verify_vault(team())[0] == 1

    assert len(writes) == 1
    assert reading._pins.is_pinned(person(_OWNER_ID, 1)) and reading._pins.is_pinned(person(_MEMBER_ID, 2))


def test_an_accepted_newer_vault_stores_everybody_in_one_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    reading = client(tmp_path, me=ALICE)
    writes = identity_writes(reading, monkeypatch)

    assert reading.verify_vault(newer())[0] == 3

    assert len(writes) == 1
    ids = reading._state.load()["identity_ids"]
    assert set(ids) == {BOB.identity_id, _OTHER_ID}


def _another_copy_stores(reading: TeamVaultClient, monkeypatch: pytest.MonkeyPatch, identity: dict) -> None:
    """Another copy of the app pins *identity* between this read and its write."""
    store = reading._state.store_held_identities

    def late() -> None:
        other = VaultLocalState(reading._state._path)
        RosterPins(
            lambda: other.load().get("identity_pins", {}),
            update=lambda change: other.update(lambda data: change(data.setdefault("identity_pins", {}))),
        ).observe(identity)
        monkeypatch.setattr(reading._state, "store_held_identities", store)
        store()

    monkeypatch.setattr(reading._state, "store_held_identities", late)


@pytest.mark.parametrize("switch", [ON, OFF], ids=["format 2 on", "format 2 off"])
def test_an_identity_stored_meanwhile_is_not_replaced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, switch: Format2Switch,
) -> None:
    reading = client(tmp_path, switch)
    theirs = _identity(b"q" * 32, b"r" * 32, _OTHER_ID, 2, grantable=True)
    _another_copy_stores(reading, monkeypatch, theirs)

    assert reading.verify_vault(team())[0] == 1

    pins = reading._state.load()["identity_pins"]
    assert pins["2"] == theirs["fingerprint"]
    assert f"2:{person(_MEMBER_ID, 2)['fingerprint']}" not in pins
    assert pins["1"] == person(_OWNER_ID, 1)["fingerprint"]


def test_a_maker_stored_as_somebody_else_meanwhile_is_asked_about(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    reading = client(tmp_path)
    theirs = _identity(b"q" * 32, b"r" * 32, _OTHER_ID, 1, grantable=True)
    _another_copy_stores(reading, monkeypatch, theirs)

    with pytest.raises(VaultIdentityApprovalNeeded) as caught:
        reading.verify_vault(team())

    assert [item.identity_id for item in caught.value.identities] == [_OWNER_ID]
    pins = reading._state.load()["identity_pins"]
    assert pins == {"1": theirs["fingerprint"], f"1:{theirs['fingerprint']}": theirs["fingerprint"]}


def _two_makers() -> dict:
    """Two key versions, each made by an identity that has since been replaced."""
    first, second = person(_FORMER_ID, 3), person(_OTHER_ID, 4)
    answer = team(creator=_FORMER_ID, creator_seed=3, former=(first, second))
    seed, scope = bytes([4]) * 32, answer["scope"]
    public = crypto.x25519_public(b"w" * 32)
    previous = base64.b64decode(answer["versions"][0]["record_hash"])
    message = crypto.version_message(answer["vault_id"], scope, 2, public, previous, _OTHER_ID)
    signature = crypto.sign(seed, message)
    answer["versions"].append({
        "version": 2, "public_key": base64.b64encode(public).decode(),
        "prev_hash": base64.b64encode(previous).decode(),
        "record_hash": base64.b64encode(crypto.record_hash(message, signature)).decode(),
        "creator_identity_id": _OTHER_ID, "signature": base64.b64encode(signature).decode(),
    })
    return {**answer, "current_version": 2}


def test_several_people_are_approved_one_after_the_other(tmp_path: Path) -> None:
    reading = client(tmp_path)
    answer = _two_makers()

    for left in (2, 1):
        with pytest.raises(VaultIdentityApprovalNeeded) as caught:
            reading.verify_vault(answer)
        assert len(caught.value.identities) == left
        reading.approve_identity(answer, caught.value.identities[0])

    assert reading.verify_vault(answer)[0] == 2
    assert reading._pins.is_pinned(person(_MEMBER_ID, 2))


def test_two_accounts_with_one_key_are_approved_at_a_first_read(tmp_path: Path) -> None:
    """Both wait for a person although nothing was stored about either yet."""
    reading = client(tmp_path)
    answer = team()
    twin = _identity(bytes([1]) * 32, bytes([101]) * 32, _OTHER_ID, 5, grantable=True)
    answer["identities"][_OTHER_ID] = twin
    answer["roster"].append({"user_id": 5, "identity": twin})

    with pytest.raises(VaultIdentityApprovalNeeded) as caught:
        reading.verify_vault(answer)
    assert {item.identity_id for item in caught.value.identities} == {_OWNER_ID}
    assert caught.value.identities[0].registered_again
    reading.approve_identity(answer, caught.value.identities[0])

    assert reading.verify_vault(answer)[0] == 1


def test_what_a_stopped_read_saw_is_shown_again_and_not_stored(tmp_path: Path) -> None:
    reading = client(tmp_path)
    before = stored(reading)
    with pytest.raises(VaultIdentityApprovalNeeded):
        reading.verify_vault(team(creator=_FORMER_ID, creator_seed=3, former=(FORMER,)))
    member = person(_MEMBER_ID, 2)
    assert not reading._pins.is_pinned(member)

    with reading.identities_of_stop(team()["vault_id"]):
        assert reading._pins.is_pinned(member)
        assert not reading._pins.is_pinned(FORMER)

    assert not reading._pins.is_pinned(member) and stored(reading) == before
    assert reading.verify_vault(team())[0] == 1
    with reading.identities_of_stop(team()["vault_id"]):
        assert reading._pins.is_pinned(member)


@pytest.mark.parametrize("seen_before", [True, False], ids=["somebody held", "nobody held"])
def test_what_comes_after_storing_is_stored_at_once(tmp_path: Path, seen_before: bool) -> None:
    reading = client(tmp_path)
    first, later = person(_MEMBER_ID, 2), person(_OTHER_ID, 5)

    with reading._state.holding_identities():
        if seen_before:
            reading._pins.observe(first)
        reading._state.store_held_identities()
        reading._pins.observe(later)

    assert reading._pins.is_pinned(later)
    assert reading._pins.is_pinned(first) is seen_before


@pytest.mark.parametrize("scope", ["holding", "seeing"])
@pytest.mark.asyncio
async def test_a_task_started_meanwhile_stops_seeing_them_when_it_ends(tmp_path: Path, scope: str) -> None:
    """A task copies the context it was started in, and may run on after the ``with``."""
    reading = client(tmp_path)
    state, member = reading._state, person(_MEMBER_ID, 2)
    ended = asyncio.Event()

    async def later() -> bool:
        assert reading._pins.is_pinned(member) is True
        await ended.wait()
        return reading._pins.is_pinned(member)

    with state.holding_identities() as held:
        reading._pins.observe(member)
        if scope == "holding":
            task = asyncio.create_task(later())
            await asyncio.sleep(0)
    if scope == "seeing":
        with state.seeing_identities(held):
            task = asyncio.create_task(later())
            await asyncio.sleep(0)
    ended.set()

    assert await task is False


@pytest.mark.parametrize("switch", [ON, OFF], ids=["format 2 on", "format 2 off"])
@pytest.mark.parametrize("vault_id", ["", None], ids=["empty", "missing"])
def test_an_answer_without_a_vault_id_is_refused_as_incomplete(
    tmp_path: Path, switch: Format2Switch, vault_id: str | None,
) -> None:
    answer = team()
    if vault_id is None:
        del answer["vault_id"]
    else:
        answer["vault_id"] = vault_id

    with pytest.raises(VaultStateError, match="^vault is missing its verifiable state$"):
        client(tmp_path, switch).verify_vault(answer)


@pytest.mark.parametrize("switch", [ON, OFF], ids=["format 2 on", "format 2 off"])
@pytest.mark.asyncio
async def test_a_member_search_calls_nobody_approved_from_a_read_that_stopped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, switch: Format2Switch,
) -> None:
    """Through the app's own wiring of the pins to its state."""
    monkeypatch.setenv("HOME", str(tmp_path))
    service = VaultCommandService(SimpleNamespace(format2=switch), SimpleNamespace(user_id=1), _config())
    answer = {"now": STOPS["a maker to approve"]()}

    async def list_vaults() -> list[dict]:
        return [{"vault_id": answer["now"]["vault_id"]}]

    async def fetch_vault(_vault_id: str) -> dict:
        return answer["now"]

    monkeypatch.setattr(service.vaults, "list_vaults", list_vaults)
    monkeypatch.setattr(service.vaults, "fetch_vault", fetch_vault)
    before = stored(service.vaults)

    found = await service.verify_member(member="2")

    assert found["identity_id"] == _MEMBER_ID and found["approved_here"] is False
    assert stored(service.vaults) == before

    another = _identity(b"q" * 32, b"r" * 32, _OTHER_ID, 2, grantable=True)
    first = team()
    first["identities"] = {_OWNER_ID: first["identities"][_OWNER_ID], _OTHER_ID: another}
    first["roster"][1] = {"user_id": 2, "identity": another}
    answer["now"] = first

    found = await service.verify_member(member="2")

    assert found["identity_id"] == _OTHER_ID and found["approved_here"] is True
    assert service.pins.current(another) == another["fingerprint"]
    assert service.vaults.pending_identities(first) == []


@pytest.mark.asyncio
async def test_a_yes_goes_through_after_another_copy_stored_an_identity(tmp_path: Path) -> None:
    reading = client(tmp_path)
    answer = team()
    twin = _identity(bytes([1]) * 32, bytes([101]) * 32, _OTHER_ID, 5, grantable=True)
    answer["identities"][_OTHER_ID] = twin
    answer["roster"].append({"user_id": 5, "identity": twin})
    with pytest.raises(VaultIdentityApprovalNeeded) as caught:
        reading.verify_vault(answer)
    theirs = _identity(b"q" * 32, b"r" * 32, _FORMER_ID, 1, grantable=True)
    reading._pins.observe(theirs)
    asked: list[str] = []

    def yes(_request: Any, number: str, _changed: bool) -> bool:
        asked.append(number)
        return True

    outcome = await IdentityReview(reading).review(answer, caught.value.identities, yes)

    assert len(asked) == 2 and len(outcome["approved"]) == 1 and not outcome["pending"]
    assert reading.verify_vault(answer)[0] == 1
    assert reading._pins.current(person(_OWNER_ID, 1)) == person(_OWNER_ID, 1)["fingerprint"]


@pytest.mark.parametrize("switch", [ON, OFF], ids=["format 2 on", "format 2 off"])
def test_a_read_that_loses_to_another_copy_leaves_no_head(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, switch: Format2Switch,
) -> None:
    reading = client(tmp_path, switch)
    theirs = _identity(b"q" * 32, b"r" * 32, _OWNER_ID, 1, grantable=True)
    _another_copy_stores(reading, monkeypatch, theirs)

    with pytest.raises(VaultIdentityApprovalNeeded):
        reading.verify_vault(team())

    assert not reading._state.has_seen_vault(team()["vault_id"])
    # The vault as that other identity made it opens: nothing is held against it.
    keys = {name: value for name, value in theirs.items() if name not in ("identity_id", "user_id")}
    made_by_them = team(creator_seed=ord("q"), owner=keys)
    assert reading.verify_vault(made_by_them)[0] == 1


def test_a_newer_read_that_loses_to_another_copy_leaves_no_head(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    reading = client(tmp_path, me=ALICE)
    theirs = _identity(b"q" * 32, b"r" * 32, _FORMER_ID, BOB.user_id, grantable=True)
    _another_copy_stores(reading, monkeypatch, theirs)

    with pytest.raises(VaultIdentityApprovalNeeded):
        reading.verify_vault(newer())

    assert not reading._state.has_seen_vault(VAULT_ID)


@pytest.mark.parametrize("answer, switch, me", [
    (team, ON, None), (team, OFF, None), (newer, ON, ALICE),
], ids=["format 1, format 2 on", "format 1, format 2 off", "format 2"])
def test_a_write_that_fails_leaves_neither_head_nor_identities(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, answer: Any, switch: Format2Switch, me: Any,
) -> None:
    reading = client(tmp_path, switch, me=me)
    vault_id, before = answer()["vault_id"], stored(reading)
    write = reading._state._write

    def full(state: dict[str, Any]) -> None:
        if state.get("identity_pins"):
            raise OSError(28, "No space left on device")
        write(state)

    monkeypatch.setattr(reading._state, "_write", full)
    with pytest.raises(OSError):
        reading.verify_vault(answer())

    assert stored(reading) == before and not reading._state.has_seen_vault(vault_id)
    assert reading._state.first_read(vault_id) is None

    monkeypatch.setattr(reading._state, "_write", write)
    reading.verify_vault(answer())

    assert reading._state.has_seen_vault(vault_id) and stored(reading) != before
    assert (reading._state.first_read(vault_id) is not None) is switch.ready


@pytest.mark.parametrize("answer, me", [(team, None), (newer, ALICE)], ids=["format 1", "format 2"])
def test_the_head_and_the_identities_are_one_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, answer: Any, me: Any,
) -> None:
    reading = client(tmp_path, me=me)
    write, seen = reading._state._write, []

    def counted(state: dict[str, Any]) -> None:
        heads = bool(state.get("vault_heads") or state.get("vault_heads_v2"))
        seen.append((heads, bool(state.get("identity_pins"))))
        write(state)

    monkeypatch.setattr(reading._state, "_write", counted)
    reading.verify_vault(answer())

    assert [step for step in seen if step != (False, False)][0] == (True, True)


def _with_second_version(answer: dict) -> dict:
    """The owner changed the vault key once."""
    seed, public = bytes([1]) * 32, crypto.x25519_public(b"w" * 32)
    previous = base64.b64decode(answer["versions"][0]["record_hash"])
    message = crypto.version_message(answer["vault_id"], answer["scope"], 2, public, previous, _OWNER_ID)
    signature = crypto.sign(seed, message)
    answer["versions"].append({
        "version": 2, "public_key": base64.b64encode(public).decode(),
        "prev_hash": base64.b64encode(previous).decode(),
        "record_hash": base64.b64encode(crypto.record_hash(message, signature)).decode(),
        "creator_identity_id": _OWNER_ID, "signature": base64.b64encode(signature).decode(),
    })
    return {**answer, "current_version": 2}


def _meanwhile(reading: TeamVaultClient, monkeypatch: pytest.MonkeyPatch, another_writer: Any) -> None:
    """*another_writer* stores something between this read and its write."""
    store = reading._state.store_held_identities

    def late() -> None:
        monkeypatch.setattr(reading._state, "store_held_identities", store)
        another_writer()
        store()

    monkeypatch.setattr(reading._state, "store_held_identities", late)


def test_a_head_stored_meanwhile_is_read_against(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    reading = client(tmp_path)
    answer = _with_second_version(team())
    older = base64.b64decode(answer["versions"][0]["record_hash"]).hex()
    other = VaultLocalState(reading._state._path)
    _meanwhile(reading, monkeypatch, lambda: other.record_vault_head(answer["vault_id"], 1, older))

    assert reading.verify_vault(answer)[0] == 2

    assert other.load()["vault_heads"][answer["vault_id"]]["version"] == 2


def test_a_newer_head_stored_meanwhile_is_read_against(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    reading = client(tmp_path, me=ALICE)
    _meanwhile(reading, monkeypatch, lambda: Reading(tmp_path).read(vault(2)))

    assert reading.verify_vault(newer())[0] == 3

    assert reading._state.known_head(VAULT_ID).version == 3


def test_a_first_read_stays_one_when_it_is_read_again(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    reading = client(tmp_path)
    vault_id = team()["vault_id"]
    other = VaultLocalState(reading._state._path)
    head = base64.b64decode(team()["versions"][0]["record_hash"]).hex()
    theirs = _identity(b"q" * 32, b"r" * 32, _OTHER_ID, 2, grantable=True)

    def another_writer() -> None:
        other.record_vault_head(vault_id, 1, head)
        other.update(lambda data: data["identity_pins"].update({"2": theirs["fingerprint"]}))

    _meanwhile(reading, monkeypatch, another_writer)

    assert reading.verify_vault(team())[0] == 1

    assert reading._state.first_read(vault_id) is not None


def test_an_id_bound_to_somebody_else_meanwhile_is_asked_about(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    reading = client(tmp_path)
    holder = person(_OWNER_ID, 5)
    other = VaultLocalState(reading._state._path)

    def another_writer() -> None:
        fingerprint = bytes.fromhex(holder["fingerprint"])
        other.update(lambda data: data["identity_pins"].update({"5": holder["fingerprint"]}))
        trusted = chain.trust_identity(holder, user_id=5, pinned=fingerprint, bound_ids=frozenset())
        other.bind_identity_ids([trusted])

    _meanwhile(reading, monkeypatch, another_writer)

    with pytest.raises(VaultIdentityApprovalNeeded) as caught:
        reading.verify_vault(team())

    assert [item.identity_id for item in caught.value.identities] == [_OWNER_ID]
    assert reading._state.load()["identity_ids"][_OWNER_ID] == f"5:{holder['fingerprint']}"
    assert not reading._state.has_seen_vault(team()["vault_id"])


def test_holding_for_one_state_holds_nothing_for_another(tmp_path: Path) -> None:
    holding, other = client(tmp_path / "one"), client(tmp_path / "two")

    with holding._state.holding_identities():
        other._pins.observe(person(_MEMBER_ID, 2))
        assert json.loads(stored(other))["identity_pins"]


def test_an_accepted_read_forgets_what_an_earlier_stopped_one_saw(tmp_path: Path) -> None:
    reading = client(tmp_path)
    stopped = team(creator=_FORMER_ID, creator_seed=3, former=(FORMER,))
    extra = person(_OTHER_ID, 5)
    stopped["identities"][_OTHER_ID] = extra
    stopped["roster"].append({"user_id": 5, "identity": extra})
    with pytest.raises(VaultIdentityApprovalNeeded):
        reading.verify_vault(stopped)

    reading.verify_vault(team())

    with reading.identities_of_stop(team()["vault_id"]):
        assert not reading._pins.is_pinned(extra)


def test_what_is_approved_while_looking_again_is_stored_at_once(tmp_path: Path) -> None:
    reading = client(tmp_path)

    with reading._state.seeing_identities([]):
        reading._pins.observe(person(_MEMBER_ID, 2))

    assert reading._pins.is_pinned(person(_MEMBER_ID, 2))


def test_a_held_pin_gives_way_to_one_stored_meanwhile(tmp_path: Path) -> None:
    reading = client(tmp_path)
    member = person(_MEMBER_ID, 2)
    theirs = _identity(b"q" * 32, b"r" * 32, _OTHER_ID, 2, grantable=True)
    other = VaultLocalState(reading._state._path)

    with reading._state.holding_identities():
        reading._pins.observe(member)
        other.update(lambda data: data["identity_pins"].update({"2": theirs["fingerprint"]}))

        assert reading._pins.current(member) == theirs["fingerprint"]


def test_an_identity_retired_before_the_yes_is_approved_as_an_earlier_one(tmp_path: Path) -> None:
    reading = client(tmp_path)
    answer = team()
    twin = _identity(bytes([1]) * 32, bytes([101]) * 32, _OTHER_ID, 5, grantable=True)
    answer["identities"][_OTHER_ID] = twin
    answer["roster"].append({"user_id": 5, "identity": twin})
    with pytest.raises(VaultIdentityApprovalNeeded) as caught:
        reading.verify_vault(answer)
    later = {**answer, "roster": answer["roster"][1:]}

    reading.approve_identity(later, caught.value.identities[0])

    owner = person(_OWNER_ID, 1)
    assert reading._pins.is_pinned(owner) and reading._pins.current(owner) is None


@pytest.mark.parametrize("accepted", [True, False], ids=["accepted", "refused"])
def test_listed_keys_are_stored_only_with_an_accepted_vault(tmp_path: Path, accepted: bool) -> None:
    reading = client(tmp_path, me=ALICE)
    listed = [keyed(BOB), keyed(CAROL)]
    answer = newer(
        identities={entry["identity_id"]: entry for entry in listed},
        roster=[{"user_id": entry["user_id"], "identity": entry} for entry in listed])
    before = stored(reading)

    if accepted:
        reading.verify_vault(answer)
    else:
        with pytest.raises(Exception):
            reading.verify_vault(_signature_of_another_record(answer))

    assert bool(reading._state.load().get("keys_pins")) is accepted
    assert (stored(reading) == before) is not accepted


def _report_note(state: VaultLocalState, _chain: Any) -> tuple[str, Any]:
    state.set_reported_grant_note(VAULT_ID, {"version": 1})
    seen = state.reported_grant_note(VAULT_ID)
    return "reported_grants", lambda: state.settle_reported_grant(VAULT_ID, ALICE.user_id, seen)


def _recovery_note(state: VaultLocalState, _chain: Any) -> tuple[str, Any]:
    state.update(lambda data: data.update(recovery_accepted={VAULT_ID: {str(ALICE.user_id): {}}}))
    return "recovery_accepted", lambda: state.drop_recovery_accepted(VAULT_ID, ALICE.user_id)


def _removal_note(state: VaultLocalState, read: Any) -> tuple[str, Any]:
    made = {"version": read.head.version, "record_hash": base64.b64encode(read.head.record_hash).decode()}
    note = {"version": 1, "escrow_ids": ["gone"], "made": {**made, "sealed_ids": []}}
    state.update(lambda data: data.update(removal_owed={VAULT_ID: {str(ALICE.user_id): note}}))
    return "removal_owed", lambda: state.settle_noted_removal(read, user_id=ALICE.user_id, records=[])


@pytest.mark.parametrize("noted", [_report_note, _recovery_note, _removal_note])
def test_what_a_read_settles_is_written_with_what_it_saw(tmp_path: Path, noted: Any) -> None:
    state = client(tmp_path, me=ALICE)._state
    table, settle = noted(state, Reading(tmp_path).read(vault()))
    before = json.loads(state._path.read_text())[table]

    with state.holding_identities():
        settle()
        assert json.loads(state._path.read_text())[table] == before
        state.store_held_identities()

    assert json.loads(state._path.read_text()).get(table) != before


def test_a_note_that_cannot_be_settled_does_not_stop_the_read(tmp_path: Path) -> None:
    reading = client(tmp_path, me=ALICE)
    head = Reading(tmp_path / "apart").read(vault()).head
    made = {"version": head.version, "record_hash": base64.b64encode(head.record_hash).decode(), "sealed_ids": []}
    damaged = {"escrow_ids": ["gone"], "made": made}  # no version of its own
    reading._state.update(lambda data: data.update(removal_owed={VAULT_ID: {str(ALICE.user_id): damaged}}))

    assert reading.verify_vault(newer())[0] == head.version

    assert reading._state.has_seen_vault(VAULT_ID)


@pytest.mark.parametrize("stop", ["a reported maker", "an unknown maker"])
@pytest.mark.asyncio
async def test_a_member_search_goes_on_past_a_vault_it_cannot_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, stop: str,
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    service = VaultCommandService(SimpleNamespace(format2=ON), SimpleNamespace(user_id=1), _config())
    theirs = _identity(b"q" * 32, b"r" * 32, _OWNER_ID, 1, grantable=True)
    keys = {name: value for name, value in theirs.items() if name not in ("identity_id", "user_id")}
    readable = team(creator_seed=ord("q"), owner=keys)
    extra = person(_OTHER_ID, 5)
    readable["identities"][_OTHER_ID] = extra
    readable["roster"].append({"user_id": 5, "identity": extra})
    answers = {"closed": STOPS[stop](), "readable": readable}

    async def list_vaults() -> list[dict]:
        return [{"vault_id": name} for name in answers]

    async def fetch_vault(vault_id: str) -> dict:
        return answers[vault_id]

    monkeypatch.setattr(service.vaults, "list_vaults", list_vaults)
    monkeypatch.setattr(service.vaults, "fetch_vault", fetch_vault)

    answers = {"closed": answers["closed"]}
    with pytest.raises(VaultUserError, match="some vaults couldn't be read"):
        await service.verify_member(member="2")  # listed there, and nothing is taken from it

    answers["readable"] = readable
    found = await service.verify_member(member="5")

    assert found["identity_id"] == _OTHER_ID


@pytest.mark.asyncio
async def test_a_member_search_takes_nothing_from_a_vault_no_approval_opens(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    service = VaultCommandService(SimpleNamespace(format2=ON), SimpleNamespace(user_id=1), _config())
    service.vaults = client(tmp_path, ON, me=ALICE)
    answer = newer()
    answer["identities"] = {**answer["identities"], BOB.identity_id: {
        **answer["identities"][BOB.identity_id], "trust_status": "compromised"}}
    answer["my_grant"] = {"granter_identity_id": ALICE.identity_id, "version": answer["current_version"]}
    listed = next(row["user_id"] for row in answer["roster"] if row["user_id"] != BOB.user_id)

    async def list_vaults() -> list[dict]:
        return [{"vault_id": VAULT_ID, "kind": "team"}]

    async def fetch_vault(_vault_id: str) -> dict:
        return answer

    monkeypatch.setattr(service.vaults, "list_vaults", list_vaults)
    monkeypatch.setattr(service.vaults, "fetch_vault", fetch_vault)
    with pytest.raises(VaultRecoveryUnfinished):
        service.vaults.verify_vault(answer)

    with pytest.raises(VaultUserError, match="some vaults couldn't be read"):
        await service.verify_member(member=str(listed))
