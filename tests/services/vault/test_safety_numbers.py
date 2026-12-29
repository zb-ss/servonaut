"""Which safety number a person has, by the published test values of the newer format."""
from __future__ import annotations

import ast
import base64
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from fake_state import FakeState
from servonaut.services.format2_switch import Format2Switch
from servonaut.services.vault import crypto, safety_numbers
from servonaut.services.vault.identity_keys import NOT_GIVEN
from servonaut.services.vault.roster_pins import RosterPins
from servonaut.services.vault.safety_numbers import State

ROOT = Path(__file__).resolve().parents[3]
VECTOR = json.loads(
    (ROOT / "tests" / "fixtures" / "vault" / "vault-test-vectors-v2.json").read_text("utf-8"))["identity_keys"]
USER = int(VECTOR["user_id"])
ID = VECTOR["identity_id"]
IKM = bytes.fromhex(VECTOR["ikm_hex"])
SIG_PK = crypto.public_from_seed(IKM[:32])
ENC_PK = crypto.x25519_public(IKM[32:])
F = bytes.fromhex(VECTOR["fingerprint_hex"])
K = bytes.fromhex(VECTOR["keys_fingerprint_hex"])
V1 = crypto.safety_number(F)
V2 = VECTOR["safety_number"]
OTHER_K = b"\x07" * 32


def _b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _record(**changes: Any) -> dict[str, Any]:
    record = {
        "suite": "svn-v2",
        "kem_public_key": _b64(bytes.fromhex(VECTOR["kem_public_key_hex"])),
        "dsa_public_key": _b64(bytes.fromhex(VECTOR["dsa_public_key_hex"])),
        "keys_fingerprint": K.hex(),
        "signature": _b64(bytes.fromhex(VECTOR["signature_hex"])),
        "dsa_signature": _b64(bytes.fromhex(VECTOR["dsa_signature_hex"])),
    }
    return {**record, **changes}


def _wire(record: Any) -> dict[str, Any]:
    self_signature = crypto.sign(IKM[:32], crypto.self_signature_message(ID, USER, SIG_PK, ENC_PK))
    return {
        "identity_id": ID, "user_id": USER, "sig_public_key": _b64(SIG_PK), "enc_public_key": _b64(ENC_PK),
        "fingerprint": F.hex(), "self_signature": _b64(self_signature), "keys_v2": record,
    }


SHORT = {"suite": "svn-v2", "keys_fingerprint": K.hex()}


def _client(*, ready: bool = True, usable: bool = True, pinned: bytes | None = None) -> SimpleNamespace:
    pins: dict[str, str] = {}
    roster_pins = RosterPins(lambda: pins, update=lambda change: change(pins))
    state = FakeState(pins=lambda: pins)
    if pinned is not None:
        roster_pins.observe(_wire(None))
        state.pin_keys(USER, F, pinned)
    return SimpleNamespace(_switch=Format2Switch(ready, usable=lambda: usable), _state=state, _pins=roster_pins)


def _wrong_signature() -> dict[str, Any]:
    return _record(dsa_signature=_b64(bytes(4627)))


LISTED = [
    # (switch and pins, listed record, roster short form) -> (number, older, K a yes covers, state)
    ("switch off", {"ready": False}, _record(), SHORT, (V1, "", None, State.PLAIN)),
    ("switch off, wrong record", {"ready": False}, _wrong_signature(), None, (V1, "", None, State.PLAIN)),
    ("pinned", {"pinned": K}, _record(), SHORT, (V2, V1, K, State.KEYED)),
    ("pinned, cannot check", {"pinned": K, "usable": False}, _record(), SHORT, (V2, V1, K, State.KEYED)),
    ("pinned, another key", {"pinned": OTHER_K}, _record(), SHORT, ("", "", None, State.WRONG)),
    ("pinned, record gone", {"pinned": K}, None, None, ("", "", None, State.WRONG)),
    ("pinned, cannot check, another key", {"pinned": OTHER_K, "usable": False}, _record(), SHORT,
     ("", "", None, State.WRONG)),
    ("pinned, cannot check, roster differs", {"pinned": K, "usable": False}, _record(), None,
     ("", "", None, State.WRONG)),
    ("listed", {}, _record(), SHORT, (V2, V1, K, State.KEYED)),
    ("listed, earlier identity", {}, _record(), NOT_GIVEN, (V2, V1, K, State.KEYED)),
    ("no record", {}, None, None, (V1, "", None, State.PLAIN)),
    ("cannot check", {"usable": False}, _record(), SHORT, (V1, "", None, State.UNCHECKED)),
    ("wrong signature", {}, _wrong_signature(), SHORT, ("", "", None, State.WRONG)),
    ("wrong shape", {}, _record(kem_public_key="AAAA"), SHORT, ("", "", None, State.WRONG)),
    ("unknown suite", {}, _record(suite="svn-v9"), SHORT, ("", "", None, State.WRONG)),
    ("roster differs", {}, _record(), {**SHORT, "keys_fingerprint": OTHER_K.hex()},
     ("", "", None, State.WRONG)),
    ("roster shows none", {}, _record(), None, ("", "", None, State.WRONG)),
    ("only the roster shows keys", {}, None, SHORT, ("", "", None, State.WRONG)),
    ("only the roster shows keys, cannot check", {"usable": False}, None, SHORT, ("", "", None, State.WRONG)),
    ("roster shows none, cannot check", {"usable": False}, _record(), None, ("", "", None, State.WRONG)),
]


@pytest.mark.parametrize("setup, record, short, expected", [row[1:] for row in LISTED], ids=[r[0] for r in LISTED])
def test_the_number_of_a_listed_person(setup, record, short, expected) -> None:
    numbers = safety_numbers.of_listed(_client(**setup), _wire(record), listed=short)

    assert (numbers.number, numbers.older, numbers.keys_fingerprint, numbers.state) == expected


#: Where the two installations answer differently on purpose: only a capable one can check signatures.
ON_PURPOSE = {"wrong signature": (False, True)}  # (approvable where it can check, where it cannot)
ROSTER = {"shown": SHORT, "none": None, "not given": NOT_GIVEN}


@pytest.mark.parametrize("pinned", [K, None], ids=["pinned", "not pinned"])
@pytest.mark.parametrize("listed", list(ROSTER))
@pytest.mark.parametrize("there", ["record", "no record", "wrong signature"])
def test_both_installations_agree_on_what_can_be_approved(there, listed, pinned) -> None:
    record = {"record": _record(), "no record": None, "wrong signature": _wrong_signature()}[there]
    capable, without = (
        safety_numbers.of_listed(
            _client(pinned=pinned, usable=usable), _wire(record), listed=ROSTER[listed]).approvable
        for usable in (True, False))

    if there == "wrong signature" and listed != "none":
        assert (capable, without) == ON_PURPOSE[there]
    else:
        assert capable == without


def test_a_read_stores_nothing() -> None:
    client = _client()

    safety_numbers.of_listed(client, _wire(_record()), listed=SHORT)

    assert client._state.data == {"vault_heads": {}} and client._state.pinned_keys(USER, F) is None


@pytest.mark.parametrize("ready, pinned, expected", [
    (True, K, (V2, "", K)), (True, None, (V1, "", None)), (False, K, (V1, "", None)),
])
def test_an_identity_that_is_only_stored(ready, pinned, expected) -> None:
    client = _client(pinned=pinned)
    switch = Format2Switch(ready, usable=lambda: True)

    numbers = safety_numbers.of_pinned(switch, client._state, USER, F)

    assert (numbers.number, numbers.older, numbers.keys_fingerprint) == expected


@pytest.mark.parametrize("name, setup, arguments, expected", [
    ("published", {"published": True}, {}, (V2, V1, State.KEYED)),
    ("published, cannot check", {"published": True, "usable": False}, {}, (V2, V1, State.KEYED)),
    ("nothing published", {}, {}, (V1, "", State.PLAIN)),
    ("listed, can check", {}, {"listed_record": SHORT}, (V1, "", State.PLAIN)),
    ("listed, cannot check", {"usable": False}, {"listed_record": SHORT}, ("", V1, State.OWN_UNCHECKED)),
    ("alarm", {"published": True}, {"alarm": True}, ("", "", State.OWN_ALARM)),
    ("switch off", {"ready": False, "published": True}, {"alarm": True}, (V1, "", State.PLAIN)),
])
def test_our_own_number(name, setup, arguments, expected) -> None:
    setup = dict(setup)
    published = setup.pop("published", False)
    client = _client(**setup)
    if published:
        client._state.record_published_keys(F, K, read_back_at="2026-01-01")

    numbers = safety_numbers.own(client._switch, client._state, F, **arguments)

    assert (numbers.number, numbers.older, numbers.state) == expected


def test_the_lines() -> None:
    lines = safety_numbers.lines
    keyed = safety_numbers.of_listed(_client(), _wire(_record()), listed=SHORT)

    assert lines(keyed) == [f"Safety number: {V2}", f"Older Servonaut apps show: {V1}"]
    assert lines(safety_numbers.Numbers(V1)) == [f"Safety number: {V1}"]
    unchecked = safety_numbers.of_listed(_client(usable=False), _wire(_record()), listed=SHORT)
    assert lines(unchecked, "Safety number of Ann")[0] == f"Safety number of Ann: {V1}"
    assert lines(unchecked)[1:] == [safety_numbers.UNCHECKED_SENTENCE, safety_numbers.UNCHECKED_REASON]
    wrong = safety_numbers.of_listed(_client(), _wire(_wrong_signature()), listed=SHORT)
    assert lines(wrong) == [safety_numbers.WRONG_SENTENCE] and wrong.reason == "keys_invalid"
    assert lines(safety_numbers.Numbers("", older=V1, state=State.OWN_UNCHECKED), "Your safety number") == [
        f"Older Servonaut apps show: {V1}", safety_numbers.OWN_UNCHECKED_SENTENCE]


def test_the_older_number_goes_with_one_constant(monkeypatch) -> None:
    monkeypatch.setattr(safety_numbers, "SHOW_OLDER_NUMBER", False)

    numbers = safety_numbers.of_listed(_client(), _wire(_record()), listed=SHORT)

    assert (numbers.number, numbers.older) == (V2, "")


_HOMES = ("crypto", "crypto_v2", "display")
# Modules that still make a number themselves; this list only gets shorter.
#: Who may still make a number itself: how often, and why.
_STILL_DIRECT = {
    "screens/vault.py": 1,  # our own number from the fingerprint alone, until the screens take both
    "screens/vault_key_change.py": 1,  # an author's number from the fingerprint alone, likewise
    "screens/vault_add_computer.py": 1,  # our own number on a new computer, likewise
}


def _numbers_made(tree: ast.AST) -> int:
    """How often a module reaches for a hash function of safety numbers, however it spells the module."""
    made = 0
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr == "safety_number":
            base = node.value
            made += getattr(base, "attr", getattr(base, "id", "")) in _HOMES
        if isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[-1] in _HOMES:
            made += sum(alias.name == "safety_number" for alias in node.names)
    return made


def test_one_module_makes_safety_numbers() -> None:
    source = ROOT / "src" / "servonaut"
    found = {
        path.relative_to(source).as_posix(): made for path in source.rglob("*.py")
        if path.name != "safety_numbers.py" and (made := _numbers_made(ast.parse(path.read_text("utf-8"))))
    }

    assert found == _STILL_DIRECT
