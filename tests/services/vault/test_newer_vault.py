"""The hook of the newer read into the vault client: who takes it, and what it refuses."""
from __future__ import annotations

import copy
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from servonaut.services.format2_switch import Format2Switch
from servonaut.services.vault import chain, crypto
from servonaut.services.vault.chain import VaultRefused
from servonaut.services.vault.items import VaultItemService
from servonaut.services.vault.local_state import VaultLocalState
from servonaut.services.vault.newer_vault import takes_newer_path
from servonaut.services.vault.roster_pins import RosterPins
from servonaut.services.vault.team_vault_client import TeamVaultClient, VaultIdentityApprovalNeeded

from test_formats import ALICE, BOB, PERSONAL, TWO, VAULT_ID, made
from test_vault_reader import records, vault, wire

ON = Format2Switch(True, usable=lambda: True)
NO_LIBRARY = Format2Switch(True, usable=lambda: False)
OFF = Format2Switch(False)


def client(path: Path, switch: Format2Switch = ON, me: chain.OwnIdentity | None = ALICE) -> TeamVaultClient:
    state = VaultLocalState(path / "vault" / "state.json")
    pins = RosterPins(
        lambda: state.load().get("identity_pins", {}),
        update=lambda change: state.update(lambda data: change(data.setdefault("identity_pins", {}))),
    )
    local = None if me is None else SimpleNamespace(
        identity_id=me.identity_id, user_id=me.user_id, signing_seed=me.signing_seed,
        encryption_secret_key=me.encryption_secret_key)
    return TeamVaultClient(SimpleNamespace(format2=switch), SimpleNamespace(identity=local), pins, state)


def newer(versions: int = 3, **changes: Any) -> dict[str, Any]:
    """The frozen vectors' vault, upgraded at its third version, as a whole answer."""
    return {**vault(versions), "kind": "team", "identities": {BOB.identity_id: wire(BOB)},
            "roster": [{"user_id": BOB.user_id, "identity": wire(BOB)}], **changes}


def refused(code: str, call) -> None:
    with pytest.raises(VaultRefused) as caught:
        call()
    assert caught.value.code == code


def stored(reading: TeamVaultClient, table: str) -> dict:
    return reading._state.load().get(table, {})


@pytest.mark.parametrize("answer, expected", [
    ({"format": 1}, False),
    ({"versions": [{"version": 1, "key_commitment": None}]}, False),
    ({"versions": [{"version": 1, "key_commitment": "c"}]}, True),
    ({"format": 2}, True),
    ({"my_grant": {"version": 1, "update_required": True}}, True),
    ({"my_grant": {"version": 1, "update_required": False}}, False),
], ids=["first format", "empty commitment", "commitment", "label", "asks to update", "asks nothing"])
def test_what_an_answer_shows_decides_the_read(tmp_path: Path, answer: dict, expected: bool) -> None:
    state = VaultLocalState(tmp_path / "vault" / "state.json")

    assert takes_newer_path({"vault_id": VAULT_ID, **answer}, switch=ON, state=state) is expected
    assert takes_newer_path({"vault_id": VAULT_ID, **answer}, switch=OFF, state=state) is False


@pytest.mark.parametrize("stored_state, expected", [
    ({"vault_heads_v2": {VAULT_ID: {"format": 1}}}, False),
    ({"vault_heads_v2": {VAULT_ID: {"format": 2}}}, True),
    ({"vault_heads_v2": {VAULT_ID: "damaged"}}, True),
    ({"discarded_vaults": [VAULT_ID]}, True),
    ({}, False),
], ids=["first format head", "second format head", "damaged", "discarded", "nothing"])
def test_what_is_stored_decides_the_read(stored_state: dict, expected: bool) -> None:
    state = SimpleNamespace(load=lambda: stored_state)

    assert takes_newer_path({"vault_id": VAULT_ID}, switch=ON, state=state) is expected


def test_a_newer_vault_is_verified_and_its_head_kept(tmp_path: Path) -> None:
    reading = client(tmp_path)

    assert reading.verify_vault(newer())[0] == 3
    assert stored(reading, "vault_heads_v2")[VAULT_ID]["format"] == 2
    assert reading.verify_vault(newer())[0] == 3
    refused("rolled_back", lambda: reading.verify_vault(newer(2)))


def test_a_signature_that_does_not_verify_stops_the_vault(tmp_path: Path) -> None:
    reading = client(tmp_path)
    answer = newer()
    answer["versions"][2]["signature"] = answer["versions"][1]["signature"]

    refused("signature", lambda: reading.verify_vault(answer))
    assert not stored(reading, "vault_heads_v2")


def test_a_creator_nobody_approved_is_asked_about(tmp_path: Path) -> None:
    reading = client(tmp_path)

    with pytest.raises(VaultIdentityApprovalNeeded) as caught:
        reading.verify_vault(newer(roster=[]))

    assert [item.identity_id for item in caught.value.identities] == [BOB.identity_id]
    assert not stored(reading, "vault_heads_v2") and not stored(reading, "identity_pins")


def test_an_answer_over_a_rotation_is_read_again(tmp_path: Path) -> None:
    from servonaut.services.vault.team_vault_client import VaultChainAheadError

    with pytest.raises(VaultChainAheadError):
        client(tmp_path).verify_vault(newer(current_version=2))


def test_its_key_is_not_used_and_nothing_in_it_is_changed(tmp_path: Path) -> None:
    reading = client(tmp_path)
    answer = newer(my_grant={"version": 3})

    with pytest.raises(Exception, match="cannot change its vault key"):
        reading.open_my_grant(answer)
    with pytest.raises(Exception, match="cannot change its vault key"):
        reading.refuse_change("POST", f"/api/v1/vaults/{VAULT_ID}/escrow/x/recover")
    reading.refuse_change("GET", f"/api/v1/vaults/{VAULT_ID}/items")
    reading.refuse_change("POST", "/api/v1/vaults/another/grants")


@pytest.mark.asyncio
async def test_no_request_to_change_it_is_sent(tmp_path: Path) -> None:
    reading = client(tmp_path)
    reading.verify_vault(newer())
    sent: list = []

    async def send(*args: Any, **kwargs: Any) -> dict:
        sent.append(args)
        return {}

    reading._api.request_signed = send
    for service in (reading, VaultItemService(reading._api, reading)):
        with pytest.raises(Exception, match="cannot change its vault key"):
            await service._signed("POST", f"/api/v1/vaults/{VAULT_ID}/escrow/x/recover")

    assert sent == []


def test_the_older_part_is_read_and_settles_nothing(tmp_path: Path) -> None:
    reading = client(tmp_path, NO_LIBRARY)
    answer = newer(2, format=2, my_grant={"version": 2, "update_required": True})

    assert reading.verify_vault(answer)[0] == 2
    with pytest.raises(Exception, match="cannot use the encryption|can't use the encryption"):
        reading.open_my_grant(answer)
    with pytest.raises(Exception, match="can't use the encryption"):
        reading.refuse_change("PUT", f"/api/v1/vaults/{VAULT_ID}/items/x")


def test_a_vault_of_the_first_format_takes_the_read_of_today(tmp_path: Path) -> None:
    reading = client(tmp_path)

    assert reading.verify_vault(newer(2))[0] == 2
    assert stored(reading, "vault_heads")[VAULT_ID]["version"] == 2
    assert not stored(reading, "vault_heads_v2")
    reading.refuse_change("POST", f"/api/v1/vaults/{VAULT_ID}/grants")


def test_a_refused_vault_leaves_the_others_alone(tmp_path: Path) -> None:
    reading = client(tmp_path)
    broken = newer()
    broken["versions"] = copy.deepcopy(records())
    broken["versions"][2]["record_hash"] = broken["versions"][1]["record_hash"]

    refused("record_hash", lambda: reading.verify_vault(broken))
    reading.refuse_change("POST", "/api/v1/vaults/another/grants")
    assert reading.verify_vault(newer())[0] == 3


def personal(me: chain.OwnIdentity) -> dict[str, Any]:
    _key, version = made(TWO, me, PERSONAL)
    record = TWO._version_record(1, version.key_commitment, version.prev_hash, "")
    message = TWO._version_message(VAULT_ID, PERSONAL, 1, version.key_commitment, version.prev_hash, me.identity_id)
    record.update(signature=me.sign(message), record_hash=_b64(version.record_hash),
                  creator_identity_id=me.identity_id)
    signature = record["signature"]
    record["record_hash"] = _b64(crypto.record_hash(message, _raw(signature)))
    return {"vault_id": VAULT_ID, "scope": PERSONAL, "kind": "personal", "current_version": 1, "format": 2,
            "versions": [record]}


def _b64(value: bytes) -> str:
    import base64

    return base64.b64encode(value).decode()


def _raw(value: str) -> bytes:
    import base64

    return base64.b64decode(value)


def test_a_personal_vault_needs_the_unlocked_identity(tmp_path: Path) -> None:
    answer = personal(ALICE)

    assert client(tmp_path / "open").verify_vault(answer)[0] == 1
    # A locked app says what it says of the first format.
    with pytest.raises(crypto.UnknownSignerError):
        client(tmp_path / "locked", me=None).verify_vault(answer)
