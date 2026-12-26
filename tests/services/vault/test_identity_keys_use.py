"""The app's use of identity keys: our own, teammates', identity ids and the exposed mark."""
from __future__ import annotations

import argparse
import asyncio
import base64
import copy
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, Mock

import httpx
import pytest
from test_team_vault_client import _identity, _team_vault

from servonaut.app import ServonautApp
from servonaut.cli import vault as vault_cli
from servonaut.screens.vault import VaultMemberApprovalModal
from servonaut.services.api_client import APIError, VaultFormatRequiredError
from servonaut.services.format2_switch import Format2Switch
from servonaut.services.vault import background, crypto
from servonaut.services.vault.chain import OwnIdentity, VaultRefused
from servonaut.services.vault.display import (
    UNLISTED_IDENTITY_REASON,
    IdentityApprovalRequest,
    approval_title,
    grant_summary,
    member_approval_lines,
)
from servonaut.services.vault.identity_keys import own_keys
from servonaut.services.vault.identity_review import IdentityReview, RunAnswers
from servonaut.services.vault.items import VaultItemService
from servonaut.services.vault.local_state import VaultLocalState
from servonaut.services.vault.own_keys import OwnKeys, OwnKeysResult, OwnKeysState
from servonaut.services.vault.roster_pins import RosterPins
from servonaut.services.vault.team_vault_client import TeamVaultClient, VaultIdentityApprovalNeeded

ON = Format2Switch(True, usable=lambda: True)
OFF = Format2Switch(False)
OWNER_ID = "11111111-1111-4111-8111-111111111111"
OTHER_ID = "44444444-4444-4444-8444-444444444444"
NEW_ID = "66666666-6666-4666-8666-666666666666"  # leak-guard:allow — neutral placeholder id
OWNER = (b"a" * 32, b"b" * 32)
MATE = (b"c" * 32, b"d" * 32)


def _state(tmp_path: Path) -> VaultLocalState:
    return VaultLocalState(tmp_path / "vault" / "state.json")


def _record(identity_id: str, user_id: int, seeds: tuple[bytes, bytes]) -> dict[str, str]:
    return own_keys(OwnIdentity(identity_id, user_id, *seeds), exposed=False).record


def _wire(identity_id: str, user_id: int, seeds: tuple[bytes, bytes], *, keys: bool = False) -> dict:
    wire = _identity(*seeds, identity_id, user_id, grantable=True)
    if keys:
        wire["keys_v2"] = _record(identity_id, user_id, seeds)
    return wire


def _vault(*people: dict) -> dict:
    owner = _wire(OWNER_ID, 1, OWNER)
    identities = {entry["identity_id"]: entry for entry in (owner, *people)}
    vault = _team_vault(
        creator_seed=OWNER[0], creator_id=OWNER_ID, identities=identities, roster_ids=list(identities),
    )
    for entry in vault["roster"]:
        keys = identities[entry["identity"]["identity_id"]].get("keys_v2")
        if keys is not None:
            entry["identity"]["keys_v2"] = {name: keys[name] for name in ("suite", "keys_fingerprint")}
    return vault


def _client(tmp_path: Path, switch: Format2Switch, identity: Any = None) -> TeamVaultClient:
    state = _state(tmp_path)
    pins = RosterPins(
        lambda: state.load().get("identity_pins", {}),
        update=lambda change: state.update(lambda data: change(data.setdefault("identity_pins", {}))),
    )
    api = SimpleNamespace()
    client = TeamVaultClient(api, SimpleNamespace(identity=identity), pins, state)
    client.roster._switch = switch
    return client


def _fingerprint(seeds: tuple[bytes, bytes]) -> bytes:
    return crypto.identity_fingerprint(crypto.public_from_seed(seeds[0]), crypto.x25519_public(seeds[1]))


def _refuses(code: str, call) -> None:
    with pytest.raises(VaultRefused) as caught:
        call()
    assert caught.value.code == code


# --- teammates --------------------------------------------------------------


def test_switched_off_a_read_stores_nothing_new(tmp_path: Path) -> None:
    client = _client(tmp_path, OFF)
    client.verify_vault(_vault(_wire(OTHER_ID, 2, MATE, keys=True)))
    stored = _state(tmp_path).load()
    assert set(stored) <= {"v", "identity_pins", "vault_heads", "item_revisions", "ca_audit_heads"}


def test_a_teammates_keys_are_pinned_at_the_first_read_and_held(tmp_path: Path) -> None:
    client = _client(tmp_path, ON)
    client.verify_vault(_vault(_wire(OTHER_ID, 2, MATE, keys=True)))
    keyed = OwnIdentity(OTHER_ID, 2, *MATE).with_keys
    assert client._state.pinned_keys(2, _fingerprint(MATE)) == keyed.keys_fingerprint
    client.verify_vault(_vault(_wire(OTHER_ID, 2, MATE, keys=True)))
    _refuses("keys_vanished", lambda: client.verify_vault(_vault(_wire(OTHER_ID, 2, MATE))))


def test_replaced_keys_stop_the_vault(tmp_path: Path) -> None:
    client = _client(tmp_path, ON)
    client._state.update(lambda data: data.setdefault("identity_pins", {}).update(
        {"2": _fingerprint(MATE).hex(), f"2:{_fingerprint(MATE).hex()}": _fingerprint(MATE).hex()}))
    client._state.pin_keys(2, _fingerprint(MATE), b"k" * 32)
    _refuses("keys_changed", lambda: client.verify_vault(_vault(_wire(OTHER_ID, 2, MATE, keys=True))))
    assert not client._state.load()["vault_heads"]


def test_a_roster_that_names_other_keys_stops_the_vault(tmp_path: Path) -> None:
    client = _client(tmp_path, ON)
    vault = _vault(_wire(OTHER_ID, 2, MATE, keys=True))
    vault["roster"][1]["identity"]["keys_v2"]["keys_fingerprint"] = "0" * 64
    _refuses("keys_invalid", lambda: client.verify_vault(vault))


def test_the_same_keys_under_another_id_wait_for_a_person(tmp_path: Path) -> None:
    client = _client(tmp_path, ON)
    client.verify_vault(_vault(_wire(OTHER_ID, 2, MATE)))
    moved = _wire(NEW_ID, 2, MATE)
    vault = _vault(moved)
    client.verify_vault(vault)
    assert client.is_untrusted_signer(vault, moved)
    [pending] = client.pending_identities(vault)
    assert (pending.identity_id, pending.registered_again) == (NEW_ID, True)

    client.approve_identity(vault, pending)

    client.verify_vault(vault)
    assert not client.is_untrusted_signer(vault, moved) and not client.pending_identities(vault)


def test_two_new_ids_of_one_read_both_wait(tmp_path: Path) -> None:
    client = _client(tmp_path, ON)
    vault = _vault(_wire(OTHER_ID, 2, MATE), _wire(NEW_ID, 2, MATE))
    client.verify_vault(vault)
    assert {item.identity_id for item in client.pending_identities(vault)} == {OTHER_ID, NEW_ID}


@pytest.mark.asyncio
async def test_the_question_names_the_person_and_asks_for_no_number(tmp_path: Path) -> None:
    client = _client(tmp_path, ON)
    client.verify_vault(_vault(_wire(OTHER_ID, 2, MATE)))
    vault = _vault(_wire(NEW_ID, 2, MATE))
    vault["roster"][1].update(user_id=2, display_name="Sam")
    client.verify_vault(vault)
    asked: list = []

    def answer(entry, safety_number, _changed):
        asked.append((approval_title(entry, True), member_approval_lines(entry, safety_number, True)))
        return False

    await IdentityReview(client).review(vault, client.pending_identities(vault), answer, RunAnswers())

    [(title, lines)] = asked
    assert title == "Approve a vault identity that was registered again?"
    assert lines == [
        "Sam's vault identity was registered again, with the same keys you approved before.",
        "Approve it only if Sam confirms that they did this.",
    ]


def test_a_vault_closed_by_a_new_id_says_so_without_a_safety_number(tmp_path: Path) -> None:
    client = _client(tmp_path, ON)
    client.verify_vault(_vault(_wire(OTHER_ID, 2, MATE)))
    identities = {OWNER_ID: _wire(OWNER_ID, 1, OWNER), NEW_ID: _wire(NEW_ID, 2, MATE)}
    vault = _team_vault(creator_seed=MATE[0], creator_id=NEW_ID, identities=identities, roster_ids=list(identities))
    client._state.update(lambda data: data.update(vault_heads={}))  # another chain than the first read's
    with pytest.raises(VaultIdentityApprovalNeeded) as caught:
        client.verify_vault(vault)
    assert "registered again" in str(caught.value) and "safety number" not in str(caught.value)


@pytest.mark.parametrize("switch", [OFF, ON])
def test_our_own_entry_shows_the_exposed_mark_with_the_switch_either_way(tmp_path: Path, switch) -> None:
    local = SimpleNamespace(
        identity_id=OWNER_ID, user_id=1, signing_seed=OWNER[0], encryption_secret_key=OWNER[1],
        signing_public_key=crypto.public_from_seed(OWNER[0]), fingerprint_raw=_fingerprint(OWNER),
    )
    client = _client(tmp_path, switch, local)
    vault = _vault()
    vault["identities"][OWNER_ID]["bundle_sent_v1"] = True
    client.verify_vault(vault)
    assert client._state.is_identity_exposed(_fingerprint(OWNER), signing_key=local.signing_public_key)


# --- our own keys -----------------------------------------------------------

ME = OwnIdentity(OWNER_ID, 1, *OWNER)
DEVICE_ID = "55555555-5555-4555-8555-555555555555"


class _Service:
    """``identity/me`` and the publish route, as far as they are used here."""

    def __init__(self) -> None:
        self.identity = {
            "identity_id": ME.identity_id, "user_id": ME.user_id, "fingerprint": ME.fingerprint.hex(),
            "sig_public_key": base64.b64encode(ME.sig_public_key).decode(),
            "enc_public_key": base64.b64encode(ME.enc_public_key).decode(),
            "trust_status": "confirmed", "keys_v2": None,
        }
        self.devices = [{"device_id": DEVICE_ID, "status": "active"}]
        self.publishing = True
        self.puts: list[dict] = []
        self.reads = 0
        self.fails: Exception | None = None
        self.refuses: APIError | None = None

    async def status(self) -> dict:
        self.reads += 1
        if self.fails is not None:
            raise self.fails
        return copy.deepcopy({
            "identity": self.identity, "devices": self.devices,
            "settings": {"format2": {"publish_keys_enabled": self.publishing}},
        })

    async def request_signed(self, method: str, path: str, *, json: dict, device: Any) -> dict:
        assert (method, path) == ("PUT", "/api/v1/vault/identity/me/keys")
        self.puts.append(json)
        if self.refuses is not None:
            raise self.refuses
        self.identity["keys_v2"] = copy.deepcopy(json)
        return {}


def _own(tmp_path: Path, service: _Service, switch: Format2Switch = ON) -> OwnKeys:
    local = SimpleNamespace(
        identity_id=ME.identity_id, user_id=ME.user_id, signing_seed=bytearray(OWNER[0]),
        encryption_secret_key=bytearray(OWNER[1]), signing_public_key=ME.sig_public_key,
        fingerprint_raw=ME.fingerprint, device=SimpleNamespace(device_id=DEVICE_ID),
    )
    store = SimpleNamespace(identity=local, signer=lambda: local.device)
    return OwnKeys(switch, service, service, store, _state(tmp_path))


@pytest.fixture
def service() -> _Service:
    return _Service()


def _check(own: OwnKeys) -> OwnKeysResult:
    return asyncio.run(own.check())


def test_our_keys_are_published_once_read_back_and_kept(tmp_path: Path, service: _Service) -> None:
    own = _own(tmp_path, service)
    assert _check(own).state is OwnKeysState.PUBLISHED and own.allows_format2
    assert len(service.puts) == 1 and service.reads == 2
    record = service.puts[0]
    assert own._state.published_keys(ME.fingerprint).hex() == record["keys_fingerprint"]
    _check(own)
    assert (len(service.puts), service.reads) == (1, 2)
    assert _check(_own(tmp_path, service)).state is OwnKeysState.PUBLISHED and len(service.puts) == 1


def test_switched_off_the_service_is_not_asked(tmp_path: Path, service: _Service) -> None:
    assert _check(_own(tmp_path, service, OFF)).state is OwnKeysState.SKIPPED
    assert service.reads == 0 and not service.puts


@pytest.mark.parametrize("change", [
    lambda s: s.identity.update(trust_status="pending_confirmation"),
    lambda s: s.devices.clear(),
    lambda s: s.devices[0].update(status="pending"),
    lambda s: setattr(s, "publishing", False),
    lambda s: s.identity.update(bundle_sent_v1=True),
])
def test_keys_are_not_published_before_everything_allows_it(tmp_path: Path, service: _Service, change) -> None:
    change(service)
    own = _own(tmp_path, service)
    assert _check(own).state is OwnKeysState.NOT_PUBLISHED and not service.puts and not own.allows_format2


def test_a_damaged_record_is_published_again(tmp_path: Path, service: _Service) -> None:
    record = _record(ME.identity_id, ME.user_id, OWNER)
    record["signature"] = base64.b64encode(b"\0" * 64).decode()
    service.identity["keys_v2"] = record
    assert _check(_own(tmp_path, service)).state is OwnKeysState.PUBLISHED and len(service.puts) == 1


def test_other_keys_and_vanished_ones_are_alarms(tmp_path: Path, service: _Service) -> None:
    service.identity["keys_v2"] = _record(ME.identity_id, ME.user_id, MATE)
    result = _check(_own(tmp_path, service))
    assert result.state is OwnKeysState.ALARM and result.alarm.code == "own_keys_differ"
    service.identity["keys_v2"] = None
    assert _check(_own(tmp_path, service)).state is OwnKeysState.PUBLISHED
    service.identity["keys_v2"] = None
    result = _check(_own(tmp_path, service))
    assert result.alarm.code == "own_keys_vanished" and len(service.puts) == 1


def test_an_identity_changed_elsewhere_is_no_alarm(tmp_path: Path, service: _Service) -> None:
    service.identity["identity_id"] = NEW_ID
    result = _check(_own(tmp_path, service))
    assert result.state is OwnKeysState.NOT_THIS_IDENTITY and result.alarm is None and not service.puts


@pytest.mark.parametrize("failure", [httpx.ConnectError("refused"), RuntimeError("anything")])
def test_a_failing_service_changes_nothing_and_is_asked_again(tmp_path: Path, service: _Service, failure) -> None:
    service.fails = failure
    own = _own(tmp_path, service)
    assert _check(own).state is OwnKeysState.UNAVAILABLE
    service.fails = None
    assert _check(own).state is OwnKeysState.PUBLISHED


@pytest.mark.asyncio
async def test_a_slow_service_is_given_up_on(tmp_path: Path, service: _Service) -> None:
    async def never() -> dict:
        await asyncio.sleep(60)
        return {}

    service.status = never
    assert (await _own(tmp_path, service).check(timeout=0.05)).state is OwnKeysState.UNAVAILABLE


@pytest.mark.parametrize("code, status", [("feature_disabled", 503), ("identity_exposed", 409)])
def test_a_refused_publication_is_not_repeated_blindly(
    tmp_path: Path, service: _Service, code: str, status: int,
) -> None:
    service.refuses = APIError(code=code, message="no", status=status)
    own = _own(tmp_path, service)
    assert _check(own).state is OwnKeysState.NOT_PUBLISHED and len(service.puts) == 1
    marked = own._state.is_identity_exposed(ME.fingerprint, signing_key=ME.sig_public_key)
    assert marked is (code == "identity_exposed")


def test_a_read_records_the_exposed_mark_while_off_and_locked(tmp_path: Path, service: _Service) -> None:
    own = OwnKeys(OFF, service, service, SimpleNamespace(identity=None), _state(tmp_path))
    own.observe(asyncio.run(service.status()))
    assert not (tmp_path / "vault" / "state.json").exists()
    service.identity["bundle_sent_v1"] = True
    own.observe(asyncio.run(service.status()))
    assert own._state.is_identity_exposed(ME.fingerprint, signing_key=ME.sig_public_key)


# --- where it is called from ------------------------------------------------

_ALARM = OwnKeysResult(OwnKeysState.ALARM, VaultRefused("own_keys_differ"))


def _services(result: Any, *, unlocked: bool = True) -> SimpleNamespace:
    return SimpleNamespace(
        store=SimpleNamespace(identity=object() if unlocked else None),
        check_own_keys=AsyncMock(return_value=result),
    )


def test_a_command_says_an_alarm_on_standard_error_only(capsys: pytest.CaptureFixture) -> None:
    asyncio.run(vault_cli._after_command(_services(_ALARM)))
    out, err = capsys.readouterr()
    assert not out and "other keys for you" in err and err.count("\n") == 1


def test_a_command_says_nothing_otherwise(capsys: pytest.CaptureFixture) -> None:
    locked = _services(_ALARM, unlocked=False)
    failing = _services(None)
    failing.check_own_keys.side_effect = RuntimeError("no")
    for services in (locked, failing, _services(OwnKeysResult(OwnKeysState.PUBLISHED)), None):
        asyncio.run(vault_cli._after_command(services))
    assert capsys.readouterr() == ("", "")
    locked.check_own_keys.assert_not_awaited()


@pytest.mark.asyncio
async def test_the_relay_runs_the_check_and_outlives_its_failure() -> None:
    service = Mock(check_own_keys=AsyncMock(side_effect=RuntimeError("no")), close=Mock())
    async def run() -> None:
        await asyncio.sleep(0.05)

    listener = Mock(run=run)
    await background.run_relay_with_vault(listener, service)
    service.check_own_keys.assert_awaited_once()
    service.close.assert_called_once()


@pytest.mark.asyncio
async def test_a_format_refusal_offers_no_update_in_the_app() -> None:
    refusal = VaultFormatRequiredError(details={"required_vault_format": 2, "minimum_version": "99.0.0"})
    app = ServonautApp()
    app.vault_command_service = Mock(discover=AsyncMock(side_effect=refusal))
    app.notify = Mock()
    app._show_update_button = Mock()

    await app._run_vault_background()

    assert app.vault_update_required is False
    app._show_update_button.assert_not_called()




def test_the_dialog_shows_no_number_for_a_registration() -> None:
    registered = IdentityApprovalRequest(user_id=2, registered_again=True)
    changed = IdentityApprovalRequest(user_id=2)
    assert VaultMemberApprovalModal(registered, "12345", True)._number_to_compare() == []
    assert len(VaultMemberApprovalModal(changed, "12345", True)._number_to_compare()) == 1


@pytest.mark.asyncio
async def test_an_id_seen_for_somebody_else_is_a_question_that_says_so(tmp_path: Path) -> None:
    client = _client(tmp_path, ON)
    client.verify_vault(_vault(_wire(OTHER_ID, 2, MATE)))
    taken = _wire(OTHER_ID, 3, (b"e" * 32, b"f" * 32))
    vault = _vault(taken)
    vault["roster"] = vault["roster"] + [{"user_id": 2, "display_name": "Sam"}]
    vault["roster"][1].update(user_id=3, display_name="Kim")
    client.verify_vault(vault)  # a question, not a refusal
    [pending] = client.pending_identities(vault)
    asked: list = []

    def answer(entry, safety_number, _changed):
        asked.extend(member_approval_lines(entry, safety_number, True))
        return True

    await IdentityReview(client).review(vault, [pending], answer, RunAnswers())

    assert asked[0].startswith("Kim's vault identity") and asked[0].endswith("knows as Sam's.")
    client.verify_vault(vault)
    assert not client.pending_identities(vault) and client._state.identity_id_holder(OTHER_ID)[0] == 3


def test_the_same_keys_and_id_of_another_user_clear_nothing(tmp_path: Path) -> None:
    client = _client(tmp_path, ON)
    client.verify_vault(_vault(_wire(OTHER_ID, 7, MATE)))
    moved = _wire(NEW_ID, 7, MATE)
    client.verify_vault(_vault(moved))
    assert client.roster.waits(moved)
    client._state.update(lambda data: data.update(vault_heads={}))
    client.verify_vault(_vault(_wire(NEW_ID, 8, MATE)))  # another user, in another vault
    assert client.roster.waits(moved)


def test_a_new_identity_in_the_same_process_is_checked_anew(tmp_path: Path, service: _Service) -> None:
    own = _own(tmp_path, service)
    assert _check(own).state is OwnKeysState.PUBLISHED and own.allows_format2
    fresh = OwnIdentity(NEW_ID, ME.user_id, *MATE)
    local = own._store.identity
    local.identity_id, local.fingerprint_raw = NEW_ID, fresh.fingerprint
    local.signing_seed, local.encryption_secret_key = bytearray(MATE[0]), bytearray(MATE[1])
    local.signing_public_key = fresh.sig_public_key
    assert not own.allows_format2
    service.identity.update(
        identity_id=NEW_ID, fingerprint=fresh.fingerprint.hex(), keys_v2=None, trust_status="pending_confirmation",
        sig_public_key=base64.b64encode(fresh.sig_public_key).decode(),
        enc_public_key=base64.b64encode(fresh.enc_public_key).decode(),
    )
    assert _check(own).state is OwnKeysState.NOT_PUBLISHED and not own.allows_format2


@pytest.mark.asyncio
async def test_two_checks_at_once_publish_once(tmp_path: Path, service: _Service) -> None:
    status = service.status

    async def slow() -> dict:
        await asyncio.sleep(0.02)
        return await status()

    service.status = slow
    own = _own(tmp_path, service)
    first, second = await asyncio.gather(own.check(), own.check())
    assert first.state is second.state is OwnKeysState.PUBLISHED
    assert len(service.puts) == 1 and service.reads == 2


@pytest.mark.parametrize("cancelled", [KeyboardInterrupt, asyncio.CancelledError])
def test_a_cancelled_command_is_not_kept_waiting(monkeypatch: pytest.MonkeyPatch, cancelled: type) -> None:
    services = _services(_ALARM)
    services.status = AsyncMock(side_effect=cancelled)
    services.close = Mock()
    monkeypatch.setattr(vault_cli, "_services", lambda: services)
    with pytest.raises(cancelled):
        asyncio.run(vault_cli._handle(argparse.Namespace(vault_command="status", json=True, vault=None)))
    services.check_own_keys.assert_not_awaited()
    services.close.assert_called_once()


def test_an_unlisted_roster_identity_is_left_out_while_switched_on(tmp_path: Path) -> None:
    mate = _wire(OTHER_ID, 2, MATE)
    vault = _vault()
    vault["roster"].append({"user_id": 2, "identity": mate})
    on, off = _client(tmp_path, ON), _client(tmp_path, OFF)
    assert on.roster.unlisted(vault, mate) and not off.roster.unlisted(vault, mate)
    assert not on.roster.unlisted(_vault(mate), mate)
    assert on.roster.unlisted(_vault(_wire(OTHER_ID, 2, OWNER)), mate)  # other keys under that id


def test_members_left_out_as_unlisted_are_said() -> None:
    row = {"user_id": 2, "reason": UNLISTED_IDENTITY_REASON}
    text = grant_summary([{"accepted": [], "skipped": [row], "pending_confirmation": []}])
    assert "did not list their vault identity" in text and "not applied" not in text


@pytest.mark.parametrize("waits, expected", [(True, "registered again"), (False, "safety number")])
def test_the_item_refusal_fits_the_question(tmp_path: Path, waits: bool, expected: str) -> None:
    client = _client(tmp_path, ON)
    client.verify_vault(_vault(_wire(OTHER_ID, 2, MATE)))
    vault = _vault(_wire(NEW_ID if waits else OTHER_ID, 2, MATE))
    client.verify_vault(vault)
    items = VaultItemService(SimpleNamespace(), client)
    error = items._signer_not_approved(vault, OWNER_ID, NEW_ID if waits else OTHER_ID)
    assert expected in str(error) and ("safety number" in str(error)) is not waits
