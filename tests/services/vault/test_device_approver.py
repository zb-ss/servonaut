"""Both computers of the newer format together, the person's questions and the recovery key."""
from __future__ import annotations

import base64
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import pytest

from servonaut.config.schema import AppConfig
from servonaut.services.format2_switch import Format2Switch
from servonaut.services.vault import crypto
from servonaut.services.vault.ca_pins import CaPinStore
from servonaut.services.vault.command_service import VaultCommandService
from servonaut.services.vault.device_approval import DeviceRefused
from servonaut.services.vault.device_approver import Approver
from servonaut.services.vault.errors import RECOVERY_KEY_NOT_THIS_IDENTITY, VaultUserError
from servonaut.services.vault.identity_store import IdentityStore, LocalDevice, LocalIdentity
from servonaut.services.vault.local_state import VaultLocalState

from test_device_approval import APPROVER_DEVICE, OWN, USER, as_step0, identity_wire
from test_device_flow2 import ANCHORS, ON, VAULT_ID, WRAP, Computer, Service

OTHER = "11" * 32


class Both(Service):
    """The service as the two computers see it."""

    def __init__(self) -> None:
        super().__init__()
        self.kem = True
        self.shown_keys: str | None = None
        self.nonce: str | None = None
        self.identity = identity_wire()
        self.rejected: list[str] = []

    async def status(self) -> dict[str, Any]:
        return {"settings": self.settings, "identity": self.identity}

    async def reject_device(self, device_id: str, *, reason: str) -> None:
        self.rejected.append(reason)

    async def request_signed(self, method: str, path: str, *, device: Any, json: Any = None, timeout: Any = None) -> Any:
        short = path.replace("/api/v1/vault/devices", "").replace(self.body.get("device_id", "-"), "own")
        if short == "/own/approval":
            self.sent.append((method, short))
            if self.approval["state"] == "pending":
                wire = as_step0(self.body)
                if not self.kem:
                    wire["device"].pop("device_kem_public_key")
                return wire
            wire = as_step0(self.body, state="revealed", device_nonce=self.nonce)
            if self.shown_keys:
                wire["device"]["device_enc_public_key"] = self.shown_keys
            return wire
        if short == "/own/approval/challenge":
            self.sent.append((method, short))
            self.approval = {"state": "challenged", "approver_nonce": json["approver_nonce"]}
            return {}
        if short == "/own/approve":
            self.sent.append((method, short))
            self.approval = {"state": "approved", "approver_device_id": APPROVER_DEVICE, **json}
            return {"device": {"status": "active"}}
        return await super().request_signed(method, path, device=device, json=json, timeout=timeout)


class Pair:
    def __init__(self, tmp_path: Path) -> None:
        self.service = Both()
        self.new = Computer(tmp_path / "new", self.service)
        self.store = IdentityStore(tmp_path / "old" / "vault_keys.json", environment_key=WRAP)
        self.store.save(LocalIdentity(
            OWN.identity_id, USER, OWN.signing_seed, OWN.encryption_secret_key,
            LocalDevice(APPROVER_DEVICE, bytearray(b"\x05" * 32), bytearray(b"\x06" * 32))))
        self.state = VaultLocalState(tmp_path / "old" / "state.json")
        self.state.update(lambda state: state.update(
            identity_pins=dict(ANCHORS.identity_pins), vault_heads_v2=dict(ANCHORS.vault_heads_v2)))
        self.ca = CaPinStore(tmp_path / "old" / "ca_pins.json")
        self.ca.merge_teams(lambda _teams: dict(ANCHORS.ca_teams))
        self.approver = Approver(
            ON, self.service, self.service, self.store, self.state, timeout=1, ca_pins=self.ca)

    async def revealed(self, device_id: str) -> Any:
        answer = await self.new.flow.poll(identity=self.identity)
        self.shown = answer["safety_number"]
        return await self.service.request_signed(
            "GET", f"/api/v1/vault/devices/{device_id}/approval", device=None)

    async def register(self) -> str:
        started = await self.new.flow.add(name="laptop", platform="linux", client="cli")
        self.identity, self.device_id = started["identity"], started["device_id"]
        return self.device_id

    async def approve(self, *, yes: bool = True) -> Any:
        async def confirm(code: str) -> bool:
            assert code == self.shown
            return yes

        return await self.approver.approve(self.device_id, revealed=self.revealed, confirm=confirm)

    async def finish(self, resolve: Any = None) -> Any:
        approval = (await self.new.flow.poll(identity=self.identity))["approval"]
        return await self.new.flow.finish(approval=approval, resolve=resolve)


@pytest.fixture
def pair(tmp_path: Path) -> Pair:
    return Pair(tmp_path)


@pytest.mark.asyncio
async def test_one_computer_adds_the_other(pair: Pair) -> None:
    await pair.register()

    await pair.approve()
    answer = await pair.finish()

    assert answer["confirmed"] is True and "conflicts" not in answer
    assert pair.new.store.stored_device_id() == pair.device_id
    state = pair.new.state.load()
    assert state["identity_pins"]["9"] == "cd" * 32 and VAULT_ID in state["vault_heads_v2"]
    assert pair.new.ca.pinned("web").host_ca_fingerprint == "SHA256:host"


def _contradict(computer: Computer) -> None:
    computer.state.update(lambda state: state.update(
        identity_pins={"9": OTHER},
        vault_heads_v2={VAULT_ID: {"version": 3, "record_hash": OTHER, "format": 1}}))
    computer.ca.merge_teams(lambda _teams: {
        "web": {"user_ca_fingerprint": "SHA256:mine", "host_ca_fingerprint": "SHA256:host"}})


@pytest.mark.asyncio
async def test_contradicting_entries_stay_and_are_said_in_words(pair: Pair) -> None:
    _contradict(pair.new)
    await pair.register()
    await pair.approve()

    answer = await pair.finish()

    assert answer["entries_left_out"] == len(answer["conflicts"]) == 3
    words = "\n".join(answer["conflicts"])
    assert f"trusted identity of member 9: here {OTHER}, handed over {'cd' * 32}" in words
    assert "SSH certificate authority of team web" in words and VAULT_ID in words
    assert pair.new.state.load()["identity_pins"]["9"] == OTHER
    assert pair.new.ca.pinned("web").user_ca_fingerprint == "SHA256:mine"
    assert answer["confirmed"] is True


@pytest.mark.asyncio
async def test_a_person_replaces_what_may_be_replaced(pair: Pair) -> None:
    _contradict(pair.new)
    await pair.register()
    await pair.approve()
    asked: list[Any] = []

    async def resolve(conflicts: Any) -> Any:
        assert pair.new.owed() == frozenset() and pair.new.flow.saved_state == "added"
        asked.extend(conflicts)
        return conflicts  # also those a yes cannot change

    answer = await pair.finish(resolve)

    fixed = [conflict for conflict in asked if not conflict.askable]
    assert len(asked) == 3 and answer.get("entries_left_out", 0) == len(fixed)
    assert pair.new.state.load()["identity_pins"]["9"] == "cd" * 32
    assert pair.new.ca.pinned("web").user_ca_fingerprint == "SHA256:user"


@pytest.mark.asyncio
async def test_a_question_that_fails_changes_nothing(pair: Pair) -> None:
    _contradict(pair.new)
    await pair.register()
    await pair.approve()

    async def resolve(_conflicts: Any) -> Any:
        raise RuntimeError("the screen is gone")

    answer = await pair.finish(resolve)

    assert answer["confirmed"] is True and answer["entries_left_out"] == 3
    assert pair.new.store.stored_device_id() == pair.device_id


@pytest.mark.asyncio
async def test_a_code_the_person_refuses_rejects_the_computer(pair: Pair) -> None:
    await pair.register()

    with pytest.raises(VaultUserError, match="not confirmed"):
        await pair.approve(yes=False)

    assert pair.service.rejected == ["sas_mismatch"] and ("POST", "/own/approve") not in pair.service.sent


@pytest.mark.asyncio
async def test_a_request_that_changed_is_rejected(pair: Pair) -> None:
    await pair.register()
    pair.service.shown_keys = base64.b64encode(b"z" * 32).decode()

    with pytest.raises(DeviceRefused, match="changed during the approval"):
        await pair.approve()

    assert pair.service.rejected == ["sas_mismatch"] and ("POST", "/own/approve") not in pair.service.sent


@pytest.mark.asyncio
async def test_one_request_is_challenged_once_in_a_run(pair: Pair) -> None:
    await pair.register()
    await pair.approve()
    pair.service.approval = {"state": "pending"}
    pair.service.sent.clear()

    with pytest.raises(DeviceRefused, match="start again"):
        await pair.approve()

    assert pair.service.sent == []


@pytest.mark.asyncio
async def test_a_computer_with_an_older_app_is_not_challenged(pair: Pair) -> None:
    await pair.register()
    pair.service.kem = False
    pair.service.sent.clear()

    with pytest.raises(VaultUserError, match="update Servonaut on it"):
        await pair.approve()

    assert pair.service.sent == [("GET", "/own/approval")]


@pytest.mark.parametrize("case", ["no_library", "older_service"])
@pytest.mark.asyncio
async def test_no_approval_without_the_newer_protection(case: str, pair: Pair) -> None:
    await pair.register()
    if case == "no_library":
        pair.approver._switch = Format2Switch(True, usable=lambda: False)
    else:
        pair.service.settings = {}
    pair.service.sent.clear()

    with pytest.raises(DeviceRefused, match="use the recovery key"):
        await pair.approve()

    assert pair.service.sent == []


@pytest.mark.asyncio
async def test_an_exposure_learnt_during_the_comparison_hands_nothing_over(pair: Pair) -> None:
    await pair.register()

    async def confirm(_code: str) -> bool:
        pair.service.identity = {**identity_wire(), "bundle_sent_v1": True}
        return True

    with pytest.raises(DeviceRefused, match="make a new identity"):
        await pair.approver.approve(pair.device_id, revealed=pair.revealed, confirm=confirm)

    assert ("POST", "/own/approve") not in pair.service.sent and pair.service.rejected == []


# --- through the command service --------------------------------------------


def command_service(tmp_path: Path, service: Both) -> VaultCommandService:
    api = MagicMock()
    api.format2 = ON
    api.request_signed = service.request_signed
    store = IdentityStore(tmp_path / "service" / "vault_keys.json", environment_key=WRAP)
    commands = VaultCommandService(api, SimpleNamespace(user_id=USER), AppConfig(), store)
    commands.identity.status = service.status
    return commands


@pytest.mark.asyncio
async def test_the_command_service_adds_a_computer(pair: Pair, tmp_path: Path) -> None:
    commands = command_service(tmp_path, pair.service)
    started = await commands.add_device(device_name="laptop", platform="linux")
    pair.identity, pair.device_id = started["identity"], started["device_id"]
    pair.new.flow = commands.new_computer
    assert commands.asks_about_pins and commands.computer_keys_saved is None

    await pair.approve()
    polled = await commands.poll_pending_device(identity=pair.identity, expires_at=started["expires_at"])
    answer = await commands.finish_pending_device(approval=polled["approval"], identity=pair.identity)

    assert answer["confirmed"] is True and commands.computer_keys_saved == "added"
    assert commands.store.stored_device_id() == pair.device_id
    await commands.cancel_pending_device(remove_saved=True)  # nothing is left to undo
    assert commands.store.stored_device_id() == pair.device_id


@pytest.mark.asyncio
async def test_the_command_service_approves_in_the_newer_format(pair: Pair, tmp_path: Path) -> None:
    commands = command_service(tmp_path, pair.service)
    commands.approver = pair.approver
    commands._approval_after_reveal = pair.revealed
    await pair.register()

    await commands.approve_device(device_id=pair.device_id, confirmation=lambda code: code == pair.shown)

    assert pair.service.approval["pins_blob"]


def _recovery(service: Both, key: bytes) -> str:
    blob = crypto.seal_wrap(
        crypto.recovery_kek(key, OWN.identity_id),
        crypto.encode_bundle(OWN.signing_seed, OWN.encryption_secret_key),
        crypto.wrap_aad("recovery", OWN.identity_id, USER, OWN.fingerprint))
    service.answers[("GET", "/api/v1/vault/identity/me/recovery-wrap")] = [
        {"blob": base64.b64encode(blob).decode()}]
    return crypto.format_recovery_key(key)


@pytest.mark.asyncio
async def test_the_recovery_key_activates_a_computer_in_the_newer_format(tmp_path: Path) -> None:
    service = Both()
    commands = command_service(tmp_path, service)

    answer = await commands.recover(
        recovery_key=_recovery(service, b"r" * 32), device_name="laptop", platform="linux")

    assert answer["fingerprint"] == OWN.fingerprint.hex() and service.body["format"] == 2
    assert commands.store.stored_device_id() == service.body["device_id"]
    assert service.sent[-1] == ("POST", "/me/activate")


@pytest.mark.asyncio
async def test_a_wrong_recovery_key_leaves_nothing_behind(tmp_path: Path) -> None:
    service = Both()
    commands = command_service(tmp_path, service)
    _recovery(service, b"r" * 32)

    with pytest.raises(VaultUserError) as refused:
        await commands.recover(
            recovery_key=crypto.format_recovery_key(b"w" * 32), device_name="laptop", platform="linux")

    assert str(refused.value) == RECOVERY_KEY_NOT_THIS_IDENTITY
    assert not commands.store.has_persisted_identity() and service.sent[-1] == ("POST", "/own/reject")


@pytest.mark.asyncio
async def test_a_recovered_computer_that_cannot_be_stored_is_removed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    service = Both()
    commands = command_service(tmp_path, service)

    def full(*_args: Any) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(commands.store, "save", full)

    with pytest.raises(VaultUserError, match="could not be saved"):
        await commands.recover(
            recovery_key=_recovery(service, b"r" * 32), device_name="laptop", platform="linux")

    assert service.sent[-1] == ("DELETE", "/own") and not commands.new_computer.active
