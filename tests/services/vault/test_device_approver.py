"""Both computers of the newer format together, the person's questions and the recovery key."""
from __future__ import annotations

import asyncio
import base64
import gc
import inspect
import re
import weakref
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import pytest

from servonaut.services.vault import device_flow2, pins_blob
from servonaut.services.vault.device_approval import Joining

from servonaut.config.schema import AppConfig
from servonaut.services.api_client import APIError
from servonaut.services.format2_switch import Format2Switch
from servonaut.services.vault import crypto
from servonaut.services.vault.ca_pins import CaPinStore
from servonaut.services.vault.command_service import VaultCommandService
from servonaut.services.vault.device_approval import DeviceRefused
from servonaut.services.vault.device_approver import Approver
from servonaut.services.vault.errors import RECOVERY_KEY_NOT_THIS_IDENTITY, VaultUserError
from servonaut.services.vault.device_flow2 import conflict_words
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
    said = ("this install cannot add a computer" if case == "no_library"
            else "this service cannot approve a new device from this version yet")

    with pytest.raises(DeviceRefused, match=said) as caught:
        await pair.approve()

    assert "use the recovery key" in str(caught.value) and pair.service.sent == []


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


@pytest.mark.parametrize("claimed", ["\x1b]0;x\x07 3", 7], ids=["text", "number"])
@pytest.mark.asyncio
async def test_the_number_of_left_out_identities_is_never_the_services(claimed: Any, pair: Pair) -> None:
    original = pair.service.request_signed

    async def claiming(method: str, path: str, **kwargs: Any) -> Any:
        answer = await original(method, path, **kwargs)
        return {**answer, "pins_left_out": claimed} if path.endswith("/approve") else answer

    pair.service.request_signed = claiming
    await pair.register()

    assert "pins_left_out" not in await pair.approve()


@pytest.mark.asyncio
async def test_two_approvals_started_together_challenge_once(pair: Pair) -> None:
    await pair.register()
    pair.service.sent.clear()

    both = await asyncio.gather(pair.approve(), pair.approve(), return_exceptions=True)

    assert [isinstance(answer, DeviceRefused) for answer in both] == [False, True]
    assert pair.service.sent.count(("POST", "/own/approval/challenge")) == 1


@pytest.mark.asyncio
async def test_a_request_that_failed_before_the_challenge_can_be_approved_later(pair: Pair) -> None:
    await pair.register()
    pair.service.answers[("GET", "/own/approval")] = [VaultUserError("offline")]
    original = pair.service.request_signed

    async def failing_once(method: str, path: str, **kwargs: Any) -> Any:
        if pair.service.answers.get(("GET", "/own/approval")) and path.endswith("/approval"):
            raise pair.service.answers[("GET", "/own/approval")].pop()
        return await original(method, path, **kwargs)

    pair.service.request_signed = failing_once
    with pytest.raises(VaultUserError, match="offline"):
        await pair.approve()

    await pair.approve()

    assert pair.service.approval["pins_blob"]


@pytest.mark.parametrize("refusal", [(403, "mfa_required"), (503, "feature_disabled")], ids=["mfa", "off"])
@pytest.mark.asyncio
async def test_a_refused_activation_is_withdrawn(refusal: tuple, tmp_path: Path) -> None:
    service = Both()
    commands = command_service(tmp_path, service)
    service.answers[("POST", "/me/activate")] = [APIError(code=refusal[1], message="no", status=refusal[0])]

    with pytest.raises((APIError, VaultUserError)):
        await commands.recover(
            recovery_key=_recovery(service, b"r" * 32), device_name="laptop", platform="linux")

    assert service.sent[-2:] == [("POST", "/me/activate"), ("POST", "/own/reject")]
    assert not commands.store.has_persisted_identity()


@pytest.mark.asyncio
async def test_a_recovered_identity_that_cannot_be_saved_is_zeroed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    service = Both()
    commands = command_service(tmp_path, service)
    kept: list[LocalIdentity] = []

    def full(identity: LocalIdentity) -> None:
        kept.append(identity)
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(commands.store, "save", full)
    with pytest.raises(VaultUserError):
        await commands.recover(
            recovery_key=_recovery(service, b"r" * 32), device_name="laptop", platform="linux")

    identity = kept[0]
    for secret in (identity.signing_seed, identity.encryption_secret_key,
                   identity.device.signing_seed, identity.device.encryption_secret_key):
        assert not any(secret)


@pytest.mark.asyncio
async def test_the_handed_over_identity_is_gone_while_the_person_answers(
    pair: Pair, monkeypatch: pytest.MonkeyPatch,
) -> None:
    _contradict(pair.new)
    await pair.register()
    await pair.approve()
    handed: list = []
    receive = Joining.receive

    def noted(self: Joining, *args: Any, **kwargs: Any) -> Any:
        received = receive(self, *args, **kwargs)
        handed.append(weakref.ref(received))
        return received

    monkeypatch.setattr(Joining, "receive", noted)

    async def resolve(conflicts: tuple) -> list:
        gc.collect()
        assert handed[0]() is None
        return []

    assert (await pair.finish(resolve))["entries_left_out"]


@pytest.mark.asyncio
async def test_a_store_that_fails_half_way_reports_what_is_still_different(
    pair: Pair, monkeypatch: pytest.MonkeyPatch,
) -> None:
    _contradict(pair.new)
    await pair.register()
    await pair.approve()

    async def resolve(conflicts: tuple) -> list:
        def broken(_merge: Any) -> None:
            raise OSError(28, "No space left on device")

        monkeypatch.setattr(pair.new.ca, "merge_teams", broken)
        return list(conflicts)

    answer = await pair.finish(resolve)

    said = " | ".join(answer["conflicts"])
    assert "certificate authority of team web" in said and "identity of member 9" not in said


def test_every_kind_of_conflict_has_a_subject() -> None:
    kinds = set(re.findall(r'Conflict\(\s*"(\w+)"', inspect.getsource(pins_blob)))

    assert kinds >= {"identity", "keys", "vault", "ca", "ca_host"}
    for kind in kinds:
        assert not conflict_words(pins_blob.Conflict(kind, "web", "a", "b")).startswith("an entry of")


def test_a_long_value_is_cut_and_earlier_identities_are_counted() -> None:
    fingerprint = "ab" * 32
    words = conflict_words(pins_blob.Conflict("identity", "9", fingerprint, "x" * 100_000, earlier=2))

    assert fingerprint in words and len(words) < 400 and "…" in words
    assert "2 earlier identities of this member come along" in words
    one = pins_blob.Conflict("identity", "9", "a", "b", earlier=1)
    assert conflict_words(one).endswith("1 earlier identity of this member comes along")


def test_the_command_service_says_that_a_request_is_challenged_once(pair: Pair, tmp_path: Path) -> None:
    commands = command_service(tmp_path, pair.service)
    assert commands.approves_once is True  # the real attribute the screen reads

    commands.approver = None
    assert commands.approves_once is False


@pytest.mark.parametrize("answer", [APIError(code="mfa_required", message="no", status=403),
                                    VaultUserError("lost")], ids=["refused", "lost"])
@pytest.mark.asyncio
async def test_an_identity_that_was_not_activated_is_zeroed(
    answer: Exception, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    service = Both()
    commands = command_service(tmp_path, service)
    service.answers[("POST", "/me/activate")] = [answer]
    made: list[LocalIdentity] = []

    def kept(*args: Any) -> LocalIdentity:
        made.append(LocalIdentity(*args))
        return made[-1]

    monkeypatch.setattr(device_flow2, "LocalIdentity", kept)
    with pytest.raises((APIError, VaultUserError)):
        await commands.recover(
            recovery_key=_recovery(service, b"r" * 32), device_name="laptop", platform="linux")

    assert not any(made[0].signing_seed) and not any(made[0].encryption_secret_key)
    assert not any(made[0].device.signing_seed) and not any(made[0].device.encryption_secret_key)
