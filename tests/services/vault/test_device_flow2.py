"""Adding a computer in the newer format: the order of writes and requests, and every way out."""
from __future__ import annotations

import asyncio
import base64
import json
import uuid
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import httpx
import pytest

from servonaut.config.schema import AppConfig
from servonaut.services.api_client import APIClient, APIError
from servonaut.services.format2_switch import Format2Switch
from servonaut.services.vault import pins_blob
from servonaut.services.vault.ca_pins import CaPinStore
from servonaut.services.vault.command_service import VaultCommandService
from servonaut.services.vault.device_approval import DeviceRefused
from servonaut.services.vault.device_flow2 import NewComputer
from servonaut.services.vault.errors import VaultUserError
from servonaut.services.vault.identity_store import IdentityStore
from servonaut.services.vault.local_state import VaultLocalState
from servonaut.services.vault.state_lock import StateLockError

from test_device_approval import APPROVER_DEVICE, OWN, USER, as_step0, identity_wire, pin

ON = Format2Switch(True, usable=lambda: True)
DEVICES = "/api/v1/vault/devices"
VAULT_ID = "11111111-2222-4333-8444-555555555555"  # leak-guard:allow, an invented id
ANCHORS = pins_blob.LocalAnchors(
    identity_pins={"9": "cd" * 32},
    vault_heads={VAULT_ID: {"version": 3, "record_hash": "ef" * 32}},
    vault_heads_v2={VAULT_ID: {"version": 3, "record_hash": "ef" * 32, "format": 1}},
    ca_teams={"web": {"user_ca_fingerprint": "SHA256:user", "host_ca_fingerprint": "SHA256:host"}},
)
WRAP = base64.b64encode(b"k" * 32).decode()


class Stop(BaseException):
    """The process is gone at this point: no handler runs."""


def refusal(status: int, code: str) -> APIError:
    return APIError(code=code, message="the service's own text", status=status)


class Service:
    """An honest service with an approver that runs the real checks."""

    def __init__(self) -> None:
        self.sent: list[tuple[str, str]] = []
        self.body: dict[str, Any] = {}
        self.approval: dict[str, Any] = {"state": "pending"}
        self.registered: dict[str, Any] = {}
        self.answers: dict[tuple[str, str], list[Any]] = {}
        self.on_confirm = lambda: None
        self.settings: dict[str, Any] = {"format2": {}, "device_approval_ttl_seconds": 600}

    async def status(self) -> dict[str, Any]:
        return {"settings": self.settings, "identity": identity_wire()}

    async def request_signed(self, method: str, path: str, *, device: Any, json: Any = None, timeout: Any = None) -> Any:
        short = path.replace(DEVICES, "").replace(self.body.get("device_id", "-"), "own")
        self.sent.append((method, short))
        queued = self.answers.get((method, short))
        if queued:
            answer = queued.pop(0)
            if isinstance(answer, BaseException):
                raise answer
            return answer
        if (method, short) == ("POST", ""):
            self.body = json
            return {"identity": identity_wire(), "approval": {"state": "pending", "expires_at": "2999-01-01T00:00:00Z"},
                    **self.registered}
        if (method, short) == ("GET", "/me/approval"):
            return dict(self.approval)
        if (method, short) == ("POST", "/me/approval/reveal"):
            self.nonce = json["device_nonce"]
            self.approval["state"] = "revealed"
            return {"state": "revealed"}
        if (method, short) == ("GET", ""):
            self.on_confirm()
            return {"devices": []}
        return {}

    def challenge(self) -> None:
        self.pinned = pin(as_step0(self.body), device_id=self.body["device_id"], anchors=ANCHORS)
        self.sealed = self.pinned.challenge()
        self.approval = {"state": "challenged", "approver_nonce": self.sealed.body["approver_nonce"]}

    def approve(self, code: str, *, exposed: bool = False) -> None:
        comparison = self.sealed.compare(as_step0(self.body, state="revealed", device_nonce=self.nonce))
        assert comparison.code == code
        body = comparison.approve(code, exposed=False).body
        self.approval = {"state": "approved", "approver_device_id": APPROVER_DEVICE, **body}


class Computer:
    """The files of one computer; :meth:`start` is one run of the app on them."""

    def __init__(self, tmp_path: Path, service: Service) -> None:
        self.path, self.service = tmp_path, service
        self.pauses: list[float] = []
        self.removed: list[str] = []
        self.unlocked = 0
        self.now = 1000.0
        self.account: Any = USER
        self.start()

    def start(self) -> NewComputer:
        self.store = IdentityStore(self.path / "vault_keys.json", environment_key=WRAP)
        self.state = VaultLocalState(self.path / "state.json")
        self.ca = CaPinStore(self.path / "ca_pins.json")

        async def user_id() -> int:
            return USER

        async def pause(seconds: float) -> None:
            self.pauses.append(seconds)

        def stored() -> None:
            self.unlocked += 1

        self.flow = NewComputer(
            ON, self.service, self.service, self.store, self.state, user_id=user_id, account=lambda: self.account,
            timeout=1, first_pause=2, longest_pause=10, stored=stored, removed=self.removed.append,
            ca_pins=self.ca, clock=lambda: self.now, sleep=pause)
        return self.flow

    def restart(self) -> NewComputer:
        self.start()
        if self.store.has_persisted_identity():
            self.store.load()
        return self.flow

    def owed(self) -> frozenset[str]:
        return self.state.device_confirmations_owed(USER)

    async def approved(self) -> dict[str, Any]:
        """Register, compare the codes on both sides and read the approval."""
        started = await self.flow.add(name="laptop", platform="linux", client="cli")
        identity = started["identity"]
        assert (await self.flow.poll(identity=identity))["state"] == "pending"
        self.service.challenge()
        shown = await self.flow.poll(identity=identity)
        self.service.approve(shown["safety_number"])
        answer = await self.flow.poll(identity=identity)
        assert answer["state"] == "approved"
        self.device_id = started["device_id"]
        return answer["approval"]


@pytest.fixture
def computer(tmp_path: Path) -> Computer:
    return Computer(tmp_path, Service())


@pytest.mark.asyncio
async def test_the_computer_is_stored_before_the_confirming_request(computer: Computer) -> None:
    approval = await computer.approved()

    def on_confirm() -> None:
        assert computer.store.stored_device_id() == computer.device_id
        assert computer.owed() == {computer.device_id}
        assert computer.ca.pinned("web") is not None

    computer.service.on_confirm = on_confirm
    secrets = [bytes(computer.flow._joining.keys.signing_seed), bytes(computer.flow._joining._kem_seed)]

    answer = await computer.flow.finish(approval=approval)

    assert answer == {"device_id": computer.device_id, "fingerprint": OWN.fingerprint.hex(), "confirmed": True}
    assert computer.service.sent == [
        ("POST", ""), ("GET", "/me/approval"), ("GET", "/me/approval"), ("POST", "/me/approval/reveal"),
        ("GET", "/me/approval"), ("GET", "")]
    assert computer.owed() == frozenset() and computer.unlocked == 1 and not computer.flow.active
    assert computer.state.load()["identity_pins"]["9"] == "cd" * 32
    assert computer.state.load()["vault_heads_v2"][VAULT_ID]["version"] == 3
    written = (computer.path / "state.json").read_text()
    for secret in (*secrets, OWN.signing_seed, OWN.encryption_secret_key):
        assert secret.hex() not in written and base64.b64encode(secret).decode() not in written
    await computer.flow.cancel()  # nothing left to undo
    assert computer.store.stored_device_id() == computer.device_id


@pytest.mark.asyncio
async def test_an_exposed_identity_is_marked(computer: Computer) -> None:
    started = await computer.flow.add(name="laptop", platform="linux", client="cli")
    computer.service.challenge()
    identity = {**started["identity"], "bundle_sent_v1": True}
    shown = await computer.flow.poll(identity=identity)
    computer.service.approve(shown["safety_number"])
    approval = (await computer.flow.poll(identity=identity))["approval"]

    await computer.flow.finish(approval=approval)

    assert computer.state.is_identity_exposed(OWN.fingerprint, signing_key=OWN.sig_public_key)


STOPS = ["before_state", "after_state", "after_ca", "in_keys", "after_keys", "after_confirmation"]


@pytest.mark.parametrize("stop", STOPS)
@pytest.mark.asyncio
async def test_a_stop_at_each_write_is_finished_or_undone_at_the_next_start(
    stop: str, computer: Computer, monkeypatch: pytest.MonkeyPatch,
) -> None:
    approval = await computer.approved()

    def stopping(*_args: Any, **_kwargs: Any) -> None:
        raise Stop

    with monkeypatch.context() as patch:
        if stop == "before_state":
            patch.setattr(computer.state, "store_handover", stopping)
        elif stop == "after_state":
            patch.setattr(computer.ca, "merge_teams", stopping)
        elif stop == "after_ca":
            patch.setattr(computer.store, "save", stopping)
        elif stop == "in_keys":
            patch.setattr("servonaut.services.vault.identity_store._write_private_json", stopping)
        elif stop == "after_keys":
            computer.service.answers[("GET", "")] = [Stop()]
        else:
            patch.setattr(computer.state, "forget_device_confirmation", stopping)
        with pytest.raises(Stop):
            await computer.flow.finish(approval=approval)

    computer.service.sent.clear()
    await computer.restart().confirm_owed()

    stored = stop in ("after_keys", "after_confirmation")
    assert computer.store.has_persisted_identity() is stored
    assert computer.service.sent == ([("GET", "")] if stored else [])
    assert computer.owed() == frozenset()
    # What an approving computer handed over may stay; it is never half a computer.
    assert ("9" in computer.state.load()["identity_pins"]) is (stop != "before_state")


@pytest.mark.parametrize("answers", [
    [refusal(403, "device_not_active")], [refusal(403, "device_not_owned")] * 2,
], ids=["not_active", "not_owned_twice"])
@pytest.mark.asyncio
async def test_a_computer_the_service_no_longer_has_loses_its_keys(answers: list, computer: Computer) -> None:
    approval = await computer.approved()
    computer.service.answers[("GET", "")] = list(answers)

    with pytest.raises(VaultUserError, match="was not added"):
        await computer.flow.finish(approval=approval)

    assert not computer.store.has_persisted_identity() and computer.owed() == frozenset()
    assert computer.removed == [computer.device_id] and computer.unlocked == 0


@pytest.mark.parametrize("answers, pauses, next_step", [
    ([httpx.ConnectError("offline")] * 4, [2, 4, 8], "asks again at its next start"),
    ([refusal(500, "server_error")] * 4, [2, 4, 8], "asks again at its next start"),
    ([refusal(404, "not_found")] * 4, [2, 4, 8], "asks again at its next start"),
    ([refusal(410, "device_not_active")] * 4, [2, 4, 8], "asks again at its next start"),
    ([{"success": True}] * 4, [2, 4, 8], "asks again at its next start"),
    ([refusal(401, "unauthorized")], [], "sign in again"),
    ([refusal(426, "client_update_required")], [], "update the app"),
], ids=["offline", "server", "not_found", "gone", "no_device_list", "signed_out", "old_app"])
@pytest.mark.asyncio
async def test_any_other_answer_keeps_the_keys_and_the_note(
    answers: list, pauses: list, next_step: str, computer: Computer,
) -> None:
    approval = await computer.approved()
    computer.service.answers[("GET", "")] = list(answers)

    answer = await computer.flow.finish(approval=approval)

    assert answer["confirmed"] is False and next_step in answer["next_step"]
    assert computer.pauses == pauses and computer.unlocked == 0
    assert computer.store.stored_device_id() == computer.device_id and computer.owed() == {computer.device_id}

    computer.service.sent.clear()
    await computer.restart().confirm_owed()
    assert computer.service.sent == [("GET", "")] and computer.owed() == frozenset() and computer.unlocked == 1


@pytest.mark.asyncio
async def test_keys_of_another_computer_are_never_deleted(computer: Computer) -> None:
    approval = await computer.approved()
    computer.service.answers[("GET", "")] = [httpx.ConnectError("offline")] * 4
    await computer.flow.finish(approval=approval)
    other = IdentityStore.generate_identity(identity_id=OWN.identity_id, user_id=USER)
    computer.store.save(other)
    computer.service.sent.clear()

    await computer.restart().confirm_owed()

    assert computer.service.sent == [] and computer.owed() == frozenset()
    assert computer.store.stored_device_id() == other.device.device_id
    computer.store.wipe_device(computer.device_id)
    assert computer.store.stored_device_id() == other.device.device_id


@pytest.mark.asyncio
async def test_the_confirmation_goes_before_any_other_signed_request(computer: Computer) -> None:
    approval = await computer.approved()
    computer.service.answers[("GET", "")] = [httpx.ConnectError("offline")] * 4
    await computer.flow.finish(approval=approval)
    flow = computer.restart()
    sent: list[str] = []

    async def carry(request: httpx.Request) -> httpx.Response:
        sent.append(request.url.path)
        return httpx.Response(200, json={"devices": []})

    api = APIClient(SimpleNamespace(access_token="t", user_id=USER, sign_in_ended=False), format2=ON)
    api.transport = httpx.MockTransport(carry)
    api.before_signed = flow.before_signed
    computer.service.on_confirm = lambda: sent.append("confirmation")

    await api.request_signed("GET", "/api/v1/vaults", device=computer.store.signer())
    await api.request_signed("GET", "/api/v1/vaults", device=computer.store.signer())

    assert sent == ["confirmation", "/api/v1/vaults", "/api/v1/vaults"] and computer.owed() == frozenset()


@pytest.mark.asyncio
async def test_a_request_of_a_removed_computer_is_not_sent(computer: Computer) -> None:
    approval = await computer.approved()
    computer.service.answers[("GET", "")] = [httpx.ConnectError("offline")] * 4
    await computer.flow.finish(approval=approval)
    flow = computer.restart()
    computer.service.answers[("GET", "")] = [refusal(403, "device_not_active")]

    with pytest.raises(VaultUserError, match="was not added"):
        await flow.before_signed("GET", "/api/v1/vaults", computer.device_id)

    assert not computer.store.has_persisted_identity()


@pytest.mark.parametrize("answers, sent", [
    ([{}], [("POST", "/own/reject")]),
    ([refusal(403, "device_not_active")], [("POST", "/own/reject")]),
    ([refusal(409, "approval_in_progress")], [("POST", "/own/reject"), ("DELETE", "/own")]),
    ([refusal(404, "not_found")], [("POST", "/own/reject"), ("DELETE", "/own")]),
    ([httpx.ConnectError("offline")], [("POST", "/own/reject")]),
], ids=["done", "repeated", "too_late", "no_record", "offline"])
@pytest.mark.asyncio
async def test_keys_that_cannot_be_stored_withdraw_the_request(
    answers: list, sent: list, computer: Computer, monkeypatch: pytest.MonkeyPatch,
) -> None:
    approval = await computer.approved()
    computer.service.answers[("POST", "/own/reject")] = list(answers)
    computer.service.sent.clear()

    def full(*_args: Any) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(computer.store, "save", full)

    with pytest.raises(VaultUserError, match="could not be saved: No space left"):
        await computer.flow.finish(approval=approval)

    assert computer.service.sent == sent and computer.owed() == frozenset() and not computer.flow.active


@pytest.mark.asyncio
async def test_the_key_file_of_another_account_stays_and_the_request_is_withdrawn(computer: Computer) -> None:
    approval = await computer.approved()
    IdentityStore(computer.path / "vault_keys.json", environment_key=WRAP).save_new(
        IdentityStore.generate_identity(identity_id=str(uuid.uuid4()), user_id=USER + 1))
    before = (computer.path / "vault_keys.json").read_bytes()
    computer.service.sent.clear()

    with pytest.raises(VaultUserError, match="belong to another Servonaut account"):
        await computer.flow.finish(approval=approval)

    assert (computer.path / "vault_keys.json").read_bytes() == before
    assert computer.service.sent == [("POST", "/own/reject")]
    assert computer.owed() == frozenset() and not computer.flow.active and computer.unlocked == 0


@pytest.mark.asyncio
async def test_what_cannot_be_verified_retires_the_computer(computer: Computer) -> None:
    approval = await computer.approved()
    computer.service.sent.clear()

    with pytest.raises(DeviceRefused):
        await computer.flow.finish(approval={**approval, "endorsement_signature": base64.b64encode(bytes(64)).decode()})

    assert computer.service.sent == [("DELETE", "/own")] and not computer.store.has_persisted_identity()
    assert computer.owed() == frozenset() and computer.state.load()["identity_pins"] == {}


@pytest.mark.asyncio
async def test_an_approval_read_after_the_limit_is_not_stored(computer: Computer) -> None:
    approval = await computer.approved()
    computer.now += 601
    computer.flow._asked_at = computer.now
    computer.service.sent.clear()

    with pytest.raises(DeviceRefused, match="time to add this computer has passed"):
        await computer.flow.finish(approval=approval)

    assert computer.service.sent == [] and not computer.store.has_persisted_identity()


@pytest.mark.parametrize("stage, sent", [
    ("waiting", [("POST", "/own/reject")]), ("approved", [("POST", "/own/reject")]),
])
@pytest.mark.asyncio
async def test_a_person_cancels(stage: str, sent: list, computer: Computer) -> None:
    if stage == "waiting":
        await computer.flow.add(name="laptop", platform="linux", client="cli")
    else:
        await computer.approved()
    computer.service.sent.clear()

    await computer.flow.cancel()

    assert computer.service.sent == sent and not computer.flow.active
    assert not computer.store.has_persisted_identity()


@pytest.mark.parametrize("answer", [
    {}, refusal(403, "device_not_active"), httpx.ConnectError("offline"), refusal(503, "server_error"),
], ids=["removed", "already", "offline", "server"])
@pytest.mark.asyncio
async def test_a_person_who_stops_during_the_confirmation_keeps_no_keys(answer: Any, computer: Computer) -> None:
    approval = await computer.approved()
    computer.service.answers[("GET", "")] = [Stop()]  # as a cancelled task does
    with pytest.raises(Stop):
        await computer.flow.finish(approval=approval)
    computer.service.answers[("DELETE", "/own")] = [answer]
    computer.service.sent.clear()

    await computer.flow.cancel(remove_saved=True)

    assert computer.service.sent == [("DELETE", "/own")]
    assert not computer.store.has_persisted_identity() and computer.owed() == frozenset()
    await computer.restart().confirm_owed()
    assert computer.service.sent == [("DELETE", "/own")]


@pytest.mark.parametrize("now_signed_in", [8, None], ids=["another_account", "signed_out"])
@pytest.mark.asyncio
async def test_an_answer_to_another_account_never_deletes_the_keys(
    now_signed_in: Any, computer: Computer,
) -> None:
    approval = await computer.approved()
    computer.service.answers[("GET", "")] = [httpx.ConnectError("offline")] + [refusal(403, "device_not_owned")] * 3

    async def pause(seconds: float) -> None:
        computer.account = now_signed_in

    computer.flow._sleep = pause

    answer = await computer.flow.finish(approval=approval)

    assert answer["confirmed"] is False
    assert computer.store.stored_device_id() == computer.device_id and computer.owed() == {computer.device_id}


@pytest.mark.asyncio
async def test_another_request_does_not_wait_out_the_pauses(computer: Computer) -> None:
    approval = await computer.approved()
    computer.service.answers[("GET", "")] = [httpx.ConnectError("offline")]
    waited: list[str] = []

    async def pause(_seconds: float) -> None:
        if not waited:
            await asyncio.wait_for(
                computer.flow.before_signed("GET", "/api/v1/vaults", computer.device_id), 1)
            waited.append("sent")

    computer.flow._sleep = pause

    answer = await computer.flow.finish(approval=approval)

    # The other request asked itself, and the series saw that it was settled.
    assert waited == ["sent"] and answer["confirmed"] is True
    assert computer.service.sent.count(("GET", "")) == 2


@pytest.mark.parametrize("first", [401, 426])
@pytest.mark.asyncio
async def test_a_new_registration_asks_again_after_a_refusal_that_stopped_it(
    first: int, computer: Computer,
) -> None:
    approval = await computer.approved()
    computer.service.answers[("GET", "")] = [refusal(first, "refused")]
    await computer.flow.finish(approval=approval)
    computer.service.approval = {"state": "pending"}
    approval = await computer.approved()
    computer.service.answers[("GET", "")] = [refusal(500, "server_error")]
    computer.pauses.clear()

    answer = await computer.flow.finish(approval=approval)

    assert answer["confirmed"] is True and computer.pauses == [2]


@pytest.mark.asyncio
async def test_after_a_command_one_attempt_is_enough(computer: Computer) -> None:
    approval = await computer.approved()
    computer.service.answers[("GET", "")] = [httpx.ConnectError("offline")] * 4
    await computer.flow.finish(approval=approval)
    computer.service.sent.clear()

    await computer.flow.confirm_owed(retry=False)  # this run asked already
    assert computer.service.sent == []

    computer.service.answers[("GET", "")] = [httpx.ConnectError("offline")] * 4
    computer.pauses.clear()
    flow = computer.restart()
    await flow.confirm_owed(retry=False)
    await flow.confirm_owed(retry=False)
    assert computer.service.sent == [("GET", "")] and computer.pauses == []


@pytest.mark.asyncio
async def test_a_failure_after_the_file_was_written_leaves_no_keys(
    computer: Computer, monkeypatch: pytest.MonkeyPatch,
) -> None:
    approval = await computer.approved()

    def fail(*_args: Any) -> None:
        raise OSError(5, "Input/output error")

    monkeypatch.setattr(computer.store, "_remember_file", fail)

    with pytest.raises(VaultUserError, match="could not be saved"):
        await computer.flow.finish(approval=approval)

    assert not computer.store.has_persisted_identity() and computer.owed() == frozenset()
    assert computer.store.identity is None


@pytest.mark.parametrize("settings", [
    {"device_approval_ttl_seconds": 600}, {"format2": {}},
], ids=["older_service", "no_time_limit"])
@pytest.mark.asyncio
async def test_nothing_is_registered_at_a_service_that_cannot_take_part(settings: dict, computer: Computer) -> None:
    computer.service.settings = settings

    with pytest.raises(DeviceRefused, match="this service cannot add a device from this version yet; use the recovery"):
        await computer.flow.add(name="laptop", platform="linux", client="cli")

    assert computer.service.sent == []


@pytest.mark.asyncio
async def test_a_request_that_cannot_go_on_is_withdrawn(computer: Computer) -> None:
    started = await computer.flow.add(name="laptop", platform="linux", client="cli")
    computer.service.approval = {"state": "rejected"}
    computer.service.sent.clear()

    with pytest.raises(DeviceRefused, match="start again"):
        await computer.flow.poll(identity=started["identity"])

    assert computer.service.sent == [("GET", "/me/approval"), ("POST", "/own/reject")]
    assert not computer.flow.active


@pytest.mark.asyncio
async def test_a_local_error_after_storing_never_undoes_it(
    computer: Computer, monkeypatch: pytest.MonkeyPatch,
) -> None:
    approval = await computer.approved()

    def busy(*_args: Any, **_kwargs: Any) -> None:
        raise OSError("busy")

    monkeypatch.setattr(computer.state, "forget_device_confirmation", busy)
    computer.service.sent.clear()

    answer = await computer.flow.finish(approval=approval)
    await computer.flow.cancel()

    assert answer["confirmed"] is False and computer.service.sent == [("GET", "")]
    assert computer.store.stored_device_id() == computer.device_id


def command_service(tmp_path: Path, switch: Format2Switch) -> tuple[VaultCommandService, list]:
    api = MagicMock()
    api.format2 = switch
    sent: list[tuple[str, str]] = []

    async def request_signed(method: str, path: str, **_kwargs: Any) -> Any:
        sent.append((method, path.rsplit("/", 1)[1]))
        if (method, path) == ("POST", DEVICES):
            return {"identity": identity_wire(), "approval_possible": False,
                    "approval": {"state": "pending", "expires_at": "2999-01-01T00:00:00Z"}}
        return {}

    api.request_signed = request_signed
    store = IdentityStore(tmp_path / "vault_keys.json", environment_key=WRAP)
    return VaultCommandService(api, SimpleNamespace(user_id=USER), AppConfig(), store), sent


@pytest.mark.asyncio
async def test_an_install_without_the_library_learns_that_only_the_recovery_key_works(tmp_path: Path) -> None:
    service, sent = command_service(tmp_path, Format2Switch(True, usable=lambda: False))

    with pytest.raises(DeviceRefused, match="use the recovery key"):
        await service.add_device(device_name="laptop", platform="linux")

    assert sent == [("POST", "devices"), ("POST", "reject")]


@pytest.mark.asyncio
async def test_adding_at_a_service_that_cannot_take_part_says_that_and_not_that_the_install_cannot(
    tmp_path: Path,
) -> None:
    service, sent = command_service(tmp_path, Format2Switch(True, usable=lambda: True))

    async def nothing_said(**_kwargs: Any) -> None:
        raise DeviceRefused("approval_not_offered")

    service.new_computer = SimpleNamespace(add=nothing_said)

    with pytest.raises(DeviceRefused, match="this service cannot add a device"):
        await service.add_device(device_name="laptop", platform="linux")

    assert sent == []


@pytest.mark.asyncio
async def test_switched_off_the_registration_is_todays(tmp_path: Path) -> None:
    service, sent = command_service(tmp_path, Format2Switch(False))

    answer = await service.add_device(device_name="laptop", platform="linux")

    assert sent == [("POST", "devices")] and answer["state"] == "pending"
    assert not service.new_computer.active and not isinstance(service.api.before_signed, type(service.new_computer.before_signed))


@pytest.mark.asyncio
async def test_leaving_after_the_keys_are_saved_keeps_them(computer: Computer) -> None:
    approval = await computer.approved()
    computer.service.answers[("GET", "")] = [Stop()]  # as a cancelled task does
    with pytest.raises(Stop):
        await computer.flow.finish(approval=approval)
    assert computer.flow.saved_state == "owed"
    computer.service.sent.clear()

    await computer.flow.cancel()

    assert computer.service.sent == [] and not computer.flow.active
    assert computer.store.stored_device_id() == computer.device_id and computer.owed() == {computer.device_id}
    await computer.restart().confirm_owed()
    assert computer.owed() == frozenset()


def real_client(computer: Computer, flow: NewComputer, answers: dict[str, list], sent: list) -> APIClient:
    """The app's client with both hooks, over a transport that answers from *answers*."""

    async def carry(request: httpx.Request) -> httpx.Response:
        sent.append((request.method, request.url.path.replace(computer.device_id, "own")))
        queued = answers.get(sent[-1][0] + " " + sent[-1][1])
        status, body = queued.pop(0) if queued else (200, {"devices": []})
        return httpx.Response(status, json=body)

    api = APIClient(SimpleNamespace(access_token="t", user_id=USER, sign_in_ended=False), format2=ON)
    api.transport = httpx.MockTransport(carry)
    api.before_signed, api.after_signed = flow.before_signed, flow.after_signed
    flow._api = api
    return api


@pytest.mark.asyncio
async def test_a_person_who_stops_sends_nothing_that_confirms_the_computer(computer: Computer) -> None:
    approval = await computer.approved()
    computer.service.answers[("GET", "")] = [Stop()]
    with pytest.raises(Stop):
        await computer.flow.finish(approval=approval)
    sent: list = []
    real_client(computer, computer.flow, {}, sent)

    await computer.flow.cancel(remove_saved=True)

    assert sent == [("DELETE", "/api/v1/vault/devices/own")]
    assert not computer.store.has_persisted_identity() and computer.owed() == frozenset()


@pytest.mark.asyncio
async def test_any_accepted_request_ends_the_note_for_good(computer: Computer) -> None:
    approval = await computer.approved()
    computer.service.answers[("GET", "")] = [httpx.ConnectError("offline")] * 4
    await computer.flow.finish(approval=approval)
    flow, sent = computer.restart(), []
    unavailable = (503, {"error": {"code": "server_error", "message": "x"}})
    gone = (403, {"error": {"code": "device_not_active", "message": "x"}})
    api = real_client(computer, flow, {"GET /api/v1/vault/devices": [unavailable]}, sent)

    await api.request_signed("GET", "/api/v1/vaults", device=computer.store.signer())

    assert computer.owed() == frozenset() and computer.unlocked == 1
    sent.clear()
    api = real_client(computer, flow, {"GET /api/v1/vaults": [gone]}, sent)
    with pytest.raises(APIError):
        await api.request_signed("GET", "/api/v1/vaults", device=computer.store.signer())
    assert sent == [("GET", "/api/v1/vaults")] and computer.store.has_persisted_identity()


@pytest.mark.asyncio
async def test_a_refusal_overtaken_by_an_accepted_request_deletes_nothing(computer: Computer) -> None:
    approval = await computer.approved()
    computer.service.answers[("GET", "")] = [refusal(403, "device_not_active")]

    def accepted_meanwhile() -> None:
        computer.flow.after_signed("GET", "/api/v1/vaults", computer.device_id)

    original = computer.service.request_signed

    async def overtaken(method: str, path: str, **kwargs: Any) -> Any:
        if (method, path) == ("GET", DEVICES):
            accepted_meanwhile()
        return await original(method, path, **kwargs)

    computer.service.request_signed = overtaken

    answer = await computer.flow.finish(approval=approval)

    assert answer["confirmed"] is True and computer.store.has_persisted_identity()


@pytest.mark.parametrize("second", [{"devices": []}, httpx.ConnectError("offline")], ids=["accepted", "offline"])
@pytest.mark.asyncio
async def test_one_not_owned_answer_deletes_nothing(second: Any, computer: Computer) -> None:
    approval = await computer.approved()
    computer.service.answers[("GET", "")] = (
        [refusal(403, "device_not_owned"), second] + [httpx.ConnectError("offline")] * 2)

    await computer.flow.finish(approval=approval)

    assert computer.store.has_persisted_identity()


@pytest.mark.asyncio
async def test_a_single_attempt_never_deletes_on_not_owned(computer: Computer) -> None:
    approval = await computer.approved()
    computer.service.answers[("GET", "")] = [httpx.ConnectError("offline")] * 4
    await computer.flow.finish(approval=approval)
    flow = computer.restart()
    computer.service.answers[("GET", "")] = [refusal(403, "device_not_owned")] * 3

    for _request in range(3):
        await flow.before_signed("GET", "/api/v1/vaults", computer.device_id)

    assert computer.store.has_persisted_identity() and computer.owed() == {computer.device_id}


@pytest.mark.asyncio
async def test_the_note_is_written_again_if_it_went_missing_while_storing(
    computer: Computer, monkeypatch: pytest.MonkeyPatch,
) -> None:
    approval = await computer.approved()
    save = computer.store.save

    def dropped_by_another_start(identity: Any) -> None:
        computer.state.forget_device_confirmation(identity.device.device_id, user_id=USER)
        save(identity)

    monkeypatch.setattr(computer.store, "save", dropped_by_another_start)
    computer.service.sent.clear()

    answer = await computer.flow.finish(approval=approval)

    assert computer.service.sent == [("GET", "")] and answer["confirmed"] is True


@pytest.mark.parametrize("busy, stored", [(2, True), (3, False)], ids=["freed", "stays_busy"])
@pytest.mark.asyncio
async def test_a_busy_lock_is_tried_again(
    busy: int, stored: bool, computer: Computer, monkeypatch: pytest.MonkeyPatch,
) -> None:
    approval = await computer.approved()
    save, tries = computer.store.save, []

    def locked(identity: Any) -> None:
        tries.append(True)
        if len(tries) <= busy:
            raise StateLockError("busy")
        save(identity)

    monkeypatch.setattr(computer.store, "save", locked)

    if stored:
        assert (await computer.flow.finish(approval=approval))["confirmed"] is True
    else:
        with pytest.raises(StateLockError):
            await computer.flow.finish(approval=approval)
    assert computer.store.has_persisted_identity() is stored and len(tries) == 3


@pytest.mark.parametrize("registered", [{}, {"approval_possible": None}, {"approval_possible": "false"},
                                        {"approval_possible": 0}], ids=["missing", "null", "text", "zero"])
@pytest.mark.asyncio
async def test_the_older_registration_goes_on_only_on_a_clear_yes(registered: dict, tmp_path: Path) -> None:
    service, sent = command_service(tmp_path, Format2Switch(True, usable=lambda: False))
    service.api.request_signed = _answering(sent, registered)

    with pytest.raises(DeviceRefused, match="use the recovery key"):
        await service.add_device(device_name="laptop", platform="linux")

    assert sent == [("POST", "devices"), ("POST", "reject")]


def _answering(sent: list, registered: dict) -> Any:
    async def request_signed(method: str, path: str, **_kwargs: Any) -> Any:
        sent.append((method, path.rsplit("/", 1)[1]))
        return {"identity": identity_wire(), **registered,
                "approval": {"state": "pending", "expires_at": "2999-01-01T00:00:00Z"}}

    return request_signed
