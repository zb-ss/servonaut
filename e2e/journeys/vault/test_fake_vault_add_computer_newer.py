"""A computer added with the newer format against the vault fake, as the app runs it."""
from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from e2e.journeys.vault.test_fake_vault_format2 import OWNER, b64, unb64
from e2e.journeys.vault.test_fake_vault_recovery_app import Owner
from servonaut.services.api_client import APIError
from servonaut.services.format2_switch import Format2Switch
from servonaut.services.vault import crypto, pins_blob
from servonaut.services.vault.ca_pins import CaPinStore
from servonaut.services.vault.device_approval import pin_registration
from servonaut.services.vault.device_approver import Approver
from servonaut.services.vault.device_flow2 import NewComputer
from servonaut.services.vault.identity_client import IdentityClient
from servonaut.services.vault.identity_store import IdentityStore, LocalDevice, LocalIdentity
from servonaut.services.vault.local_state import VaultLocalState

pytestmark = [pytest.mark.e2e_pr]


class Api:
    """The requests of the computer being added, answered by the fake service."""

    def __init__(self, owner: Owner) -> None:
        self.owner = owner

    async def status(self) -> dict:
        return self.owner.world.call("GET", "/api/v1/vault/identity/me").json()

    async def reject_device(self, device_id: str, *, reason: str) -> None:
        self.owner.world.call("POST", f"/api/v1/vault/devices/{device_id}/reject", {"reason": reason})

    def open_recovery_wrap(self, **kwargs: Any) -> Any:
        return IdentityClient.open_recovery_wrap(None, **kwargs)

    async def request_signed(
        self, method: str, path: str, *, device: Any, json: Any = None, timeout: Any = None,
    ) -> dict:
        persona = {"device": {"device_id": device.device_id},
                   "device_signing_key": b64(bytes(device.signing_seed))}
        response = self.owner.world.call(method, path, json, persona=persona)
        answer = response.json()
        if response.status_code >= 400:
            error = answer.get("error") if isinstance(answer.get("error"), dict) else answer
            raise APIError(code=str(error.get("code")), message="refused", status=response.status_code)
        return answer


def computer(api: Api, clock: list[float]) -> tuple[NewComputer, IdentityStore, VaultLocalState]:
    # HOME is the sandbox of the journey.
    home = Path.home() / "added-computer"
    store = IdentityStore(home / "vault_keys.json", environment_key=b64(b"k" * 32))
    state = VaultLocalState(home / "state.json")

    async def user_id() -> int:
        return OWNER

    async def pause(_seconds: float) -> None:
        return None

    flow = NewComputer(
        Format2Switch(True, usable=lambda: True), api, api, store, state, user_id=user_id,
        account=lambda: OWNER, timeout=10, first_pause=1, longest_pause=2, stored=lambda: None,
        removed=lambda _device: None, ca_pins=CaPinStore(home / "ca_pins.json"), clock=lambda: clock[0],
        sleep=pause)
    return flow, store, state


@pytest.mark.asyncio
async def test_a_computer_is_added_and_the_service_keeps_it(fake_cloud):
    owner = Owner(fake_cloud)
    api, clock = Api(owner), [0.0]
    flow, store, state = computer(api, clock)
    approver = owner.world.owner["device"]["device_id"]

    started = await flow.add(name="laptop", platform="linux", client="cli")
    base = f"/api/v1/vault/devices/{started['device_id']}"
    pinned = pin_registration(
        owner.world.call("GET", f"{base}/approval").json(), device_id=started["device_id"], own=owner.me,
        anchors=pins_blob.LocalAnchors(), approver_device_id=approver, exposed=False)
    challenge = pinned.challenge()
    assert owner.world.call("POST", f"{base}/approval/challenge", challenge.body).status_code == 200
    shown = await flow.poll(identity=started["identity"])
    comparison = challenge.compare(owner.world.call("GET", f"{base}/approval").json())
    assert comparison.code == shown["safety_number"]
    approved = owner.world.call("POST", f"{base}/approve", comparison.approve(comparison.code, exposed=False).body)
    assert approved.status_code == 200, approved.text
    answer = await flow.poll(identity=started["identity"])

    finished = await flow.finish(approval=answer["approval"])

    assert finished["confirmed"] is True and finished["fingerprint"] == owner.me.fingerprint.hex()
    assert store.stored_device_id() == started["device_id"]
    assert state.device_confirmations_owed(OWNER) == frozenset()
    # Confirmed in time: the service's clean-up leaves the computer alone.
    owner.world.cloud.pass_bundle_time_limit()
    assert owner.world.cloud.expire_uncollected_bundles() == []


@pytest.mark.asyncio
async def test_a_withdrawn_request_is_gone_at_the_service(fake_cloud):
    owner = Owner(fake_cloud)
    flow, store, _state = computer(Api(owner), [0.0])
    started = await flow.add(name="laptop", platform="linux", client="cli")

    await flow.cancel()

    assert not store.has_persisted_identity()
    assert owner.world.cloud._devices[started["device_id"]].status == "rejected"


def approving_computer(owner: Owner, api: Api) -> Approver:
    """The owner's first computer, with the files the app keeps."""
    persona = owner.world.owner
    home = Path.home() / "approving-computer"
    store = IdentityStore(home / "vault_keys.json", environment_key=b64(b"a" * 32))
    store.save(LocalIdentity(
        owner.me.identity_id, OWNER, owner.me.signing_seed, owner.me.encryption_secret_key,
        LocalDevice(persona["device"]["device_id"], bytearray(unb64(persona["device_signing_key"])),
                    bytearray(32))))
    return Approver(
        Format2Switch(True, usable=lambda: True), api, api, store, VaultLocalState(home / "state.json"),
        timeout=10, ca_pins=CaPinStore(home / "ca_pins.json"))


@pytest.mark.asyncio
async def test_the_apps_approver_adds_the_apps_new_computer(fake_cloud):
    owner = Owner(fake_cloud)
    api = Api(owner)
    flow, store, state = computer(api, [0.0])
    approver = approving_computer(owner, api)
    started = await flow.add(name="laptop", platform="linux", client="cli")
    shown: list[str] = []

    async def revealed(device_id: str) -> dict:
        shown.append((await flow.poll(identity=started["identity"]))["safety_number"])
        return owner.world.call("GET", f"/api/v1/vault/devices/{device_id}/approval").json()

    async def confirm(code: str) -> bool:
        return code == shown[-1]

    await approver.approve(started["device_id"], revealed=revealed, confirm=confirm)
    approval = (await flow.poll(identity=started["identity"]))["approval"]

    finished = await flow.finish(approval=approval)

    assert finished["confirmed"] is True and "conflicts" not in finished
    assert store.stored_device_id() == started["device_id"]
    assert state.device_confirmations_owed(OWNER) == frozenset()


@pytest.mark.asyncio
async def test_the_recovery_key_adds_a_computer_to_an_identity_with_keys(fake_cloud):
    owner = Owner(fake_cloud)
    key = b"r" * 32
    blob = crypto.seal_wrap(
        crypto.recovery_kek(key, owner.me.identity_id),
        crypto.encode_bundle(owner.me.signing_seed, owner.me.encryption_secret_key),
        crypto.wrap_aad("recovery", owner.me.identity_id, OWNER, owner.me.fingerprint))
    stored = owner.world.call("PUT", "/api/v1/vault/identity/me/recovery-wrap", {"blob": b64(blob)})
    assert stored.status_code == 200, stored.text
    flow, store, _state = computer(Api(owner), [0.0])

    answer = await flow.recover(
        recovery_key=crypto.format_recovery_key(key), name="laptop", platform="linux", client="cli")

    assert answer["fingerprint"] == owner.me.fingerprint.hex()
    assert store.has_persisted_identity()
    assert owner.world.cloud._devices[store.stored_device_id()].status == "active"
