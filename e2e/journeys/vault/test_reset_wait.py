"""An identity reset whose wait is left and resumed, or lost with the app.

The real service and Vault screen run in this process against the fake service,
on a computer that holds no vault identity.
"""
from __future__ import annotations

import base64
import json
import os
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest
from textual.widgets import Static

from e2e.harness.waits import wait_for_async
from e2e.journeys.vault.test_fake_vault_start_over_app import _Host
from e2e.journeys.vault.test_native_import import _native_service, _vault_config
from servonaut.screens.vault import VaultScreen
from servonaut.services.vault import reset_device
from servonaut.services.api_client import APIError
from servonaut.services.vault.command_service import VaultCommandService
from servonaut.services.vault.errors import VaultUserError
from servonaut.services.vault.identity_store import IdentityStore

pytestmark = [pytest.mark.e2e_pr]


def _lost_computer(fake_cloud: Any, account_home: Any, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    """An account with a vault identity, and another computer of it that holds nothing."""
    monkeypatch.setenv("SERVONAUT_VAULT_DEVICE_KEY", base64.b64encode(os.urandom(32)).decode("ascii"))
    home = account_home("reset-wait").home
    first = _native_service(fake_cloud, home, monkeypatch)
    keys = home / "lost" / "vault_keys.json"

    def start() -> VaultCommandService:
        """The app as it starts on that computer."""
        return VaultCommandService(first.identity._api, first.auth, _vault_config(), store=IdentityStore(keys))

    return SimpleNamespace(user_id=first.auth.user_id, start=start)


def _devices(fake_cloud: Any, user_id: int) -> dict[str, dict]:
    return {row["device_id"]: row for row in fake_cloud.vault.devices(user_id)}


def _active(fake_cloud: Any, user_id: int) -> list[str]:
    return [key for key, row in _devices(fake_cloud, user_id).items() if row["status"] == "active"]


async def _lose_the_wait(computer: SimpleNamespace, fake_cloud: Any) -> tuple[str, str]:
    """Ask for a reset, close the app, confirm the e-mail: the recovery key and the unused device."""
    service = computer.start()
    asked = await service.reset_identity(reason="lost_all_devices", recovery_confirmation=lambda _key: True)
    note = service.state.reset_device_note(computer.user_id)
    assert set(note) == {"identity_id", "device_id"}
    assert asked["recovery_key"] not in json.dumps(service.state.load())
    service.close()
    fake_cloud.vault.confirm_identity(computer.user_id)
    assert _active(fake_cloud, computer.user_id) == [note["device_id"]]
    return asked["recovery_key"], note["device_id"]


@pytest.mark.asyncio
async def test_recovery_after_a_closed_app_retires_the_resets_device_once(
    fake_cloud, account_home, monkeypatch,
):
    computer = _lost_computer(fake_cloud, account_home, monkeypatch)
    recovery_key, unused = await _lose_the_wait(computer, fake_cloud)
    service = computer.start()

    await service.recover(recovery_key=recovery_key, device_name="web-1", platform=None)

    assert _devices(fake_cloud, computer.user_id)[unused]["revoke_reason"] == "retired"
    assert _active(fake_cloud, computer.user_id) == [service.store.identity.device.device_id]
    assert service.state.reset_device_note(computer.user_id) is None
    revoke = AsyncMock()
    service.identity.revoke_device = revoke
    await service.next_step()
    revoke.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_retirement_that_fails_leaves_the_recovery_done_and_is_tried_again(
    fake_cloud, account_home, monkeypatch,
):
    computer = _lost_computer(fake_cloud, account_home, monkeypatch)
    recovery_key, unused = await _lose_the_wait(computer, fake_cloud)
    service = computer.start()
    revoke = service.identity.revoke_device
    service.identity.revoke_device = AsyncMock(side_effect=RuntimeError("no answer"))

    recovered = await service.recover(recovery_key=recovery_key, device_name="web-1", platform=None)

    assert recovered["device"] and service.store.identity is not None
    assert service.state.reset_device_note(computer.user_id)["device_id"] == unused
    service.identity.revoke_device = revoke
    await service.next_step()
    assert _devices(fake_cloud, computer.user_id)[unused]["revoke_reason"] == "retired"
    assert service.state.reset_device_note(computer.user_id) is None


def _line(screen: VaultScreen, name: str) -> str:
    return " ".join(str(screen.query_one(f"#{name}", Static).render()).split())


async def _waiting(app: _Host) -> VaultScreen:
    await wait_for_async(
        lambda: bool(app.screen.query("#vault_next_step")) and not app.screen._busy_work and app.screen._own_reset_waits
        and _line(app.screen, "vault_next_step") == "Next: Confirm the reset in the e-mail"
        and "you can leave this screen" in _line(app.screen, "vault_status"),
        desc="the screen waits for the e-mail and says that it can be left")
    return app.screen


@pytest.mark.asyncio
@pytest.mark.parametrize("confirmed_while", ["waiting", "away", "back_again"])
async def test_the_identity_is_saved_although_the_screen_was_left(
    confirmed_while, fake_cloud, account_home, monkeypatch,
):
    monkeypatch.setattr("servonaut.screens.vault._approval_poll_delay", lambda *_given: 0.02)
    computer = _lost_computer(fake_cloud, account_home, monkeypatch)
    service = computer.start()
    app = _Host(service)

    async with app.run_test(size=(100, 30)):
        await wait_for_async(
            lambda: getattr(app.screen, "_identity_state", "") == "remote_identity" and not app.screen._busy_work,
            desc="the computer without the identity")
        screen = app.screen
        screen.run_worker(
            screen._reset_identity(AsyncMock(return_value=True), "lost_all_devices"), group="vault")
        await _waiting(app)
        if confirmed_while == "waiting":
            fake_cloud.vault.confirm_identity(computer.user_id)
        else:
            app.pop_screen()
            await wait_for_async(lambda: app.screen is not screen, desc="the screen is left")
            if confirmed_while == "back_again":
                app.push_screen(VaultScreen())
                await _waiting(app)
            fake_cloud.vault.confirm_identity(computer.user_id)
        await wait_for_async(lambda: service.store.identity is not None, desc="the new identity is saved here")
        if confirmed_while == "away":
            app.push_screen(VaultScreen())
        await wait_for_async(
            lambda: getattr(app.screen, "_identity_state", "") == "ready" and not app.screen._busy_work,
            desc="the screen shows the new identity")

    assert _active(fake_cloud, computer.user_id) == [service.store.identity.device.device_id]
    assert service.state.reset_device_note(computer.user_id) is None


async def _ask(service: VaultCommandService, reason: str = "lost_all_devices") -> str:
    asked = await service.reset_identity(reason=reason, recovery_confirmation=lambda _key: True)
    return asked["recovery_key"]


@pytest.mark.asyncio
@pytest.mark.parametrize("recovered_by", ["another_process", "this_process"])
async def test_a_recovery_before_the_poll_keeps_its_keys(recovered_by, fake_cloud, account_home, monkeypatch):
    computer = _lost_computer(fake_cloud, account_home, monkeypatch)
    service = computer.start()
    recovery_key = await _ask(service)
    unused = service.state.reset_device_note(computer.user_id)["device_id"]
    fake_cloud.vault.confirm_identity(computer.user_id)
    other = computer.start() if recovered_by == "another_process" else service

    await other.recover(recovery_key=recovery_key, device_name="web-1", platform=None)
    kept = other.store.identity.device.device_id
    if recovered_by == "another_process":
        assert (await service.poll_reset_identity())["state"] == "saved_already"

    assert not service.identity_reset_waiting and service.store.identity.device.device_id == kept
    assert computer.start().store.load().device.device_id == kept
    assert _active(fake_cloud, computer.user_id) == [kept]
    assert _devices(fake_cloud, computer.user_id)[unused]["revoke_reason"] == "retired"
    assert service.state.reset_device_note(computer.user_id) is None
    assert await service.list_vaults() == []


@pytest.mark.asyncio
async def test_a_confirmation_during_a_recovery_waits_for_the_recovery(fake_cloud, account_home, monkeypatch):
    computer = _lost_computer(fake_cloud, account_home, monkeypatch)
    service = computer.start()
    recovery_key = await _ask(service)
    fake_cloud.vault.confirm_identity(computer.user_id)
    fetch, polled = service.identity.fetch_recovery_wrap, []

    async def and_poll_meanwhile():
        polled.append(await service.poll_reset_identity())
        return await fetch()

    service.identity.fetch_recovery_wrap = and_poll_meanwhile
    await service.recover(recovery_key=recovery_key, device_name="web-1", platform=None)

    assert [answer["state"] for answer in polled] == ["pending_reset"]
    assert not service.identity_reset_waiting
    assert _active(fake_cloud, computer.user_id) == [service.store.identity.device.device_id]


@pytest.mark.asyncio
async def test_a_reset_device_that_is_no_longer_active_is_not_saved(fake_cloud, account_home, monkeypatch):
    computer = _lost_computer(fake_cloud, account_home, monkeypatch)
    service = computer.start()
    await _ask(service)
    unused = service.state.reset_device_note(computer.user_id)["device_id"]
    fake_cloud.vault.confirm_identity(computer.user_id)
    fake_cloud.vault._devices[unused].status = "revoked"  # revoked elsewhere meanwhile

    assert await service.poll_reset_identity() == {"state": "device_gone"}

    assert service.store.identity is None and not service.identity_reset_waiting
    assert not service.store.has_persisted_identity()


@pytest.mark.asyncio
async def test_a_request_without_an_answer_keeps_its_note(fake_cloud, account_home, monkeypatch):
    computer = _lost_computer(fake_cloud, account_home, monkeypatch)
    service = computer.start()
    request, seen = service.identity.request_reset, []

    async def answer_is_lost(**given):
        seen.append(service.state.reset_device_note(computer.user_id))
        await request(**given)
        raise APIError(code="timeout", message="timed out", status=0)

    service.identity.request_reset = answer_is_lost
    with pytest.raises(APIError):
        await _ask(service)

    assert seen[0] is not None and service.state.reset_device_note(computer.user_id) == seen[0]
    assert not service.identity_reset_waiting


@pytest.mark.asyncio
async def test_a_second_request_is_refused_and_the_first_keys_stay(fake_cloud, account_home, monkeypatch):
    computer = _lost_computer(fake_cloud, account_home, monkeypatch)
    service = computer.start()
    await _ask(service)
    note = service.state.reset_device_note(computer.user_id)

    with pytest.raises(VaultUserError, match="already waiting"):
        await _ask(service)
    with pytest.raises(APIError) as refused:  # another process of the app: the service refuses
        await _ask(computer.start())

    assert (refused.value.status, refused.value.code) == (409, "reset_pending")
    assert set(refused.value.details) >= {"requested_at", "expires_at"}
    assert service.state.reset_device_note(computer.user_id) == note
    fake_cloud.vault.confirm_identity(computer.user_id)
    assert (await service.poll_reset_identity())["state"] == "confirmed"


@pytest.mark.asyncio
async def test_signing_out_drops_the_keys_and_keeps_the_note(fake_cloud, account_home, monkeypatch):
    computer = _lost_computer(fake_cloud, account_home, monkeypatch)
    service = computer.start()
    await _ask(service)

    service.abandon_identity_reset()

    assert not service.identity_reset_waiting
    assert service.state.reset_device_note(computer.user_id) is not None


@pytest.mark.asyncio
async def test_keys_another_window_saved_are_used_and_no_device_is_added(fake_cloud, account_home, monkeypatch):
    computer = _lost_computer(fake_cloud, account_home, monkeypatch)
    service, window = computer.start(), computer.start()
    recovery_key = await _ask(service)
    fake_cloud.vault.confirm_identity(computer.user_id)
    assert (await service.poll_reset_identity())["state"] == "confirmed"
    devices = set(_devices(fake_cloud, computer.user_id))

    assert (await window.next_step())["code"] not in ("add_device", "recover_device", "recover_only")
    recovered = await computer.start().recover(recovery_key=recovery_key, device_name="web-1", platform=None)

    assert recovered["already_here"] is True
    assert set(_devices(fake_cloud, computer.user_id)) == devices


@pytest.mark.asyncio
async def test_a_request_that_never_arrived_keeps_its_note_at_the_next_look(
    fake_cloud, account_home, monkeypatch,
):
    computer = _lost_computer(fake_cloud, account_home, monkeypatch)
    service = computer.start()
    service.identity.request_reset = AsyncMock(side_effect=APIError(code="timeout", message="timed out", status=0))
    with pytest.raises(APIError):
        await _ask(service)

    await reset_device.forget_if_over(service.state, service.identity, computer.user_id)

    assert service.state.reset_device_note(computer.user_id) is not None

