from __future__ import annotations

import asyncio
import platform
import sys

import datetime as datetime_module
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from tests.format2_position import only_off, only_on
from servonaut.services.api_client import APIError
from servonaut.services.vault import command_service, crypto
from servonaut.services.vault.command_service import VaultCommandService, VaultSshLease
from servonaut.services.vault.display import vault_key_rotated_first
from servonaut.services.vault.errors import (
    OWN_SERVER_KEY_REFUSED,
    OWN_SERVER_PERSONAL_VAULT_ONLY,
    OWN_SERVER_TEAM_KEY_REFUSED,
    OWN_SERVER_VAULT_NOT_MANAGED,
    VaultUserError,
    vault_failure_reason,
)
from servonaut.services.vault.identity_client import DEVICE_PLATFORMS, device_platform
from servonaut.services.vault.identity_store import IdentityStore
from servonaut.services.vault.local_state import LocalStateError, VaultLocalState
from servonaut.services.vault.state_lock import StateLockError
from servonaut.services.vault.team_vault_client import VaultRotationBlockedError
from servonaut.services.vault.team_vault_client import VaultStateError
from servonaut.utils.validation import ValidationError

_SERVICE_FAULT = (
    "the Servonaut service had a problem and nothing is wrong with your setup; try again later"
    "; HTTP 500, server_error"
)


def _config(*, auto_grant: bool = True) -> SimpleNamespace:
    return SimpleNamespace(vault=SimpleNamespace(
        allow_file_key_store=False,
        request_timeout_seconds=30.0,
        binding_read_cache_seconds=60.0,
        binding_read_backoff_seconds=60.0,
        strict_verification=False,
        auto_grant=auto_grant,
        agent_key_ttl_seconds=60,
        poll_after_seconds=300,
        approval_poll_initial_seconds=0.01,
        approval_poll_max_seconds=0.02,
    ))


class _Api:
    def __init__(self, result: object) -> None:
        self.result = result
        self.called = False

    async def get(self, _path: str, **_kwargs: object) -> dict[str, object]:
        self.called = True
        if isinstance(self.result, Exception):
            raise self.result
        return self.result  # type: ignore[return-value]


def test_closing_one_ca_lease_does_not_delete_shared_cache_or_other_lease_files(tmp_path) -> None:
    cache = tmp_path / "cached.cert.pub"
    cache.write_text("cached certificate\n", encoding="ascii")
    first_certificate = tmp_path / "first.cert.pub"
    second_certificate = tmp_path / "second.cert.pub"
    first_certificate.write_text(cache.read_text(encoding="ascii"), encoding="ascii")
    second_certificate.write_text(cache.read_text(encoding="ascii"), encoding="ascii")
    first_identity, second_identity = tmp_path / "first.pub", tmp_path / "second.pub"
    first_pins, second_pins = tmp_path / "first.known_hosts", tmp_path / "second.known_hosts"
    for path in (first_identity, second_identity, first_pins, second_pins):
        path.write_text("public\n", encoding="ascii")
    first_agent, second_agent = MagicMock(), MagicMock()
    first = VaultSshLease("ca", "/agent-1", str(first_certificate), str(first_pins), "deploy", (), "key", str(first_identity), None, None, None, first_agent)
    second = VaultSshLease("ca", "/agent-2", str(second_certificate), str(second_pins), "deploy", (), "key", str(second_identity), None, None, None, second_agent)

    first.close()

    assert cache.exists()
    assert second_certificate.exists()
    assert second_identity.exists()
    assert second_pins.exists()
    second.close()


@pytest.mark.asyncio
async def test_discover_only_hides_explicit_feature_disable() -> None:
    api = _Api(APIError(code="feature_disabled", message="off", status=503))
    service = VaultCommandService(api, SimpleNamespace(user_id=1), _config())

    assert await service.discover() is False


@pytest.mark.asyncio
async def test_discover_updates_server_poll_interval() -> None:
    api = _Api({"settings": {"poll_after_seconds": 17}})
    service = VaultCommandService(api, SimpleNamespace(user_id=1), _config())

    assert await service.discover() is True
    assert service.poll_interval_seconds == 17


@pytest.mark.asyncio
async def test_without_a_local_identity_process_grants_reads_nothing() -> None:
    api = _Api({})
    service = VaultCommandService(api, SimpleNamespace(user_id=1), _config(auto_grant=False))

    assert await service.process_grants() == []
    assert api.called is False


@pytest.mark.asyncio
async def test_with_automatic_grants_off_the_vaults_are_read_for_identity_approval_but_no_grant_is_made() -> None:
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config(auto_grant=False))
    service.store = SimpleNamespace(identity=object())
    vault = {"vault_id": "22222222-2222-4222-8222-222222222222", "my_role": "owner", "permissions": {"grant": True}}
    service.vaults = SimpleNamespace(
        list_vaults=AsyncMock(return_value=[{"vault_id": vault["vault_id"]}]),
        fetch_vault=AsyncMock(return_value=vault), access_blockers=lambda _v: [], pending_identities=lambda _v: [],
    )
    service.grants = SimpleNamespace(process_auto_grants=AsyncMock())

    runs = await service.process_grants()

    service.vaults.fetch_vault.assert_awaited_once()
    service.grants.process_auto_grants.assert_not_awaited()
    assert runs[0]["vault_blocked"] is False and runs[0]["grants_processed"] is False


@pytest.mark.asyncio
async def test_async_confirmation_is_supported() -> None:
    async def confirmation(value: str) -> bool:
        return value == "safety"

    assert await VaultCommandService._confirmed(confirmation, "safety") is True


@only_off("this fake service offers no format 2, so no computer can be added")
@pytest.mark.asyncio
async def test_add_device_returns_server_deadline_and_discards_on_bad_registration() -> None:
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    service.store.check_can_keep_key = lambda _user_id: None  # this computer can keep a key
    expiry = (datetime_module.datetime.now(datetime_module.timezone.utc) + datetime_module.timedelta(minutes=5)).isoformat()
    pending = SimpleNamespace(device=SimpleNamespace(device_id="11111111-1111-4111-8111-111111111111"))
    identity = MagicMock()
    identity.begin_pending_device.return_value = pending
    identity.register_pending_device = AsyncMock(return_value={
        "identity": {"identity_id": "11111111-1111-4111-8111-111111111111"},
        "approval": {"state": "pending", "expires_at": expiry},
    })
    service.identity = identity

    result = await service.add_device(device_name="new device", platform="linux")

    assert result["device_id"] == pending.device.device_id
    assert result["expires_at"] == expiry
    identity.discard_pending_device.assert_not_called()

    identity.withdraw_pending_device = AsyncMock()
    identity.register_pending_device.return_value = {"identity": {}, "approval": {"expires_at": "not-a-date"}}
    with pytest.raises(Exception, match="expiry"):
        await service.add_device(device_name="new device", platform="linux")
    # The registration reached the service: withdraw it there, which also destroys the keys.
    identity.withdraw_pending_device.assert_awaited_once_with()


@only_on("a service without format 2 cannot add a computer")
@pytest.mark.asyncio
async def test_a_service_without_format_2_gets_no_new_computer() -> None:
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    identity = MagicMock()
    identity.register_pending_device = AsyncMock()
    service.identity = identity

    with pytest.raises(RuntimeError, match="use the recovery key"):
        await service.add_device(device_name="new device", platform="linux")

    identity.register_pending_device.assert_not_awaited()


@pytest.mark.asyncio
async def test_poll_pending_device_reveals_once_and_returns_safety_number() -> None:
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    expiry = (datetime_module.datetime.now(datetime_module.timezone.utc) + datetime_module.timedelta(minutes=5)).isoformat()
    identity = MagicMock()
    identity.pending_approval_status = AsyncMock(return_value={"state": "challenged"})
    identity.pending_sas.return_value = "123 456"
    identity.reveal_pending_nonce = AsyncMock(return_value={"state": "revealed"})
    service.identity = identity

    result = await service.poll_pending_device(identity={"public": "identity"}, expires_at=expiry)

    assert result == {"state": "revealed", "safety_number": "123 456"}
    identity.reveal_pending_nonce.assert_awaited_once()


@pytest.mark.asyncio
async def test_setup_identity_exists_race_discards_only_generated_custody(tmp_path) -> None:
    path = tmp_path / "vault" / "vault_keys.json"
    store = IdentityStore(path, environment_key="MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA=")
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config(), store=store)
    identity = MagicMock()
    identity.status = AsyncMock(return_value={"identity": None})
    identity.enroll = AsyncMock(side_effect=APIError(
        code="identity_exists", message="already created", status=409,
    ))
    service.identity = identity

    with pytest.raises(RuntimeError, match="add this device"):
        await service.setup(
            device_name="new device", platform="linux", recovery_confirmation=lambda _key: True,
        )

    assert store.identity is None
    assert not path.exists()


def _setup_service(tmp_path, *, status_after_failure):
    path = tmp_path / "vault" / "vault_keys.json"
    store = IdentityStore(path, environment_key="MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA=")
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config(), store=store)
    identity = MagicMock()
    calls = {"n": 0}

    async def status():
        calls["n"] += 1
        if calls["n"] == 1:
            return {"identity": None}  # the setup preflight
        return status_after_failure(store)

    identity.status = status
    identity.enroll = AsyncMock(side_effect=APIError(code="server_error", message="temporary", status=500))
    service.identity = identity
    return service, store, path


@pytest.mark.asyncio
async def test_setup_enrolment_error_retains_custody_the_service_already_holds(tmp_path) -> None:
    service, store, path = _setup_service(
        tmp_path, status_after_failure=lambda store: {"identity": {"identity_id": store.identity.identity_id}},
    )

    with pytest.raises(APIError, match="temporary"):
        await service.setup(device_name="new device", platform="linux", recovery_confirmation=lambda _key: True)

    assert store.identity is not None
    assert path.exists()


@pytest.mark.asyncio
async def test_setup_enrolment_error_retains_custody_when_the_outcome_is_unknown(tmp_path) -> None:
    def unreachable(_store):
        raise APIError(code="server_error", message="down", status=503)

    service, store, path = _setup_service(tmp_path, status_after_failure=unreachable)

    with pytest.raises(APIError, match="temporary"):
        await service.setup(device_name="new device", platform="linux", recovery_confirmation=lambda _key: True)

    assert store.identity is not None
    assert path.exists()


@pytest.mark.asyncio
async def test_setup_enrolment_error_discards_custody_the_service_never_received(tmp_path) -> None:
    service, store, path = _setup_service(tmp_path, status_after_failure=lambda _store: {"identity": None})

    with pytest.raises(APIError, match="temporary"):
        await service.setup(device_name="new device", platform="linux", recovery_confirmation=lambda _key: True)

    assert store.identity is None
    assert not path.exists()


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", [asyncio.CancelledError(), RuntimeError("modal failed")])
async def test_setup_forgets_the_generated_identity_when_confirmation_does_not_finish(tmp_path, failure) -> None:
    path = tmp_path / "vault" / "vault_keys.json"
    store = IdentityStore(path, environment_key="MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA=")
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config(), store=store)
    identity = MagicMock()
    identity.status = AsyncMock(return_value={"identity": None})
    identity.enroll = AsyncMock(return_value={"confirmation": {"state": "confirmed"}})
    service.identity = identity

    async def interrupted(_key):
        raise failure

    with pytest.raises(type(failure)):
        await service.setup(device_name="d", platform="linux", recovery_confirmation=interrupted)

    assert store.identity is None
    assert not path.exists()
    # A second attempt is not refused as "already unlocked".
    result = await service.setup(device_name="d", platform="linux", recovery_confirmation=lambda _key: True)
    assert result == {"confirmation": {"state": "confirmed"}}


@pytest.mark.asyncio
async def test_setup_locked_existing_custody_is_never_overwritten_by_identity_race(tmp_path) -> None:
    path = tmp_path / "custom" / "existing-vault.json"
    key = "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA="
    original = IdentityStore(path, environment_key=key)
    prior = original.create(identity_id="11111111-1111-4111-8111-111111111111", user_id=1)
    original.save()
    before = path.read_bytes()

    locked = IdentityStore(path, environment_key=key)
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config(), store=locked)
    identity = MagicMock()
    identity.status = AsyncMock(return_value={"identity": None})
    identity.enroll = AsyncMock(side_effect=APIError(
        code="identity_exists", message="already created", status=409,
    ))
    service.identity = identity

    with pytest.raises(RuntimeError, match="already has vault keys"):
        await service.setup(
            device_name="new device", platform="linux", recovery_confirmation=lambda _key: True,
        )

    assert path.read_bytes() == before
    assert locked.identity is not None and locked.identity.fingerprint == prior.fingerprint
    identity.status.assert_not_awaited()
    identity.enroll.assert_not_awaited()
    reloaded = IdentityStore(path, environment_key=key).load()
    assert reloaded.fingerprint == prior.fingerprint


def test_approval_poll_delay_uses_validated_exponential_config() -> None:
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    assert service.approval_poll_delay(0) == 0.01
    assert service.approval_poll_delay(1) == 0.02
    assert service.approval_poll_delay(4) == 0.02
    with pytest.raises(ValueError):
        service.approval_poll_delay(True)


@pytest.mark.parametrize(("attempt", "delay"), [
    (0, 2.0), (1, 4.0), (2, 8.0),
    # The third doubling would pass the maximum of 10 seconds.
    (3, 10.0), (4, 10.0),
    (1023, 10.0), (1024, 10.0), (10 ** 30, 10.0),
])
def test_approval_poll_delay_stays_at_the_maximum_however_long_the_wait(attempt, delay) -> None:
    config = _config()
    config.vault.approval_poll_initial_seconds = 2.0
    config.vault.approval_poll_max_seconds = 10.0
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), config)

    assert service.approval_poll_delay(attempt) == delay


@pytest.mark.parametrize(("initial", "maximum"), [(1.0, 8.0), (10.0, 10.0), (5e-324, 1.7e308)])
def test_approval_poll_delay_holds_for_any_configured_range(initial, maximum) -> None:
    config = _config()
    config.vault.approval_poll_initial_seconds = initial
    config.vault.approval_poll_max_seconds = maximum
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), config)

    assert service.approval_poll_delay(0) == initial
    assert service.approval_poll_delay(3) == min(initial * 8, maximum)
    assert service.approval_poll_delay(5000) == maximum


@pytest.mark.asyncio
async def test_device_pending_event_rereads_rest_before_notifying() -> None:
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    received = []

    async def callback(device):
        received.append(dict(device))

    service.identity.list_devices = AsyncMock(return_value=[{
        "device_id": "11111111-1111-4111-8111-111111111111",
        "name": "verified device", "status": "pending",
    }])
    service.set_device_pending_callback(callback)
    await service.handle_event({
        "type": "vault.device_pending",
        "data": {"device_id": "11111111-1111-4111-8111-111111111111", "name": "untrusted"},
    })

    assert received == [{
        "device_id": "11111111-1111-4111-8111-111111111111",
        "name": "verified device", "status": "pending",
    }]
    assert service.drain_device_pending_events() == []


@pytest.mark.asyncio
async def test_device_pending_event_queues_once_without_callback() -> None:
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    device = {
        "device_id": "11111111-1111-4111-8111-111111111111",
        "name": "verified device", "status": "pending",
    }
    service.identity.list_devices = AsyncMock(return_value=[device])
    event = {"type": "vault.device_pending", "data": {"device_id": device["device_id"]}}

    await service.handle_event(event)
    await service.handle_event(event)

    assert service.drain_device_pending_events() == [device]


@pytest.mark.asyncio
async def test_device_pending_callback_failure_queues_verified_fallback() -> None:
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    device = {
        "device_id": "11111111-1111-4111-8111-111111111111",
        "name": "verified device", "status": "pending",
    }
    service.identity.list_devices = AsyncMock(return_value=[device])

    def callback(_device):
        raise RuntimeError("screen unavailable")

    service.set_device_pending_callback(callback)
    with pytest.raises(RuntimeError, match="screen unavailable"):
        await service.handle_event({"type": "vault.device_pending", "data": {"device_id": device["device_id"]}})

    assert service.drain_device_pending_events() == [device]


@pytest.mark.asyncio
async def test_reset_poll_preserves_old_custody_until_confirmed(tmp_path) -> None:
    path = tmp_path / "vault" / "vault_keys.json"
    key = "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA="
    store = IdentityStore(path, environment_key=key)
    old = store.create(identity_id="11111111-1111-4111-8111-111111111111", user_id=1)
    store.save()
    old_fingerprint = old.fingerprint
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config(), store=store)
    expiry = (datetime_module.datetime.now(datetime_module.timezone.utc) + datetime_module.timedelta(minutes=5)).isoformat()
    replacement = IdentityStore.generate_identity(identity_id="22222222-2222-4222-8222-222222222222", user_id=1)
    identity = MagicMock()
    identity.request_reset = AsyncMock(return_value={"expires_at": expiry})
    identity.status = AsyncMock(return_value={"pending_reset": {"expires_at": expiry}})
    identity.discard_reset_replacement = MagicMock()
    service.identity = identity
    store.generate_identity = MagicMock(return_value=replacement)

    started = await service.reset_identity(reason="rotate", recovery_confirmation=lambda _key: True)
    pending = await service.poll_reset_identity()

    assert started["expires_at"] == expiry
    assert pending == {"state": "pending_reset", "expires_at": expiry}
    assert store.identity is old
    assert store.load().fingerprint == old.fingerprint

    identity.status.return_value = {"identity": {}}
    identity.finish_confirmed_reset.return_value = replacement
    completed = await service.poll_reset_identity()
    assert completed["state"] == "confirmed"
    identity.finish_confirmed_reset.assert_called_once()


@pytest.mark.asyncio
async def test_a_failed_reset_poll_keeps_the_replacement_and_preserves_old_custody(tmp_path) -> None:
    path = tmp_path / "vault" / "vault_keys.json"
    key = "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA="
    store = IdentityStore(path, environment_key=key)
    old = store.create(identity_id="11111111-1111-4111-8111-111111111111", user_id=1)
    store.save()
    old_fingerprint = old.fingerprint
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config(), store=store)
    expiry = (datetime_module.datetime.now(datetime_module.timezone.utc) + datetime_module.timedelta(minutes=5)).isoformat()
    replacement = IdentityStore.generate_identity(identity_id="22222222-2222-4222-8222-222222222222", user_id=1)
    identity = MagicMock()
    identity.request_reset = AsyncMock(return_value={"expires_at": expiry})
    identity.status = AsyncMock(side_effect=RuntimeError("reset read failed"))
    identity.discard_reset_replacement = MagicMock()
    service.identity = identity
    store.generate_identity = MagicMock(return_value=replacement)

    await service.reset_identity(reason="rotate", recovery_confirmation=lambda _key: True)
    with pytest.raises(RuntimeError, match="reset read failed"):
        await service.poll_reset_identity()

    identity.discard_reset_replacement.assert_not_called()
    assert service.identity_reset_waiting
    assert store.load().fingerprint == old.fingerprint


@pytest.mark.asyncio
async def test_reset_close_zeros_pending_replacement_and_preserves_old_custody(tmp_path) -> None:
    path = tmp_path / "vault" / "vault_keys.json"
    key = "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA="
    store = IdentityStore(path, environment_key=key)
    old = store.create(identity_id="11111111-1111-4111-8111-111111111111", user_id=1)
    store.save()
    old_fingerprint = old.fingerprint
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config(), store=store)
    expiry = (datetime_module.datetime.now(datetime_module.timezone.utc) + datetime_module.timedelta(minutes=5)).isoformat()
    service.identity.request_reset = AsyncMock(return_value={"expires_at": expiry})

    await service.reset_identity(reason="rotate", recovery_confirmation=lambda _key: True)
    replacement = service._pending_identity_reset.replacement
    service.close()

    assert service._pending_identity_reset is None
    assert not any(replacement.signing_seed)
    assert not any(replacement.encryption_secret_key)
    assert IdentityStore(path, environment_key=key).load().fingerprint == old_fingerprint


@pytest.mark.asyncio
async def test_reset_declined_confirmation_zeros_unstored_replacement(tmp_path) -> None:
    store = IdentityStore(tmp_path / "vault_keys.json", environment_key="MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA=")
    old = store.create(identity_id="11111111-1111-4111-8111-111111111111", user_id=1)
    store.save()
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config(), store=store)
    replacement = IdentityStore.generate_identity(identity_id="22222222-2222-4222-8222-222222222222", user_id=1)
    store.generate_identity = MagicMock(return_value=replacement)
    service.identity.request_reset = AsyncMock()

    with pytest.raises(RuntimeError, match="recovery key was not confirmed"):
        await service.reset_identity(reason="rotate", recovery_confirmation=lambda _key: False)

    assert not any(replacement.signing_seed)
    service.identity.request_reset.assert_not_awaited()
    assert store.identity is old


def test_unlock_foreign_identity_locks_memory_on_every_attempt(tmp_path) -> None:
    path = tmp_path / "vault" / "vault_keys.json"
    key = "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA="
    store = IdentityStore(path, environment_key=key)
    foreign = store.create(identity_id="11111111-1111-4111-8111-111111111111", user_id=2)
    store.save()
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config(), store=store)

    for _ in range(2):
        with pytest.raises(Exception, match="different account"):
            service.unlock_existing_identity()
        assert store.identity is None

    assert not any(foreign.signing_seed)
    assert IdentityStore(path, environment_key=key).load().user_id == 2


def test_unlock_invalid_account_locks_already_loaded_identity(tmp_path) -> None:
    store = IdentityStore(tmp_path / "vault_keys.json", environment_key="MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA=")
    local = store.create(identity_id="11111111-1111-4111-8111-111111111111", user_id=1)
    store.save()
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=True), _config(), store=store)

    for _ in range(2):
        with pytest.raises(Exception, match="account id"):
            service.unlock_existing_identity()
        assert store.identity is None

    assert not any(local.signing_seed)


@pytest.mark.parametrize("expiry", ["not-a-date", "2020-01-01T00:00:00Z", "2026-10-02T00:00:00"])
def test_pending_device_expiry_must_be_future_and_timezone_aware(expiry: str) -> None:
    with pytest.raises(Exception, match="expiry|expired"):
        VaultCommandService._approval_deadline(expiry)


@pytest.mark.asyncio
async def test_personal_binding_is_read_from_signed_canonical_endpoint() -> None:
    class SignedApi(_Api):
        def __init__(self) -> None:
            super().__init__({})
            self.requests: list[tuple[str, str]] = []

        async def request_signed(self, method: str, path: str, **_kwargs: object) -> dict[str, object]:
            self.requests.append((method, path))
            return {"credential_binding": {"source": "servonaut_vault"}}

    api = SignedApi()
    service = VaultCommandService(api, SimpleNamespace(user_id=1), _config())
    service.store.signer = lambda: SimpleNamespace(device_id="device-1")  # type: ignore[method-assign]

    binding, target = await service._credential_binding({"provider": "AWS", "id": "i-abc_123"})

    assert binding == {"source": "servonaut_vault"}
    assert target == "instance:aws:i-abc_123"
    assert api.requests == [("GET", "/api/v1/me/instances/aws/i-abc_123/credential-binding")]


@pytest.mark.asyncio
async def test_unconfigured_ssh_returns_to_legacy_tiers_when_vault_is_locked(tmp_path) -> None:
    store = IdentityStore(
        tmp_path / "vault_keys.json",
        environment_key="MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA=",
    )
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config(), store=store)
    service._resolve_ca_ssh = AsyncMock(return_value=None)  # type: ignore[method-assign]

    lease = await service.resolve_ssh({
        "provider": "aws", "id": "i-abc_123", "public_ip": "192.0.2.10",
    })

    assert lease is None
    service._resolve_ca_ssh.assert_not_awaited()


@pytest.mark.asyncio
async def test_explicit_native_binding_stays_fail_closed_when_vault_is_locked(tmp_path) -> None:
    store = IdentityStore(
        tmp_path / "vault_keys.json",
        environment_key="MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA=",
    )
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config(), store=store)
    service._resolve_ca_ssh = AsyncMock(return_value=None)  # type: ignore[method-assign]

    with pytest.raises(VaultStateError, match="requires an unlocked"):
        await service.resolve_ssh({
            "provider": "aws", "id": "i-abc_123", "public_ip": "192.0.2.10",
            "credential_binding": {"source": "servonaut_vault"},
        })

    service._resolve_ca_ssh.assert_not_awaited()


@pytest.mark.asyncio
async def test_unbound_custom_ssh_returns_to_local_resolution_when_vault_is_unlocked(tmp_path) -> None:
    store = IdentityStore(
        tmp_path / "vault_keys.json",
        environment_key="MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA=",
    )
    store.create(identity_id="11111111-1111-4111-8111-111111111111", user_id=1)
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config(), store=store)
    service._resolve_ca_ssh = AsyncMock(return_value=None)  # type: ignore[method-assign]
    service._credential_binding = AsyncMock()  # type: ignore[method-assign]

    lease = await service.resolve_ssh({
        "provider": "colo", "id": "web-1", "is_custom": True,
        "public_ip": "192.0.2.10",
    })

    assert lease is None
    service._resolve_ca_ssh.assert_not_awaited()
    service._credential_binding.assert_not_awaited()


@pytest.mark.asyncio
async def test_explicit_native_custom_binding_remains_fail_closed_when_unlocked(tmp_path) -> None:
    store = IdentityStore(
        tmp_path / "vault_keys.json",
        environment_key="MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA=",
    )
    store.create(identity_id="11111111-1111-4111-8111-111111111111", user_id=1)
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config(), store=store)
    service._resolve_ca_ssh = AsyncMock(return_value=None)  # type: ignore[method-assign]

    with pytest.raises(ValueError, match="custom server needs a name"):
        await service.resolve_ssh({
            "provider": "colo", "id": "web-1", "is_custom": True,
            "public_ip": "192.0.2.10",
            "credential_binding": {"source": "servonaut_vault"},
        })

    service._resolve_ca_ssh.assert_awaited_once()


@pytest.mark.asyncio
async def test_native_provider_uses_cached_references_before_vault_scan() -> None:
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    vault_id = "11111111-1111-1111-1111-111111111111"
    item_id = "22222222-2222-2222-2222-222222222222"

    service.cache_secret_reference("deploy_token", {"vault_id": vault_id, "item_id": item_id})

    assert await service._secret_reference("deploy_token") == {"vault_id": vault_id, "item_id": item_id}


@pytest.mark.asyncio
async def test_ssh_rotation_proves_all_hosts_before_removing_old_key() -> None:
    vault_id = "11111111-1111-1111-1111-111111111111"
    item_id = "22222222-2222-2222-2222-222222222222"
    old_public = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEJpbmRpbmdUZXN0S2V5MTIzNDU2Nzg5MDE="
    old_fingerprint = "SHA256:old"
    calls: list[str] = []

    class Lease:
        def close(self) -> None:
            calls.append("close")

    class Executor:
        proof_ok = True

        async def append_authorized_key(self, _login: str, _key: str) -> None:
            calls.append("append")

        async def verify_new_key(self, _login: str, _key: bytes) -> bool:
            calls.append("verify")
            return self.proof_ok

        async def remove_authorized_key(self, _login: str, key: str) -> None:
            calls.append("remove-old" if key == old_public else "remove-new")

    class Vaults:
        async def get_vault(self, _vault_id: str) -> dict[str, object]:
            return {"vault_id": vault_id, "scope": "team:example"}

    class Items:
        fail_write = False
        last_payload: dict[str, object] | None = None

        async def get_item(self, _vault_id: str, _item_id: str) -> dict[str, object]:
            return {"type": "ssh_key", "revision": 1}

        def read_item(self, _vault: object, _item: object) -> dict[str, object]:
            return {"name": "deploy", "notes": "", "public_key": old_public,
                    "public_fingerprint": old_fingerprint, "private_key_openssh": "old"}

        async def write_item(self, *_args: object, **_kwargs: object) -> dict[str, object]:
            calls.append("write")
            if self.fail_write:
                raise RuntimeError("write failed")
            self.last_payload = dict(_args[3])
            return {"revision": 2}

    class Bindings:
        fail_put = False

        def verify_binding(self, binding: dict[str, object], *_args: object, **_kwargs: object) -> dict[str, object]:
            return binding

        def build_binding(self, **kwargs: object) -> dict[str, object]:
            return dict(kwargs)

        async def put_team_binding(self, *_args: object) -> dict[str, object]:
            calls.append("rebind")
            if self.fail_put:
                raise RuntimeError("binding failed")
            return {"ok": True}

    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    service.vaults = Vaults()  # type: ignore[assignment]
    items = Items()
    service.items = items  # type: ignore[assignment]
    bindings = Bindings()
    service.bindings = bindings  # type: ignore[assignment]
    binding = {"vault_id": vault_id, "vault_item_id": item_id, "public_fingerprint": old_fingerprint,
               "login_user": "deploy", "host_keys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEJpbmRpbmdUZXN0S2V5MTIzNDU2Nzg5MDE="],
               "binding_revision": 1}

    async def shared(_team: str, _server: str) -> dict[str, object]:
        return {"id": "server-1", "hostname": "host", "port": 22, "credential_binding": binding}

    async def lease(_instance: object) -> Lease:
        return Lease()

    service._shared_server = shared  # type: ignore[method-assign]
    service.resolve_ssh = lease  # type: ignore[method-assign]
    service._remote_executor = lambda *_args: Executor()  # type: ignore[method-assign]
    resolved: list[tuple[str, str, str]] = []

    async def list_exposures(*, vault_id: str) -> dict[str, object]:
        return {"data": [{"exposure_id": "e-1", "item_id": item_id, "resolved_at": None},
                         {"exposure_id": "e-2", "item_id": "another-item", "resolved_at": None}]}

    async def resolve_exposure(vault, exposure_id, *, resolution, note):
        resolved.append((exposure_id, resolution, note))
        return {"status": "resolved"}

    service.list_exposures = list_exposures  # type: ignore[method-assign]
    service.rotation = SimpleNamespace(resolve_exposure=resolve_exposure)  # type: ignore[assignment]
    service._new_ed25519_private_key = lambda: b"-----BEGIN OPENSSH PRIVATE KEY-----\ninvalid"  # type: ignore[method-assign]
    service._public_key_from_private = lambda *_args: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIE5ld0tleTEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI="  # type: ignore[method-assign]
    import servonaut.services.vault.command_service as module
    old_fingerprint_fn = module.crypto.ssh_public_fingerprint
    module.crypto.ssh_public_fingerprint = lambda key: old_fingerprint if key == old_public else "SHA256:new"  # type: ignore[assignment]
    try:
        result = await service.rotate_ssh_key(vault_id=vault_id, item_id=item_id, team="example", servers=["server-1"])
    finally:
        module.crypto.ssh_public_fingerprint = old_fingerprint_fn  # type: ignore[assignment]

    assert result["rotated"] is True, result
    assert calls.index("verify") < calls.index("write") < calls.index("rebind") < calls.index("remove-old")
    # Only after every host dropped the old key: this item's open exposure is resolved.
    assert result["exposures"] == {"resolved": ["e-1"], "needs_owner": False, "failed": []}
    assert [(exposure_id, resolution) for exposure_id, resolution, _note in resolved] == [("e-1", "rotated")]
    assert "old key removed from server-1" in resolved[0][2] and len(resolved[0][2]) <= 500
    resolved.clear()

    calls.clear()
    items.fail_write = True
    old_fingerprint_fn = module.crypto.ssh_public_fingerprint
    module.crypto.ssh_public_fingerprint = lambda key: old_fingerprint if key == old_public else "SHA256:new"  # type: ignore[assignment]
    try:
        failed = await service.rotate_ssh_key(vault_id=vault_id, item_id=item_id, team="example", servers=["server-1"])
    finally:
        module.crypto.ssh_public_fingerprint = old_fingerprint_fn  # type: ignore[assignment]

    assert failed["rotated"] is False
    assert "append" in calls and "verify" in calls and "write" in calls
    assert "remove-old" not in calls
    # Nothing was saved: the new key comes off the host again and the old one stays.
    assert calls.index("write") < calls.index("remove-new")
    assert failed["item_written"] is False
    assert failed["hosts"] == [{"server_id": "server-1", "status": "new_key_removed"}]
    assert failed["error"] == "RuntimeError"  # the class only, never the exception's text

    calls.clear()
    items.fail_write = False
    bindings.fail_put = True
    old_fingerprint_fn = module.crypto.ssh_public_fingerprint
    module.crypto.ssh_public_fingerprint = lambda key: old_fingerprint if key == old_public else "SHA256:new"  # type: ignore[assignment]
    try:
        failed_binding = await service.rotate_ssh_key(vault_id=vault_id, item_id=item_id, team="example", servers=["server-1"])
    finally:
        module.crypto.ssh_public_fingerprint = old_fingerprint_fn  # type: ignore[assignment]

    assert failed_binding["rotated"] is False
    assert "write" in calls and "rebind" in calls
    assert "remove-old" not in calls
    # The item already holds the new key, so the hosts keep it.
    assert "remove-new" not in calls
    assert failed_binding["item_written"] is True
    assert items.last_payload is not None
    assert items.last_payload["public_fingerprint"] == "SHA256:new"

    # A host whose new-key proof fails gets its appended key removed and its
    # lease closed, even though it never joined the prepared set.
    calls.clear()
    bindings.fail_put = False
    Executor.proof_ok = False
    old_fingerprint_fn = module.crypto.ssh_public_fingerprint
    module.crypto.ssh_public_fingerprint = lambda key: old_fingerprint if key == old_public else "SHA256:new"  # type: ignore[assignment]
    try:
        failed_proof = await service.rotate_ssh_key(vault_id=vault_id, item_id=item_id, team="example", servers=["server-1"])
    finally:
        module.crypto.ssh_public_fingerprint = old_fingerprint_fn  # type: ignore[assignment]

    assert failed_proof["rotated"] is False
    assert calls == ["append", "verify", "remove-new", "close"]
    # No failed rotation resolves anything.
    assert resolved == []


_ROTATION_VAULT = "11111111-1111-1111-1111-111111111111"
_ROTATION_ITEM = "22222222-2222-2222-2222-222222222222"
_OLD_SSH_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEJpbmRpbmdUZXN0S2V5MTIzNDU2Nzg5MDE="
_NEW_SSH_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIE5ld0tleTEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI="


class _RotationWorld:
    """In-memory vault, team and hosts behind ``rotate_ssh_key``.

    ``calls`` records every step in order; ``authorized`` is each host's
    authorized_keys for the bound login.
    """

    def __init__(self, servers: tuple[str, ...]) -> None:
        self.calls: list[str] = []
        self.authorized = {server: {_OLD_SSH_KEY} for server in servers}
        self.vault: dict[str, object] = {
            "vault_id": _ROTATION_VAULT, "scope": "team:example", "current_version": 1, "my_role": "owner",
            "rotation": {"required": False},
        }
        self.key_version = 1
        self.read_with: tuple[object, object] | None = None
        self.write_error: Exception | None = None
        self.put_error: Exception | None = None
        self.rotate_error: Exception | None = None
        self.proof_fails: set[str] = set()
        self.new_key_stays: set[str] = set()

    # The service's collaborators -------------------------------------------

    async def get_vault(self, _vault_id: str) -> dict[str, object]:
        self.calls.append("get-vault")
        return dict(self.vault)

    async def get_item(self, _vault_id: str, _item_id: str) -> dict[str, object]:
        self.calls.append("get-item")
        return {"type": "ssh_key", "revision": 1, "key_version": self.key_version}

    def read_item(self, vault: dict[str, object], item: dict[str, object]) -> dict[str, object]:
        self.read_with = (vault["current_version"], item["key_version"])
        return {"name": "deploy", "notes": "", "public_key": _OLD_SSH_KEY,
                "public_fingerprint": "SHA256:old", "private_key_openssh": "old"}

    async def write_item(self, *_args: object, **_kwargs: object) -> dict[str, object]:
        self.calls.append("write")
        if self.write_error is not None:
            raise self.write_error
        return {"revision": 2}

    async def rotate(self, _vault_id: str) -> dict[str, object]:
        self.calls.append("rotate-vault")
        if self.rotate_error is not None:
            raise self.rotate_error
        # The service re-wraps every item key under the new version.
        self.vault.update(current_version=2, rotation={"required": False})
        self.key_version = 2
        return {"accepted": []}

    async def put_team_binding(self, _team: str, server_id: str, _binding: object) -> dict[str, object]:
        self.calls.append(f"rebind:{server_id}")
        if self.put_error is not None:
            raise self.put_error
        return {"ok": True}

    def executor(self, shared: dict[str, object], _lease: object) -> object:
        world, server = self, str(shared["id"])

        class Executor:
            async def append_authorized_key(self, _login: str, key: str) -> None:
                world.calls.append(f"append:{server}")
                world.authorized[server].add(key)

            async def verify_new_key(self, _login: str, _key: bytes) -> bool:
                world.calls.append(f"verify:{server}")
                return server not in world.proof_fails

            async def remove_authorized_key(self, _login: str, key: str) -> None:
                kind = "old" if key == _OLD_SSH_KEY else "new"
                world.calls.append(f"remove-{kind}:{server}")
                if kind == "new" and server in world.new_key_stays:
                    raise RuntimeError("secret local detail")
                world.authorized[server].discard(key)

        return Executor()

    def service(self, monkeypatch: pytest.MonkeyPatch) -> VaultCommandService:
        import servonaut.services.vault.command_service as module

        world = self
        binding = {"vault_id": _ROTATION_VAULT, "vault_item_id": _ROTATION_ITEM, "public_fingerprint": "SHA256:old",
                   "login_user": "deploy", "host_keys": [_OLD_SSH_KEY], "binding_revision": 1}

        class Lease:
            def __init__(self, server: str) -> None:
                self.server = server

            def close(self) -> None:
                world.calls.append(f"close:{self.server}")

        async def shared(_team: str, server: str) -> dict[str, object]:
            return {"id": server, "hostname": f"{server}.example.test", "port": 22, "credential_binding": binding}

        async def resolve(instance: dict[str, object]) -> Lease:
            world.calls.append(f"connect:{instance['id']}")
            return Lease(str(instance["id"]))

        service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
        service.vaults = SimpleNamespace(get_vault=self.get_vault)  # type: ignore[assignment]
        service.items = SimpleNamespace(  # type: ignore[assignment]
            get_item=self.get_item, read_item=self.read_item, write_item=self.write_item,
        )
        service.bindings = SimpleNamespace(  # type: ignore[assignment]
            verify_binding=lambda binding, *_args, **_kwargs: binding,
            build_binding=lambda **kwargs: dict(kwargs),
            put_team_binding=self.put_team_binding,
        )
        service.rotation = SimpleNamespace(rotate=self.rotate, resolve_exposure=AsyncMock())  # type: ignore[assignment]
        service.list_exposures = AsyncMock(return_value={"data": []})  # type: ignore[method-assign]
        service._shared_server = shared  # type: ignore[method-assign]
        service.resolve_ssh = resolve  # type: ignore[method-assign]
        service._remote_executor = self.executor  # type: ignore[method-assign]
        service._new_ed25519_private_key = lambda: b"fixture new private key"  # type: ignore[method-assign]
        service._public_key_from_private = lambda *_args: _NEW_SSH_KEY  # type: ignore[method-assign]
        monkeypatch.setattr(
            module.crypto, "ssh_public_fingerprint",
            lambda key: "SHA256:old" if key == _OLD_SSH_KEY else "SHA256:new",
        )
        return service


async def _rotate_on(service: VaultCommandService, *servers: str) -> dict[str, object]:
    return await service.rotate_ssh_key(
        vault_id=_ROTATION_VAULT, item_id=_ROTATION_ITEM, team="example", servers=list(servers),
    )


def _first_host_step(calls: list[str]) -> int:
    return min(index for index, call in enumerate(calls) if call.startswith(("connect:", "append:")))


@pytest.mark.asyncio
async def test_ssh_rotation_rotates_a_due_vault_key_before_touching_any_host(monkeypatch) -> None:
    world = _RotationWorld(("server-1", "server-2"))
    world.vault["rotation"] = {"required": True, "reasons": ["member_removed"]}
    service = world.service(monkeypatch)

    result = await _rotate_on(service, "server-1", "server-2")

    assert result["rotated"] is True and result["vault_key_rotated"] is True, result
    rotated_at = world.calls.index("rotate-vault")
    assert rotated_at < _first_host_step(world.calls)
    # The vault and item are read again after the rotation and the payload is
    # decrypted from them, under the new key version.
    assert world.calls[rotated_at + 1:rotated_at + 3] == ["get-vault", "get-item"]
    assert world.read_with == (2, 2)
    assert world.authorized == {"server-1": {_NEW_SSH_KEY}, "server-2": {_NEW_SSH_KEY}}


@pytest.mark.asyncio
@pytest.mark.parametrize("due", [True, False])
async def test_a_stop_after_the_vault_key_change_still_says_that_it_was_changed(monkeypatch, due) -> None:
    world = _RotationWorld(("server-1",))
    if due:
        world.vault["rotation"] = {"required": True, "reasons": ["member_removed"]}
    service = world.service(monkeypatch)
    service.rotation.rotate = _rotated_with_a_reported_key(world)
    service._rotation_targets = AsyncMock(side_effect=VaultUserError("the server is not bound to this item"))

    with pytest.raises(VaultUserError) as stopped:
        await _rotate_on(service, "server-1")

    said = str(stopped.value)
    assert "the server is not bound to this item" in said
    assert ("The vault key was rotated first" in said and '"Office safe" opens the vault' in said) is due
    assert ("Not all of it was noted. Another key stays." in said) is due


def _rotated_with_a_reported_key(world):
    async def rotate(*args, **kwargs):
        return {**(await world.rotate(*args, **kwargs) or {}),
                "reported_recovery_keys": [{"escrow_id": "k", "label": "Office safe"}],
                "state_note": "Not all of it was noted.", "recovery_key_change_notes": ["Another key stays."]}
    return rotate


@pytest.mark.asyncio
async def test_an_ssh_rotation_says_what_the_vault_key_change_before_it_found(monkeypatch) -> None:
    world = _RotationWorld(("server-1",))
    world.vault["rotation"] = {"required": True, "reasons": ["member_removed"]}
    service = world.service(monkeypatch)
    service.rotation.rotate = _rotated_with_a_reported_key(world)

    said = vault_key_rotated_first(await _rotate_on(service, "server-1"))

    assert '"Office safe" opens the vault' in said
    assert said.endswith("Not all of it was noted. Another key stays.")


@pytest.mark.asyncio
async def test_a_retried_key_change_says_what_it_found() -> None:
    rows = [{"escrow_id": "k", "label": "Office safe"}]
    service = SimpleNamespace(rotation=SimpleNamespace(rotate=AsyncMock(return_value={
        "reported_recovery_keys": rows, "state_note": "Not all of it was noted.",
        "reported_items_note": "Items of Sam.", "earlier_change": "An earlier change was made."})))
    run = {"vault": {"vault_id": "v"}, "recovery_key_change_notes": ["Another key stays."]}
    blocked = {"v": VaultRotationBlockedError("refused")}

    await command_service._retry_blocked_rotations(
        service, [run, {"vault": {"vault_id": "w"}}], blocked, every_vault=False, rotating=lambda _vault_id: {})

    assert blocked == {} and run["reported_recovery_keys"] == rows
    assert run["recovery_key_change_notes"] == ["Another key stays.", "Not all of it was noted."]
    assert (run["reported_items_note"], run["earlier_change"]) == ("Items of Sam.", "An earlier change was made.")


@pytest.mark.asyncio
async def test_ssh_rotation_without_a_due_vault_key_leaves_the_vault_key_alone(monkeypatch) -> None:
    world = _RotationWorld(("server-1",))
    service = world.service(monkeypatch)

    result = await _rotate_on(service, "server-1")

    assert result["rotated"] is True and result["vault_key_rotated"] is False
    assert "rotate-vault" not in world.calls


@pytest.mark.asyncio
@pytest.mark.parametrize(("role", "refusal"), [
    ("member", None),
    ("admin", APIError(code="forbidden", message="server text", status=403)),
])
async def test_ssh_rotation_stops_before_any_host_when_the_vault_key_may_not_be_rotated(
    monkeypatch, role, refusal,
) -> None:
    world = _RotationWorld(("server-1",))
    world.vault.update(rotation={"required": True}, my_role=role)
    world.rotate_error = refusal
    service = world.service(monkeypatch)

    with pytest.raises(VaultUserError) as raised:
        await _rotate_on(service, "server-1")

    message = vault_failure_reason(raised.value)
    assert "only a team owner or admin can do that" in message
    assert f"`servonaut vault rotate --vault {_ROTATION_VAULT}`" in message
    assert "no server was changed" in message and "server text" not in message
    assert not any(call.startswith(("connect:", "append:")) for call in world.calls)
    assert ("rotate-vault" in world.calls) is (refusal is not None)
    assert "write" not in world.calls
    assert world.authorized == {"server-1": {_OLD_SSH_KEY}}


@pytest.mark.asyncio
async def test_ssh_rotation_stops_before_any_host_when_the_vault_key_rotation_fails(monkeypatch) -> None:
    world = _RotationWorld(("server-1",))
    world.vault["rotation"] = {"required": True}
    world.rotate_error = APIError(code="server_error", message="server text", status=500)
    service = world.service(monkeypatch)

    with pytest.raises(VaultUserError) as raised:
        await _rotate_on(service, "server-1")

    assert str(raised.value) == (
        "the vault key must be rotated before this SSH key can be replaced, and rotating it failed "
        f"({_SERVICE_FAULT}); no server was changed"
    )
    assert not any(call.startswith(("connect:", "append:")) for call in world.calls)


@pytest.mark.asyncio
async def test_item_write_refused_for_a_due_rotation_takes_the_new_key_off_every_host(monkeypatch) -> None:
    from servonaut.services.vault.errors import _ACTIONABLE_CODES

    world = _RotationWorld(("server-1", "server-2"))
    world.write_error = APIError(
        code="vault_rotation_required", message="server text", status=409, details={"current_version": 3},
    )
    service = world.service(monkeypatch)

    result = await _rotate_on(service, "server-1", "server-2")

    assert result["rotated"] is False and result["item_written"] is False
    assert result["error"] == _ACTIONABLE_CODES["vault_rotation_required"]
    assert "server text" not in str(result)
    assert result["hosts"] == [
        {"server_id": "server-1", "status": "new_key_removed"},
        {"server_id": "server-2", "status": "new_key_removed"},
    ]
    # Every host keeps exactly its old key; nothing was rebound or removed from it.
    assert world.authorized == {"server-1": {_OLD_SSH_KEY}, "server-2": {_OLD_SSH_KEY}}
    write = world.calls.index("write")
    assert sorted(world.calls[write + 1:write + 3]) == ["remove-new:server-1", "remove-new:server-2"]
    assert not any(call.startswith(("remove-old:", "rebind:")) for call in world.calls)
    assert {"close:server-1", "close:server-2"} <= set(world.calls)
    service.rotation.resolve_exposure.assert_not_awaited()


@pytest.mark.asyncio
async def test_failed_item_write_reports_a_host_that_kept_the_new_key(monkeypatch) -> None:
    world = _RotationWorld(("server-1", "server-2"))
    world.write_error = APIError(code="vault_rotation_required", message="server text", status=409)
    world.new_key_stays = {"server-2"}
    service = world.service(monkeypatch)

    result = await _rotate_on(service, "server-1", "server-2")

    assert result["rotated"] is False and result["item_written"] is False
    assert result["hosts"] == [
        {"server_id": "server-1", "status": "new_key_removed"},
        {"server_id": "server-2", "status": "new_key_left", "error": "RuntimeError"},
    ]
    assert "secret local detail" not in str(result)
    # The old key was never touched, so no host is locked out.
    assert all(_OLD_SSH_KEY in keys for keys in world.authorized.values())
    assert world.authorized["server-2"] == {_OLD_SSH_KEY, _NEW_SSH_KEY}


@pytest.mark.asyncio
async def test_a_failed_host_proof_takes_the_new_key_off_the_hosts_already_prepared(monkeypatch) -> None:
    world = _RotationWorld(("server-1", "server-2"))
    world.proof_fails = {"server-2"}
    service = world.service(monkeypatch)

    result = await _rotate_on(service, "server-1", "server-2")

    assert result["rotated"] is False and result["item_written"] is False
    assert result["error"] == "the new key could not log in to this server"
    assert result["hosts"] == [
        {"server_id": "server-1", "status": "new_key_removed"},
        {"server_id": "server-2", "status": "failed", "error": "the new key could not log in to this server"},
    ]
    assert world.authorized == {"server-1": {_OLD_SSH_KEY}, "server-2": {_OLD_SSH_KEY}}
    assert "write" not in world.calls


@pytest.mark.asyncio
async def test_a_failed_host_that_keeps_the_new_key_says_so(monkeypatch) -> None:
    world = _RotationWorld(("server-1",))
    world.proof_fails = {"server-1"}
    world.new_key_stays = {"server-1"}
    service = world.service(monkeypatch)

    result = await _rotate_on(service, "server-1")

    assert result["error"] == "the new key could not log in to this server"
    assert result["hosts"] == [{"server_id": "server-1", "status": "new_key_left", "error": "RuntimeError"}]


@pytest.mark.asyncio
async def test_binding_failure_after_the_item_write_keeps_the_new_keys(monkeypatch) -> None:
    world = _RotationWorld(("server-1", "server-2"))
    world.put_error = APIError(code="server_error", message="server text", status=500)
    service = world.service(monkeypatch)

    result = await _rotate_on(service, "server-1", "server-2")

    assert result["rotated"] is False and result["item_written"] is True
    assert result["error"] == _SERVICE_FAULT
    # The vault item holds the new key now: every host keeps both keys.
    assert world.authorized == {
        "server-1": {_OLD_SSH_KEY, _NEW_SSH_KEY}, "server-2": {_OLD_SSH_KEY, _NEW_SSH_KEY},
    }
    assert not any(call.startswith(("remove-new:", "remove-old:")) for call in world.calls)


def test_native_known_hosts_requires_private_real_directory_and_formats_port(tmp_path) -> None:
    service = object.__new__(VaultCommandService)
    directory = tmp_path / "known-hosts"
    service._vault_known_hosts_directory = lambda: directory  # type: ignore[method-assign]

    path = service._write_known_hosts("server.example.test", ["ssh-ed25519 AAAA"], port=2222)

    assert path.read_text(encoding="ascii") == "[server.example.test]:2222 ssh-ed25519 AAAA\n"
    assert path.stat().st_mode & 0o777 == 0o600

    target = tmp_path / "target"
    target.mkdir(mode=0o700)
    link = tmp_path / "linked-known-hosts"
    link.symlink_to(target, target_is_directory=True)
    service._vault_known_hosts_directory = lambda: link  # type: ignore[method-assign]
    with pytest.raises(Exception, match="real directory"):
        service._write_known_hosts("server.example.test", ["ssh-ed25519 AAAA"])

    insecure = tmp_path / "insecure-known-hosts"
    insecure.mkdir(mode=0o755)
    # mkdir's requested mode is filtered by a restrictive process umask.
    insecure.chmod(0o755)
    assert insecure.stat().st_mode & 0o777 == 0o755
    service._vault_known_hosts_directory = lambda: insecure  # type: ignore[method-assign]
    with pytest.raises(Exception, match="unsafe ownership or permissions"):
        service._write_known_hosts("server.example.test", ["ssh-ed25519 AAAA"])


@pytest.mark.asyncio
async def test_escrow_confirmation_happens_before_any_registration_request() -> None:
    calls: list[str] = []

    class Vaults:
        async def get_vault(self, _vault_id: str) -> dict[str, object]:
            calls.append("get")
            return {"current_version": 1, "my_grant": {"version": 1}}

        def open_my_grant(self, _vault: object) -> bytes:
            return b"k" * 32

        def require_no_key_change_due(self, _vault_id: str) -> None:
            pass

        async def _signed(self, *_args: object) -> dict[str, object]:
            calls.append("post")
            return {}

    service = object.__new__(VaultCommandService)
    service.vaults = Vaults()
    service.store = SimpleNamespace(identity=SimpleNamespace(identity_id="identity"))

    shown: list[str] = []

    with pytest.raises(RuntimeError, match="not confirmed"):
        await service.setup_escrow(
            vault_id="11111111-1111-4111-8111-111111111111", label="offline",
            recovery_confirmation=lambda key: shown.append(key) or False,
        )

    assert calls == ["get"]
    (key,) = shown
    assert key.startswith("SVTR1-") and len(key.short_id) == 8  # the id goes on the sheet


@pytest.mark.asyncio
async def test_personal_binding_uses_canonical_target_and_advances_verified_revision() -> None:
    vault_id = "11111111-1111-4111-8111-111111111111"
    item_id = "22222222-2222-4222-8222-222222222222"
    captured: dict[str, object] = {}

    class Vaults:
        async def get_vault(self, _vault_id: str) -> dict[str, object]:
            return {"scope": "user:1", "kind": "personal"}

    class Items:
        async def get_item(self, _vault_id: str, _item_id: str) -> dict[str, object]:
            return {"type": "ssh_key"}

        def read_item(self, _vault: object, _item: object) -> dict[str, object]:
            return {"public_fingerprint": "SHA256:fixture"}

    class Bindings:
        @staticmethod
        def _validate_host_keys(keys):
            assert keys == ["ssh-ed25519 AAAA"]

        @staticmethod
        def verify_binding(binding, _vault, **kwargs):
            assert kwargs["target"] == "instance:aws:i-abc"
            return binding

        @staticmethod
        def build_binding(**kwargs):
            captured["binding"] = kwargs
            return kwargs

        async def put_personal_binding(self, provider, instance_id, binding):
            captured.update(provider=provider, instance_id=instance_id, sent=binding)
            return {"valid": True}

    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    service.vaults = Vaults()  # type: ignore[assignment]
    service.items = Items()  # type: ignore[assignment]
    service.bindings = Bindings()  # type: ignore[assignment]

    async def existing(provider, instance_id, *, fresh=False):
        # The revision is computed from the stored binding, never a reused read.
        assert (provider, instance_id, fresh) == ("aws", "i-abc", True)
        return ({"binding_revision": 4}, "instance:aws:i-abc")

    service._personal_binding = existing  # type: ignore[method-assign]
    result = await service.bind_personal(
        vault_id=vault_id, item_id=item_id, provider="AWS", instance_id="i-abc",
        hostname="server.example.test", port=2222, login="deploy", host_keys=["ssh-ed25519 AAAA"],
    )

    assert result == {"valid": True}
    assert captured["provider"] == "aws"
    assert captured["instance_id"] == "i-abc"
    assert captured["binding"]["target"] == "instance:aws:i-abc"
    assert captured["binding"]["binding_revision"] == 5


@pytest.mark.asyncio
async def test_personal_binding_rejects_missing_host_pins() -> None:
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())

    with pytest.raises(ValueError, match="host pins"):
        await service.bind_personal(
            vault_id="11111111-1111-4111-8111-111111111111",
            item_id="22222222-2222-4222-8222-222222222222",
            provider="aws", instance_id="i-abc", hostname="server.example.test",
            port=22, login="deploy", host_keys=[],
        )


@pytest.mark.asyncio
async def test_imported_bitwarden_ref_is_cleared_only_after_native_proof() -> None:
    calls: list[str] = []

    class Teams:
        async def get_team_server_ssh_ref(self, _team, _server):
            calls.append("read-legacy")
            return {"ssh_credential_provider": "bitwarden_pm", "ssh_credential_ref": {"item_id": "bw-item"}}

        async def delete_team_server_ssh_ref(self, _team, _server):
            calls.append("clear-legacy")
            return True

    class Lease:
        source = "vault"

        def close(self):
            calls.append("close")

    class Executor:
        async def run(self, argv):
            assert argv == ("true",)
            calls.append("prove")
            return SimpleNamespace(returncode=0)

    service = object.__new__(VaultCommandService)
    service.teams = Teams()

    async def shared(_team, _server):
        return {"id": "server-1", "hostname": "server.example.test", "port": 22}

    async def bind(**_kwargs):
        calls.append("bind")
        return {"source": "servonaut_vault"}

    async def resolve(_instance):
        calls.append("resolve")
        return Lease()

    service._shared_server = shared  # type: ignore[method-assign]
    service.bind = bind  # type: ignore[method-assign]
    service.resolve_ssh = resolve  # type: ignore[method-assign]
    service._remote_executor = lambda *_args: Executor()  # type: ignore[method-assign]

    result = await service.bind_imported_bitwarden_ref(
        vault_id="11111111-1111-4111-8111-111111111111",
        item_id="22222222-2222-4222-8222-222222222222", team="example", server_id="server-1",
        source_ref="bw-item", clear_legacy=True,
    )

    assert result == {"bound": True, "verified": True, "legacy_cleared": True}
    assert calls.index("bind") < calls.index("prove") < calls.index("clear-legacy")


@pytest.mark.asyncio
async def test_imported_bitwarden_ref_failed_native_proof_keeps_legacy_ref() -> None:
    calls: list[str] = []

    class Teams:
        async def get_team_server_ssh_ref(self, _team, _server):
            return {"ssh_credential_provider": "bitwarden_pm", "ssh_credential_ref": {"item_id": "bw-item"}}

        async def delete_team_server_ssh_ref(self, _team, _server):
            calls.append("clear-legacy")
            return True

    class Lease:
        source = "vault"

        def close(self):
            calls.append("close")

    class Executor:
        async def run(self, _argv):
            calls.append("prove")
            return SimpleNamespace(returncode=1)

    async def shared(*_args):
        return {"id": "server-1"}

    async def bind(**_kwargs):
        return {"source": "servonaut_vault"}

    async def resolve(_instance):
        return Lease()

    service = object.__new__(VaultCommandService)
    service.teams = Teams()
    service._shared_server = shared  # type: ignore[method-assign]
    service.bind = bind  # type: ignore[method-assign]
    service.resolve_ssh = resolve  # type: ignore[method-assign]
    service._remote_executor = lambda *_args: Executor()  # type: ignore[method-assign]

    result = await service.bind_imported_bitwarden_ref(
        vault_id="11111111-1111-4111-8111-111111111111",
        item_id="22222222-2222-4222-8222-222222222222", team="example", server_id="server-1",
        source_ref="bw-item", clear_legacy=True,
    )

    assert result["verified"] is False
    assert result["legacy_cleared"] is False
    assert "clear-legacy" not in calls


class _ApprovalServer:
    """Signed device-approval routes returning the real server's payload shapes.

    The approver-side read never includes ``approver_nonce``: the approving
    device keeps its own nonce, and only the pending device is told it.
    """

    def __init__(self, pending, user_id: int) -> None:
        from servonaut.services.vault.crypto import device_registration_message, sign

        self.pending = pending
        self.device_id = pending.device.device_id
        self.registration = sign(bytes(pending.device.signing_seed), device_registration_message(
            self.device_id, user_id, pending.device.signing_public_key,
            pending.device.encryption_public_key, pending.commitment,
        ))
        self.approver_nonce: bytes | None = None
        self.calls: list[tuple[str, str, object]] = []

    @staticmethod
    def _b64(raw: bytes) -> str:
        import base64

        return base64.b64encode(raw).decode()

    def _approval_for_approver(self) -> dict[str, object]:
        revealed = self.approver_nonce is not None
        return {
            "state": "revealed" if revealed else "pending",
            "device": {
                "device_id": self.device_id,
                "device_sig_public_key": self._b64(self.pending.device.signing_public_key),
                "device_enc_public_key": self._b64(self.pending.device.encryption_public_key),
            },
            "commitment": self._b64(self.pending.commitment),
            "registration_signature": self._b64(self.registration),
            "device_nonce": self._b64(bytes(self.pending.device_nonce)) if revealed else None,
        }

    async def request_signed(self, method: str, path: str, **kwargs: object) -> dict[str, object]:
        import base64

        body = kwargs.get("json")
        self.calls.append((method, path, body))
        base = f"/api/v1/vault/devices/{self.device_id}"
        if (method, path) == ("GET", f"{base}/approval"):
            return self._approval_for_approver()
        if (method, path) == ("POST", f"{base}/approval/challenge"):
            assert isinstance(body, dict)
            self.approver_nonce = base64.b64decode(body["approver_nonce"])
            return {"state": "challenged"}
        if (method, path) == ("POST", f"{base}/approve"):
            return {"state": "approved"}
        if (method, path) == ("POST", f"{base}/reject"):
            return {"state": "rejected"}
        raise AssertionError(f"unexpected request {method} {path}")


def _approval_pair(tmp_path):
    import base64

    from servonaut.services.vault.crypto import self_signature
    from servonaut.services.vault.identity_client import IdentityClient

    key = "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA="
    store = IdentityStore(tmp_path / "approver.json", environment_key=key)
    approver = store.create(identity_id="11111111-1111-4111-8111-111111111111", user_id=7)
    pending_client = IdentityClient(None, IdentityStore(tmp_path / "pending.json", environment_key=key), timeout=1)  # type: ignore[arg-type]
    pending = pending_client.begin_pending_device()
    server = _ApprovalServer(pending, user_id=7)
    service = VaultCommandService(server, SimpleNamespace(user_id=7), _config(), store=store)
    public_identity = {
        "identity_id": approver.identity_id, "user_id": approver.user_id,
        "fingerprint": approver.fingerprint,
        "sig_public_key": base64.b64encode(approver.signing_public_key).decode(),
        "enc_public_key": base64.b64encode(approver.encryption_public_key).decode(),
        "self_signature": base64.b64encode(self_signature(
            bytes(approver.signing_seed), approver.identity_id, approver.user_id,
            approver.signing_public_key, approver.encryption_public_key,
        )).decode(),
    }

    def pending_side_sas() -> str:
        # What the new device shows: the server tells IT the approver nonce.
        assert server.approver_nonce is not None
        return pending_client.pending_sas(
            {"approver_nonce": base64.b64encode(server.approver_nonce).decode()}, identity=public_identity,
        )

    return service, server, pending_side_sas


@only_off("the app takes no part in a format 1 approval any more")
@pytest.mark.asyncio
async def test_approve_device_matches_pending_sas_without_server_echo_of_approver_nonce(tmp_path) -> None:
    service, server, pending_side_sas = _approval_pair(tmp_path)
    shown: list[str] = []

    def confirm(safety_number: str) -> bool:
        shown.append(safety_number)
        return safety_number == pending_side_sas()

    result = await service.approve_device(device_id=server.device_id, confirmation=confirm)

    assert result == {"state": "approved"}
    assert shown and shown[0] == pending_side_sas()
    paths = [path for _method, path, _body in server.calls]
    assert paths[-1].endswith("/approve")
    assert not any(path.endswith("/reject") for path in paths)


@only_off("the app takes no part in a format 1 approval any more")
@pytest.mark.asyncio
async def test_approve_device_declined_safety_number_rejects_as_mismatch(tmp_path) -> None:
    service, server, _pending_side_sas = _approval_pair(tmp_path)

    with pytest.raises(RuntimeError, match="not confirmed"):
        await service.approve_device(device_id=server.device_id, confirmation=lambda _value: False)

    method, path, body = server.calls[-1]
    assert (method, path.rsplit("/", 1)[-1]) == ("POST", "reject")
    assert body == {"reason": "sas_mismatch"} or (isinstance(body, dict) and body.get("reason") == "sas_mismatch")
    assert not any(call_path.endswith("/approve") for _m, call_path, _b in server.calls)


@only_on("a service without format 2 takes no approval from this app")
@pytest.mark.asyncio
async def test_no_approval_is_given_on_a_service_without_format_2(tmp_path, monkeypatch) -> None:
    async def settings(_server, _path, **_kwargs):
        return {}

    monkeypatch.setattr(_ApprovalServer, "get", settings, raising=False)
    service, server, _pending_side_sas = _approval_pair(tmp_path)

    with pytest.raises(RuntimeError, match="use the recovery key"):
        await service.approve_device(device_id=server.device_id, confirmation=lambda _value: True)

    assert not any(path.endswith(("/approve", "/reject")) for _method, path, _body in server.calls)


def _bind_service(monkeypatch, trusted: list[str]) -> VaultCommandService:
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    service.bindings = MagicMock()
    monkeypatch.setattr(
        "servonaut.services.vault.command_service.trusted_host_keys", lambda *_args: list(trusted),
    )
    return service


_HOST_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHm1Vi6P5lT5QHixEuipi6eQH4U65pW+1+DjkQutBJZk"


def test_first_team_binding_pins_explicit_host_keys_over_trusted_ones(monkeypatch) -> None:
    service = _bind_service(monkeypatch, trusted=["ssh-rsa AAAA"])

    pins, revision = service._binding_pins({"id": "s1"}, {}, "127.0.0.1", 2222, False, (_HOST_KEY,))

    assert pins == (_HOST_KEY,) and revision == 1


def test_first_team_binding_falls_back_to_locally_trusted_host_keys(monkeypatch) -> None:
    service = _bind_service(monkeypatch, trusted=[_HOST_KEY])

    pins, _revision = service._binding_pins({"id": "s1"}, {}, "127.0.0.1", 2222, True)

    assert pins == (_HOST_KEY,)


def test_first_team_binding_without_any_trusted_key_says_what_to_do(monkeypatch) -> None:
    from servonaut.services.vault.errors import HostKeysNeeded

    service = _bind_service(monkeypatch, trusted=[])

    # Each surface words the remedy itself: the service names no command-line flag.
    with pytest.raises(HostKeysNeeded, match="does not trust a host key") as untrusted:
        service._binding_pins({"id": "s1"}, {}, "127.0.0.1", 2222, True)
    assert untrusted.value.looked_up_trusted_keys is True
    with pytest.raises(HostKeysNeeded, match="needs its host keys pinned") as not_chosen:
        service._binding_pins({"id": "s1"}, {}, "127.0.0.1", 2222, False)
    assert not_chosen.value.looked_up_trusted_keys is False
    for raised in (untrusted.value, not_chosen.value):
        assert "--" not in str(raised) and "servonaut ssh" not in str(raised)
        assert vault_failure_reason(raised) == str(raised)


# A team's row of a server the user also lists as their own cloud server, and
# that own row: connecting to it records its host key under the cloud alias.
_SHARED_OWN = {"id": "s1", "hostname": "9.9.9.9", "port": 22}
_OWN_ROW = {"id": "i-0123456789abcdef0", "name": "web-1", "region": "eu-west-2", "public_ip": "9.9.9.9"}
_OWN_ALIAS = "aws:eu-west-2:i-0123456789abcdef0"


def _trusted_under_alias_only(monkeypatch, keys_by_alias: dict[str, list[str]]) -> list:
    """trusted_host_keys that finds keys only under a cloud instance's alias."""
    from servonaut.services.ssh_host_keys import host_key_alias

    seen: list = []

    def trusted(instance, _host, _port=None):
        seen.append(instance)
        return list(keys_by_alias.get(host_key_alias(instance) or "", []))

    monkeypatch.setattr("servonaut.services.vault.command_service.trusted_host_keys", trusted)
    return seen


def _pins_service() -> VaultCommandService:
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    service.bindings = MagicMock()
    return service


def test_first_team_binding_pins_keys_trusted_under_the_own_servers_alias(monkeypatch) -> None:
    _trusted_under_alias_only(monkeypatch, {_OWN_ALIAS: [_HOST_KEY]})

    pins, revision = _pins_service()._binding_pins(
        _SHARED_OWN, {}, "9.9.9.9", 22, True, own_rows=[_OWN_ROW],
    )

    assert pins == (_HOST_KEY,) and revision == 1


def test_first_team_binding_never_pins_keys_of_an_unrelated_own_server(monkeypatch) -> None:
    other = {**_OWN_ROW, "id": "i-0fedcba9876543210", "public_ip": "8.8.8.8"}
    seen = _trusted_under_alias_only(monkeypatch, {"aws:eu-west-2:i-0fedcba9876543210": [_HOST_KEY]})

    with pytest.raises(VaultUserError):
        _pins_service()._binding_pins(_SHARED_OWN, {}, "9.9.9.9", 22, True, own_rows=[other])
    assert other not in seen


def test_first_team_binding_prefers_keys_trusted_for_the_teams_row(monkeypatch) -> None:
    team_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDkrteamrowkey"
    seen: list = []

    def trusted(instance, _host, _port=None):
        seen.append(instance)
        return [team_key] if instance is _SHARED_OWN else [_HOST_KEY]

    monkeypatch.setattr("servonaut.services.vault.command_service.trusted_host_keys", trusted)

    pins, _revision = _pins_service()._binding_pins(
        _SHARED_OWN, {}, "9.9.9.9", 22, True, own_rows=[_OWN_ROW],
    )

    assert pins == (team_key,) and seen == [_SHARED_OWN]


@pytest.mark.asyncio
async def test_team_bind_looks_up_host_keys_of_the_users_own_row(monkeypatch) -> None:
    from servonaut.services.shared_servers import shared_row

    _trusted_under_alias_only(monkeypatch, {_OWN_ALIAS: [_HOST_KEY]})
    service = _pins_service()
    service._shared_server = AsyncMock(return_value=dict(_SHARED_OWN))  # type: ignore[method-assign]
    service.vaults = SimpleNamespace(get_vault=AsyncMock(return_value={"scope": "team:1"}))
    service.items = MagicMock()
    service.items.get_item = AsyncMock(return_value={})
    service.items.read_item.return_value = {"public_fingerprint": "SHA256:x"}
    service.bindings.put_team_binding = AsyncMock(return_value={"ok": True})
    # A team's row is never the user's own, even at the same address.
    team_twin = shared_row({"id": "s1", "hostname": "9.9.9.9"}, {"slug": "team-a"})

    await service.bind(
        vault_id="11111111-1111-4111-8111-111111111111", server="s1",
        item_id="22222222-2222-4222-8222-222222222222", team="team-a", login="deploy",
        pin_host_key=True, own_rows=[team_twin, _OWN_ROW],
    )

    assert service.bindings.build_binding.call_args.kwargs["host_keys"] == (_HOST_KEY,)


@pytest.mark.asyncio
async def test_claimed_enrollment_that_fails_is_reported_so_the_job_closes() -> None:
    from servonaut.services.vault.ca_enrollment import EnrollmentError

    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    client = MagicMock()
    client.get_status = AsyncMock(return_value=SimpleNamespace(host_ca_public_key="ssh-ed25519 AAAA", user_ca_roles={}))
    client.create_enrollment = AsyncMock(return_value={"enrollment_id": "job-1"})
    params = {"kind": "enroll", "server": {"id": "server-1", "hostname": "web-1.example.com"}}
    client.get_enrollment = AsyncMock(return_value={"params": params})
    client.claim_enrollment = AsyncMock(return_value={"params": params})
    client.report_enrollment_result = AsyncMock(return_value={"status": "failed"})
    service._ca = lambda _team: client  # type: ignore[method-assign]
    service._shared_server = AsyncMock(return_value={"id": "server-1", "hostname": "web-1.example.com"})  # type: ignore[method-assign]
    service._validate_enrollment_ca_keys = lambda *_args: None  # type: ignore[method-assign]

    def broken_executor(*_args):
        raise EnrollmentError("A safe existing known_hosts file is required for host enrollment")

    service._remote_executor = broken_executor  # type: ignore[method-assign]

    with pytest.raises(EnrollmentError):
        await service.ca_enroll(
            team="team-a", server="server-1", break_glass_item_id=None,
            confirmation=lambda summary: summary["hostname"],
        )

    job_id, report = client.report_enrollment_result.await_args.args
    assert job_id == "job-1"
    assert report["status"] == "failed"
    assert "known_hosts" in report["error_code"]


@pytest.mark.asyncio
async def test_ca_tier_is_skipped_for_a_shared_server_that_is_not_enrolled() -> None:
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    client = MagicMock()
    client.get_status = AsyncMock(side_effect=AssertionError("must not ask the CA for an unenrolled host"))
    service._ca = lambda _team: client  # type: ignore[method-assign]
    row = {"id": "server-1", "is_shared": True, "team_slug": "team-a", "hostname": "web-1.example.com"}

    assert await service._resolve_ca_ssh({**row, "ssh_ca": None}) is None
    assert await service._resolve_ca_ssh({**row, "ssh_ca": {"enrolled": False, "status": "enrolling"}}) is None
    client.get_status.assert_not_called()


@pytest.mark.asyncio
async def test_break_glass_import_stores_root_login_and_normalised_source_networks(tmp_path) -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

    from servonaut.services.vault.errors import VaultUserError

    key_path = tmp_path / "break_glass"
    key_path.write_bytes(Ed25519PrivateKey.generate().private_bytes(Encoding.PEM, PrivateFormat.OpenSSH, NoEncryption()))
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    service.vaults = MagicMock(spec=service.vaults)
    service.vaults.get_vault = AsyncMock(
        return_value={"vault_id": "11111111-1111-4111-8111-111111111111", "kind": "team", "my_role": "owner"}
    )
    service.items = MagicMock(spec=service.items)
    service.items.write_item = AsyncMock(return_value={"revision": 1})
    service.items.list_items = AsyncMock(return_value={"data": [], "meta": {"next_cursor": None}})

    result = await service.import_keys(
        source="ssh", vault_id="11111111-1111-4111-8111-111111111111", path=str(key_path),
        break_glass_from_cidrs=["10.0.0.0/8", "10.0.0.0/8", "2001:db8::/32"],
    )

    _vault, _item, item_type, payload = service.items.write_item.await_args.args
    assert item_type == "break_glass" and result["type"] == "break_glass"
    assert payload["logins"] == ["root"]
    assert payload["from_cidrs"] == ["10.0.0.0/8", "2001:db8::/32"]
    for bad, pattern in (
        (["10.0.0.7/8"], "host bits set"),
        (["fe80::1%eth0/64"], "zone identifier"),
        (["0.0.0.0/0"], "too broad"),
        (["::/0"], "too broad"),
        (["10.0.0.0/7"], "too broad"),
        (["2000::/3"], "too broad"),
        (["not-a-network"], "not a valid CIDR"),
        ([], "at least one"),
    ):
        with pytest.raises(VaultUserError, match=pattern):
            await service.import_keys(
                source="ssh", vault_id="11111111-1111-4111-8111-111111111111",
                path=str(key_path), break_glass_from_cidrs=bad,
            )

    with pytest.raises(VaultUserError, match="local OpenSSH files"):
        await service.import_keys(
            source="bitwarden", vault_id="11111111-1111-4111-8111-111111111111",
            private_key=key_path.read_bytes(), break_glass_from_cidrs=["10.0.0.0/8"],
        )

    service.vaults.get_vault = AsyncMock(
        return_value={"vault_id": "11111111-1111-4111-8111-111111111111", "kind": "personal", "my_role": "owner"}
    )
    with pytest.raises(VaultUserError, match="team vault"):
        await service.import_keys(
            source="ssh", vault_id="11111111-1111-4111-8111-111111111111",
            path=str(key_path), break_glass_from_cidrs=["10.0.0.0/8"],
        )

    service.vaults.get_vault = AsyncMock(
        return_value={"vault_id": "11111111-1111-4111-8111-111111111111", "kind": "team", "my_role": "member"}
    )
    with pytest.raises(VaultUserError, match="owner or admin"):
        await service.import_keys(
            source="ssh", vault_id="11111111-1111-4111-8111-111111111111",
            path=str(key_path), break_glass_from_cidrs=["10.0.0.0/8"],
        )


@pytest.mark.asyncio
async def test_break_glass_usage_and_delete_permissions_and_bulk_refusal() -> None:
    from servonaut.services.vault.errors import VaultUserError

    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    service.vaults = MagicMock(spec=service.vaults)
    service.vaults.get_vault = AsyncMock(
        return_value={"vault_id": "v-team", "kind": "team", "my_role": "admin", "capabilities": []}
    )
    service.items = MagicMock(spec=service.items)
    service.items.get_item = AsyncMock(
        return_value={"item_id": "bg-1", "type": "break_glass", "revision": 2, "public_fingerprint": "SHA256:bg"}
    )
    service.items.read_item.return_value = {"name": "Emergency"}
    service.items.delete_item = AsyncMock(return_value={})
    service.rotation = MagicMock(spec=service.rotation)
    service.rotation.list_exposures = AsyncMock(return_value={"data": []})

    # Explicit allow_break_glass=True opt-in is required on usage/delete calls.
    with pytest.raises(VaultUserError, match="--break-glass"):
        await service.ssh_key_usage(vault_id="v-team", item_id="bg-1", servers=[])
    with pytest.raises(VaultUserError, match="--break-glass"):
        await service.delete_ssh_key(vault_id="v-team", item_id="bg-1", servers=[])

    usage = await service.ssh_key_usage(
        vault_id="v-team", item_id="bg-1", servers=[], allow_break_glass=True,
    )
    assert usage["name"] == "Emergency"
    assert usage["type"] == "break_glass"

    deleted = await service.delete_ssh_key(
        vault_id="v-team", item_id="bg-1", servers=[], allow_break_glass=True,
    )
    assert deleted == {"item_id": "bg-1", "deleted": True}
    service.items.delete_item.assert_awaited_once_with("v-team", "bg-1", 2, unbind=False)

    # Team members and personal vaults cannot delete break_glass items even with allow_break_glass=True.
    service.vaults.get_vault = AsyncMock(
        return_value={"vault_id": "v-team", "kind": "team", "my_role": "member", "capabilities": []}
    )
    with pytest.raises(VaultUserError, match="owner or admin"):
        await service.delete_ssh_key(
            vault_id="v-team", item_id="bg-1", servers=[], allow_break_glass=True,
        )

    # Rename and bulk delete still reject non-ssh_key break_glass items.
    service.vaults.get_vault = AsyncMock(
        return_value={"vault_id": "v-team", "kind": "team", "my_role": "owner", "capabilities": []}
    )
    with pytest.raises(VaultUserError, match="only SSH key items"):
        await service.rename_ssh_key(vault_id="v-team", item_id="bg-1", name="Renamed")
    bulk = await service.delete_ssh_keys(vault_id="v-team", item_ids=["bg-1"], servers=[])
    assert len(bulk) == 1 and bulk[0].deleted is False


def _break_glass_service(item_payload: dict, *, item_type: str = "break_glass") -> VaultCommandService:
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    service.vaults = MagicMock(spec=service.vaults)
    service.vaults.list_vaults = AsyncMock(return_value=[
        {"vault_id": "v-other", "kind": "team", "team": {"slug": "other-team"}},
        {"vault_id": "v-team", "kind": "team", "team": {"slug": "team-a"}},
    ])
    service.vaults.get_vault = AsyncMock(return_value={"vault_id": "v-team"})
    service.items = MagicMock(spec=service.items)
    service.items.get_item = AsyncMock(return_value={"type": item_type})
    service.items.read_item.return_value = item_payload
    return service


_BG_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHm1Vi6P5lT5QHixEuipi6eQH4U65pW+1+DjkQutBJZk"


@pytest.mark.asyncio
async def test_enrollment_fills_break_glass_details_from_the_decrypted_item() -> None:
    from servonaut.services.vault import crypto as vault_crypto

    fingerprint = vault_crypto.ssh_public_fingerprint(_BG_KEY)
    service = _break_glass_service({
        "public_key": _BG_KEY + " emergency", "public_fingerprint": fingerprint,
        "logins": ["root"], "from_cidrs": ["10.0.0.0/8"],
    })
    params = {"break_glass": {"item_id": "22222222-2222-4222-8222-222222222222", "public_fingerprint": fingerprint,
                              "public_key": None, "login": None, "from_cidrs": None}}

    filled = await service._fill_break_glass("team-a", params)

    assert filled["break_glass"] == {
        "item_id": "22222222-2222-4222-8222-222222222222", "public_fingerprint": fingerprint,
        "public_key": _BG_KEY, "login": "root", "from_cidrs": ["10.0.0.0/8"],
    }
    service.items.get_item.assert_awaited_once_with("v-team", "22222222-2222-4222-8222-222222222222")


@pytest.mark.asyncio
async def test_enrollment_refuses_a_break_glass_item_that_does_not_match_the_server_fingerprint() -> None:
    from servonaut.services.vault.errors import VaultUserError

    service = _break_glass_service({
        "public_key": _BG_KEY, "public_fingerprint": "SHA256:other", "logins": ["root"], "from_cidrs": ["10.0.0.0/8"],
    })
    params = {"break_glass": {"item_id": "22222222-2222-4222-8222-222222222222", "public_fingerprint": "SHA256:named"}}

    with pytest.raises(VaultUserError, match="does not match"):
        await service._fill_break_glass("team-a", params)


@pytest.mark.asyncio
async def test_break_glass_scan_reports_each_new_in_window_login_once(tmp_path) -> None:
    from datetime import datetime, timedelta, timezone

    from servonaut.services.vault.local_state import VaultLocalState

    recent = (datetime.now(timezone.utc) - timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%S+0000")
    old = (datetime.now(timezone.utc) - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%S+0000")
    log = (
        f"{recent} web-1 sshd[1]: Accepted publickey for root from 10.0.0.5 port 1 ssh2: ED25519 SHA256:bg\n"
        f"{recent} web-1 sshd[1]: Accepted publickey for root from 10.0.0.5 port 1 ssh2: ED25519 SHA256:bg\n"
        f"{old} web-1 sshd[1]: Accepted publickey for root from 10.0.0.6 port 1 ssh2: ED25519 SHA256:bg\n"
    )
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    service.state = VaultLocalState(tmp_path / "state.json")
    service.store = MagicMock()
    service._team_break_glass_fingerprints = AsyncMock(return_value={"SHA256:bg"})  # type: ignore[method-assign]
    service.ca_hosts = AsyncMock(return_value={"hosts": [  # type: ignore[method-assign]
        {"server_id": "server-1", "status": "enrolled"}, {"server_id": "server-2", "status": "enrolling"},
    ]})
    service._shared_server = AsyncMock(return_value={"id": "server-1"})  # type: ignore[method-assign]
    executor = MagicMock()
    executor.read_auth_log = AsyncMock(return_value=log)
    service._remote_executor = lambda *_args: executor  # type: ignore[method-assign]
    service.api = MagicMock()
    service.api.request_signed = AsyncMock(return_value={"event_id": "e-1"})

    first = await service.ca_break_glass_scan(team="team-a", since_hours=24)
    second = await service.ca_break_glass_scan(team="team-a", since_hours=24)

    assert first["reported"] == 1 and second["reported"] == 0
    method, path = service.api.request_signed.await_args.args
    body = service.api.request_signed.await_args.kwargs["json"]
    assert (method, path) == ("POST", "/api/v1/teams/team-a/ssh-ca/break-glass-events")
    assert body["server_id"] == "server-1" and body["source_ip"] == "10.0.0.5" and body["observed_at"].endswith("+00:00")
    executor.read_auth_log.assert_awaited_with(24)


@pytest.mark.asyncio
async def test_break_glass_reports_that_cannot_be_recorded_are_still_returned(tmp_path) -> None:
    from datetime import datetime, timedelta, timezone

    from servonaut.services.vault.local_state import VaultLocalState

    recent = (datetime.now(timezone.utc) - timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%S+0000")
    old = (datetime.now(timezone.utc) - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%S+0000")
    log = (
        f"{recent} web-1 sshd[1]: Accepted publickey for root from 10.0.0.5 port 1 ssh2: ED25519 SHA256:bg\n"
        f"{recent} web-1 sshd[1]: Accepted publickey for root from 10.0.0.5 port 1 ssh2: ED25519 SHA256:bg\n"
        f"{old} web-1 sshd[1]: Accepted publickey for root from 10.0.0.6 port 1 ssh2: ED25519 SHA256:bg\n"
    )
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    service.state = VaultLocalState(tmp_path / "state.json")
    service.store = MagicMock()
    service._team_break_glass_fingerprints = AsyncMock(return_value={"SHA256:bg"})  # type: ignore[method-assign]
    service.ca_hosts = AsyncMock(return_value={"hosts": [  # type: ignore[method-assign]
        {"server_id": "server-1", "status": "enrolled"}, {"server_id": "server-2", "status": "enrolling"},
    ]})
    service._shared_server = AsyncMock(return_value={"id": "server-1"})  # type: ignore[method-assign]
    executor = MagicMock()
    executor.read_auth_log = AsyncMock(return_value=log)
    service._remote_executor = lambda *_args: executor  # type: ignore[method-assign]
    service.api = MagicMock()
    service.api.request_signed = AsyncMock(return_value={"event_id": "e-1"})

    service.state.record_break_glass_reports = MagicMock(  # type: ignore[method-assign]
        side_effect=StateLockError("busy"))

    result = await service.ca_break_glass_scan(team="team-a", since_hours=24)

    assert result["reported"] == 1
    assert "could not record that" in result["note"]


def _ca_service(logins: tuple[str, ...]):
    """A service whose team CA allows *logins* on server-1; it stops at the certificate."""
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    client = MagicMock()
    client.get_status = AsyncMock(return_value=SimpleNamespace(
        enabled=True, host_ca_public_key="ssh-ed25519 AAAA", logins_by_server={"server-1": logins},
    ))
    client.load_cached_certificate = MagicMock(return_value=None)
    client.register_device_key = AsyncMock(side_effect=RuntimeError("stop at the certificate"))
    service._ca = lambda _team: client  # type: ignore[method-assign]
    return service, client


_ENROLLED_ROW = {
    "id": "server-1", "is_shared": True, "team_slug": "team-a", "hostname": "web-1.example.com",
    "ssh_ca": {"enrolled": True},
}


@pytest.mark.asyncio
@pytest.mark.parametrize("row", [
    {**_ENROLLED_ROW, "username": ""},
    {**_ENROLLED_ROW, "login_user": "", "username": ""},
    {**_ENROLLED_ROW, "login_user": None},
    _ENROLLED_ROW,
])
async def test_a_shared_row_without_a_login_uses_the_cas_only_login(row) -> None:
    service, client = _ca_service(("deploy",))

    # Past the login check: the certificate is requested.
    with pytest.raises(RuntimeError, match="stop at the certificate"):
        await service._resolve_ca_ssh(row)
    client.register_device_key.assert_awaited_once()


@pytest.mark.asyncio
async def test_several_ca_logins_and_none_named_says_what_is_missing() -> None:
    service, client = _ca_service(("deploy", "ops"))

    with pytest.raises(VaultUserError, match="several logins on this server.*names none"):
        await service._resolve_ca_ssh({**_ENROLLED_ROW, "username": ""})
    client.register_device_key.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_login_the_ca_does_not_allow_is_named_as_the_problem() -> None:
    from servonaut.services.ssh_ref_resolver import VaultResolutionError
    from servonaut.services.vault.errors import vault_failure_reason

    service, _ = _ca_service(("deploy",))

    with pytest.raises(VaultUserError) as refused:
        await service._resolve_ca_ssh({**_ENROLLED_ROW, "username": "root"})
    # The CLI shows the reason through the resolver's wrapper, not its class name.
    try:
        raise VaultResolutionError("Native Vault SSH credential could not be verified") from refused.value
    except VaultResolutionError as wrapped:
        reason = vault_failure_reason(wrapped)
    assert reason == "the login set for this server is not one the team's SSH certificates allow on it"


@pytest.mark.asyncio
async def test_enrollment_proof_never_reuses_a_cached_certificate() -> None:
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    client = MagicMock()
    client.get_status = AsyncMock(return_value=SimpleNamespace(
        enabled=True, host_ca_public_key="ssh-ed25519 AAAA", logins_by_server={"server-1": ("deploy",)},
    ))
    client.load_cached_certificate = MagicMock(return_value=MagicMock())
    client.register_device_key = AsyncMock(side_effect=RuntimeError("stop after the cache decision"))
    service._ca = lambda _team: client  # type: ignore[method-assign]
    row = {"id": "server-1", "is_shared": True, "team_slug": "team-a", "hostname": "web-1.example.com"}

    with pytest.raises(RuntimeError, match="stop after the cache decision"):
        await service._resolve_ca_ssh(row, purpose="automation", require_enrolled=False, fresh=True)

    client.load_cached_certificate.assert_not_called()
    client.register_device_key.assert_awaited_once()


@pytest.mark.asyncio
async def test_ca_revoke_reports_the_revoked_serial_and_new_krl_version() -> None:
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    client = MagicMock()
    client.revoke_certificate = AsyncMock(return_value={
        "certificate": {"serial": 28, "cert_type": "user", "key_id": "u:50", "revoked_at": "2026-10-06T01:40:00Z"},
        "krl_version": 2, "host_krl_version": 1,
    })
    service._ca = lambda _team: client  # type: ignore[method-assign]

    result = await service.ca_revoke(team="team-a", serial=28, note="lost laptop")

    client.revoke_certificate.assert_awaited_once_with(28, note="lost laptop")
    assert result == {"serial": 28, "cert_type": "user", "key_id": "u:50",
                      "revoked_at": "2026-10-06T01:40:00Z", "krl_version": 2}


@pytest.mark.asyncio
async def test_ca_revoke_refuses_a_response_about_another_serial() -> None:
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    client = MagicMock()
    client.revoke_certificate = AsyncMock(return_value={"certificate": {"serial": 27}, "krl_version": 2})
    service._ca = lambda _team: client  # type: ignore[method-assign]

    with pytest.raises(VaultStateError, match="requested serial"):
        await service.ca_revoke(team="team-a", serial=28)


class _KrlApi:
    def __init__(self, revocations: dict[str, object]) -> None:
        self.revocations = revocations
        self.gets: list[str] = []
        self.signed: list[tuple[str, str, object]] = []

    async def get(self, path: str, **_kwargs: object) -> dict[str, object]:
        self.gets.append(path)
        return self.revocations

    async def request_signed(self, method: str, path: str, *, json: object, **_kwargs: object) -> dict[str, object]:
        self.signed.append((method, path, json))
        return {"accepted": 1}


def _revocations(version: int = 2) -> dict[str, object]:
    import base64
    import hashlib

    from servonaut.services.vault.crypto import build_krl

    krl = build_krl(b"k" * 32, version, 1_700_000_000, [28])
    return {"krl_version": version, "generated_at": "2026-10-06T01:40:06+00:00", "serials": [28],
            "krl": base64.b64encode(krl).decode(), "sha256": base64.b64encode(hashlib.sha256(krl).digest()).decode()}


@pytest.mark.asyncio
async def test_ca_deliver_krl_writes_the_revocations_krl_and_reports_its_version() -> None:
    import base64

    api = _KrlApi(_revocations())
    host = MagicMock()
    host.write_atomic = AsyncMock()
    teams = MagicMock()
    teams.list_shared_servers = AsyncMock(return_value=[
        {"id": "server-1", "name": "web-1", "ssh_ca": {"enrolled": True}},
        {"id": "server-2", "name": "web-2", "ssh_ca": {"enrolled": True}},
    ])
    service = VaultCommandService(
        api, SimpleNamespace(user_id=1), _config(), team_service=teams,
        remote_executor_factory=lambda _row, _lease: host,
    )
    service.store = MagicMock()

    result = await service.ca_deliver_krl(team="team-a", servers=["web-1"])

    assert api.gets == ["/api/v1/teams/team-a/ssh-ca/revocations"]
    written = host.write_atomic.await_args.args
    assert str(written[0]).endswith("/revoked.krl")
    assert written[1] == base64.b64decode(_revocations()["krl"])  # type: ignore[arg-type]
    assert api.signed == [("POST", "/api/v1/teams/team-a/ssh-ca/krl-deliveries",
                           {"krl_version": 2, "results": [{"server_id": "server-1", "status": "delivered"}]})]
    assert result["krl_version"] == 2


@pytest.mark.asyncio
async def test_ca_deliver_krl_refuses_a_revocations_response_without_a_version() -> None:
    payload = _revocations()
    payload["krl_version"] = None
    teams = MagicMock()
    teams.list_shared_servers = AsyncMock(return_value=[{"id": "server-1", "ssh_ca": {"enrolled": True}}])
    host = MagicMock()
    host.write_atomic = AsyncMock()
    service = VaultCommandService(
        _KrlApi(payload), SimpleNamespace(user_id=1), _config(), team_service=teams,
        remote_executor_factory=lambda _row, _lease: host,
    )

    with pytest.raises(VaultStateError, match="no valid version"):
        await service.ca_deliver_krl(team="team-a", servers=None)
    host.write_atomic.assert_not_called()


@pytest.mark.asyncio
async def test_ca_deliver_krl_goes_only_to_enrolled_hosts_and_never_reports_an_empty_list() -> None:
    from servonaut.services.vault.errors import VaultUserError

    api = _KrlApi(_revocations())
    host = MagicMock()
    host.write_atomic = AsyncMock()
    teams = MagicMock()
    teams.list_shared_servers = AsyncMock(return_value=[
        {"id": "server-1", "name": "web-1", "ssh_ca": {"enrolled": True}},
        {"id": "server-2", "name": "web-2", "ssh_ca": {"enrolled": False, "status": "failed"}},
        {"id": "server-3", "name": "web-3"},
    ])
    written_to: list[str] = []

    def executor(row, _lease):
        written_to.append(str(row["id"]))
        return host

    service = VaultCommandService(
        api, SimpleNamespace(user_id=1), _config(), team_service=teams, remote_executor_factory=executor,
    )
    service.store = MagicMock()

    await service.ca_deliver_krl(team="team-a", servers=None)
    assert written_to == ["server-1"]

    with pytest.raises(VaultUserError, match="'web-2' is not enrolled"):
        await service.ca_deliver_krl(team="team-a", servers=["web-2"])
    with pytest.raises(VaultUserError, match="'nope' was not found"):
        await service.ca_deliver_krl(team="team-a", servers=["nope"])

    teams.list_shared_servers = AsyncMock(return_value=[{"id": "server-3", "name": "web-3"}])
    with pytest.raises(VaultUserError, match="no hosts enrolled"):
        await service.ca_deliver_krl(team="team-a", servers=None)
    assert len(api.signed) == 1


@pytest.mark.asyncio
async def test_krl_updated_event_delivers_only_to_enrolled_hosts_that_drifted() -> None:
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    service.ca_hosts = AsyncMock(return_value={"hosts": [  # type: ignore[method-assign]
        {"server_id": "server-1", "status": "enrolled", "krl_drift": True},
        {"server_id": "server-2", "status": "failed", "krl_drift": True},
        {"server_id": "server-3", "status": "enrolled", "krl_drift": False},
    ]})
    service.ca_deliver_krl = AsyncMock()  # type: ignore[method-assign]

    await service.handle_event({"type": "ssh_ca.krl_updated", "data": {"team_slug": "team-a"}})

    service.ca_deliver_krl.assert_awaited_once_with(team="team-a", servers=["server-1"])


@pytest.mark.asyncio
@pytest.mark.parametrize(("failure", "expected"), [
    (APIError(code="already_resolved", message="x", status=409), {"resolved": ["e-1"], "needs_owner": False, "failed": []}),
    (APIError(code="forbidden", message="x", status=403), {"resolved": [], "needs_owner": True, "failed": []}),
    (APIError(code="server_error", message="x", status=500),
     {"resolved": [], "needs_owner": False, "failed": [{"exposure_id": "e-1", "reason": _SERVICE_FAULT}]}),
])
async def test_rotated_exposure_resolution_reports_each_outcome(failure, expected) -> None:
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    service.list_exposures = AsyncMock(return_value={"data": [{"exposure_id": "e-1", "item_id": "item", "resolved_at": None}]})  # type: ignore[method-assign]
    service.rotation = SimpleNamespace(resolve_exposure=AsyncMock(side_effect=failure))  # type: ignore[assignment]

    outcome = await service._resolve_rotated_exposures("vault", "item", [{"id": "server-1", "name": "web-1"}])

    assert outcome == expected


@pytest.mark.asyncio
async def test_rotated_exposure_resolution_when_exposures_cannot_be_listed() -> None:
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    service.list_exposures = AsyncMock(side_effect=APIError(code="forbidden", message="x", status=403))  # type: ignore[method-assign]

    outcome = await service._resolve_rotated_exposures("vault", "item", [{"id": "server-1"}])

    assert outcome == {"resolved": [], "needs_owner": True, "failed": []}


@pytest.mark.asyncio
async def test_custom_server_ssh_looks_up_its_personal_binding_by_name(tmp_path) -> None:
    from servonaut.services.vault.personal_targets import custom_binding_id

    store = IdentityStore(
        tmp_path / "vault_keys.json",
        environment_key="MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA=",
    )
    store.create(identity_id="11111111-1111-4111-8111-111111111111", user_id=1)
    api = _Api({})
    paths: list[str] = []

    async def request_signed(method, path, **_kwargs):
        paths.append(path)
        raise APIError(code="not_found", message="none", status=404)

    api.request_signed = request_signed
    service = VaultCommandService(api, SimpleNamespace(user_id=1), _config(), store=store)
    service._resolve_ca_ssh = AsyncMock(return_value=None)  # type: ignore[method-assign]

    lease = await service.resolve_ssh({
        "provider": "DigitalOcean", "id": "custom-Web 1", "name": "Web 1", "is_custom": True,
        "host": "192.0.2.10",
    })

    # No binding yet: the local-key path continues.
    assert lease is None
    assert paths == [f"/api/v1/me/instances/custom/{custom_binding_id('Web 1')}/credential-binding"]


@pytest.mark.asyncio
async def test_bind_personal_for_a_custom_server_signs_the_custom_target() -> None:
    from servonaut.services.vault.personal_targets import custom_binding_id

    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    vault = {"scope": "user:1", "kind": "personal"}
    service.vaults.get_vault = AsyncMock(return_value=vault)  # type: ignore[method-assign]
    service.items.get_item = AsyncMock(return_value={"item_id": "i"})  # type: ignore[method-assign]
    service.items.read_item = MagicMock(return_value={"public_fingerprint": "SHA256:abc"})  # type: ignore[method-assign]
    service._personal_binding = AsyncMock(return_value=(None, "unused"))  # type: ignore[method-assign]
    service.bindings._validate_host_keys = MagicMock()  # type: ignore[method-assign]
    service.bindings.build_binding = MagicMock(side_effect=lambda **kwargs: kwargs)  # type: ignore[method-assign]
    service.bindings.put_personal_binding = AsyncMock(return_value={"ok": True})  # type: ignore[method-assign]

    await service.bind_personal(
        vault_id="11111111-1111-4111-8111-111111111111", item_id="22222222-2222-4222-8222-222222222222",
        provider="custom", instance_id="Web 1", hostname="192.0.2.10", port=2222, login="deploy",
        host_keys=["ssh-ed25519 AAAA"],
    )

    route_id = custom_binding_id("Web 1")
    service._personal_binding.assert_awaited_once_with("custom", route_id, fresh=True)
    provider, instance_id, binding = service.bindings.put_personal_binding.await_args.args
    assert (provider, instance_id) == ("custom", route_id)
    assert binding["target"] == f"instance:custom:{route_id}"


@pytest.mark.asyncio
async def test_binding_a_custom_server_on_a_service_without_support_says_so() -> None:
    from servonaut.services.vault.errors import VaultUserError

    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    service.vaults.get_vault = AsyncMock(return_value={"scope": "user:1", "kind": "personal"})  # type: ignore[method-assign]
    service.items.get_item = AsyncMock(return_value={"item_id": "i"})  # type: ignore[method-assign]
    service.items.read_item = MagicMock(return_value={"public_fingerprint": "SHA256:abc"})  # type: ignore[method-assign]
    service._personal_binding = AsyncMock(return_value=(None, "unused"))  # type: ignore[method-assign]
    service.bindings._validate_host_keys = MagicMock()  # type: ignore[method-assign]
    service.bindings.build_binding = MagicMock(side_effect=lambda **kwargs: kwargs)  # type: ignore[method-assign]
    service.bindings.put_personal_binding = AsyncMock(  # type: ignore[method-assign]
        side_effect=APIError(code="not_found", message="x", status=404),
    )

    with pytest.raises(VaultUserError, match="does not accept vault keys for custom servers yet"):
        await service.bind_personal(
            vault_id="11111111-1111-4111-8111-111111111111", item_id="22222222-2222-4222-8222-222222222222",
            provider="custom", instance_id="Web 1", hostname="192.0.2.10", port=22, login="deploy",
            host_keys=["ssh-ed25519 AAAA"],
        )

@pytest.mark.asyncio
async def test_next_step_reads_vaults_only_once_the_identity_is_confirmed() -> None:
    auth = SimpleNamespace(user_id=1, has_feature=lambda feature: feature == "personal_vault")
    service = VaultCommandService(_Api({}), auth, _config())
    service.list_vaults = AsyncMock(return_value=[])  # type: ignore[method-assign]
    pending = {"remote": {"identity": {"trust_status": "pending_confirmation"}}, "local_identity": "fp"}
    confirmed = {"remote": {"identity": {"trust_status": "confirmed"}}, "local_identity": "fp"}

    assert (await service.next_step(pending))["code"] == "confirm_identity"
    service.list_vaults.assert_not_awaited()
    assert (await service.next_step(confirmed))["code"] == "create_vault"


@pytest.mark.asyncio
async def test_next_step_on_a_removed_computer_is_to_recover_it() -> None:
    auth = SimpleNamespace(user_id=1, has_feature=lambda feature: True)
    service = VaultCommandService(_Api({}), auth, _config())
    status = {"remote": {"identity": {"trust_status": "confirmed"}}, "local_identity": "fp"}
    removed = APIError(code="device_not_active", message="no", status=403)
    service.list_vaults = AsyncMock(side_effect=removed)  # type: ignore[method-assign]

    step = await service.next_step(status)

    assert (step["code"], step["command"]) == ("device_removed", "servonaut vault recover")
    assert "add it again" in step["message"]

    service.list_vaults = AsyncMock(side_effect=APIError(code="server_error", message="no", status=500))  # type: ignore[method-assign]
    with pytest.raises(APIError):
        await service.next_step(status)


@pytest.mark.asyncio
async def test_creatable_vaults_offer_personal_and_teams_the_user_runs_without_a_vault() -> None:
    auth = SimpleNamespace(user_id=1, has_feature=lambda feature: feature == "personal_vault")
    teams = MagicMock()
    teams.list_teams = AsyncMock(return_value=[
        {"slug": "ops", "name": "Ops", "role": "owner"},
        {"slug": "web", "name": "Web", "role": "admin"},
        {"slug": "data", "name": "Data", "role": "member"},
    ])
    service = VaultCommandService(_Api({}), auth, _config(), team_service=teams)

    options = await service.creatable_vaults([{"kind": "team", "team": {"slug": "web"}}])

    # The plain name comes along so that demo mode can hide it inside the label.
    assert options == [{"team": None, "label": "Personal vault"},
                       {"team": "ops", "label": "Team vault for Ops", "team_name": "Ops"}]


@pytest.mark.asyncio
async def test_creatable_vaults_skip_personal_when_the_plan_lacks_it_or_one_exists() -> None:
    teams = MagicMock()
    teams.list_teams = AsyncMock(return_value=[])
    no_plan = VaultCommandService(_Api({}), SimpleNamespace(user_id=1, has_feature=lambda _f: False), _config(), team_service=teams)
    has_one = VaultCommandService(_Api({}), SimpleNamespace(user_id=1, has_feature=lambda _f: True), _config(), team_service=teams)

    assert await no_plan.creatable_vaults([]) == []
    assert await has_one.creatable_vaults([{"kind": "personal"}]) == []


@pytest.mark.asyncio
async def test_create_vault_for_an_unknown_team_names_the_team() -> None:
    from servonaut.services.vault.errors import VaultUserError

    teams = MagicMock()
    teams.get_team = AsyncMock(side_effect=APIError(code="not_found", message="x", status=404))
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config(), team_service=teams)

    with pytest.raises(VaultUserError, match="team 'no-such-team' was not found among your teams"):
        await service.create_vault(team="no-such-team", name=None, grant_policy="auto")


@pytest.mark.asyncio
async def test_setup_can_be_retried_after_custody_could_not_be_saved(tmp_path) -> None:
    path = tmp_path / "vault" / "vault_keys.json"
    store = IdentityStore(path, environment_key="MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA=")
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config(), store=store)
    identity = MagicMock()
    identity.status = AsyncMock(return_value={"identity": None})
    identity.enroll = AsyncMock(return_value={"confirmation": {"state": "confirmed"}})
    service.identity = identity
    save = store.save_new
    store.save_new = MagicMock(side_effect=RuntimeError("No trusted OS keyring is available"))  # type: ignore[method-assign]

    with pytest.raises(RuntimeError, match="keyring"):
        await service.setup(device_name="d", platform="linux", recovery_confirmation=lambda _key: True)

    assert store.identity is None
    identity.enroll.assert_not_awaited()
    store.save_new = save  # type: ignore[method-assign]
    assert await service.setup(device_name="d", platform="linux", recovery_confirmation=lambda _key: True) == {
        "confirmation": {"state": "confirmed"}
    }


def test_file_key_storage_setting_applies_without_a_restart() -> None:
    config = _config()
    config.vault.allow_file_key_store = False
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), config)
    assert service.store.allow_file_key_store is False

    config.vault.allow_file_key_store = True  # Settings > Team vault saved in the running app
    service.unlock_existing_identity()

    assert service.store.allow_file_key_store is True


def test_an_injected_store_keeps_its_own_key_storage_policy(tmp_path) -> None:
    store = IdentityStore(tmp_path / "vault" / "vault_keys.json", allow_file_key_store=True)
    config = _config()
    config.vault.allow_file_key_store = False
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), config, store=store)

    service.unlock_existing_identity()

    assert store.allow_file_key_store is True


_VAULTS_BY_NAME = [
    {"vault_id": "11111111-1111-4111-8111-111111111111", "name": "Personal", "kind": "personal"},
    {"vault_id": "33333333-3333-4333-8333-333333333333", "name": "Team", "kind": "team"},
    {"vault_id": "44444444-4444-4444-8444-444444444444", "name": "team", "kind": "team"},
]


@pytest.mark.asyncio
async def test_a_vault_id_is_used_as_given_without_listing_vaults() -> None:
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    service.list_vaults = AsyncMock(return_value=_VAULTS_BY_NAME)  # type: ignore[method-assign]

    assert await service.resolve_vault_id("33333333-3333-4333-8333-333333333333") == "33333333-3333-4333-8333-333333333333"
    service.list_vaults.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_vault_name_resolves_exactly_first_then_ignoring_case() -> None:
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    service.list_vaults = AsyncMock(return_value=_VAULTS_BY_NAME)  # type: ignore[method-assign]

    assert await service.resolve_vault_id("Personal") == "11111111-1111-4111-8111-111111111111"
    assert await service.resolve_vault_id("personal") == "11111111-1111-4111-8111-111111111111"
    # Two vaults fold to "team"; the exact spelling still picks one.
    assert await service.resolve_vault_id("team") == "44444444-4444-4444-8444-444444444444"


@pytest.mark.asyncio
async def test_an_unknown_or_ambiguous_vault_name_is_refused_with_a_way_forward() -> None:
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    service.list_vaults = AsyncMock(return_value=_VAULTS_BY_NAME)  # type: ignore[method-assign]

    with pytest.raises(VaultUserError, match="no vault you can read has that name; `servonaut vault list`"):
        await service.resolve_vault_id("Missing")
    with pytest.raises(VaultUserError, match="several vaults have that name; pass the vault id"):
        await service.resolve_vault_id("TEAM")


def _resuming_service(params: dict, *, create_error: APIError | None = None) -> tuple[VaultCommandService, MagicMock]:
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    client = MagicMock()
    client.get_status = AsyncMock(return_value=SimpleNamespace(host_ca_public_key="ssh-ed25519 AAAA", user_ca_roles={}))
    client.create_enrollment = AsyncMock(side_effect=create_error or APIError(
        code="enrollment_in_progress", message="server text", status=409, details={"enrollment_id": "job-open"},
    ))
    client.get_enrollment = AsyncMock(return_value=params)
    client.claim_enrollment = AsyncMock(return_value={"status": "claimed"})
    service._ca = lambda _team: client  # type: ignore[method-assign]
    service._shared_server = AsyncMock(return_value={"id": "server-1", "hostname": "web-1.example.com"})  # type: ignore[method-assign]
    service._validate_enrollment_ca_keys = lambda *_args: None  # type: ignore[method-assign]
    service._execute_claimed_enrollment = AsyncMock(return_value={"result": {"status": "succeeded"}})  # type: ignore[method-assign]
    return service, client


_OPEN_REFRESH = {"kind": "refresh", "server": {"id": "server-1", "hostname": "web-1.example.com"}}


@pytest.mark.asyncio
async def test_refresh_carries_out_the_job_a_rollover_left_waiting() -> None:
    service, client = _resuming_service(_OPEN_REFRESH)

    result = await service.ca_refresh(team="team-a", server="server-1", confirmation=lambda s: s["hostname"])

    assert result["resumed"] is True
    client.get_enrollment.assert_awaited_once_with("job-open")
    client.claim_enrollment.assert_awaited_once_with("job-open")


@pytest.mark.asyncio
async def test_an_open_job_of_another_kind_is_named_instead_of_carried_out() -> None:
    service, client = _resuming_service({**_OPEN_REFRESH, "kind": "unenroll"})

    with pytest.raises(VaultUserError, match=r"open SSH certificate unenroll job; carry it out with `servonaut ca unenroll`"):
        await service.ca_refresh(team="team-a", server="server-1", confirmation=lambda s: s["hostname"])
    client.claim_enrollment.assert_not_awaited()


@pytest.mark.asyncio
async def test_an_open_job_for_another_server_or_break_glass_key_is_not_carried_out() -> None:
    from servonaut.services.vault.team_vault_client import VaultStateError as StateError

    service, client = _resuming_service({**_OPEN_REFRESH, "server": {"id": "server-2"}})
    with pytest.raises(StateError, match="another server"):
        await service.ca_refresh(team="team-a", server="server-1", confirmation=lambda s: s["hostname"])

    enroll = {**_OPEN_REFRESH, "kind": "enroll", "break_glass": {"item_id": "item-a"}}
    service, client = _resuming_service(enroll)
    with pytest.raises(VaultUserError, match="different break-glass key"):
        await service.ca_enroll(team="team-a", server="server-1", break_glass_item_id="item-b",
                                confirmation=lambda s: s["hostname"])
    client.claim_enrollment.assert_not_awaited()


@pytest.mark.asyncio
async def test_an_open_job_that_runs_from_another_admin_or_is_claimed_is_explained() -> None:
    service, client = _resuming_service(_OPEN_REFRESH)
    client.get_enrollment = AsyncMock(side_effect=APIError(code="not_found", message="x", status=404))
    with pytest.raises(VaultUserError, match="another owner or admin started"):
        await service.ca_refresh(team="team-a", server="server-1", confirmation=lambda s: s["hostname"])

    service, client = _resuming_service(_OPEN_REFRESH)
    client.claim_enrollment = AsyncMock(side_effect=APIError(code="already_claimed", message="x", status=409))
    with pytest.raises(VaultUserError, match="already being carried out"):
        await service.ca_refresh(team="team-a", server="server-1", confirmation=lambda s: s["hostname"])


@pytest.mark.asyncio
async def test_other_enrollment_conflicts_are_not_mistaken_for_a_waiting_job() -> None:
    conflict = APIError(code="server_not_enrolled", message="x", status=409)
    service, client = _resuming_service(_OPEN_REFRESH, create_error=conflict)

    with pytest.raises(APIError):
        await service.ca_refresh(team="team-a", server="server-1", confirmation=lambda s: s["hostname"])
    client.get_enrollment.assert_not_awaited()


def test_a_refresh_may_install_the_announced_next_user_ca_but_no_other() -> None:
    from servonaut.services.vault import crypto as vault_crypto
    from servonaut.services.vault.ca_client import CaStatus
    from servonaut.services.vault.team_vault_client import VaultStateError as StateError

    def line(seed: int) -> str:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        return Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32).public_key().public_bytes(
            Encoding.OpenSSH, PublicFormat.OpenSSH).decode("ascii")

    active, upcoming, stranger, host = line(1), line(2), line(3), line(4)
    status = CaStatus(
        enabled=True, user_ca_public_key=active, host_ca_public_key=host,
        user_ca_fingerprint=vault_crypto.ssh_public_fingerprint(active),
        host_ca_fingerprint=vault_crypto.ssh_public_fingerprint(host),
        policy={}, logins_by_server={}, krl_version=1, raw={},
        user_ca_next_fingerprint=vault_crypto.ssh_public_fingerprint(upcoming),
    )

    VaultCommandService._validate_enrollment_ca_keys(
        {"host_ca_public_key": host, "user_ca_public_keys": [active, upcoming]}, status,
    )
    with pytest.raises(StateError, match="does not match a pinned team CA"):
        VaultCommandService._validate_enrollment_ca_keys(
            {"host_ca_public_key": host, "user_ca_public_keys": [active, stranger]}, status,
        )


def _jobs_service(rows: list[dict]) -> tuple[VaultCommandService, MagicMock]:
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    client = MagicMock()
    client.list_enrollments = AsyncMock(return_value=rows)
    service._ca = lambda _team: client  # type: ignore[method-assign]
    service.teams = MagicMock()
    service.teams.list_shared_servers = AsyncMock(return_value=[{"id": "server-1", "name": "web 1"}])
    return service, client


_WAITING = {"enrollment_id": "job-1", "kind": "refresh", "server_id": "server-1", "executor_user_id": 1}


@pytest.mark.asyncio
async def test_waiting_jobs_list_only_this_users_with_a_quoted_command() -> None:
    service, client = _jobs_service([
        _WAITING,
        {**_WAITING, "enrollment_id": "job-2", "executor_user_id": 2},
        {**_WAITING, "enrollment_id": "job-3", "executor_user_id": 2, "kind": "rotate_host_cert"},
        {**_WAITING, "enrollment_id": "job-4", "kind": "rotate_host_cert"},
        {**_WAITING, "enrollment_id": "job-5", "executor_user_id": "1"},
        {**_WAITING, "enrollment_id": "job-6", "executor_user_id": None},
    ])

    jobs = (await service.ca_jobs(team="team-a"))["jobs"]

    client.list_enrollments.assert_awaited_once_with(status="requested")
    # Other admins' jobs, unknown kinds and unassigned rows are left out, not fatal.
    assert [job["enrollment_id"] for job in jobs] == ["job-1", "job-5"]
    assert jobs[0]["command"] == "servonaut ca refresh server-1 --team team-a"
    assert jobs[0]["server"] == "web 1"


@pytest.mark.asyncio
async def test_a_shared_server_name_cannot_write_to_the_terminal() -> None:
    service, _client = _jobs_service([_WAITING])
    service.teams.list_shared_servers = AsyncMock(
        return_value=[{"id": "server-1", "name": "web\x1b[2K\r\x1b]0;owned\x07\u202e1"}],
    )

    job = (await service.ca_jobs(team="team-a"))["jobs"][0]

    assert all(ord(char) >= 32 and char != "\u202e" for char in job["server"])
    assert "\x1b" not in job["command"] and "owned" not in job["command"]


@pytest.mark.asyncio
async def test_a_waiting_job_event_is_announced_but_never_carried_out() -> None:
    service, client = _jobs_service([_WAITING])
    seen: list[dict] = []
    service.set_enrollment_requested_callback(seen.append)
    service.ca_refresh = AsyncMock(side_effect=AssertionError("an event must not change a host"))  # type: ignore[method-assign]

    await service.handle_event({"type": "ssh_ca.enrollment_requested",
                                "data": {"enrollment_id": "job-1", "team_slug": "team-a", "server_id": "server-1"}})
    await service.handle_event({"type": "ssh_ca.enrollment_requested",
                                "data": {"enrollment_id": "job-gone", "team_slug": "team-a", "server_id": "server-1"}})

    assert [[job["enrollment_id"] for job in notice["jobs"]] for notice in seen] == [["job-1"]]
    assert seen[0]["message"] == (
        "SSH certificate refresh job waiting for web 1. Run: servonaut ca refresh server-1 --team team-a"
    )
    client.claim_enrollment.assert_not_called()


@pytest.mark.asyncio
async def test_a_rollover_s_burst_of_events_is_read_once_and_announced_once() -> None:
    rows = [{**_WAITING, "enrollment_id": f"job-{index}"} for index in range(50)]
    service, client = _jobs_service(rows)
    seen: list[dict] = []
    service.set_enrollment_requested_callback(seen.append)

    for row in rows:
        await service.handle_event({"type": "ssh_ca.enrollment_requested",
                                    "data": {"enrollment_id": row["enrollment_id"], "team_slug": "team-a"}})

    assert client.list_enrollments.await_count == 1
    assert len(seen) == 1 and len(seen[0]["jobs"]) == 50
    assert seen[0]["message"] == (
        "50 SSH certificate jobs are waiting for you in team team-a. See them with: servonaut ca jobs --team team-a"
    )


@pytest.mark.asyncio
async def test_trusting_a_changed_ca_needs_a_yes_and_then_re_pins() -> None:
    from servonaut.services.vault.ca_pins import CaPins

    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    client = MagicMock()
    client.get_status = AsyncMock(return_value=SimpleNamespace(
        enabled=True, user_ca_fingerprint="SHA256:new-user", host_ca_fingerprint="SHA256:host", user_ca_generation=2))
    client.pins.pinned = MagicMock(return_value=CaPins("SHA256:old-user", "SHA256:host"))
    service._ca = lambda _team: client  # type: ignore[method-assign]

    declined = await service.ca_trust(team="team-a", confirmation=lambda _summary: False)
    assert declined["declined"] is True and declined["changed"] is False
    client.pins.replace_after_confirmation.assert_not_called()

    shown: list[dict] = []
    result = await service.ca_trust(team="team-a", confirmation=lambda summary: shown.append(summary) or True)

    client.get_status.assert_awaited_with(enforce_pins=False)
    assert shown[0]["pinned"]["user_ca_fingerprint"] == "SHA256:old-user"
    assert shown[0]["presented"]["user_ca_fingerprint"] == "SHA256:new-user"
    assert shown[0]["host_ca_changed"] is False
    client.pins.replace_after_confirmation.assert_called_once_with(
        "team-a", CaPins("SHA256:new-user", "SHA256:host"),
        replacing=CaPins("SHA256:old-user", "SHA256:host"), user_ca_generation=2,
    )
    assert result["changed"] is True


def _fresh_service(params: dict) -> tuple[VaultCommandService, MagicMock]:
    service, client = _resuming_service(params)
    client.create_enrollment = AsyncMock(return_value={"enrollment_id": "job-new"})
    return service, client


@pytest.mark.asyncio
async def test_a_job_whose_claim_brings_other_work_is_reported_failed_before_any_host_change() -> None:
    service, client = _resuming_service(_OPEN_REFRESH)
    client.claim_enrollment = AsyncMock(return_value={"params": {**_OPEN_REFRESH, "kind": "unenroll"}})
    client.report_enrollment_result = AsyncMock(return_value={"status": "failed"})
    del service._execute_claimed_enrollment  # the real one, to see it refuse
    service._remote_executor = MagicMock(side_effect=AssertionError("must not reach the host"))  # type: ignore[method-assign]

    from servonaut.services.vault.team_vault_client import VaultStateError as StateError
    with pytest.raises(StateError, match="differs from the one you confirmed"):
        await service.ca_refresh(team="team-a", server="server-1", confirmation=lambda s: s["hostname"])

    job_id, report = client.report_enrollment_result.await_args.args
    assert job_id == "job-open" and report["status"] == "failed"


@pytest.mark.asyncio
async def test_a_new_job_must_be_the_kind_server_and_key_that_was_requested() -> None:
    from servonaut.services.vault.team_vault_client import VaultStateError as StateError

    for params, match in (
        ({**_OPEN_REFRESH, "kind": "unenroll"}, "not the kind"),
        ({**_OPEN_REFRESH, "server": {"id": "server-2"}}, "another server"),
        ({**_OPEN_REFRESH, "break_glass": {"item_id": "item-a"}}, "not requested"),
    ):
        service, client = _fresh_service(params)
        with pytest.raises(StateError, match=match):
            await service.ca_refresh(team="team-a", server="server-1", confirmation=lambda s: s["hostname"])
        client.claim_enrollment.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_job_that_closed_is_explained_before_asking_for_the_host_name() -> None:
    asked: list[dict] = []
    service, client = _resuming_service({**_OPEN_REFRESH, "status": "cancelled"})
    with pytest.raises(VaultUserError, match="cancelled in the web app; run the command again"):
        await service.ca_refresh(team="team-a", server="server-1", confirmation=asked.append)
    assert asked == []

    for error, match in (
        (APIError(code="already_claimed", message="x", status=409, details={"status": "cancelled"}), "was cancelled"),
        (APIError(code="enrollment_expired", message="x", status=410), "expired"),
    ):
        service, client = _resuming_service(_OPEN_REFRESH)
        client.claim_enrollment = AsyncMock(side_effect=error)
        with pytest.raises(VaultUserError, match=match):
            await service.ca_refresh(team="team-a", server="server-1", confirmation=lambda s: s["hostname"])


@pytest.mark.asyncio
async def test_a_refused_read_of_an_open_job_is_not_blamed_on_another_admin() -> None:
    service, client = _resuming_service(_OPEN_REFRESH)
    client.get_enrollment = AsyncMock(side_effect=APIError(code="device_not_active", message="x", status=403))

    with pytest.raises(APIError):
        await service.ca_refresh(team="team-a", server="server-1", confirmation=lambda s: s["hostname"])


@pytest.mark.asyncio
async def test_the_confirmation_names_the_job_kind_and_each_user_ca_role() -> None:
    service, client = _resuming_service(_OPEN_REFRESH)
    client.get_status = AsyncMock(return_value=SimpleNamespace(
        host_ca_public_key="ssh-ed25519 AAAA", user_ca_roles={"SHA256:a": "active (pinned)"}))
    shown: list[dict] = []

    await service.ca_refresh(team="team-a", server="server-1",
                             confirmation=lambda summary: shown.append(summary) or summary["hostname"])

    assert shown[0]["kind"] == "refresh"
    assert shown[0]["user_ca_roles"] == {"SHA256:a": "active (pinned)"}


@pytest.mark.asyncio
async def test_a_notice_that_failed_to_show_is_offered_again() -> None:
    service, client = _jobs_service([_WAITING])
    calls: list[dict] = []

    def flaky(notice: dict) -> None:
        calls.append(notice)
        if len(calls) == 1:
            raise RuntimeError("display unavailable")

    service.set_enrollment_requested_callback(flaky)
    event = {"type": "ssh_ca.enrollment_requested", "data": {"enrollment_id": "job-1", "team_slug": "team-a"}}

    with pytest.raises(RuntimeError):
        await service.handle_event(event)
    await service.handle_event(event)
    await service.handle_event(event)

    assert len(calls) == 2


@pytest.mark.asyncio
async def test_ids_that_are_not_ids_never_reach_a_suggested_command() -> None:
    service, _client = _jobs_service([
        {**_WAITING, "server_id": "s1\x1b]0;x\x07"},
        {**_WAITING, "enrollment_id": "job 2; rm"},
    ])

    assert (await service.ca_jobs(team="team-a"))["jobs"] == []


def test_connect_prints_the_waiting_jobs_notice(capsys) -> None:
    from servonaut.main import _print_waiting_ca_job

    _print_waiting_ca_job({"team": "team-a", "jobs": [], "message": "2 SSH certificate jobs are waiting for you"})

    assert capsys.readouterr().out == "2 SSH certificate jobs are waiting for you\n"


def test_the_tui_shows_the_waiting_jobs_notice_as_plain_text() -> None:
    from servonaut.app import ServonautApp

    shown: list[tuple[str, dict]] = []
    host = SimpleNamespace(notify=lambda message, **kwargs: shown.append((message, kwargs)))

    ServonautApp._on_ca_enrollment_requested(host, {"team": "t", "jobs": [], "message": "[b]1 job[/b] waiting"})

    assert shown == [("[b]1 job[/b] waiting", {"title": "SSH certificates", "severity": "information",
                                                 "timeout": 30, "markup": False})]


@pytest.mark.asyncio
async def test_vault_choices_offer_readable_vaults_personal_first_and_by_team() -> None:
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    cap = ["own_server_team_keys"]
    service.list_vaults = AsyncMock(return_value=[  # type: ignore[method-assign]
        {"vault_id": "v-team", "kind": "team", "name": "Ops", "team": {"slug": "ops", "name": "Ops crew"}, "my_grant": {"version": 1},
         "capabilities": cap, "my_role": "owner"},
        {"vault_id": "v-nocap", "kind": "team", "name": "Plain", "team": {"slug": "plain"},
         "my_grant": {"version": 1}, "my_role": "owner"},
        {"vault_id": "v-member", "kind": "team", "name": "Mem", "team": {"slug": "mem"},
         "my_grant": {"version": 1}, "capabilities": cap, "my_role": "member"},
        {"vault_id": "v-wait", "kind": "team", "name": "Other", "team": {"slug": "other"}, "my_grant": None},
        {"vault_id": "v-me", "kind": "personal", "name": "Mine\x1b[2K", "team": None, "my_grant": {"version": 1}},
    ])
    service.store = SimpleNamespace(identity=SimpleNamespace(user_id=1))
    service.vaults._identity_store = service.store
    service.vaults.get_vault = AsyncMock(  # type: ignore[method-assign]
        return_value={"vault_id": "v-me", "kind": "personal", "scope": "user:1", "owner_user_id": 1})

    every = await service.vault_choices()
    for_team = await service.vault_choices(team="plain")

    assert [choice["vault_id"] for choice in every] == ["v-me", "v-team"]
    assert every[0]["label"] == "Mine[2K (your personal vault)" and every[1]["label"] == "Ops (team Ops crew)"
    assert [choice["vault_id"] for choice in for_team] == ["v-nocap"]
    assert for_team[0]["label"] == "Plain (team plain)"  # no display name: the slug


@pytest.mark.parametrize(("vault", "expected"), [
    ({"kind": "personal"}, None),
    ({"kind": "team", "my_role": "owner"}, OWN_SERVER_PERSONAL_VAULT_ONLY),
    ({"kind": "team", "my_role": "owner", "capabilities": "own_server_team_keys"}, OWN_SERVER_PERSONAL_VAULT_ONLY),
    ({"kind": "team", "my_role": "owner", "capabilities": ["item_usage"]}, OWN_SERVER_PERSONAL_VAULT_ONLY),
    ({"kind": "team", "my_role": "owner", "capabilities": ["own_server_team_keys"]}, None),
    ({"kind": "team", "my_role": "admin", "capabilities": ["own_server_team_keys"]}, None),
    ({"kind": "team", "my_role": "member", "capabilities": ["own_server_team_keys"]}, OWN_SERVER_VAULT_NOT_MANAGED),
    ({"kind": "team", "my_role": "viewer", "capabilities": ["own_server_team_keys"]}, OWN_SERVER_VAULT_NOT_MANAGED),
    ({"kind": "team", "capabilities": ["own_server_team_keys"]}, OWN_SERVER_VAULT_NOT_MANAGED),
])
def test_own_server_key_refusal_rule(vault, expected) -> None:
    assert VaultCommandService.own_server_key_refusal(vault) == expected


@pytest.mark.asyncio
async def test_own_server_key_refusal_for_reads_the_vault_fresh_and_propagates_failures() -> None:
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    service.vaults.get_vault = AsyncMock(return_value={"kind": "team", "my_role": "owner"})  # type: ignore[method-assign]
    assert await service.own_server_key_refusal_for(vault_id="v1") == OWN_SERVER_PERSONAL_VAULT_ONLY
    service.vaults.get_vault.assert_awaited_once_with("v1")
    service.vaults.get_vault = AsyncMock(side_effect=APIError(code="x", message="x", status=500))  # type: ignore[method-assign]
    with pytest.raises(APIError):
        await service.own_server_key_refusal_for(vault_id="v1")


@pytest.mark.asyncio
async def test_ssh_key_choices_name_keys_from_the_decrypted_item_and_keep_nothing_else() -> None:
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    service.list_items = AsyncMock(return_value={"data": [  # type: ignore[method-assign]
        {"item_id": "k1", "type": "ssh_key", "public_fingerprint": "SHA256:aaa"},
        {"item_id": "k2", "type": "ssh_key", "public_fingerprint": "SHA256:bbb"},
        {"item_id": "s1", "type": "secret", "public_fingerprint": None},
        {"item_id": "k3", "type": "ssh_key", "public_fingerprint": "SHA256:ccc", "deleted": True},
    ]})
    service.vaults = MagicMock()
    service.vaults.get_vault = AsyncMock(return_value={"vault_id": "v1"})
    service.items = MagicMock()
    service.items.get_item = AsyncMock(side_effect=lambda vault_id, item_id: {"item_id": item_id})
    payloads: list[dict] = []

    def read_item(_vault, item):
        if item["item_id"] == "k2":
            raise ValueError("cannot open")
        payload = {"name": "web1_ed25519", "private_key_openssh": "-----BEGIN OPENSSH PRIVATE KEY-----"}
        payloads.append(payload)
        return payload

    service.items.read_item = read_item

    choices = await service.ssh_key_choices(vault_id="v1")

    # A key that fails verification says so; it is not passed off as an unnamed one.
    assert choices == [
        {"item_id": "k2", "label": "SHA256:bbb (could not be verified)", "name": None, "fingerprint": "SHA256:bbb"},
        {"item_id": "k1", "label": "web1_ed25519 · SHA256:aaa", "name": "web1_ed25519", "fingerprint": "SHA256:aaa"},
    ]
    assert payloads == [{}]  # the decrypted item was emptied once its name was read


@pytest.mark.asyncio
async def test_team_and_shared_server_choices_are_labelled_and_sorted() -> None:
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    service.teams = MagicMock()
    service.teams.list_teams = AsyncMock(return_value=[
        {"slug": "zeta", "name": "Zeta"}, {"slug": "ops", "name": "ops"}, {"name": "no slug"},
    ])
    service.teams.list_shared_servers = AsyncMock(return_value=[
        {"id": "s2", "name": "web-2", "hostname": "198.51.100.2"}, {"id": "s1", "name": "db\x07"}, {"name": "no id"},
    ])

    assert await service.team_choices() == [
        {"slug": "ops", "label": "ops", "name": "ops"}, {"slug": "zeta", "label": "Zeta (zeta)", "name": "Zeta"}]
    assert await service.shared_server_choices(team="ops") == [
        {"server_id": "s1", "label": "db", "name": "db"},
        {"server_id": "s2", "label": "web-2 (198.51.100.2)", "name": "web-2"},
    ]


@pytest.mark.asyncio
async def test_a_named_key_shows_a_short_fingerprint_and_an_unnamed_one_the_full() -> None:
    long_print = "SHA256:" + "A" * 43
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    service.list_items = AsyncMock(return_value={"data": [  # type: ignore[method-assign]
        {"item_id": "k1", "type": "ssh_key", "public_fingerprint": long_print},
        {"item_id": "k2", "type": "ssh_key", "public_fingerprint": long_print},
    ]})
    service.vaults = MagicMock()
    service.vaults.get_vault = AsyncMock(return_value={})
    service.items = MagicMock()
    service.items.get_item = AsyncMock(side_effect=lambda vault_id, item_id: {"item_id": item_id})
    service.items.read_item = lambda _vault, item: {"name": "web1"} if item["item_id"] == "k1" else {}

    labels = {choice["item_id"]: choice["label"] for choice in await service.ssh_key_choices(vault_id="v1")}

    assert labels == {"k1": "web1 · SHA256:AAAAAAAAAAAA…", "k2": long_print}



@pytest.mark.asyncio
async def test_key_names_are_cached_per_revision_capped_and_unreachable_items_retried() -> None:
    rows = [{"item_id": f"k{index}", "type": "ssh_key", "public_fingerprint": f"SHA256:{index}", "revision": 1}
            for index in range(52)]
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    service.list_items = AsyncMock(return_value={"data": rows})  # type: ignore[method-assign]
    service.vaults = MagicMock()
    service.vaults.get_vault = AsyncMock(return_value={})
    service.items = MagicMock()
    fetched: list[str] = []

    async def get_item(_vault_id, item_id):
        fetched.append(item_id)
        if item_id == "k0":
            raise OSError("network")
        return {"item_id": item_id}

    service.items.get_item = get_item
    service.items.read_item = lambda _vault, item: {"name": f"name-{item['item_id']}"}

    first = {choice["item_id"]: choice["label"] for choice in await service.ssh_key_choices(vault_id="v1")}
    assert len(fetched) == 50  # only the first 50 are opened for names
    assert first["k0"] == "SHA256:0"  # unreachable: by fingerprint, not marked unverified
    assert first["k1"] == "name-k1 · SHA256:1" and first["k51"] == "SHA256:51"

    fetched.clear()
    await service.ssh_key_choices(vault_id="v1")
    assert fetched == ["k0"]  # the rest came from the cache; the unreachable one is tried again

    rows[1]["revision"] = 2
    fetched.clear()
    await service.ssh_key_choices(vault_id="v1")
    assert sorted(fetched) == ["k0", "k1"]  # a new revision is read again


@pytest.mark.asyncio
async def test_a_verification_failure_is_not_remembered() -> None:
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    service.list_items = AsyncMock(return_value={"data": [  # type: ignore[method-assign]
        {"item_id": "k1", "type": "ssh_key", "public_fingerprint": "SHA256:aaa", "revision": 1},
    ]})
    service.vaults = MagicMock()
    service.vaults.get_vault = AsyncMock(return_value={})
    service.items = MagicMock()
    service.items.get_item = AsyncMock(side_effect=lambda vault_id, item_id: {"item_id": item_id})
    granted = {"yet": False}

    def read_item(_vault, _item):
        if not granted["yet"]:
            raise ValueError("no grant for this vault version yet")
        return {"name": "web1"}

    service.items.read_item = read_item

    assert (await service.ssh_key_choices(vault_id="v1"))[0]["label"] == "SHA256:aaa (could not be verified)"
    granted["yet"] = True  # the grant arrived
    assert (await service.ssh_key_choices(vault_id="v1"))[0]["label"] == "web1 · SHA256:aaa"


# ---------------------------------------------------------------------------
# A computer that lost its key file is told so (and sent to Recover)
# ---------------------------------------------------------------------------

_FILE_KEY = "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA="


def _custody_service(tmp_path, *, user_id: int = 1) -> tuple[VaultCommandService, IdentityStore]:
    store = IdentityStore(tmp_path / "vault_keys.json", environment_key=_FILE_KEY)
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=user_id), _config(), store=store)
    service.state = VaultLocalState(tmp_path / "state.json")
    return service, store


def test_unlocking_here_remembers_this_computer_and_a_deleted_key_file_is_noticed(tmp_path) -> None:
    writer = IdentityStore(tmp_path / "vault_keys.json", environment_key=_FILE_KEY)
    writer.create(identity_id="11111111-1111-4111-8111-111111111111", user_id=1)
    writer.save()
    service, _store = _custody_service(tmp_path)

    assert service.unlock_existing_identity() is True
    marker = service.state.load()["local_custody"]
    assert marker["user_id"] == 1 and marker["identity_id"] == "11111111-1111-4111-8111-111111111111"
    assert set(marker) == {"user_id", "identity_id", "device_id"}  # public ids only
    assert service.local_custody_missing() is False

    (tmp_path / "vault_keys.json").unlink()
    fresh, _ = _custody_service(tmp_path)
    assert fresh.local_custody_missing() is True


def test_another_accounts_marker_is_not_this_accounts_missing_key(tmp_path) -> None:
    service, _store = _custody_service(tmp_path, user_id=2)
    service.state.update(lambda state: state.update({"local_custody": {"user_id": 1, "identity_id": "i", "device_id": "d"}}))

    assert service.local_custody_missing() is False


def test_installs_from_before_the_marker_are_recognised_by_their_vault_heads(tmp_path) -> None:
    service, _store = _custody_service(tmp_path)
    assert service.local_custody_missing() is False  # a computer that never used a vault

    service.state.update(lambda state: state.update({"vault_heads": {"v-1": {"version": 1, "hash": "h"}}}))
    assert service.local_custody_missing() is True


@pytest.mark.asyncio
async def test_status_reports_missing_custody_only_without_a_local_identity(tmp_path) -> None:
    service, _store = _custody_service(tmp_path)
    service.identity = MagicMock()
    service.identity.status = AsyncMock(return_value={"identity": {"identity_id": "x"}})
    service.state.update(lambda state: state.update({"local_custody": {"user_id": 1, "identity_id": "x", "device_id": "d"}}))

    assert (await service.status())["custody_missing"] is True

    writer = IdentityStore(tmp_path / "vault_keys.json", environment_key=_FILE_KEY)
    writer.create(identity_id="11111111-1111-4111-8111-111111111111", user_id=1)
    writer.save()
    assert (await service.status())["custody_missing"] is False


def test_an_unwritable_state_file_never_blocks_unlocking(tmp_path) -> None:
    writer = IdentityStore(tmp_path / "vault_keys.json", environment_key=_FILE_KEY)
    writer.create(identity_id="11111111-1111-4111-8111-111111111111", user_id=1)
    writer.save()
    service, _store = _custody_service(tmp_path)
    service.state = MagicMock()
    service.state.load.side_effect = LocalStateError("unreadable")

    assert service.unlock_existing_identity() is True


@only_off("this fake service offers no format 2, so no computer can be added")
@pytest.mark.asyncio
async def test_add_device_names_this_computer_and_cancel_withdraws_the_request(monkeypatch) -> None:
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    service.store.check_can_keep_key = lambda _user_id: None  # this computer can keep a key
    monkeypatch.setattr("servonaut.services.vault.command_service.platform_module.node", lambda: "workstation")
    identity = MagicMock()
    identity.begin_pending_device.return_value = SimpleNamespace(device=SimpleNamespace(device_id="dev-1"))
    identity.register_pending_device = AsyncMock(return_value={
        "identity": {"identity_id": "x"},
        "approval": {"state": "pending", "expires_at": "2999-01-01T00:00:00+00:00"},
    })
    service.identity = identity

    assert service.default_device_name() == "workstation"
    await service.add_device(device_name=None, platform=None)
    assert identity.register_pending_device.await_args.kwargs["name"] == "workstation"

    identity.withdraw_pending_device = AsyncMock()
    await service.cancel_pending_device()
    identity.withdraw_pending_device.assert_awaited_once_with()

    # Unreachable service: the keys are destroyed anyway (by the withdrawal itself).
    identity.withdraw_pending_device = AsyncMock(side_effect=OSError("offline"))
    await service.cancel_pending_device()


@pytest.mark.asyncio
async def test_a_failed_recover_withdraws_its_device_and_leaves_no_keys() -> None:
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    service.store.check_can_keep_key = lambda _user_id: None  # this computer can keep a key
    identity = MagicMock()
    identity.register_pending_device = AsyncMock(return_value={"identity": {"identity_id": "x"}})
    identity.fetch_recovery_wrap = AsyncMock(return_value={"blob": "AAAA"})
    identity.activate_with_recovery = AsyncMock(side_effect=RuntimeError("Recovery bundle could not be verified"))
    identity.withdraw_pending_device = AsyncMock()
    service.identity = identity

    with pytest.raises(RuntimeError, match="could not be verified"):
        await service.recover(recovery_key=_WELL_FORMED_KEY, device_name=None, platform=None)

    identity.withdraw_pending_device.assert_awaited_once_with()


# A key that passes the format and checksum check; it opens no bundle here.
_WELL_FORMED_KEY = crypto.format_recovery_key(b"r" * 32)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("typed", "expected"),
    [
        (_WELL_FORMED_KEY[:-1] + ("0" if _WELL_FORMED_KEY[-1] != "0" else "1"), "has a typo"),
        (_WELL_FORMED_KEY[:-6], "has a typo"),  # a group short
        ("CEXNB-JZST3-XG7BP", "is not a recovery key"),
        ("", "is not a recovery key"),
        # Typed another way it is read as meant, and a typo in it is still refused here.
        (" " + _WELL_FORMED_KEY[:-6].replace("-", " \u2013 ") + " ", "has a typo"),
    ],
    ids=["one-wrong-character", "group-missing", "no-prefix", "empty", "typed-another-way"],
)
async def test_a_mistyped_key_is_refused_before_a_device_is_registered(typed: str, expected: str) -> None:
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    identity = MagicMock()
    identity.register_pending_device = AsyncMock()
    service.identity = identity

    with pytest.raises(VaultUserError, match=expected) as raised:
        await service.recover(recovery_key=typed, device_name=None, platform=None)

    identity.begin_pending_device.assert_not_called()
    identity.register_pending_device.assert_not_awaited()
    assert vault_failure_reason(raised.value) == str(raised.value)  # shown as written


@pytest.mark.asyncio
async def test_a_valid_key_of_another_identity_says_so_and_withdraws_the_device() -> None:
    from servonaut.services.vault.identity_client import RecoveryKeyMismatchError

    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    service.store.check_can_keep_key = lambda _user_id: None  # this computer can keep a key
    identity = MagicMock()
    identity.register_pending_device = AsyncMock(return_value={"identity": {"identity_id": "x"}})
    identity.fetch_recovery_wrap = AsyncMock(return_value={"blob": "AAAA"})
    identity.activate_with_recovery = AsyncMock(side_effect=RecoveryKeyMismatchError("no"))
    identity.withdraw_pending_device = AsyncMock()
    service.identity = identity

    with pytest.raises(VaultUserError, match="does not unlock your current vault identity"):
        await service.recover(recovery_key=_WELL_FORMED_KEY, device_name=None, platform=None)

    identity.withdraw_pending_device.assert_awaited_once_with()


@pytest.mark.asyncio
async def test_relay_hints_are_quiet_on_a_computer_without_an_unlocked_identity() -> None:
    """A recovering computer gets the hint for its own registration: nothing to refresh, nothing to log."""
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    service.identity._api = MagicMock(request_signed=AsyncMock())
    assert service.store.identity is None

    await service.handle_event({"type": "vault.device_pending", "data": {"device_id": "d-1"}})

    service.identity._api.request_signed.assert_not_awaited()


def test_an_undecodable_state_file_never_blocks_unlocking(tmp_path) -> None:
    writer = IdentityStore(tmp_path / "vault_keys.json", environment_key=_FILE_KEY)
    writer.create(identity_id="11111111-1111-4111-8111-111111111111", user_id=1)
    writer.save()
    service, _store = _custody_service(tmp_path)
    (tmp_path / "state.json").write_bytes(b"\xff\xfe not utf-8")
    (tmp_path / "state.json").chmod(0o600)

    assert service.unlock_existing_identity() is True
    assert service.local_custody_missing() is False


def test_without_the_account_id_no_marker_is_taken_as_this_accounts(tmp_path) -> None:
    service, _store = _custody_service(tmp_path, user_id=None)  # type: ignore[arg-type]
    service.state.update(lambda state: state.update({"local_custody": {"user_id": 1, "identity_id": "i", "device_id": "d"}}))

    assert service.local_custody_missing() is False


@pytest.mark.asyncio
async def test_a_failing_marker_write_never_undoes_a_confirmed_reset() -> None:
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    local = SimpleNamespace(fingerprint="fp-new", device=SimpleNamespace(device_id="dev-new"))
    identity = MagicMock()
    identity.status = AsyncMock(return_value={"identity": {"identity_id": "new"}})
    identity.finish_confirmed_reset.return_value = local
    service.identity = identity
    replacement = SimpleNamespace(identity_id="new", user_id=1)
    from servonaut.services.vault.command_service import PendingIdentityReset
    service._pending_identity_reset = PendingIdentityReset(replacement, "2999-01-01T00:00:00+00:00")
    service._remember_local_custody = MagicMock(side_effect=UnicodeDecodeError("utf-8", b"", 0, 1, "bad"))  # type: ignore[method-assign]

    with pytest.raises(UnicodeDecodeError):
        await service.poll_reset_identity()
    identity.discard_reset_replacement.assert_not_called()


def _unlocked_service(tmp_path, api):
    store = IdentityStore(
        tmp_path / "vault_keys.json",
        environment_key="MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA=",
    )
    store.create(identity_id="11111111-1111-4111-8111-111111111111", user_id=1)
    service = VaultCommandService(api, SimpleNamespace(user_id=1), _config(), store=store)
    service._resolve_ca_ssh = AsyncMock(return_value=None)  # type: ignore[method-assign]
    return service


@pytest.mark.asyncio
async def test_an_aws_row_without_a_provider_looks_up_its_binding_as_aws(tmp_path) -> None:
    # AWS inventory rows carry no provider key. With an unlocked vault the
    # binding lookup used to fail validation, so every AWS connect failed
    # closed instead of falling back to Bitwarden and local keys.
    api = _Api({})
    paths: list[str] = []

    async def request_signed(method, path, **_kwargs):
        paths.append(path)
        raise APIError(code="not_found", message="none", status=404)

    api.request_signed = request_signed
    service = _unlocked_service(tmp_path, api)

    lease = await service.resolve_ssh({"id": "i-0abc", "name": "web-1", "public_ip": "198.51.100.7"})

    assert lease is None  # no binding: the resolver's other tiers continue
    assert paths == ["/api/v1/me/instances/aws/i-0abc/credential-binding"]


@pytest.mark.asyncio
async def test_a_bound_server_whose_address_moved_says_so(tmp_path) -> None:
    from servonaut.services.vault.bindings import BindingDestinationChangedError
    from servonaut.services.vault.errors import SERVER_MOVED_SINCE_BINDING

    service = _unlocked_service(tmp_path, _Api({}))
    binding = {"source": "servonaut_vault", "vault_id": "v", "vault_item_id": "i", "hostname": "198.51.100.7", "port": 22}
    service._credential_binding = AsyncMock(return_value=(binding, "instance:aws:i-0abc"))  # type: ignore[method-assign]
    service.vaults = MagicMock()
    service.vaults.get_vault = AsyncMock(return_value={"vault_id": "v"})
    service.bindings = MagicMock()
    service.bindings.verify_binding.side_effect = BindingDestinationChangedError("moved")

    with pytest.raises(VaultUserError) as raised:
        await service.resolve_ssh({"id": "i-0abc", "public_ip": "203.0.113.9"})

    assert str(raised.value) == SERVER_MOVED_SINCE_BINDING
    # The SSH resolver's wrapper shows the reason, not its own class name.
    from servonaut.services.ssh_ref_resolver import VaultResolutionError

    wrapped = VaultResolutionError("Native Vault SSH credential could not be verified")
    wrapped.__cause__ = raised.value
    assert vault_failure_reason(wrapped) == SERVER_MOVED_SINCE_BINDING


@pytest.mark.asyncio
async def test_rebinding_a_server_whose_address_moved_replaces_the_old_destination() -> None:
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    service.vaults = MagicMock()
    service.vaults.get_vault = AsyncMock(return_value={"scope": "user:1", "kind": "personal"})
    service.items = MagicMock()
    service.items.get_item = AsyncMock(return_value={"type": "ssh_key"})
    service.items.read_item = MagicMock(return_value={"public_fingerprint": "SHA256:fixture"})
    service.bindings = MagicMock()
    service.bindings.verify_binding.return_value = {"binding_revision": 2}
    service.bindings.build_binding.side_effect = lambda **kwargs: kwargs
    service.bindings.put_personal_binding = AsyncMock(return_value={"valid": True})
    old = {"hostname": "198.51.100.7", "port": 22, "binding_revision": 2}
    service._personal_binding = AsyncMock(return_value=(old, "instance:aws:i-0abc"))  # type: ignore[method-assign]

    await service.bind_personal(
        vault_id="11111111-1111-4111-8111-111111111111", item_id="22222222-2222-4222-8222-222222222222",
        provider="aws", instance_id="i-0abc", hostname="203.0.113.9", port=22, login="ubuntu",
        host_keys=["ssh-ed25519 AAAA"],
    )

    # The old binding is verified as it was signed, then replaced by the new address.
    checked = service.bindings.verify_binding.call_args.kwargs
    assert (checked["hostname"], checked["port"]) == ("198.51.100.7", 22)
    built = service.bindings.build_binding.call_args.kwargs
    assert (built["hostname"], built["binding_revision"]) == ("203.0.113.9", 3)


@pytest.mark.asyncio
async def test_bind_personal_can_refuse_to_replace_an_existing_key() -> None:
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    service.vaults = MagicMock()
    service.vaults.get_vault = AsyncMock(return_value={"scope": "user:1", "kind": "personal"})
    service.items = MagicMock()
    service.items.get_item = AsyncMock(return_value={"type": "ssh_key"})
    service.items.read_item = MagicMock(return_value={"public_fingerprint": "SHA256:fixture"})
    service.bindings = MagicMock()
    service.bindings.put_personal_binding = AsyncMock()
    service._personal_binding = AsyncMock(return_value=({"binding_revision": 1}, "instance:aws:i-0abc"))  # type: ignore[method-assign]

    with pytest.raises(VaultUserError, match="already has a vault key"):
        await service.bind_personal(
            vault_id="11111111-1111-4111-8111-111111111111", item_id="22222222-2222-4222-8222-222222222222",
            provider="aws", instance_id="i-0abc", hostname="198.51.100.7", port=22, login="ubuntu",
            host_keys=["ssh-ed25519 AAAA"], replace_existing=False,
        )
    service.bindings.put_personal_binding.assert_not_awaited()


@pytest.mark.asyncio
async def test_bind_team_can_refuse_to_replace_an_existing_key() -> None:
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    service.teams = MagicMock()
    service.teams.list_shared_servers = AsyncMock(return_value=[{
        "id": "s-1",
        "name": "shared-1",
        "hostname": "198.51.100.7",
        "port": 22,
        "login_user": "ubuntu",
        "credential_binding": {"source": "servonaut_vault", "valid": True},
    }])
    service.bindings = MagicMock()
    service.bindings.put_team_binding = AsyncMock()

    with pytest.raises(VaultUserError, match="already has a team key: left alone"):
        await service.bind(
            vault_id="11111111-1111-4111-8111-111111111111",
            item_id="22222222-2222-4222-8222-222222222222",
            server="s-1",
            team="ops",
            login="ubuntu",
            pin_host_key=False,
            host_keys=["ssh-ed25519 AAAA"],
            replace_existing=False,
        )
    service.bindings.put_team_binding.assert_not_awaited()



def test_ssh_destination_is_where_the_connection_rule_sends_ssh() -> None:
    rules = MagicMock()
    rules.resolve_profile.side_effect = lambda row: SimpleNamespace(bastion_host="b") if row["id"] == "i-behind" else None
    rules.get_target_host.side_effect = lambda row, profile: row["private_ip"] if profile else row["public_ip"]
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config(), connection_service=rules)

    direct = {"id": "i-direct", "public_ip": "198.51.100.7", "private_ip": "10.0.0.7"}
    behind = {"id": "i-behind", "public_ip": "198.51.100.8", "private_ip": "10.0.0.8"}
    shared = {"id": "s1", "hostname": "web.example.test", "port": 2222, "public_ip": "198.51.100.9"}

    assert service.ssh_destination(direct) == ("198.51.100.7", 22)
    assert service.ssh_destination(behind) == ("10.0.0.8", 22)
    # A named host (team server, custom server) is used as named.
    assert service.ssh_destination(shared) == ("web.example.test", 2222)


@pytest.mark.asyncio
async def test_ssh_key_choices_can_name_every_key() -> None:
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    rows = [{"item_id": f"k{index:03d}", "type": "ssh_key", "public_fingerprint": f"SHA256:{index}"} for index in range(60)]
    service.list_items = AsyncMock(return_value={"data": rows})  # type: ignore[method-assign]
    service.vaults = MagicMock()
    service.vaults.get_vault = AsyncMock(return_value={"vault_id": "v1"})
    service.items = MagicMock()
    service.items.get_item = AsyncMock(side_effect=lambda vault_id, item_id: {"item_id": item_id})
    service.items.read_item = lambda _vault, item: {"name": f"key-{item['item_id']}"}

    capped = await service.ssh_key_choices(vault_id="v1")
    every = await service.ssh_key_choices(vault_id="v1", name_limit=None)

    assert sum(choice["name"] is not None for choice in capped) == 50
    assert all(choice["name"] == f"key-{choice['item_id']}" for choice in every)


def test_ssh_login_is_the_one_ssh_would_use() -> None:
    rules = MagicMock()
    rules.resolve_profile.side_effect = lambda row: SimpleNamespace(username="deploy", bastion_host=None) if row["id"] == "i-rule" else None
    rules.get_target_host.return_value = "198.51.100.7"
    rules.get_proxy_args.return_value = []
    rules.get_extra_options.return_value = []
    keys = MagicMock()
    keys.get_key_path.return_value = None
    config = _config()
    config.default_username = "ec2-user"
    service = VaultCommandService(
        _Api({}), SimpleNamespace(user_id=1), config, connection_service=rules, ssh_service=keys,
    )

    assert service.ssh_login({"id": "i-plain"}) == "ec2-user"  # the default username
    assert service.ssh_login({"id": "i-rule"}) == "deploy"  # a connection rule's username
    assert service.ssh_login({"id": "i-own", "username": "admin"}) == "admin"  # the server's own
    assert VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config()).ssh_login({"id": "i-1"}) is None
    # And where each comes from.
    assert service.ssh_login_source({"id": "i-plain"}) == ("ec2-user", "default username")
    assert service.ssh_login_source({"id": "i-rule"}) == ("deploy", "connection rule")
    assert service.ssh_login_source({"id": "i-own", "username": "admin"}) == ("admin", "server")
    assert VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config()).ssh_login_source(
        {"id": "i-1"}
    ) == (None, None)


@pytest.mark.asyncio
async def test_a_host_key_visit_uses_the_login_and_the_connect_timeout(monkeypatch) -> None:
    from servonaut.config.schema import SSHConfig
    from servonaut.services import host_key_recording

    seen = []

    async def visit(instance, connection, ssh, login, *, timeout):
        seen.append((instance["id"], connection, ssh, login, timeout))
        return None

    monkeypatch.setattr(host_key_recording, "visit_for_host_key", visit)
    rules = MagicMock()
    rules.resolve_profile.return_value = None
    rules.get_target_host.return_value = "198.51.100.7"
    rules.get_proxy_args.return_value = []
    rules.get_extra_options.return_value = []
    keys = MagicMock()
    keys.get_key_path.return_value = None
    config = _config()
    config.default_username = "ec2-user"
    config.ssh = SSHConfig(connect_timeout=4)
    service = VaultCommandService(
        _Api({}), SimpleNamespace(user_id=1), config, connection_service=rules, ssh_service=keys,
    )

    assert await service.visit_for_host_key({"id": "i-1"}, login="ubuntu") is None
    assert await service.visit_for_host_key({"id": "i-2"}) is None  # the login SSH would use
    assert seen == [("i-1", rules, keys, "ubuntu", 12.0), ("i-2", rules, keys, "ec2-user", 12.0)]

    bare = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    assert await bare.visit_for_host_key({"id": "i-1"}) == "Servonaut cannot open SSH connections here."
    assert bare.records_new_host_keys() is False


@pytest.mark.asyncio
async def test_a_relay_target_names_the_team_and_the_callers_role_in_it() -> None:
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    service.teams = MagicMock()
    service.teams.list_teams = AsyncMock(return_value=[
        {"id": 7, "slug": "ops", "name": "Ops", "role": "viewer"},
    ])
    service.teams.list_shared_servers = AsyncMock(return_value=[{"id": "srv-1", "name": "web-1"}])

    target = await service.resolve_relay_target("web-1")

    assert target == {
        "id": "srv-1", "name": "web-1", "is_shared": True, "team_slug": "ops",
        "team_id": "7", "team_name": "Ops", "team_role": "viewer",
    }


@pytest.mark.asyncio
async def test_a_relay_target_can_be_named_through_its_team() -> None:
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    service.teams = MagicMock()
    service.teams.list_teams = AsyncMock(return_value=[
        {"id": 7, "slug": "ops", "name": "Ops", "role": "member"},
        {"id": 8, "slug": "dev", "name": "Dev", "role": "member"},
    ])
    service.teams.list_shared_servers = AsyncMock(return_value=[{"id": "srv-1", "name": "web-1"}])

    # The reference list_instances gives it: only that team's copy matches.
    target = await service.resolve_relay_target("ops/web-1")

    assert (target["id"], target["team_slug"]) == ("srv-1", "ops")
    assert await service.resolve_relay_target("qa/web-1") is None


# ---------------------------------------------------------------------------
# Whose vault key an own server connects with (team agent rules)
# ---------------------------------------------------------------------------


def _team_key_service(tmp_path, binding, vault=None) -> VaultCommandService:
    store = IdentityStore(
        tmp_path / "vault_keys.json",
        environment_key="MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA=",
    )
    store.create(identity_id="11111111-1111-4111-8111-111111111111", user_id=1)
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config(), store=store)
    service._personal_binding = AsyncMock(return_value=(binding, "instance:aws:i-1"))  # type: ignore[method-assign]
    service.vaults.get_vault = AsyncMock(return_value=vault or {})  # type: ignore[method-assign]
    return service


_OWN_SERVER = {"provider": "aws", "id": "i-1", "public_ip": "192.0.2.10"}
_NATIVE = {"source": "servonaut_vault", "vault_id": "22222222-2222-4222-8222-222222222222"}


@pytest.mark.asyncio
async def test_an_own_server_bound_to_a_team_vault_key_names_that_team(tmp_path) -> None:
    service = _team_key_service(tmp_path, _NATIVE, {"kind": "team", "team": {"slug": "ops-team"}})

    assert await service.credential_team(_OWN_SERVER) == "ops-team"
    service.vaults.get_vault.assert_awaited_once_with(_NATIVE["vault_id"])


@pytest.mark.asyncio
@pytest.mark.parametrize("vault", [{"kind": "team"}, {}, {"kind": "shared"}])
async def test_a_vault_that_is_not_personal_and_names_no_team_is_still_a_teams(tmp_path, vault) -> None:
    service = _team_key_service(tmp_path, _NATIVE, vault)

    assert await service.credential_team(_OWN_SERVER) == ""


@pytest.mark.asyncio
@pytest.mark.parametrize("binding", [None, {"source": "bitwarden_pm"}])
async def test_an_own_server_without_a_native_binding_has_no_team_key(tmp_path, binding) -> None:
    service = _team_key_service(tmp_path, binding)

    assert await service.credential_team(_OWN_SERVER) is None
    service.vaults.get_vault.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_personal_vault_key_is_no_teams(tmp_path) -> None:
    service = _team_key_service(tmp_path, _NATIVE, {"kind": "personal"})

    assert await service.credential_team(_OWN_SERVER) is None


@pytest.mark.asyncio
async def test_a_shared_server_is_left_to_its_teams_rules(tmp_path) -> None:
    service = _team_key_service(tmp_path, _NATIVE, {"kind": "team", "team": {"slug": "ops-team"}})

    assert await service.credential_team({**_OWN_SERVER, "is_shared": True}) is None
    service._personal_binding.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_locked_vault_connects_with_no_vault_key(tmp_path) -> None:
    store = IdentityStore(
        tmp_path / "vault_keys.json",
        environment_key="MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA=",
    )
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config(), store=store)
    service._personal_binding = AsyncMock()  # type: ignore[method-assign]

    assert await service.credential_team(_OWN_SERVER) is None
    service._personal_binding.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_binding_without_a_vault_cannot_be_taken_for_a_personal_key(tmp_path) -> None:
    service = _team_key_service(tmp_path, {"source": "servonaut_vault"})

    with pytest.raises(VaultStateError, match="malformed"):
        await service.credential_team(_OWN_SERVER)


def test_the_vault_says_whether_it_is_unlocked(tmp_path) -> None:
    store = IdentityStore(
        tmp_path / "vault_keys.json",
        environment_key="MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA=",
    )
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config(), store=store)
    assert service.is_unlocked is False

    store.create(identity_id="11111111-1111-4111-8111-111111111111", user_id=1)
    assert service.is_unlocked is True


def _personal_bind_service(put_personal_binding) -> VaultCommandService:
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    service.vaults.get_vault = AsyncMock(return_value={"scope": "user:1", "kind": "personal"})  # type: ignore[method-assign]
    service.items.get_item = AsyncMock(return_value={"item_id": "i"})  # type: ignore[method-assign]
    service.items.read_item = MagicMock(return_value={"public_fingerprint": "SHA256:abc"})  # type: ignore[method-assign]
    service._personal_binding = AsyncMock(return_value=(None, "unused"))  # type: ignore[method-assign]
    service.bindings._validate_host_keys = MagicMock()  # type: ignore[method-assign]
    service.bindings.build_binding = MagicMock(side_effect=lambda **kwargs: kwargs)  # type: ignore[method-assign]
    service.bindings.put_personal_binding = put_personal_binding  # type: ignore[method-assign]
    return service


async def _bind_web_1(service: VaultCommandService):
    return await service.bind_personal(
        vault_id="11111111-1111-4111-8111-111111111111", item_id="22222222-2222-4222-8222-222222222222",
        provider="aws", instance_id="i-1", hostname="192.0.2.10", port=22, login="deploy",
        host_keys=["ssh-ed25519 AAAA"],
    )


@pytest.mark.asyncio
async def test_binding_an_own_server_changes_the_binding_generation(tmp_path) -> None:
    service = _personal_bind_service(AsyncMock(return_value={"ok": True}))
    before = service.binding_generation

    assert await _bind_web_1(service) == {"ok": True}
    assert service.binding_generation != before


@pytest.mark.asyncio
async def test_a_binding_that_fails_leaves_the_generation(tmp_path) -> None:
    service = _personal_bind_service(AsyncMock(side_effect=APIError(code="x", message="x", status=500)))
    before = service.binding_generation

    with pytest.raises(APIError):
        await _bind_web_1(service)
    assert service.binding_generation == before


_OTHER_VAULT_ID = "33333333-3333-4333-8333-333333333333"


def _replacing_service(put, existing_vault_id: str):
    """bind_personal on a server whose binding names *existing_vault_id*, not the new key's vault."""
    service = _personal_bind_service(put)
    existing = {"vault_id": existing_vault_id, "binding_revision": 4, "hostname": "192.0.2.10", "port": 22}
    service._personal_binding = AsyncMock(return_value=(existing, "instance:aws:i-1"))  # type: ignore[method-assign]
    new_vault = {"scope": "team:1", "kind": "team", "my_role": "owner", "capabilities": ["own_server_team_keys"]}
    old_vault = {"scope": "user:1", "kind": "personal"}
    service.vaults.get_vault = AsyncMock(  # type: ignore[method-assign]
        side_effect=lambda vault_id: old_vault if vault_id == existing_vault_id else new_vault,
    )
    service.bindings.verify_binding = MagicMock(return_value={"binding_revision": 4})  # type: ignore[method-assign]
    return service, old_vault


@pytest.mark.asyncio
async def test_replacing_a_binding_from_another_vault_verifies_it_against_that_vault() -> None:
    put = AsyncMock(return_value={"ok": True})
    service, old_vault = _replacing_service(put, _OTHER_VAULT_ID)

    assert await _bind_web_1(service) == {"ok": True}

    service.vaults.get_vault.assert_any_await(_OTHER_VAULT_ID)
    assert service.bindings.verify_binding.call_args.args[1] is old_vault
    sent = put.await_args.args[2]
    assert sent["binding_revision"] == 5
    assert sent["vault_id"] == "11111111-1111-4111-8111-111111111111"


@pytest.mark.asyncio
async def test_an_existing_binding_with_a_malformed_vault_is_not_replaced() -> None:
    put = AsyncMock()
    service, _old_vault = _replacing_service(put, "../not-a-vault")

    with pytest.raises(ValueError):
        await _bind_web_1(service)
    put.assert_not_awaited()
    service.bindings.verify_binding.assert_not_called()


@pytest.mark.asyncio
async def test_an_unreadable_vault_of_the_existing_binding_stops_the_bind() -> None:
    put = AsyncMock()
    service, _old_vault = _replacing_service(put, _OTHER_VAULT_ID)
    refused = APIError(code="forbidden", message="forbidden", status=403)
    new_vault = {"scope": "team:1", "kind": "team", "my_role": "owner", "capabilities": ["own_server_team_keys"]}

    async def get_vault(vault_id):
        if vault_id == _OTHER_VAULT_ID:
            raise refused
        return new_vault

    service.vaults.get_vault = get_vault  # type: ignore[method-assign]

    with pytest.raises(APIError) as raised:
        await _bind_web_1(service)
    assert raised.value is refused
    put.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(("vault", "text"), [
    ({"scope": "team:1", "kind": "team", "my_role": "owner"}, OWN_SERVER_PERSONAL_VAULT_ONLY),
    ({"scope": "team:1", "kind": "team", "my_role": "member", "capabilities": ["own_server_team_keys"]},
     OWN_SERVER_VAULT_NOT_MANAGED),
])
async def test_bind_personal_refuses_a_team_vault_that_does_not_qualify_before_sending(vault, text) -> None:
    put = AsyncMock()
    service = _personal_bind_service(put)
    service.vaults.get_vault = AsyncMock(return_value=vault)  # type: ignore[method-assign]

    with pytest.raises(VaultUserError) as raised:
        await _bind_web_1(service)

    assert str(raised.value) == text
    service.items.get_item.assert_not_awaited()
    put.assert_not_awaited()


@pytest.mark.asyncio
async def test_bind_personal_accepts_a_team_vault_the_user_administers() -> None:
    put = AsyncMock(return_value={"ok": True})
    service = _personal_bind_service(put)
    service.vaults.get_vault = AsyncMock(return_value={  # type: ignore[method-assign]
        "scope": "team:1", "kind": "team", "my_role": "admin", "capabilities": ["own_server_team_keys"],
    })

    assert await _bind_web_1(service) == {"ok": True}
    put.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize(("vault", "text"), [
    ({"scope": "user:1", "kind": "personal"}, OWN_SERVER_KEY_REFUSED),
    ({"scope": "team:1", "kind": "team", "my_role": "admin", "capabilities": ["own_server_team_keys"]},
     OWN_SERVER_TEAM_KEY_REFUSED),
])
async def test_bind_personal_maps_a_wire_item_mismatch_to_client_text(vault, text) -> None:
    server_text = "server wording that must not be shown"
    service = _personal_bind_service(
        AsyncMock(side_effect=APIError(code="item_mismatch", message=server_text, status=422)),
    )
    service.vaults.get_vault = AsyncMock(return_value=vault)  # type: ignore[method-assign]
    service._forget_personal_binding = MagicMock()  # type: ignore[method-assign]

    with pytest.raises(VaultUserError) as raised:
        await _bind_web_1(service)

    assert str(raised.value) == text
    assert server_text not in str(raised.value)
    service._forget_personal_binding.assert_called_once_with("aws", "i-1")


# --- Device platform: a Mac is "macos" to the vault service, never "darwin" ---

_ENV_KEY = "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA="


@pytest.fixture
def on_a_mac(monkeypatch):
    """Report this computer as a Mac, both ways Python can be asked."""
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(platform, "system", lambda: "Darwin")


class _SignedApi(_Api):
    """Records the signed requests the real identity client sends."""

    def __init__(self, response: dict[str, object]) -> None:
        super().__init__({})
        self.response = response
        self.signed: list[tuple[str, str, object]] = []

    async def request_signed(self, method: str, path: str, **kwargs: object) -> dict[str, object]:
        self.signed.append((method, path, kwargs.get("json")))
        return self.response


@pytest.mark.parametrize(
    ("sys_platform", "expected"),
    [("linux", "linux"), ("darwin", "macos"), ("win32", "windows"), ("freebsd14", "other")],
)
def test_device_platform_is_a_name_the_vault_service_accepts(monkeypatch, sys_platform, expected) -> None:
    monkeypatch.setattr(sys, "platform", sys_platform)

    assert device_platform() == expected
    assert expected in DEVICE_PLATFORMS


@pytest.mark.asyncio
async def test_setup_on_a_mac_enrols_the_device_as_macos(tmp_path, on_a_mac) -> None:
    api = _SignedApi({"confirmation": {"state": "pending"}})
    store = IdentityStore(tmp_path / "vault" / "vault_keys.json", environment_key=_ENV_KEY)
    service = VaultCommandService(api, SimpleNamespace(user_id=1), _config(), store=store)
    service.identity.status = AsyncMock(return_value={"identity": None})  # type: ignore[method-assign]

    await service.setup(device_name="mac", platform=None, recovery_confirmation=lambda _key: True)

    [(method, path, body)] = api.signed
    assert (method, path) == ("POST", "/api/v1/vault/identity")
    assert body["device"]["platform"] == "macos"  # type: ignore[index]
    assert store.identity is not None


@only_off("this fake service offers no format 2, so no computer can be added")
@pytest.mark.asyncio
async def test_add_device_on_a_mac_registers_the_device_as_macos(tmp_path, on_a_mac) -> None:
    expiry = (datetime_module.datetime.now(datetime_module.timezone.utc) + datetime_module.timedelta(minutes=5)).isoformat()
    api = _SignedApi({
        "identity": {"identity_id": "11111111-1111-4111-8111-111111111111"},
        "approval": {"state": "pending", "expires_at": expiry},
    })
    store = IdentityStore(tmp_path / "vault" / "vault_keys.json", environment_key=_ENV_KEY)
    service = VaultCommandService(api, SimpleNamespace(user_id=1), _config(), store=store)

    await service.add_device(device_name="mac", platform=None)

    [(method, path, body)] = api.signed
    assert (method, path) == ("POST", "/api/v1/vault/devices")
    assert body["platform"] == "macos"  # type: ignore[index]


@pytest.mark.asyncio
async def test_recover_on_a_mac_registers_the_device_as_macos(tmp_path, on_a_mac) -> None:
    store = IdentityStore(tmp_path / "vault" / "vault_keys.json", environment_key=_ENV_KEY)
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config(), store=store)
    identity = MagicMock()
    identity.register_pending_device = AsyncMock(return_value={"identity": {"identity_id": "i"}})
    identity.fetch_recovery_wrap = AsyncMock(return_value={})
    identity.activate_with_recovery = AsyncMock(return_value={"device": {}})
    service.identity = identity

    await service.recover(
        recovery_key=crypto.format_recovery_key(bytes(32)), device_name="mac", platform=None,
    )

    assert identity.register_pending_device.await_args.kwargs["platform"] == "macos"


@pytest.mark.asyncio
async def test_identity_reset_on_a_mac_names_the_device_macos(tmp_path, on_a_mac) -> None:
    expiry = (datetime_module.datetime.now(datetime_module.timezone.utc) + datetime_module.timedelta(minutes=30)).isoformat()
    store = IdentityStore(tmp_path / "vault" / "vault_keys.json", environment_key=_ENV_KEY)
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config(), store=store)
    identity = MagicMock()
    identity.request_reset = AsyncMock(return_value={"expires_at": expiry})
    service.identity = identity

    await service.reset_identity(reason="rotate", recovery_confirmation=lambda _key: True)

    assert identity.request_reset.await_args.kwargs["platform"] == "macos"


@pytest.mark.asyncio
async def test_key_choices_keep_full_names_for_rename_and_matching_but_shorten_labels() -> None:
    name = "x" * 120
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    service.list_items = AsyncMock(return_value={"data": [
        {"item_id": "key", "type": "ssh_key", "revision": 1, "public_fingerprint": "SHA256:key"},
    ]})
    service.vaults.get_vault = AsyncMock(return_value={})
    service.items.get_item = AsyncMock(return_value={"item_id": "key"})
    service.items.read_item = MagicMock(side_effect=lambda *_args: {"name": "\u202e" + name + "\n"})

    (choice,) = await service.ssh_key_choices(vault_id="vault")

    assert choice["name"] == name
    assert choice["label"] == "x" * 80 + "… · SHA256:key"


@pytest.mark.asyncio
async def test_a_ca_pin_changed_while_the_person_decides_is_shown_again(tmp_path) -> None:
    from servonaut.services.vault.ca_pins import CaPins, CaPinStore

    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config())
    store = CaPinStore(tmp_path / "vault" / "ca_pins.json")
    store.verify_or_pin("team-a", CaPins("SHA256:old-user", "SHA256:host"))
    client = MagicMock()
    client.pins = store
    client.get_status = AsyncMock(return_value=SimpleNamespace(
        enabled=True, user_ca_fingerprint="SHA256:new-user", host_ca_fingerprint="SHA256:host", user_ca_generation=2))
    service._ca = lambda _team: client  # type: ignore[method-assign]
    shown: list[str] = []

    def confirm(summary) -> bool:
        shown.append(summary["pinned"]["user_ca_fingerprint"])
        if len(shown) == 1:
            store.replace_after_confirmation(
                "team-a", CaPins("SHA256:other-user", "SHA256:host"), replacing=store.pinned("team-a"))
            return True
        return False

    result = await service.ca_trust(team="team-a", confirmation=confirm)

    assert shown == ["SHA256:old-user", "SHA256:other-user"]
    assert result["declined"] is True
    assert store.pinned("team-a") == CaPins("SHA256:other-user", "SHA256:host")


@pytest.mark.asyncio
async def test_setup_with_the_keys_open_says_that_this_computer_is_set_up(tmp_path) -> None:
    store = IdentityStore(tmp_path / "vault_keys.json", environment_key="MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA=")
    store.create(identity_id="11111111-1111-4111-8111-111111111111", user_id=1)
    service = VaultCommandService(_Api({}), SimpleNamespace(user_id=1), _config(), store=store)

    with pytest.raises(VaultUserError, match="this computer is already set up; `servonaut vault status`"):
        await service.setup(device_name=None, platform=None, recovery_confirmation=lambda _key: True)
