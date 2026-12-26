"""Start over with an empty personal vault, with the real client against the fake service."""

from __future__ import annotations

import base64
import logging
import os
import uuid

import pytest

from e2e.harness.vault_custody import seed_unopenable_personal_vault
from e2e.journeys.vault.test_native_import import _native_service
from servonaut.services.memory.key_custody import MemoryKeyCustody, ResolutionKind
from servonaut.services.memory.rate_limiter import RateLimiter
from servonaut.services.vault.app_keys import PersonalVaultUnopenable
from servonaut.services.vault.crypto import IntegrityError
from servonaut.services.vault.errors import StartOverRefused
from servonaut.services.vault.personal_targets import custom_binding_id
from servonaut.services.vault.start_over import RemovalCounts, StartOverConfirmation

pytestmark = [pytest.mark.e2e_pr]

INVENTORY = [{"id": "custom-web-1", "name": "web-1", "is_custom": True, "provider": "custom"}]


def _client(fake_cloud, account_home, monkeypatch, name="start-over"):
    fake_cloud.vault.set_capabilities(["discard_vault"])
    # Lets a replacement identity be saved on a machine without an OS keyring.
    monkeypatch.setenv("SERVONAUT_VAULT_DEVICE_KEY", base64.b64encode(os.urandom(32)).decode())
    home = account_home(name).home
    return _native_service(fake_cloud, home, monkeypatch), home


def _answers(review, **changes):
    fields = {
        "vault_id": review.vault_id, "version": review.version, "record_hash": review.record_hash,
        "typed_name": review.confirm_word, "would_remove": review.would_remove,
        "items_by_type": review.items_by_type, "ssh_key_fingerprints": review.ssh_key_fingerprints,
        "give_up": review.give_up, "recovery_key_labels": review.recovery_key_labels,
        "gives_up": False, "create_new_vault": True,
    }
    return StartOverConfirmation(**{**fields, **changes})


async def _refused(call, code):
    with pytest.raises(StartOverRefused) as refused:
        await call
    assert refused.value.code == code, str(refused.value)
    return str(refused.value)


@pytest.mark.asyncio
async def test_reset_review_start_over_and_memory_sync_is_offered_again(
    fake_cloud, account_home, monkeypatch,
):
    service, home = _client(fake_cloud, account_home, monkeypatch)
    user_id = service.auth.user_id
    old = await service.create_vault(team=None, name="Personal", grant_policy="auto")
    await service.reset_identity(reason="lost_all_devices")
    await service.poll_reset_identity()
    fake_cloud.vault.confirm_identity(user_id)
    assert (await service.poll_reset_identity())["state"] == "confirmed"
    custody = MemoryKeyCustody(
        service.api, service.auth, RateLimiter(), lambda: service.app_keys, service.device_signer,
        home / ".servonaut" / "memory" / "custody.json", True,
        remote_identity_provider=service.has_remote_identity,
    )
    removed_for = []
    service.add_vault_removed_listener(custody.vault_removed)
    service.add_vault_removed_listener(lambda account, retired: removed_for.append(account))

    review = await service.start_over_review(old["vault_id"], servers=INVENTORY)
    assert (review.vault_name, review.confirm_word, review.version) == ("Personal", "Personal", 1)
    assert review.give_up == () and review.mfa_required is False
    assert review.servers == () and review.can_create_new_vault is True
    assert review.to_dict()["would_remove"]["items"] == 0

    result = await service.start_over(_answers(review))

    assert (result.outcome, result.new_vault) == ("removed", "created")
    assert result.new_vault_id != old["vault_id"] and removed_for == [user_id]
    [vault] = await service.list_vaults()
    assert vault["vault_id"] == result.new_vault_id and vault["my_grant"]
    state = service.state.load()
    assert old["vault_id"] not in state["vault_heads"] and "start_over_pending" not in state
    assert (await custody.resolve()).kind is ResolutionKind.NOT_ENROLLED


@pytest.mark.asyncio
async def test_a_seeded_vault_with_servers_and_a_recovery_key(fake_cloud, account_home, monkeypatch):
    service, _home = _client(fake_cloud, account_home, monkeypatch)
    seeded = seed_unopenable_personal_vault(
        fake_cloud, recovery_key=True, servers=(("custom", custom_binding_id("web-1")),))
    vault_id = seeded["vault_id"]
    cloud = fake_cloud.vault
    cloud.set_second_factor_stale()

    review = await service.start_over_review(vault_id, servers=INVENTORY)
    assert review.give_up == ("recovery_key",) and review.mfa_required
    assert review.recovery_key_labels == ("Office safe",)
    assert review.servers == ("web-1",)
    counts = review.would_remove
    assert (counts.items, counts.credential_bindings, counts.config_snapshots) == (3, 1, 1)
    assert counts.memory_key_retired is True
    assert review.ssh_key_fingerprints == (seeded["ssh_fingerprint"],)

    await _refused(service.start_over(_answers(review)), "recovery_key_exists")
    await _refused(service.start_over(_answers(review, gives_up=True)), "mfa_required")
    await _refused(service.start_over(_answers(review, typed_name="personal vault")), "name_mismatch")
    await _refused(service.start_over(_answers(review, version=2)), "version_conflict")
    assert vault_id in cloud._vaults and "start_over_pending" not in service.state.load()

    cloud.set_second_factor_stale(False)
    cloud.refuse_once("discard", "concurrent_change")
    message = await _refused(service.start_over(_answers(review, gives_up=True)), "concurrent_change")
    assert message.startswith("nothing was removed:") and "try again" in message
    assert vault_id in cloud._vaults and "start_over_pending" not in service.state.load()

    cloud.refuse_once("discard", "mfa_required", 403)
    message = await _refused(service.start_over(_answers(review, gives_up=True)), "mfa_required")
    assert message.startswith("nothing was removed:") and "servonaut login" in message
    assert vault_id in cloud._vaults and "start_over_pending" not in service.state.load()

    result = await service.start_over(_answers(review, gives_up=True, create_new_vault=False))
    assert (result.outcome, result.new_vault) == ("removed", "not_asked")
    assert result.removed == counts and vault_id not in cloud._vaults


@pytest.mark.asyncio
async def test_a_lost_answer_is_settled_by_reading(fake_cloud, account_home, monkeypatch):
    service, _home = _client(fake_cloud, account_home, monkeypatch)
    seeded = seed_unopenable_personal_vault(fake_cloud)
    review = await service.start_over_review(seeded["vault_id"])
    fake_cloud.vault.lose_discard_answer_once()

    result = await service.start_over(_answers(review, create_new_vault=False))

    assert (result.outcome, result.removed) == ("removed", None)
    assert seeded["vault_id"] not in fake_cloud.vault._vaults
    assert "start_over_pending" not in service.state.load()
    assert await service.finish_pending_start_over() is None
    await _refused(service.start_over_review(seeded["vault_id"]), "vault_gone")


@pytest.mark.asyncio
async def test_a_second_run_finishes_a_removal_nobody_heard_about(
    fake_cloud, account_home, monkeypatch,
):
    service, _home = _client(fake_cloud, account_home, monkeypatch)
    seeded = seed_unopenable_personal_vault(fake_cloud)
    review = await service.start_over_review(seeded["vault_id"])
    fake_cloud.vault.lose_discard_answer_once()

    with monkeypatch.context() as patched:
        original = service.vaults.fetch_vault
        calls = []

        async def only_before_the_request(vault_id):
            calls.append(vault_id)
            if len(calls) > 1:
                raise ConnectionError("no answer")
            return await original(vault_id)

        patched.setattr(service.vaults, "fetch_vault", only_before_the_request)
        message = await _refused(service.start_over(_answers(review)), "outcome_unknown")
    assert "could not tell" in message
    assert service.state.start_over_note(service.auth.user_id)["vault_id"] == seeded["vault_id"]

    finished = await service.finish_pending_start_over()

    assert (finished.outcome, finished.new_vault) == ("already_removed", "not_asked")
    state = service.state.load()
    assert "start_over_pending" not in state and seeded["vault_id"] not in state.get("vault_heads", {})


@pytest.mark.asyncio
async def test_another_accounts_note_is_never_acted_on(fake_cloud, account_home, monkeypatch):
    service, _home = _client(fake_cloud, account_home, monkeypatch)
    note = {"user_id": service.auth.user_id + 1, "vault_id": str(uuid.uuid4()), "version": 1,
            "record_hash": "x"}
    state = service.state.load()
    state["start_over_pending"] = {str(note["user_id"]): note}
    state["something_newer"] = {"kept": True}
    service.state._write(state)

    assert await service.finish_pending_start_over() is None

    assert service.state.load()["start_over_pending"] == {str(note["user_id"]): note}
    assert service.state.load()["something_newer"] == {"kept": True}


@pytest.mark.asyncio
async def test_a_vault_this_computer_can_open_is_never_sent(fake_cloud, account_home, monkeypatch):
    """A service that calls an openable vault locked out is not believed."""
    service, _home = _client(fake_cloud, account_home, monkeypatch)
    old = await service.create_vault(team=None, name="Personal", grant_policy="auto")
    vault_id = old["vault_id"]
    fake_cloud.vault.set_access_recovery(vault_id, {"state": "locked_out", "escrow_ids": []})
    sent = []

    async def discard(*args, **kwargs):
        sent.append(args)

    monkeypatch.setattr(service.vaults, "discard_vault", discard)
    state = fake_cloud.vault._vaults[vault_id]

    message = await _refused(service.start_over_review(vault_id), "vault_still_openable")
    confirmation = StartOverConfirmation(
        vault_id=vault_id, version=1, record_hash=state["versions"][0]["record_hash"],
        would_remove=RemovalCounts(0, 0, 0, 0, False), items_by_type={}, ssh_key_fingerprints=(),
        give_up=(), recovery_key_labels=(), typed_name="Personal", gives_up=True, create_new_vault=True,
    )
    await _refused(service.start_over(confirmation), "vault_still_openable")

    assert sent == [] and vault_id in fake_cloud.vault._vaults
    assert "contact support" in message


@pytest.mark.asyncio
async def test_a_closed_vault_is_explained_and_a_rollback_is_not(fake_cloud, account_home, monkeypatch, caplog):
    service, _home = _client(fake_cloud, account_home, monkeypatch)
    vault_id = seed_unopenable_personal_vault(fake_cloud)["vault_id"]
    listing = {"data": [{"type": "ssh_key", "item_id": str(uuid.uuid4()), "revision": 1}]}
    hint = {"type": "vault.rotated", "data": {"vault_id": vault_id}}

    with pytest.raises(PersonalVaultUnopenable):
        await service.list_items(vault_id=vault_id)  # the service refuses the read
    with pytest.raises(PersonalVaultUnopenable):
        await service.ssh_key_choices(vault_id=vault_id, listing=listing)  # an unknown signer
    with caplog.at_level(logging.INFO):
        await service.handle_event(hint)
    assert "UnknownSignerError" in caplog.text

    service.state.record_vault_head(vault_id, 2, "ab" * 32)  # this computer saw a later version
    with pytest.raises(IntegrityError, match="rolled back"):
        await service.ssh_key_choices(vault_id=vault_id, listing=listing)
    with pytest.raises(IntegrityError, match="rolled back"):
        await service.handle_event(hint)
