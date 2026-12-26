"""Commands and event hints on a closed personal vault say the sentence the pickers show."""

from __future__ import annotations

import logging
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from servonaut.services.api_client import APIError
from servonaut.services.vault import background, crypto
from servonaut.services.vault.app_keys import PersonalVaultUnopenable
from servonaut.services.vault.command_service import VaultCommandService
from servonaut.services.vault.errors import is_unverified_data
from servonaut.services.vault.local_state import LocalStateError
from servonaut.services.vault.team_vault_client import TeamVaultClient, VaultStateError

VAULT_ID = "33333333-3333-4333-8333-333333333333"
SENTENCE = "This vault cannot be opened."


def _row(**changes):
    return {"vault_id": VAULT_ID, "kind": "personal", "my_grant": None,
            "access_recovery": {"state": "locked_out", "escrow_ids": []}, **changes}


def _service(rows, *, failure=None):
    service = VaultCommandService.__new__(VaultCommandService)
    error = failure or APIError(code="forbidden", message="", status=403)
    service.items = SimpleNamespace(
        list_items=AsyncMock(side_effect=error), is_own_personal_vault=lambda _vault: True)
    service.vaults = SimpleNamespace(
        list_vaults=AsyncMock(return_value=rows), get_vault=AsyncMock(side_effect=error))
    service._key_names = {}
    return service


@pytest.fixture(autouse=True)
def _fresh_log_memory():
    background._LOGGED_CLOSED_VAULTS.clear()


@pytest.mark.asyncio
@pytest.mark.parametrize("call", [
    lambda service: service.list_items(vault_id=VAULT_ID),
    lambda service: service.ssh_key_choices(vault_id=VAULT_ID),
    lambda service: service.ssh_key_choices(
        vault_id=VAULT_ID, listing={"data": [{"type": "ssh_key", "item_id": "a", "revision": 1}]}),
])
async def test_a_failing_command_on_a_closed_vault_explains_it(call):
    with pytest.raises(PersonalVaultUnopenable) as refused:
        await call(_service([_row()]))
    assert refused.value.problem and "cannot" in str(refused.value).lower()


@pytest.mark.asyncio
@pytest.mark.parametrize("rows", [
    [], [_row(my_grant={"version": 1}, access_recovery=None)], [_row(vault_id="another")],
])
async def test_any_other_failure_stays_what_it_was(rows):
    with pytest.raises(APIError):
        await _service(rows).list_items(vault_id=VAULT_ID)


@pytest.mark.asyncio
async def test_an_unreadable_list_leaves_the_first_failure():
    service = _service([])
    service.vaults.list_vaults.side_effect = ConnectionError("no answer")
    with pytest.raises(APIError):
        await service.list_items(vault_id=VAULT_ID)


@pytest.mark.asyncio
@pytest.mark.parametrize("event", ["vault.rotation_required", "vault.rotated", "vault.recipient_pending"])
async def test_a_hint_about_a_closed_vault_says_so_once(event, caplog):
    service = _service([_row()], failure=APIError(code="forbidden", message="technical", status=403))
    service.process_grants = MagicMock()
    with caplog.at_level(logging.WARNING, logger=background.logger.name):
        for _ in range(2):
            await service.handle_event({"type": event, "data": {"vault_id": VAULT_ID}})
    [message] = [record.getMessage() for record in caplog.records]
    assert "technical" not in message and "cannot" in message.lower()
    service.process_grants.assert_not_called()


@pytest.mark.asyncio
async def test_a_hint_about_another_vault_still_fails_as_before():
    service = _service([], failure=ValueError("technical"))
    with pytest.raises(ValueError, match="technical"):
        await service.handle_event({"type": "vault.rotated", "data": {"vault_id": VAULT_ID}})


@pytest.mark.asyncio
@pytest.mark.parametrize("alarm", [
    LocalStateError("Vault version rollback detected"),
    VaultStateError("vault lists another key or user for the local identity"),
    crypto.IntegrityError("vault version chain rolled back or forked"),
    crypto.IntegrityError("vault version signature is invalid"),
    RuntimeError("a bug"),
    APIError(code="server_error", message="", status=500),
    APIError(code="bad_request", message="", status=400),
    APIError(code="not_found", message="", status=404),
    APIError(code="conflict", message="", status=409),
    APIError(code="identity_unconfirmed", message="", status=403),
])
async def test_an_alarm_is_never_replaced_by_the_friendly_sentence(alarm):
    service = _service([_row()], failure=alarm)
    with pytest.raises(type(alarm)):
        await service.list_items(vault_id=VAULT_ID)
    with pytest.raises(type(alarm)):
        await service.handle_event({"type": "vault.rotated", "data": {"vault_id": VAULT_ID}})


@pytest.mark.asyncio
async def test_an_unknown_signer_is_explained_and_the_event_logs_the_original(caplog):
    service = _service([_row()], failure=crypto.UnknownSignerError("unknown signer"))
    with pytest.raises(PersonalVaultUnopenable):
        await service.list_items(vault_id=VAULT_ID)
    with caplog.at_level(logging.INFO):
        await service.handle_event({"type": "vault.rotated", "data": {"vault_id": VAULT_ID}})
    assert "UnknownSignerError" in caplog.text


@pytest.mark.asyncio
async def test_somebody_elses_vault_is_not_explained():
    service = _service([_row()])
    service.items.is_own_personal_vault = lambda _vault: False
    with pytest.raises(APIError):
        await service.list_items(vault_id=VAULT_ID)


def _chain(count):
    records, previous = [], bytes(32)
    for number in range(1, count + 1):
        message = crypto.version_message(VAULT_ID, "user:7", number, bytes(32), previous, "earlier")
        signature = crypto.sign(bytes(32), message)
        records.append({
            "vault_id": VAULT_ID, "scope": "user:7", "version": number, "public_key": bytes(32),
            "prev_hash": previous, "record_hash": crypto.record_hash(message, signature),
            "creator_identity_id": "earlier", "signature": signature,
        })
        previous = records[-1]["record_hash"]
    return records


@pytest.mark.parametrize("highest, records, error, match", [
    (None, _chain(2), crypto.UnknownSignerError, "not pinned"),
    ((2, b"x" * 32), _chain(2), crypto.IntegrityError, "rolled back"),
    ((3, b"x" * 32), _chain(2), crypto.IntegrityError, "rolled back"),
    (None, [_chain(2)[1]], crypto.IntegrityError, "gap"),
    (None, [{**_chain(1)[0], "record_hash": b"x" * 32}], crypto.IntegrityError, "record hash"),
])
def test_only_an_intact_chain_is_reported_as_an_unknown_signer(highest, records, error, match):
    with pytest.raises(error, match=match) as raised:
        TeamVaultClient._raise_unknown_signer({"current_version": len(records)}, records, {}, highest)
    assert type(raised.value) is error
    assert is_unverified_data(raised.value)


def test_a_known_signer_of_the_current_version_is_not_unknown():
    records = _chain(2)
    records[1]["creator_identity_id"] = "mine"
    TeamVaultClient._raise_unknown_signer({"current_version": 2}, records, {"mine": bytes(32)}, None)


def test_the_current_version_has_to_be_the_end_of_the_chain():
    with pytest.raises(VaultStateError, match="does not match"):
        TeamVaultClient._raise_unknown_signer({"current_version": 3}, _chain(2), {}, None)


def test_a_bad_signature_of_a_known_signer_is_the_alarm():
    records = _chain(2)
    records[1]["creator_identity_id"] = "later"
    message = crypto.version_message(
        VAULT_ID, "user:7", 2, bytes(32), records[1]["prev_hash"], "later")
    records[1]["record_hash"] = crypto.record_hash(message, records[1]["signature"])
    wrong = {"earlier": crypto.public_from_seed(b"w" * 32)}
    with pytest.raises(crypto.IntegrityError, match="signature is invalid") as raised:
        TeamVaultClient._raise_unknown_signer({"current_version": 2}, records, wrong, None)
    assert not isinstance(raised.value, crypto.UnknownSignerError)
