"""Waiting for another device's approval: what keeps the request alive, and what ends it."""
from __future__ import annotations

import base64
import errno
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import httpx
import pytest

from servonaut.services.api_client import APIError
from servonaut.services.vault.command_service import VaultCommandService
from servonaut.services.vault.crypto import encode_bundle, endorsement_message, seal, self_signature, sign
from servonaut.services.vault.errors import VaultUserError
from servonaut.services.vault.identity_client import IdentityClient, IdentityProtocolError
from servonaut.services.vault.identity_store import IdentityStore

# Set when the file is imported: a slow run of the whole suite must not reach it.
_LATER = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()


def _b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _refusal(status: int, code: str, headers=None) -> APIError:
    return APIError(code=code, message="not shown", status=status, response_headers=headers)


class _Waiting:
    """A new computer waiting at a scripted service: one queued answer per request."""

    def __init__(self, tmp_path) -> None:
        self.answers: list[object] = []
        self.requests: list[tuple[str, str, object]] = []
        self.store = IdentityStore(tmp_path / "vault_keys.json", environment_key=_b64(b"k" * 32))
        self.service = object.__new__(VaultCommandService)
        self.service.store = self.store
        self.service.identity = IdentityClient(self, self.store, timeout=1)
        self.service._remember_local_custody = lambda: None
        self.pending = self.service.identity.begin_pending_device()
        self.source = IdentityStore.generate_identity(
            identity_id="11111111-1111-4111-8111-111111111111", user_id=7)
        source = self.source
        self.identity = {
            "identity_id": source.identity_id, "user_id": 7, "fingerprint": source.fingerprint,
            "sig_public_key": _b64(source.signing_public_key),
            "enc_public_key": _b64(source.encryption_public_key),
            "self_signature": _b64(self_signature(
                bytes(source.signing_seed), source.identity_id, 7,
                source.signing_public_key, source.encryption_public_key)),
        }

    async def request_signed(self, method, path, *, json=None, **_kwargs):
        self.requests.append((method, path.rsplit("/", 1)[1], json))
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    def challenged(self) -> dict:
        return {"state": "challenged", "approver_nonce": _b64(b"n" * 32)}

    def approved(self) -> dict:
        source, device = self.source, self.pending.device
        return {
            "state": "approved",
            "sealed_bundle": _b64(seal(
                encode_bundle(bytes(source.signing_seed), bytes(source.encryption_secret_key)),
                device.encryption_public_key)),
            "endorsement_signature": _b64(sign(bytes(source.signing_seed), endorsement_message(
                source.identity_id, 7, device.device_id, device.signing_public_key,
                device.encryption_public_key))),
        }

    async def poll(self, *answers: object) -> dict:
        self.answers.extend(answers)
        return await self.service.poll_pending_device(identity=self.identity, expires_at=_LATER)

    def alive(self) -> bool:
        return any(self.pending.device.signing_seed)


@pytest.mark.asyncio
@pytest.mark.parametrize("trouble", [
    httpx.ConnectError("down"), httpx.ReadTimeout("slow"),
    _refusal(429, "rate_limited", {"retry-after": "30"}), _refusal(503, "feature_disabled"),
    _refusal(500, "server_error"),
], ids=["lost", "timeout", "429", "503", "500"])
async def test_a_service_that_cannot_be_reached_keeps_the_request(tmp_path, trouble) -> None:
    waiting = _Waiting(tmp_path)

    answer = await waiting.poll(trouble)

    assert answer["state"] == "unreachable" and waiting.alive()
    assert answer["retry_after"] == (30 if getattr(trouble, "status", 0) == 429 else None)
    assert (await waiting.poll({"state": "pending"}))["state"] == "pending"


@pytest.mark.asyncio
@pytest.mark.parametrize("answer", [
    {"state": "rejected"}, {"state": "expired"}, {"state": "nonsense"},
    _refusal(403, "device_not_active"), _refusal(404, "not_found"),
], ids=["rejected", "expired", "malformed", "removed", "gone"])
async def test_a_refusal_ends_the_request(tmp_path, answer) -> None:
    waiting = _Waiting(tmp_path)

    with pytest.raises(Exception):
        await waiting.poll(answer)

    assert not waiting.alive()


@pytest.mark.asyncio
async def test_a_lost_reveal_answer_keeps_the_same_number_and_still_takes_the_approval(tmp_path) -> None:
    waiting = _Waiting(tmp_path)

    lost = await waiting.poll(waiting.challenged(), httpx.ReadTimeout("slow"))
    after = await waiting.poll({"state": "revealed", "approver_nonce": _b64(b"n" * 32)})
    approved = await waiting.poll(waiting.approved())

    assert lost["state"] == "unreachable" and after["state"] == "revealed"
    assert lost["safety_number"] == after["safety_number"]
    assert approved["state"] == "approved"


@pytest.mark.asyncio
async def test_an_approval_right_after_a_lost_reveal_answer_is_taken(tmp_path) -> None:
    waiting = _Waiting(tmp_path)
    await waiting.poll(waiting.challenged(), httpx.ReadTimeout("slow"))

    assert (await waiting.poll(waiting.approved()))["state"] == "approved"


@pytest.mark.asyncio
async def test_the_same_approval_may_come_twice_but_not_another_one(tmp_path) -> None:
    waiting = _Waiting(tmp_path)
    await waiting.poll(waiting.challenged(), {"state": "revealed"})
    approval = waiting.approved()
    await waiting.poll(approval)
    assert (await waiting.poll(dict(approval)))["state"] == "approved"

    with pytest.raises(IdentityProtocolError, match="changed"):
        await waiting.poll(waiting.approved())  # sealed again: other bytes

    assert not waiting.alive()


async def _approved(waiting: _Waiting) -> dict:
    await waiting.poll(waiting.challenged(), {"state": "revealed"})
    return (await waiting.poll(waiting.approved()))["approval"]


async def _finish(waiting: _Waiting, approval: dict) -> dict:
    return await waiting.service.finish_pending_device(approval=approval, identity=waiting.identity)


@pytest.mark.asyncio
async def test_stored_keys_are_never_taken_back(tmp_path) -> None:
    waiting = _Waiting(tmp_path)
    approval = await _approved(waiting)
    sent = len(waiting.requests)

    await _finish(waiting, approval)

    assert waiting.store.identity is not None and len(waiting.requests) == sent


@pytest.mark.asyncio
@pytest.mark.parametrize("answers,sent", [
    ([{}], ["reject"]),
    ([_refusal(403, "device_not_active")], ["reject"]),
    ([_refusal(409, "approval_in_progress"), {}], ["reject", "device"]),
    ([_refusal(404, "not_found"), {}], ["reject", "device"]),
    ([httpx.ConnectError("down")], ["reject"]),
], ids=["cancelled", "already removed", "too late", "record gone", "offline"])
async def test_keys_that_cannot_be_saved_take_the_device_back(
    tmp_path, monkeypatch, answers, sent,
) -> None:
    waiting = _Waiting(tmp_path)
    approval = await _approved(waiting)

    def full(_identity) -> None:
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(waiting.store, "save", full)
    waiting.requests.clear()
    waiting.answers = list(answers)

    with pytest.raises(VaultUserError, match="could not be saved: No space left on device"):
        await _finish(waiting, approval)

    device = waiting.pending.device.device_id
    assert [name if name == "reject" else "device" for _m, name, _b in waiting.requests] == sent
    assert waiting.requests[0][2] == {"reason": "cancelled"}
    if len(sent) == 2:
        assert waiting.requests[1] == ("DELETE", device, {"reason": "retired"})
    assert waiting.store.identity is None and not waiting.alive()


@pytest.mark.asyncio
async def test_a_device_added_again_asks_for_the_recovery_copy_itself(tmp_path) -> None:
    waiting = _Waiting(tmp_path)
    old = waiting.store.create(identity_id=waiting.source.identity_id, user_id=7)
    signers = []

    async def request_signed(_method, _path, *, device, **_kwargs):
        signers.append(device.device_id)
        return {}

    waiting.request_signed = request_signed  # type: ignore[method-assign]

    await waiting.service.identity.fetch_recovery_wrap()

    assert signers == [waiting.pending.device.device_id] and signers != [old.device.device_id]
