"""A report of a device says whether it was stored, and what comes next."""
from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest

from servonaut.services.api_client import APIError
from servonaut.services.vault.command_service import VaultCommandService
from servonaut.services.vault.errors import DeviceReportError, vault_failure_reason
from servonaut.services.vault.rotation import _changed_meanwhile

OWN = "11111111-1111-4111-8111-111111111111"
OTHER = "22222222-2222-4222-8222-222222222222"


def _refusal(status: int, code: str) -> APIError:
    return APIError(code=code, message="not shown", status=status)


def _service(answer: object, trust: object = "confirmed") -> VaultCommandService:
    service = object.__new__(VaultCommandService)
    service.store = SimpleNamespace(identity=SimpleNamespace(device=SimpleNamespace(device_id=OWN)))
    service.identity = SimpleNamespace(
        revoke_device=AsyncMock(side_effect=[answer]),
        status=AsyncMock(side_effect=[trust if isinstance(trust, Exception) else {"identity": {"trust_status": trust}}]),
    )
    return service


@pytest.mark.asyncio
@pytest.mark.parametrize("answer", [
    _refusal(409, "concurrent_change"), _refusal(429, "rate_limited"),
    _refusal(403, "device_not_active"), _refusal(503, "feature_disabled"),
], ids=["concurrent", "limited", "signer removed", "switched off"])
async def test_a_refused_report_says_the_device_is_still_trusted(answer) -> None:
    with pytest.raises(DeviceReportError, match="This device is still trusted") as caught:
        await _service(answer).revoke_device(device_id=OTHER, reason="lost")

    assert caught.value.outcome == "refused"
    assert f"devices revoke {OTHER} --reason lost" in str(caught.value)


@pytest.mark.asyncio
@pytest.mark.parametrize("answer", [
    httpx.ConnectError("down"), httpx.ReadTimeout("slow"), _refusal(500, "server_error"),
], ids=["lost", "timeout", "500"])
async def test_a_lost_answer_says_it_is_not_known(answer) -> None:
    with pytest.raises(DeviceReportError, match="isn't known whether the report arrived") as caught:
        await _service(answer).revoke_device(device_id=OTHER, reason="compromised")

    assert caught.value.outcome == "unknown"
    assert "servonaut vault devices list" in str(caught.value)


@pytest.mark.asyncio
async def test_a_repeat_for_this_computer_that_is_refused_means_it_was_stored() -> None:
    service = _service(_refusal(403, "device_not_active"), trust="compromised")

    result = await service.revoke_device(device_id=OWN, reason="compromised")

    assert result == {"device_id": OWN, "report": "stored", "identity_reset_recommended": True}


@pytest.mark.asyncio
@pytest.mark.parametrize("trust", ["confirmed", httpx.ReadTimeout("slow")], ids=["not marked", "not read"])
async def test_a_removed_computer_does_not_claim_a_stronger_report_was_stored(trust) -> None:
    service = _service(_refusal(403, "device_not_active"), trust=trust)

    with pytest.raises(DeviceReportError, match="on another of your devices") as caught:
        await service.revoke_device(device_id=OWN, reason="lost")

    assert caught.value.outcome == "removed"


@pytest.mark.asyncio
async def test_retiring_this_computer_twice_is_simply_done() -> None:
    result = await _service(_refusal(403, "device_not_active")).revoke_device(device_id=OWN, reason="retired")

    assert result == {"device_id": OWN, "report": "stored"}


@pytest.mark.asyncio
@pytest.mark.parametrize("answered", [True, False])
async def test_a_yes_in_the_answer_survives_an_identity_that_cannot_be_read(answered) -> None:
    service = _service({"identity_reset_recommended": answered}, httpx.ReadTimeout("slow"))

    result = await service.revoke_device(device_id=OTHER, reason="lost")

    assert result.get("identity_reset_recommended") is (True if answered else None)


@pytest.mark.asyncio
@pytest.mark.parametrize("trust,advised", [("compromised", True), ("confirmed", False)])
async def test_the_advice_comes_from_the_identity_not_from_the_answer(trust, advised) -> None:
    repeated = {"identity_reset_recommended": not advised, "exposures_opened": 0}

    result = await _service(repeated, trust).revoke_device(device_id=OTHER, reason="lost")

    assert result["identity_reset_recommended"] is advised


def test_a_concurrent_change_has_a_sentence_and_a_rotation_repeats_for_it() -> None:
    refusal = _refusal(409, "concurrent_change")

    assert "nothing was changed" in vault_failure_reason(refusal)
    assert _changed_meanwhile(refusal)
