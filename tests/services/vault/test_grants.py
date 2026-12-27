from __future__ import annotations

import base64
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from servonaut.services.vault import grant_processor as module
from servonaut.services.vault.grant_processor import UNLISTED_IDENTITY_REASON, GrantProcessor


def test_grant_processor_exposes_strict_verification_option() -> None:
    assert GrantProcessor.__init__.__kwdefaults__["strict_verification"] is False


@pytest.mark.asyncio
@pytest.mark.parametrize("waits, unlisted, skipped", [
    (True, False, []),
    (False, True, [{"user_id": 2, "reason": UNLISTED_IDENTITY_REASON}]),
], ids=["waiting", "not listed"])
async def test_a_member_who_is_not_to_be_used_gets_no_grant(
    monkeypatch: pytest.MonkeyPatch, waits: bool, unlisted: bool, skipped: list,
) -> None:
    monkeypatch.setattr(module, "require_current_grant", lambda _vault: None)
    monkeypatch.setattr(module, "current_identity", lambda _store: SimpleNamespace())
    roster = SimpleNamespace(
        waits=lambda _identity: waits, unlisted=lambda _vault, _identity: unlisted,
        may_be_given_a_key=lambda _vault, _identity: True)
    vaults = SimpleNamespace(
        roster=roster, verify_vault=lambda _vault: None, open_my_grant=lambda _vault: b"k" * 32,
        _identity_store=None, _signed=AsyncMock(), key_change_due=lambda _vault: False,
        confirmed_access=lambda _vault: None,
    )
    monkeypatch.setattr(module, "describe_run", lambda run, _vault: run)
    vault = {
        "vault_id": "v", "scope": "team:t", "current_version": 1,
        "versions": [{"version": 1, "public_key": base64.b64encode(b"p" * 32).decode()}],
        "roster": [{"user_id": 2, "status": "awaiting_grant", "identity": {
            "identity_id": "mate", "user_id": 2, "grantable": True}}],
    }
    run = await GrantProcessor(vaults).process_auto_grants(vault)
    assert run == {"accepted": [], "skipped": skipped, "pending_confirmation": []}
    vaults._signed.assert_not_awaited()
