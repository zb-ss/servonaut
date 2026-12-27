from __future__ import annotations

import base64
from types import SimpleNamespace

import pytest

from servonaut.services.vault import crypto
from servonaut.services.vault.rotation import RotationService


def test_exposure_resolution_requires_known_resolution() -> None:
    service = RotationService(None, None)
    with pytest.raises(ValueError):
        import asyncio
        asyncio.run(service.resolve_exposure("v", "e", resolution="unknown"))


@pytest.mark.asyncio
async def test_awaiting_approval_recipient_is_never_sealed_without_approval() -> None:
    local_seed, local_enc = b"a" * 32, b"b" * 32
    recipient_seed, recipient_enc = b"c" * 32, b"d" * 32
    local = SimpleNamespace(
        identity_id="local", user_id=1, signing_seed=local_seed,
        encryption_secret_key=local_enc,
        fingerprint=crypto.identity_fingerprint(
            crypto.public_from_seed(local_seed), crypto.x25519_public(local_enc),
        ).hex(),
    )
    recipient = {
        "identity_id": "recipient", "user_id": 2, "grantable": True,
        "enc_public_key": base64.b64encode(crypto.x25519_public(recipient_enc)).decode(),
        "fingerprint": crypto.identity_fingerprint(
            crypto.public_from_seed(recipient_seed), crypto.x25519_public(recipient_enc),
        ).hex(),
    }

    class Pins:
        def verify_identity(self, _identity):
            return bytes.fromhex(recipient["fingerprint"])

        def observe(self, _identity, **_kwargs):
            return bytes.fromhex(recipient["fingerprint"])

        def differs_from_current(self, _identity):
            return False

    roster = SimpleNamespace(
        waits=lambda _identity: False, unlisted=lambda _vault, _identity: False,
        may_be_given_a_key=lambda _vault, _identity: True)
    vaults = SimpleNamespace(
        _pins=Pins(), roster=roster, key_change_due=lambda _vault: False, confirmed_access=lambda _vault: None)
    service = RotationService(vaults, None, strict_verification=False)
    grants = await service._recipient_grants(
        {"vault_id": "v", "scope": "team:t", "roster": [{"role": "member", "status": "awaiting_approval", "identity": recipient}]},
        1, crypto.x25519_public(b"e" * 32), b"f" * 32, local, approval=None,
    )

    assert [grant["recipient_identity_id"] for grant in grants] == ["local"]


@pytest.mark.asyncio
async def test_a_roster_identity_the_vault_does_not_list_is_not_sealed_to(monkeypatch) -> None:
    local = SimpleNamespace(
        identity_id="local", user_id=1, fingerprint="aa" * 32, signing_seed=b"a" * 32, encryption_secret_key=b"b" * 32)
    vaults = SimpleNamespace(
        _pins=None, roster=SimpleNamespace(
        waits=lambda _identity: False, unlisted=lambda _vault, _identity: True,
        may_be_given_a_key=lambda _vault, _identity: True),
        key_change_due=lambda _vault: False, confirmed_access=lambda _vault: None)
    left_out: list = []
    grants = await RotationService(vaults, None, strict_verification=False)._recipient_grants(
        {"vault_id": "v", "scope": "team:t", "roster": [{"user_id": 2, "role": "member", "status": "granted",
         "identity": {"identity_id": "unlisted", "user_id": 2, "grantable": True}}]},
        1, crypto.x25519_public(b"e" * 32), b"f" * 32, local, approval=None, left_out=left_out,
    )
    assert [grant["recipient_identity_id"] for grant in grants] == ["local"]
    assert left_out == [{"user_id": 2, "reason": "identity_not_listed"}]


@pytest.mark.asyncio
async def test_a_roster_identity_the_vault_does_not_list_is_not_granted_to(monkeypatch) -> None:
    from servonaut.services.vault import grant_processor

    monkeypatch.setattr(grant_processor, "require_current_grant", lambda _vault: None)
    monkeypatch.setattr(grant_processor, "current_identity", lambda _store: None)
    vaults = SimpleNamespace(
        verify_vault=lambda _vault: None, open_my_grant=lambda _vault: b"f" * 32, _identity_store=None, _pins=None,
        roster=SimpleNamespace(
        waits=lambda _identity: False, unlisted=lambda _vault, _identity: True,
        may_be_given_a_key=lambda _vault, _identity: True),
        key_change_due=lambda _vault: False, confirmed_access=lambda _vault: None)
    result = await grant_processor.GrantProcessor(vaults).process_auto_grants({
        "vault_id": "v", "scope": "team:t", "current_version": 1,
        "versions": [{"version": 1, "public_key": base64.b64encode(b"e" * 32).decode()}],
        "roster": [{"user_id": 2, "status": "awaiting_approval", "identity": {"user_id": 2, "grantable": True}}],
    })
    assert [row["reason"] for row in result["skipped"]] == ["identity_not_listed"] and not result["accepted"]


@pytest.mark.asyncio
async def test_a_waiting_member_is_not_sealed_to_at_a_rotation() -> None:
    local = SimpleNamespace(
        identity_id="local", user_id=1, fingerprint="aa" * 32, signing_seed=b"a" * 32, encryption_secret_key=b"b" * 32)
    vaults = SimpleNamespace(
        _pins=None, roster=SimpleNamespace(
        waits=lambda _identity: True, unlisted=lambda _vault, _identity: False,
        may_be_given_a_key=lambda _vault, _identity: True),
        key_change_due=lambda _vault: False, confirmed_access=lambda _vault: None)
    left_out: list = []
    grants = await RotationService(vaults, None, strict_verification=False)._recipient_grants(
        {"vault_id": "v", "scope": "team:t", "roster": [{"user_id": 2, "role": "member", "status": "granted",
         "identity": {"identity_id": "waiting", "user_id": 2, "grantable": True}}]},
        1, crypto.x25519_public(b"e" * 32), b"f" * 32, local, approval=None, left_out=left_out,
    )
    assert [grant["recipient_identity_id"] for grant in grants] == ["local"] and left_out == []
