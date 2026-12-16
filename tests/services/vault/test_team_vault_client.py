from __future__ import annotations

import base64
import json
from types import SimpleNamespace

import pytest

from servonaut.services.vault import crypto
from servonaut.services.vault.items import VaultItemService
from servonaut.services.vault.roster_pins import RosterPins
from servonaut.services.vault.errors import vault_failure_reason
from servonaut.services.vault.team_vault_client import TeamVaultClient, VaultRotationBlockedError, VaultStateError


class _State:
    def __init__(self) -> None:
        self.data = {"vault_heads": {}}
        self.saved = False
    def load(self): return self.data
    def record_item_revision(self, _item_id, _revision): pass
    def record_vault_head(self, vault_id, version, record_hash):
        self.saved = True
        self.data["vault_heads"][vault_id] = {"version": version, "record_hash": record_hash}


def test_invalid_current_version_does_not_persist_head() -> None:
    seed, enc = b"a" * 32, b"b" * 32
    identity_id = "11111111-1111-4111-8111-111111111111"
    vault_id = "22222222-2222-4222-8222-222222222222"
    sig, enc_public = crypto.public_from_seed(seed), crypto.x25519_public(enc)
    fingerprint = crypto.identity_fingerprint(sig, enc_public)
    identity = {"identity_id": identity_id, "user_id": 1, "grantable": True, "sig_public_key": base64.b64encode(sig).decode(), "enc_public_key": base64.b64encode(enc_public).decode(), "fingerprint": fingerprint.hex(), "self_signature": base64.b64encode(crypto.self_signature(seed, identity_id, 1, sig, enc_public)).decode()}
    vault_public = crypto.x25519_public(b"v" * 32)
    message = crypto.version_message(vault_id, "user:1", 1, vault_public, crypto.ZERO_HASH, identity_id)
    record_hash = crypto.record_hash(message, crypto.sign(seed, message))
    vault = {"vault_id": vault_id, "scope": "user:1", "current_version": 2, "versions": [{"version": 1, "public_key": base64.b64encode(vault_public).decode(), "prev_hash": base64.b64encode(crypto.ZERO_HASH).decode(), "record_hash": base64.b64encode(record_hash).decode(), "creator_identity_id": identity_id, "signature": base64.b64encode(crypto.sign(seed, message)).decode()}], "identities": {identity_id: identity}, "roster": []}
    pin_data: dict[str, str] = {}
    state = _State()
    client = TeamVaultClient(None, SimpleNamespace(identity=SimpleNamespace(identity_id=identity_id)), RosterPins(lambda: pin_data, lambda value: pin_data.update(value)), state)
    with pytest.raises(VaultStateError):
        client.verify_vault(vault)
    assert not state.saved


def _personal_vault_with_omitted_identities(*, granter_identity_id: str | None = None):
    """Build the intentionally sparse personal-vault response sent by the API."""
    signing_seed, encryption_secret, vault_secret = b"a" * 32, b"b" * 32, b"v" * 32
    identity_id = "11111111-1111-4111-8111-111111111111"
    vault_id = "22222222-2222-4222-8222-222222222222"
    signing_public = crypto.public_from_seed(signing_seed)
    encryption_public = crypto.x25519_public(encryption_secret)
    fingerprint = crypto.identity_fingerprint(signing_public, encryption_public)
    identity = SimpleNamespace(
        identity_id=identity_id,
        user_id=1,
        signing_seed=signing_seed,
        encryption_secret_key=encryption_secret,
        fingerprint=fingerprint.hex(),
    )
    version_public = crypto.x25519_public(vault_secret)
    version_message = crypto.version_message(
        vault_id, "user:1", 1, version_public, crypto.ZERO_HASH, identity_id
    )
    version_signature = crypto.sign(signing_seed, version_message)
    sealed = crypto.seal(vault_secret, encryption_public)
    granter_id = granter_identity_id or identity_id
    grant_signature = crypto.sign(
        signing_seed,
        crypto.grant_message(
            vault_id, "user:1", 1, version_public, 1, identity_id,
            fingerprint, sealed, granter_id,
        ),
    )
    vault = {
        "vault_id": vault_id,
        "kind": "personal",
        "scope": "user:1",
        "current_version": 1,
        "versions": [{
            "version": 1,
            "public_key": base64.b64encode(version_public).decode(),
            "prev_hash": base64.b64encode(crypto.ZERO_HASH).decode(),
            "record_hash": base64.b64encode(crypto.record_hash(version_message, version_signature)).decode(),
            "creator_identity_id": identity_id,
            "signature": base64.b64encode(version_signature).decode(),
        }],
        # Personal-vault response contract deliberately omits roster identities.
        "identities": {},
        "roster": [],
        "my_grant": {
            "version": 1,
            "sealed_private_key": base64.b64encode(sealed).decode(),
            "granter_identity_id": granter_id,
            "signature": base64.b64encode(grant_signature).decode(),
        },
    }
    pins = RosterPins(lambda: {}, lambda _value: None)
    return TeamVaultClient(None, SimpleNamespace(identity=identity), pins, _State()), vault, vault_secret


def test_personal_grant_uses_local_verified_signer_when_response_omits_identities() -> None:
    client, vault, vault_secret = _personal_vault_with_omitted_identities()

    assert client.open_my_grant(vault) == vault_secret


def test_personal_grant_with_omitted_foreign_signer_fails_closed() -> None:
    client, vault, _vault_secret = _personal_vault_with_omitted_identities(
        granter_identity_id="33333333-3333-4333-8333-333333333333"
    )

    with pytest.raises(VaultStateError, match="not the local identity"):
        client.open_my_grant(vault)


def _identity(seed: bytes, enc: bytes, identity_id: str, user_id: int, *, grantable: bool) -> dict:
    sig, enc_public = crypto.public_from_seed(seed), crypto.x25519_public(enc)
    return {
        "identity_id": identity_id, "user_id": user_id, "grantable": grantable,
        "sig_public_key": base64.b64encode(sig).decode(),
        "enc_public_key": base64.b64encode(enc_public).decode(),
        "fingerprint": crypto.identity_fingerprint(sig, enc_public).hex(),
        "self_signature": base64.b64encode(crypto.self_signature(seed, identity_id, user_id, sig, enc_public)).decode(),
    }


def _team_vault(*, creator_seed: bytes, creator_id: str, identities: dict, roster_ids: list[str]) -> dict:
    vault_id = "22222222-2222-4222-8222-222222222222"
    scope = "team:33333333-3333-4333-8333-333333333333"
    vault_public = crypto.x25519_public(b"v" * 32)
    message = crypto.version_message(vault_id, scope, 1, vault_public, crypto.ZERO_HASH, creator_id)
    signature = crypto.sign(creator_seed, message)
    return {
        "vault_id": vault_id, "kind": "team", "scope": scope, "current_version": 1,
        "versions": [{
            "version": 1, "public_key": base64.b64encode(vault_public).decode(),
            "prev_hash": base64.b64encode(crypto.ZERO_HASH).decode(),
            "record_hash": base64.b64encode(crypto.record_hash(message, signature)).decode(),
            "creator_identity_id": creator_id, "signature": base64.b64encode(signature).decode(),
        }],
        "identities": identities,
        "roster": [{"identity": {"identity_id": identity_id}} for identity_id in roster_ids],
    }


_OWNER_ID = "11111111-1111-4111-8111-111111111111"
_UNCONFIRMED_ID = "44444444-4444-4444-8444-444444444444"
_FORMER_ID = "66666666-6666-4666-8666-666666666666"  # leak-guard:allow — neutral placeholder id


def test_unconfirmed_active_member_does_not_block_the_vault_and_is_not_pinned() -> None:
    owner = _identity(b"a" * 32, b"b" * 32, _OWNER_ID, 1, grantable=True)
    unconfirmed = _identity(b"c" * 32, b"d" * 32, _UNCONFIRMED_ID, 2, grantable=False)
    vault = _team_vault(
        creator_seed=b"a" * 32, creator_id=_OWNER_ID,
        identities={_OWNER_ID: owner, _UNCONFIRMED_ID: unconfirmed},
        roster_ids=[_OWNER_ID, _UNCONFIRMED_ID],
    )
    pin_data: dict[str, str] = {}
    pins = RosterPins(lambda: pin_data, lambda value: pin_data.update(value))
    client = TeamVaultClient(None, SimpleNamespace(identity=None), pins, _State())

    assert client.verify_vault(vault)[0] == 1
    assert pins.is_pinned(owner)
    assert not pins.is_pinned(unconfirmed)


def test_version_signed_by_an_unconfirmed_member_fails_closed() -> None:
    owner = _identity(b"a" * 32, b"b" * 32, _OWNER_ID, 1, grantable=True)
    unconfirmed = _identity(b"c" * 32, b"d" * 32, _UNCONFIRMED_ID, 2, grantable=False)
    vault = _team_vault(
        creator_seed=b"c" * 32, creator_id=_UNCONFIRMED_ID,
        identities={_OWNER_ID: owner, _UNCONFIRMED_ID: unconfirmed},
        roster_ids=[_OWNER_ID, _UNCONFIRMED_ID],
    )
    state = _State()
    client = TeamVaultClient(None, SimpleNamespace(identity=None), RosterPins(lambda: {}, lambda _value: None), state)

    with pytest.raises(crypto.VaultCryptoError):
        client.verify_vault(vault)
    assert not state.saved


def test_unpinned_identity_outside_the_roster_still_fails_closed() -> None:
    owner = _identity(b"a" * 32, b"b" * 32, _OWNER_ID, 1, grantable=True)
    former = _identity(b"c" * 32, b"d" * 32, _UNCONFIRMED_ID, 2, grantable=True)
    vault = _team_vault(
        creator_seed=b"a" * 32, creator_id=_OWNER_ID,
        identities={_OWNER_ID: owner, _UNCONFIRMED_ID: former},
        roster_ids=[_OWNER_ID],
    )
    client = TeamVaultClient(None, SimpleNamespace(identity=None), RosterPins(lambda: {}, lambda _value: None), _State())

    with pytest.raises(VaultStateError, match="never pinned"):
        client.verify_vault(vault)


@pytest.mark.asyncio
async def test_auto_grants_skip_an_unconfirmed_member_and_grant_the_confirmed_one() -> None:
    from unittest.mock import AsyncMock

    from servonaut.services.vault.grant_processor import GrantProcessor

    owner_seed, owner_enc, vault_secret = b"a" * 32, b"b" * 32, b"v" * 32
    member_id, unconfirmed_id = "55555555-5555-4555-8555-555555555555", _UNCONFIRMED_ID
    owner = _identity(owner_seed, owner_enc, _OWNER_ID, 1, grantable=True)
    member = _identity(b"e" * 32, b"f" * 32, member_id, 3, grantable=True)
    unconfirmed = _identity(b"c" * 32, b"d" * 32, unconfirmed_id, 2, grantable=False)
    vault = _team_vault(
        creator_seed=owner_seed, creator_id=_OWNER_ID,
        identities={_OWNER_ID: owner, member_id: member, unconfirmed_id: unconfirmed},
        roster_ids=[],
    )
    vault["roster"] = [
        {"user_id": 1, "role": "owner", "status": "granted", "identity": owner},
        {"user_id": 3, "role": "member", "status": "awaiting_grant", "identity": member},
        {"user_id": 2, "role": "member", "status": "awaiting_confirmation", "identity": unconfirmed},
    ]
    version_public = base64.b64decode(vault["versions"][0]["public_key"])
    owner_fingerprint = bytes.fromhex(owner["fingerprint"])
    sealed = crypto.seal(vault_secret, crypto.x25519_public(owner_enc))
    vault["my_grant"] = {
        "version": 1, "sealed_private_key": base64.b64encode(sealed).decode(),
        "granter_identity_id": _OWNER_ID,
        "signature": base64.b64encode(crypto.sign(owner_seed, crypto.grant_message(
            vault["vault_id"], vault["scope"], 1, version_public, 1, _OWNER_ID,
            owner_fingerprint, sealed, _OWNER_ID,
        ))).decode(),
    }
    local = SimpleNamespace(
        identity_id=_OWNER_ID, user_id=1, signing_seed=owner_seed,
        encryption_secret_key=owner_enc, fingerprint=owner["fingerprint"],
    )
    pin_data: dict[str, str] = {}
    client = TeamVaultClient(
        None, SimpleNamespace(identity=local),
        RosterPins(lambda: pin_data, lambda value: pin_data.update(value)), _State(),
    )
    client._signed = AsyncMock(return_value={"accepted": [3], "skipped": []})

    result = await GrantProcessor(client).process_auto_grants(vault)

    method, path, body = client._signed.await_args.args
    assert (method, path) == ("POST", f"/api/v1/vaults/{vault['vault_id']}/grants")
    assert [grant["recipient_identity_id"] for grant in body["grants"]] == [member_id]
    assert result["pending_confirmation"] == []


def _owner_vault_with_waiting_member(status: str):
    """An owner's client and a vault whose member (user 3) waits with *status*."""
    from unittest.mock import AsyncMock

    owner_seed, owner_enc, vault_secret = b"a" * 32, b"b" * 32, b"v" * 32
    member_id = "55555555-5555-4555-8555-555555555555"
    owner = _identity(owner_seed, owner_enc, _OWNER_ID, 1, grantable=True)
    member = _identity(b"e" * 32, b"f" * 32, member_id, 3, grantable=True)
    vault = _team_vault(
        creator_seed=owner_seed, creator_id=_OWNER_ID,
        identities={_OWNER_ID: owner, member_id: member}, roster_ids=[],
    )
    vault["roster"] = [
        {"user_id": 1, "role": "owner", "status": "granted", "identity": owner},
        {"user_id": 3, "role": "member", "status": status, "identity": member, "display_name": "Member"},
    ]
    version_public = base64.b64decode(vault["versions"][0]["public_key"])
    sealed = crypto.seal(vault_secret, crypto.x25519_public(owner_enc))
    vault["my_grant"] = {
        "version": 1, "sealed_private_key": base64.b64encode(sealed).decode(),
        "granter_identity_id": _OWNER_ID,
        "signature": base64.b64encode(crypto.sign(owner_seed, crypto.grant_message(
            vault["vault_id"], vault["scope"], 1, version_public, 1, _OWNER_ID,
            bytes.fromhex(owner["fingerprint"]), sealed, _OWNER_ID,
        ))).decode(),
    }
    local = SimpleNamespace(
        identity_id=_OWNER_ID, user_id=1, signing_seed=owner_seed,
        encryption_secret_key=owner_enc, fingerprint=owner["fingerprint"],
    )
    pin_data: dict[str, str] = {}
    client = TeamVaultClient(
        None, SimpleNamespace(identity=local),
        RosterPins(lambda: pin_data, lambda value: pin_data.update(value)), _State(),
    )
    client._signed = AsyncMock(return_value={"accepted": [3], "skipped": []})
    return client, vault, member_id


@pytest.mark.asyncio
async def test_a_member_awaiting_approval_is_granted_only_after_the_approver_says_yes() -> None:
    from servonaut.services.vault.grant_processor import GrantProcessor

    client, vault, member_id = _owner_vault_with_waiting_member("awaiting_approval")
    asked: list = []

    declined = await GrantProcessor(client).process_auto_grants(
        vault, approval=lambda entry, sas, changed: asked.append((entry["user_id"], changed)) or False,
    )

    assert asked == [(3, False)]
    client._signed.assert_not_awaited()
    assert [entry["user_id"] for entry in declined["pending_confirmation"]] == [3]

    approved = await GrantProcessor(client).process_auto_grants(vault, approval=lambda *_: True)

    paths = [call.args[1] for call in client._signed.await_args_list]
    assert paths == [
        f"/api/v1/vaults/{vault['vault_id']}/recipients/3/approve",
        f"/api/v1/vaults/{vault['vault_id']}/grants",
    ]
    grants = client._signed.await_args_list[1].args[2]["grants"]
    assert [grant["recipient_identity_id"] for grant in grants] == [member_id]
    assert approved["pending_confirmation"] == []


def _owner_vault_with_reset_member(status: str):
    """Like the waiting-member vault, but the owner pinned user 3's former identity."""
    client, vault, member_id = _owner_vault_with_waiting_member(status)
    former = _identity(b"g" * 32, b"h" * 32, _FORMER_ID, 3, grantable=True)
    client._pins.observe(former)
    return client, vault, vault["identities"][member_id], former


@pytest.mark.asyncio
@pytest.mark.parametrize("status", ["identity_changed", "awaiting_grant", "awaiting_approval"])
async def test_a_member_with_a_changed_identity_stays_pending_until_the_approver_says_yes(status: str) -> None:
    from servonaut.services.vault.grant_processor import GrantProcessor

    client, vault, member, former = _owner_vault_with_reset_member(status)
    safety_number = crypto.safety_number(bytes.fromhex(member["fingerprint"]))

    unattended = await GrantProcessor(client).process_auto_grants(vault)

    assert unattended["pending_confirmation"] == [{
        "user_id": 3, "identity_id": member["identity_id"],
        "safety_number": safety_number, "identity_changed": True,
    }]
    client._signed.assert_not_awaited()
    assert client._pins.is_pinned(former)
    assert not client._pins.is_pinned(member)

    asked: list = []
    declined = await GrantProcessor(client).process_auto_grants(
        vault, approval=lambda entry, sas, changed: asked.append((entry["user_id"], sas, changed)) or False,
    )

    assert asked == [(3, safety_number, True)]
    client._signed.assert_not_awaited()
    assert [entry["identity_changed"] for entry in declined["pending_confirmation"]] == [True]
    assert not client._pins.is_pinned(member)

    approved = await GrantProcessor(client).process_auto_grants(vault, approval=lambda *_: True)

    paths = [call.args[1] for call in client._signed.await_args_list]
    assert paths == [
        f"/api/v1/vaults/{vault['vault_id']}/recipients/3/approve",
        f"/api/v1/vaults/{vault['vault_id']}/grants",
    ]
    grants = client._signed.await_args_list[1].args[2]["grants"]
    assert [grant["recipient_identity_id"] for grant in grants] == [member["identity_id"]]
    assert approved["pending_confirmation"] == []
    assert client._pins.is_pinned(member)
    assert client._pins.is_pinned(former)


@pytest.mark.asyncio
@pytest.mark.parametrize("status", ["identity_changed", "awaiting_grant"])
async def test_a_changed_member_identity_does_not_block_the_vault_and_is_not_trusted(status: str) -> None:
    from unittest.mock import AsyncMock

    client, vault, member, former = _owner_vault_with_reset_member(status)
    client._signed = AsyncMock(return_value=vault)

    assert (await client.get_vault(vault["vault_id"])) is vault
    assert client.open_my_grant(vault) == b"v" * 32
    assert client._pins.is_pinned(former)
    assert not client._pins.is_pinned(member)


def test_version_signed_by_a_changed_identity_fails_closed() -> None:
    member_id = "55555555-5555-4555-8555-555555555555"
    owner = _identity(b"a" * 32, b"b" * 32, _OWNER_ID, 1, grantable=True)
    former = _identity(b"g" * 32, b"h" * 32, _FORMER_ID, 3, grantable=True)
    replacement = _identity(b"e" * 32, b"f" * 32, member_id, 3, grantable=True)
    vault = _team_vault(
        creator_seed=b"e" * 32, creator_id=member_id,
        identities={_OWNER_ID: owner, member_id: replacement},
        roster_ids=[_OWNER_ID, member_id],
    )
    pin_data: dict[str, str] = {}
    pins = RosterPins(lambda: pin_data, lambda value: pin_data.update(value))
    pins.observe(former)
    state = _State()
    client = TeamVaultClient(None, SimpleNamespace(identity=None), pins, state)

    # IdentityPinChangedError is itself an IntegrityError, so the message matters.
    with pytest.raises(crypto.IntegrityError, match="creator is not pinned"):
        client.verify_vault(vault)
    assert not state.saved
    assert not pins.is_pinned(replacement)


def test_versions_signed_by_a_members_former_identity_still_verify() -> None:
    member_id = "55555555-5555-4555-8555-555555555555"
    owner = _identity(b"a" * 32, b"b" * 32, _OWNER_ID, 1, grantable=True)
    former = _identity(b"g" * 32, b"h" * 32, _FORMER_ID, 3, grantable=True)
    replacement = _identity(b"e" * 32, b"f" * 32, member_id, 3, grantable=True)
    vault = _team_vault(
        creator_seed=b"g" * 32, creator_id=_FORMER_ID,
        identities={_OWNER_ID: owner, _FORMER_ID: former, member_id: replacement},
        roster_ids=[_OWNER_ID, member_id],
    )
    pin_data: dict[str, str] = {}
    pins = RosterPins(lambda: pin_data, lambda value: pin_data.update(value))
    pins.observe(former)
    client = TeamVaultClient(None, SimpleNamespace(identity=None), pins, _State())

    assert client.verify_vault(vault)[0] == 1
    assert not pins.is_pinned(replacement)

    pins.observe(replacement, confirm_changed=True)

    assert client.verify_vault(vault)[0] == 1
    assert pins.is_pinned(former)


def _member_item(vault, *, author, author_seed):
    """A secret item whose content and wrap are both signed by *author*."""
    item_id = "77777777-7777-4777-8777-777777777777"  # leak-guard:allow — neutral placeholder id
    vault_id = vault["vault_id"]
    version_public = base64.b64decode(vault["versions"][0]["public_key"])
    item_key = b"k" * 32
    nonce, ciphertext = crypto.encrypt_item(
        item_key, json.dumps({"name": "token", "notes": "", "value": "opaque"}).encode("utf-8"),
        crypto.item_aad(vault_id, item_id, "secret", 1),
    )
    wrapped_key = crypto.seal(item_key, version_public)
    author_id = author["identity_id"]
    content_signature = crypto.sign(
        author_seed, crypto.item_content_message(vault_id, item_id, "secret", 1, nonce, ciphertext, None, author_id),
    )
    wrap_signature = crypto.sign(
        author_seed, crypto.item_wrap_message(vault_id, item_id, 1, 1, wrapped_key, ciphertext, author_id),
    )
    return {
        "item_id": item_id, "type": "secret", "revision": 1, "key_version": 1,
        "nonce": base64.b64encode(nonce).decode(), "ciphertext": base64.b64encode(ciphertext).decode(),
        "ciphertext_sha256": base64.b64encode(crypto.sha256(ciphertext)).decode(), "public_fingerprint": None,
        "author_identity_id": author_id, "content_signature": base64.b64encode(content_signature).decode(),
        "wrapped_item_key": base64.b64encode(wrapped_key).decode(), "wrapper_identity_id": author_id,
        "wrap_signature": base64.b64encode(wrap_signature).decode(),
    }


def test_item_signed_by_a_changed_identity_is_not_trusted_until_it_is_approved() -> None:
    client, vault, member, _former = _owner_vault_with_reset_member("identity_changed")
    service = VaultItemService(None, client)
    item = _member_item(vault, author=member, author_seed=b"e" * 32)

    with pytest.raises(VaultStateError, match="no trusted content"):
        service.read_item(vault, item)

    client._pins.observe(member, confirm_changed=True)

    assert service.read_item(vault, item)["value"] == "opaque"


def test_item_signed_by_a_members_former_identity_stays_readable() -> None:
    client, vault, member, former = _owner_vault_with_reset_member("identity_changed")
    vault["identities"][former["identity_id"]] = former
    service = VaultItemService(None, client)
    item = _member_item(vault, author=former, author_seed=b"g" * 32)

    assert service.read_item(vault, item)["value"] == "opaque"

    client._pins.observe(member, confirm_changed=True)

    assert service.read_item(vault, item)["value"] == "opaque"


@pytest.mark.asyncio
@pytest.mark.parametrize("status", ["identity_changed", "awaiting_grant", "awaiting_approval", "granted"])
async def test_rotation_leaves_a_changed_member_out_until_the_approver_says_yes(status: str) -> None:
    from servonaut.services.vault.rotation import RotationService

    client, vault, member, former = _owner_vault_with_reset_member(status)
    local = client._identity_store.identity
    rotation = RotationService(client, None)
    new_key = b"w" * 32
    new_public = crypto.x25519_public(new_key)

    grants = await rotation._recipient_grants(vault, 2, new_public, new_key, local, None)

    assert [grant["recipient_identity_id"] for grant in grants] == [_OWNER_ID]
    client._signed.assert_not_awaited()
    assert not client._pins.is_pinned(member)

    asked: list = []
    grants = await rotation._recipient_grants(
        vault, 2, new_public, new_key, local,
        lambda entry, sas, changed: asked.append((entry["user_id"], changed)) or True,
    )

    assert asked == [(3, True)]
    assert [grant["recipient_identity_id"] for grant in grants] == [_OWNER_ID, member["identity_id"]]
    assert [call.args[1] for call in client._signed.await_args_list] == [
        f"/api/v1/vaults/{vault['vault_id']}/recipients/3/approve",
    ]
    assert client._pins.is_pinned(member)


def test_rotation_does_not_seal_to_an_escrow_registered_by_a_changed_identity() -> None:
    from servonaut.services.vault.rotation import RotationService

    client, vault, member, former = _owner_vault_with_reset_member("identity_changed")
    vault["roster"][1]["role"] = "owner"
    escrow_id = "88888888-8888-4888-8888-888888888888"  # leak-guard:allow — neutral placeholder id
    escrow_public = crypto.x25519_public(b"x" * 32)
    signature = crypto.sign(
        b"e" * 32,
        crypto.escrow_message(vault["vault_id"], escrow_id, escrow_public, "offline", member["identity_id"]),
    )
    vault["escrow"] = [{
        "escrow_id": escrow_id, "owner_identity_id": member["identity_id"], "label": "offline",
        "enc_public_key": base64.b64encode(escrow_public).decode(),
        "signature": base64.b64encode(signature).decode(),
    }]
    rotation = RotationService(client, None)
    local = client._identity_store.identity
    new_key = b"w" * 32
    new_public = crypto.x25519_public(new_key)

    with pytest.raises(VaultRotationBlockedError, match="escrow key belongs to a member"):
        rotation._escrow_grants(vault, 2, new_public, new_key, local)

    client._pins.observe(member, confirm_changed=True)

    grants = rotation._escrow_grants(vault, 2, new_public, new_key, local)
    assert [grant["escrow_id"] for grant in grants] == [escrow_id]


def test_own_reset_identity_is_trusted_from_custody_not_from_a_stale_pin() -> None:
    client, vault, _member_id = _owner_vault_with_waiting_member("granted")
    own = vault["identities"][_OWNER_ID]
    client._pins.observe(_identity(b"x" * 32, b"y" * 32, "99999999-9999-4999-8999-999999999999", 1, grantable=True))  # leak-guard:allow — neutral placeholder id
    assert not client._pins.is_pinned(own)

    client.verify_vault(vault)

    assert client._pins.is_pinned(own)
    item = _member_item(vault, author=own, author_seed=b"a" * 32)
    assert VaultItemService(None, client).read_item(vault, item)["value"] == "opaque"


@pytest.mark.asyncio
async def test_a_granted_member_with_a_stale_pin_is_confirmed_without_a_new_grant() -> None:
    from servonaut.services.vault.grant_processor import GrantProcessor

    client, vault, member, former = _owner_vault_with_reset_member("granted")
    safety_number = crypto.safety_number(bytes.fromhex(member["fingerprint"]))

    unattended = await GrantProcessor(client).process_auto_grants(vault)

    assert unattended["pending_confirmation"] == [{
        "user_id": 3, "identity_id": member["identity_id"],
        "safety_number": safety_number, "identity_changed": True, "already_granted": True,
    }]
    assert client._pins.is_pinned(former) and not client._pins.is_pinned(member)

    asked: list = []
    approved = await GrantProcessor(client).process_auto_grants(
        vault, approval=lambda entry, sas, changed: asked.append((entry["user_id"], sas, changed)) or True,
    )

    assert asked == [(3, safety_number, True)]
    assert approved["pending_confirmation"] == []
    assert client._pins.is_pinned(member)
    client._signed.assert_not_awaited()


def _summary(item: dict) -> dict:
    """The list metadata the service returns for an item (no ciphertext)."""
    return {key: item[key] for key in ("item_id", "revision", "author_identity_id", "wrapper_identity_id")}


def _rotation_with_items(client, item):
    from unittest.mock import AsyncMock

    from servonaut.services.vault.rotation import RotationService

    items = VaultItemService(None, client)
    items.get_item = AsyncMock(return_value=item)
    return RotationService(client, items), items


@pytest.mark.asyncio
async def test_rotation_refuses_an_item_signed_by_an_unapproved_identity() -> None:
    client, vault, member, _former = _owner_vault_with_reset_member("identity_changed")
    item = _member_item(vault, author=member, author_seed=b"e" * 32)
    rotation, items = _rotation_with_items(client, item)
    summaries = [_summary(item)]

    with pytest.raises(VaultRotationBlockedError, match=f"vault item {item['item_id']} was written by Member") as blocked:
        await rotation._trusted_items(vault, vault["vault_id"], summaries)
    # The refusal is user-safe, so the item and the remedy reach the person.
    assert vault_failure_reason(blocked.value) == str(blocked.value)

    client._pins.observe(member, confirm_changed=True)

    # Approved: nothing more to check, the item is re-wrapped from its metadata.
    assert await rotation._trusted_items(vault, vault["vault_id"], summaries) == summaries


@pytest.mark.asyncio
@pytest.mark.parametrize("removal", ["downgraded", "removed", "never_pinned"])
async def test_rotation_rewraps_items_of_a_downgraded_removed_or_never_pinned_author_from_metadata(removal: str) -> None:
    client, vault, member, former = _owner_vault_with_reset_member("identity_changed")
    author, seed = former, b"g" * 32
    if removal == "never_pinned":
        client, vault, _member_id = _owner_vault_with_waiting_member("granted")
        author, seed = vault["identities"][_member_id], b"e" * 32
    vault["identities"][author["identity_id"]] = author
    if removal == "downgraded":
        for entry in vault["roster"]:
            if entry.get("user_id") == 3:
                entry["role"] = "viewer"
    elif removal == "removed":
        vault["roster"] = [entry for entry in vault["roster"] if entry.get("user_id") != 3]
    item = _member_item(vault, author=author, author_seed=seed)
    rotation, items = _rotation_with_items(client, item)
    summary = _summary(item)

    assert await rotation._trusted_items(vault, vault["vault_id"], [summary]) == [summary]
    items.get_item.assert_not_awaited()


@pytest.mark.asyncio
async def test_rotation_rewraps_an_item_whose_author_is_absent_from_the_identity_map() -> None:
    client, vault, member, _former = _owner_vault_with_reset_member("identity_changed")
    item = _member_item(vault, author=member, author_seed=b"e" * 32)
    del vault["identities"][member["identity_id"]]
    rotation, items = _rotation_with_items(client, item)

    assert await rotation._trusted_items(vault, vault["vault_id"], [_summary(item)]) == [_summary(item)]
    items.get_item.assert_not_awaited()


@pytest.mark.asyncio
async def test_rotation_fetches_only_the_items_an_unapproved_identity_signed() -> None:
    client, vault, member, former = _owner_vault_with_reset_member("identity_changed")
    owner = vault["identities"][_OWNER_ID]
    vault["identities"][former["identity_id"]] = former
    flagged = _item_wrapped_by(
        vault, _member_item(vault, author=member, author_seed=b"e" * 32), wrapper=owner, wrapper_seed=b"a" * 32,
    )
    other = {**_member_item(vault, author=former, author_seed=b"g" * 32), "item_id": "99999999-9999-4999-8999-999999999999"}  # leak-guard:allow — neutral placeholder id
    deleted = {**_summary(other), "item_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "deleted": True}  # leak-guard:allow — neutral placeholder id
    rotation, items = _rotation_with_items(client, flagged)

    result = await rotation._trusted_items(
        vault, vault["vault_id"], [_summary(flagged), _summary(other), deleted],
    )

    # The changed identity's item is checked in full (its current wrap is trusted);
    # the former identity's item is re-wrapped from metadata; deleted ones are dropped.
    assert result == [flagged, _summary(other)]
    items.get_item.assert_awaited_once_with(vault["vault_id"], flagged["item_id"])


@pytest.mark.asyncio
async def test_rotation_never_seals_to_an_awaiting_member_before_the_approver_accepts() -> None:
    from servonaut.services.vault.rotation import RotationService

    client, vault, member_id = _owner_vault_with_waiting_member("awaiting_approval")
    member = vault["identities"][member_id]
    rotation = RotationService(client, None)
    local = client._identity_store.identity
    new_key = b"w" * 32
    new_public = crypto.x25519_public(new_key)

    assert len(await rotation._recipient_grants(vault, 2, new_public, new_key, local, None)) == 1
    assert len(await rotation._recipient_grants(
        vault, 2, new_public, new_key, local, lambda entry, sas, changed: False)) == 1
    assert client._pins._load().get("3") is None

    grants = await rotation._recipient_grants(vault, 2, new_public, new_key, local, lambda entry, sas, changed: True)
    assert len(grants) == 2
    assert client._pins.is_pinned(member)


def test_rotation_seals_to_an_escrow_owned_by_a_never_pinned_identity() -> None:
    from servonaut.services.vault.rotation import RotationService

    client, vault, member_id = _owner_vault_with_waiting_member("granted")
    member = vault["identities"][member_id]
    vault["roster"][1]["role"] = "owner"
    escrow_id = "88888888-8888-4888-8888-888888888888"  # leak-guard:allow — neutral placeholder id
    escrow_public = crypto.x25519_public(b"x" * 32)
    signature = crypto.sign(
        b"e" * 32, crypto.escrow_message(vault["vault_id"], escrow_id, escrow_public, "offline", member_id),
    )
    vault["escrow"] = [{
        "escrow_id": escrow_id, "owner_identity_id": member_id, "label": "offline",
        "enc_public_key": base64.b64encode(escrow_public).decode(),
        "signature": base64.b64encode(signature).decode(),
    }]
    new_key = b"w" * 32

    grants = RotationService(client, None)._escrow_grants(
        vault, 2, crypto.x25519_public(new_key), new_key, client._identity_store.identity,
    )

    assert [grant["escrow_id"] for grant in grants] == [escrow_id]
    assert not client._pins.is_pinned(member)


def test_unapproved_change_predicate() -> None:
    owner = _identity(b"a" * 32, b"b" * 32, _OWNER_ID, 1, grantable=True)
    former = _identity(b"g" * 32, b"h" * 32, _FORMER_ID, 3, grantable=True)
    new = _identity(b"e" * 32, b"f" * 32, "55555555-5555-4555-8555-555555555555", 3, grantable=True)
    pin_data: dict[str, str] = {}
    pins = RosterPins(lambda: pin_data, lambda value: pin_data.update(value))

    assert pins.is_unapproved_change(former) is False  # never pinned: trust on first use
    pins.observe(former)
    assert pins.is_unapproved_change(former) is False  # the current pin
    assert pins.is_unapproved_change(new) is True  # a different identity for a pinned user
    assert pins.is_unapproved_change(owner) is False  # another user, never pinned
    pins.observe(new, confirm_changed=True)
    assert pins.is_unapproved_change(new) is False
    assert pins.is_unapproved_change(former) is False  # kept historic pin after re-approval


def _item_wrapped_by(vault, item, *, wrapper, wrapper_seed):
    """*item* with its wrap re-signed by *wrapper* for the current version."""
    wrapped_key = base64.b64decode(item["wrapped_item_key"])
    ciphertext = base64.b64decode(item["ciphertext"])
    signature = crypto.sign(wrapper_seed, crypto.item_wrap_message(
        vault["vault_id"], item["item_id"], item["revision"], item["key_version"],
        wrapped_key, ciphertext, wrapper["identity_id"],
    ))
    return {**item, "wrapper_identity_id": wrapper["identity_id"],
            "wrap_signature": base64.b64encode(signature).decode()}


def test_item_by_a_never_pinned_listed_signer_reads_as_before() -> None:
    client, vault, member_id = _owner_vault_with_waiting_member("granted")
    member = vault["identities"][member_id]
    item = _member_item(vault, author=member, author_seed=b"e" * 32)

    assert VaultItemService(None, client).read_item(vault, item)["value"] == "opaque"


def test_item_by_a_changed_author_with_a_current_wrap_by_a_pinned_admin_reads() -> None:
    client, vault, member, _former = _owner_vault_with_reset_member("identity_changed")
    owner = vault["identities"][_OWNER_ID]
    item = _item_wrapped_by(
        vault, _member_item(vault, author=member, author_seed=b"e" * 32), wrapper=owner, wrapper_seed=b"a" * 32,
    )

    assert VaultItemService(None, client).read_item(vault, item)["value"] == "opaque"


def test_item_wrapped_by_an_unapproved_admin_is_refused_until_approved() -> None:
    client, vault, member, _former = _owner_vault_with_reset_member("identity_changed")
    vault["roster"][1]["role"] = "admin"
    item = _member_item(vault, author=member, author_seed=b"e" * 32)
    item["author_identity_id"] = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"  # not in the identity map  leak-guard:allow
    service = VaultItemService(None, client)

    with pytest.raises(VaultStateError, match="no trusted content"):
        service.read_item(vault, item)

    client._pins.observe(member, confirm_changed=True)

    assert service.read_item(vault, item)["value"] == "opaque"


@pytest.mark.asyncio
async def test_a_blocked_rotation_does_not_stop_the_approval_step() -> None:
    from unittest.mock import AsyncMock

    from servonaut.services.vault.command_service import VaultCommandService
    from servonaut.services.vault.display import grant_summary

    vault = {
        "vault_id": "22222222-2222-4222-8222-222222222222", "my_role": "owner",
        "rotation": {"required": True}, "permissions": {"grant": True},
    }
    run = {"accepted": [], "skipped": [], "pending_confirmation": [], "vault": {"vault_id": vault["vault_id"]}}
    blocker = VaultRotationBlockedError("Key rotation did not run: example")
    service = SimpleNamespace(
        store=SimpleNamespace(identity=object()),
        vaults=SimpleNamespace(get_vault=AsyncMock(return_value=vault)),
        rotation=SimpleNamespace(rotate=AsyncMock(side_effect=blocker)),
        grants=SimpleNamespace(process_auto_grants=AsyncMock(return_value=dict(run))),
        config=SimpleNamespace(vault=SimpleNamespace(auto_grant=True)),
    )

    results = await VaultCommandService.process_grants(service, vault_id=vault["vault_id"])

    service.grants.process_auto_grants.assert_awaited_once()
    assert results[0]["rotation_blocked"] == "Key rotation did not run: example"
    assert "Key rotation did not run: example" in grant_summary(results)

    service.config.vault.auto_grant = False
    with pytest.raises(VaultRotationBlockedError):
        await VaultCommandService.process_grants(service, vault_id=vault["vault_id"])


@pytest.mark.asyncio
async def test_a_blocked_rotation_runs_again_once_a_changed_identity_is_approved() -> None:
    from unittest.mock import AsyncMock

    from servonaut.services.vault.command_service import VaultCommandService
    from servonaut.services.vault.grant_processor import GrantProcessor

    client, vault, member, _former = _owner_vault_with_reset_member("identity_changed")
    vault.update({"my_role": "owner", "rotation": {"required": True}, "permissions": {"grant": True}, "kind": "team"})
    item = _member_item(vault, author=member, author_seed=b"e" * 32)
    rotation, _items = _rotation_with_items(client, item)
    rotation._all_item_metadata = AsyncMock(return_value=[_summary(item)])
    rotated: list[str] = []

    async def rotate(vault_id: str) -> dict:
        await rotation._trusted_items(vault, vault_id, [_summary(item)])
        rotated.append(vault_id)
        return {}

    service = SimpleNamespace(
        store=SimpleNamespace(identity=object()),
        vaults=SimpleNamespace(get_vault=AsyncMock(return_value=vault)),
        rotation=SimpleNamespace(rotate=rotate),
        grants=GrantProcessor(client),
        config=SimpleNamespace(vault=SimpleNamespace(auto_grant=True)),
    )
    declined = await VaultCommandService.process_grants(
        service, vault_id=vault["vault_id"], approval=lambda *_: False,
    )
    assert rotated == []
    assert "Key rotation did not run" in declined[0]["rotation_blocked"]

    approved = await VaultCommandService.process_grants(
        service, vault_id=vault["vault_id"], approval=lambda *_: True,
    )
    assert rotated == [vault["vault_id"]]
    assert "rotation_blocked" not in approved[0]


@pytest.mark.asyncio
async def test_a_rotation_still_blocked_after_an_approval_is_reported() -> None:
    from unittest.mock import AsyncMock

    from servonaut.services.vault.command_service import VaultCommandService

    vault = {
        "vault_id": "22222222-2222-4222-8222-222222222222", "my_role": "owner",
        "rotation": {"required": True}, "permissions": {"grant": True},
    }
    blocker = VaultRotationBlockedError("Key rotation did not run: example")

    async def approving(vault, *, approval):
        await approval({"user_id": 3}, "12345", True)
        return {"vault": {"vault_id": vault["vault_id"]}}

    rotate = AsyncMock(side_effect=blocker)
    service = SimpleNamespace(
        store=SimpleNamespace(identity=object()),
        vaults=SimpleNamespace(get_vault=AsyncMock(return_value=vault)),
        rotation=SimpleNamespace(rotate=rotate),
        grants=SimpleNamespace(process_auto_grants=approving),
        config=SimpleNamespace(vault=SimpleNamespace(auto_grant=True)),
    )

    results = await VaultCommandService.process_grants(service, vault_id=vault["vault_id"], approval=lambda *_: True)

    assert rotate.await_count == 2
    assert results[0]["rotation_blocked"] == "Key rotation did not run: example"


def test_a_blocked_rotation_is_logged_once_per_vault_without_names_or_items(caplog) -> None:
    import logging

    from servonaut.services.vault import background

    background._LOGGED_BLOCKED_ROTATIONS.clear()
    reason = "Key rotation did not run: vault item item-1 was written by Member Name, whose identity is new"
    run = {"vault": {"vault_id": "v-1"}, "rotation_blocked": reason}
    with caplog.at_level(logging.WARNING, logger=background.logger.name):
        background.log_blocked_rotations([run])
        background.log_blocked_rotations([dict(run)])
        background.log_blocked_rotations([{**run, "vault": {"vault_id": "v-2"}}])

    messages = [record.getMessage() for record in caplog.records]
    assert len(messages) == 2
    assert "v-1" in messages[0] and "v-2" in messages[1]
    assert not any("Member Name" in message or "item-1" in message for message in messages)
    background._LOGGED_BLOCKED_ROTATIONS.clear()


@pytest.mark.asyncio
async def test_polling_logs_a_rotation_that_raised_blocked_once(caplog) -> None:
    import asyncio
    import logging
    from unittest.mock import MagicMock

    from servonaut.services.vault import background

    background._LOGGED_BLOCKED_ROTATIONS.clear()
    calls = {"n": 0}

    async def process_grants(*, interactive):
        calls["n"] += 1
        if calls["n"] > 2:
            raise asyncio.CancelledError
        blocker = VaultRotationBlockedError("Key rotation did not run: item-1 by Member Name")
        blocker.vault_id = "v-1"
        raise blocker

    service = SimpleNamespace(
        unlock_existing_identity=MagicMock(return_value=True), process_grants=process_grants,
        poll_interval_seconds=0,
    )
    with caplog.at_level(logging.WARNING, logger=background.logger.name), pytest.raises(asyncio.CancelledError):
        await background.poll_vault(service, discovered=True)

    messages = [record.getMessage() for record in caplog.records]
    assert len(messages) == 1 and "v-1" in messages[0]
    assert "Member Name" not in messages[0] and "item-1" not in messages[0]
    background._LOGGED_BLOCKED_ROTATIONS.clear()


@pytest.mark.asyncio
async def test_a_rotation_blocked_key_from_the_service_response_is_ignored() -> None:
    from unittest.mock import AsyncMock

    from servonaut.services.vault.command_service import VaultCommandService
    from servonaut.services.vault.display import grant_summary

    vault = {
        "vault_id": "22222222-2222-4222-8222-222222222222", "my_role": "owner",
        "rotation": {"required": False}, "permissions": {"grant": True},
    }
    run = {"accepted": [], "skipped": [], "pending_confirmation": [], "vault": {"vault_id": vault["vault_id"]},
           "rotation_blocked": "server text"}
    service = SimpleNamespace(
        store=SimpleNamespace(identity=object()),
        vaults=SimpleNamespace(get_vault=AsyncMock(return_value=vault)),
        rotation=SimpleNamespace(rotate=AsyncMock()),
        grants=SimpleNamespace(process_auto_grants=AsyncMock(return_value=run)),
        config=SimpleNamespace(vault=SimpleNamespace(auto_grant=True)),
    )

    results = await VaultCommandService.process_grants(service, vault_id=vault["vault_id"])

    assert "rotation_blocked" not in results[0]
    assert "server text" not in grant_summary(results)
    assert "bad\x1b[31mtext" not in grant_summary([{**run, "rotation_blocked": "bad\x1b[31mtext"}])


@pytest.mark.asyncio
async def test_an_identity_declaring_another_user_is_neither_prompted_nor_pinned() -> None:
    from servonaut.services.vault.grant_processor import GrantProcessor

    client, vault, member, former = _owner_vault_with_reset_member("granted")
    for entry in vault["roster"]:
        if entry.get("user_id") == 3:
            entry["identity"] = {**member, "user_id": 4}
    asked: list = []

    run = await GrantProcessor(client).process_auto_grants(
        vault, approval=lambda *args: asked.append(args) or True,
    )

    assert asked == []
    assert run["pending_confirmation"] == []
    assert client._pins.is_pinned(former) and not client._pins.is_pinned(member)
    client._signed.assert_not_awaited()


def test_an_already_granted_member_is_not_said_to_wait_for_access() -> None:
    from servonaut.services.vault.display import grant_summary, member_approval_lines

    granted = {"user_id": 3, "display_name": "Member", "role": "member", "status": "granted"}
    lines = member_approval_lines(granted, "12345", True)
    assert lines[0] == "Member (member) has a changed vault identity that needs your approval."
    assert not any("waiting for access" in line for line in lines)
    assert member_approval_lines({**granted, "status": "identity_changed"}, "12345", True)[0] == (
        "Member (member) is waiting for access to this vault."
    )

    run = {"pending_confirmation": [{"user_id": 3, "identity_changed": True, "already_granted": True}]}
    assert grant_summary([run]) == "1 member has a changed vault identity that needs approval."
    mixed = {"pending_confirmation": [
        {"user_id": 3, "identity_changed": True, "already_granted": True},
        {"user_id": 4, "identity_changed": False},
    ]}
    assert grant_summary([mixed]) == (
        "1 member still needs approval before getting access. "
        "1 member has a changed vault identity that needs approval."
    )
