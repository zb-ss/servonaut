from __future__ import annotations

import base64
import json
from dataclasses import replace
from types import SimpleNamespace

import pytest

from servonaut.services.format2_switch import release_switch
from servonaut.services.vault.safety_numbers import json_fields
from servonaut.services.vault import crypto
from tests.services.vault.fake_state import FakeState
from servonaut.services.vault.items import VaultItemService
from servonaut.services.vault.roster_pins import IdentityPinChangedError, RosterPins
from servonaut.services.vault.errors import vault_failure_reason
from servonaut.services.vault.team_vault_client import (
    PendingIdentity,
    TeamVaultClient,
    VaultIdentityApprovalNeeded,
    VaultItemSignerNotApproved,
    VaultRotationBlockedError,
    VaultStateError,
)


class _State(FakeState):
    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self.saved = False
    def ask_before_access(self, _vault_id): return None
    def confirm_access(self, _vault_id, _user_id, _fingerprint): pass
    def record_item_revision(self, _item_id, _revision): pass
    def record_vault_head(self, vault_id, version, record_hash, checked_against=None, *, also=None):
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
    state = _State(pins=lambda: pin_data)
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
    held: dict[str, str] = {}
    pins = RosterPins(lambda: held, held.update)
    return TeamVaultClient(None, SimpleNamespace(identity=identity), pins, _State(pins=lambda: held)), vault, vault_secret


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
        # As the service sends it: every row names its user and says whose identity it shows.
        "roster": [{"user_id": identities[identity_id]["user_id"], "identity": {
            name: identities[identity_id][name] for name in ("identity_id", "user_id", "fingerprint")
        }} for identity_id in roster_ids],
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
    client = TeamVaultClient(None, SimpleNamespace(identity=None), pins, _State(pins=lambda: pin_data))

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
    held: dict[str, str] = {}
    state = _State(pins=lambda: held)
    client = TeamVaultClient(None, SimpleNamespace(identity=None), RosterPins(lambda: held, held.update), state)

    with pytest.raises(crypto.VaultCryptoError):
        client.verify_vault(vault)
    assert not state.saved


def test_unpinned_identity_outside_the_roster_is_untrusted_but_does_not_fail_the_vault() -> None:
    owner = _identity(b"a" * 32, b"b" * 32, _OWNER_ID, 1, grantable=True)
    former = _identity(b"c" * 32, b"d" * 32, _UNCONFIRMED_ID, 2, grantable=True)
    vault = _team_vault(
        creator_seed=b"a" * 32, creator_id=_OWNER_ID,
        identities={_OWNER_ID: owner, _UNCONFIRMED_ID: former},
        roster_ids=[_OWNER_ID],
    )
    pin_data: dict[str, str] = {}
    pins = RosterPins(lambda: pin_data, lambda value: pin_data.update(value))
    client = TeamVaultClient(None, SimpleNamespace(identity=None), pins, _State(pins=lambda: pin_data))

    assert client.verify_vault(vault)[0] == 1
    assert not pins.is_pinned(former)
    assert client.pending_identities(vault) == [PendingIdentity(
        user_id=2, identity_id=_UNCONFIRMED_ID, fingerprint=former["fingerprint"],
        retired=True, blocks_vault=False,
    )]


def _newer_row_keys() -> dict:
    """What a waiting row says besides, with the newer format on: nobody here has published keys."""
    return json_fields(None) if release_switch().ready else {}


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
        RosterPins(lambda: pin_data, lambda value: pin_data.update(value)), _State(pins=lambda: pin_data),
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
        RosterPins(lambda: pin_data, lambda value: pin_data.update(value)), _State(pins=lambda: pin_data),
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
        "safety_number": safety_number, "identity_changed": True, **_newer_row_keys(),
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
    state = _State(pins=lambda: pin_data)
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
    client = TeamVaultClient(None, SimpleNamespace(identity=None), pins, _State(pins=lambda: pin_data))

    assert client.verify_vault(vault)[0] == 1
    assert not pins.is_pinned(replacement)

    pins.observe(replacement, confirm_changed=True)

    assert client.verify_vault(vault)[0] == 1
    assert pins.is_pinned(former)


def _member_item(vault, *, author, author_seed, item_id="77777777-7777-4777-8777-777777777777"):  # leak-guard:allow — neutral placeholder id
    """A secret item whose content and wrap are both signed by *author*."""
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

    with pytest.raises(VaultItemSignerNotApproved, match="not approved on this computer"):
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
    vault["roster"][0]["role"], vault["roster"][1]["role"] = "admin", "owner"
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
        "safety_number": safety_number, "identity_changed": True, **_newer_row_keys(), "already_granted": True,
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
    fields = ("item_id", "type", "revision", "key_version", "author_identity_id", "wrapper_identity_id")
    return {key: item[key] for key in fields}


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

    with pytest.raises(VaultRotationBlockedError, match=f"vault item {item['item_id']} was saved by Member") as blocked:
        await rotation._trusted_items(vault, vault["vault_id"], summaries)
    # The refusal is user-safe, so the item and the remedy reach the person.
    assert vault_failure_reason(blocked.value) == str(blocked.value)

    client._pins.observe(member, confirm_changed=True)

    assert await rotation._trusted_items(vault, vault["vault_id"], summaries) == [item]


@pytest.mark.asyncio
@pytest.mark.parametrize("removal", ["downgraded", "removed", "never_pinned"])
async def test_rotation_rewraps_items_of_a_downgraded_removed_or_never_pinned_author(removal: str) -> None:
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

    assert await rotation._trusted_items(vault, vault["vault_id"], [_summary(item)]) == [item]
    items.get_item.assert_awaited_once_with(vault["vault_id"], item["item_id"])


@pytest.mark.asyncio
async def test_rotation_stops_at_an_item_whose_author_is_absent_from_the_identity_map() -> None:
    client, vault, member, _former = _owner_vault_with_reset_member("identity_changed")
    item = _member_item(vault, author=member, author_seed=b"e" * 32)
    del vault["identities"][member["identity_id"]]
    rotation, _items = _rotation_with_items(client, item)

    with pytest.raises(VaultRotationBlockedError, match=f"vault item {item['item_id']} could not be verified"):
        await rotation._trusted_items(vault, vault["vault_id"], [_summary(item)])


@pytest.mark.asyncio
async def test_rotation_checks_every_live_item_and_skips_deleted_ones() -> None:
    client, vault, member, former = _owner_vault_with_reset_member("identity_changed")
    owner = vault["identities"][_OWNER_ID]
    vault["identities"][former["identity_id"]] = former
    first = _item_wrapped_by(
        vault, _member_item(vault, author=member, author_seed=b"e" * 32), wrapper=owner, wrapper_seed=b"a" * 32,
    )
    second = _member_item(
        vault, author=former, author_seed=b"g" * 32, item_id="99999999-9999-4999-8999-999999999999",  # leak-guard:allow — neutral placeholder id
    )
    deleted = {**_summary(second), "item_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "deleted": True}  # leak-guard:allow — neutral placeholder id
    rotation, items = _rotation_with_items(client, first)
    items.get_item.side_effect = [first, second]

    result = await rotation._trusted_items(
        vault, vault["vault_id"], [_summary(first), _summary(second), deleted],
    )

    assert result == [first, second]
    assert [call.args[1] for call in items.get_item.await_args_list] == [first["item_id"], second["item_id"]]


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
    vault["roster"][0]["role"], vault["roster"][1]["role"] = "admin", "owner"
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

    with pytest.raises(VaultItemSignerNotApproved, match="not approved on this computer"):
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
        vaults=SimpleNamespace(
            fetch_vault=AsyncMock(return_value=vault), access_blockers=lambda _vault: [], key_change_due=lambda _vault_id: False,
            pending_identities=lambda _vault: [],
        ),
        identity_review=SimpleNamespace(review=AsyncMock(return_value={"approved": [], "pending": []})),
        rotation=SimpleNamespace(rotate=AsyncMock(side_effect=blocker)),
        grants=SimpleNamespace(process_auto_grants=AsyncMock(return_value=dict(run))),
        config=SimpleNamespace(vault=SimpleNamespace(auto_grant=True)),
    )

    results = await VaultCommandService.process_grants(service, vault_id=vault["vault_id"])

    service.grants.process_auto_grants.assert_awaited_once()
    assert results[0]["rotation_blocked"] == "Key rotation did not run: example"
    assert "Key rotation did not run: example" in grant_summary(results)

    # With automatic grants off the run still exists (identity approvals run), so the refusal is shown on it.
    service.config.vault.auto_grant = False
    service.grants.process_auto_grants.reset_mock()
    results = await VaultCommandService.process_grants(service, vault_id=vault["vault_id"])
    service.grants.process_auto_grants.assert_not_awaited()
    assert results[0]["rotation_blocked"] == "Key rotation did not run: example"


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
        vaults=SimpleNamespace(
            fetch_vault=AsyncMock(return_value=vault), access_blockers=lambda _vault: [], key_change_due=lambda _vault_id: False,
            pending_identities=lambda _vault: [],
        ),
        identity_review=SimpleNamespace(review=AsyncMock(return_value={"approved": [], "pending": []})),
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
        vaults=SimpleNamespace(
            fetch_vault=AsyncMock(return_value=vault), access_blockers=lambda _vault: [], key_change_due=lambda _vault_id: False,
            pending_identities=lambda _vault: [],
        ),
        identity_review=SimpleNamespace(review=AsyncMock(return_value={"approved": [], "pending": []})),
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
        vaults=SimpleNamespace(
            fetch_vault=AsyncMock(return_value=vault), access_blockers=lambda _vault: [], key_change_due=lambda _vault_id: False,
            pending_identities=lambda _vault: [],
        ),
        identity_review=SimpleNamespace(review=AsyncMock(return_value={"approved": [], "pending": []})),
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


# --- identity approval: a vault closed by an identity this computer has not approved ---------------------------

_ADMIN_NEW_ID = "55555555-5555-4555-8555-555555555555"
_ADMIN_OLD_ID = _FORMER_ID
_LOCAL_ID = "99999999-9999-4999-8999-999999999999"  # leak-guard:allow — neutral placeholder id
_SEEDS = {
    _OWNER_ID: (b"a" * 32, b"b" * 32, 1),
    _ADMIN_NEW_ID: (b"e" * 32, b"f" * 32, 3),
    _ADMIN_OLD_ID: (b"g" * 32, b"h" * 32, 3),
    _LOCAL_ID: (b"i" * 32, b"j" * 32, 4),
}


class _Scenario(SimpleNamespace):
    """A member's computer (user 4) looking at a vault an admin (user 3) may have closed."""


def _closed_vault(*, version_creators=(_OWNER_ID,), granter=_OWNER_ID, admin_pin="former",
                  extra_identities=(), roster_admin=True, grant_sig_seed=None):
    identities = {
        identity_id: _identity(seed, enc, identity_id, user_id, grantable=True)
        for identity_id, (seed, enc, user_id) in _SEEDS.items()
    }
    # The service always says what state an identity is in.
    for identity_id, wire in identities.items():
        wire["status"] = "retired" if identity_id == _ADMIN_OLD_ID else "active"
    if _ADMIN_OLD_ID not in version_creators and granter != _ADMIN_OLD_ID and _ADMIN_OLD_ID not in extra_identities:
        del identities[_ADMIN_OLD_ID]
    vault_id = "22222222-2222-4222-8222-222222222222"
    scope = "team:33333333-3333-4333-8333-333333333333"
    versions, previous, publics = [], crypto.ZERO_HASH, []
    for number, creator in enumerate(version_creators, start=1):
        public = crypto.x25519_public(bytes([number]) * 32)
        publics.append(public)
        message = crypto.version_message(vault_id, scope, number, public, previous, creator)
        signature = crypto.sign(_SEEDS[creator][0], message)
        previous = crypto.record_hash(message, signature)
        versions.append({
            "version": number, "public_key": base64.b64encode(public).decode(),
            "prev_hash": base64.b64encode(versions and base64.b64decode(versions[-1]["record_hash"]) or crypto.ZERO_HASH).decode(),
            "record_hash": base64.b64encode(previous).decode(), "creator_identity_id": creator,
            "signature": base64.b64encode(signature).decode(),
        })
    roster = [{"user_id": 1, "role": "owner", "status": "granted", "identity": identities[_OWNER_ID], "display_name": "Owner"}]
    if roster_admin:
        roster.append({"user_id": 3, "role": "admin", "status": "granted", "identity": identities[_ADMIN_NEW_ID], "display_name": "Admin"})
    roster.append({"user_id": 4, "role": "member", "status": "granted", "identity": identities[_LOCAL_ID], "display_name": "Me"})
    local_seed, local_enc, _uid = _SEEDS[_LOCAL_ID]
    top = len(versions)
    sealed = crypto.seal(bytes([top]) * 32, crypto.x25519_public(local_enc))
    grant_message = crypto.grant_message(
        vault_id, scope, top, publics[-1], 4, _LOCAL_ID, bytes.fromhex(identities[_LOCAL_ID]["fingerprint"]),
        sealed, granter,
    )
    vault = {
        "vault_id": vault_id, "kind": "team", "scope": scope, "current_version": top, "versions": versions,
        "identities": identities, "roster": roster,
        "my_grant": {
            "version": top, "sealed_private_key": base64.b64encode(sealed).decode(), "granter_identity_id": granter,
            "signature": base64.b64encode(crypto.sign(grant_sig_seed or _SEEDS[granter][0], grant_message)).decode(),
        },
    }
    pin_data: dict[str, str] = {}
    pins = RosterPins(lambda: pin_data, lambda value: pin_data.update(value))
    pins.observe(identities[_OWNER_ID])
    if admin_pin == "former":
        pins.observe(_identity(*_SEEDS[_ADMIN_OLD_ID][:2], _ADMIN_OLD_ID, 3, grantable=True))
    elif admin_pin == "new":
        pins.observe(identities[_ADMIN_NEW_ID])
    local = SimpleNamespace(
        identity_id=_LOCAL_ID, user_id=4, signing_seed=local_seed, encryption_secret_key=local_enc,
        fingerprint=identities[_LOCAL_ID]["fingerprint"],
    )
    state = _State(pins=lambda: pin_data)
    client = TeamVaultClient(None, SimpleNamespace(identity=local), pins, state)
    return _Scenario(client=client, vault=vault, pins=pins, pin_data=pin_data, state=state, identities=identities)


def _pending(scenario, identity_id):
    return next(item for item in scenario.client.pending_identities(scenario.vault) if item.identity_id == identity_id)


@pytest.mark.parametrize(
    ("creators", "admin_pin", "retired"),
    [
        ((_OWNER_ID, _ADMIN_NEW_ID), "former", False),
        ((_OWNER_ID, _ADMIN_OLD_ID), "new", True),
        ((_OWNER_ID, _ADMIN_OLD_ID), "none", True),
    ],
)
def test_a_version_created_by_an_unapproved_identity_needs_approval_and_records_nothing(creators, admin_pin, retired) -> None:
    scenario = _closed_vault(version_creators=creators, admin_pin=admin_pin)
    creator = creators[-1]
    creator_fingerprint = scenario.identities[creator]["fingerprint"]

    with pytest.raises(VaultIdentityApprovalNeeded) as needed:
        scenario.client.verify_vault(scenario.vault)

    assert isinstance(needed.value, VaultStateError)
    assert [(item.identity_id, item.retired, item.blocks_vault) for item in needed.value.identities] == [(creator, retired, True)]
    assert needed.value.vault_id == scenario.vault["vault_id"]
    assert "Admin" not in str(needed.value) and "Owner" not in str(needed.value)
    assert vault_failure_reason(needed.value) == str(needed.value)
    assert not scenario.state.saved  # T6: no head was recorded
    assert creator_fingerprint not in scenario.pin_data.values()  # nothing was pinned for the creator

    scenario.client.approve_identity(scenario.vault, needed.value.identities[0])

    assert scenario.client.verify_vault(scenario.vault)[0] == 2
    assert scenario.state.saved
    assert scenario.client.access_blockers(scenario.vault) == []


def test_approving_an_earlier_identity_never_sets_or_changes_the_current_pin() -> None:
    scenario = _closed_vault(version_creators=(_OWNER_ID, _ADMIN_OLD_ID), admin_pin="new")
    current = scenario.pin_data["3"]

    scenario.client.approve_identity(scenario.vault, _pending(scenario, _ADMIN_OLD_ID))

    assert scenario.pin_data["3"] == current == scenario.identities[_ADMIN_NEW_ID]["fingerprint"]
    assert scenario.pin_data[f"3:{scenario.identities[_ADMIN_OLD_ID]['fingerprint']}"]


def test_approving_a_changed_current_identity_replaces_the_current_pin() -> None:
    scenario = _closed_vault(version_creators=(_OWNER_ID, _ADMIN_NEW_ID), admin_pin="former")

    scenario.client.approve_identity(scenario.vault, _pending(scenario, _ADMIN_NEW_ID))

    assert scenario.pin_data["3"] == scenario.identities[_ADMIN_NEW_ID]["fingerprint"]


@pytest.mark.parametrize("creator", [_ADMIN_NEW_ID, _ADMIN_OLD_ID])
def test_a_rolled_back_or_forked_chain_by_an_unapproved_identity_is_an_integrity_error(creator) -> None:
    scenario = _closed_vault(version_creators=(_OWNER_ID, creator), admin_pin="former" if creator == _ADMIN_NEW_ID else "new")
    scenario.state.data["vault_heads"]["22222222-2222-4222-8222-222222222222"] = {
        "version": 2, "record_hash": "00" * 32,
    }

    with pytest.raises(crypto.IntegrityError, match="rolled back or forked") as raised:
        scenario.client.verify_vault(scenario.vault)

    assert not isinstance(raised.value, VaultIdentityApprovalNeeded)
    assert scenario.state.data["vault_heads"]["22222222-2222-4222-8222-222222222222"]["record_hash"] == "00" * 32
    assert scenario.client.pending_identities(scenario.vault)  # still only listed, never trusted
    assert scenario.identities[creator]["fingerprint"] not in scenario.pin_data.values()


def test_an_invalid_version_signature_by_an_unapproved_identity_offers_nothing() -> None:
    scenario = _closed_vault(version_creators=(_OWNER_ID, _ADMIN_NEW_ID))
    forged = dict(scenario.vault["versions"][1])
    forged["signature"] = base64.b64encode(b"\x00" * 64).decode()
    scenario.vault["versions"] = [scenario.vault["versions"][0], forged]

    with pytest.raises(crypto.IntegrityError, match="signature is invalid") as raised:
        scenario.client.verify_vault(scenario.vault)

    assert not isinstance(raised.value, VaultIdentityApprovalNeeded)
    assert not scenario.state.saved


def test_a_wrong_current_version_by_an_unapproved_identity_is_not_an_approval() -> None:
    scenario = _closed_vault(version_creators=(_OWNER_ID, _ADMIN_NEW_ID))
    scenario.vault["current_version"] = 5

    with pytest.raises(VaultStateError, match="current version") as raised:
        scenario.client.verify_vault(scenario.vault)

    assert not isinstance(raised.value, VaultIdentityApprovalNeeded)


def test_a_missing_creator_that_is_not_a_candidate_keeps_the_existing_error() -> None:
    scenario = _closed_vault(version_creators=(_OWNER_ID, _ADMIN_NEW_ID))
    scenario.identities[_ADMIN_NEW_ID]["grantable"] = False  # unconfirmed: never offered (T4)
    scenario.vault["identities"][_ADMIN_NEW_ID] = dict(scenario.identities[_ADMIN_NEW_ID])

    with pytest.raises(crypto.IntegrityError, match="creator is not pinned") as raised:
        scenario.client.verify_vault(scenario.vault)

    assert not isinstance(raised.value, VaultIdentityApprovalNeeded)
    assert scenario.client.pending_identities(scenario.vault) == []


@pytest.mark.parametrize("granter", [_ADMIN_NEW_ID, _ADMIN_OLD_ID])
def test_a_grant_signed_by_an_unapproved_identity_needs_approval(granter) -> None:
    scenario = _closed_vault(granter=granter, admin_pin="former" if granter == _ADMIN_NEW_ID else "new")

    assert scenario.client.verify_vault(scenario.vault)[0] == 1  # the chain itself is fine
    with pytest.raises(VaultIdentityApprovalNeeded) as needed:
        scenario.client.open_my_grant(scenario.vault)

    assert [(item.identity_id, item.retired, item.blocks_vault) for item in needed.value.identities] == [
        (granter, granter == _ADMIN_OLD_ID, True),
    ]
    assert [item.identity_id for item in scenario.client.access_blockers(scenario.vault)] == [granter]

    scenario.client.approve_identity(scenario.vault, needed.value.identities[0])

    assert scenario.client.open_my_grant(scenario.vault) == b"\x01" * 32
    assert scenario.client.access_blockers(scenario.vault) == []


def test_a_grant_with_a_bad_signature_from_an_unapproved_signer_offers_nothing() -> None:
    scenario = _closed_vault(granter=_ADMIN_NEW_ID, grant_sig_seed=b"z" * 32)

    with pytest.raises(VaultStateError, match="grant signature is invalid") as raised:
        scenario.client.open_my_grant(scenario.vault)

    assert not isinstance(raised.value, VaultIdentityApprovalNeeded)
    assert scenario.client.access_blockers(scenario.vault) == []  # left to the operation that needs the key


def test_an_identity_stored_under_another_map_key_is_never_offered() -> None:
    scenario = _closed_vault(version_creators=(_OWNER_ID, _ADMIN_OLD_ID), admin_pin="new")
    other_key = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"  # leak-guard:allow
    vault = dict(scenario.vault)
    vault["identities"] = dict(vault["identities"])
    vault["identities"][other_key] = vault["identities"].pop(_ADMIN_OLD_ID)

    with pytest.raises(VaultStateError, match="under another ID than its own"):
        scenario.client.pending_identities(vault)  # an error, not a question
    with pytest.raises(VaultStateError, match="under another ID than its own"):
        scenario.client.verify_vault(vault)
    assert not scenario.state.saved


def test_a_roster_entry_for_another_user_never_makes_an_identity_offerable() -> None:
    scenario = _closed_vault(version_creators=(_OWNER_ID, _ADMIN_NEW_ID))
    scenario.vault["roster"][1] = {**scenario.vault["roster"][1], "user_id": 7}

    assert scenario.client.pending_identities(scenario.vault) == []
    with pytest.raises(crypto.IntegrityError, match="creator is not pinned") as raised:
        scenario.client.verify_vault(scenario.vault)
    assert not isinstance(raised.value, VaultIdentityApprovalNeeded)


def test_a_roster_identity_with_another_fingerprint_is_never_offered() -> None:
    scenario = _closed_vault(version_creators=(_OWNER_ID, _ADMIN_NEW_ID))
    scenario.vault["roster"][1] = {
        **scenario.vault["roster"][1],
        "identity": {**scenario.vault["roster"][1]["identity"], "fingerprint": "ab" * 32},
    }

    assert scenario.client.pending_identities(scenario.vault) == []


def test_two_roster_entries_with_one_identity_id_are_never_offered() -> None:
    scenario = _closed_vault(version_creators=(_OWNER_ID, _ADMIN_NEW_ID))
    scenario.vault["roster"].append(dict(scenario.vault["roster"][1]))

    assert scenario.client.pending_identities(scenario.vault) == []


def test_approve_identity_with_a_forged_fingerprint_or_an_unlisted_identity_writes_no_pin() -> None:
    scenario = _closed_vault(version_creators=(_OWNER_ID, _ADMIN_NEW_ID))
    real = _pending(scenario, _ADMIN_NEW_ID)
    before = dict(scenario.pin_data)
    forged = PendingIdentity(real.user_id, real.identity_id, "cd" * 32, real.retired, real.blocks_vault)
    stranger = PendingIdentity(9, "dddddddd-dddd-4ddd-8ddd-dddddddddddd", real.fingerprint, True, False)  # leak-guard:allow

    for attempt in (forged, stranger):
        with pytest.raises(VaultStateError, match="not waiting for approval"):
            scenario.client.approve_identity(scenario.vault, attempt)

    assert scenario.pin_data == before


def test_approve_identity_ignores_the_claimed_retired_flag() -> None:
    scenario = _closed_vault(version_creators=(_OWNER_ID, _ADMIN_NEW_ID), admin_pin="former")
    real = _pending(scenario, _ADMIN_NEW_ID)
    claimed_retired = replace(real, retired=True)

    scenario.client.approve_identity(scenario.vault, claimed_retired)

    # the response says it is a current identity, so the current pin is confirmed, not only a history key
    assert scenario.pin_data["3"] == real.fingerprint


def test_the_local_identity_is_never_listed_and_blockers_come_first() -> None:
    scenario = _closed_vault(version_creators=(_OWNER_ID, _ADMIN_NEW_ID), admin_pin="former")
    other_id = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"  # leak-guard:allow
    scenario.vault["identities"][other_id] = _identity(b"k" * 32, b"l" * 32, other_id, 2, grantable=True)

    listed = scenario.client.pending_identities(scenario.vault)

    assert [(item.identity_id, item.blocks_vault) for item in listed] == [(_ADMIN_NEW_ID, True), (other_id, False)]
    assert _LOCAL_ID not in {item.identity_id for item in listed}
    assert listed[0].safety_number == crypto.safety_number(bytes.fromhex(listed[0].fingerprint))


def test_the_pending_text_names_earlier_identities_separately_and_get_vault_stays_the_same() -> None:
    from unittest.mock import AsyncMock

    scenario = _closed_vault(version_creators=(_OWNER_ID, _ADMIN_OLD_ID), admin_pin="new")
    scenario.client._signed = AsyncMock(return_value=scenario.vault)

    with pytest.raises(VaultIdentityApprovalNeeded, match="earlier vault identity"):
        import asyncio

        asyncio.run(scenario.client.get_vault(scenario.vault["vault_id"]))
    assert not scenario.state.saved
    assert asyncio.run(scenario.client.fetch_vault(scenario.vault["vault_id"])) is scenario.vault


# --- items and rotation with an earlier identity ---------------------------------------------------------------

@pytest.mark.parametrize("admin_pin", ["new", "none"])
def test_an_item_signed_only_by_a_never_approved_earlier_identity_is_refused_until_approved(admin_pin) -> None:
    scenario = _closed_vault(extra_identities=(_ADMIN_OLD_ID,), admin_pin=admin_pin)
    item = _member_item(scenario.vault, author=scenario.identities[_ADMIN_OLD_ID], author_seed=_SEEDS[_ADMIN_OLD_ID][0])
    service = VaultItemService(None, scenario.client)
    scenario.client.verify_vault(scenario.vault)  # pins the active members on first use
    before = dict(scenario.pin_data)

    with pytest.raises(VaultItemSignerNotApproved):
        service.read_item(scenario.vault, item)

    scenario.client.approve_identity(scenario.vault, _pending(scenario, _ADMIN_OLD_ID))

    assert service.read_item(scenario.vault, item)["value"] == "opaque"
    assert scenario.pin_data.get("3") == before.get("3")


def test_an_item_by_an_earlier_identity_with_a_current_wrap_by_a_trusted_admin_reads() -> None:
    scenario = _closed_vault(extra_identities=(_ADMIN_OLD_ID,), admin_pin="new")
    item = _item_wrapped_by(
        scenario.vault,
        _member_item(scenario.vault, author=scenario.identities[_ADMIN_OLD_ID], author_seed=_SEEDS[_ADMIN_OLD_ID][0]),
        wrapper=scenario.identities[_OWNER_ID], wrapper_seed=_SEEDS[_OWNER_ID][0],
    )

    assert VaultItemService(None, scenario.client).read_item(scenario.vault, item)["value"] == "opaque"


def test_an_item_by_a_pinned_former_identity_still_reads() -> None:
    scenario = _closed_vault(extra_identities=(_ADMIN_OLD_ID,), admin_pin="former")
    item = _member_item(scenario.vault, author=scenario.identities[_ADMIN_OLD_ID], author_seed=_SEEDS[_ADMIN_OLD_ID][0])

    assert VaultItemService(None, scenario.client).read_item(scenario.vault, item)["value"] == "opaque"


@pytest.mark.asyncio
@pytest.mark.parametrize("admin_pin", ["new", "none"])
async def test_rotation_refuses_an_item_signed_by_a_never_approved_earlier_identity(admin_pin) -> None:
    scenario = _closed_vault(extra_identities=(_ADMIN_OLD_ID,), admin_pin=admin_pin)
    item = _member_item(scenario.vault, author=scenario.identities[_ADMIN_OLD_ID], author_seed=_SEEDS[_ADMIN_OLD_ID][0])
    rotation, _items = _rotation_with_items(scenario.client, item)
    summaries = [_summary(item)]

    with pytest.raises(VaultRotationBlockedError, match="saved with an earlier identity of .* never approved") as blocked:
        await rotation._trusted_items(scenario.vault, scenario.vault["vault_id"], summaries)
    assert "servonaut vault grants process" in str(blocked.value)

    scenario.client.approve_identity(scenario.vault, _pending(scenario, _ADMIN_OLD_ID))

    assert await rotation._trusted_items(scenario.vault, scenario.vault["vault_id"], summaries) == [item]


@pytest.mark.asyncio
async def test_rotation_message_for_a_changed_current_identity_keeps_its_prefix_and_names_process_grants() -> None:
    client, vault, member, _former = _owner_vault_with_reset_member("identity_changed")
    item = _member_item(vault, author=member, author_seed=b"e" * 32)
    rotation, _items = _rotation_with_items(client, item)

    with pytest.raises(VaultRotationBlockedError, match="whose new identity is not approved on this computer") as blocked:
        await rotation._trusted_items(vault, vault["vault_id"], [_summary(item)])
    assert "Process grants" in str(blocked.value)


def test_pins_alone_do_not_trust_an_unapproved_signer_in_is_untrusted_signer() -> None:
    scenario = _closed_vault(extra_identities=(_ADMIN_OLD_ID,), admin_pin="none")

    assert scenario.client.is_untrusted_signer(scenario.vault, scenario.identities[_ADMIN_OLD_ID]) is True
    assert scenario.client.is_untrusted_signer(scenario.vault, scenario.identities[_OWNER_ID]) is False


# --- review fixes: earlier-then-current identities, longer forks, bindings, response vault id ---------------

def _record_head(scenario, version, record_hash):
    scenario.state.data["vault_heads"][scenario.vault["vault_id"]] = {"version": version, "record_hash": record_hash}


def test_a_longer_fork_of_the_recorded_chain_by_an_unapproved_identity_is_an_integrity_error() -> None:
    scenario = _closed_vault(version_creators=(_OWNER_ID, _OWNER_ID, _ADMIN_NEW_ID), admin_pin="former")
    _record_head(scenario, 2, "00" * 32)  # this computer saw another version 2

    with pytest.raises(crypto.IntegrityError, match="rolled back or forked") as raised:
        scenario.client.verify_vault(scenario.vault)

    assert not isinstance(raised.value, VaultIdentityApprovalNeeded)
    assert not scenario.state.saved


def test_honest_growth_of_the_recorded_chain_is_accepted() -> None:
    old = _closed_vault(version_creators=(_OWNER_ID, _OWNER_ID))
    grown = _closed_vault(version_creators=(_OWNER_ID, _OWNER_ID, _OWNER_ID))
    _record_head(grown, 2, base64.b64decode(old.vault["versions"][1]["record_hash"]).hex())

    assert grown.client.verify_vault(grown.vault)[0] == 3


def test_an_identity_approved_as_earlier_is_offered_as_changed_when_it_becomes_the_roster_identity() -> None:
    import copy

    scenario = _closed_vault(
        version_creators=(_OWNER_ID, _ADMIN_NEW_ID), admin_pin="former", roster_admin=False,
        extra_identities=(_ADMIN_OLD_ID,),
    )
    client, vault = scenario.client, scenario.vault
    client.approve_identity(vault, _pending(scenario, _ADMIN_NEW_ID))  # approved off the roster: history key only
    assert client.verify_vault(vault)[0] == 2
    assert scenario.pin_data["3"] == scenario.identities[_ADMIN_OLD_ID]["fingerprint"]

    on_roster = copy.deepcopy(vault)
    on_roster["roster"].insert(1, {
        "user_id": 3, "role": "admin", "status": "granted",
        "identity": on_roster["identities"][_ADMIN_NEW_ID], "display_name": "Admin",
    })
    scenario.state.data["vault_heads"].clear()

    with pytest.raises(crypto.IntegrityError) as raised:
        client.verify_vault(on_roster)
    assert isinstance(raised.value, VaultIdentityApprovalNeeded)
    assert [(item.identity_id, item.retired) for item in raised.value.identities] == [(_ADMIN_NEW_ID, False)]
    assert not scenario.state.saved or scenario.state.data["vault_heads"] == {}

    client.approve_identity(on_roster, raised.value.identities[0])

    assert scenario.pin_data["3"] == scenario.identities[_ADMIN_NEW_ID]["fingerprint"]
    assert client.verify_vault(on_roster)[0] == 2


@pytest.mark.asyncio
async def test_a_response_for_another_vault_is_refused() -> None:
    from unittest.mock import AsyncMock

    scenario = _closed_vault()
    other = {**scenario.vault, "vault_id": "33333333-3333-4333-8333-333333333333"}
    scenario.client._signed = AsyncMock(return_value=other)

    with pytest.raises(VaultStateError, match="another vault"):
        await scenario.client.fetch_vault(scenario.vault["vault_id"])
    with pytest.raises(VaultStateError, match="another vault"):
        await scenario.client.get_vault(scenario.vault["vault_id"])


def _binding_for(scenario, binder_id, *, role="admin"):
    from servonaut.services.vault.bindings import VaultBindingService, binding_scope

    seed, _enc, _uid = _SEEDS[binder_id]
    host_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
    binding = {
        "source": "servonaut_vault", "valid": True, "hostname": "host.example", "port": 22,
        "login_user": "deploy", "vault_id": scenario.vault["vault_id"],
        "vault_item_id": "88888888-8888-4888-8888-888888888888", "public_fingerprint": "SHA256:abc",  # leak-guard:allow — neutral placeholder id
        "host_keys": [host_key], "binding_revision": 1, "binder_identity_id": binder_id,
    }
    message = crypto.binding_message(
        binding_scope(scenario.vault, "shared_server:9", 4), "shared_server:9", "host.example", 22, "deploy",
        binding["vault_id"], binding["vault_item_id"], "SHA256:abc", [host_key], 1, binder_id,
    )
    binding["signature"] = base64.b64encode(crypto.sign(seed, message)).decode()
    for entry in scenario.vault["roster"]:
        if entry["user_id"] == 3:
            entry["role"] = role
    return VaultBindingService(None, scenario.client), binding


@pytest.mark.parametrize("admin_pin", ["new", "none"])
def test_a_binding_signed_by_a_never_approved_earlier_identity_is_refused_and_pins_nothing(admin_pin) -> None:
    scenario = _closed_vault(extra_identities=(_ADMIN_OLD_ID,), admin_pin=admin_pin)
    service, binding = _binding_for(scenario, _ADMIN_OLD_ID)
    scenario.client.verify_vault(scenario.vault)  # pins the active members on first use
    before = dict(scenario.pin_data)

    with pytest.raises(VaultStateError, match="not approved on this computer"):
        service.verify_binding(binding, scenario.vault, target="shared_server:9", hostname="host.example", port=22)

    assert scenario.pin_data == before


def test_a_binding_made_before_its_admin_reset_verifies_until_the_new_identity_is_approved() -> None:
    # This computer still trusts the admin's former identity, which signed the
    # binding; the admin has since reset and is on the roster with a new one.
    scenario = _closed_vault(extra_identities=(_ADMIN_OLD_ID,), admin_pin="former")
    service, binding = _binding_for(scenario, _ADMIN_OLD_ID)
    scenario.client.verify_vault(scenario.vault)
    before = dict(scenario.pin_data)

    service.verify_binding(binding, scenario.vault, target="shared_server:9", hostname="host.example", port=22)

    assert scenario.pin_data == before


def test_a_binding_by_a_former_identity_is_refused_once_the_new_identity_is_the_current_pin() -> None:
    scenario = _closed_vault(extra_identities=(_ADMIN_OLD_ID,), admin_pin="former")
    service, binding = _binding_for(scenario, _ADMIN_OLD_ID)
    scenario.client.verify_vault(scenario.vault)
    scenario.client.approve_identity(scenario.vault, _pending(scenario, _ADMIN_NEW_ID))
    assert scenario.pin_data["3"] == scenario.identities[_ADMIN_NEW_ID]["fingerprint"]
    before = dict(scenario.pin_data)

    with pytest.raises(VaultStateError, match="not approved on this computer"):
        service.verify_binding(binding, scenario.vault, target="shared_server:9", hostname="host.example", port=22)

    assert scenario.pin_data == before


def test_a_binding_with_an_invalid_signature_pins_nothing() -> None:
    scenario = _closed_vault(admin_pin="none")
    service, binding = _binding_for(scenario, _ADMIN_NEW_ID)
    binding["signature"] = base64.b64encode(b"\x00" * 64).decode()
    scenario.client.verify_vault = lambda *_args, **_kwargs: (1, b"")  # isolate what the binding itself pins

    with pytest.raises(VaultStateError, match="signature is invalid"):
        service.verify_binding(binding, scenario.vault, target="shared_server:9", hostname="host.example", port=22)

    assert "3" not in scenario.pin_data


def test_a_binding_refused_for_its_role_writes_no_pin() -> None:
    scenario = _closed_vault(admin_pin="none")
    service, binding = _binding_for(scenario, _ADMIN_NEW_ID, role="member")
    scenario.client.verify_vault = lambda *_args, **_kwargs: (1, b"")  # isolate what the binding itself pins

    with pytest.raises(VaultStateError, match="not a current team admin"):
        service.verify_binding(binding, scenario.vault, target="shared_server:9", hostname="host.example", port=22)

    assert "3" not in scenario.pin_data


def test_a_binding_by_a_current_roster_admin_is_pinned_on_first_use_as_before() -> None:
    scenario = _closed_vault(admin_pin="none")
    service, binding = _binding_for(scenario, _ADMIN_NEW_ID)

    service.verify_binding(binding, scenario.vault, target="shared_server:9", hostname="host.example", port=22)

    assert scenario.pin_data["3"] == scenario.identities[_ADMIN_NEW_ID]["fingerprint"]


def test_a_head_recorded_while_the_chain_was_checked_is_checked_again(tmp_path) -> None:
    from servonaut.services.vault.local_state import VaultLocalState

    client, vault, _vault_secret = _personal_vault_with_omitted_identities()
    state = VaultLocalState(tmp_path / "vault" / "state.json")
    load = state.load

    def load_then_another_writes():
        document = load()
        state.load = load
        VaultLocalState(tmp_path / "vault" / "state.json").record_vault_head(vault["vault_id"], 1, "ee" * 32)
        return document

    state.load = load_then_another_writes
    client._state = state

    with pytest.raises(crypto.IntegrityError, match="rolled back or forked"):
        client.verify_vault(vault)

    assert state.load()["vault_heads"][vault["vault_id"]]["record_hash"] == "ee" * 32


def test_an_approval_does_not_cover_a_pin_recorded_after_the_identity_was_listed() -> None:
    scenario = _closed_vault(version_creators=(_OWNER_ID, _ADMIN_NEW_ID), admin_pin="former")
    listed = _pending(scenario, _ADMIN_NEW_ID)
    scenario.pin_data["3"] = "cc" * 32

    with pytest.raises(IdentityPinChangedError):
        scenario.client.approve_identity(scenario.vault, listed)

    assert scenario.pin_data["3"] == "cc" * 32
