"""The two vault formats behind one interface.

The first format must give, byte for byte, what the app's callers build today;
so each method runs beside the caller that does the same job now.
"""
from __future__ import annotations

import asyncio
import base64
import copy
import dataclasses
import hashlib
import json
import os
import pickle
import secrets
import uuid
from pathlib import Path
from types import SimpleNamespace
from functools import partial
from typing import Any
from unittest.mock import AsyncMock

import pytest

from tests.services.vault.fake_state import FakeState
from servonaut.services.vault.rewrap_rule import Member, Signers, may_write_under, require_current_creator
from servonaut.services.vault import chain, crypto, crypto_v2, formats
from servonaut.services.vault.chain import OwnIdentity, TrustedIdentity, VaultRefused, verify_chain
from servonaut.services.vault.command_service import VaultCommandService
from servonaut.services.vault.grant_processor import GrantProcessor
from servonaut.services.vault.identity_approval import Shown, approval_body
from servonaut.services.vault.items import VaultItemService
from servonaut.services.vault.rotation import RotationService
from servonaut.services.vault.safety_numbers import Numbers, covering
from servonaut.services.vault.team_vault_client import TeamVaultClient

#: ``Signers`` for tests that are not about the remembered marks, which it requires.
Signers = partial(Signers, compromised_fingerprints=frozenset(), compromised_signing_keys=frozenset())

FIXTURES = Path(__file__).parents[2] / "fixtures" / "vault"
V1 = json.loads((FIXTURES / "vault-test-vectors-v1.json").read_text(encoding="utf-8"))
V2 = json.loads((FIXTURES / "vault-test-vectors-v2.json").read_text(encoding="utf-8"))
ONE, TWO = formats.ONE, formats.TWO
ITEM_ID = "9d8c7b6a-5f4e-4d3c-ab2a-190817263544"


def raw(value: str) -> bytes:
    return bytes.fromhex(value)


def b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def own(entry: dict[str, Any]) -> OwnIdentity:
    return OwnIdentity(entry["identity_id"], entry["user_id"], raw(entry["sig_seed_hex"]),
                       raw(entry["enc_secret_key_hex"]))


ALICE, BOB = own(V1["identity_alice"]), own(V1["identity_bob"])
VAULT_ID = V1["vault_versions"]["vault_id"]
SCOPE = V1["vault_versions"]["scope"]
PERSONAL = f"user:{ALICE.user_id}"


def forge(value: Any, **changes: Any) -> Any:
    """A checked value with other fields, which only a test may make."""
    fields = {field.name: getattr(value, field.name) for field in dataclasses.fields(value)}
    return chain.checked(type(value), **{**fields, **changes})


def random_identity(user_id: int = 7) -> OwnIdentity:
    return OwnIdentity(str(uuid.uuid4()), user_id, os.urandom(32), os.urandom(32))


def legacy(me: OwnIdentity) -> SimpleNamespace:
    """The identity object the present callers read."""
    return SimpleNamespace(
        identity_id=me.identity_id, user_id=me.user_id, signing_seed=me.signing_seed,
        encryption_secret_key=me.encryption_secret_key, fingerprint=me.fingerprint.hex(),
        fingerprint_raw=me.fingerprint,
    )


def wire_identity(me: OwnIdentity) -> dict[str, Any]:
    return {
        "identity_id": me.identity_id, "user_id": me.user_id, "sig_public_key": b64(me.sig_public_key),
        "enc_public_key": b64(me.enc_public_key), "fingerprint": me.fingerprint.hex(), "grantable": True,
        "self_signature": b64(crypto.self_signature(
            me.signing_seed, me.identity_id, me.user_id, me.sig_public_key, me.enc_public_key)),
    }


def deterministic_seal(plaintext: bytes, recipient_public_key: bytes) -> bytes:
    """A sealed box with a fixed ephemeral key, so two builders give the same bytes."""
    import nacl.bindings

    secret = hashlib.sha256(plaintext + recipient_public_key).digest()
    ephemeral = crypto.x25519_public(secret)
    nonce = hashlib.blake2b(ephemeral + recipient_public_key, digest_size=24).digest()
    return ephemeral + nacl.bindings.crypto_box(plaintext, nonce, recipient_public_key, secret)


@pytest.fixture
def fixed_seal(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(crypto, "seal", deterministic_seal)


@pytest.fixture
def fixed_random(monkeypatch: pytest.MonkeyPatch):
    """Make every new key and id predictable; call the result to restart the sequence at a point."""
    state = {"key": 0, "id": 0}
    seed = os.urandom(8)

    def token_bytes(length: int = 32) -> bytes:
        state["key"] += 1
        return hashlib.sha256(seed + bytes([state["key"]])).digest()[:length]

    def uuid4() -> uuid.UUID:
        state["id"] += 1
        return uuid.UUID(bytes=hashlib.sha256(seed + b"id" + bytes([state["id"]])).digest()[:16], version=4)

    monkeypatch.setattr(secrets, "token_bytes", token_bytes)
    monkeypatch.setattr(uuid, "uuid4", uuid4)
    return lambda start=0: state.update(key=start, id=start)


def chain_of(records: list[dict[str, Any]], *, vault_id: str, scope: str, creator: OwnIdentity) -> chain.VerifiedChain:
    """Run new records through the real chain check, as a later read would."""
    wires = []
    for record in records:
        number = record["version"]
        message = (
            crypto.version_message(vault_id, scope, number, base64.b64decode(record["public_key"]),
                                   base64.b64decode(record["prev_hash"]), creator.identity_id)
            if "public_key" in record else
            crypto_v2.version_message(vault_id, scope, number, base64.b64decode(record["key_commitment"]),
                                      base64.b64decode(record["prev_hash"]), creator.identity_id)
        )
        digest = crypto.record_hash(message, base64.b64decode(record["signature"]))
        wires.append({**record, "record_hash": b64(digest), "creator_identity_id": creator.identity_id})
    return verify_chain(
        {"vault_id": vault_id, "scope": scope, "current_version": len(wires), "versions": wires},
        vault_id=vault_id, creators=(creator.public,), me=creator,
        known=chain.FIRST_SIGHT, sent_header=True, held=None,
    )


def made(fmt: formats.VaultFormat, me: OwnIdentity = BOB, scope: str = SCOPE, vault_id: str = VAULT_ID):
    new = fmt.new_version(vault_id=vault_id, scope=scope, creator=me)
    checked = chain_of([new.record], vault_id=vault_id, scope=scope, creator=me).head
    assert checked == new.facts
    return new.vault_key, checked


class FakeVaults:
    """The vault client the callers use, with everything remote replaced."""

    def __init__(self, vault: dict[str, Any], key: bytes, me: OwnIdentity) -> None:
        # The callers seal nothing with a key from an earlier version than the vault's.
        vault.setdefault("my_grant", {"version": vault.get("current_version")})
        self.vault, self.key = vault, key
        self._identity_store = SimpleNamespace(identity=legacy(me))
        self.sent: list[tuple[str, str, dict[str, Any]]] = []
        self.response: dict[str, Any] = {}
        self._pins = SimpleNamespace(snapshot=dict)
        self.roster = SimpleNamespace(gate=lambda _vault: lambda _identity: True)
        self._state = SimpleNamespace(load=dict, record_item_revision=lambda *args: None)

    async def get_vault(self, vault_id: str) -> dict[str, Any]:
        return self.vault

    async def fetch_vault(self, vault_id: str) -> dict[str, Any]:
        return self.vault

    def verify_vault(self, _vault: Any) -> None:
        pass

    def newer_chain(self, _vault_id: str) -> None:
        return None

    def require_own_not_reported(self, _vault: Any, _identity: Any) -> None:
        pass

    def require_may_write(self, _vault: Any) -> None:
        pass

    def open_my_grant(self, vault: dict[str, Any]) -> bytes:
        return self.key

    # No identity was reported, so no change of the key is owed for that.
    def key_change_due(self, vault_id: str) -> bool:
        return False

    def require_no_key_change_due(self, vault_id: str) -> None:
        pass

    def reported_grant_note(self, vault_id: str) -> None:
        return None

    def confirmed_access(self, vault_id: str) -> None:
        return None

    def confirm_access(self, vault_id: str, fingerprint: bytes) -> None:
        pass

    async def _signed(self, method: str, path: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        self.sent.append((method, path, payload or {}))
        return self.response

    def _active_identity_ids(self, vault: dict[str, Any]) -> set[str]:
        return set()


# --- The first format beside the callers of today ------------------------------


@pytest.mark.parametrize("vectors", [True, False])
def test_creating_a_vault_matches_the_client_of_today(
    vectors: bool, fixed_seal: None, fixed_random
) -> None:
    me = BOB if vectors else random_identity()
    # The service says nothing about the newer format.
    client = TeamVaultClient(SimpleNamespace(get=AsyncMock(return_value={})), None, None, FakeState())
    sent: list[dict[str, Any]] = []

    async def signed(method: str, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        sent.append(payload)
        return {}

    client._signed = signed
    fixed_random()
    asyncio.run(client.create_team("web", SCOPE.split(":")[1], "Team", identity=legacy(me)))
    today = sent[0]
    fixed_random()
    new = ONE.new_version(vault_id=today["vault_id"], scope=SCOPE, creator=me)
    assert json.dumps(new.record) == json.dumps(today["version"])
    version = chain_of([new.record], vault_id=today["vault_id"], scope=SCOPE, creator=me).head
    assert version == new.facts
    grant = ONE.seal_grant(new.vault_key, version, me.public, me)
    assert json.dumps(grant) == json.dumps(today["grants"][0])


@pytest.mark.parametrize("vectors", [True, False])
def test_rotation_matches_the_service_of_today(vectors: bool, fixed_seal: None, fixed_random) -> None:
    me = BOB if vectors else random_identity()
    fixed_random()
    old_key, previous = made(ONE, me)
    owner_secret = os.urandom(32)
    escrow = ONE.new_recovery_key(vault_id=VAULT_ID, label="offline", owner=me)
    item_key = os.urandom(32)
    wrapped = ONE.wrap_item_key(old_key, previous, item_key, item_id=ITEM_ID, revision=4)
    digest = hashlib.sha256(owner_secret).digest()
    vault = {
        "vault_id": VAULT_ID, "scope": SCOPE, "kind": "team", "current_version": 1,
        "versions": [{"version": 1, "public_key": b64(previous.public_key),
                      "record_hash": b64(previous.record_hash)}],
        "roster": [{"role": "owner", "user_id": me.user_id, "identity": {"identity_id": me.identity_id}}],
        "identities": {me.identity_id: wire_identity(me)},
        "escrow": [{**escrow.body, "owner_identity_id": me.identity_id}],
    }
    vaults = FakeVaults(vault, old_key, me)
    vaults.is_untrusted_signer = lambda *args: False
    vaults._pins.verify_identity = lambda identity: bytes.fromhex(identity["fingerprint"])
    summary = {"item_id": ITEM_ID, "type": "secure_note", "revision": 4, "key_version": 1, "wrapped_item_key": b64(wrapped),
               "ciphertext_sha256": b64(digest)}

    # A row that carries its signatures is taken as it is, once it verifies.
    signed = ("nonce", "content_signature", "wrap_signature", "author_identity_id", "wrapper_identity_id")
    summary |= {field: "-" for field in signed} | {"public_fingerprint": None}

    async def list_items(vault_id: str, **kwargs: Any) -> dict[str, Any]:
        return {"data": [summary]}

    service = RotationService(vaults, SimpleNamespace(
        list_items=list_items, verify_for_rewrap=lambda *args: None))
    fixed_random(100)
    asyncio.run(service.rotate(VAULT_ID))
    today = vaults.sent[-1][2]

    fixed_random(100)
    new = ONE.new_version(vault_id=VAULT_ID, scope=SCOPE, creator=me, previous=previous, previous_key=old_key)
    assert json.dumps(new.record) == json.dumps(today["version"])
    version = new.facts
    assert [ONE.seal_grant(new.vault_key, version, me.public, me)] == today["grants"]
    checked = ONE.verify_recovery_key(vault["escrow"][0], vault_id=VAULT_ID, owner=me.public)
    assert [ONE.seal_recovery_grant(new.vault_key, version, checked, me)] == today["escrow_grants"]
    assert ONE.unwrap_item_key(old_key, previous, wrapped, item_id=ITEM_ID, revision=4) == item_key
    rewrapped = ONE.wrap_item_key(new.vault_key, version, item_key, item_id=ITEM_ID, revision=4)
    message = ONE.wrap_message(version, item_id=ITEM_ID, revision=4, wrapped_item_key=rewrapped,
                               ciphertext_sha256=digest, wrapper_identity_id=me.identity_id)
    assert today["item_rewraps"] == [{"item_id": ITEM_ID, "revision": 4, "wrapped_item_key": b64(rewrapped),
                                      "wrap_signature": me.sign(message)}]


def approved(vault_id: str, recipient: TrustedIdentity, approver: OwnIdentity) -> dict[str, str]:
    """The request the app builds for a yes to *recipient*."""
    keys = recipient.keys_fingerprint if recipient.has_keys else None
    shown = Shown(recipient.user_id, recipient.identity_id, recipient.fingerprint,
                  covering(recipient.fingerprint, keys))
    return approval_body(shown, vault_id, approver)


@pytest.mark.parametrize("vectors", [True, False])
def test_granting_and_approving_match_the_services_of_today(vectors: bool, fixed_seal: None) -> None:
    me, other = (BOB, ALICE) if vectors else (random_identity(1), random_identity(2))
    key, version = made(ONE, me)
    vault = {"vault_id": VAULT_ID, "scope": SCOPE}
    today = GrantProcessor._grant(vault, 1, version.public_key, key, wire_identity(other), other.fingerprint,
                                  legacy(me))
    assert json.dumps(ONE.seal_grant(key, version, other.public, me)) == json.dumps(today)

    vaults = FakeVaults(vault, key, me)
    entry = {"user_id": other.user_id, "identity": wire_identity(other)}
    shown = Shown(other.user_id, other.identity_id, other.fingerprint, Numbers("shown"))
    asyncio.run(RotationService(vaults, None)._approve_recipient(vault, entry, shown, legacy(me)))
    assert json.dumps(approved(VAULT_ID, other.public, me)) == json.dumps(vaults.sent[0][2])


@pytest.mark.parametrize("vectors", [True, False])
def test_item_keys_match_the_item_service_of_today(
    vectors: bool, fixed_seal: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    me = BOB if vectors else random_identity()
    key, version = made(ONE, me)
    item_key = raw(V1["item"]["item_key_hex"]) if vectors else os.urandom(32)
    vaults = FakeVaults({"vault_id": VAULT_ID, "scope": SCOPE, "current_version": 1,
                         "versions": [{"version": 1, "public_key": b64(version.public_key)}]}, key, me)
    monkeypatch.setattr(secrets, "token_bytes", lambda length=32: item_key)
    sent: list[dict[str, Any]] = []

    async def request_signed(method: str, path: str, **kwargs: Any) -> dict[str, Any]:
        sent.append(kwargs["json"])
        return {}

    vaults._signer = lambda: None
    asyncio.run(VaultItemService(SimpleNamespace(request_signed=request_signed), vaults)._write_once(
        VAULT_ID, ITEM_ID, "secret", {"name": "n", "value": "v"}, expected_revision=2))
    body = sent[0]
    wrapped = ONE.wrap_item_key(key, version, item_key, item_id=ITEM_ID, revision=3)
    assert body["wrapped_item_key"] == b64(wrapped)
    message = ONE.wrap_message(
        version, item_id=ITEM_ID, revision=3, wrapped_item_key=wrapped,
        ciphertext_sha256=crypto.sha256(base64.b64decode(body["ciphertext"])), wrapper_identity_id=me.identity_id)
    assert body["wrap_signature"] == me.sign(message)
    assert ONE.unwrap_item_key(key, version, wrapped, item_id=ITEM_ID, revision=3) == item_key


@pytest.mark.parametrize("vectors", [True, False])
def test_recovery_keys_match_the_command_service_of_today(
    vectors: bool, fixed_seal: None, fixed_random
) -> None:
    me = BOB if vectors else random_identity()
    fixed_random()
    key, version = made(ONE, me)
    wire_version = {"version": 1, "public_key": b64(version.public_key)}
    vault = {"vault_id": VAULT_ID, "scope": SCOPE, "versions": [wire_version],
             "identities": {me.identity_id: wire_identity(me)}}
    vaults = FakeVaults(vault, key, me)
    service = object.__new__(VaultCommandService)
    service.vaults, service.store = vaults, vaults._identity_store
    service.pins = SimpleNamespace(is_pinned=lambda identity: True)

    fixed_random()
    result = asyncio.run(service.setup_escrow(vault_id=VAULT_ID, label="offline"))
    today = vaults.sent[-1][2]
    fixed_random()
    new = ONE.new_recovery_key(vault_id=VAULT_ID, label="offline", owner=me)
    assert (json.dumps(new.body), new.display) == (json.dumps(today), result["recovery_key"])
    record = {**today, "owner_identity_id": me.identity_id}
    checked = ONE.verify_recovery_key(record, vault_id=VAULT_ID, owner=me.public)
    assert checked == new.facts
    secret = ONE.parse_recovery_key(new.display)

    grant = {**ONE.seal_recovery_grant(key, version, checked, me), "granter_identity_id": me.identity_id}
    challenge = {"sealed": b64(deterministic_seal(b"c" * 40, checked.public_key))}
    vault["escrow"] = [record]
    vaults.response = {"escrow_grant": grant, "challenge": challenge, "version": 1}
    asyncio.run(service.recover_escrow(vault_id=VAULT_ID, escrow_key=new.display))
    body = vaults.sent[-1][2]
    assert ONE.open_recovery_grant(grant, version, checked, me.public, secret) == key
    assert body["proof"] == ONE.recovery_proof(challenge, version, checked, secret, me)["proof"]
    assert body["grant"] == ONE.seal_grant(key, version, me.public, me)


def test_opening_my_grant_matches_the_client_of_today() -> None:
    key, version = made(ONE, ALICE, PERSONAL)
    grant = {**ONE.seal_grant(key, version, ALICE.public, ALICE), "version": 1,
             "granter_identity_id": ALICE.identity_id}
    record = ONE._version_record(1, version.public_key, version.prev_hash, "")
    record.update(signature=b64(crypto.sign(ALICE.signing_seed, crypto.version_message(
        VAULT_ID, PERSONAL, 1, version.public_key, version.prev_hash, ALICE.identity_id))),
        record_hash=b64(version.record_hash), creator_identity_id=ALICE.identity_id)
    vault = {"vault_id": VAULT_ID, "scope": PERSONAL, "kind": "personal", "current_version": 1,
             "versions": [record], "my_grant": grant}
    state = FakeState(record_vault_head=lambda *args, **_: None)
    pins = SimpleNamespace(verify_identity=None)
    client = TeamVaultClient(None, SimpleNamespace(identity=legacy(ALICE)), pins, state)
    assert client.open_my_grant(vault) == ONE.open_grant(grant, version, ALICE.public, ALICE) == key


# --- The first format on its frozen vectors ------------------------------------


def test_first_format_records_match_the_vectors(monkeypatch: pytest.MonkeyPatch) -> None:
    vectors = V1["vault_versions"]
    keys = iter([raw(vectors["v1"]["tvk_secret_key_hex"]), raw(vectors["v2"]["tvk_secret_key_hex"])])
    monkeypatch.setattr(secrets, "token_bytes", lambda length=32: next(keys))
    first = ONE.new_version(vault_id=VAULT_ID, scope=SCOPE, creator=BOB)
    second = ONE.new_version(vault_id=VAULT_ID, scope=SCOPE, creator=BOB, previous=first.facts,
                             previous_key=first.vault_key)
    for new, stored in ((first, vectors["v1"]), (second, vectors["v2"])):
        assert base64.b64decode(new.record["signature"]).hex() == stored["signature_hex"]
        assert new.facts.record_hash.hex() == stored["record_hash_hex"]

    grant = V1["grant"]
    sealed = raw(grant["sealed_private_key_hex"])
    message = ONE.grant_message(first.facts, ALICE.public, sealed, BOB.identity_id)
    assert message.hex() == grant["message_hex"]
    wire = {"version": 1, "granter_identity_id": BOB.identity_id, "sealed_private_key": b64(sealed),
            "signature": b64(raw(grant["signature_hex"]))}
    assert ONE.open_grant(wire, first.facts, BOB.public, ALICE) == first.vault_key


def test_first_format_item_wrap_matches_the_vector() -> None:
    item, wrap = V1["item"], V1["item"]["wrap_v1"]
    version = chain.checked(chain.VerifiedVersion, item["vault_id"], SCOPE, wrap["key_version"], 1, b"p" * 32, None,
                                    crypto.ZERO_HASH, crypto.ZERO_HASH, BOB.identity_id)
    message = ONE.wrap_message(
        version, item_id=item["item_id"], revision=item["revision"],
        wrapped_item_key=raw(wrap["wrapped_item_key_hex"]),
        ciphertext_sha256=raw(item["ciphertext_sha256_hex"]), wrapper_identity_id=wrap["wrapper_identity_id"])
    assert message.hex() == wrap["message_hex"]


# --- The second format on its frozen vectors -----------------------------------


def upgraded_chain() -> chain.VerifiedChain:
    """The two first-format records of the first vectors, then the upgrade of the second."""
    old, new = V1["vault_versions"], V2["vault"]["upgraded_record"]
    records = []
    for number, name in ((1, "v1"), (2, "v2")):
        entry = old[name]
        records.append({"version": number, "public_key": b64(raw(entry["tvk_public_key_hex"])),
                        "prev_hash": b64(raw(entry["prev_hash_hex"])),
                        "signature": b64(raw(entry["signature_hex"])),
                        "record_hash": b64(raw(entry["record_hash_hex"])),
                        "creator_identity_id": old["creator_identity_id"]})
    records.append({"version": 3, "format": 2, "key_commitment": b64(raw(new["key_commitment_hex"])),
                    "prev_hash": b64(raw(new["prev_hash_hex"])), "signature": b64(raw(new["signature_hex"])),
                    "record_hash": b64(raw(new["record_hash_hex"])),
                    "creator_identity_id": new["creator_identity_id"]})
    return verify_chain(
        {"vault_id": VAULT_ID, "scope": SCOPE, "current_version": 3, "format": 2, "versions": records},
        vault_id=VAULT_ID, creators=(BOB.public,),
        known=chain.FIRST_SIGHT, sent_header=True, held=None,
    )


def test_the_upgrade_matches_the_vectors(monkeypatch: pytest.MonkeyPatch) -> None:
    record = V2["vault"]["upgraded_record"]
    previous = upgraded_chain().version(2)
    old_key = raw(V1["vault_versions"]["v2"]["tvk_secret_key_hex"])
    monkeypatch.setattr(secrets, "token_bytes", lambda length=32: raw(record["vault_key_hex"]))
    new = TWO.new_version(vault_id=VAULT_ID, scope=SCOPE, creator=BOB, previous=previous, previous_key=old_key)
    assert new.facts == upgraded_chain().head
    assert base64.b64decode(new.record["signature"]).hex() == record["signature_hex"]


def test_second_format_grant_item_and_approval_match_the_vectors() -> None:
    version = upgraded_chain().head
    key = raw(V2["vault"]["upgraded_record"]["vault_key_hex"])
    grant, item = V2["grant"], V2["item"]
    sealed = raw(grant["sealed_key_hex"])
    assert TWO.grant_message(version, ALICE.with_keys, sealed, BOB.identity_id).hex() == grant["message_hex"]
    wire = {"version": 3, "granter_identity_id": BOB.identity_id, "sealed_private_key": b64(sealed),
            "signature": b64(raw(grant["signature_hex"]))}
    assert TWO.open_grant(wire, version, BOB.public, ALICE) == key

    wrapped = raw(item["wrapped_item_key_hex"])
    bound = {"item_id": item["item_id"], "revision": item["revision"]}
    assert TWO.unwrap_item_key(key, version, wrapped, **bound) == raw(item["item_key_hex"])
    message = TWO.wrap_message(version, wrapped_item_key=wrapped, wrapper_identity_id=ALICE.identity_id,
                               ciphertext_sha256=raw(item["ciphertext_sha256_hex"]), **bound)
    assert message.hex() == item["message_hex"]

    approval = V2["identity_keys"]["approval"]
    message = TWO.approval_message(approval["vault_id"], ALICE.with_keys, BOB.identity_id)
    assert message.hex() == approval["message_hex"]
    body = approved(approval["vault_id"], ALICE.with_keys, BOB)
    assert body["keys_fingerprint"] == V2["identity_keys"]["keys_fingerprint_hex"]
    assert base64.b64decode(body["approval_signature"]).hex() == approval["signature_hex"]


def test_second_format_recovery_matches_the_vectors() -> None:
    stored = V2["recovery_key"]
    version = upgraded_chain().head
    record = {
        "escrow_id": stored["escrow_id"], "label": stored["label"], "owner_identity_id": BOB.identity_id,
        "enc_public_key": None, "kem_public_key": b64(raw(stored["kem_public_key_hex"])),
        "proof_public_key": b64(raw(stored["proof_public_key_hex"])),
        "signature": b64(raw(stored["registration_signature_hex"])),
    }
    recovery = TWO.verify_recovery_key(record, vault_id=VAULT_ID, owner=BOB.public)
    secret = TWO.parse_recovery_key(stored["display"])
    grant = {"granter_identity_id": BOB.identity_id, "sealed_private_key": b64(raw(stored["sealed_key_hex"])),
             "signature": b64(raw(stored["grant_signature_hex"]))}
    key = raw(V2["vault"]["upgraded_record"]["vault_key_hex"])
    assert TWO.open_recovery_grant(grant, version, recovery, BOB.public, secret) == key
    challenge = b64(raw(stored["challenge_hex"]))
    proof = TWO.recovery_proof({"value": challenge}, version, recovery, secret, ALICE)
    assert proof == {"proof": challenge, "proof_signature": b64(raw(stored["proof_signature_hex"]))}


# --- Both formats --------------------------------------------------------------


def recipient_for(fmt: formats.VaultFormat, me: OwnIdentity) -> TrustedIdentity:
    return me.with_keys if fmt is TWO else me.public


def as_grant(fmt: formats.VaultFormat, key: bytes, version, recipient: OwnIdentity, granter: OwnIdentity):
    wire = fmt.seal_grant(key, version, recipient_for(fmt, recipient), granter)
    return {**wire, "version": version.version, "granter_identity_id": granter.identity_id}


@pytest.fixture(params=[ONE, TWO], ids=["one", "two"])
def fmt(request: pytest.FixtureRequest) -> formats.VaultFormat:
    return request.param


def refused(code: str, call, *args: Any, **kwargs: Any) -> None:
    with pytest.raises(VaultRefused) as caught:
        call(*args, **kwargs)
    assert caught.value.code == code


def test_a_new_vault_round_trip(fmt: formats.VaultFormat) -> None:
    key, version = made(fmt)
    assert formats.format_for(version) is fmt
    fmt.check_key(key, version)
    grant = as_grant(fmt, key, version, ALICE, BOB)
    assert fmt.open_grant(grant, version, BOB.public, ALICE) == key
    item_key = os.urandom(32)
    wrapped = fmt.wrap_item_key(key, version, item_key, item_id=ITEM_ID, revision=1)
    assert fmt.unwrap_item_key(key, version, wrapped, item_id=ITEM_ID, revision=1) == item_key
    recovery = fmt.new_recovery_key(vault_id=VAULT_ID, label="offline", owner=BOB)
    record = {**recovery.body, "owner_identity_id": BOB.identity_id}
    checked = fmt.verify_recovery_key(record, vault_id=VAULT_ID, owner=BOB.public)
    secret = fmt.parse_recovery_key(recovery.display)
    sealed = {**fmt.seal_recovery_grant(key, version, checked, BOB), "granter_identity_id": BOB.identity_id}
    assert fmt.open_recovery_grant(sealed, version, checked, BOB.public, secret) == key


def test_a_rotated_vault_links_to_its_predecessor(fmt: formats.VaultFormat) -> None:
    key, version = made(fmt)
    new = fmt.new_version(vault_id=VAULT_ID, scope=SCOPE, creator=BOB, previous=version, previous_key=key)
    assert new.facts.version == 2 and new.facts.prev_hash == version.record_hash
    assert new.vault_key != key


@pytest.mark.parametrize("raw_record", [None, {}, {"version": 1, "public_key": "x"}, "version"])
def test_nothing_is_taken_from_an_unchecked_record(fmt: formats.VaultFormat, raw_record: Any) -> None:
    key, version = made(fmt)
    recovery = fmt.new_recovery_key(vault_id=VAULT_ID, label="x", owner=BOB).facts
    grant = as_grant(fmt, key, version, ALICE, BOB)
    bound = {"item_id": ITEM_ID, "revision": 1}
    calls = [
        lambda: fmt.check_key(key, raw_record),
        lambda: fmt.seal_grant(key, raw_record, ALICE.public, BOB),
        lambda: fmt.seal_grant(key, version, raw_record, BOB),
        lambda: fmt.seal_grant(key, version, ALICE.public, raw_record),
        lambda: fmt.open_grant(grant, raw_record, BOB.public, ALICE),
        lambda: fmt.open_grant(grant, version, raw_record, ALICE),
        lambda: fmt.open_grant(grant, version, BOB.public, raw_record),
        lambda: fmt.grant_message(raw_record, ALICE.public, b"s", BOB.identity_id),
        lambda: fmt.approval_message(VAULT_ID, raw_record, BOB.identity_id),
        lambda: fmt.wrap_item_key(key, raw_record, b"i" * 32, **bound),
        lambda: fmt.unwrap_item_key(key, raw_record, b"w", **bound),
        lambda: fmt.wrap_message(raw_record, wrapped_item_key=b"w", ciphertext_sha256=b"c" * 32,
                                 wrapper_identity_id=BOB.identity_id, **bound),
        lambda: fmt.verify_recovery_key({}, vault_id=VAULT_ID, owner=raw_record),
        lambda: fmt.seal_recovery_grant(key, version, raw_record, BOB),
        lambda: fmt.seal_recovery_grant(key, raw_record, recovery, BOB),
        lambda: fmt.open_recovery_grant({}, version, raw_record, BOB.public, key),
        lambda: fmt.open_recovery_grant({}, version, recovery, raw_record, key),
        lambda: fmt.recovery_proof({}, version, raw_record, key, BOB),
        lambda: fmt.new_recovery_key(vault_id=VAULT_ID, label="x", owner=raw_record),
        lambda: fmt.new_version(vault_id=VAULT_ID, scope=SCOPE, creator=raw_record),
        lambda: formats.format_for(raw_record),
    ]
    for call in calls:
        refused("unverified", call)


def test_values_of_the_other_format_are_refused(fmt: formats.VaultFormat) -> None:
    other = TWO if fmt is ONE else ONE
    key, version = made(other)
    refused("wrong_format", fmt.check_key, key, version)
    refused("wrong_format", fmt.seal_grant, key, version, ALICE.with_keys, BOB)
    refused("wrong_format", fmt.wrap_item_key, key, version, b"i" * 32, item_id=ITEM_ID, revision=1)
    recovery = other.new_recovery_key(vault_id=VAULT_ID, label="x", owner=BOB)
    my_key, my_version = made(fmt)
    refused("wrong_format", fmt.seal_recovery_grant, my_key, my_version, recovery.facts, BOB)
    record = {**recovery.body, "owner_identity_id": BOB.identity_id}
    refused("key_fields", fmt.verify_recovery_key, record, vault_id=VAULT_ID, owner=BOB.public)


def test_no_step_back_when_making_a_version() -> None:
    key, version = made(TWO)
    refused("wrong_format", ONE.new_version, vault_id=VAULT_ID, scope=SCOPE, creator=BOB, previous=version,
            previous_key=key)


def test_a_successor_needs_the_previous_key_and_its_own_vault(fmt: formats.VaultFormat) -> None:
    key, version = made(fmt)
    start = {"vault_id": VAULT_ID, "scope": SCOPE, "creator": BOB}
    refused("unverified", fmt.new_version, **start, previous=version)
    refused("unverified", fmt.new_version, **start, previous_key=key)
    refused("key_mismatch", fmt.new_version, **start, previous=version, previous_key=os.urandom(32))
    refused("vault_mismatch", fmt.new_version, vault_id=str(uuid.uuid4()), scope=SCOPE, creator=BOB,
            previous=version, previous_key=key)
    refused("vault_mismatch", fmt.new_version, vault_id=VAULT_ID,
            scope="team:11111111-1111-4111-8111-111111111111", creator=BOB,
            previous=version, previous_key=key)


@pytest.mark.parametrize("before", [ONE, TWO], ids=["upgrade", "rotation"])
def test_a_new_version_may_not_keep_the_old_key(before, monkeypatch: pytest.MonkeyPatch) -> None:
    key, version = made(before)
    monkeypatch.setattr(secrets, "token_bytes", lambda length=32: key)
    refused("key_reused", TWO.new_version, vault_id=VAULT_ID, scope=SCOPE, creator=BOB, previous=version,
            previous_key=key)


def test_a_later_version_that_kept_a_known_key_is_refused() -> None:
    key, _ = made(TWO)
    commitment = crypto_v2.key_commitment(key, VAULT_ID, SCOPE, 2)
    kept = forge(made(TWO)[1], version=2, key_commitment=commitment)
    refused("key_reused", TWO.refuse_reused_key, key, kept)
    TWO.refuse_reused_key(os.urandom(32), kept)
    ONE.refuse_reused_key(key, made(ONE)[1])  # nothing to check in the first format


@pytest.mark.parametrize("key", [b"", b"k" * 31, b"k" * 33, b"k" * 32, None, "k" * 32])
def test_only_the_key_of_the_version_is_used(fmt: formats.VaultFormat, key: Any) -> None:
    _, version = made(fmt)
    refused("key_mismatch", fmt.check_key, key, version)
    refused("key_mismatch", fmt.seal_grant, key, version, recipient_for(fmt, ALICE), BOB)
    refused("key_mismatch", fmt.wrap_item_key, key, version, b"i" * 32, item_id=ITEM_ID, revision=1)
    refused("key_mismatch", fmt.unwrap_item_key, key, version, b"w" * 73, item_id=ITEM_ID, revision=1)
    recovery = fmt.new_recovery_key(vault_id=VAULT_ID, label="x", owner=BOB).facts
    refused("key_mismatch", fmt.seal_recovery_grant, key, version, recovery, BOB)


def test_a_grant_opens_only_for_what_it_was_signed_for(fmt: formats.VaultFormat) -> None:
    key, version = made(fmt)
    grant = as_grant(fmt, key, version, ALICE, BOB)
    other_vault = made(fmt, vault_id=str(uuid.uuid4()))[1]
    refused("signature", fmt.open_grant, grant, other_vault, BOB.public, ALICE)
    refused("other_identity", fmt.open_grant, grant, version, ALICE.public, ALICE)
    impostor = forge(random_identity().public, identity_id=BOB.identity_id)
    refused("signature", fmt.open_grant, grant, version, impostor, ALICE)
    refused("signature", fmt.open_grant, grant, version, BOB.public, random_identity(ALICE.user_id))
    refused("numbering", fmt.open_grant, {**grant, "version": 2}, version, BOB.public, ALICE)
    refused("malformed", fmt.open_grant, {**grant, "version": True}, version, BOB.public, ALICE)
    for name in ("sealed_private_key", "signature", "version", "granter_identity_id"):
        for wrong in (None, 1, "x", []):
            if (name, wrong) == ("version", 1):
                continue
            with pytest.raises(VaultRefused):
                fmt.open_grant({**grant, name: wrong}, version, BOB.public, ALICE)
    refused("malformed", fmt.open_grant, None, version, BOB.public, ALICE)


def test_a_grant_of_another_key_does_not_pass_the_version(fmt: formats.VaultFormat) -> None:
    """A granter who signs for this version but seals another key."""
    key, version = made(fmt)
    stranger_key = os.urandom(32)
    recipient = recipient_for(fmt, ALICE)
    if fmt is ONE:
        sealed = crypto.seal(stranger_key, recipient.enc_public_key)
    else:
        sealed = crypto_v2.hybrid_kem.seal(stranger_key, recipient.kem_public_key, crypto_v2.grant_seal_info(
            VAULT_ID, SCOPE, 1, version.key_commitment, ALICE.identity_id, recipient.keys_fingerprint))
    grant = {"version": 1, "granter_identity_id": BOB.identity_id, "sealed_private_key": b64(sealed),
             "signature": BOB.sign(fmt.grant_message(version, recipient, sealed, BOB.identity_id))}
    with pytest.raises(crypto.IntegrityError):
        fmt.open_grant(grant, version, BOB.public, ALICE)


def test_a_personal_vault_is_shared_with_its_owner_only(fmt: formats.VaultFormat) -> None:
    key, version = made(fmt, ALICE, PERSONAL)
    grant = as_grant(fmt, key, version, ALICE, ALICE)
    assert fmt.open_grant(grant, version, ALICE.public, ALICE) == key
    refused("not_sole_owner", fmt.seal_grant, key, version, recipient_for(fmt, BOB), ALICE)
    refused("not_sole_owner", fmt.seal_grant, key, version, recipient_for(fmt, BOB), BOB)
    refused("not_sole_owner", fmt.open_grant, {**grant, "granter_identity_id": BOB.identity_id}, version,
            BOB.public, ALICE)


@pytest.mark.parametrize("scope", [SCOPE, PERSONAL])
def test_other_keys_never_pass_as_my_own(fmt: formats.VaultFormat, scope: str) -> None:
    key, version = made(fmt, ALICE, scope)
    mine = recipient_for(fmt, ALICE)
    other = recipient_for(fmt, random_identity(ALICE.user_id))
    swaps = [forge(mine, sig_public_key=other.sig_public_key), forge(mine, enc_public_key=other.enc_public_key),
             forge(mine, user_id=99)]
    if fmt is TWO:
        swaps += [forge(mine, kem_public_key=other.kem_public_key),
                  forge(mine, dsa_public_key=other.dsa_public_key)]
    for swapped in swaps:
        refused("not_own_keys", fmt.seal_grant, key, version, swapped, ALICE)


def test_second_format_needs_published_keys() -> None:
    key, version = made(TWO)
    refused("no_keys", TWO.seal_grant, key, version, ALICE.public, BOB)
    refused("no_keys", TWO.grant_message, version, ALICE.public, b"s", BOB.identity_id)
    refused("no_keys", TWO.approval_message, VAULT_ID, ALICE.public, BOB.identity_id)


def test_a_recovery_key_is_used_only_as_registered(fmt: formats.VaultFormat) -> None:
    key, version = made(fmt)
    new = fmt.new_recovery_key(vault_id=VAULT_ID, label="offline", owner=BOB)
    record = {**new.body, "owner_identity_id": BOB.identity_id}
    check = lambda value, owner=BOB.public: fmt.verify_recovery_key(value, vault_id=VAULT_ID, owner=owner)  # noqa: E731
    refused("signature", check, {**record, "label": "renamed"})
    refused("other_identity", check, record, ALICE.public)
    refused("signature", check, record, forge(ALICE.public, identity_id=BOB.identity_id))
    refused("signature", fmt.verify_recovery_key, record, vault_id=str(uuid.uuid4()), owner=BOB.public)
    for name in record:
        for wrong in (None, 1, "x", []):
            if name == "format" or (name == "label" and wrong == "x"):
                continue
            with pytest.raises(VaultRefused):
                check({**record, name: wrong})

    recovery = check(record)
    secret = fmt.parse_recovery_key(new.display)
    grant = {**fmt.seal_recovery_grant(key, version, recovery, BOB), "granter_identity_id": BOB.identity_id}
    wrong_secret = os.urandom(32)
    refused("key_mismatch", fmt.open_recovery_grant, grant, version, recovery, BOB.public, wrong_secret)
    other_vault = made(fmt, vault_id=str(uuid.uuid4()))[1]
    refused("vault_mismatch", fmt.open_recovery_grant, grant, other_vault, recovery, BOB.public, secret)
    refused("vault_mismatch", fmt.seal_recovery_grant, key, other_vault, recovery, BOB)
    later = fmt.new_version(vault_id=VAULT_ID, scope=SCOPE, creator=BOB, previous=version, previous_key=key).facts
    refused("signature", fmt.open_recovery_grant, grant, later, recovery, BOB.public, secret)
    refused("signature", fmt.open_recovery_grant, grant, version, recovery,
            forge(ALICE.public, identity_id=BOB.identity_id), secret)
    refused("other_identity", fmt.open_recovery_grant, grant, version, recovery, ALICE.public, secret)


@pytest.mark.parametrize("length", [0, 39, 41])
def test_a_recovery_proof_needs_a_challenge_of_its_size(length: int) -> None:
    _, version = made(TWO)
    new = TWO.new_recovery_key(vault_id=VAULT_ID, label="x", owner=BOB)
    secret = TWO.parse_recovery_key(new.display)
    refused("malformed", TWO.recovery_proof, {"value": b64(b"c" * length)}, version, new.facts, secret, BOB)
    _, one = made(ONE)
    old = ONE.new_recovery_key(vault_id=VAULT_ID, label="x", owner=BOB)
    old_secret = ONE.parse_recovery_key(old.display)
    sealed = b64(crypto.seal(b"c" * length, old.facts.public_key))
    refused("malformed", ONE.recovery_proof, {"sealed": sealed}, one, old.facts, old_secret, BOB)


def test_secrets_do_not_show_in_a_printed_value() -> None:
    new = TWO.new_version(vault_id=VAULT_ID, scope=SCOPE, creator=BOB)
    recovery = TWO.new_recovery_key(vault_id=VAULT_ID, label="x", owner=BOB)
    assert repr(new.vault_key) not in repr(new)
    assert recovery.display not in repr(recovery)
    assert repr(BOB.signing_seed) not in repr(BOB) and repr(BOB.encryption_secret_key) not in repr(BOB)


@pytest.mark.parametrize("changes", [
    {"identity_id": ""}, {"identity_id": None}, {"user_id": 0}, {"user_id": True},
    {"sig_public_key": b"x"}, {"enc_public_key": None}, {"kem_public_key": b"x" * 1665},
    {"dsa_public_key": b"x" * 2592},
])
def test_an_identity_of_the_wrong_shape_cannot_be_built(changes: dict[str, Any]) -> None:
    with pytest.raises(VaultRefused):
        forge(ALICE.public, **changes)


@pytest.mark.parametrize("vault_id, scope, code", [
    ("v", SCOPE, "malformed"), (VAULT_ID.upper(), SCOPE, "malformed"), (None, SCOPE, "malformed"),
    (VAULT_ID, "garbage", "malformed"), (VAULT_ID, "team:", "malformed"),
    (VAULT_ID, "USER:42", "malformed"), (VAULT_ID, "team:05", "malformed"),
    (VAULT_ID, "user:999", "personal_owner"),
])
def test_a_new_version_needs_a_real_vault_and_scope(fmt, vault_id: Any, scope: str, code: str) -> None:
    refused(code, fmt.new_version, vault_id=vault_id, scope=scope, creator=BOB)


@pytest.mark.parametrize("recipient, checked_by", [(ALICE.public, ONE), (ALICE.with_keys, TWO)], ids=["one", "two"])
def test_the_approval_goes_by_the_recipients_keys(recipient: TrustedIdentity, checked_by: formats.VaultFormat) -> None:
    """What is signed is the message the other side checks, for either kind of recipient."""
    body = approved(VAULT_ID, recipient, BOB)

    assert ("keys_fingerprint" in body) is recipient.has_keys
    message = checked_by.approval_message(VAULT_ID, recipient, BOB.identity_id)
    crypto.verify(BOB.public.sig_public_key, message, base64.b64decode(body["approval_signature"]))
    refused("no_keys", TWO.approval_message, VAULT_ID, ALICE.public, BOB.identity_id)


def registered(vault: formats.VaultFormat, label: Any, secret_label: str = "safe") -> tuple[Any, Any]:
    """A record that the owner signed with *label*, and the typed secret."""
    made_key = vault.new_recovery_key(vault_id=VAULT_ID, label=secret_label, owner=BOB)
    facts = forge(made_key.facts, label=label)
    record = {**made_key.body, "label": label, "owner_identity_id": BOB.identity_id}
    if isinstance(label, str) and not any("\ud800" <= one <= "\udfff" for one in label):
        record["signature"] = BOB.sign(vault._registration_message(facts))
    return record, vault.parse_recovery_key(made_key.display)


@pytest.mark.parametrize("label", ["", " a", "a ", "a\nb", "a" * 101, "\udc80", None])
def test_a_new_recovery_key_takes_only_a_plain_label(fmt, label: Any) -> None:
    refused("malformed", fmt.new_recovery_key, vault_id=VAULT_ID, label=label, owner=BOB)
    assert fmt.new_recovery_key(vault_id=VAULT_ID, label="a" * 100, owner=BOB)


@pytest.mark.parametrize("label, one, two", [
    ("a" * 200, True, False), ("a\tb", True, False), (" a", True, False), ("a" * 201, False, False),
    ("\udc80", False, False), ("", False, False), ("a" * 100, True, True),
])
def test_a_label_of_an_older_record_is_still_read(label: str, one: bool, two: bool) -> None:
    for vault, readable in ((ONE, one), (TWO, two)):
        record, _ = registered(vault, label)
        if readable:
            assert vault.verify_recovery_key(record, vault_id=VAULT_ID, owner=BOB.public).label == label
        else:
            refused("malformed", vault.verify_recovery_key, record, vault_id=VAULT_ID, owner=BOB.public)


def test_the_typed_key_proves_the_registered_one() -> None:
    record, secret = registered(TWO, "safe")
    head = upgraded_chain().head
    proved = TWO.proved_recovery_key(record, version=head, secret=secret, owner=None)
    assert not proved.owner_verified and proved.label == "safe" and proved.owner_identity_id is None
    assert proved.vault_id == head.vault_id
    signed = TWO.proved_recovery_key(record, version=head, secret=secret, owner=BOB.public)
    assert signed.owner_verified and signed.owner_identity_id == BOB.identity_id
    refused("unverified", TWO.proved_recovery_key, record, version=VAULT_ID, secret=secret, owner=None)
    for broken in ({"kem_public_key": registered(TWO, "x")[0]["kem_public_key"]},
                   {"proof_public_key": b64(b"p" * 32)}):
        refused("key_mismatch", TWO.proved_recovery_key, {**record, **broken},
                version=head, secret=secret, owner=None)
    refused("signature", TWO.proved_recovery_key, {**record, "signature": b64(b"s" * 64)},
            version=head, secret=secret, owner=BOB.public)


@pytest.mark.parametrize("seed, key", [(b"s" * 31, b"e" * 32), (b"s" * 32, b"e" * 33), ("s" * 32, b"e" * 32)])
def test_our_own_identity_has_keys_of_the_right_length(seed: Any, key: Any) -> None:
    with pytest.raises(VaultRefused):
        OwnIdentity(BOB.identity_id, BOB.user_id, seed, key)


def test_no_shortcut_makes_a_checked_value() -> None:
    values = [ALICE.public, made(TWO)[1], upgraded_chain(),
              TWO.new_recovery_key(vault_id=VAULT_ID, label="safe", owner=BOB).facts]
    for value in values:
        with pytest.raises(VaultRefused):
            dataclasses.replace(value)
        with pytest.raises(VaultRefused):
            type(value)(*[getattr(value, one.name) for one in dataclasses.fields(value)])
        with pytest.raises(TypeError):
            pickle.dumps(value)
        assert copy.deepcopy(value) is value and copy.copy(value) is value
        with pytest.raises(TypeError):
            type("Shortcut", (type(value),), {})


def test_an_identity_is_trusted_by_its_signature_and_the_pin() -> None:
    wire = wire_identity(ALICE)
    assert chain.trust_identity(wire, user_id=ALICE.user_id, pinned=ALICE.fingerprint, bound_ids=frozenset()) == ALICE.public
    shown = chain.offered_identity(wire)
    assert shown.fingerprint == ALICE.fingerprint and not isinstance(shown, TrustedIdentity)
    refused("identity_mismatch", chain.trust_identity, wire, user_id=ALICE.user_id, pinned=BOB.fingerprint, bound_ids=frozenset())
    # A pinned person's keys under another person's number, self-signed with those keys.
    claimed = wire_identity(OwnIdentity(BOB.identity_id, BOB.user_id, ALICE.signing_seed,
                                        ALICE.encryption_secret_key))
    assert claimed["fingerprint"] == ALICE.fingerprint.hex()
    refused("identity_mismatch", chain.trust_identity, claimed, user_id=ALICE.user_id, pinned=ALICE.fingerprint, bound_ids=frozenset())
    refused("local_state", chain.trust_identity, wire, user_id=str(ALICE.user_id), pinned=ALICE.fingerprint, bound_ids=frozenset())
    refused("local_state", chain.trust_identity, wire, user_id=ALICE.user_id, pinned=ALICE.fingerprint.hex(), bound_ids=frozenset())
    for broken in ({"self_signature": b64(b"s" * 64)}, {"user_id": True}, {"user_id": 9},
                   {"fingerprint": "0" * 64}, {"sig_public_key": None}, {"identity_id": ""}):
        refused("identity_invalid", chain.offered_identity, {**wire, **broken})
    refused("identity_invalid", chain.offered_identity, None)


@pytest.mark.parametrize("fmt", [ONE, TWO], ids=["format1", "format2"])
def test_nothing_new_is_made_under_a_version_of_a_reduced_chain(fmt) -> None:
    new = fmt.new_version(vault_id=VAULT_ID, scope=SCOPE, creator=BOB)
    version, key = forge(new.facts, update_needed=True), new.vault_key
    recovery = fmt.new_recovery_key(vault_id=VAULT_ID, label="safe", owner=BOB)
    secret = fmt.parse_recovery_key(recovery.display)
    refused("update_needed", fmt.new_version, vault_id=VAULT_ID, scope=SCOPE, creator=BOB, previous=version,
            previous_key=key)
    refused("update_needed", TWO.new_version, vault_id=VAULT_ID, scope=SCOPE, creator=BOB, previous=version,
            previous_key=key)
    refused("update_needed", fmt.seal_grant, key, version, BOB.with_keys, BOB)
    refused("update_needed", fmt.seal_recovery_grant, key, version, recovery.facts, BOB)
    refused("update_needed", fmt.wrap_item_key, key, version, b"i" * 32, item_id=VAULT_ID, revision=1)
    refused("update_needed", fmt.recovery_proof, {}, version, recovery.facts, secret, BOB)
    signers = Signers(members=(Member(BOB.with_keys, "owner"),))
    assert may_write_under(new.facts, signers) and not may_write_under(version, signers)
    assert not may_write_under(version, signers, recovery_grant_to_self=True)
    refused("update_needed", require_current_creator, version, signers)


@pytest.mark.parametrize("vault_id", ["not a uuid", VAULT_ID.upper(), None])
def test_a_recovery_key_for_no_vault_is_a_refusal(vault_id) -> None:
    refused("malformed", TWO.new_recovery_key, vault_id=vault_id, label="safe", owner=BOB)


def test_another_identity_id_under_a_pin_is_asked_about() -> None:
    wire = wire_identity(ALICE)
    for bound in (frozenset(), frozenset({ALICE.identity_id}), frozenset({BOB.identity_id, ALICE.identity_id})):
        trusted = chain.trust_identity(wire, user_id=ALICE.user_id, pinned=ALICE.fingerprint, bound_ids=bound)
        assert trusted == ALICE.public
    with pytest.raises(VaultRefused) as caught:
        chain.trust_identity(
            wire, user_id=ALICE.user_id, pinned=ALICE.fingerprint, bound_ids=frozenset({BOB.identity_id}))
    assert (caught.value.code, caught.value.identity_id) == ("identity_id_changed", ALICE.identity_id)
    assert not isinstance(caught.value, crypto.IntegrityError)
    approved = chain.trust_identity(
        wire, user_id=ALICE.user_id, pinned=ALICE.fingerprint, bound_ids=frozenset({BOB.identity_id}),
        approved_id=ALICE.identity_id)
    assert approved == ALICE.public
    for forgotten in (None, ()):
        refused("local_state", chain.trust_identity, wire, user_id=ALICE.user_id, pinned=ALICE.fingerprint,
                bound_ids=forgotten)
