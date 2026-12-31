"""The vault fake's second format refuses what the service refuses."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import time
import uuid
from pathlib import Path
from typing import Any, Optional

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric import mldsa
from nacl.public import PrivateKey, SealedBox
from nacl.signing import SigningKey, VerifyKey

from e2e.harness.fake_cloud import vault_wire as wire
from e2e.harness.fake_cloud.routes_vault_discard import discard_message
from e2e.harness.fake_cloud.routes_vault_format2 import VaultFormat2
from e2e.harness.fake_cloud.vault_key_records import public_keys_from_bundle, signed_keys_record
from e2e.harness.vault_custody import signed_call
from servonaut.services.vault.crypto import request_message

pytestmark = [pytest.mark.e2e_pr]

OWNER, MEMBER = 4242, 4243
VECTORS = Path(__file__).resolve().parents[3] / "tests" / "fixtures" / "vault" / "vault-test-vectors-v2.json"


def b64(value: bytes) -> str:
    return base64.b64encode(value).decode()


def unb64(value: str) -> bytes:
    return base64.b64decode(value)


def sealed(size: int = wire.SEALED_GRANT_BYTES) -> bytes:
    return b"\x02" + os.urandom(size - 1)


def code(response: httpx.Response) -> tuple[int, str]:
    return response.status_code, response.json()["error"]["code"]


def details(response: httpx.Response) -> dict[str, Any]:
    return response.json()["error"].get("details", {})


class World:
    """The fake as one signed-in owner sees it, with a second member to grant."""

    def __init__(self, fake_cloud: Any, *, publish: bool = True, upgrades: bool = True) -> None:
        self.fake = fake_cloud
        self.cloud = fake_cloud.vault
        self.owner = self.cloud.seed_identity(OWNER)
        self.member = self.cloud.seed_identity(MEMBER)
        self.cloud.set_format2(publish_keys=publish, upgrades=upgrades)

    # -- plumbing -------------------------------------------------------------

    def call(self, method: str, path: str, body: Any = None, header: Optional[str] = "2",
             persona: Any = None) -> httpx.Response:
        persona = persona or self.owner
        raw = b"" if body is None else json.dumps(body).encode()
        access, _ = self.fake.tokens()
        device = persona["device"]["device_id"]
        nonce, moment = os.urandom(16), int(time.time())
        signature = SigningKey(unb64(persona["device_signing_key"])).sign(
            request_message(method, path, moment, nonce, device, raw)).signature
        headers = {
            "Authorization": f"Bearer {access}", "Content-Type": "application/json",
            "X-Servonaut-Device": device, "X-Servonaut-Timestamp": str(moment),
            "X-Servonaut-Nonce": b64(nonce), "X-Servonaut-Signature": b64(signature),
        }
        if header is not None:
            headers[wire.FORMAT2_HEADER] = header
        with httpx.Client(base_url=self.fake.url, verify=False, timeout=10) as client:
            return client.request(method, path, content=raw, headers=headers)

    def identity(self, user: int = OWNER) -> dict[str, Any]:
        return self.cloud._identities[user]

    def sign(self, message: bytes, user: int = OWNER) -> str:
        return b64(SigningKey(self.cloud._fixture_keys[user][0]).sign(message).signature)

    def publish(self, user: int = OWNER) -> dict[str, Any]:
        return self.cloud.seed_keys_record(user)

    def keys_fp(self, user: int) -> bytes:
        return bytes.fromhex(self.cloud._keys_records[self.identity(user)["identity_id"]]["keys_fingerprint"])

    # -- signed bodies ----------------------------------------------------------

    def grant(self, vault_id: str, scope: str, version: int, commitment: bytes, user: int,
              value: Optional[bytes] = None) -> dict[str, Any]:
        value = sealed() if value is None else value
        identity = self.identity(user)
        message = wire.grant_message(
            vault_id, scope, version, commitment, user, identity["identity_id"],
            bytes.fromhex(identity["fingerprint"]), self.keys_fp(user), value, self.identity()["identity_id"])
        return {"recipient_user_id": user, "recipient_identity_id": identity["identity_id"],
                "sealed_private_key": b64(value), "signature": self.sign(message)}

    def version(self, vault_id: str, scope: str, number: int, previous: bytes) -> tuple[dict[str, Any], bytes]:
        commitment = os.urandom(32)
        message = wire.version_message(vault_id, scope, number, commitment, previous, self.identity()["identity_id"])
        return {"version": number, "format": 2, "key_commitment": b64(commitment), "prev_hash": b64(previous),
                "signature": self.sign(message)}, commitment

    def create_body(self, scope: str, recipients: tuple[int, ...] = (OWNER,)) -> dict[str, Any]:
        vault_id = str(uuid.uuid4())
        version, commitment = self.version(vault_id, scope, 1, bytes(32))
        return {"vault_id": vault_id, "name": "Vault", "version": version,
                "grants": [self.grant(vault_id, scope, 1, commitment, user) for user in recipients]}

    def create_personal(self) -> str:
        if self.identity()["identity_id"] not in self.cloud._keys_records:
            self.publish()
        response = self.call("POST", "/api/v1/vault/personal", self.create_body(f"user:{OWNER}"))
        assert response.status_code == 201, response.text
        return response.json()["vault_id"]

    def team(self) -> str:
        """A format 1 team vault, both people granted."""
        return self.cloud.seed_team(OWNER, MEMBER)["vault_id"]

    def upgraded_team(self) -> str:
        vault_id = self.team()
        self.publish(OWNER)
        self.publish(MEMBER)
        response = self.call("POST", f"/api/v1/vaults/{vault_id}/rotate", self.rotate_body(vault_id))
        assert response.status_code == 200, response.text
        return vault_id

    def head(self, vault_id: str) -> dict[str, Any]:
        return self.cloud._vaults[vault_id]["versions"][-1]

    def rotate_body(self, vault_id: str, recipients: tuple[int, ...] = (OWNER, MEMBER)) -> dict[str, Any]:
        vault = self.cloud._vaults[vault_id]
        number = vault["current_version"] + 1
        version, commitment = self.version(
            vault_id, vault["scope"], number, unb64(self.head(vault_id)["record_hash"]))
        rewraps = []
        for item_id, item in self.cloud._items[vault_id].items():
            if item.get("deleted_at"):
                continue
            wrapped = sealed(wire.ITEM_WRAP_BYTES)
            message = wire.item_wrap_message(vault_id, item_id, item["revision"], number, wrapped,
                                             unb64(item["ciphertext_sha256"]), self.identity()["identity_id"])
            rewraps.append({"item_id": item_id, "revision": item["revision"],
                            "wrapped_item_key": b64(wrapped), "wrap_signature": self.sign(message)})
        return {"expected_version": number - 1, "version": version,
                "grants": [self.grant(vault_id, vault["scope"], number, commitment, u) for u in recipients],
                "escrow_grants": [], "item_rewraps": rewraps}

    def grants_body(self, vault_id: str, user: int = MEMBER) -> dict[str, Any]:
        vault = self.cloud._vaults[vault_id]
        commitment = unb64(self.head(vault_id)["key_commitment"])
        return {"version": vault["current_version"], "format": 2,
                "grants": [self.grant(vault_id, vault["scope"], vault["current_version"], commitment, user)]}

    def item_body(self, vault_id: str, *, item_type: str = "note", expected: int = 0,
                  fingerprint: Optional[str] = None, size: int = 48) -> tuple[str, dict[str, Any]]:
        item_id = str(uuid.uuid4())
        vault = self.cloud._vaults[vault_id]
        identity_id = self.identity()["identity_id"]
        nonce, ciphertext, wrapped = os.urandom(24), os.urandom(size), sealed(wire.ITEM_WRAP_BYTES)
        digest = hashlib.sha256(ciphertext).digest()
        version = vault["current_version"]
        return item_id, {
            "type": item_type, "expected_revision": expected, "revision": expected + 1, "key_version": version,
            "nonce": b64(nonce), "ciphertext": b64(ciphertext), "public_fingerprint": fingerprint,
            "author_identity_id": identity_id, "wrapper_identity_id": identity_id,
            "content_signature": self.sign(wire.item_content_message(
                vault_id, item_id, item_type, expected + 1, nonce, digest, fingerprint, identity_id)),
            "wrapped_item_key": b64(wrapped),
            "wrap_signature": self.sign(wire.item_wrap_message(
                vault_id, item_id, expected + 1, version, wrapped, digest, identity_id)),
        }

    def put_item(self, vault_id: str, **kwargs: Any) -> str:
        item_id, body = self.item_body(vault_id, **kwargs)
        response = self.call("PUT", f"/api/v1/vaults/{vault_id}/items/{item_id}", body)
        assert response.status_code == 201, response.text
        return item_id

    def recovery_key(self, vault_id: str) -> tuple[SigningKey, dict[str, Any]]:
        proof, kem, escrow_id = SigningKey.generate(), os.urandom(1665), str(uuid.uuid4())
        identity_id = self.identity()["identity_id"]
        message = wire.recovery_key_message(vault_id, escrow_id, "offline", kem, bytes(proof.verify_key),
                                            identity_id)
        return proof, {"escrow_id": escrow_id, "label": "offline", "format": 2, "kem_public_key": b64(kem),
                       "proof_public_key": b64(bytes(proof.verify_key)), "signature": self.sign(message),
                       # The service cannot check one; it asks for 32 bytes.
                       "owner_tag": b64(os.urandom(32))}

    def recovery_grant(self, vault_id: str, body: dict[str, Any], version: int, commitment: bytes) -> dict[str, Any]:
        value = sealed()
        message = wire.recovery_grant_message(
            vault_id, self.cloud._vaults[vault_id]["scope"], version, commitment, body["escrow_id"],
            unb64(body["kem_public_key"]), value, self.identity()["identity_id"])
        return {"escrow_id": body["escrow_id"], "sealed_private_key": b64(value), "signature": self.sign(message)}

    # -- devices ----------------------------------------------------------------

    def new_device(self, *, format2: bool, header: Optional[str] = "2",
                   send_format: Optional[bool] = None) -> tuple[httpx.Response, dict[str, Any]]:
        send_format = format2 if send_format is None else send_format
        signing = SigningKey.generate()
        device = {"id": str(uuid.uuid4()), "signing": signing, "sig": bytes(signing.verify_key),
                  "enc": os.urandom(32), "kem": os.urandom(1665) if format2 else None, "nonce": os.urandom(32)}
        if format2:
            commitment = wire.device_commitment(device["id"], device["sig"], device["enc"], device["kem"],
                                                device["nonce"])
            message = wire.device_registration_message(
                device["id"], OWNER, device["sig"], device["enc"], device["kem"], commitment)
        else:
            commitment = wire._digest("svn-dev-commit-v1", device["id"], device["sig"], device["enc"],
                                      device["nonce"])
            message = wire._lp("svn-dev-reg-v1", device["id"], OWNER, device["sig"], device["enc"], commitment)
        body = {"device_id": device["id"], "name": "new", "platform": "linux", "client": "cli",
                "device_sig_public_key": b64(device["sig"]), "device_enc_public_key": b64(device["enc"]),
                "commitment": b64(commitment), "registration_signature": b64(signing.sign(message).signature)}
        if send_format:
            body.update({"format": 2, "device_kem_public_key": b64(device["kem"])})
        device["commitment"] = commitment
        device["persona"] = {"device": {"device_id": device["id"]},
                             "device_signing_key": b64(bytes(signing))}
        return self.call("POST", "/api/v1/vault/devices", body, header, device["persona"]), device

    def approval_requests(self, device: dict[str, Any]) -> list[tuple[str, str, Any]]:
        base = f"/api/v1/vault/devices/{device['id']}"
        return [
            ("GET", f"{base}/approval", None),
            ("POST", f"{base}/approval/challenge",
             {"approver_nonce": b64(os.urandom(32)), "commitment": b64(device["commitment"])}),
            ("POST", f"{base}/approve", {"sealed_bundle": b64(sealed(1751)), "endorsement_signature": b64(bytes(64))}),
        ]

    def reveal(self, device: dict[str, Any]) -> None:
        challenge = self.approval_requests(device)[1]
        assert self.call(*challenge).status_code == 200
        response = self.call("POST", "/api/v1/vault/devices/me/approval/reveal",
                             {"device_nonce": b64(device["nonce"])}, "2", device["persona"])
        assert response.status_code == 200, response.text

    def approve_body(self, device: dict[str, Any], *, pins: int = 100) -> dict[str, Any]:
        identity_id = self.identity()["identity_id"]
        if device["kem"] is None:
            message = wire._lp("svn-dev-endorse-v1", identity_id, OWNER, device["id"], device["sig"], device["enc"])
            return {"sealed_bundle": b64(os.urandom(117)), "endorsement_signature": self.sign(message)}
        message = wire.device_endorsement_message(
            identity_id, OWNER, device["id"], device["sig"], device["enc"], device["kem"])
        return {"sealed_bundle": b64(sealed(1751)), "pins_blob": b64(sealed(pins)),
                "endorsement_signature": self.sign(message)}

    def approve(self, device: dict[str, Any], body: dict[str, Any]) -> httpx.Response:
        return self.call("POST", f"/api/v1/vault/devices/{device['id']}/approve", body)


def reason(response: httpx.Response) -> str:
    assert code(response) == (426, "client_update_required"), response.text
    assert response.headers["Cache-Control"] == "no-store"
    assert details(response)["required_vault_format"] == 2
    return details(response)["reason"]


def bare_create() -> dict[str, Any]:
    """A create body good enough to reach the header and switch checks."""
    return {"vault_id": str(uuid.uuid4()), "version": {"format": 2, "version": 1, "prev_hash": b64(bytes(32))}}


def bare_upgrade(world: World, vault_id: str, **changes: Any) -> dict[str, Any]:
    """An upgrade body good enough to reach the header and switch checks."""
    version = {"format": 2, "version": 2, "prev_hash": world.head(vault_id)["record_hash"]}
    return {"expected_version": 1, "version": version, **changes}


# -- the 426 table --------------------------------------------------------------

VAULT_ROUTES = [
    ("PATCH", ""), ("POST", "/grants"), ("POST", "/rotate"), ("POST", f"/recipients/{MEMBER}/approve"),
    ("POST", "/escrow"), ("POST", "/escrow/x/recovery-challenge"), ("POST", "/escrow/x/recover"),
    ("GET", "/items"), ("GET", "/items/x"), ("PUT", "/items/x"),
]


@pytest.mark.parametrize("method,suffix", VAULT_ROUTES)
@pytest.mark.parametrize("header", [None, "1", "3"])
def test_vault_routes_of_a_format2_vault_need_header_2(fake_cloud, method, suffix, header):
    world = World(fake_cloud)
    vault_id = world.upgraded_team()
    body = None if method == "GET" else {}
    assert reason(world.call(method, f"/api/v1/vaults/{vault_id}{suffix}", body, header)) == "vault_format_2"


def test_an_upgrade_without_header_2_needs_the_header(fake_cloud):
    world = World(fake_cloud)
    vault_id = world.team()
    for header in (None, "1"):
        path = f"/api/v1/vaults/{vault_id}/rotate"
        response = world.call("POST", path, bare_upgrade(world, vault_id), header)
        assert reason(response) == "header_required"


@pytest.mark.parametrize("path", ["/api/v1/vault/personal", "/api/v1/teams/example-team/vaults"])
@pytest.mark.parametrize("header", [None, "1"])
def test_creating_in_format2_needs_the_header(fake_cloud, path, header):
    world = World(fake_cloud)
    assert reason(world.call("POST", path, bare_create(), header)) == "header_required"


@pytest.mark.parametrize("header", [None, "1"])
def test_publishing_keys_needs_the_header(fake_cloud, header):
    world = World(fake_cloud)
    body = {"suite": "svn-v2", "kem_public_key": b64(os.urandom(1665)), "dsa_public_key": b64(os.urandom(2592)),
            "keys_fingerprint": "0" * 64, "signature": b64(bytes(64)), "dsa_signature": b64(bytes(4627))}
    assert reason(world.call("PUT", "/api/v1/vault/identity/me/keys", body, header)) == "header_required"


@pytest.mark.parametrize("header", [None, "1"])
def test_registering_in_format2_needs_the_header(fake_cloud, header):
    world = World(fake_cloud)
    response, _device = world.new_device(format2=True, header=header)
    assert reason(response) == "header_required"


@pytest.mark.parametrize("header", [None, "2"])
def test_a_format1_registration_of_an_identity_with_keys_is_refused(fake_cloud, header):
    world = World(fake_cloud)
    world.publish()
    response, _device = world.new_device(format2=False, header=header)
    assert reason(response) == "new_device_outdated"
    accepted, _device = world.new_device(format2=False, header="1")
    assert accepted.status_code == 201
    assert accepted.json()["approval_possible"] is False


@pytest.mark.parametrize("step", [0, 1, 2])
@pytest.mark.parametrize("header", [None, "1"])
def test_approval_routes_refuse_an_outdated_approver(fake_cloud, step, header):
    world = World(fake_cloud, publish=False)
    response, device = world.new_device(format2=True)
    assert response.status_code == 201 and response.json()["approval_possible"] is True
    method, path, body = world.approval_requests(device)[step]
    assert reason(world.call(method, path, body, header)) == "approver_outdated"


@pytest.mark.parametrize("step", [0, 1, 2])
def test_approval_routes_refuse_an_outdated_new_device_and_name_the_approver_first(fake_cloud, step):
    world = World(fake_cloud)
    response, device = world.new_device(format2=False)
    assert response.status_code == 201 and response.json()["approval_possible"] is False
    method, path, body = world.approval_requests(device)[step]
    assert reason(world.call(method, path, body, "2")) == "new_device_outdated"
    assert reason(world.call(method, path, body, None)) == "approver_outdated"


def test_format1_approval_still_works_while_publishing_is_not_in_effect_and_marks_the_identity(fake_cloud):
    world = World(fake_cloud, publish=False)
    response, device = world.new_device(format2=False, header=None)
    assert response.json()["approval_possible"] is True
    base = f"/api/v1/vault/devices/{device['id']}/approval/challenge"
    challenge = {"approver_nonce": b64(os.urandom(32)), "commitment": b64(device["commitment"])}
    assert world.call("POST", base, challenge, None).status_code == 200
    assert world.call("POST", "/api/v1/vault/devices/me/approval/reveal",
                      {"device_nonce": b64(device["nonce"])}, None, device["persona"]).status_code == 200
    body = world.approve_body(device)
    assert world.call("POST", f"/api/v1/vault/devices/{device['id']}/approve", body, None).status_code == 200
    status = world.call("GET", "/api/v1/vault/identity/me").json()
    assert status["identity"]["bundle_sent_v1"] is True


def test_the_answer_names_versions_and_has_no_upgrade_header_without_one(fake_cloud):
    world = World(fake_cloud)
    vault_id = world.upgraded_team()
    fake_cloud.configure(client_latest={"stable": None, "rc": None})
    response = world.call("GET", f"/api/v1/vaults/{vault_id}/items", header=None)
    assert details(response)["minimum_version"] is None and details(response)["latest_version"] is None
    assert "Upgrade" not in response.headers
    fake_cloud.configure(client_latest={"stable": "9.0.0", "rc": None})
    response = world.call("GET", f"/api/v1/vaults/{vault_id}/items", header=None)
    assert response.headers["Upgrade"] == "servonaut/9.0.0"
    world.cloud.set_format2(publish_keys=True, upgrades=True, minimum_app_version="8.1.0")
    response = world.call("GET", f"/api/v1/vaults/{vault_id}/items", header=None)
    assert details(response)["minimum_version"] == "8.1.0" and details(response)["latest_version"] == "9.0.0"


def test_kill_switches_are_checked_before_the_426(fake_cloud):
    world = World(fake_cloud)
    vault_id = world.upgraded_team()
    world.cloud.set_kill_switches(vault_writes_enabled=False)
    path = f"/api/v1/vaults/{vault_id}/grants"
    assert code(world.call("POST", path, {}, None)) == (503, "vault_read_only")
    world.cloud.set_kill_switches(vault_enabled=False)
    assert code(world.call("GET", f"/api/v1/vaults/{vault_id}/items", header=None)) == (503, "feature_disabled")


def test_role_comes_before_the_426(fake_cloud):
    world = World(fake_cloud)
    vault_id = world.upgraded_team()
    world.cloud.set_member_role(vault_id, OWNER, "member")
    assert code(world.call("POST", f"/api/v1/vaults/{vault_id}/grants", {}, None)) == (403, "forbidden")
    world.cloud.set_member_role(vault_id, OWNER, "viewer")
    assert code(world.call("GET", f"/api/v1/vaults/{vault_id}/items", header=None)) == (404, "not_found")


def test_routes_that_never_answer_426_for_an_upgraded_vault(fake_cloud):
    world = World(fake_cloud)
    vault_id = world.upgraded_team()
    for method, suffix, body in (
        ("GET", "", None), ("DELETE", "/items/x", {"revision": 2}), ("DELETE", "/escrow/x", None),
        ("GET", "/exposures", None), ("POST", "/items/usage", {"item_ids": []}), ("GET", "/discard", None),
    ):
        response = world.call(method, f"/api/v1/vaults/{vault_id}{suffix}", body, None)
        assert response.status_code != 426, (method, suffix, response.text)
    assert world.call("GET", "/api/v1/vaults", header=None).status_code == 200
    assert world.call("GET", "/api/v1/vault/devices", header=None).status_code == 200


# -- reduced object, vaults created in format 2, config sync -----------------------

def test_an_old_app_gets_the_reduced_object_of_an_upgraded_vault(fake_cloud):
    world = World(fake_cloud)
    vault_id = world.upgraded_team()
    full = world.call("GET", f"/api/v1/vaults/{vault_id}").json()
    assert full["format"] == 2 and full["current_version"] == 2 and full["versions"][-1]["public_key"] is None
    reduced = world.call("GET", f"/api/v1/vaults/{vault_id}", header=None).json()
    assert reduced["format"] == 2 and reduced["current_version"] == 1
    assert [(v["version"], v["format"], v["key_commitment"]) for v in reduced["versions"]] == [(1, 1, None)]
    assert not any(reduced["permissions"].values()) and reduced["escrow"] == []
    assert reduced["my_grant"] is None and reduced["my_role"] == "owner"
    assert reduced["format_upgrade"] is None and reduced["rotation"]["required"] is False
    assert {e["user_id"] for e in reduced["roster"]} == {OWNER, MEMBER}
    assert all(e["identity"]["identity_id"] in reduced["identities"] for e in reduced["roster"])
    row = world.call("GET", "/api/v1/vaults", header=None).json()["data"][0]
    assert row["my_role"] == "viewer" and row["my_grant_version"] is None


def test_a_named_secret_gives_the_old_app_a_placeholder_grant_and_the_row_sorts_last(fake_cloud):
    world = World(fake_cloud)
    vault_id = world.upgraded_team()
    personal = world.cloud._new_vault(str(uuid.uuid4()), "personal", f"user:{OWNER}", OWNER, None, [OWNER])
    personal["versions"] = [{"version": 1, "public_key": b64(os.urandom(32))}]
    world.cloud._vaults[personal["vault_id"]] = personal
    world.put_item(vault_id, item_type="secret")
    rows = world.call("GET", "/api/v1/vaults", header=None).json()["data"]
    assert [row["vault_id"] for row in rows] == [personal["vault_id"], vault_id]
    assert rows[-1]["my_grant"] == {"version": 1, "update_required": True}
    assert rows[-1]["my_grant_version"] == 1 and rows[-1]["my_role"] == "owner"


def test_a_vault_created_in_format2_does_not_exist_for_an_old_app(fake_cloud):
    world = World(fake_cloud)
    vault_id = world.create_personal()
    assert world.call("GET", "/api/v1/vaults", header=None).json()["data"] == []
    for method, suffix in (("GET", ""), ("DELETE", "/items/x"), ("DELETE", "/escrow/x"), ("GET", "/discard"),
                           ("GET", "/exposures"), ("POST", "/items/usage")):
        response = world.call(method, f"/api/v1/vaults/{vault_id}{suffix}", {} if method != "GET" else None, None)
        assert reason(response) == "vault_format_2", (method, suffix)
    body = {"version": {"version": 1}}
    assert reason(world.call("POST", "/api/v1/vault/personal", body, None)) == "vault_format_2"
    assert code(world.call("POST", "/api/v1/vault/personal", world.create_body(f"user:{OWNER}"))) == (
        409, "vault_exists")
    assert len(world.call("GET", "/api/v1/vaults", header="1").json()["data"]) == 1


@pytest.mark.parametrize("method,suffix", [
    ("POST", ""), ("POST", "/{id}/restore"), ("GET", ""), ("GET", "/latest"), ("GET", "/{id}"),
])
def test_config_sync_without_the_header_is_refused_when_the_key_is_in_a_format2_vault(fake_cloud, method, suffix):
    world = World(fake_cloud)
    snapshot = fake_cloud.configs.seed_passphrase_snapshot()
    path = "/api/v1/configs" + suffix.format(id=snapshot["id"])
    body = {} if method == "POST" else None
    assert world.call(method, path, body, None).status_code != 426
    vault_id = world.create_personal()
    world.put_item(vault_id, item_type="config_sync_key", fingerprint="a" * 64)
    assert reason(world.call(method, path, body, None)) == "vault_format_2"
    for header in ("1", "2"):
        assert world.call(method, path, body, header).status_code != 426
    assert world.call("PATCH", f"/api/v1/configs/{snapshot['id']}", {"label": "x"}, None).status_code == 200
    assert world.call("DELETE", f"/api/v1/configs/{snapshot['id']}", None, None).status_code == 204


def test_config_sync_of_an_old_app_is_untouched_without_the_key(fake_cloud):
    world = World(fake_cloud)
    vault_id = world.create_personal()
    world.put_item(vault_id)
    assert world.call("GET", "/api/v1/configs", header=None).status_code == 200


# -- settings and identity keys -----------------------------------------------------

def test_the_settings_say_what_is_in_effect_for_this_user(fake_cloud):
    world = World(fake_cloud, publish=False, upgrades=False)
    world.cloud.set_format2(minimum_app_version="3.0.0")

    def settings() -> dict[str, Any]:
        return world.call("GET", "/api/v1/vault/identity/me").json()["settings"]["format2"]

    assert settings() == {"publish_keys_enabled": False, "upgrades_enabled": False, "minimum_app_version": "3.0.0"}
    world.publish()
    assert settings()["publish_keys_enabled"] is True


def test_publishing_stays_in_effect_for_a_member_of_a_format2_vault_after_the_switch_is_off(fake_cloud):
    world = World(fake_cloud)
    world.upgraded_team()
    world.cloud._keys_records.clear()
    world.cloud.set_format2(publish_keys=False)
    assert world.cloud.publishing_in_effect(OWNER) is True
    assert world.cloud.publishing_in_effect(9999) is False


def keys_body(world: World, **changes: Any) -> dict[str, Any]:
    identity = world.identity()
    sig_seed, enc_sk = world.cloud._fixture_keys[OWNER]
    record = signed_keys_record(identity["identity_id"], OWNER, sig_seed, enc_sk,
                                bytes.fromhex(identity["fingerprint"]))
    record.pop("created_at")
    return {**record, **changes}


KEYS = "/api/v1/vault/identity/me/keys"


@pytest.mark.parametrize("field,value", [
    ("suite", "svn-v1"), ("kem_public_key", b64(bytes(1664))), ("kem_public_key", b64(bytes(1666))),
    ("dsa_public_key", b64(bytes(2591))), ("dsa_public_key", b64(bytes(2593))), ("signature", b64(bytes(63))),
    ("dsa_signature", b64(bytes(4626))), ("dsa_signature", b64(bytes(4628))),
    ("keys_fingerprint", "0" * 63), ("keys_fingerprint", "0" * 66),
])
def test_publishing_checks_shape_before_anything_else(fake_cloud, field, value):
    world = World(fake_cloud)
    response = world.call("PUT", KEYS, keys_body(world, **{field: value}), None)
    assert code(response) == (422, "validation_failed") and details(response)["field"] == field


def test_publishing_stores_repairs_and_shows_the_keys(fake_cloud):
    world = World(fake_cloud)
    body = keys_body(world)
    first = world.call("PUT", KEYS, body)
    assert first.status_code == 201
    assert first.json()["identity"]["keys_v2"] == {
        "suite": "svn-v2", "keys_fingerprint": body["keys_fingerprint"]}
    again = keys_body(world)  # a second ML-DSA signature of the same message differs
    assert again["dsa_signature"] != body["dsa_signature"]
    assert world.call("PUT", KEYS, again).status_code == 200
    status = world.call("GET", "/api/v1/vault/identity/me").json()["identity"]
    assert status["keys_v2"]["dsa_signature"] == again["dsa_signature"] and status["bundle_sent_v1"] is False


def test_publishing_refusals(fake_cloud):
    world = World(fake_cloud, publish=False)
    assert code(world.call("PUT", KEYS, keys_body(world))) == (503, "feature_disabled")
    world.cloud.set_format2(publish_keys=True)
    assert details(world.call("PUT", KEYS, keys_body(world, keys_fingerprint="0" * 64)))["field"] == (
        "keys_fingerprint")
    bad = world.call("PUT", KEYS, keys_body(world, signature=b64(bytes(64))))
    assert code(bad) == (422, "invalid_signature") and details(bad)["field"] == "signature"
    assert world.call("PUT", KEYS, keys_body(world)).status_code == 201
    identity = world.identity()
    sig_seed = world.cloud._fixture_keys[OWNER][0]
    other = signed_keys_record(identity["identity_id"], OWNER, sig_seed, os.urandom(32),
                               bytes.fromhex(identity["fingerprint"]))
    other.pop("created_at")
    assert code(world.call("PUT", KEYS, other)) == (409, "identity_keys_exist")
    world.cloud._keys_records.clear()
    world.cloud.mark_bundle_sent(OWNER)
    assert code(world.call("PUT", KEYS, keys_body(world))) == (409, "identity_exposed")
    assert world.cloud._keys_records == {}
    world.cloud._identities.pop(OWNER)
    body = {**other}
    assert code(world.call("PUT", KEYS, body)) == (409, "no_identity")


def test_a_teammates_keys_are_complete_in_the_identities_map_and_short_in_the_roster(fake_cloud):
    world = World(fake_cloud)
    vault_id = world.team()
    world.publish(MEMBER)
    answer = world.call("GET", f"/api/v1/vaults/{vault_id}").json()
    entry = next(e for e in answer["roster"] if e["user_id"] == MEMBER)
    assert set(entry["identity"]["keys_v2"]) == {"suite", "keys_fingerprint"}
    full = answer["identities"][entry["identity"]["identity_id"]]["keys_v2"]
    assert len(unb64(full["kem_public_key"])) == 1665 and len(unb64(full["dsa_signature"])) == 4627


def test_publishing_tells_the_managers_of_a_format2_vault(fake_cloud):
    world = World(fake_cloud)
    vault_id = world.upgraded_team()
    del world.cloud._keys_records[world.identity(MEMBER)["identity_id"]]
    world.cloud._vaults[vault_id]["grants"].pop(MEMBER)
    entry = lambda: next(e for e in world.call("GET", f"/api/v1/vaults/{vault_id}").json()["roster"]  # noqa: E731
                         if e["user_id"] == MEMBER)
    assert entry()["status"] == "awaiting_update"
    assert world.call("GET", f"/api/v1/vaults/{vault_id}").json()["counts"]["pending_recipients"] == 1
    world.cloud.format2_events.clear()
    world.publish(MEMBER)
    world.cloud._announce_recipient(MEMBER)
    assert world.cloud.format2_events == [
        ("vault.recipient_pending", vault_id, {"user_id": MEMBER, "status": "awaiting_grant"})]


def test_awaiting_update_never_appears_in_a_format1_vault(fake_cloud):
    world = World(fake_cloud)
    vault_id = world.team()
    world.cloud._vaults[vault_id]["grants"].pop(MEMBER)
    roster = world.call("GET", f"/api/v1/vaults/{vault_id}").json()["roster"]
    assert "awaiting_update" not in {e["status"] for e in roster}


# -- create, upgrade, rotate -----------------------------------------------------

def test_creating_a_format2_vault_and_reading_it(fake_cloud):
    world = World(fake_cloud)
    vault_id = world.create_personal()
    answer = world.call("GET", f"/api/v1/vaults/{vault_id}", header="1").json()
    assert answer["format"] == 2 and answer["capabilities"] == ["vault_format_2"]
    assert answer["versions"][0]["public_key"] is None and len(unb64(answer["versions"][0]["key_commitment"])) == 32
    assert answer["format_upgrade"] is None


def test_creating_refusals(fake_cloud):
    path, scope = "/api/v1/vault/personal", f"user:{OWNER}"
    world = World(fake_cloud, upgrades=False)
    assert code(world.call("POST", path, bare_create())) == (503, "feature_disabled")
    world.cloud.set_format2(publish_keys=True, upgrades=True)
    no_keys = world.call("POST", path, bare_create())
    assert code(no_keys) == (422, "grant_coverage") and details(no_keys)["reason"] == "identity_keys_missing"
    world.publish()
    world.cloud.mark_bundle_sent(OWNER)
    assert code(world.call("POST", path, world.create_body(scope))) == (409, "identity_exposed")
    world.cloud._bundle_sent.clear()
    for change, field in (
        ({"key_commitment": b64(bytes(31))}, "version.key_commitment"),
        ({"prev_hash": b64(b"\x01" * 32)}, "version.prev_hash"), ({"version": 2}, "version.version"),
    ):
        body = world.create_body(scope)
        body["version"].update(change)
        assert details(world.call("POST", path, body))["field"] == field
    body = world.create_body(scope)
    body["version"]["signature"] = b64(bytes(64))
    assert code(world.call("POST", path, body)) == (422, "invalid_signature")
    for value in (sealed(1713), sealed(1715), b"\x01" + os.urandom(1713), os.urandom(80)):
        body = world.create_body(scope)
        body["grants"][0]["sealed_private_key"] = b64(value)
        assert details(world.call("POST", path, body))["field"] == "grants[0].sealed_private_key"
    body = world.create_body(scope)
    body["grants"][0]["signature"] = b64(bytes(64))
    assert code(world.call("POST", path, body)) == (422, "invalid_signature")
    body = world.create_body(scope)
    body["grants"] = []
    assert details(world.call("POST", path, body))["missing_self"] is True
    body = world.create_body(scope)
    world.publish(MEMBER)
    body["grants"].append(world.grant(body["vault_id"], scope, 1, os.urandom(32), MEMBER))
    assert code(world.call("POST", path, body)) == (422, "grant_coverage")
    world.identity()["grantable"] = False
    assert code(world.call("POST", path, world.create_body(scope))) == (409, "identity_unconfirmed")


def test_creating_a_team_vault_covers_members_with_keys_only(fake_cloud):
    world = World(fake_cloud)
    world.publish()
    scope = f"team:{world.cloud.team_id}"
    body = world.create_body(scope)
    body["grants"].append({"recipient_user_id": MEMBER, "recipient_identity_id": "x"})
    path = "/api/v1/teams/example-team/vaults"
    assert code(world.call("POST", path, body)) == (422, "grant_coverage")
    response = world.call("POST", path, world.create_body(scope))
    assert response.status_code == 201 and response.json()["recommendations"] == ["register_escrow"]


def test_a_format1_rotation_grants_nobody_who_still_needs_an_approval(fake_cloud):
    world = World(fake_cloud)
    vault_id = world.team()
    vault = world.cloud._vaults[vault_id]
    vault["grants"].pop(MEMBER)
    vault["grant_policy"] = "approval"
    body = {"expected_version": 1, "version": {"version": 2}, "grants": [{"recipient_user_id": MEMBER}]}
    response = world.call("POST", f"/api/v1/vaults/{vault_id}/rotate", body, None)
    assert code(response) == (422, "grant_coverage") and details(response)["reason"] == "approval_required"


def test_the_upgrade_keeps_the_chain_and_drops_what_it_replaces(fake_cloud):
    world = World(fake_cloud)
    vault_id = world.team()
    world.cloud._items[vault_id]["gone"] = {"item_id": "gone", "vault_id": vault_id, "revision": 2,
                                            "deleted_at": "x", "wrapped_item_key": b64(os.urandom(80))}
    world.cloud.record_recovery_key(vault_id)
    before = world.head(vault_id)["record_hash"]
    world.publish(OWNER)
    world.publish(MEMBER)
    response = world.call("POST", f"/api/v1/vaults/{vault_id}/rotate", world.rotate_body(vault_id))
    assert response.status_code == 200, response.text
    assert response.json() == {
        "current_version": 2, "retired_version": 1, "items_rewrapped": 0, "grants_created": 2,
        "skipped_recipients": [], "rotation": {"required": False, "required_since": None, "reasons": []}}
    assert world.head(vault_id)["prev_hash"] == before
    assert world.cloud._items[vault_id]["gone"]["wrapped_item_key"] is None
    assert world.cloud._escrows[vault_id] == []


def test_the_upgrade_refusals_in_order(fake_cloud):
    world = World(fake_cloud, upgrades=False)
    vault_id = world.team()
    path = f"/api/v1/vaults/{vault_id}/rotate"
    upgrade = bare_upgrade(world, vault_id)
    assert code(world.call("POST", path, {**upgrade, "expected_version": 7}, None)) == (409, "version_conflict")
    broken = {**upgrade, "version": {**upgrade["version"], "prev_hash": b64(bytes(32))}}
    assert details(world.call("POST", path, broken, None))["field"] == "version.prev_hash"
    assert code(world.call("POST", path, upgrade)) == (503, "feature_disabled")
    world.cloud.set_format2(publish_keys=True, upgrades=True)
    missing = world.call("POST", path, upgrade)
    assert details(missing)["reason"] == "identity_keys_missing"
    world.publish()
    world.cloud.mark_bundle_sent(OWNER)
    assert code(world.call("POST", path, upgrade)) == (409, "identity_exposed")
    world.cloud._bundle_sent.clear()
    world.cloud.record_recovery_key(vault_id)
    world.cloud.set_member_role(vault_id, OWNER, "admin")
    refused = world.call("POST", path, upgrade)
    assert code(refused) == (403, "forbidden") and details(refused)["reason"] == "escrow_owner_only"
    world.cloud.set_member_role(vault_id, OWNER, "owner")
    assert details(world.call("POST", path, {**upgrade, "escrow_grants": [{}]}))["field"] == "escrow_grants"
    without = world.call("POST", path, {**upgrade, "grants": [{"recipient_user_id": MEMBER}]})
    assert details(without)["reason"] == "identity_keys_missing"
    world.publish(MEMBER)
    stale = world.rotate_body(vault_id)
    stale["expected_version"] = 7
    assert code(world.call("POST", path, stale)) == (409, "version_conflict")
    world.cloud._vaults[vault_id]["grants"].pop(OWNER)
    assert world.call("POST", path, upgrade).status_code in (403, 409)


def test_rotating_a_format2_vault(fake_cloud):
    world = World(fake_cloud)
    vault_id = world.upgraded_team()
    item_id = world.put_item(vault_id)
    world.cloud.set_format2()  # no switch is read by a rotation
    path = f"/api/v1/vaults/{vault_id}/rotate"

    def refused(change: Any) -> httpx.Response:
        body = world.rotate_body(vault_id)
        change(body)
        response = world.call("POST", path, body)
        assert world.cloud._vaults[vault_id]["current_version"] == 2
        return response

    assert code(refused(lambda b: b["version"].pop("format"))) == (422, "vault_format_downgrade")
    assert code(refused(lambda b: b.update(expected_version=1))) == (409, "version_conflict")
    assert details(refused(lambda b: b["version"].update(prev_hash=b64(bytes(32)))))["field"] == "version.prev_hash"
    assert details(refused(lambda b: b["version"].update(version=9)))["field"] == "version.version"
    assert code(refused(lambda b: b["version"].update(signature=b64(bytes(64))))) == (422, "invalid_signature")
    assert code(refused(lambda b: b.update(item_rewraps=[]))) == (409, "item_set_changed")
    for size in (72, 74, 80):
        response = refused(lambda b: b["item_rewraps"][0].update(wrapped_item_key=b64(sealed(size))))
        assert details(response)["field"] == "item_rewraps[0].wrapped_item_key"
    response = refused(lambda b: b["item_rewraps"][0].update(wrap_signature=b64(bytes(64))))
    assert code(response) == (422, "invalid_signature")
    assert details(refused(lambda b: b["grants"].pop(0)))["missing_self"] is True
    body = world.rotate_body(vault_id)
    del world.cloud._keys_records[world.identity(MEMBER)["identity_id"]]
    assert details(world.call("POST", path, body))["reason"] == "identity_keys_missing"
    world.identity(MEMBER)["grantable"] = False
    assert details(world.call("POST", path, body))["reason"] == "identity_unconfirmed"
    response = world.call("POST", path, world.rotate_body(vault_id, (OWNER,)))
    assert response.status_code == 200, response.text
    assert world.cloud._items[vault_id][item_id]["key_version"] == 3
    world.identity()["grantable"] = False
    assert code(world.call("POST", path, {})) == (
        409, "identity_unconfirmed")


def test_rotation_must_cover_the_recovery_keys(fake_cloud):
    world = World(fake_cloud)
    vault_id = world.upgraded_team()
    _proof, key = world.recovery_key(vault_id)
    assert world.call("POST", f"/api/v1/vaults/{vault_id}/escrow", key).status_code == 201
    path = f"/api/v1/vaults/{vault_id}/rotate"
    response = world.call("POST", path, world.rotate_body(vault_id))
    assert details(response)["missing_escrow_ids"] == [key["escrow_id"]]
    body = world.rotate_body(vault_id)
    body["escrow_grants"] = [{"escrow_id": str(uuid.uuid4())}]
    assert details(world.call("POST", path, body))["field"] == "escrow_grants[0].escrow_id"
    body = world.rotate_body(vault_id)
    body["escrow_grants"] = [world.recovery_grant(vault_id, key, 3, unb64(body["version"]["key_commitment"]))]
    assert world.call("POST", path, body).status_code == 200


def test_format1_values_never_enter_a_format2_vault_and_the_reverse(fake_cloud):
    world = World(fake_cloud)
    vault_id = world.upgraded_team()
    old = world.team()
    body = world.grants_body(vault_id)
    body.pop("format")
    assert code(world.call("POST", f"/api/v1/vaults/{vault_id}/grants", body)) == (422, "vault_format_downgrade")
    item_id, item = world.item_body(vault_id)
    item["wrapped_item_key"] = b64(os.urandom(80))
    path = f"/api/v1/vaults/{vault_id}/items/{item_id}"
    assert code(world.call("PUT", path, item)) == (422, "vault_format_downgrade")
    _proof, key = world.recovery_key(vault_id)
    key.pop("format")
    assert code(world.call("POST", f"/api/v1/vaults/{vault_id}/escrow", key)) == (422, "vault_format_downgrade")
    # And format 2 values for the format 1 vault.
    response = world.call("POST", f"/api/v1/vaults/{old}/grants", {"version": 1, "format": 2, "grants": []})
    assert details(response)["field"] == "format"
    response = world.call("POST", f"/api/v1/vaults/{old}/grants",
                          {"version": 1, "grants": [{"sealed_private_key": b64(sealed())}]})
    assert details(response)["field"] == "grants.sealed_private_key"
    assert code(world.call("POST", f"/api/v1/vaults/{old}/grants",
                           {"version": 9, "format": 2, "grants": []})) == (409, "version_conflict")
    response = world.call("PUT", f"/api/v1/vaults/{old}/items/{item_id}",
                          {"wrapped_item_key": b64(sealed(73)), "key_version": 1})
    assert details(response)["field"] == "wrapped_item_key"
    response = world.call("POST", f"/api/v1/vaults/{old}/rotate",
                          {"expected_version": 1, "version": {"version": 2, "key_commitment": "x"}})
    assert details(response)["field"] == "version.key_commitment"
    _proof, key = world.recovery_key(old)
    assert details(world.call("POST", f"/api/v1/vaults/{old}/escrow", key))["field"] == "format"


# -- grants and approvals ---------------------------------------------------------

def granting(world: World) -> tuple[str, str]:
    vault_id = world.upgraded_team()
    world.cloud._vaults[vault_id]["grants"].pop(MEMBER)
    return vault_id, f"/api/v1/vaults/{vault_id}/grants"


def test_granting_in_a_format2_vault(fake_cloud):
    world = World(fake_cloud)
    vault_id, path = granting(world)

    def skipped(body: dict[str, Any]) -> str:
        answer = world.call("POST", path, body).json()
        assert answer["accepted"] == [], answer
        return answer["skipped"][0]["reason"]

    for value in (sealed(1713), sealed(1715), b"\x01" + os.urandom(1713)):
        body = world.grants_body(vault_id)
        body["grants"][0]["sealed_private_key"] = b64(value)
        assert details(world.call("POST", path, body))["field"] == "grants[0].sealed_private_key"
    body = world.grants_body(vault_id)
    body["grants"][0]["signature"] = b64(bytes(64))
    assert skipped(body) == "invalid_signature"
    body = world.grants_body(vault_id)
    body["grants"][0]["recipient_identity_id"] = str(uuid.uuid4())
    assert skipped(body) == "identity_mismatch"
    body = world.grants_body(vault_id)
    world.identity(MEMBER)["grantable"] = False
    assert skipped(body) == "identity_unconfirmed"
    world.identity(MEMBER).update(grantable=True, trust_status="compromised")
    assert skipped(body) == "identity_compromised"
    world.identity(MEMBER)["trust_status"] = "confirmed"
    record = world.cloud._keys_records.pop(world.identity(MEMBER)["identity_id"])
    assert skipped(body) == "identity_keys_missing"
    world.cloud._keys_records[world.identity(MEMBER)["identity_id"]] = record
    world.cloud._vaults[vault_id]["grant_policy"] = "approval"
    assert skipped(body) == "approval_required"
    world.cloud._vaults[vault_id]["grant_policy"] = "auto"
    assert world.call("POST", path, body).json()["accepted"][0]["recipient_user_id"] == MEMBER
    assert skipped(world.grants_body(vault_id)) == "already_granted"
    stale = {**body, "version": 1}
    assert code(world.call("POST", path, stale)) == (409, "version_conflict")
    world.cloud._vaults[vault_id]["grants"].pop(OWNER)
    assert world.call("POST", path, body).status_code in (403, 409)


def test_approving_names_the_keys(fake_cloud):
    world = World(fake_cloud)
    vault_id, grants = granting(world)
    world.cloud._vaults[vault_id]["grant_policy"] = "approval"
    path = f"/api/v1/vaults/{vault_id}/recipients/{MEMBER}/approve"
    member = world.identity(MEMBER)
    current = world.keys_fp(MEMBER).hex()
    signature = world.sign(wire.approval_message(
        vault_id, MEMBER, member["identity_id"], bytes.fromhex(member["fingerprint"]), world.keys_fp(MEMBER),
        world.identity()["identity_id"]))
    body = {"identity_id": member["identity_id"], "fingerprint": member["fingerprint"],
            "keys_fingerprint": current, "approval_signature": signature}
    missing = world.call("POST", path, {k: v for k, v in body.items() if k != "keys_fingerprint"})
    assert details(missing)["field"] == "keys_fingerprint"
    wrong = world.call("POST", path, {**body, "keys_fingerprint": "0" * 64})
    assert code(wrong) == (409, "identity_mismatch") and details(wrong)["current_keys_fingerprint"] == current
    assert code(world.call("POST", path, {**body, "approval_signature": b64(bytes(64))})) == (
        422, "invalid_signature")
    assert world.call("POST", path, body).status_code == 200
    roster = world.call("GET", f"/api/v1/vaults/{vault_id}").json()["roster"]
    entry = next(e for e in roster if e["user_id"] == MEMBER)
    assert entry["status"] == "awaiting_grant"
    assert entry["approval"]["format"] == 2 and entry["approval"]["keys_fingerprint"] == current
    assert world.call("POST", grants, world.grants_body(vault_id)).json()["accepted"]
    del world.cloud._keys_records[member["identity_id"]]
    gone = world.call("POST", path, body)
    assert code(gone) == (409, "identity_mismatch") and details(gone)["current_keys_fingerprint"] is None


def test_a_format1_vault_checks_the_keys_only_when_they_are_sent(fake_cloud):
    world = World(fake_cloud)
    vault_id = world.team()
    world.publish(MEMBER)
    member = world.identity(MEMBER)
    path = f"/api/v1/vaults/{vault_id}/recipients/{MEMBER}/approve"
    plain = wire._lp("svn-vi-approve-v1", vault_id, MEMBER, member["identity_id"],
                     bytes.fromhex(member["fingerprint"]), world.identity()["identity_id"])
    body = {"identity_id": member["identity_id"], "fingerprint": member["fingerprint"],
            "approval_signature": world.sign(plain)}
    wrong = world.call("POST", path, {**body, "keys_fingerprint": "0" * 64})
    assert code(wrong) == (409, "identity_mismatch")
    assert world.call("POST", path, body).status_code == 200


def test_a_web_approval_refuses_keys_that_changed(fake_cloud):
    world = World(fake_cloud)
    vault_id, _path = granting(world)
    with pytest.raises(ValueError):
        world.cloud.web_approve(vault_id, MEMBER, "0" * 64, approver_user_id=OWNER)
    world.cloud.web_approve(vault_id, MEMBER, world.keys_fp(MEMBER).hex(), approver_user_id=OWNER)
    assert world.cloud._approved(world.cloud._vaults[vault_id], MEMBER, world.identity(MEMBER)["identity_id"])


# -- items ------------------------------------------------------------------------

def test_item_writes_in_a_format2_vault(fake_cloud):
    world = World(fake_cloud)
    vault_id = world.upgraded_team()

    def put(change: Any = None, **kwargs: Any) -> httpx.Response:
        item_id, body = world.item_body(vault_id, **kwargs)
        if change:
            change(body)
        return world.call("PUT", f"/api/v1/vaults/{vault_id}/items/{item_id}", body)

    for size in (72, 74):
        response = put(lambda b: b.update(wrapped_item_key=b64(sealed(size))))
        assert details(response)["field"] == "wrapped_item_key"
    response = put(lambda b: b.update(wrapped_item_key=b64(b"\x01" + os.urandom(72))))
    assert details(response)["field"] == "wrapped_item_key"
    for field in ("wrap_signature", "content_signature"):
        response = put(lambda b: b.update({field: b64(bytes(64))}))
        assert code(response) == (422, "invalid_signature") and details(response)["field"] == field
    assert code(put(lambda b: b.update(key_version=1))) == (409, "key_version_stale")
    assert code(put(lambda b: b.update(expected_revision=3))) == (409, "revision_conflict")
    assert code(put(size=65_553)) == (413, "item_too_large")
    assert details(put(item_type="ssh_key"))["field"] == "public_fingerprint"
    assert details(put(lambda b: b.update(nonce=b64(bytes(23)))))["field"] == "nonce"
    assert details(put(lambda b: b.update(author_identity_id=str(uuid.uuid4()))))["field"] == "author_identity_id"
    created = put(size=65_552)
    assert created.status_code == 201 and created.json()["key_changed_at"]
    world.cloud.require_rotation(vault_id)
    assert code(put()) == (409, "vault_rotation_required")
    world.cloud._vaults[vault_id]["rotation"]["required"] = False
    world.cloud._vaults[vault_id]["grants"].pop(OWNER)
    refused = put()
    assert code(refused) == (403, "forbidden") and details(refused)["reason"] == "grant_required"
    world.cloud.set_member_role(vault_id, OWNER, "member")
    assert code(put()) == (403, "forbidden")


def test_key_changed_at_moves_only_with_the_fingerprint(fake_cloud):
    world = World(fake_cloud)
    vault_id = world.create_personal()
    path = f"/api/v1/vaults/{vault_id}/items"
    first = "SHA256:" + "a" * 43
    item_id = world.put_item(vault_id, item_type="ssh_key", fingerprint=first)

    def rewrite(fingerprint: str, expected: int) -> str:
        world.cloud._key_changed_at[(vault_id, item_id)] = "before"
        _other, body = world.item_body(vault_id, item_type="ssh_key", expected=expected, fingerprint=fingerprint)
        identity_id = world.identity()["identity_id"]
        nonce, digest = unb64(body["nonce"]), hashlib.sha256(unb64(body["ciphertext"])).digest()
        body["content_signature"] = world.sign(wire.item_content_message(
            vault_id, item_id, "ssh_key", expected + 1, nonce, digest, fingerprint, identity_id))
        body["wrap_signature"] = world.sign(wire.item_wrap_message(
            vault_id, item_id, expected + 1, 1, unb64(body["wrapped_item_key"]), digest, identity_id))
        response = world.call("PUT", f"{path}/{item_id}", body)
        assert response.status_code == 200, response.text
        return world.call("GET", f"{path}/{item_id}").json()["key_changed_at"]

    assert rewrite(first, 1) == "before"
    assert rewrite("SHA256:" + "b" * 43, 2) != "before"


# -- devices ----------------------------------------------------------------------

def test_a_format2_approval_hands_over_bundle_and_pins_once(fake_cloud):
    world = World(fake_cloud)
    world.publish()
    response, device = world.new_device(format2=True)
    assert response.status_code == 201
    assert len(unb64(response.json()["device"]["device_kem_public_key"])) == 1665
    assert response.json()["device"]["max_vault_format"] == 2
    assert code(world.approve(device, world.approve_body(device))) == (409, "approval_not_revealed")
    world.reveal(device)
    for change, field in (
        ({"sealed_bundle": b64(sealed(1750))}, "sealed_bundle"),
        ({"sealed_bundle": b64(os.urandom(117))}, "sealed_bundle"),
        ({"pins_blob": b64(sealed(41))}, "pins_blob"), ({"pins_blob": b64(sealed(262_145))}, "pins_blob"),
        ({"pins_blob": None}, "pins_blob"),
    ):
        assert details(world.approve(device, {**world.approve_body(device), **change}))["field"] == field
    bad = {**world.approve_body(device), "endorsement_signature": b64(bytes(64))}
    assert code(world.approve(device, bad)) == (422, "invalid_signature")
    assert world.approve(device, world.approve_body(device, pins=262_144)).status_code == 200


MINE = "/api/v1/vault/devices/me/approval"


def approved(world: World) -> dict[str, Any]:
    _response, device = world.new_device(format2=True)
    world.reveal(device)
    assert world.approve(device, world.approve_body(device)).status_code == 200
    return device


def read(world: World, device: dict[str, Any]) -> dict[str, Any]:
    response = world.call("GET", MINE, header="2", persona=device["persona"])
    assert response.status_code == 200, response.text
    return response.json()


def other_request(world: World, device: dict[str, Any]) -> httpx.Response:
    return world.call("GET", "/api/v1/vaults", persona=device["persona"])


HANDED = ("sealed_bundle", "endorsement_signature", "pins_blob")


def test_the_sealed_values_stay_until_another_signed_request(fake_cloud):
    world = World(fake_cloud)
    device = approved(world)
    first = read(world, device)
    assert all(first[name] for name in HANDED)
    assert [read(world, device)[name] for name in HANDED] == [first[name] for name in HANDED]
    assert other_request(world, device).status_code == 200
    later = read(world, device)
    assert later["sealed_bundle"] is None and later["pins_blob"] is None
    assert later["state"] == "approved" and later["endorsement_signature"] == first["endorsement_signature"]
    assert world.identity()["identity_id"] not in world.cloud._bundle_sent


def test_a_refused_signed_request_still_counts(fake_cloud):
    world = World(fake_cloud)
    device = approved(world)
    read(world, device)
    refused = world.call("GET", f"/api/v1/vaults/{uuid.uuid4()}", persona=device["persona"])
    assert refused.status_code == 404
    assert read(world, device)["sealed_bundle"] is None
    assert world.cloud._handovers[device["id"]]["saved"] is True


def test_fetching_the_recovery_wrap_is_only_a_read(fake_cloud):
    world = World(fake_cloud)
    device = approved(world)
    read(world, device)
    world.call("GET", "/api/v1/vault/identity/me/recovery-wrap", persona=device["persona"])
    assert read(world, device)["sealed_bundle"]
    world.cloud.pass_bundle_time_limit()
    assert world.cloud.expire_uncollected_bundles() == [device["id"]]


def test_another_request_before_any_read_keeps_the_values_and_the_device(fake_cloud):
    world = World(fake_cloud)
    device = approved(world)
    assert other_request(world, device).status_code == 200
    assert read(world, device)["sealed_bundle"]
    world.cloud.pass_bundle_time_limit()
    assert world.cloud.expire_uncollected_bundles() == []
    assert read(world, device)["sealed_bundle"] is None
    assert world.cloud._devices[device["id"]].status == "active"


@pytest.mark.parametrize("read_first", [True, False])
def test_a_device_that_only_read_approvals_is_removed_after_the_limit(fake_cloud, read_first):
    world = World(fake_cloud)
    device = approved(world)
    if read_first:
        read(world, device)
    assert world.cloud.expire_uncollected_bundles() == []
    world.cloud.pass_bundle_time_limit()
    assert world.cloud.expire_uncollected_bundles() == [device["id"]]
    assert world.cloud._devices[device["id"]].revoke_reason == "retired"


def test_a_signed_request_before_the_clean_up_still_saves_the_device(fake_cloud):
    world = World(fake_cloud)
    device = approved(world)
    world.cloud.pass_bundle_time_limit()
    assert other_request(world, device).status_code == 200
    assert world.cloud.expire_uncollected_bundles() == []


def test_a_read_after_the_limit_removes_the_device_at_once(fake_cloud):
    world = World(fake_cloud)
    device = approved(world)
    world.cloud.pass_bundle_time_limit()
    answer = read(world, device)
    assert answer["state"] == "approved" and answer["endorsement_signature"]
    assert answer["sealed_bundle"] is None and answer["pins_blob"] is None
    assert world.cloud._devices[device["id"]].status == "revoked"
    assert code(other_request(world, device)) == (403, "device_not_active")


def test_an_approval_answer_can_be_lost_once(fake_cloud):
    world = World(fake_cloud)
    device = approved(world)
    world.cloud.drop_approval_answer_once()
    with pytest.raises(httpx.TransportError):
        read(world, device)
    assert world.cloud._handovers[device["id"]]["read"] is True
    assert read(world, device)["sealed_bundle"]


def reject(world: World, device: dict[str, Any], reason: str, persona: Any = None) -> httpx.Response:
    return world.call("POST", f"/api/v1/vault/devices/{device['id']}/reject", {"reason": reason},
                      persona=persona or device["persona"])


def test_an_approved_device_can_cancel_its_own_approval(fake_cloud):
    world = World(fake_cloud)
    device = approved(world)
    read(world, device)
    world.cloud.set_kill_switches(vault_writes_enabled=False)
    response = reject(world, device, "cancelled")
    assert response.status_code == 200
    assert response.json() == {"state": "rejected", "attempts_remaining": 0}
    stored = world.cloud._devices[device["id"]]
    assert (stored.status, stored.revoke_reason, stored.sealed_bundle, stored.pins_blob) == (
        "revoked", "retired", None, None)
    again = reject(world, device, "cancelled")
    assert code(again) == (403, "device_not_active")


def test_cancelling_an_approval_is_refused_otherwise(fake_cloud):
    world = World(fake_cloud)
    device = approved(world)
    assert reject(world, device, "sas_mismatch").status_code == 409
    assert reject(world, device, "not_mine").status_code == 409
    # The approver may not cancel what it approved, and nothing changes.
    approver = reject(world, device, "cancelled", world.owner)
    assert code(approver) == (409, "approval_in_progress") and details(approver) == {"state": "approved"}
    assert read(world, device)["sealed_bundle"] is not None
    world.cloud.pass_bundle_time_limit()
    assert reject(world, device, "cancelled").status_code == 409
    assert world.cloud._devices[device["id"]].status == "active"


def test_a_device_activated_with_the_recovery_key_cannot_give_up(fake_cloud):
    world = World(fake_cloud)
    _response, device = world.new_device(format2=True)
    body = {"endorsement_signature": world.approve_body(device)["endorsement_signature"]}
    activate = "/api/v1/vault/devices/me/activate"
    assert world.call("POST", activate, body, persona=device["persona"]).status_code == 200
    assert reject(world, device, "cancelled").status_code == 409
    assert world.cloud._devices[device["id"]].status == "active"


def test_activating_an_approved_device_is_refused_and_still_counts(fake_cloud):
    world = World(fake_cloud)
    device = approved(world)
    read(world, device)
    body = {"endorsement_signature": world.approve_body(device)["endorsement_signature"]}
    response = world.call("POST", "/api/v1/vault/devices/me/activate", body, persona=device["persona"])
    assert response.status_code == 409
    assert world.cloud._devices[device["id"]].activation_method == "device_approval"
    assert read(world, device)["sealed_bundle"] is None
    assert world.cloud._handovers[device["id"]]["saved"] is True


def test_a_recovery_activation_has_no_bundle_and_no_time_limit(fake_cloud):
    world = World(fake_cloud)
    _response, device = world.new_device(format2=True)
    body = {"endorsement_signature": world.approve_body(device)["endorsement_signature"]}
    activate = "/api/v1/vault/devices/me/activate"
    assert world.call("POST", activate, body, persona=device["persona"]).status_code == 200
    world.cloud.pass_bundle_time_limit()
    answer = read(world, device)
    assert answer["state"] == "approved" and answer["endorsement_signature"] == body["endorsement_signature"]
    assert answer["sealed_bundle"] is None and answer["pins_blob"] is None
    assert world.cloud.expire_uncollected_bundles() == []
    assert world.cloud._devices[device["id"]].status == "active"


@pytest.mark.parametrize("known", [True, False])
@pytest.mark.parametrize("late", [True, False])
def test_an_approved_format1_device_can_cancel_within_the_limit(fake_cloud, known, late):
    world = World(fake_cloud)
    # A format 1 computer can only be approved while publishing keys is off.
    world.cloud.set_format2(known=known)
    _response, device = world.new_device(format2=False, header=None)
    world.reveal(device)
    assert world.approve(device, world.approve_body(device)).status_code == 200
    if late:
        # The controls need format 2 to be known; the approval above was made either way.
        world.cloud.set_format2()
        world.cloud.pass_bundle_time_limit()
    mismatch = reject(world, device, "sas_mismatch")
    assert code(mismatch) == (409, "approval_in_progress") and details(mismatch) == {"state": "approved"}
    response = reject(world, device, "cancelled")
    if late:
        assert code(response) == (409, "approval_in_progress") and details(response) == {"state": "approved"}
    else:
        assert response.json() == {"state": "rejected", "attempts_remaining": 0}
        assert code(other_request(world, device)) == (403, "device_not_active")


def test_a_deleted_approval_record_answers_not_found(fake_cloud):
    world = World(fake_cloud)
    device = approved(world)
    world.cloud.purge_finished_approvals()
    assert code(reject(world, device, "cancelled")) == (404, "not_found")
    assert world.cloud._devices[device["id"]].status == "active"


def test_a_recovery_key_object_names_its_newest_granted_version(fake_cloud):
    world = World(fake_cloud)
    vault_id = world.create_personal()
    _proof, key = world.recovery_key(vault_id)
    base = f"/api/v1/vaults/{vault_id}"
    assert world.call("POST", f"{base}/escrow", key).json()["granted_version"] is None

    def listed() -> list[Any]:
        vault = world.call("GET", base).json()
        [row] = [r for r in world.call("GET", "/api/v1/vaults").json()["data"] if r["vault_id"] == vault_id]
        assert [e["granted_version"] for e in row["escrow"]] == [e["granted_version"] for e in vault["escrow"]]
        return [entry["granted_version"] for entry in vault["escrow"]]

    assert listed() == [None]
    commitment = unb64(world.head(vault_id)["key_commitment"])
    body = {"version": 1, "format": 2, "escrow_grants": [world.recovery_grant(vault_id, key, 1, commitment)]}
    assert world.call("POST", f"{base}/grants", body).status_code == 200
    assert listed() == [1]
    # A vault created in format 2 has no reduced object for an old app.
    assert reason(world.call("GET", base, header=None)) == "vault_format_2"
    removed = world.call("DELETE", f"{base}/escrow/{key['escrow_id']}").json()
    assert removed["escrow_id"] == key["escrow_id"] and removed["revoked_at"]
    assert removed["granted_version"] is None and listed() == []


def test_the_grants_route_takes_recovery_keys_alone(fake_cloud):
    world = World(fake_cloud)
    vault_id = world.create_personal()
    _proof, key = world.recovery_key(vault_id)
    base = f"/api/v1/vaults/{vault_id}"
    assert world.call("POST", f"{base}/escrow", key).status_code == 201
    commitment = unb64(world.head(vault_id)["key_commitment"])
    grant = world.recovery_grant(vault_id, key, 1, commitment)

    def send(entry: dict[str, Any], version: int = 1) -> httpx.Response:
        return world.call("POST", f"{base}/grants", {"version": version, "format": 2, "escrow_grants": [entry]})

    def skipped_for(entry: dict[str, Any]) -> str:
        answer = send(entry).json()
        assert answer["escrow_accepted"] == [] and answer["accepted"] == []
        [row] = answer["escrow_skipped"]
        assert row["escrow_id"] == entry["escrow_id"]
        return row["reason"]

    record = world.cloud._recovery_records[key["escrow_id"]]
    assert skipped_for({**grant, "signature": b64(os.urandom(64))}) == "invalid_signature"
    assert skipped_for({**grant, "escrow_id": str(uuid.uuid4())}) == "unknown_escrow"
    assert record["_grant"] is None
    answer = send(grant).json()
    [accepted] = answer["escrow_accepted"]
    assert accepted["escrow_id"] == key["escrow_id"] and answer["escrow_skipped"] == []
    stored = dict(record["_grant"])
    assert skipped_for(world.recovery_grant(vault_id, key, 1, commitment)) == "already_granted"
    assert record["_grant"] == stored
    assert details(send({**grant, "sealed_private_key": b64(sealed(80))}))["field"] == (
        "escrow_grants[0].sealed_private_key")
    rotation = world.rotate_body(vault_id, (OWNER,))
    rotation["escrow_grants"] = [world.recovery_grant(vault_id, key, 2, unb64(rotation["version"]["key_commitment"]))]
    assert world.call("POST", f"{base}/rotate", rotation).status_code == 200
    late = send(grant)
    assert code(late) == (409, "version_conflict") and details(late)["current_version"] == 2
    assert world.call("GET", base).json()["escrow"][0]["granted_version"] == 2


def test_publishing_checks_the_second_signature_as_a_test_service_only(fake_cloud):
    world = World(fake_cloud)
    wrong = keys_body(world, dsa_signature=b64(os.urandom(4627)))
    response = world.call("PUT", KEYS, wrong)
    assert code(response) == (422, "validation_failed") and details(response)["field"] == "dsa_signature"
    assert "test service" in response.json()["error"]["message"] and world.cloud._keys_records == {}
    world.cloud.set_dsa_check(False)
    assert world.call("PUT", KEYS, wrong).status_code == 201


def revoke(world: World, device_id: str, reason: str) -> httpx.Response:
    return world.call("DELETE", f"/api/v1/vault/devices/{device_id}", {"reason": reason})


def test_revoking_a_retired_device_changes_nothing_else(fake_cloud):
    world = World(fake_cloud)
    world.create_personal()
    device = approved(world)
    world.cloud.set_kill_switches(vault_writes_enabled=False)
    assert details(revoke(world, device["id"], "broken"))["field"] == "reason"
    assert code(revoke(world, str(uuid.uuid4()), "retired")) == (404, "not_found")
    answer = revoke(world, device["id"], "retired").json()
    assert answer["device"]["status"] == "revoked" and answer["identity_reset_recommended"] is False
    assert (answer["vaults_marked_for_rotation"], answer["exposures_opened"]) == (0, 0)
    assert world.identity()["grantable"] is True
    assert other_request(world, device).status_code in (401, 403)


def test_revoking_a_lost_device_marks_the_identity(fake_cloud):
    world = World(fake_cloud)
    vault_id = world.create_personal()
    world.put_item(vault_id)
    _proof, key = world.recovery_key(vault_id)
    assert world.call("POST", f"/api/v1/vaults/{vault_id}/escrow", key).status_code == 201
    device = approved(world)
    answer = revoke(world, device["id"], "lost").json()
    assert answer["identity_reset_recommended"] is True
    assert (answer["vaults_marked_for_rotation"], answer["exposures_opened"]) == (1, 1)
    assert world.identity()["trust_status"] == "compromised" and world.identity()["grantable"] is False
    [reason] = world.cloud._vaults[vault_id]["rotation"]["reasons"]
    assert (reason["reason"], reason["subject_user_id"]) == ("device_compromised", OWNER)
    [exposure] = world.call("GET", f"/api/v1/vaults/{vault_id}/exposures").json()["data"]
    assert exposure["reason"] == "device_compromised" and exposure["resolved_at"] is None
    assert exposure["subject"]["user_id"] == OWNER
    assert world.cloud._escrows[vault_id] == []


def test_a_format1_account_revokes_a_device_too(fake_cloud):
    world = World(fake_cloud, publish=False)
    device_id = world.owner["device"]["device_id"]
    response = revoke(world, device_id, "retired")
    assert response.status_code == 200, response.text
    assert response.json()["identity_reset_recommended"] is False
    assert world.cloud._devices[device_id].status == "revoked"


def test_a_service_without_format2_keeps_recovery_keys_of_the_first_format(fake_cloud):
    world = World(fake_cloud, publish=False, upgrades=False)
    world.cloud.set_format2(known=False)
    assert world.cloud.format2_known is False
    vault_id = world.cloud.seed_team(OWNER, MEMBER)["vault_id"]
    base = f"/api/v1/vaults/{vault_id}"
    vault = world.call("GET", base).json()
    assert vault["escrow"] == []
    identity, head = world.identity(), vault["versions"][-1]
    secret, escrow_id = PrivateKey.generate(), str(uuid.uuid4())
    public = bytes(secret.public_key)
    added = world.call("POST", f"{base}/escrow", {
        "escrow_id": escrow_id, "label": "office safe", "enc_public_key": b64(public),
        "signature": world.sign(wire.format1_recovery_key_message(
            vault_id, escrow_id, public, "office safe", identity["identity_id"]))})
    assert added.status_code == 201, added.text
    assert code(world.call("POST", f"{base}/escrow/{escrow_id}/recovery-challenge", {})) == (409, "already_granted")

    def grant(key: str, value: bytes, signature: Optional[str] = None) -> dict[str, Any]:
        message = wire.format1_recovery_grant_message(
            vault_id, vault["scope"], 1, unb64(head["public_key"]), key, public, value, identity["identity_id"])
        return {"escrow_id": key, "sealed_private_key": b64(value), "signature": signature or world.sign(message)}

    def send(*rows: dict[str, Any], version: int = 1) -> httpx.Response:
        return world.call("POST", f"{base}/grants", {"version": version, "grants": [], "escrow_grants": list(rows)})

    value, unknown = os.urandom(80), str(uuid.uuid4())
    assert code(send(version=2)) == (409, "version_conflict")
    answer = send(grant(unknown, value), grant(escrow_id, value, b64(bytes(64)))).json()
    assert [row["reason"] for row in answer["escrow_skipped"]] == ["unknown_escrow", "invalid_signature"]
    assert send(grant(escrow_id, value)).json()["escrow_accepted"][0]["escrow_id"] == escrow_id
    assert send(grant(escrow_id, value)).json()["escrow_skipped"][0]["reason"] == "already_granted"
    assert world.call("GET", base).json()["escrow"][0]["granted_version"] == 1

    # The owner loses the grant and takes the key back with the recovery key.
    world.cloud._vaults[vault_id]["grants"].pop(OWNER)
    path = f"{base}/escrow/{escrow_id}"
    challenge = world.call("POST", f"{path}/recovery-challenge", {}).json()["challenge"]
    proof = SealedBox(secret).decrypt(unb64(challenge["sealed"]))
    sealed_to_me = os.urandom(80)
    own = wire._lp("svn-tv-grant-v1", vault_id, vault["scope"], 1, unb64(head["public_key"]), OWNER,
                   identity["identity_id"], bytes.fromhex(identity["fingerprint"]),
                   hashlib.sha256(sealed_to_me).digest(), identity["identity_id"])
    body = {"proof": b64(proof), "grant": {
        "recipient_user_id": OWNER, "recipient_identity_id": identity["identity_id"],
        "sealed_private_key": b64(sealed_to_me), "signature": world.sign(own)}}
    refused = world.call("POST", f"{path}/recover", {**body, "proof": b64(bytes(40))})
    assert code(refused) == (422, "invalid_recovery_proof") or code(refused) == (410, "recovery_challenge_expired")
    recovered = world.call("POST", f"{path}/recover", body)
    assert recovered.status_code == 200 and recovered.json()["my_grant"]["version"] == 1, recovered.text

    # A rotation may not leave a trusted key out.
    rotation = world.call("POST", f"{base}/rotate", {
        "expected_version": 1, "version": {"public_key": b64(os.urandom(32))}, "grants": []})
    assert rotation.status_code == 422 and details(rotation)["missing_escrow_ids"] == [escrow_id], rotation.text


def test_the_smallest_pins_are_taken(fake_cloud):
    world = World(fake_cloud)
    _response, device = world.new_device(format2=True)
    world.reveal(device)
    assert world.approve(device, world.approve_body(device, pins=42)).status_code == 200


def test_a_format1_approval_takes_no_format2_values(fake_cloud):
    world = World(fake_cloud, publish=False)
    _response, device = world.new_device(format2=False)
    world.reveal(device)
    with_pins = {**world.approve_body(device), "pins_blob": b64(sealed(100))}
    assert details(world.approve(device, with_pins))["field"] == "pins_blob"
    big = {**world.approve_body(device), "sealed_bundle": b64(sealed(1751))}
    assert details(world.approve(device, big))["field"] == "sealed_bundle"


def test_format2_registration_refusals_and_commitment(fake_cloud):
    world = World(fake_cloud, publish=False, upgrades=False)
    path = "/api/v1/vault/devices"
    for field, value in (("device_kem_public_key", b64(bytes(1664))), ("commitment", b64(bytes(31)))):
        fresh = str(uuid.uuid4())
        signing = SigningKey.generate()
        body = {"device_id": fresh, "format": 2, "device_sig_public_key": b64(bytes(signing.verify_key)),
                "device_enc_public_key": b64(bytes(32)), "device_kem_public_key": b64(bytes(1665)),
                "commitment": b64(bytes(32)), "registration_signature": b64(bytes(64)), field: value}
        persona = {"device": {"device_id": fresh}, "device_signing_key": b64(bytes(signing))}
        assert details(world.call("POST", path, body, "2", persona))["field"] == field
    assert code(world.call("POST", path, body | {"commitment": b64(bytes(32)),
                                                 "device_kem_public_key": b64(bytes(1665))}, "2", persona)) == (
        422, "invalid_signature")
    _response, device = world.new_device(format2=True)
    assert world.call(*world.approval_requests(device)[1]).status_code == 200
    wrong = world.call("POST", "/api/v1/vault/devices/me/approval/reveal",
                       {"device_nonce": b64(os.urandom(32))}, "2", device["persona"])
    assert code(wrong) == (422, "commitment_mismatch") and details(wrong)["state"] == "rejected"


def test_recovery_activation_endorses_in_the_devices_format(fake_cloud):
    world = World(fake_cloud)
    world.publish()
    _response, device = world.new_device(format2=True)
    path = "/api/v1/vault/devices/me/activate"
    identity_id = world.identity()["identity_id"]
    old = world.sign(wire._lp("svn-dev-endorse-v1", identity_id, OWNER, device["id"], device["sig"], device["enc"]))
    assert code(world.call("POST", path, {"endorsement_signature": old}, "2", device["persona"])) == (
        422, "invalid_signature")
    body = {"endorsement_signature": world.approve_body(device)["endorsement_signature"]}
    assert world.call("POST", path, body, None, device["persona"]).status_code == 200


# -- vault recovery keys -------------------------------------------------------------

def recovery(world: World) -> tuple[str, SigningKey, dict[str, Any]]:
    """A format 2 vault with a granted recovery key, the owner's own grant then lost."""
    vault_id = world.create_personal()
    proof, key = world.recovery_key(vault_id)
    base = f"/api/v1/vaults/{vault_id}"
    created = world.call("POST", f"{base}/escrow", key)
    assert created.status_code == 201 and created.json()["enc_public_key"] is None
    commitment = unb64(world.head(vault_id)["key_commitment"])
    body = {"version": 1, "format": 2, "escrow_grants": [world.recovery_grant(vault_id, key, 1, commitment)]}
    assert world.call("POST", f"{base}/grants", body).status_code == 200
    world.cloud._vaults[vault_id]["grants"].pop(OWNER)
    return vault_id, proof, key


def recover_body(world: World, vault_id: str, proof: SigningKey, key: dict[str, Any],
                 challenge: str) -> dict[str, Any]:
    identity_id = world.identity()["identity_id"]
    message = wire.recovery_proof_message(vault_id, 1, key["escrow_id"], OWNER, identity_id,
                                          world.keys_fp(OWNER), unb64(challenge))
    commitment = unb64(world.head(vault_id)["key_commitment"])
    return {"proof": challenge, "proof_signature": b64(proof.sign(message).signature),
            "grant": world.grant(vault_id, f"user:{OWNER}", 1, commitment, OWNER)}


def test_recovering_with_a_vault_recovery_key(fake_cloud):
    world = World(fake_cloud)
    vault_id, proof, key = recovery(world)
    base = f"/api/v1/vaults/{vault_id}/escrow/{key['escrow_id']}"
    answer = world.call("POST", f"{base}/recovery-challenge", {}).json()
    challenge = answer["challenge"]["value"]
    assert len(unb64(challenge)) == 40 and len(unb64(answer["escrow_grant"]["sealed_private_key"])) == 1714

    def refused(change: Any) -> httpx.Response:
        body = recover_body(world, vault_id, proof, key, challenge)
        change(body)
        return world.call("POST", f"{base}/recover", body)

    response = refused(lambda b: b.update(proof=b64(bytes(39))))
    assert code(response)[1] == "invalid_recovery_proof" and details(response)["field"] == "proof"
    response = refused(lambda b: b.update(proof=b64(unb64(challenge)[:-1] + b"\0")))
    assert details(response)["field"] == "proof"
    # The challenge signed on its own is not the proof.
    response = refused(lambda b: b.update(proof_signature=b64(proof.sign(unb64(challenge)).signature)))
    assert details(response)["field"] == "proof_signature"
    response = refused(lambda b: (b.pop("proof_signature"), b["grant"].update(
        sealed_private_key=b64(os.urandom(80)))))
    assert code(response) == (422, "vault_format_downgrade")
    for change in (lambda b: b.pop("proof_signature"), lambda b: b.update(proof_signature=b64(bytes(63)))):
        response = refused(change)
        assert code(response) == (422, "validation_failed") and details(response)["field"] == "proof_signature"
    response = refused(lambda b: b["grant"].update(recipient_user_id=MEMBER))
    assert details(response)["field"] == "grant.recipient_user_id"
    response = refused(lambda b: b["grant"].update(signature=b64(bytes(64))))
    assert details(response)["field"] == "grant.signature"
    body = recover_body(world, vault_id, proof, key, challenge)
    recovered = world.call("POST", f"{base}/recover", body)
    assert recovered.status_code == 200 and recovered.json()["my_grant"]["version"] == 1
    assert code(world.call("POST", f"{base}/recovery-challenge", {})) == (409, "already_granted")


def test_recovery_refusals(fake_cloud):
    world = World(fake_cloud)
    vault_id, proof, key = recovery(world)
    base = f"/api/v1/vaults/{vault_id}/escrow/{key['escrow_id']}"
    challenge = world.call("POST", f"{base}/recovery-challenge", {}).json()["challenge"]["value"]
    body = recover_body(world, vault_id, proof, key, challenge)
    world.cloud.expire_recovery_challenges()
    assert code(world.call("POST", f"{base}/recover", body)) == (410, "recovery_challenge_expired")
    world.cloud.mark_bundle_sent(OWNER)
    assert code(world.call("POST", f"{base}/recovery-challenge", {})) == (409, "identity_exposed")
    world.cloud._bundle_sent.clear()
    record = world.cloud._keys_records.pop(world.identity()["identity_id"])
    response = world.call("POST", f"{base}/recovery-challenge", {})
    assert details(response)["reason"] == "identity_keys_missing"
    world.cloud._keys_records[world.identity()["identity_id"]] = record
    world.cloud._recovery_records[key["escrow_id"]]["_grant"] = None
    assert code(world.call("POST", f"{base}/recovery-challenge", {})) == (409, "escrow_unusable")


def test_registering_a_recovery_key_refusals(fake_cloud):
    world = World(fake_cloud)
    vault_id = world.create_personal()
    path = f"/api/v1/vaults/{vault_id}/escrow"
    for field, value in (("kem_public_key", b64(bytes(1664))), ("proof_public_key", b64(bytes(31))),
                         ("label", "")):
        _proof, key = world.recovery_key(vault_id)
        assert details(world.call("POST", path, {**key, field: value}))["field"] == field
    _proof, key = world.recovery_key(vault_id)
    assert code(world.call("POST", path, {**key, "signature": b64(bytes(64))})) == (422, "invalid_signature")
    for refused in ({**key, "owner_tag": b64(bytes(31))}, {**key, "owner_tag": None},
                    {name: value for name, value in key.items() if name != "owner_tag"}):
        response = world.call("POST", path, refused)
        assert code(response) == (422, "validation_failed") and details(response)["field"] == "owner_tag"
    for _ in range(3):
        _proof, key = world.recovery_key(vault_id)
        assert world.call("POST", path, key).status_code == 201
    _proof, extra = world.recovery_key(vault_id)
    assert code(world.call("POST", path, extra)) == (409, "escrow_limit_reached")
    assert code(world.call("POST", path, key)) == (409, "id_conflict")
    assert world.call("DELETE", f"{path}/{key['escrow_id']}", None).status_code == 200
    world.cloud.mark_bundle_sent(OWNER)
    assert code(world.call("POST", path, extra)) == (409, "identity_exposed")


def test_recovering_a_format1_vault_takes_no_format2_values(fake_cloud):
    world = World(fake_cloud)
    path = f"/api/v1/vaults/{world.team()}/escrow/x/recover"
    response = world.call("POST", path, {"grant": {"sealed_private_key": b64(sealed())}})
    assert code(response) == (422, "validation_failed") and details(response)["field"] == "grant.sealed_private_key"
    response = world.call("POST", path, {"proof_signature": b64(bytes(64))})
    assert code(response) == (422, "validation_failed") and details(response)["field"] == "proof_signature"


# -- start over ------------------------------------------------------------------

def test_start_over_is_unchanged_for_a_format2_vault(fake_cloud):
    world = World(fake_cloud)
    world.cloud.set_capabilities(["discard_vault"])
    vault_id = world.create_personal()
    path = f"/api/v1/vaults/{vault_id}/discard"
    assert world.call("GET", path).json()["blocked_by"] == "vault_still_openable"
    world.cloud._vaults[vault_id]["grants"].clear()
    preview = world.call("GET", path, header="1").json()
    assert preview["blocked_by"] is None
    message = discard_message(vault_id, 1, unb64(preview["record_hash"]), world.identity()["identity_id"], False)
    body = {"version": 1, "recovery_key_lost": False, "signature": world.sign(message)}
    assert world.call("POST", path, body).status_code == 200
    assert vault_id not in world.cloud._vaults


# -- a second user ------------------------------------------------------------------

STRANGER = 9999


def second_user(world: World, who: str) -> tuple[str, dict[str, Any], list[str]]:
    """A format 2 team vault seen by somebody else: its id, their persona and what must not leak."""
    vault_id = world.upgraded_team()
    item_id = world.put_item(vault_id)
    head = world.head(vault_id)
    secrets = [head["record_hash"], head["key_commitment"], world.identity()["identity_id"], item_id,
               world.cloud._vaults[vault_id]["grants"][OWNER]["sealed_private_key"]]
    persona, user = world.member, MEMBER
    if who == "stranger":
        persona, user = world.cloud.seed_identity(STRANGER), STRANGER
    elif who == "plain member":
        world.cloud.set_member_role(vault_id, MEMBER, "member")
        secrets = []  # They read the vault; the point is what they cannot change.
    elif who == "former member":
        world.cloud.set_member_role(vault_id, MEMBER, None)
    else:  # an admin who never published keys, without a grant
        del world.cloud._keys_records[world.identity(MEMBER)["identity_id"]]
        world.cloud._vaults[vault_id]["grants"].pop(MEMBER)
        world.cloud.set_member_role(vault_id, MEMBER, "admin")
        secrets = [world.cloud._vaults[vault_id]["grants"][OWNER]["sealed_private_key"]]
    world.fake.configure(user_id=user)
    return vault_id, persona, secrets


NEW_ROUTES = [
    ("PATCH", "", {"name": "taken"}), ("POST", "/grants", {"version": 9, "format": 2}),
    ("POST", "/rotate", {"expected_version": 9}), ("POST", f"/recipients/{OWNER}/approve", {}),
    ("POST", "/escrow", {"format": 2}), ("DELETE", "/escrow/x", {}),
    ("POST", "/escrow/x/recovery-challenge", {}), ("POST", "/escrow/x/recover", {}),
    ("PUT", "/items/x", {}), ("DELETE", "/items/x", {"revision": 2}),
]


@pytest.mark.parametrize("who,expected", [
    ("stranger", 404), ("former member", 404), ("plain member", 403), ("teammate without keys", 403),
])
def test_a_second_user_changes_nothing_and_learns_nothing(fake_cloud, who, expected):
    world = World(fake_cloud)
    vault_id, persona, secrets = second_user(world, who)
    before = json.dumps(world.cloud._vaults[vault_id], sort_keys=True, default=str)
    for method, suffix, body in NEW_ROUTES:
        wanted = expected
        if who == "teammate without keys":
            if method == "PATCH":
                continue  # An admin may rename, keys or not.
            if (method, suffix) == ("DELETE", "/items/x"):
                wanted = 404  # An admin may delete; there is no item x.
        response = world.call(method, f"/api/v1/vaults/{vault_id}{suffix}", body, persona=persona)
        assert response.status_code == wanted, (who, method, suffix, response.text)
        assert not any(value in response.text for value in secrets), (who, method, suffix)
    assert json.dumps(world.cloud._vaults[vault_id], sort_keys=True, default=str) == before
    listing = world.call("GET", "/api/v1/vaults", persona=persona).text
    assert not any(value in listing for value in secrets)


@pytest.mark.parametrize("who", ["stranger", "former member", "plain member"])
def test_a_second_user_cannot_touch_the_owners_devices(fake_cloud, who):
    world = World(fake_cloud)
    world.publish()
    _response, device = world.new_device(format2=True)
    _vault_id, persona, secrets = second_user(world, who)
    owner_device = world.owner["device"]["device_id"]
    requests = [
        *world.approval_requests(device),
        ("POST", f"/api/v1/vault/devices/{device['id']}/reject", {"reason": "not_mine"}),
        ("DELETE", f"/api/v1/vault/devices/{owner_device}", {"reason": "lost"}),
    ]
    for method, path, body in requests:
        response = world.call(method, path, body, persona=persona)
        assert response.status_code == 404, (who, method, path, response.text)
        assert device["id"] not in response.text and not any(v in response.text for v in secrets)
    assert world.cloud._devices[owner_device].status == "active"
    assert world.cloud._devices[device["id"]].status == "pending"


def test_a_second_user_publishes_only_their_own_keys(fake_cloud):
    world = World(fake_cloud)
    owner_identity = world.identity()["identity_id"]
    fake_cloud.configure(user_id=MEMBER)
    identity = world.identity(MEMBER)
    sig_seed, enc_sk = world.cloud._fixture_keys[MEMBER]
    record = signed_keys_record(identity["identity_id"], MEMBER, sig_seed, enc_sk,
                                bytes.fromhex(identity["fingerprint"]))
    record.pop("created_at")
    response = world.call("PUT", KEYS, record, persona=world.member)
    assert response.status_code == 201 and owner_identity not in response.text
    assert list(world.cloud._keys_records) == [identity["identity_id"]]


@pytest.mark.parametrize("who", ["stranger", "former member", "plain member"])
def test_a_second_user_of_a_format1_vault_gets_no_hint_of_its_state(fake_cloud, who):
    world = World(fake_cloud)
    vault_id = world.team()
    persona = world.member
    if who == "stranger":
        persona = world.cloud.seed_identity(STRANGER)
        fake_cloud.configure(user_id=STRANGER)
    else:
        world.cloud.set_member_role(vault_id, MEMBER, None if who == "former member" else "member")
        fake_cloud.configure(user_id=MEMBER)
    for method, suffix, body in NEW_ROUTES[:8]:
        response = world.call(method, f"/api/v1/vaults/{vault_id}{suffix}", body, persona=persona)
        assert response.status_code == (403 if who == "plain member" else 404), (suffix, response.text)
        assert "current_version" not in response.text


def test_only_an_owner_or_admin_creates_the_teams_vault(fake_cloud):
    world = World(fake_cloud)
    world.publish()
    body = world.create_body(f"team:{world.cloud.team_id}")
    assert code(world.call("POST", "/api/v1/teams/not-a-team/vaults", body)) == (404, "not_found")
    assert world.cloud._vaults == {}
    vault_id = world.team()
    for user, role, status in ((MEMBER, "member", 403), (MEMBER, None, 404)):
        world.cloud.set_member_role(vault_id, user, role)
        fake_cloud.configure(user_id=user)
        response = world.call("POST", "/api/v1/teams/example-team/vaults", body, persona=world.member)
        assert response.status_code == status, response.text


def test_every_roster_entry_names_its_live_grant(fake_cloud):
    world = World(fake_cloud)
    vault_id = world.team()
    path = f"/api/v1/vaults/{vault_id}"

    def grants(header: Optional[str] = "2") -> dict[int, Any]:
        answer = world.call("GET", path, header=header).json()
        return {entry["user_id"]: entry["grant"] for entry in answer["roster"]}

    world.cloud.set_format2(known=False)
    assert set(grants()[OWNER]) == {"version", "granter_identity_id", "created_at"}
    assert grants()[MEMBER]["version"] == 1
    assert all("grant" not in entry for entry in world.cloud._vaults[vault_id]["roster"])
    world.cloud.set_format2(publish_keys=True, upgrades=True)
    world.publish(OWNER)
    world.publish(MEMBER)
    assert world.call("POST", f"{path}/rotate", world.rotate_body(vault_id, (OWNER,))).status_code == 200
    assert grants()[OWNER]["version"] == 2 and grants()[MEMBER] is None
    reduced = world.call("GET", path, header=None).json()
    assert reduced["current_version"] == 1
    assert grants(None)[OWNER]["version"] == 2


# -- switches and test controls ------------------------------------------------

def test_one_shot_refusals_change_nothing(fake_cloud):
    world = World(fake_cloud)
    vault_id = world.upgraded_team()
    world.cloud.refuse_format2_once("rotate", "version_conflict")
    path = f"/api/v1/vaults/{vault_id}/rotate"
    body = world.rotate_body(vault_id)
    assert code(world.call("POST", path, body)) == (409, "version_conflict")
    assert world.cloud._vaults[vault_id]["current_version"] == 2
    assert world.call("POST", path, body).status_code == 200


def test_the_app_version_control_only_lowers_what_the_request_says(fake_cloud):
    world = World(fake_cloud)
    vault_id = world.upgraded_team()
    items = f"/api/v1/vaults/{vault_id}/items"
    with pytest.raises(ValueError):
        world.cloud.set_app_format(OWNER, "2")
    world.cloud.set_app_format(OWNER, "1")
    for header in ("2", "1", None):
        assert reason(world.call("GET", items, header=header)) == "vault_format_2"
    # A request without the header stays one from an old app.
    reduced = world.call("GET", f"/api/v1/vaults/{vault_id}", header=None).json()
    assert reduced["current_version"] == 1


@pytest.mark.parametrize("control", [
    lambda c: c.lie("lower_head"), lambda c: c.refuse_format2_once("rotate", "version_conflict"),
    lambda c: c.set_app_format(OWNER, None), lambda c: c.set_kill_switches(vault_enabled=False),
    lambda c: c.drop_approval_answer_once(), lambda c: c.expire_recovery_challenges(),
    lambda c: c.pass_bundle_time_limit(), lambda c: c.expire_uncollected_bundles(),
    lambda c: c.set_dsa_check(False), lambda c: c.mark_bundle_sent(OWNER),
    lambda c: c.web_approve("x", OWNER, "y", approver_user_id=OWNER),
])
def test_a_control_without_format2_is_an_error(fake_cloud, control):
    fake_cloud.vault.seed_identity(OWNER)
    with pytest.raises(RuntimeError):
        control(fake_cloud.vault)


def test_a_forged_record_needs_a_key_that_can_sign_it(fake_cloud):
    world = World(fake_cloud)
    world.upgraded_team()
    del world.cloud._fixture_keys[OWNER]
    with pytest.raises(ValueError):
        world.cloud.lie("format1_after_format2")


def test_the_forged_record_is_signed_by_the_heads_creator(fake_cloud):
    world = World(fake_cloud)
    vault_id = world.upgraded_team()
    world.cloud.lie("format1_after_format2")
    forged = world.call("GET", f"/api/v1/vaults/{vault_id}").json()["versions"][-1]
    message = wire._lp("svn-tv-version-v1", vault_id, world.cloud._vaults[vault_id]["scope"], 3,
                       unb64(forged["public_key"]), unb64(forged["prev_hash"]), forged["creator_identity_id"])
    VerifyKey(unb64(world.identity()["sig_public_key"])).verify(message, unb64(forged["signature"]))


def test_a_format1_approval_keeps_the_approval_that_names_the_keys(fake_cloud):
    world = World(fake_cloud)
    vault_id = world.team()
    world.publish(MEMBER)
    member, approver = world.identity(MEMBER), world.identity()["identity_id"]
    fingerprint = bytes.fromhex(member["fingerprint"])
    path = f"/api/v1/vaults/{vault_id}/recipients/{MEMBER}/approve"
    plain = {"identity_id": member["identity_id"], "fingerprint": member["fingerprint"]}
    named = {**plain, "keys_fingerprint": world.keys_fp(MEMBER).hex(), "approval_signature": world.sign(
        wire.approval_message(vault_id, MEMBER, member["identity_id"], fingerprint, world.keys_fp(MEMBER),
                              approver))}
    assert world.call("POST", path, named).status_code == 200
    old = {**plain, "approval_signature": world.sign(
        wire._lp("svn-vi-approve-v1", vault_id, MEMBER, member["identity_id"], fingerprint, approver))}
    assert world.call("POST", path, old).status_code == 200
    assert world.cloud._vaults[vault_id]["approvals"][MEMBER]["keys_fingerprint"] == named["keys_fingerprint"]


def test_upgrade_and_create_refusals_in_their_order(fake_cloud):
    world = World(fake_cloud)
    vault_id = world.team()
    path = f"/api/v1/vaults/{vault_id}/rotate"
    world.identity()["grantable"] = False
    upgrade = bare_upgrade(world, vault_id)
    assert code(world.call("POST", path, upgrade)) == (409, "identity_unconfirmed")
    world.identity()["grantable"] = True
    world.publish()
    scope = f"user:{OWNER}"
    body = world.create_body(scope)
    world.identity()["trust_status"] = "compromised"
    create = "/api/v1/vault/personal"
    # Trust in the creator is checked last.
    assert reason(world.call("POST", create, body, None)) == "header_required"
    assert code(world.call("POST", create, body)) == (409, "identity_compromised")


@pytest.mark.parametrize("policy", ["approval", "identity_changed"])
def test_a_rotation_grants_nobody_who_still_needs_an_approval(fake_cloud, policy):
    world = World(fake_cloud)
    vault_id = world.upgraded_team()
    vault = world.cloud._vaults[vault_id]
    vault["grants"].pop(MEMBER)
    if policy == "approval":
        vault["grant_policy"] = "approval"
    else:
        next(e for e in vault["roster"] if e["user_id"] == MEMBER)["status"] = "identity_changed"
    path = f"/api/v1/vaults/{vault_id}/rotate"
    response = world.call("POST", path, world.rotate_body(vault_id))
    assert code(response) == (422, "grant_coverage")
    assert details(response) == {"recipient_user_id": MEMBER, "reason": "approval_required"}
    world.cloud.web_approve(vault_id, MEMBER, world.keys_fp(MEMBER).hex(), approver_user_id=OWNER)
    assert world.call("POST", path, world.rotate_body(vault_id)).status_code == 200


@pytest.mark.parametrize("label,status", [
    ("a" * 100, 201), ("a" * 101, 422), (" a", 422), ("a ", 422), ("a\nb", 422), ("a\x7fb", 422), ("a b", 201),
])
def test_a_recovery_key_label_is_short_and_clean(fake_cloud, label, status):
    world = World(fake_cloud)
    vault_id = world.create_personal()
    proof, key = world.recovery_key(vault_id)
    message = wire.recovery_key_message(vault_id, key["escrow_id"], label, unb64(key["kem_public_key"]),
                                        unb64(key["proof_public_key"]), world.identity()["identity_id"])
    body = {**key, "label": label, "signature": world.sign(message)}
    assert world.call("POST", f"/api/v1/vaults/{vault_id}/escrow", body).status_code == status


@pytest.mark.parametrize("field", ["sealed_bundle", "pins_blob"])
def test_a_format2_handover_value_starts_with_its_format_byte(fake_cloud, field):
    world = World(fake_cloud)
    _response, device = world.new_device(format2=True)
    world.reveal(device)
    body = world.approve_body(device)
    body[field] = b64(b"\x01" + unb64(body[field])[1:])
    assert details(world.approve(device, body))["field"] == field


def test_the_usage_lookup_works_while_writes_are_off(fake_cloud):
    world = World(fake_cloud)
    vault_id = world.upgraded_team()
    world.cloud.set_kill_switches(vault_writes_enabled=False)
    response = world.call("POST", f"/api/v1/vaults/{vault_id}/items/usage", {"item_ids": []})
    assert response.status_code != 503, response.text


def test_a_refusal_that_was_not_taken_can_be_seen(fake_cloud):
    world = World(fake_cloud)
    world.cloud.refuse_format2_once("rotate", "version_conflict")
    assert world.cloud.format2_refusals_pending() == ["rotate"]


def test_deleting_an_item_of_a_format2_vault(fake_cloud):
    world = World(fake_cloud)
    vault_id = world.upgraded_team()
    item_id = world.put_item(vault_id)
    path = f"/api/v1/vaults/{vault_id}/items/{item_id}"
    identity_id = world.identity()["identity_id"]
    signature = world.sign(wire.item_tombstone_message(vault_id, item_id, 2, identity_id))
    body = {"revision": 2, "deleter_identity_id": identity_id, "signature": signature}
    bad = world.call("DELETE", path, {**body, "signature": b64(bytes(64))})
    assert code(bad) == (422, "invalid_signature") and not world.cloud._items[vault_id][item_id]["deleted_at"]
    response = world.call("DELETE", path, body)
    assert response.status_code == 200, response.text
    deleted = response.json()
    assert deleted["deleted"] is True and deleted["revision"] == 1
    assert len(unb64(deleted["wrapped_item_key"])) == 73  # only an upgrade clears, unless switched on
    assert deleted["tombstone"]["revision"] == 2 and deleted["tombstone"]["signature"] == signature
    assert "ciphertext" not in deleted and deleted["ciphertext_sha256"] and deleted["content_signature"]
    gone = world.call("GET", path)
    assert code(gone) == (410, "item_deleted") and details(gone)["tombstone"]["revision"] == 2
    assert code(world.call("DELETE", path, body))[1] == "item_deleted"


@pytest.mark.parametrize("role", ["author", "wrapper", "deleter"])
def test_whoever_signed_an_item_stays_named_after_leaving_the_team(fake_cloud, role):
    world = World(fake_cloud)
    vault_id = world.upgraded_team()
    item_id = world.put_item(vault_id)
    own_id = world.identity()["identity_id"]
    if role == "deleter":
        signature = world.sign(wire.item_tombstone_message(vault_id, item_id, 2, own_id))
        deleted = world.call("DELETE", f"/api/v1/vaults/{vault_id}/items/{item_id}",
                             {"revision": 2, "deleter_identity_id": own_id, "signature": signature})
        assert deleted.status_code == 200, deleted.text
    former = world.cloud.seed_identity(4299)["identity"]["identity_id"]

    def named():
        vault = world.call("GET", f"/api/v1/vaults/{vault_id}").json()
        assert former not in [(entry.get("identity") or {}).get("identity_id") for entry in vault["roster"]]
        return former in vault["identities"]

    assert not named()
    item = world.cloud._items[vault_id][item_id]
    signed = item["tombstone"] if role == "deleter" else item
    assert signed[f"{role}_identity_id"] == own_id  # where the service keeps the signer
    signed[f"{role}_identity_id"] = former
    assert named()


@pytest.mark.parametrize("upgraded", [True, False])
def test_the_later_release_clears_the_wrap_at_every_deletion(fake_cloud, upgraded):
    world = World(fake_cloud)
    if upgraded:
        vault_id = world.upgraded_team()
        item_id = world.put_item(vault_id)
    else:
        vault_id = world.team()
        status, item = world.cloud.put_item(vault_id, str(uuid.uuid4()), {
            "type": "note", "nonce": b64(os.urandom(24)), "ciphertext": b64(os.urandom(32)),
            "wrapped_item_key": b64(os.urandom(80))}, OWNER)
        assert status == 201
        item_id = item["item_id"]
    world.cloud.set_format2(publish_keys=True, upgrades=True, clear_wraps_on_delete=True)
    identity_id = world.identity()["identity_id"]
    body = {"revision": 2, "deleter_identity_id": identity_id,
            "signature": world.sign(wire.item_tombstone_message(vault_id, item_id, 2, identity_id))}
    response = world.call("DELETE", f"/api/v1/vaults/{vault_id}/items/{item_id}", body)
    assert response.status_code == 200, response.text
    assert world.cloud._items[vault_id][item_id]["wrapped_item_key"] is None


@pytest.mark.parametrize("known", [True, False])
def test_an_active_device_rejects_open_registrations_only(fake_cloud, known):
    cloud = fake_cloud.vault
    owner = cloud.seed_identity(OWNER)
    world = World.__new__(World)
    world.fake, world.cloud, world.owner = fake_cloud, cloud, owner
    if known:
        cloud.set_format2()
    _response, device = world.new_device(format2=False, header=None)

    def reject(target: str) -> httpx.Response:
        return world.call("POST", f"/api/v1/vault/devices/{target}/reject", {"reason": "not_mine"})

    # The first device of an identity never had an approval record.
    assert code(reject(owner["device"]["device_id"])) == (404, "not_found")
    assert cloud._devices[owner["device"]["device_id"]].status == "active"
    assert reject(device["id"]).status_code == 200


@pytest.mark.parametrize("known", [True, False])
def test_a_pending_device_rejects_only_itself(fake_cloud, known):
    cloud = fake_cloud.vault
    owner = cloud.seed_identity(OWNER)
    world = World.__new__(World)
    world.fake, world.cloud, world.owner = fake_cloud, cloud, owner
    if known:
        cloud.set_format2()
    _response, device = world.new_device(format2=False, header=None)
    owner_device = owner["device"]["device_id"]

    def reject(target: str, why: str) -> httpx.Response:
        return world.call("POST", f"/api/v1/vault/devices/{target}/reject", {"reason": why},
                          persona=device["persona"])

    assert code(reject(owner_device, "cancelled")) == (403, "forbidden")
    assert code(reject(device["id"], "not_mine")) == (403, "forbidden")
    assert cloud._devices[owner_device].status == "active"
    assert reject(device["id"], "cancelled").status_code == 200


# -- controls, continued ---------------------------------------------------------

def test_an_app_made_old_by_the_control_gets_old_answers(fake_cloud):
    world = World(fake_cloud)
    vault_id = world.upgraded_team()
    world.cloud.set_app_format(OWNER, None)
    assert reason(world.call("GET", f"/api/v1/vaults/{vault_id}/items", header="2")) == "vault_format_2"
    world.cloud.set_app_format(MEMBER, None)
    old = world.team()
    upgrade = world.cloud._format_upgrade(world.cloud._vaults[old], OWNER)
    assert upgrade["members_with_outdated_devices"] == [MEMBER]
    assert upgrade["own_devices_outdated"] == [world.owner["device"]["device_id"]]


def test_format_upgrade_names_what_an_upgrade_would_cost(fake_cloud):
    world = World(fake_cloud)
    vault_id = world.team()
    escrow = world.cloud.record_recovery_key(vault_id)
    answer = world.call("GET", f"/api/v1/vaults/{vault_id}").json()["format_upgrade"]
    assert answer["enabled"] is True and answer["members_without_keys"] == [MEMBER]
    assert answer["format1_escrow_ids"] == [escrow] and answer["sole_holder_after_upgrade"] is True
    assert answer["named_secrets"] == 0 and answer["break_glass_keys"] == 0


@pytest.mark.parametrize("kind", [
    "lower_head", "format1_after_format2", "swapped_keys_record", "wrong_format_label",
    "missing_member_keys", "grant_update_required", "reduced_object",
])
def test_the_service_can_be_made_to_lie(fake_cloud, kind):
    world = World(fake_cloud)
    vault_id = world.upgraded_team()
    path = f"/api/v1/vaults/{vault_id}"
    honest = world.call("GET", path).json()
    world.cloud.lie(kind, user_id=MEMBER if kind == "swapped_keys_record" else None)
    lied = world.call("GET", path).json()
    member = world.identity(MEMBER)["identity_id"]
    if kind == "lower_head":
        assert lied["current_version"] == 1 and len(lied["versions"]) == 1
    elif kind == "format1_after_format2":
        assert [v["format"] for v in lied["versions"]] == [1, 2, 1]
    elif kind == "swapped_keys_record":
        assert lied["identities"][member]["keys_v2"]["kem_public_key"] != (
            honest["identities"][member]["keys_v2"]["kem_public_key"])
    elif kind == "wrong_format_label":
        assert lied["format"] == 1 and lied["versions"][-1]["key_commitment"]
    elif kind == "missing_member_keys":
        assert lied["identities"][member]["keys_v2"] is None
    elif kind == "grant_update_required":
        assert lied["my_grant"]["update_required"] is True
    else:
        assert lied["current_version"] == 1 and not any(lied["permissions"].values())
    world.cloud.lie(kind, active=False)
    assert world.call("GET", path).json()["versions"] == honest["versions"]


# -- without format 2 nothing changes ----------------------------------------------

def _answers(fake_cloud: Any, vault_id: str, persona: dict[str, Any], item_id: str) -> list[Any]:
    requests = [
        ("GET", "/api/v1/vault/identity/me", None), ("GET", "/api/v1/vault/devices", None),
        ("GET", "/api/v1/vaults", None), ("GET", f"/api/v1/vaults/{vault_id}", None),
        ("GET", f"/api/v1/vaults/{vault_id}/items", None), ("GET", f"/api/v1/vaults/{vault_id}/items/{item_id}", None),
        ("POST", f"/api/v1/vaults/{vault_id}/grants", {"version": 9, "grants": []}),
        ("POST", f"/api/v1/vaults/{vault_id}/rotate", {"expected_version": 9}),
        ("GET", "/api/v1/configs", None), ("PUT", "/api/v1/vault/identity/me/keys", {}),
        ("PATCH", f"/api/v1/vaults/{vault_id}", {}), ("POST", f"/api/v1/vaults/{vault_id}/escrow", {}),
        ("POST", "/api/v1/configs/x/restore", {}),
    ]
    out = []
    for method, path, body in requests:
        response = signed_call(fake_cloud, persona, method, path, body)
        kind = response.headers.get("Content-Type", "")
        payload = response.json() if "json" in kind else response.text
        if isinstance(payload, dict):
            for device in payload.get("devices", []):
                device.pop("last_seen_at", None)
        out.append((method, path, response.status_code, response.headers.get("Allow"), payload))
    return out


def test_a_client_without_the_header_sees_the_same_answers_without_the_new_code(fake_cloud, monkeypatch):
    cloud = fake_cloud.vault
    owner = cloud.seed_identity(OWNER)
    cloud.seed_identity(MEMBER)
    vault_id = cloud.seed_team(OWNER, MEMBER)["vault_id"]
    status, item = cloud.put_item(vault_id, str(uuid.uuid4()), {
        "type": "note", "nonce": b64(os.urandom(24)), "ciphertext": b64(os.urandom(32))}, OWNER)
    assert status == 201
    assert cloud.format2_known is False
    with_code = _answers(fake_cloud, vault_id, owner, item["item_id"])

    async def no_gate(self: Any, request: Any, device: Any) -> None:
        return None

    monkeypatch.setattr(VaultFormat2, "format2_gate", no_gate)
    monkeypatch.setattr(VaultFormat2, "format2_known", property(lambda self: False))
    assert _answers(fake_cloud, vault_id, owner, item["item_id"]) == with_code
    # Recovery keys exist in the first format too: an empty body is refused as one.
    assert [row[2] for row in with_code[-4:]] == [404, 405, 422, 404]


# -- the frozen vectors --------------------------------------------------------------

def test_the_fakes_messages_reproduce_the_frozen_vectors():
    vectors = json.loads(VECTORS.read_text())
    raw = bytes.fromhex
    keys = vectors["identity_keys"]
    fingerprint, keys_fp = raw(keys["fingerprint_hex"]), raw(keys["keys_fingerprint_hex"])
    kem, dsa = raw(keys["kem_public_key_hex"]), raw(keys["dsa_public_key_hex"])
    assert public_keys_from_bundle(keys["identity_id"], raw(keys["ikm_hex"])) == (kem, dsa)
    assert (len(kem), len(dsa), len(raw(keys["dsa_signature_hex"]))) == (1665, 2592, 4627)
    assert wire.keys_fingerprint(fingerprint, kem, dsa) == keys_fp
    assert wire.keys_message(keys["identity_id"], keys["user_id"], fingerprint, kem, dsa) == (
        raw(keys["keys_message_hex"]))
    mldsa.MLDSA87PublicKey.from_public_bytes(dsa).verify(raw(keys["dsa_signature_hex"]),
                                                         raw(keys["keys_message_hex"]))
    owner_signing = SigningKey(raw(keys["ikm_hex"])[:32])
    assert owner_signing.sign(raw(keys["keys_message_hex"])).signature == raw(keys["signature_hex"])
    approval = keys["approval"]
    assert wire.approval_message(
        approval["vault_id"], keys["user_id"], keys["identity_id"], fingerprint, keys_fp,
        approval["approver_identity_id"]) == raw(approval["message_hex"])

    vault = vectors["vault"]
    for name in ("upgraded_record", "first_record"):
        record = vault[name]
        message = wire.version_message(
            record["vault_id"], record["scope"], record["version"], raw(record["key_commitment_hex"]),
            raw(record["prev_hash_hex"]), record["creator_identity_id"])
        assert message == raw(record["message_hex"])
        assert wire.record_hash(message, raw(record["signature_hex"])) == raw(record["record_hash_hex"])
    last = vault["last_format1_record"]
    assert wire.record_hash(raw(last["message_hex"]), raw(last["signature_hex"])) == raw(last["record_hash_hex"])
    assert vault["upgraded_record"]["prev_hash_hex"] == last["record_hash_hex"]

    record, grant = vault["upgraded_record"], vectors["grant"]
    assert wire.grant_message(
        record["vault_id"], record["scope"], grant["version"], raw(record["key_commitment_hex"]),
        grant["recipient_user_id"], grant["recipient_identity_id"], fingerprint, keys_fp,
        raw(grant["sealed_key_hex"]), grant["granter_identity_id"]) == raw(grant["message_hex"])
    assert len(raw(grant["sealed_key_hex"])) == wire.SEALED_GRANT_BYTES

    item = vectors["item"]
    assert wire.item_wrap_message(
        item["vault_id"], item["item_id"], item["revision"], item["key_version"],
        raw(item["wrapped_item_key_hex"]), raw(item["ciphertext_sha256_hex"]),
        item["wrapper_identity_id"]) == raw(item["message_hex"])
    assert len(raw(item["wrapped_item_key_hex"])) == wire.ITEM_WRAP_BYTES

    device = vectors["device"]
    sig, enc = raw(device["device_sig_public_key_hex"]), raw(device["device_enc_public_key_hex"])
    device_kem = raw(device["device_kem_public_key_hex"])
    commitment = wire.device_commitment(device["device_id"], sig, enc, device_kem, raw(device["device_nonce_hex"]))
    assert commitment == raw(device["commitment_hex"])
    assert wire.device_registration_message(
        device["device_id"], device["user_id"], sig, enc, device_kem, commitment) == (
        raw(device["registration_message_hex"]))
    assert wire.device_endorsement_message(
        device["identity_id"], device["user_id"], device["device_id"], sig, enc, device_kem) == (
        raw(device["endorsement_message_hex"]))
    assert len(raw(device["sealed_bundle_hex"])) == wire.SEALED_BUNDLE_BYTES
    assert wire.PINS_MIN_BYTES <= len(raw(device["pins_blob_hex"])) <= wire.PINS_MAX_BYTES

    escrow = vectors["recovery_key"]
    escrow_kem, proof_key = raw(escrow["kem_public_key_hex"]), raw(escrow["proof_public_key_hex"])
    assert wire.recovery_key_message(
        escrow["vault_id"], escrow["escrow_id"], escrow["label"], escrow_kem, proof_key,
        escrow["owner_identity_id"]) == raw(escrow["registration_message_hex"])
    assert wire.recovery_grant_message(
        record["vault_id"], record["scope"], grant["version"], raw(record["key_commitment_hex"]),
        escrow["escrow_id"], escrow_kem, raw(escrow["sealed_key_hex"]),
        escrow["owner_identity_id"]) == raw(escrow["grant_message_hex"])
    assert wire.recovery_proof_message(
        record["vault_id"], grant["version"], escrow["escrow_id"], escrow["user_id"], escrow["identity_id"],
        raw(escrow["keys_fingerprint_hex"]), raw(escrow["challenge_hex"])) == raw(escrow["proof_message_hex"])


def test_the_fake_does_not_use_the_apps_format2_modules():
    folder = Path(wire.__file__).parent
    for name in ("vault_wire.py", "routes_vault_format2.py"):
        assert not re.search(r"services\.vault|crypto_v2", (folder / name).read_text()), name


def add_key(world: World, vault_id: str) -> dict[str, Any]:
    _proof, key = world.recovery_key(vault_id)
    assert world.call("POST", f"/api/v1/vaults/{vault_id}/escrow", key).status_code == 201
    return key


def shown_keys(world: World, vault_id: str) -> list[dict[str, Any]]:
    return world.call("GET", f"/api/v1/vaults/{vault_id}").json()["escrow"]


def format1_key(world: World, vault_id: str) -> dict[str, Any]:
    escrow_id, public = str(uuid.uuid4()), os.urandom(32)
    message = wire.format1_recovery_key_message(
        vault_id, escrow_id, public, "offline", world.identity()["identity_id"])
    body = {"escrow_id": escrow_id, "label": "offline", "enc_public_key": b64(public),
            "signature": world.sign(message)}
    response = world.call("POST", f"/api/v1/vaults/{vault_id}/escrow", body)
    assert response.status_code == 201, response.text
    return body


def format1_grant(world: World, vault_id: str, key: dict[str, Any], version: int, public_key: str) -> dict[str, Any]:
    value = os.urandom(wire.FORMAT1_SEALED_KEY_BYTES)
    message = wire.format1_recovery_grant_message(
        vault_id, world.cloud._vaults[vault_id]["scope"], version, unb64(public_key), key["escrow_id"],
        unb64(key["enc_public_key"]), value, world.identity()["identity_id"])
    return {"escrow_id": key["escrow_id"], "sealed_private_key": b64(value), "signature": world.sign(message)}


def format1_rotation(world: World, vault_id: str, escrow_grants: Any = None) -> dict[str, Any]:
    vault = world.cloud._vaults[vault_id]
    identity_id, number = world.identity()["identity_id"], vault["current_version"] + 1
    public, previous = os.urandom(32), unb64(world.head(vault_id)["record_hash"])
    message = wire._lp("svn-tv-version-v1", vault_id, vault["scope"], number, public, previous, identity_id)
    grants = []
    for user in (OWNER, MEMBER):
        target, value = world.identity(user), os.urandom(wire.FORMAT1_SEALED_KEY_BYTES)
        grant = wire._lp("svn-tv-grant-v1", vault_id, vault["scope"], number, public, user, target["identity_id"],
                         bytes.fromhex(target["fingerprint"]), hashlib.sha256(value).digest(), identity_id)
        grants.append({"recipient_user_id": user, "recipient_identity_id": target["identity_id"],
                       "sealed_private_key": b64(value), "signature": world.sign(grant)})
    body = {"expected_version": number - 1, "grants": grants, "item_rewraps": [],
            "version": {"version": number, "public_key": b64(public), "prev_hash": b64(previous),
                        "signature": world.sign(message)}}
    if escrow_grants is not None:
        body["escrow_grants"] = escrow_grants
    return body


def test_a_recovery_key_shows_what_proves_its_newest_grant(fake_cloud):
    world = World(fake_cloud)
    vault_id = world.create_personal()
    key = add_key(world, vault_id)
    base = f"/api/v1/vaults/{vault_id}"
    [shown] = shown_keys(world, vault_id)
    assert (shown["granted_version"], shown["grant_proof"]) == (None, None)
    grant = world.recovery_grant(vault_id, key, 1, unb64(world.head(vault_id)["key_commitment"]))
    assert world.call("POST", f"{base}/grants", {"version": 1, "format": 2, "escrow_grants": [grant]}).status_code == 200
    [shown] = shown_keys(world, vault_id)
    assert shown["grant_proof"] == {
        "version": 1, "granter_identity_id": world.identity()["identity_id"], "signature": grant["signature"],
        "sealed_key_sha256": b64(hashlib.sha256(unb64(grant["sealed_private_key"])).digest())}
    [row] = [r for r in world.call("GET", "/api/v1/vaults").json()["data"] if r["vault_id"] == vault_id]
    assert row["escrow"] == [shown]

    record = world.cloud._recovery_records[key["escrow_id"]]
    record["_grant"]["granter_identity_id"] = str(uuid.uuid4())
    [shown] = shown_keys(world, vault_id)
    assert (shown["granted_version"], shown["grant_proof"]) == (1, None)

    world.cloud.omit_recovery_grant_fields()
    [shown] = shown_keys(world, vault_id)
    assert "granted_version" not in shown and "grant_proof" not in shown
    removed = world.call("DELETE", f"{base}/escrow/{key['escrow_id']}").json()
    assert "granted_version" not in removed and "grant_proof" not in removed


@pytest.mark.parametrize("vault_format", [1, 2])
def test_the_grants_route_wants_a_list_and_allows_no_grants_beside_recovery_keys(fake_cloud, vault_format):
    world = World(fake_cloud)
    vault_id = world.team() if vault_format == 1 else world.create_personal()
    body: dict[str, Any] = {"version": 1} if vault_format == 1 else {"version": 1, "format": 2}
    path = f"/api/v1/vaults/{vault_id}/grants"

    def refused_field(**changes: Any) -> str:
        response = world.call("POST", path, {**body, **changes})
        assert code(response) == (422, "validation_failed"), response.text
        return details(response).get("field", "")

    if vault_format == 2:
        assert refused_field() == "grants"
    assert refused_field(grants=None, escrow_grants=[]) == "grants"
    assert refused_field(grants=[], escrow_grants=None) == "escrow_grants"
    for extra in ({}, {"grants": []}):
        answer = world.call("POST", path, {**body, **extra, "escrow_grants": []})
        assert answer.status_code == 200, answer.text
        assert answer.json()["escrow_accepted"] == [] == answer.json()["escrow_skipped"]


def test_recovery_keys_alone_from_a_reported_owner_are_refused(fake_cloud):
    world = World(fake_cloud)
    vault_id = world.create_personal()
    world.identity().update({"trust_status": "compromised", "grantable": False})
    response = world.call("POST", f"/api/v1/vaults/{vault_id}/grants",
                          {"version": 1, "format": 2, "escrow_grants": []})
    assert code(response) == (409, "identity_compromised")


def test_a_format1_recovery_key_is_granted_and_must_be_covered_by_a_rotation(fake_cloud):
    world = World(fake_cloud)
    vault_id = world.team()
    key = format1_key(world, vault_id)
    base = f"/api/v1/vaults/{vault_id}"
    head = world.head(vault_id)
    grant = format1_grant(world, vault_id, key, 1, head["public_key"])
    answer = world.call("POST", f"{base}/grants", {"version": 1, "escrow_grants": [grant]}).json()
    assert [row["escrow_id"] for row in answer["escrow_accepted"]] == [key["escrow_id"]], answer
    again = world.call("POST", f"{base}/grants", {"version": 1, "grants": [], "escrow_grants": [grant]}).json()
    assert again["escrow_skipped"] == [{"escrow_id": key["escrow_id"], "reason": "already_granted"}]
    [shown] = shown_keys(world, vault_id)
    assert (shown["format"], shown["granted_version"], shown["grant_proof"]) == (1, 1, None)

    for escrow_grants in (None, []):
        response = world.call("POST", f"{base}/rotate", format1_rotation(world, vault_id, escrow_grants))
        assert code(response) == (422, "grant_coverage"), response.text
        assert details(response)["missing_escrow_ids"] == [key["escrow_id"]]
    assert world.cloud._vaults[vault_id]["current_version"] == 1
    body = format1_rotation(world, vault_id)
    body["escrow_grants"] = [format1_grant(world, vault_id, key, 2, body["version"]["public_key"])]
    response = world.call("POST", f"{base}/rotate", body)
    assert response.status_code == 200, response.text
    [shown] = shown_keys(world, vault_id)
    assert (shown["granted_version"], shown["grant_proof"]) == (2, None)

    upgrade = world.cloud._format_upgrade(world.cloud._vaults[vault_id], OWNER)
    assert upgrade["format1_escrow_ids"] == [key["escrow_id"]]
    world.publish(OWNER)
    world.publish(MEMBER)
    assert world.call("POST", f"{base}/rotate", world.rotate_body(vault_id)).status_code == 200
    assert shown_keys(world, vault_id) == []
    assert world.cloud._recovery_records[key["escrow_id"]]["revoked_at"]


@pytest.mark.parametrize("compromised, trust", [(True, "compromised"), (False, "confirmed")])
def test_a_retired_identity_keeps_saying_it_was_compromised(fake_cloud, compromised, trust):
    world = World(fake_cloud)
    old = world.identity()["identity_id"]
    vault_id = world.team()
    enrolled = {**world.identity(), "identity_id": str(uuid.uuid4())}
    status, _ = world.cloud.request_reset(OWNER, {})
    assert status == 422
    world.cloud._pending_resets[OWNER] = {
        "reason": "compromised" if compromised else "rotate", "expires_at": None,
        "enrollment": (enrolled, world.cloud._devices[world.owner["device"]["device_id"]], {})}
    world.cloud.confirm_reset(OWNER)
    listed = world.cloud._referenced_identities(world.cloud._vaults[vault_id], [])
    assert (listed[old]["status"], listed[old]["trust_status"], listed[old]["grantable"]) == (
        "retired", trust, False)


@pytest.mark.parametrize("path", ["/api/v1/vault/personal", "/api/v1/teams/example-team/vaults"])
def test_creating_with_an_unconfirmed_identity_says_so(fake_cloud, path):
    world = World(fake_cloud)
    world.identity().update({"trust_status": "pending_confirmation", "grantable": False})
    assert code(world.call("POST", path, {})) == (409, "identity_unconfirmed")


def test_creating_in_format2_with_an_unconfirmed_identity_says_so(fake_cloud):
    world = World(fake_cloud)
    world.publish()
    body = world.create_body(f"user:{OWNER}")
    world.identity().update({"trust_status": "pending_confirmation", "grantable": False})
    assert code(world.call("POST", "/api/v1/vault/personal", body)) == (409, "identity_unconfirmed")
