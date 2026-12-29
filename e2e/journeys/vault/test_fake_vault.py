"""The vault fake rejects requests which would be unsafe in production."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import time
from types import SimpleNamespace
from uuid import uuid4

import httpx
import pytest
from nacl.signing import SigningKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
    load_ssh_public_identity,
)

from e2e.harness.fake_cloud.routes_vault import TEAM_ID
from e2e.harness.fake_cloud.routes_vault_discard import discard_message
from e2e.harness.vault_custody import seed_unopenable_personal_vault, signed_call
from e2e.journeys.vault.test_native_import import _native_service
from tests.services.vault.fake_state import FakeState
from servonaut.services.api_client import APIError
from servonaut.services.vault.ca_audit import CaIssuanceAuditor
from servonaut.services.vault.crypto import request_message
from servonaut.services.vault.identity_store import LocalDevice, LocalIdentity
from servonaut.services.vault.roster_pins import RosterPins
from servonaut.services.vault.team_vault_client import TeamVaultClient


pytestmark = [pytest.mark.e2e_pr]


def _signed_headers(device: dict[str, str], method: str, path: str, body: bytes, nonce: bytes) -> dict[str, str]:
    timestamp = int(time.time())
    signature = SigningKey(base64.b64decode(device["device_signing_key"])).sign(
        request_message(method, path, timestamp, nonce, device["device"]["device_id"], body)
    ).signature
    return {
        "X-Servonaut-Device": device["device"]["device_id"],
        "X-Servonaut-Timestamp": str(timestamp),
        "X-Servonaut-Nonce": base64.b64encode(nonce).decode(),
        "X-Servonaut-Signature": base64.b64encode(signature).decode(),
    }


def test_vault_requests_need_a_real_owned_signature_and_fresh_nonce(fake_cloud):
    """A bearer token cannot bypass the device-signature and replay boundary."""
    persona = fake_cloud.vault.seed_identity(fake_cloud.entitlements()["user_id"])
    access, _ = fake_cloud.tokens()
    path, body, nonce = "/api/v1/vaults", b"", b"n" * 16
    headers = {"Authorization": f"Bearer {access}", **_signed_headers(persona, "GET", path, body, nonce)}

    with httpx.Client(base_url=fake_cloud.url, verify=False, timeout=10) as client:
        good = client.get(path, headers=headers)
        assert good.status_code == 200
        assert good.json() == {"data": []}

        replay = client.get(path, headers=headers)
        assert replay.status_code == 403
        assert replay.json()["error"]["code"] == "device_signature_replayed"

        forged_headers = dict(headers)
        forged_headers["X-Servonaut-Nonce"] = base64.b64encode(b"o" * 16).decode()
        forged = client.get(path, headers=forged_headers)
        assert forged.status_code == 403
        assert forged.json()["error"]["code"] == "device_signature_invalid"


def test_vault_persona_controls_are_not_an_http_backdoor(fake_cloud):
    """Fixture controls create public test personas without registering routes."""
    owner = fake_cloud.vault.seed_identity(4242)
    member = fake_cloud.vault.seed_identity(4243)
    team = fake_cloud.vault.seed_team(4242, 4243)
    assert team["team_slug"] == "example-team"
    assert owner["identity"]["grantable"] is True
    assert member["identity"]["grantable"] is True

    access, _ = fake_cloud.tokens()
    with httpx.Client(base_url=fake_cloud.url, verify=False, timeout=10) as client:
        response = client.post("/__e2e/vault/seed", headers={"Authorization": f"Bearer {access}"}, json={})
    assert response.status_code == 404


def test_seeded_team_is_a_client_verifiable_version_chain_with_a_real_grant(fake_cloud):
    owner = fake_cloud.vault.seed_identity(4242)
    fake_cloud.vault.seed_identity(4243)
    team = fake_cloud.vault.seed_team(4242, 4243)
    device = LocalDevice(owner["device"]["device_id"], base64.b64decode(owner["device_signing_key"]), base64.b64decode(owner["device_encryption_key"]))
    identity = LocalIdentity(owner["identity"]["identity_id"], 4242, base64.b64decode(owner["identity_signing_key"]), base64.b64decode(owner["identity_encryption_key"]), device)
    pins: dict[str, str] = {}
    heads: dict[str, dict[str, object]] = {}
    client = TeamVaultClient(
        api=None,
        identity_store=SimpleNamespace(current_identity=lambda: identity, signer=lambda: identity.device),
        pins=RosterPins(lambda: pins, lambda saved: pins.update(saved)),
        state=FakeState({"vault_heads": heads}, pins=lambda: pins, record_vault_head=lambda vault_id, version, record_hash, _checked: heads.update({vault_id: {"version": version, "record_hash": record_hash}})),
    )
    payload = fake_cloud.vault._vault_payload(fake_cloud.vault._vaults[team["vault_id"]], 4242)
    assert client.verify_vault(payload)[0] == 1
    assert len(client.open_my_grant(payload)) == 32


def test_fake_retiring_an_identity_drops_its_access_but_keeps_naming_it_where_it_signed(fake_cloud):
    cloud = fake_cloud.vault
    cloud.seed_identity(4242)
    cloud.seed_identity(4243)
    old = cloud.seed_identity(4244)["identity"]["identity_id"]
    vault_id = cloud.seed_team(4242, 4243)["vault_id"]
    vault = cloud._vaults[vault_id]
    # Something the user's identity wrote, and a grant it holds.
    cloud._items[vault_id]["note"] = {"item_id": "note", "author_identity_id": old, "wrapper_identity_id": old}
    vault["grants"][4244] = {"granter_identity_id": old, "version": 1}

    # The vault creator's roster entry is static, so only invited members can be retired.
    with pytest.raises(ValueError):
        cloud.retire_identity(4243)
    with pytest.raises(KeyError):
        cloud.retire_identity(4999)

    assert cloud.retire_identity(4244) == old
    payload = cloud._vault_payload(vault, 4242)
    assert payload["identities"][old]["status"] == "retired" and payload["identities"][old]["grantable"] is False
    assert 4244 not in vault["grants"] and cloud.devices(4244) == []
    assert cloud._identity(4244) is None and 4244 not in cloud._recovery_wraps

    # A fresh identity is a different one; the retired one is named only while something refers to it.
    new = cloud.seed_identity(4244)["identity"]["identity_id"]
    assert new != old
    del cloud._items[vault_id]["note"]
    assert old not in cloud._vault_payload(vault, 4242)["identities"]


@pytest.mark.parametrize("role", ["author", "wrapper", "deleter"])
def test_whoever_signed_an_item_stays_named_after_leaving_the_team(fake_cloud, role):
    cloud = fake_cloud.vault
    for user_id in (4242, 4243, 4244):
        cloud.seed_identity(user_id)
    vault_id = cloud.seed_team(4242, 4243)["vault_id"]
    vault, outsider = cloud._vaults[vault_id], cloud._identity(4244)["identity_id"]
    assert outsider not in cloud._vault_payload(vault, 4242)["identities"]

    cloud._items[vault_id]["note"] = {"item_id": "note", f"{role}_identity_id": outsider}

    payload = cloud._vault_payload(vault, 4242)
    assert payload["identities"][outsider]["status"] == "active"
    assert 4244 not in [entry["user_id"] for entry in payload["roster"]]


def test_fake_ca_issues_a_real_certificate_for_a_registered_device_key(fake_cloud):
    persona = fake_cloud.vault.seed_identity(fake_cloud.entitlements()["user_id"])
    access, _ = fake_cloud.tokens()
    device_key = Ed25519PrivateKey.generate()
    device_public = device_key.public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode()

    def request(client, method: str, path: str, body: dict, nonce: bytes):
        raw = json.dumps(body, separators=(",", ":")).encode()
        return client.request(method, path, content=raw, headers={
            "Authorization": f"Bearer {access}", "Content-Type": "application/json",
            **_signed_headers(persona, method, path, raw, nonce),
        })

    with httpx.Client(base_url=fake_cloud.url, verify=False, timeout=10) as client:
        registered = request(client, "PUT", f"/api/v1/vault/devices/{persona['device']['device_id']}/ssh-key", {"ssh_public_key": device_public}, b"a" * 16)
        assert registered.status_code == 200, registered.text
        enabled = request(client, "POST", "/api/v1/teams/example-team/ssh-ca", {}, b"b" * 16)
        assert enabled.status_code == 201, enabled.text
        krl = client.get("/api/v1/teams/example-team/ssh-ca/krl", headers={"Authorization": f"Bearer {access}"})
        assert krl.status_code == 200, krl.text
        assert krl.content.startswith(b"SSHKRL\n\0")
        assert krl.headers["X-Servonaut-KRL-Version"] == "1"
        certificate = request(client, "POST", "/api/v1/teams/example-team/ssh-ca/certs", {"server_ids": ["c2a4e6f8-1b3d-4f5a-9c7e-0a2b4c6d8e1f"], "purpose": "automation", "requested_ttl_seconds": 600}, b"c" * 16)
        assert certificate.status_code == 201, certificate.text
        issued_page = client.get("/api/v1/teams/example-team/ssh-ca/issued?limit=500", headers={"Authorization": f"Bearer {access}"})
        assert issued_page.status_code == 200, issued_page.text

    parsed = load_ssh_public_identity(certificate.json()["certificate"].encode())
    parsed.verify_cert_signature()

    # The client's auditor recomputes the fake's chain and matches the held
    # certificate against the logged blob hash, as against the real service.
    class _Page:
        async def get(self, _path: str) -> dict:
            return issued_page.json()

    held = (certificate.json()["certificate"] + "\n").encode()
    report = asyncio.run(CaIssuanceAuditor(
        _Page(), "example-team", team_id=TEAM_ID, local_certificates={certificate.json()["serial"]: held},
    ).audit())
    assert report.entries_checked == 1
    assert report.valid


@pytest.mark.parametrize("revision", [None, 3, 4, 6, True])
def test_fake_delete_refuses_a_tombstone_with_the_wrong_revision(fake_cloud, revision):
    cloud = fake_cloud.vault
    cloud._items["vault"] = {"key": {"item_id": "key", "revision": 4, "deleted_at": None}}
    status, body = cloud.delete_item("vault", "key", {"revision": revision}, 1)
    assert status == 409 and body["error"]["code"] == "revision_conflict"
    assert cloud._items["vault"]["key"]["deleted_at"] is None
    assert cloud._items["vault"]["key"]["revision"] == 4


def test_fake_delete_accepts_the_next_revision_and_refuses_a_second_delete(fake_cloud):
    cloud = fake_cloud.vault
    cloud._items["vault"] = {"key": {"item_id": "key", "revision": 4, "deleted_at": None}}
    status, body = cloud.delete_item("vault", "key", {"revision": 5}, 1)
    assert status == 200 and body["revision"] == 5 and body["deleted_at"]
    status, body = cloud.delete_item("vault", "key", {"revision": 6}, 1)
    assert status == 409 and body["error"]["code"] == "item_deleted"


def test_fake_item_metadata_lists_only_the_items_team_server_bindings(fake_cloud):
    cloud = fake_cloud.vault
    cloud._vaults["vault"] = {"team": {"slug": "example-team"}}
    item = {"vault_id": "vault", "item_id": "key", "revision": 1}
    cloud._bindings[("aws", "i-1")] = {"vault_id": "vault", "vault_item_id": "key"}
    assert cloud.item_payload(item)["bound_server_ids"] == []
    server = cloud._shared_servers("example-team")[0]
    server_id = str(server["id"])
    cloud._bindings[("team", server_id)] = {"vault_id": "vault", "vault_item_id": "key"}
    bound = cloud.item_payload(item)["bound_server_ids"]
    assert bound == [{"server_id": server_id, "name": server["name"]}]
    cloud._bindings[("team", server_id)]["vault_item_id"] = "other"
    assert cloud.item_payload(item)["bound_server_ids"] == []
    assert "bound_server_ids" not in item


def _plain_vault(cloud, vault_id="vault", owner=1):
    cloud._vaults[vault_id] = {
        "vault_id": vault_id, "kind": "personal", "scope": f"user:{owner}", "owner_user_id": owner, "team": None,
        "name": "Personal vault", "grant_policy": "auto", "created_at": "", "updated_at": "",
        "rotation": {"required": False}, "grants": {}, "versions": [], "roster": [], "current_version": 1,
    }
    cloud._items.setdefault(vault_id, {})


def _put(cloud, item_id, fingerprint, *, vault_id="vault", expected=None):
    body = {"type": "ssh_key", "nonce": base64.b64encode(b"n" * 24).decode(),
            "ciphertext": base64.b64encode(b"c" * 32).decode(), "public_fingerprint": fingerprint,
            "expected_revision": expected}
    return cloud.put_item(vault_id, item_id, body, 1)


def _live_item(cloud, item_id="key", vault_id="vault", revision=1, fingerprint="SHA256:aaa"):
    cloud._items.setdefault(vault_id, {})[item_id] = {
        "item_id": item_id, "vault_id": vault_id, "revision": revision, "deleted_at": None,
        "public_fingerprint": fingerprint,
    }


def test_fake_capabilities_are_absent_by_default_and_announced_once_set(fake_cloud):
    cloud = fake_cloud.vault
    _plain_vault(cloud)
    assert "capabilities" not in cloud._vault_payload(cloud._vaults["vault"], 1)
    cloud.set_capabilities(["item_usage", "unknown_feature"])
    assert cloud._vault_payload(cloud._vaults["vault"], 1)["capabilities"] == ["item_usage", "unknown_feature"]
    cloud.set_capabilities([])
    assert cloud._vault_payload(cloud._vaults["vault"], 1)["capabilities"] == []
    cloud.set_capabilities(None)
    assert "capabilities" not in cloud._vault_payload(cloud._vaults["vault"], 1)


def test_fake_duplicate_refusal_rules(fake_cloud):
    cloud = fake_cloud.vault
    _plain_vault(cloud)
    _plain_vault(cloud, "other-vault")
    ids = [str(uuid4()) for _ in range(4)]
    # Without the capability the fake stores duplicates, as an old service does.
    assert _put(cloud, ids[0], "SHA256:one")[0] == 201
    assert _put(cloud, ids[1], "SHA256:one")[0] == 201
    cloud._items["vault"].clear()
    cloud.set_capabilities(["duplicate_item"])
    assert _put(cloud, ids[0], "SHA256:one")[0] == 201
    status, body = _put(cloud, ids[1], "SHA256:one")
    assert status == 409 and body["error"]["code"] == "duplicate_item"
    assert body["error"]["details"] == {"existing_item_id": ids[0]}
    # Same fingerprint kept on update: never refused.
    assert _put(cloud, ids[0], "SHA256:one", expected=1)[0] == 200
    # An update that changes the fingerprint onto another live item's is refused.
    assert _put(cloud, ids[2], "SHA256:two")[0] == 201
    status, body = _put(cloud, ids[2], "SHA256:one", expected=1)
    assert status == 409 and body["error"]["details"]["existing_item_id"] == ids[0]
    # Other vaults are not considered.
    assert _put(cloud, ids[3], "SHA256:one", vault_id="other-vault")[0] == 201
    # A deleted item does not count.
    cloud._items["vault"][ids[0]]["deleted_at"] = "now"
    assert _put(cloud, ids[1], "SHA256:one")[0] == 201


def test_fake_item_usage_lists_team_own_and_other_member_bindings(fake_cloud):
    cloud = fake_cloud.vault
    _plain_vault(cloud)
    _live_item(cloud)
    empty = {"item_id": "key", "team_servers": [], "own_instances": [], "other_members": {"members": 0, "servers": 0}}
    assert cloud.item_usage("vault", "key") == empty
    cloud._vaults["vault"]["team"] = {"slug": "example-team"}
    server = cloud._shared_servers("example-team")[0]
    cloud._bindings[("team", str(server["id"]))] = {"vault_id": "vault", "vault_item_id": "key"}
    cloud._bindings[("aws", "i-1")] = {"vault_id": "vault", "vault_item_id": "key"}
    cloud._bindings[("aws", "i-2")] = {"vault_id": "vault", "vault_item_id": "other"}
    cloud.bind_for_other_members("vault", "key", members=2, servers=3)
    usage = cloud.item_usage("vault", "key")
    assert usage["team_servers"] == [{"server_id": str(server["id"]), "name": server["name"]}]
    assert usage["own_instances"] == [{"provider": "aws", "instance_id": "i-1"}]
    assert usage["other_members"] == {"members": 2, "servers": 3}
    cloud._items["vault"]["key"]["deleted_at"] = "now"
    assert cloud.item_usage("vault", "key") == empty
    assert cloud.item_usage("missing-vault", "key") == empty


def test_fake_delete_refuses_a_bound_item_with_the_usage_and_unbind_clears_it(fake_cloud):
    cloud = fake_cloud.vault
    _plain_vault(cloud)
    _live_item(cloud, revision=4)
    cloud._bindings[("aws", "i-1")] = {"vault_id": "vault", "vault_item_id": "key"}
    cloud.bind_for_other_members("vault", "key", members=1, servers=2)
    # Old service: the bound item is deleted regardless.
    cloud._items["vault"]["old"] = {"item_id": "old", "vault_id": "vault", "revision": 1, "deleted_at": None}
    assert cloud.delete_item("vault", "old", {"revision": 2, "unbind": "x"}, 1)[0] == 200
    cloud.set_capabilities(["delete_refuses_bound"])
    status, body = cloud.delete_item("vault", "key", {"revision": 5}, 1)
    assert status == 409 and body["error"]["code"] == "item_in_use"
    assert body["error"]["details"] == cloud.item_usage("vault", "key")
    assert cloud._items["vault"]["key"]["deleted_at"] is None
    for bad in ("true", 1, None):
        status, body = cloud.delete_item("vault", "key", {"revision": 5, "unbind": bad}, 1)
        assert status == 422 and body["error"]["details"] == {"field": "unbind"}
    status, body = cloud.delete_item("vault", "key", {"revision": 5, "unbind": True}, 1)
    assert status == 200 and body["revision"] == 5
    assert cloud._bindings == {}
    assert cloud.item_usage("vault", "key")["other_members"] == {"members": 0, "servers": 0}
    assert cloud._other_member_bindings == {}


def test_fake_delete_with_capability_still_orders_revision_checks_first(fake_cloud):
    cloud = fake_cloud.vault
    _plain_vault(cloud)
    _live_item(cloud, revision=4)
    cloud._bindings[("aws", "i-1")] = {"vault_id": "vault", "vault_item_id": "key"}
    cloud.set_capabilities(["delete_refuses_bound"])
    status, body = cloud.delete_item("vault", "key", {"revision": 9}, 1)
    assert status == 409 and body["error"]["code"] == "revision_conflict"
    assert cloud.delete_item("vault", "nope", {"revision": 1}, 1)[0] == 404
    _live_item(cloud, "unused", revision=1)
    assert cloud.delete_item("vault", "unused", {"revision": 2}, 1)[0] == 200


def test_fake_usage_route_rules(fake_cloud):
    cloud = fake_cloud.vault
    user_id = fake_cloud.entitlements()["user_id"]
    persona = cloud.seed_identity(user_id)
    access, _ = fake_cloud.tokens()
    _plain_vault(cloud, owner=user_id)
    ids = [str(uuid4()), str(uuid4())]
    _live_item(cloud, ids[0])
    cloud._bindings[("aws", "i-1")] = {"vault_id": "vault", "vault_item_id": ids[0]}
    path = "/api/v1/vaults/vault/items/usage"
    counter = iter(range(1, 100))

    def post(payload, route=path):
        raw = json.dumps(payload).encode()
        headers = {"Authorization": f"Bearer {access}", "Content-Type": "application/json",
                   **_signed_headers(persona, "POST", route, raw, bytes([next(counter)]) * 16)}
        with httpx.Client(base_url=fake_cloud.url, verify=False, timeout=10) as client:
            return client.post(route, content=raw, headers=headers)

    # An old service has no such route.
    assert post({"item_ids": ids}).status_code == 404
    cloud.set_capabilities(["item_usage"])
    answer = post({"item_ids": ids})
    assert answer.status_code == 200
    data = answer.json()
    assert [u["item_id"] for u in data["data"]] == [ids[0]]
    assert data["data"][0]["own_instances"] == [{"provider": "aws", "instance_id": "i-1"}]
    assert data["meta"] == {"unknown_item_ids": [ids[1]]}
    for bad in ([], "x", [ids[0], ids[0]], ["not-a-uuid"], [ids[0].upper()], [str(uuid4()) for _ in range(501)]):
        refused = post({"item_ids": bad})
        assert refused.status_code == 422
        assert refused.json()["error"]["details"] == {"field": "item_ids"}
    assert post({}).status_code == 422
    assert post({"item_ids": ids}, "/api/v1/vaults/missing/items/usage").status_code == 404


def test_fake_usage_route_refuses_a_non_admin_caller(fake_cloud):
    cloud = fake_cloud.vault
    _plain_vault(cloud, owner=1)
    cloud._vaults["vault"].update(kind="team", roster=[{"user_id": 7, "status": "granted", "role": "member"}])
    cloud.set_capabilities(["item_usage"])
    status, body = cloud.usage_batch("vault", {"item_ids": [str(uuid4())]}, 7)
    assert status == 403 and body["error"]["code"] == "forbidden"
    assert cloud.usage_batch("vault", {"item_ids": [str(uuid4())]}, 8)[0] == 404


@pytest.mark.asyncio
async def test_vault_count_excludes_deleted_items_but_history_keeps_them(fake_cloud, account_home, monkeypatch) -> None:
    home = account_home("vault-live-count")
    service = _native_service(fake_cloud, home.home, monkeypatch)
    vault = await service.create_vault(team=None, name="Personal vault", grant_policy="auto")
    vault_id = vault["vault_id"]
    deleted_id, live_id = str(uuid4()), str(uuid4())
    for index, item_id in enumerate((deleted_id, live_id), 1):
        await service.items.write_item(vault_id, item_id, "secret", {"name": f"Secret {index}"}, expected_revision=0)
    assert (await service.list_vaults())[0]["counts"]["items"] == 2

    tombstone = await service.items.delete_item(vault_id, deleted_id, 1)
    assert tombstone["deleted_at"] and tombstone["revision"] == 2
    live = await service.list_items(vault_id=vault_id)
    assert [item["item_id"] for item in live["data"]] == [live_id]
    assert (await service.list_vaults())[0]["counts"]["items"] == 1
    history = await service.list_items(vault_id=vault_id, include_deleted=True)
    assert {item["item_id"] for item in history["data"]} == {deleted_id, live_id}
    assert next(item for item in history["data"] if item["item_id"] == deleted_id)["deleted_at"]


@pytest.mark.asyncio
async def test_vault_count_excludes_resolved_exposures_but_history_keeps_them(fake_cloud, account_home, monkeypatch) -> None:
    home = account_home("vault-open-count")
    service = _native_service(fake_cloud, home.home, monkeypatch)
    vault = await service.create_vault(team=None, name="Personal vault", grant_policy="auto")
    vault_id = vault["vault_id"]
    private_key = Ed25519PrivateKey.generate().private_bytes(Encoding.PEM, PrivateFormat.OpenSSH, NoEncryption())
    item = await service.import_keys(source="ssh", vault_id=vault_id, path="id_ed25519", private_key=private_key)
    exposure_id = fake_cloud.vault.open_exposure(vault_id, item["item_id"], public_fingerprint=item["public_fingerprint"])
    assert (await service.list_vaults())[0]["counts"]["open_exposures"] == 1

    resolved = await service.resolve_exposure(vault_id=vault_id, exposure_id=exposure_id, resolution="accepted_risk")
    assert resolved["status"] == "resolved"
    assert (await service.list_exposures(vault_id=vault_id))["data"] == []
    assert (await service.list_vaults())[0]["counts"]["open_exposures"] == 0
    history = await service.rotation.list_exposures(vault_id, status="all")
    assert [(row["exposure_id"], row["status"]) for row in history["data"]] == [(exposure_id, "resolved")]


# --- own servers on team-vault keys --------------------------------------

_MISMATCH = "Personal instances can use an item of your personal vault or of a team vault you manage."


def _team_vault(cloud, vault_id="team-vault", slug="example-team", roles=None):
    _plain_vault(cloud, vault_id)
    vault = cloud._vaults[vault_id]
    vault.update(kind="team", owner_user_id=None, scope="team:example", team={"slug": slug})
    vault["roster"] = [{"user_id": uid, "role": role, "status": "granted"} for uid, role in (roles or {}).items()]
    for uid in (roles or {}):
        cloud._identities.setdefault(uid, {"identity_id": f"identity-{uid}"})


def _ssh_item(cloud, vault_id, item_id="key", **changes):
    _live_item(cloud, item_id, vault_id)
    cloud._items[vault_id][item_id].update({"type": "ssh_key", **changes})


def _bind_body(vault_id, item_id="key"):
    return {"vault_id": vault_id, "vault_item_id": item_id}


def _assert_mismatch(refusal):
    assert refusal is not None
    status, body = refusal
    assert status == 422
    assert body["error"]["code"] == "item_mismatch" and body["error"]["message"] == _MISMATCH


def test_fake_own_binding_refusal_matrix(fake_cloud):
    cloud = fake_cloud.vault
    _plain_vault(cloud, "mine", owner=1)
    _plain_vault(cloud, "theirs", owner=2)
    _ssh_item(cloud, "mine")
    _ssh_item(cloud, "theirs")
    assert cloud.own_binding_refusal(_bind_body("mine"), 1) is None
    _assert_mismatch(cloud.own_binding_refusal(_bind_body("theirs"), 1))
    _assert_mismatch(cloud.own_binding_refusal(_bind_body("missing"), 1))
    _assert_mismatch(cloud.own_binding_refusal(_bind_body("mine", "unknown"), 1))
    _ssh_item(cloud, "mine", "gone", deleted_at="now")
    _ssh_item(cloud, "mine", "note", type="secure_note")
    _assert_mismatch(cloud.own_binding_refusal(_bind_body("mine", "gone"), 1))
    _assert_mismatch(cloud.own_binding_refusal(_bind_body("mine", "note"), 1))


def test_fake_own_binding_on_a_team_vault_needs_the_capability_and_a_managing_role(fake_cloud):
    cloud = fake_cloud.vault
    _team_vault(cloud, roles={1: "owner", 2: "admin", 3: "member", 4: "viewer"})
    _ssh_item(cloud, "team-vault")
    body = _bind_body("team-vault")
    _assert_mismatch(cloud.own_binding_refusal(body, 1))
    cloud.set_capabilities(["own_server_team_keys"])
    assert cloud.own_binding_refusal(body, 1) is None
    assert cloud.own_binding_refusal(body, 2) is None
    for user_id in (3, 4, 9):
        _assert_mismatch(cloud.own_binding_refusal(body, user_id))


def _seed_bindings(cloud, vault_id, user_id):
    mine = f"identity-{user_id}"
    cloud._bindings[("aws", "i-1")] = {"vault_id": vault_id, "binder_identity_id": mine}
    cloud._bindings[("custom", "c-1")] = {"vault_id": vault_id, "binder_identity_id": mine}
    cloud._bindings[("team", "srv")] = {"vault_id": vault_id, "binder_identity_id": mine}
    cloud._bindings[("aws", "i-2")] = {"vault_id": "other-vault", "binder_identity_id": mine}
    cloud._bindings[("aws", "i-3")] = {"vault_id": vault_id, "binder_identity_id": "identity-1"}


@pytest.mark.parametrize("role", ["member", "viewer", None])
def test_fake_losing_the_right_drops_only_that_users_own_bindings(fake_cloud, role):
    cloud = fake_cloud.vault
    _team_vault(cloud, roles={1: "owner", 2: "admin"})
    _seed_bindings(cloud, "team-vault", 2)
    assert cloud.set_member_role("team-vault", 2, role) == 2
    assert set(cloud._bindings) == {("team", "srv"), ("aws", "i-2"), ("aws", "i-3")}
    if role is None:
        assert cloud._role(cloud._vaults["team-vault"], 2) is None


def test_fake_owner_admin_changes_drop_nothing(fake_cloud):
    cloud = fake_cloud.vault
    _team_vault(cloud, roles={1: "owner", 2: "admin"})
    _seed_bindings(cloud, "team-vault", 2)
    assert cloud.set_member_role("team-vault", 2, "owner") == 0
    assert cloud.set_member_role("team-vault", 2, "admin") == 0
    assert len(cloud._bindings) == 5


def test_fake_regaining_the_right_restores_the_role(fake_cloud):
    cloud = fake_cloud.vault
    _team_vault(cloud, roles={1: "owner", 2: "admin"})
    vault = cloud._vaults["team-vault"]
    cloud.set_member_role("team-vault", 2, None)
    assert cloud._role(vault, 2) is None
    cloud.set_member_role("team-vault", 2, "admin")
    assert cloud._role(vault, 2) == "admin"
    cloud.team_role_changed("example-team", 2, "member")
    cloud.team_role_changed("example-team", 2, "admin")
    assert cloud._role(vault, 2) == "admin"


def test_fake_team_changes_drop_the_users_own_bindings(fake_cloud):
    cloud, account = fake_cloud.vault, fake_cloud.account
    account.create_team(name="Example", owner_user_id=1, slug="managed-team")
    account.join_team("managed-team", user_id=2, role="admin", email="two@example.com")
    account.join_team("managed-team", user_id=3, role="admin", email="three@example.com")
    _team_vault(cloud, slug="managed-team", roles={1: "owner"})
    for user_id in (2, 3):
        cloud._identities.setdefault(user_id, {"identity_id": f"identity-{user_id}"})
    _seed_bindings(cloud, "team-vault", 2)
    cloud._bindings[("aws", "i-4")] = {"vault_id": "team-vault", "binder_identity_id": "identity-3"}
    ids = {m["user"]["id"]: m["id"] for m in account.members("managed-team")}
    account.change_role("managed-team", 1, ids[2], "member", "")
    assert ("aws", "i-1") not in cloud._bindings and ("custom", "c-1") not in cloud._bindings
    assert ("aws", "i-3") in cloud._bindings and ("aws", "i-4") in cloud._bindings
    account.remove_member("managed-team", 1, ids[3])
    assert ("aws", "i-4") not in cloud._bindings
    assert ("team", "srv") in cloud._bindings


# ---------------------------------------------------------------------------
# Item types that hold a Servonaut key (memory_key, config_sync_key)
# ---------------------------------------------------------------------------

from e2e.harness.vault_custody import put_key_item, seed_personal_vault  # noqa: E402


def _refused(result, status, code, field=None):
    got_status, body = result
    assert (got_status, body["error"]["code"]) == (status, code), body
    if field is not None:
        assert body["error"]["details"]["field"] == field
    return body["error"]


@pytest.fixture
def personal(fake_cloud):
    return seed_personal_vault(fake_cloud)


@pytest.mark.parametrize("item_type", ["memory_key", "config_sync_key"])
def test_app_key_items_are_personal_vault_only_with_a_hex_fingerprint(fake_cloud, personal, item_type):
    assert put_key_item(fake_cloud, personal, item_type, "a" * 64)[0] == 201
    for bad in ("a" * 63, "A" * 64, "g" * 64, None, "SHA256:abc"):
        _refused(put_key_item(fake_cloud, personal, item_type, bad), 422, "validation_failed", "public_fingerprint")
    fake_cloud.vault.seed_identity(4243)
    team = fake_cloud.vault.seed_team(fake_cloud.entitlements()["user_id"], 4243)
    body = put_key_item(fake_cloud, {**personal, "vault_id": team["vault_id"]}, item_type, "b" * 64)
    _refused(body, 422, "validation_failed", "type")


@pytest.mark.parametrize("item_type", ["memory_key", "config_sync_key"])
def test_at_most_two_live_items_per_type_and_an_immutable_fingerprint(fake_cloud, personal, item_type):
    _, first = put_key_item(fake_cloud, personal, item_type, "a" * 64)
    assert put_key_item(fake_cloud, personal, item_type, "b" * 64)[0] == 201
    error = _refused(put_key_item(fake_cloud, personal, item_type, "c" * 64), 409, "item_type_exists")
    assert error["message"] == "Your vault already holds two items of this type."
    # The other type has its own allowance.
    other = "config_sync_key" if item_type == "memory_key" else "memory_key"
    assert put_key_item(fake_cloud, personal, other, "d" * 64)[0] == 201
    # A new revision may not change the fingerprint.
    update = {"expected_revision": first["revision"], "public_fingerprint": "e" * 64}
    _refused(put_key_item(fake_cloud, personal, item_type, "e" * 64, item_id=first["item_id"], **update),
             422, "validation_failed", "public_fingerprint")
    same = {"expected_revision": first["revision"]}
    assert put_key_item(fake_cloud, personal, item_type, "a" * 64, item_id=first["item_id"], **same)[0] == 200
    # A deleted item frees its place.
    cloud = fake_cloud.vault
    assert cloud.delete_item(personal["vault_id"], first["item_id"], {"revision": first["revision"] + 2},
                             personal["user_id"])[0] == 200
    assert put_key_item(fake_cloud, personal, item_type, "c" * 64)[0] == 201


def test_an_item_never_changes_type_to_or_from_a_key_type(fake_cloud, personal):
    _, key = put_key_item(fake_cloud, personal, "memory_key", "a" * 64)
    _refused(put_key_item(fake_cloud, personal, "ssh_key", "a" * 64, item_id=key["item_id"],
                          expected_revision=key["revision"]), 422, "validation_failed", "type")
    _refused(put_key_item(fake_cloud, personal, "config_sync_key", "a" * 64, item_id=key["item_id"],
                          expected_revision=key["revision"]), 422, "validation_failed", "type")
    _, ssh = put_key_item(fake_cloud, personal, "ssh_key", "SHA256:x")
    _refused(put_key_item(fake_cloud, personal, "memory_key", "b" * 64, item_id=ssh["item_id"],
                          expected_revision=ssh["revision"]), 422, "validation_failed", "type")


def test_ssh_items_keep_their_rules_whatever_the_switch(fake_cloud, personal):
    fake_cloud.memory.set_vault_custody(False)
    assert put_key_item(fake_cloud, personal, "ssh_key", "SHA256:x")[0] == 201


def test_the_custody_switch_makes_a_put_503_but_deletes_are_not_gated(fake_cloud, personal):
    _, item = put_key_item(fake_cloud, personal, "config_sync_key", "a" * 64)
    fake_cloud.memory.set_vault_custody(False)
    error = _refused(put_key_item(fake_cloud, personal, "config_sync_key", "b" * 64), 503, "feature_disabled")
    assert error["message"] == "Vault custody for Memory Sync keys is not available yet."
    _refused(put_key_item(fake_cloud, personal, "memory_key", "c" * 64), 503, "feature_disabled")
    result = fake_cloud.vault.delete_item(personal["vault_id"], item["item_id"], {"revision": item["revision"] + 1},
                                          personal["user_id"])
    assert result[0] == 200
    assert fake_cloud.vault.app_key_fingerprints(personal["user_id"], "config_sync_key") == []


def test_app_key_fingerprints_list_only_live_items_of_the_type(fake_cloud, personal):
    put_key_item(fake_cloud, personal, "memory_key", "a" * 64)
    _, gone = put_key_item(fake_cloud, personal, "memory_key", "b" * 64)
    put_key_item(fake_cloud, personal, "config_sync_key", "c" * 64)
    fake_cloud.vault.delete_item(personal["vault_id"], gone["item_id"], {"revision": gone["revision"] + 1},
                                 personal["user_id"])
    assert fake_cloud.vault.app_key_fingerprints(personal["user_id"], "memory_key") == ["a" * 64]
    assert fake_cloud.vault.app_key_fingerprints(personal["user_id"], "config_sync_key") == ["c" * 64]
    assert fake_cloud.vault.app_key_fingerprints(9999, "memory_key") == []


@pytest.mark.asyncio
async def test_team_break_glass_import_enrolls_with_decrypted_cidrs(fake_cloud, account_home, monkeypatch) -> None:
    home = account_home("vault-team-break-glass")
    service = _native_service(fake_cloud, home.home, monkeypatch)
    fake_cloud.vault.seed_identity(4243)
    team = fake_cloud.vault.seed_team(fake_cloud.entitlements()["user_id"], 4243)
    fake_cloud.vault.ca_enable(team["team_slug"], {})
    server_id = str(fake_cloud.vault._shared_servers(team["team_slug"])[0]["id"])

    private_key = Ed25519PrivateKey.generate().private_bytes(Encoding.PEM, PrivateFormat.OpenSSH, NoEncryption())
    item = await service.import_keys(
        source="ssh",
        vault_id=team["vault_id"],
        path="id_ed25519",
        private_key=private_key,
        break_glass_from_cidrs=["10.0.0.0/8", "192.0.2.0/24"],
    )
    assert item["type"] == "break_glass"
    assert await service.ssh_key_choices(vault_id=team["vault_id"]) == []
    choices_bg = await service.ssh_key_choices(vault_id=team["vault_id"], include_break_glass=True)
    assert [c["item_id"] for c in choices_bg] == [item["item_id"]]

    ca = service._ca(team["team_slug"])
    created = await ca.create_enrollment(server_id, "enroll", break_glass_item_id=item["item_id"])
    fetched = await ca.get_enrollment(str(created["enrollment_id"]))
    filled = await service._fill_break_glass(team["team_slug"], fetched)
    assert filled["break_glass"]["item_id"] == item["item_id"]
    assert filled["break_glass"]["from_cidrs"] == ["10.0.0.0/8", "192.0.2.0/24"]


DISCARD = "/api/v1/vaults/{}/discard"
BINDINGS = "/api/v1/me/credential-bindings"


def _discard_body(vault, identity_id: str, signing_seed: bytes, *, lost: bool = False, version: int | None = None):
    current = vault["versions"][-1]
    version = current["version"] if version is None else version
    message = discard_message(
        vault["vault_id"], version, base64.b64decode(current["record_hash"]), identity_id, lost,
    )
    return {
        "version": version, "recovery_key_lost": lost,
        "signature": base64.b64encode(SigningKey(bytes(signing_seed)).sign(message).signature).decode(),
    }


def _discard(fake_cloud, persona, vault_id: str, **changes):
    """Discard *vault_id* over HTTP as *persona*, signed for what the service shows now."""
    vault = fake_cloud.vault._vaults.get(vault_id) or {"vault_id": vault_id, "versions": [
        {"version": 1, "record_hash": base64.b64encode(bytes(32)).decode()}]}
    seed = base64.b64decode(persona["identity_signing_key"])
    body = _discard_body(vault, persona["identity"]["identity_id"], seed, **changes)
    return signed_call(fake_cloud, persona, "POST", DISCARD.format(vault_id), body)


def _code(response) -> tuple[int, str]:
    return response.status_code, response.json()["error"]["code"]


@pytest.mark.asyncio
async def test_fake_reset_discard_and_new_vault_with_the_real_client(fake_cloud, account_home, monkeypatch):
    """The whole way out: reset, the old vault is locked out, discard it, create a new one."""
    fake_cloud.vault.set_capabilities(["discard_vault"])
    # Lets the replacement identity be saved on a machine without an OS keyring.
    monkeypatch.setenv("SERVONAUT_VAULT_DEVICE_KEY", base64.b64encode(os.urandom(32)).decode())
    service = _native_service(fake_cloud, account_home("start-over").home, monkeypatch)
    user_id = service.auth.user_id
    old_vault = await service.create_vault(team=None, name="Personal", grant_policy="auto")
    old_device = service.store.identity.device.device_id

    await service.reset_identity(reason="lost_all_devices")
    assert (await service.poll_reset_identity())["state"] == "pending_reset"
    fake_cloud.vault.confirm_identity(user_id)
    assert (await service.poll_reset_identity())["state"] == "confirmed"

    assert [d["status"] for d in fake_cloud.vault.devices(user_id) if d["device_id"] == old_device] == ["revoked"]
    [locked] = await service.list_vaults()
    assert locked["my_grant"] is None
    assert locked["access_recovery"] == {"state": "locked_out", "escrow_ids": []}
    assert locked["capabilities"] == ["discard_vault"]
    with pytest.raises(APIError) as refused:
        await service.create_vault(team=None, name="Personal", grant_policy="auto")
    assert refused.value.code == "vault_exists"

    identity = service.store.identity
    answer = await service.identity._api.request_signed(
        "POST", DISCARD.format(old_vault["vault_id"]), device=identity.device,
        json=_discard_body(locked, identity.identity_id, identity.signing_seed),
    )

    assert answer["removed"] == {"items": 0, "credential_bindings": 0, "open_exposures": 0,
                                 "config_snapshots": 0, "memory_key_retired": False}
    assert await service.list_vaults() == []
    created = await service.create_vault(team=None, name="Personal", grant_policy="auto")
    assert created["my_grant"] and created["access_recovery"] is None


def test_fake_discard_refuses_and_then_removes_everything_of_the_vault(fake_cloud):
    cloud = fake_cloud.vault
    seeded = seed_unopenable_personal_vault(fake_cloud)
    persona, vault_id, user_id = seeded["persona"], seeded["vault_id"], seeded["user_id"]

    assert _code(_discard(fake_cloud, persona, vault_id)) == (404, "not_found")  # not announced
    cloud.set_capabilities(["discard_vault"])
    forged = {**persona, "identity_signing_key": base64.b64encode(bytes(32)).decode()}
    assert _code(_discard(fake_cloud, forged, vault_id)) == (422, "invalid_signature")
    stale = _discard(fake_cloud, persona, vault_id, version=2)
    assert _code(stale) == (409, "version_conflict")
    assert stale.json()["error"]["details"] == {"current_version": 1}
    cloud.require_confirmation(user_id)
    assert _code(_discard(fake_cloud, persona, vault_id)) == (409, "identity_unconfirmed")
    malformed = signed_call(fake_cloud, persona, "POST", DISCARD.format(vault_id), {"version": 1})
    assert _code(malformed) == (422, "validation_failed")  # the body is checked before the identity
    cloud.confirm_identity(user_id)
    escrow_id = cloud.record_recovery_key(vault_id)
    kept = _discard(fake_cloud, persona, vault_id)
    assert _code(kept) == (409, "recovery_key_exists")
    assert kept.json()["error"]["details"] == {"escrow_ids": [escrow_id]}
    cloud.refuse_once("discard", "identity_compromised")
    assert _code(_discard(fake_cloud, persona, vault_id, lost=True)) == (409, "identity_compromised")
    assert signed_call(fake_cloud, None, "GET", "/api/v1/memory/keys/me").status_code == 200
    assert vault_id in cloud._vaults

    counts = {"items": 3, "credential_bindings": 1, "open_exposures": 1, "config_snapshots": 1,
              "memory_key_retired": True}
    preview = signed_call(fake_cloud, persona, "GET", DISCARD.format(vault_id)).json()
    assert preview == {
        "vault_id": vault_id, "version": 1, "record_hash": cloud._vaults[vault_id]["versions"][0]["record_hash"],
        "blocked_by": "recovery_key_exists", "escrow_ids": cloud._escrows[vault_id], "mfa_required": False,
        "would_remove": counts,
        "items_by_type": {"ssh_key": 1, "memory_key": 1, "config_sync_key": 1},
        "ssh_key_fingerprints": [seeded["ssh_fingerprint"]],
    }

    removed = _discard(fake_cloud, persona, vault_id, lost=True)

    assert removed.status_code == 200, removed.text
    assert removed.json() == {"vault_id": vault_id, "discarded": True, "removed": counts}
    assert _code(_discard(fake_cloud, persona, vault_id, lost=True)) == (404, "not_found")
    assert signed_call(fake_cloud, persona, "GET", f"/api/v1/vaults/{vault_id}").status_code == 404
    assert signed_call(fake_cloud, None, "GET", "/api/v1/memory/keys/me").status_code == 404
    assert [row["key_custody"] for row in fake_cloud.configs.all()] == ["passphrase"]
    assert signed_call(fake_cloud, None, "GET", BINDINGS).json()["data"] == []


def test_fake_discard_goes_by_who_signed_the_current_version(fake_cloud):
    """A grant alone does not open a personal vault that an earlier identity signed."""
    cloud = fake_cloud.vault
    cloud.set_capabilities(["discard_vault"])
    seeded = seed_unopenable_personal_vault(fake_cloud)
    persona, vault_id, user_id = seeded["persona"], seeded["vault_id"], seeded["user_id"]
    vault = cloud._vaults[vault_id]
    vault["grants"][user_id] = {"version": 1}

    def preview():
        return signed_call(fake_cloud, persona, "GET", DISCARD.format(vault_id)).json()["blocked_by"]

    [row] = cloud.vault_list(user_id)
    assert row["my_grant"] == {"version": 1}
    assert row["access_recovery"] == {"state": "locked_out", "escrow_ids": []} and preview() is None

    vault["versions"][-1]["creator_identity_id"] = persona["identity"]["identity_id"]
    [row] = cloud.vault_list(user_id)
    assert row["access_recovery"] is None and preview() == "vault_still_openable"
    assert _code(_discard(fake_cloud, persona, vault_id, lost=True)) == (409, "vault_still_openable")
    vault["grants"][user_id] = {"version": 0}  # for a version that was replaced
    assert preview() is None and _discard(fake_cloud, persona, vault_id).status_code == 200


def test_fake_giving_up_a_recovery_key_needs_a_recent_second_factor(fake_cloud):
    cloud = fake_cloud.vault
    cloud.set_capabilities(["discard_vault"])
    seeded = seed_unopenable_personal_vault(fake_cloud)
    persona, vault_id = seeded["persona"], seeded["vault_id"]
    cloud.set_second_factor_stale()

    def mfa_required():
        return signed_call(fake_cloud, persona, "GET", DISCARD.format(vault_id)).json()["mfa_required"]

    assert mfa_required() is False  # no recovery key to give up
    cloud.record_recovery_key(vault_id)
    assert mfa_required() is True
    assert _code(_discard(fake_cloud, persona, vault_id)) == (409, "recovery_key_exists")
    refused = _discard(fake_cloud, persona, vault_id, lost=True)
    assert _code(refused) == (403, "mfa_required")
    assert refused.json()["error"]["details"] == {"reason": "mfa_stale", "max_age_seconds": 900}
    cloud.set_second_factor_stale(False)
    assert mfa_required() is False
    assert _discard(fake_cloud, persona, vault_id, lost=True).status_code == 200


def test_fake_discard_leaves_a_team_vault_alone(fake_cloud):
    cloud = fake_cloud.vault
    cloud.set_capabilities(["discard_vault"])
    persona = cloud.seed_identity(fake_cloud.entitlements()["user_id"])
    cloud.seed_identity(4243)
    vault_id = cloud.seed_team(persona["identity"]["user_id"], 4243)["vault_id"]

    assert _code(_discard(fake_cloud, persona, vault_id)) == (422, "validation_failed")
    assert vault_id in cloud._vaults


def test_fake_discard_can_lose_the_answer_after_it_happened(fake_cloud):
    fake_cloud.vault.set_capabilities(["discard_vault"])
    seeded = seed_unopenable_personal_vault(fake_cloud)
    fake_cloud.vault.lose_discard_answer_once()

    with pytest.raises(httpx.TransportError):
        _discard(fake_cloud, seeded["persona"], seeded["vault_id"])

    assert seeded["vault_id"] not in fake_cloud.vault._vaults
    assert _code(_discard(fake_cloud, seeded["persona"], seeded["vault_id"])) == (404, "not_found")


def test_fake_bindings_list_is_a_bearer_read_of_the_users_own_servers(fake_cloud):
    seeded = seed_unopenable_personal_vault(fake_cloud, servers=(("custom", "custom-web-1"), ("aws", "i-1")))
    cloud = fake_cloud.vault
    cloud._bindings[("aws", "i-1")]["updated_at"] = "9999"
    cloud._bindings[("team", "server")] = dict(cloud._bindings[("aws", "i-1")])
    cloud._bindings[("aws", "someone-else")] = {"binder_identity_id": str(uuid4())}

    listed = signed_call(fake_cloud, None, "GET", BINDINGS).json()

    assert [(row["provider"], row["instance_id"]) for row in listed["data"]] == [
        ("aws", "i-1"), ("custom", "custom-web-1")]
    assert listed["data"][0]["credential_binding"]["vault_id"] == seeded["vault_id"]
    assert listed["meta"] == {"count": 2}
    cloud.refuse_once("bindings", "rate_limited", 429)
    assert _code(signed_call(fake_cloud, None, "GET", BINDINGS)) == (429, "rate_limited")
    assert signed_call(fake_cloud, None, "GET", BINDINGS).status_code == 200


def test_fake_says_why_an_owner_or_admin_cannot_open_a_vault(fake_cloud):
    cloud = fake_cloud.vault
    for user_id in (4242, 4243):
        cloud.seed_identity(user_id)
    vault_id = cloud.seed_team(4242, 4243)["vault_id"]
    vault = cloud._vaults[vault_id]

    def seen_by(user_id: int = 4242):
        return cloud._vault_payload(vault, user_id).get("access_recovery", "left out")

    def state(name: str, escrow_ids=(), **more):
        return {"state": name, "escrow_ids": list(escrow_ids), **more}

    assert seen_by() is None
    owner_grant = vault["grants"].pop(4242)
    assert seen_by() == state("held_by_member", member_user_ids=[4243])
    cloud._identities[4243]["trust_status"] = "compromised"
    assert seen_by() == state("held_by_member", member_user_ids=[4243])  # nobody else holds the key
    vault["grants"][4244] = {"version": 1}
    vault["roster"].append({**vault["roster"][1], "user_id": 4244})
    assert seen_by() == state("held_by_member", member_user_ids=[4244])
    del vault["grants"][4244], vault["roster"][2]
    cloud._identities[4243]["trust_status"] = "confirmed"
    assert seen_by(4243) is None  # a plain member is told nothing
    [row] = cloud.vault_list(4242)
    assert row["access_recovery"] == seen_by() and "roster" not in row
    vault["roster"][1]["role"] = "admin"
    assert seen_by() == state("another_admin")
    del vault["grants"][4243]
    assert seen_by() == state("locked_out")
    escrow_id = cloud.record_recovery_key(vault_id)
    assert seen_by() == state("escrow", [escrow_id])
    assert seen_by(4243) == state("owner_escrow")
    vault["grants"][4242] = owner_grant
    assert seen_by(4243) == state("another_admin")
    cloud.set_access_recovery(vault_id, {"state": "something_new"})
    assert seen_by() == {"state": "something_new"}
    cloud.omit_access_recovery()
    assert seen_by() == "left out"


@pytest.mark.parametrize("lost", [False, True])
def test_fake_discard_message_matches_the_published_vectors(lost):
    record_hash = bytes.fromhex("905b938cd7d0b4052ef8854cf9e1618108b5037360de45aaa6a31a499bdcd1ba")
    message = discard_message(
        "7a1e2b3c-4d5e-4f60-8a9b-1c2d3e4f5a6b", 3, record_hash,  # leak-guard:allow, made-up id of the vector
        "0b6b1f3e-2c4d-4e5f-8a9b-0c1d2e3f4a5b", lost,  # leak-guard:allow, made-up id of the vector
    )
    assert message.hex() == (
        "0000001173766e2d74762d646973636172642d76310000002437613165326233632d346435652d346636302d386139622d"
        "31633264336534663561366200000008000000000000000300000020905b938cd7d0b4052ef8854cf9e1618108b5037360"
        "de45aaa6a31a499bdcd1ba0000002430623662316633652d326334642d346535662d386139622d30633164326533663461"
        "356200000008000000000000000" + str(int(lost))
    )


def test_fake_without_a_grant_lists_devices_but_no_items(fake_cloud):
    """What a client can read before it can open anything."""
    fake_cloud.vault.set_capabilities(["discard_vault"])
    seeded = seed_unopenable_personal_vault(fake_cloud)
    persona, items = seeded["persona"], f"/api/v1/vaults/{seeded['vault_id']}/items"

    assert _code(signed_call(fake_cloud, persona, "GET", items)) == (403, "forbidden")

    devices = signed_call(fake_cloud, None, "GET", "/api/v1/vault/identity/me").json()["devices"]
    assert {(d["name"], d["platform"], d["status"], d["last_seen_at"] is None) for d in devices} == {
        ("old laptop", "linux", "revoked", True), ("fixture device", "linux", "active", False),
    }
    fake_cloud.vault.refuse_once("preview", "rate_limited", 429)
    preview = DISCARD.format(seeded["vault_id"])
    assert _code(signed_call(fake_cloud, persona, "GET", preview)) == (429, "rate_limited")
    assert signed_call(fake_cloud, persona, "GET", preview).json()["blocked_by"] is None


def test_fake_tells_a_revoked_device_which_state_it_is_in(fake_cloud):
    persona = fake_cloud.vault.seed_identity(fake_cloud.entitlements()["user_id"])
    fake_cloud.vault._devices[persona["device"]["device_id"]].status = "revoked"

    answer = signed_call(fake_cloud, persona, "GET", "/api/v1/vaults")

    assert answer.status_code == 403
    error = answer.json()["error"]
    assert error["code"] == "device_not_active" and error["details"] == {"status": "revoked"}


def test_fake_unopenable_vault_seed_leaves_the_kept_identity_as_it_was(fake_cloud):
    vault, user_id = fake_cloud.vault, fake_cloud.entitlements()["user_id"]
    persona = vault.seed_identity(user_id, name="this computer")
    other = vault.seed_identity(user_id, name="second computer")
    mine = other["identity"]
    revoked = vault._devices[persona["device"]["device_id"]]
    revoked.status, revoked.revoked_at, revoked.revoke_reason = "revoked", "2026-01-01T00:00:00Z", "lost"
    device_ids = [persona["device"]["device_id"], other["device"]["device_id"]]

    def state():
        return [
            (vault._devices[i].status, vault._devices[i].revoked_at, vault._devices[i].revoke_reason)
            for i in device_ids
        ]

    before = state()
    seed_unopenable_personal_vault(fake_cloud)

    assert state() == before
    assert vault._identities[user_id]["identity_id"] == mine["identity_id"]
    answer = signed_call(fake_cloud, other, "GET", "/api/v1/vaults")
    assert answer.status_code == 200, answer.text
