"""Journey helpers for vault custody of the Memory Sync and config sync keys.

* :func:`setup_vault` runs ``servonaut vault setup`` in a child home (the recipe
  the Vault journeys share), so the account has a vault identity, a device and
  a recovery key before a journey enrols Memory Sync in it.
* :func:`seed_incoming_share` stores a teammate's memory for a server, shared
  with the scenario account: the data key is sealed to the account's Memory
  Sync public key inside a team grant, as the teammate's client would do.

The fake's own fixtures (``fake_cloud.memory.seed_vault_custody_key``,
``fake_cloud.configs.seed_vault_snapshot``) are the other half.
"""

from __future__ import annotations

import base64
import json
from typing import Any, Callable, Mapping, Optional


def setup_vault(journey: Any, home: Any, servonaut_cmd: list[str]) -> tuple[Any, str]:
    """Set up the vault in *home* with a throwaway device key and a null keyring.

    Returns the finished ``vault setup`` process and the recovery key it showed
    (answering the two confirmation prompts). The journey's child environment
    keeps the test custody for every later child of the same journey.
    """
    from e2e.journeys.vault.test_cli_vault import (
        _assert_only_getpass_tty_access,
        _configure_test_custody,
        _setup_with_recovery_confirmation,
    )

    _configure_test_custody(journey)
    setup, recovery_key = _setup_with_recovery_confirmation(journey, home, servonaut_cmd)
    assert setup.returncode == 0, setup.text
    _assert_only_getpass_tty_access(journey)
    return setup, recovery_key


async def open_config_snapshots(t: Any) -> None:
    """Open SnapshotManagerScreen via Account -> Manage config snapshots."""
    await t.nav("nav_login")
    await t.wait_for_screen("LoginScreen")
    await t.wait_until(
        lambda: t.on_screen("#btn_login_sync_config").display,
        desc="config snapshots link",
    )
    await t.click("#btn_login_sync_config")
    await t.wait_for_screen("SnapshotManagerScreen")


def seed_incoming_share(
    fake_cloud: Any,
    *,
    team_slug: str,
    from_user_id: int,
    instance_id: str,
    module: str,
    observed: Mapping[str, Any],
    to_user_id: Optional[int] = None,
    teammate_public_key_b64: Optional[str] = None,
    payload: Optional[Mapping[str, Any]] = None,
    teammate_name: str = "Teammate",
) -> dict[str, str]:
    """A teammate's memory for *instance_id*, readable by the account through a grant.

    The account must already have a Memory Sync key on the fake (enrolled, or
    ``seed_vault_custody_key``). The teammate is added to *team_slug* with a
    generated key unless *teammate_public_key_b64* is given. *payload* adds
    keys to the sealed record next to ``observed`` (``{"findings": [...]}`` for
    a ``findings`` module, ``{"content": "..."}`` for ``annotations``), so a
    journey can share authored text as well as probe results. *teammate_name*
    is the name the service gives the teammate (``shared_by`` on the copies
    route). Returns the envelope id and the teammate's public key.
    """
    import nacl.public

    from servonaut.services.memory.crypto import encrypt_envelope

    memory = fake_cloud.memory
    recipient_id = to_user_id if to_user_id is not None else fake_cloud.entitlements()["user_id"]
    recipient_key = memory.enrolled_key(recipient_id)
    if recipient_key is None:
        raise ValueError("enrol or seed the account's Memory Sync key before sharing memory with it")
    if teammate_public_key_b64 is None:
        teammate_public_key_b64 = base64.b64encode(bytes(nacl.public.PrivateKey.generate().public_key)).decode()
    memory.add_team_member(team_slug, from_user_id, teammate_public_key_b64, name=teammate_name)

    record = {"module": module, "instance_id": instance_id, "observed": dict(observed), **dict(payload or {})}
    plaintext = json.dumps(record).encode()
    envelope = encrypt_envelope(
        plaintext,
        self_public_key=base64.b64decode(teammate_public_key_b64),
        self_user_id=from_user_id,
        additional_recipients=[(recipient_id, base64.b64decode(recipient_key["public_key"]))],
    ).to_dict()
    recipient_wrap = next(w for w in envelope["dek_wraps"] if w["recipient_user_id"] == recipient_id)
    envelope["dek_wraps"] = [w for w in envelope["dek_wraps"] if w["recipient_user_id"] != recipient_id]
    envelope_id = memory.seed_shared_envelope(
        team_slug, from_user_id, instance_id, module, envelope, recipient_wrap,
    )
    return {"envelope_id": envelope_id, "teammate_public_key": teammate_public_key_b64}


def team_memory_list_path(team_slug: str) -> str:
    """The route a team's list of shared servers is read from.

    Pass it to ``fake_cloud.hold(path)`` to keep that answer waiting until
    ``fake_cloud.release(path)``, so a journey decides when the team route
    answers.
    """
    return f"/api/v1/teams/{team_slug}/memory"


# ---------------------------------------------------------------------------
# Contract-test helpers: a personal vault in the fake and signed HTTP calls
# ---------------------------------------------------------------------------


def seed_personal_vault(fake_cloud: Any, user_id: Optional[int] = None) -> dict[str, Any]:
    """A grantable identity with a device and an empty personal vault, inside the fake.

    Returns the persona (device keys for :func:`signed_call`) and the vault id.
    The vault is not a client-verifiable chain: it serves the fake's own
    item rules, not a client reading it back.
    """
    import uuid

    uid = user_id if user_id is not None else fake_cloud.entitlements()["user_id"]
    vault = fake_cloud.vault
    persona = vault.seed_identity(uid)
    vault_id = str(uuid.uuid4())
    vault._vaults[vault_id] = vault._new_vault(vault_id, "personal", f"user:{uid}", uid, None, [uid])
    vault._items[vault_id], vault._exposures[vault_id] = {}, []
    return {"persona": persona, "vault_id": vault_id, "user_id": uid}


def put_key_item(
    fake_cloud: Any, personal: Mapping[str, Any], item_type: str, fingerprint: str,
    *, item_id: Optional[str] = None, **changes: Any,
) -> tuple[int, dict[str, Any]]:
    """PUT an app-key item into the personal vault (state-level, as the route does)."""
    import os
    import uuid

    body = {
        "type": item_type, "public_fingerprint": fingerprint, "expected_revision": 0,
        "nonce": base64.b64encode(os.urandom(24)).decode(),
        "ciphertext": base64.b64encode(os.urandom(48)).decode(),
        **changes,
    }
    return fake_cloud.vault.put_item(
        personal["vault_id"], item_id or str(uuid.uuid4()), body, personal["user_id"],
    )


def _keep_identity(vault: Any, uid: int) -> Callable[[], None]:
    """Remember what the account's identity holds now; the answer puts it back.

    Retiring the throwaway identity would otherwise revoke the account's own
    devices and drop its grants and keys with it.
    """
    identity = vault._identities.get(uid)
    held = [(store, store[uid]) for store in (vault._recovery_wraps, vault._fixture_keys) if uid in store]
    devices = [
        (device, device.status, device.revoked_at, device.revoke_reason)
        for device in vault._devices.values() if device.user_id == uid
    ]
    grants = [(row, row["grants"][uid]) for row in vault._vaults.values() if uid in row["grants"]]

    def restore() -> None:
        vault._identities[uid] = identity
        for store, value in held:
            store[uid] = value
        for device, status, revoked_at, reason in devices:
            device.status, device.revoked_at, device.revoke_reason = status, revoked_at, reason
        for row, grant in grants:
            row["grants"][uid] = grant

    return restore


def seed_unopenable_personal_vault(
    fake_cloud: Any, user_id: Optional[int] = None, *, current_identity: bool = True,
    recovery_key: bool = False, memory_key: bool = True, config_snapshots: int = 1,
    passphrase_snapshots: int = 1, servers: tuple[tuple[str, str], ...] = (("custom", "custom-web-1"),),
) -> dict[str, Any]:
    """A personal vault whose identity was reset, so nothing can open it any more.

    Version 1 is signed by the earlier identity and there is no grant. The
    vault holds an SSH key bound to *servers* with an open exposure, plus the
    Memory Sync and config sync keys with a snapshot sealed under the latter.
    Item contents are random bytes: nobody can open them anyway.

    With *current_identity* the account keeps its identity, or gets one (its
    keys are returned as ``persona``). Without it the account has none, and a
    client sets one up as on a new computer.
    """
    import os
    import uuid

    from nacl.public import PrivateKey
    from nacl.signing import SigningKey

    from servonaut.services.vault.crypto import record_hash, version_message

    uid = user_id if user_id is not None else fake_cloud.entitlements()["user_id"]
    vault = fake_cloud.vault
    kept = vault._identities.get(uid)
    restore_kept = _keep_identity(vault, uid)

    def random_b64(size: int) -> str:
        return base64.b64encode(os.urandom(size)).decode()

    # The earlier identity creates the vault, then is left behind.
    earlier = vault.seed_identity(uid, name="old laptop")
    old_id = earlier["identity"]["identity_id"]
    signing = SigningKey(base64.b64decode(earlier["identity_signing_key"]))
    vault_id = str(uuid.uuid4())
    row = vault._new_vault(vault_id, "personal", f"user:{uid}", uid, None, [uid])
    public_key = bytes(PrivateKey.generate().public_key)
    message = version_message(vault_id, row["scope"], 1, public_key, bytes(32), old_id)
    signature = signing.sign(message).signature
    row["versions"] = [{
        "version": 1, "public_key": base64.b64encode(public_key).decode(),
        "prev_hash": base64.b64encode(bytes(32)).decode(),
        "record_hash": base64.b64encode(record_hash(message, signature)).decode(),
        "creator_identity_id": old_id, "signature": base64.b64encode(signature).decode(),
        "created_at": row["created_at"], "retired_at": None,
    }]
    vault._vaults[vault_id] = row
    vault._items[vault_id], vault._exposures[vault_id] = {}, []

    def add_item(item_type: str, fingerprint: str) -> str:
        item_id = str(uuid.uuid4())
        status, answer = put_key_item(
            fake_cloud, {"vault_id": vault_id, "user_id": uid}, item_type, fingerprint, item_id=item_id,
            key_version=1, author_identity_id=old_id, wrapped_item_key=random_b64(80),
            content_signature=random_b64(64),
        )
        assert status == 201, answer
        return item_id

    ssh_fingerprint = "SHA256:" + random_b64(32).rstrip("=")
    seeded: dict[str, Any] = {"vault_id": vault_id, "user_id": uid, "earlier_identity_id": old_id,
                              "ssh_fingerprint": ssh_fingerprint}
    seeded["ssh_item_id"] = add_item("ssh_key", ssh_fingerprint)
    if memory_key:
        seeded["memory_fingerprint"] = fake_cloud.memory.seed_vault_custody_key(uid)["fingerprint"]
        add_item("memory_key", seeded["memory_fingerprint"])
    if config_snapshots:
        seeded["config_key_id"] = os.urandom(32).hex()
        add_item("config_sync_key", seeded["config_key_id"])
        for _ in range(config_snapshots):
            fake_cloud.configs.seed_vault_snapshot(seeded["config_key_id"])
    for _ in range(passphrase_snapshots):
        fake_cloud.configs.seed_passphrase_snapshot()
    for provider, instance_id in servers:
        vault._bindings[(provider, instance_id)] = {
            "vault_id": vault_id, "vault_item_id": seeded["ssh_item_id"], "hostname": "web-1.example.test",
            "port": 22, "login_user": "deploy", "public_fingerprint": ssh_fingerprint, "host_keys": [],
            "binder_identity_id": old_id, "binding_revision": 1, "signature": random_b64(64),
            "target": f"instance:{provider}:{instance_id}", "source": "servonaut_vault", "valid": True,
            "updated_at": row["created_at"],
        }
    vault.open_exposure(vault_id, seeded["ssh_item_id"], public_fingerprint=ssh_fingerprint)
    if recovery_key:
        vault.record_recovery_key(vault_id)

    vault._drop_identity(uid)
    if kept is not None:
        restore_kept()
        vault._rename_in_rosters(uid, kept)
    elif current_identity:
        seeded["persona"] = vault.seed_identity(uid)
        vault._rename_in_rosters(uid, seeded["persona"]["identity"])
    return seeded


def signed_call(
    fake_cloud: Any, persona: Optional[Mapping[str, Any]], method: str, path: str,
    body: Optional[Mapping[str, Any]] = None, *, query: Optional[Mapping[str, str]] = None,
) -> Any:
    """One bearer request to the fake, device-signed with *persona* (None = unsigned)."""
    import os
    import time

    import httpx
    from nacl.signing import SigningKey

    from servonaut.services.vault.crypto import request_message

    raw = b"" if body is None else json.dumps(body, separators=(",", ":")).encode()
    access, _ = fake_cloud.tokens()
    headers = {"Authorization": f"Bearer {access}", "Content-Type": "application/json"}
    target = path
    if query:
        target = f"{path}?{httpx.QueryParams(query)}"
    if persona is not None:
        nonce, moment = os.urandom(16), int(time.time())
        device = persona["device"]["device_id"]
        signature = SigningKey(base64.b64decode(persona["device_signing_key"])).sign(
            request_message(method, target, moment, nonce, device, raw)
        ).signature
        headers.update({
            "X-Servonaut-Device": device, "X-Servonaut-Timestamp": str(moment),
            "X-Servonaut-Nonce": base64.b64encode(nonce).decode(),
            "X-Servonaut-Signature": base64.b64encode(signature).decode(),
        })
    with httpx.Client(base_url=fake_cloud.url, verify=False, timeout=10) as client:
        return client.request(method, target, content=raw, headers=headers)


# ---------------------------------------------------------------------------
# Faults on the custody switch (``POST /keys/me/custody``)
# ---------------------------------------------------------------------------


class CustodySwitchFault:
    """Make the next custody switch fail, or kill the client that sends it.

    Installed in front of the fake's ``switch_custody``: the vault item write
    and every other call stay normal, so a journey can stop a move exactly
    between "item stored" and "service confirmed". ``refuse_once()`` answers
    the next switch with the service's 503 (nothing changes on the fake);
    ``kill_client_once(pid)`` SIGKILLs the process that sent it and answers
    503 to nobody. Later switches pass through to the real route.
    """

    def __init__(self, memory: Any) -> None:
        self._memory = memory
        self._real = memory.switch_custody
        self._next: Optional[tuple[str, Optional[int]]] = None
        self.calls = 0

    def install(self, monkeypatch: Any) -> "CustodySwitchFault":
        monkeypatch.setattr(self._memory, "switch_custody", self)
        return self

    def refuse_once(self) -> None:
        self._next = ("refuse", None)

    def kill_client_once(self, pid: int) -> None:
        self._next = ("kill", pid)

    def __call__(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        self.calls += 1
        action, self._next = self._next, None
        if action is None:
            return self._real(body)
        if action[0] == "kill":
            import os
            import signal

            os.kill(action[1], signal.SIGKILL)
        return 503, {"error": {
            "code": "feature_disabled",
            "message": "Vault custody for Memory Sync keys is not available yet.",
        }}
