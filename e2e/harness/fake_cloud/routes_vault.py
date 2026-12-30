"""Strict in-memory Team Vault and SSH-CA FakeCloud routes.

The fake deliberately verifies the cryptographic boundary which normally gets
lost in HTTP-only journeys: an authenticated account is not sufficient to
read, write, or issue a certificate.  A request must belong to an active
device and carry an unexpired, unique Ed25519 request signature.

It stores only opaque vault ciphertext and sealed keys.  The small control
surface is intentionally Python-only (``FakeCloud.vault``), so test personas
cannot be manufactured through an unguarded HTTP endpoint.

The SSH certificate authority signs real OpenSSH certificates and KRLs.
Generation 1 of a team's user CA is Ed25519; a rollover's next generation is
ECDSA P-256, so journeys cover a change of CA key type as well as of key.
Controls stand in for what the web UI does (start or complete a rollover,
request an enrolment job) and for another member's device
(``issue_member_certificate``).
"""

from __future__ import annotations

import base64
import copy
import datetime as dt
import hashlib
import hmac
import os
import re
import struct
import threading
import time
import uuid
from dataclasses import dataclass
from typing import Any, Callable, Optional

from aiohttp import web
from nacl.exceptions import BadSignatureError
from nacl.public import PrivateKey, PublicKey, SealedBox
from nacl.signing import SigningKey, VerifyKey
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    SSHCertificateBuilder,
    SSHCertificateType,
    load_ssh_public_key,
)

from e2e.harness.fake_cloud import routes_vault_newer
from e2e.harness.fake_cloud.routes_auth import bearer_ok, json_body, unauthorized
from e2e.harness.fake_cloud import routes_vault_discard
from e2e.harness.fake_cloud.routes_vault_discard import VaultRecovery
from e2e.harness.fake_cloud.state import ScenarioStore
from e2e.harness.fake_cloud.vault_wire import (
    KEY_BYTES,
    _approval_expiry,
    _b64,
    _decode,
    _digest,
    _error,
    _fingerprint,
    _lp,
    _now,
    _refusal,
    _uuid,
    _verify,
    json_dumps,
)

VAULT = "/api/v1/vault"
VAULTS = "/api/v1/vaults"
SIG_BYTES = 64
REQUEST_NONCE_BYTES = 16
DEVICE_NONCE_BYTES = 32
ITEM_NONCE_BYTES = 24
SEALED_KEY_BYTES = 80
RECOVERY_WRAP_BYTES = 110
MAX_SKEW_SECONDS = 300
TEAM_SLUG = "example-team"
TEAM_ID = "7c9e6679-7425-40de-944b-e07fc1f90ae7"
SERVER_ID = "c2a4e6f8-1b3d-4f5a-9c7e-0a2b4c6d8e1f"
# The account's ``/api/v1/teams`` row for that team, as its owner sees it
# (``FakeCloud.account.configure(teams=[TEAM_ROW])``).
TEAM_ROW = {"id": TEAM_ID, "slug": TEAM_SLUG, "name": "Example team", "role": "owner", "member_count": 2}
# The shared server the CA knows, when no inventory is wired in.
DEFAULT_SHARED_SERVER = {"id": SERVER_ID, "name": "server-1", "hostname": "server-1.example.test", "port": 22}

# SSH certificate authority.
CA_COMMENT = f"servonaut-team-{TEAM_ID[:4]}"
CA_LOGINS = ("deploy",)
# The fixture "other member" whose device a control issues certificates for.
MEMBER_USER_ID = 4243
ENROLLMENT_INFO = {"script_version": "1", "managed_dir": "/etc/ssh/servonaut",
                   "drop_in": "/etc/ssh/sshd_config.d/50-servonaut.conf"}
ENROLLMENT_TTL_SECONDS = 24 * 3600
HOST_CERT_TTL_SECONDS = 365 * 24 * 3600
KRL_EXPIRY_GRACE_SECONDS = 300
KRL_MAGIC = 0x5353484B524C0A00
MIN_CERT_TTL_SECONDS = 60
MAX_CERT_TTL_SECONDS = 57_600
MAX_AUTOMATION_TTL_SECONDS = 600
OPEN_ENROLLMENT = frozenset({"requested", "claimed"})
ENROLLMENT_KINDS = frozenset({"enroll", "refresh", "unenroll"})
DEFAULT_CA_POLICY = {
    "interactive_ttl_seconds": 28_800, "automation_ttl_seconds": 600,
    "max_ttl_seconds": 57_600, "require_member_mfa": False,
}
# How the service refuses switching certificates on and starting a rollover:
# "frozen" while it has paused that for teams it has not cleared, "busy" while
# another switch-on anywhere on the service holds its activation lock. See
# :meth:`VaultCloud.refuse_ca_activation`.
CA_ACTIVATION_REFUSALS = {
    "frozen": (409, "ssh_ca_enable_frozen", "Switching on SSH certificates is paused. Contact support."),
    "busy": (503, "ssh_ca_busy", "Another SSH CA activation is in progress. Try again shortly."),
}


# Item types that hold a Servonaut key: personal vault only, a fingerprint of
# their own format, at most two live items (active + next).
APP_KEY_TYPES = frozenset({"memory_key", "config_sync_key"})
APP_KEY_FINGERPRINT = re.compile(r"[0-9a-f]{64}")
APP_KEY_ITEMS_PER_TYPE = 2

OWN_BINDING_MISMATCH = "Personal instances can use an item of your personal vault or of a team vault you manage."


def _iso(moment: float) -> str:
    return dt.datetime.fromtimestamp(int(moment), tz=dt.timezone.utc).isoformat()


def _not_found() -> web.Response:
    return _error("not_found", "Not found", 404)


def _problem(field: str, message: str = "invalid value") -> web.Response:
    return _error("validation_failed", message, 422, field=field)


@dataclass
class _Device:
    user_id: int
    device_id: str
    name: str
    platform: str
    client: str
    sig_key: bytes
    enc_key: bytes
    status: str = "pending"
    activation_method: Optional[str] = None
    endorsed_by_device_id: Optional[str] = None
    commitment: Optional[bytes] = None
    registration_signature: Optional[bytes] = None
    approver_nonce: Optional[bytes] = None
    approver_device_id: Optional[str] = None
    device_nonce: Optional[bytes] = None
    sealed_bundle: Optional[bytes] = None
    endorsement_signature: Optional[bytes] = None
    ssh_public_key: Optional[str] = None
    created_at: str = ""
    activated_at: Optional[str] = None
    revoked_at: Optional[str] = None
    revoke_reason: Optional[str] = None
    last_seen_at: Optional[str] = None


class VaultCloud(VaultRecovery):
    """Thread-safe opaque Vault state with strict device authentication."""

    def __init__(
        self, user_id: Callable[[], int], *,
        shared_servers: Optional[Callable[[str], list[dict[str, Any]]]] = None,
        team_members: Optional[Callable[[str], Optional[list[dict[str, Any]]]]] = None,
    ) -> None:
        self._user_id = user_id
        # The team inventory (``AccountData.shared_servers``): where a CA host is.
        self._shared_servers = shared_servers or (
            lambda slug: [dict(DEFAULT_SHARED_SERVER)] if slug == TEAM_SLUG else []
        )
        # The active members of a managed team (``AccountData.team_members``),
        # or None for a team whose membership the fake does not keep.
        self._team_members = team_members or (lambda slug: None)
        self._lock = threading.RLock()
        # Cross-store lookups wired by FakeCloud (None = no guard): the custody
        # switch, and whether a key is still used by Memory Sync or config sync.
        self.custody_enabled: Callable[[], bool] = lambda: True
        self.memory_key_in_use: Optional[Callable[[int, str], bool]] = None
        self.config_key_in_use: Optional[Callable[[int, str], bool]] = None
        # What else a discarded vault takes with it: the Memory Sync key, config snapshots.
        self.retire_memory_key: Callable[[int, set[str]], bool] = lambda _user, _fingerprints: False
        self.drop_vault_snapshots: Callable[[set[str]], int] = lambda _key_ids: 0
        self.holds_memory_key: Callable[[int, set[str]], bool] = lambda _user, _fingerprints: False
        self.count_vault_snapshots: Callable[[set[str]], int] = lambda _key_ids: 0
        self.reset()

    def set_newer_format(self, vault_id: str, *, created: bool = False) -> None:
        """Control: the vault is now in the newer format; with *created* it was made in it."""
        with self._lock:
            self._newer[vault_id] = created

    def reset(self) -> None:
        with self._lock:
            self._names_last_holders = True
            self._refuses_identity_reset = False
            #: Vaults in the newer format: True where the vault was made in it.
            self._newer: dict[str, bool] = {}
            self._identities: dict[int, dict[str, Any]] = {}
            # Identities a user left behind with an identity reset (see ``retire_identity``).
            self._retired_identities: list[dict[str, Any]] = []
            # Approval answers still to be lost on the way (``lose_approval_answers``).
            self._lost_approvals = 0
            self._fixture_keys: dict[int, tuple[bytes, bytes]] = {}
            self._devices: dict[str, _Device] = {}
            self._recovery_wraps: dict[int, dict[str, Any]] = {}
            self._used_nonces: set[tuple[str, bytes]] = set()
            self._vaults: dict[str, dict[str, Any]] = {}
            self._items: dict[str, dict[str, dict[str, Any]]] = {}
            self._bindings: dict[tuple[str, str], dict[str, Any]] = {}
            self._exposures: dict[str, list[dict[str, Any]]] = {}
            self._ca: dict[str, dict[str, Any]] = {}
            # Per team: {"user": {generation: private key}, "host": private key}.
            self._ca_keys: dict[str, dict[str, Any]] = {}
            self._enrolments: dict[str, dict[str, Any]] = {}
            # Serials count from 1 per team; user and host certificates share them.
            self._serial = 0
            # How a new identity is confirmed: "auto" (confirmed at enrolment),
            # "email" (pending until the e-mailed link is opened) or "mfa"
            # (pending until the confirmation request, made with a fresh second factor).
            self.identity_confirmation = "auto"
            # A key of CA_ACTIVATION_REFUSALS, or None to switch certificates on as asked.
            self.ca_activation_refusal: Optional[str] = None
            # Vaults whose key becomes due for rotation when their next item write arrives.
            self._rotation_due_on_item_write: set[str] = set()
            # None models an old service (no ``capabilities`` field on vaults).
            self._capabilities: Optional[list[str]] = None
            # (vault_id, item_id) -> {"members": m, "servers": s} for other members' bindings.
            self._other_member_bindings: dict[tuple[str, str], dict[str, int]] = {}
            self._reset_recovery()

    def set_capabilities(self, capabilities: Optional[Any]) -> None:
        """Control: the optional feature strings the service announces on vaults.

        ``None`` (the default) models an old service: vault objects carry no
        ``capabilities`` field. Known strings are ``duplicate_item``,
        ``item_usage``, ``delete_refuses_bound`` and ``own_server_team_keys`` (a
        user's own server may use a key of a team vault they own or administer);
        others are passed through
        so a journey can check that clients ignore them.
        """
        with self._lock:
            self._capabilities = None if capabilities is None else [str(c) for c in capabilities]

    def _has(self, capability: str) -> bool:
        return capability in (self._capabilities or ())

    def bind_for_other_members(self, vault_id: str, item_id: str, *, members: int, servers: int) -> None:
        """Control: other members hold *servers* personal bindings to this item, in total."""
        with self._lock:
            self._other_member_bindings[(vault_id, item_id)] = {"members": int(members), "servers": int(servers)}

    def item_usage(self, vault_id: str, item_id: str) -> dict[str, Any]:
        """Where the item is bound: team servers, the caller's own instances, other members' counts."""
        with self._lock:
            empty = {"item_id": item_id, "team_servers": [], "own_instances": [],
                     "other_members": {"members": 0, "servers": 0}}
            item = self._items.get(vault_id, {}).get(item_id)
            if item is None or item.get("deleted_at"):
                return empty
            team = (self._vaults.get(vault_id) or {}).get("team") or {}
            team_servers = sorted(
                ({"server_id": str(server["id"]), "name": server.get("name")}
                 for server in self._shared_servers(str(team.get("slug") or ""))
                 if (binding := self._bindings.get(("team", str(server["id"]))))
                 and binding.get("vault_id") == vault_id and binding.get("vault_item_id") == item_id),
                key=lambda entry: str(entry["name"]),
            )
            own = [{"provider": provider, "instance_id": instance_id}
                   for (provider, instance_id), binding in self._bindings.items()
                   if provider != "team" and binding.get("vault_id") == vault_id
                   and binding.get("vault_item_id") == item_id]
            others = dict(self._other_member_bindings.get((vault_id, item_id), {"members": 0, "servers": 0}))
            return {"item_id": item_id, "team_servers": team_servers, "own_instances": own, "other_members": others}

    def usage_batch(self, vault_id: str, body: dict[str, Any], user_id: int) -> tuple[int, dict[str, Any]]:
        """``POST …/items/usage``: the usage of up to 500 items in one request."""
        with self._lock:
            vault = self._vaults.get(vault_id)
            if not self._has("item_usage") or vault is None or self._role(vault, user_id) is None:
                return _refusal(404, "not_found", "Not found")
            if self._role(vault, user_id) not in {"owner", "admin"}:
                return _refusal(403, "forbidden", "Only an owner or admin may review key usage")
            ids = body.get("item_ids")
            if (not isinstance(ids, list) or not 1 <= len(ids) <= 500 or len(set(map(str, ids))) != len(ids)
                    or any(_uuid(i) is None for i in ids)):
                return _refusal(422, "validation_failed", "Invalid value", field="item_ids")
            items = self._items.get(vault_id, {})
            known = [i for i in ids if i in items]
            return 200, {"data": [self.item_usage(vault_id, i) for i in known],
                         "meta": {"unknown_item_ids": [i for i in ids if i not in items]}}

    def own_binding_refusal(self, body: dict[str, Any], user_id: int) -> Optional[tuple[int, dict[str, Any]]]:
        """The refusal for an own-server binding whose vault or item may not be used, else None."""
        with self._lock:
            vault_id = str(body.get("vault_id"))
            vault = self._vaults.get(vault_id)
            item = self._items.get(vault_id, {}).get(str(body.get("vault_item_id")))
            allowed_vault = vault is not None and (
                (vault["kind"] == "personal" and vault["owner_user_id"] == user_id)
                or (vault["kind"] == "team" and self._has("own_server_team_keys")
                    and self._role(vault, user_id) in {"owner", "admin"})
            )
            if allowed_vault and item is not None and not item.get("deleted_at") and item.get("type") == "ssh_key":
                return None
            return _refusal(422, "item_mismatch", OWN_BINDING_MISMATCH)

    def _drop_own_server_bindings(self, vault_id: str, user_id: int) -> int:
        identity = self._identity(user_id)
        if identity is None:
            return 0
        doomed = [key for key, binding in self._bindings.items()
                  if key[0] != "team" and binding.get("vault_id") == vault_id
                  and binding.get("binder_identity_id") == identity["identity_id"]]
        for key in doomed:
            del self._bindings[key]
        return len(doomed)

    def set_member_role(self, vault_id: str, user_id: int, role: Optional[str]) -> int:
        """Control: set a user's role in a vault's own roster (None removes them).

        As on the service, a role below admin drops that user's personal
        bindings to the vault; returns how many. owner and admin drop nothing.
        """
        with self._lock:
            vault = self._vaults[vault_id]
            self._apply_role(vault, user_id, role)
            return 0 if role in {"owner", "admin"} else self._drop_own_server_bindings(vault_id, user_id)

    @staticmethod
    def _apply_role(vault: dict[str, Any], user_id: int, role: Optional[str]) -> None:
        for entry in vault["roster"]:
            if entry["user_id"] == user_id:
                if role is None:
                    entry["status"] = "removed"
                else:
                    entry["role"] = role
                    # Added back after a removal: their earlier grant applies again.
                    if entry.get("status") == "removed":
                        entry["status"] = "granted"

    def team_role_changed(self, slug: str, user_id: int, role: Optional[str]) -> int:
        """Hook for the team fake: a member's role changed (None: removed). Returns bindings dropped.

        Every change reaches the vault rosters; only a role below admin (or
        leaving) drops the member's personal bindings to the team's vaults.
        """
        dropped = 0
        with self._lock:
            for vault_id, vault in self._vaults.items():
                if vault["kind"] == "team" and (vault.get("team") or {}).get("slug") == slug:
                    self._apply_role(vault, user_id, role)
                    if role not in {"owner", "admin"}:
                        dropped += self._drop_own_server_bindings(vault_id, user_id)
        return dropped

    def refuse_ca_activation(self, kind: Optional[str]) -> None:
        """Control: refuse every CA switch-on and rollover start with *kind*.

        ``"frozen"`` answers 409 ``ssh_ca_enable_frozen`` and ``"busy"`` 503
        ``ssh_ca_busy`` (see :data:`CA_ACTIVATION_REFUSALS`); ``None`` lets
        them through again.
        """
        if kind is not None and kind not in CA_ACTIVATION_REFUSALS:
            raise ValueError(f"unknown CA activation refusal: {kind!r}")
        with self._lock:
            self.ca_activation_refusal = kind

    def require_rotation(self, vault_id: str, *, on_next_item_write: bool = False) -> None:
        """Control: make the vault's key due for rotation, as removing a member does.

        While it is due the service refuses item writes with 409
        ``vault_rotation_required`` until an owner or admin rotates the key.
        With *on_next_item_write* the key becomes due only when the vault's
        next item write arrives (a member removed while a client works), so
        that write is the one refused.
        """
        with self._lock:
            if vault_id not in self._vaults:
                raise ValueError(f"unknown vault: {vault_id}")
            if on_next_item_write:
                self._rotation_due_on_item_write.add(vault_id)
            else:
                self._mark_rotation_due(self._vaults[vault_id])

    def break_item_signature(self, vault_id: str, item_id: str) -> None:
        """Control: keep the item with a content signature that no identity made."""
        with self._lock:
            self._items[vault_id][item_id]["content_signature"] = _b64(b"\x01" * SIG_BYTES)

    @staticmethod
    def _mark_rotation_due(vault: dict[str, Any]) -> None:
        last = vault["rotation"].get("last_rotated_at")
        now = _now()
        vault["rotation"] = {"required": True, "required_since": now, "last_rotated_at": last,
                             "reasons": [{"reason": "member_removed", "subject_user_id": MEMBER_USER_ID, "at": now}]}

    def open_exposure(self, vault_id: str, item_id: str, *, public_fingerprint: str,
                      subject_name: str = "Former Member") -> str:
        """Control: record that a removed member had fetched this item's key."""
        with self._lock:
            exposure_id = str(uuid.uuid4())
            now = _now()
            item = self._items.get(vault_id, {}).get(item_id, {})
            self._exposures.setdefault(vault_id, []).append({
                "exposure_id": exposure_id, "item_id": item_id, "item_type": item.get("type", "ssh_key"),
                "public_fingerprint": public_fingerprint, "reason": "member_removed",
                "subject": {"user_id": MEMBER_USER_ID, "display_name": subject_name},
                "subject_fetched": True, "subject_last_fetched_at": now, "bound_servers": [],
                "opened_at": now, "resolved_at": None, "resolved_by_user_id": None,
                "resolution": None, "resolution_note": None,
            })
            return exposure_id

    # Controls are intentionally not routes. They provide generic, public-safe
    # fixture names and reveal only public/key-management data to journeys.
    def personas(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            return {
                str(user_id): copy.deepcopy(identity)
                for user_id, identity in self._identities.items()
            }

    def devices(self, user_id: Optional[int] = None) -> list[dict[str, Any]]:
        with self._lock:
            return [
                self._public_device(device, None)
                for device in self._devices.values()
                if user_id is None or device.user_id == user_id
            ]

    def seed_identity(self, user_id: int, *, name: str = "fixture device") -> dict[str, Any]:
        """Create a cryptographically real generic identity for API journeys.

        The signing material is returned only to the calling test fixture; it
        never crosses FakeCloud HTTP and is not logged.
        """
        with self._lock:
            sig = SigningKey.generate()
            enc = PrivateKey.generate()
            identity_id = str(uuid.uuid4())
            sig_pk, enc_pk = bytes(sig.verify_key), bytes(enc.public_key)
            fingerprint = _digest("svn-vi-fp-v1", sig_pk, enc_pk)
            self_sig = sig.sign(
                _lp("svn-vi-self-v1", identity_id, user_id, sig_pk, enc_pk)
            ).signature
            identity = {
                "identity_id": identity_id,
                "user_id": user_id,
                "sig_public_key": _b64(sig_pk),
                "enc_public_key": _b64(enc_pk),
                "fingerprint": fingerprint.hex(),
                "self_signature": _b64(self_sig),
                "alg": "svn-v1",
                "status": "active",
                "trust_status": "confirmed",
                "grantable": True,
                "confirmed_via": "fixture",
                "created_at": _now(),
            }
            self._identities[user_id] = identity
            self._fixture_keys[user_id] = (bytes(sig), bytes(enc))
            device_id = str(uuid.uuid4())
            device_sign = SigningKey.generate()
            device_enc = PrivateKey.generate()
            device = _Device(
                user_id, device_id, name, "linux", "cli", bytes(device_sign.verify_key),
                bytes(device_enc.public_key), status="active", activation_method="first_device",
                created_at=_now(), activated_at=_now(),
            )
            self._devices[device_id] = device
            return {
                "identity": copy.deepcopy(identity),
                "device": self._public_device(device, device_id),
                "identity_signing_key": _b64(bytes(sig)),
                "identity_encryption_key": _b64(bytes(enc)),
                "device_signing_key": _b64(bytes(device_sign)),
                "device_encryption_key": _b64(bytes(device_enc)),
            }

    def seed_team(self, owner_user_id: int, member_user_id: int) -> dict[str, Any]:
        """Create a small team vault only after both generic identities exist."""
        with self._lock:
            owner, member = self._identities.get(owner_user_id), self._identities.get(member_user_id)
            if owner is None or member is None:
                raise ValueError("seed identities before creating a fixture team")
            vault_id = str(uuid.uuid4())
            vault = self._new_vault(
                vault_id, "team", f"team:{TEAM_ID}", owner_user_id, TEAM_SLUG,
                [owner_user_id, member_user_id],
            )
            vault_key = os.urandom(KEY_BYTES)
            owner_seed, _ = self._fixture_keys[owner_user_id]
            owner_id = owner["identity_id"]
            version_message = _lp("svn-tv-version-v1", vault_id, vault["scope"], 1,
                                  bytes(PrivateKey(vault_key).public_key), b"\0" * KEY_BYTES, owner_id)
            version_signature = SigningKey(owner_seed).sign(version_message).signature
            vault["versions"] = [{
                "version": 1, "public_key": _b64(bytes(PrivateKey(vault_key).public_key)),
                "prev_hash": _b64(b"\0" * KEY_BYTES),
                "record_hash": _b64(_digest("svn-tv-version-hash-v1", version_message, version_signature)),
                "creator_identity_id": owner_id, "signature": _b64(version_signature),
                "created_at": _now(), "retired_at": None,
            }]
            for user_id, identity in ((owner_user_id, owner), (member_user_id, member)):
                recipient_key = _decode(identity["enc_public_key"], KEY_BYTES)
                assert recipient_key is not None
                sealed = SealedBox(PublicKey(recipient_key)).encrypt(vault_key)
                signature_message = _lp("svn-tv-grant-v1", vault_id, vault["scope"], 1,
                                        bytes(PrivateKey(vault_key).public_key), user_id, identity["identity_id"],
                                        _fingerprint(identity["fingerprint"]) or b"", hashlib.sha256(sealed).digest(), owner_id)
                grant_signature = SigningKey(owner_seed).sign(signature_message).signature
                vault["grants"][user_id] = {"grant_id": str(uuid.uuid4()), "version": 1,
                                              "sealed_private_key": _b64(sealed), "granter_identity_id": owner_id,
                                              "signature": _b64(grant_signature), "created_at": _now()}
            self._vaults[vault_id] = vault
            self._items[vault_id] = {}
            self._exposures[vault_id] = []
            return {"team_slug": TEAM_SLUG, "team_id": TEAM_ID, "vault_id": vault_id}

    def add_waiting_member(self, vault_id: str, user_id: int, *, approved_by: int) -> None:
        """Control: a member who was approved by *approved_by* and has no grant yet."""
        with self._lock:
            vault, identity = self._vaults[vault_id], self._identities[user_id]
            vault["roster"].append({
                "user_id": user_id, "email": f"user-{user_id}@example.test", "name": f"User {user_id}",
                "display_name": f"User {user_id}", "role": "member", "status": "awaiting_grant",
                "identity_id": identity["identity_id"], "fingerprint": identity["fingerprint"],
                "identity": self._public_identity(identity), "grant_status": "awaiting_grant", "joined_at": _now(),
            })
            vault.setdefault("approval_records", {})[user_id] = {
                "approved_by_user_id": approved_by, "approved_at": _now(), "via": "cli",
                "approver_identity_id": self._identities[approved_by]["identity_id"], "approval_signature": None,
            }

    def report_identity_compromised(self, user_id: int) -> None:
        """Control: the user's identity was reported; the team's vaults become due for a key change.

        The user keeps their grant and may still approve and grant access, as on
        the service.
        """
        with self._lock:
            identity = self._identities[user_id]
            identity.update({"trust_status": "compromised", "grantable": False})
            for vault in self._vaults.values():
                for entry in vault["roster"]:
                    if entry["user_id"] == user_id:
                        entry.update(status="identity_compromised", grant_status="identity_compromised",
                                     identity=self._public_identity(identity))
                if user_id in vault["grants"]:
                    self._mark_rotation_due(vault)

    def lose_identity(self, user_id: int) -> None:
        """Control: the user's identity is gone with its devices and grants; vaults stay."""
        with self._lock:
            identity = self._identities.pop(user_id)
            self._retired_identities.append({**identity, "status": "retired", "grantable": False})
            self._fixture_keys.pop(user_id, None)
            self._recovery_wraps.pop(user_id, None)
            for device_id in [key for key, device in self._devices.items() if device.user_id == user_id]:
                del self._devices[device_id]
            for vault in self._vaults.values():
                vault["grants"].pop(user_id, None)

    def grant_from(self, vault_id: str, granter_user_id: int, recipient_user_id: int) -> None:
        """Control: a seeded member gives another member the current vault key."""
        with self._lock:
            vault = self._vaults[vault_id]
            seed, encryption = self._fixture_keys[granter_user_id]
            held = vault["grants"][granter_user_id]
            vault_key = SealedBox(PrivateKey(encryption)).decrypt(base64.b64decode(held["sealed_private_key"]))
            granter, recipient = self._identities[granter_user_id], self._identities[recipient_user_id]
            recipient_key = _decode(recipient["enc_public_key"], KEY_BYTES)
            assert recipient_key is not None
            sealed = SealedBox(PublicKey(recipient_key)).encrypt(vault_key)
            message = _lp("svn-tv-grant-v1", vault_id, vault["scope"], vault["current_version"],
                          bytes(PrivateKey(vault_key).public_key), recipient_user_id, recipient["identity_id"],
                          _fingerprint(recipient["fingerprint"]) or b"", hashlib.sha256(sealed).digest(),
                          granter["identity_id"])
            vault["grants"][recipient_user_id] = {
                "grant_id": str(uuid.uuid4()), "version": vault["current_version"], "sealed_private_key": _b64(sealed),
                "granter_identity_id": granter["identity_id"],
                "signature": _b64(SigningKey(seed).sign(message).signature), "created_at": _now()}
            for entry in vault["roster"]:
                if entry["user_id"] == recipient_user_id:
                    entry.update(status="granted", grant_status="granted", identity=self._public_identity(recipient),
                                 identity_id=recipient["identity_id"], fingerprint=recipient["fingerprint"])
    def lose_approval_answers(self, count: int = 1) -> None:
        """Control: drop the connection instead of answering the next approvals read."""
        with self._lock:
            self._lost_approvals = count

    def take_lost_approval(self) -> bool:
        with self._lock:
            lost, self._lost_approvals = self._lost_approvals > 0, max(0, self._lost_approvals - 1)
            return lost

    def revoke_device(self, device_id: str) -> None:
        """Control: the device is removed from another computer."""
        with self._lock:
            self._devices[device_id].status = "revoked"

    def retire_identity(self, user_id: int, *, reported: bool = False) -> str:
        """Control: the user's identity is reset, so a fresh ``vault setup`` creates a replacement.

        With *reported* the identity is given up as lost or stolen, and its
        recovery keys stay, as the real service keeps those older than the report.

        The identity moves to the retired list; the user's devices, recovery
        wrap and grants (in every vault) go with it. What the retired identity
        already signed stays on the vaults (versions, grants it made, items it
        wrote), and a vault response still names it where it is referenced.
        Returns the retired identity's id.

        The real service confirms a reset by e-mail before it takes effect;
        the fake applies it at once, which is the only simplification here.
        A vault creator's own roster entry is static, so it is retired only
        where the team's membership is kept, which then names the person anew.
        """
        with self._lock:
            identity = self._identities.get(user_id)
            if identity is None:
                raise KeyError(user_id)
            for vault in self._vaults.values():
                if not any(entry["user_id"] == user_id for entry in vault["roster"]):
                    continue
                members = self._team_members(str((vault.get("team") or {}).get("slug", ""))) or []
                if not any(int(member["user_id"]) == user_id for member in members):
                    raise ValueError(f"user {user_id} has a static roster entry that would keep the old identity")
                vault["roster"] = [entry for entry in vault["roster"] if entry["user_id"] != user_id]
            report = {"trust_status": "compromised", "compromised_at": _now()} if reported else {}
            self._retired_identities.append({**identity, "status": "retired", "grantable": False, **report})
            del self._identities[user_id]
            self._fixture_keys.pop(user_id, None)
            self._recovery_wraps.pop(user_id, None)
            for device_id in [key for key, device in self._devices.items() if device.user_id == user_id]:
                del self._devices[device_id]
            for vault in self._vaults.values():
                vault["grants"].pop(user_id, None)
            return str(identity["identity_id"])

    def _identity(self, user_id: int) -> Optional[dict[str, Any]]:
        return self._identities.get(user_id)

    def _public_identity(self, identity: dict[str, Any]) -> dict[str, Any]:
        return copy.deepcopy(identity)

    def _public_device(self, device: _Device, current: Optional[str]) -> dict[str, Any]:
        return {
            "device_id": device.device_id, "name": device.name, "platform": device.platform,
            "client": device.client, "device_sig_public_key": _b64(device.sig_key),
            "device_enc_public_key": _b64(device.enc_key), "status": device.status,
            "activation_method": device.activation_method,
            "endorsed_by_device_id": device.endorsed_by_device_id,
            "ssh_public_key": device.ssh_public_key,
            "ssh_key_fingerprint": self._ssh_fingerprint(device.ssh_public_key),
            "created_at": device.created_at, "activated_at": device.activated_at,
            "last_seen_at": device.last_seen_at, "revoked_at": device.revoked_at,
            "revoke_reason": device.revoke_reason, "is_current": current == device.device_id,
        }

    @staticmethod
    def _ssh_fingerprint(public_key: Optional[str]) -> Optional[str]:
        if public_key is None:
            return None
        try:
            encoded = public_key.split(" ", 2)[1]
            blob = base64.b64decode(encoded, validate=True)
        except (IndexError, ValueError, TypeError):
            return None
        return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")

    def _new_vault(
        self, vault_id: str, kind: str, scope: str, owner_user_id: int, team_slug: Optional[str],
        members: list[int],
    ) -> dict[str, Any]:
        roster = []
        for user_id in members:
            identity = self._identities[user_id]
            roster.append({
                "user_id": user_id, "email": f"user-{user_id}@example.test", "name": f"User {user_id}",
                "role": "owner" if user_id == owner_user_id else "member", "status": "granted",
                "identity_id": identity["identity_id"], "fingerprint": identity["fingerprint"],
                "identity": self._public_identity(identity), "grant_status": "granted", "joined_at": _now(),
            })
        return {
            "vault_id": vault_id, "kind": kind, "scope": scope,
            "team": None if team_slug is None else {"id": TEAM_ID, "slug": team_slug, "name": "Example team"},
            "owner_user_id": owner_user_id if kind == "personal" else None,
            "name": "Personal vault" if kind == "personal" else "Team vault", "grant_policy": "auto",
            "current_version": 1, "versions": [], "roster": roster, "grants": {},
            "rotation": {"required": False, "required_since": None, "reasons": [], "last_rotated_at": None},
            "created_at": _now(), "updated_at": _now(),
        }

    # ------------------------------------------------------------------
    # Device request signature verifier
    # ------------------------------------------------------------------

    def authenticate(
        self, request: web.Request, *, allow_pending: bool = False, unsigned: bool = False
    ) -> tuple[Optional[_Device], Optional[web.Response]]:
        if unsigned:
            return None, None
        device_id = request.headers.get("X-Servonaut-Device")
        timestamp = request.headers.get("X-Servonaut-Timestamp")
        nonce = _decode(request.headers.get("X-Servonaut-Nonce"), REQUEST_NONCE_BYTES)
        signature = _decode(request.headers.get("X-Servonaut-Signature"), SIG_BYTES)
        if not all((device_id, timestamp, nonce, signature)):
            return None, _error("device_signature_required", "A signed device request is required", 403)
        try:
            moment = int(timestamp)
        except (TypeError, ValueError):
            return None, _error("device_signature_expired", "Invalid signature timestamp", 403)
        if abs(time.time() - moment) > MAX_SKEW_SECONDS:
            return None, _error("device_signature_expired", "Device clock is outside the allowed skew", 403,
                                server_time=int(time.time()))
        with self._lock:
            device = self._devices.get(device_id)
            if device is None or device.user_id != self._user_id():
                return None, _error("device_not_owned", "Device is not available for this account", 403)
            if device.status != "active" and not (allow_pending and device.status == "pending"):
                return None, _error("device_not_active", "Device is not active for this operation", 403,
                                    status=device.status)
            raw = bytes(request._read_bytes or b"")
            message = _lp(
                "svn-req-v1", request.method, request.raw_path, moment, nonce, device_id,
                hashlib.sha256(raw).digest(),
            )
            try:
                VerifyKey(device.sig_key).verify(message, signature)
            except BadSignatureError:
                return None, _error("device_signature_invalid", "Device signature did not verify", 403)
            nonce_key = (device_id, nonce)
            if nonce_key in self._used_nonces:
                return None, _error("device_signature_replayed", "Device signature nonce was already used", 403)
            self._used_nonces.add(nonce_key)
            device.last_seen_at = _now()
            if device.status == "active" and not request.path.endswith("/devices/me/approval"):
                # The approval is handed out until the device signs something else.
                device.sealed_bundle = device.endorsement_signature = None
            return device, None

    def authenticate_bootstrap(
        self, request: web.Request, *, device_id: object, signing_key: object
    ) -> Optional[web.Response]:
        """Verify a first-device request before the device exists server-side.

        Bootstrap is not a signature exception: the submitted device public key
        verifies the same request envelope that active devices use.  The route
        caller supplies fields from the already parsed JSON document, keeping
        the device id bound to both the body and signed headers.
        """
        parsed_id = _uuid(device_id)
        public_key = _decode(signing_key, KEY_BYTES)
        header_id = request.headers.get("X-Servonaut-Device")
        timestamp = request.headers.get("X-Servonaut-Timestamp")
        nonce = _decode(request.headers.get("X-Servonaut-Nonce"), REQUEST_NONCE_BYTES)
        signature = _decode(request.headers.get("X-Servonaut-Signature"), SIG_BYTES)
        if not all((parsed_id, public_key, header_id, timestamp, nonce, signature)):
            return _error("device_signature_required", "A signed device request is required", 403)
        if header_id != parsed_id:
            return _error("device_signature_invalid", "Request device does not match the enrolled device", 403)
        try:
            moment = int(timestamp)
        except (TypeError, ValueError):
            return _error("device_signature_expired", "Invalid signature timestamp", 403)
        if abs(time.time() - moment) > MAX_SKEW_SECONDS:
            return _error("device_signature_expired", "Device clock is outside the allowed skew", 403,
                          server_time=int(time.time()))
        raw = bytes(request._read_bytes or b"")
        message = _lp(
            "svn-req-v1", request.method, request.raw_path, moment, nonce, parsed_id,
            hashlib.sha256(raw).digest(),
        )
        if not _verify(public_key, message, signature):
            return _error("device_signature_invalid", "Device signature did not verify", 403)
        nonce_key = (parsed_id, nonce)
        with self._lock:
            if nonce_key in self._used_nonces:
                return _error("device_signature_replayed", "Device signature nonce was already used", 403)
            self._used_nonces.add(nonce_key)
        return None

    # ------------------------------------------------------------------
    # Vault state operations
    # ------------------------------------------------------------------

    def identity_payload(self, current_device: Optional[str] = None) -> dict[str, Any]:
        with self._lock:
            user_id = self._user_id()
            identity = self._identity(user_id)
            devices = [self._public_device(d, current_device) for d in self._devices.values() if d.user_id == user_id]
            wrap = self._recovery_wraps.get(user_id)
            return {
                "identity": self._public_identity(identity) if identity else None,
                "pending_reset": self.pending_reset(user_id), "previous_identities": [], "devices": devices,
                "recovery_wrap": {"present": wrap is not None, "created_at": wrap["created_at"] if wrap else None,
                                  "last_fetched_at": wrap.get("last_fetched_at") if wrap else None},
                "settings": {"request_signature_skew_seconds": MAX_SKEW_SECONDS,
                             "device_approval_ttl_seconds": 900, "poll_after_seconds": 300},
                "mfa": None,
                **({"last_holder_vaults": self._last_holder_vaults(user_id)} if self._names_last_holders else {}),
            }

    def name_last_holders(self, named: bool) -> None:
        """Control: whether the identity status names the team vaults only this person can open."""
        with self._lock:
            self._names_last_holders = named

    def refuse_identity_reset(self, refuse: bool) -> None:
        """Control: refuse reset requests as rate limited."""
        with self._lock:
            self._refuses_identity_reset = refuse

    def _last_holder_vaults(self, user_id: int) -> list[dict[str, Any]]:
        return [
            {"vault_id": vault_id, "name": vault["name"], "team_slug": vault["team"]["slug"],
             "others_reported": False}
            for vault_id, vault in self._vaults.items()
            if vault["kind"] == "team" and set(vault["grants"]) == {user_id} and not self._escrow_ids(vault_id)
        ]

    def _parsed_enrollment(
        self, user_id: int, body: dict[str, Any],
    ) -> tuple[Optional[tuple[dict[str, Any], _Device, bytes]], Optional[tuple[int, dict[str, Any]]]]:
        """``(identity, device, recovery blob)`` from an enrolment body, or the refusal."""
        identity_body, device_body, recovery = body.get("identity"), body.get("device"), body.get("recovery_wrap")
        if not isinstance(identity_body, dict) or not isinstance(device_body, dict) or not isinstance(recovery, dict):
            return None, (422, {"error": {"code": "validation_failed", "message": "identity, device and recovery_wrap are required"}})
        identity_id, device_id = _uuid(identity_body.get("identity_id")), _uuid(device_body.get("device_id"))
        sig_pk, enc_pk = _decode(identity_body.get("sig_public_key"), KEY_BYTES), _decode(identity_body.get("enc_public_key"), KEY_BYTES)
        self_sig = _decode(identity_body.get("self_signature"), SIG_BYTES)
        device_sig = _decode(device_body.get("device_sig_public_key"), KEY_BYTES)
        device_enc = _decode(device_body.get("device_enc_public_key"), KEY_BYTES)
        registration = _decode(device_body.get("registration_signature"), SIG_BYTES)
        endorsement = _decode(device_body.get("endorsement_signature"), SIG_BYTES)
        blob = _decode(recovery.get("blob"), RECOVERY_WRAP_BYTES)
        if not all((identity_id, device_id, sig_pk, enc_pk, self_sig, device_sig, device_enc, registration, endorsement, blob)):
            return None, (422, {"error": {"code": "validation_failed", "message": "Invalid identity enrolment shape"}})
        try:
            VerifyKey(sig_pk).verify(_lp("svn-vi-self-v1", identity_id, user_id, sig_pk, enc_pk), self_sig)
            VerifyKey(device_sig).verify(_lp("svn-dev-reg-v1", device_id, user_id, device_sig, device_enc, b"\0" * 32), registration)
            VerifyKey(sig_pk).verify(_lp("svn-dev-endorse-v1", identity_id, user_id, device_id, device_sig, device_enc), endorsement)
        except BadSignatureError:
            return None, (422, {"error": {"code": "invalid_signature", "message": "Identity enrolment signature did not verify"}})
        fingerprint = _digest("svn-vi-fp-v1", sig_pk, enc_pk)
        identity = {"identity_id": identity_id, "user_id": user_id, "sig_public_key": _b64(sig_pk),
                    "enc_public_key": _b64(enc_pk), "fingerprint": fingerprint.hex(),
                    "self_signature": _b64(self_sig), "alg": "svn-v1", "status": "active", "created_at": _now()}
        device = _Device(user_id, device_id, str(device_body.get("name") or "device"),
                         str(device_body.get("platform") or "other"), str(device_body.get("client") or "cli"),
                         device_sig, device_enc, status="active", activation_method="first_device",
                         created_at=_now(), activated_at=_now())
        return (identity, device, blob), None

    def enrol_identity(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        with self._lock:
            user_id = self._user_id()
            if self._identity(user_id) is not None:
                return 409, {"error": {"code": "identity_exists", "message": "An identity already exists"}}
            parsed, failure = self._parsed_enrollment(user_id, body)
            if failure is not None:
                return failure
            identity, device, blob = parsed
            confirmed = self.identity_confirmation == "auto"
            identity.update({"trust_status": "confirmed" if confirmed else "pending_confirmation",
                             "grantable": confirmed, "confirmed_via": "fixture" if confirmed else None})
            self._identities[user_id], self._devices[device.device_id] = identity, device
            self._recovery_wraps[user_id] = {"blob": blob, "created_at": _now(), "last_fetched_at": None}
            confirmation = {"state": "confirmed", "expires_at": None} if confirmed else self._link_sent("pending_confirmation")
            return 201, {"identity": self._public_identity(identity), "device": self._public_device(device, device.device_id),
                         "confirmation": confirmation}

    @staticmethod
    def _link_sent(state: str) -> dict[str, Any]:
        expires = dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=24)
        return {"state": state, "expires_at": expires.isoformat()}

    def require_confirmation(self, user_id: int) -> None:
        """Control: put an existing identity back to waiting for confirmation."""
        with self._lock:
            identity = self._identity(user_id)
            if identity is None:
                raise KeyError(user_id)
            identity.update({"trust_status": "pending_confirmation", "grantable": False, "confirmed_via": None})

    def confirm_identity(self, user_id: int, *, via: str = "email") -> None:
        """Control: the user opened the e-mailed link (or confirmed with MFA).

        With a reset waiting, the link confirms the reset.
        """
        with self._lock:
            if user_id in self._pending_resets:
                self.confirm_reset(user_id)
                return
            identity = self._identity(user_id)
            if identity is None:
                raise KeyError(user_id)
            identity.update({"trust_status": "confirmed", "grantable": True, "confirmed_via": via})

    def request_confirmation(self, user_id: int) -> tuple[int, dict[str, Any]]:
        """``POST …/identity/me/confirmation``: confirm with fresh MFA, else e-mail a new link."""
        with self._lock:
            identity = self._identity(user_id)
            if identity is None:
                return 409, {"error": {"code": "no_identity", "message": "No active identity"}}
            if identity.get("trust_status") == "compromised":
                return 409, {"error": {"code": "identity_compromised", "message": "Identity is compromised"}}
            if identity.get("trust_status") != "confirmed" and self.identity_confirmation in {"mfa", "auto"}:
                identity.update({"trust_status": "confirmed", "grantable": True, "confirmed_via": "mfa"})
            if identity.get("trust_status") == "confirmed":
                return 200, {"identity": self._public_identity(identity), "confirmation": {"state": "confirmed", "expires_at": None}}
            return 200, {"identity": self._public_identity(identity), "confirmation": self._link_sent("email_sent")}

    def register_device(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        with self._lock:
            user_id = self._user_id()
            identity = self._identity(user_id)
            if identity is None:
                return 409, {"error": {"code": "no_identity", "message": "Enrol an identity first"}}
            device_id = _uuid(body.get("device_id"))
            sig_pk, enc_pk = _decode(body.get("device_sig_public_key"), KEY_BYTES), _decode(body.get("device_enc_public_key"), KEY_BYTES)
            commitment, registration = _decode(body.get("commitment"), KEY_BYTES), _decode(body.get("registration_signature"), SIG_BYTES)
            if not all((device_id, sig_pk, enc_pk, commitment, registration)) or device_id in self._devices:
                return 422, {"error": {"code": "validation_failed", "message": "Invalid device registration"}}
            try:
                VerifyKey(sig_pk).verify(_lp("svn-dev-reg-v1", device_id, user_id, sig_pk, enc_pk, commitment), registration)
            except BadSignatureError:
                return 422, {"error": {"code": "invalid_signature", "message": "Device registration did not verify"}}
            device = _Device(user_id, device_id, str(body.get("name") or "device"), str(body.get("platform") or "other"),
                             str(body.get("client") or "cli"), sig_pk, enc_pk, commitment=commitment,
                             registration_signature=registration, created_at=_now())
            self._devices[device_id] = device
            return 201, {"device": self._public_device(device, None), "identity": self._public_identity(identity),
                         "approval": {"state": "pending", "expires_at": _approval_expiry(), "attempts_remaining": 1}}

    def vault_list(self, user_id: int) -> list[dict[str, Any]]:
        rows, last = [], []
        for vault_id, vault in self._vaults.items():
            created = self._newer.get(vault_id)
            if created or not self._role(vault, user_id):
                continue
            row = self._vault_payload(vault, user_id)
            # Only the single vault carries the people and the key history; list rows do not.
            row.pop("roster", None)
            row.pop("identities", None)
            row.pop("versions", None)
            row["my_grant_version"] = (row.get("my_grant") or {}).get("version")
            if created is not None and row.get("my_grant") is None:
                row["my_role"] = "viewer"
            (rows if created is None else last).append(row)
        return rows + last

    def _role(self, vault: dict[str, Any], user_id: int) -> Optional[str]:
        if vault["kind"] == "personal":
            return "owner" if vault["owner_user_id"] == user_id else None
        for entry in self._roster(vault):
            if entry["user_id"] != user_id or entry["status"] in {"removed", "revoked"}:
                continue
            # A reported identity keeps reading and writing what it holds a key to.
            if entry["status"] != "identity_compromised" or user_id in vault["grants"]:
                return entry["role"]
        return None

    def _roster(self, vault: dict[str, Any]) -> list[dict[str, Any]]:
        """A team vault's roster: its own entries, then the team's other active members.

        For a team whose membership the fake keeps (``AccountData.create_team``),
        every active member is on the roster, as on the service: a member who
        accepted an invitation appears, one who was removed is gone. Their
        status follows their Vault identity and grant (see :meth:`_member_entry`).
        """
        own = vault["roster"]
        if vault["kind"] != "team":
            return own
        members = self._team_members(str((vault.get("team") or {}).get("slug", "")))
        if not members:
            return own
        # The team knows its people's names: the vault's own entries use them too.
        people = {int(m["user_id"]): m for m in members}
        named = [
            {**entry, "email": people[entry["user_id"]]["email"], "name": people[entry["user_id"]]["name"],
             "display_name": people[entry["user_id"]]["name"]}
            if entry["user_id"] in people else entry
            for entry in own
        ]
        listed = {entry["user_id"] for entry in own}
        return [*named, *(self._member_entry(vault, m) for m in members if m["user_id"] not in listed)]

    def _member_entry(self, vault: dict[str, Any], member: dict[str, Any]) -> dict[str, Any]:
        """A team member's roster entry, as the grant processor reads it.

        ``not_eligible`` for a viewer, ``awaiting_identity`` before their
        Vault set-up, ``awaiting_confirmation`` while their identity is
        unconfirmed, ``granted`` once they hold the current version's grant,
        otherwise ``awaiting_grant`` (an owner's or admin's client grants it).
        """
        user_id = int(member["user_id"])
        identity = self._identity(user_id)
        grant = vault["grants"].get(user_id)
        if member["role"] == "viewer":
            status = "not_eligible"
        elif identity is None:
            status = "awaiting_identity"
        elif not identity.get("grantable"):
            status = "awaiting_confirmation"
        elif grant is not None and grant["version"] == vault["current_version"]:
            status = "granted"
        else:
            status = "awaiting_grant"
        return {
            "user_id": user_id, "email": member["email"], "name": member["name"],
            "display_name": member["name"], "role": member["role"], "status": status,
            "identity_id": identity["identity_id"] if identity else None,
            "fingerprint": identity["fingerprint"] if identity else None,
            "identity": self._public_identity(identity) if identity else None,
            "grant_status": status, "joined_at": member["joined_at"],
        }

    def _referenced_identities(self, vault: dict[str, Any], roster: list[dict[str, Any]]) -> dict[str, Any]:
        """The identities a team vault response names: its roster's, its versions'
        creators and its grants' granters (never an unrelated user's)."""
        wanted = {entry.get("identity_id") for entry in roster}
        wanted |= {version.get("creator_identity_id") for version in vault["versions"]}
        wanted |= {grant.get("granter_identity_id") for grant in vault["grants"].values()}
        wanted |= {record.get("approver_identity_id") for record in vault.get("approval_records", {}).values()}
        authored = set()
        for item in self._items.get(vault["vault_id"], {}).values():
            authored |= {item.get("author_identity_id"), item.get("wrapper_identity_id")}
        # A retired identity is named wherever a version, grant or item still refers to it.
        named = [row for row in self._retired_identities if row["identity_id"] in wanted | authored]
        current = [identity for identity in self._identities.values() if identity["identity_id"] in wanted]
        return {identity["identity_id"]: self._public_identity(identity) for identity in [*current, *named]}

    def _vault_payload(self, vault: dict[str, Any], user_id: int) -> dict[str, Any]:
        role = self._role(vault, user_id)
        write = role in {"owner", "admin"}
        roster = self._roster(vault)
        live_item_count = sum(not item.get("deleted_at") for item in self._items.get(vault["vault_id"], {}).values())
        open_exposure_count = sum(
            exposure["resolved_at"] is None for exposure in self._exposures.get(vault["vault_id"], [])
        )
        answer = {key: copy.deepcopy(vault[key]) for key in ("vault_id", "kind", "scope", "team", "owner_user_id", "name", "grant_policy", "current_version", "rotation", "created_at", "updated_at")}
        answer.update({"versions": copy.deepcopy(vault["versions"]), "my_grant": copy.deepcopy(vault["grants"].get(user_id)), "my_role": role,
                       "permissions": {"read_items": role in {"owner", "admin", "member"}, "write_items": write,
                                       "grant": write, "rotate": write, "manage": write, "view_exposures": write},
                       "counts": {"items": live_item_count, "open_exposures": open_exposure_count,
                                  "pending_recipients": sum(entry["status"] == "awaiting_grant" for entry in roster)},
                       "poll_after_seconds": 300})
        self._add_access_recovery(answer, vault, user_id)
        placeholders = [
            {"escrow_id": escrow_id, "label": "Office safe", "enc_public_key": base64.b64encode(bytes(32)).decode(),
             "owner_identity_id": vault["versions"][0]["creator_identity_id"],
             "signature": base64.b64encode(bytes(64)).decode(), "created_at": vault["created_at"], "revoked_at": None,
             "granted_version": None}
            for escrow_id in self._escrows.get(vault["vault_id"], [])
        ]
        if self._capabilities is not None:
            answer["capabilities"] = list(self._capabilities)
        escrow = [
            {**{key: row[key] for key in ("escrow_id", "label", "enc_public_key", "owner_identity_id", "signature",
                                          "created_at", "revoked_at")},
             "granted_version": (row["grant"] or {}).get("version")}
            for row in vault.get("escrow", {}).values()
        ]
        answer["escrow"] = placeholders + escrow
        if vault["kind"] == "team":
            answer["roster"] = [
                _roster_row(entry, vault["grants"].get(entry["user_id"]),
                            vault.get("approval_records", {}).get(entry["user_id"]))
                for entry in roster
            ]
            answer["identities"] = self._referenced_identities(vault, roster)
        self._narrow_for_reported(answer, vault, user_id)
        if vault["vault_id"] in self._newer:
            routes_vault_newer.reduce(self, answer)
        return answer

    def create_personal(self, user_id: int, body: dict[str, Any], *, team_slug: Optional[str] = None) -> tuple[int, dict[str, Any]]:
        with self._lock:
            identity = self._identity(user_id)
            if identity is None or not identity["grantable"]:
                return 409, {"error": {"code": "no_identity", "message": "A grantable identity is required"}}
            kind = "team" if team_slug is not None else "personal"
            existing = next((v for v in self._vaults.values() if v["kind"] == kind and ((v.get("team") or {}).get("slug") == team_slug if team_slug else v["owner_user_id"] == user_id)), None)
            if existing:
                return 409, {"error": {"code": "vault_exists", "message": "Vault already exists"}}
            vault_id = _uuid(body.get("vault_id"))
            version = body.get("version")
            grants = body.get("grants")
            if vault_id is None or not isinstance(version, dict) or not isinstance(grants, list):
                return 422, {"error": {"code": "validation_failed", "message": "vault_id, version and grants are required"}}
            scope = f"team:{TEAM_ID}" if team_slug else f"user:{user_id}"
            public_key = _decode(version.get("public_key"), KEY_BYTES)
            prev_hash = _decode(version.get("prev_hash"), KEY_BYTES)
            signature = _decode(version.get("signature"), SIG_BYTES)
            if public_key is None or prev_hash != b"\0" * KEY_BYTES or signature is None or int(version.get("version", 0)) != 1:
                return 422, {"error": {"code": "validation_failed", "message": "Initial vault version is invalid"}}
            version_message = _lp("svn-tv-version-v1", vault_id, scope, 1, public_key, prev_hash, identity["identity_id"])
            if not _verify(_decode(identity["sig_public_key"], KEY_BYTES), version_message, signature):
                return 422, {"error": {"code": "invalid_signature", "message": "Vault version signature did not verify"}}
            if len(grants) != 1:
                return 422, {"error": {"code": "validation_failed", "message": "Initial vault needs exactly one owner grant"}}
            grant = grants[0]
            sealed = _decode(grant.get("sealed_private_key"), SEALED_KEY_BYTES) if isinstance(grant, dict) else None
            grant_sig = _decode(grant.get("signature"), SIG_BYTES) if isinstance(grant, dict) else None
            if not isinstance(grant, dict) or int(grant.get("recipient_user_id", -1)) != user_id or grant.get("recipient_identity_id") != identity["identity_id"] or sealed is None or grant_sig is None:
                return 422, {"error": {"code": "validation_failed", "message": "Initial vault grant is invalid"}}
            grant_message = _lp("svn-tv-grant-v1", vault_id, scope, 1, public_key, user_id, identity["identity_id"], _fingerprint(identity["fingerprint"]) or b"", hashlib.sha256(sealed).digest(), identity["identity_id"])
            if not _verify(_decode(identity["sig_public_key"], KEY_BYTES), grant_message, grant_sig):
                return 422, {"error": {"code": "invalid_signature", "message": "Vault grant signature did not verify"}}
            vault = self._new_vault(vault_id, kind, scope, user_id, team_slug, [user_id])
            vault["name"] = str(body.get("name") or vault["name"])
            vault["grant_policy"] = str(body.get("grant_policy") or "auto")
            record_hash = _digest("svn-tv-version-hash-v1", version_message, signature)
            vault["versions"] = [{"version": 1, "public_key": _b64(public_key), "prev_hash": _b64(prev_hash), "record_hash": _b64(record_hash), "creator_identity_id": identity["identity_id"], "signature": _b64(signature), "created_at": _now(), "retired_at": None}]
            vault["grants"][user_id] = {"grant_id": str(uuid.uuid4()), "version": 1, "sealed_private_key": _b64(sealed), "granter_identity_id": identity["identity_id"], "signature": _b64(grant_sig), "created_at": _now()}
            self._vaults[vault_id], self._items[vault_id], self._exposures[vault_id] = vault, {}, []
            return 201, self._vault_payload(vault, user_id)

    def register_escrow(self, vault_id: str, body: dict[str, Any], user_id: int) -> tuple[int, dict[str, Any]]:
        """``POST …/escrow``: the vault's owner registers an offline recovery key (contract 6.9)."""
        with self._lock:
            vault = self._vaults.get(vault_id)
            identity = self._identity(user_id)
            if vault is None or identity is None or self._role(vault, user_id) != "owner":
                return 404, {"error": {"code": "not_found", "message": "Vault not found"}}
            escrow_id = _uuid(body.get("escrow_id"))
            enc_key = _decode(body.get("enc_public_key"), KEY_BYTES)
            signature = _decode(body.get("signature"), SIG_BYTES)
            label = body.get("label")
            if escrow_id is None or enc_key is None or signature is None or not isinstance(label, str) or not label:
                return 422, {"error": {"code": "validation_failed", "message": "Recovery key is invalid"}}
            message = _lp("svn-tv-escrow-v1", vault_id, escrow_id, enc_key, label, identity["identity_id"])
            if not _verify(_decode(identity["sig_public_key"], KEY_BYTES), message, signature):
                return 422, {"error": {"code": "invalid_signature", "message": "Recovery key signature did not verify"}}
            row = {"escrow_id": escrow_id, "label": label, "enc_public_key": _b64(enc_key),
                   "owner_identity_id": identity["identity_id"], "signature": _b64(signature),
                   "created_at": _now(), "revoked_at": None, "grant": None}
            vault.setdefault("escrow", {})[escrow_id] = row
            return 201, {key: value for key, value in row.items() if key != "grant"}

    def _escrow_grants(
        self, vault: dict[str, Any], identity: dict[str, Any], records: list[Any],
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """Store the valid grants to recovery keys; ``(accepted, skipped)``, as the service answers."""
        record = vault["versions"][-1]
        accepted: list[dict[str, Any]] = []
        skipped: list[dict[str, Any]] = []
        for grant in records:
            escrow_id = str(grant.get("escrow_id", ""))
            row = vault.get("escrow", {}).get(escrow_id)
            sealed = _decode(grant.get("sealed_private_key"), SEALED_KEY_BYTES)
            signature = _decode(grant.get("signature"), SIG_BYTES)
            if row is None:
                skipped.append({"escrow_id": escrow_id, "reason": "unknown_escrow"})
                continue
            if row["grant"] is not None and row["grant"]["version"] == vault["current_version"]:
                skipped.append({"escrow_id": escrow_id, "reason": "already_granted"})
                continue
            message = None if sealed is None else _lp(
                "svn-tv-grant-v1", vault["vault_id"], vault["scope"], vault["current_version"],
                _decode(record["public_key"], KEY_BYTES), 0, escrow_id,
                hashlib.sha256(_decode(row["enc_public_key"], KEY_BYTES)).digest(),
                hashlib.sha256(sealed).digest(), identity["identity_id"])
            if message is None or signature is None or not _verify(
                    _decode(identity["sig_public_key"], KEY_BYTES), message, signature):
                skipped.append({"escrow_id": escrow_id, "reason": "invalid_signature"})
                continue
            row["grant"] = {"grant_id": str(uuid.uuid4()), "version": vault["current_version"],
                            "sealed_private_key": _b64(sealed), "granter_identity_id": identity["identity_id"],
                            "signature": _b64(signature), "created_at": _now()}
            accepted.append({"escrow_id": escrow_id, "grant_id": row["grant"]["grant_id"]})
        return accepted, skipped

    def escrow_challenge(self, vault_id: str, escrow_id: str, user_id: int) -> tuple[int, dict[str, Any]]:
        """Step one of a recovery: the key's own grant and a proof only that key can open."""
        with self._lock:
            vault = self._vaults.get(vault_id)
            row = (vault or {}).get("escrow", {}).get(escrow_id)
            if vault is None or row is None or self._role(vault, user_id) != "owner":
                return 404, {"error": {"code": "not_found", "message": "Recovery key not found"}}
            if row["grant"] is None or row["grant"]["version"] != vault["current_version"]:
                return 409, {"error": {"code": "escrow_unusable", "message": "The recovery key cannot open the vault",
                                       "details": {"escrow_id": escrow_id}}}
            row["proof"] = os.urandom(40)
            sealed = SealedBox(PublicKey(_decode(row["enc_public_key"], KEY_BYTES))).encrypt(row["proof"])
            return 200, {"escrow_id": escrow_id, "version": vault["current_version"], "escrow_grant": row["grant"],
                         "challenge": {"sealed": _b64(sealed), "expires_at": _approval_expiry()}}

    def escrow_recover(
        self, vault_id: str, escrow_id: str, body: dict[str, Any], user_id: int,
    ) -> tuple[int, dict[str, Any]]:
        """Step two: the proof, and the owner's grant of the current version to their own identity."""
        with self._lock:
            vault = self._vaults.get(vault_id)
            row = (vault or {}).get("escrow", {}).get(escrow_id)
            if vault is None or row is None or self._role(vault, user_id) != "owner":
                return 404, {"error": {"code": "not_found", "message": "Recovery key not found"}}
            proof = _decode(body.get("proof"), 40)
            if proof is None or not hmac.compare_digest(proof, row.pop("proof", b"")):
                return 422, {"error": {"code": "invalid_recovery_proof", "message": "The proof did not match"}}
            status, answer = self.add_grants(
                vault_id, {"version": vault["current_version"], "grants": [body.get("grant")]}, user_id)
            if status != 200:
                return status, answer
            return 200, self._vault_payload(vault, user_id)

    def app_key_fingerprints(self, user_id: int, item_type: str) -> list[str]:
        """Fingerprints of the live *item_type* items in the user's personal vault."""
        with self._lock:
            return [
                item["public_fingerprint"]
                for vault_id, vault in self._vaults.items()
                if vault["kind"] == "personal" and vault["owner_user_id"] == user_id
                for item in self._items.get(vault_id, {}).values()
                if item.get("type") == item_type and not item.get("deleted_at")
            ]

    def memory_key_ready(self, user_id: int, fingerprint: str) -> bool:
        """The ``vault_not_ready`` precondition: a grantable identity and a live item for the key."""
        with self._lock:
            identity = self._identity(user_id)
            usable = bool(identity and identity.get("grantable") and identity.get("status") == "active")
            return usable and fingerprint in self.app_key_fingerprints(user_id, "memory_key")

    def _app_key_refusal(
        self, vault: dict[str, Any], vault_id: str, item_id: str, body: dict[str, Any],
        old: Optional[dict[str, Any]],
    ) -> Optional[tuple[int, dict[str, Any]]]:
        """The rules for the two app-key item types, as the service applies them on a PUT."""
        item_type = body["type"]
        old_type = old.get("type") if old else None
        if item_type not in APP_KEY_TYPES and old_type not in APP_KEY_TYPES:
            return None
        if item_type in APP_KEY_TYPES and not self.custody_enabled():
            return _refusal(503, "feature_disabled", "Vault custody for Memory Sync keys is not available yet.")
        if old_type is not None and old_type != item_type:
            return _refusal(422, "validation_failed", "An item cannot change to or from a Servonaut key type.",
                            field="type")
        if vault["kind"] != "personal":
            return _refusal(422, "validation_failed", "This item type belongs in a personal vault.", field="type")
        fingerprint = body.get("public_fingerprint")
        if not isinstance(fingerprint, str) or not APP_KEY_FINGERPRINT.fullmatch(fingerprint):
            return _refusal(422, "validation_failed", "public_fingerprint must be 64 lowercase hex.",
                            field="public_fingerprint")
        if old is not None and old.get("public_fingerprint") != fingerprint:
            return _refusal(422, "validation_failed", "public_fingerprint cannot change.",
                            field="public_fingerprint")
        live = sum(1 for other_id, other in self._items.get(vault_id, {}).items()
                   if other.get("type") == item_type and not other.get("deleted_at") and other_id != item_id)
        if old is None and live >= APP_KEY_ITEMS_PER_TYPE:
            return _refusal(409, "item_type_exists", "Your vault already holds two items of this type.")
        return None

    def _app_key_delete_refusal(self, item: dict[str, Any], user_id: int) -> Optional[tuple[int, dict[str, Any]]]:
        fingerprint = str(item.get("public_fingerprint") or "")
        if item.get("type") == "memory_key" and self.memory_key_in_use and self.memory_key_in_use(user_id, fingerprint):
            return _refusal(409, "memory_key_in_use", "This item holds your Memory Sync key.")
        if item.get("type") == "config_sync_key" and self.config_key_in_use and self.config_key_in_use(user_id, fingerprint):
            return _refusal(409, "config_key_in_use", "This item holds your config sync key.")
        return None

    def put_item(self, vault_id: str, item_id: str, body: dict[str, Any], user_id: int) -> tuple[int, dict[str, Any]]:
        with self._lock:
            vault = self._vaults.get(vault_id)
            if vault is None or self._role(vault, user_id) not in {"owner", "admin"}:
                return 404, {"error": {"code": "not_found", "message": "Vault not found"}}
            if _uuid(item_id) is None or not isinstance(body.get("type"), str):
                return 422, {"error": {"code": "validation_failed", "message": "Invalid item identity"}}
            nonce, ciphertext = _decode(body.get("nonce"), ITEM_NONCE_BYTES), _decode(body.get("ciphertext"))
            if nonce is None or not ciphertext or len(ciphertext) < 16:
                return 422, {"error": {"code": "validation_failed", "message": "Item must contain authenticated ciphertext"}}
            if vault_id in self._rotation_due_on_item_write:
                self._rotation_due_on_item_write.discard(vault_id)
                self._mark_rotation_due(vault)
            if vault["rotation"].get("required"):
                return _refusal(409, "vault_rotation_required", "Rotate the vault key before changing items",
                                current_version=vault["current_version"])
            expected = body.get("expected_revision")
            old = self._items.setdefault(vault_id, {}).get(item_id)
            refusal = self._app_key_refusal(vault, vault_id, item_id, body, old)
            if refusal is not None:
                return refusal
            if old is not None and expected != old["revision"]:
                return 409, {"error": {"code": "revision_conflict", "message": "Item revision changed"}}
            if old is None and expected not in (None, 0):
                return 409, {"error": {"code": "revision_conflict", "message": "Item does not exist"}}
            if self._has("duplicate_item") and (old is None or old.get("public_fingerprint") != body.get("public_fingerprint")):
                fingerprint = body.get("public_fingerprint")
                twin = next((other_id for other_id, other in self._items[vault_id].items()
                             if fingerprint is not None and other_id != item_id and not other.get("deleted_at")
                             and other.get("public_fingerprint") == fingerprint), None)
                if twin is not None:
                    return _refusal(409, "duplicate_item", "This key is already stored in this vault",
                                    existing_item_id=twin)
            revision = 1 if old is None else old["revision"] + 1
            item = copy.deepcopy(body)
            item.update({
                "item_id": item_id, "vault_id": vault_id, "revision": revision,
                "ciphertext_sha256": _b64(hashlib.sha256(ciphertext).digest()),
                # A fresh item wrap is authored by the same owner/admin that
                # signed the submitted content.  The client verifies this
                # server-derived provenance separately from the content.
                "wrapper_identity_id": str(body.get("author_identity_id", "")),
                "updated_at": _now(), "deleted_at": None,
            })
            self._items[vault_id][item_id] = item
            return 201 if old is None else 200, copy.deepcopy(item)

    def add_grants(self, vault_id: str, body: dict[str, Any], user_id: int) -> tuple[int, dict[str, Any]]:
        with self._lock:
            vault = self._vaults.get(vault_id)
            identity = self._identity(user_id)
            if vault is None or identity is None or self._role(vault, user_id) not in {"owner", "admin"}:
                return 404, {"error": {"code": "not_found", "message": "Vault not found"}}
            version = int(body.get("version", 0))
            records = body.get("grants")
            escrow_records = body.get("escrow_grants")
            if escrow_records is not None and version != vault["current_version"]:
                return 409, {"error": {"code": "version_conflict", "message": "The vault key changed",
                                       "details": {"current_version": vault["current_version"]}}}
            if version != vault["current_version"] or not isinstance(records, list):
                return 422, {"error": {"code": "validation_failed", "message": "Grant version or records are invalid"}}
            record = vault["versions"][-1]
            public_key = _decode(record["public_key"], KEY_BYTES)
            signer_key = _decode(identity["sig_public_key"], KEY_BYTES)
            if public_key is None or signer_key is None:
                raise AssertionError("stored vault identity is malformed")
            accepted, skipped = [], []
            for grant in records:
                if not isinstance(grant, dict):
                    return 422, {"error": {"code": "validation_failed", "message": "Grant is not an object"}}
                recipient_id = str(grant.get("recipient_identity_id", ""))
                recipient_user = int(grant.get("recipient_user_id", -1))
                recipient = self._identity(recipient_user)
                sealed = _decode(grant.get("sealed_private_key"), SEALED_KEY_BYTES)
                signature = _decode(grant.get("signature"), SIG_BYTES)
                if recipient is None or recipient["identity_id"] != recipient_id or not recipient.get("grantable"):
                    return 422, {"error": {"code": "validation_failed", "message": "Grant recipient is not grantable"}}
                if sealed is None or signature is None:
                    return 422, {"error": {"code": "invalid_signature", "message": "Grant signature is missing"}}
                message = _lp("svn-tv-grant-v1", vault_id, vault["scope"], version, public_key, recipient_user,
                              recipient_id, _fingerprint(recipient["fingerprint"]) or b"", hashlib.sha256(sealed).digest(), identity["identity_id"])
                if not _verify(signer_key, message, signature):
                    return 422, {"error": {"code": "invalid_signature", "message": "Grant signature did not verify"}}
                vault["grants"][recipient_user] = {"grant_id": str(uuid.uuid4()), "version": version,
                                                     "sealed_private_key": _b64(sealed), "granter_identity_id": identity["identity_id"],
                                                     "signature": _b64(signature), "created_at": _now()}
                for roster in vault.get("roster", []):
                    if roster["user_id"] == recipient_user:
                        roster["status"], roster["grant_status"] = "granted", "granted"
                accepted.append({"recipient_user_id": recipient_user, "recipient_identity_id": recipient_id})
            result: dict[str, Any] = {"accepted": accepted, "skipped": skipped}
            if escrow_records is not None:
                result["escrow_accepted"], result["escrow_skipped"] = self._escrow_grants(
                    vault, identity, escrow_records)
            return 200, result

    def approve_recipient(self, vault_id: str, recipient: str, body: dict[str, Any], user_id: int) -> tuple[int, dict[str, Any]]:
        """``POST …/recipients/{user_id}/approve``: an owner or admin signs that they compared a member's identity.

        Checked as the service checks it: the caller manages the vault, the
        named identity is the recipient's current one with that fingerprint,
        and the approval signature verifies under the caller's identity key.
        """
        with self._lock:
            vault = self._vaults.get(vault_id)
            approver = self._identity(user_id)
            if vault is None or approver is None or self._role(vault, user_id) not in {"owner", "admin"}:
                return 404, {"error": {"code": "not_found", "message": "Vault not found"}}
            target = self._identity(int(recipient)) if recipient.isdigit() else None
            fingerprint = _fingerprint(body.get("fingerprint"))
            signature = _decode(body.get("approval_signature"), SIG_BYTES)
            if (target is None or fingerprint is None or signature is None
                    or target["identity_id"] != body.get("identity_id")
                    or _fingerprint(target["fingerprint"]) != fingerprint):
                return _refusal(422, "validation_failed", "Recipient identity does not match")
            message = _lp("svn-vi-approve-v1", vault_id, int(recipient), target["identity_id"], fingerprint,
                          approver["identity_id"])
            if not _verify(_decode(approver["sig_public_key"], KEY_BYTES), message, signature):
                return _refusal(422, "invalid_signature", "Approval signature did not verify")
            vault.setdefault("approvals", {})[int(recipient)] = target["identity_id"]
            vault.setdefault("approval_records", {})[int(recipient)] = {
                "approved_by_user_id": user_id, "approved_at": _now(), "via": "cli",
                "approver_identity_id": approver["identity_id"], "approval_signature": _b64(signature),
            }
            return 200, {"approved": True, "recipient_user_id": int(recipient), "recipient_identity_id": target["identity_id"]}

    def rotate(self, vault_id: str, body: dict[str, Any], user_id: int) -> tuple[int, dict[str, Any]]:
        with self._lock:
            vault = self._vaults.get(vault_id)
            identity = self._identity(user_id)
            if vault is None or identity is None or self._role(vault, user_id) not in {"owner", "admin"}:
                return 404, {"error": {"code": "not_found", "message": "Vault not found"}}
            old_version = vault["current_version"]
            version = body.get("version")
            if int(body.get("expected_version", 0)) != old_version or not isinstance(version, dict) or int(version.get("version", 0)) != old_version + 1:
                return 409, {"error": {"code": "version_conflict", "message": "Vault version changed"}}
            public_key = _decode(version.get("public_key"), KEY_BYTES)
            previous = _decode(version.get("prev_hash"), KEY_BYTES)
            signature = _decode(version.get("signature"), SIG_BYTES)
            previous_record = vault["versions"][-1]
            if public_key is None or previous != _decode(previous_record["record_hash"], KEY_BYTES) or signature is None:
                return 422, {"error": {"code": "validation_failed", "message": "Rotation version is invalid"}}
            message = _lp("svn-tv-version-v1", vault_id, vault["scope"], old_version + 1, public_key, previous, identity["identity_id"])
            if not _verify(_decode(identity["sig_public_key"], KEY_BYTES), message, signature):
                return 422, {"error": {"code": "invalid_signature", "message": "Rotation version signature did not verify"}}
            rewraps = self._item_rewraps(vault_id, body.get("item_rewraps"), old_version + 1, identity)
            if isinstance(rewraps, tuple):
                return rewraps
            escrow_records = [row for row in body.get("escrow_grants") or [] if isinstance(row, dict)]
            covered = {str(row.get("escrow_id")) for row in escrow_records}
            missing = sorted(
                escrow_id for escrow_id, row in vault.get("escrow", {}).items()
                if not row["revoked_at"] and escrow_id not in covered)
            if missing:
                return _refusal(422, "grant_coverage", "A recovery key is not covered", missing_escrow_ids=missing)
            vault["versions"].append({"version": old_version + 1, "public_key": _b64(public_key), "prev_hash": _b64(previous),
                                      "record_hash": _b64(_digest("svn-tv-version-hash-v1", message, signature)),
                                      "creator_identity_id": identity["identity_id"], "signature": _b64(signature), "created_at": _now(), "retired_at": None})
            vault["current_version"] = old_version + 1
            grant_status, grant_result = self.add_grants(vault_id, {"version": old_version + 1, "grants": body.get("grants")}, user_id)
            if grant_status != 200:
                vault["versions"].pop()
                vault["current_version"] = old_version
                return grant_status, grant_result
            escrow_before = copy.deepcopy(vault.get("escrow", {}))
            _accepted, refused = self._escrow_grants(vault, identity, escrow_records)
            if refused:
                vault["versions"].pop()
                vault["current_version"] = old_version
                vault["escrow"] = escrow_before
                return _refusal(422, "validation_failed", "A recovery key grant is invalid", field="escrow_grants")
            for item_id, wrapped, wrap_signature in rewraps:
                self._items[vault_id][item_id].update({
                    "key_version": old_version + 1, "wrapped_item_key": _b64(wrapped),
                    "wrap_signature": _b64(wrap_signature), "wrapper_identity_id": identity["identity_id"],
                    "updated_at": _now(),
                })
            vault["rotation"] = {"required": False, "required_since": None, "reasons": [], "last_rotated_at": _now()}
            granted = {grant["recipient_user_id"] for grant in grant_result["accepted"]}
            return 200, {
                "current_version": old_version + 1, "retired_version": old_version,
                "items_rewrapped": len(rewraps), "grants_created": len(granted),
                "skipped_recipients": [
                    {"user_id": entry["user_id"], "status": entry.get("status")}
                    for entry in vault.get("roster", [])
                    if entry.get("status") != "removed" and entry["user_id"] not in granted
                ],
                "rotation": {key: vault["rotation"][key] for key in ("required", "required_since", "reasons")},
            }

    def _item_rewraps(
        self, vault_id: str, records: object, version: int, identity: dict[str, Any],
    ) -> "list[tuple[str, bytes, bytes]] | tuple[int, dict[str, Any]]":
        """A rotation's re-wrapped item keys, checked as the service checks them.

        Every live item is re-wrapped exactly once, at its current revision,
        for the new version and signed by the rotating identity; otherwise
        the rotation is refused (the client re-reads and retries an
        ``item_set_changed``).
        """
        live = {item_id: item for item_id, item in self._items.get(vault_id, {}).items() if not item.get("deleted_at")}
        if not isinstance(records, list):
            return _refusal(422, "validation_failed", "item_rewraps must be a list", field="item_rewraps")
        signer = _decode(identity["sig_public_key"], KEY_BYTES)
        rewraps: list[tuple[str, bytes, bytes]] = []
        for record in records:
            item = live.get(record.get("item_id")) if isinstance(record, dict) else None
            if item is None or record.get("revision") != item["revision"]:
                return _refusal(409, "item_set_changed", "The vault's items changed")
            wrapped = _decode(record.get("wrapped_item_key"))
            signature = _decode(record.get("wrap_signature"), SIG_BYTES)
            message = _lp("svn-vault-item-wrap-v1", vault_id, item["item_id"], item["revision"], version,
                          hashlib.sha256(wrapped or b"").digest(), _decode(item["ciphertext_sha256"]) or b"",
                          identity["identity_id"])
            if wrapped is None or signature is None or not _verify(signer, message, signature):
                return _refusal(422, "invalid_signature", "Item re-wrap signature did not verify")
            rewraps.append((item["item_id"], wrapped, signature))
        if sorted(item_id for item_id, _wrapped, _signature in rewraps) != sorted(live):
            return _refusal(409, "item_set_changed", "The vault's items changed")
        return rewraps

    def item_payload(self, item: dict[str, Any]) -> dict[str, Any]:
        """Item metadata includes team bindings, never personal bindings.

        A deleted item says so in ``deleted`` and ``tombstone``, as the service does.
        """
        with self._lock:
            payload = copy.deepcopy(item)
            deleted_at = payload.pop("deleted_at", None)
            payload["deleted"] = deleted_at is not None
            payload["tombstone"] = payload.pop("tombstone", None) if deleted_at is not None else None
            team = self._vaults.get(item.get("vault_id"), {}).get("team") or {}
            servers = self._shared_servers(str(team.get("slug") or ""))
            payload["bound_server_ids"] = [
                {"server_id": str(server["id"]), "name": server.get("name")}
                for server in servers
                if (binding := self._bindings.get(("team", str(server["id"]))))
                and binding.get("vault_id") == item.get("vault_id")
                and binding.get("vault_item_id") == item.get("item_id")
            ]
            return payload

    def delete_item(self, vault_id: str, item_id: str, body: dict[str, Any], user_id: int) -> tuple[int, dict[str, Any]]:
        with self._lock:
            refuses_bound = self._has("delete_refuses_bound")
            if refuses_bound and "unbind" in body and not isinstance(body["unbind"], bool):
                return _refusal(422, "validation_failed", "Invalid value", field="unbind")
            item = self._items.get(vault_id, {}).get(item_id)
            if item is None:
                return 404, {"error": {"code": "not_found", "message": "Item not found"}}
            if item.get("deleted_at"):
                return _refusal(409, "item_deleted", "Item already deleted")
            if type(body.get("revision")) is not int or body["revision"] != item["revision"] + 1:
                return _refusal(409, "revision_conflict", "Item revision changed")
            guarded = self._app_key_delete_refusal(item, user_id)
            if guarded is not None:
                return guarded
            if refuses_bound:
                usage = self.item_usage(vault_id, item_id)
                in_use = (usage["team_servers"] or usage["own_instances"] or usage["other_members"]["servers"])
                if in_use and body.get("unbind") is not True:
                    return _refusal(409, "item_in_use", "This key is still in use", **usage)
                if body.get("unbind") is True:
                    for key in [k for k, b in self._bindings.items()
                                if b.get("vault_id") == vault_id and b.get("vault_item_id") == item_id]:
                        del self._bindings[key]
                    self._other_member_bindings.pop((vault_id, item_id), None)
            item["deleted_at"] = _now()
            item["revision"] += 1
            item["tombstone"] = {
                "deleted_at": item["deleted_at"], "revision": item["revision"],
                "deleter_identity_id": body.get("deleter_identity_id"), "signature": body.get("signature"),
            }
            answer = self.item_payload(item)
            answer.pop("ciphertext", None)
            return 200, answer

    # ------------------------------------------------------------------
    # SSH certificate authority. Routes and the Python-only
    # controls share these methods, so a control acts on the state exactly
    # as the web UI would.
    # ------------------------------------------------------------------

    def _server_row(self, slug: str, server_id: str) -> Optional[dict[str, Any]]:
        return next((row for row in self._shared_servers(slug) if str(row.get("id")) == server_id), None)

    def _ca_state(self, slug: str) -> Optional[dict[str, Any]]:
        state = self._ca.get(slug)
        return state if state is not None and state["enabled"] else None

    @staticmethod
    def _generation(state: dict[str, Any], status: str) -> Optional[dict[str, Any]]:
        return next((row for row in state["user_cas"] if row["status"] == status), None)

    @staticmethod
    def _has_live_certificate(state: dict[str, Any], generation: int, now: float) -> bool:
        if generation in state["expired_generations"]:
            return False
        return any(
            entry["cert_type"] == "user" and entry["_generation"] == generation and entry["_valid_before"] > now
            for entry in state["issued"]
        )

    def _previous_generations(self, state: dict[str, Any], now: float) -> list[dict[str, Any]]:
        """Retired user CAs that still have an unexpired certificate."""
        return [
            row for row in state["user_cas"]
            if row["status"] == "previous" and self._has_live_certificate(state, row["generation"], now)
        ]

    def _installable_generations(self, state: dict[str, Any]) -> list[dict[str, Any]]:
        """The user CAs a host job installs: the active one and, during a rollover, the next.

        Retired CAs are never listed, so a host refreshed after a rollover
        stops trusting the old generation.
        """
        rows = [self._generation(state, "active"), self._generation(state, "next")]
        return sorted((row for row in rows if row is not None), key=lambda row: row["generation"])

    def ca_payload(self, slug: str) -> dict[str, Any]:
        """``GET …/ssh-ca``; a team that never enabled a CA gets the disabled shape."""
        with self._lock:
            state = self._ca.get(slug)
            if state is None:
                return {"enabled": False, "signer": None, "user_ca": None, "user_ca_next": None,
                        "user_ca_previous": [], "host_ca": None, "policy": None,
                        "enrollment": dict(ENROLLMENT_INFO), "krl_version": 0,
                        "issuance": {"count": 0, "head_hash": None}, "my_logins_by_server": {}}
            now = time.time()
            issued = state["issued"]
            return {
                "enabled": state["enabled"], "signer": {"kind": "software"},
                "user_ca": copy.deepcopy(self._generation(state, "active")),
                "user_ca_next": copy.deepcopy(self._generation(state, "next")),
                "user_ca_previous": copy.deepcopy(self._previous_generations(state, now)),
                "host_ca": copy.deepcopy(state["host_ca"]), "policy": copy.deepcopy(state["policy"]),
                "enrollment": dict(ENROLLMENT_INFO), "krl_version": state["krl_version"],
                "issuance": {"count": len(issued), "head_hash": issued[-1]["entry_hash"] if issued else None},
                "my_logins_by_server": {SERVER_ID: list(CA_LOGINS)},
            }

    def ca_enable(self, slug: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        with self._lock:
            if self._ca_state(slug) is not None:
                return _refusal(409, "ca_already_enabled", "The SSH CA is already enabled")
            if self.ca_activation_refusal is not None:
                return _refusal(*CA_ACTIVATION_REFUSALS[self.ca_activation_refusal])
            user_key, host_key = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
            supplied = body.get("policy") if isinstance(body.get("policy"), dict) else {}
            self._ca_keys[slug] = {"user": {1: user_key}, "host": host_key}
            state = {
                "enabled": True, "policy": {**DEFAULT_CA_POLICY, **supplied},
                "user_cas": [_ca_generation(user_key, 1, "active", f"{CA_COMMENT}-gen1")],
                "host_ca": _ca_generation(host_key, 1, "active", f"{CA_COMMENT}-host-gen1"),
                # krl_version starts at 1 with an empty KRL.
                "krl_version": 1, "issued": [], "hosts": {},
                # Retired generations whose certificates a control declared expired.
                "expired_generations": set(),
            }
            self._ca[slug] = state
            self._build_krl(state)
            return 201, self.ca_payload(slug)

    # -- certificates -------------------------------------------------

    def ca_issue_certificate(self, slug: str, device: _Device, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        """``POST …/ssh-ca/certs`` for the signing device's registered SSH key."""
        with self._lock:
            state = self._ca_state(slug)
            if state is None:
                return _refusal(403, "ca_disabled", "The team SSH certificate authority is disabled")
            if not device.ssh_public_key:
                return _refusal(403, "no_device_ssh_key", "Register a device SSH key before issuing a certificate")
            members = self._team_members(slug)
            if members is not None and all(int(m["user_id"]) != device.user_id for m in members):
                # A team whose membership the fake keeps certifies its members only.
                return _refusal(403, "forbidden", "Only members of this team can get SSH certificates for it")
            server_ids = body.get("server_ids")
            if not isinstance(server_ids, list) or not server_ids:
                return _refusal(422, "validation_failed", "server_ids is required", field="server_ids")
            selected = [SERVER_ID] if server_ids == ["*"] else [str(value) for value in server_ids]
            unknown = next((value for value in selected if self._server_row(slug, value) is None), None)
            if unknown is not None:
                return _refusal(404, "server_not_found", "Server not found", server_id=unknown)
            # Deviation: the service answers 409 server_not_enrolled for a host
            # that is neither enrolled nor being enrolled by the caller. The fake
            # certifies any known server, which the fake-only journeys rely on.
            purpose = str(body.get("purpose") or "interactive")
            ttl = self._certificate_ttl(state, purpose, body.get("requested_ttl_seconds"))
            if isinstance(ttl, tuple):
                return ttl
            return 201, self._sign_user_certificate(
                state, slug, user_id=device.user_id, device_id=device.device_id,
                public_key_line=device.ssh_public_key, purpose=purpose, ttl=ttl,
            )

    def issue_member_certificate(self, public_key: str, *, purpose: str = "interactive",
                                 ttl_seconds: Optional[int] = None) -> dict[str, Any]:
        """Control: another member's device asked for a certificate for its own key.

        Signed by the active user CA and logged in the issuance chain exactly
        like ``POST …/certs``; the journey holds the private key.
        """
        with self._lock:
            state = self._ca_state(TEAM_SLUG)
            if state is None:
                raise ValueError("enable the team SSH CA first")
            ttl = self._certificate_ttl(state, purpose, ttl_seconds)
            if isinstance(ttl, tuple):
                raise ValueError(ttl[1]["error"]["message"])
            return self._sign_user_certificate(
                state, TEAM_SLUG, user_id=MEMBER_USER_ID, device_id=str(uuid.uuid4()),
                public_key_line=public_key, purpose=purpose, ttl=ttl,
            )

    @staticmethod
    def _certificate_ttl(state: dict[str, Any], purpose: str, requested: object) -> "int | tuple[int, dict[str, Any]]":
        if purpose not in {"interactive", "automation"}:
            return _refusal(422, "validation_failed", "Unknown certificate purpose", field="purpose")
        policy = state["policy"]
        if purpose == "automation":
            maximum = min(int(policy.get("automation_ttl_seconds", MAX_AUTOMATION_TTL_SECONDS)), MAX_AUTOMATION_TTL_SECONDS)
            default = maximum
        else:
            maximum = min(int(policy.get("max_ttl_seconds", MAX_CERT_TTL_SECONDS)), MAX_CERT_TTL_SECONDS)
            default = int(policy.get("interactive_ttl_seconds", 28_800))
        ttl = default if requested is None else requested
        if isinstance(ttl, bool) or not isinstance(ttl, int) or not MIN_CERT_TTL_SECONDS <= ttl <= maximum:
            return _refusal(422, "ttl_out_of_range", "Requested certificate lifetime is not allowed",
                            min=MIN_CERT_TTL_SECONDS, max=maximum)
        return ttl

    def _sign_user_certificate(self, state: dict[str, Any], slug: str, *, user_id: int, device_id: str,
                               public_key_line: str, purpose: str, ttl: int) -> dict[str, Any]:
        """Build, sign and log one user certificate with the service's profile."""
        active = self._generation(state, "active")
        assert active is not None
        signer = self._ca_keys[slug]["user"][active["generation"]]
        public_key = load_ssh_public_key(public_key_line.encode("ascii"))
        self._serial += 1
        serial, now = self._serial, int(time.time())
        principals = [f"svn:{SERVER_ID}:{login}" for login in CA_LOGINS]
        key_id = f"u:{user_id} d:{device_id} t:{TEAM_ID} r:{uuid.uuid4()}"
        builder = (SSHCertificateBuilder().public_key(public_key).serial(serial)
                   .type(SSHCertificateType.USER).key_id(key_id.encode("ascii"))
                   .valid_principals([value.encode("ascii") for value in principals])
                   .valid_after(now).valid_before(now + ttl))
        policy = state["policy"]
        if purpose == "interactive":
            builder = builder.add_extension(b"permit-pty", b"")
            if policy.get("permit_port_forwarding"):
                builder = builder.add_extension(b"permit-port-forwarding", b"")
            if policy.get("permit_agent_forwarding"):
                builder = builder.add_extension(b"permit-agent-forwarding", b"")
        if policy.get("source_address_cidrs"):
            builder = builder.add_critical_option(
                b"source-address", ",".join(policy["source_address_cidrs"]).encode("ascii"))
        # The certificate line's comment is the key id, as the service sends it.
        line = f"{builder.sign(signer).public_bytes().decode('ascii')} {key_id}"
        entry_hash = _log_issuance(state, serial, "user", key_id, user_id, device_id, principals, now, now + ttl,
                                   line, generation=active["generation"], purpose=purpose)
        valid_after, valid_before = now, now + ttl
        return {"certificate": line, "serial": serial, "key_id": key_id, "principals": principals,
                "logins_by_server": {SERVER_ID: list(CA_LOGINS)}, "valid_after": _iso(valid_after),
                "valid_before": _iso(valid_before), "renew_after": _iso(valid_after + (valid_before - valid_after) * 0.8),
                "ca_fingerprint": active["fingerprint"], "issuance_entry_hash": _b64(entry_hash)}

    def ca_revoke(self, slug: str, serial: int, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        """``POST …/certs/{serial}/revoke``: idempotent, host certificates refused."""
        with self._lock:
            state = self._ca.get(slug)
            if state is None:
                return _refusal(404, "not_found", "Not found")
            entry = next((row for row in state["issued"] if row["serial"] == serial), None)
            if entry is None:
                return _refusal(404, "not_found", "Certificate not found")
            if entry["cert_type"] != "user":
                return _refusal(422, "validation_failed", "Host certificates cannot be revoked", field="serial")
            if entry["revoked_at"] is None:
                entry["revoked_at"], entry["revoke_reason"] = _now(), "manual"
                if entry["_valid_before"] + KRL_EXPIRY_GRACE_SECONDS > time.time():
                    self._bump_krl(state)
            return 200, {"certificate": _public_issued(entry), "krl_version": state["krl_version"]}

    def _bump_krl(self, state: dict[str, Any]) -> None:
        state["krl_version"] += 1
        self._build_krl(state)

    def _build_krl(self, state: dict[str, Any]) -> None:
        """Store this version's KRL: one serial section per user CA generation with revocations.

        A generation without a still-listed revoked serial gets no section (a
        new CA's KRL has none). A revoked certificate drops out a grace period
        after it expires. Built only when a revocation bumps the version, so a
        version always has the same bytes; completing a rollover publishes none.
        """
        now = int(time.time())
        sections: list[tuple[bytes, list[int]]] = []
        listed: list[int] = []
        for generation in sorted(state["user_cas"], key=lambda row: row["generation"]):
            if generation["generation"] in state["expired_generations"]:
                continue
            serials = sorted(
                row["serial"] for row in state["issued"]
                if row["cert_type"] == "user" and row["_generation"] == generation["generation"]
                and row["revoked_at"] is not None and row["_valid_before"] + KRL_EXPIRY_GRACE_SECONDS > now
            )
            if serials:
                sections.append((_public_blob(generation["public_key"]), serials))
                listed.extend(serials)
        state["krl"] = _krl_bytes(sections, state["krl_version"], now)
        state["krl_serials"] = sorted(listed)
        state["krl_generated_at"] = _iso(now)

    def ca_deliveries(self, slug: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        """``POST …/krl-deliveries``: a manager device's attestation per host."""
        with self._lock:
            state = self._ca_state(slug)
            version, results = body.get("krl_version"), body.get("results")
            if state is None:
                return _refusal(404, "not_found", "Not found")
            if isinstance(version, bool) or not isinstance(version, int) or not isinstance(results, list):
                return _refusal(422, "validation_failed", "krl_version and results are required", field="krl_version")
            if version > state["krl_version"]:
                return _refusal(422, "validation_failed", "KRL version is newer than the team's", field="krl_version")
            for result in results:
                server_id = str(result.get("server_id")) if isinstance(result, dict) else ""
                if self._server_row(slug, server_id) is None:
                    return _refusal(404, "server_not_found", "Server not found", field="server_id")
                host = state["hosts"].get(server_id)
                if host is not None and result.get("status") == "delivered":
                    host["krl_version_delivered"] = max(host.get("krl_version_delivered") or 0, version)
            return 200, {"accepted": len(results)}

    # -- hosts and rollover -------------------------------------------

    def _host_status(self, state: dict[str, Any], server_id: str) -> str:
        host = state["hosts"].get(server_id)
        if host is not None:
            return host["status"]
        enrolling = any(
            job["server_id"] == server_id and job["kind"] == "enroll" and self._is_open(job)
            for job in self._enrolments.values()
        )
        return "enrolling" if enrolling else "unenrolled"

    def _needs_refresh(self, state: dict[str, Any], host: Optional[dict[str, Any]]) -> bool:
        upcoming = self._generation(state, "next")
        return bool(host and host["status"] == "enrolled" and upcoming is not None
                    and upcoming["generation"] not in host["user_ca_generations"])

    def ca_hosts(self, slug: str = TEAM_SLUG) -> dict[str, Any]:
        """``GET …/ssh-ca/hosts``, also a journey-side read."""
        with self._lock:
            state = self._ca.get(slug)
            if state is None:
                return {"data": []}
            rows = []
            for server in self._shared_servers(slug):
                server_id = str(server.get("id"))
                host = state["hosts"].get(server_id)
                status = self._host_status(state, server_id)
                if host is None and status != "enrolling":
                    continue
                row = copy.deepcopy(host) if host is not None else {
                    "server_id": server_id, "status": status, "script_version": "1", "user_ca_generations": [],
                    "host_cert_serial": None, "host_cert_valid_before": None, "host_key_fingerprint": None,
                    "krl_version_delivered": None, "enrolled_at": None, "last_verified_at": None, "last_error": None,
                }
                row["needs_refresh"] = self._needs_refresh(state, host)
                rows.append(row)
            return {"data": rows}

    def server_binding_field(self, slug: str, server_id: str) -> Optional[dict[str, Any]]:
        """A shared server's ``credential_binding`` field: its signed vault binding, or ``None``."""
        if slug != TEAM_SLUG:
            return None
        with self._lock:
            binding = self._bindings.get(("team", server_id))
            return copy.deepcopy(binding) if binding is not None else None

    def server_ca_field(self, slug: str, server_id: str) -> Optional[dict[str, Any]]:
        """A shared server's ``ssh_ca`` field; ``None`` while the CA is off."""
        with self._lock:
            state = self._ca_state(slug)
            if state is None:
                return None
            status = self._host_status(state, server_id)
            return {"enrolled": status == "enrolled", "status": status,
                    "login_users_for_me": list(CA_LOGINS) if server_id == SERVER_ID else [],
                    "host_ca_public_key": state["host_ca"]["public_key"],
                    "needs_refresh": self._needs_refresh(state, state["hosts"].get(server_id))}

    def start_ca_rollover(self, slug: str = TEAM_SLUG, *, user_id: Optional[int] = None) -> tuple[int, dict[str, Any]]:
        """``POST …/ssh-ca/rollover``; also the control for the web UI's button.

        The next user CA is ECDSA P-256 (generation 1 is Ed25519).
        Every enrolled host without an open job gets a ``refresh`` job whose
        executor is the caller.
        """
        with self._lock:
            state = self._ca_state(slug)
            if state is None:
                return _refusal(403, "ca_disabled", "The team SSH certificate authority is disabled")
            if self.ca_activation_refusal is not None:
                return _refusal(*CA_ACTIVATION_REFUSALS[self.ca_activation_refusal])
            if self._generation(state, "next") is not None:
                return _refusal(409, "rollover_in_progress", "A user CA rollover is already in progress")
            caller = self._user_id() if user_id is None else user_id
            generation = max(row["generation"] for row in state["user_cas"]) + 1
            key = ec.generate_private_key(ec.SECP256R1())
            self._ca_keys[slug]["user"][generation] = key
            state["user_cas"].append(_ca_generation(key, generation, "next", f"{CA_COMMENT}-gen{generation}"))
            for server_id, host in state["hosts"].items():
                if host["status"] == "enrolled" and self._open_enrollment(server_id) is None:
                    self._new_enrollment(slug, server_id, "refresh", caller, None)
            return 201, self.ca_payload(slug)

    def expire_retired_user_cas(self, slug: str = TEAM_SLUG) -> list[int]:
        """Control: every retired user CA's certificates have expired.

        The service then stops listing those CAs in ``user_ca_previous`` and
        their revoked serials in the next KRL, as it does once a retired CA's
        last certificate expires. Returns the generations affected.
        """
        with self._lock:
            state = self._ca_state(slug)
            if state is None:
                raise ValueError("enable the team SSH CA first")
            retired = [row["generation"] for row in state["user_cas"] if row["status"] == "previous"]
            state["expired_generations"].update(retired)
            return retired

    def complete_ca_rollover(self, slug: str = TEAM_SLUG) -> tuple[int, dict[str, Any]]:
        """``POST …/ssh-ca/rollover/complete``; also the web UI's control."""
        with self._lock:
            state = self._ca_state(slug)
            if state is None:
                return _refusal(403, "ca_disabled", "The team SSH certificate authority is disabled")
            upcoming = self._generation(state, "next")
            if upcoming is None:
                return _refusal(409, "rollover_not_started", "No user CA rollover is in progress")
            waiting = sorted(
                server_id for server_id, host in state["hosts"].items()
                if host["status"] == "enrolled" and upcoming["generation"] not in host["user_ca_generations"]
            )
            if waiting:
                return _refusal(409, "hosts_not_ready", "Some enrolled hosts do not trust the new CA yet",
                                server_ids=waiting)
            current = self._generation(state, "active")
            assert current is not None
            current.update({"status": "previous", "retired_at": _now()})
            upcoming.update({"status": "active", "activated_at": _now()})
            return 200, self.ca_payload(slug)

    # -- enrolment jobs ------------------------------------------------

    @staticmethod
    def _is_open(job: dict[str, Any]) -> bool:
        return job["status"] in OPEN_ENROLLMENT and job["_expires"] > time.time()

    def _open_enrollment(self, server_id: str) -> Optional[dict[str, Any]]:
        return next((job for job in self._enrolments.values() if job["server_id"] == server_id and self._is_open(job)), None)

    def _new_enrollment(self, slug: str, server_id: str, kind: str, executor: int,
                        break_glass: Optional[dict[str, Any]]) -> dict[str, Any]:
        created = time.time()
        job = {
            "enrollment_id": str(uuid.uuid4()), "team_slug": slug, "server_id": server_id, "kind": kind,
            "status": "requested", "executor_user_id": executor, "requested_by_user_id": executor,
            "executor_device_id": None, "created_at": _iso(created), "claimed_at": None, "finished_at": None,
            "expires_at": _iso(created + ENROLLMENT_TTL_SECONDS), "error_code": None, "host_cert_serial": None,
            "_created": created, "_expires": created + ENROLLMENT_TTL_SECONDS, "_break_glass": break_glass,
            "_params": None,
        }
        self._enrolments[job["enrollment_id"]] = job
        return job

    def _enrollment_summary(self, job: dict[str, Any]) -> dict[str, Any]:
        summary = {key: copy.deepcopy(value) for key, value in job.items() if not key.startswith("_") and key != "team_slug"}
        if job["status"] in OPEN_ENROLLMENT and not self._is_open(job):
            summary["status"] = "expired"
        return summary

    def _break_glass_reference(self, slug: str, item_id: object) -> Optional[dict[str, Any]]:
        for vault_id, vault in self._vaults.items():
            if vault["kind"] != "team" or (vault.get("team") or {}).get("slug") != slug:
                continue
            item = self._items.get(vault_id, {}).get(str(item_id))
            if item is not None and item.get("type") == "break_glass" and not item.get("deleted_at"):
                return {"item_id": str(item_id), "public_fingerprint": item.get("public_fingerprint"),
                        "public_key": None, "login": None, "from_cidrs": None}
        return None

    def create_enrollment(self, slug: str, user_id: int, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        with self._lock:
            state = self._ca_state(slug)
            if state is None:
                return _refusal(403, "ca_disabled", "The team SSH certificate authority is disabled")
            server_id, kind = str(body.get("server_id")), body.get("kind")
            if kind not in ENROLLMENT_KINDS:
                return _refusal(422, "validation_failed", "Unknown enrolment kind", field="kind")
            if self._server_row(slug, server_id) is None:
                return _refusal(404, "server_not_found", "Server not found", field="server_id")
            open_job = self._open_enrollment(server_id)
            if open_job is not None:
                return _refusal(409, "enrollment_in_progress", "An enrolment job is already open for this server",
                                enrollment_id=open_job["enrollment_id"])
            if kind != "enroll" and self._host_status(state, server_id) != "enrolled":
                return _refusal(409, "server_not_enrolled", "The server is not enrolled", server_id=server_id)
            break_glass = None
            if body.get("break_glass_item_id") is not None:
                break_glass = self._break_glass_reference(slug, body["break_glass_item_id"])
                if break_glass is None:
                    return _refusal(422, "validation_failed", "Not a live break-glass item of the team vault",
                                    field="break_glass_item_id")
            job = self._new_enrollment(slug, server_id, str(kind), user_id, break_glass)
            return 201, {key: job[key] for key in ("enrollment_id", "status", "executor_user_id", "expires_at",
                                                   "server_id", "kind")}

    def request_enrollment(self, kind: str, *, server_id: str = SERVER_ID, slug: str = TEAM_SLUG,
                           user_id: Optional[int] = None) -> tuple[int, dict[str, Any]]:
        """Control: an owner asks for an enrolment job on the web (executor = that owner)."""
        caller = self._user_id() if user_id is None else user_id
        return self.create_enrollment(slug, caller, {"server_id": server_id, "kind": kind})

    def list_enrollments(self, slug: str, status: Optional[str]) -> dict[str, Any]:
        with self._lock:
            jobs = sorted((job for job in self._enrolments.values() if job["team_slug"] == slug),
                          key=lambda job: job["_created"], reverse=True)
            rows = [self._enrollment_summary(job) for job in jobs]
            return {"data": [row for row in rows if status is None or row["status"] == status][:200]}

    def _executor_job(self, slug: str, enrollment_id: str, user_id: int) -> Optional[dict[str, Any]]:
        job = self._enrolments.get(enrollment_id)
        if job is None or job["team_slug"] != slug or job["executor_user_id"] != user_id:
            return None
        return job

    def _enrollment_params(self, state: dict[str, Any], job: dict[str, Any]) -> dict[str, Any]:
        server = self._server_row(job["team_slug"], job["server_id"]) or {}
        hostname = str(server.get("hostname") or "")
        binding = self._bindings.get(("team", job["server_id"]))
        return {
            "enrollment_id": job["enrollment_id"], "kind": job["kind"], "status": self._enrollment_summary(job)["status"],
            "expires_at": job["expires_at"], "script_version": ENROLLMENT_INFO["script_version"],
            "server": {"id": job["server_id"], "name": server.get("name"), "hostname": hostname,
                       "port": server.get("port", 22)},
            "connect_via": {"credential_binding": copy.deepcopy(binding)},
            "user_ca_public_keys": [row["public_key"] for row in self._installable_generations(state)],
            "host_ca_public_key": state["host_ca"]["public_key"],
            "principals_by_login": {login: [f"svn:{job['server_id']}:{login}"] for login in CA_LOGINS},
            "host_principals": [hostname, f"{job['server_id']}.servonaut"],
            "krl": _b64(state["krl"]), "krl_version": state["krl_version"],
            "break_glass": copy.deepcopy(job["_break_glass"]),
            "managed_dir": ENROLLMENT_INFO["managed_dir"], "drop_in": ENROLLMENT_INFO["drop_in"],
        }

    def enrollment_params(self, slug: str, enrollment_id: str, user_id: int) -> tuple[int, dict[str, Any]]:
        with self._lock:
            state = self._ca.get(slug)
            job = self._executor_job(slug, enrollment_id, user_id)
            if state is None or job is None:
                return _refusal(404, "not_found", "Not found")
            return 200, self._enrollment_params(state, job)

    def claim_enrollment(self, slug: str, enrollment_id: str, device: _Device) -> tuple[int, dict[str, Any]]:
        with self._lock:
            state = self._ca_state(slug)
            job = self._executor_job(slug, enrollment_id, device.user_id)
            if state is None or job is None:
                return _refusal(404, "not_found", "Not found")
            if job["status"] in OPEN_ENROLLMENT and not self._is_open(job):
                job["status"] = "expired"
                return _refusal(410, "enrollment_expired", "The enrolment job expired")
            if job["status"] != "requested":
                return _refusal(409, "already_claimed", "The enrolment job is no longer claimable",
                                status=job["status"])
            params = self._enrollment_params(state, job)
            job.update({"status": "claimed", "executor_device_id": device.device_id, "claimed_at": _now(),
                        "_params": params})
            params["status"] = "claimed"
            return 200, {"status": "claimed", "params_hash": _b64(hashlib.sha256(json_dumps(params)).digest())}

    def enrollment_host_certificate(self, slug: str, enrollment_id: str, device: _Device,
                                    body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        with self._lock:
            state = self._ca_state(slug)
            job = self._executor_job(slug, enrollment_id, device.user_id)
            if state is None or job is None:
                return _refusal(404, "not_found", "Not found")
            if job["status"] != "claimed" or job["executor_device_id"] != device.device_id:
                return _refusal(409, "enrollment_not_claimed", "Only the claiming device may ask for the host certificate",
                                status=job["status"])
            if not self._is_open(job):
                return _refusal(410, "enrollment_expired", "The enrolment job expired")
            value = body.get("host_public_key")
            if not isinstance(value, str) or not value.startswith(("ssh-ed25519 ", "ecdsa-sha2-nistp256 ")):
                return _refusal(422, "validation_failed", "Unsupported host key", field="host_public_key")
            try:
                public = load_ssh_public_key(value.encode("ascii"))
            except (ValueError, UnicodeEncodeError):
                return _refusal(422, "validation_failed", "Invalid host key", field="host_public_key")
            principals = job["_params"]["host_principals"]
            self._serial += 1
            serial, now = self._serial, int(time.time())
            valid_before = now + HOST_CERT_TTL_SECONDS
            key_id = f"h:{job['server_id']} t:{TEAM_ID} r:{uuid.uuid4()}"
            certificate = (SSHCertificateBuilder().public_key(public).serial(serial).type(SSHCertificateType.HOST)
                           .key_id(key_id.encode("ascii")).valid_principals([value.encode("ascii") for value in principals])
                           .valid_after(now).valid_before(valid_before).sign(self._ca_keys[slug]["host"]))
            line = certificate.public_bytes().decode("ascii")
            _log_issuance(state, serial, "host", key_id, None, None, list(principals), now, valid_before, line,
                          generation=state["host_ca"]["generation"], purpose="host", server_id=job["server_id"])
            job["host_cert_serial"], job["_host_key"] = serial, value
            job["_host_cert_valid_before"] = _iso(valid_before)
            return 200, {"host_certificate": line, "serial": serial, "valid_before": _iso(valid_before)}

    def enrollment_result(self, slug: str, enrollment_id: str, device: _Device,
                          body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        with self._lock:
            state = self._ca.get(slug)
            job = self._executor_job(slug, enrollment_id, device.user_id)
            # Only the claimed executor's exact device may finish a job.
            if state is None or job is None or job["executor_device_id"] != device.device_id:
                return _refusal(404, "not_found", "Not found")
            if job["status"] != "claimed":
                return _refusal(409, "enrollment_not_claimed", "The enrolment job is not claimed", status=job["status"])
            if body.get("status") not in {"succeeded", "failed", "rolled_back"} or not isinstance(body.get("steps"), list):
                return _refusal(422, "validation_failed", "Invalid enrolment result", field="status")
            job.update({"status": body["status"], "finished_at": _now(), "error_code": body.get("error_code")})
            self._record_host_result(state, job, body)
            return 200, self._enrollment_summary(job)

    def _record_host_result(self, state: dict[str, Any], job: dict[str, Any], body: dict[str, Any]) -> None:
        host = state["hosts"].get(job["server_id"])
        if body["status"] != "succeeded":
            if host is None:
                state["hosts"][job["server_id"]] = _host_row(job["server_id"], "failed", last_error=body.get("error_code"))
            else:
                host["last_error"] = body.get("error_code")
            return
        if job["kind"] == "unenroll":
            if host is not None:
                host.update({"status": "unenrolled", "user_ca_generations": [], "last_verified_at": _now(),
                             "last_error": None})
            return
        installed = {_public_blob(line) for line in job["_params"]["user_ca_public_keys"]}
        generations = sorted(row["generation"] for row in state["user_cas"] if _public_blob(row["public_key"]) in installed)
        if host is None or host["status"] != "enrolled":
            host = state["hosts"][job["server_id"]] = _host_row(job["server_id"], "enrolled")
            host["enrolled_at"] = _now()
        host.update({
            "status": "enrolled", "user_ca_generations": generations, "last_verified_at": _now(), "last_error": None,
            "krl_version_delivered": max(host.get("krl_version_delivered") or 0, job["_params"]["krl_version"]),
        })
        if job.get("host_cert_serial") is not None:
            host.update({"host_cert_serial": job["host_cert_serial"],
                         "host_cert_valid_before": job.get("_host_cert_valid_before"),
                         "host_key_fingerprint": self._ssh_fingerprint(job.get("_host_key"))})

    def cancel_enrollment(self, slug: str, enrollment_id: str) -> tuple[int, dict[str, Any]]:
        with self._lock:
            job = self._enrolments.get(enrollment_id)
            if job is None or job["team_slug"] != slug:
                return _refusal(404, "not_found", "Not found")
            if job["status"] == "claimed" and self._is_open(job):
                return _refusal(409, "enrollment_claimed", "A claimed job finishes with its result", status="claimed")
            if not self._is_open(job):
                return _refusal(409, "enrollment_not_open", "The enrolment job is not open",
                                status=self._enrollment_summary(job)["status"])
            job.update({"status": "cancelled", "finished_at": _now()})
            return 200, self._enrollment_summary(job)


def _roster_row(entry: dict[str, Any], grant: Optional[dict[str, Any]],
                approval: Optional[dict[str, Any]]) -> dict[str, Any]:
    """A roster entry as the service sends it; the stand-in's own notes stay inside."""
    return {
        "user_id": entry["user_id"], "display_name": entry.get("display_name") or entry.get("name"),
        "email": entry.get("email"), "role": entry.get("role"),
        "identity": copy.deepcopy(entry.get("identity")), "status": entry.get("status"),
        "grant": {key: grant.get(key) for key in ("version", "granter_identity_id", "created_at")} if grant else None,
        "approval": copy.deepcopy(approval) or None,
        "previous_identity_fingerprint": entry.get("previous_identity_fingerprint"),
        "waiting_since": entry.get("waiting_since"),
    }


def add_routes(app: web.Application, store: ScenarioStore, vault: VaultCloud) -> None:
    """Register strict Vault routes. Fixed paths come before parameter paths."""

    def current_user() -> int:
        return store.snapshot().user_id

    async def guarded(request: web.Request, handler: Any, *, pending: bool = False, unsigned: bool = False) -> web.Response:
        if not bearer_ok(request, store):
            return unauthorized()
        device, failure = vault.authenticate(request, allow_pending=pending, unsigned=unsigned)
        if failure:
            return failure
        if device is not None:
            refused = routes_vault_newer.gate(vault, store, request, handler.__name__, device.user_id)
            if refused is not None:
                return refused
        return await handler(request, device)

    def route(handler: Any, *, pending: bool = False, unsigned: bool = False) -> Any:
        async def endpoint(request: web.Request) -> web.Response:
            return await guarded(request, handler, pending=pending, unsigned=unsigned)
        return endpoint

    async def identity_me(request: web.Request, device: Optional[_Device]) -> web.Response:
        return web.json_response(vault.identity_payload(request.headers.get("X-Servonaut-Device")))

    async def identity_confirmation(request: web.Request, device: Optional[_Device]) -> web.Response:
        assert device is not None
        status, body = vault.request_confirmation(device.user_id)
        return web.json_response(body, status=status)

    async def identity_enrol(request: web.Request, device: Optional[_Device]) -> web.Response:
        body = await json_body(request)
        candidate = body.get("device")
        failure = vault.authenticate_bootstrap(
            request,
            device_id=candidate.get("device_id") if isinstance(candidate, dict) else None,
            signing_key=candidate.get("device_sig_public_key") if isinstance(candidate, dict) else None,
        )
        if failure:
            return failure
        status, body = vault.enrol_identity(body)
        return web.json_response(body, status=status)

    async def identity_reset(request: web.Request, device: Optional[_Device]) -> web.Response:
        # Signed with the replacement device, which the service does not know yet.
        body = await json_body(request)
        candidate = body.get("device")
        failure = vault.authenticate_bootstrap(
            request,
            device_id=candidate.get("device_id") if isinstance(candidate, dict) else None,
            signing_key=candidate.get("device_sig_public_key") if isinstance(candidate, dict) else None,
        )
        if failure:
            return failure
        status, response = vault.request_reset(current_user(), body)
        return web.json_response(response, status=status)

    async def recovery_get(request: web.Request, device: Optional[_Device]) -> web.Response:
        assert device is not None
        wrap = vault._recovery_wraps.get(device.user_id)
        identity = vault._identity(device.user_id)
        if not wrap or not identity:
            return _not_found()
        refusal = vault.recovery_data_refusal(device.user_id) if device.status != "active" else None
        if refusal is not None:
            return web.json_response(refusal[1], status=refusal[0])
        wrap["last_fetched_at"] = _now()
        return web.json_response({"identity_id": identity["identity_id"], "fingerprint": identity["fingerprint"],
                                  "blob": _b64(wrap["blob"]), "created_at": wrap["created_at"]})

    async def recovery_put(request: web.Request, device: Optional[_Device]) -> web.Response:
        assert device is not None
        blob = _decode((await json_body(request)).get("blob"), RECOVERY_WRAP_BYTES)
        if blob is None:
            return _error("invalid_recovery_wrap", "Recovery wrap has an invalid format", 422)
        vault._recovery_wraps[device.user_id] = {"blob": blob, "created_at": _now(), "last_fetched_at": None}
        return web.json_response({"created_at": vault._recovery_wraps[device.user_id]["created_at"]})

    async def device_register(request: web.Request, device: Optional[_Device]) -> web.Response:
        status, body = vault.register_device(await json_body(request))
        return web.json_response(body, status=status)

    async def device_register_bootstrap(request: web.Request) -> web.Response:
        if not bearer_ok(request, store):
            return unauthorized()
        body = await json_body(request)
        failure = vault.authenticate_bootstrap(
            request, device_id=body.get("device_id"), signing_key=body.get("device_sig_public_key")
        )
        if failure:
            return failure
        status, response = vault.register_device(body)
        return web.json_response(response, status=status)

    async def devices_list(request: web.Request, device: Optional[_Device]) -> web.Response:
        assert device is not None
        return web.json_response({"devices": vault.devices(device.user_id)})

    async def approval_read(request: web.Request, device: Optional[_Device]) -> web.Response:
        assert device is not None
        target = vault._devices.get(request.match_info["device_id"])
        if target is None or target.user_id != device.user_id:
            return _not_found()
        return web.json_response({"state": _approval_state(target), "device": vault._public_device(target, device.device_id),
                                  "commitment": _b64(target.commitment or b""),
                                  "registration_signature": _b64(target.registration_signature or b""),
                                  # Like the real server, the approver never gets its own nonce back.
                                  "device_nonce": _b64(target.device_nonce) if target.device_nonce else None})

    async def challenge(request: web.Request, device: Optional[_Device]) -> web.Response:
        assert device is not None
        target = vault._devices.get(request.match_info["device_id"])
        if target is None or target.user_id != device.user_id:
            return _not_found()
        body = await json_body(request)
        nonce, commitment = _decode(body.get("approver_nonce"), DEVICE_NONCE_BYTES), _decode(body.get("commitment"), KEY_BYTES)
        if nonce is None or commitment is None:
            return _problem("commitment")
        if not hmac.compare_digest(commitment, target.commitment or b""):
            return _error("commitment_mismatch", "Pinned commitment does not match registration", 422, field="commitment")
        if target.status != "pending":
            return _error("approval_expired", "Device registration is no longer pending", 410)
        if target.approver_nonce is not None and not hmac.compare_digest(target.approver_nonce, nonce):
            return _error("approval_in_progress", "A different device is already approving this registration", 409)
        target.approver_nonce, target.approver_device_id = nonce, device.device_id
        return web.json_response({"state": "challenged", "expires_at": _approval_expiry()})

    async def approval_me(request: web.Request, device: Optional[_Device]) -> web.Response:
        assert device is not None
        target = device
        if _approval_state(target) == "approved" and vault.take_lost_approval():
            assert request.transport is not None
            request.transport.close()
        return web.json_response({"state": _approval_state(target), "approver_device_id": target.approver_device_id,
                                  "approver_device_name": vault._devices[target.approver_device_id].name if target.approver_device_id else None,
                                  "approver_nonce": _b64(target.approver_nonce) if target.approver_nonce else None,
                                  "sealed_bundle": _b64(target.sealed_bundle) if target.sealed_bundle else None,
                                  "endorsement_signature": _b64(target.endorsement_signature) if target.endorsement_signature else None,
                                  "attempts_remaining": 1 if target.status == "pending" else 0, "expires_at": _approval_expiry()})

    async def reveal(request: web.Request, device: Optional[_Device]) -> web.Response:
        assert device is not None
        target = device
        nonce = _decode((await json_body(request)).get("device_nonce"), DEVICE_NONCE_BYTES)
        if nonce is None:
            return _problem("device_nonce")
        if target.approver_nonce is None:
            return _error("approval_not_challenged", "Approval has not been challenged", 409)
        if target.device_nonce is not None and not hmac.compare_digest(target.device_nonce, nonce):
            return _error("commitment_mismatch", "A device nonce was already revealed", 422)
        computed = _digest("svn-dev-commit-v1", target.device_id, target.sig_key, target.enc_key, nonce)
        if not hmac.compare_digest(computed, target.commitment or b""):
            target.status = "rejected"
            return _error("commitment_mismatch", "Commitment mismatch ended this registration", 422, state="rejected", attempts_remaining=0)
        target.device_nonce = nonce
        return web.json_response({"state": "revealed"})

    async def approve(request: web.Request, device: Optional[_Device]) -> web.Response:
        assert device is not None
        target = vault._devices.get(request.match_info["device_id"])
        identity = vault._identity(device.user_id)
        if target is None or identity is None or target.user_id != device.user_id:
            return _not_found()
        body = await json_body(request)
        sealed, endorsement = _decode(body.get("sealed_bundle"), 117), _decode(body.get("endorsement_signature"), SIG_BYTES)
        if target.device_nonce is None:
            return _error("approval_not_revealed", "Device has not revealed its nonce", 409)
        if sealed is None or endorsement is None:
            return _problem("sealed_bundle")
        try:
            VerifyKey(_decode(identity["sig_public_key"], KEY_BYTES) or b"").verify(
                _lp("svn-dev-endorse-v1", identity["identity_id"], device.user_id, target.device_id, target.sig_key, target.enc_key), endorsement)
        except BadSignatureError:
            return _error("invalid_signature", "Device endorsement did not verify", 422)
        target.status, target.activation_method, target.endorsed_by_device_id = "active", "device_approval", device.device_id
        target.sealed_bundle, target.endorsement_signature, target.activated_at = sealed, endorsement, _now()
        return web.json_response({"device": vault._public_device(target, None)})

    async def reject(request: web.Request, device: Optional[_Device]) -> web.Response:
        assert device is not None
        target = vault._devices.get(request.match_info["device_id"])
        if target is None or target.user_id != device.user_id:
            return _not_found()
        if (await json_body(request)).get("reason") not in {"sas_mismatch", "not_mine", "cancelled"}:
            return _problem("reason")
        target.status = "rejected"
        return web.json_response({"state": "rejected", "attempts_remaining": 0})

    async def device_remove(request: web.Request, device: Optional[_Device]) -> web.Response:
        assert device is not None
        target = vault._devices.get(request.match_info["device_id"])
        if target is None or target.user_id != device.user_id:
            return _not_found()
        if (await json_body(request)).get("reason") not in {"retired", "lost", "compromised"}:
            return _problem("reason")
        target.status = "revoked"
        return web.json_response({"device": vault._public_device(target, None)})

    async def device_activate(request: web.Request, device: Optional[_Device]) -> web.Response:
        assert device is not None
        identity = vault._identity(device.user_id)
        refusal = vault.recovery_data_refusal(device.user_id)
        if refusal is not None:
            return web.json_response(refusal[1], status=refusal[0])
        endorsement = _decode((await json_body(request)).get("endorsement_signature"), SIG_BYTES)
        if identity is None or endorsement is None:
            return _error("invalid_signature", "Activation endorsement is required", 422)
        try:
            VerifyKey(_decode(identity["sig_public_key"], KEY_BYTES) or b"").verify(
                _lp("svn-dev-endorse-v1", identity["identity_id"], device.user_id, device.device_id, device.sig_key, device.enc_key), endorsement)
        except BadSignatureError:
            return _error("invalid_signature", "Activation endorsement did not verify", 422)
        device.status, device.activation_method, device.activated_at = "active", "recovery_key", _now()
        return web.json_response({"device": vault._public_device(device, device.device_id)})

    async def device_ssh_key(request: web.Request, device: Optional[_Device]) -> web.Response:
        assert device is not None
        if request.match_info["device_id"] != device.device_id:
            return _error("device_not_owned", "A device can only set its own SSH key", 403)
        value = (await json_body(request)).get("ssh_public_key")
        if not isinstance(value, str) or not value.startswith(("ssh-ed25519 ", "ecdsa-sha2-nistp256 ", "sk-ssh-ed25519@openssh.com ")):
            return _problem("ssh_public_key")
        device.ssh_public_key = value
        return web.json_response({"device": vault._public_device(device, device.device_id)})

    async def vaults_list(request: web.Request, device: Optional[_Device]) -> web.Response:
        assert device is not None
        return web.json_response({"data": vault.vault_list(device.user_id)})

    async def personal_create(request: web.Request, device: Optional[_Device]) -> web.Response:
        assert device is not None
        status, body = vault.create_personal(device.user_id, await json_body(request))
        return web.json_response(body, status=status)

    async def team_create(request: web.Request, device: Optional[_Device]) -> web.Response:
        assert device is not None
        slug = request.match_info["slug"]
        if slug != TEAM_SLUG:
            return _not_found()
        status, body = vault.create_personal(device.user_id, await json_body(request), team_slug=slug)
        return web.json_response(body, status=status)

    async def vault_read(request: web.Request, device: Optional[_Device]) -> web.Response:
        assert device is not None
        refusal = vault._taken_refusal("read")
        if refusal is not None:
            return web.json_response(refusal[1], status=refusal[0])
        item = vault._vaults.get(request.match_info["vault_id"])
        if item is None or not vault._role(item, device.user_id):
            return _not_found()
        return web.json_response(vault._vault_payload(item, device.user_id))

    def _no_grant(vault_row: dict[str, Any], user_id: int) -> Optional[web.Response]:
        # The service refuses item reads to anyone who holds no grant.
        if vault_row["grants"].get(user_id) is None:
            return _error("forbidden", "You have not been granted access to this vault yet.", 403)
        return None

    async def item_list(request: web.Request, device: Optional[_Device]) -> web.Response:
        assert device is not None
        vault_id = request.match_info["vault_id"]
        if vault_id not in vault._vaults or not vault._role(vault._vaults[vault_id], device.user_id):
            return _not_found()
        if (refused := _no_grant(vault._vaults[vault_id], device.user_id)) is not None:
            return refused
        include_deleted = request.query.get("include_deleted") == "1"
        items = [vault.item_payload(item) for item in vault._items.get(vault_id, {}).values() if include_deleted or not item.get("deleted_at")]
        return web.json_response({"data": items, "meta": {"next_cursor": None}})

    async def item_read(request: web.Request, device: Optional[_Device]) -> web.Response:
        assert device is not None
        vault_id, item_id = request.match_info["vault_id"], request.match_info["item_id"]
        if vault_id not in vault._vaults or not vault._role(vault._vaults[vault_id], device.user_id):
            return _not_found()
        if (refused := _no_grant(vault._vaults[vault_id], device.user_id)) is not None:
            return refused
        item = vault._items.get(vault_id, {}).get(item_id)
        return web.json_response(vault.item_payload(item)) if item else _not_found()

    async def item_put(request: web.Request, device: Optional[_Device]) -> web.Response:
        assert device is not None
        status, body = vault.put_item(request.match_info["vault_id"], request.match_info["item_id"], await json_body(request), device.user_id)
        return web.json_response(body, status=status)

    async def item_delete(request: web.Request, device: Optional[_Device]) -> web.Response:
        assert device is not None
        status, body = vault.delete_item(request.match_info["vault_id"], request.match_info["item_id"], await json_body(request), device.user_id)
        return web.json_response(body, status=status)

    async def item_usage_route(request: web.Request, device: Optional[_Device]) -> web.Response:
        assert device is not None
        status, body = vault.usage_batch(request.match_info["vault_id"], await json_body(request), device.user_id)
        return web.json_response(body, status=status)

    async def grants(request: web.Request, device: Optional[_Device]) -> web.Response:
        assert device is not None
        status, body = vault.add_grants(request.match_info["vault_id"], await json_body(request), device.user_id)
        return web.json_response(body, status=status)

    async def escrow_create(request: web.Request, device: Optional[_Device]) -> web.Response:
        assert device is not None
        status, body = vault.register_escrow(
            request.match_info["vault_id"], await json_body(request), device.user_id)
        return web.json_response(body, status=status)

    async def escrow_challenge(request: web.Request, device: Optional[_Device]) -> web.Response:
        assert device is not None
        status, body = vault.escrow_challenge(
            request.match_info["vault_id"], request.match_info["escrow_id"], device.user_id)
        return web.json_response(body, status=status)

    async def escrow_recover(request: web.Request, device: Optional[_Device]) -> web.Response:
        assert device is not None
        status, body = vault.escrow_recover(
            request.match_info["vault_id"], request.match_info["escrow_id"], await json_body(request),
            device.user_id)
        return web.json_response(body, status=status)

    async def recipient_approve(request: web.Request, device: Optional[_Device]) -> web.Response:
        assert device is not None
        status, body = vault.approve_recipient(
            request.match_info["vault_id"], request.match_info["user_id"], await json_body(request), device.user_id,
        )
        return web.json_response(body, status=status)

    async def rotate(request: web.Request, device: Optional[_Device]) -> web.Response:
        assert device is not None
        status, body = vault.rotate(request.match_info["vault_id"], await json_body(request), device.user_id)
        return web.json_response(body, status=status)

    async def exposures(request: web.Request, device: Optional[_Device]) -> web.Response:
        assert device is not None
        vault_id = request.match_info["vault_id"]
        if vault_id not in vault._vaults or vault._role(vault._vaults[vault_id], device.user_id) not in {"owner", "admin"}:
            return _not_found()
        wanted = request.query.get("status", "open")
        rows = []
        for exposure in vault._exposures.get(vault_id, []):
            state = "open" if exposure["resolved_at"] is None else "resolved"
            if wanted != "all" and state != wanted:
                continue
            row = copy.deepcopy(exposure)
            # The service names the key the vault holds now; replacing it
            # does not close the exposure (the old key may still be deployed).
            current = vault._items.get(vault_id, {}).get(exposure.get("item_id"), {}).get("public_fingerprint")
            row["current_public_fingerprint"] = current
            row["key_replaced"] = current is not None and current != exposure.get("public_fingerprint")
            rows.append(row)
        open_count = sum(row["resolved_at"] is None for row in vault._exposures.get(vault_id, []))
        return web.json_response({"data": rows, "meta": {"next_cursor": None, "has_more": False,
                                                         "open_count": open_count}})

    async def exposure_resolve(request: web.Request, device: Optional[_Device]) -> web.Response:
        assert device is not None
        vault_id, exposure_id = request.match_info["vault_id"], request.match_info["exposure_id"]
        if vault_id not in vault._vaults or vault._role(vault._vaults[vault_id], device.user_id) not in {"owner", "admin"}:
            return _not_found()
        body = await json_body(request)
        if body.get("resolution") not in {"rotated", "accepted_risk", "not_deployed"} or not isinstance(body.get("note", ""), str) or len(body.get("note", "")) > 500:
            return _problem("resolution")
        for exposure in vault._exposures.get(vault_id, []):
            if exposure.get("exposure_id") == exposure_id:
                if exposure["resolved_at"] is not None:
                    return _error("already_resolved", "This exposure is already resolved", 409)
                exposure.update({"resolution": body["resolution"], "resolution_note": body.get("note", ""),
                                 "resolved_at": _now(), "resolved_by_user_id": device.user_id})
                return web.json_response(copy.deepcopy(exposure))
        return _not_found()

    # Personal bindings exist for cloud instances and named custom servers only.
    personal_providers = {"aws", "ovh", "hetzner", "custom"}

    async def binding_get(request: web.Request, device: Optional[_Device]) -> web.Response:
        retry_after = store.snapshot().binding_reads_retry_after
        if retry_after is not None:
            response = _error("rate_limited", "Too many requests", 429)
            response.headers["Retry-After"] = str(retry_after)
            return response
        if request.match_info["provider"] not in personal_providers:
            return _not_found()
        assert device is not None
        value = vault._bindings.get((request.match_info["provider"], request.match_info["instance_id"]))
        return web.json_response(copy.deepcopy(value)) if value else _not_found()

    async def binding_put(request: web.Request, device: Optional[_Device]) -> web.Response:
        if request.match_info["provider"] not in personal_providers:
            return _not_found()
        assert device is not None
        body = await json_body(request)
        refusal = vault.own_binding_refusal(body, device.user_id)
        if refusal is not None:
            status, answer = refusal
            return web.json_response(answer, status=status)
        target = f"instance:{request.match_info['provider']}:{request.match_info['instance_id']}"
        if not _valid_binding(vault, body, device, target):
            return _problem("credential_binding")
        vault._bindings[(request.match_info["provider"], request.match_info["instance_id"])] = {
            **copy.deepcopy(body), "target": target, "source": "servonaut_vault", "valid": True, "updated_at": _now(),
        }
        return web.json_response(copy.deepcopy(vault._bindings[(request.match_info["provider"], request.match_info["instance_id"])]))

    async def team_binding_put(request: web.Request, device: Optional[_Device]) -> web.Response:
        assert device is not None
        if request.match_info["slug"] != TEAM_SLUG:
            return _not_found()
        body = await json_body(request)
        target = f"shared_server:{request.match_info['server_id']}"
        if not _valid_binding(vault, body, device, target):
            return _problem("credential_binding")
        key = ("team", request.match_info["server_id"])
        vault._bindings[key] = {**copy.deepcopy(body), "target": target,
                                "source": "servonaut_vault", "valid": True, "updated_at": _now()}
        return web.json_response(copy.deepcopy(vault._bindings[key]))

    # The CA routes verify device ownership and the signing device's SSH key;
    # the state rules live on VaultCloud so the controls share them. Reads
    # take the bearer token alone; every ssh-ca mutation is device-signed.
    def _answer(result: tuple[int, dict[str, Any]]) -> web.Response:
        status, body = result
        return web.json_response(body, status=status)

    def _team(request: web.Request) -> Optional[str]:
        slug = request.match_info["slug"]
        return slug if slug == TEAM_SLUG else None

    def bearer_read(handler: Any) -> Any:
        async def endpoint(request: web.Request) -> web.Response:
            if not bearer_ok(request, store):
                return unauthorized()
            if _team(request) is None:
                return _not_found()
            return await handler(request)
        return endpoint

    async def ca_get(request: web.Request) -> web.Response:
        return web.json_response(vault.ca_payload(TEAM_SLUG))

    async def ca_enable(request: web.Request, device: Optional[_Device]) -> web.Response:
        assert device is not None
        if _team(request) is None:
            return _not_found()
        return _answer(vault.ca_enable(TEAM_SLUG, await json_body(request)))

    async def ca_policy_put(request: web.Request, device: Optional[_Device]) -> web.Response:
        """Like the real endpoint: top-level fields, omitted ones kept, then validated."""
        assert device is not None
        state = vault._ca_state(request.match_info["slug"])
        if state is None:
            return _error("ca_disabled", "The SSH CA is not enabled", 403)
        body = await json_body(request)
        policy = {**state["policy"], **{key: value for key, value in body.items() if key != "policy"}}
        login_re = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
        for role, logins in (policy.get("role_logins") or {}).items():
            if not isinstance(logins, list) or len(logins) > 16 or not all(
                isinstance(login, str) and login_re.fullmatch(login) for login in logins
            ):
                return _error("validation_failed", "Invalid login", 422, field=f"role_logins.{role}")
        bounds = {"interactive_ttl_seconds": 57_600, "max_ttl_seconds": 57_600, "automation_ttl_seconds": 600}
        for field, maximum in bounds.items():
            value = policy.get(field)
            if value is not None and (not isinstance(value, int) or not 60 <= value <= maximum):
                return _error("validation_failed", "TTL out of range", 422, field=field)
        if policy.get("interactive_ttl_seconds", 0) > policy.get("max_ttl_seconds", 57_600):
            return _error("validation_failed", "TTL out of range", 422, field="interactive_ttl_seconds")
        state["policy"] = policy
        return web.json_response({"policy": policy, "hosts_needing_refresh": [], "certificates_revoked": 0})

    async def ca_cert(request: web.Request, device: Optional[_Device]) -> web.Response:
        assert device is not None
        if _team(request) is None:
            return _not_found()
        return _answer(vault.ca_issue_certificate(TEAM_SLUG, device, await json_body(request)))

    async def ca_cert_revoke(request: web.Request, device: Optional[_Device]) -> web.Response:
        assert device is not None
        try:
            serial = int(request.match_info["serial"])
        except ValueError:
            return _not_found()
        if _team(request) is None:
            return _not_found()
        return _answer(vault.ca_revoke(TEAM_SLUG, serial, await json_body(request)))

    async def ca_issued(request: web.Request) -> web.Response:
        state = vault._ca_state(TEAM_SLUG)
        if state is None:
            return _error("ca_disabled", "The team SSH certificate authority is disabled", 403)
        rows = [_public_issued(row) for row in state["issued"]]
        head = state["issued"][-1]["entry_hash"] if state["issued"] else _b64(b"\0" * KEY_BYTES)
        return web.json_response({"data": rows, "meta": {"next_cursor": None, "head_hash": head, "count": len(rows)}})

    async def ca_hosts(request: web.Request) -> web.Response:
        return web.json_response(vault.ca_hosts(TEAM_SLUG))

    async def ca_rollover(request: web.Request, device: Optional[_Device]) -> web.Response:
        assert device is not None
        if _team(request) is None:
            return _not_found()
        return _answer(vault.start_ca_rollover(TEAM_SLUG, user_id=device.user_id))

    async def ca_rollover_complete(request: web.Request, device: Optional[_Device]) -> web.Response:
        assert device is not None
        if _team(request) is None:
            return _not_found()
        return _answer(vault.complete_ca_rollover(TEAM_SLUG))

    async def enrollments_create(request: web.Request, device: Optional[_Device]) -> web.Response:
        assert device is not None
        if _team(request) is None:
            return _not_found()
        return _answer(vault.create_enrollment(TEAM_SLUG, device.user_id, await json_body(request)))

    async def enrollments_list(request: web.Request, device: Optional[_Device]) -> web.Response:
        assert device is not None
        if _team(request) is None:
            return _not_found()
        return web.json_response(vault.list_enrollments(TEAM_SLUG, request.query.get("status")))

    async def enrollment_get(request: web.Request, device: Optional[_Device]) -> web.Response:
        assert device is not None
        if _team(request) is None:
            return _not_found()
        return _answer(vault.enrollment_params(TEAM_SLUG, request.match_info["enrollment_id"], device.user_id))

    async def enrollment_claim(request: web.Request, device: Optional[_Device]) -> web.Response:
        assert device is not None
        if _team(request) is None:
            return _not_found()
        return _answer(vault.claim_enrollment(TEAM_SLUG, request.match_info["enrollment_id"], device))

    async def enrollment_host_cert(request: web.Request, device: Optional[_Device]) -> web.Response:
        assert device is not None
        if _team(request) is None:
            return _not_found()
        return _answer(vault.enrollment_host_certificate(
            TEAM_SLUG, request.match_info["enrollment_id"], device, await json_body(request)))

    async def enrollment_result(request: web.Request, device: Optional[_Device]) -> web.Response:
        assert device is not None
        if _team(request) is None:
            return _not_found()
        return _answer(vault.enrollment_result(
            TEAM_SLUG, request.match_info["enrollment_id"], device, await json_body(request)))

    async def enrollment_cancel(request: web.Request, device: Optional[_Device]) -> web.Response:
        assert device is not None
        if _team(request) is None:
            return _not_found()
        return _answer(vault.cancel_enrollment(TEAM_SLUG, request.match_info["enrollment_id"]))

    async def ca_krl(request: web.Request) -> web.Response:
        state = vault._ca.get(TEAM_SLUG)
        if state is None:
            return _not_found()
        return web.Response(body=state["krl"], content_type="application/octet-stream",
                            headers={"X-Servonaut-KRL-Version": str(state["krl_version"])})

    async def ca_revocations(request: web.Request) -> web.Response:
        state = vault._ca.get(TEAM_SLUG)
        if state is None:
            return _not_found()
        return web.json_response({"krl_version": state["krl_version"], "generated_at": state["krl_generated_at"],
                                  "serials": state["krl_serials"], "krl": _b64(state["krl"]),
                                  "sha256": _b64(hashlib.sha256(state["krl"]).digest())})

    async def ca_delivery(request: web.Request, device: Optional[_Device]) -> web.Response:
        assert device is not None
        if _team(request) is None:
            return _not_found()
        return _answer(vault.ca_deliveries(TEAM_SLUG, await json_body(request)))

    router = app.router
    # Bootstrap identity read is the only unsigned vault route.
    router.add_get(f"{VAULT}/identity/me", route(identity_me, unsigned=True))
    router.add_post(f"{VAULT}/identity", route(identity_enrol, unsigned=True))
    router.add_post(f"{VAULT}/identity/me/confirmation", route(identity_confirmation))
    router.add_post(f"{VAULT}/identity/reset", route(identity_reset, unsigned=True))
    router.add_get(f"{VAULT}/identity/me/recovery-wrap", route(recovery_get, pending=True))
    router.add_put(f"{VAULT}/identity/me/recovery-wrap", route(recovery_put))
    # The registering device is not stored yet; its registration signature is
    # verified in ``register_device`` instead of trying generic lookup first.
    router.add_post(f"{VAULT}/devices", device_register_bootstrap)
    router.add_get(f"{VAULT}/devices", route(devices_list))
    router.add_delete(f"{VAULT}/devices/{{device_id}}", route(device_remove))
    router.add_get(f"{VAULT}/devices/me/approval", route(approval_me, pending=True))
    router.add_post(f"{VAULT}/devices/me/approval/reveal", route(reveal, pending=True))
    router.add_post(f"{VAULT}/devices/me/activate", route(device_activate, pending=True))
    router.add_get(f"{VAULT}/devices/{{device_id}}/approval", route(approval_read))
    router.add_post(f"{VAULT}/devices/{{device_id}}/approval/challenge", route(challenge))
    router.add_post(f"{VAULT}/devices/{{device_id}}/approve", route(approve))
    router.add_post(f"{VAULT}/devices/{{device_id}}/reject", route(reject, pending=True))
    router.add_put(f"{VAULT}/devices/{{device_id}}/ssh-key", route(device_ssh_key))
    router.add_get(VAULTS, route(vaults_list))
    router.add_post(f"{VAULT}/personal", route(personal_create))
    router.add_post("/api/v1/teams/{slug}/vaults", route(team_create))
    router.add_get(f"{VAULTS}/{{vault_id}}", route(vault_read))
    router.add_get(f"{VAULTS}/{{vault_id}}/items", route(item_list))
    router.add_post(f"{VAULTS}/{{vault_id}}/items/usage", route(item_usage_route))
    router.add_get(f"{VAULTS}/{{vault_id}}/items/{{item_id}}", route(item_read))
    router.add_put(f"{VAULTS}/{{vault_id}}/items/{{item_id}}", route(item_put))
    router.add_delete(f"{VAULTS}/{{vault_id}}/items/{{item_id}}", route(item_delete))
    router.add_post(f"{VAULTS}/{{vault_id}}/grants", route(grants))
    router.add_post(f"{VAULTS}/{{vault_id}}/escrow", route(escrow_create))
    router.add_post(f"{VAULTS}/{{vault_id}}/escrow/{{escrow_id}}/recovery-challenge", route(escrow_challenge))
    router.add_post(f"{VAULTS}/{{vault_id}}/escrow/{{escrow_id}}/recover", route(escrow_recover))
    router.add_post(f"{VAULTS}/{{vault_id}}/recipients/{{user_id}}/approve", route(recipient_approve))
    router.add_post(f"{VAULTS}/{{vault_id}}/rotate", route(rotate))
    router.add_get(f"{VAULTS}/{{vault_id}}/exposures", route(exposures))
    router.add_post(f"{VAULTS}/{{vault_id}}/exposures/{{exposure_id}}/resolve", route(exposure_resolve))
    router.add_get("/api/v1/me/instances/{provider}/{instance_id}/credential-binding", route(binding_get))
    router.add_put("/api/v1/me/instances/{provider}/{instance_id}/credential-binding", route(binding_put))
    router.add_put("/api/v1/teams/{slug}/servers/{server_id}/credential-binding", route(team_binding_put))
    routes_vault_discard.add_routes(app, store, vault, route)
    ssh_ca = "/api/v1/teams/{slug}/ssh-ca"
    router.add_get(ssh_ca, bearer_read(ca_get))
    router.add_post(ssh_ca, route(ca_enable))
    router.add_put(f"{ssh_ca}/policy", route(ca_policy_put))
    router.add_post(f"{ssh_ca}/certs", route(ca_cert))
    router.add_post(f"{ssh_ca}/certs/{{serial}}/revoke", route(ca_cert_revoke))
    router.add_get(f"{ssh_ca}/issued", bearer_read(ca_issued))
    router.add_get(f"{ssh_ca}/hosts", bearer_read(ca_hosts))
    router.add_post(f"{ssh_ca}/rollover", route(ca_rollover))
    router.add_post(f"{ssh_ca}/rollover/complete", route(ca_rollover_complete))
    router.add_post(f"{ssh_ca}/enrollments", route(enrollments_create))
    router.add_get(f"{ssh_ca}/enrollments", route(enrollments_list))
    router.add_get(f"{ssh_ca}/enrollments/{{enrollment_id}}", route(enrollment_get))
    router.add_post(f"{ssh_ca}/enrollments/{{enrollment_id}}/claim", route(enrollment_claim))
    router.add_post(f"{ssh_ca}/enrollments/{{enrollment_id}}/host-cert", route(enrollment_host_cert))
    router.add_post(f"{ssh_ca}/enrollments/{{enrollment_id}}/result", route(enrollment_result))
    router.add_post(f"{ssh_ca}/enrollments/{{enrollment_id}}/cancel", route(enrollment_cancel))
    router.add_get(f"{ssh_ca}/krl", bearer_read(ca_krl))
    router.add_get(f"{ssh_ca}/revocations", bearer_read(ca_revocations))
    router.add_post(f"{ssh_ca}/krl-deliveries", route(ca_delivery))


def _approval_state(device: _Device) -> str:
    if device.status == "pending":
        if device.device_nonce is not None:
            return "revealed"
        return "challenged" if device.approver_nonce is not None else "pending"
    if device.status == "active":
        return "approved"
    return device.status


def _valid_binding(vault: VaultCloud, body: dict[str, Any], device: _Device, target: str) -> bool:
    required = {"vault_id", "vault_item_id", "hostname", "port", "login_user", "public_fingerprint", "host_keys", "binder_identity_id", "binding_revision", "signature"}
    if not required <= set(body) or not isinstance(body.get("host_keys"), list):
        return False
    identity = vault._identity(device.user_id)
    stored_vault = vault._vaults.get(str(body.get("vault_id")))
    if identity is None or stored_vault is None or body.get("binder_identity_id") != identity["identity_id"]:
        return False
    try:
        port, revision = int(body["port"]), int(body["binding_revision"])
    except (TypeError, ValueError):
        return False
    signature = _decode(body.get("signature"), SIG_BYTES)
    if signature is None or not 1 <= port <= 65535 or revision < 1 or len(body["host_keys"]) > 8:
        return False
    keys = body["host_keys"]
    if any(not isinstance(key, str) or len(key.split()) != 2 for key in keys):
        return False
    encoded_keys = b"".join(struct.pack(">I", len(key.encode())) + key.encode() for key in sorted(keys))
    list_field = struct.pack(">I", len(keys)) + encoded_keys
    # Like the service: a binding on the caller's own server is signed for their user
    # scope, whichever vault holds the key; a shared server's for its vault's scope.
    scope = f"user:{device.user_id}" if target.startswith("instance:") else stored_vault["scope"]
    message = _lp("svn-binding-v1", scope, target, str(body["hostname"]), port,
                  str(body["login_user"]), str(body["vault_id"]), str(body["vault_item_id"]),
                  str(body["public_fingerprint"]), list_field, revision, identity["identity_id"])
    return _verify(_decode(identity["sig_public_key"], KEY_BYTES), message, signature)


def _issuance_hash(prev: bytes, team_id: str, serial: int, key_id: str, user_id: int, device_id: str,
                   principals: list[str], valid_after: int, valid_before: int, certificate_hash: bytes, issued_at: int) -> bytes:
    principal_list = struct.pack(">I", len(principals)) + b"".join(
        struct.pack(">I", len(value.encode())) + value.encode() for value in principals
    )
    return hashlib.sha256(_lp("svn-ca-issuance-v1", prev, team_id, serial, key_id, user_id, device_id,
                              principal_list, valid_after, valid_before, certificate_hash, issued_at)).digest()


def _log_issuance(state: dict[str, Any], serial: int, cert_type: str, key_id: str, user_id: Optional[int],
                  device_id: Optional[str], principals: list[str], valid_after: int, valid_before: int,
                  certificate: str, *, generation: int, purpose: str, server_id: str = SERVER_ID) -> bytes:
    """Append one hash-chained row to the team's issuance log, as the service does.

    Keys starting with ``_`` are fake bookkeeping, never sent.
    """
    previous = state["issued"][-1]["_entry_hash"] if state["issued"] else b"\0" * KEY_BYTES
    # The log hashes the binary blob, not the "<type> <base64>" wire line.
    certificate_hash = hashlib.sha256(base64.b64decode(certificate.split()[1])).digest()
    entry_hash = _issuance_hash(previous, TEAM_ID, serial, key_id, user_id or 0, device_id or "", principals,
                                valid_after, valid_before, certificate_hash, valid_after)
    issued_at = _iso(valid_after)
    state["issued"].append({
        "serial": serial, "cert_type": cert_type, "key_id": key_id, "user_id": user_id, "device_id": device_id,
        "server_id": server_id, "principals": principals, "valid_after": issued_at,
        "valid_before": _iso(valid_before), "certificate_sha256": _b64(certificate_hash), "client_ip": "127.0.0.1",
        "issued_at": issued_at, "purpose": purpose, "prev_hash": _b64(previous), "entry_hash": _b64(entry_hash),
        "revoked_at": None, "revoke_reason": None,
        "_entry_hash": entry_hash, "_generation": generation, "_valid_before": valid_before,
    })
    return entry_hash


def _public_issued(entry: dict[str, Any]) -> dict[str, Any]:
    return {key: copy.deepcopy(value) for key, value in entry.items() if not key.startswith("_")}


def _ca_generation(private_key: Any, generation: int, status: str, comment: str) -> dict[str, Any]:
    """A CA key object as the service shapes it; the public key carries its comment."""
    public = private_key.public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode("ascii")
    line = f"{public} {comment}"
    return {"generation": generation, "alg": public.split()[0], "public_key": line,
            "fingerprint": VaultCloud._ssh_fingerprint(line), "status": status, "created_at": _now(),
            "activated_at": _now() if status == "active" else None, "retired_at": None}


def _public_blob(line: str) -> bytes:
    return base64.b64decode(line.split()[1])


def _host_row(server_id: str, status: str, *, last_error: Optional[str] = None) -> dict[str, Any]:
    return {"server_id": server_id, "status": status, "script_version": "1", "user_ca_generations": [],
            "host_cert_serial": None, "host_cert_valid_before": None, "host_key_fingerprint": None,
            "krl_version_delivered": None, "enrolled_at": None, "last_verified_at": None, "last_error": last_error}


def _krl_bytes(sections: list[tuple[bytes, list[int]]], version: int, generated: int) -> bytes:
    """An OpenSSH KRL revoking certificates by serial, built here, not by the client.

    One KRL_SECTION_CERTIFICATES per CA key blob, each with one
    KRL_SECTION_CERT_SERIAL_LIST of ascending serials; no sections is an empty KRL.
    """
    def string(value: bytes) -> bytes:
        return struct.pack(">I", len(value)) + value

    out = struct.pack(">QIQQQ", KRL_MAGIC, 1, version, generated, 0) + string(b"") + string(b"")
    for ca_blob, serials in sections:
        serial_list = b"".join(struct.pack(">Q", serial) for serial in sorted(serials))
        out += b"\x01" + string(string(ca_blob) + string(b"") + b"\x20" + string(serial_list))
    return out
