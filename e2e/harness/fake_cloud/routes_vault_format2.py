"""The second vault format (``svn-v2``) in the vault fake.

:class:`VaultFormat2` is mixed into ``VaultCloud``. It is inert until the fake
"knows" format 2 (:meth:`VaultFormat2.set_format2`, a stored keys record or a
format 2 vault): without that, every route answers as a service from before
format 2 did.

Once known, two things hook into the older code:

* :meth:`format2_gate` runs after sign-in and the device signature. It returns
  an answer (a refusal, or the whole format 2 handling of the request) or None
  to let the format 1 handler go on.
* the ``f2_*`` decorators add the format 2 fields to identities, devices, items
  and vault objects, and build the reduced vault object for an app that does
  not send the format header.

The fake checks what a server can check: sizes, hashes, Ed25519 signatures and
the chain. It never opens anything, and it does not check ML-DSA signatures or
whether public keys are well formed. ML-KEM and ML-DSA are used only by the
controls that make a teammate's keys.

Controls (Python only): :meth:`~VaultFormat2.set_format2`,
:meth:`~VaultFormat2.set_app_format`, :meth:`~VaultFormat2.seed_keys_record`,
:meth:`~VaultFormat2.lie`, :meth:`~VaultFormat2.refuse_format2_once`,
:meth:`~VaultFormat2.set_kill_switches`, :meth:`~VaultFormat2.web_approve`,
:meth:`~VaultFormat2.mark_bundle_sent` and the expiry controls.
"""

from __future__ import annotations

import json
import contextvars
import copy
import hashlib
import hmac
import os
import re
import struct
import time
import unicodedata
import uuid
from typing import Any, Optional

from aiohttp import web
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from nacl.public import PublicKey, SealedBox
from nacl.signing import SigningKey

from e2e.harness.fake_cloud import vault_wire as wire
from e2e.harness.fake_cloud.routes_auth import json_body
from e2e.harness.fake_cloud.vault_wire import (
    KEY_BYTES,
    _approval_expiry,
    _b64,
    _decode,
    _error,
    _fingerprint,
    _now,
    _uuid,
    _verify,
)
from servonaut.services.version_policy import parse_client_signal

try:  # Older releases of the library have neither.
    from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
except ImportError:  # pragma: no cover - depends on the installed library
    mldsa = mlkem = None

VAULT = "/api/v1/vault"
VAULTS = "/api/v1/vaults"
# The header of the request being answered: "1", "2" or None (absent or unknown).
# Python calls outside a request see the full view.
HEADER: contextvars.ContextVar[Optional[str]] = contextvars.ContextVar("vault_format", default="2")
CAPABILITY = "vault_format_2"
ELIGIBLE_ROLES = frozenset({"owner", "admin", "member"})
MANAGER_ROLES = frozenset({"owner", "admin"})
ITEM_MAX_CIPHERTEXT_BYTES = 65_552
ITEM_NONCE_BYTES = 24
DEVICE_NONCE_BYTES = 32
MAX_RECOVERY_KEYS = 3
MAX_LABEL_CHARS = 100
OWNER_TAG_BYTES = 32
RECOVERY_CHALLENGE_TTL_SECONDS = 600
BUNDLE_COLLECT_TTL_SECONDS = 900  # device_approval_ttl_seconds, as identity/me reports it.
RECOVERY_QUARANTINE_SECONDS = 72 * 3600
REJECT_REASONS = frozenset({"sas_mismatch", "not_mine", "cancelled"})
REVOKE_REASONS = frozenset({"retired", "lost", "compromised"})
SSH_FINGERPRINT = re.compile(r"SHA256:[A-Za-z0-9+/]{43}")
# Order of the P-384 group, for the key pair of a seeded teammate.
P384_ORDER = int(
    "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973", 16
)
# What a lying service can do to an answer (see :meth:`VaultFormat2.lie`).
LIES = frozenset({
    "lower_head", "format1_after_format2", "swapped_keys_record", "wrong_format_label",
    "missing_member_keys", "grant_update_required", "reduced_object",
})
# Requests :meth:`VaultFormat2.refuse_format2_once` can name.
REFUSABLE_FORMAT2 = frozenset({
    "publish_keys", "create_vault", "vault_list", "vault_read", "vault_update", "grants", "approve_recipient",
    "rotate", "item_list", "item_read", "item_put", "recovery_key_add", "recovery_challenge", "recover",
    "device_register", "approval_read", "challenge", "approve_device", "approval_me", "configs",
})

_PREFIX = r"^/api/v1/vaults/\{vault_id\}"
_ROUTES: tuple[tuple[str, str, str], ...] = (
    ("publish_keys", "PUT", r"^/api/v1/vault/identity/me/keys$"),
    ("identity_me", "GET", r"^/api/v1/vault/identity/me$"),
    ("create_vault", "POST", r"^/api/v1/vault/personal$"),
    ("create_vault", "POST", r"^/api/v1/teams/\{slug\}/vaults$"),
    ("vault_list", "GET", r"^/api/v1/vaults$"),
    ("vault_read", "GET", _PREFIX + r"$"),
    ("vault_update", "PATCH", _PREFIX + r"$"),
    ("grants", "POST", _PREFIX + r"/grants$"),
    ("approve_recipient", "POST", _PREFIX + r"/recipients/\{user_id\}/approve$"),
    ("rotate", "POST", _PREFIX + r"/rotate$"),
    ("recovery_key_add", "POST", _PREFIX + r"/escrow$"),
    ("recovery_key_remove", "DELETE", _PREFIX + r"/escrow/\{escrow_id\}$"),
    ("recovery_challenge", "POST", _PREFIX + r"/escrow/\{escrow_id\}/recovery-challenge$"),
    ("recover", "POST", _PREFIX + r"/escrow/\{escrow_id\}/recover$"),
    ("item_list", "GET", _PREFIX + r"/items$"),
    ("item_read", "GET", _PREFIX + r"/items/\{item_id\}$"),
    ("item_put", "PUT", _PREFIX + r"/items/\{item_id\}$"),
    ("item_delete", "DELETE", _PREFIX + r"/items/\{item_id\}$"),
    ("device_register", "POST", r"^/api/v1/vault/devices$"),
    ("approval_read", "GET", r"^/api/v1/vault/devices/\{device_id\}/approval$"),
    ("challenge", "POST", r"^/api/v1/vault/devices/\{device_id\}/approval/challenge$"),
    ("approve_device", "POST", r"^/api/v1/vault/devices/\{device_id\}/approve$"),
    ("approval_me", "GET", r"^/api/v1/vault/devices/me/approval$"),
    ("reveal", "POST", r"^/api/v1/vault/devices/me/approval/reveal$"),
    ("activate", "POST", r"^/api/v1/vault/devices/me/activate$"),
    ("reject", "POST", r"^/api/v1/vault/devices/\{device_id\}/reject$"),
    ("revoke_device", "DELETE", r"^/api/v1/vault/devices/\{device_id\}$"),
)
# Routes that answer 426 ``vault_format_2`` on a format 2 vault without header 2.
_NEEDS_HEADER_2 = frozenset({
    "vault_update", "grants", "rotate", "approve_recipient", "recovery_key_add", "recovery_challenge",
    "recover", "item_list", "item_read", "item_put",
})
# Format 1 vault requests this module answers or checks itself.
_FORMAT1_GATED = frozenset({
    "vault_update", "grants", "rotate", "approve_recipient", "recovery_key_add", "recovery_key_remove",
    "recovery_challenge", "recover",
})


def route_name(request: web.Request) -> Optional[str]:
    resource = request.match_info.route.resource
    path = resource.canonical if resource is not None else request.path
    for name, method, pattern in _ROUTES:
        if request.method == method and re.match(pattern, path):
            return name
    return "below_vault" if path.startswith(f"{VAULTS}/{{vault_id}}") else None


def request_header(request: web.Request) -> Optional[str]:
    value = request.headers.get(wire.FORMAT2_HEADER)
    return value if value in {"1", "2"} else None


def _problem(field: str, message: str = "Invalid value") -> web.Response:
    return _error("validation_failed", message, 422, field=field)


def _forbidden(reason: Optional[str] = None) -> web.Response:
    details = {"reason": reason} if reason else {}
    return _error("forbidden", "Not allowed", 403, **details)


def _not_found() -> web.Response:
    return _error("not_found", "Not found", 404)


def _bad_signature(field: str) -> web.Response:
    return _error("invalid_signature", "Signature did not verify", 422, field=field)


def _disabled() -> web.Response:
    return _error("feature_disabled", "This is not switched on yet", 503, feature=CAPABILITY)


def _keys_missing() -> web.Response:
    return _error("grant_coverage", "Identity keys are missing", 422, reason="identity_keys_missing")


def _exposed() -> web.Response:
    return _error("identity_exposed", "Reset this identity first", 409)


def _version_conflict(current: int) -> web.Response:
    return _error("version_conflict", "Vault version changed", 409, current_version=current)


def _downgrade() -> web.Response:
    return _error("vault_format_downgrade", "A format 1 value cannot be used here", 422)


def _sealed_for_recovery(escrow: dict[str, Any], value: object) -> Optional[bytes]:
    """A vault key sealed to a recovery key, shaped as that key's format seals it."""
    if escrow["format"] == 1:
        return _decode(value, wire.FORMAT1_SEALED_KEY_BYTES)
    return _sealed(value, wire.SEALED_GRANT_BYTES)


def _label_ok(label: object) -> bool:
    return (isinstance(label, str) and 1 <= len(label) <= MAX_LABEL_CHARS and label == label.strip()
            and not any(unicodedata.category(char) == "Cc" for char in label))


def _sealed(value: object, size: int) -> Optional[bytes]:
    """A format 2 handover value: the right size, led by its format byte."""
    raw = _decode(value, size)
    return raw if raw is not None and raw[0] == wire.FORMAT2_HANDOVER_BYTE else None


def recover_body_refusal(vault_format: int, body: dict[str, Any]) -> Optional[web.Response]:
    """What the recover body itself says about its format (it has no ``format`` field)."""
    grant = body.get("grant") if isinstance(body.get("grant"), dict) else {}
    size = _size_of(grant.get("sealed_private_key"))
    if vault_format == 1:
        if "owner_tag" in body:
            return _problem("owner_tag")
        if size == wire.SEALED_GRANT_BYTES:
            return _problem("grant.sealed_private_key")
        return _problem("proof_signature") if "proof_signature" in body else None
    if size == wire.FORMAT1_SEALED_KEY_BYTES:
        return _downgrade()
    if _decode(body.get("proof_signature"), wire.ED25519_SIGNATURE_BYTES) is None:
        return _problem("proof_signature")
    if "owner_tag" in body and _decode(body["owner_tag"], OWNER_TAG_BYTES) is None:
        return _problem("owner_tag")
    return None


def dsa_verifies(public_key: bytes, message: bytes, signature: bytes) -> Optional[bool]:
    """Whether the ML-DSA signature holds; None when the installed library cannot tell."""
    if mldsa is None:
        return None
    try:
        mldsa.MLDSA87PublicKey.from_public_bytes(public_key).verify(signature, message)
    except UnsupportedAlgorithm:
        return None
    except (InvalidSignature, ValueError):
        return False
    return True


def _size_of(value: object) -> Optional[int]:
    raw = _decode(value)
    return None if raw is None else len(raw)


def public_keys_from_bundle(identity_id: str, ikm: bytes) -> tuple[bytes, bytes]:
    """The format 2 public keys an identity bundle derives (``sig_seed || enc_sk``)."""

    def seed(info: str) -> bytes:
        return HKDF(hashes.SHA256(), 32, identity_id.encode("ascii"), info.encode("ascii")).derive(ikm)

    expanded = hashlib.shake_256(seed("svn-vi-kem-seed-v2")).digest(112)
    scalar = int.from_bytes(expanded[64:], "big")
    if not 0 < scalar < P384_ORDER:
        raise ValueError("this seed gives no key")
    kem = mlkem.MLKEM1024PrivateKey.from_seed_bytes(expanded[:64]).public_key().public_bytes_raw()
    point = ec.derive_private_key(scalar, ec.SECP384R1()).public_key().public_bytes(
        Encoding.X962, PublicFormat.UncompressedPoint)
    dsa = mldsa.MLDSA87PrivateKey.from_seed_bytes(seed("svn-vi-dsa-seed-v2"))
    return kem + point, dsa.public_key().public_bytes_raw()


def signed_keys_record(identity_id: str, user_id: int, sig_seed: bytes, enc_sk: bytes,
                       fingerprint: bytes) -> dict[str, Any]:
    """A complete, well-signed keys record, as that identity's own app would publish it."""
    kem, dsa_public = public_keys_from_bundle(identity_id, sig_seed + enc_sk)
    message = wire.keys_message(identity_id, user_id, fingerprint, kem, dsa_public)
    dsa_seed = HKDF(hashes.SHA256(), 32, identity_id.encode("ascii"), b"svn-vi-dsa-seed-v2").derive(sig_seed + enc_sk)
    return {
        "suite": wire.SUITE, "kem_public_key": _b64(kem), "dsa_public_key": _b64(dsa_public),
        "keys_fingerprint": wire.keys_fingerprint(fingerprint, kem, dsa_public).hex(),
        "signature": _b64(SigningKey(sig_seed).sign(message).signature),
        "dsa_signature": _b64(mldsa.MLDSA87PrivateKey.from_seed_bytes(dsa_seed).sign(message)),
        "created_at": _now(),
    }


class VaultFormat2:
    """State, routes and controls of the second vault format (mixed into ``VaultCloud``)."""

    # Where the newest release is, for the 426 answer. Wired once by the routes,
    # so a reset between tests keeps it.
    format2_release: Any = staticmethod(lambda: {"latest": None, "update_url": None})

    def _reset_format2(self) -> None:
        self._f2_known = False
        self.format2_publish_keys = False
        self.format2_upgrades = False
        self.format2_minimum_app_version = ""
        self.format2_clear_wraps_on_delete = False
        self._keys_records: dict[str, dict[str, Any]] = {}
        self._bundle_sent: set[str] = set()
        self._recovery_records: dict[str, dict[str, Any]] = {}
        self._omit_grant_fields = False
        self._recovery_hmac = os.urandom(32)
        self._expired_recovery_keys: list[bytes] = []
        self._key_changed_at: dict[tuple[str, str], str] = {}
        self._app_formats: dict[int, Optional[str]] = {}
        self._lies: dict[str, dict[str, Any]] = {}
        self._format2_refusals: dict[str, tuple[int, str, dict[str, Any]]] = {}
        # Approved format 2 devices: when, whether a read carried the sealed
        # values and whether the device has sent any other signed request.
        self._handovers: dict[str, dict[str, Any]] = {}
        # Format 1 approval times, and the devices whose approval record was deleted.
        self._format1_approvals: dict[str, float] = {}
        self._purged_approvals: set[str] = set()
        self.check_dsa_signatures = True
        self.vault_enabled = True
        self.vault_writes_enabled = True
        # Events the service would push for format 2: (name, vault_id, details).
        self.format2_events: list[tuple[str, str, dict[str, Any]]] = []

    # -- controls ----------------------------------------------------------

    def set_format2(self, *, known: bool = True, publish_keys: bool = False, upgrades: bool = False,
                    minimum_app_version: str = "", clear_wraps_on_delete: bool = False) -> None:
        """Control: the service knows format 2, with these two switches.

        *clear_wraps_on_delete* is the later service release, which clears an
        item's wrapped key at every deletion and not only at an upgrade.
        """
        with self._lock:
            self._f2_known = known
            self.format2_publish_keys = publish_keys
            self.format2_upgrades = upgrades
            self.format2_minimum_app_version = minimum_app_version
            self.format2_clear_wraps_on_delete = clear_wraps_on_delete

    @property
    def format2_known(self) -> bool:
        return bool(
            self._f2_known or self.format2_publish_keys or self.format2_upgrades or self._keys_records
            or any(self._vault_format(v) == 2 for v in self._vaults.values())
        )

    def _effective_header(self, request: web.Request, user_id: int) -> Optional[str]:
        """The request's header, lowered to what :meth:`set_app_format` allows this account."""
        sent = request_header(request)
        if user_id not in self._app_formats:
            return sent
        ceiling = self._app_formats[user_id]
        return sent if int(sent or 0) <= int(ceiling or 0) else ceiling

    def _require_format2(self) -> None:
        """A control that only acts once format 2 is known must not be silently ignored."""
        if not self.format2_known:
            raise RuntimeError("call set_format2() first: this control does nothing until format 2 is known")

    def set_app_format(self, user_id: int, value: Optional[str]) -> None:
        """Control: every app of this account is at most *value* (None: an app from before the header).

        It only ever lowers what a request's header says, so it cannot stand in
        for a header the app under test forgot. It also becomes what the
        account's devices have shown so far.
        """
        if value not in {None, "1"}:
            raise ValueError("value must be None or '1': the control can only make an app older")
        self._require_format2()
        with self._lock:
            self._app_formats[user_id] = value
            for device in self._devices.values():
                if device.user_id == user_id:
                    device.max_vault_format = int(value or 1)

    def set_kill_switches(self, *, vault_enabled: bool = True, vault_writes_enabled: bool = True) -> None:
        self._require_format2()
        with self._lock:
            self.vault_enabled, self.vault_writes_enabled = vault_enabled, vault_writes_enabled

    def seed_keys_record(self, user_id: int) -> dict[str, Any]:
        """Control: the fixture identity of *user_id* has published its keys."""
        with self._lock:
            identity = self._identities[user_id]
            sig_seed, enc_sk = self._fixture_keys[user_id]
            record = signed_keys_record(identity["identity_id"], user_id, sig_seed, enc_sk,
                                        bytes.fromhex(identity["fingerprint"]))
            self._keys_records[identity["identity_id"]] = record
            return copy.deepcopy(record)

    def mark_bundle_sent(self, user_id: int) -> None:
        """Control: this identity's bundle once travelled in a format 1 approval."""
        self._require_format2()
        with self._lock:
            self._bundle_sent.add(self._identities[user_id]["identity_id"])

    def lie(self, kind: str, *, vault_id: Optional[str] = None, user_id: Optional[int] = None,
            active: bool = True) -> None:
        """Control: from now on answer dishonestly in one way (see ``LIES``); ``active=False`` stops it."""
        if kind not in LIES:
            raise ValueError(f"unknown lie {kind!r}: choose {', '.join(sorted(LIES))}")
        self._require_format2()
        with self._lock:
            if active and kind == "format1_after_format2":
                for vault in self._vaults.values():
                    if vault_id in (None, vault["vault_id"]) and self._vault_format(vault) == 2:
                        self._creator_key(vault["versions"][-1])
            if active:
                self._lies[kind] = {"vault_id": vault_id, "user_id": user_id}
            else:
                self._lies.pop(kind, None)

    def refuse_format2_once(self, route: str, code: str, status: int = 409, **details: Any) -> None:
        """Control: answer the next *route* request with *code*; nothing changes."""
        if route not in REFUSABLE_FORMAT2:
            raise ValueError(f"cannot refuse {route!r}")
        self._require_format2()
        with self._lock:
            self._format2_refusals[route] = (status, code, details)

    def format2_refusals_pending(self) -> list[str]:
        """Routes whose one-shot refusal has not been taken yet."""
        with self._lock:
            return sorted(self._format2_refusals)

    def web_approve(self, vault_id: str, user_id: int, keys_fingerprint: str, *, approver_user_id: int) -> None:
        """Control: an owner or admin approved on the web page that showed *keys_fingerprint*."""
        self._require_format2()
        with self._lock:
            identity = self._identities[user_id]
            record = self._keys_records.get(identity["identity_id"])
            if record is None or record["keys_fingerprint"] != keys_fingerprint:
                raise ValueError("the keys changed since the page was shown")
            self._vaults[vault_id].setdefault("approvals", {})[user_id] = self._approval_row(
                identity, approver_user_id, "web", None, keys_fingerprint)

    def omit_recovery_grant_fields(self, omit: bool = True) -> None:
        """Control: answer as an older service, whose recovery key objects say nothing of their grants."""
        with self._lock:
            self._omit_grant_fields = omit

    def expire_recovery_challenges(self) -> None:
        """Control: every recovery challenge handed out so far is too old."""
        self._require_format2()
        with self._lock:
            self._expired_recovery_keys.append(self._recovery_hmac)
            self._recovery_hmac = os.urandom(32)

    def pass_bundle_time_limit(self) -> None:
        """Control: the time to collect every approved bundle so far has run out."""
        self._require_format2()
        with self._lock:
            for handover in self._handovers.values():
                handover["approved"] -= BUNDLE_COLLECT_TTL_SECONDS + 1
            for device_id in self._format1_approvals:
                self._format1_approvals[device_id] -= BUNDLE_COLLECT_TTL_SECONDS + 1

    def purge_finished_approvals(self) -> None:
        """Control: the service deleted the approval record of every device that is active by now."""
        self._require_format2()
        with self._lock:
            self._purged_approvals |= {d.device_id for d in self._devices.values() if d.status == "active"}

    def expire_uncollected_bundles(self) -> list[str]:
        """Control: the service's clean-up step. Returns the devices it removed.

        A format 2 device goes when its time limit has passed and it has sent no
        signed request but approval reads. A format 1 device goes when it never
        read its bundle.
        """
        self._require_format2()
        with self._lock:
            revoked = []
            for device in list(self._devices.values()):
                if device.status != "active":
                    continue
                handover = self._handovers.get(device.device_id)
                if handover is None:
                    if device.kem_key is not None or device.sealed_bundle is None or device.bundle_fetched:
                        continue
                elif handover["saved"] or not self._past_limit(handover):
                    continue
                self._retire_device(device)
                revoked.append(device.device_id)
            return revoked

    def drop_approval_answer_once(self) -> None:
        """Control: serve the next approval read, then lose the answer on the way."""
        self._require_format2()
        self.lose_approval_answers()

    def set_dsa_check(self, enabled: bool) -> None:
        """Control: stop (or resume) checking ``dsa_signature`` when keys are published.

        The real service does not check it; the fake does, to catch a client's
        own mistakes. Switch it off to publish a wrong record for another
        client to meet.
        """
        self._require_format2()
        with self._lock:
            self.check_dsa_signatures = enabled

    @staticmethod
    def _past_limit(handover: dict[str, Any]) -> bool:
        return time.time() >= handover["approved"] + BUNDLE_COLLECT_TTL_SECONDS

    @staticmethod
    def _retire_device(device: Any, reason: str = "retired") -> None:
        device.sealed_bundle = device.pins_blob = None
        device.status, device.revoked_at, device.revoke_reason = "revoked", _now(), reason

    def _note_other_request(self, device: Any) -> None:
        """Any signed request but an approval read keeps the device, and after a read drops the sealed values."""
        handover = self._handovers.get(device.device_id)
        if handover is None:
            # A format 1 approval has no record of its own: the bundle goes once it was read.
            if device.kem_key is None and device.bundle_fetched:
                device.sealed_bundle = None
            return
        handover["saved"] = True
        if handover["read"]:
            device.sealed_bundle = device.pins_blob = None

    # -- facts --------------------------------------------------------------

    @staticmethod
    def _vault_format(vault: dict[str, Any]) -> int:
        versions = vault.get("versions") or []
        return int(versions[-1].get("format", 1)) if versions else 1

    @staticmethod
    def _created_in_format2(vault: dict[str, Any]) -> bool:
        versions = vault.get("versions") or []
        return bool(versions) and versions[0].get("format", 1) == 2

    def _record_for(self, user_id: int) -> Optional[dict[str, Any]]:
        identity = self._identity(user_id)
        return None if identity is None else self._keys_records.get(identity["identity_id"])

    def publishing_in_effect(self, user_id: int) -> bool:
        if self.format2_publish_keys or self._record_for(user_id) is not None:
            return True
        return any(
            self._vault_format(vault) == 2 and self._role(vault, user_id) in ELIGIBLE_ROLES
            for vault in self._vaults.values()
        )

    def _format2_settings(self, user_id: int) -> dict[str, Any]:
        return {"publish_keys_enabled": self.publishing_in_effect(user_id),
                "upgrades_enabled": self.format2_upgrades,
                "minimum_app_version": self.format2_minimum_app_version}

    def _existing_vault(self, user_id: int, team_slug: Optional[str]) -> Optional[dict[str, Any]]:
        for vault in self._vaults.values():
            if team_slug is None and vault["kind"] == "personal" and vault["owner_user_id"] == user_id:
                return vault
            if team_slug is not None and (vault.get("team") or {}).get("slug") == team_slug:
                return vault
        return None

    def _members(self, vault: dict[str, Any]) -> dict[int, str]:
        """user_id -> role of everyone who may read the vault."""
        if vault["kind"] == "personal":
            return {vault["owner_user_id"]: "owner"}
        return {
            entry["user_id"]: entry["role"] for entry in self._roster(vault)
            if entry["role"] in ELIGIBLE_ROLES and entry["status"] not in {"removed", "revoked"}
        }

    def _live_grant(self, vault: dict[str, Any], user_id: int) -> bool:
        grant = vault["grants"].get(user_id)
        return grant is not None and grant["version"] == vault["current_version"]

    def _owner_user_id(self, vault: dict[str, Any]) -> Optional[int]:
        if vault["kind"] == "personal":
            return vault["owner_user_id"]
        return next((user for user, role in self._members(vault).items() if role == "owner"), None)

    def _live_recovery_keys(self, vault_id: str) -> list[str]:
        """Ids of the vault's live recovery keys, of either format."""
        return list(self._escrows.get(vault_id, []))

    def _trusted_recovery_keys(self, vault: dict[str, Any]) -> list[dict[str, Any]]:
        owner = self._owner_user_id(vault)
        records = (self._recovery_records.get(i) for i in self._live_recovery_keys(vault["vault_id"]))
        return [r for r in records if r is not None and r["_user_id"] == owner]

    def _approval_row(self, identity: dict[str, Any], approver: int, via: str, signature: Optional[str],
                      keys_fp: Optional[str]) -> dict[str, Any]:
        return {"approved_by_user_id": approver, "approved_at": _now(), "via": via,
                "approval_signature": signature, "format": 2 if keys_fp else 1,
                "keys_fingerprint": keys_fp, "_identity_id": identity["identity_id"]}

    @staticmethod
    def _approved(vault: dict[str, Any], user_id: int, identity_id: str) -> bool:
        approval = vault.get("approvals", {}).get(user_id)
        if isinstance(approval, dict):
            approval = approval.get("_identity_id")
        return approval == identity_id

    def _status(self, vault: dict[str, Any], entry: dict[str, Any]) -> str:
        """A roster status in a format 2 vault, in the service's order of precedence."""
        if entry.get("status") in {"removed", "revoked"}:
            return str(entry["status"])
        user_id = entry["user_id"]
        identity = self._identity(user_id)
        if entry["role"] not in ELIGIBLE_ROLES:
            return "not_eligible"
        if identity is None:
            return "awaiting_identity"
        if identity.get("trust_status") == "compromised":
            return "identity_compromised"
        if self._live_grant(vault, user_id):
            return "granted"
        if not identity.get("grantable"):
            return "awaiting_confirmation"
        if identity["identity_id"] not in self._keys_records:
            return "awaiting_update"
        if entry.get("status") == "identity_changed":
            return "identity_changed"
        approved = self._approved(vault, user_id, identity["identity_id"])
        return "awaiting_approval" if vault["grant_policy"] == "approval" and not approved else "awaiting_grant"

    # -- 426 ----------------------------------------------------------------

    def client_update_required(self, request: web.Request, reason: str) -> web.Response:
        release = self.format2_release()
        version, channel, _kind = parse_client_signal(
            request.headers.get("X-Servonaut-Client"), request.headers.get("User-Agent"))
        minimum = self.format2_minimum_app_version or release["latest"] or None
        headers = {"Cache-Control": "no-store"}
        if minimum:
            headers["Upgrade"] = f"servonaut/{minimum}"
        return web.json_response({"error": {
            "code": "client_update_required", "message": "Update Servonaut to do this.",
            "details": {
                "client_version": version or None, "minimum_version": minimum,
                "latest_version": release["latest"], "channel": channel or "stable",
                "update_url": release["update_url"], "reason": reason, "required_vault_format": 2,
            },
        }}, status=426, headers=headers)

    def format2_config_refusal(self, request: web.Request, user_id: int) -> Optional[web.Response]:
        """426 for config sync without the header while the account's config key is in a format 2 vault."""
        if not self.format2_known:
            return None
        forced = self._taken_format2_refusal("configs")
        if forced is not None:
            return forced
        if self._effective_header(request, user_id) is not None:
            return None
        with self._lock:
            for vault_id, vault in self._vaults.items():
                if vault["kind"] != "personal" or vault["owner_user_id"] != user_id or self._vault_format(vault) != 2:
                    continue
                if any(item.get("type") == "config_sync_key" and not item.get("deleted_at")
                       for item in self._items.get(vault_id, {}).values()):
                    return self.client_update_required(request, "vault_format_2")
        return None

    def _taken_format2_refusal(self, route: str) -> Optional[web.Response]:
        with self._lock:
            refusal = self._format2_refusals.pop(route, None)
        if refusal is None:
            return None
        status, code, details = refusal
        return _error(code, "Refused by a test control.", status, **details)

    # -- the gate -----------------------------------------------------------

    async def _reject_refusal(self, request: web.Request, device: Any) -> Optional[web.Response]:
        """Who may reject what, apart from an active device rejecting a pending one.

        A pending device only cancels itself. An active device is 404 without an
        approval record (the first of an identity never had one) and 409 else,
        except that one which another device approved may cancel itself while
        the time limit runs.
        """
        reason = (await json_body(request)).get("reason")
        target_id = request.match_info["device_id"]
        if device.status == "pending":
            if target_id == device.device_id and reason == "cancelled":
                return None
            return _forbidden()
        target = self._devices.get(target_id)
        if target is None or target.user_id != device.user_id or target.status != "active":
            return None
        if reason not in REJECT_REASONS:
            return _problem("reason")
        if target.activation_method == "first_device" or target_id in self._purged_approvals:
            return _not_found()
        approved = self._handovers.get(target_id, {}).get("approved", self._format1_approvals.get(target_id))
        if (target is device and reason == "cancelled" and approved is not None
                and not self._past_limit({"approved": approved})):
            return None
        return _error("approval_in_progress", "This registration is no longer pending", 409, state="approved")

    async def format2_gate(self, request: web.Request, device: Any) -> Optional[web.StreamResponse]:
        """The format 2 answer to this request, or None for the format 1 handler to go on."""
        name = route_name(request)
        if name == "reject" and device is not None:
            refusal = await self._reject_refusal(request, device)
            if refusal is not None:
                return refusal
        # Every signed request counts, also one refused below. Reading the approval
        # or the recovery wrap is only a read.
        is_read = name == "approval_me" or (
            request.method == "GET" and request.path == f"{VAULT}/identity/me/recovery-wrap")
        if device is not None and not is_read:
            with self._lock:
                self._note_other_request(device)
        if not self.format2_known or name is None:
            HEADER.set("2")
            return None
        user_id = device.user_id if device is not None else self._user_id()
        header = self._effective_header(request, user_id)
        HEADER.set(header)
        if device is not None:
            device.max_vault_format = max(device.max_vault_format, int(header or 1))
        forced = self._taken_format2_refusal(name)
        if forced is not None:
            return forced
        body = await json_body(request) if request.method in {"POST", "PUT", "PATCH", "DELETE"} else {}
        with self._lock:
            if not self.vault_enabled:
                return _error("feature_disabled", "The vault is switched off", 503)
            # Rejecting and revoking always work.
            # So does the usage lookup, which is a read although it is a POST.
            exempt = name in {"reject", "revoke_device"} or request.path.endswith("/items/usage")
            if not self.vault_writes_enabled and request.method != "GET" and not exempt:
                return _error("vault_read_only", "The vault is read only", 503)
            vault_id = request.match_info.get("vault_id")
            if vault_id is not None:
                return self._gate_vault(request, name, vault_id, user_id, header, body)
            if name == "create_vault":
                return self._gate_create(request, user_id, header, body)
            handler = getattr(self, f"_gate_{name}", None)
            return None if handler is None else handler(request, device, header, body)

    def _gate_vault(self, request: web.Request, name: str, vault_id: str, user_id: int,
                    header: Optional[str], body: dict[str, Any]) -> Optional[web.StreamResponse]:
        """Order: visible, role, 426, live grant, then everything else."""
        vault = self._vaults.get(vault_id)
        if vault is None:
            return None
        current = self._vault_format(vault)
        if current == 1:
            return self._gate_format1(request, name, vault, user_id, header, body)
        role = self._role(vault, user_id)
        if role is None or role == "viewer":
            return _not_found()
        if header is None and self._created_in_format2(vault):
            return self.client_update_required(request, "vault_format_2")
        if name in {"vault_update", "grants", "approve_recipient", "rotate", "item_put", "item_delete",
                    "recovery_key_add", "recovery_key_remove"} and role not in MANAGER_ROLES:
            return _forbidden()
        if name in {"recovery_challenge", "recover"} and role != "owner":
            return _forbidden()
        if name in _NEEDS_HEADER_2 and header != "2":
            return self.client_update_required(request, "vault_format_2")
        handler = getattr(self, f"_format2_{name}", None)
        return None if handler is None else handler(request, vault, user_id, header, body)

    def _gate_format1(self, request: web.Request, name: str, vault: dict[str, Any], user_id: int,
                      header: Optional[str], body: dict[str, Any]) -> Optional[web.StreamResponse]:
        if name in _FORMAT1_GATED:
            role = self._role(vault, user_id)
            if role is None or role == "viewer":
                return _not_found()
            owner_only = name in {"recovery_challenge", "recover"}
            if role not in ({"owner"} if owner_only else MANAGER_ROLES):
                return _forbidden()
        handler = getattr(self, f"_format1_{name}", None)
        return None if handler is None else handler(request, vault, user_id, header, body)

    def format1_recovery(self, name: str, request: web.Request, user_id: int,
                         body: dict[str, Any]) -> Optional[web.StreamResponse]:
        """What concerns recovery keys on a service without format 2, where the gate does not run.

        None where the plain format 1 handler answers.
        """
        with self._lock:
            vault = self._vaults.get(request.match_info["vault_id"])
            if vault is None:
                return _not_found()
            return self._gate_format1(request, name, vault, user_id, None, body)

    # -- identity keys --------------------------------------------------------

    def _gate_publish_keys(self, request: web.Request, device: Any, header: Optional[str],
                           body: dict[str, Any]) -> web.Response:
        fields = {
            "kem_public_key": wire.KEM_PUBLIC_BYTES, "dsa_public_key": wire.DSA_PUBLIC_BYTES,
            "signature": wire.ED25519_SIGNATURE_BYTES, "dsa_signature": wire.DSA_SIGNATURE_BYTES,
        }
        if body.get("suite") != wire.SUITE:
            return _problem("suite")
        raw = {name: _decode(body.get(name), size) for name, size in fields.items()}
        for name, value in raw.items():
            if value is None:
                return _problem(name)
        sent = _fingerprint(body.get("keys_fingerprint"))
        if sent is None:
            return _problem("keys_fingerprint")
        if header != "2":
            return self.client_update_required(request, "header_required")
        identity = self._identity(device.user_id)
        if identity is None:
            return _error("no_identity", "No active identity", 409)
        if not self.publishing_in_effect(device.user_id):
            return _disabled()
        identity_id = identity["identity_id"]
        if identity_id in self._bundle_sent:
            return _exposed()
        fingerprint = bytes.fromhex(identity["fingerprint"])
        if wire.keys_fingerprint(fingerprint, raw["kem_public_key"], raw["dsa_public_key"]) != sent:
            return _problem("keys_fingerprint")
        message = wire.keys_message(identity_id, device.user_id, fingerprint,
                                    raw["kem_public_key"], raw["dsa_public_key"])
        if not _verify(_decode(identity["sig_public_key"], KEY_BYTES), message, raw["signature"]):
            return _bad_signature("signature")
        if self.check_dsa_signatures and dsa_verifies(
                raw["dsa_public_key"], message, raw["dsa_signature"]) is False:
            return _error("validation_failed",
                          "dsa_signature does not verify. Only the test service checks this.", 422,
                          field="dsa_signature")
        old = self._keys_records.get(identity_id)
        if old is not None and old["keys_fingerprint"] != body["keys_fingerprint"]:
            return _error("identity_keys_exist", "Other keys are already published", 409)
        record = {key: body[key] for key in ("suite", "kem_public_key", "dsa_public_key", "keys_fingerprint",
                                             "signature", "dsa_signature")}
        record["created_at"] = old["created_at"] if old else _now()
        self._keys_records[identity_id] = record
        if old is None:
            self._announce_recipient(device.user_id)
        return web.json_response({"identity": self.f2_identity(copy.deepcopy(identity))},
                                 status=200 if old else 201)

    def _announce_recipient(self, user_id: int) -> None:
        for vault_id, vault in self._vaults.items():
            if vault["kind"] != "team" or self._vault_format(vault) != 2:
                continue
            entry = next((e for e in self._roster(vault) if e["user_id"] == user_id), None)
            if entry is None:
                continue
            status = self._status(vault, entry)
            if status in {"awaiting_grant", "awaiting_approval"}:
                self.format2_events.append(("vault.recipient_pending", vault_id,
                                            {"user_id": user_id, "status": status}))

    # -- create ---------------------------------------------------------------

    def _team_refusal(self, slug: str, user_id: int) -> Optional[web.Response]:
        """Only an owner or admin of that team creates its vault."""
        if slug != self.team_slug:
            return _not_found()
        vault = self._existing_vault(user_id, slug)
        members = self._team_members(slug)
        if vault is not None:
            role = self._role(vault, user_id)
        elif members:
            role = next((m["role"] for m in members if int(m["user_id"]) == user_id), None)
        else:
            role = "owner"  # The fake keeps no membership for this team.
        if role is None:
            return _not_found()
        return None if role in MANAGER_ROLES else _forbidden()

    def _gate_create(self, request: web.Request, user_id: int, header: Optional[str],
                     body: dict[str, Any]) -> Optional[web.Response]:
        """Exists, id and identity come before ``header_required``; coverage and signatures after it."""
        slug = request.match_info.get("slug")
        if slug is not None:
            refusal = self._team_refusal(slug, user_id)
            if refusal is not None:
                return refusal
        version = body.get("version") if isinstance(body.get("version"), dict) else {}
        existing = self._existing_vault(user_id, slug)
        if header is None and existing is not None and self._created_in_format2(existing):
            return self.client_update_required(request, "vault_format_2")
        if version.get("format") != 2:
            return None
        identity = self._identity(user_id)
        if identity is None:
            return _error("no_identity", "A grantable identity is required", 409)
        if existing is not None:
            return _error("vault_exists", "Vault already exists", 409)
        vault_id = _uuid(body.get("vault_id"))
        if vault_id is None:
            return _problem("vault_id")
        if vault_id in self._vaults:
            return _error("id_conflict", "This id is taken", 409)
        refusal = self._chain_refusal(None, version, 1)
        if refusal is not None:
            return refusal
        if header != "2":
            return self.client_update_required(request, "header_required")
        if not self.format2_upgrades:
            return _disabled()
        if identity["identity_id"] not in self._keys_records:
            return _keys_missing()
        if identity["identity_id"] in self._bundle_sent:
            return _exposed()
        return self._create_vault(user_id, slug, vault_id, identity, body, version)

    def _untrusted(self, identity: dict[str, Any]) -> Optional[web.Response]:
        if identity.get("trust_status") == "compromised":
            return _error("identity_compromised", "Identity is compromised", 409)
        if not identity.get("grantable"):
            return _error("identity_unconfirmed", "Confirm your vault identity first", 409)
        return None

    def _create_vault(self, user_id: int, slug: Optional[str], vault_id: str, identity: dict[str, Any],
                      body: dict[str, Any], version: dict[str, Any]) -> web.Response:
        commitment = _decode(version.get("key_commitment"), wire.KEY_COMMITMENT_BYTES)
        previous = bytes(KEY_BYTES)
        signature = _decode(version.get("signature"), wire.ED25519_SIGNATURE_BYTES)
        if commitment is None:
            return _problem("version.key_commitment")
        if signature is None:
            return _bad_signature("version.signature")
        kind = "team" if slug else "personal"
        scope = f"team:{self.team_id}" if slug else f"user:{user_id}"
        vault = self._new_vault(vault_id, kind, scope, user_id, slug, [user_id])
        vault["name"] = str(body.get("name") or vault["name"])
        vault["grant_policy"] = str(body.get("grant_policy") or "auto")
        if vault["grant_policy"] not in {"auto", "approval"}:
            return _problem("grant_policy")
        recipients, refusal = self._eligible_recipients(vault, body.get("grants"), creating=True)
        if refusal is not None:
            return refusal
        message = wire.version_message(vault_id, scope, 1, commitment, previous, identity["identity_id"])
        if not _verify(_decode(identity["sig_public_key"], KEY_BYTES), message, signature):
            return _bad_signature("version.signature")
        refusal = self._coverage_refusal(recipients, user_id)
        if refusal is not None:
            return refusal
        record = self._version_record(1, commitment, previous, message, signature, identity)
        grants = self._signed_grants(vault, record, recipients, identity)
        if isinstance(grants, web.Response):
            return grants
        # Last: whether the creator and every recipient are trusted.
        for user in [user_id, *grants]:
            refusal = self._untrusted(self._identity(user))
            if refusal is not None:
                return refusal
        vault["versions"] = [record]
        vault["grants"] = grants
        self._vaults[vault_id], self._items[vault_id], self._exposures[vault_id] = vault, {}, []
        answer = self._vault_payload(vault, user_id)
        answer["recommendations"] = [] if slug is None or any(
            user != user_id and self._role(vault, user) in MANAGER_ROLES for user in grants
        ) else ["register_escrow"]
        return web.json_response(answer, status=201)

    @staticmethod
    def _version_record(version: int, commitment: bytes, previous: bytes, message: bytes, signature: bytes,
                        identity: dict[str, Any]) -> dict[str, Any]:
        return {"version": version, "format": 2, "public_key": None, "key_commitment": _b64(commitment),
                "prev_hash": _b64(previous), "record_hash": _b64(wire.record_hash(message, signature)),
                "creator_identity_id": identity["identity_id"], "signature": _b64(signature),
                "created_at": _now(), "retired_at": None}

    def _approval_refusal(self, vault: dict[str, Any], grants: object, caller: int) -> Optional[web.Response]:
        members = self._members(vault)
        for grant in grants if isinstance(grants, list) else []:
            user = grant.get("recipient_user_id") if isinstance(grant, dict) else None
            if (user != caller and user in members and self._identity(user) is not None
                    and self._needs_approval(vault, user)):
                return _error("grant_coverage", "A recipient needs an approval first", 422,
                              recipient_user_id=user, reason="approval_required")
        return None

    def _unapproved_recipient(self, vault: dict[str, Any], grants: object, user_id: int) -> Optional[web.Response]:
        """No grant is taken for a member who needs an approval and has none."""
        if not isinstance(grants, list):
            return None
        for grant in grants:
            recipient = grant.get("recipient_user_id") if isinstance(grant, dict) else None
            if (recipient != user_id and recipient in self._members(vault) and self._identity(recipient)
                    and self._needs_approval(vault, recipient)):
                return _error("grant_coverage", "A recipient needs an approval first", 422,
                              recipient_user_id=recipient, reason="approval_required")
        return None

    def _needs_approval(self, vault: dict[str, Any], user_id: int) -> bool:
        """A member who must be approved before anyone hands them the key."""
        if vault["kind"] != "team" or self._live_grant(vault, user_id):
            return False
        identity = self._identity(user_id)
        entry = next((e for e in self._roster(vault) if e["user_id"] == user_id), {})
        required = vault["grant_policy"] == "approval" or entry.get("status") == "identity_changed"
        return required and not self._approved(vault, user_id, identity["identity_id"])

    def _eligible_recipients(self, vault: dict[str, Any], grants: object, *,
                             creating: bool = False) -> tuple[list[dict[str, Any]], Optional[web.Response]]:
        """Every grant of a create or rotation names an eligible member and that member's identity."""
        if not isinstance(grants, list) or not all(isinstance(g, dict) for g in grants):
            return [], _problem("grants")
        members = self._members(vault)
        seen: set[int] = set()
        for grant in grants:
            user = grant.get("recipient_user_id")
            if not isinstance(user, int) or user not in members or user in seen:
                if creating:
                    return [], _error("grant_coverage", "Not an eligible recipient", 422, recipient_user_id=user)
                return [], _problem("grants.recipient_user_id", "Not an eligible recipient")
            seen.add(user)
            identity = self._identity(user)
            if identity is None or grant.get("recipient_identity_id") != identity["identity_id"]:
                return [], _problem("grants.recipient_identity_id", "Not the recipient's identity")
        return grants, None

    def _coverage_refusal(self, grants: list[dict[str, Any]], caller: int) -> Optional[web.Response]:
        """The caller is among the recipients and every recipient has published keys."""
        users = [grant["recipient_user_id"] for grant in grants]
        if caller not in users:
            return _error("grant_coverage", "Your own grant is missing", 422, missing_self=True)
        if any(self._record_for(user) is None for user in users):
            return _keys_missing()
        return None

    def _grant_recipients(self, vault: dict[str, Any], grants: object,
                          caller: int) -> tuple[list[dict[str, Any]], Optional[web.Response]]:
        """The grants of a rotation: eligible, trusted, covering, with keys and approved."""
        recipients, refusal = self._eligible_recipients(vault, grants)
        if refusal is not None:
            return [], refusal
        for grant in recipients:
            user = grant["recipient_user_id"]
            identity = self._identity(user)
            if identity.get("trust_status") == "compromised" or not identity.get("grantable"):
                reason = "identity_compromised" if identity.get("trust_status") == "compromised" \
                    else "identity_unconfirmed"
                return [], _error("grant_coverage", "A recipient cannot be granted", 422,
                                  recipient_user_id=user, reason=reason)
        refusal = self._coverage_refusal(recipients, caller) or self._approval_refusal(vault, recipients, caller)
        return ([], refusal) if refusal is not None else (recipients, None)

    def _grant_row(self, vault: dict[str, Any], record: dict[str, Any], grant: dict[str, Any],
                   granter: dict[str, Any]) -> Optional[dict[str, Any]]:
        """The stored grant, or None when its sealed key or signature is not right."""
        sealed = _sealed(grant.get("sealed_private_key"), wire.SEALED_GRANT_BYTES)
        signature = _decode(grant.get("signature"), wire.ED25519_SIGNATURE_BYTES)
        user = grant["recipient_user_id"]
        recipient = self._identity(user)
        keys = self._keys_records[recipient["identity_id"]]
        if sealed is None or signature is None:
            return None
        message = wire.grant_message(
            vault["vault_id"], vault["scope"], record["version"], _decode(record["key_commitment"]), user,
            recipient["identity_id"], bytes.fromhex(recipient["fingerprint"]),
            bytes.fromhex(keys["keys_fingerprint"]), sealed, granter["identity_id"])
        if not _verify(_decode(granter["sig_public_key"], KEY_BYTES), message, signature):
            return None
        return {"grant_id": str(uuid.uuid4()), "version": record["version"], "sealed_private_key": _b64(sealed),
                "granter_identity_id": granter["identity_id"], "signature": _b64(signature), "created_at": _now()}

    def _signed_grants(self, vault: dict[str, Any], record: dict[str, Any], recipients: list[dict[str, Any]],
                       granter: dict[str, Any]) -> "dict[int, dict[str, Any]] | web.Response":
        rows: dict[int, dict[str, Any]] = {}
        for index, grant in enumerate(recipients):
            row = self._grant_row(vault, record, grant, granter)
            if row is None:
                if _sealed(grant.get("sealed_private_key"), wire.SEALED_GRANT_BYTES) is None:
                    return _problem(f"grants[{index}].sealed_private_key")
                return _bad_signature(f"grants[{index}].signature")
            rows[grant["recipient_user_id"]] = row
        return rows

    # -- grants and approvals -------------------------------------------------

    def _without_live_grant(self, vault: dict[str, Any], user_id: int) -> Optional[web.Response]:
        if self._live_grant(vault, user_id):
            return None
        recovery = self._access_recovery(vault, user_id)
        if recovery and recovery["state"] in {"escrow", "locked_out"}:
            return _error("sole_owner_locked_out", "Nobody can give you the key back", 409,
                          recovery=recovery["state"], escrow_ids=recovery["escrow_ids"])
        return _forbidden()

    @staticmethod
    def _grant_lists_refusal(body: dict[str, Any]) -> Optional[web.Response]:
        """``grants`` may be left out only beside ``escrow_grants``; neither may be anything but objects."""
        if "grants" not in body and "escrow_grants" not in body:
            return _problem("grants")
        for name in ("grants", "escrow_grants"):
            rows = body.get(name, [])
            if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
                return _problem(name)
        for index, row in enumerate(body.get("escrow_grants", [])):
            if _uuid(row.get("escrow_id")) is None:
                return _problem(f"escrow_grants[{index}].escrow_id")
            if _decode(row.get("signature"), wire.ED25519_SIGNATURE_BYTES) is None:
                return _problem(f"escrow_grants[{index}].signature")
        return None

    def _escrow_shape_refusal(self, vault_format: int, grants: list[dict[str, Any]]) -> Optional[web.Response]:
        for index, grant in enumerate(grants):
            if _sealed_for_recovery({"format": vault_format}, grant.get("sealed_private_key")) is None:
                return _problem(f"escrow_grants[{index}].sealed_private_key")
        return None

    def _format1_grants(self, request: web.Request, vault: dict[str, Any], user_id: int,
                        header: Optional[str], body: dict[str, Any]) -> Optional[web.Response]:
        if body.get("version") != vault["current_version"]:
            return _version_conflict(vault["current_version"]) if isinstance(body.get("version"), int) else None
        if body.get("format") == 2:
            return _problem("format")
        for grant in body.get("grants") or []:
            if isinstance(grant, dict) and _size_of(grant.get("sealed_private_key")) == wire.SEALED_GRANT_BYTES:
                return _problem("grants.sealed_private_key")
        refusal = self._unapproved_recipient(vault, body.get("grants"), user_id)
        if refusal is not None:
            return refusal
        if "escrow_grants" not in body:
            return None
        escrow_grants = body["escrow_grants"]
        refusal = (self._without_live_grant(vault, user_id) or self._grant_lists_refusal(body)
                   or self._untrusted(self._identity(user_id))
                   or self._escrow_shape_refusal(1, escrow_grants))
        if refusal is not None:
            return refusal
        status, answer = self.add_grants(
            vault["vault_id"], {"version": body["version"], "grants": body.get("grants", [])}, user_id)
        if status == 200:
            answer.update(self._grant_recovery_keys(
                vault, vault["versions"][-1], escrow_grants, self._identity(user_id)))
        return web.json_response(answer, status=status)

    def _format2_grants(self, request: web.Request, vault: dict[str, Any], user_id: int,
                        header: Optional[str], body: dict[str, Any]) -> web.Response:
        refusal = self._without_live_grant(vault, user_id)
        if refusal is not None:
            return refusal
        if body.get("version") != vault["current_version"]:
            return _version_conflict(vault["current_version"])
        if body.get("format") != 2:
            return _downgrade()
        refusal = self._grant_lists_refusal(body)
        if refusal is not None:
            return refusal
        grants, escrow_grants = body.get("grants", []), body.get("escrow_grants", [])
        granter = self._identity(user_id)
        refusal = self._untrusted(granter)
        if refusal is not None:
            return refusal
        for index, grant in enumerate(grants):
            if _sealed(grant.get("sealed_private_key"), wire.SEALED_GRANT_BYTES) is None:
                return _problem(f"grants[{index}].sealed_private_key")
        refusal = self._escrow_shape_refusal(2, escrow_grants)
        if refusal is not None:
            return refusal
        record = vault["versions"][-1]
        accepted, skipped = [], []
        for grant in grants:
            user = grant.get("recipient_user_id")
            reason = self._skip_reason(vault, grant)
            row = None if reason else self._grant_row(vault, record, grant, granter)
            if reason is None and row is None:
                reason = "invalid_signature"
            if reason:
                skipped.append({"recipient_user_id": user, "reason": reason})
                continue
            vault["grants"][user] = row
            self._mark_granted(vault, user)
            accepted.append({"recipient_user_id": user, "recipient_identity_id": grant["recipient_identity_id"],
                             "grant_id": row["grant_id"]})
            self.format2_events.append(("vault.grant_received", vault["vault_id"], {"user_id": user}))
        answer: dict[str, Any] = {"accepted": accepted, "skipped": skipped}
        if "escrow_grants" in body:
            answer.update(self._grant_recovery_keys(vault, record, escrow_grants, granter))
        return web.json_response(answer)

    def _skip_reason(self, vault: dict[str, Any], grant: dict[str, Any]) -> Optional[str]:
        user = grant.get("recipient_user_id")
        if not isinstance(user, int) or user not in self._members(vault):
            return "not_eligible"
        identity = self._identity(user)
        if identity is None or grant.get("recipient_identity_id") != identity["identity_id"]:
            return "identity_mismatch"
        if identity.get("trust_status") == "compromised":
            return "identity_compromised"
        if not identity.get("grantable"):
            return "identity_unconfirmed"
        if identity["identity_id"] not in self._keys_records:
            return "identity_keys_missing"
        if self._live_grant(vault, user):
            return "already_granted"
        if self._needs_approval(vault, user):
            return "approval_required"
        return None

    @staticmethod
    def _mark_granted(vault: dict[str, Any], user_id: int) -> None:
        for entry in vault["roster"]:
            if entry["user_id"] == user_id:
                entry["status"], entry["grant_status"] = "granted", "granted"

    def _format1_approve_recipient(self, request: web.Request, vault: dict[str, Any], user_id: int,
                                   header: Optional[str], body: dict[str, Any]) -> Optional[web.Response]:
        if "keys_fingerprint" not in body:
            return self._keep_keys_approval(request, vault, user_id, body)
        if self._role(vault, user_id) not in MANAGER_ROLES:
            return _not_found()
        return self._approve(request, vault, user_id, body)

    def _keep_keys_approval(self, request: web.Request, vault: dict[str, Any], user_id: int,
                            body: dict[str, Any]) -> Optional[web.Response]:
        """A format 1 approval never replaces a stored ``keys_fingerprint``."""
        recipient = request.match_info["user_id"]
        stored = vault.get("approvals", {}).get(int(recipient)) if recipient.isdigit() else None
        if (not isinstance(stored, dict) or not stored.get("keys_fingerprint")
                or stored["_identity_id"] != body.get("identity_id")):
            return None
        status, answer = self.approve_recipient(vault["vault_id"], recipient, body, user_id)
        vault["approvals"][int(recipient)] = stored
        return web.json_response(answer, status=status)

    def _format2_approve_recipient(self, request: web.Request, vault: dict[str, Any], user_id: int,
                                   header: Optional[str], body: dict[str, Any]) -> web.Response:
        return self._approve(request, vault, user_id, body)

    def _approve(self, request: web.Request, vault: dict[str, Any], user_id: int,
                 body: dict[str, Any]) -> web.Response:
        """An approval that names the recipient's keys (required in a format 2 vault)."""
        recipient = request.match_info["user_id"]
        if not recipient.isdigit() or int(recipient) not in self._members(vault):
            return _not_found()
        target_user = int(recipient)
        if target_user == user_id:
            return _forbidden("self_approval")
        refusal = self._without_live_grant(vault, user_id)
        if refusal is not None:
            return refusal
        approver, target = self._identity(user_id), self._identity(target_user)
        if target is None:
            return _error("identity_mismatch", "The identity changed", 409, current_keys_fingerprint=None)
        refusal = self._untrusted(target)
        if refusal is not None:
            return refusal
        keys = self._keys_records.get(target["identity_id"])
        current = None if keys is None else keys["keys_fingerprint"]
        sent = body.get("keys_fingerprint")
        if sent is None:
            return _problem("keys_fingerprint")
        if (body.get("identity_id") != target["identity_id"] or body.get("fingerprint") != target["fingerprint"]
                or sent != current):
            return _error("identity_mismatch", "The identity changed", 409, current_keys_fingerprint=current)
        signature = _decode(body.get("approval_signature"), wire.ED25519_SIGNATURE_BYTES)
        if signature is None:
            return _bad_signature("approval_signature")
        message = wire.approval_message(
            vault["vault_id"], target_user, target["identity_id"], bytes.fromhex(target["fingerprint"]),
            bytes.fromhex(current), approver["identity_id"])
        if not _verify(_decode(approver["sig_public_key"], KEY_BYTES), message, signature):
            return _bad_signature("approval_signature")
        row = self._approval_row(target, user_id, "cli", body["approval_signature"], current)
        row["approver_identity_id"] = approver["identity_id"]  # the roster names it, as for format 1
        vault.setdefault("approvals", {})[target_user] = row
        return web.json_response({"approved": True, "recipient_user_id": target_user,
                                  "recipient_identity_id": target["identity_id"]})

    # -- rotation and upgrade -------------------------------------------------

    def _format1_rotate(self, request: web.Request, vault: dict[str, Any], user_id: int,
                        header: Optional[str], body: dict[str, Any]) -> Optional[web.Response]:
        version = body.get("version") if isinstance(body.get("version"), dict) else {}
        if version.get("format") == 2:
            return self._upgrade(request, vault, user_id, header, body)
        if body.get("expected_version") != vault["current_version"]:
            return None
        if "escrow_grants" in body and not isinstance(body["escrow_grants"], list):
            return _problem("escrow_grants")
        refusal = self._approval_refusal(vault, body.get("grants"), user_id)
        if refusal is not None:
            return refusal
        if "key_commitment" in version:
            return _problem("version.key_commitment")
        for name, size in (("grants", wire.SEALED_GRANT_BYTES), ("escrow_grants", wire.SEALED_GRANT_BYTES)):
            for grant in body.get(name) or []:
                if isinstance(grant, dict) and _size_of(grant.get("sealed_private_key")) == size:
                    return _problem(f"{name}.sealed_private_key")
        for record in body.get("item_rewraps") or []:
            if isinstance(record, dict) and _size_of(record.get("wrapped_item_key")) == wire.ITEM_WRAP_BYTES:
                return _problem("item_rewraps.wrapped_item_key")
        if not any(i in self._recovery_records for i in self._live_recovery_keys(vault["vault_id"])) \
                and not body.get("escrow_grants"):
            return None
        return self._format1_rotate_with_recovery_keys(vault, user_id, body)

    def _format1_rotate_with_recovery_keys(self, vault: dict[str, Any], user_id: int,
                                           body: dict[str, Any]) -> Optional[web.Response]:
        """Cover the recovery keys first, then let the format 1 rotation do the rest."""
        identity = self._identity(user_id)
        version = body.get("version") if isinstance(body.get("version"), dict) else {}
        public_key = _decode(version.get("public_key"), KEY_BYTES)
        if identity is None or public_key is None or self._role(vault, user_id) not in MANAGER_ROLES:
            return None
        record = {"version": vault["current_version"] + 1, "public_key": version["public_key"]}
        rows = self._recovery_grant_rows(vault, record, body.get("escrow_grants", []), identity)
        if isinstance(rows, web.Response):
            return rows
        missing = [r["escrow_id"] for r in self._trusted_recovery_keys(vault) if r["escrow_id"] not in rows]
        if missing:
            return _error("grant_coverage", "A recovery key is not covered", 422, missing_escrow_ids=missing)
        status, answer = self.rotate(vault["vault_id"], body, user_id)
        if status == 200:
            self._apply_recovery_grants(vault, rows)
            answer["vault"] = self._vault_payload(vault, user_id)
        return web.json_response(answer, status=status)

    def _apply_recovery_grants(self, vault: dict[str, Any], rows: dict[str, dict[str, Any]]) -> None:
        """After a new key version: covered keys get their grant, every other key is gone."""
        live = self._escrows.get(vault["vault_id"], [])
        for escrow_id in live:
            record = self._recovery_records.get(escrow_id)
            if record is not None and escrow_id not in rows:
                record["revoked_at"], record["_grant"], record["_owner_tags"] = _now(), None, []
        for escrow_id, row in rows.items():
            self._recovery_records[escrow_id]["_grant"] = row
        self._escrows[vault["vault_id"]] = list(rows)

    def _upgrade(self, request: web.Request, vault: dict[str, Any], user_id: int,
                 header: Optional[str], body: dict[str, Any]) -> web.Response:
        role = self._role(vault, user_id)
        if role is None or role == "viewer":
            return _not_found()
        if role not in MANAGER_ROLES:
            return _forbidden()
        refusal = self._without_live_grant(vault, user_id) or self._untrusted(self._identity(user_id))
        if refusal is not None:
            return refusal
        # The version and the chain come before anything about the format.
        if type(body.get("expected_version")) is not int:
            return _problem("expected_version")
        if body["expected_version"] != vault["current_version"]:
            return _version_conflict(vault["current_version"])
        refusal = self._chain_refusal(vault["versions"][-1], body.get("version"), vault["current_version"] + 1)
        if refusal is not None:
            return refusal
        if header != "2":
            return self.client_update_required(request, "header_required")
        if not self.format2_upgrades:
            return _disabled()
        identity = self._identity(user_id)
        if identity["identity_id"] not in self._keys_records:
            return _keys_missing()
        if identity["identity_id"] in self._bundle_sent:
            return _exposed()
        old_keys = self._format1_recovery_key_ids(vault["vault_id"])
        if old_keys and user_id != self._owner_user_id(vault):
            return _forbidden("escrow_owner_only")
        if body.get("escrow_grants") not in (None, []):
            return _problem("escrow_grants")
        for grant in body.get("grants") or []:
            user = grant.get("recipient_user_id") if isinstance(grant, dict) else None
            if isinstance(user, int) and self._record_for(user) is None:
                return _keys_missing()
        return self._new_key_version(vault, user_id, body, upgrade=True)

    def _format2_rotate(self, request: web.Request, vault: dict[str, Any], user_id: int,
                        header: Optional[str], body: dict[str, Any]) -> web.Response:
        refusal = self._without_live_grant(vault, user_id) or self._untrusted(self._identity(user_id))
        if refusal is not None:
            return refusal
        return self._new_key_version(vault, user_id, body, upgrade=False)

    @staticmethod
    def _chain_refusal(previous: Optional[dict[str, Any]], version: object, number: int) -> Optional[web.Response]:
        """``version.version`` and ``version.prev_hash`` against the head (None: the first record)."""
        version = version if isinstance(version, dict) else {}
        if version.get("version") != number:
            return _problem("version.version")
        expected = bytes(KEY_BYTES) if previous is None else _decode(previous["record_hash"], KEY_BYTES)
        if _decode(version.get("prev_hash"), KEY_BYTES) != expected:
            return _problem("version.prev_hash")
        return None

    def _new_key_version(self, vault: dict[str, Any], user_id: int, body: dict[str, Any], *,
                         upgrade: bool) -> web.Response:
        """A rotation that ends in format 2. Everything is checked before anything changes."""
        old = vault["current_version"]
        version = body.get("version") if isinstance(body.get("version"), dict) else {}
        if body.get("expected_version") != old:
            return _version_conflict(old)
        if version.get("format") != 2:
            return _downgrade()
        identity = self._identity(user_id)
        previous_record = vault["versions"][-1]
        refusal = self._chain_refusal(previous_record, version, old + 1)
        if refusal is not None:
            return refusal
        previous = _decode(version["prev_hash"], KEY_BYTES)
        commitment = _decode(version.get("key_commitment"), wire.KEY_COMMITMENT_BYTES)
        if commitment is None:
            return _problem("version.key_commitment")
        signature = _decode(version.get("signature"), wire.ED25519_SIGNATURE_BYTES)
        message = wire.version_message(vault["vault_id"], vault["scope"], old + 1, commitment, previous,
                                       identity["identity_id"])
        if signature is None or not _verify(_decode(identity["sig_public_key"], KEY_BYTES), message, signature):
            return _bad_signature("version.signature")
        record = self._version_record(old + 1, commitment, previous, message, signature, identity)
        rewraps = self._format2_rewraps(vault, body.get("item_rewraps"), old + 1, identity)
        if isinstance(rewraps, web.Response):
            return rewraps
        recipients, refusal = self._grant_recipients(vault, body.get("grants"), user_id)
        if refusal is not None:
            return refusal
        grants = self._signed_grants(vault, record, recipients, identity)
        if isinstance(grants, web.Response):
            return grants
        escrow_grants = body.get("escrow_grants", [])
        recovery = self._recovery_grant_rows(vault, record, [] if upgrade else escrow_grants, identity)
        if isinstance(recovery, web.Response):
            return recovery
        trusted = [] if upgrade else [r["escrow_id"] for r in self._trusted_recovery_keys(vault)]
        missing = [i for i in trusted if i not in recovery]
        if missing:
            return _error("grant_coverage", "A recovery key is not covered", 422, missing_escrow_ids=missing)
        return self._commit_key_version(vault, identity, record, grants, recovery, rewraps, upgrade)

    def _commit_key_version(self, vault: dict[str, Any], identity: dict[str, Any], record: dict[str, Any],
                            grants: dict[int, Any], recovery: dict[str, Any],
                            rewraps: list[tuple[str, str, str]], upgrade: bool) -> web.Response:
        vault_id, old = vault["vault_id"], vault["current_version"]
        vault["versions"][-1]["retired_at"] = _now()
        vault["versions"].append(record)
        vault["current_version"] = record["version"]
        vault["grants"] = grants
        for user in grants:
            self._mark_granted(vault, user)
        items = self._items.setdefault(vault_id, {})
        for item_id, wrapped, wrap_signature in rewraps:
            items[item_id].update({
                "key_version": record["version"], "wrapped_item_key": wrapped, "wrap_signature": wrap_signature,
                "wrapper_identity_id": identity["identity_id"], "updated_at": _now(),
            })
        if upgrade:
            for item in items.values():
                if item.get("deleted_at"):
                    item["wrapped_item_key"] = None
        # Recovery keys the current owner did not register, and on an upgrade all format 1 ones, are gone.
        self._apply_recovery_grants(vault, recovery)
        vault["rotation"] = {"required": False, "required_since": None, "reasons": [], "last_rotated_at": _now()}
        skipped = []
        for entry in self._roster(vault) if vault["kind"] == "team" else []:
            status = self._status(vault, entry)
            if status in {"awaiting_identity", "awaiting_update", "identity_changed", "awaiting_approval",
                          "awaiting_grant"}:
                skipped.append({"user_id": entry["user_id"], "status": status})
        self.format2_events.append(("vault.rotated", vault_id, {"version": record["version"]}))
        self.format2_events.extend(("vault.grant_received", vault_id, {"user_id": user}) for user in grants)
        return web.json_response({
            "current_version": record["version"], "retired_version": old, "items_rewrapped": len(rewraps),
            "grants_created": len(grants), "skipped_recipients": skipped,
            "rotation": {"required": False, "required_since": None, "reasons": []},
        })

    def _format2_rewraps(self, vault: dict[str, Any], records: object, version: int,
                         identity: dict[str, Any]) -> "list[tuple[str, str, str]] | web.Response":
        items = self._items.get(vault["vault_id"], {})
        live = {item_id: item for item_id, item in items.items() if not item.get("deleted_at")}
        if not isinstance(records, list) or not all(isinstance(r, dict) for r in records):
            return _problem("item_rewraps")
        sent = [str(r.get("item_id")) for r in records]
        missing = sorted(set(live) - set(sent))
        unknown = sorted(set(sent) - set(live))
        stale = [{"item_id": r["item_id"], "current_revision": live[r["item_id"]]["revision"]}
                 for r in records if r.get("item_id") in live and r.get("revision") != live[r["item_id"]]["revision"]]
        if missing or unknown or stale or len(sent) != len(set(sent)):
            return _error("item_set_changed", "The vault's items changed", 409,
                          missing=missing, stale=stale, unknown=unknown)
        signer = _decode(identity["sig_public_key"], KEY_BYTES)
        out = []
        for index, record in enumerate(records):
            item = live[record["item_id"]]
            wrapped = _sealed(record.get("wrapped_item_key"), wire.ITEM_WRAP_BYTES)
            if wrapped is None:
                return _problem(f"item_rewraps[{index}].wrapped_item_key")
            signature = _decode(record.get("wrap_signature"), wire.ED25519_SIGNATURE_BYTES)
            message = wire.item_wrap_message(
                vault["vault_id"], item["item_id"], item["revision"], version, wrapped,
                _decode(item["ciphertext_sha256"]) or b"", identity["identity_id"])
            if signature is None or not _verify(signer, message, signature):
                return _bad_signature(f"item_rewraps[{index}].wrap_signature")
            out.append((item["item_id"], record["wrapped_item_key"], record["wrap_signature"]))
        return out

    # -- vault settings ---------------------------------------------------------

    def _update_vault(self, vault: dict[str, Any], user_id: int, body: dict[str, Any]) -> web.Response:
        name, policy = body.get("name", vault["name"]), body.get("grant_policy", vault["grant_policy"])
        if not isinstance(name, str) or not name:
            return _problem("name")
        if policy not in {"auto", "approval"}:
            return _problem("grant_policy")
        vault.update({"name": name, "grant_policy": policy, "updated_at": _now()})
        return web.json_response(self._vault_payload(vault, user_id))

    def _format1_vault_update(self, request: web.Request, vault: dict[str, Any], user_id: int,
                              header: Optional[str], body: dict[str, Any]) -> web.Response:
        return self._update_vault(vault, user_id, body)

    def _format2_vault_update(self, request: web.Request, vault: dict[str, Any], user_id: int,
                              header: Optional[str], body: dict[str, Any]) -> web.Response:
        return self._update_vault(vault, user_id, body)

    # -- items ----------------------------------------------------------------

    def _format1_item_put(self, request: web.Request, vault: dict[str, Any], user_id: int,
                          header: Optional[str], body: dict[str, Any]) -> Optional[web.Response]:
        current = vault["current_version"]
        if (_size_of(body.get("wrapped_item_key")) == wire.ITEM_WRAP_BYTES
                and self._role(vault, user_id) in MANAGER_ROLES):
            if body.get("key_version") != current:
                return _error("key_version_stale", "The vault key changed", 409, current_version=current)
            return _problem("wrapped_item_key")
        return None

    def _format2_item_put(self, request: web.Request, vault: dict[str, Any], user_id: int,
                          header: Optional[str], body: dict[str, Any]) -> web.Response:
        if not self._live_grant(vault, user_id):
            return _forbidden("grant_required")
        vault_id, item_id = vault["vault_id"], request.match_info["item_id"]
        item_type = body.get("type")
        if _uuid(item_id) is None or not isinstance(item_type, str) or not item_type:
            return _problem("type")
        nonce, ciphertext = _decode(body.get("nonce"), ITEM_NONCE_BYTES), _decode(body.get("ciphertext"))
        if nonce is None:
            return _problem("nonce")
        if ciphertext is None or len(ciphertext) < 16:
            return _problem("ciphertext")
        if len(ciphertext) > ITEM_MAX_CIPHERTEXT_BYTES:
            return _error("item_too_large", "The item is too large", 413)
        if vault_id in self._rotation_due_on_item_write:
            self._rotation_due_on_item_write.discard(vault_id)
            self._mark_rotation_due(vault)
        old = self._items.setdefault(vault_id, {}).get(item_id)
        refusal = self._item_state_refusal(vault, item_id, body, old)
        if refusal is not None:
            return refusal
        identity = self._identity(user_id)
        wrapped = _sealed(body.get("wrapped_item_key"), wire.ITEM_WRAP_BYTES)
        if wrapped is None:
            if _size_of(body.get("wrapped_item_key")) == wire.FORMAT1_ITEM_WRAP_BYTES:
                return _downgrade()
            return _problem("wrapped_item_key")
        fingerprint = body.get("public_fingerprint")
        if item_type in {"ssh_key", "break_glass"} and not (
                isinstance(fingerprint, str) and SSH_FINGERPRINT.fullmatch(fingerprint)):
            return _problem("public_fingerprint")
        if fingerprint is not None and not isinstance(fingerprint, str):
            return _problem("public_fingerprint")
        if body.get("author_identity_id") != identity["identity_id"] or body.get(
                "wrapper_identity_id", identity["identity_id"]) != identity["identity_id"]:
            return _problem("author_identity_id")
        signer = _decode(identity["sig_public_key"], KEY_BYTES)
        digest = hashlib.sha256(ciphertext).digest()
        revision = body["revision"]
        checks = (
            ("content_signature", wire.item_content_message(
                vault_id, item_id, item_type, revision, nonce, digest, fingerprint, identity["identity_id"])),
            ("wrap_signature", wire.item_wrap_message(
                vault_id, item_id, revision, vault["current_version"], wrapped, digest, identity["identity_id"])),
        )
        for field, message in checks:
            signature = _decode(body.get(field), wire.ED25519_SIGNATURE_BYTES)
            if signature is None or not _verify(signer, message, signature):
                return _bad_signature(field)
        stored = copy.deepcopy(body)
        stored.pop("expected_revision", None)
        stored.update({
            "item_id": item_id, "vault_id": vault_id, "revision": revision, "ciphertext_sha256": _b64(digest),
            "expected_revision": body.get("expected_revision"), "wrapper_identity_id": identity["identity_id"],
            "created_at": old.get("created_at", _now()) if old else _now(), "updated_at": _now(),
            "deleted_at": None,
        })
        self._note_item_write(vault_id, item_id, old, stored)
        self._items[vault_id][item_id] = stored
        return web.json_response(self.f2_item(copy.deepcopy(stored)), status=201 if old is None else 200)

    def _format2_item_delete(self, request: web.Request, vault: dict[str, Any], user_id: int,
                             header: Optional[str], body: dict[str, Any]) -> web.Response:
        """A delete is signed, keeps the last content revision and purges what opens the item."""
        vault_id, item_id = vault["vault_id"], request.match_info["item_id"]
        item = self._items.get(vault_id, {}).get(item_id)
        identity = self._identity(user_id)
        revision = body.get("revision")
        if item is not None and not item.get("deleted_at") and revision == item["revision"] + 1:
            if identity is None or body.get("deleter_identity_id") != identity["identity_id"]:
                return _problem("deleter_identity_id")
            signature = _decode(body.get("signature"), wire.ED25519_SIGNATURE_BYTES)
            message = wire.item_tombstone_message(vault_id, item_id, revision, identity["identity_id"])
            if signature is None or not _verify(_decode(identity["sig_public_key"], KEY_BYTES), message, signature):
                return _bad_signature("signature")
        status, answer = self.delete_item(vault_id, item_id, body, user_id)
        if status != 200:
            return web.json_response(answer, status=status)
        item["revision"] = revision - 1
        item.pop("ciphertext", None)
        if self.format2_clear_wraps_on_delete:
            item["wrapped_item_key"] = None
        item.update({"deleted": True, "tombstone": {
            "revision": revision, "deleter_identity_id": identity["identity_id"],
            "signature": body["signature"], "deleted_at": item["deleted_at"]}})
        return web.json_response(self.item_payload(item))

    def _format1_item_delete(self, request: web.Request, vault: dict[str, Any], user_id: int,
                             header: Optional[str], body: dict[str, Any]) -> Optional[web.Response]:
        if not self.format2_clear_wraps_on_delete or self._role(vault, user_id) not in MANAGER_ROLES:
            return None
        vault_id, item_id = vault["vault_id"], request.match_info["item_id"]
        status, answer = self.delete_item(vault_id, item_id, body, user_id)
        if status == 200:
            self._items[vault_id][item_id]["wrapped_item_key"] = None
        return web.json_response(answer, status=status)

    def _format2_item_read(self, request: web.Request, vault: dict[str, Any], user_id: int,
                           header: Optional[str], body: dict[str, Any]) -> Optional[web.Response]:
        item = self._items.get(vault["vault_id"], {}).get(request.match_info["item_id"])
        if item is None or not item.get("tombstone") or vault["grants"].get(user_id) is None:
            return None
        return _error("item_deleted", "Item deleted", 410, tombstone=item["tombstone"])

    def _item_state_refusal(self, vault: dict[str, Any], item_id: str, body: dict[str, Any],
                            old: Optional[dict[str, Any]]) -> Optional[web.Response]:
        vault_id, current = vault["vault_id"], vault["current_version"]
        app_key = self._app_key_refusal(vault, vault_id, item_id, body, old)
        if app_key is not None:
            return web.json_response(app_key[1], status=app_key[0])
        if old is not None and old.get("deleted_at"):
            return _error("item_deleted", "Item already deleted", 409)
        stored = old["revision"] if old else 0
        expected, revision = body.get("expected_revision"), body.get("revision")
        if type(expected) is not int or expected != stored or type(revision) is not int or revision != stored + 1:
            return _error("revision_conflict", "Item revision changed", 409, current_revision=stored)
        if body.get("key_version") != current:
            return _error("key_version_stale", "The vault key changed", 409, current_version=current)
        if vault["rotation"].get("required"):
            return _error("vault_rotation_required", "Rotate the vault key before changing item content.", 409,
                          current_version=current)
        fingerprint = body.get("public_fingerprint")
        if self._has("duplicate_item") and fingerprint is not None and (
                old is None or old.get("public_fingerprint") != fingerprint):
            twin = next((other for other, row in self._items[vault_id].items() if other != item_id
                         and not row.get("deleted_at") and row.get("public_fingerprint") == fingerprint), None)
            if twin is not None:
                return _error("duplicate_item", "This key is already stored in this vault", 409,
                              existing_item_id=twin)
        return None

    def _note_item_write(self, vault_id: str, item_id: str, old: Optional[dict[str, Any]],
                         new: dict[str, Any]) -> None:
        """``key_changed_at``: the last write that changed the fingerprint; any write of an item without one."""
        fingerprint = new.get("public_fingerprint")
        if old is None or fingerprint is None or old.get("public_fingerprint") != fingerprint:
            self._key_changed_at[(vault_id, item_id)] = _now()

    # -- recovery keys -----------------------------------------------------------

    def _recovery_caller_refusal(self, identity: Optional[dict[str, Any]]) -> Optional[web.Response]:
        if identity is None:
            return _error("no_identity", "No active identity", 409)
        refusal = self._untrusted(identity)
        if refusal is not None:
            return refusal
        if identity["identity_id"] not in self._keys_records:
            return _keys_missing()
        if identity["identity_id"] in self._bundle_sent:
            return _exposed()
        return None

    def register_recovery_key(self, vault_id: str, body: dict[str, Any], user_id: int) -> tuple[int, Any]:
        """A test control: register a format 1 recovery key as *user_id*, with the checks of the route."""
        with self._lock:
            response = self._format1_recovery_key_add(None, self._vaults[vault_id], user_id, None, body)
        return response.status, json.loads(response.body)

    def recovery_keys_without_grant(self, vault_id: str) -> list[bool]:
        """A test read: for each live recovery key of the vault, whether it has no copy of the vault key."""
        with self._lock:
            return [self._recovery_records[i]["_grant"] is None for i in self._live_recovery_keys(vault_id)]

    def _format1_recovery_key_add(self, request: web.Request, vault: dict[str, Any], user_id: int,
                                  header: Optional[str], body: dict[str, Any]) -> web.Response:
        if body.get("format") == 2:
            return _problem("format")
        if "owner_tag" in body:
            return _problem("owner_tag")
        if user_id != self._owner_user_id(vault):
            return _forbidden()
        identity = self._identity(user_id)
        if identity is None:
            return _error("no_identity", "No active identity", 409)
        refusal = self._untrusted(identity)
        if refusal is not None:
            return refusal
        public_key = _decode(body.get("enc_public_key"), KEY_BYTES)
        if public_key is None:
            return _problem("enc_public_key")
        return self._store_recovery_key(
            vault, user_id, identity, body,
            lambda escrow_id, label: wire.format1_recovery_key_message(
                vault["vault_id"], escrow_id, public_key, label, identity["identity_id"]),
            {"format": 1, "enc_public_key": body["enc_public_key"], "kem_public_key": None,
             "proof_public_key": None})

    def _store_recovery_key(self, vault: dict[str, Any], user_id: int, identity: dict[str, Any],
                            body: dict[str, Any], message: Any, keys: dict[str, Any]) -> web.Response:
        """What both formats check and keep once the caller and the public keys are good."""
        escrow_id, label = _uuid(body.get("escrow_id")), body.get("label")
        if escrow_id is None:
            return _problem("escrow_id")
        if not _label_ok(label):
            return _problem("label")
        if escrow_id in self._recovery_records:
            return _error("id_conflict", "This id is taken", 409)
        if len(self._live_recovery_keys(vault["vault_id"])) >= MAX_RECOVERY_KEYS:
            return _error("escrow_limit_reached", "Too many recovery keys", 409, max=MAX_RECOVERY_KEYS)
        signature = _decode(body.get("signature"), wire.ED25519_SIGNATURE_BYTES)
        if signature is None or not _verify(
                _decode(identity["sig_public_key"], KEY_BYTES), message(escrow_id, label), signature):
            return _bad_signature("signature")
        record = {
            "escrow_id": escrow_id, "label": label, **keys,
            "owner_identity_id": identity["identity_id"], "signature": body["signature"],
            "created_at": _now(), "revoked_at": None, "_user_id": user_id, "_grant": None, "_registered": time.time(),
        }
        self._recovery_records[escrow_id] = record
        self._escrows.setdefault(vault["vault_id"], []).append(escrow_id)
        return web.json_response(self._public_recovery_key(record), status=201)

    def _format2_recovery_key_add(self, request: web.Request, vault: dict[str, Any], user_id: int,
                                  header: Optional[str], body: dict[str, Any]) -> web.Response:
        if user_id != self._owner_user_id(vault):
            return _forbidden()
        if body.get("format") != 2:
            return _downgrade()
        identity = self._identity(user_id)
        refusal = self._recovery_caller_refusal(identity)
        if refusal is not None:
            return refusal
        kem = _decode(body.get("kem_public_key"), wire.KEM_PUBLIC_BYTES)
        proof_key = _decode(body.get("proof_public_key"), KEY_BYTES)
        tag = _decode(body.get("owner_tag"), OWNER_TAG_BYTES)
        for field, value in (("kem_public_key", kem), ("proof_public_key", proof_key), ("owner_tag", tag)):
            if value is None:
                return _problem(field)
        return self._store_recovery_key(
            vault, user_id, identity, body,
            lambda escrow_id, label: wire.recovery_key_message(
                vault["vault_id"], escrow_id, label, kem, proof_key, identity["identity_id"]),
            {"format": 2, "enc_public_key": None, "kem_public_key": body["kem_public_key"],
             "proof_public_key": body["proof_public_key"],
             "_owner_tags": [{"identity_id": identity["identity_id"], "owner_tag": body["owner_tag"]}]})

    def _public_recovery_key(self, record: dict[str, Any]) -> dict[str, Any]:
        public = {key: copy.deepcopy(value) for key, value in record.items() if not key.startswith("_")}
        public["owner_tags"] = copy.deepcopy(record.get("_owner_tags", []))
        if not self._omit_grant_fields:
            public["granted_version"] = (record["_grant"] or {}).get("version")
            public["grant_proof"] = self._grant_proof(record)
        return public

    def _grant_proof(self, record: dict[str, Any]) -> Optional[dict[str, Any]]:
        """What shows who sealed the key; None for format 1, without a grant or without its granter."""
        grant = record["_grant"]
        if record["format"] != 2 or grant is None:
            return None
        known = [*self._identities.values(), *self._retired_identities]
        if all(identity["identity_id"] != grant["granter_identity_id"] for identity in known):
            return None
        return {
            "version": grant["version"], "granter_identity_id": grant["granter_identity_id"],
            "sealed_key_sha256": _b64(hashlib.sha256(_decode(grant["sealed_private_key"])).digest()),
            "signature": grant["signature"],
        }

    def _recovery_identity_ids(self, vault_id: str) -> set[str]:
        """Identities the vault's recovery keys name: who registered them and who granted them."""
        ids: set[str] = set()
        for escrow_id in self._live_recovery_keys(vault_id):
            record = self._recovery_records.get(escrow_id)
            if record is not None:
                ids.add(record["owner_identity_id"])
                ids.add((record["_grant"] or {}).get("granter_identity_id"))
                ids.update(entry["identity_id"] for entry in record.get("_owner_tags", []))
        return ids - {None}

    def _format1_recovery_key_ids(self, vault_id: str) -> list[str]:
        """Live format 1 keys, the ids a journey only recorded included."""
        return [i for i in self._live_recovery_keys(vault_id)
                if self._recovery_records.get(i, {}).get("format", 1) == 1]

    def _remove_recovery_key(self, request: web.Request, vault: dict[str, Any], user_id: int) -> web.Response:
        if user_id != self._owner_user_id(vault):
            return _forbidden()
        escrow_id = request.match_info["escrow_id"]
        live = self._escrows.get(vault["vault_id"], [])
        if escrow_id not in live:
            return _not_found()
        live.remove(escrow_id)
        record = self._recovery_records.get(escrow_id)
        if record is not None and (record["_grant"] or {}).get("version") == vault["current_version"]:
            self._mark_rotation_due(vault)
        if record is not None:
            record["revoked_at"], record["_grant"], record["_owner_tags"] = _now(), None, []
            return web.json_response(self._public_recovery_key(record))
        return web.json_response({"escrow_id": escrow_id, "granted_version": None})

    def _format1_recovery_key_remove(self, request: web.Request, vault: dict[str, Any], user_id: int,
                                     header: Optional[str], body: dict[str, Any]) -> web.Response:
        return self._remove_recovery_key(request, vault, user_id)

    def _format2_recovery_key_remove(self, request: web.Request, vault: dict[str, Any], user_id: int,
                                     header: Optional[str], body: dict[str, Any]) -> web.Response:
        return self._remove_recovery_key(request, vault, user_id)

    def _recovery_grant_rows(self, vault: dict[str, Any], record: dict[str, Any], grants: object,
                             granter: dict[str, Any]) -> "dict[str, dict[str, Any]] | web.Response":
        if not isinstance(grants, list) or not all(isinstance(g, dict) for g in grants):
            return _problem("escrow_grants")
        trusted = {r["escrow_id"]: r for r in self._trusted_recovery_keys(vault)}
        rows: dict[str, dict[str, Any]] = {}
        for index, grant in enumerate(grants):
            escrow = trusted.get(str(grant.get("escrow_id")))
            if escrow is None or escrow["escrow_id"] in rows:
                return _problem(f"escrow_grants[{index}].escrow_id")
            if _sealed_for_recovery(escrow, grant.get("sealed_private_key")) is None:
                return _problem(f"escrow_grants[{index}].sealed_private_key")
            row = self._recovery_grant_row(vault, record, escrow, grant, granter)
            if row is None:
                return _bad_signature(f"escrow_grants[{index}].signature")
            rows[escrow["escrow_id"]] = row
        return rows

    @staticmethod
    def _recovery_grant_row(vault: dict[str, Any], record: dict[str, Any], escrow: dict[str, Any],
                            grant: dict[str, Any], granter: dict[str, Any]) -> Optional[dict[str, Any]]:
        """The stored grant for one recovery key, or None when the signature does not verify."""
        sealed = _sealed_for_recovery(escrow, grant.get("sealed_private_key"))
        signature = _decode(grant.get("signature"), wire.ED25519_SIGNATURE_BYTES)
        if sealed is None:
            return None
        if escrow["format"] == 1:
            message = wire.format1_recovery_grant_message(
                vault["vault_id"], vault["scope"], record["version"], _decode(record["public_key"]),
                escrow["escrow_id"], _decode(escrow["enc_public_key"]), sealed, granter["identity_id"])
        else:
            message = wire.recovery_grant_message(
                vault["vault_id"], vault["scope"], record["version"], _decode(record["key_commitment"]),
                escrow["escrow_id"], _decode(escrow["kem_public_key"]), sealed, granter["identity_id"])
        if signature is None or not _verify(_decode(granter["sig_public_key"], KEY_BYTES), message, signature):
            return None
        return {"grant_id": str(uuid.uuid4()), "version": record["version"], "sealed_private_key": _b64(sealed),
                "granter_identity_id": granter["identity_id"], "signature": _b64(signature), "created_at": _now()}

    def _grant_recovery_keys(self, vault: dict[str, Any], record: dict[str, Any], grants: list[dict[str, Any]],
                             granter: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
        """The grants route: each recovery key is accepted or skipped on its own."""
        # The grants route takes any live key of the vault; only a rotation asks whether it is trusted.
        live = {i: self._recovery_records[i] for i in self._live_recovery_keys(vault["vault_id"])
                if i in self._recovery_records}
        accepted: list[dict[str, Any]] = []
        skipped: list[dict[str, Any]] = []
        for grant in grants:
            escrow_id = grant.get("escrow_id")
            escrow = live.get(str(escrow_id))
            row = None
            if escrow is None:
                reason = "unknown_escrow"
            elif (escrow["_grant"] or {}).get("version") == record["version"]:
                reason = "already_granted"
            else:
                row = self._recovery_grant_row(vault, record, escrow, grant, granter)
                reason = "invalid_signature"
            if row is None:
                skipped.append({"escrow_id": escrow_id, "reason": reason})
                continue
            escrow["_grant"] = row
            accepted.append({"escrow_id": escrow_id, "grant_id": row["grant_id"]})
        return {"escrow_accepted": accepted, "escrow_skipped": skipped}

    def _recovery_refusal(self, request: web.Request, vault: dict[str, Any], user_id: int, *,
                          vault_format: int = 2) -> Optional[web.Response]:
        escrow_id = request.match_info["escrow_id"]
        if escrow_id not in self._escrows.get(vault["vault_id"], []) or escrow_id not in self._recovery_records:
            return _not_found()
        if user_id != self._owner_user_id(vault):
            return _forbidden()
        identity = self._identity(user_id)
        if vault_format == 1 and identity is not None:
            refusal = self._untrusted(identity)  # Format 1 needs no hybrid keys.
        else:
            refusal = self._recovery_caller_refusal(identity)
        if refusal is not None:
            return refusal
        if self._live_grant(vault, user_id):
            return _error("already_granted", "You already hold the current key", 409)
        record = self._recovery_records[escrow_id]
        if record["_user_id"] != user_id or (record["_grant"] or {}).get("version") != vault["current_version"]:
            return _error("escrow_unusable", "This recovery key cannot be used", 409, escrow_id=escrow_id)
        return None

    def _recovery_proof(self, vault: dict[str, Any], escrow_id: str, user_id: int, expires: int,
                        key: Optional[bytes] = None) -> bytes:
        bound = wire._lp(vault["vault_id"], vault["current_version"], escrow_id, user_id,
                         self._identity(user_id)["identity_id"], expires)
        return struct.pack(">Q", expires) + hmac.new(key or self._recovery_hmac, bound, hashlib.sha256).digest()

    def _format2_recovery_challenge(self, request: web.Request, vault: dict[str, Any], user_id: int,
                                    header: Optional[str], body: dict[str, Any]) -> web.Response:
        refusal = self._recovery_refusal(request, vault, user_id)
        if refusal is not None:
            return refusal
        escrow_id = request.match_info["escrow_id"]
        expires = int(time.time()) + RECOVERY_CHALLENGE_TTL_SECONDS
        return web.json_response({
            "escrow_id": escrow_id, "version": vault["current_version"],
            "escrow_grant": copy.deepcopy(self._recovery_records[escrow_id]["_grant"]),
            "challenge": {"value": _b64(self._recovery_proof(vault, escrow_id, user_id, expires)),
                          "expires_at": _iso(expires)},
        })

    def _format2_recover(self, request: web.Request, vault: dict[str, Any], user_id: int,
                         header: Optional[str], body: dict[str, Any]) -> web.Response:
        refusal = self._recovery_refusal(request, vault, user_id)
        if refusal is not None:
            return refusal
        refusal = recover_body_refusal(2, body)
        if refusal is not None:
            return refusal
        grant = body.get("grant")
        if not isinstance(grant, dict):
            return _problem("grant")
        escrow_id = request.match_info["escrow_id"]
        identity = self._identity(user_id)
        proof = _decode(body.get("proof"), wire.RECOVERY_CHALLENGE_BYTES)
        refusal = self._proof_refusal(vault, escrow_id, user_id, proof)
        if refusal is not None:
            return refusal
        record = self._recovery_records[escrow_id]
        keys = self._keys_records[identity["identity_id"]]
        message = wire.recovery_proof_message(
            vault["vault_id"], vault["current_version"], escrow_id, user_id, identity["identity_id"],
            bytes.fromhex(keys["keys_fingerprint"]), proof)
        signature = _decode(body.get("proof_signature"), wire.ED25519_SIGNATURE_BYTES)
        if not _verify(_decode(record["proof_public_key"], KEY_BYTES), message, signature):
            return _error("invalid_recovery_proof", "The proof signature does not match", 422,
                          field="proof_signature")
        if grant.get("recipient_user_id") != user_id:
            return _problem("grant.recipient_user_id")
        if grant.get("recipient_identity_id") != identity["identity_id"]:
            return _problem("grant.recipient_identity_id")
        row = self._grant_row(vault, vault["versions"][-1], grant, identity)
        if row is None:
            if _sealed(grant.get("sealed_private_key"), wire.SEALED_GRANT_BYTES) is None:
                return _problem("grant.sealed_private_key")
            return _bad_signature("grant.signature")
        vault["grants"][user_id] = row
        if "owner_tag" in body:
            others = [entry for entry in record.get("_owner_tags", [])
                      if entry["identity_id"] != identity["identity_id"]]
            record["_owner_tags"] = [
                *others, {"identity_id": identity["identity_id"], "owner_tag": body["owner_tag"]}]
        self._mark_granted(vault, user_id)
        self.format2_events.append(("vault.grant_received", vault["vault_id"], {"user_id": user_id}))
        return web.json_response(self._vault_payload(vault, user_id))

    def _format1_recovery_challenge(self, request: web.Request, vault: dict[str, Any], user_id: int,
                                    header: Optional[str], body: dict[str, Any]) -> web.Response:
        """The key's own grant, and a proof sealed so that only that key can open it."""
        refusal = self._recovery_refusal(request, vault, user_id, vault_format=1)
        if refusal is not None:
            return refusal
        escrow_id = request.match_info["escrow_id"]
        record = self._recovery_records[escrow_id]
        expires = int(time.time()) + RECOVERY_CHALLENGE_TTL_SECONDS
        proof = self._recovery_proof(vault, escrow_id, user_id, expires)
        sealed = SealedBox(PublicKey(_decode(record["enc_public_key"], KEY_BYTES))).encrypt(proof)
        return web.json_response({
            "escrow_id": escrow_id, "version": vault["current_version"],
            "escrow_grant": copy.deepcopy(record["_grant"]),
            "challenge": {"sealed": _b64(sealed), "expires_at": _iso(expires)},
        })

    def _proof_refusal(self, vault: dict[str, Any], escrow_id: str, user_id: int,
                       proof: Optional[bytes]) -> Optional[web.Response]:
        """Whether *proof* is one this service made for these facts and still takes."""
        expires = struct.unpack(">Q", proof[:8])[0] if proof else 0
        too_old = proof is not None and (expires <= time.time() or any(
            hmac.compare_digest(proof, self._recovery_proof(vault, escrow_id, user_id, expires, key))
            for key in self._expired_recovery_keys))
        if too_old:
            return _error("recovery_challenge_expired", "The challenge expired", 410)
        if proof is None or not hmac.compare_digest(proof, self._recovery_proof(vault, escrow_id, user_id, expires)):
            return _error("invalid_recovery_proof", "The proof does not match", 422, field="proof")
        return None

    def _format1_recover(self, request: web.Request, vault: dict[str, Any], user_id: int,
                         header: Optional[str], body: dict[str, Any]) -> web.Response:
        """The proof, and the owner's grant of the current version to their own identity."""
        refusal = recover_body_refusal(1, body) or self._recovery_refusal(request, vault, user_id, vault_format=1)
        if refusal is not None:
            return refusal
        proof = _decode(body.get("proof"), wire.RECOVERY_CHALLENGE_BYTES)
        refusal = self._proof_refusal(vault, request.match_info["escrow_id"], user_id, proof)
        if refusal is not None:
            return refusal
        grant = body.get("grant")
        if not isinstance(grant, dict):
            return _problem("grant")
        if grant.get("recipient_user_id") != user_id:
            return _problem("grant.recipient_user_id")
        if grant.get("recipient_identity_id") != self._identity(user_id)["identity_id"]:
            return _problem("grant.recipient_identity_id")
        if _decode(grant.get("sealed_private_key"), wire.FORMAT1_SEALED_KEY_BYTES) is None:
            return _problem("grant.sealed_private_key")
        status, payload = self.add_grants(
            vault["vault_id"], {"version": vault["current_version"], "grants": [grant]}, user_id)
        if status != 200:
            return _bad_signature("grant.signature")
        return web.json_response(self._vault_payload(vault, user_id))

    # -- devices ----------------------------------------------------------------

    def _approval_possible(self, device: Any) -> bool:
        return device.kem_key is not None or not self.publishing_in_effect(device.user_id)

    def _gate_device_register(self, request: web.Request, device: Any, header: Optional[str],
                              body: dict[str, Any]) -> web.Response:
        user_id = self._user_id()
        wanted = body.get("format", 1)
        if wanted == 2 and header != "2":
            return self.client_update_required(request, "header_required")
        if wanted != 2 and self._record_for(user_id) is not None and header != "1":
            return self.client_update_required(request, "new_device_outdated")
        if wanted not in (1, 2):
            return _problem("format")
        if wanted == 1:
            status, answer = self.register_device(body)
        else:
            status, answer = self._register_format2(user_id, body)
        if status == 201:
            added = self._devices[body["device_id"]]
            added.max_vault_format = int(header or 1)
            answer["device"] = self._public_device(added, None)
            answer["approval_possible"] = self._approval_possible(added)
        return web.json_response(answer, status=status)

    def _register_format2(self, user_id: int, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        def refuse(status: int, code: str, **details: Any) -> tuple[int, dict[str, Any]]:
            return status, {"error": {"code": code, "message": "Invalid device registration", "details": details}}

        identity = self._identity(user_id)
        if identity is None:
            return refuse(409, "no_identity")
        values = {
            "device_id": _uuid(body.get("device_id")),
            "device_sig_public_key": _decode(body.get("device_sig_public_key"), KEY_BYTES),
            "device_enc_public_key": _decode(body.get("device_enc_public_key"), KEY_BYTES),
            "device_kem_public_key": _decode(body.get("device_kem_public_key"), wire.KEM_PUBLIC_BYTES),
            "commitment": _decode(body.get("commitment"), KEY_BYTES),
            "registration_signature": _decode(body.get("registration_signature"), wire.ED25519_SIGNATURE_BYTES),
        }
        for field, value in values.items():
            if value is None:
                return refuse(422, "validation_failed", field=field)
        device_id = values["device_id"]
        if device_id in self._devices:
            return refuse(409, "id_conflict")
        sig_key, enc_key = values["device_sig_public_key"], values["device_enc_public_key"]
        message = wire.device_registration_message(
            device_id, user_id, sig_key, enc_key, values["device_kem_public_key"], values["commitment"])
        if not _verify(sig_key, message, values["registration_signature"]):
            return refuse(422, "invalid_signature", field="registration_signature")
        added = self._new_device(
            user_id, device_id, str(body.get("name") or "device"), str(body.get("platform") or "other"),
            str(body.get("client") or "cli"), sig_key, enc_key, commitment=values["commitment"],
            registration_signature=values["registration_signature"], created_at=_now(),
            kem_key=values["device_kem_public_key"])
        self._devices[device_id] = added
        return 201, {"device": self._public_device(added, None), "identity": self._public_identity(identity),
                     "approval": {"state": "pending", "expires_at": _approval_expiry(),
                                  "attempts_remaining": 1}}

    def _approval_426(self, request: web.Request, device: Any, header: Optional[str]) -> Optional[web.Response]:
        """The refusal of the three approval routes, when the target is one of the caller's devices."""
        target = self._devices.get(request.match_info["device_id"])
        if target is None or target.user_id != device.user_id:
            return _not_found()
        in_effect = self.publishing_in_effect(device.user_id)
        if (target.kem_key is not None or in_effect) and header != "2":
            return self.client_update_required(request, "approver_outdated")
        if in_effect and target.kem_key is None:
            return self.client_update_required(request, "new_device_outdated")
        return None

    def _gate_approval_read(self, request: web.Request, device: Any, header: Optional[str],
                            body: dict[str, Any]) -> Optional[web.Response]:
        return self._approval_426(request, device, header)

    def _gate_challenge(self, request: web.Request, device: Any, header: Optional[str],
                        body: dict[str, Any]) -> Optional[web.Response]:
        return self._approval_426(request, device, header)

    def _gate_approve_device(self, request: web.Request, device: Any, header: Optional[str],
                             body: dict[str, Any]) -> Optional[web.Response]:
        refusal = self._approval_426(request, device, header)
        if refusal is not None:
            return refusal
        target = self._devices[request.match_info["device_id"]]
        identity = self._identity(device.user_id)
        if identity is None:
            return _not_found()
        if target.device_nonce is None:
            return _error("approval_not_revealed", "Device has not revealed its nonce", 409)
        if target.kem_key is None:
            if "pins_blob" in body:
                return _problem("pins_blob")
            if _size_of(body.get("sealed_bundle")) == wire.SEALED_BUNDLE_BYTES:
                return _problem("sealed_bundle")
            return None
        if target.status != "pending":
            return _error("approval_expired", "Device registration is no longer pending", 410)
        sealed = _sealed(body.get("sealed_bundle"), wire.SEALED_BUNDLE_BYTES)
        if sealed is None:
            return _problem("sealed_bundle")
        pins = _decode(body.get("pins_blob"))
        if (pins is None or not wire.PINS_MIN_BYTES <= len(pins) <= wire.PINS_MAX_BYTES
                or pins[0] != wire.FORMAT2_HANDOVER_BYTE):
            return _problem("pins_blob")
        endorsement = _decode(body.get("endorsement_signature"), wire.ED25519_SIGNATURE_BYTES)
        message = wire.device_endorsement_message(
            identity["identity_id"], device.user_id, target.device_id, target.sig_key, target.enc_key,
            target.kem_key)
        if endorsement is None or not _verify(_decode(identity["sig_public_key"], KEY_BYTES), message, endorsement):
            return _bad_signature("endorsement_signature")
        target.status, target.activation_method, target.endorsed_by_device_id = (
            "active", "device_approval", device.device_id)
        target.sealed_bundle, target.pins_blob, target.endorsement_signature = sealed, pins, endorsement
        target.activated_at = _now()
        self._handovers[target.device_id] = {"approved": time.time(), "read": False, "saved": False}
        return web.json_response({"device": self._public_device(target, None)})

    def _gate_approval_me(self, request: web.Request, device: Any, header: Optional[str],
                          body: dict[str, Any]) -> web.StreamResponse:
        """The same values on every read, until another signed request or the time limit.

        Wiping drops the bundle and the pins only: the state stays ``approved``
        and the endorsement stays, also in the answer that removes the device.
        """
        approver = self._devices.get(device.approver_device_id) if device.approver_device_id else None
        if device.status == "pending":
            state = "revealed" if device.device_nonce else "challenged" if device.approver_nonce else "pending"
        else:
            state = "approved" if device.status == "active" else device.status
        handover = self._handovers.get(device.device_id)
        if handover is not None and self._past_limit(handover):
            device.sealed_bundle = device.pins_blob = None
            if not handover["saved"]:
                self._retire_device(device)

        def wired(value: Optional[bytes]) -> Optional[str]:
            return None if value is None else _b64(value)

        answer = {
            "state": state, "approver_device_id": device.approver_device_id,
            "approver_device_name": approver.name if approver else None,
            "approver_nonce": wired(device.approver_nonce), "sealed_bundle": wired(device.sealed_bundle),
            "endorsement_signature": wired(device.endorsement_signature), "pins_blob": wired(device.pins_blob),
            "attempts_remaining": 1 if device.status == "pending" else 0,
            "expires_at": _approval_expiry(),
        }
        if device.sealed_bundle is not None:
            device.bundle_fetched = True
            if handover is not None:
                handover["read"] = True
        if state == "approved" and self.take_lost_approval():
            request.transport.close()
        return web.json_response(answer)

    def _gate_reject(self, request: web.Request, device: Any, header: Optional[str],
                     body: dict[str, Any]) -> Optional[web.Response]:
        """An approved device giving up its approval; :meth:`_reject_refusal` let it through."""
        target = self._devices.get(request.match_info["device_id"])
        if target is not device or target.status != "active":
            return None
        self._retire_device(target)
        return web.json_response({"state": "rejected", "attempts_remaining": 0})

    # -- revoking -----------------------------------------------------------------

    def _gate_revoke_device(self, request: web.Request, device: Any, header: Optional[str],
                            body: dict[str, Any]) -> Optional[web.Response]:
        return self._revoke(request, device, body)

    def _revoke(self, request: web.Request, device: Any, body: dict[str, Any]) -> web.Response:
        """``DELETE …/devices/{device_id}``, which works in either format."""
        target = self._devices.get(request.match_info["device_id"])
        if target is None or target.user_id != device.user_id:
            return _not_found()
        reason = body.get("reason")
        if reason not in REVOKE_REASONS:
            return _problem("reason")
        # A lost or compromised device that was active held the identity bundle.
        held = reason != "retired" and target.status == "active"
        if target.status != "revoked":
            self._retire_device(target, reason)
        marked, exposed = self._report_compromise(device.user_id) if held else (0, 0)
        return web.json_response({
            "device": self._public_device(target, device.device_id), "identity_reset_recommended": held,
            "vaults_marked_for_rotation": marked, "exposures_opened": exposed,
        })

    def _report_compromise(self, user_id: int) -> tuple[int, int]:
        identity = self._identity(user_id)
        if identity is None:
            return 0, 0
        identity.update({"trust_status": "compromised", "grantable": False})
        marked = exposed = 0
        for vault_id, vault in self._vaults.items():
            if not self._live_grant(vault, user_id):
                continue
            marked += 1
            vault["rotation"] = {"required": True, "required_since": _now(), "reasons": ["device_compromised"],
                                 "last_rotated_at": vault["rotation"].get("last_rotated_at")}
            for item_id, item in self._items.get(vault_id, {}).items():
                if item.get("deleted_at"):
                    continue
                exposed += 1
                self._exposures.setdefault(vault_id, []).append({
                    "exposure_id": str(uuid.uuid4()), "item_id": item_id,
                    "public_fingerprint": item.get("public_fingerprint"), "subject": "member",
                    "reason": "device_compromised", "status": "open", "created_at": _now()})
        recent = time.time() - RECOVERY_QUARANTINE_SECONDS
        for escrow_id, record in self._recovery_records.items():
            if record["_user_id"] != user_id or record["_registered"] < recent or record["revoked_at"]:
                continue
            record["revoked_at"], record["_grant"], record["_owner_tags"] = _now(), None, []
            for live in self._escrows.values():
                if escrow_id in live:
                    live.remove(escrow_id)
        return marked, exposed

    def _gate_reveal(self, request: web.Request, device: Any, header: Optional[str],
                     body: dict[str, Any]) -> Optional[web.Response]:
        if device.kem_key is None:
            return None
        nonce = _decode(body.get("device_nonce"), DEVICE_NONCE_BYTES)
        if nonce is None:
            return _problem("device_nonce")
        if device.approver_nonce is None:
            return _error("approval_not_challenged", "Approval has not been challenged", 409)
        if device.device_nonce is not None and not hmac.compare_digest(device.device_nonce, nonce):
            return _error("commitment_mismatch", "A device nonce was already revealed", 422)
        computed = wire.device_commitment(device.device_id, device.sig_key, device.enc_key, device.kem_key, nonce)
        if not hmac.compare_digest(computed, device.commitment or b""):
            device.status = "rejected"
            return _error("commitment_mismatch", "Commitment mismatch ended this registration", 422,
                          state="rejected", attempts_remaining=0)
        device.device_nonce = nonce
        return web.json_response({"state": "revealed"})

    def _gate_activate(self, request: web.Request, device: Any, header: Optional[str],
                       body: dict[str, Any]) -> Optional[web.Response]:
        if device.status == "active" and device.activation_method == "device_approval":
            return _error("approval_in_progress", "The approval of this device already finished", 409)
        if device.kem_key is None:
            return None
        identity = self._identity(device.user_id)
        endorsement = _decode(body.get("endorsement_signature"), wire.ED25519_SIGNATURE_BYTES)
        if identity is None or endorsement is None:
            return _bad_signature("endorsement_signature")
        message = wire.device_endorsement_message(
            identity["identity_id"], device.user_id, device.device_id, device.sig_key, device.enc_key,
            device.kem_key)
        if not _verify(_decode(identity["sig_public_key"], KEY_BYTES), message, endorsement):
            return _bad_signature("endorsement_signature")
        device.status, device.activation_method, device.activated_at = "active", "recovery_key", _now()
        device.endorsement_signature = endorsement
        return web.json_response({"device": self._public_device(device, device.device_id)})

    def note_format1_approval(self, identity_id: str, device_id: str) -> None:
        """A format 1 device approval completed: this identity's bundle travelled without protection for later."""
        with self._lock:
            self._bundle_sent.add(identity_id)
            self._format1_approvals[device_id] = time.time()

    # -- answers ----------------------------------------------------------------

    def f2_identity(self, identity: dict[str, Any], *, full: bool = False) -> dict[str, Any]:
        """Add ``keys_v2`` (complete only where the caller asks) and ``bundle_sent_v1``."""
        if not self.format2_known:
            return identity
        record = self._keys_records.get(identity.get("identity_id"))
        if record is not None and not full:
            record = {"suite": record["suite"], "keys_fingerprint": record["keys_fingerprint"]}
        identity["keys_v2"] = copy.deepcopy(record)
        identity["bundle_sent_v1"] = identity.get("identity_id") in self._bundle_sent
        return identity

    def f2_identity_status(self, answer: dict[str, Any], user_id: int) -> dict[str, Any]:
        if not self.format2_known:
            return answer
        if answer["identity"] is not None:
            answer["identity"] = self.f2_identity(answer["identity"], full=True)
            self._lie_about_keys(answer["identity"])
        answer["settings"]["format2"] = self._format2_settings(user_id)
        return answer

    def f2_device(self, answer: dict[str, Any], device: Any) -> dict[str, Any]:
        if self.format2_known:
            answer["device_kem_public_key"] = None if device.kem_key is None else _b64(device.kem_key)
            answer["max_vault_format"] = device.max_vault_format
        return answer

    def f2_item(self, item: dict[str, Any]) -> dict[str, Any]:
        if self.format2_known:
            key = (item.get("vault_id"), item.get("item_id"))
            item["key_changed_at"] = self._key_changed_at.get(key) or item.get("created_at") or item.get("updated_at")
        return item

    def f2_list(self, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """The list for this app: ``my_grant_version``, hidden and reduced rows."""
        if not self.format2_known:
            return rows
        forced = HEADER.get()
        out, last = [], []
        for row in rows:
            vault = self._vaults[row["vault_id"]]
            old_app = forced is None and self._vault_format(vault) == 2
            if old_app and self._created_in_format2(vault):
                continue
            row["my_grant_version"] = (row.get("my_grant") or {}).get("version")
            if old_app and row.get("my_grant") is None:
                row["my_role"] = "viewer"
            (last if old_app else out).append(row)
        return out + last

    def f2_vault(self, answer: dict[str, Any], vault: dict[str, Any], user_id: int) -> dict[str, Any]:
        """Each roster entry's ``grant``; once known, the format 2 fields, the reduced object and the lies."""
        if "roster" in answer:
            # Sent in either format. Copies: the stored roster must not keep it.
            answer["roster"] = [
                {**entry, "grant": self._roster_grant(vault, entry["user_id"])} for entry in answer["roster"]]
        listed = [
            self._public_recovery_key(self._recovery_records[i])
            for i in self._live_recovery_keys(vault["vault_id"]) if i in self._recovery_records
        ]
        answer["escrow"] = [*answer.get("escrow", []), *listed]
        if not self.format2_known:
            self._narrow_for_reported(answer, vault, user_id)
            return answer
        current = self._vault_format(vault)
        answer["format"] = current
        for version in answer["versions"]:
            version.setdefault("format", 1)
            version.setdefault("key_commitment", None)
        answer["capabilities"] = [*(self._capabilities or []), CAPABILITY]
        if vault["kind"] == "team":
            self._add_people(answer, vault, current)
        # After the people are in, and before the reduced object takes everything away.
        self._narrow_for_reported(answer, vault, user_id)
        role = self._role(vault, user_id)
        answer["format_upgrade"] = (
            self._format_upgrade(vault, user_id) if current == 1 and role in MANAGER_ROLES else None)
        header = HEADER.get()
        if current == 2 and (header is None or self._lies_to("reduced_object", vault)):
            self._reduce(answer, vault)
        self._lie_about_vault(answer, vault)
        return answer

    def _roster_grant(self, vault: dict[str, Any], user_id: int) -> Optional[dict[str, Any]]:
        """``version``, ``granter_identity_id`` and ``created_at`` of a live grant, else None.

        The version is the real one, also in the reduced object, whose
        ``current_version`` is the last format 1 version.
        """
        if not self._live_grant(vault, user_id):
            return None
        grant = vault["grants"][user_id]
        return {name: grant.get(name) for name in ("version", "granter_identity_id", "created_at")}

    def _add_people(self, answer: dict[str, Any], vault: dict[str, Any], current: int) -> None:
        for identity_id, identity in answer["identities"].items():
            answer["identities"][identity_id] = self.f2_identity(identity, full=True)
        for entry in answer["roster"]:
            identity = self._identity(entry["user_id"])
            if identity is not None:
                entry["identity"] = self.f2_identity(copy.deepcopy(identity))
                answer["identities"].setdefault(
                    identity["identity_id"], self.f2_identity(copy.deepcopy(identity), full=True))
            approval = vault.get("approvals", {}).get(entry["user_id"])
            if isinstance(approval, dict):
                entry["approval"] = {k: v for k, v in approval.items() if not k.startswith("_")}
            if current == 2:
                entry["status"] = entry["grant_status"] = self._status(vault, entry)
        if current == 2:
            answer["counts"]["pending_recipients"] = sum(
                entry["status"] in {"awaiting_grant", "awaiting_approval", "identity_changed", "awaiting_update"}
                for entry in answer["roster"])

    def _format_upgrade(self, vault: dict[str, Any], user_id: int) -> dict[str, Any]:
        members = self._members(vault)
        others = [u for u in members if u != user_id]
        items = [i for i in self._items.get(vault["vault_id"], {}).values() if not i.get("deleted_at")]

        def outdated(user: int) -> list[str]:
            return [d.device_id for d in self._devices.values()
                    if d.user_id == user and d.status == "active" and d.max_vault_format < 2]

        def can_take_over(user: int) -> bool:
            return (members[user] in MANAGER_ROLES and self._live_grant(vault, user)
                    and self._record_for(user) is not None)

        return {
            "enabled": self.format2_upgrades,
            "members_without_keys": sorted(
                u for u in others if self._identity(u) is not None and self._record_for(u) is None),
            "format1_escrow_ids": self._format1_recovery_key_ids(vault["vault_id"]),
            "members_with_outdated_devices": sorted(u for u in others if outdated(u)),
            "own_devices_outdated": outdated(user_id),
            "named_secrets": sum(i.get("type") == "secret" for i in items),
            "break_glass_keys": sum(i.get("type") == "break_glass" for i in items),
            "sole_holder_after_upgrade": not any(can_take_over(u) for u in others),
        }

    def _reduce(self, answer: dict[str, Any], vault: dict[str, Any]) -> None:
        """The vault as an app from before format 2 gets it: the format 1 chain, nothing to do."""
        versions = [v for v in answer["versions"] if v["format"] == 1]
        head = versions[-1]["version"] if versions else answer["current_version"]
        secrets = any(i.get("type") == "secret" and not i.get("deleted_at")
                      for i in self._items.get(vault["vault_id"], {}).values())
        answer.update({
            "versions": versions, "current_version": head, "access_recovery": None, "escrow": [],
            "format_upgrade": None, "permissions": {name: False for name in answer["permissions"]},
            "rotation": {**answer["rotation"], "required": False, "required_since": None, "reasons": [],
                         "vault_required": False},
            "my_grant": {"version": head, "update_required": True} if secrets else None,
        })

    def _lies_to(self, kind: str, vault: dict[str, Any]) -> bool:
        lie = self._lies.get(kind)
        return lie is not None and lie["vault_id"] in (None, vault["vault_id"])

    def _lie_about_keys(self, identity: dict[str, Any]) -> None:
        lie = self._lies.get("swapped_keys_record")
        if lie is None or lie["user_id"] not in (None, identity.get("user_id")) or not identity.get("keys_v2"):
            return
        fake = signed_keys_record(identity["identity_id"], identity["user_id"], os.urandom(32), os.urandom(32),
                                  bytes.fromhex(identity["fingerprint"]))
        keys = identity["keys_v2"]
        identity["keys_v2"] = {name: fake[name] for name in keys}

    def _lie_about_vault(self, answer: dict[str, Any], vault: dict[str, Any]) -> None:
        for identity in (answer.get("identities") or {}).values():
            self._lie_about_keys(identity)
        for entry in answer.get("roster") or []:
            if entry.get("identity"):
                self._lie_about_keys(entry["identity"])
        if self._lies_to("missing_member_keys", vault):
            wanted = self._lies["missing_member_keys"]["user_id"]
            people = [*(answer.get("identities") or {}).values(),
                      *(e["identity"] for e in answer.get("roster") or [] if e.get("identity"))]
            for identity in people:
                if wanted in (None, identity.get("user_id")):
                    identity["keys_v2"] = None
        if self._lies_to("lower_head", vault) and len(answer["versions"]) > 1:
            answer["versions"] = answer["versions"][:-1]
            answer["current_version"] = answer["versions"][-1]["version"]
            answer["format"] = answer["versions"][-1]["format"]
        if self._lies_to("format1_after_format2", vault) and answer["format"] == 2:
            answer["versions"].append(self._forged_format1_record(vault, answer["versions"][-1]))
            answer["current_version"] = answer["versions"][-1]["version"]
            answer["format"] = 1
        if self._lies_to("wrong_format_label", vault):
            wrong = 1 if answer["format"] == 2 else 2
            answer["format"] = answer["versions"][-1]["format"] = wrong
        if self._lies_to("grant_update_required", vault):
            answer["my_grant"] = {**(answer.get("my_grant") or {"version": answer["current_version"]}),
                                  "update_required": True}

    def _creator_key(self, head: dict[str, Any]) -> bytes:
        """The signing key of a version's creator; a forged record is only worth signing properly."""
        creator = head["creator_identity_id"]
        user = next((u for u, i in self._identities.items() if i["identity_id"] == creator), None)
        if user not in self._fixture_keys:
            raise ValueError("format1_after_format2 needs a vault whose creator was seeded with seed_identity()")
        return self._fixture_keys[user][0]

    def _forged_format1_record(self, vault: dict[str, Any], head: dict[str, Any]) -> dict[str, Any]:
        """A format 1 record on top of a format 2 head, correctly signed by the head's creator."""
        creator = head["creator_identity_id"]
        public_key, previous = os.urandom(32), _decode(head["record_hash"])
        number = head["version"] + 1
        message = wire._lp("svn-tv-version-v1", vault["vault_id"], vault["scope"], number, public_key,
                           previous, creator)
        signature = SigningKey(self._creator_key(head)).sign(message).signature
        return {"version": number, "format": 1, "public_key": _b64(public_key), "key_commitment": None,
                "prev_hash": _b64(previous), "record_hash": _b64(wire.record_hash(message, signature)),
                "creator_identity_id": creator, "signature": _b64(signature), "created_at": _now(),
                "retired_at": None}


def _iso(moment: int) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(moment))


def add_routes(app: web.Application, store: Any, vault: Any, signed: Any) -> None:
    """Register the routes format 2 adds. Without format 2 they answer as if absent."""

    def release() -> dict[str, Any]:
        scenario = store.snapshot()
        latest = scenario.client_latest["stable"] if scenario.client_latest is not None else scenario.pypi_version
        if latest and "rc" in latest:
            latest = None
        return {"latest": latest, "update_url": scenario.client_update_url}

    vault.format2_release = release

    async def absent(request: web.Request, device: Any) -> web.Response:
        # The gate answered every request the fake knows; anything left is not there.
        if vault.format2_known:
            return _not_found()
        raise web.HTTPNotFound()

    def recovery_key(name: str) -> Any:
        """A recovery key route of a service without format 2, which has format 1 keys."""
        async def handler(request: web.Request, device: Any) -> web.Response:
            if vault.format2_known:
                return _not_found()
            body = await json_body(request) if request.method == "POST" else {}
            return vault.format1_recovery(name, request, device.user_id, body)

        return signed(handler)

    async def revoke(request: web.Request, device: Any) -> web.Response:
        # Reached on a service without format 2, where the gate does not run.
        body = await json_body(request)
        with vault._lock:
            return vault._revoke(request, device, body)

    async def removed_method(request: web.Request, device: Any) -> web.Response:
        if vault.format2_known:
            return _not_found()
        raise web.HTTPMethodNotAllowed(request.method, ["GET", "HEAD"])

    router = app.router
    router.add_delete(f"{VAULT}/devices/{{device_id}}", signed(revoke))
    router.add_put(f"{VAULT}/identity/me/keys", signed(absent))
    router.add_patch(f"{VAULTS}/{{vault_id}}", signed(removed_method))
    keys = f"{VAULTS}/{{vault_id}}/escrow"
    router.add_post(keys, recovery_key("recovery_key_add"))
    router.add_delete(f"{keys}/{{escrow_id}}", recovery_key("recovery_key_remove"))
    router.add_post(f"{keys}/{{escrow_id}}/recovery-challenge", recovery_key("recovery_challenge"))
    router.add_post(f"{keys}/{{escrow_id}}/recover", recovery_key("recover"))
