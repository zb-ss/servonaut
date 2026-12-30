"""Getting back into a vault: identity reset, discarding a vault, own bindings.

:class:`VaultRecovery` is the part of ``VaultCloud`` for a person who lost
every device and recovery key:

* an identity reset waits for the e-mailed link (:meth:`confirm_reset`), then
  the earlier identity loses its devices, recovery wrap and grants;
* a vault says why its owner cannot open it (``access_recovery``);
* ``POST /api/v1/vaults/{id}/discard`` removes a personal vault nobody can
  open, and ``GET`` on the same path says what that would remove, for a
  service that announces the ``discard_vault`` capability;
* ``GET /api/v1/me/credential-bindings`` lists the user's own servers.

Field names and signed bytes are each written in one function here
(:func:`access_state`, :func:`discard_message`, :func:`parse_discard_body`,
:func:`preview_answer`, :func:`discard_answer`, :func:`binding_row`).
"""

from __future__ import annotations

import copy
import dataclasses
import uuid
from collections import Counter
from typing import Any, Callable, Optional

from aiohttp import web

from e2e.harness.fake_cloud.routes_auth import bearer_ok, json_body, unauthorized
from e2e.harness.fake_cloud.state import ScenarioStore
from e2e.harness.fake_cloud.vault_wire import (
    KEY_BYTES,
    _decode,
    _lp,
    _now,
    _refusal,
    _verify,
)

DISCARD_CAPABILITY = "discard_vault"
# The code for "the vault changed since you read it".
STALE_VERSION_CODE = "version_conflict"
SIG_BYTES = 64
# How recent the second factor of a sign-in has to be, as the service says it.
SECOND_FACTOR_MAX_AGE = 900
# The requests :meth:`VaultRecovery.refuse_once` can refuse.
REFUSABLE = ("preview", "discard", "bindings", "read")


def access_state(state: str, *, escrow_ids: list[str] = (), member_user_ids: list[int] = ()) -> dict[str, Any]:
    """The ``access_recovery`` object of a vault its owner cannot open."""
    answer: dict[str, Any] = {"state": state, "escrow_ids": list(escrow_ids)}
    if state == "held_by_member":
        answer["member_user_ids"] = list(member_user_ids)
    return answer


def discard_message(vault_id: str, version: int, record_hash: bytes, identity_id: str,
                    recovery_key_lost: bool) -> bytes:
    """What the identity key signs to discard a vault."""
    return _lp("svn-tv-discard-v1", vault_id, version, record_hash, identity_id, int(recovery_key_lost))


def parse_discard_body(body: dict[str, Any]) -> Optional[tuple[int, bool, bytes]]:
    """``(version, recovery_key_lost, signature)``, or None when malformed."""
    version, lost = body.get("version"), body.get("recovery_key_lost")
    signature = _decode(body.get("signature"), SIG_BYTES)
    if type(version) is not int or type(lost) is not bool or signature is None:
        return None
    return version, lost, signature


def preview_answer(vault: dict[str, Any], *, blocked_by: Optional[str], escrow_ids: list[str], mfa_required: bool,
                   would_remove: dict[str, Any], items: list[dict[str, Any]]) -> dict[str, Any]:
    """``GET …/discard``: what a discard would remove now. *items* are the live ones."""
    current = vault["versions"][-1]
    return {
        "vault_id": vault["vault_id"], "version": current["version"], "record_hash": current["record_hash"],
        "blocked_by": blocked_by, "escrow_ids": list(escrow_ids), "mfa_required": mfa_required,
        "would_remove": would_remove,
        "items_by_type": dict(Counter(item["type"] for item in items)),
        "ssh_key_fingerprints": sorted(item["public_fingerprint"] for item in items if item["type"] == "ssh_key"),
    }


def discard_answer(vault_id: str, removed: dict[str, Any]) -> dict[str, Any]:
    """The 200 answer of a discard: the preview's counts, for what was removed."""
    return {"vault_id": vault_id, "discarded": True, "removed": removed}


def binding_row(provider: str, instance_id: str, binding: dict[str, Any]) -> dict[str, Any]:
    """One row of ``GET /api/v1/me/credential-bindings``."""
    return {"provider": provider, "instance_id": instance_id, "credential_binding": copy.deepcopy(binding)}


def retired_identity(identity: dict[str, Any], compromised: bool) -> dict[str, Any]:
    """The record kept of a replaced identity; a reported compromise outlives the retirement."""
    kept = {**identity, "status": "retired", "grantable": False}
    if compromised:
        kept["trust_status"] = "compromised"
    return kept


class VaultRecovery:
    """State and controls for reset, discard and the bindings list (mixed into ``VaultCloud``)."""

    def _reset_recovery(self) -> None:
        self._pending_resets: dict[int, dict[str, Any]] = {}
        # vault_id -> ids of its vault recovery keys.
        self._escrows: dict[str, list[str]] = {}
        # vault_id -> the value a journey forces for ``access_recovery``.
        self._access_overrides: dict[str, Any] = {}
        self._announce_access_recovery = True
        self._narrows_reported = True
        self._refusals: dict[str, tuple[int, str]] = {}
        self._lose_discard_answer = False
        self._unreadable_after_lost_answer = False
        self._second_factor_stale = False

    # -- controls ----------------------------------------------------------

    def record_recovery_key(self, vault_id: str) -> str:
        """Control: the vault has a vault recovery key."""
        with self._lock:
            escrow_id = str(uuid.uuid4())
            self._escrows.setdefault(vault_id, []).append(escrow_id)
            return escrow_id

    def set_access_recovery(self, vault_id: str, value: Optional[dict[str, Any]]) -> None:
        """Control: answer this ``access_recovery`` for the vault, whatever its state."""
        with self._lock:
            self._access_overrides[vault_id] = copy.deepcopy(value)

    def omit_access_recovery(self) -> None:
        """Control: behave like a service whose vaults carry no ``access_recovery``."""
        with self._lock:
            self._announce_access_recovery = False

    def omit_reported_identity_fields(self) -> None:
        """Control: behave like a service that does not narrow answers for a reported identity."""
        with self._lock:
            self._narrows_reported = False

    def _narrow_for_reported(self, answer: dict[str, Any], vault: dict[str, Any], user_id: int) -> None:
        """What a team vault's answer says to a member whose own identity is reported."""
        if not self._narrows_reported or vault["kind"] != "team":
            return
        rotation = answer["rotation"]
        rotation["vault_required"] = bool(rotation.get("required"))
        if not self._is_compromised(user_id):
            return
        rotation.update({"required": False, "required_since": None, "reasons": []})
        admissible = self._admissible_by(vault, user_id)
        answer["permissions"].update({"rotate": False, "grant": bool(admissible)})
        for entry in answer.get("roster", []):
            if entry["user_id"] not in admissible and entry.get("identity"):
                entry["identity"]["grantable"] = False

    def _admissible_by(self, vault: dict[str, Any], user_id: int) -> set[int]:
        """Whom a reported identity may still let in, so that the vault is not lost."""
        sound = {holder for holder in vault["grants"] if not self._is_compromised(holder)}
        roles = {entry["user_id"]: self._role(vault, entry["user_id"]) for entry in vault.get("roster", [])}
        if self._role(vault, user_id) == "owner":
            return set() if sound else {member for member, role in roles.items() if role == "admin"}
        if {"owner", "admin"} & {roles.get(holder) for holder in sound}:
            return set()
        return {member for member, role in roles.items() if role == "owner"}

    def recovery_data_refusal(self, user_id: int) -> Optional[tuple[int, dict[str, Any]]]:
        """A pending device of a reported identity needs a recent second factor."""
        with self._lock:
            if not (self._second_factor_stale and self._is_compromised(user_id)):
                return None
        return _refusal(403, "mfa_required", "Sign in again with your second factor",
                        reason="mfa_stale", max_age_seconds=SECOND_FACTOR_MAX_AGE)

    def refuse_once(self, route: str, code: str, status: int = 409) -> None:
        """Control: answer the next *route* request (see REFUSABLE) with *code*; nothing changes."""
        if route not in REFUSABLE:
            raise ValueError(f"cannot refuse {route!r}: choose {', '.join(REFUSABLE)}")
        with self._lock:
            self._refusals[route] = (status, code)

    def lose_discard_answer_once(self, *, then_unreadable: bool = False) -> None:
        """Control: the next successful discard happens, but its answer never arrives.

        With *then_unreadable*, the next read of a single vault fails too, so a
        client cannot find out what happened.
        """
        with self._lock:
            self._lose_discard_answer = True
            self._unreadable_after_lost_answer = then_unreadable

    def _refuse_reads_if_asked(self) -> None:
        with self._lock:
            if self._unreadable_after_lost_answer:
                self._refusals["read"] = (503, "unavailable")

    def set_second_factor_stale(self, stale: bool = True) -> None:
        """Control: the account has two-factor sign-in and its last one is (not) too long ago."""
        with self._lock:
            self._second_factor_stale = stale

    def _taken_refusal(self, route: str) -> Optional[tuple[int, dict[str, Any]]]:
        with self._lock:
            refusal = self._refusals.pop(route, None)
        if refusal is None:
            return None
        status, code = refusal
        return _refusal(status, code, "Refused by a test control.")

    def _take_lost_answer(self) -> bool:
        with self._lock:
            lost, self._lose_discard_answer = self._lose_discard_answer, False
            return lost

    # -- identity reset ----------------------------------------------------

    def request_reset(self, user_id: int, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        """``POST …/vault/identity/reset``: nothing changes until the e-mailed link is opened."""
        with self._lock:
            if self._refuses_identity_reset:
                return _refusal(429, "rate_limited", "Refused by a test control.")
            if self._identity(user_id) is None:
                return _refusal(409, "no_identity", "Enrol an identity first")
            reason = body.get("reason")
            if reason not in {"lost_all_devices", "compromised", "rotate"}:
                return _refusal(422, "validation_failed", "Invalid value", field="reason")
            waiting = self._pending_resets.get(user_id)
            if waiting is not None:  # an open reset is never superseded
                return _refusal(409, "reset_pending", "A reset of your vault identity is waiting",
                                requested_at=waiting["requested_at"], expires_at=waiting["expires_at"])
            parsed, failure = self._parsed_enrollment(user_id, body)
            if failure is not None:
                return failure
            expires = self._link_sent("pending_confirmation")["expires_at"]
            self._pending_resets[user_id] = {
                "reason": reason, "expires_at": expires, "enrollment": parsed, "requested_at": parsed[1].created_at}
            return 202, {"state": "pending_reset", "expires_at": expires}

    def pending_reset(self, user_id: int) -> Optional[dict[str, Any]]:
        """The reset waiting for its e-mail, as the identity status names it."""
        pending = self._pending_resets.get(user_id)
        if pending is None:
            return None
        identity = {**pending["enrollment"][0], "status": "pending_reset", "trust_status": "pending_confirmation",
                    "grantable": False}
        return {"identity": self._public_identity(identity), "requested_at": pending["requested_at"],
                "expires_at": pending["expires_at"], "reason": pending["reason"]}

    def reset_devices(self, user_id: int, current_device: Optional[str] = None) -> list[dict[str, Any]]:
        """The waiting reset's own device, which the service lists as pending."""
        pending = self._pending_resets.get(user_id)
        if pending is None:
            return []
        device = dataclasses.replace(
            pending["enrollment"][1], status="pending", activated_at=None, activation_method=None)
        return [self._public_device(device, current_device)]

    def confirm_reset(self, user_id: int) -> str:
        """Control: the user opened the e-mailed link. Returns the retired identity's id."""
        with self._lock:
            pending = self._pending_resets.pop(user_id, None)
            if pending is None:
                raise KeyError(user_id)
            identity, device, recovery_blob = pending["enrollment"]
            identity.update({"trust_status": "confirmed", "grantable": True, "confirmed_via": "email"})
            retired = self._drop_identity(user_id, compromised=pending["reason"] == "compromised")
            self._identities[user_id], self._devices[device.device_id] = identity, device
            self._recovery_wraps[user_id] = {"blob": recovery_blob, "created_at": _now(), "last_fetched_at": None}
            self._rename_in_rosters(user_id, identity)
            return retired

    def _drop_identity(self, user_id: int, *, compromised: bool = False) -> str:
        """Retire the current identity: its devices are revoked, its wrap and grants removed."""
        identity = self._identities.pop(user_id)
        self._retired_identities.append(retired_identity(identity, compromised))
        self._fixture_keys.pop(user_id, None)
        self._recovery_wraps.pop(user_id, None)
        for device in self._devices.values():
            if device.user_id == user_id and device.status != "revoked":
                device.status, device.revoked_at, device.revoke_reason = "revoked", _now(), "identity_reset"
        for vault in self._vaults.values():
            vault["grants"].pop(user_id, None)
        return str(identity["identity_id"])

    def _rename_in_rosters(self, user_id: int, identity: dict[str, Any]) -> None:
        """A vault's own roster entry names the new identity, which holds no grant yet."""
        for vault in self._vaults.values():
            for entry in vault["roster"]:
                if entry["user_id"] == user_id:
                    entry.update({
                        "identity_id": identity["identity_id"], "fingerprint": identity["fingerprint"],
                        "identity": self._public_identity(identity),
                        "status": "awaiting_grant", "grant_status": "awaiting_grant",
                    })

    def _escrow_ids(self, vault_id: str) -> list[str]:
        """The vault's live recovery keys: those a test seeded and those registered through the service."""
        return list(self._escrows.get(vault_id, []))

    # -- access_recovery ---------------------------------------------------

    def _add_access_recovery(self, answer: dict[str, Any], vault: dict[str, Any], user_id: int) -> None:
        if not self._announce_access_recovery:
            return
        vault_id = vault["vault_id"]
        if vault_id in self._access_overrides:
            answer["access_recovery"] = copy.deepcopy(self._access_overrides[vault_id])
            return
        answer["access_recovery"] = self._access_recovery(vault, user_id)

    def _access_recovery(self, vault: dict[str, Any], user_id: int) -> Optional[dict[str, Any]]:
        """Why an owner or admin without access cannot open the vault; None for everyone else."""
        role = self._role(vault, user_id)
        if role not in {"owner", "admin"} or self._can_open(vault, user_id):
            return None
        if vault["kind"] == "personal":
            escrow_ids = self._escrow_ids(vault["vault_id"])
            return access_state("escrow" if escrow_ids else "locked_out", escrow_ids=escrow_ids)
        holders = {holder: self._role(vault, holder) for holder in vault["grants"]}
        sound = {holder: held for holder, held in holders.items() if not self._is_compromised(holder)}
        if {"owner", "admin"} & set(sound.values()):
            return access_state("another_admin")
        escrow_ids = self._escrow_ids(vault["vault_id"])
        if role == "admin" and "owner" in holders.values():
            # The reported owner may admit this admin, unless a sound member can do more.
            members = sorted(holder for holder, held in sound.items() if held == "member")
            return (access_state("held_by_member", member_user_ids=members) if members
                    else access_state("another_admin"))
        if not escrow_ids and "member" not in sound.values() and "admin" in holders.values():
            return access_state("another_admin" if role == "owner" else "via_owner")
        if escrow_ids:
            # Only the owner holds the recovery key; an admin asks them.
            return access_state("escrow", escrow_ids=escrow_ids) if role == "owner" else access_state("owner_escrow")
        members = sorted(holder for holder, held in holders.items() if held is not None)
        # A holder whose identity was reported as compromised is named only when nobody else holds the key.
        trusted = [holder for holder in members if not self._is_compromised(holder)]
        members = trusted or members
        if members:
            return access_state("held_by_member", member_user_ids=members)
        return access_state("locked_out")

    def _can_open(self, vault: dict[str, Any], user_id: int) -> bool:
        """Whether *user_id* can still open the vault.

        A personal vault also needs its current version to be signed by the
        user's own identity: after a reset no client accepts the earlier one.
        """
        grant = vault["grants"].get(user_id)
        if grant is None or vault["kind"] != "personal":
            return grant is not None
        current, identity = vault["versions"][-1], self._identity(user_id)
        return (identity is not None and grant["version"] == current["version"]
                and current["creator_identity_id"] == identity["identity_id"])

    def _is_compromised(self, user_id: int) -> bool:
        identity = self._identity(user_id)
        return identity is not None and identity.get("trust_status") == "compromised"

    # -- discard -----------------------------------------------------------

    def discard_preview(self, vault_id: str, user_id: int) -> tuple[int, dict[str, Any]]:
        """``GET …/vaults/{id}/discard``: what a discard would remove; changes nothing."""
        with self._lock:
            refusal = (self._taken_refusal("preview") or self._discard_refusal(vault_id, user_id)
                       or self._identity_refusal(user_id))
            if refusal is not None:
                return refusal
            vault = self._vaults[vault_id]
            contents = self._vault_contents(vault_id)
            escrow_ids = self._escrow_ids(vault_id)
            blocked_by = "recovery_key_exists" if escrow_ids else None
            if self._can_open(vault, user_id):
                blocked_by = "vault_still_openable"
            mfa_required = blocked_by == "recovery_key_exists" and self._second_factor_stale
        return 200, preview_answer(
            vault, blocked_by=blocked_by, escrow_ids=escrow_ids, mfa_required=mfa_required,
            would_remove=self._removal_counts(contents, user_id), items=contents["items"],
        )

    def discard(self, vault_id: str, body: dict[str, Any], user_id: int) -> tuple[int, dict[str, Any]]:
        """``POST …/vaults/{id}/discard``: remove a personal vault and everything that hangs on it."""
        with self._lock:
            refusal = (self._taken_refusal("discard") or self._discard_refusal(vault_id, user_id)
                       or self._statement_refusal(vault_id, body, user_id))
            if refusal is not None:
                return refusal
            contents = self._vault_contents(vault_id)
            self._remove_vault(vault_id, contents["binding_keys"])
        removed = self._removal_counts(contents, user_id)
        self.retire_memory_key(user_id, contents["memory_keys"])
        self.drop_vault_snapshots(contents["config_keys"])
        return 200, discard_answer(vault_id, removed)

    def _discard_refusal(self, vault_id: str, user_id: int) -> Optional[tuple[int, dict[str, Any]]]:
        """What refuses the preview and the discard before anything else is read."""
        vault = self._vaults.get(vault_id)
        if not self._has(DISCARD_CAPABILITY) or vault is None or self._role(vault, user_id) is None:
            return _refusal(404, "not_found", "Not found")
        if vault["kind"] != "personal":
            return _refusal(422, "validation_failed", "Only personal vaults can be discarded.")
        if self._identity(user_id) is None:
            return _refusal(409, "no_identity", "Enrol an identity first")
        return None

    def _identity_refusal(self, user_id: int) -> Optional[tuple[int, dict[str, Any]]]:
        if self._is_compromised(user_id):
            return _refusal(409, "identity_compromised", "Identity is compromised")
        if not self._identity(user_id).get("grantable"):
            return _refusal(409, "identity_unconfirmed", "Confirm your vault identity first")
        return None

    def _statement_refusal(self, vault_id: str, body: dict[str, Any], user_id: int) -> Optional[tuple[int, dict[str, Any]]]:
        """What refuses the signed statement of a discard."""
        parsed = parse_discard_body(body)
        if parsed is None:
            return _refusal(422, "validation_failed", "version, recovery_key_lost and signature are required")
        refusal = self._identity_refusal(user_id)
        if refusal is not None:
            return refusal
        version, lost, signature = parsed
        vault = self._vaults[vault_id]
        current = vault["versions"][-1]
        if version != current["version"]:
            return _refusal(409, STALE_VERSION_CODE, "The vault changed since it was read",
                            current_version=current["version"])
        identity = self._identity(user_id)
        message = discard_message(vault_id, version, _decode(current["record_hash"]), identity["identity_id"], lost)
        if not _verify(_decode(identity["sig_public_key"], KEY_BYTES), message, signature):
            return _refusal(422, "invalid_signature", "Discard signature did not verify", field="signature")
        if self._can_open(vault, user_id):
            return _refusal(409, "vault_still_openable", "Your identity can still open this vault")
        escrow_ids = self._escrow_ids(vault_id)
        if escrow_ids and not lost:
            return _refusal(409, "recovery_key_exists", "This vault has a recovery key", escrow_ids=list(escrow_ids))
        if escrow_ids and self._second_factor_stale:
            return _refusal(403, "mfa_required", "Sign in again with your second factor",
                            reason="mfa_stale", max_age_seconds=SECOND_FACTOR_MAX_AGE)
        return None

    def _vault_contents(self, vault_id: str) -> dict[str, Any]:
        """Everything a discard takes, read once for the preview and the discard."""
        items = list(self._items.get(vault_id, {}).values())

        def fingerprints(item_type: str) -> set[str]:
            return {item["public_fingerprint"] for item in items if item.get("type") == item_type}

        return {
            "items": [item for item in items if not item.get("deleted_at")],
            "binding_keys": [key for key, binding in self._bindings.items() if binding.get("vault_id") == vault_id],
            "open_exposures": sum(row["resolved_at"] is None for row in self._exposures.get(vault_id, [])),
            "memory_keys": fingerprints("memory_key"),
            "config_keys": fingerprints("config_sync_key"),
        }

    def _removal_counts(self, contents: dict[str, Any], user_id: int) -> dict[str, Any]:
        """The counts of the preview and of the 200 answer. Call it without the vault lock.

        The Memory Sync fake takes its own lock and then asks the vault, so
        holding both here could deadlock.
        """
        return {
            "items": len(contents["items"]),
            "credential_bindings": len(contents["binding_keys"]),
            "open_exposures": contents["open_exposures"],
            "config_snapshots": self.count_vault_snapshots(contents["config_keys"]),
            "memory_key_retired": self.holds_memory_key(user_id, contents["memory_keys"]),
        }

    def _remove_vault(self, vault_id: str, binding_keys: list[tuple[str, str]]) -> None:
        del self._vaults[vault_id]
        self._items.pop(vault_id, None)
        self._exposures.pop(vault_id, None)
        for key in binding_keys:
            del self._bindings[key]
        for key in [key for key in self._other_member_bindings if key[0] == vault_id]:
            del self._other_member_bindings[key]
        self._escrows.pop(vault_id, None)
        self._access_overrides.pop(vault_id, None)
        self._rotation_due_on_item_write.discard(vault_id)

    # -- own bindings ------------------------------------------------------

    def own_bindings(self, user_id: int) -> dict[str, Any]:
        """``GET …/me/credential-bindings``: the user's own servers, newest first."""
        with self._lock:
            identities = [*self._retired_identities, *self._identities.values()]
            mine = {row["identity_id"] for row in identities if row["user_id"] == user_id}
            rows = [
                binding_row(provider, instance_id, binding)
                for (provider, instance_id), binding in self._bindings.items()
                if provider != "team" and binding.get("binder_identity_id") in mine
            ]
            rows.sort(key=lambda row: row["credential_binding"].get("updated_at", ""), reverse=True)
            return {"data": rows, "meta": {"count": len(rows)}}


def add_routes(app: web.Application, store: ScenarioStore, vault: Any,
               signed: Callable[..., Any]) -> None:
    """Register the discard and bindings-list routes; *signed* wraps a device-signed handler."""

    async def preview(request: web.Request, device: Any) -> web.Response:
        status, body = vault.discard_preview(request.match_info["vault_id"], device.user_id)
        return web.json_response(body, status=status)

    async def discard(request: web.Request, device: Any) -> web.StreamResponse:
        status, body = vault.discard(request.match_info["vault_id"], await json_body(request), device.user_id)
        if status == 200 and vault._take_lost_answer():
            vault._refuse_reads_if_asked()
            # The connection ends before anything is sent, as after a network failure.
            request.transport.close()
        return web.json_response(body, status=status)

    async def bindings(request: web.Request) -> web.Response:
        if not bearer_ok(request, store):
            return unauthorized()
        refusal = vault._taken_refusal("bindings")
        status, body = refusal or (200, vault.own_bindings(store.snapshot().user_id))
        return web.json_response(body, status=status)

    app.router.add_get("/api/v1/vaults/{vault_id}/discard", signed(preview))
    app.router.add_post("/api/v1/vaults/{vault_id}/discard", signed(discard))
    app.router.add_get("/api/v1/me/credential-bindings", bindings)
