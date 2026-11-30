"""Team memory service for the server memory subsystem.

Handles team-scoped DEK sharing and grant lifecycle (spec §4).

Spec coverage:
- §4.1  GET  /api/v1/teams/{slug}/memory          (list shared instances)
- §4.2  GET  /api/v1/teams/{slug}/memory/{id}/{module}  (read team envelope)
- §4.3  POST /api/v1/teams/{slug}/memory/grant    (share instance)
- §4.4  DELETE /api/v1/teams/{slug}/memory/grant/{id}  (soft-revoke)
- §4.5  POST /api/v1/teams/{slug}/memory/grant/{id}/purge  (hard purge)
- §3.1  GET  /api/v1/memory/keys/team/{slug}      (list member pubkeys)

**Key design decision:**
``share_instance`` accepts ``member_pubkeys: list[TeamMemberKey]`` and performs
the DEK unwrap + per-member re-wrap INTERNALLY.  DEK material never leaves the
service layer.  The caller provides plaintext access (via ``retrieval_service``
and ``key_store_provider``) but does not handle raw key material directly.

**Protocol for retrieval_service (duck-typed):**
The service expects an object with:
- ``list_instance_modules(instance_id: str) -> dict``
  Returns a dict with at minimum ``{"modules": [{"module": str, "envelope_id": str}]}``
- ``get_module_envelope_raw(instance_id: str, module: str) -> dict``
  Returns the raw (encrypted) envelope dict from the server including
  ``id``, ``dek_wraps`` or ``wrapped_dek``, ``iv``, ``tag``, ``ciphertext``,
  ``encryption``.  Used to extract the DEK for re-wrapping.

**Protocol for key_store_provider:**
A callable ``() -> KeyMaterial`` returning an object with:
- ``private_key: bytes``  — raw 32-byte X25519 private key
- ``public_key: bytes``   — raw 32-byte X25519 public key
- ``user_id: int``        — numeric user ID

These contracts are intentionally duck-typed (not requiring an import from
Stream 2) so this service compiles independently.
"""

from __future__ import annotations

import asyncio
import base64
import logging
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Protocol, TYPE_CHECKING

import nacl.public

from servonaut.services.memory.interfaces import (
    BackendMaintenance,
    BetaWaitlist,
    MemoryBackendError,
    UpsellRequired,
    ValidationFailed,
)
from servonaut.services.memory.path_segments import check_segment
from servonaut.services.memory.retrieval_service import _validate_instance_id
from servonaut.services.memory.team_wraps import (
    GrantCoverage,
    KeyChange,
    KeyTrust,
    UNCONFIRMED,
    acknowledge_wraps,
    classify_key,
    derive_fingerprint,
    merge_seen,
    optional_fingerprint,
    pins_of,
    previous_pin,
    read_skips,
    parse_grant_coverage,
    split_recipients,
)

if TYPE_CHECKING:
    from servonaut.services.api_client import APIClient
    from servonaut.services.auth_service import AuthService

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Custom exceptions
# ---------------------------------------------------------------------------

class GrantAlreadyExistsError(MemoryBackendError):
    """Raised when a live grant already covers ``(team, instance)``.

    Maps to server error code ``grant_exists`` (HTTP 409).

    Attributes:
        team_slug: Team slug involved.
        instance_id: Instance identifier that is already shared.
    """

    def __init__(self, team_slug: str, instance_id: str) -> None:
        self.team_slug = team_slug
        self.instance_id = instance_id
        super().__init__(
            f"A live grant already exists for instance {instance_id!r} "
            f"in team {team_slug!r}. Revoke the existing grant first."
        )


def display_name(name: str, user_id: int) -> str:
    """The member as people are told about them."""
    return name or f"member {user_id}"


class KeyChangedError(MemoryBackendError):
    """Raised when a share would seal for a member whose key needs confirming.

    Nothing is revoked, sealed or sent. :meth:`TeamMemoryService.confirm_member_keys`
    records the user's confirmation, after which the same call goes through.

    Attributes:
        changes: One :class:`KeyChange` per member to confirm.
        names: Display names of those members.
    """

    def __init__(self, changes: List[KeyChange]) -> None:
        self.changes = list(changes)
        self.names = [display_name(c.name, c.user_id) for c in self.changes]
        super().__init__(
            "The memory key of " + ", ".join(self.names or ["a member"]) + " has changed."
        )


class UnusableMemberKeyError(MemoryBackendError):
    """Raised when the service sends a member key that is not the key it names.

    Not confirmable: nothing is sealed for it and nothing was changed.

    Attributes:
        names: Display names of the members concerned.
    """

    def __init__(self, names: List[str]) -> None:
        self.names = names
        super().__init__(
            "The service sent a memory key for " + ", ".join(names or ["a member"])
            + " that does not match its fingerprint. Nothing was changed."
        )


class MemorySyncLockedError(MemoryBackendError):
    """Raised when sharing needs the caller's memory key and it is locked.

    Nothing is revoked or posted: without the key no data key can be sealed
    for a member.
    """

    def __init__(self) -> None:
        super().__init__("Unlock Memory Sync first. Nothing was shared.")


class ShareGoneError(MemoryBackendError):
    """Raised when a share is no longer live (HTTP 404 or 409 from the service)."""

    def __init__(self) -> None:
        super().__init__("That share no longer exists.")


class ServiceBusyError(MemoryBackendError):
    """Raised when the service answered ``conflict_retry`` (HTTP 409).

    The share is still live; another change to it was in progress.
    """

    def __init__(self) -> None:
        super().__init__("The service was busy changing this share. Try again.")


class InsufficientWrapsRequired(MemoryBackendError):
    """Raised when the server rejects a grant because some member wraps are
    missing (server error code ``insufficient_wraps``, HTTP 422).

    Renamed from ``InsufficientWrapsError`` to disambiguate from the HTTP
    transport-layer ``api_client.InsufficientWrapsError``. ``InsufficientWrapsError``
    remains as a backwards-compatible alias.

    The caller should refresh member pubkeys and retry.

    Attributes:
        missing: List of ``MissingWrap`` describing which
            ``(envelope_id, recipient_user_id)`` pairs are absent.
    """

    def __init__(self, missing: List["MissingWrap"]) -> None:
        self.missing = missing
        pairs = [(m.envelope_id, m.recipient_user_id) for m in missing]
        super().__init__(f"Insufficient wraps — missing {len(pairs)} wrap(s): {pairs}")


# Backwards-compatible alias so existing imports keep working.
InsufficientWrapsError = InsufficientWrapsRequired


# ---------------------------------------------------------------------------
# Data transfer objects
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class TeamMemberKey:
    """A team member's active public key.

    Attributes:
        user_id: Numeric user ID of the team member.
        fingerprint: 64-char hex SHA-256 of the public key.
        public_key_b64: Base64-encoded raw 32-byte X25519 public key.
        role: Member's role in the team (``"owner"`` | ``"admin"`` | ``"member"`` | ``"viewer"``).
        name: Display name of the member ("" when the service sends none).
        key_changed: ``True`` when the member's key changed since it was
            last trusted.
        previous_fingerprint: The replaced key's fingerprint, when reported.
        key_rotated_at: When the key was replaced, as the service wrote it.
    """

    user_id: int
    fingerprint: str
    public_key_b64: str
    role: str
    name: str = ""
    key_changed: bool = False
    previous_fingerprint: Optional[str] = None
    key_rotated_at: Optional[str] = None

    def derived_fingerprint(self) -> Optional[str]:
        """The fingerprint of the key actually held, or None if it is not a key.

        Decoded strictly: the claimed ``fingerprint`` is only a claim, and a
        pin or a check against it says nothing about the key a wrap is sealed
        for.
        """
        return derive_fingerprint(self.public_key_b64)

    @property
    def public_key_bytes(self) -> bytes:
        """Decode and return the raw 32-byte X25519 public key."""
        return base64.b64decode(self.public_key_b64)


@dataclass(frozen=True)
class Grant:
    """A team memory sharing grant.

    Attributes:
        id: Server-assigned grant UUID.
        instance_id: The shared instance identifier.
        required_role: Minimum team role required to read.
        modules: Module whitelist (``None`` means all modules).
        status: ``"active"`` | ``"revoked"``.
        granted_by_user_id: Numeric user ID of the granter.
        created_at: Grant creation timestamp.
        revoked_at: Revocation timestamp, or ``None`` if still active.
        pending_recipients: Eligible members who cannot read the share yet
            (``{user_id, name, role, reason}``; reason ``"no_memory_key"``).
            Only the create response carries them.
    """

    id: str
    instance_id: str
    required_role: str
    modules: Optional[List[str]]
    status: str
    granted_by_user_id: int
    created_at: datetime
    revoked_at: Optional[datetime]
    pending_recipients: List[Dict[str, Any]] = field(default_factory=list)

    @property
    def is_live(self) -> bool:
        """Whether the grant still lets members read."""
        return self.revoked_at is None and self.status != "revoked"


@dataclass(frozen=True)
class SharedInstance:
    """A team-shared instance as returned by the list endpoint.

    Attributes:
        grant: The grant that authorises access.
        instance: Raw instance dict from the server.
        readable_modules: Module names the caller can actually decrypt.
    """

    grant: Grant
    instance: Dict[str, Any]
    readable_modules: List[str]


@dataclass(frozen=True)
class WrapEntry:
    """A per-member DEK wrap to be submitted in a grant request.

    Attributes:
        recipient_user_id: Numeric user ID of the wrap recipient.
        envelope_id: UUID of the envelope the DEK belongs to.
        wrapped_dek: Base64-encoded SealedBox-encrypted DEK.
    """

    recipient_user_id: int
    envelope_id: str
    wrapped_dek: str


@dataclass(frozen=True)
class TopUpResult:
    """What a top-up did: whom it shared with, who could not be added, and whose key waits."""

    sealed_names: tuple
    waiting: tuple
    skipped_names: tuple = ()  # sealed for, but the service did not store the wrap
    # Why each of ``skipped_names`` was not stored: a skip reason of the
    # service, or ``"unconfirmed"``.
    skipped_reasons: tuple = ()


@dataclass(frozen=True)
class MissingWrap:
    """Describes a missing DEK wrap from a server ``insufficient_wraps`` response.

    Attributes:
        envelope_id: The envelope that needs a wrap for the recipient.
        recipient_user_id: The user ID that must receive the wrap.
    """

    envelope_id: str
    recipient_user_id: int


# ---------------------------------------------------------------------------
# Service
# ---------------------------------------------------------------------------

class TeamMemoryService:
    """Client for the team memory API endpoints (spec §4).

    All methods are tier-gated on ``memory_team_share``.  The team's owner
    must carry this entitlement — individual members do not need their own
    Teams subscription to read shared instances.

    **Crypto flow for ``share_instance``:**
    1. Fetch existing envelopes for the instance via ``retrieval_service``.
    2. For each envelope of a selected module, obtain the DEK by calling
       ``key_store_provider()`` to get the active key material, then use
       ``crypto.decrypt_envelope`` to unwrap the DEK.
    3. For each eligible team member (filtered by role), re-wrap the DEK
       with the member's public key using PyNaCl ``SealedBox``.
    4. POST the full wraps array to the grant endpoint.

    Args:
        api_client: Authenticated API client.
        auth_service: Auth service (used for entitlement checks).
        crypto: Crypto module (``servonaut.services.memory.crypto``).
        key_store_provider: Callable returning the active ``KeyMaterial``.
        retrieval_service: Duck-typed retrieval service (see module docstring).
        cache_ttl_provider: Returns how long, in seconds, a list of a team's
            shared servers is reused. ``0`` (the default) asks every time.
        pin_store_provider: Returns the store of fingerprints sealed for so
            far (:class:`WrapPinStore`); a member whose key differs from the
            pin is refused like one whose key changed.
        future_skew_provider: Returns how far ahead of now, in seconds, a
            shared copy's ``probed_at`` may be before it is clamped to now.
    """

    _FEATURE = "memory_team_share"

    # Role ordering for minimum-role filtering
    _ROLE_ORDER: Dict[str, int] = {
        "viewer": 0,
        "member": 1,
        "admin": 2,
        "owner": 3,
    }

    def __init__(
        self,
        api_client: "APIClient",
        auth_service: "AuthService",
        crypto: Any,
        key_store_provider: Callable[[], Any],
        retrieval_service: Any,
        cache_ttl_provider: Optional[Callable[[], float]] = None,
        future_skew_provider: Optional[Callable[[], float]] = None,
        pin_store_provider: Optional[Callable[[], Any]] = None,
    ) -> None:
        self._api = api_client
        self._auth = auth_service
        self._crypto = crypto
        self._key_store_provider = key_store_provider
        self._retrieval_service = retrieval_service
        self._cache_ttl_provider = cache_ttl_provider or (lambda: 0.0)
        self._future_skew_provider = future_skew_provider or (lambda: 300.0)
        self._pin_store_provider = pin_store_provider
        # team slug -> (monotonic time of the answer, the answer)
        self._shared_memo: Dict[str, tuple] = {}

    # ------------------------------------------------------------------
    # Entitlement gate helper
    # ------------------------------------------------------------------

    def is_entitled(self) -> bool:
        """Whether the signed-in plan has team memory (``False`` signed out)."""
        return bool(self._auth.has_feature(self._FEATURE))

    def _require_feature(self) -> None:
        """Raise ``UpsellRequired`` if the user is not entitled."""
        if not self._auth.has_feature(self._FEATURE):
            raise UpsellRequired(self._FEATURE)

    # ------------------------------------------------------------------
    # API methods
    # ------------------------------------------------------------------

    async def list_team_member_keys(self, team_slug: str) -> List[TeamMemberKey]:
        """Fetch the active public keys of all team members with a keypair.

        Members without an active keypair are silently omitted by the server.

        Args:
            team_slug: Team slug identifier.

        Returns:
            List of ``TeamMemberKey`` for each member that has enrolled.

        Raises:
            UpsellRequired: If ``memory_team_share`` is not in the plan.
            BackendMaintenance: On 503.
        """
        self._require_feature()
        check_segment(team_slug, "team")
        try:
            data = await self._api.get(f"/api/v1/memory/keys/team/{team_slug}")
        except Exception as exc:
            raise _translate_api_error(exc, team_slug=team_slug) from exc

        members = []
        for item in data.get("members", []):
            member = _parse_member_key(item)
            if member is None:
                logger.debug("member key ignored: malformed (%s)", type(item).__name__)
                continue
            members.append(member)
        return members

    def eligible_members(
        self, members: List[TeamMemberKey], required_role: str
    ) -> List[TeamMemberKey]:
        """The members whose role is at or above *required_role*."""
        required_order = self._ROLE_ORDER.get(required_role, 0)
        return [
            m for m in members
            if self._ROLE_ORDER.get(m.role, 0) >= required_order
        ]

    def _forget_shared(self, team_slug: str) -> None:
        """Drop the remembered list of *team_slug*: a share just changed."""
        self._shared_memo.pop(team_slug, None)

    def caller_user_id(self) -> Optional[int]:
        """The caller's user id: from the memory key, else the signed-in account."""
        for source in (self._key_store_provider(), self._auth):
            user_id = getattr(source, "user_id", None)
            if isinstance(user_id, int) and not isinstance(user_id, bool):
                return user_id
        return None

    async def own_live_grants(self, team_slug: str, *, fresh: bool = False) -> Dict[str, Grant]:
        """The caller's own live grants with the team, by server id.

        The list route holds every granter's shares, and server ids (a custom
        server's name, say) can repeat across a team, so a share is the
        caller's only when the caller granted it. Empty when the caller
        cannot be told. *fresh* asks the service again instead of reusing a
        remembered list.
        """
        caller = self.caller_user_id()
        if caller is None:
            return {}
        if fresh:
            self._forget_shared(team_slug)
        own: Dict[str, Grant] = {}
        for shared in await self.list_shared_instances(team_slug):
            grant = shared.grant
            if grant.is_live and grant.granted_by_user_id == caller:
                own.setdefault(grant.instance_id, grant)
        return own

    async def find_live_grant(
        self, team_slug: str, instance_id: str
    ) -> Optional[Grant]:
        """The caller's live grant sharing *instance_id* with the team, if any.

        The id comes from the list route, the only place the service gives it.
        """
        return (await self.own_live_grants(team_slug)).get(instance_id)

    async def list_shared_instances(self, team_slug: str) -> List[SharedInstance]:
        """List instances shared with the caller through this team.

        Results are filtered server-side to grants where the caller's role
        >= ``required_role`` and the caller has at least one readable wrap.

        Args:
            team_slug: Team slug identifier.

        Returns:
            List of ``SharedInstance`` visible to the caller.

        Raises:
            UpsellRequired: If ``memory_team_share`` is not in the plan.
            BackendMaintenance: On 503.
        """
        self._require_feature()
        check_segment(team_slug, "team")
        ttl = float(self._cache_ttl_provider() or 0.0)
        remembered = self._shared_memo.get(team_slug)
        if ttl > 0 and remembered and time.monotonic() - remembered[0] < ttl:
            return list(remembered[1])
        try:
            data = await self._api.get(f"/api/v1/teams/{team_slug}/memory")
        except Exception as exc:
            raise _translate_api_error(exc, team_slug=team_slug) from exc

        result = []
        for item in data.get("instances", []):
            grant = _parse_grant(item["grant"])
            result.append(
                SharedInstance(
                    grant=grant,
                    instance=item.get("instance", {}),
                    readable_modules=item.get("readable_modules", []),
                )
            )
        self._shared_memo[team_slug] = (time.monotonic(), result)
        return list(result)

    async def read_team_envelope(
        self,
        team_slug: str,
        instance_id: str,
        module: str,
    ) -> Dict[str, Any]:
        """Fetch the latest team envelope for a module.

        Returns the canonical envelope shape plus ``grant_id`` and
        ``required_role`` (spec §4.2 / §3.7).

        Args:
            team_slug: Team slug identifier.
            instance_id: Instance identifier.
            module: Module name (e.g. ``"os"``).

        Returns:
            Raw envelope dict from the server.

        Raises:
            UpsellRequired: If ``memory_team_share`` is not in the plan.
            BackendMaintenance: On 503.
        """
        self._require_feature()
        try:
            return await self._api.get(
                f"/api/v1/teams/{team_slug}/memory/{instance_id}/{module}"
            )
        except Exception as exc:
            raise _translate_api_error(exc, team_slug=team_slug) from exc

    async def read_shared_module(
        self, team_slug: str, instance_id: str, module: str
    ) -> Optional[Dict[str, Any]]:
        """Open the newest copy of a shared module the caller can read.

        Returns ``{"observed", "declared", "probed_at", "is_latest"}``, or
        ``None`` when there is nothing to read: no grant (the service
        answers ``404 access_revoked``), a module that is not shared, a
        locked Memory Sync key, or a copy that cannot be opened. Nothing is
        ever written back: a member does not upload into the owner's server.

        Raises:
            UpsellRequired: If ``memory_team_share`` is not in the plan.
            BackendMaintenance: On 503.
        """
        self._require_feature()
        for value, what in ((team_slug, "team"), (instance_id, "server"), (module, "module")):
            check_segment(value, what)
        material = self._key_store_provider()
        if material is None:
            return None
        from servonaut.services.api_client import APIError

        try:
            raw = await self._api.get(
                f"/api/v1/teams/{team_slug}/memory/{instance_id}/{module}"
            )
        except APIError as exc:
            # 404 whatever its code (the service says ``access_revoked``):
            # there is nothing this member may read.
            if exc.status == 404:
                return None
            raise _translate_api_error(exc, team_slug=team_slug) from exc
        except Exception as exc:
            raise _translate_api_error(exc, team_slug=team_slug) from exc
        return self._open_shared(raw, material, instance_id, module)

    async def read_shared_copies(
        self, team_slug: str, instance_id: str, module: str
    ) -> Optional[Dict[str, Any]]:
        """Open every sharer's copy of an authored *module* (notes or findings).

        Returns ``{"copies": [{"opened", "shared_by", "granted_by_user_id"}],
        "omitted": n}``: newest first, one per person who shared the server
        with the team, never the caller's own copy (``is_own``, or the
        caller's own user id), at most :data:`MAX_TEAM_COPIES`; ``omitted``
        counts the copies not returned (by the service or cut here). Copies
        that cannot be opened are skipped. No copies when nothing is readable
        or Memory Sync is locked.

        ``None`` only when the service has no such route (an older service:
        the router answers 404): the caller then reads the single newest copy
        (:meth:`read_shared_module`). Any other 404 is the service's answer
        and reads as no copies.

        Raises:
            UpsellRequired: If ``memory_team_share`` is not in the plan.
            BackendMaintenance: On 503.
        """
        self._require_feature()
        for value, what in ((team_slug, "team"), (instance_id, "server"), (module, "module")):
            check_segment(value, what)
        if module not in ("annotations", "findings"):
            raise ValueError(f"copies are read for notes and findings only, not {module!r}")
        nothing: Dict[str, Any] = {"copies": [], "omitted": 0}
        material = self._key_store_provider()
        if material is None:
            return nothing
        from servonaut.services.api_client import APIError

        try:
            data = await self._api.get(
                f"/api/v1/teams/{team_slug}/memory/{instance_id}/{module}/copies"
            )
        except APIError as exc:
            if exc.status == 404:
                return None if _is_router_404(exc) else nothing
            raise _translate_api_error(exc, team_slug=team_slug) from exc
        except Exception as exc:
            raise _translate_api_error(exc, team_slug=team_slug) from exc
        copies = data.get("copies") if isinstance(data, dict) else None
        omitted = data.get("omitted") if isinstance(data, dict) else 0
        omitted = omitted if isinstance(omitted, int) and not isinstance(omitted, bool) and omitted > 0 else 0
        own_id = getattr(material, "user_id", None)
        found: List[Dict[str, Any]] = []
        for raw in copies if isinstance(copies, list) else []:
            if not isinstance(raw, dict) or raw.get("is_own") is True:
                continue
            sharer = raw.get("granted_by_user_id")
            sharer = sharer if isinstance(sharer, int) and not isinstance(sharer, bool) else None
            if sharer is not None and sharer == own_id:
                continue  # the caller's own copy, whatever ``is_own`` said
            if len(found) >= MAX_TEAM_COPIES:
                omitted += 1
                continue
            opened = self._open_shared(raw, material, instance_id, module)
            if opened is None:
                continue
            found.append({
                "opened": opened,
                "shared_by": raw.get("shared_by") if isinstance(raw.get("shared_by"), str) else "",
                "granted_by_user_id": sharer,
            })
        return {"copies": found, "omitted": omitted}

    def _open_shared(
        self, raw: Dict[str, Any], material: Any, instance_id: str, module: str
    ) -> Optional[Dict[str, Any]]:
        """Decrypt one team envelope with the member's own key.

        The reply must name the server and module that were asked for: the
        ciphertext is not bound to either, so a copy of another server must
        not pass as this one.
        """
        import json

        if not isinstance(raw, dict) or raw.get("instance_id") != instance_id \
                or raw.get("module") != module:
            logger.warning("Shared %r reply does not match the request", module)
            return None
        try:
            plaintext = self._crypto.decrypt_envelope(
                raw,
                self_user_id=material.user_id,
                self_private_key=material.private_key,
                self_public_key=material.public_key,
            )
            payload = json.loads(plaintext.decode("utf-8"))
        except (self._crypto.CryptoError, ValueError) as exc:
            logger.warning("Could not open the shared %r copy: %s", module, exc)
            return None
        if not isinstance(payload, dict):
            return None
        opened: Dict[str, Any] = {
            "observed": payload.get("observed") or {},
            "declared": payload.get("declared") or {},
            "probed_at": self._clamped(str(raw.get("probed_at") or "")),
            "is_latest": bool(raw.get("is_latest", True)),
        }
        # Authored modules carry their own payload: keep it, read-only.
        for key in ("content", "findings"):
            if key in payload:
                opened[key] = payload[key]
        return opened

    def _clamped(self, probed_at: str) -> str:
        """*probed_at*, or now when it lies further ahead than the allowed skew.

        The stamp comes from outside the ciphertext, so an absurd future one
        must not make a shared copy look newer than the local snapshot.
        """
        try:
            stamp = datetime.fromisoformat(probed_at.replace("Z", "+00:00"))
            if stamp.tzinfo is None:
                stamp = stamp.replace(tzinfo=timezone.utc)
            stamp = stamp.astimezone(timezone.utc)
        except (ValueError, OverflowError):
            return ""
        now = datetime.now(timezone.utc)
        if stamp > now + timedelta(seconds=float(self._future_skew_provider())):
            return now.isoformat()
        # The parsed stamp, not the received text: it carries no control
        # character, and every stamp is UTC, so stamps compare as text.
        return stamp.isoformat()

    async def share_instance(
        self,
        team_slug: str,
        instance_id: str,
        required_role: str,
        modules: List[str],
        member_pubkeys: List[TeamMemberKey],
    ) -> Grant:
        """Share an instance with team members, re-wrapping all DEKs internally.

        DEK material never leaves this method.  The flow is:
        1. Tier-gate.
        2. Fetch all existing envelope stubs via ``retrieval_service``.
        3. For each envelope, decrypt to obtain the raw DEK using the active
           key material from ``key_store_provider()``.
        4. Filter members to those whose role >= ``required_role``.
        5. For each eligible member × envelope of a SELECTED module: wrap the
           DEK with the member's pubkey. A wrap is what lets a member decrypt,
           so envelopes of modules outside ``modules`` are never wrapped.
        6. POST grant with all wraps.
        7. On ``InsufficientWrapsError``: re-raise typed exception so the
           caller can refresh pubkeys and retry once.
        8. On ``GrantExistsError`` (409): re-raise as ``GrantAlreadyExistsError``.

        Args:
            team_slug: Team slug identifier.
            instance_id: Instance identifier (must be owned by caller).
            required_role: Minimum role for members to read the grant
                (``"viewer"`` | ``"member"`` | ``"admin"`` | ``"owner"``).
            modules: Module whitelist (required, non-empty). Only these
                modules' data keys are wrapped for the members; there is no
                "share everything" value, so every grant names its modules.
            member_pubkeys: List of ``TeamMemberKey`` for eligible members.

        Returns:
            The created ``Grant``.

        Note:
            A second grant for the same instance is refused
            (``grant_exists``). To change a share, :meth:`reshare_instance`
            revokes the grant and shares again; the service reuses the wraps
            it already holds. Only :meth:`purge_grant` removes members'
            copies; narrowing a share is the same revoke plus a replacement
            module list, with no purge.

        Raises:
            ValueError: If ``modules`` is ``None`` or empty.
            UpsellRequired: If ``memory_team_share`` is not in the plan.
            InsufficientWrapsError: If the server reports missing wraps.
            GrantAlreadyExistsError: If a live grant already exists for
                ``(team, instance)``.
            BackendMaintenance: On 503.
        """
        self._require_feature()
        if not modules:
            raise ValueError("Select at least one module to share.")
        check_segment(team_slug, "team")
        check_segment(instance_id, "server")
        eligible_members = self.eligible_members(member_pubkeys, required_role)
        seen = self._refuse_changed_keys(team_slug, eligible_members)

        # Spec §3.2: GET /memory/{instance_id} returns
        # {"instance": ..., "modules": ["os", "runtimes", ...]}  — strings, not dicts.
        # Each envelope_id is resolved per-module via get_module_envelope_raw inside _build_wraps.
        module_list_data = await self._retrieval_service.list_instance_modules(instance_id)
        raw_modules = module_list_data.get("modules", []) or []
        selected = set(modules)
        module_names: List[str] = [
            m for m in raw_modules if isinstance(m, str) and m in selected
        ]


        if not module_names or not eligible_members:
            wraps: List[Dict[str, Any]] = []
        else:
            key_material = self._key_store_provider()
            if key_material is None:
                raise MemorySyncLockedError()
            wraps = await self._build_wraps(
                instance_id=instance_id,
                module_names=module_names,
                eligible_members=eligible_members,
                key_material=key_material,
            )

        body: Dict[str, Any] = {
            "instance_id": instance_id,
            "required_role": required_role,
            "modules": list(modules),
            "wraps": wraps,
        }

        self._forget_shared(team_slug)
        try:
            data = await self._api.post(
                f"/api/v1/teams/{team_slug}/memory/grant",
                json=body,
            )
        except Exception as exc:
            raise _translate_api_error(exc, team_slug=team_slug, instance_id=instance_id) from exc

        await self._pin_after_grant(team_slug, wraps, eligible_members, seen, data)
        return _parse_grant(data)

    def _pins(self) -> Any:
        return self._pin_store_provider() if self._pin_store_provider else None

    def is_unlocked(self) -> bool:
        """Whether the caller's memory key is at hand, so data keys can be sealed."""
        return self._key_store_provider() is not None

    def check_member_keys(
        self, team_slug: str, member_pubkeys: List[TeamMemberKey], required_role: str
    ) -> None:
        """Raise before anything is sent if a reader's key may not be sealed for.

        The check :meth:`share_instance` runs, for callers that share several
        servers with one set of keys and must refuse them all up front.

        Raises:
            UnusableMemberKeyError: The service sent a key that is not the key it names.
            KeyChangedError: A reader's key changed and needs confirming.
        """
        check_segment(team_slug, "team")
        self._refuse_changed_keys(team_slug, self.eligible_members(member_pubkeys, required_role))

    def _refuse_changed_keys(
        self, team_slug: str, members: List[TeamMemberKey]
    ) -> Dict[tuple, Optional[str]]:
        """Raise before anything is sent if a member's key may not be sealed for.

        An unusable key is refused outright; a changed one (flagged by the
        service, or different from what was sealed for before) can be confirmed
        with :meth:`confirm_member_keys`. A confirmed key passes whatever the
        service's flag says.

        Returns:
            The pin each member was judged against, for the compare-and-set
            that records what was sealed.
        """
        pins = self._pins()
        unusable: List[str] = []
        changes: List[KeyChange] = []
        seen: Dict[tuple, Optional[str]] = {}
        for member in members:
            pinned = pins.get(team_slug, member.user_id) if pins else None
            seen[(team_slug, member.user_id, member.fingerprint)] = pinned
            trust = classify_key(
                member.public_key_b64, member.fingerprint,
                flagged=member.key_changed, pinned=pinned,
            )
            if trust is KeyTrust.UNUSABLE:
                unusable.append(display_name(member.name, member.user_id))
            elif trust is KeyTrust.CHANGED:
                previous = previous_pin(pinned, member.fingerprint)
                changes.append(KeyChange(
                    team_slug=team_slug,
                    user_id=member.user_id,
                    name=member.name,
                    fingerprint=member.fingerprint,
                    previous_fingerprint=previous or member.previous_fingerprint,
                    rotated_at=member.key_rotated_at,
                ))
        if unusable:
            raise UnusableMemberKeyError(unusable)
        if changes:
            raise KeyChangedError(changes)
        return seen

    def confirm_member_keys(self, team_slug: str, changes: List[KeyChange]) -> None:
        """Record that the user checked and trusts these members' current keys.

        All or nothing: the pins are validated first and written in one atomic
        write. Afterwards the key counts as sealed-for, so Share, Share again
        and the top-up accept it.

        Raises:
            ValueError: A slug or fingerprint is not well formed.
            MemoryBackendError: Pins cannot be kept here.
            OSError: The pins could not be written.
        """
        check_segment(team_slug, "team")
        pins = self._pins()
        if pins is None:
            raise MemoryBackendError("Confirmed keys cannot be saved here.")
        batch: Dict[tuple, str] = {}
        for change in changes:
            check_segment(change.team_slug, "team")
            if change.team_slug != team_slug:
                raise ValueError("a confirmation belongs to another team")
            if (not isinstance(change.user_id, int) or isinstance(change.user_id, bool)
                    or change.user_id <= 0):
                raise ValueError("user id is not a valid member id")
            if not _FINGERPRINT.fullmatch(change.fingerprint or ""):
                raise ValueError("fingerprint is not a valid key fingerprint")
            batch[(change.team_slug, change.user_id)] = change.fingerprint
        pins.set_many(batch)

    async def _pin_after_grant(
        self,
        team_slug: str,
        wraps: List[Dict[str, Any]],
        members: List[TeamMemberKey],
        seen: Dict[tuple, Optional[str]],
        response: Any,
    ) -> None:
        """Remember the keys a created grant was sealed for.

        A recipient the service skipped was not sealed for, so it is not
        remembered; a skip list that is missing or cannot be read means nobody is. A pin that
        changed since the trust decision (*seen*) is left alone.
        """
        skips = read_skips(response.get("skipped_recipients") if isinstance(response, dict) else None)
        pins = self._pins()
        if skips is None or pins is None:
            return
        by_user = {m.user_id: m.derived_fingerprint() or m.fingerprint for m in members}
        sealed = {
            (team_slug, w["recipient_user_id"]): by_user[w["recipient_user_id"]]
            for w in wraps
            if w["recipient_user_id"] not in skips and w["recipient_user_id"] in by_user
        }
        await self._set_if_seen(pins, sealed, seen)

    @staticmethod
    async def _set_if_seen(pins: Any, sealed: Dict[tuple, str], seen: Dict[tuple, Optional[str]]) -> None:
        """Write automatic pins off the event loop: the file lock may be busy."""
        if not sealed:
            return
        try:
            await asyncio.to_thread(pins.set_if_seen, sealed, seen)
        except OSError as exc:
            logger.warning("team wrap pins not saved: %s", type(exc).__name__)

    async def reshare_instance(
        self,
        team_slug: str,
        grant_id: str,
        instance_id: str,
        required_role: str,
        modules: List[str],
        member_pubkeys: List[TeamMemberKey],
    ) -> Grant:
        """Replace a live grant: revoke it, then share again.

        There is no purge in between: the service reuses the wraps that are
        already stored, so deleting them would only recreate them. A failed
        revoke raises before any new grant is requested, and so does a locked
        memory key: the share is never stopped when no new one can be made.
        """
        self._refuse_changed_keys(team_slug, self.eligible_members(member_pubkeys, required_role))
        if not self.is_unlocked():
            raise MemorySyncLockedError()
        # Shielded: leaving the screen cancels its workers, and a cancel
        # between the revoke and the new share would leave the server unshared.
        return await asyncio.shield(self._revoke_then_share(
            team_slug, grant_id, instance_id, required_role, modules, member_pubkeys,
        ))

    async def _revoke_then_share(
        self,
        team_slug: str,
        grant_id: str,
        instance_id: str,
        required_role: str,
        modules: List[str],
        member_pubkeys: List[TeamMemberKey],
    ) -> Grant:
        await self.revoke_grant(team_slug, grant_id)
        return await self.share_instance(
            team_slug, instance_id, required_role, modules, member_pubkeys
        )

    async def _build_wraps(
        self,
        instance_id: str,
        module_names: List[str],
        eligible_members: List[TeamMemberKey],
        key_material: Any,
    ) -> List[Dict[str, Any]]:
        """Build the wraps array for a grant request.

        For each module, fetches the raw envelope from the server (which
        carries the canonical envelope_id), unwraps the DEK addressed to
        the caller, then re-wraps that DEK to every eligible team member.
        DEK material never leaves this service — only the per-recipient
        sealed-box ciphertext is returned to the caller.

        Args:
            instance_id: Target instance identifier.
            module_names: Module names returned by spec §3.2 (e.g. ``["os", "services"]``).
            eligible_members: Members who should receive wraps.
            key_material: Active key material (has ``.private_key``, ``.public_key``,
                ``.user_id`` attributes).

        Returns:
            List of wrap dicts for the grant POST body.
        """
        wraps: List[Dict[str, Any]] = []

        for module_name in module_names:
            if not module_name:
                continue

            # Fetch the raw (encrypted) envelope from the server. Only a module
            # with no envelope is left out: any other failed read (a rate
            # limit, a server error) is raised, because a grant missing that
            # module's wraps would be refused as insufficient_wraps and read
            # as a member's changed key.
            try:
                raw_env = await self._retrieval_service.get_module_envelope_raw(
                    instance_id, module_name
                )
            except Exception as exc:
                if not _is_missing(exc):
                    raise
                logger.info("No envelope for module %r — skipping", module_name)
                continue

            actual_env_id = raw_env.get("id")
            if not actual_env_id:
                logger.warning(
                    "Server envelope for %r/%r is missing 'id' — skipping",
                    instance_id, module_name,
                )
                continue

            try:
                dek_raw = self._unwrap_dek(raw_env, key_material)
            except Exception as exc:
                logger.warning(
                    "Could not unwrap DEK for %r/%r: %s — skipping",
                    instance_id, module_name, exc
                )
                continue

            # Wrap the DEK for each eligible member
            for member in eligible_members:
                try:
                    member_pk = nacl.public.PublicKey(member.public_key_bytes)
                    sealed = nacl.public.SealedBox(member_pk).encrypt(dek_raw)
                    wraps.append({
                        "recipient_user_id": member.user_id,
                        "envelope_id": actual_env_id,
                        "wrapped_dek": base64.b64encode(sealed).decode(),
                        # Lets the service skip a member who rotated since the
                        # key was read, instead of storing a wrap nobody can open.
                        "recipient_fingerprint": member.derived_fingerprint(),
                    })
                except Exception as exc:
                    logger.warning(
                        "Failed to wrap DEK for member %d: %s — skipping",
                        member.user_id, exc
                    )

        return wraps

    def _unwrap_dek(self, raw_env: Dict[str, Any], key_material: Any) -> bytes:
        """Extract the raw 32-byte DEK from an envelope's dek_wraps.

        Uses PyNaCl SealedBox to unwrap the DEK addressed to the caller.

        Args:
            raw_env: Raw envelope dict from the server (§3.7 shape).
            key_material: Active key material with ``.user_id``,
                ``.private_key``.

        Returns:
            Raw 32-byte AES DEK.

        Raises:
            KeyError: If no self-wrap is found.
            nacl.exceptions.CryptoError: On decryption failure.
        """
        wrapped_b64 = self._self_wrap(raw_env, key_material)
        wrapped_bytes = base64.b64decode(wrapped_b64)
        priv_key = nacl.public.PrivateKey(key_material.private_key)
        box = nacl.public.SealedBox(priv_key)
        dek = box.decrypt(wrapped_bytes)
        return dek

    @staticmethod
    def _self_wrap(raw_env: Dict[str, Any], key_material: Any) -> str:
        """The base64 wrap of the data key addressed to the caller.

        Raises:
            KeyError: If the envelope holds no wrap for the caller.
            ValueError: If the wrap is not text.
        """
        user_id = key_material.user_id

        # §3.7 shape: single wrapped_dek pre-addressed to caller
        if "wrapped_dek" in raw_env:
            wrapped_b64 = raw_env["wrapped_dek"]
        elif "dek_wraps" in raw_env:
            wrapped_b64 = None
            for wrap in raw_env["dek_wraps"]:
                if wrap.get("recipient_user_id") == user_id:
                    wrapped_b64 = wrap["wrapped_dek"]
                    break
            if wrapped_b64 is None:
                raise KeyError(f"No self-wrap found for user_id={user_id}")
        else:
            raise KeyError("Envelope has neither 'wrapped_dek' nor 'dek_wraps'")
        if not isinstance(wrapped_b64, str) or not wrapped_b64:
            raise ValueError("self-wrap is not text")
        return wrapped_b64

    async def revoke_grant(self, team_slug: str, grant_id: str) -> Grant:
        """Soft-revoke a team memory grant.

        Existing wraps are preserved (members can still decrypt) until
        ``purge_grant`` is called.

        Args:
            team_slug: Team slug identifier.
            grant_id: Grant UUID to revoke.

        Returns:
            Updated ``Grant`` with ``status="revoked"`` and ``revoked_at`` set.

        Raises:
            UpsellRequired: If ``memory_team_share`` is not in the plan.
            BackendMaintenance: On 503.
        """
        self._require_feature()
        check_segment(team_slug, "team")
        check_segment(grant_id, "grant")
        self._forget_shared(team_slug)
        try:
            data = await self._api.delete(
                f"/api/v1/teams/{team_slug}/memory/grant/{grant_id}"
            )
        except Exception as exc:
            raise _translate_api_error(exc, team_slug=team_slug) from exc
        return _parse_grant(data)

    async def purge_grant(self, team_slug: str, grant_id: str) -> int:
        """Hard-delete all non-granter DEK wraps for a revoked grant.

        After purge, team members get ``404 access_revoked`` on next read.

        Args:
            team_slug: Team slug identifier.
            grant_id: Grant UUID to purge.

        Returns:
            Number of wraps deleted (``wraps_deleted`` from server response).

        Raises:
            UpsellRequired: If ``memory_team_share`` is not in the plan.
            BackendMaintenance: On 503.
        """
        self._require_feature()
        check_segment(team_slug, "team")
        check_segment(grant_id, "grant")
        self._forget_shared(team_slug)
        try:
            data = await self._api.post(
                f"/api/v1/teams/{team_slug}/memory/grant/{grant_id}/purge",
                json=None,
            )
        except Exception as exc:
            raise _translate_api_error(exc, team_slug=team_slug) from exc
        return int(data.get("wraps_deleted", 0))

    async def grant_coverage(self, team_slug: str, grant_id: str) -> GrantCoverage:
        """Who cannot read the newest snapshots of a live share yet.

        Raises:
            ShareGoneError: The share is gone or no longer live.
            UpsellRequired: If ``memory_team_share`` is not in the plan.
        """
        from servonaut.services.api_client import APIError

        self._require_feature()
        check_segment(team_slug, "team")
        check_segment(grant_id, "grant")
        try:
            data = await self._api.get(f"/api/v1/teams/{team_slug}/memory/grant/{grant_id}/wraps")
        except APIError as exc:
            self._raise_share_error(exc, team_slug)
            raise _translate_api_error(exc, team_slug=team_slug) from exc
        return parse_grant_coverage(data)

    def waiting_key_changes(self, team_slug: str, coverage: GrantCoverage) -> List[KeyChange]:
        """The members of *coverage* whose changed key still needs confirming."""
        waiting: Dict[int, KeyChange] = {}
        pins = self._pins()
        for envelope in coverage.envelopes:
            split = split_recipients(pins, team_slug, envelope.missing)
            waiting.update({c.user_id: c for c in split.changed})
        return list(waiting.values())

    def addable_members(
        self, team_slug: str, coverage: GrantCoverage, modules: Optional[List[str]] = None
    ) -> List[str]:
        """Names of the members a top-up would seal for now, once each.

        They may read the share, hold a key that needs no confirmation (new
        or trusted), and cannot open at least one of its newest snapshots:
        typically a member who set up Memory Sync after the share was made.
        A changed key is not listed here (see :meth:`waiting_key_changes`).
        ``modules`` limits it to the share's modules (None means all).
        """
        pins = self._pins()
        names: Dict[int, str] = {}
        for envelope in coverage.envelopes:
            if modules is not None and envelope.module not in modules:
                continue
            for recipient in split_recipients(pins, team_slug, envelope.missing).sealable:
                names.setdefault(recipient.user_id, display_name(recipient.name, recipient.user_id))
        return list(names.values())

    async def top_up_grant(
        self,
        team_slug: str,
        grant_id: str,
        instance_id: str,
        modules: Optional[List[str]],
    ) -> "TopUpResult":
        """Seal the newest snapshots for the members still missing a wrap.

        Only members whose key is trusted (sealed for or confirmed before) or
        new are sealed for; a member whose key is waiting for confirmation is
        returned in ``waiting`` and left alone. The data key always comes from
        the caller's own envelope of that snapshot, never from the reply.

        Args:
            team_slug: Team slug identifier.
            grant_id: The live share.
            instance_id: The server the share is for.
            modules: The modules the share covers (None means all).

        Raises:
            ShareGoneError: The share is gone or no longer live.
            ServiceBusyError: The service was busy changing the share.
            MemoryBackendError: Memory Sync is locked, or the service answered
                for a different share.
        """
        from servonaut.services.api_client import APIError

        check_segment(instance_id, "server")
        coverage = await self.grant_coverage(team_slug, grant_id)
        if coverage.grant_id != grant_id or coverage.instance_id != instance_id:
            logger.warning("top-up: the coverage reply is not for the requested share")
            raise MemoryBackendError(
                "The service answered for a different share. Nothing was shared."
            )
        pins = self._pins()
        material = self._key_store_provider()
        if material is None:
            raise MemoryBackendError("Unlock Memory Sync first.")
        wraps: List[Dict[str, Any]] = []
        names: Dict[int, str] = {}
        waiting: Dict[int, KeyChange] = {}
        seen: Dict[tuple, Optional[str]] = {}
        for envelope in coverage.envelopes:
            split = split_recipients(pins, team_slug, envelope.missing)
            merge_seen(seen, split.seen)
            waiting.update({c.user_id: c for c in split.changed})
            if not split.sealable or (modules is not None and envelope.module not in modules):
                continue
            own_wrap = await self._own_wrap_of(instance_id, envelope, material)
            if own_wrap is None:
                continue
            try:
                sealed = self._crypto.reseal_dek(
                    own_wrap,
                    private_key=material.private_key,
                    recipient_public_keys=[r.public_key for r in split.sealable],
                )
            except (self._crypto.CryptoError, ValueError, TypeError) as exc:
                logger.debug("top-up: could not seal a snapshot (%s)", type(exc).__name__)
                continue
            for recipient, wrapped in zip(split.sealable, sealed):
                if wrapped is None:
                    continue
                names[recipient.user_id] = display_name(recipient.name, recipient.user_id)
                wraps.append({
                    "recipient_user_id": recipient.user_id,
                    "envelope_id": envelope.envelope_id,
                    "wrapped_dek": wrapped,
                    "recipient_fingerprint": recipient.fingerprint,
                })
        stored: List[Dict[str, Any]] = []
        skipped: Dict[int, str] = {}
        if wraps:
            try:
                response = await post_grant_wraps(self._api, team_slug, grant_id, wraps)
            except APIError as exc:
                self._raise_share_error(exc, team_slug)
                raise
            ack = acknowledge_wraps(wraps, response)
            stored, skipped = list(ack.stored), ack.skipped
            pins = self._pins()
            if pins is not None:
                await self._set_if_seen(pins, pins_of(team_slug, stored), seen)
        stored_ids = {w["recipient_user_id"] for w in stored}
        not_stored = [uid for uid in names if uid not in stored_ids]
        return TopUpResult(
            sealed_names=tuple(n for uid, n in names.items() if uid in stored_ids),
            waiting=tuple(waiting.values()),
            skipped_names=tuple(names[uid] for uid in not_stored),
            skipped_reasons=tuple(skipped.get(uid, UNCONFIRMED) for uid in not_stored),
        )

    async def _own_wrap_of(self, instance_id: str, envelope: Any, material: Any) -> Optional[str]:
        """The caller's own wrap of *envelope*'s data key, or None to skip it.

        Fetched from the caller's own latest envelope of that module and only
        used when it is the very snapshot the coverage names: what the
        coverage reply carries is not trusted as a source of data keys.
        """
        try:
            raw = await self._retrieval_service.get_module_envelope_raw(
                instance_id, envelope.module
            )
        except Exception as exc:  # noqa: BLE001 — one snapshot never stops the others
            logger.debug("top-up: own envelope not fetched (%s)", type(exc).__name__)
            return None
        if not isinstance(raw, dict) or raw.get("id") != envelope.envelope_id:
            logger.debug("top-up: a snapshot is not the caller's latest; skipped")
            return None
        try:
            return self._self_wrap(raw, material)
        except (KeyError, TypeError, ValueError):
            logger.debug("top-up: no own wrap for a snapshot; skipped")
            return None

    @staticmethod
    def _raise_share_error(exc: Any, team_slug: str) -> None:
        """Raise the typed error for a 404 or 409 answer; return for anything else."""
        if exc.status == 404 or (exc.status == 409 and exc.code == "grant_not_live"):
            raise ShareGoneError() from exc
        if exc.status == 409 and exc.code == "conflict_retry":
            raise ServiceBusyError() from exc

    async def post_grant_wraps(
        self,
        team_slug: str,
        grant_id: str,
        wraps: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """Post catch-up wraps for members of a live grant.

        Each wrap is ``{recipient_user_id, envelope_id, wrapped_dek,
        recipient_fingerprint}``; the fingerprint makes the service skip a
        member whose key changed since it was read.

        Raises:
            APIError: Unchanged, so callers can tell a revoked grant (409),
                a missing one (404) and a rate limit (429) apart.
        """
        return await post_grant_wraps(self._api, team_slug, grant_id, wraps)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_FINGERPRINT = re.compile(r"[0-9a-f]{64}")


#: Most copies of one module read per team: the service's own limit, kept
#: here too in case an answer holds more.
MAX_TEAM_COPIES = 20

#: Error codes a 404 carries when no route matched (an older service).
_ROUTER_404_CODES = frozenset({"unknown", "not_found", "route_not_found"})


def _is_router_404(exc: Any) -> bool:
    """Whether a 404 says the route does not exist, rather than answering for it.

    An older service has no copies route: its router answers 404 with no
    error envelope (code ``unknown``) or a generic ``not_found`` saying no
    route matched. A 404 with any other code is the route's own answer.
    """
    code = str(getattr(exc, "code", "") or "")
    message = str(getattr(exc, "message", "") or "").lower()
    if code == "unknown":
        return True
    return code in _ROUTER_404_CODES and "no route" in message


def _is_missing(exc: BaseException) -> bool:
    """Whether *exc* says there is nothing stored there (a 404), as opposed to a failure."""
    from servonaut.services.api_client import APIError
    from servonaut.services.memory.interfaces import MemoryNotFound

    return isinstance(exc, MemoryNotFound) or (isinstance(exc, APIError) and exc.status == 404)


def _optional_str(value: Any) -> Optional[str]:
    return value if isinstance(value, str) and value else None


def _parse_member_key(item: Any) -> Optional[TeamMemberKey]:
    """One directory row, or None when it cannot describe a member's key.

    A row that lacks a key or a well-formed fingerprint is dropped on its own,
    so one bad row never costs the others; a fingerprint that is well formed
    but not the key's own is kept and refused later as an unusable key.
    """
    if not isinstance(item, dict):
        return None
    user_id, key_b64, claimed = item.get("user_id"), item.get("public_key_b64"), item.get("fingerprint")
    if not isinstance(user_id, int) or isinstance(user_id, bool):
        return None
    if not isinstance(key_b64, str) or not key_b64 or optional_fingerprint(claimed) is None:
        return None
    role = item.get("role")
    if not isinstance(role, str):
        return None
    return TeamMemberKey(
        user_id=user_id,
        fingerprint=claimed,
        public_key_b64=key_b64,
        role=role,
        name=str(item.get("name") or ""),
        key_changed=bool(item.get("key_changed", False)),
        previous_fingerprint=optional_fingerprint(item.get("previous_fingerprint")),
        key_rotated_at=_optional_str(item.get("key_rotated_at")),
    )


def _parse_grant(data: Dict[str, Any]) -> Grant:
    """Parse a raw server grant dict into a ``Grant`` dataclass."""
    revoked_raw = data.get("revoked_at")
    return Grant(
        id=data["id"],
        instance_id=data["instance_id"],
        required_role=data["required_role"],
        modules=data.get("modules"),
        status=data.get("status", "active"),
        granted_by_user_id=int(data.get("granted_by_user_id", 0)),
        created_at=datetime.fromisoformat(data["created_at"].replace("Z", "+00:00")),
        revoked_at=(
            datetime.fromisoformat(revoked_raw.replace("Z", "+00:00"))
            if revoked_raw
            else None
        ),
        pending_recipients=[
            dict(p) for p in data.get("pending_recipients") or [] if isinstance(p, dict)
        ],
    )


def _translate_api_error(
    exc: Exception,
    team_slug: str = "",
    instance_id: str = "",
) -> Exception:
    """Translate an ``APIError`` into a typed domain exception."""
    from servonaut.services.api_client import (
        APIError,
        ForbiddenEntitlementError,
        FeatureNotAvailableError,
        FeatureDisabledError,
        ValidationFailedError,
        InsufficientWrapsError as APIInsufficientWrapsError,
        GrantExistsError,
    )

    if not isinstance(exc, APIError):
        return exc

    if isinstance(exc, ForbiddenEntitlementError):
        return UpsellRequired("memory_team_share")
    if isinstance(exc, FeatureNotAvailableError):
        return BetaWaitlist()
    if isinstance(exc, FeatureDisabledError):
        return BackendMaintenance()
    if isinstance(exc, ValidationFailedError):
        errors = []
        if exc.details:
            errors = exc.details.get("errors", [])
        return ValidationFailed(errors)
    if isinstance(exc, APIInsufficientWrapsError):
        missing_raw = exc.missing  # list of {envelope_id, recipient_user_id}
        missing = [
            MissingWrap(
                envelope_id=m["envelope_id"],
                recipient_user_id=int(m["recipient_user_id"]),
            )
            for m in missing_raw
        ]
        return InsufficientWrapsError(missing)
    if isinstance(exc, GrantExistsError):
        return GrantAlreadyExistsError(team_slug=team_slug, instance_id=instance_id)
    return exc


async def post_grant_wraps(
    api: "APIClient",
    team_slug: str,
    grant_id: str,
    wraps: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """POST the catch-up wraps of one grant (shared by the sync path)."""
    return await api.post(
        f"/api/v1/teams/{team_slug}/memory/grant/{grant_id}/wraps",
        json={"wraps": wraps},
    )
