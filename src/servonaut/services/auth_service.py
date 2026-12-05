"""Authentication service for servonaut.dev API."""
from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import logging
import os
import tempfile
import time
from dataclasses import dataclass, field, asdict, fields as dataclass_fields
from pathlib import Path
from typing import AsyncIterator, Callable, Dict, List, Optional, Set

from servonaut.services.client_identity import (
    client_request_headers,
    get_client_identity,
    response_is_update_required,
)
from servonaut.services.version_policy import (
    VersionPolicy,
    load_cached_version_policy,
    save_cached_version_policy,
)
from servonaut.utils.endpoints import API_URL_ENV, EndpointOverrideError, endpoint_or_default
from servonaut.utils.platform_utils import describe_platform

from .plan_coverage import PlanCoverage
from .interfaces import AuthServiceInterface
from .relay_lock import try_lock_exclusive, unlock

logger = logging.getLogger(__name__)

try:
    import httpx
    HAS_HTTPX = True
except ImportError:
    httpx = None  # type: ignore[assignment]
    HAS_HTTPX = False

AUTH_FILE = Path.home() / '.servonaut' / 'auth.json'
_DEFAULT_API_BASE = "https://api.servonaut.dev"
CLIENT_ID = "servonaut-cli"
# The Servonaut clients that sign in with the device flow; the sign-in review
# page names the one asking.
CLIENT_KINDS = ("cli", "tui", "desktop")


def _api_base() -> str:
    """Return the API base URL, honouring a valid ``SERVONAUT_API_URL``.

    Read at call time so secrets loaded after import are picked up.

    Raises:
        EndpointOverrideError: ``SERVONAUT_API_URL`` is set to a URL that is
            not https (or http to a loopback host). Every request URL is built
            from this value first, so the refusal happens before a token or
            credential is sent, and never falls back to production.
    """
    return endpoint_or_default(API_URL_ENV, _DEFAULT_API_BASE)


def _device_flow_headers(client_kind: str) -> Dict[str, str]:
    """Headers a device-flow request carries, e.g. ``servonaut-tui/2.28.0 (macOS 15)``."""
    header_kind = "desktop" if client_kind == "desktop" else "cli"
    identity = get_client_identity(kind=header_kind)
    return client_request_headers(
        kind=header_kind,
        user_agent=f"servonaut-{client_kind}/{identity.version} ({describe_platform()})",
    )


def _check_client_kind(client_kind: str) -> None:
    if client_kind not in CLIENT_KINDS:
        raise ValueError(f"Unknown client kind {client_kind!r}: expected one of {CLIENT_KINDS}.")


# Seconds allowed for one whole ``/api/oauth/refresh`` round-trip (enforced
# with ``asyncio.wait_for``; httpx's own timeout applies per phase).
_REFRESH_HTTP_TIMEOUT_SECONDS = 30
# A pair adopted from auth.json is used as it is only while its access token
# has more than this left; otherwise its refresh token is exchanged first.
_ADOPTED_ACCESS_TOKEN_MARGIN_SECONDS = 60
# How long a refresh waits for another process to finish its own. Longer
# than one round-trip, so a live holder that is mid-request completes first.
# On expiry the refresh re-reads auth.json and gives up for now (transient)
# rather than present a refresh token the holder may be rotating.
_REFRESH_LOCK_WAIT_SECONDS = _REFRESH_HTTP_TIMEOUT_SECONDS + 5
_REFRESH_LOCK_POLL_SECONDS = 0.05
# Statuses on which the refresh endpoint can carry the API's own OAuth
# error. The API answers a revoked, expired or unknown refresh token with
# ``400 {"error": "invalid_grant", ...}`` (RFC 6749 section 5.2).
_OAUTH_ERROR_STATUSES = frozenset({400, 401, 403})
_REVOKED_GRANT_CODE = "invalid_grant"
# The fields that make up the token pair. A cache save never writes them
# over a pair another process stored (see AuthService._save_token).
_CREDENTIAL_FIELDS = ("access_token", "refresh_token", "expires_at")

ENTITLEMENT_TTL = 3600  # 1 hour cache
# Stale-while-revalidate window for the per-team
# ``GET /api/v1/teams/{slug}/secrets-config`` response. Deliberately
# the same as ``ENTITLEMENT_TTL``: one timer
# rather than two unrelated TTL knobs for state that admins rotate
# at the same human cadence (team-settings UI updates both).
SECRETS_CACHE_TTL = 3600

# Maximum size of a wire-shaped secrets-config payload we'll persist
# to disk. The legitimate payload is ``{provider, config:{project_id,
# token_env_var}, updated_at}`` — well under 1 KB. 16 KB gives plenty
# of slack for future optional fields without permitting a buggy /
# malicious server to dump a 100 MB blob into ``auth.json`` and fill
# the user's disk. Measured as the JSON-encoded size so it bounds
# what actually lands on disk, not the in-memory dict (which Python
# inflates with overhead).
SECRETS_PAYLOAD_MAX_BYTES = 16 * 1024

# TTL for the cached team list (``/api/v1/teams``). Matches the
# entitlement + secrets-config TTL so all three "cheap admin
# metadata" caches share the same staleness window — one mental
# model for operators ("data is at most an hour out of date").
# It is acceptable that newly-accepted team invites take up to an hour to
# appear in ``active_team_slug()`` bootstrap, since the alternative
# (no cache, list_teams per CLI invocation) is wasteful and a user
# in that exact race can sign in again with ``servonaut login`` (a new
# session starts with an empty team cache) to skip the wait.
TEAMS_CACHE_TTL = 3600


@dataclass
class AuthToken:
    """Stored authentication token."""
    access_token: str
    refresh_token: str
    expires_at: float  # unix timestamp
    plan: str = "free"
    email: str = ""
    entitlements: Dict = field(default_factory=dict)
    entitlements_fetched_at: float = 0
    user_id: Optional[int] = None
    # Premium-AI fields (additive — defaulted so v1 tokens load via dataclass
    # defaults; surplus keys on disk are dropped defensively in _load_token to
    # protect against forward-compat skew when a user downgrades their CLI).
    premium_ai_was_active: bool = False  # transition detection (Risk §5)
    allow_dangerous_ai_tools: bool = False  # F4 cache from entitlements
    last_used_provider: str = ""  # T4.5 lapse fallback ranking
    settings_last_visited_at: float = 0.0  # T4.5 paying-twice banner gating
    # Secrets-management cache. Persisted as a raw
    # dict so it round-trips through ``json.dump`` without bespoke
    # serialisation; consumers wrap it in
    # :class:`servonaut.config.schema.SecretsConfig` via
    # ``AuthService.cached_secrets_config()``. ``secrets_fetched_at`` is
    # the unix timestamp of the last successful fetch; 0 means "never
    # fetched" and triggers a cold load on first need.
    secrets_config: Dict = field(default_factory=dict)
    secrets_fetched_at: float = 0.0
    # Personal (user-scope) secrets-management cache. Same wire shape and
    # semantics as ``secrets_config`` but sourced from
    # ``GET /api/v1/me/secrets-config`` instead of the per-team route.
    # Kept in a SEPARATE pair of fields so the two caches are fully
    # isolated: a personal-scope 402/403 must never clear the team cache
    # and vice versa (the precedence layer picks the winner —
    # ``AuthService.cached_secrets_config``). ``user_secrets_fetched_at``
    # of 0 means "never fetched".
    user_secrets_config: Dict = field(default_factory=dict)
    user_secrets_fetched_at: float = 0.0
    # Cached list of teams the user belongs to. Populated by
    # :meth:`AuthService.list_teams` on first call; subsequent calls
    # within :data:`TEAMS_CACHE_TTL` skip the network. Stored as a
    # raw list of dicts so it round-trips through ``json.dump``
    # without bespoke serialisation; consumers read the same shape
    # they'd get from a fresh ``/api/v1/teams`` fetch.
    teams_cached: List = field(default_factory=list)
    teams_fetched_at: float = 0.0

    @property
    def is_expired(self) -> bool:
        """True iff the access_token's local TTL has elapsed.

        Informational only — never use it to decide whether the user is
        "logged in" (the 1-hour access TTL is meant to be healed by the
        refresh token + 401-retry, not surfaced as a logout). See
        :pyattr:`AuthService.is_authenticated`.
        """
        return time.time() >= self.expires_at

    @property
    def is_authenticated(self) -> bool:
        """Have we got credentials to talk to the server?

        Local clock expiry of the access_token is intentionally ignored
        — :class:`AuthService` lets the server be the source of truth
        via the 401-retry-refresh path. As long as a refresh_token is
        on hand, the session is alive until the server says otherwise.
        """
        return bool(self.access_token) and bool(self.refresh_token)


def _oauth_error_code(response: "httpx.Response") -> str:
    """Return the OAuth ``error`` code of a JSON error body, or ``""``.

    Accepts the RFC 6749 string form (``{"error": "invalid_grant"}``) and
    the API's nested form (``{"error": {"code": "invalid_grant"}}``). An
    HTML page, a non-JSON body or any other shape yields ``""``.
    """
    try:
        body = response.json()
    except Exception:
        return ""
    if not isinstance(body, dict):
        return ""
    error = body.get("error")
    if isinstance(error, dict):
        error = error.get("code")
    return error if isinstance(error, str) else ""


def _is_revoked_grant(response: "httpx.Response") -> bool:
    """Whether a failed refresh is the API saying the refresh token is dead.

    Only the API's own ``invalid_grant`` error counts. A 401 or 403 from
    something in front of the API (a WAF or CDN blocking the client IP
    answers with an HTML page) says nothing about the session, so it is
    transient like a 429 or a 5xx.
    """
    return (
        response.status_code in _OAUTH_ERROR_STATUSES
        and _oauth_error_code(response) == _REVOKED_GRANT_CODE
    )


def _token_digest(token: str) -> bytes:
    """A fingerprint of *token* that can be kept without keeping the token."""
    return hashlib.sha256(token.encode("utf-8")).digest()


def _refresh_lock_path() -> Path:
    """The OS lock file beside ``auth.json`` that serialises refreshes."""
    return AUTH_FILE.with_name(AUTH_FILE.name + ".lock")


def _open_refresh_lock() -> Optional[int]:
    """Open (creating, mode 0600) the refresh lock file, or None if impossible."""
    path = _refresh_lock_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        return os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    except OSError as e:
        logger.warning(
            "Refresh lock %s is unavailable (%s); continuing without it",
            path, e,
        )
        return None


async def _wait_for_refresh_lock(fd: int) -> bool:
    """Poll for the refresh lock without blocking the event loop."""
    deadline = time.monotonic() + _REFRESH_LOCK_WAIT_SECONDS
    while not try_lock_exclusive(fd):
        if time.monotonic() >= deadline:
            logger.warning(
                "Another process held the token refresh lock for over %ss",
                _REFRESH_LOCK_WAIT_SECONDS,
            )
            return False
        await asyncio.sleep(_REFRESH_LOCK_POLL_SECONDS)
    return True


@contextlib.asynccontextmanager
async def _cross_process_refresh_lock() -> AsyncIterator[bool]:
    """Hold the OS lock beside ``auth.json`` while the token pair changes.

    The TUI and a background relay listener share ``auth.json`` and its
    single-use refresh token. Unserialised, both can present the same
    token at once, and the loser's ``invalid_grant`` looks like a revoked
    session. The OS drops the lock if its holder dies, and on cancellation
    it is released here.

    Yields True when the wait timed out because another holder kept the
    lock: the caller must then not change the pair. When the lock file
    cannot be opened at all, it yields False and the caller proceeds
    unserialised; the re-reads of ``auth.json`` remain as guards.
    """
    fd = _open_refresh_lock()
    held = False
    try:
        if fd is not None:
            held = await _wait_for_refresh_lock(fd)
        yield fd is not None and not held
    finally:
        if fd is not None:
            if held:
                unlock(fd)
            os.close(fd)


class AuthService(AuthServiceInterface):
    """Manages OAuth2 device flow and token lifecycle."""

    def __init__(self) -> None:
        self._token: Optional[AuthToken] = None
        # asyncio.Lock can only be created inside an event loop; lazy-init
        # in _get_refresh_lock so __init__ stays sync-safe.
        self._refresh_lock: Optional[asyncio.Lock] = None
        # Sticky flag set when the API tells us the refresh_token is
        # revoked/expired (its ``invalid_grant`` error on /oauth/refresh).
        # Cleared on a successful login or refresh. Transient failures
        # (429/5xx, a WAF's HTML 403) MUST NOT set this — they'd nuke the
        # session over a passing blip. See _is_revoked_grant.
        self._refresh_grant_revoked: bool = False
        # SHA-256 of the refresh_token the API last refused, so it is not
        # presented again (every 401 of a fleet-wide loop would).
        self._refused_refresh_digest: Optional[bytes] = None
        # The refresh_token this process last read from or wrote to
        # auth.json. A cache save compares it with the stored one to tell
        # whether another process changed the pair meanwhile.
        self._persisted_refresh_token: Optional[str] = None
        # Refresh exchanges still running. Each runs in its own task, so a
        # caller cancelled mid-request does not drop the pair the server
        # has already rotated to (see refresh_token).
        self._refresh_tasks: Set[asyncio.Task] = set()
        # The subset that has started sending its request: those keep running
        # when their caller is cancelled.
        self._sending_refreshes: Set[asyncio.Task] = set()
        # Called once when the API refuses this process's sign-in for good.
        self._sign_in_ended_listeners: List[Callable[[], None]] = []
        # Optional callback notified when team memberships finish loading.
        self.on_teams_updated: Optional[Callable[[], None]] = None
        # Size, mtime and inode of auth.json when it was last checked after a
        # refused sign-in, so a new sign-in is noticed without re-reading the
        # file on every is_authenticated check.
        self._ended_file_signature: Optional[tuple] = None
        self._load_token()

    def _get_refresh_lock(self) -> asyncio.Lock:
        """Return the per-process refresh lock, creating it lazily.

        ``asyncio.Lock()`` binds to the current event loop, so we
        cannot allocate it in ``__init__`` (often called from sync
        code before any loop exists).
        """
        if self._refresh_lock is None:
            self._refresh_lock = asyncio.Lock()
        return self._refresh_lock

    @property
    def is_authenticated(self) -> bool:
        if self._refresh_grant_revoked and not self._adopt_new_sign_in():
            return False
        return self._token is not None and self._token.is_authenticated

    @property
    def sign_in_ended(self) -> bool:
        """Whether the API refused this sign-in for good (the user must sign in again)."""
        return self._refresh_grant_revoked and not self._adopt_new_sign_in()

    def add_sign_in_ended_listener(self, listener: Callable[[], None]) -> None:
        """Call *listener* when the API refuses this process's sign-in for good."""
        self._sign_in_ended_listeners.append(listener)

    def _announce_sign_in_ended(self) -> None:
        for listener in list(self._sign_in_ended_listeners):
            try:
                listener()
            except Exception:  # noqa: BLE001 - a listener must not break the refresh path
                logger.debug("A sign-in-ended listener failed", exc_info=True)

    def _adopt_new_sign_in(self) -> bool:
        """After a refused sign-in, take over one that any process stored since.

        A long-running MCP server or relay then works again once the user
        signs in elsewhere, without a restart. auth.json is read only when
        its size, modification time or inode changed, so the frequent
        is_authenticated checks stay cheap.
        """
        try:
            info = AUTH_FILE.stat()
        except OSError:
            self._ended_file_signature = None
            return False
        signature = (info.st_size, info.st_mtime_ns, info.st_ino)
        if signature == self._ended_file_signature:
            return False
        self._ended_file_signature = signature
        stored = self._load_token_from_disk_silent()
        if stored is None or not stored.is_authenticated:
            return False
        if _token_digest(stored.refresh_token) == self._refused_refresh_digest:
            return False
        self._token = stored
        self._persisted_refresh_token = stored.refresh_token
        self._refresh_grant_revoked = False
        self._refused_refresh_digest = None
        self._ended_file_signature = None
        logger.info("Using a new sign-in stored by another Servonaut process")
        return True

    @property
    def plan(self) -> str:
        if not self.is_authenticated:
            return "free"
        return self._token.plan

    @property
    def access_token(self) -> Optional[str]:
        # Once the server has told us the refresh_token is dead, no point
        # leaking the (also-dead) access_token to API callers — they'd
        # just hit 401 → trigger another refresh attempt → fail again.
        if self._refresh_grant_revoked and not self._adopt_new_sign_in():
            return None
        if self._token and self._token.access_token:
            return self._token.access_token
        return None

    @property
    def account_email(self) -> str:
        """The signed-in account's e-mail address, or "" when signed out or unknown."""
        if not self.is_authenticated or not self._token:
            return ""
        return self._token.email or ""

    @property
    def user_id(self) -> Optional[int]:
        """Return the authenticated user's numeric ID, or None if not logged in.

        Used by memory crypto to populate recipient_user_id in DEK wraps.
        Populated from the entitlements payload on first login; falls back to
        a /api/v1/me round-trip if the cached token pre-dates this field.
        """
        if not self.is_authenticated:
            return None
        if self._token and self._token.user_id is not None:
            return self._token.user_id
        return None

    async def fetch_user_id(self) -> Optional[int]:
        """Fetch and cache the user_id.

        Tries two sources, since staging's /api/oauth/token doesn't include
        user_id in the response and /api/v1/me 404s on staging:

        1. ``GET /api/v1/me`` (preferred — explicit endpoint, but absent
           on staging at time of writing).
        2. ``GET /api/cli/mercure-token`` — the Mercure JWT's ``subscribe``
           claim is scoped to ``/cli/{user_id}/commands``; the user_id is
           encoded in the topic path. This endpoint is guaranteed to exist
           because the relay listener already depends on it.
        """
        if not self.is_authenticated or not HAS_HTTPX:
            return None
        if self._token and self._token.user_id is not None:
            return self._token.user_id
        headers = {
            **client_request_headers(),
            "Authorization": f"Bearer {self._token.access_token}",
        }
        try:
            async with httpx.AsyncClient(timeout=30) as client:
                response = await client.get(
                    f"{_api_base()}/api/v1/me", headers=headers,
                )
                if response.status_code == 200:
                    data = response.json()
                    uid = data.get("id") or data.get("user_id")
                    if uid is not None:
                        self._token.user_id = int(uid)
                        self._save_token()
                        return self._token.user_id
                else:
                    logger.info(
                        "fetch_user_id: /api/v1/me returned %s; trying mercure-token fallback",
                        response.status_code,
                    )
                # Fallback: decode user_id from the Mercure JWT topic claim.
                uid = await self._user_id_from_mercure_jwt(client, headers)
                if uid is not None:
                    self._token.user_id = uid
                    self._save_token()
                    return uid
                return None
        except Exception as e:
            logger.warning("fetch_user_id error: %s", e)
            return None

    async def _user_id_from_mercure_jwt(
        self, client: "httpx.AsyncClient", headers: dict
    ) -> Optional[int]:
        """Decode the user_id from /api/cli/mercure-token's JWT subscribe claim.

        The Mercure JWT is scoped to ``/cli/{user_id}/commands`` server-side,
        so the user_id is provable from the token without an extra endpoint.
        """
        try:
            r = await client.get(
                f"{_api_base()}/api/cli/mercure-token", headers=headers,
            )
            if r.status_code != 200:
                logger.warning(
                    "fetch_user_id: mercure-token returned %s", r.status_code
                )
                return None
            token = r.json().get("token")
            if not isinstance(token, str) or token.count(".") != 2:
                logger.warning("fetch_user_id: mercure-token payload invalid")
                return None
            import base64
            import json as _json
            import re
            payload_b64 = token.split(".")[1]
            padding = "=" * (-len(payload_b64) % 4)
            claims = _json.loads(base64.urlsafe_b64decode(payload_b64 + padding))
            for topic in claims.get("mercure", {}).get("subscribe", []):
                m = re.match(r"^/cli/(\d+)/", str(topic))
                if m:
                    return int(m.group(1))
            logger.warning(
                "fetch_user_id: no /cli/{id}/ topic in mercure subscribe claim"
            )
            return None
        except Exception as exc:
            logger.warning("fetch_user_id mercure fallback error: %s", exc)
            return None

    async def active_team_slug(self) -> Optional[str]:
        """Return the slug of the team this CLI session operates against.

        Resolution order:

        1. **Cached team_slug** — if the secrets-config response
           body carried ``team_slug`` (additive server change
           coming alongside the post-deploy BLOCKER fix), the
           cache already knows which team it described. Cheapest
           path: no network call, no list_teams round-trip.

        2. **Bootstrap from team list** — first time we ask, or
           whenever the cache is cold, fall back to
           :meth:`list_teams` and pick the team whose role is
           ``owner``. If no owner team, take the first team in
           the response (servers return them in a deterministic
           order). Returns ``None`` if the user is in zero teams.

        The model is intentionally state-less on disk: the cached
        :class:`SecretsConfig` carries the slug implicitly, so a
        future "switch team" command can rebind without editing
        ``config.json``. Membership revocation (user removed from
        their cached team) surfaces as 403/404 on the next fetch,
        which clears the cache, which re-bootstraps from
        :meth:`list_teams` — graceful degrade with no UI
        intervention required.

        Returns:
            Slug string, or ``None`` when the user has no team
            membership or is unauthenticated.
        """
        if not self.is_authenticated:
            return None
        # Cached path — preferred.
        if self._token and isinstance(self._token.secrets_config, dict):
            slug = self._token.secrets_config.get("team_slug")
            if isinstance(slug, str) and slug:
                return slug
        # Cold bootstrap — list teams, pick owner-role first, else first.
        teams = await self.list_teams()
        if not teams:
            return None
        for team in teams:
            if isinstance(team, dict) and team.get("role") == "owner":
                slug = team.get("slug")
                if isinstance(slug, str) and slug:
                    return slug
        # No owner role — fall back to the first team's slug.
        first = teams[0]
        if isinstance(first, dict):
            slug = first.get("slug")
            if isinstance(slug, str) and slug:
                return slug
        return None

    @property
    def entitlements_fetched_at(self) -> float:
        """When the plan was last read from the server (epoch seconds; 0 when never)."""
        if self._token is None:
            return 0.0
        return float(self._token.entitlements_fetched_at or 0.0)

    @property
    def cached_teams(self) -> List[dict]:
        """Return currently cached team dicts when authenticated, without network."""
        if not self.is_authenticated or self._token is None:
            return []
        return [
            dict(t) if isinstance(t, dict) else t
            for t in (self._token.teams_cached or [])
        ]

    async def list_teams(self, *, force_refresh: bool = False) -> List[dict]:
        """The user's teams; ``[]`` also when they could not be read.

        See :meth:`list_teams_or_none` for a caller that must tell "no teams"
        from "could not read them".
        """
        teams = await self.list_teams_or_none(force_refresh=force_refresh)
        return teams if teams is not None else []

    async def list_teams_or_none(self, *, force_refresh: bool = False) -> Optional[List[dict]]:
        """Return the current user's teams as
        ``[{"slug": ..., "name": ..., "role": ...}]``.

        Cached on :class:`AuthToken` with :data:`TEAMS_CACHE_TTL`
        (matches entitlements + secrets-config — one mental model
        for "cheap admin metadata"). Subsequent calls within the TTL
        skip the network round-trip.

        Args:
            force_refresh: Bypass the cache and re-fetch. Callers that
                know the team list just changed (for example after
                accepting an invite) pass it; no CLI command exposes it.

        Cache invalidation:
            - Explicit ``force_refresh=True``.
            - Cold start (``teams_fetched_at == 0``).
            - Past the TTL window.
            - On logout (the whole token is dropped).

        Edge case:
            A user accepting a new team invite won't see the new team
            in ``active_team_slug()`` bootstrap until the cache expires.
            Acceptable for the MVP — same staleness as entitlements,
            and the explicit refresh path bypasses it.

        Returns ``None`` when the list could not be read (network error, a
        refused token, an unexpected status, a body that is not JSON), and
        ``[]`` for a signed-out user, who has no teams.
        """
        if not self.is_authenticated or not HAS_HTTPX:
            return []

        now = time.time()
        if (
            not force_refresh
            and self._token is not None
            and self._token.teams_fetched_at > 0
            and (now - self._token.teams_fetched_at) < TEAMS_CACHE_TTL
        ):
            # Return a defensive copy so the caller mutating their
            # snapshot can't poison the cache.
            return [dict(t) if isinstance(t, dict) else t
                    for t in self._token.teams_cached]
        return await self._fetch_teams(retry_after_refresh=True)

    async def _fetch_teams(self, *, retry_after_refresh: bool) -> Optional[List[dict]]:
        """Fetch and cache the team list; on a 401, refresh and retry at most once.

        A failure is never cached and returns ``None``: the next call asks again.
        """
        if not self.is_authenticated or not HAS_HTTPX:
            return []
        token = self._token
        if token is None:
            return []
        try:
            async with httpx.AsyncClient(timeout=30) as client:
                response = await client.get(
                    f"{_api_base()}/api/v1/teams",
                    headers={
                        **client_request_headers(),
                        "Authorization": f"Bearer {token.access_token}",
                    },
                )
        except Exception as e:
            logger.warning("list_teams error: %s", e)
            return None
        if response_is_update_required(response):
            from servonaut.services.api_client import ClientUpdateRequiredError

            headers_dict = {
                str(k).lower(): str(v) for k, v in getattr(response, "headers", {}).items()
            }
            details = None
            raw_message = ""
            try:
                body = response.json()
            except Exception:
                body = None
            if isinstance(body, dict):
                err_obj = body.get("error")
                if isinstance(err_obj, dict):
                    raw_message = str(err_obj.get("message") or "")
                    if isinstance(err_obj.get("details"), dict):
                        details = err_obj["details"]
                elif isinstance(err_obj, str):
                    raw_message = str(body.get("message") or "")
                    details = {
                        k: v for k, v in body.items() if k not in ("error", "message")
                    } or None
            err = ClientUpdateRequiredError(
                code="client_update_required",
                message=raw_message,
                status=response.status_code,
                details=details,
                response_headers=headers_dict,
            )
            logger.warning("list_teams refused (426): %s", err.message)
            raise err
        if response.status_code == 401:
            if retry_after_refresh and await self.refresh_token():
                return await self._fetch_teams(retry_after_refresh=False)
            logger.warning("list_teams: the access token was refused (401)")
            return None
        if response.status_code != 200:
            logger.warning("list_teams: unexpected status %s", response.status_code)
            return None
        try:
            data = response.json()
        except ValueError as e:
            logger.warning("list_teams error: %s", e)
            return None
        if isinstance(data, dict) and "teams" in data:
            data = data["teams"]
        if not isinstance(data, list):
            # An answer that is not a team list is a failure, never "no teams".
            logger.warning("list_teams: unexpected answer shape (%s)", type(data).__name__)
            return None
        teams = data
        result = [dict(t) if isinstance(t, dict) else t for t in teams]
        if self._token is not token:
            return result
        # Persist to cache + disk so re-loads across a
        # restart still see the cached list within the TTL.
        token.teams_cached = list(teams)
        token.teams_fetched_at = time.time()
        self._save_token()
        on_teams = getattr(self, "on_teams_updated", None)
        if callable(on_teams):
            try:
                on_teams()
            except Exception as exc:  # noqa: BLE001 — listener failure must not abort list_teams
                logger.debug("on_teams_updated listener failed: %s", type(exc).__name__)
        return result

    # Plan → feature mapping (fallback when /api/entitlements is unavailable)
    _PLAN_FEATURES: dict = {
        "solo": {
            "config_sync": True,
            "premium_ai": True,
            "gcp_provider": False,
            "azure_provider": False,
            "team_workspaces": False,
            "memory_sync": True,
            "memory_drift": True,
            "memory_digest": True,
            "memory_team_share": False,
            "memory_ai_summary": False,
            "memory_compliance_export": False,
            # Secrets management (tier gating: Solo+).
            # LocalProvider available to Solo + Teams; team-shared
            # secrets are Teams-only.
            "secrets_management": True,
            "secrets_team_shared": False,
            "personal_vault": True,
            "team_vault": False,
            "ssh_ca": False,
            # Proactive monitoring (findings) is included on Solo+.
            "proactive_monitoring": True,
        },
        "teams": {
            "config_sync": True,
            "premium_ai": True,
            "gcp_provider": True,
            "azure_provider": True,
            "team_workspaces": True,
            "memory_sync": True,
            "memory_drift": True,
            "memory_digest": True,
            "memory_team_share": True,
            "memory_ai_summary": True,
            "memory_compliance_export": True,
            "secrets_management": True,
            "secrets_team_shared": True,
            "personal_vault": True,
            "team_vault": True,
            "ssh_ca": True,
            "proactive_monitoring": True,
        },
    }

    def get_plan_features(self) -> dict:
        """Return features for the current plan.

        Resolution order is plan fallback → legacy nested flags → current flat
        flags → account-specific custom limits. Later values win, while missing
        keys retain the earlier fallback. This also handles hybrid payloads
        during backend migrations.

        Backend payload shapes supported:
        - Nested ``{"features": {...}}`` (legacy)
        - Flat ``{"memory_sync": 1, "memory_envelope_soft_cap": 50000, ...}``
          (current staging) — numeric quotas are ignored, only bool/0/1 keys
          are treated as feature flags.
        - Account-specific boolean overrides under ``{"custom_limits": {...}}``.
          These are applied last so an explicit override wins over plan and
          regular entitlement values.

        Without the merge, a flat backend payload that omits ``config_sync``
        would silently strip it from a Solo user's feature set.
        """
        plan = self._token.plan if self._token else "free"
        ents = self._get_cached_entitlements()
        flags: dict = {}
        if ents:
            nested_features = ents.get("features")
            if isinstance(nested_features, dict):
                flags.update(
                    self._known_bool_features_from_mapping(nested_features)
                )
            flags.update(self._features_from_top_level(ents))
        # The plan table only fills keys the service did not send. The flags
        # it sends (merged over the user's own plan, overrides and covering
        # teams) always win, so the table can never turn a reported flag off.
        merged = dict(self._PLAN_FEATURES.get(plan, {}))
        merged.update(flags)
        if ents:
            custom_limits = ents.get("custom_limits")
            if isinstance(custom_limits, dict):
                merged.update(
                    self._known_bool_features_from_mapping(custom_limits)
                )
        return merged

    @property
    def plan_coverage(self) -> PlanCoverage:
        """Own plan and team coverage; defaults when the payload has none."""
        if not self.is_authenticated:
            return PlanCoverage()
        return PlanCoverage.from_entitlements(self._get_cached_entitlements())

    # Explicit allowlist of keys the backend exposes as boolean feature flags.
    # Anything outside this set — including 0/1-valued quotas like
    # ``mcp_connections=1`` or ``team_members=0`` — is treated as a quota and
    # is NOT projected into the features dict. Without this allowlist, users
    # saw quotas rendered as "✗ memory_envelope_soft_cap" in the account
    # screen and `has_feature("mcp_connections")` returned True for everyone.
    _KNOWN_BOOL_FEATURES: frozenset = frozenset({
        "config_sync",
        "premium_ai",
        "allow_dangerous_ai_tools",  # F4 — Teams admin custom_limit, gates dangerous AI tools
        "gcp_provider",
        "azure_provider",
        "team_workspaces",
        "memory_sync",
        "memory_drift",
        "memory_digest",
        "memory_team_share",
        "memory_ai_summary",
        "memory_compliance_export",
        # Secrets-management entitlement flags — server may project
        # these in a flat entitlements payload; honour them here so a
        # downgrade (Solo → Free) lands without a CLI release.
        "secrets_management",
        "secrets_team_shared",
        "personal_vault",
        "team_vault",
        "ssh_ca",
        # Proactive monitoring (findings) — strict 0/1 flag; the
        # companion "monitoring_included_instances" int is a quota and
        # deliberately NOT listed here.
        "proactive_monitoring",
    })

    @staticmethod
    def _coerce_bool_feature(value: object) -> Optional[bool]:
        """Coerce a backend boolean or strict integer boolean."""
        if isinstance(value, bool):
            return value
        if isinstance(value, int) and value in (0, 1):
            return bool(value)
        return None

    @classmethod
    def _known_bool_features_from_mapping(cls, values: dict) -> dict:
        """Return allowlisted boolean feature flags from one mapping."""
        out: dict = {}
        for key, value in values.items():
            if key not in cls._KNOWN_BOOL_FEATURES:
                continue
            coerced = cls._coerce_bool_feature(value)
            if coerced is not None:
                out[key] = coerced
        return out

    @classmethod
    def _features_from_top_level(cls, ents: dict) -> dict:
        """Project the known-bool feature flags from a flat entitlements dict.

        Backend payloads mix boolean features with numeric quotas at the top
        level. We only consider keys in :pyattr:`_KNOWN_BOOL_FEATURES` and
        coerce ``True``/``False``/``1``/``0`` into the bool. Unknown keys
        — including new quotas or features the client doesn't know about
        yet — are silently skipped.
        """
        out = cls._known_bool_features_from_mapping(ents)

        # Quota → boolean derivations. The backend prefers to ship a single
        # int quota and let clients derive the boolean feature flag, so any
        # explicit boolean in the payload above wins; otherwise we derive
        # from the quota when present. The derived value still overrides
        # any plan-fallback default, so a payload that sets the quota to 0
        # correctly disables the feature even on plans that default it on.
        if "config_sync" not in out:
            snapshots = ents.get("config_snapshots")
            if isinstance(snapshots, int) and not isinstance(snapshots, bool):
                out["config_sync"] = snapshots > 0
        return out

    def has_feature(self, feature: str) -> bool:
        """Check if user has access to a specific feature."""
        if not self.is_authenticated:
            return False
        return bool(self.get_plan_features().get(feature, False))

    async def start_device_flow(self, *, client_kind: str = "cli") -> dict:
        """Initiate device flow. Returns user_code, verification_uri, etc.

        ``client_kind`` (one of :data:`CLIENT_KINDS`) and a coarse platform
        name go with the request, so the sign-in review page can say which
        client, on which kind of machine, is asking.
        """
        _check_client_kind(client_kind)
        if not HAS_HTTPX:
            raise RuntimeError(
                "httpx not installed. Install with: pip install 'servonaut[pro]'"
            )
        async with httpx.AsyncClient(timeout=30) as client:
            response = await client.post(
                f"{_api_base()}/api/oauth/device",
                json={
                    "client_id": CLIENT_ID,
                    "client_kind": client_kind,
                    "client_platform": describe_platform(),
                },
                headers=_device_flow_headers(client_kind),
            )
            if response.status_code >= 400:
                # Try to extract a meaningful error; avoid dumping raw HTML
                detail = ""
                try:
                    body = response.json()
                    err = body.get("error", "")
                    if isinstance(err, dict):
                        detail = err.get("message", "")
                    elif isinstance(err, str) and err:
                        detail = err
                    if not detail:
                        detail = body.get("message", "")
                except Exception:
                    pass
                if not detail:
                    detail = f"HTTP {response.status_code}"
                raise RuntimeError(
                    f"Device flow initiation failed: {detail}"
                )
            return response.json()

    async def poll_for_token(
        self,
        device_code: str,
        interval: int = 5,
        max_wait_seconds: int = 120,
        *,
        client_kind: str = "cli",
    ) -> bool:
        """Poll until user authorizes or timeout. Returns True on success.

        ``max_wait_seconds`` bounds the total poll budget (default 120 —
        the TUI's historical window). Headless ``servonaut login`` passes
        the device code's ``expires_in`` so users have the full lifetime
        to approve from another device. ``client_kind`` is the one the flow
        was started with.
        """
        _check_client_kind(client_kind)
        if not HAS_HTTPX:
            raise RuntimeError("httpx not installed")

        import asyncio

        deadline = time.monotonic() + max(max_wait_seconds, interval)
        while time.monotonic() < deadline:
            await asyncio.sleep(interval)
            try:
                async with httpx.AsyncClient(timeout=30) as client:
                    response = await client.post(
                        f"{_api_base()}/api/oauth/token",
                        json={
                            "client_id": CLIENT_ID,
                            "device_code": device_code,
                            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                        },
                        headers=_device_flow_headers(client_kind),
                    )
                    if response.status_code == 200:
                        data = response.json()
                        uid = data.get("user_id")
                        self._token = AuthToken(
                            access_token=data["access_token"],
                            refresh_token=data["refresh_token"],
                            expires_at=time.time() + data.get("expires_in", 3600),
                            plan=data.get("plan", "free"),
                            email=data.get("email", ""),
                            user_id=int(uid) if uid is not None else None,
                        )
                        # Clear the sticky revoked flag — this is a brand new
                        # token pair from a successful device-flow grant.
                        self._refresh_grant_revoked = False
                        self._save_token(new_pair=True)
                        # Fetch entitlements immediately after login
                        await self.fetch_entitlements()
                        logger.info("Authentication successful, plan: %s", self._token.plan)
                        return True
                    elif response.status_code == 410:
                        # expired
                        logger.warning("Device code expired")
                        return False
                    elif response.status_code == 429:
                        # slow_down — increase interval
                        interval += 2
                        continue
                    else:
                        # RFC 8628: authorization_pending and slow_down
                        # are returned as HTTP 400 with error in body
                        try:
                            err = response.json().get("error", "")
                        except Exception:
                            err = ""
                        if err == "authorization_pending":
                            continue
                        elif err == "slow_down":
                            interval += 2
                            continue
                        else:
                            logger.error("Token poll error: %s (error=%s)", response.status_code, err)
                            return False
            except httpx.HTTPError as e:
                logger.warning("Network error during token poll: %s", e)
                continue

        logger.warning("Token poll timed out")
        return False

    async def refresh_token(self) -> bool:
        """Exchange the stored refresh_token for a fresh pair.

        Refresh tokens are single-use server-side — the moment the server
        issues a new pair it revokes the one we presented (confirmed
        server-side). Without
        serialisation, two concurrent 401-retries would both present the
        same ``R_0``: the first succeeds, the second hits a revoked
        token and gets ``400 invalid_grant`` → session killed mid-flight.
        The same race runs between processes: the TUI and a background
        relay listener share ``auth.json``.

        Three guards protect against that:

        1. A per-process :class:`asyncio.Lock` serialises in-flight
           refresh attempts, and an OS file lock beside ``auth.json``
           serialises them across processes. If another process keeps
           that lock past the wait, this refresh gives up (transient)
           instead of presenting a token that process may be rotating.
        2. Inside the locks we re-read ``auth.json`` and, if it holds a
           newer pair of the same account, adopt it without a network
           round-trip — somebody else already rotated for us. When that
           pair's access token has expired as well (it was rotated long
           ago), we exchange its unused refresh token instead of handing
           the caller an access token the server will refuse.
        3. On ``invalid_grant`` we re-read ``auth.json`` once more before
           declaring the session revoked: if another process rotated past
           the token we presented (possible when the lock file could not
           be opened), we adopt its pair and report success, so the caller
           retries its request once with that pair.

        An older stored pair (a stale cache write) is never adopted, see
        :meth:`_adopt_rotated_disk_token`.

        The exchange runs in its own task. Once the request is sent the
        server has rotated the pair, so a caller cancelled meanwhile (a
        screen closing, a background load replaced by a newer one) must not
        drop the new pair: the task finishes, stores it and releases the
        locks, and the next caller adopts it.

        Returns ``True`` on success (in-memory + on-disk token are
        now the freshly issued pair). Returns ``False`` on any kind
        of failure; check :pyattr:`is_authenticated` afterwards to
        distinguish "session genuinely dead" from "transient hiccup".
        """
        if not self._token or not self._token.refresh_token:
            return False
        if not HAS_HTTPX:
            return False

        task = asyncio.ensure_future(self._refresh_under_locks(self._token.refresh_token))
        self._refresh_tasks.add(task)
        task.add_done_callback(self._refresh_task_done)
        try:
            return await asyncio.shield(task)
        except asyncio.CancelledError:
            if task not in self._sending_refreshes:
                # Nothing was sent yet, so nothing can be lost: stop waiting
                # for the locks too, and let it close them before returning.
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await asyncio.gather(task, return_exceptions=True)
            raise

    def _refresh_task_done(self, task: asyncio.Task) -> None:
        self._refresh_tasks.discard(task)
        self._sending_refreshes.discard(task)
        if not task.cancelled() and task.exception() is not None:
            # Retrieved here so a refresh whose caller went away is logged
            # instead of reported as an unretrieved task exception.
            logger.warning("Token refresh failed: %s", type(task.exception()).__name__)

    async def _refresh_under_locks(self, attempted_with: str) -> bool:
        """Adopt a pair rotated elsewhere, or exchange ours (see refresh_token)."""
        async with self._get_refresh_lock():
            async with _cross_process_refresh_lock() as lock_timed_out:
                # Concurrent-rotation dedup: another task or process may
                # have completed a refresh between this caller's 401 and
                # our acquiring the locks. Re-read is silent (does NOT
                # mutate self._token on parse failures — we'd rather keep
                # the in-memory copy than wipe the user's session over a
                # transient FS hiccup).
                if self._adopt_rotated_disk_token(attempted_with):
                    if self._access_token_outlives_margin():
                        logger.info(
                            "refresh_token: adopted newer token from disk "
                            "(another task or process rotated while we waited "
                            "for the lock)"
                        )
                        return True
                    # Rotated elsewhere long ago: its access token has expired
                    # too, so a retry with it would only be refused again.
                    # Its refresh token is unused, so exchange that instead.
                    logger.info(
                        "refresh_token: adopted newer token from disk, but its "
                        "access token has expired; refreshing it"
                    )
                if lock_timed_out:
                    logger.warning(
                        "Token refresh skipped: another process is still "
                        "refreshing; will retry on next 401"
                    )
                    return False
                if _token_digest(self._token.refresh_token) == self._refused_refresh_digest:
                    # Refused already and no newer pair on disk: sending it
                    # again cannot succeed, so the user has to sign in.
                    return False
                # From here on the server may rotate the pair, so this task
                # runs to the end even if its caller is cancelled.
                self._sending_refreshes.add(asyncio.current_task())
                return await self._exchange_refresh_token()

    async def _exchange_refresh_token(self) -> bool:
        """POST the held refresh token and act on the verdict (locks held)."""
        presented = self._token.refresh_token
        try:
            refresh_url = f"{_api_base()}/api/oauth/refresh"
        except EndpointOverrideError as exc:
            # A configuration error, not a network blip and not a revoked
            # session: keep the credentials and say why nothing was sent.
            logger.warning("Token refresh skipped: %s", exc)
            return False
        try:
            response = await asyncio.wait_for(
                self._post_refresh(refresh_url, presented),
                timeout=_REFRESH_HTTP_TIMEOUT_SECONDS,
            )
        except Exception as e:
            # Network-layer failure: connection refused, timeout, etc.
            # Treat as transient — session credentials are still good,
            # the user just can't reach the server right now.
            logger.warning(
                "Token refresh network error: %s: %s", type(e).__name__, e,
            )
            return False

        if response.status_code == 200:
            return self._apply_refreshed_pair(response)

        if not _is_revoked_grant(response):
            # 429, 5xx, a WAF/CDN block page, any other 4xx — transient.
            logger.warning(
                "Token refresh transient failure (%s) — keeping current "
                "credentials, will retry on next 401",
                response.status_code,
            )
            return False

        if self._adopt_rotated_disk_token(presented):
            logger.info(
                "refresh_token: the presented refresh token was already "
                "rotated by another process; adopted the stored pair"
            )
            return True

        self._refresh_grant_revoked = True
        self._refused_refresh_digest = _token_digest(presented)
        self._ended_file_signature = None
        logger.warning(
            "Refresh token revoked or expired (invalid_grant) — "
            "user must re-authenticate"
        )
        self._forget_refused_sign_in(presented)
        self._announce_sign_in_ended()
        return False

    def _forget_refused_sign_in(self, refused: str) -> None:
        """Delete ``auth.json`` while it still holds the refused token (locks held).

        Left in place, every process started later would load the dead pair,
        present it once more and fail without telling the user. A pair that
        another process stored meanwhile is kept.
        """
        stored = self._load_token_from_disk_silent()
        if stored is None or stored.refresh_token != refused:
            return
        try:
            AUTH_FILE.unlink(missing_ok=True)
        except OSError as error:
            logger.warning("Could not delete %s: %s", AUTH_FILE, error)
            return
        self._persisted_refresh_token = None
        logger.info("Removed the refused sign-in from %s", AUTH_FILE)

    @staticmethod
    async def _post_refresh(refresh_url: str, refresh_token: str) -> "httpx.Response":
        async with httpx.AsyncClient(
            timeout=_REFRESH_HTTP_TIMEOUT_SECONDS,
        ) as client:
            return await client.post(
                refresh_url,
                headers=client_request_headers(),
                json={
                    "client_id": CLIENT_ID,
                    "refresh_token": refresh_token,
                    "grant_type": "refresh_token",
                },
            )

    def _adopt_rotated_disk_token(self, stale_refresh_token: str) -> bool:
        """Adopt the pair in ``auth.json`` if another holder rotated past ours.

        Returns True when the stored refresh_token differs from
        ``stale_refresh_token`` and the stored pair is a newer one of the
        same account (:meth:`_is_newer_pair_of_our_account`). An older
        stored pair is a stale write, not a rotation: adopting it would
        swap our live pair for a revoked one and end the session.
        """
        disk_token = self._load_token_from_disk_silent()
        if (
            disk_token is None
            or not disk_token.refresh_token
            or disk_token.refresh_token == stale_refresh_token
        ):
            return False
        if not self._is_newer_pair_of_our_account(disk_token):
            logger.warning(
                "auth.json holds an older token pair or another account's; "
                "not adopting it"
            )
            return False
        self._token = disk_token
        self._persisted_refresh_token = disk_token.refresh_token
        self._refresh_grant_revoked = False
        return True

    def _access_token_outlives_margin(self) -> bool:
        """Whether the held access token has more than the margin left.

        The margin covers clock drift and the time a request takes, so a
        token that is about to expire counts as expired.
        """
        remaining = self._token.expires_at - time.time()
        return remaining > _ADOPTED_ACCESS_TOKEN_MARGIN_SECONDS

    def _is_newer_pair_of_our_account(self, stored: AuthToken) -> bool:
        """Whether ``stored`` may replace our in-memory pair.

        Its access token must expire no earlier than ours (a pair issued
        later expires later) and its user_id must match ours when both are
        known.
        """
        if stored.expires_at < self._token.expires_at:
            return False
        ours, theirs = self._token.user_id, stored.user_id
        return ours is None or theirs is None or ours == theirs

    def _apply_refreshed_pair(self, response: "httpx.Response") -> bool:
        """Store the pair from a 200 refresh response; False if it has none.

        A 200 without a usable JSON token body (a proxy's interstitial page,
        say) most likely never reached the API, so it is transient and the
        session is kept as it is.
        """
        try:
            data = response.json()
            access_token = data["access_token"]
        except Exception:
            logger.warning(
                "Token refresh returned 200 without a token pair — treating "
                "as transient (not clearing session)"
            )
            return False
        self._token.access_token = access_token
        self._token.refresh_token = data.get(
            "refresh_token", self._token.refresh_token
        )
        self._token.expires_at = time.time() + data.get("expires_in", 3600)
        if data.get("email"):
            self._token.email = data["email"]
        self._refresh_grant_revoked = False
        # The refresh lock is held, so the new pair is written whole.
        self._save_token(new_pair=True)
        logger.info("Token refreshed successfully")
        return True

    def _load_token_from_disk_silent(self) -> Optional[AuthToken]:
        """Read ``auth.json`` without mutating in-memory state.

        Used by :meth:`refresh_token` to detect concurrent rotation by
        another task in this process or by another process. Returns ``None`` if the file
        is missing, unreadable, or the payload doesn't satisfy
        :class:`AuthToken`'s field set (after the forward-compat
        unknown-key filter applied in :meth:`_load_token`).
        """
        if not AUTH_FILE.exists():
            return None
        try:
            data = json.loads(AUTH_FILE.read_text())
        except Exception:
            return None
        try:
            return AuthToken(**data)
        except TypeError:
            known = {f.name for f in dataclass_fields(AuthToken)}
            filtered = {k: v for k, v in data.items() if k in known}
            try:
                return AuthToken(**filtered)
            except Exception:
                return None
        except Exception:
            return None

    async def validate_token(self) -> bool:
        """Check if the stored token is still valid server-side.

        Attempts a token refresh. Only deletes the on-disk credentials
        if the server explicitly rejected the refresh_token
        (``_refresh_grant_revoked``) — a transient 429/5xx must not nuke
        the user's session over a passing blip.

        Returns:
            True if token is still valid; False on revoke or transient
            failure. Distinguish via ``self._refresh_grant_revoked`` if
            you need to react differently to the two cases.
        """
        if not self.is_authenticated:
            return False
        if not HAS_HTTPX:
            return True  # Can't check, assume valid

        if await self.refresh_token():
            return True

        if self._refresh_grant_revoked:
            logger.info("Token validation failed (revoked), clearing local auth")
            presented = self._token.refresh_token
            self._token = None
            await self._delete_auth_file_holding(presented)
            return False
        # Transient failure — keep credentials, just report not-validated.
        logger.warning(
            "Token validation could not complete (transient); keeping local auth"
        )
        return False

    async def _delete_auth_file_holding(self, refresh_token: str) -> None:
        """Delete ``auth.json`` only while it still holds ``refresh_token``.

        Runs under the refresh lock: another process may have rotated or
        signed in again since this one's refresh failed, and its pair must
        survive.
        """
        async with _cross_process_refresh_lock() as lock_timed_out:
            stored = self._load_token_from_disk_silent()
            if lock_timed_out or (
                stored is not None and stored.refresh_token != refresh_token
            ):
                logger.info(
                    "auth.json now holds another session; leaving it in place"
                )
                return
            self._persisted_refresh_token = None
            if AUTH_FILE.exists():
                try:
                    AUTH_FILE.unlink()
                except OSError as e:
                    logger.warning("Could not delete %s: %s", AUTH_FILE, e)

    async def logout(self) -> None:
        """Revoke tokens and clear local auth.

        Raises:
            EndpointOverrideError: ``SERVONAUT_API_URL`` is refused. Nothing
                is cleared, so the session can still be revoked once the
                variable is fixed instead of being dropped unrevoked.
        """
        if self._token and HAS_HTTPX:
            # Outside the best-effort try: a refused override is a
            # configuration error to report, not a network blip to skip.
            revoke_url = f"{_api_base()}/api/oauth/revoke"
            try:
                async with httpx.AsyncClient(timeout=10) as client:
                    await client.post(
                        revoke_url,
                        headers=client_request_headers(),
                        json={
                            "client_id": CLIENT_ID,
                            "token": self._token.access_token,
                        },
                    )
            except Exception as e:
                logger.warning("Token revocation failed (continuing logout): %s", e)

        self._forget_session()
        logger.info("Logged out")

    def sign_out_locally(self) -> None:
        """Forget the session on this device without contacting the server.

        For when :meth:`logout` cannot reach the API, for example while
        ``SERVONAUT_API_URL`` is refused. Pointing the variable elsewhere to
        get a revoke through would send the token to a server that did not
        issue it, so nothing is sent at all. The tokens stay valid on the
        server until they expire.
        """
        self._forget_session()
        logger.info("Signed out on this device only; the session was not revoked")

    def _forget_session(self) -> None:
        """Drop the in-memory token and delete ``auth.json``.

        ``auth.json`` also holds the cached entitlements, team list and
        secrets config, so they go with it; a later login starts with the
        dataclass defaults (cold caches).
        """
        self._token = None
        self._refresh_grant_revoked = False
        self._persisted_refresh_token = None
        AUTH_FILE.unlink(missing_ok=True)

    async def fetch_entitlements(self) -> Optional[dict]:
        """Fetch entitlements from API and cache them.

        Side effects on a successful fetch:
        - Stores the raw payload in ``_token.entitlements`` (so
          ``has_feature``'s flat-payload normalisation continues to work).
        - Extracts the two AI-specific bool flags (``premium_ai``,
          ``allow_dangerous_ai_tools``) into dedicated dataclass fields for
          O(1) access on hot paths (chat panel, picker re-render).
        - Updates ``premium_ai_was_active`` BEFORE writing the new value, so
          consumers (T4.5 first-run modal / lapse-toast resolver) can detect
          the False→True or True→False transition reliably (Risk §5).
        """
        return await self._fetch_entitlements(retry_after_refresh=True)

    async def _fetch_entitlements(
        self, *, retry_after_refresh: bool,
    ) -> Optional[dict]:
        """Fetch entitlements; on a 401, refresh and retry at most once."""
        if not self.is_authenticated or not HAS_HTTPX:
            return None
        try:
            async with httpx.AsyncClient(timeout=30) as client:
                response = await client.get(
                    f"{_api_base()}/api/entitlements",
                    headers={
                        **client_request_headers(),
                        "Authorization": f"Bearer {self._token.access_token}",
                    },
                )
                if response.status_code == 200:
                    ents = response.json()
                    self._apply_entitlements(ents)
                    self._save_token()
                    return ents
                elif response.status_code == 401:
                    if retry_after_refresh and await self.refresh_token():
                        return await self._fetch_entitlements(
                            retry_after_refresh=False,
                        )
                    return None
                else:
                    logger.warning("Entitlements fetch failed: %s", response.status_code)
                    return None
        except Exception as e:
            logger.warning("Entitlements fetch error: %s", e)
            return None

    def _apply_entitlements(self, ents: dict) -> None:
        """Apply a freshly fetched entitlements payload to ``_token``.

        Encapsulated so unit tests can exercise the transition-detection logic
        without spinning up the httpx mock dance.

        Notes on transition detection (Risk §5):
        - ``premium_ai_was_active`` is set to the *previous* current value
          BEFORE we overwrite ``allow_dangerous_ai_tools`` /
          ``entitlements``. This way a caller that fetches and immediately
          inspects ``(was_active, current)`` sees the edge.
        - We only update ``was_active`` when the payload contains an
          explicit ``premium_ai`` key. Transient errors that omit the key
          must not produce a phantom transition.
        """
        if not self._token:
            return
        # Resolve the new premium_ai value FIRST (need both nested+flat
        # support so the same code works whether the backend ships the
        # legacy ``{"features": {...}}`` shape or the current flat one).
        new_premium = self._extract_bool_feature(ents, "premium_ai")
        new_dangerous = self._extract_bool_feature(ents, "allow_dangerous_ai_tools")

        # Update the "was active" snapshot using the prior cached state. If
        # the payload didn't actually carry premium_ai we leave the
        # transition snapshot alone (don't manufacture an edge from None).
        if new_premium is not None:
            # Snapshot the old current value, then write the new one.
            prior_premium = bool(
                self._extract_bool_feature(self._token.entitlements, "premium_ai")
                or False
            )
            self._token.premium_ai_was_active = prior_premium
        if new_dangerous is not None:
            self._token.allow_dangerous_ai_tools = bool(new_dangerous)

        # Now persist the raw payload + standard metadata.
        self._token.entitlements = ents
        self._token.entitlements_fetched_at = time.time()
        self._token.plan = ents.get("plan", self._token.plan)
        if ents.get("email"):
            self._token.email = ents["email"]
        if ents.get("user_id") is not None:
            try:
                self._token.user_id = int(ents["user_id"])
            except (TypeError, ValueError):
                pass
        raw_policy = ents.get("client_version_policy")
        if isinstance(raw_policy, dict):
            try:
                policy = VersionPolicy.from_dict(raw_policy, fetched_at=time.time())
            except (ValueError, TypeError, RecursionError) as exc:
                logger.debug("Ignoring malformed client_version_policy: %s", exc)
                policy = None
            if policy is not None:
                save_cached_version_policy(policy)

    def cached_version_policy(self) -> Optional[VersionPolicy]:
        """Return the client version policy from entitlements or disk cache."""
        if self._token and isinstance(self._token.entitlements, dict):
            raw_policy = self._token.entitlements.get("client_version_policy")
            if isinstance(raw_policy, dict):
                try:
                    policy = VersionPolicy.from_dict(
                        raw_policy,
                        fetched_at=self._token.entitlements_fetched_at or 0.0,
                    )
                except (ValueError, TypeError, RecursionError):
                    policy = None
                if policy is not None:
                    return policy
        return load_cached_version_policy()

    @classmethod
    def _extract_bool_feature(cls, ents: Optional[dict], key: str) -> Optional[bool]:
        """Pull one feature using nested → flat → custom-limit precedence.

        Returns ``None`` when the key is absent (so callers can distinguish
        "missing" from "explicitly false"). Mirrors the coercion rules in
        :meth:`get_plan_features`; invalid values are ignored rather than
        overriding an earlier valid value.
        """
        if not ents or not isinstance(ents, dict):
            return None

        resolved = None
        nested = ents.get("features")
        if isinstance(nested, dict) and key in nested:
            value = cls._coerce_bool_feature(nested[key])
            if value is not None:
                resolved = value

        if key in ents:
            value = cls._coerce_bool_feature(ents[key])
            if value is not None:
                resolved = value

        custom_limits = ents.get("custom_limits")
        if isinstance(custom_limits, dict) and key in custom_limits:
            value = cls._coerce_bool_feature(custom_limits[key])
            if value is not None:
                resolved = value

        return resolved

    @property
    def has_dangerous_ai_tools(self) -> bool:
        """Convenience: True iff authed AND admin has enabled dangerous AI tools.

        Mirrors :meth:`has_feature("allow_dangerous_ai_tools")` but reads from
        the dedicated ``AuthToken.allow_dangerous_ai_tools`` cache so chat-panel
        re-renders don't re-walk the merged feature dict on every keystroke.
        """
        return bool(
            self._token
            and self._token.is_authenticated
            and self._token.allow_dangerous_ai_tools
        )

    async def schedule_post_topup_refresh(self) -> None:
        """Schedule two delayed entitlements refreshes after a top-up checkout.

        Stripe → Servonaut webhook latency is typically <30s, but worst-case
        we observe up to 60s in the wild. Two refreshes at +30s and +60s
        ensure ``tokens_topup_remaining`` lands in the chat-panel footer
        within the spec'd window without spamming the API.
        The second refresh keeps the long-running chat-panel footer current.

        Implementation note:
            Tasks are created via :func:`asyncio.create_task` and tracked
            in a per-instance set so the GC doesn't drop the reference
            mid-flight (asyncio caveat — orphaned tasks can be cancelled
            by the event loop). Tasks self-discard on completion.

            This variant is for the long-running TUI. A one-shot CLI exits
            after opening checkout and asks the user to run ``ai quota``
            after the external purchase completes.
        """
        if not hasattr(self, "_post_topup_tasks"):
            # Lazy-initialised; lives for the lifetime of the AuthService.
            self._post_topup_tasks: Set[asyncio.Task] = set()

        async def _delayed(delay_s: float) -> None:
            try:
                await asyncio.sleep(delay_s)
                await self.fetch_entitlements()
            except Exception as exc:  # noqa: BLE001
                # We never want a missed refresh to crash the app — the
                # next user-initiated entitlement refresh will heal.
                logger.warning(
                    "Post-topup refresh at %.0fs failed: %s", delay_s, exc,
                )
            finally:
                # Self-cleanup so the set doesn't grow unboundedly. Use
                # ``current_task()`` rather than capturing ``task`` in a
                # closure to avoid the create_task/closure ordering quirk.
                current = asyncio.current_task()
                if current is not None:
                    self._post_topup_tasks.discard(current)

        for delay in (30.0, 60.0):
            task = asyncio.create_task(_delayed(delay))
            self._post_topup_tasks.add(task)

    async def await_post_topup_refresh(
        self,
        progress_callback: Optional[Callable[[str], None]] = None,
        *,
        wait_seconds: float = 45.0,
    ) -> None:
        """Optional inline delayed refresh for callers that explicitly need it.

        This helper is retained for compatibility with callers that accept a
        fixed delay before a single entitlement refresh. The one-shot
        ``servonaut ai topup`` command intentionally does not use it: opening
        an external checkout is not evidence that its purchase has completed.
        The long-running TUI instead uses :meth:`schedule_post_topup_refresh`.

        Args:
            progress_callback: Optional callable invoked with progress
                strings ("Waiting 45s for Stripe webhook…", "Refreshing
                entitlements…", "Done."). When None the messages are logged.
            wait_seconds: How long to sleep before refreshing. The default is
                retained for compatibility with existing explicit callers.

        Returns when the refresh completes. Failures are logged at WARNING
        level and swallowed for compatibility with existing callers.
        """
        emit = progress_callback or (lambda msg: logger.info(msg))
        emit(
            f"Waiting {int(wait_seconds)}s for Stripe webhook to land "
            "before refreshing entitlements…"
        )
        try:
            await asyncio.sleep(wait_seconds)
            emit("Refreshing entitlements…")
            await self.fetch_entitlements()
            emit("Done.")
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "await_post_topup_refresh failed: %s — run "
                "`servonaut ai quota` later to confirm.", exc,
            )

    def get_status(self) -> dict:
        """Get current auth status for CLI display."""
        if not self.is_authenticated:
            return {"authenticated": False, "plan": "free"}
        return {
            "authenticated": True,
            "plan": self._token.plan,
            "entitlements": self._token.entitlements,
        }

    def _get_cached_entitlements(self) -> Optional[dict]:
        """Return cached entitlements, None if stale and no cache."""
        if not self._token:
            return None
        if not self._token.entitlements:
            return None
        # Entitlements valid even if stale (graceful degradation)
        return self._token.entitlements

    # ------------------------------------------------------------------
    # Secrets-management cache
    #
    # Stale-while-revalidate model:
    #   - Callers always get an immediate answer from the cache via
    #     :meth:`cached_secrets_config` (defaulting to the LocalProvider
    #     config when nothing's been fetched yet).
    #   - :meth:`is_secrets_cache_fresh` tells the refresh path whether
    #     a background refetch is needed; if stale, kick a fetch via
    #     :class:`APIClient` (Step 4 wires that — Step 2 ships the
    #     helpers so the wiring is mechanical).
    #   - :meth:`apply_secrets_config` is the one mutation point —
    #     accepts a raw wire-shaped dict so the api_client path doesn't
    #     have to construct dataclasses just to throw them away.
    # ------------------------------------------------------------------

    def _wire_to_secrets_config(self, raw: Optional[Dict]) -> "SecretsConfig":
        """Parse a raw wire-shaped dict into a :class:`SecretsConfig`.

        Shared by the team + personal accessors so the malformed-payload
        recovery lives in one place. Empty / missing → LocalProvider
        default; a parse error logs and recovers to the same default.
        """
        # Lazy import to avoid a config↔auth cycle (config/schema.py is
        # imported widely by code that pre-dates this module).
        from servonaut.config.schema import SecretsConfig

        if not raw:
            return SecretsConfig.local_default()
        try:
            return SecretsConfig.from_wire(raw)
        except Exception as exc:  # noqa: BLE001 — log and recover
            logger.warning(
                "secrets cache: malformed payload on disk (%s); "
                "falling back to LocalProvider default",
                exc,
            )
            return SecretsConfig.local_default()

    def secrets_config_source(self) -> Optional[str]:
        """Which cache the precedence layer would serve right now.

        - ``"team"`` — a team config is cached (implies team context:
          the team fetch only runs when an active team slug resolves).
        - ``"user"`` — no team config, but a personal config is cached.
        - ``None`` — neither; :meth:`cached_secrets_config` returns the
          always-available LocalProvider default.

        Used by the status pill to distinguish "Bitwarden (team)" from
        "Bitwarden (personal)".
        """
        if self.is_secrets_cache_present():
            return "team"
        if self.is_user_secrets_cache_present():
            return "user"
        return None

    def cached_secrets_config(self) -> "SecretsConfig":
        """Return the precedence-winning cached :class:`SecretsConfig`.

        Precedence (the one real design call for the personal-scope
        feature): a cached **team** config wins when we're in team
        context, else the cached **personal** (user-scope) config, else
        the always-available LocalProvider fallback. Existing callers are
        unchanged — a Solo user with no team simply falls through to the
        personal config (or Local) instead of always Local.

        Always safe to call: returns the LocalProvider fallback when both
        caches are empty (fresh install, anonymous user, server returned
        404). Stale data is returned alongside any other — the freshness
        check is the caller's responsibility via
        :meth:`is_secrets_cache_fresh` / :meth:`is_user_secrets_cache_fresh`.
        """
        source = self.secrets_config_source()
        if source == "team":
            return self._wire_to_secrets_config(self._token.secrets_config)
        if source == "user":
            return self._wire_to_secrets_config(self._token.user_secrets_config)
        from servonaut.config.schema import SecretsConfig

        return SecretsConfig.local_default()

    def cached_user_secrets_config(self) -> "SecretsConfig":
        """Return the personal-scope cached config, ignoring team precedence.

        Symmetric with the team-only view :meth:`cached_secrets_config`
        gave before precedence landed. Handy for status surfaces that
        want to show the personal config regardless of team context.
        """
        raw = self._token.user_secrets_config if self._token else None
        return self._wire_to_secrets_config(raw)

    def is_secrets_cache_fresh(self, now: Optional[float] = None) -> bool:
        """``True`` iff the cached payload is younger than the TTL window.

        ``now`` is injectable so unit tests can pin a wall clock
        without monkeypatching :mod:`time`. Production code always
        leaves it ``None``.
        """
        if not self._token or self._token.secrets_fetched_at <= 0:
            return False
        clock = time.time() if now is None else now
        return (clock - self._token.secrets_fetched_at) < SECRETS_CACHE_TTL

    def is_secrets_cache_present(self) -> bool:
        """``True`` iff we have a server-supplied config on disk.

        Distinguishes "we've never asked the server" (False — caller
        should trigger a cold fetch) from "we have a value, possibly
        stale" (True — caller can return it now and refetch in the
        background). The two cases warrant different UI: a fresh
        install shouldn't block on the network just to render the
        sidebar.
        """
        return bool(
            self._token
            and self._token.secrets_fetched_at > 0
            and self._token.secrets_config
        )

    def apply_secrets_config(self, payload: Dict) -> None:
        """Persist a freshly fetched secrets-config payload.

        ``payload`` is the raw wire-shape dict returned by
        ``GET /api/v1/teams/{slug}/secrets-config``. Stored on the
        :class:`AuthToken` as-is so future schema additions on the
        server don't need a CLI release to land cleanly on disk.

        Sets ``secrets_fetched_at`` to the current wall clock and
        immediately flushes to ``auth.json`` so a crash post-fetch
        doesn't lose the user's team config — a re-fetch is cheap
        but a "session expired" cascade caused by an empty cache is
        much worse UX.

        Defensive caps:

        - Non-dict payloads silently coerce to ``{}`` (matches the
          existing forward-compat philosophy elsewhere in this file
          — we'd rather drop garbage than refuse to load auth.json).
        - JSON-encoded size is capped at
          :data:`SECRETS_PAYLOAD_MAX_BYTES`. A larger payload is
          almost certainly a server bug or worse; refuse to persist
          and log so the operator can investigate. The in-memory
          cache + on-disk file stay untouched so the user's session
          remains functional.
        """
        if not self._token:
            return
        # Defensive copy — callers (api_client, tests) may continue to
        # mutate the dict they handed us; we want a stable snapshot.
        if not isinstance(payload, dict):
            self._token.secrets_config = {}
            self._token.secrets_fetched_at = time.time()
            self._save_token()
            return
        snapshot = dict(payload)
        try:
            encoded_size = len(json.dumps(snapshot).encode("utf-8"))
        except (TypeError, ValueError) as exc:
            logger.warning(
                "apply_secrets_config: payload is not JSON-serialisable "
                "(%s); refusing to persist", exc,
            )
            return
        if encoded_size > SECRETS_PAYLOAD_MAX_BYTES:
            logger.warning(
                "apply_secrets_config: payload size %d bytes exceeds "
                "cap of %d bytes; refusing to persist. The server may "
                "be returning unexpected data — check for a CLI update "
                "or a backend incident.",
                encoded_size, SECRETS_PAYLOAD_MAX_BYTES,
            )
            return
        self._token.secrets_config = snapshot
        self._token.secrets_fetched_at = time.time()
        self._save_token()

    def clear_secrets_cache(self) -> None:
        """Drop the cached secrets config.

        Called on logout (alongside :pyattr:`_refresh_grant_revoked`)
        and from the TUI Secrets screen's clear-cache action (``c``) so
        users can recover from a poisoned cache without editing JSON by
        hand.
        """
        if not self._token:
            return
        self._token.secrets_config = {}
        self._token.secrets_fetched_at = 0.0
        self._save_token()

    # ------------------------------------------------------------------
    # Personal (user-scope) secrets-management cache
    #
    # Exact mirror of the team helpers above, backed by the separate
    # ``user_secrets_config`` / ``user_secrets_fetched_at`` fields so the
    # two caches stay isolated (a personal 402/403 clears only THIS cache).
    # ------------------------------------------------------------------

    def is_user_secrets_cache_fresh(self, now: Optional[float] = None) -> bool:
        """``True`` iff the personal payload is younger than the TTL window."""
        if not self._token or self._token.user_secrets_fetched_at <= 0:
            return False
        clock = time.time() if now is None else now
        return (clock - self._token.user_secrets_fetched_at) < SECRETS_CACHE_TTL

    def is_user_secrets_cache_present(self) -> bool:
        """``True`` iff a server-supplied personal config sits on disk."""
        return bool(
            self._token
            and self._token.user_secrets_fetched_at > 0
            and self._token.user_secrets_config
        )

    def apply_user_secrets_config(self, payload: Dict) -> None:
        """Persist a freshly fetched personal secrets-config payload.

        Same defensive caps as :meth:`apply_secrets_config` (non-dict
        coerces to ``{}``, non-serialisable refuses, oversize refuses)
        but writes the ``user_*`` fields.
        """
        if not self._token:
            return
        if not isinstance(payload, dict):
            self._token.user_secrets_config = {}
            self._token.user_secrets_fetched_at = time.time()
            self._save_token()
            return
        snapshot = dict(payload)
        try:
            encoded_size = len(json.dumps(snapshot).encode("utf-8"))
        except (TypeError, ValueError) as exc:
            logger.warning(
                "apply_user_secrets_config: payload is not JSON-serialisable "
                "(%s); refusing to persist", exc,
            )
            return
        if encoded_size > SECRETS_PAYLOAD_MAX_BYTES:
            logger.warning(
                "apply_user_secrets_config: payload size %d bytes exceeds "
                "cap of %d bytes; refusing to persist.",
                encoded_size, SECRETS_PAYLOAD_MAX_BYTES,
            )
            return
        self._token.user_secrets_config = snapshot
        self._token.user_secrets_fetched_at = time.time()
        self._save_token()

    def clear_user_secrets_cache(self) -> None:
        """Drop the cached personal secrets config (isolated from team)."""
        if not self._token:
            return
        self._token.user_secrets_config = {}
        self._token.user_secrets_fetched_at = 0.0
        self._save_token()

    def _load_token(self) -> None:
        """Load token from ~/.servonaut/auth.json.

        Defensive against forward-compat skew (Risk §3 in the architect plan):
        a user who downgrades their CLI binary may have surplus keys on disk
        that this version's :class:`AuthToken` dataclass does not recognise.
        Naively constructing ``AuthToken(**data)`` would raise ``TypeError``
        and wipe their session. Instead, on TypeError we filter ``data`` down
        to known fields and try again, logging at INFO level.
        """
        if not AUTH_FILE.exists():
            return
        try:
            data = json.loads(AUTH_FILE.read_text())
        except Exception as e:
            logger.warning("Failed to read auth token file: %s", e)
            self._token = None
            return
        try:
            self._token = AuthToken(**data)
        except TypeError as e:
            # Surplus keys from a newer CLI version — drop unknown keys and
            # retry. We log at INFO (not WARNING) because this is the
            # expected recovery path on a binary downgrade, not a real error.
            known = {f.name for f in dataclass_fields(AuthToken)}
            filtered = {k: v for k, v in data.items() if k in known}
            dropped = sorted(set(data) - known)
            logger.info(
                "auth.json contains unknown keys %s (likely from a newer CLI "
                "version) — dropping and reloading: %s",
                dropped,
                e,
            )
            try:
                self._token = AuthToken(**filtered)
            except Exception as inner:
                logger.warning("Failed to load auth token: %s", inner)
                self._token = None
                return
        except Exception as e:
            logger.warning("Failed to load auth token: %s", e)
            self._token = None
            return
        self._persisted_refresh_token = self._token.refresh_token
        self._ensure_secure_mode()

    @staticmethod
    def _ensure_secure_mode() -> None:
        """Re-chmod auth.json to 0600 if a prior version left it world-readable.

        Why: auth.json contains OAuth access + refresh tokens. Users upgrading
        from versions that wrote the file with umask defaults have mode 0644 on
        disk; fix silently on first load.
        """
        try:
            mode = AUTH_FILE.stat().st_mode & 0o777
        except OSError:
            return
        if mode != 0o600:
            try:
                os.chmod(AUTH_FILE, 0o600)
                logger.info(
                    "Tightened permissions on %s (%o → 0600)", AUTH_FILE, mode
                )
            except OSError as e:
                logger.warning("Could not chmod %s: %s", AUTH_FILE, e)

    def _save_token(self, *, new_pair: bool = False) -> None:
        """Persist the token to ``auth.json``.

        ``new_pair=True`` is for a pair this process just obtained from the
        server (a login, or a refresh made under the refresh lock): it is
        written whole.

        Any other save only updates caches (entitlements, user id, teams,
        secrets config). Other processes share the file and may have
        rotated the pair since this one last read it, so the save is a
        compare-and-swap under the refresh lock: when the stored refresh
        token is no longer the one this process persisted, the stored
        credentials win and only the cache fields are written on top of
        them. Without that, a cache save that finishes after another
        process's rotation would put a revoked pair back on disk and end
        the session for every process. When the lock is busy (a refresh is
        in flight) the cache stays in memory and a later save persists it.
        """
        if not self._token:
            return
        if new_pair:
            self._write_token_file()
            return
        fd = _open_refresh_lock()
        if fd is None:
            if self._reconcile_with_stored_pair():
                self._write_token_file()
            return
        try:
            if not try_lock_exclusive(fd):
                logger.debug(
                    "auth.json is being refreshed elsewhere; keeping the "
                    "cache update in memory"
                )
                return
            try:
                if self._reconcile_with_stored_pair():
                    self._write_token_file()
            finally:
                unlock(fd)
        finally:
            os.close(fd)

    def _reconcile_with_stored_pair(self) -> bool:
        """Prepare a cache save; return whether it may write ``auth.json``.

        Adopts the stored credentials when another process rotated the pair
        (or signed in again) for the same account, so the write that follows
        keeps them. Refuses the write when the file was removed (a sign-out
        elsewhere), holds another account's session, or holds an older pair
        than ours: a cache save never writes this process's pair over a
        pair it did not persist.
        """
        stored = self._load_token_from_disk_silent()
        if stored is None:
            # Missing, or unreadable (then our write repairs it). Recreating
            # a file that another process removed would undo its sign-out.
            return not (
                self._persisted_refresh_token is not None
                and not AUTH_FILE.exists()
            )
        if stored.refresh_token == self._persisted_refresh_token:
            return True
        if not self._is_newer_pair_of_our_account(stored):
            logger.warning(
                "auth.json changed elsewhere to an older token pair or another "
                "account; not overwriting it"
            )
            return False
        for name in _CREDENTIAL_FIELDS:
            setattr(self._token, name, getattr(stored, name))
        self._persisted_refresh_token = stored.refresh_token
        self._refresh_grant_revoked = False
        return True

    def _write_token_file(self) -> None:
        """Atomically replace ``auth.json`` with the token, mode 0600.

        The temporary file gets a unique name in the same directory, so
        processes saving at once never share it, and ``os.replace`` swaps
        it in whole.
        """
        tmp_path: Optional[Path] = None
        try:
            AUTH_FILE.parent.mkdir(parents=True, exist_ok=True)
            # mkstemp creates the file with mode 0600, so no world-readable
            # copy ever exists.
            fd, tmp_name = tempfile.mkstemp(
                prefix=f".{AUTH_FILE.name}.", suffix=".tmp",
                dir=AUTH_FILE.parent,
            )
            tmp_path = Path(tmp_name)
            with os.fdopen(fd, "w") as f:
                json.dump(asdict(self._token), f, indent=2)
                f.flush()
                os.fsync(f.fileno())
            # Belt-and-suspenders on platforms where mkstemp's mode differs.
            os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, AUTH_FILE)
            tmp_path = None
            self._persisted_refresh_token = self._token.refresh_token
        except Exception as e:
            logger.error("Failed to save auth token: %s", e)
        finally:
            if tmp_path is not None:
                with contextlib.suppress(OSError):
                    tmp_path.unlink()
