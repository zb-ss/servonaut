"""Mercure SSE relay listener: subscribes to commands and POSTs results back."""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import secrets
import socket
import time
from collections import OrderedDict
from dataclasses import asdict, replace
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import TYPE_CHECKING, Any, Awaitable, Callable, Dict, List, Optional, Union

try:
    import httpx
    from httpx_sse import aconnect_sse
    HAS_HTTPX_SSE = True
except ImportError:
    HAS_HTTPX_SSE = False

from servonaut.config.schema import DEFAULT_HEARTBEAT_REJECTION_ALERT_AFTER
from servonaut.models.relay_messages import CommandRequest, CommandType, CommandResponse
from servonaut.services.client_identity import (
    client_request_headers,
    format_update_required_from_response,
    format_update_required_message,
    response_is_update_required,
)
from servonaut.services.remediation_executor import REMEDIATION_SOURCE
from servonaut.utils.endpoints import validate_relay_urls
from servonaut.utils.relay_log import log_relay_event

if TYPE_CHECKING:
    from servonaut.services.relay_agent_calls import AgentCallRunner

logger = logging.getLogger(__name__)

# How long a command may be answered when its event names no usable limit.
_DEFAULT_TTL_SECONDS = 60
# Both the server's ``Date`` header and ``created_at`` may be cut to whole
# seconds, so a window is only over once it is over by more than this.
_CLOCK_TOLERANCE_SECONDS = 2.0


def _ttl_of(raw: dict) -> int:
    """The event's ``ttl_seconds``; anything but a positive number is the default."""
    try:
        ttl = int(raw.get("ttl_seconds", _DEFAULT_TTL_SECONDS))
    except (TypeError, ValueError, OverflowError):
        return _DEFAULT_TTL_SECONDS
    return ttl if ttl > 0 else _DEFAULT_TTL_SECONDS


def _iso_timestamp(value: Any) -> Optional[float]:
    """Epoch seconds of an ISO 8601 text (``Z`` or an offset), else ``None``."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if text.endswith(("Z", "z")):
        # Python 3.10's fromisoformat does not accept the Z suffix.
        text = text[:-1] + "+00:00"
    try:
        moment = datetime.fromisoformat(text)
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        return moment.timestamp()
    except (ValueError, OverflowError, OSError):
        return None


# ---------------------------------------------------------------------------
# Proactive-monitoring probe policy
# ---------------------------------------------------------------------------
#
# Probes run UNATTENDED (no per-call confirmation), so the client-side
# policy is: tools whose guard mirror is ``readonly``, plus the in-DB
# introspection tools below. Those two are tiered ``standard`` for chat
# (they authenticate to the user's database with stored credentials, so
# an interactive confirm is warranted there) but execute read-only
# SELECT/SHOW statements — which is exactly what a monitoring probe is
# for. The server's probe whitelist stays authoritative; this mirror is
# defense-in-depth, and a disallowed dispatch is answered with a
# structured error rather than silence.
PROBE_EXTRA_ALLOWED_TOOLS = frozenset({
    "db_top_queries",
    "db_processlist",
})

# Readonly-mirrored tools that are still refused for UNATTENDED probes.
# ssh_exec_readonly runs an arbitrary (read-posture) command — that
# breadth belongs behind a human, not a scheduler. The server has no
# playbook dispatching it today and will ask before one does; until
# then a dispatch gets a structured "not permitted" error back.
PROBE_DENIED_TOOLS = frozenset({
    "ssh_exec_readonly",
})


def probe_tool_allowed(tool: str) -> bool:
    """True when *tool* may run as an unattended monitoring probe."""
    from servonaut.services.ai_tool_bridge import AIToolBridge
    if tool in PROBE_DENIED_TOOLS:
        return False
    if tool in PROBE_EXTRA_ALLOWED_TOOLS:
        return True
    return AIToolBridge.guard_for(tool) == "readonly"


_PROBE_SLUG_RE = re.compile(r"^[a-z][a-z0-9_]{2,39}$")


def probe_error_from_tool_text(text: str) -> Optional[str]:
    """Map errorish chat-tool text to a slug-first probe error message.

    Local tool handlers return prose strings with status=ok even for
    failures ("Error: …", "Blocked: …", "No db_profile configured…") —
    chat wants that (the model reads the text), but the probe contract
    (§F.1) wants status="error" with a LEADING snake_case slug that the
    server surfaces verbatim as the detector's skip reason. Returns
    None when the text is a genuine success payload.
    """
    stripped = (text or "").strip()
    lowered = stripped.lower()
    if stripped.startswith("Error: "):
        detail = stripped[len("Error: "):].strip()
        if _PROBE_SLUG_RE.match(detail):
            return detail  # already a bare slug (docker_* sentinels)
        # Tools wrap specific failures as "Error: Instance not found: x"
        # / "Error: No db_profile …" — re-check the detail so the
        # specific slug wins over the generic probe_failed.
        nested = probe_error_from_tool_text(detail)
        if nested is not None:
            return nested
        return f"probe_failed: {detail}"
    if stripped.startswith("Blocked: "):
        return f"not_permitted: {stripped[len('Blocked: '):]}"
    if stripped.startswith("validation: "):
        return f"invalid_probe_args: {stripped[len('validation: '):]}"
    if lowered.startswith("instance not found"):
        return f"instance_not_found: {stripped}"
    if lowered.startswith("no db_profile"):
        return f"db_not_configured: {stripped}"
    return None


def ensure_probe_error_slug(message: str) -> str:
    """Guarantee a probe error message leads with a snake_case slug.

    The server surfaces the leading slug verbatim as the detector's
    skip reason; a prose-first message falls back to the generic
    reason. Messages that already lead with a slug pass through.
    """
    msg = (message or "").strip() or "probe_failed"
    head = msg.split(":", 1)[0].strip()
    if re.fullmatch(r"[a-z][a-z0-9_]{2,39}", head) and "_" in head:
        return msg
    if msg.startswith("Invalid arguments"):
        return f"invalid_probe_args: {msg}"
    return f"probe_failed: {msg}"


def filter_probe_args(tool: str, args: dict) -> dict:
    """Drop args the tool's schema doesn't declare (tolerant reader).

    Playbook-authored probe args can drift from the CLI tool schemas
    (observed live: ``slow_only`` / ``include_sleeping`` on the db
    probes) — a TypeError would fail the whole detector over an unknown
    TUNING arg, so unattended probes run with the recognised subset
    instead. Tools without a schema entry pass through untouched.
    """
    try:
        from servonaut.mcp.tool_schemas import TOOL_SCHEMAS
        props = (TOOL_SCHEMAS.get(tool) or {}).get("schema", {}).get("properties")
    except Exception:  # noqa: BLE001 — schema lookup is best-effort
        return args
    if not isinstance(props, dict) or not props:
        return args
    dropped = sorted(k for k in args if k not in props)
    if dropped:
        logger.info(
            "Probe %s: dropping unknown args %s (schema drift — "
            "running with the recognised subset)", tool, dropped,
        )
    return {k: v for k, v in args.items() if k in props}


def ensure_json_probe_output(output: str) -> str:
    """Contract §F.1: a success probe ``output`` MUST be a JSON object
    or array encoded as a string — anything else decodes to null
    server-side and the detector skips (``probe.completed ok=false``).

    Tool handlers built for chat return human-readable prose; wrap that
    in ``{"text": ...}`` so the detector's analysis pass still gets the
    content. Already-JSON object/array output passes through untouched.
    """
    try:
        parsed = json.loads(output)
        if isinstance(parsed, (dict, list)):
            return output
    except (TypeError, ValueError):
        pass
    return json.dumps({"text": output})


def build_probe_confirm():
    """Confirm callback for probe bridges — policy, never a prompt.

    Approves exactly the calls :func:`probe_tool_allowed` permits; the
    caller already pre-filters, so this is the second gate inside the
    bridge (its guard escalation runs between the two).
    """
    from servonaut.services.ai_tool_bridge import ToolConfirmDenied

    async def _confirm(call) -> bool:
        # A call that needs a person's approval is not a probe.
        if getattr(call, "readonly_check", "") == "needs_approval":
            raise ToolConfirmDenied(
                f"Tool {call.tool!r} needs approval and no one is present "
                f"for an unattended monitoring probe.",
                reason="probe_needs_approval",
            )
        if probe_tool_allowed(call.tool):
            return True
        raise ToolConfirmDenied(
            f"Tool {call.tool!r} is not permitted for unattended "
            f"monitoring probes.",
            reason="probe_policy_denied",
        )

    return _confirm

_ALLOWED_RELEASE_CHANNELS = frozenset({"stable", "beta", "dev"})


def _resolve_release_channel() -> str:
    """Resolve the CLI release channel.

    Resolution order (wire format v1.0 spec):
    1. ``SERVONAUT_RELEASE_CHANNEL`` env var, if set and a recognised value
       (``stable``, ``beta``, ``dev``).
    2. ``dev`` if ``__file__`` resolves to a symlinked path OR a
       ``.egg-info`` sibling exists next to the package root (editable
       install).
    3. ``stable`` otherwise.
    """
    env_val = os.environ.get("SERVONAUT_RELEASE_CHANNEL", "").strip().lower()
    if env_val in _ALLOWED_RELEASE_CHANNELS:
        return env_val

    # Detect editable / dev install by checking for .egg-info sibling or
    # a symlinked __file__ on the servonaut package.
    try:
        import servonaut as _pkg

        pkg_file = getattr(_pkg, "__file__", None) or ""
        if os.path.islink(pkg_file):
            return "dev"
        # Editable installs place a <name>.egg-info next to the src tree.
        import pathlib

        pkg_path = pathlib.Path(pkg_file).resolve()
        # Walk up to find the package root (src/servonaut → src → project root)
        for ancestor in pkg_path.parents:
            if list(ancestor.glob("*.egg-info")):
                return "dev"
            # Stop searching beyond 4 levels up.
            if len(pkg_path.parents) - list(pkg_path.parents).index(ancestor) > 4:
                break
    except Exception:
        pass

    return "stable"


def _resolve_account_labels(app: Any) -> Optional[Dict[str, List[str]]]:
    """Account labels per provider for the handshake, or None without accounts.

    Labels only: never account ids, profile names or credentials.
    """
    registry = getattr(app, "accounts", None) if app is not None else None
    if registry is None:
        return None
    from servonaut.services.accounts.headless import account_labels
    return account_labels(registry)


def _resolve_providers_configured(app: Any) -> List[str]:
    """Return sorted list of provider names that have at least one service wired.

    Per wire format v1.0 spec:
    - ``"aws"``      → an AWS account or aws_object_storage_service
    - ``"hetzner"``  → a Hetzner account or hetzner_object_storage_service
    - ``"ovh"``      → an OVH account or ovh_object_storage_service
    - any registered provider (for example ``"gcp"``) → one of its accounts

    With an account registry any usable account counts (the primary one
    may be down while another serves), computed exactly as the headless
    relay does; without one, the provider's service. If ``app`` is None or
    any attribute is absent the provider is omitted.
    """
    if app is None:
        return []
    registry = getattr(app, "accounts", None)
    if registry is not None:
        from servonaut.services.accounts.headless import usable_providers

        return usable_providers(registry)
    return sorted(
        provider for provider in ("aws", "hetzner", "ovh")
        if getattr(app, f"{provider}_service", None) is not None
        or getattr(app, f"{provider}_object_storage_service", None) is not None
    )


# A token source: either a literal string (legacy / headless mode where
# the token is captured from an env var and there's no AuthService to
# refresh it) or a callable returning the current bearer. The callable
# form is what RelayManager passes — it closes over the AuthService so
# every heartbeat/POST/JWT-fetch picks up token rotations performed by
# the OAuth refresh path. Snapshotting a string here would silently use
# a stale bearer for the lifetime of the listener (>=session lifetime).
TokenSource = Union[str, Callable[[], Optional[str]]]


class _HubRejectedError(Exception):
    """The Mercure hub did not open an event stream for the subscribe request.

    Raised instead of ``httpx.HTTPStatusError`` because the message of that
    error embeds the request URL, and the hub URL carries the subscriber JWT
    as a query parameter. Only the status and content type travel with it.
    """

    def __init__(self, status_code: int, content_type: str = "") -> None:
        detail = f"HTTP {status_code}"
        if content_type:
            detail += f" with content type {content_type!r}"
        super().__init__(detail)
        self.status_code = status_code


def _is_event_stream(response: "httpx.Response") -> bool:
    content_type = response.headers.get("content-type", "").partition(";")[0]
    return content_type.strip().lower() == "text/event-stream"


class RelayListener:
    """Subscribes to a Mercure hub topic and dispatches commands to RelayExecutors."""

    # Refresh the Mercure subscriber JWT a bit before the 1h backend TTL.
    _MERCURE_JWT_REFRESH_SECONDS = 3000

    # Topic suffixes we subscribe to. The Mercure hub accepts repeated
    # ``topic`` query params, so we subscribe to both in a single SSE
    # connection.
    #
    # Dual-publish contract (servonaut.dev 2026-05-24, PR #74):
    # the server publishes the SAME payload to BOTH topics during the
    # transition window. We dedup by ``tool_call_id`` (preferred — the
    # load-bearing idempotency key for AI tool calls) falling back to
    # the top-level ``id`` (CommandRequest events). Two separate
    # ``hub->publish()`` calls server-side generate distinct Mercure
    # event ids, so event.id-based dedup would NOT work — domain-level
    # dedup is the only reliable path.
    _TOPIC_SUFFIXES = ("commands", "ai-tool-calls")
    _VAULT_EVENT_TYPES = frozenset({
        "vault.recipient_pending", "vault.grant_received", "vault.rotation_required",
        "vault.rotated", "vault.item_changed", "vault.exposure_opened",
        "vault.device_pending", "vault.device_approval_progress",
        "ssh_ca.enrollment_requested", "ssh_ca.krl_updated",
    })

    # Bounded LRU dedup. 256 entries × ~50 bytes ≈ 13 KB worst-case.
    # TTL of 5 minutes is wildly more than enough for the microsecond
    # gap between two dual-publish arrivals; the bound + TTL together
    # ensure a long-lived listener can't accumulate memory.
    _DEDUP_MAX_ENTRIES = 256
    _DEDUP_TTL_SECONDS = 300

    def __init__(self, executors, base_url: str, mercure_url: str,
                 auth_token: TokenSource, user_id: str,
                 heartbeat_interval: int = 30,
                 on_connected=None, on_disconnected=None,
                 on_session_expired=None,
                 on_degraded=None,
                 on_update_required: Optional[
                     Callable[[str], Awaitable[None]]
                 ] = None,
                 heartbeat_rejection_alert_after: int = (
                     DEFAULT_HEARTBEAT_REJECTION_ALERT_AFTER
                 ),
                 refresh_callback: Optional[
                     Callable[[], Awaitable[bool]]
                 ] = None,
                 session_alive: Optional[Callable[[], bool]] = None,
                 providers_configured: Union[
                     None, List[str], Callable[[], List[str]]
                 ] = None,
                 ai_tool_executor=None,
                 agent_calls: Optional["AgentCallRunner"] = None,
                 probe_bridge=None,
                 accounts: Union[
                     None, Dict[str, List[str]],
                     Callable[[], Optional[Dict[str, List[str]]]],
                 ] = None,
                 vault_event_handler: Optional[
                     Callable[[dict], Awaitable[None]]
                 ] = None) -> None:
        if not HAS_HTTPX_SSE:
            raise ImportError(
                "httpx-sse required. Install with: pip install 'servonaut[relay]'"
            )
        # Every heartbeat, token fetch and result POST carries a token to one
        # of these URLs, so refuse plain http to another machine here too,
        # whichever caller built the listener.
        validate_relay_urls(base_url, mercure_url)
        self._executors = executors
        self._base_url = base_url.rstrip('/')
        self._mercure_url = mercure_url.rstrip('/')
        # Normalise to a provider callable. A bare string gets wrapped in a
        # zero-arg lambda so the rest of the code has one shape to handle.
        if callable(auth_token):
            self._token_provider: Callable[[], Optional[str]] = auth_token
        else:
            captured = auth_token
            self._token_provider = lambda: captured
        self._user_id = user_id
        self._vault_event_handler = vault_event_handler
        self._vault_topic_advertised = False
        self._heartbeat_interval = heartbeat_interval
        self._last_event_id: str | None = None
        self._running = False
        # Set by stop(), including a stop() that arrives before run().
        self._stop_requested = False
        # The loop running run() and its subscribe and heartbeat tasks, so
        # stop() can end them instead of waiting for an idle SSE read.
        self._loop: asyncio.AbstractEventLoop | None = None
        self._loop_tasks: tuple[asyncio.Future, ...] = ()
        # Bounded LRU of idempotency keys we've already processed; entries
        # carry a monotonic "first seen" timestamp so the TTL sweep can
        # evict stale rows even if the size bound never kicks in.
        self._seen_event_keys: "OrderedDict[str, float]" = OrderedDict()
        self._client: httpx.AsyncClient | None = None
        self._mercure_jwt: str | None = None
        self._mercure_jwt_fetched_at: float = 0.0
        # Stable per-instance client identifier used for heartbeats. Backend
        # constraint: `^[a-zA-Z0-9_\-]+$`, max 64 chars.
        self._client_id = self._derive_client_id()
        # Lifecycle callbacks — optional async hooks fired exactly once each
        # on first successful heartbeat and once on final teardown. Used by
        # the TUI's RelayManager to drive the reactive status indicator.
        self._on_connected = on_connected
        self._on_disconnected = on_disconnected
        self._on_session_expired = on_session_expired
        self._on_update_required = on_update_required
        self._connected_hook_fired = False
        # Fired exactly once per listener lifetime so we don't bombard
        # the manager with repeat session-expired callbacks if the
        # heartbeat loop runs another tick before stop() lands.
        self._session_expired_hook_fired = False
        self._update_required_logged = False
        self._update_required_hook_fired = False
        # Heartbeat 401/403s that a refresh did not cure while the session
        # stays valid, counted since the last accepted heartbeat. Once the
        # count reaches the threshold the relay is reported as not
        # delivering (relay.log event, warning, ``on_degraded``), once per
        # streak; the next accepted heartbeat fires ``on_connected`` again.
        self._on_degraded = on_degraded
        self._rejection_alert_after = self._positive_threshold(
            heartbeat_rejection_alert_after,
        )
        self._heartbeat_rejections = 0
        self._delivery_degraded = False
        # Optional callback that exchanges the stored refresh_token for a
        # fresh access_token + refresh_token pair. The listener invokes it
        # on a 401/403 BEFORE declaring the session expired so a
        # locally-stale access_token (the user closed the CLI overnight and
        # came back the next day) is healed transparently. Returns True iff
        # the token provider now serves a fresh bearer. None = legacy
        # behaviour: any 401/403 immediately means session expired.
        self._refresh_callback = refresh_callback
        # Optional probe asked after a heartbeat 401/403 that the refresh
        # did not cure: True means the credentials are still valid (the
        # refresh failed transiently, or something in front of the API
        # refused the request), so the heartbeat retries on its normal
        # interval. None = no way to tell, so the rejection is final; that
        # is the env-token mode, where nothing can be refreshed either.
        self._session_alive = session_alive
        # Wire format v1.0: the providers with a usable account and each
        # provider's account labels ({"aws": [...], ...}; None = not sent).
        # Either may be a callable, read for every handshake and heartbeat,
        # so an account added, renamed or removed in the settings is
        # advertised without restarting the relay.
        self._providers_source = providers_configured
        self._accounts_source = accounts
        self._last_providers: List[str] = []
        self._last_accounts: Optional[Dict[str, List[str]]] = None
        # The release channel resolves once, at construction time.
        self._release_channel: str = _resolve_release_channel()
        # Tracks whether the server has accepted the initial handshake.
        # Until it has, every heartbeat tick posts the handshake, so one
        # rejected by a transient failure is not lost.
        self._handshake_sent: bool = False
        # Optional RelayAIToolExecutor. When set, AI chat tool calls
        # dispatched on /cli/{uid}/ai-tool-calls are executed here
        # (headless `servonaut connect` sessions). When None — the TUI's
        # in-process listener — those events are skipped, because the
        # chat panel already executes them from the chat-stream SSE
        # ``tool_call`` event; wiring both would double-execute.
        self._ai_tool_executor = ai_tool_executor
        # Optional AgentCallRunner, wired by the open app: it answers the
        # calls of AI agents in the background and asks on screen before one
        # changes something. Closed when the listener stops.
        self._agent_calls = agent_calls
        # Server time minus local time, learned from our API responses.
        self._server_clock_offset: Optional[float] = None
        # Optional AIToolBridge dedicated to proactive-monitoring probes
        # (command envelopes with source == "proactive"). Wired in BOTH
        # headless connect AND the TUI's in-process listener — the
        # source discriminator is what makes TUI execution safe against
        # chat double-runs. Probe results POST to the command-result
        # route (NOT the chat tool-result route). When None, probes are
        # still ALWAYS answered — with a status="error" result — so the
        # server fails fast instead of burning the relay TTL per probe.
        self._probe_bridge = probe_bridge

    @property
    def client_id(self) -> str:
        """Hostname-derived client id currently being sent in heartbeats."""
        return self._client_id

    def _providers_configured(self) -> List[str]:
        """The providers to advertise now (the last known ones if reading fails)."""
        try:
            source = self._providers_source
            value = source() if callable(source) else source
            self._last_providers = sorted(value or [])
        except Exception:  # noqa: BLE001 - never lose a heartbeat over it
            logger.debug("Reading the configured providers failed", exc_info=True)
        return list(self._last_providers)

    def _account_labels(self) -> Optional[Dict[str, List[str]]]:
        """Each provider's account labels now, or None when not advertised."""
        try:
            source = self._accounts_source
            value = source() if callable(source) else source
            self._last_accounts = (
                None if value is None
                else {provider: list(labels) for provider, labels in value.items()}
            )
        except Exception:  # noqa: BLE001 - never lose a heartbeat over it
            logger.debug("Reading the account labels failed", exc_info=True)
        return self._last_accounts

    def _build_handshake(self) -> dict:
        """Build the v1.0 ``cli.handshake`` payload.

        Sent exactly once per listener lifetime on the first heartbeat
        iteration. The server ignores unknown keys for backward compat;
        older servers that don't know the new fields accept the POST silently.
        """
        import servonaut

        handshake = {
            "type": "cli.handshake",
            "version": getattr(servonaut, "__version__", "unknown"),
            "cli_release_channel": self._release_channel,
            "providers_configured": self._providers_configured(),
            # v2.15.0: capability bit flipped True — CLI now consumes the
            # tool_catalog SSE event and routes all 60 catalog tools via
            # _LOCAL_TOOL_HANDLERS / _RELAY_TOOL_TO_TYPE (PR5').
            "capabilities": {"supports_dynamic_catalog": True},
            "client_id": self._client_id,
        }
        accounts = self._account_labels()
        if self._vault_event_handler is not None:
            handshake["capabilities"]["supports_vault_events"] = True
        if accounts is not None:
            # Which accounts servers can be addressed by ("<account>/<name>").
            handshake["accounts"] = accounts
        return handshake

    def _build_heartbeat(self) -> dict:
        """Build the v1.0 ``cli.heartbeat`` payload (minimal shape).

        Sent on every heartbeat tick after the initial handshake. It carries
        the current account labels too, so a change made in the settings
        reaches the service on the next tick.
        """
        heartbeat = {
            "type": "cli.heartbeat",
            "providers_configured": self._providers_configured(),
            "client_id": self._client_id,
        }
        accounts = self._account_labels()
        if accounts is not None:
            heartbeat["accounts"] = accounts
        return heartbeat

    def _get_auth_token(self) -> str:
        """Resolve the current bearer via the token provider.

        Called on every heartbeat, every command-result POST, and every
        Mercure JWT fetch — so a token rotation by the OAuth refresh
        path is picked up immediately without having to recreate the
        listener. Raises if the provider yields an empty token (the
        user has been logged out / refresh failed); the caller's
        try/except converts this to the same warning path as a 401.
        """
        try:
            token = self._token_provider()
        except Exception as exc:
            raise RuntimeError(f"token provider raised: {exc}") from exc
        if not token:
            raise RuntimeError("auth token is empty (logged out or refresh failed)")
        return token

    async def _authed_request(
        self,
        method: str,
        url: str,
        *,
        allow_refresh: bool = True,
        **kwargs: Any,
    ) -> "httpx.Response":
        """Issue an authenticated request with one refresh-on-401 retry.

        Bypasses :class:`APIClient` because the relay listener owns its
        own ``httpx.AsyncClient`` (it has to — the SSE subscription holds
        the client open for the listener's lifetime). Reimplements the
        same retry-once contract here so a locally-stale access_token
        doesn't surface as a phantom "session expired" — the same bug
        that prompted the OAuth refresh-race fix on
        :class:`servonaut.services.auth_service.AuthService`.

        Retry rules:
        - On 401 or 403 AND a ``refresh_callback`` is configured, invoke
          it once. If it returns True (the provider now serves a fresh
          bearer), re-stamp the Authorization header and retry the
          request exactly once. The caller observes the retry result.
        - Without a ``refresh_callback`` (legacy headless paths), or with
          ``allow_refresh=False``, the original response is returned
          as-is. The 401-handler in :meth:`_heartbeat_loop` then decides.
        - Network-layer exceptions propagate to the caller unchanged.
        """
        headers = client_request_headers(kind="relay")
        headers.update(kwargs.pop("headers", {}) or {})
        headers["Authorization"] = f"Bearer {self._get_auth_token()}"
        # Dispatch via the verb-named attribute (``self._client.post`` /
        # ``self._client.get``) rather than ``self._client.request``
        # because the existing test suite — and any reasonable consumer
        # mocking out the listener — patches those explicit methods.
        verb = method.lower()
        send = getattr(self._client, verb)
        response = await send(url, headers=headers, **kwargs)
        if (
            response.status_code in (401, 403)
            and allow_refresh
            and self._refresh_callback is not None
        ):
            try:
                refreshed = await self._refresh_callback()
            except Exception as exc:
                logger.warning("Relay refresh_callback raised: %s", exc)
                refreshed = False
            if refreshed:
                # Re-stamp with the now-rotated bearer and retry once.
                try:
                    headers["Authorization"] = f"Bearer {self._get_auth_token()}"
                except RuntimeError:
                    # Token provider went empty even though refresh
                    # reported success — race with logout(). Treat as
                    # session expired by returning the original response.
                    return response
                response = await send(url, headers=headers, **kwargs)
        self._learn_server_clock(response)
        return response

    def _learn_server_clock(self, response: Any) -> None:
        """Remember how far the server's clock is from ours (latest answer wins)."""
        headers = getattr(response, "headers", None)
        date = headers.get("date") if headers is not None else None
        if not isinstance(date, str):
            return
        try:
            moment = parsedate_to_datetime(date)
            if moment.tzinfo is None:
                moment = moment.replace(tzinfo=timezone.utc)
            self._server_clock_offset = moment.timestamp() - time.time()
        except (TypeError, ValueError, OverflowError, OSError):
            return

    def _respond_by(self, raw: dict, ttl: int) -> Optional[float]:
        """The :func:`time.monotonic` deadline for answering an agent's call.

        ``None`` when the window is already over, as for an event replayed
        after a reconnect. ``created_at`` only shortens the window, and only
        once the server's clock is known: the local clock may be wrong.
        """
        window = float(ttl)
        created = _iso_timestamp(raw.get("created_at"))
        if created is not None and self._server_clock_offset is not None:
            server_now = time.time() + self._server_clock_offset
            remaining = created + ttl - server_now + _CLOCK_TOLERANCE_SECONDS
            window = min(window, remaining)
        if window <= 0:
            return None
        return time.monotonic() + window

    @staticmethod
    def _positive_threshold(value: object) -> int:
        """Coerce a configured alert threshold to an int of at least 1."""
        try:
            return max(1, int(value))
        except (TypeError, ValueError):
            logger.warning(
                "Ignoring invalid relay.heartbeat_rejection_alert_after=%r; "
                "using %d",
                value, DEFAULT_HEARTBEAT_REJECTION_ALERT_AFTER,
            )
            return DEFAULT_HEARTBEAT_REJECTION_ALERT_AFTER

    @staticmethod
    def _derive_client_id() -> str:
        """Build a backend-compatible client id from hostname + a random suffix."""
        try:
            host = socket.gethostname() or "cli"
        except Exception:
            host = "cli"
        host = re.sub(r"[^a-zA-Z0-9]+", "-", host).strip("-").lower() or "cli"
        return f"{host[:48]}-{secrets.token_hex(4)}"

    async def run(self) -> None:
        """Run the subscribe and heartbeat loops until the listener stops.

        Returns normally after :meth:`stop`, which cancels the loops. The
        gather ends with the first loop that finishes cancelled, on purpose:
        a loop still busy in a hook must not hold ``run()`` up (the TUI
        manager's session-expired hook runs in the heartbeat task and, via
        the manager's stop, waits for the task running ``run()``).

        If that task is itself cancelled, the cancellation propagates once
        cleanup is done, also when :meth:`stop` was called as well. Python
        3.10 cannot tell those two apart after a :meth:`stop`, so there
        ``run()`` then returns normally. After an earlier :meth:`stop`,
        ``run()`` returns at once.
        """
        if self._stop_requested:
            return
        self._running = True
        self._loop = asyncio.get_running_loop()
        async with httpx.AsyncClient(timeout=httpx.Timeout(10.0, read=None)) as client:
            self._client = client
            self._loop_tasks = (
                asyncio.ensure_future(self._listen_forever()),
                asyncio.ensure_future(self._heartbeat_loop()),
            )
            try:
                await asyncio.gather(*self._loop_tasks)
            except asyncio.CancelledError:
                self._running = False
                if self._cancelled_by_caller():
                    raise
            finally:
                self._close_agent_calls()
                self._loop_tasks = ()
                self._loop = None
                self._client = None
                await self._safe_fire_disconnected()

    def _cancelled_by_caller(self) -> bool:
        """Whether a cancellation out of the loop gather targets ``run()``'s task.

        :meth:`stop` cancels only the loop tasks, which also surfaces as a
        ``CancelledError`` here; that one ends ``run()`` normally. On Python
        3.11+ a cancel aimed at the task running ``run()`` leaves
        ``cancelling()`` non-zero. Python 3.10 has no such counter, so there
        a cancellation is the caller's unless :meth:`stop` was requested.
        """
        task = asyncio.current_task()
        cancelling = getattr(task, "cancelling", None)
        if cancelling is not None:
            return cancelling() > 0
        return not self._stop_requested

    async def _fetch_mercure_jwt(self) -> str:
        """Fetch a short-lived Mercure subscriber JWT from the backend.

        The Mercure hub authenticates subscribers via a JWT with a
        `mercure.subscribe` claim, *not* via the OAuth bearer used for the
        rest of the API. The backend endpoint mints one scoped to this user's
        private topic `/cli/{user_id}/commands`.
        """
        url = f"{self._base_url}/api/cli/mercure-token"
        response = await self._authed_request("GET", url, timeout=10.0)
        response.raise_for_status()
        payload = response.json()
        token = payload.get("token")
        if not isinstance(token, str) or not token:
            raise RuntimeError(
                f"mercure-token endpoint returned no token (payload keys: {list(payload.keys())})"
            )
        self._mercure_jwt = token
        topics = payload.get("topics")
        self._vault_topic_advertised = (
            isinstance(topics, list)
            and f"/cli/{self._user_id}/vault-events" in topics
        )
        self._mercure_jwt_fetched_at = time.monotonic()
        return token

    async def _ensure_mercure_jwt(self) -> str:
        """Return a cached Mercure JWT, refreshing before it expires."""
        age = time.monotonic() - self._mercure_jwt_fetched_at
        if self._mercure_jwt is None or age >= self._MERCURE_JWT_REFRESH_SECONDS:
            return await self._fetch_mercure_jwt()
        return self._mercure_jwt

    def _topic_urls(self) -> list[str]:
        """Return every Mercure topic URL this listener subscribes to."""
        suffixes = self._TOPIC_SUFFIXES
        if self._vault_event_handler is not None and self._vault_topic_advertised:
            suffixes += ("vault-events",)
        return [
            f"/cli/{self._user_id}/{suffix}" for suffix in suffixes
        ]

    async def _listen_forever(self) -> None:
        """SSE subscribe loop with exponential backoff on failure.

        The backoff resets only once the hub has opened an event stream.
        A hub 401 means it rejected the subscriber JWT, so the cached token
        is dropped. The first rejection since the last accepted subscription
        reconnects at once with a freshly minted token: a token that went
        stale while cached is the usual cause, and waiting would only leave
        the relay deaf. A further 401 waits ``max_backoff``, so a hub that
        refuses fresh tokens as well is not hammered, and the first of those
        is written to the relay log, where a ``--bg`` user can see it.
        """
        backoff = 1
        max_backoff = 30
        hub_401_streak = 0  # 401s since the hub last accepted a subscription

        while self._running:
            retry_now = False
            try:
                mercure_jwt = await self._ensure_mercure_jwt()
                topics = self._topic_urls()

                # Mercure accepts the subscriber JWT via the `authorization`
                # query parameter (not HTTP Bearer). Caddy's Mercure module
                # redacts this parameter in access logs (see Caddyfile log
                # filter) so it does not leak to disk.
                # Repeated ``topic`` params subscribe to multiple topics on
                # one connection — list-of-tuples form lets httpx emit two
                # ``topic=...`` query params per the Mercure spec.
                params: list[tuple[str, str]] = [
                    ("topic", topic) for topic in topics
                ]
                params.append(("authorization", mercure_jwt))
                headers = client_request_headers(kind="relay")
                if self._last_event_id:
                    headers["Last-Event-ID"] = self._last_event_id

                async with aconnect_sse(
                    self._client, "GET", self._mercure_url,
                    params=params,
                    headers=headers,
                ) as event_source:
                    # httpx-sse never raises for an error status, so a
                    # rejected subscription must be caught here, before it
                    # is reported as connected or resets the backoff.
                    # Hub responses (including HTTP 426 from a proxy or hub)
                    # always take the normal backoff path rather than
                    # stopping the relay.
                    response = event_source.response
                    if not response.is_success or not _is_event_stream(response):
                        raise _HubRejectedError(
                            response.status_code,
                            "" if not response.is_success
                            else response.headers.get("content-type", ""),
                        )
                    backoff = 1  # Reset once the hub accepted the subscription
                    hub_401_streak = 0
                    logger.info("Connected to Mercure hub, topics: %s", topics)
                    print("Connected to relay. Waiting for commands...")  # noqa: foreground only

                    async for event in event_source.aiter_sse():
                        if not self._running:
                            return
                        if event.id:
                            self._last_event_id = event.id
                        if event.data:
                            await self._handle_event(event.data)

            except _HubRejectedError as e:
                if e.status_code == 401:
                    # Force a fresh subscriber JWT on the next attempt.
                    self._mercure_jwt = None
                    hub_401_streak += 1
                    self._report_hub_401(hub_401_streak, max_backoff)
                    if hub_401_streak == 1:
                        retry_now = True
                    else:
                        backoff = max_backoff
                else:
                    logger.error("Mercure hub rejected the subscription: %s", e)
            except httpx.HTTPStatusError as e:
                # Raised by the subscriber-token fetch; hub responses are
                # handled above.
                if response_is_update_required(e.response):
                    await self._handle_update_required(
                        e.response, status=e.response.status_code,
                    )
                    return
                if e.response.status_code == 401:
                    logger.error(
                        "401 from %s — the OAuth token may have expired; "
                        "forcing a JWT refresh",
                        e.request.url,
                    )
                    # Force a fresh subscriber JWT on the next loop
                    self._mercure_jwt = None
                    backoff = max_backoff
                else:
                    logger.error("HTTP error fetching the Mercure token: %s", e)
            except Exception as e:
                logger.error("Mercure connection error: %s", e)

            if self._running and not retry_now:
                logger.info("Reconnecting in %ds...", backoff)
                await asyncio.sleep(backoff)
                backoff = min(backoff * 2, max_backoff)

    @staticmethod
    def _report_hub_401(streak: int, retry_seconds: int) -> None:
        """Log a hub 401; ``streak`` counts them since the last accepted subscription."""
        if streak == 1:
            logger.warning(
                "Mercure hub rejected the subscriber token (401); "
                "retrying once with a fresh token",
            )
            return
        logger.error("Mercure hub rejected a fresh subscriber token (401)")
        if streak == 2:
            # Once per streak: the retries that follow repeat every
            # ``retry_seconds`` and would flood the lifecycle log.
            log_relay_event(
                "hub_rejected", status=401,
                detail=(
                    "The relay hub refuses fresh subscriber tokens; "
                    f"retrying every {retry_seconds} s."
                ),
            )

    @staticmethod
    def _extract_dedup_key(raw: dict) -> Optional[str]:
        """Return a stable idempotency key for an inbound event, or None.

        Preference order:
        1. ``tool_call_id`` (top-level or nested in ``payload``) — the
           load-bearing key for AI tool calls.
        2. Top-level ``id`` — the request id for CommandRequest events.

        Returning None means "no idempotency basis" — caller should process
        the event without dedup (better one execution than zero).
        """
        tcid = raw.get("tool_call_id")
        if not isinstance(tcid, str) or not tcid:
            payload = raw.get("payload")
            if isinstance(payload, dict):
                nested = payload.get("tool_call_id")
                if isinstance(nested, str) and nested:
                    tcid = nested
        if isinstance(tcid, str) and tcid:
            return f"tcid:{tcid}"
        rid = raw.get("id")
        if isinstance(rid, str) and rid:
            return f"id:{rid}"
        event_id = raw.get("event_id")
        if isinstance(event_id, str) and event_id:
            return f"event:{event_id}"
        return None

    def _dedup_should_process(self, key: Optional[str]) -> bool:
        """Bounded-LRU dedup check. True if the event is new.

        Side effects:
        - Evicts TTL-expired entries on every call (O(n) scan, n ≤ 256).
        - On hit: returns False; entry stays in the LRU (so a 3rd or
          4th republish during the same window also skips).
        - On miss: records the key, evicts oldest if over the size bound.
        """
        if key is None:
            return True  # Cannot dedup an event with no idempotency key.
        now = time.monotonic()
        # Drop anything past TTL — cheap because OrderedDict iterates in
        # insertion order so we can stop at the first non-expired entry.
        expired_cutoff = now - self._DEDUP_TTL_SECONDS
        while self._seen_event_keys:
            oldest_key, first_seen = next(iter(self._seen_event_keys.items()))
            if first_seen >= expired_cutoff:
                break
            self._seen_event_keys.popitem(last=False)
        if key in self._seen_event_keys:
            return False
        self._seen_event_keys[key] = now
        # Enforce hard cap regardless of TTL — protects against a flood of
        # unique-id events from filling memory between TTL sweeps.
        while len(self._seen_event_keys) > self._DEDUP_MAX_ENTRIES:
            self._seen_event_keys.popitem(last=False)
        return True

    async def _handle_event(self, data: str) -> None:
        """Parse an SSE event payload and dispatch to executor."""
        try:
            raw = json.loads(data)
            if not isinstance(raw, dict):
                return

            # Dual-publish dedup. The server publishes the same payload to
            # /commands AND /ai-tool-calls during the transition window;
            # without this guard a single logical event would dispatch twice.
            dedup_key = self._extract_dedup_key(raw)
            if not self._dedup_should_process(dedup_key):
                logger.debug(
                    "Skipping duplicate event (dedup_key=%s) — dual-publish "
                    "transition window", dedup_key,
                )
                return

            # Vault envelopes are scoped by the authenticated private topic;
            # they have no top-level user_id. Their data is only a hint for
            # signed REST reads, never a command or a consent decision.
            if raw.get("type") in self._VAULT_EVENT_TYPES:
                await self._handle_vault_hint(raw)
                return

            # Validate user_id matches the authenticated identity (mandatory).
            # The server publishes user_id as a JSON int (User::getId() in PHP)
            # while ``self._user_id`` arrives as a string from
            # ``_extract_user_id``; compare on string form so the int/str split
            # at the wire boundary doesn't reject legitimate events.
            event_user_id = raw.get("user_id", "")
            if str(event_user_id) != str(self._user_id):
                logger.warning(
                    "Rejected event with missing/mismatched user_id (expected %s, got %r)",
                    self._user_id,
                    event_user_id,
                )
                return

            ttl = _ttl_of(raw)

            raw_type = raw.get("type")

            # Proactive-monitoring probes are discriminated FIRST: their
            # command envelopes carry ``source: "proactive"`` (contract
            # §F.1). They execute via the dedicated probe bridge and
            # post to the command-result route — in the TUI's in-process
            # listener too, where chat tool calls are skipped. The
            # discriminator is what keeps those two behaviours from
            # colliding.
            if raw.get("source") == "proactive":
                await self._handle_proactive_probe(raw)
                return

            # Proactive REMEDIATION dispatches (contract Phase 3) carry
            # ``source: "proactive_remediation"``. They only ever arrive
            # after the user confirmed a server-signed preview in the
            # TUI, but the CLI still enforces its own verb allowlist +
            # payload validation — the server never ships command text.
            if raw.get("source") == REMEDIATION_SOURCE:
                await self._handle_proactive_remediation(raw)
                return

            # AI chat tool calls are discriminated next, before the
            # CommandType parse: the dispatch envelope carries a
            # ``tool_call_id`` (web-console CommandRequests never do), and
            # several AI tool names collide with the 8 relay verbs
            # (run_command, get_logs, transfer_file, deploy, …). Without
            # this check a colliding AI dispatch would execute down the
            # web-console path — skipping the AI guard policy + audit and
            # posting its result to the wrong endpoint (the command-result
            # route only matches web-console v4 ids), so the AI turn would
            # time out despite the command having run.
            #
            # With an executor wired (headless `servonaut connect`), the
            # call executes here; without one (the TUI's in-process
            # listener), it's skipped — the chat panel executes its own
            # conversations from the chat-stream SSE ``tool_call`` event,
            # and executing the Mercure copy too would double-run the tool.
            #
            # A verb event with no ``tool_call_id`` is classified by its
            # ``source``: ``proactive`` and ``proactive_remediation`` were
            # handled above; any other value, or none, is a call from an AI
            # agent connected to the hosted MCP, so it follows the policy
            # ``relay.ai_tool_auto_approve`` like an AI chat tool call. The open
            # app asks on screen above that level; ``servonaut connect`` refuses.
            if self._carries_tool_call_id(raw):
                if self._ai_tool_executor is not None:
                    await self._handle_ai_tool_call(raw)
                else:
                    logger.debug(
                        "Skipping AI tool-call event type=%r (no executor "
                        "wired; chat panel owns execution): id=%s",
                        raw_type, raw.get("id"),
                    )
                return

            # What is left is a call of an AI agent. One replayed after its
            # window closed is neither run nor answered: nobody waits for it.
            respond_by = self._respond_by(raw, ttl)
            if respond_by is None:
                logger.info(
                    "Ignoring an expired agent call type=%r id=%s",
                    raw_type, raw.get("id"),
                )
                return

            try:
                command_type = CommandType(raw_type)
            except ValueError:
                await self._handle_agent_tool(raw, respond_by)
                return

            work = self._run_agent_verb(raw, command_type, ttl, respond_by)
            if self._agent_calls is None:
                await work
            elif not self._agent_calls.submit(work):
                await self._refuse_busy_verb(raw, command_type)
        except Exception as e:
            logger.error("Failed to handle event: %s — data length: %d", e, len(data))

    async def _handle_agent_tool(self, raw: dict, respond_by: float) -> None:
        """An agent's call of a tool that is not one of the relay verbs."""
        from servonaut.services.relay_tool_executor import is_ai_tool_call_event

        # Legacy (pre-enrichment) AI dispatches carry no tool_call_id; a
        # non-CommandType name + an id is the remaining marker.
        if is_ai_tool_call_event(raw):
            if self._ai_tool_executor is not None:
                await self._handle_ai_tool_call(raw)
                return
            runner = self._agent_calls
            if runner is not None:
                if not runner.submit(runner.run_tool(raw, respond_by)):
                    await runner.refuse_busy(raw)
                return
        logger.debug(
            "Skipping non-relay event type=%r on commands channel "
            "(handled by ai_tool_bridge): id=%s",
            raw.get("type"), raw.get("id"),
        )

    async def _refuse_busy_verb(self, raw: dict, command_type: CommandType) -> None:
        from servonaut.services.relay_agent_calls import (
            TOO_MANY_REASON, TOO_MANY_TEXT,
        )

        request = CommandRequest(
            id=str(raw.get("id") or ""),
            user_id=raw.get("user_id", ""),
            type=command_type,
            target_server_id=str(raw.get("target_server_id") or ""),
            payload=raw.get("payload", {}),
        )
        await self._reject_verb(request, TOO_MANY_REASON, TOO_MANY_TEXT)

    async def _reject_verb(
        self, request: CommandRequest, reason: str, refusal: str,
    ) -> None:
        """Audit a relay verb that was not run and answer it."""
        logger.info("Relay command refused: %s", refusal)
        audit = getattr(self._executors, "_audit_refusal", None)
        if callable(audit):
            audit(
                request, request.type.value, request.target_server_id,
                request.payload.get("command") if isinstance(request.payload, dict) else None,
                reason,
            )
        await self._post_result(CommandResponse(
            request_id=request.id, status="rejected", error_message=refusal,
        ))

    async def _run_agent_verb(
        self, raw: dict, command_type: CommandType, ttl: int, respond_by: float,
    ) -> None:
        """Gate, run and answer one relay verb of an AI agent."""
        try:
            request = CommandRequest(
                id=raw["id"],
                user_id=raw.get("user_id", ""),
                type=command_type,
                target_server_id=raw["target_server_id"],
                payload=raw.get("payload", {}),
                ttl_seconds=ttl,
                # An AI agent's call: the team's rules and the guard apply.
                from_agent=True,
            )
            approval = await self._allow_agent_verb(request, respond_by)
            if approval is None:
                return
            if approval == "on_screen":
                # The run only gets what the answer left of the window.
                left = int(respond_by - time.monotonic())
                request.ttl_seconds = max(1, min(ttl, left))
            start = time.monotonic()
            status = "error"
            try:
                response = await self._executors.execute(request)
                status = response.status
            finally:
                audit = getattr(self._executors, "_audit_agent_verb", None)
                if callable(audit):
                    audit(request, approval, status)
            elapsed_ms = int((time.monotonic() - start) * 1000)
            response = replace(response, execution_time_ms=elapsed_ms)

            status_icon = "v" if response.status == "success" else "x"
            msg = (f"[{request.type.value}] {request.target_server_id}: "
                   f"{status_icon} ({elapsed_ms}ms)")
            logger.info("Relay command: %s", msg)
            print(f"  {msg}")

            await self._post_result(response)
        except Exception as e:
            logger.error("Failed to run relay command %s: %s", raw.get("id"), e)

    async def _allow_agent_verb(
        self, request: CommandRequest, respond_by: float,
    ) -> Optional[str]:
        """Who allows the verb to run: ``policy`` or ``on_screen``.

        ``None`` when it may not run; the refusal has then been answered.
        """
        from servonaut.services.relay_tool_executor import (
            AgentVerbDecision, agent_verb_gate,
        )

        config_manager = getattr(self._executors, "_config_manager", None)
        if config_manager is None:
            decision = AgentVerbDecision(
                refusal="This action needs approval; no settings are available here.",
            )
        else:
            decision = await agent_verb_gate(
                self._executors, config_manager, request.type,
                request.payload, request.target_server_id,
            )
        if decision.refusal is None:
            if decision.command is not None:
                request.payload = {**request.payload, "command": decision.command}
            return "policy"
        refusal, reason = decision.refusal, "headless_policy_denied"
        if decision.tier is not None and self._agent_calls is not None:
            answer = await self._agent_calls.question(
                self._verb_question(request, decision.tier), respond_by,
            )
            if answer is None:
                return "on_screen"
            reason, refusal = answer
        await self._reject_verb(request, reason, refusal)
        return None

    @staticmethod
    def _verb_question(request: CommandRequest, tier: str):
        """The verb as the question on screen shows it: target server and payload."""
        from servonaut.services.ai_tool_bridge import ToolCall

        args = {"target_server_id": request.target_server_id}
        if isinstance(request.payload, dict):
            args.update(
                (key, value) for key, value in request.payload.items() if key not in args
            )
        return ToolCall(
            tool_call_id=request.id, tool=request.type.value, args=args,
            guard_level=tier,
        )

    async def _handle_vault_hint(self, raw: dict) -> None:
        handler = self._vault_event_handler
        if handler is None or not isinstance(raw.get("data"), dict):
            return
        if "user_id" in raw and str(raw["user_id"]) != str(self._user_id):
            return
        try:
            await handler(raw)
        except Exception as exc:
            # A verification error must not expose decrypted data or kill the
            # command subscription. Polling retries verified reads separately.
            logger.warning("Vault event refresh failed: %s", type(exc).__name__)

    async def _handle_proactive_probe(self, raw: dict) -> None:
        """Execute one monitoring probe and ALWAYS post a command-result.

        Contract (§F.1): dispatch rides the command relay with
        ``source: "proactive"``; the result POSTs to
        ``/api/cli/command-result/{id}`` with the CommandResponse shape.
        Silence burns the full relay TTL per probe server-side, so every
        path — including "this session can't execute probes" — answers.
        """
        request_id = str(raw.get("id") or "")
        tool = str(raw.get("type") or "")
        if not request_id:
            logger.warning(
                "Proactive probe envelope without id (keys: %s) — "
                "nothing to answer", sorted(raw.keys()),
            )
            return

        start = time.monotonic()
        status = "error"
        output = ""
        error_message = ""

        # Error messages LEAD with a snake_case slug (contract §F.1) —
        # the server surfaces the slug verbatim as the detector's
        # skipped[].reason, so it must come first, then ": detail".
        if self._probe_bridge is None:
            error_message = (
                "probe_executor_unavailable: this CLI session cannot "
                "execute monitoring probes"
            )
        elif not probe_tool_allowed(tool):
            error_message = (
                f"not_permitted: {tool} is denied by the unattended "
                f"probe policy (read-only probes only)"
            )
        else:
            try:
                from servonaut.services.relay_tool_executor import (
                    parse_mercure_tool_call,
                )
                call = parse_mercure_tool_call(raw)
                if call is None:
                    error_message = (
                        "invalid_probe_envelope: missing tool name or id"
                    )
                elif not probe_tool_allowed(call.tool):
                    # The pre-filter read ``type``; the bridge runs ``tool``.
                    error_message = (
                        f"not_permitted: {call.tool} is denied by the "
                        f"unattended probe policy (read-only probes only)"
                    )
                else:
                    filtered = filter_probe_args(call.tool, dict(call.args))
                    if filtered != call.args:
                        call = replace(call, args=filtered)
                    result = await self._probe_bridge.handle_tool_call(call)
                    output = str(result.result or "")
                    if result.status == "ok":
                        # Local chat handlers report failures as prose
                        # with status=ok — convert those to slugged
                        # probe errors so skip reasons stay meaningful.
                        slug_error = probe_error_from_tool_text(output)
                        if slug_error is not None:
                            error_message = slug_error
                            output = ""
                        else:
                            status = "success"
                            output = ensure_json_probe_output(output)
                    else:
                        # A refusal ("denied") is not a probe-contract
                        # status; it answers as an error, slugged from the
                        # tool's text like the ok-but-errorish case.
                        status = "timeout" if result.status == "timeout" else "error"
                        error_message = (
                            probe_error_from_tool_text(output)
                            or ensure_probe_error_slug(
                                str(result.error or output or ""),
                            )
                        )
                        output = ""
            except Exception as exc:  # noqa: BLE001 — must still answer
                logger.exception("Proactive probe %s failed: %s", tool, exc)
                error_message = f"probe_execution_failed: {exc}"

        elapsed_ms = int((time.monotonic() - start) * 1000)
        response = CommandResponse(
            request_id=request_id,
            status=status,
            output=output,
            error_message=error_message,
            execution_time_ms=elapsed_ms,
        )
        icon = "v" if status == "success" else "x"
        msg = f"[probe:{tool}] {raw.get('target_server_id', '')}: {icon} ({elapsed_ms}ms)"
        logger.info("Proactive probe: %s", msg)
        print(f"  {msg}")
        await self._post_result(response)

    async def _handle_proactive_remediation(self, raw: dict) -> None:
        """Execute one confirmed remediation and ALWAYS post a result.

        Mirrors the probe contract (silence burns the relay TTL), but the
        execution surface is the remediation verb allowlist — the command
        line is built locally from validated payload fields and judged on
        the remote exit code via the exit marker. Failure messages LEAD
        with a snake_case slug the server attaches as failure evidence.
        """
        from servonaut.services.remediation_executor import (
            RemediationValidationError,
            build_remediation_command,
            build_remediation_result,
            classify_failure,
            parse_exit_marker,
            wrap_with_exit_marker,
        )

        request_id = str(raw.get("id") or "")
        verb = str(raw.get("type") or "")
        payload = raw.get("payload") if isinstance(raw.get("payload"), dict) else {}
        if not request_id:
            logger.warning(
                "Remediation envelope without id (keys: %s) — nothing "
                "to answer", sorted(raw.keys()),
            )
            return

        start = time.monotonic()
        status = "error"
        output = ""
        error_message = ""

        from servonaut.services.remediation_executor import (
            LOCAL_DISPATCH_VERBS,
            WAF_DISPATCH_VERBS,
        )

        if self._executors is None:
            error_message = (
                "remediation_executor_unavailable: this CLI session "
                "cannot execute remediations"
            )
        elif verb == "unblock_ip":
            # The inverse of block_ip: undo a ban this fleet applied. Same
            # AWS-vs-on-box split, dispatched on the method from the handle.
            status, output, error_message = await self._execute_unblock_ip(
                raw, payload,
            )
        elif verb in WAF_DISPATCH_VERBS:
            # rate_limit / rate_limit_path edit the cloud-edge WebACL (boto3
            # wafv2), never the box. WebACL resolution + the rate rule run
            # CLI-side with the customer's own AWS creds.
            status, output, error_message = await self._execute_rate_limit(
                raw, payload, verb,
            )
        elif verb in LOCAL_DISPATCH_VERBS:
            # block_ip never becomes a command line — it dispatches to
            # the local curated IP-ban service (WAF/SG/NACL), which is
            # already audited via the ip_ban audit trail.
            status, output, error_message = await self._execute_block_ip(
                raw, payload,
            )
        else:
            try:
                command = build_remediation_command(verb, payload)
            except RemediationValidationError as exc:
                error_message = str(exc)
            else:
                try:
                    ttl = int(payload.get("timeout_seconds") or 180)
                except (TypeError, ValueError):
                    ttl = 180
                # Per-dispatch nonce so target-side output can't forge a
                # success line by echoing a static marker (see
                # remediation_executor._marker_prefix).
                marker_nonce = secrets.token_hex(8)
                request = CommandRequest(
                    id=request_id,
                    user_id=str(raw.get("user_id") or self._user_id),
                    type=CommandType.RUN_COMMAND,
                    target_server_id=str(raw.get("target_server_id") or ""),
                    payload={
                        "command": wrap_with_exit_marker(command, marker_nonce),
                    },
                    ttl_seconds=ttl,
                )
                try:
                    response = await self._executors.execute(request)
                except Exception as exc:  # noqa: BLE001 — must still answer
                    logger.exception(
                        "Remediation %s failed to execute: %s", verb, exc,
                    )
                    error_message = f"remediation_execution_failed: {exc}"
                else:
                    # Contract §F.3: the CommandResponse status reflects the
                    # RELAY round-trip (did the executor run and reply?), NOT
                    # the command's own exit code. A command that RAN — even
                    # one that exited non-zero (the expected dead-cert path)
                    # — is status="success" with the outcome carried in the
                    # JSON payload (ok/exit_code/slug/tails); the server lifts
                    # those out and returns 200 {ok:false, slug} for a
                    # ran-but-failed command. The server DROPS ``output`` when
                    # status != "success", so reserving "error" for a genuine
                    # transport failure is what lets the payload reach it.
                    if response.status == "success":
                        exit_code, cleaned = parse_exit_marker(
                            response.output, marker_nonce,
                        )
                        ok = exit_code == 0
                        slug = (
                            None if ok
                            else classify_failure(verb, exit_code, cleaned)
                        )
                        output = build_remediation_result(
                            verb=verb, ok=ok, exit_code=exit_code,
                            output=cleaned, payload=payload, slug=slug,
                        )
                        status = "success"
                    elif response.status == "timeout":
                        # The command ran but exceeded the budget — a
                        # command outcome, not a transport failure. Report
                        # it as such so the finding gets a clean timeout
                        # slug rather than an opaque relay error.
                        output = build_remediation_result(
                            verb=verb, ok=False, exit_code=None,
                            output="", payload=payload,
                            slug="remediation_timeout",
                        )
                        status = "success"
                    else:
                        # Genuine transport/execution failure (SSH couldn't
                        # complete) — status stays "error"; the server maps
                        # it to remediation_relay_error.
                        error_message = (
                            "remediation_execution_failed: "
                            f"{response.error_message or response.status}"
                        )

        elapsed_ms = int((time.monotonic() - start) * 1000)
        response = CommandResponse(
            request_id=request_id,
            status=status,
            output=output,
            error_message=error_message,
            execution_time_ms=elapsed_ms,
        )
        icon = "v" if status == "success" else "x"
        msg = (f"[remediate:{verb}] {raw.get('target_server_id', '')}: "
               f"{icon} ({elapsed_ms}ms)")
        logger.info("Proactive remediation: %s", msg)
        print(f"  {msg}")
        await self._post_result(response)

    async def _execute_block_ip(
        self, raw: dict, payload: dict,
    ) -> tuple:
        """Execute a confirmed ``block_ip`` remediation locally.

        Returns ``(status, output, error_message)`` for the shared
        CommandResponse post. Per contract §F.3, ``status`` reflects
        whether this CLI could PROCESS the dispatch — a ban that ran and
        failed is ``status="success"`` with ``ok:false`` + slug in the
        JSON payload; validation refusals and a missing IP-ban config are
        can't-process (``status="error"``, slug-first message).

        The ip in the payload was derived SERVER-SIDE from the finding's
        stored evidence; the rails here (public-only, no CIDR, never the
        instance's own addresses) are the client-side mirror.
        """
        from servonaut.services.ip_ban_service import (
            UNLISTED_SERVER,
            unlisted_server_note,
        )
        from servonaut.services.remediation_executor import (
            RemediationValidationError,
            build_remediation_result,
            coerce_dry_run,
            validate_block_ip_payload,
        )

        # The target's own addresses are refused ban targets. A failed
        # lookup only loses the refusal mirror — the server enforces the
        # same rail authoritatively, so proceed rather than dead-ending.
        target = str(raw.get("target_server_id") or "")
        refused = set()
        region_hint = ""
        instance = None
        if target:
            try:
                instance = await self._executors.find_instance(target)
            except Exception:  # noqa: BLE001 — refusal mirror only
                logger.warning(
                    "block_ip: instance lookup failed for %r; continuing "
                    "without the local self-ban mirror", target,
                )
        if instance:
            for key in ("public_ip", "private_ip"):
                value = instance.get(key)
                if isinstance(value, str) and value.strip():
                    refused.add(value.strip())
            region_hint = str(instance.get("region") or "")

        try:
            ip, method = validate_block_ip_payload(
                payload, frozenset(refused),
            )
        except RemediationValidationError as exc:
            return "error", "", str(exc)

        from servonaut.services.remediation_executor import (
            ONBOX_BLOCK_METHODS,
        )
        if method in ONBOX_BLOCK_METHODS:
            return await self._execute_onbox_block(
                raw, payload, ip, method,
            )

        # Resolve the IPBanConfig for the requested method, preferring a
        # region match (envelope region, else the instance's region).
        svc = self._executors.ip_ban_service
        region = str(payload.get("region") or "") or region_hint
        config, refusal = self._ban_config(
            instance, method, region, "block_ip_config_missing",
            "add one under IP ban settings first",
        )
        if config is None:
            return "error", "", refusal

        extra = {"strategy": method, "ip": ip, "ip_ban_config": config.name}
        if coerce_dry_run(payload):
            output = build_remediation_result(
                verb="block_ip", ok=True, exit_code=0,
                output=(
                    f"DRY RUN - would ban {ip} via {method} config "
                    f"'{config.name}' (no change made)"
                ),
                payload=payload,
                extra={**extra, "rule_id": None, "would_ban": True},
            )
            return "success", output, ""

        try:
            # An unlisted target may not be an AWS server: the ban is applied
            # (the list can be old) but never reported as protecting it.
            unlisted = bool(target) and instance is None
            audit_note = {"note": UNLISTED_SERVER} if unlisted else {}
            result = await svc.ban_ip(ip, config.name, **audit_note)
        except Exception as exc:  # noqa: BLE001 — must still answer
            logger.exception("block_ip dispatch failed: %s", exc)
            result = {"success": False, "message": str(exc)}

        message = str(result.get("message") or "")
        applied = result.get("success") or 'already banned' in message.lower()
        if applied and unlisted:
            message = f"{message}\n{unlisted_server_note(target, config.name, False)}"
        if result.get("success"):
            output = build_remediation_result(
                verb="block_ip", ok=True, exit_code=0, output=message,
                payload=payload,
                extra={**extra, "rule_id": result.get("rule_id")},
            )
            return "success", output, ""
        if "already banned" in message.lower():
            # Idempotent: the goal state (ip banned) already holds.
            output = build_remediation_result(
                verb="block_ip", ok=True, exit_code=0, output=message,
                payload=payload,
                extra={**extra, "rule_id": None, "already_banned": True},
            )
            return "success", output, ""
        output = build_remediation_result(
            verb="block_ip", ok=False, exit_code=1, output=message,
            payload=payload, slug="block_ip_failed", extra=extra,
        )
        return "success", output, ""

    def _ban_config(
        self, instance: Optional[dict], method: str, region: str,
        slug: str, missing_hint: str,
    ) -> tuple:
        """``(config, "")``, or ``(None, slug-first refusal)``: the ban config to use.

        Only configs acting in the target server's AWS account qualify: a ban
        in another account's IP set would be reported as applied while the
        server stays exposed (and an unban there would miss the real one).
        Among those, one in *region* is preferred.
        """
        from servonaut.services.accounts import UnknownAccountError

        svc = self._executors.ip_ban_service
        try:
            configs, account = svc.configs_for_server(instance)
        except UnknownAccountError as exc:
            return None, f"{slug}: cannot choose an IP-ban configuration — {exc}"
        candidates = [c for c in configs if c.method == method]
        config = None
        if region:
            config = next((c for c in candidates if c.region == region), None)
        if config is None and candidates:
            config = candidates[0]
        if config is None:
            where = f"acts in AWS account '{account}'" if account else "exists on this CLI"
            return None, (
                f"{slug}: no IP-ban configuration with method '{method}' "
                f"{where} — {missing_hint}"
            )
        return config, ""

    async def _execute_rate_limit(
        self, raw: dict, payload: dict, verb: str,
    ) -> tuple:
        """Execute a confirmed ``rate_limit`` / ``rate_limit_path`` remediation.

        Edits the cloud-edge WebACL (never the box): resolve the WebACL
        fronting the target CLI-side (customer AWS creds), then add a WAFv2
        rate-based rule. ``rate_limit`` scopes the rule to the single flooding
        ip via a dedicated IPSet; ``rate_limit_path`` scopes it to the abused
        URI path. dry-run is a PURE PREVIEW — it resolves + echoes the planned
        rule but never creates an IPSet or touches the WebACL.
        """
        import re as _re

        from servonaut.services.remediation_executor import (
            RemediationValidationError,
            build_remediation_result,
            coerce_dry_run,
            validate_rate_limit_payload,
        )

        is_path = verb == "rate_limit_path"

        # Self-target refusal mirror + region hint (server enforces the ip rail
        # authoritatively; a failed lookup only loses the local mirror).
        target = str(raw.get("target_server_id") or "")
        refused: set = set()
        region_hint = ""
        instance = None
        if target:
            try:
                instance = await self._executors.find_instance(target)
            except Exception:  # noqa: BLE001 — refusal mirror only
                logger.warning(
                    "rate_limit: instance lookup failed for %r; continuing "
                    "without the local self-target mirror", target,
                )
        if instance:
            for key in ("public_ip", "private_ip"):
                value = instance.get(key)
                if isinstance(value, str) and value.strip():
                    refused.add(value.strip())
            region_hint = str(instance.get("region") or "")

        try:
            ip, rate, path = validate_rate_limit_payload(
                payload, frozenset(refused), require_path=is_path,
            )
        except RemediationValidationError as exc:
            return "error", "", str(exc)

        # Resolve the WebACL fronting the target (read-only; runs in both
        # dry-run and live). CLI-side, customer creds.
        region = str(payload.get("region") or "") or region_hint
        acl = await self._executors.resolve_webacl(target, region)
        if acl.get("error"):
            # Command-outcome, NOT a relay/transport failure: the resolve step
            # RAN and reported "no WebACL fronting the target". Surface it as a
            # clean ok:false result with a specific slug so the finding stays
            # detected (never false-resolved) rather than the generic
            # relay-error that an "error" status would map to.
            output = build_remediation_result(
                verb=verb, ok=False, exit_code=1,
                output=(
                    "no WebACL resolved fronting the target - cannot apply a "
                    f"rate rule: {acl['error']}"
                ),
                payload=payload,
                slug="rate_limit_webacl_unresolved",
                extra={"region": region or None},
            )
            return "success", output, ""

        # Deterministic, target-distinct rule name (distinct flooding ips /
        # paths get distinct rules; re-running the same target is idempotent).
        if is_path:
            slug_src = _re.sub(r"[^A-Za-z0-9]", "-", path or "")[:90]
            rule_name = f"servonaut-ratep-{slug_src}".strip("-")[:128]
        else:
            slug_src = _re.sub(r"[^A-Za-z0-9]", "-", ip or "")
            rule_name = f"servonaut-rate-{slug_src}"[:128]

        limit = int(rate)
        human_target = f"path {path}" if is_path else ip
        base_extra = {
            "web_acl_arn": acl.get("arn"), "web_acl_name": acl.get("name"),
            "web_acl_id": acl.get("id"), "scope": acl.get("scope"),
            "region": acl.get("region"), "rule_name": rule_name,
            "limit_applied": limit, "rate": rate,
        }
        if not is_path:
            base_extra["ip"] = ip
        else:
            base_extra["path"] = path

        if coerce_dry_run(payload):
            output = build_remediation_result(
                verb=verb, ok=True, exit_code=0,
                output=(
                    f"DRY RUN - would add rate rule {rule_name!r} to WebACL "
                    f"{acl.get('name')}: {human_target} capped at {limit} "
                    f"req/5min (no change made)"
                ),
                payload=payload,
                extra={**base_extra, "would_apply": True},
            )
            return "success", output, ""

        from servonaut.services.waf_management_service import (
            WAFManagementService,
        )
        try:
            # Changed in the AWS account the WebACL was found in.
            waf = WAFManagementService(self._executors.webacl_account(acl))
            res = await waf.set_rate_rule(
                acl.get("name"), acl.get("id"), acl.get("scope"),
                acl.get("region"), rule_name=rule_name, limit=limit,
                uri_scope=(path or "") if is_path else "",
                ip_scope="" if is_path else ip,
                action="block",
            )
        except Exception as exc:  # noqa: BLE001 — must still answer
            logger.exception("rate_limit dispatch failed: %s", exc)
            res = {"applied": False, "error": str(exc)}

        if res.get("applied"):
            extra = {
                **base_extra,
                "created_or_updated": res.get("created_or_updated"),
                "previous": res.get("previous"),
            }
            if not is_path:
                extra["ip_set_arn"] = res.get("ip_set_arn")
                extra["ip_set_name"] = res.get("ip_set_name")
            output = build_remediation_result(
                verb=verb, ok=True, exit_code=0,
                output=(
                    f"{res.get('created_or_updated', 'applied')} rate rule "
                    f"{rule_name!r} on WebACL {acl.get('name')}: "
                    f"{human_target} capped at {limit} req/5min"
                ),
                payload=payload, extra=extra,
            )
            return "success", output, ""

        output = build_remediation_result(
            verb=verb, ok=False, exit_code=1,
            output=str(res.get("error") or "rate rule not applied"),
            payload=payload, slug=f"{verb}_failed", extra=base_extra,
        )
        return "success", output, ""

    async def _execute_onbox_block(
        self, raw: dict, payload: dict, ip: str, method: str,
    ) -> tuple:
        """Execute an on-box firewall ban (nftables / ufw / firewalld).

        Unlike the AWS methods (IPBanService/boto3), this runs the box's
        own firewall tool over the relay SSH path — argv built LOCALLY
        from the validated ip, never server text — and judges success on
        the remote exit code via the exit marker (the command's final
        VERIFY step makes a repeat ban an idempotent success). The unban
        handle is the ip itself.
        """
        from servonaut.services.remediation_executor import (
            build_onbox_block_command,
            build_remediation_result,
            classify_failure,
            coerce_dry_run,
            parse_exit_marker,
            wrap_with_exit_marker,
        )

        extra = {"strategy": method, "ip": ip}
        if coerce_dry_run(payload):
            output = build_remediation_result(
                verb="block_ip", ok=True, exit_code=0,
                output=f"DRY RUN - would ban {ip} via {method} (no change made)",
                payload=payload,
                extra={**extra, "rule_id": None, "would_ban": True},
            )
            return "success", output, ""

        target = str(raw.get("target_server_id") or "")
        if not target:
            return "error", "", (
                "block_ip_target_missing: on-box firewall ban needs a "
                "target instance to run the command on"
            )

        command = build_onbox_block_command(method, ip)
        try:
            ttl = int(payload.get("timeout_seconds") or 120)
        except (TypeError, ValueError):
            ttl = 120
        marker_nonce = secrets.token_hex(8)
        request = CommandRequest(
            id=str(raw.get("id") or ""),
            user_id=str(raw.get("user_id") or self._user_id),
            type=CommandType.RUN_COMMAND,
            target_server_id=target,
            payload={"command": wrap_with_exit_marker(command, marker_nonce)},
            ttl_seconds=ttl,
        )
        try:
            response = await self._executors.execute(request)
        except Exception as exc:  # noqa: BLE001 — must still answer
            logger.exception("on-box block_ip failed to execute: %s", exc)
            return "error", "", f"remediation_execution_failed: {exc}"

        if response.status == "timeout":
            output = build_remediation_result(
                verb="block_ip", ok=False, exit_code=None, output="",
                payload=payload, slug="remediation_timeout", extra=extra,
            )
            return "success", output, ""
        if response.status != "success":
            return "error", "", (
                "remediation_execution_failed: "
                f"{response.error_message or response.status}"
            )

        exit_code, cleaned = parse_exit_marker(response.output, marker_nonce)
        # The command's VERIFY step exits 0 iff the ip is now in the active
        # ruleset — so exit 0 = banned (whether freshly or already), and
        # the ip is its own stable unban handle.
        if exit_code == 0:
            output = build_remediation_result(
                verb="block_ip", ok=True, exit_code=0, output=cleaned,
                payload=payload, extra={**extra, "rule_id": ip},
            )
            return "success", output, ""
        slug = classify_failure("block_ip", exit_code, cleaned)
        output = build_remediation_result(
            verb="block_ip", ok=False, exit_code=exit_code, output=cleaned,
            payload=payload, slug=slug, extra=extra,
        )
        return "success", output, ""

    #: AWS unban outcomes whose message means "the ip was already not
    #: banned" — the idempotent success case (goal state reached). Covers
    #: WAF/NACL "not found in ... ban list" and the SG revoke that raises
    #: InvalidPermission.NotFound → "The specified rule does not exist".
    _UNBAN_IDEMPOTENT_MARKERS = (
        "not found", "does not exist", "not banned", "no such",
    )

    async def _execute_unblock_ip(
        self, raw: dict, payload: dict,
    ) -> tuple:
        """Execute a confirmed ``unblock_ip`` remediation locally.

        The inverse of :meth:`_execute_block_ip`, with the same
        AWS-vs-on-box split dispatched on the method: on-box methods
        (nftables/ufw/firewalld) remove the box firewall rule over the relay
        SSH path keyed on the ip; AWS methods (waf/security_group/nacl) go
        through :class:`IPBanService`, which re-resolves the rule from the ip
        — so an out-of-band-mutated ``rule_id`` in the payload can't make us
        delete the wrong rule (the wire ``rule_id`` is informational only).

        Idempotent throughout: unbanning an ip that isn't banned is a
        ``status="success"`` / ``ok:true`` outcome (the goal state already
        holds), mirroring the ban path's "already banned".
        """
        from servonaut.services.ip_ban_service import (
            UNLISTED_SERVER,
            unlisted_server_note,
        )
        from servonaut.services.remediation_executor import (
            ONBOX_BLOCK_METHODS,
            RemediationValidationError,
            build_remediation_result,
            coerce_dry_run,
            validate_unblock_ip_payload,
        )

        try:
            ip, method = validate_unblock_ip_payload(payload)
        except RemediationValidationError as exc:
            return "error", "", str(exc)

        if method in ONBOX_BLOCK_METHODS:
            return await self._execute_onbox_unblock(raw, payload, ip, method)

        # Resolve the IPBanConfig for the method, preferring a region match
        # (envelope region, else the target instance's region). Best-effort
        # instance lookup for the region hint only — no self-ban mirror is
        # needed on the unban path.
        region_hint = ""
        instance = None
        target = str(raw.get("target_server_id") or "")
        if target:
            try:
                instance = await self._executors.find_instance(target)
            except Exception:  # noqa: BLE001 — region hint only
                instance = None
            if instance:
                region_hint = str(instance.get("region") or "")

        svc = self._executors.ip_ban_service
        region = str(payload.get("region") or "") or region_hint
        config, refusal = self._ban_config(
            instance, method, region, "unblock_ip_config_missing",
            f"cannot undo a '{method}' ban without its config",
        )
        if config is None:
            return "error", "", refusal

        extra = {"strategy": method, "ip": ip, "ip_ban_config": config.name}
        if coerce_dry_run(payload):
            output = build_remediation_result(
                verb="unblock_ip", ok=True, exit_code=0,
                output=(
                    f"DRY RUN - would unban {ip} via {method} config "
                    f"'{config.name}' (no change made)"
                ),
                payload=payload,
                extra={**extra, "would_unban": True},
            )
            return "success", output, ""

        try:
            # An unlisted target may not be an AWS server: the ban is applied
            # (the list can be old) but never reported as protecting it.
            unlisted = bool(target) and instance is None
            audit_note = {"note": UNLISTED_SERVER} if unlisted else {}
            result = await svc.unban_ip(ip, config.name, **audit_note)
        except Exception as exc:  # noqa: BLE001 — must still answer
            logger.exception("unblock_ip dispatch failed: %s", exc)
            result = {"success": False, "message": str(exc)}

        message = str(result.get("message") or "")
        applied = result.get("success") or any(m in message.lower() for m in self._UNBAN_IDEMPOTENT_MARKERS)
        if applied and unlisted:
            message = f"{message}\n{unlisted_server_note(target, config.name, True)}"
        if result.get("success"):
            output = build_remediation_result(
                verb="unblock_ip", ok=True, exit_code=0, output=message,
                payload=payload, extra=extra,
            )
            return "success", output, ""
        if any(m in message.lower() for m in self._UNBAN_IDEMPOTENT_MARKERS):
            # Idempotent: the goal state (ip not banned) already holds.
            output = build_remediation_result(
                verb="unblock_ip", ok=True, exit_code=0, output=message,
                payload=payload,
                extra={**extra, "already_unbanned": True},
            )
            return "success", output, ""
        output = build_remediation_result(
            verb="unblock_ip", ok=False, exit_code=1, output=message,
            payload=payload, slug="unblock_ip_failed", extra=extra,
        )
        return "success", output, ""

    async def _execute_onbox_unblock(
        self, raw: dict, payload: dict, ip: str, method: str,
    ) -> tuple:
        """Execute an on-box firewall UNBAN (nftables / ufw / firewalld).

        Inverse of :meth:`_execute_onbox_block`: runs the box's own firewall
        tool over the relay SSH path — argv built LOCALLY from the validated
        ip, never server text — and judges success on the remote exit code.
        The command's final VERIFY step (ip is NO LONGER in the ruleset →
        exit 0) makes removing a non-existent rule an idempotent success.
        """
        from servonaut.services.remediation_executor import (
            build_onbox_unblock_command,
            build_remediation_result,
            classify_failure,
            coerce_dry_run,
            parse_exit_marker,
            wrap_with_exit_marker,
        )

        extra = {"strategy": method, "ip": ip}
        if coerce_dry_run(payload):
            output = build_remediation_result(
                verb="unblock_ip", ok=True, exit_code=0,
                output=f"DRY RUN - would unban {ip} via {method} (no change made)",
                payload=payload,
                extra={**extra, "would_unban": True},
            )
            return "success", output, ""

        target = str(raw.get("target_server_id") or "")
        if not target:
            return "error", "", (
                "unblock_ip_target_missing: on-box firewall unban needs a "
                "target instance to run the command on"
            )

        command = build_onbox_unblock_command(method, ip)
        try:
            ttl = int(payload.get("timeout_seconds") or 120)
        except (TypeError, ValueError):
            ttl = 120
        marker_nonce = secrets.token_hex(8)
        request = CommandRequest(
            id=str(raw.get("id") or ""),
            user_id=str(raw.get("user_id") or self._user_id),
            type=CommandType.RUN_COMMAND,
            target_server_id=target,
            payload={"command": wrap_with_exit_marker(command, marker_nonce)},
            ttl_seconds=ttl,
        )
        try:
            response = await self._executors.execute(request)
        except Exception as exc:  # noqa: BLE001 — must still answer
            logger.exception("on-box unblock_ip failed to execute: %s", exc)
            return "error", "", f"remediation_execution_failed: {exc}"

        if response.status == "timeout":
            output = build_remediation_result(
                verb="unblock_ip", ok=False, exit_code=None, output="",
                payload=payload, slug="remediation_timeout", extra=extra,
            )
            return "success", output, ""
        if response.status != "success":
            return "error", "", (
                "remediation_execution_failed: "
                f"{response.error_message or response.status}"
            )

        exit_code, cleaned = parse_exit_marker(response.output, marker_nonce)
        # The command's VERIFY step exits 0 iff the ip is NO LONGER in the
        # active ruleset — so exit 0 = unbanned (whether freshly removed or
        # never present).
        if exit_code == 0:
            output = build_remediation_result(
                verb="unblock_ip", ok=True, exit_code=0, output=cleaned,
                payload=payload, extra=extra,
            )
            return "success", output, ""
        slug = classify_failure("unblock_ip", exit_code, cleaned)
        output = build_remediation_result(
            verb="unblock_ip", ok=False, exit_code=exit_code, output=cleaned,
            payload=payload, slug=slug, extra=extra,
        )
        return "success", output, ""

    @staticmethod
    def _carries_tool_call_id(raw: dict) -> bool:
        """True when the event carries a ``tool_call_id`` (top-level or in
        payload) — the definitive marker of an AI chat tool dispatch."""
        if isinstance(raw.get("tool_call_id"), str) and raw["tool_call_id"]:
            return True
        payload = raw.get("payload")
        if isinstance(payload, dict):
            nested = payload.get("tool_call_id")
            return isinstance(nested, str) and bool(nested)
        return False

    async def _handle_ai_tool_call(self, raw: dict) -> None:
        """Execute an AI chat tool call via the wired executor.

        The executor owns the parse → bridge → tool-result-POST round
        trip and never raises; this wrapper just adds the foreground
        status line that relay commands already get.
        """
        start = time.monotonic()
        result = await self._ai_tool_executor.execute(raw)
        elapsed_ms = int((time.monotonic() - start) * 1000)
        if result is None:
            return
        status_icon = "v" if result.status == "ok" else "x"
        msg = (f"[ai:{raw.get('tool') or raw.get('type')}] "
               f"{result.status} {status_icon} ({elapsed_ms}ms)")
        logger.info("Relay AI tool call: %s", msg)
        print(f"  {msg}")

    async def _post_result(self, response: CommandResponse) -> None:
        """POST the command result back to the backend."""
        url = f"{self._base_url}/api/cli/command-result/{response.request_id}"
        try:
            resp = await self._authed_request(
                "POST", url, json=asdict(response), timeout=10.0,
            )
            if response_is_update_required(resp):
                await self._handle_update_required(resp, status=resp.status_code)
                return
            if resp.status_code >= 400:
                logger.warning(
                    "Failed to post result: %s %s",
                    resp.status_code, resp.text[:200],
                )
        except Exception as e:
            logger.warning("Failed to post result for %s: %s", response.request_id, e)

    async def _heartbeat_loop(self) -> None:
        """Send a heartbeat to the backend every N seconds.

        Until the server accepts it, each tick posts a ``cli.handshake``
        (wire format v1.0) carrying ``version``, ``cli_release_channel``,
        ``providers_configured``, and ``capabilities``. Later ticks post the
        minimal ``cli.heartbeat`` shape. Both use the same endpoint; the
        server distinguishes via the ``type`` field.

        The loop ends, firing ``on_session_expired``, only once the session
        is definitively gone. Any other failure is logged and retried on
        the next tick.
        """
        url = f"{self._base_url}/api/cli/heartbeat"
        while self._running:
            try:
                handshake = not self._handshake_sent
                payload = self._build_handshake() if handshake else self._build_heartbeat()
                response = await self._authed_request(
                    "POST", url,
                    json=payload,
                    timeout=10.0,
                    allow_refresh=self._heartbeat_may_refresh(),
                )
                if await self._heartbeat_ended_session(response, handshake):
                    return
            except Exception as e:
                logger.warning("Heartbeat failed: %s", e)
                if self._session_alive is not None and not self._session_alive():
                    # Revoked or signed out through another request, so the
                    # token provider has nothing left to send.
                    await self._safe_fire_session_expired()
                    return
            await asyncio.sleep(self._heartbeat_interval)

    async def _heartbeat_ended_session(self, response, handshake: bool) -> bool:
        """Act on one heartbeat response; return True once the session is over."""
        status = response.status_code
        if response_is_update_required(response):
            await self._handle_update_required(response, status=status)
            return True
        if status in (401, 403):
            if self._session_is_gone():
                # Fire the session-expired hook so the indicator stops
                # claiming "connected" and the owner can stop the listener
                # instead of heartbeating with a known-bad bearer.
                logger.warning(
                    "Heartbeat auth failure (%d): %s", status, response.text[:200],
                )
                await self._safe_fire_session_expired()
                return True
            logger.warning(
                "Heartbeat auth failure (%d) while the session is still valid; "
                "retrying in %ss: %s",
                status, self._heartbeat_interval, response.text[:200],
            )
            await self._note_heartbeat_rejection(status)
            return False
        if status >= 400:
            logger.warning("Heartbeat rejected: %s %s", status, response.text[:200])
            return False
        if handshake:
            self._handshake_sent = True
        await self._note_heartbeat_accepted()
        return False

    def _heartbeat_may_refresh(self) -> bool:
        """Whether this heartbeat may refresh the token on a 401/403.

        While the relay is reported as not delivering, refreshes that did
        not cure the rejection would otherwise run on every tick. Each one
        rotates the shared token pair (the other processes' access tokens
        go stale) and spends the per-IP auth rate limit that sign-in also
        uses. So the heartbeat then refreshes on every Nth rejected tick
        only (N = ``heartbeat_rejection_alert_after``), which still notices
        a session revoked meanwhile.
        """
        if not self._delivery_degraded:
            return True
        return (self._heartbeat_rejections + 1) % self._rejection_alert_after == 0

    async def _note_heartbeat_rejection(self, status: int) -> None:
        """Count a heartbeat 401/403 on a valid session; alert once per streak.

        The refresh did not cure it, so the server keeps refusing the relay
        and commands do not reach it. Without this the loop would retry on
        every tick with nothing in relay.log and a green indicator. The
        listener keeps retrying on its normal interval either way.
        """
        self._heartbeat_rejections += 1
        if (
            self._delivery_degraded
            or self._heartbeat_rejections < self._rejection_alert_after
        ):
            return
        self._delivery_degraded = True
        detail = (
            f"The server rejected {self._heartbeat_rejections} heartbeats since "
            "the last accepted one although the session is valid; commands "
            f"are not delivered. Retrying every {self._heartbeat_interval} s."
        )
        logger.warning("Relay is not delivering (HTTP %d): %s", status, detail)
        log_relay_event(
            "heartbeat_rejected",
            status=status,
            rejections=self._heartbeat_rejections,
            detail=detail,
        )
        await self._safe_fire_degraded()

    async def _note_heartbeat_accepted(self) -> None:
        """Reset the rejection streak and report (re)connection."""
        recovered = self._delivery_degraded
        self._heartbeat_rejections = 0
        self._delivery_degraded = False
        if recovered:
            log_relay_event(
                "heartbeat_accepted",
                detail="The server accepts heartbeats again.",
            )
        if not self._connected_hook_fired or recovered:
            # First successful heartbeat, or the first after a rejection
            # streak — the backend now sees us as connected, so the UI can
            # flip its indicator to green.
            self._connected_hook_fired = True
            await self._safe_fire_connected()

    def _session_is_gone(self) -> bool:
        """Whether a heartbeat 401/403 that survived the refresh is final.

        ``_authed_request`` has already tried the refresh by then. The
        ``session_alive`` probe separates a revoked session or a sign-out
        from a transient refresh failure (network error, 429, 5xx) or a 403
        from something in front of the API. Without a probe nothing can
        tell them apart, so the rejection counts as final.
        """
        if self._session_alive is None:
            return True
        return not self._session_alive()

    async def _safe_fire_connected(self) -> None:
        if self._on_connected is None:
            return
        try:
            await self._on_connected()
        except Exception as e:
            logger.warning("on_connected hook raised: %s", e)

    async def _safe_fire_degraded(self) -> None:
        if self._on_degraded is None:
            return
        try:
            await self._on_degraded()
        except Exception as e:
            logger.warning("on_degraded hook raised: %s", e)

    async def _safe_fire_disconnected(self) -> None:
        if self._on_disconnected is None or not self._connected_hook_fired:
            return
        self._connected_hook_fired = False
        try:
            await self._on_disconnected()
        except Exception as e:
            logger.warning("on_disconnected hook raised: %s", e)

    async def _safe_fire_session_expired(self) -> None:
        """Fire ``on_session_expired`` once per listener lifetime."""
        if self._on_session_expired is None or self._session_expired_hook_fired:
            return
        self._session_expired_hook_fired = True
        try:
            await self._on_session_expired()
        except Exception as e:
            logger.warning("on_session_expired hook raised: %s", e)

    async def _handle_update_required(
        self, response: Any = None, *, status: int = 426,
    ) -> None:
        """Log once, notify owner, and stop retrying when the client is too old."""
        message = (
            format_update_required_from_response(response)
            if response is not None
            else format_update_required_message()
        )
        if not self._update_required_logged:
            self._update_required_logged = True
            logger.error("Relay stopped (HTTP %d): %s", status, message)
            log_relay_event("update_required", status=status, detail=message)
        await self._safe_fire_update_required(message)
        self.stop()

    async def _safe_fire_update_required(self, message: str) -> None:
        """Fire ``on_update_required`` once per listener lifetime."""
        if self._on_update_required is None or self._update_required_hook_fired:
            return
        self._update_required_hook_fired = True
        try:
            await self._on_update_required(message)
        except Exception as e:
            logger.warning("on_update_required hook raised: %s", e)

    def stop(self) -> None:
        """Signal the listener to stop and make :meth:`run` return promptly.

        Clearing ``_running`` alone is not enough: the subscription can sit
        in an SSE read that has no timeout, so the loop tasks are cancelled
        too. A loop task that calls ``stop()`` itself (for example from an
        ``on_session_expired`` hook) is not cancelled; it finishes on its
        own. Safe to call from another thread, and before :meth:`run`.
        """
        self._stop_requested = True
        self._running = False
        loop = self._loop
        if loop is None or not self._loop_tasks:
            self._close_agent_calls()
            return
        try:
            on_loop_thread = asyncio.get_running_loop() is loop
        except RuntimeError:
            on_loop_thread = False
        if on_loop_thread:
            self._cancel_loop_tasks(asyncio.current_task())
            return
        try:
            loop.call_soon_threadsafe(self._cancel_loop_tasks, None)
        except RuntimeError:
            pass  # The loop has already closed; nothing is left to cancel.

    def _close_agent_calls(self) -> None:
        if self._agent_calls is None:
            return
        try:
            self._agent_calls.close()
        except Exception:  # noqa: BLE001 - stopping must go on
            logger.exception("Could not close the running agent calls")

    def _cancel_loop_tasks(self, caller: Optional[asyncio.Future]) -> None:
        self._close_agent_calls()
        for task in self._loop_tasks:
            if task is not caller and not task.done():
                task.cancel()
