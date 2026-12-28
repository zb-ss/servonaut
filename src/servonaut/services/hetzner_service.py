"""Hetzner Cloud instance fetching + lifecycle service.

Mirrors :class:`servonaut.services.ovh_service.OVHService` in shape:

* Lazy client init via :meth:`_get_client` so the SDK ``hcloud`` import
  is deferred until the user actually exercises Hetzner.
* Async ``fetch_instances`` + ``fetch_instances_cached`` so the TUI can
  schedule it on a Textual worker without blocking the UI thread.
* Sync ``get_cached_instances`` for instant render on app startup
  (matches OVH at ``ovh_service.py:148``).
* On-disk JSON cache at ``~/.servonaut/hetzner_cache.json`` written
  with ``0o600`` permissions (mirrors :func:`OVHService._save_cache`).

Where Hetzner /diverges/ from OVH: it ships full lifecycle (create +
delete server, create SSH key) which OVH on Servonaut does not. The
mutating methods all log to a JSONL audit file at
``config.hetzner.audit_path`` so operators have a tamper-evident trail
of who-spun-up-what without depending on the generic MCP audit.

Token resolution chain (highest priority first), per
:class:`HetznerConfig` doc-string:

1. ``config.hetzner.api_token`` (with ``$ENV_VAR`` / ``file:`` resolution).
2. ``$HCLOUD_TOKEN`` environment variable.
3. ``~/.config/hcloud/token`` file fallback.

If none of those resolve to a non-empty string, the lazy client init
raises :exc:`HetznerNotConfiguredError` — callers (CLI, MCP tools)
catch this and surface a clean "configure Hetzner first" message
instead of leaking a hcloud-internal exception.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import inspect
import json
import logging
import os
import re
import sqlite3
import sys
import time
import warnings
from collections.abc import Callable, Mapping, Sequence
from contextlib import nullcontext
from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime, timedelta
from decimal import Decimal, InvalidOperation
from functools import partial
from pathlib import Path
from threading import Lock
from typing import TYPE_CHECKING, Any, Dict, List, NoReturn, Optional
from urllib.parse import urlsplit, urlunsplit

from uuid import uuid4

from servonaut.config.accounts import HETZNER
from servonaut.config.hetzner_identity import HCLOUD_DEFAULT_TOKEN_PATH
from servonaut.config.secrets import resolve_secret, reference_problem
from servonaut.services.hetzner_load_balancers import HetznerLoadBalancerOperations
from servonaut.services.hetzner_disposable_cleanup import DISPOSABLE_SERVER_LABEL, DisposableCleanup
from servonaut.services.hetzner_image_recovery import (
    ImageRecoveryCredentialUnverified,
    ImageRecoveryError,
    ImageRecoveryHoldUnverified,
    ImageRecoveryJournal,
    ImageRecoveryPending,
    ImageRecoveryReviewExpired,
    saved_id_proof_available,
)
from servonaut.services.hetzner_networks import HetznerNetworkOperations
from servonaut.services.hetzner_grouped_launch_recovery import GROUPED_LAUNCH_LABEL, GroupedLaunchJournal
from servonaut.services.hetzner_cloud_recovery import CLOUD_REPEAT_IMPACT, HetznerCloudRecovery
from servonaut.services.hetzner_placement_groups import (
    DEFINITE_WRITE_REJECTIONS,
    HetznerPlacementGroupOperations,
    _pending_launch_message,
)
from servonaut.services.hetzner_polling import poll_until_deadline
from servonaut.services.hetzner_status_transport import StatusReads, status_request
from servonaut.services.hetzner_volumes import HetznerVolumesMixin
from servonaut.services.hetzner_firewalls import HetznerFirewallOperations
from servonaut.services.hetzner_floating_ips import HetznerFloatingIPOperations
from servonaut.services.hetzner_dns import HetznerDNSOperations
from servonaut.services.hetzner_storage_boxes import HetznerStorageBoxesOperations
from servonaut.utils.atomic_file import write_json_atomic
from servonaut.utils.endpoints import EndpointOverrideError, endpoint_override
from servonaut.utils.hetzner_server_launch import hetzner_server_launch_lock

if TYPE_CHECKING:
    from hcloud import Client
    from hcloud.images.client import BoundImage

    from servonaut.config.schema import HetznerConfig
    from servonaut.services.hetzner_cleanup_receipts import CleanupReceipts

logger = logging.getLogger(__name__)

# The canonical place ``hcloud`` CLI writes its bearer token to. The
# Servonaut TUI's "Connect Hetzner" wizard hints at this path so users
# who already use hcloud's CLI get zero-config token discovery.
_HCLOUD_DEFAULT_TOKEN_FILE = Path(HCLOUD_DEFAULT_TOKEN_PATH).expanduser()

# Overrides the Hetzner Cloud API base URL, version path included (the SDK
# default is https://api.hetzner.cloud/v1), for a proxy or a local fake.
HETZNER_API_URL_ENV = "SERVONAUT_HETZNER_API_URL"

# Hetzner names: ASCII alphanumeric + dot/dash/underscore. Must START with
# an alphanumeric (Hetzner rejects leading dot/dash/underscore).
_NAME_RE = re.compile(r'^[a-zA-Z0-9][a-zA-Z0-9._-]{0,252}$')
_SERVER_IMAGE_TYPES = ('snapshot', 'backup')
# Stored by the provider and needed to resume an operation across sessions.
_SNAPSHOT_MARKER = 'servonaut-snapshot-request'
_CLONE_MARKER = 'servonaut-clone-request'
_OPERATION_MARKER_RE = re.compile(r'[0-9a-f]{32}')
_CLONE_CREATED_STATES = frozenset({
    'running', 'stopping', 'off', 'deleting', 'migrating', 'rebuilding',
})


def image_user_labels(labels: Mapping[str, str] | None) -> dict[str, str] | None:
    """Return user-owned labels, preserving absent and empty maps."""
    if labels is None:
        return None
    return {key: value for key, value in labels.items() if key != _SNAPSHOT_MARKER}


class HetznerError(Exception):
    """Base class for Hetzner-provider errors raised by this service."""


class HetznerReadMismatch(HetznerError):
    """A completed status read found a saved resource that does not match the receipt."""


def token_problem(config, setting: str = "config.hetzner.api_token") -> str:
    """Why the configured token reference yields nothing, or "" (also when none is set)."""
    return reference_problem("Hetzner Cloud API token", [(setting, getattr(config, "api_token", ""))])


class HetznerNotConfiguredError(HetznerError):
    """Raised when no API token is configured anywhere in the resolution chain."""


class HetznerTokenUnreadError(HetznerNotConfiguredError):
    """A token is configured, but its reference yields nothing; the message says why."""


class HetznerSDKMissingError(HetznerError):
    """Raised when the optional ``hcloud`` Python SDK is not installed."""


class HetznerImageNotFoundError(HetznerError):
    """Raised when the selected project has no snapshot or backup with that ID."""

    def __init__(self, image_id: int) -> None:
        self.image_id = image_id
        super().__init__(f"Server image {image_id} not found")


class HetznerCreateDeclined(HetznerError):
    """Raised when the caller's ``confirm`` callback declines a create."""


class HetznerCreateIncomplete(HetznerError):
    """A server submission or its readiness could not be fully verified."""


class HetznerImageRecoveryPendingError(HetznerError):
    """An earlier paid write for the target still needs reconciliation."""

    def __init__(self, pending: ImageRecoveryPending) -> None:
        self.marker = pending.marker
        super().__init__(str(pending))


class _ImageMutationRejected(HetznerError):
    """The provider explicitly rejected a mutating request."""


class HetznerPlacementCreateIncomplete(HetznerError):
    """A grouped server submission cannot safely be repeated."""

    def __init__(
        self, group_id: int, server_id: int | None = None, action_id: int | None = None,
        *, marker: str | None = None, name: str | None = None, cleanup_tracked: bool | None = None,
    ) -> None:
        self.group_id = group_id
        self.server_id = server_id
        self.action_id = action_id
        self.marker = marker
        self.name = name
        self.cleanup_tracked = cleanup_tracked
        self.status = "partial" if server_id is not None else "unknown"
        if server_id is None:
            detail = f"Hetzner did not confirm server creation in placement group {group_id}."
        else:
            detail = (
                f"Hetzner acknowledged server {server_id}, but placement group {group_id} "
                "membership was not confirmed."
            )
        if action_id is not None:
            detail += f" Hetzner action {action_id}."
        if marker is not None:
            detail += f" Request marker {marker}."
        guidance = _pending_launch_message(name) if name else "Check grouped launch status before retrying."
        super().__init__(f"{detail} {guidance}")


@dataclass
class _GroupedServerCreate:
    client: Any
    group: dict
    summary: dict
    statuses: list[int]
    journal: GroupedLaunchJournal
    receipt: sqlite3.Row
    intent: str
    accepted_server_id: int | None = None
    accepted_action_id: int | None = None
    cleanup_journal: CleanupReceipts | None = None
    cleanup_marker: str | None = None
    cleanup_tracked: bool = False
    write_not_sent: bool = False

    def incomplete(
        self, server_id: int | None = None, action_id: int | None = None,
    ) -> HetznerPlacementCreateIncomplete:
        return HetznerPlacementCreateIncomplete(
            self.group["id"], server_id or self.accepted_server_id, action_id or self.accepted_action_id,
            marker=self.receipt["marker"], name=self.summary["name"],
            cleanup_tracked=self.cleanup_tracked if self.cleanup_marker is not None else None,
        )


@dataclass(frozen=True)
class HetznerServerLaunchReview:
    """Catalog and recovery state for a wizard confirmation."""

    catalog: tuple[int, int, int | None]
    quote: tuple[str | None, str | None]
    previous_outcome_warning: str | None
    recovery_fingerprint: str | None


# Map Hetzner Cloud server statuses to the common Servonaut state vocab
# (running / stopped / pending / error / unknown). Reference:
# https://docs.hetzner.cloud/#servers — ``status`` enum.
_STATUS_MAP: Dict[str, str] = {
    'initializing': 'pending',
    'starting': 'pending',
    'running': 'running',
    'stopping': 'stopping',
    'off': 'stopped',
    'deleting': 'deleting',
    'rebuilding': 'pending',
    'migrating': 'pending',
    'unknown': 'unknown',
}


def _image_operation_status(
    action_status: str | None, resource_status: str | None, *, ready: bool,
) -> str:
    if action_status == 'error':
        return 'failed'
    if action_status == 'running':
        return 'pending'
    if ready:
        return 'success'
    return 'pending' if action_status == 'success' or resource_status else 'unknown'


def _rejected_image_mutation(code: int | str) -> bool:
    """Recognise API errors that explicitly reject the write."""
    if isinstance(code, int):
        return 400 <= code < 500 and code != 408
    return code in {
        'unauthorized', 'forbidden', 'not_found', 'invalid_input', 'json_error',
        'invalid_request', 'rate_limit_exceeded', 'resource_limit_exceeded',
        'resource_unavailable', 'resource_locked', 'locked', 'protected', 'conflict',
        'uniqueness_error', 'resource_in_use', 'token_readonly',
    }


def _valid_provider_id(value: Any) -> bool:
    return type(value) is int and value > 0


def _connection_failed_before_send(exc: Exception) -> bool:
    """Recognise only failures that prove the write never reached the wire."""
    from requests.exceptions import ConnectionError, ConnectTimeout
    from urllib3.exceptions import MaxRetryError, NewConnectionError

    if isinstance(exc, ConnectTimeout):
        return True
    if type(exc) is not ConnectionError or not exc.args:
        return False
    transport_error = exc.args[0]
    if isinstance(transport_error, MaxRetryError):
        transport_error = transport_error.reason
    return isinstance(transport_error, NewConnectionError)


def _gross_price(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        amount = Decimal(value)
    except InvalidOperation:
        return None
    if not amount.is_finite() or amount < 0:
        return None
    formatted = format(amount, 'f')
    return formatted.rstrip('0').rstrip('.') if '.' in formatted else formatted


def _validate_resource_name(name: str, kind: str = 'resource') -> str:
    """Reject obviously malformed resource names before any API call.

    Hetzner Cloud already enforces server-side validation, but we filter
    upfront to (a) give a faster error path, and (b) avoid leaking the
    raw input back into log lines / audit rows when an attacker tries
    to smuggle control characters through.

    Args:
        name: Caller-supplied resource name (server, SSH key).
        kind: Human-readable label used in the error message.

    Returns:
        The validated name unchanged.

    Raises:
        ValueError: If the name violates the allowed character set.
    """
    if not isinstance(name, str) or not name:
        raise ValueError(f"{kind} name must be a non-empty string")
    if not _NAME_RE.match(name):
        raise ValueError(
            f"Invalid {kind} name: {name!r}. Allowed: ASCII alphanumerics, "
            f"dot, dash, underscore (1-253 chars)."
        )
    return name


def _without_sdk_retries(client: Any) -> None:
    """Make every request of an hcloud *client* a single attempt.

    hcloud retries timeouts and gateway errors itself and has no public
    setting for it, so its private ``_retry_max_retries`` is set; a guard
    test fails when hcloud moves it.
    """
    for base in (getattr(client, "_client", None), getattr(client, "_client_hetzner", None)):
        if base is not None and hasattr(base, "_retry_max_retries"):
            base._retry_max_retries = 0


class HetznerService(
    HetznerNetworkOperations, HetznerPlacementGroupOperations, HetznerVolumesMixin,
    HetznerLoadBalancerOperations, HetznerFirewallOperations, HetznerFloatingIPOperations,
    DisposableCleanup, HetznerDNSOperations, HetznerStorageBoxesOperations, HetznerCloudRecovery,
):
    """Service for Hetzner Cloud instances + lifecycle (create / destroy)."""

    def __init__(self, config: 'HetznerConfig', allow_ambient_token: bool = True) -> None:
        """Initialise the Hetzner service.

        Args:
            config: HetznerConfig dataclass instance.
            allow_ambient_token: Whether an empty ``api_token`` may fall back
                to ``$HCLOUD_TOKEN`` and the hcloud CLI token file. Only the
                primary project may: those belong to it, and an extra project
                reusing them would silently list the primary project twice.
        """
        self._config = config
        self._allow_ambient_token = allow_ambient_token
        self._client = None  # lazy
        self._project_connection: tuple[str | None, str] | None = None
        self._project_connection_lock = Lock()
        # Seconds per API request (connect and read); None is the SDK default.
        self._request_timeout: Optional[float] = None
        # No page is requested after this (time.monotonic); None: no limit.
        self._listing_deadline: Optional[float] = None
        # Servers the last listing found before its time was up; None when
        # it was complete.
        self._listed_in_time: Optional[int] = None
        self._cache_path = Path(os.path.expanduser(config.cache_path)).resolve()
        self._cache_ttl_seconds = max(int(config.cache_ttl_seconds), 0)
        # Why the last refresh failed while cached servers were returned in
        # its place, or None after a successful fetch. Read by the instance
        # list and MCP list_instances so stale rows are never reported as new.
        self.last_fetch_error: Optional[str] = None
        # The error behind a failed refresh (None after a complete or partial
        # one), so a caller can tell a timeout from an error response.
        self.last_fetch_exception: Optional[BaseException] = None

    # ------------------------------------------------------------------
    # Token resolution
    # ------------------------------------------------------------------

    @staticmethod
    def _read_token_file(path: Path) -> str:
        """Read a token from ``path`` and strip surrounding whitespace.

        Returns an empty string on any read error so the resolver moves
        on to the next chain step instead of crashing.
        """
        try:
            return path.read_text().strip()
        except OSError:
            return ''

    def resolve_token(self) -> str:
        """Resolve the active API token from config / env / file.

        Order of precedence (highest first) — see ``HetznerConfig``
        docstring for rationale.

        Returns:
            The first non-empty token found.

        Raises:
            HetznerNotConfiguredError: If no chain step yields a token.
        """
        token, _ = self._resolve_token_with_source()
        return token

    def _resolve_token_with_source(self) -> tuple[str, bool]:
        """Return the credential and whether it came from an ambient source."""
        from_config = resolve_secret(self._config.api_token)
        if from_config:
            return from_config, False

        if not self._allow_ambient_token:
            self._raise_unread_token("its api_token setting")
            raise HetznerNotConfiguredError(
                "No API token resolved for this Hetzner project. Check its "
                "api_token setting (a $VARIABLE must be set, a file: path "
                "must be readable)."
            )

        from_env = os.environ.get('HCLOUD_TOKEN', '')
        if from_env:
            return from_env, True

        from_file = self._read_token_file(_HCLOUD_DEFAULT_TOKEN_FILE)
        if from_file:
            return from_file, True

        self._raise_unread_token("config.hetzner.api_token")
        raise HetznerNotConfiguredError(
            "No Hetzner Cloud API token configured. Set "
            "config.hetzner.api_token in ~/.servonaut/config.json, "
            "export HCLOUD_TOKEN, or write the token to "
            "~/.config/hcloud/token."
        )

    def _raise_unread_token(self, setting: str) -> None:
        """Say that a configured reference yields nothing, instead of "not configured"."""
        problem = token_problem(self._config, setting)
        if problem:
            raise HetznerTokenUnreadError(problem)

    # ------------------------------------------------------------------
    # Client init
    # ------------------------------------------------------------------

    def _get_client(self):
        """Lazy-initialise the hcloud client with the resolved token.

        Returns:
            ``hcloud.Client`` instance.

        Raises:
            HetznerSDKMissingError: If ``hcloud`` is not installed.
            HetznerNotConfiguredError: If token resolution fails, or
                ``SERVONAUT_HETZNER_API_URL`` is not an acceptable URL.
        """
        if self._client is not None:
            return self._client

        self._client = self._new_client(self._request_timeout)
        if self._request_timeout is not None:
            _without_sdk_retries(self._client)
        return self._client

    @staticmethod
    def _client_class() -> type[Client]:
        try:
            from hcloud import Client
        except ModuleNotFoundError as exc:
            raise HetznerSDKMissingError(
                "hcloud is not installed. "
                "Install with: pip install 'servonaut[hetzner]'"
            ) from exc
        except ImportError as exc:
            # The package is installed but a transitive import broke —
            # don't lie to the user about which thing is missing.
            raise HetznerSDKMissingError(
                f"hcloud import failed (likely a broken dependency): {exc}"
            ) from exc
        return Client

    def _new_client(self, timeout: float | None) -> Client:
        from requests import Session

        Client = self._client_class()
        api_endpoint, token = self._get_project_connection()
        # Only pass an endpoint when overridden, so the default stays the SDK's.
        endpoint_kwargs = {"api_endpoint": api_endpoint} if api_endpoint else {}
        # hcloud sets no timeout by default; older releases take none at all.
        timeout_kwargs = (
            {"timeout": timeout}
            if timeout is not None
            and "timeout" in inspect.signature(Client).parameters
            else {}
        )
        client = Client(
            token=token,
            application_name="servonaut",
            # We can't import the runtime version safely at module load
            # (would fail on editable installs without metadata), so we
            # set application_version conservatively here.
            application_version="0",
            **endpoint_kwargs,
            **timeout_kwargs,
        )
        transport = getattr(client, '_client', None)
        session = getattr(transport, '_session', None) or getattr(client, '_requests_session', None)
        if isinstance(session, Session):
            endpoint = api_endpoint or inspect.signature(Client).parameters['api_endpoint'].default
            session.request = partial(status_request, session.request, self, endpoint)
        return client

    def _async_status_reads(self, deadline: float, *, raise_http_errors: bool = False) -> StatusReads:
        return StatusReads(
            self, deadline, self._config.image_request_timeout(), raise_http_errors=raise_http_errors,
        )

    def _get_project_connection(self) -> tuple[str | None, str]:
        """Keep preview and submit on the same endpoint and credential."""
        with self._project_connection_lock:
            if self._project_connection is None:
                try:
                    endpoint = endpoint_override(HETZNER_API_URL_ENV)
                except EndpointOverrideError as exc:
                    raise HetznerNotConfiguredError(str(exc)) from exc
                self._project_connection = (endpoint, self.resolve_token())
            return self._project_connection

    def _get_image_action_client(
        self, *, deadline: float | None = None,
        observe_write_status: Callable[[int], None] | None = None,
        observe_write_not_sent: Callable[[], None] | None = None,
        observe_submission: Callable[[Any], None] | None = None,
        observe_read_status: Callable[[int], None] | None = None,
        observe_response: Callable[[Any], None] | None = None,
    ) -> Client:
        """A project client with one network attempt per request."""
        timeout = self._config.image_request_timeout()
        client = self._new_client(timeout)
        transport = getattr(client, '_client', None)
        if hasattr(transport, '_retry_max_retries'):
            transport._retry_max_retries = 0
            session = getattr(transport, '_session', None)
        elif '_tries' in inspect.signature(client.request).parameters:
            # hcloud 2.0 recurses on rate limiting until attempt 5.
            client.request = partial(client.request, _tries=sys.maxsize)
            session = getattr(client, '_requests_session', None)
        else:
            session = None
        if session is None:
            raise HetznerError("This hcloud version cannot guarantee a single submission.")
        session.request = partial(
            self._request_before_deadline, session.request, deadline, timeout,
            observe_write_status=observe_write_status,
            observe_write_not_sent=observe_write_not_sent,
            observe_submission=observe_submission,
            observe_read_status=observe_read_status,
            observe_response=observe_response,
        )
        return client

    @staticmethod
    def _request_before_deadline(
        request: Callable[..., Any], deadline: float | None, request_timeout: float,
        *args: Any, observe_write_status: Callable[[int], None] | None = None,
        observe_write_not_sent: Callable[[], None] | None = None,
        observe_submission: Callable[[Any], None] | None = None,
        observe_read_status: Callable[[int], None] | None = None,
        observe_response: Callable[[Any], None] | None = None, **kwargs: Any,
    ) -> Any:
        from requests.exceptions import HTTPError

        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Hetzner action deadline expired.")
            # Requests applies the timeout separately to connect and read.
            request_timeout = min(request_timeout, remaining / 2)
        kwargs['timeout'] = request_timeout
        kwargs['allow_redirects'] = False
        method = kwargs.get('method', args[0] if args else None)
        is_write = method in {'POST', 'PUT', 'DELETE'}
        try:
            response = request(*args, **kwargs)
        except Exception as exc:
            if is_write and observe_write_not_sent is not None and _connection_failed_before_send(exc):
                observe_write_not_sent()
            raise
        if observe_response is not None:
            observe_response(response)
        if observe_submission is not None and method == 'POST':
            observe_submission(response)
        if observe_write_status is not None and is_write:
            # Older SDKs discard the HTTP status for structured provider errors.
            observe_write_status(response.status_code)
        if observe_read_status is not None and method in {'GET', 'HEAD'}:
            observe_read_status(response.status_code)
        if response.status_code < 200 or 300 <= response.status_code < 400:
            # The SDK accepts 3xx via Response.ok, even for an empty DELETE.
            raise HTTPError(f"Unexpected Hetzner HTTP status {response.status_code}.")
        return response

    def limit_listing_time(self, request_seconds: float, start_by_seconds: float) -> None:
        """Bound the next listing for a caller that will not wait long.

        Every API request gets *request_seconds* to connect and to answer,
        once: hcloud's own retries (up to five, with up to about 30 s of
        backoff) are turned off. No page is requested once *start_by_seconds*
        have passed: the servers listed by then come back as a partial
        listing (never saved as the cache). The CLI builds its services for
        one command, so the limits reach no other surface.
        """
        self._request_timeout = request_seconds
        self._listing_deadline = time.monotonic() + start_by_seconds
        self._client = None

    # Public access for callers (tests, MCP tools) that want the raw
    # client. Lazy init still applies.
    @property
    def client(self):
        return self._get_client()

    # ------------------------------------------------------------------
    # Instance fetching
    # ------------------------------------------------------------------

    async def fetch_instances(self) -> List[dict]:
        """Fetch all Hetzner Cloud servers as Servonaut instance dicts.

        Returns:
            List of instance dicts compatible with ``app.instances``.

        Raises:
            HetznerError: On any API failure. (Earlier revisions of this
                method swallowed transient errors and returned ``[]`` —
                that caused empty-list pollution of the on-disk cache,
                freezing the fleet view to "0 servers" for the full TTL.
                We now propagate so :meth:`fetch_instances_cached` can
                decide whether to keep the previous cache or surface the
                error to the UI.)
        """
        try:
            servers = await asyncio.to_thread(self._fetch_servers_blocking)
        except HetznerError:
            raise
        except Exception as exc:
            raise HetznerError(
                f"Failed to fetch Hetzner servers: {exc}"
            ) from exc

        return [self._server_to_dict(s) for s in servers]

    async def fetch_instances_cached(self, force_refresh: bool = False) -> List[dict]:
        """Fetch instances, consulting the on-disk cache first.

        On API failure, the previous cache (if any, regardless of TTL)
        is returned to preserve the operator's last good fleet view —
        true stale-while-revalidate semantics — and the reason is kept in
        :attr:`last_fetch_error` so callers can say the rows are cached.
        Only on a successful fetch do we overwrite the cache.

        Args:
            force_refresh: If True, bypass the cache.
        """
        if not force_refresh:
            cached = self._load_cache()
            if cached is not None:
                logger.debug("Using cached Hetzner instances")
                return cached

        try:
            instances = await self.fetch_instances()
        except HetznerError as exc:
            self.last_fetch_error = str(exc)
            self.last_fetch_exception = exc
            # Don't poison the cache — keep the previous good entries.
            stale = self._load_cache(ignore_ttl=True)
            if stale is not None:
                logger.warning(
                    "Hetzner fetch failed (%s); falling back to stale cache "
                    "of %d server(s).", exc, len(stale),
                )
                return stale
            raise

        if self._listed_in_time is not None:
            # A partial listing is returned but never saved: the cache would
            # lose every server not listed in time.
            self.last_fetch_error = (
                f"listed {self._listed_in_time} server(s); "
                "the rest was not listed in the time allowed"
            )
            self.last_fetch_exception = None
            return instances

        self.last_fetch_error = None
        self.last_fetch_exception = None
        self._save_cache(instances)
        return instances

    def get_cached_instances(self) -> List[dict]:
        """Return whatever is in the cache, regardless of TTL (sync).

        Returns:
            List of instance dicts, or empty list if no cache exists.
        """
        cached = self._load_cache(ignore_ttl=True)
        return cached if cached is not None else []

    def has_cached_instances(self) -> bool:
        """Whether this project was listed on this machine: a usable cache
        exists, whatever its age (an empty one included)."""
        return self._load_cache(ignore_ttl=True) is not None

    def listing_record(self):
        """Where a CLI lookup remembers a failed listing (see ``ListingRecord``)."""
        from servonaut.services.accounts.listing_record import ListingRecord

        return ListingRecord.beside(self._cache_path, self._cache_ttl_seconds)

    def is_cache_fresh(self) -> bool:
        """Whether the on-disk cache is within TTL."""
        return self._load_cache() is not None

    # ------------------------------------------------------------------
    # Lifecycle: create / delete servers
    # ------------------------------------------------------------------

    async def create_server(
        self,
        name: str,
        server_type: Optional[str] = None,
        image: Optional[str] = None,
        location: Optional[str] = None,
        ssh_keys: Optional[List[str]] = None,
        labels: Optional[Dict[str, str]] = None,
        wait_until_running: bool = True,
        wait_timeout_seconds: int = 90,
        allow_no_ssh_keys: bool = False,
        confirm: Optional[Callable[[Dict[str, Any]], bool]] = None,
        placement_group_id: int | None = None,
        disposable: bool = False,
        review_stock_repeat: bool = False,
        expected_launch_review: HetznerServerLaunchReview | None = None,
    ) -> dict:
        """Create a Hetzner Cloud server.

        Args:
            name: Server name. Validated against
                ``[a-zA-Z0-9][a-zA-Z0-9._-]{0,252}`` (Hetzner rejects
                names that start with a dot/hyphen/underscore) before
                any network call.
            server_type: Server-type name (e.g. ``cx23``). Falls back
                to ``config.hetzner.default_server_type``.
            image: Image name (e.g. ``ubuntu-22.04``) or numeric image
                ID (for snapshots/backups). Falls back to
                ``config.hetzner.default_image``.
            location: Datacentre location (``fsn1``/``nbg1``/``hel1``/
                ``ash``/``hil``). Falls back to
                ``config.hetzner.default_location``.
            ssh_keys: SSH key names or numeric IDs (passed as strings)
                to inject. Falls back to
                ``config.hetzner.default_hetzner_ssh_key`` when empty.
            labels: Optional Hetzner labels for the server.
            disposable: Explicitly track this creation for reviewed cleanup.
            wait_until_running: If True, poll until the server reports
                ``running`` status before returning. Recommended so the
                first ``servonaut connect`` after create just works.
            wait_timeout_seconds: Bound for the wait above.
            allow_no_ssh_keys: Override the default refusal to create a
                server without any SSH keys. When ``False`` (default)
                AND ``config.require_ssh_keys_on_create`` is True AND
                no keys are resolvable, a ``HetznerError`` is raised
                BEFORE the network call. Hetzner would otherwise spawn
                a server with a random root password emitted in the
                response that the CLI discards — leaving a billed
                unreachable box.
            confirm: Optional callback run once every check has passed and
                just before the create request. It receives the resolved
                ``{name, server_type, image, location, ssh_keys}`` and
                returns whether to go ahead; ``False`` raises
                :class:`HetznerCreateDeclined` and sends nothing.
            placement_group_id: Existing spread group in the selected project.
            review_stock_repeat: A local interactive confirmation can review an
                earlier acknowledged launch and accept the current recurring price.
            expected_launch_review: The catalog and billing state reviewed in
                the wizard, when it has already shown a confirmation.

        Returns:
            The new server as a Servonaut instance dict (matches the
            shape used by ``fetch_instances``).

        Raises:
            ValueError: On malformed name.
            HetznerError: Wraps any hcloud API failure, the
                no-SSH-keys footgun guard, and the post-create wait
                timeout. An accepted creation is audited separately from
                any subsequent readiness failure.
        """
        # ---- validation phase (audited) ----
        try:
            _validate_resource_name(name, kind='server')
        except ValueError as exc:
            self._audit(
                'create_server', name, success=False,
                reason=f"validation: {exc}",
            )
            raise

        if placement_group_id is not None and confirm is None:
            self._audit('create_server', name, success=False, reason="placement_group_review_required")
            raise HetznerError("Review and confirm the selected placement group before creating the server.")
        if expected_launch_review is not None and confirm is None:
            raise HetznerError("Confirm the server launch review before creating the server.")
        if labels and GROUPED_LAUNCH_LABEL in labels:
            raise ValueError("The Hetzner grouped launch recovery label is reserved by Servonaut.")
        try:
            launch_history = await asyncio.to_thread(self._refuse_unresolved_server_launch, name)
            if expected_launch_review is not None and expected_launch_review.recovery_fingerprint != launch_history:
                raise HetznerError("The earlier launch history changed. Review creation again.")
            if launch_history and placement_group_id is None and (not review_stock_repeat or confirm is None):
                raise HetznerError(
                    "An earlier server may still be billed. Review and confirm the current price "
                    "in the local CLI or create wizard to use this name."
                )
        except HetznerError:
            self._audit('create_server', name, success=False, reason='launch_recovery_required')
            raise

        if labels and DISPOSABLE_SERVER_LABEL in labels:
            raise HetznerError("That server label is reserved for disposable cleanup.")
        cleanup_journal = await self._run_cleanup(self._cleanup_journal) if disposable else None
        cleanup_marker = uuid4().hex if disposable else None
        server_type_name = server_type or self._config.default_server_type
        image_name = image or self._config.default_image
        location_name = location or self._config.default_location

        if not server_type_name or not image_name:
            self._audit(
                'create_server', name, success=False,
                reason="missing server_type or image (no default configured)",
            )
            raise ValueError(
                "server_type and image are required (no default configured)"
            )

        try:
            from hcloud.server_types.domain import ServerType
            from hcloud.images.domain import Image
            from hcloud.locations.domain import Location
        except ImportError as exc:
            self._audit(
                'create_server', name, success=False,
                reason="sdk_missing",
            )
            raise HetznerSDKMissingError(
                "hcloud is not installed. "
                "Install with: pip install 'servonaut[hetzner]'"
            ) from exc

        # ---- SSH key resolution (audited on failure) ----
        try:
            ssh_key_objs = await asyncio.to_thread(
                self._resolve_ssh_keys, ssh_keys
            )
        except HetznerError as exc:
            self._audit(
                'create_server', name, success=False,
                reason=f"ssh_key_resolution_failed: {exc}",
            )
            raise

        if (not ssh_key_objs and not allow_no_ssh_keys
                and self._config.require_ssh_keys_on_create):
            self._audit(
                'create_server', name, success=False,
                reason="refused: no ssh keys configured (footgun guard)",
            )
            raise HetznerError(
                "Refusing to create a Hetzner server without SSH keys. "
                "Hetzner would assign a random root password we cannot "
                "recover, leaving the server billed but unreachable. "
                "Pass --ssh-key NAME or set "
                "config.hetzner.default_hetzner_ssh_key. "
                "If you intentionally want a key-less server, "
                "set config.hetzner.require_ssh_keys_on_create=false "
                "or pass allow_no_ssh_keys=True."
            )

        placement = None
        stock_review = None
        if confirm is not None:
            summary = {
                'name': name,
                'server_type': server_type_name,
                'image': image_name,
                'location': location_name or '',
                'ssh_keys': [
                    str(getattr(k, 'name', '') or getattr(k, 'id', ''))
                    for k in ssh_key_objs
                ],
            }
            if disposable:
                summary['disposable'] = True
            if placement_group_id is not None:
                placement = await asyncio.to_thread(
                    self._prepare_grouped_server_create, summary, placement_group_id,
                    ssh_key_objs, labels, allow_no_ssh_keys, launch_history,
                )
                placement.cleanup_journal = cleanup_journal
                placement.cleanup_marker = cleanup_marker
                summary = deepcopy(placement.summary)
            elif launch_history or expected_launch_review is not None:
                stock_review = await asyncio.to_thread(
                    self._review_stock_server_create, self._get_image_action_client(), summary, ssh_key_objs,
                    launch_history,
                )
                summary = deepcopy(stock_review)
            if expected_launch_review is not None and expected_launch_review != self._server_launch_review(
                summary, launch_history,
            ):
                raise HetznerError("The selected server catalog or price changed. Review creation again.")
            if not confirm(summary):
                self._audit(
                    'create_server', name, success=False,
                    reason="declined: not confirmed",
                )
                raise HetznerCreateDeclined(f"Creation of {name!r} was cancelled.")

        # Image lookup: digit-only → numeric ID (for snapshots/backups);
        # otherwise → name lookup (for stock images like ubuntu-22.04).
        image_arg = (
            Image(id=int(image_name))
            if image_name.isdigit()
            else Image(name=image_name)
        )

        audit_details = {'server_type': server_type_name, 'image': image_name, 'location': location_name}

        def _do_create() -> Any:
            with hetzner_server_launch_lock(name):
                if self._refuse_unresolved_server_launch(name) != launch_history:
                    self._audit('create_server', name, success=False, reason='launch_history_changed')
                    raise HetznerError("The earlier launch history changed. Review creation again.")
                if placement is not None:
                    return self._submit_grouped_server_create(placement)
                return self._submit_stock_server_create(
                    {
                        'name': name,
                        'server_type': ServerType(name=server_type_name),
                        'image': image_arg,
                        'location': Location(name=location_name) if location_name else None,
                        'ssh_keys': ssh_key_objs or None,
                        'labels': {**(labels or {}), DISPOSABLE_SERVER_LABEL: cleanup_marker}
                        if cleanup_marker is not None else labels,
                        'start_after_create': True,
                    },
                    audit_details, cleanup_journal, cleanup_marker,
                    stock_review=stock_review, launch_history=launch_history,
                )

        if placement is None:
            server, tracked = await asyncio.to_thread(_do_create)
            if wait_until_running and (not disposable or tracked):
                server = await self._wait_for_created_server(name, server.id, wait_timeout_seconds)
        else:
            server, tracked = await self._finish_grouped_server_create(
                placement, _do_create, wait_until_running, wait_timeout_seconds, disposable, audit_details,
            )
        result = self._server_to_dict(server)
        if disposable:
            result.update(owned_by_servonaut=tracked, disposable=tracked)
            if not tracked:
                result['cleanup_notice'] = 'Creation receipt could not be verified. Review this server individually.'
        if placement is not None:
            result['placement_group'] = placement.summary['placement_group']
            result['marker'] = placement.receipt['marker']
        return result

    def _submit_stock_server_create(
        self, arguments: dict[str, Any], audit_details: dict[str, Any],
        cleanup_journal: CleanupReceipts | None, cleanup_marker: str | None,
        *, stock_review: dict[str, Any] | None = None, launch_history: str | None = None,
    ) -> tuple[Any, bool]:
        """Record the result inside the same thread that sends the billed write."""
        submission = None
        not_sent = False

        def observe(response: Any) -> None:
            nonlocal submission
            submission = response

        def observe_not_sent() -> None:
            nonlocal not_sent
            not_sent = True

        name = arguments['name']
        try:
            client = self._get_image_action_client(
                observe_submission=observe, observe_write_not_sent=observe_not_sent,
            )
        except HetznerError:
            self._audit('create_server', name, success=False, disposition='not_sent', reason='submission_unavailable')
            raise
        if stock_review is not None:
            try:
                arguments = self._revalidate_stock_server_create(client, arguments, stock_review, launch_history)
            except HetznerError:
                self._audit('create_server', name, success=False, disposition='not_sent', reason='launch_review_changed')
                raise
        try:
            server = client.servers.create(**arguments).server
            if (
                not _valid_provider_id(server.id)
                or not isinstance(server.name, str)
                or server.name.casefold() != name.casefold()
            ):
                raise ValueError("Hetzner returned an unverifiable server identity.")
        except Exception as exc:
            status = submission.status_code if submission is not None else None
            if status is not None and 200 <= status < 300:
                server = self._read_stock_create_acknowledgment(submission, name)
                tracked = self._record_stock_server_created(name, server, audit_details, cleanup_journal, cleanup_marker)
                reference = f"Server {server['id']} was created." if server else "Hetzner accepted server creation."
                message = f"{reference} Refresh the project inventory for its current state."
                if cleanup_marker is not None and not tracked:
                    message += " A server without a verified cleanup receipt requires individual review."
                raise HetznerCreateIncomplete(message) from None
            self._raise_stock_create_error(name, status, not_sent, cleanup_marker is not None, exc)
        tracked = self._record_stock_server_created(name, server, audit_details, cleanup_journal, cleanup_marker)
        return server, tracked

    def _review_stock_server_create(
        self, client: Any, summary: dict[str, Any], ssh_keys: Sequence[Any], launch_history: str | None,
    ) -> dict[str, Any]:
        name = summary['name']
        try:
            self._verify_server_name_available(client, name)
            preview = self._server_launch_catalog_and_quote(client, summary, launch_history, grouped=False)
        except HetznerError:
            raise
        except Exception as exc:
            raise HetznerError("Could not review the selected server configuration.") from exc
        return {**summary, **preview, 'ssh_key_ids': [key.id for key in ssh_keys],
                'project': self._config.label or 'Default'}

    def _revalidate_stock_server_create(
        self, client: Any, arguments: dict[str, Any], review: dict[str, Any], launch_history: str | None,
    ) -> dict[str, Any]:
        from hcloud.images.domain import Image
        from hcloud.locations.domain import Location
        from hcloud.server_types.domain import ServerType

        fresh = self._review_stock_server_create(client, review, arguments['ssh_keys'] or [], launch_history)
        if fresh != review:
            raise HetznerError("The selected server catalog or price changed. Review creation again.")
        return {
            **arguments, 'server_type': ServerType(id=review['server_type_id']),
            'image': Image(id=review['image_id']),
            'location': Location(id=review['location_id']) if review['location_id'] is not None else None,
        }

    @staticmethod
    def _read_stock_create_acknowledgment(response: Any, name: str) -> dict[str, Any]:
        try:
            payload = response.json()
        except ValueError:
            return {}
        server = payload.get('server') if isinstance(payload, dict) else None
        if not isinstance(server, dict):
            return {}
        observed_name = server.get('name')
        if (
            isinstance(observed_name, str)
            and observed_name.casefold() == name.casefold()
            and _valid_provider_id(server.get('id'))
        ):
            return server
        return {}

    def _record_stock_server_created(
        self, name: str, server: Any, audit_details: dict[str, Any],
        cleanup_journal: CleanupReceipts | None, cleanup_marker: str | None,
    ) -> bool:
        server_id = server.get('id') if isinstance(server, dict) else server.id
        tracked = False
        self._invalidate_cache()
        if cleanup_journal is not None and cleanup_marker is not None:
            tracked = self._record_disposable_server(cleanup_journal, server, cleanup_marker, name)
            self._audit(
                'create_disposable_server', str(server_id or ''), success=tracked,
                disposition='tracked' if tracked else 'untracked',
            )
        self._audit(
            'create_server', name, success=True, disposition='accepted', server_id=server_id, **audit_details,
        )
        return tracked

    def _raise_stock_create_error(
        self, name: str, status: int | None, not_sent: bool, disposable: bool, exc: Exception,
    ) -> NoReturn:
        from hcloud import APIException

        if status is not None and _rejected_image_mutation(status):
            disposition = 'rejected'
            if isinstance(exc, APIException) and exc.code == 'uniqueness_error':
                reason, message = 'name_in_use', "The server name is already in use in this project."
            else:
                reason, message = 'provider_rejected', f"Hetzner rejected server creation (HTTP {status})."
        elif not_sent:
            disposition, reason = 'not_sent', 'connection_failed'
            message = "Could not connect to Hetzner. The server creation request was not sent."
        else:
            disposition, reason = 'unverified', 'outcome_unverified'
            message = "Server creation is unverified. Inspect this project before retrying."
            if disposable:
                message += " Any server created without a receipt requires individual review."
            self._invalidate_cache()
        fields = {'disposition': disposition, 'reason': reason, 'http_status': status}
        if disposable:
            self._audit('create_disposable_server', '', success=False, **fields)
        self._audit('create_server', name, success=False, **fields)
        error = HetznerCreateIncomplete if disposition == 'unverified' else HetznerError
        raise error(message) from None

    async def _wait_for_created_server(self, name: str, server_id: int, timeout_seconds: int) -> Any:
        try:
            return await self._wait_until_running(server_id, timeout_seconds=timeout_seconds)
        except HetznerError as exc:
            self._audit('create_server_readiness', name, success=False, reason='readiness_unverified', server_id=server_id)
            raise HetznerCreateIncomplete(f"Server {server_id} was created. {exc}") from None
        finally:
            self._invalidate_cache()

    async def _finish_grouped_server_create(
        self, placement: _GroupedServerCreate, submit: Callable[[], Any],
        wait_until_running: bool, wait_timeout_seconds: int, disposable: bool, audit_details: dict[str, Any],
    ) -> tuple[Any, bool]:
        name = placement.summary['name']
        try:
            response = await asyncio.to_thread(submit)
            server = await self._complete_grouped_create(placement, response, wait_until_running, wait_timeout_seconds)
        except HetznerPlacementCreateIncomplete as exc:
            if exc.cleanup_tracked is not None:
                self._audit(
                    'create_disposable_server', str(exc.server_id or ''), success=exc.cleanup_tracked,
                    disposition='tracked' if exc.cleanup_tracked else 'untracked',
                )
            self._audit(
                'create_server', name, success=False, status=exc.status,
                group_id=exc.group_id, server_id=exc.server_id, action_id=exc.action_id, marker=exc.marker,
            )
            self._invalidate_cache()
            raise
        except Exception as exc:
            self._audit('create_server', name, success=False, reason='grouped_create_failed')
            if isinstance(exc, HetznerError):
                raise exc from None
            raise HetznerError("Failed to create the server in the selected placement group.") from None
        tracked = placement.cleanup_tracked
        if disposable:
            self._audit(
                'create_disposable_server', str(server.id) if type(server.id) is int else '',
                success=tracked, disposition='tracked' if tracked else 'untracked',
            )
        self._invalidate_cache()
        self._audit(
            'create_server', name, success=True, server_id=server.id, group_id=placement.group['id'], **audit_details,
        )
        return server, tracked

    def _prepare_grouped_server_create(
        self, summary: dict, group_id: int, ssh_keys: list,
        labels: dict | None, allow_no_ssh_keys: bool, launch_history: str | None,
    ) -> _GroupedServerCreate:
        name = summary['name']
        statuses: list[int] = []
        placement: _GroupedServerCreate | None = None

        def observe(response: Any) -> None:
            if placement is not None and 200 <= response.status_code < 300:
                self._remember_grouped_acceptance(placement, response)

        def observe_not_sent() -> None:
            if placement is not None:
                self._retire_unaccepted_submission(placement.journal, placement.receipt)
                placement.write_not_sent = True

        client = self._get_image_action_client(
            observe_write_status=statuses.append, observe_submission=observe,
            observe_write_not_sent=observe_not_sent,
        )
        try:
            group = self._review_placement_for_create(client, group_id)
            self._verify_server_name_available(client, name)
            summary.update(self._server_launch_catalog_and_quote(client, summary, launch_history, grouped=True))
            summary['placement_group'] = {'id': group['id'], 'name': group['name']}
            summary['ssh_key_ids'] = [key.id for key in ssh_keys]
            summary['labels'] = dict(labels or {})
            summary['allow_no_ssh_keys'] = allow_no_ssh_keys
            intent = self._placement_group_mac('hetzner-grouped-server-intent-v1', summary)
            journal = self._grouped_launch_journal()
            receipt = journal.prepare_launch(name.lower(), name, group_id, intent)
        except ImageRecoveryHoldUnverified as exc:
            raise HetznerError(f"{exc} {_pending_launch_message(name)}") from None
        except ImageRecoveryError:
            raise HetznerError(_pending_launch_message(name)) from None
        except HetznerError:
            raise
        except Exception as exc:
            raise HetznerError("Could not review the selected grouped server configuration.") from exc
        summary['marker'] = receipt['marker']
        placement = _GroupedServerCreate(client, group, summary, statuses, journal, receipt, intent)
        return placement

    async def get_server_launch_review(
        self, name: str, server_type: str, image: str, location: str, *, grouped: bool,
    ) -> HetznerServerLaunchReview:
        """Read the current catalog, regional quote, and recovery history before the user confirms."""
        _validate_resource_name(name, kind='server')

        def review() -> HetznerServerLaunchReview:
            launch_history = self._refuse_unresolved_server_launch(name)
            client = self._get_image_action_client()
            summary = {'server_type': server_type, 'image': image, 'location': location}
            try:
                details = self._server_launch_catalog_and_quote(client, summary, launch_history, grouped=grouped)
            except HetznerError:
                raise
            except Exception as exc:
                raise HetznerError("Could not review the selected server configuration.") from exc
            return self._server_launch_review(details, launch_history)

        return await asyncio.to_thread(review)

    @staticmethod
    def _server_launch_review(summary: dict[str, Any], history: str | None) -> HetznerServerLaunchReview:
        return HetznerServerLaunchReview(
            catalog=(summary['server_type_id'], summary['image_id'], summary['location_id']),
            quote=(summary['monthly_price_gross'], summary['currency']),
            previous_outcome_warning=summary.get('previous_outcome_warning'),
            recovery_fingerprint=history,
        )

    def _server_launch_catalog_and_quote(
        self, client: Any, summary: dict[str, Any], history: str | None, *, grouped: bool,
    ) -> dict[str, Any]:
        catalog = self._grouped_create_catalog(client, summary)
        amount, currency = self._grouped_create_monthly_price(client, summary['server_type'], summary['location'])
        price = Decimal(amount) if amount is not None else None
        if currency is None or price is None or not price.is_finite() or price < 0:
            amount = currency = None
        details = {**catalog, 'monthly_price_gross': amount, 'currency': currency}
        if history is not None:
            if amount is None:
                raise HetznerError("The current price is unavailable. Select a location with a current quote and review again.")
            details.update(
                previous_outcome_warning=CLOUD_REPEAT_IMPACT['grouped-launch' if grouped else 'clone'],
                _recovery_fingerprint=history,
            )
        return details

    def _remember_grouped_acceptance(self, placement: _GroupedServerCreate, response: Any) -> None:
        """Keep only causal IDs from an accepted reply before the SDK parses it."""
        evidence: dict[str, Any] = {'status': 'pending', 'accepted': True}
        try:
            payload = response.json()
            server = payload.get('server') if isinstance(payload, dict) else None
            if isinstance(server, dict):
                server_id = server.get('id')
                labels = server.get('labels')
                if (
                    type(server_id) is int and server_id > 0
                    and server.get('name') == placement.summary['name']
                    and isinstance(labels, dict)
                    and labels.get(GROUPED_LAUNCH_LABEL) == placement.receipt['marker']
                ):
                    action_id = self._grouped_create_action_id(payload.get('action'), server_id)
                    placement.accepted_server_id = server_id
                    placement.accepted_action_id = action_id
                    evidence.update(server_id=server_id, action_id=action_id)
                    if (response.status_code == 201 and placement.cleanup_journal is not None
                            and placement.cleanup_marker is not None):
                        placement.cleanup_tracked = self._record_disposable_server(
                            placement.cleanup_journal, server, placement.cleanup_marker, placement.summary['name'],
                        )
        except ValueError:
            # A 2xx still acknowledges the request even when IDs cannot be decoded.
            pass
        try:
            placement.journal.remember(placement.receipt, evidence, from_submission=True)
        except ImageRecoveryError:
            raise placement.incomplete() from None

    @staticmethod
    def _grouped_create_catalog(client: Any, summary: dict) -> dict:
        server_type = client.server_types.get_by_name(summary['server_type'])
        image_key = summary['image']
        architecture = getattr(server_type, 'architecture', None)
        if image_key.isdigit():
            image = client.images.get_by_id(int(image_key))
            image_found = getattr(image, 'id', None) == int(image_key)
        else:
            candidates = client.images.get_all(
                name=image_key, architecture=[architecture] if architecture else None,
            )
            matches = [
                item for item in candidates if item.name == image_key
                and (not architecture or item.architecture == architecture)
            ]
            image = matches[0] if len(matches) == 1 else None
            image_found = image is not None
        location_name = summary['location']
        location = client.locations.get_by_name(location_name) if location_name else None
        if (
            getattr(server_type, 'name', None) != summary['server_type']
            or not image_found
            or (architecture and getattr(image, 'architecture', None) != architecture)
            or (location_name and getattr(location, 'name', None) != location_name)
        ):
            raise HetznerError("The selected server type, image or location is unavailable in this project.")
        ids = {'server_type_id': server_type.id, 'image_id': image.id}
        if location_name:
            ids['location_id'] = location.id
        if any(type(value) is not int or value < 1 for value in ids.values()):
            raise HetznerError("Hetzner returned an invalid server catalog ID.")
        return {**ids, 'location_id': ids.get('location_id')}

    def _submit_grouped_server_create(self, placement: _GroupedServerCreate) -> Any:
        client, summary = placement.client, placement.summary
        group = self._revalidate_placement_for_create(client, placement.group)
        current = self._server_launch_catalog_and_quote(
            client, summary, summary.get('_recovery_fingerprint'), grouped=True,
        )
        if any(summary[key] != value for key, value in current.items()):
            raise HetznerError("The selected server catalog or price changed. Review creation again.")
        self._verify_server_name_available(client, summary['name'])
        with placement.journal.submission_lock(placement.receipt) as acquired:
            if not acquired:
                raise HetznerError(_pending_launch_message(summary['name']))
            return self._send_grouped_server_create(placement, group)

    def _send_grouped_server_create(self, placement: _GroupedServerCreate, group: Any) -> Any:
        from hcloud import APIException
        from hcloud.images.domain import Image
        from hcloud.locations.domain import Location
        from hcloud.server_types.domain import ServerType
        from hcloud.ssh_keys.domain import SSHKey

        client, summary = placement.client, placement.summary
        try:
            claimed = placement.journal.claim(placement.receipt, placement.intent)
        except ImageRecoveryReviewExpired as exc:
            raise HetznerError(str(exc)) from None
        except ImageRecoveryHoldUnverified as exc:
            raise HetznerError(f"{exc} {_pending_launch_message(summary['name'])}") from None
        except ImageRecoveryError:
            raise HetznerError(_pending_launch_message(summary['name'])) from None
        if not claimed:
            raise HetznerError(_pending_launch_message(summary['name']))
        labels = {**summary['labels'], GROUPED_LAUNCH_LABEL: placement.receipt['marker']}
        if placement.cleanup_marker is not None:
            labels[DISPOSABLE_SERVER_LABEL] = placement.cleanup_marker
        try:
            return client.servers.create(
                name=summary['name'],
                server_type=ServerType(id=summary['server_type_id']),
                image=Image(id=summary['image_id']),
                location=Location(id=summary['location_id']) if summary['location_id'] is not None else None,
                ssh_keys=[SSHKey(id=key_id) for key_id in summary['ssh_key_ids']] or None,
                labels=labels,
                start_after_create=True,
                placement_group=group,
            )
        except Exception as exc:
            if placement.write_not_sent:
                raise HetznerError("Server creation was not sent to Hetzner. Request a fresh review.") from None
            if (
                placement.statuses and placement.statuses[-1] in DEFINITE_WRITE_REJECTIONS
                and isinstance(exc, APIException) and isinstance(exc.code, str)
                and _rejected_image_mutation(exc.code)
            ):
                try:
                    self._retire_unaccepted_submission(placement.journal, placement.receipt)
                except HetznerError:
                    raise placement.incomplete() from None
                raise HetznerError(f"Hetzner rejected server creation (HTTP {placement.statuses[-1]}).") from exc
            raise placement.incomplete() from exc

    async def get_grouped_server_monthly_price(
        self, server_type: str, location: str | None,
    ) -> tuple[str | None, str | None]:
        """Read the selected project's monthly base quote and its billing currency."""
        return await asyncio.to_thread(
            self._grouped_create_monthly_price, self._get_image_action_client(), server_type, location,
        )

    def _grouped_create_monthly_price(
        self, client: Any, server_type: str, location: str | None,
    ) -> tuple[str | None, str | None]:
        from hcloud import APIException
        from requests.exceptions import RequestException

        try:
            pricing = client.request(method='GET', url='/pricing')['pricing']
            currency = pricing['currency']
            if not isinstance(currency, str) or not re.fullmatch(r'[A-Z]{3}', currency):
                return None, None
            selected = next((item for item in pricing['server_types'] if item['name'] == server_type), {})
            for price in selected.get('prices') or ():
                if price.get('location') == location:
                    gross = self._format_price((price.get('price_monthly') or {}).get('gross'), 2)
                    return (gross, currency) if gross else (None, None)
        except (APIException, RequestException, AttributeError, KeyError, TypeError, ValueError):
            # The API may withhold a regional quote. Creation can still be reviewed.
            return None, None
        return None, None

    async def _complete_grouped_create(
        self, placement: _GroupedServerCreate, response: Any,
        wait_until_running: bool, wait_timeout_seconds: int,
    ) -> Any:
        client, name = placement.client, placement.summary['name']
        server = getattr(response, 'server', None)
        server_id = placement.accepted_server_id
        action_id = placement.accepted_action_id
        if server_id is None or getattr(server, 'id', None) != server_id or getattr(server, 'name', None) != name:
            raise placement.incomplete()
        evidence = {'server_id': server_id, 'action_id': action_id}
        try:
            if wait_until_running:
                server = await self._wait_until_running(
                    server_id, timeout_seconds=wait_timeout_seconds, client=client,
                )
            if server.id == server_id and server.name == name:
                ready = await asyncio.to_thread(
                    self._verify_created_placement, client, server_id, name,
                    placement.group, placement.receipt['marker'],
                )
                if ready:
                    await asyncio.to_thread(
                        placement.journal.remember, placement.receipt, {**evidence, 'status': 'success'},
                    )
                    return server
        except Exception as exc:
            raise placement.incomplete(server_id, action_id) from exc
        raise placement.incomplete(server_id, action_id)

    @staticmethod
    def _grouped_create_action_id(action: Any, server_id: int | None) -> int | None:
        if isinstance(action, dict):
            action_id, command, resources = action.get('id'), action.get('command'), action.get('resources')
        else:
            action_id = getattr(action, 'id', None)
            command = getattr(action, 'command', None)
            resources = getattr(action, 'resources', None)
        if server_id is None or type(action_id) is not int or action_id < 1:
            return None
        if command != 'create_server' or not isinstance(resources, (list, tuple)):
            return None
        servers = [
            item.get('id') for item in resources
            if isinstance(item, dict) and item.get('type') == 'server'
        ]
        return action_id if len(servers) == 1 and type(servers[0]) is int and servers[0] == server_id else None

    def _refuse_unresolved_server_launch(self, name: str) -> str | None:
        from servonaut.config.manager import CONFIG_DIR

        try:
            (CONFIG_DIR / 'hetzner-image-recovery' / 'receipts.sqlite3').lstat()
        except FileNotFoundError:
            return None
        except OSError:
            raise HetznerError("Could not verify local Hetzner launch recovery history.") from None
        try:
            journal = self._image_recovery_journal()
            journal.require_server_launch_resolved(name)
            return journal.disposition_fingerprint('clone', name)
        except ImageRecoveryPending:
            raise HetznerError(
                f"An earlier Hetzner server launch is unresolved. {_pending_launch_message(name)} "
                "For a clone, check its status using the original project."
            ) from None
        except ImageRecoveryCredentialUnverified as exc:
            raise HetznerError(f"{exc} {_pending_launch_message(name)}") from None
        except ImageRecoveryError as exc:
            raise HetznerError(str(exc)) from None

    async def delete_server(self, identifier: str) -> bool:
        """Delete a Hetzner Cloud server by ID or name.

        Args:
            identifier: Numeric server ID (as a string) or server name.
                Validated against the same character class as
                :func:`_validate_resource_name` to prevent log/audit
                injection from upstream agent payloads. Numeric IDs
                bypass the name regex.

        Returns:
            True on success.

        Raises:
            ValueError: On malformed identifier.
            HetznerError: Wraps any hcloud API failure (incl. not-found).
                Every raise path writes a failure audit row first.
        """
        # Cheap input validation — write an audit row even on rejection
        # so the forensic trail captures the attempt.
        if not isinstance(identifier, str) or not identifier:
            self._audit(
                'delete_server', str(identifier), success=False,
                reason='validation: empty or non-string identifier',
            )
            raise ValueError("identifier must be a non-empty string")
        if not (identifier.isdigit() or _NAME_RE.match(identifier)):
            self._audit(
                'delete_server', identifier, success=False,
                reason='validation: invalid identifier shape',
            )
            raise ValueError(
                f"Invalid identifier shape: {identifier!r}. "
                "Expected a numeric ID or a Hetzner name "
                "([a-zA-Z0-9][a-zA-Z0-9._-]{0,252})."
            )

        def _do_delete():
            client = self._get_client()
            server = self._lookup_server_blocking(client, identifier)
            if server is None:
                raise HetznerError(f"Server not found: {identifier}")
            return client.servers.delete(server)

        try:
            await asyncio.to_thread(_do_delete)
        except HetznerError as exc:
            self._audit(
                'delete_server', identifier, success=False,
                reason=str(exc)[:200],
            )
            raise
        except Exception as exc:
            self._audit(
                'delete_server', identifier, success=False,
                reason=f"api_error: {str(exc)[:200]}",
            )
            raise HetznerError(
                f"Failed to delete server {identifier!r}: {exc}"
            ) from exc

        self._invalidate_cache()
        self._audit('delete_server', identifier, success=True)
        return True

    # ------------------------------------------------------------------
    # Lifecycle: power on / power off / shutdown / reboot
    # ------------------------------------------------------------------

    async def power_on(self, identifier: str) -> bool:
        """Boot a stopped server. Hard power-on, no graceful sequence."""
        return await self._lifecycle_action(
            identifier, 'power_on', lambda c, s: c.servers.power_on(s),
        )

    async def power_off(self, identifier: str) -> bool:
        """Hard power off — equivalent to pulling the cord. Use sparingly.

        Prefer :meth:`shutdown` (graceful ACPI) for clean shutdowns;
        ``power_off`` is for unresponsive servers.
        """
        return await self._lifecycle_action(
            identifier, 'power_off', lambda c, s: c.servers.power_off(s),
        )

    async def shutdown(self, identifier: str) -> bool:
        """Send an ACPI shutdown signal — graceful OS-level halt.

        The OS may take 10-60 seconds to actually power off; the action
        returns once Hetzner has accepted the signal, not once the
        server is fully off. Status will read ``stopping`` then ``off``.
        """
        return await self._lifecycle_action(
            identifier, 'shutdown', lambda c, s: c.servers.shutdown(s),
        )

    async def reboot(self, identifier: str) -> bool:
        """Send a graceful reboot signal (ACPI). Server stays billed."""
        return await self._lifecycle_action(
            identifier, 'reboot', lambda c, s: c.servers.reboot(s),
        )

    async def _lifecycle_action(
        self, identifier: str, action: str, sdk_call,
    ) -> bool:
        """Shared implementation for power_on/power_off/shutdown/reboot.

        Encapsulates the input-validation, server-lookup, audit, and
        cache-bust path so each public method stays a one-liner. The
        per-action SDK call is passed as a callback to avoid coupling
        this helper to the hcloud client surface.

        Args:
            identifier: Numeric ID or Hetzner name (validated like
                :meth:`delete_server`).
            action: Audit-row action name (``power_on`` etc.).
            sdk_call: ``(client, server) -> Action`` callback that
                invokes the actual hcloud SDK method.

        Returns:
            True on accepted action. Hetzner returns an Action object
            on success; we don't poll it (the manager screen refreshes
            the table to surface the resulting state change).

        Raises:
            ValueError: On malformed identifier.
            HetznerError: Wraps SDK errors and not-found.
        """
        if not isinstance(identifier, str) or not identifier:
            self._audit(
                action, str(identifier), success=False,
                reason='validation: empty or non-string identifier',
            )
            raise ValueError("identifier must be a non-empty string")
        if not (identifier.isdigit() or _NAME_RE.match(identifier)):
            self._audit(
                action, identifier, success=False,
                reason='validation: invalid identifier shape',
            )
            raise ValueError(
                f"Invalid identifier shape: {identifier!r}. "
                "Expected a numeric ID or a Hetzner name."
            )

        def _do():
            client = self._get_client()
            server = self._lookup_server_blocking(client, identifier)
            if server is None:
                raise HetznerError(f"Server not found: {identifier}")
            return sdk_call(client, server)

        try:
            await asyncio.to_thread(_do)
        except HetznerError as exc:
            self._audit(action, identifier, success=False,
                        reason=str(exc)[:200])
            raise
        except Exception as exc:
            self._audit(action, identifier, success=False,
                        reason=f"api_error: {str(exc)[:200]}")
            raise HetznerError(
                f"Failed to {action} server {identifier!r}: {exc}"
            ) from exc

        self._invalidate_cache()
        self._audit(action, identifier, success=True)
        return True

    async def fetch_server_status(self, identifier: str) -> Optional[str]:
        """Read the current lowercased Hetzner server status for *identifier*, or None."""
        if not isinstance(identifier, str) or not identifier:
            return None
        if not (identifier.isdigit() or _NAME_RE.match(identifier)):
            return None

        def _read() -> Optional[str]:
            client = self._get_client()
            server = self._lookup_server_blocking(client, identifier)
            if server is None:
                return None
            status = getattr(server, "status", None)
            return status.strip().lower() if isinstance(status, str) and status.strip() else None

        return await asyncio.to_thread(_read)

    # ------------------------------------------------------------------
    # SSH keys
    # ------------------------------------------------------------------

    async def list_ssh_keys(self) -> List[dict]:
        """List SSH keys registered with Hetzner Cloud.

        Returns:
            List of dicts: ``{id, name, fingerprint, public_key, labels}``.
        """
        def _do():
            client = self._get_client()
            return client.ssh_keys.get_all()

        keys = await asyncio.to_thread(_do)
        return [
            {
                'id': str(k.id),
                'name': k.name,
                'fingerprint': k.fingerprint or '',
                'public_key': k.public_key or '',
                'labels': dict(k.labels or {}),
            }
            for k in keys
        ]

    async def create_ssh_key(self, name: str, public_key: str) -> dict:
        """Register a new SSH public key with Hetzner Cloud.

        Args:
            name: Display name for the key.
            public_key: Full public-key text (e.g. ``ssh-ed25519 AAA...``).
        """
        try:
            _validate_resource_name(name, kind='SSH key')
        except ValueError as exc:
            self._audit(
                'create_ssh_key', name, success=False,
                reason=f"validation: {exc}",
            )
            raise

        public_key = (public_key or '').strip()
        if not public_key.startswith(('ssh-', 'ecdsa-', 'sk-')):
            self._audit(
                'create_ssh_key', name, success=False,
                reason='validation: public_key prefix mismatch',
            )
            raise ValueError(
                "public_key must start with an SSH key type prefix "
                "(e.g. 'ssh-ed25519 AAA...')"
            )

        def _do():
            client = self._get_client()
            return client.ssh_keys.create(name=name, public_key=public_key)

        try:
            key = await asyncio.to_thread(_do)
        except Exception as exc:
            # Truncate to bound how much SDK-supplied error text (which
            # can include public-key fingerprints / fragments on
            # already-exists errors) lands in the audit row.
            self._audit(
                'create_ssh_key', name, success=False,
                reason=f"api_error: {exc.__class__.__name__}: {str(exc)[:160]}",
            )
            raise HetznerError(
                f"Failed to register SSH key {name!r}: {exc}"
            ) from exc

        self._audit('create_ssh_key', name, success=True, key_id=key.id)
        return {
            'id': str(key.id),
            'name': key.name,
            'fingerprint': key.fingerprint or '',
        }

    async def delete_ssh_key(self, identifier: str) -> bool:
        """Delete a Hetzner Cloud SSH key by name or numeric ID.

        Mirrors :meth:`delete_server`'s shape — input validation,
        lookup, SDK call, audit. Servers that already had this key
        injected are unaffected (Hetzner copies the key onto each
        server's authorized_keys at create time, the registry entry
        is just a directory).

        Args:
            identifier: Numeric key ID (as a string) or key name.

        Returns:
            True on success.

        Raises:
            ValueError: On malformed identifier.
            HetznerError: Wraps any hcloud API failure (incl. not-found).
        """
        if not isinstance(identifier, str) or not identifier:
            self._audit(
                'delete_ssh_key', str(identifier), success=False,
                reason='validation: empty or non-string identifier',
            )
            raise ValueError("identifier must be a non-empty string")
        if not (identifier.isdigit() or _NAME_RE.match(identifier)):
            self._audit(
                'delete_ssh_key', identifier, success=False,
                reason='validation: invalid identifier shape',
            )
            raise ValueError(
                f"Invalid identifier shape: {identifier!r}. "
                "Expected a numeric ID or a Hetzner key name."
            )

        def _do_delete():
            client = self._get_client()
            key = None
            if identifier.isdigit():
                try:
                    key = client.ssh_keys.get_by_id(int(identifier))
                except Exception:
                    key = None
            if key is None:
                try:
                    key = client.ssh_keys.get_by_name(identifier)
                except Exception:
                    key = None
            if key is None:
                raise HetznerError(f"SSH key not found: {identifier}")
            return client.ssh_keys.delete(key)

        try:
            await asyncio.to_thread(_do_delete)
        except HetznerError as exc:
            self._audit(
                'delete_ssh_key', identifier, success=False,
                reason=str(exc)[:200],
            )
            raise
        except Exception as exc:
            self._audit(
                'delete_ssh_key', identifier, success=False,
                reason=f"api_error: {str(exc)[:200]}",
            )
            raise HetznerError(
                f"Failed to delete SSH key {identifier!r}: {exc}"
            ) from exc

        self._audit('delete_ssh_key', identifier, success=True)
        return True

    # ------------------------------------------------------------------
    # Server types
    # ------------------------------------------------------------------

    async def list_server_types(self) -> List[dict]:
        """List Hetzner Cloud server types and their hourly prices.

        Returns:
            List of dicts: ``{id, name, description, cores, memory_gb,
            disk_gb, architecture, hourly_price_eur, monthly_price_eur,
            currency}``. Prices use the first per-location entry — a
            normalisation; per-location prices are nearly identical
            within a region group anyway.
        """
        def _do():
            client = self._get_client()
            return client.server_types.get_all()

        types = await asyncio.to_thread(_do)
        out: List[dict] = []
        for t in types:
            hourly_price = ''
            monthly_price = ''
            prices = t.prices or []
            if prices:
                first = prices[0] or {}
                price_hourly = first.get('price_hourly') or {}
                price_monthly = first.get('price_monthly') or {}
                hourly_price = self._format_price(price_hourly.get('gross'), 4)
                monthly_price = self._format_price(price_monthly.get('gross'), 2)
            out.append({
                'id': str(t.id),
                'name': t.name,
                'description': t.description or '',
                'cores': t.cores or 0,
                'memory_gb': t.memory or 0,
                'disk_gb': t.disk or 0,
                'architecture': t.architecture or '',
                'hourly_price_gross': hourly_price,
                'monthly_price_gross': monthly_price,
                # Hetzner Cloud bills in EUR globally (the API does not
                # surface per-location currency because there is none —
                # all locations, including ash/hil in the US, bill in
                # EUR). We tag the dict with EUR so downstream callers
                # don't have to guess.
                'currency': 'EUR',
            })
        return out

    @staticmethod
    def _format_price(value: Any, decimals: int) -> str:
        """Format a Hetzner gross-price string to a readable decimal.

        Hetzner returns prices as overspecified strings like
        ``"0.0115200000000000"``. Cast through float to drop trailing
        zeros, then quantise to ``decimals`` places. Returns ``""`` when
        the input is missing or unparseable so the caller can show ``-``.
        """
        if value is None or value == '':
            return ''
        try:
            return f"{float(value):.{decimals}f}"
        except (TypeError, ValueError):
            return ''

    # ------------------------------------------------------------------
    # Locations & images
    # ------------------------------------------------------------------

    async def list_locations(self) -> List[dict]:
        """List Hetzner Cloud datacentre locations.

        Returns:
            List of dicts: ``{id, name, description, country, city,
            network_zone}``.
        """
        def _do():
            client = self._get_client()
            return client.locations.get_all()

        locations = await asyncio.to_thread(_do)
        return [
            {
                'id': str(loc.id),
                'name': loc.name or '',
                'description': loc.description or '',
                'country': loc.country or '',
                'city': loc.city or '',
                'network_zone': loc.network_zone or '',
            }
            for loc in locations
        ]

    async def list_images(
        self, architecture: Optional[str] = None,
    ) -> List[dict]:
        """List Hetzner Cloud stock OS images.

        Args:
            architecture: Optional ``"x86"`` or ``"arm"`` filter — passed
                straight through to the SDK so the API does the work.
                ARM server types only boot ARM images, so the wizard
                filters by the selected server type's architecture to
                avoid surfacing a guaranteed-failure image pick.

        Returns:
            List of dicts: ``{id, name, description, os_flavor,
            os_version, architecture}``. Only ``type=system`` images
            are returned — snapshots and backups are intentionally
            excluded from the wizard surface.
        """
        def _do():
            client = self._get_client()
            kwargs: Dict[str, Any] = {'type': ['system']}
            if architecture:
                kwargs['architecture'] = [architecture]
            return client.images.get_all(**kwargs)

        try:
            images = await asyncio.to_thread(_do)
        except TypeError:
            # Older hcloud-python releases (<1.30) lack the
            # ``architecture`` kwarg on get_all. Retry without the
            # filter and fall back to client-side filtering.
            def _do_legacy():
                client = self._get_client()
                return client.images.get_all(type=['system'])
            images = await asyncio.to_thread(_do_legacy)
            if architecture:
                images = [
                    i for i in images
                    if (getattr(i, 'architecture', '') or '') == architecture
                ]

        out: List[dict] = []
        for img in images:
            out.append({
                'id': str(img.id),
                'name': img.name or '',
                'description': img.description or '',
                'os_flavor': getattr(img, 'os_flavor', '') or '',
                'os_version': getattr(img, 'os_version', '') or '',
                'architecture': getattr(img, 'architecture', '') or '',
            })
        return out

    async def list_server_images(self) -> list[dict]:
        """List snapshots and backups visible in this Cloud project.

        Image sizes are in GB. Missing source metadata, size and protection
        are represented by None.
        """
        def _list() -> list[dict]:
            client = self._get_client()
            images = client.images.get_all(type=list(_SERVER_IMAGE_TYPES))
            return [
                self._server_image_dict(image)
                for image in images
                if image.type in _SERVER_IMAGE_TYPES
            ]

        return await asyncio.to_thread(_list)

    async def get_server_image(self, image_id: int) -> dict:
        """Read one project snapshot or backup, raising if it is missing."""
        def _get() -> dict:
            image = self._get_bound_image(self._get_client(), image_id)
            return self._image_details(image)

        return await asyncio.to_thread(_get)

    @staticmethod
    def _get_bound_image(client: Any, image_id: int) -> BoundImage:
        from hcloud import APIException

        try:
            image = client.images.get_by_id(image_id)
        except APIException as exc:
            if exc.code in ('not_found', 404):
                raise HetznerImageNotFoundError(image_id) from exc
            raise
        if image.type not in _SERVER_IMAGE_TYPES:
            raise HetznerImageNotFoundError(image_id)
        return image

    def _image_details(self, image: BoundImage) -> dict:
        details = self._server_image_dict(image)
        details['disk_size'] = image.disk_size
        details['labels'] = image_user_labels(image.labels)
        return details

    @staticmethod
    def _server_image_dict(image: BoundImage) -> dict:
        """Map an image using only metadata included by the image endpoint."""
        # Accessing an absent field on the incomplete BoundServer would cause
        # the SDK to fetch the server, which may have been deleted.
        source = image.created_from
        source_data = source.data_model if source is not None else None
        return {
            'id': image.id,
            'type': image.type,
            'description': image.description,
            'architecture': image.architecture,
            'status': image.status,
            'image_size': image.image_size,
            'source_server_id': source_data.id if source_data is not None else None,
            'source_server_name': (
                (source_data.name or None) if source_data is not None else None
            ),
            'delete_protected': (image.protection or {}).get('delete'),
        }

    # ------------------------------------------------------------------
    # Snapshot writes and read-only recovery
    # ------------------------------------------------------------------

    def _image_recovery_digest(self, *fields: Any) -> str:
        _, token = self._get_project_connection()
        value = json.dumps(fields, separators=(',', ':'), sort_keys=True).encode()
        return hmac.digest(token.encode(), value, 'sha256').hex()

    def _image_submission_intent(self, receipt: sqlite3.Row, *fields: Any) -> str:
        if receipt['origin'] is None:
            return self._image_recovery_digest(*fields)
        value = json.dumps(fields, separators=(',', ':'), sort_keys=True).encode()
        return hmac.digest(bytes.fromhex(receipt['origin']), bytes.fromhex(receipt['marker']) + value, 'sha256').hex()

    def _canonical_project_endpoint(self) -> str:
        endpoint, _ = self._get_project_connection()
        if endpoint is None:
            endpoint = inspect.signature(self._client_class()).parameters['api_endpoint'].default
        parts = urlsplit(endpoint)
        authority = parts.netloc.lower()
        if parts.port == (443 if parts.scheme == 'https' else 80):
            authority = authority.rsplit(':', 1)[0]
        return urlunsplit((parts.scheme, authority, parts.path.rstrip('/'), '', ''))

    def _image_recovery_journal(self) -> ImageRecoveryJournal:
        return self._project_recovery_journal("image")

    def _project_recovery_journal(self, resource_kind: str) -> ImageRecoveryJournal:
        from servonaut.config.manager import CONFIG_DIR

        _, token = self._get_project_connection()
        credential = self._image_recovery_digest('project', self._canonical_project_endpoint())
        project = self._recovery_project_key(self._config.recovery_scope_id)
        aliases_current = self._config.recovery_aliases_match_credential(token)
        aliases = tuple(
            key for configured_id in self._config.recovery_alias_project_ids
            if (key := self._recovery_project_key(configured_id)) is not None and key != project
        ) if aliases_current else ()
        return ImageRecoveryJournal(
            CONFIG_DIR / f'hetzner-{resource_kind}-recovery', project, credential, aliases,
            aliases_current=aliases_current, resource_kind=resource_kind,
            identity_unverified=self._config.recovery_project_id != "" and project is None,
            project_label=self._config.label.strip() or HETZNER,
        )

    @staticmethod
    def _recovery_project_key(configured_id: str) -> str | None:
        if isinstance(configured_id, str) and _OPERATION_MARKER_RE.fullmatch(configured_id):
            return hashlib.sha256(f'hetzner-project:{configured_id}'.encode()).hexdigest()
        return None

    @staticmethod
    def _journal_call(method: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        try:
            return method(*args, **kwargs)
        except ImageRecoveryPending as exc:
            raise HetznerImageRecoveryPendingError(exc) from None
        except ImageRecoveryError as exc:
            raise HetznerError(str(exc)) from None

    async def prepare_image_recovery(
        self, operation: str, *, server_id: int | None = None, image_id: int | None = None,
        name: str | None = None, marker: str | None = None,
    ) -> str:
        """Persist a new request marker or validate a previously prepared marker."""
        def _prepare() -> str:
            journal = self._image_recovery_journal()
            return self._prepare_image_recovery(
                journal, operation, server_id=server_id, image_id=image_id, name=name, marker=marker,
            )['marker']

        return await asyncio.to_thread(_prepare)

    def _prepare_image_recovery(
        self, journal: ImageRecoveryJournal, operation: str, *, server_id: int | None = None,
        image_id: int | None = None, name: str | None = None, marker: str | None = None,
    ) -> sqlite3.Row:
        self._validate_operation_marker(marker)
        if (
            operation == 'create' and type(server_id) is int and server_id > 0
            and image_id is None and name is None
        ):
            target = str(server_id)
        elif operation == 'clone' and type(image_id) is int and image_id > 0 and server_id is None:
            target = _validate_resource_name(name or '', kind='server')
        else:
            raise ValueError("Snapshot recovery requires a server ID. Clone recovery requires a source image ID and name.")
        return self._journal_call(
            journal.prepare, operation, target, marker=marker, server_id=server_id, image_id=image_id, name=name,
        )

    async def list_pending_image_actions(self) -> list[dict]:
        """List submitted unresolved requests in the selected project."""
        def _read() -> list[dict]:
            return self._journal_call(self._image_recovery_journal().pending, include_unverified=True)

        return await asyncio.to_thread(_read)

    async def get_snapshot_source(self, server_id: int) -> dict:
        """Read the exact source server in the selected project."""
        def _get() -> dict:
            server = self._get_image_action_client().servers.get_by_id(server_id)
            return self._server_to_dict(server)

        return await asyncio.to_thread(_get)

    async def prepare_server_rebuild(
        self, server_id: int, image_id: int, *, marker: str | None = None,
    ) -> dict:
        """Bind the live, exact rebuild review to a durable recovery reference."""
        self._validate_rebuild_ids(server_id, image_id=image_id, marker=marker, require_image=True)

        def prepare() -> dict:
            journal = self._image_recovery_journal()
            if marker is not None:
                previous = self._find_rebuild_receipt(journal, server_id, image_id=image_id, marker=marker)
                if previous['status'] != 'prepared':
                    raise HetznerError("This rebuild review was already submitted. Check the rebuild status.")
            client = self._get_image_action_client()
            review, _, _ = self._rebuild_review(client, server_id, image_id)
            receipt = self._journal_call(
                journal.prepare, 'rebuild', str(server_id), marker=marker,
                server_id=server_id, image_id=image_id, name=None, review=self._rebuild_review_digest(review),
            )
            warning = self._cloud_repeat_warning('rebuild', server_id)
            if warning is not None:
                review['previous_outcome_warning'] = warning
            return {**review, 'marker': receipt['marker']}

        return await asyncio.to_thread(prepare)

    async def rebuild_from_image(self, server_id: int, image_id: int, *, marker: str) -> dict:
        """Revalidate an approved rebuild and send at most one POST."""
        if marker is None:
            raise ValueError("Use the recovery reference from a rebuild preview.")
        self._validate_rebuild_ids(server_id, image_id=image_id, marker=marker, require_image=True)
        return await asyncio.to_thread(self._submit_rebuild, server_id, image_id, marker)

    async def get_rebuild_status(
        self, server_id: int, *, action_id: int | None = None,
        image_id: int | None = None, marker: str | None = None,
    ) -> dict:
        """Read a rebuild receipt using only an action ID bound at submission."""
        self._validate_rebuild_ids(server_id, image_id=image_id, action_id=action_id, marker=marker)

        def read() -> dict:
            journal = self._image_recovery_journal()
            receipt = self._find_rebuild_receipt(
                journal, server_id, image_id=image_id, marker=marker, action_id=action_id,
            )
            if action_id is not None and action_id != receipt['action_id']:
                raise ValueError("The action ID does not match the saved rebuild receipt.")
            return self._read_rebuild_status(journal, receipt)

        return await asyncio.to_thread(read)

    _REBUILD_RELEASED_NEXT_STEP = (
        "The original rebuild outcome remains unverified. A later rebuild requires its own fresh disk-impact review."
    )

    def _find_rebuild_receipt(
        self, journal: ImageRecoveryJournal, server_id: int, *, image_id: int | None,
        marker: str | None, action_id: int | None = None,
    ) -> sqlite3.Row:
        receipt = self._journal_call(
            journal.find, 'rebuild', str(server_id), marker=marker, image_id=image_id, action_id=action_id,
        )
        if receipt is None:
            raise HetznerError("No local rebuild receipt matches this project and target.")
        if not receipt['credential_verified'] and not journal.is_released(receipt):
            raise HetznerError(
                "Could not verify this rebuild receipt with the current credential. "
                "Check rebuild status using the original Hetzner project connection."
                + journal.release_hint(receipt)
            )
        return receipt

    def _submit_rebuild(self, server_id: int, image_id: int, marker: str) -> dict:
        journal = self._image_recovery_journal()
        receipt = self._find_rebuild_receipt(journal, server_id, image_id=image_id, marker=marker)
        if receipt['status'] != 'prepared':
            return self._read_rebuild_status(journal, receipt)
        client, was_rejected = self._image_submission_client(journal, receipt)
        review, server, image = self._rebuild_review(client, server_id, image_id)
        digest = self._rebuild_review_digest(review)
        if receipt['review'] is None or not hmac.compare_digest(receipt['review'], digest):
            raise ValueError("The server or image changed. Request a fresh rebuild review.")
        with journal.submission_lock(receipt) as acquired:
            if not acquired:
                return self._explain_rebuild_result({**journal.summary(receipt), 'status': 'unknown'})
            if not self._journal_call(journal.claim, receipt, digest):
                current = self._find_rebuild_receipt(journal, server_id, image_id=image_id, marker=marker)
                return self._read_rebuild_status(journal, current)
            return self._perform_claimed_rebuild(client, server, image, journal, receipt, was_rejected)

    def _perform_claimed_rebuild(
        self, client: Any, server: Any, image: BoundImage, journal: ImageRecoveryJournal, receipt: sqlite3.Row,
        was_rejected: Callable[[int | str], bool],
    ) -> dict:
        from hcloud import APIException
        from requests.exceptions import RequestException

        result = journal.summary(receipt)
        result['status'] = 'unknown'
        self._audit_rebuild(result, 'submitting')
        try:
            response = client.servers.rebuild(server, image)
            # Older SDK calls may return the action alone. The response also
            # carries a root password in newer SDKs, so only handle the action.
            result = self._rebuild_action_result(result, getattr(response, 'action', response))
            result['accepted'] = True
        except APIException as exc:
            # A generic HTTP status from an intermediary cannot establish rejection.
            if isinstance(exc.code, str) and was_rejected(exc.code):
                result.update(status='failed', accepted=False, error="Hetzner rejected the rebuild request.")
        except (RequestException, KeyError, AttributeError, TypeError, ValueError):
            pass  # A malformed or lost response cannot show that the POST failed.
        try:
            self._journal_call(journal.remember, receipt, result, from_submission=True)
            if result['status'] == 'unknown':
                current = self._find_rebuild_receipt(
                    journal, result['server_id'], image_id=result['image_id'], marker=result['marker'],
                )
                result = journal.summary(current)
        except HetznerError:
            result.update(status='unknown', error="Could not update the local rebuild receipt. Keep this reference and action ID.")
        self._invalidate_cache()
        self._audit_rebuild(result, result['status'])
        return self._explain_rebuild_result(result)

    def _audit_rebuild(self, result: dict, status: str) -> None:
        self._audit(
            'rebuild_server', str(result['server_id']), success=status == 'success',
            status=status, server_id=result['server_id'], image_id=result['image_id'],
            action_id=result['action_id'], marker=result['marker'],
        )

    def _read_rebuild_status(self, journal: ImageRecoveryJournal, receipt: sqlite3.Row) -> dict:
        from hcloud import APIException
        from requests.exceptions import RequestException

        if receipt['status'] == 'prepared':
            raise HetznerError("This rebuild review has not been submitted.")
        if journal.is_released(receipt) and not receipt['credential_verified']:
            return journal.released_status(receipt, self._REBUILD_RELEASED_NEXT_STEP)
        result = journal.summary(receipt)
        if 'operator_disposition' in result:
            return self._explain_rebuild_result(result)
        if result['action_id'] is not None and result['status'] in ('pending', 'unknown'):
            try:
                action = self._find_image_action(self._get_image_action_client().servers, result['action_id'])
                if action is None:
                    result.update(status='unknown', error="Hetzner no longer reports the saved rebuild action.")
                else:
                    result = self._rebuild_action_result(result, action)
                    self._journal_call(journal.remember, receipt, result)
            except (APIException, RequestException, HetznerError, KeyError, AttributeError, TypeError, ValueError):
                result.update(status='unknown', error="Could not verify the saved rebuild action in this project.")
        return self._explain_rebuild_result(result)

    @staticmethod
    def _rebuild_action_result(receipt: dict, action: Any) -> dict:
        read = action.get if isinstance(action, dict) else lambda key: getattr(action, key, None)
        action_id = read('id')
        if (
            not _valid_provider_id(action_id)
            or receipt['action_id'] not in (None, action_id)
            or read('command') != 'rebuild_server'
            or not HetznerService._rebuild_action_resources_match(receipt, read('resources'))
        ):
            raise ValueError("Hetzner returned a different rebuild action.")
        action_status = read('status')
        status = (
            {'running': 'pending', 'success': 'success', 'error': 'failed'}.get(action_status, 'unknown')
            if isinstance(action_status, str) else 'unknown'
        )
        return {**receipt, 'status': status, 'action_id': action_id}

    @staticmethod
    def _rebuild_action_resources_match(receipt: dict, resources: Any) -> bool:
        if not isinstance(resources, (list, tuple)):
            return False
        expected = {'server': receipt['server_id'], 'image': receipt['image_id']}
        observed: set[str] = set()
        for resource in resources:
            if not isinstance(resource, dict):
                return False
            kind, identifier = resource.get('type'), resource.get('id')
            if (
                not isinstance(kind, str) or kind not in expected or kind in observed
                or not _valid_provider_id(identifier) or identifier != expected[kind]
            ):
                return False
            observed.add(kind)
        return 'server' in observed

    @staticmethod
    def _explain_rebuild_result(result: dict) -> dict:
        if 'operator_disposition' in result:
            result['next_step'] = HetznerService._REBUILD_RELEASED_NEXT_STEP
            return result
        if result['status'] == 'unknown' and not result.get('error'):
            result['error'] = "Hetzner did not confirm the rebuild outcome."
        if result['status'] == 'failed' and not result.get('error'):
            result['error'] = (
                "Hetzner reported a rebuild failure. Inspect the server disk before attempting another rebuild."
                if result.get('accepted') is not False else "Hetzner did not accept this rebuild. Request a fresh review."
            )
        if result['status'] in ('pending', 'unknown') and result['action_id'] is None:
            result['next_step'] = (
                "Keep this recovery reference and check activity in the original Hetzner project. "
                "This server remains blocked for rebuild because the original submission cannot be verified."
            )
        return result

    @staticmethod
    def _validate_rebuild_ids(
        server_id: int, *, image_id: int | None, marker: str | None, action_id: int | None = None,
        require_image: bool = False,
    ) -> None:
        from servonaut.services.hetzner_image_actions import validate_positive_id, validate_reconciliation

        validate_positive_id(server_id, "Server ID")
        if require_image:
            validate_positive_id(image_id, "Image ID")
        validate_reconciliation(image_id=image_id, action_id=action_id, marker=marker)
        HetznerService._validate_operation_marker(marker)

    def _rebuild_review(self, client: Any, server_id: int, image_id: int) -> tuple[dict, Any, BoundImage]:
        from hcloud import APIException
        from requests.exceptions import RequestException

        try:
            server = client.servers.get_by_id(server_id)
            image = self._get_bound_image(client, image_id)
        except HetznerImageNotFoundError:
            raise HetznerError("The source image was not found in this Hetzner project.") from None
        except APIException as exc:
            if exc.code in ('not_found', 404):
                raise HetznerError("The target server was not found in this Hetzner project.") from None
            raise HetznerError("Could not read the rebuild target and image in this project.") from None
        except RequestException:
            raise HetznerError("Could not read the rebuild target and image in this project.") from None
        if type(server.id) is not int or server.id != server_id or type(image.id) is not int or image.id != image_id:
            raise HetznerError("Hetzner returned a different server or image. Request a fresh review.")
        self._require_available_image(image)
        if not server.protection or server.protection.get('rebuild') is not False:
            raise HetznerError("The target server is rebuild-protected or its rebuild protection is unknown.")
        if server.locked is not False:
            raise HetznerError("The target server is locked or its lock state is unknown.")
        if server.status not in ('running', 'off'):
            raise HetznerError("The target server must be running or powered off to rebuild.")
        server_type = server.server_type
        if server_type is None or not image.architecture or server_type.architecture != image.architecture:
            raise HetznerError("The image and target server have incompatible architectures.")
        sizes = (server.primary_disk_size, image.disk_size)
        if any(type(size) is not int or size < 1 for size in sizes) or sizes[0] < sizes[1]:
            raise HetznerError("The image requires more disk space than the target offers, or the disk sizes are unknown.")
        if server.volumes is None:
            raise HetznerError("Could not verify which volumes are attached to the target server.")
        volume_ids = [getattr(volume, 'id', None) for volume in server.volumes]
        if any(type(value) is not int or value < 1 for value in volume_ids) or len(set(volume_ids)) != len(volume_ids):
            raise HetznerError("Could not verify which volumes are attached to the target server.")
        review = {
            'server': {
                'id': server_id, 'name': server.name, 'architecture': server_type.architecture,
                'disk_size': server.primary_disk_size, 'status': server.status,
                'current_image_id': server.image.id if server.image is not None else None,
                'volume_ids': sorted(volume_ids),
            },
            'image': {
                'id': image_id, 'type': image.type, 'description': image.description,
                'architecture': image.architecture, 'disk_size': image.disk_size, 'status': image.status,
            },
        }
        return review, server, image

    @staticmethod
    def _rebuild_review_digest(review: dict) -> str:
        return hashlib.sha256(json.dumps(review, sort_keys=True, separators=(',', ':')).encode()).hexdigest()

    async def create_snapshot(
        self, server_id: int, description: str, *, labels: dict[str, str] | None = None,
        marker: str | None = None,
    ) -> dict:
        """Submit one snapshot and return its action or recovery identifiers."""
        self._check_user_image_labels(labels)
        labels = dict(labels or {})

        def _create() -> dict:
            journal = self._image_recovery_journal()
            if marker is None and self._cloud_repeat_warning('snapshot', server_id):
                raise HetznerError("Request a fresh paid snapshot review after acknowledging the earlier outcome.")
            receipt = self._prepare_image_recovery(journal, 'create', server_id=server_id, marker=marker)
            request_marker = receipt['marker']
            client, was_rejected = self._image_submission_client(journal, receipt)
            read = partial(self._read_snapshot_status, client, server_id)

            def _preflight() -> Callable[[], dict]:
                server = client.servers.get_by_id(server_id)

                def _submit() -> dict:
                    response = client.servers.create_image(
                        server, description=description, type='snapshot',
                        labels={**labels, _SNAPSHOT_MARKER: request_marker},
                    )
                    image, action, incomplete = self._decoded_submission_parts(
                        receipt, response.image, response.action,
                    )
                    result = self._snapshot_receipt(
                        server_id=server_id, marker=request_marker,
                        image=image, action=action,
                    )
                    if incomplete or (result['status'] == 'success' and (
                        image is None or not self._snapshot_matches(image, server_id, request_marker)
                    )):
                        result.update(status='pending', image=None)
                    return result

                return _submit

            return self._submit_recoverable_image(
                journal, receipt, self._image_submission_intent(receipt, 'create', description, labels),
                _preflight, read, unknown=self._snapshot_receipt(server_id=server_id, marker=request_marker),
                was_rejected=was_rejected,
            )

        return await asyncio.to_thread(_create)

    async def get_snapshot_status(
        self, server_id: int, *, action_id: int | None = None,
        image_id: int | None = None, marker: str | None = None,
    ) -> dict:
        """Read a submitted snapshot without sending another write."""
        self._validate_operation_marker(marker)

        def _read() -> dict:
            return self._read_recoverable_image(
                self._image_recovery_journal(), 'create', str(server_id),
                lambda **ids: self._read_snapshot_status(self._get_image_action_client(), server_id, **ids),
                action_id=action_id, image_id=image_id, marker=marker,
            )

        return await asyncio.to_thread(_read)

    async def wait_for_snapshot(
        self, server_id: int, *, action_id: int | None = None,
        image_id: int | None = None, marker: str | None = None,
        initial: dict | None = None,
    ) -> dict:
        """Watch a submitted snapshot and preserve its receipt on timeout."""
        receipt = dict(initial) if initial is not None else self._snapshot_receipt(
            server_id=server_id, action_id=action_id, image_id=image_id, marker=marker,
        )
        receipt['server_id'] = server_id
        receipt['action_id'] = action_id if action_id is not None else receipt['action_id']
        receipt['image_id'] = image_id if image_id is not None else receipt['image_id']
        receipt['marker'] = marker if marker is not None else receipt['marker']
        self._validate_operation_marker(receipt['marker'])

        client = None
        journal = None

        def _read(latest: dict, deadline: float) -> dict:
            nonlocal client, journal
            if client is None:
                client = self._get_image_action_client(deadline=deadline)
                journal = self._image_recovery_journal()
            return self._read_recoverable_image(
                journal, 'create', str(server_id), partial(self._read_snapshot_status, client, server_id),
                action_id=latest['action_id'],
                image_id=latest['image_id'], marker=latest['marker'],
            )

        return await self._wait_for_image_action(receipt, _read)

    async def _wait_for_image_action(
        self, receipt: dict, read: Callable[[dict, float], dict],
    ) -> dict:
        from requests.exceptions import RequestException

        budget, interval = self._config.image_action_wait_budget()
        deadline = time.monotonic() + budget
        latest = receipt
        completed = False

        async def check(_remaining: float) -> float | None:
            nonlocal latest, completed
            try:
                current = await read_status(read, latest, deadline)
            except (TimeoutError, asyncio.TimeoutError):
                return None
            except RequestException:
                # The request is read-only. A lost status reply can be polled again.
                pass
            else:
                have_fresh_image = latest['image_id'] is not None
                latest = current
                # A rotated token reads only the reduced released summary, which carries no IDs to poll.
                if 'operator_disposition' in latest or 'disposition' in latest:
                    completed = True
                    return None
                if latest['status'] == 'failed':
                    completed = True
                    return None
                if latest['status'] == 'success':
                    if have_fresh_image or latest['image_id'] is None:
                        completed = True
                        return None
                    # Re-read the ID found through a recorded provider action.
                    return 0.0
            return min(interval, max(deadline - time.monotonic(), 0))

        async with self._async_status_reads(deadline) as read_status:
            await poll_until_deadline(deadline, check)
        if completed:
            return latest
        status = latest['status']
        if status == 'success':
            status = 'pending'
        return {
            **latest,
            'status': status,
            'error': "The status watch timed out. Check the receipt again before retrying.",
        }

    def _read_snapshot_status(
        self, client: Any, server_id: int, *, action_id: int | None = None,
        image_id: int | None = None, marker: str | None = None,
        known_failure: bool = False, check_failure: bool = False, private_probe: bool = False,
        trust_recorded_resource: bool = False,
    ) -> dict:
        action = self._find_image_action(client.servers, action_id)
        action_image_id = None
        if action is not None:
            self._verify_action_target(action, 'create_image', 'server', server_id)
            action_image_id = self._action_resource_id(action, 'image')
            if image_id is not None and action_image_id not in (None, image_id):
                raise HetznerReadMismatch("Snapshot action belongs to another image.")
            if image_id is None:
                image_id = action_image_id
        observed = self._find_snapshot_image(client, server_id, None, marker) if image_id is None else None
        if known_failure or (action is not None and action.status == 'error'):
            result = self._snapshot_receipt(
                server_id=server_id, action=action, action_id=action_id,
                image_id=image_id, marker=marker, status='failed',
            )
            if check_failure and image_id is not None:
                result['_resource_missing'] = self._failed_image_is_missing(client, image_id)
        elif action is not None and action.status == 'success' and image_id is None and marker is None:
            result = self._snapshot_receipt(server_id=server_id, action=action, status='success')
            result['next_step'] = "Provide the image ID or request marker to read the snapshot."
        else:
            image = None if image_id is None else self._find_snapshot_image(
                client, server_id, image_id, marker, private_probe=private_probe,
                trust_recorded_resource=trust_recorded_resource,
            )
            result = self._snapshot_receipt(
                server_id=server_id, action=action, action_id=action_id,
                image_id=image_id, marker=marker, image=image,
            )
        if observed is not None:
            result['observed_image_id'] = observed.id
        return result

    @staticmethod
    def _failed_image_is_missing(client: Any, image_id: int) -> bool:
        from hcloud import APIException

        try:
            client.images.get_by_id(image_id)
        except APIException as exc:
            if exc.code in ('not_found', 404):
                return True
            raise
        return False

    def _find_snapshot_image(
        self, client: Any, server_id: int, image_id: int | None, marker: str | None,
        *, private_probe: bool = False, trust_recorded_resource: bool = False,
    ) -> BoundImage | None:
        if image_id is not None and not private_probe:
            try:
                image = self._get_bound_image(client, image_id)
            except HetznerImageNotFoundError:
                return None
            if image.id != image_id or image.type != 'snapshot' or (
                not trust_recorded_resource and not self._snapshot_matches(image, server_id, marker)
            ):
                raise HetznerReadMismatch("Image does not match this snapshot request.")
            return image
        if marker is None:
            return None
        filters = {} if private_probe else {'label_selector': f'{_SNAPSHOT_MARKER}={marker}'}
        images = client.images.get_all(type=['snapshot'], **filters)
        return self._unique_marker_match(
            [image for image in images if image_id in (None, image.id) and self._snapshot_matches(image, server_id, marker)],
        )

    @staticmethod
    def _snapshot_matches(image: BoundImage, server_id: int, marker: str | None) -> bool:
        if not _valid_provider_id(image.id):
            return False
        if marker is not None and (image.labels or {}).get(_SNAPSHOT_MARKER) != marker:
            return False
        source = image.created_from
        return (
            image.type == 'snapshot'
            and source is not None
            and _valid_provider_id(source.data_model.id)
            and source.data_model.id == server_id
        )

    def _snapshot_receipt(
        self, *, server_id: int | None = None, image_id: int | None = None,
        action_id: int | None = None, marker: str | None = None,
        image: BoundImage | None = None, action: Any = None,
        status: str | None = None,
    ) -> dict:
        action_status = action.status if action is not None else None
        if status is None:
            image_status = image.status if image is not None else None
            status = _image_operation_status(
                action_status, image_status, ready=image_status == 'available',
            )
        return {
            'status': status,
            'server_id': server_id,
            'image_id': image.id if image is not None else (image_id or self._action_resource_id(action, 'image')),
            'action_id': action.id if action is not None else action_id,
            'marker': marker,
            'image': self._image_details(image) if image is not None else None,
            'error': self._action_error(action),
        }

    @staticmethod
    def _validate_operation_marker(marker: str | None) -> None:
        if marker is not None and (not isinstance(marker, str) or not _OPERATION_MARKER_RE.fullmatch(marker)):
            raise ValueError("Invalid Hetzner request marker.")

    @staticmethod
    def _unique_marker_match(matches: list) -> Any:
        if len(matches) > 1:
            raise HetznerError("Multiple resources match this Hetzner request marker.")
        return matches[0] if matches else None

    @staticmethod
    def _check_user_image_labels(labels: dict[str, str] | None) -> None:
        if labels is None:
            return
        if not isinstance(labels, dict) or any(
            not isinstance(key, str) or not isinstance(value, str)
            for key, value in labels.items()
        ):
            raise ValueError("Image labels must map strings to strings.")
        if _SNAPSHOT_MARKER in labels:
            raise ValueError(f"Label {_SNAPSHOT_MARKER!r} is reserved for snapshot recovery.")

    @staticmethod
    def _find_image_action(resources: Any, action_id: int | None) -> Any:
        from hcloud import APIException

        if action_id is None:
            return None
        try:
            action = resources.actions.get_by_id(action_id)
        except APIException as exc:
            if exc.code not in ('not_found', 404):
                raise
            return None
        if not _valid_provider_id(action.id) or action.id != action_id:
            raise HetznerError("Hetzner returned a different action than requested.")
        return action

    @staticmethod
    def _action_resource_id(action: Any, resource_type: str) -> int | None:
        if action is None:
            return None
        ids = [resource['id'] for resource in action.resources or () if resource['type'] == resource_type]
        if len(ids) > 1 or any(not _valid_provider_id(resource_id) for resource_id in ids):
            raise ValueError("Hetzner returned ambiguous action resources.")
        return ids[0] if ids else None

    @classmethod
    def _verify_action_target(
        cls, action: Any, command: str, resource_type: str, resource_id: int,
    ) -> None:
        if (action.command != command
                or cls._action_resource_id(action, resource_type) != resource_id):
            raise HetznerReadMismatch("Hetzner action does not belong to the requested resource.")

    @staticmethod
    def _action_error(action: Any) -> str | None:
        if action is None or action.status != 'error':
            return None
        code = (action.error or {}).get('code')
        return f"Hetzner action failed ({code})." if code else "Hetzner action failed."

    def _submit_recoverable_image(
        self, journal: ImageRecoveryJournal, receipt: sqlite3.Row, intent: str,
        preflight: Callable[[], Callable[[], dict]], read: Callable[..., dict], *, unknown: dict,
        was_rejected: Callable[[int | str], bool],
    ) -> dict:
        submit = preflight() if receipt['status'] == 'prepared' else None
        operation = 'create_snapshot' if receipt['operation'] == 'create' else 'clone_from_snapshot'

        def _submit() -> dict:
            assert submit is not None
            result = {**submit(), 'accepted': True}
            if result['status'] == 'unknown':
                result['status'] = 'pending'
            self._journal_call(journal.remember, receipt, result, from_submission=True)
            return result

        lock = (
            hetzner_server_launch_lock(receipt['target'])
            if submit is not None and receipt['operation'] == 'clone' else nullcontext()
        )
        submission = journal.submission_lock(receipt) if submit is not None else nullcontext(True)
        with lock, submission as acquired:
            if not acquired:
                return {**unknown, 'accepted': None, 'error': "The reviewed submission is in progress. Check the same receipt."}
            if not self._journal_call(journal.claim, receipt, intent):
                return self._read_recoverable_image(
                    journal, receipt['operation'], receipt['target'], read, marker=receipt['marker'],
                )
            if submit is None:
                raise HetznerError("The local Hetzner recovery receipt changed unexpectedly.")
            try:
                result = self._run_image_mutation(
                    operation, receipt['target'], _submit, unknown=unknown, was_rejected=was_rejected,
                )
            except _ImageMutationRejected:
                self._retire_unaccepted_submission(journal, receipt)
                raise
        if result is unknown:
            return self._read_recoverable_image(
                journal, receipt['operation'], receipt['target'], read, marker=receipt['marker'],
            )
        if result['status'] == 'failed':
            result['requires_reconciliation'] = True
        return result

    def _image_submission_client(
        self, journal: ImageRecoveryJournal, receipt: sqlite3.Row,
    ) -> tuple[Client, Callable[[int | str], bool]]:
        status = None

        def _observe(response: Any) -> None:
            nonlocal status
            status = response.status_code
            if not 200 <= status < 300:
                return
            # Commit acknowledgment before decoding the provider response.
            self._journal_call(journal.remember, receipt, {
                'status': 'pending', 'accepted': True,
            }, from_submission=True)
            self._record_image_response_ids(journal, receipt, response)

        def _rejected(code: int | str) -> bool:
            return (
                isinstance(code, str) and _rejected_image_mutation(code)
                and (status is None or status in DEFINITE_WRITE_REJECTIONS)
            )

        client = self._get_image_action_client(
            observe_submission=_observe,
            observe_write_not_sent=partial(self._retire_unaccepted_submission, journal, receipt),
        )
        return client, _rejected

    def _retire_unaccepted_submission(self, journal: ImageRecoveryJournal, receipt: sqlite3.Row) -> None:
        """Release only a conclusively unaccepted claim, preserving its receipt."""
        self._journal_call(journal.remember, receipt, {
            'status': 'failed', 'accepted': False, '_resource_missing': True,
        }, from_submission=True)

    def _record_image_response_ids(self, journal: ImageRecoveryJournal, receipt: sqlite3.Row, response: Any) -> None:
        try:
            payload = response.json()
        except ValueError:
            return
        if not isinstance(payload, dict):
            return
        action = payload.get('action')
        if receipt['operation'] == 'rebuild':
            try:
                result = self._rebuild_action_result(journal.summary(receipt), action)
            except ValueError:
                return
            self._journal_call(journal.remember, receipt, {
                'status': 'pending', 'action_id': result['action_id'],
            }, from_submission=True)
            return
        snapshot = receipt['operation'] == 'create'
        resource = 'image' if snapshot else 'server'
        ids = {}
        decoded_resource = payload.get(resource)
        resource_id = decoded_resource.get('id') if isinstance(decoded_resource, dict) else None
        if _valid_provider_id(resource_id):
            ids[f'{resource}_id'] = resource_id
        if isinstance(action, dict) and self._submission_action_matches(receipt, resource_id, action):
            ids['action_id'] = action['id']
        if ids:
            self._journal_call(journal.remember, receipt, {'status': 'pending', **ids}, from_submission=True)

    @staticmethod
    def _submission_action_matches(receipt: sqlite3.Row, resource_id: Any, action: dict) -> bool:
        snapshot = receipt['operation'] == 'create'
        command = 'create_image' if snapshot else 'create_server'
        if action.get('command') != command or not _valid_provider_id(action.get('id')):
            return False
        created_kind, source_kind = ('image', 'server') if snapshot else ('server', 'image')
        expected = {
            created_kind: resource_id if _valid_provider_id(resource_id) else None,
            source_kind: receipt[f'{source_kind}_id'],
        }
        observed = set()
        resources = action.get('resources')
        if resources is None:
            return True  # The recorded action may expose its resource on a later read.
        if not isinstance(resources, (list, tuple)):
            return False
        for item in resources:
            if (not isinstance(item, dict) or not isinstance(item.get('type'), str)
                    or not _valid_provider_id(item.get('id'))):
                return False
            kind = item['type']
            if kind in expected and (kind in observed or expected[kind] not in (None, item['id'])):
                return False
            observed.add(kind)
        return True

    def _decoded_submission_parts(self, receipt: sqlite3.Row, resource: Any, action: Any) -> tuple[Any, Any, bool]:
        resource_id = getattr(resource, 'id', None)
        valid_resource = resource if _valid_provider_id(resource_id) else None
        if action is None:
            return valid_resource, None, resource is not valid_resource
        valid_action = self._submission_action_matches(receipt, resource_id, {
            'command': action.command, 'id': action.id, 'resources': action.resources,
        })
        incomplete = (
            resource is not valid_resource or not valid_action or action.status not in {'running', 'success', 'error'}
        )
        return valid_resource, action if valid_action else None, incomplete

    def _read_recoverable_image(
        self, journal: ImageRecoveryJournal, operation: str, target: str, read: Callable[..., dict], *,
        marker: str | None = None, action_id: int | None = None,
        image_id: int | None = None, server_id: int | None = None,
    ) -> dict:
        ids = {'action_id': action_id, 'image_id': image_id}
        if operation == 'clone':
            ids['server_id'] = server_id
        receipt = self._journal_call(journal.find, operation, target, marker=marker, **ids)
        if receipt is None:
            has_provider_id = action_id is not None or (
                image_id is not None if operation == 'create' else server_id is not None
            )
            unresolved = self._journal_call(journal.has_unresolved, operation, target)
            if not unresolved and (marker is not None or has_provider_id):
                return read(marker=marker, **ids)
            if unresolved and marker is None and has_provider_id:
                # A post-hoc ID cannot establish provenance. Read the existing
                # receipt, using only identifiers from the original submission.
                receipt = self._journal_call(journal.find, operation, target, marker=None)
            if receipt is None:
                raise HetznerError("No submitted Hetzner recovery receipt matches this project and target.")
        if receipt['status'] == 'prepared':
            raise HetznerError("This Hetzner request marker has not been submitted.")
        if journal.is_released(receipt):
            self._require_matching_receipt_ids(receipt, ids)
            return self._released_image_summary(journal, receipt, operation)
        if not receipt['credential_verified']:
            resource_id = self._prove_image_recovery_receipt(receipt, read)
            self._journal_call(journal.verify_receipt_credential, receipt, resource_id)
        self._require_matching_receipt_ids(receipt, ids)
        if receipt['operator_disposition'] is not None:
            return {
                **journal.summary(receipt), 'image' if operation == 'create' else 'server': None,
                'error': None,
                'next_step': "The original outcome remains unverified. A later write requires its own fresh paid review.",
            }
        if receipt['accepted'] == 0 and receipt['resource_missing']:
            return {
                **journal.summary(receipt), 'image' if operation == 'create' else 'server': None,
                'error': "Hetzner did not accept this request. Request a fresh review.",
            }
        try:
            created_field = 'image_id' if operation == 'create' else 'server_id'
            exact_original_resource = bool(
                receipt['original_credential'] and receipt['accepted'] == 1 and receipt[created_field] is not None
            )
            result = read(
                marker=receipt['marker'], known_failure=receipt['status'] == 'failed',
                check_failure=bool(receipt['original_credential'] and not receipt['resource_missing']),
                trust_recorded_resource=exact_original_resource,
                **{key: receipt[key] for key in ids},
            )
        except self._image_recovery_read_errors():
            result = {
                **journal.summary(receipt), 'image' if operation == 'create' else 'server': None,
                'error': "Could not verify the Hetzner resource. Check the same receipt again.",
            }
        return self._remember_image_recovery_read(journal, receipt, result)

    @staticmethod
    def _require_matching_receipt_ids(receipt: sqlite3.Row, ids: dict[str, int | None]) -> None:
        if any(value is not None and receipt[key] not in (None, value) for key, value in ids.items()):
            raise HetznerError("The supplied IDs do not match this Hetzner recovery receipt.")

    @staticmethod
    def _released_image_summary(journal: ImageRecoveryJournal, receipt: sqlite3.Row, operation: str) -> dict:
        """Report a released hold without a provider read; unverified readers see only its state."""
        next_step = (
            "The hold was released without provider evidence. The original outcome remains unverified. "
            "A later write requires its own fresh paid review."
        )
        if not receipt['credential_verified']:
            return journal.released_status(receipt, next_step)
        return {
            **journal.summary(receipt), 'image' if operation == 'create' else 'server': None,
            'error': None, 'next_step': next_step,
        }

    @staticmethod
    def _image_recovery_read_errors() -> tuple[type[Exception], ...]:
        from hcloud import APIException
        from requests.exceptions import RequestException

        return APIException, RequestException, HetznerError, KeyError, TypeError, AttributeError, ValueError

    def _prove_image_recovery_receipt(self, receipt: sqlite3.Row, read: Callable[..., dict]) -> int:
        snapshot = receipt['operation'] == 'create'
        field, resource = ('image_id', 'image') if snapshot else ('server_id', 'server')
        source = {} if snapshot else {'image_id': receipt['image_id']}
        error = HetznerError(str(ImageRecoveryCredentialUnverified()) + ImageRecoveryJournal.release_hint(receipt))
        resource_id = receipt[field]
        if not saved_id_proof_available(receipt):
            raise error
        try:
            # Filter in memory so the provider is never sent saved receipt IDs
            # or markers as part of proving access to the original resource.
            result = read(marker=receipt['marker'], private_probe=True, **source, **{field: resource_id})
            if result[resource] is None or result[field] != resource_id:
                raise error
        except self._image_recovery_read_errors():
            raise error from None
        return resource_id

    def _remember_image_recovery_read(self, journal: ImageRecoveryJournal, receipt: sqlite3.Row, result: dict) -> dict:
        if receipt['operation'] == 'clone' and result['image_id'] is None:
            result['image_id'] = receipt['image_id']
        if result['action_id'] is None:
            result['action_id'] = receipt['action_id']
        if receipt['status'] == 'failed':
            result['status'] = 'failed'
        result['accepted'] = None if receipt['accepted'] is None else bool(receipt['accepted'])
        self._journal_call(journal.remember, receipt, result)
        resource_missing = result.pop('_resource_missing', False)
        if result['status'] == 'unknown':
            if receipt['status'] in ('success', 'failed'):
                result['status'] = receipt['status']
            elif result['accepted'] is True:
                result['status'] = 'pending'
                result['error'] = "Hetzner accepted the request. Check the same receipt to verify completion."
            if result['status'] == 'unknown':
                result['error'] = "Hetzner did not confirm the outcome. Check status again before retrying."
        if result['status'] == 'failed':
            flag = 'failure_reconciled' if resource_missing or receipt['resource_missing'] else 'requires_reconciliation'
            result[flag] = True
            if not result['error']:
                result['error'] = "Hetzner did not complete this request."
        return result

    def _run_image_mutation(
        self, operation: str, target: str, submit: Callable[[], dict], *,
        unknown: dict, recover: Callable[[], dict] | None = None,
        was_rejected: Callable[[int | str], bool] = _rejected_image_mutation,
    ) -> dict:
        from hcloud import APIException
        from requests.exceptions import RequestException

        if unknown.get('marker') is not None:
            self._audit(
                operation, target, success=False, status='submitting',
                marker=unknown['marker'], server_id=unknown.get('server_id'),
                image_id=unknown.get('image_id'),
            )
        try:
            result = submit()
        except APIException as exc:
            if was_rejected(exc.code):
                self._audit(operation, target, success=False, reason=str(exc.code))
                raise _ImageMutationRejected(f"Hetzner rejected {operation}: {exc.code}.") from None
            result = unknown
        except (RequestException, KeyError, TypeError, ValueError, AttributeError):
            # The write could have been accepted before the response was lost.
            result = unknown

        if result is unknown:
            if recover is not None:
                try:
                    result = recover()
                except (APIException, RequestException, HetznerError, KeyError, TypeError, ValueError):
                    pass
            if result['status'] == 'unknown':
                result['error'] = "Hetzner did not confirm the outcome. Check status before retrying."
        self._audit(
            operation, target, success=result['status'] == 'success',
            status=result['status'], action_id=result.get('action_id'),
            image_id=result.get('image_id'), server_id=result.get('server_id'),
            marker=result.get('marker'),
        )
        return result

    async def update_server_image(
        self, image_id: int, *, description: str | None = None,
        labels: dict[str, str] | None = None,
    ) -> dict:
        """Update user metadata, retaining the provider's recovery marker."""
        self._check_user_image_labels(labels)
        if description is None and labels is None:
            raise ValueError("Provide a description or labels to update.")

        def _update() -> dict:
            client = self._get_image_action_client()
            image = self._get_bound_image(client, image_id)
            self._require_available_image(image)
            replacement = None if labels is None else dict(labels)
            marker = (image.labels or {}).get(_SNAPSHOT_MARKER)
            if replacement is not None and marker is not None:
                replacement[_SNAPSHOT_MARKER] = marker

            def _submit() -> dict:
                updated = client.images.update(image, description=description, labels=replacement)
                return self._snapshot_receipt(image=updated, status='success')

            return self._run_image_mutation(
                'update_image', str(image_id), _submit,
                unknown=self._snapshot_receipt(image_id=image_id),
            )

        return await asyncio.to_thread(_update)

    async def set_server_image_protection(self, image_id: int, *, delete: bool) -> dict:
        """Change deletion protection on a snapshot in this project."""
        def _protect() -> dict:
            client = self._get_image_action_client()
            image = self._get_bound_image(client, image_id)
            self._require_available_image(image, kind='snapshot')

            def _submit() -> dict:
                action = client.images.change_protection(image, delete=delete)
                status = 'success' if action.status == 'success' else None
                return self._snapshot_receipt(image_id=image_id, action=action, status=status)

            result = self._run_image_mutation(
                'change_image_protection', str(image_id), _submit,
                unknown=self._snapshot_receipt(image_id=image_id),
            )
            if result['status'] == 'success':
                result['image'] = self._read_protection_result(client, image_id)
            return result

        return await asyncio.to_thread(_protect)

    async def get_image_action_status(self, image_id: int, action_id: int) -> dict:
        """Check a deletion-protection action in the selected project."""
        def _read() -> dict:
            client = self._get_image_action_client()
            action = self._find_image_action(client.images, action_id)
            if action is None:
                return self._snapshot_receipt(image_id=image_id, action_id=action_id)
            self._verify_action_target(action, 'change_protection', 'image', image_id)
            result = self._snapshot_receipt(image_id=image_id, action=action)
            if action.status == 'success':
                result['status'] = 'success'
                result['image'] = self._read_protection_result(client, image_id)
            return result

        return await asyncio.to_thread(_read)

    def _read_protection_result(self, client: Any, image_id: int) -> dict | None:
        from hcloud import APIException
        from requests.exceptions import RequestException

        try:
            return self._image_details(self._get_bound_image(client, image_id))
        except (APIException, RequestException, HetznerImageNotFoundError):
            return None

    async def delete_server_image(self, image_id: int) -> dict:
        """Delete an eligible image after checking fresh project protection."""
        def _delete() -> dict:
            client = self._get_image_action_client()
            image = self._get_bound_image(client, image_id)
            self._require_available_image(image)
            if (image.protection or {}).get('delete'):
                raise HetznerError("Image is protected against deletion.")

            def _submit() -> dict:
                client.images.delete(image)
                return self._snapshot_receipt(image_id=image_id, status='success')

            return self._run_image_mutation(
                'delete_image', str(image_id), _submit,
                unknown=self._snapshot_receipt(image_id=image_id),
                recover=lambda: self._read_image_deletion(client, image_id),
            )

        return await asyncio.to_thread(_delete)

    def _read_image_deletion(self, client: Any, image_id: int) -> dict:
        try:
            image = self._get_bound_image(client, image_id)
        except HetznerImageNotFoundError:
            return self._snapshot_receipt(image_id=image_id, status='success')
        return self._snapshot_receipt(image=image, status='unknown')

    async def convert_backup_to_snapshot(self, image_id: int) -> dict:
        """Convert a selected project's available backup to a billed snapshot."""
        def _convert() -> dict:
            client = self._get_image_action_client()
            image = self._get_bound_image(client, image_id)
            self._require_available_image(image, kind='backup')

            def _submit() -> dict:
                updated = client.images.update(image, type='snapshot')
                return self._snapshot_receipt(image=updated)

            return self._run_image_mutation(
                'convert_backup', str(image_id), _submit,
                unknown=self._snapshot_receipt(image_id=image_id),
            )

        return await asyncio.to_thread(_convert)

    @staticmethod
    def _require_available_image(image: BoundImage, *, kind: str | None = None) -> None:
        if kind is not None and image.type != kind:
            raise HetznerError(f"This operation requires a {kind}.")
        if image.status != 'available':
            raise HetznerError("The image is still unavailable.")

    async def get_snapshot_price(self) -> dict | None:
        """Return the selected project's gross monthly price per stored GB."""
        def _read(client: Any) -> dict | None:
            pricing = client.request('GET', '/pricing')['pricing']
            currency = pricing['currency']
            price = _gross_price(pricing['image']['price_per_gb_month']['gross'])
            if price is None or not isinstance(currency, str) or not currency:
                return None
            return {'currency': currency, 'monthly_price_per_gb_gross': price}

        return await asyncio.to_thread(self._read_image_price, _read)

    def _read_image_price(self, read: Callable[[Any], dict | None]) -> dict | None:
        try:
            from hcloud import APIException
            from requests.exceptions import RequestException
        except ImportError:
            return None
        try:
            return read(self._get_image_action_client())
        except (APIException, RequestException, HetznerError, KeyError, TypeError):
            return None

    # ------------------------------------------------------------------
    # Launch a server from an owned image
    # ------------------------------------------------------------------

    def image_clone_defaults(self) -> tuple[str, str]:
        """Default clone server type and location for this service."""
        return self._config.default_server_type, self._config.default_location

    async def get_clone_ssh_keys(self, ssh_keys: list[str] | None) -> list[dict]:
        """Resolve the exact keys for a clone review without submitting it."""
        def _read() -> list[dict]:
            client = self._get_image_action_client()
            return [
                {'id': key.id, 'name': key.name}
                for key in self._resolve_clone_keys(client, ssh_keys)
            ]

        return await asyncio.to_thread(_read)

    def _resolve_clone_keys(
        self, client: Any, requested: Sequence[str | int] | None,
    ) -> list[Any]:
        default = self._config.default_hetzner_ssh_key
        references = requested if requested is not None else ([default] if default else [])
        keys = []
        for reference in references:
            if type(reference) is int:
                keys.append(self._get_exact_clone_key(client, reference))
            elif isinstance(reference, str) and reference.strip():
                keys.extend(self._resolve_ssh_keys([reference], client=client))
            else:
                raise ValueError("SSH key names must be non-empty and IDs must be positive integers.")
        return keys

    @staticmethod
    def _get_exact_clone_key(client: Any, key_id: int) -> Any:
        from hcloud import APIException

        if key_id < 1:
            raise ValueError("SSH key IDs must be positive integers.")
        try:
            key = client.ssh_keys.get_by_id(key_id)
        except APIException as exc:
            if exc.code not in ('not_found', 404):
                raise
            key = None
        if key is None or key.id != key_id:
            raise HetznerError(f"Reviewed SSH key {key_id} is unavailable in this project.")
        return key

    async def get_clone_price(self, server_type: str, location: str) -> dict | None:
        """Return gross compute and Primary IPv4 rates for the project and location."""
        def _read(client: Any) -> dict | None:
            selected = client.server_types.get_by_name(server_type)
            if selected is None or selected.name != server_type:
                return None
            compute = next(
                (price for price in selected.prices or () if price.get('location') == location),
                {},
            )
            pricing = client.request('GET', '/pricing')['pricing']
            currency = pricing['currency']
            ipv4 = next((
                price
                for ip in pricing.get('primary_ips') or ()
                if ip.get('type') == 'ipv4'
                for price in ip.get('prices') or ()
                if price.get('location') == location
            ), {})
            rates = {
                'hourly_price_gross': _gross_price((compute.get('price_hourly') or {}).get('gross')),
                'monthly_price_gross': _gross_price((compute.get('price_monthly') or {}).get('gross')),
                'primary_ipv4_hourly_price_gross': _gross_price(
                    (ipv4.get('price_hourly') or {}).get('gross'),
                ),
                'primary_ipv4_monthly_price_gross': _gross_price(
                    (ipv4.get('price_monthly') or {}).get('gross'),
                ),
            }
            if not isinstance(currency, str) or not currency or not any(rates.values()):
                return None
            return {'location': location, 'currency': currency, **rates}

        return await asyncio.to_thread(self._read_image_price, _read)

    async def clone_from_snapshot(
        self, image_id: int, name: str, *, server_type: str | None = None,
        location: str | None = None, ssh_keys: Sequence[str | int] | None = None,
        allow_no_ssh_keys: bool = False, marker: str | None = None,
    ) -> dict:
        """Launch a compatible server with one attempt using this project."""
        _validate_resource_name(name, kind='server')
        default_type, default_location = self.image_clone_defaults()
        type_name = server_type or default_type
        location_name = location or default_location
        if not type_name or not location_name:
            raise ValueError("A server type and location are required to launch from an image.")
        keys = tuple(ssh_keys) if ssh_keys is not None else None
        return await asyncio.to_thread(
            self._submit_clone, image_id, name, type_name, location_name, keys, allow_no_ssh_keys, marker,
        )

    def _submit_clone(
        self, image_id: int, name: str, type_name: str, location: str,
        ssh_keys: Sequence[str | int] | None, allow_no_ssh_keys: bool, marker: str | None,
    ) -> dict:
        from hcloud.locations.domain import Location
        from hcloud.server_types.domain import ServerType

        journal = self._image_recovery_journal()
        if marker is None and self._cloud_repeat_warning('clone', name):
            raise HetznerError("Request a fresh paid clone review after acknowledging the earlier outcome.")
        receipt = self._prepare_image_recovery(journal, 'clone', image_id=image_id, name=name, marker=marker)
        request_marker = receipt['marker']
        client, was_rejected = self._image_submission_client(journal, receipt)

        def _preflight() -> Callable[[], dict]:
            image = self._get_bound_image(client, image_id)
            self._require_available_image(image)
            selected = self._compatible_clone_type(client, image, type_name, location)
            keys = self._resolve_clone_keys(client, ssh_keys)
            if not keys and not allow_no_ssh_keys and self._config.require_ssh_keys_on_create:
                raise HetznerError("Refusing to launch a server without SSH keys.")

            def _submit() -> dict:
                response = client.servers.create(
                    name=name, server_type=ServerType(name=selected.name), image=image,
                    location=Location(name=location), ssh_keys=keys,
                    labels={_CLONE_MARKER: request_marker}, start_after_create=True,
                )
                server, action, incomplete = self._decoded_submission_parts(
                    receipt, response.server, response.action,
                )
                result = self._clone_receipt(
                    name, image_id=image_id, marker=request_marker, server=server, action=action,
                )
                if incomplete or (result['status'] == 'success' and (
                    server is None or not self._clone_matches(server, name, request_marker)
                )):
                    result.update(status='pending', server=None)
                return result

            return _submit

        intent = self._image_submission_intent(
            receipt, 'clone', type_name, location, ssh_keys,
            self._config.default_hetzner_ssh_key if ssh_keys is None else None, allow_no_ssh_keys,
        )
        result = self._submit_recoverable_image(
            journal, receipt, intent, _preflight, partial(self._read_clone_status, client, name),
            unknown=self._clone_receipt(name, image_id=image_id, marker=request_marker),
            was_rejected=was_rejected,
        )
        if result['server_id'] is not None:
            self._invalidate_cache()
        return result

    @staticmethod
    def _compatible_clone_type(
        client: Any, image: BoundImage, type_name: str, location: str,
    ) -> Any:
        selected = client.server_types.get_by_name(type_name)
        if selected is None or selected.name != type_name:
            raise HetznerError(f"Server type {type_name!r} was not found.")
        if not image.architecture or selected.architecture != image.architecture:
            raise HetznerError("The image and server type have incompatible architectures.")
        if (image.disk_size is not None and selected.disk is not None
                and selected.disk < image.disk_size):
            raise HetznerError("The server type has insufficient disk space for this image.")
        locations = getattr(selected, 'locations', None)
        if locations:
            matching = next(
                (entry for entry in locations if entry.location.data_model.name == location),
                None,
            )
            if matching is None or matching.available is False:
                raise HetznerError("The server type is unavailable in the selected location.")
        return selected

    async def get_clone_status(
        self, name: str, *, action_id: int | None = None, server_id: int | None = None,
        marker: str | None = None, image_id: int | None = None,
    ) -> dict:
        """Read a clone receipt or recover an uncertain clone without a write."""
        _validate_resource_name(name, kind='server')
        self._validate_operation_marker(marker)

        def _read() -> dict:
            return self._read_recoverable_image(
                self._image_recovery_journal(), 'clone', name,
                lambda **ids: self._read_clone_status(self._get_image_action_client(), name, allow_renamed=True, **ids),
                action_id=action_id,
                server_id=server_id, marker=marker, image_id=image_id,
            )

        return await asyncio.to_thread(_read)

    def _read_clone_status(
        self, client: Any, name: str, *, action_id: int | None = None,
        server_id: int | None = None, marker: str | None = None,
        image_id: int | None = None, known_failure: bool = False, check_failure: bool = False,
        private_probe: bool = False, allow_renamed: bool = False, trust_recorded_resource: bool = False,
    ) -> dict:
        action = self._find_image_action(client.servers, action_id)
        action_server_id = None
        if action is not None:
            action_server_id = self._action_resource_id(action, 'server')
            incomplete_failure = (check_failure or known_failure) and action.status == 'error'
            if action.command != 'create_server' or (action_server_id is None and not incomplete_failure):
                raise HetznerReadMismatch("Hetzner action does not belong to a server create.")
            if action_server_id is not None and server_id not in (None, action_server_id):
                raise HetznerReadMismatch("Clone action belongs to another server.")
            server_id = action_server_id if action_server_id is not None else server_id
        expected_name = None if allow_renamed and marker is not None else name
        server = self._find_clone_server(
            client, expected_name, server_id, marker, private_probe=private_probe,
            trust_recorded_resource=trust_recorded_resource,
        )
        observed = server if server_id is None else None
        if server is not None:
            source = server.image
            source_image_id = source.data_model.id if source is not None else None
            if not trust_recorded_resource and source_image_id is not None and image_id not in (None, source_image_id):
                raise HetznerReadMismatch("Clone belongs to another source image.")
            if observed is None and (not trust_recorded_resource or image_id is None):
                image_id = source_image_id
        result = self._clone_receipt(
            name, image_id=image_id, server_id=server_id, action_id=action_id,
            marker=marker, server=None if observed is not None else server, action=action,
        )
        if known_failure:
            result['status'] = 'failed'
        if check_failure and result['status'] == 'failed' and server_id is not None:
            result['_resource_missing'] = server is None
        if observed is not None:
            result.update(observed_server_id=observed.id, observed_name=observed.name)
        return result

    def _find_clone_server(
        self, client: Any, name: str | None, server_id: int | None, marker: str | None,
        *, private_probe: bool = False, trust_recorded_resource: bool = False,
    ) -> Any:
        from hcloud import APIException

        if server_id is not None and not private_probe:
            try:
                server = client.servers.get_by_id(server_id)
            except APIException as exc:
                if exc.code not in ('not_found', 404):
                    raise
                return None
            if not _valid_provider_id(server.id) or server.id != server_id or (
                not trust_recorded_resource and not self._clone_matches(server, name, marker)
            ):
                raise HetznerReadMismatch("Server does not match this clone request.")
            return server
        if marker is None:
            return None
        filters = {} if private_probe else {'label_selector': f'{_CLONE_MARKER}={marker}'}
        if name is not None and not private_probe:
            filters['name'] = name
        servers = client.servers.get_all(**filters)
        return self._unique_marker_match(
            [server for server in servers if server_id in (None, server.id) and self._clone_matches(server, name, marker)],
        )

    @staticmethod
    def _clone_matches(server: Any, name: str | None, marker: str | None) -> bool:
        provider_marker = (server.labels or {}).get(_CLONE_MARKER)
        return (
            _valid_provider_id(server.id) and (name is None or server.name == name) and provider_marker is not None
            and (marker is None or provider_marker == marker)
        )

    def _clone_receipt(
        self, name: str, *, image_id: int | None = None, server_id: int | None = None,
        action_id: int | None = None, marker: str | None = None,
        server: Any = None, action: Any = None,
    ) -> dict:
        action_status = action.status if action is not None else None
        server_status = server.status if server is not None else None
        status = _image_operation_status(
            action_status, server_status,
            ready=server is not None and (
                action_status == 'success' or server_status in _CLONE_CREATED_STATES
            ),
        )
        return {
            'status': status,
            'name': name,
            'image_id': image_id,
            'server_id': server.id if server is not None else (server_id or self._action_resource_id(action, 'server')),
            'action_id': action.id if action is not None else action_id,
            'marker': marker,
            'server': self._clone_server_details(server) if server is not None else None,
            'error': self._action_error(action),
        }

    def _clone_server_details(self, server: Any) -> dict:
        """Return the server fields needed to identify this operation."""
        instance = self._server_to_dict(server)
        fields = ('id', 'name', 'type', 'state', 'region', 'public_ip')
        return {key: instance[key] for key in fields}

    # ------------------------------------------------------------------
    # Connection test (used by Settings UI / smoke test)
    # ------------------------------------------------------------------

    async def test_connection(self) -> dict:
        """Validate the API token by calling a cheap read-only endpoint.

        Returns:
            ``{success: bool, message: str, server_count: Optional[int]}``.
        """
        def _do():
            client = self._get_client()
            return client.servers.get_all()

        try:
            servers = await asyncio.to_thread(_do)
        except (HetznerNotConfiguredError, HetznerSDKMissingError) as exc:
            return {'success': False, 'message': str(exc), 'server_count': None}
        except Exception as exc:
            return {
                'success': False,
                'message': f"Authentication failed: {exc}",
                'server_count': None,
            }
        return {
            'success': True,
            'message': f"Connected. {len(servers)} server(s) in project.",
            'server_count': len(servers),
        }

    # ------------------------------------------------------------------
    # Internal — blocking helpers
    # ------------------------------------------------------------------

    def _fetch_servers_blocking(self) -> List[Any]:
        client = self._get_client()
        self._listed_in_time = None
        deadline = self._listing_deadline
        if deadline is None:
            return client.servers.get_all()
        # Page by page, as get_all does, but no page after the deadline.
        servers: List[Any] = []
        page: Optional[int] = 1
        while page:
            if time.monotonic() >= deadline:
                if not servers:
                    raise TimeoutError("nothing was listed in the time allowed")
                self._listed_in_time = len(servers)
                break
            result, meta = client.servers.get_list(
                page=page, per_page=client.servers.max_per_page,
            )
            servers.extend(result or [])
            pagination = getattr(meta, "pagination", None)
            page = getattr(pagination, "next_page", None)
        return servers

    def _lookup_server_blocking(self, client, identifier: str):
        # Numeric → ID lookup; string → name lookup. Hetzner server
        # IDs are always integer — try int parse first to keep the
        # dispatch unambiguous and avoid a name match that happens to
        # be all digits.
        if identifier.isdigit():
            try:
                return client.servers.get_by_id(int(identifier))
            except Exception:
                return None
        try:
            return client.servers.get_by_name(identifier)
        except Exception:
            return None

    def _resolve_ssh_keys(
        self, requested: Optional[List[str]], *, client: Any = None,
    ) -> List[Any]:
        """Resolve a list of name-or-ID strings to bound SSH key objects.

        Empty / unset list → fall back to
        ``config.hetzner.default_hetzner_ssh_key``.
        Each resolution failure raises ``HetznerError`` with the offending
        identifier so the user can fix the typo before paying for a
        server that comes up without their key.
        """
        if client is None:
            client = self._get_client()
        names = list(requested or [])
        if not names and self._config.default_hetzner_ssh_key:
            names = [self._config.default_hetzner_ssh_key]
        if not names:
            # Hetzner /will/ create a server without keys — root_password
            # is emitted in the response — but the create_server caller
            # has its own footgun guard above. Just return [] here.
            return []
        resolved: List[Any] = []
        for ident in names:
            ident = (ident or '').strip()
            if not ident:
                continue
            obj = None
            if ident.isdigit():
                try:
                    obj = client.ssh_keys.get_by_id(int(ident))
                except Exception:
                    obj = None
            if obj is None:
                try:
                    obj = client.ssh_keys.get_by_name(ident)
                except Exception:
                    obj = None
            if obj is None:
                raise HetznerError(
                    f"SSH key not found: {ident!r}. List with "
                    f"'servonaut hetzner ssh-keys list' or register one with "
                    f"'servonaut hetzner ssh-keys add'."
                )
            resolved.append(obj)
        return resolved

    async def _wait_until_running(
        self, server_id: int, timeout_seconds: int, *, client: Any = None,
    ) -> Any:
        """Poll the server until status is 'running' or the timeout elapses."""
        deadline = time.monotonic() + max(timeout_seconds, 1)
        server = None

        def _refresh() -> Any:
            connection = client if client is not None else self._get_client()
            refreshed = connection.servers.get_by_id(server_id)
            received_id = getattr(refreshed, 'id', None)
            if type(received_id) is not int or received_id <= 0 or received_id != server_id:
                raise HetznerError("Hetzner returned a different server.")
            return refreshed

        async with self._async_status_reads(deadline, raise_http_errors=True) as read_status:
            async def check(_remaining: float) -> float | None:
                nonlocal server
                try:
                    server = await read_status(_refresh)
                except (TimeoutError, asyncio.TimeoutError):
                    # An individual request can time out before the full wait expires.
                    pass
                except Exception:
                    raise HetznerError(f"Could not refresh server {server_id} status.") from None
                return None if server is not None and server.status == 'running' else 2.0

            await poll_until_deadline(deadline, check)
        if server is not None and server.status == 'running':
            return server
        last_status = getattr(server, 'status', None)
        if not isinstance(last_status, str) or last_status not in _STATUS_MAP:
            last_status = 'unknown'
        raise HetznerError(
            f"Timed out waiting for server {server_id} to reach 'running' "
            f"(last status: {last_status})"
        )

    # ------------------------------------------------------------------
    # Internal — instance-dict shaping
    # ------------------------------------------------------------------

    @staticmethod
    def _map_status(status: str) -> str:
        return _STATUS_MAP.get(status or 'unknown', status or 'unknown')

    @staticmethod
    def _server_location_name(server: Any) -> str:
        """Location code of a server (``fsn1``, ``nbg1``, ...).

        Current hcloud releases and API responses carry the location at the
        top level (``server.location``). The nested
        ``server.datacenter.location`` is deprecated by Hetzner and absent
        from newer responses, so it is only read as a fallback.
        """
        location = getattr(server, 'location', None)
        if location is None:
            with warnings.catch_warnings():
                warnings.simplefilter('ignore', DeprecationWarning)
                datacenter = getattr(server, 'datacenter', None)
            location = getattr(datacenter, 'location', None)
        if location is None:
            return ''
        return (
            getattr(location, 'name', None)
            or getattr(location, 'network_zone', None)
            or ''
        )

    def _server_to_dict(self, server: Any) -> dict:
        """Convert a hcloud BoundServer to the Servonaut instance shape.

        Sticks to scalar fields the rest of the app already consumes
        (``id``, ``name``, ``type``, ``state``, ``public_ip``, ...) so
        any screen that already renders AWS/OVH instances can render a
        Hetzner instance without code changes.
        """
        ipv4 = ''
        try:
            if server.public_net and server.public_net.ipv4:
                ipv4 = server.public_net.ipv4.ip or ''
        except AttributeError:
            ipv4 = ''

        location_name = self._server_location_name(server)

        type_name = ''
        try:
            if server.server_type:
                type_name = server.server_type.name or ''
        except AttributeError:
            pass

        created_at = ''
        try:
            if server.created:
                created_at = server.created.isoformat()
        except AttributeError:
            pass

        labels = {}
        try:
            labels = dict(server.labels or {})
            labels.pop(DISPOSABLE_SERVER_LABEL, None)
        except (AttributeError, TypeError):
            pass

        return {
            'id': str(server.id),
            'name': server.name or '',
            'type': type_name,
            'state': self._map_status(getattr(server, 'status', '') or ''),
            'public_ip': ipv4,
            'private_ip': '',
            'region': location_name,
            'key_name': '',
            'provider': 'hetzner',
            'is_hetzner': True,
            'username': self._config.default_username or 'root',
            # Local SSH-key path used by ``ssh -i`` when connecting to
            # the server. Stored as a literal string (NOT
            # resolve_secret-processed) so we never accidentally
            # dereference a ``file:`` prefix and put private-key
            # contents into the instance dict — which would then be
            # logged by SSH-connect handlers.
            'ssh_key': self._config.default_local_ssh_key or '',
            # Cleanup eligibility requires a verified creation receipt.
            'owned_by_servonaut': False,
            'disposable': False,
            'created_at': created_at,
            'labels': labels,
        }

    # ------------------------------------------------------------------
    # Cache (file backed, 0o600)
    # ------------------------------------------------------------------

    def _load_cache(self, ignore_ttl: bool = False) -> Optional[List[dict]]:
        """Read a complete inventory cache, clearing legacy eligibility flags."""
        if not self._cache_path.exists():
            return None
        try:
            data = json.loads(self._cache_path.read_text())
        except (OSError, ValueError) as exc:
            logger.debug("Hetzner cache unreadable: %s", exc)
            return None

        if not isinstance(data, dict):
            return None
        timestamp = data.get('timestamp')
        instances = data.get('instances')
        if not isinstance(timestamp, str) or not isinstance(instances, list):
            return None
        try:
            written_at = datetime.fromisoformat(timestamp)
        except ValueError:
            return None
        if not ignore_ttl:
            age = datetime.now(written_at.tzinfo) - written_at
            if age >= timedelta(seconds=self._cache_ttl_seconds):
                return None

        # Name resolution relies on a complete listing of identifiable rows.
        for instance in instances:
            if not isinstance(instance, dict):
                return None
            server_id = instance.get('id')
            name = instance.get('name')
            has_id = (
                (isinstance(server_id, str) and bool(server_id.strip()))
                or (type(server_id) is int and server_id > 0)
            )
            if not has_id and not (isinstance(name, str) and name.strip()):
                return None
            for flag in ('owned_by_servonaut', 'disposable'):
                if flag in instance:
                    instance[flag] = False
        return instances

    def _save_cache(self, instances: List[dict]) -> None:
        """Atomically write the cache, mode ``0o600`` (see :func:`write_json_atomic`).

        Atomicity matters because :meth:`_load_cache` may run
        concurrently from another worker / sub-process, and two processes
        may save at once: each writes its own temporary file, so neither
        can expose a torn JSON file.
        """
        try:
            data = {
                'timestamp': datetime.now().isoformat(),
                'instances': instances,
            }
            write_json_atomic(self._cache_path, data, sweep_older_than=self._cache_ttl_seconds)
        except OSError as exc:
            logger.warning("Failed to save Hetzner cache: %s", exc)

    def _invalidate_cache(self) -> None:
        try:
            self._cache_path.unlink(missing_ok=True)
        except OSError:
            pass

    # ------------------------------------------------------------------
    # Audit (JSONL, 0o600)
    # ------------------------------------------------------------------

    def _audit(
        self, action: str, target: str,
        *, success: bool, **fields: Any,
    ) -> None:
        """Append a JSONL audit row for a mutating operation.

        Fail-soft: audit write errors are logged but never raised, so a
        full disk doesn't block a delete that the user asked for.
        """
        path = Path(os.path.expanduser(self._config.audit_path))
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            row = {
                'timestamp': datetime.now().isoformat(),
                'action': action,
                'target': target,
                'success': bool(success),
                **fields,
            }
            # Projects share one audit log: a labelled project (every extra
            # one, the primary once renamed) names itself on its rows.
            if self._config.label:
                row['account'] = self._config.label
            flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
            if hasattr(os, 'O_NOFOLLOW'):
                flags |= os.O_NOFOLLOW
            fd = os.open(str(path), flags, 0o600)
            with os.fdopen(fd, 'a') as f:
                f.write(json.dumps(row, default=str) + '\n')
        except OSError as exc:
            logger.warning("Failed to write Hetzner audit row: %s", exc)
