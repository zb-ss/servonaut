"""FakeCloud server: aiohttp over TLS on a loopback port, in its own thread.

One instance per test process (session scope); tests call :meth:`reset`
between journeys. It serves the account routes the CLI and TUI need, the
relay (subscriber token, Mercure hub, heartbeat, results, status), account
data, the AI routes and hosted-MCP endpoint, the paid data features (Memory
Sync and team sharing, config snapshots, the secret-store config and SSH key
references, findings and remediation), the package index (the JSON the
update check reads and a simple index pip and pipx install from), and the
``/__e2e/`` control plane. Each path belongs to exactly one route module;
registering one twice fails at start-up.
Every request is logged with credentials redacted; unknown routes answer
404 and are logged too, so a journey can assert it made no unexpected calls.
The same requests are also kept unredacted, in memory only, so a journey can
prove a secret never crossed the wire (``assert_absent_on_wire``); that copy
is never written to the failure artifacts.
"""

from __future__ import annotations

import asyncio
import json
import re
import ssl
import threading
from pathlib import Path
from typing import Any, Optional

from aiohttp import web

from e2e.harness.fake_cloud import (
    control,
    routes_account,
    routes_agent_rules,
    routes_ai,
    routes_auth,
    routes_configs,
    routes_findings,
    routes_hosted_mcp,
    routes_memory,
    routes_memory_summary,
    routes_misc,
    routes_pypi,
    routes_relay,
    routes_secrets,
    routes_vault,
    routes_version_policy,
)
from e2e.harness.fake_cloud.log import RequestLog, redact
from e2e.harness.fake_cloud.relay import RelayHub
from e2e.harness.fake_cloud.routes_account import AccountData
from e2e.harness.fake_cloud.routes_agent_rules import AgentRulesCloud
from e2e.harness.fake_cloud.routes_ai import AiState
from e2e.harness.fake_cloud.routes_configs import ConfigSnapshots
from e2e.harness.fake_cloud.routes_findings import FindingsCloud
from e2e.harness.fake_cloud.routes_hosted_mcp import HostedMcpState
from e2e.harness.fake_cloud.routes_memory import MemoryCloud
from e2e.harness.fake_cloud.routes_memory_summary import SummaryCloud
from e2e.harness.fake_cloud.routes_secrets import SecretsData
from e2e.harness.fake_cloud.routes_vault import VaultCloud
from e2e.harness.fake_cloud.state import ScenarioStore
from e2e.harness.fake_cloud.tls import TlsMaterial
from e2e.harness.fake_cloud.users import REQUEST_ACCOUNT, Account, current_account
from e2e.harness.fake_cloud.wire import Value, WireCapture, WireRequest, find_on_wire
from e2e.harness.loopback import LoopbackServer

# What the SSH-CA switch covers: every team CA route but the open KRL reads.
_SSH_CA_ROUTE = re.compile(r"^/api/v1/teams/[^/]+/ssh-ca(?:/|$)")
_SSH_CA_OPEN_READ = re.compile(r"/ssh-ca/(?:krl|revocations)$")
_TEAM_SERVERS_ROUTE = re.compile(r"^/api/v1/teams/[^/]+/servers$")

class FakeCloud(LoopbackServer):
    """Local HTTPS stand-in for the Servonaut API and the package index."""

    NAME = "FakeCloud"

    def __init__(self, tls: TlsMaterial, *, default_pypi_version: str) -> None:
        super().__init__()
        self._tls = tls
        self._store = ScenarioStore(default_pypi_version)
        self._log = RequestLog()
        self._wire = WireCapture()
        self.relay = RelayHub(lambda: self._store.snapshot().user_id)
        # Bumped by reset(): a request that began before a reset (a relay
        # stream that outlived its journey) is not logged into the next one.
        self._epoch = 0
        self.account = AccountData()
        # The teams' agent rules: saved (PUT …/mcp-policy) and signed (GET …/policy).
        self.agent_rules = AgentRulesCloud()
        self.ai = AiState()
        self.hosted_mcp = HostedMcpState()
        self.memory = MemoryCloud(
            lambda: (current_account().user_id if current_account() else self._store.snapshot().user_id),
            lambda: self._store.snapshot().user_id,
            lambda: self._store.snapshot().plan,
        )
        self.summaries = SummaryCloud(self.memory, self.memory._user_id)
        self.configs = ConfigSnapshots()
        self.secrets = SecretsData()
        self.vault = VaultCloud(
            lambda: self._store.snapshot().user_id, shared_servers=self.account.shared_servers,
            team_members=self.account.team_members,
        )
        self.account.on_role_change = self.vault.team_role_changed
        self._wire_custody()
        # The hosted service can ship with SSH certificates switched off (Settings
        # feature.ssh_ca_enabled); see :meth:`switch_off_ssh_ca`.
        self.ssh_ca_switched_off = False
        # Seconds every /api response waits; see :meth:`slow_down`.
        self.api_delay_seconds = 0.0
        # Paths whose requests wait for release(); see :meth:`hold`.
        self._held_paths: set[str] = set()
        self._held_lock = threading.Lock()
        self.findings = FindingsCloud()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    @property
    def url(self) -> str:
        return f"https://127.0.0.1:{self.port}"

    @property
    def pypi_json_url(self) -> str:
        return f"{self.url}{routes_pypi.PYPI_JSON_PATH}"

    def configure(self, **changes: Any) -> None:
        """Change the scenario (see ``state.Scenario`` for the keys)."""
        self._store.configure(**changes)

    def set_client_version_policy(
        self,
        *,
        mode: str = "off",
        minimum_version: Optional[str] = None,
        upcoming: Optional[dict[str, str]] = None,
        latest: Optional[dict[str, Optional[str]]] = None,
        update_url: Optional[str] = None,
        update_hints: Optional[dict[str, str]] = None,
    ) -> None:
        """Configure the client-version policy and HTTP 426 enforcement gate."""
        changes: dict[str, Any] = {
            "client_version_mode": mode,
            "client_minimum_version": minimum_version,
            "client_upcoming": upcoming,
            "client_latest": latest,
            "client_update_hints": update_hints,
        }
        if update_url is not None:
            changes["client_update_url"] = update_url
        self._store.configure(**changes)

    def reset(self) -> None:
        """Restore the default scenario and forget logged requests."""
        self._epoch += 1
        self._store.reset()
        self._log.clear()
        self._wire.clear()
        self.relay.reset()
        self.account.reset()
        self.agent_rules.reset()
        self.ai.reset()
        self.hosted_mcp.reset()
        self.memory.reset()
        self.summaries.reset()
        self.configs.reset()
        self.secrets.reset()
        self.vault.reset()
        self.ssh_ca_switched_off = False
        self.api_delay_seconds = 0.0
        self.release()
        self.findings.reset()

    # The account's OAuth session (see ``session.TokenSession``).

    def tokens(self) -> tuple[str, str]:
        """The account's current (access, refresh) token pair."""
        return self._store.session.tokens()

    def expire_access_token(self) -> None:
        """The next API call with the current access token answers 401."""
        self._store.session.expire_access()

    def revoke_session(self) -> None:
        """Access and refresh tokens both stop working (refresh: invalid_grant)."""
        self._store.session.revoke()

    def entitlements(self, user_id: Optional[int] = None) -> dict:
        """The document ``/api/entitlements`` currently returns (to *user_id*, if added)."""
        if user_id is None:
            return routes_auth.entitlements_payload(self._store)
        token = REQUEST_ACCOUNT.set(self._added_user(user_id))
        try:
            return routes_auth.entitlements_payload(self._store)
        finally:
            REQUEST_ACCOUNT.reset(token)

    # More people (see ``users.py``): each added user has a session of their own.

    def add_user(self, user_id: int, *, email: str, name: Optional[str] = None,
                 plan: str = "teams") -> None:
        """Register another user, who can sign in and is answered as themselves."""
        if user_id == self._store.snapshot().user_id:
            raise ValueError(f"user {user_id} is the scenario's own account")
        self._store.accounts.add(user_id, email=email, name=name or email.split("@")[0], plan=plan)

    def _added_user(self, user_id: int) -> Account:
        account = self._store.accounts.get(user_id)
        if account is None:
            raise KeyError(f"user {user_id} was never added (FakeCloud.add_user)")
        return account

    def user_tokens(self, user_id: int) -> tuple[str, str]:
        """An added user's current (access, refresh) token pair."""
        return self._added_user(user_id).session.tokens()

    def sign_in_next_as(self, user_id: int) -> None:
        """The next device-flow sign-in completes as the added user *user_id*.

        Stands in for that person approving the code in their own browser.
        """
        self._store.accounts.sign_in_next_as(user_id)

    def cancel_sign_in(self, user_id: int) -> None:
        """Drop a :meth:`sign_in_next_as` that no device-flow sign-in used."""
        self._store.accounts.cancel_sign_in(user_id)

    def accept_invitation(self, email: str, *, user_id: Optional[int] = None,
                          slug: Optional[str] = None) -> dict:
        """Accept the pending team invitation sent to *email* (the browser step).

        As the added user *user_id*, or by default the added user with that
        e-mail address. They become an active member of the team, and with
        that of its Team Vault's roster, where an owner's or admin's client
        grants them access once they have a Vault identity.
        """
        account = self._added_user(user_id) if user_id is not None else self._store.accounts.by_email(email)
        if account is None:
            raise KeyError(f"no added user has the e-mail address {email}; pass user_id")
        return self.account.accept_invitation(
            email, user_id=account.user_id, name=account.name, user_email=account.email, slug=slug,
        )

    def requests(self, path: Optional[str] = None, method: Optional[str] = None) -> list[dict]:
        """Requests received so far, oldest first (control routes excluded)."""
        return self._log.entries(path=path, method=method)

    def statuses(self, path: str) -> list[int]:
        """The HTTP statuses FakeCloud answered on *path*, oldest first."""
        return [entry["status"] for entry in self._log.entries(path=path)]

    def write_log(self, destination: Path) -> None:
        """Write the redacted request log (never the unredacted wire capture)."""
        self._log.write_jsonl(destination)

    # What crossed the wire, unredacted (see ``wire.py``).

    def wire_mark(self) -> int:
        """A position for ``assert_absent_on_wire(..., since=...)``."""
        return self._wire.mark()

    def assert_absent_on_wire(self, *values: Value, since: int = 0) -> None:
        """Fail if any of *values* was sent to FakeCloud, in any encoding.

        Looks at the raw path, query, every header and the raw body of every
        request since *since*. The failure names the value's position and
        where it was found, never the value.
        """
        requests = self._wire.requests(since)
        problems = [
            f"value #{index} ({len(value)} long): {where}"
            for index, value in enumerate(values, 1)
            for where in find_on_wire(requests, value)
        ]
        if problems:
            raise AssertionError("sent to the service:\n  " + "\n  ".join(problems))

    def assert_no_unexpected_errors(self, *allowed: tuple[str, str, int]) -> None:
        """Fail on any 4xx or 5xx answer not matched by *allowed*.

        Each allowed entry is ``(method, path regex, status)``; see
        ``wire.EXPECTED`` for the named, shared ones.
        """
        unexpected = [
            f"{e['method']} {e['path']} -> {e['status']}"
            for e in self._log.entries()
            if e["status"] >= 400
            and not any(
                e["method"] == method and re.fullmatch(pattern, e["path"]) and e["status"] == status
                for method, pattern, status in allowed
            )
        ]
        if unexpected:
            raise AssertionError("unexpected error answers:\n  " + "\n  ".join(unexpected))

    # ------------------------------------------------------------------
    # Server
    # ------------------------------------------------------------------

    def before_stop(self) -> None:
        self.release()  # so would a request still waiting for release()
        self.relay.drop_streams()  # open subscriptions would hold up shutdown
        self.ai.drop_streams()  # so would an open chat stream
        self.hosted_mcp.drop_streams()  # or hosted MCP stream

    def switch_off_ssh_ca(self) -> None:
        """Answer like a service with SSH certificates switched off.

        Every ``/ssh-ca`` route except the KRL and revocation reads answers 503
        ``feature_disabled`` naming ``ssh_ca``, and shared servers carry
        ``ssh_ca: null``, as the real service does.
        """
        self.ssh_ca_switched_off = True

    def slow_down(self, seconds: float) -> None:
        """Answer every ``/api`` request only after *seconds*, like a slow network.

        For walking the product by hand: slow work then stays on screen long
        enough to see what the user sees while it runs.
        """
        if seconds < 0:
            raise ValueError("the API delay cannot be negative")
        self.api_delay_seconds = float(seconds)

    def hold(self, path: str) -> None:
        """Keep every request to *path* waiting until :meth:`release`.

        Unlike :meth:`slow_down`, the journey decides when the answer comes,
        so an order such as "the screen was up before the API answered" holds
        however long the machine takes to draw the screen.
        """
        with self._held_lock:
            self._held_paths.add(path)

    def release(self, path: Optional[str] = None) -> None:
        """Let the requests held for *path* (by default, every path) through."""
        with self._held_lock:
            if path is None:
                self._held_paths.clear()
            else:
                self._held_paths.discard(path)

    def _is_held(self, path: str) -> bool:
        with self._held_lock:
            return path in self._held_paths

    def _wire_custody(self) -> None:
        """Connect the stores that check each other: key custody, item guards and the two switches."""
        user_id = lambda: self._store.snapshot().user_id  # noqa: E731
        self.memory.bind_vault(self.vault.memory_key_ready)
        self.vault.custody_enabled = lambda: self.memory.vault_custody_enabled
        self.vault.memory_key_in_use = self.memory.key_in_use
        self.vault.retire_memory_key = self.memory.retire_key_in
        self.vault.drop_vault_snapshots = self.configs.drop_vault_snapshots
        self.vault.holds_memory_key = self.memory.holds_key_in
        self.vault.count_vault_snapshots = self.configs.count_vault_snapshots
        self.vault.config_key_in_use = lambda _user, key_id: self.configs.uses_key_id(key_id)
        self.configs.custody_enabled = lambda: self.memory.vault_custody_enabled
        self.configs.passphrase_accepted = lambda: self.memory.passphrase_custody_accepted
        self.configs.vault_key_ids = lambda: self.vault.app_key_fingerprints(user_id(), "config_sync_key")

    def _team_id_of(self, slug: str) -> Optional[str]:
        """The id of team *slug* when the requesting user is a member."""
        return self.account.team_id_of(
            slug, self._store.snapshot().user_id, scenario_account=current_account() is None,
        )

    def _team_role_of(self, slug: str) -> Optional[str]:
        """The requesting user's role in team *slug*; None when not a member."""
        return self.account.caller_role(
            slug, self._store.snapshot().user_id, scenario_account=current_account() is None,
        )

    def _shared_server_ids(self, slug: str) -> list[str]:
        return [str(row.get("id")) for row in self.account.shared_servers(slug) if row.get("id")]

    def ssl_context(self) -> ssl.SSLContext:
        return self._tls.server_context()

    def build_app(self) -> web.Application:
        app = web.Application(
            middlewares=[
                self._log_middleware,
                self._delay_middleware,
                self._client_version_middleware,
                self._ssh_ca_switch_middleware,
            ]
        )
        routes_auth.add_routes(app, self._store, lambda: self.url)
        routes_relay.add_routes(app, self._store, self.relay)
        routes_account.add_routes(app, self._store, self.account, ssh_ca=self.vault.server_ca_field,
                                  credential_binding=self.vault.server_binding_field,
                                  base_url=lambda: self.url,
                                  ssh_ref_keys=self.secrets.ssh_ref_keys)
        routes_agent_rules.add_routes(
            app, self._store, self.agent_rules, team_id_of=self._team_id_of,
            role_of=self._team_role_of, server_ids=self._shared_server_ids,
        )
        routes_ai.add_routes(app, self._store, self.ai)
        routes_hosted_mcp.add_routes(app, self._store, self.hosted_mcp)
        routes_memory_summary.add_routes(app, self._store, self.summaries)
        routes_memory.add_routes(app, self._store, self.memory, self.vault.authenticate)
        routes_configs.add_routes(
            app, self._store, self.configs,
            lambda request: self.vault.format2_config_refusal(request, self._store.snapshot().user_id))
        routes_secrets.add_routes(app, self._store, self.secrets)
        routes_vault.add_routes(app, self._store, self.vault)
        routes_findings.add_routes(app, self._store, self.findings)
        routes_pypi.add_routes(app, self._store)
        routes_version_policy.add_routes(app, self._store)
        routes_misc.add_routes(app, lambda: self.url)
        control.add_routes(app, self._store, self._log)
        require_unique_routes(app)
        return app

    @web.middleware
    async def _delay_middleware(self, request: web.Request, handler: Any) -> web.StreamResponse:
        if self.api_delay_seconds and request.path.startswith("/api/"):
            await asyncio.sleep(self.api_delay_seconds)
        while self._is_held(request.path):
            await asyncio.sleep(0.02)
        return await handler(request)

    @web.middleware
    async def _client_version_middleware(
        self, request: web.Request, handler: Any
    ) -> web.StreamResponse:
        refusal = routes_version_policy.check_client_version(request, self._store)
        if refusal is not None:
            return refusal
        return await handler(request)

    @web.middleware
    async def _ssh_ca_switch_middleware(self, request: web.Request, handler: Any) -> web.StreamResponse:
        if not self.ssh_ca_switched_off:
            return await handler(request)
        if _SSH_CA_ROUTE.match(request.path) and not _SSH_CA_OPEN_READ.search(request.path):
            return web.json_response({"error": {
                "code": "feature_disabled", "message": "SSH certificates are not available right now.",
                "http": 503, "details": {"feature": "ssh_ca"},
            }}, status=503)
        response = await handler(request)
        if request.method == "GET" and _TEAM_SERVERS_ROUTE.match(request.path) and response.status == 200:
            payload = json.loads(response.body)
            for row in payload.get("data", []):
                row["ssh_ca"] = None
            return web.json_response(payload, status=response.status)
        return response

    @web.middleware
    async def _log_middleware(self, request: web.Request, handler: Any) -> web.StreamResponse:
        epoch = self._epoch
        authorization = request.headers.get("Authorization")
        # A request with an added user's token is answered for that user.
        account = self._store.accounts.for_bearer(authorization)
        bearer_ok = account is not None or self._store.session.bearer_valid(authorization)
        account_token = REQUEST_ACCOUNT.set(account)
        try:
            return await self._logged(request, handler, epoch, authorization, bearer_ok, account)
        finally:
            REQUEST_ACCOUNT.reset(account_token)

    async def _logged(self, request: web.Request, handler: Any, epoch: int, authorization: Optional[str],
                      bearer_ok: bool, account: Optional[Account]) -> web.StreamResponse:
        body: Any = None
        raw = await request.read() if request.can_read_body else b""
        if raw:
            try:
                body = redact(json.loads(raw))
            except ValueError:
                body = f"<{len(raw)} bytes>"
        if epoch == self._epoch and not request.path.startswith(control.CONTROL_PREFIX):
            self._wire.add(
                WireRequest(
                    method=request.method,
                    target=request.raw_path.encode("utf-8", "surrogateescape"),
                    headers=tuple(request.raw_headers),
                    body=raw,
                )
            )
        try:
            response = await handler(request)
        except web.HTTPNotFound:
            response = web.json_response({"error": "not provided by FakeCloud"}, status=404)
        if epoch == self._epoch and not request.path.startswith(control.CONTROL_PREFIX):
            entry = {
                "method": request.method,
                "path": request.path,
                "query": redact(dict(request.query)),
                "body": body,
                "authorization": "Bearer <redacted>" if authorization else None,
                "bearer_ok": bearer_ok,
                "user_agent": request.headers.get("User-Agent"),
                "client_header": request.headers.get("X-Servonaut-Client"),
                "servonaut_headers": sorted(
                    name.lower() for name in request.headers if name.lower().startswith("x-servonaut-")),
                "status": response.status,
            }
            if request.get(routes_version_policy.BELOW_MINIMUM):
                entry["below_minimum"] = True
            if account is not None:
                entry["user_id"] = account.user_id  # requests of an added user only
            self._log.add(entry)
        return response


def require_unique_routes(app: web.Application) -> None:
    """Fail when two route modules register the same method and path."""
    seen: set[tuple[str, str]] = set()
    for route in app.router.routes():
        info = route.resource.get_info() if route.resource is not None else {}
        path = info.get("path") or info.get("formatter") or ""
        key = (route.method, path)
        if key in seen:
            raise RuntimeError(f"FakeCloud route registered twice: {route.method} {path}")
        seen.add(key)
