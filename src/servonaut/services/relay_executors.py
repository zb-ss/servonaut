"""Relay executor: routes inbound CommandRequests to local SSH/SCP execution."""
from __future__ import annotations

import asyncio
import logging
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, TYPE_CHECKING

from servonaut.config.accounts import HETZNER_ROBOT
from servonaut.mcp.guards import log_path_problem
from servonaut.models.relay_messages import CommandRequest, CommandResponse, CommandType
from servonaut.providers.descriptors import registered
from servonaut.services.accounts.headless import InstanceDirectory
from servonaut.services.accounts.registry import UnknownAccountError
from servonaut.services.api_client import ClientUpdateRequiredError, find_client_update_required
from servonaut.services.client_identity import format_update_required_message
from servonaut.services.shared_servers import (
    is_shared_row,
    lacks_own_key,
    load_shared_servers,
    team_key_fallback,
    team_key_target,
    with_team_key,
)
from servonaut.services.team_rules import (
    CREDENTIAL_CHECK_FAILED,
    CREDENTIAL_CHECK_FAILED_REASON,
    TEAM_RULE_REASON,
    CredentialRulesMemo,
    TeamGuard,
    credential_rules_row,
    guard_for_target,
)
from servonaut.services.tool_failures import KnownToolError, tool_failure
from servonaut.utils.instance_resolver import AmbiguousInstanceError
from servonaut.utils.ssh_option_policy import SSHOptionRefused
from servonaut.utils.ssh_utils import run_ssh_subprocess, ssh_diagnostics, ssh_returncode
from servonaut.services.ssh_host_keys import (
    SCP_REFUSAL_EXIT_CODES,
    HostKeyPolicy,
    HostKeyTarget,
    detect_host_key_problem,
    pinned_host_key_option_values,
)

if TYPE_CHECKING:
    from servonaut.services.ai_tool_bridge import ToolCall, ToolResult

logger = logging.getLogger(__name__)

_MAX_OUTPUT_LINES = 500
_MAX_TTL_SECONDS = 300  # Cap command timeout at 5 minutes
_TRANSFERS_DIR = Path.home() / '.servonaut' / 'transfers'
# How long one read of the teams' shared servers serves the team-key
# fallback (see RelayExecutors._with_team_key).
_SHARED_ROWS_TTL_SECONDS = 60.0


def _own_row_key(instance: Mapping[str, Any]) -> tuple:
    """A memo key for one of the user's own servers."""
    return (
        str(instance.get('provider') or 'aws').lower(), str(instance.get('account') or ''),
        str(instance.get('id') or ''), str(instance.get('name') or ''),
    )

# Always-blocked patterns (same as MCP guard — never allow, even from backend)
_COMMAND_BLOCKLIST = [
    re.compile(r'\brm\s+(-[a-zA-Z]*r[a-zA-Z]*f|--recursive)\b'),
    re.compile(r'\brm\s+-rf\b'),
    re.compile(r'\bmkfs\b'),
    re.compile(r'\bdd\s+.*of=/dev/'),
    re.compile(r'\b(shutdown|reboot|halt|poweroff)\b'),
    re.compile(r'>\s*/dev/sd[a-z]'),
    re.compile(r'\bchmod\s+-R\s+777\b'),
    re.compile(r':\(\)\{'),  # Fork bomb
]

# Safe path pattern for log file paths
_SAFE_PATH_RE = re.compile(r'^[a-zA-Z0-9_./\-]+$')


def executing_tool(command_type: CommandType) -> str:
    """The tool whose rules apply to what *command_type* runs.

    Mirrors :meth:`RelayExecutors.execute`: a log read and a file transfer
    have their own executors; every other verb (``run_command``, ``deploy``,
    ``provision_*``, ``cost_report``, ``security_scan``) runs the command in
    its payload, so it counts as ``run_command``.
    """
    if command_type == CommandType.GET_LOGS:
        return "get_logs"
    if command_type == CommandType.TRANSFER_FILE:
        return "transfer_file"
    return "run_command"


class RelayExecutors:
    """Routes relay CommandRequests to local service execution."""

    def __init__(self, config_manager, aws_service, custom_server_service,
                 ssh_service, connection_service, scp_service,
                 accounts=None, vault_runtime: Any | None = None,
                 audit: Any | None = None, team_policy: Any | None = None) -> None:
        self._config_manager = config_manager
        # Where team-rule refusals are recorded (an AuditTrail). None: the
        # MCP audit trail of the current config, opened on first refusal.
        self._audit = audit
        self._aws_service = aws_service
        self._custom_server_service = custom_server_service
        # Every provider account (AccountRegistry). None: only the AWS
        # service above and the custom servers can be targeted.
        self._accounts = accounts
        self._directory = InstanceDirectory(
            custom_server_service, self._inventories, lambda: self._accounts,
        )
        self._ssh_service = ssh_service
        self._connection_service = connection_service
        self._scp_service = scp_service
        # The runtime owns verified native-vault binding/CA resolution and
        # private-agent lifetime.  It is optional for older sessions, but a
        # native target must fail closed when it cannot resolve a lease.
        self._vault_runtime = vault_runtime
        # Tells which servers are known to use a POSIX shell (set_memory_service).
        self._memory_service: Any | None = None
        # Whose vault key an own server connects with (see _agent_team_guard).
        self._credential_memo = CredentialRulesMemo()
        # (expiry, rows): the teams' shared servers, for the team-key fallback.
        self._shared_rows_memo: Optional[tuple[float, List[Dict[str, Any]]]] = None
        # Own server -> (expiry, binding generation, team row or None), and
        # (own server, team slug) -> (expiry, rules row): see _with_team_key.
        self._team_key_memo: Dict[tuple, tuple] = {}
        self._team_key_rules_memo: Dict[tuple, tuple] = {}
        # Fetches a team's agent rules before an agent acts on its server
        # when they are not in force for want of a fetch (a
        # TeamPolicyRefresher); None: only the rules already fetched apply.
        self._team_policy = team_policy
        # Load additional blocklist patterns from config
        mcp_config = config_manager.get().mcp
        self._extra_blocklist: List[re.Pattern] = [
            re.compile(p) for p in mcp_config.command_blocklist
        ] if hasattr(mcp_config, 'command_blocklist') else []

    def set_vault_runtime(self, service: Any | None) -> None:
        """Install the composed native-vault runtime after relay construction."""
        self._vault_runtime = service
        self._credential_memo.clear()
        self._shared_rows_memo = None
        self._team_key_memo.clear()
        self._team_key_rules_memo.clear()

    def set_memory_service(self, service: Any | None) -> None:
        """Install the MemoryService that tells which servers use a POSIX shell."""
        self._memory_service = service

    async def is_posix_host(self, identifier: str) -> bool:
        """Is the server known to use a POSIX shell (from its OS memory)?

        Not known (no memory, an unresolvable or ambiguous server) is False.
        """
        from servonaut.services.posix_host import posix_host

        service = getattr(self, "_memory_service", None)
        if service is None:
            return False
        try:
            instance = await self._find_instance(identifier)
        except Exception:  # noqa: BLE001 — unsure means "not known"
            return False
        return posix_host(instance, service)

    def set_team_policy(self, refresher: Any | None) -> None:
        """Install the process's TeamPolicyRefresher after relay construction."""
        self._team_policy = refresher

    async def execute(self, request: CommandRequest) -> CommandResponse:
        """Dispatch a CommandRequest to the appropriate executor."""
        # Clamp TTL to prevent unbounded command execution
        request.ttl_seconds = max(1, min(request.ttl_seconds, _MAX_TTL_SECONDS))
        try:
            match request.type:
                case CommandType.GET_LOGS:
                    return await self._get_logs(request)
                case CommandType.TRANSFER_FILE:
                    return await self._transfer_file(request)
                case _:
                    # RUN_COMMAND, DEPLOY, PROVISION_*, COST_REPORT, SECURITY_SCAN
                    return await self._run_command(request)
        except Exception as e:
            if update := find_client_update_required(e):
                return self._update_required_response(request, update)
            return CommandResponse(
                request_id=request.id,
                status="error",
                error_message=tool_failure(e, request.type.value).text,
            )

    def _update_required_response(
        self, request: CommandRequest, error: ClientUpdateRequiredError,
    ) -> CommandResponse:
        self._audit_refusal(
            request, request.type.value, request.target_server_id,
            request.payload.get('command'), 'client_update_required',
        )
        return CommandResponse(
            request_id=request.id, status="rejected",
            error_message=format_update_required_message(error, client_kind="relay"),
        )

    async def _check_readonly_for_ai(self, call: "ToolCall"):
        """Gate an ``ssh_exec_readonly`` or log-read call that skipped the bridge.

        Returns ``(command_to_send, None)`` for an allowlisted command, or
        ``(None, error_result)`` when nothing may run.
        """
        from servonaut.services.ai_tool_bridge import (
            READONLY_MISSING_TEXT,
            READONLY_REFUSED_TEXT,
            ToolResult,
            _LOG_READ_TOOLS,
            AIToolBridge,
            _utf8_len,
            check_readonly_command,
        )
        from servonaut.mcp.guards import render_standard_command

        is_log_read = call.tool in _LOG_READ_TOOLS
        log_problem = ""
        if is_log_read:
            command, log_problem = AIToolBridge._log_read_command(call)
        else:
            command = call.args.get("command")
        audit_reason = "readonly_command_refused"
        if not isinstance(command, str) or not command.strip():
            allowed, reason = False, ""
            message = READONLY_REFUSED_TEXT.format(
                check_reason=log_problem,
            ) if is_log_read else READONLY_MISSING_TEXT
            audit_reason = "readonly_command_missing"
        else:
            allowlist = self._config_manager.get().ai_provider.readonly_command_allowlist
            target = str(
                call.args.get("instance_id") or call.args.get("server_id")
                or call.args.get("target_server_id") or ""
            )
            posix = await self.is_posix_host(target) if target else False
            allowed, reason = check_readonly_command(command, allowlist, posix_host=posix)
            message = READONLY_REFUSED_TEXT.format(check_reason=reason)
        if allowed:
            return render_standard_command(command), None
        self._audit_ai_refusal(call, audit_reason)
        return None, ToolResult(
            tool_call_id=call.tool_call_id,
            conversation_id=call.conversation_id,
            status="error",
            result=message,
            error=message,
            bytes=_utf8_len(message),
        )

    async def execute_for_ai(self, call: "ToolCall") -> "ToolResult":
        """Dispatch an AI-originated tool call and return a :class:`ToolResult`.

        Convenience entry-point for :class:`AIToolBridge`: takes a
        :class:`ToolCall` (the SSE event shape), translates it into a
        :class:`CommandRequest`, runs the existing :meth:`execute`
        pipeline (so blocklist + TTL clamp + audit chain are unchanged),
        then maps :class:`CommandResponse` to the 4-status enum the
        ``/api/ai/chat/tool-result`` endpoint expects:

        ============  ============================================
        Relay status  AI tool-result status
        ============  ============================================
        success       ``ok``
        timeout       ``timeout``
        rejected      ``error`` (with ``error_message`` populated)
        error         ``error``
        ============  ============================================

        The bridge currently builds its own :class:`CommandRequest` for
        finer-grained payload mapping (per tool); this helper exists
        for callers that already have a :class:`ToolCall` and want the
        canonical mapping in one place. It is also exercised in tests
        to verify the status round-trip.
        """
        # Lazy-import to avoid a circular dependency at module load
        # (ai_tool_bridge imports CommandType from this module).
        from servonaut.services.ai_tool_bridge import (
            ToolResult,
            _RELAY_TOOL_TO_TYPE,
            _READONLY_COMMAND_TOOLS,
            _LOG_READ_TOOLS,
            _utf8_len,
        )

        relay_type = _RELAY_TOOL_TO_TYPE.get(call.tool)
        if relay_type is None:
            # Defensive: should be filtered upstream by AIToolBridge.
            error = f"Tool {call.tool!r} is not executed locally."
            return ToolResult(
                tool_call_id=call.tool_call_id,
                conversation_id=call.conversation_id,
                status="error",
                result=error,
                error=error,
                bytes=_utf8_len(error),
            )

        checked_command: Optional[str] = None
        if call.tool in _READONLY_COMMAND_TOOLS or call.tool in _LOG_READ_TOOLS:
            checked_command, refusal = await self._check_readonly_for_ai(call)
            if refusal is not None:
                return refusal

        # Build a minimal CommandRequest from the call args. Mirrors the
        # AIToolBridge._build_command_request mapping so behaviour stays
        # consistent if a caller bypasses the bridge.
        target = (
            call.args.get("instance_id")
            or call.args.get("server_id")
            or call.args.get("target_server_id")
            or ""
        )
        ttl = int(call.args.get("ttl_seconds") or 60)
        if relay_type == CommandType.GET_LOGS:
            payload = {
                "log_path": call.args.get("log_path", "/var/log/syslog"),
                "lines": call.args.get("lines", 100),
            }
        elif relay_type == CommandType.TRANSFER_FILE:
            payload = {
                "local_path": call.args.get("local_path", ""),
                "remote_path": call.args.get("remote_path", ""),
                "direction": call.args.get("direction", "download"),
            }
        else:
            payload = {"command": call.args.get("command", "")}
            if checked_command is not None:
                payload["command"] = checked_command

        request = CommandRequest(
            id=call.tool_call_id,
            user_id=call.conversation_id,
            type=relay_type,
            target_server_id=str(target),
            payload=payload,
            ttl_seconds=ttl,
            # An AI tool call: the team's rules apply on its shared servers.
            from_agent=True,
        )

        try:
            response = await self.execute(request)
        except asyncio.TimeoutError:
            message = f"Tool execution timed out after {ttl}s"
            return ToolResult(
                tool_call_id=call.tool_call_id,
                conversation_id=call.conversation_id,
                status="timeout",
                result=message,
                bytes=_utf8_len(message),
            )

        # Map relay 4-status enum to AI 4-status enum.
        if response.status == "success":
            output = response.output or ""
            return ToolResult(
                tool_call_id=call.tool_call_id,
                conversation_id=call.conversation_id,
                status="ok",
                result=output,
                bytes=_utf8_len(output),
            )
        if response.status == "timeout":
            message = response.error_message or "Tool execution timed out."
            return ToolResult(
                tool_call_id=call.tool_call_id,
                conversation_id=call.conversation_id,
                status="timeout",
                result=message,
                bytes=_utf8_len(message),
            )
        # rejected | error
        message = response.error_message or "Relay reported an error."
        return ToolResult(
            tool_call_id=call.tool_call_id,
            conversation_id=call.conversation_id,
            status="error",
            result=message,
            error=message,
            bytes=_utf8_len(message),
        )

    async def find_instance(self, identifier: str) -> Optional[Dict]:
        """Public instance lookup for callers outside the executor
        dispatch (the remediation path uses it to learn the target's own
        addresses for the block_ip self-ban refusal).

        Raises:
            AmbiguousInstanceError: The reference names several servers.
            AccountUnavailableError: It is qualified with an account that
                cannot connect.
        """
        return await self._find_instance(identifier)

    @property
    def ip_ban_service(self):
        """Lazily-built :class:`IPBanService` for local-dispatch
        remediation verbs. Built from this executor's own config manager
        so every construction site (TUI relay manager, headless connect)
        gets it without wiring churn; each ban config acts in its own
        AWS account."""
        if getattr(self, "_ip_ban_service", None) is None:
            from servonaut.services.ip_ban_service import IPBanService
            self._ip_ban_service = IPBanService(
                self._config_manager, accounts=self._accounts,
            )
        return self._ip_ban_service

    async def resolve_webacl(self, target: str, region: str = "") -> Dict:
        """Resolve the WebACL fronting ``target`` (instance id/name, ALB ARN,
        or WebACL ARN) for the ``rate_limit`` remediation executor.

        Delegates to the shared resolver, supplying this executor's own
        instance lookup so the instance→ALB→WebACL walk runs with the
        customer's AWS credentials in the customer's context (the SaaS
        server holds no AWS creds — WebACL resolution is CLI-side). An
        instance is walked in the AWS account it belongs to; the result
        then names that ``account``, for :meth:`webacl_account`."""
        from servonaut.services.waf_management_service import resolve_webacl

        used: Dict[str, str] = {}

        def _account_for(instance: Dict):
            used['account'] = instance.get('account') or ''
            return self._aws_context(instance.get('account') or None)

        try:
            acl = await resolve_webacl(
                target, region, find_instance=self.find_instance,
                account=self._aws_context(None), account_for=_account_for,
            )
        except (AmbiguousInstanceError, UnknownAccountError) as exc:
            return {"error": str(exc)}
        if used.get('account'):
            acl["account"] = used['account']
        return acl

    def webacl_account(self, acl: Dict):
        """The AWS account a WebACL from :meth:`resolve_webacl` lives in.

        None means the default credential chain, as before.
        """
        return self._aws_context(acl.get("account") or None)

    def _aws_context(self, label: Optional[str]):
        if self._accounts is None or not self._accounts.accounts('aws'):
            return None
        return self._accounts.aws_context(label)

    def _inventories(self) -> Dict:
        """Each provider's inventory: every account when accounts are known."""
        if self._accounts is not None:
            names = ('aws', 'ovh', 'hetzner', *(d.id for d in registered()))
            return {p: self._accounts.fleet(p) for p in names}
        return {'aws': self._aws_service}

    async def _find_instance(self, identifier: str) -> Optional[Dict]:
        """Find a server of any provider account, or a custom server.

        Accepts an id, a name or an ``<account>/<name>`` reference.

        Raises:
            AmbiguousInstanceError: The reference names several servers.
            AccountUnavailableError: It is qualified with an account that
                cannot connect.
        """
        return await self._directory.find(identifier)

    async def _target(self, request: CommandRequest):
        """``(instance, None)``, or ``(None, error response)`` for the target."""
        account_error: Optional[UnknownAccountError] = None
        try:
            instance = await self._find_instance(request.target_server_id)
        except AmbiguousInstanceError as exc:
            return None, CommandResponse(
                request_id=request.id, status="error", error_message=str(exc),
            )
        except UnknownAccountError as exc:
            # "<team>/<name>" names a team's shared server, not an account.
            account_error, instance = exc, None
        if not instance and self._vault_runtime is not None:
            resolver = getattr(self._vault_runtime, "resolve_relay_target", None)
            if resolver is not None:
                try:
                    instance = await resolver(request.target_server_id)
                except Exception as exc:
                    if update := find_client_update_required(exc):
                        return None, self._update_required_response(request, update)
                    failure = tool_failure(exc, request.type.value)
                    return None, CommandResponse(
                        request_id=request.id, status="error", error_message=failure.text,
                    )
                if isinstance(instance, Mapping):
                    from servonaut.services.shared_servers import as_shared_row

                    # The team's record, with the host every path reads.
                    instance = as_shared_row(instance)
        if not isinstance(instance, Mapping):
            return None, CommandResponse(
                request_id=request.id,
                status="error",
                error_message=(
                    str(account_error) if account_error is not None
                    else f"Instance not found: {request.target_server_id}"
                ),
            )
        return await self._with_team_key(dict(instance)), None

    async def _with_team_key(self, instance: Dict[str, Any]) -> Dict[str, Any]:
        """*instance*, marked to connect with a team's key when it falls back to one.

        A server of the user's own whose key pair they have no key for here
        connects with the vault key or SSH certificate of a team that shares
        it (see ``shared_servers.team_key_fallback``). Marked here, before
        any rule is checked, the team's rules apply to it and its connection
        uses that key (:meth:`_vault_lease`).
        """
        # No I/O for a team's row, a custom server or a server without a key
        # pair; without a vault runtime no team key can be used here.
        if self._vault_runtime is None or not lacks_own_key(instance, None):
            return instance
        if self._resolve_connection(instance).get('key_path'):
            return instance
        key = _own_row_key(instance)
        generation = getattr(self._vault_runtime, 'binding_generation', None)
        now = time.monotonic()
        hit = self._team_key_memo.get(key)
        if hit is not None and hit[0] > now and hit[1] == generation:
            team = hit[2]
        else:
            team = team_key_fallback(instance, await self._shared_rows(), None)
            if team is not None and await self._has_own_vault_key(instance):
                team = None
            if getattr(self._vault_runtime, 'is_unlocked', False) is True:
                # Locked, the user's own vault key cannot be checked yet.
                self._team_key_memo[key] = (now + _SHARED_ROWS_TTL_SECONDS, generation, team)
        return with_team_key(instance, team) if team is not None else instance

    async def _has_own_vault_key(self, instance: Mapping[str, Any]) -> bool:
        """Whether a vault key of the user's own is bound to *instance*.

        Only the binding is read, never key material. A check that fails
        counts as one: the server's connection then goes as before.
        """
        runtime = self._vault_runtime
        check = getattr(runtime, 'personal_binding', None)
        # Locked, a vault key of the user's own cannot be used here either.
        if not callable(check) or getattr(runtime, 'is_unlocked', False) is not True:
            return False
        try:
            binding = await check(dict(instance))
        except ValueError:  # a server the vault cannot address has no binding
            return False
        except Exception:  # noqa: BLE001 — unknown: keep the user's own way
            return True
        return isinstance(binding, Mapping) and binding.get('source') == 'servonaut_vault'

    async def _shared_rows(self) -> List[Dict[str, Any]]:
        """The servers the user's teams share; none when they cannot be read.

        One read serves the next minute's requests. A failed read lists none:
        the server then keeps the user's own SSH setup.
        """
        now = time.monotonic()
        if self._shared_rows_memo is not None and self._shared_rows_memo[0] > now:
            return [dict(row) for row in self._shared_rows_memo[1]]
        rows: List[Dict[str, Any]] = []
        teams = getattr(self._vault_runtime, 'teams', None)
        if teams is not None:
            try:
                rows = (await load_shared_servers(teams)).rows
            except Exception as exc:  # noqa: BLE001 - signed out, offline, no team plan
                logger.debug("Team shared servers not listed (%s)", type(exc).__name__)
        self._shared_rows_memo = (now + _SHARED_ROWS_TTL_SECONDS, rows)
        return [dict(row) for row in rows]

    async def _vault_lease(self, instance: Mapping[str, Any]) -> Any | None:
        """Resolve a connection-only native credential lease when applicable.

        A runtime exception is deliberately allowed to escape.  In particular,
        a failed binding signature or an agent setup failure must reach the
        relay error response instead of falling through to a local key.
        """
        binding = instance.get("credential_binding")
        requires_lease = (
            isinstance(binding, Mapping)
            and binding.get("source") == "servonaut_vault"
        )
        runtime = self._vault_runtime
        if runtime is None:
            if requires_lease:
                from servonaut.services.vault.platform_support import vault_missing_reason

                raise KnownToolError(vault_missing_reason(
                    "native vault SSH binding has no active vault runtime"
                ))
            return None
        resolver = getattr(runtime, "resolve_ssh", None)
        if resolver is None:
            if requires_lease:
                raise KnownToolError("native vault SSH binding cannot resolve an SSH lease")
            return None
        lease = await resolver(dict(instance))
        if lease is None and requires_lease:
            raise KnownToolError("native vault SSH binding did not return an SSH lease")
        return lease

    async def _lease_and_target(self, instance: Mapping[str, Any]) -> tuple[Any | None, Dict[str, Any]]:
        """``(lease, row)``: the server's vault lease and the row to connect as.

        A server of the user's own marked with a team's key (see
        :meth:`_with_team_key`) connects as that team's row, with its lease,
        when it has no vault key of its own. A team's key that cannot be used
        here leaves the user's own SSH setup, as before: an agent or ssh's
        default keys may hold the server's key.
        """
        lease = await self._vault_lease(instance)
        team = team_key_target(instance)
        if lease is not None or team is None:
            return lease, dict(instance)
        try:
            team_lease = await self._vault_lease(team)
        except Exception as exc:  # noqa: BLE001 — the team's key is only a fallback here
            if find_client_update_required(exc) is not None:
                raise
            logger.warning("Not using the team's key for %s: %s", instance.get('id'), type(exc).__name__)
            return None, dict(instance)
        if team_lease is None:
            return None, dict(instance)
        return team_lease, team

    async def _bastion_hop(self, conn: Mapping[str, Any]) -> tuple[list, Any | None]:
        """``(proxy_args, hop)``: *conn*'s proxy args, with its bastion's vault key when it has one.

        Raises:
            RuntimeError: the bastion's vault key must not be used; like a
                target's, the command fails closed.
        """
        from servonaut.services.ssh_credentials import VaultCredentialError, bastion_lease

        profile = conn.get('profile')
        proxy_args = list(conn.get('proxy_args') or [])
        if profile is None or self._vault_runtime is None or not getattr(profile, 'bastion_host', None):
            return proxy_args, None
        rows = [*self._directory.custom_rows()]
        for provider in ('aws', 'ovh', 'hetzner', *(d.id for d in registered())):
            rows.extend(self._directory.cached_provider_rows(provider))
        rows.extend(self._robot_rows())
        rows.extend(await self._shared_rows())
        try:
            hop = await bastion_lease(
                profile, rows, vault_runtime=self._vault_runtime,
                connection_service=self._connection_service,
            )
        except VaultCredentialError as exc:
            raise KnownToolError(str(exc)) from exc
        if hop is None:
            return proxy_args, None
        return self._connection_service.get_proxy_args(profile, hop=hop), hop

    def _robot_rows(self) -> list:
        """The cached Hetzner Robot servers, which can be a bastion too."""
        fleet = self._accounts.fleet(HETZNER_ROBOT) if self._accounts is not None else None
        if fleet is None:
            return []
        return list(fleet.get_cached_instances())

    @staticmethod
    def _lease_options(lease: Any | None) -> list[str]:
        """Return strict, per-command options for an agent-held vault lease."""
        if lease is None:
            return []
        agent = getattr(lease, "identity_agent", None)
        identity_file = getattr(lease, "identity_file", None)
        known_hosts = getattr(lease, "known_hosts_path", None)
        if (
            not isinstance(agent, str) or not agent
            or not isinstance(identity_file, str) or not identity_file
            or not isinstance(known_hosts, str) or not known_hosts
        ):
            raise KnownToolError("native vault SSH lease is missing strict connection metadata")
        options = [f"IdentityAgent={agent}", "IdentitiesOnly=yes", *pinned_host_key_option_values(known_hosts)]
        certificate = getattr(lease, "certificate_path", None)
        if certificate is not None:
            if not isinstance(certificate, str) or not certificate:
                raise KnownToolError("native vault SSH lease has an invalid certificate path")
            options.append(f"CertificateFile={certificate}")
        return options

    @staticmethod
    def _lease_destination(lease: Any | None, conn: Mapping[str, Any]) -> tuple[Any, Any]:
        """``(host, port)``: where a vault lease's pinned host keys point, else *conn*'s."""
        from servonaut.services.ssh_credentials import lease_destination

        return lease_destination(lease, conn['host'], conn.get('port'))

    @staticmethod
    def _lease_login(lease: Any | None, fallback: str) -> str:
        if lease is None:
            return fallback
        login = getattr(lease, "login_user", None)
        if not isinstance(login, str) or not login:
            raise KnownToolError("native vault SSH lease has no login user")
        return login

    @staticmethod
    def _close_lease(lease: Any | None) -> None:
        if lease is None:
            return
        close = getattr(lease, "close", None)
        if not callable(close):
            raise KnownToolError("native vault SSH lease cannot be cleaned up")
        close()

    def _host_key_policy(self) -> HostKeyPolicy:
        """The host-key policy the SSH/SCP commands were built with."""
        return HostKeyPolicy.from_ssh_config(self._config_manager.get().ssh)

    @staticmethod
    def _host_key_target(instance: Dict, conn: Dict) -> HostKeyTarget:
        """The names a genuine host-key refusal for *conn* can report."""
        return HostKeyTarget.for_connection(
            conn.get('host') or '', conn.get('port'),
            instance=instance, profile=conn.get('profile'),
        )

    def _resolve_connection(self, instance: Dict) -> Dict:
        """Resolve SSH connection parameters for an instance."""
        from servonaut.services.connection_service import server_connection

        return server_connection(
            instance, self._connection_service, self._ssh_service,
            self._config_manager.get().default_username,
        )

    def _team_guard(
        self, request: CommandRequest, instance: Mapping[str, Any],
    ) -> Optional[TeamGuard]:
        """The guard an agent's request runs under on *instance*.

        None unless an agent sent the request (``from_agent``) and a team
        shares the server: what a person sends through the relay (the web
        console, an approved remediation) keeps today's rules. The local
        MCP settings are read on every call, so a level lowered in Settings
        applies to the next command.
        """
        if not request.from_agent:
            return None
        mcp = self._config_manager.get().mcp
        return guard_for_target(
            instance, mcp.guard_level, mcp.command_allowlist, mcp.command_blocklist,
            pattern_timeout_ms=getattr(mcp, 'team_pattern_timeout_ms', None),
        )

    async def _agent_team_guard(
        self, request: CommandRequest, instance: Mapping[str, Any],
        tool_name: str, command: Optional[str] = None,
    ) -> tuple[Optional[TeamGuard], Optional[CommandResponse]]:
        """:meth:`_team_guard`, with the team's rules fetched when they must be.

        A server of the user's own that connects with a key from a team's
        vault runs under that team's rules (see ``team_rules``); whose key it
        is is remembered a while. Returns ``(guard, None)``, or ``(None,
        rejection)`` once audited when that key could not be checked: the
        request is refused rather than take a team's key for a personal one.
        """
        if not request.from_agent:
            return None, None
        runtime = self._vault_runtime

        async def team_row(slug: str) -> Mapping[str, Any]:
            return await credential_rules_row(instance, slug, runtime.teams)

        try:
            row = await self._credential_memo.rules_row(instance, runtime, team_row)
            fallback = team_key_target(instance)
            if row is None and fallback is not None:
                # No key of the user's own: it connects with this team's key.
                row = await self._team_key_rules(instance, str(fallback.get('team_slug') or ''), team_row)
        except Exception as exc:  # noqa: BLE001 - refuse rather than guess the key
            target = instance.get('id') or request.target_server_id
            if update := find_client_update_required(exc):
                return None, self._update_required_response(request, update)
            logger.warning(
                "Relay %s on %s refused: its vault key could not be checked (%s)",
                tool_name, target, type(exc).__name__,
            )
            self._audit_refusal(
                request, tool_name, target, command, CREDENTIAL_CHECK_FAILED_REASON,
            )
            return None, CommandResponse(
                request_id=request.id, status="rejected", error_message=CREDENTIAL_CHECK_FAILED,
            )
        row = row if row is not None else instance
        if is_shared_row(row) and self._team_policy is not None:
            await self._team_policy.ensure_loaded(row.get('team_slug'), row.get('team_id'))
        return self._team_guard(request, row), None

    async def _team_key_rules(self, instance, slug: str, team_row) -> Dict[str, Any]:
        """Team *slug*'s rules row for the own server *instance*, remembered a minute."""
        key = (*_own_row_key(instance), slug)
        now = time.monotonic()
        hit = self._team_key_rules_memo.get(key)
        if hit is not None and hit[0] > now:
            return dict(hit[1])
        rules_row = dict(await team_row(slug))
        self._team_key_rules_memo[key] = (now + _SHARED_ROWS_TTL_SECONDS, rules_row)
        return dict(rules_row)

    def _team_refusal(
        self, request: CommandRequest, instance: Mapping[str, Any],
        team_guard: TeamGuard, tool_name: str, command: Optional[str] = None,
    ) -> Optional[CommandResponse]:
        """A rejection when the team's rule refuses *tool_name* here, else None.

        Every refusal writes an audit row with the reason ``team_rule``.
        """
        refusal = team_guard.refusal(tool_name, command, requested_as=request.requested_as)
        if refusal is None:
            return None
        target = instance.get('id') or request.target_server_id
        logger.warning(
            "Relay %s on shared server %s refused (%s): %s",
            tool_name, target, TEAM_RULE_REASON, refusal,
        )
        self._audit_refusal(request, tool_name, target, command, TEAM_RULE_REASON)
        return CommandResponse(
            request_id=request.id, status="rejected", error_message=refusal,
        )

    def _option_refusal(
        self, request: CommandRequest, instance: Mapping[str, Any], tool_name: str,
        command: Optional[str], exc: SSHOptionRefused,
    ) -> CommandResponse:
        """The rejection for a team-supplied SSH option that has not been allowed."""
        target = instance.get('id') or request.target_server_id
        logger.warning("Relay %s on %s refused: %s", tool_name, target, exc)
        self._audit_refusal(request, tool_name, target, command, 'team_option_refused')
        return CommandResponse(
            request_id=request.id, status="rejected", error_message=str(exc),
        )

    def _audit_refusal(
        self, request: CommandRequest, tool_name: str, target: Any,
        command: Optional[str], reason: str,
    ) -> None:
        """Record an agent's refused request; a failing audit write never unblocks it."""
        args: Dict[str, Any] = {
            'instance_id': str(target or ''), 'request_type': request.type.value,
        }
        if request.requested_as:
            args['requested_as'] = request.requested_as
        elif command is not None:
            args['command'] = command
        try:
            if self._audit is None:
                from servonaut.mcp.audit import AuditTrail

                self._audit = AuditTrail(
                    self._config_manager.get().mcp.audit_path,
                    default_origin="relay",
                )
            self._audit.log(
                tool_name, args, '', False, reason,
                source='relay', request_id=request.id,
            )
        except Exception as exc:  # noqa: BLE001 - the refusal stands either way
            logger.warning("Could not audit a refused agent request: %s", exc)

    def _audit_agent_verb(
        self, request: CommandRequest, approval: str, status: str,
    ) -> None:
        """Record an agent's relay command that was allowed to run.

        *approval* says who allowed it: ``on_screen`` or ``policy``. Never
        raises: the command has run either way.
        """
        payload = request.payload if isinstance(request.payload, dict) else {}
        args: Dict[str, Any] = {
            'instance_id': str(request.target_server_id or ''),
            'request_type': request.type.value,
        }
        for key in ('command', 'log_path', 'local_path', 'remote_path', 'direction'):
            if key in payload:
                args[key] = payload[key]
        try:
            if self._audit is None:
                from servonaut.mcp.audit import AuditTrail

                self._audit = AuditTrail(
                    self._config_manager.get().mcp.audit_path,
                    default_origin="relay",
                )
            self._audit.log(
                request.type.value, args, '', status != "rejected",
                "ok" if status == "success" else status,
                source='relay', request_id=request.id,
                approval=approval, status=status,
            )
        except Exception as exc:  # noqa: BLE001 - the result is still posted
            logger.warning("Could not audit an agent's command: %s", exc)

    def _audit_ai_refusal(self, call: "ToolCall", reason: str) -> None:
        """Record an AI tool call refused before anything was sent; never raises."""
        try:
            if self._audit is None:
                from servonaut.mcp.audit import AuditTrail

                self._audit = AuditTrail(
                    self._config_manager.get().mcp.audit_path,
                    default_origin="relay",
                )
            self._audit.log(
                call.tool, dict(call.args), '', False, reason,
                source='ai_chat', conversation_id=call.conversation_id,
                tool_call_id=call.tool_call_id,
            )
        except Exception as exc:  # noqa: BLE001 - the refusal stands either way
            logger.warning("Could not audit a refused AI tool call: %s", exc)

    def _check_blocklist(self, command: str) -> Optional[str]:
        """Check command against blocklist. Returns rejection reason or None."""
        for pattern in _COMMAND_BLOCKLIST:
            if pattern.search(command):
                return f"Command matches blocklist pattern: {pattern.pattern}"
        for pattern in self._extra_blocklist:
            if pattern.search(command):
                return f"Command matches blocklist pattern: {pattern.pattern}"
        return None

    async def _run_command(self, request: CommandRequest) -> CommandResponse:
        """Execute an arbitrary SSH command on the target server."""
        command = request.payload.get('command', '')
        if not command:
            return CommandResponse(
                request_id=request.id,
                status="rejected",
                error_message="No 'command' key in payload.",
            )

        # Enforce command blocklist
        rejection = self._check_blocklist(command)
        if rejection:
            logger.warning("Blocked command from relay: %s — %s", command, rejection)
            return CommandResponse(
                request_id=request.id,
                status="rejected",
                error_message=rejection,
            )

        instance, failure = await self._target(request)
        if failure is not None:
            return failure
        team_guard, rejection = await self._agent_team_guard(
            request, instance, 'run_command', command,
        )
        if rejection is not None:
            return rejection
        if team_guard is not None:
            rejection = self._team_refusal(
                request, instance, team_guard, 'run_command', command,
            )
            if rejection is not None:
                return rejection
            # Run exactly the words the team's guard checked.
            command = team_guard.guard.command_for_execution(command)

        lease, target = await self._lease_and_target(instance)
        hop = None
        try:
            # Validate all native lease metadata before command construction.
            # SSH consumes it through explicit arguments; SCP also receives
            # the same values through its explicit builder arguments.
            self._lease_options(lease)
            conn = self._resolve_connection(target)
            host, port = self._lease_destination(lease, conn)
            proxy_args, hop = await self._bastion_hop(conn)
            ssh_cmd = self._ssh_service.build_ssh_command(
                host=host,
                username=self._lease_login(lease, conn['username']),
                key_path=None if lease is not None else conn['key_path'],
                proxy_args=proxy_args,
                remote_command=command,
                port=port,
                identity_agent=getattr(lease, "identity_agent", None),
                identity_file=getattr(lease, "identity_file", None),
                certificate_file=getattr(lease, "certificate_path", None),
                known_hosts_file=getattr(lease, "known_hosts_path", None),
                # Nobody can answer a prompt here.
                extra_options=["BatchMode=yes", *(conn.get('extra_options') or [])],
            )
            ssh_output = await run_ssh_subprocess(ssh_cmd, timeout=request.ttl_seconds)
            stdout, stderr = ssh_output
        except asyncio.TimeoutError:
            return CommandResponse(
                request_id=request.id,
                status="timeout",
                error_message=f"Command timed out after {request.ttl_seconds}s",
            )
        except SSHOptionRefused as exc:
            return self._option_refusal(request, instance, 'run_command', command, exc)
        except Exception as e:
            if find_client_update_required(e) is not None:
                raise
            return CommandResponse(
                request_id=request.id,
                status="error",
                error_message=tool_failure(e, request.type.value).text,
            )
        finally:
            self._close_lease(hop)
            self._close_lease(lease)

        host_key_problem = detect_host_key_problem(
            ssh_diagnostics(ssh_output), ssh_returncode(ssh_output),
            self._host_key_target(target, conn), self._host_key_policy(),
            stdout=stdout,
        )
        if host_key_problem is not None:
            return CommandResponse(
                request_id=request.id,
                status="error",
                error_message=host_key_problem.agent_message,
            )

        output = stdout.decode('utf-8', errors='replace')
        lines = output.split('\n')
        if len(lines) > _MAX_OUTPUT_LINES:
            output = '\n'.join(lines[:_MAX_OUTPUT_LINES]) + (
                f'\n... (truncated, {len(lines)} total lines)'
            )

        if stderr:
            output += f"\nSTDERR:\n{stderr.decode('utf-8', errors='replace')}"

        return CommandResponse(
            request_id=request.id,
            status="success",
            output=output,
        )

    async def _get_logs(self, request: CommandRequest) -> CommandResponse:
        """Fetch remote log content via tail/journalctl."""
        log_path = request.payload.get('log_path', '/var/log/syslog')
        lines = request.payload.get('lines', 100)

        # Validate lines is a positive integer
        try:
            lines = int(lines)
            if lines < 1 or lines > 10000:
                raise ValueError
        except (TypeError, ValueError):
            return CommandResponse(
                request_id=request.id,
                status="rejected",
                error_message=f"Invalid 'lines' value: {request.payload.get('lines')}",
            )

        # The log path rule every log read shares: an absolute path of plain
        # characters that the read-only list reads without asking.
        path_problem = log_path_problem(log_path)
        if path_problem:
            return CommandResponse(
                request_id=request.id,
                status="rejected",
                error_message=f"Invalid log path: {path_problem}",
            )

        # Build a synthetic run_command request using the validated logs payload
        run_request = CommandRequest(
            id=request.id,
            user_id=request.user_id,
            type=CommandType.RUN_COMMAND,
            target_server_id=request.target_server_id,
            payload={'command': f'tail -n {lines} {log_path}'},
            ttl_seconds=request.ttl_seconds,
            requested_as=request.requested_as or "reading logs",
            from_agent=request.from_agent,
        )
        return await self._run_command(run_request)

    async def _transfer_file(self, request: CommandRequest) -> CommandResponse:
        """Transfer a file via SCP using parameters from the payload."""
        local_path = request.payload.get('local_path', '')
        remote_path = request.payload.get('remote_path', '')
        direction = request.payload.get('direction', 'download')

        if not local_path or not remote_path:
            return CommandResponse(
                request_id=request.id,
                status="rejected",
                error_message="Payload must contain 'local_path' and 'remote_path'.",
            )

        # Restrict local_path to transfers directory to prevent exfiltration
        _TRANSFERS_DIR.mkdir(parents=True, exist_ok=True)
        resolved_local = Path(local_path).resolve()
        if not resolved_local.is_relative_to(_TRANSFERS_DIR.resolve()):
            return CommandResponse(
                request_id=request.id,
                status="rejected",
                error_message=f"local_path must be under {_TRANSFERS_DIR}",
            )
        local_path = str(resolved_local)

        # Reject path traversal in remote_path
        if '..' in remote_path:
            return CommandResponse(
                request_id=request.id,
                status="rejected",
                error_message="remote_path must not contain '..'",
            )

        instance, failure = await self._target(request)
        if failure is not None:
            return failure
        team_guard, rejection = await self._agent_team_guard(request, instance, 'transfer_file')
        if rejection is not None:
            return rejection
        if team_guard is not None:
            rejection = self._team_refusal(request, instance, team_guard, 'transfer_file')
            if rejection is not None:
                return rejection

        lease, target = await self._lease_and_target(instance)
        hop = None
        try:
            conn = self._resolve_connection(target)
            host, port = self._lease_destination(lease, conn)
            username = self._lease_login(lease, conn['username'])
            key_path = None if lease is not None else conn['key_path']
            proxy_args, hop = await self._bastion_hop(conn)
            profile = conn['profile']
            # Nobody can answer a prompt here.
            extra_options = ["BatchMode=yes", *(conn.get('extra_options') or [])]

            proxy_jump = self._connection_service.get_proxy_jump_string(profile) if profile else None

            if direction == "upload":
                scp_cmd = self._scp_service.build_upload_command(
                    local_path=local_path, remote_path=remote_path, host=host, username=username,
                    key_path=key_path, proxy_jump=proxy_jump, proxy_args=proxy_args or None,
                    port=port, extra_options=extra_options,
                    identity_agent=getattr(lease, "identity_agent", None),
                    identity_file=getattr(lease, "identity_file", None),
                    certificate_file=getattr(lease, "certificate_path", None),
                    known_hosts_file=getattr(lease, "known_hosts_path", None),
                )
            else:
                scp_cmd = self._scp_service.build_download_command(
                    remote_path=remote_path, local_path=local_path, host=host, username=username,
                    key_path=key_path, proxy_jump=proxy_jump, proxy_args=proxy_args or None,
                    port=port, extra_options=extra_options,
                    identity_agent=getattr(lease, "identity_agent", None),
                    identity_file=getattr(lease, "identity_file", None),
                    certificate_file=getattr(lease, "certificate_path", None),
                    known_hosts_file=getattr(lease, "known_hosts_path", None),
                )
            returncode, stdout, stderr = await self._scp_service.execute_transfer(scp_cmd)
        except SSHOptionRefused as exc:
            return self._option_refusal(request, instance, 'transfer_file', None, exc)
        except ValueError as exc:
            # The remote path cannot be sent safely by this scp client.
            return CommandResponse(request_id=request.id, status="rejected", error_message=str(exc))
        finally:
            self._close_lease(hop)
            self._close_lease(lease)

        if returncode == 0:
            output = f"Transfer successful: {direction} complete"
            if stdout:
                output += f"\n{stdout}"
            return CommandResponse(
                request_id=request.id,
                status="success",
                output=output,
            )
        else:
            error_msg = f"Transfer failed (exit {returncode})"
            # scp has no private log: its stderr is checked, and legacy scp
            # (before OpenSSH 9, or -O) exits 1 rather than 255.
            host_key_problem = detect_host_key_problem(
                stderr, returncode, self._host_key_target(target, conn),
                self._host_key_policy(), stdout=stdout,
                exit_codes=SCP_REFUSAL_EXIT_CODES,
            )
            if host_key_problem is not None:
                # In place of OpenSSH's banner, which names local paths.
                error_msg += f"\n{host_key_problem.agent_message}"
            elif stderr:
                error_msg += f"\n{stderr}"
            return CommandResponse(
                request_id=request.id,
                status="error",
                error_message=error_msg,
            )
