"""MCP tool implementations for Servonaut."""
from __future__ import annotations

import asyncio
import contextlib
import hashlib
import io
import json
import logging
import mimetypes
import os
import re
import secrets
import time
from collections import deque
from pathlib import PurePosixPath
from typing import TYPE_CHECKING, Any, Deque, Dict, List, Mapping, Optional, Sequence, Tuple

from servonaut.config.accounts import AWS, HETZNER, HETZNER_ROBOT, OVH, PROVIDER_TITLES, primary_label
from servonaut.config.schema import DEFAULT_BW_REF_MEMO_TTL_SECONDS, MCPConfig, mutation_confirm_ttl_seconds
from servonaut.connectors.hand_added import drop_hidden, hidden_custom_ids
from servonaut.mcp.audit import note_call_host
from servonaut.mcp.guards import log_path_problem
from servonaut.mcp.hetzner_audit import ConfirmationDenied, audit_ids
from servonaut.mcp.hetzner_placement_groups import HetznerPlacementTools
from servonaut.mcp.hetzner_load_balancers import HetznerLoadBalancerTools
from servonaut.mcp.hetzner_dns import HetznerDNSTools
from servonaut.mcp.hetzner_storage_boxes import HetznerStorageBoxTools
from servonaut.mcp.hetzner_robot import RobotTools
from servonaut.providers import descriptor_for, row_family, title_for
from servonaut.providers.contract import PowerAction, ProviderError
from servonaut.providers.descriptors import registered
from servonaut.providers.rows import ssh_hints
from servonaut.providers.scrub import scrub
from servonaut.utils.endpoints import EndpointOverrideError
from servonaut.mcp.db_staging import (
    DEFAULT_MAX_TOKENS as DEFAULT_STAGING_MAX_TOKENS,
    DEFAULT_TTL_SECONDS as DEFAULT_STAGING_TTL_SECONDS,
    DBCredentialStaging,
)
from servonaut.mcp.reconnect import MCPDisplayText
from servonaut.services.accounts.headless import (
    AccountUnavailableError,
    InstanceDirectory,
    ProviderTarget,
    TargetNotFoundError,
    fetch_provider_rows,
    qualifier_provider,
    resolve_provider_target,
    row_account_key,
    unknown_account_error,
    usable_account,
)
from servonaut.services.accounts.fleet import AccountFleet
from servonaut.services.accounts.registry import UnknownAccountError, row_provider
from servonaut.services.ip_ban_service import (
    UNLISTED_SERVER,
    aws_bans_protect,
    is_address_or_network,
    on_server_advice,
    unlisted_server_note,
)
from servonaut.services.bw_key_notice import BW_KEY_UNAVAILABLE, bw_key_notice, bw_key_reason
from servonaut.services.api_client import ClientUpdateRequiredError, find_client_update_required
from servonaut.services.client_identity import format_update_required_message, get_client_identity
from servonaut.services.hetzner_image_actions import (
    PreparedImageAction,
    image_action_receipt,
    prepare_image_action,
    validate_positive_id,
    validate_reconciliation,
)
from servonaut.services.memory.notes import has_notes, strip_comments
from servonaut.services.memory.provider import instance_provider
from servonaut.services.memory.store import RecordLockTimeout
from servonaut.services.memory.team_fold import absorbed_share_ids
from servonaut.services.ovh_billing_service import usage_figures
from servonaut.services.s3_bucket_policy import public_scope
from servonaut.services.memory.ai_origin import team_memory_withheld
from servonaut.services.memory.shared_lookup import (
    SharedLookup, SharedMemoryLookup, SharedState, opt_out_keys,
)
from servonaut.services.memory.shared_view import (
    grant_instance_id, has_team_authored, merge_team, own_server_for,
)
from servonaut.services.shared_servers import (
    SharedServers, as_shared_row, fold_shared_rows, lacks_own_key,
    team_key_fallback, team_key_target, with_team_key,
)
from servonaut.services.team_rules import (
    CREDENTIAL_CHECK_FAILED,
    CREDENTIAL_CHECK_FAILED_REASON,
    TEAM_RULE_REASON,
    CredentialRulesMemo,
    TeamGuard,
    credential_rules_row,
    guard_for_target_from,
)
from servonaut.services.vault.app_update import find_app_update
from servonaut.services.vault.display import terminal_safe
from servonaut.services.vault.errors import vault_failure_reason
from servonaut.utils.hetzner_network_actions import (
    network_action_receipt,
    network_receipt_project,
    prepare_network_request,
)
from servonaut.utils.instance_state import may_answer
from servonaut.utils.instance_resolver import (
    CUSTOM_QUALIFIER,
    AmbiguousInstanceError,
    display_name,
    is_aws_row,
    qualified_reference,
)
from servonaut.utils.ssh_utils import (
    SSHOutput,
    run_ssh_subprocess,
    ssh_connection_failure,
    ssh_diagnostics,
    ssh_diagnostics_tail,
    ssh_returncode,
)
from servonaut.services.ssh_host_keys import (
    SCP_REFUSAL_EXIT_CODES,
    HostKeyPolicy,
    HostKeyProblem,
    HostKeyTarget,
    HostKeyVerificationError,
    detect_host_key_problem,
)
from servonaut.services.tool_failures import KnownToolError, audit_detail, tool_failure
from servonaut.utils.code_load import code_load_failure, code_load_failure_message
from servonaut.utils.hetzner_firewall_actions import (
    FIREWALL_ACTION_ERRORS, firewall_receipt, firewall_receipt_account, firewall_review,
)
from servonaut.utils.hetzner_floating_ip_actions import (
    FLOATING_IP_ERRORS, floating_ip_receipt, floating_ip_review,
)
from servonaut.utils.hetzner_volumes import canonical_volume_json, volume_receipt, volume_review
from servonaut.utils.remote_shell import shell_quote
from servonaut.utils.ssh_option_policy import SSHOptionRefused
from servonaut.services.scan_service import ScanConnectionError

logger = logging.getLogger(__name__)

if TYPE_CHECKING:
    from servonaut.connectors.tools import ConnectorTools


# Headers agents may override on api_request. Everything else is dropped
# silently so the bearer / cookies / custom X-* cannot be smuggled through.
_ALLOWED_REQUEST_HEADERS = frozenset({
    "accept", "content-type", "accept-language", "if-none-match",
})

# Response bodies > 1 MiB are refused — agents should not be hoovering large
# payloads through the CLI.
_MAX_RESPONSE_BYTES = 1024 * 1024

# CLI-side sliding-window rate limit for api_request.
_API_REQUEST_WINDOW_SECONDS = 60.0
_API_REQUEST_MAX_PER_WINDOW = 30

# Supported object-storage providers — single source of truth for validation.
_S3_PROVIDERS: frozenset = frozenset({"aws", "hetzner", "ovh"})
_S3_CONTENT_TYPES = {
    ".deb": "application/vnd.debian.binary-package",
    ".json": "application/json",
}


def _s3_content_type(name: str) -> str | None:
    suffix = PurePosixPath(name).suffix.lower()
    return _S3_CONTENT_TYPES.get(suffix) or mimetypes.guess_type(name)[0]

# How long one read of the teams' shared servers serves list_instances and
# lookups: a tool loop must not cost a team-list request per call.
_SHARED_SERVERS_MEMO_TTL_SECONDS = 60.0

# The exit status OpenSSH uses for its own failures (not the remote command's).
_SSH_OWN_FAILURE_EXIT_CODE = 255
# Audit reason of a call refused because its vault takes a newer version of Servonaut to open.
_VAULT_NEEDS_UPDATE_REASON = 'vault_needs_update'

# Said when ssh failed and its own last lines are not fit to quote.
_CONNECTION_FAILURE_WORDS = {
    "ssh_auth_failed": "the server refused the login",
    "ssh_unreachable": "the server could not be reached",
}

# How long the read-only database settings scan of one server may take.
_DB_SCAN_TIMEOUT_SECONDS = 30


class SharedRowsUnavailable(Exception):
    """The servers the user's teams share could not be read (offline, 5xx)."""


class _SharedRows(list):
    """The rows of one read of the teams' shared servers, and whether it failed.

    The failure travels with the rows of the same read, so two overlapping
    calls never mix one read's failure with another's rows.
    """

    def __init__(self, rows: Any = (), failed: bool = False) -> None:
        super().__init__(rows)
        self.failed = failed


class _StderrText(str):
    """A probe's stderr with what :meth:`ServonautTools._exec_ssh` learned about the run.

    ``bw_hint`` is the Bitwarden notice for a refused login.
    ``connection_failure`` is set when ssh itself failed, so the command never
    ran on the server; it holds ssh's own last lines.
    """

    bw_hint: Optional[str] = None
    connection_failure: Optional[str] = None


def _bw_hint_of(stderr: str) -> Optional[str]:
    """The Bitwarden notice _exec_ssh attached to *stderr*, if any.

    Shown after the (capped) stderr, so the cap cannot cut it off.
    """
    return getattr(stderr, "bw_hint", None)


def _connection_failure_of(stderr: str) -> Optional[str]:
    """Why ssh could not run the command behind *stderr*, or None when it ran."""
    return getattr(stderr, "connection_failure", None)


def _own_row_key(instance: Dict) -> tuple:
    """A memo key for one of the user's own servers."""
    return (
        str(instance.get('provider') or 'aws').lower(), str(instance.get('account') or ''),
        str(instance.get('id') or ''), str(instance.get('name') or ''),
    )


# --- server_start / server_stop / server_reboot ----------------------------
# The built-in providers with power tools of their own. The generic tools
# refuse their servers, so a block on one of these cannot be sidestepped.
_PROVIDER_POWER_TOOLS = {
    AWS: {
        PowerAction.START: 'aws_start_instance',
        PowerAction.STOP: 'aws_stop_instance',
        PowerAction.REBOOT: 'aws_reboot_instance',
    },
    OVH: {
        PowerAction.START: 'ovh_start_instance',
        PowerAction.STOP: 'ovh_stop_instance',
        PowerAction.REBOOT: 'ovh_reboot_instance',
    },
    HETZNER: {
        PowerAction.START: 'hetzner_power_on',
        PowerAction.STOP: 'hetzner_shutdown',
        PowerAction.REBOOT: 'hetzner_reboot',
    },
}
_POWER_CAPABILITIES = frozenset(f"power.{action.value}" for action in PowerAction)


def _use_provider_tool(server: str, provider: str, tool: str) -> str:
    return "Error: {server} is a server of {provider}. Use the {tool} tool for it.".format(
        server=server, provider=provider, tool=tool,
    )


def _no_power_for(server: str) -> str:
    return "Error: {server} cannot be started, stopped or rebooted with this tool.".format(
        server=server,
    )


def _unsupported_action(action: PowerAction, provider: str) -> str:
    if action is PowerAction.START:
        return "Error: {provider} does not support starting a server.".format(provider=provider)
    if action is PowerAction.STOP:
        return "Error: {provider} does not support stopping a server.".format(provider=provider)
    return "Error: {provider} does not support rebooting a server.".format(provider=provider)


def _in_other_account(server: str, account: str, wanted: str) -> str:
    return "{server} is in the account {account!r}, not {wanted!r}.".format(
        server=server, account=account, wanted=wanted,
    )


def _no_account_for(server: str) -> str:
    return "Error: no account that can act on {server} is available.".format(server=server)


def _power_failed(action: PowerAction, server: str, message: str) -> str:
    if action is PowerAction.START:
        template = "Error: {server} could not be started. {message}"
    elif action is PowerAction.STOP:
        template = "Error: {server} could not be stopped. {message}"
    else:
        template = "Error: {server} could not be rebooted. {message}"
    return template.format(server=server, message=message)


def _fetch_status(inventory: Any, account: str) -> Tuple[Any, bool]:
    """``(error, partial)`` of *inventory*'s last refresh, of *account* if named."""
    if account and isinstance(inventory, AccountFleet):
        return inventory.account_fetch_status(account.strip())
    error = getattr(inventory, "last_fetch_error", None)
    return error, getattr(inventory, "last_fetch_partial", False) is True


def _listed_name(row: Dict) -> str:
    """The name that tells *row* apart from servers of another account or team."""
    return qualified_reference(row) if row.get('is_shared') is True else display_name(row)


def _has_rows_of(rows: List[Dict], provider: str) -> bool:
    """Whether *rows* hold a server read from *provider* (a team's don't count)."""
    return any(
        not row.get('is_shared') and row_provider(row) == provider for row in rows
    )


def _listed_address(row: Mapping[str, Any]) -> str:
    """The address column of a listed server.

    A registered provider's server without any IP address is reached by its
    host name.
    """
    if row.get('public_ip'):
        return str(row['public_ip'])
    if row.get('private_ip'):
        return '-'
    return ssh_hints(row).hostname or '-'


def _power_accepted(action: PowerAction, server: str, provider: str) -> str:
    if action is PowerAction.START:
        template = "{provider} accepted the request to start {server}."
    elif action is PowerAction.STOP:
        template = "{provider} accepted the request to stop {server}."
    else:
        template = "{provider} accepted the request to reboot {server}."
    return template.format(server=server, provider=provider)


def _state_now(state: str) -> str:
    return "The server's state is now {state}.".format(state=state)


def _state_unread(message: str) -> str:
    return "Its state could not be read. {message}".format(message=message)

# --- aws_call passthrough -------------------------------------------------
# boto3 operation names are snake_case (describe_security_group_rules, get_ip_set,
# filter_log_events, …). These prefixes mark a call as a read; reads run at the
# readonly guard tier (IAM is the real backstop). Anything else is "mutating".
_AWS_READ_PREFIXES = (
    "describe_", "get_", "list_", "filter_", "lookup_",
    "head_", "batch_get_", "search_",
)
# Destructive verbs. Refused by default; allowed via aws_call ONLY when
# MCPConfig.allow_destructive_aws_call is on, and then only behind the dangerous
# tier + mutate=true + a mandatory two-phase confirmation token.
_AWS_DESTRUCTIVE_PREFIXES = ("delete_", "terminate_", "destroy_", "purge_")
# Never-allow floor: the most unrecoverable ops stay refused via aws_call even
# when allow_destructive_aws_call is on. These cause irreversible data/fleet
# loss with no generic undo — route them through a curated tool or the console
# where the snapshot/retention semantics are explicit.
_AWS_NEVER_DESTRUCTIVE = frozenset({
    "delete_bucket",            # S3 bucket
    "delete_object", "delete_objects",  # S3 data
    "delete_db_instance", "delete_db_cluster",  # RDS (snapshot nuance unenforceable here)
    "delete_db_snapshot", "delete_cluster_snapshot", "delete_snapshot",  # backups
    "delete_volume",            # EBS
    "delete_file_system",       # EFS
    "delete_table",             # DynamoDB
})
_AWS_SERVICE_RE = re.compile(r"^[a-z][a-z0-9-]{1,63}$")
_AWS_OPERATION_RE = re.compile(r"^[a-z][a-z0-9_]{1,127}$")
# aws_call's ``account`` is a 12-digit account id or an account label.
_AWS_ACCOUNT_ID_RE = re.compile(r"^\d{12}$")
# Cap a single aws_call result so an over-broad Describe can't flood the model
# context. Reads auto-paginate up to this many items when no max_items is given.
_AWS_CALL_MAX_RESULT_CHARS = 200_000
_AWS_CALL_DEFAULT_MAX_ITEMS = 1000


# Error code when SERVONAUT_API_URL / SERVONAUT_MCP_URL holds a refused URL.
# The message names the variable, never the URL; no request is made.
_INVALID_ENDPOINT = "invalid_endpoint"

# How to fix a provider none of whose accounts can connect, where the
# registry's reason does not already say it (a Hetzner token error names
# where the token is read from).
_CREDENTIAL_HINTS = {
    'ovh': (
        "Set the OVHcloud credentials in ~/.servonaut/config.json or in "
        "Settings → OVHcloud in the TUI."
    ),
}

def _run_capturing_stdout(func) -> str:
    """Run *func* and return what it printed.

    The relay CLI helpers report progress with ``print``. Under the MCP stdio
    server, stdout is the JSON-RPC channel (the transport holds its own
    handle to it), so their output is captured and returned in the tool
    result instead of reaching the protocol stream.
    """
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        func()
    return buffer.getvalue()


def _error(code: str, message: str) -> Dict[str, Any]:
    """Uniform error envelope for api_request failures."""
    return {"error": {"code": code, "message": message}}


def _positive_int(value: Any, default: int) -> int:
    """Return *value* when it is a positive int (bools excluded), else *default*."""
    if isinstance(value, int) and not isinstance(value, bool) and value > 0:
        return value
    return default


def _seconds(value: Any, default: float, *, allow_zero: bool = False) -> float:
    """Return *value* when it is a positive number of seconds (bools excluded), else *default*.

    With *allow_zero*, ``0`` is accepted too.
    """
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if value > 0 or (allow_zero and value == 0):
            return float(value)
    return default


def _instance_key(instance: Dict[str, Any]) -> str:
    """Canonical key a db_profile is stored under: the instance id (name if none)."""
    return str(instance.get('id') or instance.get('name') or '')


def _ssh_reported(tail: Optional[str]) -> str:
    """The end of ssh's own log as lines to add to a connection-failed message."""
    if not tail:
        return ""
    return "\nssh reported:\n" + "\n".join(f"  {line}" for line in tail.splitlines())


def _target_audit_info(
    instance: Mapping[str, Any],
    conn: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """Compact target metadata for audit entries (omits empty fields)."""
    info: Dict[str, Any] = {}
    for key in ('id', 'name', 'provider', 'account', 'region'):
        val = str(instance.get(key) or '').strip()
        if val:
            info[key] = val
    host = ""
    if conn is not None:
        host = str(conn.get('host') or '').strip()
    if not host:
        host = str(
            instance.get('public_ip')
            or instance.get('private_ip')
            or instance.get('host')
            or ''
        ).strip()
    if host:
        info['host'] = host
    return info


def _sanitize_response_headers(headers: Dict[str, str]) -> Dict[str, str]:
    """Drop any header that could leak auth material back to the agent."""
    sensitive = {
        "authorization", "proxy-authorization", "set-cookie", "cookie",
        "www-authenticate",
    }
    return {k: v for k, v in headers.items() if k.lower() not in sensitive}


def _ovh_cloud_project_id(instance: Dict) -> str:
    """Public Cloud project of an OVH instance record.

    Cloud rows carry no ``project_id`` key: the project is the first half of
    their composite ``"<project_id>/<instance_id>"`` id.
    """
    explicit = str(instance.get('project_id') or '')
    if explicit:
        return explicit
    if instance.get('provider_type') != 'cloud':
        return ''
    project_id, sep, instance_part = str(instance.get('id') or '').partition('/')
    return project_id if sep and project_id and instance_part else ''


#: The module names a store accepts; a team's listing is trusted no further.
_MODULE_NAME_RE = re.compile(r'^[a-z][a-z0-9_]{0,30}$')


class ServonautTools(HetznerPlacementTools, HetznerLoadBalancerTools, HetznerDNSTools, HetznerStorageBoxTools, RobotTools):
    """Implements all MCP tools using Servonaut services."""

    def __init__(self, config_manager, aws_service, custom_server_service,
                 cache_service, ssh_service, connection_service, scp_service,
                 guard, audit, ovh_service=None,
                 ovh_ip_service=None,
                 ovh_snapshot_service=None, ovh_dns_service=None,
                 ovh_billing_service=None, ovh_cloud_service=None,
                 hetzner_service=None,
                 cloudtrail_service=None, cloudwatch_service=None,
                 ip_ban_service=None,
                 aws_client_factory=None,
                 auth_service=None, memory_service=None,
                 aws_object_storage_service=None,
                 hetzner_object_storage_service=None,
                 ovh_object_storage_service=None,
                 secret_provider=None,
                 ip_enrichment_service=None,
                 bw_ssh_config_service=None,
                 team_service=None,
                 account_registry=None,
                 vault_runtime=None,
                 apply_team_rules: bool = True,
                 team_policy=None,
                 shared_memory_reader=None,
                 team_merge=None) -> None:
        self._config_manager = config_manager
        self._connector_tools: Optional["ConnectorTools"] = None  # made when asked
        # Runs the team-copy merge before a memory tool reads or changes a
        # record (a HeadlessTeamMerge). None in the app, which runs its own.
        self._team_merge = team_merge
        self._shared_memory_reader = shared_memory_reader
        self._shared_memory_unlock = None
        self._shared_memory_lookup = None
        self._aws_service = aws_service
        self._custom_server_service = custom_server_service
        self._cache_service = cache_service
        self._ssh_service = ssh_service
        self._connection_service = connection_service
        self._scp_service = scp_service
        self._guard = guard
        self._audit = audit
        self._ovh_service = ovh_service
        self._ovh_ip_service = ovh_ip_service
        self._ovh_snapshot_service = ovh_snapshot_service
        self._ovh_dns_service = ovh_dns_service
        self._ovh_billing_service = ovh_billing_service
        self._ovh_cloud_service = ovh_cloud_service
        self._hetzner_service = hetzner_service
        self._placement_confirm_staging: dict[str, tuple[float, str, Any, dict]] = {}
        self._cloudtrail_service = cloudtrail_service
        self._cloudwatch_service = cloudwatch_service
        self._ip_ban_service = ip_ban_service
        # Shared boto3 client factory (STS control-plane role / region pinning).
        # Lazily built from config on first aws_call use when not injected, so
        # the 4 minimal construction sites don't all need updating.
        self._aws_client_factory = aws_client_factory
        self._auth_service = auth_service
        self._memory_service = memory_service
        self._aws_object_storage_service = aws_object_storage_service
        self._hetzner_object_storage_service = hetzner_object_storage_service
        self._ovh_object_storage_service = ovh_object_storage_service
        # Active secret store (LocalProvider / BitwardenProvider / None) used
        # to resolve DB passwords for db_processlist / db_top_queries. None
        # when unauthenticated or not entitled — those tools then error clearly.
        self._secret_provider = secret_provider
        # IP enrichment (rDNS / ASN / abuse) for enrich_ips. Lazily built if
        # not injected so the tool works even in minimal construction sites.
        self._ip_enrichment_service = ip_enrichment_service
        # Bitwarden SSH-ref client (personal tier). None → SSH tools resolve
        # keys from local sources only, byte-for-byte the historical behavior.
        self._bw_ssh_config_service = bw_ssh_config_service
        self._team_service = team_service
        self._vault_runtime = vault_runtime
        # On a team's shared server an agent runs under the team's rule
        # (services/team_rules.py). False only for a surface where a person
        # typed the request, which team rules do not govern.
        self._apply_team_rules = apply_team_rules
        # Fetches the teams' signed agent rules (a TeamPolicyRefresher)
        # whenever the shared servers are read; None: nothing fetches them
        # here and teams without saved rules stay at the readonly level.
        self._team_policy = team_policy
        # Whose vault key an own server connects with (see _credential_rules_row).
        self._credential_memo = CredentialRulesMemo()
        # Own server -> (expiry, binding generation, team row or None): which
        # team's key it falls back to (see _with_team_key).
        self._team_key_memo: Dict[tuple, tuple] = {}
        # (own server, team slug) -> (expiry, rules row): that team's rules there.
        self._team_key_rules_memo: Dict[tuple, tuple] = {}
        # (provider, instance_id) -> (monotonic_expiry, ref-or-None). See
        # config ssh.bw_ref_memo_ttl_seconds — holds opaque ref pointers, never keys.
        self._bw_ref_memo: Dict[tuple, tuple] = {}
        # The in-app Bitwarden session source; None on headless surfaces,
        # where the ambient BW_SESSION applies.
        self._bw_session_getter = None
        # (expires_at, result) of the last read of the teams' shared servers.
        # (expiry, what was read, whether the read failed outright).
        self._shared_memo: Optional[tuple[float, SharedServers, bool]] = None
        # Every provider account (AccountRegistry). The single-service
        # attributes above are each provider's default account; None keeps
        # them the only account (surfaces that never build the registry).
        self._accounts = account_registry
        self._directory = self._new_directory()
        self._max_lines = config_manager.get().mcp.max_output_lines
        self._api_request_window: Deque[float] = deque()
        # When this process last closed a stream to the hosted MCP server
        # (monotonic seconds); see _call_hosted_tool_in_free_slot.
        self._hosted_stream_closed_at: Optional[float] = None
        # Server-side staging for db_setup_scan → db_setup_save. Holds plaintext
        # DBCandidate objects keyed by an opaque token so the secret is committed
        # to the secret store WITHOUT ever entering a tool result / model context.
        # Each token also records the scanned instance: db_setup_save attaches
        # the profile to THAT instance, never to the DB host (often "localhost"
        # on every box). Tokens expire and are capped (mcp.db_staging_*).
        _mcp_cfg = config_manager.get().mcp
        self._db_staging_ttl = _positive_int(
            getattr(_mcp_cfg, 'db_staging_ttl_seconds', None),
            DEFAULT_STAGING_TTL_SECONDS,
        )
        self._db_staging = DBCredentialStaging(
            ttl_seconds=self._db_staging_ttl,
            max_tokens=_positive_int(
                getattr(_mcp_cfg, 'db_staging_max_tokens', None),
                DEFAULT_STAGING_MAX_TOKENS,
            ),
        )
        # The latest bulk (fleet) scan's own staging store — see
        # open_db_staging_batch(). None until a bulk scan runs.
        self._db_staging_batch: Optional[DBCredentialStaging] = None
        # Server-side staging for the aws_call destructive two-phase confirm.
        # token -> {signature, expires_at}. The op cannot execute until a second
        # call echoes a token whose signature matches the exact call.
        self._aws_confirm_staging: Dict[str, Dict[str, Any]] = {}
        self._hetzner_image_confirm_staging: dict[
            str, tuple[float, str, Any, PreparedImageAction]
        ] = {}
        self._network_confirm_staging: dict[
            str, tuple[float, str, Any, dict[str, Any], dict[str, Any]]
        ] = {}
        self._firewall_confirm_staging: dict[str, tuple[float, str, Any, str]] = {}
        self._floating_ip_confirm_staging: dict[str, tuple[float, str, Any, str]] = {}
        self._hetzner_volume_confirm_staging: dict[str, tuple[float, str, Any, str]] = {}
        self._dns_reviews: dict[str, tuple[float, Any, str, str]] = {}
        self._box_reviews: dict[str, tuple[float, Any, str, str]] = {}

    @property
    def team_policy(self):
        """The TeamPolicyRefresher this surface fetches team agent rules with, or None."""
        return self._team_policy

    @property
    def config_manager(self):
        """Expose the config manager so external adapters (e.g. chat) can
        reuse our MCP config without reaching into private attributes."""
        return self._config_manager

    # Capability flags — public so construction sites (MCP server, relay
    # AI-tool executor) can gate tool listings without reaching into
    # private attributes.

    @property
    def has_aws(self) -> bool:
        """False while AWS is switched off in Settings → AWS (``aws.enabled``)."""
        from servonaut.config.accounts import aws_enabled

        return aws_enabled(self._config_manager.get())

    @property
    def connector_tools(self) -> "ConnectorTools":
        """The tools of installed connectors; one object for the session."""
        if self._connector_tools is None:
            from servonaut.connectors.tools import ConnectorTools

            self._connector_tools = ConnectorTools(
                self._config_manager.get, self._guard, self._audit,
            )
        return self._connector_tools

    async def connector_tool_info(self, tool: str) -> str:
        """What a connector says about one of its tools."""
        return await self.connector_tools.info(tool)

    def refusal(self, name: str) -> Optional[str]:
        """Why tool *name* cannot run now (audited), or None.

        Every dispatcher (MCP, AI chat, relay) asks before calling a tool:
        the AWS tools are unavailable while AWS is switched off.
        """
        from servonaut.config.accounts import AWS_SWITCHED_OFF
        from servonaut.mcp.tool_schemas import TOOL_SCHEMAS

        if TOOL_SCHEMAS.get(name, {}).get("required_service") == "aws" and not self.has_aws:
            self._audit.log(name, {}, '', False, 'aws_switched_off')
            return f"Error: {AWS_SWITCHED_OFF}"
        return None

    @property
    def has_ovh(self) -> bool:
        return self._has_provider('ovh', self._ovh_service)

    @property
    def has_hetzner(self) -> bool:
        return self._has_provider('hetzner', self._hetzner_service)

    def _has_provider(self, provider: str, default: Any) -> bool:
        """Whether *provider* can serve calls: any usable account.

        The primary account's service (*default*) is None when that account
        cannot connect, while another account of the provider still works.
        """
        if self._accounts is not None:
            return bool(self._accounts.accounts(provider))
        return default is not None

    @property
    def has_server_power(self) -> bool:
        """Whether a registered provider with a power action has a usable account."""
        if self._accounts is None:
            return False
        return any(
            descriptor.capabilities & _POWER_CAPABILITIES
            and self._accounts.accounts(descriptor.id)
            for descriptor in registered()
        )

    @property
    def has_ip_ban(self) -> bool:
        return self._ip_ban_service is not None

    @property
    def has_memory(self) -> bool:
        return self._memory_service is not None

    def set_findings_uploader(self, uploader) -> None:
        """Bind the upload of saved findings for a process without an app.

        *uploader* is an async callable ``(memory_service, instance_id, *,
        timeout, stamp)`` returning ``(FindingsUpload, detail)`` (see
        ``headless_shared.HeadlessSharedMemory.upload_saved_findings``).
        """
        self._findings_uploader = uploader

    async def _finding_sync_line(self, instance_id: str, stamp: Optional[str] = None) -> str:
        """One line saying what became of a saved finding's upload. Never raises."""
        from servonaut.services.memory.headless_shared import FindingsUpload

        uploader = getattr(self, "_findings_uploader", None)
        if uploader is None:
            if self._memory_service.has_sync_service():
                if stamp is None:
                    return ("sync: saved on this computer; it could not be added to the upload "
                            "list, so it is uploaded only if Memory Sync is unlocked and "
                            "running in this app")
                return ("sync: queued; it is uploaded on the next automatic sync (when that is on) "
                        "or when you press Sync all local memory in the Servonaut app")
            return ("sync: saved on this computer only; Memory Sync is not set up here "
                    "(it needs a sign-in on a plan that includes it)")
        if stamp is None:
            return ("sync: saved on this computer only; it could not be queued for upload "
                    "(the upload list could not be written)")
        try:
            wait = self._config_manager.get().memory.findings_upload_wait()
            outcome, detail = await uploader(
                self._memory_service, instance_id, timeout=wait, stamp=stamp,
            )
        except Exception as exc:  # noqa: BLE001 - the finding is saved either way
            logger.warning("Saved finding not uploaded (%s)", type(exc).__name__)
            outcome, detail = FindingsUpload.FAILED, "the upload could not be started"
        if outcome is FindingsUpload.UPLOADED:
            return f"sync: uploaded to Memory Sync; {detail}" if detail else "sync: uploaded to Memory Sync"
        if outcome is FindingsUpload.LOCKED:
            return f"sync: {detail}"
        if outcome is FindingsUpload.KEPT:
            return (f"sync: saved on this computer; not uploaded here ({detail}); the Servonaut "
                    "app uploads it when Memory Sync runs there with automatic sync on, or "
                    "when you press Sync all local memory")
        if outcome is FindingsUpload.OFF:
            return f"sync: saved on this computer only; not uploaded ({detail})"
        return (f"sync: saved on this computer; the upload did not go through ({detail}); "
                "it is retried later")

    def _uploads_redacted(self) -> bool:
        """Whether uploaded findings are redacted (the setting as saved now)."""
        manager = self._config_manager
        try:
            reader = getattr(manager, "read_saved_memory", None)
            memory = reader() if callable(reader) else manager.get().memory
            return getattr(memory, "redaction_enabled", True) is not False
        except Exception:  # noqa: BLE001
            return True

    def set_shared_memory_reader(self, reader, unlock=None) -> None:
        """Bind the reader of team-shared memory.

        Pushed in after construction, like the secret provider: the reader
        exists only once the memory cloud services are up. The app holds the
        unlocked key itself; a process without an app passes *unlock*, an
        async callable returning why Memory Sync is locked (``None`` when it is
        unlocked), which runs before each read.
        """
        self._shared_memory_reader = reader
        self._shared_memory_unlock = unlock

    @property
    def shared_memory_lookup(self):
        """The read-only lookup of team-shared memory every surface uses.

        Built on first use with late-bound callables, so a reader or unlock
        pushed in later (or replaced in a test) is the one it asks. Without
        an unlock of its own (the app) it only reads whether Memory Sync is
        unlocked; it never unlocks and never prompts.
        """
        if self._shared_memory_lookup is None:
            def is_disabled(instance_id: str, instance_name: str) -> bool:
                if self._memory_service is not None:
                    return self._memory_service.is_memory_disabled(instance_id, instance_name)
                return self._config_manager.get().memory.is_instance_disabled(
                    instance_id, instance_name,
                )

            def timeouts() -> Tuple[float, float]:
                memory = self._config_manager.get().memory
                return memory.team_memory_context_wait(), memory.team_memory_read_wait()

            self._shared_memory_lookup = SharedMemoryLookup(
                lambda: self._shared_memory_reader,
                lambda: self._shared_server_rows_or_raise(),
                lambda: self._shared_memory_unlock,
                is_disabled,
                timeouts,
                answers=self._same_server_answers,
            )
        return self._shared_memory_lookup

    def _same_server_answers(self) -> List[Any]:
        """The saved "is it the same server?" answers, read from the file as saved now.

        The app writes them, this process only reads (nothing is migrated or
        replaced), so an answer given in the app applies at once.
        """
        manager = self._config_manager
        reader = getattr(manager, "read_saved_memory", None)
        memory = reader() if callable(reader) else manager.get().memory
        return memory.team_server_answer_list()

    def set_secret_provider(self, provider) -> None:
        """Bind/rebind the active secret store used by the DB tools.

        Mirrors :meth:`SSHService.set_secret_provider` — the app resolves the
        provider after the tools are constructed (and again on login / plan
        change), so it's pushed in rather than passed at construction time.
        ``None`` is valid (unauthenticated / Free tier); the DB tools then
        return a clear "log in" error when a profile references a secret.
        """
        self._secret_provider = provider

    def describe_secret_store(self) -> str:
        """Human-readable name of the backend the DB tools read/write.

        The provider is resolved at boot from the user's secrets config, so
        the same tool call lands in Bitwarden Secrets Manager for one
        operator and in a local file for another. Every message that
        mentions "the secret store" names which one it means — an agent
        cannot otherwise tell, and has previously reported a credential as
        never having reached Bitwarden when it had.
        """
        from servonaut.services.secrets_status import describe_secret_store
        return describe_secret_store(self._secret_provider)

    def set_bw_session_getter(self, getter) -> None:
        """Bind the in-app Bitwarden session getter.

        The desktop app hands its in-memory unlock session getter to the tools
        instance it hosts; the token is read in-process and never stored,
        logged or passed to another process.
        """
        self._bw_session_getter = getter

    def _bw_auth_hint(self, conn: Mapping[str, Any], *, ssh_failed: bool) -> Optional[str]:
        """The Bitwarden notice for a login refusal, when a reason is on *conn*.

        *ssh_failed*: ssh (or scp) itself failed (its own exit code), so the
        refusal text is ssh's and not a remote command's output.
        """
        if not ssh_failed:
            return None
        return bw_key_notice(
            conn.get(BW_KEY_UNAVAILABLE), headless=self._bw_session_getter is None,
        )

    def set_bw_ssh_config_service(self, service) -> None:
        """Bind/rebind the Bitwarden SSH-ref client after construction.

        Mirrors :meth:`set_secret_provider` — the TUI builds the shared
        ``ServonautTools`` instance BEFORE the authenticated ``APIClient``
        exists, so the app pushes the service in once sign-in wiring
        completes. This keeps vault-backed SSH resolution identical across
        all tool surfaces (in-TUI chat, standalone MCP server, relay
        listener). ``None`` is valid (signed out / not entitled) — SSH tools
        then resolve keys from local sources only.

        Rebinding clears the ssh-ref memo so entries resolved (or negatively
        memoized) under the previous binding cannot bleed into the new one.
        """
        self._bw_ssh_config_service = service
        self._bw_ref_memo.clear()

    def set_team_service(self, service) -> None:
        """Bind the Team SSH-ref client after authenticated startup."""
        self._team_service = service
        self._bw_ref_memo.clear()

    def set_vault_runtime(self, service) -> None:
        """Install the optional native Vault SSH boundary."""
        self._vault_runtime = service
        self._bw_ref_memo.clear()
        self._credential_memo.clear()
        self._team_key_memo.clear()
        self._team_key_rules_memo.clear()
        self._shared_memo = None

    # ------------------------------------------------------------------
    # Provider accounts
    # ------------------------------------------------------------------

    @property
    def account_registry(self):
        """The provider account registry these tools serve, or None."""
        return self._accounts

    def bind_accounts(self, registry) -> None:
        """Serve every account of *registry* and rebind the default services.

        Called after provider settings or a setup wizard change accounts or
        credentials. The single-service attributes keep meaning each
        provider's default account (tools called without ``account`` behave
        as before); rebinding them here keeps any tool from acting with a
        service built from the old credentials.
        """
        self._accounts = registry
        # A new directory: reads made for the previous accounts are dropped.
        self._directory = self._new_directory()
        self._aws_service = registry.default_service('aws') or self._aws_service
        self._hetzner_service = registry.default_service('hetzner')
        self._ovh_service = registry.default_service('ovh')
        ovh = registry.ovh_services() if self._ovh_service is not None else None
        self._ovh_ip_service = ovh.ip if ovh else None
        self._ovh_snapshot_service = ovh.snapshot if ovh else None
        self._ovh_dns_service = ovh.dns if ovh else None
        self._ovh_billing_service = ovh.billing if ovh else None
        self._ovh_cloud_service = ovh.cloud if ovh else None
        if registry.accounts('aws'):
            aws = registry.aws_services()
            self._cloudtrail_service = aws.cloudtrail
            self._cloudwatch_service = aws.cloudwatch
            self._aws_client_factory = aws.client_factory
        for provider in sorted(_S3_PROVIDERS):
            setattr(
                self, f'_{provider}_object_storage_service',
                registry.object_storage(provider),
            )
        if self._ip_ban_service is not None:
            from servonaut.services.ip_ban_service import IPBanService
            self._ip_ban_service = IPBanService(self._config_manager, accounts=registry)

    def _provider_inventories(self) -> Dict[str, Any]:
        """Each provider's inventory: every account when a registry is bound."""
        if self._accounts is not None:
            providers = ('aws', 'ovh', 'hetzner')
            if self.has_hetzner_robot:
                providers = (*providers, HETZNER_ROBOT)
            providers = (*providers, *(descriptor.id for descriptor in registered()))
            return {provider: self._accounts.fleet(provider) for provider in providers}
        return {
            'aws': self._aws_service,
            'ovh': self._ovh_service,
            'hetzner': self._hetzner_service,
        }

    def _new_directory(self) -> InstanceDirectory:
        """The lookups of every tool call; one per bound set of accounts.

        Shared by all calls, so what it learns about an account without
        cached servers (see ``InstanceDirectory.checked_provider_rows``)
        outlives a single lookup.
        """
        return InstanceDirectory(
            self._custom_server_service, self._provider_inventories,
            lambda: self._accounts,
        )

    def _names_account(self, provider: str, account: str) -> bool:
        """True when *account* selects an account through the registry.

        False means "use the default account's service". Without a registry
        the provider's primary account is the only one, so only its label
        (or none) is accepted.

        Raises:
            UnknownAccountError: No account of *provider* has that label.
        """
        label = (account or "").strip()
        if not label:
            return False
        if self._accounts is None:
            primary = primary_label(provider, self._config_manager.get())
            if label.lower() == primary.lower():
                return False
            raise UnknownAccountError(
                f"No {PROVIDER_TITLES.get(provider, provider)} account named "
                f"{label!r}. Accounts: {primary}"
            )
        self._accounts.account(provider, label)
        return True

    def _account_service(self, provider: str, account: str, default: Any) -> Any:
        """*provider*'s service for *account*; *default* for the default account."""
        if self._names_account(provider, account):
            return self._accounts.service(provider, account)
        return default

    def _aws_context(self, account: str = ""):
        """Credentials of an AWS account (None: the ambient chain, as before)."""
        named = self._names_account('aws', account)
        if self._accounts is None:
            return None
        return self._accounts.aws_context(account if named else None)

    def _aws_part(self, account: str, part: str, default: Any) -> Any:
        """One AWS service (``cloudwatch``, ``cloudtrail``) of *account*, or *default*."""
        if self._names_account('aws', account):
            return getattr(self._accounts.aws_services(account), part)
        return default

    def _aws_context_for(self, instance: Dict[str, Any]):
        """Credentials of the AWS account *instance* belongs to."""
        if self._accounts is None:
            return None
        return self._accounts.aws_context(instance.get('account') or None)

    def _ovh_part(self, account: str, part: str) -> Any:
        """One OVH service (``ip``, ``dns``, ...) of *account* or the default."""
        if self._names_account('ovh', account):
            return getattr(self._accounts.ovh_services(account), part)
        if part == 'ovh':
            return self._ovh_service
        return getattr(self, f'_ovh_{part}_service', None)

    def _ovh_part_for(self, instance: Dict[str, Any], part: str) -> Any:
        """One OVH service of the account *instance* belongs to."""
        if self._accounts is None or not instance.get('account'):
            return self._ovh_part('', part)
        return getattr(self._accounts.ovh_services(instance['account']), part)

    @staticmethod
    def _with_account(args: Dict[str, Any], account: str) -> Dict[str, Any]:
        """*args* plus ``account`` when one was given.

        Calls without an account keep the audit rows they always had.
        """
        if account:
            args['account'] = account
        return args

    def _account_refused(
        self, tool_name: str, args: Dict[str, Any], exc: Exception,
    ) -> str:
        """Audit row + error for an ``account`` that names no account.

        An account that is set up but cannot connect is audited as its
        provider being unavailable, like a call without ``account``.
        """
        if isinstance(exc, AccountUnavailableError):
            reason = f"{exc.provider}_unavailable"
        else:
            reason = f"validation: unknown account: {exc}"
        self._audit.log(tool_name, args, '', False, reason)
        return f"Error: {exc}"

    def _ambiguous(
        self, tool_name: str, args: Dict[str, Any], exc: AmbiguousInstanceError,
    ) -> str:
        """Audit row + error listing the servers an ambiguous reference names."""
        self._audit.log(tool_name, args, '', False, 'ambiguous_instance')
        return f"Error: {exc}"

    async def _lookup_instance(
        self, tool_name: str, args: Dict[str, Any], instance_id: str,
        *, audit_result: str = '', for_agent: bool = True, requested_as: str = '',
    ):
        """Resolve *instance_id* for a tool call.

        Returns ``(instance, None)``, or ``(None, message)`` once the refusal
        is audited: ``instance_not_found``, ``ambiguous_instance`` for a
        name several servers share (the message lists their references),
        ``<provider>_unavailable`` for an ``<account>/...`` reference to an
        account that cannot connect (the message says why),
        ``credential_check_failed`` when the vault key of a server of the
        user's own could not be checked, or ``team_rule`` when a team's rule
        does not let an agent run *tool_name* (for ``run_command``, the
        command in ``args``) there: on the team's shared server, or on an own
        server that connects with a key from the team's vault.
        *requested_as* names the request in a team refusal when the command
        is one the tool built (see :meth:`TeamGuard.refusal`). *for_agent*
        False is for a surface where a person made the request: team rules
        do not apply to it.
        """
        instance, _team_guard, error = await self._lookup_target(
            tool_name, args, instance_id, audit_result=audit_result,
            for_agent=for_agent, requested_as=requested_as,
        )
        return instance, error

    async def _lookup_target(
        self, tool_name: str, args: Dict[str, Any], instance_id: str,
        *, audit_result: str = '', for_agent: bool = True, requested_as: str = '',
    ):
        """:meth:`_lookup_instance`, plus the team guard the call passed.

        Returns ``(instance, team_guard, None)`` (``team_guard`` None when
        the local rules apply), or ``(None, None, message)``.
        """
        instance, error = await self._find_target(
            tool_name, args, instance_id, audit_result=audit_result,
        )
        if error is not None:
            return None, None, error
        instance = await self._with_team_key(instance)
        if not for_agent:
            return instance, None, None
        team_guard, error = await self._agent_team_guard(tool_name, args, instance)
        if error is not None:
            return None, None, error
        if team_guard is not None:
            command = args.get('command', '') if tool_name == 'run_command' else None
            refusal = team_guard.refusal(tool_name, command, requested_as=requested_as)
            if refusal is not None:
                self._audit.log(tool_name, args, '', False, TEAM_RULE_REASON)
                return None, None, refusal
        return instance, team_guard, None

    async def _find_target(
        self, tool_name: str, args: Dict[str, Any], instance_id: str, *, audit_result: str = '',
    ):
        """``(instance, None)`` for *instance_id*, or ``(None, message)`` once audited."""
        try:
            instance = await self._find_instance(instance_id)
        except AmbiguousInstanceError as exc:
            return None, self._ambiguous(tool_name, args, exc)
        except UnknownAccountError as exc:
            # "<team>/<name>" names a team's shared server, not an account.
            try:
                instance = await self._find_shared(instance_id)
            except AmbiguousInstanceError as shared_exc:
                return None, self._ambiguous(tool_name, args, shared_exc)
            if instance is None:
                return None, self._account_refused(tool_name, args, exc)
        if not instance:
            try:
                instance = await self._find_shared(instance_id)
            except AmbiguousInstanceError as exc:
                return None, self._ambiguous(tool_name, args, exc)
        if not instance and self._vault_runtime is not None:
            resolve_relay_target = getattr(
                self._vault_runtime, 'resolve_relay_target', None,
            )
            if callable(resolve_relay_target):
                try:
                    shared_target = await resolve_relay_target(instance_id)
                except Exception as exc:  # noqa: BLE001 - authenticated lookup must fail closed
                    logger.warning(
                        "Native Vault shared-target lookup failed for %s (%s)",
                        instance_id, type(exc).__name__,
                    )
                    if refusal := self._update_refusal(exc):
                        self._audit.log(tool_name, args, '', False, refusal[0])
                        return None, f"Error: {refusal[1]}"
                    self._audit.log(
                        tool_name, args, audit_result, False,
                        'shared_target_resolution_failed',
                    )
                    return None, "Unable to resolve the shared server through Native Vault"
                if shared_target is not None:
                    if not isinstance(shared_target, dict):
                        self._audit.log(
                            tool_name, args, audit_result, False,
                            'shared_target_resolution_failed',
                        )
                        return None, "Native Vault returned an invalid shared server target"
                    instance = as_shared_row(shared_target)
        if not instance:
            self._audit.log(
                tool_name, args, audit_result, False, 'instance_not_found',
            )
            return None, self.not_found_text(instance_id)
        return instance, None

    def _team_guard(self, instance: Dict) -> Optional[TeamGuard]:
        """The guard agents run under on *instance*: None unless a team shares it."""
        if not self._apply_team_rules:
            return None
        mcp = getattr(self._config_manager.get(), 'mcp', None)
        return guard_for_target_from(
            instance, self._guard,
            pattern_timeout_ms=getattr(mcp, 'team_pattern_timeout_ms', None),
        )

    async def _agent_team_guard(
        self, tool_name: str, args: Dict[str, Any], instance: Dict,
    ):
        """``(guard, None)``: the team guard an agent runs under on *instance*.

        The guard is None where the local rules apply. A server of the
        user's own that connects with a key from a team's vault runs under
        that team's rules. ``(None, message)`` once audited when that key
        could not be checked: a team's key is never taken for a personal one.
        """
        if not self._apply_team_rules:
            return None, None
        try:
            rules_row = await self._credential_rules_row(instance)
        except Exception as exc:  # noqa: BLE001 — refuse rather than guess the key
            if refusal := self._update_refusal(exc):
                self._audit.log(tool_name, args, '', False, refusal[0])
                return None, f"Error: {refusal[1]}"
            logger.warning(
                "Could not check the vault key of %s (%s)",
                instance.get('id') or instance.get('name'), type(exc).__name__,
            )
            self._audit.log(tool_name, args, '', False, CREDENTIAL_CHECK_FAILED_REASON)
            return None, CREDENTIAL_CHECK_FAILED
        return self._team_guard(rules_row if rules_row is not None else instance), None

    @staticmethod
    def _vault_update_message(error: ClientUpdateRequiredError) -> str:
        return format_update_required_message(error, client_kind=get_client_identity().kind)

    def _update_refusal(self, exc: BaseException) -> Optional[tuple[str, str]]:
        """``(audit reason, sentence)`` when an update of Servonaut is what helps; else None."""
        if update := find_client_update_required(exc):
            return 'client_update_required', self._vault_update_message(update)
        if newer := find_app_update(exc):
            return _VAULT_NEEDS_UPDATE_REASON, vault_failure_reason(newer)
        return None

    async def _credential_rules_row(self, instance: Dict) -> Optional[Dict]:
        """The team row whose rules apply to *instance*, an own server reached
        with a team's vault key; None for any other server.

        The answer is remembered a while (see ``CredentialRulesMemo``). An
        own server without such a key that is marked to connect with a team's
        key instead (see :meth:`_with_team_key`) runs under that team's rules.

        Raises:
            Exception: the key or the team could not be checked.
        """
        team_service = self._team_service or getattr(self._vault_runtime, 'teams', None)

        async def team_row(slug: str) -> Dict:
            shared = await self._shared_server_rows()
            if slug not in self._shared_teams_read:
                # The team's servers were not read (a failed listing): read
                # them again, so a failure refuses rather than lose the
                # override the team may give this server.
                shared = None
            return await credential_rules_row(instance, slug, team_service, shared)

        row = await self._credential_memo.rules_row(instance, self._vault_runtime, team_row)
        fallback = team_key_target(instance)
        if row is not None or fallback is None:
            return row
        slug = str(fallback.get('team_slug') or '')
        key = (*_own_row_key(instance), slug)
        now = time.monotonic()
        hit = self._team_key_rules_memo.get(key)
        if hit is not None and hit[0] > now:
            return dict(hit[1])
        rules_row = dict(await team_row(slug))
        self._team_key_rules_memo[key] = (now + _SHARED_SERVERS_MEMO_TTL_SECONDS, rules_row)
        return dict(rules_row)

    async def _provider_target(
        self, provider: str, reference: str, account: str,
    ) -> Optional[ProviderTarget]:
        """The account a lifecycle call on *reference* acts in.

        None when no registry is bound: the call goes to the provider's
        single service with *reference* unchanged.

        Raises:
            UnknownAccountError: *account* or the reference's qualifier names
                no account of *provider*.
            AmbiguousInstanceError: The reference names several servers.
            TargetNotFoundError: Several accounts, none of which lists it.
        """
        if self._accounts is None:
            self._names_account(provider, account)
            return None
        return await resolve_provider_target(
            self._accounts, provider, reference, account,
        )

    def _target_not_found(
        self, tool_name: str, args: Dict[str, Any], exc: TargetNotFoundError,
    ) -> str:
        """Audit row + error for a server no account of the provider lists."""
        self._audit.log(tool_name, args, '', False, 'instance_not_found')
        example = exc.labels[-1] if exc.labels else '<account>'
        return (
            f"Error: {exc} Pass account=<label> to act in one account, "
            f"or name it '{example}/{exc.reference}'."
        )

    def _target_args(
        self, provider: str, args: Dict[str, Any], account: str,
        target: Optional[ProviderTarget],
    ) -> Dict[str, Any]:
        """Audit args naming the account a lifecycle call acts in.

        Recorded when an account was asked for or the provider has several;
        single-account rows keep the shape they always had.
        """
        if target is not None and (account or self._accounts.is_multi(provider)):
            args['account'] = target.account.label
        return args

    def _listing_provider(self, account: str) -> str:
        """The provider whose servers ``list_instances(account=...)`` shows.

        ``"custom"`` selects the custom servers.

        Raises:
            UnknownAccountError: No account has that label, or (an
                :class:`AccountUnavailableError`) it cannot connect.
        """
        label = account.strip()
        if label.lower() == CUSTOM_QUALIFIER:
            return CUSTOM_QUALIFIER
        if self._accounts is None:
            for provider in ('aws', 'ovh', 'hetzner'):
                try:
                    if not self._names_account(provider, label):
                        return provider
                except UnknownAccountError:
                    continue
            raise unknown_account_error(None, label)
        ref = self._accounts.find_account(label, include_unavailable=True)
        if ref is None:
            raise unknown_account_error(self._accounts, label)
        return usable_account(self._accounts, ref).provider

    async def _account_rows(self, account: str) -> List[Dict]:
        """The servers of one account (``"custom"``: the custom servers).

        Only that account's provider is read.

        Raises:
            UnknownAccountError: No account has that label.
        """
        provider = self._listing_provider(account)
        rows = await self._directory.rows_or_cache(provider)
        if provider == CUSTOM_QUALIFIER or self._accounts is None:
            return rows
        key = account.strip().lower()
        return [row for row in rows if row_account_key(row) == key]

    def _without_hidden(self, rows: List[Dict], region: str, state: str) -> List[Dict]:
        """*rows* without the hand-added servers the user hid.

        Only a server this listing shows, with *region* and *state* applied,
        can stand in for a hidden one.
        """
        shown = [
            row for row in rows
            if (not region or row.get('region') == region)
            and (not state or row.get('state') == state)
        ]
        section = self._config_manager.get().connectors
        return drop_hidden(rows, hidden_custom_ids(shown, section))

    async def list_instances(
        self, region: str = "", state: str = "", account: str = "",
    ) -> str:
        """List all managed instances (every provider account + custom servers)."""
        args = self._with_account({'region': region, 'state': state}, account)
        allowed, reason = self._guard.check_tool('list_instances')
        if not allowed:
            self._audit.log('list_instances', args, '', False, reason)
            return f"Blocked: {reason}"

        only_provider = None
        if account:
            try:
                only_provider = self._listing_provider(account)
                instances = await self._account_rows(account)
            except UnknownAccountError as exc:
                return self._account_refused('list_instances', args, exc)
        else:
            # A team's shared server that is also one of the user's own is
            # listed once, as the user's own server.
            instances = fold_shared_rows(self._without_hidden(
                await self._directory.all_instances() + await self._shared_server_rows(),
                region, state,
            ))
        listed = instances  # before the filters below hide rows
        if region:
            instances = [i for i in instances if i.get('region') == region]
        if state:
            instances = [i for i in instances if i.get('state') == state]

        result = self._format_instances(instances) + self._agent_levels(instances)
        if not account and self._shared_memo is not None:
            problems = self._shared_memo[1].update_problems
            if problems:
                result += "\n\nSome team servers could not be listed: " + "; ".join(
                    terminal_safe(problem) for problem in problems
                )
        result += self._inventory_warnings(listed, account, only_provider)
        self._audit.log('list_instances', args, result, True)
        return MCPDisplayText(result)

    def _inventory_warnings(
        self, listed: List[Dict], account: str = "", only_provider: Optional[str] = None,
    ) -> str:
        """A paragraph per provider whose last listing failed, '' when none did.

        *listed* are the rows being answered from; they tell saved servers
        apart from none at all. *account* and *only_provider* narrow the
        answer to the account asked for.
        """
        result = ""
        for provider, service in self._provider_inventories().items():
            label = title_for(provider)
            if only_provider is not None and provider != only_provider:
                continue
            fetch_error, partial = _fetch_status(service, account)
            if partial and fetch_error:
                # Only the named sources are stale; the other rows are fresh.
                result += (
                    f"\n\nWarning: the {label} inventory was only partly refreshed. "
                    f"{fetch_error}"
                )
            elif isinstance(fetch_error, str) and fetch_error:
                saved = (
                    f"{label} rows come from the last successful fetch."
                    if _has_rows_of(listed, provider)
                    else f"nothing is saved to show for {label}."
                )
                result += (
                    f"\n\nWarning: the {label} inventory could not be refreshed "
                    f"({fetch_error}); {saved}"
                )
        return result

    def _cached_own_rows(self) -> List[Dict]:
        """Every provider's saved servers, without any API call."""
        return [
            row for provider in self._provider_inventories()
            for row in self._directory.cached_provider_rows(provider)
        ]

    def not_found_text(self, reference: str) -> str:
        """The answer for a server no lookup knows.

        It names each provider that could not be read: the server may be one
        of theirs, so "not found" alone could be wrong.
        """
        account, slash, _name = reference.partition("/")
        only_provider = None
        try:
            only_provider = self._listing_provider(account) if slash else None
        except UnknownAccountError:  # a name with a slash in it
            pass
        return f"Instance not found: {reference}" + self._inventory_warnings(
            self._cached_own_rows(), account if only_provider else "", only_provider,
        )

    def _team_copy_warning(self, instance: Dict) -> str:
        """:meth:`_inventory_warnings` when *instance* is still a team's copy.

        The user's own row of that server may belong to a provider that could
        not be read, so "nothing stored" is only known for the team's copy.
        """
        if instance.get('is_shared') is not True:
            return ""
        return self._inventory_warnings(self._cached_own_rows())

    def _unchecked_opt_out(self, config: Any, shared: Sequence[Dict]) -> str:
        """Why a team's server may be opted out without anyone seeing it, '' when none can be.

        A memory opt-out can be filed under the user's own name for a server.
        For a team's copy that name comes from the user's own row, which is
        missing while its provider cannot be read. Only an opt-out that fits
        no known server can be such a one. *shared* are the teams' servers.
        """
        own = [*self._directory.custom_rows(), *self._cached_own_rows()]
        known = {str(row.get(key)) for row in (*own, *shared) for key in ('id', 'instance_id', 'name')}
        memory = config.memory
        if all(key in known or not memory.is_module_disabled_for(key) for key in memory.per_server_overrides):
            return ""
        warnings = self._inventory_warnings(own).strip()
        return warnings and (
            f"A memory opt-out fits no server that could be read, so it may belong to this one. {warnings}"
        )

    async def _refuse_unchecked_opt_out(
        self, tool_name: str, args: Dict[str, Any], config: Any, instance: Dict,
    ) -> Optional[str]:
        """The refusal for a team's copy whose opt-out cannot be checked, else ``None``."""
        if instance.get('is_shared') is not True:
            return None
        reason = self._unchecked_opt_out(config, [instance, *await self._shared_server_rows()])
        if not reason:
            return None
        payload = json.dumps({"error": {"code": "opt_out_unchecked", "message": reason}})
        self._audit.log(tool_name, args, payload, False, 'opt_out_unchecked')
        return payload

    async def _with_unchecked_marks(
        self, entries: List[Dict[str, Any]], config: Any,
    ) -> List[Dict[str, Any]]:
        """*entries*, those of team copies the memory tools refuse now marked with the reason.

        Memory this computer collected about a team's copy is filed under the
        copy's id, so such an entry is marked like one only the team has.
        """
        shared = await self._shared_server_rows() if config.memory.per_server_overrides else []
        if not entries or not shared:
            return entries
        own = await self._directory.all_instances()
        copies = {str(row.get('id')) for row in shared if own_server_for(row, own) is None}
        reason = self._unchecked_opt_out(config, shared)
        if not reason:
            return entries
        return [
            {**entry, 'opt_out_unchecked': reason} if entry.get('instance_id') in copies else entry
            for entry in entries
        ]

    async def run_command(
        self, instance_id: str, command: str, transport: str = "auto",
    ) -> str:
        """Run a command on a managed instance.

        ``transport`` (additive, default ``auto``):
          - ``ssh``  — SSH only (the classic path).
          - ``ssm``  — AWS Systems Manager only (rides the agent's OUTBOUND
            channel; works when sshd refuses inbound, e.g. under heavy load).
          - ``auto`` — try SSH; if the SSH *connection* fails (refused /
            timed out / unreachable) and the instance is AWS + SSM-managed,
            fall back to SSM. The result is annotated with which channel won.
        """
        return await self._run_command(instance_id, command, transport)

    async def _run_command(
        self, instance_id: str, command: str, transport: str = "auto",
        *, requested_as: str = "",
    ) -> str:
        """:meth:`run_command`; *requested_as* names a command the caller built.

        A tool that runs a command it composed (``get_logs``) passes what
        was asked for in plain words, so a team refusal names that instead
        of the internal command.
        """
        args = {
            'instance_id': instance_id, 'command': command, 'transport': transport,
        }
        if requested_as:
            # Names the tool that composed the command, as relay rows do.
            args['requested_as'] = requested_as
        allowed, reason = self._guard.check_tool('run_command')
        if not allowed:
            self._audit.log('run_command', args, '', False, reason)
            return f"Blocked: {reason}"

        cmd_allowed, cmd_reason = self._guard.check_command(command)
        if not cmd_allowed:
            self._audit.log('run_command', args, '', False, cmd_reason)
            return f"Blocked: {cmd_reason}"

        instance, team_guard, error = await self._lookup_target(
            'run_command', args, instance_id, requested_as=requested_as,
        )
        if error is not None:
            return error
        # Rendered by the guard that accepted it: on a team's shared server
        # that can be the team's standard level under a local dangerous one.
        guard = team_guard.guard if team_guard is not None else self._guard
        command = guard.command_for_execution(command)

        transport = (transport or "auto").strip().lower()
        if transport not in ("auto", "ssh", "ssm"):
            self._audit.log('run_command', args, '', False, 'bad_transport')
            return f"Error: transport must be 'auto', 'ssh', or 'ssm'; got {transport!r}."

        is_aws = is_aws_row(instance)

        # --- SSM-only transport ----------------------------------------
        if transport == "ssm":
            if not is_aws:
                self._audit.log('run_command', args, '', False, 'ssm_non_aws')
                return "Error: transport='ssm' is AWS-only (Systems Manager)."
            return await self._run_command_via_ssm(instance, command, args)

        # --- SSH (ssh / auto) ------------------------------------------
        ssh_meta: Dict[str, Any] = {
            'transport_used': 'ssh',
            'target': _target_audit_info(instance),
        }
        (
            output,
            conn_failed,
            timed_out,
            failure_reason,
            key_source,
        ) = await self._run_command_via_ssh(instance, command, audit_meta=ssh_meta)
        # Audit extra only when the vault key was used — local-key rows keep
        # their existing shape (no churn for the common case).
        key_extras: Dict[str, Any] = {'key_source': key_source} if key_source else {}
        run_extras: Dict[str, Any] = {**ssh_meta, **key_extras}

        # A command timeout means the host WAS reachable — the command simply
        # ran past the budget. Surface the message and stop; no SSM fallback.
        if timed_out:
            self._audit.log(
                'run_command', args, '', False, 'command_timeout', **run_extras,
            )
            return output  # already contains the human-readable timeout message

        if failure_reason:
            self._audit.log(
                'run_command', args, '', False, failure_reason, **run_extras,
            )
            return output

        if not conn_failed:
            result = f"{output}\n[transport_used: ssh]"
            self._audit.log('run_command', args, result, True, **run_extras)
            return result

        # SSH connection failed (host not reachable / sshd refused). For a
        # connection failure, output holds the end of ssh's own log.
        reported = _ssh_reported(output)
        if transport == "ssh":
            msg = (
                "Error: SSH connection failed (host not reachable / sshd "
                "refused). If the instance is AWS + SSM-managed, retry with "
                "transport='ssm'." + reported
            )
            self._audit.log(
                'run_command', args, '', False, 'ssh_conn_failed', **run_extras,
            )
            return msg

        # A team's key on the user's own AWS server: SSM with the user's own
        # AWS credentials stays the fallback, as without the team's key.
        if (
            key_source and key_source.startswith('vault_')
            and not (is_aws and team_key_target(instance) is not None)
        ):
            msg = (
                "Error: Native Vault SSH connection failed (host not reachable "
                "/ sshd refused). Verify the shared-server endpoint and host "
                "pins before retrying." + reported
            )
            self._audit.log(
                'run_command', args, '', False,
                'native_vault_ssh_conn_failed', **run_extras,
            )
            return msg

        # transport == auto → fall back to SSM when possible.
        if not is_aws:
            self._audit.log(
                'run_command', args, '', False, 'ssh_conn_failed_non_aws',
                **run_extras,
            )
            return (
                "Error: SSH connection failed and SSM fallback is AWS-only "
                "(non-AWS instance)." + reported
            )
        return await self._run_command_via_ssm(
            instance, command, args, ssh_fell_back=True,
        )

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

    @staticmethod
    def _ssh_failure_tail(output: Any) -> Optional[str]:
        """ssh's own last lines when ssh itself failed, else None.

        The connection-failure test above reads stderr, which a remote
        command shares; only ssh's exit status and private log prove that
        ssh failed, and only its own line shapes are quoted.
        """
        diagnostics = ssh_diagnostics(output)
        if ssh_connection_failure(ssh_returncode(output), output[0], diagnostics) is None:
            return None
        return "\n".join(ssh_diagnostics_tail(diagnostics)) or None

    def _is_ssh_connection_failure(self, stderr_text: str) -> bool:
        """True if stderr looks like a CONNECTION-level SSH failure.

        Distinguishes "sshd unreachable" (worth an SSM fallback) from a
        command that ran but exited non-zero, or an auth/config error (which
        SSM can't fix and shouldn't mask).
        """
        low = stderr_text.lower()
        signatures = (
            "connection refused", "connection timed out", "operation timed out",
            "connection reset", "connection closed", "no route to host",
            "network is unreachable", "could not resolve hostname",
            "connect to host", "timed out waiting",
        )
        return any(sig in low for sig in signatures)

    def _is_ssh_authentication_failure(self, stderr_text: str) -> bool:
        """Return whether stderr shows that SSH could not authenticate.

        Authentication failures are distinct from both an unreachable host
        and a remote command that exits non-zero. In particular, an encrypted
        local key cannot be used by a headless MCP server unless the client's
        SSH-agent socket is forwarded.
        """
        low = stderr_text.lower()
        signatures = (
            "permission denied (publickey",
            "permission denied, please try again",
            "no more authentication methods to try",
            "sign_and_send_pubkey: signing failed",
            "incorrect passphrase supplied to decrypt private key",
        )
        return any(signature in low for signature in signatures)

    async def _run_ssh_with_agent_fallback(
        self,
        conn: Dict[str, Any],
        command: str,
        timeout: int,
    ) -> tuple[SSHOutput, bool]:
        """Run SSH once, then retry agent-only after a proven auth failure.

        A configured identity file makes ``SSHService`` add
        ``IdentitiesOnly=yes``. That is normally desirable, but it also stops
        a forwarded agent from offering a different valid identity when the
        configured file is unavailable, stale, or cannot be unlocked in a
        headless client. Authentication failure happens before the remote
        command starts, so this single retry cannot execute it twice.

        Returns:
            ``(output, used_agent_fallback)``; ``output`` unpacks as
            ``(stdout, stderr)`` and carries ``returncode`` and ssh's own
            ``diagnostics``.
        """

        def _build(key_path: Optional[str]) -> List[str]:
            return self._ssh_service.build_ssh_command(
                host=conn['host'], username=conn['username'], key_path=key_path,
                proxy_args=conn['proxy_args'], remote_command=command,
                port=conn.get('port'),
                # Nobody can answer a prompt here.
                extra_options=["BatchMode=yes", *(conn.get('extra_options') or [])],
                identity_agent=conn.get('identity_agent'),
                identity_file=conn.get('identity_file'),
                certificate_file=conn.get('certificate_path'),
                known_hosts_file=conn.get('known_hosts_path'),
            )

        output = await run_ssh_subprocess(
            _build(conn.get('key_path')), timeout=timeout,
        )
        _stdout, stderr = output
        stderr_text = stderr.decode('utf-8', errors='replace') if stderr else ""
        should_retry = bool(
            conn.get('key_path')
            and os.environ.get("SSH_AUTH_SOCK")
            and self._is_ssh_authentication_failure(stderr_text)
        )
        if not should_retry:
            return output, False
        return await run_ssh_subprocess(_build(None), timeout=timeout), True

    def _host_key_refusal(
        self, instance: Dict, conn: Dict, output: Any,
    ) -> Optional[HostKeyProblem]:
        """The host-key refusal behind a failed ssh run, if that is what it was."""
        stdout, _stderr = output
        return detect_host_key_problem(
            ssh_diagnostics(output), ssh_returncode(output),
            self._host_key_target(instance, conn), self._host_key_policy(),
            stdout=stdout,
        )

    async def _run_command_via_ssh(
        self, instance: Dict, command: str,
        audit_meta: Optional[Dict[str, Any]] = None,
    ):
        """Run via SSH and classify transport, timeout, and auth failures.

        Four distinct outcomes (``key_source`` is ``'bw_personal'`` when the
        key came from a Bitwarden ref, else ``None`` — carried so the caller
        can tag its audit row):
          - Success:          ``(output, False, False, None, key_source)``
          - Command timeout:  ``(message, False, True, None, key_source)``
          - Connection error: ``(tail, True, False, None, key_source)``, where
            *tail* is the end of ssh's own log (None when it logged nothing)
          - Other SSH error:  ``(message, False, False, reason, key_source)``
        """
        try:
            conn, cleanup = await self._resolve_connection_with_vault(instance)
        except Exception as exc:
            if refusal := self._update_refusal(exc):
                return (f"Error: {refusal[1]}", False, False, refusal[0], None)
            raise
        if audit_meta is not None:
            audit_meta['target'] = _target_audit_info(instance, conn)
        key_source = conn.get('key_source')
        # Everything after the vault key hits disk runs INSIDE the try so the
        # finally deletes the temp key even when the command builder or a
        # config read raises (matches transfer_file's pattern).
        timeout = 0
        try:
            timeout = self._config_manager.get().mcp.command_timeout_seconds
            output, used_agent_fallback = (
                await self._run_ssh_with_agent_fallback(conn, command, timeout)
            )
            stdout, stderr = output
            rc = ssh_returncode(output)
            if audit_meta is not None and isinstance(rc, int):
                audit_meta['exit_code'] = rc
            if used_agent_fallback:
                key_source = 'ssh_agent'
        except asyncio.TimeoutError:
            # The SSH connection itself was alive (keepalives kept it open);
            # the *command* simply ran longer than the allowed budget.
            # Surface a clear message and do NOT signal a connection failure —
            # the caller must not trigger SSM fallback for a timeout.
            msg = (
                f"command timed out after {timeout}s "
                f"(host reachable; raise mcp.command_timeout_seconds for long ops)"
            )
            return (msg, False, True, None, key_source)
        except SSHOptionRefused as e:
            return (f"Error: {e}", False, False, 'team_option_refused', key_source)
        except Exception as e:  # noqa: BLE001
            fault = tool_failure(e, 'run_command')
            return (f"Error: {fault.text}", False, False, f'ssh_error: {fault.detail}', key_source)
        finally:
            # Per-call vault-key lifecycle: the MCP server is long-running,
            # so the temp key must not outlive this subprocess.
            if cleanup is not None:
                await cleanup()

        stderr_text = stderr.decode('utf-8', errors='replace') if stderr else ""
        # Reported on its own: no SSM fallback may mask a refused host key.
        host_key_problem = self._host_key_refusal(instance, conn, output)
        if host_key_problem is not None:
            return (
                f"Error: {host_key_problem.agent_message}", False, False,
                host_key_problem.reason_code, key_source,
            )
        if self._is_ssh_authentication_failure(stderr_text):
            hint = self._bw_auth_hint(
                conn, ssh_failed=ssh_returncode(output) == _SSH_OWN_FAILURE_EXIT_CODE,
            )
            message = (
                f"Error: SSH authentication failed. {hint}" if hint else
                "Error: SSH authentication failed. "
                + (
                    "The configured key and forwarded SSH agent were both tried. "
                    if key_source == 'ssh_agent'
                    else "Forward SSH_AUTH_SOCK so the MCP server can use an "
                         "unlocked agent identity. "
                )
                + "Verify the configured username and key."
            )
            return (message, False, False, 'ssh_auth_failed', key_source)

        # Empty stdout + a connection signature in stderr → sshd unreachable.
        if not stdout and self._is_ssh_connection_failure(stderr_text):
            return (self._ssh_failure_tail(output), True, False, None, key_source)

        output = stdout.decode('utf-8', errors='replace')
        lines = output.split('\n')
        if len(lines) > self._max_lines:
            output = '\n'.join(lines[:self._max_lines]) + f'\n... (truncated, {len(lines)} total lines)'
        if stderr_text:
            output += f"\nSTDERR:\n{stderr_text}"
        return (output, False, False, None, key_source)

    async def _run_command_via_ssm(
        self, instance: Dict, command: str, args: Dict, ssh_fell_back: bool = False,
    ) -> str:
        """Run via AWS SSM. Returns formatted output (already audited)."""
        from servonaut.services.ssm_service import SSMService
        prefix = "[SSH unreachable — fell back to SSM]\n" if ssh_fell_back else ""
        region = instance.get('region') or ''
        aws_id = instance.get('id', '')
        ssm_extras: Dict[str, Any] = {
            'transport_used': 'ssm',
            'target': _target_audit_info(instance),
        }
        if ssh_fell_back:
            ssm_extras['ssh_fell_back'] = True
        try:
            # Systems Manager runs in the account the instance belongs to.
            ssm = SSMService(self._aws_context_for(instance))
            res = await ssm.run_command(
                aws_id, command, region=region, timeout=60,
            )
        except Exception as e:  # noqa: BLE001
            fault = tool_failure(e, 'run_command')
            self._audit.log('run_command', args, '', False, f"ssm_error: {fault.detail}", **ssm_extras)
            return f"{prefix}Error (SSM): {fault.text}"

        if res.get("command_id"):
            ssm_extras['ssm_command_id'] = res["command_id"]
        if isinstance(res.get("exit_code"), int):
            ssm_extras['exit_code'] = res["exit_code"]

        if not res.get("ok"):
            err = res.get("error") or f"status {res.get('status', '?')}"
            out = f"{prefix}Error (SSM): {err}"
            if res.get("stderr"):
                out += f"\nSTDERR:\n{res['stderr']}"
            self._audit.log('run_command', args, '', False, f"ssm: {err}", **ssm_extras)
            return out

        output = res.get("stdout", "")
        lines = output.split('\n')
        if len(lines) > self._max_lines:
            output = '\n'.join(lines[:self._max_lines]) + f'\n... (truncated, {len(lines)} total lines)'
        if res.get("stderr"):
            output += f"\nSTDERR:\n{res['stderr']}"
        result = f"{prefix}{output}\n[transport_used: ssm]"
        self._audit.log('run_command', args, result, True, **ssm_extras)
        return result

    async def get_logs(self, instance_id: str, log_path: str = "/var/log/syslog", lines: int = 100) -> str:
        """Get log content from remote instance."""
        try:
            count = int(lines)
        except (TypeError, ValueError):
            count = 0
        if not 1 <= count <= 10000:
            message = "validation: lines must be an integer (1-10000)"
            self._audit.log(
                'get_logs',
                {'instance_id': instance_id, 'log_path': log_path, 'lines': lines},
                '', False, message,
            )
            return message
        path_problem = log_path_problem(log_path)
        if path_problem:
            message = f"validation: {path_problem}"
            self._audit.log(
                'get_logs',
                {'instance_id': instance_id, 'log_path': log_path, 'lines': lines},
                '', False, message,
            )
            return message
        return await self._run_command(
            instance_id, f"tail -n {count} -- {shell_quote(log_path)}",
            requested_as="reading logs",
        )

    async def check_status(self, instance_id: str) -> str:
        """Get instance status (state, IPs, type, region)."""
        allowed, reason = self._guard.check_tool('check_status')
        if not allowed:
            self._audit.log('check_status', {'instance_id': instance_id}, '', False, reason)
            return f"Blocked: {reason}"

        instance, error = await self._lookup_instance(
            'check_status', {'instance_id': instance_id}, instance_id,
        )
        if error is not None:
            return error

        lines = [
            f"Instance:   {instance.get('id', '')}",
            f"Name:       {instance.get('name', '')}",
            f"State:      {instance.get('state', '')}",
            f"Type:       {instance.get('type', '')}",
            f"Region:     {instance.get('region', '')}",
            f"Public IP:  {instance.get('public_ip') or '-'}",
            f"Private IP: {instance.get('private_ip') or '-'}",
            f"Key Name:   {instance.get('key_name') or '-'}",
        ]
        hostname = ssh_hints(instance).hostname
        if hostname:
            lines.append(f"Hostname:   {hostname}")
        result = '\n'.join(lines)
        self._audit.log('check_status', {'instance_id': instance_id}, result, True)
        return MCPDisplayText(result)

    async def get_server_info(self, instance_id: str) -> str:
        """Get detailed server info (hostname, uptime, disk, memory)."""
        args = {'instance_id': instance_id}
        allowed, reason = self._guard.check_tool('get_server_info')
        if not allowed:
            self._audit.log('get_server_info', args, '', False, reason)
            return f"Blocked: {reason}"

        command = "hostname && uptime && df -h && free -m"
        # Bypass guard check since these are safe info commands, but must bypass
        # the standard-mode allowlist. We call run_command directly but need to
        # temporarily allow compound commands in dangerous-equivalent mode.
        # Instead, execute via SSH directly to avoid double guard checking.
        instance, error = await self._lookup_instance('get_server_info', args, instance_id)
        if error is not None:
            return error

        try:
            conn, cleanup = await self._resolve_connection_with_vault(instance)
        except Exception as exc:
            if refusal := self._update_refusal(exc):
                self._audit.log('get_server_info', args, '', False, refusal[0])
            raise
        key_extras = (
            {'key_source': conn['key_source']} if conn.get('key_source') else {}
        )

        # Command build + config read stay INSIDE the try — an exception there
        # must still trigger the temp-key cleanup in the finally.
        timeout = 0
        try:
            timeout = self._config_manager.get().mcp.command_timeout_seconds
            ssh_output, used_agent_fallback = (
                await self._run_ssh_with_agent_fallback(conn, command, timeout)
            )
            stdout, stderr = ssh_output
            if used_agent_fallback:
                key_extras = {'key_source': 'ssh_agent'}
        except asyncio.TimeoutError:
            # Every early return writes an audit row with a distinct reason
            # code; key_extras carries key_source so vault-key-backed failures
            # stay traceable in mcp_audit.jsonl (mirrors run_command).
            self._audit.log(
                'get_server_info', args, '', False,
                'command_timeout', **key_extras,
            )
            return (
                f"command timed out after {timeout}s "
                f"(host reachable; raise mcp.command_timeout_seconds for long ops)"
            )
        except Exception as e:
            fault = tool_failure(e, 'get_server_info')
            self._audit.log(
                'get_server_info', args, '', False,
                self._ssh_failure_reason(e), **key_extras,
            )
            return f"Error: {fault.text}"
        finally:
            if cleanup is not None:
                await cleanup()

        output = stdout.decode('utf-8', errors='replace')
        stderr_text = stderr.decode('utf-8', errors='replace') if stderr else ""
        host_key_problem = self._host_key_refusal(instance, conn, ssh_output)
        if host_key_problem is not None:
            message = f"Error: {host_key_problem.agent_message}"
            self._audit.log(
                'get_server_info', args, message, False,
                host_key_problem.reason_code, **key_extras,
            )
            return message
        if self._is_ssh_authentication_failure(stderr_text):
            self._audit.log(
                'get_server_info', args, '', False,
                'ssh_auth_failed', **key_extras,
            )
            hint = self._bw_auth_hint(
                conn, ssh_failed=ssh_returncode(ssh_output) == _SSH_OWN_FAILURE_EXIT_CODE,
            )
            if hint:
                return f"Error: SSH authentication failed. {hint}"
            return (
                "Error: SSH authentication failed. Verify the configured "
                "username and key or the forwarded SSH agent identities."
            )
        if stderr:
            output += f"\nSTDERR:\n{stderr_text}"

        rc = ssh_returncode(ssh_output)
        info_extras: Dict[str, Any] = {
            'transport_used': 'ssh',
            'target': _target_audit_info(instance, conn),
            **key_extras,
        }
        if isinstance(rc, int):
            info_extras['exit_code'] = rc
        self._audit.log('get_server_info', args, output, True, **info_extras)
        if rc == 0:
            return MCPDisplayText(output)
        return output

    async def transfer_file(self, instance_id: str, local_path: str, remote_path: str, direction: str = "download") -> str:
        """Transfer file via SCP."""
        args = {
            'instance_id': instance_id, 'local_path': local_path,
            'remote_path': remote_path, 'direction': direction,
        }
        allowed, reason = self._guard.check_tool('transfer_file')
        if not allowed:
            self._audit.log('transfer_file', args, '', False, reason)
            return f"Blocked: {reason}"

        instance, error = await self._lookup_instance('transfer_file', args, instance_id)
        if error is not None:
            return error

        try:
            conn, cleanup = await self._resolve_connection_with_vault(instance)
        except Exception as exc:
            if refusal := self._update_refusal(exc):
                self._audit.log('transfer_file', args, '', False, refusal[0])
            raise
        # Everything after the vault key hits disk runs INSIDE the try so the
        # finally deletes the temp key even when a conn read, the proxy-jump
        # lookup, or the command builder raises (matches
        # _run_command_via_ssh / get_server_info / _exec_ssh).
        try:
            host = conn['host']
            username = conn['username']
            key_path = conn['key_path']
            proxy_args = conn['proxy_args']
            profile = conn['profile']
            port = conn.get('port')
            # Nobody can answer a prompt here.
            extra_options = ["BatchMode=yes", *(conn.get('extra_options') or [])]
            key_extras = (
                {'key_source': conn['key_source']} if conn.get('key_source') else {}
            )

            proxy_jump = self._connection_service.get_proxy_jump_string(profile) if profile else None

            def _build_scp(candidate_key_path: Optional[str]) -> List[str]:
                if direction == "upload":
                    return self._scp_service.build_upload_command(
                        local_path=local_path, remote_path=remote_path,
                        host=host, username=username, key_path=candidate_key_path,
                        proxy_jump=proxy_jump, proxy_args=proxy_args or None,
                        port=port, extra_options=extra_options,
                        identity_agent=conn.get('identity_agent'),
                        identity_file=conn.get('identity_file'),
                        certificate_file=conn.get('certificate_path'),
                        known_hosts_file=conn.get('known_hosts_path'),
                    )
                return self._scp_service.build_download_command(
                    remote_path=remote_path, local_path=local_path,
                    host=host, username=username, key_path=candidate_key_path,
                    proxy_jump=proxy_jump, proxy_args=proxy_args or None,
                    port=port, extra_options=extra_options,
                    identity_agent=conn.get('identity_agent'),
                    identity_file=conn.get('identity_file'),
                    certificate_file=conn.get('certificate_path'),
                    known_hosts_file=conn.get('known_hosts_path'),
                )

            scp_cmd = _build_scp(key_path)
            returncode, stdout, stderr = await self._scp_service.execute_transfer(
                scp_cmd
            )
            if (
                returncode != 0
                and key_path
                and os.environ.get("SSH_AUTH_SOCK")
                and self._is_ssh_authentication_failure(stderr)
            ):
                returncode, stdout, stderr = await self._scp_service.execute_transfer(
                    _build_scp(None)
                )
                key_extras = {'key_source': 'ssh_agent'}
        except SSHOptionRefused as exc:
            self._audit.log('transfer_file', args, '', False, 'team_option_refused')
            return f"Error: {exc}"
        except ValueError as exc:
            # The remote path cannot be sent safely by this scp client.
            self._audit.log('transfer_file', args, '', False, f"validation: {exc}")
            return f"Error: {exc}"
        finally:
            if cleanup is not None:
                await cleanup()

        if returncode == 0:
            result = f"Transfer successful: {direction} complete"
            if stdout:
                result += f"\n{stdout}"
        else:
            result = f"Transfer failed (exit {returncode})"
            # scp has no private log: its stderr is checked, and legacy scp
            # (before OpenSSH 9, or -O) exits 1 rather than 255.
            host_key_problem = detect_host_key_problem(
                stderr, returncode, self._host_key_target(instance, conn),
                self._host_key_policy(), stdout=stdout, exit_codes=SCP_REFUSAL_EXIT_CODES,
            )
            if host_key_problem is not None:
                # In place of OpenSSH's banner, which names local paths.
                result += f"\n{host_key_problem.agent_message}"
            elif stderr:
                result += f"\n{stderr}"
            # scp has no private log: its own failure is its exit code
            # (legacy scp exits 1 rather than 255).
            hint = (
                self._bw_auth_hint(conn, ssh_failed=returncode in SCP_REFUSAL_EXIT_CODES)
                if host_key_problem is None
                and self._is_ssh_authentication_failure(stderr or "")
                else None
            )
            if hint:
                result += f"\n{hint}"

        scp_extras: Dict[str, Any] = {
            'transport_used': 'scp',
            'target': _target_audit_info(instance, conn),
            'exit_code': returncode,
            **key_extras,
        }
        self._audit.log('transfer_file', args, result, returncode == 0, **scp_extras)
        return result

    def _provider_refusal(
        self, tool_name: str, payload: Dict[str, Any], provider: str,
        account: str, default: Any, unavailable, *, any_account: bool = False,
    ) -> Optional[str]:
        """Why *provider* cannot serve this call, already audited, or None.

        Without a registry, or when the config sets up no account of the
        provider, the provider's own service (*default*) must exist; else
        *unavailable()* answers. With accounts configured, a call naming an
        account goes ahead (that account is checked when it is resolved),
        and so does an *any_account* call (one that finds the server's
        account itself, or lists every account) while any account is
        usable. Otherwise the call acts in the primary account, and when
        that cannot be used the registry says why: another account is never
        used in its place. When no account of the provider can connect, a
        hint on fixing its credentials follows where the reason lacks one.
        """
        registry = self._accounts
        if registry is None or not registry.configured_accounts(provider):
            return unavailable() if default is None else None
        if account or (any_account and registry.accounts(provider)):
            return None
        try:
            registry.account(provider, None)
        except UnknownAccountError as exc:
            self._audit.log(tool_name, payload, '', False, f'{provider}_unavailable')
            hint = '' if registry.accounts(provider) else _CREDENTIAL_HINTS.get(provider, '')
            message = str(exc).rstrip('.')
            return f"Error: {message}. {hint}" if hint else f"Error: {message}"
        return None

    def _hetzner_refusal(
        self, tool_name: str, payload: Dict[str, Any], account: str,
        *, any_account: bool = False,
    ) -> Optional[str]:
        return self._provider_refusal(
            tool_name, payload, 'hetzner', account, self._hetzner_service,
            lambda: self._hetzner_unavailable(tool_name, payload),
            any_account=any_account,
        )

    def _ovh_refusal(
        self, tool_name: str, payload: Dict[str, Any], account: str, default: Any,
        *, read: str = "", any_account: bool = False,
    ) -> Optional[str]:
        """:meth:`_provider_refusal` for OVH; *read* names the read service."""
        def unavailable() -> str:
            if read:
                return self._ovh_read_unavailable(tool_name, payload, read)
            return self._ovh_unavailable(tool_name, payload)

        return self._provider_refusal(
            tool_name, payload, 'ovh', account, default, unavailable,
            any_account=any_account,
        )

    def _ovh_read_unavailable(
        self, tool_name: str, args: Dict[str, Any], service_label: str,
    ) -> str:
        """Early return + audit row when an OVH read service isn't wired up."""
        self._audit.log(tool_name, args, '', False, 'ovh_unavailable')
        return (
            f"Error: OVH {service_label} is not available. "
            "Ensure OVH is configured and enabled."
        )

    async def ovh_list_ips(self, account: str = "") -> str:
        """List all IPs on the OVH account with type and routing info."""
        args: Dict[str, Any] = self._with_account({}, account)
        allowed, reason = self._guard.check_tool('ovh_list_ips')
        if not allowed:
            self._audit.log('ovh_list_ips', args, '', False, reason)
            return f"Blocked: {reason}"

        refusal = self._ovh_refusal(
            'ovh_list_ips', args, account, self._ovh_ip_service, read='IP service',
        )
        if refusal:
            return refusal
        try:
            ip_service = self._ovh_part(account, 'ip')
        except UnknownAccountError as e:
            return self._account_refused('ovh_list_ips', args, e)

        try:
            ips = await ip_service.list_ips()
        except Exception as e:
            fault = tool_failure(e, 'ovh_list_ips')
            self._audit.log('ovh_list_ips', args, '', False, f"api_error: {fault.detail}")
            return f"Error fetching OVH IPs: {fault.text}"

        if not ips:
            result = "No IPs found on the OVH account."
            self._audit.log('ovh_list_ips', args, result, True)
            return result

        lines = [f"{'IP':<22} {'Type':<14} {'Routed To':<30} {'Country':<8}"]
        lines.append('-' * 76)
        for ip_info in ips:
            # OVH API can return JSON nulls for any of these fields.
            # ``dict.get(k, '')`` does NOT default when the key is present with
            # value None — it returns None, which then crashes the column
            # formatter below with "unsupported format string passed to
            # NoneType.__format__". Coerce every column to a string explicitly.
            ip = str(ip_info.get('ip') or '')
            ip_type = str(ip_info.get('type') or '')
            routed_to = ip_info.get('routedTo') or {}
            if isinstance(routed_to, dict):
                routed_service = str(routed_to.get('serviceName') or '')
            else:
                routed_service = str(routed_to)
            country = str(ip_info.get('country') or '')
            lines.append(f"{ip:<22} {ip_type:<14} {routed_service:<30} {country:<8}")

        result = '\n'.join(lines)
        self._audit.log('ovh_list_ips', args, result, True)
        return result

    async def ovh_firewall_rules(self, ip: str, account: str = "") -> str:
        """List firewall rules for an OVH IP address."""
        args = self._with_account({'ip': ip}, account)
        allowed, reason = self._guard.check_tool('ovh_firewall_rules')
        if not allowed:
            self._audit.log('ovh_firewall_rules', args, '', False, reason)
            return f"Blocked: {reason}"

        refusal = self._ovh_refusal(
            'ovh_firewall_rules', args, account, self._ovh_ip_service, read='IP service',
        )
        if refusal:
            return refusal
        try:
            ip_service = self._ovh_part(account, 'ip')
        except UnknownAccountError as e:
            return self._account_refused('ovh_firewall_rules', args, e)

        try:
            rules = await ip_service.list_firewall_rules(ip)
        except ValueError as e:
            self._audit.log('ovh_firewall_rules', args, '', False, f"validation: {e}")
            return f"Error: {e}"
        except Exception as e:
            fault = tool_failure(e, 'ovh_firewall_rules')
            self._audit.log('ovh_firewall_rules', args, '', False, f"api_error: {fault.detail}")
            return f"Error fetching firewall rules for {ip}: {fault.text}"

        if not rules:
            result = f"No firewall rules found for IP: {ip}"
            self._audit.log('ovh_firewall_rules', args, result, True)
            return result

        lines = [f"Firewall rules for {ip}:"]
        lines.append(f"  {'Seq':<5} {'Action':<8} {'Protocol':<10} {'Source':<20} {'Port'}")
        lines.append('  ' + '-' * 60)
        for rule in rules:
            seq = rule.get('sequence', '')
            action = rule.get('action', '')
            protocol = rule.get('protocol', '')
            source = rule.get('source', rule.get('sourcePort', ''))
            port = rule.get('destinationPort', rule.get('port', ''))
            lines.append(f"  {str(seq):<5} {action:<8} {protocol:<10} {str(source):<20} {str(port)}")

        result = '\n'.join(lines)
        self._audit.log('ovh_firewall_rules', args, result, True)
        return result

    async def ovh_ssh_keys(self, account: str = "") -> str:
        """List SSH keys on the OVH account."""
        args: Dict[str, Any] = self._with_account({}, account)
        allowed, reason = self._guard.check_tool('ovh_ssh_keys')
        if not allowed:
            self._audit.log('ovh_ssh_keys', args, '', False, reason)
            return f"Blocked: {reason}"

        refusal = self._ovh_refusal(
            'ovh_ssh_keys', args, account, self._ovh_service, read='service',
        )
        if refusal:
            return refusal
        try:
            ovh_service = self._ovh_part(account, 'ovh')
        except UnknownAccountError as e:
            return self._account_refused('ovh_ssh_keys', args, e)

        import asyncio as _asyncio
        try:
            # Client construction sits inside the try: it raises when the
            # python-ovh dependency is missing, which is an API failure too.
            client = ovh_service.client
            key_names = await _asyncio.to_thread(client.get, "/me/sshKey")
        except Exception as e:
            fault = tool_failure(e, 'ovh_ssh_keys')
            self._audit.log('ovh_ssh_keys', args, '', False, f"api_error: {fault.detail}")
            return f"Error fetching OVH SSH keys: {fault.text}"

        if not key_names:
            result = "No SSH keys found on the OVH account."
            self._audit.log('ovh_ssh_keys', args, result, True)
            return result

        lines = [f"OVH SSH Keys ({len(key_names)} total):"]
        for key_name in key_names:
            try:
                key = await _asyncio.to_thread(client.get, f"/me/sshKey/{key_name}")
                default = " [default]" if key.get('default') else ""
                lines.append(f"  {key_name}{default}")
                if key.get('key'):
                    # Show fingerprint-like truncation of the key
                    key_val = key['key']
                    key_parts = key_val.split()
                    if len(key_parts) >= 2:
                        lines.append(f"    type={key_parts[0]}, length={len(key_parts[1])}")
            except Exception:
                lines.append(f"  {key_name} (details unavailable)")

        result = '\n'.join(lines)
        self._audit.log('ovh_ssh_keys', args, result, True)
        return result

    async def ovh_snapshots(self, instance_id: str) -> str:
        """List snapshots for an OVH VPS or Cloud instance."""
        args = {'instance_id': instance_id}
        allowed, reason = self._guard.check_tool('ovh_snapshots')
        if not allowed:
            self._audit.log('ovh_snapshots', args, '', False, reason)
            return f"Blocked: {reason}"

        # The instance's own account serves its snapshots.
        refusal = self._ovh_refusal(
            'ovh_snapshots', args, '', self._ovh_snapshot_service,
            read='snapshot service', any_account=True,
        )
        if refusal:
            return refusal

        instance, error = await self._lookup_instance(
            'ovh_snapshots', args, instance_id,
        )
        if error is not None:
            return error

        # Snapshots belong to the OVH account the instance is in. Any other
        # instance keeps the answer it always had (no project to list).
        snapshot_service = self._ovh_snapshot_service
        if instance.get('is_ovh'):
            try:
                snapshot_service = self._ovh_part_for(instance, 'snapshot')
            except UnknownAccountError as e:
                return self._account_refused('ovh_snapshots', args, e)

        provider_type = instance.get('provider_type', '')
        name = instance.get('id', '') or instance.get('name', '')
        # Public Cloud snapshots are listed per project, not per instance.
        project_id = '' if provider_type == 'vps' else _ovh_cloud_project_id(instance)
        if provider_type != 'vps' and not project_id:
            self._audit.log('ovh_snapshots', args, '', False, 'missing_project_id')
            return f"Error: Cannot determine project_id for instance {instance_id}. Provider type: {provider_type!r}"

        try:
            if provider_type == 'vps':
                snapshots = await snapshot_service.list_vps_snapshots(name)
                label = f"VPS snapshots for {name}"
            else:
                snapshots = await snapshot_service.list_cloud_snapshots(project_id)
                label = f"Cloud snapshots for project {project_id}"
        except ValueError as e:
            self._audit.log('ovh_snapshots', args, '', False, f"validation: {e}")
            return f"Error: {e}"
        except Exception as e:
            fault = tool_failure(e, 'ovh_snapshots')
            self._audit.log('ovh_snapshots', args, '', False, f"api_error: {fault.detail}")
            return f"Error fetching snapshots: {fault.text}"

        if not snapshots:
            result = f"No snapshots found. ({label})"
            self._audit.log('ovh_snapshots', args, result, True)
            return result

        lines = [f"{label} ({len(snapshots)} found):"]
        for snap in snapshots:
            if not isinstance(snap, dict):
                # Defensive: older normalisation could slip a non-dict through.
                lines.append(f"  {snap}")
                continue
            snap_id = snap.get('id') or snap.get('name') or '(no id)'
            snap_name = snap.get('name') or snap.get('description') or ''
            created = snap.get('creationDate') or snap.get('createdAt') or ''
            size = snap.get('size')
            size_str = f", size={size}" if size else ""
            lines.append(f"  {snap_id} - {snap_name} (created={created}{size_str})")

        result = '\n'.join(lines)
        self._audit.log('ovh_snapshots', args, result, True)
        return result

    async def ovh_dns_records(
        self, zone: str, record_type: str = "", account: str = "",
    ) -> str:
        """List DNS records for an OVH zone."""
        args = self._with_account({'zone': zone, 'record_type': record_type}, account)
        allowed, reason = self._guard.check_tool('ovh_dns_records')
        if not allowed:
            self._audit.log('ovh_dns_records', args, '', False, reason)
            return f"Blocked: {reason}"

        refusal = self._ovh_refusal(
            'ovh_dns_records', args, account, self._ovh_dns_service, read='DNS service',
        )
        if refusal:
            return refusal
        try:
            dns_service = self._ovh_part(account, 'dns')
        except UnknownAccountError as e:
            return self._account_refused('ovh_dns_records', args, e)

        try:
            records = await dns_service.list_records(zone, field_type=record_type)
        except ValueError as e:
            self._audit.log('ovh_dns_records', args, '', False, f"validation: {e}")
            return f"Error: {e}"
        except Exception as e:
            fault = tool_failure(e, 'ovh_dns_records')
            self._audit.log('ovh_dns_records', args, '', False, f"api_error: {fault.detail}")
            return f"Error fetching DNS records for zone {zone!r}: {fault.text}"

        if not records:
            filter_note = f" (type={record_type})" if record_type else ""
            result = f"No DNS records found for zone: {zone}{filter_note}"
            self._audit.log('ovh_dns_records', args, result, True)
            return result

        type_note = f" [{record_type}]" if record_type else ""
        lines = [f"DNS records for {zone}{type_note} ({len(records)} found):"]
        lines.append(f"  {'Type':<8} {'Subdomain':<30} {'TTL':<8} Target")
        lines.append('  ' + '-' * 70)
        for rec in records:
            rec_type = rec.get('fieldType', '')
            subdomain = rec.get('subDomain', '@') or '@'
            ttl = rec.get('ttl', '')
            target = rec.get('target', '')
            lines.append(f"  {rec_type:<8} {subdomain:<30} {str(ttl):<8} {target}")

        result = '\n'.join(lines)
        self._audit.log('ovh_dns_records', args, result, True)
        return result

    async def ovh_billing(self, account: str = "") -> str:
        """Get current OVH billing summary (spend, forecast)."""
        args: Dict[str, Any] = self._with_account({}, account)
        allowed, reason = self._guard.check_tool('ovh_billing')
        if not allowed:
            self._audit.log('ovh_billing', args, '', False, reason)
            return f"Blocked: {reason}"

        refusal = self._ovh_refusal(
            'ovh_billing', args, account, self._ovh_billing_service, read='billing service',
        )
        if refusal:
            return refusal
        try:
            billing_service = self._ovh_part(account, 'billing')
        except UnknownAccountError as e:
            return self._account_refused('ovh_billing', args, e)

        try:
            usage = await billing_service.get_current_usage()
        except Exception as e:
            fault = tool_failure(e, 'ovh_billing')
            self._audit.log('ovh_billing', args, '', False, f"api_error: {fault.detail}")
            return f"Error fetching OVH billing data: {fault.text}"

        lines = ["OVH Billing Summary:"]

        current, forecast = usage_figures(usage)
        lines.append(f"  Current spend: {'no data available' if current == 'n/a' else current}")
        lines.append(f"  Forecast: {'no data available' if forecast == 'n/a' else forecast}")

        result = '\n'.join(lines)
        self._audit.log('ovh_billing', args, result, True)
        return result

    async def ovh_invoices(self, limit: int = 5, account: str = "") -> str:
        """List recent OVH invoices."""
        args = self._with_account({'limit': limit}, account)
        allowed, reason = self._guard.check_tool('ovh_invoices')
        if not allowed:
            self._audit.log('ovh_invoices', args, '', False, reason)
            return f"Blocked: {reason}"

        refusal = self._ovh_refusal(
            'ovh_invoices', args, account, self._ovh_billing_service, read='billing service',
        )
        if refusal:
            return refusal
        try:
            billing_service = self._ovh_part(account, 'billing')
        except UnknownAccountError as e:
            return self._account_refused('ovh_invoices', args, e)

        try:
            invoices = await billing_service.get_invoices(limit=limit)
        except Exception as e:
            fault = tool_failure(e, 'ovh_invoices')
            self._audit.log('ovh_invoices', args, '', False, f"api_error: {fault.detail}")
            return f"Error fetching OVH invoices: {fault.text}"

        if not invoices:
            result = "No invoices found on the OVH account."
            self._audit.log('ovh_invoices', args, result, True)
            return result

        lines = [f"Recent OVH Invoices (up to {limit}):"]
        lines.append(f"  {'ID':<20} {'Date':<14} {'Amount':<16} Status")
        lines.append('  ' + '-' * 64)
        for inv in invoices:
            bill_id = inv.get('billId', inv.get('id', ''))
            date = inv.get('date', inv.get('billDate', ''))
            if date and len(date) > 10:
                date = date[:10]
            amount_raw = inv.get('priceWithTax', inv.get('amount', {}))
            if isinstance(amount_raw, dict):
                value = amount_raw.get('value', '')
                currency = amount_raw.get('currencyCode', '')
                amount_str = f"{value} {currency}".strip()
            else:
                amount_str = str(amount_raw)
            status = inv.get('pdfUrl', inv.get('status', ''))
            if status and status.startswith('http'):
                status = 'PDF available'
            lines.append(f"  {bill_id:<20} {date:<14} {amount_str:<16} {status}")

        result = '\n'.join(lines)
        self._audit.log('ovh_invoices', args, result, True)
        return result

    async def whoami(self) -> str:
        """Introspect the CLI's logged-in session without exposing the bearer.

        Returns logged_in flag plus email/plan/base_url/expiry when authenticated.
        The access token itself is never included in the response.
        """
        args: Dict[str, Any] = {}
        auth = self._auth_service
        if auth is None or not getattr(auth, "is_authenticated", False):
            payload: Dict[str, Any] = {"logged_in": False}
            self._audit.log("whoami", args, json.dumps(payload), True)
            return json.dumps(payload)

        token = getattr(auth, "_token", None)
        expires_at = getattr(token, "expires_at", 0.0) if token else 0.0
        email = getattr(token, "email", "") if token else ""
        plan = getattr(auth, "plan", "free")

        from datetime import datetime, timezone
        try:
            expires_iso = datetime.fromtimestamp(
                float(expires_at), tz=timezone.utc
            ).isoformat()
        except (TypeError, ValueError, OSError):
            expires_iso = None
        expires_in = int(float(expires_at) - time.time()) if expires_at else None

        payload = {
            "logged_in": True,
            "email": email,
            "plan": plan,
            "base_url": None,
            "token_expires_at": expires_iso,
            "token_expires_in_seconds": expires_in,
        }
        try:
            payload["base_url"] = self._api_base_url()
        except EndpointOverrideError as exc:
            # Only local state is reported here, so the session details stay
            # useful; the error says why API calls will be refused.
            payload["base_url_error"] = str(exc)
        self._audit.log("whoami", args, json.dumps(payload), True)
        return json.dumps(payload)

    async def api_request(self, method: str, path: str,
                          query: Optional[Dict[str, Any]] = None,
                          body: Any = None,
                          headers: Optional[Dict[str, str]] = None) -> str:
        """Make an authenticated request against the Servonaut REST API.

        Agents invoke backend endpoints through this tool so the OAuth bearer
        never leaves the CLI. Failures are returned as structured errors
        (``{"error": {"code": ..., "message": ...}}``) rather than raised —
        MCP agents handle structured results far better than exceptions.
        """
        method_upper = (method or "").upper()
        allowed, reason = self._guard.check_tool('api_request')
        if not allowed:
            self._audit.log('api_request', {'method': method_upper, 'path': path}, '', False, reason)
            return json.dumps(_error("guard_denied", f"Blocked: {reason}"))

        started = time.monotonic()
        result = await self._api_request_impl(method_upper, path, query, body, headers)
        duration_ms = int((time.monotonic() - started) * 1000)

        status = result.get("status") if isinstance(result, dict) else None
        audit_args = {"method": method_upper, "path": path}
        audit_meta = {"status": status, "duration_ms": duration_ms}
        if "error" in result:
            audit_meta["error_code"] = result["error"].get("code")
        self._audit.log(
            "api_request",
            {**audit_args, **audit_meta},
            "",
            "error" not in result,
        )
        # Only the method+path hits the INFO log — bodies stay out of the
        # default log stream per the token-handling policy.
        logger.info(
            "api_request %s %s -> status=%s (%dms)",
            method_upper, path, status, duration_ms,
        )
        return json.dumps(result)

    async def _api_request_impl(
        self, method: str, path: str,
        query: Optional[Dict[str, Any]],
        body: Any,
        headers: Optional[Dict[str, str]],
    ) -> Dict[str, Any]:
        if method not in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
            return _error("invalid_method", f"Unsupported HTTP method: {method!r}")

        if not isinstance(path, str) or not path.startswith("/"):
            return _error(
                "invalid_path",
                "path must be a relative path starting with '/' (no scheme/host).",
            )

        auth = self._auth_service
        if auth is None or not getattr(auth, "is_authenticated", False):
            return _error("not_logged_in", "Run `servonaut login` first.")

        access_token = getattr(auth, "access_token", None)
        if not access_token:
            return _error("not_logged_in", "Run `servonaut login` first.")

        if not self._record_api_request_or_reject():
            return _error(
                "cli_rate_limited",
                f"api_request is capped at {_API_REQUEST_MAX_PER_WINDOW} calls "
                f"per {int(_API_REQUEST_WINDOW_SECONDS)}s on the CLI side.",
            )

        try:
            import httpx
        except ImportError:
            return _error(
                "httpx_missing",
                "httpx is not installed. Install with `pip install 'servonaut[ai]'`.",
            )

        try:
            base = self._api_base_url()
        except EndpointOverrideError as exc:
            return _error(_INVALID_ENDPOINT, str(exc))
        url = f"{base}{path}"

        from servonaut.services.client_identity import (
            client_request_headers,
            format_update_required_from_response,
            response_is_update_required,
        )

        identity_headers = client_request_headers()
        protected_headers = {k.lower() for k in identity_headers} | {"authorization"}
        safe_headers: Dict[str, str] = {"Accept": "application/json"}
        if isinstance(headers, dict):
            for key, value in headers.items():
                if not isinstance(key, str) or not isinstance(value, str):
                    continue
                lowered = key.lower()
                if lowered in _ALLOWED_REQUEST_HEADERS and lowered not in protected_headers:
                    safe_headers[key] = value
        safe_headers = {
            key: value for key, value in safe_headers.items()
            if key.lower() not in protected_headers
        }
        safe_headers.update(identity_headers)
        safe_headers["Authorization"] = f"Bearer {access_token}"

        request_kwargs: Dict[str, Any] = {
            "params": query or None,
            "headers": safe_headers,
            "timeout": 10.0,
        }
        if body is not None:
            # Some MCP clients serialise a schema-less object argument to a
            # JSON *string* rather than a nested object. Passing that straight
            # to httpx's json= would double-encode it into a quoted string
            # literal, which the server decodes to a scalar (so an expected
            # {"action": ...} body arrives empty). Parse a JSON string back to
            # the object/array it encodes; leave genuine scalar bodies as-is.
            if isinstance(body, str):
                try:
                    decoded = json.loads(body)
                except (ValueError, TypeError):
                    decoded = None
                if isinstance(decoded, (dict, list)):
                    body = decoded
            request_kwargs["json"] = body

        try:
            async with httpx.AsyncClient() as client:
                response = await client.request(method, url, **request_kwargs)
                # One-shot 401 refresh + retry. Skip if the caller is already
                # targeting the OAuth endpoints — avoids pointless loops.
                if (response.status_code == 401
                        and not path.startswith("/api/oauth/")
                        and hasattr(auth, "refresh_token")):
                    if await auth.refresh_token():
                        new_token = getattr(auth, "access_token", None)
                        if new_token:
                            safe_headers["Authorization"] = f"Bearer {new_token}"
                            response = await client.request(method, url, **request_kwargs)
        except httpx.TimeoutException:
            return _error("timeout", "Request exceeded 10 second timeout.")
        except httpx.HTTPError as e:
            return _error("network_error", str(e))

        if response_is_update_required(response):
            return _error(
                "client_update_required",
                format_update_required_from_response(response),
            )

        content = response.content or b""
        if len(content) > _MAX_RESPONSE_BYTES:
            return _error(
                "response_too_large",
                f"Response body is {len(content)} bytes (max {_MAX_RESPONSE_BYTES}).",
            )

        response_headers = _sanitize_response_headers(dict(response.headers))
        content_type = response.headers.get("content-type", "")
        if "application/json" in content_type.lower() and content:
            try:
                parsed_body: Any = response.json()
            except (ValueError, json.JSONDecodeError):
                parsed_body = content.decode("utf-8", errors="replace")
        else:
            parsed_body = content.decode("utf-8", errors="replace") if content else ""

        return {
            "status": response.status_code,
            "headers": response_headers,
            "body": parsed_body,
        }

    def _record_api_request_or_reject(self) -> bool:
        """Track a request in the sliding window. Returns False when over cap."""
        now = time.monotonic()
        cutoff = now - _API_REQUEST_WINDOW_SECONDS
        window = self._api_request_window
        while window and window[0] < cutoff:
            window.popleft()
        if len(window) >= _API_REQUEST_MAX_PER_WINDOW:
            return False
        window.append(now)
        return True

    def _api_base_url(self) -> str:
        """Resolve the API base URL from the same source AuthService uses.

        Raises:
            EndpointOverrideError: ``SERVONAUT_API_URL`` is refused.
        """
        from servonaut.services.auth_service import _api_base
        return _api_base()

    async def relay_status(self) -> str:
        """Report what the backend knows about the current relay connection.

        Thin wrapper over ``GET /api/cli/status`` — unwraps the ``api_request``
        envelope so agents get the backend payload directly (connected flag,
        last heartbeat, client_ids). Errors propagate as the normal
        ``{"error": ...}`` shape.
        """
        wrapped = await self._fetch_relay_status()
        if "error" in wrapped:
            self._audit.log("relay_status", {}, "", False, wrapped["error"].get("code"))
            return json.dumps(wrapped)
        body = wrapped.get("body")
        if not isinstance(body, dict):
            self._audit.log("relay_status", {}, "", False, "unexpected_response")
            return json.dumps(_error(
                "unexpected_response",
                f"Expected JSON object body, got {type(body).__name__}.",
            ))
        self._audit.log("relay_status", {}, "", True)
        return json.dumps(body)

    async def _fetch_relay_status(self) -> Dict[str, Any]:
        """Fetch ``GET /api/cli/status`` for the relay tools.

        This is one fixed, read-only request, so it does not go through the
        ``api_request`` tool and its guard tier: ``relay_status`` is a
        readonly tool, and ``relay_reconnect`` checks its own tier.
        """
        return await self._api_request_impl("GET", "/api/cli/status", None, None, None)

    async def mcp_tool_call(self, name: str,
                            arguments: Optional[Dict[str, Any]] = None) -> str:
        """Invoke a tool on the hosted MCP server at mcp.servonaut.dev.

        Opens one session on the hosted server at ``$SERVONAUT_MCP_URL`` with
        the CLI's OAuth bearer (Streamable HTTP at ``/mcp``, or the event
        stream at ``/mcp/sse`` on a server without it), runs ``initialize``
        and one ``tools/call`` and closes the session again (see
        :mod:`servonaut.mcp.hosted_call`). Returns
        ``{"status": 200, "response": {"result": ...}}``, with the server's
        JSON-RPC ``error`` in place of ``result`` when it refused the call, so
        agents can inspect either without building the envelope themselves.
        A refused session token is refreshed once and the call retried, as in
        ``api_request``.
        """
        audit_args = {"name": name, "has_arguments": bool(arguments)}
        allowed, reason = self._guard.check_tool('mcp_tool_call')
        if not allowed:
            self._audit.log('mcp_tool_call', audit_args, '', False, reason)
            return json.dumps(_error("guard_denied", f"Blocked: {reason}"))

        def refuse(payload: Dict[str, Any]) -> str:
            self._audit.log("mcp_tool_call", audit_args, "", False, payload["error"]["code"])
            return json.dumps(payload)

        auth = self._auth_service
        if auth is None or not getattr(auth, "is_authenticated", False):
            return refuse(_error("not_logged_in", "Run `servonaut login` first."))
        access_token = getattr(auth, "access_token", None)
        if not access_token:
            return refuse(_error("not_logged_in", "Run `servonaut login` first."))

        from servonaut.mcp.hosted_call import HostedCallError, _mcp_base
        try:
            base = _mcp_base()
        except EndpointOverrideError as exc:
            return refuse(_error(_INVALID_ENDPOINT, str(exc)))

        started = time.monotonic()
        try:
            outcome = await self._call_hosted_tool(base, access_token, name, arguments or {})
        except ImportError as exc:
            if (exc.name or "").partition(".")[0] != "mcp":
                raise
            return refuse(_error(
                "mcp_missing",
                "The mcp package is not installed. Install with `pip install 'servonaut[mcp]'`.",
            ))
        except HostedCallError as exc:
            return refuse(_error(exc.code, str(exc)))
        duration_ms = int((time.monotonic() - started) * 1000)

        # "status" is the HTTP status of the answer: always 200 once the
        # server answered, and kept for agents that read it.
        encoded = json.dumps({"status": 200, "response": outcome})
        size = len(encoded.encode("utf-8"))
        if size > _MAX_RESPONSE_BYTES:
            return refuse(_error(
                "response_too_large",
                f"MCP response is {size} bytes (max {_MAX_RESPONSE_BYTES}).",
            ))

        audit_result = {**audit_args, "status": 200, "duration_ms": duration_ms}
        rpc_error = outcome.get("error")
        if isinstance(rpc_error, dict):
            audit_result["rpc_error"] = rpc_error.get("code")
        self._audit.log("mcp_tool_call", audit_result, "", True)
        logger.info(
            "mcp_tool_call %s -> %s (%dms)",
            name, "error" if rpc_error else "result", duration_ms,
        )
        return encoded

    async def _call_hosted_tool(self, base: str, access_token: str, name: str,
                                arguments: Dict[str, Any]) -> Dict[str, Any]:
        """Run one hosted tool call, refreshing a refused session token once.

        The server checks the token before it runs anything, so a refused
        token means no tool ran and the retry cannot repeat a tool call.
        """
        from servonaut.mcp.hosted_call import HostedCallError

        try:
            return await self._call_hosted_tool_in_free_slot(base, access_token, name, arguments)
        except HostedCallError as exc:
            auth = self._auth_service
            if exc.code != "unauthorized" or not hasattr(auth, "refresh_token"):
                raise
            if not await auth.refresh_token():
                raise
            new_token = getattr(auth, "access_token", None)
            if not new_token:
                raise
        return await self._call_hosted_tool_in_free_slot(base, new_token, name, arguments)

    async def _call_hosted_tool_in_free_slot(self, base: str, access_token: str, name: str,
                                             arguments: Dict[str, Any]) -> Dict[str, Any]:
        """Run one hosted tool call, waiting for the slot of this process's last session.

        The hosted server frees a closed event stream's connection slot only
        when it notices the client has gone, about two seconds later, so a
        call made right after the previous one can be refused for the
        connection limit although nothing is open any more. (A Streamable
        HTTP session ends with a DELETE, which frees its slot at once.) That
        refusal is retried until ``mcp.hosted_connect_retry_seconds`` have
        passed since the session closed. Any other refusal (another client
        holds the slots, or the plan has none) is reported at once. Like an
        expired token, the refusal comes on the session's first request,
        before any tool call is sent, so a retry cannot repeat a tool call.
        """
        from servonaut.mcp.hosted_call import HostedCallError, call_hosted_tool

        config = self._config_manager.get().mcp
        timeout = _seconds(
            getattr(config, "hosted_call_timeout_seconds", None),
            MCPConfig.hosted_call_timeout_seconds,
        )
        retry_for = _seconds(
            getattr(config, "hosted_connect_retry_seconds", None),
            MCPConfig.hosted_connect_retry_seconds, allow_zero=True,
        )
        interval = _seconds(
            getattr(config, "hosted_connect_retry_interval_seconds", None),
            MCPConfig.hosted_connect_retry_interval_seconds,
        )
        while True:
            try:
                outcome = await call_hosted_tool(
                    base, access_token, name, arguments, timeout=timeout,
                )
            except HostedCallError as exc:
                if exc.status is None:  # not refused: a session may have held a slot
                    self._hosted_stream_closed_at = time.monotonic()
                closed_at = self._hosted_stream_closed_at
                if (exc.code != "connection_limit" or closed_at is None
                        or time.monotonic() + interval > closed_at + retry_for):
                    raise
                await asyncio.sleep(interval)
                continue
            self._hosted_stream_closed_at = time.monotonic()
            return outcome

    async def relay_reconnect(self, force: bool = False) -> str:
        """Heal a stale relay connection.

        Flow:
        * ask the backend via ``GET /api/cli/status`` whether it still sees the
          listener. If it does, no-op (``action="none"``) — agents should not
          churn a healthy connection;
        * otherwise send SIGTERM to the recorded listener PID (if any), wait
          up to 3 s for it to exit, then start a fresh background process.

        Set ``force=True`` to skip the backend health-check and always restart.
        The OAuth bearer still stays on the CLI: the backend status is fetched
        through the existing ``api_request`` tool envelope.
        """
        args = {"force": force}
        allowed, reason = self._guard.check_tool('relay_reconnect')
        if not allowed:
            self._audit.log('relay_reconnect', args, '', False, reason)
            return json.dumps(_error("guard_denied", f"Blocked: {reason}"))

        now_connected = None
        if not force:
            status = await self._fetch_relay_status()
            if (
                isinstance(status, dict)
                and isinstance(status.get("error"), dict)
                and status["error"].get("code") == "client_update_required"
            ):
                self._audit.log("relay_reconnect", args, "", False, "client_update_required")
                return json.dumps(status)
            body = status.get("body")
            if isinstance(body, dict) and "connected" in body:
                now_connected = bool(body.get("connected"))
            if now_connected is True:
                payload = {
                    "action": "none",
                    "reason": "Backend already reports the listener as connected.",
                    "backend": status.get("body"),
                }
                self._audit.log("relay_reconnect", args, json.dumps(payload), True)
                return json.dumps(payload)

        try:
            from servonaut.main import _relay_reconnect as _do_reconnect
        except ImportError as e:
            payload = _error(
                "reconnect_unavailable",
                f"Cannot import relay reconnect helper: {e}",
            )
            self._audit.log("relay_reconnect", args, json.dumps(payload), False, "reconnect_unavailable")
            return json.dumps(payload)

        try:
            output = await asyncio.to_thread(_run_capturing_stdout, _do_reconnect)
        except Exception as e:
            fault = tool_failure(e, "relay_reconnect")
            payload = _error("reconnect_failed", fault.text)
            self._audit.log("relay_reconnect", args, json.dumps(payload), False)
            return json.dumps(payload)

        payload = {
            "action": "restarted",
            "backend_connected_before": now_connected,
            "details": output.splitlines(),
        }
        self._audit.log("relay_reconnect", args, json.dumps(payload), True)
        return json.dumps(payload)

    async def get_server_memory(
        self, instance_id: str, format: str = "summary"
    ) -> str:
        """Return cached server memory for an instance.

        Formats:
          summary       — token-efficient Markdown (max ~1 500 tokens, default)
          markdown      — full untruncated Markdown
          full          — raw JSON for all stored modules
          context_block — same <CONTEXT name="server_memory:..."> envelope
                          the Servonaut chat client injects, so agents
                          consuming this output see the same shape as
                          first-party chat sessions
        """
        allowed, reason = self._guard.check_tool('get_server_memory')
        if not allowed:
            self._audit.log(
                'get_server_memory', {'instance_id': instance_id, 'format': format},
                '', False, reason,
            )
            return f"Blocked: {reason}"

        if self._memory_service is None:
            self._audit.log(
                'get_server_memory', {'instance_id': instance_id, 'format': format},
                'memory_service_missing', False, 'memory_service_missing',
            )
            return "Error: memory subsystem not wired."

        instance, error = await self._lookup_instance(
            'get_server_memory', {'instance_id': instance_id, 'format': format},
            instance_id, audit_result='instance_not_found',
        )
        if error is not None:
            return error
        requested = instance
        instance = await self._memory_target(instance)

        iid = instance.get('id') or instance.get('name', instance_id)
        iname = instance.get('name', '')
        provider = instance_provider(instance)
        config = self._config_manager.get()

        # Per-server opt-out check (checks both id and name).
        if (not config.memory.enabled) or config.memory.is_instance_disabled(iid, iname):
            payload = json.dumps({
                "error": {
                    "code": "opt_out",
                    "message": f"Memory disabled for {iid}.",
                }
            })
            self._audit.log(
                'get_server_memory', {'instance_id': instance_id, 'format': format},
                payload, False, 'opt_out',
            )
            return payload
        refused = await self._refuse_unchecked_opt_out(
            'get_server_memory', {'instance_id': instance_id, 'format': format}, config, instance,
        )
        if refused is not None:
            return refused

        meta = {
            "id": iid,
            "name": instance.get("name", iid),
            "provider": provider,
        }

        # Short-circuit when there is no memory on disk at all — give the
        # agent a machine-readable `missing` code and a clear hint so it can
        # self-heal by calling build_server_memory.
        stored_modules = self._memory_service.get_all_modules(iid, provider)
        lookup = self.shared_memory_lookup
        if team_memory_withheld(config):
            # Servonaut's own AI, with team memory kept out of its prompts.
            found = SharedLookup()
        else:
            found = await lookup.for_server(instance, requested, timeout=lookup.read_timeout)
        shared = found.shared
        notice = lookup.notice(found, "mcp")
        # Why a team's copy is missing is told once, and audited with its own
        # reason, wherever the answer ends up.
        shared_reason = self._shared_audit_reason(found)
        if shared is not None:
            merge = merge_team(stored_modules, shared)
            if merge.from_team or has_team_authored(shared):
                try:
                    result = await self._shared_memory_text(
                        iid, merge, shared, format, provider=provider, name=iname,
                        meta=meta, notice=notice,
                    )
                except Exception as exc:  # noqa: BLE001 — the team part must never fail the read
                    # Own memory only, as if no team shared the server; the
                    # failure is logged by type (never the payload).
                    logger.warning("Team memory not rendered (%s)", type(exc).__name__)
                    shared, shared_reason = None, "shared_memory_render_failed"
                    notice = ""
                else:
                    self._audit.log(
                        'get_server_memory', {'instance_id': instance_id, 'format': format},
                        result, True,
                    )
                    if format in ("summary", "markdown"):
                        return MCPDisplayText(result)
                    return result
        if not stored_modules and not self._has_notes_or_findings(iid, provider):
            hint = (
                f"Call build_server_memory(instance_id='{iid}') to "
                "probe the host and populate memory, then retry."
            )
            if requested.get('is_shared') is True:
                hint = self._shared_memory_unavailable_hint(hint, found)
            hint += self._team_copy_warning(instance)
            payload = json.dumps({
                "error": {
                    "code": "missing",
                    "message": f"No memory stored for {iid}.",
                    "hint": hint,
                }
            })
            self._audit.log(
                'get_server_memory', {'instance_id': instance_id, 'format': format},
                payload, False, self._missing_audit_reason(requested, found),
            )
            return payload

        # Every format below is handed straight into a calling agent's model
        # context, so each carries the untrusted-data trust notice. Text
        # formats get a prepended prose notice; the JSON `full` format embeds
        # it as a field so the output stays valid JSON. `context_block` is
        # framed inside build_memory_context already.
        from servonaut.services.ai_memory_injector import (
            MEMORY_TRUST_NOTICE, frame_as_untrusted,
        )
        try:
            if format == "full":
                # Strip raw_output from the full-format response — agents use
                # structured observed/declared/probed_at fields.  Raw probe
                # output is diagnostic and will be gated behind T9 redaction.
                sanitized = {
                    name: {k: v for k, v in mod.items() if k != "raw_output"}
                    for name, mod in stored_modules.items()
                }
                result = json.dumps(
                    {
                        "_trust_notice": MEMORY_TRUST_NOTICE,
                        "instance_id": iid,
                        "modules": sanitized,
                        "annotations": self._notes_text(iid, provider),
                        **self._own_authored(iid, provider).finding_fields(),
                        **({"_shared_notice": notice} if notice else {}),
                    },
                    indent=2,
                )
            elif format == "markdown":
                result = frame_as_untrusted(
                    await self._memory_service.get_summary(meta, max_tokens=1_000_000)
                ) + self._notice_line(notice)
            elif format == "stack_summary":
                # Recon projection (proactive-monitoring scan step 0):
                # a compact JSON object describing the box's stack so the
                # server can select + parameterize detectors cheaply.
                # Deterministic field projection — consumed by string
                # matching server-side, never fed to prompts, but the
                # trust notice rides along per the memory convention.
                from servonaut.services.memory.stack_summary import (
                    build_stack_summary,
                )
                summary = build_stack_summary(
                    stored_modules, provider=provider,
                )
                summary["_trust_notice"] = MEMORY_TRUST_NOTICE
                result = json.dumps(summary)
            elif format == "context_block" and not stored_modules:
                # The context builder works from probed modules; notes and
                # findings alone are rendered through the summary instead.
                result = frame_as_untrusted(
                    await self._memory_service.get_summary(meta, max_tokens=1500)
                )
            elif format == "context_block":
                from servonaut.services.ai_memory_injector import (
                    InstanceScope, build_memory_context,
                )
                scope = InstanceScope(id=iid, name=iname or iid, provider=provider)
                body, _telemetry = build_memory_context(
                    instances=[scope],
                    prompt="",
                    memory_service=self._memory_service,
                    config_memory=config.memory,
                    redaction_enabled=getattr(
                        config.memory, "redaction_enabled", True,
                    ),
                    shared={iid: shared} if shared is not None else None,
                )
                result = body or "<!-- empty memory context -->"
            else:  # "summary" or anything else — default to summary
                result = frame_as_untrusted(
                    await self._memory_service.get_summary(meta, max_tokens=1500)
                ) + self._notice_line(notice)
        except Exception as exc:
            fault = tool_failure(exc, 'get_server_memory')
            result = f"Error retrieving memory: {fault.text}"
            self._audit.log(
                'get_server_memory', {'instance_id': instance_id, 'format': format},
                result, False, f"api_error: {fault.detail}",
            )
            return result

        self._audit.log(
            'get_server_memory', {'instance_id': instance_id, 'format': format},
            result, True, shared_reason,
        )
        if format in ("summary", "markdown"):
            return MCPDisplayText(result)
        return result

    @staticmethod
    def _notice_line(notice: str) -> str:
        """*notice* as a closing line of a Markdown answer (nothing when empty)."""
        return f"\n\n_{notice}_" if notice else ""

    def _notes_text(self, iid: str, provider: str) -> str:
        """The record's notes as text (empty when there are none)."""
        notes = self._memory_service.read_annotations(iid, provider)
        if not isinstance(notes, str) or not has_notes(notes):
            return ""
        return strip_comments(notes)

    def _has_notes_or_findings(self, iid: str, provider: str) -> bool:
        """Whether the record holds notes or findings (it may have no probed module yet)."""
        memory = self._memory_service
        try:
            notes = memory.read_annotations(iid, provider)
            if isinstance(notes, str) and has_notes(notes):
                return True
            findings = memory.list_findings(iid, provider)
            return isinstance(findings, list) and bool(findings)
        except (OSError, ValueError):
            return False

    @staticmethod
    def _shared_audit_reason(found: SharedLookup) -> str:
        """The audit reason of a team's copy that could not be read ("" when it could).

        One code per cause, whichever way the answer ends (memory found or
        missing): ``shared_memory_locked_<why>`` or ``shared_memory_unavailable``.
        """
        if found.state is SharedState.LOCKED and found.lock_reason is not None:
            return f"shared_memory_locked_{getattr(found.lock_reason, 'value', found.lock_reason)}"
        if found.state is SharedState.UNAVAILABLE:
            return 'shared_memory_unavailable'
        return ''

    def _missing_audit_reason(self, requested: Dict, found: SharedLookup) -> str:
        """The audit reason for "no memory": its own code when a team's copy could not be read."""
        if requested.get('is_shared') is True:
            return self._shared_audit_reason(found) or 'missing'
        return 'missing'

    def _shared_memory_unavailable_hint(self, default: str, found: SharedLookup) -> str:
        """Why a team-shared server has no readable copy, for the ``missing`` hint."""
        from servonaut.services.memory.headless_shared import NOT_WIRED_HINT

        if found.state is SharedState.NOT_WIRED:
            return NOT_WIRED_HINT
        return self.shared_memory_lookup.notice(found, "mcp") or default

    def _own_authored(self, iid: str, provider: str) -> Any:
        """The user's own notes and findings of the server (empty when unreadable)."""
        from servonaut.services.memory.shared_render import OwnAuthored

        memory = self._memory_service
        try:
            notes = memory.read_annotations(iid, provider)
            findings = memory.list_findings(iid, provider, include_superseded=False)
        except (OSError, ValueError) as exc:
            logger.debug("Own notes or findings not read (%s)", type(exc).__name__)
            return OwnAuthored()
        return OwnAuthored(
            notes if isinstance(notes, str) else "",
            [f for f in findings or [] if isinstance(f, dict)],
            frozenset(self._own_finding_ids(iid, provider)),
        )

    async def _shared_memory_text(
        self, iid: str, merge: Any, shared: Any, fmt: str,
        *, provider: str, name: str, meta: Dict[str, Any], notice: str = "",
    ) -> str:
        """Memory in which a team supplies a probed module, notes or findings.

        The user's own part comes first: when no probed module is a team's,
        the user's own summary (or JSON) is kept as it is and every team's
        notes and findings follow it; otherwise the modules are rendered
        directly, each team one labelled, the user's own pins marked as the
        user's, then the user's notes and findings, then every team's.
        Everything a teammate wrote is framed as untrusted data (see
        ``shared_render``).
        """
        from servonaut.services.ai_memory_injector import (
            MEMORY_TRUST_NOTICE, frame_as_untrusted,
        )
        from servonaut.services.memory.shared_render import (
            redaction_on, render_shared_memory_text, scrub_output, source_line,
            team_authored_fields, team_section_markdown,
        )

        config = self._config_manager.get()
        # What the teams supplied is redacted here (the reader's setting); the
        # user's own memory is shown as it is stored.
        scrub = redaction_on(config.memory)
        if fmt == "stack_summary":
            from servonaut.services.memory.stack_summary import build_stack_summary

            # The teams' modules are redacted like every other team output.
            modules = {
                name: scrub_output(module, scrub) if name in merge.from_team else module
                for name, module in merge.modules.items()
            }
            summary = build_stack_summary(modules, provider=provider)
            summary["_trust_notice"] = MEMORY_TRUST_NOTICE
            if merge.from_team:
                summary["source"] = source_line(shared, set(merge.from_team))
            return json.dumps(summary)
        if fmt == "context_block":
            from servonaut.services.ai_memory_injector import (
                InstanceScope, build_memory_context,
            )

            body, _telemetry = build_memory_context(
                instances=[InstanceScope(id=iid, name=name or iid, provider=provider)],
                prompt="",
                memory_service=self._memory_service,
                config_memory=config.memory,
                redaction_enabled=getattr(config.memory, "redaction_enabled", True),
                shared={iid: shared},
            )
            if body:
                return body
            own = self._own_authored(iid, provider)
            if not (own.notes.strip() or own.findings):
                return "<!-- empty memory context -->"
            # The block has nothing to carry (no probed module, nothing new
            # from the teams), but the user's notes or findings exist: give
            # them as the summary does, never as "empty".
            text = frame_as_untrusted(await self._memory_service.get_summary(meta, max_tokens=1500))
            section = team_section_markdown(
                shared, set(merge.from_team), pinned=merge.pinned, own=own,
                threshold=getattr(config.memory, "findings_confidence_threshold", 0.6),
                scrub=scrub,
            )
            return f"{text}\n\n{section}" if section else text
        own = self._own_authored(iid, provider)
        own_has_memory = bool(merge.modules) or bool(own.notes.strip()) or bool(own.findings)
        if merge.from_team or not own_has_memory:
            return render_shared_memory_text(
                iid, merge.modules, shared, fmt, merge=merge, own=own,
                threshold=getattr(config.memory, "findings_confidence_threshold", 0.6),
                char_cap=getattr(config.memory, "findings_index_char_cap", 1200),
                scrub=scrub,
            )
        # Only teams' notes and findings to add: the user's own answer stays.
        if fmt == "full":
            sanitized = {
                n: {k: v for k, v in mod.items() if k != "raw_output"}
                for n, mod in merge.modules.items()
            }
            return json.dumps({
                "_trust_notice": MEMORY_TRUST_NOTICE,
                "instance_id": iid,
                "modules": sanitized,
                "annotations": self._notes_text(iid, provider),
                **own.finding_fields(),
                **({"_shared_notice": notice} if notice else {}),
                **team_authored_fields(shared, own, scrub=scrub),
            }, indent=2)
        tokens = 1_000_000 if fmt == "markdown" else 1500
        text = frame_as_untrusted(await self._memory_service.get_summary(meta, max_tokens=tokens))
        section = team_section_markdown(
            shared, set(), own=own, full=fmt == "markdown",
            threshold=getattr(config.memory, "findings_confidence_threshold", 0.6),
            scrub=scrub,
        )
        if section:
            text = f"{text}\n\n{section}"
        return text + self._notice_line(notice)

    async def _run_memory_build(
        self,
        tool_name: str,
        instance_id: str,
        modules: Optional[List[str]],
    ) -> str:
        """Shared implementation for build_server_memory + refresh_server_memory.

        The two MCP tools are semantically paired (build = first time,
        refresh = update) but the underlying probe flow is identical.  This
        helper centralises the guard / lookup / opt-out / structured-response
        path so both tools stay in lockstep.
        """
        audit_args = {'instance_id': instance_id, 'modules': modules}

        allowed, reason = self._guard.check_tool(tool_name)
        if not allowed:
            self._audit.log(tool_name, audit_args, '', False, reason)
            return f"Blocked: {reason}"

        if self._memory_service is None:
            self._audit.log(
                tool_name, audit_args,
                'memory_service_missing', False, 'memory_service_missing',
            )
            return "Error: memory subsystem not wired."

        instance, error = await self._lookup_instance(
            tool_name, audit_args, instance_id, audit_result='instance_not_found',
        )
        if error is not None:
            return error
        # Authorisation and team rules above ran for the reference the agent
        # gave; the memory itself belongs to the server, so a team's copy of
        # an own server is built (and later read) on the own record.
        requested = instance
        instance = await self._memory_target(instance)

        iid = instance.get('id') or instance.get('name', instance_id)
        iname = instance.get('name', '')
        config = self._config_manager.get()

        # Per-server opt-out check (checks both id and name) on the record
        # built and on the reference given.  Shape mirrors get_server_memory
        # so agents can detect all "refused" outcomes with a single
        # `error.code` lookup.
        if (not config.memory.enabled) or any(
            config.memory.is_instance_disabled(row.get('id') or row.get('name', ''), row.get('name', ''))
            for row in (instance, requested)
        ):
            payload = json.dumps({
                "error": {
                    "code": "opt_out",
                    "message": f"Memory disabled for {iid}.",
                }
            })
            self._audit.log(tool_name, audit_args, payload, False, 'opt_out')
            return payload
        refused = await self._refuse_unchecked_opt_out(tool_name, audit_args, config, instance)
        if refused is not None:
            return refused

        # Prefer build_report (per-module failure reasons) when available;
        # fall back to the legacy dict-returning refresh() for older/mocked
        # service implementations that don't expose the richer API.
        try:
            if hasattr(self._memory_service, "build_report"):
                report = await self._memory_service.build_report(instance, modules)
                successes = list(report.successes.keys())
                unsaved = sorted(report.unsaved)
                unsaved_message = report.unsaved_message
                failures = [
                    {"module": f.module, "reason": f.reason, "message": f.message}
                    for f in report.failures
                ]
                overall_reason = report.overall_reason
            else:
                results = await self._memory_service.refresh(instance, modules)
                successes = list(results.keys())
                unsaved, unsaved_message = [], None
                failures = []
                overall_reason = None if successes else "all_probers_failed"
        except Exception as exc:
            fault = tool_failure(exc, tool_name)
            result = f"Error building memory: {fault.text}"
            self._audit.log(tool_name, audit_args, result, False, f"api_error: {fault.detail}")
            return result

        response: Dict[str, Any] = {
            "instance_id": iid,
            "count": len(successes),
            "successes": successes,
            "failures": failures,
        }
        from servonaut.services.memory.service import (
            HOST_KEY_BUILD_REASON,
            SSH_FAILED_BUILD_REASON,
        )
        from servonaut.services.memory.status import STOPPED_REASON
        if unsaved:
            # Probed but not stored: the stored snapshot is unchanged for these.
            response["unsaved"] = unsaved
            response["message"] = unsaved_message
        if overall_reason:
            response["reason"] = overall_reason
            if overall_reason == "all_probers_failed":
                response["message"] = (
                    "Every prober failed — typically an SSH reachability or "
                    "authentication problem. See 'failures' for per-module "
                    "details and fix the connection before retrying."
                )
            elif overall_reason == "no_modules_matched":
                response["message"] = (
                    "No probers matched the requested modules. Omit 'modules' "
                    "to probe all enabled modules."
                )
            elif overall_reason == "disabled":
                response["message"] = (
                    "Memory subsystem is disabled in config (memory.enabled=false)."
                )
            elif overall_reason == "opt_out":
                response["message"] = f"Memory disabled for {iid}."
            elif overall_reason in (
                HOST_KEY_BUILD_REASON, SSH_FAILED_BUILD_REASON, STOPPED_REASON,
            ) and failures:
                response["message"] = failures[0]["message"]

        payload = json.dumps(response)
        self._audit.log(
            tool_name, audit_args, payload,
            len(successes) > 0,
            overall_reason or ("unsaved_modules" if unsaved else ""),
        )
        return payload

    async def build_server_memory(
        self, instance_id: str, modules: Optional[List[str]] = None
    ) -> str:
        """Probe and store memory for an instance from scratch.

        Use this when ``get_server_memory`` returns ``code='missing'`` or to
        force a fresh full scan.  Returns structured JSON with per-module
        successes and failures.
        """
        return await self._run_memory_build(
            'build_server_memory', instance_id, modules
        )

    async def refresh_server_memory(
        self, instance_id: str, modules: Optional[List[str]] = None
    ) -> str:
        """Re-probe one or more memory modules for an instance and update cache.

        Semantically equivalent to ``build_server_memory`` (the probe flow is
        identical); prefer this name when updating existing memory.
        """
        return await self._run_memory_build(
            'refresh_server_memory', instance_id, modules
        )

    async def list_server_memories(self, stale_only: bool = False) -> str:
        """List all instances with cached server memory.

        When stale_only=True, returns only instances that have at least one
        module with data exceeding its TTL.
        """
        allowed, reason = self._guard.check_tool('list_server_memories')
        if not allowed:
            self._audit.log(
                'list_server_memories', {'stale_only': stale_only},
                '', False, reason,
            )
            return f"Blocked: {reason}"

        if self._memory_service is None:
            self._audit.log(
                'list_server_memories', {'stale_only': stale_only},
                'memory_service_missing', False, 'memory_service_missing',
            )
            return "Error: memory subsystem not wired."

        config = self._config_manager.get()
        await self._merge_team_copies()
        all_entries = await self._without_folded_team_copies(
            self._memory_service.list_all(),
        )

        # Filter instances that are opted out — agents should not see memory
        # for servers that have opted out of the memory subsystem.
        non_opted_out = []
        for entry in all_entries:
            iid = entry.get('instance_id', '')
            iname = entry.get('name', '')
            if not config.memory.is_instance_disabled(iid, iname):
                non_opted_out.append(entry)

        if stale_only:
            filtered = []
            for entry in non_opted_out:
                iid = entry.get('instance_id', '')
                provider = entry.get('provider', 'custom')
                stale = self._memory_service.stale_modules(iid, provider)
                if stale:
                    filtered.append(entry)
            result_entries = filtered
        else:
            result_entries = non_opted_out

        extras: Dict[str, Any] = {}
        # Servonaut's own AI lists no teammates' memory while the setting
        # that keeps it out of its prompts is off.
        if not stale_only and not team_memory_withheld(config):
            try:
                result_entries, listing_state = await self._with_team_memories(
                    result_entries, config,
                )
            except Exception as exc:  # noqa: BLE001 — the team part must never fail the listing
                logger.warning("Team memory listing failed (%s)", type(exc).__name__)
                listing_state = SharedState.UNAVAILABLE
                extras['shared_listing'] = 'failed'
            if listing_state is SharedState.UNAVAILABLE:
                extras.setdefault('shared_listing', 'unavailable')
        result_entries = await self._with_unchecked_marks(result_entries, config)

        result = json.dumps(result_entries, indent=2)
        self._audit.log(
            'list_server_memories', {'stale_only': stale_only},
            result, True, **extras,
        )
        return result

    async def _with_team_memories(
        self, entries: List[Dict[str, Any]], config: Any,
    ) -> Tuple[List[Dict[str, Any]], SharedState]:
        """*entries* with what the user's teams share: one listing per team.

        An own entry whose server a team shares gains ``shared_by`` and
        ``shared_modules``; a shared server with a listing and no entry of
        its own gets an entry with ``source: "team"``. No server is opened,
        so no key is needed and nothing is read per server. A team that
        cannot be listed leaves the entries as they were. Names and module
        names a teammate wrote are made inert first.
        """
        from servonaut.services.memory.shared_authored import one_line, safe_label
        from servonaut.services.memory.team_merge import share_identity
        from servonaut.services.shared_servers import is_shared_row

        if not config.memory.enabled:
            return entries, SharedState.NONE
        try:
            rows = [row for row in await self._shared_server_rows_or_raise() if is_shared_row(row)]
            own = await self._directory.all_instances() if rows else []
        except Exception as exc:  # noqa: BLE001 — a fallback must never fail the tool
            logger.debug("Shared listing not read (%s)", type(exc).__name__)
            return entries, SharedState.UNAVAILABLE
        twins = {id(row): own_server_for(row, own) for row in rows}
        answers = self._saved_answers_or_none()
        rows = [row for row in rows if not self._share_opted_out(config, row, twins[id(row)])]
        # A team server the user said is another server is still listed, as
        # its own entry: it is just never folded into the own server's.
        different = {id(row) for row in rows if self._answered_different(answers, row, twins[id(row)])}
        lookup = self.shared_memory_lookup
        listings = await lookup.team_listings(rows, timeout=lookup.read_timeout, grants=True)
        if not listings.listings:
            return entries, listings.state

        result = [dict(entry) for entry in entries]
        by_id = {str(entry.get('instance_id') or ''): entry for entry in result}
        added: List[Dict[str, Any]] = []
        for row in rows:
            listing = listings.listings.get(
                (str(row.get('team_slug') or ''), share_identity(row)['instance_id']),
            )
            if listing is None:
                continue
            team = safe_label(row.get('team_name') or row.get('team_slug')) or 'unnamed team'
            modules = [m for m in listing.modules if isinstance(m, str) and _MODULE_NAME_RE.match(m)]
            twin = None if id(row) in different else twins[id(row)]
            # The record of the user's own server; with no own server, an
            # entry already filed under the share's own id is the one.
            mine = by_id.get(str(twin.get('id') or '')) if twin is not None else None
            if mine is None:
                mine = by_id.get(str(row.get('id') or ''))
            if mine is not None:
                shared_by = mine.setdefault('shared_by', [])
                if team not in shared_by:
                    shared_by.append(team)
                mine['shared_modules'] = sorted({*mine.get('shared_modules', []), *modules})
                continue
            name = safe_label(row.get('name')) or 'unnamed server'
            entry = {
                'instance_id': one_line(row.get('id'), 120),
                'name': name,
                'provider': instance_provider(row),
                'modules': [],
                'source': 'team',
                'reference': f'{team}/{name}',
                'shared_by': [team],
                'shared_modules': sorted(modules),
                'last_probe_at': one_line(listing.last_probe_at, 40),
            }
            added.append(entry)
            by_id[entry['instance_id']] = entry
        self._mark_granted_entries(result, listings.listings, answers)
        return result + added, listings.state

    def _saved_answers_or_none(self) -> List[Any]:
        try:
            return self._same_server_answers()
        except Exception as exc:  # noqa: BLE001 — an unreadable answer is "not answered"
            logger.debug("Same-server answers not read (%s)", type(exc).__name__)
            return []

    @staticmethod
    def _answered_different(
        answers: List[Any], row: Dict[str, Any], twin: Optional[Dict[str, Any]],
    ) -> bool:
        """Whether the user said the team's *row* is not their server *twin*."""
        from servonaut.services.memory.team_merge import answered_different

        return answered_different(twin, row, answers)

    @staticmethod
    def _mark_granted_entries(
        entries: List[Dict[str, Any]], listings: Dict[Tuple[str, str], Any],
        answers: Optional[List[Any]] = None,
    ) -> None:
        """Mark own entries a team grants memory for, by provider-assigned id.

        A grant needs no shared-server row of its own. Only an entry filed
        under a provider id counts: never a custom server (its id is its
        name) nor a record a team's copy was filed under.
        """
        from servonaut.services.memory.private_address import answer_for
        from servonaut.services.memory.shared_authored import safe_label

        for entry in entries:
            if entry.get('source') == 'team':
                continue
            instance_id = grant_instance_id({
                'id': entry.get('instance_id'), 'provider': entry.get('provider'),
            })
            if not instance_id:
                continue
            for (slug, listed_id), listing in sorted(listings.items()):
                if listed_id != instance_id:
                    continue
                if answer_for(answers, instance_id, slug, listed_id) is False:
                    # The user said it is another server: not that team's.
                    continue
                team = safe_label(listing.team_name or slug) or 'unnamed team'
                shared_by = entry.setdefault('shared_by', [])
                if team not in shared_by:
                    shared_by.append(team)
                modules = [
                    m for m in listing.modules if isinstance(m, str) and _MODULE_NAME_RE.match(m)
                ]
                entry['shared_modules'] = sorted({*entry.get('shared_modules', []), *modules})

    @staticmethod
    def _share_opted_out(config: Any, row: Dict[str, Any], twin: Optional[Dict[str, Any]]) -> bool:
        """Whether the server a shared row stands for is opted out of memory.

        Opt-outs are keyed by the server's real id or name, which a shared row
        carries as ``instance_id`` and which the user's own row of it holds.
        """
        return any(
            config.memory.is_instance_disabled(instance_id, name)
            for instance_id, name in opt_out_keys(row, twin)
        )

    async def remember_server_finding(
        self,
        instance_id: str,
        title: str,
        body: str,
        tags: Optional[List[str]] = None,
        confidence: float = 0.6,
        supersede_id: Optional[str] = None,
    ) -> str:
        """Persist a hard-won agent finding for an instance.

        The full body is NOT included in the audit row (can be large/sensitive);
        only body_len is recorded, mirroring the presigned-URL masking precedent.
        """
        args = {
            'instance_id': instance_id,
            'title': title,
            'body_len': len(body or ""),
            'tags': tags,
            'confidence': confidence,
            'supersede_id': supersede_id,
        }

        allowed, reason = self._guard.check_tool('remember_server_finding')
        if not allowed:
            self._audit.log('remember_server_finding', args, '', False, 'guard_denied')
            return f"Blocked: {reason}"

        if self._memory_service is None:
            self._audit.log(
                'remember_server_finding', args, '', False, 'memory_unavailable',
            )
            return "Error: memory subsystem not wired."

        instance, error = await self._lookup_instance(
            'remember_server_finding', args, instance_id,
        )
        if error is not None:
            return error
        instance = await self._memory_target(instance)
        refused = await self._refuse_unchecked_opt_out(
            'remember_server_finding', args, self._config_manager.get(), instance,
        )
        if refused is not None:
            return refused

        try:
            # Only the record transaction runs off the event loop (the lock may
            # be held by another process); the sync queue is touched back here.
            result = await asyncio.to_thread(
                self._memory_service.store_finding,
                instance,
                title=title,
                body=body,
                tags=tags,
                confidence=confidence,
                source="agent",
                supersede_id=supersede_id,
            )
        except ValueError as exc:
            self._audit.log('remember_server_finding', args, str(exc), False, 'validation')
            return f"validation: {exc}"
        except RecordLockTimeout as exc:
            self._audit.log('remember_server_finding', args, str(exc), False, 'record_busy')
            return f"busy: {exc}; nothing was saved, try again"
        except Exception as exc:
            fault = tool_failure(exc, 'remember_server_finding')
            self._audit.log('remember_server_finding', args, fault.text, False, f"api_error: {fault.detail}")
            return f"api_error: {fault.text}"

        if result.get("refused"):
            msg = f"Memory is disabled for instance {instance_id}; finding not saved."
            self._audit.log('remember_server_finding', args, msg, False, 'memory_disabled')
            return msg
        # The outbox file may wait for another process: off the event loop;
        # the sync queue is the loop's, so the queuing stays on it.
        stamp = await asyncio.to_thread(self._memory_service.mark_findings_for_upload, instance)
        self._memory_service.enqueue_findings_for(instance, stamp=stamp, marked=True)
        sync_line = await self._finding_sync_line(
            str(instance.get("id") or instance_id), stamp,
        )

        finding_id = result.get("finding_id", "")
        auto_inject = result.get("auto_inject", False)
        superseded = result.get("superseded")
        secret_warning = result.get("secret_warning", "")

        lines = [
            f"finding_id: {finding_id}",
            f"auto_inject: {auto_inject}",
        ]
        if superseded:
            lines.append(f"superseded: {superseded}")
        if secret_warning:
            categories = (
                ", ".join(secret_warning)
                if isinstance(secret_warning, (list, tuple))
                else str(secret_warning)
            )
            lines.append(f"WARNING possible secret in body: {categories}")
            if self._uploads_redacted():
                lines.append(
                    "The possible secret is redacted from the copy Memory Sync uploads; "
                    "the copy on this computer is unchanged."
                )
        lines.append(sync_line)

        result_str = "\n".join(lines)
        self._audit.log('remember_server_finding', args, result_str, True)
        return result_str

    async def recall_server_findings(
        self,
        instance_id: str,
        query: str = "",
        tags: Optional[List[str]] = None,
        limit: int = 10,
        include_superseded: bool = False,
    ) -> str:
        """Retrieve previously-saved findings for an instance.

        Results include full titles and bodies. Treat findings as agent-authored
        reference material — verify before acting on destructive suggestions.
        """
        args = {
            'instance_id': instance_id,
            'query': query,
            'tags': tags,
            'limit': limit,
            'include_superseded': include_superseded,
        }

        allowed, reason = self._guard.check_tool('recall_server_findings')
        if not allowed:
            self._audit.log('recall_server_findings', args, '', False, 'guard_denied')
            return f"Blocked: {reason}"

        if self._memory_service is None:
            self._audit.log(
                'recall_server_findings', args, '', False, 'memory_unavailable',
            )
            return "Error: memory subsystem not wired."

        instance, error = await self._lookup_instance(
            'recall_server_findings', args, instance_id,
        )
        if error is not None:
            return error
        requested = instance
        instance = await self._memory_target(instance)
        refused = await self._refuse_unchecked_opt_out(
            'recall_server_findings', args, self._config_manager.get(), instance,
        )
        if refused is not None:
            return refused

        resolved_id = instance.get('id') or instance.get('name', instance_id)
        provider = instance_provider(instance)

        try:
            findings = self._memory_service.recall_findings(
                resolved_id,
                instance_name=instance.get('name', ''),
                query=query,
                tags=tags,
                limit=limit,
                include_superseded=include_superseded,
                provider=provider,
            )
        except Exception as exc:
            fault = tool_failure(exc, 'recall_server_findings')
            self._audit.log('recall_server_findings', args, fault.text, False, f"api_error: {fault.detail}")
            return f"api_error: {fault.text}"

        output_fields = ['id', 'title', 'body', 'tags', 'confidence', 'source', 'created_at']
        # Findings are agent-authored + unverified. The result carries the
        # provenance/trust notice as a field (keeps the output valid JSON) so the
        # framing sits next to the untrusted bodies — mirrors get_server_memory.
        from servonaut.services.memory.trust_notices import FINDINGS_PROVENANCE_NOTICE
        body = {
            "_notice": FINDINGS_PROVENANCE_NOTICE,
            "instance_id": resolved_id,
            "count": len(findings),
            "findings": [
                {k: f.get(k) for k in output_fields}
                for f in findings
            ],
        }
        if warning := self._team_copy_warning(instance).strip():
            body["_inventory_warning"] = warning
        lookup = self.shared_memory_lookup
        if team_memory_withheld(self._config_manager.get()):
            # Servonaut's own AI, with team memory kept out of its prompts.
            found = SharedLookup()
        else:
            found = await lookup.for_server(instance, requested, timeout=lookup.read_timeout)
        extras: Dict[str, Any] = (
            {"shared_state": found.state.value} if found.state is not SharedState.NONE else {}
        )
        try:
            own_ids = self._own_finding_ids(resolved_id, provider)
            team_fields = self._team_findings_fields(
                found, findings, query, tags, limit, include_superseded, own_ids,
            )
            payload = json.dumps({**body, **team_fields}, indent=2)
        except Exception as exc:  # noqa: BLE001 — the team part must never fail the read
            # Own findings only, as if no team shared the server; logged by
            # type (never the payload) and audited.
            logger.warning("Team findings not rendered (%s)", type(exc).__name__)
            payload = json.dumps(body, indent=2)
            extras = {"shared_state": "failed"}
        self._audit.log('recall_server_findings', args, payload, True, **extras)
        return payload

    def _own_finding_ids(self, instance_id: str, provider: str) -> set:
        """Ids of every finding the user holds for the server, however many a page shows."""
        try:
            stored = self._memory_service.list_findings(
                instance_id, provider, include_superseded=True,
            )
        except Exception as exc:  # noqa: BLE001 — duplicates are then judged on what was shown
            logger.debug("Own findings not listed (%s)", type(exc).__name__)
            return set()
        return {str(f.get("id")) for f in stored or [] if isinstance(f, dict) and f.get("id")}

    def _team_findings_fields(
        self,
        found: SharedLookup,
        own: List[Dict[str, Any]],
        query: str,
        tags: Optional[List[str]],
        limit: int,
        include_superseded: bool,
        own_ids: Optional[set] = None,
    ) -> Dict[str, Any]:
        """The extra keys of a findings answer that say what teammates share.

        Nothing is added when no team shares the server (or none can be asked
        here). Teammates' findings are listed apart from the user's own, each
        labelled with its team, ranked like the own ones and de-duplicated by
        id. Every copy is read (``shared_view.team_finding_items`` over the
        labelled copies the lookup kept), never only the newest.
        """
        from servonaut.services.memory.finding_rank import DEFAULT_BODY_BUDGET, rank_findings
        from servonaut.services.memory.shared_authored import (
            model_finding, neutralise_context_tags,
        )
        from servonaut.services.memory.trust_notices import TEAM_FINDINGS_NOTICE

        if found.state is not SharedState.AVAILABLE:
            note = SharedMemoryLookup.notice(found, "mcp")
            return {"team_findings_note": note} if note else {}

        from servonaut.services.memory.shared_view import team_finding_items

        from servonaut.services.memory.shared_render import redaction_on, scrub_output

        # Teammates' findings are redacted under the reader's setting, whole,
        # before their bodies are cut (here and by the ranking's budget).
        scrub = redaction_on(self._config_manager.get().memory)
        seen = {str(f.get("id")) for f in own if f.get("id")} | set(own_ids or ())
        records: List[Dict[str, Any]] = []
        for label, item in team_finding_items(found.shared, seen):
            record = model_finding(item, label, scrub)
            if record is not None:
                record["tags"] = [t.lower() for t in record["tags"]]
                for key in ("title", "body", "source", "id"):
                    record[key] = neutralise_context_tags(record[key])
                records.append(record)
        records.sort(key=lambda r: r["created_at"], reverse=True)
        left = DEFAULT_BODY_BUDGET - sum(len(f.get("body") or "") for f in own)
        ranked, _used = rank_findings(
            records, query=query, tags=tags, limit=limit,
            include_superseded=include_superseded, body_budget=max(left, 0),
        )
        fields = ['id', 'title', 'body', 'tags', 'confidence', 'source', 'created_at', 'shared_by']
        listed = [{k: r.get(k) for k in fields} for r in ranked]
        found_fields: Dict[str, Any] = {
            "_team_notice": TEAM_FINDINGS_NOTICE,
            "team_count": len(ranked),
            "team_findings": scrub_output(listed, scrub),
        }
        from servonaut.services.memory.shared_view import unreadable_notices

        shown_notices = found.shared.notices if records else unreadable_notices(found.shared.notices)
        if shown_notices:
            found_fields["team_notices"] = list(shown_notices)
        return found_fields

    # ------------------------------------------------------------------
    # Hetzner Cloud tools (read + lifecycle)
    # ------------------------------------------------------------------

    def _hetzner_unavailable(self, tool_name: str, payload: Dict[str, Any]) -> str:
        """Common early-return when the Hetzner service isn't wired up."""
        msg = (
            "Error: Hetzner service is not available. Set "
            "config.hetzner.enabled=true and provide a token via "
            "config.hetzner.api_token, $HCLOUD_TOKEN, or ~/.config/hcloud/token."
        )
        self._audit.log(tool_name, payload, '', False, 'hetzner_unavailable')
        return msg

    async def hetzner_list_servers(self, account: str = "") -> str:
        """List Hetzner Cloud servers: one project's, or every project's."""
        args = self._with_account({}, account)
        refusal = self._hetzner_refusal(
            'hetzner_list_servers', args, account, any_account=True,
        )
        if refusal:
            return refusal

        allowed, reason = self._guard.check_tool('hetzner_list_servers')
        if not allowed:
            self._audit.log('hetzner_list_servers', args, '', False, reason)
            return f"Blocked: {reason}"

        try:
            if self._accounts is None:
                service = self._account_service('hetzner', account, self._hetzner_service)
                instances = await service.fetch_instances_cached(force_refresh=True)
            else:
                instances = await fetch_provider_rows(
                    self._accounts, 'hetzner', account, force_refresh=True,
                )
        except UnknownAccountError as exc:
            return self._account_refused('hetzner_list_servers', args, exc)
        except Exception as exc:
            fault = tool_failure(exc, 'hetzner_list_servers')
            self._audit.log(
                'hetzner_list_servers', args, '', False, f"api_error: {fault.detail}",
            )
            return f"Error listing Hetzner servers: {fault.text}"

        if not instances:
            self._audit.log('hetzner_list_servers', args, '0 servers', True)
            return "No Hetzner Cloud servers in project."

        lines = [
            f"Hetzner Cloud servers ({len(instances)} total):",
            f"  {'Name':<24} {'ID':<10} {'Type':<10} {'State':<10} "
            f"{'Public IP':<16} {'Location':<8}",
            '  ' + '-' * 80,
        ]
        for inst in instances:
            lines.append(
                f"  {display_name(inst)[:24]:<24} "
                f"{inst.get('id', ''):<10} "
                f"{(inst.get('type') or ''):<10} "
                f"{(inst.get('state') or ''):<10} "
                f"{(inst.get('public_ip') or '-'):<16} "
                f"{(inst.get('region') or ''):<8}"
            )

        result = '\n'.join(lines)
        self._audit.log('hetzner_list_servers', args, result, True)
        return result

    async def hetzner_list_server_types(self, account: str = "") -> str:
        """List Hetzner Cloud server types with their EUR prices."""
        args = self._with_account({}, account)
        refusal = self._hetzner_refusal(
            'hetzner_list_server_types', args, account,
        )
        if refusal:
            return refusal

        allowed, reason = self._guard.check_tool('hetzner_list_server_types')
        if not allowed:
            self._audit.log('hetzner_list_server_types', args, '', False, reason)
            return f"Blocked: {reason}"

        try:
            service = self._account_service('hetzner', account, self._hetzner_service)
        except UnknownAccountError as exc:
            return self._account_refused('hetzner_list_server_types', args, exc)

        try:
            types = await service.list_server_types()
        except Exception as exc:
            fault = tool_failure(exc, 'hetzner_list_server_types')
            self._audit.log(
                'hetzner_list_server_types', args, '', False, f"api_error: {fault.detail}",
            )
            return f"Error listing server types: {fault.text}"

        lines = [
            f"Hetzner Cloud server types ({len(types)} total):",
            f"  {'Name':<10} {'Cores':<6} {'RAM(GB)':<8} {'Disk(GB)':<9} "
            f"{'Arch':<6} {'Hourly':<10} {'Monthly':<10} {'CCY':<4} Description",
            '  ' + '-' * 100,
        ]
        for t in types:
            lines.append(
                f"  {t.get('name', ''):<10} "
                f"{str(t.get('cores', 0)):<6} "
                f"{str(t.get('memory_gb', 0)):<8} "
                f"{str(t.get('disk_gb', 0)):<9} "
                f"{(t.get('architecture') or ''):<6} "
                f"{(t.get('hourly_price_gross') or '-'):<10} "
                f"{(t.get('monthly_price_gross') or '-'):<10} "
                f"{(t.get('currency') or '-'):<4} "
                f"{(t.get('description') or '')}"
            )

        result = '\n'.join(lines)
        self._audit.log('hetzner_list_server_types', args, result, True)
        return result

    async def hetzner_list_networks(self, account: str = "") -> str:
        return await self._read_hetzner_network("hetzner_list_networks", "list_networks", account, {})

    async def hetzner_get_network(self, network_id: int, account: str = "") -> str:
        return await self._read_hetzner_network(
            "hetzner_get_network", "get_network", account, {"network_id": network_id},
        )

    async def hetzner_get_network_action_status(self, receipt: dict, account: str = "") -> str:
        return await self._read_hetzner_network(
            "hetzner_get_network_action_status", "get_network_action_status", account, {"receipt": receipt},
        )

    async def hetzner_create_network(
        self, name: str, ip_range: str, account: str = "", confirm: str = "",
    ) -> str:
        return await self._write_hetzner_network(
            "hetzner_create_network", "create", account, confirm, {"name": name, "ip_range": ip_range},
        )

    async def hetzner_add_network_subnet(
        self, network_id: int, ip_range: str, network_zone: str, account: str = "", confirm: str = "",
    ) -> str:
        return await self._write_hetzner_network(
            "hetzner_add_network_subnet", "add_subnet", account, confirm,
            {"network_id": network_id, "ip_range": ip_range, "network_zone": network_zone},
        )

    async def hetzner_remove_network_subnet(
        self, network_id: int, ip_range: str, account: str = "", confirm: str = "",
    ) -> str:
        return await self._write_hetzner_network(
            "hetzner_remove_network_subnet", "delete_subnet", account, confirm,
            {"network_id": network_id, "ip_range": ip_range},
        )

    async def hetzner_add_network_route(
        self, network_id: int, destination: str, gateway: str, account: str = "", confirm: str = "",
    ) -> str:
        return await self._write_hetzner_network(
            "hetzner_add_network_route", "add_route", account, confirm,
            {"network_id": network_id, "destination": destination, "gateway": gateway},
        )

    async def hetzner_remove_network_route(
        self, network_id: int, destination: str, gateway: str, account: str = "", confirm: str = "",
    ) -> str:
        return await self._write_hetzner_network(
            "hetzner_remove_network_route", "delete_route", account, confirm,
            {"network_id": network_id, "destination": destination, "gateway": gateway},
        )

    async def hetzner_attach_network(
        self, network_id: int, server: int | str, ip: str | None = None,
        account: str = "", confirm: str = "", *, ip_range: str | None = None,
    ) -> str:
        return await self._write_hetzner_network(
            "hetzner_attach_network", "attach", account, confirm,
            {"network_id": network_id, "server": server, "ip": ip, "ip_range": ip_range},
        )

    async def hetzner_detach_network(
        self, network_id: int, server: int | str, account: str = "", confirm: str = "",
    ) -> str:
        return await self._write_hetzner_network(
            "hetzner_detach_network", "detach", account, confirm,
            {"network_id": network_id, "server": server},
        )

    async def hetzner_delete_network(self, network_id: int, account: str = "", confirm: str = "") -> str:
        return await self._write_hetzner_network(
            "hetzner_delete_network", "delete", account, confirm, {"network_id": network_id},
        )

    def _hetzner_network_project(self, account: str) -> tuple[str, Any]:
        if self._accounts is not None and self._accounts.configured_accounts("hetzner"):
            ref = self._accounts.account("hetzner", account or None)
            return ref.label, self._accounts.service("hetzner", ref.label)
        service = self._account_service("hetzner", account, self._hetzner_service)
        return primary_label("hetzner", self._config_manager.get()), service

    def _network_audit_args(self, account: str, arguments: dict) -> dict:
        return self._with_account(audit_ids(arguments, "network_id"), self._hetzner_audit_account(account))

    async def _read_hetzner_network(self, tool: str, method: str, account: str, arguments: dict) -> str:
        audit = self._network_audit_args(account, arguments)
        allowed, reason = self._guard.check_tool(tool)
        if not allowed:
            self._audit.log(tool, audit, "", False, reason)
            return f"Blocked: {reason}"
        try:
            if not isinstance(account, str) or (account and not account.strip()):
                raise ValueError("Account must be a project label.")
            if "receipt" in arguments:
                account = network_receipt_project(arguments["receipt"], account or None)
            refusal = self._hetzner_refusal(tool, audit, account)
            if refusal:
                return refusal
            project, service = self._hetzner_network_project(account)
            audit["account"] = project
            result = await getattr(service, method)(**arguments)
        except UnknownAccountError as exc:
            return self._account_refused(tool, audit, exc)
        except Exception as exc:
            fault = tool_failure(exc, tool)
            self._audit.log(tool, audit, "", False, f"hetzner_network_read_error: {fault.detail}")
            return f"Error: {terminal_safe(fault.text)}"
        if isinstance(result, list):
            self._audit.log(tool, audit, f"{len(result)} networks", True)
            return json.dumps([{**row, "account": project} for row in result])
        return self._network_result(tool, audit, project, result)

    async def _write_hetzner_network(
        self, tool: str, operation: str, account: str, confirm: str, supplied: dict,
    ) -> str:
        audit = self._network_audit_args(account, supplied)
        allowed, reason = self._guard.check_tool(tool)
        if not allowed:
            self._audit.log(tool, audit, "", False, reason)
            return f"Blocked: {reason}"
        try:
            if not isinstance(confirm, str):
                raise ValueError("Confirm must be the token from the network preview.")
            if not isinstance(account, str) or (account and not account.strip()):
                raise ValueError("Account must be a project label.")
            staged = self._take_network_confirmation(confirm) if confirm else None
            refusal = self._hetzner_refusal(tool, audit, account)
            if refusal:
                return refusal
            project, service = self._hetzner_network_project(account)
            audit["account"] = project
            signature = json.dumps([tool, project, supplied], sort_keys=True)
            if staged is None:
                preview, arguments = await prepare_network_request(service, operation, supplied)
                return self._stage_network_confirmation(tool, audit, service, signature, preview, arguments)
            _, expected, previous_service, preview, arguments = staged
            if expected != signature or previous_service is not service:
                raise ConfirmationDenied("The project, tool, or arguments changed. Request a fresh preview.")
            result = await service.apply_network_action(operation, expected=preview, **arguments)
        except UnknownAccountError as exc:
            return self._hetzner_audit_account_refused(tool, audit, exc)
        except ConfirmationDenied as exc:
            self._audit.log(tool, audit, "", False, "confirm_denied")
            return f"Error: {terminal_safe(str(exc))}"
        except ValueError as exc:
            self._audit.log(tool, audit, "", False, "validation")
            return f"Error: {terminal_safe(str(exc))}"
        except Exception as exc:
            fault = tool_failure(exc, tool)
            self._audit.log(tool, audit, "", False, f"hetzner_network_write_error: {fault.detail}")
            return f"Error: {terminal_safe(fault.text)}"
        return self._network_result(tool, audit, project, result)

    def _stage_network_confirmation(
        self, tool: str, audit: dict, service: Any, signature: str, preview: dict, arguments: dict,
        *, resource: str = "",
    ) -> str:
        now = time.monotonic()
        self._network_confirm_staging = {
            token: staged for token, staged in self._network_confirm_staging.items() if staged[0] > now
        }
        token = secrets.token_urlsafe(18)
        self._network_confirm_staging[token] = (
            now + mutation_confirm_ttl_seconds(), signature, service, preview, arguments,
        )
        project = audit["account"]
        self._audit.log(tool, audit, "", False, "confirmation_required")
        return json.dumps({
            **preview, "target": f"{project}/{resource}{preview['target']}", "account": project,
            "status": "confirmation_required", "confirm": token,
            "next_step": "Review the preview with the user, then pass the token with the same arguments.",
        })

    def _take_network_confirmation(self, token: str) -> tuple[float, str, Any, dict, dict]:
        staged = self._network_confirm_staging.pop(token, None)
        if staged is None or staged[0] <= time.monotonic():
            raise ConfirmationDenied("Confirmation token is unknown, expired, or already used.")
        return staged

    def _network_result(self, tool: str, audit: dict, project: str, result: dict) -> str:
        status = result.get("status", "success")
        self._audit.log(tool, audit, status, status not in {"failed", "unknown"})
        return json.dumps(network_action_receipt(project, result))

    async def hetzner_list_ssh_keys(self, account: str = "") -> str:
        """List SSH keys registered on the Hetzner Cloud project."""
        args = self._with_account({}, account)
        refusal = self._hetzner_refusal(
            'hetzner_list_ssh_keys', args, account,
        )
        if refusal:
            return refusal

        allowed, reason = self._guard.check_tool('hetzner_list_ssh_keys')
        if not allowed:
            self._audit.log('hetzner_list_ssh_keys', args, '', False, reason)
            return f"Blocked: {reason}"

        try:
            service = self._account_service('hetzner', account, self._hetzner_service)
        except UnknownAccountError as exc:
            return self._account_refused('hetzner_list_ssh_keys', args, exc)

        try:
            keys = await service.list_ssh_keys()
        except Exception as exc:
            fault = tool_failure(exc, 'hetzner_list_ssh_keys')
            self._audit.log(
                'hetzner_list_ssh_keys', args, '', False, f"api_error: {fault.detail}",
            )
            return f"Error listing SSH keys: {fault.text}"

        if not keys:
            self._audit.log('hetzner_list_ssh_keys', args, '0 keys', True)
            return "No SSH keys registered on the Hetzner project."

        lines = [f"Hetzner Cloud SSH keys ({len(keys)} total):"]
        for k in keys:
            lines.append(
                f"  {k.get('name', ''):<30} "
                f"id={k.get('id', '')}  "
                f"fingerprint={k.get('fingerprint', '')}"
            )

        result = '\n'.join(lines)
        self._audit.log('hetzner_list_ssh_keys', args, result, True)
        return result

    async def hetzner_preview_disposable_cleanup(self, account: str = "") -> str:
        """Read cleanup candidates without creating a local confirmation."""
        from servonaut.services.hetzner_service import HetznerError

        tool = 'hetzner_preview_disposable_cleanup'
        args = self._with_account({}, self._hetzner_audit_account(account))
        allowed, reason = self._guard.check_tool(tool)
        if not allowed:
            self._audit.log(tool, args, '', False, reason)
            return f"Blocked: {reason}"
        if not isinstance(account, str) or (account and not account.strip()):
            self._audit.log(tool, args, '', False, 'validation')
            return 'Error: account must be a project label.'
        refusal = self._hetzner_refusal(tool, args, account)
        if refusal:
            return refusal
        try:
            service = self._account_service('hetzner', account, self._hetzner_service)
            result = await service.preview_disposable_cleanup()
        except UnknownAccountError as exc:
            return self._hetzner_audit_account_refused(tool, args, exc)
        except (HetznerError, AccountUnavailableError):
            self._audit.log(tool, args, '', False, 'cleanup_preview_unavailable')
            return 'Error: Disposable cleanup preview could not verify the selected project.'
        self._audit.log(tool, args, f"{len(result['candidates'])} cleanup candidates", True)
        return json.dumps(result)

    async def hetzner_list_images(self, account: str = "") -> str:
        """List snapshots and backups in the selected project."""
        return await self._read_hetzner_images('hetzner_list_images', account, {})

    async def hetzner_get_image(self, image_id: int, account: str = "") -> str:
        """Read one snapshot or backup in the selected project."""
        return await self._read_hetzner_images(
            'hetzner_get_image', account, {'image_id': image_id},
        )

    async def _read_hetzner_images(
        self, tool: str, account: str, args: dict[str, Any],
    ) -> str:
        from servonaut.services.hetzner_service import (
            HetznerImageNotFoundError,
            HetznerNotConfiguredError,
            HetznerSDKMissingError,
        )
        from servonaut.utils.hetzner_images import format_image, format_image_list
        from servonaut.utils.markup import single_line_text

        self._with_account(args, self._hetzner_audit_account(account))
        allowed, reason = self._guard.check_tool(tool)
        if not allowed:
            self._audit.log(tool, args, '', False, reason)
            return f"Blocked: {reason}"

        detail = 'image_id' in args
        image_id = args.get('image_id')
        if detail and (type(image_id) is not int or image_id < 1):
            self._audit.log(tool, args, '', False, 'validation: invalid image ID')
            return "Error: image_id must be a positive integer."
        if not isinstance(account, str) or (account and not account.strip()):
            self._audit.log(tool, args, '', False, 'validation: invalid account label')
            return "Error: account must be a project label."

        refusal = self._hetzner_refusal(tool, args, account)
        if refusal:
            return refusal
        try:
            project, service = self._hetzner_project(account)
            args['account'] = project
            if detail:
                result = format_image(await service.get_server_image(image_id))
                summary = f"image {image_id}"
            else:
                images = await service.list_server_images()
                result = format_image_list(images)
                summary = f"{len(images)} images"
        except UnknownAccountError as exc:
            return self._hetzner_audit_account_refused(tool, args, exc)
        except HetznerImageNotFoundError as exc:
            self._audit.log(tool, args, '', False, 'image_not_found')
            return f"Error: {exc} in the selected Hetzner project."
        except (HetznerNotConfiguredError, HetznerSDKMissingError) as exc:
            self._audit.log(tool, args, '', False, 'hetzner_unavailable')
            return f"Error: {single_line_text(str(exc))}"
        except Exception as exc:
            fault = tool_failure(exc, tool)
            self._audit.log(tool, args, '', False, f"api_error: {fault.detail}")
            return f"Error reading Hetzner images: {single_line_text(fault.text)}"

        self._audit.log(tool, args, summary, True)
        return f"Hetzner project {single_line_text(project)}\n{result}"

    async def hetzner_create_snapshot(
        self, server_id: int, description: str, labels: dict[str, str] | None = None,
        account: str = "", confirm: str = "",
    ) -> str:
        return await self._write_hetzner_image(
            "hetzner_create_snapshot", "create", account, confirm,
            dict(server_id=server_id, description=description, labels=labels),
        )

    async def hetzner_update_image(
        self, image_id: int, description: str | None = None,
        labels: dict[str, str] | None = None, account: str = "", confirm: str = "",
    ) -> str:
        return await self._write_hetzner_image(
            "hetzner_update_image", "update", account, confirm,
            dict(image_id=image_id, description=description, labels=labels),
        )

    async def hetzner_set_image_protection(
        self, image_id: int, delete_protected: bool, account: str = "", confirm: str = "",
    ) -> str:
        return await self._write_hetzner_image(
            "hetzner_set_image_protection", "protect", account, confirm,
            dict(image_id=image_id, delete=delete_protected),
        )

    async def hetzner_delete_image(
        self, image_id: int, account: str = "", confirm: str = "",
    ) -> str:
        return await self._write_hetzner_image(
            "hetzner_delete_image", "delete", account, confirm, dict(image_id=image_id),
        )

    async def hetzner_convert_backup(
        self, image_id: int, account: str = "", confirm: str = "",
    ) -> str:
        return await self._write_hetzner_image(
            "hetzner_convert_backup", "convert", account, confirm, dict(image_id=image_id),
        )

    async def hetzner_clone_snapshot(
        self, image_id: int, name: str, server_type: str | None = None,
        location: str | None = None, ssh_keys: list[str] | None = None,
        allow_no_ssh_keys: bool = False, account: str = "", confirm: str = "",
    ) -> str:
        return await self._write_hetzner_image(
            "hetzner_clone_snapshot", "clone", account, confirm,
            dict(image_id=image_id, name=name, server_type=server_type, location=location,
                 ssh_keys=ssh_keys, allow_no_ssh_keys=allow_no_ssh_keys),
        )

    async def hetzner_rebuild_server(self, server_id: int, image_id: int, account: str = "", confirm: str = "") -> str:
        return await self._write_hetzner_image(
            "hetzner_rebuild_server", "rebuild", account, confirm,
            dict(server_id=server_id, image_id=image_id),
        )

    async def hetzner_get_rebuild_status(
        self, server_id: int, action_id: int | None = None, image_id: int | None = None,
        marker: str | None = None, account: str = "",
    ) -> str:
        return await self._get_hetzner_image_status(
            "hetzner_get_rebuild_status", "get_rebuild_status", account,
            dict(server_id=server_id, action_id=action_id, image_id=image_id, marker=marker),
        )

    async def hetzner_get_snapshot_status(
        self, server_id: int, action_id: int | None = None, image_id: int | None = None,
        marker: str | None = None, account: str = "",
    ) -> str:
        return await self._get_hetzner_image_status(
            "hetzner_get_snapshot_status", "get_snapshot_status", account,
            dict(server_id=server_id, action_id=action_id, image_id=image_id, marker=marker),
        )

    async def hetzner_get_clone_status(
        self, name: str, action_id: int | None = None, server_id: int | None = None,
        marker: str | None = None, image_id: int | None = None, account: str = "",
    ) -> str:
        return await self._get_hetzner_image_status(
            "hetzner_get_clone_status", "get_clone_status", account,
            dict(name=name, action_id=action_id, server_id=server_id, marker=marker,
                 image_id=image_id),
        )

    async def hetzner_get_image_action_status(
        self, image_id: int, action_id: int, account: str = "",
    ) -> str:
        return await self._get_hetzner_image_status(
            "hetzner_get_image_action_status", "get_image_action_status", account,
            dict(image_id=image_id, action_id=action_id),
        )

    def _hetzner_project(self, account: str) -> tuple[str, Any]:
        if self._accounts is not None and self._accounts.configured_accounts("hetzner"):
            ref = self._accounts.account("hetzner", account or None)
            return ref.label, self._accounts.service("hetzner", ref.label)
        service = self._account_service("hetzner", account, self._hetzner_service)
        return primary_label("hetzner", self._config_manager.get()), service

    def _hetzner_audit_account(self, account: str) -> str:
        """Find the configured label for an audit before looking up a usable service."""
        if not isinstance(account, str) or (account and not account.strip()):
            return ""
        wanted = account.strip().lower()
        if self._accounts is not None:
            configured = self._accounts.configured_accounts("hetzner")
            for ref in configured:
                matches = ref.key == wanted if wanted else ref.primary
                if matches:
                    return ref.label
            if configured:
                return ""
        primary = primary_label("hetzner", self._config_manager.get())
        return primary if not wanted or wanted == primary.lower() else ""

    def _hetzner_audit_account_refused(self, tool: str, audit: dict, exc: UnknownAccountError) -> str:
        # An unknown caller-supplied label is not safe audit content.
        reason = "hetzner_unavailable" if isinstance(exc, AccountUnavailableError) else "validation: unknown account"
        self._audit.log(tool, audit, "", False, reason)
        return f"Error: {terminal_safe(str(exc))}"

    def _image_action_audit_args(
        self, account: str, arguments: dict[str, Any],
    ) -> dict[str, Any]:
        return self._with_account(
            audit_ids(arguments, "server_id", "image_id", "action_id"),
            self._hetzner_audit_account(account),
        )

    async def _write_hetzner_image(
        self, tool: str, operation: str, account: str, confirm: str, arguments: dict[str, Any],
    ) -> str:
        from servonaut.utils.markup import single_line_text

        audit_args = self._image_action_audit_args(account, arguments)
        allowed, reason = self._guard.check_tool(tool)
        if not allowed:
            self._audit.log(tool, audit_args, "", False, reason)
            return f"Blocked: {reason}"
        try:
            if not isinstance(confirm, str):
                raise ValueError("Confirm must be a token from the action preview.")
            if not isinstance(account, str) or (account and not account.strip()):
                raise ValueError("Account must be a project label.")
            refusal = self._hetzner_refusal(tool, audit_args, account)
            if refusal:
                return refusal
            project, service = self._hetzner_project(account)
            audit_args["account"] = project
            signature = json.dumps([tool, project, arguments], sort_keys=True)
            if not confirm:
                prepared = await prepare_image_action(
                    service, project, operation, json.loads(signature)[2],
                )
                return self._stage_hetzner_image_action(tool, audit_args, signature, service, prepared)
            prepared = self._confirm_hetzner_image_action(confirm, signature, service)
            receipt = await prepared.submit()
        except UnknownAccountError as exc:
            return self._hetzner_audit_account_refused(tool, audit_args, exc)
        except ConfirmationDenied as exc:
            self._audit.log(tool, audit_args, "", False, "confirm_denied")
            return f"Error: {single_line_text(str(exc))}"
        except ValueError as exc:
            self._audit.log(tool, audit_args, "", False, "validation")
            return f"Error: {single_line_text(str(exc))}"
        except Exception as exc:
            fault = tool_failure(exc, tool)
            self._audit.log(tool, audit_args, "", False, f"hetzner_image_error: {fault.detail}")
            return f"Error: {single_line_text(fault.text)}"
        return self._image_action_result(tool, audit_args, project, receipt)

    def _stage_hetzner_image_action(
        self, tool: str, audit_args: dict[str, Any], signature: str, service: Any,
        prepared: PreparedImageAction,
    ) -> str:
        now = time.monotonic()
        self._hetzner_image_confirm_staging = {
            token: entry for token, entry in self._hetzner_image_confirm_staging.items()
            if entry[0] > now
        }
        token = secrets.token_urlsafe(18)
        self._hetzner_image_confirm_staging[token] = (
            now + mutation_confirm_ttl_seconds(), signature, service, prepared,
        )
        self._audit.log(tool, audit_args, "", False, "confirmation_required")
        next_step = "Confirm the shown action with the user, then pass the token with the same arguments."
        if "marker" in prepared.preview:
            next_step += " Keep the project, target, and marker for a read-only status check if interrupted."
        return json.dumps({
            **prepared.preview,
            "status": "confirmation_required",
            "confirm": token,
            "next_step": next_step,
        }, default=str)

    def _confirm_hetzner_image_action(
        self, confirm: str, signature: str, service: Any,
    ) -> PreparedImageAction:
        # Consume before any provider call so a concurrent or lost reply cannot replay it.
        entry = self._hetzner_image_confirm_staging.pop(confirm, None)
        if entry is None or entry[0] <= time.monotonic():
            raise ConfirmationDenied("Confirmation token is unknown, expired, or already used.")
        _, expected, selected_service, prepared = entry
        if expected != signature or selected_service is not service:
            raise ConfirmationDenied("The project or action changed. Request a fresh preview.")
        return prepared

    async def _get_hetzner_image_status(
        self, tool: str, method: str, account: str, arguments: dict[str, Any],
    ) -> str:
        from servonaut.utils.markup import single_line_text

        audit_args = self._image_action_audit_args(account, arguments)
        allowed, reason = self._guard.check_tool(tool)
        if not allowed:
            self._audit.log(tool, audit_args, "", False, reason)
            return f"Blocked: {reason}"
        try:
            if not isinstance(account, str) or (account and not account.strip()):
                raise ValueError("Account must be a project label.")
            self._validate_image_status(method, arguments)
            refusal = self._hetzner_refusal(tool, audit_args, account)
            if refusal:
                return refusal
            project, service = self._hetzner_project(account)
            audit_args["account"] = project
            receipt = await getattr(service, method)(**arguments)
        except UnknownAccountError as exc:
            return self._hetzner_audit_account_refused(tool, audit_args, exc)
        except Exception as exc:
            fault = tool_failure(exc, tool)
            self._audit.log(tool, audit_args, "", False, f"hetzner_image_status_error: {fault.detail}")
            return f"Error: {single_line_text(fault.text)}"
        return self._image_action_result(tool, audit_args, project, receipt)

    @staticmethod
    def _validate_image_status(method: str, arguments: dict[str, Any]) -> None:
        if method == "get_image_action_status":
            validate_positive_id(arguments["image_id"], "Image ID")
            validate_positive_id(arguments["action_id"], "Action ID")
            return
        options = {key: arguments[key] for key in ("action_id", "image_id", "marker")}
        if method in {"get_snapshot_status", "get_rebuild_status"}:
            validate_positive_id(arguments["server_id"], "Server ID")
        else:
            options["server_id"] = arguments["server_id"]
        validate_reconciliation(**options)

    def _image_action_result(
        self, tool: str, audit_args: dict[str, Any], project: str, receipt: dict[str, Any],
    ) -> str:
        status = receipt["status"]
        self._audit.log(tool, audit_args, status, status not in {"failed", "unknown"})
        return json.dumps(image_action_receipt(project, receipt), default=str)

    async def hetzner_list_volumes(self, account: str = "") -> str:
        """List block volumes in the selected project."""
        return await self._read_hetzner_volume("list_volumes", account, {})

    async def hetzner_get_volume(self, volume_id: int, account: str = "") -> str:
        """Inspect a block volume by project ID."""
        return await self._read_hetzner_volume("get_volume", account, {"volume_id": volume_id})

    async def hetzner_list_pending_volume_actions(self, account: str = "") -> str:
        """Find unresolved submissions in the selected project."""
        return await self._read_hetzner_volume("list_pending_volume_actions", account, {})

    async def hetzner_get_volume_action_status(
        self, operation: str, target: str, marker: str | None = None, account: str = "",
    ) -> str:
        """Check a submitted action in the original project."""
        return await self._read_hetzner_volume(
            "get_volume_action_status", account, dict(operation=operation, target=target, marker=marker),
        )

    async def hetzner_create_volume(
        self, name: str, size: int, location: str, account: str = "", confirm: str = "",
    ) -> str:
        return await self._write_hetzner_volume(
            "hetzner_create_volume", "create", account, confirm, dict(name=name, size=size, location=location),
        )

    async def hetzner_attach_volume(
        self, volume_id: int, server_id: int, account: str = "", confirm: str = "",
    ) -> str:
        return await self._write_hetzner_volume(
            "hetzner_attach_volume", "attach", account, confirm, dict(volume_id=volume_id, server_id=server_id),
        )

    async def hetzner_detach_volume(self, volume_id: int, account: str = "", confirm: str = "") -> str:
        return await self._write_hetzner_volume(
            "hetzner_detach_volume", "detach", account, confirm, dict(volume_id=volume_id),
        )

    async def hetzner_grow_volume(
        self, volume_id: int, size: int, account: str = "", confirm: str = "",
    ) -> str:
        return await self._write_hetzner_volume(
            "hetzner_grow_volume", "grow", account, confirm, dict(volume_id=volume_id, size=size),
        )

    async def hetzner_rename_volume(
        self, volume_id: int, name: str, account: str = "", confirm: str = "",
    ) -> str:
        return await self._write_hetzner_volume(
            "hetzner_rename_volume", "rename", account, confirm, dict(volume_id=volume_id, name=name),
        )

    async def hetzner_set_volume_protection(
        self, volume_id: int, delete: bool, account: str = "", confirm: str = "",
    ) -> str:
        return await self._write_hetzner_volume(
            "hetzner_set_volume_protection", "protect", account, confirm, dict(volume_id=volume_id, delete=delete),
        )

    async def hetzner_delete_volume(self, volume_id: int, account: str = "", confirm: str = "") -> str:
        return await self._write_hetzner_volume(
            "hetzner_delete_volume", "delete", account, confirm, dict(volume_id=volume_id),
        )

    async def _read_hetzner_volume(self, method: str, account: str, arguments: dict[str, Any]) -> str:
        from servonaut.utils.markup import single_line_text

        tool = f"hetzner_{method}"
        audit_args = self._volume_audit_args(account, arguments)
        allowed, reason = self._guard.check_tool(tool)
        if not allowed:
            self._audit.log(tool, audit_args, "", False, reason)
            return f"Blocked: {reason}"
        try:
            if "volume_id" in arguments:
                validate_positive_id(arguments["volume_id"], "Volume ID")
            self._validate_volume_account(account)
            refusal = self._hetzner_refusal(tool, audit_args, account)
            if refusal:
                return refusal
            project, service = self._hetzner_project(account)
            audit_args["account"] = project
            result = await getattr(service, method)(**arguments)
        except UnknownAccountError as exc:
            return self._account_refused(tool, audit_args, exc)
        except ValueError as exc:
            self._audit.log(tool, audit_args, "", False, "validation")
            return f"Error: {single_line_text(str(exc))}"
        except Exception as exc:
            fault = tool_failure(exc, tool)
            self._audit.log(tool, audit_args, "", False, f"hetzner_volume_read_error: {fault.detail}")
            return f"Error: {single_line_text(fault.text)}"

        field = {"list_volumes": "volumes", "get_volume": "volume", "list_pending_volume_actions": "actions"}
        if method in field:
            self._audit.log(tool, audit_args, "", True)
            return json.dumps({"account": project, field[method]: result})
        return self._hetzner_volume_receipt(tool, audit_args, project, result)

    @staticmethod
    def _validate_volume_account(account: str) -> None:
        if not isinstance(account, str) or (account and not account.strip()):
            raise ValueError("Account must be a project label.")

    def _volume_audit_args(self, account: str, arguments: dict[str, Any]) -> dict[str, Any]:
        return self._with_account(audit_ids(arguments, "volume_id", "server_id"), self._hetzner_audit_account(account))

    @staticmethod
    def _volume_review_audit_args(operation: str, arguments: dict[str, Any]) -> dict[str, Any]:
        from servonaut.services.hetzner_volume_api import volume_arguments

        reviewed = volume_arguments(operation, arguments)
        audit = {key: reviewed[key] for key in ("name", "size", "delete") if key in reviewed}
        location = reviewed.get("location")
        if location and re.fullmatch(r"[a-z][a-z0-9-]{0,31}", location):
            audit["location"] = location
        return audit

    async def _write_hetzner_volume(
        self, tool: str, operation: str, account: str, confirm: str, arguments: dict[str, Any],
    ) -> str:
        from servonaut.utils.markup import single_line_text

        audit_args = self._volume_audit_args(account, arguments)
        allowed, reason = self._guard.check_tool(tool)
        if not allowed:
            self._audit.log(tool, audit_args, "", False, reason)
            return f"Blocked: {reason}"
        try:
            entry = self._take_hetzner_volume_confirmation(confirm)
            self._validate_volume_account(account)
            refusal = self._hetzner_refusal(tool, audit_args, account)
            if refusal:
                return refusal
            project, service = self._hetzner_project(account)
            audit_args["account"] = project
            signature = canonical_volume_json([operation, project, arguments])
            if entry is None:
                preview = await service.prepare_volume_action(operation, **arguments)
                audit_args.update(self._volume_review_audit_args(operation, arguments))
                return self._stage_hetzner_volume(tool, audit_args, signature, service, project, preview)
            _, expected, selected_service, preview_json = entry
            if expected != signature or selected_service is not service:
                raise ConfirmationDenied("The project or action changed. Request a fresh preview.")
            audit_args.update(self._volume_review_audit_args(operation, arguments))
            result = await service.apply_volume_action(operation, expected=json.loads(preview_json), **arguments)
        except UnknownAccountError as exc:
            return self._hetzner_audit_account_refused(tool, audit_args, exc)
        except ConfirmationDenied as exc:
            self._audit.log(tool, audit_args, "", False, "confirm_denied")
            return f"Error: {single_line_text(str(exc))}"
        except ValueError as exc:
            self._audit.log(tool, audit_args, "", False, "validation")
            return f"Error: {single_line_text(str(exc))}"
        except Exception as exc:
            fault = tool_failure(exc, tool)
            self._audit.log(tool, audit_args, "", False, f"hetzner_volume_write_error: {fault.detail}")
            return f"Error: {single_line_text(fault.text)}"
        return self._hetzner_volume_receipt(tool, audit_args, project, result)

    def _take_hetzner_volume_confirmation(self, confirm: str) -> tuple[float, str, Any, str] | None:
        if not isinstance(confirm, str):
            raise ValueError("Confirm must be a token from the action preview.")
        if not confirm:
            return None
        # Remove it before resolving the project or awaiting any provider call.
        entry = self._hetzner_volume_confirm_staging.pop(confirm, None)
        if entry is None or entry[0] <= time.monotonic():
            raise ConfirmationDenied("Confirmation token is unknown, expired, or already used.")
        return entry

    def _stage_hetzner_volume(
        self, tool: str, audit_args: dict[str, Any], signature: str, service: Any,
        project: str, preview: dict[str, Any],
    ) -> str:
        now = time.monotonic()
        self._hetzner_volume_confirm_staging = {
            token: entry for token, entry in self._hetzner_volume_confirm_staging.items() if entry[0] > now
        }
        token = secrets.token_urlsafe(18)
        self._hetzner_volume_confirm_staging[token] = (
            now + mutation_confirm_ttl_seconds(), signature, service, canonical_volume_json(preview),
        )
        self._audit.log(tool, audit_args, "", False, "confirmation_required")
        return json.dumps({
            **volume_review(project, preview),
            "status": "confirmation_required",
            "confirm": token,
            "next_step": "Review the action with the user, then pass the token with the same arguments.",
        })

    def _hetzner_volume_receipt(
        self, tool: str, audit_args: dict[str, Any], project: str, result: dict[str, Any],
    ) -> str:
        status = result["status"]
        self._audit.log(tool, audit_args, status, status not in {"failed", "unknown", "not_sent"})
        return json.dumps(volume_receipt(project, result))

    async def hetzner_create_ssh_key(
        self, name: str, public_key: str, account: str = "",
    ) -> str:
        """Register a new SSH public key with Hetzner Cloud."""
        # public_key intentionally not logged
        payload = self._with_account({'name': name}, account)
        refusal = self._hetzner_refusal(
            'hetzner_create_ssh_key', payload, account,
        )
        if refusal:
            return refusal

        allowed, reason = self._guard.check_tool('hetzner_create_ssh_key')
        if not allowed:
            self._audit.log('hetzner_create_ssh_key', payload, '', False, reason)
            return f"Blocked: {reason}"

        try:
            service = self._account_service('hetzner', account, self._hetzner_service)
        except UnknownAccountError as exc:
            return self._account_refused('hetzner_create_ssh_key', payload, exc)

        try:
            key = await service.create_ssh_key(name, public_key)
        except ValueError as exc:
            self._audit.log(
                'hetzner_create_ssh_key', payload, '', False, f"validation: {exc}",
            )
            return f"Error: {exc}"
        except Exception as exc:
            fault = tool_failure(exc, 'hetzner_create_ssh_key')
            self._audit.log(
                'hetzner_create_ssh_key', payload, '', False, f"api_error: {fault.detail}",
            )
            return f"Error registering SSH key {name!r}: {fault.text}"

        result = (
            f"Registered SSH key {key.get('name')!r} "
            f"(id={key.get('id')}, fingerprint={key.get('fingerprint')})."
        )
        self._audit.log('hetzner_create_ssh_key', payload, result, True)
        return result

    async def hetzner_delete_ssh_key(self, identifier: str, account: str = "") -> str:
        """Delete a Hetzner Cloud SSH key by name or numeric ID."""
        payload = self._with_account({'identifier': identifier}, account)
        refusal = self._hetzner_refusal('hetzner_delete_ssh_key', payload, account)
        if refusal:
            return refusal

        allowed, reason = self._guard.check_tool('hetzner_delete_ssh_key')
        if not allowed:
            self._audit.log(
                'hetzner_delete_ssh_key', payload, '', False, reason,
            )
            return f"Blocked: {reason}"

        try:
            service = self._account_service('hetzner', account, self._hetzner_service)
        except UnknownAccountError as exc:
            return self._account_refused('hetzner_delete_ssh_key', payload, exc)

        try:
            await service.delete_ssh_key(identifier)
        except ValueError as exc:
            self._audit.log(
                'hetzner_delete_ssh_key', payload, '', False,
                f"validation: {exc}",
            )
            return f"Error: {exc}"
        except Exception as exc:
            fault = tool_failure(exc, 'hetzner_delete_ssh_key')
            self._audit.log(
                'hetzner_delete_ssh_key', payload, '', False,
                f"api_error: {fault.detail}",
            )
            return f"Error deleting Hetzner SSH key {identifier!r}: {fault.text}"

        result = f"Deleted Hetzner SSH key {identifier!r}."
        self._audit.log('hetzner_delete_ssh_key', payload, result, True)
        return result

    async def hetzner_list_firewalls(self, account: str = "") -> str:
        """List the rules and assignments of firewalls in one project."""
        return await self._read_hetzner_firewall("list_firewalls", account, {})

    async def hetzner_get_firewall(self, firewall_id: int, account: str = "") -> str:
        """Read a firewall's rules, assignments, and effective server IDs."""
        return await self._read_hetzner_firewall("get_firewall", account, {"firewall_id": firewall_id})

    async def hetzner_get_firewall_action_status(
        self, receipt: dict[str, Any] | None = None, account: str = "", firewall_id: int | None = None,
    ) -> str:
        """Read a receipt or recover a previously submitted deletion by exact ID."""
        return await self._read_hetzner_firewall(
            "get_firewall_action_status", account, {"receipt": receipt, "firewall_id": firewall_id},
        )

    async def hetzner_create_firewall(
        self, name: str, rules: list[dict[str, Any]], account: str = "", confirm: str = "",
    ) -> str:
        return await self._write_hetzner_firewall(
            "hetzner_create_firewall", "create", account, confirm, {"name": name, "rules": rules},
        )

    async def hetzner_set_firewall_rules(
        self, firewall_id: int, rules: list[dict[str, Any]], account: str = "", confirm: str = "",
    ) -> str:
        return await self._write_hetzner_firewall(
            "hetzner_set_firewall_rules", "set_rules", account, confirm,
            {"firewall_id": firewall_id, "rules": rules},
        )

    async def hetzner_apply_firewall(
        self, firewall_id: int, resource: dict[str, Any], account: str = "", confirm: str = "",
    ) -> str:
        return await self._write_hetzner_firewall(
            "hetzner_apply_firewall", "apply", account, confirm, {"firewall_id": firewall_id, "resource": resource},
        )

    async def hetzner_remove_firewall(
        self, firewall_id: int, resource: dict[str, Any], account: str = "", confirm: str = "",
    ) -> str:
        return await self._write_hetzner_firewall(
            "hetzner_remove_firewall", "remove", account, confirm, {"firewall_id": firewall_id, "resource": resource},
        )

    async def hetzner_delete_firewall(self, firewall_id: int, account: str = "", confirm: str = "") -> str:
        return await self._write_hetzner_firewall(
            "hetzner_delete_firewall", "delete", account, confirm, {"firewall_id": firewall_id},
        )

    def _firewall_project(self, account: str) -> tuple[str, Any]:
        if self._accounts is not None and self._accounts.configured_accounts("hetzner"):
            ref = self._accounts.account("hetzner", account or None)
            return ref.label, self._accounts.service("hetzner", ref.label)
        service = self._account_service("hetzner", account, self._hetzner_service)
        return primary_label("hetzner", self._config_manager.get()), service

    @staticmethod
    def _validate_firewall_account(account: str) -> None:
        if not isinstance(account, str) or (account and not account.strip()):
            raise ValueError("Account must be a project label.")

    def _firewall_audit_args(self, account: str, arguments: dict[str, Any]) -> dict[str, Any]:
        return self._with_account(audit_ids(arguments, "firewall_id"), self._hetzner_audit_account(account))

    async def _read_hetzner_firewall(self, method: str, account: str, arguments: dict[str, Any]) -> str:
        from servonaut.utils.markup import single_line_text

        tool = f"hetzner_{method}"
        audit_args = self._firewall_audit_args(account, arguments)
        allowed, reason = self._guard.check_tool(tool)
        if not allowed:
            self._audit.log(tool, audit_args, "", False, reason)
            return f"Blocked: {reason}"
        try:
            self._validate_firewall_account(account)
            if method == "get_firewall_action_status":
                arguments = {key: value for key, value in arguments.items() if value is not None}
                if len(arguments) != 1:
                    raise ValueError("Pass exactly one of receipt or firewall_id.")
                if "receipt" in arguments:
                    account = firewall_receipt_account(arguments["receipt"], account or None)
            refusal = self._hetzner_refusal(tool, audit_args, account)
            if refusal:
                return refusal
            project, service = self._firewall_project(account)
            audit_args["account"] = project
            lookup = (
                "get_firewall_delete_status" if method == "get_firewall_action_status" and "firewall_id" in arguments
                else method
            )
            result = await getattr(service, lookup)(**arguments)
        except UnknownAccountError as exc:
            return self._hetzner_audit_account_refused(tool, audit_args, exc)
        except ValueError as exc:
            self._audit.log(tool, audit_args, "", False, "validation")
            return f"Error: {single_line_text(str(exc))}"
        except Exception as exc:
            fault = tool_failure(exc, tool)
            self._audit.log(tool, audit_args, "", False, f"hetzner_firewall_read_error: {fault.detail}")
            return f"Error: {single_line_text(fault.text)}"
        if method == "get_firewall_action_status":
            return self._firewall_receipt(tool, audit_args, project, result)
        field = "firewalls" if method == "list_firewalls" else "firewall"
        self._audit.log(tool, audit_args, "", True)
        return json.dumps({"account": project, field: result})

    async def _write_hetzner_firewall(
        self, tool: str, operation: str, account: str, confirm: str, arguments: dict[str, Any],
    ) -> str:
        from servonaut.utils.markup import single_line_text

        audit_args = self._firewall_audit_args(account, arguments)
        allowed, reason = self._guard.check_tool(tool)
        if not allowed:
            self._audit.log(tool, audit_args, "", False, reason)
            return f"Blocked: {reason}"
        try:
            entry = self._take_firewall_confirmation(confirm)
            self._validate_firewall_account(account)
            refusal = self._hetzner_refusal(tool, audit_args, account)
            if refusal:
                return refusal
            project, service = self._firewall_project(account)
            audit_args["account"] = project
            signature = json.dumps([project, operation, arguments], sort_keys=True, allow_nan=False)
            if entry is None:
                preview = await service.prepare_firewall_action(operation, **arguments)
                return self._stage_firewall_confirmation(tool, audit_args, signature, service, project, preview)
            _, expected, staged_service, preview_json = entry
            if expected != signature or staged_service is not service:
                raise ConfirmationDenied("The project or action changed. Request a fresh preview.")
            result = await service.apply_firewall_action(operation, expected=json.loads(preview_json), **arguments)
        except UnknownAccountError as exc:
            return self._hetzner_audit_account_refused(tool, audit_args, exc)
        except ConfirmationDenied as exc:
            self._audit.log(tool, audit_args, "", False, "confirm_denied")
            return f"Error: {single_line_text(str(exc))}"
        except ValueError as exc:
            self._audit.log(tool, audit_args, "", False, "validation")
            return f"Error: {single_line_text(str(exc))}"
        except Exception as exc:
            fault = tool_failure(exc, tool)
            self._audit.log(tool, audit_args, "", False, f"hetzner_firewall_write_error: {fault.detail}")
            return f"Error: {single_line_text(fault.text)}"
        return self._firewall_receipt(tool, audit_args, project, result)

    def _take_firewall_confirmation(self, confirm: str) -> tuple[float, str, Any, str] | None:
        if not isinstance(confirm, str):
            raise ValueError("Confirm must be a token from the action preview.")
        if not confirm:
            return None
        # Consume consent before project resolution or any provider request.
        entry = self._firewall_confirm_staging.pop(confirm, None)
        if entry is None or entry[0] <= time.monotonic():
            raise ConfirmationDenied("Confirmation is unknown, expired, or already used.")
        return entry

    def _stage_firewall_confirmation(
        self, tool: str, audit_args: dict[str, Any], signature: str, service: Any,
        project: str, preview: dict[str, Any],
    ) -> str:
        now = time.monotonic()
        self._firewall_confirm_staging = {
            token: entry for token, entry in self._firewall_confirm_staging.items() if entry[0] > now
        }
        token = secrets.token_urlsafe(18)
        self._firewall_confirm_staging[token] = (
            now + mutation_confirm_ttl_seconds(), signature, service, json.dumps(preview, allow_nan=False),
        )
        self._audit.log(tool, audit_args, "", False, "confirmation_required")
        return json.dumps({
            **firewall_review(project, preview),
            "status": "confirmation_required",
            "confirm": token,
            "next_step": "Review the shown changes with the user, then pass the token with the same arguments.",
        })

    def _firewall_receipt(
        self, tool: str, audit_args: dict[str, Any], project: str, result: dict[str, Any],
    ) -> str:
        status = result["status"]
        self._audit.log(tool, audit_args, status, status not in FIREWALL_ACTION_ERRORS)
        return json.dumps(firewall_receipt(project, result))


    async def hetzner_list_floating_ips(self, account: str = "") -> str:
        return await self._read_hetzner_floating_ip("list_floating_ips", account, {})

    async def hetzner_get_floating_ip(self, floating_ip_id: int, account: str = "") -> str:
        return await self._read_hetzner_floating_ip("get_floating_ip", account, {"floating_ip_id": floating_ip_id})

    async def hetzner_list_pending_floating_ip_actions(self, account: str = "") -> str:
        return await self._read_hetzner_floating_ip("list_pending_floating_ip_actions", account, {})

    async def hetzner_get_floating_ip_action_status(
        self, operation: str, target: str, marker: str | None = None, account: str = "",
    ) -> str:
        return await self._read_hetzner_floating_ip(
            "get_floating_ip_action_status", account, {"operation": operation, "target": target, "marker": marker},
        )

    async def hetzner_allocate_floating_ip(
        self, name: str, family: str, home_location: str, account: str = "", confirm: str = "",
    ) -> str:
        return await self._write_hetzner_floating_ip(
            "hetzner_allocate_floating_ip", "allocate", account, confirm,
            {"name": name, "family": family, "home_location": home_location},
        )

    async def hetzner_assign_floating_ip(
        self, floating_ip_id: int, server_id: int, account: str = "", confirm: str = "",
    ) -> str:
        return await self._write_hetzner_floating_ip(
            "hetzner_assign_floating_ip", "assign", account, confirm,
            {"floating_ip_id": floating_ip_id, "server_id": server_id},
        )

    async def hetzner_unassign_floating_ip(self, floating_ip_id: int, account: str = "", confirm: str = "") -> str:
        return await self._write_hetzner_floating_ip(
            "hetzner_unassign_floating_ip", "unassign", account, confirm, {"floating_ip_id": floating_ip_id},
        )

    async def hetzner_move_floating_ip(
        self, floating_ip_id: int, server_id: int, account: str = "", confirm: str = "",
    ) -> str:
        return await self._write_hetzner_floating_ip(
            "hetzner_move_floating_ip", "move", account, confirm,
            {"floating_ip_id": floating_ip_id, "server_id": server_id},
        )

    async def hetzner_set_floating_ip_protection(
        self, floating_ip_id: int, delete: bool, account: str = "", confirm: str = "",
    ) -> str:
        return await self._write_hetzner_floating_ip(
            "hetzner_set_floating_ip_protection", "protect", account, confirm,
            {"floating_ip_id": floating_ip_id, "delete": delete},
        )

    async def hetzner_release_floating_ip(self, floating_ip_id: int, account: str = "", confirm: str = "") -> str:
        return await self._write_hetzner_floating_ip(
            "hetzner_release_floating_ip", "release", account, confirm, {"floating_ip_id": floating_ip_id},
        )

    def _floating_ip_project(self, account: str) -> tuple[str, Any]:
        if self._accounts is not None and self._accounts.configured_accounts("hetzner"):
            ref = self._accounts.account("hetzner", account or None)
            return ref.label, self._accounts.service("hetzner", ref.label)
        service = self._account_service("hetzner", account, self._hetzner_service)
        return primary_label("hetzner", self._config_manager.get()), service

    @staticmethod
    def _validate_floating_ip_account(account: str) -> None:
        if not isinstance(account, str) or (account and not account.strip()):
            raise ValueError("Account must be a project label.")

    def _floating_ip_audit_args(self, account: str, arguments: dict[str, Any]) -> dict[str, Any]:
        return self._with_account(audit_ids(arguments, "floating_ip_id", "server_id"),
                                  self._hetzner_audit_account(account))

    async def _read_hetzner_floating_ip(self, method: str, account: str, arguments: dict[str, Any]) -> str:
        from servonaut.utils.markup import single_line_text

        tool = f"hetzner_{method}"
        audit_args = self._floating_ip_audit_args(account, arguments)
        allowed, reason = self._guard.check_tool(tool)
        if not allowed:
            self._audit.log(tool, audit_args, "", False, reason)
            return f"Blocked: {reason}"
        try:
            self._validate_floating_ip_account(account)
            refusal = self._hetzner_refusal(tool, audit_args, account)
            if refusal:
                return refusal
            project, service = self._floating_ip_project(account)
            audit_args["account"] = project
            result = await getattr(service, method)(**arguments)
        except UnknownAccountError as exc:
            return self._account_refused(tool, audit_args, exc)
        except ValueError as exc:
            self._audit.log(tool, audit_args, "", False, "validation")
            return f"Error: {single_line_text(str(exc))}"
        except Exception as exc:
            fault = tool_failure(exc, tool)
            self._audit.log(tool, audit_args, "", False, f"hetzner_floating_ip_read_error: {fault.detail}")
            return f"Error: {single_line_text(fault.text)}"
        fields = {"list_floating_ips": "floating_ips", "get_floating_ip": "floating_ip",
                  "list_pending_floating_ip_actions": "actions"}
        if method in fields:
            self._audit.log(tool, audit_args, "", True)
            return json.dumps({"account": project, fields[method]: result})
        return self._floating_ip_receipt(tool, audit_args, project, result)

    async def _write_hetzner_floating_ip(
        self, tool: str, operation: str, account: str, confirm: str, arguments: dict[str, Any],
    ) -> str:
        from servonaut.utils.markup import single_line_text

        audit_args = self._floating_ip_audit_args(account, arguments)
        allowed, reason = self._guard.check_tool(tool)
        if not allowed:
            self._audit.log(tool, audit_args, "", False, reason)
            return f"Blocked: {reason}"
        try:
            entry = self._take_floating_ip_confirmation(confirm)
            self._validate_floating_ip_account(account)
            refusal = self._hetzner_refusal(tool, audit_args, account)
            if refusal:
                return refusal
            project, service = self._floating_ip_project(account)
            audit_args["account"] = project
            signature = json.dumps([project, operation, arguments], sort_keys=True, allow_nan=False)
            if entry is None:
                preview = await service.prepare_floating_ip_action(operation, **arguments)
                return self._stage_floating_ip_confirmation(tool, audit_args, signature, service, project, preview)
            _, expected, staged_service, preview_json = entry
            if expected != signature or staged_service is not service:
                raise ConfirmationDenied("The project or Floating IP action changed. Request a fresh preview.")
            result = await service.apply_floating_ip_action(operation, expected=json.loads(preview_json), **arguments)
        except UnknownAccountError as exc:
            return self._hetzner_audit_account_refused(tool, audit_args, exc)
        except ConfirmationDenied as exc:
            self._audit.log(tool, audit_args, "", False, "confirm_denied")
            return f"Error: {single_line_text(str(exc))}"
        except ValueError as exc:
            self._audit.log(tool, audit_args, "", False, "validation")
            return f"Error: {single_line_text(str(exc))}"
        except Exception as exc:
            fault = tool_failure(exc, tool)
            self._audit.log(tool, audit_args, "", False, f"hetzner_floating_ip_write_error: {fault.detail}")
            return f"Error: {single_line_text(fault.text)}"
        return self._floating_ip_receipt(tool, audit_args, project, result)

    def _take_floating_ip_confirmation(self, confirm: str) -> tuple[float, str, Any, str] | None:
        if not isinstance(confirm, str):
            raise ValueError("Confirm must be a token from the action preview.")
        if not confirm:
            return None
        entry = self._floating_ip_confirm_staging.pop(confirm, None)
        if entry is None or entry[0] <= time.monotonic():
            raise ConfirmationDenied("Confirmation is unknown, expired, or already used.")
        return entry

    def _stage_floating_ip_confirmation(
        self, tool: str, audit_args: dict[str, Any], signature: str, service: Any, project: str, preview: dict[str, Any],
    ) -> str:
        now = time.monotonic()
        self._floating_ip_confirm_staging = {
            token: entry for token, entry in self._floating_ip_confirm_staging.items() if entry[0] > now
        }
        token = secrets.token_urlsafe(18)
        self._floating_ip_confirm_staging[token] = (
            now + mutation_confirm_ttl_seconds(), signature, service, json.dumps(preview, allow_nan=False),
        )
        self._audit.log(tool, audit_args, "", False, "confirmation_required")
        return json.dumps({
            **floating_ip_review(project, preview),
            "status": "confirmation_required", "confirm": token,
            "next_step": "Review the shown changes with the user, then pass the token with the same arguments.",
        })

    def _floating_ip_receipt(
        self, tool: str, audit_args: dict[str, Any], project: str, result: dict[str, Any],
    ) -> str:
        status = result["status"]
        self._audit.log(tool, audit_args, status, status not in FLOATING_IP_ERRORS)
        return json.dumps(floating_ip_receipt(project, result))


    async def hetzner_create_server(
        self,
        name: str,
        server_type: Optional[str] = None,
        image: Optional[str] = None,
        location: Optional[str] = None,
        ssh_keys: Optional[List[str]] = None,
        wait_until_running: bool = True,
        account: str = "",
        placement_group_id: int | None = None,
        confirm: str = "",
    ) -> str:
        """Create a Hetzner Cloud server (auto-registers in the fleet)."""
        if placement_group_id is not None or confirm != "":
            return await self._create_grouped_server(account, confirm, {
                'name': name, 'server_type': server_type, 'image': image,
                'location': location, 'ssh_keys': ssh_keys,
                'wait_until_running': wait_until_running, 'placement_group_id': placement_group_id,
            })
        payload = self._with_account({
            'name': name, 'server_type': server_type, 'image': image,
            'location': location, 'ssh_keys': ssh_keys,
            'wait_until_running': wait_until_running,
        }, account)
        refusal = self._hetzner_refusal(
            'hetzner_create_server', payload, account,
        )
        if refusal:
            return refusal

        allowed, reason = self._guard.check_tool('hetzner_create_server')
        if not allowed:
            self._audit.log('hetzner_create_server', payload, '', False, reason)
            return f"Blocked: {reason}"

        try:
            service = self._account_service('hetzner', account, self._hetzner_service)
        except UnknownAccountError as exc:
            return self._account_refused('hetzner_create_server', payload, exc)

        try:
            instance = await service.create_server(
                name=name,
                server_type=server_type,
                image=image,
                location=location,
                ssh_keys=ssh_keys,
                wait_until_running=wait_until_running,
            )
        except ValueError as exc:
            self._audit.log(
                'hetzner_create_server', payload, '', False, f"validation: {exc}",
            )
            return f"Error: {exc}"
        except Exception as exc:
            fault = tool_failure(exc, 'hetzner_create_server')
            self._audit.log(
                'hetzner_create_server', payload, '', False, f"api_error: {fault.detail}",
            )
            return f"Error creating Hetzner server {name!r}: {fault.text}"

        return self._hetzner_created_server_result(payload, instance)

    def _hetzner_created_server_result(self, payload: dict, instance: dict) -> str:
        result = (
            f"Created Hetzner server {instance.get('name')!r} "
            f"(id={instance.get('id')}, type={instance.get('type')}, "
            f"location={instance.get('region')}, "
            f"public_ip={instance.get('public_ip') or '-'}, "
            f"state={instance.get('state')}). "
            f"Auto-registered in the fleet — try 'check_status {instance.get('name')}'."
        )
        # Truncate audit row for the success path: instance dict can contain
        # noisy ``raw`` payloads on other providers; here we keep a focused
        # human-readable line.
        self._audit.log('hetzner_create_server', payload, result, True)
        return result

    async def hetzner_delete_server(self, identifier: str, account: str = "") -> str:
        """Delete a Hetzner Cloud server by ID or name."""
        payload = self._with_account({'identifier': identifier}, account)
        refusal = self._hetzner_refusal(
            'hetzner_delete_server', payload, account, any_account=True,
        )
        if refusal:
            return refusal

        allowed, reason = self._guard.check_tool('hetzner_delete_server')
        if not allowed:
            self._audit.log('hetzner_delete_server', payload, '', False, reason)
            return f"Blocked: {reason}"

        resolved = await self._hetzner_target('hetzner_delete_server', payload, identifier, account)
        if isinstance(resolved, str):
            return resolved
        service, server = resolved

        try:
            await service.delete_server(server)
        except ValueError as exc:
            self._audit.log(
                'hetzner_delete_server', payload, '', False, f"validation: {exc}",
            )
            return f"Error: {exc}"
        except Exception as exc:
            fault = tool_failure(exc, 'hetzner_delete_server')
            self._audit.log(
                'hetzner_delete_server', payload, '', False, f"api_error: {fault.detail}",
            )
            return f"Error deleting Hetzner server {identifier!r}: {fault.text}"

        result = f"Deleted Hetzner server {identifier!r}."
        self._audit.log('hetzner_delete_server', payload, result, True)
        return result

    # ------------------------------------------------------------------
    # Hetzner power management — boot / halt / reboot
    # ------------------------------------------------------------------

    async def _hetzner_target(
        self, tool_name: str, payload: Dict[str, Any], identifier: str, account: str,
    ):
        """``(service, identifier)`` for a call on one Hetzner server.

        The server's project is the ``account`` asked for, the project a
        ``<account>/`` qualifier names, or the project whose servers list
        it. A name that several projects use, or one no project lists, is
        refused (with one project, an unlisted name goes to it, as before).
        Returns the refusal message (already audited) instead of a pair
        when it cannot tell.
        """
        try:
            target = await self._provider_target('hetzner', identifier, account)
        except UnknownAccountError as exc:
            return self._account_refused(tool_name, payload, exc)
        except AmbiguousInstanceError as exc:
            return self._ambiguous(tool_name, payload, exc)
        except TargetNotFoundError as exc:
            return self._target_not_found(tool_name, payload, exc)
        if target is None:
            return self._hetzner_service, identifier
        self._target_args('hetzner', payload, account, target)
        return self._accounts.service('hetzner', target.account.label), target.reference

    async def _hetzner_lifecycle(
        self, tool_name: str, method: str, identifier: str, verb: str,
        account: str = "",
    ) -> str:
        """Shared handler for the four Hetzner power tools.

        Mirrors the create/delete handlers' structure:
        unavailable check → guard check → service dispatch → audit. Each
        public tool method is a one-liner that picks the underlying
        ``HetznerService`` method and the human-readable verb.
        """
        payload = self._with_account({'identifier': identifier}, account)
        refusal = self._hetzner_refusal(tool_name, payload, account, any_account=True)
        if refusal:
            return refusal

        allowed, reason = self._guard.check_tool(tool_name)
        if not allowed:
            self._audit.log(tool_name, payload, '', False, reason)
            return f"Blocked: {reason}"

        resolved = await self._hetzner_target(tool_name, payload, identifier, account)
        if isinstance(resolved, str):
            return resolved
        service, server = resolved

        try:
            await getattr(service, method)(server)
        except ValueError as exc:
            self._audit.log(
                tool_name, payload, '', False, f"validation: {exc}",
            )
            return f"Error: {exc}"
        except Exception as exc:
            fault = tool_failure(exc, tool_name)
            self._audit.log(
                tool_name, payload, '', False, f"api_error: {fault.detail}",
            )
            return f"Error: {verb} failed on {identifier!r}: {fault.text}"

        result = f"Hetzner server {identifier!r}: {verb}."
        self._audit.log(tool_name, payload, result, True)
        return result

    async def hetzner_power_on(self, identifier: str, account: str = "") -> str:
        return await self._hetzner_lifecycle(
            'hetzner_power_on', 'power_on', identifier, 'started', account,
        )

    async def hetzner_power_off(self, identifier: str, account: str = "") -> str:
        return await self._hetzner_lifecycle(
            'hetzner_power_off', 'power_off', identifier, 'powered off', account,
        )

    async def hetzner_shutdown(self, identifier: str, account: str = "") -> str:
        return await self._hetzner_lifecycle(
            'hetzner_shutdown', 'shutdown', identifier, 'shutdown sent', account,
        )

    async def hetzner_reboot(self, identifier: str, account: str = "") -> str:
        return await self._hetzner_lifecycle(
            'hetzner_reboot', 'reboot', identifier, 'reboot sent', account,
        )

    # ------------------------------------------------------------------
    # OVH instance lifecycle — create / delete / start / stop / reboot
    # ------------------------------------------------------------------

    def _ovh_unavailable(self, tool_name: str, payload: dict) -> str:
        """Return a uniform "not configured" message + audit row.

        Mirrors :meth:`_hetzner_unavailable` so the agent gets the same
        actionable hint regardless of which provider it's reaching for.
        """
        msg = (
            "OVHcloud is not configured. Set ovh.enabled=true and "
            "credentials in ~/.servonaut/config.json (or visit Settings → "
            "OVHcloud in the TUI)."
        )
        self._audit.log(tool_name, payload, msg, False, "not_configured")
        return msg

    async def ovh_create_instance(
        self,
        project_id: str,
        name: str,
        flavor_id: str,
        image_id: str,
        region: str,
        ssh_key_id: Optional[str] = None,
        account: str = "",
    ) -> str:
        """Create an OVH Public Cloud instance."""
        payload = self._with_account({
            'project_id': project_id, 'name': name,
            'flavor_id': flavor_id, 'image_id': image_id,
            'region': region, 'ssh_key_id': ssh_key_id,
        }, account)
        cloud_svc = getattr(self, '_ovh_cloud_service', None)
        refusal = self._ovh_refusal('ovh_create_instance', payload, account, cloud_svc)
        if refusal:
            return refusal

        allowed, reason = self._guard.check_tool('ovh_create_instance')
        if not allowed:
            self._audit.log('ovh_create_instance', payload, '', False, reason)
            return f"Blocked: {reason}"
        try:
            if self._names_account('ovh', account):
                cloud_svc = self._accounts.ovh_services(account).cloud
        except UnknownAccountError as exc:
            return self._account_refused('ovh_create_instance', payload, exc)

        try:
            result = await cloud_svc.create_instance(
                project_id=project_id,
                name=name,
                flavor_id=flavor_id,
                image_id=image_id,
                region=region,
                ssh_key_id=ssh_key_id or "",
            )
        except ValueError as exc:
            self._audit.log(
                'ovh_create_instance', payload, '', False, f"validation: {exc}",
            )
            return f"Error: {exc}"
        except Exception as exc:
            fault = tool_failure(exc, 'ovh_create_instance')
            self._audit.log(
                'ovh_create_instance', payload, '', False, f"api_error: {fault.detail}",
            )
            return f"Error creating OVH instance {name!r}: {fault.text}"

        text = (
            f"Created OVH Cloud instance {result.get('name', name)!r} "
            f"(id={result.get('id', '?')}, status={result.get('status', '?')}, "
            f"flavor={flavor_id}, region={region})."
        )
        self._audit.log('ovh_create_instance', payload, text, True)
        return text

    async def ovh_delete_instance(
        self, project_id: str, instance_id: str, account: str = "",
    ) -> str:
        """Delete an OVH Public Cloud instance."""
        payload = self._with_account(
            {'project_id': project_id, 'instance_id': instance_id}, account,
        )
        cloud_svc = getattr(self, '_ovh_cloud_service', None)
        refusal = self._ovh_refusal(
            'ovh_delete_instance', payload, account, cloud_svc, any_account=True,
        )
        if refusal:
            return refusal

        allowed, reason = self._guard.check_tool('ovh_delete_instance')
        if not allowed:
            self._audit.log('ovh_delete_instance', payload, '', False, reason)
            return f"Blocked: {reason}"

        # The instance's account: the one asked for, a "<account>/"
        # qualifier on project_id, or the account whose inventory lists it.
        resolved = await self._ovh_target(
            'ovh_delete_instance', payload, f"{project_id}/{instance_id}", account,
        )
        if isinstance(resolved, str):
            return resolved
        ovh_account, cloud_id = resolved
        if ovh_account is not None:
            cloud_svc = self._accounts.ovh_services(ovh_account).cloud
            project_id, _, instance_id = cloud_id.partition('/')

        try:
            await cloud_svc.delete_instance(project_id, instance_id)
        except ValueError as exc:
            self._audit.log(
                'ovh_delete_instance', payload, '', False, f"validation: {exc}",
            )
            return f"Error: {exc}"
        except Exception as exc:
            fault = tool_failure(exc, 'ovh_delete_instance')
            self._audit.log(
                'ovh_delete_instance', payload, '', False, f"api_error: {fault.detail}",
            )
            return f"Error deleting OVH instance {project_id}/{instance_id}: {fault.text}"

        text = f"Deleted OVH instance {project_id}/{instance_id}."
        self._audit.log('ovh_delete_instance', payload, text, True)
        return text

    async def _ovh_target(
        self, tool_name: str, payload: Dict[str, Any], instance_id: str, account: str,
    ):
        """``(account label, instance id)`` for a call on one OVH instance.

        The label is None when no registry is bound (the default service
        and *instance_id* are used unchanged). Returns the refusal message
        (already audited) instead of a pair when the account is unknown, or
        the reference names several instances or, with several accounts,
        none.
        """
        try:
            target = await self._provider_target('ovh', instance_id, account)
        except UnknownAccountError as exc:
            return self._account_refused(tool_name, payload, exc)
        except AmbiguousInstanceError as exc:
            return self._ambiguous(tool_name, payload, exc)
        except TargetNotFoundError as exc:
            return self._target_not_found(tool_name, payload, exc)
        if target is None:
            return None, instance_id
        self._target_args('ovh', payload, account, target)
        return target.account.label, target.native_id

    async def _ovh_lifecycle(
        self, tool_name: str, method: str,
        instance_id: str, provider_type: str, verb: str,
        account: str = "",
    ) -> str:
        """Shared handler for OVH start/stop/reboot.

        Routes through the existing :class:`OVHService` lifecycle methods
        which already encode the per-resource-type endpoints (cloud, vps,
        dedicated). The audit row records both the id and the
        provider_type so post-mortem queries can see which resource path
        was taken.
        """
        payload = self._with_account(
            {'instance_id': instance_id, 'provider_type': provider_type}, account,
        )
        refusal = self._ovh_refusal(
            tool_name, payload, account, self._ovh_service, any_account=True,
        )
        if refusal:
            return refusal

        allowed, reason = self._guard.check_tool(tool_name)
        if not allowed:
            self._audit.log(tool_name, payload, '', False, reason)
            return f"Blocked: {reason}"

        resolved = await self._ovh_target(tool_name, payload, instance_id, account)
        if isinstance(resolved, str):
            return resolved
        ovh_account, native_id = resolved
        service = (
            self._ovh_service if ovh_account is None
            else self._accounts.service('ovh', ovh_account)
        )

        try:
            await getattr(service, method)(native_id, provider_type)
        except ValueError as exc:
            self._audit.log(
                tool_name, payload, '', False, f"validation: {exc}",
            )
            return f"Error: {exc}"
        except Exception as exc:
            fault = tool_failure(exc, tool_name)
            self._audit.log(
                tool_name, payload, '', False, f"api_error: {fault.detail}",
            )
            return f"Error: {verb} failed on OVH {provider_type} {instance_id}: {fault.text}"

        text = f"OVH {provider_type} {instance_id}: {verb}."
        self._audit.log(tool_name, payload, text, True)
        return text

    async def ovh_start_instance(
        self, instance_id: str, provider_type: str, account: str = "",
    ) -> str:
        return await self._ovh_lifecycle(
            'ovh_start_instance', 'start_instance',
            instance_id, provider_type, 'started', account,
        )

    async def ovh_stop_instance(
        self, instance_id: str, provider_type: str, account: str = "",
    ) -> str:
        return await self._ovh_lifecycle(
            'ovh_stop_instance', 'stop_instance',
            instance_id, provider_type, 'stop sent', account,
        )

    async def ovh_reboot_instance(
        self, instance_id: str, provider_type: str, account: str = "",
    ) -> str:
        return await self._ovh_lifecycle(
            'ovh_reboot_instance', 'reboot_instance',
            instance_id, provider_type, 'reboot sent', account,
        )

    # ------------------------------------------------------------------
    # AWS CloudWatch Logs tools (read-only)
    # ------------------------------------------------------------------

    async def cloudwatch_list_log_groups(
        self, prefix: str = "", region: str = "", account: str = "",
    ) -> str:
        """List CloudWatch log groups, optionally filtered by name prefix."""
        args = self._with_account({'prefix': prefix, 'region': region}, account)
        allowed, reason = self._guard.check_tool('cloudwatch_list_log_groups')
        if not allowed:
            self._audit.log('cloudwatch_list_log_groups', args, '', False, reason)
            return f"Blocked: {reason}"
        if self._cloudwatch_service is None:
            self._audit.log(
                'cloudwatch_list_log_groups', args, '', False, 'service_unavailable',
            )
            return "Error: CloudWatch service is not available."
        try:
            cloudwatch = self._aws_part(account, 'cloudwatch', self._cloudwatch_service)
        except UnknownAccountError as e:
            return self._account_refused('cloudwatch_list_log_groups', args, e)

        try:
            groups = await cloudwatch.list_log_groups(prefix, region)
        except Exception as e:
            fault = tool_failure(e, 'cloudwatch_list_log_groups')
            self._audit.log(
                'cloudwatch_list_log_groups', args, '', False, f"api_error: {fault.detail}",
            )
            return f"Error listing CloudWatch log groups: {fault.text}"

        if not groups:
            self._audit.log('cloudwatch_list_log_groups', args, '0 groups', True)
            return "No CloudWatch log groups found."

        lines = [
            f"CloudWatch log groups ({len(groups)} total):",
            f"  {'Name':<56} {'Stored bytes':<14} Retention",
            '  ' + '-' * 86,
        ]
        for g in groups:
            retention = g.get('retention_days')
            retention_str = f"{retention}d" if retention else "never expire"
            lines.append(
                f"  {str(g.get('name', ''))[:56]:<56} "
                f"{str(g.get('stored_bytes', 0)):<14} {retention_str}"
            )

        result = '\n'.join(lines)
        self._audit.log('cloudwatch_list_log_groups', args, result, True)
        return result

    async def cloudwatch_get_log_events(
        self, log_group: str, hours_back: int = 1,
        filter_pattern: str = "", region: str = "", max_events: int = 100,
        group_by: str = "", top_n: int = 0, summary_only: bool = False,
        client_ip: str = "", account: str = "",
    ) -> str:
        """Get recent log events from a CloudWatch log group.

        Additive aggregation (avoids dumping 1.5MB of raw events): set
        ``group_by`` to ``clientIp``, ``status`` or ``uri`` to get back a
        server-side ranked summary (top ``top_n``, default 20) instead of raw
        lines. ``summary_only`` returns just the event count.

        Filter handling: a bare ``filter_pattern`` literal (an IP, a path) is
        auto-quoted before it reaches CloudWatch — a raw dotted string is
        tokenised and silently fails to match otherwise. Pass ``client_ip`` to
        build the structured WAF/ALB selector ``{ $.httpRequest.clientIp = "x" }``
        server-side. An empty result is reported as "0 matched filter X",
        never conflated with "the group is empty".
        """
        args = self._with_account({
            'log_group': log_group, 'hours_back': hours_back,
            'filter_pattern': filter_pattern, 'region': region,
            'max_events': max_events, 'group_by': group_by,
            'top_n': top_n, 'summary_only': summary_only,
            'client_ip': client_ip,
        }, account)
        allowed, reason = self._guard.check_tool('cloudwatch_get_log_events')
        if not allowed:
            self._audit.log('cloudwatch_get_log_events', args, '', False, reason)
            return f"Blocked: {reason}"
        if self._cloudwatch_service is None:
            self._audit.log(
                'cloudwatch_get_log_events', args, '', False, 'service_unavailable',
            )
            return "Error: CloudWatch service is not available."
        try:
            cloudwatch = self._aws_part(account, 'cloudwatch', self._cloudwatch_service)
        except UnknownAccountError as e:
            return self._account_refused('cloudwatch_get_log_events', args, e)

        group = (group_by or "").strip()
        if group and group not in ("clientIp", "status", "uri"):
            self._audit.log(
                'cloudwatch_get_log_events', args, '', False, 'bad_group_by',
            )
            return (f"Error: group_by must be 'clientIp', 'status', or 'uri'; "
                    f"got {group_by!r}.")

        # Resolve the effective CloudWatch filter pattern. client_ip builds a
        # structured selector; otherwise a bare literal term is auto-quoted.
        raw_filter = (filter_pattern or "").strip()
        if client_ip:
            ip_arg = client_ip.strip()
            try:
                from ipaddress import ip_address
                ip_address(ip_arg)
            except ValueError:
                self._audit.log(
                    'cloudwatch_get_log_events', args, '', False, 'bad_client_ip',
                )
                return f"Error: client_ip {client_ip!r} is not a valid IP address."
            effective_filter = '{ $.httpRequest.clientIp = "%s" }' % ip_arg
        else:
            effective_filter = cloudwatch.normalize_filter_pattern(raw_filter)
        filter_rewritten = bool(effective_filter) and effective_filter != raw_filter

        from datetime import datetime, timedelta, timezone
        end_time = datetime.now(timezone.utc)
        start_time = end_time - timedelta(hours=max(int(hours_back), 1))

        try:
            events = await cloudwatch.get_log_events(
                log_group, start_time, end_time,
                effective_filter, region, max_events,
            )
        except Exception as e:
            fault = tool_failure(e, 'cloudwatch_get_log_events')
            self._audit.log(
                'cloudwatch_get_log_events', args, '', False, f"api_error: {fault.detail}",
            )
            return f"Error fetching CloudWatch log events: {fault.text}"

        if not events:
            self._audit.log('cloudwatch_get_log_events', args, '0 events', True)
            if effective_filter:
                # Critical: a filtered empty result means "nothing matched",
                # NOT "the group is empty" — conflating the two sent a live
                # investigation toward a false WAF-bypass conclusion.
                return (
                    f"0 events matched filter {effective_filter!r} in {log_group} "
                    f"over the last {hours_back}h. The group may still be "
                    f"receiving traffic that doesn't match — re-run without a "
                    f"filter (or with cloudwatch_top_ips) to confirm it's live."
                )
            return f"No log events in {log_group} for the last {hours_back}h."

        # --- aggregation mode --------------------------------------------
        if group:
            limit = top_n if top_n and top_n > 0 else 20
            agg = cloudwatch.aggregate_events(events, group, limit)
            sampled = len(events) >= max_events
            out = [
                f"CloudWatch {log_group} (last {hours_back}h) — top {group} "
                f"by count [{agg['total_matched']}/{agg['total_events']} events"
                + (", SAMPLED (hit max_events — widen max_events for full counts)"
                   if sampled else "") + "]:",
                f"  {'key':<46} {'count':<8} pct",
                "  " + "-" * 62,
            ]
            for row in agg["ranking"]:
                out.append(f"  {str(row['key'])[:46]:<46} "
                           f"{row['count']:<8} {row['pct']}%")
            if not agg["ranking"]:
                out.append(f"  (no events carried a {group} field — not "
                           "structured WAF/ALB JSON?)")
            result = "\n".join(out)
            self._audit.log('cloudwatch_get_log_events', args, result, True)
            return result

        # --- summary-only mode -------------------------------------------
        if summary_only:
            result = (f"{len(events)} events in {log_group} over the last "
                      f"{hours_back}h"
                      + (" (sampled — hit max_events)"
                         if len(events) >= max_events else "") + ".")
            self._audit.log('cloudwatch_get_log_events', args, result, True)
            return result

        matched_note = " matched" if effective_filter else ""
        lines = [
            f"CloudWatch events: {log_group} "
            f"(last {hours_back}h, {len(events)}{matched_note} events)"
        ]
        if filter_rewritten:
            lines.append(f"  (filter normalized to {effective_filter!r} so it "
                         "matches reliably)")
        display = events
        if len(display) > self._max_lines:
            display = display[-self._max_lines:]
            lines.append(
                f"... (showing the most recent {self._max_lines} "
                f"of {len(events)} events)"
            )
        for e in display:
            ts = e.get('timestamp')
            ts_str = (
                ts.isoformat(sep=' ', timespec='seconds')
                if hasattr(ts, 'isoformat') else str(ts)
            )
            msg = str(e.get('message', '')).rstrip()
            lines.append(f"  [{ts_str}] {msg}")

        result = '\n'.join(lines)
        self._audit.log('cloudwatch_get_log_events', args, result, True)
        return result

    async def cloudwatch_top_ips(
        self, log_group: str, hours_back: int = 24,
        action_filter: str = "", region: str = "",
        limit: int = 20, max_events: int = 0, account: str = "",
    ) -> str:
        """Rank the top client IPs seen in a CloudWatch log group.

        Parses WAF/ALB structured JSON logs to extract ``clientIp`` and the
        WAF ``action``, returning per-IP allowed/blocked counts. Use this to
        spot abusive IPs before banning them with ``ip_ban_set``.
        """
        args = self._with_account({
            'log_group': log_group, 'hours_back': hours_back,
            'action_filter': action_filter, 'region': region,
            'limit': limit, 'max_events': max_events,
        }, account)
        allowed, reason = self._guard.check_tool('cloudwatch_top_ips')
        if not allowed:
            self._audit.log('cloudwatch_top_ips', args, '', False, reason)
            return f"Blocked: {reason}"
        if self._cloudwatch_service is None:
            self._audit.log(
                'cloudwatch_top_ips', args, '', False, 'service_unavailable',
            )
            return "Error: CloudWatch service is not available."
        try:
            cloudwatch = self._aws_part(account, 'cloudwatch', self._cloudwatch_service)
        except UnknownAccountError as e:
            return self._account_refused('cloudwatch_top_ips', args, e)

        action = (action_filter or "").strip().upper()
        if action and action not in ('ALLOW', 'BLOCK'):
            self._audit.log(
                'cloudwatch_top_ips', args, '', False, 'invalid_action_filter',
            )
            return (
                f"Error: action_filter must be 'ALLOW', 'BLOCK', or empty; "
                f"got {action_filter!r}."
            )

        from datetime import datetime, timedelta, timezone
        end_time = datetime.now(timezone.utc)
        start_time = end_time - timedelta(hours=max(int(hours_back), 1))

        try:
            events = await cloudwatch.get_log_events(
                log_group, start_time, end_time, "", region, max_events,
            )
        except Exception as e:
            fault = tool_failure(e, 'cloudwatch_top_ips')
            self._audit.log(
                'cloudwatch_top_ips', args, '', False, f"api_error: {fault.detail}",
            )
            return f"Error fetching CloudWatch log events: {fault.text}"

        top = cloudwatch.extract_top_ips(
            events, limit, action or None,
        )
        if not top:
            self._audit.log('cloudwatch_top_ips', args, '0 ips', True)
            return (
                f"No client IPs found in {log_group} over the last "
                f"{hours_back}h ({len(events)} events scanned)."
            )

        filt_note = f", action={action}" if action else ""
        lines = [
            f"Top {len(top)} client IPs in {log_group} "
            f"(last {hours_back}h, {len(events)} events{filt_note}):",
            f"  {'IP':<22} {'Total':<10} {'Allowed':<10} {'Blocked':<10}",
            '  ' + '-' * 54,
        ]
        for row in top:
            lines.append(
                f"  {str(row.get('ip', '')):<22} "
                f"{str(row.get('count', 0)):<10} "
                f"{str(row.get('allowed', 0)):<10} "
                f"{str(row.get('blocked', 0)):<10}"
            )

        result = '\n'.join(lines)
        self._audit.log('cloudwatch_top_ips', args, result, True)
        return result

    async def cloudwatch_insights(
        self, query: str, log_groups: Optional[List[str]] = None,
        log_group: str = "", hours_back: int = 1, region: str = "",
        limit: int = 1000, timeout_seconds: int = 60, account: str = "",
    ) -> str:
        """Run a CloudWatch Logs Insights query over one or more log groups.

        Insights is the general aggregation primitive — top IPs, status mix,
        URI ranking, time-bucketing — so you don't need a bespoke parser per
        question. Pass either ``log_group`` (single) or ``log_groups`` (list)
        plus a ``query`` string, e.g.::

            stats count(*) as hits by httpRequest.clientIp
            | sort hits desc | limit 20
        """
        groups = list(log_groups or [])
        if log_group:
            groups.append(log_group)
        groups = [g for g in (g.strip() for g in groups) if g]
        args = self._with_account({
            'query': query, 'log_groups': groups, 'hours_back': hours_back,
            'region': region, 'limit': limit, 'timeout_seconds': timeout_seconds,
        }, account)
        allowed, reason = self._guard.check_tool('cloudwatch_insights')
        if not allowed:
            self._audit.log('cloudwatch_insights', args, '', False, reason)
            return f"Blocked: {reason}"
        if self._cloudwatch_service is None:
            self._audit.log(
                'cloudwatch_insights', args, '', False, 'service_unavailable',
            )
            return "Error: CloudWatch service is not available."
        try:
            cloudwatch = self._aws_part(account, 'cloudwatch', self._cloudwatch_service)
        except UnknownAccountError as e:
            return self._account_refused('cloudwatch_insights', args, e)
        if not groups:
            self._audit.log('cloudwatch_insights', args, '', False, 'no_log_group')
            return "Error: provide a log_group or a non-empty log_groups list."
        if not (query or "").strip():
            self._audit.log('cloudwatch_insights', args, '', False, 'empty_query')
            return "Error: query must not be empty."

        from datetime import datetime, timedelta, timezone
        end_time = datetime.now(timezone.utc)
        start_time = end_time - timedelta(hours=max(int(hours_back), 1))

        try:
            res = await cloudwatch.run_insights_query(
                groups, query, start_time, end_time, region,
                max(1, int(limit)), max(5, int(timeout_seconds)),
            )
        except Exception as e:
            fault = tool_failure(e, 'cloudwatch_insights')
            self._audit.log(
                'cloudwatch_insights', args, '', False, f"api_error: {fault.detail}",
            )
            return f"Error running CloudWatch Logs Insights query: {fault.text}"

        status = res.get("status", "Unknown")
        rows = res.get("rows", [])
        columns = res.get("columns", [])
        if status != "Complete":
            note = {
                "Timeout": (f"query did not finish within {timeout_seconds}s — "
                            "narrow the window or raise timeout_seconds"),
                "Failed": "query failed — check the query syntax",
                "Cancelled": "query was cancelled",
            }.get(status, f"query ended with status {status}")
            result = f"CloudWatch Insights ({status}): {note}."
            self._audit.log('cloudwatch_insights', args, result, True)
            return result
        if not rows:
            result = (f"CloudWatch Insights: 0 rows over the last {hours_back}h "
                      f"across {len(groups)} group(s).")
            self._audit.log('cloudwatch_insights', args, result, True)
            return result

        # Drop the synthetic @ptr column Insights appends to non-stats queries.
        cols = [c for c in columns if c != "@ptr"] or columns
        widths = {c: max(len(c), *(len(str(r.get(c, ""))) for r in rows)) for c in cols}
        out = [
            f"CloudWatch Insights — {len(rows)} row(s), last {hours_back}h "
            f"({len(groups)} group(s)):",
            "  " + "  ".join(c.ljust(min(widths[c], 48)) for c in cols),
            "  " + "-" * min(sum(min(widths[c], 48) + 2 for c in cols), 110),
        ]
        for r in rows[:self._max_lines]:
            out.append("  " + "  ".join(
                str(r.get(c, "")).ljust(min(widths[c], 48)) for c in cols
            ))
        if len(rows) > self._max_lines:
            out.append(f"  ... ({len(rows) - self._max_lines} more rows; "
                       "tighten the query's limit)")
        result = "\n".join(out)
        self._audit.log('cloudwatch_insights', args, result, True)
        return result

    # ------------------------------------------------------------------
    # Generic AWS API passthrough (aws_call)
    # ------------------------------------------------------------------

    def _get_aws_factory(self):
        """Return the shared AWS client factory, building it lazily from config."""
        if self._aws_client_factory is None:
            from servonaut.services.aws_client_factory import (
                build_aws_client_factory,
            )
            self._aws_client_factory = build_aws_client_factory(
                self._config_manager.get()
            )
        return self._aws_client_factory

    async def aws_call(
        self, service: str, operation: str,
        params: Optional[Dict[str, Any]] = None,
        region: str = "", account: str = "",
        mutate: bool = False, max_items: int = 0,
        confirm: str = "",
    ) -> str:
        """Generic boto3 passthrough — call any AWS describe/get/list/filter op.

        This ends the "not pre-wrapped" dead-ends: any read in the account's
        IAM scope is reachable without a bespoke tool (DescribeSecurityGroupRules,
        GetIPSet, GetWebACL, FilterLogEvents, DescribeTargetHealth, …).

        ``operation`` is the boto3 snake_case method name (``get_ip_set``,
        ``describe_security_group_rules``). Reads (Describe/Get/List/Filter/
        Lookup/Head/BatchGet/Search prefixes) run read-only and auto-paginate.
        Mutating ops require ``mutate=true`` AND dangerous guard mode.

        Destructive verbs (delete/terminate/destroy/purge) are refused unless
        ``allow_destructive_aws_call`` is enabled in config; even then they run
        only behind a MANDATORY two-phase confirmation: the first call returns a
        summary + single-use token and does NOT touch AWS; you must re-call with
        ``confirm`` set to that token. The most unrecoverable ops stay refused
        regardless. ``region``/``account`` pin the call; the configured control-
        plane STS role (if any) is assumed automatically.
        """
        params = params or {}
        args = {
            'service': service, 'operation': operation, 'params': params,
            'region': region, 'account': account, 'mutate': mutate,
            'max_items': max_items, 'confirm': bool(confirm),
        }
        allowed, reason = self._guard.check_tool('aws_call')
        if not allowed:
            self._audit.log('aws_call', args, '', False, reason)
            return f"Blocked: {reason}"

        svc = (service or "").strip()
        op = (operation or "").strip()
        if not _AWS_SERVICE_RE.match(svc):
            self._audit.log('aws_call', args, '', False, 'validation: bad_service')
            return f"Error: invalid service name {service!r}."
        if not _AWS_OPERATION_RE.match(op):
            self._audit.log('aws_call', args, '', False, 'validation: bad_operation')
            return (f"Error: invalid operation {operation!r} — expected a boto3 "
                    "snake_case method name like 'describe_security_group_rules'.")
        if not isinstance(params, dict):
            self._audit.log('aws_call', args, '', False, 'validation: bad_params')
            return "Error: params must be an object (mapping of boto3 arguments)."
        if not _AWS_ACCOUNT_ID_RE.match((account or "").strip()):
            try:
                self._names_account('aws', account)
            except UnknownAccountError as e:
                if not self._is_role_alias(account):
                    return self._account_refused('aws_call', args, e)

        is_read = op.startswith(_AWS_READ_PREFIXES)
        is_destructive = op.startswith(_AWS_DESTRUCTIVE_PREFIXES)
        if is_destructive:
            # 1. Never-allow floor: the most unrecoverable ops, regardless of config.
            if op in _AWS_NEVER_DESTRUCTIVE:
                self._audit.log('aws_call', args, '', False, 'blocked_destructive_floor')
                return (f"Error: '{op}' causes unrecoverable data/fleet loss and "
                        "is never available via aws_call. Use a curated tool or "
                        "the AWS console where the snapshot/retention semantics "
                        "are explicit.")
            # 2. Opt-in: destructive verbs are off unless enabled in config.
            if not self._config_manager.get().mcp.allow_destructive_aws_call:
                self._audit.log('aws_call', args, '', False, 'blocked_destructive_disabled')
                return (f"Error: '{op}' is a destructive operation. It is disabled "
                        "by default. Set mcp.allow_destructive_aws_call=true in "
                        "config to enable it (still gated by dangerous guard mode "
                        "+ mutate=true + a mandatory confirmation), or use a "
                        "curated tool (aws_terminate_instance, …).")
            # 3. Destructive is a mutation: require mutate=true + dangerous tier.
            if not mutate:
                self._audit.log('aws_call', args, '', False, 'mutate_required')
                return (f"Error: '{op}' is destructive — re-run with mutate=true "
                        "(requires dangerous guard mode).")
            m_allowed, m_reason = self._guard.check_tool('aws_call_mutate')
            if not m_allowed:
                self._audit.log('aws_call', args, '', False, m_reason)
                return f"Blocked: {m_reason}"
            # 4. MANDATORY two-phase confirmation token.
            gate = self._aws_confirm_gate(svc, op, params, region, account,
                                          confirm, args)
            if gate is not None:
                return gate  # confirmation-required summary, or token error
        elif not is_read:
            if not mutate:
                self._audit.log('aws_call', args, '', False, 'mutate_required')
                return (f"Error: '{op}' is not a read operation. Re-run with "
                        "mutate=true (requires dangerous guard mode) if you "
                        "intend to change state, or use a curated tool.")
            m_allowed, m_reason = self._guard.check_tool('aws_call_mutate')
            if not m_allowed:
                self._audit.log('aws_call', args, '', False, m_reason)
                return f"Blocked: {m_reason}"

        try:
            result = await asyncio.to_thread(
                self._aws_call_sync, svc, op, params, region, account,
                is_read, max_items,
            )
        except ValueError as e:
            self._audit.log('aws_call', args, '', False, f"validation: {e}")
            return f"Error: {e}"
        except Exception as e:  # noqa: BLE001 - surface boto3/botocore errors
            fault = tool_failure(e, 'aws_call')
            self._audit.log('aws_call', args, '', False, f"api_error: {fault.detail}")
            return f"Error calling {svc}.{op}: {fault.text}"

        text = self._format_aws_call_result(svc, op, result)
        self._audit.log('aws_call', args, text, True)
        return text

    @staticmethod
    def _aws_call_signature(
        service: str, op: str, params: Dict[str, Any], region: str, account: str,
    ) -> str:
        """Stable hash of the exact call — binds a confirm token to one action."""
        payload = json.dumps(
            {"s": service, "o": op, "p": params, "r": region, "a": account},
            sort_keys=True, default=str,
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def _aws_confirm_gate(
        self, service: str, op: str, params: Dict[str, Any],
        region: str, account: str, confirm: str, args: Dict[str, Any],
    ) -> Optional[str]:
        """Two-phase confirmation for a destructive aws_call.

        Returns a string to short-circuit aws_call (the CONFIRMATION REQUIRED
        summary, or a token error) — or ``None`` to let the op execute. The op
        physically cannot run on the first call: a single-use token bound to the
        exact (service, op, params, region, account) must be echoed back.
        """
        now = time.time()
        sig = self._aws_call_signature(service, op, params, region, account)
        confirm = (confirm or "").strip()

        if not confirm:
            # Issue a fresh token; prune any stale ones while we're here.
            self._aws_confirm_staging = {
                t: v for t, v in self._aws_confirm_staging.items()
                if v["expires_at"] > now
            }
            token = secrets.token_urlsafe(18)
            ttl = mutation_confirm_ttl_seconds()
            window = f"{ttl / 60:g} minutes" if ttl % 60 == 0 else f"{ttl:g} seconds"
            self._aws_confirm_staging[token] = {
                "signature": sig, "expires_at": now + ttl,
            }
            summary = (
                "CONFIRMATION REQUIRED — destructive AWS operation (NOT executed)\n"
                f"  service.operation: {service}.{op}\n"
                f"  region / account:  {region or '(default)'} / "
                f"{account or '(default)'}\n"
                f"  params:            {json.dumps(params, default=str, sort_keys=True)}\n"
                "This runs a destructive operation against live AWS and cannot be "
                "undone here. Confirm with the user first, then re-call aws_call "
                "with the SAME service/operation/params/region/account and "
                f'confirm="{token}" within {window} to execute.'
            )
            self._audit.log('aws_call', args, summary, False, 'confirmation_required')
            return summary

        # Confirm provided — consume the token (single-use) and validate it.
        staged = self._aws_confirm_staging.pop(confirm, None)
        if staged is None:
            self._audit.log('aws_call', args, '', False, 'bad_confirm_token')
            return ("Error: confirmation token is unknown or already used. "
                    "Re-run without confirm to get a fresh token.")
        if staged["expires_at"] <= now:
            self._audit.log('aws_call', args, '', False, 'expired_confirm_token')
            return ("Error: confirmation token expired. Re-run without confirm "
                    "to get a fresh token.")
        if staged["signature"] != sig:
            self._audit.log('aws_call', args, '', False, 'mismatched_confirm_token')
            return ("Error: confirmation token does not match this call — the "
                    "service/operation/params/region/account differ from what "
                    "was confirmed. Re-run without confirm to get a fresh token.")
        return None  # valid → proceed to execute

    def _is_role_alias(self, account: str) -> bool:
        """True when *account* keys a control-plane role map (read or write)."""
        aws_config = self._config_manager.get().aws
        key = (account or "").strip()
        return bool(key) and (
            key in (aws_config.control_plane_role_arns or {})
            or key in (aws_config.control_plane_mutate_role_arns or {})
        )

    def _aws_call_factory(self, account: str):
        """The client factory and role-map key ``aws_call(account=...)`` uses.

        A 12-digit id keeps selecting the control-plane role mapped to it;
        with several AWS accounts it also selects the credentials of the
        configured account with that id (the default account when none has
        it). A label selects that account's credentials, plus the role
        mapped to its id when roles are mapped per account. Any other key
        of a role map (an alias) keeps selecting that role on the default
        account, as it always did. Blocking (may call STS once per
        account): runs in the worker thread.
        """
        account = (account or "").strip()
        if _AWS_ACCOUNT_ID_RE.match(account):
            if self._accounts is not None and self._accounts.is_multi('aws'):
                ref = self._accounts.aws_account_for_id(account)
                if ref is not None:
                    return self._accounts.aws_client_factory(ref.label), account
            return self._get_aws_factory(), account
        try:
            named = self._names_account('aws', account)
        except UnknownAccountError:
            if self._is_role_alias(account):
                return self._get_aws_factory(), account
            raise
        if not named:
            return self._get_aws_factory(), ""
        ref = self._accounts.account('aws', account)
        role_key = ""
        aws_config = self._config_manager.get().aws
        if not ref.primary and (
            aws_config.control_plane_role_arns
            or aws_config.control_plane_mutate_role_arns
        ):
            role_key = self._accounts.aws_context(ref.label).account_id()
        return self._accounts.aws_client_factory(ref.label), role_key

    def _aws_call_sync(
        self, service: str, operation: str, params: Dict[str, Any],
        region: str, account: str, is_read: bool, max_items: int,
    ) -> Any:
        """Build the client (via factory) and invoke the boto3 operation."""
        factory, role_key = self._aws_call_factory(account)
        # Write calls use the separate mutate role (or ambient creds) — never
        # the read-only control-plane role, which would only AccessDenied.
        client = factory.client(
            service, region=region, account=role_key, mutate=not is_read,
        )
        method = getattr(client, operation, None)
        if method is None or not callable(method):
            raise ValueError(
                f"operation '{operation}' is not valid for service '{service}'"
            )
        # Auto-paginate reads so a windowed query returns the full result set
        # (capped) rather than just the first page.
        if is_read and client.can_paginate(operation):
            cap = max_items if max_items and max_items > 0 \
                else _AWS_CALL_DEFAULT_MAX_ITEMS
            paginator = client.get_paginator(operation)
            paginate_kwargs = dict(params)
            paginate_kwargs["PaginationConfig"] = {"MaxItems": cap}
            return paginator.paginate(**paginate_kwargs).build_full_result()
        return method(**params)

    @staticmethod
    def _format_aws_call_result(service: str, operation: str, result: Any) -> str:
        """Serialise a boto3 response to JSON, dropping noise and capping size."""
        if isinstance(result, dict):
            result = {k: v for k, v in result.items() if k != "ResponseMetadata"}
        body = json.dumps(result, indent=2, default=str, sort_keys=True)
        truncated = len(body) > _AWS_CALL_MAX_RESULT_CHARS
        if truncated:
            body = body[:_AWS_CALL_MAX_RESULT_CHARS]
        header = f"aws_call {service}.{operation} →"
        if truncated:
            body += (f"\n... [truncated at {_AWS_CALL_MAX_RESULT_CHARS} chars — "
                     "narrow params or lower max_items]")
        return f"{header}\n{body}"

    # ------------------------------------------------------------------
    # AWS CloudTrail tools (read-only)
    # ------------------------------------------------------------------

    async def cloudtrail_lookup_events(
        self, region: str = "", hours_back: int = 0,
        event_name: str = "", username: str = "",
        resource_type: str = "", max_results: int = 50, account: str = "",
    ) -> str:
        """Look up AWS CloudTrail management events with optional filters."""
        args = self._with_account({
            'region': region, 'hours_back': hours_back,
            'event_name': event_name, 'username': username,
            'resource_type': resource_type, 'max_results': max_results,
        }, account)
        allowed, reason = self._guard.check_tool('cloudtrail_lookup_events')
        if not allowed:
            self._audit.log('cloudtrail_lookup_events', args, '', False, reason)
            return f"Blocked: {reason}"
        if self._cloudtrail_service is None:
            self._audit.log(
                'cloudtrail_lookup_events', args, '', False, 'service_unavailable',
            )
            return "Error: CloudTrail service is not available."
        try:
            cloudtrail = self._aws_part(account, 'cloudtrail', self._cloudtrail_service)
        except UnknownAccountError as e:
            return self._account_refused('cloudtrail_lookup_events', args, e)

        start_time = None
        if hours_back and int(hours_back) > 0:
            from datetime import datetime, timedelta, timezone
            start_time = datetime.now(timezone.utc) - timedelta(hours=int(hours_back))

        try:
            events = await cloudtrail.lookup_events(
                region=region, start_time=start_time,
                event_name=event_name, username=username,
                resource_type=resource_type, max_results=max_results,
            )
        except Exception as e:
            fault = tool_failure(e, 'cloudtrail_lookup_events')
            self._audit.log(
                'cloudtrail_lookup_events', args, '', False, f"api_error: {fault.detail}",
            )
            return f"Error looking up CloudTrail events: {fault.text}"

        if not events:
            self._audit.log('cloudtrail_lookup_events', args, '0 events', True)
            return "No CloudTrail events matched the given filters."

        lines = [
            f"CloudTrail events ({len(events)} found):",
            f"  {'Time':<20} {'Event':<26} {'User':<20} "
            f"{'Source IP':<16} {'Region':<14} Error",
            '  ' + '-' * 110,
        ]
        for e in events:
            ev_time = e.get('event_time', '')
            ev_time_str = (
                ev_time.isoformat(sep=' ', timespec='seconds')
                if hasattr(ev_time, 'isoformat') else str(ev_time)
            )
            lines.append(
                f"  {ev_time_str[:20]:<20} "
                f"{str(e.get('event_name', ''))[:26]:<26} "
                f"{str(e.get('username', ''))[:20]:<20} "
                f"{str(e.get('source_ip', ''))[:16]:<16} "
                f"{str(e.get('region', ''))[:14]:<14} "
                f"{e.get('error_code', '')}"
            )

        result = '\n'.join(lines)
        self._audit.log('cloudtrail_lookup_events', args, result, True)
        return result

    # ------------------------------------------------------------------
    # IP ban tools (WAF / Security Group / NACL)
    # ------------------------------------------------------------------

    def _ban_configs(self, account: Optional[str] = None) -> List[Any]:
        """The IP-ban configs; only those acting in *account* unless it is None.

        ``""`` means the default AWS account.
        """
        if account is None:
            return list(self._ip_ban_service.get_configs())
        return self._ip_ban_service.configs_for_account(account)

    def _ban_config_mismatch(self, config_name: str, account: str) -> Optional[str]:
        """Why *config_name* cannot be used for *account*, or None.

        A ban config acts in the AWS account it names; an ``account``
        argument only confirms that account, it never redirects the config.
        """
        if not account or self._ip_ban_service is None:
            return None
        config = next(
            (c for c in self._ip_ban_service.get_configs()
             if getattr(c, 'name', None) == config_name),
            None,
        )
        if config is None:
            return None  # the service reports the unknown config itself
        if config in self._ip_ban_service.configs_for_account(account):
            return None
        return (
            f"IP ban config {config_name!r} acts in AWS account "
            f"{self._ip_ban_service.account_of(config)!r}, not {account!r}."
        )

    async def ip_ban_list_configs(self, account: str = "") -> str:
        """List the configured IP-ban targets (WAF IP sets, SGs, NACLs)."""
        args = self._with_account({}, account)
        allowed, reason = self._guard.check_tool('ip_ban_list_configs')
        if not allowed:
            self._audit.log('ip_ban_list_configs', args, '', False, reason)
            return f"Blocked: {reason}"
        if self._ip_ban_service is None:
            self._audit.log(
                'ip_ban_list_configs', args, '', False, 'service_unavailable',
            )
            return "Error: IP ban service is not available."
        try:
            self._names_account('aws', account)
        except UnknownAccountError as e:
            return self._account_refused('ip_ban_list_configs', args, e)

        configs = self._ban_configs(account or None)
        if not configs:
            self._audit.log('ip_ban_list_configs', args, '0 configs', True)
            return (
                "No IP ban configurations defined. Add one in Settings "
                "(WAF IP set, Security Group, or NACL) before banning."
            )

        # The account each config acts in matters once AWS has several.
        show_account = self._accounts is not None and self._accounts.is_multi('aws')
        lines = [
            f"IP ban configurations ({len(configs)} total):",
            f"  {'Name':<24} {'Method':<16} {'Region':<14} "
            + (f"{'Account':<16} " if show_account else "") + "Target",
            '  ' + '-' * (97 if show_account else 80),
        ]
        for c in configs:
            method = getattr(c, 'method', '')
            if method == 'waf':
                target = getattr(c, 'ip_set_name', '') or getattr(c, 'ip_set_id', '')
            elif method == 'security_group':
                target = getattr(c, 'security_group_id', '')
            elif method == 'nacl':
                target = getattr(c, 'nacl_id', '')
            else:
                target = ''
            acts_in = (
                f"{self._ip_ban_service.account_of(c)[:16]:<16} "
                if show_account else ""
            )
            lines.append(
                f"  {str(getattr(c, 'name', ''))[:24]:<24} "
                f"{str(method)[:16]:<16} "
                f"{str(getattr(c, 'region', '') or '-')[:14]:<14} "
                f"{acts_in}{target}"
            )

        result = '\n'.join(lines)
        self._audit.log('ip_ban_list_configs', args, result, True)
        return result

    async def ip_ban_list_banned(self, config_name: str, account: str = "") -> str:
        """List the IP addresses currently banned under a named config."""
        args = self._with_account({'config_name': config_name}, account)
        allowed, reason = self._guard.check_tool('ip_ban_list_banned')
        if not allowed:
            self._audit.log('ip_ban_list_banned', args, '', False, reason)
            return f"Blocked: {reason}"
        if self._ip_ban_service is None:
            self._audit.log(
                'ip_ban_list_banned', args, '', False, 'service_unavailable',
            )
            return "Error: IP ban service is not available."
        try:
            self._names_account('aws', account)
        except UnknownAccountError as e:
            return self._account_refused('ip_ban_list_banned', args, e)
        mismatch = self._ban_config_mismatch(config_name, account)
        if mismatch:
            self._audit.log(
                'ip_ban_list_banned', args, '', False, 'validation: account_mismatch',
            )
            return f"Error: {mismatch}"

        try:
            banned = await self._ip_ban_service.list_banned(config_name)
        except ValueError as e:
            self._audit.log('ip_ban_list_banned', args, '', False, f"config: {e}")
            return f"Error: {e}"
        except Exception as e:
            fault = tool_failure(e, 'ip_ban_list_banned')
            self._audit.log('ip_ban_list_banned', args, '', False, f"api_error: {fault.detail}")
            return f"Error listing banned IPs for {config_name!r}: {fault.text}"

        if not banned:
            self._audit.log('ip_ban_list_banned', args, '0 banned', True)
            return f"No IPs currently banned under config {config_name!r}."

        lines = [f"Banned IPs under {config_name!r} ({len(banned)} total):"]
        for cidr in banned:
            lines.append(f"  {cidr}")

        result = '\n'.join(lines)
        self._audit.log('ip_ban_list_banned', args, result, True)
        return result

    def _resolve_connection(self, instance: Dict) -> Dict:
        """Resolve SSH connection parameters for an instance."""
        from servonaut.services.connection_service import server_connection

        return server_connection(
            instance, self._connection_service, self._ssh_service,
            self._config_manager.get().default_username,
        )

    async def _with_team_key(self, instance: Dict) -> Dict:
        """*instance*, marked to connect with a team's key when it falls back to one.

        A server of the user's own whose key pair they have no key for here
        connects with the vault key or SSH certificate of a team that shares
        it (see ``shared_servers.team_key_fallback``). Marked here, before
        any rule is checked, the team's rules apply to it and its connection
        uses that key (:meth:`_resolve_connection_with_vault`).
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
            team = team_key_fallback(instance, await self._shared_server_rows(), None)
            if team is not None and await self._has_own_credential(instance):
                team = None
            if getattr(self._vault_runtime, 'is_unlocked', False) is True:
                # Locked, the user's own vault key cannot be checked yet.
                self._team_key_memo[key] = (now + _SHARED_SERVERS_MEMO_TTL_SECONDS, generation, team)
        return with_team_key(instance, team) if team is not None else instance

    async def _has_own_credential(self, instance: Dict) -> bool:
        """Whether the user has a key of their own for *instance* besides a key
        file (checked first): a Bitwarden reference, or a vault key bound to it.

        Only references are read, never key material. A check that fails
        counts as a key of the user's own: its connection then goes as before.
        """
        ref = await self._ssh_ref(instance)
        if ref is not None and ref.source == 'personal' and ref.item_id:
            return True
        runtime = self._vault_runtime
        check = getattr(runtime, 'personal_binding', None)
        # Locked, a vault key of the user's own cannot be used here either.
        if not callable(check) or getattr(runtime, 'is_unlocked', False) is not True:
            return False
        try:
            binding = await check(instance)
        except ValueError:  # a server the vault cannot address has no binding
            return False
        except Exception:  # noqa: BLE001 — unknown: keep the user's own way
            return True
        return isinstance(binding, Mapping) and binding.get('source') == 'servonaut_vault'

    async def _resolve_connection_with_vault(self, instance: Dict):
        """:meth:`_resolve_credential_chain`, with a team's key for a marked own server.

        A server of the user's own marked by :meth:`_with_team_key` connects
        with that team's key when its own chain finds none (no vault lease,
        Bitwarden key or local key file); the connection then goes where the
        team's key points. A team's key that cannot be used here leaves the
        user's own SSH setup, as before (an agent may hold the server's key);
        the team's rules still apply to it, the stricter reading.

        The hop to a bastion that is one of the servers and has a vault key
        uses that key (``ssh_credentials.bastion_lease``).
        """
        conn, cleanup = await self._resolve_credential_chain(instance)
        team = team_key_target(instance)
        if team is None or cleanup is not None or conn.get('key_path'):
            return await self._with_bastion_hop(instance, conn, cleanup)
        try:
            team_conn, team_cleanup = await self._resolve_credential_chain(team)
        except Exception as exc:  # noqa: BLE001 — the team's key is only a fallback here
            if find_client_update_required(exc) is not None:
                raise
            logger.warning(
                "Not using the team's key for %s: %s", instance.get('id'), type(exc).__name__,
            )
            return await self._with_bastion_hop(instance, conn, cleanup)
        if team_cleanup is None and not team_conn.get('key_path'):
            return await self._with_bastion_hop(instance, conn, cleanup)
        return await self._with_bastion_hop(team, team_conn, team_cleanup)

    async def _with_bastion_hop(self, row: Dict, conn: Dict, cleanup):
        """*conn* whose hop uses the vault key of *row*'s bastion, when that bastion has one.

        Raises:
            RuntimeError: the bastion's vault key must not be used (after
                running *cleanup*); like a target's, it fails closed.
        """
        from servonaut.services.ssh_credentials import VaultCredentialError, bastion_lease

        if self._vault_runtime is None or self._connection_service is None:
            return conn, cleanup
        profile = self._connection_service.resolve_profile(row)
        if profile is None or not getattr(profile, 'bastion_host', None):
            return conn, cleanup
        try:
            _team_rows, rows = await self.connection_rows()
            hop = await bastion_lease(
                profile, rows, vault_runtime=self._vault_runtime,
                connection_service=self._connection_service,
            )
        except BaseException as exc:
            # The caller only cleans up what it receives: a failure or a
            # cancelled call here must not leave the target's key behind.
            if cleanup is not None:
                await cleanup()
            if isinstance(exc, VaultCredentialError):
                if update := find_client_update_required(exc):
                    raise KnownToolError(self._vault_update_message(update)) from exc
                raise KnownToolError(str(exc)) from exc
            raise
        if hop is None:
            return conn, cleanup
        conn = dict(conn)
        conn['proxy_args'] = self._connection_service.get_proxy_args(profile, hop=hop)

        async def _cleanup_with_hop() -> None:
            try:
                if cleanup is not None:
                    await cleanup()
            finally:
                close = getattr(hop, 'close', None)
                if callable(close):
                    close()

        return conn, _cleanup_with_hop

    async def _resolve_credential_chain(self, instance: Dict):
        """Resolve connection params through the canonical SSH-ref chain.

        Wraps :meth:`_resolve_connection` (unchanged) with the same
        CA/native Vault resolution is attempted first and fails closed for an
        authenticated binding.  The remaining personal → shared-team → local
        resolution is delegated to :class:`SshRefResolver`, so MCP uses the
        same ordering as the CLI and TUI.  A Bitwarden item body is resolved
        through the ``bw`` CLI (ambient ``BW_SESSION`` is the headless session
        source) and pointed at by a 0600 temporary file.

        Returns ``(conn, cleanup)``:

        - ``conn`` — the connection dict. When a Bitwarden ref wins it is a
          copy with ``key_path`` set to the temp file and a source-specific
          ``key_source``; otherwise the untouched local result.
        - ``cleanup`` — ``None``, or a zero-arg ASYNC callable that
          best-effort removes the temp key file (the zero-overwrite +
          ``fsync`` runs in a thread so it never stalls the event loop).
          Callers MUST ``await`` it in a ``finally`` after the ssh/scp
          subprocess completes: the MCP server is long-running, so key
          lifetime is strictly per-call.

        The ssh-ref lookup (positive and negative results alike) is memoized
        per target for the config key ``ssh.bw_ref_memo_ttl_seconds`` so fleet-wide tools
        don't pay one backend GET per instance per call.
        Key material is never memoized — the ``bw`` CLI resolve and the temp
        file lifecycle stay strictly per-call.

        Failure policy: authenticated Native Vault failures never fall back.
        BYO Bitwarden lookup and key-resolution failures are logged without
        key material or session tokens and preserve the local connection.
        """
        conn = self._resolve_connection(instance)

        binding = instance.get('credential_binding')
        requires_native = (
            isinstance(binding, Mapping)
            and binding.get('source') == 'servonaut_vault'
        )
        if self._vault_runtime is not None:
            try:
                lease = await self._vault_runtime.resolve_ssh(instance)
            except Exception as exc:
                # Native bindings are authenticated credentials; never bypass
                # an integrity/authentication failure with a local key.
                if update := find_client_update_required(exc):
                    raise KnownToolError(self._vault_update_message(update)) from exc
                if newer := find_app_update(exc):
                    raise KnownToolError(vault_failure_reason(newer)) from exc
                if failure := code_load_failure(exc):
                    raise KnownToolError(code_load_failure_message(failure)) from exc
                raise KnownToolError("Native Vault SSH credential could not be verified") from exc
            if lease is not None:
                identity_agent = getattr(lease, 'identity_agent', None)
                identity_file = getattr(lease, 'identity_file', None)
                known_hosts_path = getattr(lease, 'known_hosts_path', None)
                if not isinstance(identity_agent, str) or not identity_agent:
                    raise KnownToolError(
                        "Native Vault SSH credential is missing its private identity agent"
                    )
                if not isinstance(identity_file, str) or not identity_file:
                    raise KnownToolError(
                        "Native Vault SSH credential is missing its public identity file"
                    )
                if not isinstance(known_hosts_path, str) or not known_hosts_path:
                    raise KnownToolError(
                        "Native Vault SSH credential is missing its strict host-key file"
                    )
                conn = dict(conn)
                from servonaut.services.ssh_credentials import lease_destination

                # Connect exactly where the pinned host keys point.
                conn['host'], conn['port'] = lease_destination(
                    lease, conn['host'], conn.get('port'),
                )
                profile = self._connection_service.resolve_profile(instance)
                proxy_args = conn['proxy_args']
                if profile is not None:
                    # The bastion's own vault key is added by
                    # _resolve_connection_with_vault; never the target's agent.
                    proxy_args = self._connection_service.get_proxy_args(profile)
                conn.update(
                    {
                        'username': getattr(lease, 'login_user', None) or conn['username'],
                        # A Native Vault lease owns the sole private-key
                        # source.  Leaving the locally resolved key here
                        # would let SSH offer it before the private agent.
                        'key_path': None,
                        'identity_agent': identity_agent,
                        'identity_file': identity_file,
                        'certificate_path': getattr(lease, 'certificate_path', None),
                        'known_hosts_path': known_hosts_path,
                        'proxy_args': proxy_args,
                        'key_source': f"vault_{getattr(lease, 'source', 'vault')}",
                    }
                )

                async def _close_lease() -> None:
                    close = getattr(lease, 'close', None)
                    if callable(close):
                        close()

                return conn, _close_lease
            if requires_native:
                raise KnownToolError("Native Vault SSH credential is unavailable")
        elif requires_native:
            from servonaut.services.vault.platform_support import vault_missing_reason

            raise KnownToolError(vault_missing_reason(
                "Native Vault SSH credential has no active runtime"
            ))

        ref = await self._ssh_ref(instance)
        if ref is None or ref.source not in {'personal', 'team'}:
            return conn, None
        item_id = ref.item_id
        if not item_id:
            # Partial roll-up row (ref exists but item_id unknown on this
            # device) — nothing resolvable, keep the local key.
            return conn, None
        return await self._with_bw_key(conn, ref, instance)

    def _bw_ref_memo_ttl(self) -> float:
        """Seconds an SSH-ref lookup is reused (config ``ssh.bw_ref_memo_ttl_seconds``)."""
        ssh_config = getattr(self._config_manager.get(), 'ssh', None)
        return _seconds(
            getattr(ssh_config, 'bw_ref_memo_ttl_seconds', None),
            DEFAULT_BW_REF_MEMO_TTL_SECONDS,
        )

    async def _ssh_ref(self, instance: Dict):
        """The memoized SSH-ref lookup for *instance* (references only, no key material).

        None when nothing is stored or the lookup failed; a failure is
        remembered like a miss, so a degraded API costs one timeout per TTL.
        """
        instance_id = instance.get('id', '')
        if not instance_id:
            return None
        provider = str(instance.get('provider', 'aws') or 'aws').lower()
        team_slug = instance.get('team_slug') if instance.get('is_shared') is True else None
        memo_key = ('ssh-ref', provider, str(instance_id), team_slug)
        now = time.monotonic()
        memo_hit = self._bw_ref_memo.get(memo_key)
        if memo_hit is not None and memo_hit[0] > now:
            ref = memo_hit[1]
        else:
            try:
                from servonaut.services.ssh_ref_resolver import SshRefResolver

                class _NoPersonalRefs:
                    async def get_personal_instance_ref(self, _provider, _instance_id):
                        return None

                class _NoTeamRefs:
                    async def get_team_server_ssh_ref(self, _team_slug, _server_id):
                        return None

                team_service = self._team_service or getattr(
                    self._vault_runtime, 'teams', None,
                )
                teams_supplier = None
                if isinstance(team_slug, str) and team_slug:
                    # The shared row is already the selected target.  The
                    # Team endpoint still enforces membership for its ref.
                    teams_supplier = lambda: [{'slug': team_slug}]
                resolver = SshRefResolver(
                    self._bw_ssh_config_service or _NoPersonalRefs(),
                    team_service or _NoTeamRefs(),
                    self._ssh_service,
                    teams_supplier=teams_supplier,
                )
                ref = await resolver.resolve(instance)
            except Exception as exc:  # noqa: BLE001 — vault tier is best-effort
                logger.debug(
                    "SSH-ref lookup skipped for %s/%s (%s); using local key",
                    provider, instance_id, type(exc).__name__,
                )
                # Memoize the failure as a negative result so a degraded API
                # costs one HTTP timeout per TTL window, not one per tool call.
                self._bw_ref_memo[memo_key] = (
                    now + self._bw_ref_memo_ttl(), None,
                )
                return None
            self._bw_ref_memo[memo_key] = (now + self._bw_ref_memo_ttl(), ref)
        return ref

    async def _with_bw_key(self, conn: Dict, ref: Any, instance: Dict):
        """``(conn, cleanup)``: *conn* with *ref*'s Bitwarden key in a temporary file."""
        provider = str(instance.get('provider', 'aws') or 'aws').lower()
        instance_id = instance.get('id', '')
        item_id = ref.item_id
        try:
            from servonaut.services.bw_resolver import BwResolver
            from servonaut.utils.ephemeral_key import (
                persistent_bw_ssh_key, remove_bw_ssh_key,
            )
            # session_getter=None → BwResolver falls back to the ambient
            # BW_SESSION env var, the only session source in headless mode;
            # inside the desktop app it is the app's in-memory session.
            key_body = await asyncio.to_thread(
                BwResolver(session_getter=self._bw_session_getter).resolve_ssh_key, str(item_id),
            )
            # File IO (makedirs + 0600 open + write) off the event loop.
            key_path = await asyncio.to_thread(persistent_bw_ssh_key, key_body)
        except Exception as exc:  # noqa: BLE001 — vault tier is best-effort
            # Exception TYPE only: resolver/API error messages are crafted to
            # be secret-free, but the type alone is enough to debug and can
            # never carry key material or a session token.
            logger.info(
                "BW key resolution unavailable for %s/%s (%s); using local key",
                provider, instance_id, type(exc).__name__,
            )
            conn = dict(conn)
            conn[BW_KEY_UNAVAILABLE] = bw_key_reason(exc)
            return conn, None

        conn = dict(conn)
        conn['key_path'] = key_path
        conn['key_source'] = f'bw_{ref.source}'

        async def _cleanup() -> None:
            # zero-overwrite + fsync + unlink can stall on slow/contended
            # disks — run it in a thread so concurrent tool handling (and the
            # TUI event loop) never freezes inside a finally block.
            await asyncio.to_thread(remove_bw_ssh_key, key_path)

        return conn, _cleanup

    async def _shared_server_rows(self) -> List[Dict]:
        """The servers the signed-in user's teams share; none when signed out.

        One read serves every call for a minute. A failed read lists none
        (and is remembered for the same minute): the user's own servers
        never wait on the team service. Each read also fetches the same
        teams' agent rules, so the rules on these rows are as fresh as they.
        """
        found, failed = await self._shared_servers_read()
        return _SharedRows((dict(row) for row in found.rows), failed)

    async def _shared_servers_read(self) -> tuple[SharedServers, bool]:
        """``(what the teams share, whether reading it failed)``, kept for a minute.

        A signed-out user (no sign-in, or a sign-in that ended) and a plan
        without teams have nothing shared: not a failure.
        """
        now = time.monotonic()
        if self._shared_memo is not None and self._shared_memo[0] > now:
            return self._shared_memo[1], self._shared_memo[2]
        team_service = self._team_service or getattr(self._vault_runtime, 'teams', None)
        found = SharedServers()
        failed = False
        if team_service is not None:
            from servonaut.services.api_client import ClientUpdateRequiredError
            from servonaut.services.shared_servers import load_shared_servers

            try:
                from servonaut.services.team_service import read_team_list

                # A wrongly shaped answer is a failure, never "no teams".
                teams = await read_team_list(team_service)
                found, _statuses = await asyncio.gather(
                    load_shared_servers(team_service, teams),
                    self._refresh_team_rules(teams),
                )
            except ClientUpdateRequiredError as exc:
                found.update_problems.append(str(exc))
            except Exception as exc:  # noqa: BLE001 — signed out, offline, no team plan
                logger.debug("Team shared servers not listed (%s)", type(exc).__name__)
                failed = not self._nothing_to_read(exc)
        self._shared_memo = (now + _SHARED_SERVERS_MEMO_TTL_SECONDS, found, failed)
        return found, failed

    def _nothing_to_read(self, exc: BaseException) -> bool:
        """Whether *exc* means the user has no teams to read, rather than a failure."""
        from servonaut.services.api_client import ForbiddenEntitlementError, SignInEndedError

        if isinstance(exc, (SignInEndedError, ForbiddenEntitlementError)):
            return True
        auth = self._auth_service
        return auth is not None and getattr(auth, "is_authenticated", None) is False

    async def _shared_server_rows_or_raise(self) -> List[Dict]:
        """:meth:`_shared_server_rows`, raising when the teams could not be read.

        For the readers of team-shared memory: a list that could not be read
        must read as "unavailable", never as "nothing shared".
        """
        rows = await self._shared_server_rows()
        if getattr(rows, "failed", False):
            raise SharedRowsUnavailable("the teams' shared servers could not be read")
        return list(rows)

    async def connection_rows(self) -> tuple[List[Dict], List[Dict]]:
        """``(team_rows, fleet_rows)``: where a team key and a bastion's vault key are looked up.

        The fleet is the custom servers, the cached servers of every
        provider and the teams' shared servers. Also the memory service's
        rows supplier, so a memory build hops like ``run_command`` does.
        """
        shared = await self._shared_server_rows()
        rows = [*self._directory.custom_rows()]
        for provider in ('aws', 'ovh', 'hetzner', *(d.id for d in registered())):
            rows.extend(self._directory.cached_provider_rows(provider))
        # A bare-metal server can be a bastion too.
        rows.extend(self._directory.cached_provider_rows(HETZNER_ROBOT))
        rows.extend(shared)
        return shared, rows

    @property
    def _shared_teams_read(self) -> frozenset:
        """The teams whose servers the last :meth:`_shared_server_rows` read in full."""
        return frozenset(self._shared_memo[1].read) if self._shared_memo is not None else frozenset()

    async def _refresh_team_rules(self, teams: Any) -> List[Any]:
        """Fetch the agent rules of *teams*; nothing without a refresher."""
        if self._team_policy is None:
            return []
        return await self._team_policy.refresh(teams)

    async def _without_folded_team_copies(self, entries: List[Dict]) -> List[Dict]:
        """*entries* without the memory a team filed for a server the user owns.

        That record is the same server as the own one (it is merged into it,
        see ``team_merge``); listing both shows one machine twice. Entries stay
        as they were when the fleet cannot be read: listing a copy twice is
        safer than hiding a server.
        """
        try:
            _team_rows, rows = await self.connection_rows()
        except Exception as exc:  # noqa: BLE001 - a degraded provider must not block a listing
            logger.warning("Could not list servers to fold team copies (%s)", type(exc).__name__)
            return entries
        folded = absorbed_share_ids(rows)
        return [entry for entry in entries if entry.get('instance_id', '') not in folded]

    async def _merge_team_copies(self) -> None:
        """Fold team copies into the user's own records before a memory tool reads them.

        Once per distinct set of shared servers (the runner remembers). Rows
        that cannot be read or a failed pass are logged, never failures of
        the tool.
        """
        if self._team_merge is None:
            return
        try:
            _team_rows, rows = await self.connection_rows()
            await self._team_merge.run(rows)
        except Exception as exc:  # noqa: BLE001 - the tool answers from what is stored
            logger.warning("Merging team copies skipped (%s)", type(exc).__name__)

    async def _memory_target(self, instance: Dict) -> Dict:
        """The row whose memory *instance* has: the user's own row for a team's
        copy of a server they own, else *instance* itself.

        A note or finding given as ``<team>/<name>`` or a share id belongs
        to the server, so it lands on the user's own record rather than on
        the team's copy.
        """
        await self._merge_team_copies()
        if instance.get('is_shared') is not True:
            return instance
        try:
            own = await self._directory.all_instances()
        except Exception as exc:  # noqa: BLE001 - a degraded provider must not block memory
            logger.warning("Could not list servers to find the own row (%s)", type(exc).__name__)
            return instance
        twin = own_server_for(instance, own)
        if twin is not None and self._answered_different(self._saved_answers_or_none(), instance, twin):
            # The user said it is another server: a note or finding for the
            # team's server must not land on the own record.
            return instance
        return dict(twin) if twin is not None else instance

    async def _find_shared(self, reference: str) -> Optional[Dict]:
        """The team shared server *reference* names (id, name or ``<team>/<name>``).

        Raises:
            AmbiguousInstanceError: The reference names several shared servers.
        """
        from servonaut.utils.instance_resolver import resolve_unique

        if not (reference or "").strip():
            return None
        return resolve_unique(reference, await self._shared_server_rows())

    async def _find_instance(self, instance_id: str) -> Optional[Dict]:
        """Find an instance of any provider account, or a custom server.

        Accepts an id, a name, or an ``<account>/<name>`` reference. A
        degraded provider never delays an unrelated lookup: an explicit
        ``custom-*`` id resolves locally before any cloud API call, and once
        a name has matched, the remaining providers are checked in their
        cached rows instead of being fetched.

        An empty or whitespace-only needle resolves to nothing: unnamed
        instances carry an empty name, and "" must never select one of them.

        Raises:
            AmbiguousInstanceError: The reference names several servers.
            AccountUnavailableError: It is qualified with an account that
                cannot connect.
        """
        return await self._directory.find(instance_id)

    def _agent_levels(self, instances: List[Dict]) -> str:
        """The level agents run at on each listed team shared server, and why."""
        lines = []
        for row in instances:
            team_guard = self._team_guard(row)
            if team_guard is not None:
                lines.append(f"  {qualified_reference(row)}: {team_guard.describe_level()}")
        if not lines:
            return ""
        return (
            "\n\nAgents on team shared servers (the team's rule for your role; "
            "your MCP settings can only make it stricter):\n" + "\n".join(lines)
        )

    def _format_instances(self, instances: List[Dict]) -> str:
        lines = [f"{'Name':<30} {'ID':<20} {'State':<10} {'Public IP':<16} {'Region':<14}"]
        lines.append('-' * 90)
        for i in instances:
            name = _listed_name(i)
            lines.append(
                f"{name:<30} "
                f"{i.get('id', ''):<20} "
                f"{i.get('state', ''):<10} "
                f"{_listed_address(i):<16} "
                f"{i.get('region', ''):<14}"
            )
        return '\n'.join(lines)

    # ------------------------------------------------------------------
    # Power of registered providers' servers — start / stop / reboot
    # ------------------------------------------------------------------

    async def _server_power(
        self, tool_name: str, action: PowerAction, identifier: str, account: str,
    ) -> str:
        """Shared handler of the three generic power tools.

        Every refusal is decided from the server the reference resolves to,
        never from the reference's text. Returns once the provider accepted
        the action; it does not wait for the server to settle.
        """
        payload = self._with_account({'identifier': identifier}, account)
        allowed, reason = self._guard.check_tool(tool_name)
        if not allowed:
            self._audit.log(tool_name, payload, '', False, reason)
            return f"Blocked: {reason}"
        if not (identifier or '').strip():
            self._audit.log(tool_name, payload, '', False, 'no_identifier')
            return "Error: name the server to act on."

        instance, error = await self._find_target(tool_name, payload, identifier)
        if error is not None:
            return error
        family = row_family(instance)
        server = terminal_safe(display_name(instance) or str(instance.get('id') or ''))
        provider = title_for(instance)
        if family in _PROVIDER_POWER_TOOLS:
            self._audit.log(tool_name, payload, '', False, 'use_provider_tool')
            return _use_provider_tool(server, provider, _PROVIDER_POWER_TOOLS[family][action])
        descriptor = descriptor_for(instance)
        if descriptor is None or descriptor.legacy:
            self._audit.log(tool_name, payload, '', False, 'unsupported_provider')
            return _no_power_for(server)
        if f"power.{action.value}" not in descriptor.capabilities:
            self._audit.log(tool_name, payload, '', False, 'unsupported_action')
            return _unsupported_action(action, provider)

        wanted = (account or '').strip()
        if wanted and wanted.lower() != row_account_key(instance):
            refused: UnknownAccountError = UnknownAccountError(
                _in_other_account(server, str(instance.get('account') or ''), wanted)
            )
            if self._accounts is not None:
                try:
                    # A label of no usable account says so instead.
                    self._accounts.account(family, wanted)
                except UnknownAccountError as exc:
                    refused = exc
            return self._account_refused(tool_name, payload, refused)

        service = None
        if self._accounts is not None:
            try:
                service = self._accounts.service_for(instance)
            except UnknownAccountError as exc:
                logger.warning("%s: %s", tool_name, exc)
        if service is None:
            self._audit.log(tool_name, payload, '', False, 'account_unavailable')
            return _no_account_for(server)
        if self._accounts.is_multi(family):
            payload['account'] = instance.get('account')

        try:
            await service.power(instance, action)
        except asyncio.CancelledError:
            # The provider may have accepted it already.
            self._audit.log(tool_name, payload, '', False, 'cancelled')
            raise
        except ProviderError as exc:
            # Already scrubbed of the account's secrets.
            self._audit.log(tool_name, payload, '', False, f"provider_error:{exc.code.value}")
            return _power_failed(action, server, exc.message)
        except Exception as exc:  # noqa: BLE001 - every outcome writes its audit row
            fault = tool_failure(exc, tool_name)
            # Provider plugins raise their own types: scrub what is kept as before.
            message = scrub(fault.text)
            self._audit.log(tool_name, payload, '', False, f"api_error: {scrub(fault.detail)}")
            return _power_failed(action, server, message)

        accepted = _power_accepted(action, server, provider)
        # Before the state is read: a caller that stops waiting then must not
        # leave an accepted action without its row.
        self._audit.log(tool_name, payload, accepted, True)
        if "state" not in descriptor.capabilities:
            return accepted
        try:
            state = _state_now(await service.server_state(instance))
        except Exception as exc:  # noqa: BLE001 - the action was accepted all the same
            state = _state_unread(scrub(tool_failure(exc, tool_name).text))
        return f"{accepted} {state}"

    async def server_start(self, identifier: str, account: str = "") -> str:
        """Start a server of a registered provider."""
        return await self._server_power('server_start', PowerAction.START, identifier, account)

    async def server_stop(self, identifier: str, account: str = "") -> str:
        """Stop a server of a registered provider."""
        return await self._server_power('server_stop', PowerAction.STOP, identifier, account)

    async def server_reboot(self, identifier: str, account: str = "") -> str:
        """Reboot a server of a registered provider."""
        return await self._server_power('server_reboot', PowerAction.REBOOT, identifier, account)

    # ------------------------------------------------------------------
    # AWS EC2 lifecycle — start / stop / reboot / terminate / run
    # ------------------------------------------------------------------

    def _aws_unavailable(self, tool_name: str, payload: Dict[str, Any]) -> str:
        """Common early-return when the AWS EC2 service isn't wired up."""
        msg = (
            "Error: AWS service is not available. Ensure boto3 is installed "
            "and AWS credentials are configured (config.aws, environment "
            "variables, or instance-profile IAM role)."
        )
        self._audit.log(tool_name, payload, '', False, 'aws_unavailable')
        return msg

    async def _aws_ec2_lifecycle(
        self, tool_name: str, method: str,
        instance_id: str, region: str, verb: str, account: str = "",
    ) -> str:
        """Shared handler for AWS EC2 start/stop/reboot/terminate.

        Mirrors :meth:`_ovh_lifecycle` — routes through the existing
        :class:`AWSService` lifecycle methods. The audit row records both
        instance_id and region so post-mortem queries know which endpoint
        was targeted.
        """
        payload = self._with_account(
            {'instance_id': instance_id, 'region': region}, account,
        )
        if self._aws_service is None:
            return self._aws_unavailable(tool_name, payload)

        allowed, reason = self._guard.check_tool(tool_name)
        if not allowed:
            self._audit.log(tool_name, payload, '', False, reason)
            return f"Blocked: {reason}"

        # The instance's account: the one asked for, an "<account>/"
        # qualifier, or the account whose inventory lists it.
        try:
            target = await self._provider_target('aws', instance_id, account)
        except UnknownAccountError as exc:
            return self._account_refused(tool_name, payload, exc)
        except AmbiguousInstanceError as exc:
            return self._ambiguous(tool_name, payload, exc)
        except TargetNotFoundError as exc:
            return self._target_not_found(tool_name, payload, exc)
        service = self._aws_service
        if target is not None:
            self._target_args('aws', payload, account, target)
            service = self._accounts.service('aws', target.account.label)
            instance_id = target.native_id

        try:
            await getattr(service, method)(instance_id, region)
        except ValueError as exc:
            self._audit.log(tool_name, payload, '', False, f"validation: {exc}")
            return f"Error: {exc}"
        except Exception as exc:
            fault = tool_failure(exc, tool_name)
            self._audit.log(tool_name, payload, '', False, f"api_error: {fault.detail}")
            return f"Error: {verb} failed on EC2 {instance_id} ({region}): {fault.text}"

        text = f"EC2 instance {instance_id} ({region}): {verb}."
        self._audit.log(tool_name, payload, text, True)
        return text

    async def aws_start_instance(
        self, instance_id: str, region: str, account: str = "",
    ) -> str:
        """Start a stopped AWS EC2 instance."""
        return await self._aws_ec2_lifecycle(
            'aws_start_instance', 'start_instance', instance_id, region, 'start sent', account,
        )

    async def aws_stop_instance(
        self, instance_id: str, region: str, account: str = "",
    ) -> str:
        """Stop a running AWS EC2 instance."""
        return await self._aws_ec2_lifecycle(
            'aws_stop_instance', 'stop_instance', instance_id, region, 'stop sent', account,
        )

    async def aws_reboot_instance(
        self, instance_id: str, region: str, account: str = "",
    ) -> str:
        """Reboot a running AWS EC2 instance."""
        return await self._aws_ec2_lifecycle(
            'aws_reboot_instance', 'reboot_instance', instance_id, region, 'reboot sent', account,
        )

    async def aws_terminate_instance(
        self, instance_id: str, region: str, account: str = "",
    ) -> str:
        """Permanently terminate an AWS EC2 instance."""
        return await self._aws_ec2_lifecycle(
            'aws_terminate_instance', 'terminate_instance',
            instance_id, region, 'terminate sent — irreversible', account,
        )

    async def aws_run_instances(
        self,
        region: str,
        ami_id: str,
        instance_type: str,
        key_name: str,
        subnet_id: str,
        security_group_ids: List[str],
        name_tag: str,
        count: int = 1,
        account: str = "",
    ) -> str:
        """Launch one or more new AWS EC2 instances."""
        payload = self._with_account({
            'region': region, 'ami_id': ami_id, 'instance_type': instance_type,
            'key_name': key_name, 'subnet_id': subnet_id,
            'security_group_ids': security_group_ids, 'name_tag': name_tag,
            'count': count,
        }, account)
        if self._aws_service is None:
            return self._aws_unavailable('aws_run_instances', payload)

        allowed, reason = self._guard.check_tool('aws_run_instances')
        if not allowed:
            self._audit.log('aws_run_instances', payload, '', False, reason)
            return f"Blocked: {reason}"
        try:
            ec2 = self._account_service('aws', account, self._aws_service)
        except UnknownAccountError as exc:
            return self._account_refused('aws_run_instances', payload, exc)

        try:
            instances = await ec2.run_instances(
                region=region,
                ami_id=ami_id,
                instance_type=instance_type,
                key_name=key_name,
                subnet_id=subnet_id,
                security_group_ids=security_group_ids,
                name_tag=name_tag,
                count=count,
            )
        except ValueError as exc:
            self._audit.log('aws_run_instances', payload, '', False, f"validation: {exc}")
            return f"Error: {exc}"
        except Exception as exc:
            fault = tool_failure(exc, 'aws_run_instances')
            self._audit.log('aws_run_instances', payload, '', False, f"api_error: {fault.detail}")
            return f"Error launching EC2 instances in {region}: {fault.text}"

        result_data = {
            'count': len(instances),
            'region': region,
            'instances': [
                {
                    'id': inst.get('id', ''),
                    'state': inst.get('state', ''),
                    'type': inst.get('type', ''),
                    'region': inst.get('region', region),
                }
                for inst in instances
            ],
        }
        result = json.dumps(result_data)
        self._audit.log('aws_run_instances', payload, result, True)
        return result

    # ------------------------------------------------------------------
    # AWS EC2 describe helpers — read-only catalogue queries
    # ------------------------------------------------------------------

    async def aws_list_regions(
        self, bootstrap_region: str = 'us-east-1', account: str = "",
    ) -> str:
        """List all AWS regions enabled on the account."""
        payload: Dict[str, Any] = self._with_account(
            {'bootstrap_region': bootstrap_region}, account,
        )
        if self._aws_service is None:
            return self._aws_unavailable('aws_list_regions', payload)

        allowed, reason = self._guard.check_tool('aws_list_regions')
        if not allowed:
            self._audit.log('aws_list_regions', payload, '', False, reason)
            return f"Blocked: {reason}"
        try:
            ec2 = self._account_service('aws', account, self._aws_service)
        except UnknownAccountError as exc:
            return self._account_refused('aws_list_regions', payload, exc)

        try:
            regions = await ec2.list_regions(
                bootstrap_region or 'us-east-1',
            )
        except Exception as exc:
            fault = tool_failure(exc, 'aws_list_regions')
            self._audit.log('aws_list_regions', payload, '', False, f"api_error: {fault.detail}")
            return f"Error listing AWS regions: {fault.text}"

        lines = [
            f"AWS regions ({len(regions)} total):",
            f"  {'region':<20}",
            '  ' + '-' * 20,
        ]
        for r in regions:
            lines.append(f"  {r:<20}")
        result = '\n'.join(lines)
        self._audit.log('aws_list_regions', payload, result, True)
        return result

    async def aws_list_amis(
        self,
        region: str,
        name_filter: str = '',
        owners: Optional[List[str]] = None,
        max_results: int = 50,
        account: str = "",
    ) -> str:
        """List AMIs in the given region, sorted newest-first."""
        payload: Dict[str, Any] = self._with_account({
            'region': region, 'name_filter': name_filter,
            'owners': owners or ['amazon'], 'max_results': max_results,
        }, account)
        if self._aws_service is None:
            return self._aws_unavailable('aws_list_amis', payload)

        allowed, reason = self._guard.check_tool('aws_list_amis')
        if not allowed:
            self._audit.log('aws_list_amis', payload, '', False, reason)
            return f"Blocked: {reason}"
        try:
            ec2 = self._account_service('aws', account, self._aws_service)
        except UnknownAccountError as exc:
            return self._account_refused('aws_list_amis', payload, exc)

        try:
            amis = await ec2.list_amis(
                region,
                name_filter,
                tuple(owners) if owners else ('amazon',),
                max_results,
            )
        except ValueError as exc:
            self._audit.log('aws_list_amis', payload, '', False, f"validation: {exc}")
            return f"Error: {exc}"
        except Exception as exc:
            fault = tool_failure(exc, 'aws_list_amis')
            self._audit.log('aws_list_amis', payload, '', False, f"api_error: {fault.detail}")
            return f"Error listing AMIs in {region}: {fault.text}"

        lines = [
            f"AMIs in {region} ({len(amis)} results):",
            f"  {'Image ID':<25} {'Name':<42} {'Arch':<8} {'Creation Date':<14}",
            '  ' + '-' * 90,
        ]
        for ami in amis:
            name = (ami.get('name') or '')[:40]
            lines.append(
                f"  {ami.get('image_id', ''):<25} "
                f"{name:<42} "
                f"{(ami.get('architecture') or ''):<8} "
                f"{(ami.get('creation_date') or ''):<14}"
            )
        result = '\n'.join(lines)
        self._audit.log('aws_list_amis', payload, result, True)
        return result

    async def aws_list_instance_types(
        self, region: str, max_results: int = 100, account: str = "",
    ) -> str:
        """List EC2 instance types available in the given region."""
        payload: Dict[str, Any] = self._with_account(
            {'region': region, 'max_results': max_results}, account,
        )
        if self._aws_service is None:
            return self._aws_unavailable('aws_list_instance_types', payload)

        allowed, reason = self._guard.check_tool('aws_list_instance_types')
        if not allowed:
            self._audit.log('aws_list_instance_types', payload, '', False, reason)
            return f"Blocked: {reason}"
        try:
            ec2 = self._account_service('aws', account, self._aws_service)
        except UnknownAccountError as exc:
            return self._account_refused('aws_list_instance_types', payload, exc)

        try:
            types = await ec2.list_instance_types(region, max_results)
        except ValueError as exc:
            self._audit.log('aws_list_instance_types', payload, '', False, f"validation: {exc}")
            return f"Error: {exc}"
        except Exception as exc:
            fault = tool_failure(exc, 'aws_list_instance_types')
            self._audit.log('aws_list_instance_types', payload, '', False, f"api_error: {fault.detail}")
            return f"Error listing instance types in {region}: {fault.text}"

        lines = [
            f"EC2 instance types in {region} ({len(types)} results):",
            f"  {'Instance Type':<20} {'vCPUs':<8} {'RAM (MiB)':<12}",
            '  ' + '-' * 42,
        ]
        for t in types:
            lines.append(
                f"  {t.get('instance_type', ''):<20} "
                f"{str(t.get('vcpus', 0)):<8} "
                f"{str(t.get('memory_mib', 0)):<12}"
            )
        result = '\n'.join(lines)
        self._audit.log('aws_list_instance_types', payload, result, True)
        return result

    async def aws_list_key_pairs(self, region: str, account: str = "") -> str:
        """List EC2 key pairs registered in the given region."""
        payload: Dict[str, Any] = self._with_account({'region': region}, account)
        if self._aws_service is None:
            return self._aws_unavailable('aws_list_key_pairs', payload)

        allowed, reason = self._guard.check_tool('aws_list_key_pairs')
        if not allowed:
            self._audit.log('aws_list_key_pairs', payload, '', False, reason)
            return f"Blocked: {reason}"
        try:
            ec2 = self._account_service('aws', account, self._aws_service)
        except UnknownAccountError as exc:
            return self._account_refused('aws_list_key_pairs', payload, exc)

        try:
            keys = await ec2.list_key_pairs(region)
        except ValueError as exc:
            self._audit.log('aws_list_key_pairs', payload, '', False, f"validation: {exc}")
            return f"Error: {exc}"
        except Exception as exc:
            fault = tool_failure(exc, 'aws_list_key_pairs')
            self._audit.log('aws_list_key_pairs', payload, '', False, f"api_error: {fault.detail}")
            return f"Error listing key pairs in {region}: {fault.text}"

        lines = [
            f"EC2 key pairs in {region} ({len(keys)} total):",
            f"  {'Name':<32} {'ID':<22} {'Fingerprint':<50}",
            '  ' + '-' * 106,
        ]
        for k in keys:
            lines.append(
                f"  {(k.get('key_name') or ''):<32} "
                f"{(k.get('key_pair_id') or ''):<22} "
                f"{(k.get('fingerprint') or ''):<50}"
            )
        result = '\n'.join(lines)
        self._audit.log('aws_list_key_pairs', payload, result, True)
        return result

    async def aws_list_subnets(self, region: str, account: str = "") -> str:
        """List VPC subnets in the given region."""
        payload: Dict[str, Any] = self._with_account({'region': region}, account)
        if self._aws_service is None:
            return self._aws_unavailable('aws_list_subnets', payload)

        allowed, reason = self._guard.check_tool('aws_list_subnets')
        if not allowed:
            self._audit.log('aws_list_subnets', payload, '', False, reason)
            return f"Blocked: {reason}"
        try:
            ec2 = self._account_service('aws', account, self._aws_service)
        except UnknownAccountError as exc:
            return self._account_refused('aws_list_subnets', payload, exc)

        try:
            subnets = await ec2.list_subnets(region)
        except ValueError as exc:
            self._audit.log('aws_list_subnets', payload, '', False, f"validation: {exc}")
            return f"Error: {exc}"
        except Exception as exc:
            fault = tool_failure(exc, 'aws_list_subnets')
            self._audit.log('aws_list_subnets', payload, '', False, f"api_error: {fault.detail}")
            return f"Error listing subnets in {region}: {fault.text}"

        lines = [
            f"VPC subnets in {region} ({len(subnets)} total):",
            f"  {'Subnet ID':<24} {'VPC':<24} {'AZ':<18} {'CIDR':<20} {'Avail IPs':<10}",
            '  ' + '-' * 96,
        ]
        for s in subnets:
            lines.append(
                f"  {(s.get('subnet_id') or ''):<24} "
                f"{(s.get('vpc_id') or ''):<24} "
                f"{(s.get('availability_zone') or ''):<18} "
                f"{(s.get('cidr_block') or ''):<20} "
                f"{str(s.get('available_ip_count', 0)):<10}"
            )
        result = '\n'.join(lines)
        self._audit.log('aws_list_subnets', payload, result, True)
        return result

    async def aws_list_security_groups(self, region: str, account: str = "") -> str:
        """List EC2 security groups in the given region."""
        payload: Dict[str, Any] = self._with_account({'region': region}, account)
        if self._aws_service is None:
            return self._aws_unavailable('aws_list_security_groups', payload)

        allowed, reason = self._guard.check_tool('aws_list_security_groups')
        if not allowed:
            self._audit.log('aws_list_security_groups', payload, '', False, reason)
            return f"Blocked: {reason}"
        try:
            ec2 = self._account_service('aws', account, self._aws_service)
        except UnknownAccountError as exc:
            return self._account_refused('aws_list_security_groups', payload, exc)

        try:
            groups = await ec2.list_security_groups(region)
        except ValueError as exc:
            self._audit.log('aws_list_security_groups', payload, '', False, f"validation: {exc}")
            return f"Error: {exc}"
        except Exception as exc:
            fault = tool_failure(exc, 'aws_list_security_groups')
            self._audit.log('aws_list_security_groups', payload, '', False, f"api_error: {fault.detail}")
            return f"Error listing security groups in {region}: {fault.text}"

        lines = [
            f"EC2 security groups in {region} ({len(groups)} total):",
            f"  {'Group ID':<24} {'Name':<32} {'VPC':<24} {'Description':<52}",
            '  ' + '-' * 134,
        ]
        for g in groups:
            desc = (g.get('description') or '')[:50]
            lines.append(
                f"  {(g.get('group_id') or ''):<24} "
                f"{(g.get('group_name') or ''):<32} "
                f"{(g.get('vpc_id') or ''):<24} "
                f"{desc:<52}"
            )
        result = '\n'.join(lines)
        self._audit.log('aws_list_security_groups', payload, result, True)
        return result

    # ------------------------------------------------------------------
    # S3 / object storage — provider-parameterised (aws | hetzner | ovh)
    # ------------------------------------------------------------------

    def _get_object_storage(self, provider: str) -> Optional[Any]:
        """Return the ObjectStorageService for the given provider, or None."""
        if provider not in _S3_PROVIDERS:
            return None  # caller converts to validation: invalid_provider error
        if provider == "aws" and not self.has_aws:
            return None  # caller reports AWS switched off (_s3_unavailable)
        return getattr(self, f'_{provider}_object_storage_service', None)

    def _s3_unavailable(
        self, tool_name: str, provider: str, payload: Dict[str, Any],
    ) -> str:
        """Return a structured 'not configured' error + audit row for S3."""
        if provider == "aws" and not self.has_aws:
            from servonaut.config.accounts import AWS_SWITCHED_OFF

            self._audit.log(tool_name, payload, '', False, 'aws_switched_off')
            return f"Error: {AWS_SWITCHED_OFF}"
        from servonaut.services.object_storage_factory import storage_problem

        config = self._config_manager.get()
        msg = storage_problem(config, provider, str(payload.get("account") or "")) or (
            f"S3 ({provider}) is not configured. Set "
            f"config.{provider}.object_storage.access_key and "
            f"(region or endpoint_url) in ~/.servonaut/config.json."
        )
        self._audit.log(
            tool_name, payload, '', False,
            f"s3_provider_unavailable_{provider}",
        )
        return msg

    def _validate_s3_provider(
        self, provider: str, tool_name: str, payload: Dict[str, Any],
        account: str = "",
    ):
        """Validate the provider string and check service availability.

        *account* picks one of the provider's accounts (default account when
        empty); it is added to *payload*, so every audit row of the call
        names it.

        Returns:
            (svc, None) on success, or (None, error_string) on failure.
            The audit row is already logged on failure.
        """
        self._with_account(payload, account)
        if provider not in _S3_PROVIDERS:
            providers_list = ', '.join(f"'{p}'" for p in sorted(_S3_PROVIDERS))
            msg = f"Error: provider must be one of {providers_list}; got {provider!r}."
            self._audit.log(tool_name, payload, '', False, 'validation: invalid_provider')
            return None, msg
        try:
            if account and self._accounts is not None:
                # Object storage has keys of its own: an account's storage
                # works even without usable compute credentials.
                svc = self._accounts.object_storage(provider, account)
            else:
                self._names_account(provider, account)
                svc = self._get_object_storage(provider)
        except UnknownAccountError as exc:
            return None, self._account_refused(tool_name, payload, exc)
        if svc is None:
            return None, self._s3_unavailable(tool_name, provider, payload)
        return svc, None

    async def s3_list_buckets(self, provider: str, account: str = '') -> str:
        """List S3 buckets for the given provider."""
        payload: Dict[str, Any] = {'provider': provider}
        svc, err = self._validate_s3_provider(
            provider, 's3_list_buckets', payload, account,
        )
        if err is not None:
            return err

        allowed, reason = self._guard.check_tool('s3_list_buckets')
        if not allowed:
            self._audit.log('s3_list_buckets', payload, '', False, reason)
            return f"Blocked: {reason}"

        try:
            buckets = await svc.list_buckets()
        except Exception as exc:
            fault = tool_failure(exc, 's3_list_buckets')
            self._audit.log('s3_list_buckets', payload, '', False, f"api_error: {fault.detail}")
            return f"Error listing {provider} S3 buckets: {fault.text}"

        # A provider that lists buckets per region (OVH) reports each one's
        # region; the bucket tools take it as their `region` argument.
        with_region = any(b.get('region') for b in buckets)
        region_header = f"  {'Region':<16}" if with_region else ''
        lines = [
            f"{provider} buckets ({len(buckets)} total):",
            f"  {'Name':<48}{region_header}  {'Creation Date':<20}",
            '  ' + '-' * (88 if with_region else 70),
        ]
        for b in buckets:
            region_cell = f"  {(b.get('region') or ''):<16}" if with_region else ''
            lines.append(
                f"  {(b.get('name') or ''):<48}{region_cell}  "
                f"{(b.get('creation_date') or ''):<20}"
            )
        result = '\n'.join(lines)
        self._audit.log('s3_list_buckets', payload, result, True)
        return result

    async def s3_list_objects(
        self,
        provider: str,
        bucket: str,
        prefix: str = '',
        delimiter: str = '/',
        region: str = '',
        account: str = '',
    ) -> str:
        """List objects and virtual-folder prefixes in an S3 bucket."""
        payload: Dict[str, Any] = {
            'provider': provider, 'bucket': bucket,
            'prefix': prefix, 'delimiter': delimiter, 'region': region,
        }
        svc, err = self._validate_s3_provider(
            provider, 's3_list_objects', payload, account,
        )
        if err is not None:
            return err

        allowed, reason = self._guard.check_tool('s3_list_objects')
        if not allowed:
            self._audit.log('s3_list_objects', payload, '', False, reason)
            return f"Blocked: {reason}"

        try:
            data = await svc.list_objects(bucket, prefix, delimiter, region)
        except ValueError as exc:
            self._audit.log('s3_list_objects', payload, '', False, f"validation: {exc}")
            return f"Error: {exc}"
        except Exception as exc:
            fault = tool_failure(exc, 's3_list_objects')
            self._audit.log('s3_list_objects', payload, '', False, f"api_error: {fault.detail}")
            return f"Error listing objects in s3://{bucket}: {fault.text}"

        result = json.dumps({
            "bucket": bucket,
            "prefix": prefix,
            "folders": data.get("folders", []),
            "objects": data.get("objects", []),
            "is_truncated": data.get("is_truncated", False),
        })
        self._audit.log('s3_list_objects', payload, result, True)
        return result

    async def s3_download_object(
        self, provider: str, bucket: str, key: str, local_path: str,
        region: str = '',
        account: str = '',
    ) -> str:
        """Download an S3 object to a local file."""
        payload: Dict[str, Any] = {
            'provider': provider, 'bucket': bucket,
            'key': key, 'local_path': local_path, 'region': region,
        }
        svc, err = self._validate_s3_provider(
            provider, 's3_download_object', payload, account,
        )
        if err is not None:
            return err

        allowed, reason = self._guard.check_tool('s3_download_object')
        if not allowed:
            self._audit.log('s3_download_object', payload, '', False, reason)
            return f"Blocked: {reason}"

        from pathlib import Path as _DownloadPath
        from servonaut.services.ai_conversations import _is_under

        downloads = (_DownloadPath.home() / "Downloads").resolve()
        if not isinstance(local_path, str) or not local_path.strip() or "\x00" in local_path or not _is_under(
            _DownloadPath(local_path).expanduser().resolve(), downloads,
        ):
            self._audit.log(
                's3_download_object', payload, '', False,
                'validation: local_path must be under ~/Downloads',
            )
            return "validation: local_path must be a path under ~/Downloads."

        try:
            await svc.download_object(bucket, key, local_path, region)
        except ValueError as exc:
            self._audit.log('s3_download_object', payload, '', False, f"validation: {exc}")
            return f"Error: {exc}"
        except Exception as exc:
            fault = tool_failure(exc, 's3_download_object')
            self._audit.log('s3_download_object', payload, '', False, f"api_error: {fault.detail}")
            return f"Error downloading s3://{bucket}/{key}: {fault.text}"

        from pathlib import Path as _Path
        resolved = str(_Path(local_path).expanduser().resolve())
        result = f"Downloaded s3://{bucket}/{key} to {resolved}."
        self._audit.log('s3_download_object', payload, result, True)
        return result

    async def s3_create_bucket(
        self, provider: str, bucket: str, region: str = "",
        account: str = '',
    ) -> str:
        """Create a new S3 bucket on the given provider."""
        payload: Dict[str, Any] = {
            'provider': provider, 'bucket': bucket, 'region': region,
        }
        svc, err = self._validate_s3_provider(
            provider, 's3_create_bucket', payload, account,
        )
        if err is not None:
            return err

        allowed, reason = self._guard.check_tool('s3_create_bucket')
        if not allowed:
            self._audit.log('s3_create_bucket', payload, '', False, reason)
            return f"Blocked: {reason}"

        try:
            await svc.create_bucket(bucket, region)
        except ValueError as exc:
            self._audit.log('s3_create_bucket', payload, '', False, f"validation: {exc}")
            return f"Error: {exc}"
        except Exception as exc:
            fault = tool_failure(exc, 's3_create_bucket')
            self._audit.log('s3_create_bucket', payload, '', False, f"api_error: {fault.detail}")
            return f"Error creating {provider} S3 bucket {bucket!r}: {fault.text}"

        # Report where it actually landed: the explicit override, else the
        # provider's configured region, else the credential chain's default.
        configured = getattr(svc, 'region', '')
        where = region or (configured if isinstance(configured, str) else '')
        result = (
            f"Created {provider} S3 bucket {bucket!r} in region {where}."
            if where
            else f"Created {provider} S3 bucket {bucket!r} in the account default region."
        )
        self._audit.log('s3_create_bucket', payload, result, True)
        return result

    async def s3_delete_bucket(
        self, provider: str, bucket: str, region: str = '',
        account: str = '',
    ) -> str:
        """Delete an empty S3 bucket."""
        payload: Dict[str, Any] = {
            'provider': provider, 'bucket': bucket, 'region': region,
        }
        svc, err = self._validate_s3_provider(
            provider, 's3_delete_bucket', payload, account,
        )
        if err is not None:
            return err

        allowed, reason = self._guard.check_tool('s3_delete_bucket')
        if not allowed:
            self._audit.log('s3_delete_bucket', payload, '', False, reason)
            return f"Blocked: {reason}"

        try:
            await svc.delete_bucket(bucket, region)
        except ValueError as exc:
            self._audit.log('s3_delete_bucket', payload, '', False, f"validation: {exc}")
            return f"Error: {exc}"
        except Exception as exc:
            fault = tool_failure(exc, 's3_delete_bucket')
            self._audit.log('s3_delete_bucket', payload, '', False, f"api_error: {fault.detail}")
            return f"Error deleting {provider} S3 bucket {bucket!r}: {fault.text}"

        result = f"Deleted {provider} S3 bucket {bucket!r}."
        self._audit.log('s3_delete_bucket', payload, result, True)
        return result

    def _s3_policy_result(
        self, name: str, payload: dict, document: dict | None, **details: Any,
    ) -> str:
        scope = public_scope(document)
        if payload.get("public_read") is False and any(
            row["effect"] == "Allow" for row in scope["public_scope"]
        ):
            details["message"] = (
                "The bucket still grants anonymous access through other policy statements. "
                "See public_scope for affected actions and object prefixes."
            )
        result = json.dumps({"bucket": payload["bucket"], **details, **scope})
        self._audit.log(name, payload, result, True, public_scope=scope["public_scope"])
        return result

    async def s3_get_bucket_policy(
        self, provider: str, bucket: str, region: str = '', account: str = '',
    ) -> str:
        """Inspect the bucket policy and its anonymous scope."""
        name = 's3_get_bucket_policy'
        payload = {'provider': provider, 'bucket': bucket, 'region': region}
        svc, err = self._validate_s3_provider(provider, name, payload, account)
        if err is not None:
            return err
        allowed, reason = self._guard.check_tool(name)
        if not allowed:
            self._audit.log(name, payload, '', False, reason)
            return f"Blocked: {reason}"
        try:
            policy = await svc.get_bucket_policy(bucket, region)
            return self._s3_policy_result(name, payload, policy, policy=policy)
        except ValueError as exc:
            self._audit.log(name, payload, '', False, f"validation: {exc}")
            return f"Error: {exc}"
        except Exception as exc:
            self._audit.log(name, payload, '', False, f"api_error: {type(exc).__name__}")
            return f"Error reading the {provider} S3 bucket policy. Check bucket access and region."

    async def s3_set_bucket_policy(
        self, provider: str, bucket: str, region: str = '', account: str = '',
        policy_json: str | None = None, public_read: bool | None = None,
        allow_public_write: bool = False,
    ) -> str:
        """Replace a policy or toggle the managed public-read grant."""
        name = 's3_set_bucket_policy'
        payload = {
            'provider': provider, 'bucket': bucket, 'region': region,
            'replacement_policy': policy_json is not None, 'public_read': public_read,
            'allow_public_write': allow_public_write,
        }
        svc, err = self._validate_s3_provider(provider, name, payload, account)
        if err is not None:
            return err
        allowed, reason = self._guard.check_tool(name)
        if not allowed:
            self._audit.log(name, payload, '', False, reason)
            return f"Blocked: {reason}"
        try:
            policy = await svc.set_bucket_policy(
                bucket, region, policy_json=policy_json, public_read=public_read,
                allow_public_write=allow_public_write,
            )
            return self._s3_policy_result(name, payload, policy, policy_present=policy is not None)
        except ValueError as exc:
            self._audit.log(name, payload, '', False, f"validation: {exc}")
            return f"Error: {exc}"
        except Exception as exc:
            self._audit.log(name, payload, '', False, f"api_error: {type(exc).__name__}")
            return f"Error changing the {provider} S3 bucket policy. Check permissions and public-access settings."

    async def s3_get_public_object_url(
        self, provider: str, bucket: str, key: str, region: str = '', account: str = '',
    ) -> str:
        """Return the unsigned URL for an object that allows public access."""
        name = 's3_get_public_object_url'
        payload = {'provider': provider, 'bucket': bucket, 'key': key, 'region': region}
        svc, err = self._validate_s3_provider(provider, name, payload, account)
        if err is not None:
            return err
        allowed, reason = self._guard.check_tool(name)
        if not allowed:
            self._audit.log(name, payload, '', False, reason)
            return f"Blocked: {reason}"
        try:
            url = await svc.public_object_url(bucket, key, region)
        except ValueError as exc:
            self._audit.log(name, payload, '', False, f"validation: {exc}")
            return f"Error: {exc}"
        except Exception as exc:
            fault = tool_failure(exc, name)
            self._audit.log(name, payload, '', False, f"api_error: {fault.detail}")
            return f"Error forming the public object URL for {provider} S3: {fault.text}"
        result = json.dumps({"bucket": bucket, "key": key, "url": url})
        self._audit.log(name, payload, result, True)
        return result

    async def s3_upload_object(
        self, provider: str, bucket: str, key: str, local_path: str,
        region: str = '',
        account: str = '',
        content_type: str | None = None,
        cache_control: str | None = None,
    ) -> str:
        """Upload a local file to an S3 bucket."""
        payload: Dict[str, Any] = {
            'provider': provider, 'bucket': bucket,
            'key': key, 'local_path': local_path, 'region': region,
        }
        svc, err = self._validate_s3_provider(
            provider, 's3_upload_object', payload, account,
        )
        if err is not None:
            return err

        allowed, reason = self._guard.check_tool('s3_upload_object')
        if not allowed:
            self._audit.log('s3_upload_object', payload, '', False, reason)
            return f"Blocked: {reason}"

        try:
            if content_type is None:
                content_type = _s3_content_type(key) or _s3_content_type(local_path)
            payload.update(content_type=content_type, cache_control=cache_control)
            await svc.upload_object(
                bucket, key, local_path, region,
                content_type=content_type, cache_control=cache_control,
            )
        except ValueError as exc:
            self._audit.log('s3_upload_object', payload, '', False, f"validation: {exc}")
            return f"Error: {exc}"
        except Exception as exc:
            fault = tool_failure(exc, 's3_upload_object')
            self._audit.log('s3_upload_object', payload, '', False, f"api_error: {fault.detail}")
            return f"Error uploading to s3://{bucket}/{key}: {fault.text}"

        from pathlib import Path as _Path
        import os as _os
        resolved = str(_Path(local_path).expanduser().resolve())
        try:
            size_bytes = _os.path.getsize(resolved)
        except OSError:
            size_bytes = 0
        result = f"Uploaded {resolved} to s3://{bucket}/{key} ({size_bytes} bytes)."
        self._audit.log('s3_upload_object', payload, result, True)
        return result

    async def s3_delete_object(
        self, provider: str, bucket: str, key: str, region: str = '',
        account: str = '',
    ) -> str:
        """Delete a single object from S3."""
        payload: Dict[str, Any] = {
            'provider': provider, 'bucket': bucket, 'key': key, 'region': region,
        }
        svc, err = self._validate_s3_provider(
            provider, 's3_delete_object', payload, account,
        )
        if err is not None:
            return err

        allowed, reason = self._guard.check_tool('s3_delete_object')
        if not allowed:
            self._audit.log('s3_delete_object', payload, '', False, reason)
            return f"Blocked: {reason}"

        try:
            await svc.delete_object(bucket, key, region)
        except ValueError as exc:
            self._audit.log('s3_delete_object', payload, '', False, f"validation: {exc}")
            return f"Error: {exc}"
        except Exception as exc:
            fault = tool_failure(exc, 's3_delete_object')
            self._audit.log('s3_delete_object', payload, '', False, f"api_error: {fault.detail}")
            return f"Error deleting s3://{bucket}/{key} ({provider}): {fault.text}"

        result = f"Deleted s3://{bucket}/{key} ({provider})."
        self._audit.log('s3_delete_object', payload, result, True)
        return result

    async def s3_copy_object(
        self,
        provider: str,
        src_bucket: str,
        src_key: str,
        dst_bucket: str,
        dst_key: str,
        region: str = '',
        account: str = '',
        content_type: str | None = None,
        cache_control: str | None = None,
    ) -> str:
        """Server-side copy of an S3 object within the same provider."""
        payload: Dict[str, Any] = {
            'provider': provider, 'src_bucket': src_bucket, 'src_key': src_key,
            'dst_bucket': dst_bucket, 'dst_key': dst_key, 'region': region,
        }
        svc, err = self._validate_s3_provider(
            provider, 's3_copy_object', payload, account,
        )
        if err is not None:
            return err

        allowed, reason = self._guard.check_tool('s3_copy_object')
        if not allowed:
            self._audit.log('s3_copy_object', payload, '', False, reason)
            return f"Blocked: {reason}"

        try:
            if content_type is None:
                content_type = _s3_content_type(dst_key)
            payload.update(content_type=content_type, cache_control=cache_control)
            await svc.copy_object(
                src_bucket, src_key, dst_bucket, dst_key, region,
                content_type=content_type, cache_control=cache_control,
            )
        except ValueError as exc:
            self._audit.log('s3_copy_object', payload, '', False, f"validation: {exc}")
            return f"Error: {exc}"
        except Exception as exc:
            fault = tool_failure(exc, 's3_copy_object')
            self._audit.log('s3_copy_object', payload, '', False, f"api_error: {fault.detail}")
            return (
                f"Error copying s3://{src_bucket}/{src_key} to "
                f"s3://{dst_bucket}/{dst_key} ({provider}): {fault.text}"
            )

        result = (
            f"Copied s3://{src_bucket}/{src_key} to "
            f"s3://{dst_bucket}/{dst_key} ({provider})."
        )
        self._audit.log('s3_copy_object', payload, result, True)
        return result

    async def s3_move_object(
        self,
        provider: str,
        src_bucket: str,
        src_key: str,
        dst_bucket: str,
        dst_key: str,
        region: str = '',
        src_region: str = '',
        account: str = '',
    ) -> str:
        """Move an S3 object (server-side copy then delete source)."""
        payload: Dict[str, Any] = {
            'provider': provider, 'src_bucket': src_bucket, 'src_key': src_key,
            'dst_bucket': dst_bucket, 'dst_key': dst_key,
            'region': region, 'src_region': src_region,
        }
        svc, err = self._validate_s3_provider(
            provider, 's3_move_object', payload, account,
        )
        if err is not None:
            return err

        allowed, reason = self._guard.check_tool('s3_move_object')
        if not allowed:
            self._audit.log('s3_move_object', payload, '', False, reason)
            return f"Blocked: {reason}"

        try:
            await svc.move_object(
                src_bucket, src_key, dst_bucket, dst_key, region, src_region,
            )
        except ValueError as exc:
            self._audit.log('s3_move_object', payload, '', False, f"validation: {exc}")
            return f"Error: {exc}"
        except Exception as exc:
            fault = tool_failure(exc, 's3_move_object')
            self._audit.log('s3_move_object', payload, '', False, f"api_error: {fault.detail}")
            return (
                f"Error moving s3://{src_bucket}/{src_key} to "
                f"s3://{dst_bucket}/{dst_key} ({provider}): {fault.text}"
            )

        result = (
            f"Moved s3://{src_bucket}/{src_key} to "
            f"s3://{dst_bucket}/{dst_key} ({provider})."
        )
        self._audit.log('s3_move_object', payload, result, True)
        return result

    async def s3_generate_presigned_url(
        self,
        provider: str,
        bucket: str,
        key: str,
        expires_in: int = 3600,
        region: str = '',
        account: str = '',
    ) -> str:
        """Generate a time-limited pre-signed URL granting read access to an S3 object.

        SECURITY NOTE: The URL is a bearer secret — it goes ONLY in the JSON
        response, never in the audit log. The audit result field contains only
        a placeholder with the URL length.
        """
        # payload intentionally excludes the URL (not yet generated).
        # expires_in included because it determines how dangerous the URL is.
        payload: Dict[str, Any] = {
            'provider': provider, 'bucket': bucket,
            'key': key, 'expires_in': expires_in, 'region': region,
        }
        svc, err = self._validate_s3_provider(
            provider, 's3_generate_presigned_url', payload, account,
        )
        if err is not None:
            return err

        allowed, reason = self._guard.check_tool('s3_generate_presigned_url')
        if not allowed:
            self._audit.log('s3_generate_presigned_url', payload, '', False, reason)
            return f"Blocked: {reason}"

        try:
            url = await svc.generate_presigned_url(bucket, key, expires_in, region)
        except ValueError as exc:
            self._audit.log(
                's3_generate_presigned_url', payload, '', False, f"validation: {exc}",
            )
            return f"Error: {exc}"
        except Exception as exc:
            fault = tool_failure(exc, 's3_generate_presigned_url')
            self._audit.log(
                's3_generate_presigned_url', payload, '', False, f"api_error: {fault.detail}",
            )
            return f"Error generating presigned URL for s3://{bucket}/{key}: {fault.text}"

        # CRITICAL: audit result MUST NOT contain the URL — it's a bearer secret.
        # Only log a placeholder with the length so auditors can see the call
        # happened and how long the URL was, without being able to replay it.
        audit_result = f"presigned url issued ({len(url)} chars)"
        self._audit.log('s3_generate_presigned_url', payload, audit_result, True)

        return json.dumps({
            'url': url,
            'bucket': bucket,
            'key': key,
            'expires_in': expires_in,
            'provider': provider,
        })

    # ------------------------------------------------------------------
    # Incident-response tools (Group A): SSH/network only, read-only
    # ------------------------------------------------------------------

    @staticmethod
    def _ssh_failure_reason(error: Exception) -> str:
        """Keep typed refusals distinct from ordinary SSH failures in the audit log."""
        if find_client_update_required(error) is not None:
            return 'client_update_required'
        if find_app_update(error) is not None:
            return _VAULT_NEEDS_UPDATE_REASON
        if isinstance(error, SSHOptionRefused):
            return 'team_option_refused'
        return f"ssh_error: {audit_detail(error)}"

    async def _exec_ssh(
        self, instance: Dict, command: str, timeout: int = 60,
        audit_extras: Optional[Dict[str, Any]] = None,
    ) -> tuple:
        """Run a read-only command on an instance over SSH.

        Shared helper for the incident-response probes. ``command`` is passed
        as a single SSH argument, so the *remote* shell parses it — nested
        single-quoted awk/grep is safe (there is no intermediate local shell;
        see ``run_ssh_subprocess`` which uses ``create_subprocess_exec``).
        Returns ``(stdout_str, stderr_str)``. When ssh itself refused the
        login, ``stderr_str.bw_hint`` holds the Bitwarden notice (see
        :func:`_bw_hint_of`); it is kept out of the text so a caller that
        shows a capped stderr can add it after the cap. When ssh itself failed
        (server unreachable, login refused) nothing is raised: stdout is empty
        and ``stderr_str.connection_failure`` says why (see
        :func:`_connection_failure_of`), so a caller for which empty output is
        an answer can tell the two apart.

        ``audit_extras``: optional dict the helper populates with
        ``key_source`` when the key came from a Bitwarden ref, so callers can
        tag their audit rows the same way run_command / transfer_file do.
        """
        conn, cleanup = await self._resolve_connection_with_vault(instance)
        target_info = _target_audit_info(instance, conn)
        note_call_host(target_info, transport_used='ssh')
        if audit_extras is not None:
            audit_extras.setdefault('transport_used', 'ssh')
            audit_extras.setdefault('target', target_info)
            if conn.get('key_source'):
                audit_extras['key_source'] = conn['key_source']
        # Command build stays INSIDE the try — an exception there must still
        # trigger the temp-key cleanup in the finally.
        try:
            output, used_agent_fallback = (
                await self._run_ssh_with_agent_fallback(conn, command, timeout)
            )
            stdout, stderr = output
            rc = ssh_returncode(output)
            if isinstance(rc, int):
                note_call_host(target_info, transport_used='ssh', exit_code=rc)
                if audit_extras is not None:
                    audit_extras['exit_code'] = rc
            if used_agent_fallback and audit_extras is not None:
                audit_extras['key_source'] = 'ssh_agent'
        finally:
            if cleanup is not None:
                await cleanup()
        host_key_problem = self._host_key_refusal(instance, conn, output)
        if host_key_problem is not None:
            # Every caller turns an exception into "Error: <message>".
            raise HostKeyVerificationError(host_key_problem, for_agent=True)
        stdout_text = stdout.decode('utf-8', errors='replace')
        stderr_text = _StderrText(stderr.decode('utf-8', errors='replace'))
        failure = ssh_connection_failure(rc, stdout, ssh_diagnostics(output))
        if failure is not None:
            stderr_text.connection_failure = (
                self._ssh_failure_tail(output)
                or _CONNECTION_FAILURE_WORDS.get(failure, "ssh could not connect")
            )
        # Only ssh itself (exit 255) can have refused the login; a remote
        # command printing the same words must not get the hint.
        if self._is_ssh_authentication_failure(stderr_text):
            stderr_text.bw_hint = self._bw_auth_hint(
                conn, ssh_failed=ssh_returncode(output) == _SSH_OWN_FAILURE_EXIT_CODE,
            )
        return stdout_text, stderr_text

    async def _gather_all_instances(self) -> List[Dict]:
        """Merge instances across every provider account (AWS + custom + OVH + Hetzner)."""
        return await self._directory.all_instances()

    async def web_traffic_summary(
        self, instance_id: str, log_path: str = "",
        lines: int = 10000, top_n: int = 15,
        hours_back: Optional[int] = None,
    ) -> str:
        """Summarize a box's OWN web access logs (XFF / mod_remoteip aware).

        Parses the instance's access logs to report, per vhost: request
        volume, approx req/s, status-code mix, top client IPs and top URLs.
        Unlike ``cloudwatch_top_ips`` (which only sees WAF logs), this reads
        the decisive data that lives on the box. When ``log_path`` is empty
        it auto-discovers nginx/apache/httpd access logs. ``hours_back``
        narrows the count to recent entries — within whatever the tailed
        ``lines`` cover, since only those ever leave the box.
        """
        args = {
            'instance_id': instance_id, 'log_path': log_path,
            'lines': lines, 'top_n': top_n, 'hours_back': hours_back,
        }
        allowed, reason = self._guard.check_tool('web_traffic_summary')
        if not allowed:
            self._audit.log('web_traffic_summary', args, '', False, reason)
            return f"Blocked: {reason}"

        hours: Optional[int] = None
        if hours_back is not None:
            try:
                hours = max(1, min(int(hours_back), 168))
            except (TypeError, ValueError):
                self._audit.log(
                    'web_traffic_summary', args, '', False,
                    'validation: hours_back must be an integer',
                )
                return "validation: hours_back must be an integer (1-168)"

        instance, error = await self._lookup_instance(
            'web_traffic_summary', args, instance_id,
        )
        if error is not None:
            return error

        n = max(100, min(int(lines or 10000), 200000))
        top = max(1, min(int(top_n or 15), 100))

        log_problem = log_path_problem(log_path) if log_path else ""
        if log_problem:
            self._audit.log(
                'web_traffic_summary', args, '', False, f"validation: {log_problem}",
            )
            return f"validation: {log_problem}"

        if log_path:
            quoted = shell_quote(log_path)
            remote = f"printf '===VHOST:%s===\\n' {quoted}; tail -n {n} -- {quoted}"
            hint = log_path
        else:
            remote = (
                'for f in $(ls -1t /var/log/nginx/*access*.log '
                '/var/log/apache2/*access*.log /var/log/httpd/*access*.log '
                '2>/dev/null | head -20); do '
                f'echo "===VHOST:$f==="; tail -n {n} "$f"; done'
            )
            hint = "auto-discovered nginx/apache/httpd access logs"

        key_extras: Dict[str, Any] = {}
        try:
            stdout, stderr = await self._exec_ssh(
                instance, remote, timeout=90, audit_extras=key_extras,
            )
        except asyncio.TimeoutError:
            self._audit.log(
                'web_traffic_summary', args, '', False, 'timeout', **key_extras,
            )
            return "Error: web_traffic_summary timed out after 90 seconds"
        except Exception as e:
            fault = tool_failure(e, 'web_traffic_summary')
            self._audit.log(
                'web_traffic_summary', args, '', False, self._ssh_failure_reason(e),
                **key_extras,
            )
            return f"Error: {fault.text}"

        from servonaut.utils.log_analysis import (
            summarize_web_traffic, format_web_traffic,
        )
        if hours is not None:
            hint = f"{hint}, last {hours}h only"
        summary = summarize_web_traffic(stdout, top, hours_back=hours)
        result = format_web_traffic(summary, log_hint=hint)
        if not summary.get("vhosts") and stderr.strip():
            result += f"\n\n(stderr: {stderr.strip()[:300]})"
            if bw_hint := _bw_hint_of(stderr):
                result += f"\n{bw_hint}"
        self._audit.log('web_traffic_summary', args, result, True, **key_extras)
        return result

    # Single read-only probe per host: load, cpu, mem, php-fpm saturation,
    # web stack, listening ports. Emits KEY=VALUE lines parsed in Python.
    _FLEET_PROBE_CMD = (
        'echo "LOAD=$(awk \'{print $1, $2, $3}\' /proc/loadavg 2>/dev/null)"; '
        'echo "CPU=$(nproc 2>/dev/null)"; '
        'echo "MEM=$(free -m 2>/dev/null | awk \'/^Mem:/{print $2, $3, $4}\')"; '
        # php-fpm saturation. Detect presence via the MASTER process title
        # ("php-fpm: master process …") — this matches whether or not any
        # worker is currently spawned (an idle pm=ondemand/dynamic pool has 0
        # workers at the probe instant) and, unlike a bare "php-fpm" match,
        # cannot self-match the probe shell's own command line. Whenever php-fpm
        # is present we ALWAYS emit a column (active/max, max="?" if the pool
        # config isn't readable) so the key triage signal never goes blank.
        'if pgrep -f \'php-fpm: master\' >/dev/null 2>&1; then '
        'FPM_A=$(pgrep -c -f \'php-fpm: pool\' 2>/dev/null || echo 0); '
        'FPM_RE=\'^[[:space:]]*pm.max_children[[:space:]]*=[[:space:]]*[0-9]+\'; '
        'FPM_P="/etc/php*/fpm/pool.d /etc/php-fpm.d /usr/local/etc/php-fpm.d /etc/php/*/fpm/pool.d"; '
        # Total worker capacity = SUM of pm.max_children across every pool
        # (so it's comparable to the active count, which spans all pools). Try
        # an unprivileged read first; only fall back to sudo -n (never prompts)
        # when nothing was readable, so world-readable pool.d files are never
        # double-counted.
        'FPM_M=$(grep -rhoE "$FPM_RE" $FPM_P 2>/dev/null '
        '| grep -oE \'[0-9]+\' | awk \'{s+=$1} END{if(s>0)print s}\'); '
        '[ -z "$FPM_M" ] && FPM_M=$(sudo -n grep -rhoE "$FPM_RE" $FPM_P 2>/dev/null '
        '| grep -oE \'[0-9]+\' | awk \'{s+=$1} END{if(s>0)print s}\'); '
        'echo "FPM=${FPM_A:-0}/${FPM_M:-?}"; '
        'else echo "FPM="; fi; '
        'S=""; pgrep -x nginx >/dev/null 2>&1 && S="$S nginx"; '
        'pgrep -x apache2 >/dev/null 2>&1 && S="$S apache"; '
        'pgrep -x httpd >/dev/null 2>&1 && S="$S httpd"; '
        'pgrep -f \'php-fpm: master\' >/dev/null 2>&1 && S="$S php-fpm"; '
        'pgrep -x node >/dev/null 2>&1 && S="$S node"; '
        'echo "STACK=$(echo $S)"; '
        'echo "LISTEN=$(ss -ltn 2>/dev/null | awk \'NR>1{n=split($4,a,":"); '
        'print a[n]}\' | sort -un | tr \'\\n\' \',\')"'
    )

    @staticmethod
    def _leave_out_by_state(instances: List[Dict], running_only: bool) -> Tuple[List[Dict], str]:
        """The servers to probe, and the sentence about those left out ('' if none)."""
        if not running_only:
            return instances, ''
        kept = [i for i in instances if may_answer(i.get('state'))]
        count = len(instances) - len(kept)
        if not count:
            return kept, ''
        return kept, (
            f"\n\n{count} server(s) left out because of their state (stopped, starting, "
            "stopping or gone). Pass running_only=false to probe them too."
        )

    async def fleet_health_snapshot(
        self, region: str = "", running_only: bool = True, timeout: int = 15,
        account: str = "",
    ) -> str:
        """Triage the whole fleet in one table: load, CPU, mem, FPM, web stack.

        SSH fan-out across every managed instance. Surfaces the sick box (high
        load / saturated php-fpm pool) without SSH'ing into each one by hand.
        Unreachable hosts are listed separately rather than failing the call.
        """
        args = self._with_account(
            {'region': region, 'running_only': running_only, 'timeout': timeout},
            account,
        )
        allowed, reason = self._guard.check_tool('fleet_health_snapshot')
        if not allowed:
            self._audit.log('fleet_health_snapshot', args, '', False, reason)
            return f"Blocked: {reason}"

        only_provider = None
        if account:
            try:
                only_provider = self._listing_provider(account)
                instances = await self._account_rows(account)
            except UnknownAccountError as e:
                return self._account_refused('fleet_health_snapshot', args, e)
        else:
            instances = await self._gather_all_instances()
        # A provider that could not be read must not look like one without servers.
        warnings = self._inventory_warnings(instances, account, only_provider)
        if region:
            instances = [i for i in instances if i.get('region') == region]
        instances, left_out_note = self._leave_out_by_state(instances, running_only)
        if not instances:
            self._audit.log('fleet_health_snapshot', args, '0 targets', True)
            return (
                "No instances to probe (after region/state filtering)."
                + left_out_note + warnings
            )

        per_host_timeout = max(5, min(int(timeout or 15), 60))

        from servonaut.utils.log_analysis import (
            fleet_row_from_probe, format_fleet_table,
        )

        # Distinct key sources used across the fan-out (e.g. 'bw_personal')
        # so the aggregate audit row can tell vault-key probes from local-key
        # probes — mirrors the per-call key_source tagging on run_command.
        fleet_key_sources: set = set()
        # Full host-key explanations, listed under the table: its error
        # column is too narrow for them.
        host_key_notes: List[str] = []
        # Servers whose connection a team's SSH option refused.
        refused_option_hosts: List[str] = []
        update_notes: set[str] = set()

        async def _probe(inst: Dict) -> Dict:
            name = _listed_name(inst) or inst.get('id') or '?'
            extras: Dict[str, Any] = {}
            try:
                stdout, stderr = await self._exec_ssh(
                    inst, self._FLEET_PROBE_CMD, timeout=per_host_timeout,
                    audit_extras=extras,
                )
                if extras.get('exit_code') == _SSH_OWN_FAILURE_EXIT_CODE and not stdout:
                    return {'name': name, 'error': ScanConnectionError.from_ssh_stderr(stderr).reason}
                return fleet_row_from_probe(name, stdout)
            except asyncio.TimeoutError:
                return {'name': name, 'error': 'timeout'}
            except HostKeyVerificationError as e:
                host_key_notes.append(f"{name}: {e}")
                return {'name': name, 'error': e.problem.reason_code}
            except SSHOptionRefused as e:
                refused_option_hosts.append(str(name))
                return {'name': name, 'error': str(e)[:80]}
            except Exception as e:  # noqa: BLE001 — one bad host must not fail all
                if update := find_client_update_required(e):
                    update_notes.add(self._vault_update_message(update))
                    return {'name': name, 'error': 'client_update_required'}
                fault = tool_failure(e, 'web_traffic_summary')
                return {'name': name, 'error': fault.text[:80] if fault.is_known else fault.detail}
            finally:
                if extras.get('key_source'):
                    fleet_key_sources.add(extras['key_source'])

        rows = await asyncio.gather(*(_probe(i) for i in instances))
        result = format_fleet_table(list(rows)) + left_out_note + warnings
        if host_key_notes:
            result += "\n\n" + "\n".join(sorted(host_key_notes))
        agg_extras = (
            {'key_sources': sorted(fleet_key_sources)}
            if fleet_key_sources else {}
        )
        if refused_option_hosts:
            agg_extras['team_option_refused'] = sorted(refused_option_hosts)
        if update_notes:
            result += "\n\n" + "\n".join(sorted(update_notes))
            self._audit.log('fleet_health_snapshot', args, result, False, 'client_update_required', **agg_extras)
        else:
            self._audit.log('fleet_health_snapshot', args, result, True, **agg_extras)
        return result

    async def enrich_ips(self, ips: str) -> str:
        """Enrich IPs with rDNS, ASN/org, country and AbuseIPDB score.

        Accepts a comma/space/newline-separated list. Helps decide *how* to
        block: a single /32 rotates, but an ASN/org (bulletproof host) can be
        blocked wholesale. ASN/geo via ip-api.com (free); abuse score via
        AbuseIPDB when an API key is set in Settings.
        """
        args = {'ips': ips}
        allowed, reason = self._guard.check_tool('enrich_ips')
        if not allowed:
            self._audit.log('enrich_ips', args, '', False, reason)
            return f"Blocked: {reason}"

        import re as _re
        from servonaut.services.ip_enrichment_service import ip_address_values
        words = [t for t in _re.split(r'[\s,]+', ips if isinstance(ips, str) else '') if t]
        if not words:
            self._audit.log('enrich_ips', args, '', False, 'no_ips')
            return "Error: provide one or more IP addresses (comma or space separated)."
        ip_list = ip_address_values(words)
        if not ip_list:
            self._audit.log('enrich_ips', args, '', False, 'validation: no_valid_ip_addresses')
            return (
                "validation: no valid IP addresses given; only IPv4 and IPv6 "
                "addresses are looked up (no host names or networks)."
            )

        service = self._ip_enrichment_service
        if service is None:
            from servonaut.services.ip_enrichment_service import IPEnrichmentService
            service = IPEnrichmentService(self._config_manager)
            self._ip_enrichment_service = service

        if len(ip_list) > service.max_ips:
            ip_list = ip_list[:service.max_ips]

        try:
            rows = await service.enrich(ip_list)
        except Exception as e:  # noqa: BLE001
            fault = tool_failure(e, 'enrich_ips')
            self._audit.log('enrich_ips', args, '', False, f"lookup_error: {fault.detail}")
            return f"Error enriching IPs: {fault.text}"

        from servonaut.services.ip_enrichment_service import abuseipdb_key_problem, format_enrichment
        result = format_enrichment(rows)
        self._audit.log('enrich_ips', args, result, True)
        # After the audit row: the note may name a file on this computer.
        config = self._config_manager.get() if self._config_manager is not None else None
        problem = abuseipdb_key_problem(config)
        return f"{result}\n\nNo abuse scores. {problem}" if problem else result

    # ------------------------------------------------------------------
    # Database introspection tools (Group A): read-only, secret-store creds
    # ------------------------------------------------------------------

    async def _resolve_db(
        self, instance_id: str, tool_name: str, args: Dict, app: str = "",
    ):
        """Resolve (instance, profile, password) for the DB tools.

        Returns ``(instance, profile, password, error_str)``. ``error_str`` is
        non-empty (and the rest None) when resolution fails — the caller
        returns it directly. The password is fetched from the user's active
        secret store and is NEVER placed in the audit trail.

        ``app`` selects one DB when the instance hosts several (each website
        stored under its own label). Omitted + a single DB → that one; omitted
        + several → an error listing the sites to name.
        """
        instance, error = await self._lookup_instance(tool_name, args, instance_id)
        if error is not None:
            return None, None, None, error

        config = self._config_manager.get()
        inst_id, inst_name = instance.get('id', ''), instance.get('name', '')
        profiles = config.db_profiles_for(inst_id, inst_name)
        if not profiles:
            self._audit.log(tool_name, args, '', False, 'no_db_profile')
            return None, None, None, (
                f"No db_profile configured for {instance_id}. To set one up "
                f"automatically, call db_setup_scan(instance_id='{instance_id}') "
                "— it reads the app's DB credentials from the box (read-only) "
                "and stages them; then ask the user to confirm and call "
                "db_setup_save. (Or the user can run `servonaut db setup "
                f"{instance_id}`.)"
            )

        if app.strip():
            profile = config.db_profile_by_label(inst_id, app, inst_name)
            if profile is None:
                sites = ", ".join(sorted(
                    (p.label or "(unlabelled)") for p in profiles
                ))
                self._audit.log(tool_name, args, '', False, 'db_label_no_match')
                return None, None, None, (
                    f"No DB on {instance_id} matches app {app!r} (or the match "
                    f"is ambiguous). Stored sites: {sites}."
                )
        elif len(profiles) == 1:
            profile = profiles[0]
        else:
            sites = ", ".join(sorted(
                (p.label or "(unlabelled)") for p in profiles
            ))
            self._audit.log(tool_name, args, '', False, 'db_label_required')
            return None, None, None, (
                f"{instance_id} has {len(profiles)} databases — name one with "
                f"app='<site>'. Stored sites: {sites}."
            )

        engine = (profile.engine or 'mysql').strip().lower()
        if engine not in ('mysql', 'mariadb', 'postgres', 'postgresql'):
            self._audit.log(tool_name, args, '', False, f"bad_engine:{engine}")
            return None, None, None, (
                f"Unsupported db engine {engine!r}; use 'mysql' or 'postgres'."
            )

        password = ""
        if profile.password_secret:
            if self._secret_provider is None:
                self._audit.log(tool_name, args, '', False, 'no_secret_provider')
                return None, None, None, (
                    "DB profile references a secret but no secret store is "
                    "active. Run `servonaut login` (the secret store is a "
                    "Solo/Teams feature) so the password can be resolved."
                )
            try:
                password = await self._secret_provider.get_secret(
                    profile.password_secret,
                )
            except Exception as e:  # noqa: BLE001
                fault = tool_failure(e, tool_name)
                self._audit.log(tool_name, args, '', False, f"secret_error: {fault.detail}")
                return None, None, None, f"Error reading secret: {fault.text}"
            if password is None:
                self._audit.log(tool_name, args, '', False, 'secret_not_found')
                return None, None, None, (
                    f"Secret {profile.password_secret!r} not found in "
                    f"{self.describe_secret_store()}."
                )

        return instance, profile, (password or ""), ""

    # PHP fallbacks used when the box has no mysql/psql CLI (common on Joomla /
    # PHP web boxes — PHP + mysqli/PDO are always present). Read connection +
    # SQL from exported env vars so no credential lands in php's own argv.
    # Single-quoted at the call site; these use ONLY double quotes internally.
    _PHP_MYSQLI_FALLBACK = (
        '$m=@new mysqli(getenv("DBH"),getenv("DBU"),getenv("DBP"),'
        'getenv("DBN")?:NULL,(int)getenv("DBPORT"));'
        'if($m->connect_errno){fwrite(STDERR,"connect: ".$m->connect_error);exit(1);}'
        '$q=getenv("DBSQL");'
        'if($m->multi_query($q)){do{if($r=$m->store_result()){'
        '$h=array();foreach($r->fetch_fields() as $c)$h[]=$c->name;'
        'echo implode("\\t",$h)."\\n";'
        'while($w=$r->fetch_row())echo implode("\\t",array_map('
        'function($x){return $x===null?"NULL":$x;},$w))."\\n";'
        'echo "\\n";$r->free();}}while($m->more_results()&&$m->next_result());}'
        'if($m->errno)fwrite(STDERR,"query: ".$m->error);'
    )
    _PHP_PDO_PGSQL_FALLBACK = (
        'try{$p=new PDO("pgsql:host=".getenv("DBH").";port=".getenv("DBPORT").'
        '";dbname=".(getenv("DBN")?:"postgres"),getenv("DBU"),getenv("DBP"));}'
        'catch(Exception $e){fwrite(STDERR,$e->getMessage());exit(1);}'
        '$first=true;foreach($p->query(getenv("DBSQL")) as $row){'
        '$row=array_filter($row,"is_string",ARRAY_FILTER_USE_KEY);'
        'if($first){echo implode("\\t",array_keys($row))."\\n";$first=false;}'
        'echo implode("\\t",array_map(function($x){return $x===null?"NULL":$x;},'
        '$row))."\\n";}'
    )

    def _build_db_command(self, profile, sql: str, password: str) -> str:
        """Build the on-box DB command for *sql*, with a no-client fallback.

        Prefers the native CLI (mysql/psql); if it's absent — common on Joomla
        web boxes — falls back to ``php -r`` (mysqli / PDO_pgsql), which is
        guaranteed on a PHP box. Credentials + SQL are passed via exported env
        vars (not argv on the DB client), so the password never appears in the
        client's own process list. The whole string is one SSH argument, parsed
        by the remote shell.
        """
        engine = (profile.engine or 'mysql').strip().lower()
        host = profile.host or '127.0.0.1'
        port = int(profile.port or (5432 if engine.startswith('postgres') else 3306))
        user = profile.user or 'root'
        is_pg = engine.startswith('postgres')
        database = profile.database or ('postgres' if is_pg else '')

        q = shell_quote
        env = (
            f"DBH={q(host)}; DBU={q(user)}; DBP={q(password)}; "
            f"DBN={q(database)}; DBPORT={q(str(port))}; DBSQL={q(sql)}; "
            "export DBH DBU DBP DBN DBPORT DBSQL; "
        )
        if is_pg:
            native = (
                'PGPASSWORD="$DBP" psql -h "$DBH" -p "$DBPORT" -U "$DBU" '
                '-d "${DBN:-postgres}" --no-psqlrc -P pager=off -c "$DBSQL"'
            )
            php = f"php -r {q(self._PHP_PDO_PGSQL_FALLBACK)}"
            client = "psql"
        else:
            native = (
                'MYSQL_PWD="$DBP" mysql -h "$DBH" -P "$DBPORT" -u "$DBU" '
                '${DBN:+--database="$DBN"} --batch --table -e "$DBSQL"'
            )
            php = f"php -r {q(self._PHP_MYSQLI_FALLBACK)}"
            client = "mysql"
        return (
            f"{env}"
            f"if command -v {client} >/dev/null 2>&1; then {native}; "
            f"elif command -v php >/dev/null 2>&1; then {php}; "
            f"else echo 'ERROR: no {client} client and no php on this host' >&2; "
            f"exit 127; fi"
        )

    async def db_processlist(
        self, instance_id: str, full: bool = False, app: str = "",
    ) -> str:
        """Show DB connection saturation + a session summary for an instance.

        By default this SUMMARISES server-side instead of dumping every row (a
        busy box can have hundreds of sessions): connection saturation, a
        breakdown of sessions by command/state with counts + oldest age, and the
        10 longest-running non-idle queries. Pass ``full=true`` for the raw
        ``SHOW FULL PROCESSLIST`` / full ``pg_stat_activity`` dump.

        ``app`` names one website/app when the instance hosts several DBs (e.g.
        ``app='shop.example.com'``) — matched loosely against the stored site
        labels. Omit it when the instance has a single DB.

        MySQL/MariaDB uses ``information_schema.PROCESSLIST``; Postgres uses
        ``pg_stat_activity``. Credentials come from the instance's db_profile +
        your secret store.
        """
        args = {'instance_id': instance_id, 'full': full, 'app': app}
        allowed, reason = self._guard.check_tool('db_processlist')
        if not allowed:
            self._audit.log('db_processlist', args, '', False, reason)
            return f"Blocked: {reason}"

        instance, profile, password, err = await self._resolve_db(
            instance_id, 'db_processlist', args, app=app,
        )
        if err:
            return f"Error: {err}"

        engine = (profile.engine or 'mysql').strip().lower()
        is_postgres = engine.startswith('postgres')
        if is_postgres:
            if full:
                sql = (
                    "SELECT pid, usename, state, wait_event_type, "
                    "now()-query_start AS duration, left(query,80) AS query "
                    "FROM pg_stat_activity WHERE state IS DISTINCT FROM 'idle' "
                    "ORDER BY query_start NULLS LAST;"
                )
            else:
                # Saturation, by-state breakdown, and the 10 oldest non-idle.
                sql = (
                    "SELECT count(*) AS total, "
                    "count(*) FILTER (WHERE state IS DISTINCT FROM 'idle') "
                    "AS active, "
                    "(SELECT setting FROM pg_settings "
                    "WHERE name='max_connections') AS max_connections "
                    "FROM pg_stat_activity; "
                    "SELECT state, wait_event_type, count(*) AS sessions, "
                    "max(now()-query_start) AS max_age FROM pg_stat_activity "
                    "GROUP BY state, wait_event_type ORDER BY sessions DESC; "
                    "SELECT pid, usename, state, now()-query_start AS age, "
                    "left(regexp_replace(query,'\\s+',' ','g'),80) AS query "
                    "FROM pg_stat_activity WHERE state IS DISTINCT FROM 'idle' "
                    "AND query_start IS NOT NULL "
                    "ORDER BY query_start LIMIT 10;"
                )
        else:
            if full:
                sql = (
                    "SHOW STATUS LIKE 'Threads_connected'; "
                    "SHOW VARIABLES LIKE 'max_connections'; "
                    "SHOW FULL PROCESSLIST;"
                )
            else:
                # Saturation, by command/state breakdown, and the 10 oldest
                # active queries — all aggregated in-DB so the result is a
                # handful of rows even when hundreds of sessions are open.
                sql = (
                    "SHOW STATUS LIKE 'Threads_connected'; "
                    "SHOW STATUS LIKE 'Threads_running'; "
                    "SHOW VARIABLES LIKE 'max_connections'; "
                    "SELECT COMMAND, COALESCE(STATE,'') AS STATE, "
                    "COUNT(*) AS sessions, MAX(TIME) AS max_age_s "
                    "FROM information_schema.PROCESSLIST "
                    "GROUP BY COMMAND, STATE ORDER BY sessions DESC; "
                    "SELECT ID, USER, DB, TIME AS age_s, STATE, "
                    "LEFT(REPLACE(REPLACE(INFO,'\\n',' '),'\\t',' '),80) AS info "
                    "FROM information_schema.PROCESSLIST "
                    "WHERE INFO IS NOT NULL AND COMMAND <> 'Sleep' "
                    "ORDER BY TIME DESC LIMIT 10;"
                )

        command = self._build_db_command(profile, sql, password)
        key_extras: Dict[str, Any] = {}
        try:
            stdout, stderr = await self._exec_ssh(
                instance, command, timeout=30, audit_extras=key_extras,
            )
        except asyncio.TimeoutError:
            self._audit.log(
                'db_processlist', args, '', False, 'timeout', **key_extras,
            )
            return "Error: db_processlist timed out after 30 seconds"
        except Exception as e:  # noqa: BLE001
            fault = tool_failure(e, 'db_processlist')
            self._audit.log(
                'db_processlist', args, '', False, self._ssh_failure_reason(e), **key_extras,
            )
            return f"Error: {fault.text}"

        output = stdout or ""
        if stderr.strip():
            output += f"\nSTDERR:\n{stderr.strip()[:500]}"
            if bw_hint := _bw_hint_of(stderr):
                output += f"\n{bw_hint}"
        # Audit WITHOUT the command (it carries the password via env).
        self._audit.log('db_processlist', args, output, True, **key_extras)
        return output or "(no rows)"

    async def db_top_queries(
        self, instance_id: str, limit: int = 15, app: str = "",
    ) -> str:
        """Show the slowest / heaviest queries for an instance's DB.

        MySQL: ``performance_schema.events_statements_summary_by_digest``.
        Postgres: ``pg_stat_statements`` (extension must be enabled). Useful
        for the shared-RDS noisy-neighbour case. Creds via db_profile + secret
        store. ``app`` names one website/app when the instance hosts several
        DBs (matched loosely against the stored site labels).
        """
        args = {'instance_id': instance_id, 'limit': limit, 'app': app}
        allowed, reason = self._guard.check_tool('db_top_queries')
        if not allowed:
            self._audit.log('db_top_queries', args, '', False, reason)
            return f"Blocked: {reason}"

        instance, profile, password, err = await self._resolve_db(
            instance_id, 'db_top_queries', args, app=app,
        )
        if err:
            return f"Error: {err}"

        n = max(1, min(int(limit or 15), 100))
        engine = (profile.engine or 'mysql').strip().lower()
        if engine.startswith('postgres'):
            sql = (
                "SELECT left(query,80) AS query, calls, "
                "round(total_exec_time::numeric,2) AS total_ms, "
                "round(mean_exec_time::numeric,2) AS mean_ms "
                "FROM pg_stat_statements ORDER BY total_exec_time DESC "
                f"LIMIT {n};"
            )
        else:
            sql = (
                "SELECT DIGEST_TEXT, COUNT_STAR AS calls, "
                "ROUND(SUM_TIMER_WAIT/1e12,2) AS total_s, "
                "ROUND(AVG_TIMER_WAIT/1e9,2) AS avg_ms "
                "FROM performance_schema.events_statements_summary_by_digest "
                f"ORDER BY SUM_TIMER_WAIT DESC LIMIT {n};"
            )

        command = self._build_db_command(profile, sql, password)
        key_extras: Dict[str, Any] = {}
        try:
            stdout, stderr = await self._exec_ssh(
                instance, command, timeout=30, audit_extras=key_extras,
            )
        except asyncio.TimeoutError:
            self._audit.log(
                'db_top_queries', args, '', False, 'timeout', **key_extras,
            )
            return "Error: db_top_queries timed out after 30 seconds"
        except Exception as e:  # noqa: BLE001
            fault = tool_failure(e, 'db_top_queries')
            self._audit.log(
                'db_top_queries', args, '', False, self._ssh_failure_reason(e), **key_extras,
            )
            return f"Error: {fault.text}"

        output = stdout or ""
        if stderr.strip():
            output += f"\nSTDERR:\n{stderr.strip()[:500]}"
            if bw_hint := _bw_hint_of(stderr):
                output += f"\n{bw_hint}"
        self._audit.log('db_top_queries', args, output, True, **key_extras)
        return output or "(no rows)"

    # ------------------------------------------------------------------
    # Incident-response tools (Group B): boto3 AWS topology (read-only)
    # ------------------------------------------------------------------

    # Best-effort on-box check for whether the web server trusts a proxy's
    # forwarded client IP (Apache mod_remoteip / nginx real_ip). Read-only.
    _REMOTEIP_PROBE_CMD = (
        "grep -rliE "
        "'remoteipheader|mod_remoteip|set_real_ip_from|real_ip_header' "
        "/etc/apache2 /etc/httpd /etc/nginx 2>/dev/null | head -1"
    )

    async def _detect_mod_remoteip(self, instance: Dict):
        """Return True/False/None for whether the box trusts forwarded client IPs."""
        try:
            stdout, _ = await self._exec_ssh(
                instance, self._REMOTEIP_PROBE_CMD, timeout=15,
            )
        except Exception as exc:  # noqa: BLE001 — best-effort; unknown on ordinary failure
            if find_client_update_required(exc) is not None:
                raise
            return None
        return bool(stdout.strip())

    async def describe_ingress_path(
        self, instance_id: str, region: str = "", check_remoteip: bool = True,
        verbose: bool = False,
    ) -> str:
        """Map an instance's ALB/WAF ingress path in one call.

        instance → target group(s) → load balancer(s) → listeners/rules →
        associated WebACL → IP sets + rate-based rules, plus a flag for whether
        the box trusts forwarded client IPs (mod_remoteip / real_ip). Answers
        "behind ALB or direct?", "which WebACL fronts it?", and "is the WAF even
        attached?" — the questions that cost the most time in the incident.
        Partial results are returned when IAM scope is incomplete.
        """
        args = {'instance_id': instance_id, 'region': region,
                'check_remoteip': check_remoteip, 'verbose': verbose}
        allowed, reason = self._guard.check_tool('describe_ingress_path')
        if not allowed:
            self._audit.log('describe_ingress_path', args, '', False, reason)
            return f"Blocked: {reason}"

        instance, error = await self._lookup_instance(
            'describe_ingress_path', args, instance_id,
        )
        if error is not None:
            return error

        if not is_aws_row(instance):
            self._audit.log('describe_ingress_path', args, '', False, 'not_aws')
            return (
                "describe_ingress_path is AWS-only (ALB/WAF topology). "
                f"{instance_id} is a non-AWS instance."
            )

        aws_id = instance.get('id', '')
        private_ip = instance.get('private_ip') or ''
        eff_region = region or instance.get('region') or ''

        from servonaut.services.ingress_path_service import (
            IngressPathService, format_ingress_path,
        )
        try:
            # The ALB/WAF walk runs in the account the instance belongs to.
            ingress = IngressPathService(self._aws_context_for(instance))
            topo = await ingress.describe(aws_id, private_ip, eff_region)
        except Exception as e:  # noqa: BLE001
            fault = tool_failure(e, 'describe_ingress_path')
            self._audit.log('describe_ingress_path', args, '', False, f"aws_error: {fault.detail}")
            return f"Error walking ingress path: {fault.text}"

        remoteip = None
        update_message = None
        if check_remoteip:
            try:
                remoteip = await self._detect_mod_remoteip(instance)
            except Exception as exc:
                update = find_client_update_required(exc)
                if update is None:
                    raise
                update_message = self._vault_update_message(update)

        result = format_ingress_path(topo, remoteip, verbose=verbose)
        if update_message is not None:
            result += f"\n\n{update_message}"
            self._audit.log('describe_ingress_path', args, result, False, 'client_update_required')
        else:
            self._audit.log('describe_ingress_path', args, result, True)
        return result

    # ------------------------------------------------------------------
    # Incident-response tools (Group C): WAF mitigation (dangerous tier)
    # ------------------------------------------------------------------

    async def _resolve_webacl(
        self, target: str, region: str = "", account: str = "",
    ) -> Dict[str, Any]:
        """Resolve a WebACL from a WebACL ARN, an ALB ARN, or an instance.

        Thin wrapper over the shared :func:`resolve_webacl` (in
        ``waf_management_service``) so the instance→ALB→WebACL walk has one
        implementation, reused by the ``rate_limit`` remediation executor.

        An ARN is looked up in *account* (with several AWS accounts and no
        *account*, in the configured account the ARN names); an instance in
        the account it belongs to. When a registry is bound and the site's
        account is known, the result carries that ``account`` label, so the
        WebACL (or a ban config of that account) is changed with the right
        credentials. An instance reference that names several servers
        returns ``error`` with ``ambiguous`` set.
        """
        from servonaut.services.waf_management_service import resolve_webacl
        label = account or await self._arn_account(target)
        used = {'account': label, 'known': bool(label)}

        def _account_for(instance: Dict[str, Any]):
            used['account'] = instance.get('account') or ''
            used['known'] = True
            return self._aws_context_for(instance)

        try:
            acl = await resolve_webacl(
                target, region, find_instance=self._find_instance,
                account=self._aws_context(label), account_for=_account_for,
            )
        except AmbiguousInstanceError as exc:
            return {"error": str(exc), "ambiguous": True}
        except UnknownAccountError as exc:
            return {"error": str(exc)}
        if self._accounts is not None and used['known']:
            acl["account"] = used['account']
        return acl

    async def _arn_account(self, target: str) -> str:
        """The configured AWS account an ARN names ("" = the default account).

        Only looked up when AWS has several accounts: the id lookup may call
        STS once per account.
        """
        if self._accounts is None or not self._accounts.is_multi('aws'):
            return ""
        parts = (target or "").split(":")
        if len(parts) < 5 or parts[0] != "arn" or not _AWS_ACCOUNT_ID_RE.match(parts[4]):
            return ""
        ref = await asyncio.to_thread(self._accounts.aws_account_for_id, parts[4])
        return ref.label if ref is not None else ""

    def _webacl_refused(self, tool_name: str, args: Dict[str, Any], acl: Dict) -> str:
        """Audit row + error for a WebACL that could not be resolved."""
        reason = 'ambiguous_instance' if acl.get("ambiguous") else f"webacl: {acl['error']}"
        self._audit.log(tool_name, args, '', False, reason)
        return f"Error: {acl['error']}"

    def _waf_service(self, acl: Dict[str, Any]):
        """A WAF service acting in the account *acl* was resolved in."""
        from servonaut.services.waf_management_service import WAFManagementService
        return WAFManagementService(self._aws_context(acl.get("account", "")))

    def _collect_ban_targets(self, ip_address, cidr, ip_addresses) -> List[str]:
        """Union ip_address + cidr + ip_addresses[], deduped, order-preserving."""
        out: List[str] = []
        for src in (ip_address, cidr):
            if src and src.strip() and src.strip() not in out:
                out.append(src.strip())
        for ip in (ip_addresses or []):
            if ip and str(ip).strip() and str(ip).strip() not in out:
                out.append(str(ip).strip())
        return out

    async def ip_ban_set(
        self, ip_address: str = "", config_name: str = "", action: str = "ban",
        ip_addresses: Optional[List[str]] = None, cidr: str = "",
        site: str = "", region: str = "", account: str = "",
    ) -> str:
        """Ban/unban IP(s) or CIDR(s) via a named config OR a site's WebACL.

        Additive (old ``ip_address`` + ``config_name`` calls unchanged): accepts
        CIDR in ``ip_address``/``cidr``, a bulk ``ip_addresses[]`` list, and a
        ``site`` (WebACL ARN, ALB ARN, or instance id/name) that resolves the
        WebACL fronting it — so you can ban into the WebACL that actually fronts
        the box without a pre-defined config. Returns an applied/failed split.
        """
        args = self._with_account({
            'ip_address': ip_address, 'config_name': config_name, 'action': action,
            'ip_addresses': ip_addresses, 'cidr': cidr, 'site': site, 'region': region,
        }, account)
        allowed, reason = self._guard.check_tool('ip_ban_set')
        if not allowed:
            self._audit.log('ip_ban_set', args, '', False, reason)
            return f"Blocked: {reason}"
        try:
            self._names_account('aws', account)
        except UnknownAccountError as e:
            return self._account_refused('ip_ban_set', args, e)

        action_norm = (action or "").strip().lower()
        if action_norm not in ('ban', 'unban'):
            self._audit.log('ip_ban_set', args, '', False, 'invalid_action')
            return f"Error: action must be 'ban' or 'unban', got {action!r}."

        targets = self._collect_ban_targets(ip_address, cidr, ip_addresses)
        if not targets:
            self._audit.log('ip_ban_set', args, '', False, 'no_targets')
            return "Error: provide at least one ip_address, cidr, or ip_addresses[]."

        unlisted = False
        if site and config_name:
            refusal, unlisted = await self._check_ban_site(site, targets, action_norm, args)
            if refusal:
                return refusal

        # --- site path: resolve the WebACL fronting the site/instance ---
        if site and not config_name:
            return await self._ip_ban_via_site(
                site, targets, action_norm, region, args, account,
            )

        # --- named-config path (existing behaviour, now CIDR + bulk aware) ---
        if not config_name:
            self._audit.log('ip_ban_set', args, '', False, 'no_target_selector')
            return "Error: provide config_name or site."
        if self._ip_ban_service is None:
            self._audit.log('ip_ban_set', args, '', False, 'service_unavailable')
            return "Error: IP ban service is not available."
        mismatch = self._ban_config_mismatch(config_name, account)
        if mismatch:
            self._audit.log('ip_ban_set', args, '', False, 'validation: account_mismatch')
            return f"Error: {mismatch}"

        applied: List[str] = []
        failed: List[Dict[str, str]] = []
        for target in targets:
            try:
                if action_norm == 'ban':
                    res = await self._ip_ban_service.ban_ip(target, config_name)
                else:
                    res = await self._ip_ban_service.unban_ip(target, config_name)
            except Exception as e:  # noqa: BLE001
                failed.append({"ip": target, "reason": tool_failure(e, 'ip_ban_set').text})
                continue
            if res.get('success'):
                applied.append(target)
            else:
                failed.append({"ip": target, "reason": res.get('message', 'failed')})

        result = self._format_ban_result(
            target_label=config_name, web_acl="", action=action_norm,
            applied=applied, failed=failed,
        )
        unlisted = unlisted and bool(applied)
        if unlisted:
            result += f"\n  note: {unlisted_server_note(site, config_name, action_norm == 'unban')}"
        self._audit.log(
            'ip_ban_set', args, result, bool(applied) and not failed,
            UNLISTED_SERVER if unlisted else '',
        )
        return result

    async def _check_ban_site(
        self, site: str, targets: List[str], action_norm: str, args: Dict,
    ) -> Tuple[Optional[str], bool]:
        """``(refusal, unlisted)`` for using a named ban config for *site*.

        A config bans in AWS whatever server it was asked for, so a named
        server hosted elsewhere is refused instead of reported as protected.
        *unlisted* says the server list does not hold *site*.
        """
        if site.startswith("arn:"):
            return None, False
        try:
            server = await self._find_instance(site)
        except (AmbiguousInstanceError, UnknownAccountError) as e:
            self._audit.log('ip_ban_set', args, '', False, f"validation: {e}")
            return f"Error: {e}", False
        if not server or aws_bans_protect(server):
            return None, not server
        self._audit.log('ip_ban_set', args, '', False, 'not_aws_server')
        return (
            f"Error: {site} is not listed as an AWS server, so no AWS ban configuration "
            f"can protect it; nothing was changed. "
            f"{on_server_advice(targets, unban=action_norm == 'unban')}"
        ), False

    async def _ip_ban_via_site(
        self, site: str, targets: List[str], action_norm: str,
        region: str, args: Dict, account: str = "",
    ) -> str:
        acl = await self._resolve_webacl(site, region, account)
        if acl.get("error"):
            refused = self._webacl_refused('ip_ban_set', args, acl)
            server = acl.get("server")
            if server is None or aws_bans_protect(server):
                return refused
            return f"{refused}. {on_server_advice(targets, unban=action_norm == 'unban')}"
        res = await self._waf_service(acl).add_ip_to_block_ipset(
            acl["name"], acl["id"], acl["scope"], acl["region"],
            cidrs=targets, remove=(action_norm == 'unban'),
        )
        if res.get("error") and not res.get("applied"):
            self._audit.log('ip_ban_set', args, '', False, f"waf: {res['error']}")
            return (f"Error banning via WebACL {acl['name']}: {res['error']}")
        result = self._format_ban_result(
            target_label=site, web_acl=f"{acl['name']} (IP set {res.get('ip_set','?')})",
            action=action_norm, applied=res.get("applied", []),
            failed=res.get("failed", []),
        )
        self._audit.log('ip_ban_set', args, result, bool(res.get("applied")))
        return result

    def _format_ban_result(
        self, target_label, web_acl, action, applied, failed,
    ) -> str:
        verb = "Banned" if action == "ban" else "Unbanned"
        undo = "unban" if action == "ban" else "ban"
        lines = [f"ip_ban_set {action} via {target_label}:"]
        if web_acl:
            lines.append(f"  WebACL: {web_acl}")
        lines.append(f"  {verb} ({len(applied)}): {', '.join(applied) or '-'}")
        if failed:
            lines.append(f"  Failed ({len(failed)}):")
            for f in failed:
                lines.append(f"    {f.get('ip','')}: {f.get('reason','')}")
        if applied:
            lines.append(f"  reverse_hint: ip_ban_set action={undo} "
                         + (f"site={target_label}" if web_acl else f"config_name={target_label}")
                         + f" ip_addresses={applied}")
        return "\n".join(lines)

    async def waf_rate_rule_set(
        self, site: str, rule_name: str = "servonaut-rate", limit: int = 2000,
        uri_scope: str = "", action: str = "block", remove: bool = False,
        region: str = "", account: str = "",
    ) -> str:
        """Create/attach (or remove) a WAF rate-based rule on a site's WebACL.

        ``site`` is a WebACL ARN, ALB ARN, or instance id/name. ``limit`` is the
        request count per 5-minute window per client IP; ``uri_scope`` optionally
        restricts the rule to a URI path prefix (e.g. ``/``). This is the durable
        fix for a flood — applied reversibly (``remove=true`` undoes it).
        """
        args = self._with_account({
            'site': site, 'rule_name': rule_name, 'limit': limit,
            'uri_scope': uri_scope, 'action': action, 'remove': remove,
            'region': region,
        }, account)
        allowed, reason = self._guard.check_tool('waf_rate_rule_set')
        if not allowed:
            self._audit.log('waf_rate_rule_set', args, '', False, reason)
            return f"Blocked: {reason}"
        if not isinstance(remove, bool):
            self._audit.log(
                'waf_rate_rule_set', args, '', False,
                'validation: remove must be a boolean')
            return "validation: remove must be true or false (a boolean)."
        try:
            self._names_account('aws', account)
        except UnknownAccountError as e:
            return self._account_refused('waf_rate_rule_set', args, e)
        act = (action or "block").strip().lower()
        if act not in ('block', 'count'):
            self._audit.log('waf_rate_rule_set', args, '', False, 'bad_action')
            return f"Error: action must be 'block' or 'count', got {action!r}."

        acl = await self._resolve_webacl(site, region, account)
        if acl.get("error"):
            return self._webacl_refused('waf_rate_rule_set', args, acl)

        res = await self._waf_service(acl).set_rate_rule(
            acl["name"], acl["id"], acl["scope"], acl["region"],
            rule_name=rule_name, limit=int(limit), uri_scope=uri_scope,
            action=act, remove=remove,
        )
        if not res.get("applied"):
            err = res.get("error", "unknown error")
            self._audit.log('waf_rate_rule_set', args, '', False, f"waf: {err}")
            return f"Error setting rate rule on WebACL {acl['name']}: {err}"

        prev = res.get("previous")
        if remove:
            lines = [f"Removed rate rule '{rule_name}' from WebACL {acl['name']}."]
            if prev:
                lines.append(
                    f"  previous: {prev.get('limit')} req/5min, action="
                    f"{prev.get('action')}{', uri-scoped' if prev.get('uri_scoped') else ''}")
                lines.append(
                    f"  reverse_hint: waf_rate_rule_set site={site} "
                    f"rule_name={rule_name} limit={prev.get('limit')} "
                    f"action={prev.get('action')}  (re-creates the removed rule)")
            else:
                lines.append(
                    f"  reverse_hint: re-add with waf_rate_rule_set site={site} "
                    f"rule_name={rule_name} limit={limit}"
                    + (f" uri_scope={uri_scope}" if uri_scope else ""))
            body = "\n".join(lines)
        else:
            scope_note = f" scoped to URI {uri_scope!r}" if uri_scope else ""
            verb = res.get("created_or_updated", "applied")
            lines = [
                f"{verb.capitalize()} rate rule '{rule_name}' on WebACL "
                f"{acl['name']}: {limit} req/5min per IP{scope_note}, action={act}.",
            ]
            if verb == "updated" and prev:
                # Reversible to the PRIOR state, not just deletable.
                lines.append(
                    f"  previous: {prev.get('limit')} req/5min, action="
                    f"{prev.get('action')}{', uri-scoped' if prev.get('uri_scoped') else ''}")
                lines.append(
                    f"  reverse_hint: restore prior with waf_rate_rule_set "
                    f"site={site} rule_name={rule_name} limit={prev.get('limit')} "
                    f"action={prev.get('action')}")
            else:
                lines.append(
                    f"  reverse_hint: waf_rate_rule_set site={site} "
                    f"rule_name={rule_name} remove=true")
            body = "\n".join(lines)
        self._audit.log('waf_rate_rule_set', args, body, True)
        return body

    async def block_ip(
        self, ip: str, site: str = "", action: str = "block", region: str = "",
        account: str = "",
    ) -> str:
        """Block (or unblock) an IP/CIDR at the layer that actually works.

        Resolves the best layer for ``site`` (a WebACL/ALB ARN or instance):
        prefers the WebACL (it sees the real client IP behind an ALB); falls
        back to a configured SG/NACL ip_ban config; and if neither exists,
        recommends the host layer rather than silently editing the firewall.
        Always reversible. ``action`` is ``block`` or ``unblock``.
        """
        args = self._with_account(
            {'ip': ip, 'site': site, 'action': action, 'region': region}, account,
        )
        allowed, reason = self._guard.check_tool('block_ip')
        if not allowed:
            self._audit.log('block_ip', args, '', False, reason)
            return f"Blocked: {reason}"
        try:
            self._names_account('aws', account)
        except UnknownAccountError as e:
            return self._account_refused('block_ip', args, e)
        act = (action or "block").strip().lower()
        if act not in ('block', 'unblock'):
            self._audit.log('block_ip', args, '', False, 'bad_action')
            return f"Error: action must be 'block' or 'unblock', got {action!r}."
        if not ip.strip():
            self._audit.log('block_ip', args, '', False, 'no_ip')
            return "Error: provide an ip or CIDR to block."
        if not site.strip():
            self._audit.log('block_ip', args, '', False, 'no_site')
            return "Error: provide a site (WebACL/ALB ARN or instance id/name)."

        ban_action = 'ban' if act == 'block' else 'unban'

        # --- layer 1: WebACL (sees the real client IP behind an ALB) ---
        acl = await self._resolve_webacl(site, region, account)
        if acl.get("ambiguous"):
            # Blocking on the wrong server's edge is worse than not at all.
            return self._webacl_refused('block_ip', args, acl)
        if not acl.get("error"):
            res = await self._waf_service(acl).add_ip_to_block_ipset(
                acl["name"], acl["id"], acl["scope"], acl["region"],
                cidrs=[ip], remove=(ban_action == 'unban'),
            )
            if not res.get("error") or res.get("applied"):
                applied = bool(res.get("applied"))
                out = self._format_block_ip(
                    site, ip, act, layer="waf", applied=applied,
                    detail=f"WebACL {acl['name']} IP set {res.get('ip_set','?')}",
                    failed=res.get("failed", []),
                    rationale=(
                        "a WebACL fronts this site — a ban here matches the "
                        "real client IP; host/SG bans would see only the ALB hop."
                    ),
                )
                self._audit.log('block_ip', args, out, applied)
                return out
            webacl_note = res.get("error", "")
        else:
            webacl_note = acl["error"]

        # --- layer 2: a configured SG/NACL/WAF ip_ban config ---
        # Only a config in the site's own AWS account can protect it; with
        # several accounts and the site's unknown, no config is guessed.
        site_account = acl.get("account")
        server = acl.get("server")
        if server is not None and not aws_bans_protect(server):
            return self._block_ip_outside_aws(args, site, ip.strip(), act, acl)
        if (
            site_account is None and self._accounts is not None
            and self._accounts.is_multi('aws')
        ):
            webacl_note += "; the site's AWS account is unknown, so no ban config applies"
        elif self._ip_ban_service is not None:
            configs = self._ban_configs(site_account or "")
            if configs:
                cfg = configs[0]
                try:
                    if ban_action == 'ban':
                        res = await self._ip_ban_service.ban_ip(ip, cfg.name)
                    else:
                        res = await self._ip_ban_service.unban_ip(ip, cfg.name)
                except Exception as e:  # noqa: BLE001
                    res = {'success': False, 'message': tool_failure(e, 'block_ip').text}
                layer = getattr(cfg, 'method', 'sg')
                layer = {'security_group': 'sg', 'nacl': 'nacl', 'waf': 'waf'}.get(layer, layer)
                applied = bool(res.get('success'))
                unlisted = applied and bool(acl.get("unlisted"))
                out = self._format_block_ip(
                    site, ip, act, layer=layer, applied=applied,
                    detail=f"config '{cfg.name}' ({getattr(cfg,'method','')}): {res.get('message','')}",
                    failed=[] if res.get('success') else [{"ip": ip, "reason": res.get('message','')}],
                    rationale=(
                        f"no WebACL resolved ({webacl_note}); used the configured "
                        f"{getattr(cfg,'method','')} '{cfg.name}'. Note: SG/NACL match by "
                        "source IP — best for direct-to-instance traffic; for "
                        "ALB-fronted traffic prefer a WebACL (source IP is the ALB)."
                    ),
                )
                if unlisted:
                    out += f"\n  note: {unlisted_server_note(site, cfg.name, ban_action == 'unban')}"
                self._audit.log(
                    'block_ip', args, out, applied, UNLISTED_SERVER if unlisted else '',
                )
                return out

        # --- layer 3: no AWS layer available → recommend host-level ---
        out = self._format_block_ip(
            site, ip, act, layer="host", applied=False,
            detail=(
                f"No WebACL ({webacl_note}) and no SG/NACL ip_ban config. "
                "Block at the host instead — but only if the box trusts "
                "forwarded IPs (check describe_ingress_path). Apache: "
                f"'Require not ip {ip}'; nginx: 'deny {ip};'. Not applied "
                "automatically (host firewall edits aren't auto-reversible here)."
            ),
            failed=[],
            rationale=(
                "no AWS edge layer (WebACL/SG/NACL) is available for this site, "
                "so the only place left to block is the host itself — and only "
                "if it trusts forwarded IPs."
            ),
        )
        self._audit.log('block_ip', args, out, False, 'no_aws_layer')
        return out

    def _block_ip_outside_aws(self, args, site, ip, action, acl) -> str:
        """The block_ip answer for a server no AWS ban can protect."""
        if not is_address_or_network(ip):
            self._audit.log('block_ip', args, '', False, 'validation: invalid_ip')
            return f"Error: Invalid IP address: {ip!r}."
        advice = on_server_advice([ip], unban=action == 'unblock')
        unknown = descriptor_for(acl.get("family") or "") is None
        why = (
            "the site's provider is not recognised" if unknown
            else "the site is not listed as an AWS server"
        )
        out = self._format_block_ip(
            site, ip, action, layer="host", applied=False, detail=advice, failed=[],
            rationale=(
                f"{why}, so no AWS WebACL, security group or network ACL ban "
                "can protect it; nothing was changed."
            ),
        )
        reason = 'unknown_provider' if unknown else 'not_aws_server'
        self._audit.log('block_ip', args, out, False, reason)
        return out

    def _format_block_ip(self, site, ip, action, layer, applied, detail,
                         failed, rationale=""):
        undo = 'unblock' if action == 'block' else 'block'
        lines = [
            f"block_ip {action} {ip} on {site}:",
            f"  layer_used: {layer}",
        ]
        if rationale:
            lines.append(f"  why: {rationale}")
        lines.append(f"  applied: {applied}")
        lines.append(f"  detail: {detail}")
        if failed:
            for f in failed:
                lines.append(f"  failed: {f.get('ip','')}: {f.get('reason','')}")
        if applied:
            lines.append(f"  reverse_hint: block_ip ip={ip} site={site} action={undo}")
        return "\n".join(lines)

    async def rds_metrics(
        self, db_instance: str, region: str = "", window_hours: int = 3,
        account: str = "",
    ) -> str:
        """Snapshot an RDS instance's health: CPU, connections, credit, latency.

        Reads CloudWatch AWS/RDS metrics (CPUUtilization, DatabaseConnections,
        CPUCreditBalance, Read/WriteLatency, FreeableMemory) for the named DB
        instance. The first thing to check for the shared-RDS noisy-neighbour
        case. ``db_instance`` is the RDS DB instance identifier. Read-only.
        """
        args = self._with_account({'db_instance': db_instance, 'region': region,
                                   'window_hours': window_hours}, account)
        allowed, reason = self._guard.check_tool('rds_metrics')
        if not allowed:
            self._audit.log('rds_metrics', args, '', False, reason)
            return f"Blocked: {reason}"
        try:
            aws_account = self._aws_context(account)
        except UnknownAccountError as e:
            return self._account_refused('rds_metrics', args, e)
        if not db_instance.strip():
            self._audit.log('rds_metrics', args, '', False, 'no_db_instance')
            return "Error: provide a db_instance (the RDS DB instance identifier)."

        from servonaut.services.rds_metrics_service import (
            RDSMetricsService, format_rds_metrics,
        )
        try:
            data = await RDSMetricsService(aws_account).fetch(
                db_instance, region=region, window_hours=max(1, int(window_hours or 3)),
            )
        except Exception as e:  # noqa: BLE001
            fault = tool_failure(e, 'rds_metrics')
            self._audit.log('rds_metrics', args, '', False, f"aws_error: {fault.detail}")
            return f"Error fetching RDS metrics: {fault.text}"

        result = format_rds_metrics(data)
        self._audit.log('rds_metrics', args, result, True)
        return result

    # ------------------------------------------------------------------
    # DB credential setup (staging-token pattern — secrets never in context)
    # ------------------------------------------------------------------

    def open_db_staging_batch(self) -> DBCredentialStaging:
        """Start the staging store for one bulk (fleet) scan and return it.

        The staging cap bounds an agent's open-ended scan calls. A fleet scan
        stages every candidate before any is committed, so under that cap a
        large fleet evicted its own earliest candidates. The batch store has
        no count cap (the batch itself bounds it) and the same expiry. Only
        the latest batch is kept: opening a new one drops the previous
        batch's passwords, since a review table only commits its own scan.
        Pass the store to :meth:`db_scan_stage`; :meth:`db_setup_save`
        finds its tokens without further wiring.
        """
        if self._db_staging_batch is not None:
            self._db_staging_batch.clear()
        self._db_staging_batch = DBCredentialStaging(
            ttl_seconds=self._db_staging_ttl, max_tokens=None,
        )
        return self._db_staging_batch

    async def find_db_setup_instance(self, instance_id: str) -> Optional[Dict]:
        """Resolve *instance_id* exactly as :meth:`db_setup_save` will.

        Lets a human surface refuse a server name that cannot be saved
        under before it asks for connection details and a password.

        Raises:
            AmbiguousInstanceError: The reference names several servers.
            UnknownAccountError: It is qualified with an account that
                cannot connect.
        """
        return await self._find_instance(instance_id.strip())

    def _staged_db_entry(self, token: str):
        """Return ``(store, entry)`` for a live staging token, else ``(None, None)``."""
        for store in (self._db_staging, self._db_staging_batch):
            if store is None:
                continue
            entry = store.entry(token)
            if entry is not None:
                return store, entry
        return None, None

    def _db_staging_miss(self, args: Dict[str, Any], token: str) -> str:
        """Audit and explain a db_setup_save token that is no longer staged."""
        if self._db_staging.was_evicted(token):
            self._audit.log('db_setup_save', args, '', False, 'evicted_token')
            return (
                f"Error: staging token {token!r} was dropped because too many "
                f"candidates were pending (at most {self._db_staging.max_tokens} "
                "are held at once). Run db_setup_scan again and save the "
                "candidates you want before scanning further."
            )
        self._audit.log('db_setup_save', args, '', False, 'unknown_token')
        return (f"Error: unknown or expired staging token {token!r}. Run "
                "db_setup_scan again to re-stage.")

    async def _scan_db_and_stage(
        self, instance, search_path: str, source: str,
        audit_extras: Optional[Dict[str, Any]] = None,
        staging: Optional[DBCredentialStaging] = None,
    ):
        """Run the credential scanner + stage candidates server-side.

        Shared core of :meth:`db_setup_scan` (string/agent surface) and
        :meth:`db_scan_stage` (structured/human surface) so both reuse ONE
        scan+stage path — the parsing lives in
        :class:`DBCredentialScanner`, never reimplemented per surface.

        Returns ``(staged, err)`` where ``staged`` is a list of
        ``(token, DBCandidate)`` (plaintext held only in the staging store
        — *staging* when given, else ``self._db_staging`` — keyed by token)
        and ``err`` is ``None`` or a
        ``(kind, message)`` tuple. With ``auto``, a server that could not be
        reached falls through to the local branch; without a local file to
        read it is an ``ssh_error``, never an empty result. A typed refusal
        stops the scan.
        """
        from servonaut.services.db_credential_scanner import DBCredentialScanner
        scanner = DBCredentialScanner()
        src = (source or "auto").strip().lower()

        candidates = []
        ssh_error: Optional[str] = None
        if src in ("auto", "ssh"):
            command = scanner.build_scan_command(search_path)
            try:
                stdout, stderr = await self._exec_ssh(
                    instance, command, timeout=_DB_SCAN_TIMEOUT_SECONDS,
                    audit_extras=audit_extras,
                )
                candidates = scanner.parse(stdout)
                ssh_error = _connection_failure_of(stderr)
                if ssh_error is not None and (hint := _bw_hint_of(stderr)):
                    ssh_error = f"{ssh_error}. {hint}"
            except SSHOptionRefused as e:
                # Never a quiet "nothing found": the member must learn why, and how to allow it.
                return [], ("team_option_refused", str(e))
            except Exception as e:  # noqa: BLE001
                if update := find_client_update_required(e):
                    return [], ('client_update_required', self._vault_update_message(update))
                if isinstance(e, asyncio.TimeoutError):
                    ssh_error = f"no answer within {_DB_SCAN_TIMEOUT_SECONDS} seconds"
                else:
                    # The pages show this sentence too, so it does not name the tool.
                    ssh_error = tool_failure(e, "The scan").text
        if not candidates and src in ("auto", "local") and search_path:
            import os
            if os.path.isfile(os.path.expanduser(search_path)):
                # The named file was read, so its content is the answer.
                ssh_error = None
                try:
                    with open(os.path.expanduser(search_path), "r",
                              encoding="utf-8", errors="replace") as fh:
                        candidates = scanner.parse_text(fh.read(), search_path)
                except OSError as e:
                    return [], ("local_read", str(e))
        if ssh_error is not None:
            return [], ("ssh_error", ssh_error)

        store = staging if staging is not None else self._db_staging
        staged = []
        for cand in candidates:
            token = store.stage(
                cand,
                instance_id=_instance_key(instance),
                instance_name=str(instance.get('name') or ''),
            )
            staged.append((token, cand))
        return staged, None

    async def db_setup_scan(
        self, instance_id: str, search_path: str = "", source: str = "auto",
    ) -> str:
        """Discover DB credentials for an instance and stage them for setup.

        Reads the app's config (``.env`` / ``DATABASE_URL`` / ``wp-config.php``
        / docker env) — for a managed instance, READ-ONLY over SSH on the box.
        Returns a REDACTED preview plus a staging token per candidate; the
        plaintext password is held server-side and is NEVER returned (so it
        can't leak into your model context). Then call ``db_setup_save`` with
        the chosen token to commit it to the secret store. Read-only.
        """
        args = {'instance_id': instance_id, 'search_path': search_path,
                'source': source}
        allowed, reason = self._guard.check_tool('db_setup_scan')
        if not allowed:
            self._audit.log('db_setup_scan', args, '', False, reason)
            return f"Blocked: {reason}"
        from servonaut.services.db_credential_scanner import validate_search_roots
        try:
            validate_search_roots(search_path)
        except ValueError as e:
            self._audit.log('db_setup_scan', args, '', False, f"validation: {e}")
            return f"validation: {e}"

        instance, error = await self._lookup_instance(
            'db_setup_scan', args, instance_id,
        )
        if error is not None:
            return error

        from servonaut.services.db_credential_scanner import redact
        # key_extras carries key_source (e.g. "bw_personal") when the on-box
        # scan resolved its SSH key from the Bitwarden vault, so the audit row
        # records which credential the scan authenticated with.
        key_extras: Dict[str, Any] = {}
        staged, err = await self._scan_db_and_stage(
            instance, search_path, source, audit_extras=key_extras,
        )
        if err is not None:
            kind, msg = err
            if kind == "client_update_required":
                self._audit.log('db_setup_scan', args, '', False, kind, **key_extras)
                return f"Error: {msg}"
            reason = kind if kind == "team_option_refused" else f"{kind}: {msg}"
            self._audit.log('db_setup_scan', args, '', False, reason, **key_extras)
            if kind in ("ssh_error", "team_option_refused"):
                return f"Error scanning on box: {msg}"
            return f"Error reading {search_path}: {msg}"

        if not staged:
            self._audit.log('db_setup_scan', args, '0 candidates', True, **key_extras)
            return (
                f"No DB credentials found for {instance_id}"
                + (f" under {search_path}" if search_path else "")
                + ". Try db_setup_scan with an explicit search_path (a dir on "
                "the box, or a local .env file), or ask the user for the DSN."
            )

        lines = [
            f"Found {len(staged)} DB credential candidate(s) for "
            f"{instance_id} (passwords hidden — held server-side):",
        ]
        previews = []
        multi = len(staged) > 1
        for token, cand in staged:
            r = redact(cand)
            previews.append(r)
            site = f"[{r['label']}] " if r.get('label') else ""
            lines.append(
                f"  token={token}  {site}{r['engine']} {r['user']}@{r['host']}:"
                f"{r['port']}/{r['database'] or '?'}  pw={r['password_preview']}  "
                f"(from {r['source']})"
            )
        commit_hint = (
            "\nReview with the user, then commit EACH site you want with: "
            "db_setup_save(token=<token>, instance_id='" + instance_id + "'"
            "). Each candidate is stored under its own site label, so several "
            "DBs on this instance coexist — name the site later with app='...'."
            if multi else
            "\nReview with the user, then commit with: db_setup_save("
            "token=<token>, instance_id='" + instance_id + "')."
        )
        lines.append(
            commit_hint + " The password is NOT shown here and will go straight "
            "to the secret store."
        )
        # Audit stores only redacted previews — never the plaintext.
        self._audit.log(
            'db_setup_scan', args, f"{len(previews)} candidates staged", True,
            **key_extras,
        )
        return "\n".join(lines)

    async def db_scan_stage(
        self, instance_id: str, search_path: str = "", source: str = "auto",
        *, staging: Optional[DBCredentialStaging] = None,
    ) -> Dict[str, Any]:
        """Structured sibling of :meth:`db_setup_scan` for human surfaces.

        Same scan + server-side staging as the agent tool, but returns
        structured REDACTED previews (with the staging token) so the TUI
        can render a review table. Commit a chosen row with
        :meth:`db_setup_save` ``(token=...)`` — identical to the agent path.

        Returns ``{"error": str | None, "instance": id, "candidates":
        [{token, engine, user, host, port, database, password_preview,
        source}]}``. Plaintext passwords stay in the staging store;
        only ``redact()`` previews cross this boundary. A bulk scan passes
        the store from :meth:`open_db_staging_batch` as *staging*.
        """
        args = {'instance_id': instance_id, 'search_path': search_path,
                'source': source}
        allowed, reason = self._guard.check_tool('db_setup_scan')
        if not allowed:
            self._audit.log('db_setup_scan', args, '', False, reason)
            return {"error": f"Blocked: {reason}", "instance": instance_id,
                    "candidates": []}

        # Only the TUI calls this, for a person reviewing the scan.
        instance, error = await self._lookup_instance(
            'db_setup_scan', args, instance_id, for_agent=False,
        )
        if error is not None:
            return {"error": error, "instance": instance_id, "candidates": []}

        from servonaut.services.db_credential_scanner import redact
        staged, err = await self._scan_db_and_stage(
            instance, search_path, source, staging=staging,
        )
        if err is not None:
            kind, msg = err
            reason = kind if kind == "client_update_required" else f"{kind}: {msg}"
            self._audit.log('db_setup_scan', args, '', False, reason)
            return {"error": f"{kind}: {msg}", "instance": instance_id,
                    "candidates": []}

        candidates = []
        for token, cand in staged:
            preview = redact(cand)
            preview["token"] = token
            candidates.append(preview)
        self._audit.log(
            'db_setup_scan', args,
            f"{len(candidates)} candidates staged (structured)", True,
        )
        return {"error": None, "instance": instance_id, "candidates": candidates}

    async def db_setup_save(
        self, token: str, instance_id: str = "", engine: str = "",
        host: str = "", port: int = 0, user: str = "", database: str = "",
        password_secret: str = "", label: str = "",
    ) -> str:
        """Commit a staged DB credential (from db_setup_scan) to the secret store.

        Looks up the staged candidate by ``token``, applies any non-empty
        overrides, writes the password into your active secret store, and saves
        a db_profile so db_processlist / db_top_queries work. The password is
        read from server-side staging — never from your context. Mutating:
        confirm with the user first.
        """
        args = {'token': token, 'instance_id': instance_id, 'engine': engine,
                'host': host, 'port': port, 'user': user, 'database': database,
                'password_secret': password_secret}
        allowed, reason = self._guard.check_tool('db_setup_save')
        if not allowed:
            self._audit.log('db_setup_save', args, '', False, reason)
            return f"Blocked: {reason}"

        staging_store, staged = self._staged_db_entry(token)
        if staged is None:
            return self._db_staging_miss(args, token)
        cand = staged.candidate

        if self._secret_provider is None:
            self._audit.log('db_setup_save', args, '', False, 'no_secret_provider')
            return (
                "Error: no secret store is active. Run `servonaut login` (the "
                "secret store is a Solo/Teams feature) so the password can be "
                "stored, then retry."
            )

        from servonaut.services.db_credential_scanner import (
            derive_app_label, sanitize_label,
        )
        # The profile belongs to an instance, keyed by its canonical id;
        # cand.host stays only the connection target below.
        try:
            target = await self._db_profile_target(instance_id, staged)
        except AmbiguousInstanceError as exc:
            return self._ambiguous('db_setup_save', args, exc)
        except UnknownAccountError as exc:
            return self._account_refused('db_setup_save', args, exc)
        if isinstance(target, str):
            self._audit.log('db_setup_save', args, '', False, target)
            return self._db_profile_target_error(target, instance_id)
        target_instance, target_name, scanned_on = target
        eff_engine = (engine.strip() or cand.engine).lower()
        eff_host = host.strip() or cand.host
        eff_port = int(port) if port else cand.port
        eff_user = user.strip() or cand.user
        eff_db = database.strip() or cand.database
        # App/site label: explicit override, else derived from the config path
        # the candidate was found in (the website/app on a multi-site box).
        eff_label = (label.strip() or derive_app_label(cand.source)).strip()
        # Secret name includes the label so multiple DBs on one instance don't
        # collide on db/<instance>. Unlabelled → the legacy single-DB name.
        if password_secret.strip():
            secret_name = password_secret.strip()
        elif eff_label:
            secret_name = f"db/{target_instance}/{sanitize_label(eff_label)}".replace(" ", "_")
        else:
            secret_name = f"db/{target_instance}".replace(" ", "_")

        try:
            await self._secret_provider.set_secret(secret_name, cand.password)
        except Exception as e:  # noqa: BLE001
            fault = tool_failure(e, 'db_setup_save')
            self._audit.log('db_setup_save', args, '', False, f"secret_error: {fault.detail}")
            return f"Error storing secret: {fault.text}"

        # Persist the db_profile, replacing any existing one for the SAME
        # (instance, label) pair — so multiple labelled DBs on one instance
        # coexist, while re-saving the same site updates in place.
        from servonaut.config.schema import DBProfile
        # A profile saved by an earlier release may be keyed by the instance
        # NAME; it is replaced too (instead of duplicating the site) when that
        # name identifies this instance alone. Resolved before reading config
        # so the read-modify-write below has no await inside it.
        _name_key = await self._legacy_name_key(target_name, target_instance)
        config = self._config_manager.get()
        _inst_keys = {target_instance.strip().lower(), _name_key}
        _inst_keys.discard("")
        _label_key = eff_label.strip().lower()
        replaced = [
            p for p in config.db_profiles
            if (p.instance or "").strip().lower() in _inst_keys
            and (p.label or "").strip().lower() == _label_key
        ]
        profiles = [p for p in config.db_profiles if not any(p is r for r in replaced)]
        profiles.append(DBProfile(
            instance=target_instance, engine=eff_engine, host=eff_host,
            port=eff_port, user=eff_user, password_secret=secret_name,
            database=eff_db, label=eff_label,
        ))
        try:
            self._config_manager.update(db_profiles=profiles)
        except Exception as e:  # noqa: BLE001
            fault = tool_failure(e, 'db_setup_save')
            self._audit.log('db_setup_save', args, '', False, f"config_error: {fault.detail}")
            return f"Error saving db_profile: {fault.text}"

        # Consume the token so the staged plaintext doesn't linger.
        staging_store.pop(token, None)

        _label_note = f" [{eff_label}]" if eff_label else ""
        _who = (
            f"{target_name} ({target_instance})"
            if target_name and target_name.lower() != target_instance.lower()
            else target_instance
        )
        _undo = (
            f"db_setup_remove(instance_id='{target_instance}'"
            + (f", app='{eff_label}'" if eff_label else "") + ")"
        )
        _orphaned = sorted({
            p.password_secret for p in replaced
            if p.password_secret and p.password_secret != secret_name
        })
        _select_hint = (
            f" Name the site to target it: "
            f"db_processlist(instance_id='{target_instance}', app='{eff_label}')."
            if eff_label else ""
        )
        result = (
            f"Saved db_profile for {_who}{_label_note}: {eff_engine} "
            f"{eff_user}@{eff_host}:{eff_port}/{eff_db or '?'} "
            f"(password stored in {self.describe_secret_store()} as "
            f"{secret_name!r})."
            + _select_hint + "\n"
            f"  tip: {eff_user!r} looks like the app user — for routine "
            "diagnostics prefer a dedicated read-only DB user (SELECT + "
            "PROCESS) over storing app/admin creds.\n"
            f"  undo: {_undo}"
        )
        if _orphaned:
            result += (
                "\n  note: replaced an earlier profile for this site; its "
                f"secret {', '.join(repr(n) for n in _orphaned)} is still in the "
                "store and is no longer used."
            )
        if scanned_on:
            # Saving a credential scanned on one server for another attaches
            # the wrong server's password; allowed, but never silently.
            result += (
                f"\n  WARNING: these credentials were scanned on {scanned_on} "
                f"but were saved for {_who}. If that was not intended, undo "
                f"with {_undo} and save again without instance_id."
            )
        result += self._unchecked_name_note(target_name, target_instance, instance_id)
        self._audit.log(
            'db_setup_save', args, result, True,
            **({'instance_mismatch': True} if scanned_on else {}),
        )
        return result

    async def _db_profile_target(self, instance_id: str, staged):
        """Resolve which instance a staged credential is saved under.

        Returns ``(canonical_id, name, scanned_on)`` or an error code
        string. An explicit ``instance_id`` is resolved so the profile is
        always keyed by the canonical id, whether the caller typed an id or
        a name; without one, the scanned instance is used. ``scanned_on``
        describes the scanned instance when it differs from the target, and
        is ``None`` otherwise.

        Raises:
            AmbiguousInstanceError: ``instance_id`` names several servers.
            UnknownAccountError: It is qualified with an account that
                cannot connect.
        """
        explicit = instance_id.strip()
        if not explicit:
            if not staged.instance_id:
                return 'no_instance'
            return staged.instance_id, staged.instance_name, None

        instance = await self._find_instance(explicit)
        if not instance:
            return 'instance_not_found'
        canonical = _instance_key(instance)
        name = str(instance.get('name') or '')
        scanned_on = None
        if staged.instance_id and staged.instance_id.lower() != canonical.lower():
            scanned_on = (
                f"{staged.instance_name} ({staged.instance_id})"
                if staged.instance_name else staged.instance_id
            )
        return canonical, name, scanned_on

    async def _instances_matching(self, key: str) -> List[Dict]:
        """Every known instance whose id or name equals *key* (any case).

        Unlike :meth:`_find_instance` this does not stop at the first match,
        so it can tell a unique name from one several servers share.
        """
        needle = (key or "").strip().lower()
        if not needle:
            return []
        return [
            inst for inst in await self._directory.all_instances()
            if needle in (str(inst.get('id', '')).lower(),
                          str(inst.get('name', '')).lower())
        ]

    async def _legacy_name_key(self, name: str, canonical_id: str) -> str:
        """Return *name* lower-cased when name-keyed db_profiles are this instance's.

        Earlier releases keyed some db_profiles by instance name. Such a
        profile is treated as belonging to *canonical_id* only when the name
        identifies that instance alone; a name another server shares (as its
        name or its id) is ambiguous, and the profile is left alone rather
        than risk replacing or removing another server's credentials.
        Returns ``""`` when the name is empty, equals the id, keys no
        profile, is ambiguous, or the fleet cannot be listed in full.
        """
        key = (name or "").strip().lower()
        canonical = (canonical_id or "").strip().lower()
        if not key or key == canonical:
            return ""
        profiles = self._config_manager.get().db_profiles
        if not any((p.instance or "").strip().lower() == key for p in profiles):
            return ""  # nothing is keyed by the name: no need to list the fleet
        try:
            matches = await self._instances_matching(key)
        except Exception as e:  # noqa: BLE001 — unsure means leave it alone
            logger.warning("Could not check which servers are named %r: %s", name, e)
            return ""
        if self._inventory_warnings([]):
            # A server of an unread provider could share the name.
            return ""
        owners = {_instance_key(m).strip().lower() for m in matches}
        return key if owners == {canonical} else ""

    def _unchecked_name_note(self, name: str, canonical_id: str, typed: str) -> str:
        """What to tell the agent when a name-keyed db_profile was left alone
        because a provider could not be read ('' otherwise).

        A profile keyed by the *typed* reference is handled as asked.
        """
        key = (name or "").strip().lower()
        if not key or key in (canonical_id.strip().lower(), typed.strip().lower()):
            return ""
        profiles = self._config_manager.get().db_profiles
        if not any((p.instance or "").strip().lower() == key for p in profiles):
            return ""
        warnings = self._inventory_warnings(self._cached_own_rows())
        if not warnings:
            return ""
        return f"{warnings}\n\nThe db_profile saved under the name {name!r} was left alone."

    def _db_profile_target_error(self, code: str, instance_id: str) -> str:
        if code == 'instance_not_found':
            return self.not_found_text(instance_id)
        return (
            "Error: this staged credential is not tied to a scanned "
            "instance. Pass instance_id='<instance>' to say which server "
            "it belongs to."
        )

    async def db_setup_remove(
        self, instance_id: str, delete_secret: bool = True, app: str = "",
    ) -> str:
        """Remove an instance's db_profile (and its stored secret) — the undo
        for db_setup_save. ``app`` names one site when the instance has
        several DBs; omit it only when there is exactly one. Deletes the
        db_profile from config; when
        ``delete_secret`` is true (default) also deletes the password from the
        secret store. Mutating: confirm with the user first.
        """
        args = {'instance_id': instance_id, 'delete_secret': delete_secret,
                'app': app}
        allowed, reason = self._guard.check_tool('db_setup_remove')
        if not allowed:
            self._audit.log('db_setup_remove', args, '', False, reason)
            return f"Blocked: {reason}"

        if not isinstance(delete_secret, bool):
            self._audit.log(
                'db_setup_remove', args, '', False,
                'validation: delete_secret must be a boolean')
            return "validation: delete_secret must be true or false (a boolean)."

        if not (instance_id or "").strip():
            self._audit.log(
                'db_setup_remove', args, '', False, 'validation: instance_id required')
            return ("Error: instance_id is required — name the server whose "
                    "db_profile should be removed.")

        # Profiles are keyed by the canonical instance id, but older ones may
        # be keyed by name: match the name too when it identifies this
        # instance alone. An instance that no longer resolves is matched on
        # the typed key alone, so its leftover profile can still be removed.
        target = instance_id.strip().lower()
        try:
            instance = await self._find_instance(instance_id.strip())
        except (AmbiguousInstanceError, UnknownAccountError):
            # A name several servers share (or a server of an account that
            # cannot connect) is matched as the typed key only: never as the
            # id of one of them.
            instance = None
        target_id = _instance_key(instance).lower() if instance else target
        target_name = (
            await self._legacy_name_key(str(instance.get('name') or ''), target_id)
            if instance else ''
        )
        name_note = (
            self._unchecked_name_note(str(instance.get('name') or ''), target_id, target)
            if instance else ''
        )
        config = self._config_manager.get()
        keys = {target, target_id, target_name}
        keys.discard("")
        instance_profiles = [
            p for p in config.db_profiles
            if (p.instance or "").strip().lower() in keys
        ]
        if not instance_profiles:
            self._audit.log('db_setup_remove', args, '', False, 'no_db_profile')
            return f"No db_profile found for {instance_id}." + name_note

        if app.strip():
            # The typed key stands in for the name when the name is not
            # this instance's alone: typing it is an explicit choice.
            match = config.db_profile_by_label(target_id, app, target_name or target)
            if match is None:
                sites = ", ".join(sorted(
                    (p.label or "(unlabelled)") for p in instance_profiles
                ))
                self._audit.log('db_setup_remove', args, '', False, 'db_label_no_match')
                return (f"No DB on {instance_id} matches app {app!r}. "
                        f"Stored sites: {sites}.")
        elif len(instance_profiles) == 1:
            match = instance_profiles[0]
        else:
            # app omitted on a multi-DB instance: fall back to the unlabelled
            # "default" DB when there is exactly one — it's an unambiguous
            # target (db_setup_save upserts by (instance, label), so at most one
            # profile per instance is unlabelled). Otherwise the choice is
            # genuinely ambiguous and the caller must name a site.
            unlabelled = [
                p for p in instance_profiles if not (p.label or "").strip()
            ]
            if len(unlabelled) == 1:
                match = unlabelled[0]
            else:
                sites = ", ".join(sorted(
                    (p.label or "(unlabelled)") for p in instance_profiles
                ))
                self._audit.log(
                    'db_setup_remove', args, '', False, 'db_label_required')
                return (
                    f"{instance_id} has {len(instance_profiles)} databases — name "
                    f"one with app='<site>'. Stored sites: {sites}.")

        # Remove only the matched profile (by identity), keep the rest.
        remaining = [p for p in config.db_profiles if p is not match]
        try:
            self._config_manager.update(db_profiles=remaining)
        except Exception as e:  # noqa: BLE001
            fault = tool_failure(e, 'db_setup_remove')
            self._audit.log('db_setup_remove', args, '', False, f"config_error: {fault.detail}")
            return f"Error removing db_profile: {fault.text}"

        secret_note = ""
        if delete_secret and match.password_secret and self._secret_provider is not None:
            try:
                deleted = await self._secret_provider.delete_secret(match.password_secret)
                _store = self.describe_secret_store()
                secret_note = (
                    f" Secret {match.password_secret!r} "
                    + (f"deleted from {_store}." if deleted
                       else f"was not present in {_store}.")
                )
            except Exception as e:  # noqa: BLE001
                secret_note = (f" (could not delete secret "
                               f"{match.password_secret!r}: {tool_failure(e, 'db_setup_remove').text})")
        elif match.password_secret:
            secret_note = (f" Secret {match.password_secret!r} left in the "
                           "store (delete_secret=false or no provider).")

        _lbl = f" [{match.label}]" if match.label else ""
        result = f"Removed db_profile for {instance_id}{_lbl}.{secret_note}{name_note}"
        self._audit.log('db_setup_remove', args, result, True)
        return result

    # ------------------------------------------------------------------
    # Docker read-only probes (container-aware monitoring)
    # ------------------------------------------------------------------
    #
    # Contract (proactive-monitoring tool catalog): all four are
    # tier=readonly, instance-targeted, and return a JSON object encoded
    # as a string. When docker is absent the result is a structured
    # error with message "docker_not_available" (the server maps that to
    # a "no containerized workload detected" skip-reason); a docker
    # binary the SSH user may not talk to yields
    # "docker_permission_denied" (additive).

    # Resolve the docker invocation once per probe: plain `docker` when
    # the SSH user is in the docker group, `sudo -n docker` (never
    # prompts) otherwise. Sentinel lines short-circuit the probe.
    _DOCKER_PRELUDE = (
        'if ! command -v docker >/dev/null 2>&1; then '
        'echo DOCKER_NOT_AVAILABLE; exit 0; fi; '
        'if docker version >/dev/null 2>&1; then D="docker"; '
        'elif sudo -n docker version >/dev/null 2>&1; then D="sudo -n docker"; '
        'else echo DOCKER_PERMISSION_DENIED; exit 0; fi; '
    )

    # Go template projecting exactly the inspect fields docker_ps needs.
    # Single-quoted in the remote command — it must never contain "'".
    _DOCKER_PS_TEMPLATE = (
        '{"name":{{json .Name}},"image":{{json .Config.Image}},'
        '"status":{{json .State.Status}},'
        '"health":{{if .State.Health}}{{json .State.Health.Status}}{{else}}null{{end}},'
        '"restart_count":{{json .RestartCount}},'
        '"started_at":{{json .State.StartedAt}},'
        '"ports":{{json .NetworkSettings.Ports}},'
        '"labels":{{json .Config.Labels}}}'
    )

    _SAFE_CONTAINER_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}')

    async def _docker_probe(
        self, tool: str, args: Dict, instance_id: str,
        docker_command: str, timeout: int = 60,
        key_extras: Optional[Dict[str, Any]] = None,
    ):
        """Shared guard/instance/SSH plumbing for the docker_* tools.

        Returns ``(payload_error_str, stdout)`` — exactly one is None.
        The error string is already audited. *key_extras* gets the
        connection's ``key_source`` (for the caller's own audit row).
        """
        if key_extras is None:
            key_extras = {}
        allowed, reason = self._guard.check_tool(tool)
        if not allowed:
            self._audit.log(tool, args, '', False, reason)
            return f"Blocked: {reason}", None

        instance, error = await self._lookup_instance(tool, args, instance_id)
        if error is not None:
            return error, None

        remote = self._DOCKER_PRELUDE + docker_command
        try:
            stdout, stderr = await self._exec_ssh(
                instance, remote, timeout=timeout, audit_extras=key_extras,
            )
        except asyncio.TimeoutError:
            self._audit.log(tool, args, '', False, 'timeout', **key_extras)
            return f"Error: {tool} timed out after {timeout} seconds", None
        except Exception as e:
            fault = tool_failure(e, tool)
            self._audit.log(tool, args, '', False, self._ssh_failure_reason(e), **key_extras)
            return f"Error: {fault.text}", None

        head = stdout.strip().splitlines()[0].strip() if stdout.strip() else ""
        if head == "DOCKER_NOT_AVAILABLE":
            self._audit.log(tool, args, '', False, 'docker_not_available', **key_extras)
            return "Error: docker_not_available", None
        if head == "DOCKER_PERMISSION_DENIED":
            self._audit.log(tool, args, '', False, 'docker_permission_denied', **key_extras)
            return "Error: docker_permission_denied", None
        return None, stdout

    async def docker_ps(self, instance_id: str) -> str:
        """List containers (state, health, restarts, ports, compose labels).

        Read-only container inventory for one instance; JSON output per
        the proactive-monitoring tool contract.
        """
        from servonaut.utils.docker_probe import parse_docker_ps_lines

        args = {'instance_id': instance_id}
        remote = (
            'IDS=$($D ps -aq 2>/dev/null | head -100); '
            '[ -n "$IDS" ] && $D inspect --format '
            f"'{self._DOCKER_PS_TEMPLATE}' $IDS 2>/dev/null; true"
        )
        key_extras: Dict[str, Any] = {}
        error, stdout = await self._docker_probe(
            'docker_ps', args, instance_id, remote, key_extras=key_extras,
        )
        if error is not None:
            return error
        result = json.dumps({"containers": parse_docker_ps_lines(stdout)})
        self._audit.log('docker_ps', args, f"{len(result)} chars", True, **key_extras)
        return result

    async def docker_stats(self, instance_id: str) -> str:
        """Single-sample container resource usage (CPU, memory, PIDs)."""
        from servonaut.utils.docker_probe import parse_docker_stats_lines

        args = {'instance_id': instance_id}
        remote = "$D stats --no-stream --format '{{json .}}' 2>/dev/null; true"
        key_extras: Dict[str, Any] = {}
        error, stdout = await self._docker_probe(
            'docker_stats', args, instance_id, remote, timeout=90, key_extras=key_extras,
        )
        if error is not None:
            return error
        result = json.dumps({"containers": parse_docker_stats_lines(stdout)})
        self._audit.log('docker_stats', args, f"{len(result)} chars", True, **key_extras)
        return result

    async def docker_logs(
        self, instance_id: str, container: str, lines: int = 200,
    ) -> str:
        """Tail one container's logs (bounded)."""
        args = {'instance_id': instance_id, 'container': container,
                'lines': lines}
        if not self._SAFE_CONTAINER_RE.fullmatch(container or ""):
            self._audit.log('docker_logs', args, '', False,
                            'validation: invalid_container_name')
            return f"validation: invalid container name: {container!r}"
        n = max(1, min(int(lines or 200), 1000))
        quoted = shell_quote(container)
        # 2>&1 — container stderr is half the story for crash loops.
        # Byte-cap defensively; a chatty container can emit MBs in 1000
        # lines and evidence strings are bounded server-side anyway.
        remote = f'$D logs --tail {n} {quoted} 2>&1 | tail -c 200000'
        key_extras: Dict[str, Any] = {}
        error, stdout = await self._docker_probe(
            'docker_logs', args, instance_id, remote, timeout=60, key_extras=key_extras,
        )
        if error is not None:
            return error
        result = json.dumps({
            "container": container,
            "lines": stdout.splitlines()[-n:],
        })
        self._audit.log('docker_logs', args, f"{len(result)} chars", True, **key_extras)
        return result

    async def docker_events_summary(
        self, instance_id: str, since_minutes: int = 1440,
    ) -> str:
        """Aggregate container lifecycle events (die/oom/restart/kill/start)."""
        from servonaut.utils.docker_probe import summarize_docker_events

        args = {'instance_id': instance_id, 'since_minutes': since_minutes}
        minutes = max(1, min(int(since_minutes or 1440), 10080))
        # Filter daemon-side: healthcheck exec_* chatter dominates the raw
        # stream (verified on a live compose host — thousands of lines per
        # day), so only the lifecycle events we aggregate cross the wire.
        remote = (
            f"$D events --since {minutes}m --until \"$(date +%s)\" "
            "--filter type=container "
            "--filter event=die --filter event=oom --filter event=restart "
            "--filter event=kill --filter event=start "
            "--format '{{json .}}' 2>/dev/null; true"
        )
        key_extras: Dict[str, Any] = {}
        error, stdout = await self._docker_probe(
            'docker_events_summary', args, instance_id, remote, timeout=90, key_extras=key_extras,
        )
        if error is not None:
            return error
        result = json.dumps({"events": summarize_docker_events(stdout)})
        self._audit.log('docker_events_summary', args,
                        f"{len(result)} chars", True, **key_extras)
        return result

    # ------------------------------------------------------------------
    # System-health read-only probes (journal / TLS / auth log)
    # ------------------------------------------------------------------
    #
    # Phase-B breadth contract: all three are tier=readonly,
    # instance-targeted, JSON-object output, error slugs per §F.1
    # (journal_not_available / journal_permission_denied /
    # openssl_not_available / auth_log_not_available /
    # auth_log_permission_denied). Same sudo -n (never prompts)
    # fallback posture as the docker_* probes.

    async def journal_errors(
        self, instance_id: str, since_minutes: int = 1440, top_n: int = 20,
    ) -> str:
        """Aggregate journald errors, OOM kills, and service restarts.

        Read-only: journalctl at priority err, kernel OOM lines, and
        PID-1 restart/failure records, aggregated per unit.
        """
        from servonaut.utils.system_probe import parse_journal_errors

        args = {'instance_id': instance_id, 'since_minutes': since_minutes,
                'top_n': top_n}
        allowed, reason = self._guard.check_tool('journal_errors')
        if not allowed:
            self._audit.log('journal_errors', args, '', False, reason)
            return f"Blocked: {reason}"
        instance, error = await self._lookup_instance(
            'journal_errors', args, instance_id,
        )
        if error is not None:
            return error

        minutes = max(1, min(int(since_minutes or 1440), 10080))
        remote = (
            'if ! command -v journalctl >/dev/null 2>&1; then '
            'echo JOURNAL_NOT_AVAILABLE; exit 0; fi; '
            'if journalctl -q -n 1 >/dev/null 2>&1; then J="journalctl"; '
            'elif sudo -n journalctl -q -n 1 >/dev/null 2>&1; then '
            'J="sudo -n journalctl"; '
            'else echo JOURNAL_PERMISSION_DENIED; exit 0; fi; '
            f'S="@$(( $(date +%s) - {minutes * 60} ))"; '
            'echo "===ERR==="; '
            '$J -p err --since "$S" -o json --no-pager 2>/dev/null | tail -n 4000; '
            'echo "===OOM==="; '
            '$J -k --since "$S" --no-pager 2>/dev/null '
            '| grep -iE "out of memory|oom-kill" | tail -n 200; '
            'echo "===RESTARTS==="; '
            '$J _PID=1 --since "$S" --no-pager 2>/dev/null '
            '| grep -E "Scheduled restart|Failed with result" | tail -n 500; '
            'echo "===FAILED==="; '
            'systemctl --failed --no-legend --plain 2>/dev/null | head -n 100; '
            'true'
        )
        key_extras: Dict[str, Any] = {}
        try:
            stdout, _stderr = await self._exec_ssh(instance, remote, timeout=90, audit_extras=key_extras)
        except asyncio.TimeoutError:
            self._audit.log('journal_errors', args, '', False, 'timeout', **key_extras)
            return "Error: journal_errors timed out after 90 seconds"
        except Exception as e:
            fault = tool_failure(e, 'journal_errors')
            self._audit.log('journal_errors', args, '', False, self._ssh_failure_reason(e), **key_extras)
            return f"Error: {fault.text}"

        head = stdout.strip().splitlines()[0].strip() if stdout.strip() else ""
        if head == "JOURNAL_NOT_AVAILABLE":
            self._audit.log('journal_errors', args, '', False, 'journal_not_available', **key_extras)
            return "Error: journal_not_available"
        if head == "JOURNAL_PERMISSION_DENIED":
            self._audit.log('journal_errors', args, '', False,
                            'journal_permission_denied', **key_extras)
            return "Error: journal_permission_denied"

        result = json.dumps(parse_journal_errors(
            stdout, top_n=max(1, min(int(top_n or 20), 100)),
        ))
        self._audit.log('journal_errors', args, f"{len(result)} chars", True, **key_extras)
        return result

    async def disk_usage(self, instance_id: str, top_n: int = 20) -> str:
        """Per-filesystem usage plus top directory consumers.

        Read-only: df (bytes + inodes, pseudo-filesystems excluded) and a
        depth-2 du under the fullest mount (sudo -n when available so
        root-owned trees are counted).
        """
        from servonaut.utils.system_probe import parse_disk_usage

        args = {'instance_id': instance_id, 'top_n': top_n}
        allowed, reason = self._guard.check_tool('disk_usage')
        if not allowed:
            self._audit.log('disk_usage', args, '', False, reason)
            return f"Blocked: {reason}"
        instance, error = await self._lookup_instance(
            'disk_usage', args, instance_id,
        )
        if error is not None:
            return error

        remote = (
            'X="-x tmpfs -x devtmpfs -x squashfs -x overlay"; '
            'echo "===FS==="; '
            'df -P -B1 $X 2>/dev/null | tail -n +2; '
            'echo "===INODES==="; '
            'df -P -i $X 2>/dev/null | tail -n +2; '
            'M=$(df -P $X 2>/dev/null | tail -n +2 '
            '| sort -k5 -rn | head -n 1 | awk \'{print $6}\'); '
            'echo "===TOP==="; '
            'if sudo -n true 2>/dev/null; then DU="sudo -n du"; '
            'else DU="du"; fi; '
            'if [ -n "$M" ]; then '
            '$DU -x -B1 -d 2 "$M" 2>/dev/null | sort -rn | head -n 60; fi; '
            'true'
        )
        key_extras: Dict[str, Any] = {}
        try:
            stdout, _stderr = await self._exec_ssh(instance, remote, timeout=120, audit_extras=key_extras)
        except asyncio.TimeoutError:
            self._audit.log('disk_usage', args, '', False, 'timeout', **key_extras)
            return "Error: disk_usage timed out after 120 seconds"
        except Exception as e:
            fault = tool_failure(e, 'disk_usage')
            self._audit.log('disk_usage', args, '', False, self._ssh_failure_reason(e), **key_extras)
            return f"Error: {fault.text}"

        parsed = parse_disk_usage(
            stdout, top_n=max(1, min(int(top_n or 20), 100)),
        )
        if not parsed["filesystems"]:
            self._audit.log('disk_usage', args, '', False, 'df_not_available', **key_extras)
            return "Error: df_not_available"
        result = json.dumps(parsed)
        self._audit.log('disk_usage', args, f"{len(result)} chars", True, **key_extras)
        return result

    async def pending_updates(self, instance_id: str) -> str:
        """Pending package updates + reboot-required state.

        Read-only: apt-get -s (simulation, no lock) on Debian/Ubuntu,
        dnf updateinfo/check-update on RHEL-family. Never installs.
        """
        from servonaut.utils.system_probe import parse_pending_updates

        args = {'instance_id': instance_id}
        allowed, reason = self._guard.check_tool('pending_updates')
        if not allowed:
            self._audit.log('pending_updates', args, '', False, reason)
            return f"Blocked: {reason}"
        instance, error = await self._lookup_instance(
            'pending_updates', args, instance_id,
        )
        if error is not None:
            return error

        remote = (
            'if command -v apt-get >/dev/null 2>&1; then '
            'echo "===APT==="; '
            'apt-get -s -o Debug::NoLocking=1 upgrade 2>/dev/null '
            '| grep "^Inst" | head -n 500; '
            'echo "===REBOOT==="; '
            'if [ -f /var/run/reboot-required ]; then echo yes; '
            'else echo no; fi; '
            'elif command -v dnf >/dev/null 2>&1; then '
            'echo "===DNF_SEC==="; '
            'dnf -q updateinfo list security 2>/dev/null | head -n 500; '
            'echo "===DNF_ALL==="; '
            'dnf -q check-update 2>/dev/null | head -n 500; '
            'echo "===REBOOT==="; '
            'if command -v needs-restarting >/dev/null 2>&1; then '
            'if needs-restarting -r >/dev/null 2>&1; then echo no; '
            'else echo yes; fi; else echo unknown; fi; '
            'else echo PKG_MANAGER_NOT_SUPPORTED; fi; '
            'true'
        )
        key_extras: Dict[str, Any] = {}
        try:
            stdout, _stderr = await self._exec_ssh(instance, remote, timeout=120, audit_extras=key_extras)
        except asyncio.TimeoutError:
            self._audit.log('pending_updates', args, '', False, 'timeout', **key_extras)
            return "Error: pending_updates timed out after 120 seconds"
        except Exception as e:
            fault = tool_failure(e, 'pending_updates')
            self._audit.log('pending_updates', args, '', False,
                            self._ssh_failure_reason(e), **key_extras)
            return f"Error: {fault.text}"

        head = stdout.strip().splitlines()[0].strip() if stdout.strip() else ""
        if head == "PKG_MANAGER_NOT_SUPPORTED":
            self._audit.log('pending_updates', args, '', False,
                            'pkg_manager_not_supported', **key_extras)
            return "Error: pkg_manager_not_supported"

        result = json.dumps(parse_pending_updates(stdout))
        self._audit.log('pending_updates', args, f"{len(result)} chars", True, **key_extras)
        return result

    async def security_audit(self, instance_id: str) -> str:
        """Baseline security posture of one instance (sshd + file perms).

        Read-only. Two signals, both non-mutating:

        * **sshd** — effective values of four hardening directives via
          ``sshd -T`` (the authoritative merged config, not a file grep):
          permit-root-login, password-authentication, permit-empty-passwords,
          x11-forwarding. Keys are passed through in ``sshd -T`` form; the
          server normalises them to canonical directive names.
        * **insecure_files** — a ``stat`` of a CURATED candidate list of
          sensitive paths (sshd/sudoers/cron/passwd-family/root's keys),
          reporting only those that are world-writable or not root-owned.
          The curated list is the safety boundary on what the paired
          fix_permissions remediation can ever target.

        Returns JSON ``{sshd: {directive: value}, insecure_files: [{path,
        mode, owner, issue}]}``. Never changes sshd config or file perms.
        """
        from servonaut.utils.system_probe import parse_security_audit

        args = {'instance_id': instance_id}
        allowed, reason = self._guard.check_tool('security_audit')
        if not allowed:
            self._audit.log('security_audit', args, '', False, reason)
            return f"Blocked: {reason}"
        instance, error = await self._lookup_instance(
            'security_audit', args, instance_id,
        )
        if error is not None:
            return error

        # sshd -T needs root (sudo -n fallback to a root ssh session); the
        # stat loop reads inode metadata only (no content), so it works for
        # any path the ssh user can see. Both sections degrade to partial
        # rather than erroring. All read-only: sshd -T dumps config, stat
        # reads metadata, no redirects/writes anywhere.
        remote = (
            "( sudo -n sshd -T 2>/dev/null || sshd -T 2>/dev/null ) | "
            "awk '{k=tolower($1)} "
            'k=="permitrootlogin"||k=="passwordauthentication"||'
            'k=="permitemptypasswords"||k=="x11forwarding"'
            '{v=$2; for(i=3;i<=NF;i++)v=v" "$i; print "SSHD|"k"|"v}\'; '
            "for f in /etc/ssh/sshd_config /etc/ssh/sshd_config.d/* "
            "/etc/ssh/ssh_host_*_key /etc/sudoers /etc/sudoers.d/* "
            "/etc/crontab /etc/cron.d/* /etc/passwd /etc/shadow /etc/group "
            "/etc/gshadow /root/.ssh/*; do "
            '[ -e "$f" ] || continue; '
            "meta=$(stat -c '%a|%U|%G' \"$f\" 2>/dev/null) || continue; "
            "printf 'FILE|%s|%s\\n' \"$f\" \"$meta\"; "
            "done; true"
        )
        key_extras: Dict[str, Any] = {}
        try:
            stdout, _stderr = await self._exec_ssh(instance, remote, timeout=90, audit_extras=key_extras)
        except asyncio.TimeoutError:
            self._audit.log('security_audit', args, '', False, 'timeout', **key_extras)
            return "Error: security_audit timed out after 90 seconds"
        except Exception as e:
            fault = tool_failure(e, 'security_audit')
            self._audit.log('security_audit', args, '', False,
                            self._ssh_failure_reason(e), **key_extras)
            return f"Error: {fault.text}"

        result = json.dumps(parse_security_audit(stdout))
        self._audit.log('security_audit', args, f"{len(result)} chars", True, **key_extras)
        return result

    async def service_state(self, instance_id: str) -> str:
        """Enablement / active / reload state of the box's enabled services.

        Read-only: for each enabled ``.service`` unit, ``systemctl
        is-enabled`` / ``is-active`` plus ``NeedDaemonReload`` (the unit file
        on disk differs from what the daemon loaded). Powers the service-state
        detector: enabled-but-inactive, needs-reload, and active-but-
        unnecessary. Never changes unit state.
        """
        from servonaut.utils.system_probe import parse_service_state

        args = {'instance_id': instance_id}
        allowed, reason = self._guard.check_tool('service_state')
        if not allowed:
            self._audit.log('service_state', args, '', False, reason)
            return f"Blocked: {reason}"
        instance, error = await self._lookup_instance(
            'service_state', args, instance_id,
        )
        if error is not None:
            return error

        # Enabled service units only (bounded); per unit report is-enabled /
        # is-active / NeedDaemonReload as a pipe-delimited row.
        remote = (
            "systemctl list-unit-files --type=service --state=enabled "
            "--no-legend 2>/dev/null | awk '{print $1}' | head -n 200 | "
            "while read u; do "
            'en=$(systemctl is-enabled "$u" 2>/dev/null || echo unknown); '
            'ac=$(systemctl is-active "$u" 2>/dev/null || echo unknown); '
            'nr=$(systemctl show "$u" -p NeedDaemonReload --value '
            '2>/dev/null || echo no); '
            "printf '%s|%s|%s|%s\\n' \"$u\" \"$en\" \"$ac\" \"$nr\"; "
            "done; true"
        )
        key_extras: Dict[str, Any] = {}
        try:
            stdout, _stderr = await self._exec_ssh(instance, remote, timeout=90, audit_extras=key_extras)
        except asyncio.TimeoutError:
            self._audit.log('service_state', args, '', False, 'timeout', **key_extras)
            return "Error: service_state timed out after 90 seconds"
        except Exception as e:
            fault = tool_failure(e, 'service_state')
            self._audit.log('service_state', args, '', False, self._ssh_failure_reason(e), **key_extras)
            return f"Error: {fault.text}"

        result = json.dumps(parse_service_state(stdout))
        self._audit.log('service_state', args, f"{len(result)} chars", True, **key_extras)
        return result

    async def tls_cert_check(self, instance_id: str) -> str:
        """Discover TLS certs (certbot + nginx/apache configs) and read expiry.

        Read-only: openssl x509 over each discovered cert path. A box
        with no certs returns {"certs": []} — that is a finding-free
        result, not an error.
        """
        from servonaut.utils.system_probe import parse_tls_certs

        args = {'instance_id': instance_id}
        allowed, reason = self._guard.check_tool('tls_cert_check')
        if not allowed:
            self._audit.log('tls_cert_check', args, '', False, reason)
            return f"Blocked: {reason}"
        instance, error = await self._lookup_instance(
            'tls_cert_check', args, instance_id,
        )
        if error is not None:
            return error

        remote = (
            'if ! command -v openssl >/dev/null 2>&1; then '
            'echo OPENSSL_NOT_AVAILABLE; exit 0; fi; '
            # certbot live dirs are typically root-only — the GLOB
            # itself needs the sudo -n fallback, not just the file read
            # (verified live: the unprivileged glob sees nothing while
            # certs exist).
            'CERTS=$(for f in /etc/letsencrypt/live/*/fullchain.pem; do '
            '[ -e "$f" ] && echo "$f"; done); '
            '[ -z "$CERTS" ] && CERTS=$(sudo -n sh -c '
            '\'for f in /etc/letsencrypt/live/*/fullchain.pem; do '
            '[ -e "$f" ] && echo "$f"; done\' 2>/dev/null); '
            "NG=$(grep -rhE '^[[:space:]]*ssl_certificate[[:space:]]' "
            "/etc/nginx 2>/dev/null | awk '{print $2}' | tr -d ';'); "
            "AP=$(grep -rhE '^[[:space:]]*SSLCertificateFile[[:space:]]' "
            "/etc/apache2 /etc/httpd 2>/dev/null | awk '{print $2}'); "
            'for f in $CERTS $NG $AP; do '
            'echo "===CERT:$f==="; '
            'if [ -r "$f" ]; then '
            'openssl x509 -noout -subject -issuer -enddate -in "$f" 2>/dev/null; '
            'else sudo -n openssl x509 -noout -subject -issuer -enddate '
            '-in "$f" 2>/dev/null; fi; done; true'
        )
        key_extras: Dict[str, Any] = {}
        try:
            stdout, _stderr = await self._exec_ssh(instance, remote, timeout=60, audit_extras=key_extras)
        except asyncio.TimeoutError:
            self._audit.log('tls_cert_check', args, '', False, 'timeout', **key_extras)
            return "Error: tls_cert_check timed out after 60 seconds"
        except Exception as e:
            fault = tool_failure(e, 'tls_cert_check')
            self._audit.log('tls_cert_check', args, '', False, self._ssh_failure_reason(e), **key_extras)
            return f"Error: {fault.text}"

        head = stdout.strip().splitlines()[0].strip() if stdout.strip() else ""
        if head == "OPENSSL_NOT_AVAILABLE":
            self._audit.log('tls_cert_check', args, '', False,
                            'openssl_not_available', **key_extras)
            return "Error: openssl_not_available"

        result = json.dumps({"certs": parse_tls_certs(stdout)})
        self._audit.log('tls_cert_check', args, f"{len(result)} chars", True, **key_extras)
        return result

    async def auth_log_summary(
        self, instance_id: str, since_minutes: int = 1440, top_n: int = 20,
    ) -> str:
        """Summarize SSH auth activity: failed logins, invalid users, accepts.

        Read-only: tails the box's auth log (auth.log / secure, journald
        ssh units as fallback) and aggregates per source IP. The window
        is line-bounded (last 20k lines) — ``since_minutes`` applies
        exactly on the journald path and approximately on file tails.
        """
        from servonaut.utils.system_probe import summarize_auth_log

        args = {'instance_id': instance_id, 'since_minutes': since_minutes,
                'top_n': top_n}
        allowed, reason = self._guard.check_tool('auth_log_summary')
        if not allowed:
            self._audit.log('auth_log_summary', args, '', False, reason)
            return f"Blocked: {reason}"
        instance, error = await self._lookup_instance(
            'auth_log_summary', args, instance_id,
        )
        if error is not None:
            return error

        minutes = max(1, min(int(since_minutes or 1440), 10080))
        remote = (
            'F=""; for f in /var/log/auth.log /var/log/secure; do '
            '[ -e "$f" ] && F="$f" && break; done; '
            'if [ -n "$F" ]; then '
            'echo "===AUTHLOG:$F==="; '
            'if [ -r "$F" ]; then tail -n 20000 "$F"; '
            'else sudo -n tail -n 20000 "$F" 2>/dev/null '
            '|| echo AUTH_LOG_PERMISSION_DENIED; fi; '
            'elif command -v journalctl >/dev/null 2>&1; then '
            'echo "===AUTHJOURNAL==="; '
            f'S="@$(( $(date +%s) - {minutes * 60} ))"; '
            '{ journalctl -u ssh -u sshd --since "$S" --no-pager 2>/dev/null '
            '|| sudo -n journalctl -u ssh -u sshd --since "$S" --no-pager '
            '2>/dev/null; } | tail -n 20000; '
            'else echo AUTH_LOG_NOT_AVAILABLE; fi; '
            # Additive fail2ban block — what's ALREADY mitigated, so the
            # detector can separate already-banned IPs from the ones still
            # getting through. A fail2ban read failure NULLs the block; it
            # must never sink the auth-log data above.
            'echo "===FAIL2BAN==="; '
            'if command -v fail2ban-client >/dev/null 2>&1; then '
            'echo "INSTALLED=true"; '
            'echo "ACTIVE=$(systemctl is-active fail2ban 2>/dev/null '
            '|| echo unknown)"; '
            'FB=""; '
            'if fail2ban-client status >/dev/null 2>&1; then '
            'FB="fail2ban-client"; '
            'elif sudo -n fail2ban-client status >/dev/null 2>&1; then '
            'FB="sudo -n fail2ban-client"; fi; '
            'if [ -n "$FB" ]; then '
            'echo "MAXRETRY=$($FB get sshd maxretry 2>/dev/null)"; '
            'echo "FINDTIME=$($FB get sshd findtime 2>/dev/null)"; '
            'echo "BANTIME=$($FB get sshd bantime 2>/dev/null)"; '
            'ST=$($FB status sshd 2>/dev/null); '
            'if [ -n "$ST" ]; then echo "JAIL_ACTIVE=true"; '
            'else echo "JAIL_ACTIVE=false"; fi; '
            'echo "$ST" | grep -i "banned ip list" '
            '| sed "s/.*[Bb]anned IP list:[[:space:]]*//" '
            '| sed "s/^/BANNED=/"; '
            'else echo "CLIENT_UNREADABLE=true"; fi; '
            'else echo "INSTALLED=false"; fi; '
            'true'
        )
        key_extras: Dict[str, Any] = {}
        try:
            stdout, _stderr = await self._exec_ssh(instance, remote, timeout=90, audit_extras=key_extras)
        except asyncio.TimeoutError:
            self._audit.log('auth_log_summary', args, '', False, 'timeout', **key_extras)
            return "Error: auth_log_summary timed out after 90 seconds"
        except Exception as e:
            fault = tool_failure(e, 'auth_log_summary')
            self._audit.log('auth_log_summary', args, '', False, self._ssh_failure_reason(e), **key_extras)
            return f"Error: {fault.text}"

        stripped = stdout.strip()
        head = stripped.splitlines()[0].strip() if stripped else ""
        if head == "AUTH_LOG_NOT_AVAILABLE":
            self._audit.log('auth_log_summary', args, '', False,
                            'auth_log_not_available', **key_extras)
            return "Error: auth_log_not_available"
        if "AUTH_LOG_PERMISSION_DENIED" in stripped[:2000]:
            self._audit.log('auth_log_summary', args, '', False,
                            'auth_log_permission_denied', **key_extras)
            return "Error: auth_log_permission_denied"

        result = json.dumps(summarize_auth_log(
            stdout, top_n=max(1, min(int(top_n or 20), 100)),
        ))
        self._audit.log('auth_log_summary', args, f"{len(result)} chars", True, **key_extras)
        return result

    async def detect_onbox_firewall(self, instance_id: str) -> str:
        """Detect the box's ACTIVE firewall for on-box IP blocking.

        Returns one of ``"ufw"`` / ``"firewalld"`` / ``"nftables"`` (the
        block_ip on-box method to use) or ``"none"`` when no usable
        firewall is active, or ``"unknown"`` when the box can't be
        reached. Read-only — probes tool availability + active state, in
        preference order ufw → firewalld → nftables (ufw/firewalld are
        managed frontends and preferred when running; nftables is the
        universal fallback). Not a registered MCP tool: a helper the
        findings screen calls to parameterise a block_ip preview on a
        non-AWS instance.
        """
        try:
            instance = await self._find_instance(instance_id)
        except (AmbiguousInstanceError, UnknownAccountError):
            return "unknown"
        if not instance:
            return "unknown"
        remote = (
            'if command -v ufw >/dev/null 2>&1 && '
            '{ ufw status 2>/dev/null || sudo -n ufw status 2>/dev/null; } '
            '| grep -qi "status: active"; then echo ufw; '
            'elif command -v firewall-cmd >/dev/null 2>&1 && '
            '{ firewall-cmd --state 2>/dev/null '
            '|| sudo -n firewall-cmd --state 2>/dev/null; } '
            '| grep -qi running; then echo firewalld; '
            'elif command -v nft >/dev/null 2>&1; then echo nftables; '
            'else echo none; fi'
        )
        try:
            stdout, _stderr = await self._exec_ssh(instance, remote, timeout=30)
        except Exception:  # noqa: BLE001 — detection is best-effort
            return "unknown"
        token = stdout.strip().splitlines()[-1].strip() if stdout.strip() else ""
        return token if token in {
            "ufw", "firewalld", "nftables", "none",
        } else "unknown"

    async def docker_log_summary(
        self, instance_id: str, container: str,
        since_minutes: int = 1440, top_n: int = 20,
    ) -> str:
        """Aggregate one container's log stream (v2 contract).

        Web-style parsing (status mix, 4xx/5xx rates, top paths) when
        the stream looks like access logs — plain or JSON — and
        error-pattern grouping otherwise. Aggregation happens CLI-side
        before anything crosses the wire: that is both the cost control
        and the privacy control (raw container logs never ship).
        """
        from servonaut.utils.docker_probe import summarize_container_log

        args = {'instance_id': instance_id, 'container': container,
                'since_minutes': since_minutes, 'top_n': top_n}
        allowed, reason = self._guard.check_tool('docker_log_summary')
        if not allowed:
            self._audit.log('docker_log_summary', args, '', False, reason)
            return f"Blocked: {reason}"
        if not self._SAFE_CONTAINER_RE.fullmatch(container or ""):
            self._audit.log('docker_log_summary', args, '', False,
                            'validation: invalid_container_name')
            return f"validation: invalid container name: {container!r}"
        instance, error = await self._lookup_instance(
            'docker_log_summary', args, instance_id,
        )
        if error is not None:
            return error

        minutes = max(1, min(int(since_minutes or 1440), 10080))
        quoted = shell_quote(container)
        remote = (
            self._DOCKER_PRELUDE
            + f'if ! $D inspect {quoted} >/dev/null 2>&1; then '
            'echo CONTAINER_NOT_FOUND; exit 0; fi; '
            f'$D logs --since {minutes}m --tail 20000 {quoted} 2>&1 '
            '| tail -c 400000; true'
        )
        key_extras: Dict[str, Any] = {}
        try:
            stdout, _stderr = await self._exec_ssh(instance, remote, timeout=90, audit_extras=key_extras)
        except asyncio.TimeoutError:
            self._audit.log('docker_log_summary', args, '', False, 'timeout', **key_extras)
            return "Error: docker_log_summary timed out after 90 seconds"
        except Exception as e:
            fault = tool_failure(e, 'docker_log_summary')
            self._audit.log('docker_log_summary', args, '', False,
                            self._ssh_failure_reason(e), **key_extras)
            return f"Error: {fault.text}"

        head = stdout.strip().splitlines()[0].strip() if stdout.strip() else ""
        if head == "DOCKER_NOT_AVAILABLE":
            self._audit.log('docker_log_summary', args, '', False,
                            'docker_not_available', **key_extras)
            return "Error: docker_not_available"
        if head == "DOCKER_PERMISSION_DENIED":
            self._audit.log('docker_log_summary', args, '', False,
                            'docker_permission_denied', **key_extras)
            return "Error: docker_permission_denied"
        if head == "CONTAINER_NOT_FOUND":
            self._audit.log('docker_log_summary', args, '', False,
                            'container_not_found', **key_extras)
            return "Error: container_not_found"
        if not stdout.strip():
            self._audit.log('docker_log_summary', args, '', False,
                            'no_logs_available', **key_extras)
            return "Error: no_logs_available"

        summary = summarize_container_log(
            stdout, top_n=max(1, min(int(top_n or 20), 100)),
        )
        result = json.dumps(summary)
        self._audit.log('docker_log_summary', args,
                        f"{len(result)} chars", True, **key_extras)
        return result
