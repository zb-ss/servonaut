"""Bridge between hosted AI ``tool_call`` SSE events and the local relay (T6).

Receives :class:`ToolCall` events the streaming consumer surfaces from
``POST /api/ai/chat``, drives a confirmation modal sized by the tool's
``guard_level``, executes the call via :class:`RelayExecutors`, then
posts the result back to ``POST /api/ai/chat/tool-result`` so the
server can close its turn.

Hard requirements (architect plan §T6 invariants):

- ``readonly``  → no confirm prompt, execute immediately.
- ``standard``  → ``confirm_callback`` returns y/n.
- ``dangerous`` → ``confirm_callback`` returns typed-RUN; only reachable
  when ``auth_service.has_dangerous_ai_tools`` is True.
- Local execution timeout (``asyncio.TimeoutError``) → ``status="timeout"``.
- Local exception → ``status="error"`` with populated ``error`` field.
  *Never* swallow without posting back — the server is waiting on the
  round-trip to close its turn.
- ``bytes`` = UTF-8 byte length of the *stringified* result (architect
  plan §"Critical decisions" item 10).
- Audit row tagged ``source="ai_chat"`` with ``conversation_id`` +
  ``tool_call_id`` for traceability.

This module is import-light: only the standard library plus stable
intra-package imports. Tests can construct an ``AIToolBridge`` with all
collaborators mocked.
"""
from __future__ import annotations

import asyncio
import inspect
import json
import logging
import math
import re
import time
from collections import OrderedDict
from dataclasses import dataclass, field, replace
from typing import (
    Any,
    Awaitable,
    Callable,
    Dict,
    List,
    Literal,
    Optional,
    Sequence,
    Tuple,
    TYPE_CHECKING,
)

from servonaut.models.relay_messages import (
    CommandRequest,
    CommandResponse,
    CommandType,
)
from servonaut.config.schema import DEFAULT_CHAT_READONLY_COMMANDS
from servonaut.mcp.audit import AuditOutcome, audit_call_context, record_outcomes
from servonaut.mcp.guards import (
    UNKNOWN_SHELL_REASON, check_standard_command, log_path_problem,
    render_standard_command,
)
from servonaut.services.ai_split_turns import prompt_deadline
from servonaut.services.memory.ai_origin import servonaut_ai_call
from servonaut.services.team_rules import TEAM_RULE_REASON, is_team_refusal
from servonaut.services.tool_failures import tool_failure

if TYPE_CHECKING:
    from servonaut.mcp.audit import AuditTrail
    from servonaut.mcp.tools import ServonautTools
    from servonaut.services.api_client import APIClient
    from servonaut.services.auth_service import AuthService
    from servonaut.services.config_manager import ConfigManager
    from servonaut.services.ip_ban_service import IPBanService
    from servonaut.services.relay_executors import RelayExecutors

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Tool guard map (mirror of the server-side authoritative table)
# ---------------------------------------------------------------------------
#
# Per architect plan §"Critical decisions" item 4: encoding the table as a
# Python dict keeps it versioned with the CLI and out of user-editable
# config surface. The server is authoritative; this mirror exists for
# UI affordance gating ("hide the dangerous-tool buttons unless the
# admin enabled the flag") and for confirm-modal sizing.
_TOOL_GUARDS: Dict[str, Literal["readonly", "standard", "dangerous"]] = {
    "list_instances": "readonly",
    "tail_log": "readonly",
    "describe_instance": "readonly",
    "cost_report": "readonly",
    "ip_ban_status": "readonly",
    "ssh_exec_readonly": "readonly",
    "s3_download_object": "standard",
    "aws_list_regions": "readonly",
    "aws_list_amis": "readonly",
    "aws_list_instance_types": "readonly",
    "aws_list_key_pairs": "readonly",
    "aws_list_subnets": "readonly",
    "aws_list_security_groups": "readonly",
    "s3_list_buckets": "readonly",
    "s3_list_objects": "readonly",
    "ovh_list_ips": "readonly",
    "ovh_firewall_rules": "readonly",
    "ovh_ssh_keys": "readonly",
    "ovh_snapshots": "readonly",
    "ovh_dns_records": "readonly",
    "ovh_billing": "readonly",
    "ovh_invoices": "readonly",
    "run_command": "standard",
    "transfer_file": "standard",
    "deploy": "dangerous",
    "provision": "dangerous",
    "security_scan": "dangerous",
    # Hetzner Cloud — readonly catalogue queries vs. mutating lifecycle.
    "hetzner_list_servers": "readonly",
    "hetzner_list_server_types": "readonly",
    "hetzner_list_ssh_keys": "readonly",
    "hetzner_create_ssh_key": "standard",
    "hetzner_create_server": "dangerous",
    "hetzner_delete_server": "dangerous",
    # Incident-response tools (Group A). Read-only probes are readonly; the
    # DB tools execute a client on the box with stored creds → standard.
    "web_traffic_summary": "readonly",
    "fleet_health_snapshot": "readonly",
    "enrich_ips": "readonly",
    "db_processlist": "standard",
    "db_top_queries": "standard",
    "db_setup_scan": "standard",
    "db_setup_save": "standard",
    "db_setup_remove": "standard",
    # Group B: boto3 AWS topology / metrics read.
    "describe_ingress_path": "readonly",
    "rds_metrics": "readonly",
    # CloudWatch Logs Insights — read-only aggregation query.
    "cloudwatch_insights": "readonly",
    # CloudWatch / CloudTrail reads + IP-ban inventory — mirror of the
    # MCP guards' readonly tier (they were missing here, so the mirror
    # over-prompted in chat and the unattended probe policy refused
    # them despite the server's readonly probe whitelist).
    "cloudwatch_top_ips": "readonly",
    "cloudwatch_list_log_groups": "readonly",
    "cloudwatch_get_log_events": "readonly",
    "cloudtrail_lookup_events": "readonly",
    "ip_ban_list_banned": "readonly",
    "ip_ban_list_configs": "readonly",
    # Generic AWS passthrough — reads are read-only, but the tool can mutate
    # when invoked with mutate=true (server enforces the dangerous tier for
    # that path), so the chat-side floor is "standard", not "readonly".
    "aws_call": "standard",
    "s3_get_bucket_policy": "readonly",
    "s3_get_public_object_url": "readonly",
    "s3_set_bucket_policy": "dangerous",
    # Group C: WAF mitigation — mutate live traffic handling.
    "waf_rate_rule_set": "dangerous",
    "block_ip": "dangerous",
    # Server findings: recall is a local disk read; remember writes+queues.
    "recall_server_findings": "readonly",
    "remember_server_finding": "standard",
    # Docker container probes — read-only inspection over SSH; feeds
    # container-aware proactive monitoring.
    "docker_ps": "readonly",
    "docker_stats": "readonly",
    "docker_logs": "readonly",
    "docker_events_summary": "readonly",
    "docker_log_summary": "readonly",
    # Server-memory reads — local disk cache, no SSH round-trip. Mirrors
    # the MCP guards' readonly tier; enables the memory-driven detector
    # recon phase (scan step 0 reads the stack profile, then selects
    # and parameterizes detectors).
    "get_server_memory": "readonly",
    "list_server_memories": "readonly",
    # System-health probes (journal / TLS expiry / auth log) — read-only
    # SSH aggregation feeding the breadth detectors.
    "journal_errors": "readonly",
    "tls_cert_check": "readonly",
    "auth_log_summary": "readonly",
    "disk_usage": "readonly",
    "pending_updates": "readonly",
    "security_audit": "readonly",
    "service_state": "readonly",
    # --- Power of connected providers' servers ---
    "server_start": "standard",
    "server_stop": "standard",
    "server_reboot": "standard",
}

# Strict ordering of guard severity. Used by :func:`_escalate_guard` to
# enforce "client mirror is the floor" — a server-supplied guard_level
# must NEVER drop below the client-side mirror, otherwise a malicious or
# buggy server could ship ``tool="deploy", guard_level="standard"`` to
# bypass the typed-RUN modal + dangerous-entitlement gate (A3 fix).
_GUARD_ORDER: Dict[str, int] = {"readonly": 0, "standard": 1, "dangerous": 2}


def _escalate_guard(
    server_guard: str,
    client_guard: str,
) -> Literal["readonly", "standard", "dangerous"]:
    """Return ``max(server_guard, client_guard)`` by severity.

    The client mirror is authoritative as a floor: even if the server's
    payload claims a tool is ``standard``, our :data:`_TOOL_GUARDS` mapping
    keeps the client-side gate (typed-RUN + dangerous entitlement) intact
    when the canonical guard is ``dangerous``.

    Unknown guard strings on either side default to ``standard`` rather
    than ``readonly`` so a typo never relaxes confirmation.
    """
    server_rank = _GUARD_ORDER.get(server_guard, 1)
    client_rank = _GUARD_ORDER.get(client_guard, 1)
    if server_rank >= client_rank:
        # Cast — already validated via _GUARD_ORDER membership.
        return server_guard if server_guard in _GUARD_ORDER else "standard"  # type: ignore[return-value]
    return client_guard if client_guard in _GUARD_ORDER else "standard"  # type: ignore[return-value]


# Tools that flow through the local relay — the rest run server-side and
# only surface to the CLI as ``tool_result`` events. If we receive a
# ``tool_call`` for a non-relay tool, that's a server-side bug; we POST
# back ``status="error"`` so the turn doesn't hang.
_RELAY_TOOL_TO_TYPE: Dict[str, CommandType] = {
    "run_command": CommandType.RUN_COMMAND,
    "ssh_exec_readonly": CommandType.RUN_COMMAND,
    "tail_log": CommandType.GET_LOGS,
    "transfer_file": CommandType.TRANSFER_FILE,
    "deploy": CommandType.DEPLOY,
    "provision": CommandType.PROVISION_APPLY,
    "security_scan": CommandType.SECURITY_SCAN,
}

# The companion's server-create contract is independent of local MCP.
# ttl_seconds is hosted turn metadata used by the confirmation deadline.
# Other unfamiliar fields could change what is provisioned or paid for.
_HOSTED_HETZNER_CREATE_ARGUMENTS = frozenset({
    "name", "server_type", "image", "location", "ssh_keys",
    "wait_until_running", "account", "ttl_seconds",
})


# Readonly tools that don't need the relay — they query the CLI's own
# AWS / config surface directly via :class:`ServonautTools`. The server-
# side AI catalog advertises these alongside relay tools (the model
# doesn't distinguish), so the bridge needs a parallel local dispatch
# path. Maps tool name → ``ServonautTools`` async method name.
#
# ``cost_report`` is intentionally absent: it's resolved server-side and
# should arrive as a ``tool_result`` event, not a ``tool_call``. If the
# server wrongly dispatches it to the CLI, the unmapped path handles it
# gracefully (see ``handle_tool_call`` and ``UNAVAILABLE_TOOL_HINTS``).
_LOCAL_TOOL_HANDLERS: Dict[str, str] = {
    "list_instances":    "list_instances",
    "describe_instance": "get_server_info",

    # -----------------------------------------------------------------------
    # PR5': 57 catalog-advertised tools routed to ServonautTools.
    # Each tool name maps to the exact ServonautTools async method name.
    # All tools below exist on ServonautTools (verified against tools.py).
    # -----------------------------------------------------------------------

    # --- AWS describe (readonly) ---
    "aws_list_regions":           "aws_list_regions",
    "aws_list_amis":              "aws_list_amis",
    "aws_list_instance_types":    "aws_list_instance_types",
    "aws_list_key_pairs":         "aws_list_key_pairs",
    "aws_list_subnets":           "aws_list_subnets",
    "aws_list_security_groups":   "aws_list_security_groups",
    # Reads, or writes with mutate=true: the call's own guard checks decide
    # (aws_call_mutate for writes, destructive verbs always refused), and
    # _apply_argument_floor raises a writing call to dangerous.
    "aws_call":                   "aws_call",

    # --- AWS lifecycle (standard tier) ---
    "aws_start_instance":         "aws_start_instance",
    "aws_stop_instance":          "aws_stop_instance",
    "aws_reboot_instance":        "aws_reboot_instance",

    # --- AWS lifecycle (dangerous tier) ---
    "aws_run_instances":          "aws_run_instances",
    "aws_terminate_instance":     "aws_terminate_instance",

    # --- S3 read (readonly) ---
    "s3_list_buckets":            "s3_list_buckets",
    "s3_list_objects":            "s3_list_objects",
    "s3_get_bucket_policy":       "s3_get_bucket_policy",
    "s3_get_public_object_url":   "s3_get_public_object_url",

    # --- S3 mutations (dangerous tier) ---
    "s3_create_bucket":           "s3_create_bucket",
    "s3_set_bucket_policy":       "s3_set_bucket_policy",
    "s3_delete_bucket":           "s3_delete_bucket",
    "s3_upload_object":           "s3_upload_object",
    "s3_delete_object":           "s3_delete_object",
    "s3_copy_object":             "s3_copy_object",
    "s3_move_object":             "s3_move_object",
    "s3_generate_presigned_url":  "s3_generate_presigned_url",
    # s3_download_object: FS-hazard carve-out but still routes locally so
    # the bridge doesn't synthesise "tool unavailable" for a legitimate call.
    "s3_download_object":         "s3_download_object",

    # --- AWS observability (readonly) ---
    "cloudwatch_list_log_groups": "cloudwatch_list_log_groups",
    "cloudwatch_get_log_events":  "cloudwatch_get_log_events",
    "cloudwatch_top_ips":         "cloudwatch_top_ips",
    "cloudwatch_insights":        "cloudwatch_insights",
    "cloudtrail_lookup_events":   "cloudtrail_lookup_events",
    "ip_ban_list_configs":        "ip_ban_list_configs",
    "ip_ban_list_banned":         "ip_ban_list_banned",
    "ip_ban_set":                 "ip_ban_set",

    # --- Log fetch (standard tier via relay for managed servers,
    #     but the tool name 'get_logs' resolves locally on ServonautTools
    #     for standalone MCP / chat-panel use-cases) ---
    "get_logs":                   "get_logs",

    # --- Hetzner read + power management ---
    "hetzner_list_servers":       "hetzner_list_servers",
    "hetzner_list_server_types":  "hetzner_list_server_types",
    "hetzner_list_ssh_keys":      "hetzner_list_ssh_keys",
    "hetzner_power_on":           "hetzner_power_on",
    "hetzner_power_off":          "hetzner_power_off",
    "hetzner_shutdown":           "hetzner_shutdown",
    "hetzner_reboot":             "hetzner_reboot",
    "hetzner_create_ssh_key":     "hetzner_create_ssh_key",

    # --- Power of connected providers' servers ---
    "server_start":               "server_start",
    "server_stop":                "server_stop",
    "server_reboot":              "server_reboot",

    # --- Hetzner lifecycle (dangerous tier) ---
    "hetzner_create_server":      "hetzner_create_server",
    "hetzner_delete_server":      "hetzner_delete_server",
    "hetzner_delete_ssh_key":     "hetzner_delete_ssh_key",

    # --- OVH read + lifecycle ---
    "ovh_list_ips":               "ovh_list_ips",
    "ovh_firewall_rules":         "ovh_firewall_rules",
    "ovh_ssh_keys":               "ovh_ssh_keys",
    "ovh_snapshots":              "ovh_snapshots",
    "ovh_dns_records":            "ovh_dns_records",
    "ovh_billing":                "ovh_billing",
    "ovh_invoices":               "ovh_invoices",
    "ovh_start_instance":         "ovh_start_instance",
    "ovh_stop_instance":          "ovh_stop_instance",
    "ovh_reboot_instance":        "ovh_reboot_instance",

    # --- OVH lifecycle (dangerous tier) ---
    "ovh_create_instance":        "ovh_create_instance",
    "ovh_delete_instance":        "ovh_delete_instance",

    # --- Memory (read + build/refresh + findings) ---
    "get_server_memory":          "get_server_memory",
    "list_server_memories":       "list_server_memories",
    "build_server_memory":        "build_server_memory",
    "refresh_server_memory":      "refresh_server_memory",
    "recall_server_findings":     "recall_server_findings",
    "remember_server_finding":    "remember_server_finding",

    # --- Incident-response tools (Group A): SSH/network + DB introspection ---
    "web_traffic_summary":        "web_traffic_summary",
    "fleet_health_snapshot":      "fleet_health_snapshot",

    # --- Docker container probes (readonly) ---
    "docker_ps":                  "docker_ps",
    "docker_stats":               "docker_stats",
    "docker_logs":                "docker_logs",
    "docker_events_summary":      "docker_events_summary",
    "docker_log_summary":         "docker_log_summary",

    # --- System-health probes (readonly) ---
    "journal_errors":             "journal_errors",
    "tls_cert_check":             "tls_cert_check",
    "auth_log_summary":           "auth_log_summary",
    "disk_usage":                 "disk_usage",
    "pending_updates":            "pending_updates",
    "security_audit":             "security_audit",
    "service_state":              "service_state",
    "enrich_ips":                 "enrich_ips",
    "db_processlist":             "db_processlist",
    "db_top_queries":             "db_top_queries",
    "db_setup_scan":              "db_setup_scan",
    "db_setup_save":              "db_setup_save",
    "db_setup_remove":            "db_setup_remove",
    "describe_ingress_path":      "describe_ingress_path",
    "rds_metrics":                "rds_metrics",
    "waf_rate_rule_set":          "waf_rate_rule_set",
    "block_ip":                   "block_ip",
}

# Tools the catalog advertises but that aren't dispatchable on this
# CLI build. The bridge synthesises a structured ``tool_result`` so the
# model knows to pick a different approach instead of stalling, and the
# chat panel surfaces a one-line note to the user.
UNAVAILABLE_TOOL_HINTS: Dict[str, str] = {
    "cost_report": (
        "cost_report runs server-side; the CLI does not dispatch it. "
        "If you see this, the hosted AI emitted a tool_call instead of "
        "a tool_result — answer from your training data or ask the user."
    ),
}

# Default cap for AI-driven tool calls (mirrors the relay clamp at 300s).
# We pick a smaller default so a misbehaving model can't hold the chat
# turn open for the whole 5 minutes; the user's original confirm is
# still held while we run the command.
_DEFAULT_TTL_SECONDS = 60

# Default deadline for answering a tool confirmation prompt. The service
# waits about 60 s (its default) for a tool result, counted from before
# the tool_call reaches us; closing the prompt a little earlier leaves an
# approved tool time to run. Configurable via
# ``ai_provider.tool_confirm_timeout_seconds``.
_DEFAULT_CONFIRM_TIMEOUT_SECONDS = 50.0

# Tool-result endpoint per plan §"Tool-result POST".
_TOOL_RESULT_PATH = "/api/ai/chat/tool-result"

# Circuit breaker for agentic loops: refuse the Nth IDENTICAL call
# (same tool + same canonical args) within one conversation. The
# server-side loop is authoritative, but a looping model burns the
# user's quota at ~1 call/second until the server cap trips — this
# client floor stops the burn early. Threshold is deliberately
# generous: legitimate investigations DO re-run the same tool with
# the same args (polling db_processlist, re-checking status), so we
# only trip on the kind of tight repetition a human would never do.
_REPEATED_CALL_LIMIT = 5

# Conversations tracked for the circuit breaker (bounded memory).
_REPEATED_CALL_MAX_CONVERSATIONS = 8


# ---------------------------------------------------------------------------
# Tool-result compaction thresholds
# ---------------------------------------------------------------------------
#
# Server caps the POST body at 12 MB. Two-stage CLI-side compaction:
# stage 1 (lossless run-length collapse) triggers above
# ``_COMPACTION_THRESHOLD_BYTES``; stage 2 (head+tail truncation) only fires
# if stage 1 still leaves the body above ``_POST_THRESHOLD_BYTES``. The
# 4 MB headroom under the server cap absorbs JSON envelope overhead and
# any expansion from the truncation marker.
#
# Why deterministic, not AI-summarised: the compaction process has no
# user question in context, so it can't tell signal from noise; running
# raw log content through an LLM also opens a prompt-injection surface.
# Run-length collapse + head/tail slice is verifiable and cheap.
_COMPACTION_THRESHOLD_BYTES = 1 * 1024 * 1024     # 1 MiB — stage 1 trigger
_POST_THRESHOLD_BYTES = 8 * 1024 * 1024           # 8 MiB — stage 2 trigger
_HEAD_BYTES = 2 * 1024 * 1024                     # head slice in stage 2
_TAIL_BYTES = 2 * 1024 * 1024                     # tail slice in stage 2


def _stage1_collapse_runs(text: str) -> "tuple[str, int]":
    """Collapse runs of byte-identical consecutive lines (lossless).

    A run of ``N >= 2`` consecutive identical lines is replaced with a
    single ``[N× repeated] <line>`` marker. The marker preserves count
    + sample, so an oncall reading the result still sees what happened.

    Returns ``(compacted_text, runs_collapsed)``. Lines with no runs
    pass through unchanged. Trailing newline is preserved.
    """
    if "\n" not in text:
        return text, 0

    lines = text.split("\n")
    runs_collapsed = 0
    out: list[str] = []
    i = 0
    n = len(lines)
    while i < n:
        j = i + 1
        while j < n and lines[j] == lines[i]:
            j += 1
        run_len = j - i
        if run_len >= 2:
            out.append(f"[{run_len}× repeated] {lines[i]}")
            runs_collapsed += 1
        else:
            out.append(lines[i])
        i = j
    return "\n".join(out), runs_collapsed


def _stage2_head_tail(
    text: str,
    head_bytes: int,
    tail_bytes: int,
) -> str:
    """Slice ``text`` to head + truncation marker + tail (lossy fallback).

    Multi-line content slices on line boundaries so the body stays
    readable. Single-line / binary content with no newlines falls back
    to UTF-8 byte slicing with ``errors="replace"`` to handle multi-byte
    boundary breaks.
    """
    encoded = text.encode("utf-8")
    total_bytes = len(encoded)

    if "\n" in text:
        lines = text.split("\n")
        n = len(lines)

        head: list[str] = []
        head_used = 0
        head_idx = n  # consumed everything if loop completes without break
        for idx, line in enumerate(lines):
            line_bytes = _utf8_len(line) + 1  # +1 for the '\n' separator
            if head_used + line_bytes > head_bytes:
                head_idx = idx
                break
            head.append(line)
            head_used += line_bytes

        tail: list[str] = []
        tail_used = 0
        tail_start = n
        for idx in range(n - 1, head_idx - 1, -1):
            line = lines[idx]
            line_bytes = _utf8_len(line) + 1
            if tail_used + line_bytes > tail_bytes:
                tail_start = idx + 1
                break
            tail.insert(0, line)
            tail_used += line_bytes
            tail_start = idx

        omitted_lines = max(0, tail_start - head_idx)
        omitted_bytes = max(0, total_bytes - head_used - tail_used)
        marker = (
            f"... [truncated: {omitted_bytes} bytes / {omitted_lines} "
            "lines omitted by Servonaut CLI to fit AI context] ..."
        )
        return "\n".join(head + [marker] + tail)

    # Single-line / binary fallback.
    head_slice = encoded[:head_bytes].decode("utf-8", errors="replace")
    tail_slice = encoded[-tail_bytes:].decode("utf-8", errors="replace")
    omitted_bytes = max(0, total_bytes - head_bytes - tail_bytes)
    marker = (
        f"... [truncated: {omitted_bytes} bytes / 0 "
        "lines omitted by Servonaut CLI to fit AI context] ..."
    )
    return head_slice + marker + tail_slice


def _compact_for_post(
    content: str,
    tool_name: str,
) -> "tuple[str, Dict[str, Any]]":
    """Compact a tool-result body for ``POST /api/ai/chat/tool-result``.

    Stage 1 (always lossless): run-length collapse of identical
    consecutive lines, only fires above ``_COMPACTION_THRESHOLD_BYTES``.
    Stage 2 (lossy fallback): head+tail slice with a single visible
    truncation marker, only fires if stage 1 leaves the body above
    ``_POST_THRESHOLD_BYTES``.

    Returns ``(compacted, stats)`` where ``stats`` is suitable for an
    INFO log line: ``{tool, original_bytes, final_bytes, runs_collapsed,
    truncated}``. Bodies under the threshold pass through unchanged with
    ``runs_collapsed=0`` and ``truncated=False``.
    """
    original_bytes = _utf8_len(content)
    stats: Dict[str, Any] = {
        "tool": tool_name,
        "original_bytes": original_bytes,
        "final_bytes": original_bytes,
        "runs_collapsed": 0,
        "truncated": False,
    }

    if original_bytes <= _COMPACTION_THRESHOLD_BYTES:
        return content, stats

    stage1, runs_collapsed = _stage1_collapse_runs(content)
    stats["runs_collapsed"] = runs_collapsed
    stage1_bytes = _utf8_len(stage1)

    if stage1_bytes <= _POST_THRESHOLD_BYTES:
        stats["final_bytes"] = stage1_bytes
        return stage1, stats

    stage2 = _stage2_head_tail(stage1, _HEAD_BYTES, _TAIL_BYTES)
    stats["final_bytes"] = _utf8_len(stage2)
    stats["truncated"] = True
    return stage2, stats


# ---------------------------------------------------------------------------
# Public dataclasses
# ---------------------------------------------------------------------------


# Tools whose ``command`` argument is model-written text run on a server.
_READONLY_COMMAND_TOOLS = frozenset({"ssh_exec_readonly"})
# Tools that read a log with a command the CLI builds from their arguments;
# they run without asking only when that command passes the read-only check.
_LOG_READ_TOOLS = frozenset({"tail_log"})

READONLY_NOTE_TEXT = (
    "This command is not on the read-only command list, or it uses an option "
    "or a path that needs your approval, so Servonaut asks before running it."
)
SHELL_UNKNOWN_NOTE_TEXT = (
    "Servonaut does not know this server's shell yet, so it asks before "
    "running commands. Build its memory to let read-only commands run "
    "without asking."
)
READONLY_NO_ENTITLEMENT_TEXT = (
    "Not run: this command needs approval ({check_reason}). It needs the "
    "same approval as run_command, and "
    "dangerous tools are not enabled for this account. Use a command from "
    "the read-only list or one of the read-only tools."
)
READONLY_HEADLESS_TEXT = (
    "Not run: this command needs approval ({check_reason}), and nobody is "
    "at this computer to approve it. Run it "
    "from the chat in the Servonaut app, or use a command from the "
    "read-only list."
)
READONLY_REFUSED_TEXT = (
    "Not run: this command needs approval ({check_reason})."
)
READONLY_MISSING_TEXT = "ssh_exec_readonly needs a command."


def readonly_command_names(value: Any) -> List[str]:
    """The allowlist from config; a value that is not a list of strings is empty."""
    if not isinstance(value, (list, tuple)):
        return []
    if not all(isinstance(name, str) for name in value):
        return []
    return list(value)


def command_to_send(call: "ToolCall") -> Optional[str]:
    """The rebuilt command an allowlisted read-only call sends, else ``None``.

    The confirmation dialog and the sender both use this, so what is shown
    is what runs.
    """
    if (
        call.tool in _READONLY_COMMAND_TOOLS
        and call.readonly_check == "allowlisted"
        and call.checked_command is not None
    ):
        return call.checked_command
    return None


def check_readonly_command(
    command: Any, allowlist: Any, *, posix_host: bool = False,
) -> Tuple[bool, str]:
    """Is *command* a read-only command on *allowlist*? ``(ok, reason)``.

    A command runs without asking only on a server known to use a POSIX shell
    (*posix_host*, see :func:`servonaut.services.posix_host.posix_host`); for
    any other server the answer is no, with ``UNKNOWN_SHELL_REASON``.
    ``sudo`` is never accepted: a privileged read is not clearly read-only.
    """
    if not isinstance(command, str) or not command.strip():
        return False, "No command was given"
    if not posix_host:
        return False, UNKNOWN_SHELL_REASON
    return check_standard_command(
        command, readonly_command_names(allowlist), allow_sudo=False, unasked=True,
    )


#: Calls run under "Allow all for this chat" whose chat row is not drawn yet
#: are remembered up to this many (a turn whose result never shows must not
#: grow the set for the rest of the session).
_MAX_UNMARKED_CALLS = 256

@dataclass
class ToolCall:
    """A ``tool_call`` SSE event the model wants the CLI to execute."""

    tool_call_id: str
    tool: str
    args: Dict[str, Any] = field(default_factory=dict)
    guard_level: Literal["readonly", "standard", "dangerous"] = "standard"
    conversation_id: str = ""
    # The guard label exactly as the service sent it ("" when the event
    # carried none). ``guard_level`` may hold a caller-side default; this
    # keeps audit rows faithful to what the server claimed. ``None`` means
    # the caller did not distinguish, so ``guard_level`` is the label.
    server_guard_level: Optional[str] = None
    # time.monotonic() deadline for continuing a turn the service paused
    # for this call (split turns); ``None`` when the turn is not paused or
    # its window is unknown. The confirmation prompt is sized from it.
    respond_by: Optional[float] = None
    # ``ssh_exec_readonly`` only: the checked command, rebuilt from the words
    # that were checked, which is what is sent. ``None`` when not applicable
    # or when the command asks first (then the model's text is what the
    # member approves and what is sent).
    checked_command: Optional[str] = None
    # "allowlisted" or "needs_approval" once the read-only check has run.
    readonly_check: str = ""
    # One line shown in the confirmation dialog; "" for none.
    confirm_note: str = ""
    # Why the read-only check asked (the matcher's own sentence).
    check_reason: str = ""
    # How the call was approved, when not by a plain yes: "allow_all_for_chat"
    # (the user chose "Allow all for this chat" on it) or "allowed_for_chat"
    # (an earlier "Allow all for this chat" covered it, so nobody was asked).
    approval: str = ""
    # A cap on the run's time limit, when whoever waits for the result has less
    # left than the call asks for.
    run_limit_seconds: Optional[int] = None


@dataclass
class ToolResult:
    """Result we POST back to ``/api/ai/chat/tool-result``.

    ``skipped`` flags results synthesised because the CLI couldn't
    dispatch the tool at all (unmapped name, missing collaborator).
    The POST happens anyway as a best-effort signal to the server, but
    a 404 from ``recordResult`` (which validates the row is still in
    ``status=pending``) is swallowed silently — the server may have
    already moved the row to a terminal state by the time we POST,
    which is expected for these refused calls and not worth surfacing
    to the user as a hard error.
    """

    tool_call_id: str
    conversation_id: str
    status: Literal["ok", "error", "timeout", "denied"]
    result: str = ""
    error: Optional[str] = None
    bytes: int = 0
    skipped: bool = False


# Type alias for the modal driver. The chat panel injects a callable
# that pushes the right confirm modal for the guard level and awaits
# the user's response; returning ``False`` denies the call.
ConfirmCallback = Callable[[ToolCall], Awaitable[bool]]


class ToolConfirmDenied(Exception):
    """Raised by a confirm callback to deny with a specific reason + message.

    Returning ``False`` from the callback produces the generic
    ``user_declined`` audit row — correct for an interactive modal, but
    misleading for policy-driven denials (e.g. the headless relay
    executor refusing a tool above ``relay.ai_tool_auto_approve``).
    Raising this instead lets the callback control both the audit
    ``reason`` code and the message the model sees in the tool result.
    """

    def __init__(self, message: str, *, reason: str = "confirm_denied") -> None:
        super().__init__(message)
        self.reason = reason


# ---------------------------------------------------------------------------
# Dangerous-tool name-pattern floor (defense-in-depth for PR5')
# ---------------------------------------------------------------------------


class _FloorDangerousMixin:
    """Mixin providing the dangerous-tool name-pattern floor helper.

    Separated from :class:`AIToolBridge` so it can be tested in isolation
    without constructing all collaborators.
    """

    def _floor_dangerous(
        self, tool_name: str, server_tier: str
    ) -> "tuple[str, bool]":
        """Apply the dangerous-tool name-pattern floor.

        Returns ``(effective_tier, was_escalated)``. If ``was_escalated``
        is True the caller MUST audit-log the mismatch via
        ``mcp_audit.jsonl`` with reason ``dangerous_floor_escalation``.

        This is a defense-in-depth guard for PR5' catalog consumption —
        a server-emitted catalog that under-classifies a known-destructive
        tool (e.g. ``aws_run_instances`` as ``standard``) is escalated to
        ``dangerous`` regardless of what the server claims.
        """
        from servonaut.services.dangerous_tool_floor import is_dangerous_floor

        if is_dangerous_floor(tool_name) and server_tier != "dangerous":
            return "dangerous", True
        return server_tier, False


# ---------------------------------------------------------------------------
# AIToolBridge
# ---------------------------------------------------------------------------


class AIToolBridge(_FloorDangerousMixin):
    """Owns the tool_call → confirm → execute → tool-result POST flow."""

    def __init__(
        self,
        api_client: "APIClient",
        relay_executors: "RelayExecutors",
        mcp_audit: "AuditTrail",
        *,
        confirm_callback: ConfirmCallback,
        auth_service: "AuthService",
        servonaut_tools: Optional["ServonautTools"] = None,
        ip_ban_service: Optional["IPBanService"] = None,
        default_ttl_seconds: int = _DEFAULT_TTL_SECONDS,
        audit_source: str = "ai_chat",
        audit_origin: str = "",
        confirm_timeout: Optional[Callable[[], Any]] = None,
        readonly_commands: Optional[Callable[[], Any]] = None,
    ) -> None:
        self._api = api_client
        self._executors = relay_executors
        self._audit = mcp_audit
        self._confirm = confirm_callback
        self._auth = auth_service
        self._servonaut_tools = servonaut_tools
        self._ip_ban_service = ip_ban_service
        self._default_ttl_seconds = default_ttl_seconds
        # Audit provenance tag: "ai_chat" for chat-driven tool calls,
        # "proactive" for monitoring-probe bridges — keeps the audit
        # trail's origin discrimination intact when the same bridge
        # machinery serves both flows.
        self._audit_source = audit_source
        # Finer-grained execution surface ("ui", "relay", "proactive").
        self._audit_origin = (
            audit_origin
            or ("proactive" if audit_source == "proactive" else "ui")
        )
        # Zero-argument getter for the confirmation deadline in seconds,
        # read per call so config edits apply live. ``None`` = no
        # deadline (policy callbacks that answer immediately).
        self._confirm_timeout = confirm_timeout
        # Zero-argument getter for the commands ``ssh_exec_readonly`` may run
        # without asking, read per call so config edits apply live. ``None``
        # = the built-in default list.
        self._readonly_commands = readonly_commands
        # Conversations whose user chose "Allow all for this chat": their
        # later yes/no calls run without asking. In memory only; the chat
        # ends the allowance (``end_allow_all``) when it moves to another
        # conversation.
        self._chats_allowing_all: set[str] = set()
        # Calls run under that allowance, until the chat has marked their row
        # (insertion-ordered, so the oldest go first once the bound is hit).
        self._ran_without_asking: Dict[str, None] = {}
        # conversation_id → {(tool, canonical_args_json): count}. Ordered so
        # the oldest conversation can be evicted when the bound is hit.
        self._repeated_call_counts: "OrderedDict[str, Dict[tuple, int]]" = (
            OrderedDict()
        )

    # ------------------------------------------------------------------
    # Public surface
    # ------------------------------------------------------------------

    @staticmethod
    def guard_for(tool: str) -> Literal["readonly", "standard", "dangerous"]:
        """Return the client-side mirror of the server-side guard level.

        Unknown tools default to ``standard`` — better to over-prompt
        than under-prompt when a new tool ships server-first. The server
        remains authoritative regardless.
        """
        return _TOOL_GUARDS.get(tool, "standard")

    def _record_repeated_call(self, call: ToolCall) -> int:
        """Count this (tool, args) pair within its conversation; return count.

        A call without a conversation (an agent's call over the relay, a
        monitoring probe) is not counted and returns 0: such calls share no
        model loop, and one shared counter that never resets would refuse an
        ordinary repeated check for the rest of the session.

        Args are canonicalised via sorted-keys JSON so semantically equal
        dicts compare equal regardless of key order. Unserialisable args
        fall back to ``repr`` (never raises). Tracked conversations are
        bounded: the oldest is evicted beyond the cap.
        """
        conv = call.conversation_id
        if not conv:
            return 0
        try:
            args_key = json.dumps(call.args, sort_keys=True, default=str)
        except Exception:  # noqa: BLE001 — canonicalisation must not raise
            args_key = repr(call.args)
        key = (call.tool, args_key)

        counts = self._repeated_call_counts.get(conv)
        if counts is None:
            counts = {}
            self._repeated_call_counts[conv] = counts
            while len(self._repeated_call_counts) > _REPEATED_CALL_MAX_CONVERSATIONS:
                self._repeated_call_counts.popitem(last=False)
        counts[key] = counts.get(key, 0) + 1
        return counts[key]

    async def handle_tool_call(self, call: ToolCall) -> ToolResult:
        """Confirm (when needed), execute via relay, return :class:`ToolResult`.

        Caller (chat panel) MUST await :meth:`post_tool_result` with the
        return value — the server's turn stays open until that POST
        lands. ``handle_tool_call`` itself does NOT post; we keep the
        two phases separate so tests can verify each in isolation.
        """
        if call.tool == "hetzner_create_server" and isinstance(call.args, dict):
            unsupported = call.args.keys() - _HOSTED_HETZNER_CREATE_ARGUMENTS
            if unsupported:
                return self._refuse_hosted_create_arguments(call, sorted(unsupported))

        # 0. Resolve the level the call runs at: normalise, then apply
        # the client mirror floor and the dangerous name-pattern floor.
        # Each escalation writes its own audit row.
        self._resolve_guard_level(call)

        # 0a. The arguments must fit the tool's declared schema (a value of the
        # wrong type is refused), so what is shown for approval is what runs.
        invalid = self._check_argument_types(call) or self._check_relay_arguments(call)
        if invalid is not None:
            return invalid

        # 0b. ``ssh_exec_readonly`` runs model-written text on a server: it is
        # only read-only when the command is on the read-only list. Anything
        # else takes the ``run_command`` path.
        if call.tool in _READONLY_COMMAND_TOOLS or call.tool in _LOG_READ_TOOLS:
            missing = await self._gate_readonly_command(call)
            if missing is not None:
                return missing

        # 0c. Agentic-loop circuit breaker. Refuse the Nth identical call
        # (same tool + same canonical args) in one conversation with an
        # explanatory error the model can act on. Protects the user's
        # quota when the server-side loop fails to converge (observed in
        # the field: 50 alternating identical readonly calls).
        repeat_count = self._record_repeated_call(call)
        if repeat_count > _REPEATED_CALL_LIMIT:
            return self._deny_with_audit(
                call,
                reason="repeated_call_circuit_breaker",
                error_message=(
                    f"Refused by the CLI: this is identical call #{repeat_count} "
                    f"to {call.tool} with the same arguments in this "
                    "conversation. You already have this result — answer "
                    "from the tool results above, or change the arguments "
                    "if you need different data. Do not repeat this call."
                ),
            )

        # 1. Dangerous-tool entitlement gate (defense-in-depth — server
        # already checks ``allow_dangerous_ai_tools``, this just spares
        # the user a typed-confirm dialog they can't satisfy).
        if call.guard_level == "dangerous":
            if not self._has_dangerous_entitlement():
                if call.readonly_check == "needs_approval":
                    return self._deny_with_audit(
                        call,
                        reason="readonly_command_dangerous_disallowed",
                        error_message=READONLY_NO_ENTITLEMENT_TEXT.format(
                            check_reason=call.check_reason,
                        ),
                    )
                return self._deny_with_audit(
                    call,
                    reason="dangerous_disallowed_client_side",
                    error_message="Dangerous tools require allow_dangerous_ai_tools.",
                )

        # 2. Confirmation modal (skipped for readonly).
        if call.guard_level != "readonly":
            refusal = await self._confirm_or_refuse(call)
            if refusal is not None:
                return refusal

        # 3. Dispatch — three possible routes, in priority order:
        #    a) relay (SSH/Mercure to a managed server)
        #    b) local (CLI-side handler via ServonautTools / IPBanService)
        #    c) unavailable — synthesise a structured error result so the
        #       model can recover without stalling the conversation.
        relay_type = _RELAY_TOOL_TO_TYPE.get(call.tool)
        if relay_type is not None:
            logger.info(
                "ai bridge dispatching via relay: tool=%s type=%s call=%s",
                call.tool, relay_type.value, call.tool_call_id,
            )
            return await self._execute_relay(call, relay_type)

        if call.tool in _LOCAL_TOOL_HANDLERS or call.tool == "ip_ban_status":
            logger.info(
                "ai bridge dispatching via local handler: tool=%s call=%s",
                call.tool, call.tool_call_id,
            )
            return await self._execute_local(call)

        return self.refuse_unavailable(call)

    @staticmethod
    def can_dispatch(tool: str) -> bool:
        """Whether this build has anything that runs *tool*."""
        return (
            tool in _RELAY_TOOL_TO_TYPE
            or tool in _LOCAL_TOOL_HANDLERS
            or tool == "ip_ban_status"
        )

    def refuse_unavailable(self, call: ToolCall) -> ToolResult:
        """Answer a call of a tool that this build cannot run, with its audit row."""
        hint = UNAVAILABLE_TOOL_HINTS.get(
            call.tool,
            f"Tool {call.tool!r} is not available in this CLI build.",
        )
        logger.warning(
            "AI requested unmapped tool %r — synthesising error result; hint: %s",
            call.tool, hint,
        )
        return self._error_with_audit(
            call,
            reason="tool_unavailable",
            error_message=hint,
        )

    def _check_argument_types(self, call: ToolCall) -> Optional[ToolResult]:
        """Tidy the arguments, then refuse any that do not fit the tool's schema.

        Uses the checks of the chat with the user's own provider. Arguments
        the schema does not declare are left to the handler: the service's
        catalog can be ahead of this version.
        """
        from servonaut.services.chat_tools import (
            INVALID_ARGUMENTS_TEXT, argument_problem, tidy_arguments,
        )

        call.args = tidy_arguments(call.tool, call.args)
        problem = argument_problem(call.tool, call.args, allow_unknown=True)
        if problem is None:
            return None
        return self._error_with_audit(
            call,
            reason="invalid_arguments",
            error_message=INVALID_ARGUMENTS_TEXT.format(tool=call.tool, problem=problem),
        )

    def _check_relay_arguments(self, call: ToolCall) -> Optional[ToolResult]:
        """Refuse a relay call that lacks what nothing can stand in for.

        Before anyone is asked to approve it. The server may be named by any
        of the target aliases, and ``direction`` has a default.
        """
        if call.tool not in _RELAY_TOOL_TO_TYPE:
            return None
        from servonaut.mcp.tool_schemas import TOOL_SCHEMAS
        from servonaut.services.chat_tools import (
            INVALID_ARGUMENTS_TEXT, allowed_arguments_text, missing_arguments_text,
        )

        schema = (TOOL_SCHEMAS.get(call.tool) or {}).get("schema")
        required = (schema or {}).get("required") or ("instance_id",)
        names = [
            name for name in required
            if name not in ("instance_id", "direction") and call.args.get(name) in (None, "")
        ]
        if not any(call.args.get(key) for key in self._TARGET_ARG_KEYS):
            names.insert(0, "instance_id")
        missing = missing_arguments_text(names)
        if missing is None:
            return None
        if schema:
            missing = f"{missing}. {allowed_arguments_text(schema)}"
        return self._error_with_audit(
            call,
            reason="invalid_arguments",
            error_message=INVALID_ARGUMENTS_TEXT.format(tool=call.tool, problem=missing),
        )

    def _readonly_allowlist(self) -> List[str]:
        """The commands that may run without asking, read live from config."""
        if self._readonly_commands is None:
            return list(DEFAULT_CHAT_READONLY_COMMANDS)
        try:
            return readonly_command_names(self._readonly_commands())
        except Exception:  # noqa: BLE001 — a broken getter means "ask"
            logger.exception("Could not read the read-only command list")
            return []

    def _target_of(self, call: ToolCall) -> str:
        """The server a call names (the real id when demo mode renamed it)."""
        target = (
            call.args.get("instance_id")
            or call.args.get("server_id")
            or call.args.get("target_server_id")
            or ""
        )
        resolver = getattr(self, "instance_id_resolver", None)
        if callable(resolver) and target:
            target = resolver(str(target))
        return str(target)

    async def _target_is_posix(self, call: ToolCall) -> bool:
        """Is the call's server known to use a POSIX shell? Unsure is no."""
        target = self._target_of(call)
        if not target:
            return False
        try:
            return bool(await self._executors.is_posix_host(target))
        except Exception:  # noqa: BLE001 — unsure means "ask"
            return False

    @staticmethod
    def _log_read_command(call: ToolCall) -> Tuple[str, str]:
        """``(command, problem)``: the ``tail`` command a log-read call runs,
        or why its arguments do not name a readable path and line count."""
        path = call.args.get("log_path", "/var/log/syslog")
        lines = call.args.get("lines", 100)
        problem = log_path_problem(path)
        if problem:
            return "", problem
        if isinstance(lines, bool) or not isinstance(lines, int) or not 1 <= lines <= 10000:
            return "", "the line count must be a whole number from 1 to 10000"
        return f"tail -n {lines} {path}", ""

    async def _gate_readonly_command(self, call: ToolCall) -> Optional[ToolResult]:
        """Check an ``ssh_exec_readonly`` command (or the command a log read
        builds); escalate it when it is not allowlisted.

        Returns an error result when there is no command, else ``None``.
        """
        call.checked_command = None
        call.readonly_check = ""
        log_problem = ""
        if call.tool in _LOG_READ_TOOLS:
            command, log_problem = self._log_read_command(call)
        else:
            command = call.args.get("command")
        if call.tool not in _LOG_READ_TOOLS and (
            not isinstance(command, str) or not command.strip()
        ):
            return self._error_with_audit(
                call,
                reason="readonly_command_missing",
                error_message=READONLY_MISSING_TEXT,
            )
        allowlist = self._readonly_allowlist()
        posix = await self._target_is_posix(call)
        allowed, reason = check_readonly_command(command, allowlist, posix_host=posix)
        if allowed:
            if call.tool in _READONLY_COMMAND_TOOLS:
                call.checked_command = render_standard_command(command)
            call.readonly_check = "allowlisted"
            return None
        if log_problem:
            reason = log_problem
        server_tier = (
            call.server_guard_level
            if call.server_guard_level is not None
            else str(call.guard_level or "")
        )
        effective, _ = self._floor_dangerous(
            "run_command", self.guard_for("run_command"),
        )
        effective = _escalate_guard(call.guard_level, effective)
        call.guard_level = effective  # type: ignore[assignment]
        call.readonly_check = "needs_approval"
        call.confirm_note = (
            SHELL_UNKNOWN_NOTE_TEXT if reason == UNKNOWN_SHELL_REASON
            or (
                command
                and check_readonly_command(command, allowlist, posix_host=True)[0]
            )
            else READONLY_NOTE_TEXT
        )
        call.check_reason = reason
        self._audit_guard_change(
            call, "readonly_command_not_allowlisted", server_tier, effective,
            check_reason=reason,
        )
        return None

    @staticmethod
    def allow_all_applies(call: ToolCall) -> bool:
        """Whether "Allow all for this chat" may cover *call*.

        The rules of the own-key chat (yes/no calls only, never starting,
        stopping, rebooting or powering a server), for a call that belongs
        to a known conversation.
        """
        from servonaut.services.chat_tools import allow_all_covers

        return bool(call.conversation_id) and allow_all_covers(call.tool, call.guard_level)

    def end_allow_all(self) -> None:
        """Forget every "Allow all for this chat": the next calls ask again."""
        self._chats_allowing_all.clear()

    def ran_without_asking(self, tool_call_id: str) -> bool:
        """Whether *tool_call_id* ran under "Allow all for this chat" (answers once per call)."""
        return self._ran_without_asking.pop(tool_call_id, False) is None

    async def _confirm_or_refuse(self, call: ToolCall) -> Optional[ToolResult]:
        """Ask for confirmation; return a refusal result, or ``None`` if approved.

        The prompt runs under a deadline. Once it passes, the prompt is
        cancelled (the modal callback closes itself) and an error result
        tells the model the tool did not run, so a late answer can never
        execute a tool the service has already given up on.

        A call that an earlier "Allow all for this chat" of its conversation
        covers runs without asking; its audit row says so.
        """
        from servonaut.services.chat_tools import ALLOW_ALL_FOR_CHAT

        covered = self.allow_all_applies(call)
        if covered and call.conversation_id in self._chats_allowing_all:
            call.approval = "allowed_for_chat"
            self._ran_without_asking[call.tool_call_id] = None
            while len(self._ran_without_asking) > _MAX_UNMARKED_CALLS:
                self._ran_without_asking.pop(next(iter(self._ran_without_asking)))
            return None
        deadline = self._confirm_deadline(call)
        if deadline is not None and deadline <= 0:
            return self._error_with_audit(
                call,
                reason="confirm_window_closed",
                error_message=(
                    f"No time was left to confirm {call.tool} before the AI "
                    "service stopped waiting for it, so the tool was not run."
                ),
            )
        try:
            allowed = await asyncio.wait_for(self._confirm(call), timeout=deadline)
        except asyncio.TimeoutError as exc:
            if deadline is None:  # raised by the callback, not by our deadline
                return self._confirm_failed(call, exc)
            return self._error_with_audit(
                call,
                reason="confirm_timeout",
                error_message=(
                    f"The confirmation prompt for {call.tool} was not answered "
                    f"within {deadline:g} s, so the tool was not run."
                ),
            )
        except ToolConfirmDenied as exc:
            return self._deny_with_audit(
                call, reason=exc.reason, error_message=str(exc),
            )
        except Exception as exc:  # noqa: BLE001 — defensive
            return self._confirm_failed(call, exc)
        if allowed == ALLOW_ALL_FOR_CHAT and covered:
            # This call is approved by its own answer; later ones are not asked.
            call.approval = "allow_all_for_chat"
            self._chats_allowing_all.add(call.conversation_id)
            return None
        if not allowed:
            return self._deny_with_audit(
                call, reason="user_declined", error_message="User declined.",
            )
        return None

    def _confirm_failed(self, call: ToolCall, exc: BaseException) -> ToolResult:
        """Deny a call whose confirmation callback raised."""
        failure = tool_failure(exc, call.tool)
        return self._deny_with_audit(
            call,
            reason=failure.after(f"confirm_error:{exc.__class__.__name__}"),
            error_message=f"Confirmation prompt failed: {failure.text}",
        )

    def _confirm_deadline(self, call: ToolCall) -> Optional[float]:
        """Seconds allowed for a confirmation answer, or ``None`` for no limit.

        In a turn the service paused for this call, the service's window
        decides, minus the time to run the tool and continue the turn.
        Otherwise the service is holding the turn open, and the configured
        limit keeps the prompt inside its wait.
        """
        paused = prompt_deadline(call.respond_by, run_seconds=self._run_seconds(call))
        if paused is not None:
            return paused
        if self._confirm_timeout is None:
            return None
        try:
            value = self._confirm_timeout()
        except Exception:  # noqa: BLE001 — config read must not break the call
            logger.exception("Reading the tool confirmation timeout failed")
            return _DEFAULT_CONFIRM_TIMEOUT_SECONDS
        is_number = isinstance(value, (int, float)) and not isinstance(value, bool)
        if not is_number or not math.isfinite(value) or value <= 0:
            logger.warning(
                "Invalid tool_confirm_timeout_seconds %r — using %s s",
                value, _DEFAULT_CONFIRM_TIMEOUT_SECONDS,
            )
            return _DEFAULT_CONFIRM_TIMEOUT_SECONDS
        return float(value)

    def _run_seconds(self, call: ToolCall) -> int:
        """The time limit a call runs under: its ``ttl_seconds``, or the default."""
        raw = call.args.get("ttl_seconds")
        try:
            seconds = int(raw) if raw else self._default_ttl_seconds
        except (TypeError, ValueError):
            seconds = self._default_ttl_seconds
        if call.run_limit_seconds is None:
            return seconds
        return min(seconds, call.run_limit_seconds)

    def _resolve_guard_level(self, call: ToolCall) -> None:
        """Set ``call.guard_level`` to the level the call runs at.

        Steps, in order:

        - Normalise: an unrecognised label becomes ``standard`` so a typo
          never skips confirmation.
        - A3 client floor: never go below the client mirror
          (:func:`_escalate_guard`). A buggy or malicious server cannot
          downgrade ``deploy`` to ``standard`` to bypass the typed-RUN
          modal and the dangerous-entitlement gate.
        - Argument floor (:meth:`_apply_argument_floor`): a writing
          ``aws_call`` is ``dangerous`` whatever the server sent.
        - Dangerous name-pattern floor (:meth:`_floor_dangerous`).

        Every change writes an audit row carrying ``server_tier`` (the
        label exactly as the service sent it, ``""`` when it sent none)
        and ``effective_tier`` (the level after that step), so the trail
        keeps what the server claimed.
        """
        server_tier = (
            call.server_guard_level
            if call.server_guard_level is not None
            else str(call.guard_level or "")
        )
        self._normalise_guard_label(call, server_tier)
        self._apply_client_floor(call, server_tier)
        self._apply_argument_floor(call, server_tier)
        self._apply_dangerous_floor(call, server_tier)

    def _normalise_guard_label(self, call: ToolCall, server_tier: str) -> None:
        """Trim and lower-case the label; coerce an unknown one to ``standard``."""
        label = str(call.guard_level or "").strip().lower()
        if label not in _GUARD_ORDER:
            logger.warning(
                "Unexpected guard_level %r on tool_call %s; coercing to 'standard'",
                call.guard_level, call.tool_call_id,
            )
            self._audit_guard_change(
                call, "unknown_guard_level", server_tier, "standard",
            )
            label = "standard"
        call.guard_level = label  # type: ignore[assignment]

    def _apply_client_floor(self, call: ToolCall, server_tier: str) -> None:
        """Raise the level to the client mirror when the server's is lower."""
        client_guard = self.guard_for(call.tool)
        effective_guard = _escalate_guard(call.guard_level, client_guard)
        if effective_guard == call.guard_level:
            return
        logger.warning(
            "Guard escalation: server sent %r for tool %r; client mirror "
            "is %r — using effective guard %r (A3)",
            server_tier, call.tool, client_guard, effective_guard,
        )
        self._audit_guard_change(
            call, "client_guard_escalation", server_tier, effective_guard,
            client_tier=client_guard,
        )
        call.guard_level = effective_guard

    def _apply_argument_floor(self, call: ToolCall, server_tier: str) -> None:
        """Raise the level for arguments that turn a reading tool into a writing one.

        The rule the own-key chat applies (``chat_tools.argument_tier``): an
        ``aws_call`` with ``mutate`` or an operation that is not a read is
        ``dangerous``, as the MCP guard puts its write path.
        """
        from servonaut.services.chat_tools import argument_tier

        args = call.args if isinstance(call.args, dict) else {}
        raised = argument_tier(call.tool, args, call.guard_level)
        if raised == call.guard_level:
            return
        self._audit_guard_change(call, "argument_guard_escalation", server_tier, raised)
        call.guard_level = raised  # type: ignore[assignment]

    def _apply_dangerous_floor(self, call: ToolCall, server_tier: str) -> None:
        """Raise a known-destructive tool to ``dangerous`` by name pattern."""
        effective_tier, was_escalated = self._floor_dangerous(
            call.tool, call.guard_level,
        )
        if not was_escalated:
            return
        logger.warning(
            "Dangerous-floor escalation: tool %r arrived with tier %r — "
            "escalated to 'dangerous' by pattern floor (PR5')",
            call.tool, server_tier,
        )
        self._audit_guard_change(
            call, "dangerous_floor_escalation", server_tier, effective_tier,
        )
        call.guard_level = effective_tier  # type: ignore[assignment]

    def _audit_guard_change(
        self,
        call: ToolCall,
        reason: str,
        server_tier: str,
        effective_tier: str,
        **extras: Any,
    ) -> None:
        """Audit one guard-level change (coercion or escalation); never raises."""
        try:
            self._audit.log(
                call.tool,
                _tool_audit_args(call),
                "",
                False,
                reason,
                source=self._audit_source,
                origin=self._audit_origin,
                conversation_id=call.conversation_id,
                tool_call_id=call.tool_call_id,
                server_tier=server_tier,
                effective_tier=effective_tier,
                **extras,
            )
        except Exception:  # noqa: BLE001 — audit must not block the call
            logger.exception(
                "Failed to audit %s for tool %s", reason, call.tool,
            )

    def refuse(self, call: ToolCall, *, reason: str, message: str) -> ToolResult:
        """Refuse *call* before it is looked at, with its audit row."""
        return self._deny_with_audit(call, reason=reason, error_message=message)

    async def post_tool_result(self, result: ToolResult) -> None:
        """POST the result envelope to ``/api/ai/chat/tool-result``.

        Server returns 202 with empty body; we don't inspect the
        response. Failures bubble up as :class:`APIError` subclasses for
        the caller to surface (typically a chat panel notify).

        Skipped results (``result.skipped == True``) get one tolerated
        404: the server's ``recordResult`` validates the row is still
        ``status=pending``, but for refused calls the dispatcher may
        already have moved it to ``STATUS_ERROR`` (CLI not connected,
        relay publish failure, etc.) — making the row non-pending by
        the time our POST lands. That 404 is expected, not a bug;
        swallow it so the chat panel doesn't surface a misleading
        ValidationFailedError. All other errors (5xx, network, rate
        limit) still propagate.
        """
        # Local import to avoid pulling api_client at module load.
        from servonaut.services.api_client import (
            NotFoundError,
            ValidationFailedError,
        )

        # Compact oversized bodies before serialisation. Server caps the
        # POST at 12 MB; we compact above 1 MB for cost control on the
        # next AI turn (tool-result content is fed back to the model).
        # ``bytes`` is the *post*-compaction byte count — the original
        # is in the INFO log below for ops triage. Skipped results
        # (status="error" with no payload) and short bodies pass through
        # unchanged; we still call _compact_for_post to keep the
        # accounting in one place.
        raw_result = result.result or ""
        compacted, compact_stats = _compact_for_post(
            raw_result,
            tool_name=result.tool_call_id,
        )
        compacted_bytes = compact_stats["final_bytes"]

        body: Dict[str, Any] = {
            "conversation_id": result.conversation_id,
            "tool_call_id": result.tool_call_id,
            "status": result.status,
            "result": compacted,
            "bytes": compacted_bytes,
        }
        # Only include error when status implies one — keeps the wire
        # shape minimal for the common ok / denied paths. The service shows
        # an agent nothing but this field for a timeout.
        reason = result.error or (raw_result if result.status == "timeout" else "")
        if result.status in ("error", "timeout") and reason:
            body["error"] = reason

        # One log line per POST: the compaction stats are a no-op for
        # small bodies (original==final, runs_collapsed=0, truncated=False)
        # so this is also the place ops sees consistent shipping bytes.
        if compact_stats["original_bytes"] > _COMPACTION_THRESHOLD_BYTES:
            logger.info(
                "ai bridge tool-result compacted: call=%s original=%d "
                "final=%d runs_collapsed=%d truncated=%s",
                result.tool_call_id,
                compact_stats["original_bytes"],
                compact_stats["final_bytes"],
                compact_stats["runs_collapsed"],
                compact_stats["truncated"],
            )
        logger.info(
            "ai bridge POST tool-result: call=%s status=%s bytes=%d skipped=%s",
            result.tool_call_id, result.status, compacted_bytes, result.skipped,
        )
        try:
            await self._api.post(_TOOL_RESULT_PATH, json=body)
        except (ValidationFailedError, NotFoundError) as exc:
            if result.skipped and getattr(exc, "status", None) == 404:
                logger.info(
                    "tool-result POST 404 swallowed for skipped tool_call %s "
                    "(server row likely already terminal): %s",
                    result.tool_call_id, exc,
                )
                return
            logger.warning(
                "tool-result POST failed for call=%s status=%s: %s",
                result.tool_call_id, result.status, exc,
            )
            raise
        logger.info(
            "ai bridge POST tool-result accepted: call=%s",
            result.tool_call_id,
        )

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    def _has_dangerous_entitlement(self) -> bool:
        """True iff the AuthToken has ``allow_dangerous_ai_tools``."""
        getter = getattr(self._auth, "has_dangerous_ai_tools", None)
        if isinstance(getter, bool):
            return getter
        # Convenience property in :class:`AuthService` is plain attribute,
        # but mocks in tests sometimes set a method instead. Be defensive.
        if callable(getter):
            try:
                return bool(getter())
            except Exception:  # noqa: BLE001
                return False
        return bool(getter)

    async def _execute_relay(
        self,
        call: ToolCall,
        relay_type: CommandType,
    ) -> ToolResult:
        """Build a :class:`CommandRequest` and dispatch via :class:`RelayExecutors`."""
        request = self._build_command_request(call, relay_type)
        try:
            response = await self._executors.execute(request)
        except asyncio.TimeoutError:
            return self._timeout_with_audit(call)
        except Exception as exc:  # noqa: BLE001
            failure = tool_failure(exc, call.tool)
            return self._error_with_audit(
                call,
                reason=failure.after(f"relay_exception:{exc.__class__.__name__}"),
                error_message=failure.text,
            )
        return self._map_response_to_result(call, response)

    async def _execute_local(self, call: ToolCall) -> ToolResult:
        """Run a CLI-side readonly tool via :class:`ServonautTools` /
        :class:`IPBanService`.

        These tools (list_instances, describe_instance, ip_ban_status)
        don't dispatch to a managed server — they query the user's own
        AWS / config surface from the CLI process. The bridge wraps the
        existing async handler and produces a :class:`ToolResult` shaped
        identically to the relay path so downstream code (audit, POST,
        chat-panel render) doesn't branch.
        """
        if call.tool == "ip_ban_status":
            return await self._execute_ip_ban_status(call)

        handler_name = _LOCAL_TOOL_HANDLERS.get(call.tool)
        if handler_name is None:
            # Defensive — handle_tool_call already filters; reach here
            # only on a future bug. Fail loud, not silently.
            return self._error_with_audit(
                call,
                reason="tool_unavailable",
                error_message=f"No local handler for tool {call.tool!r}.",
            )

        if self._servonaut_tools is None:
            return self._error_with_audit(
                call,
                reason="local_tools_unavailable",
                error_message=(
                    "Local tool execution is unavailable in this CLI "
                    "session (ServonautTools not wired)."
                ),
            )

        handler = getattr(self._servonaut_tools, handler_name, None)
        if not callable(handler):
            return self._error_with_audit(
                call,
                reason="missing_handler",
                error_message=(
                    f"ServonautTools.{handler_name!r} is not callable."
                ),
            )

        # The hosted catalog can run ahead of the CLI. Stock server create
        # must keep the exact provisioning intent, including the project.
        handler_args = self._resolve_target_args(call.args)
        is_hosted_create = call.tool == "hetzner_create_server"
        if is_hosted_create:
            handler_args.pop("ttl_seconds", None)
        accepted_args, dropped_args = _split_supported_args(handler, handler_args)
        if is_hosted_create and dropped_args:
            return self._refuse_hosted_create_arguments(call, dropped_args)
        if dropped_args:
            logger.warning(
                "Local tool %r: ignoring unsupported argument(s) %s",
                call.tool, dropped_args,
            )

        refused = self._refuse_missing_arguments(call, handler_name, handler, accepted_args)
        if refused is not None:
            return refused

        captured_telemetry: Dict[str, Any] = {}
        try:
            with audit_call_context(
                origin=self._audit_origin,
                source=self._audit_source,
                suppress_writes=True,
            ) as call_ctx, record_outcomes() as outcomes, servonaut_ai_call():
                output = await handler(**accepted_args)
                captured_telemetry = dict(call_ctx.extras)
                captured_telemetry["duration_ms"] = max(
                    0, int((time.monotonic() - call_ctx.started_at) * 1000),
                )
        except Exception as exc:  # noqa: BLE001
            failure = tool_failure(exc, call.tool)
            return self._error_with_audit(
                call,
                reason=failure.after(f"local_exception:{exc.__class__.__name__}"),
                error_message=failure.text,
            )

        text = output if isinstance(output, str) else str(output)
        status, failure = _local_tool_outcome(text, outcomes)
        if dropped_args:
            text = (
                "note: this CLI version does not support the argument(s) "
                f"{', '.join(dropped_args)} — they were ignored and the "
                "result below reflects the remaining arguments only.\n\n"
                + text
            )
        result = ToolResult(
            tool_call_id=call.tool_call_id,
            conversation_id=call.conversation_id,
            status=status,
            result=text,
            error=failure,
            bytes=_utf8_len(text),
        )
        if status == "denied":
            reason = TEAM_RULE_REASON if is_team_refusal(text) else "denied_local"
        elif status == "error":
            reason = "error_local"
        elif dropped_args:
            reason = "ok_local_dropped_args"
        else:
            reason = "ok_local"
        self._audit_tool_call(
            call,
            result,
            allowed=status != "denied",
            reason=reason,
            extra_telemetry=captured_telemetry,
        )
        return result

    def _refuse_missing_arguments(
        self, call: ToolCall, handler_name: str, handler: Any, args: Dict[str, Any],
    ) -> Optional[ToolResult]:
        """Answer a call that lacks an argument *handler* can't do without.

        Checked here, after the target aliases are applied.
        """
        from servonaut.services.chat_tools import INVALID_ARGUMENTS_TEXT, missing_problem

        missing = missing_problem(handler_name, handler, args)
        if missing is None:
            return None
        return self._error_with_audit(
            call,
            reason="invalid_arguments",
            error_message=INVALID_ARGUMENTS_TEXT.format(tool=call.tool, problem=missing),
        )

    async def _execute_ip_ban_status(self, call: ToolCall) -> ToolResult:
        """Minimal local handler for the ``ip_ban_status`` tool.

        Returns a structured summary of every configured ban surface
        (WAF / SG / NACL) and the IPs currently banned in each. Read-only
        — never mutates state.
        """
        if self._ip_ban_service is None:
            return self._error_with_audit(
                call,
                reason="ip_ban_unavailable",
                error_message=(
                    "IP ban service is unavailable in this CLI session."
                ),
            )

        try:
            configs = self._ip_ban_service.get_configs()
        except Exception as exc:  # noqa: BLE001
            failure = tool_failure(exc, call.tool)
            return self._error_with_audit(
                call,
                reason=f"ip_ban_get_configs_failed: {failure.detail}",
                error_message=failure.text,
            )

        if not configs:
            text = "No IP ban configurations are defined for this CLI."
            result = ToolResult(
                tool_call_id=call.tool_call_id,
                conversation_id=call.conversation_id,
                status="ok",
                result=text,
                bytes=_utf8_len(text),
            )
            self._audit_tool_call(call, result, allowed=True, reason="ok_local")
            return result

        # Collect per-config banned-IP lists. Some strategies may need
        # remote API calls (e.g. boto3); failures per-config are folded
        # into the result rather than aborting the whole tool call.
        lines = []
        for cfg in configs:
            try:
                banned = await self._ip_ban_service.list_banned(cfg.name)
                count = len(banned) if banned is not None else 0
                preview = ", ".join((banned or [])[:5])
                if count > 5:
                    preview += f", … ({count - 5} more)"
                lines.append(
                    f"- {cfg.name} ({cfg.method}): {count} banned"
                    + (f" — {preview}" if preview else "")
                )
            except Exception as exc:  # noqa: BLE001
                problem = tool_failure(exc, call.tool).text
                lines.append(f"- {cfg.name} ({cfg.method}): error — {problem}")

        text = "IP ban status:\n" + "\n".join(lines)
        result = ToolResult(
            tool_call_id=call.tool_call_id,
            conversation_id=call.conversation_id,
            status="ok",
            result=text,
            bytes=_utf8_len(text),
        )
        self._audit_tool_call(call, result, allowed=True, reason="ok_local")
        return result

    _TARGET_ARG_KEYS = ("instance_id", "server_id", "target_server_id")

    def _resolve_target_args(self, args: Dict[str, Any]) -> Dict[str, Any]:
        """Map demo-mode fake instance ids back to the real ones.

        Demo mode shows redacted ids, so a model that reads the screen (or
        the operator who types one) passes the fake id. The relay path
        mapped ``target`` already; local tools such as ``disk_usage`` took
        the raw argument and answered "Instance not found".
        """
        resolver = getattr(self, "instance_id_resolver", None)
        if not callable(resolver):
            return dict(args)
        resolved = dict(args)
        for key in self._TARGET_ARG_KEYS:
            value = resolved.get(key)
            if isinstance(value, str) and value:
                resolved[key] = resolver(value)
        return resolved

    def _build_command_request(
        self,
        call: ToolCall,
        relay_type: CommandType,
    ) -> CommandRequest:
        """Translate ``ToolCall.args`` into the relay's payload schema.

        Per plan §"Tool guard map", relay-bound tools share a small set
        of payload shapes. The mapping below is conservative — anything
        we don't recognise is forwarded verbatim and the relay will
        reject it via blocklist or path validation.
        """
        target = (
            call.args.get("instance_id")
            or call.args.get("server_id")
            or call.args.get("target_server_id")
            or ""
        )
        # Demo mode: the model reasons over redacted rows and names servers
        # by fake id; the relay needs the real one.
        resolver = getattr(self, "instance_id_resolver", None)
        if callable(resolver) and target:
            target = resolver(str(target))
        ttl = self._run_seconds(call)

        # Build the relay payload. Args we forward verbatim by tool:
        #   tail_log       → log_path, lines
        #   transfer_file  → local_path, remote_path, direction
        #   run_command/ssh_exec_readonly/deploy/provision/security_scan
        #                  → command (with sensible default for the verb tools)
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
            rebuilt = command_to_send(call)
            if rebuilt is not None:
                payload["command"] = rebuilt

        return CommandRequest(
            id=call.tool_call_id,
            user_id=call.conversation_id,  # provenance tag for audit
            type=relay_type,
            target_server_id=str(target),
            payload=payload,
            ttl_seconds=ttl,
            # An AI tool call: the team's rules apply on its shared servers.
            from_agent=True,
        )

    def _map_response_to_result(
        self,
        call: ToolCall,
        response: CommandResponse,
    ) -> ToolResult:
        """Translate a :class:`CommandResponse` to the 4-status :class:`ToolResult`.

        Relay statuses ``success``, ``timeout``, ``rejected``, ``error``
        map to ``ok``, ``timeout``, ``error``, ``error`` respectively.
        ``rejected`` (blocklist hits, validation failures) is folded
        into ``error`` because the wire protocol only has 4 statuses.
        """
        if response.status == "success":
            payload = response.output or ""
            tool_result = ToolResult(
                tool_call_id=call.tool_call_id,
                conversation_id=call.conversation_id,
                status="ok",
                result=payload,
                bytes=_utf8_len(payload),
            )
            self._audit_tool_call(call, tool_result, allowed=True, reason="ok")
            return tool_result

        if response.status == "timeout":
            return self._timeout_with_audit(
                call,
                error_message=response.error_message or "",
            )

        # rejected | error — both surface as "error" with the relay's
        # error_message. The reason code preserves the relay distinction
        # in the audit row so we can grep for blocklist trips.
        reason = "relay_rejected" if response.status == "rejected" else "relay_error"
        if response.status == "rejected" and is_team_refusal(response.error_message):
            reason = TEAM_RULE_REASON
        return self._error_with_audit(
            call,
            reason=reason,
            error_message=response.error_message or "Relay reported an error.",
        )

    # ------------------------------------------------------------------
    # Result builders that ALSO write the audit row (single-shot).
    # ------------------------------------------------------------------

    def _refuse_hosted_create_arguments(
        self, call: ToolCall, unsupported: list[str],
    ) -> ToolResult:
        # Values can include a local confirmation secret.
        names = ", ".join(json.dumps(name) for name in unsupported)
        return self._error_with_audit(
            replace(call, args={"unsupported_arguments": unsupported}),
            reason="hosted_arguments_unavailable",
            error_message=(
                f"Arguments {names} are unavailable for hosted Hetzner server creation."
            ),
        )

    def _timeout_with_audit(
        self,
        call: ToolCall,
        *,
        error_message: str = "",
    ) -> ToolResult:
        message = error_message or "Tool execution timed out."
        result = ToolResult(
            tool_call_id=call.tool_call_id,
            conversation_id=call.conversation_id,
            status="timeout",
            result=message,
            error=None,  # plan: timeout has no separate error field
            bytes=_utf8_len(message),
        )
        self._audit_tool_call(call, result, allowed=False, reason="timeout")
        return result

    def _error_with_audit(
        self,
        call: ToolCall,
        *,
        reason: str,
        error_message: str,
    ) -> ToolResult:
        # Reasons that indicate the CLI couldn't dispatch at all (unmapped
        # tool, missing collaborator). These map to the ``skipped`` flag
        # so post_tool_result tolerates the expected 404 from a
        # non-pending server-side row.
        skipped = reason in {
            "tool_unavailable",
            "missing_handler",
            "local_tools_unavailable",
            "ip_ban_unavailable",
        }
        result = ToolResult(
            tool_call_id=call.tool_call_id,
            conversation_id=call.conversation_id,
            status="error",
            result=error_message,
            error=error_message,
            bytes=_utf8_len(error_message),
            skipped=skipped,
        )
        self._audit_tool_call(call, result, allowed=False, reason=reason)
        return result

    def _deny_with_audit(
        self,
        call: ToolCall,
        *,
        reason: str,
        error_message: str,
    ) -> ToolResult:
        result = ToolResult(
            tool_call_id=call.tool_call_id,
            conversation_id=call.conversation_id,
            status="denied",
            result=error_message,
            error=None,  # denied is not an error
            bytes=_utf8_len(error_message),
        )
        self._audit_tool_call(call, result, allowed=False, reason=reason)
        return result

    def _audit_tool_call(
        self,
        call: ToolCall,
        result: ToolResult,
        *,
        allowed: bool,
        reason: str,
        extra_telemetry: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Single audit row per :meth:`handle_tool_call` invocation.

        Tagged ``source="ai_chat"`` to satisfy Risk register §2 (must be
        distinguishable from MCP-originated rows). ``conversation_id``
        and ``tool_call_id`` are persisted as extras so an operator can
        replay the round-trip from the audit log alone.
        """
        extras: Dict[str, Any] = {}
        if extra_telemetry:
            extras.update(extra_telemetry)
        if call.approval:
            extras["approval"] = call.approval
        if call.readonly_check:
            ran = reason == "ok"
            extras["readonly_check"] = (
                "approved"
                if ran and call.readonly_check == "needs_approval"
                else call.readonly_check
            )
        try:
            self._audit.log(
                call.tool,
                _tool_audit_args(call),
                result.result or "",
                allowed,
                reason,
                source=self._audit_source,
                origin=self._audit_origin,
                conversation_id=call.conversation_id,
                tool_call_id=call.tool_call_id,
                guard_level=call.guard_level,
                status=result.status,
                bytes=int(result.bytes or 0),
                **extras,
            )
        except Exception:  # noqa: BLE001
            # Audit MUST NOT block the user-visible flow. Log and move on.
            logger.exception(
                "Failed to audit AI tool call %s", call.tool_call_id,
            )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _tool_audit_args(call: ToolCall) -> Dict[str, Any]:
    args = dict(call.args)
    if call.tool == "s3_set_bucket_policy":
        args["replacement_policy"] = args.pop("policy_json", None) is not None
    return args


def _split_supported_args(handler: Any, args: Dict[str, Any]) -> Tuple[Dict[str, Any], List[str]]:
    """Split call arguments into (supported by *handler*, unknown names).

    The unknown list is sorted for stable log/audit output. When the
    handler's signature cannot be inspected, or it takes ``**kwargs``,
    everything passes through untouched — filtering is only safe when the
    signature actually enumerates what is accepted.
    """
    try:
        parameters = inspect.signature(handler).parameters
    except (TypeError, ValueError):
        return dict(args), []
    if any(
        p.kind is inspect.Parameter.VAR_KEYWORD for p in parameters.values()
    ):
        return dict(args), []
    accepted = {k: v for k, v in args.items() if k in parameters}
    dropped = sorted(k for k in args if k not in parameters)
    return accepted, dropped


def _local_tool_outcome(
    text: str, outcomes: Sequence[AuditOutcome],
) -> Tuple[Literal["ok", "error", "denied"], Optional[str]]:
    """The status of a local tool's result, and its failure message.

    ServonautTools handlers write ``allowed=False`` to the audit row of every
    refusal and failure, so the last row the call wrote decides. The text
    cannot: it is often raw server output (a log tail can start with
    ``Error:``), and failures are worded many ways ("Instance not found: …",
    "command timed out …"). The text still says which kind of failure it
    was: a guard or team refusal (``Blocked: …``) is "denied", like a call
    the person declined. A tool that wrote no row is judged by its text.
    """
    if outcomes and outcomes[-1].allowed:
        return "ok", None
    if _is_local_refusal(text):
        return "denied", None
    failure = _local_tool_failure(text)
    if not outcomes:
        return ("ok", None) if failure is None else ("error", failure)
    first_line = text.strip().splitlines()[0].strip() if text.strip() else ""
    return "error", failure or first_line or outcomes[-1].reason or "error"


def _is_local_refusal(text: str) -> bool:
    """Whether a local tool's output is a guard or team-rule refusal.

    Refusals read ``Blocked: <why>``, or the JSON envelope
    ``{"error": {"code": "guard_denied", ...}}``.
    """
    stripped = text.lstrip()
    if stripped.startswith("Blocked: "):
        return True
    if not stripped.startswith("{"):
        return False
    try:
        payload = json.loads(stripped)
    except ValueError:
        return False
    error = payload.get("error") if isinstance(payload, dict) else None
    return isinstance(error, dict) and error.get("code") == "guard_denied"


def _local_tool_failure(text: str) -> Optional[str]:
    """The failure a local tool reported in its output, or ``None``.

    ServonautTools handlers report a failure in the text they return
    rather than by raising: ``"Error: <reason>"``, or the JSON envelope
    ``{"error": {"code": ..., "message": ...}}``. The text still reaches the
    model unchanged; this only decides the result's status, so the server
    can mark the call as failed instead of successful.
    """
    stripped = text.lstrip()
    if stripped.startswith("Error:"):
        return stripped.splitlines()[0][len("Error:"):].strip() or "error"
    if not stripped.startswith("{"):
        return None
    try:
        payload = json.loads(stripped)
    except ValueError:
        return None
    error = payload.get("error") if isinstance(payload, dict) else None
    if not error:
        return None
    if isinstance(error, dict):
        return str(error.get("message") or error.get("code") or "error")
    return str(error)


def _utf8_len(value: Any) -> int:
    """UTF-8 byte length of ``str(value)``.

    Plan §"Critical decisions" item 10: we measure the *stringified*
    payload, not the raw JSON, because that's what the model sees in
    its context window for billing.
    """
    return len(str(value).encode("utf-8"))


__all__ = [
    "AIToolBridge",
    "ConfirmCallback",
    "ToolCall",
    "ToolConfirmDenied",
    "ToolResult",
    "_escalate_guard",
    "_FloorDangerousMixin",
]
