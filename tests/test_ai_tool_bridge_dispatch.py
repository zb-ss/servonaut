"""Tests for PR5' _LOCAL_TOOL_HANDLERS dispatch routing.

Verifies that every tool added in PR5' resolves to the expected
ServonautTools method name and that the bridge's _execute_local path
invokes the right handler.
"""
from __future__ import annotations

import asyncio
import json
from inspect import signature
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from servonaut.services.ai_tool_bridge import (
    AIToolBridge,
    ToolCall,
    _LOCAL_TOOL_HANDLERS,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def run(coro):
    return asyncio.run(coro)


def _make_bridge_with_tools(tool_methods: dict) -> tuple:
    """Return (bridge, servonaut_tools_mock) with all external deps mocked.

    ``tool_methods`` maps method_name -> return value (str).
    """
    api = MagicMock()
    api.post = AsyncMock(return_value={})

    relay = MagicMock()
    relay.execute = AsyncMock(return_value=MagicMock(status="success", output="ok"))

    audit = MagicMock()
    audit.log = MagicMock()

    confirm = AsyncMock(return_value=True)
    auth = MagicMock()
    auth.has_dangerous_ai_tools = True

    tools = MagicMock()
    for method_name, ret_val in tool_methods.items():
        setattr(tools, method_name, AsyncMock(return_value=ret_val))

    bridge = AIToolBridge(
        api_client=api,
        relay_executors=relay,
        mcp_audit=audit,
        confirm_callback=confirm,
        auth_service=auth,
        servonaut_tools=tools,
    )
    return bridge, tools


# ---------------------------------------------------------------------------
# Map-level assertion: every new tool in _LOCAL_TOOL_HANDLERS points to a
# real ServonautTools method.
# ---------------------------------------------------------------------------

_ORIGINAL_TOOLS = {"list_instances", "describe_instance"}


class TestLocalToolHandlerMapCompleteness:
    def test_all_new_handlers_have_servonaut_tools_method(self):
        """Every tool added in PR5' must have a matching ServonautTools method."""
        from servonaut.mcp.tools import ServonautTools

        st_methods = {
            m for m in dir(ServonautTools)
            if not m.startswith("_") and callable(getattr(ServonautTools, m))
        }
        missing = []
        for tool_name, method_name in _LOCAL_TOOL_HANDLERS.items():
            if tool_name in _ORIGINAL_TOOLS:
                continue
            if method_name not in st_methods:
                missing.append((tool_name, method_name))

        assert not missing, (
            f"Tools in _LOCAL_TOOL_HANDLERS whose target method is missing "
            f"from ServonautTools: {missing}"
        )

    def test_additional_local_handler_count_is_90(self):
        """Pin the active local-handler inventory beyond the two originals."""
        new_entries = {k for k in _LOCAL_TOOL_HANDLERS if k not in _ORIGINAL_TOOLS}
        assert len(new_entries) == 90, (
            f"Expected 90 additional entries, got {len(new_entries)}: {sorted(new_entries)}"
        )


# ---------------------------------------------------------------------------
# Parametrised dispatch tests -- sample across the full set
# ---------------------------------------------------------------------------

# fmt: off
_DISPATCH_CASES = [
    # (tool_name, expected_method, mock_return)
    # --- AWS describe ---
    ("aws_list_regions",           "aws_list_regions",           "us-east-1\nus-west-2"),
    ("aws_list_amis",              "aws_list_amis",              "ami-abc"),
    ("aws_list_instance_types",    "aws_list_instance_types",    "t3.micro"),
    ("aws_list_key_pairs",         "aws_list_key_pairs",         "mykey"),
    ("aws_list_subnets",           "aws_list_subnets",           "subnet-123"),
    ("aws_list_security_groups",   "aws_list_security_groups",   "sg-456"),
    # --- AWS lifecycle ---
    ("aws_start_instance",         "aws_start_instance",         "started"),
    ("aws_stop_instance",          "aws_stop_instance",          "stopped"),
    ("aws_reboot_instance",        "aws_reboot_instance",        "rebooted"),
    ("aws_run_instances",          "aws_run_instances",          "launched"),
    ("aws_terminate_instance",     "aws_terminate_instance",     "terminated"),
    # --- S3 read ---
    ("s3_list_buckets",            "s3_list_buckets",            "my-bucket"),
    ("s3_list_objects",            "s3_list_objects",            "object.txt"),
    ("s3_get_bucket_policy",       "s3_get_bucket_policy",       "{}"),
    ("s3_get_public_object_url",   "s3_get_public_object_url",   "https://example.com/object"),
    # --- S3 mutations ---
    ("s3_create_bucket",           "s3_create_bucket",           "created"),
    ("s3_set_bucket_policy",       "s3_set_bucket_policy",       "{}"),
    ("s3_delete_bucket",           "s3_delete_bucket",           "deleted"),
    ("s3_upload_object",           "s3_upload_object",           "uploaded"),
    ("s3_delete_object",           "s3_delete_object",           "deleted"),
    ("s3_copy_object",             "s3_copy_object",             "copied"),
    ("s3_move_object",             "s3_move_object",             "moved"),
    ("s3_generate_presigned_url",  "s3_generate_presigned_url",  "https://example.com/presigned"),
    ("s3_download_object",         "s3_download_object",         "downloaded"),
    # --- AWS observability ---
    ("cloudwatch_list_log_groups", "cloudwatch_list_log_groups", "/aws/lambda/fn"),
    ("cloudwatch_get_log_events",  "cloudwatch_get_log_events",  "log event"),
    ("cloudwatch_top_ips",         "cloudwatch_top_ips",         "1.2.3.4"),
    ("cloudwatch_insights",        "cloudwatch_insights",        "3 rows"),
    ("aws_call",                   "aws_call",                   "{}"),
    ("cloudtrail_lookup_events",   "cloudtrail_lookup_events",   "event"),
    ("ip_ban_list_configs",        "ip_ban_list_configs",        "config"),
    ("ip_ban_list_banned",         "ip_ban_list_banned",         "banned ip"),
    ("ip_ban_set",                 "ip_ban_set",                 "banned"),
    # --- Log fetch ---
    ("get_logs",                   "get_logs",                   "log output"),
    # --- Hetzner read + power management ---
    ("hetzner_list_servers",       "hetzner_list_servers",       "server1"),
    ("hetzner_list_server_types",  "hetzner_list_server_types",  "cx11"),
    ("hetzner_list_ssh_keys",      "hetzner_list_ssh_keys",      "key1"),
    ("hetzner_power_on",           "hetzner_power_on",           "on"),
    ("hetzner_power_off",          "hetzner_power_off",          "off"),
    ("hetzner_shutdown",           "hetzner_shutdown",           "shutdown"),
    ("hetzner_reboot",             "hetzner_reboot",             "rebooted"),
    ("hetzner_create_ssh_key",     "hetzner_create_ssh_key",     "created"),
    # --- Power of connected providers' servers ---
    ("server_start",               "server_start",               "started"),
    ("server_stop",                "server_stop",                "stopped"),
    ("server_reboot",              "server_reboot",              "rebooted"),
    # --- Hetzner lifecycle (dangerous) ---
    ("hetzner_create_server",      "hetzner_create_server",      "created"),
    ("hetzner_delete_server",      "hetzner_delete_server",      "deleted"),
    ("hetzner_delete_ssh_key",     "hetzner_delete_ssh_key",     "deleted"),
    # --- OVH read + lifecycle ---
    ("ovh_list_ips",               "ovh_list_ips",               "1.2.3.4"),
    ("ovh_firewall_rules",         "ovh_firewall_rules",         "rules"),
    ("ovh_ssh_keys",               "ovh_ssh_keys",               "key"),
    ("ovh_snapshots",              "ovh_snapshots",              "snap"),
    ("ovh_dns_records",            "ovh_dns_records",            "records"),
    ("ovh_billing",                "ovh_billing",                "billing"),
    ("ovh_invoices",               "ovh_invoices",               "invoice"),
    ("ovh_start_instance",         "ovh_start_instance",         "started"),
    ("ovh_stop_instance",          "ovh_stop_instance",          "stopped"),
    ("ovh_reboot_instance",        "ovh_reboot_instance",        "rebooted"),
    # --- OVH lifecycle (dangerous) ---
    ("ovh_create_instance",        "ovh_create_instance",        "created"),
    ("ovh_delete_instance",        "ovh_delete_instance",        "deleted"),
    # --- Memory ---
    ("get_server_memory",          "get_server_memory",          "memory data"),
    ("list_server_memories",       "list_server_memories",       "memories"),
    ("build_server_memory",        "build_server_memory",        "built"),
    ("refresh_server_memory",      "refresh_server_memory",      "refreshed"),
]
# fmt: on


@pytest.mark.parametrize("tool_name,expected_method,mock_return", _DISPATCH_CASES)
def test_dispatch_routes_to_correct_method(tool_name, expected_method, mock_return):
    """Bridge dispatches each tool name to the right ServonautTools method."""
    bridge, tools_mock = _make_bridge_with_tools({expected_method: mock_return})
    call = ToolCall(
        tool_call_id="tc-1",
        tool=tool_name,
        args={},
        # Use dangerous for tests so entitlement gate does not block
        guard_level="dangerous",
        conversation_id="conv-1",
    )
    result = run(bridge.handle_tool_call(call))

    # Method was called
    getattr(tools_mock, expected_method).assert_called_once()
    # Result status is ok and content matches
    assert result.status == "ok"
    assert result.result == mock_return


def _hosted_hetzner_create(bridge, args, *, via_relay):
    if via_relay:
        from servonaut.services.relay_tool_executor import RelayAIToolExecutor

        return run(RelayAIToolExecutor(bridge).execute({
            "tool": "hetzner_create_server", "tool_call_id": "tc-create",
            "conversation_id": "conv-1", "guard_level": "dangerous", "args": args,
        }))
    return run(bridge.handle_tool_call(ToolCall(
        tool="hetzner_create_server", tool_call_id="tc-create",
        conversation_id="conv-1", guard_level="dangerous", args=args,
    )))


@pytest.mark.parametrize("via_relay", [False, True], ids=["chat", "relay"])
@pytest.mark.parametrize("extra", [
    {"placement_group_id": 42},
    {"placement_group_id": None},
    {"confirm": "local-review-only"},
    {"confirm": ""},
    {"disposable": True},
    {"disposable": False},
    {"delete_after": "1h"},
    {"backup": True},
    {"description": "unrecognized metadata"},
    {"unrecognized_option": 42},
    {"description": "fixture secret", "confirm": "fixture confirmation"},
])
def test_hosted_hetzner_create_rejects_unavailable_arguments_before_dispatch(via_relay, extra):
    bridge, tools = _make_bridge_with_tools({"hetzner_create_server": "created"})

    result = _hosted_hetzner_create(bridge, {"name": "web-1", **extra}, via_relay=via_relay)

    names = sorted(extra)
    argument_names = ", ".join(json.dumps(name) for name in names)
    assert result.status == "error"
    assert result.error == (
        f"Arguments {argument_names} are unavailable for hosted Hetzner server creation."
    )
    assert not result.skipped
    bridge._confirm.assert_not_awaited()
    bridge._executors.execute.assert_not_awaited()
    tools.hetzner_create_server.assert_not_awaited()
    assert bridge._audit.log.call_args.args[1] == {"unsupported_arguments": names}
    assert bridge._audit.log.call_args.args[4] == "hosted_arguments_unavailable"
    for value in extra.values():
        if isinstance(value, str) and value:
            assert value not in result.error
            assert value not in repr(bridge._audit.log.call_args)


@pytest.mark.parametrize("via_relay", [False, True], ids=["chat", "relay"])
def test_hosted_hetzner_create_dispatches_documented_legacy_arguments(via_relay):
    bridge, tools = _make_bridge_with_tools({"hetzner_create_server": "created"})
    args = {
        "name": "web-1", "server_type": "cx23", "image": "ubuntu-22.04", "location": "fsn1",
        "ssh_keys": ["deploy"], "wait_until_running": False, "account": "staging",
    }

    result = _hosted_hetzner_create(bridge, {**args, "ttl_seconds": 60}, via_relay=via_relay)

    assert result.status == "ok" and result.result == "created"
    bridge._confirm.assert_awaited_once()
    tools.hetzner_create_server.assert_awaited_once_with(**args)


@pytest.mark.parametrize("via_relay", [False, True], ids=["chat", "relay"])
def test_hosted_hetzner_create_does_not_drop_a_supported_project_selector(via_relay):
    bridge, tools = _make_bridge_with_tools({"hetzner_create_server": "created"})
    tools.hetzner_create_server.__signature__ = signature(lambda name: None)

    result = _hosted_hetzner_create(
        bridge, {"name": "web-1", "account": "staging"}, via_relay=via_relay,
    )

    assert result.status == "error"
    assert result.error.startswith('Arguments "account" are unavailable')
    assert bridge._audit.log.call_args.args[1] == {"unsupported_arguments": ["account"]}
    bridge._executors.execute.assert_not_awaited()
    tools.hetzner_create_server.assert_not_awaited()


def test_every_tool_the_chat_catalog_may_send_has_a_route():
    """Tools the Servonaut AI catalog advertises in chat must not come back
    "not available in this CLI build"."""
    from servonaut.services.ai_tool_bridge import _RELAY_TOOL_TO_TYPE

    for tool in ("cloudwatch_insights", "aws_call", "describe_instance"):
        assert tool in _LOCAL_TOOL_HANDLERS or tool in _RELAY_TOOL_TO_TYPE, tool


@pytest.mark.parametrize("args", [
    {"service": "ec2", "operation": "stop_instances", "mutate": True},
    {"service": "ec2", "operation": "create_tags"},
])
def test_a_writing_aws_call_is_dangerous_whatever_the_server_sent(args):
    bridge, tools = _make_bridge_with_tools({"aws_call": "done"})
    bridge._auth.has_dangerous_ai_tools = False
    call = ToolCall(
        tool_call_id="tc-aws", tool="aws_call", args=args,
        guard_level="standard", conversation_id="conv-1",
    )

    result = run(bridge.handle_tool_call(call))

    assert call.guard_level == "dangerous"
    assert result.status != "ok"
    tools.aws_call.assert_not_called()


def test_a_reading_aws_call_keeps_the_servers_tier_and_runs():
    bridge, tools = _make_bridge_with_tools({"aws_call": "{\"Reservations\": []}"})
    call = ToolCall(
        tool_call_id="tc-aws-read", tool="aws_call",
        args={"service": "ec2", "operation": "describe_instances"},
        guard_level="standard", conversation_id="conv-1",
    )

    result = run(bridge.handle_tool_call(call))

    assert call.guard_level == "standard"
    assert result.status == "ok"
    tools.aws_call.assert_called_once()


def test_unknown_tool_returns_error():
    """A tool not in any dispatch map returns status='error' with skipped=True."""
    bridge, _ = _make_bridge_with_tools({})
    call = ToolCall(
        tool_call_id="tc-unknown",
        tool="completely_unknown_tool_xyz",
        args={},
        guard_level="readonly",
        conversation_id="conv-1",
    )
    result = run(bridge.handle_tool_call(call))
    assert result.status == "error"
    assert result.skipped is True


def test_bucket_policy_escalates_and_keeps_full_document_out_of_chat_audit():
    bridge, tools = _make_bridge_with_tools({"s3_set_bucket_policy": "{}"})
    request = ToolCall(
        tool_call_id="tc-policy",
        tool="s3_set_bucket_policy",
        args={"provider": "aws", "bucket": "example-assets", "policy_json": '{"Statement":[]}'},
        guard_level="readonly",
        conversation_id="conv-policy",
    )
    result = run(bridge.handle_tool_call(request))
    assert result.status == "ok"
    assert request.guard_level == "dangerous"
    bridge._confirm.assert_awaited_once()
    tools.s3_set_bucket_policy.assert_awaited_once_with(**request.args)
    for row in bridge._audit.log.call_args_list:
        assert "policy_json" not in row.args[1]
        assert row.args[1]["replacement_policy"] is True


# ---------------------------------------------------------------------------
# Unsupported-argument tolerance (catalog drift)
# ---------------------------------------------------------------------------

class TestUnsupportedArgumentTolerance:
    """The argument shape the model sees is authored server-side and can
    run ahead of the installed CLI. Unknown argument names must be dropped
    with a note, not fail a call whose supported arguments were fine."""

    def _bridge_with_real_signature(self):
        bridge, tools = _make_bridge_with_tools({})

        async def web_traffic_summary(
            instance_id: str, log_path: str = "",
            lines: int = 10000, top_n: int = 15,
        ) -> str:
            return f"summary for {instance_id} top_n={top_n}"

        # A plain async function (not an AsyncMock) so the real signature
        # drives the filtering.
        tools.web_traffic_summary = web_traffic_summary
        return bridge, tools

    def _call(self, args):
        return ToolCall(
            tool_call_id="tc-drift",
            tool="web_traffic_summary",
            args=args,
            guard_level="dangerous",
            conversation_id="conv-1",
        )

    def test_unknown_argument_is_dropped_with_a_note(self):
        bridge, _ = self._bridge_with_real_signature()
        result = run(bridge.handle_tool_call(
            self._call({"instance_id": "web-1", "hours_ahead": 24})
        ))
        assert result.status == "ok"
        assert "summary for web-1" in result.result
        assert "hours_ahead" in result.result  # the note names what was ignored

    def test_supported_arguments_still_reach_the_handler(self):
        bridge, _ = self._bridge_with_real_signature()
        result = run(bridge.handle_tool_call(
            self._call({"instance_id": "web-1", "top_n": 3, "bogus_knob": 1})
        ))
        assert result.status == "ok"
        assert "top_n=3" in result.result

    def test_no_note_when_every_argument_is_supported(self):
        bridge, _ = self._bridge_with_real_signature()
        result = run(bridge.handle_tool_call(
            self._call({"instance_id": "web-1"})
        ))
        assert result.status == "ok"
        assert "ignored" not in result.result

    def test_missing_required_argument_still_fails_as_bad_args(self):
        bridge, _ = self._bridge_with_real_signature()
        result = run(bridge.handle_tool_call(
            self._call({"hours_ahead": 24})
        ))
        assert result.status == "error"
        assert "Invalid arguments" in (result.error or result.result or "")

    def test_mock_handlers_keep_receiving_everything(self):
        """A **kwargs-shaped handler (mocks included) is never filtered."""
        bridge, tools = _make_bridge_with_tools({"list_instances": "rows"})
        result = run(bridge.handle_tool_call(ToolCall(
            tool_call_id="tc-mock",
            tool="list_instances",
            args={"anything": "goes"},
            guard_level="dangerous",
            conversation_id="conv-1",
        )))
        assert result.status == "ok"
        tools.list_instances.assert_called_once_with(anything="goes")


# ---------------------------------------------------------------------------
# Failures a local tool reports in its output
# ---------------------------------------------------------------------------

class TestLocalToolFailureStatus:
    """Local tools report failure as text ("Error: …" or a JSON ``error``
    envelope). The result must say so (status "error"), so the server can
    flag the call as failed, while the model still gets the text as is."""

    def _run(self, output, args=None):
        bridge, _ = _make_bridge_with_tools({"disk_usage": output})
        return run(bridge.handle_tool_call(ToolCall(
            tool_call_id="tc-fail", tool="disk_usage", args=args or {},
            guard_level="dangerous", conversation_id="conv-1",
        ))), bridge

    def test_error_text_is_an_error_result(self):
        result, bridge = self._run("Error: df_not_available")

        assert (result.status, result.error) == ("error", "df_not_available")
        assert result.result == "Error: df_not_available"
        assert result.skipped is False
        reasons = [c.args[4] for c in bridge._audit.log.call_args_list]
        assert reasons[-1] == "error_local"

    def test_json_error_envelope_is_an_error_result(self):
        output = '{"error": {"code": "not_logged_in", "message": "Run `servonaut login` first."}}'
        result, _ = self._run(output)

        assert result.status == "error"
        assert result.error == "Run `servonaut login` first."
        assert result.result == output

    @pytest.mark.parametrize("output", [
        "No errors found in the last hour.",
        '{"error": null, "candidates": []}',
        '{"rows": [{"name": "web-1", "error": "timeout"}]}',
        "{not json",
    ])
    def test_successful_output_stays_ok(self, output):
        result, _ = self._run(output)

        assert (result.status, result.error) == ("ok", None)

    def test_failure_is_detected_before_the_dropped_argument_note(self):
        bridge, tools = _make_bridge_with_tools({})

        async def disk_usage(instance_id: str) -> str:
            return "Error: df_not_available"
        tools.disk_usage = disk_usage

        result = run(bridge.handle_tool_call(ToolCall(
            tool_call_id="tc-fail", tool="disk_usage",
            args={"instance_id": "web-1", "bogus_knob": 1},
            guard_level="dangerous", conversation_id="conv-1",
        )))

        assert result.status == "error"
        assert "bogus_knob" in result.result and result.result.endswith("df_not_available")


class TestLocalToolOutcomeFromAudit:
    """The audit row a local tool writes decides its result's status: tools
    write ``allowed=False`` on every refusal and failure, however the text
    is worded, and their text can be raw server output."""

    def _call(self, tool, args=None):
        return ToolCall(
            tool_call_id="tc-1", tool=tool, args=args or {},
            guard_level="dangerous", conversation_id="conv-1",
        )

    def _bridge_with_real_tools(self, tmp_path, **kwargs):
        from servonaut.mcp.audit import AuditTrail
        from tests.test_mcp_tools import make_tools

        tools = make_tools(**kwargs)
        tools._audit = AuditTrail(str(tmp_path / "mcp_audit.jsonl"))
        bridge, _ = _make_bridge_with_tools({})
        bridge._servonaut_tools = tools
        return bridge

    def _bridge_with_handler(self, tmp_path, name, rows, output):
        """A bridge whose *name* handler writes *rows* to a real audit trail."""
        from servonaut.mcp.audit import AuditTrail

        trail = AuditTrail(str(tmp_path / "mcp_audit.jsonl"))
        bridge, tools = _make_bridge_with_tools({})

        async def handler(instance_id: str = "", log_path: str = "", lines: int = 100) -> str:
            for tool, allowed, reason in rows:
                trail.log(tool, {}, "", allowed, reason)
            return output
        setattr(tools, name, handler)
        return bridge

    def test_unknown_instance_is_an_error(self, tmp_path):
        bridge = self._bridge_with_real_tools(tmp_path)

        result = run(bridge.handle_tool_call(
            self._call("describe_instance", {"instance_id": "web-9"}),
        ))

        assert (result.status, result.error) == ("error", "Instance not found: web-9")
        assert result.result == "Instance not found: web-9"
        reasons = [c.args[4] for c in bridge._audit.log.call_args_list]
        assert reasons[-1] == "error_local"

    def test_guard_refusal_is_denied(self, tmp_path):
        from servonaut.mcp.guards import GuardLevel

        bridge = self._bridge_with_real_tools(tmp_path, guard_level=GuardLevel.READONLY)

        result = run(bridge.handle_tool_call(
            self._call("get_logs", {"instance_id": "i-abc123"}),
        ))

        assert result.status == "denied"
        assert result.error is None
        assert result.result.startswith("Blocked: ")
        last = bridge._audit.log.call_args_list[-1]
        assert (last.args[3], last.args[4]) == (False, "denied_local")

    def test_bad_line_count_is_an_error(self, tmp_path):
        bridge = self._bridge_with_real_tools(tmp_path)

        result = run(bridge.handle_tool_call(
            self._call("get_logs", {"instance_id": "i-abc123", "lines": 0}),
        ))

        assert result.status == "error"
        assert result.error == "validation: lines must be an integer (1-10000)"

    def test_log_text_that_starts_with_error_stays_ok(self, tmp_path):
        log_tail = "Error: upstream timed out (110)\nGET /health 200"
        bridge = self._bridge_with_handler(
            tmp_path, "get_logs", [("run_command", True, "")], log_tail,
        )

        result = run(bridge.handle_tool_call(
            self._call("get_logs", {"instance_id": "i-abc123"}),
        ))

        assert (result.status, result.error) == ("ok", None)
        assert result.result == log_tail

    def test_failure_without_an_error_prefix_is_an_error(self, tmp_path):
        output = "command timed out after 30s (host reachable)\nmore detail"
        bridge = self._bridge_with_handler(
            tmp_path, "get_logs", [("run_command", False, "command_timeout")], output,
        )

        result = run(bridge.handle_tool_call(
            self._call("get_logs", {"instance_id": "i-abc123"}),
        ))

        assert result.status == "error"
        assert result.error == "command timed out after 30s (host reachable)"
        assert result.result == output

    def test_the_last_row_decides(self, tmp_path):
        bridge = self._bridge_with_handler(
            tmp_path, "get_logs",
            [("run_command", False, "ssh_error: one host"), ("get_logs", True, "")],
            "2 of 3 hosts answered",
        )

        result = run(bridge.handle_tool_call(
            self._call("get_logs", {"instance_id": "i-abc123"}),
        ))

        assert result.status == "ok"

    def test_team_refusal_keeps_the_team_rule_reason(self, tmp_path):
        from servonaut.services.team_rules import REFUSAL_PREFIX, TEAM_RULE_REASON

        refusal = REFUSAL_PREFIX + "ops's shared servers your agents run at the readonly level."
        bridge = self._bridge_with_handler(
            tmp_path, "get_logs", [("get_logs", False, TEAM_RULE_REASON)], refusal,
        )

        result = run(bridge.handle_tool_call(
            self._call("get_logs", {"instance_id": "ops/web-1"}),
        ))

        assert result.status == "denied"
        assert bridge._audit.log.call_args_list[-1].args[4] == TEAM_RULE_REASON

    @pytest.mark.parametrize("output", [
        "Blocked: Tool 'get_logs' not available in readonly mode",
        '{"error": {"code": "guard_denied", "message": "Blocked: readonly"}}',
    ])
    def test_refusal_text_is_denied_when_no_row_was_written(self, output):
        bridge, _ = _make_bridge_with_tools({"disk_usage": output})

        result = run(bridge.handle_tool_call(self._call("disk_usage")))

        assert (result.status, result.error) == ("denied", None)
        assert result.result == output


def test_every_read_only_tool_with_a_local_handler_is_in_the_client_mirror_as_read_only():
    from servonaut.config.schema import MCPConfig
    from servonaut.mcp.guards import CommandGuard
    from servonaut.mcp.tool_schemas import TOOL_SCHEMAS
    from servonaut.services.ai_tool_bridge import _LOCAL_TOOL_HANDLERS, AIToolBridge
    from servonaut.services.chat_tools import confirmation_tier

    guard = CommandGuard(MCPConfig(guard_level="readonly"))
    read_only = [name for name in TOOL_SCHEMAS if guard.check_tool(name)[0]]
    assert len(read_only) > 40
    # aws_call reads or writes by its arguments, so it is judged per call.
    for name in (n for n in read_only if n != "aws_call"):
        if name in _LOCAL_TOOL_HANDLERS:
            assert AIToolBridge.guard_for(name) == "readonly", name
        if TOOL_SCHEMAS[name].get("chat_exposed"):
            assert confirmation_tier(name) == "readonly", name


def test_a_download_to_the_local_disk_is_standard_in_the_client_mirror():
    from servonaut.services.ai_tool_bridge import AIToolBridge

    assert AIToolBridge.guard_for("s3_download_object") == "standard"
