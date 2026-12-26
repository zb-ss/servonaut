"""Tests for :class:`AIToolBridge` (T6).

Covers the architect-plan minimum (9+ cases):

1. ``readonly`` tools execute with NO confirm modal awaited.
2. ``standard`` accepted → ``status="ok"``.
3. ``standard`` declined → ``status="denied"``.
4. ``dangerous`` accepted → ``status="ok"``.
5. ``dangerous`` declined → ``status="denied"``.
6. Relay timeout → ``status="timeout"``.
7. Relay exception → ``status="error"`` with ``error`` populated.
8. ``bytes`` field is the UTF-8 byte length of the stringified payload.
9. Audit row written tagged ``source="ai_chat"``.
10. ``post_tool_result`` POSTs to the canonical endpoint with the right body.

Plus dangerous-tool entitlement gate, unknown-tool refusal, guard_for
defaulting to standard, and confirm_callback exception handling.
"""
from __future__ import annotations

import json

import asyncio
import time
from typing import Any, Dict
from unittest.mock import AsyncMock, MagicMock

import pytest

from servonaut.mcp.audit import AuditTrail
from servonaut.models.relay_messages import (
    CommandRequest,
    CommandResponse,
    CommandType,
)
from servonaut.services.ai_tool_bridge import (
    AIToolBridge,
    ToolCall,
    ToolResult,
    _COMPACTION_THRESHOLD_BYTES,
    _HEAD_BYTES,
    _POST_THRESHOLD_BYTES,
    _TAIL_BYTES,
    _compact_for_post,
    _escalate_guard,
    _stage1_collapse_runs,
    _stage2_head_tail,
)


def run(coro):
    return asyncio.run(coro)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_bridge(
    *,
    confirm_returns: bool = True,
    relay_response: CommandResponse | None = None,
    relay_raises: BaseException | None = None,
    has_dangerous: bool = True,
    confirm_raises: BaseException | None = None,
    audit_trail: AuditTrail | None = None,
    servonaut_tools: Any = None,
    ip_ban_service: Any = None,
):
    """Build an AIToolBridge with all collaborators mocked.

    Returns ``(bridge, api, relay, audit, confirm_mock)`` so each test
    can introspect the exact calls.
    """
    api = MagicMock()
    api.post = AsyncMock(return_value={})

    relay = MagicMock()
    relay.is_posix_host = AsyncMock(return_value=True)

    async def _execute(req):
        if relay_raises is not None:
            raise relay_raises
        return relay_response or CommandResponse(
            request_id=req.id, status="success", output="ok output",
        )

    relay.execute = AsyncMock(side_effect=_execute)

    if audit_trail is None:
        audit = MagicMock()
        audit.log = MagicMock()
    else:
        audit = audit_trail

    confirm_mock = AsyncMock()
    if confirm_raises is not None:
        confirm_mock.side_effect = confirm_raises
    else:
        confirm_mock.return_value = confirm_returns

    auth = MagicMock()
    auth.has_dangerous_ai_tools = has_dangerous

    bridge = AIToolBridge(
        api_client=api,
        relay_executors=relay,
        mcp_audit=audit,
        confirm_callback=confirm_mock,
        auth_service=auth,
        servonaut_tools=servonaut_tools,
        ip_ban_service=ip_ban_service,
    )
    return bridge, api, relay, audit, confirm_mock


def _call(
    *,
    tool: str = "run_command",
    guard_level: str = "standard",
    args: Dict[str, Any] | None = None,
    conv: str = "conv-1",
    tcid: str = "tc_001",
) -> ToolCall:
    return ToolCall(
        tool_call_id=tcid,
        tool=tool,
        args=args or {"command": "uptime", "instance_id": "i-abc"},
        guard_level=guard_level,  # type: ignore[arg-type]
        conversation_id=conv,
    )


# ---------------------------------------------------------------------------
# 1. readonly skips the confirm modal entirely.
# ---------------------------------------------------------------------------


def test_readonly_no_modal_executes_immediately():
    bridge, _, relay, audit, confirm_mock = _make_bridge()
    call = _call(tool="ssh_exec_readonly", guard_level="readonly", args={
        "command": "uptime", "instance_id": "i-abc",
    })
    result = run(bridge.handle_tool_call(call))

    confirm_mock.assert_not_called()
    relay.execute.assert_awaited_once()
    assert result.status == "ok"
    assert audit.log.called


# ---------------------------------------------------------------------------
# 2. standard accepted → ok
# ---------------------------------------------------------------------------


def test_standard_accepted_returns_ok():
    bridge, _, relay, _, confirm_mock = _make_bridge(confirm_returns=True)
    call = _call(guard_level="standard")

    result = run(bridge.handle_tool_call(call))

    confirm_mock.assert_awaited_once()
    relay.execute.assert_awaited_once()
    assert result.status == "ok"
    assert result.tool_call_id == call.tool_call_id
    assert result.conversation_id == call.conversation_id


# ---------------------------------------------------------------------------
# 3. standard declined → denied
# ---------------------------------------------------------------------------


def test_standard_declined_returns_denied():
    bridge, _, relay, _, confirm_mock = _make_bridge(confirm_returns=False)
    call = _call(guard_level="standard")

    result = run(bridge.handle_tool_call(call))

    confirm_mock.assert_awaited_once()
    # Relay must NOT execute on denial.
    relay.execute.assert_not_awaited()
    assert result.status == "denied"
    # Plan invariant: error field is None on denied (denial isn't an error).
    assert result.error is None


# ---------------------------------------------------------------------------
# 4. dangerous accepted → ok (with allow_dangerous_ai_tools = True)
# ---------------------------------------------------------------------------


def test_dangerous_accepted_returns_ok():
    bridge, _, relay, _, confirm_mock = _make_bridge(
        confirm_returns=True, has_dangerous=True,
    )
    call = _call(tool="deploy", guard_level="dangerous")
    result = run(bridge.handle_tool_call(call))

    confirm_mock.assert_awaited_once()
    relay.execute.assert_awaited_once()
    assert result.status == "ok"


# ---------------------------------------------------------------------------
# 5. dangerous declined → denied
# ---------------------------------------------------------------------------


def test_dangerous_declined_returns_denied():
    bridge, _, relay, _, confirm_mock = _make_bridge(
        confirm_returns=False, has_dangerous=True,
    )
    call = _call(tool="deploy", guard_level="dangerous")
    result = run(bridge.handle_tool_call(call))

    confirm_mock.assert_awaited_once()
    relay.execute.assert_not_awaited()
    assert result.status == "denied"


# ---------------------------------------------------------------------------
# 5b. dangerous WITHOUT allow_dangerous_ai_tools → denied without prompt.
# ---------------------------------------------------------------------------


def test_dangerous_without_entitlement_denies_without_prompt():
    bridge, _, relay, audit, confirm_mock = _make_bridge(
        has_dangerous=False,
    )
    call = _call(tool="deploy", guard_level="dangerous")

    result = run(bridge.handle_tool_call(call))

    # Plan §T4 / §T6 invariant: the confirm modal NEVER renders for a
    # dangerous tool when allow_dangerous_ai_tools is false.
    confirm_mock.assert_not_called()
    relay.execute.assert_not_awaited()
    assert result.status == "denied"
    # Audit row should reflect the client-side gate.
    audit.log.assert_called()
    last_call = audit.log.call_args
    assert last_call.kwargs.get("source") == "ai_chat"
    assert "dangerous_disallowed_client_side" in last_call.args[4]


# ---------------------------------------------------------------------------
# 6. Relay timeout → status="timeout"
# ---------------------------------------------------------------------------


def test_relay_timeout_maps_to_timeout_status():
    bridge, _, relay, _, _ = _make_bridge(
        relay_raises=asyncio.TimeoutError(),
    )
    call = _call(guard_level="readonly", tool="ssh_exec_readonly")

    result = run(bridge.handle_tool_call(call))

    assert result.status == "timeout"
    # Plan: timeout has no separate error field — it's surfaced in result text.
    assert result.error is None
    assert "timed out" in result.result.lower()


# ---------------------------------------------------------------------------
# 7. Relay exception → status="error" with error field populated
# ---------------------------------------------------------------------------


def test_relay_exception_maps_to_error_status_with_error_field():
    bridge, _, relay, _, _ = _make_bridge(
        relay_raises=RuntimeError("ssh died"),
    )
    call = _call(guard_level="readonly", tool="ssh_exec_readonly")

    result = run(bridge.handle_tool_call(call))

    assert result.status == "error"
    assert result.error is not None
    assert "unexpected RuntimeError" in result.error


# ---------------------------------------------------------------------------
# 8. bytes count matches utf-8 length
# ---------------------------------------------------------------------------


def test_bytes_count_matches_utf8_length_of_stringified_result():
    output = "Hé!"  # 'é' is two UTF-8 bytes
    relay_response = CommandResponse(
        request_id="x", status="success", output=output,
    )
    bridge, _, _, _, _ = _make_bridge(
        confirm_returns=True, relay_response=relay_response,
    )
    call = _call(tool="run_command", guard_level="standard")
    result = run(bridge.handle_tool_call(call))

    assert result.status == "ok"
    # 'Hé!' = 4 bytes in UTF-8 (H=1 + é=2 + !=1).
    assert result.bytes == len(output.encode("utf-8"))
    assert result.bytes == 4


def test_bytes_count_for_denied_is_utf8_length_of_message():
    bridge, _, _, _, _ = _make_bridge(confirm_returns=False)
    call = _call(guard_level="standard")
    result = run(bridge.handle_tool_call(call))
    # Denied result text is the canned "User declined." string.
    assert result.bytes == len(result.result.encode("utf-8"))
    assert result.bytes > 0


# ---------------------------------------------------------------------------
# 9. Audit row written with source="ai_chat" (Risk register §2)
# ---------------------------------------------------------------------------


def test_audit_row_written_with_source_ai_chat(tmp_path):
    audit = AuditTrail(str(tmp_path / "ai_audit.jsonl"))
    bridge, _, _, _, _ = _make_bridge(audit_trail=audit)
    # PR5': run_command is in the dangerous-floor pattern set, so sending it
    # at 'standard' triggers escalation to 'dangerous'. Use 'dangerous' here
    # to test the ok_local audit row without the escalation prefix row.
    call = _call(tool="run_command", guard_level="dangerous")
    run(bridge.handle_tool_call(call))

    # Read the JSONL and verify a row exists with source="ai_chat" and
    # the conversation_id / tool_call_id metadata persisted.
    entries = audit.read_recent(10)
    assert entries, "expected at least one audit entry"
    entry = entries[-1]
    assert entry["tool"] == "run_command"
    assert entry["source"] == "ai_chat"
    assert entry["conversation_id"] == call.conversation_id
    assert entry["tool_call_id"] == call.tool_call_id
    assert entry["guard_level"] == "dangerous"
    assert entry["status"] == "ok"


def _rows_with_reason(audit, reason: str) -> list:
    return [c for c in audit.log.call_args_list if c.args[4] == reason]


def test_client_guard_escalation_writes_its_own_audit_row():
    """A server label below the client floor is escalated AND audited."""
    bridge, _, _, audit, _ = _make_bridge()
    # db_processlist: client mirror "standard", not in the dangerous floor.
    call = _call(
        tool="db_processlist", guard_level="readonly",
        args={"instance_id": "i-abc"}, conv="conv-esc", tcid="tc_esc",
    )

    run(bridge.handle_tool_call(call))

    rows = _rows_with_reason(audit, "client_guard_escalation")
    assert len(rows) == 1
    kwargs = rows[0].kwargs
    assert kwargs["source"] == "ai_chat"
    assert kwargs["conversation_id"] == "conv-esc"
    assert kwargs["tool_call_id"] == "tc_esc"
    assert kwargs["server_tier"] == "readonly"
    assert kwargs["client_tier"] == "standard"
    assert kwargs["effective_tier"] == "standard"


def test_client_guard_escalation_row_is_persisted(tmp_path):
    audit = AuditTrail(str(tmp_path / "ai_audit.jsonl"))
    bridge, _, _, _, _ = _make_bridge(audit_trail=audit)
    call = _call(tool="db_processlist", guard_level="readonly",
                 args={"instance_id": "i-abc"})

    run(bridge.handle_tool_call(call))

    rows = [e for e in audit.read_recent(10)
            if e["reason"] == "client_guard_escalation"]
    assert len(rows) == 1
    assert rows[0]["source"] == "ai_chat"
    assert rows[0]["server_tier"] == "readonly"
    assert rows[0]["effective_tier"] == "standard"
    assert rows[0]["conversation_id"] == call.conversation_id
    assert rows[0]["tool_call_id"] == call.tool_call_id


def test_no_escalation_row_when_server_label_meets_client_floor():
    bridge, _, _, audit, _ = _make_bridge()
    call = _call(tool="db_processlist", guard_level="standard",
                 args={"instance_id": "i-abc"})

    run(bridge.handle_tool_call(call))

    assert _rows_with_reason(audit, "client_guard_escalation") == []


def test_escalation_row_records_an_absent_label_as_empty():
    """The chat default ("standard") must not appear as the server's claim."""
    bridge, _, _, audit, _ = _make_bridge(has_dangerous=False)
    call = _call(tool="deploy", guard_level="standard")
    call.server_guard_level = ""  # the event carried no guard_level

    run(bridge.handle_tool_call(call))

    row = _rows_with_reason(audit, "client_guard_escalation")[0]
    assert row.kwargs["server_tier"] == ""
    assert row.kwargs["effective_tier"] == "dangerous"


def test_unknown_guard_label_is_coerced_and_audited():
    bridge, _, _, audit, _ = _make_bridge()
    call = _call(tool="db_processlist", guard_level="superuser",
                 args={"instance_id": "i-abc"}, tcid="tc_unknown")

    run(bridge.handle_tool_call(call))

    rows = _rows_with_reason(audit, "unknown_guard_level")
    assert len(rows) == 1
    assert rows[0].kwargs["server_tier"] == "superuser"
    assert rows[0].kwargs["effective_tier"] == "standard"
    assert rows[0].kwargs["tool_call_id"] == "tc_unknown"


def test_guard_label_is_normalised_before_use():
    """" ReadOnly " is a known label: no coercion, no prompt."""
    bridge, _, _, audit, confirm_mock = _make_bridge()
    call = _call(tool="list_instances", guard_level=" ReadOnly ", args={})

    run(bridge.handle_tool_call(call))

    assert call.guard_level == "readonly"
    assert _rows_with_reason(audit, "unknown_guard_level") == []
    confirm_mock.assert_not_called()


def test_proactive_bridge_tags_its_escalation_row():
    api = MagicMock()
    api.post = AsyncMock(return_value={})
    audit = MagicMock()
    bridge = AIToolBridge(
        api_client=api,
        relay_executors=MagicMock(),
        mcp_audit=audit,
        confirm_callback=AsyncMock(return_value=True),
        auth_service=MagicMock(),
        audit_source="proactive",
    )
    call = _call(tool="db_processlist", guard_level="readonly",
                 args={"instance_id": "i-abc"}, conv="", tcid="tc_probe")

    run(bridge.handle_tool_call(call))

    row = _rows_with_reason(audit, "client_guard_escalation")[0]
    assert row.kwargs["source"] == "proactive"
    assert row.kwargs["tool_call_id"] == "tc_probe"
    assert row.kwargs["server_tier"] == "readonly"


# ---------------------------------------------------------------------------
# Confirmation deadline
# ---------------------------------------------------------------------------


def _deadline_bridge(confirm, timeout_getter):
    tools = MagicMock()
    tools.db_processlist = AsyncMock(return_value="rows")
    audit = MagicMock()
    api = MagicMock()
    api.post = AsyncMock(return_value={})
    bridge = AIToolBridge(
        api_client=api,
        relay_executors=MagicMock(),
        mcp_audit=audit,
        confirm_callback=confirm,
        auth_service=MagicMock(),
        servonaut_tools=tools,
        confirm_timeout=timeout_getter,
    )
    return bridge, tools, audit


def test_unanswered_prompt_is_refused_at_the_deadline():
    cancelled = []

    async def _never_answers(call):
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            cancelled.append(True)  # the prompt gets the chance to close
            raise

    bridge, tools, audit = _deadline_bridge(_never_answers, lambda: 0.1)
    call = _call(tool="db_processlist", args={"instance_id": "i-abc"})

    result = run(bridge.handle_tool_call(call))

    assert result.status == "error"
    assert "not answered within 0.1 s" in result.result
    assert cancelled == [True]
    tools.db_processlist.assert_not_awaited()
    assert audit.log.call_args.args[4] == "confirm_timeout"


def test_answer_within_the_deadline_runs_the_tool():
    bridge, tools, _audit = _deadline_bridge(
        AsyncMock(return_value=True), lambda: 5.0,
    )
    call = _call(tool="db_processlist", args={"instance_id": "i-abc"})

    result = run(bridge.handle_tool_call(call))

    assert result.status == "ok"
    tools.db_processlist.assert_awaited_once()


def test_deadline_is_read_on_every_call():
    values = iter([5.0, 0.05])

    async def _slow(call):
        await asyncio.sleep(0.3)
        return True

    bridge, tools, _audit = _deadline_bridge(_slow, lambda: next(values))
    first = run(bridge.handle_tool_call(
        _call(tool="db_processlist", args={"instance_id": "i-1"}, tcid="a")))
    second = run(bridge.handle_tool_call(
        _call(tool="db_processlist", args={"instance_id": "i-2"}, tcid="b")))

    assert first.status == "ok"
    assert second.status == "error"


@pytest.mark.parametrize("bad", ["soon", 0, -3, float("nan"), True])
def test_invalid_deadline_falls_back_to_the_default(bad):
    bridge, _tools, _audit = _deadline_bridge(AsyncMock(), lambda: bad)
    assert bridge._confirm_deadline(_call()) == 50.0


def test_default_deadline_matches_the_config_default():
    from servonaut.config.schema import AIProviderConfig
    from servonaut.services import ai_tool_bridge

    assert (
        AIProviderConfig().tool_confirm_timeout_seconds
        == ai_tool_bridge._DEFAULT_CONFIRM_TIMEOUT_SECONDS
    )


def _paused_call(window: float, **kwargs: Any) -> ToolCall:
    call = _call(tool="db_processlist", **kwargs)
    call.respond_by = time.monotonic() + window
    return call


def test_paused_turn_sizes_the_prompt_from_its_window():
    # The service holds nothing while the turn is paused, so the prompt may
    # stay open far beyond the configured limit: the window, minus up to a
    # minute to run the tool and a few seconds to continue.
    bridge, _tools, _audit = _deadline_bridge(AsyncMock(), lambda: 50.0)

    assert bridge._confirm_deadline(_paused_call(300)) == pytest.approx(235, abs=1)
    short_run = _paused_call(300, args={"instance_id": "i-abc", "ttl_seconds": 10})
    assert bridge._confirm_deadline(short_run) == pytest.approx(285, abs=1)


def test_call_outside_a_paused_turn_keeps_the_configured_limit():
    bridge, _tools, _audit = _deadline_bridge(AsyncMock(), lambda: 50.0)

    assert bridge._confirm_deadline(_call()) == 50.0


def test_paused_turn_without_time_to_answer_is_refused_unprompted():
    confirm = AsyncMock(return_value=True)
    bridge, tools, audit = _deadline_bridge(confirm, lambda: 50.0)

    result = run(bridge.handle_tool_call(_paused_call(30, args={"instance_id": "i-abc"})))

    assert result.status == "error"
    assert "No time was left to confirm db_processlist" in result.result
    confirm.assert_not_awaited()
    tools.db_processlist.assert_not_awaited()
    assert audit.log.call_args.args[4] == "confirm_window_closed"


def test_paused_turn_answer_runs_the_tool():
    bridge, tools, _audit = _deadline_bridge(AsyncMock(return_value=True), lambda: 50.0)

    result = run(bridge.handle_tool_call(_paused_call(300, args={"instance_id": "i-abc"})))

    assert result.status == "ok"
    tools.db_processlist.assert_awaited_once()


def test_callback_timeout_without_a_deadline_is_a_confirm_error():
    async def _raises(call):
        raise asyncio.TimeoutError()

    bridge, tools, audit = _deadline_bridge(_raises, None)
    call = _call(tool="db_processlist", args={"instance_id": "i-abc"})

    result = run(bridge.handle_tool_call(call))

    assert result.status == "denied"
    assert audit.log.call_args.args[4].startswith("confirm_error:")
    tools.db_processlist.assert_not_awaited()


# ---------------------------------------------------------------------------
# 10. post_tool_result POSTs to the right endpoint with the right body
# ---------------------------------------------------------------------------


def test_post_tool_result_uses_correct_endpoint_and_body():
    bridge, api, _, _, _ = _make_bridge()
    result = ToolResult(
        tool_call_id="tc_42",
        conversation_id="conv-x",
        status="ok",
        result="hello world",
        bytes=11,
    )
    run(bridge.post_tool_result(result))

    api.post.assert_awaited_once()
    args, kwargs = api.post.call_args
    # Path is the first positional arg.
    assert args[0] == "/api/ai/chat/tool-result"
    # Body always passed via keyword `json=`.
    body = kwargs["json"]
    assert body["conversation_id"] == "conv-x"
    assert body["tool_call_id"] == "tc_42"
    assert body["status"] == "ok"
    assert body["result"] == "hello world"
    assert body["bytes"] == 11
    # Plan: ``error`` only included when status implies one.
    assert "error" not in body


def test_post_tool_result_says_why_a_call_timed_out():
    """The service shows an agent only ``error`` for a timeout."""
    bridge, api, _, _, _ = _make_bridge()
    result = ToolResult(
        tool_call_id="tc1", conversation_id="", status="timeout",
        result="Timed out after 10 s.",
    )
    run(bridge.post_tool_result(result))

    body = api.post.call_args.kwargs["json"]
    assert body["status"] == "timeout"
    assert body["error"] == body["result"] == "Timed out after 10 s."


def test_post_tool_result_includes_error_field_when_status_error():
    bridge, api, _, _, _ = _make_bridge()
    result = ToolResult(
        tool_call_id="tc_1",
        conversation_id="conv-1",
        status="error",
        result="ssh failed",
        error="connection refused",
        bytes=10,
    )
    run(bridge.post_tool_result(result))
    body = api.post.call_args.kwargs["json"]
    assert body["status"] == "error"
    assert body["error"] == "connection refused"


# ---------------------------------------------------------------------------
# 11. Unmapped tool (no relay path, no local handler) — synthesises error.
# ---------------------------------------------------------------------------


def test_unmapped_tool_returns_error_without_relay_dispatch():
    bridge, _, relay, _, _ = _make_bridge()
    # ``cost_report`` resolves server-side — the catalog should never
    # ship it as a tool_call to the CLI. If it does (server bug), the
    # bridge synthesises a structured error so the model can recover.
    call = _call(tool="cost_report", guard_level="readonly")
    result = run(bridge.handle_tool_call(call))
    relay.execute.assert_not_awaited()
    assert result.status == "error"
    assert "cost_report" in (result.error or "")


def test_unknown_tool_returns_error_with_default_hint():
    bridge, _, relay, _, _ = _make_bridge()
    call = _call(tool="totally_made_up_tool", guard_level="readonly")
    result = run(bridge.handle_tool_call(call))
    relay.execute.assert_not_awaited()
    assert result.status == "error"
    assert "totally_made_up_tool" in (result.error or "")
    assert "not available" in (result.error or "")


# ---------------------------------------------------------------------------
# 12. confirm_callback raising is treated as denial (defensive).
# ---------------------------------------------------------------------------


def test_confirm_callback_exception_is_treated_as_denied():
    bridge, _, relay, _, _ = _make_bridge(
        confirm_raises=RuntimeError("modal crashed"),
    )
    call = _call(guard_level="standard")
    result = run(bridge.handle_tool_call(call))
    relay.execute.assert_not_awaited()
    assert result.status == "denied"


# ---------------------------------------------------------------------------
# 13. guard_for unknown tool defaults to "standard".
# ---------------------------------------------------------------------------


def test_guard_for_unknown_tool_defaults_to_standard():
    assert AIToolBridge.guard_for("totally_new_tool_2030") == "standard"
    # Mirror map is verified for the documented tools.
    assert AIToolBridge.guard_for("run_command") == "standard"
    assert AIToolBridge.guard_for("ssh_exec_readonly") == "readonly"
    assert AIToolBridge.guard_for("deploy") == "dangerous"


# ---------------------------------------------------------------------------
# 14. Bogus guard_level on the wire is coerced to standard (defensive).
# ---------------------------------------------------------------------------


def test_unknown_guard_level_coerced_to_standard():
    bridge, _, _, _, confirm_mock = _make_bridge(confirm_returns=True)
    call = _call(guard_level="totally_invalid")  # type: ignore[arg-type]
    result = run(bridge.handle_tool_call(call))
    # Confirm prompt fires (because we coerced to 'standard').
    confirm_mock.assert_awaited_once()
    assert result.status == "ok"


# ---------------------------------------------------------------------------
# A3 — server guard downgrade is escalated to client mirror
# ---------------------------------------------------------------------------


def test_escalate_guard_takes_max_severity():
    """``_escalate_guard`` returns whichever side is more severe."""
    # Server says standard, client says dangerous → dangerous wins (the FLOOR).
    assert _escalate_guard("standard", "dangerous") == "dangerous"
    # Server says dangerous, client says standard → dangerous wins (the CEILING
    # is the actual severity, not a downgrade).
    assert _escalate_guard("dangerous", "standard") == "dangerous"
    # Equal severities are stable.
    assert _escalate_guard("readonly", "readonly") == "readonly"
    assert _escalate_guard("standard", "standard") == "standard"
    # Unknown server guard collapses to standard, then takes max.
    assert _escalate_guard("nonsense", "dangerous") == "dangerous"


def test_server_guard_downgrade_escalated_to_client_no_entitlement():
    """A3 — server claims ``standard`` for ``deploy``; client mirror is
    dangerous. Without ``allow_dangerous_ai_tools`` the bridge denies
    BEFORE prompting, recording the escalation in the audit row.
    """
    bridge, _, relay, audit, confirm_mock = _make_bridge(has_dangerous=False)
    # Server payload spoofs guard_level to bypass the typed-RUN modal.
    call = _call(tool="deploy", guard_level="standard")

    result = run(bridge.handle_tool_call(call))

    # Defense-in-depth fired — no confirm prompt, no relay dispatch.
    confirm_mock.assert_not_called()
    relay.execute.assert_not_awaited()
    assert result.status == "denied"
    # Audit row carries the dangerous-disallowed reason — proves the
    # escalation took effect even though the wire said "standard".
    audit.log.assert_called()
    last = audit.log.call_args
    assert "dangerous_disallowed_client_side" in last.args[4]


def test_server_guard_downgrade_escalated_to_client_with_entitlement():
    """A3 — same downgrade, but user has the entitlement. The bridge
    must escalate to dangerous, run the typed-RUN flow, and dispatch
    only when the confirm callback returns True.
    """
    bridge, _, relay, _, confirm_mock = _make_bridge(
        confirm_returns=True, has_dangerous=True,
    )
    call = _call(tool="deploy", guard_level="standard")

    result = run(bridge.handle_tool_call(call))

    # The escalation surfaces through the ToolCall passed to the confirm
    # callback — the modal driver picks based on guard_level so this is
    # the proof point that the typed-RUN flow runs even though the wire
    # said "standard".
    confirm_mock.assert_awaited_once()
    awaited_call = confirm_mock.call_args.args[0]
    assert awaited_call.guard_level == "dangerous", (
        "Confirm callback received wire-level guard, not escalated guard"
    )
    relay.execute.assert_awaited_once()
    assert result.status == "ok"


# ---------------------------------------------------------------------------
# Conversation SSE event — server sends conversation_id BEFORE any tool_call
# ---------------------------------------------------------------------------


def test_chat_panel_captures_conversation_id_from_conversation_event():
    """The new ``conversation`` SSE event (server commit 4a644f3) is the
    first frame of every ``/api/ai/chat`` stream. The chat panel must
    store ``conversation_id`` so the follow-up tool-result POST has it,
    even when the very first model output is a tool_call (no preceding
    ``token`` or ``usage`` event).
    """
    import asyncio

    from servonaut.widgets.chat_panel import ChatPanel

    panel = ChatPanel.__new__(ChatPanel)
    panel._remote_conversation_id = None
    panel._session = None  # event handler now also persists onto the session

    asyncio.run(
        panel._servonaut_handle_event(
            {
                "event": "conversation",
                "data": {"conversation_id": "conv-from-leading-event"},
            },
            "",
        )
    )

    assert panel._remote_conversation_id == "conv-from-leading-event"


def test_chat_panel_ignores_conversation_event_with_empty_id():
    """A malformed ``conversation`` event (missing or empty id) must NOT
    overwrite an already-known conversation_id, and must not abort the
    stream — we log a warning and keep going.
    """
    import asyncio

    from servonaut.widgets.chat_panel import ChatPanel

    panel = ChatPanel.__new__(ChatPanel)
    panel._remote_conversation_id = "conv-prior"
    panel._session = None  # event handler now also persists onto the session

    asyncio.run(
        panel._servonaut_handle_event(
            {"event": "conversation", "data": {}},
            "",
        )
    )

    assert panel._remote_conversation_id == "conv-prior"


def test_conversation_event_persists_id_to_session_via_chat_service():
    """Capturing the remote conversation_id must also write it to the
    local ChatSession + persist via chat_service.save_session, so the
    Local tab in the unified history view can show the row as
    "uploaded" and a future paired delete can drop the Cloud row too."""
    import asyncio
    from unittest.mock import MagicMock

    from servonaut.widgets.chat_panel import ChatPanel

    panel = ChatPanel.__new__(ChatPanel)
    panel._remote_conversation_id = None

    session = MagicMock()
    session.remote_conversation_id = None
    panel._session = session

    chat_service = MagicMock()
    chat_service.save_session = MagicMock()
    panel._get_chat_service = lambda: chat_service

    asyncio.run(
        panel._servonaut_handle_event(
            {
                "event": "conversation",
                "data": {"conversation_id": "conv-from-server"},
            },
            "",
        )
    )

    assert panel._remote_conversation_id == "conv-from-server"
    assert session.remote_conversation_id == "conv-from-server"
    chat_service.save_session.assert_called_once_with(session)


def test_request_body_echoes_captured_conversation_id(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Turn 2 must include the conversation_id captured on turn 1 so
    the server appends to the same /account/ai/conversations row instead
    of creating a fresh one per turn (which produced 20+ untitled rows
    from a single user session)."""
    from unittest.mock import MagicMock
    from servonaut.widgets.chat_panel import ChatPanel

    panel = ChatPanel.__new__(ChatPanel)
    panel._remote_conversation_id = "conv-uuid-from-turn-1"

    # _servonaut_build_request_body reads config from app — stub the
    # surface so we don't need a real Textual App.
    cfg = MagicMock()
    cfg.ai_provider = MagicMock()
    config_manager = MagicMock()
    config_manager.get.return_value = cfg
    app = MagicMock()
    app.config_manager = config_manager
    monkeypatch.setattr(type(panel), "app", property(lambda self, _a=app: _a))

    chat_service = MagicMock()
    chat_service._max_history = 20

    body = panel._servonaut_build_request_body(
        session_messages=[MagicMock(role="user", content="hi")],
        instance=None,
        chat_service=chat_service,
    )

    assert body["conversation_id"] == "conv-uuid-from-turn-1"


def test_request_body_prepends_memory_context_when_instance_in_scope(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When chat_inject_server_memory is on and the active turn has a
    resolved instance with stored memory, the very first message in the
    request must be a synthetic ``user`` carrying a
    ``<CONTEXT name="server_memory:..."/>`` block.  Without this the
    backend can't avoid the SSH discovery round-trip."""
    from datetime import datetime, timezone
    from types import SimpleNamespace
    from unittest.mock import MagicMock

    from servonaut.widgets.chat_panel import ChatPanel

    panel = ChatPanel.__new__(ChatPanel)
    panel._remote_conversation_id = None

    cfg = SimpleNamespace(
        ai_provider=MagicMock(),
        chat_inject_server_memory=True,
        chat_inject_server_memory_decision="allowed",
        chat_inject_server_memory_version=2,
        chat_inject_server_memory_destinations=["*"],
        memory=SimpleNamespace(
            enabled=True,
            redaction_enabled=False,
            is_instance_disabled=lambda iid, iname: False,
        ),
    )
    config_manager = MagicMock()
    config_manager.get.return_value = cfg

    fake_module = {
        "module": "os",
        "instance_id": "srv-a",
        "probed_at": datetime.now(timezone.utc).isoformat(),
        "ttl_seconds": 86400,
        "sudo_used": False,
        "truncated": False,
        "partial": False,
        "observed": {"distro": "Ubuntu", "version": "24.04"},
        "declared": {},
        "raw_output": "",
    }
    memory_service = MagicMock()
    memory_service.get_all_modules.return_value = {"os": fake_module}

    app = MagicMock()
    app.config_manager = config_manager
    app.memory_service = memory_service
    app.instances = []
    monkeypatch.setattr(type(panel), "app", property(lambda self, _a=app: _a))

    chat_service = MagicMock()
    chat_service._max_history = 20

    body = panel._servonaut_build_request_body(
        session_messages=[
            MagicMock(role="user", content="what services are running?"),
        ],
        instance={"id": "srv-a", "name": "alpha", "provider": "aws"},
        chat_service=chat_service,
    )

    assert body["messages"][0]["role"] == "user"
    # Framed with the untrusted-data trust notice, then the CONTEXT block.
    assert body["messages"][0]["content"].startswith("[SERVER MEMORY")
    assert '<CONTEXT name="server_memory:srv-a"' in body["messages"][0]["content"]
    # The original user message comes second.
    assert body["messages"][1]["content"] == "what services are running?"
    # The original instance_ids context payload is preserved alongside.
    assert body["context"] == {"instance_ids": ["srv-a"]}


def test_request_body_skips_memory_when_toggle_off(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Honour ``config.chat_inject_server_memory = False`` — no <CONTEXT>
    block, no extra synthetic message, regardless of stored memory."""
    from types import SimpleNamespace
    from unittest.mock import MagicMock

    from servonaut.widgets.chat_panel import ChatPanel

    panel = ChatPanel.__new__(ChatPanel)
    panel._remote_conversation_id = None

    cfg = SimpleNamespace(
        ai_provider=MagicMock(),
        chat_inject_server_memory=False,  # opt-out
        chat_inject_server_memory_decision="denied",
        memory=SimpleNamespace(
            enabled=True,
            redaction_enabled=False,
            is_instance_disabled=lambda iid, iname: False,
        ),
    )
    config_manager = MagicMock()
    config_manager.get.return_value = cfg

    memory_service = MagicMock()
    memory_service.get_all_modules.return_value = {
        "os": {"observed": {"distro": "Ubuntu"}, "probed_at": "2025-01-01T00:00:00+00:00"},
    }

    app = MagicMock()
    app.config_manager = config_manager
    app.memory_service = memory_service
    app.instances = []
    monkeypatch.setattr(type(panel), "app", property(lambda self, _a=app: _a))

    chat_service = MagicMock()
    chat_service._max_history = 20

    body = panel._servonaut_build_request_body(
        session_messages=[MagicMock(role="user", content="hi")],
        instance={"id": "srv-a", "name": "alpha", "provider": "aws"},
        chat_service=chat_service,
    )

    # Only the original user message, no <CONTEXT> prefix.
    assert len(body["messages"]) == 1
    assert "CONTEXT" not in body["messages"][0]["content"]


def test_request_body_carries_no_memory_and_pushes_nothing_when_decision_unset():
    """When the consent decision is still "unset" as the body is built (the
    turn asked before it was sent and the user pressed Esc), the body
    carries no memory and building it opens no dialog: the question is
    asked, and waited for, before the turn is sent."""
    from datetime import datetime, timezone
    from types import SimpleNamespace
    from unittest.mock import MagicMock

    from servonaut.widgets.chat_panel import ChatPanel

    panel = ChatPanel.__new__(ChatPanel)
    panel._remote_conversation_id = None
    panel._consent_modal_open = False

    cfg = SimpleNamespace(
        ai_provider=MagicMock(),
        chat_inject_server_memory=False,
        chat_inject_server_memory_decision="unset",  # not asked yet
        memory=SimpleNamespace(
            enabled=True,
            redaction_enabled=False,
            is_instance_disabled=lambda iid, iname: False,
        ),
    )
    config_manager = MagicMock()
    config_manager.get.return_value = cfg

    fake_module = {
        "module": "os", "instance_id": "srv-a",
        "probed_at": datetime.now(timezone.utc).isoformat(),
        "ttl_seconds": 86400, "sudo_used": False, "truncated": False,
        "partial": False,
        "observed": {"distro": "Ubuntu"},
        "declared": {}, "raw_output": "",
    }
    memory_service = MagicMock()
    memory_service.get_all_modules.return_value = {"os": fake_module}

    push_screen_calls = []

    app = MagicMock()
    app.config_manager = config_manager
    app.memory_service = memory_service
    app.instances = []
    app.push_screen = MagicMock(
        side_effect=lambda screen, cb=None: push_screen_calls.append((screen, cb)),
    )
    # Save original class-level app descriptor so we can restore it after the
    # test. Not restoring it leaks a MagicMock-backed property onto ChatPanel's
    # class dict, which poisons later tests that check demo_mode truthiness
    # (the MagicMock is truthy even when demo_mode=False). Fix: always restore
    # via finally, using monkeypatch.setattr would also work but requires a
    # fixture argument.
    _orig_app_descriptor = type(panel).__dict__.get("app")
    type(panel).app = property(lambda self, _a=app: _a)  # type: ignore[assignment]

    chat_service = MagicMock()
    chat_service._max_history = 20

    try:
        body = panel._servonaut_build_request_body(
            session_messages=[MagicMock(role="user", content="status of srv-a?")],
            instance={"id": "srv-a", "name": "alpha", "provider": "aws"},
            chat_service=chat_service,
        )

        # No memory block injected on this turn.
        assert len(body["messages"]) == 1
        assert "CONTEXT" not in body["messages"][0]["content"]
        # No dialog from here: it would open above other dialogs mid-turn.
        assert push_screen_calls == []
    finally:
        # Restore the original descriptor so the class-level patch doesn't
        # bleed into subsequent tests (M-NEW-1 fixture isolation fix).
        if _orig_app_descriptor is not None:
            type(panel).app = _orig_app_descriptor  # type: ignore[assignment]
        else:
            try:
                delattr(type(panel), "app")
            except AttributeError:
                pass


def test_render_tool_result_row_schedules_follow_tail():
    """User reported the chat view stays at the top while tool calls
    render below the fold — they had to scroll manually. Each new
    tool-result row must schedule ``_follow_tail`` (which scrolls
    only when the user is already at the bottom)."""
    from unittest.mock import MagicMock
    from servonaut.widgets.chat_panel import ChatPanel

    panel = ChatPanel.__new__(ChatPanel)
    panel._session = None  # _maybe_persist_tool_message early-returns
    container = MagicMock()
    panel.query_one = MagicMock(return_value=container)
    panel.call_after_refresh = MagicMock()

    ChatPanel._render_tool_result_row(
        panel,
        {"tool_call_id": "tc_x", "status": "ok", "result_summary": "all good"},
    )

    container.mount.assert_called_once()
    panel.call_after_refresh.assert_called_once_with(panel._follow_tail)


def test_render_tool_skipped_row_schedules_follow_tail():
    from unittest.mock import MagicMock
    from servonaut.widgets.chat_panel import ChatPanel

    panel = ChatPanel.__new__(ChatPanel)
    panel._session = None
    container = MagicMock()
    panel.query_one = MagicMock(return_value=container)
    panel.call_after_refresh = MagicMock()

    ChatPanel._render_tool_skipped_row(panel, "cost_report", "unavailable")

    container.mount.assert_called_once()
    panel.call_after_refresh.assert_called_once_with(panel._follow_tail)


def test_update_thinking_status_schedules_follow_tail():
    """Token streaming flows through _update_thinking_status — every
    delta grows the thinking bubble, so each update must keep the
    viewport pinned to the bottom (when the user is already there)."""
    from unittest.mock import MagicMock
    from servonaut.widgets.chat_panel import ChatPanel

    panel = ChatPanel.__new__(ChatPanel)
    panel.query_one = MagicMock(return_value=MagicMock())
    panel.call_after_refresh = MagicMock()

    ChatPanel._update_thinking_status(panel, "streaming partial response")

    panel.call_after_refresh.assert_called_once_with(panel._follow_tail)


def test_follow_tail_scrolls_when_user_was_at_previous_bottom():
    """The bug fix: when the user was at the bottom BEFORE new content
    arrived, follow_tail must scroll. The earlier "compare to current
    max_scroll_y" check was wrong because new content has already
    extended max_scroll_y by the time the callback runs — a user who
    was at the bottom looks "scrolled up" by the new content height.
    """
    from unittest.mock import MagicMock
    from servonaut.widgets.chat_panel import ChatPanel

    panel = ChatPanel.__new__(ChatPanel)
    panel._last_max_scroll_y = 100  # bottom recorded last call
    container = MagicMock()
    container.max_scroll_y = 110  # new content extended this by 10
    container.scroll_y = 100       # user is still at the OLD bottom
    panel.query_one = MagicMock(return_value=container)

    ChatPanel._follow_tail(panel)

    container.scroll_end.assert_called_once_with(animate=False)
    # Heuristic remembers the new bottom for the next call.
    assert panel._last_max_scroll_y == 110


def test_follow_tail_skips_when_user_scrolled_up():
    """The user explicitly scrolled up to read earlier messages —
    don't yank them back. Pins the "scrolling up still works during
    a chat" contract the user explicitly asked for."""
    from unittest.mock import MagicMock
    from servonaut.widgets.chat_panel import ChatPanel

    panel = ChatPanel.__new__(ChatPanel)
    panel._last_max_scroll_y = 100
    container = MagicMock()
    container.max_scroll_y = 110
    container.scroll_y = 30  # user scrolled well up
    panel.query_one = MagicMock(return_value=container)

    ChatPanel._follow_tail(panel)

    container.scroll_end.assert_not_called()
    # Bottom marker still updates so once they scroll back down they
    # rejoin follow mode automatically.
    assert panel._last_max_scroll_y == 110


def test_follow_tail_first_call_initialises_with_zero():
    """No prior _last_max_scroll_y means we default to 0 and treat
    the user as 'at bottom' on the first call (initial render)."""
    from unittest.mock import MagicMock
    from servonaut.widgets.chat_panel import ChatPanel

    panel = ChatPanel.__new__(ChatPanel)
    # NOTE: _last_max_scroll_y intentionally not set.
    container = MagicMock()
    container.max_scroll_y = 50
    container.scroll_y = 0
    panel.query_one = MagicMock(return_value=container)

    ChatPanel._follow_tail(panel)

    container.scroll_end.assert_called_once_with(animate=False)


def test_follow_tail_tolerates_small_drift_from_previous_bottom():
    """1-2 row drift between the recorded previous bottom and the
    current scroll position still counts as 'at the bottom' — sub-
    pixel layout wiggle shouldn't break follow mode."""
    from unittest.mock import MagicMock
    from servonaut.widgets.chat_panel import ChatPanel

    panel = ChatPanel.__new__(ChatPanel)
    panel._last_max_scroll_y = 100
    container = MagicMock()
    container.max_scroll_y = 110
    container.scroll_y = 99  # 1 row of drift
    panel.query_one = MagicMock(return_value=container)

    ChatPanel._follow_tail(panel)

    container.scroll_end.assert_called_once_with(animate=False)


def test_tool_message_persisted_when_keep_toggle_on(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With ``config.chat_keep_tool_results = True`` the tool render
    helper must append a role=tool ChatMessage and save the session,
    so reloading the chat shows tool output (debug-friendly default)."""
    from unittest.mock import MagicMock
    from servonaut.widgets.chat_panel import ChatPanel

    panel = ChatPanel.__new__(ChatPanel)
    session = MagicMock()
    session.messages = []
    panel._session = session

    chat_service = MagicMock()
    chat_service.save_session = MagicMock()
    panel._get_chat_service = lambda: chat_service

    cfg = MagicMock()
    cfg.chat_keep_tool_results = True
    config_manager = MagicMock()
    config_manager.get.return_value = cfg
    app = MagicMock()
    app.config_manager = config_manager
    monkeypatch.setattr(type(panel), "app", property(lambda self, _a=app: _a))

    ChatPanel._maybe_persist_tool_message(panel, {"kind": "skipped", "tool": "x", "reason": "[bold]tool ran[/bold]"})

    assert len(session.messages) == 1
    appended = session.messages[0]
    assert appended.role == "tool"
    assert json.loads(appended.content) == {"kind": "skipped", "tool": "x", "reason": "[bold]tool ran[/bold]"}
    chat_service.save_session.assert_called_once_with(session)


def test_tool_message_dropped_when_keep_toggle_off(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With the toggle off, no message is appended and no save fires —
    the row only renders for the live turn and disappears on reload."""
    from unittest.mock import MagicMock
    from servonaut.widgets.chat_panel import ChatPanel

    panel = ChatPanel.__new__(ChatPanel)
    session = MagicMock()
    session.messages = []
    panel._session = session

    chat_service = MagicMock()
    panel._get_chat_service = lambda: chat_service

    cfg = MagicMock()
    cfg.chat_keep_tool_results = False
    config_manager = MagicMock()
    config_manager.get.return_value = cfg
    app = MagicMock()
    app.config_manager = config_manager
    monkeypatch.setattr(type(panel), "app", property(lambda self, _a=app: _a))

    ChatPanel._maybe_persist_tool_message(panel, {"kind": "skipped"})

    assert session.messages == []
    chat_service.save_session.assert_not_called()


def test_scroll_to_bottom_rearms_follow_tail():
    """When the user explicitly acts (sends a message, opens a
    session), the unconditional ``_scroll_to_bottom`` runs.  After
    that the next ``_follow_tail`` must start in follow mode — i.e.
    we must update ``_last_max_scroll_y`` to the new bottom so a
    subsequent stream is followed even though scroll_y hasn't yet
    reached the new max."""
    from unittest.mock import MagicMock
    from servonaut.widgets.chat_panel import ChatPanel

    panel = ChatPanel.__new__(ChatPanel)
    container = MagicMock()
    container.max_scroll_y = 200
    panel.query_one = MagicMock(return_value=container)

    ChatPanel._scroll_to_bottom(panel)

    container.scroll_end.assert_called_once_with(animate=False)
    assert panel._last_max_scroll_y == 200


def test_new_chat_clears_remote_conversation_id():
    """Hitting "New chat" must drop the previous server-side
    conversation pointer so the next turn opens a fresh
    /account/ai/conversations row instead of appending to the prior
    thread (which makes "New chat" look local-only)."""
    from unittest.mock import MagicMock
    from servonaut.widgets.chat_panel import ChatPanel

    panel = ChatPanel.__new__(ChatPanel)
    panel._remote_conversation_id = "conv-old"
    panel._total_tokens = 99
    panel._total_cost = 1.23

    new_session = MagicMock()
    chat_service = MagicMock()
    chat_service.create_session.return_value = new_session
    panel._get_chat_service = lambda: chat_service

    # Stub out the UI side-effects ChatPanel._new_chat triggers.
    panel._refresh_messages = MagicMock()
    panel._update_stats = MagicMock()
    panel._do_focus_input = MagicMock()
    panel.query_one = MagicMock(return_value=MagicMock())

    ChatPanel._new_chat(panel)

    assert panel._session is new_session
    assert panel._remote_conversation_id is None
    assert panel._total_tokens == 0
    assert panel._total_cost == 0.0


def test_is_stale_conversation_404_detects_not_found_error():
    """The 404-retry guard must accept both NotFoundError and a generic
    APIError carrying status=404 — the SSE consumer's exact exception
    type depends on which layer raised it."""
    from servonaut.services.api_client import APIError, NotFoundError
    from servonaut.widgets.chat_panel import ChatPanel

    nfe = NotFoundError(
        code="not_found", message="conversation_id not found", status=404,
    )
    api_404 = APIError(code="not_found", message="not found", status=404)
    api_500 = APIError(code="server_error", message="boom", status=500)
    other = RuntimeError("bridge crashed")

    assert ChatPanel._is_stale_conversation_404(nfe) is True
    assert ChatPanel._is_stale_conversation_404(api_404) is True
    assert ChatPanel._is_stale_conversation_404(api_500) is False
    assert ChatPanel._is_stale_conversation_404(other) is False


# ---------------------------------------------------------------------------
# C4 — chat panel synthesises a tool_result on bridge exception
# ---------------------------------------------------------------------------


def test_chat_panel_synthesises_error_tool_result_on_bridge_exception(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """C4 — when ``handle_tool_call`` raises, the chat panel posts a
    synthetic ``status="error"`` result back so the server's turn closes.

    Without this, a single unhandled bridge exception hangs the chat
    forever — the server keeps the turn open until the tool-result POST
    arrives.
    """
    import asyncio
    from unittest.mock import AsyncMock, MagicMock

    from servonaut.widgets.chat_panel import ChatPanel

    panel = ChatPanel.__new__(ChatPanel)
    panel._stale_cache = {}
    panel._upstream_failures = []
    panel._session_provider_override = None
    panel._last_fallback_used = False
    panel._last_soft_capped = False
    panel._last_hard_capped = False
    panel._remote_conversation_id = "conv-c4"
    panel._pinned_error_active = False
    panel._first_run_modal_shown = False
    panel._empty_state_modal_shown = False
    panel._thinking = False
    panel._total_tokens = 0
    panel._total_cost = 0.0
    panel._model = ""
    panel._session = None
    panel._turn_tool_calls = 0

    bridge = MagicMock()
    bridge.handle_tool_call = AsyncMock(
        side_effect=RuntimeError("bridge crashed"),
    )
    bridge.post_tool_result = AsyncMock(return_value=None)

    app = MagicMock()
    app.ai_tool_bridge = bridge
    monkeypatch.setattr(type(panel), "app", property(lambda self, _a=app: _a))

    asyncio.run(
        panel._handle_streamed_tool_call(
            {
                "tool_call_id": "tc_c4",
                "tool": "run_command",
                "args": {"command": "uptime"},
                "guard_level": "standard",
            }
        )
    )

    # Synthetic error tool_result was posted back so the server can close
    # its turn. Without C4 the server hangs.
    bridge.post_tool_result.assert_awaited_once()
    posted = bridge.post_tool_result.call_args.args[0]
    assert posted.tool_call_id == "tc_c4"
    assert posted.status == "error"
    assert posted.error and "bridge crashed" in posted.error


# ---------------------------------------------------------------------------
# 13. Local-tool dispatch — readonly tools that don't need the relay.
# ---------------------------------------------------------------------------


def test_list_instances_dispatches_to_servonaut_tools():
    """The bridge should call ServonautTools.list_instances directly,
    NOT the relay, and wrap the output as status=ok."""
    fake_tools = MagicMock()
    fake_tools.list_instances = AsyncMock(return_value="i-abc | i-def | i-ghi")
    bridge, _, relay, _, _ = _make_bridge(servonaut_tools=fake_tools)

    # NOTE: the _call() helper falls back to a default arg dict on a
    # falsy ``args``, so we pass an explicit region (which list_instances
    # accepts) to verify forwarding behaviour without that quirk.
    call = _call(
        tool="list_instances",
        guard_level="readonly",
        args={"region": "us-east-1"},
    )
    result = run(bridge.handle_tool_call(call))

    relay.execute.assert_not_awaited()
    fake_tools.list_instances.assert_awaited_once_with(region="us-east-1")
    assert result.status == "ok"
    assert "i-abc" in (result.result or "")
    # bytes is the UTF-8 length of the result string.
    assert result.bytes == len(("i-abc | i-def | i-ghi").encode("utf-8"))


def test_describe_instance_maps_to_get_server_info():
    """describe_instance is mapped onto ServonautTools.get_server_info,
    which already covers the same intent with richer output."""
    fake_tools = MagicMock()
    fake_tools.get_server_info = AsyncMock(return_value="instance: i-abc, type: t3.micro")
    bridge, _, relay, _, _ = _make_bridge(servonaut_tools=fake_tools)

    call = _call(
        tool="describe_instance",
        guard_level="readonly",
        args={"instance_id": "i-abc"},
    )
    result = run(bridge.handle_tool_call(call))

    relay.execute.assert_not_awaited()
    fake_tools.get_server_info.assert_awaited_once_with(instance_id="i-abc")
    assert result.status == "ok"
    assert "i-abc" in (result.result or "")


def test_local_tool_with_no_servonaut_tools_returns_clear_error():
    """When the bridge isn't wired to ServonautTools, dispatching a local
    tool MUST return a structured error so the model knows to recover —
    not a relay timeout / crash."""
    bridge, _, relay, _, _ = _make_bridge(servonaut_tools=None)
    call = _call(tool="list_instances", guard_level="readonly", args={})
    result = run(bridge.handle_tool_call(call))

    relay.execute.assert_not_awaited()
    assert result.status == "error"
    assert "ServonautTools" in (result.error or "")


def test_local_tool_unknown_argument_is_dropped_not_fatal():
    """If the model sends an argument name the local handler can't accept
    (hallucinated, or from a newer server-side catalog), the call still
    runs on its supported arguments — with a note naming what was ignored
    — instead of dead-ending as a bad_args error."""
    fake_tools = MagicMock()
    # Handler doesn't accept ``foo`` — simulates a model that hallucinated
    # an argument name.
    async def _handler(instance_id):
        return f"ok {instance_id}"
    fake_tools.get_server_info = _handler
    bridge, _, relay, _, _ = _make_bridge(servonaut_tools=fake_tools)

    call = _call(
        tool="describe_instance",
        guard_level="readonly",
        args={"instance_id": "i-abc", "foo": "bar"},
    )
    result = run(bridge.handle_tool_call(call))

    relay.execute.assert_not_awaited()
    assert result.status == "ok"
    assert "ok i-abc" in result.result
    assert "foo" in result.result  # the note names the ignored argument


def test_local_tool_missing_required_argument_is_still_refused():
    """Dropping unknown names must not mask a genuinely malformed call."""
    fake_tools = MagicMock()
    async def _handler(instance_id):
        return f"ok {instance_id}"
    fake_tools.get_server_info = _handler
    bridge, _, relay, _, _ = _make_bridge(servonaut_tools=fake_tools)

    call = _call(
        tool="describe_instance",
        guard_level="readonly",
        args={"foo": "bar"},
    )
    result = run(bridge.handle_tool_call(call))

    relay.execute.assert_not_awaited()
    assert result.status == "error"
    assert "invalid arguments for describe_instance: missing required argument instance_id" in (
        result.error or ""
    )


def test_ip_ban_status_summarises_configured_ban_surfaces():
    """The minimal ip_ban_status handler returns a structured summary
    of every IPBanConfig and its currently-banned IPs."""
    cfg = MagicMock()
    cfg.name = "prod-waf"
    cfg.method = "waf"
    fake_ipban = MagicMock()
    fake_ipban.get_configs = MagicMock(return_value=[cfg])
    fake_ipban.list_banned = AsyncMock(return_value=["1.2.3.4", "5.6.7.8"])

    bridge, _, relay, _, _ = _make_bridge(ip_ban_service=fake_ipban)
    call = _call(tool="ip_ban_status", guard_level="readonly", args={})
    result = run(bridge.handle_tool_call(call))

    relay.execute.assert_not_awaited()
    fake_ipban.get_configs.assert_called_once()
    fake_ipban.list_banned.assert_awaited_once_with("prod-waf")
    assert result.status == "ok"
    assert "prod-waf" in (result.result or "")
    assert "1.2.3.4" in (result.result or "")


def test_ip_ban_status_with_no_configs_returns_ok_empty_summary():
    fake_ipban = MagicMock()
    fake_ipban.get_configs = MagicMock(return_value=[])

    bridge, _, _, _, _ = _make_bridge(ip_ban_service=fake_ipban)
    call = _call(tool="ip_ban_status", guard_level="readonly", args={})
    result = run(bridge.handle_tool_call(call))

    assert result.status == "ok"
    assert "No IP ban" in (result.result or "")


def test_ip_ban_status_with_no_service_returns_clear_error():
    bridge, _, _, _, _ = _make_bridge(ip_ban_service=None)
    call = _call(tool="ip_ban_status", guard_level="readonly", args={})
    result = run(bridge.handle_tool_call(call))

    assert result.status == "error"
    assert "IP ban service" in (result.error or "")


# ---------------------------------------------------------------------------
# 14. post_tool_result swallows expected 404 on skipped results.
# ---------------------------------------------------------------------------


def test_post_tool_result_swallows_404_on_skipped_result():
    """When the CLI couldn't dispatch a tool (unmapped name), the server
    may have already moved the row to STATUS_ERROR — recordResult then
    returns 404. That's not a real bug; swallow it on skipped results.
    """
    from servonaut.services.api_client import ValidationFailedError

    api = MagicMock()
    api.post = AsyncMock(side_effect=ValidationFailedError(
        code="validation_failed",
        message="No pending tool call X for user Y",
        status=404,
    ))

    relay = MagicMock()
    audit = MagicMock()
    audit.log = MagicMock()
    confirm_mock = AsyncMock(return_value=True)
    auth = MagicMock(); auth.has_dangerous_ai_tools = True

    bridge = AIToolBridge(
        api_client=api,
        relay_executors=relay,
        mcp_audit=audit,
        confirm_callback=confirm_mock,
        auth_service=auth,
    )

    skipped = ToolResult(
        tool_call_id="tc_skip",
        conversation_id="conv-1",
        status="error",
        result="cost_report not available",
        error="cost_report not available",
        bytes=24,
        skipped=True,
    )

    # Should NOT raise.
    run(bridge.post_tool_result(skipped))
    api.post.assert_awaited_once()


def test_post_tool_result_propagates_404_on_non_skipped_result():
    """A 404 on a NORMAL (non-skipped) result still surfaces — that
    would be a genuine integration bug worth raising."""
    from servonaut.services.api_client import ValidationFailedError

    api = MagicMock()
    api.post = AsyncMock(side_effect=ValidationFailedError(
        code="validation_failed",
        message="No pending tool call X",
        status=404,
    ))

    relay = MagicMock()
    audit = MagicMock(); audit.log = MagicMock()
    confirm_mock = AsyncMock(return_value=True)
    auth = MagicMock(); auth.has_dangerous_ai_tools = True

    bridge = AIToolBridge(
        api_client=api,
        relay_executors=relay,
        mcp_audit=audit,
        confirm_callback=confirm_mock,
        auth_service=auth,
    )

    normal = ToolResult(
        tool_call_id="tc_normal",
        conversation_id="conv-1",
        status="ok",
        result="ran",
        error=None,
        bytes=3,
        skipped=False,
    )

    with pytest.raises(ValidationFailedError):
        run(bridge.post_tool_result(normal))


def test_post_tool_result_propagates_5xx_on_skipped_result():
    """Skipped results only swallow 404, not server outages — the user
    deserves to know if the API is down."""
    from servonaut.services.api_client import APIError

    api = MagicMock()
    api.post = AsyncMock(side_effect=APIError(
        code="server_error",
        message="upstream",
        status=502,
    ))

    relay = MagicMock()
    audit = MagicMock(); audit.log = MagicMock()
    confirm_mock = AsyncMock(return_value=True)
    auth = MagicMock(); auth.has_dangerous_ai_tools = True

    bridge = AIToolBridge(
        api_client=api,
        relay_executors=relay,
        mcp_audit=audit,
        confirm_callback=confirm_mock,
        auth_service=auth,
    )

    skipped = ToolResult(
        tool_call_id="tc_skip",
        conversation_id="conv-1",
        status="error",
        result="x",
        error="x",
        bytes=1,
        skipped=True,
    )

    with pytest.raises(APIError):
        run(bridge.post_tool_result(skipped))


# ---------------------------------------------------------------------------
# 15. Unmapped/unavailable tools set skipped=True so the chat panel can
#     render the soft-skip row.
# ---------------------------------------------------------------------------


def test_unavailable_tool_result_carries_skipped_flag():
    bridge, _, _, _, _ = _make_bridge()
    call = _call(tool="cost_report", guard_level="readonly")
    result = run(bridge.handle_tool_call(call))

    assert result.status == "error"
    assert result.skipped is True


def test_local_tool_with_no_servonaut_tools_is_skipped():
    bridge, _, _, _, _ = _make_bridge(servonaut_tools=None)
    call = _call(tool="list_instances", guard_level="readonly", args={"region": "us-east-1"})
    result = run(bridge.handle_tool_call(call))

    assert result.status == "error"
    assert result.skipped is True


def test_relay_tool_error_is_NOT_skipped():
    """A relay tool that errored isn't a 'we couldn't dispatch' case —
    it dispatched and the server-side path failed. Don't mark skipped."""
    bridge, _, _, _, _ = _make_bridge(
        relay_raises=RuntimeError("connection refused"),
    )
    call = _call(tool="run_command", guard_level="standard")
    result = run(bridge.handle_tool_call(call))

    assert result.status == "error"
    assert result.skipped is False


# ---------------------------------------------------------------------------
# Tool-result compaction (server caps POST body at 12 MB; we compact to
# control next-turn AI cost AND to keep FrankenPHP worker memory bounded)
# ---------------------------------------------------------------------------


def test_compact_passes_through_small_content_unchanged():
    body = "small body that is well under any threshold"
    out, stats = _compact_for_post(body, "tc_x")

    assert out == body
    assert stats["original_bytes"] == stats["final_bytes"] == len(body.encode())
    assert stats["runs_collapsed"] == 0
    assert stats["truncated"] is False
    assert stats["tool"] == "tc_x"


def test_stage1_collapses_runs_of_identical_lines():
    text = "a\nb\nb\nb\nc"
    compacted, runs = _stage1_collapse_runs(text)

    assert compacted == "a\n[3× repeated] b\nc"
    assert runs == 1


def test_stage1_preserves_non_run_lines_and_order():
    text = "alpha\nbeta\ngamma\ndelta"
    compacted, runs = _stage1_collapse_runs(text)

    assert compacted == text
    assert runs == 0


def test_stage1_preserves_trailing_newline():
    text = "x\nx\nx\n"
    compacted, runs = _stage1_collapse_runs(text)

    # The trailing empty string after split keeps the final '\n' in the join.
    assert compacted == "[3× repeated] x\n"
    assert runs == 1


def test_stage1_handles_no_newline_content():
    text = "single line with no newlines"
    compacted, runs = _stage1_collapse_runs(text)

    assert compacted == text
    assert runs == 0


def test_compact_stage1_only_when_repetitive():
    """Repetitive >1MB content should collapse via stage 1 alone — no
    truncation marker, full information preserved (count + sample)."""
    line = "2026-05-04 22:18:00 GET /healthz 200"
    body = (line + "\n") * 50_000  # ~1.85 MB
    assert len(body.encode()) > _COMPACTION_THRESHOLD_BYTES

    out, stats = _compact_for_post(body, "tc_repetitive")

    assert "× repeated]" in out
    assert "[truncated:" not in out
    assert stats["truncated"] is False
    assert stats["runs_collapsed"] == 1
    assert stats["final_bytes"] < stats["original_bytes"] // 100


def test_compact_stage2_fires_for_unique_oversized_content():
    """Pathologically large unique content (>8MB after stage 1) must
    trigger head+tail truncation. The marker must be present and the
    final body must fit the head+tail budget."""
    pad = "x" * 200
    unique = "\n".join(f"line {i:08d} {pad}" for i in range(100_000))
    assert len(unique.encode()) > _POST_THRESHOLD_BYTES

    out, stats = _compact_for_post(unique, "tc_pathological")

    assert "[truncated:" in out
    assert stats["truncated"] is True
    # Result fits the head+tail budget plus a small marker overhead.
    assert stats["final_bytes"] <= _HEAD_BYTES + _TAIL_BYTES + 1024
    # First and last lines are still present so the model can see both
    # the start and end of the log.
    assert "line 00000000" in out
    assert "line 00099999" in out


def test_compact_stage2_byte_slice_fallback_for_no_newline_content():
    """A multi-MB blob with no newlines (single-line / binary tail of a
    log) falls back to UTF-8 byte slicing."""
    blob = "x" * (10 * 1024 * 1024)
    assert "\n" not in blob

    out, stats = _compact_for_post(blob, "tc_blob")

    assert "[truncated:" in out
    assert stats["truncated"] is True
    assert len(out.encode()) <= _HEAD_BYTES + _TAIL_BYTES + 1024


def test_stage2_head_tail_marker_includes_omitted_counts():
    text = "\n".join(f"line{i}" for i in range(1000))

    out = _stage2_head_tail(text, head_bytes=20, tail_bytes=20)

    assert "[truncated:" in out
    # Should keep the first and last lines (line0 and line999).
    assert out.startswith("line0\n") or out.startswith("line0")
    assert out.endswith("line999")
    # The marker line is on its own.
    assert "lines omitted by Servonaut CLI" in out


def test_post_tool_result_uses_post_compaction_byte_count():
    """``bytes`` in the POST body must be the post-compaction count, not
    the pre-compaction count. Ops sees the original via the INFO log."""
    bridge, api, _, _, _ = _make_bridge()
    line = "GET /healthz 200\n"
    big = line * 80_000  # ~1.36 MB of identical lines → stage 1 collapses
    result = ToolResult(
        tool_call_id="tc_compaction",
        conversation_id="conv-c",
        status="ok",
        result=big,
        bytes=len(big.encode()),  # caller's pre-compaction count
    )

    run(bridge.post_tool_result(result))

    api.post.assert_awaited_once()
    body = api.post.call_args.kwargs["json"]
    # The shipped result is much smaller than the original.
    assert "× repeated]" in body["result"]
    assert body["bytes"] < len(big.encode()) // 10
    # And ``bytes`` matches the actual UTF-8 length of the shipped result.
    assert body["bytes"] == len(body["result"].encode())


def test_post_tool_result_does_not_compact_small_content():
    """Below the 1 MB threshold, the body must round-trip unchanged so
    we don't pay for compaction work and so debugging stays simple."""
    bridge, api, _, _, _ = _make_bridge()
    payload = "small ok payload"
    result = ToolResult(
        tool_call_id="tc_small",
        conversation_id="conv-c",
        status="ok",
        result=payload,
        bytes=len(payload.encode()),
    )

    run(bridge.post_tool_result(result))

    body = api.post.call_args.kwargs["json"]
    assert body["result"] == payload
    assert body["bytes"] == len(payload.encode())


# ---------------------------------------------------------------------------
# Agentic-loop circuit breaker (repeated identical calls).
# ---------------------------------------------------------------------------


def test_repeated_identical_calls_trip_circuit_breaker():
    """The 6th identical (tool, args) call in one conversation is refused.

    Field regression: a hosted-AI agentic loop alternated the same two
    readonly calls ~1/second until the server's 50-call cap tripped,
    burning user quota. The client floor stops the burn at the limit.
    """
    bridge, _, _, audit, _ = _make_bridge(confirm_returns=True)

    for i in range(5):
        result = run(bridge.handle_tool_call(_call(tcid=f"tc_{i}")))
        assert result.status != "denied", f"call {i + 1} should execute"

    result = run(bridge.handle_tool_call(_call(tcid="tc_6")))
    assert result.status == "denied"
    assert "identical call #6" in result.result
    reasons = [c.kwargs.get("reason") or c.args[4] for c in audit.log.call_args_list]
    assert "repeated_call_circuit_breaker" in reasons


def test_different_args_do_not_trip_circuit_breaker():
    """Varying arguments never trips the breaker — only true repeats do."""
    bridge, _, _, _, _ = _make_bridge(confirm_returns=True)

    for i in range(8):
        call = _call(tcid=f"tc_{i}", args={"command": f"uptime {i}", "instance_id": "i-abc"})
        result = run(bridge.handle_tool_call(call))
        assert result.status != "denied"


def test_circuit_breaker_counts_per_conversation():
    """A new conversation starts with a fresh count for the same call."""
    bridge, _, _, _, _ = _make_bridge(confirm_returns=True)

    for i in range(5):
        run(bridge.handle_tool_call(_call(tcid=f"a_{i}", conv="conv-a")))

    result = run(bridge.handle_tool_call(_call(tcid="b_0", conv="conv-b")))
    assert result.status != "denied"


def test_circuit_breaker_arg_order_is_canonical():
    """Key-order variations of the same args count as the same call."""
    bridge, _, _, _, _ = _make_bridge(confirm_returns=True)

    for i in range(5):
        args = (
            {"command": "uptime", "instance_id": "i-abc"}
            if i % 2 == 0
            else {"instance_id": "i-abc", "command": "uptime"}
        )
        run(bridge.handle_tool_call(_call(tcid=f"tc_{i}", args=args)))

    result = run(
        bridge.handle_tool_call(
            _call(tcid="tc_6", args={"instance_id": "i-abc", "command": "uptime"})
        )
    )
    assert result.status == "denied"


@pytest.mark.parametrize("audit_source", ["ai_chat", "proactive"])
def test_circuit_breaker_ignores_calls_without_a_conversation(audit_source):
    """Hosted agent calls and monitoring probes repeat the same check for as
    long as the session lasts; none of them is a looping model turn."""
    bridge, _, relay, _, _ = _make_bridge(confirm_returns=True)
    bridge._audit_source = audit_source

    for i in range(12):
        result = run(bridge.handle_tool_call(_call(tcid=f"tc_{i}", conv="")))
        assert result.status == "ok", f"call {i + 1} should execute"
    assert relay.execute.await_count == 12


def test_local_tool_resolves_demo_instance_ids_before_dispatch():
    """Demo mode shows fake ids; a local tool must receive the real one,
    exactly as the relay path already does for ``target``."""
    fake_tools = MagicMock()
    fake_tools.get_server_info = AsyncMock(return_value="instance: custom-real")
    bridge, _, relay, _, _ = _make_bridge(servonaut_tools=fake_tools)
    bridge.instance_id_resolver = lambda value: {"custom-fake": "custom-real"}.get(value, value)

    call = _call(
        tool="describe_instance",
        guard_level="readonly",
        args={"instance_id": "custom-fake"},
    )
    result = run(bridge.handle_tool_call(call))

    relay.execute.assert_not_awaited()
    fake_tools.get_server_info.assert_awaited_once_with(instance_id="custom-real")
    assert result.status == "ok"
    # The call object itself keeps what the model sent.
    assert call.args["instance_id"] == "custom-fake"


def test_a_team_rule_rejection_is_audited_as_team_rule():
    from servonaut.services.team_rules import REFUSAL_PREFIX

    message = (
        f"{REFUSAL_PREFIX}Ops's shared servers your agents run at the standard level "
        "(set by the team), and 'systemctl restart nginx' is not an allowed command there."
    )
    bridge, _, _, audit, _ = _make_bridge(relay_response=CommandResponse(
        request_id="tc_001", status="rejected", error_message=message,
    ))
    result = run(bridge.handle_tool_call(_call(args={
        "command": "systemctl restart nginx", "instance_id": "ops/server-1",
    })))

    assert result.status == "error"
    assert result.result == message
    assert audit.log.call_args.args[4] == "team_rule"


def test_relayed_ai_tool_calls_are_marked_as_an_agents():
    # A team's rules apply to agents on its shared servers; the relay
    # tells an AI tool call from a command a person sent by this flag.
    bridge, *_ = _make_bridge()
    request = bridge._build_command_request(_call(), CommandType.RUN_COMMAND)
    assert request.from_agent is True
