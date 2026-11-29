"""Chat tool adapter — bridges the built-in TUI LLM chat to ``ServonautTools``.

All tool implementations live on :class:`servonaut.mcp.tools.ServonautTools`.
This module is a thin dispatcher that:

* surfaces a filtered set of tool schemas to the LLM (``chat_exposed=True``
  in :mod:`servonaut.mcp.tool_schemas`);
* enforces the ``CommandGuard`` once per call before delegating;
* asks the user before any tool that is not read-only, the way the
  Servonaut AI chat does (same classification, same dialogs): ``standard``
  tools take a yes/no, ``dangerous`` ones a typed confirmation. With no way
  to ask, or no answer, the tool does not run;
* trims overly long tool output so the LLM doesn't waste tokens on multi-MB
  command dumps.

There is deliberately no per-tool handler method here anymore. If a tool
needs new behaviour specific to the chat (pre-formatting, summarisation),
add a thin wrapper here — but treat ``ServonautTools`` as the truth.
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple, Union

from servonaut.config.schema import MCPConfig
from servonaut.mcp.guards import CommandGuard
from servonaut.mcp.tool_schemas import chat_tool_list, chat_tool_names
from servonaut.services.memory.ai_origin import servonaut_ai_call

logger = logging.getLogger(__name__)

# Chat-specific caps. MCP's own max_output_lines default is 500; the chat
# trims further because LLM tokens are expensive and a 500-line dump is
# almost always noise.
MAX_OUTPUT_LINES = 150
MAX_OUTPUT_CHARS = 20_000


_VALID_GUARD_LEVELS = ("readonly", "standard", "dangerous")

# Exposed so tests and other callers can enumerate the chat tool surface
# without poking at tool_schemas directly.
CHAT_TOOLS: List[Dict[str, Any]] = chat_tool_list()


#: Audit source of the tool calls this chat runs (as the Servonaut AI chat's).
AUDIT_SOURCE = "ai_chat"

#: What the model is told when a tool was not run because nobody approved it.
#: Plain and final, so the loop moves on instead of asking again.
DECLINED_TEXT = (
    "Not run: the user declined {tool}. Do not call it again unless the user "
    "asks for it; continue without it."
)
NOT_ASKED_TEXT = (
    "Not run: {tool} changes state and needs the user's approval, but the user "
    "could not be asked ({why}). Do not call it again; continue without it."
)

#: Asks the user about one tool call (a ``ToolCall``). ``True`` runs it;
#: :data:`ALLOW_ALL_FOR_CHAT` runs it and the user allowed every later
#: ``standard`` call of this chat; :data:`APPROVED_FOR_CHAT` runs it under that
#: earlier approval, without asking. Anything else does not run it.
ConfirmTool = Callable[[Any], Awaitable[Any]]

#: The answer of a prompt whose "Allow all for this chat" was chosen.
ALLOW_ALL_FOR_CHAT = "allow_all_for_chat"
#: The answer for a call an earlier "Allow all for this chat" covers.
APPROVED_FOR_CHAT = "approved_for_chat"

_TIER_RANK = {"readonly": 0, "standard": 1, "dangerous": 2}


#: Tools that only read and are not in the Servonaut AI chat's tool table. Named
#: one by one: a tool that is neither here nor in that table asks first.
_LOCAL_READ_TOOLS = frozenset({
    "aws_list_amis",
    "aws_list_instance_types",
    "aws_list_key_pairs",
    "aws_list_regions",
    "aws_list_security_groups",
    "aws_list_subnets",
    "check_status",
    "get_server_info",
    "s3_list_buckets",
    "s3_list_objects",
    "whoami",
})


def confirmation_tier(tool_name: str) -> str:
    """How much approval *tool_name* needs: ``readonly`` (none), ``standard``, ``dangerous``.

    The Servonaut AI chat's classification: its tool table, raised to
    ``dangerous`` by the known-destructive name patterns. A tool missing from
    the table counts as ``standard``, so it is never run unprompted, unless
    it is one of :data:`_LOCAL_READ_TOOLS`.
    """
    from servonaut.services.ai_tool_bridge import AIToolBridge, _escalate_guard
    from servonaut.services.dangerous_tool_floor import is_dangerous_floor

    tier = "readonly" if tool_name in _LOCAL_READ_TOOLS else AIToolBridge.guard_for(tool_name)
    if is_dangerous_floor(tool_name):
        tier = _escalate_guard(tier, "dangerous")
    return tier


def argument_tier(tool_name: str, arguments: Dict[str, Any], tier: str) -> str:
    """*tier* raised for arguments that turn a reading tool into a writing one.

    ``aws_call`` writes when ``mutate`` is truthy (the tool's own test) or the
    operation is not a read: that is ``dangerous`` (typed confirmation, never
    covered by "Allow all for this chat" or ``chat_tool_auto_approve=standard``),
    as the MCP guard puts its write path (``aws_call_mutate``) in the dangerous
    tier. ``api_request`` with any method but GET, and ``mcp_tool_call``
    (any hosted tool), are ``dangerous`` too, should they ever be offered to
    the chat.
    """
    from servonaut.mcp.tools import _AWS_READ_PREFIXES
    from servonaut.services.ai_tool_bridge import _escalate_guard

    raised = tier
    if tool_name == "aws_call":
        operation = str(arguments.get("operation") or "").strip()
        if bool(arguments.get("mutate")) or not operation.startswith(_AWS_READ_PREFIXES):
            raised = "dangerous"
    elif tool_name == "api_request":
        if str(arguments.get("method") or "GET").strip().upper() != "GET":
            raised = "dangerous"
    elif tool_name == "mcp_tool_call":
        raised = "dangerous"
    return _escalate_guard(tier, raised)


def _truncate_for_chat(output: str) -> str:
    """Trim tool output to fit LLM context without losing the important parts."""
    if not output:
        return output
    lines = output.splitlines()
    if len(lines) > MAX_OUTPUT_LINES:
        output = "\n".join(lines[:MAX_OUTPUT_LINES]) + (
            f"\n... (truncated, {len(lines)} total lines)"
        )
    if len(output) > MAX_OUTPUT_CHARS:
        output = output[:MAX_OUTPUT_CHARS] + "\n... (truncated at character limit)"
    return output


class ChatToolExecutor:
    """Dispatches chat-exposed tool calls to a shared :class:`ServonautTools`.

    The ``guard_level`` here governs the chat's own safety posture; it is
    independent of the MCP server's guard level. The chat can be set to
    ``readonly`` even while the MCP server is ``dangerous`` — callers pick
    the level appropriate to each trust boundary.

    ``guard_level`` is a fixed label or a zero-argument callable read on
    every call, so a level lowered in Settings applies to the next tool
    call without a restart (see :meth:`from_config`). An invalid label
    falls back to ``readonly``, the safest level.
    """

    def __init__(
        self,
        tools=None,
        guard_level: Union[str, Callable[[], str]] = "standard",
        auto_approve: Union[str, Callable[[], str]] = "readonly",
        # Legacy kwargs kept for backwards compatibility with call sites that
        # haven't been migrated to pass a ServonautTools directly. If ``tools``
        # isn't given, we build one from the individual services.
        config_manager: Any = None,
        aws_service: Any = None,
        cache_service: Any = None,
        ssh_service: Any = None,
        connection_service: Any = None,
        custom_server_service: Any = None,
        ovh_service: Any = None,
        bw_ssh_config_service: Any = None,
    ) -> None:
        if tools is None:
            tools = self._build_tools(
                config_manager=config_manager,
                aws_service=aws_service,
                cache_service=cache_service,
                ssh_service=ssh_service,
                connection_service=connection_service,
                custom_server_service=custom_server_service,
                ovh_service=ovh_service,
                bw_ssh_config_service=bw_ssh_config_service,
            )
        self._tools = tools
        self._guard_level_source = guard_level
        self._auto_approve_source = auto_approve
        self._warned_auto_approve: Any = None
        self._guard: Optional[CommandGuard] = None
        self._guard_key: Optional[Tuple[Any, ...]] = None
        self._warned_level: Any = None
        self._allowed_names = chat_tool_names()

    @classmethod
    def from_config(cls, tools, config_manager: Any) -> "ChatToolExecutor":
        """Executor that follows ``chat_tool_guard_level`` live from config."""
        return cls(
            tools=tools,
            guard_level=lambda: config_manager.get().chat_tool_guard_level,
            auto_approve=lambda: getattr(config_manager.get(), "chat_tool_auto_approve", "readonly"),
        )

    @property
    def guard_level(self) -> str:
        """Current guard level (``readonly`` / ``standard`` / ``dangerous``)."""
        source = self._guard_level_source
        raw = source() if callable(source) else source
        level = str(raw or "").strip().lower()
        if level in _VALID_GUARD_LEVELS:
            return level
        if raw != self._warned_level:
            logger.warning("Invalid chat tool guard level %r — using 'readonly'", raw)
            self._warned_level = raw
        return "readonly"

    @property
    def auto_approve_level(self) -> str:
        """The highest tier that runs without asking (``chat_tool_auto_approve``).

        Read on every call; an invalid value counts as ``readonly`` (ask
        for everything that changes state), like ``relay.ai_tool_auto_approve``.
        """
        source = self._auto_approve_source
        try:
            raw = source() if callable(source) else source
        except Exception:  # noqa: BLE001 — unsure means "ask"
            raw = None
        level = str(raw or "").strip().lower()
        if level in _VALID_GUARD_LEVELS:
            return level
        if raw != self._warned_auto_approve:
            logger.warning("Invalid chat_tool_auto_approve %r — treating as 'readonly'", raw)
            self._warned_auto_approve = raw
        return "readonly"

    def _current_guard(self) -> CommandGuard:
        """CommandGuard for the current level and MCP lists (rebuilt on change)."""
        level = self.guard_level
        mcp_config = self._tools.config_manager.get().mcp
        key = (
            level,
            tuple(mcp_config.command_blocklist),
            tuple(mcp_config.command_allowlist),
        )
        if self._guard is None or key != self._guard_key:
            self._guard = CommandGuard(MCPConfig(
                guard_level=level,
                command_blocklist=mcp_config.command_blocklist,
                command_allowlist=mcp_config.command_allowlist,
            ))
            self._guard_key = key
        return self._guard

    def get_tool_definitions(self) -> List[Dict[str, Any]]:
        """Tool definitions the LLM is allowed to see at the current guard level."""
        guard = self._current_guard()
        out = []
        for tool in CHAT_TOOLS:
            allowed, _ = guard.check_tool(tool["name"])
            if allowed:
                out.append(tool)
        return out

    async def execute(
        self,
        tool_name: str,
        arguments: Dict[str, Any],
        status_callback: Optional[Callable[[str], None]] = None,
        confirm: Optional[ConfirmTool] = None,
        conversation_id: str = "",
    ) -> str:
        """Execute a tool call and return the (possibly truncated) text result.

        A tool that is not read-only (see :func:`confirmation_tier`) runs only
        when *confirm* approves it. No *confirm*, a refusal, an error or a
        dismissed prompt leaves it unrun, and the result says so.
        """
        if tool_name not in self._allowed_names:
            return f"Unknown tool: {tool_name}"

        guard = self._current_guard()
        allowed, reason = guard.check_tool(tool_name)
        if not allowed:
            return f"Blocked: {reason}"

        # run_command gets a second-level guard check on the command itself,
        # the one thing that isn't driven from tool name alone.
        if tool_name == "run_command":
            command = arguments.get("command", "")
            cmd_allowed, cmd_reason = guard.check_command(command)
            if not cmd_allowed:
                return f"Blocked: {cmd_reason}"
            arguments = {**arguments, "command": self._guard.command_for_execution(command)}

        handler = getattr(self._tools, tool_name, None)
        if handler is None:
            return f"Tool handler not available: {tool_name}"
        refusal = getattr(self._tools, "refusal", None)
        refused = refusal(tool_name) if callable(refusal) else None
        if isinstance(refused, str) and refused:
            return refused
        tier, note = argument_tier(tool_name, arguments, confirmation_tier(tool_name)), ""
        if tool_name == "run_command":
            # As in the Servonaut AI chat: a command on the read-only command
            # list runs without asking, and runs exactly as it was checked
            # (rebuilt from the checked words, so the remote shell cannot
            # expand it into something else); any other command asks.
            checked = self._checked_readonly_command(arguments.get("command"))
            if checked is not None:
                tier = "readonly"
                arguments = {**arguments, "command": checked}
            else:
                from servonaut.services.ai_tool_bridge import READONLY_NOTE_TEXT

                note = READONLY_NOTE_TEXT
        if tier != "readonly" and _TIER_RANK[tier] <= _TIER_RANK[self.auto_approve_level]:
            # Allowed without asking by chat_tool_auto_approve; still audited.
            self._audit_confirm(
                self._call_for(tool_name, arguments, tier, conversation_id, note),
                "auto-approved by setting", True, "auto_approved", approved_by="setting",
            )
        elif tier != "readonly":
            declined = await self._ask(
                tool_name, arguments, tier, confirm, conversation_id, status_callback, note,
            )
            if declined is not None:
                return declined

        if status_callback:
            status_callback(f"Running {tool_name}...")

        try:
            with servonaut_ai_call():
                result = await handler(**arguments)
        except Exception as exc:
            logger.exception("Chat tool execution error: %s", tool_name)
            return f"Error executing {tool_name}: {exc}"
        return _truncate_for_chat(result)

    async def _ask(
        self,
        tool_name: str,
        arguments: Dict[str, Any],
        tier: str,
        confirm: Optional[ConfirmTool],
        conversation_id: str,
        status_callback: Optional[Callable[[str], None]],
        note: str = "",
    ) -> Optional[str]:
        """``None`` when the user approved the call, else the result to give the model.

        Every outcome writes one audit row, as the Servonaut AI chat does.
        """
        from servonaut.services.ai_tool_bridge import ToolConfirmDenied

        call = self._call_for(tool_name, arguments, tier, conversation_id, note)
        if confirm is None:
            text = NOT_ASKED_TEXT.format(tool=tool_name, why="no prompt is available here")
            self._audit_confirm(call, text, False, "confirm_unavailable")
            return text
        if status_callback:
            status_callback(f"Waiting for your approval to run {tool_name}...")
        try:
            approved = await confirm(call)
        except ToolConfirmDenied as exc:
            text = NOT_ASKED_TEXT.format(tool=tool_name, why=str(exc) or exc.reason)
            self._audit_confirm(call, text, False, exc.reason)
            return text
        except asyncio.CancelledError:
            # The chat was closed or cancelled while asking: never run it.
            self._audit_confirm(call, "cancelled while asking", False, "confirm_cancelled")
            raise
        except Exception as exc:  # noqa: BLE001 — a failing prompt means "not approved"
            logger.warning("Tool confirmation failed (%s)", type(exc).__name__)
            text = NOT_ASKED_TEXT.format(tool=tool_name, why="the prompt failed")
            self._audit_confirm(call, text, False, f"confirm_error:{type(exc).__name__}")
            return text
        if approved == APPROVED_FOR_CHAT and tier == "standard":
            self._audit_confirm(
                call, "auto-approved for this chat", True, "auto_approved", approved_by="chat",
            )
            return None
        if approved == ALLOW_ALL_FOR_CHAT and tier == "standard":
            self._audit_confirm(call, "approved", True, "user_approved", allow_all_for_chat=True)
            return None
        if approved is not True:
            text = DECLINED_TEXT.format(tool=tool_name)
            self._audit_confirm(call, text, False, "user_declined")
            return text
        self._audit_confirm(call, "approved", True, "user_approved")
        return None

    @staticmethod
    def _call_for(tool_name: str, arguments: Dict[str, Any], tier: str,
                  conversation_id: str, note: str) -> Any:
        from servonaut.services.ai_tool_bridge import ToolCall

        return ToolCall(
            tool_call_id=f"chat-{uuid.uuid4().hex[:12]}",
            tool=tool_name,
            args=dict(arguments),
            guard_level=tier,  # type: ignore[arg-type]
            conversation_id=conversation_id,
            confirm_note=note,
        )

    def _checked_readonly_command(self, command: Any) -> Optional[str]:
        """The command to run without asking, or ``None`` when it must ask.

        *command* must be on ``ai_provider.readonly_command_allowlist`` (no
        sudo). What runs is the form rebuilt from the checked words (as the
        Servonaut AI chat sends ``checked_command``), whatever the guard
        levels: the remote shell then sees only the words that were checked.
        A rebuilt form that does not check again, or does not rebuild to
        itself (so a later rebuild by the MCP guard would change it), asks.
        """
        from servonaut.config.schema import DEFAULT_CHAT_READONLY_COMMANDS
        from servonaut.mcp.guards import render_standard_command
        from servonaut.services.ai_tool_bridge import check_readonly_command

        try:
            allowlist = self._tools.config_manager.get().ai_provider.readonly_command_allowlist
        except AttributeError:
            allowlist = list(DEFAULT_CHAT_READONLY_COMMANDS)
        try:
            if not check_readonly_command(command, allowlist)[0]:
                return None
            rendered = render_standard_command(command)
            if rendered != render_standard_command(rendered):
                return None
            return rendered if check_readonly_command(rendered, allowlist)[0] else None
        except Exception:  # noqa: BLE001 — unsure means "ask"
            return None

    def _audit_confirm(
        self, call: Any, result: str, allowed: bool, reason: str, **extras: Any,
    ) -> None:
        """One audit row for a confirmation outcome; never raises."""
        audit = getattr(self._tools, "_audit", None)
        if audit is None:
            return
        from servonaut.services.ai_tool_bridge import _tool_audit_args

        try:
            audit.log(
                call.tool, _tool_audit_args(call), result, allowed, reason,
                source=AUDIT_SOURCE,
                conversation_id=call.conversation_id,
                tool_call_id=call.tool_call_id,
                guard_level=call.guard_level,
                provider="own_key",
                **extras,
            )
        except Exception:  # noqa: BLE001 — audit must not block the chat
            logger.exception("Failed to audit chat tool confirmation %s", call.tool_call_id)

    # ------------------------------------------------------------------
    # Constructor-compat shim for call sites that haven't been migrated
    # to pass a ServonautTools instance directly.
    # ------------------------------------------------------------------

    @staticmethod
    def _build_tools(
        *, config_manager, aws_service, cache_service, ssh_service,
        connection_service, custom_server_service, ovh_service,
        bw_ssh_config_service=None,
    ):
        """Construct a minimal ServonautTools from individual services.

        Used only when the legacy kwargs path is taken. Builds the guard and
        audit trail from the same MCP config, so behaviour stays consistent
        with the explicit-``tools`` path.
        """
        from servonaut.mcp.audit import AuditTrail
        from servonaut.mcp.guards import CommandGuard as _CommandGuard
        from servonaut.mcp.tools import ServonautTools
        from servonaut.services.scp_service import SCPService

        if config_manager is None:
            raise ValueError(
                "ChatToolExecutor needs either a ServonautTools or a config_manager."
            )
        config = config_manager.get()
        mcp_config = config.mcp
        return ServonautTools(
            config_manager=config_manager,
            aws_service=aws_service,
            custom_server_service=custom_server_service,
            cache_service=cache_service,
            ssh_service=ssh_service,
            connection_service=connection_service,
            scp_service=SCPService(ssh_config=config.ssh),
            guard=_CommandGuard(mcp_config, config_manager),
            audit=AuditTrail(mcp_config.audit_path),
            ovh_service=ovh_service,
            bw_ssh_config_service=bw_ssh_config_service,
        )
