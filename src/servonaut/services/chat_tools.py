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
import inspect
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

#: Tools that start, stop, reboot or power a server on or off. "Allow all for
#: this chat" never covers them: each call asks yes/no. Named one by one (a
#: test fails when a chat tool of this kind is added without being listed).
POWER_TOOLS = frozenset({
    "aws_reboot_instance",
    "aws_start_instance",
    "aws_stop_instance",
    "hetzner_power_off",
    "hetzner_power_on",
    "hetzner_reboot",
    "hetzner_shutdown",
    "ovh_reboot_instance",
    "ovh_start_instance",
    "ovh_stop_instance",
    "server_reboot",
    "server_start",
    "server_stop",
})


def allow_all_covers(tool_name: str, tier: str) -> bool:
    """Whether "Allow all for this chat" may run this call without asking.

    Only yes/no (``standard``) calls, and never starting, stopping,
    rebooting or powering a server (:data:`POWER_TOOLS`). Commands and
    dangerous tools are ``dangerous``, so they are never covered either.
    """
    return tier == "standard" and tool_name not in POWER_TOOLS


#: Tools that only read and are not in the Servonaut AI chat's tool table. Named
#: one by one: a tool that is neither here nor in that table asks first.
_LOCAL_READ_TOOLS = frozenset({
    "check_status",
    "get_server_info",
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


# ---------------------------------------------------------------------------
# Argument checks against the tool's declared schema
# ---------------------------------------------------------------------------

_PLAIN_TYPES: Dict[str, Tuple[type, ...]] = {
    "string": (str,), "boolean": (bool,), "array": (list,), "object": (dict,),
}


def _type_ok(value: Any, kind: str) -> bool:
    """Whether *value* is of the JSON Schema type *kind* (a bool is not a number)."""
    if kind == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if kind == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if kind == "null":
        return value is None
    expected = _PLAIN_TYPES.get(kind)
    return True if expected is None else isinstance(value, expected)


_JSON_NAMES: Dict[type, str] = {
    str: "string", int: "integer", float: "number", bool: "boolean",
    list: "array", dict: "object", type(None): "null",
}


def _type_problem(path: str, wanted: str, value: Any) -> str:
    """Name the types as JSON does; a type JSON does not have is left unnamed."""
    given = _JSON_NAMES.get(type(value))
    return f"{path} must be of type {wanted}" + (f", not {given}" if given else "")


def _value_problem(spec: Any, value: Any, path: str, allow_unknown: bool = False) -> Optional[str]:
    """Why *value* does not match *spec* (one property's schema), or ``None``."""
    if not isinstance(spec, dict):
        return None
    kind = spec.get("type")
    if isinstance(kind, str) and not _type_ok(value, kind):
        return _type_problem(path, kind, value)
    if isinstance(kind, list) and kind and not any(
        isinstance(name, str) and _type_ok(value, name) for name in kind
    ):
        return _type_problem(path, " or ".join(str(name) for name in kind), value)
    if "enum" in spec and value not in spec["enum"]:
        return f"{path} must be one of {', '.join(repr(v) for v in spec['enum'])}"
    if isinstance(value, str) and isinstance(spec.get("maxLength"), int) \
            and len(value) > spec["maxLength"]:
        return f"{path} is longer than {spec['maxLength']} characters"
    if isinstance(value, list):
        if isinstance(spec.get("maxItems"), int) and len(value) > spec["maxItems"]:
            return f"{path} has more than {spec['maxItems']} items"
        for index, item in enumerate(value):
            problem = _value_problem(spec.get("items"), item, f"{path}[{index}]", allow_unknown)
            if problem:
                return problem
    if isinstance(value, dict) and isinstance(spec.get("properties"), dict):
        return _object_problem(spec, value, f"{path}.", allow_unknown)
    return None


def _object_problem(
    schema: Dict[str, Any], value: Dict[str, Any], prefix: str = "",
    allow_unknown: bool = False, allow_nested_unknown: Optional[bool] = None,
) -> Optional[str]:
    nested = allow_unknown if allow_nested_unknown is None else allow_nested_unknown
    properties = schema.get("properties") or {}
    unknown = sorted(str(k) for k in value if k not in properties)
    if unknown and not allow_unknown:
        return f"unknown argument {prefix}{unknown[0]}" + (
            f" (and {len(unknown) - 1} more)" if len(unknown) > 1 else ""
        )
    for name, item in value.items():
        if name not in properties:
            continue
        problem = _value_problem(properties[name], item, f"{prefix}{name}", nested)
        if problem:
            return problem
    return None


def tidy_arguments(tool_name: str, arguments: Any) -> Any:
    """*arguments* without the two harmless quirks models send.

    A ``null`` for an optional argument is left out (the tool's default
    applies), and a whole number written as ``5.0`` becomes ``5``. The result
    is what gets checked, shown for approval and run.
    """
    from servonaut.mcp.tool_schemas import TOOL_SCHEMAS

    schema = (TOOL_SCHEMAS.get(tool_name) or {}).get("schema")
    if not isinstance(arguments, dict) or not isinstance(schema, dict):
        return arguments
    properties = schema.get("properties") or {}
    required = set(schema.get("required") or ())
    tidied: Dict[str, Any] = {}
    for name, value in arguments.items():
        spec = properties.get(name)
        kind = spec.get("type") if isinstance(spec, dict) else None
        if value is None and spec is not None and name not in required and kind != "null":
            continue
        if kind == "integer" and isinstance(value, float) and value.is_integer():
            value = int(value)
        tidied[name] = value
    return tidied


def argument_problem(
    tool_name: str, arguments: Any, *, allow_unknown: bool = False,
    full_schema: bool = False,
) -> Optional[str]:
    """Why *arguments* do not fit *tool_name*'s declared schema, or ``None``.

    Checked before a call is shown for approval or run: a value of the wrong
    type (such as the string ``"false"`` where a boolean is declared, which a
    handler would read as true) or an argument the tool does not declare is
    refused, so what is approved is what runs. With *allow_unknown* an
    argument the tool does not declare is left to the handler (the types of
    the declared ones are still checked). *full_schema* is the MCP server,
    which also runs :func:`schema_rule_problem`: the schema's required
    arguments must be there, and inside an object only what the schema
    forbids is refused. The chats check for missing arguments against the
    handler instead (:func:`missing_problem`). A misnamed or missing argument
    is answered with the list of the allowed ones; no answer ever holds a
    value.
    """
    from servonaut.mcp.tool_schemas import TOOL_SCHEMAS

    if not isinstance(arguments, dict):
        return "the arguments must be an object"
    schema = (TOOL_SCHEMAS.get(tool_name) or {}).get("schema")
    if not isinstance(schema, dict):
        return None
    problem = _object_problem(
        schema, arguments, allow_unknown=allow_unknown,
        allow_nested_unknown=allow_unknown or full_schema,
    )
    missing = missing_arguments_text(
        [name for name in schema.get("required") or () if name not in arguments]
    ) if full_schema else None
    misnamed = missing or (not allow_unknown and set(arguments) - set(schema.get("properties") or {}))
    text = "; ".join(part for part in (problem, missing) if part)
    if not text:
        return None
    return f"{text}. {allowed_arguments_text(schema)}" if misnamed else text


def missing_problem(tool_name: str, handler: Any, arguments: Dict[str, Any]) -> Optional[str]:
    """What *handler* can't be called without and *arguments* lack, or ``None``.

    Checked against the signature before the call, so that a ``TypeError``
    from inside the tool is never taken for a missing argument.
    """
    try:
        parameters = inspect.signature(handler).parameters.values()
    except (TypeError, ValueError):
        return None
    named = (inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY)
    missing = missing_arguments_text([
        p.name for p in parameters
        if p.kind in named and p.default is inspect.Parameter.empty and p.name not in arguments
    ])
    schema = _schema_of(tool_name)
    if missing is None or schema is None:
        return missing
    return f"{missing}. {allowed_arguments_text(schema)}"


def _schema_of(tool_name: str) -> Optional[Dict[str, Any]]:
    from servonaut.mcp.tool_schemas import TOOL_SCHEMAS

    return (TOOL_SCHEMAS.get(tool_name) or {}).get("schema")


def missing_arguments_text(names: List[str]) -> Optional[str]:
    if not names:
        return None
    plural = "s" if len(names) > 1 else ""
    return f"missing required argument{plural} {', '.join(names)}"


def allowed_arguments_text(schema: Dict[str, Any]) -> str:
    required = set(schema.get("required") or ())
    names = [
        f"{name} (required)" if name in required else name
        for name in schema.get("properties") or {}
    ]
    return f"Allowed arguments: {', '.join(names)}" if names else "It takes no arguments"


_LIMIT_TEXTS = {
    "minimum": "must be at least {}",
    "maximum": "must be at most {}",
    "minLength": "must not be shorter than {} characters",
}


def _exactly_one_of(error: Any) -> Optional[str]:
    """For a tool that takes one of several arguments, their names."""
    if error.validator != "oneOf" or error.absolute_path:
        return None
    options = [option.get("required") for option in error.validator_value]
    if not all(options):
        return None
    return f"give exactly one of {', '.join(' and '.join(names) for names in options)}"


def schema_rule_problem(tool_name: str, arguments: Dict[str, Any]) -> Optional[str]:
    """What the full JSON Schema check finds beyond :func:`argument_problem`.

    The library's own messages quote the value, which can be a secret, so the
    answer is worded from the schema alone.
    """
    from jsonschema.exceptions import best_match
    from jsonschema.validators import validator_for

    from servonaut.mcp.tool_schemas import TOOL_SCHEMAS

    schema = TOOL_SCHEMAS[tool_name]["schema"]
    error = best_match(validator_for(schema)(schema).iter_errors(arguments))
    if error is None:
        return None
    choices = _exactly_one_of(error)
    if choices:
        return choices
    where = error.absolute_path[0] if error.absolute_path else "the call"
    template = _LIMIT_TEXTS.get(error.validator)
    if template:
        return f"{where} {template.format(error.validator_value)}"
    return f"{where} does not fit the schema (rule {error.validator!r})"


#: What the model is told when its arguments do not fit the tool.
INVALID_ARGUMENTS_TEXT = "Not run: invalid arguments for {tool}: {problem}. Fix them and call it again."
#: What the model is told when it repeats a call the user declined in this turn.
DECLINED_BEFORE_TEXT = (
    "Not run: the user already declined this exact {tool} call in this turn. "
    "Do not call it again; continue without it."
)
#: Shown in the dialog when a listed read-only command asks only because of its transport.
TRANSPORT_NOTE_TEXT = (
    "This command is on the read-only command list, but it asks for transport "
    "{transport!r}, so Servonaut asks before running it."
)


def _call_key(tool_name: str, arguments: Dict[str, Any]) -> Tuple[str, str]:
    """A key that is equal for two calls of one tool with the same arguments."""
    import json

    try:
        return tool_name, json.dumps(arguments, sort_keys=True, default=str)
    except (TypeError, ValueError):
        return tool_name, repr(sorted(arguments.items(), key=lambda kv: str(kv[0])))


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
        declined: Optional[set] = None,
        destination: str = "",
    ) -> str:
        """Execute a tool call and return the (possibly truncated) text result.

        The arguments are checked against the tool's declared schema first
        (see :func:`argument_problem`). A tool that is not read-only (see
        :func:`confirmation_tier`) runs only when *confirm* approves it. No
        *confirm*, a refusal, an error or a dismissed prompt leaves it unrun,
        and the result says so. *declined* holds the calls the user declined
        in this turn (the caller keeps one set per turn): the same call again
        is refused without asking.
        """
        if tool_name not in self._allowed_names:
            return f"Unknown tool: {tool_name}"
        arguments = tidy_arguments(tool_name, arguments)
        problem = argument_problem(tool_name, arguments) or missing_problem(
            tool_name, getattr(self._tools, tool_name, None), arguments,
        )
        if problem:
            self._audit_invalid_arguments(tool_name, arguments, conversation_id)
            return INVALID_ARGUMENTS_TEXT.format(tool=tool_name, problem=problem)
        key = _call_key(tool_name, arguments)
        if declined is not None and key in declined:
            self._audit_confirm(
                self._call_for(tool_name, arguments, confirmation_tier(tool_name), conversation_id, ""),
                "declined earlier in this turn", False, "declined_earlier_in_turn",
            )
            return DECLINED_BEFORE_TEXT.format(tool=tool_name)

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
            # Unasked, it goes over SSH only: another transport runs with
            # other privileges, and "auto" may fall back to one. Any other
            # transport asks, and the dialog shows the transport that runs.
            posix = await self._host_is_posix(arguments.get("instance_id"))
            checked = self._checked_readonly_command(arguments.get("command"), posix)
            transport = arguments.get("transport")
            if checked is not None and transport in (None, "ssh"):
                tier = "readonly"
                arguments = {**arguments, "command": checked, "transport": "ssh"}
            else:
                from servonaut.services.ai_tool_bridge import (
                    READONLY_NOTE_TEXT, SHELL_UNKNOWN_NOTE_TEXT,
                )

                arguments = {**arguments, "transport": transport or "auto"}
                if checked is not None:
                    note = TRANSPORT_NOTE_TEXT.format(transport=arguments["transport"])
                elif not posix and self._checked_readonly_command(arguments.get("command"), True):
                    note = SHELL_UNKNOWN_NOTE_TEXT
                else:
                    note = READONLY_NOTE_TEXT
        if tier != "readonly" and _TIER_RANK[tier] <= _TIER_RANK[self.auto_approve_level]:
            # Allowed without asking by chat_tool_auto_approve; still audited.
            self._audit_confirm(
                self._call_for(tool_name, arguments, tier, conversation_id, note),
                "auto-approved by setting", True, "auto_approved", approved_by="setting",
            )
        elif tier != "readonly":
            refused_text = await self._ask(
                tool_name, arguments, tier, confirm, conversation_id, status_callback, note,
            )
            if refused_text is not None:
                if declined is not None and refused_text == DECLINED_TEXT.format(tool=tool_name):
                    declined.add(key)
                return refused_text

        if status_callback:
            status_callback(f"Running {tool_name}...")

        try:
            # Marked with where the result goes (the consent is per destination).
            with servonaut_ai_call(destination or "servonaut"):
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
        if approved == APPROVED_FOR_CHAT and allow_all_covers(tool_name, tier):
            self._audit_confirm(
                call, "auto-approved for this chat", True, "auto_approved", approved_by="chat",
            )
            return None
        if approved == ALLOW_ALL_FOR_CHAT and allow_all_covers(tool_name, tier):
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

    async def _host_is_posix(self, instance_id: Any) -> bool:
        """Is the target known to use a POSIX shell (from its OS memory)?

        Anything that cannot be resolved or read counts as not known.
        """
        from servonaut.services.posix_host import posix_host

        memory_service = getattr(self._tools, "_memory_service", None)
        if memory_service is None or not isinstance(instance_id, str) or not instance_id.strip():
            return False
        reference = instance_id.strip()
        instance = None
        for lookup in ("_find_instance", "_find_shared"):
            finder = getattr(self._tools, lookup, None)
            if finder is None:
                continue
            try:
                instance = await finder(reference)
            except Exception:  # noqa: BLE001 — unsure means "ask"
                instance = None
            if instance:
                break
        return posix_host(instance if isinstance(instance, dict) else None, memory_service)

    def _checked_readonly_command(self, command: Any, posix_host: bool = False) -> Optional[str]:
        """The command to run without asking, or ``None`` when it must ask.

        *command* must be on ``ai_provider.readonly_command_allowlist`` (no
        sudo) and the target must be known to use a POSIX shell
        (*posix_host*). What runs is the form rebuilt from the checked words
        (as the Servonaut AI chat sends ``checked_command``), whatever the
        guard levels: the remote shell then sees only the words that were
        checked. A rebuilt form that does not check again, or does not
        rebuild to itself (so a later rebuild by the MCP guard would change
        it), asks.
        """
        from servonaut.config.schema import DEFAULT_CHAT_READONLY_COMMANDS
        from servonaut.mcp.guards import render_standard_command
        from servonaut.services.ai_tool_bridge import check_readonly_command

        try:
            allowlist = self._tools.config_manager.get().ai_provider.readonly_command_allowlist
        except AttributeError:
            allowlist = list(DEFAULT_CHAT_READONLY_COMMANDS)
        try:
            if not check_readonly_command(command, allowlist, posix_host=posix_host)[0]:
                return None
            rendered = render_standard_command(command)
            if rendered != render_standard_command(rendered):
                return None
            checked_again = check_readonly_command(rendered, allowlist, posix_host=posix_host)
            return rendered if checked_again[0] else None
        except Exception:  # noqa: BLE001 — unsure means "ask"
            return None

    def _audit_invalid_arguments(
        self, tool_name: str, arguments: Any, conversation_id: str,
    ) -> None:
        """One audit row with the argument names only; never raises."""
        audit = getattr(self._tools, "_audit", None)
        if audit is None:
            return
        names = sorted(str(k) for k in arguments) if isinstance(arguments, dict) else []
        try:
            audit.log(
                tool_name, {"argument_names": names}, "", False, "invalid_arguments",
                source=AUDIT_SOURCE, conversation_id=conversation_id, provider="own_key",
            )
        except Exception:  # noqa: BLE001 — audit must not block the chat
            logger.exception("Failed to audit refused chat tool call %s", tool_name)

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
            audit=AuditTrail(mcp_config.audit_path, default_origin="ui"),
            ovh_service=ovh_service,
            bw_ssh_config_service=bw_ssh_config_service,
        )
