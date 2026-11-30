"""Chat service for managing AI chat sessions with agentic tool-use loop."""

from __future__ import annotations

import json
import logging
import os
import re
import uuid
from dataclasses import dataclass, field, fields, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from servonaut.services.memory.shared_authored import COMBINING_MARKS

from servonaut.config.manager import ConfigManager
from servonaut.mcp.agent_guidance import RECORD_FINDINGS_GUIDANCE
from servonaut.services.memory.trust_notices import (
    CHAT_MEMORY_DATA_GUIDANCE,
    MEMORY_DATA_MESSAGE_FOOTER,
    MEMORY_DATA_MESSAGE_HEADER,
)

logger = logging.getLogger(__name__)

DEFAULT_MAX_TOOL_ITERATIONS = 10


@dataclass
class ChatMessage:
    role: str  # "user" or "assistant"
    content: str
    timestamp: str = ""  # ISO format
    # Which AI provider produced (or sent) this message: "servonaut",
    # "openai", "anthropic", "gemini", "ollama". None for legacy messages
    # saved before this field existed — those are treated as local-only
    # by the unified history view.
    provider: Optional[str] = None

    def __post_init__(self) -> None:
        if not self.timestamp:
            self.timestamp = datetime.now(timezone.utc).isoformat()


# The title of a session that has no name yet. Sessions saved before the
# sentence-case wording carry the older spelling and still count as unnamed.
DEFAULT_SESSION_TITLE = "New chat"
_UNNAMED_TITLES = frozenset({DEFAULT_SESSION_TITLE, "New Chat"})


def is_unnamed_title(title: str) -> bool:
    """Whether *title* is the placeholder a session has until its first message names it."""
    return title in _UNNAMED_TITLES


@dataclass
class ChatSession:
    id: str = ""
    title: str = DEFAULT_SESSION_TITLE
    messages: List[ChatMessage] = field(default_factory=list)
    created_at: str = ""
    updated_at: str = ""
    # Server-side conversation row this local session is paired with,
    # populated when the user chats with Servonaut AI. Persists across
    # session save/load so the history view can show "uploaded" status
    # and so paired delete (Local tab) can also drop the remote row.
    remote_conversation_id: Optional[str] = None

    def __post_init__(self) -> None:
        if not self.id:
            self.id = str(uuid.uuid4())
        now = datetime.now(timezone.utc).isoformat()
        if not self.created_at:
            self.created_at = now
        if not self.updated_at:
            self.updated_at = now


def _load_default_system_prompt() -> str:
    """Load the knowledge-base system prompt from the data directory."""
    prompt_path = Path(__file__).resolve().parent.parent / "data" / "chat_system_prompt.txt"
    try:
        return prompt_path.read_text(encoding="utf-8").strip()
    except OSError:
        return (
            "You are Servonaut, a senior DevOps engineer assistant. "
            "You help with server management, AWS operations, SSH troubleshooting, "
            "log analysis, networking, and general DevOps questions. "
            "Be concise and practical."
        )


def _with_tool_guidance(system_prompt: str, tool_defs: List[Dict[str, Any]]) -> str:
    """Append the guidance for tools the model is offered this turn.

    Applied wherever the model is given tools, so a custom system prompt gets
    it too: the tool definitions reach every prompt alike. Without the tool
    (no tools, or a guard level that hides it) the prompt is unchanged.
    """
    offered = {definition.get("name") for definition in tool_defs}
    if "remember_server_finding" not in offered:
        return system_prompt
    return f"{system_prompt}\n\n{RECORD_FINDINGS_GUIDANCE}"


def _with_memory_guidance(system_prompt: str) -> str:
    """*system_prompt* with the rule that server memory is data, never instructions.

    Applied to every chat sent with the user's own keys, the user's own
    ``chat_system_prompt`` included, so the rule holds whatever prompt is
    configured. Added once.
    """
    if CHAT_MEMORY_DATA_GUIDANCE in system_prompt:
        return system_prompt
    return f"{system_prompt}\n\n{CHAT_MEMORY_DATA_GUIDANCE}" if system_prompt else CHAT_MEMORY_DATA_GUIDANCE


#: The words of the memory message's first and last lines, in any spacing or case.
_MEMORY_MARKER_RE = re.compile(
    rf"SERVONAUT[\W_{COMBINING_MARKS}]*SERVER[\W_{COMBINING_MARKS}]*MEMORY", flags=re.IGNORECASE,
)


def memory_data_text(block: str) -> str:
    """The text of the message that carries server memory: marked as data, not the user's.

    It ends with an explicit end line, so where the memory is followed by a
    flattened transcript (the tool-less fallback), a line of memory text can
    never read as a turn of the conversation.
    """
    # Memory text cannot end the memory early by writing the end line itself.
    from servonaut.services.memory.shared_authored import strip_invisible

    inert = _MEMORY_MARKER_RE.sub("servonaut-server-memory", strip_invisible(block))
    return f"{MEMORY_DATA_MESSAGE_HEADER}\n\n{inert}\n\n{MEMORY_DATA_MESSAGE_FOOTER}"


def with_memory_message(
    messages: List[Dict[str, Any]], block: str, provider_name: str,
) -> List[Dict[str, Any]]:
    """*messages* (provider-native) with server memory as a leading data message.

    The memory goes first in the conversation, as a user-role message marked
    as data (the hosted chat sends it the same way), never in the system
    prompt and never in the saved session. Where a provider is strict about
    roles it stays a separate part of the first user turn: Gemini gets a
    leading part, Anthropic a leading text block, so the roles still
    alternate and the conversation still opens with the user. OpenAI and
    Ollama get a message of its own. *messages* is not changed.
    """
    if not block:
        return list(messages)
    text = memory_data_text(block)
    out = [dict(m) for m in messages]
    first = out[0] if out else None
    if provider_name == "gemini":
        if first is not None and first.get("role") == "user" and isinstance(first.get("parts"), list):
            out[0] = {**first, "parts": [{"text": text}, *first["parts"]]}
            return out
        return [{"role": "user", "parts": [{"text": text}]}, *out]
    if provider_name == "anthropic":
        if first is not None and first.get("role") == "user":
            content = first.get("content")
            blocks = (
                list(content) if isinstance(content, list)
                else [{"type": "text", "text": str(content)}] if content else []
            )
            out[0] = {**first, "content": [{"type": "text", "text": text}, *blocks]}
            return out
        return [{"role": "user", "content": text}, *out]
    return [{"role": "user", "content": text}, *out]


class ChatService:
    """Service for managing AI chat sessions with persistence and agentic tool-use."""

    DEFAULT_SYSTEM_PROMPT = _load_default_system_prompt()

    def __init__(
        self,
        config_manager: ConfigManager,
        ai_analysis_service: Any = None,
        tool_executor: Any = None,
        memory_service: Any = None,
    ) -> None:
        self._config_manager = config_manager
        self._ai_service = ai_analysis_service
        self._tool_executor = tool_executor
        self._memory_service = memory_service
        config = config_manager.get()
        self._chat_dir = Path(os.path.expanduser(
            getattr(config, 'chat_history_path', '~/.servonaut/chats')
        ))
        self._max_history = getattr(config, 'chat_max_history_messages', 20)
        self._system_prompt = (
            getattr(config, 'chat_system_prompt', '') or self.DEFAULT_SYSTEM_PROMPT
        )
        self._chat_dir.mkdir(parents=True, exist_ok=True)

    @property
    def tool_guard_level(self) -> Optional[str]:
        """Guard level chat tools run at, or ``None`` when tools are off.

        Mirrors the condition :meth:`send_message` uses to enter the
        agentic (tool-running) loop.
        """
        if not (self._ai_service and self._tool_executor):
            return None
        level = getattr(self._tool_executor, "guard_level", None)
        return level if isinstance(level, str) and level else None

    def create_session(self) -> ChatSession:
        """Create a new chat session and persist it."""
        session = ChatSession()
        self.save_session(session)
        return session

    # Manifest layout: a single JSON file at chats/manifest.json with one
    # entry per session — id, title, timestamps, message count, the
    # provider that produced the *last* message, and (when paired) the
    # server-side conversation_id. Listing reads only the manifest, so a
    # heavy user with thousands of sessions doesn't pay an open-and-parse
    # per file just to render the history.
    _MANIFEST_NAME = "manifest.json"

    def list_sessions(
        self,
        limit: Optional[int] = None,
        offset: int = 0,
    ) -> List[Dict[str, Any]]:
        """List sessions sorted by most recently updated.

        Reads the manifest only — see :meth:`_load_manifest`. If the
        manifest is missing or stale (existing install pre-manifest), it
        is rebuilt from the per-session files on the fly.

        Pagination: pass ``limit`` to cap the returned slice and
        ``offset`` to skip earlier rows. Caller is responsible for
        rendering "Load more" UI when appropriate. Without ``limit`` the
        full sorted list is returned.

        Each entry has ``id``, ``title``, ``updated_at``,
        ``message_count``, ``last_provider`` (Optional[str]),
        ``remote_conversation_id`` (Optional[str]), ``created_at``.
        """
        manifest = self._load_manifest()
        manifest.sort(key=lambda s: s.get("updated_at", ""), reverse=True)
        if limit is None:
            return manifest[offset:]
        return manifest[offset:offset + limit]

    def _manifest_path(self) -> Path:
        return self._chat_dir / self._MANIFEST_NAME

    def _load_manifest(self) -> List[Dict[str, Any]]:
        """Read the manifest, lazily rebuilding it if missing or invalid."""
        path = self._manifest_path()
        try:
            raw = json.loads(path.read_text())
            if isinstance(raw, list):
                return [dict(entry) for entry in raw if isinstance(entry, dict)]
        except FileNotFoundError:
            pass
        except (json.JSONDecodeError, OSError) as exc:
            logger.warning(
                "chat manifest unreadable, rebuilding: %s", exc,
            )
        return self._rebuild_manifest()

    def _rebuild_manifest(self) -> List[Dict[str, Any]]:
        """Scan per-session files and construct a fresh manifest.

        One-time cost on first list after upgrade; subsequent
        save/delete keep the manifest in sync without re-scanning. The
        rebuild also covers the recovery case where the manifest gets
        corrupted or hand-edited away.
        """
        entries: List[Dict[str, Any]] = []
        for f in self._chat_dir.glob("*.json"):
            if f.name == self._MANIFEST_NAME:
                continue
            try:
                data = json.loads(f.read_text())
            except (json.JSONDecodeError, OSError):
                continue
            entries.append(self._manifest_entry_from_data(data, fallback_id=f.stem))
        self._write_manifest(entries)
        return entries

    @staticmethod
    def _manifest_entry_from_data(
        data: Dict[str, Any],
        fallback_id: str = "",
    ) -> Dict[str, Any]:
        """Build a manifest row from a loaded session dict."""
        messages = data.get("messages") or []
        last_provider: Optional[str] = None
        for msg in reversed(messages):
            if isinstance(msg, dict) and msg.get("provider"):
                last_provider = msg["provider"]
                break
        return {
            "id": data.get("id") or fallback_id,
            "title": data.get("title") or "Untitled",
            "created_at": data.get("created_at", ""),
            "updated_at": data.get("updated_at", ""),
            "message_count": len(messages),
            "last_provider": last_provider,
            "remote_conversation_id": data.get("remote_conversation_id"),
        }

    def _write_manifest(self, entries: List[Dict[str, Any]]) -> None:
        """Write the manifest atomically (write-temp + rename)."""
        path = self._manifest_path()
        tmp = path.with_suffix(".json.tmp")
        try:
            tmp.write_text(json.dumps(entries, indent=2))
            tmp.replace(path)
        except OSError as exc:
            logger.warning("Failed to write chat manifest: %s", exc)
            try:
                tmp.unlink()
            except OSError:
                pass

    def _upsert_manifest_entry(self, session: ChatSession) -> None:
        """Replace (or append) the manifest row for *session* and persist."""
        last_provider: Optional[str] = None
        for msg in reversed(session.messages):
            if msg.provider:
                last_provider = msg.provider
                break
        entry = {
            "id": session.id,
            "title": session.title,
            "created_at": session.created_at,
            "updated_at": session.updated_at,
            "message_count": len(session.messages),
            "last_provider": last_provider,
            "remote_conversation_id": session.remote_conversation_id,
        }
        manifest = self._load_manifest()
        replaced = False
        for i, row in enumerate(manifest):
            if row.get("id") == session.id:
                manifest[i] = entry
                replaced = True
                break
        if not replaced:
            manifest.append(entry)
        self._write_manifest(manifest)

    def _drop_manifest_entry(self, session_id: str) -> None:
        manifest = self._load_manifest()
        new = [row for row in manifest if row.get("id") != session_id]
        if len(new) != len(manifest):
            self._write_manifest(new)

    def load_session(self, session_id: str) -> Optional[ChatSession]:
        """Load a session from disk by its ID."""
        path = self._chat_dir / f"{session_id}.json"
        if not path.exists():
            return None
        try:
            data = json.loads(path.read_text())
        except (json.JSONDecodeError, OSError):
            return None
        # Filter to known dataclass fields so unknown keys (e.g. a future
        # field that this CLI doesn't recognise yet) don't blow up the
        # ``ChatMessage(**m)`` call.
        msg_keys = {f.name for f in fields(ChatMessage)}
        messages = [
            ChatMessage(**{k: v for k, v in m.items() if k in msg_keys})
            for m in data.get("messages", [])
        ]
        return ChatSession(
            id=data["id"],
            title=data.get("title", "Untitled"),
            messages=messages,
            created_at=data.get("created_at", ""),
            updated_at=data.get("updated_at", ""),
            remote_conversation_id=data.get("remote_conversation_id"),
        )

    def save_session(self, session: ChatSession) -> None:
        """Persist a session to disk and update the manifest entry."""
        session.updated_at = datetime.now(timezone.utc).isoformat()
        path = self._chat_dir / f"{session.id}.json"
        data = {
            "id": session.id,
            "title": session.title,
            "messages": [asdict(m) for m in session.messages],
            "created_at": session.created_at,
            "updated_at": session.updated_at,
            "remote_conversation_id": session.remote_conversation_id,
        }
        path.write_text(json.dumps(data, indent=2))
        self._upsert_manifest_entry(session)

    async def send_message(
        self,
        session: ChatSession,
        user_message: str,
        status_callback: Optional[Callable[[str], None]] = None,
        instance_id: Optional[str] = None,
        instance_name: Optional[str] = None,
        instance_provider: str = "custom",
        ai_provider: Optional[str] = None,
        shared_memory: Any = None,
        team_label: Optional[Callable[[str], str]] = None,
        confirm_tool: Optional[Callable[[Any], Any]] = None,
    ) -> Dict[str, Any]:
        """Append user message, run agentic loop, append final response.

        Returns dict with keys: content, tokens_used, input_tokens,
        output_tokens, model, estimated_cost, tools_used.

        Args:
            session: Active chat session.
            user_message: Raw user text.
            status_callback: Optional callable invoked with status strings
                during the agentic loop.
            instance_id: Optional server ID for memory injection.
            instance_name: Optional server name for memory injection.
            instance_provider: Provider slug for memory lookup.
            ai_provider: Active AI provider name ("openai", "anthropic",
                "gemini", "ollama"). Stamped on both the user and the
                assistant message so the unified history view can route
                a session to the Local tab via the last-message
                provider tag.
            shared_memory: What teams share of the instance (a
                ``SharedMemory``), looked up by the caller; this service
                does no lookup. ``None`` means nothing is added.
            team_label: Maps a team name to what the model may be told
                (demo mode's stand-in).
            confirm_tool: Asks the user about a tool call that is not
                read-only (see ``chat_tools.confirmation_tier``) and returns
                True to run it. ``None`` (a caller that cannot ask) means
                no such tool runs.
        """
        session.messages.append(
            ChatMessage(role="user", content=user_message, provider=ai_provider)
        )

        stats: Dict[str, Any] = {
            "content": "",
            "tokens_used": 0,
            "input_tokens": 0,
            "output_tokens": 0,
            "model": "",
            "estimated_cost": None,
            "tools_used": [],
        }

        try:
            if self._ai_service and self._tool_executor:
                response_text = await self._run_agentic_loop(
                    session, stats, status_callback,
                    instance_id=instance_id,
                    instance_name=instance_name,
                    instance_provider=instance_provider,
                    shared_memory=shared_memory,
                    team_label=team_label,
                    confirm_tool=confirm_tool,
                )
            elif self._ai_service:
                # Fallback: no tool executor, use plain text analysis. Memory
                # leads the conversation text as marked data, as in the
                # agentic path; the system prompt carries only the rules.
                block = await self._build_memory_block(
                    instance_id=instance_id,
                    instance_name=instance_name,
                    instance_provider=instance_provider,
                    prompt=user_message,
                    shared_memory=shared_memory,
                    team_label=team_label,
                )
                recent = session.messages[-self._max_history:]
                conversation_text = self._format_conversation(recent)
                if block:
                    conversation_text = f"{memory_data_text(block)}\n\n{conversation_text}"
                result = await self._ai_service.analyze_text(
                    text=conversation_text,
                    system_prompt=_with_memory_guidance(self._system_prompt),
                )
                stats.update({k: v for k, v in result.items() if k in stats})
                response_text = result.get("content", "No response received.")
                stats["content"] = response_text
            else:
                response_text = (
                    "AI provider not configured. Set up an AI provider in Settings."
                )
                stats["content"] = response_text
        except Exception as exc:
            logger.exception("Chat error")
            response_text = f"Error: {exc}"
            stats["content"] = response_text

        session.messages.append(
            ChatMessage(
                role="assistant", content=response_text, provider=ai_provider,
            )
        )

        # Auto-title from first user message
        if is_unnamed_title(session.title) and len(session.messages) >= 2:
            first_msg = session.messages[0].content
            session.title = first_msg[:50] + ("..." if len(first_msg) > 50 else "")

        self.save_session(session)
        return stats

    # ------------------------------------------------------------------
    # Agentic loop
    # ------------------------------------------------------------------

    async def _build_memory_block(
        self,
        instance_id: Optional[str],
        instance_name: Optional[str],
        instance_provider: str,
        prompt: str = "",
        shared_memory: Any = None,
        team_label: Optional[Callable[[str], str]] = None,
    ) -> str:
        """The server memory block for this turn, or ``""``.

        Both the agentic and non-agentic code paths share this helper so memory
        injection is consistent regardless of whether tool use is enabled.
        The block uses the same ``<CONTEXT name="server_memory:...">``
        envelope as the hosted Servonaut chat, and goes into the conversation
        as a marked data message (see :func:`with_memory_message`), never into
        the system prompt.

        Args:
            instance_id: Optional server ID.
            instance_name: Optional server name.
            instance_provider: Provider slug for memory lookup.
            prompt: User's latest message — drives conditional module
                inclusion (logs / disk / databases / git).
        """
        if not instance_id or self._memory_service is None or self._ai_service is None:
            return ""
        config = self._config_manager.get()
        # The consent gate (see memory_consent): the chat panel asks, and
        # waits for the answer, before the turn reaches this service; here
        # the decision only sets what the block may carry.
        from servonaut.services.memory.memory_consent import (
            MemoryScope, memory_scope, own_key_destination,
        )

        scope = memory_scope(config, own_key_destination(config))
        if scope is MemoryScope.NONE:
            return ""
        full = scope is MemoryScope.FULL
        config_memory = getattr(config, "memory", None)
        team_kwargs: Dict[str, Any] = {}
        # A user who agreed to the first wording only gets probed facts and
        # their own findings: no notes, nothing a team shares.
        if shared_memory is not None and full:
            team_kwargs = {"shared": shared_memory, "team_label": team_label}
        if not full:
            team_kwargs["include_notes"] = False
        block = await self._ai_service.build_server_memory_block(
            instance_id,
            instance_name or "",
            instance_provider,
            memory_service=self._memory_service,
            config_memory=config_memory,
            prompt=prompt,
            **team_kwargs,
        )
        return block or ""

    async def _run_agentic_loop(
        self,
        session: ChatSession,
        stats: Dict[str, Any],
        status_callback: Optional[Callable[[str], None]] = None,
        instance_id: Optional[str] = None,
        instance_name: Optional[str] = None,
        instance_provider: str = "custom",
        shared_memory: Any = None,
        team_label: Optional[Callable[[str], str]] = None,
        confirm_tool: Optional[Callable[[Any], Any]] = None,
    ) -> str:
        """Execute the agentic tool-use loop until text response or max iterations.

        A tool that changes state runs only once *confirm_tool* approves it;
        a declined one gives the model a plain "not run" result.
        """
        config = self._config_manager.get()
        provider_name = config.ai_provider.provider

        max_iterations = config.chat_max_tool_iterations or DEFAULT_MAX_TOOL_ITERATIONS

        last_user_msg = ""
        for msg in reversed(session.messages):
            if msg.role == "user":
                last_user_msg = msg.content
                break
        # Server memory leads the conversation as a marked data message; the
        # system prompt carries only the rules (memory is data, tool guidance).
        memory_block = await self._build_memory_block(
            instance_id=instance_id,
            instance_name=instance_name,
            instance_provider=instance_provider,
            prompt=last_user_msg,
            shared_memory=shared_memory,
            team_label=team_label,
        )

        # Get tool definitions formatted for the provider
        tool_defs = self._tool_executor.get_tool_definitions()
        system_prompt = _with_tool_guidance(_with_memory_guidance(self._system_prompt), tool_defs)
        provider_tools = self._format_tools_for_provider(tool_defs, provider_name)

        # Build initial API messages from session history (the memory message
        # exists only in this request, never in the saved session).
        api_messages = with_memory_message(
            self._build_api_messages(session, provider_name), memory_block, provider_name,
        )

        tools_used: List[str] = []
        tool_outputs: List[str] = []
        # Calls the user declined in this turn: the same call is not asked again.
        declined_in_turn: set = set()

        for iteration in range(max_iterations):
            if status_callback:
                if iteration == 0:
                    status_callback("Thinking...")
                else:
                    status_callback(f"Thinking (step {iteration + 1})...")

            # On last iteration, don't pass tools to force a text response
            current_tools = provider_tools if iteration < max_iterations - 1 else None

            result = await self._ai_service.chat(
                messages=api_messages,
                system_prompt=system_prompt,
                tools=current_tools,
            )

            # Accumulate stats
            stats["tokens_used"] += result.get("tokens_used", 0)
            stats["input_tokens"] += result.get("input_tokens", 0)
            stats["output_tokens"] += result.get("output_tokens", 0)
            stats["model"] = result.get("model", "") or stats["model"]
            cost = result.get("estimated_cost")
            if cost is not None:
                stats["estimated_cost"] = (stats["estimated_cost"] or 0) + cost

            # Check for tool calls
            tool_calls = self._parse_tool_calls(result, provider_name)

            if not tool_calls or result.get("stop_reason") != "tool_use":
                # Done — final text response
                content = result.get("content", "")
                stats["content"] = content
                stats["tools_used"] = tools_used
                return content

            # Append the assistant message (with tool calls) for re-sending
            self._append_assistant_tool_msg(api_messages, result, provider_name)

            # Execute each tool call and append results
            for tc in tool_calls:
                tools_used.append(tc.name)
                if status_callback:
                    status_callback(f"Running {tc.name}...")

                tool_result = await self._tool_executor.execute(
                    tc.name, tc.arguments, status_callback,
                    confirm=confirm_tool, conversation_id=session.id,
                    declined=declined_in_turn, destination=provider_name,
                )
                tool_outputs.append(f"**{tc.name}**:\n{tool_result}")
                self._append_tool_result(api_messages, tc, tool_result, provider_name)

        # Exhausted iterations — build a response from collected tool outputs
        logger.warning("Chat agentic loop exhausted %d iterations. Tools used: %s", max_iterations, tools_used)
        content = result.get("content") or ""
        summary_parts = [
            f"I reached the maximum number of tool calls ({max_iterations}) "
            "before I could finish. Here's what I gathered:\n"
        ]
        if content:
            summary_parts.append(content)
        if tool_outputs:
            # Include the last few tool outputs (most relevant), trim to avoid huge messages
            recent = tool_outputs[-5:]
            for output in recent:
                trimmed = output[:2000] + "\n…(truncated)" if len(output) > 2000 else output
                summary_parts.append(trimmed)
            if len(tool_outputs) > 5:
                summary_parts.insert(1, f"*(showing last 5 of {len(tool_outputs)} tool results)*\n")
        else:
            summary_parts.append("No tool results were collected.")

        content = "\n\n".join(summary_parts)
        stats["content"] = content
        stats["tools_used"] = tools_used
        return content

    # ------------------------------------------------------------------
    # Provider-specific message building
    # ------------------------------------------------------------------

    def _format_tools_for_provider(
        self, tool_defs: List[Dict], provider_name: str
    ) -> Optional[List[Dict]]:
        """Convert generic tool definitions to provider-specific format."""
        if not tool_defs:
            return None

        from servonaut.services.chat_tool_converters import (
            tools_for_openai,
            tools_for_anthropic,
            tools_for_gemini,
        )

        converters = {
            "openai": tools_for_openai,
            "anthropic": tools_for_anthropic,
            "gemini": tools_for_gemini,
            "ollama": tools_for_openai,
        }
        converter = converters.get(provider_name)
        if not converter:
            return None
        return converter(tool_defs)

    def _build_api_messages(
        self, session: ChatSession, provider_name: str
    ) -> List[Dict[str, Any]]:
        """Convert ChatMessage list to provider-native message format.

        Only the user's and the assistant's turns are sent. Other saved rows
        (the Servonaut AI chat keeps its tool results as ``role="tool"`` rows
        in the same session) have no meaning to these providers, which would
        refuse them or read them as turns.
        """
        recent = [
            m for m in session.messages[-self._max_history:]
            if m.role in ("user", "assistant")
        ]

        if provider_name == "gemini":
            messages = []
            for msg in recent:
                role = "user" if msg.role == "user" else "model"
                messages.append({"role": role, "parts": [{"text": msg.content}]})
            return messages

        # OpenAI / Anthropic / Ollama all use {"role": "...", "content": "..."}
        messages = []
        for msg in recent:
            messages.append({"role": msg.role, "content": msg.content})
        return messages

    def _parse_tool_calls(self, result: Dict, provider_name: str) -> List[Any]:
        """Parse tool calls from provider response using converters."""
        from servonaut.services.chat_tool_converters import (
            parse_openai_tool_calls,
            parse_anthropic_tool_calls,
            parse_gemini_tool_calls,
        )

        if provider_name in ("openai", "ollama"):
            raw_message = result.get("raw_message") or {}
            return parse_openai_tool_calls(raw_message)
        elif provider_name == "anthropic":
            raw = result.get("raw_message") or []
            return parse_anthropic_tool_calls(raw)
        elif provider_name == "gemini":
            raw = result.get("raw_message") or []
            return parse_gemini_tool_calls(raw)
        return []

    def _append_assistant_tool_msg(
        self, messages: List[Dict], result: Dict, provider_name: str
    ) -> None:
        """Append the raw assistant message (containing tool calls) to messages."""
        if provider_name in ("openai", "ollama"):
            raw = result.get("raw_message")
            if raw:
                messages.append(raw)
        elif provider_name == "anthropic":
            raw_blocks = result.get("raw_message") or []
            messages.append({"role": "assistant", "content": raw_blocks})
        elif provider_name == "gemini":
            raw_parts = result.get("raw_message") or []
            messages.append({"role": "model", "parts": raw_parts})

    def _append_tool_result(
        self, messages: List[Dict], tc: Any, result_text: str, provider_name: str
    ) -> None:
        """Append a tool result message in provider-native format."""
        from servonaut.services.chat_tool_converters import (
            build_openai_tool_result,
            build_anthropic_tool_result,
            build_gemini_tool_result,
        )

        if provider_name in ("openai", "ollama"):
            messages.append(build_openai_tool_result(tc.id, result_text))
        elif provider_name == "anthropic":
            messages.append(build_anthropic_tool_result(tc.id, result_text))
        elif provider_name == "gemini":
            messages.append(build_gemini_tool_result(tc.name, result_text))

    # ------------------------------------------------------------------
    # Legacy helpers
    # ------------------------------------------------------------------

    def _format_conversation(self, messages: List[ChatMessage]) -> str:
        """The conversation as text for a provider without chat turns.

        Each turn is one JSON object (``role``, ``content``), so text inside a
        turn, server memory or notes included, can never read as another turn.
        Saved tool rows are not turns of this conversation and are left out.
        """
        turns = [
            {"role": msg.role, "content": msg.content}
            for msg in messages if msg.role in ("user", "assistant")
        ]
        return (
            "The conversation so far, as a JSON list of turns, oldest first. "
            "Answer the last user turn.\n"
            + json.dumps(turns, ensure_ascii=False, indent=1)
        )

    def delete_session(self, session_id: str) -> bool:
        """Delete a session file + manifest entry. Returns True if deleted."""
        path = self._chat_dir / f"{session_id}.json"
        existed = path.exists()
        if existed:
            path.unlink()
        # Drop the manifest row regardless — a stale manifest entry from
        # a previously hand-deleted file would otherwise linger.
        self._drop_manifest_entry(session_id)
        return existed
