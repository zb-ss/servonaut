"""Agent calls answered by the open app.

An AI agent connected to the hosted MCP server sends its calls over the relay.
A headless ``servonaut connect`` can only apply the configured policy; the open
app can also ask the person at the screen. :class:`AgentCallRunner` runs those
calls beside the listener's event loop, so a question that waits for its answer
never holds up other events, and every question ends before the service stops
waiting for the result.
"""
from __future__ import annotations

import asyncio
import json
import logging
import math
import time
from typing import (
    Any, Awaitable, Callable, Coroutine, Dict, List, NamedTuple, Optional, Tuple,
)

from servonaut.config.schema import DEFAULT_AGENT_CONFIRM_RESERVE_SECONDS
from servonaut.services.ai_tool_bridge import (
    AIToolBridge,
    ConfirmCallback,
    ToolCall,
    ToolConfirmDenied,
    ToolResult,
)
from servonaut.services.relay_tool_executor import (
    _GUARD_RANK,
    RelayAIToolExecutor,
    _policy_tier,
    parse_mercure_tool_call,
)

logger = logging.getLogger(__name__)

#: Calls that may run or wait at the same time.
MAX_WAITING = 32
# An agent can send requests as fast as they are answered, and each question
# blocks the app. So a request that was just declined is not asked about again,
# and several refusals close together stop the questions for a while.
DECLINE_COOLDOWN_SECONDS = 60.0
DECLINES_BEFORE_PAUSE = 3
# A sleeping computer stops the monotonic clock, not the service's window, so
# an open question looks at the wall clock this often.
_CLOCK_CHECK_SECONDS = 0.5

#: ``(reason, text)`` of a question that did not end in a yes.
Refusal = Tuple[str, str]

_SETTING_HINT = (
    'To let it run without being asked, set relay.ai_tool_auto_approve to '
    '"{tier}" (Settings > Relay).'
)

_REFUSAL_TEXTS = {
    "user_declined": (
        "Nothing was run: the person at the computer declined {tool!r}. Do not "
        "retry it unchanged."
    ),
    "declined_before": (
        "Nothing was run: the person at the computer declined this same "
        "{tool!r} request a moment ago. Do not retry it unchanged."
    ),
    "confirm_paused": (
        "Nothing was run: the person at the computer declined several requests, "
        "so {tool!r} was not shown. Wait before asking again."
    ),
    "confirm_closed": (
        "Nothing was run: the question about {tool!r} was closed before it was "
        "answered."
    ),
    "confirm_timeout": (
        "Nothing was run: nobody answered the question about {tool!r} on "
        "screen in time."
    ),
    "confirm_window_closed": (
        "Nothing was run: no time was left to ask about {tool!r} on screen "
        "before the request expired."
    ),
    "confirm_error": (
        "Nothing was run: the question about {tool!r} could not be shown."
    ),
}

# After a deliberate no, advice on switching the question off would work
# against the person who answered.
_DELIBERATE_REASONS = frozenset(
    {"user_declined", "declined_before", "confirm_paused"}
)

#: Audit reason and answer when ``MAX_WAITING`` calls are already open.
TOO_MANY_REASON = "too_many_agent_calls"
TOO_MANY_TEXT = (
    "Nothing was run: too many requests at the same time. Wait for the earlier "
    "ones to be answered, then try again."
)


class _Deadline(NamedTuple):
    """When a call's window ends, on both clocks."""

    monotonic: float
    wall: float


def _refusal(reason: str, call: ToolCall) -> Refusal:
    text = _REFUSAL_TEXTS[reason].format(tool=call.tool)
    if reason in _DELIBERATE_REASONS:
        return reason, text
    tier = call.guard_level if call.guard_level in _GUARD_RANK else "standard"
    return reason, f"{text} {_SETTING_HINT.format(tier=tier)}"


def _request_key(call: ToolCall) -> str:
    """The same request again gives the same key."""
    try:
        return json.dumps([call.tool, call.args], sort_keys=True, default=str)
    except (TypeError, ValueError):
        return repr((call.tool, call.args))


class AgentCallRunner:
    """Runs agent calls in the background and asks before they change things."""

    def __init__(
        self,
        *,
        bridge_factory: Callable[[ConfirmCallback], AIToolBridge],
        start: Callable[[Coroutine[Any, Any, None]], Any],
        ask: Callable[[ToolCall, float], Awaitable[Optional[bool]]],
        policy: Callable[[], Any],
        reserve_seconds: Callable[[], Any],
        on_notice: Optional[Callable[[ToolCall, str], None]] = None,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
    ) -> None:
        self._bridge = bridge_factory(self.confirm)
        self._executor = RelayAIToolExecutor(self._bridge)
        self._start = start
        self._ask = ask
        self._policy = policy
        self._reserve_seconds = reserve_seconds
        self._on_notice = on_notice
        self._clock = clock
        self._wall_clock = wall_clock
        # Declined requests and recent refusals, by the time of the answer.
        self._declined: Dict[str, float] = {}
        self._recent_declines: List[float] = []
        self._paused_until = -math.inf
        # One question on screen at a time.
        self._question_lock = asyncio.Lock()
        # Started work: token -> [handle with ``cancel()``, running task, work].
        self._running: Dict[object, list] = {}
        self._respond_by: Dict[str, float] = {}
        self._closed = False

    # -- background work ----------------------------------------------------

    def submit(self, coro: Coroutine[Any, Any, Any]) -> bool:
        """Start *coro* in the background and keep hold of it until it is done.

        Returns ``False`` when it was not started because ``MAX_WAITING`` calls
        are open (or it could not be started): the caller must then answer the
        call itself, so that no call is dropped silently. Work submitted after
        :meth:`close` is discarded, as nobody is listening any more.
        """
        if self._closed:
            logger.info("Agent call ignored: the relay is stopping")
            coro.close()
            return True
        if len(self._running) >= MAX_WAITING:
            coro.close()
            return False
        token = object()
        entry: list = [None, None, coro]
        self._running[token] = entry
        wrapper = self._track(token, entry, coro)
        try:
            entry[0] = self._start(wrapper)
        except Exception:  # noqa: BLE001 - the app may be shutting down
            logger.exception("Could not start an agent call")
            self._running.pop(token, None)
            wrapper.close()
            coro.close()
            return False
        return True

    async def _track(
        self, token: object, entry: list, coro: Coroutine[Any, Any, Any],
    ) -> None:
        entry[1] = asyncio.current_task()
        try:
            await coro
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 - one call must not take the app down
            logger.exception("An agent call failed")
        finally:
            self._running.pop(token, None)

    def close(self) -> None:
        """Cancel everything that is still running; open questions close."""
        self._closed = True
        try:
            current = asyncio.current_task()
        except RuntimeError:
            current = None
        for handle, task, coro in list(self._running.values()):
            # A call that stops the relay itself finishes on its own.
            if task is not None and task is current:
                continue
            if handle is not None:
                handle.cancel()
            if task is None:
                coro.close()
        self._running.clear()

    # -- tool calls ---------------------------------------------------------

    async def run_tool(self, raw: Dict[str, Any], respond_by: float) -> None:
        """Run one tool call and post its result; a question ends by *respond_by*."""
        call = parse_mercure_tool_call(raw)
        key = call.tool_call_id if call is not None else ""
        if call is not None and not self._bridge.can_dispatch(call.tool):
            # Nothing could run, so there is nothing to ask about.
            await self._post(self._bridge.refuse_unavailable(call))
            return
        self._respond_by[key] = respond_by
        try:
            result = await self._executor.execute(raw)
        finally:
            self._respond_by.pop(key, None)
        if result is not None:
            logger.info("Relay agent call: %s %s", result.status, result.tool_call_id)

    async def refuse_busy(self, raw: Dict[str, Any]) -> None:
        """Answer a tool call that could not be taken on."""
        call = parse_mercure_tool_call(raw)
        if call is None:
            return
        await self._post(
            self._bridge.refuse(call, reason=TOO_MANY_REASON, message=TOO_MANY_TEXT)
        )

    async def _post(self, result: ToolResult) -> None:
        try:
            await self._bridge.post_tool_result(result)
        except Exception:  # noqa: BLE001 - the service times the call out
            logger.warning("Could not post the refusal of %s", result.tool_call_id)

    # -- questions ----------------------------------------------------------

    async def confirm(self, call: ToolCall) -> bool:
        """The bridge's confirm callback: the setting first, then the screen."""
        needed = _GUARD_RANK.get(call.guard_level, _GUARD_RANK["standard"])
        if needed <= _GUARD_RANK[self._allowed_tier()]:
            call.approval = "policy"
            return True
        respond_by = self._respond_by.get(call.tool_call_id, self._clock())
        refusal = await self.question(call, respond_by)
        if refusal is not None:
            reason, text = refusal
            raise ToolConfirmDenied(text, reason=reason)
        call.approval = "on_screen"
        # The run only gets what the answer left of the window.
        call.run_limit_seconds = max(1, int(respond_by - self._clock()))
        return True

    async def question(self, call: ToolCall, respond_by: float) -> Optional[Refusal]:
        """Ask the person at the screen; ``None`` means yes.

        Questions take turns. A question whose time runs out while it waits for
        its turn is refused without ever being shown.
        """
        deadline = _Deadline(
            respond_by, self._wall_clock() + (respond_by - self._clock()),
        )
        key = _request_key(call)
        held_back = self._held_back(key)
        if held_back:
            return _refusal(held_back, call)
        seconds = self._seconds_left(deadline)
        if seconds <= 0 or not await self._take_turn(seconds):
            return self._not_shown(call)
        try:
            # The questions before this one may have changed both.
            held_back = self._held_back(key)
            if held_back:
                return _refusal(held_back, call)
            if self._seconds_left(deadline) <= 0:
                return self._not_shown(call)
            return await self._ask_within(call, key, deadline)
        finally:
            self._question_lock.release()

    async def _take_turn(self, seconds: float) -> bool:
        try:
            await asyncio.wait_for(self._question_lock.acquire(), seconds)
        except asyncio.TimeoutError:
            return False
        if self._closed:
            self._question_lock.release()
            raise asyncio.CancelledError()
        return True

    async def _ask_within(
        self, call: ToolCall, key: str, deadline: _Deadline,
    ) -> Optional[Refusal]:
        seconds = self._seconds_left(deadline)
        asking = asyncio.ensure_future(self._ask(call, seconds))
        try:
            while not asking.done():
                left = self._seconds_left(deadline)
                if left <= 0:
                    return self._timed_out(call)
                await asyncio.wait({asking}, timeout=min(left, _CLOCK_CHECK_SECONDS))
            allowed = asking.result()
        except Exception:  # noqa: BLE001 - a broken dialog never approves
            logger.exception("Could not ask about an agent call")
            return _refusal("confirm_error", call)
        finally:
            if not asking.done():
                asking.cancel()
                await asyncio.wait({asking})
        if self._closed:
            raise asyncio.CancelledError()
        if allowed is None:
            return _refusal("confirm_closed", call)
        if allowed is not True:
            self._note_decline(call, key)
            return _refusal("user_declined", call)
        # A yes given after the window ended (the computer slept) runs nothing.
        if self._seconds_left(deadline) <= 0:
            return self._timed_out(call)
        self._recent_declines.clear()
        return None

    def _held_back(self, key: str) -> Optional[str]:
        """Why this request is refused without asking, if it is."""
        now = self._clock()
        if now < self._paused_until:
            return "confirm_paused"
        declined = self._declined.get(key)
        if declined is not None and now - declined < DECLINE_COOLDOWN_SECONDS:
            return "declined_before"
        return None

    def _note_decline(self, call: ToolCall, key: str) -> None:
        now = self._clock()
        since = now - DECLINE_COOLDOWN_SECONDS
        self._declined = {k: at for k, at in self._declined.items() if at > since}
        self._declined[key] = now
        self._recent_declines = [at for at in self._recent_declines if at > since]
        self._recent_declines.append(now)
        if len(self._recent_declines) >= DECLINES_BEFORE_PAUSE:
            self._recent_declines.clear()
            self._paused_until = now + DECLINE_COOLDOWN_SECONDS
            self._notice(call, "paused")

    def _timed_out(self, call: ToolCall) -> Refusal:
        self._notice(call, "unanswered")
        return _refusal("confirm_timeout", call)

    def _not_shown(self, call: ToolCall) -> Refusal:
        self._notice(call, "not_shown")
        return _refusal("confirm_window_closed", call)

    def _notice(self, call: ToolCall, kind: str) -> None:
        """Tell the person: ``unanswered``, ``not_shown`` or ``paused``."""
        if self._on_notice is not None:
            try:
                self._on_notice(call, kind)
            except Exception:  # noqa: BLE001 - a notice must not change the answer
                logger.debug("Could not report on a question", exc_info=True)

    def _seconds_left(self, deadline: _Deadline) -> float:
        left = min(
            deadline.monotonic - self._clock(), deadline.wall - self._wall_clock(),
        )
        return left - self._reserve()

    def _reserve(self) -> float:
        try:
            value = self._reserve_seconds()
        except Exception:  # noqa: BLE001 - config read must not break the call
            value = None
        usable = (
            isinstance(value, (int, float)) and not isinstance(value, bool)
            and math.isfinite(value) and value >= 0
        )
        return float(value) if usable else DEFAULT_AGENT_CONFIRM_RESERVE_SECONDS

    def _allowed_tier(self) -> str:
        try:
            return _policy_tier(self._policy())
        except Exception:  # noqa: BLE001 - unsure means read-only
            return "readonly"


__all__ = ["AgentCallRunner", "MAX_WAITING", "TOO_MANY_REASON", "TOO_MANY_TEXT"]
