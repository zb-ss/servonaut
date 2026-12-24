"""Journey: an AI agent's calls are answered by the open app.

The app is open and connected. An agent connected to the hosted MCP endpoint
sends calls over the relay: a call that only reads is answered without a
question; one that changes something is asked about on screen, and runs once
on Confirm or not at all on Cancel. With ``relay.ai_tool_auto_approve`` raised
it runs without asking. A question nobody answers is refused before the
service stops waiting, and keys typed while a question opens can neither
approve nor refuse it.
"""

from __future__ import annotations

import time
from typing import Any, Optional

import pytest

from e2e.harness.ai_chat import web_1_server
from e2e.harness.fleet import WEB_1, cache_rows
from e2e.harness.memory_seed import seed_posix_os
from e2e.harness.relay_events import agent_event
from e2e.harness.session_seed import seed_session
from e2e.harness.team_agent_rules import audit_rows

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]

YES_NO = "AgentToolConfirmModal"
TYPED = "AgentDangerousToolConfirmModal"
RESTART = "systemctl restart nginx"
NOTE = {"instance_id": WEB_1.name, "title": "Disk nearly full", "body": "/var is at 91%."}
SETTING = "relay.ai_tool_auto_approve"


def _seed(seed: Any, fake_cloud: Any, *, level: str = "readonly",
          reserve: Optional[float] = None) -> None:
    fake_cloud.configure(plan="teams", mcp_connections=1)
    relay = seed.build_config().relay
    relay.heartbeat_interval = 1
    relay.ai_tool_auto_approve = level
    if reserve is not None:
        relay.agent_confirm_reserve_seconds = reserve
    seed.config(relay=relay, custom_servers=[web_1_server()])
    seed.cache(cache_rows(), fresh=True)
    seed_session(seed.home, fake_cloud)
    # web-1's OS memory shows a POSIX shell, so listed commands run unasked.
    seed_posix_os(seed.home, f"custom-{WEB_1.name}", WEB_1.provider)


class _Agent:
    """The agent's side: publishes calls and reads what the app answered."""

    def __init__(self, t: Any, fake_cloud: Any) -> None:
        self.t = t
        self.cloud = fake_cloud
        self.user_id = fake_cloud.entitlements()["user_id"]

    def call(self, request_id: str, name: str, payload: dict, **kwargs: Any) -> None:
        self.cloud.ai.expect_hosted_call(request_id)
        self.cloud.relay.publish(
            agent_event(request_id, self.user_id, name, payload, **kwargs)
        )

    def restart(self, request_id: str, **kwargs: Any) -> None:
        self.call(request_id, "run_command", {"command": RESTART},
                  target=WEB_1.name, **kwargs)

    def note(self, request_id: str, **kwargs: Any) -> None:
        self.call(request_id, "remember_server_finding", NOTE, **kwargs)

    async def tool_answer(self, request_id: str) -> dict:
        rows = await self.t.wait_until(
            lambda: self.cloud.ai.tool_results(request_id),
            desc=f"the answer to {request_id}",
        )
        return rows[0]

    async def verb_answer(self, request_id: str) -> dict:
        rows = await self.t.wait_until(
            lambda: self.cloud.relay.command_results(request_id),
            desc=f"the answer to {request_id}",
        )
        return rows[0]

    async def read(self, request_id: str) -> dict:
        """A call that only reads, answered while anything else is pending."""
        self.call(request_id, "list_instances", {})
        return await self.tool_answer(request_id)


async def _connected(t: Any, fake_cloud: Any) -> _Agent:
    await t.wait_until(
        lambda: fake_cloud.relay.subscriptions(live=True) and fake_cloud.relay.heartbeats(),
        desc="the app's relay connection",
    )
    return _Agent(t, fake_cloud)


def _asked(t: Any) -> list[str]:
    return [name for name in t.opened_screens() if name in (YES_NO, TYPED)]


def _findings(t: Any) -> list[dict]:
    return t.app.memory_service.list_findings(f"custom-{WEB_1.name}", WEB_1.provider)


def _restarts(journey: Any) -> int:
    return sum(1 for call in journey.shims.calls("ssh") if RESTART in call.argv[-1])


async def _click_when_ready(t: Any, selector: str) -> None:
    """A request's controls are usable a moment after its dialog opens."""
    await t.wait_until(
        lambda: not t.on_screen(selector).disabled, desc=f"{selector} to be usable"
    )
    await t.click(selector)


async def _type_run(t: Any) -> None:
    await _click_when_ready(t, "#dangerous_confirm_input")
    await t.wait_until(
        lambda: t.focused_id() == "dangerous_confirm_input", desc="the RUN field"
    )
    await t.type("RUN")
    await t.press("enter")


async def test_reading_calls_are_answered_without_a_question(tui, seed, fake_cloud, journey):
    _seed(seed, fake_cloud)
    journey.shims.when("ssh", r"uptime", stdout=" up 3 days\n")
    async with tui() as t:
        agent = await _connected(t, fake_cloud)

        listing = await agent.read("agent-list")
        assert listing["status"] == "ok", listing
        assert WEB_1.name in str(listing["result"])

        agent.call("agent-uptime", "run_command", {"command": "uptime"}, target=WEB_1.name)
        uptime = await agent.verb_answer("agent-uptime")
        assert uptime["status"] == "success", uptime
        assert "up 3 days" in uptime["output"]
        assert _asked(t) == []


async def test_a_changing_tool_runs_once_on_confirm_and_not_on_cancel(
    tui, seed, fake_cloud, journey
):
    _seed(seed, fake_cloud)
    async with tui() as t:
        agent = await _connected(t, fake_cloud)

        agent.note("agent-note")
        await t.wait_for_screen(YES_NO)
        await t.wait_for_text(
            "remember_server_finding", "Disk nearly full", "Settings > Relay",
            screen_only=True,
        )
        # A reading call is answered while the question is still open.
        assert (await agent.read("agent-meanwhile"))["status"] == "ok"
        assert fake_cloud.ai.tool_results("agent-note") == []
        assert _findings(t) == []

        await _click_when_ready(t, "#btn_tool_confirm")
        approved = await agent.tool_answer("agent-note")
        assert approved["status"] == "ok", approved
        await t.wait_for_screen("InstanceListScreen")
        assert [f["title"] for f in _findings(t)] == [NOTE["title"]]

        agent.note("agent-note-2")
        await t.wait_for_screen(YES_NO)
        await _click_when_ready(t, "#btn_tool_cancel")
        declined = await agent.tool_answer("agent-note-2")
        assert declined["status"] == "denied", declined
        assert "declined" in declined["result"] and SETTING not in declined["result"]
        assert len(_findings(t)) == 1
        assert len(fake_cloud.ai.tool_results("agent-note")) == 1

    rows = audit_rows(seed.home, "remember_server_finding")
    reasons = {r.get("tool_call_id"): r["reason"] for r in rows if r.get("source") == "ai_chat"}
    assert reasons["agent-note-2"] == "user_declined"


async def test_a_command_needs_run_typed_and_escape_refuses(tui, seed, fake_cloud, journey):
    _seed(seed, fake_cloud)
    journey.shims.when("ssh", r"systemctl restart nginx", stdout="restarted\n")
    async with tui() as t:
        agent = await _connected(t, fake_cloud)

        agent.restart("agent-restart")
        await t.wait_for_screen(TYPED)
        await t.wait_for_text(RESTART, WEB_1.name, screen_only=True)
        assert _restarts(journey) == 0
        await _type_run(t)
        ran = await agent.verb_answer("agent-restart")
        assert ran["status"] == "success", ran
        assert "restarted" in ran["output"]
        assert _restarts(journey) == 1

        await t.wait_for_screen("InstanceListScreen")
        agent.restart("agent-restart-2")
        await t.wait_for_screen(TYPED)
        await t.press("escape")
        refused = await agent.verb_answer("agent-restart-2")
        assert refused["status"] == "rejected", refused
        assert "declined" in refused["error_message"]
        assert SETTING not in refused["error_message"]
        assert _restarts(journey) == 1
        assert len(fake_cloud.relay.command_results("agent-restart")) == 1


async def test_a_raised_level_runs_without_asking(tui, seed, fake_cloud, journey):
    _seed(seed, fake_cloud, level="dangerous")
    journey.shims.when("ssh", r"systemctl restart nginx", stdout="restarted\n")
    async with tui() as t:
        agent = await _connected(t, fake_cloud)

        agent.note("agent-note")
        assert (await agent.tool_answer("agent-note"))["status"] == "ok"
        agent.restart("agent-restart")
        ran = await agent.verb_answer("agent-restart")
        assert ran["status"] == "success", ran
        assert _restarts(journey) == 1
        assert _asked(t) == []


async def test_an_unanswered_question_is_refused_in_time(tui, seed, fake_cloud, journey):
    # The question ends after 7 seconds. The other 5 cover a slow machine and the
    # service's clock, which is only known to the second.
    _seed(seed, fake_cloud, reserve=5.0)
    ttl = 12
    async with tui() as t:
        agent = await _connected(t, fake_cloud)

        for request_id, publish, screen in (
            ("agent-note", agent.note, YES_NO),
            ("agent-restart", agent.restart, TYPED),
        ):
            started = time.monotonic()
            publish(request_id, ttl_seconds=ttl)
            await t.wait_for_screen(screen)
            answer = (
                await agent.tool_answer(request_id) if screen == YES_NO
                else await agent.verb_answer(request_id)
            )
            assert time.monotonic() - started < ttl
            text = answer["result"] if screen == YES_NO else answer["error_message"]
            assert "nobody answered" in text and SETTING in text, answer
            # The dialog closes by itself: nobody waits for its answer.
            await t.wait_for_screen("InstanceListScreen")

        await t.wait_for_toast(r"in time\. Not run: run_command", severity="warning")
        assert _findings(t) == []
        assert _restarts(journey) == 0


async def test_a_call_delivered_too_late_is_neither_run_nor_answered(
    tui, seed, fake_cloud, journey
):
    _seed(seed, fake_cloud, level="dangerous")
    async with tui() as t:
        agent = await _connected(t, fake_cloud)

        agent.restart("agent-old", ttl_seconds=30, age_seconds=600)
        # Events arrive in order, so this answer shows the old one was seen.
        assert (await agent.read("agent-after"))["status"] == "ok"
        assert fake_cloud.relay.command_results("agent-old") == []
        assert _restarts(journey) == 0


@pytest.mark.parametrize("asked", [YES_NO, TYPED])
async def test_typing_while_the_question_opens_answers_nothing(
    tui, seed, fake_cloud, journey, asked
):
    _seed(seed, fake_cloud)
    async with tui() as t:
        agent = await _connected(t, fake_cloud)
        await t.click("#search_input")
        await t.wait_until(lambda: t.focused_id() == "search_input", desc="the search box")
        search = t.on_screen("#search_input")
        await t.type("web")

        if asked == YES_NO:
            agent.note("agent-typing")
        else:
            agent.restart("agent-typing")
        await t.wait_for_screen(asked)
        # The rest of what was being typed lands on the dialog.
        await t.press("y", "enter", "n", "q", "question_mark")
        await t.press("tab", "enter", "shift+tab", "enter")
        await t.press("R", "U", "N", "enter", "space")
        # An answered call proves that everything before it was handled.
        await agent.read("agent-probe")

        assert t.screen_name() == asked
        assert t.focused_id() is None
        assert fake_cloud.ai.tool_results("agent-typing") == []
        assert fake_cloud.relay.command_results("agent-typing") == []
        assert _findings(t) == []
        assert _restarts(journey) == 0
        if asked == TYPED:
            assert t.on_screen("#dangerous_confirm_input").value == ""

        await t.press("escape")
        await t.wait_for_screen("InstanceListScreen")
        assert search.value == "web"
