"""Agent calls answered by the open app: runner, listener routing and wiring."""
from __future__ import annotations

import asyncio
import json
import time
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from functools import partial
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

pytest.importorskip("httpx")
pytest.importorskip("httpx_sse")

from servonaut.config.schema import AppConfig, RelayConfig
from servonaut.models.relay_messages import CommandResponse, CommandType
from servonaut.services.ai_tool_bridge import AIToolBridge, ToolCall
from servonaut.services.relay_agent_calls import (
    MAX_WAITING,
    TOO_MANY_TEXT,
    AgentCallRunner,
)
from servonaut.services.relay_executors import RelayExecutors
from servonaut.services.relay_listener import RelayListener
from servonaut.services.relay_manager import RelayManager
from servonaut.services.relay_tool_executor import agent_verb_gate

BASE = "https://app.example.com"
HUB = "https://hub.example.com/.well-known/mercure"


def run(coro):
    return asyncio.run(coro)


async def until(condition, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while not condition():
        assert time.monotonic() < deadline, "condition not reached"
        await asyncio.sleep(0.005)


class Screen:
    """Stands in for the person at the screen: answers when told to."""

    def __init__(self) -> None:
        self.asked: list = []
        self.notices: list = []
        self.cancelled = 0
        self._answers: list = []

    async def ask(self, call, seconds):
        answer = asyncio.get_running_loop().create_future()
        self.asked.append((call, seconds))
        self._answers.append(answer)
        try:
            return await answer
        except asyncio.CancelledError:
            self.cancelled += 1
            raise

    def answer(self, value: bool, index: int = -1) -> None:
        self._answers[index].set_result(value)


def make_world(*, policy: str = "readonly", reserve: float = 0.0):
    config = AppConfig(relay=RelayConfig(ai_tool_auto_approve=policy))
    executors = MagicMock()
    executors._config_manager.get.return_value = config
    executors.is_posix_host = AsyncMock(return_value=True)

    async def execute(request):
        return CommandResponse(request_id=request.id, status="success", output="done")

    executors.execute = AsyncMock(side_effect=execute)
    api = MagicMock()
    api.post = AsyncMock(return_value={})
    tools = MagicMock()
    tools.list_instances = AsyncMock(return_value="web-1")
    audit = MagicMock()
    screen = Screen()
    # ``slept``: seconds the wall clock moved while the monotonic one stood.
    settings = SimpleNamespace(policy=policy, reserve=reserve, slept=0.0)
    bridges = []

    def bridge_factory(confirm):
        bridges.append(AIToolBridge(
            api_client=api, relay_executors=executors, mcp_audit=audit,
            confirm_callback=confirm, auth_service=MagicMock(),
            servonaut_tools=tools, audit_origin="relay",
        ))
        return bridges[-1]

    def runner():
        return AgentCallRunner(
            bridge_factory=bridge_factory,
            start=asyncio.ensure_future,
            ask=screen.ask,
            policy=lambda: settings.policy,
            reserve_seconds=lambda: settings.reserve,
            on_notice=lambda call, kind: screen.notices.append((call.tool, kind)),
            wall_clock=lambda: time.time() + settings.slept,
        )

    return SimpleNamespace(
        config=config, executors=executors, api=api, tools=tools, audit=audit,
        screen=screen, settings=settings, make_runner=runner,
    )


def make_listener(world, runner=None, **kwargs) -> RelayListener:
    listener = RelayListener(
        executors=world.executors, base_url=BASE, mercure_url=HUB,
        auth_token="tok", user_id="7", agent_calls=runner, **kwargs,
    )
    listener._client = MagicMock()
    listener._client.post = AsyncMock(
        return_value=MagicMock(status_code=200, text=""),
    )
    return listener


def event(type_: str, id_: str = "call-1", **extra) -> str:
    data = {
        "id": id_, "user_id": 7, "type": type_, "target_server_id": "web-1",
        "payload": {"command": "systemctl restart nginx"}
        if type_ == "run_command" else {},
        "ttl_seconds": 60,
    }
    data.update(extra)
    return json.dumps(data)


def tool_results(world) -> dict:
    return {
        c.kwargs["json"]["tool_call_id"]: c.kwargs["json"]
        for c in world.api.post.await_args_list
    }


def verb_results(listener) -> dict:
    return {
        c.kwargs["json"]["request_id"]: c.kwargs["json"]
        for c in listener._client.post.await_args_list
    }


def audit_reasons(world) -> list:
    return [c.args[4] for c in world.audit.log.call_args_list]


def tool_event(id_: str = "call-1", **extra) -> str:
    return event(
        "server_reboot", id_, payload={"instance_id": "web-1"}, **extra,
    )


# -- tool calls --------------------------------------------------------------


def test_reading_call_is_answered_while_a_question_is_open():
    async def scenario():
        world = make_world()
        listener = make_listener(world, world.make_runner())
        await listener._handle_event(event("run_command", "verb-1"))
        await until(lambda: len(world.screen.asked) == 1)

        await listener._handle_event(event("list_instances", "read-1", payload=[]))
        await until(lambda: "read-1" in tool_results(world))

        assert tool_results(world)["read-1"]["status"] == "ok"
        assert len(world.screen.asked) == 1
        world.executors.execute.assert_not_awaited()
        assert not verb_results(listener)

        world.screen.answer(True)
        await until(lambda: "verb-1" in verb_results(listener))
        assert verb_results(listener)["verb-1"]["status"] == "success"
        world.executors.execute.assert_awaited_once()

    run(scenario())


@pytest.mark.parametrize("answer, status", [(True, "ok"), (False, "denied")])
def test_changing_tool_asks_and_follows_the_answer(answer, status):
    async def scenario():
        world = make_world()
        world.tools.server_reboot = AsyncMock(return_value="rebooting")
        listener = make_listener(world, world.make_runner())
        await listener._handle_event(tool_event())
        await until(lambda: world.screen.asked)
        call, seconds = world.screen.asked[0]
        assert call.tool == "server_reboot"
        assert 0 < seconds <= 60

        world.screen.answer(answer)
        await until(lambda: "call-1" in tool_results(world))
        result = tool_results(world)["call-1"]
        assert result["status"] == status
        assert world.tools.server_reboot.await_count == (1 if answer else 0)
        if not answer:
            assert "Nothing was run" in result["result"]
            # A deliberate no carries no advice on switching the question off.
            assert "relay.ai_tool_auto_approve" not in result["result"]
            assert "user_declined" in audit_reasons(world)

    run(scenario())


def test_the_policy_runs_a_tool_without_asking():
    async def scenario():
        world = make_world(policy="standard")
        world.tools.server_reboot = AsyncMock(return_value="rebooting")
        listener = make_listener(world, world.make_runner())
        await listener._handle_event(tool_event())
        await until(lambda: "call-1" in tool_results(world))
        assert tool_results(world)["call-1"]["status"] == "ok"
        assert not world.screen.asked
        assert world.audit.log.call_args_list[-1].kwargs["approval"] == "policy"

    run(scenario())


def test_an_unanswered_question_is_refused_before_the_window_ends():
    async def scenario():
        # 60 s window, all but 50 ms of it reserved.
        world = make_world(reserve=59.95)
        listener = make_listener(world, world.make_runner())
        started = time.monotonic()
        await listener._handle_event(tool_event())
        await until(lambda: "call-1" in tool_results(world))
        assert time.monotonic() - started < 5
        result = tool_results(world)["call-1"]
        assert result["status"] == "denied"
        assert "nobody answered" in result["result"]
        assert world.screen.cancelled == 1
        assert world.screen.notices == [("server_reboot", "unanswered")]
        assert 'relay.ai_tool_auto_approve to "standard"' in result["result"]
        assert "confirm_timeout" in audit_reasons(world)

    run(scenario())


def test_no_time_left_refuses_without_showing_the_question():
    async def scenario():
        world = make_world(reserve=60.0)
        listener = make_listener(world, world.make_runner())
        await listener._handle_event(tool_event())
        await until(lambda: "call-1" in tool_results(world))
        assert not world.screen.asked
        assert "no time was left" in tool_results(world)["call-1"]["result"]
        assert "confirm_window_closed" in audit_reasons(world)
        assert world.screen.notices == [("server_reboot", "not_shown")]

    run(scenario())


def test_questions_take_turns():
    async def scenario():
        world = make_world()
        listener = make_listener(world, world.make_runner())
        await listener._handle_event(event("run_command", "a"))
        await listener._handle_event(
            event("run_command", "b", payload={"command": "reboot now"}),
        )
        await until(lambda: len(world.screen.asked) == 1)
        await asyncio.sleep(0.05)
        assert len(world.screen.asked) == 1

        world.screen.answer(False)
        await until(lambda: len(world.screen.asked) == 2)
        world.screen.answer(True)
        await until(lambda: len(verb_results(listener)) == 2)
        results = verb_results(listener)
        assert results["a"]["status"] == "rejected"
        assert results["b"]["status"] == "success"

    run(scenario())


def test_a_question_that_cannot_get_its_turn_in_time_is_not_shown():
    async def scenario():
        world = make_world()
        runner = world.make_runner()
        call = ToolCall(tool_call_id="x", tool="run_command")
        first = asyncio.ensure_future(runner.question(call, time.monotonic() + 30))
        await until(lambda: world.screen.asked)
        refusal = await runner.question(call, time.monotonic() + 0.05)
        assert refusal[0] == "confirm_window_closed"
        assert len(world.screen.asked) == 1
        world.screen.answer(True)
        assert await first is None

    run(scenario())


def test_a_dialog_that_fails_never_approves():
    async def scenario():
        world = make_world()
        runner = world.make_runner()
        runner._ask = AsyncMock(side_effect=RuntimeError("boom"))
        call = ToolCall(tool_call_id="x", tool="run_command")
        refusal = await runner.question(call, time.monotonic() + 30)
        assert refusal[0] == "confirm_error"

    run(scenario())


@pytest.mark.parametrize("type_", ["run_command", "server_reboot"])
def test_the_call_above_the_limit_is_answered_with_a_refusal(type_):
    async def scenario():
        world = make_world()
        runner = world.make_runner()
        listener = make_listener(world, runner)
        for index in range(MAX_WAITING):
            await listener._handle_event(event("run_command", f"w{index}"))
        payload = event(type_, "extra") if type_ == "run_command" else tool_event("extra")
        await listener._handle_event(payload)
        if type_ == "run_command":
            answer = verb_results(listener)["extra"]
            assert (answer["status"], answer["error_message"]) == ("rejected", TOO_MANY_TEXT)
        else:
            answer = tool_results(world)["extra"]
            assert (answer["status"], answer["result"]) == ("denied", TOO_MANY_TEXT)
        runner.close()

    run(scenario())


def test_stopping_the_listener_closes_open_questions():
    async def scenario():
        world = make_world()
        runner = world.make_runner()
        listener = make_listener(world, runner)
        await listener._handle_event(event("run_command", "a"))
        await listener._handle_event(event("run_command", "b"))
        await until(lambda: world.screen.asked)
        listener.stop()
        await until(lambda: world.screen.cancelled == 1)
        await asyncio.sleep(0.02)
        assert len(world.screen.asked) == 1
        world.executors.execute.assert_not_awaited()
        assert not verb_results(listener)
        assert runner.submit(asyncio.sleep(0)) is True

    run(scenario())


def test_call_with_tool_call_id_stays_with_the_chat_panel():
    async def scenario():
        world = make_world()
        listener = make_listener(world, world.make_runner())
        await listener._handle_event(event("server_reboot", tool_call_id="tc-1"))
        await listener._handle_event(event("run_command", "r", tool_call_id="tc-2"))
        await asyncio.sleep(0.02)
        assert not world.screen.asked
        world.api.post.assert_not_awaited()
        world.executors.execute.assert_not_awaited()

    run(scenario())


# -- what happens around the answer --------------------------------------------


@pytest.mark.parametrize("answered", [True, False])
def test_a_window_that_passed_while_the_computer_slept_runs_nothing(answered):
    async def scenario():
        world = make_world()
        listener = make_listener(world, world.make_runner())
        await listener._handle_event(event("run_command"))
        await until(lambda: world.screen.asked)

        world.settings.slept = 3600.0
        if answered:
            world.screen.answer(True)
        await until(lambda: "call-1" in verb_results(listener), timeout=3)

        assert verb_results(listener)["call-1"]["status"] == "rejected"
        assert "nobody answered" in verb_results(listener)["call-1"]["error_message"]
        world.executors.execute.assert_not_awaited()
        assert world.screen.cancelled == (0 if answered else 1)

    run(scenario())


def test_a_late_yes_leaves_the_run_only_what_is_left_of_the_window():
    async def scenario():
        world = make_world()
        listener = make_listener(world, world.make_runner())
        await listener._handle_event(event("run_command", ttl_seconds=4))
        await until(lambda: world.screen.asked)
        await asyncio.sleep(1.2)
        world.screen.answer(True)
        await until(lambda: "call-1" in verb_results(listener))
        assert world.executors.execute.await_args.args[0].ttl_seconds == 2

    run(scenario())


def test_an_approved_tool_runs_within_what_is_left_of_the_window():
    async def scenario():
        world = make_world()

        async def execute(request):
            return CommandResponse(request_id=request.id, status="success")

        world.executors.execute = AsyncMock(side_effect=execute)
        listener = make_listener(world, world.make_runner())
        await listener._handle_event(event(
            "ssh_exec_readonly", ttl_seconds=20,
            payload={"instance_id": "web-1", "command": "systemctl restart nginx"},
        ))
        await until(lambda: world.screen.asked)
        world.screen.answer(True)
        await until(lambda: "call-1" in tool_results(world))
        assert 1 <= world.executors.execute.await_args.args[0].ttl_seconds < 20

    run(scenario())


@pytest.mark.parametrize("policy, approval", [
    ("readonly", "on_screen"), ("dangerous", "policy"),
])
def test_a_verb_that_runs_leaves_one_audit_row(policy, approval):
    async def scenario():
        world = make_world(policy=policy)
        world.executors._audit_agent_verb = partial(
            RelayExecutors._audit_agent_verb, world.executors,
        )
        world.executors._audit = world.audit
        listener = make_listener(world, world.make_runner())
        await listener._handle_event(event("run_command"))
        if policy == "readonly":
            await until(lambda: world.screen.asked)
            world.screen.answer(True)
        await until(lambda: "call-1" in verb_results(listener))

        (row,) = world.audit.log.call_args_list
        tool, args, _output, allowed, reason = row.args
        assert (tool, allowed, reason) == ("run_command", True, "ok")
        assert args["instance_id"] == "web-1"
        assert args["command"] == "systemctl restart nginx"
        assert row.kwargs["approval"] == approval

    run(scenario())


def test_the_same_request_is_not_asked_again_right_after_a_no():
    async def scenario():
        world = make_world()
        runner = world.make_runner()
        call = ToolCall(tool_call_id="a", tool="server_stop", args={"id": "web-1"})
        first = asyncio.ensure_future(runner.question(call, time.monotonic() + 30))
        await until(lambda: world.screen.asked)
        # One that was already waiting for its turn is not shown either.
        queued = asyncio.ensure_future(runner.question(call, time.monotonic() + 30))
        world.screen.answer(False)
        assert (await first)[0] == "user_declined"
        assert (await queued)[0] == "declined_before"
        again = await runner.question(call, time.monotonic() + 30)
        assert again[0] == "declined_before"
        assert "relay.ai_tool_auto_approve" not in again[1]
        assert len(world.screen.asked) == 1

    run(scenario())


def test_several_refusals_in_a_row_stop_the_questions_for_a_while():
    async def scenario():
        world = make_world()
        now = [1000.0]
        runner = world.make_runner()
        runner._clock = lambda: now[0]

        def call(name):
            return ToolCall(tool_call_id=name, tool=name)

        async def ask_and_answer(name, value):
            pending = asyncio.ensure_future(runner.question(call(name), now[0] + 30))
            await until(lambda: len(world.screen._answers) == len(world.screen.asked)
                        and world.screen.asked[-1:] and world.screen.asked[-1][0].tool == name)
            world.screen.answer(value)
            return await pending

        for name in ("one", "two", "three"):
            await ask_and_answer(name, False)
        assert world.screen.notices == [("three", "paused")]
        held = await runner.question(call("four"), now[0] + 30)
        assert held[0] == "confirm_paused"
        assert len(world.screen.asked) == 3

        now[0] += 61
        assert await ask_and_answer("four", True) is None

    run(scenario())


def test_a_dialog_closed_from_outside_is_refused_without_a_notice():
    async def scenario():
        world = make_world()
        runner = world.make_runner()
        runner._ask = AsyncMock(return_value=None)
        call = ToolCall(tool_call_id="x", tool="run_command")
        refusal = await runner.question(call, time.monotonic() + 30)
        assert refusal[0] == "confirm_closed"
        assert not world.screen.notices

    run(scenario())


def test_a_tool_this_build_cannot_run_is_answered_without_a_question():
    async def scenario():
        world = make_world()
        listener = make_listener(world, world.make_runner())
        await listener._handle_event(event("relay.status_changed", payload={"a": 1}))
        await until(lambda: "call-1" in tool_results(world))
        assert "not available" in tool_results(world)["call-1"]["result"]
        assert not world.screen.asked
        assert "tool_unavailable" in audit_reasons(world)

    run(scenario())


# -- verbs and the gate ------------------------------------------------------


def test_refused_verb_answers_with_the_reason():
    async def scenario():
        world = make_world()
        listener = make_listener(world, world.make_runner())
        await listener._handle_event(event("run_command"))
        await until(lambda: world.screen.asked)
        call, _ = world.screen.asked[0]
        assert call.args == {
            "target_server_id": "web-1", "command": "systemctl restart nginx",
        }
        world.screen.answer(False)
        await until(lambda: "call-1" in verb_results(listener))
        answer = verb_results(listener)["call-1"]
        assert answer["status"] == "rejected"
        assert "declined 'run_command'" in answer["error_message"]
        assert "relay.ai_tool_auto_approve" not in answer["error_message"]
        assert world.executors._audit_refusal.call_args.args[-1] == "user_declined"
        world.executors.execute.assert_not_awaited()

    run(scenario())


def test_payload_cannot_hide_the_target_server():
    request = SimpleNamespace(
        id="r", type=CommandType.RUN_COMMAND, target_server_id="web-1",
        payload={"target_server_id": "other", "command": "ls"},
    )
    assert RelayListener._verb_question(request, "standard").args[
        "target_server_id"
    ] == "web-1"


def test_without_settings_nobody_is_asked():
    async def scenario():
        world = make_world()
        world.executors._config_manager.get.side_effect = RuntimeError("unreadable")
        decision = await agent_verb_gate(
            world.executors, world.executors._config_manager,
            CommandType.RUN_COMMAND, {"command": "reboot now"}, "web-1",
        )
        assert decision.refusal and decision.tier is None

        listener = make_listener(world, world.make_runner())
        await listener._handle_event(event("run_command"))
        await until(lambda: "call-1" in verb_results(listener))
        assert verb_results(listener)["call-1"]["status"] == "rejected"
        assert not world.screen.asked

    run(scenario())


def test_the_gate_names_the_tier_a_person_could_allow():
    async def scenario():
        world = make_world()
        refused = await agent_verb_gate(
            world.executors, world.executors._config_manager,
            CommandType.RUN_COMMAND, {"command": "reboot now"}, "web-1",
        )
        # A shell command can do anything, so it needs the highest level.
        assert (refused.tier, refused.command) == ("dangerous", None)
        reading = await agent_verb_gate(
            world.executors, world.executors._config_manager,
            CommandType.RUN_COMMAND, {"command": "uptime"}, "web-1",
        )
        assert reading.refusal is None and reading.tier is None

    run(scenario())


# -- time window ---------------------------------------------------------------


def _iso(moment: datetime) -> str:
    return moment.isoformat().replace("+00:00", "Z")


def _server_now(listener, offset_seconds: float) -> datetime:
    """Teach *listener* a server clock that differs from the local one."""
    now = datetime.now(timezone.utc) + timedelta(seconds=offset_seconds)
    listener._learn_server_clock(SimpleNamespace(
        headers={"date": format_datetime(now, usegmt=True)},
    ))
    return now


@pytest.mark.parametrize("connect", [False, True])
@pytest.mark.parametrize("skew", [0.0, 3600.0, -3600.0])
def test_a_replayed_expired_call_is_never_run_or_answered(connect, skew):
    async def scenario():
        world = make_world(policy="dangerous")
        executor = MagicMock()
        executor.execute = AsyncMock()
        kwargs = {"ai_tool_executor": executor} if connect else {}
        runner = None if connect else world.make_runner()
        listener = make_listener(world, runner, **kwargs)
        now = _server_now(listener, skew)
        old = _iso(now - timedelta(seconds=90))
        await listener._handle_event(event("run_command", "a", created_at=old))
        await listener._handle_event(tool_event("b", created_at=old))
        await asyncio.sleep(0.02)
        world.executors.execute.assert_not_awaited()
        world.api.post.assert_not_awaited()
        executor.execute.assert_not_awaited()
        listener._client.post.assert_not_awaited()

        fresh = _iso(now)
        await listener._handle_event(event("run_command", "c", created_at=fresh))
        await until(lambda: "c" in verb_results(listener))
        world.executors.execute.assert_awaited_once()

    run(scenario())


def test_created_at_shortens_the_time_to_answer():
    listener = make_listener(make_world())
    now = _server_now(listener, 3600.0)
    raw = {"created_at": (now - timedelta(seconds=40)).isoformat()}
    left = listener._respond_by(raw, 60) - time.monotonic()
    assert 19 <= left <= 23


@pytest.mark.parametrize("created_at", [None, "yesterday", 12, ""])
def test_missing_or_broken_created_at_uses_arrival(created_at):
    listener = make_listener(make_world())
    _server_now(listener, 0.0)
    left = listener._respond_by({"created_at": created_at}, 60) - time.monotonic()
    assert 59 < left <= 60


def test_without_a_known_server_clock_created_at_is_not_trusted():
    listener = make_listener(make_world())
    raw = {"created_at": "2001-01-01T00:00:00Z"}
    assert listener._respond_by(raw, 60) is not None


def test_the_server_clock_is_learned_from_our_own_requests():
    async def scenario():
        listener = make_listener(make_world())
        ahead = datetime.now(timezone.utc) + timedelta(hours=1)
        listener._client.post.return_value = MagicMock(
            status_code=200, headers={"date": format_datetime(ahead, usegmt=True)},
        )
        await listener._authed_request("POST", f"{BASE}/api/cli/heartbeat")
        assert 3598 < listener._server_clock_offset <= 3601

    run(scenario())


@pytest.mark.parametrize("ttl", [0, -5, None, "soon", float("inf")])
def test_unusable_ttl_counts_as_sixty_seconds(ttl):
    async def scenario():
        world = make_world(policy="dangerous")
        listener = make_listener(world)
        await listener._handle_event(event("run_command", ttl_seconds=ttl))
        assert world.executors.execute.await_args.args[0].ttl_seconds == 60

    run(scenario())


# -- configuration -------------------------------------------------------------


@pytest.mark.parametrize("value", [-1, float("nan"), float("inf"), "5", None, True])
def test_unusable_reserve_is_the_default(value):
    assert RelayConfig(
        agent_confirm_reserve_seconds=value,
    ).agent_confirm_reserve_seconds == 15.0


def test_reserve_is_read_from_the_config_file(tmp_path):
    from servonaut.config.manager import ConfigManager
    from servonaut.config.schema import CONFIG_VERSION

    path = tmp_path / "config.json"
    path.write_text(json.dumps({
        "version": CONFIG_VERSION, "relay": {"agent_confirm_reserve_seconds": 5},
    }))
    assert ConfigManager(config_path=path).get().relay.agent_confirm_reserve_seconds == 5


# -- manager wiring ------------------------------------------------------------


def _manager(tmp_path, monkeypatch, app):
    monkeypatch.setattr(
        "servonaut.services.relay_manager._build_executors",
        lambda *args, **kwargs: MagicMock(),
    )
    config = AppConfig(relay=RelayConfig(base_url=BASE, mercure_url=HUB))
    config.mcp.audit_path = str(tmp_path / "audit.jsonl")
    config_manager = MagicMock()
    config_manager.get.return_value = config
    auth = MagicMock(access_token="tok")
    auth._token = SimpleNamespace(user_id="7", entitlements={})
    return RelayManager(config_manager, auth, app=app), config


def _build(manager) -> RelayListener:
    return manager._default_listener_factory(
        on_connected=None, on_disconnected=None,
    )


def _app(**extra) -> SimpleNamespace:
    fields = dict(
        accounts=None, vault_command_service=None, team_policy=None,
        memory_service=None, api_client=MagicMock(), run_worker=MagicMock(),
        servonaut_tools=None, ip_ban_service=None,
    )
    fields.update(extra)
    return SimpleNamespace(**fields)


def test_manager_builds_the_runner_for_the_open_app(tmp_path, monkeypatch):
    ask, on_unanswered = AsyncMock(), MagicMock()
    monkeypatch.setattr(
        "servonaut.screens.tool_confirm_modal.build_agent_call_ask",
        lambda app: (ask, on_unanswered), raising=False,
    )
    app = _app(real_instance_id=lambda value: value)
    manager, config = _manager(tmp_path, monkeypatch, app)

    runner = _build(manager)._agent_calls

    assert isinstance(runner, AgentCallRunner)
    bridge = runner._bridge
    assert (bridge._audit_origin, bridge._audit_source) == ("relay", "ai_chat")
    assert bridge._confirm_timeout is None
    assert bridge._api is app.api_client
    assert bridge._readonly_commands() is config.ai_provider.readonly_command_allowlist
    assert runner._ask is ask
    config.relay.ai_tool_auto_approve = "standard"
    assert runner._allowed_tier() == "standard"
    config.relay.agent_confirm_reserve_seconds = 3.0
    assert runner._reserve() == 3.0

    async def scenario():
        runner.submit(asyncio.sleep(0))

    run(scenario())
    kwargs = app.run_worker.call_args.kwargs
    assert kwargs["group"] == "agent_calls"
    assert kwargs["exclusive"] is False and kwargs["exit_on_error"] is False
    app.run_worker.call_args.args[0].close()
    runner.close()


@pytest.mark.parametrize("app", [None, _app(api_client=None), SimpleNamespace(
    accounts=None, vault_command_service=None, team_policy=None,
    memory_service=None, api_client=MagicMock(),
)])
def test_manager_builds_no_runner_without_an_app_to_ask_on(app, tmp_path, monkeypatch):
    manager, _ = _manager(tmp_path, monkeypatch, app)
    assert _build(manager)._agent_calls is None


def test_a_runner_that_cannot_be_built_leaves_the_old_behaviour(tmp_path, monkeypatch):
    def broken(app):
        raise RuntimeError("no screens")

    monkeypatch.setattr(
        "servonaut.screens.tool_confirm_modal.build_agent_call_ask", broken,
        raising=False,
    )
    manager, _ = _manager(tmp_path, monkeypatch, _app())
    assert _build(manager)._agent_calls is None


@pytest.mark.parametrize("how", ["stop", "session_expired", "update_required"])
def test_every_way_of_stopping_the_relay_closes_the_runner(how, tmp_path):
    async def scenario():
        world = make_world()
        runner = world.make_runner()
        listener = make_listener(world, runner)
        manager = RelayManager(MagicMock(), None, lock_path=tmp_path / "relay.lock")
        manager._listener = listener
        await listener._handle_event(event("run_command"))
        await until(lambda: world.screen.asked)
        if how == "stop":
            await manager.stop()
        elif how == "session_expired":
            await manager._handle_session_expired()
        else:
            await manager._handle_update_required("update")
        await until(lambda: world.screen.cancelled == 1)

    run(scenario())
