"""Journey: chat with your own AI provider (OpenAI, Anthropic or Ollama).

A subscriber who also has their own provider configured opens the chat and
is asked once which one to use. Keeping their own provider saves that
choice; the next question goes to the provider's own API (a local stand-in
reached through the provider base-URL setting) with that provider's key, sent
the way its API expects: a Bearer token for OpenAI and Ollama Cloud,
``x-api-key`` for Anthropic, nothing for a local Ollama. The stand-in refuses
any request its real API would refuse. Switching to Servonaut AI sends the
chat to the service instead.

When the model asks for a read-only tool, the CLI runs it itself, without a
prompt, and sends the result back to the model, which then answers. The guard
level decides which tools the model is offered at all (the dangerous ones are
never on its menu below the dangerous level); the stats bar names that level,
and a change to it applies to the next call. At the standard level commands
are limited to allowlisted read-only ones, which run without a prompt;
anything else is refused before any prompt and before it reaches a server. A
provider error ends up in the chat, not in a crash.

These providers answer in one piece (the product does not stream them), so
the reply appears when the turn is complete.

A tool that changes something asks first, with the same dialog as Servonaut
AI: declining leaves it unrun and tells the model so, approving runs it, and
both answers are in the audit trail.

With server memory allowed and a server selected, the memory (probed
modules and the user's notes) leads the conversation as a message the app
marks as data: it is never in the system prompt and never saved in the chat,
the system prompt says memory is data and never instructions, and every
provider still accepts the request through a tool round.
"""

from __future__ import annotations

import json

import pytest

from e2e.harness import fleet
from e2e.harness.memory_seed import seed_posix_os
from e2e.harness.ai_chat import (
    busy,
    open_chat,
    plain,
    seed_byo,
    send,
    stats,
    wait_for_reply,
    web_1_server,
)
from e2e.harness.fake_ai import failure, reply, tool_call
from e2e.harness.fake_cloud.chat_script import ChatTurn

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]

PROVIDER_LABELS = {"openai": "OpenAI", "anthropic": "Anthropic", "ollama": "Ollama"}
# (provider, key configured, the auth headers its requests must carry)
SETUPS = {
    "openai": ("openai", True, ["authorization"]),
    "anthropic": ("anthropic", True, ["x-api-key"]),
    "ollama-local": ("ollama", False, []),
    "ollama-cloud": ("ollama", True, ["authorization"]),
}
ANSWER = "Three servers are running: app-1, bastion-1 and edge-1."
# Dangerous-tier tools the chat could otherwise offer the model.
DANGEROUS_TOOLS = {"block_ip", "ip_ban_set", "waf_rate_rule_set"}


def _assert_well_formed(fake_ai, provider: str, auth_headers: list[str]) -> None:
    """Every request was one the real API accepts, carrying only its own auth header."""
    for request in fake_ai.requests():
        assert request["provider"] == provider, request
        assert request["problem"] is None, request["problem"]
        assert request["auth_ok"] and request["auth_headers"] == auth_headers, request


def _offered_tools(body: dict) -> set[str]:
    names = set()
    for tool in body.get("tools") or []:
        names.add(tool.get("name") or tool.get("function", {}).get("name"))
    return names


def _system_prompt(body: dict) -> str:
    """The system message of an OpenAI-shaped request."""
    return "".join(
        message["content"] for message in body["messages"]
        if message.get("role") == "system"
    )


async def _pick_own_provider(t, provider: str, fake_ai) -> None:
    modal = t.screen
    existing = plain(modal.query_one("#ai_picker_existing"))
    if provider == "ollama":
        assert existing == f"Currently configured: Ollama @ {fake_ai.url.split('//', 1)[1]}"
    else:
        assert existing == f"Currently configured: {PROVIDER_LABELS[provider]}"
    assert plain(modal.query_one("#btn_pick_existing")) == f"Keep {PROVIDER_LABELS[provider]}"
    await t.click("#btn_pick_existing")
    await t.wait_for_toast(f"Provider preference set to {provider}.")
    # The prompt closes and the input has the focus.
    await t.wait_until(lambda: t.focused_id() == "chat-input", desc="chat input focused")


@pytest.mark.parametrize("setup", sorted(SETUPS))
async def test_first_run_pick_then_a_tool_round_with_your_own_provider(
    tui, seed, fake_cloud, fake_ai, setup
):
    provider, with_key, auth_headers = SETUPS[setup]
    seed_byo(seed, fake_cloud, provider, fake_ai.url, signed_in=True, with_key=with_key)
    fake_ai.script(provider, tool_call("list_instances"), reply(ANSWER))
    async with tui() as t:
        await open_chat(t, prompt="AIProviderFirstRunModal")
        await _pick_own_provider(t, provider, fake_ai)
        assert seed.read_config()["ai_provider"]["provider_preference"] == provider

        await send(t, "Which servers are running?")
        assert await wait_for_reply(t) == [ANSWER]
        # No prompt for a read-only tool: the turn finished on its own.
        assert t.stack_names()[-1] == "InstanceListScreen"

        first, second = fake_ai.requests(provider)
        _assert_well_formed(fake_ai, provider, auth_headers)
        assert "Which servers are running?" in json.dumps(first["body"])
        offered = _offered_tools(first["body"])
        assert "list_instances" in offered and not offered & DANGEROUS_TOOLS
        # The tool ran locally and its output went back to the model.
        fed_back = json.dumps(second["body"]["messages"][-1])
        for host in fleet.AWS_FLEET:
            assert host.name in fed_back
        assert "Messages: 2" in stats(t)
        assert fake_cloud.ai.chats() == []


async def test_without_a_subscription_the_provider_is_used_directly(
    tui, seed, fake_cloud, fake_ai
):
    seed_byo(seed, fake_cloud, "openai", fake_ai.url, signed_in=False)
    fake_ai.script("openai", reply("Hello from your own model."))
    async with tui() as t:
        await open_chat(t)
        await send(t, "Hello")
        assert await wait_for_reply(t) == ["Hello from your own model."]
        assert t.stack_names()[-1] == "InstanceListScreen"
        _assert_well_formed(fake_ai, "openai", ["authorization"])


@pytest.mark.parametrize("setup", sorted(SETUPS))
async def test_provider_errors_are_shown_in_the_chat(tui, seed, fake_cloud, fake_ai, setup):
    provider, with_key, auth_headers = SETUPS[setup]
    label = PROVIDER_LABELS[provider]
    seed_byo(seed, fake_cloud, provider, fake_ai.url, signed_in=False, with_key=with_key)
    fake_ai.script(provider, failure(429, "Rate limit reached for requests"))
    async with tui() as t:
        await open_chat(t)
        await send(t, "Hello")
        assert await wait_for_reply(t) == [
            f"Error: {label} API error (429): Rate limit reached for requests"
        ]
        # The next message goes through.
        fake_ai.script(provider, reply("Back again."))
        await send(t, "Hello again")
        assert (await wait_for_reply(t))[-1] == "Back again."
        assert not busy(t)
        _assert_well_formed(fake_ai, provider, auth_headers)


async def test_switching_to_servonaut_ai_routes_the_chat_to_the_service(
    tui, seed, fake_cloud, fake_ai
):
    seed_byo(seed, fake_cloud, "openai", fake_ai.url, signed_in=True)
    fake_cloud.ai.script(ChatTurn.fixture("tokens_only"))
    async with tui() as t:
        await open_chat(t, prompt="AIProviderFirstRunModal")
        await t.click("#btn_pick_servonaut")
        await t.wait_for_toast("Provider preference set to servonaut.")
        await t.wait_until(lambda: t.focused_id() == "chat-input", desc="chat input focused")
        assert seed.read_config()["ai_provider"]["provider_preference"] == "servonaut"

        await send(t, "Hello")
        assert await wait_for_reply(t) == ["Hello world, how are you?"]
        assert len(fake_cloud.ai.chats()) == 1 and fake_ai.requests() == []


async def test_commands_from_your_own_model_stay_read_only(
    tui, seed, fake_cloud, fake_ai, journey
):
    """At the standard guard level the model runs allowlisted, read-only
    commands without a prompt; any other command is refused by the guard
    level before a prompt is shown and before it reaches the server."""
    seed_byo(
        seed, fake_cloud, "openai", fake_ai.url, signed_in=False,
        custom_servers=[web_1_server()],
    )
    web_1 = fleet.WEB_1
    seed_posix_os(seed.home, f"custom-{web_1.name}", web_1.provider)
    journey.shims.when("ssh", rf"{web_1.username}@{web_1.host} .*uptime", stdout=" up 3 days\n")
    fake_ai.script(
        "openai",
        tool_call("run_command", instance_id=web_1.name, command="uptime"),
        tool_call("run_command", instance_id=web_1.name, command="systemctl restart app"),
        reply("web-1 has been up for 3 days; I may not restart services."),
    )
    async with tui() as t:
        await open_chat(t)
        await send(t, "How is web-1?")
        assert (await wait_for_reply(t))[-1].startswith("web-1 has been up for 3 days")
        assert t.stack_names()[-1] == "InstanceListScreen"

        [ssh] = journey.shims.calls("ssh")
        assert ssh.argv[-1].endswith("uptime")
        _, after_uptime, after_restart = fake_ai.requests("openai")
        assert "up 3 days" in after_uptime["body"]["messages"][-1]["content"]
        assert after_restart["body"]["messages"][-1]["content"].startswith("Blocked:")


async def test_the_tool_level_is_shown_and_a_change_applies_to_the_next_call(
    tui, seed, fake_cloud, fake_ai, journey
):
    """The stats bar names the level this chat's tools run at. Lowering it
    (as the AI Chat settings save it) applies to the next turn, without a
    restart: the model is no longer offered commands, and one it asks for
    anyway is refused before it reaches the server. The guidance on saving
    server findings follows the offer: present while the model may save
    one, gone once the read-only level hides that tool."""
    seed_byo(
        seed, fake_cloud, "openai", fake_ai.url, signed_in=False,
        custom_servers=[web_1_server()],
    )
    web_1 = fleet.WEB_1
    seed_posix_os(seed.home, f"custom-{web_1.name}", web_1.provider)
    journey.shims.when("ssh", rf"{web_1.username}@{web_1.host} .*uptime", stdout=" up 3 days\n")
    uptime = tool_call("run_command", instance_id=web_1.name, command="uptime")
    fake_ai.script("openai", uptime, reply("Up 3 days."), uptime, reply("Not allowed now."))
    async with tui() as t:
        await open_chat(t)
        await send(t, "How long has web-1 been up?")
        assert (await wait_for_reply(t))[-1] == "Up 3 days."
        assert "Tools: standard" in stats(t)
        assert "Tool execution requires Servonaut AI." not in stats(t)
        assert len(journey.shims.calls("ssh")) == 1

        t.app.config_manager.update(chat_tool_guard_level="readonly")
        await send(t, "And now?")
        assert (await wait_for_reply(t))[-1] == "Not allowed now."
        assert "Tools: read-only" in stats(t)
        first, _, ask, refused = fake_ai.requests("openai")
        assert "remember_server_finding" in _offered_tools(first["body"])
        assert "Record what you learn" in _system_prompt(first["body"])
        assert "run_command" not in _offered_tools(ask["body"])
        assert "remember_server_finding" not in _offered_tools(ask["body"])
        assert "Record what you learn" not in _system_prompt(ask["body"])
        assert refused["body"]["messages"][-1]["content"].startswith("Blocked:")
        assert len(journey.shims.calls("ssh")) == 1


MEMORY_MARKER = "byo-memory-marker-4e11"
NOTES_MARKER = "byo-notes-marker-77c0"


async def _select_app_1(t) -> None:
    from servonaut.widgets.instance_table import InstanceTable

    await t.wait_until(
        lambda: fleet.APP_1.name in [row[1] for row in t.table_rows(InstanceTable)],
        desc="app-1 in the fleet table",
    )
    table = await t.focus_instance_table()
    target = [row[1] for row in t.table_rows(InstanceTable)].index(fleet.APP_1.name)
    while table.cursor_row != target:
        await t.press("down" if table.cursor_row < target else "up")
    assert table.get_selected_instance()["id"] == fleet.APP_1.instance_id


def _first_message_text(body: dict) -> str:
    if "contents" in body:  # Gemini
        return "".join(str(p.get("text") or "") for p in body["contents"][0]["parts"])
    messages = [m for m in body["messages"] if m.get("role") != "system"]
    content = messages[0].get("content")
    if isinstance(content, list):
        return "".join(str(b.get("text") or "") for b in content if isinstance(b, dict))
    return str(content or "")


def _system_text(provider: str, body: dict) -> str:
    if provider == "gemini":
        return "".join(str(p.get("text") or "") for p in body["systemInstruction"]["parts"])
    return str(body.get("system") or "") if provider == "anthropic" else _system_prompt(body)


#: The auth headers each provider's requests carry in this journey (Gemini
#: sends its key as a query parameter, so none).
MEMORY_AUTH = {"openai": ["authorization"], "anthropic": ["x-api-key"],
               "ollama": ["authorization"], "gemini": []}


@pytest.mark.parametrize("provider", ["openai", "anthropic", "ollama", "gemini"])
async def test_server_memory_is_a_data_message_never_the_system_prompt(
    tui, seed, fake_cloud, fake_ai, provider
):
    from servonaut.services.memory.trust_notices import (
        CHAT_MEMORY_DATA_GUIDANCE, MEMORY_DATA_MESSAGE_HEADER,
    )

    from e2e.harness.memory_seed import seed_memory, seed_notes

    seed_byo(
        seed, fake_cloud, provider, fake_ai.url, signed_in=False, preferred=True,
        chat_inject_server_memory_decision="allowed", chat_inject_server_memory=True,
        chat_inject_server_memory_version=2,
        chat_inject_server_memory_destinations=["*"],
    )
    seed_memory(seed.home, fleet.APP_1, {"services": {"nginx": MEMORY_MARKER}})
    seed_notes(seed.home, fleet.APP_1, annotations=f"Runbook {NOTES_MARKER}", finding="noted")
    fake_ai.script(provider, tool_call("list_instances"), reply(ANSWER))
    async with tui() as t:
        await _select_app_1(t)
        await open_chat(t)
        await send(t, "What runs on app-1?")
        assert await wait_for_reply(t) == [ANSWER]

    _assert_well_formed(fake_ai, provider, MEMORY_AUTH[provider])
    requests = fake_ai.requests(provider)
    assert len(requests) == 2  # the tool round and the answer
    for request in requests:
        body = request["body"]
        first = _first_message_text(body)
        assert first.startswith(MEMORY_DATA_MESSAGE_HEADER)
        assert MEMORY_MARKER in first and NOTES_MARKER in first
        system = _system_text(provider, body)
        assert MEMORY_MARKER not in system and NOTES_MARKER not in system
        assert '<CONTEXT name="server_memory' not in system
        assert CHAT_MEMORY_DATA_GUIDANCE in system
    # Nothing of the memory is saved in the chat history.
    saved = "".join(p.read_text() for p in (seed.home / ".servonaut" / "chats").glob("*.json"))
    assert "What runs on app-1?" in saved and MEMORY_MARKER not in saved and NOTES_MARKER not in saved


async def test_a_state_changing_tool_asks_first_and_a_no_leaves_it_unrun(
    tui, seed, fake_cloud, fake_ai
):
    from e2e.harness.ai_chat import audit_rows
    from e2e.harness.memory_seed import memory_root

    seed_byo(seed, fake_cloud, "openai", fake_ai.url, signed_in=False)
    note = {"instance_id": fleet.APP_1.instance_id, "title": "Disk nearly full", "body": "92% used"}
    fake_ai.script(
        "openai",
        tool_call("remember_server_finding", **note), reply("Not saved."),
        tool_call("remember_server_finding", **note), reply("Saved."),
    )
    async with tui() as t:
        await open_chat(t)
        await send(t, "Remember that the disk is nearly full")
        prompt = await t.wait_for_screen("ToolConfirmModal")
        assert plain(prompt.query_one("#tool_confirm_title")) == "remember_server_finding"
        assert len(fake_ai.requests("openai")) == 1  # waiting for the answer
        await t.press("n")
        assert (await wait_for_reply(t))[-1] == "Not saved."
        assert not list(memory_root(seed.home).rglob("findings/*.json"))

        await send(t, "Do save it")
        await t.wait_for_screen("ToolConfirmModal")
        await t.press("y")
        assert (await wait_for_reply(t))[-1] == "Saved."

    _first, declined, _again, approved = fake_ai.requests("openai")
    assert "the user declined remember_server_finding" in json.dumps(declined["body"]["messages"][-1])
    assert "finding_id" in json.dumps(approved["body"]["messages"][-1])
    assert len(list(memory_root(seed.home).rglob("findings/*.json"))) == 1
    reasons = [r["reason"] for r in audit_rows(seed.home, source="ai_chat")
               if r.get("provider") == "own_key"]
    assert reasons == ["user_declined", "user_approved"]


@pytest.mark.parametrize(
    ("tool", "arguments", "dialog"),
    [
        ("remember_server_finding", {"title": "t", "body": "b"}, "ToolConfirmModal"),
        ("run_command", {"command": "systemctl restart nginx"}, "DangerousToolConfirmModal"),
    ],
)
async def test_quitting_with_an_approval_prompt_open_runs_nothing(
    tui, seed, fake_cloud, fake_ai, tool, arguments, dialog
):
    from e2e.harness.memory_seed import memory_root

    seed_byo(
        seed, fake_cloud, "openai", fake_ai.url, signed_in=False,
        chat_tool_guard_level="dangerous",
    )
    fake_ai.script("openai", tool_call(tool, instance_id=fleet.APP_1.instance_id, **arguments), reply(ANSWER))
    async with tui() as t:  # leaving the block quits the app; a crashed worker fails it
        await open_chat(t)
        await send(t, "Do it")
        await t.wait_for_screen(dialog)

    assert len(fake_ai.requests("openai")) == 1  # the model was never told it ran
    assert not list(memory_root(seed.home).rglob("findings/*.json"))


async def test_allow_all_covers_the_rest_of_the_chat_and_a_new_chat_asks_again(
    tui, seed, fake_cloud, fake_ai
):
    """The real "Allow all for this chat" button: later yes/no tools of that
    conversation run without a prompt; a new conversation asks again."""
    from e2e.harness.ai_chat import audit_rows
    from e2e.harness.memory_seed import memory_root

    seed_byo(seed, fake_cloud, "openai", fake_ai.url, signed_in=False)

    def note(title: str) -> dict:
        return {"instance_id": fleet.APP_1.instance_id, "title": title, "body": "seen"}

    fake_ai.script(
        "openai",
        tool_call("remember_server_finding", **note("First")),
        tool_call("remember_server_finding", **note("Second")),
        reply("Saved both."),
        tool_call("remember_server_finding", **note("Third")),
        reply("Not saved."),
    )
    async with tui() as t:
        await open_chat(t)
        await send(t, "Remember both")
        await t.wait_for_screen("ToolConfirmModal")
        await t.click("#btn_tool_allow_all")
        # The second call of the conversation runs without a prompt.
        assert (await wait_for_reply(t))[-1] == "Saved both."
        assert len(list(memory_root(seed.home).rglob("findings/*.json"))) == 2

        await t.click("#btn-chat-new")
        await send(t, "Remember a third")
        await t.wait_for_screen("ToolConfirmModal")
        await t.press("n")
        assert (await wait_for_reply(t))[-1] == "Not saved."

    assert len(list(memory_root(seed.home).rglob("findings/*.json"))) == 2
    rows = [(r["reason"], r.get("approved_by")) for r in audit_rows(seed.home, source="ai_chat")
            if r.get("provider") == "own_key"]
    assert rows == [("user_approved", None), ("auto_approved", "chat"), ("user_declined", None)]


async def test_the_auto_approve_setting_runs_yes_no_tools_unasked(tui, seed, fake_cloud, fake_ai):
    """``chat_tool_auto_approve: standard`` in the saved config: a yes/no tool
    runs with no prompt, and the audit trail says the setting approved it."""
    from e2e.harness.ai_chat import audit_rows
    from e2e.harness.memory_seed import memory_root

    seed_byo(seed, fake_cloud, "openai", fake_ai.url, signed_in=False,
             chat_tool_auto_approve="standard")
    assert seed.read_config()["chat_tool_auto_approve"] == "standard"
    note = {"instance_id": fleet.APP_1.instance_id, "title": "Disk nearly full", "body": "92%"}
    fake_ai.script("openai", tool_call("remember_server_finding", **note), reply("Saved."))
    async with tui() as t:
        await open_chat(t)
        await send(t, "Remember it")
        assert (await wait_for_reply(t))[-1] == "Saved."
        assert t.screen_name() != "ToolConfirmModal"

    assert len(list(memory_root(seed.home).rglob("findings/*.json"))) == 1
    rows = [(r["reason"], r.get("approved_by")) for r in audit_rows(seed.home, source="ai_chat")
            if r.get("provider") == "own_key"]
    assert rows == [("auto_approved", "setting")]


OLD_WORDING = {
    "chat_inject_server_memory_decision": "allowed", "chat_inject_server_memory": True,
    "chat_inject_server_memory_version": 0,
}


@pytest.mark.parametrize("answer", ["allow", "keep", "escape"])
async def test_the_consent_question_holds_the_turn_until_it_is_answered(
    tui, seed, fake_cloud, fake_ai, answer
):
    """Consent accepted under the earlier wording: the next turn about a
    server asks about the current wording first. Nothing is sent and no other
    dialog opens until it is answered; the request then carries what the
    answer allows (notes only after Allow)."""
    from e2e.harness.memory_seed import seed_memory, seed_notes

    seed_byo(seed, fake_cloud, "openai", fake_ai.url, signed_in=False, preferred=True, **OLD_WORDING)
    seed_memory(seed.home, fleet.APP_1, {"services": {"nginx": MEMORY_MARKER}})
    seed_notes(seed.home, fleet.APP_1, annotations=f"Runbook {NOTES_MARKER}", finding="noted")
    fake_ai.script(
        "openai",
        tool_call("aws_stop_instance", instance_id=fleet.APP_1.instance_id, region=fleet.APP_1.region),
        reply("Not stopped."),
    )
    async with tui() as t:
        await _select_app_1(t)
        await open_chat(t)
        await send(t, "Stop app-1")
        await t.wait_for_screen("MemoryInjectionConsentModal")
        # The turn waits: nothing sent, and the consent dialog is the only one.
        assert fake_ai.requests("openai") == []
        dialogs = [n for n in t.stack_names() if n.endswith("Modal")]
        assert dialogs == ["MemoryInjectionConsentModal"], t.stack_names()
        if answer == "allow":
            await t.click("#btn_allow")
        elif answer == "keep":
            await t.click("#btn_deny")
        else:
            await t.press("escape")
        await t.wait_for_screen("ToolConfirmModal")
        assert "MemoryInjectionConsentModal" not in t.stack_names()
        await t.press("n")
        assert (await wait_for_reply(t))[-1] == "Not stopped."

    first = fake_ai.requests("openai")[0]["body"]
    memory = _first_message_text(first)
    assert MEMORY_MARKER in memory
    assert (NOTES_MARKER in memory) is (answer == "allow")
    saved = seed.read_config()
    # The answer is recorded for this chat's destination (its own provider);
    # the earlier wording still holds for the others.
    assert saved["chat_inject_server_memory_version"] == 0
    if answer == "allow":
        assert saved["chat_inject_server_memory_destinations"] == ["openai"]
    elif answer == "keep":
        assert saved["chat_inject_server_memory_declined_destinations"] == ["openai"]
        assert saved.get("chat_inject_server_memory_destinations", []) == []
    else:
        assert saved.get("chat_inject_server_memory_destinations", []) == []
        assert saved.get("chat_inject_server_memory_declined_destinations", []) == []
