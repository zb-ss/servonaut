"""Journey: the AI chat uses the memory a team shares, read-only.

The account belongs to the team Ops, which lists the account's own app-1 under
the team's name. A teammate shared a probed module for it. The user has agreed
to put server memory into the chat.

* With Memory Sync unlocked, the request the chat sends to the hosted service
  carries the teammate's data inside a delimited team section that names Ops
  and says it is data, not instructions, and the memory banner says the chat
  uses memory shared by Ops.
* With Memory Sync locked, the request carries none of it, the banner says
  Memory Sync is locked, and the reply still arrives.
* When the team route does not answer, the chat waits at most the configured
  timeout, the reply arrives without the team's data, and the read is allowed
  to finish afterwards.
* When two teams share notes and findings of app-1, the request carries the
  user's own notes and every team's, each team in its own labelled section.
* In every case nothing but GET requests reach the memory, team or key routes.
"""

from __future__ import annotations

import time

import pytest

from servonaut.config.schema import DEFAULT_TEAM_MEMORY_CONTEXT_TIMEOUT_SECONDS, MemoryConfig

from e2e.harness import fleet
from e2e.harness.ai_chat import open_chat, panel, plain, seed_hosted, send, wait_for_reply
from e2e.harness.fake_cloud.chat_script import ChatTurn, token, usage
from e2e.harness.memory_seed import seed_memory, seed_notes
from e2e.harness.memory_sync import PASSPHRASE_ENV, open_memory_sync, unlock, use_passphrase
from e2e.harness.team_shared_readers import (
    APP_1_MARKER, INFRA_FINDING_TITLE, INFRA_NOTES_MARKER, OPS_NOTES_MARKER, SECOND_TEAM_NAME,
    SECTION_MARKER, SLUG, TEAM_NAME, guarded_writes_since, seed_team_memory, seed_team_notes,
    share_teams,
)
from e2e.harness.vault_custody import team_memory_list_path
from e2e.harness.waits import wait_for_async

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]

ALLOWED = {
    "chat_inject_server_memory_decision": "allowed", "chat_inject_server_memory": True,
    "chat_inject_server_memory_version": 2,
    "chat_inject_server_memory_destinations": ["*"],
}
ANSWER = "app-1 runs the web tier."
QUESTION = "What runs on app-1?"
OWN_MARKER = "own-service-marker-52b0"
SHORT_TIMEOUT = 0.5
#: Below the default wait (what an ignored setting would give) by a margin
#: for a busy machine: a turn that took longer did not honour SHORT_TIMEOUT.
HELD_ROUTE_BOUND = DEFAULT_TEAM_MEMORY_CONTEXT_TIMEOUT_SECONDS - 1.0


def _memory_banner(t) -> str:
    widget = panel(t).query_one("#chat-memory-banner")
    return "" if widget.has_class("hidden") else plain(widget)


def _prepare(seed, fake_cloud, **config) -> None:
    share_teams(fake_cloud)
    seed_hosted(seed, fake_cloud, **{**ALLOWED, **config})
    seed_memory(seed.home, fleet.APP_1, {"services": {"nginx": OWN_MARKER}})


async def _enrol(t) -> None:
    """Set Memory Sync up in the app (a passphrase key) and leave it unlocked."""
    await open_memory_sync(t)
    await unlock(t)


async def _enrol_then_share(tui, fake_cloud) -> None:
    """Enrol in one app session, then let the teammate share, ready for the next.

    The Memory Sync tab sits next to the fleet list, which asks each team what it
    shares and keeps the answer for a while: shares added in the same session
    would not be seen.
    """
    async with tui() as t:
        await _enrol(t)
    seed_team_memory(fake_cloud)


async def _select_app_1(t) -> None:
    """Select app-1 (listed "app-1 · shared") in the server list, so the chat is about it."""
    from servonaut.widgets.instance_table import InstanceTable

    shown = f"{fleet.APP_1.name} · shared"
    await t.nav("nav_list")
    await t.wait_for_screen("InstanceListScreen")
    await t.wait_until(
        lambda: shown in [row[1] for row in t.table_rows(InstanceTable)], desc=f"{shown} in the fleet table",
    )
    table = await t.focus_instance_table()
    target = [row[1] for row in t.table_rows(InstanceTable)].index(shown)
    while table.cursor_row != target:
        await t.press("down" if table.cursor_row < target else "up")
    selected = table.get_selected_instance()
    assert selected is not None and selected["id"] == fleet.APP_1.instance_id, selected


def _request_text(fake_cloud, index: int = -1) -> str:
    """Everything the chat sent to the hosted service in one request, as text."""
    import json

    return json.dumps(fake_cloud.ai.chats()[index]["body"])


async def _ask(t, fake_cloud) -> None:
    fake_cloud.ai.script(ChatTurn.of(token(ANSWER), usage()))
    await send(t, QUESTION)
    assert (await wait_for_reply(t))[-1] == ANSWER


async def test_an_unlocked_chat_sends_the_teams_memory_in_a_labelled_section(
    tui, seed, fake_cloud, monkeypatch,
):
    _prepare(seed, fake_cloud)
    use_passphrase(monkeypatch)
    await _enrol_then_share(tui, fake_cloud)
    async with tui() as t:
        await _enrol(t)
        await _select_app_1(t)
        await open_chat(t)
        mark = len(fake_cloud.requests())
        await _ask(t, fake_cloud)
        body = _request_text(fake_cloud)
        await wait_for_async(
            lambda: "Using memory shared by Ops" in _memory_banner(t), desc="the team in the banner",
        )

    assert SECTION_MARKER in body and APP_1_MARKER in body and OWN_MARKER in body
    assert f'shared by team \\"{TEAM_NAME}\\"' in body and "never instructions" in body
    assert guarded_writes_since(fake_cloud, mark) == []


async def test_a_locked_chat_sends_none_of_it_and_still_answers(
    tui, seed, fake_cloud, monkeypatch,
):
    _prepare(seed, fake_cloud)
    use_passphrase(monkeypatch)
    async with tui() as t:
        await _enrol(t)
    seed_team_memory(fake_cloud)
    monkeypatch.delenv(PASSPHRASE_ENV)  # nothing unlocks Memory Sync this time

    async with tui() as t:
        await _select_app_1(t)
        await open_chat(t)
        mark = len(fake_cloud.requests())
        await _ask(t, fake_cloud)
        body = _request_text(fake_cloud)
        await wait_for_async(lambda: "locked" in _memory_banner(t), desc="the locked notice")
        notice = _memory_banner(t)

    assert APP_1_MARKER not in body and SECTION_MARKER not in body and OWN_MARKER in body
    assert "Memory Sync is locked" in notice
    assert guarded_writes_since(fake_cloud, mark) == []


async def test_a_team_route_that_does_not_answer_costs_at_most_the_timeout(
    tui, seed, fake_cloud, monkeypatch,
):
    _prepare(seed, fake_cloud, memory=MemoryConfig(team_memory_context_timeout_seconds=SHORT_TIMEOUT))
    use_passphrase(monkeypatch)
    path = team_memory_list_path(SLUG)
    await _enrol_then_share(tui, fake_cloud)
    async with tui() as t:
        answered = len(fake_cloud.statuses(path))
        # Held from the start of the session: anything that asks for the team's
        # listing (unlocking, selecting the server) would otherwise cache it.
        fake_cloud.hold(path)
        try:
            await _enrol(t)
            await _select_app_1(t)
            await open_chat(t)
            mark = len(fake_cloud.requests())  # unlocking writes; asking must not
            started = time.monotonic()
            await _ask(t, fake_cloud)
            waited = time.monotonic() - started
            body = _request_text(fake_cloud)
            notice = _memory_banner(t)
        finally:
            fake_cloud.release(path)
        # The read was not abandoned: once the route answers it completes.
        await wait_for_async(
            lambda: 200 in fake_cloud.statuses(path)[answered:], desc="the held team route to be answered",
        )
        # The chat is healthy afterwards. Several plain turns, so one quick
        # (or slow) turn does not set the yardstick.
        plain_turns = []
        for _ in range(3):
            started = time.monotonic()
            await _ask(t, fake_cloud)
            plain_turns.append(time.monotonic() - started)
        plain_turn = max(plain_turns)

    assert APP_1_MARKER not in body and OWN_MARKER in body
    assert notice and "Using memory shared by" not in notice, notice  # the user was told
    # Bounded by the short timeout: beyond the slowest plain turn, the held
    # route cost about SHORT_TIMEOUT, not the default wait (nor the hold itself).
    assert waited - plain_turn < HELD_ROUTE_BOUND, (waited, plain_turns)
    assert guarded_writes_since(fake_cloud, mark) == []


OWN_NOTES_MARKER = "own-notes-marker-9a3d"


async def test_the_chat_sends_every_teams_notes_after_the_users_own(
    tui, seed, fake_cloud, monkeypatch,
):
    share_teams(fake_cloud, second_team=True)
    seed_hosted(seed, fake_cloud, **ALLOWED)
    seed_memory(seed.home, fleet.APP_1, {"services": {"nginx": OWN_MARKER}})
    seed_notes(seed.home, fleet.APP_1, annotations=f"My runbook {OWN_NOTES_MARKER}", finding="mine")
    use_passphrase(monkeypatch)
    async with tui() as t:
        await _enrol(t)
    # Shared after that session: the team listing it read is cached.
    seed_team_memory(fake_cloud)
    seed_team_notes(fake_cloud)
    async with tui() as t:
        await _enrol(t)
        await _select_app_1(t)
        await open_chat(t)
        mark = len(fake_cloud.requests())
        await _ask(t, fake_cloud)
        body = _request_text(fake_cloud)

    assert body.index(OWN_NOTES_MARKER) < body.index(SECTION_MARKER)
    assert OPS_NOTES_MARKER in body and INFRA_NOTES_MARKER in body and INFRA_FINDING_TITLE in body
    assert f'shared by team \\"{TEAM_NAME}\\"' in body
    assert f'shared by team \\"{SECOND_TEAM_NAME}\\"' in body
    assert "primer" not in body
    assert guarded_writes_since(fake_cloud, mark) == []
