"""Every value the services report has its own words in the chat and on the team pages.

The pages look the words up in tables. A value without an entry would be shown
as the service spells it, whatever the language.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from typing import get_args, get_type_hints

import pytest

from servonaut.config.schema import AppConfig
from servonaut.screens import ai_conversations_screen, team_management
from servonaut.services import ai_conversations, chat_tools
from servonaut.services.ai_balance import AIHostedBalance
from servonaut.services.ai_tool_bridge import ToolResult
from servonaut.services.team_config_subset import diff_against_local
from servonaut.widgets import chat_panel, chat_tool_result


def test_every_state_of_a_chat_has_words() -> None:
    assert set(ai_conversations_screen._STATUS_WORDS) == set(ai_conversations._VALID_STATUSES)


def test_every_age_of_a_chat_has_words() -> None:
    now = datetime.now(timezone.utc)
    chats = [SimpleNamespace(updated_at=(now - timedelta(days=days)).isoformat()) for days in range(40)]
    groups = ai_conversations_screen.AIConversationsScreen._group_by_date(SimpleNamespace(), chats)
    assert set(groups) <= set(ai_conversations_screen._GROUP_WORDS)


def test_every_outcome_of_a_tool_has_words() -> None:
    outcomes = get_args(get_type_hints(ToolResult)["status"])
    assert outcomes and set(outcomes) == set(chat_tool_result._STATUS_WORDS)


def test_every_level_of_the_chat_tools_has_words() -> None:
    assert set(chat_panel._TOOL_GUARD_LABELS) == set(chat_tools._VALID_GUARD_LEVELS)


@pytest.mark.parametrize("state", ["ok", "degraded", "blocked", "something new", None])
def test_every_state_of_the_balance_has_words(state: str | None) -> None:
    balance = AIHostedBalance({"state": state})
    # In English the chat and the command line say the same.
    assert chat_panel._BALANCE_STATES.get(balance.state, "") == balance.state_label


@pytest.mark.parametrize("display", [
    {}, {"member_limit": "$5.00"}, {"member_limit": "$5.00", "member_spent": "$1.00"}, {"member_spent": "$1.00"},
])
def test_the_limit_of_a_member_reads_as_on_the_command_line(display: dict[str, str]) -> None:
    balance = AIHostedBalance({"display": display})
    assert chat_panel._member_limit(balance) == balance.member_limit_summary()


def test_every_section_of_a_team_config_has_words() -> None:
    sections = set(diff_against_local(AppConfig(), {}, shared_servers=[])["removed"])
    assert sections == set(team_management._SECTION_NAME)


def test_every_role_a_person_can_choose_has_words() -> None:
    chosen = {role for _, role in team_management._ROLE_OPTIONS}
    assert chosen == set(team_management._ROLE_CHANGED)
    assert chosen | {"owner"} == set(team_management._ROLE_NAME)
