"""Open the team and AI screens and dialogs, press their buttons and print the text.

Run as a child process with one of ``PARTS``: see ``tests/i18n/_child.py`` and ``tests/i18n/_crawl.py``.
"""

from __future__ import annotations

import asyncio
import json
import sys
from collections.abc import Callable
from typing import Any

from tests.i18n._child import screen_texts, warnings

from textual.screen import Screen
from textual.widgets import Button, TabbedContent

from servonaut.screens import ai_analysis
from servonaut.screens.ai_analysis import AIAnalysisScreen
from servonaut.screens.ai_conversations_screen import AIConversationsScreen
from servonaut.screens.ai_fallback_prompt_modal import AIFallbackPromptModal
from servonaut.screens.ai_picker_modal import AIEmptyStateModal, AIProviderFirstRunModal
from servonaut.screens.ai_topup_modal import AITopUpModal
from servonaut.screens.team_management import TeamManagementScreen
from servonaut.screens.team_share_confirm import ShareServersConfirmModal
from servonaut.utils.platform_utils import set_clipboard_writer
from tests.i18n._crawl import Pages, idle, shown_now, walk
from tests.i18n._team_ai_samples import FLEET, OWNED, SERVICE_WORDS, VALUES, Host

LOG_LINES = "line-1\nline-2\n"


async def _view_team(_app: Host, _pilot: Any, page: Screen) -> None:
    page.query_one("#btn_view_team", Button).press()


def _member(number: int) -> Callable:
    async def choose(app: Host, pilot: Any, page: Screen) -> None:
        await _view_team(app, pilot, page)
        await idle(app, pilot)
        page.query_one("#members_table").move_cursor(row=number - 1)

    return choose


def _tab(tab: str) -> Callable:
    async def choose(_app: Host, _pilot: Any, page: Screen) -> None:
        page.query_one(TabbedContent).active = tab

    return choose


PAGES: dict[str, Callable[[], Screen]] = {
    "teams": TeamManagementScreen,
    "team, owner": TeamManagementScreen,
    "team, admin": TeamManagementScreen,
    "team, invited": TeamManagementScreen,
    "team, invitation expired": TeamManagementScreen,
    "analysis": lambda: AIAnalysisScreen(LOG_LINES, dict(OWNED)),
    "analysis, empty": AIAnalysisScreen,
    "chats, cloud": AIConversationsScreen,
    "chats, local": AIConversationsScreen,
}
PARTS = {
    "teams1": ["teams", "team, owner"], "teams2": ["team, admin", "team, invited"],
    "teams3": ["team, invitation expired"], "ai": ["analysis", "analysis, empty", "chats, cloud", "chats, local"],
}
TEAM_AI = Pages(
    PAGES,
    typed={"email": "user-5@example.net", "team_name": "team-3", "port": "2222", "username": "user-1", "description": "note-1",
           "filter": "line"},
    begin={
        **{f"team, {who}": _member(number) for number, who in enumerate(("owner", "admin", "invited", "invitation expired"), 1)},
        "chats, cloud": _tab("tab_cloud"), "chats, local": _tab("tab_local"),
    },
    answers={
        "ShareServersConfirmModal": [{"name": "web-1", "hostname": "9.9.9.9"}, {"name": "db-1", "hostname": "9.9.9.10"}],
        "BulkActionModal": ["0"], "_ExportPathModal": "/srv/app/chat-1.md", "LogPickerModal": "/srv/app/app.log",
        "AddPathModal": "/srv/app/old.log",
    },
    leading_away=("back", "cancel", "open_login", "connect_shared", "add_custom", "conn_settings"),
)
DIALOGS: dict[str, Callable[[], Screen]] = {
    "first run": lambda: AIProviderFirstRunModal("openai"),
    "first run, ollama": lambda: AIProviderFirstRunModal("ollama", base_url="http://localhost:11434"),
    "no provider": AIEmptyStateModal,
    "fallback": lambda: AIFallbackPromptModal(["ollama", "openai", "anthropic", "gemini"], reason="note-1"),
    "fallback, none": lambda: AIFallbackPromptModal([]),
    "top-up": AITopUpModal,
    "top-up, billing": lambda: AITopUpModal(reason="note-1", show_billing_action=True),
    "share": lambda: ShareServersConfirmModal("team-1", FLEET, skipped_existing=1, skipped_no_address=2),
}


async def _collect(part: str) -> dict[str, object]:
    app = Host()
    shown: dict[str, object] = {}
    async with app.run_test(size=(160, 50)) as pilot:
        for name in PARTS[part]:
            await walk(TEAM_AI, app, pilot, name, shown)
        for name, make in (DIALOGS.items() if part == "ai" else ()):
            app.start_over()
            dialog = make()
            await app.push_screen(dialog)
            await idle(app, pilot)
            shown[name] = {**shown_now(app), **screen_texts(dialog)}
            app.pop_screen()
            await idle(app, pilot)
    return {"dialogs": shown, "values": VALUES, "service_words": SERVICE_WORDS, "warnings": warnings}


async def _read_log(_command: list[str], **_options: Any) -> tuple[bytes, bytes]:
    return LOG_LINES.encode(), b""


if __name__ == "__main__":
    # Nothing outside the test is reached.
    ai_analysis.run_ssh_subprocess = _read_log
    set_clipboard_writer(lambda _text: False)  # the app keeps the text instead
    print(json.dumps(asyncio.run(_collect(sys.argv[1]))))
