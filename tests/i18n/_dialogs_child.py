"""Mount the shared dialogs in a fresh interpreter and print their text.

Run as a child process: see ``tests/i18n/_child.py``. ``VALUES`` holds what
comes from outside the app; it is shown as it is in every language.
"""

from __future__ import annotations

import asyncio
import json
from collections import Counter

from tests.i18n._child import screen_texts, warnings

from markdown_it import MarkdownIt
from textual.app import App
from textual.widgets import Markdown

from servonaut.screens import help as help_screen
from servonaut.screens.backup_restore import BackupConfirmModal
from servonaut.screens.bug_report_consent_modal import BugReportConsentModal
from servonaut.screens.command_picker import CommandPickerModal, SaveCommandModal
from servonaut.screens.custom_servers import _CustomRenameConfirmModal
from servonaut.screens.files_dialogs import (
    DeleteConfirmModal, DeleteRow, MoveConfirmModal, MoveRow, NameInputModal,
    TransferDetailsModal,
)
from servonaut.screens.power_confirm import PowerActionConfirmModal
from servonaut.screens.same_server_modal import SameServerModal
from servonaut.screens.server_picker import ServerPickerModal
from servonaut.screens.snapshot_manager import ConfirmModal, LabelInputModal
from servonaut.screens.text_editor_modal import TextEditorModal
from servonaut.screens.theme_name_prompt import ThemeNamePromptScreen
from servonaut.screens.tool_confirm_modal import (
    AgentDangerousToolConfirmModal, AgentToolConfirmModal,
)
from servonaut.services.memory.private_address import PrivateMatch
from servonaut.widgets.upsell_modal import (
    BackendMaintenanceModal, BetaWaitlistModal, UpsellModal,
)

SERVER = "web [bold]1[/bold]"
VALUES = [SERVER, "/srv/a", "db-1", "9 KB", "10.0.0.5:22 · ssh"]

_MATCH = PrivateMatch(
    team_slug="acme", team_name="Acme", own_id="i-1", own_name=SERVER, own_host="10.0.0.5",
    own_port=22, own_kind="ssh", shared_name="db-1", shared_host="10.0.0.5", shared_port=22,
    shared_kind="ssh",
)


class _Host(App):
    """The two attributes of the real app that the dialogs read."""

    demo_mode = False
    redaction_service = None


def _power(action: str) -> PowerActionConfirmModal:
    return PowerActionConfirmModal(
        action=action, server_name=SERVER, provider="AWS", consequence="",
    )


def _dialogs() -> dict[str, object]:
    return {
        **{f"power {a}": _power(a) for a in (
            "Stop", "Reboot", "Shut down", "Power off", "Software reset",
        )},
        "same server": SameServerModal(_MATCH),
        "delete here": DeleteConfirmModal([DeleteRow("/srv/a", "9 KB")], "", is_local=True),
        "delete there": DeleteConfirmModal([DeleteRow("/srv/a", "9 KB")] * 2, SERVER),
        "move": MoveConfirmModal([MoveRow("/srv/a", "9 KB")], "/srv/a", "/srv/b", ""),
        "name": NameInputModal("", initial="/srv/a", mode="path"),
        "transfer details": TransferDetailsModal("/srv/a", "", "/srv/b", ""),
        "theme name": ThemeNamePromptScreen("db-1", frozenset(), frozenset()),
        "snapshot label": LabelInputModal("", initial="db-1"),
        "snapshot confirm": ConfirmModal("", ""),
        "backup confirm": BackupConfirmModal(""),
        "commands": CommandPickerModal([], []),
        "save command": SaveCommandModal("uptime"),
        "bug report": BugReportConsentModal(),
        "agent request": AgentToolConfirmModal("db-1", seconds=30),
        "agent typed request": AgentDangerousToolConfirmModal("db-1", seconds=30),
        "rename server": _CustomRenameConfirmModal(SERVER, "db-1", []),
        "servers": ServerPickerModal([]),
        "editor": TextEditorModal(""),
        **{f"upsell {key}": UpsellModal(key) for key in ("memory_sync", "teams", "other")},
        "waitlist": BetaWaitlistModal(),
        "maintenance": BackendMaintenanceModal(),
    }


def _manual_shape() -> dict[str, int]:
    """How often each kind of block occurs in the manual once it is drawn."""
    blocks = Counter(
        token.tag or token.type
        for token in MarkdownIt("gfm-like").parse(help_screen.build_help_text())
        if token.nesting >= 0 and token.type != "inline"
    )
    return dict(sorted(blocks.items()))


async def _help_topics(app: App, pilot) -> dict[str, bool]:
    """Whether each topic a screen can ask for leads to its own section."""
    screen = help_screen.HelpScreen()
    await app.push_screen(screen)
    await pilot.pause()
    contents = screen.query_one(Markdown).table_of_contents
    headings = {header_id: title for _, title, header_id in contents}
    found = {
        # The test language pads a heading with characters Markdown reads as marks.
        topic: _letters(headings.get(help_screen._topic_header_id(contents, topic), ""))
        == _letters(help_screen._HELP_SECTIONS[topic][0])
        for topic in sorted(set(help_screen._SCREEN_TOPICS.values()) - {None})
    }
    await app.pop_screen()
    return found


def _letters(text: str) -> str:
    return "".join(char for char in text if char.isalpha())


async def _collect() -> dict[str, object]:
    app = _Host()
    shown: dict[str, object] = {}
    async with app.run_test(size=(160, 50)) as pilot:
        for name, dialog in _dialogs().items():
            await app.push_screen(dialog)
            await pilot.pause()
            shown[name] = screen_texts(dialog)
            await app.pop_screen()
        topics = await _help_topics(app, pilot)
    return {
        "dialogs": shown, "values": VALUES, "topics": topics,
        "manual": _manual_shape(), "warnings": warnings,
    }


print(json.dumps(asyncio.run(_collect())))
