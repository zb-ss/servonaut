"""Mount the converted screens in a fresh interpreter and print their text.

Run as a child process: see ``tests/i18n/_child.py``.
"""

from __future__ import annotations

import asyncio
import json

from tests.i18n._child import screen_texts, warnings

from textual.app import App

from servonaut.screens import copy_mode
from servonaut.screens.scan_confirm import GlobalScanConfirmModal

copy_mode.copy_to_clipboard = lambda text: True


async def _collect() -> dict[str, object]:
    notices: list[str] = []
    result: dict[str, object] = {}

    class Host(App):
        def notify(self, message, **kwargs) -> None:
            notices.append(message)

    app = Host()
    async with app.run_test() as pilot:
        screen = copy_mode.CopyModeScreen("one line")
        await app.push_screen(screen)
        await pilot.pause()
        result["copy_mode"] = screen_texts(screen)
        screen.action_copy()
        screen.query_one("#copy-mode-text").select_all()
        screen.action_copy()
        copy_mode.copy_to_clipboard = lambda text: False
        screen.action_copy()
        await app.pop_screen()
        for count in (1, 3):
            modal = GlobalScanConfirmModal(count)
            await app.push_screen(modal)
            await pilot.pause()
            result[f"scan_{count}"] = screen_texts(modal)
            await app.pop_screen()
    result["notices"] = notices
    result["warnings"] = warnings
    return result


print(json.dumps(asyncio.run(_collect())))
