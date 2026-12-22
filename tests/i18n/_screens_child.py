"""Mount the converted screens in a fresh interpreter and print their text.

Run as a child process: the screens translate as they are imported, so the
language has to be installed before that, exactly as at start-up.
"""

from __future__ import annotations

import asyncio
import json
import logging

from servonaut.i18n import install_configured_language

warnings: list[str] = []


class _Collect(logging.Handler):
    def emit(self, record: logging.LogRecord) -> None:
        warnings.append(record.getMessage())


logging.getLogger("servonaut.i18n").addHandler(_Collect())
install_configured_language(None)

from textual.app import App  # noqa: E402
from textual.widgets import Button, Static  # noqa: E402

import servonaut.app  # noqa: E402, F401
from servonaut.screens import copy_mode  # noqa: E402
from servonaut.screens.scan_confirm import GlobalScanConfirmModal  # noqa: E402
from servonaut.widgets.dialogs import DialogFrame  # noqa: E402
from servonaut.widgets.safe_header import SafeHeader  # noqa: E402

copy_mode.copy_to_clipboard = lambda text: True


def _screen_texts(screen) -> dict[str, object]:
    # Textual's Screen adds bindings of its own, which are not ours to translate.
    keys = {binding.key for binding in type(screen).BINDINGS}
    own = [
        widget for widget in screen.query("Static, Button")
        if not any(isinstance(node, SafeHeader) for node in widget.ancestors_with_self)
    ]
    return {
        "buttons": [str(w.label) for w in own if isinstance(w, Button)],
        "statics": [
            str(w.render()) for w in own
            if isinstance(w, Static) and str(w.render()).strip()
        ],
        "titles": [
            str(f.border_title) for f in screen.query(DialogFrame) if f.border_title
        ],
        "bindings": [
            active.binding.description
            for key, active in screen.active_bindings.items()
            if active.node is screen and key in keys
        ],
    }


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
        result["copy_mode"] = _screen_texts(screen)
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
            result[f"scan_{count}"] = _screen_texts(modal)
            await app.pop_screen()
    result["notices"] = notices
    result["warnings"] = warnings
    return result


print(json.dumps(asyncio.run(_collect())))
