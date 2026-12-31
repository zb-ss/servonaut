"""The waits that scenario steps share."""
from __future__ import annotations

import asyncio

import pytest
from textual.app import App
from textual.events import Focus
from textual.screen import ModalScreen
from textual.widgets import Input

from tests._async_bounds import wait_for_focus, wait_until


class _SlowInput(Input):
    """An input that handles the focus only once *release* is set."""

    def __init__(self) -> None:
        super().__init__()
        self.release = asyncio.Event()

    async def _on_focus(self, event: Focus) -> None:
        await self.release.wait()


class _Dialog(ModalScreen[None]):
    def compose(self):
        yield _SlowInput()


@pytest.mark.asyncio
async def test_the_wait_for_the_focus_lasts_until_the_input_has_acted_on_it() -> None:
    app: App[None] = App()
    async with app.run_test():
        dialog = _Dialog()
        app.push_screen(dialog)
        await wait_until(lambda: isinstance(app.focused, _SlowInput) and app.focused.has_focus)
        field = dialog.query_one(_SlowInput)
        looked: list[bool] = []

        def shown() -> bool:
            looked.append(app.screen is dialog)
            return looked[-1]

        waiting = asyncio.create_task(wait_for_focus(app, shown, Input))
        await wait_until(lambda: any(looked))
        too_early = waiting.done()
        field.release.set()  # before anything can fail: the app waits for the input when it closes
        await waiting
        assert not too_early

        field.value = "Office safe"
        answered = asyncio.Event()
        field.call_later(answered.set)
        await answered.wait()
        assert field.selection.is_empty  # selected by nothing that was still to come
