"""The recovery-key dialog keeps its actions inside its frame on small terminals."""

from __future__ import annotations

from typing import Sequence

import pytest
from textual.app import App
from textual.pilot import Pilot
from textual.screen import Screen
from textual.widget import Widget
from textual.widgets import Button, Static

from servonaut.screens.vault import VaultRecoveryConfirmModal
from servonaut.styles import CSS_FILES
from servonaut.widgets.dialogs.frame import DialogBody
from tests._async_bounds import wait_until

KEY = "SVRK1-" + "ABCD-" * 12 + "ABCDE"
HINT = "Press Cancel to leave without a recovery key."


class _Host(App):
    CSS_PATH = CSS_FILES


async def _wait_for_settled_layout(
    pilot: Pilot, screen: Screen, widgets: Sequence[Widget], rounds: int = 50,
) -> None:
    """Return once the screen's classes and the widgets' regions stop changing.

    The size's layout class arrives with the screen's resize and moves the
    action row; measuring after a fixed number of frames can catch the row
    before it settles on a slow runner.
    """
    await wait_until(lambda: pilot.app.screen is screen and all(widget.region for widget in widgets))
    previous = None
    for _ in range(rounds):
        current = (frozenset(screen.classes), tuple(widget.region for widget in widgets))
        if current == previous:
            return
        previous = current
        await pilot.pause()
    raise AssertionError("the dialog layout never settled")


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [(80, 24), (80, 25), (80, 26), (80, 27), (80, 28), (80, 29), (160, 27), (100, 28), (100, 30), (160, 50)])
async def test_actions_and_hint_stay_inside_the_frame(size: tuple[int, int]) -> None:
    app = _Host()
    async with app.run_test(size=size) as pilot:
        screen = VaultRecoveryConfirmModal(KEY, cancel_hint=HINT)
        await app.push_screen(screen)
        actions = (
            screen.query_one("#vault_recovery_cancel", Button),
            screen.query_one("#vault_recovery_confirm", Button),
            screen.query_one("#vault_recovery_cancel_hint", Static),
        )
        frame = screen.query_one("#vault_recovery_confirm_modal")
        await _wait_for_settled_layout(pilot, screen, (frame, *actions))
        inner = frame.region.shrink(frame.styles.gutter)
        assert screen.region.contains_region(frame.region), (frame.region, screen.region)
        for widget in actions:
            assert widget.region.height > 0, widget.id
            assert inner.contains_region(widget.region), (widget.id, widget.region, inner)


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [(80, 28), (100, 30), (100, 33), (100, 38), (100, 39), (160, 50)])
async def test_the_whole_key_is_in_view_without_scrolling(size: tuple[int, int]) -> None:
    app = _Host()
    async with app.run_test(size=size) as pilot:
        screen = VaultRecoveryConfirmModal(KEY, cancel_hint=HINT)
        await app.push_screen(screen)
        body = screen.query_one(DialogBody)
        key = screen.query_one("#vault_recovery_key", Static)
        await _wait_for_settled_layout(pilot, screen, (body, key))
        assert body.region.contains_region(key.region), (key.region, body.region)
        assert body.max_scroll_y == 0
