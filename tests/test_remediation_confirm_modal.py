"""Enter in the typed field of the remediation confirm dialog."""

from __future__ import annotations

import pytest
from textual.app import App

from servonaut.screens.remediation_confirm import RemediationConfirmModal

_PREVIEW = {
    "action": "block_ip",
    "command": {"human": "ufw deny from 192.0.2.10"},
    "expires_at": "2030-01-01T00:00:00Z",
}


class _Host(App):
    def __init__(self, dry_run: bool = False) -> None:
        super().__init__()
        self.modal = RemediationConfirmModal(_PREVIEW, dry_run=dry_run)
        self.results: list = []

    def on_mount(self) -> None:
        self.push_screen(self.modal, self.results.append)


@pytest.mark.asyncio
@pytest.mark.parametrize("dry_run", [False, True])
async def test_enter_after_typing_run_focuses_execute_then_confirms(dry_run: bool) -> None:
    app = _Host(dry_run)
    async with app.run_test(headless=True) as pilot:
        await pilot.pause()
        await pilot.press(*"RUN")
        await pilot.press("enter")
        await pilot.pause()
        # The first Enter only moves focus: a habitual Enter never executes.
        assert app.results == []
        assert app.modal.focused is app.modal.query_one("#remediation_confirm_run")
        await pilot.press("enter")
        await pilot.pause()
        assert app.results == ["confirm"]


@pytest.mark.asyncio
async def test_enter_with_other_text_does_nothing() -> None:
    app = _Host()
    async with app.run_test(headless=True) as pilot:
        await pilot.pause()
        await pilot.press(*"ru")
        await pilot.press("enter")
        await pilot.pause()
        assert app.results == []
        assert app.screen is app.modal


@pytest.mark.asyncio
async def test_enter_on_empty_field_never_dry_runs() -> None:
    app = _Host()
    async with app.run_test(headless=True) as pilot:
        await pilot.pause()
        await pilot.press("enter")
        await pilot.pause()
        assert app.results == []


@pytest.mark.asyncio
async def test_ctrl_r_executes_only_once_run_is_typed() -> None:
    app = _Host()
    async with app.run_test(headless=True) as pilot:
        await pilot.pause()
        await pilot.press("ctrl+r")
        await pilot.pause()
        assert app.results == []
        await pilot.press(*"RUN")
        await pilot.press("ctrl+r")
        await pilot.pause()
        assert app.results == ["confirm"]


@pytest.mark.asyncio
async def test_ctrl_t_is_the_dry_run_and_is_not_offered_on_a_dry_run() -> None:
    app = _Host()
    async with app.run_test(headless=True) as pilot:
        await pilot.pause()
        await pilot.press("ctrl+t")
        await pilot.pause()
        assert app.results == ["dry_run"]
    app = _Host(dry_run=True)
    async with app.run_test(headless=True) as pilot:
        await pilot.pause()
        await pilot.press("ctrl+t")
        await pilot.pause()
        assert app.results == []
