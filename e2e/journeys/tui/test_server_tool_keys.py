"""Journeys: the keys b, t, c and l open the server tools from the fleet list and the server page.

``web-1`` is a custom server on the loopback SSH target. ``b`` and ``t`` open
Files for it, ``c`` opens the Console on its Run tab and ``l`` opens the
Console with the log picker; the server page also has the digits 1, 2, 4 and
6 and a toolbar of Fleet, Files, Console and SSH connect. The old inline
browse region is gone from the server page.
"""

from __future__ import annotations

import pytest

from e2e.harness import console_screen as cs
from e2e.harness import files_screen as fs
from e2e.harness import remote_fleet

pytestmark = [pytest.mark.e2e_pr, pytest.mark.needs_sshd, pytest.mark.asyncio]

WEB_1 = remote_fleet.fleet.WEB_1
TOOLBAR = ["← Fleet", "Files", "Console", "SSH connect"]


def _seed(seed, sshd) -> None:
    sshd.target.remote.write(f"/home/{WEB_1.username}/notes.txt", "notes\n")
    sshd.target.remote.write("/var/log/app/ticker.log", "tick\n")
    remote_fleet.seed_web_1(sshd, seed, seed.home)
    seed.cache([], fresh=True)


async def _leave(t, origin: str) -> None:
    """Press Esc until *origin* shows again (a first Esc may only move focus or close a dialog)."""
    for _ in range(4):
        if t.screen_name() == origin:
            return
        await t.press("escape")
        await t.settle(2)
    await t.wait_for_screen(origin)


async def _files_for_web_1(t, origin: str) -> None:
    screen = await t.wait_for_screen("FilesScreen")
    assert screen._ends["remote"].instance["name"] == WEB_1.name
    await fs.wait_listing(t, "remote")
    await _leave(t, origin)


async def _console_for_web_1(t, origin: str, *, picker: bool) -> None:
    screen = await t.wait_for_screen("ConsoleScreen") if not picker else None
    if picker:
        await t.wait_for_screen("LogPickerModal")
        screen = cs.console(t)
    assert screen._instance["name"] == WEB_1.name
    assert cs.active_tab_id(t) == cs.RUN_TAB_ID
    assert cs.tab_labels(t) == ["Run"]
    if picker:
        await t.press("escape")
        await t.wait_for_screen("ConsoleScreen")
    else:
        await t.wait_until(lambda: t.focused_id() == "console_input", desc="command input focus")
    await _leave(t, origin)


async def test_keys_from_the_fleet_list(tui, seed, journey, sshd):
    _seed(seed, sshd)

    async with tui() as t:
        await t.wait_and_select_instance(WEB_1.name)
        for key in ("b", "t"):
            await t.press(key)
            await _files_for_web_1(t, "InstanceListScreen")
        await t.press("c")
        await _console_for_web_1(t, "InstanceListScreen", picker=False)
        await t.press("l")
        await _console_for_web_1(t, "InstanceListScreen", picker=True)


async def test_keys_and_toolbar_on_the_server_page(tui, seed, journey, sshd):
    _seed(seed, sshd)

    async with tui() as t:
        await t.wait_and_select_instance(WEB_1.name)
        await t.press("enter")
        await t.wait_for_screen("ServerActionsScreen")
        page = "ServerActionsScreen"

        # The toolbar: Fleet, Files, Console, SSH connect, and no inline browse.
        row = t.on_screen("#action_buttons")
        labels = [
            " ".join(str(b.label).split()) for b in row.query("ActionButton")
        ]
        assert [b.id for b in row.query("ActionButton")] == [
            "btn_back", "btn_files", "btn_console", "btn_ssh",
        ]
        for wanted, label in zip(TOOLBAR, labels):
            assert wanted in label, (wanted, labels)
        assert not list(t.screen.query("#sa-inline"))
        assert not list(t.screen.query("RemoteTree"))

        # Keys: b, t, 1 and 4 open Files; c and 2 the Run tab; l and 6 the picker.
        for key in ("b", "t", "1", "4"):
            await t.press(key)
            await _files_for_web_1(t, page)
        for key in ("c", "2"):
            await t.press(key)
            await _console_for_web_1(t, page, picker=False)
        for key in ("l", "6"):
            await t.press(key)
            await _console_for_web_1(t, page, picker=True)

        # The toolbar buttons do the same by click.
        await t.click("#btn_files")
        await _files_for_web_1(t, page)
        await t.click("#btn_console")
        await _console_for_web_1(t, page, picker=False)
        assert not list(t.screen.query("#sa-inline"))
