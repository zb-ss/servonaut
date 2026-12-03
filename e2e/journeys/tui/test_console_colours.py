"""Journeys: the Console's Run tab draws the colours a server sends.

``web-1`` prints SGR colour codes; the stored line stays the plain text, the
colours are kept as spans, and no escape character is ever shown. A setting
turns the colours off for every tab.
"""

from __future__ import annotations

import pytest

from e2e.harness import console_screen as cs
from e2e.harness import remote_fleet

pytestmark = [pytest.mark.e2e_pr, pytest.mark.needs_sshd, pytest.mark.asyncio]

WEB_1 = remote_fleet.fleet.WEB_1
COMMAND = r"printf '\033[31mred\033[0m plain \033[1;38;5;208morange\033[0m\n'"
PLAIN = "red plain orange"


def _seed(seed, sshd, **config):
    remote_fleet.seed_web_1(sshd, seed, seed.home, **config)
    seed.cache([], fresh=True)


def _covering(spans, text: str, word: str) -> list:
    """The spans that cover the whole of *word* inside *text*."""
    start = text.index(word)
    return [s for s in spans if s[0] <= start and s[1] >= start + len(word)]


async def _run_printf(t) -> None:
    await cs.open_run(t, WEB_1.name)
    await cs.run_and_wait(t, COMMAND)
    await t.wait_until(lambda: PLAIN in cs.pane(t).lines, desc="the coloured line")


async def test_run_output_keeps_its_colours(tui, seed, journey, sshd):
    _seed(seed, sshd)

    async with tui() as t:
        await _run_printf(t)
        assert cs.pane(t).lines.count(PLAIN) == 1

        spans = cs.styled_ranges(t, PLAIN)
        red = _covering(spans, PLAIN, "red")
        assert red and red[0][2].foreground is not None
        assert red[0][2].foreground.kind == "basic"
        orange = _covering(spans, PLAIN, "orange")
        assert orange and orange[0][2].bold
        assert not _covering(spans, PLAIN, "plain")

        assert "\x1b" not in cs.pane(t).visible_text()
        assert "\x1b" not in cs.shown_text(t)

        # The filter sees the plain text: the echoed command and the output line match.
        await t.press("escape")
        await t.wait_until(lambda: cs.pane(t).output.has_focus, desc="output focus")
        await cs.open_filter(t, "plain")
        await t.wait_until(lambda: cs.filter_count(t).startswith("2 of "), desc="the echoed command and its output counted")
        assert PLAIN in cs.pane(t).visible_text().splitlines()


async def test_colours_can_be_turned_off(tui, seed, journey, sshd):
    _seed(seed, sshd, console_colours=False)

    async with tui() as t:
        await _run_printf(t)
        assert cs.pane(t).lines.count(PLAIN) == 1
        assert not cs.styled_ranges(t, PLAIN)
        assert "\x1b" not in cs.pane(t).visible_text()
