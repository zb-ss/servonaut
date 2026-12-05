"""Console leaves out ssh's note about a saved host key, and still shows its failures.

On a first connection OpenSSH (``StrictHostKeyChecking=accept-new``) saves the
server's host key and says "Warning: Permanently added ... to the list of known
hosts." The command still runs, so the note says nothing the user has to act
on; next to the command's output it would read like a problem.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, List

import pytest
from textual.strip import Strip

from servonaut.screens.console import RUN_TAB_ID
from servonaut.utils.ssh_utils import is_known_hosts_notice
from tests._async_bounds import wait_until
from tests.test_console_demo_login import (
    _custom_server,
    _FinishedSsh,
    _host,
    _SpawningFactory,
)
from tests.test_console_screen import open_console, run_lines, submit

SAVED_KEY = "Warning: Permanently added '[10.0.0.5]:2222' (ED25519) to the list of known hosts."
REFUSED = "deploy@10.0.0.5: Permission denied (publickey)."


def _ssh(log: str, stdout: bytes, returncode: int):
    """A fake spawn: ssh writes *log* to its private log (-E), the command prints *stdout*."""
    def spawn(argv: Any, *args: Any, **kwargs: Any) -> _FinishedSsh:
        argv = [str(part) for part in argv]
        Path(argv[argv.index("-E") + 1]).write_text(log + "\n")
        return _FinishedSsh(stdout=stdout, stderr=b"", returncode=returncode)
    return spawn


async def _lines_after(log: str, stdout: bytes = b"", returncode: int = 0) -> List[Strip]:
    host = _host(_custom_server(), demo=False, factory=None)
    host.factory = _SpawningFactory(_ssh(log, stdout, returncode))
    async with host.run_test(headless=True, size=(160, 50)) as pilot:
        screen = await open_console(host, pilot)
        await submit(pilot, screen, "uptime")
        await wait_until(
            lambda: any(line.startswith(("✓ exit", "✗ exit")) for line in run_lines(screen)),
        )
        await pilot.pause()
        return list(screen._panes[RUN_TAB_ID].output.lines)


def _line(lines: List[Strip], text: str) -> Strip:
    return next(strip for strip in lines if text in strip.text)


def _is_red(strip: Strip) -> bool:
    """Whether some text is drawn in the theme's error colour (a reddish hue)."""
    for segment in strip:
        colour = segment.style.color if segment.style is not None else None
        if colour is None or not segment.text.strip():
            continue
        # Named ANSI colours have no triplet of their own: resolve them.
        red, green, blue = colour.get_truecolor()
        if red > green and red > blue:
            return True
    return False


@pytest.mark.asyncio
async def test_a_saved_host_key_note_is_left_out() -> None:
    lines = await _lines_after(SAVED_KEY, stdout=b" 10:00:00 up 3 days, load average: 0.00\n")

    assert not any("Permanently added" in strip.text for strip in lines)
    assert any("up 3 days" in strip.text for strip in lines)


@pytest.mark.asyncio
async def test_a_failure_after_the_note_is_still_shown_in_red() -> None:
    lines = await _lines_after(f"{SAVED_KEY}\n{REFUSED}", returncode=255)

    assert not any("Permanently added" in strip.text for strip in lines)
    assert _is_red(_line(lines, "Permission denied"))


@pytest.mark.asyncio
async def test_ssh_failures_are_still_shown_in_red() -> None:
    lines = await _lines_after(REFUSED, returncode=255)

    assert _is_red(_line(lines, "Permission denied"))


@pytest.mark.parametrize("line, expected", [
    (SAVED_KEY, True),
    ("Warning: Permanently added 'web-1,10.0.0.5' (ECDSA) to the list of known hosts.", True),
    ("  " + SAVED_KEY + "  ", True),
    ("Warning: the ECDSA host key for 'web-1' differs from the key for the IP address '10.0.0.5'", False),
    ("WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!", False),
    (REFUSED, False),
    ("", False),
])
def test_only_the_saved_host_key_note_counts_as_a_notice(line: str, expected: bool) -> None:
    assert is_known_hosts_notice(line) is expected


@pytest.mark.asyncio
async def test_the_servers_output_is_shown_as_text_not_markup() -> None:
    planted = "[link=https://evil.example]https://docs.example.com[/link] [bold]x[/bold] [/oops]"
    lines = await _lines_after("", stdout=planted.encode() + b"\n")

    # The log may wrap the line; read it back whole.
    shown = " ".join(strip.text.strip() for strip in lines if strip.text.strip())
    assert planted in shown
    # No hidden link: what the line says is all it is.
    assert all(
        segment.style is None or not segment.style.link for strip in lines for segment in strip
    )
