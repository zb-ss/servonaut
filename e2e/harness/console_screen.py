"""Driver helpers for the Console screen journeys.

Everything that reaches into the screen's widgets lives here, so a journey
reads as what a user does (run a command, follow a log, switch tab, filter)
and a change in the screen's internals is fixed in one place. Waits are
conditions, never fixed times.
"""

from __future__ import annotations

import asyncio
import os
from typing import Any, Optional

from e2e.harness.pilot import JourneyTimeout

RUN_TAB_ID = "console_run_tab"
EXIT_MARKS = ("✓ exit", "✗ exit", "■ stopped")


# ---------------------------------------------------------------------------
# Reading the screen
# ---------------------------------------------------------------------------


def plain(widget: Any) -> str:
    """The text a Label or Static shows, without its styling."""
    rendered = widget.render()
    return getattr(rendered, "plain", None) or str(rendered)


def console(t: Any) -> Any:
    """The topmost ConsoleScreen (a dialog may be showing above it)."""
    for screen in reversed(t.app.screen_stack):
        if type(screen).__name__ == "ConsoleScreen":
            return screen
    raise AssertionError(f"no Console on the stack: {t.stack_names()}")


def tab_labels(t: Any) -> list[str]:
    """Labels of the tab row, left to right (badge and pause mark included)."""
    return [str(tab.label) for tab in console(t).query_one("#console_tabs").query("Tab")]


def tab_label(t: Any, tab_id: str) -> str:
    return str(console(t).query_one("#console_tabs").get_tab(tab_id).label)


def pane(t: Any, tab_id: str = RUN_TAB_ID) -> Any:
    """The ConsoleTab behind *tab_id*."""
    return console(t)._panes[tab_id]


def active_tab_id(t: Any) -> str:
    return console(t)._active_tab_id()


def active(t: Any) -> Any:
    """The ConsoleTab that is showing."""
    return console(t)._active()


def stream_tab_ids(t: Any) -> list[str]:
    """Ids of every tab except Run, in the order they were added."""
    return [tab_id for tab_id in console(t)._panes if tab_id != RUN_TAB_ID]


def tab_id_for(t: Any, title: str) -> str:
    """The id of the stream tab titled *title*."""
    for tab_id in stream_tab_ids(t):
        if pane(t, tab_id).title == title:
            return tab_id
    raise AssertionError(f"no tab titled {title!r}; have {[pane(t, i).title for i in stream_tab_ids(t)]}")


def text_of(t: Any, tab_id: Optional[str] = None) -> str:
    """Everything one tab's buffer holds, one line per row (default: the showing tab)."""
    target = active(t) if tab_id is None else pane(t, tab_id)
    return "\n".join(target.lines)


def shown_text(t: Any, tab_id: Optional[str] = None) -> str:
    """What the tab draws in its output area (the filter can hide lines)."""
    target = active(t) if tab_id is None else pane(t, tab_id)
    return t.log_text(target.output)


def prompt(t: Any) -> str:
    return plain(console(t).query_one("#console_prompt"))


def filter_count(t: Any, tab_id: Optional[str] = None) -> str:
    target = active(t) if tab_id is None else pane(t, tab_id)
    return plain(target.query_one(".console-filter-count"))


def styled_ranges(t: Any, text: str, tab_id: str = RUN_TAB_ID) -> list[Any]:
    """The SGR spans stored for the buffered line equal to *text* (empty if none).

    Each span is ``(start, end, style)`` over the stored plain line.
    """
    for line, _kind, spans in pane(t, tab_id)._entries:
        if line == text:
            return list(spans)
    raise AssertionError(f"no buffered line {text!r}; have {pane(t, tab_id).lines[-5:]}")


def exit_lines(t: Any) -> list[str]:
    """The Run tab's finished-command lines ('✓ exit 0 · 0.3 s'), oldest first."""
    return [line for line in pane(t).lines if line.startswith(EXIT_MARKS)]


# ---------------------------------------------------------------------------
# Opening and driving
# ---------------------------------------------------------------------------


async def open_run(t: Any, name: str) -> Any:
    """From the fleet list: select *name*, press ``c``, wait for the Run input."""
    await t.wait_and_select_instance(name)
    await t.press("c")
    return await wait_run_ready(t)


async def wait_run_ready(t: Any) -> Any:
    screen = await t.wait_for_screen("ConsoleScreen")
    await t.wait_until(lambda: t.focused_id() == "console_input", desc="command input focus")
    return screen


async def run(t: Any, command: str) -> int:
    """Type *command* in the Run input and press Enter.

    Returns the number of finished-command lines before the run, for
    :func:`wait_exit`.
    """
    before = len(exit_lines(t))
    await t.wait_until(lambda: t.focused_id() == "console_input", desc="command input focus")
    await t.type(command)
    await t.press("enter")
    return before


async def wait_exit(t: Any, before: int, *, text: str = "") -> str:
    """Wait for the Run tab to print one more finished-command line; return it.

    *text* (for example ``"exit 0"``) must be in that line.
    """
    def finished() -> Optional[str]:
        lines = exit_lines(t)
        if len(lines) > before and text in lines[before]:
            return lines[before]
        return None

    return await t.wait_until(finished, desc=f"an exit line containing {text!r}")


async def run_and_wait(t: Any, command: str, *, text: str = "exit 0") -> str:
    """Run *command* on the Run tab and return its exit line."""
    before = await run(t, command)
    return await wait_exit(t, before, text=text)


async def show_tab(t: Any, tab_id: str) -> None:
    """Click a tab in the tab row, as a user does."""
    await t.click(f"#console_tabs #{tab_id}")
    await t.wait_until(lambda: active_tab_id(t) == tab_id, desc=f"tab {tab_id} showing")
    target = pane(t, tab_id)
    await t.wait_until(lambda: target._visible, desc=f"tab {tab_id} visible")


async def follow_from_picker(t: Any, query: str, path: str) -> str:
    """With the log picker open, filter to *path* and pick it; returns the new tab's id."""
    await t.wait_for_screen("LogPickerModal")
    await t.wait_until(lambda: t.focused_id() == "log_picker_search", desc="picker search focus")
    known = set(stream_tab_ids(t))
    await t.type(query)
    options = t.on_screen("#log_picker_list")
    await t.wait_until(
        lambda: [
            str(options.get_option_at_index(i).prompt).strip()
            for i in range(options.option_count)
            if str(options.get_option_at_index(i).prompt).strip().startswith("/")
        ] == [path],
        desc=f"picker filtered to {path}",
    )
    await t.press("down", "enter")
    await t.wait_for_screen("ConsoleScreen")
    new = await t.wait_until(
        lambda: [i for i in stream_tab_ids(t) if i not in known],
        desc=f"a tab following {path}",
    )
    return new[0]


async def wait_lines(t: Any, tab_id: str, *needles: str) -> None:
    """Wait until the tab's buffer holds every needle."""
    await t.wait_until(
        lambda: all(n in text_of(t, tab_id) for n in needles),
        desc=f"{needles} in tab {tab_id}; has {pane(t, tab_id).lines[-5:]}",
    )


async def wait_queued(t: Any, tab_id: str, count: int = 1) -> None:
    """Wait until a paused stream has *count* lines held back (nothing was dropped)."""
    controller = pane(t, tab_id).controller
    await t.wait_until(
        lambda: len(controller._buffer) >= count,
        desc=f"{count} lines held back while paused",
    )


async def open_filter(t: Any, query: str) -> None:
    """Press ``/`` on the showing tab, type *query* and move focus to the output."""
    target = active(t)
    await t.press("slash")
    await t.wait_until(lambda: target.filter_open, desc="filter bar open")
    await t.wait_until(lambda: target.query_one(".console-filter-input").has_focus,
                       desc="filter input focus")
    await t.type(query)
    await t.press("enter")
    await t.wait_until(lambda: target.output.has_focus, desc="output focus")


# ---------------------------------------------------------------------------
# What is running on the server
# ---------------------------------------------------------------------------


def server_tails(name: str) -> list[int]:
    """Process ids of ``tail`` processes that name the file *name* (a unique base name).

    The sandbox's remote commands are ordinary local processes, so a live
    ``tail -f`` on the "server" shows in ``/proc``.
    """
    found = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            with open(f"/proc/{entry}/cmdline", "rb") as handle:
                argv = handle.read().split(b"\0")
        except OSError:
            continue
        words = [a.decode("utf-8", "replace") for a in argv if a]
        if (
            words
            and os.path.basename(words[0]) == "tail"
            and any(name in word for word in words[1:])
        ):
            found.append(int(entry))
    return found


async def wait_no_tail(t: Any, name: str, *, timeout: float = 20.0) -> None:
    """Wait until no process on the server follows *name*."""
    await t.wait_until(
        lambda: not server_tails(name), timeout=timeout,
        desc=f"no tail process for {name} (still {server_tails(name)})",
    )


async def wait_no_tail_after_exit(name: str, *, timeout: float = 20.0) -> None:
    """Wait until no process on the server follows *name*, once the app has exited.

    The server ends the tail a moment after the app closes its SSH session, and
    the app's pilot can no longer run frames, so this polls the server alone.
    """
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while server_tails(name):
        if loop.time() >= deadline:
            raise JourneyTimeout(
                f"timed out after {timeout:.0f}s waiting for no tail process for {name} "
                f"(still {server_tails(name)})"
            )
        await asyncio.sleep(0.02)


async def wait_tail(t: Any, name: str) -> list[int]:
    """Wait until a process on the server follows *name*; return its ids."""
    return await t.wait_until(lambda: server_tails(name), desc=f"a tail process for {name}")


def commands_containing(sshd: Any, user: str, *needles: str) -> list[str]:
    """Commands the server received from *user* that contain every needle."""
    return [c for c in sshd.target.commands(user=user) if all(n in c for n in needles)]
