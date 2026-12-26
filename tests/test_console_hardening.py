"""Console hardening: bounded flood, start failures, ANSI output, Esc, demo toggle."""
from __future__ import annotations

from types import SimpleNamespace
from typing import List

import pytest
from textual.widgets import Tabs
from textual.widgets._tabs import Underline

import servonaut.widgets.console_tab as console_tab_module
from servonaut.screens.console import RUN_TAB_ID
from servonaut.services.ssh_stream import StreamController
from servonaut.widgets.console_tab import PAUSE_MARK
from tests._async_bounds import wait_until
from tests.test_console_screen import Factory, Host, follow, open_console, run_lines, submit
from tests.test_console_tab import FakeController, Host as TabHost, make_tab, settle


def _refuse(*args, **kwargs):
    raise FileNotFoundError("ssh")


@pytest.mark.asyncio
async def test_command_tab_buffer_stays_bounded_and_flushes_stay_short(monkeypatch) -> None:
    cap = 500
    tab = make_tab(max_lines=cap)
    controller = FakeController([f"line {i}" for i in range(30000)], ended=True)
    sizes: List[int] = []
    drained: List[int] = []
    original = tab._flush
    # A clock that moves one budget-third per reading: the flush must stop
    # after its budget however fast or slow the machine is. A stopwatch here
    # measured the CI runner's load, not the flush.
    clock = SimpleNamespace(now=0.0)

    def tick() -> float:
        clock.now += console_tab_module.FLUSH_TIME_BUDGET / 3
        return clock.now

    # Only the widget's clock: asyncio keeps reading the real one.
    monkeypatch.setattr(console_tab_module, "time", SimpleNamespace(monotonic=tick))

    def counted_flush() -> None:
        before = len(controller.pending)
        original()
        drained.append(before - len(controller.pending))
        sizes.append(len(tab._entries))

    async with TabHost(tab).run_test() as pilot:
        tab._cancel_timer()
        tab.attach(controller, stream_stderr=True)
        tab._cancel_timer()
        tab._timer = tab.set_interval(0.01, counted_flush)
        await wait_until(lambda: not controller.running, timeout=60)
        await pilot.pause()
        assert max(sizes) <= cap
        assert tab.lines[-1] == "line 29999"
        # Three chunks fit the budget (one more for float rounding at the
        # deadline); without the budget the first flush would drain all 30000.
        assert max(drained) <= 4 * console_tab_module.COMMAND_LINES_PER_FLUSH
        assert len(drained) > 30000 // (4 * console_tab_module.COMMAND_LINES_PER_FLUSH)


@pytest.mark.asyncio
async def test_failure_to_start_is_shown_in_a_command_tab() -> None:
    tab = make_tab()
    ended: List[tuple] = []
    controller = StreamController(["ssh", "host"], spawn=_refuse)
    async with TabHost(tab).run_test() as pilot:
        tab.attach(controller, stream_stderr=True, on_end=lambda *a: ended.append(a))
        await wait_until(lambda: bool(ended))
        assert any("Error starting stream" in line for line in tab.lines)
        assert ended[0][0] is None and ended[0][2] is False


@pytest.mark.asyncio
async def test_run_tab_prints_a_failure_line_not_stopped_when_ssh_cannot_start() -> None:
    def factory(argv, *, scrub=None):
        return StreamController(argv, scrub=scrub, spawn=_refuse)

    app = Host(factory)  # type: ignore[arg-type]
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_console(app, pilot)
        await submit(pilot, screen, "uptime")
        await wait_until(lambda: any("failed" in line for line in run_lines(screen)))
        lines = run_lines(screen)
        assert any("Error starting stream" in line for line in lines)
        assert not any("stopped" in line for line in lines)


@pytest.mark.asyncio
async def test_colour_and_link_sequences_are_stripped_from_output() -> None:
    raw = "\x1b[32mgreen\x1b[0m \x1b]8;;https://example.invalid\x07link\x1b]8;;\x07 \x1b[1;31mred\x1b[m"
    tab = make_tab()
    async with TabHost(tab).run_test() as pilot:
        tab.attach(FakeController([raw], ended=True), stream_stderr=True)
        await settle(pilot, 0.4)
        assert tab.lines == ["green link red"]
        tab.set_filter("link")
        assert tab.visible_text() == "green link red"
        rendered = "\n".join(strip.text for strip in tab.output.lines)
        assert "\x1b" not in rendered and "[32m" not in rendered


@pytest.mark.asyncio
async def test_second_escape_while_leaving_pops_one_screen() -> None:
    app = Host(Factory(lambda c: {"ended": False}))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_console(app, pilot)
        depth = len(app.screen_stack)
        screen.action_back()
        screen.action_back()
        await wait_until(lambda: len(app.screen_stack) < depth)
        await pilot.pause()
        await pilot.pause()
        assert len(app.screen_stack) == depth - 1


@pytest.mark.asyncio
async def test_lines_buffered_before_the_demo_toggle_are_scrubbed_when_shown() -> None:
    state = {"on": False}

    def scrub(text: str) -> str:
        return text.replace("web-1", "host") if state["on"] else text

    tab = make_tab(scrub=scrub)
    controller = FakeController(["ssh web-1"], ended=False)
    async with TabHost(tab).run_test() as pilot:
        tab.attach(controller)
        tab.toggle_pause()  # the line is read while demo mode is off
        state["on"] = True
        tab.refresh_after_demo_toggle()
        tab.toggle_pause()
        await settle(pilot, 0.3)
        assert tab.lines == ["ssh host"]


@pytest.mark.asyncio
async def test_a_late_tab_activation_does_not_reset_the_unread_count() -> None:
    app = Host(Factory(lambda c: {"ended": False}))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_console(app, pilot)
        tab_id = await follow(screen, "/var/log/syslog")
        screen._show_tab(RUN_TAB_ID)
        pane = screen._panes[tab_id]
        pane._append_many([("x", "plain")])
        assert pane.unread == 1
        tabs = screen.query_one("#console_tabs", Tabs)
        screen.on_tabs_tab_activated(Tabs.TabActivated(tabs, tabs.get_tab(tab_id)))
        assert pane.unread == 1 and screen._active_tab_id() == RUN_TAB_ID


@pytest.mark.asyncio
async def test_known_fleet_names_are_redacted_in_lines_and_on_toggle() -> None:
    state = {"on": False}
    tab = make_tab(scrub=lambda text: text)
    host = TabHost(tab)
    host.redact_display_text = (  # type: ignore[attr-defined]
        lambda text: text.replace("web-1", "demo-host") if state["on"] else text
    )
    async with host.run_test() as pilot:
        tab.write_line("ssh web-1")
        assert tab.lines == ["ssh web-1"]
        state["on"] = True
        tab.refresh_after_demo_toggle()
        assert tab.lines == ["ssh demo-host"]
        tab.attach(FakeController(["hostname web-1"], ended=True), stream_stderr=True)
        await settle(pilot, 0.4)
        assert tab.lines[-1] == "hostname demo-host"


@pytest.mark.asyncio
async def test_refreshing_a_full_tab_redacts_and_draws_each_line_once() -> None:
    """A demo-mode switch on a full tab is one pass over its lines, never a pass per line.

    Counted rather than timed: a stopwatch fails on a busy machine.
    """
    tab = make_tab(max_lines=5000, scrub=lambda text: text)
    host = TabHost(tab)
    host.redact_display_text = lambda text: text.replace("web-1", "demo-host")  # type: ignore[attr-defined]
    async with host.run_test():
        tab._append_many([(f"line {i} web-1", "plain") for i in range(5000)])
        redacted: List[str] = []
        drawn: List[object] = []
        redact, write = tab._redact, tab.output.write

        def counting_redact(text: str) -> str:
            redacted.append(text)
            return redact(text)

        def counting_write(content: object, *args: object, **kwargs: object) -> object:
            drawn.append(content)
            return write(content, *args, **kwargs)

        tab._redact = counting_redact  # type: ignore[method-assign]
        tab.output.write = counting_write  # type: ignore[method-assign]
        tab.refresh_after_demo_toggle()

    assert len(redacted) == 5000
    assert len(drawn) == 5000
    assert tab.visible_text().splitlines()[-1] == "line 4999 demo-host"


def _underline_span(tabs: Tabs) -> tuple:
    underline = tabs.query_one(Underline)
    return underline.highlight_start, underline.highlight_end


def _active_tab_span(tabs: Tabs) -> tuple:
    active = tabs.query_one("#tabs-list > Tab.-active")
    return active.virtual_region.shrink(active.styles.gutter).column_span


@pytest.mark.asyncio
async def test_the_underline_follows_the_active_tab_when_an_earlier_tab_grows() -> None:
    """A pause mark on an earlier tab moves the active tab: the underline moves with it.

    Tabs can place its underline before the screen lays out the wider tab, as
    on a busy machine. The batch holds the layout back to make that order certain.
    """
    factory = Factory(lambda c: {"ended": False, "lines": ["a"]})
    app = Host(factory)
    app.animation_level = "none"
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_console(app, pilot)
        syslog_id = await follow(screen, "/var/log/syslog")
        await follow(screen, "/var/log/auth.log")
        tabs = screen.query_one("#console_tabs", Tabs)
        await wait_until(lambda: _underline_span(tabs) == _active_tab_span(tabs))
        before = _active_tab_span(tabs)
        syslog_tab = tabs.get_tab(syslog_id)
        with app.batch_update():
            screen._panes[syslog_id].toggle_pause()
            await wait_until(lambda: PAUSE_MARK in syslog_tab.label_text)
            for _ in range(5):  # let Tabs place the underline while the layout waits
                await pilot.pause()
        await wait_until(lambda: _active_tab_span(tabs) != before)
        await wait_until(lambda: _underline_span(tabs) == _active_tab_span(tabs))


@pytest.mark.asyncio
async def test_match_cursor_survives_a_full_tab_trimming_old_lines() -> None:
    tab = make_tab(max_lines=10)
    async with TabHost(tab).run_test():
        tab._append_many([(f"hit {i}", "plain") for i in range(10)])
        tab.set_filter("hit")
        tab.next_match()
        tab.next_match()
        assert tab.current_match_index == 1
        tab._append_many([("hit 10", "plain")])  # one old line falls off
        assert tab.current_match_index == 0
        tab._append_many([("hit 11", "plain")])  # the current line itself falls off
        assert tab.current_match_index is None


@pytest.mark.asyncio
async def test_escape_under_a_screen_opened_while_leaving_leaves_once_it_is_closed() -> None:
    from textual.screen import ModalScreen

    app = Host(Factory(lambda c: {"ended": False}))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await open_console(app, pilot)
        depth = len(app.screen_stack)
        original = screen._stop_everything
        covering = ModalScreen()

        async def slow_stop() -> None:
            await app.push_screen(covering, wait_for_dismiss=False)
            await original()

        screen._stop_everything = slow_stop  # type: ignore[method-assign]
        screen.action_back()
        await wait_until(lambda: screen._pending_close is not None)
        assert app.screen_stack[-2:] == [screen, covering]
        covering.dismiss()
        await wait_until(lambda: len(app.screen_stack) == depth - 1)
        assert screen not in app.screen_stack


@pytest.mark.asyncio
async def test_nested_escape_sequences_never_reach_the_strips() -> None:
    tab = make_tab()
    async with TabHost(tab).run_test() as pilot:
        tab.attach(FakeController(["a\x1b\x1b[0m[31mb"], ended=True), stream_stderr=True)
        await settle(pilot, 0.4)
        rendered = "\n".join(strip.text for strip in tab.output.lines)
        assert "\x1b" not in rendered and "\x1b" not in tab.visible_text()
