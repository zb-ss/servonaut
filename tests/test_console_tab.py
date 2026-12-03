"""ConsoleTab: buffering, pause, filter, unread, lifecycle."""

from __future__ import annotations

import asyncio
from typing import List

import pytest
from textual.app import App, ComposeResult

from servonaut.services.ssh_stream import StreamBatch
from servonaut.widgets.console_tab import ConsoleTab
from tests._async_bounds import wait_until


class FakeController:
    def __init__(self, lines: List[str] = (), ended: bool = False) -> None:
        self.pending = list(lines)
        self.ended = ended
        self.paused = False
        self.running = False
        self.returncode = 0
        self.duration = 1.5
        self.stopped_by_user = False
        self.started = 0
        self.stop_calls = 0
        self.drain_sizes: List[int] = []

    def start(self):
        self.started += 1
        self.running = True

    def drain(self, max_lines=10):
        take, self.pending = self.pending[:max_lines], self.pending[max_lines:]
        self.drain_sizes.append(len(take))
        done = self.ended and not self.pending
        if done:
            self.running = False
        return StreamBatch(lines=take, ended=done)

    def pause(self):
        self.paused = True

    def resume(self):
        self.paused = False

    def stop(self, timeout=3.0):
        self.stop_calls += 1
        self.running = False
        self.stopped_by_user = True


class Host(App):
    def __init__(self, tab: ConsoleTab) -> None:
        super().__init__()
        self.tab = tab
        self.changes: List[str] = []

    def compose(self) -> ComposeResult:
        yield self.tab

    def on_console_tab_state_changed(self, message: ConsoleTab.StateChanged) -> None:
        self.changes.append(message.tab_id)


def make_tab(**kwargs) -> ConsoleTab:
    return ConsoleTab("t1", "nginx", full_path="/var/log/x.log", **kwargs)


async def settle(pilot, seconds: float = 0.5) -> None:
    """Let flush ticks pass; only for checking that nothing arrived."""
    await asyncio.sleep(seconds)
    await pilot.pause()


@pytest.mark.asyncio
async def test_lines_flush_in_batches():
    tab = make_tab()
    fake = FakeController([f"l{i}" for i in range(25)])
    async with Host(tab).run_test() as pilot:
        tab.attach(fake)
        # A slow runner fits fewer flush ticks into any fixed wait.
        await wait_until(lambda: len(tab.lines) == 25)
        assert tab.lines == [f"l{i}" for i in range(25)]
        assert max(fake.drain_sizes) <= 10
        assert len([s for s in fake.drain_sizes if s]) >= 3


@pytest.mark.asyncio
async def test_pause_resume():
    tab = make_tab()
    fake = FakeController(["a", "b"])
    async with Host(tab).run_test() as pilot:
        tab.toggle_pause()  # nothing attached: no-op
        tab.attach(fake)
        tab.toggle_pause()
        assert fake.paused and tab.paused
        await settle(pilot, 0.3)
        assert tab.lines == []
        tab.toggle_pause()
        await wait_until(lambda: len(tab.lines) == 2)
        assert tab.lines == ["a", "b"]


@pytest.mark.asyncio
async def test_clear_and_visible_text():
    tab = make_tab()
    async with Host(tab).run_test() as pilot:
        for text in ("alpha", "beta", "alpine"):
            tab.write_line(text)
        assert tab.visible_text() == "alpha\nbeta\nalpine"
        tab.set_filter("alp", only_matching=True)
        assert tab.visible_text() == "alpha\nalpine"
        tab.set_filter("alp", only_matching=False)
        assert tab.visible_text() == "alpha\nbeta\nalpine"
        tab.clear()
        await pilot.pause()
        assert tab.visible_text() == "" and tab.lines == []


@pytest.mark.asyncio
async def test_count_text_and_match_jumping():
    tab = make_tab()
    async with Host(tab).run_test() as pilot:
        for text in ("one", "error a", "two", "error b", "three"):
            tab.write_line(text)
        tab.open_filter()
        await pilot.pause()
        tab.set_filter("ERROR")
        await pilot.pause()
        assert str(tab.query_one(".console-filter-count").render()) .strip() == "2 of 5"
        tab.next_match()
        assert tab.current_match_index == 1
        tab.next_match()
        assert tab.current_match_index == 3
        tab.next_match()
        assert tab.current_match_index == 1  # wraps
        tab.prev_match()
        assert tab.current_match_index == 3


@pytest.mark.asyncio
async def test_closing_filter_restores_lines():
    tab = make_tab()
    async with Host(tab).run_test() as pilot:
        for text in ("a1", "b2", "a3"):
            tab.write_line(text)
        tab.open_filter()
        tab.set_filter("a", only_matching=True)
        assert tab.visible_text() == "a1\na3"
        tab.close_filter()
        await pilot.pause()
        assert tab.visible_text() == "a1\nb2\na3"
        assert not tab.filter_open


@pytest.mark.asyncio
async def test_new_lines_while_filtered_are_counted_and_stream_continues():
    tab = make_tab()
    fake = FakeController()
    async with Host(tab).run_test() as pilot:
        tab.attach(fake)
        tab.set_filter("hit", only_matching=True)
        fake.pending = ["miss", "hit 1", "miss", "hit 2"]
        await wait_until(lambda: len(tab.lines) == 4)
        await pilot.pause()
        assert tab.visible_text() == "hit 1\nhit 2"
        assert tab._filter.count_text(tab.lines) == "2 of 4"
        assert "2 lines hidden by the filter" in str(tab.query_one(".console-status").render())
        assert not fake.paused and fake.stop_calls == 0


@pytest.mark.asyncio
async def test_unread_counting_and_reset():
    tab = make_tab()
    app = Host(tab)
    async with app.run_test() as pilot:
        tab.set_visible(False)
        tab.write_line("x")
        tab.write_line("y")
        await pilot.pause()
        assert tab.unread == 2
        assert "t1" in app.changes
        tab.set_visible(True)
        assert tab.unread == 0


@pytest.mark.asyncio
async def test_on_end_called_with_code_and_duration():
    tab = make_tab()
    fake = FakeController(["only"], ended=True)
    seen = []
    async with Host(tab).run_test() as pilot:
        tab.attach(fake, on_end=lambda *a: seen.append(a))
        await wait_until(lambda: bool(seen))
        await pilot.pause()
        assert seen == [(0, 1.5, False)]
        assert tab._timer is None
        assert "ended" in str(tab.query_one(".console-status").render())


@pytest.mark.asyncio
async def test_unmount_stops_controller_and_timer():
    tab = make_tab()
    fake = FakeController()
    async with Host(tab).run_test() as pilot:
        tab.attach(fake)
        assert tab._timer is not None
        await tab.remove()
        await pilot.pause()
        assert fake.stop_calls == 1
        assert tab._timer is None
        await tab.stop()  # idempotent
        assert fake.stop_calls == 1


@pytest.mark.asyncio
async def test_markup_renders_literally():
    tab = make_tab()
    async with Host(tab).run_test() as pilot:
        tab.write_line("[red]boom[/red] [@click=app.quit]x[/]")
        await pilot.pause()
        assert tab.visible_text() == "[red]boom[/red] [@click=app.quit]x[/]"
        rendered = "\n".join(strip.text for strip in tab.output.lines)
        assert "[red]boom[/red]" in rendered


@pytest.mark.asyncio
async def test_scrub_applies_to_local_lines_and_demo_toggle():
    state = {"on": True}

    def scrub(text: str) -> str:
        return text.replace("web-1", "host") if state["on"] else text

    tab = make_tab(scrub=scrub)
    async with Host(tab).run_test() as pilot:
        tab.write_line("ssh web-1")
        assert tab.lines == ["ssh host"]
        tab.refresh_after_demo_toggle()
        await pilot.pause()
        assert tab.lines == ["ssh host"]
