"""Console colours: SGR spans are drawn beside the plain stored line."""

from __future__ import annotations

from typing import Any, List

import pytest
from rich.color import ColorType
from rich.style import Style
from rich.terminal_theme import TerminalTheme
from rich.text import Text

from servonaut.utils.markup import inert_text
from servonaut.utils.output_filter import strip_ansi
from servonaut.widgets.console_tab import ConsoleTab
from tests.test_console_tab import Host, make_tab

ESC = "\x1b"
RED = f"{ESC}[31m"
RESET = f"{ESC}[0m"

HOSTILE = [
    f"{RED}error{RESET} plain",
    f"{ESC}[1;38;5;196mhot{RESET}",
    f"{ESC}[38;2;1;2;3;48;5;21mrgb{RESET}",
    f"{ESC}]0;title\x07after title",
    f"{ESC}]8;;http://x.example\x07link text{ESC}]8;;\x07 end",
    f"{ESC}[2Kerase{ESC}[1A up",
    f"bell\x07 and {ESC}[32mgreen\x00nul{RESET}",
    "\x9b31mC1 red\x9b0m",
    "no escapes at all",
    f"{ESC}[" + "9" * 5000 + "mboom",
]


class _StyleConsole:
    def get_style(self, style: Any, default: Any = None) -> Any:
        return style if isinstance(style, Style) else Style.parse(str(style))


_CONSOLE: Any = _StyleConsole()


def feed(tab: ConsoleTab, *raw: str, kind: str = "plain") -> None:
    tab._append_many([tab._item(line, kind) for line in raw])


def record_writes(tab: ConsoleTab) -> List[Text]:
    written: List[Text] = []
    real = tab.output.write

    def write(content: Any, *args: Any, **kwargs: Any) -> Any:
        written.append(content)
        return real(content, *args, **kwargs)

    tab.output.write = write  # type: ignore[method-assign]
    return written


def style_at(text: Text, offset: int) -> Style:
    return text.get_style_at_offset(_CONSOLE, offset)


@pytest.mark.asyncio
async def test_a_red_line_is_drawn_red_and_stored_plain() -> None:
    tab = make_tab()
    async with Host(tab).run_test():
        written = record_writes(tab)
        feed(tab, f"{RED}boom{RESET} ok")
        assert tab.lines == ["boom ok"]
        text = written[-1]
        assert text.plain == "boom ok"
        assert style_at(text, 0).color.type is ColorType.STANDARD
        assert style_at(text, 0).color.number == 1
        assert style_at(text, 5).color is None


@pytest.mark.asyncio
@pytest.mark.parametrize("raw", HOSTILE)
async def test_plain_text_is_the_same_with_colours_on_and_off(raw: str) -> None:
    expected = inert_text(strip_ansi(raw))
    results = []
    for on in (True, False):
        tab = make_tab(colours=lambda on=on: on)
        async with Host(tab).run_test():
            feed(tab, raw, "other")
            tab.set_filter("e")
            results.append((tab.lines, tab.visible_text(), tab._filter.count_text(tab.lines)))
            assert tab.lines[0] == expected
    assert results[0] == results[1]


@pytest.mark.asyncio
async def test_no_escape_byte_reaches_the_output() -> None:
    tab = make_tab()
    async with Host(tab).run_test():
        written = record_writes(tab)
        feed(tab, *HOSTILE)
        tab.refresh_after_demo_toggle()
        assert written
        for text in written:
            assert "\x1b" not in text.plain and "\x9b" not in text.plain


@pytest.mark.asyncio
async def test_filter_highlight_wins_over_the_colours() -> None:
    tab = make_tab()
    async with Host(tab).run_test():
        written = record_writes(tab)
        feed(tab, f"{RED}find me{RESET}")
        tab.set_filter("find")
        text = written[-1]
        assert style_at(text, 0).bgcolor.name == "yellow"
        assert style_at(text, 0).color.name == "black"
        tab._current_line = 0
        tab._render_all()
        assert style_at(written[-1], 0).bgcolor.name == "dark_orange"


def _scrub(text: str) -> str:
    return text.replace("web-1", "host-x")


@pytest.mark.asyncio
async def test_redaction_across_split_codes_keeps_no_style_on_the_replaced_range() -> None:
    tab = make_tab(scrub=_scrub)
    async with Host(tab).run_test():
        feed(tab, f"{RED}pre {ESC}[32mweb{RESET}{ESC}[34m-1 post{RESET}")
        assert tab.lines == ["pre host-x post"]
        spans = tab._entries[0][2]
        assert spans
        replaced = range(4, 10)
        for start, end, _ in spans:
            assert not any(i in replaced for i in range(start, end))
        assert any(end <= 4 for _, end, _ in spans)
        assert any(start >= 10 for start, _, _ in spans)


@pytest.mark.asyncio
async def test_demo_toggle_keeps_spans_in_step() -> None:
    state = {"on": False}

    def scrub(text: str) -> str:
        return text.replace("web-1", "host-x") if state["on"] else text

    tab = make_tab(scrub=scrub)
    async with Host(tab).run_test():
        written = record_writes(tab)
        feed(tab, f"{RED}web-1{RESET} tail")
        state["on"] = True
        tab.refresh_after_demo_toggle()
        assert tab.lines == ["host-x tail"]
        for start, end, _ in tab._entries[0][2]:
            assert 0 <= start < end <= len(tab.lines[0])
            assert start >= 6  # nothing styles the replaced "host-x"
        assert written[-1].plain == "host-x tail"


@pytest.mark.asyncio
async def test_trimming_keeps_each_lines_own_spans() -> None:
    tab = make_tab(max_lines=10)
    async with Host(tab).run_test():
        feed(tab, *[f"{ESC}[3{i % 7 + 1}m{'x' * (i + 1)}{RESET}" for i in range(30)])
        assert len(tab._entries) == 10
        for text, _kind, spans in tab._entries:
            assert len(spans) == 1
            assert spans[0][:2] == (0, len(text))
        assert tab._entries[0][0] == "x" * 21


@pytest.mark.asyncio
async def test_colours_off_stores_and_draws_no_styling() -> None:
    state = {"on": False}
    tab = make_tab(colours=lambda: state["on"])
    async with Host(tab).run_test():
        written = record_writes(tab)
        feed(tab, f"{RED}plain{RESET}")
        assert tab._entries[0][2] == ()
        assert not written[-1].spans
        state["on"] = True
        feed(tab, f"{RED}coloured{RESET}")
        assert written[-1].spans
        state["on"] = False
        before = len(written)
        tab.sync_colours()
        assert len(written) > before
        assert not any(w.spans for w in written[before:])


@pytest.mark.asyncio
async def test_sync_colours_does_nothing_when_the_setting_is_unchanged() -> None:
    tab = make_tab()
    async with Host(tab).run_test():
        feed(tab, f"{RED}x{RESET}")
        written = record_writes(tab)
        tab.sync_colours()
        assert written == []


@pytest.mark.asyncio
async def test_a_failing_colour_setting_counts_as_on() -> None:
    def broken() -> bool:
        raise RuntimeError("no config")

    tab = make_tab(colours=broken)
    async with Host(tab).run_test():
        feed(tab, f"{RED}x{RESET}")
        assert tab._entries[0][2]


@pytest.mark.asyncio
async def test_colour_kinds_map_to_rich_colour_types() -> None:
    tab = make_tab()
    async with Host(tab).run_test():
        written = record_writes(tab)
        feed(tab, f"{RED}a{RESET}", f"{ESC}[38;5;196mb{RESET}", f"{ESC}[38;2;255;128;0mc{RESET}")
        kinds = [style_at(w, 0).color.type for w in written[-3:]]
        assert kinds == [ColorType.STANDARD, ColorType.EIGHT_BIT, ColorType.TRUECOLOR]


def _theme(colour: int) -> TerminalTheme:
    rgb = ((colour >> 16) & 255, (colour >> 8) & 255, colour & 255)
    # A light default foreground and a mid-grey basic colour 4, so a set
    # background is judged against readable default text.
    normal = [rgb] * 8
    normal[4] = (128, 128, 128)
    return TerminalTheme(rgb, (230, 230, 230), normal, [rgb] * 8)


@pytest.mark.asyncio
async def test_an_unreadable_basic_foreground_is_left_out() -> None:
    tab = make_tab()
    app = Host(tab)
    async with app.run_test():
        app.ansi_theme_dark = app.ansi_theme_light = _theme(0x222222)
        written = record_writes(tab)
        feed(tab, f"{RED}hidden{RESET}", f"{ESC}[38;5;196mshown{RESET}", f"{RED}{ESC}[44mbg{RESET}")
        assert style_at(written[-3], 0).color is None
        assert style_at(written[-2], 0).color.type is ColorType.EIGHT_BIT
        assert style_at(written[-1], 0).color.number == 1


@pytest.mark.asyncio
async def test_error_and_written_lines_still_draw_as_before() -> None:
    tab = make_tab()
    async with Host(tab).run_test():
        written = record_writes(tab)
        feed(tab, "bad", kind="error")
        tab.write_line("echo", kind="muted")
        assert [t.plain for t in written] == ["bad", "echo"]
        assert written[0].style == "bold red"
        assert written[1].style == "dim"
        assert not written[0].spans and not written[1].spans
        assert tab.lines == ["bad", "echo"]


@pytest.mark.asyncio
async def test_theme_change_redraws_coloured_lines() -> None:
    tab = make_tab()
    app = Host(tab)
    async with app.run_test() as pilot:
        feed(tab, f"{RED}x{RESET}")
        written = record_writes(tab)
        app.theme = "textual-light" if app.theme != "textual-light" else "textual-dark"
        await pilot.pause()
        assert written and written[-1].plain == "x"


async def _drawn_style(raw: str, theme_colour: int = 0x222222) -> Style:
    tab = make_tab()
    app = Host(tab)
    async with app.run_test():
        app.ansi_theme_dark = app.ansi_theme_light = _theme(theme_colour)
        written = record_writes(tab)
        feed(tab, raw)
        return style_at(written[-1], 0)


@pytest.mark.asyncio
async def test_equal_rgb_foreground_and_background_drop_the_foreground() -> None:
    style = await _drawn_style(f"{ESC}[38;2;0;0;128;48;2;0;0;128mx{RESET}")
    assert style.color is None
    assert style.bgcolor is not None and style.bgcolor.triplet == (0, 0, 128)


@pytest.mark.asyncio
async def test_indexed_black_on_basic_black_drops_the_foreground() -> None:
    style = await _drawn_style(f"{ESC}[38;5;0;40mx{RESET}", theme_colour=0x000000)
    assert style.color is None


@pytest.mark.asyncio
async def test_rgb_foreground_near_the_theme_background_is_left_out() -> None:
    style = await _drawn_style(f"{ESC}[38;2;36;36;36mx{RESET}")
    assert style.color is None


@pytest.mark.asyncio
async def test_a_readable_pair_keeps_both_colours() -> None:
    style = await _drawn_style(f"{ESC}[38;2;255;255;255;48;2;0;0;128mx{RESET}")
    assert style.color is not None and style.color.triplet == (255, 255, 255)
    assert style.bgcolor is not None and style.bgcolor.triplet == (0, 0, 128)


@pytest.mark.asyncio
async def test_a_background_hiding_the_default_text_is_dropped_too() -> None:
    style = await _drawn_style(f"{ESC}[48;2;220;220;220mx{RESET}")
    assert style.bgcolor is None


@pytest.mark.asyncio
async def test_a_redacted_ip_carries_no_colour_over_any_part_of_the_placeholder() -> None:
    tab = make_tab(scrub=lambda text: text.replace("10.1.2.3", "10.0.0.1"))
    async with Host(tab).run_test():
        feed(tab, f"{RED}ip 10.1.2.3 up{RESET}")
        assert tab.lines == ["ip 10.0.0.1 up"]
        covered = {i for start, end, _ in tab._entries[0][2] for i in range(start, end)}
        assert not covered & set(range(3, 11))
        assert {0, 1, 2, 11, 12, 13} <= covered  # colour around the value stays


@pytest.mark.asyncio
async def test_demo_toggle_clips_colour_out_of_the_whole_replaced_value() -> None:
    state = {"on": False}

    def scrub(text: str) -> str:
        return text.replace("10.1.2.3", "10.0.0.1") if state["on"] else text

    tab = make_tab(scrub=scrub)
    async with Host(tab).run_test():
        feed(tab, f"{RED}ip 10.1.2.3 up{RESET}")
        state["on"] = True
        tab.refresh_after_demo_toggle()
        covered = {i for start, end, _ in tab._entries[0][2] for i in range(start, end)}
        assert tab.lines == ["ip 10.0.0.1 up"]
        assert not covered & set(range(3, 11))
        assert {0, 2, 11, 13} <= covered


@pytest.mark.asyncio
async def test_reverse_is_drawn_and_reset_clears_it() -> None:
    tab = make_tab()
    async with Host(tab).run_test():
        written = record_writes(tab)
        feed(tab, f"{ESC}[7mrev{RESET} off", f"{ESC}[7ma{ESC}[27mb")
        assert style_at(written[-2], 0).reverse is True
        assert not style_at(written[-2], 5).reverse
        assert style_at(written[-1], 0).reverse is True
        assert not style_at(written[-1], 1).reverse


@pytest.mark.asyncio
async def test_reverse_keeps_a_readable_pair_and_drops_an_unreadable_one() -> None:
    kept = await _drawn_style(f"{ESC}[7;34mx{RESET}")  # mid-grey against the dark default
    assert kept.reverse is True and kept.color is not None
    hidden = await _drawn_style(f"{ESC}[7;31mx{RESET}")  # colour 1 equals the default background
    assert hidden.reverse is True and hidden.color is None and hidden.bgcolor is None


# Generous for slow CI runners under coverage: the old quadratic patterns needed
# seconds at 20,000 characters and would need minutes at this size.
LINEAR_TIME_BOUND_SECONDS = 10.0

HOSTILE_LINES = {
    "c1_osc": ("\x9d" * 200_000 + "\x1bX", ""),
    "osc_openers": ("\x1b]" * 200_000, ""),
    "osc_body": ("\x1b]" + "a" * 200_000 + "\x1bX", ""),
    "csi_openers": ("\x1b[" * 200_000, inert_text("\x1b[" * 200_000)),
    "csi_params": ("\x1b[" + "1;" * 200_000 + "X", ""),
    "mix": ("\x1b]0;t\x07\x1b[31mab\x1bP1\x1b\\\x9d" * 16_000, "ab" * 16_000),
}


@pytest.mark.asyncio
@pytest.mark.parametrize("name", sorted(HOSTILE_LINES))
@pytest.mark.parametrize("demo", [False, True])
async def test_hostile_lines_are_handled_in_linear_time(name: str, demo: bool) -> None:
    import time

    raw, expected = HOSTILE_LINES[name]
    tab = make_tab(scrub=(lambda text: text) if demo else None)
    async with Host(tab).run_test():
        started = time.perf_counter()
        item = tab._item(raw, "plain")
        tab._inert_item(item)
        assert time.perf_counter() - started < LINEAR_TIME_BOUND_SECONDS
        assert item[0] == expected
        assert ESC not in item[0]
