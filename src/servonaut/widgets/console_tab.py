"""One Console tab: a stream (or the Run tab's output) with pause, filter, copy.

The tab keeps its own bounded buffer of already-scrubbed lines. That buffer is
the single source for rendering, copying and sending to the AI; the output
area is re-rendered from it when the filter changes, on clear and when demo
mode is toggled. Text is always inserted as ``rich.text.Text``, never read as
markup.
"""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from rich.color import Color
from rich.style import Style
from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.message import Message
from textual.timer import Timer
from textual.widgets import Checkbox, Input, Label, RichLog

from servonaut.i18n import tr, trc, trn
from servonaut.services.ssh_stream import (
    FLUSH_INTERVAL,
    MAX_LINES_PER_FLUSH,
    StreamController,
)
from servonaut.utils.ansi_sgr import (
    SgrColour,
    SgrSpan,
    SgrStyle,
    contrast_ratio,
    parse_sgr_segments,
    remap_spans,
)
from servonaut.utils.markup import inert_text, single_line_text
from servonaut.utils.output_filter import MatchCursor, OutputFilter, is_shell_noise, strip_ansi
from servonaut.widgets.tick_boxes import TickBox

logger = logging.getLogger(__name__)

DEFAULT_MAX_LINES = 5000
# A command's output is shown as fast as it arrives, in chunks, until the
# flush has used its time budget; log tabs are smoothed to a few lines a tick.
COMMAND_LINES_PER_FLUSH = 100
# Seconds one flush may spend drawing before it yields to the event loop
# (keys such as Ctrl+C are handled between flushes).
FLUSH_TIME_BUDGET = 0.04
PAUSE_MARK = "⏸"
# A basic foreground colour closer than this to the theme's background is
# drawn in the default text colour instead (WCAG-style contrast ratio).
MIN_READABLE_CONTRAST = 3.0


def _low_contrast(
    first: Tuple[int, int, int], second: Tuple[int, int, int],
) -> bool:
    return contrast_ratio(first, second) < MIN_READABLE_CONTRAST
_NO_SPANS: Tuple[SgrSpan, ...] = ()
Entry = Tuple[str, str, Tuple[SgrSpan, ...]]

_KIND_STYLES = {
    "plain": "",
    "prompt": "bold",
    "ok": "green",
    "error": "bold red",  # not-ui: a style
    "muted": "dim",
}
_MATCH_STYLE = "black on yellow"  # not-ui: a style
_CURRENT_MATCH_STYLE = "bold black on dark_orange"  # not-ui: a style


class ConsoleTab(Vertical):
    """A single stream view inside the Console screen."""

    class StateChanged(Message):
        """Unread count, pause state, running state or title changed."""

        def __init__(self, tab_id: str) -> None:
            super().__init__()
            self.tab_id = tab_id

    def __init__(
        self,
        tab_id: str,
        title: str,
        *,
        kind: str = "stream",
        full_path: str = "",
        scrub: Optional[Callable[[str], str]] = None,
        max_lines: int = DEFAULT_MAX_LINES,
        colours: Optional[Callable[[], bool]] = None,
    ) -> None:
        super().__init__(classes="console-tab")
        self.tab_id = tab_id
        self.title = title
        self.kind = kind
        self.full_path = full_path
        self._scrub = scrub
        self._colours = colours
        self._drawn_with_colours = True
        self._max_lines = max(10, int(max_lines))
        self._output: Optional[RichLog] = None

        self._entries: List[Entry] = []  # (text, kind, spans)
        self._controller: Optional[StreamController] = None
        self._on_end: Optional[Callable[[Optional[int], float, bool], None]] = None
        self._timer: Optional[Timer] = None
        self._filter = OutputFilter("")
        self._only_matching = False
        self._filter_open = False
        self._cursor = MatchCursor()
        self._current_line: Optional[int] = None  # index into the entries
        self._line_starts: Dict[int, int] = {}  # entry index -> first output line
        self._unread = 0
        self._visible = True
        self._ended_text = ""
        self._stopped = False
        self._stream_stderr = False
        self._saw_stdout = False
        self._reported_dropped = 0

    # ------------------------------------------------------------------
    # Layout
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        with Horizontal(classes="console-filter-bar"):
            yield Label(trc("field label", "Filter"), classes="console-filter-label")
            yield Input(placeholder=tr("text to find"), classes="console-filter-input")
            yield TickBox(tr("only matching lines"), classes="console-filter-only")
            yield Label("", classes="console-filter-count")
        yield RichLog(
            highlight=False,
            markup=False,
            wrap=True,
            max_lines=self._max_lines,
            classes="console-output",
        )
        yield Label("", classes="console-status")

    def on_mount(self) -> None:
        self.query_one(".console-filter-bar").display = False
        self.output.can_focus = True
        self._update_status()
        signal = getattr(self.app, "theme_changed_signal", None)
        if signal is not None:
            signal.subscribe(self, self._theme_changed)

    @property
    def output(self) -> RichLog:
        # Looked up once: every streamed line is written through it.
        if self._output is None:
            self._output = self.query_one(".console-output", RichLog)
        return self._output

    # ------------------------------------------------------------------
    # Public state
    # ------------------------------------------------------------------

    @property
    def unread(self) -> int:
        return self._unread

    @property
    def paused(self) -> bool:
        return bool(self._controller and self._controller.paused)

    @property
    def running(self) -> bool:
        return bool(self._controller and self._controller.running)

    @property
    def saw_stdout(self) -> bool:
        """True when the current stream produced stdout lines (not stderr)."""
        return self._saw_stdout

    @property
    def controller(self) -> Optional[StreamController]:
        return self._controller

    @property
    def filter_open(self) -> bool:
        return self._filter_open

    @property
    def lines(self) -> List[str]:
        return [text for text, _, _ in self._entries]

    @property
    def current_match_index(self) -> Optional[int]:
        """Index (into all buffered lines) of the line n/N last jumped to."""
        return self._current_line

    def set_title(self, title: str) -> None:
        if title != self.title:
            self.title = title
            self._changed()

    def set_visible(self, visible: bool) -> None:
        self._visible = visible
        if visible and self._unread:
            self._unread = 0
            self._changed()

    # ------------------------------------------------------------------
    # Streaming
    # ------------------------------------------------------------------

    def attach(
        self,
        controller: StreamController,
        *,
        on_end: Optional[Callable[[Optional[int], float, bool], None]] = None,
        stream_stderr: bool = False,
    ) -> None:
        """Start *controller* and flush its lines into this tab.

        ``stream_stderr`` shows the command's stderr live, in order, as error
        lines (command tabs); log tabs report it once, when the stream ends.
        """
        self._cancel_timer()
        if self._controller is not None and self._controller is not controller:
            try:
                self._controller.stop()
            except Exception:  # noqa: BLE001 - never block a new run
                logger.debug("previous controller stop failed", exc_info=True)
        self._controller = controller
        self._on_end = on_end
        self._ended_text = ""
        self._stopped = False
        self._stream_stderr = stream_stderr
        self._saw_stdout = False
        self._reported_dropped = 0
        controller.start()
        self._timer = self.set_interval(FLUSH_INTERVAL, self._flush)
        self._update_status()
        self._changed()

    def _cancel_timer(self) -> None:
        if self._timer is not None:
            self._timer.stop()
            self._timer = None

    def _flush(self) -> None:
        controller = self._controller
        if controller is None:
            return
        if controller.paused and not controller.running:
            # The stream ended while paused: show what it left instead of
            # waiting for a resume that nothing would ask for.
            controller.resume()
        if controller.paused:
            return
        if not self._stream_stderr:
            self._flush_chunk(controller, MAX_LINES_PER_FLUSH)
            return
        deadline = time.monotonic() + FLUSH_TIME_BUDGET
        while True:
            more = self._flush_chunk(controller, COMMAND_LINES_PER_FLUSH)
            if not more or time.monotonic() >= deadline:
                return

    def _flush_chunk(self, controller: StreamController, per_flush: int) -> bool:
        """Show one drained chunk; True when more may be waiting."""
        batch = controller.drain(per_flush)
        items: List[Entry] = [self._item(line, "plain") for line in batch.lines]
        if batch.lines:
            self._saw_stdout = True
        if self._stream_stderr:
            items.extend(
                self._item(line, "error") for line in getattr(batch, "errors", [])
                if not is_shell_noise(line)
            )
        dropped = getattr(controller, "dropped", 0)
        if isinstance(dropped, int) and dropped > self._reported_dropped:
            notice = trn(
                "… {count} earlier line was dropped",
                "… {count} earlier lines were dropped",
                count=dropped - self._reported_dropped,
            )
            items.insert(0, (notice, "muted", _NO_SPANS))
            self._reported_dropped = dropped
        if items:
            self._append_many(items)
        if batch.ended:
            self._cancel_timer()
            self._finish_stream(controller)
            return False
        return bool(batch.lines or getattr(batch, "errors", None))

    def _colours_on(self) -> bool:
        if self._colours is None:
            return True
        try:
            return bool(self._colours())
        except Exception:  # noqa: BLE001 - a broken setting must not hide output
            return True

    def _shown(self, text: str) -> Tuple[str, Tuple[SgrSpan, ...]]:
        """A drained line as stored (escapes gone, demo state of now) and its spans."""
        if not self._colours_on():
            return inert_text(strip_ansi(self._redact(strip_ansi(text)))), _NO_SPANS
        # One tokenising pass; strip_ansi is a no-op on text without escapes.
        stripped, plain, spans = parse_sgr_segments(text)
        stored = inert_text(strip_ansi(self._redact(stripped)))
        return stored, remap_spans(spans, plain, stored)

    def _item(self, text: str, kind: str) -> Entry:
        stored, spans = self._shown(text)
        return stored, kind, spans

    def _redact(self, text: str) -> str:
        """*text* through the demo-mode scrub and the known fleet names (UI thread)."""
        if self._scrub is None:
            return text
        try:
            text = self._scrub(text)
            # Imported here: the screens package imports this widget.
            from servonaut.screens._demo_resolve import display_text

            return display_text(self.app, text)
        except Exception:  # noqa: BLE001 - never show unscrubbed text
            return ""

    def _finish_stream(self, controller: StreamController) -> None:
        code = controller.returncode
        duration = controller.duration or 0.0
        by_user = controller.stopped_by_user
        self._ended_text = (
            tr("stopped") if by_user
            else tr("ended · exit {code}", code=code if code is not None else "?")
        )
        self._update_status()
        self._changed()
        if self._on_end is not None:
            self._on_end(code, duration, by_user)

    def toggle_pause(self) -> None:
        controller = self._controller
        if controller is None or not (controller.running or controller.paused):
            return
        if controller.paused:
            controller.resume()
        else:
            controller.pause()
        self._update_status()
        self._changed()

    async def stop(self) -> None:
        """Stop the controller and the timer. Safe to call more than once."""
        self._cancel_timer()
        controller = self._controller
        if controller is None or self._stopped:
            return
        self._stopped = True
        try:
            await asyncio.to_thread(controller.stop)
        except Exception:  # noqa: BLE001
            logger.debug("controller stop failed", exc_info=True)
        self._update_status()

    async def on_unmount(self) -> None:
        await self.stop()

    # ------------------------------------------------------------------
    # Buffer and rendering
    # ------------------------------------------------------------------

    def write_line(self, text: str, *, kind: str = "plain") -> None:
        """Add a local line (echoed prompt, exit line, message)."""
        text = self._redact(text)
        self._append_many([(text, kind if kind in _KIND_STYLES else "plain", _NO_SPANS)])

    def _append_many(self, items: List[Entry]) -> None:
        # Server text never reaches the terminal as control sequences: colour
        # and link sequences are dropped, the stored line (shown, copied, sent
        # to the AI) has every other control character written out visibly.
        items = [self._inert_item(item) for item in items]
        if not self._visible:
            self._unread += len(items)
            self._changed()
        # Only the newest max_lines can stay: skip the rest before drawing.
        items = items[-self._max_lines:]
        self._entries.extend(items)
        overflow = len(self._entries) - self._max_lines
        if overflow > 0:
            del self._entries[:overflow]
            # The entries moved up by *overflow*: keep n / N where they were.
            self._cursor.current = self._shifted(self._cursor.current, overflow)
            self._current_line = self._shifted(self._current_line, overflow)
        start = len(self._entries) - len(items)
        for offset, (text, kind, spans) in enumerate(items):
            self._write_entry(start + offset, text, kind, spans)  # RichLog drops its oldest lines
        self._update_status()
        self._update_count()

    @staticmethod
    def _inert_item(item: Tuple[Any, ...]) -> Entry:
        text, kind, spans = (*item, _NO_SPANS)[:3]  # a two-item (text, kind) is accepted
        clean = inert_text(strip_ansi(text))
        return (clean, kind, spans if clean == text else _NO_SPANS)

    @staticmethod
    def _shifted(index: Optional[int], overflow: int) -> Optional[int]:
        if index is None or index - overflow < 0:
            return None
        return index - overflow

    def _entry_visible(self, text: str) -> bool:
        if self._only_matching and self._filter.active:
            return self._filter.matches(text)
        return True

    def _write_entry(
        self, index: int, text: str, kind: str, spans: Tuple[SgrSpan, ...] = _NO_SPANS,
    ) -> None:
        if not self._entry_visible(text):
            return
        output = self.output
        self._line_starts[index] = len(output.lines)
        output.write(self._styled(text, kind, index, spans), scroll_end=self._current_line is None)

    def _styled(
        self, text: str, kind: str, index: int, spans: Tuple[SgrSpan, ...] = _NO_SPANS,
    ) -> Text:
        result = Text(text, style=_KIND_STYLES.get(kind, ""))
        if spans and self._colours_on():
            for start, end, sgr in spans:
                style = self._rich_style(sgr)
                if style is not None:
                    result.stylize(style, start, end)
        if self._filter.active:
            style = _CURRENT_MATCH_STYLE if index == self._current_line else _MATCH_STYLE
            for start, end in self._filter.spans(text):
                result.stylize(style, start, end)
        return result

    @staticmethod
    def _rich_colour(colour: SgrColour) -> Color:
        if colour.kind == "rgb":
            return Color.from_rgb(*colour.value)
        return Color.from_ansi(colour.value[0])

    def _rich_style(self, sgr: SgrStyle) -> Optional[Style]:
        """The drawing style of one span; None when it adds nothing."""
        foreground, background = self._readable_colours(sgr)
        style = Style(
            color=self._rich_colour(foreground) if foreground else None,
            bgcolor=self._rich_colour(background) if background else None,
            bold=True if sgr.bold else None,
            dim=True if sgr.dim else None,
            italic=True if sgr.italic else None,
            underline=True if sgr.underline else None,
            reverse=True if sgr.reverse else None,
        )
        return style if style else None

    def _readable_colours(
        self, sgr: SgrStyle,
    ) -> Tuple[Optional[SgrColour], Optional[SgrColour]]:
        """The span's colours with any that would hide the text left out."""
        foreground, background = sgr.foreground, sgr.background
        try:
            theme = self.app.ansi_theme
            default_fg = self._theme_rgb(theme.foreground_color)
            default_bg = self._theme_rgb(theme.background_color)
            if sgr.reverse:
                # Reverse swaps what is drawn as text and as background. The
                # contrast ratio is symmetric, so check the swapped pair and,
                # when it would hide the text, drop both colours: a reversed
                # default pair is always readable.
                text_rgb = self._resolve(background, theme) or default_bg
                back_rgb = self._resolve(foreground, theme) or default_fg
                if _low_contrast(text_rgb, back_rgb):
                    return None, None
                return foreground, background
            bg_rgb = self._resolve(background, theme) or default_bg
            if background is not None and _low_contrast(default_fg, bg_rgb):
                background, bg_rgb = None, default_bg
            fg_rgb = self._resolve(foreground, theme)
            if fg_rgb is not None and _low_contrast(fg_rgb, bg_rgb):
                foreground = None
        except Exception:  # noqa: BLE001 - keep the colours when the theme is unreadable
            return foreground, background
        return foreground, background

    @staticmethod
    def _theme_rgb(colour: Any) -> Tuple[int, int, int]:
        return (colour.red, colour.green, colour.blue)

    @classmethod
    def _resolve(
        cls, colour: Optional[SgrColour], theme: Any,
    ) -> Optional[Tuple[int, int, int]]:
        """A colour as RGB: basic through the ANSI theme, indexed via Rich's table."""
        if colour is None:
            return None
        if colour.kind == "rgb":
            return (colour.value[0], colour.value[1], colour.value[2])
        index = colour.value[0]
        if colour.kind == "basic" or index < 16:
            return cls._theme_rgb(theme.ansi_colors[index])
        return tuple(Color.from_ansi(index).get_truecolor())  # type: ignore[return-value]

    def _theme_changed(self, _theme: object = None) -> None:
        if any(spans for _, _, spans in self._entries):
            self._render_all()

    def sync_colours(self) -> None:
        """Re-render when the colour setting changed since the last render."""
        if self._colours_on() != self._drawn_with_colours:
            self._render_all()

    def _render_all(self) -> None:
        self._drawn_with_colours = self._colours_on()
        self.output.clear()
        self._line_starts = {}
        for index, (text, kind, spans) in enumerate(self._entries):
            self._write_entry(index, text, kind, spans)
        self._update_status()
        self._update_count()

    def clear(self) -> None:
        self._entries.clear()
        self._cursor.current = None
        self._current_line = None
        self._render_all()

    def visible_text(self) -> str:
        """Exactly what the tab shows."""
        return "\n".join(t for t, _, _ in self._entries if self._entry_visible(t))

    def copy_all(self) -> None:
        from servonaut.utils.platform_utils import copy_to_clipboard

        text = self.visible_text()
        if not text:
            self.notify(tr("Nothing to copy"), severity="warning")
            return
        count = text.count("\n") + 1
        if copy_to_clipboard(text):
            self.notify(trn("Copied {count} line", "Copied {count} lines", count=count))
        else:
            self.app.copy_to_clipboard(text)
            self.notify(tr("Copied (via terminal)"))

    def refresh_after_demo_toggle(self) -> None:
        """Re-scrub the buffer and re-render (demo mode switched)."""
        entries: List[Entry] = []
        for text, kind, spans in self._entries:
            new = self._redact(text)
            entries.append((new, kind, remap_spans(spans, text, new)))
        self._entries = entries
        self._render_all()

    # ------------------------------------------------------------------
    # Filter
    # ------------------------------------------------------------------

    def open_filter(self) -> None:
        self._filter_open = True
        self.query_one(".console-filter-bar").display = True
        self.query_one(".console-filter-input", Input).focus()
        self._update_count()

    def close_filter(self) -> None:
        self._filter_open = False
        self.query_one(".console-filter-bar").display = False
        self.query_one(".console-filter-input", Input).value = ""
        self.query_one(".console-filter-only", Checkbox).value = False
        self._filter = OutputFilter("")
        self._only_matching = False
        self._reset_cursor()
        self._render_all()
        self.output.focus()

    def set_filter(self, query: str, only_matching: Optional[bool] = None) -> None:
        """Apply a filter programmatically (also what typing does)."""
        self._filter = OutputFilter(query)
        if only_matching is not None:
            self._only_matching = only_matching
        self._reset_cursor()
        self._render_all()

    def _reset_cursor(self) -> None:
        self._cursor.current = None
        self._current_line = None

    @on(Input.Changed, ".console-filter-input")
    def _filter_text_changed(self, event: Input.Changed) -> None:
        event.stop()
        self.set_filter(event.value)

    @on(Checkbox.Changed, ".console-filter-only")
    def _filter_only_changed(self, event: Checkbox.Changed) -> None:
        event.stop()
        self._only_matching = bool(event.value)
        self._reset_cursor()
        self._render_all()

    def _matching_indexes(self) -> List[int]:
        return [i for i, (t, _, _) in enumerate(self._entries) if self._filter.matches(t)]

    def next_match(self) -> None:
        self._jump(self._cursor.next(self._matching_indexes()))

    def prev_match(self) -> None:
        self._jump(self._cursor.previous(self._matching_indexes()))

    def _jump(self, index: Optional[int]) -> None:
        self._current_line = index
        if index is None:
            return
        # Repaint so the current match stands out, then scroll to it.
        self._render_all()
        line = self._line_starts.get(index, index)
        self.output.scroll_to(y=max(0, line - 1), animate=False)

    def _update_count(self) -> None:
        try:
            label = self.query_one(".console-filter-count", Label)
        except Exception:  # noqa: BLE001 - not composed yet / unmounting
            return
        label.update(self._filter.count_text(self.lines) if self._filter.active else "")

    # ------------------------------------------------------------------
    # Status line and change notification
    # ------------------------------------------------------------------

    def _update_status(self) -> None:
        try:
            label = self.query_one(".console-status", Label)
        except Exception:  # noqa: BLE001
            return
        controller = self._controller
        parts: List[str] = []
        if controller is not None and controller.running:
            if controller.paused:
                parts.append(tr("{mark} paused", mark=PAUSE_MARK))
            else:
                # A log path can name a host or a site: demo mode redacts it.
                # (Imported here: the screens package imports this widget.)
                from servonaut.screens._demo_resolve import display_text

                path = single_line_text(display_text(self.app, self.full_path))
                # Only a log tab has a path; a command's tab has none.
                if self.kind == "run":
                    parts.append(tr("● running"))
                else:
                    parts.append(tr("● streaming {path}", path=path) if path else tr("● streaming"))
            # The Stop key is bound but has no button: say it where the run shows.
            parts.append(tr("Ctrl+C stops"))
        elif self._ended_text:
            parts.append(self._ended_text)
        hidden = self._filter.hidden_text(self.lines) if self._only_matching else ""
        if hidden:
            parts.append(hidden)
        label.update(Text(" · ".join(parts)))

    def _changed(self) -> None:
        if self.is_attached:
            self.post_message(self.StateChanged(self.tab_id))
