"""A tool's result in the AI chat: one row, folded when the result is long.

The AI service sends back a summary of what each tool returned. A long one
(a server's memory, a log tail) would push the conversation off the screen,
so it shows as a single row naming the tool, its status and its first line;
Enter or a click on the row unfolds the rest. Short results are shown in
full.

Everything in a result comes from a server or a machine, so it is shown as
plain text: headings lose their ``#`` signs and turn bold, and nothing else
is formatted, linked or read as markup. The notice that tells the AI model
how to treat server memory is meant for the model, not the reader, so it is
left off the screen; the model still receives it.
"""

from __future__ import annotations

import re
from typing import List

from textual import events
from textual.content import Content
from textual.widgets import Collapsible, Static

from servonaut.i18n import tr, trc, trn
from servonaut.services.memory.trust_notices import MEMORY_TRUST_NOTICE
from servonaut.utils.markup import literal

#: A result of up to this many lines is shown in full; a longer one folds.
FOLD_AFTER_LINES = 3

#: Words for the statuses a tool result reports; another one shows as sent.
_STATUS_WORDS = {
    "ok": trc("tool result status", "ok"),
    "error": trc("tool result status", "error"),
    "timeout": trc("tool result status", "timeout"),
    "denied": trc("tool result status", "denied"),
}

_HEADING = re.compile(r"^#{1,6}\s+(\S.*)$")


def shown_lines(body: str) -> List[str]:
    """The lines of *body* a reader sees.

    The server-memory notice for the AI model is dropped, and blank lines at
    either end are trimmed.
    """
    text = body.lstrip()
    if text.startswith(MEMORY_TRUST_NOTICE):
        text = text[len(MEMORY_TRUST_NOTICE):]
    lines = text.splitlines()
    while lines and not lines[0].strip():
        lines.pop(0)
    while lines and not lines[-1].strip():
        lines.pop()
    return lines


def line_content(line: str) -> Content:
    """One result line: a Markdown heading in bold without its ``#`` signs, else as it is."""
    match = _HEADING.match(line)
    if match is not None:
        return literal(match.group(1), "bold")
    return literal(line)


def result_header(
    tool: str, tool_call_id: str, status: str, *, allowed_for_chat: bool = False,
) -> Content:
    """The row's header: the tool (or, unknown, the call's id) and its status.

    *allowed_for_chat* marks a call that ran without asking because the user
    chose "Allow all for this chat".
    """
    if tool:
        name = literal(tool, "bold")
    else:
        name = Content.assemble(
            Content.styled(tr("Tool result"), "dim italic"),  # not-ui: text style
            " ", literal(tool_call_id, "bold"),
        )
    parts = [name, " ", literal(f"({_STATUS_WORDS.get(status, status)})", "dim")]
    if allowed_for_chat:
        parts.extend([" ", Content.styled(tr("allowed for this chat"), "$text-success")])
    return Content.assemble(*parts)


def result_content(header: Content, lines: List[str]) -> Content:
    """A short result in full: the header, then each line."""
    if not lines:
        return header
    return Content.assemble(header, "\n", Content("\n").join(line_content(line) for line in lines))


class FoldedToolResult(Collapsible):
    """A long tool result folded to one row, unfolded on demand.

    Starts folded: the header, how many more lines there are, then the
    first line as a preview (cut short when the chat is narrow, so the count
    comes first). Enter on the row or a click toggles it; unfolded, the row
    is the header alone and every line shows below it.
    """

    def __init__(self, header: Content, lines: List[str], *, classes: str = "") -> None:
        self._header = header
        self._lines = list(lines)
        self._first = lines[0]
        rest = lines[1:]
        while rest and not rest[0].strip():  # the gap under the first line
            rest.pop(0)
        self._hidden = len(rest)
        self._reveal_when_grown = False
        body = Content("\n").join(line_content(line) for line in self._lines)
        super().__init__(
            Static(body, classes="chat-tool-body"),
            title=self._title_for(collapsed=True),  # type: ignore[arg-type]
            collapsed=True,
            collapsed_symbol="▸",
            expanded_symbol="▾",
            classes=f"{classes} chat-tool-folded".strip(),
        )

    def _title_for(self, *, collapsed: bool) -> Content:
        if not collapsed:
            return self._header
        more = self._hidden
        count = Content.styled(trn("+{count} line", "+{count} lines", count=more), "dim")
        return Content.assemble(self._header, "  ", count, "  ", line_content(self._first))

    def watch_collapsed(self, collapsed: bool) -> None:
        self.title = self._title_for(collapsed=collapsed)  # type: ignore[assignment]
        # Collapsible scrolls itself into view after the next refresh, which
        # can come before the unfolded lines are laid out: it then scrolls
        # for a one-line row and stops short. Scroll again once they are.
        self._reveal_when_grown = not collapsed and self.is_mounted

    def on_resize(self, event: events.Resize) -> None:
        # A row unfolded right after it was added is first laid out folded;
        # that resize does not count, only one with the lines laid out.
        if not (self._reveal_when_grown and not self.collapsed):
            return
        if self.query_one(Collapsible.Contents).size.height == 0:
            return
        self._reveal_when_grown = False
        self.call_after_refresh(self.scroll_visible)

    @property
    def text(self) -> str:
        """Everything the row holds, folded or not, as plain text."""
        lines = [self._header.plain]
        lines.extend(line_content(line).plain for line in self._lines)
        return "\n".join(lines)


def tool_result_widget(
    tool: str,
    tool_call_id: str,
    status: str,
    body: str,
    *,
    allowed_for_chat: bool = False,
    classes: str = "chat-message-tool",
) -> Static | FoldedToolResult:
    """The chat row for one tool result, folded when it is longer than :data:`FOLD_AFTER_LINES`."""
    header = result_header(tool, tool_call_id, status, allowed_for_chat=allowed_for_chat)
    lines = shown_lines(body)
    if len(lines) > FOLD_AFTER_LINES:
        return FoldedToolResult(header, lines, classes=classes)
    return Static(result_content(header, lines), classes=classes)


__all__ = [
    "FOLD_AFTER_LINES",
    "FoldedToolResult",
    "line_content",
    "result_content",
    "result_header",
    "shown_lines",
    "tool_result_widget",
]
