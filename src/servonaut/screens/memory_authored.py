"""Notes and agent findings on the Memory screen, and the finding detail view.

Both are authored text (an operator's notes, an agent's or operator's
findings), possibly by someone else in a shared workspace. Everything here
renders it literally (``rich.text.Text``, never markup), passes it through
demo mode's redaction at display time, and takes no record's shape on trust.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Collection, Dict, List, Optional, Sequence, Tuple

from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, VerticalScroll
from textual.widgets import Button, Footer, Static

from servonaut.i18n import tr, trc, trn
from servonaut.services.memory.notes import notes_for_display
from servonaut.services.memory.shared_authored import (  # noqa: F401 — re-exported for the Memory screen
    display_record,
    shared_findings,
    shared_notes_text,
)
from servonaut.services.memory.trust_notices import FINDINGS_READER_NOTICE
from servonaut.styles import CSS_FILES as _APP_CSS_FILES
from servonaut.utils.instance_resolver import display_name
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen

#: Memory modules that hold authored text rather than probe results. The
#: Memory screen shows them in their own panels, not in the module table.
AUTHORED_MODULES = frozenset({"annotations", "findings"})


def _keep(text: str) -> str:
    return text


@dataclass(frozen=True)
class Redact:
    """What demo mode hides: free text, and names (teams, servers)."""

    text: Callable[[str], str] = _keep
    name: Callable[[str], str] = _keep

    @classmethod
    def for_app(cls, app: Any) -> "Redact":
        """Demo mode's redaction when it is on, nothing otherwise."""
        redaction = getattr(app, "redaction_service", None)
        if getattr(app, "demo_mode", False) and redaction is not None:
            return cls(redaction.scrub_stream, redaction.redact_name)
        return cls()


# ---------------------------------------------------------------------------
# Notes
# ---------------------------------------------------------------------------


def notes_renderable(
    own: str,
    shared: str = "",
    shared_by: str = "",
    *,
    preview_lines: int,
    can_edit: bool,
    redact: Redact = Redact(),
    team_notes: Sequence[Tuple[Any, str]] = (),
    notices: Sequence[str] = (),
    private_labels: Collection[str] = (),
) -> Text:
    """The Notes panel: the user's notes, then each team's, or how to add some.

    *team_notes* holds every team's notes as ``(label or labels, text)``;
    *shared* / *shared_by* add one more. Each part shows at most
    *preview_lines* lines, then how many more there are. A bare template
    counts as no notes. *notices* (this app's own notes about what teammates
    shared, never their text) close the panel. A copy whose label is in
    *private_labels* comes from a team matched to this server by a private
    address only, and says so.
    """
    own_text = notes_for_display(own)
    copies = [*team_notes, *([(shared_by, shared)] if shared else [])]
    out = Text()
    if own_text:
        out.append_text(_preview(redact.text(own_text), preview_lines, can_edit))
    for label, text in copies:
        shared_text = notes_for_display(text)
        if not shared_text:
            continue
        if out.plain:
            out.append("\n\n")
        labels = [label] if isinstance(label, str) else list(label)
        separator = trc("between items of a list", ", ")
        named = separator.join(redact.name(name) for name in labels)
        if any(n in private_labels for n in labels):
            heading = tr("Shared by {teams} (read-only) · matched by private address", teams=named)
        else:
            heading = tr("Shared by {teams} (read-only)", teams=named)
        out.append(f"{heading}\n", style="dim italic")  # not-ui: style name
        out.append_text(_preview(redact.text(shared_text), preview_lines, False))
    if not out.plain:
        message = tr("No notes yet. Press {key} to add some.", key="a") if can_edit else tr("No notes shared.")
        out.append(message, style="dim")
    for notice in notices:
        out.append(f"\n\n{notice}", style="dim italic")  # not-ui: style name
    return out


def _preview(text: str, preview_lines: int, can_edit: bool) -> Text:
    lines = text.splitlines()
    limit = max(1, int(preview_lines))
    shown = Text("\n".join(lines[:limit]))
    hidden = len(lines) - limit
    if hidden > 0:
        if can_edit:
            more = trn(
                "… {count} more line. Press {key} to read them all.",
                "… {count} more lines. Press {key} to read them all.",
                count=hidden, key="a",
            )
        else:
            more = trn("… {count} more line.", "… {count} more lines.", count=hidden)
        shown.append(f"\n{more}", style="dim")
    return shown


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FindingRow:
    """One finding as the findings table shows it."""

    cells: Tuple[Text, Text, Text, Text]
    record: Dict[str, Any]


def _date(value: Any) -> str:
    return str(value or "")[:16].replace("T", " ")


def confidence_label(record: Dict[str, Any], threshold: float) -> str:
    """The confidence, and "recall only" below the auto-inject threshold."""
    value = record.get("confidence")
    if value is None:
        return "—"
    if value < threshold:
        return tr("{confidence} · recall only", confidence=f"{value:.2f}")
    return f"{value:.2f}"


def source_label(
    record: Dict[str, Any], redact: Redact = Redact(), private_labels: Collection[str] = (),
) -> str:
    team = record.get("shared_by")
    source = record.get("source") or "unknown"
    if source == "unknown":
        source = trc("finding source", "unknown")
    if not team:
        return source
    if team in private_labels:
        return tr("{source} · shared by {team} · private address", source=source, team=redact.name(team))
    return tr("{source} · shared by {team}", source=source, team=redact.name(team))


def finding_rows(
    records: Sequence[Dict[str, Any]],
    *,
    threshold: float,
    show_superseded: bool,
    redact: Redact = Redact(),
    private_labels: Collection[str] = (),
) -> List[FindingRow]:
    """The table rows, newest first; superseded ones only when asked for."""
    rows = []
    for record in sorted(records, key=lambda r: r["created_at"], reverse=True):
        superseded = bool(record["superseded_by"])
        if superseded and not show_superseded:
            continue
        style = "dim" if superseded else ""
        title = redact.text(record["title"])
        if superseded:
            title = tr("(superseded) {title}", title=title)
        rows.append(FindingRow(
            cells=(
                Text(title, style=style),
                Text(source_label(record, redact, private_labels), style=style),
                Text(confidence_label(record, threshold), style=style),
                Text(_date(record["created_at"]), style=style),
            ),
            record=record,
        ))
    return rows


def findings_heading(active: int, superseded: int, show_superseded: bool) -> Text:
    """'Agent findings (N)', and how to show or hide the superseded ones."""
    heading = Text(tr("Agent findings"), style="bold")
    heading.append(f" ({active})")
    if superseded:
        if show_superseded:
            hint = trn(
                "· {count} superseded — press {key} to hide",
                "· {count} superseded — press {key} to hide",
                count=superseded, key="f",
            )
        else:
            hint = trn(
                "· {count} superseded — press {key} to show",
                "· {count} superseded — press {key} to show",
                count=superseded, key="f",
            )
        heading.append(f"  {hint}", style="dim")
    return heading


def supersede_chain(
    record: Dict[str, Any], records: Sequence[Dict[str, Any]]
) -> Tuple[List[Dict[str, Any]], Optional[Dict[str, Any]]]:
    """The findings *record* replaced (newest first) and the one that replaced it."""
    older: List[Dict[str, Any]] = []
    seen = {record["id"]}
    current = record
    while current["id"]:
        previous = next(
            (r for r in records
             if r["superseded_by"] == current["id"] and r["id"] not in seen),
            None,
        )
        if previous is None:
            break
        older.append(previous)
        seen.add(previous["id"])
        current = previous
    newer = None
    if record["superseded_by"]:
        newer = next((r for r in records if r["id"] == record["superseded_by"]), None)
    return older, newer


# ---------------------------------------------------------------------------
# Detail view
# ---------------------------------------------------------------------------


class MemoryFindingScreen(WorkspaceScreen):
    """One agent finding in full: body, tags and what it replaced (read-only)."""

    AUTO_FOCUS = "#memory-finding-scroll"
    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 48
    CONTENT_NARROW_WIDTH = 80

    CSS_PATH = [*_APP_CSS_FILES]

    BINDINGS = [
        Binding("escape", "back", tr("Back"), show=True),
    ]

    def __init__(
        self,
        record: Dict[str, Any],
        records: Sequence[Dict[str, Any]],
        *,
        instance: Dict[str, Any],
        threshold: float,
    ) -> None:
        super().__init__()
        self._record = record
        self._records = list(records)
        # The displayed row: the app redacts and restores it in place.
        self._instance = instance
        self._threshold = threshold

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls(tr("Memory finding"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            with Container(id="memory-finding-container", classes="workspace-content"):
                with Horizontal(id="memory-finding-workspace"):
                    with Container(id="memory-finding-context"):
                        with VerticalScroll(id="memory-finding-context-scroll"):
                            yield Static("", id="memory-finding-server", markup=False)
                            yield Static(
                                FINDINGS_READER_NOTICE,
                                id="memory-finding-notice",
                                markup=False,
                            )
                            yield Static(tr("Record context"), classes="memory-finding-heading")
                            yield Static("", id="memory-finding-meta", markup=False)
                    with VerticalScroll(id="memory-finding-scroll"):
                        yield Static("", id="memory-finding-title", markup=False)
                        yield Static("", id="memory-finding-body", markup=False)
                        yield Static("", id="memory-finding-chain", markup=False)
                with Horizontal(id="memory-finding-actions"):
                    yield Static(tr("Read-only finding"), classes="memory-finding-action-note")
                    yield Button(tr("Back"), id="btn_memory_finding_back")
        yield Footer()

    def on_mount(self) -> None:
        self._show_redacted()
        self.query_one("#memory-finding-scroll").focus()

    def refresh_after_demo_toggle(self) -> None:
        """Draw the finding again for the new demo mode."""
        self._show_redacted()

    def _show_redacted(self) -> None:
        """Fill every field, through demo mode's redaction when it is on."""
        redact = Redact.for_app(self.app)
        record = self._record
        server = display_name(self._instance) or self._instance.get("id")
        if server:
            heading = tr("Agent finding: {server}", server=str(server))
        else:
            heading = tr("Agent finding: server")
        self.query_one("#memory-finding-server", Static).update(Text(heading, style="bold"))
        self.query_one("#memory-finding-title", Static).update(
            Text(redact.text(record["title"]), style="bold")
        )
        self.query_one("#memory-finding-meta", Static).update(self._meta(redact))
        self.query_one("#memory-finding-body", Static).update(Text(redact.text(record["body"])))
        self.query_one("#memory-finding-chain", Static).update(self._chain(redact))

    def _meta(self, redact: Redact) -> Text:
        record = self._record
        value = record["confidence"]
        if value is None:
            context = "—"
        elif value >= self._threshold:
            context = tr("{confidence} (added to AI context)", confidence=f"{value:.2f}")
        else:
            context = tr(
                "{confidence} (recall only: below {threshold})",
                confidence=f"{value:.2f}",
                threshold=f"{self._threshold:.2f}",
            )
        separator = trc("between items of a list", ", ")
        lines = [
            (tr("Source:"), source_label(record, redact)),
            (tr("Confidence:"), context),
            (tr("Created:"), _date(record["created_at"]) or "—"),
            (tr("Updated:"), _date(record["updated_at"]) or "—"),
            (tr("Tags:"), separator.join(redact.text(t) for t in record["tags"]) or "—"),
        ]
        out = Text()
        for index, (label, text) in enumerate(lines):
            if index:
                out.append("\n")
            out.append(f"{label} ", style="bold")
            out.append(text)
        return out

    def _chain(self, redact: Redact) -> Text:
        older, newer = supersede_chain(self._record, self._records)
        out = Text()
        if newer is not None:
            label = tr("Superseded by:")
            out.append(f"{label} ", style="bold")
            out.append(self._line(newer, redact))
        if older:
            if out.plain:
                out.append("\n")
            out.append(tr("Replaces:"), style="bold")
            for record in older:
                out.append("\n  ")
                out.append(self._line(record, redact))
        return out

    @staticmethod
    def _line(record: Dict[str, Any], redact: Redact) -> str:
        title = redact.text(record["title"])
        when = _date(record["created_at"])
        return f"{title} ({when})" if when else title

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn_memory_finding_back":
            event.stop()
            self.action_back()

    def action_back(self) -> None:
        self.app.pop_screen()
