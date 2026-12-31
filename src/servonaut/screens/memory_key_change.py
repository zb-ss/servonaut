"""MemberKeyChangeScreen — confirm a team member's changed memory key.

A member's key changes when they set up Memory Sync again or use a new
computer. Sealing a server's data key for the new key is only safe once the
user has checked it with the member, so nothing is shared until each key is
ticked here. A regular Screen (not a modal): several members, each with two
fingerprints and a checkbox, and the sidebar stays in view.

Dismisses with the confirmed :class:`KeyChange` list, or ``None`` on cancel.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, List, Literal, Optional

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, Vertical, VerticalScroll
from textual.widgets import Button, Checkbox, Footer, Static

from servonaut.services.memory.crypto import short_fingerprint
from servonaut.services.memory.team_service import display_name
from servonaut.services.memory.team_wraps import KeyChange
from textual.content import Content

from servonaut.i18n import tr, trn
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.screens._demo_resolve import display_fingerprint
from servonaut.utils.markup import literal, scrub
from servonaut.widgets.action_button import action_label
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.tick_boxes import TickBox
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen

Mode = Literal["share", "catch_up"]


def _changed_on(raw: Optional[str]) -> Optional[str]:
    """The time the service reported, readable; None when it cannot be read."""
    if not raw:
        return None
    try:
        stamp = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    return stamp.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


class MemberKeyChangeScreen(ButtonKeysMixin, WorkspaceScreen):
    """Lists changed member keys and asks the user to confirm each one.

    Args:
        changes: The keys to confirm.
        mode: ``"share"`` needs every key ticked (a share cannot leave a
            member out); ``"catch_up"`` needs at least one.
        again: In ``share`` mode, label the button for Share again.
    """

    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 64
    CONTENT_NARROW_WIDTH = 96

    # ctrl+s: the screen is the review (Cancel is focused, Confirm waits for the ticks),
    # and the key does nothing while Confirm is disabled.
    BINDINGS = [
        Binding("escape", "cancel", tr("Cancel"), show=True),
        Binding("ctrl+s", "press_button('keychange-btn-confirm')", tr("Trust"), show=True),
    ]

    def __init__(self, changes: List[KeyChange], *, mode: Mode = "share", again: bool = False) -> None:
        super().__init__()
        self._changes = list(changes)
        self._mode = mode
        self._again = again

    def _shown_name(self, change: KeyChange) -> str:
        """The member as the screen shows them: a stand-in in demo mode."""
        name = display_name(change.name, change.user_id)
        redaction = getattr(self.app, "redaction_service", None)
        if getattr(self.app, "demo_mode", False) and redaction is not None:
            return redaction.redact_name(name)
        return name

    def _confirm_label(self) -> str:
        if self._mode == "catch_up":
            return tr("Trust checked keys")
        return tr("Trust and share again") if self._again else tr("Trust and share")

    def _describe(self, change: KeyChange) -> Content:
        new_key = tr("New key: {fingerprint}", fingerprint=short_fingerprint(display_fingerprint(self.app, change.fingerprint)))
        parts = [
            literal(self._shown_name(change), "bold"),
            Content(f"\n{new_key}"),
        ]
        if change.previous_fingerprint:
            previous = tr(
                "Previous key: {fingerprint}",
                fingerprint=short_fingerprint(display_fingerprint(self.app, change.previous_fingerprint)),
            )
            parts.append(Content(f"\n{previous}"))
        when = _changed_on(change.rotated_at)
        if when:
            changed = tr("Changed on: {time}", time=when)
            parts.append(Content(f"\n{changed}"))
        return Content.assemble(*parts)

    def _demo_hides_keys(self) -> bool:
        """Demo mode shows stand-in fingerprints: nothing can be checked against them."""
        return bool(getattr(self.app, "demo_mode", False))

    def _sync_trust(self) -> None:
        """Offer the ticks and Confirm only while the real fingerprints are shown."""
        hidden = self._demo_hides_keys()
        self.query_one("#keychange-demo-note", Static).display = hidden
        for index in range(len(self._changes)):
            self.query_one(f"#keychange-check-{index}", Checkbox).disabled = hidden
        ticked = len(self._ticked())
        ready = ticked == len(self._changes) if self._mode == "share" else ticked > 0
        self.query_one("#keychange-btn-confirm", Button).disabled = hidden or not ready
        self.refresh_bindings()

    def _check_label(self, change: KeyChange) -> Content:
        return Content(tr("{name}'s key matches", name=self._shown_name(change)))

    def compose(self) -> ComposeResult:
        guide = (
            tr(
                "A memory key changes when a member sets up Memory Sync "
                "again or uses a new computer. Someone who took over their "
                "account could also replace it to read what the team "
                "shares. Ask the member to open Memory Sync and read out "
                "their Key fingerprint, then compare it with the new key "
                "below. Tick every key that matches. A share cannot leave a member out."
            )
            if self._mode == "share"
            else tr(
                "A memory key changes when a member sets up Memory Sync "
                "again or uses a new computer. Someone who took over their "
                "account could also replace it to read what the team "
                "shares. Ask the member to open Memory Sync and read out "
                "their Key fingerprint, then compare it with the new key "
                "below. Tick the keys that match. The others keep waiting."
            )
        )
        yield SafeHeader()
        yield WorkspaceControls(tr("Confirm memory keys"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            with Container(id="keychange-outer", classes="workspace-content"):
                with Container(id="keychange-container"):
                    with Container(id="keychange-context"):
                        yield Static(
                            trn(
                                "[bold]Confirm changed memory key[/bold]",
                                "[bold]Confirm changed memory keys[/bold]",
                                count=len(self._changes),
                            ),
                            id="keychange-title",
                            classes="screen-title",
                        )
                    with VerticalScroll(id="keychange-scroll"):
                        with Horizontal(id="keychange-review"):
                            with Container(id="keychange-guide"):
                                yield Static(tr("Verify with the member"), classes="keychange-section-heading")
                                yield Static(guide, id="keychange-body")
                            with Vertical(id="keychange-list"):
                                yield Static(
                                    tr(
                                        "Demo mode hides the real fingerprints, so no key can be "
                                        "confirmed. Press {key} to turn it off.",
                                        key="ctrl+shift+d",
                                    ),
                                    id="keychange-demo-note", classes="keychange-section-heading",
                                )
                                for index, change in enumerate(self._changes):
                                    with Vertical(classes="keychange-item"):
                                        yield Static(self._describe(change), classes="keychange-details")
                                        yield TickBox(
                                            self._check_label(change),
                                            id=f"keychange-check-{index}",
                                        )
                    with Horizontal(id="keychange-btn-row"):
                        yield Button(tr("Cancel"), id="keychange-btn-cancel")
                        yield Button(
                            action_label(self._confirm_label(), "ctrl+s"), variant="primary",
                            id="keychange-btn-confirm", disabled=True,
                        )
        yield Footer()

    def on_mount(self) -> None:
        self._sync_trust()
        self.query_one("#keychange-btn-cancel", Button).focus()

    def _say(self, widget: Static, content: Content) -> None:
        """Write *content*; the demo-mode scrub is a second line of defence after the stand-in names."""
        redaction = getattr(self.app, "redaction_service", None)
        if getattr(self.app, "demo_mode", False) and redaction is not None:
            content = scrub(content, redaction.scrub_stream)
        widget.update(content)

    def refresh_after_demo_toggle(self) -> None:
        """Redraw the member names for the new demo mode; the ticks stay."""
        for index, change in enumerate(self._changes):
            self._say(self.query(".keychange-details")[index], self._describe(change))
            self.query_one(f"#keychange-check-{index}", Checkbox).label = self._check_label(change)
        self._sync_trust()

    def _ticked(self) -> List[KeyChange]:
        return [
            change for index, change in enumerate(self._changes)
            if self.query_one(f"#keychange-check-{index}", Checkbox).value
        ]

    def on_checkbox_changed(self, event: Checkbox.Changed) -> None:
        self._sync_trust()

    def action_cancel(self) -> None:
        self.dismiss(None)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if (event.button.id == "keychange-btn-confirm" and not event.button.disabled
                and not self._demo_hides_keys()):
            self.dismiss(self._ticked())
        elif event.button.id == "keychange-btn-cancel":
            self.dismiss(None)
