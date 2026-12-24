"""The "Revoke SSH certificate" dialog: pick a certificate, or type its serial."""
from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any

from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.message import Message
from textual.screen import ModalScreen
from textual.widgets import Button, Input, OptionList, Static
from textual.widgets.option_list import Option

from servonaut.i18n import tr, trc
from servonaut.services.vault.ca_certificates import holder_label, when_label
from servonaut.services.vault.display import terminal_safe
from servonaut.services.vault.errors import loggable_failure, vault_failure_reason
from servonaut.utils.markup import literal
from servonaut.widgets.busy_indicator import BusyIndicator
from servonaut.widgets.dialogs import (
    DIALOG_VERTICAL_BREAKPOINTS,
    DialogActions,
    DialogBody,
    DialogFrame,
    DialogNotificationSpace,
)
from servonaut.widgets.safe_header import SafeHeader

logger = logging.getLogger(__name__)

# Answers like ``VaultCommandService.ca_certificates``: the certificates a revoke still acts on.
CertificateLoader = Callable[[], Awaitable[Mapping[str, Any]]]

_COLUMNS = (tr("Serial"), tr("Member"), tr("Logins"), tr("Valid until"))
_COLUMN_GAP = "  "
# The padding on each side of a row.
_ROW_PADDING = 2
# Row width assumed until the list has been laid out.
_UNSIZED_WIDTH = 80
# The expiry is always whole: "YYYY-MM-DD HH:MM UTC".
_VALID_WIDTH = 20
_MIN_MEMBER_WIDTH = 12
# The member column's largest share of the room it splits with the logins.
_MEMBER_SHARE = 0.5

_LOADING = tr("Loading the team's certificates…")
_EMPTY = tr("No certificate in this team can still be revoked. Expired and revoked ones open nothing.")
_NO_MATCH = tr("No certificate matches the filter.")
_NO_CHOICE = tr("Enter a positive certificate serial integer.")


@dataclass(frozen=True)
class _Certificate:
    """One listed certificate, with its untrusted values already made inert."""

    serial: int
    member: str
    logins: str
    valid_until: str

    @property
    def cells(self) -> tuple[str, str, str, str]:
        return (f"#{self.serial}", self.member, self.logins, self.valid_until)


def _certificates(listing: object) -> list[_Certificate]:
    """The rows of a ``ca_certificates`` answer; raises when it has no certificate list."""
    entries = listing.get("certificates") if isinstance(listing, Mapping) else None
    if not isinstance(entries, list):
        raise ValueError("the certificate list has an invalid shape")  # not-ui: logged, not shown
    rows = []
    for entry in entries:
        if not isinstance(entry, Mapping):
            continue
        serial = _positive_serial(entry.get("serial"))
        if serial is None:
            continue
        logins = entry.get("logins") or entry.get("principals") or ()
        rows.append(_Certificate(
            serial=serial,
            member=holder_label(entry),
            logins=trc("between items of a list", ", ").join(terminal_safe(login) for login in logins) or trc("no logins", "none"),
            valid_until=when_label(entry.get("valid_before")),
        ))
    return rows


def _positive_serial(value: object) -> int | None:
    try:
        serial = int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    return serial if serial > 0 else None


def _column_widths(rows: list[tuple[str, ...]], width: int) -> tuple[int, int, int, int]:
    """Cells per column in a row *width* wide: logins give way first, then the member."""
    table = [_COLUMNS, *rows]
    serial = max(Text(row[0]).cell_len for row in table)
    member = max(Text(row[1]).cell_len for row in table)
    shared = max(width - serial - _VALID_WIDTH - len(_COLUMN_GAP) * 3, _MIN_MEMBER_WIDTH * 2)
    member = min(member, max(_MIN_MEMBER_WIDTH, int(shared * _MEMBER_SHARE)))
    return serial, member, shared - member, _VALID_WIDTH


def _line(cells: tuple[str, ...], widths: tuple[int, ...]) -> Text:
    """*cells* as one aligned, literal line; a cell that is too long ends in "…"."""
    line = Text(no_wrap=True, overflow="ellipsis")
    for index, (cell, width) in enumerate(zip(cells, widths)):
        part = Text(cell)
        part.truncate(width, overflow="ellipsis", pad=True)
        if index:
            line.append(_COLUMN_GAP)
        line.append_text(part)
    return line


class _CertificateList(OptionList):
    """The certificate rows. Enter reviews; a click only picks."""

    BINDINGS = [Binding("enter", "review", tr("Review"), show=False)]

    class Review(Message):
        """Enter was pressed on the picked row."""

    class Resized(Message):
        """The width the columns share changed."""

    def action_review(self) -> None:
        self.post_message(self.Review())

    def on_resize(self) -> None:
        self.post_message(self.Resized())


class CaRevokeModal(ModalScreen[tuple[int, str | None] | None]):
    """Pick a revocable certificate, or type a serial, with an optional reason.

    *loader* lists the team's certificates; without one, or when it fails, the
    serial can still be typed. A typed serial wins over the picked row.
    Dismisses with ``(serial, note)`` for review, or None.
    """

    VERTICAL_BREAKPOINTS = DIALOG_VERTICAL_BREAKPOINTS
    BINDINGS = [
        Binding("escape", "cancel", tr("Cancel"), show=True),
        Binding("up", "pick(-1)", tr("Previous certificate"), show=False, priority=True),
        Binding("down", "pick(1)", tr("Next certificate"), show=False, priority=True),
    ]
    AUTO_FOCUS = "#ca_revoke_filter"

    def __init__(self, loader: CertificateLoader | None = None) -> None:
        super().__init__(classes="dialog-screen")
        self._loader = loader
        self._certificates: list[_Certificate] = []
        self._shown: list[_Certificate] = []
        self._picked: int | None = None
        # "loading", "ready", "empty" or "failed".
        self._state = "loading"
        self._failure: str | None = None

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(tr("[bold]Revoke SSH certificate[/bold]"), id="ca_revoke_title"),
            body=DialogBody(
                Static(
                    tr("Pick the certificate to revoke. Only certificates that can still open a server are listed."),
                    id="ca_revoke_intro",
                ),
                Horizontal(
                    Input(placeholder=tr("Type to filter by member, login, server or serial"), id="ca_revoke_filter"),
                    Static("", id="ca_revoke_count"),
                    id="ca_revoke_filter_row",
                ),
                Vertical(
                    BusyIndicator(id="ca_revoke_loading"),
                    Static("", id="ca_revoke_message"),
                    Static("", id="ca_revoke_columns"),
                    _CertificateList(id="ca_revoke_list"),
                    id="ca_revoke_certificates",
                ),
                Static(tr("Not in the list? Serial number"), id="ca_revoke_serial_label"),
                Input(placeholder=tr("Serial integer (e.g. 42) — leave empty to use the one picked above"),
                      id="ca_revoke_serial"),
                Static(tr("Reason (optional)")),
                Input(placeholder=tr("Compromised laptop, rotation, …"), id="ca_revoke_note"),
            ),
            actions=DialogActions(
                Button(tr("Cancel"), id="ca_revoke_cancel"),
                Button(tr("Review…"), id="ca_revoke_confirm", variant="warning"),
            ),
            id="ca_revoke_modal",
            size="standard",
            severity="warning",
        )

    def on_mount(self) -> None:
        self._render_list()
        if self._loader is None:
            self._fail(None)
            return
        self.query_one("#ca_revoke_loading", BusyIndicator).start(_LOADING)
        self.run_worker(self._load(self._loader), group="ca_revoke_list")

    async def _load(self, loader: CertificateLoader) -> None:
        try:
            certificates = _certificates(await loader())
        except Exception as exc:  # noqa: BLE001 - any failure leaves the typed serial
            logger.warning("Listing revocable certificates failed (%s)", loggable_failure(exc))
            self._fail(vault_failure_reason(exc))
            return
        self._certificates = certificates
        self._state = "ready" if certificates else "empty"
        self._render_list()
        if not certificates:
            self._focus_serial()

    def _fail(self, reason: str | None) -> None:
        self._state = "failed"
        self._failure = None if reason is None else reason.rstrip(". ")
        self._render_list()
        self._focus_serial()

    def _focus_serial(self) -> None:
        """Hand the keyboard to the serial field, unless the user has moved on to another one."""
        if self.focused is None or self.focused.id in ("ca_revoke_filter", "ca_revoke_list"):
            self.query_one("#ca_revoke_serial", Input).focus()

    # -- list ------------------------------------------------------------

    def scrub_for_display(self, value: str) -> str:
        """Apply demo redaction when active; the picked serial stays the real one."""
        redactor = getattr(self.app, "redaction_service", None)
        if getattr(self.app, "demo_mode", False) and redactor is not None:
            return str(redactor.scrub_stream(value))
        return value

    def _cells(self, certificate: _Certificate) -> tuple[str, ...]:
        serial, member, logins, valid_until = certificate.cells
        return (serial, self.scrub_for_display(member), self.scrub_for_display(logins), valid_until)

    def _matching(self) -> list[_Certificate]:
        """The certificates holding every word of the filter, in what is shown."""
        words = self.query_one("#ca_revoke_filter", Input).value.casefold().split()
        return [
            certificate for certificate in self._certificates
            if all(word in " ".join(self._cells(certificate)[:3]).casefold() for word in words)
        ]

    def _message(self) -> str:
        if self._state == "failed":
            if self._failure is None:
                return tr(
                    "Couldn't load the team's certificates (not available in this session). "
                    "Type the serial number instead."
                )
            return tr(
                "Couldn't load the team's certificates ({reason}). Type the serial number instead.",
                reason=self.scrub_for_display(self._failure),
            )
        if self._state == "empty":
            return _EMPTY
        if self._state == "ready" and not self._shown:
            return _NO_MATCH
        return ""

    def _render_list(self) -> None:
        """Draw the current state: rows that match, or why there are none."""
        self._read_pick()
        self._shown = self._matching() if self._state == "ready" else []
        serials = [certificate.serial for certificate in self._shown]
        if self._picked not in serials:
            self._picked = serials[0] if serials else None
        if self._state != "loading":
            self.query_one("#ca_revoke_loading", BusyIndicator).stop()
        # A filter over a list that never came, or is empty, could not do anything.
        self.query_one("#ca_revoke_filter_row").display = self._state in ("loading", "ready")
        count = self.query_one("#ca_revoke_count", Static)
        shown = tr("{shown} of {total}", shown=len(self._shown), total=len(self._certificates))
        count.update(shown if self._state == "ready" else "")
        message = self.query_one("#ca_revoke_message", Static)
        text = self._message()
        message.update(literal(text))
        message.display = bool(text)
        self._render_rows()
        self._sync_review_label()

    def _render_rows(self) -> None:
        option_list = self.query_one("#ca_revoke_list", _CertificateList)
        columns = self.query_one("#ca_revoke_columns", Static)
        option_list.display = columns.display = bool(self._shown)
        if not self._shown:
            option_list.clear_options()
            return
        rows = [self._cells(certificate) for certificate in self._shown]
        outer = option_list.outer_size.width
        # The scrollbar's cells are always set aside: columns stay put when it comes and goes.
        spare = _ROW_PADDING + option_list.styles.scrollbar_size_vertical
        widths = _column_widths(rows, outer - spare if outer else _UNSIZED_WIDTH)
        columns.update(literal(_line(_COLUMNS, widths).plain))
        picked = self._picked
        # Rebuilding moves the highlight; those moves are not the user's picks.
        with option_list.prevent(OptionList.OptionHighlighted):
            option_list.clear_options()
            option_list.add_options([Option(_line(row, widths)) for row in rows])
            option_list.highlighted = [certificate.serial for certificate in self._shown].index(picked)

    def _read_pick(self) -> None:
        """Take the pick from the list itself, whose own message about a move may still be queued."""
        highlighted = self.query_one("#ca_revoke_list", _CertificateList).highlighted
        if highlighted is not None and highlighted < len(self._shown):
            self._picked = self._shown[highlighted].serial

    def refresh_after_demo_toggle(self) -> None:
        """Redraw the rows under the current demo redaction mode."""
        self._render_list()

    # -- choice ----------------------------------------------------------

    def _chosen_serial(self) -> int | None:
        """The typed serial when there is one, else the picked row's; None when neither is usable."""
        typed = self.query_one("#ca_revoke_serial", Input).value.strip()
        self._read_pick()
        return _positive_serial(typed) if typed else self._picked

    def _sync_review_label(self) -> None:
        serial = self._chosen_serial()
        label = tr("Review…") if serial is None else tr("Review revoke of #{serial}…", serial=serial)
        button = self.query_one("#ca_revoke_confirm", Button)
        if str(button.label) != label:
            button.label = label
            # A new label alone keeps the button's old width and cuts the serial off.
            button.refresh(layout=True)

    def _submit(self) -> None:
        serial = self._chosen_serial()
        if serial is None:
            self.app.notify(_NO_CHOICE, severity="warning", markup=False)
            return
        note = self.query_one("#ca_revoke_note", Input).value.strip() or None
        self.dismiss((serial, note))

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        if action == "pick":
            # Without rows the arrows keep their usual job: scrolling the dialog.
            return bool(self._shown)
        return super().check_action(action, parameters)

    def action_pick(self, step: int) -> None:
        option_list = self.query_one("#ca_revoke_list", _CertificateList)
        highlighted = option_list.highlighted or 0
        option_list.highlighted = min(max(highlighted + step, 0), len(self._shown) - 1)

    def on_option_list_option_highlighted(self) -> None:
        self._sync_review_label()

    def on__certificate_list_review(self) -> None:
        self._submit()

    def on__certificate_list_resized(self) -> None:
        self._read_pick()
        self._render_rows()

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "ca_revoke_filter":
            self._render_list()
        elif event.input.id == "ca_revoke_serial":
            self._sync_review_label()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        event.stop()
        self._submit()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "ca_revoke_confirm":
            self._submit()
        else:
            self.dismiss(None)

    def action_cancel(self) -> None:
        self.dismiss(None)
