"""Private-key import wizard for native Team Vault SSH items.

The modal owns only source selection, local file parsing, and Bitwarden access.
It delegates encryption and persistence to ``VaultCommandService.import_keys``.
No decrypted material is rendered, stored by the modal, or put in a subprocess
argument list.
"""

from __future__ import annotations

import asyncio
import logging
from functools import partial
from pathlib import Path
from typing import Any, Callable

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.content import Content
from textual.screen import ModalScreen

from servonaut.widgets.dialogs import (
    DIALOG_VERTICAL_BREAKPOINTS, DialogActions, DialogContent, DialogFrame, DialogNotificationSpace,
)
from servonaut.widgets.filterable_selection import (
    PICKER_BINDINGS, FilterableSelection, PickerActions, SelectionRow, SortOrder,
    without_digest_prefix,
)
from textual.widgets import Button, Checkbox, Input, Static

from servonaut.i18n import tr, trc
from servonaut.utils.markup import literal, message_content
from servonaut.utils.vault_demo import learn, vault_text

from servonaut.screens._busy_work import BusyWork
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.screens._close_when_shown import CloseWhenShownMixin
from servonaut.screens.bw_passphrase_modal import BwPassphraseModal
from servonaut.screens.bw_unlock_modal import BwUnlockModal
from servonaut.screens.confirm_action import ConfirmActionScreen
from servonaut.screens._vault_command_words import failure_words, said_words
from servonaut.services.bw_errors import BwError
from servonaut.services.bw_key_import import (
    DecryptedKey,
    KeyImportError,
    ScannedKey,
    WrongPassphraseError,
    decrypt_private_key,
    load_unencrypted_key,
    read_key_bytes,
    scan_directory,
)
from servonaut.services.bw_resolver import BwResolver
from servonaut.services.bw_session_service import BwItemSummary, BwSessionService
from servonaut.services.vault.command_service import normalized_cidrs
from servonaut.services.vault.errors import (
    VaultDuplicateKey,
    VaultUserError,
    loggable_failure,
)
from servonaut.services.vault.display import TEAM_VAULT_KEY_NOTE, markup_literal, terminal_safe
from servonaut.widgets.action_button import action_label
from servonaut.widgets.busy_indicator import BusyIndicator
from servonaut.widgets.tick_boxes import TickBox


logger = logging.getLogger(__name__)

ImportSummary = dict[str, Any]

# Loading a source holds both source buttons back; an import also holds Import.
_SOURCE_BUTTONS = ("#vault_import_local", "#vault_import_bitwarden")
_IMPORT_HOLDS = (*_SOURCE_BUTTONS, "#vault_import_confirm", "#vault_import_break_glass", "#vault_import_cidrs")


def _reading_message(position: int, total: int) -> str:
    if total == 1:
        return tr("Reading the key from Bitwarden…")
    return tr("Reading key {position} of {total} from Bitwarden…", position=position, total=total)


def _importing_message(position: int, total: int) -> str:
    if total == 1:
        return tr("Importing the key…")
    return tr("Importing key {position} of {total}…", position=position, total=total)


class VaultImportModal(CloseWhenShownMixin, ButtonKeysMixin, PickerActions, ModalScreen[ImportSummary | None]):
    """Choose a local or Bitwarden SSH key and import it into one vault.

    The dismissal result is deliberately metadata-only. ``references`` carries
    the new vault item id plus source metadata, allowing the caller to offer a
    separate, explicit binding confirmation.
    """

    DEFAULT_CLASSES = "dialog-screen"
    # On a short terminal the dialog gives up spacing so the key list keeps rows.
    VERTICAL_BREAKPOINTS = DIALOG_VERTICAL_BREAKPOINTS

    # The dialog has a search box and a CIDR field: ctrl+ keys only.
    BINDINGS = [
        Binding("escape", "cancel", tr("Cancel")),
        *PICKER_BINDINGS,
        Binding("ctrl+l", "press_button('vault_import_local')", tr("Local SSH files"), show=False),
        Binding("ctrl+o", "press_button('vault_import_bitwarden')", "Bitwarden", show=False),  # not-ui: product name
        Binding("ctrl+t", "press_button('vault_import_sort')", trc("verb", "Sort"), show=False),
        Binding("ctrl+s", "press_button('vault_import_confirm')", tr("Import selected"), show=False),
    ]

    DEFAULT_CSS = """
    VaultImportModal { align: center middle; }
    VaultImportModal #vault_import_choices { height: auto; margin-top: 1; }
    VaultImportModal #vault_import_break_glass { height: auto; margin-top: 1; padding: 0; }
    VaultImportModal #vault_import_cidrs {
        width: 100%;
        height: 3;
        margin: 0;
        background: transparent;
        border: round $border-blurred;
        display: none;
    }
    VaultImportModal #vault_import_cidrs:focus { border: round $accent; }
    VaultImportModal.-dialog-tight #vault_import_choices,
    VaultImportModal.-dialog-tight #vault_import_break_glass,
    VaultImportModal.-dialog-tight DialogContent,
    VaultImportModal.-dialog-tight #vault_import_status,
    VaultImportModal.-dialog-minimal #vault_import_choices,
    VaultImportModal.-dialog-minimal #vault_import_break_glass,
    VaultImportModal.-dialog-minimal DialogContent,
    VaultImportModal.-dialog-minimal #vault_import_status { margin-top: 0; }
    VaultImportModal #vault_import_title { color: $accent; text-style: bold; }
    VaultImportModal #vault_import_intro { color: $text-muted; }
    VaultImportModal #vault_import_team_note { color: $warning; height: auto; margin-top: 1; }
    VaultImportModal.-dialog-tight #vault_import_team_note,
    VaultImportModal.-dialog-minimal #vault_import_team_note { margin-top: 0; }
    VaultImportModal #vault_import_local,
    VaultImportModal #vault_import_bitwarden { width: 1fr; }
    VaultImportModal DialogContent { margin-top: 1; }
    VaultImportModal #vault_import_status { height: auto; min-height: 1; margin-top: 1; }
    VaultImportModal #vault_import_busy { margin: 0; }
    """

    def __init__(
        self,
        service: Any,
        vault_id: str,
        directory: Path | None = None,
        *,
        session_service: BwSessionService | None = None,
        resolver: BwResolver | None = None,
        vault_name: str = "",
        initial_source: str | None = None,
        preselect_bw_item_id: str | None = None,
        allow_break_glass: bool = False,
        team_vault: bool = False,
    ) -> None:
        super().__init__()
        self._team_vault = bool(team_vault)
        self._service = service
        self._vault_id = vault_id
        self._vault_name = vault_name
        self._directory = directory or Path.home() / ".ssh"
        self._session_service = session_service
        self._resolver = resolver
        self._initial_source = initial_source
        self._preselect_bw_item_id = preselect_bw_item_id
        self._allow_break_glass = bool(allow_break_glass)
        self._source: str | None = None
        self._local_keys: list[ScannedKey] = []
        self._bw_items: list[BwItemSummary] = []
        self._existing: dict[str, dict[str, Any]] = {}
        self._existing_ok = False
        self._existing_failure = ""
        self._loading = False
        self._confirming = False
        self._importing = False
        self._fallback_redactor: Any = None
        self._status_raw = tr("Choose a source to begin.")
        self._busy = BusyWork(self, "#vault_import_busy", display=self._display)

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        if action == "picker_focus_filter" and isinstance(self.focused, Input):
            return False
        return super().check_action(action, parameters)

    def _redactor(self) -> Any:
        redactor = getattr(self.app, "redaction_service", None)
        if redactor is not None:
            return redactor
        if self._fallback_redactor is None:
            from servonaut.services.redaction_service import RedactionService

            self._fallback_redactor = RedactionService()
        return self._fallback_redactor

    def _sync_demo_cidr_mask(self) -> None:
        inputs = self.query("#vault_import_cidrs")
        if inputs:
            cidr_input = inputs.first(Input)
            cidr_input.password = bool(getattr(self.app, "demo_mode", False))

    def _sync_break_glass_controls(self) -> None:
        boxes = self.query("#vault_import_break_glass")
        cidr_inputs = self.query("#vault_import_cidrs")
        show_box = self._allow_break_glass and self._source != "bitwarden"
        if boxes:
            box = boxes.first(Checkbox)
            box.display = show_box
            if not show_box and box.value:
                box.value = False
        if cidr_inputs:
            cidr_input = cidr_inputs.first(Input)
            checked = bool(boxes and boxes.first(Checkbox).value)
            cidr_input.display = bool(show_box and checked)

    def on_mount(self) -> None:
        # The sort button belongs to the picker and relabels itself on each press,
        # so its key is told in a tooltip rather than on the label.
        sort_buttons = self.query("#vault_import_sort")
        if sort_buttons:
            sort_buttons.first(Button).tooltip = tr("Change the sort order (Ctrl+T)")
        self._sync_demo_cidr_mask()
        self._sync_break_glass_controls()
        if self._initial_source in {"bitwarden", "ssh"}:
            self.call_after_refresh(self._start_initial_source)

    def _start_initial_source(self) -> None:
        if (
            not self.is_mounted
            or self not in self.app.screen_stack  # closed again before it began
            or self._loading
            or self._confirming
            or self._importing
            or not self.query(FilterableSelection)
        ):
            return
        if self._initial_source == "bitwarden":
            self._source = "bitwarden"
            self._sync_break_glass_controls()
            self._picker().clear_search()
            self.run_worker(self._load_bitwarden(), group="vault_import", exclusive=True)
        elif self._initial_source == "ssh":
            self._source = "ssh"
            self._sync_break_glass_controls()
            self._picker().clear_search()
            self.run_worker(self._load_local(), group="vault_import", exclusive=True)

    def _bw_service(self) -> BwSessionService | None:
        return self._session_service or getattr(self.app, "bw_session_service", None)

    def _display(self, value: str) -> str:
        value = terminal_safe(value)
        if getattr(self.app, "demo_mode", False):
            return self._hidden(value)
        return value

    def _hidden(self, value: str) -> str:
        if getattr(self.app, "redaction_service", None) is not None:
            return vault_text(self.app, value)
        return str(self._redactor().scrub_stream(value))

    def _set_status(self, value: str) -> None:
        self._status_raw = value
        if getattr(self.app, "demo_mode", False):
            value = self._hidden(value)
        self.query_one("#vault_import_status", Static).update(markup_literal(terminal_safe(value)))

    def refresh_after_demo_toggle(self) -> None:
        """Redraw source metadata from cached summaries after a mode switch."""
        # A list still loading is drawn under the current mode once it arrives.
        if self._source == "ssh" and not self._loading:
            self._show_local_options(keep_selection=True)
        elif self._source == "bitwarden" and not self._loading:
            self._show_bitwarden_options(keep_selection=True)
        self._sync_demo_cidr_mask()
        for heading in self.query("#vault_import_title").results(Static):
            heading.update(self._title_content())
        self._set_status(self._status_raw)
        self._busy.redraw()

    def _title_content(self) -> Content:
        """The title, with the vault the keys go into when it is known."""
        title = Content.styled(tr("Import SSH key into encrypted vault"), "bold")
        if not self._vault_name:
            return title
        learn(self.app, "vault", self._vault_name)
        return Content.assemble(title, "\n", literal(tr("Vault: {name}", name=self._display(self._vault_name))))

    def _team_note_widgets(self) -> list[Static]:
        if not self._team_vault:
            return []
        return [Static(TEAM_VAULT_KEY_NOTE, id="vault_import_team_note")]

    def compose(self) -> ComposeResult:
        yield DialogNotificationSpace()
        heading_widgets: list[Any] = [
            Static(self._title_content(), id="vault_import_title"),
            Static(
                tr("Choose a source. Existing files and Bitwarden items are never deleted."),
                id="vault_import_intro",
            ),
            *self._team_note_widgets(),
            Horizontal(
                Button(action_label(tr("Local SSH files"), "ctrl+l"), id="vault_import_local"),
                Button(
                    action_label("Bitwarden", "ctrl+o"),  # not-ui: product name
                    id="vault_import_bitwarden",
                ),
                id="vault_import_choices",
            ),
        ]
        if self._allow_break_glass:
            heading_widgets.extend([
                TickBox(
                    tr("Import as emergency break-glass key (team CA)"),
                    compact=True,
                    id="vault_import_break_glass",
                ),
                Input(
                    placeholder=tr("Allowed source CIDRs, e.g. 10.0.0.0/8, 192.0.2.0/24"),
                    id="vault_import_cidrs",
                ),
            ])
        yield DialogFrame(
            heading=Vertical(*heading_widgets),
            body=DialogContent(
                FilterableSelection(
                    prefix="vault_import",
                    sort_orders=(SortOrder("name", tr("Name")), SortOrder("fingerprint", tr("Fingerprint"))),
                ),
            ),
            status=Vertical(
                Static(tr("Choose a source to begin."), id="vault_import_status"),
                BusyIndicator(id="vault_import_busy"),
            ),
            actions=DialogActions(
                Button(action_label(tr("Cancel"), "esc"), id="vault_import_cancel"),
                Button(
                    action_label(tr("Import selected"), "ctrl+s"), variant="primary",
                    id="vault_import_confirm", disabled=True,
                ),
                id="vault_import_actions",
            ),
            size="large",
            id="vault_import_modal",
        )

    def on_checkbox_changed(self, event: Checkbox.Changed) -> None:
        if event.checkbox.id != "vault_import_break_glass":
            return
        event.stop()
        cidr_inputs = self.query("#vault_import_cidrs")
        if not cidr_inputs:
            return
        cidr_input = cidr_inputs.first(Input)
        show_input = bool(event.value and self._source != "bitwarden")
        cidr_input.display = show_input
        if show_input:
            self.call_after_refresh(cidr_input.focus)
        elif not event.value:
            self._set_status(tr("Break-glass mode disabled; selected key(s) will import as regular SSH keys."))

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id != "vault_import_cidrs":
            return
        event.stop()
        if not self._allow_break_glass or self._source == "bitwarden":
            return
        boxes = self.query("#vault_import_break_glass")
        if not boxes or not boxes.first(Checkbox).value:
            return
        parts = [part.strip() for part in event.value.split(",") if part.strip()]
        if not parts:
            self._set_status(tr("Enter comma-separated IPv4/IPv6 CIDRs (e.g. 10.0.0.0/8)."))
            return
        try:
            normalized = normalized_cidrs(parts)
        except VaultUserError as exc:
            self._set_status(said_words(self.app, str(exc)))
            return
        networks = trc("between items of a list", ", ").join(normalized)
        self._set_status(tr("Break-glass source networks: {networks}", networks=networks))

    def _confirm(self) -> Button:
        return self.query_one("#vault_import_confirm", Button)

    def _label_confirm(self, text: str) -> None:
        button = self._confirm()
        button.label = action_label(text, "ctrl+s")
        # A label change alone keeps the button's old width and clips the count.
        button.refresh(layout=True)

    def _refresh_confirm(self) -> None:
        """Show how many keys the import takes, hidden rows included."""
        picker = self._picker()
        count = len(picker.selected)
        button = self._confirm()
        self._label_confirm(tr("Import selected ({selected})", selected=count))
        # A running import holds Import back and gives its state back when it ends.
        if (
            not self._busy.holds("#vault_import_confirm")
            and not self._loading
            and not self._confirming
            and not self._importing
        ):
            button.disabled = not count or not self._existing_ok

    def _show_options(self, rows: list[SelectionRow], message: str, *, keep_selection: bool = False) -> None:
        self._picker().set_rows(rows, keep_selection=keep_selection)
        self._refresh_confirm()
        self._set_status(message)

    def on_filterable_selection_changed(self, event: FilterableSelection.Changed) -> None:
        event.stop()
        self._refresh_confirm()

    async def _load_existing(self) -> None:
        """Read the keys the vault already holds; a failure blocks the import."""
        try:
            self._existing = dict(await self._service.stored_keys(vault_id=self._vault_id))
            self._existing_ok = True
            self._existing_failure = ""
        except Exception as exc:
            logger.warning("Could not read the vault's existing keys (%s)", loggable_failure(exc))
            self._existing = {}
            self._existing_ok = False
            self._existing_failure = failure_words(self.app, exc)

    def _existing_plain(self, fingerprint: str | None) -> str:
        """Plain text of the note for a key the vault holds ('' when it does not)."""
        if not fingerprint or fingerprint not in self._existing:
            return ""
        name = self._existing[fingerprint].get("name")
        if isinstance(name, str) and name:
            return tr("already in this vault as {name}", name=self._display(name))
        return tr("already in this vault")

    def _existing_note(self, fingerprint: str | None) -> str:
        """Label suffix for a key the vault holds ('' when it does not)."""
        if not fingerprint or fingerprint not in self._existing:
            return ""
        name = self._existing[fingerprint].get("name")
        if isinstance(name, str) and name:
            # A separator keeps a name ending in a backslash from escaping the closing tag.
            note = tr("already in this vault as {name}", name=markup_literal(self._display(name)))
            return f"  [dim]{note} [/dim]"
        note = tr("already in this vault")
        return f"  [dim]{note}[/dim]"

    def _found_message(self, source: str, total: int, duplicates: int) -> str:
        """What a source holds: local key files (``ssh``) or Bitwarden items."""
        local = source == "ssh"
        if not self._existing_ok:
            if local:
                return tr(
                    "Found {total} local SSH key candidate(s); could not check the vault for existing keys "
                    "({reason}), so import is blocked. Cancel and reopen to retry.",
                    total=total, reason=self._existing_failure,
                )
            return tr(
                "Found {total} Bitwarden SSH item(s); could not check the vault for existing keys "
                "({reason}), so import is blocked. Cancel and reopen to retry.",
                total=total, reason=self._existing_failure,
            )
        if not duplicates:
            if local:
                return tr("Found {total} local SSH key candidate(s).", total=total)
            return tr("Found {total} Bitwarden SSH item(s).", total=total)
        if local:
            return tr(
                "Found {total} local SSH key candidate(s). {duplicates} already in this vault.",
                total=total, duplicates=duplicates,
            )
        return tr(
            "Found {total} Bitwarden SSH item(s). {duplicates} already in this vault.",
            total=total, duplicates=duplicates,
        )

    def _directory_label(self) -> str:
        """The scanned directory as the user knows it: under ``~`` when it is in their home."""
        try:
            return "~/" + self._directory.relative_to(Path.home()).as_posix()
        except ValueError:
            return str(self._directory)

    async def _load_local(self) -> None:
        self._loading = True
        self._confirm().disabled = True
        self._label_confirm(tr("Import selected"))
        self._set_status("")
        try:
            reading = tr("Reading SSH keys in {directory}…", directory=self._directory_label())
            with self._busy.running(reading, hold=_SOURCE_BUTTONS):
                self._local_keys = await asyncio.to_thread(scan_directory, self._directory)
                await self._load_existing()
        except KeyImportError:
            self._show_options([], tr("Could not scan the selected SSH directory."))
            return
        finally:
            self._loading = False

        self._show_local_options()

    def _show_local_options(self, *, keep_selection: bool = False) -> None:
        rows: list[SelectionRow] = []
        duplicates = 0
        for index, key in enumerate(self._local_keys):
            name = self._display(key.filename)
            target = self._display(key.resolved_target) if key.resolved_target else ""
            fingerprint = getattr(key, "fingerprint", None)
            shown_fingerprint = self._display(fingerprint) if fingerprint else None
            label = markup_literal(name)
            pieces = [name]
            if key.resolved_target:
                label += f"  [dim]→ {markup_literal(target)} [/dim]"
                pieces.append(target)
            if key.encrypted:
                hint = tr("encrypted — select to enter its passphrase")
                label += f"  [dim]{hint}[/dim]"
                pieces.append(hint)
            if key.error:
                hint = tr("unreadable or unsupported")
                label += f"  [dim]{hint}[/dim]"
                pieces.append(hint)
            note = self._existing_note(fingerprint)
            if note:
                duplicates += 1
                pieces.append(self._existing_plain(fingerprint))
            if shown_fingerprint:
                pieces.append(without_digest_prefix(shown_fingerprint))
            rows.append(SelectionRow(
                value=index,
                label=label + note,
                search_text=" ".join(pieces),
                # Everybody with access to a team vault can copy what goes into it, so each key is a choice.
                selected=not (self._team_vault or note or key.encrypted or key.error),
                disabled=bool(note) or bool(key.error),
                sort_keys={"name": name.casefold(), "fingerprint": shown_fingerprint},
            ))
        message = self._found_message("ssh", len(self._local_keys), duplicates)
        self._show_options(rows, message, keep_selection=keep_selection)

    async def _load_bitwarden(self) -> None:
        service = self._bw_service()
        if service is None:
            self._set_status(tr("Bitwarden session service is unavailable."))
            return
        self._loading = True
        self._confirm().disabled = True
        self._label_confirm(tr("Import selected"))
        self._set_status("")
        try:
            with self._busy.running(tr("Unlocking Bitwarden…"), hold=_SOURCE_BUTTONS) as job:
                unlocked = await self.app.push_screen_wait(BwUnlockModal(service))
                if unlocked is not True:
                    self._set_status(tr("Bitwarden remained locked; no items were read."))
                    return
                self._busy.say(job, tr("Loading Bitwarden SSH items…"))
                self._bw_items = await service.list_items(folder_id=None, ssh_only=True)
                await self._load_existing()
        except BwError as exc:
            self._set_status(exc.message)
            return
        except Exception:
            self._set_status(tr("Could not list Bitwarden SSH items."))
            return
        finally:
            self._loading = False

        self._show_bitwarden_options()

    def _show_bitwarden_options(self, *, keep_selection: bool = False) -> None:
        rows: list[SelectionRow] = []
        duplicates = 0
        for index, item in enumerate(self._bw_items):
            if not item.id:
                continue
            name = self._display(item.name or tr("Unnamed SSH key"))
            detail = self._display(item.fingerprint or item.id)
            label = f"{markup_literal(name)}  [dim]{markup_literal(detail)} [/dim]"
            note = self._existing_note(item.fingerprint)
            pieces = [name, without_digest_prefix(detail)]
            if note:
                duplicates += 1
                pieces.append(self._existing_plain(item.fingerprint))
            rows.append(SelectionRow(
                value=index,
                label=label + note,
                search_text=" ".join(pieces),
                selected=bool(self._preselect_bw_item_id and item.id == self._preselect_bw_item_id and not note),
                disabled=bool(note),
                sort_keys={
                    "name": name.casefold(),
                    "fingerprint": self._display(item.fingerprint) if item.fingerprint else None,
                },
            ))
        self._show_options(
            rows, self._found_message("bitwarden", len(rows), duplicates),
            keep_selection=keep_selection,
        )

    async def _local_private_key(self, key: ScannedKey) -> bytearray | None:
        try:
            raw = bytearray(await asyncio.to_thread(read_key_bytes, key.path))
        except KeyImportError:
            self.app.notify(tr("Could not read the selected SSH key file."), severity="warning", markup=False)
            return None
        try:
            if not key.encrypted:
                decrypted = await asyncio.to_thread(load_unencrypted_key, bytes(raw))
            else:
                decrypted = await self._decrypt_with_prompt(bytes(raw), key.filename)
            if decrypted is None:
                return None
            return bytearray(decrypted.private_key.encode("utf-8"))
        except KeyImportError as exc:
            self.app.notify(exc.message, severity="warning", markup=False)
            return None
        finally:
            for index in range(len(raw)):
                raw[index] = 0

    async def _decrypt_with_prompt(self, data: bytes, filename: str) -> DecryptedKey | None:
        while True:
            passphrase = await self.app.push_screen_wait(BwPassphraseModal(self._display(filename)))
            if passphrase is None:
                return None
            try:
                return await asyncio.to_thread(decrypt_private_key, data, passphrase)
            except WrongPassphraseError:
                self.app.notify(tr("Wrong passphrase. Try again or skip this key."), severity="warning", markup=False)
            except KeyImportError as exc:
                self.app.notify(exc.message, severity="warning", markup=False)
                return None

    async def _import_local(
        self,
        index: int,
        summary: ImportSummary,
        *,
        break_glass_from_cidrs: list[str] | None = None,
    ) -> None:
        if not 0 <= index < len(self._local_keys):
            return
        key = self._local_keys[index]
        private = await self._local_private_key(key)
        if private is None:
            summary["skipped"] += 1
            return
        kwargs: dict[str, Any] = {
            "source": "ssh",
            "vault_id": self._vault_id,
            "path": str(key.path),
            "private_key": private,
            "known_keys": self._existing,
        }
        if break_glass_from_cidrs is not None:
            kwargs["break_glass_from_cidrs"] = break_glass_from_cidrs
        try:
            result = await self._service.import_keys(**kwargs)
        except VaultDuplicateKey as exc:
            self._note_duplicate(summary, key.filename, exc)
            return
        except Exception:
            summary["failed"] += 1
            self.app.notify(tr("Could not import the selected SSH key."), severity="error", markup=False)
            return
        finally:
            for position in range(len(private)):
                private[position] = 0
        self._record_import(summary, result, "ssh", key.filename)
        self._remember_import(result)

    async def _import_bitwarden(
        self, index: int, summary: ImportSummary, say: Callable[[str], None] = lambda _message: None,
        position: int = 1, total: int = 1, *, break_glass_from_cidrs: list[str] | None = None,
    ) -> None:
        if not 0 <= index < len(self._bw_items):
            return
        item = self._bw_items[index]
        resolver = self._resolver
        if resolver is None:
            session = self._bw_service()
            if session is None:
                summary["failed"] += 1
                return
            resolver = BwResolver(session_getter=session.session)
        say(_reading_message(position, total))
        try:
            private_text = await asyncio.to_thread(resolver.resolve_ssh_key, item.id)
            private = bytearray(private_text.encode("utf-8"))
        except BwError as exc:
            summary["failed"] += 1
            self.app.notify(exc.message, severity="error", markup=False)
            return
        except Exception:
            summary["failed"] += 1
            self.app.notify(tr("Could not read the selected Bitwarden SSH key."), severity="error", markup=False)
            return
        say(_importing_message(position, total))
        kwargs: dict[str, Any] = {
            "source": "bitwarden",
            "vault_id": self._vault_id,
            "private_key": private,
            "source_ref": item.id,
            "name": item.name,
            "known_keys": self._existing,
        }
        if break_glass_from_cidrs is not None:
            kwargs["break_glass_from_cidrs"] = break_glass_from_cidrs
        try:
            result = await self._service.import_keys(**kwargs)
        except VaultDuplicateKey as exc:
            self._note_duplicate(summary, item.name or tr("Bitwarden SSH key"), exc)
            return
        except Exception:
            summary["failed"] += 1
            self.app.notify(tr("Could not import the selected Bitwarden SSH key."), severity="error", markup=False)
            return
        finally:
            for position in range(len(private)):
                private[position] = 0
        self._record_import(summary, result, "bitwarden", item.id)
        self._remember_import(result)

    def _note_duplicate(self, summary: ImportSummary, label: str, exc: VaultDuplicateKey) -> None:
        summary["duplicates"] += 1
        self.app.notify(
            tr("{key}: {reason}; skipped.", key=self._display(label), reason=exc.described()), severity="warning", markup=False,
        )
        if exc.fingerprint:
            self._existing[exc.fingerprint] = {"item_id": exc.existing_item_id, "name": exc.existing_name}

    def _remember_import(self, result: Any) -> None:
        """Note a stored key so a second selected copy is refused as a duplicate."""
        if not isinstance(result, dict) or not isinstance(result.get("item_id"), str):
            return
        fingerprint = result.get("public_fingerprint")
        if isinstance(fingerprint, str) and fingerprint:
            name = result.get("name")
            self._existing[fingerprint] = {
                "item_id": result["item_id"], "name": name if isinstance(name, str) and name else None,
            }

    @staticmethod
    def _record_import(summary: ImportSummary, result: Any, source: str, source_ref: str) -> None:
        if not isinstance(result, dict) or not isinstance(result.get("item_id"), str):
            summary["failed"] += 1
            return
        item_id = result["item_id"]
        summary["imported"] += 1
        summary["imported_ids"].append(item_id)
        reference = {"vault_item_id": item_id, "source": source, "source_ref": source_ref}
        item_type = result.get("type")
        if isinstance(item_type, str) and item_type:
            reference["type"] = item_type
        name = result.get("name")
        if isinstance(name, str) and name:
            reference["name"] = name
        fingerprint = result.get("public_fingerprint")
        if isinstance(fingerprint, str):
            reference["fingerprint"] = fingerprint
        summary["references"].append(reference)

    def _selected_break_glass_label(self, index: int) -> str | None:
        if self._source == "ssh" and 0 <= index < len(self._local_keys):
            return self._local_keys[index].filename
        return None

    def _validated_break_glass_cidrs(self) -> tuple[bool, list[str] | None]:
        """Validate optional break-glass source CIDRs before starting an import."""
        if not self._allow_break_glass or self._source == "bitwarden":
            return True, None
        boxes = self.query("#vault_import_break_glass")
        if not boxes or not boxes.first(Checkbox).value:
            return True, None
        cidr_inputs = self.query("#vault_import_cidrs")
        raw = cidr_inputs.first(Input).value if cidr_inputs else ""
        parts = [part.strip() for part in raw.split(",") if part.strip()]
        try:
            return True, normalized_cidrs(parts)
        except (VaultUserError, ValueError) as exc:
            msg = said_words(self.app, str(exc)) or tr(
                "Enter valid comma-separated IPv4/IPv6 CIDRs (for example 10.0.0.0/8), "
                "or uncheck break-glass import."
            )
            self._set_status(msg)
            self.app.notify(self._display(msg), severity="warning", markup=False)
            if cidr_inputs:
                self.call_after_refresh(cidr_inputs.first(Input).focus)
            return False, None

    async def _import_selected(self) -> None:
        if self._confirming or self._importing:
            return
        if self._source is None:
            self.app.notify(tr("Choose an import source first."), severity="warning", markup=False)
            return
        if not self._existing_ok:
            self.app.notify(
                tr(
                    "Could not check the vault for existing keys: import is blocked to avoid duplicates. "
                    "Cancel and reopen to retry."
                ),
                severity="error", markup=False,
            )
            return
        selected = list(self._picker().selected)
        if not selected:
            self.app.notify(tr("Select at least one SSH key."), severity="warning", markup=False)
            return
        cidrs_ok, cidrs = self._validated_break_glass_cidrs()
        if not cidrs_ok:
            return
        if cidrs is not None:
            if len(selected) != 1:
                msg = tr("Select exactly one SSH key when importing a break-glass key.")
                self._set_status(msg)
                self.app.notify(msg, severity="warning", markup=False)
                return
            key_label = self._selected_break_glass_label(selected[0])
            shown_cidrs = self._display(trc("between items of a list", ", ").join(cidrs))
            if key_label is None:
                question = message_content(
                    tr(
                        "Import the selected SSH key as an emergency root break-glass key for source "
                        "network(s) [bold]{networks}[/bold]?",
                        networks="${networks}",
                    ),
                    networks=shown_cidrs,
                )
            else:
                question = message_content(
                    tr(
                        "Import [bold]{key}[/bold] as an emergency root break-glass key for source "
                        "network(s) [bold]{networks}[/bold]?",
                        key="${key}", networks="${networks}",
                    ),
                    key=self._display(key_label), networks=shown_cidrs,
                )
            self._confirming = True
            if self.is_mounted:
                self._refresh_confirm()
            try:
                confirmed = await self.app.push_screen_wait(
                    ConfirmActionScreen(
                        tr("Confirm break-glass import"),
                        question,
                        [
                            tr("grant emergency root access when enrolled into hosts by the team CA"),
                            tr("restrict key use to source network(s): {networks}", networks=markup_literal(shown_cidrs)),
                        ],
                        "BREAK-GLASS",
                        tr("Import break-glass key"),
                        severity="danger",
                    )
                )
            finally:
                self._confirming = False
                if self.is_mounted and not self._importing:
                    self._refresh_confirm()
            if not confirmed:
                return
        self._importing = True
        summary: ImportSummary = {"imported": 0, "skipped": 0, "failed": 0, "duplicates": 0, "imported_ids": [], "references": []}
        total = len(selected)
        try:
            with self._busy.running(_importing_message(1, total), hold=_IMPORT_HOLDS) as job:
                for position, index in enumerate(selected, start=1):
                    if self._source == "ssh":
                        self._busy.say(job, _importing_message(position, total))
                        await self._import_local(index, summary, break_glass_from_cidrs=cidrs)
                    else:
                        await self._import_bitwarden(
                            index, summary, partial(self._busy.say, job), position, total,
                            break_glass_from_cidrs=cidrs,
                        )
            logger.info(
                "Vault key import (%s) into vault %s: %d imported, %d already in the vault, %d failed",
                self._source, self._vault_id, summary["imported"], summary["duplicates"], summary["failed"],
            )
            self.dismiss_when_shown(summary)
        finally:
            self._importing = False

    def on_button_pressed(self, event: Button.Pressed) -> None:
        button_id = event.button.id
        if button_id == "vault_import_cancel":
            self.action_cancel()
        elif button_id == "vault_import_local" and not self._loading and not self._confirming and not self._importing:
            self._source = "ssh"
            self._sync_break_glass_controls()
            self._picker().clear_search()
            self.run_worker(self._load_local(), group="vault_import", exclusive=True)
        elif button_id == "vault_import_bitwarden" and not self._loading and not self._confirming and not self._importing:
            self._source = "bitwarden"
            self._sync_break_glass_controls()
            self._picker().clear_search()
            self.run_worker(self._load_bitwarden(), group="vault_import", exclusive=True)
        elif button_id == "vault_import_confirm" and not self._loading and not self._confirming and not self._importing:
            self.run_worker(self._import_selected(), group="vault_import", exclusive=True)

    def action_cancel(self) -> None:
        # Closing the dialog cancels its work: an import stopped midway is half done.
        if self._confirming:
            return
        if self._importing:
            self._set_status(tr("The import is still running: wait for it to finish before closing."))
        elif self._loading:
            self._set_status(tr("Still loading the key list: wait for it to finish before closing."))
        else:
            self.dismiss(None)
