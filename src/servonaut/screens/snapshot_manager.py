"""Snapshot manager screen — list, restore, rename, delete, push config snapshots."""
from __future__ import annotations

import asyncio
import logging
from datetime import datetime
from typing import Any, Dict, List, Optional

from servonaut.i18n import tr, trc, trn
from servonaut.utils.markup import escape_markup as escape
from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.content import Content
from textual.containers import Container, Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, DataTable, Footer, Input, Static

from servonaut.screens._compact_actions import sync_compact_buttons
from servonaut.screens._demo_resolve import display_text
from servonaut.screens._vault_platform_text import vault_unsupported_text
from servonaut.widgets.action_button import ActionButton, ActionRow
from servonaut.widgets.dialogs import (
    DialogActions,
    DialogBody,
    DialogFrame,
    DialogNotificationSpace,
)
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen
from servonaut.services import config_crypto
from servonaut.services.memory.custody_errors import custody_error_message
from servonaut.services.vault import platform_support
from servonaut.services.memory.custody_move import MoveAborted, prove_recovery_key
from servonaut.widgets.redrawn_table import RedrawnTable

logger = logging.getLogger(__name__)


class LabelInputModal(ModalScreen[Optional[str]]):
    """Plain text input for a snapshot label (rename + push-new).

    Dismisses with the trimmed label string (1–100 chars) or None on cancel.
    """

    BINDINGS = [Binding("escape", "cancel", tr("Cancel"), show=True)]

    AUTO_FOCUS = "#label_input"

    def __init__(self, title: str, initial: str = "", placeholder: str = "") -> None:
        super().__init__(classes="dialog-screen")
        self._title = title
        self._initial = initial
        self._placeholder = placeholder or tr("e.g. MacBook Pro")

    def compose(self) -> ComposeResult:
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(
                f"[bold $text-accent]{self._title}[/bold $text-accent]",
                id="label_modal_title",
            ),
            body=DialogBody(
                Static(
                    tr("[dim]1–100 characters. Visible server-side.[/dim]"),
                    id="label_modal_hint",
                ),
            ),
            status=Vertical(
                Input(
                    value=self._initial,
                    placeholder=self._placeholder,
                    id="label_input",
                ),
                Static("", id="label_modal_error"),
            ),
            actions=DialogActions(
                Button(tr("Save"), variant="primary", id="btn_label_save"),
                Button(tr("Cancel"), id="btn_label_cancel"),
                id="label_modal_buttons",
            ),
            id="label_modal_container",
            size="compact",
        )

    def on_mount(self) -> None:
        self.query_one("#label_input", Input).focus()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id == "label_input":
            self._submit()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn_label_save":
            self._submit()
        else:
            self.dismiss(None)

    def _submit(self) -> None:
        value = self.query_one("#label_input", Input).value.strip()
        error = self.query_one("#label_modal_error", Static)
        if not value:
            error.update(tr("[$text-error]Label cannot be empty[/$text-error]"))
            return
        if len(value) > 100:
            error.update(tr("[$text-error]Label must be 100 characters or fewer[/$text-error]"))
            return
        self.dismiss(value)

    def action_cancel(self) -> None:
        self.dismiss(None)


class ConfirmModal(ModalScreen[bool]):
    """Yes/No confirmation modal. Dismisses with True (confirm) or False."""

    BINDINGS = [
        Binding("escape", "cancel", tr("Cancel"), show=True),
        Binding("y", "confirm", tr("Yes"), show=False),
        Binding("n", "cancel", tr("No"), show=False),
    ]

    AUTO_FOCUS = "#btn_confirm_no"

    def __init__(self, title: str, message: "str | Content", danger: bool = False) -> None:
        super().__init__(classes="dialog-screen")
        self._title = title
        self._message = message
        self._danger = danger

    def compose(self) -> ComposeResult:
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(
                f"[bold $text-accent]{self._title}[/bold $text-accent]",
                id="confirm_modal_title",
            ),
            body=DialogBody(Static(self._message, id="confirm_modal_message")),
            actions=DialogActions(
                Button(
                    tr("Confirm"),
                    variant="error" if self._danger else "primary",
                    id="btn_confirm_yes",
                ),
                Button(tr("Cancel"), id="btn_confirm_no"),
                id="confirm_modal_buttons",
            ),
            id="confirm_modal_container",
            size="compact",
            severity="danger" if self._danger else "neutral",
        )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "btn_confirm_yes")

    def action_confirm(self) -> None:
        self.dismiss(True)

    def action_cancel(self) -> None:
        self.dismiss(False)


class SnapshotManagerScreen(WorkspaceScreen):
    """List and manage cloud config snapshots."""

    AUTO_FOCUS = "#snapshots_container"

    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 64
    CONTENT_NARROW_WIDTH = 112

    BINDINGS = [
        Binding("escape", "back", tr("Back"), show=True),
        Binding("r", "restore", tr("Restore"), show=True),
        Binding("l", "pull_latest", tr("Pull latest"), show=True),
        Binding("n", "rename", tr("Rename"), show=True),
        Binding("d", "delete", tr("Delete"), show=True),
        Binding("p", "push_new", tr("Push new"), show=True),
        Binding("f5", "refresh", tr("Refresh"), show=True),
    ]

    def __init__(self) -> None:
        super().__init__()
        self._snapshots: List[Dict[str, Any]] = []
        self._loading: bool = False
        self._moving_key: bool = False

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls(tr("Config snapshots"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            yield VerticalScroll(
                Container(
                    Static(
                        tr("[bold $text-accent]Config snapshots[/bold $text-accent]"),
                        id="snapshots_header",
                    ),
                    Static(
                        tr(
                            "[dim]Some snapshots still use your sync passphrase. Move the key "
                            "to your vault to stop needing it.[/dim]"
                        ),
                        id="snapshots_move_notice",
                    ),
                    Button(tr("Move key to vault"), id="snap_btn_move_to_vault"),
                    id="snapshots_context",
                ),
                Horizontal(
                    VerticalScroll(
                        Static(
                            tr(
                                "[dim]Click a row, then use the keys below or the buttons. "
                                "Restore pulls a snapshot and replaces your local config. "
                                "Snapshots are client-encrypted with your vault key or sync "
                                "passphrase.[/dim]"
                            ),
                            id="snapshots_hint",
                        ),
                        Static("", id="snapshots_status"),
                        Horizontal(
                            Container(
                                Static(tr("Cloud snapshots"), classes="backup-panel-heading"),
                                ActionRow(
                                    ActionButton(
                                        tr("Pull latest"), "l", short=trc("short button label", "Pull"),
                                        role="primary", id="btn_pull_latest",
                                    ),
                                    ActionButton(
                                        tr("Push new"), "p", short=trc("short button label", "Push"),
                                        id="btn_push_new",
                                    ),
                                    ActionButton(tr("Refresh"), "F5", id="btn_refresh"),
                                    keep_hints=True,
                                    classes="backup-action-buttons",
                                ),
                                id="snapshots_cloud_actions",
                                classes="backup-action-panel",
                            ),
                            Container(
                                Static(tr("Selected snapshot"), classes="backup-panel-heading"),
                                ActionRow(
                                    ActionButton(tr("Restore"), "r", id="btn_restore"),
                                    ActionButton(tr("Rename"), "n", id="btn_rename"),
                                    ActionButton(tr("Delete"), "d", role="error", id="btn_delete"),
                                    keep_hints=True,
                                    classes="backup-action-buttons",
                                ),
                                classes="backup-action-panel",
                            ),
                            id="snapshots_actions",
                        ),
                        id="snapshots_tools",
                    ),
                    Container(
                        Static(tr("Encrypted cloud history"), classes="backup-panel-heading"),
                        Static(tr("Loading snapshots…"), id="snapshots_empty"),
                        RedrawnTable(id="snapshots_table", zebra_stripes=True, cursor_type="row"),
                        id="snapshots_records",
                    ),
                    id="snapshots_workspace",
                ),
                id="snapshots_container",
                classes="workspace-content",
            )
        yield Footer()

    def sync_workspace_controls(self) -> None:
        super().sync_workspace_controls()
        sync_compact_buttons(self)

    def on_mount(self) -> None:
        sync_compact_buttons(self)
        table = self.query_one("#snapshots_table", DataTable)
        table.add_columns("#", tr("Label"), tr("Version"), tr("Created"), tr("Hash"))
        self._sync_move_offer()
        self._refresh()

    # ------------------------------------------------------------------
    # Loading
    # ------------------------------------------------------------------

    def _refresh(self) -> None:
        if self._loading:
            return
        self._loading = True
        self._set_status(tr("[dim]Loading snapshots…[/dim]"))
        self.run_worker(self._load_snapshots(), exclusive=True, name="load_snapshots")

    async def _load_snapshots(self) -> None:
        try:
            sync = self._sync_service()
            if sync is None:
                self._set_status(
                    tr("[$text-error]Config sync is not available on this plan.[/$text-error]")
                )
                return
            snapshots = await sync.list_snapshots(limit=100)
            self._snapshots = snapshots
            self._render_table()
            self._sync_move_offer()
            self._set_status(self._count_status())
        except Exception as exc:
            logger.error("Failed to list snapshots: %s", exc)
            self._set_status(tr(
                "[$text-error]Failed to load snapshots: {error}[/$text-error]",
                error=escape(display_text(self.app, self._short_err(exc))),
            ))
        finally:
            self._loading = False

    def _render_table(self) -> None:
        table = self.query_one("#snapshots_table", DataTable)
        row = table.cursor_row
        # The next question is about the selected row: it stays the same snapshot.
        selected = table.ordered_rows[row].key if 0 <= row < table.row_count else None
        table.clear()
        def _s(x: str) -> str:
            if self.app.demo_mode and self.app.redaction_service:
                return self.app.redaction_service.scrub_stream(x)
            return x

        for idx, snap in enumerate(self._snapshots, start=1):
            table.add_row(
                str(idx),
                Text(_s(str(snap.get("label") or snap.get("name") or "—"))),
                str(snap.get("version", "—")),
                self._format_date(snap.get("created_at")),
                str(snap.get("hash", ""))[:16],
                key=str(snap.get("id", idx)),
            )
        if selected is not None and table.row_count:
            if selected in table.rows:
                row = table.get_row_index(selected)
            table.move_cursor(row=min(row, table.row_count - 1))  # a deleted one leaves its place to the next

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------

    def on_button_pressed(self, event: Button.Pressed) -> None:
        mapping = {
            "btn_pull_latest": self.action_pull_latest,
            "btn_restore": self.action_restore,
            "btn_rename": self.action_rename,
            "btn_delete": self.action_delete,
            "btn_push_new": self.action_push_new,
            "btn_refresh": self.action_refresh,
            "snap_btn_move_to_vault": self.action_move_key_to_vault,
        }
        action = mapping.get(event.button.id or "")
        if action:
            action()

    def action_back(self) -> None:
        self.app.pop_screen()

    def action_refresh(self) -> None:
        self._refresh()

    def action_restore(self) -> None:
        snap = self._selected()
        if not snap:
            return
        self._confirm_and_restore(snap)

    def action_pull_latest(self) -> None:
        """One-click restore of the most recent snapshot.

        list_snapshots returns server-side newest-first, so index 0 is the
        latest. Skips the row-selection step but still confirms — restore
        overwrites local config and is hard to reverse.
        """
        if not self._snapshots:
            self.notify(
                tr("No snapshots to pull yet. Push one first with 'p'."),
                severity="warning",
            )
            return
        self._confirm_and_restore(self._snapshots[0])

    def _confirm_and_restore(self, snap: Dict[str, Any]) -> None:
        label = snap.get("label") or snap.get("version")
        if label:
            message = tr(
                "Replace your local config with snapshot [bold]{label}[/bold]?\n"
                "Local-only fields (instance keys, paths) will be preserved.",
                label=escape(str(label)),
            )
        else:
            message = tr(
                "Replace your local config with snapshot [bold]this snapshot[/bold]?\n"
                "Local-only fields (instance keys, paths) will be preserved."
            )
        self.app.push_screen(
            ConfirmModal(title=tr("Restore snapshot"), message=message),
            callback=lambda ok: self._restore_after_confirm(snap, ok),
        )

    def _restore_after_confirm(self, snap: Dict[str, Any], ok: Optional[bool]) -> None:
        if not ok:
            return
        self._prompt_passphrase_then(
            lambda pp: self.run_worker(
                self._do_restore(snap, pp), exclusive=True, name="restore_snapshot"
            ),
            snapshot=snap,
        )

    async def _do_restore(self, snap: Dict[str, Any], passphrase: Optional[str]) -> None:
        sync = self._sync_service()
        if sync is None:
            return
        snapshot_id = snap.get("id") or snap.get("version")
        self._set_status(tr("[dim]Downloading and decrypting…[/dim]"))
        try:
            config_data = await sync.restore_by_id(str(snapshot_id), passphrase=passphrase)
            sync.apply_remote_config(config_data)
            self.notify(tr("Snapshot restored. Restart Servonaut to apply fully."),
                        severity="information")
            self._set_status(tr("[$text-success]Snapshot restored.[/$text-success]"))
        except config_crypto.DecryptionError as exc:
            if self._is_vault_snapshot(snap):
                # The text is the client's own (key missing or vault locked).
                self.notify(self._short_err(exc), severity="error", markup=False)
                self._set_status(f"[$text-error]{escape(self._short_err(exc))}[/$text-error]")
            else:
                self.notify(tr("Wrong passphrase or corrupted snapshot."), severity="error")
                self._set_status(tr("[$text-error]Decryption failed.[/$text-error]"))
        except Exception as exc:
            logger.error("Restore failed: %s", exc)
            self.notify(
                tr("Restore failed: {error}", error=self._short_err(exc)),
                severity="error", markup=False,
            )
            self._set_status(tr(
                "[$text-error]Restore failed: {error}[/$text-error]",
                error=escape(display_text(self.app, self._short_err(exc))),
            ))

    def action_rename(self) -> None:
        snap = self._selected()
        if not snap:
            return
        current = str(snap.get("label") or "")
        self.app.push_screen(
            LabelInputModal(title=tr("Rename snapshot"), initial=current),
            callback=lambda new_label: self._rename_after_input(snap, new_label),
        )

    def _rename_after_input(self, snap: Dict[str, Any], new_label: Optional[str]) -> None:
        if not new_label:
            return
        self.run_worker(self._do_rename(snap, new_label), exclusive=True, name="rename_snapshot")

    async def _do_rename(self, snap: Dict[str, Any], new_label: str) -> None:
        sync = self._sync_service()
        if sync is None:
            return
        snapshot_id = snap.get("id")
        if not snapshot_id:
            self.notify(tr("Cannot rename: snapshot id missing."), severity="error")
            return
        self._set_status(tr("[dim]Renaming…[/dim]"))
        try:
            await sync.rename_snapshot(str(snapshot_id), new_label)
            self.notify(
                tr("Renamed to {label}", label=new_label), severity="information", markup=False,
            )
            await self._load_snapshots()
        except Exception as exc:
            logger.error("Rename failed: %s", exc)
            self.notify(
                tr("Rename failed: {error}", error=self._short_err(exc)),
                severity="error", markup=False,
            )
            self._set_status(tr(
                "[$text-error]Rename failed: {error}[/$text-error]",
                error=escape(display_text(self.app, self._short_err(exc))),
            ))

    def action_delete(self) -> None:
        snap = self._selected()
        if not snap:
            return
        label = snap.get("label") or snap.get("version")
        if label:
            message = tr(
                "Permanently delete [bold]{label}[/bold]?\nThis cannot be undone.",
                label=escape(str(label)),
            )
        else:
            message = tr("Permanently delete [bold]this snapshot[/bold]?\nThis cannot be undone.")
        self.app.push_screen(
            ConfirmModal(title=tr("Delete snapshot"), message=message, danger=True),
            callback=lambda ok: self._delete_after_confirm(snap, ok),
        )

    def _delete_after_confirm(self, snap: Dict[str, Any], ok: Optional[bool]) -> None:
        if not ok:
            return
        self.run_worker(self._do_delete(snap), exclusive=True, name="delete_snapshot")

    async def _do_delete(self, snap: Dict[str, Any]) -> None:
        sync = self._sync_service()
        if sync is None:
            return
        snapshot_id = snap.get("id")
        if not snapshot_id:
            self.notify(tr("Cannot delete: snapshot id missing."), severity="error")
            return
        self._set_status(tr("[dim]Deleting…[/dim]"))
        try:
            await sync.delete_snapshot(str(snapshot_id))
            self.notify(tr("Snapshot deleted"), severity="information")
            await self._load_snapshots()
        except Exception as exc:
            logger.error("Delete failed: %s", exc)
            self.notify(
                tr("Delete failed: {error}", error=self._short_err(exc)),
                severity="error", markup=False,
            )
            self._set_status(tr(
                "[$text-error]Delete failed: {error}[/$text-error]",
                error=escape(display_text(self.app, self._short_err(exc))),
            ))

    def action_push_new(self) -> None:
        import socket
        default_label = socket.gethostname() or "servonaut"
        self.app.push_screen(
            LabelInputModal(
                title=tr("Push new snapshot"),
                initial=default_label,
                placeholder=tr("e.g. MacBook Pro"),
            ),
            callback=lambda label: self._push_after_label(label),
        )

    def _push_after_label(self, label: Optional[str]) -> None:
        if not label:
            return
        # Only the very first push (account has no snapshots yet) lets the user
        # choose a brand-new passphrase. Subsequent pushes must reuse the
        # existing account passphrase so all snapshots share one key.
        self._prompt_passphrase_then(
            lambda pp: self.run_worker(
                self._do_push(label, pp), exclusive=True, name="push_snapshot"
            ),
            allow_set=not self._snapshots,
        )

    async def _do_push(self, label: str, passphrase: Optional[str]) -> None:
        sync = self._sync_service()
        if sync is None:
            return
        self._set_status(tr("[dim]Encrypting and uploading…[/dim]"))
        try:
            await sync.push(passphrase=passphrase, label=label)
            self.notify(
                tr("Pushed snapshot: {label}", label=label), severity="information", markup=False,
            )
            await self._load_snapshots()
        except config_crypto.CryptoUnavailableError:
            self.notify(tr("Install cryptography: pip install 'servonaut[sync]'"),
                        severity="error")
        except config_crypto.DecryptionError as exc:
            self.notify(self._short_err(exc), severity="error", markup=False)
            self._set_status(f"[$text-error]{escape(self._short_err(exc))}[/$text-error]")
        except ValueError as exc:
            self.notify(f"{exc}", severity="error", markup=False)
        except Exception as exc:
            logger.error("Push failed: %s", exc)
            text = custody_error_message(exc) or tr("Push failed: {error}", error=self._short_err(exc))
            self.notify(text, severity="error", markup=False)
            self._set_status(f"[$text-error]{escape(text)}[/$text-error]")

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _sync_service(self):
        sync = getattr(self.app, "config_sync_service", None)
        if sync is None:
            self.notify(tr("Config sync is not available on this plan."), severity="warning")
        return sync

    def _selected(self) -> Optional[Dict[str, Any]]:
        table = self.query_one("#snapshots_table", DataTable)
        row = table.cursor_row
        if row is None or row < 0 or row >= len(self._snapshots):
            self.notify(tr("Select a snapshot first."), severity="warning")
            return None
        return self._snapshots[row]

    def _set_status(self, msg: str) -> None:
        try:
            self.query_one("#snapshots_status", Static).update(msg)
            empty = self.query_one("#snapshots_empty", Static)
            empty.update(msg)
            empty.display = not self._snapshots
        except Exception:
            pass

    def _prompt_passphrase_then(
        self,
        then,
        *,
        allow_set: bool = False,
        snapshot: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Resolve the snapshot key, then run ``then(passphrase_or_None)``.

        ``snapshot`` is the snapshot being restored, if any. A vault snapshot
        needs no passphrase; a passphrase snapshot always asks (or uses the
        session's cached one), whatever the account's mode is now. A push has
        no snapshot, so the service's ``key_mode()`` decides; resolving it can
        call the service, so it runs in a worker behind a loading status.
        """
        if snapshot is not None:
            if self._is_vault_snapshot(snapshot):
                then(None)
                return
            self._ask_passphrase(then, allow_set=False)
            return
        self.run_worker(
            self._resolve_key_mode(then, allow_set),
            exclusive=True,
            group="config_sync_key",
            name="config_sync_key_mode",
        )

    async def _resolve_key_mode(self, then, allow_set: bool) -> None:
        sync = self._sync_service()
        if sync is None:
            return
        self._set_status(tr("[dim]Checking sync key…[/dim]"))
        try:
            mode = await sync.key_mode()
        except Exception as exc:
            logger.error("Could not resolve the config sync key mode: %s", exc)
            text = custody_error_message(exc) or self._short_err(exc)
            self.notify(text, severity="error", markup=False)
            self._set_status(f"[$text-error]{escape(text)}[/$text-error]")
            return
        self._set_status(self._count_status())
        if mode == "vault":
            then(None)
            return
        self._ask_passphrase(then, allow_set=allow_set)

    def _ask_passphrase(self, then, *, allow_set: bool) -> None:
        """Prompt for the sync passphrase, or use the session's cached one.

        The "Set sync passphrase" (type-it-twice) mode is ONLY correct when the
        user is choosing the passphrase for the very first time: an initial
        push to an account with zero snapshots. Otherwise the passphrase is
        account-global and must EXACTLY match the key the snapshot was
        encrypted with, so we prompt to *enter* it. A local probe means a
        passphrase already exists on this device, so "Set" is never offered
        then, and a brand-new machine restoring a snapshot has no probe, which
        is why ``allow_set`` (not the probe) opens the "Set" mode.
        """
        sync = self._sync_service()
        if sync is None:
            return
        if sync.has_cached_passphrase():
            # The service falls back to its cached passphrase when given None.
            then(None)
            return
        # Lazy import to avoid circular imports with login.py
        from servonaut.screens.login import PassphraseModal
        is_set = allow_set and not sync.has_probe()
        title = tr("Set sync passphrase") if is_set else tr("Enter sync passphrase")
        self.app.push_screen(
            PassphraseModal(confirm=is_set, title=title),
            callback=lambda pp: then(pp) if pp else None,
        )

    @staticmethod
    def _is_vault_snapshot(snap: Dict[str, Any]) -> bool:
        return snap.get("key_custody") == "vault"

    def _count_status(self) -> str:
        n = len(self._snapshots)
        if n == 0:
            return tr("[dim]No snapshots yet. Push one with [bold]p[/bold] to get started.[/dim]")
        return trn("[dim]{count} snapshot.[/dim]", "[dim]{count} snapshots.[/dim]", count=n)

    # ------------------------------------------------------------------
    # Move key to vault
    # ------------------------------------------------------------------

    def _vault_is_ready(self) -> bool:
        vault = getattr(self.app, "vault_command_service", None)
        return bool(vault is not None and getattr(vault, "is_unlocked", False))

    def _sync_move_offer(self) -> None:
        """Show the notice and button only when there is something to move."""
        offer = self._vault_is_ready() and any(
            not self._is_vault_snapshot(s) for s in self._snapshots
        )
        for widget_id in ("#snapshots_move_notice", "#snap_btn_move_to_vault"):
            try:
                self.query_one(widget_id).display = offer
            except Exception:
                pass

    def action_move_key_to_vault(self) -> None:
        if self._moving_key:
            return
        if platform_support.vault_unsupported():
            self.notify(vault_unsupported_text(), severity="warning", markup=False)
            return
        self.app.push_screen(
            ConfirmModal(
                title=tr("Move key to vault"),
                message=tr(
                    "Your old passphrase snapshots are replaced by one new snapshot "
                    "under the vault key, and the sync passphrase stops being needed. "
                    "Other devices need access to your vault to restore it."
                ),
            ),
            callback=self._move_after_confirm,
        )

    def _move_after_confirm(self, ok: Optional[bool]) -> None:
        if not ok or self._moving_key:
            return
        self._moving_key = True
        self.run_worker(
            self._do_move_key(), exclusive=True, group="config_sync_move",
            name="config_sync_move",
        )

    async def _do_move_key(self) -> None:
        sync = self._sync_service()
        if sync is None:
            self._moving_key = False
            return
        labels = {
            "key": tr("Preparing the vault key…"),
            "snapshot": tr("Uploading a snapshot under the vault key…"),
            "cleanup": tr("Removing the old passphrase snapshots…"),
        }
        self._set_status(tr("[dim]Moving the key to your vault…[/dim]"))
        try:
            await sync.move_key_to_vault(
                lambda step: self._set_status(f"[dim]{labels.get(step, tr('Working…'))}[/dim]"),
                recovery_gate=self._prove_recovery,
            )
            self.notify(tr("Config sync key moved to your vault."), severity="information")
            self._moving_key = False
            await self._load_snapshots()
        except MoveAborted:
            self._set_status(tr("[dim]Move cancelled. Nothing was changed.[/dim]"))
            self.notify(tr("Move cancelled. Nothing was changed."), markup=False)
        except Exception as exc:
            logger.error("Move key to vault failed: %s", type(exc).__name__)
            text = custody_error_message(exc) or tr(
                "Could not move the key: {error}", error=self._short_err(exc)
            )
            self.notify(text, severity="error", markup=False)
            self._set_status(f"[$text-error]{escape(text)}[/$text-error]")
        finally:
            self._moving_key = False

    async def _prove_recovery(self) -> None:
        """Ask for the identity recovery key and check it before the move writes anything."""
        from servonaut.screens.vault import VaultSecretPromptModal

        future = asyncio.get_running_loop().create_future()
        self.app.push_screen(
            VaultSecretPromptModal(
                tr("Confirm your recovery key"),
                tr(
                    "This move removes your old passphrase snapshots. Type your identity "
                    "recovery key to show you still have it. It is checked against your "
                    "vault and is not stored."
                ),
            ),
            lambda result: future.done() or future.set_result(result),
        )
        recovery_key = await future
        if recovery_key is None:
            raise MoveAborted()
        await prove_recovery_key(self.app.vault_command_service, lambda: recovery_key)

    @staticmethod
    def _format_date(value: Any) -> str:
        if not value:
            return "—"
        try:
            if isinstance(value, str):
                # Accept common ISO 8601 variants
                value_clean = value.replace("Z", "+00:00")
                dt = datetime.fromisoformat(value_clean)
                return dt.strftime("%Y-%m-%d %H:%M")
        except ValueError:
            pass
        return str(value)[:19]

    @staticmethod
    def _short_err(exc: Exception) -> str:
        msg = str(exc)
        return msg[:200] if len(msg) > 200 else msg
