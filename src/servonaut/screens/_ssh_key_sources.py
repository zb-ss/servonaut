"""Shared SSH public-key pickers (local ``~/.ssh/*.pub`` and Vault keys)."""

from __future__ import annotations

import logging
from collections.abc import Mapping, Sequence
from typing import Any, Optional

from servonaut.i18n import tr
from servonaut.utils.markup import escape_markup as escape
from textual import work
from textual.binding import Binding
from textual.css.query import NoMatches
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Label, Select, Static

from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.screens._close_when_shown import CloseWhenShownMixin
from servonaut.screens._demo_resolve import display_fingerprint, display_text
from servonaut.screens._vault_blocked import unopenable_sentence
from servonaut.screens._vault_command_words import newer_on
from servonaut.widgets.action_button import action_label
from servonaut.widgets.dialogs import (
    DIALOG_VERTICAL_BREAKPOINTS,
    DialogActions,
    DialogBody,
    DialogFrame,
    DialogNotificationSpace,
)
from servonaut.widgets.safe_header import SafeHeader

logger = logging.getLogger(__name__)


def _short_fingerprint(fingerprint: str) -> str:
    if len(fingerprint) <= 22:
        return fingerprint
    return f"{fingerprint[:19]}…"


def format_local_public_key_options(
    app: Any,
    entries: Sequence[Mapping[str, Any]],
) -> list[tuple[str, str]]:
    """Build ``(label, path)`` pairs for a ``~/.ssh/*.pub`` ``Select`` widget."""
    demo = bool(getattr(app, "demo_mode", False))
    redactor = getattr(app, "redaction_service", None) if demo else None
    options: list[tuple[str, str]] = []
    for index, entry in enumerate(entries, start=1):
        path = str(entry.get("path") or "")
        if not path:
            continue
        key_type = str(entry.get("key_type") or "ssh-key")
        fingerprint = _short_fingerprint(display_fingerprint(app, str(entry.get("fingerprint") or "")))
        if demo:
            raw_name = str(entry.get("name") or entry.get("filename") or f"key-{index:02d}")
            display_name = redactor.redact_key_name(raw_name) if redactor else f"key-{index:02d}"
            parts = [display_name, key_type]
            if fingerprint:
                parts.append(fingerprint)
            label = " · ".join(parts)
        else:
            filename = str(entry.get("filename") or entry.get("name") or path)
            parts = [filename, key_type]
            if fingerprint:
                parts.append(fingerprint)
            label = " · ".join(parts)
        options.append((label, path))
    return options


class VaultPublicKeyPickerModal(CloseWhenShownMixin, ButtonKeysMixin, ModalScreen[Optional[dict[str, str]]]):
    """Pick an SSH key from an own-server-eligible Vault and return only its name and public key."""

    BINDINGS = [
        Binding("escape", "cancel", tr("Cancel"), show=True),
        Binding("ctrl+s", "press_button('vault_pubkey_confirm')", tr("Use public key"), show=False),
    ]
    AUTO_FOCUS = "#vault_pubkey_vault"
    VERTICAL_BREAKPOINTS = DIALOG_VERTICAL_BREAKPOINTS

    def __init__(self) -> None:
        super().__init__(classes="dialog-screen")
        self._vaults: list[dict[str, str]] = []
        self._keys: list[dict[str, Any]] = []
        self._selected_vault_id: str = ""

    def compose(self):
        yield SafeHeader()
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(tr("[bold]Pick public key from vault[/bold]"), id="vault_pubkey_title"),
            body=DialogBody(
                Static(tr("[dim]Loading vaults…[/dim]"), id="vault_pubkey_status"),
                Label(tr("Vault")),
                Select([], prompt=tr("Pick a vault…"), allow_blank=True, id="vault_pubkey_vault"),
                Label(tr("SSH key")),
                Select([], prompt=tr("Pick an SSH key…"), allow_blank=True, id="vault_pubkey_item"),
            ),
            actions=DialogActions(
                Button(tr("Cancel"), id="vault_pubkey_cancel"),
                Button(action_label(tr("Use public key"), "ctrl+s"), id="vault_pubkey_confirm", variant="primary", disabled=True),
            ),
            id="vault_pubkey_modal",
            size="standard",
        )

    def on_mount(self) -> None:
        self._load_vaults()

    def _service(self) -> Any:
        return getattr(self.app, "vault_command_service", None)

    def _set_status(self, markup_text: str) -> None:
        text = markup_text
        if getattr(self.app, "demo_mode", False) and getattr(self.app, "redaction_service", None):
            text = self.app.redaction_service.scrub_stream(text)
        try:
            self.query_one("#vault_pubkey_status", Static).update(text)
        except Exception:
            pass

    def _safe_error(self, exc: Exception) -> str:
        # Demo mode replaces names before escaping, which would stop them matching.
        return escape(display_text(self.app, str(exc)))

    def _vault_options(self) -> list[tuple[str, str]]:
        demo = bool(getattr(self.app, "demo_mode", False))
        redactor = getattr(self.app, "redaction_service", None) if demo else None
        options: list[tuple[str, str]] = []
        for index, vault in enumerate(self._vaults, start=1):
            vault_id = str(vault.get("vault_id") or "")
            if not vault_id:
                continue
            if demo:
                kind = str(vault.get("kind") or "")
                if kind == "personal":
                    label = tr("Personal vault")
                else:
                    raw_label = str(vault.get("label") or f"team-vault-{index:02d}")
                    label = redactor.redact_name(raw_label) if redactor else tr("Team vault {number}", number=f"{index:02d}")
            else:
                label = str(vault.get("label") or vault_id)
            options.append((label, vault_id))
        return options

    def _key_options(self) -> list[tuple[str, str]]:
        demo = bool(getattr(self.app, "demo_mode", False))
        redactor = getattr(self.app, "redaction_service", None) if demo else None
        options: list[tuple[str, str]] = []
        for index, key in enumerate(self._keys, start=1):
            item_id = str(key.get("item_id") or "")
            if not item_id:
                continue
            short_fp = _short_fingerprint(display_fingerprint(self.app, str(key.get("fingerprint") or "")))
            if demo:
                name = key.get("name")
                if isinstance(name, str) and name:
                    shown_name = redactor.redact_key_name(name) if redactor else f"key-{index:03d}"
                else:
                    shown_name = f"key-{index:03d}"
                label = f"{shown_name} · {short_fp}" if short_fp else shown_name
            else:
                label = str(key.get("label") or short_fp or item_id)
            options.append((label, item_id))
        return options

    def refresh_after_demo_toggle(self) -> None:
        vault_sel = self.query_one("#vault_pubkey_vault", Select)
        key_sel = self.query_one("#vault_pubkey_item", Select)
        current_vault = vault_sel.value
        current_key = key_sel.value
        vault_opts = self._vault_options()
        with vault_sel.prevent(Select.Changed):
            vault_sel.set_options(vault_opts)
            if current_vault is not Select.NULL and any(val == current_vault for _, val in vault_opts):
                vault_sel.value = current_vault
        key_opts = self._key_options()
        with key_sel.prevent(Select.Changed):
            key_sel.set_options(key_opts)
            if current_key is not Select.NULL and any(val == current_key for _, val in key_opts):
                key_sel.value = current_key

    @work(exclusive=True, group="vault_pubkey_vaults")
    async def _load_vaults(self) -> None:
        svc = self._service()
        if svc is None:
            self._set_status(tr("[$text-warning]Vault is not available in this session.[/$text-warning]"))
            return
        try:
            if hasattr(svc, "is_unlocked") and not svc.is_unlocked and hasattr(svc, "unlock_existing_identity"):
                svc.unlock_existing_identity()
            self._vaults = list(await svc.vault_choices())
        except Exception as exc:
            logger.info("Failed to load vaults for public key picker: %s", exc)
            self._set_status(unopenable_sentence(exc, newer=newer_on(self.app)) or tr(
                "[$text-error]Could not read vaults: {reason}[/$text-error]", reason=self._safe_error(exc)))
            return
        vault_sel = self.query_one("#vault_pubkey_vault", Select)
        opts = self._vault_options()
        vault_sel.set_options(opts)
        if not opts:
            self._set_status(tr("[$text-warning]No eligible vaults available. Set up or unlock a vault first.[/$text-warning]"))
            return
        self._set_status(tr("[dim]Choose a vault and SSH key.[/dim]"))
        if len(opts) == 1:
            vault_sel.value = opts[0][1]

    @work(exclusive=True, group="vault_pubkey_keys")
    async def _load_keys(self, vault_id: str) -> None:
        svc = self._service()
        if svc is None:
            return
        self._set_status(tr("[dim]Loading SSH keys in vault…[/dim]"))
        try:
            self._keys = list(await svc.ssh_key_choices(vault_id=vault_id))
        except Exception as exc:
            logger.info("Failed to list SSH keys for vault %s: %s", vault_id, exc)
            self._keys = []
            self.query_one("#vault_pubkey_item", Select).set_options([])
            self._set_status(tr("[$text-error]Could not load SSH keys: {reason}[/$text-error]", reason=self._safe_error(exc)))
            return
        opts = self._key_options()
        key_sel = self.query_one("#vault_pubkey_item", Select)
        key_sel.set_options(opts)
        if not opts:
            self._set_status(tr("[$text-warning]No SSH keys found in this vault.[/$text-warning]"))
        else:
            self._set_status(tr("[dim]Select an SSH key and click Use public key.[/dim]"))

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id == "vault_pubkey_vault":
            self._keys = []
            self.query_one("#vault_pubkey_item", Select).set_options([])
            self.query_one("#vault_pubkey_confirm", Button).disabled = True
            if event.value is Select.NULL:
                self._selected_vault_id = ""
                return
            self._selected_vault_id = str(event.value)
            self._load_keys(self._selected_vault_id)
        elif event.select.id == "vault_pubkey_item":
            self.query_one("#vault_pubkey_confirm", Button).disabled = (event.value is Select.NULL)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "vault_pubkey_cancel":
            self.action_cancel()
        elif event.button.id == "vault_pubkey_confirm":
            item_val = self.query_one("#vault_pubkey_item", Select).value
            if not self._selected_vault_id or item_val is Select.NULL:
                return
            self._fetch_and_dismiss(self._selected_vault_id, str(item_val))

    @work(exclusive=True, group="vault_pubkey_fetch")
    async def _fetch_and_dismiss(self, vault_id: str, item_id: str) -> None:
        svc = self._service()
        if svc is None:
            return
        confirm = self.query_one("#vault_pubkey_confirm", Button)
        confirm.disabled = True
        self._set_status(tr("[dim]Reading SSH public key…[/dim]"))
        try:
            picked = await svc.get_ssh_public_key(vault_id=vault_id, item_id=item_id)
        except Exception as exc:
            logger.info("Failed to read vault SSH public key %s: %s", item_id, exc)
            self._set_status(tr("[$text-error]Could not read public key: {reason}[/$text-error]", reason=self._safe_error(exc)))
            confirm.disabled = self.query_one("#vault_pubkey_item", Select).value is Select.NULL
            return
        self.dismiss_when_shown(picked)

    def action_cancel(self) -> None:
        self.dismiss(None)


def populate_local_public_key_select(
    screen: Any,
    select_id: str,
    *,
    preserve: bool = False,
) -> dict[str, dict]:
    """Populate *select_id* from ``app.ssh_service.list_public_keys()`` and return path map."""
    try:
        select = screen.query_one(f"#{select_id}", Select)
    except NoMatches:
        return {}
    ssh_svc = getattr(screen.app, "ssh_service", None)
    entries: list[dict] = []
    if ssh_svc is not None and callable(getattr(ssh_svc, "list_public_keys", None)):
        try:
            entries = list(ssh_svc.list_public_keys())
        except Exception:
            entries = []
    key_map = {str(entry["path"]): entry for entry in entries if entry.get("path")}
    options = format_local_public_key_options(screen.app, entries)
    current = select.value if preserve else Select.NULL
    with select.prevent(Select.Changed):
        select.set_options(options)
        if current is not Select.NULL and any(val == current for _, val in options):
            select.value = current
    select.disabled = not options
    return key_map


def apply_picked_public_key(
    screen: Any,
    *,
    name_input_id: str,
    pubkey_input_id: str,
    name: str,
    public_key: str,
) -> bool:
    """Fill the public key input and populate the key name input if blank.

    Returns ``False`` without modifying visible fields when demo mode is active
    so real key stems, vault names, or ``user@host`` comments never fill inputs.
    """
    if bool(getattr(screen.app, "demo_mode", False)):
        notify = getattr(screen, "notify", None) or getattr(screen.app, "notify", None)
        if callable(notify):
            notify(
                tr("Autofilling SSH public keys is disabled in demo mode."),
                severity="warning",
                markup=False,
            )
        return False
    cleaned_key = public_key.strip()
    if cleaned_key:
        screen.query_one(f"#{pubkey_input_id}", Input).value = cleaned_key
    name_input = screen.query_one(f"#{name_input_id}", Input)
    cleaned_name = name.strip()
    if cleaned_name and not name_input.value.strip():
        name_input.value = cleaned_name
    return True
