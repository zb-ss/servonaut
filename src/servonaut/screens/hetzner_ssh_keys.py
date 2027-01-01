"""Hetzner Cloud project-level SSH key management screen.

These are the keys held in the Hetzner Cloud project's SSH-key
registry — the same registry the create-server wizard injects keys
from at provision time. The screen is intentionally separate from the
local-SSH-keys management surface (``~/.ssh``); this one only touches
Hetzner's side.

Mirrors :class:`servonaut.screens.ovh_ssh_keys.OVHSSHKeysScreen` in
shape (table + add form + bottom-docked Save/Cancel + confirm-on-
delete) so the OVH and Hetzner SSH-key surfaces feel like one app.

Each API token is one project with its own key registry: with several
projects configured, a picker chooses the project listed and changed.
"""

from __future__ import annotations

import logging
from typing import Optional, TYPE_CHECKING

from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, ScrollableContainer, Vertical
from textual.content import Content
from textual.css.query import NoMatches
from textual.widgets import (
    Button, DataTable, Footer, Input, Label, Select, Static,
)

from servonaut.i18n import tr, trn
from servonaut.screens._compact_actions import sync_compact_buttons
from servonaut.screens._ssh_key_sources import (
    VaultPublicKeyPickerModal,
    apply_picked_public_key,
    populate_local_public_key_select,
)
from servonaut.utils.markup import inert_text, literal, message_content
from servonaut.screens._demo_resolve import display_fingerprint, display_key_id, display_text
from servonaut.screens._binding_guard import check_action_passthrough
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.screens._provider_accounts import (
    UnknownAccountError,
    account_service,
    hetzner_token_problem,
    inventory,
    registry_for,
    show_account_labels,
)
from servonaut.screens.confirm_action import ConfirmActionScreen
from servonaut.widgets.account_picker import AccountPicker
from servonaut.widgets.action_button import ActionButton, ActionRow, action_label
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen
from servonaut.widgets.redrawn_table import RedrawnTable

if TYPE_CHECKING:
    from servonaut.app import ServonautApp


logger = logging.getLogger(__name__)


class HetznerSSHKeysScreen(ButtonKeysMixin, WorkspaceScreen):
    """Manage Hetzner Cloud project SSH keys."""

    AUTO_FOCUS = "#hetzner_ssh_keys_container"

    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 80
    CONTENT_NARROW_WIDTH = 104

    BINDINGS = [
        Binding("escape", "back", tr("Back"), show=True),
        Binding("n", "add_key", tr("Add"), show=True),
        Binding("d", "delete_key", tr("Delete"), show=True),
        Binding("r", "refresh", tr("Refresh"), show=True),
        Binding("ctrl+s", "press_button('btn_hetzner_ssh_save')", tr("Save"), show=True),
        Binding("ctrl+o", "press_button('btn_hetzner_ssh_pick_vault')", tr("From vault"), show=True),
    ]

    # Label of the chosen project; "" is the default project.
    _account: str = ""
    # Counts list loads; see _load_keys.
    _loads: int = 0

    @property
    def app(self) -> "ServonautApp":  # type: ignore[override]
        return super().app  # type: ignore[return-value]

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        if self.navigation_focused:
            return super().check_action(action, parameters)
        return check_action_passthrough(self, action, parameters)

    def __init__(
        self,
        account: Optional[str] = None,
        *,
        open_add_form: bool = False,
    ) -> None:
        super().__init__()
        self._keys: list[dict] = []
        self._initial_account: Optional[str] = account
        self._open_add_form: bool = open_add_form
        self._local_pub_keys: dict[str, dict] = {}
        self._last_added_key_name: Optional[str] = None
        self._keys_mutated: bool = False

    # ------------------------------------------------------------------
    # Compose
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls(tr("Hetzner SSH keys"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            yield Container(
                ScrollableContainer(
                    Horizontal(
                        Static(
                            tr("Hetzner SSH keys"),
                            id="hetzner_ssh_keys_header",
                            classes="screen-title",
                        ),
                        AccountPicker.for_provider(
                            registry_for(self.app, "hetzner"), "hetzner",
                            value=self._initial_account or None,
                            id="hetzner_ssh_keys_account",
                        ),
                        classes="provider-key-scope",
                    ),
                    Horizontal(
                        Container(
                            Static(tr("[bold]Registered project keys[/bold]"), classes="provider_catalog_heading"),
                            Static("", id="hetzner_ssh_keys_status"),
                            RedrawnTable(id="hetzner_ssh_keys_table"),
                            classes="provider_key_catalog",
                        ),
                        Vertical(
                            Static(
                                tr(
                                    "[dim]Project-level SSH keys registered with Hetzner "
                                    "Cloud. The create-server wizard injects keys from "
                                    "this list at provision time — they do NOT touch "
                                    "your local {path}.[/dim]",
                                    path="~/.ssh",
                                ),
                                id="hetzner_ssh_keys_hint",
                            ),
                            Static(tr("Selected key"), classes="provider-key-selection-heading"),
                            Static(tr("Select a registered key to inspect its identity."), id="provider_key_selection", classes="provider-key-selection", markup=False),
                            classes="provider-key-context",
                        ),
                        classes="provider-key-inventory",
                    ),
                    Container(
                        Static(
                            tr("[bold]Add SSH key[/bold]"),
                            classes="section_header",
                        ),
                        Label(tr("Fill from existing key (optional):")),
                        Select(
                            [],
                            prompt=tr("Pick from {path}…", path="~/.ssh/*.pub"),
                            allow_blank=True,
                            id="hetzner_ssh_select_local_pub",
                        ),
                        Button(
                            action_label(tr("Pick public key from vault"), "ctrl+o"),
                            id="btn_hetzner_ssh_pick_vault",
                        ),
                        Label(tr("Key name:")),
                        Input(
                            placeholder="my-laptop",  # not-ui: example key name
                            id="hetzner_ssh_input_name",
                        ),
                        Label(
                            tr(
                                "Public key (paste full {ed25519} / {rsa} line):",
                                ed25519="ssh-ed25519",
                                rsa="ssh-rsa",
                            ),
                        ),
                        Input(
                            placeholder="ssh-ed25519 AAAA... user@host",  # not-ui: key format example
                            id="hetzner_ssh_input_public_key",
                        ),
                        id="hetzner_ssh_add_form",
                        classes="hidden provider_key_editor",
                    ),
                    id="hetzner_ssh_keys_container",
                    classes="provider-key-document",
                ),
                Vertical(
                    Horizontal(
                        Button(
                            action_label(tr("Save"), "ctrl+s"), id="btn_hetzner_ssh_save",
                            variant="primary",
                        ),
                        Button(
                            action_label(tr("Cancel"), "esc"), id="btn_hetzner_ssh_cancel",
                        ),
                        id="hetzner_ssh_add_form_actions",
                        classes="hidden",
                    ),
                    ActionRow(
                        ActionButton(tr("Refresh"), "r", id="btn_hetzner_ssh_refresh"),
                        ActionButton(tr("Add key"), "n", role="primary", id="btn_hetzner_ssh_add"),
                        ActionButton(tr("Delete"), "d", role="error", id="btn_hetzner_ssh_delete", disabled=True),
                        ActionButton(tr("Back"), "esc", id="btn_hetzner_ssh_back"),
                        id="hetzner_ssh_keys_actions",
                    ),
                    classes="provider-key-footer",
                ),
                id="hetzner_ssh_keys_workspace",
                classes="workspace-content provider-key-workspace",
            )
        yield Footer()

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def sync_workspace_controls(self) -> None:
        super().sync_workspace_controls()
        sync_compact_buttons(self)

    def on_mount(self) -> None:
        sync_compact_buttons(self)
        self._sync_vault_picker_visibility()
        table = self.query_one("#hetzner_ssh_keys_table", DataTable)
        table.cursor_type = "row"
        table.add_columns(tr("Name"), tr("ID"), tr("Fingerprint"))
        picker = self.query_one("#hetzner_ssh_keys_account", AccountPicker)
        self._account = picker.account
        show_account_labels(picker)
        self._refresh()
        if self._open_add_form and inventory(self.app, "hetzner") is not None:
            self._show_form()

    def _sync_vault_picker_visibility(self) -> None:
        has_vault = getattr(self.app, "vault_command_service", None) is not None
        try:
            self.query_one("#btn_hetzner_ssh_pick_vault", Button).display = has_vault
        except NoMatches:
            pass

    def on_account_picker_changed(self, event: AccountPicker.Changed) -> None:
        """Another project was picked: list its keys instead."""
        self._account = event.account
        self._hide_form()
        self._keys = []
        self._render_keys()
        self._refresh()

    def _project_service(self):
        """The chosen project's service, or None after telling the user why."""
        try:
            return account_service(self.app, "hetzner", self._account)
        except UnknownAccountError as exc:
            self.notify(str(exc), severity="error", markup=False)
            return None

    # ------------------------------------------------------------------
    # Loading
    # ------------------------------------------------------------------

    def _refresh(self) -> None:
        if inventory(self.app, "hetzner") is None:
            problem = hetzner_token_problem(self.app)
            self._set_status(literal(problem, "$text-error") if problem else tr(
                "[$text-error]Hetzner Cloud is not configured. "
                "Visit Settings → Hetzner first.[/$text-error]"
            ))
            return
        self._set_status(tr("[dim]Loading keys…[/dim]"))
        # A group of its own: a reload cancels an older load, never a key
        # being added or deleted.
        self.run_worker(
            self._load_keys(), group="hetzner_ssh_load", exclusive=True,
            name="hetzner_ssh_load",
        )

    async def _load_keys(self) -> None:
        svc = self._project_service()
        if svc is None:
            return
        # Only the latest load draws: a change reloads the list itself, and an
        # older load still running must not draw over it.
        self._loads += 1
        load = self._loads
        try:
            keys = list(await svc.list_ssh_keys())
        except Exception as exc:
            logger.error("Failed to load Hetzner SSH keys: %s", exc)
            if load == self._loads:
                self._set_status(
                    literal(
                        display_text(self.app, tr("Failed to load keys: {error}", error=self._short_err(exc))),
                        "$text-error",
                    )
                )
            return
        if load != self._loads:
            return
        self._keys = keys
        self._render_keys()

    def refresh_after_demo_toggle(self) -> None:
        """Redraw the key rows for the new demo-mode state."""
        show_account_labels(self.query_one("#hetzner_ssh_keys_account", AccountPicker))
        self._render_keys()
        self._populate_local_public_keys(preserve=True)

    def _populate_local_public_keys(self, *, preserve: bool = False) -> None:
        self._local_pub_keys = populate_local_public_key_select(
            self, "hetzner_ssh_select_local_pub", preserve=preserve,
        )

    def _render_keys(self) -> None:
        """Draw the fetched keys; labels become pool key names in demo mode."""
        table = self.query_one("#hetzner_ssh_keys_table", DataTable)
        selected = table.cursor_row
        table.clear()
        for key in self._keys:
            fp = display_fingerprint(self.app, str(key.get("fingerprint", "") or ""))
            table.add_row(
                Text(inert_text(self._shown_name(str(key.get("name", ""))))),
                Text(inert_text(display_key_id(self.app, str(key.get("id", ""))))),
                Text(inert_text(fp[:32])),
                key=str(key.get("id", "")) or str(key.get("name", "")),
            )
        # A redraw (demo mode on or off) keeps the chosen key.
        if 0 <= selected < len(self._keys):
            table.move_cursor(row=selected)
        n = len(self._keys)
        if n == 0:
            self._set_status(tr(
                "[dim]No SSH keys registered yet. Press [b]{key}[/b] to "
                "add one — required before creating servers.[/dim]",
                key="n",
            ))
        else:
            self._set_status(
                trn("[dim]{count} key.[/dim]", "[dim]{count} keys.[/dim]", count=n)
            )
        self._sync_action_buttons()
        self._update_selected_context()

    # ------------------------------------------------------------------
    # Selection-driven button enablement
    # ------------------------------------------------------------------

    def on_data_table_row_highlighted(self, event) -> None:
        self._sync_action_buttons()
        self._update_selected_context()

    def _update_selected_context(self) -> None:
        """Keep the chosen registry identity readable beside the inventory."""
        try:
            context = self.query_one("#provider_key_selection", Static)
        except NoMatches:
            return
        key = self._selected_key()
        if key is None:
            context.update(tr("Select a registered key to inspect its identity."))
            return
        name = self._shown_name(str(key.get("name") or "—"))
        identifier = display_key_id(self.app, str(key.get("id") or "")) or "—"
        identity = tr("ID: {identifier}", identifier=identifier)
        context.update(literal(f"{name}\n{identity}"))

    def _shown_name(self, name: str) -> str:
        """Key labels are user-chosen: a pool key name in demo mode, like the instance list."""
        if name and self.app.demo_mode and self.app.redaction_service:
            return self.app.redaction_service.redact_key_name(name)
        return name

    def _label_of(self, key: dict, identifier: str) -> str:
        """What a sentence calls *key*: its name, else its id."""
        name = str(key.get("name") or "")
        return self._shown_name(name) if name else display_key_id(self.app, identifier)

    def _selected_key(self) -> dict | None:
        table = self.query_one("#hetzner_ssh_keys_table", DataTable)
        row = table.cursor_row
        if row < 0 or row >= len(self._keys):
            return None
        return self._keys[row]

    def _sync_action_buttons(self) -> None:
        try:
            self.query_one(
                "#btn_hetzner_ssh_delete", Button,
            ).disabled = self._selected_key() is None
        except Exception:  # pragma: no cover - defensive
            pass

    # ------------------------------------------------------------------
    # Form visibility
    # ------------------------------------------------------------------

    def _show_form(self) -> None:
        for sel in (
            "#hetzner_ssh_add_form", "#hetzner_ssh_add_form_actions",
        ):
            self.query_one(sel).remove_class("hidden")
        self._sync_vault_picker_visibility()
        self.query_one("#hetzner_ssh_input_name", Input).value = ""
        self.query_one("#hetzner_ssh_input_public_key", Input).value = ""
        self._populate_local_public_keys()
        self.query_one("#hetzner_ssh_input_name", Input).focus()

    def _close_open_form(self) -> bool:
        """Close the add form like its Cancel; False when it is not open."""
        if self.query_one("#hetzner_ssh_add_form").has_class("hidden"):
            return False
        self._hide_form()
        self.query_one("#hetzner_ssh_keys_table").focus()
        return True

    def _hide_form(self) -> None:
        for sel in (
            "#hetzner_ssh_add_form", "#hetzner_ssh_add_form_actions",
        ):
            self.query_one(sel).add_class("hidden")

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------

    def on_button_pressed(self, event: Button.Pressed) -> None:
        button_id = event.button.id or ""
        if button_id == "btn_hetzner_ssh_refresh":
            self.action_refresh()
        elif button_id == "btn_hetzner_ssh_add":
            self.action_add_key()
        elif button_id == "btn_hetzner_ssh_delete":
            self.action_delete_key()
        elif button_id == "btn_hetzner_ssh_save":
            self._save_key()
        elif button_id == "btn_hetzner_ssh_cancel":
            self._hide_form()
        elif button_id == "btn_hetzner_ssh_pick_vault":
            self.app.push_screen(
                VaultPublicKeyPickerModal(),
                callback=self._on_vault_pubkey_picked,
            )
        elif button_id == "btn_hetzner_ssh_back":
            self.action_back()

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id != "hetzner_ssh_select_local_pub" or event.value is Select.NULL:
            return
        entry = self._local_pub_keys.get(str(event.value))
        if not entry:
            return
        if not self._apply_picked_public_key(
            name=str(entry.get("name") or ""),
            public_key=str(entry.get("public_key") or ""),
        ):
            with event.select.prevent(Select.Changed):
                event.select.value = Select.NULL

    def _on_vault_pubkey_picked(self, result: Optional[dict[str, str]]) -> None:
        if not isinstance(result, dict):
            return
        self._apply_picked_public_key(
            name=str(result.get("name") or ""),
            public_key=str(result.get("public_key") or ""),
        )

    def _apply_picked_public_key(self, *, name: str, public_key: str) -> bool:
        return apply_picked_public_key(
            self,
            name_input_id="hetzner_ssh_input_name",
            pubkey_input_id="hetzner_ssh_input_public_key",
            name=name,
            public_key=public_key,
        )

    def action_back(self) -> None:
        if self._close_open_form():
            return
        self.dismiss(self._last_added_key_name or self._keys_mutated)

    def action_refresh(self) -> None:
        self._refresh()

    def action_add_key(self) -> None:
        if inventory(self.app, "hetzner") is None:
            self.notify(
                tr("Hetzner Cloud is not configured."),
                severity="warning", markup=False,
            )
            return
        self._show_form()

    def action_delete_key(self) -> None:
        key = self._selected_key()
        if key is None:
            self.notify(tr("No key selected."), severity="warning",
                        markup=False)
            return
        svc = self._project_service()
        if svc is None:
            return
        # ``push_screen_wait`` requires a worker context in Textual 8.x —
        # spawn the confirm + delete chain explicitly.
        self.run_worker(
            self._do_delete(svc, key),
            exclusive=True, name="hetzner_ssh_delete",
        )

    def _save_key(self) -> None:
        name = self.query_one("#hetzner_ssh_input_name", Input).value.strip()
        public_key = (
            self.query_one("#hetzner_ssh_input_public_key", Input).value.strip()
        )
        if not name:
            self.notify(tr("Key name is required."), severity="warning",
                        markup=False)
            self.query_one("#hetzner_ssh_input_name", Input).focus()
            return
        if not public_key:
            self.notify(
                tr(
                    "Public key is required (paste the full {ed25519} / "
                    "{rsa} line).",
                    ed25519="ssh-ed25519",
                    rsa="ssh-rsa",
                ),
                severity="warning", markup=False,
            )
            self.query_one(
                "#hetzner_ssh_input_public_key", Input,
            ).focus()
            return

        svc = self._project_service()
        if svc is None:
            return
        self._hide_form()
        self.run_worker(
            self._do_add(svc, name, public_key),
            exclusive=True, name="hetzner_ssh_add",
        )

    # ------------------------------------------------------------------
    # Workers
    # ------------------------------------------------------------------

    async def _do_add(self, svc, name: str, public_key: str) -> None:
        self._set_status(literal(tr("Adding key {name}…", name=display_text(self.app, name)), "dim"))
        try:
            await svc.create_ssh_key(name, public_key)
        except Exception as exc:
            logger.error("Hetzner SSH key add failed for %s: %s", name, exc)
            self._set_status(
                literal(display_text(self.app, tr("Add failed: {error}", error=self._short_err(exc))), "$text-error")
            )
            self.notify(
                tr("Add failed: {error}", error=exc), severity="error", markup=False,
            )
            return
        self._last_added_key_name = name
        self._keys_mutated = True
        self.notify(
            tr("SSH key {name} registered.", name=repr(name)),
            severity="information", markup=False,
        )
        await self._load_keys()

    async def _do_delete(self, svc, key: dict) -> None:
        identifier = str(key.get("id") or key.get("name") or "")
        if not identifier:
            return
        confirmed = await self.app.push_screen_wait(
            ConfirmActionScreen(
                title=tr("Delete SSH key"),
                description=message_content(
                    tr("Remove [bold]{name}[/bold] from your Hetzner Cloud project.", name="${name}"),
                    name=self._label_of(key, identifier),
                ),
                consequences=[
                    tr("The key is removed from Hetzner's project registry"),
                    tr(
                        "Existing servers that already have this key in "
                        "{file} are unaffected",
                        file="authorized_keys",
                    ),
                    tr("New servers can no longer reference this key by name"),
                ],
                confirm_text="delete",
                action_label=tr("Delete key"),
                severity="warning",
            )
        )
        if not confirmed:
            return

        self._set_status(
            literal(tr("Deleting key {name}…", name=self._label_of(key, identifier)), "dim")
        )
        try:
            await svc.delete_ssh_key(identifier)
        except Exception as exc:
            logger.error(
                "Hetzner SSH key delete failed for %s: %s", identifier, exc,
            )
            self._set_status(
                literal(tr("Delete failed: {error}", error=self._short_err(exc)), "$text-error")
            )
            self.notify(
                tr("Delete failed: {error}", error=exc), severity="error", markup=False,
            )
            return
        self._keys_mutated = True
        self.notify(
            tr("SSH key {identifier} deleted.", identifier=repr(identifier)),
            severity="information", markup=False,
        )
        await self._load_keys()

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _set_status(self, text: str | Content) -> None:
        try:
            self.query_one(
                "#hetzner_ssh_keys_status", Static,
            ).update(text)
        except Exception:  # pragma: no cover - defensive
            pass

    @staticmethod
    def _short_err(exc: Exception) -> str:
        msg = str(exc)
        return msg if len(msg) <= 200 else msg[:197] + "…"
