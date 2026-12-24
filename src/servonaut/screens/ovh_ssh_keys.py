"""OVH project-level SSH key management screen.

Manages keys stored in a Public Cloud project's registry
(``/cloud/project/{id}/sshkey``) — the same registry the
``OVHCloudCreateScreen`` wizard injects from at instance-create
time. Account-level keys (``/me/sshKey``) used by VPS / dedicated
bare-metal are a separate registry and not managed here; users
who need them can use the OVH web console.

Pre-restructure this screen managed ``/me/sshKey``, so a key added
via this surface never appeared in the cloud-create wizard's keys
table — the wizard reads ``/cloud/project/{id}/sshkey``. The two
registries do not sync, which led to "I added a key, why does the
wizard say I have none?" reports.

With several OVH accounts configured, a picker chooses the account whose
first Public Cloud project is listed and changed.
"""

from __future__ import annotations

import logging
from typing import List, Optional, TYPE_CHECKING

from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, ScrollableContainer, Vertical, VerticalScroll
from textual.content import Content
from textual.css.query import NoMatches
from textual.events import Resize
from textual.widgets import (
    Button, DataTable, Footer, Input, Label, Select, Static,
)

from servonaut.utils.provider_errors import describe_provider_error
from servonaut.screens._compact_actions import sync_compact_buttons
from servonaut.screens._ssh_key_sources import (
    VaultPublicKeyPickerModal,
    apply_picked_public_key,
    populate_local_public_key_select,
)
from contextlib import nullcontext

from rich.cells import cell_len
from servonaut.utils.text_fit import cut
from servonaut.i18n import tr, trn
from servonaut.utils.markup import inert_text, literal, message_content
from servonaut.screens._demo_resolve import display_text
from servonaut.screens._binding_guard import check_action_passthrough
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.screens._provider_accounts import (
    UnknownAccountError,
    account_settings,
    ovh_services,
    registry_for,
    show_account_labels,
)
from servonaut.screens.confirm_action import ConfirmActionScreen
from servonaut.widgets.account_picker import AccountPicker
from servonaut.widgets.action_button import ActionButton, ActionRow, action_label
from servonaut.screens._table_cursor import keep_selected_row
from servonaut.widgets.planned_table import PlannedTable, plannable_width
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen

if TYPE_CHECKING:
    from servonaut.app import ServonautApp

logger = logging.getLogger(__name__)


class _ProjectKeysTable(PlannedTable):
    """Keep the selected key visible after the catalog's native rows reflow."""

    def on_resize(self, event: Resize) -> None:
        super().on_resize(event)
        # A content-sized table can shrink after its rows are populated.
        # Textual retains its old scroll offset across that resize, which
        # otherwise leaves the selected key below the shorter viewport.
        self.call_after_refresh(self._restore_cursor_visibility)

    def _refit_for_layout(self) -> None:
        super()._refit_for_layout()
        self.call_after_refresh(self._restore_cursor_visibility)

    def on_focus(self) -> None:
        # Focus can arrive before the catalog has finished its native reflow.
        self.call_after_refresh(self._restore_cursor_visibility)

    def _restore_cursor_visibility(self) -> None:
        self.move_cursor(row=self.cursor_row, column=self.cursor_column, animate=False)
        if self.has_focus:
            self.scroll_visible(animate=False, immediate=True)


class OVHSSHKeysScreen(ButtonKeysMixin, WorkspaceScreen):
    """Manage OVH Public Cloud project SSH keys."""

    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 64
    CONTENT_NARROW_WIDTH = 96
    # Short terminals: the title gives up its empty row so the keys panel fits.
    VERTICAL_BREAKPOINTS = [(0, "-short"), (40, "-tall")]

    BINDINGS = [
        Binding("escape", "back", tr("Back"), show=True),
        Binding("n", "add_key", tr("Add"), show=True),
        Binding("d", "delete_key", tr("Delete"), show=True),
        Binding("r", "refresh", tr("Refresh"), show=True),
        Binding("ctrl+s", "press_button('btn_save_key')", tr("Save"), show=True),
        Binding("ctrl+o", "press_button('btn_ovh_ssh_pick_vault')", tr("From vault"), show=True),
    ]

    # Label of the chosen account; "" is the default account.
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
        self._keys: List[dict] = []
        self._project_id: str = ""
        self._initial_account: Optional[str] = account
        self._open_add_form: bool = open_add_form
        self._local_pub_keys: dict[str, dict] = {}
        self._last_added_key_name: Optional[str] = None
        self._keys_mutated: bool = False

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls(tr("SSH keys"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            yield ScrollableContainer(
                VerticalScroll(
                    Static(
                        tr("[bold]OVH Public Cloud SSH keys[/bold]"),
                        id="ovh_ssh_keys_header",
                        classes="screen-title",
                    ),
                    AccountPicker.for_provider(
                        registry_for(self.app, "ovh"), "ovh",
                        value=self._initial_account or None,
                        id="ovh_ssh_keys_account",
                    ),
                    Static("", id="ovh_ssh_keys_project_label", classes="note"),
                    id="ovh_ssh_keys_scope",
                ),
                VerticalScroll(
                    Horizontal(
                        Container(
                            Static(tr("[bold]Registered project keys[/bold]"), classes="provider_catalog_heading"),
                            Static("", id="ovh_ssh_keys_status"),
                            _ProjectKeysTable(id="ssh_keys_table"),
                            classes="provider_key_catalog",
                        ),
                        Vertical(
                            Static(
                                tr(
                                    "[dim]Project-level keys registered with OVHcloud "
                                    "({project_path}). The Public Cloud "
                                    "create wizard injects keys from this list at "
                                    "provision time. Account-level {account_path} keys "
                                    "(used by VPS / dedicated bare-metal) are a "
                                    "separate registry — manage those via the OVH "
                                    "web console.[/dim]",
                                    project_path="/cloud/project/{id}/sshkey",  # not-ui: API path
                                    account_path="/me/sshKey",  # not-ui: API path
                                ),
                                classes="note",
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
                            id="ovh_ssh_select_local_pub",
                        ),
                        Button(
                            action_label(tr("Pick public key from vault"), "ctrl+o"),
                            id="btn_ovh_ssh_pick_vault",
                        ),
                        Label(tr("Key name:")),
                        Input(placeholder="my-laptop", id="input_key_name"),  # not-ui: example key name
                        Label(
                            tr(
                                "Public key (full {ed25519} / {rsa} line):",
                                ed25519="ssh-ed25519",
                                rsa="ssh-rsa",
                            ),
                        ),
                        Input(
                            placeholder="ssh-ed25519 AAAA... user@host",  # not-ui: key format example
                            id="input_public_key",
                        ),
                        id="add_key_form",
                        classes="hidden provider_key_editor",
                    ),
                    id="ovh_ssh_keys_document",
                ),
                ActionRow(
                    ActionButton(tr("Refresh"), "r", id="btn_refresh"),
                    ActionButton(tr("Add key"), "n", role="primary", id="btn_add_key"),
                    ActionButton(tr("Delete"), "d", role="error", id="btn_delete_key", disabled=True),
                    ActionButton(tr("Back"), "esc", id="btn_back"),
                    id="ovh_ssh_keys_actions",
                ),
                Horizontal(
                    Button(
                        action_label(tr("Save"), "ctrl+s"), id="btn_save_key", variant="primary",
                    ),
                    Button(action_label(tr("Cancel"), "esc"), id="btn_cancel_form"),
                    id="add_key_form_actions",
                    classes="hidden",
                ),
                id="ovh_ssh_keys_container",
                classes="workspace-content provider-key-workspace",
            )
        yield Footer()

    def sync_workspace_controls(self) -> None:
        super().sync_workspace_controls()
        sync_compact_buttons(self)

    def on_mount(self) -> None:
        sync_compact_buttons(self)
        self._sync_vault_picker_visibility()
        table = self.query_one("#ssh_keys_table", DataTable)
        table.cursor_type = "row"
        table.add_columns(tr("Name"), tr("Fingerprint"), tr("Public key"))
        table.set_plan_handler(self._replan_keys)
        picker = self.query_one("#ovh_ssh_keys_account", AccountPicker)
        self._account = picker.account
        show_account_labels(picker)
        self._refresh()
        if self._open_add_form and self._project_id:
            self._show_form()

    def _sync_vault_picker_visibility(self) -> None:
        has_vault = getattr(self.app, "vault_command_service", None) is not None
        try:
            self.query_one("#btn_ovh_ssh_pick_vault", Button).display = has_vault
        except NoMatches:
            pass

    def on_account_picker_changed(self, event: AccountPicker.Changed) -> None:
        """Another account was picked: list its project's keys instead."""
        self._account = event.account
        self._project_id = ""
        self._keys = []
        self._hide_form()
        self.query_one("#ovh_ssh_keys_project_label", Static).update("")
        self._render_keys()
        self._refresh()

    def _cloud_service(self):
        """The chosen account's Public Cloud service (None when unavailable)."""
        try:
            return ovh_services(self.app, self._account).cloud
        except UnknownAccountError as exc:
            self.notify(str(exc), severity="error", markup=False)
            return None

    # ------------------------------------------------------------------
    # Loading
    # ------------------------------------------------------------------

    def _resolve_project_id(self) -> Optional[str]:
        config_manager = getattr(self.app, "config_manager", None)
        if config_manager is None:
            return None
        try:
            ovh_cfg = account_settings(self.app, "ovh", self._account)
        except Exception:
            return None
        if ovh_cfg is None:
            return None
        ids = list(getattr(ovh_cfg, "cloud_project_ids", []))
        return ids[0] if ids else None

    def _refresh(self) -> None:
        cloud_svc = self._cloud_service()
        if cloud_svc is None:
            self._set_status(tr(
                "[$text-error]OVH Cloud service is not initialised. "
                "Configure OVHcloud in Settings first.[/$text-error]"
            ))
            return
        project_id = self._resolve_project_id()
        if not project_id:
            self._set_status(tr(
                "[$text-error]No OVH cloud project ID configured. Add one in "
                "Settings → OVHcloud → Cloud project IDs.[/$text-error]"
            ))
            return
        self._project_id = project_id
        self._render_project_label()
        self._set_status(tr("[dim]Loading keys…[/dim]"))
        # A group of its own: a reload cancels an older load, never a key
        # being added or deleted.
        self.run_worker(
            self._load_keys(), group="ovh_ssh_load", exclusive=True,
            name="ovh_ssh_load",
        )

    async def _load_keys(self) -> None:
        cloud_svc = self._cloud_service()
        if cloud_svc is None:
            return
        # Only the latest load draws: a change reloads the list itself, and an
        # older load still running must not draw over it.
        self._loads += 1
        load = self._loads
        try:
            keys = list(await cloud_svc.list_ssh_keys(self._project_id))
        except Exception as exc:
            logger.error("Failed to load OVH project SSH keys: %s", exc)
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
        """Redraw the project label and key rows for the new demo-mode state."""
        show_account_labels(self.query_one("#ovh_ssh_keys_account", AccountPicker))
        if self._project_id:
            self._render_project_label()
        self._render_keys()
        self._local_pub_keys = populate_local_public_key_select(
            self, "ovh_ssh_select_local_pub", preserve=True,
        )

    def _render_project_label(self) -> None:
        """Show the project id (a demo-mode fake when demo mode is on)."""
        self.query_one("#ovh_ssh_keys_project_label", Static).update(
            message_content(
                tr("[dim]Project:[/dim] [b]{project}[/b]", project="${project}"), project=self._display_project_id()
            )
        )

    def _replan_keys(self) -> None:
        """Fit the key column again to the table's room, once there are keys to show."""
        if self._keys:
            self._render_keys()

    def _fingerprint_cells(self, names: List[str], room: int) -> List[str]:
        """Fingerprints whole when the table has room, else cut with an ellipsis."""
        if self.app.demo_mode:
            return [tr("Hidden")] * len(self._keys)
        full = [str(key.get("fingerprint", "") or "") for key in self._keys]
        if room <= 0:
            return full
        name_width = max([cell_len(tr("Name"))] + [cell_len(n) for n in names])
        # Leave the key column its 12-cell minimum plus column padding.
        cap = max(20, room - name_width - 12 - 8)
        return [cut(text, cap) for text in full]

    def _render_keys(self) -> None:
        """Draw the fetched keys; labels, fingerprints and keys hidden in demo mode."""
        def _s(x: str) -> str:
            # Key labels are user-chosen (client names, an email address) --
            # shown as a pool key name in demo mode, like the instance list.
            if self.app.demo_mode:
                redactor = self.app.redaction_service
                return redactor.redact_key_name(x) if redactor else tr("Hidden")
            return x

        table = self.query_one("#ssh_keys_table", DataTable)
        with keep_selected_row(table) if isinstance(table, DataTable) else nullcontext():
            # Columns keep the widest value they ever held: start them again.
            table.clear(columns=True)
            table.add_columns(tr("Name"), tr("Fingerprint"), tr("Public key"))
            names = [_s(str(key.get("name", ""))) for key in self._keys]
            width = plannable_width(table)
            room = width if isinstance(width, int) else 0
            prints = self._fingerprint_cells(names, room)
            # The key column takes what the name and fingerprint leave of the
            # table's own room: up to 40 characters, at least 12.
            fixed = (
                max([cell_len(tr("Name"))] + [cell_len(n) for n in names])
                + max([cell_len(tr("Fingerprint"))] + [cell_len(p) for p in prints]) + 6
            )
            budget = 41 if room <= 0 else max(5, min(41, room - fixed - 2))
            for key, name, fingerprint in zip(self._keys, names, prints):
                public_key = key.get("public_key", "") or ""
                table.add_row(
                    Text(inert_text(name)),
                    Text(inert_text(fingerprint)),
                    Text(inert_text(tr("Hidden") if self.app.demo_mode else cut(public_key, budget))),
                    key=str(key.get("id", "")) or str(key.get("name", "")),
                )
        n = len(self._keys)
        if n == 0:
            self._set_status(tr(
                "[dim]No keys registered yet. Press [b]{key}[/b] to add "
                "one — the create-instance wizard injects from this "
                "list.[/dim]",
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
        """Show the chosen key identity using the registry's demo rules."""
        try:
            context = self.query_one("#provider_key_selection", Static)
        except NoMatches:
            return
        key = self._selected_key()
        if key is None:
            context.update(tr("Select a registered key to inspect its identity."))
            return
        name = str(key.get("name") or "—")
        identifier = str(key.get("id") or "—")
        if self.app.demo_mode:
            redactor = self.app.redaction_service
            name = redactor.redact_key_name(name) if redactor else tr("Hidden")
            identifier = tr("Hidden")
        identity = tr("ID: {identifier}", identifier=identifier)
        context.update(literal(f"{name}\n{identity}"))

    def _selected_key(self) -> Optional[dict]:
        table = self.query_one("#ssh_keys_table", DataTable)
        row = table.cursor_row
        if row < 0 or row >= len(self._keys):
            return None
        return self._keys[row]

    def _sync_action_buttons(self) -> None:
        try:
            self.query_one(
                "#btn_delete_key", Button,
            ).disabled = self._selected_key() is None
        except Exception:  # pragma: no cover - defensive
            pass

    # ------------------------------------------------------------------
    # Form visibility
    # ------------------------------------------------------------------

    def _hide_form(self) -> None:
        for sel in ("#add_key_form", "#add_key_form_actions"):
            self.query_one(sel).add_class("hidden")

    def _show_form(self) -> None:
        for sel in ("#add_key_form", "#add_key_form_actions"):
            self.query_one(sel).remove_class("hidden")
        self._sync_vault_picker_visibility()
        self.query_one("#input_key_name", Input).value = ""
        self.query_one("#input_public_key", Input).value = ""
        self._local_pub_keys = populate_local_public_key_select(
            self, "ovh_ssh_select_local_pub",
        )
        self.query_one("#input_key_name", Input).focus()

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------

    def on_button_pressed(self, event: Button.Pressed) -> None:
        button_id = event.button.id
        if button_id == "btn_add_key":
            self.action_add_key()
        elif button_id == "btn_delete_key":
            self.action_delete_key()
        elif button_id == "btn_refresh":
            self.action_refresh()
        elif button_id == "btn_save_key":
            self._save_key()
        elif button_id == "btn_cancel_form":
            self._hide_form()
        elif button_id == "btn_ovh_ssh_pick_vault":
            self.app.push_screen(
                VaultPublicKeyPickerModal(),
                callback=self._on_vault_pubkey_picked,
            )
        elif button_id == "btn_back":
            self.action_back()

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id != "ovh_ssh_select_local_pub" or event.value is Select.NULL:
            return
        entry = self._local_pub_keys.get(str(event.value))
        if not entry:
            return
        if not apply_picked_public_key(
            self,
            name_input_id="input_key_name",
            pubkey_input_id="input_public_key",
            name=str(entry.get("name") or ""),
            public_key=str(entry.get("public_key") or ""),
        ):
            with event.select.prevent(Select.Changed):
                event.select.value = Select.NULL

    def _on_vault_pubkey_picked(self, result: Optional[dict[str, str]]) -> None:
        if not isinstance(result, dict):
            return
        apply_picked_public_key(
            self,
            name_input_id="input_key_name",
            pubkey_input_id="input_public_key",
            name=str(result.get("name") or ""),
            public_key=str(result.get("public_key") or ""),
        )

    def _close_open_form(self) -> bool:
        """Close the add form like its Cancel; False when it is not open."""
        if self.query_one("#add_key_form").has_class("hidden"):
            return False
        self._hide_form()
        self.query_one("#ssh_keys_table").focus()
        return True

    def action_back(self) -> None:
        # Escape closes an open form first; a second Escape leaves.
        if self._close_open_form():
            return
        self.dismiss(self._last_added_key_name or self._keys_mutated)

    def action_refresh(self) -> None:
        self._refresh()

    def action_add_key(self) -> None:
        if not self._project_id:
            self.notify(
                tr("Configure an OVH cloud project ID in Settings first."),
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
        # ``push_screen_wait`` requires a worker context in Textual
        # 8.x — spawn the confirm + delete chain explicitly.
        self.run_worker(
            self._do_delete(key),
            exclusive=True, name="ovh_ssh_delete",
        )

    def _save_key(self) -> None:
        key_name = self.query_one("#input_key_name", Input).value.strip()
        public_key = self.query_one(
            "#input_public_key", Input,
        ).value.strip()
        if not key_name:
            self.notify(tr("Key name is required."), severity="warning",
                        markup=False)
            self.query_one("#input_key_name", Input).focus()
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
            self.query_one("#input_public_key", Input).focus()
            return

        self._hide_form()
        self.run_worker(
            self._do_add(key_name, public_key),
            exclusive=True, name="ovh_ssh_add",
        )

    # ------------------------------------------------------------------
    # Workers
    # ------------------------------------------------------------------

    async def _do_add(self, name: str, public_key: str) -> None:
        self._set_status(literal(tr("Adding key {name}…", name=display_text(self.app, name)), "dim"))
        cloud_svc = self._cloud_service()
        if cloud_svc is None:
            return
        # The project of the account the key was added in, even if another
        # account is picked while the request runs.
        project_id = self._project_id
        try:
            await cloud_svc.add_ssh_key(project_id, name, public_key)
        except Exception as exc:
            logger.error("OVH project SSH key add failed for %s: %s",
                         name, exc)
            self._set_status(
                literal(display_text(self.app, tr("Add failed: {error}", error=self._short_err(exc))), "$text-error")
            )
            self.notify(tr("Add failed: {error}", error=self._short_err(exc)), severity="error",
                        markup=False)
            return
        self._last_added_key_name = name
        self._keys_mutated = True
        self.notify(
            tr(
                "SSH key {name} registered with project {project}.",
                name=repr(name),
                project=self._display_project_id(project_id),
            ),
            severity="information", markup=False,
        )
        await self._load_keys()

    async def _do_delete(self, key: dict) -> None:
        key_id = str(key.get("id") or "")
        key_name = str(key.get("name") or key_id)
        if not key_id:
            return
        if self.app.demo_mode:
            redactor = self.app.redaction_service
            key_name = redactor.redact_key_name(key_name) if redactor else tr("Hidden")
        confirmed = await self.app.push_screen_wait(
            ConfirmActionScreen(
                title=tr("Delete SSH key"),
                description=message_content(
                    tr(
                        "Remove [bold]{name}[/bold] from project [bold]{project}[/bold].",
                        name="${name}",
                        project="${project}",
                    ),
                    name=key_name,
                    project=self._display_project_id(),
                ),
                consequences=[
                    tr("The key is removed from this OVH project's registry"),
                    tr(
                        "Existing instances that already had this key in "
                        "{file} are unaffected",
                        file="authorized_keys",
                    ),
                    tr("New instances can no longer reference this key"),
                ],
                confirm_text=key_name,
                action_label=tr("Delete key"),
                severity="warning",
            )
        )
        if not confirmed:
            return
        self._set_status(literal(tr("Deleting key {name}…", name=key_name), "dim"))
        cloud_svc = self._cloud_service()
        if cloud_svc is None:
            return
        project_id = self._project_id
        try:
            await cloud_svc.delete_ssh_key(project_id, key_id)
        except Exception as exc:
            logger.error(
                "OVH project SSH key delete failed for %s: %s",
                key_id, exc,
            )
            self._set_status(
                literal(tr("Delete failed: {error}", error=self._short_err(exc)), "$text-error")
            )
            self.notify(tr("Delete failed: {error}", error=self._short_err(exc)), severity="error",
                        markup=False)
            return
        self._keys_mutated = True
        self.notify(
            tr(
                "SSH key {name} deleted from project {project}.",
                name=repr(key_name),
                project=self._display_project_id(project_id),
            ),
            severity="information", markup=False,
        )
        await self._load_keys()

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _set_status(self, text: str | Content) -> None:
        try:
            self.query_one(
                "#ovh_ssh_keys_status", Static,
            ).update(text)
        except Exception:  # pragma: no cover - defensive
            pass

    def _display_project_id(self, project_id: Optional[str] = None) -> str:
        """*project_id* (default: the listed project) as the screen shows it."""
        project_id = self._project_id if project_id is None else project_id
        if not self.app.demo_mode:
            return project_id
        redactor = self.app.redaction_service
        return redactor.redact_name(project_id) if redactor else tr("Hidden")

    def _short_err(self, exc: Exception) -> str:
        if self.app.demo_mode:
            return tr("OVH request failed")
        msg = describe_provider_error(exc)
        return msg if len(msg) <= 200 else msg[:197] + "…"
