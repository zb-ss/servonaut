"""SSH keys screen for Servonaut v2.0."""

from __future__ import annotations
import os
import subprocess
from typing import Optional

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Vertical, Horizontal, ScrollableContainer

from textual.content import Content
from servonaut.i18n import tr
from servonaut.services.vault import platform_support
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.screens.confirm_action import ConfirmActionScreen
from servonaut.utils.markup import cell, escape_markup, literal, message_content
from servonaut.widgets.action_button import ActionButton, action_label
from servonaut.widgets.link_button import LinkButton
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen
from textual.widgets import Footer, Static, Input, Button, DataTable, Label, Select
from textual.worker import Worker, WorkerState

from servonaut.screens._demo_resolve import real_fleet_rows
from servonaut.widgets.redrawn_table import RedrawnTable


class KeyManagementScreen(ButtonKeysMixin, WorkspaceScreen):
    """SSH key management screen."""

    CHAT_REFLOW = True
    # Body padding and scrollbar (4) plus the widest fixed row: two
    # mapping inputs with their margins beside the Add mapping button.
    CHAT_MIN_CONTENT_WIDTH = 48
    # Below this width, connection settings and local-agent tools stack.
    CONTENT_NARROW_WIDTH = 104

    DEFAULT_CSS = """
    KeyManagementScreen #keys_vault_hint {
        height: auto;
        margin: 0 0 1 0;
        padding: 0 1;
        border: round $border-blurred;
        background: transparent;
        align: left middle;
    }
    KeyManagementScreen #keys_vault_text {
        width: 1fr;
        height: auto;
        color: $text-muted;
    }
    KeyManagementScreen #btn_keys_open_vault {
        width: auto;
        margin-left: 1;
    }
    KeyManagementScreen #select_mapping_server {
        width: 100%;
        margin: 0 0 1 0;
    }
    """

    BINDINGS = [
        Binding("escape", "back", tr("Back"), show=True),
        Binding("r", "refresh", tr("Refresh"), show=True),
        Binding("delete", "remove_mapping", tr("Remove override"), show=True),
        # The screen is mostly a form, so these are ctrl+ keys that work while typing.
        Binding("ctrl+o", "press_button('btn_keys_open_vault')", tr("Open vault"), show=False),
        Binding("ctrl+s", "press_button('btn_set_default')", tr("Set default"), show=True),
        Binding("ctrl+n", "press_button('btn_add_mapping')", tr("Add mapping"), show=False),
        Binding("ctrl+t", "press_button('btn_add_agent')", tr("Add to agent"), show=False),
        Binding("ctrl+l", "press_button('btn_list_agent')", tr("List agent keys"), show=False),
    ]

    def __init__(self, target_instance_id: Optional[str] = None) -> None:
        super().__init__()
        self._target_instance_id: Optional[str] = (target_instance_id or "").strip() or None

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        # Delete acts on the overrides table only, so it never fires from elsewhere.
        if action == "remove_mapping" and getattr(self.focused, "id", None) != "instance_keys_table":
            return None
        return super().check_action(action, parameters)

    def compose(self) -> ComposeResult:
        """Separate connection policy from keys available on this computer."""
        yield SafeHeader()
        yield WorkspaceControls(tr("Local SSH keys"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            with ScrollableContainer(id="keys_container", classes="workspace-content"):
                yield Static(tr("Local SSH keys"), id="keys_header", classes="screen-title")
                yield Static(
                    tr("Set your default local key path, then add overrides for individual servers."),
                    id="keys_intro",
                    classes="screen-description",
                )
                with Horizontal(id="keys_vault_hint"):
                    yield Static(
                        tr("Tip: use Vault to encrypt SSH keys once and share or rotate them across your team."),
                        id="keys_vault_text",
                    )
                    yield LinkButton(tr("Open vault"), key="ctrl+o", id="btn_keys_open_vault")
                with Horizontal(id="keys_sections"):
                    with Vertical(id="key_connection_column"):
                        yield Static(tr("Connection keys"), classes="key-column-title")
                        with Vertical(classes="key-section"):
                            yield Static(tr("Default SSH key"), classes="key-section-title")
                            yield Static(tr("Used when a server has no key override."), classes="key-section-note")
                            yield Static(tr("Not set"), id="current_default_key")
                            yield Label(tr("Key path"))
                            with Horizontal(classes="setting_row"):
                                yield Input(placeholder="~/.ssh/id_ed25519", id="input_default_key")  # not-ui: a path
                                yield Button(action_label(tr("Set default"), "ctrl+s"), id="btn_set_default", variant="primary")
                        with Vertical(id="instance_key_section", classes="key-section"):
                            yield Static(tr("Per-server overrides"), classes="key-section-title")
                            yield Static(tr("Use a different key for a specific instance ID."), classes="key-section-note")
                            yield Select(
                                [],
                                prompt=tr("Pick a server to fill ID (optional)…"),
                                allow_blank=True,
                                id="select_mapping_server",
                            )
                            with Horizontal(classes="setting_row", id="key_mapping_fields"):
                                with Vertical(classes="key-field"):
                                    yield Label(tr("Instance ID"))
                                    yield Input(placeholder=tr("Instance ID"), id="input_mapping_instance")
                                with Vertical(classes="key-field"):
                                    yield Label(tr("Key path"))
                                    yield Input(placeholder="~/.ssh/server_key", id="input_mapping_key")  # not-ui: a path
                                yield Button(action_label(tr("Add mapping"), "ctrl+n"), id="btn_add_mapping", variant="primary")
                            yield RedrawnTable(id="instance_keys_table", cursor_type="row")
                            yield ActionButton(
                                tr("Remove override"), "Del", role="error",  # not-ui: key name
                                id="btn_remove_mapping", disabled=True,
                            )
                            yield Static(tr("Select a mapping row, then remove its override."), classes="key-section-note")
                    with Vertical(id="key_local_column"):
                        yield Static(tr("On this computer"), classes="key-column-title")
                        with Vertical(id="agent_key_section", classes="key-section"):
                            yield Static(tr("SSH agent"), classes="key-section-title")
                            yield Static(tr("Status: Checking..."), id="agent_status")
                            yield Label(tr("Key to load into the agent"))
                            with Horizontal(classes="setting_row"):
                                yield Input(placeholder=tr("Path to SSH key"), id="input_agent_key")
                                yield Button(action_label(tr("Add to agent"), "ctrl+t"), id="btn_add_agent", variant="primary")
                            yield Button(action_label(tr("List agent keys"), "ctrl+l"), id="btn_list_agent")
                            yield Static("", id="agent_keys_output")
                        with Vertical(id="available_key_section", classes="key-section"):
                            yield Static(tr("Available key files"), classes="key-section-title")
                            yield Static(tr("Discovered in ~/.ssh/ (select a row to fill a key input)"), classes="key-section-note")
                            yield RedrawnTable(id="available_keys_table", cursor_type="row")
        yield Footer()

    def on_mount(self) -> None:
        """Load key information when screen mounts."""
        self._sync_vault_hint()
        self._load_default_key()
        self._load_instance_mappings()
        self._load_mapping_servers()
        self._check_agent_status()
        self._load_available_keys()
        self._apply_target_instance_prefill()

    def _apply_target_instance_prefill(self) -> None:
        """Pre-fill the per-server override fields when opened from a specific server."""
        target_id = getattr(self, "_target_instance_id", None)
        if not target_id:
            return
        if self.app.demo_mode and self.app.redaction_service:
            return
        instance_input = self.query_one("#input_mapping_instance", Input)
        key_input = self.query_one("#input_mapping_key", Input)
        instance_input.value = target_id
        try:
            select = self.query_one("#select_mapping_server", Select)
            option_values = {value for _, value in getattr(select, "_options", ())}
            if target_id in option_values:
                select.value = target_id
        except Exception:
            pass
        existing_key = self.app.config_manager.get().instance_keys.get(target_id, "")
        key_input.value = existing_key
        key_input.focus()

    def _sync_vault_hint(self) -> None:
        from servonaut.widgets.sidebar import is_nav_route_visible

        hint = self.query_one("#keys_vault_hint")
        # No offer to go and use a vault that can't work here.
        hint.display = (
            not platform_support.vault_unsupported() and is_nav_route_visible(self.app, "nav_vault")
        )

    def on_screen_resume(self) -> None:
        super().on_screen_resume()
        self._sync_vault_hint()

    def _load_mapping_servers(self) -> None:
        try:
            select = self.query_one("#select_mapping_server", Select)
        except Exception:
            return
        if self.app.demo_mode and self.app.redaction_service:
            select.display = False
            select.set_options([])
            return
        rows = real_fleet_rows(self.app) or []
        options: list[tuple[Content, str]] = []
        seen: set[str] = set()
        for row in rows:
            if row.get("is_custom") or row.get("is_shared"):
                continue
            sid = str(row.get("id") or "")
            if not sid or sid in seen:
                continue
            seen.add(sid)
            name = str(row.get("name") or sid)
            label = f"{name} ({sid})" if name != sid else sid
            options.append((literal(label), sid))
        select.set_options(options)
        select.display = bool(options)

    def refresh_after_demo_toggle(self) -> None:
        """Re-render every key path, instance id and agent listing."""
        self._sync_vault_hint()
        self._load_default_key()
        self._load_instance_mappings()
        self._load_mapping_servers()
        self._load_available_keys()
        # ``ssh-add -l`` output was rendered for the old mode; list again.
        self.query_one("#agent_keys_output", Static).update("")

    def _load_default_key(self) -> None:
        """Load and display current default key."""
        config = self.app.config_manager.get()
        default_key = config.default_key

        def _k(x: str) -> str:
            # Key paths carry real names; show the same fake the fleet uses.
            if self.app.demo_mode and self.app.redaction_service:
                return self.app.redaction_service.redact_key_name(x)
            return x

        if default_key:
            self.query_one("#current_default_key", Static).update(
                tr("Current: [bold]{path}[/bold]", path=escape_markup(_k(default_key)))
            )
            # Pre-fill input with current default — not in demo mode, where
            # the editable field would put the real path on screen.
            field = self.query_one("#input_default_key", Input)
            if not (self.app.demo_mode and self.app.redaction_service):
                field.value = default_key
            elif field.value == default_key:
                field.value = ""
        else:
            self.query_one("#current_default_key", Static).update(
                tr("[dim]Not set[/dim]")
            )

    def _load_instance_mappings(self) -> None:
        """Load and display instance-specific key mappings."""
        config = self.app.config_manager.get()
        table = self.query_one("#instance_keys_table", DataTable)

        # Clear and setup table
        table.clear(columns=True)
        table.add_columns(tr("Instance ID"), tr("Key path"))

        def _k(x: str) -> str:
            # Key paths carry real names; show the same fake the fleet uses.
            if self.app.demo_mode and self.app.redaction_service:
                return self.app.redaction_service.redact_key_name(x)
            return x

        def _i(x: str) -> str:
            # Same fake id the fleet table shows for this instance.
            if self.app.demo_mode and self.app.redaction_service:
                return self.app.redaction_service.redact_instance_id(x)
            return x

        # Add mappings. Rows may show demo-mode fakes; removal needs the
        # real id, so remember it per row.
        self._mapping_ids = {}
        self.query_one("#btn_remove_mapping", ActionButton).disabled = not config.instance_keys
        if config.instance_keys:
            for instance_id, key_path in config.instance_keys.items():
                row_key = table.add_row(
                    cell(_i(instance_id)), cell(_k(key_path)),
                )
                self._mapping_ids[row_key] = instance_id
        else:
            # Show empty state
            table.add_row(tr("[dim]No instance-specific keys configured[/dim]"), "")

    def _check_agent_status(self) -> None:
        """Check SSH agent status. Auto-start if not running."""
        import logging
        logger = logging.getLogger(__name__)

        try:
            is_running = self.app.ssh_service.check_ssh_agent()

            if is_running:
                self.query_one("#agent_status", Static).update(
                    tr("Status: [bold $text-success]Running[/bold $text-success]")
                )
            else:
                # Try to auto-start the agent
                logger.info("SSH agent not detected, attempting auto-start...")
                started = self.app.ssh_service.start_ssh_agent()
                if started:
                    self.query_one("#agent_status", Static).update(
                        tr("Status: [bold $text-success]Running[/bold $text-success] [dim](auto-started)[/dim]")
                    )
                    self.app.notify(tr("SSH agent started automatically"))
                else:
                    self.query_one("#agent_status", Static).update(
                        tr(
                            "Status: [bold $text-error]Not running[/bold $text-error] — "
                            "could not auto-start. Run: {command}",
                            command="eval $(ssh-agent)",  # not-ui: a command to type
                        )
                    )
        except Exception as e:
            logger.error("Error checking SSH agent status: %s", e)
            self.query_one("#agent_status", Static).update(
                tr("Status: [$text-warning]Unknown[/$text-warning] — error checking agent")
            )

    def _load_available_keys(self) -> None:
        """Load and display available SSH keys from ~/.ssh/."""
        keys = self.app.ssh_service.list_available_keys()
        table = self.query_one("#available_keys_table", DataTable)

        # Clear and setup table
        table.clear(columns=True)
        table.add_columns(tr("Key path"))

        def _k(x: str) -> str:
            # Key paths carry real names; show the same fake the fleet uses.
            if self.app.demo_mode and self.app.redaction_service:
                return self.app.redaction_service.redact_key_name(x)
            return x

        from pathlib import Path
        from servonaut.services.ssh_host_keys import home_relative

        # Add keys
        self._available_key_paths = {}
        check_perms = getattr(self.app.ssh_service, "check_key_permissions", None)
        if keys:
            for key_path in keys:
                shown = home_relative(str(key_path))
                insecure = False
                if os.name != "nt" and callable(check_perms) and Path(str(key_path)).expanduser().exists():
                    try:
                        if not check_perms(str(key_path)):
                            insecure = True
                    except Exception:
                        pass
                cell_text = escape_markup(_k(shown))
                if insecure:
                    cell_text = tr("{path} (insecure permissions: expected 0600)", path=cell_text)
                row_key = table.add_row(cell_text)
                self._available_key_paths[row_key] = shown
        else:
            table.add_row(tr("[dim]No SSH keys found in ~/.ssh/[/dim]"))

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id == "select_mapping_server" and isinstance(event.value, str) and event.value:
            self.query_one("#input_mapping_instance", Input).value = event.value

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.data_table.id != "available_keys_table":
            return
        if getattr(self.app, "demo_mode", False) and getattr(self.app, "redaction_service", None):
            self.notify(tr("Autofilling key paths is disabled in demo mode."), severity="warning")
            return
        available = getattr(self, "_available_key_paths", {})
        key_path = available.get(event.row_key)
        if not key_path:
            return
        default_field = self.query_one("#input_default_key", Input)
        if not default_field.value.strip():
            default_field.value = key_path
            default_field.focus()
            self.notify(tr("Filled default SSH key path."), severity="information")
        else:
            mapping_field = self.query_one("#input_mapping_key", Input)
            mapping_field.value = key_path
            mapping_field.focus()
            self.notify(tr("Filled per-server override key path."), severity="information")
        from pathlib import Path

        check_perms = getattr(self.app.ssh_service, "check_key_permissions", None)
        if os.name != "nt" and callable(check_perms) and Path(key_path).expanduser().exists():
            try:
                if not check_perms(key_path):
                    self.notify(
                        tr("Warning: {path} has overly open permissions; run chmod 600.", path=key_path),
                        severity="warning",
                        markup=False,
                    )
            except Exception:
                pass

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Handle button press events.

        Args:
            event: Button pressed event.
        """
        button_id = event.button.id

        if button_id == "btn_set_default":
            self._set_default_key()
        elif button_id == "btn_add_mapping":
            self._add_instance_mapping()
        elif button_id == "btn_remove_mapping":
            self.action_remove_mapping()
        elif button_id == "btn_add_agent":
            self._add_key_to_agent()
        elif button_id == "btn_keys_open_vault":
            from servonaut.screens.vault import VaultScreen
            from servonaut.widgets.sidebar import is_nav_route_visible

            if not is_nav_route_visible(self.app, "nav_vault"):
                return
            self.app.switch_screen(VaultScreen())
        elif button_id == "btn_list_agent":
            self._list_agent_keys()

    def _set_default_key(self) -> None:
        """Set the default SSH key."""
        input_field = self.query_one("#input_default_key", Input)
        key_path = input_field.value.strip()

        if not key_path:
            self.notify(tr("Please enter a key path"), severity="warning")
            return

        # Expand ~ in path
        from pathlib import Path
        expanded_path = Path(key_path).expanduser()

        # Check if key exists
        if not expanded_path.exists():
            self.notify(tr("Key file not found: {path}", path=key_path), severity="error", markup=False)
            return

        # Check permissions
        if not self.app.ssh_service.check_key_permissions(str(expanded_path)):
            self.notify(
                tr("Warning: Key has incorrect permissions (should be 600 or 400)"),
                severity="warning"
            )

        # Set as default
        try:
            self.app.ssh_service.set_default_key(key_path)
            self._load_default_key()
            self.notify(tr("Default key set to: {path}", path=key_path), severity="information", markup=False)
        except Exception as e:
            self.notify(tr("Error setting default key: {error}", error=e), severity="error", markup=False)

    def _add_instance_mapping(self) -> None:
        """Add an instance-specific SSH key mapping."""
        from pathlib import Path

        instance_id = self.query_one("#input_mapping_instance", Input).value.strip()
        key_path = self.query_one("#input_mapping_key", Input).value.strip()

        if not instance_id:
            self.notify(tr("Enter an instance ID"), severity="warning")
            self.query_one("#input_mapping_instance", Input).focus()
            return
        if not key_path:
            self.notify(tr("Enter a key path"), severity="warning")
            self.query_one("#input_mapping_key", Input).focus()
            return

        expanded = Path(key_path).expanduser()
        if not expanded.exists():
            self.notify(tr("Key file not found: {path}", path=key_path), severity="error", markup=False)
            return

        try:
            self.app.ssh_service.set_key_path(instance_id, key_path)
            self._load_instance_mappings()
            self.query_one("#input_mapping_instance", Input).value = ""
            self.query_one("#input_mapping_key", Input).value = ""
            self.notify(
                tr("Key mapping added: {instance} → {path}", instance=instance_id, path=key_path),
                severity="information",
                markup=False,
            )
        except Exception as e:
            self.notify(tr("Error adding key mapping: {error}", error=e), severity="error", markup=False)

    def action_remove_mapping(self) -> None:
        """Ask before removing the override of the highlighted mapping row."""
        table = self.query_one("#instance_keys_table", DataTable)
        if table.row_count == 0:
            return
        row_key = table.coordinate_to_cell_key(table.cursor_coordinate).row_key
        instance_id = self._mapping_ids.get(row_key)
        if instance_id is None:
            return  # Empty state row
        shown_id = str(table.get_row(row_key)[0])
        self.app.push_screen(
            ConfirmActionScreen(
                title=tr("Remove key override"),
                description=message_content(
                    tr("Use the default key for [bold]{instance}[/bold] again?", instance="${instance}"),
                    instance=shown_id,
                ),
                consequences=[tr("Delete this per-server key override")],
                confirm_text="remove",
                action_label=tr("Remove override"),
            ),
            lambda confirmed: self._remove_confirmed(confirmed, instance_id, shown_id),
        )

    def _remove_confirmed(
        self, confirmed: Optional[bool], instance_id: str, shown_id: str,
    ) -> None:
        if not confirmed:
            return
        config = self.app.config_manager.get()
        display_id = literal(shown_id).plain
        if getattr(self.app, "demo_mode", False) and getattr(self.app, "redaction_service", None):
            display_id = literal(
                self.app.redaction_service.redact_instance_id(instance_id)
            ).plain
        if instance_id not in config.instance_keys:
            self._load_instance_mappings()
            self.notify(
                tr("Key override for {instance} is no longer configured", instance=display_id),
                severity="warning", markup=False,
            )
            return
        del config.instance_keys[instance_id]
        self.app.config_manager.save(config)
        self._load_instance_mappings()
        self.notify(
            tr("Removed key mapping for {instance}", instance=display_id),
            severity="information", markup=False,
        )

    def _add_key_to_agent(self) -> None:
        """Add a key to SSH agent (in worker thread)."""
        import logging
        from pathlib import Path

        logger = logging.getLogger(__name__)
        input_field = self.query_one("#input_agent_key", Input)
        key_path = input_field.value.strip()

        if not key_path:
            self.app.notify(tr("Please enter a key path"), severity="warning")
            input_field.focus()
            return

        # Validate key path exists
        expanded_path = Path(key_path).expanduser()
        if not expanded_path.exists():
            self.app.notify(tr("Key file not found: {path}", path=key_path), severity="error", markup=False)
            logger.error("Key file not found: %s", key_path)
            return

        # Ensure agent is running (auto-start if needed)
        try:
            if not self.app.ssh_service.check_ssh_agent():
                if not self.app.ssh_service.start_ssh_agent():
                    self.app.notify(
                        tr("SSH agent is not running and could not be started."),
                        severity="error"
                    )
                    return
                self.app.notify(tr("SSH agent started automatically"))
                self._check_agent_status()
        except Exception as e:
            logger.error("Error checking SSH agent: %s", e)
            self.app.notify(tr("Error checking SSH agent status"), severity="error")
            return

        # Run in worker to avoid blocking UI
        self.app.notify(tr("Adding key to SSH agent..."), severity="information")
        self.run_worker(self._add_key_worker(key_path), name="add_key", exclusive=True)

    async def _add_key_worker(self, key_path: str) -> bool:
        """Worker to add key to SSH agent.

        Args:
            key_path: Path to SSH key.

        Returns:
            True if successful.
        """
        return self.app.ssh_service.add_key_to_agent(key_path)

    def on_worker_state_changed(self, event: Worker.StateChanged) -> None:
        """Handle worker completion.

        Args:
            event: Worker state changed event.
        """
        if event.state not in (WorkerState.SUCCESS, WorkerState.ERROR):
            # The event's own state: a quick worker is already finished when
            # its first events arrive, and a cancelled one has no result.
            return

        if event.worker.name == "add_key":
            if event.worker.error:
                self.notify(
                    tr("Error adding key: {error}", error=event.worker.error),
                    severity="error",
                    markup=False,
                )
            elif event.worker.result:
                self.notify(tr("Key added to SSH agent successfully"), severity="information")
                # Clear input
                self.query_one("#input_agent_key", Input).value = ""
            else:
                self.notify(tr("Failed to add key to SSH agent"), severity="error")

        elif event.worker.name == "list_agent_keys":
            if event.worker.error:
                self.notify(
                    tr("Error listing agent keys: {error}", error=event.worker.error),
                    severity="error",
                    markup=False,
                )
            else:
                output = event.worker.result or tr("No keys in agent")
                # Demo mode scrubs first: escaped text would no longer match.
                if self.app.demo_mode and self.app.redaction_service:
                    output = self.app.redaction_service.scrub_stream(output)
                self.query_one("#agent_keys_output", Static).update(
                    f"[dim]{escape_markup(output)}[/dim]"
                )

    def _list_agent_keys(self) -> None:
        """List keys currently loaded in SSH agent."""
        import logging
        logger = logging.getLogger(__name__)

        # Ensure agent is running (auto-start if needed)
        try:
            if not self.app.ssh_service.check_ssh_agent():
                if not self.app.ssh_service.start_ssh_agent():
                    self.app.notify(
                        tr("SSH agent is not running and could not be started."),
                        severity="error"
                    )
                    return
                self.app.notify(tr("SSH agent started automatically"))
                self._check_agent_status()
        except Exception as e:
            logger.error("Error checking SSH agent: %s", e)
            self.app.notify(tr("Error checking SSH agent status"), severity="error")
            return

        # Run in worker
        self.app.notify(tr("Listing agent keys..."), severity="information")
        self.run_worker(
            self._list_agent_keys_worker(),
            name="list_agent_keys",
            exclusive=True
        )

    async def _list_agent_keys_worker(self) -> str:
        """Worker to list SSH agent keys.

        Returns:
            Output from ssh-add -l.
        """
        try:
            result = subprocess.run(
                ['ssh-add', '-l'],
                capture_output=True,
                text=True,
                timeout=5
            )

            if result.returncode == 0:
                return result.stdout.strip() or tr("No keys loaded")
            elif result.returncode == 1:
                return tr("No keys loaded in agent")
            else:
                return tr("Error: {error}", error=result.stderr.strip())
        except subprocess.TimeoutExpired:
            return tr("Error: Command timed out")
        except Exception as e:
            return tr("Error: {error}", error=e)

    def action_refresh(self) -> None:
        """Refresh all key information."""
        self._load_default_key()
        self._load_instance_mappings()
        self._check_agent_status()
        self._load_available_keys()
        self.notify(tr("Key information refreshed"), severity="information")

    def action_back(self) -> None:
        """Navigate back to main menu."""
        self.dismiss(None)
