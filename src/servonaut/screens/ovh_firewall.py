"""OVH firewall management screen — view state, toggle, manage rules."""

from __future__ import annotations

import logging
from typing import List, Optional, TYPE_CHECKING

from rich.markup import escape
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, ScrollableContainer, Vertical
from textual.content import Content
from textual.widgets import Button, DataTable, Footer, Input, Static

from servonaut.utils.provider_errors import describe_provider_error
from servonaut.utils.markup import literal, with_bold_values
from servonaut.screens._binding_guard import check_action_passthrough
from servonaut.screens._demo_resolve import connection_instance
from servonaut.screens._provider_accounts import ServerAccountMixin, ServerAuditMixin
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.widgets.action_button import action_label
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen
from servonaut.widgets.redrawn_table import RedrawnTable

if TYPE_CHECKING:
    from servonaut.app import ServonautApp

logger = logging.getLogger(__name__)


class OVHFirewallScreen(ButtonKeysMixin, ServerAuditMixin, ServerAccountMixin, WorkspaceScreen):
    """Firewall management for an OVH VPS or dedicated server IP."""

    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 64
    CONTENT_NARROW_WIDTH = 96

    BINDINGS = [
        Binding("escape", "back", "Back", show=True),
        Binding("t", "press_button('btn_toggle')", "Toggle firewall", show=True),
        Binding("n", "press_button('btn_add_rule')", "Add rule", show=True),
        Binding("d", "press_button('btn_delete_rule')", "Delete rule", show=True),
        Binding("ctrl+s", "press_button('btn_save_rule')", "Save rule", show=True),
    ]

    @property
    def app(self) -> "ServonautApp":
        return super().app  # type: ignore

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        if self.navigation_focused:
            return super().check_action(action, parameters)
        return check_action_passthrough(self, action, parameters)

    # ------------------------------------------------------------------
    # State
    # ------------------------------------------------------------------

    def __init__(self, instance: dict) -> None:
        """Initialize the firewall screen.

        Args:
            instance: Instance dict from the instance list.  Must contain
                ``public_ip`` (or ``ip``) with the IP to manage.
        """
        super().__init__()
        # ``instance`` is the row as displayed (demo-mode fakes when demo
        # mode is on): it labels the screen. Provider calls use ``_ip``, the
        # real address, resolved on mount.
        self._instance = instance
        self._ip: str = self._address_of(instance)
        self._firewall_enabled: bool = False
        self._rules: List[dict] = []

    # ------------------------------------------------------------------
    # Compose
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        instance_name = (
            self._instance.get("name") or self._instance.get("id") or "Unknown"
        )

        yield SafeHeader()
        yield WorkspaceControls("Firewall")
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            yield ScrollableContainer(
                Vertical(
                    Static(
                        f"Firewall: {escape(str(instance_name))}",
                        id="firewall_title",
                        classes="screen-title",
                    ),
                    Static(
                        "OVH edge firewall: review its state and the rules for this server's IP.",
                        classes="resource-context",
                    ),
                    classes="provider-account-heading",
                ),
                Horizontal(
                    Vertical(
                        Static("Firewall state", classes="resource-section-title"),
                        Static(
                            "[dim]Loading firewall state...[/dim]",
                            id="firewall_status",
                        ),
                        classes="provider-firewall-status",
                    ),
                    Button(
                        action_label("Toggle firewall", "t"), variant="default", id="btn_toggle"
                    ),
                    classes="resource-panel provider-firewall-state",
                ),
                Horizontal(
                    Vertical(
                        Static("Rules", classes="resource-section-title"),
                        RedrawnTable(id="rules_table"),
                        classes="resource-panel provider-account-inventory",
                    ),
                    Vertical(
                        Static("Rule operations", classes="resource-section-title"),
                        Static(
                            "Select a rule to delete it, or add a rule below.",
                            classes="resource-context",
                        ),
                        Horizontal(
                            Button(
                                action_label("Add rule", "n"), variant="primary", id="btn_add_rule"
                            ),
                            Button(
                                action_label("Delete rule", "d"), variant="error", id="btn_delete_rule"
                            ),
                            Button("Back", variant="default", id="btn_back"),
                            id="firewall_actions",
                        ),
                        Static(
                            "[bold]Add firewall rule[/bold]",
                            id="add_rule_title",
                            classes="form_section hidden",
                        ),
                        Input(
                            placeholder="action (permit / deny)",
                            id="input_action",
                            classes="hidden",
                        ),
                        Input(
                            placeholder="protocol (tcp / udp / icmp)",
                            id="input_protocol",
                            classes="hidden",
                        ),
                        Input(
                            placeholder="port (e.g. 80, or leave blank for ICMP)",
                            id="input_port",
                            classes="hidden",
                        ),
                        Input(
                            placeholder="source IP (e.g. 192.0.2.10/32 or empty for any)",
                            id="input_source",
                            classes="hidden",
                        ),
                        Input(
                            placeholder="sequence (0–19)",
                            id="input_sequence",
                            classes="hidden",
                        ),
                        Button(
                            action_label("Save rule", "ctrl+s"),
                            variant="primary",
                            id="btn_save_rule",
                            classes="hidden",
                        ),
                        classes="provider-account-operations",
                    ),
                    classes="provider-account-body",
                ),
                id="firewall_container",
                classes="workspace-content resource-workspace-content provider-account-workspace",
            )
        yield Footer()

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    @staticmethod
    def _address_of(instance: dict) -> str:
        return str(instance.get("public_ip") or instance.get("ip") or "")

    @property
    def _display_ip(self) -> str:
        """The address as the screen shows it (follows the demo toggle)."""
        return self._address_of(self._instance)

    def on_mount(self) -> None:
        self._ip = self._address_of(connection_instance(self.app, self._instance))
        table = self.query_one("#rules_table", DataTable)
        table.add_columns("Seq", "Action", "Protocol", "Port", "Source")
        table.cursor_type = "row"

        if not self._ip:
            self.notify(
                "No IP address found for this instance.", severity="error"
            )
            return

        self.run_worker(self._load_firewall(), exclusive=True)

    # ------------------------------------------------------------------
    # Event handlers
    # ------------------------------------------------------------------

    def on_button_pressed(self, event: Button.Pressed) -> None:
        # ``_on_toggle_firewall`` / ``_on_save_rule`` / ``_on_delete_rule``
        # call ``push_screen_wait`` for confirmation modals. Textual 8.x
        # rejects that outside a worker, so spawn one rather than
        # awaiting directly here.
        button_id = event.button.id or ""

        if button_id == "btn_back":
            self.action_back()
        elif button_id == "btn_toggle":
            self.run_worker(
                self._on_toggle_firewall(),
                exclusive=True, name="ovh_fw_toggle",
            )
        elif button_id == "btn_add_rule":
            self._show_add_form()
        elif button_id == "btn_save_rule":
            self.run_worker(
                self._on_save_rule(),
                exclusive=True, name="ovh_fw_save_rule",
            )
        elif button_id == "btn_delete_rule":
            self.run_worker(
                self._on_delete_rule(),
                exclusive=True, name="ovh_fw_delete_rule",
            )

    def action_back(self) -> None:
        self.app.pop_screen()

    # ------------------------------------------------------------------
    # Form visibility helpers
    # ------------------------------------------------------------------

    _ADD_FORM_IDS = (
        "add_rule_title",
        "input_action",
        "input_protocol",
        "input_port",
        "input_source",
        "input_sequence",
        "btn_save_rule",
    )

    def _show_add_form(self) -> None:
        for wid in self._ADD_FORM_IDS:
            self.query_one(f"#{wid}").remove_class("hidden")
        self.query_one("#input_action", Input).focus()

    def _hide_add_form(self) -> None:
        for wid in self._ADD_FORM_IDS:
            self.query_one(f"#{wid}").add_class("hidden")

    def _clear_add_form(self) -> None:
        for input_id in (
            "input_action",
            "input_protocol",
            "input_port",
            "input_source",
            "input_sequence",
        ):
            self.query_one(f"#{input_id}", Input).value = ""

    # ------------------------------------------------------------------
    # Data loading
    # ------------------------------------------------------------------

    async def _load_firewall(self) -> None:
        svc = self._ovh_service("ip")
        if svc is None:
            self.notify("OVH IP service is not available.", severity="error")
            return

        try:
            fw = await svc.get_firewall(self._ip)
            self._firewall_enabled = bool(fw.get("enabled"))
            self._update_status_widget()
        except Exception as exc:
            logger.error("Error loading firewall state for %s: %s", self._ip, exc)
            self.notify(f"Failed to load firewall state: {describe_provider_error(exc)}", severity="error", markup=False)

        try:
            self._rules = await svc.list_firewall_rules(self._ip)
        except Exception as exc:
            logger.error("Error loading firewall rules for %s: %s", self._ip, exc)
            self.notify(f"Failed to load firewall rules: {describe_provider_error(exc)}", severity="error", markup=False)
            self._rules = []

        self._populate_rules_table()

    def refresh_after_demo_toggle(self) -> None:
        """Redraw the title and rule sources for the new demo-mode state."""
        self._render_title()
        if self._rules:
            self._populate_rules_table()

    def _render_title(self) -> None:
        # The displayed row is redacted and restored in place by the app.
        name = self._instance.get("name") or self._instance.get("id") or "Unknown"
        self.query_one("#firewall_title", Static).update(
            f"Firewall: {escape(str(name))}"
        )

    def _update_status_widget(self) -> None:
        status_widget = self.query_one("#firewall_status", Static)
        if self._firewall_enabled:
            status_widget.update("[$text-success]Firewall: Enabled[/$text-success]")
        else:
            status_widget.update("[$text-error]Firewall: Disabled[/$text-error]")

    def _populate_rules_table(self) -> None:
        table = self.query_one("#rules_table", DataTable)
        table.clear()

        if not self._rules:
            self.notify("No firewall rules configured.", severity="information")
            return

        def _s(x: str) -> str:
            if self.app.demo_mode and self.app.redaction_service:
                return self.app.redaction_service.scrub_stream(x)
            return x

        for rule in sorted(self._rules, key=lambda r: r.get("sequence", 0)):
            seq = str(rule.get("sequence", "—"))
            action = str(rule.get("action", "—"))
            protocol = str(rule.get("protocol", "—"))
            port = str(rule.get("destinationPort") or rule.get("port") or "—")
            source = str(rule.get("source") or rule.get("sourcePort") or "any")
            table.add_row(seq, action, protocol, port, _s(source))

    # ------------------------------------------------------------------
    # Toggle firewall
    # ------------------------------------------------------------------

    async def _on_toggle_firewall(self) -> None:
        new_state = not self._firewall_enabled
        action_word = "Enable" if new_state else "Disable"

        from servonaut.screens.confirm_action import ConfirmActionScreen

        confirmed = await self.app.push_screen_wait(
            ConfirmActionScreen(
                title=f"{action_word} Firewall",
                description=with_bold_values(
                    f"{action_word} the OVH firewall for {{}}.", self._display_ip,
                ),
                consequences=[
                    f"The firewall will be {'enabled' if new_state else 'disabled'}",
                    f"Traffic filtering rules will {'take effect' if new_state else 'be suspended'}",
                ],
                confirm_text="confirm",
                action_label=f"{action_word} Firewall",
                severity="warning",
            )
        )

        ovh_audit = getattr(self.app, "ovh_audit", None)
        if ovh_audit is not None:
            ovh_audit.log_action(
                action="firewall_toggle",
                target=self._ip,
                details=self._audit_details({"enabled": new_state}),
                confirmed=bool(confirmed),
            )

        if not confirmed:
            return

        self.run_worker(
            self._do_toggle_firewall(new_state),
            exclusive=False,
        )

    async def _do_toggle_firewall(self, enabled: bool) -> None:
        svc = self._ovh_service("ip")
        if svc is None:
            self.notify("OVH IP service is not available.", severity="error")
            return

        try:
            await svc.toggle_firewall(self._ip, enabled)
            self._firewall_enabled = enabled
            self._update_status_widget()
            state_str = "enabled" if enabled else "disabled"
            self.notify(f"Firewall {state_str} for {self._display_ip}.", severity="information", markup=False)
        except Exception as exc:
            logger.error("Error toggling firewall for %s: %s", self._ip, exc)
            self.notify(f"Toggle failed: {describe_provider_error(exc)}", severity="error", markup=False)

    # ------------------------------------------------------------------
    # Add rule
    # ------------------------------------------------------------------

    async def _on_save_rule(self) -> None:
        action = self.query_one("#input_action", Input).value.strip().lower()
        protocol = self.query_one("#input_protocol", Input).value.strip().lower()
        port_raw = self.query_one("#input_port", Input).value.strip()
        source = self.query_one("#input_source", Input).value.strip()
        seq_raw = self.query_one("#input_sequence", Input).value.strip()

        # Validation
        if action not in ("permit", "deny"):
            self.notify("Action must be 'permit' or 'deny'.", severity="warning")
            return
        if protocol not in ("tcp", "udp", "icmp"):
            self.notify("Protocol must be 'tcp', 'udp', or 'icmp'.", severity="warning")
            return
        if not seq_raw.isdigit() or not (0 <= int(seq_raw) <= 19):
            self.notify("Sequence must be a number between 0 and 19.", severity="warning")
            return

        sequence = int(seq_raw)

        rule: dict = {
            "action": action,
            "protocol": protocol,
            "sequence": sequence,
        }
        if port_raw:
            rule["destinationPort"] = port_raw
        if source:
            rule["source"] = source

        from servonaut.screens.confirm_action import ConfirmActionScreen

        confirmed = await self.app.push_screen_wait(
            ConfirmActionScreen(
                title="Add firewall rule",
                description=Content.assemble(
                    "Add rule ", literal(f"#{sequence}", "bold"), ": ",
                    literal(
                        f"{action.upper()} {protocol.upper()}"
                        + (f" port {port_raw}" if port_raw else "")
                        + (f" from {source}" if source else "")
                    ),
                    " on ", literal(self._display_ip, "bold"), ".",
                ),
                consequences=[
                    "The new rule will be applied to incoming traffic immediately",
                ],
                confirm_text="confirm",
                action_label="Add rule",
                severity="warning",
            )
        )

        ovh_audit = getattr(self.app, "ovh_audit", None)
        if ovh_audit is not None:
            ovh_audit.log_action(
                action="firewall_add_rule",
                target=self._ip,
                details=self._audit_details(rule),
                confirmed=bool(confirmed),
            )

        if not confirmed:
            return

        self.run_worker(
            self._do_add_rule(rule),
            exclusive=False,
        )

    async def _do_add_rule(self, rule: dict) -> None:
        svc = self._ovh_service("ip")
        if svc is None:
            self.notify("OVH IP service is not available.", severity="error")
            return

        try:
            await svc.add_firewall_rule(self._ip, rule)
            self.notify("Firewall rule added.", severity="information")
            self._hide_add_form()
            self._clear_add_form()
            await self._load_firewall()
        except Exception as exc:
            logger.error("Error adding firewall rule for %s: %s", self._ip, exc)
            self.notify(f"Add rule failed: {describe_provider_error(exc)}", severity="error", markup=False)

    # ------------------------------------------------------------------
    # Delete rule
    # ------------------------------------------------------------------

    async def _on_delete_rule(self) -> None:
        table = self.query_one("#rules_table", DataTable)
        row_index = table.cursor_row

        if row_index < 0 or row_index >= len(self._rules):
            self.notify("Please select a rule to delete.", severity="warning")
            return

        sorted_rules = sorted(self._rules, key=lambda r: r.get("sequence", 0))
        rule = sorted_rules[row_index]
        sequence = rule.get("sequence")
        if sequence is None:
            self.notify("Selected rule has no sequence number.", severity="warning")
            return

        from servonaut.screens.confirm_action import ConfirmActionScreen

        confirmed = await self.app.push_screen_wait(
            ConfirmActionScreen(
                title="Delete firewall rule",
                description=with_bold_values(
                    "Delete firewall rule {} from {}.", f"#{sequence}", self._display_ip,
                ),
                consequences=[
                    "The rule will be permanently removed",
                    "Traffic previously matched by this rule will no longer be filtered",
                ],
                confirm_text="confirm",
                action_label="Delete rule",
                severity="warning",
            )
        )

        ovh_audit = getattr(self.app, "ovh_audit", None)
        if ovh_audit is not None:
            ovh_audit.log_action(
                action="firewall_delete_rule",
                target=self._ip,
                details=self._audit_details({"sequence": sequence}),
                confirmed=bool(confirmed),
            )

        if not confirmed:
            return

        self.run_worker(
            self._do_delete_rule(int(sequence)),
            exclusive=False,
        )

    async def _do_delete_rule(self, sequence: int) -> None:
        svc = self._ovh_service("ip")
        if svc is None:
            self.notify("OVH IP service is not available.", severity="error")
            return

        try:
            await svc.delete_firewall_rule(self._ip, sequence)
            self.notify(f"Firewall rule #{sequence} deleted.", severity="information", markup=False)
            await self._load_firewall()
        except Exception as exc:
            logger.error(
                "Error deleting firewall rule #%s for %s: %s", sequence, self._ip, exc
            )
            self.notify(f"Delete rule failed: {describe_provider_error(exc)}", severity="error", markup=False)
