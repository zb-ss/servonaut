"""Per-provider manager screen for Hetzner Cloud servers.

Mirrors :class:`servonaut.screens.snapshot_manager.SnapshotManagerScreen`
in shape — table + action toolbar + keyboard bindings — but scoped to
Hetzner instances and their lifecycle actions:

* Refresh
* New (opens :class:`HetznerCreateScreen`)
* Power on (boot a stopped server)
* Shutdown (graceful ACPI halt)
* Power off (hard cut)
* Reboot
* Delete (with typed-confirm modal)

Design intent: ``InstanceListScreen`` stays the unified "search and
SSH" surface across every provider. This screen is the per-provider
admin home — the place an operator goes to manage Hetzner inventory.
The two screens share no state; this one re-fetches every Hetzner
project through the provider inventory so it always reflects fresh
truth even when the unified table's cache is stale. Each lifecycle
action goes to the project the server belongs to.
"""

from __future__ import annotations

import logging
from typing import Callable, List, Optional, TYPE_CHECKING, Union

from rich.text import Text
from textual.app import ComposeResult
from textual.content import Content
from textual.binding import Binding
from textual.containers import Horizontal, ScrollableContainer, Vertical
from textual.css.query import NoMatches
from textual.widgets import Button, DataTable, Footer, Static

from servonaut.i18n import tr, trc, trn
from servonaut.utils.markup import inert_text, literal, message_content
from servonaut.utils.theme_text import follow_theme, themed_text
from servonaut.screens._hetzner_columns import COLUMNS, plan_columns
from servonaut.screens._binding_guard import check_action_passthrough
from servonaut.screens._cloud_columns import fill_inventory
from servonaut.screens._provider_actions import (
    ActionSpec,
    ProviderActionsMixin,
    action_buttons,
    action_rail,
    action_unavailable,
    resolve_manager_instance,
)
from servonaut.screens._demo_resolve import (
    DemoRowsMixin,
    display_text,
    reconcile_team_memory,
    replace_instances,
)
from servonaut.screens._provider_accounts import (
    UnknownAccountError,
    account_ref,
    fetched_row,
    hetzner_token_problem,
    inventory,
    registry_for,
    row_service,
)
from servonaut.screens.power_confirm import PowerActionText, confirm_and_run_power_action
from servonaut.utils.instance_resolver import display_name
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen
from servonaut.widgets.planned_table import PlannedTable, plannable_width

if TYPE_CHECKING:
    from servonaut.app import ServonautApp


logger = logging.getLogger(__name__)


# ----------------------------------------------------------------------
# State -> action eligibility
#
# Hetzner statuses we map to:
# * running        — power_off / shutdown / reboot allowed
# * stopped (off)  — power_on allowed
# * pending        — none allowed (transient state)
# * unknown/error  — none allowed
# ----------------------------------------------------------------------

_RUNNING = {"running"}
_STOPPED = {"stopped", "off"}

# Power actions that interrupt a running server ask first (yes/no); starting
# a stopped server does not. Values: (verb shown to the user, consequence).
_CONFIRM_POWER = {
    "shutdown": (
        "Shut down",  # not-ui: action id for the confirm dialog
        tr(
            "The operating system shuts down and the server's services stop "
            "until it is started again."
        ),
    ),
    "power_off": (
        "Power off",  # not-ui: action id for the confirm dialog
        tr(
            "Power is cut at once, like pulling the plug: the operating system "
            "gets no chance to shut down and unsaved data can be lost."
        ),
    ),
    "reboot": (
        "Reboot",  # not-ui: action id for the confirm dialog
        tr(
            "The server restarts and its services are unavailable until it is "
            "back up."
        ),
    ),
}

# What each power action tells the user, naming the server as its row does.
# The server name is filled in later, so ``{server}`` stays in the message.
_POWER_TEXT = {
    "power_on": PowerActionText(
        "Starting",  # not-ui: action id for the progress line
        tr("Start sent to {server}.", server="{server}"),
        tr("Could not start {server}", server="{server}"),
    ),
    "shutdown": PowerActionText(
        "Shutting down",  # not-ui: action id for the progress line
        tr("Shutdown sent to {server}.", server="{server}"),
        tr("Could not shut down {server}", server="{server}"),
    ),
    "power_off": PowerActionText(
        "Powering off",  # not-ui: action id for the progress line
        tr("Power off sent to {server}.", server="{server}"),
        tr("Could not power off {server}", server="{server}"),
    ),
    "reboot": PowerActionText(
        "Rebooting",  # not-ui: action id for the progress line
        tr("Reboot sent to {server}.", server="{server}"),
        tr("Could not reboot {server}", server="{server}"),
    ),
}

# Command palette titles, keyed by the workspace button.
_COMMAND_TITLES = {
    "btn_hetzner_mgr_images": tr("Open Hetzner Images"),
    "btn_hetzner_mgr_networks": tr("Open Hetzner Networks"),
    "btn_hetzner_mgr_placement": tr("Open Hetzner Placement groups"),
    "btn_hetzner_mgr_volumes": tr("Open Hetzner Volumes"),
    "btn_hetzner_mgr_load_balancers": tr("Open Hetzner Load balancers"),
    "btn_hetzner_mgr_firewalls": tr("Open Hetzner Firewalls"),
    "btn_hetzner_mgr_floating_ips": tr("Open Hetzner Floating IPs"),
    "btn_hetzner_mgr_dns": tr("Open Hetzner DNS"),
    "btn_hetzner_mgr_boxes": tr("Open Hetzner Storage Boxes"),
    "btn_hetzner_mgr_disposable_cleanup": tr("Open Hetzner Disposable cleanup"),
}


class HetznerManagerScreen(ProviderActionsMixin, DemoRowsMixin, WorkspaceScreen):
    """Hetzner Cloud server manager — list + lifecycle toolbar."""

    AUTO_FOCUS = ""
    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 64
    CONTENT_NARROW_WIDTH = 117
    # The labelled rail needs room for inventory actions to wrap above the
    # power and danger groups on taller terminals.
    VERTICAL_BREAKPOINTS = [(0, "-short"), (48, "-tall")]

    BINDINGS = [
        Binding("escape", "back", tr("Back"), show=True),
        Binding("f5", "refresh", tr("Refresh"), show=True),
        Binding("n", "new", tr("New"), show=True),
        Binding("i", "images", tr("Images"), show=False),
        Binding("u", "disposable_cleanup", tr("Disposable cleanup"), show=False),
        Binding("w", "networks", tr("Networks"), show=False),
        Binding("g", "placement_groups", tr("Placement groups"), show=False),
        Binding("v", "volumes", tr("Volumes"), show=False),
        Binding("l", "load_balancers", tr("Load balancers"), show=False),
        Binding("f", "firewalls", tr("Firewalls"), show=False),
        Binding("z", "dns", tr("DNS"), show=False),
        Binding("x", "storage_boxes", tr("Storage Boxes"), show=False),
        Binding("o", "open", trc("verb", "Open"), show=True),
        Binding("s", "power_on", tr("Start"), show=True),
        Binding("t", "shutdown", tr("Shutdown"), show=True),
        Binding("b", "reboot", tr("Reboot"), show=True),
        Binding("p", "power_off", tr("Power off"), show=True),
        Binding("d", "delete", tr("Delete"), show=True),
    ]

    _WORKSPACES = (
        (ActionSpec("btn_hetzner_mgr_images", tr("Images"), "i", disabled=False), "action_images"),
        (ActionSpec("btn_hetzner_mgr_networks", tr("Networks"), "w", disabled=False,
                    tooltip=tr("Open private networks for the selected server's project.")), "action_networks"),
        (ActionSpec("btn_hetzner_mgr_placement", tr("Placement groups"), "g",
                    short=trc("short button label", "Placement"), disabled=False),
         "action_placement_groups"),
        (ActionSpec("btn_hetzner_mgr_volumes", tr("Volumes"), "v", disabled=False), "action_volumes"),
        (ActionSpec("btn_hetzner_mgr_load_balancers", tr("Load balancers"), "l",
                    short=trc("short button label", "Balancers"), disabled=False),
         "action_load_balancers"),
        (ActionSpec("btn_hetzner_mgr_firewalls", tr("Firewalls"), "f", disabled=False), "action_firewalls"),
        (ActionSpec("btn_hetzner_mgr_floating_ips", tr("Floating IPs"),
                    short=trc("short button label", "IPs"), disabled=False), "action_floating_ips"),
        (ActionSpec("btn_hetzner_mgr_dns", tr("DNS"), "z", disabled=False), "action_dns"),
        (ActionSpec("btn_hetzner_mgr_boxes", tr("Storage Boxes"), "x",
                    short=trc("short button label", "Boxes"), disabled=False),
         "action_storage_boxes"),
        (ActionSpec("btn_hetzner_mgr_disposable_cleanup", tr("Disposable cleanup"), "u",
                    short=trc("short button label", "Cleanup"), disabled=False),
         "action_disposable_cleanup"),
    )

    @property
    def app(self) -> "ServonautApp":  # type: ignore[override]
        return super().app  # type: ignore[return-value]

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        if self.navigation_focused:
            return super().check_action(action, parameters)
        return check_action_passthrough(self, action, parameters)

    def __init__(self) -> None:
        super().__init__()
        self._raw_instances: List[dict] = []
        self._instances: List[dict] = []
        self._api_ids: dict = {}
        self._loading: bool = False
        # The columns the table has room for; none until it is first drawn.
        self._shown_columns: tuple[str, ...] = ()

    # ------------------------------------------------------------------
    # Compose
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls(tr("Hetzner servers"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            inventory_panel = Vertical(
                Static("", id="hetzner_mgr_status"),
                PlannedTable(
                    id="hetzner_mgr_table",
                    zebra_stripes=True,
                    cursor_type="row",
                ),
                classes="provider-manager-inventory",
            )
            inventory_panel.border_title = tr("Cloud inventory")
            selection = Vertical(
                Static(tr("Selected resource"), classes="provider-manager-selection-label"),
                Static(
                    tr("No server selected"), id="hetzner_mgr_selection",
                    classes="provider-manager-selection-name", markup=False,
                ),
                Static(
                    tr("Choose a row to see its full ID and address."),
                    id="hetzner_mgr_identity",
                    classes="provider-manager-selection-identity", markup=False,
                ),
                classes="provider-manager-selection",
            )
            actions = action_rail(
                "hetzner_mgr_actions",
                inventory=(
                    ActionSpec("btn_hetzner_mgr_refresh", tr("Refresh"), "f5", disabled=False),
                    ActionSpec("btn_hetzner_mgr_new", tr("+ New"), "n", role="primary", disabled=False),
                ),
                selection=selection,
                inspect=(
                    ActionSpec("btn_hetzner_mgr_open", tr("Open server"), "o", short=trc("verb", "Open")),
                ),
                power=(
                    ActionSpec("btn_hetzner_mgr_power_on", tr("Start"), "s", role="primary"),
                    ActionSpec("btn_hetzner_mgr_shutdown", tr("Shutdown"), "t"),
                    ActionSpec("btn_hetzner_mgr_reboot", tr("Reboot"), "b"),
                    ActionSpec(
                        "btn_hetzner_mgr_power_off", tr("Power off"), "p", role="warning",
                        tooltip=tr("Hard power cut (like pulling the plug)."),
                    ),
                ),
                danger=(
                    ActionSpec("btn_hetzner_mgr_delete", tr("Delete"), "d", role="error"),
                ),
            )
            actions.border_title = tr("Resource actions")
            rail = Vertical(actions, classes="provider-manager-rail")
            rail.border_title = tr("Resource workspace")
            yield ScrollableContainer(
                Vertical(
                    Horizontal(
                        Static(tr("Hetzner Cloud servers"), id="hetzner_mgr_header", classes="screen-title"),
                        Static(
                            tr("Inventory"), id="hetzner_mgr_overview",
                            classes="provider-manager-overview", markup=False,
                        ),
                        classes="provider-manager-heading-row",
                    ),
                    Static(
                        tr(
                            "Select a server to manage its power. Start requires a "
                            "stopped server; Shutdown, Power off and Reboot require "
                            "a running one."
                        ),
                        id="hetzner_mgr_hint",
                    ),
                    classes="provider-manager-heading",
                ),
                action_buttons(
                    [spec for spec, _ in self._WORKSPACES],
                    id="hetzner_mgr_workspaces", classes="provider-manager-buttons",
                ),
                Horizontal(
                    inventory_panel, rail, classes="provider-manager-body",
                ),
                id="hetzner_mgr_container",
                classes="workspace-content provider-manager-content",
            )
        yield Footer()

    def on_mount(self) -> None:
        follow_theme(self, "#hetzner_mgr_table", self._render_table)
        table = self.query_one("#hetzner_mgr_table", DataTable)
        # Keep keyboard navigation on the inventory without scrolling past the workspace buttons.
        self.set_focus(table, scroll_visible=False)
        # The columns follow the room the table itself has.
        table.set_plan_handler(self._render_table)
        self.sync_compact_actions()
        self._refresh()

    # ------------------------------------------------------------------
    # Loading
    # ------------------------------------------------------------------

    def _refresh(self, *, update_fleet: bool = False) -> None:
        if self._loading:
            return
        if inventory(self.app, "hetzner") is None:
            problem = hetzner_token_problem(self.app)
            self._set_status(literal(problem, "$text-error") if problem else tr(
                "[$text-error]Hetzner Cloud is not configured. "
                "Visit Settings → Hetzner to set up a token.[/$text-error]"
            ))
            return
        self._loading = True
        self._set_status(tr("[dim]Loading servers…[/dim]"))
        self.run_worker(
            self._load_instances(update_fleet=update_fleet),
            exclusive=True,
            name="hetzner_mgr_load",
        )

    async def _load_instances(self, *, update_fleet: bool = False) -> None:
        """Fetch every account's servers into the table.

        *update_fleet* also puts them in the server list, after this screen
        changed the fleet (a server deleted here must leave it too).
        """
        # Every project at once: the table lists all of them.
        svc = inventory(self.app, "hetzner")
        try:
            instances = await svc.fetch_instances_cached(force_refresh=True)
            # Keep the fetched rows untouched; what the table draws is
            # derived from them (demo-mode fakes when demo mode is on).
            self._raw_instances = list(instances)
            if update_fleet:
                replace_instances(self.app, "hetzner", instances)
                reconcile_team_memory(self.app)
            self._apply_display_rows()
            self._render_table()
            n = len(instances)
            if n == 0:
                self._set_status(tr(
                    "[dim]No servers in this project. Press [b]{key}[/b] to "
                    "create one.[/dim]",
                    key="n",
                ))
            else:
                self._set_status(Content.assemble(
                    literal(trn("{count} server.", "{count} servers.", count=n), "dim"),
                    self._project_errors(svc),
                ))
        except Exception as exc:
            logger.error("Failed to load Hetzner servers: %s", exc)
            err_msg = self._short_err(exc)
            if self.app.demo_mode and self.app.redaction_service:
                err_msg = self.app.redaction_service.scrub_stream(err_msg)
            self._set_status(literal(tr("Failed to load servers: {error}", error=err_msg), "$text-error"))
        finally:
            self._loading = False

    def _render_table(self) -> None:
        table = self.query_one("#hetzner_mgr_table", DataTable)
        rows = [
            (
                str(idx),
                display_name(inst),
                str(inst.get("id", "")),
                str(inst.get("type", "")),
                str(inst.get("state", "")),
                str(inst.get("public_ip", "") or "—"),
                str(inst.get("region", "")),
                self._created(inst),
            )
            for idx, inst in enumerate(self._instances, start=1)
        ]
        widths = plan_columns(rows, plannable_width(table))
        self._shown_columns = tuple(widths)
        fill_inventory(table, COLUMNS, widths, rows, self._instances, self._colorize_state)
        self._sync_action_buttons()
        self._update_resource_context()

    @staticmethod
    def _created(inst: dict) -> str:
        """When the server was created, to the second."""
        return str(inst.get("created_at", "") or "—")[:19]

    def _colorize_state(self, state: str) -> Text:
        s = state.lower()
        if s in _RUNNING:
            return themed_text(self.app, state, "$text-success")
        if s in _STOPPED:
            return themed_text(self.app, state, "$text-warning")
        if s in {"pending", "starting", "stopping", "rebuilding"}:
            return themed_text(self.app, state, "$text-accent")
        if s == "deleting":
            return themed_text(self.app, state, "dim")
        if s == "error":
            return themed_text(self.app, state, "$text-error")
        return Text(inert_text(state))

    # ------------------------------------------------------------------
    # Selection-driven button enablement
    # ------------------------------------------------------------------

    def _update_resource_context(self) -> None:
        """Show the drawn row's identity beside its existing resource actions."""
        try:
            selection = self.query_one("#hetzner_mgr_selection", Static)
            identity = self.query_one("#hetzner_mgr_identity", Static)
            overview = self.query_one("#hetzner_mgr_overview", Static)
        except NoMatches:
            return
        count = len(self._instances)
        accounts = {str(row.get("account") or "") for row in self._instances}
        if len(accounts) > 1:
            summary = trn(
                "{count} server across {projects} projects",
                "{count} servers across {projects} projects",
                count=count,
                projects=len(accounts),
            )
        else:
            summary = trn("{count} server", "{count} servers", count=count)
        overview.update(summary)
        instance = self._selected_instance()
        if instance is None:
            selection.update(tr("No server selected"))
            identity.update(tr("Choose a row to see its full ID and address."))
            return
        selection.update(Text(self._row_label(instance), style="bold"))
        fields = [
            (label, str(instance.get(key) or "—"))
            for label, key in ((tr("State:"), "state"), (tr("ID:"), "id"), (tr("Address:"), "public_ip"))
        ]
        # What the table has no room for is read here instead.
        if self._shown_columns:
            if "Region" not in self._shown_columns:  # not-ui: column id
                fields.append((tr("Region:"), str(instance.get("region") or "—")))
            if "Created" not in self._shown_columns:  # not-ui: column id
                fields.append((tr("Created:"), self._created(instance)))
        details = Text()
        for index, (label, value) in enumerate(fields):
            if index:
                details.append("\n")
            details.append(f"{label} ", style="dim")
            details.append(value)
        identity.update(details)

    def on_data_table_row_highlighted(self, event) -> None:
        self._sync_action_buttons()
        self._update_resource_context()

    def _selected_instance(self) -> Optional[dict]:
        table = self.query_one("#hetzner_mgr_table", DataTable)
        row = table.cursor_row
        if row < 0 or row >= len(self._instances):
            return None
        return self._instances[row]

    def _api_id(self, inst: dict) -> str:
        """Real provider id for an API call; the row may carry a demo-mode fake."""
        shown = str(inst.get("id") or "")
        return getattr(self, "_api_ids", {}).get(shown, shown)

    def _owning_service(self, inst: dict):
        """The service of the project *inst* belongs to, or None after telling why."""
        try:
            return row_service(
                self.app, fetched_row(self._instances, self._raw_instances, inst),
            )
        except UnknownAccountError as exc:
            self.notify(str(exc), severity="error", markup=False)
            return None

    @staticmethod
    def _row_label(inst: dict) -> str:
        """What to call a row's server: its name, else the id the table shows.

        The name is project-qualified when several projects are listed.
        The fallback is the row's id, never the API id: in demo mode the row
        carries a placeholder and the real id stays off the screen.
        """
        return display_name(inst) or str(inst.get("id") or "")

    def _project_errors(self, svc) -> Content:
        """Status suffix naming projects whose servers could not be refreshed.

        Only several projects are reported here: one failing project among
        others still lists theirs, so the table alone would not show it.
        """
        error = getattr(svc, "last_fetch_error", None)
        if not getattr(svc, "multi", False) or not isinstance(error, str) or not error:
            return Content("")
        if self.app.demo_mode and self.app.redaction_service:
            error = self.app.redaction_service.scrub_stream(error)
        return literal(f"\n⚠ {error}", "$text-warning")

    def _sync_action_buttons(self) -> None:
        self.sync_action_buttons()

    def unavailable_actions(self) -> dict[str, str | None]:
        """Why each action cannot run on the selected row, from its Hetzner status.

        * ``running`` -> shutdown / power off / reboot
        * ``stopped`` / ``off`` -> power on
        * anything else (transient) -> only delete; a server being created or
          deleted may reject it, and the audit row records the failure.
        """
        inst = self._selected_instance()
        state = (inst.get("state", "") if inst else "").lower()
        has_row = inst is not None
        running = state in _RUNNING
        return {
            "btn_hetzner_mgr_open": action_unavailable(has_row, True, ""),
            "btn_hetzner_mgr_power_on": action_unavailable(has_row, state in _STOPPED, tr("Start needs a stopped server.")),
            "btn_hetzner_mgr_shutdown": action_unavailable(has_row, running, tr("Shutdown needs a running server.")),
            "btn_hetzner_mgr_power_off": action_unavailable(
                has_row, running, tr("Power off needs a running server."),
            ),
            "btn_hetzner_mgr_reboot": action_unavailable(has_row, running, tr("Reboot needs a running server.")),
            "btn_hetzner_mgr_delete": action_unavailable(has_row, True, ""),
        }

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------

    def project_workspace_commands(self):
        from textual.app import SystemCommand

        for spec, handler in self._WORKSPACES:
            yield SystemCommand(
                _COMMAND_TITLES[spec.button_id],
                tr("Use the selected server's project"),
                getattr(self, handler),
            )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        mapping = {
            "btn_hetzner_mgr_refresh": self.action_refresh,
            "btn_hetzner_mgr_new": self.action_new,
            **{spec.button_id: getattr(self, handler) for spec, handler in self._WORKSPACES},
            "btn_hetzner_mgr_open": self.action_open,
            "btn_hetzner_mgr_power_on": self.action_power_on,
            "btn_hetzner_mgr_shutdown": self.action_shutdown,
            "btn_hetzner_mgr_power_off": self.action_power_off,
            "btn_hetzner_mgr_reboot": self.action_reboot,
            "btn_hetzner_mgr_delete": self.action_delete,
        }
        handler = mapping.get(event.button.id or "")
        if handler is not None:
            handler()

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.data_table.id != "hetzner_mgr_table" or self.app.screen is not self:
            return
        event.stop()
        self.action_open()

    def action_back(self) -> None:
        self.app.pop_screen()

    def action_refresh(self) -> None:
        self._refresh()

    def _push_project_workspace(
        self, screen: Callable[[Optional[str]], WorkspaceScreen], *,
        callback: Optional[Callable[[Optional[bool]], None]] = None,
    ) -> None:
        selected = self._selected_instance()
        account = fetched_row(self._instances, self._raw_instances, selected).get("account") if selected else None
        try:
            ref = account_ref(self.app, "hetzner", account) if account else None
        except UnknownAccountError:
            ref = None
        if account and ref is None:
            self.notify(tr("Selected Hetzner project is unavailable."), severity="warning", markup=False)
            return
        self.app.push_screen(screen(ref.label if ref is not None else None), callback=callback)

    def action_images(self) -> None:
        from servonaut.screens.hetzner_images import HetznerImagesScreen

        self._push_project_workspace(HetznerImagesScreen, callback=self._on_create_closed)

    def action_disposable_cleanup(self) -> None:
        from servonaut.screens.hetzner_disposable_cleanup import HetznerDisposableCleanupScreen

        selected = self._selected_instance()
        account = None
        if selected is not None:
            account = fetched_row(self._instances, self._raw_instances, selected).get("account")
            if account and registry_for(self.app, "hetzner") is None:
                self.notify(tr("Selected Hetzner project is unavailable."), severity="warning", markup=False)
                return
            if self._owning_service(selected) is None:
                return
        self.app.push_screen(HetznerDisposableCleanupScreen(account), callback=self._on_create_closed)


    def action_dns(self) -> None:
        from servonaut.screens.hetzner_dns import HetznerDNSScreen

        self._push_project_workspace(HetznerDNSScreen)


    def action_storage_boxes(self) -> None:
        from servonaut.screens.hetzner_storage_boxes import HetznerStorageBoxesScreen

        self._push_project_workspace(HetznerStorageBoxesScreen)


    def action_networks(self) -> None:
        from servonaut.screens.hetzner_networks import HetznerNetworksScreen

        self._push_project_workspace(lambda account: HetznerNetworksScreen(account, from_manager=True))

    def action_volumes(self) -> None:
        from servonaut.screens.hetzner_volumes import HetznerVolumesScreen

        selected = self._selected_instance()
        account = fetched_row(self._instances, self._raw_instances, selected).get("account") if selected else None
        registry = registry_for(self.app, "hetzner")
        if account and (registry is None or not any(ref.key == account.lower() for ref in registry.accounts("hetzner"))):
            self.notify(tr("The selected server's Hetzner project is unavailable."), severity="warning", markup=False)
            return
        if selected is not None and self._owning_service(selected) is None:
            return
        self.app.push_screen(HetznerVolumesScreen(account=account))

    def action_load_balancers(self) -> None:
        from servonaut.screens.hetzner_load_balancers import HetznerLoadBalancersScreen

        selected = self._selected_instance()
        account = None
        if selected is not None:
            account = fetched_row(self._instances, self._raw_instances, selected).get("account")
            if account and registry_for(self.app, "hetzner") is None:
                self.notify(tr("Selected Hetzner project is unavailable."), severity="warning", markup=False)
                return
            if self._owning_service(selected) is None:
                return
        self.app.push_screen(HetznerLoadBalancersScreen(account=account))

    def action_firewalls(self) -> None:
        from servonaut.screens.hetzner_firewalls import HetznerFirewallsScreen

        selected = self._selected_instance()
        account = ""
        if selected is not None:
            account = str(fetched_row(self._instances, self._raw_instances, selected).get("account") or "")
            if account and registry_for(self.app, "hetzner") is None:
                self.notify(tr("Selected Hetzner project is unavailable."), severity="warning", markup=False)
                return
            if self._owning_service(selected) is None:
                return
        self.app.push_screen(HetznerFirewallsScreen(account))

    def action_floating_ips(self) -> None:
        from servonaut.screens.hetzner_floating_ips import HetznerFloatingIPsScreen

        self._push_project_workspace(lambda account: HetznerFloatingIPsScreen(account or ""))

    def action_new(self) -> None:
        if inventory(self.app, "hetzner") is None:
            self.notify(
                hetzner_token_problem(self.app) or tr("Hetzner is not configured. Visit Settings → Hetzner."),
                severity="warning", markup=False,
            )
            return
        from servonaut.screens.hetzner_create import HetznerCreateScreen
        self.app.push_screen(HetznerCreateScreen(), callback=self._on_create_closed)

    def _on_create_closed(self, created: Optional[bool]) -> None:
        """Reload the list once the wizard has created a server."""
        if created:
            self._refresh(update_fleet=True)

    def action_placement_groups(self) -> None:
        from servonaut.screens.hetzner_placement_groups import HetznerPlacementGroupsScreen

        selected = self._selected_instance()
        account = fetched_row(self._instances, self._raw_instances, selected).get("account") if selected else None
        registry = registry_for(self.app, "hetzner")
        if account and (registry is None or not any(ref.key == account.lower() for ref in registry.accounts("hetzner"))):
            self.notify(tr("The selected server's Hetzner project is unavailable."), severity="warning", markup=False)
            return
        if selected is not None and self._owning_service(selected) is None:
            return
        self.app.push_screen(HetznerPlacementGroupsScreen(account=account))

    def action_open(self) -> None:
        if self.refuse_unavailable("btn_hetzner_mgr_open"):
            return
        inst = self._selected_instance()
        if inst is None:
            return
        target = resolve_manager_instance(
            self.app, "hetzner", self._instances, self._raw_instances, inst,
        )
        from servonaut.screens.server_actions import ServerActionsScreen
        self.app.push_screen(ServerActionsScreen(target))

    def action_power_on(self) -> None:
        if not self.refuse_unavailable("btn_hetzner_mgr_power_on"):
            self._run_lifecycle("power_on")

    def action_shutdown(self) -> None:
        if not self.refuse_unavailable("btn_hetzner_mgr_shutdown"):
            self._run_lifecycle("shutdown")

    def action_power_off(self) -> None:
        if not self.refuse_unavailable("btn_hetzner_mgr_power_off"):
            self._run_lifecycle("power_off")

    def action_reboot(self) -> None:
        if not self.refuse_unavailable("btn_hetzner_mgr_reboot"):
            self._run_lifecycle("reboot")

    def action_delete(self) -> None:
        inst = self._selected_instance()
        if inst is None:
            return
        self.run_worker(
            self._do_delete(inst),
            exclusive=True,
            name="hetzner_mgr_delete",
        )

    # ------------------------------------------------------------------
    # Workers
    # ------------------------------------------------------------------

    def _run_lifecycle(self, method: str) -> None:
        """Run power action *method* on the selected server, asking first if it interrupts."""
        inst = self._selected_instance()
        if inst is None:
            return
        identifier = self._api_id(inst) or str(inst.get("name") or "")
        if not identifier:
            self.notify(
                tr("Selected row has no id/name to act on."),
                severity="warning", markup=False,
            )
            return
        svc = self._owning_service(inst)
        if svc is None:
            return
        label = self._row_label(inst)
        self.run_worker(
            confirm_and_run_power_action(
                self.app,
                prompt=_CONFIRM_POWER.get(method),
                server_name=label,
                provider="Hetzner Cloud",  # not-ui: product name
                in_progress_verb=_POWER_TEXT[method].in_progress,
                set_status=self._set_status,
                run=lambda: self._do_lifecycle(svc, method, identifier, label),
            ),
            exclusive=False,
            name=f"hetzner_mgr_{method}",
        )

    async def _do_lifecycle(
        self, svc, method: str, identifier: str, label: str,
    ) -> None:
        """Send *method* for *identifier* (the API id); the notices say *label*.

        *label* is the name the row shows, so demo mode never shows the real one.
        """
        text = _POWER_TEXT[method]
        try:
            await getattr(svc, method)(identifier)
        except Exception as exc:
            logger.error(
                "Hetzner %s failed for %s: %s", method, identifier, exc,
            )
            err_msg = self._short_err(exc)
            if self.app.demo_mode and self.app.redaction_service:
                err_msg = self.app.redaction_service.scrub_stream(err_msg)
            message = text.failed_message(label, err_msg)
            self._set_status(literal(message, "$text-error"))
            self.notify(message, severity="error", markup=False)
            return
        self.notify(text.done_message(label), severity="information", markup=False)
        # Re-fetch so the table reflects the new state (running/stopped).
        await self._load_instances()

    async def _do_delete(self, inst: dict) -> None:
        identifier = self._api_id(inst) or str(inst.get("name") or "")
        label = self._row_label(inst)
        svc = self._owning_service(inst)
        if svc is None:
            return
        from servonaut.screens.confirm_action import ConfirmActionScreen
        confirmed = await self.app.push_screen_wait(
            ConfirmActionScreen(
                title=tr("Delete Hetzner server"),
                description=message_content(
                    tr(
                        "Delete [bold]{server}[/bold] ([bold]{type}[/bold]) in [bold]{region}[/bold]?",
                        server="${server}",
                        type="${type}",
                        region="${region}",
                    ),
                    server=label,
                    type=inst.get('type', ''),
                    region=inst.get('region', ''),
                ),
                consequences=[
                    tr("All data on the server will be permanently destroyed"),
                    tr("Any associated public IPs will be released"),
                    tr("Billing for this server stops immediately"),
                ],
                confirm_text="delete",
                action_label=tr("Delete server"),
                severity="danger",
            )
        )
        if not confirmed:
            return

        self._set_status(literal(tr("Deleting {server}…", server=label), "dim"))
        try:
            await svc.delete_server(identifier)
        except Exception as exc:
            logger.error(
                "Hetzner delete failed for %s: %s", identifier, exc,
            )
            err_msg = self._short_err(exc)
            if self.app.demo_mode and self.app.redaction_service:
                err_msg = self.app.redaction_service.scrub_stream(err_msg)
            self._set_status(
                literal(tr("Delete failed: {error}", error=err_msg), "$text-error")
            )
            self.notify(
                tr("Delete failed: {error}", error=err_msg),
                severity="error", markup=False,
            )
            return
        self.notify(tr("Server {server} deleted.", server=label), severity="information", markup=False)
        await self._load_instances(update_fleet=True)

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _set_status(self, text: Union[str, Content]) -> None:
        # Provider errors quote real ids and names: demo mode shows stand-ins.
        text = display_text(self.app, text)
        try:
            self.query_one("#hetzner_mgr_status", Static).update(text)
        except Exception:  # pragma: no cover - defensive
            pass

    @staticmethod
    def _short_err(exc: Exception) -> str:
        msg = str(exc)
        return msg if len(msg) <= 200 else msg[:197] + "…"
