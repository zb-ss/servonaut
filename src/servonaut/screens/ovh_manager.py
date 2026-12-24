"""Per-provider manager screen for OVHcloud instances.

Mirrors :class:`servonaut.screens.hetzner_manager.HetznerManagerScreen`
in shape and intent, but adapts to OVH's three resource types:

* ``cloud``     — Public Cloud instances (start / stop / reboot / delete /
                  create supported)
* ``vps``       — Managed VPS (start / stop / reboot — no create / delete
                  in this UI; lifecycle is owned by OVH's billing flow)
* ``dedicated`` — bare-metal (reboot only — start/stop don't apply)

The toolbar enables actions per row based on the row's
``provider_type`` and ``state``. Routing through OVH's API surface is
done by :class:`servonaut.services.ovh_service.OVHService` which already
encodes the per-type endpoints; this screen is thin glue + UX state.

Why not a single all-providers manager? OVH's lifecycle surface is
genuinely different per resource type (no one-size endpoint), and the
``cloud`` subset is what most users churn day-to-day. A dedicated
screen keeps the per-row eligibility logic readable.

The table lists every configured OVH account; each action goes to the
account the selected row belongs to.
"""

from __future__ import annotations

import logging
from typing import List, Optional, TYPE_CHECKING, Union

from rich.text import Text
from textual.app import ComposeResult
from textual.content import Content
from textual.binding import Binding
from textual.containers import Horizontal, ScrollableContainer, Vertical
from textual.css.query import NoMatches
from textual.widgets import Button, DataTable, Footer, Static


from servonaut.i18n import tr, trc, trn
from servonaut.utils.markup import inert_text, literal, message_content
from servonaut.utils.provider_errors import describe_provider_error
from servonaut.utils.theme_text import follow_theme, themed_text
from servonaut.screens._binding_guard import check_action_passthrough
from servonaut.screens._provider_actions import (
    ActionSpec,
    ProviderActionsMixin,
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
    fetched_row,
    inventory,
    ovh_services,
    provider_accounts,
    row_ovh_services,
    row_service,
    with_account,
)
from servonaut.screens._ovh_columns import COLUMNS, HEADERS, cut, plan_columns
from servonaut.screens._table_cursor import keep_selected_row
from servonaut.screens.power_confirm import PowerActionText, confirm_and_run_power_action
from servonaut.services.accounts import AccountFleet
from servonaut.utils.instance_resolver import display_name
from servonaut.widgets.planned_table import PlannedTable, plannable_width
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen

if TYPE_CHECKING:
    from servonaut.app import ServonautApp


logger = logging.getLogger(__name__)


_RUNNING = {"running", "active"}
_STOPPED = {"stopped", "shutoff", "off"}

# Which OVH provider types support which actions. Drives toolbar
# enablement so the user never tries an action the API will reject.
_SUPPORTS_START_STOP = {"vps", "cloud"}
_SUPPORTS_REBOOT = {"vps", "cloud", "dedicated"}
_SUPPORTS_DELETE = {"cloud"}
_SUPPORTS_CREATE_HERE = "cloud"

_PRODUCT_LABELS = {
    "vps": "OVHcloud VPS",  # not-ui: product name
    "cloud": "OVHcloud Public Cloud",  # not-ui: product name
    "dedicated": tr("OVHcloud dedicated server"),
}

# The word shown in the Kind column for each provider type.
_KIND_WORD = {
    "vps": trc("server kind", "vps"),
    "cloud": trc("server kind", "cloud"),
    "dedicated": trc("server kind", "dedicated"),
}

# Power actions that interrupt a running server ask first (yes/no); starting
# a stopped one does not. Values: (verb shown to the user, consequence).
_CONFIRM_POWER = {
    "stop_instance": (
        "Stop",  # not-ui: action id for the confirm dialog
        tr(
            "The server shuts down and its services stay unavailable until it "
            "is started again."
        ),
    ),
    "reboot_instance": (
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
    "start_instance": PowerActionText(
        "Starting",  # not-ui: action id for the progress line
        tr("Start sent to {server}.", server="{server}"),
        tr("Could not start {server}", server="{server}"),
    ),
    "stop_instance": PowerActionText(
        "Stopping",  # not-ui: action id for the progress line
        tr("Stop sent to {server}.", server="{server}"),
        tr("Could not stop {server}", server="{server}"),
    ),
    "reboot_instance": PowerActionText(
        "Rebooting",  # not-ui: action id for the progress line
        tr("Reboot sent to {server}.", server="{server}"),
        tr("Could not reboot {server}", server="{server}"),
    ),
}

# Why a power action cannot run on a product type.
_UNSUPPORTED_POWER = {
    "start_instance": lambda kind: tr("start is not supported for OVH {kind}.", kind=kind),
    "stop_instance": lambda kind: tr("stop is not supported for OVH {kind}.", kind=kind),
    "reboot_instance": lambda kind: tr("reboot is not supported for OVH {kind}.", kind=kind),
}


class OVHManagerScreen(ProviderActionsMixin, DemoRowsMixin, WorkspaceScreen):
    """OVHcloud instance manager — list + lifecycle toolbar."""

    # The default would be the scroll container; arrows and row actions need the table.
    AUTO_FOCUS = "#ovh_mgr_table"
    CHAT_REFLOW = True
    # Container padding and scrollbar plus the leading table columns and the
    # first toolbar buttons beside the chat column (as the Hetzner manager).
    CHAT_MIN_CONTENT_WIDTH = 64
    # Keep the full action row only where labels, spacing and scrollbar fit.
    CONTENT_NARROW_WIDTH = 105
    # Short terminals get a compact action rail, so the title and table fit.
    VERTICAL_BREAKPOINTS = [(0, "-short"), (40, "-tall")]

    BINDINGS = [
        Binding("escape", "back", tr("Back"), show=True),
        Binding("f5", "refresh", tr("Refresh"), show=True),
        Binding("n", "new", tr("New"), show=True),
        Binding("o", "open", trc("verb", "Open"), show=True),
        Binding("s", "start", tr("Start"), show=True),
        Binding("t", "stop", tr("Stop"), show=True),
        Binding("b", "reboot", tr("Reboot"), show=True),
        Binding("d", "delete", tr("Delete"), show=True),
    ]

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

    # ------------------------------------------------------------------
    # Compose
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls(tr("OVH servers"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            inventory_panel = Vertical(
                Static("", id="ovh_mgr_status"),
                PlannedTable(
                    id="ovh_mgr_table",
                    zebra_stripes=True,
                    cursor_type="row",
                ),
                classes="provider-manager-inventory",
            )
            inventory_panel.border_title = tr("VPS, Public Cloud and dedicated inventory")
            selection = Vertical(
                Static(tr("Selected resource"), classes="provider-manager-selection-label"),
                Static(
                    tr("No server selected"), id="ovh_mgr_selection",
                    classes="provider-manager-selection-name", markup=False,
                ),
                Static(
                    tr("Choose a row to see its full ID and address."),
                    id="ovh_mgr_identity",
                    classes="provider-manager-selection-identity", markup=False,
                ),
                classes="provider-manager-selection",
            )
            actions = action_rail(
                "ovh_mgr_actions",
                inventory=(
                    ActionSpec("btn_ovh_mgr_refresh", tr("Refresh"), "f5", disabled=False),
                    ActionSpec(
                        "btn_ovh_mgr_new", tr("+ New cloud"), "n", role="primary",
                        short=tr("+ New"), disabled=False,
                    ),
                ),
                selection=selection,
                inspect=(
                    ActionSpec("btn_ovh_mgr_open", tr("Open server"), "o", short=trc("verb", "Open")),
                ),
                power=(
                    ActionSpec("btn_ovh_mgr_start", tr("Start"), "s", role="primary"),
                    ActionSpec("btn_ovh_mgr_stop", tr("Stop"), "t"),
                    ActionSpec("btn_ovh_mgr_reboot", tr("Reboot"), "b"),
                ),
                danger=(
                    ActionSpec("btn_ovh_mgr_delete", tr("Delete"), "d", role="error"),
                ),
            )
            actions.border_title = tr("Resource actions")
            rail = Vertical(actions, classes="provider-manager-rail")
            rail.border_title = tr("Resource workspace")
            yield ScrollableContainer(
                Vertical(
                    Horizontal(
                        Static(tr("OVHcloud servers"), id="ovh_mgr_header", classes="screen-title"),
                        Static(
                            tr("Inventory"), id="ovh_mgr_overview",
                            classes="provider-manager-overview", markup=False,
                        ),
                        classes="provider-manager-heading-row",
                    ),
                    Static(
                        tr(
                            "Select a VPS or Public Cloud server for power actions; "
                            "dedicated servers support Reboot. New and Delete apply "
                            "to Public Cloud only. Creating a server starts billing immediately."
                        ),
                        id="ovh_mgr_hint",
                    ),
                    classes="provider-manager-heading",
                ),
                Horizontal(
                    inventory_panel, rail, classes="provider-manager-body",
                ),
                id="ovh_mgr_container",
                classes="workspace-content provider-manager-content",
            )
        yield Footer()

    def on_mount(self) -> None:
        follow_theme(self, "#ovh_mgr_table", self._render_table)
        table = self.query_one("#ovh_mgr_table", DataTable)
        self._table_width = 0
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
        if inventory(self.app, "ovh") is None:
            self._set_status(tr(
                "[$text-error]OVHcloud is not configured. "
                "Visit Settings → OVHcloud to set up credentials.[/$text-error]"
            ))
            return
        self._loading = True
        self._set_status(tr("[dim]Loading instances…[/dim]"))
        self.run_worker(
            self._load_instances(update_fleet=update_fleet),
            exclusive=True,
            name="ovh_mgr_load",
        )

    async def _load_instances(self, *, update_fleet: bool = False) -> None:
        """Fetch every account's instances into the table.

        *update_fleet* also puts them in the server list, after this screen
        changed the fleet (an instance deleted here must leave it too).
        """
        svc = inventory(self.app, "ovh")
        try:
            instances = await svc.fetch_instances_cached(force_refresh=True)
            # Keep the fetched rows untouched; what the table draws is
            # derived from them (demo-mode fakes when demo mode is on).
            self._raw_instances = list(instances)
            self._apply_display_rows()
            self._render_table()
            n = len(instances)
            cred_error: Optional[str] = None
            if n == 0:
                # fetch_instances() swallows API errors and returns [], so an
                # empty list can't tell "no instances" from "credentials
                # revoked" — a /me check disambiguates the two.
                cred_error = await self._credential_error(svc)
                if cred_error:
                    if self.app.demo_mode and self.app.redaction_service:
                        cred_error = self.app.redaction_service.scrub_stream(
                            cred_error
                        )
                    self._set_status(literal(f"⚠ {cred_error}", "$text-error"))
                else:
                    self._set_status(tr(
                        "[dim]No OVH instances. Press [b]{key}[/b] to create a "
                        "Public Cloud instance.[/dim]",
                        key="n",
                    ))
            else:
                self._set_status(Content.assemble(
                    literal(trn("{count} instance.", "{count} instances.", count=n), "dim"),
                    self._account_errors(svc),
                ))
            # An empty answer from refused credentials is not an empty fleet.
            if update_fleet and not cred_error:
                replace_instances(self.app, "ovh", instances)
                reconcile_team_memory(self.app)
        except Exception as exc:
            logger.error("Failed to load OVH instances: %s", exc)
            self._set_status(literal(
                tr("Failed to load instances: {error}", error=self._provider_error(exc)),
                "$text-error",
            ))
        finally:
            self._loading = False

    @staticmethod
    async def _credential_error(svc) -> Optional[str]:
        """Why the listed accounts' credentials fail, or None when they work.

        With several accounts, each one is checked and named in the message.
        """
        if not isinstance(svc, AccountFleet):
            return await svc.check_credentials()
        errors = []
        for binding in svc.bindings:
            error = await binding.service.check_credentials()
            if error:
                errors.append(f"{binding.ref.label}: {error}" if svc.multi else error)
        return trc("between list items that hold commas", "; ").join(errors) or None

    def _account_errors(self, svc) -> Content:
        """Status suffix naming accounts whose instances could not be refreshed.

        Only several accounts are reported here: one failing account among
        others still lists theirs, so the table alone would not show it.
        """
        error = getattr(svc, "last_fetch_error", None)
        if not getattr(svc, "multi", False) or not isinstance(error, str) or not error:
            return Content("")
        if self.app.demo_mode and self.app.redaction_service:
            error = self.app.redaction_service.scrub_stream(error)
        return literal(f"\n⚠ {error}", "$text-warning")

    def _render_table(self) -> None:
        table = self.query_one("#ovh_mgr_table", DataTable)
        self._table_width = plannable_width(table)
        cells = [
            (
                str(idx),
                display_name(inst),
                str(inst.get("type", "")),
                self._kind_word(str(inst.get("provider_type", "—"))),
                str(inst.get("state", "")),
                str(inst.get("public_ip", "") or "—"),
                str(inst.get("region", "")),
            )
            for idx, inst in enumerate(self._instances, start=1)
        ]
        # The full ID is in the resource panel, so the table keeps state and
        # addressing whole instead of a long composite ID.
        widths = plan_columns(cells, self._table_width)
        # The next action must reach the server the user picked, not row 1.
        with keep_selected_row(table):
            table.clear(columns=True)
            for label, width in widths.items():
                table.add_column(HEADERS.get(label, label), width=width)
            for inst, row in zip(self._instances, cells):
                shown = dict(zip(COLUMNS, row))
                table.add_row(
                    *(
                        self._colorize_state(shown[label])
                        if label == "State"  # not-ui: column id
                        else Text(inert_text(cut(shown[label], width)))
                        for label, width in widths.items()
                    ),
                    key=str(inst.get("id", row[0])),
                )
        self._sync_action_buttons()
        self._update_resource_context()

    @staticmethod
    def _kind_word(kind: str) -> str:
        return _KIND_WORD.get(kind, kind)

    def _colorize_state(self, state: str) -> Text:
        s = state.lower()
        if s in _RUNNING:
            return themed_text(self.app, state, "$text-success")
        if s in _STOPPED:
            return themed_text(self.app, state, "$text-warning")
        if s in {"pending", "starting", "stopping", "rebuilding", "building"}:
            return themed_text(self.app, state, "$text-accent")
        if s == "error":
            return themed_text(self.app, state, "$text-error")
        return Text(inert_text(state))

    # ------------------------------------------------------------------
    # Selection-driven button enablement
    # ------------------------------------------------------------------

    def _update_resource_context(self) -> None:
        """Show the drawn row's identity beside its existing resource actions."""
        try:
            selection = self.query_one("#ovh_mgr_selection", Static)
            identity = self.query_one("#ovh_mgr_identity", Static)
            overview = self.query_one("#ovh_mgr_overview", Static)
        except NoMatches:
            return
        count = len(self._instances)
        accounts = {str(row.get("account") or "") for row in self._instances}
        if len(accounts) > 1:
            summary = trn(
                "{count} instance across {accounts} accounts",
                "{count} instances across {accounts} accounts",
                count=count,
                accounts=len(accounts),
            )
        else:
            summary = trn("{count} instance", "{count} instances", count=count)
        overview.update(summary)
        instance = self._selected_instance()
        if instance is None:
            selection.update(tr("No server selected"))
            identity.update(tr("Choose a row to see its full ID and address."))
            return
        selection.update(Text(self._row_label(instance), style="bold"))
        details = Text()
        for index, (label, key) in enumerate((
            (tr("State:"), "state"), (tr("ID:"), "id"), (tr("Address:"), "public_ip"),
        )):
            if index:
                details.append("\n")
            details.append(f"{label} ", style="dim")
            details.append(str(instance.get(key) or "—"))
        identity.update(details)

    def on_data_table_row_highlighted(self, event) -> None:
        self._sync_action_buttons()
        self._update_resource_context()

    def _selected_instance(self) -> Optional[dict]:
        table = self.query_one("#ovh_mgr_table", DataTable)
        row = table.cursor_row
        if row < 0 or row >= len(self._instances):
            return None
        return self._instances[row]

    def _api_id(self, inst: dict) -> str:
        """Real provider id for an API call; the row may carry a demo-mode fake."""
        shown = str(inst.get("id") or "")
        return getattr(self, "_api_ids", {}).get(shown, shown)

    @staticmethod
    def _row_label(inst: dict) -> str:
        """What to call a row's server: its name, else the id the table shows.

        The name is account-qualified when several accounts are listed.
        The fallback is the row's id, never the API id: in demo mode the row
        carries a placeholder and the real id stays off the screen.
        """
        return display_name(inst) or str(inst.get("id") or "")

    def _row_account(self, inst: dict) -> str:
        """The real account label of a drawn row (the fetched row keeps it)."""
        fetched = fetched_row(self._instances, self._raw_instances, inst)
        return str(fetched.get("account") or "")

    def _owning(self, resolve, inst: dict):
        """*resolve* the row's account (service or bundle), or None after telling why."""
        try:
            return resolve(self.app, fetched_row(self._instances, self._raw_instances, inst))
        except UnknownAccountError as exc:
            self.notify(str(exc), severity="error", markup=False)
            return None

    def _sync_action_buttons(self) -> None:
        self.sync_action_buttons()

    def unavailable_actions(self) -> dict[str, str | None]:
        """Why each action cannot run on the selected row, per product type and state.

        * cloud:     start (stopped), stop / reboot (running), delete
        * vps:       start (stopped), stop / reboot (running)
        * dedicated: reboot only
        * other:     nothing
        """
        inst = self._selected_instance()
        ptype = (inst.get("provider_type", "") if inst else "").lower()
        state = (inst.get("state", "") if inst else "").lower()
        has_row = inst is not None
        start_stop = ptype in _SUPPORTS_START_STOP
        if ptype in _SUPPORTS_REBOOT:
            reboot_reason = tr("Reboot needs a running server.")
        else:
            reboot_reason = tr("Reboot is not available for this server type.")
        return {
            "btn_ovh_mgr_open": action_unavailable(has_row, True, ""),
            "btn_ovh_mgr_start": action_unavailable(
                has_row, start_stop and state in _STOPPED,
                tr("Start needs a stopped VPS or cloud instance."),
            ),
            "btn_ovh_mgr_stop": action_unavailable(
                has_row, start_stop and state in _RUNNING,
                tr("Stop needs a running VPS or cloud instance."),
            ),
            "btn_ovh_mgr_reboot": action_unavailable(
                has_row,
                ptype in _SUPPORTS_REBOOT and (state in _RUNNING or ptype == "dedicated"),
                reboot_reason,
            ),
            "btn_ovh_mgr_delete": action_unavailable(
                has_row, ptype in _SUPPORTS_DELETE,
                tr("Only cloud instances can be deleted here."),
            ),
        }

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------

    def on_button_pressed(self, event: Button.Pressed) -> None:
        mapping = {
            "btn_ovh_mgr_refresh": self.action_refresh,
            "btn_ovh_mgr_new": self.action_new,
            "btn_ovh_mgr_open": self.action_open,
            "btn_ovh_mgr_start": self.action_start,
            "btn_ovh_mgr_stop": self.action_stop,
            "btn_ovh_mgr_reboot": self.action_reboot,
            "btn_ovh_mgr_delete": self.action_delete,
        }
        handler = mapping.get(event.button.id or "")
        if handler is not None:
            handler()

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.data_table.id != "ovh_mgr_table" or self.app.screen is not self:
            return
        event.stop()
        self.action_open()

    def action_back(self) -> None:
        self.app.pop_screen()

    def action_refresh(self) -> None:
        self._refresh()

    def action_new(self) -> None:
        # The wizard picks the account itself; it starts on the first usable
        # one, which is not the primary account when that one cannot connect.
        usable = provider_accounts(self.app, "ovh")
        account = usable[0].label if usable else None
        try:
            cloud = ovh_services(self.app, account).cloud
        except UnknownAccountError as exc:
            self.notify(str(exc), severity="error", markup=False)
            return
        if cloud is None:
            self.notify(
                tr("OVH Cloud service is not available."),
                severity="warning", markup=False,
            )
            return
        from servonaut.screens.ovh_cloud_create import OVHCloudCreateScreen
        self.app.push_screen(
            OVHCloudCreateScreen(account=account), callback=self._on_create_closed,
        )

    def _on_create_closed(self, created: Optional[bool]) -> None:
        """Reload the list once the wizard has created an instance."""
        if created:
            self._refresh(update_fleet=True)

    def action_open(self) -> None:
        if self.refuse_unavailable("btn_ovh_mgr_open"):
            return
        inst = self._selected_instance()
        if inst is None:
            return
        target = resolve_manager_instance(
            self.app, "ovh", self._instances, self._raw_instances, inst,
        )
        from servonaut.screens.server_actions import ServerActionsScreen
        self.app.push_screen(ServerActionsScreen(target))

    def action_start(self) -> None:
        if not self.refuse_unavailable("btn_ovh_mgr_start"):
            self._run_lifecycle("start_instance")

    def action_stop(self) -> None:
        if not self.refuse_unavailable("btn_ovh_mgr_stop"):
            self._run_lifecycle("stop_instance")

    def action_reboot(self) -> None:
        if not self.refuse_unavailable("btn_ovh_mgr_reboot"):
            self._run_lifecycle("reboot_instance")

    def action_delete(self) -> None:
        inst = self._selected_instance()
        if inst is None:
            return
        ptype = (inst.get("provider_type", "") or "").lower()
        if ptype not in _SUPPORTS_DELETE:
            self.notify(
                tr(
                    "Delete is not supported for OVH {kind} instances from this screen.",
                    kind=ptype,
                )
                if ptype
                else tr("Delete is not supported for OVH unknown instances from this screen."),
                severity="warning", markup=False,
            )
            return
        self.run_worker(
            self._do_delete(inst),
            exclusive=True,
            name="ovh_mgr_delete",
        )

    # ------------------------------------------------------------------
    # Workers
    # ------------------------------------------------------------------

    def _run_lifecycle(self, method: str) -> None:
        """Run power action *method* on the selected server, asking first if it interrupts."""
        inst = self._selected_instance()
        if inst is None:
            return
        ptype = (inst.get("provider_type", "") or "").lower()
        identifier = self._api_id(inst)
        if not identifier or not ptype:
            self.notify(
                tr("Selected row is missing id/provider_type to act on."),
                severity="warning", markup=False,
            )
            return

        # Pre-flight: catch the cases the underlying service would
        # reject anyway, but surface them with a clearer message here.
        if method in {"start_instance", "stop_instance"} and ptype not in _SUPPORTS_START_STOP:
            self.notify(
                _UNSUPPORTED_POWER[method](ptype),
                severity="warning", markup=False,
            )
            return
        if method == "reboot_instance" and ptype not in _SUPPORTS_REBOOT:
            self.notify(
                _UNSUPPORTED_POWER[method](ptype),
                severity="warning", markup=False,
            )
            return
        svc = self._owning(row_service, inst)
        if svc is None:
            return
        account = self._row_account(inst)
        label = self._row_label(inst)

        self.run_worker(
            confirm_and_run_power_action(
                self.app,
                prompt=_CONFIRM_POWER.get(method),
                server_name=label,
                provider=_PRODUCT_LABELS.get(ptype, "OVHcloud"),
                in_progress_verb=_POWER_TEXT[method].in_progress,
                set_status=self._set_status,
                run=lambda: self._do_lifecycle(
                    svc, method, identifier, ptype, label, account=account,
                ),
                # Declined stops and reboots are recorded like declined
                # deletes, so the audit log shows every answered question.
                on_declined=lambda: self._audit_action(
                    method, identifier, ptype, success=False, confirmed=False,
                    account=account,
                ),
            ),
            exclusive=False,
            name=f"ovh_mgr_{method}",
        )

    async def _do_lifecycle(
        self, svc, method: str, identifier: str, ptype: str, label: str,
        *, account: str = "",
    ) -> None:
        """Send *method* for *identifier* (the API id); the notices say *label*.

        *label* is the name the row shows, so demo mode never shows the real one.
        """
        text = _POWER_TEXT[method]
        try:
            await getattr(svc, method)(identifier, ptype)
        except Exception as exc:
            logger.error(
                "OVH %s failed for %s (%s): %s",
                method, identifier, ptype, exc,
            )
            message = text.failed_message(label, self._provider_error(exc))
            self._set_status(literal(message, "$text-error"))
            self.notify(message, severity="error", markup=False)
            return

        self._audit_action(method, identifier, ptype, success=True, account=account)
        self.notify(text.done_message(label), severity="information", markup=False)
        await self._load_instances()

    async def _do_delete(self, inst: dict) -> None:
        ptype = (inst.get("provider_type", "") or "").lower()
        composite_id = self._api_id(inst)
        # Cloud composite id is "<project_id>/<inst_id>" — split for the
        # OVHCloudService call which takes them separately.
        project_id, _, inst_id = composite_id.partition("/")
        project_label = tr("Hidden") if self.app.demo_mode else project_id
        label = self._row_label(inst)
        if not project_id or not inst_id:
            self.notify(
                tr("Cannot parse OVH cloud id {identifier}.", identifier=repr(self._display_id(composite_id))),
                severity="error", markup=False,
            )
            return
        services = self._owning(row_ovh_services, inst)
        if services is None:
            return
        account = self._row_account(inst)

        from servonaut.screens.confirm_action import ConfirmActionScreen
        confirmed = await self.app.push_screen_wait(
            ConfirmActionScreen(
                title=tr("Delete OVH Public Cloud instance"),
                description=message_content(
                    tr(
                        "Delete [bold]{server}[/bold] ([bold]{type}[/bold]) in project [bold]{project}[/bold]?",
                        server="${server}",
                        type="${type}",
                        project="${project}",
                    ),
                    server=label,
                    type=inst.get('type', ''),
                    project=project_label,
                ),
                consequences=[
                    tr("All data on the instance will be permanently destroyed"),
                    tr(
                        "Any attached IPs may be released and re-billed if not "
                        "previously reserved"
                    ),
                    tr("Billing for this instance stops immediately"),
                ],
                confirm_text="delete",
                action_label=tr("Delete instance"),
                severity="danger",
            )
        )
        self._audit_action("cloud_delete", composite_id, ptype,
                           success=False, confirmed=bool(confirmed), account=account)
        if not confirmed:
            return

        self._set_status(literal(tr("Deleting {server}…", server=label), "dim"))
        cloud_svc = services.cloud
        if cloud_svc is None:
            self.notify(
                tr("OVH Cloud service is not available."),
                severity="error", markup=False,
            )
            return
        try:
            await cloud_svc.delete_instance(project_id, inst_id)
        except Exception as exc:
            logger.error("OVH delete failed for %s: %s", composite_id, exc)
            self._audit_action("cloud_delete", composite_id, ptype,
                               success=False, confirmed=True,
                               error=str(exc)[:200], account=account)
            self._set_status(literal(
                tr("Delete failed: {error}", error=self._provider_error(exc)), "$text-error",
            ))
            self.notify(
                tr("Delete failed: {error}", error=self._provider_error(exc)),
                severity="error", markup=False,
            )
            return

        self._audit_action("cloud_delete", composite_id, ptype,
                           success=True, confirmed=True, account=account)
        self.notify(
            tr("OVH instance {server} deleted.", server=label), severity="information", markup=False,
        )
        await self._load_instances(update_fleet=True)

    # ------------------------------------------------------------------
    # Audit
    # ------------------------------------------------------------------

    def _audit_action(
        self,
        action: str,
        target: str,
        provider_type: str,
        *,
        success: bool,
        confirmed: bool = True,
        error: str = "",
        account: str = "",
    ) -> None:
        """Forward to the app's :class:`OVHAuditLogger` if present.

        Mirrors the pattern :class:`OVHCloudCreateScreen` already uses
        for ``cloud_create`` so the OVH audit trail captures the full
        lifecycle (create → start/stop/reboot/delete) in one log file.
        *account* (the row's real account label) is recorded when OVH has
        several accounts.
        """
        ovh_audit = getattr(self.app, "ovh_audit", None)
        if ovh_audit is None:
            return
        details = {
            "provider_type": provider_type,
            "success": success,
        }
        if error:
            details["error"] = error
        try:
            ovh_audit.log_action(
                action=action,
                target=target,
                details=with_account(self.app, "ovh", account, details),
                confirmed=confirmed,
            )
        except Exception as exc:  # pragma: no cover - defensive
            logger.error("Failed to write OVH audit row: %s", exc)

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _display_id(self, value: str) -> str:
        if not self.app.demo_mode:
            return value
        redactor = self.app.redaction_service
        return redactor.redact_instance_id(value) if redactor else tr("Hidden")

    def _provider_error(self, error: Exception) -> str:
        if self.app.demo_mode:
            return tr("Provider request failed. See logs for details.")
        return self._short_err(error)

    def _set_status(self, text: Union[str, Content]) -> None:
        # Provider errors quote real ids and names: demo mode shows stand-ins.
        text = display_text(self.app, text)
        try:
            self.query_one("#ovh_mgr_status", Static).update(text)
        except Exception:  # pragma: no cover - defensive
            pass

    @staticmethod
    def _short_err(exc: Exception) -> str:
        msg = describe_provider_error(exc)
        return msg if len(msg) <= 200 else msg[:197] + "…"
