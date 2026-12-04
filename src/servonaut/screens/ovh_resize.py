"""OVH VPS resize screen — select an upgrade model and trigger the resize."""

from __future__ import annotations

import logging
from typing import List

from rich.markup import escape
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, ScrollableContainer, Vertical
from textual.widgets import Button, DataTable, Footer, Static

from servonaut.utils.provider_errors import describe_provider_error
from servonaut.screens._busy_work import BusyWork
from servonaut.utils.markup import with_bold_values
from servonaut.screens._demo_resolve import real_instance_id
from servonaut.screens._provider_accounts import ServerAccountMixin, ServerAuditMixin
from servonaut.widgets.busy_indicator import BusyIndicator
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.widgets.action_button import action_label
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen
from servonaut.widgets.redrawn_table import RedrawnTable

logger = logging.getLogger(__name__)


class OVHResizeScreen(ButtonKeysMixin, ServerAuditMixin, ServerAccountMixin, WorkspaceScreen):
    """Screen for upgrading/resizing a VPS to a larger plan.

    Fetches available upgrade models from OVHcloud, shows them in a DataTable,
    and confirms the operation via ConfirmActionScreen before calling
    OVHVPSService.upgrade().
    """

    DEFAULT_CSS = """
    OVHResizeScreen .workspace-content > BusyIndicator.read-loading {
        dock: top;
        height: 1;
    }
    """

    BINDINGS = [
        Binding("escape", "back", "Back", show=True),
        Binding("u", "press_button('btn_upgrade')", "Upgrade", show=True),
    ]

    AUTO_FOCUS = "#resize_container"
    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 52
    CONTENT_NARROW_WIDTH = 84

    def __init__(self, instance: dict) -> None:
        """Initialize the resize screen.

        Args:
            instance: Instance dictionary from the instance list.
        """
        super().__init__()
        self._read_loading = BusyWork(self, "#read_loading")
        self._instance = instance
        self._models: List[dict] = []

    def compose(self) -> ComposeResult:
        """Compose the resize UI."""
        name = self._instance.get('name') or self._instance.get('id', 'VPS')
        yield SafeHeader()
        yield WorkspaceControls("Resize")
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            yield ScrollableContainer(
                BusyIndicator(id="read_loading", classes="read-loading"),
                Vertical(
                    Static(
                        f"[bold $text-accent]Resize VPS: {escape(str(name))}[/bold $text-accent]",
                        id="resize_title",
                    ),
                    Static(
                        "Choose an upgrade plan for this VPS. "
                        "Downgrades are not supported by OVHcloud.",
                        id="resize_description",
                    ),
                    classes="provider-lifecycle-heading",
                ),
                Horizontal(
                    Container(
                        Static("[bold]Available upgrade plans[/bold]", classes="provider_catalog_heading"),
                        RedrawnTable(id="models_table"),
                        classes="provider_maintenance_catalog",
                    ),
                    Vertical(
                        Static(
                            "[bold]Current instance[/bold]\n" + "\n".join(
                                f"[dim]{label}:[/dim] {escape(str(self._instance[key]))}"
                                for key, label in (("id", "ID"), ("type", "Plan"), ("ram_gb", "RAM (GB)"), ("region", "Region"), ("account", "Account"))
                                if self._instance.get(key)
                            ),
                            id="resize_context", classes="provider_instance_context",
                        ),
                        Static(
                            "[dim]Select a plan and click Upgrade[/dim]",
                            id="resize_hint",
                        ),
                        Horizontal(
                            Button(
                                action_label("Upgrade selected", "u"),
                                variant="warning",
                                id="btn_upgrade",
                            ),
                            Button("Back", variant="default", id="btn_back"),
                            id="resize_actions",
                        ),
                        classes="provider-lifecycle-operations",
                    ),
                    classes="provider-lifecycle-body",
                ),
                id="resize_container",
                classes="workspace-content provider-lifecycle-workspace",
            )
        yield Footer()

    def on_mount(self) -> None:
        """Set up the DataTable and start loading upgrade models."""
        table = self.query_one("#models_table", DataTable)
        table.add_columns("Model", "vCPUs", "RAM", "Disk", "Price")
        table.cursor_type = "row"
        self.run_worker(self._load_models(), exclusive=True)

    async def _load_models(self) -> None:
        """Fetch available upgrade models and populate the DataTable."""
        vps_name = real_instance_id(self.app, self._instance.get('id', ''))
        if not vps_name:
            self.notify("No VPS ID found in instance data.", severity="error")
            return

        ovh_vps_service = self._ovh_service("vps")
        if ovh_vps_service is None:
            self.notify("OVH VPS service is not available.", severity="error")
            return

        try:
            with self._read_loading.running('Loading upgrade plans…'):
                self._models = await ovh_vps_service.list_upgrade_models(vps_name)
        except Exception as e:
            logger.error("Error loading VPS upgrade models: %s", e)
            self.notify(f"Failed to load upgrade models: {describe_provider_error(e)}", severity="error", markup=False)
            return

        table = self.query_one("#models_table", DataTable)
        table.clear()
        if not self._models:
            self.notify("No upgrade plans available for this VPS.", severity="warning")
            return

        for model in self._models:
            table.add_row(
                str(model.get('name', '')),
                str(model.get('vcpus', '-')),
                str(model.get('ram', '-')),
                str(model.get('disk', '-')),
                str(model.get('price', '-')),
            )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Handle button presses.

        ``_on_upgrade`` calls ``push_screen_wait`` for the confirm
        modal, which Textual 8.x requires inside a worker context —
        spawning a worker rather than awaiting directly here.
        """
        if event.button.id == "btn_back":
            self.action_back()
        elif event.button.id == "btn_upgrade":
            self.run_worker(
                self._on_upgrade(),
                exclusive=True,
                name="ovh_resize_upgrade",
            )

    async def _on_upgrade(self) -> None:
        """Confirm and execute the upgrade operation."""
        table = self.query_one("#models_table", DataTable)
        row_key = table.cursor_row

        if row_key < 0 or row_key >= len(self._models):
            self.notify("Please select a plan from the list.", severity="warning")
            return

        model = self._models[row_key]
        model_name = model.get('name', 'Unknown')
        shown_id = self._instance.get('id', '')
        # The row may carry demo-mode fakes: show them, act on the real VPS.
        vps_name = real_instance_id(self.app, shown_id)
        instance_name = self._instance.get('name') or shown_id

        from servonaut.screens.confirm_action import ConfirmActionScreen

        confirmed = await self.app.push_screen_wait(
            ConfirmActionScreen(
                title="Resize VPS",
                description=with_bold_values(
                    "Upgrade {} to plan {}.", instance_name, model_name,
                ),
                consequences=[
                    "The VPS will be temporarily unavailable during the resize",
                    "Billing will change to the new plan immediately",
                    "Downgrades are not possible after this operation",
                ],
                confirm_text=instance_name,
                action_label="Upgrade now",
                severity="warning",
            )
        )

        ovh_audit = getattr(self.app, 'ovh_audit', None)
        if ovh_audit is not None:
            from servonaut.services.ovh_audit import OVHAuditLogger
            ovh_audit.log_action(
                action="vps_upgrade",
                target=vps_name,
                details=self._audit_details({"model": model_name}),
                confirmed=bool(confirmed),
            )

        if not confirmed:
            return

        ovh_vps_service = self._ovh_service("vps")
        if ovh_vps_service is None:
            self.notify("OVH VPS service is not available.", severity="error")
            return

        try:
            await ovh_vps_service.upgrade(vps_name, model_name)
            self.notify(
                f"Upgrade of {instance_name} to {model_name} has been queued.",
                severity="information",
                markup=False,
            )
        except Exception as e:
            logger.error("VPS upgrade failed: %s", e)
            self.notify(f"Upgrade failed: {describe_provider_error(e)}", severity="error", markup=False)

    def action_back(self) -> None:
        """Navigate back."""
        self.app.pop_screen()
