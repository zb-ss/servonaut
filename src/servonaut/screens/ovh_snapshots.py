"""OVH snapshot and backup management screen."""

from __future__ import annotations

import logging
from typing import List

from textual.app import ComposeResult
from textual.content import Content
from textual.binding import Binding
from textual.containers import Horizontal, ScrollableContainer, Vertical
from textual.css.query import NoMatches
from textual.widgets import Button, DataTable, Footer, Static

from servonaut.utils.provider_errors import describe_provider_error
from servonaut.screens._busy_work import BusyWork
from servonaut.utils.markup import cell, literal, with_bold_values
from servonaut.screens._demo_resolve import connection_instance, real_instance_id
from servonaut.screens._provider_accounts import ServerAccountMixin, ServerAuditMixin
from servonaut.widgets.busy_indicator import BusyIndicator
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.widgets.action_button import action_label
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen
from servonaut.widgets.redrawn_table import RedrawnTable

logger = logging.getLogger(__name__)


class OVHSnapshotsScreen(ButtonKeysMixin, ServerAuditMixin, ServerAccountMixin, WorkspaceScreen):
    """Screen for managing snapshots of a specific OVH instance.

    Supports VPS snapshots, VPS automated backups, and Public Cloud snapshots
    depending on the instance's provider_type.
    """

    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 64
    CONTENT_NARROW_WIDTH = 96

    BINDINGS = [
        Binding("escape", "back", "Back", show=True),
        Binding("r", "press_button('btn_restore')", "Restore", show=True),
        Binding("d", "press_button('btn_delete')", "Delete", show=True),
    ]

    def __init__(self, instance: dict) -> None:
        """Initialize the snapshots screen.

        Args:
            instance: Instance dictionary from the instance list.
        """
        super().__init__()
        self._read_loading = BusyWork(self, "#read_loading")
        self._instance = instance
        self._provider_type: str = instance.get("provider_type", "vps")
        self._snapshots: List[dict] = []

    # ------------------------------------------------------------------
    # Compose
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        """Compose the snapshots management UI."""
        instance_name = self._instance.get("name") or self._instance.get("id", "Unknown")
        is_vps = self._provider_type == "vps"

        yield SafeHeader()
        yield WorkspaceControls("Snapshots")
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            with ScrollableContainer(
                id="snapshots_container",
                classes="workspace-content resource-workspace-content provider-lifecycle-workspace",
            ):
                yield BusyIndicator(id="read_loading", classes="read-loading")
                with Vertical(classes="provider-lifecycle-heading"):
                    yield Static(
                        literal(f"Snapshots: {instance_name}"),
                        id="snapshots_title",
                        classes="screen-title",
                    )
                    yield Static(
                        "OVH recovery points: select a snapshot to restore or delete it.",
                        classes="resource-context",
                    )
                with Horizontal(classes="provider-lifecycle-body"):
                    with Vertical(classes="resource-panel provider-lifecycle-inventory"):
                        yield Static("Snapshots", classes="resource-section-title")
                        yield RedrawnTable(id="snapshots_table")
                        yield Static(
                            "No snapshots found. Use Create snapshot to add a recovery point.",
                            id="snapshot_empty_state",
                        )
                    with Vertical(classes="provider-lifecycle-operations"):
                        yield Static(
                            "Selected recovery point", classes="provider-lifecycle-section-title",
                        )
                        yield Static(
                            "Select a snapshot to review its identity.",
                            id="snapshot_selected_context",
                            classes="provider-lifecycle-selection", markup=False,
                        )
                        yield Horizontal(
                            Button(
                                "Create snapshot",
                                variant="primary",
                                id="btn_create",
                            ),
                            Button(
                                action_label("Restore selected", "r"),
                                variant="error",
                                id="btn_restore",
                            ),
                            Button(
                                action_label("Delete selected", "d"),
                                variant="error",
                                id="btn_delete",
                            ),
                            Button("Back", variant="default", id="btn_back"),
                            id="snapshots_actions",
                        )
                        if is_vps:
                            with Vertical(classes="resource-panel provider-lifecycle-backup"):
                                yield Static(
                                    "[bold]Automated backups[/bold]",
                                    id="backup_section_title",
                                )
                                yield Static(
                                    "[dim]Loading backup status...[/dim]",
                                    id="backup_status",
                                )
                                yield Button(
                                    "Configure backup",
                                    variant="default",
                                    id="btn_configure_backup",
                                )
        yield Footer()

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def on_mount(self) -> None:
        """Set up table columns and load snapshots."""
        table = self.query_one("#snapshots_table", DataTable)
        table.add_columns("Name / ID", "Date", "Description / status")
        table.cursor_type = "row"

        if self._provider_type == "vps":
            self.run_worker(self._load_vps_snapshots(), exclusive=True)
            self.run_worker(self._load_vps_backup_status(), exclusive=False)
        elif self._provider_type == "cloud":
            self.run_worker(self._load_cloud_snapshots(), exclusive=True)
        else:
            self.notify(
                f"Snapshots are not supported for provider_type: {self._provider_type!r}",
                severity="warning",
            )

    # ------------------------------------------------------------------
    # Event handlers
    # ------------------------------------------------------------------

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Handle button presses.

        Each ``_on_*`` handler that calls ``push_screen_wait`` (create,
        restore, delete) needs a worker context in Textual 8.x — wrap
        them via ``run_worker`` rather than awaiting directly.
        ``_on_configure_backup`` doesn't push modals so awaiting it
        from a synchronous-looking handler still works, but using
        ``run_worker`` keeps the dispatcher uniform.
        """
        button_id = event.button.id or ""
        worker_targets = {
            "btn_create": (self._on_create_snapshot, "ovh_snap_create"),
            "btn_restore": (self._on_restore_snapshot, "ovh_snap_restore"),
            "btn_delete": (self._on_delete_snapshot, "ovh_snap_delete"),
            "btn_configure_backup": (
                self._on_configure_backup, "ovh_snap_backup",
            ),
        }
        if button_id == "btn_back":
            self.action_back()
        elif button_id in worker_targets:
            handler, name = worker_targets[button_id]
            self.run_worker(handler(), exclusive=True, name=name)

    def action_back(self) -> None:
        """Navigate back."""
        self.app.pop_screen()

    # ------------------------------------------------------------------
    # Data loading workers
    # ------------------------------------------------------------------

    async def _load_vps_snapshots(self) -> None:
        """Fetch VPS snapshots and populate the table."""
        svc = self._ovh_service("snapshot")
        if svc is None:
            self.notify("OVH snapshot service is not available.", severity="error")
            return

        vps_name = real_instance_id(self.app, self._instance.get("id", ""))
        if not vps_name:
            self.notify("No VPS ID found in instance data.", severity="error")
            return

        try:
            self._set_empty_inventory(False)
            with self._read_loading.running("Loading snapshots…"):
                self._snapshots = await svc.list_vps_snapshots(vps_name)
        except Exception as e:
            logger.error("Error loading VPS snapshots: %s", e)
            self.notify(f"Failed to load snapshots: {self._display_error(e)}", severity="error", markup=False)
            return

        self._populate_table()

    async def _load_cloud_snapshots(self) -> None:
        """Fetch Public Cloud snapshots and populate the table."""
        svc = self._ovh_service("snapshot")
        if svc is None:
            self.notify("OVH snapshot service is not available.", severity="error")
            return

        # Cloud instance IDs are encoded as "{project_id}/{instance_id}"
        raw_id: str = real_instance_id(self.app, self._instance.get("id", ""))
        if "/" not in raw_id:
            self.notify(
                "Cloud instance ID must be 'project_id/instance_id'.",
                severity="error",
            )
            return

        project_id, _ = raw_id.split("/", 1)
        try:
            self._set_empty_inventory(False)
            with self._read_loading.running("Loading snapshots…"):
                self._snapshots = await svc.list_cloud_snapshots(project_id)
        except Exception as e:
            logger.error("Error loading cloud snapshots: %s", e)
            self.notify(f"Failed to load snapshots: {self._display_error(e)}", severity="error", markup=False)
            return

        self._populate_table()

    async def _load_vps_backup_status(self) -> None:
        """Fetch and display VPS automated backup options."""
        svc = self._ovh_service("snapshot")
        if svc is None:
            return

        vps_name = real_instance_id(self.app, self._instance.get("id", ""))
        if not vps_name:
            return

        try:
            backup_status_widget = self.query_one("#backup_status", Static)
        except Exception:
            return  # widget may not exist for non-VPS instances

        try:
            options = await svc.get_vps_backup_options(vps_name)
        except Exception as e:
            logger.error("Error fetching backup options: %s", e)
            backup_status_widget.update(
                literal(f"Error loading backup status: {self._display_error(e)}", "$text-error")
            )
            return

        if not options:
            backup_status_widget.update("[dim]No automated backup configured.[/dim]")
            return

        state = options.get("state") or options.get("status") or "unknown"
        schedule = options.get("schedule") or options.get("cron") or ""
        if schedule:
            backup_status_widget.update(Content.assemble(
                ("Enabled", "$text-success"), " — Schedule: ", literal(str(schedule), "bold"),
                " — State: ", literal(str(state)),
            ))
        else:
            backup_status_widget.update(Content.assemble("State: ", literal(str(state))))

    def _populate_table(self) -> None:
        """Populate the DataTable with the current snapshot list."""
        table = self.query_one("#snapshots_table", DataTable)
        table.clear()
        self._set_empty_inventory(not self._snapshots)
        self._update_selected_context()

        if not self._snapshots:
            self.notify("No snapshots found.", severity="information")
            return

        for snap in self._snapshots:
            created_at = (
                snap.get("creationDate")
                or snap.get("createdAt")
                or snap.get("restore_point")
                or "—"
            )
            description = (
                snap.get("description")
                or snap.get("status")
                or snap.get("state")
                or "—"
            )
            if self.app.demo_mode and self.app.redaction_service:
                if snap.get("description"):
                    description = self.app.redaction_service.redact_name(str(description))
                else:
                    description = self.app.redaction_service.scrub_stream(str(description))
            table.add_row(cell(self._display_snapshot_name(snap)), cell(created_at), cell(description))
        self._update_selected_context()

    def _set_empty_inventory(self, is_empty: bool) -> None:
        """Switch between loaded empty guidance and the mounted catalog."""
        try:
            container = self.query_one("#snapshots_container")
        except NoMatches:
            return
        container.set_class(is_empty, "-snapshots-empty")

    def _update_selected_context(self) -> None:
        """Show the selected recovery identity without shortening its value."""
        try:
            context = self.query_one("#snapshot_selected_context", Static)
        except NoMatches:
            return
        table = self.query_one("#snapshots_table", DataTable)
        row = table.cursor_row
        if table.row_count == 0 or not 0 <= row < len(self._snapshots):
            context.update("Select a snapshot to review its identity.")
            return
        snapshot = self._snapshots[row]
        name = self._display_snapshot_name(snapshot)
        identifier = self._display_snapshot_name({"id": snapshot.get("id")})
        context.update(literal(
            name if identifier == name or identifier == "—" else f"{name}\n{identifier}"
        ))

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.data_table.id == "snapshots_table":
            self._update_selected_context()

    def _display_snapshot_name(self, snapshot: dict) -> str:
        """Share one display alias across the table and confirmation prompts."""
        value = str(snapshot.get("name") or snapshot.get("id") or "—")
        if value != "—" and self.app.demo_mode and self.app.redaction_service:
            redactor = self.app.redaction_service
            if not snapshot.get("name"):
                alias = redactor.redact_instance_id(value)
                if alias != value:
                    return alias
            return redactor.redact_name(value)
        return value

    def _display_error(self, error: Exception) -> str:
        """Keep arbitrary provider identifiers in logs while demonstrating errors."""
        if self.app.demo_mode:
            return "Provider request failed. See logs for details."
        return describe_provider_error(error)

    # ------------------------------------------------------------------
    # Create snapshot
    # ------------------------------------------------------------------

    async def _on_create_snapshot(self) -> None:
        """Prompt for description and create a snapshot."""
        svc = self._ovh_service("snapshot")
        if svc is None:
            self.notify("OVH snapshot service is not available.", severity="error")
            return

        # The row may carry demo-mode fakes; the snapshot is taken of, and
        # named after, the real instance.
        real = connection_instance(self.app, self._instance)
        instance_name = real.get("name") or real.get("id", "")

        if self._provider_type == "vps":
            vps_name = real.get("id", "")
            if not vps_name:
                self.notify("No VPS ID found.", severity="error")
                return
            self.run_worker(
                self._do_create_vps_snapshot(svc, vps_name),
                exclusive=False,
            )

        elif self._provider_type == "cloud":
            raw_id: str = real.get("id", "")
            if "/" not in raw_id:
                self.notify("Invalid cloud instance ID.", severity="error")
                return
            project_id, instance_id = raw_id.split("/", 1)
            snapshot_name = f"{instance_name}-snapshot"
            shown_name = f"{self._instance.get('name') or self._instance.get('id', '')}-snapshot"
            self.run_worker(
                self._do_create_cloud_snapshot(
                    svc, project_id, instance_id, snapshot_name, shown_name,
                ),
                exclusive=False,
            )
        else:
            self.notify("Snapshot creation not supported for this provider type.", severity="warning")

    async def _do_create_vps_snapshot(self, svc, vps_name: str) -> None:
        """Worker: create a VPS snapshot."""
        try:
            await svc.create_vps_snapshot(vps_name, description="")
            self.notify("Snapshot creation has been queued.", severity="information")
            await self._load_vps_snapshots()
        except Exception as e:
            logger.error("VPS snapshot creation failed: %s", e)
            self.notify(f"Snapshot creation failed: {self._display_error(e)}", severity="error", markup=False)

    async def _do_create_cloud_snapshot(
        self,
        svc,
        project_id: str,
        instance_id: str,
        snapshot_name: str,
        shown_name: str = "",
    ) -> None:
        """Worker: create a Public Cloud snapshot.

        ``shown_name`` is the name as the screen displays it (a demo-mode
        stand-in when demo mode is on); the provider gets ``snapshot_name``.
        """
        try:
            await svc.create_cloud_snapshot(project_id, instance_id, snapshot_name)
            self.notify(
                f"Cloud snapshot '{shown_name or snapshot_name}' creation has been queued.",
                severity="information",
                markup=False,
            )
            await self._load_cloud_snapshots()
        except Exception as e:
            logger.error("Cloud snapshot creation failed: %s", e)
            self.notify(f"Snapshot creation failed: {self._display_error(e)}", severity="error", markup=False)

    # ------------------------------------------------------------------
    # Restore snapshot
    # ------------------------------------------------------------------

    async def _on_restore_snapshot(self) -> None:
        """Confirm and restore the selected snapshot."""
        table = self.query_one("#snapshots_table", DataTable)
        row_index = table.cursor_row

        if row_index < 0 or row_index >= len(self._snapshots):
            self.notify("Please select a snapshot to restore.", severity="warning")
            return

        snap = self._snapshots[row_index]
        snap_name = self._display_snapshot_name(snap)
        instance_name = self._instance.get("name") or self._instance.get("id", "")

        from servonaut.screens.confirm_action import ConfirmActionScreen

        confirmed = await self.app.push_screen_wait(
            ConfirmActionScreen(
                title="Restore snapshot",
                description=with_bold_values(
                    "Restore {} from snapshot {}.", instance_name, snap_name,
                ),
                consequences=[
                    "The instance will be reverted to the snapshot state",
                    "All changes made after the snapshot was taken will be lost",
                ],
                confirm_text=instance_name,
                action_label="Restore now",
                severity="danger",
            )
        )

        ovh_audit = getattr(self.app, "ovh_audit", None)
        if ovh_audit is not None:
            ovh_audit.log_action(
                action="snapshot_restore",
                target=real_instance_id(self.app, self._instance.get("id", "")),
                details=self._audit_details({
                    "snapshot_id": snap.get("id", ""),
                    "snapshot_name": snap.get("name") or snap.get("id") or "snapshot",
                }),
                confirmed=bool(confirmed),
            )

        if not confirmed:
            return

        svc = self._ovh_service("snapshot")
        if svc is None:
            self.notify("OVH snapshot service is not available.", severity="error")
            return

        if self._provider_type == "vps":
            snapshot_id = str(snap.get("id", ""))
            self.run_worker(
                self._do_restore_vps_snapshot(svc, snapshot_id),
                exclusive=False,
            )
        else:
            self.notify("Snapshot restore not supported for this provider type.", severity="warning")

    async def _do_restore_vps_snapshot(self, svc, snapshot_id: str) -> None:
        """Worker: restore a VPS snapshot."""
        vps_name = real_instance_id(self.app, self._instance.get("id", ""))
        try:
            await svc.restore_vps_snapshot(vps_name, snapshot_id)
            self.notify("Snapshot restore has been queued.", severity="information")
        except Exception as e:
            logger.error("VPS snapshot restore failed: %s", e)
            self.notify(f"Snapshot restore failed: {self._display_error(e)}", severity="error", markup=False)

    # ------------------------------------------------------------------
    # Delete snapshot
    # ------------------------------------------------------------------

    async def _on_delete_snapshot(self) -> None:
        """Confirm and delete the selected snapshot."""
        table = self.query_one("#snapshots_table", DataTable)
        row_index = table.cursor_row

        if row_index < 0 or row_index >= len(self._snapshots):
            self.notify("Please select a snapshot to delete.", severity="warning")
            return

        snap = self._snapshots[row_index]
        snap_name = self._display_snapshot_name(snap)

        from servonaut.screens.confirm_action import ConfirmActionScreen

        confirmed = await self.app.push_screen_wait(
            ConfirmActionScreen(
                title="Delete snapshot",
                description=with_bold_values("Delete snapshot {}.", snap_name),
                consequences=[
                    "The snapshot will be permanently deleted",
                    "This cannot be undone",
                ],
                confirm_text=str(snap_name),
                action_label="Delete snapshot",
                severity="warning",
            )
        )

        ovh_audit = getattr(self.app, "ovh_audit", None)
        if ovh_audit is not None:
            ovh_audit.log_action(
                action="snapshot_delete",
                target=real_instance_id(self.app, self._instance.get("id", "")),
                details=self._audit_details({
                    "snapshot_id": snap.get("id", ""),
                    "snapshot_name": snap.get("name") or snap.get("id") or "snapshot",
                }),
                confirmed=bool(confirmed),
            )

        if not confirmed:
            return

        svc = self._ovh_service("snapshot")
        if svc is None:
            self.notify("OVH snapshot service is not available.", severity="error")
            return

        if self._provider_type == "vps":
            self.run_worker(self._do_delete_vps_snapshot(svc), exclusive=False)
        elif self._provider_type == "cloud":
            raw_id: str = real_instance_id(self.app, self._instance.get("id", ""))
            project_id = raw_id.split("/", 1)[0] if "/" in raw_id else ""
            snapshot_id = str(snap.get("id", ""))
            self.run_worker(
                self._do_delete_cloud_snapshot(svc, project_id, snapshot_id),
                exclusive=False,
            )
        else:
            self.notify("Snapshot deletion not supported for this provider type.", severity="warning")

    async def _do_delete_vps_snapshot(self, svc) -> None:
        """Worker: delete the VPS snapshot."""
        vps_name = real_instance_id(self.app, self._instance.get("id", ""))
        try:
            await svc.delete_vps_snapshot(vps_name)
            self.notify("Snapshot deleted successfully.", severity="information")
            await self._load_vps_snapshots()
        except Exception as e:
            logger.error("VPS snapshot deletion failed: %s", e)
            self.notify(f"Snapshot deletion failed: {self._display_error(e)}", severity="error", markup=False)

    async def _do_delete_cloud_snapshot(self, svc, project_id: str, snapshot_id: str) -> None:
        """Worker: delete a Public Cloud snapshot."""
        try:
            await svc.delete_cloud_snapshot(project_id, snapshot_id)
            self.notify("Cloud snapshot deleted successfully.", severity="information")
            await self._load_cloud_snapshots()
        except Exception as e:
            logger.error("Cloud snapshot deletion failed: %s", e)
            self.notify(f"Cloud snapshot deletion failed: {self._display_error(e)}", severity="error", markup=False)

    # ------------------------------------------------------------------
    # Configure backup (VPS only)
    # ------------------------------------------------------------------

    async def _on_configure_backup(self) -> None:
        """Prompt and configure automated backup schedule (VPS only)."""
        svc = self._ovh_service("snapshot")
        if svc is None:
            self.notify("OVH snapshot service is not available.", severity="error")
            return

        vps_name = real_instance_id(self.app, self._instance.get("id", ""))
        if not vps_name:
            self.notify("No VPS ID found.", severity="error")
            return

        # Use a default daily schedule as a starting point
        default_schedule = "0 3 * * *"
        self.run_worker(
            self._do_configure_backup(svc, vps_name, default_schedule),
            exclusive=False,
        )

    async def _do_configure_backup(self, svc, vps_name: str, schedule: str) -> None:
        """Worker: configure VPS automated backup."""
        try:
            await svc.configure_vps_backup(vps_name, schedule)
            self.notify(
                f"Automated backup configured with schedule: {schedule}",
                severity="information",
            )
            await self._load_vps_backup_status()
        except Exception as e:
            logger.error("VPS backup configuration failed: %s", e)
            self.notify(f"Backup configuration failed: {self._display_error(e)}", severity="error", markup=False)
