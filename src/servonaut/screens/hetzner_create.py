"""Wizard screen for creating a new Hetzner Cloud server.

Mirrors :class:`servonaut.screens.ovh_cloud_create.OVHCloudCreateScreen`
in shape — the two providers share the same conceptual flow (name,
type/flavor, image, location, SSH key, confirm, create) — but adapts
each step to Hetzner's API and config defaults.

Notable differences from the OVH wizard:

* Server-type rows show monthly EUR price (Hetzner bills in EUR
  globally; the API exposes per-location pricing that is identical
  within a region group).
* Architecture mismatch is enforced client-side at create time:
  Hetzner ARM server types only boot ARM images. Hard-rejecting the
  combination here matches what the API would do, but earlier and
  with a clearer message.
* The SSH-key table is single-select with a "use default" hint;
  leaving it unselected delegates to the chosen project's
  ``default_hetzner_ssh_key`` and the service-side no-keys footgun
  guard.

With several Hetzner projects configured, a project picker comes first:
server types, images, locations and SSH keys are read from the chosen
project, and the server is created there.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from pathlib import Path
from traceback import extract_tb
from typing import List, Optional, TYPE_CHECKING
from weakref import WeakKeyDictionary

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, ScrollableContainer, Vertical
from textual.content import Content
from textual.coordinate import Coordinate
from textual.widgets import Button, Checkbox, DataTable, Footer, Input, Label, Select, Static

from servonaut.i18n import tr
from servonaut.screens._busy_work import BusyWork
from servonaut.utils.markup import cell, literal, message_content
from servonaut.screens._binding_guard import check_action_passthrough
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.screens._close_when_shown import CloseWhenShownMixin
from servonaut.screens._demo_resolve import display_fingerprint, display_key_id, replace_instances
from servonaut.screens._hetzner_image_write import (
    ImageWrite,
    check_image_write,
    confirm_image_write,
    image_writes,
    redact_resource,
    redact_write_result,
    scrub_image_error,
)
from servonaut.screens._hetzner_recovery_acknowledgement import acknowledge_cloud_receipt
from servonaut.screens._hetzner_placement_display import PlacementConfirmation, placement_display
from servonaut.screens._provider_accounts import (
    UnknownAccountError,
    account_service,
    account_settings,
    inventory,
    provider_accounts,
    registry_for,
    show_account_labels,
    shown_label,
)
from servonaut.widgets.account_picker import AccountPicker
from servonaut.widgets.action_button import action_label
from servonaut.widgets.busy_indicator import BusyIndicator
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.tick_boxes import TickBox
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen
from servonaut.widgets.redrawn_table import RedrawnTable

if TYPE_CHECKING:
    from textual.app import App
    from servonaut.app import ServonautApp
    from servonaut.services.hetzner_service import HetznerService

logger = logging.getLogger(__name__)


@dataclass
class _PlacementCreateReceipt:
    service: HetznerService
    account: str
    name: str
    group_id: int
    server_id: int | str | None
    action_id: int | None
    status: str
    observation: str = ""
    observed_server_id: int | None = None
    marker: str | None = None
    observed_name: str | None = None


@dataclass
class _PlacementCreateSession:
    submitting: set[tuple[str, str]] = field(default_factory=set)
    receipts: dict[tuple[str, str], _PlacementCreateReceipt] = field(default_factory=dict)


_PLACEMENT_CREATES: WeakKeyDictionary[App, _PlacementCreateSession] = WeakKeyDictionary()
_PLACEMENT_ACKNOWLEDGED = tr("Provider outcome unknown. Local hold acknowledged. Review any new launch separately.")


class HetznerCreateScreen(CloseWhenShownMixin, ButtonKeysMixin, WorkspaceScreen):
    """Wizard for creating a new Hetzner Cloud server."""

    DEFAULT_CSS = """
    HetznerCreateScreen .workspace-content > BusyIndicator.read-loading {
        dock: top;
        height: 1;
    }
    """

    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 56
    CONTENT_NARROW_WIDTH = 88

    BINDINGS = [
        Binding("escape", "back", tr("Back"), show=True),
        Binding("ctrl+s", "press_button('btn_hetzner_create_submit')", tr("Create"), show=True),
        Binding("ctrl+r", "press_button('btn_hetzner_register_key')", tr("Register key"), show=True),
    ]

    # Label of the chosen project; "" is the default project.
    _account: str = ""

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

    def __init__(self, account: Optional[str] = None, *, source_image: dict | None = None) -> None:
        super().__init__()
        self._read_loading = BusyWork(self, "#read_loading")
        self._account = account or ""
        self._source_image = source_image
        self._clone_busy = False
        self._clone_last_write: ImageWrite | None = None
        self._account_revision = 0
        self._quote_selection: tuple[int, int, str, str] | None = None
        self._quote_request = 0
        self._server_types: List[dict] = []
        self._images: List[dict] = []
        self._locations: List[dict] = []
        self._ssh_keys: List[dict] = []
        self._placement_groups: list[dict] = []
        self._placement_problem = ""
        self._placement_lookup: dict[tuple[str, str], str] = {}
        self._sending = False

    # ------------------------------------------------------------------
    # Compose
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls(tr("Create Hetzner server"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            yield ScrollableContainer(
                BusyIndicator(id="read_loading", classes="read-loading"),
                Vertical(
                    Static(
                        tr("Launch from Hetzner image") if self._source_image else tr("Create Hetzner Cloud server"),
                        id="hetzner_create_title",
                        classes="screen-title",
                    ),
                    Static(
                        tr("Hetzner Cloud: match the image architecture to your server type."),
                        classes="compute-form-context",
                    ),
                    classes="compute-workflow-heading",
                ),
                Horizontal(
                    Vertical(
                        Static(tr("Project and identity"), classes="compute-section-title"),
                        self._account_picker(),
                        Static(tr("[bold]Server name[/bold]"), classes="section_header"),
                        Static(
                            tr(
                                "[dim]Display name for the server — appears in the "
                                "Hetzner console and Servonaut's instance list. "
                                "1-253 ASCII chars, must start with a letter or "
                                "digit.[/dim]"
                            ),
                            classes="note",
                        ),
                        Input(placeholder=tr("e.g. demo-web-01"), id="hetzner_input_name"),
                        *(
                            [TickBox(tr("Mark as disposable for reviewed cleanup"), id="hetzner_create_disposable")]
                            if self._source_image is None else []
                        ),
                        classes="compute-form-section compute-identity-section",
                    ),
                    Vertical(
                        Vertical(
                            Static(tr("Compute and image"), classes="compute-section-title"),
                            Static(tr("[bold]Select server type[/bold]"),
                                   classes="section_header"),
                            Static(
                                tr(
                                    "[dim]Hetzner server types vary by architecture (x86 vs "
                                    "arm) and price. Pick a row — its [b]Arch[/b] column "
                                    "must match the image you select below.[/dim]"
                                ),
                                classes="note",
                            ),
                            RedrawnTable(id="hetzner_types_table"),
                            Static(tr("[bold]Select image[/bold]"), classes="section_header"),
                            Static(self._image_note(), classes="note"),
                            RedrawnTable(id="hetzner_images_table"),
                            classes="compute-form-section",
                        ),
                        Vertical(
                            Static(tr("Location and access"), classes="compute-section-title"),
                            Static(tr("[bold]Select location[/bold]"),
                                   classes="section_header"),
                            RedrawnTable(id="hetzner_locations_table"),
                            Vertical(
                                Label(tr("Placement group (optional)")),
                                Select([], prompt=tr("No placement group"), id="hetzner_create_placement_group"),
                                Static("", id="hetzner_create_placement_status", classes="note", markup=False),
                                Static("", id="hetzner_create_placement_receipt", classes="note", markup=False),
                                Button(tr("Check placement status"), id="btn_hetzner_create_placement_check", classes="hidden"),
                                Button(tr("Acknowledge unknown"), id="btn_hetzner_create_placement_ack", classes="hidden"),
                                classes="hidden" if self._source_image else "placement-create-controls",
                            ),
                            Static(
                                tr("[bold]SSH key (optional)[/bold]"),
                                classes="section_header",
                            ),
                            Static(
                                tr(
                                    "[dim]Leave unselected to use your configured default key "
                                    "([b]config.hetzner.default_hetzner_ssh_key[/b]). "
                                    "Hetzner refuses to create a server without keys to "
                                    "avoid leaking root passwords on a billed but "
                                    "unreachable box.[/dim]"
                                ),
                                classes="note",
                            ),
                            RedrawnTable(id="hetzner_keys_table"),
                            Button(
                                action_label(tr("Register SSH key"), "ctrl+r"),
                                id="btn_hetzner_register_key",
                            ),
                            classes="compute-form-section",
                        ),
                        classes="compute-catalog-column",
                    ),
                    classes="compute-decision-workspace",
                ),
                Vertical(
                    *([Static("", id="hetzner_clone_status")] if self._source_image else []),
                    Static(
                        tr(
                            "Review the server configuration and quoted monthly price "
                            "before confirming."
                        ),
                        classes="compute-review-note",
                    ),
                    Horizontal(
                        Button(action_label(tr("Launch") if self._source_image else tr("Create"), "ctrl+s"),
                               variant="primary", id="btn_hetzner_create_submit"),
                        Button(tr("Back"), variant="default",
                               id="btn_hetzner_create_back"),
                        id="hetzner_create_actions",
                    ),
                    classes="compute-submit-region",
                ),
                id="hetzner_create_container",
                classes="workspace-content compute-form-content compute-workflow",
            )
        yield Footer()

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def _account_picker(self) -> AccountPicker:
        if self._source_image is not None:
            return AccountPicker(
                [ref for ref in provider_accounts(self.app, "hetzner") if ref.label == self._account],
                value=self._account, label=tr("Source project"), id="hetzner_create_account",
                always_show=True,
            )
        return AccountPicker.for_provider(
            registry_for(self.app, "hetzner"), "hetzner",
            value=self._account or None, id="hetzner_create_account",
        )

    def _image_note(self) -> str:
        if self._source_image is not None:
            if (disk := self._source_image.get("disk_size")) is not None:
                return tr(
                    "Image and project are fixed. Pick one of the compatible types to launch a new server. "
                    "Minimum disk size is {disk} GB.",
                    disk=disk,
                )
            return tr("Image and project are fixed. Pick one of the compatible types to launch a new server.")
        return tr(
            "[dim]Stock OS images only (snapshots and backups are managed elsewhere). "
            "[b]Arch[/b] must match the selected server type.[/dim]"
        )

    def on_mount(self) -> None:
        self._setup_tables()
        picker = self.query_one("#hetzner_create_account", AccountPicker)
        if self._source_image is None:
            self._account = picker.account
        show_account_labels(picker)
        self.refresh_after_demo_toggle()

        configured = inventory(self.app, "hetzner") is not None
        if not configured or self._project_service() is None:
            message = (tr("The selected Hetzner project is unavailable. Check Settings → Hetzner.")
                       if configured
                       else tr("Hetzner Cloud is not enabled. Configure a token in Settings → Hetzner first."))
            self.query_one(
                "#hetzner_create_container", ScrollableContainer,
            ).mount(
                Static(
                    f"[$text-error]{message}[/$text-error]",
                    id="hetzner_not_configured_error",
                )
            )
            self.query_one(
                "#btn_hetzner_create_submit", Button,
            ).disabled = True
            return

        self._load_project()
        if self._source_image is not None:
            self._show_clone_state(image_writes(self.app).get(self._clone_key))

    def _load_project(self) -> None:
        """Load the chosen project's server types, images, locations and keys."""
        if self._project_service() is None:
            return
        # One group per table: switching projects cancels the loads still
        # running for the previous one, so they cannot fill the new tables.
        for loader, group in (
            (self._load_server_types, "hetzner_create_types"),
            (self._load_images, "hetzner_create_images"),
            (self._load_locations, "hetzner_create_locations"),
            (self._load_ssh_keys, "hetzner_create_keys"),
            (self._load_placement_groups, "hetzner_create_placement"),
        ):
            self.run_worker(loader(), group=group, exclusive=True)

    def on_account_picker_changed(self, event: AccountPicker.Changed) -> None:
        """Another project was picked: its lists replace the current ones."""
        if self._source_image is not None:
            return
        self._account = event.account
        self._account_revision += 1
        self._quote_selection = None
        self._server_types, self._images = [], []
        self._locations, self._ssh_keys = [], []
        self._placement_groups = []
        self._placement_problem = ""
        self._render_placement_groups(Select.NULL)
        for selector in (
            "#hetzner_types_table", "#hetzner_images_table",
            "#hetzner_locations_table", "#hetzner_keys_table",
        ):
            self.query_one(selector, DataTable).clear()
        self._render_placement_receipt()
        self._load_project()

    def _project_service(self):
        """The chosen project's service, or None after telling the user why."""
        if self._account and registry_for(self.app, "hetzner") is None:
            return None
        try:
            return account_service(self.app, "hetzner", self._account)
        except UnknownAccountError as exc:
            message = tr("The selected Hetzner project is unavailable.") if self.app.demo_mode else str(exc)
            self.notify(message, severity="error", markup=False)
            return None

    def _is_current_project(self, service: object, revision: int) -> bool:
        return (self.is_attached and not self.is_being_dismantled() and bool(self.query(AccountPicker))
                and revision == self._account_revision
                and self.query_one(AccountPicker).account == self._account
                and service is self._project_service())

    def refresh_after_demo_toggle(self) -> None:
        show_account_labels(self.query_one(AccountPicker))
        self.query_one("#hetzner_input_name", Input).password = bool(getattr(self.app, "demo_mode", False))
        self._render_ssh_keys()
        if self._source_image is not None:
            self._render_images(self.query_one("#hetzner_images_table", DataTable))
            self._show_clone_state(image_writes(self.app).get(self._clone_key))
        else:
            self._render_placement_groups(self.query_one("#hetzner_create_placement_group", Select).value)
            self._render_placement_receipt()

    def _render_placement_receipt(self) -> None:
        if self._source_image is not None:
            return
        session = self._placement_session()
        target = self._placement_target()
        receipt = session.receipts.get(target)
        result = self.query_one("#hetzner_create_placement_receipt", Static)
        button = self.query_one("#btn_hetzner_create_placement_check", Button)
        service = self._project_service()
        matches = receipt is not None and receipt.service is service
        can_lookup = bool(target[1]) and callable(getattr(service, "get_grouped_server_create_status", None))
        button.set_class(not (matches or can_lookup), "hidden")
        can_acknowledge = (matches and receipt.status in {"pending", "partial", "unknown"} and receipt.marker
                           and callable(getattr(service, "prepare_cloud_recovery_acknowledgement", None))
                           and not getattr(self.app, "demo_mode", False))
        self.query_one("#btn_hetzner_create_placement_ack", Button).set_class(not can_acknowledge, "hidden")
        self.query_one("#btn_hetzner_create_submit", Button).disabled = (
            self._sending or service is None or target in session.submitting or receipt is not None
        )
        self.query_one("#btn_hetzner_create_back", Button).disabled = self._sending
        if receipt is None:
            message = (
                tr("Creating the server and checking its status…")
                if self._sending or target in session.submitting else self._placement_lookup.get(target, "")
            )
            result.update(message)
            return
        if not matches:
            result.update(self._placement_lookup.get(
                target, tr("Use Check placement status to verify the previous submission in this project."),
            ))
            return
        sentences = [{
            "success": tr("Hetzner verified the server in the requested placement group."),
            "pending": tr("Hetzner is still processing server creation or placement."),
            "partial": tr("Server created. Its selected placement was not verified."),
            "unknown": tr("Hetzner has not confirmed server creation or placement."),
        }[receipt.status]]
        sentences.append(tr("Requested group ID {id}.", id=placement_display(self.app, receipt.group_id, "id")))
        if receipt.server_id is not None:
            sentences.append(tr("Server ID {id}.", id=placement_display(self.app, receipt.server_id, "id")))
        if receipt.observed_server_id is not None and receipt.server_id is None:
            sentences.append(tr(
                "Observed candidate server ID {id}.",
                id=placement_display(self.app, receipt.observed_server_id, "id"),
            ))
        if receipt.action_id is not None:
            sentences.append(tr("Action ID {id}.", id=placement_display(self.app, receipt.action_id, "id")))
        if receipt.marker is not None:
            sentences.append(tr(
                "Recovery reference {reference}.", reference=placement_display(self.app, receipt.marker, "id"),
            ))
        if receipt.observed_name and (receipt.server_id is None or receipt.observed_name != receipt.name):
            observed_name = placement_display(self.app, receipt.observed_name)
            sentences.append(
                tr("Observed candidate name {name}.", name=observed_name) if receipt.server_id is None
                else tr("Current server name {name}.", name=observed_name)
            )
        if receipt.observation:
            sentences.append(receipt.observation)
        if receipt.status != "success":
            sentences.append(tr("Inspect the project before retrying."))
        result.update(" ".join(sentences))

    def _placement_session(self) -> _PlacementCreateSession:
        return _PLACEMENT_CREATES.setdefault(self.app, _PlacementCreateSession())

    def _placement_target(self) -> tuple[str, str]:
        name = self.query_one("#hetzner_input_name", Input).value.strip()
        return self._account, name.casefold()

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "hetzner_input_name":
            self._render_placement_receipt()

    def _render_placement_groups(self, preferred: object) -> None:
        picker = self.query_one("#hetzner_create_placement_group", Select)
        options = [
            (literal(tr(
                "{group} (ID {id})",
                group=placement_display(self.app, group["name"], "group"),
                id=placement_display(self.app, group["id"], "id"),
            )), group["id"])
            for group in self._placement_groups
        ]
        with picker.prevent(Select.Changed):
            picker.set_options(options)
            picker.value = preferred if any(identifier == preferred for _, identifier in options) else Select.NULL
        picker.disabled = not options
        self.query_one("#hetzner_create_placement_status", Static).update(self._placement_problem)

    async def _load_placement_groups(self) -> None:
        service = self._project_service()
        list_groups = getattr(service, "list_placement_groups", None)
        if self._source_image is not None or not callable(list_groups):
            return
        revision = self._account_revision
        try:
            with self._read_loading.running(tr("Loading placement groups…")):
                groups = await list_groups()
        except Exception:
            if self._is_current_project(service, revision):
                self._placement_problem = tr(
                    "Could not load placement groups. You can still create a server without a group."
                )
                self._render_placement_groups(Select.NULL)
            return
        if self._is_current_project(service, revision):
            self._placement_groups = [group for group in groups if group["type"] == "spread"]
            self._placement_problem = "" if self._placement_groups else tr("No placement groups in this project.")
            self._render_placement_groups(Select.NULL)

    def _defaults(self):
        """Settings holding the provider-wide type, image and location defaults."""
        return self.app.config_manager.get().hetzner

    def _default_ssh_key(self) -> str:
        """The chosen project's default Hetzner-side SSH key name.

        A key name belongs to one project's registry, so it is never
        borrowed from another project.
        """
        try:
            settings = account_settings(self.app, "hetzner", self._account)
        except UnknownAccountError:
            return ""
        return (getattr(settings, "default_hetzner_ssh_key", "") or "").strip()

    # ------------------------------------------------------------------
    # Table setup
    # ------------------------------------------------------------------

    def _setup_tables(self) -> None:
        types_tbl = self.query_one("#hetzner_types_table", DataTable)
        types_tbl.add_columns(tr("Name"), tr("vCPUs"), tr("RAM"), tr("Disk"), tr("Arch"),
                              tr("Monthly quote"))
        types_tbl.cursor_type = "row"

        images_tbl = self.query_one("#hetzner_images_table", DataTable)
        images_tbl.add_columns(tr("Name"), tr("Description"), tr("Arch"))
        images_tbl.cursor_type = "row"

        loc_tbl = self.query_one("#hetzner_locations_table", DataTable)
        loc_tbl.add_columns(tr("Name"), tr("City"), tr("Country"), tr("Description"))
        loc_tbl.cursor_type = "row"

        keys_tbl = self.query_one("#hetzner_keys_table", DataTable)
        keys_tbl.add_columns(tr("Name"), tr("ID"), tr("Fingerprint"))
        keys_tbl.cursor_type = "row"

    # ------------------------------------------------------------------
    # Loaders
    # ------------------------------------------------------------------

    async def _load_server_types(self) -> None:
        svc = self._project_service()
        if svc is None:
            return
        revision = self._account_revision
        tbl = self.query_one("#hetzner_types_table", DataTable)
        try:
            with self._read_loading.running(tr("Loading server types…")):
                server_types = await svc.list_server_types()
            if not self._is_current_project(svc, revision):
                return
            self._server_types = server_types
            if self._source_image is not None:
                arch = (self._source_image.get("architecture") or "").lower()
                disk = self._source_image.get("disk_size")
                self._server_types = [
                    item for item in self._server_types
                    if arch and (item.get("architecture") or "").lower() == arch
                    and (disk is None or item.get("disk_gb") is None or item["disk_gb"] >= disk)
                ]
                if not self._server_types:
                    self.notify(tr("No compatible server types for this image."), severity="warning", markup=False)
            for st in self._server_types:
                tbl.add_row(
                    st.get("name", ""),
                    str(st.get("cores", "")),
                    tr("{size} GB", size=st.get("memory_gb", 0)),
                    tr("{size} GB", size=st.get("disk_gb", 0)),
                    st.get("architecture", ""),
                    "-",
                )
            self._preselect_default(
                tbl, self._server_types, "name",
                getattr(self._defaults(), "default_server_type", ""),
            )
            self._queue_monthly_quote()
        except Exception as exc:
            logger.error("Failed to load Hetzner server types: %s", exc)
            self.notify(tr("Could not load server types: {error}", error=exc),
                        severity="error", markup=False)

    async def _load_images(self) -> None:
        svc = self._project_service()
        if svc is None:
            return
        revision = self._account_revision
        tbl = self.query_one("#hetzner_images_table", DataTable)
        try:
            with self._read_loading.running(tr("Loading images…")):
                if self._source_image is None:
                    images = await svc.list_images()
                else:
                    image = await svc.get_server_image(self._source_image["id"])
                    images = [image]
            if not self._is_current_project(svc, revision):
                return
            self._images = images
            self._render_images(tbl)
            self._preselect_default(
                tbl, self._images, "name",
                getattr(self._defaults(), "default_image", ""),
            )
        except Exception as exc:
            logger.error("Failed to load Hetzner images: %s", exc)
            self.notify(tr("Could not load images: {error}", error=scrub_image_error(self.app, exc)),
                        severity="error", markup=False)

    def _render_images(self, table: DataTable) -> None:
        table.clear()
        for image in self._images:
            if self._source_image is None:
                table.add_row(image.get("name", ""), image.get("description", ""), image.get("architecture", ""))
            else:
                identifier = redact_resource(self.app, image["id"], identifier=True)
                description = redact_resource(self.app, image.get("description"))
                table.add_row(cell(identifier), cell(description), cell(image.get("architecture") or tr("Unknown")))

    async def _load_locations(self) -> None:
        svc = self._project_service()
        if svc is None:
            return
        revision = self._account_revision
        tbl = self.query_one("#hetzner_locations_table", DataTable)
        try:
            with self._read_loading.running(tr("Loading locations…")):
                locations = await svc.list_locations()
            if not self._is_current_project(svc, revision):
                return
            self._locations = locations
            for loc in self._locations:
                tbl.add_row(
                    loc.get("name", ""),
                    loc.get("city", ""),
                    loc.get("country", ""),
                    loc.get("description", ""),
                )
            self._preselect_default(
                tbl, self._locations, "name",
                getattr(self._defaults(), "default_location", ""),
            )
            self._queue_monthly_quote()
        except Exception as exc:
            logger.error("Failed to load Hetzner locations: %s", exc)
            self.notify(tr("Could not load locations: {error}", error=exc),
                        severity="error", markup=False)

    async def _load_ssh_keys(self, *, preferred_key: str = "") -> None:
        svc = self._project_service()
        if svc is None:
            return
        revision = self._account_revision
        tbl = self.query_one("#hetzner_keys_table", DataTable)
        tbl.clear()
        self._ssh_keys = []
        try:
            with self._read_loading.running(tr("Loading SSH keys…")):
                keys = await svc.list_ssh_keys()
            if not self._is_current_project(svc, revision):
                return
            self._ssh_keys = keys
            self._render_ssh_keys()
            # Pre-select the row matching the configured default key so
            # the cursor lands on what the user expects without them
            # having to spot it. Without this the wizard would call
            # create_server with ssh_keys=None and rely on the silent
            # service-side fallback — which surfaces a confusing
            # "Refusing to create…without SSH keys" error if the
            # default_hetzner_ssh_key happens to be empty.
            self._preselect_default(
                tbl, self._ssh_keys, "name", preferred_key or self._default_ssh_key(),
            )
        except Exception as exc:
            logger.error("Failed to load Hetzner SSH keys: %s", exc)
            self.notify(tr("Could not load SSH keys: {error}", error=exc),
                        severity="error", markup=False)

    def _render_ssh_keys(self) -> None:
        table = self.query_one("#hetzner_keys_table", DataTable)
        selected = table.cursor_row
        table.clear()
        for key in self._ssh_keys:
            fingerprint = key.get("fingerprint", "")
            table.add_row(
                cell(self._display_key_name(str(key.get("name", "")))),
                cell(display_key_id(self.app, str(key["id"])) if key.get("id") else ""),
                cell(display_fingerprint(self.app, str(fingerprint or ""))[:32]),
            )
        if 0 <= selected < len(self._ssh_keys):
            table.move_cursor(row=selected)

    def _display_key_name(self, name: str) -> str:
        """Key label as shown on screen -- a pool key name in demo mode."""
        if name and self.app.demo_mode and self.app.redaction_service:
            return self.app.redaction_service.redact_key_name(name)
        return name

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.data_table.id in {"hetzner_types_table", "hetzner_locations_table"}:
            self._queue_monthly_quote()

    def _queue_monthly_quote(self) -> None:
        if not self.is_attached or self.is_being_dismantled():
            return
        types = self.query_one("#hetzner_types_table", DataTable)
        locations = self.query_one("#hetzner_locations_table", DataTable)
        type_row, location_row = types.cursor_row, locations.cursor_row
        if not (0 <= type_row < len(self._server_types) and 0 <= location_row < len(self._locations)):
            return
        selection = (self._account_revision, type_row, self._server_types[type_row]["name"], self._locations[location_row]["name"])
        if selection == self._quote_selection:
            return
        if self._quote_selection is not None:
            previous = self._quote_selection[1]
            if previous < types.row_count:
                types.update_cell_at(Coordinate(previous, 5), "-", update_width=True)
        self._quote_selection = selection
        self._quote_request += 1
        types.update_cell_at(Coordinate(type_row, 5), tr("Loading…"), update_width=True)
        service = self._project_service()
        self.run_worker(self._draw_monthly_quote(service, selection, self._quote_request), group="hetzner_create_quote", exclusive=True)

    async def _draw_monthly_quote(
        self, service: HetznerService, selection: tuple[int, int, str, str], request: int,
    ) -> None:
        revision, row, server_type, location = selection
        amount, currency = await self._monthly_quote(service, server_type, location)
        if request == self._quote_request and self._quote_selection == selection and self._is_current_project(service, revision):
            table = self.query_one("#hetzner_types_table", DataTable)
            label = f"{amount} {currency}" if amount is not None and currency is not None else tr("Unavailable")
            table.update_cell_at(Coordinate(row, 5), label, update_width=True)

    @staticmethod
    async def _monthly_quote(service: HetznerService, server_type: str, location: str) -> tuple[str | None, str | None]:
        try:
            return await service.get_grouped_server_monthly_price(server_type, location)
        except Exception:
            return None, None

    @staticmethod
    def _preselect_default(
        tbl: DataTable, rows: List[dict], key: str, default: str,
    ) -> None:
        """Move the cursor to the row whose ``key`` matches ``default``.

        No-op when the default is empty, the table is empty, or the
        default doesn't match any loaded row. The user can always move
        the cursor afterwards — this is purely a head-start.
        """
        if not default or not rows:
            return
        for idx, row in enumerate(rows):
            if row.get(key) == default:
                tbl.move_cursor(row=idx)
                return

    # ------------------------------------------------------------------
    # Event handlers
    # ------------------------------------------------------------------

    def on_button_pressed(self, event: Button.Pressed) -> None:
        # ``_on_create`` calls ``push_screen_wait`` for the confirm
        # modal, which Textual 8.x requires to run inside a worker (not
        # just an async handler) — otherwise it raises NoActiveWorker.
        # Wrap the create flow in a worker rather than awaiting it
        # directly here.
        if event.button.id == "btn_hetzner_create_back":
            self.action_back()
        elif event.button.id == "btn_hetzner_register_key":
            self._open_register_ssh_key()
        elif event.button.id == "btn_hetzner_create_placement_check":
            self.run_worker(self._check_created_placement(), group="hetzner_create_placement_check", exclusive=True)
        elif event.button.id == "btn_hetzner_create_placement_ack":
            self.run_worker(
                self._acknowledge_created_placement(), group="hetzner_create_placement_check", exclusive=True,
            )
        elif event.button.id == "btn_hetzner_create_submit":
            if self._source_image is not None:
                if not self._clone_busy:
                    self._clone_busy = True
                    self._show_clone_state(image_writes(self.app).get(self._clone_key))
                    self.run_worker(self._launch_or_check(), name="hetzner_clone_submit", group="hetzner_clone_submit")
                return
            self.run_worker(
                self._on_create(),
                exclusive=True,
                name="hetzner_create_submit",
                group="hetzner_create_submit",
            )

    def _open_register_ssh_key(self) -> None:
        from servonaut.screens.hetzner_ssh_keys import HetznerSSHKeysScreen

        self.app.push_screen(
            HetznerSSHKeysScreen(account=self._account, open_add_form=True),
            callback=self._on_register_ssh_key_closed,
        )

    def _on_register_ssh_key_closed(self, added_key: object) -> None:
        if not added_key:
            return
        preferred = added_key if isinstance(added_key, str) else ""
        self.run_worker(
            self._load_ssh_keys(preferred_key=preferred),
            group="hetzner_create_keys",
            exclusive=True,
        )

    def action_back(self) -> None:
        if not self._clone_busy and not self._sending:
            self.app.pop_screen()

    # ------------------------------------------------------------------
    # Create flow
    # ------------------------------------------------------------------

    async def _on_create(self) -> None:
        """Validate selections, confirm, call the Hetzner service."""
        from servonaut.services.hetzner_service import HetznerCreateDeclined, HetznerCreateIncomplete, HetznerError

        target = self._placement_target()
        session = self._placement_session()
        if self._sending or target in session.receipts or target in session.submitting:
            return
        name = self.query_one("#hetzner_input_name", Input).value.strip()
        if not name:
            self.notify(tr("Please enter a server name."), severity="warning",
                        markup=False)
            return

        svc = self._project_service()
        if svc is None:
            return
        revision, account = self._account_revision, self._account
        selected_group = self.query_one("#hetzner_create_placement_group", Select).value
        group = next((row for row in self._placement_groups if row["id"] == selected_group), None)
        if selected_group is not Select.NULL and group is None:
            self.notify(tr("Choose a placement group from the selected project."), severity="warning", markup=False)
            return

        types_tbl = self.query_one("#hetzner_types_table", DataTable)
        type_row = types_tbl.cursor_row
        if type_row < 0 or type_row >= len(self._server_types):
            self.notify(tr("Please select a server type."), severity="warning",
                        markup=False)
            return

        images_tbl = self.query_one("#hetzner_images_table", DataTable)
        image_row = images_tbl.cursor_row
        if image_row < 0 or image_row >= len(self._images):
            message = (
                tr("The source image is unavailable in this project.")
                if self._source_image is not None else tr("Please select an OS image.")
            )
            self.notify(message, severity="warning", markup=False)
            return

        loc_tbl = self.query_one("#hetzner_locations_table", DataTable)
        loc_row = loc_tbl.cursor_row
        if loc_row < 0 or loc_row >= len(self._locations):
            self.notify(tr("Please select a location."), severity="warning",
                        markup=False)
            return

        server_type = self._server_types[type_row]
        image = self._images[image_row]
        location = self._locations[loc_row]

        type_arch = (server_type.get("architecture") or "").lower()
        image_arch = (image.get("architecture") or "").lower()
        if type_arch and image_arch and type_arch != image_arch:
            image_label = (
                redact_resource(self.app, image.get("id"), identifier=True)
                if self._source_image is not None else image.get("name")
            )
            self.notify(
                tr(
                    "Architecture mismatch: server type '{server_type}' "
                    "is {type_arch} but image '{image}' is {image_arch}. "
                    "Choose a matching server type and image.",
                    server_type=server_type.get("name"), type_arch=type_arch,
                    image=image_label, image_arch=image_arch,
                ),
                severity="error", markup=False,
            )
            return

        keys_tbl = self.query_one("#hetzner_keys_table", DataTable)
        key_row = keys_tbl.cursor_row
        ssh_keys: Optional[List[str]] = None
        ssh_key_label = ""
        reviewed_key_id: object = None
        if 0 <= key_row < len(self._ssh_keys):
            picked = self._ssh_keys[key_row]
            ssh_keys = [picked.get("name") or picked.get("id") or ""]
            ssh_key_label = str(picked.get("name", ""))
            reviewed_key_id = picked.get("id")

        # Pre-flight check: if the user didn't pick a row AND no default
        # is configured in Settings, surface a clear actionable message
        # here rather than let the service-layer footgun guard fire
        # with a generic "Refusing to create" stack trace. Mirrors the
        # service-side guard's intent but at a UX-friendly layer.
        config_default = self._default_ssh_key()
        if not ssh_keys and not config_default:
            if not self._ssh_keys:
                self.notify(
                    tr(
                        "No SSH keys are registered with Hetzner Cloud yet. "
                        "Run `{command}` first.",
                        command="servonaut hetzner ssh-keys add <name> --public-key-file ~/.ssh/id_ed25519.pub",  # not-ui: command
                    ),
                    severity="error", markup=False,
                )
            else:
                self.notify(
                    tr(
                        "Pick an SSH key from the table, or configure one as "
                        "the default in Settings → Hetzner → Hetzner "
                        "SSH Key. Hetzner refuses to create a server without "
                        "keys (it would emit a random root password we can't "
                        "recover)."
                    ),
                    severity="error", markup=False,
                )
            return
        uses_default_key = not ssh_key_label
        if uses_default_key:
            # Wizard is delegating to the configured default — show the
            # actual value in the confirm modal so the user sees what's
            # about to be injected, not just a generic "(default)".
            ssh_key_label = config_default
            reviewed_key_id = next((
                key.get("id") for key in self._ssh_keys
                if key.get("name") == config_default or str(key.get("id")) == config_default
            ), None)

        type_name = server_type.get("name", "")
        image_name = image.get("name", "")
        location_name = location.get("name", "")
        if self._source_image is not None:
            await self._launch_from_image(name, image, type_name, location_name, ssh_keys or [config_default])
            return
        disposable_option = self.query_one("#hetzner_create_disposable", Checkbox)
        disposable = disposable_option.value
        if reviewed_key_id is None:
            self.notify(tr("Choose a project SSH key before reviewing this server."), severity="warning", markup=False)
            return
        with self._read_loading.running(tr("Loading server launch review…"), hold=("#btn_hetzner_create_submit",)):
            try:
                preview = await svc.get_server_launch_review(
                    name, type_name, image_name, location_name, grouped=group is not None,
                )
            except (HetznerError, ValueError) as exc:
                if self._is_current_project(svc, revision):
                    self.notify(scrub_image_error(self.app, exc), severity="error", markup=False)
                return
        def selection_current() -> bool:
            return (self._is_current_project(svc, revision)
                    and self._placement_target() == target
                    and self.query_one("#hetzner_input_name", Input).value.strip() == name
                    and self.query_one("#hetzner_create_placement_group", Select).value == selected_group
                    and disposable_option.value == disposable
                    and types_tbl.cursor_row == type_row and loc_tbl.cursor_row == loc_row
                    and images_tbl.cursor_row == image_row and keys_tbl.cursor_row == key_row)

        if not selection_current():
            return
        prior_outcome = preview.previous_outcome_warning
        quote = preview.quote

        show_project = group is not None or prior_outcome is not None or len(provider_accounts(self.app, "hetzner")) > 1

        def describe() -> Content:
            label = self._display_key_name(ssh_key_label)
            if uses_default_key:
                label = tr("{key} (config default)", key=label)
            values = {
                "name": placement_display(self.app, name), "location": location_name,
                "type": type_name, "image": image_name, "key": label,
            }
            if group is not None:
                return message_content(
                    tr(
                        "Create [bold]{name}[/bold] in [bold]{location}[/bold] as [bold]{type}[/bold] / "
                        "[bold]{image}[/bold] with SSH key [bold]{key}[/bold] in project [bold]{project}[/bold] "
                        "and spread group [bold]{group}[/bold] (ID [bold]{identifier}[/bold]).",
                        name="${name}", location="${location}", type="${type}", image="${image}",
                        key="${key}", project="${project}", group="${group}",
                        identifier="${identifier}",
                    ),
                    **values, project=shown_label(self.app, account) or tr("Default"),
                    group=placement_display(self.app, group["name"], "group"),
                    identifier=placement_display(self.app, group["id"], "id"),
                )
            if show_project:
                return message_content(
                    tr(
                        "Create [bold]{name}[/bold] in [bold]{location}[/bold] as [bold]{type}[/bold] / "
                        "[bold]{image}[/bold] with SSH key [bold]{key}[/bold] in project [bold]{project}[/bold].",
                        name="${name}", location="${location}", type="${type}", image="${image}",
                        key="${key}", project="${project}",
                    ),
                    **values, project=shown_label(self.app, account) or tr("Default"),
                )
            return message_content(
                tr(
                    "Create [bold]{name}[/bold] in [bold]{location}[/bold] as [bold]{type}[/bold] / "
                    "[bold]{image}[/bold] with SSH key [bold]{key}[/bold].",
                    name="${name}", location="${location}", type="${type}", image="${image}", key="${key}",
                ),
                **values,
            )

        amount, currency = quote
        billing = (
            tr(
                "Billing starts immediately (~{amount} {currency}/month gross base price at this location)",
                amount=amount, currency=currency,
            )
            if amount is not None and currency is not None
            else tr(
                "Monthly price for this type and location is unavailable. "
                "Check the Hetzner Console before accepting charges."
            )
        )
        confirmed = await self.app.push_screen_wait(
            PlacementConfirmation(
                describe,
                title=tr("Create Hetzner Cloud server"),
                consequences=[
                    billing,
                    tr("Charges continue until the server is deleted"),
                    *([prior_outcome] if prior_outcome else []),
                    *(
                        [tr("Track this server for reviewed disposable cleanup once its creation receipt is verified.")]
                        if disposable else []
                    ),
                ],
                confirm_text="create another server" if prior_outcome else "create",  # not-ui: typed confirmation
                action_label=tr("Create server"),
                severity="warning",
            )
        )

        if not confirmed:
            return

        if not selection_current():
            self.notify(tr("The selected configuration changed. Review the server again."),
                        severity="warning", markup=False)
            return

        if target in session.receipts or target in session.submitting:
            self._render_placement_receipt()
            return
        arguments = {"name": name, "server_type": type_name, "image": image_name, "location": location_name, "ssh_keys": ssh_keys}
        if disposable:
            arguments["disposable"] = True

        def confirm_review(summary: dict) -> bool:
            expected_group = {"id": group["id"], "name": group["name"]} if group is not None else None
            return (selection_current()
                    and summary["name"] == name
                    and summary.get("placement_group") == expected_group
                    and (summary["server_type"], summary["image"], summary["location"]) == (type_name, image_name, location_name)
                    and list(map(str, summary["ssh_key_ids"])) == [str(reviewed_key_id)]
                    and summary.get("disposable", False) is disposable
                    and (summary["monthly_price_gross"], summary["currency"]) == quote
                    and summary.get("previous_outcome_warning") == prior_outcome)

        app = self.app

        def observe(task: asyncio.Task[dict | None]) -> None:
            session.submitting.discard(target)
            if not task.cancelled():
                task.exception()
            if app.screen_stack:
                current = app.screen
                if (isinstance(current, HetznerCreateScreen) and current.is_attached
                        and not current.is_being_dismantled() and current.query("#hetzner_create_placement_receipt")):
                    current._render_placement_receipt()

        self._sending = True
        session.submitting.add(target)
        self._render_placement_receipt()
        arguments["expected_launch_review"] = preview
        if group is None:
            arguments.update(review_stock_repeat=prior_outcome is not None, confirm=confirm_review)
        submission = (
            svc.create_server(**arguments) if group is None else
            self._submit_grouped_create(svc, target, arguments, group["id"], confirm_review)
        )
        task = asyncio.create_task(submission)
        task.add_done_callback(observe)
        try:
            instance = await asyncio.shield(task)
        except HetznerCreateIncomplete as exc:
            message = tr("Check the selected project's server inventory.") if self.app.demo_mode else str(exc)
            self.notify(message, severity="warning", markup=False)
            return
        except Exception as exc:
            logger.error("Hetzner server creation failed: %s", exc)
            message = tr("Creation failed.") if self.app.demo_mode else tr("Creation failed: {error}", error=exc)
            if isinstance(exc, HetznerCreateDeclined):
                message = tr("The selected project, placement, SSH key or price changed. Review the server again.")
            self.notify(message, severity="error", markup=False)
            return
        finally:
            self._sending = False
            if self.is_attached and not self.is_being_dismantled() and self.query("#hetzner_create_placement_receipt"):
                self._render_placement_receipt()

        if instance is None:
            if self._is_current_project(svc, revision) and self._placement_target() == target:
                self.query_one("#btn_hetzner_create_placement_check", Button).scroll_visible()
            return
        if instance.get("cleanup_notice"):
            self.notify(
                tr("Server created without a verified disposable cleanup receipt."), severity="warning", markup=False,
            )
        instance_id = instance.get("id", "")
        shown_name = placement_display(self.app, name)
        shown_id = placement_display(self.app, instance_id, "id")
        if group is None:
            created = tr(
                "Server '{server}' created (ID {id}). Refreshing instance list…", server=shown_name, id=shown_id,
            )
        else:
            created = tr(
                "Server '{server}' created (ID {id}). The server is in {group}. Refreshing instance list…",
                server=shown_name, id=shown_id, group=placement_display(self.app, group["name"], "group"),
            )
        self.notify(created, severity="information", markup=False)

        # Trigger an instance-list refresh so the new server shows up
        # without the user having to hit `r`. Best-effort: failures here
        # don't undo the create.
        try:
            await self._refresh_instances_after_create()
        except Exception as exc:
            logger.warning("Post-create instance refresh failed: %s", exc)

        # True tells the screen that opened the wizard (the Hetzner Manager)
        # that a server was created, so it reloads its list.
        self.dismiss_when_shown(True)

    @property
    def _clone_key(self) -> tuple[str, str, int]:
        return self._account, "clone", self._source_image["id"]

    def _show_clone_state(self, pending: ImageWrite | None, *, message: str = "") -> None:
        button = self.query_one("#btn_hetzner_create_submit", Button)
        button.label = action_label(tr("Check status") if pending else tr("Launch"), "ctrl+s")
        button.disabled = self._clone_busy
        self.query_one("#btn_hetzner_create_back", Button).disabled = self._clone_busy
        status = self.query_one("#hetzner_clone_status", Static)
        visible = pending or self._clone_last_write
        status.update(literal(message or (redact_write_result(self.app, visible) if visible else "")))

    def _clone_scope_current(self, service: object) -> bool:
        if not self.is_attached or self.is_being_dismantled():
            return False
        picker = self.query_one("#hetzner_create_account_select", Select)
        selected = picker.value
        matches = selected == self._account or (selected is Select.NULL and not self._account)
        return matches and self._project_service() is service

    async def _launch_or_check(self) -> None:
        writes = image_writes(self.app)
        pending = writes.get(self._clone_key)
        message = ""
        try:
            if pending is None:
                await self._on_create()
                return
            if not self._clone_scope_current(pending.service):
                raise ValueError(tr("The source project changed. Reconcile using the original project."))
            self._show_clone_state(pending, message=tr("Checking launch status…"))
            write = await check_image_write(pending)
            await self._apply_clone_result(write)
        except Exception as exc:  # noqa: BLE001 — wizard API boundary
            frames = extract_tb(exc.__traceback__)[-5:]
            locations = " → ".join(
                f"{Path(frame.filename).name}:{frame.lineno} {frame.name}" for frame in frames
            )
            logger.warning("Hetzner launch failed (%s) at %s", type(exc).__name__, locations)
            message = scrub_image_error(self.app, exc)
            self.notify(message, severity="error", markup=False)
        finally:
            self._clone_busy = False
            if self.is_attached and not self.is_being_dismantled():
                self._show_clone_state(writes.get(self._clone_key), message=message)

    async def _launch_from_image(
        self, name: str, image: dict, server_type: str, location: str, ssh_keys: list[str],
    ) -> None:
        service = self._project_service()
        if service is None or image.get("status") != "available" or image.get("id") != self._clone_key[2]:
            raise ValueError(tr("The selected image is unavailable in this project."))
        self._show_clone_state(None, message=tr("Preparing launch review…"))
        write = await confirm_image_write(
            self, service, self._account, "clone", {
                "image_id": image["id"], "name": name, "server_type": server_type,
                "location": location, "ssh_keys": ssh_keys,
            }, lambda: self._clone_scope_current(service),
        )
        if write is not None:
            await self._apply_clone_result(write)

    async def _apply_clone_result(self, write: ImageWrite) -> None:
        writes = image_writes(self.app)
        self._clone_last_write = write
        if write.unresolved:
            writes[self._clone_key] = write
        else:
            writes.pop(self._clone_key, None)
        if write.result.get("status") != "success":
            self.notify(redact_write_result(self.app, write), markup=False)
            return
        self.notify(redact_write_result(self.app, write), markup=False)
        try:
            await self._refresh_instances_after_create()
        except Exception as exc:  # noqa: BLE001 — best-effort inventory refresh
            logger.warning("Post-launch instance refresh failed: %s", type(exc).__name__)
        self.dismiss_when_shown(True)
    async def _submit_grouped_create(
        self, service: HetznerService, target: tuple[str, str], arguments: dict, group_id: int, confirm,
    ) -> dict | None:
        from servonaut.services.hetzner_service import HetznerPlacementCreateIncomplete

        session = self._placement_session()
        try:
            instance = await service.create_server(**arguments, placement_group_id=group_id, confirm=confirm)
            if (instance.get("placement_group") or {}).get("id") == group_id:
                return instance
            server_id = instance.get("id")
            session.receipts[target] = _PlacementCreateReceipt(
                service, target[0], arguments["name"], group_id, server_id, None, "partial" if server_id else "unknown",
            )
        except HetznerPlacementCreateIncomplete as exc:
            session.receipts[target] = _PlacementCreateReceipt(
                service, target[0], arguments["name"], exc.group_id, exc.server_id, exc.action_id, exc.status,
                marker=getattr(exc, "marker", None),
            )
        return None

    async def _check_created_placement(self) -> None:
        target = self._placement_target()
        receipt = self._placement_session().receipts.get(target)
        service = self._project_service()
        if service is None or not self._is_current_project(service, self._account_revision):
            return
        if callable(getattr(service, "get_grouped_server_create_status", None)):
            await self._check_grouped_create_receipt(service, target, receipt)
            return
        if receipt is None or receipt.service is not service:
            return
        with self._read_loading.running(tr("Checking server placement…"), hold=("#btn_hetzner_create_placement_check",)):
            try:
                identifier = int(receipt.server_id) if receipt.server_id else receipt.name
                server = await service.get_placement_group_server(identifier)
                group = await service.get_placement_group(receipt.group_id)
            except Exception:
                receipt.observation = tr(
                    "Could not verify current server placement. Use the project inventory before retrying."
                )
                receipt.observed_server_id = None
            else:
                receipt.observed_server_id = server["id"]
                member = server["id"] in group["server_ids"]
                assigned = server["placement_group_id"] == group["id"]
                if member and assigned:
                    receipt.observation = tr("Hetzner now reports the server in the requested group.")
                elif not member and not assigned:
                    receipt.observation = tr("Hetzner reports the server outside the requested group.")
                else:
                    receipt.observation = tr("Hetzner reports inconsistent membership. Recheck the project inventory.")
        if self._is_current_project(service, self._account_revision):
            self._render_placement_receipt()

    async def _check_grouped_create_receipt(
        self, service: HetznerService, target: tuple[str, str], receipt: _PlacementCreateReceipt | None,
    ) -> None:
        name = self.query_one("#hetzner_input_name", Input).value.strip()
        revision = self._account_revision
        marker = receipt.marker if receipt is not None and receipt.service is service else None
        with self._read_loading.running(tr("Checking server placement…"), hold=("#btn_hetzner_create_placement_check",)):
            try:
                result = await service.get_grouped_server_create_status(name, marker=marker)
            except Exception:
                message = tr("Could not verify a grouped server receipt. Check the server name and project connection.")
                self._placement_lookup[target] = message
                if receipt is not None and receipt.service is service:
                    receipt.observation = message
            else:
                self._placement_lookup.pop(target, None)
                receipts = self._placement_session().receipts
                if (
                    (result.get("operator_disposition") or {}).get("fence_active") is False
                    or result.get("disposition")
                ):
                    receipts.pop(target, None)
                    self._placement_lookup[target] = _PLACEMENT_ACKNOWLEDGED
                elif result["status"] == "failed":
                    receipts.pop(target, None)
                    self._placement_lookup[target] = tr(
                        "Hetzner rejected the previous server submission. You can review a new attempt."
                    )
                else:
                    receipts[target] = _PlacementCreateReceipt(
                        service, target[0], result["name"], result["group_id"], result["server_id"],
                        result["action_id"], result["status"], marker=result.get("marker"),
                        observed_name=result.get("observed_name"), observed_server_id=result.get("observed_server_id"),
                    )
        if self._is_current_project(service, revision) and self._placement_target() == target:
            self._render_placement_receipt()

    async def _acknowledge_created_placement(self) -> None:
        target = self._placement_target()
        receipts = self._placement_session().receipts
        receipt = receipts.get(target)
        service, revision = self._project_service(), self._account_revision
        if receipt is None or service is None or receipt.service is not service or not receipt.marker:
            return

        def is_current() -> bool:
            return self._is_current_project(service, revision) and self._placement_target() == target

        if not is_current():
            return
        with self._read_loading.running(tr("Reviewing acknowledgement…"), hold=(
            "#btn_hetzner_create_placement_ack", "#btn_hetzner_create_placement_check",
        )):
            try:
                result = await acknowledge_cloud_receipt(
                    self, service, "grouped-launch", receipt.name, receipt.marker, is_current,
                )
            except Exception as exc:  # noqa: BLE001 — workspace boundary
                if is_current():
                    receipt.observation = scrub_image_error(self.app, exc)
            else:
                if result is not None and (result.get("operator_disposition") or {}).get("fence_active") is False:
                    if receipts.get(target) is receipt:
                        receipts.pop(target)
                        self._placement_lookup[target] = _PLACEMENT_ACKNOWLEDGED
        if is_current():
            self._render_placement_receipt()

    async def _refresh_instances_after_create(self) -> None:
        """Re-merge Hetzner instances into ``app.instances`` after create.

        Mirrors the merge pattern used by ``InstanceListScreen`` and
        ``HetznerSetupScreen`` — non-Hetzner rows are preserved, the
        Hetzner slice is replaced with a fresh fetch of every project, so
        the new server is listed under its own project and no other
        project's servers drop out.
        """
        svc = inventory(self.app, "hetzner")
        if svc is None:
            return
        new_hetzner = await svc.fetch_instances_cached(force_refresh=True)
        # Keeps the real rows aside and lists them redacted in demo mode.
        replace_instances(self.app, "hetzner", new_hetzner)
