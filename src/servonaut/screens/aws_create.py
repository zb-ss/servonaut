"""Wizard screen for launching a new AWS EC2 instance.

Mirrors :class:`servonaut.screens.hetzner_create.HetznerCreateScreen`
in shape, but adapts to EC2's region-scoped API surface:

* Region selection is FIRST — all subsequent describe calls (AMIs,
  instance types, key pairs, subnets, security groups) are scoped to
  the picked region and reload automatically when the region row changes.
* AMI search is via a text ``Input`` above the AMI table; changing the
  input text re-runs ``list_amis(region, name_filter=…)`` in an
  exclusive worker so the table stays responsive.
* Each of the five dependent tables loads in its own exclusive named-group
  worker (``aws_create_amis``, ``aws_create_types``, ``aws_create_keys``,
  ``aws_create_subnets``, ``aws_create_sgs``) — cancelling the previous
  request when the region changes.

With several AWS accounts configured an account picker comes first: the
region list, every dependent table and the launch itself use the chosen
account, and changing it reloads them all.

Design intent: the wizard collects all required EC2 ``RunInstances``
parameters up-front so the user can review everything before billing
starts. The confirm modal shows the selected AMI, type, key pair, subnet,
and SG so surprises are minimal.

Demo mode: this is a setup/launch wizard screen — outside demo-recording
scope. ``notify()`` is already auto-scrubbed by the app override; pass
``markup=False`` on every ``notify()`` with dynamic content.
"""

from __future__ import annotations

import logging
from typing import List, Optional, Tuple, TYPE_CHECKING

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, ScrollableContainer, Vertical
from textual.widgets import Button, DataTable, Footer, Input, Static

from servonaut.i18n import tr
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.screens._busy_work import BusyWork
from servonaut.screens._close_when_shown import CloseWhenShownMixin
from servonaut.utils.markup import message_content
from servonaut.screens._demo_resolve import (
    display_fingerprint, display_key_id, reconcile_team_memory, replace_instances,
)
from servonaut.screens._provider_accounts import (
    UnknownAccountError,
    account_service,
    inventory,
    provider_accounts,
    show_account_labels,
    shown_label,
    with_account,
)
from servonaut.utils.formatting import escape_cell
from servonaut.widgets.account_picker import AccountPicker
from servonaut.widgets.action_button import action_label
from servonaut.widgets.busy_indicator import BusyIndicator
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen
from servonaut.widgets.redrawn_table import RedrawnTable

if TYPE_CHECKING:
    from servonaut.app import ServonautApp

logger = logging.getLogger(__name__)

# Debounce delay (seconds) before re-running AMI search after the user
# stops typing in the search field.  Keeps describe-images calls bounded.
_AMI_SEARCH_DEBOUNCE_S = 0.4

# Worker groups of the region-scoped tables (see _load_region_dependents).
_DEPENDENT_GROUPS = (
    "aws_create_amis",
    "aws_create_types",
    "aws_create_keys",
    "aws_create_subnets",
    "aws_create_sgs",
)


class AWSCreateScreen(CloseWhenShownMixin, ButtonKeysMixin, WorkspaceScreen):
    """Wizard for launching a new AWS EC2 instance."""

    DEFAULT_CSS = """
    AWSCreateScreen .workspace-content > BusyIndicator.read-loading {
        dock: top;
        height: 1;
    }
    """

    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 56
    CONTENT_NARROW_WIDTH = 88

    BINDINGS = [
        Binding("escape", "back", tr("Back"), show=True),
        Binding("ctrl+s", "press_button('btn_aws_create_submit')", tr("Launch"), show=True),
        Binding("r", "press_button('btn_aws_refresh_keys')", tr("Refresh keys"), show=True),
    ]

    # Label of the AWS account to launch in ("" = the default account).
    _account: str = ""

    @property
    def app(self) -> "ServonautApp":  # type: ignore[override]
        return super().app  # type: ignore[return-value]

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        return super().check_action(action, parameters)

    # ------------------------------------------------------------------
    # State
    # ------------------------------------------------------------------

    def __init__(self) -> None:
        super().__init__()
        self._read_loading = BusyWork(self, "#read_loading")
        self._regions: List[str] = []
        self._amis: List[dict] = []
        self._instance_types: List[dict] = []
        self._key_pairs: List[dict] = []
        self._subnets: List[dict] = []
        self._security_groups: List[dict] = []
        # Timer handle for AMI search debounce (set_timer returns a Timer)
        self._ami_search_timer: Optional[object] = None
        # (account, region) the region-scoped tables were last loaded for.
        # Loading the regions asks for them once and moving the cursor onto
        # the preselected region asks again; each list call is a paginated
        # describe, so a repeat is skipped rather than sent.
        self._dependents_for: Optional[Tuple[str, str]] = None

    # ------------------------------------------------------------------
    # Compose
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls(tr("Create AWS server"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            yield ScrollableContainer(
                BusyIndicator(id="read_loading", classes="read-loading"),
                Vertical(
                    Static(
                        tr("Launch EC2 instance"),
                        id="aws_create_title",
                        classes="screen-title",
                    ),
                    Static(
                        tr("AWS EC2: choose a region before selecting regional resources."),
                        classes="compute-form-context",
                    ),
                    classes="compute-workflow-heading",
                ),
                Horizontal(
                    Vertical(
                        Static(tr("Identity and location"), classes="compute-section-title"),
                        Static(tr("[bold]Instance name[/bold]"), classes="section_header"),
                        Static(
                            tr(
                                "[dim]Display name for the new instance — stored as the "
                                "[b]{tag}[/b] tag and visible in the EC2 console and "
                                "Servonaut's instance list.[/dim]",
                                tag="Name",  # not-ui: AWS tag key
                            ),
                            classes="note",
                        ),
                        Input(placeholder=tr("e.g. web-prod-01"), id="aws_input_name"),
                        AccountPicker(
                            provider_accounts(self.app, "aws"),
                            label=tr("Select account"),
                            id="aws_create_account",
                        ),
                        Static(tr("[bold]Select region[/bold]"), classes="section_header"),
                        Static(
                            tr(
                                "[dim]Pick a region first — AMI / instance-type / "
                                "key-pair / subnet / SG tables reload automatically "
                                "when the region row changes.[/dim]"
                            ),
                            classes="note",
                        ),
                        RedrawnTable(id="aws_regions_table"),
                        classes="compute-form-section compute-identity-section",
                    ),
                    Vertical(
                        Vertical(
                            Static(tr("Image and compute"), classes="compute-section-title"),
                            Static(tr("[bold]Search AMI[/bold]"), classes="section_header"),
                            Static(
                                tr(
                                    "[dim]Filter by name substring (e.g. \"{first}\" or "
                                    "\"{second}\"). Only public Amazon-owned AMIs are "
                                    "shown by default. Leave blank to list the 50 most "
                                    "recent.[/dim]",
                                    first="al2023",  # not-ui: example search text
                                    second="ubuntu-22",  # not-ui: example search text
                                ),
                                classes="note",
                            ),
                            Input(placeholder=tr("Filter by name…"), id="aws_input_ami_search"),
                            Static(tr("[bold]Select AMI[/bold]"), classes="section_header"),
                            RedrawnTable(id="aws_amis_table"),
                            Static(tr("[bold]Select instance type[/bold]"),
                                   classes="section_header"),
                            RedrawnTable(id="aws_types_table"),
                            classes="compute-form-section",
                        ),
                        Vertical(
                            Static(tr("Access and network"), classes="compute-section-title"),
                            Static(tr("[bold]Select key pair[/bold]"), classes="section_header"),
                            Static(
                                tr(
                                    "[dim]EC2 key pair whose public key will be injected "
                                    "into the instance. The private key must be on your "
                                    "local machine ({path}).[/dim]",
                                    path="~/.ssh/",
                                ),
                                classes="note",
                            ),
                            Static("", id="aws_keys_hint", classes="note hidden"),
                            RedrawnTable(id="aws_keys_table"),
                            Button(
                                action_label(tr("Refresh key pairs"), "r"),
                                id="btn_aws_refresh_keys",
                                classes="hidden",
                            ),
                            Static(tr("[bold]Select subnet[/bold]"), classes="section_header"),
                            Static(
                                tr(
                                    "[dim]VPC subnet for network placement. Choose one in "
                                    "the availability zone you want. A public subnet gives "
                                    "the instance a public IP automatically (depending on "
                                    "the subnet's auto-assign setting).[/dim]"
                                ),
                                classes="note",
                            ),
                            RedrawnTable(id="aws_subnets_table"),
                            Static(tr("[bold]Select security group[/bold]"),
                                   classes="section_header"),
                            Static(
                                tr(
                                    "[dim]The security group controls inbound/outbound "
                                    "firewall rules. Only one group is supported here; "
                                    "you can attach additional groups from the console "
                                    "after launch.[/dim]"
                                ),
                                classes="note",
                            ),
                            RedrawnTable(id="aws_sg_table"),
                            classes="compute-form-section",
                        ),
                        classes="compute-catalog-column",
                    ),
                    classes="compute-decision-workspace",
                ),
                Vertical(
                    Static(
                        tr(
                            "Review the selected configuration in the confirmation "
                            "dialog before launch."
                        ),
                        classes="compute-review-note",
                    ),
                    Horizontal(
                        Button(action_label(tr("Launch"), "ctrl+s"), variant="primary",
                               id="btn_aws_create_submit"),
                        Button(tr("Back"), variant="default",
                               id="btn_aws_create_back"),
                        id="aws_create_actions",
                    ),
                    classes="compute-submit-region",
                ),
                id="aws_create_container",
                classes="workspace-content compute-form-content compute-workflow",
            )
        yield Footer()

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def on_mount(self) -> None:
        self._setup_tables()
        picker = self.query_one("#aws_create_account", AccountPicker)
        self._account = picker.account
        show_account_labels(picker)

        svc = getattr(self.app, "aws_service", None)
        if svc is None:
            try:
                self.query_one(
                    "#aws_create_container", ScrollableContainer,
                ).mount(
                    Static(
                        tr(
                            "[$text-error]AWS is not configured. Ensure boto3 credentials "
                            "are available (env vars, {path}, or an IAM role) "
                            "and restart Servonaut.[/$text-error]",
                            path="~/.aws/",
                        ),
                        id="aws_not_configured_error",
                    )
                )
            except Exception:  # pragma: no cover - defensive
                pass
            try:
                self.query_one("#btn_aws_create_submit", Button).disabled = True
            except Exception:  # pragma: no cover - defensive
                pass
            return

        self.run_worker(
            self._load_regions(),
            exclusive=True,
            name="aws_create_load_regions",
        )

    # ------------------------------------------------------------------
    # Table setup
    # ------------------------------------------------------------------

    def _setup_tables(self) -> None:
        regions_tbl = self.query_one("#aws_regions_table", DataTable)
        regions_tbl.add_columns(tr("Region"))
        regions_tbl.cursor_type = "row"

        amis_tbl = self.query_one("#aws_amis_table", DataTable)
        amis_tbl.add_columns(
            # TRANSLATORS: "Virt" is the virtualization type of a machine image.
            tr("AMI ID"), tr("Name"), tr("Arch"), tr("Virt"), tr("Created"),
        )
        amis_tbl.cursor_type = "row"

        types_tbl = self.query_one("#aws_types_table", DataTable)
        types_tbl.add_columns(tr("Type"), tr("vCPUs"), tr("RAM (MiB)"))
        types_tbl.cursor_type = "row"

        keys_tbl = self.query_one("#aws_keys_table", DataTable)
        keys_tbl.add_columns(tr("Key name"), tr("ID"), tr("Fingerprint"))
        keys_tbl.cursor_type = "row"

        subnets_tbl = self.query_one("#aws_subnets_table", DataTable)
        subnets_tbl.add_columns(
            # TRANSLATORS: "AZ" is short for availability zone.
            tr("Subnet ID"), tr("VPC"), tr("AZ"), tr("CIDR"), tr("Free IPs"),
        )
        subnets_tbl.cursor_type = "row"

        sg_tbl = self.query_one("#aws_sg_table", DataTable)
        sg_tbl.add_columns(tr("Group ID"), tr("Name"), tr("Description"), tr("VPC"))
        sg_tbl.cursor_type = "row"

    # ------------------------------------------------------------------
    # Loaders
    # ------------------------------------------------------------------

    def _service(self):
        """The chosen account's AWSService.

        Raises:
            UnknownAccountError: The account was removed in Settings.
        """
        return account_service(self.app, "aws", self._account)

    async def _load_regions(self) -> None:
        tbl = self.query_one("#aws_regions_table", DataTable)
        tbl.clear()
        self._regions = []
        # Resolve the configured default region first — it doubles as the
        # bootstrap region for the describe_regions client, so region listing
        # works even when no ambient AWS_DEFAULT_REGION is set.
        default_region = ""
        try:
            default_region = (
                self.app.config_manager.get().aws.default_region or ""
            )
        except Exception:
            pass
        try:
            svc = self._service()
            with self._read_loading.running(tr("Loading regions…")):
                self._regions = await svc.list_regions(
                    bootstrap_region=default_region or "us-east-1"
                )
            for region in self._regions:
                tbl.add_row(region, key=region)
            # Pre-select default region from config
            self._preselect_default(tbl, self._regions, default_region)
            if self._regions:
                selected_region = self._regions[tbl.cursor_row]
                self._load_region_dependents(selected_region)
        except Exception as exc:
            logger.error("Failed to load AWS regions: %s", exc)
            exc_msg = str(exc)
            if self.app.demo_mode and self.app.redaction_service:
                exc_msg = self.app.redaction_service.scrub_stream(exc_msg)
            self.notify(
                tr("Could not load regions: {error}", error=exc_msg),
                severity="error", markup=False,
            )

    def _load_region_dependents(self, region: str) -> None:
        """Fire all region-scoped loaders in exclusive named groups.

        Once per account and region: asking again for the tables already
        loading (or loaded) for them does nothing.
        """
        if not region or self._dependents_for == (self._account, region):
            return
        self._dependents_for = (self._account, region)
        ami_filter = ""
        try:
            ami_filter = self.query_one(
                "#aws_input_ami_search", Input,
            ).value.strip()
        except Exception:
            pass
        self.run_worker(
            self._load_amis(region, name_filter=ami_filter),
            group="aws_create_amis",
            exclusive=True,
            name="aws_create_load_amis",
        )
        self.run_worker(
            self._load_instance_types(region),
            group="aws_create_types",
            exclusive=True,
            name="aws_create_load_types",
        )
        self.run_worker(
            self._load_key_pairs(region),
            group="aws_create_keys",
            exclusive=True,
            name="aws_create_load_keys",
        )
        self.run_worker(
            self._load_subnets(region),
            group="aws_create_subnets",
            exclusive=True,
            name="aws_create_load_subnets",
        )
        self.run_worker(
            self._load_security_groups(region),
            group="aws_create_sgs",
            exclusive=True,
            name="aws_create_load_sgs",
        )

    async def _load_amis(self, region: str, name_filter: str = "") -> None:
        tbl = self.query_one("#aws_amis_table", DataTable)
        tbl.clear()
        self._amis = []
        if not region:
            return
        try:
            svc = self._service()
            with self._read_loading.running(tr("Loading images…")):
                self._amis = await svc.list_amis(region, name_filter=name_filter)
            for ami in self._amis:
                tbl.add_row(
                    escape_cell(ami.get("image_id", "")),
                    escape_cell(ami.get("name", "")),
                    escape_cell(ami.get("architecture", "")),
                    escape_cell(ami.get("virtualization_type", "")),
                    escape_cell((ami.get("creation_date", "") or "")[:10]),
                    key=ami.get("image_id", ""),
                )
            if self._amis:
                tbl.move_cursor(row=0)
        except Exception as exc:
            logger.error("Failed to load AMIs for %s: %s", region, exc)
            exc_msg = str(exc)
            if self.app.demo_mode and self.app.redaction_service:
                exc_msg = self.app.redaction_service.scrub_stream(exc_msg)
            self.notify(
                tr("Could not load AMIs: {error}", error=exc_msg),
                severity="error", markup=False,
            )

    async def _load_instance_types(self, region: str) -> None:
        tbl = self.query_one("#aws_types_table", DataTable)
        tbl.clear()
        self._instance_types = []
        if not region:
            return
        try:
            svc = self._service()
            with self._read_loading.running(tr("Loading server types…")):
                self._instance_types = await svc.list_instance_types(region)
            for it in self._instance_types:
                tbl.add_row(
                    escape_cell(it.get("instance_type", "")),
                    str(it.get("vcpus", "")),
                    str(it.get("memory_mib", "")),
                    key=it.get("instance_type", ""),
                )
            if self._instance_types:
                tbl.move_cursor(row=0)
        except Exception as exc:
            logger.error(
                "Failed to load instance types for %s: %s", region, exc,
            )
            exc_msg = str(exc)
            if self.app.demo_mode and self.app.redaction_service:
                exc_msg = self.app.redaction_service.scrub_stream(exc_msg)
            self.notify(
                tr("Could not load instance types: {error}", error=exc_msg),
                severity="error", markup=False,
            )

    async def _load_key_pairs(self, region: str) -> None:
        tbl = self.query_one("#aws_keys_table", DataTable)
        hint = self.query_one("#aws_keys_hint", Static)
        refresh_btn = self.query_one("#btn_aws_refresh_keys", Button)
        tbl.clear()
        self._key_pairs = []
        hint.update("")
        hint.add_class("hidden")
        hint.display = False
        refresh_btn.add_class("hidden")
        refresh_btn.display = False
        if not region:
            return
        try:
            svc = self._service()
            with self._read_loading.running(tr("Loading SSH keys…")):
                self._key_pairs = await svc.list_key_pairs(region)
            self._render_key_pairs()
            # Pre-select using the default SSH key config from general SSH
            # settings (heuristic: if only one key, auto-select it).
            if self._key_pairs:
                tbl.move_cursor(row=0)
            else:
                hint.update(
                    self._demo_text(tr(
                        "[$text-warning]No EC2 key pairs found in {region}. "
                        "Create one in the AWS EC2 console, then click "
                        "Refresh key pairs.[/$text-warning]",
                        region=region,
                    ))
                )
                hint.remove_class("hidden")
                hint.display = True
                refresh_btn.remove_class("hidden")
                refresh_btn.display = True
        except Exception as exc:
            logger.error("Failed to load key pairs for %s: %s", region, exc)
            exc_msg = str(exc)
            if self.app.demo_mode and self.app.redaction_service:
                exc_msg = self.app.redaction_service.scrub_stream(exc_msg)
            self.notify(
                tr("Could not load key pairs: {error}", error=exc_msg),
                severity="error", markup=False,
            )

    def _render_key_pairs(self) -> None:
        """Draw the listed key pairs; names, ids and fingerprints are stand-ins in demo mode."""
        table = self.query_one("#aws_keys_table", DataTable)
        table.clear()
        for kp in self._key_pairs:
            fingerprint = display_fingerprint(self.app, kp.get("fingerprint", "") or "")
            table.add_row(
                escape_cell(self._demo_key_name(kp.get("key_name", ""))),
                escape_cell(display_key_id(self.app, kp.get("key_pair_id", ""))),
                escape_cell(fingerprint[:32]),
                key=kp.get("key_name", ""),
            )

    def refresh_after_demo_toggle(self) -> None:
        table = self.query_one("#aws_keys_table", DataTable)
        selected = table.cursor_row
        self._render_key_pairs()
        if 0 <= selected < len(self._key_pairs):
            table.move_cursor(row=selected)

    async def _load_subnets(self, region: str) -> None:
        tbl = self.query_one("#aws_subnets_table", DataTable)
        tbl.clear()
        self._subnets = []
        if not region:
            return
        try:
            svc = self._service()
            with self._read_loading.running(tr("Loading subnets…")):
                self._subnets = await svc.list_subnets(region)
            for sn in self._subnets:
                tbl.add_row(
                    escape_cell(sn.get("subnet_id", "")),
                    escape_cell(sn.get("vpc_id", "")),
                    escape_cell(sn.get("availability_zone", "")),
                    escape_cell(sn.get("cidr_block", "")),
                    str(sn.get("available_ip_count", "")),
                    key=sn.get("subnet_id", ""),
                )
            if self._subnets:
                tbl.move_cursor(row=0)
        except Exception as exc:
            logger.error("Failed to load subnets for %s: %s", region, exc)
            exc_msg = str(exc)
            if self.app.demo_mode and self.app.redaction_service:
                exc_msg = self.app.redaction_service.scrub_stream(exc_msg)
            self.notify(
                tr("Could not load subnets: {error}", error=exc_msg),
                severity="error", markup=False,
            )

    async def _load_security_groups(self, region: str) -> None:
        tbl = self.query_one("#aws_sg_table", DataTable)
        tbl.clear()
        self._security_groups = []
        if not region:
            return
        try:
            svc = self._service()
            with self._read_loading.running(tr("Loading security groups…")):
                self._security_groups = await svc.list_security_groups(region)
            for sg in self._security_groups:
                tbl.add_row(
                    escape_cell(sg.get("group_id", "")),
                    escape_cell(self._demo_name(sg.get("group_name", ""))),
                    escape_cell(self._demo_text(sg.get("description", ""))[:60]),
                    escape_cell(sg.get("vpc_id", "")),
                    key=sg.get("group_id", ""),
                )
            if self._security_groups:
                tbl.move_cursor(row=0)
        except Exception as exc:
            logger.error(
                "Failed to load security groups for %s: %s", region, exc,
            )
            exc_msg = str(exc)
            if self.app.demo_mode and self.app.redaction_service:
                exc_msg = self.app.redaction_service.scrub_stream(exc_msg)
            self.notify(
                tr("Could not load security groups: {error}", error=exc_msg),
                severity="error", markup=False,
            )

    # ------------------------------------------------------------------
    # Event handlers
    # ------------------------------------------------------------------

    def on_account_picker_changed(self, event: AccountPicker.Changed) -> None:
        """Reload everything for the newly chosen account.

        Regions, AMIs, key pairs, subnets and security groups all belong to
        an account; nothing listed for the previous one may stay selectable.
        """
        self._account = event.account
        if self._ami_search_timer is not None:
            try:
                self._ami_search_timer.stop()
            except Exception:
                pass
            self._ami_search_timer = None
        for group in _DEPENDENT_GROUPS:
            self.workers.cancel_group(self, group)
        self._dependents_for = None
        for table_id in (
            "aws_regions_table", "aws_amis_table", "aws_types_table",
            "aws_keys_table", "aws_subnets_table", "aws_sg_table",
        ):
            self.query_one(f"#{table_id}", DataTable).clear()
        self._regions = []
        self._amis = []
        self._instance_types = []
        self._key_pairs = []
        self._subnets = []
        self._security_groups = []
        self.run_worker(
            self._load_regions(),
            exclusive=True,
            name="aws_create_load_regions",
        )

    def on_data_table_row_highlighted(
        self, event: DataTable.RowHighlighted,
    ) -> None:
        """Reload dependent tables when the region row changes."""
        if event.data_table.id == "aws_regions_table":
            row = event.data_table.cursor_row
            if 0 <= row < len(self._regions):
                self._load_region_dependents(self._regions[row])

    def on_input_changed(self, event: Input.Changed) -> None:
        """Debounce AMI search: fires ~400 ms after the user stops typing."""
        if event.input.id != "aws_input_ami_search":
            return
        # Cancel any pending timer so rapid keystrokes don't each trigger a call.
        if self._ami_search_timer is not None:
            try:
                self._ami_search_timer.stop()
            except Exception:
                pass
            self._ami_search_timer = None
        query = event.value.strip()
        region = self._current_region()
        if not region:
            return

        def _fire_search() -> None:
            self._ami_search_timer = None
            self.run_worker(
                self._load_amis(region, name_filter=query),
                group="aws_create_amis",
                exclusive=True,
                name="aws_create_ami_search",
            )

        self._ami_search_timer = self.set_timer(_AMI_SEARCH_DEBOUNCE_S, _fire_search)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        # ``_on_create`` calls ``push_screen_wait`` for the confirm modal,
        # which Textual 8.x requires to run inside a worker — not just an
        # async handler — otherwise it raises ``NoActiveWorker``.
        if event.button.id == "btn_aws_create_back":
            self.action_back()
        elif event.button.id == "btn_aws_refresh_keys":
            region = self._current_region()
            if region:
                self.run_worker(
                    self._load_key_pairs(region),
                    group="aws_create_keys",
                    exclusive=True,
                    name="aws_create_load_keys",
                )
            else:
                self.notify(tr("Select a region first."), severity="warning", markup=False)
        elif event.button.id == "btn_aws_create_submit":
            self.run_worker(
                self._on_create(),
                exclusive=True,
                name="aws_create_submit",
            )

    # Demo mode: key-pair names, security-group names and their free-text
    # descriptions are operator-authored identifiers; the table keys stay
    # raw so a launch still targets the real resource.
    def _demo_key_name(self, value: str) -> str:
        if self.app.demo_mode and self.app.redaction_service:
            return self.app.redaction_service.redact_key_name(value)
        return value

    def _demo_name(self, value: str) -> str:
        if self.app.demo_mode and self.app.redaction_service:
            return self.app.redaction_service.redact_name(value)
        return value

    def _demo_text(self, value: str) -> str:
        if self.app.demo_mode and self.app.redaction_service:
            return self.app.redaction_service.scrub_stream(value)
        return value

    def action_back(self) -> None:
        self.app.pop_screen()

    # ------------------------------------------------------------------
    # Create flow
    # ------------------------------------------------------------------

    def _current_region(self) -> Optional[str]:
        """Return the currently selected region string, or None."""
        try:
            tbl = self.query_one("#aws_regions_table", DataTable)
            row = tbl.cursor_row
            if 0 <= row < len(self._regions):
                return self._regions[row]
        except Exception:
            pass
        return None

    async def _on_create(self) -> None:
        """Validate all selections, confirm, call AWSService.run_instances."""
        # ------ required text field ------
        name = self.query_one("#aws_input_name", Input).value.strip()
        if not name:
            self.notify(
                tr("Please enter an instance name."),
                severity="warning", markup=False,
            )
            return

        # ------ region ------
        region = self._current_region()
        if not region:
            self.notify(
                tr("Please select a region."),
                severity="warning", markup=False,
            )
            return

        # ------ AMI ------
        ami_row = self.query_one("#aws_amis_table", DataTable).cursor_row
        if ami_row < 0 or ami_row >= len(self._amis):
            self.notify(
                tr("Please select an AMI."), severity="warning", markup=False,
            )
            return

        # ------ instance type ------
        type_row = self.query_one("#aws_types_table", DataTable).cursor_row
        if type_row < 0 or type_row >= len(self._instance_types):
            self.notify(
                tr("Please select an instance type."),
                severity="warning", markup=False,
            )
            return

        # ------ key pair ------
        key_row = self.query_one("#aws_keys_table", DataTable).cursor_row
        if key_row < 0 or key_row >= len(self._key_pairs):
            self.notify(
                tr("Please select a key pair."),
                severity="warning", markup=False,
            )
            return

        # ------ subnet ------
        subnet_row = self.query_one("#aws_subnets_table", DataTable).cursor_row
        if subnet_row < 0 or subnet_row >= len(self._subnets):
            self.notify(
                tr("Please select a subnet."),
                severity="warning", markup=False,
            )
            return

        # ------ security group ------
        sg_row = self.query_one("#aws_sg_table", DataTable).cursor_row
        if sg_row < 0 or sg_row >= len(self._security_groups):
            self.notify(
                tr("Please select a security group."),
                severity="warning", markup=False,
            )
            return

        # ------ extract selected data ------
        ami = self._amis[ami_row]
        instance_type = self._instance_types[type_row]
        key_pair = self._key_pairs[key_row]
        subnet = self._subnets[subnet_row]
        sg = self._security_groups[sg_row]

        ami_id = ami.get("image_id", "")
        type_name = instance_type.get("instance_type", "")
        key_name = key_pair.get("key_name", "")
        subnet_id = subnet.get("subnet_id", "")
        sg_id = sg.get("group_id", "")

        # ------ confirm modal ------
        from servonaut.screens.confirm_action import ConfirmActionScreen

        # With several accounts, say which one gets billed.
        values = {
            "server": name, "region": region, "type": type_name, "ami": ami_id,
            "key": key_name, "subnet": subnet_id, "group": sg_id,
        }
        holes = {key: f"${{{key}}}" for key in values}
        if len(provider_accounts(self.app, "aws")) > 1:
            values["account"] = shown_label(self.app, self._account)
            question = tr(
                "Launch [bold]{server}[/bold] in [bold]{account}[/bold], [bold]{region}[/bold] "
                "as [bold]{type}[/bold] with AMI [bold]{ami}[/bold], key [bold]{key}[/bold], "
                "subnet [bold]{subnet}[/bold], SG [bold]{group}[/bold].",
                account="${account}",
                **holes,
            )
        else:
            question = tr(
                "Launch [bold]{server}[/bold] in [bold]{region}[/bold] "
                "as [bold]{type}[/bold] with AMI [bold]{ami}[/bold], key [bold]{key}[/bold], "
                "subnet [bold]{subnet}[/bold], SG [bold]{group}[/bold].",
                **holes,
            )
        confirmed = await self.app.push_screen_wait(
            ConfirmActionScreen(
                title=tr("Launch EC2 instance"),
                description=message_content(question, **values),
                consequences=[
                    tr("EC2 billing starts immediately once the instance reaches running state"),
                    tr("Charges continue until the instance is stopped or terminated"),
                    tr("Data on instance-store volumes is lost on stop/terminate"),
                ],
                confirm_text="launch",
                action_label=tr("Launch instance"),
                severity="warning",
            )
        )

        if not confirmed:
            return

        try:
            svc = self._service()
        except UnknownAccountError as exc:
            self.notify(str(exc), severity="error", markup=False)
            return
        if svc is None:
            self.notify(
                tr("AWS service is not available."),
                severity="error", markup=False,
            )
            return

        submit_btn: Optional[Button] = None
        try:
            submit_btn = self.query_one("#btn_aws_create_submit", Button)
            submit_btn.disabled = True
        except Exception:
            pass

        try:
            new_instances = await svc.run_instances(
                region=region,
                ami_id=ami_id,
                instance_type=type_name,
                key_name=key_name,
                subnet_id=subnet_id,
                security_group_ids=[sg_id],
                name_tag=name,
                count=1,
            )
        except Exception as exc:
            logger.error("EC2 launch failed: %s", exc)
            exc_msg = str(exc)
            if self.app.demo_mode and self.app.redaction_service:
                exc_msg = self.app.redaction_service.scrub_stream(exc_msg)
            self.notify(
                tr("Launch failed: {error}", error=exc_msg),
                severity="error", markup=False,
            )
            if submit_btn is not None:
                submit_btn.disabled = False
            return

        # ------ audit ------
        audit = getattr(self.app, "aws_audit", None)
        if audit is not None:
            try:
                launched_ids = [i.get("id", "") for i in new_instances]
                audit.log_action(
                    action="run_instances",
                    target=",".join(launched_ids),
                    details=with_account(self.app, "aws", self._account, {
                        "region": region,
                        "ami_id": ami_id,
                        "instance_type": type_name,
                        "key_name": key_name,
                        "subnet_id": subnet_id,
                        "security_group_ids": [sg_id],
                        "name_tag": name,
                    }),
                    confirmed=True,
                )
            except Exception as exc:  # pragma: no cover - defensive
                logger.error("Failed to write AWS audit row: %s", exc)

        launched_id = new_instances[0].get("id", "") if new_instances else ""
        if launched_id:
            notice = tr(
                "Instance '{name}' launching (ID: {identifier}). Refreshing instance list…",
                name=name,
                identifier=launched_id,
            )
        else:
            notice = tr("Instance '{name}' launching. Refreshing instance list…", name=name)
        self.notify(notice, severity="information", markup=False)

        # Refresh the manager's list so the new instance appears without
        # the user having to press R. Best-effort — failures here don't
        # undo the launch.
        try:
            await self._refresh_instances_after_create()
        except Exception as exc:
            logger.warning("Post-launch instance refresh failed: %s", exc)

        self.dismiss_when_shown(True)

    async def _refresh_instances_after_create(self) -> None:
        """Re-merge AWS instances into ``app.instances`` after launch.

        Mirrors the merge pattern used by ``HetznerCreateScreen`` —
        non-AWS rows are preserved, the AWS slice is replaced with a
        fresh fetch of every AWS account (the slice holds them all, so
        one account's rows alone would drop the others).
        """
        fleet = inventory(self.app, "aws")
        if fleet is None:
            return
        new_aws = await fleet.fetch_instances_cached(force_refresh=True)
        # Keeps the real rows aside and lists them redacted in demo mode.
        replace_instances(self.app, "aws", new_aws)
        reconcile_team_memory(self.app)

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _preselect_default(
        tbl: DataTable, rows: List[str], default: str,
    ) -> None:
        """Move the cursor to the row whose value matches *default*.

        No-op when the default is empty, the list is empty, or the default
        does not match any row.
        """
        if not default or not rows:
            return
        for idx, value in enumerate(rows):
            if value == default:
                tbl.move_cursor(row=idx)
                return
