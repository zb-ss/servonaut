"""Wizard screen for creating a new OVH Public Cloud instance.

With several OVH accounts configured, an account picker comes first: the
project, regions, flavors, images and SSH keys are the chosen account's,
and the instance is created there.
"""

from __future__ import annotations

import asyncio
import logging
from typing import List, Optional, TYPE_CHECKING


from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, ScrollableContainer, Vertical
from textual.widgets import (
    Button, DataTable, Footer, Input, Select, Static,
)

from servonaut.i18n import tr, trc
from servonaut.utils.provider_errors import describe_provider_error
from servonaut.screens._busy_work import BusyWork
from servonaut.utils.markup import cell, message_content
from servonaut.screens._binding_guard import check_action_passthrough
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.screens._close_when_shown import CloseWhenShownMixin
from servonaut.screens._demo_resolve import replace_instances
from servonaut.screens._provider_accounts import (
    UnknownAccountError,
    account_settings,
    inventory,
    ovh_services,
    provider_accounts,
    registry_for,
    show_account_labels,
    shown_label,
    with_account,
)
from servonaut.widgets.account_picker import AccountPicker
from servonaut.widgets.action_button import action_label
from servonaut.widgets.busy_indicator import BusyIndicator
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen
from servonaut.widgets.redrawn_table import RedrawnTable

if TYPE_CHECKING:
    from servonaut.app import ServonautApp

logger = logging.getLogger(__name__)


def _price_label(price: str, currency: str) -> str:
    """Return a price cell, adding the currency code only when it is missing."""
    if not price:
        return "—"
    if not currency:
        return price
    if any(c in price for c in "€$£¥"):
        return price
    if currency.lower() in price.lower():
        return price
    return f"{price} {currency}"


class OVHCloudCreateScreen(CloseWhenShownMixin, ButtonKeysMixin, WorkspaceScreen):
    """Wizard for creating a new OVH Public Cloud instance.

    Lets the user choose a flavor, OS image, and optional SSH key, then
    confirms before billing begins.
    """

    CHAT_REFLOW = True
    # Container padding and scrollbar plus the name, region and docked
    # Create / Back controls beside the chat column (as the Hetzner wizard).
    CHAT_MIN_CONTENT_WIDTH = 56
    # Stack identity and catalogs when their native controls need the width.
    CONTENT_NARROW_WIDTH = 88

    BINDINGS = [
        Binding("escape", "back", tr("Back"), show=True),
        Binding("ctrl+s", "press_button('btn_create')", tr("Create"), show=True),
        Binding("ctrl+r", "press_button('btn_ovh_register_key')", tr("Register key"), show=True),
    ]

    # Label of the chosen account; "" is the default account.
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

    def __init__(self, account: Optional[str] = None) -> None:
        super().__init__()
        self._read_loading = BusyWork(self, "#read_loading")
        self._account = account or ""
        self._project_id: str = ""
        self._flavors: List[dict] = []
        self._images: List[dict] = []
        self._keys: List[dict] = []

    # ------------------------------------------------------------------
    # Compose
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls(tr("Create OVH server"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            yield ScrollableContainer(
                BusyIndicator(id="read_loading", classes="read-loading"),
                Vertical(
                    Static(
                        tr("Create cloud instance"),
                        id="cloud_create_title",
                        classes="screen-title",
                    ),
                    Static(
                        tr(
                            "OVHcloud Public Cloud: select a region to load its flavors "
                            "and images."
                        ),
                        classes="compute-form-context",
                    ),
                    classes="compute-workflow-heading",
                ),
                Horizontal(
                    Vertical(
                        Static(tr("Account and location"), classes="compute-section-title"),
                        AccountPicker.for_provider(
                            registry_for(self.app, "ovh"), "ovh",
                            value=self._account or None, id="cloud_create_account",
                        ),
                        Static(tr("[bold]Instance name[/bold]"), classes="section_header"),
                        Static(
                            tr(
                                "[dim]Display name for the new instance — appears in the "
                                "OVH console and Servonaut's instance list.[/dim]"
                            ),
                            classes="note",
                        ),
                        Input(placeholder=tr("e.g. web-prod-1"), id="input_name"),
                        Static(tr("[bold]Region[/bold]"), classes="section_header"),
                        Static(
                            tr(
                                "[dim]OVH datacenter code that hosts the instance. "
                                "Pick a region first — flavors and images load "
                                "filtered to it. Full datacenter list at "
                                "{url}.[/dim]",
                                url="ovhcloud.com/en/about-us/data-centers/",
                            ),
                            classes="note",
                        ),
                        Select(
                            options=[],
                            id="input_region",
                            prompt=tr("Loading regions…"),
                            allow_blank=True,
                        ),
                        classes="compute-form-section compute-identity-section",
                    ),
                    Vertical(
                        Vertical(
                            Static(tr("Compute and image"), classes="compute-section-title"),
                            Static(tr("[bold]Select flavor[/bold]"), classes="section_header"),
                            RedrawnTable(id="flavors_table"),
                            Static(tr("[bold]Select image[/bold]"), classes="section_header"),
                            RedrawnTable(id="images_table"),
                            classes="compute-form-section",
                        ),
                        Vertical(
                            Static(tr("Server access"), classes="compute-section-title"),
                            Static(tr("[bold]SSH key (optional)[/bold]"), classes="section_header"),
                            Static("", id="keys_hint", classes="note hidden"),
                            RedrawnTable(id="keys_table"),
                            Button(
                                action_label(tr("Register SSH key"), "ctrl+r"),
                                id="btn_ovh_register_key",
                            ),
                            classes="compute-form-section",
                        ),
                        classes="compute-catalog-column",
                    ),
                    classes="compute-decision-workspace",
                ),
                Vertical(
                    Static(
                        tr(
                            "Review the selected configuration and available pricing "
                            "before confirming."
                        ),
                        classes="compute-review-note",
                    ),
                    Horizontal(
                        Button(action_label(tr("Create instance"), "ctrl+s"), variant="primary", id="btn_create"),
                        Button(tr("Back"), variant="default", id="btn_back"),
                        id="cloud_create_actions",
                    ),
                    classes="compute-submit-region",
                ),
                id="cloud_create_container",
                classes="workspace-content compute-form-content compute-workflow",
            )
        yield Footer()

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def on_mount(self) -> None:
        self._setup_tables()
        picker = self.query_one("#cloud_create_account", AccountPicker)
        self._account = picker.account
        show_account_labels(picker)
        self._load_account()

    def _load_account(self) -> None:
        """Load the chosen account's first project into the wizard."""
        try:
            settings = account_settings(self.app, "ovh", self._account)
        except UnknownAccountError as exc:
            self.notify(str(exc), severity="error", markup=False)
            return
        project_ids: List[str] = getattr(settings, "cloud_project_ids", [])
        # Shown once, and gone when another account has a project.
        shown_errors = list(self.query("#no_project_error"))

        if not project_ids:
            if shown_errors:
                return
            self.query_one("#cloud_create_container", ScrollableContainer).mount(
                Static(
                    tr(
                        "[$text-error]No OVH cloud project IDs configured. "
                        "Add them in Settings under OVH.[/$text-error]"
                    ),
                    id="no_project_error",
                )
            )
            return

        for error in shown_errors:
            error.remove()
        # Use the first configured project for the wizard.
        self._project_id = project_ids[0]

        # Region first — once it resolves, the on_select_changed
        # handler kicks off the flavors / images loaders filtered to
        # the picked region. SSH keys are project-scoped (no region
        # binding) so they can load in parallel. A group per loader lets
        # an account switch cancel the loads of the previous account.
        self.run_worker(self._load_regions(), group="ovh_create_regions", exclusive=True)
        self.run_worker(self._load_keys(), group="ovh_create_keys", exclusive=True)

    def on_account_picker_changed(self, event: AccountPicker.Changed) -> None:
        """Another account was picked: the wizard starts over in its project."""
        self._account = event.account
        self._project_id = ""
        for group in (
            "ovh_create_regions", "ovh_create_keys",
            "ovh_create_flavors", "ovh_create_images",
        ):
            self.workers.cancel_group(self, group)
        self._flavors, self._images, self._keys = [], [], []
        for selector in ("#flavors_table", "#images_table", "#keys_table"):
            self.query_one(selector, DataTable).clear()
        hint = self.query_one("#keys_hint", Static)
        hint.set_class(True, "hidden")
        hint.display = False
        region = self.query_one("#input_region", Select)
        region.set_options([])
        self._load_account()

    def _cloud_service(self):
        """The chosen account's Public Cloud service (None when unavailable)."""
        try:
            return ovh_services(self.app, self._account).cloud
        except UnknownAccountError:
            return None

    # ------------------------------------------------------------------
    # Table setup
    # ------------------------------------------------------------------

    def _setup_tables(self) -> None:
        flavors_tbl = self.query_one("#flavors_table", DataTable)
        flavors_tbl.add_columns(
            tr("Name"), tr("vCPUs"), tr("RAM (GiB)"), tr("Disk (GB)"),
            tr("Region"), tr("Hourly"), tr("Monthly"),
        )
        flavors_tbl.cursor_type = "row"

        images_tbl = self.query_one("#images_table", DataTable)
        images_tbl.add_columns(tr("Name"), tr("OS type"), tr("Min disk"), tr("Region"))
        images_tbl.cursor_type = "row"

        keys_tbl = self.query_one("#keys_table", DataTable)
        keys_tbl.add_columns(tr("Name"), tr("ID"))
        keys_tbl.cursor_type = "row"

    # ------------------------------------------------------------------
    # Workers
    # ------------------------------------------------------------------

    async def _load_regions(self) -> None:
        svc = self._cloud_service()
        sel = self.query_one("#input_region", Select)
        if svc is None:
            self.notify(tr("OVH Cloud service not available."), severity="error")
            return
        # Fetch the region list AND the project-wide flavor list in
        # parallel — the latter lets us hide regions with zero
        # deployable flavors so the user doesn't pick a dead zone and
        # see an empty table.
        try:
            with self._read_loading.running(tr('Loading regions…')):
                regions, all_flavors = await asyncio.gather(
                    svc.list_regions(self._project_id),
                    svc.list_flavors(self._project_id),
                    return_exceptions=False,
                )
        except Exception as exc:
            logger.error("Failed to load regions: %s", exc)
            self.notify(
                tr("Error loading regions: {error}", error=describe_provider_error(exc)),
                severity="error", markup=False,
            )
            return

        if not regions:
            sel.set_options([])
            sel.value = Select.NULL
            self.notify(
                tr(
                    "No regions returned for this project — check OVH "
                    "credentials and that the project has Public Cloud "
                    "enabled."
                ),
                severity="warning", markup=False,
            )
            return

        # Set of regions that carry at least one deployable flavor.
        # OVH ``available=false`` flavors are catalogue placeholders
        # for capacity/withdrawn SKUs; filtering them out prevents
        # ghost regions from appearing in the picker.
        available_regions = {
            f.get("region") for f in (all_flavors or [])
            if f.get("region") and f.get("available", True)
        }
        filtered = [r for r in regions if r in available_regions]

        # Defensive fallback: if the flavor fetch returned an empty
        # set (older API or transient hiccup), don't filter at all —
        # better to show the raw region list than an empty picker.
        if not filtered:
            filtered = regions
            logger.warning(
                "OVH flavor fetch returned no regions; falling back "
                "to unfiltered region list."
            )

        # Render each option as ``GRA11 — Gravelines, France`` so the
        # user picks by location rather than by cryptic code; the value
        # stays as the raw code so the API call is unchanged.
        from servonaut.services.ovh_cloud_service import (
            format_ovh_region_label,
        )
        sel.set_options(
            [(format_ovh_region_label(r), r) for r in filtered]
        )
        # Default to the first region; on_select_changed picks it up
        # and loads the filtered flavors / images.
        sel.value = filtered[0]

    async def _load_flavors(self, region: str) -> None:
        svc = self._cloud_service()
        tbl = self.query_one("#flavors_table", DataTable)
        tbl.clear()
        self._flavors = []
        if svc is None or not region:
            return
        try:
            with self._read_loading.running(tr('Loading flavors…')):
                raw_flavors = await svc.list_flavors(
                    self._project_id, region=region,
                )
            # Hide ``available=false`` flavors — they're catalogue
            # placeholders the user can't deploy. ``True`` is the
            # default so older API responses without the flag aren't
            # accidentally filtered out.
            self._flavors = [
                f for f in raw_flavors if f.get("available", True)
            ]
            for flavor in self._flavors:
                # OVH's flavor API supplies RAM in GiB, not MiB.
                ram_gib = flavor.get("ram", 0)
                hourly = flavor.get("hourly_price") or ""
                monthly = flavor.get("monthly_price") or ""
                currency = flavor.get("currency") or ""
                # ``text`` from OVH is pre-formatted (e.g. "0.0086€");
                # bare numerics get a currency suffix here so the
                # column is unambiguous regardless of API shape.
                hourly_label = _price_label(hourly, currency)
                monthly_label = _price_label(monthly, currency)
                tbl.add_row(
                    cell(flavor.get("name", "")),
                    str(flavor.get("vcpus", "")),
                    str(ram_gib),
                    str(flavor.get("disk", "")),
                    cell(flavor.get("region", "") or "—"),
                    hourly_label,
                    monthly_label,
                )
            # Default cursor on the first row so the user sees a
            # selection without having to click — a region change
            # otherwise leaves the table cursor stranded on a row
            # index that no longer exists in the new data set.
            if self._flavors:
                tbl.move_cursor(row=0)
        except Exception as exc:
            logger.error("Failed to load flavors: %s", exc)
            self.notify(
                tr("Error loading flavors: {error}", error=describe_provider_error(exc)),
                severity="error", markup=False,
            )

    async def _load_images(self, region: str) -> None:
        svc = self._cloud_service()
        tbl = self.query_one("#images_table", DataTable)
        tbl.clear()
        self._images = []
        if svc is None or not region:
            return
        try:
            # Pull region-bound images AND any region-less ("shared")
            # ones — those are usable regardless of the picked region.
            with self._read_loading.running(tr('Loading images…')):
                region_images = await svc.list_images(
                    self._project_id, region=region,
                )
                all_images = await svc.list_images(self._project_id)
            shared_images = [
                img for img in all_images
                if not (img.get("region") or "")
            ]
            self._images = list(region_images) + shared_images
            for image in self._images:
                tbl.add_row(
                    cell(image.get("name", "")),
                    cell(image.get("os_type", "")),
                    cell(image.get("min_disk", "")),
                    cell(image.get("region", "") or trc("image region", "any")),
                )
            if self._images:
                tbl.move_cursor(row=0)
        except Exception as exc:
            logger.error("Failed to load images: %s", exc)
            self.notify(
                tr("Error loading images: {error}", error=describe_provider_error(exc)),
                severity="error", markup=False,
            )

    async def _load_keys(self, *, preferred_key: str = "") -> None:
        svc = self._cloud_service()
        tbl = self.query_one("#keys_table", DataTable)
        hint = self.query_one("#keys_hint", Static)
        tbl.clear()
        self._keys = []
        hint.update("")
        hint.set_class(True, "hidden")
        hint.display = False
        if svc is None:
            return
        try:
            with self._read_loading.running(tr('Loading SSH keys…')):
                self._keys = await svc.list_ssh_keys(self._project_id)

            def _s(x: str) -> str:
                if self.app.demo_mode:
                    redactor = self.app.redaction_service
                    return redactor.redact_key_name(x) if redactor else tr("Hidden")
                return x

            for index, key in enumerate(self._keys, start=1):
                tbl.add_row(
                    cell(_s(key.get("name", ""))),
                    cell(f"key-{index:03d}" if self.app.demo_mode else key.get("id", "")),
                )
            if not self._keys:
                # Zero registered SSH keys — table renders as a 1-row
                # header strip, easy to miss on a small terminal.
                # Surface a hint pointing at the OVH SSH Keys screen
                # so the user knows where to add one.
                hint.update(
                    tr(
                        "[$text-warning]No SSH keys configured on this OVH "
                        "project. Use [b]Register SSH key[/b] below (or "
                        "[b]OVH → SSH Keys[/b] in the sidebar) — without a key "
                        "the new instance boots without your public key in "
                        "authorized_keys.[/$text-warning]"
                    )
                )
                hint.set_class(False, "hidden")
                hint.display = True
            else:
                hint.update("")
                hint.set_class(True, "hidden")
                hint.display = False
                if preferred_key:
                    for idx, key in enumerate(self._keys):
                        if str(key.get("name") or "") == preferred_key:
                            tbl.move_cursor(row=idx)
                            break
        except Exception as exc:
            logger.error("Failed to load SSH keys: %s", exc)
            self.notify(
                tr("Error loading SSH keys: {error}", error=describe_provider_error(exc)),
                severity="error", markup=False,
            )

    # ------------------------------------------------------------------
    # Region change → reload flavors + images filtered for that region.
    #
    # OVH flavors and images are region-bound (each has a unique ID
    # per region). Picking the region first and re-loading both
    # tables filtered for it prevents the ``Flavor X could not be
    # found`` error users hit when the wizard previously offered all
    # flavors across all regions next to a free-text region field.
    # ------------------------------------------------------------------

    def on_select_changed(self, event: Select.Changed) -> None:
        if (event.select.id != "input_region"
                or event.value is Select.NULL):
            return
        region = str(event.value)
        # ``group=`` scopes exclusivity per table so a fast
        # region-change cycle doesn't end up with an in-flight loader
        # for the OLD region clobbering the NEW region's table state
        # (resulting in "Please select an OS image" even when one
        # appears highlighted — the cursor pointed at a row index that
        # no longer existed in ``self._images``).
        self.run_worker(
            self._load_flavors(region),
            group="ovh_create_flavors", exclusive=True,
            name="ovh_create_load_flavors",
        )
        self.run_worker(
            self._load_images(region),
            group="ovh_create_images", exclusive=True,
            name="ovh_create_load_images",
        )

    # ------------------------------------------------------------------
    # Event handlers
    # ------------------------------------------------------------------

    def on_button_pressed(self, event: Button.Pressed) -> None:
        # ``_on_create`` calls ``push_screen_wait`` for the confirm
        # modal, which Textual 8.x requires to run inside a worker (not
        # just an async handler) — otherwise it raises NoActiveWorker.
        # Wrap the create flow in a worker rather than awaiting it
        # directly here.
        if event.button.id == "btn_back":
            self.action_back()
        elif event.button.id == "btn_ovh_register_key":
            self._open_register_ssh_key()
        elif event.button.id == "btn_create":
            self.run_worker(
                self._on_create(),
                exclusive=True,
                name="ovh_cloud_create_submit",
            )

    def _open_register_ssh_key(self) -> None:
        from servonaut.screens.ovh_ssh_keys import OVHSSHKeysScreen

        self.app.push_screen(
            OVHSSHKeysScreen(account=self._account, open_add_form=True),
            callback=self._on_register_ssh_key_closed,
        )

    def _on_register_ssh_key_closed(self, added_key: object) -> None:
        if not added_key:
            return
        preferred = added_key if isinstance(added_key, str) else ""
        self.run_worker(
            self._load_keys(preferred_key=preferred),
            group="ovh_create_keys",
            exclusive=True,
        )

    def action_back(self) -> None:
        self.app.pop_screen()

    # ------------------------------------------------------------------
    # Create flow
    # ------------------------------------------------------------------

    async def _on_create(self) -> None:
        """Validate selections, confirm, and call the Cloud service."""
        name = self.query_one("#input_name", Input).value.strip()
        if not name:
            self.notify(tr("Please enter an instance name."), severity="warning")
            return

        flavors_tbl = self.query_one("#flavors_table", DataTable)
        flavor_row = flavors_tbl.cursor_row
        if flavor_row < 0 or flavor_row >= len(self._flavors):
            logger.warning(
                "Flavor selection out of bounds: cursor_row=%d, "
                "flavors_count=%d (table_rows=%d)",
                flavor_row, len(self._flavors), flavors_tbl.row_count,
            )
            self.notify(
                tr("Please select a flavor."),
                severity="warning", markup=False,
            )
            return

        images_tbl = self.query_one("#images_table", DataTable)
        image_row = images_tbl.cursor_row
        if image_row < 0 or image_row >= len(self._images):
            logger.warning(
                "Image selection out of bounds: cursor_row=%d, "
                "images_count=%d (table_rows=%d)",
                image_row, len(self._images), images_tbl.row_count,
            )
            self.notify(
                tr("Please select an OS image."),
                severity="warning", markup=False,
            )
            return

        region_sel = self.query_one("#input_region", Select)
        region_val = region_sel.value
        region = "" if region_val is Select.NULL else str(region_val)
        if not region:
            self.notify(
                tr("Please pick a region from the dropdown."),
                severity="warning", markup=False,
            )
            return

        flavor = self._flavors[flavor_row]
        image = self._images[image_row]

        # Defence-in-depth: the tables are now reloaded on every
        # region change so a mismatch shouldn't reach this point —
        # but a stale row reference (e.g. user clicked Create while
        # the reload was mid-flight) could still slip through. The
        # guard catches that and surfaces a clear message instead of
        # the API's "Flavor X could not be found" stack trace.
        flavor_region = (flavor.get("region") or "").strip()
        image_region = (image.get("region") or "").strip()
        if flavor_region and flavor_region != region:
            self.notify(
                tr(
                    "Flavor '{flavor}' belongs to region '{actual}', not '{selected}'. "
                    "Re-pick the flavor — the table refreshes on region change.",
                    flavor=flavor.get('name'),
                    actual=flavor_region,
                    selected=region,
                ),
                severity="error", markup=False,
            )
            return
        if image_region and image_region != region:
            self.notify(
                tr(
                    "Image '{image}' belongs to region '{actual}', not '{selected}'. "
                    "Re-pick the image — the table refreshes on region change.",
                    image=image.get('name'),
                    actual=image_region,
                    selected=region,
                ),
                severity="error", markup=False,
            )
            return

        keys_tbl = self.query_one("#keys_table", DataTable)
        key_row = keys_tbl.cursor_row
        ssh_key_id = ""
        if 0 <= key_row < len(self._keys):
            ssh_key_id = self._keys[key_row].get("id", "")

        flavor_name = flavor.get("name", flavor.get("id", ""))
        image_name = image.get("name", image.get("id", ""))
        # Surface the OVH-quoted monthly price in the confirm modal so
        # the cost reminder isn't tucked away in the table — matches
        # the Hetzner wizard's confirm-modal behaviour.
        monthly = (flavor.get("monthly_price") or "").strip()
        currency = (flavor.get("currency") or "").strip()
        if monthly:
            cost_line = tr(
                "Billing starts immediately (~{price}/month)",
                price=f"{monthly} {currency}" if currency else monthly,
            )
        else:
            cost_line = tr(
                "Billing starts immediately (price not returned by API "
                "— check the OVH console)"
            )

        from servonaut.screens.confirm_action import ConfirmActionScreen

        # With several accounts, say which one is billed.
        account = (
            shown_label(self.app, self._account)
            if len(provider_accounts(self.app, "ovh")) > 1 else ""
        )
        confirmed = await self.app.push_screen_wait(
            ConfirmActionScreen(
                title=tr("Create cloud instance"),
                description=(
                    message_content(
                        tr(
                            "Create instance [bold]{server}[/bold] in [bold]{region}[/bold] "
                            "using [bold]{flavor}[/bold] / [bold]{image}[/bold] "
                            "in account [bold]{account}[/bold].",
                            server="${server}",
                            region="${region}",
                            flavor="${flavor}",
                            image="${image}",
                            account="${account}",
                        ),
                        server=name,
                        region=region,
                        flavor=flavor_name,
                        image=image_name,
                        account=account,
                    )
                    if account
                    else message_content(
                        tr(
                            "Create instance [bold]{server}[/bold] in [bold]{region}[/bold] "
                            "using [bold]{flavor}[/bold] / [bold]{image}[/bold].",
                            server="${server}",
                            region="${region}",
                            flavor="${flavor}",
                            image="${image}",
                        ),
                        server=name,
                        region=region,
                        flavor=flavor_name,
                        image=image_name,
                    )
                ),
                consequences=[
                    cost_line,
                    tr("Ongoing charges apply until the instance is deleted"),
                ],
                confirm_text="create",
                action_label=tr("Create instance"),
                severity="warning",
            )
        )

        ovh_audit = getattr(self.app, "ovh_audit", None)
        if ovh_audit is not None:
            ovh_audit.log_action(
                action="cloud_create",
                target=self._project_id,
                details=with_account(self.app, "ovh", self._account, {
                    "name": name,
                    "flavor_id": flavor.get("id", ""),
                    "image_id": image.get("id", ""),
                    "region": region,
                    "ssh_key_id": ssh_key_id,
                }),
                confirmed=bool(confirmed),
            )

        if not confirmed:
            return

        svc = self._cloud_service()
        if svc is None:
            self.notify(tr("OVH Cloud service not available."), severity="error")
            return

        try:
            result = await svc.create_instance(
                project_id=self._project_id,
                name=name,
                flavor_id=flavor.get("id", ""),
                image_id=image.get("id", ""),
                region=region,
                ssh_key_id=ssh_key_id,
            )
            instance_id = result.get("id", "")
            if self.app.demo_mode:
                redactor = self.app.redaction_service
                instance_id = redactor.redact_instance_id(instance_id) if redactor else tr("Hidden")
            self.notify(
                tr(
                    "Instance '{name}' created successfully (ID: {identifier}).",
                    name=name,
                    identifier=instance_id,
                ),
                severity="information",
                markup=False,
            )
        except Exception as exc:
            logger.error("Cloud instance creation failed: %s", exc)
            error = tr("Provider request failed. See logs for details.") if self.app.demo_mode else str(exc)
            self.notify(
                tr("Creation failed: {error}", error=describe_provider_error(error)),
                severity="error", markup=False,
            )
            return

        # List the new instance without the user having to refresh.
        # Best-effort: a failure here does not undo the create.
        try:
            await self._refresh_instances_after_create()
        except Exception as exc:
            logger.warning("Post-create instance refresh failed: %s", exc)
        # True tells the screen that opened the wizard (the OVH Manager)
        # that an instance was created, so it reloads its list.
        self.dismiss_when_shown(True)

    async def _refresh_instances_after_create(self) -> None:
        """Replace the OVH slice of ``app.instances`` with a fresh fetch.

        Every account is fetched, so the new instance is listed under its
        own account and no other account's servers drop out.
        """
        svc = inventory(self.app, "ovh")
        if svc is None:
            return
        rows = await svc.fetch_instances_cached(force_refresh=True)
        # Keeps the real rows aside and lists them redacted in demo mode.
        replace_instances(self.app, "ovh", rows)
