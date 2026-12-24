"""S3-compatible object storage manager screen for Servonaut.

Provides a full file-manager UI for any S3-compatible object storage
provider (AWS S3, Hetzner Object Storage, OVH Object Storage).  The
``provider`` constructor argument drives which service attribute is
resolved at runtime; a single ``ObjectStorageScreen`` class handles
all three providers (D3 in the architecture plan).

Navigation model:
    - **Buckets view**: lists all buckets; bucket row → opens objects view.
    - **Objects view**: lists folders (virtual prefixes) and objects inside
      the selected bucket; folder row → appends a segment to ``_prefix``.
    - ``Up`` strips the last prefix segment; ``Back`` from objects view
      returns to the buckets view.

Inline forms (hidden by default, shown one at a time):
    - New Bucket form
    - Upload form (local path → S3 key)
    - Download form (S3 key → local path)
    - Copy/Move form
    - Presigned-URL display (read-only)

Accounts: with several accounts of the provider an account picker sits
under the title and every call goes to the chosen account's storage. An
extra Hetzner project or OVH account needs S3 keys of its own; without
them the screen says so instead of using another account's storage.

Design follows ``ovh_storage.py``: ``round`` borders, inline show/hide
form mechanism, ``run_worker`` wrapper around every ``push_screen_wait``
call so Textual 8.x's ``NoActiveWorker`` constraint is respected.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Dict, List, Optional

from rich.text import Text
from textual.app import ComposeResult
from servonaut.i18n import tr, trc, trn
from servonaut.screens._compact_actions import sync_compact_buttons
from servonaut.utils.markup import escape_markup as markup_escape, message_content
from servonaut.utils.theme_text import follow_theme, themed_text
from servonaut.utils.formatting import escape_cell
from textual.binding import Binding
from textual.containers import Container, Horizontal, ScrollableContainer, Vertical
from textual.css.query import NoMatches
from textual.widgets import (
    Button, DataTable, Footer, Input, Label, Select, Static,
)

from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.screens._provider_accounts import (
    UnknownAccountError,
    account_service,
    object_storage,
    object_storage_accounts,
    show_account_labels,
    shown_label,
)
from servonaut.screens.confirm_action import ConfirmActionScreen
from servonaut.services.interfaces import BucketListing
from servonaut.widgets.account_picker import AccountPicker
from servonaut.widgets.action_button import ActionButton, ActionRow, action_label
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen
from servonaut.widgets.redrawn_table import RedrawnTable

if TYPE_CHECKING:
    from servonaut.app import ServonautApp

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Provider-level display metadata
# ---------------------------------------------------------------------------

_PROVIDER_LABELS: Dict[str, str] = {
    "aws":      "AWS S3",
    "hetzner":  "Hetzner Object Storage",  # not-ui: a product name
    "ovh":      "OVH Object Storage",  # not-ui: a product name
}

# View identifiers
_VIEW_BUCKETS = "buckets"
_VIEW_OBJECTS = "objects"

# Default expiry for presigned URLs in seconds (1 hour).
# Update here to change the expiry shown to users and passed to the service.
_PRESIGNED_EXPIRES_IN = 3600

# The word shown for a row's kind (the row keys keep the ids).
_KIND_TEXTS = {
    "folder": trc("object storage resource", "Folder"),
    "object": trc("object storage resource", "Object"),
}

_SIZE_TEXTS = {
    "B": lambda size: tr("{size} B", size=size),
    "KB": lambda size: tr("{size} KB", size=size),
    "MB": lambda size: tr("{size} MB", size=size),
    "GB": lambda size: tr("{size} GB", size=size),
    "TB": lambda size: tr("{size} TB", size=size),
    "PB": lambda size: tr("{size} PB", size=size),
}


class ObjectStorageScreen(ButtonKeysMixin, WorkspaceScreen):
    """S3-compatible object storage file-manager (provider-parameterised).

    Args:
        provider: One of ``"aws"``, ``"hetzner"``, ``"ovh"``.  Drives which
            provider's object storage the screen manages; the account
            picker chooses among that provider's accounts.
    """

    CHAT_REFLOW = True
    # Container padding and scrollbar plus the leading table columns beside
    # the chat column (as the provider managers).
    CHAT_MIN_CONTENT_WIDTH = 64
    # Keep the full action row only where labels, spacing and scrollbar fit.
    CONTENT_NARROW_WIDTH = 103

    BINDINGS = [
        Binding("escape", "back", tr("Back"),    show=True),
        Binding("r",      "refresh", tr("Refresh"), show=True),
        Binding("u",      "up",     trc("go to the parent folder", "Up"),    show=True),
        Binding("o",      "open",   trc("verb", "Open"),  show=True),
        Binding("d",      "delete", tr("Delete"), show=True),
        Binding("n", "press_button('btn_s3_new_bucket')", tr("New bucket"), show=True),
        Binding("U", "press_button('btn_s3_upload')", trc("verb", "Upload"), show=True),
        Binding("w", "press_button('btn_s3_download')", trc("verb", "Download"), show=True),
        Binding("c", "press_button('btn_s3_copy')", trc("verb", "Copy"), show=True),
        Binding("m", "press_button('btn_s3_move')", trc("verb", "Move"), show=True),
        Binding("s", "press_button('btn_s3_share')", tr("Share URL"), show=True),
    ]

    # Label of the provider account whose storage is shown ("" = default).
    _account: str = ""

    @property
    def app(self) -> "ServonautApp":  # type: ignore[override]
        return super().app  # type: ignore[return-value]

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        return super().check_action(action, parameters)

    # ------------------------------------------------------------------
    # Construction / state
    # ------------------------------------------------------------------

    def __init__(self, provider: str) -> None:
        super().__init__()
        self._provider: str = provider
        self._view: str = _VIEW_BUCKETS
        self._current_bucket: str = ""
        # Region the open bucket was listed in ("" when the listing gave none).
        self._current_bucket_region: str = ""
        self._prefix: str = ""
        self._buckets: List[Dict] = []
        # Bucket-view row key → that row's bucket dict.
        self._bucket_rows: Dict[str, Dict] = {}
        self._folders: List[str] = []
        self._objects: List[Dict] = []
        # Region picker state (AWS only — other providers are endpoint-pinned).
        self._regions: List[str] = []
        self._regions_loaded: bool = False

    # ------------------------------------------------------------------
    # Compose
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        label = _PROVIDER_LABELS.get(self._provider, self._provider.upper())
        yield SafeHeader()
        yield WorkspaceControls(label)
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            inventory_panel = Vertical(
                Static("", id="s3_breadcrumb"),
                Static("", id="s3_status"),
                RedrawnTable(id="s3_table", cursor_type="row", zebra_stripes=True),
                classes="resource-panel provider-aux-inventory",
            )
            actions = Vertical(
                Horizontal(
                    Static(trc("action group", "Browse"), classes="resource-action-label"),
                    ActionRow(
                        ActionButton(tr("Refresh"), "r", id="btn_s3_refresh"),
                        ActionButton(tr("New bucket"), "n", role="primary", id="btn_s3_new_bucket"),
                        ActionButton(trc("go to the parent folder", "Up"), "u", id="btn_s3_up"),
                        ActionButton(trc("verb", "Open"), "o", id="btn_s3_open"),
                        keep_hints=True,
                        classes="resource-action-buttons",
                    ),
                    classes="resource-action-group",
                ),
                Horizontal(
                    Static(trc("action group", "Transfer"), classes="resource-action-label"),
                    ActionRow(
                        ActionButton(trc("verb", "Upload"), "U", id="btn_s3_upload"),
                        ActionButton(trc("verb", "Download"), "w", id="btn_s3_download"),
                        keep_hints=True,
                        classes="resource-action-buttons",
                    ),
                    classes="resource-action-group",
                ),
                Horizontal(
                    Static(trc("action group", "Selected"), classes="resource-action-label"),
                    ActionRow(
                        ActionButton(tr("Delete"), "d", role="error", id="btn_s3_delete"),
                        ActionButton(trc("verb", "Copy"), "c", id="btn_s3_copy"),
                        ActionButton(trc("verb", "Move"), "m", id="btn_s3_move"),
                        ActionButton(tr("Share URL"), "s", id="btn_s3_share"),
                        ActionButton(tr("Back"), "esc", id="btn_s3_back"),
                        keep_hints=True,
                        classes="resource-action-buttons",
                    ),
                    classes="resource-action-group",
                ),
                id="s3_actions",
                classes="resource-grouped-actions",
            )
            operations = Vertical(
                Static(tr("Selected resource"), classes="provider-aux-section-heading"),
                Static(
                    tr("Select a bucket, folder or object."), id="s3_selected_resource",
                    classes="provider-aux-selection", markup=False,
                ),
                actions,
                Container(
                    Static(tr("[bold]Create bucket[/bold]"), classes="section_header"),
                    Label(tr("Bucket name:")),
                    Input(placeholder="my-bucket", id="s3_input_bucket_name"),  # not-ui: an example name
                    # Region row is AWS-only: Hetzner/OVH derive the region
                    # from the configured endpoint URL, so offering a choice
                    # there would be a control that cannot do anything.
                    Container(
                        Label(tr("Region:")),
                        Select(
                            [],
                            prompt=tr("Default (configured region)"),
                            id="s3_select_bucket_region",
                        ),
                        id="s3_bucket_region_row",
                    ),
                    Horizontal(
                        Button(tr("Create"), id="btn_s3_save_bucket",   variant="primary"),
                        Button(action_label(tr("Cancel"), "esc"), id="btn_s3_cancel_bucket", variant="default"),
                        classes="add_row",
                    ),
                    id="s3_new_bucket_form",
                ),
                Container(
                    Static(tr("[bold]Upload file[/bold]"), classes="section_header"),
                    Label(tr("Local file path:")),
                    Input(placeholder="/home/user/file.txt", id="s3_input_upload_path"),  # not-ui: an example path
                    Label(tr("Object key (destination):")),
                    Input(placeholder="folder/file.txt", id="s3_input_upload_key"),  # not-ui: an example key
                    Horizontal(
                        Button(trc("verb", "Upload"), id="btn_s3_do_upload",     variant="primary"),
                        Button(action_label(tr("Cancel"), "esc"), id="btn_s3_cancel_upload", variant="default"),
                        classes="add_row",
                    ),
                    id="s3_upload_form",
                ),
                Container(
                    Static(tr("[bold]Download file[/bold]"), classes="section_header"),
                    Label(tr("Local destination path:")),
                    Input(placeholder="~/Downloads/file.txt", id="s3_input_download_path"),  # not-ui: an example path
                    Horizontal(
                        Button(trc("verb", "Download"), id="btn_s3_do_download",     variant="primary"),
                        Button(action_label(tr("Cancel"), "esc"),   id="btn_s3_cancel_download", variant="default"),
                        classes="add_row",
                    ),
                    id="s3_download_form",
                ),
                Container(
                    Static(tr("[bold]Copy object[/bold]"), classes="section_header"),
                    Label(tr("Destination bucket:")),
                    Input(placeholder="target-bucket", id="s3_input_copy_dst_bucket"),  # not-ui: an example name
                    Label(tr("Destination key:")),
                    Input(placeholder="folder/copy.txt", id="s3_input_copy_dst_key"),  # not-ui: an example key
                    Horizontal(
                        Button(trc("verb", "Copy"),   id="btn_s3_do_copy",     variant="primary"),
                        Button(action_label(tr("Cancel"), "esc"), id="btn_s3_cancel_copy", variant="default"),
                        classes="add_row",
                    ),
                    id="s3_copy_form",
                ),
                Container(
                    Static(tr("[bold]Move object[/bold]"), classes="section_header"),
                    Label(tr("Destination bucket:")),
                    Input(placeholder="target-bucket", id="s3_input_move_dst_bucket"),  # not-ui: an example name
                    Label(tr("Destination key:")),
                    Input(placeholder="folder/moved.txt", id="s3_input_move_dst_key"),  # not-ui: an example key
                    Horizontal(
                        Button(trc("verb", "Move"),   id="btn_s3_do_move",     variant="primary"),
                        Button(action_label(tr("Cancel"), "esc"), id="btn_s3_cancel_move", variant="default"),
                        classes="add_row",
                    ),
                    id="s3_move_form",
                ),
                Container(
                    Static(tr("[bold]Presigned URL[/bold]"), classes="section_header"),
                    Static("", id="s3_presigned_url_display"),
                    Horizontal(
                        Button(action_label(tr("Close"), "esc"), id="btn_s3_close_url", variant="default"),
                        classes="add_row",
                    ),
                    id="s3_url_display",
                ),
                classes="provider-aux-operations",
            )
            operations.border_title = tr("Object operations")
            yield ScrollableContainer(
                Horizontal(
                    Vertical(
                        Static(
                            f"{label}",
                            id="s3_title",
                            classes="screen-title",
                        ),
                        Static(
                            tr(
                                "Open a bucket or folder to browse objects, then select an "
                                "object for file actions."
                            ),
                            classes="resource-context",
                        ),
                        classes="provider-aux-heading",
                    ),
                    AccountPicker(
                        object_storage_accounts(self.app, self._provider), id="s3_account",
                    ),
                    classes="provider-aux-heading-row",
                ),
                Horizontal(
                    inventory_panel, operations, classes="provider-aux-body",
                ),
                id="s3_container",
                classes="workspace-content resource-workspace-content provider-aux-workspace",
            )
        yield Footer()

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def sync_workspace_controls(self) -> None:
        super().sync_workspace_controls()
        sync_compact_buttons(self)

    def on_mount(self) -> None:
        follow_theme(self, "#s3_table", self._redraw_objects)
        sync_compact_buttons(self)
        picker = self.query_one("#s3_account", AccountPicker)
        self._account = picker.account
        show_account_labels(picker)
        self._setup_table()
        self._hide_all_forms()
        self._refresh()

    def _setup_table(self) -> None:
        table = self.query_one("#s3_table", DataTable)
        table.clear(columns=True)
        table.add_columns(*self._object_columns())

    @staticmethod
    def _object_columns() -> tuple:
        return (
            tr("Type"),
            tr("Name / key"),
            trc("column heading", "Size"),
            tr("Last modified"),
        )

    _FORM_IDS = (
        "s3_new_bucket_form",
        "s3_upload_form",
        "s3_download_form",
        "s3_copy_form",
        "s3_move_form",
        "s3_url_display",
    )

    def _form_open(self) -> bool:
        return any(self.query_one(f"#{form_id}").display for form_id in self._FORM_IDS)

    def _hide_all_forms(self) -> None:
        for form_id in self._FORM_IDS:
            self.query_one(f"#{form_id}").display = False

    # ------------------------------------------------------------------
    # Service accessor
    # ------------------------------------------------------------------

    def _get_storage_service(self):
        """The chosen account's ObjectStorageService, or None if unconfigured.

        An account removed in Settings since the screen opened counts as
        not configured.
        """
        try:
            return object_storage(self.app, self._provider, self._account)
        except UnknownAccountError:
            return None

    def on_account_picker_changed(self, event: AccountPicker.Changed) -> None:
        """Show the newly chosen account's buckets, from the top."""
        self._account = event.account
        self._hide_all_forms()
        self._view = _VIEW_BUCKETS
        self._current_bucket = ""
        self._current_bucket_region = ""
        self._prefix = ""
        self._buckets = []
        self._folders = []
        self._objects = []
        # Enabled regions differ between AWS accounts.
        self._regions = []
        self._regions_loaded = False
        self._setup_table()
        self._update_breadcrumb()
        self._refresh()

    # ------------------------------------------------------------------
    # Redaction helper
    # ------------------------------------------------------------------

    def scrub(self, x: str) -> str:
        """Scrub *x* via RedactionService when in demo mode."""
        if self.app.demo_mode and self.app.redaction_service:
            return self.app.redaction_service.scrub_stream(x)
        return x

    def scrub_name(self, x: str) -> str:
        """Scrub a resource name (bucket) via redact_name in demo mode."""
        if self.app.demo_mode and self.app.redaction_service:
            return self.app.redaction_service.redact_name(x)
        return x

    def scrub_key(self, key: str) -> str:
        """Scrub an object key by redacting each path segment individually.

        ``scrub_stream`` only catches IPs / ARNs / URLs / emails — a plain
        key like ``invoices/2026/acme-corp-contract.pdf`` would pass through
        unchanged.  Splitting on ``/`` and applying ``redact_name`` to each
        segment closes this gap without mangling the path separators.
        """
        if not (self.app.demo_mode and self.app.redaction_service):
            return key
        segments = key.split("/")
        redacted = [
            self.app.redaction_service.redact_name(seg) if seg else seg
            for seg in segments
        ]
        return "/".join(redacted)

    # ------------------------------------------------------------------
    # Status helper
    # ------------------------------------------------------------------

    def _set_status(self, text: str) -> None:
        """Update the status Static widget."""
        try:
            self.query_one("#s3_status", Static).update(text)
        except Exception:
            pass

    # ------------------------------------------------------------------
    # Refresh / load
    # ------------------------------------------------------------------

    def _refresh(self) -> None:
        """Kick off loading based on the current view."""
        svc = self._get_storage_service()
        if svc is None:
            label = _PROVIDER_LABELS.get(self._provider, self._provider)
            if len(object_storage_accounts(self.app, self._provider)) > 1:
                account = shown_label(self.app, self._account)
                self._set_status(
                    tr(
                        "[$text-warning]{provider} is not configured for account {account}. "
                        "Add S3 credentials for this account in Settings.[/$text-warning]",
                        provider=markup_escape(label),
                        account=markup_escape(account),
                    )
                )
            else:
                self._set_status(
                    tr(
                        "[$text-warning]{provider} is not configured. "
                        "Add S3 credentials in Settings.[/$text-warning]",
                        provider=markup_escape(label),
                    )
                )
            return
        if self._view == _VIEW_BUCKETS:
            self.run_worker(
                self._load_buckets(),
                exclusive=True,
                name="s3_load_buckets",
            )
        else:
            self.run_worker(
                self._load_objects(),
                exclusive=True,
                name="s3_load_objects",
            )

    async def _load_buckets(self) -> None:
        """Load the bucket list and render the buckets view."""
        svc = self._get_storage_service()
        if svc is None:
            return

        self._set_status(tr("[dim]Loading buckets…[/dim]"))
        try:
            listing = await svc.search_buckets()
        except Exception as err:
            logger.error("list_buckets failed: %s", err)
            err_msg = self.scrub(str(err))
            self._set_status(
                tr(
                    "[$text-error]Error loading buckets: {error}[/$text-error]",
                    error=markup_escape(err_msg),
                )
            )
            self.app.notify(
                tr("Failed to load buckets: {error}", error=err_msg),
                severity="error",
                markup=False,
            )
            return

        self._buckets = listing.buckets
        self._render_buckets_table(listing.buckets)
        self._update_breadcrumb()
        self._set_status(self._bucket_listing_status(listing))

    def _bucket_listing_status(self, listing: BucketListing) -> str:
        """Status text for a bucket listing: the count, and where it looked.

        An empty listing says where nothing was found, because a provider
        that lists buckets per region shows nothing for buckets elsewhere.
        """
        count = len(listing.buckets)
        parts = [trn("{count} bucket", "{count} buckets", count=count)]
        searched = listing.searched_regions
        if searched:
            parts.append(
                trn("searched {count} region", "searched {count} regions", count=len(searched))
            )
        failed = listing.failed_regions
        if failed:
            parts.append(
                trn(
                    "{count} could not be searched: {regions} (see the log)",
                    "{count} could not be searched: {regions} (see the log)",
                    count=len(failed),
                    regions=", ".join(failed),
                )
            )
        status = f"[dim]{markup_escape(' · '.join(parts))}[/dim]"
        hint = "" if count else self._empty_listing_hint(listing)
        return f"{status}\n{markup_escape(hint)}" if hint else status

    def _empty_listing_hint(self, listing: BucketListing) -> str:
        """Where an empty listing looked and what to check next ("" if nothing to add)."""
        if listing.searched_regions:
            return tr(
                "No buckets in any region these keys can list. Check that the "
                "keys belong to the project that owns the buckets."
            )
        if not listing.endpoint:
            return ""
        endpoint = self.scrub(listing.endpoint)
        if listing.region:
            return tr(
                "No buckets at {endpoint} (region {region}). Buckets in another region "
                "are listed at that region's endpoint: if yours are elsewhere, change "
                "the region in Settings.",
                endpoint=endpoint,
                region=listing.region,
            )
        return tr(
            "No buckets at {endpoint}. Buckets in another region are listed at "
            "that region's endpoint: if yours are elsewhere, change the region "
            "in Settings.",
            endpoint=endpoint,
        )

    def _render_buckets_table(self, buckets: List[Dict]) -> None:
        """Populate the DataTable with bucket rows.

        A Region column appears when the listing searched several regions;
        rows are then keyed by region too, since two regions may each hold a
        bucket of the same name.
        """
        table = self.query_one("#s3_table", DataTable)
        table.clear(columns=True)
        with_region = any(b.get("region") for b in buckets)
        kind_column = tr("Type")
        created_column = tr("Created")
        if with_region:
            table.add_columns(
                kind_column, tr("Bucket name"), tr("Region"), created_column, "",
            )
        else:
            table.add_columns(kind_column, tr("Bucket name"), created_column, "")
        self._bucket_rows = {}
        for b in buckets:
            name = b.get("name", "")
            region = b.get("region", "") or ""
            created = b.get("creation_date", "") or ""
            row_key = f"{region}/{name}" if region else name
            self._bucket_rows[row_key] = b
            # Scrub first (demo-mode redaction), then escape markup so
            # cloud-origin names with '[' / ']' don't corrupt the table.
            cells = [trc("object storage row type", "bucket"), escape_cell(self.scrub_name(name))]
            if with_region:
                cells.append(escape_cell(region))
            cells += [escape_cell(created), ""]
            table.add_row(*cells, key=row_key)
        self._update_selected_resource()

    async def _load_objects(self) -> None:
        """Load objects + folders for the current bucket/prefix."""
        svc = self._get_storage_service()
        if svc is None:
            return

        self._set_status(tr("[dim]Loading objects…[/dim]"))
        try:
            result = await svc.list_objects(
                self._current_bucket,
                prefix=self._prefix,
                delimiter="/",
                region=self._current_bucket_region,
            )
        except Exception as err:
            logger.error("list_objects failed for %s/%s: %s", self._current_bucket, self._prefix, err)
            err_msg = self.scrub(str(err))
            self._set_status(
                tr("[$text-error]Error: {error}[/$text-error]", error=markup_escape(err_msg))
            )
            self.app.notify(
                tr("Failed to list objects: {error}", error=err_msg),
                severity="error",
                markup=False,
            )
            return

        self._folders = result.get("folders", [])
        self._objects = result.get("objects", [])
        is_truncated = result.get("is_truncated", False)

        self._render_objects_table()
        self._update_breadcrumb()

        total = len(self._folders) + len(self._objects)
        self._set_status(self._object_listing_status(is_truncated))

    def _object_listing_status(self, is_truncated: bool) -> str:
        found = ", ".join((
            trn("{count} folder", "{count} folders", count=len(self._folders)),
            trn("{count} object", "{count} objects", count=len(self._objects)),
        ))
        if is_truncated:
            found = tr(
                "{found} (showing first 1000 — paginated view coming soon)", found=found,
            )
        return f"[dim]{found}[/dim]"

    def _redraw_objects(self) -> None:
        """Draw the object rows again (their folder cells carry theme colours)."""
        if self._view == _VIEW_OBJECTS:
            self._render_objects_table()

    def _render_objects_table(self) -> None:
        """Populate the DataTable with folder and object rows."""
        table = self.query_one("#s3_table", DataTable)
        table.clear(columns=True)
        table.add_columns(*self._object_columns())

        for folder in self._folders:
            # Strip the current prefix so only the segment is shown.
            # Scrub per-segment (demo-mode redaction), then escape markup.
            display_name = escape_cell(
                self.scrub_key(folder.removeprefix(self._prefix))
            )
            table.add_row(
                themed_text(self.app, trc("object storage row type", "folder"), "bold $text-accent"),
                display_name,
                "",
                "",
                key=f"folder:{folder}",
            )

        for obj in self._objects:
            key = obj.get("key", "")
            size_bytes = obj.get("size", 0)
            last_modified = obj.get("last_modified", "") or ""
            # Scrub per-segment (demo-mode redaction), then escape markup.
            display_key = escape_cell(self.scrub_key(key.removeprefix(self._prefix)))
            size_str = _format_size(size_bytes)
            table.add_row(
                trc("object storage row type", "object"),
                display_key,
                size_str,
                escape_cell(last_modified),
                key=f"object:{key}",
            )
        self._update_selected_resource()

    # ------------------------------------------------------------------
    # Breadcrumb
    # ------------------------------------------------------------------

    def _update_breadcrumb(self) -> None:
        """Render the navigation breadcrumb above the table."""
        try:
            breadcrumb_widget = self.query_one("#s3_breadcrumb", Static)
        except Exception:
            return

        if self._view == _VIEW_BUCKETS:
            breadcrumb_widget.update(tr("[dim]/ (buckets)[/dim]"))
            return

        # Objects view — show bucket (and its region, when the listing gave
        # one: two regions may hold a bucket of the same name) + prefix path
        bucket = self.scrub_name(self._current_bucket)
        if self._current_bucket_region:
            bucket += f" ({self._current_bucket_region})"
        parts = [bucket]
        if self._prefix:
            # Each prefix segment already ends with "/" — strip trailing
            segments = [seg for seg in self._prefix.split("/") if seg]
            for seg in segments:
                parts.append(self.scrub_key(seg))
        # Object keys may contain "[", which Rich would read as markup.
        breadcrumb_widget.update("[dim]" + markup_escape(" / ".join(parts)) + "[/dim]")

    # ------------------------------------------------------------------
    # Table selection helpers
    # ------------------------------------------------------------------

    def _update_selected_resource(self) -> None:
        """Show the complete cursor identity beside its available operations."""
        try:
            selected = self.query_one("#s3_selected_resource", Static)
        except NoMatches:
            return
        if self._view == _VIEW_BUCKETS:
            bucket = self._get_selected_bucket()
            value = self.scrub_name(str(bucket.get("name", ""))) if bucket else ""
            kind = trc("object storage resource", "Bucket")
        else:
            item = self._get_selected_object_info()
            value = self.scrub_key(str(item["key"])) if item else ""
            kind = (
                _KIND_TEXTS.get(item["type"], str(item["type"]).capitalize()) if item
                else trc("object storage resource", "Resource")
            )
        content = Text(f"{kind}\n", style="bold") if value else Text()
        content.append(value or tr("Select a bucket, folder or object."), style="")
        selected.update(content)

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.data_table.id == "s3_table":
            self._update_selected_resource()

    def _get_selected_bucket(self) -> Optional[Dict]:
        """Return the cursor row's bucket (raw, un-redacted name and region)."""
        table = self.query_one("#s3_table", DataTable)
        if table.row_count == 0:
            return None
        try:
            row_key = table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value
        except Exception:
            return None
        return self._bucket_rows.get(row_key)

    def _region_of(self, bucket: str) -> str:
        """The listed region of *bucket* when it is the open one, else ""."""
        return self._current_bucket_region if bucket == self._current_bucket else ""

    def _get_selected_object_info(self) -> Optional[Dict]:
        """Return a dict with type/key for the cursor row in objects view.

        Returns:
            ``{"type": "folder"|"object", "key": str}`` or None.
        """
        table = self.query_one("#s3_table", DataTable)
        if table.row_count == 0:
            return None
        try:
            row_key = table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value
            if row_key and ":" in row_key:
                kind, _, key = row_key.partition(":")
                return {"type": kind, "key": key}
        except Exception:
            pass
        return None

    # ------------------------------------------------------------------
    # Button handler (dict-dispatch pattern)
    # ------------------------------------------------------------------

    def on_button_pressed(self, event: Button.Pressed) -> None:
        mapping = {
            "btn_s3_refresh":        self.action_refresh,
            "btn_s3_new_bucket":     self._show_new_bucket_form,
            "btn_s3_up":             self.action_up,
            "btn_s3_open":           self.action_open,
            "btn_s3_upload":         self._show_upload_form,
            "btn_s3_download":       self._show_download_form,
            "btn_s3_delete":         self.action_delete,
            "btn_s3_copy":           self._show_copy_form,
            "btn_s3_move":           self._show_move_form,
            "btn_s3_share":          self._action_share,
            "btn_s3_back":           self.action_back,
            # New-bucket form
            "btn_s3_save_bucket":    self._submit_new_bucket,
            "btn_s3_cancel_bucket":  self._hide_all_forms,
            # Upload form
            "btn_s3_do_upload":      self._submit_upload,
            "btn_s3_cancel_upload":  self._hide_all_forms,
            # Download form
            "btn_s3_do_download":    self._submit_download,
            "btn_s3_cancel_download": self._hide_all_forms,
            # Copy form
            "btn_s3_do_copy":        self._submit_copy,
            "btn_s3_cancel_copy":    self._hide_all_forms,
            # Move form
            "btn_s3_do_move":        self._submit_move,
            "btn_s3_cancel_move":    self._hide_all_forms,
            # URL display
            "btn_s3_close_url":      self._hide_all_forms,
        }
        handler = mapping.get(event.button.id or "")
        if handler is not None:
            handler()

    # ------------------------------------------------------------------
    # Bound actions
    # ------------------------------------------------------------------

    def action_back(self) -> None:
        """Close an open inline form first, then objects → buckets → leave."""
        if self._form_open():
            self._hide_all_forms()
            self.query_one("#s3_table", DataTable).focus()
            return
        if self._view == _VIEW_OBJECTS:
            self._navigate_to_buckets()
        else:
            self.app.pop_screen()

    def action_refresh(self) -> None:
        self._hide_all_forms()
        self._refresh()

    def action_up(self) -> None:
        """Strip the last prefix segment (go one folder level up)."""
        if self._view != _VIEW_OBJECTS or not self._prefix:
            return
        # Prefix ends with "/"; remove the trailing slash then last segment
        stripped = self._prefix.rstrip("/")
        if "/" in stripped:
            self._prefix = stripped.rsplit("/", 1)[0] + "/"
        else:
            self._prefix = ""
        self.run_worker(self._load_objects(), exclusive=True, name="s3_load_objects")

    def action_open(self) -> None:
        """Open the selected bucket or navigate into a folder."""
        if self._view == _VIEW_BUCKETS:
            self._open_bucket()
        else:
            self._open_folder()

    def action_delete(self) -> None:
        """Delete the selected object or bucket (with confirmation)."""
        if self._view == _VIEW_BUCKETS:
            self._action_delete_bucket()
        else:
            self._action_delete_object()

    # ------------------------------------------------------------------
    # Double-click / row navigation
    # ------------------------------------------------------------------

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        """Open bucket or navigate into folder on row double-click / Enter."""
        self.action_open()

    # ------------------------------------------------------------------
    # Bucket navigation
    # ------------------------------------------------------------------

    def _open_bucket(self) -> None:
        """Switch to objects view for the selected bucket."""
        bucket = self._get_selected_bucket()
        if bucket is None:
            self.app.notify(tr("No bucket selected"), severity="warning", markup=False)
            return
        self._current_bucket = bucket.get("name", "")
        self._current_bucket_region = bucket.get("region", "") or ""
        self._prefix = ""
        self._view = _VIEW_OBJECTS
        self.run_worker(self._load_objects(), exclusive=True, name="s3_load_objects")

    def _navigate_to_buckets(self) -> None:
        """Return to the buckets list view."""
        self._view = _VIEW_BUCKETS
        self._current_bucket = ""
        self._current_bucket_region = ""
        self._prefix = ""
        self.run_worker(self._load_buckets(), exclusive=True, name="s3_load_buckets")

    # ------------------------------------------------------------------
    # Folder navigation
    # ------------------------------------------------------------------

    def _open_folder(self) -> None:
        """Navigate into the selected folder (append prefix segment)."""
        info = self._get_selected_object_info()
        if info is None:
            return
        if info["type"] == "folder":
            self._prefix = info["key"]  # folder keys already end with "/"
            self.run_worker(self._load_objects(), exclusive=True, name="s3_load_objects")
        # object rows: open does nothing extra (download via button)

    # ------------------------------------------------------------------
    # Inline form helpers
    # ------------------------------------------------------------------

    def _show_new_bucket_form(self) -> None:
        self._hide_all_forms()
        self.query_one("#s3_input_bucket_name", Input).value = ""
        is_aws = self._provider == "aws"
        self.query_one("#s3_bucket_region_row").display = is_aws
        self.query_one("#s3_new_bucket_form").display = True
        self.query_one("#s3_input_bucket_name", Input).focus()
        # Fetch the region list once per screen, on first use rather than at
        # mount — opening the browser should not pay for a describe_regions
        # call that most sessions never need.
        if is_aws and not self._regions_loaded:
            self._regions_loaded = True
            self.run_worker(
                self._load_regions(),
                group="s3_regions",
                exclusive=True,
                name="s3_load_regions",
            )

    async def _load_regions(self) -> None:
        """Populate the region picker from the live EC2 region list."""
        select = self.query_one("#s3_select_bucket_region", Select)
        try:
            svc = account_service(self.app, "aws", self._account)
        except UnknownAccountError:
            svc = None
        if svc is None:
            return
        # The configured default doubles as the bootstrap region for the
        # describe_regions client, so listing works with no ambient
        # AWS_DEFAULT_REGION set.
        default_region = ""
        try:
            default_region = self.app.config_manager.get().aws.default_region or ""
        except Exception:
            pass
        try:
            self._regions = await svc.list_regions(
                bootstrap_region=default_region or "us-east-1"
            )
        except Exception as exc:
            logger.error("Failed to load S3 regions: %s", exc)
            # Leaving the picker blank is not a dead end — blank means
            # "configured region", which is what the old behaviour did.
            self._regions_loaded = False
            self.app.notify(
                tr(
                    "Could not load region list: {error}. "
                    "Leave the picker blank to use the configured region.",
                    error=self.scrub(str(exc)),
                ),
                severity="warning",
                markup=False,
            )
            return
        select.set_options((r, r) for r in self._regions)

    def _selected_bucket_region(self) -> str:
        """Return the picked region, or "" for the provider's configured one."""
        if self._provider != "aws":
            return ""
        value = self.query_one("#s3_select_bucket_region", Select).value
        # An unmade selection is a sentinel object, not a string — and which
        # sentinel it is has moved between Textual releases (Select.BLANK vs
        # Select.NULL). A real region is always a non-empty str, so test for
        # that instead of naming the sentinel.
        return value if isinstance(value, str) and value else ""

    def _show_upload_form(self) -> None:
        if self._view != _VIEW_OBJECTS:
            self.app.notify(tr("Open a bucket first"), severity="warning", markup=False)
            return
        self._hide_all_forms()
        self.query_one("#s3_input_upload_path", Input).value = ""
        # Pre-fill key with current prefix
        self.query_one("#s3_input_upload_key", Input).value = self._prefix
        self.query_one("#s3_upload_form").display = True
        self.query_one("#s3_input_upload_path", Input).focus()

    def _show_download_form(self) -> None:
        if self._view != _VIEW_OBJECTS:
            self.app.notify(tr("Open a bucket first"), severity="warning", markup=False)
            return
        info = self._get_selected_object_info()
        if info is None or info["type"] != "object":
            self.app.notify(tr("Select an object to download"), severity="warning", markup=False)
            return
        self._hide_all_forms()
        self.query_one("#s3_input_download_path", Input).value = "~/Downloads/"  # not-ui: a path
        self.query_one("#s3_download_form").display = True
        self.query_one("#s3_input_download_path", Input).focus()

    def _show_copy_form(self) -> None:
        if self._view != _VIEW_OBJECTS:
            self.app.notify(tr("Open a bucket first"), severity="warning", markup=False)
            return
        info = self._get_selected_object_info()
        if info is None or info["type"] != "object":
            self.app.notify(tr("Select an object to copy"), severity="warning", markup=False)
            return
        self._hide_all_forms()
        # Pre-fill is a convenience; scrub_name/scrub_key are passthroughs
        # outside demo mode, so real copies still target the true key.
        self.query_one("#s3_input_copy_dst_bucket", Input).value = self.scrub_name(
            self._current_bucket
        )
        self.query_one("#s3_input_copy_dst_key", Input).value = self.scrub_key(info["key"])
        self.query_one("#s3_copy_form").display = True
        self.query_one("#s3_input_copy_dst_bucket", Input).focus()

    def _show_move_form(self) -> None:
        if self._view != _VIEW_OBJECTS:
            self.app.notify(tr("Open a bucket first"), severity="warning", markup=False)
            return
        info = self._get_selected_object_info()
        if info is None or info["type"] != "object":
            self.app.notify(tr("Select an object to move"), severity="warning", markup=False)
            return
        self._hide_all_forms()
        # Pre-fill is a convenience; scrub_name/scrub_key are passthroughs
        # outside demo mode, so real moves still target the true key.
        self.query_one("#s3_input_move_dst_bucket", Input).value = self.scrub_name(
            self._current_bucket
        )
        self.query_one("#s3_input_move_dst_key", Input).value = self.scrub_key(info["key"])
        self.query_one("#s3_move_form").display = True
        self.query_one("#s3_input_move_dst_bucket", Input).focus()

    # ------------------------------------------------------------------
    # New bucket
    # ------------------------------------------------------------------

    def _submit_new_bucket(self) -> None:
        name = self.query_one("#s3_input_bucket_name", Input).value.strip()
        if not name:
            self.app.notify(tr("Bucket name is required"), severity="error", markup=False)
            self.query_one("#s3_input_bucket_name", Input).focus()
            return
        region = self._selected_bucket_region()
        self._hide_all_forms()
        self.run_worker(
            self._create_bucket(name, region),
            exclusive=False,
            name="s3_create_bucket",
        )

    async def _create_bucket(self, name: str, region: str = "") -> None:
        svc = self._get_storage_service()
        if svc is None:
            return
        try:
            await svc.create_bucket(name, region)
            where = region or getattr(svc, "region", "") or ""
            self.app.notify(
                tr("Bucket '{name}' created in {region}", name=name, region=where) if where
                else tr("Bucket '{name}' created", name=name),
                severity="information",
                markup=False,
            )
            await self._load_buckets()
        except ValueError as err:
            self.app.notify(
                tr("Invalid bucket name: {error}", error=err),
                severity="error",
                markup=False,
            )
        except Exception as err:
            logger.error("create_bucket failed: %s", err)
            err_msg = self.scrub(str(err))
            self.app.notify(
                tr("Failed to create bucket: {error}", error=err_msg),
                severity="error",
                markup=False,
            )

    # ------------------------------------------------------------------
    # Delete bucket
    # ------------------------------------------------------------------

    def _action_delete_bucket(self) -> None:
        selected = self._get_selected_bucket()
        if selected is None:
            self.app.notify(tr("No bucket selected"), severity="warning", markup=False)
            return

        bucket = selected.get("name", "")
        region = selected.get("region", "") or ""
        display_name = self.scrub_name(bucket)

        async def _confirm_and_delete() -> None:
            confirmed = await self.app.push_screen_wait(
                ConfirmActionScreen(
                    title=tr("Delete bucket"),
                    description=message_content(
                        tr("Permanently delete bucket [bold]{name}[/bold].", name="${name}"),
                        name=display_name,
                    ),
                    consequences=[
                        tr("The bucket must be empty before it can be deleted"),
                        tr("This operation is irreversible"),
                    ],
                    confirm_text=display_name,
                    action_label=tr("Delete bucket"),
                    severity="danger",
                )
            )
            if confirmed:
                await self._delete_bucket(bucket, display_name, region)

        self.run_worker(_confirm_and_delete(), exclusive=False, name="s3_delete_bucket")

    async def _delete_bucket(self, bucket: str, display_name: str, region: str = "") -> None:
        svc = self._get_storage_service()
        if svc is None:
            return
        try:
            await svc.delete_bucket(bucket, region)
            self.app.notify(
                tr("Bucket '{name}' deleted", name=display_name),
                severity="information",
                markup=False,
            )
            await self._load_buckets()
        except Exception as err:
            logger.error("delete_bucket failed for %s: %s", bucket, err)
            err_msg = self.scrub(str(err))
            self.app.notify(
                tr("Failed to delete bucket: {error}", error=err_msg),
                severity="error",
                markup=False,
            )

    # ------------------------------------------------------------------
    # Delete object
    # ------------------------------------------------------------------

    def _action_delete_object(self) -> None:
        info = self._get_selected_object_info()
        if info is None or info["type"] != "object":
            self.app.notify(tr("Select an object to delete"), severity="warning", markup=False)
            return

        key = info["key"]
        display_key = self.scrub_key(key)

        async def _confirm_and_delete() -> None:
            confirmed = await self.app.push_screen_wait(
                ConfirmActionScreen(
                    title=tr("Delete object"),
                    description=message_content(
                        tr("Permanently delete [bold]{key}[/bold].", key="${key}"),
                        key=display_key,
                    ),
                    consequences=[
                        tr("The object will be permanently removed from the bucket"),
                        tr("This operation is irreversible"),
                    ],
                    confirm_text=display_key,
                    action_label=tr("Delete object"),
                    severity="danger",
                )
            )
            if confirmed:
                await self._delete_object(self._current_bucket, key, display_key)

        self.run_worker(_confirm_and_delete(), exclusive=False, name="s3_delete_object")

    async def _delete_object(self, bucket: str, key: str, display_key: str) -> None:
        svc = self._get_storage_service()
        if svc is None:
            return
        try:
            await svc.delete_object(bucket, key, self._region_of(bucket))
            self.app.notify(
                tr("Object '{key}' deleted", key=display_key),
                severity="information",
                markup=False,
            )
            await self._load_objects()
        except Exception as err:
            logger.error("delete_object failed for %s/%s: %s", bucket, key, err)
            err_msg = self.scrub(str(err))
            self.app.notify(
                tr("Failed to delete object: {error}", error=err_msg),
                severity="error",
                markup=False,
            )

    # ------------------------------------------------------------------
    # Upload
    # ------------------------------------------------------------------

    def _submit_upload(self) -> None:
        local_path = self.query_one("#s3_input_upload_path", Input).value.strip()
        key = self.query_one("#s3_input_upload_key", Input).value.strip()
        if not local_path:
            self.app.notify(tr("Local path is required"), severity="error", markup=False)
            self.query_one("#s3_input_upload_path", Input).focus()
            return
        if not key:
            self.app.notify(tr("Object key is required"), severity="error", markup=False)
            self.query_one("#s3_input_upload_key", Input).focus()
            return
        self._hide_all_forms()
        self.run_worker(
            self._upload_object(self._current_bucket, key, local_path),
            exclusive=False,
            name="s3_upload",
        )

    async def _upload_object(self, bucket: str, key: str, local_path: str) -> None:
        svc = self._get_storage_service()
        if svc is None:
            return
        try:
            await svc.upload_object(bucket, key, local_path, self._region_of(bucket))
            display_key = self.scrub_key(key)
            self.app.notify(
                tr("Uploaded to '{key}'", key=display_key),
                severity="information",
                markup=False,
            )
            await self._load_objects()
        except ValueError as err:
            self.app.notify(str(err), severity="error", markup=False)
        except Exception as err:
            logger.error("upload_object failed: %s", err)
            err_msg = self.scrub(str(err))
            self.app.notify(
                tr("Upload failed: {error}", error=err_msg),
                severity="error",
                markup=False,
            )

    # ------------------------------------------------------------------
    # Download
    # ------------------------------------------------------------------

    def _submit_download(self) -> None:
        local_path = self.query_one("#s3_input_download_path", Input).value.strip()
        info = self._get_selected_object_info()
        if info is None or info["type"] != "object":
            self.app.notify(tr("No object selected"), severity="warning", markup=False)
            self._hide_all_forms()
            return
        if not local_path:
            self.app.notify(tr("Download path is required"), severity="error", markup=False)
            self.query_one("#s3_input_download_path", Input).focus()
            return
        key = info["key"]
        self._hide_all_forms()
        self.run_worker(
            self._download_object(self._current_bucket, key, local_path),
            exclusive=False,
            name="s3_download",
        )

    async def _download_object(self, bucket: str, key: str, local_path: str) -> None:
        svc = self._get_storage_service()
        if svc is None:
            return
        try:
            await svc.download_object(bucket, key, local_path, self._region_of(bucket))
            self.app.notify(
                tr("Downloaded to '{path}'", path=local_path),
                severity="information",
                markup=False,
            )
        except ValueError as err:
            self.app.notify(str(err), severity="error", markup=False)
        except Exception as err:
            logger.error("download_object failed: %s", err)
            err_msg = self.scrub(str(err))
            self.app.notify(
                tr("Download failed: {error}", error=err_msg),
                severity="error",
                markup=False,
            )

    # ------------------------------------------------------------------
    # Copy
    # ------------------------------------------------------------------

    def _submit_copy(self) -> None:
        info = self._get_selected_object_info()
        if info is None or info["type"] != "object":
            self.app.notify(tr("No object selected"), severity="warning", markup=False)
            self._hide_all_forms()
            return
        dst_bucket = self.query_one("#s3_input_copy_dst_bucket", Input).value.strip()
        dst_key = self.query_one("#s3_input_copy_dst_key", Input).value.strip()
        if not dst_bucket:
            self.app.notify(tr("Destination bucket is required"), severity="error", markup=False)
            self.query_one("#s3_input_copy_dst_bucket", Input).focus()
            return
        if not dst_key:
            self.app.notify(tr("Destination key is required"), severity="error", markup=False)
            self.query_one("#s3_input_copy_dst_key", Input).focus()
            return
        src_key = info["key"]
        self._hide_all_forms()
        self.run_worker(
            self._copy_object(self._current_bucket, src_key, dst_bucket, dst_key),
            exclusive=False,
            name="s3_copy",
        )

    async def _copy_object(
        self, src_bucket: str, src_key: str, dst_bucket: str, dst_key: str
    ) -> None:
        svc = self._get_storage_service()
        if svc is None:
            return
        try:
            await svc.copy_object(
                src_bucket, src_key, dst_bucket, dst_key, self._region_of(dst_bucket),
            )
            display_key = self.scrub_key(dst_key)
            self.app.notify(
                tr("Copied to '{key}'", key=display_key),
                severity="information",
                markup=False,
            )
        except ValueError as err:
            self.app.notify(str(err), severity="error", markup=False)
        except Exception as err:
            logger.error("copy_object failed: %s", err)
            err_msg = self.scrub(str(err))
            self.app.notify(
                tr("Copy failed: {error}", error=err_msg),
                severity="error",
                markup=False,
            )

    # ------------------------------------------------------------------
    # Move
    # ------------------------------------------------------------------

    def _submit_move(self) -> None:
        info = self._get_selected_object_info()
        if info is None or info["type"] != "object":
            self.app.notify(tr("No object selected"), severity="warning", markup=False)
            self._hide_all_forms()
            return
        dst_bucket = self.query_one("#s3_input_move_dst_bucket", Input).value.strip()
        dst_key = self.query_one("#s3_input_move_dst_key", Input).value.strip()
        if not dst_bucket:
            self.app.notify(tr("Destination bucket is required"), severity="error", markup=False)
            self.query_one("#s3_input_move_dst_bucket", Input).focus()
            return
        if not dst_key:
            self.app.notify(tr("Destination key is required"), severity="error", markup=False)
            self.query_one("#s3_input_move_dst_key", Input).focus()
            return
        src_key = info["key"]
        self._hide_all_forms()
        self.run_worker(
            self._move_object(self._current_bucket, src_key, dst_bucket, dst_key),
            exclusive=False,
            name="s3_move",
        )

    async def _move_object(
        self, src_bucket: str, src_key: str, dst_bucket: str, dst_key: str
    ) -> None:
        svc = self._get_storage_service()
        if svc is None:
            return
        try:
            await svc.move_object(
                src_bucket, src_key, dst_bucket, dst_key,
                self._region_of(dst_bucket), self._region_of(src_bucket),
            )
            display_key = self.scrub_key(dst_key)
            self.app.notify(
                tr("Moved to '{key}'", key=display_key),
                severity="information",
                markup=False,
            )
            await self._load_objects()
        except ValueError as err:
            self.app.notify(str(err), severity="error", markup=False)
        except Exception as err:
            logger.error("move_object failed: %s", err)
            err_msg = self.scrub(str(err))
            self.app.notify(
                tr("Move failed: {error}", error=err_msg),
                severity="error",
                markup=False,
            )

    # ------------------------------------------------------------------
    # Presigned URL
    # ------------------------------------------------------------------

    def _action_share(self) -> None:
        """Generate and display a presigned URL for the selected object."""
        if self._view != _VIEW_OBJECTS:
            self.app.notify(tr("Open a bucket first"), severity="warning", markup=False)
            return
        info = self._get_selected_object_info()
        if info is None or info["type"] != "object":
            self.app.notify(tr("Select an object to share"), severity="warning", markup=False)
            return
        key = info["key"]
        self.run_worker(
            self._generate_presigned_url(self._current_bucket, key),
            exclusive=False,
            name="s3_presign",
        )

    async def _generate_presigned_url(self, bucket: str, key: str) -> None:
        svc = self._get_storage_service()
        if svc is None:
            return
        try:
            url = await svc.generate_presigned_url(
                bucket, key, region=self._region_of(bucket),
            )
            display_url = self.scrub(url)
            self._hide_all_forms()
            self.query_one("#s3_presigned_url_display", Static).update(
                markup_escape(display_url)
            )
            self.query_one("#s3_url_display").display = True
            self.app.notify(
                tr(
                    "Presigned URL generated (expires in {hours}h): {url}",
                    hours=_PRESIGNED_EXPIRES_IN // 3600,
                    url=display_url,
                ),
                severity="information",
                markup=False,
            )
        except ValueError as err:
            self.app.notify(str(err), severity="error", markup=False)
        except Exception as err:
            logger.error("generate_presigned_url failed: %s", err)
            err_msg = self.scrub(str(err))
            self.app.notify(
                tr("Failed to generate presigned URL: {error}", error=err_msg),
                severity="error",
                markup=False,
            )


# ---------------------------------------------------------------------------
# Module-level utility
# ---------------------------------------------------------------------------

def _format_size(size_bytes: int) -> str:
    """Return a human-readable file size string.

    Uses float division so that partial units (e.g. 1536 bytes → 1.5 KB)
    are displayed with one decimal place of precision.  Whole-byte values
    are rendered as integers (e.g. 512 B, not 512.0 B).
    """
    if size_bytes == 0:
        return _SIZE_TEXTS["B"](0)
    value: float = float(size_bytes)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024.0:
            return _SIZE_TEXTS[unit](int(value) if unit == "B" else f"{value:.1f}")
        value /= 1024.0
    return _SIZE_TEXTS["PB"](f"{value:.1f}")
