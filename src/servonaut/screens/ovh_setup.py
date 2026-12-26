"""OVH credential setup wizard screen.

Sets up the primary OVHcloud account (the ``ovh`` block itself) and adds or
edits EXTRA accounts (``ovh.accounts``), each with its own endpoint and
credentials — an application key set or an OAuth2 service account — and
its own projects, filters, SSH defaults and object storage keys. An extra
account's credentials are tested before it is saved.
"""

from __future__ import annotations

import logging
import subprocess
from dataclasses import replace
from typing import TYPE_CHECKING, List, Optional

from servonaut.utils.markup import escape_markup as escape
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Grid, Horizontal, ScrollableContainer, Vertical
from textual.widget import Widget
from textual.widgets import Button, Footer, Input, Select, Static

from servonaut.i18n import tr, trn
from servonaut.screens.settings.accounts import (
    label_error,
    ovh_auth_kind,
    rebuild_accounts,
    reload_provider_fleet,
)
from servonaut.services.object_storage_regions import (
    OVH_S3_DEFAULT_REGION,
    OVH_S3_REGIONS,
    canonical_ovh_s3_region,
)
from servonaut.runtime import RuntimeCapabilityError, detect_runtime
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.screens._close_when_shown import CloseWhenShownMixin
from servonaut.widgets.action_button import action_label
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen
from servonaut.widgets.secret_input import SecretInput

if TYPE_CHECKING:
    from servonaut.app import ServonautApp

logger = logging.getLogger(__name__)


class OVHSetupScreen(CloseWhenShownMixin, ButtonKeysMixin, WorkspaceScreen):
    """Guided setup wizard for OVHcloud API credentials.

    Supports both classic 3-key auth (Application key + Secret + Consumer key)
    and OAuth2 service account auth (Client ID + Client Secret) for extra
    accounts. Opened with no arguments it sets up the primary account;
    ``add_extra`` adds another account and ``extra`` edits extra account
    number *extra*; ``show_label`` also offers the primary account's label.
    """

    CHAT_REFLOW = True
    # Container padding and scrollbar plus the labelled credential inputs
    # beside the chat column.
    CHAT_MIN_CONTENT_WIDTH = 64
    CONTENT_NARROW_WIDTH = 96

    BINDINGS = [
        Binding("escape", "back", tr("Back"), show=True),
        # Ctrl keys only: the form is all text fields (ctrl+r shows/hides a secret).
        Binding("ctrl+t", "press_button('btn_ovh_test')", tr("Test"), show=True),
        Binding("ctrl+s", "press_button('btn_ovh_save')", tr("Save"), show=True),
        Binding("ctrl+n", "press_button('btn_ovh_add_account')", tr("Add account"), show=True),
        Binding("ctrl+y", "press_button('btn_ovh_request_ck')", tr("Consumer key"), show=True),
    ]

    DEFAULT_CSS = """
    OVHSetupScreen #ovh_label_row,
    OVHSetupScreen #ovh_auth_row {
        height: auto;
    }
    OVHSetupScreen #ovh_input_label,
    OVHSetupScreen #ovh_input_client_id,
    OVHSetupScreen #ovh_input_client_secret_field {
        width: 1fr;
    }
    OVHSetupScreen #ovh_select_auth {
        width: 1fr;
    }
    OVHSetupScreen #btn_ovh_add_account {
        margin: 0 1 0 0;
    }

    OVHSetupScreen .provider_setup_context {
        height: auto;
        padding: 0 1 1 1;
    }
    OVHSetupScreen #ovh_setup_header {
        height: auto;
        margin-bottom: 1;
    }
    OVHSetupScreen .provider_setup_grid {
        height: auto;
        grid-size: 2;
        grid-columns: 1fr 1fr;
        grid-rows: auto;
        grid-gutter: 1 2;
    }
    OVHSetupScreen.-content-narrow .provider_setup_context {
        padding: 0 0 1 0;
    }
    OVHSetupScreen.-content-narrow .provider_setup_grid {
        grid-size: 1;
        grid-columns: 1fr;
        grid-gutter: 1 0;
    }
    """

    # Authentication choices for an extra account.
    _AUTH_CLASSIC = "classic"
    _AUTH_OAUTH = "oauth"

    def __init__(
        self,
        *,
        extra: Optional[int] = None,
        add_extra: bool = False,
        show_label: bool = False,
    ) -> None:
        super().__init__()
        self._extra_index = extra
        self._add_extra = add_extra
        self._show_label = show_label
        # Whether the label row is on screen; decided in compose.
        self._label_shown = False

    @property
    def app(self) -> "ServonautApp":
        return super().app  # type: ignore

    @property
    def _account_mode(self) -> bool:
        """True when the wizard adds or edits an EXTRA account."""
        return self._add_extra or self._extra_index is not None

    def compose(self) -> ComposeResult:
        ovh = self.app.config_manager.get().ovh
        # The primary account's label only matters once there are several
        # accounts; a single-account user never sees the row unasked.
        self._label_shown = (
            self._account_mode or self._show_label or bool(ovh.accounts) or bool(ovh.label)
        )
        yield SafeHeader()
        yield WorkspaceControls(tr("OVH setup"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            yield ScrollableContainer(
                Container(*self._intro_rows(), classes="provider_setup_context"),
                Container(
                    *self._credential_rows(),
                    classes="provider_form_section provider_credentials_section",
                ),
                Grid(*self._option_sections(), classes="provider_setup_grid"),
                Vertical(
                    Static("", id="ovh_test_result"),
                    Horizontal(*self._action_buttons(), classes="ovh_action_row"),
                    classes="provider_setup_actions",
                ),
                id="ovh_setup_container",
                classes="workspace-content",
            )
        yield Footer()

    def _option_sections(self) -> List[Widget]:
        """Group existing option rows without changing their labels or order."""
        sections: List[Widget] = []
        rows: List[Widget] = []
        for widget in self._option_rows():
            if widget.has_class("section_header") and rows:
                sections.append(Container(*rows, classes="provider_form_section"))
                rows = []
            rows.append(widget)
        if rows:
            sections.append(Container(*rows, classes="provider_form_section"))
        return sections

    def _intro_rows(self) -> List[Widget]:
        if self._account_mode:
            title = (
                tr("Add an OVHcloud Account") if self._add_extra else tr("OVHcloud Account")
            )
            rows: List[Widget] = [
                Static(f"[bold $text-accent]{title}[/bold $text-accent]", id="ovh_setup_header"),
                Static(
                    tr(
                        "[dim]Each OVHcloud account has its own API credentials. Its "
                        "servers join the instance list next to your other accounts.[/dim]"
                    ),
                    classes="note",
                ),
            ]
            placeholder = tr("e.g. client-a (servers are shown as client-a/<name>)")
        else:
            rows = [
                Static(
                    tr("[bold $text-accent]OVHcloud setup[/bold $text-accent]"),
                    id="ovh_setup_header",
                ),
                Static(
                    tr(
                        "[dim]Configure OVHcloud API credentials to manage dedicated servers, "
                        "VPS, and Public Cloud instances.[/dim]"
                    ),
                    classes="note",
                ),
            ]
            placeholder = tr("{default} (the name shown for this account)", default="ovh")
        if self._label_shown:
            rows.append(
                Horizontal(
                    Static(tr("Account label:"), classes="label"),
                    Input(placeholder=placeholder, id="ovh_input_label"),
                    classes="setting_row",
                    id="ovh_label_row",
                )
            )
        return rows

    def _credential_rows(self) -> List[Widget]:
        rows: List[Widget] = [
            # Step 1: Endpoint
            Static(tr("[bold]Step 1: API endpoint[/bold]"), classes="section_header"),
            Static(
                tr(
                    "[dim]Choose your OVH region. Most users should use {endpoint}.[/dim]",
                    endpoint="ovh-eu",
                ),
                classes="note",
            ),
            Horizontal(
                Static(tr("Endpoint:"), classes="label"),
                Input(
                    placeholder="ovh-eu",  # not-ui: endpoint name
                    id="ovh_input_endpoint",
                    value="ovh-eu",
                ),
                classes="setting_row",
            ),

            # Step 2: Credentials
            Static(tr("[bold]Step 2: API credentials[/bold]"), classes="section_header"),
            Static(
                tr(
                    "[dim]Visit {url} to create an application "
                    "and obtain your Application key and Secret.\n"
                    "For other regions: {first_region} → {first_url} | "
                    "{second_region} → {second_url}[/dim]",
                    url="https://www.ovh.com/auth/api/createApp",
                    first_region="ovh-ca",
                    first_url="ca.api.ovh.com/createApp/",
                    second_region="ovh-us",
                    second_url="api.us.ovhcloud.com/createApp/",
                ),
                classes="note",
            ),
        ]
        rows.extend([
            Horizontal(
                Static(tr("Authentication:"), classes="label"),
                Select(
                    [
                        (tr("Application key (3 keys)"), self._AUTH_CLASSIC),
                        (tr("OAuth2 service account"), self._AUTH_OAUTH),
                    ],
                    value=self._AUTH_CLASSIC,
                    allow_blank=False,
                    id="ovh_select_auth",
                ),
                classes="setting_row",
                id="ovh_auth_row",
            ),
            Horizontal(
                Static(tr("Client ID:"), classes="label"),
                Input(
                    placeholder=tr("OAuth2 service account client ID"),
                    id="ovh_input_client_id",
                ),
                classes="setting_row ovh-oauth-auth",
            ),
            Horizontal(
                Static(tr("Client secret:"), classes="label"),
                SecretInput(
                    placeholder=tr(
                        "Client secret, {variable} or {path}",
                        variable="$ENV_VAR",
                        path="file:/path",
                    ),
                    id="ovh_input_client_secret",
                ),
                classes="setting_row ovh-oauth-auth",
            ),
        ])
        rows.extend([
            Horizontal(
                Static(tr("Application key:"), classes="label"),
                Input(
                    placeholder=tr("Your OVH application key"),
                    id="ovh_input_app_key",
                ),
                classes="setting_row ovh-classic-auth",
            ),
            Horizontal(
                Static(tr("Application secret:"), classes="label"),
                SecretInput(
                    placeholder=tr(
                        "Your OVH application secret or {variable}", variable="$ENV_VAR",
                    ),
                    id="ovh_input_app_secret",
                ),
                classes="setting_row ovh-classic-auth",
            ),

            # Step 3: Consumer key
            Static(
                tr("[bold]Step 3: Consumer key[/bold]"),
                classes="section_header ovh-classic-auth",
            ),
            Static(
                tr(
                    "[dim]If you already have a Consumer key, enter it below. "
                    "Otherwise, click 'Request Consumer key' to generate one.[/dim]"
                ),
                classes="note ovh-classic-auth",
            ),
            Horizontal(
                Static(tr("Consumer key:"), classes="label"),
                SecretInput(
                    placeholder=tr(
                        "Your OVH consumer key or {variable}", variable="$ENV_VAR",
                    ),
                    id="ovh_input_consumer_key",
                ),
                classes="setting_row ovh-classic-auth",
            ),
            Button(
                action_label(tr("Request consumer key"), "ctrl+y"),
                id="btn_ovh_request_ck",
                variant="default",
                classes="ovh-classic-auth",
            ),
            Static(
                tr(
                    "[dim]After adding new features, click 'Request Consumer key' again "
                    "to grant permissions for all OVH operations.[/dim]"
                ),
                classes="note ovh-classic-auth",
            ),
            Static("", id="ovh_validation_url", classes="ovh-classic-auth"),
        ])
        return rows

    def _option_rows(self) -> List[Widget]:
        return [
            # Step 4: SSH Defaults
            Static(tr("[bold]Step 4: SSH defaults[/bold]"), classes="section_header"),
            Static(
                tr(
                    "[dim]OVH doesn't provide SSH keys via the API. Set the local private "
                    "key to use for connecting to OVH instances. You can also map "
                    "per-instance keys in Settings > SSH Keys.[/dim]"
                ),
                classes="note",
            ),
            Horizontal(
                Static(tr("Default SSH key:"), classes="label"),
                Input(
                    # TRANSLATORS: two example paths of a key file.
                    placeholder=tr(
                        "{first} or {second}",
                        first="~/.ssh/id_rsa",
                        second="~/.ssh/ovh_key",
                    ),
                    id="ovh_input_default_ssh_key",
                ),
                classes="setting_row",
            ),
            Horizontal(
                Static(tr("Default username:"), classes="label"),
                Input(
                    placeholder=tr(
                        "auto ({vps_user} for VPS, {dedicated_user} for dedicated)",
                        vps_user="ubuntu",
                        dedicated_user="debian",
                    ),
                    id="ovh_input_default_username",
                ),
                classes="setting_row",
            ),

            # Step 5: Cloud Project IDs
            Static(tr("[bold]Step 5: Public Cloud projects (optional)[/bold]"), classes="section_header"),
            Static(
                tr(
                    "[dim]Enter comma-separated OVH Public Cloud project IDs to include. "
                    "Leave blank to skip cloud instances.[/dim]"
                ),
                classes="note",
            ),
            Horizontal(
                Static(tr("Project IDs:"), classes="label"),
                Input(
                    placeholder="abc123, def456",  # not-ui: example ids
                    id="ovh_input_project_ids",
                ),
                classes="setting_row",
            ),

            # Step 6: Filters
            Static(tr("[bold]Step 6: Instance filters[/bold]"), classes="section_header"),
            Static(
                tr("[dim]Choose which OVH resource types to include.[/dim]"),
                classes="note",
            ),
            Horizontal(
                Static(tr("Include dedicated servers:"), classes="label"),
                Input(
                    placeholder="true",  # not-ui: the value the field takes
                    id="ovh_input_include_dedicated",
                    value="true",
                ),
                classes="setting_row",
            ),
            Horizontal(
                Static(tr("Include VPS:"), classes="label"),
                Input(
                    placeholder="true",  # not-ui: the value the field takes
                    id="ovh_input_include_vps",
                    value="true",
                ),
                classes="setting_row",
            ),
            Horizontal(
                Static(tr("Include cloud:"), classes="label"),
                Input(
                    placeholder="true",  # not-ui: the value the field takes
                    id="ovh_input_include_cloud",
                    value="true",
                ),
                classes="setting_row",
            ),

            # Step 7: Object Storage (S3-compatible)
            Static(
                tr("[bold]Step 7: Object storage (S3-compatible)[/bold]"),
                classes="section_header",
            ),
            Static(
                tr(
                    "[dim]OVH Object Storage uses S3-compatible credentials "
                    "(separate from the OVH API keys above). Generate them at "
                    "OVH Manager → Public Cloud → Object Storage → Users. "
                    "Leave blank to skip — the S3 file manager will show a "
                    "configuration prompt instead. Both fields support "
                    "[b]{variable}[/b] and [b]{prefix}[/b] prefixes.[/dim]",
                    variable="$ENV_VAR",
                    prefix="file:",
                ),
                classes="note",
            ),
            Horizontal(
                Static(tr("Access key:"), classes="label"),
                SecretInput(
                    placeholder=tr(
                        "your-key or {variable} or {path}",
                        variable="$OVH_S3_ACCESS_KEY",
                        path="file:/path",
                    ),
                    id="ovh_input_s3_access_key",
                ),
                classes="setting_row",
            ),
            Horizontal(
                Static(tr("Secret key:"), classes="label"),
                SecretInput(
                    placeholder=tr(
                        "your-secret or {variable} or {path}",
                        variable="$OVH_S3_SECRET_KEY",
                        path="file:/path",
                    ),
                    id="ovh_input_s3_secret_key",
                ),
                classes="setting_row",
            ),
            Horizontal(
                Static(tr("Region:"), classes="label"),
                Select(
                    options=[
                        (label, code) for label, code in OVH_S3_REGIONS
                    ],
                    id="ovh_input_s3_region",
                    value=OVH_S3_DEFAULT_REGION,
                    allow_blank=False,
                ),
                classes="setting_row",
            ),
            Horizontal(
                Static(tr("Endpoint URL:"), classes="label"),
                Input(
                    placeholder=tr(
                        "{url} (auto-derived from region — leave blank unless you have a custom endpoint)",
                        url="https://s3.<region>.io.cloud.ovh.net",
                    ),
                    id="ovh_input_s3_endpoint_url",
                ),
                classes="setting_row",
            ),
        ]

    def _action_buttons(self) -> List[Widget]:
        test = Button(action_label(tr("Test connection"), "ctrl+t"), id="btn_ovh_test", variant="default")
        back = Button(tr("Back"), id="btn_ovh_back")
        if self._account_mode:
            return [test, Button(action_label(tr("Test & save"), "ctrl+s"), id="btn_ovh_save", variant="primary"), back]
        save = Button(action_label(tr("Save & enable"), "ctrl+s"), id="btn_ovh_save", variant="primary")
        keep_off = Button(tr("Save"), id="btn_ovh_disable")
        self._label_save_buttons(save, keep_off, self.app.config_manager.get().ovh.enabled)
        return [
            test,
            save,
            keep_off,
            Button(action_label(tr("Add another account"), "ctrl+n"), id="btn_ovh_add_account"),
            back,
        ]

    @staticmethod
    def _label_save_buttons(save: Button, keep_off: Button, enabled: bool) -> None:
        """Name the primary account's save buttons after whether OVHcloud is on.

        Save turns OVHcloud on; the second button saves and leaves it off:
        "Disable OVH" while it is on, a plain "Save" while it is off (an
        Object-Storage-only setup saves its keys without listing servers).
        """
        save.label = action_label(tr("Save") if enabled else tr("Save & enable"), "ctrl+s")
        # No key: Disable saves at once, with no confirm.
        keep_off.label = tr("Disable OVH") if enabled else tr("Save")
        keep_off.variant = "error" if enabled else "default"

    def on_mount(self) -> None:
        """Load the account being set up into the form fields."""
        # The form can be left or the app closed before it has finished composing;
        # Textual then dismantles it under this handler and its fields are gone.
        if self.is_being_dismantled():
            return
        config = self.app.config_manager.get()
        ovh = config.ovh
        if self._account_mode:
            source = self._extra_account(ovh)
            if source is None:
                return
        else:
            source = ovh
            # Another account can only join a provider that is set up.
            self.query_one("#btn_ovh_add_account", Button).display = ovh.enabled
        if self._label_shown:
            self.query_one("#ovh_input_label", Input).value = source.label

        self.query_one("#ovh_input_endpoint", Input).value = source.endpoint or "ovh-eu"
        self.query_one("#ovh_input_app_key", Input).value = source.application_key or ""
        self.query_one("#ovh_input_app_secret", Input).value = source.application_secret or ""
        self.query_one("#ovh_input_consumer_key", Input).value = source.consumer_key or ""
        self.query_one("#ovh_input_default_ssh_key", Input).value = source.default_ssh_key or ""
        self.query_one("#ovh_input_default_username", Input).value = source.default_username or ""
        self.query_one("#ovh_input_project_ids", Input).value = ", ".join(
            source.cloud_project_ids
        )
        self.query_one("#ovh_input_include_dedicated", Input).value = (
            "true" if source.include_dedicated else "false"
        )
        self.query_one("#ovh_input_include_vps", Input).value = (
            "true" if source.include_vps else "false"
        )
        self.query_one("#ovh_input_include_cloud", Input).value = (
            "true" if source.include_cloud else "false"
        )
        self._load_auth(source)
        if self._account_mode:
            self._show_inherited_defaults(ovh)

        # S3 / Object Storage credentials — independent of OVH API keys.
        s3 = source.object_storage
        self.query_one("#ovh_input_s3_access_key", Input).value = s3.access_key
        self.query_one("#ovh_input_s3_secret_key", Input).value = s3.secret_key
        s3_region_sel = self.query_one("#ovh_input_s3_region", Select)
        known_regions = {code for _, code in OVH_S3_REGIONS}
        s3_region = canonical_ovh_s3_region(s3.region)
        s3_region_sel.value = (
            s3_region if s3_region in known_regions else OVH_S3_DEFAULT_REGION
        )
        self.query_one("#ovh_input_s3_endpoint_url", Input).value = s3.endpoint_url

    def _extra_account(self, ovh):
        """The extra account being edited, a blank one to add, or None."""
        from servonaut.config.schema import OVHAccount

        index = self._extra_index
        if index is None:
            return OVHAccount()
        if index >= len(ovh.accounts):
            self.app.notify(tr("That OVHcloud account no longer exists."), severity="error")
            self.call_after_refresh(self.action_back)
            return None
        return ovh.accounts[index]

    def _load_auth(self, account) -> None:
        """Fill the OAuth2 fields and show the credential set the account uses.

        A complete OAuth2 client wins over application keys, as it does when
        the account connects, so saving the form never switches its
        credentials.
        """
        self.query_one("#ovh_input_client_id", Input).value = account.client_id
        self.query_one("#ovh_input_client_secret", Input).value = account.client_secret
        oauth = ovh_auth_kind(account) == "OAuth2" or (
            bool(account.client_id or account.client_secret) and not account.application_key
        )
        auth = self._AUTH_OAUTH if oauth else self._AUTH_CLASSIC
        self.query_one("#ovh_select_auth", Select).value = auth
        self._show_auth(auth)

    def _show_inherited_defaults(self, ovh) -> None:
        """Show an extra account which SSH defaults it inherits."""
        # Empty SSH defaults fall back to the primary account's.
        if ovh.default_ssh_key:
            self.query_one("#ovh_input_default_ssh_key", Input).placeholder = (
                tr("{value} (as the primary account)", value=ovh.default_ssh_key)
            )
        if ovh.default_username:
            self.query_one("#ovh_input_default_username", Input).placeholder = (
                tr("{value} (as the primary account)", value=ovh.default_username)
            )

    def _show_auth(self, auth: str) -> None:
        """Show the fields of one credential set and hide the other's."""
        for widget in self.query(".ovh-classic-auth"):
            widget.display = auth == self._AUTH_CLASSIC
        for widget in self.query(".ovh-oauth-auth"):
            widget.display = auth == self._AUTH_OAUTH

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id == "ovh_select_auth" and event.value is not Select.NULL:
            self._show_auth(str(event.value))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        button_id = event.button.id
        if button_id == "btn_ovh_request_ck":
            self._request_consumer_key()
        elif button_id == "btn_ovh_test":
            self._test_connection()
        elif button_id == "btn_ovh_save":
            if self._account_mode:
                # An extra account is saved only once its credentials work.
                self._test_connection(save=True)
            else:
                self._save_config(enable=True)
        elif button_id == "btn_ovh_add_account":
            self.app.switch_screen(OVHSetupScreen(add_extra=True))
        elif button_id == "btn_ovh_disable":
            self._save_config(enable=False)
        elif button_id == "btn_ovh_back":
            self.action_back()

    def _collect_form_values(self) -> dict:
        """Collect and return all form field values."""
        endpoint = self.query_one("#ovh_input_endpoint", Input).value.strip() or "ovh-eu"
        app_key = self.query_one("#ovh_input_app_key", Input).value.strip()
        app_secret = self.query_one("#ovh_input_app_secret", Input).value.strip()
        consumer_key = self.query_one("#ovh_input_consumer_key", Input).value.strip()
        default_ssh_key = self.query_one("#ovh_input_default_ssh_key", Input).value.strip()
        default_username = self.query_one("#ovh_input_default_username", Input).value.strip()
        project_ids_raw = self.query_one("#ovh_input_project_ids", Input).value.strip()
        project_ids = [p.strip() for p in project_ids_raw.split(",") if p.strip()]
        include_dedicated = (
            self.query_one("#ovh_input_include_dedicated", Input).value.strip().lower()
            != "false"
        )
        include_vps = (
            self.query_one("#ovh_input_include_vps", Input).value.strip().lower()
            != "false"
        )
        include_cloud = (
            self.query_one("#ovh_input_include_cloud", Input).value.strip().lower()
            != "false"
        )
        s3_access_key = self.query_one("#ovh_input_s3_access_key", Input).value.strip()
        s3_secret_key = self.query_one("#ovh_input_s3_secret_key", Input).value.strip()
        s3_region_sel = self.query_one("#ovh_input_s3_region", Select)
        s3_region = (
            "" if s3_region_sel.value is Select.NULL else str(s3_region_sel.value)
        )
        s3_endpoint_url = self.query_one("#ovh_input_s3_endpoint_url", Input).value.strip()
        values = {
            'endpoint': endpoint,
            'application_key': app_key,
            'application_secret': app_secret,
            'consumer_key': consumer_key,
            'default_ssh_key': default_ssh_key,
            'default_username': default_username,
            'cloud_project_ids': project_ids,
            'include_dedicated': include_dedicated,
            'include_vps': include_vps,
            'include_cloud': include_cloud,
            's3_access_key': s3_access_key,
            's3_secret_key': s3_secret_key,
            's3_region': s3_region,
            's3_endpoint_url': s3_endpoint_url,
        }
        if self._label_shown:
            values['label'] = self.query_one("#ovh_input_label", Input).value.strip()
        auth = self.query_one("#ovh_select_auth", Select).value
        oauth = auth == self._AUTH_OAUTH
        client_id = self.query_one("#ovh_input_client_id", Input).value.strip()
        client_secret = self.query_one("#ovh_input_client_secret", Input).value.strip()
        # Only the chosen credential set is kept: a hidden, stale set
        # would decide which one the account really uses.
        values['auth'] = self._AUTH_OAUTH if oauth else self._AUTH_CLASSIC
        values['client_id'] = client_id if oauth else ""
        values['client_secret'] = client_secret if oauth else ""
        if oauth:
            for key in ('application_key', 'application_secret', 'consumer_key'):
                values[key] = ""
        return values

    def _label_problem(self, values: dict) -> Optional[str]:
        """Why the typed label cannot name this account, or None."""
        if not self._label_shown:
            return None
        config = self.app.config_manager.get()
        if not self._account_mode:
            index = None
        elif self._extra_index is None:
            index = len(config.ovh.accounts)
        else:
            index = self._extra_index
        return label_error(config, "ovh", values.get('label', ''), index=index)

    def _request_consumer_key(self) -> None:
        """Initiate the OVH consumer key request flow."""
        values = self._collect_form_values()
        if not values['application_key'] or not values['application_secret']:
            self.app.notify(
                tr("Application key and Secret are required to request a Consumer key."),
                severity="error",
            )
            return

        self.app.notify(tr("Requesting Consumer key from OVH..."), severity="information")
        self.run_worker(
            self._do_request_consumer_key(values),
            name="ovh_request_ck",
            exclusive=True,
        )

    async def _install_ovh_if_needed(self) -> bool:
        """Ensure python-ovh is installed when the runtime permits it."""
        try:
            import ovh  # noqa: F401
            return True
        except ImportError:
            pass

        runtime = getattr(self.app, "runtime_layout", None) or detect_runtime()
        capability = runtime.package_management
        if runtime.is_frozen:
            self.app.notify(
                tr(
                    "This packaged build is missing python-ovh. "
                    "Repair or reinstall the complete bundle."
                ),
                severity="error",
                timeout=10,
                markup=False,
            )
            return False

        try:
            argv = capability.dependency_install_argv(["ovh"])
        except RuntimeCapabilityError:
            self.app.notify(
                tr("The current Servonaut runtime cannot install python-ovh."),
                severity="error",
                timeout=10,
                markup=False,
            )
            return False

        self.app.notify(
            tr("Installing python-ovh package..."), severity="information", markup=False
        )

        try:
            import asyncio

            await asyncio.to_thread(subprocess.check_call, argv)
            logger.info("python-ovh installed via runtime package capability")
            return True
        except (subprocess.CalledProcessError, OSError) as exc:
            logger.error("Failed to install python-ovh: %s", exc)
            self.app.notify(
                tr("Failed to install python-ovh. Retry from a terminal."),
                severity="error",
                timeout=10,
                markup=False,
            )
            return False

    async def _do_request_consumer_key(self, values: dict) -> None:
        """Worker: request consumer key from OVH API."""
        if not await self._install_ovh_if_needed():
            return

        from servonaut.config.schema import OVHConfig
        from servonaut.services.ovh_service import OVHService

        temp_config = OVHConfig(
            enabled=False,
            endpoint=values['endpoint'],
            application_key=values['application_key'],
            application_secret=values['application_secret'],
        )
        # An extra account is tested with its own credentials only.
        svc = OVHService(temp_config, allow_ambient_config=not self._account_mode)
        try:
            result = await svc.request_consumer_key()
            ck = result.get('consumerKey') or ''
            url = result.get('validationUrl') or ''
            if ck:
                self.query_one("#ovh_input_consumer_key", Input).value = ck
                self.query_one("#ovh_validation_url", Static).update(
                    "\n".join((
                        tr("[bold $text-success]Consumer key received![/bold $text-success]"),
                        tr("[dim]Validation URL (open in browser to activate):[/dim]"),
                        f"[$text-accent]{escape(url)}[/$text-accent]",
                        tr("[dim]After granting access, click 'Test connection'.[/dim]"),
                    ))
                )
                self.app.notify(
                    tr("Consumer key received! Open the validation URL to activate it."),
                    severity="information",
                    timeout=10,
                )
            else:
                self.query_one("#ovh_validation_url", Static).update(
                    tr("[$text-error]Failed to obtain Consumer key[/$text-error]")
                )
        except Exception as e:
            logger.error("Consumer key request failed: %s", e)
            self.query_one("#ovh_validation_url", Static).update(
                tr("[$text-error]Failed to request Consumer key. Check credentials and try again.[/$text-error]")
            )
            self.app.notify(tr("Consumer key request failed. Check credentials."), severity="error")

    def _test_connection(self, save: bool = False) -> None:
        """Test OVH connection with current form values.

        With *save* (an extra account), the account is stored once the
        test succeeds, and never when it fails.
        """
        values = self._collect_form_values()
        if save:
            problem = self._label_problem(values)
            if problem is not None:
                self.app.notify(problem, severity="error", markup=False)
                self.query_one("#ovh_input_label", Input).focus()
                return
        if values.get('auth') == self._AUTH_OAUTH:
            if not (values['client_id'] and values['client_secret']):
                self.app.notify(
                    tr("Enter the Client ID and Client secret to test."),
                    severity="warning",
                )
                return
        elif save and not all(
            values[key] for key in ('application_key', 'application_secret', 'consumer_key')
        ):
            # An extra account never borrows the primary's keys, so all
            # three must be its own.
            self.app.notify(
                tr(
                    "Enter the Application key, Application secret and Consumer key "
                    "(or request one) to save this account."
                ),
                severity="warning",
            )
            return
        elif not values['application_key']:
            self.app.notify(
                tr("Enter at least Application key and Consumer key to test."),
                severity="warning",
            )
            return

        self.query_one("#ovh_test_result", Static).update(tr("[dim]Testing connection...[/dim]"))
        self.run_worker(
            self._do_test_connection(values, save=save),
            name="ovh_test",
            exclusive=True,
        )

    async def _do_test_connection(self, values: dict, save: bool = False) -> bool:
        """Worker: test OVH API credentials."""
        if not await self._install_ovh_if_needed():
            return False

        from servonaut.config.schema import OVHConfig
        from servonaut.services.ovh_service import OVHService

        temp_config = OVHConfig(
            enabled=False,
            endpoint=values['endpoint'],
            application_key=values['application_key'],
            application_secret=values['application_secret'],
            consumer_key=values['consumer_key'],
            client_id=values.get('client_id', ''),
            client_secret=values.get('client_secret', ''),
        )
        # An extra account is tested with its own credentials only.
        svc = OVHService(temp_config, allow_ambient_config=not self._account_mode)
        try:
            result = await svc.test_connection()
            if result['success']:
                self.query_one("#ovh_test_result", Static).update(
                    tr(
                        "[$text-success]Connection successful! Account: {account}[/$text-success]",
                        account=escape(result['account']),
                    )
                )
                self.app.notify(
                    tr("OVH connected as: {account}", account=result['account']),
                    severity="information",
                    markup=False,
                )
            else:
                self.query_one("#ovh_test_result", Static).update(
                    tr(
                        "[$text-error]Connection failed: {error}[/$text-error]",
                        error=escape(result['message']),
                    )
                )
                self.app.notify(
                    tr("OVH connection failed: {error}", error=result['message']),
                    severity="error",
                    markup=False,
                )
        except Exception as e:
            logger.error("OVH connection test failed: %s", e)
            self.query_one("#ovh_test_result", Static).update(
                tr("[$text-error]Connection test failed. Check credentials and try again.[/$text-error]")
            )
            self.app.notify(tr("OVH connection test failed. Check credentials."), severity="error")
            result = {'success': False}
        if save:
            if result['success']:
                await self._store_extra_account(values)
            else:
                self.app.notify(
                    tr("The account was not saved: its credentials do not work."),
                    severity="error",
                    markup=False,
                )
        return bool(result['success'])

    def _save_config(self, enable: bool) -> None:
        """Save the primary account (``enable`` False disables OVH).

        When enabling, auto-installs python-ovh if missing and reloads the
        provider accounts, so a restart is not required.

        Args:
            enable: Whether to enable the OVH provider.
        """
        values = self._collect_form_values()
        problem = self._label_problem(values)
        if problem is not None:
            self.app.notify(problem, severity="error", markup=False)
            self.query_one("#ovh_input_label", Input).focus()
            return
        config = self.app.config_manager.get()
        was_enabled = config.ovh.enabled

        s3_config = replace(
            config.ovh.object_storage,
            access_key=values['s3_access_key'],
            secret_key=values['s3_secret_key'],
            region=values['s3_region'],
            endpoint_url=values['s3_endpoint_url'],
        )
        # ``replace`` keeps what the form does not show — the audit path,
        # cost alerts, the label and the extra accounts — exactly as saved.
        ovh_config = replace(
            config.ovh,
            enabled=enable,
            endpoint=values['endpoint'],
            application_key=values['application_key'],
            application_secret=values['application_secret'],
            consumer_key=values['consumer_key'],
            client_id=values['client_id'],
            client_secret=values['client_secret'],
            default_ssh_key=values['default_ssh_key'],
            default_username=values['default_username'],
            cloud_project_ids=values['cloud_project_ids'],
            include_dedicated=values['include_dedicated'],
            include_vps=values['include_vps'],
            include_cloud=values['include_cloud'],
            object_storage=s3_config,
        )
        if self._label_shown:
            ovh_config = replace(ovh_config, label=values['label'])
        config.ovh = ovh_config

        try:
            self.app.config_manager.save(config)
        except Exception as e:
            logger.error("Failed to save OVH config: %s", e)
            self.app.notify(tr("Failed to save OVH configuration. Check logs for details."), severity="error")
            return
        # Every surface moves to the saved accounts together, Object Storage
        # included (so the sidebar's S3 entry appears at once); disabling
        # makes the OVH services go away.
        rebuild_accounts(self.app)
        if enable:
            # The form stays open: its buttons now act on an enabled OVHcloud.
            self._label_save_buttons(
                self.query_one("#btn_ovh_save", Button),
                self.query_one("#btn_ovh_disable", Button),
                True,
            )
            self.app.notify(tr("OVH configuration saved."), severity="information")
            logger.info("OVH configuration saved: enabled=True, endpoint=%s", values['endpoint'])
            self.run_worker(
                self._ensure_ovh_ready(),
                name="ovh_setup",
                exclusive=True,
            )
        else:
            self.app.notify(
                tr("OVH disabled and settings saved.") if was_enabled
                else tr("OVH settings saved; OVHcloud stays disabled."),
                severity="information",
            )
            logger.info("OVH configuration saved: enabled=False")
            self.action_back()

    def _ovh_inventory(self):
        """Every OVH account as one inventory; None when none is usable."""
        lookup = getattr(self.app, "provider_inventory", None)
        return lookup("ovh") if callable(lookup) else None

    async def _ensure_ovh_ready(self) -> None:
        """Install python-ovh if needed, then fetch every account's instances."""
        if not await self._install_ovh_if_needed():
            self.action_back()
            return

        if self._ovh_inventory() is None:
            from servonaut.config.accounts import primary_label

            config = self.app.config_manager.get()
            key = primary_label("ovh", config).lower()
            unavailable = getattr(getattr(self.app, "accounts", None), "unavailable", None) or {}
            reason = unavailable.get(f"ovh:{key}")
            self.app.notify(
                tr("OVH service init failed: {reason}", reason=reason)
                if reason
                else tr("OVH service init failed: no usable OVH account"),
                severity="error",
                markup=False,
            )
            self.action_back()
            return

        # Fetch instances immediately
        self.app.notify(tr("Fetching OVH instances..."), severity="information")
        try:
            instances, error = await reload_provider_fleet(self.app, "ovh")
        except Exception as e:
            logger.error("OVH instance fetch failed: %s", e)
            self.app.notify(
                tr("OVH enabled but fetch failed: {error}", error=e),
                severity="warning",
                timeout=8,
                markup=False,
            )
            self.action_back()
            return
        if error:
            self.app.notify(
                tr("OVH refresh incomplete. {error}", error=error),
                severity="warning", markup=False,
            )
        if instances:
            self.app.notify(
                trn(
                    "OVH enabled — {count} instance loaded.",
                    "OVH enabled — {count} instances loaded.",
                    count=len(instances),
                ),
                severity="information",
                timeout=8,
            )
        else:
            self.app.notify(
                tr("OVH enabled — no instances found. Check your filters and project IDs."),
                severity="warning",
                timeout=8,
            )

        self.action_back()

    async def _store_extra_account(self, values: dict) -> None:
        """Save the tested extra account, reload the accounts, list its servers."""
        from servonaut.config.schema import OVHAccount

        config = self.app.config_manager.get()
        accounts = list(config.ovh.accounts)
        index = self._extra_index
        editing = index is not None and index < len(accounts)
        previous = accounts[index] if editing else OVHAccount()
        account = replace(
            previous,
            label=values['label'],
            endpoint=values['endpoint'],
            application_key=values['application_key'],
            application_secret=values['application_secret'],
            consumer_key=values['consumer_key'],
            client_id=values['client_id'],
            client_secret=values['client_secret'],
            default_ssh_key=values['default_ssh_key'],
            default_username=values['default_username'],
            cloud_project_ids=values['cloud_project_ids'],
            include_dedicated=values['include_dedicated'],
            include_vps=values['include_vps'],
            include_cloud=values['include_cloud'],
            object_storage=replace(
                previous.object_storage,
                access_key=values['s3_access_key'],
                secret_key=values['s3_secret_key'],
                region=values['s3_region'],
                endpoint_url=values['s3_endpoint_url'],
            ),
        )
        if editing:
            accounts[index] = account
        else:
            accounts.append(account)
        config.ovh = replace(config.ovh, accounts=accounts)
        try:
            self.app.config_manager.save(config)
        except Exception as exc:
            logger.error("Failed to save the OVH account: %s", exc)
            self.app.notify(
                tr("Failed to save the OVH account. Check logs for details."), severity="error"
            )
            return
        rebuild_accounts(self.app)
        label = values['label']
        self.app.notify(tr("OVH account '{label}' saved.", label=label), markup=False)

        if self._ovh_inventory() is not None:
            try:
                instances, error = await reload_provider_fleet(self.app, "ovh")
            except Exception as exc:
                logger.error("OVH fetch after adding an account failed: %s", exc)
                self.app.notify(
                    tr("Listing the OVH instances failed: {error}", error=exc),
                    severity="warning",
                    markup=False,
                )
            else:
                if error:
                    self.app.notify(
                        tr("OVH refresh incomplete. {error}", error=error),
                        severity="warning", markup=False,
                    )
                count = sum(
                    1 for row in instances
                    if str(row.get("account") or "").lower() == label.lower()
                )
                self.app.notify(
                    trn(
                        "OVH account '{label}': {count} instance loaded.",
                        "OVH account '{label}': {count} instances loaded.",
                        label=label,
                        count=count,
                    ),
                    severity="information",
                    markup=False,
                )
        self.action_back()

    def action_back(self) -> None:
        """Return to previous screen."""
        self.pop_when_shown()
