"""IP Ban Configurations settings panel.

Migrated from the legacy ``settings.py`` Section 6 (compose lines 145-294 and
helpers ``_handle_ipban_*`` / ``_discover_*``). Behaviour is identical to the
original: a DataTable lists configured :class:`~servonaut.config.schema.IPBanConfig`
entries; Add / Edit / Remove buttons toggle an inline CRUD form; a Discover
button queries AWS WAF / EC2 APIs asynchronously to populate the method-specific
dropdowns.

Each entry belongs to an AWS account (``IPBanConfig.account``, empty for the
default one). The Account row appears only when there are several AWS
accounts, and discovery runs with the chosen account's credentials.

Panel-specific defaults live in :attr:`DEFAULT_CSS`; the settings stylesheet
provides the scoped record and form layout.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from textual.app import ComposeResult
from textual.containers import Container, Horizontal, Vertical
from textual.widgets import Button, DataTable, Input, Select, Static

from servonaut.config.schema import IPBanConfig
from servonaut.i18n import tr, trn
from servonaut.screens._demo_resolve import display_text
from servonaut.screens._provider_accounts import (
    UnknownAccountError,
    account_ref,
    aws_context,
    provider_accounts,
    shown_label,
)
from servonaut.screens.settings.base import SettingsPanel
from servonaut.screens.settings.forms import setting_row
from servonaut.services.accounts.aws_account import aws_client
from servonaut.utils.markup import cell, literal
from servonaut.widgets.redrawn_table import RedrawnTable

logger = logging.getLogger(__name__)

_AWS_REGIONS: List[tuple[str, str]] = [
    (tr("US East (N. Virginia)"), "us-east-1"),
    (tr("US East (Ohio)"), "us-east-2"),
    (tr("US West (N. California)"), "us-west-1"),
    (tr("US West (Oregon)"), "us-west-2"),
    (tr("EU (Ireland)"), "eu-west-1"),
    (tr("EU (Frankfurt)"), "eu-central-1"),
    (tr("EU (London)"), "eu-west-2"),
    (tr("EU (Paris)"), "eu-west-3"),
    (tr("EU (Stockholm)"), "eu-north-1"),
    (tr("EU (Milan)"), "eu-south-1"),
    (tr("Asia Pacific (Tokyo)"), "ap-northeast-1"),
    (tr("Asia Pacific (Seoul)"), "ap-northeast-2"),
    (tr("Asia Pacific (Singapore)"), "ap-southeast-1"),
    (tr("Asia Pacific (Sydney)"), "ap-southeast-2"),
    (tr("Asia Pacific (Mumbai)"), "ap-south-1"),
    (tr("Asia Pacific (Hong Kong)"), "ap-east-1"),
    (tr("Canada (Central)"), "ca-central-1"),
    (tr("South America (Sao Paulo)"), "sa-east-1"),
    (tr("Middle East (Bahrain)"), "me-south-1"),
    (tr("Africa (Cape Town)"), "af-south-1"),
]


class IpBanPanel(SettingsPanel):
    """CRUD editor for :class:`~servonaut.config.schema.IPBanConfig` entries.

    Provides a DataTable overview and an inline form for WAF IP sets, Security
    Groups, and Network ACLs.  AWS discovery is performed in a background worker
    so the TUI remains responsive.
    """

    PANEL_ID = "ip_ban"
    TITLE = tr("IP ban configurations")
    DESCRIPTION = tr('Reusable AWS targets for WAF, security-group and network-ACL bans.')

    DEFAULT_CSS = """
    IpBanPanel .ipban-action-row {
        height: auto;
        margin-bottom: 1;
    }
    IpBanPanel #ipban-form-container {
        border: round $primary;
        background: $boost;
        padding: 1 2;
        margin-top: 1;
        height: auto;
    }
    IpBanPanel #ipban-form-container Select {
        height: 3;
        max-height: 3;
    }
    IpBanPanel .ipban-form-actions {
        height: auto;
        margin-top: 1;
    }
    IpBanPanel #ipban_waf_fields,
    IpBanPanel #ipban_sg_fields,
    IpBanPanel #ipban_nacl_fields {
        height: auto;
        padding: 0;
    }
    IpBanPanel .ipban-discover-row {
        height: auto;
    }
    """

    def __init__(self) -> None:
        super().__init__()
        # Name of the config being edited; None when adding a new one.
        self._editing_ipban_name: Optional[str] = None
        # Account of the entry in the form, kept as-is on hosts without an
        # account registry.
        self._form_account_fallback: str = ""
        # Real config names in table order (the table may show stand-ins).
        self._ipban_names: List[str] = []
        # Raw discovery results kept so Select auto-fill can look up names.
        self._discovered_ip_sets: List[Dict[str, str]] = []
        self._discovered_sgs: List[Dict[str, str]] = []
        self._discovered_nacls: List[Dict[str, str]] = []

    # ------------------------------------------------------------------
    # Composition
    # ------------------------------------------------------------------

    def form_rows(self) -> ComposeResult:
        """Yield the IP ban CRUD form rows."""
        account_row = setting_row(
            tr("Account:"),
            Select(
                [],
                prompt=tr("Select account..."),
                id="ipban_select_account",
                allow_blank=True,
            ),
        )
        account_row.id = "ipban_account_row"
        with Vertical(classes="settings-form-section settings-operations-section"):
            yield Static(tr("Configured targets"), classes="settings-group-title", markup=False)
            yield Static(
                tr(
                    "Configure WAF IP sets, security groups or NACLs for IP banning. "
                    "WAF IP sets are the recommended method."
                ),
                classes="note",
            )
            yield RedrawnTable(id="ipban_table")
            yield Horizontal(
                Button(tr("Add"), id="btn_ipban_add", variant="primary"),
                Button(tr("Edit"), id="btn_ipban_edit"),
                Button(tr("Remove"), id="btn_ipban_remove", variant="error"),
                classes="ipban-action-row",
            )
        # Inline CRUD form — hidden until Add / Edit is pressed.
        yield Container(
            Static(tr("Target details"), classes="settings-group-title", markup=False),
            # Common fields
            setting_row(
                tr("Name:"),
                Input(
                    placeholder=tr("e.g. production-waf-blocklist"),
                    id="ipban_input_name",
                ),
            ),
            # Shown only when there is an account to choose (see
            # _fill_account_select).
            account_row,
            setting_row(
                tr("Method:"),
                Select(
                    options=[
                        (tr("WAF IP Set (recommended)"), "waf"),
                        (tr("Security Group"), "security_group"),
                        (tr("Network ACL"), "nacl"),
                    ],
                    prompt=tr("Select method..."),
                    id="ipban_select_method",
                ),
            ),
            setting_row(
                tr("Region:"),
                Select(
                    [(f"{label} ({value})", value) for label, value in _AWS_REGIONS],
                    prompt=tr("Select region..."),
                    id="ipban_select_region",
                    allow_blank=True,
                ),
            ),
            # Discover button row
            Horizontal(
                Button(tr("Discover from AWS"), id="btn_ipban_discover", variant="default"),
                Static(
                    tr("Select a method and region first, then discover available resources"),
                    id="ipban_discover_hint",
                    classes="note",
                ),
                classes="ipban-discover-row setting_row",
            ),
            # WAF-specific fields
            Container(
                setting_row(
                    tr("WAF IP Set:"),
                    Select(
                        [],
                        prompt=tr("Discover or enter manually below"),
                        id="ipban_select_ip_set",
                        allow_blank=True,
                    ),
                ),
                setting_row(
                    tr("IP Set ID:"),
                    Input(
                        placeholder=tr("e.g. 12345678-abcd-1234-efgh-123456789012"),
                        id="ipban_input_ip_set_id",
                    ),
                ),
                setting_row(
                    tr("IP Set Name:"),
                    Input(
                        placeholder=tr("e.g. my-blocklist"),
                        id="ipban_input_ip_set_name",
                    ),
                ),
                setting_row(
                    tr("WAF Scope:"),
                    Select(
                        options=[
                            (tr("Regional (ALB, API Gateway)"), "REGIONAL"),
                            (tr("CloudFront (Global)"), "CLOUDFRONT"),
                        ],
                        value="REGIONAL",
                        prompt=tr("Select"),
                        id="ipban_select_waf_scope",
                    ),
                ),
                id="ipban_waf_fields",
                classes="settings-form-section settings-operations-section",
            ),
            # Security Group fields
            Container(
                setting_row(
                    tr("Security Group:"),
                    Select(
                        [],
                        prompt=tr("Discover or enter manually below"),
                        id="ipban_select_sg",
                        allow_blank=True,
                    ),
                ),
                setting_row(
                    tr("Security Group ID:"),
                    Input(
                        placeholder=tr("e.g. sg-0123456789abcdef0"),
                        id="ipban_input_sg_id",
                    ),
                ),
                id="ipban_sg_fields",
                classes="settings-form-section settings-operations-section",
            ),
            # NACL fields
            Container(
                setting_row(
                    tr("Network ACL:"),
                    Select(
                        [],
                        prompt=tr("Discover or enter manually below"),
                        id="ipban_select_nacl",
                        allow_blank=True,
                    ),
                ),
                setting_row(
                    tr("NACL ID:"),
                    Input(
                        placeholder=tr("e.g. acl-0123456789abcdef0"),
                        id="ipban_input_nacl_id",
                    ),
                ),
                setting_row(
                    tr("Rule Number Start:"),
                    Input(placeholder="100", id="ipban_input_rule_number_start"),
                ),
                id="ipban_nacl_fields",
                classes="settings-form-section settings-operations-section",
            ),
            # Form action buttons
            Horizontal(
                Button(tr("Save entry"), id="btn_ipban_save", variant="primary"),
                Button(tr("Cancel"), id="btn_ipban_cancel"),
                classes="ipban-form-actions",
            ),
            id="ipban-form-container",
            classes="settings-form-section settings-operations-section",
        )

    # ------------------------------------------------------------------
    # SettingsPanel lifecycle
    # ------------------------------------------------------------------

    def load(self) -> None:
        """Populate the table from config and hide the inline form."""
        self._populate_ipban_table()
        self.query_one("#ipban-form-container").display = False
        self.query_one("#ipban_waf_fields").display = False
        self.query_one("#ipban_sg_fields").display = False
        self.query_one("#ipban_nacl_fields").display = False
        self._snapshot_now()

    def collect(self) -> Dict[str, Any]:
        """Not used for inline-CRUD panels; returns current config list as-is.

        The real save path goes through :meth:`_handle_ipban_save`.  The
        per-panel Save button in the dock calls :meth:`persist` which delegates
        here only so the base class bookkeeping (dirty-marker) works correctly.
        """
        config = self.app.config_manager.get()
        return {"ip_ban_configs": config.ip_ban_configs}

    def persist(self) -> None:
        """No-op at the panel level — individual entries are saved via the form.

        The base-class Save dock is not meaningfully useful for an inline-CRUD
        panel, but the method must exist so the contract is satisfied and the
        dirty-marker clears correctly after explicit form saves.
        """
        self._finish_save(tr("IP ban configurations are saved per entry."))

    def is_dirty(self) -> bool:
        """Always False: dirty state is managed per entry via inline form."""
        return False

    def current_values(self) -> Dict[str, Any]:
        """Return empty dict — dirty tracking is not row-based for this panel."""
        return {}

    # ------------------------------------------------------------------
    # Table helpers
    # ------------------------------------------------------------------

    def refresh_after_demo_toggle(self) -> None:
        """Redraw the table; an open form holds values drawn for the old mode."""
        super().refresh_after_demo_toggle()
        if getattr(self.app, "demo_mode", False):
            self._hide_form()
        table = self.query_one("#ipban_table", DataTable)
        row = table.cursor_row
        self._populate_ipban_table()
        if 0 < row < table.row_count:
            table.move_cursor(row=row)

    def _populate_ipban_table(self) -> None:
        """Rebuild the DataTable from current config.

        Configurations are named after what they protect and point at the
        account's WAF IP sets, security groups and NACLs: demo mode shows
        stand-ins. Rows are looked up by position, never by the shown name.
        """
        config = self.app.config_manager.get()
        table = self.query_one("#ipban_table", DataTable)
        table.clear(columns=True)
        multi = len(provider_accounts(self.app, "aws")) > 1
        if multi:
            table.add_columns(
                tr("Name"), tr("Account"), tr("Method"), tr("Region"), tr("Details")
            )
        else:
            table.add_columns(tr("Name"), tr("Method"), tr("Region"), tr("Details"))
        table.cursor_type = "row"
        redaction = (
            getattr(self.app, "redaction_service", None)
            if getattr(self.app, "demo_mode", False) else None
        )
        self._ipban_names = [cfg.name for cfg in config.ip_ban_configs]
        for cfg in config.ip_ban_configs:
            name = redaction.redact_name(cfg.name) if redaction else cfg.name
            details = _entry_details(cfg, redaction)
            cells = [name, cfg.method, cfg.region or tr("N/A"), details]
            if multi:
                cells.insert(1, self._account_cell(cfg.account))
            table.add_row(*(cell(value) for value in cells))

    def _account_cell(self, account: str) -> str:
        """An entry's account as the table shows it; flags a removed one.

        Account labels are stand-ins in demo mode.
        """
        try:
            ref = account_ref(self.app, "aws", account)
        except UnknownAccountError:
            return tr("{account} (not configured)", account=shown_label(self.app, account))
        return shown_label(self.app, ref.label if ref is not None else account)

    def _get_selected_name(self) -> Optional[str]:
        """Return the real name of the currently-highlighted configuration."""
        table = self.query_one("#ipban_table", DataTable)
        names = self._ipban_names
        if table.row_count == 0 or not 0 <= table.cursor_row < len(names):
            return None
        return names[table.cursor_row]

    def _refused_in_demo_mode(self) -> bool:
        """Editing and discovery fill the form with real names and ids."""
        if not getattr(self.app, "demo_mode", False):
            return False
        self.app.notify(
            tr(
                "Editing and discovery are disabled in demo mode — the form "
                "would show the real names and ids. Press ctrl+shift+d to turn "
                "demo mode off."
            ),
            severity="warning",
            markup=False,
        )
        return True

    # ------------------------------------------------------------------
    # Form visibility helpers
    # ------------------------------------------------------------------

    def _show_form(self) -> None:
        self.query_one("#ipban-form-container").display = True

    def _hide_form(self) -> None:
        self.query_one("#ipban-form-container").display = False
        self._editing_ipban_name = None

    def _clear_form(self) -> None:
        """Reset every form field to blank / default and hide method sub-panels."""
        self.query_one("#ipban_input_name", Input).value = ""
        self.query_one("#ipban_input_ip_set_id", Input).value = ""
        self.query_one("#ipban_input_ip_set_name", Input).value = ""
        self.query_one("#ipban_input_sg_id", Input).value = ""
        self.query_one("#ipban_input_nacl_id", Input).value = ""
        self.query_one("#ipban_input_rule_number_start", Input).value = ""
        self.query_one("#ipban_select_method", Select).clear()
        self.query_one("#ipban_select_region", Select).clear()
        self.query_one("#ipban_select_waf_scope", Select).value = "REGIONAL"
        self.query_one("#ipban_select_ip_set", Select).set_options([])
        self.query_one("#ipban_select_sg", Select).set_options([])
        self.query_one("#ipban_select_nacl", Select).set_options([])
        self._discovered_ip_sets = []
        self._discovered_sgs = []
        self._discovered_nacls = []
        self._set_method_fields_visible(None)
        self._fill_account_select("")

    def _choose(self, selector: str, stored: str) -> None:
        """Choose the *stored* value; one the list does not offer is left out.

        Entries saved without a choice hold the text "Select.NULL", and setting
        a value that is not on the list raises.
        """
        select = self.query_one(selector, Select)
        if any(value == stored for _, value in select._options):
            select.value = stored

    def _fill_account_select(self, current: str) -> None:
        """Offer the AWS accounts, with *current* ("" = default) chosen.

        The row is shown when there is a choice to make, or when *current*
        names an account that is no longer configured, so the entry can be
        moved to one that is (saving refuses the missing one).
        """
        self._form_account_fallback = current
        row = self.query_one("#ipban_account_row")
        select = self.query_one("#ipban_select_account", Select)
        refs = provider_accounts(self.app, "aws")
        if not refs:  # no account registry: nothing to choose from
            select.set_options([])
            row.display = False
            return
        # Demo mode shows stand-in labels; each value stays the real label.
        options = [(shown_label(self.app, ref.label), ref.label) for ref in refs]
        wanted = current.lower() if current else refs[0].key
        chosen = next((ref.label for ref in refs if ref.key == wanted), None)
        missing = bool(current) and chosen is None
        if missing:
            options.append(
                (
                    tr("{account} (not configured)", account=shown_label(self.app, current)),
                    current,
                )
            )
            chosen = current
        select.set_options(options)
        if chosen is not None:
            select.value = chosen
        row.display = len(refs) > 1 or missing

    def _form_account(self) -> Optional[str]:
        """The account to save for the entry ("" = the default account).

        Returns None, after telling the user, when the chosen account is
        not configured.
        """
        if not provider_accounts(self.app, "aws"):
            return self._form_account_fallback
        value = self.query_one("#ipban_select_account", Select).value
        if not isinstance(value, str) or not value:
            return ""
        try:
            ref = account_ref(self.app, "aws", value)
        except UnknownAccountError:
            self.app.notify(
                tr(
                    "AWS account '{account}' is not configured. "
                    "Choose a configured account.",
                    account=shown_label(self.app, value),
                ),
                severity="error",
                markup=False,
            )
            self.query_one("#ipban_select_account", Select).focus()
            return None
        # The default account is saved as "" so the entry keeps following
        # it even if the account is renamed.
        return "" if ref.primary else ref.label

    def _set_method_fields_visible(self, method: Optional[str]) -> None:
        """Show only the sub-form container that matches *method*."""
        self.query_one("#ipban_waf_fields").display = (method == "waf")
        self.query_one("#ipban_sg_fields").display = (method == "security_group")
        self.query_one("#ipban_nacl_fields").display = (method == "nacl")

    # ------------------------------------------------------------------
    # CRUD actions
    # ------------------------------------------------------------------

    def _handle_ipban_add(self) -> None:
        """Open a blank form for a new entry."""
        self._editing_ipban_name = None
        self._clear_form()
        self._show_form()
        self.query_one("#ipban_input_name", Input).focus()

    def _handle_ipban_edit(self) -> None:
        """Populate the form with the selected entry for editing."""
        if self._refused_in_demo_mode():
            return
        name = self._get_selected_name()
        if not name:
            self.app.notify(tr("Select a configuration to edit"), severity="warning", markup=False)
            return

        config = self.app.config_manager.get()
        cfg = next((c for c in config.ip_ban_configs if c.name == name), None)
        if not cfg:
            self.app.notify(tr("Configuration not found"), severity="error", markup=False)
            return

        self._editing_ipban_name = name
        self._clear_form()

        self.query_one("#ipban_input_name", Input).value = cfg.name
        self.query_one("#ipban_input_ip_set_id", Input).value = cfg.ip_set_id
        self.query_one("#ipban_input_ip_set_name", Input).value = cfg.ip_set_name
        self.query_one("#ipban_input_sg_id", Input).value = cfg.security_group_id
        self.query_one("#ipban_input_nacl_id", Input).value = cfg.nacl_id
        self.query_one("#ipban_input_rule_number_start", Input).value = str(
            cfg.rule_number_start
        )
        self._choose("#ipban_select_method", cfg.method)
        self._choose("#ipban_select_region", cfg.region)
        self._choose("#ipban_select_waf_scope", cfg.waf_scope)
        self._fill_account_select(cfg.account)
        self._set_method_fields_visible(cfg.method)
        self._show_form()
        self.query_one("#ipban_input_name", Input).focus()

    def _handle_ipban_remove(self) -> None:
        """Remove the selected entry from config immediately."""
        name = self._get_selected_name()
        if not name:
            self.app.notify(tr("Select a configuration to remove"), severity="warning", markup=False)
            return

        config = self.app.config_manager.get()
        original_count = len(config.ip_ban_configs)
        config.ip_ban_configs = [c for c in config.ip_ban_configs if c.name != name]

        if len(config.ip_ban_configs) < original_count:
            self.app.config_manager.save(config)
            self._populate_ipban_table()
            self.app.notify(
                tr("Removed IP ban config: {name}", name=name),
                severity="information",
                markup=False,
            )
        else:
            self.app.notify(tr("Configuration not found"), severity="error", markup=False)

    def _handle_ipban_save(self) -> None:
        """Validate the form and upsert the entry into config."""
        name = self.query_one("#ipban_input_name", Input).value.strip()
        method_value = self.query_one("#ipban_select_method", Select).value
        region_value = self.query_one("#ipban_select_region", Select).value

        if not name:
            self.app.notify(tr("Name is required"), severity="error", markup=False)
            self.query_one("#ipban_input_name", Input).focus()
            return

        if method_value is Select.NULL or not method_value:
            self.app.notify(tr("Method is required"), severity="error", markup=False)
            self.query_one("#ipban_select_method", Select).focus()
            return

        method = str(method_value)
        region = str(region_value) if region_value is not Select.NULL else ""
        account = self._form_account()
        if account is None:
            return

        # Method-specific required-field validation
        if method == "waf":
            if not self.query_one("#ipban_input_ip_set_id", Input).value.strip():
                self.app.notify(
                    tr("IP Set ID is required for WAF method"),
                    severity="error",
                    markup=False,
                )
                self.query_one("#ipban_input_ip_set_id", Input).focus()
                return
            if not self.query_one("#ipban_input_ip_set_name", Input).value.strip():
                self.app.notify(
                    tr("IP Set Name is required for WAF method"),
                    severity="error",
                    markup=False,
                )
                self.query_one("#ipban_input_ip_set_name", Input).focus()
                return
        elif method == "security_group":
            if not self.query_one("#ipban_input_sg_id", Input).value.strip():
                self.app.notify(
                    tr("Security group ID is required"),
                    severity="error",
                    markup=False,
                )
                self.query_one("#ipban_input_sg_id", Input).focus()
                return
        elif method == "nacl":
            if not self.query_one("#ipban_input_nacl_id", Input).value.strip():
                self.app.notify(
                    tr("NACL ID is required"),
                    severity="error",
                    markup=False,
                )
                self.query_one("#ipban_input_nacl_id", Input).focus()
                return

        # Collect all form fields
        ip_set_id = self.query_one("#ipban_input_ip_set_id", Input).value.strip()
        ip_set_name = self.query_one("#ipban_input_ip_set_name", Input).value.strip()
        waf_scope_value = self.query_one("#ipban_select_waf_scope", Select).value
        waf_scope = (
            str(waf_scope_value) if waf_scope_value is not Select.NULL else "REGIONAL"
        )
        sg_id = self.query_one("#ipban_input_sg_id", Input).value.strip()
        nacl_id = self.query_one("#ipban_input_nacl_id", Input).value.strip()
        rule_number_start_raw = self.query_one(
            "#ipban_input_rule_number_start", Input
        ).value.strip()
        try:
            rule_number_start = int(rule_number_start_raw) if rule_number_start_raw else 100
        except ValueError:
            rule_number_start = 100

        new_cfg = IPBanConfig(
            name=name,
            method=method,
            region=region,
            account=account,
            ip_set_id=ip_set_id,
            ip_set_name=ip_set_name,
            waf_scope=waf_scope,
            security_group_id=sg_id,
            nacl_id=nacl_id,
            rule_number_start=rule_number_start,
        )

        config = self.app.config_manager.get()

        if self._editing_ipban_name is not None:
            # Replace in-place; fall through to append if somehow missing.
            replaced = False
            for i, c in enumerate(config.ip_ban_configs):
                if c.name == self._editing_ipban_name:
                    config.ip_ban_configs[i] = new_cfg
                    replaced = True
                    break
            if not replaced:
                config.ip_ban_configs.append(new_cfg)
        else:
            if any(c.name == name for c in config.ip_ban_configs):
                self.app.notify(
                    tr("A configuration named '{name}' already exists", name=name),
                    severity="error",
                    markup=False,
                )
                self.query_one("#ipban_input_name", Input).focus()
                return
            config.ip_ban_configs.append(new_cfg)

        self.app.config_manager.save(config)
        self._populate_ipban_table()
        self._hide_form()
        self.app.notify(
            tr("Saved IP ban config: {name}", name=name),
            severity="information",
            markup=False,
        )
        logger.info("IP ban config saved: name=%s method=%s", name, method)

    # ------------------------------------------------------------------
    # AWS Discovery
    # ------------------------------------------------------------------

    def _handle_ipban_discover(self) -> None:
        """Validate selections and kick off the background discovery worker."""
        if self._refused_in_demo_mode():
            return
        method_value = self.query_one("#ipban_select_method", Select).value
        region_value = self.query_one("#ipban_select_region", Select).value

        if method_value is Select.NULL or not method_value:
            self.app.notify(tr("Select a method first"), severity="warning", markup=False)
            return
        if region_value is Select.NULL or not region_value:
            self.app.notify(tr("Select a region first"), severity="warning", markup=False)
            return

        method = str(method_value)
        region = str(region_value)
        scope_value = self.query_one("#ipban_select_waf_scope", Select).value
        scope = (
            str(scope_value) if scope_value is not Select.NULL else "REGIONAL"
        )
        # Discover in the account the entry will ban in.
        account = self._form_account()
        if account is None:
            return
        context = aws_context(self.app, account)

        self.query_one("#btn_ipban_discover", Button).disabled = True
        self.query_one("#ipban_discover_hint", Static).update(tr("Discovering..."))
        # Keep the trigger and pending status visible after the hint reflows.
        self.call_after_refresh(
            self.query_one(".ipban-discover-row").scroll_visible,
            animate=False,
            immediate=True,
        )

        self.run_worker(
            self._discover_aws_resources(method, region, scope, context),
            name="ipban_discover",
            group="discover",
            exclusive=True,
        )

    async def _discover_aws_resources(
        self, method: str, region: str, scope: str, account: Any = None
    ) -> None:
        """Dispatch the appropriate AWS discovery call by *method*.

        *account* is the AWS account context to discover in (None = the
        default credential chain).
        """
        try:
            if method == "waf":
                await self._discover_waf_ip_sets(region, scope, account)
            elif method == "security_group":
                await self._discover_security_groups(region, account)
            elif method == "nacl":
                await self._discover_nacls(region, account)
        except Exception as exc:
            self.app.notify(
                tr("Discovery failed: {error}", error=exc),
                severity="error",
                markup=False,
            )
            logger.error("AWS discovery failed: %s", exc)
        finally:
            self.query_one("#btn_ipban_discover", Button).disabled = False
            self.query_one("#ipban_discover_hint", Static).update(
                tr("Select a method and region first, then discover available resources")
            )

    async def _discover_waf_ip_sets(
        self, region: str, scope: str, account: Any = None
    ) -> None:
        """Fetch WAF IP sets from *region* and populate the dropdown."""
        import asyncio

        def _fetch() -> List[Dict[str, str]]:
            import boto3  # optional dependency — only needed for discovery

            client = aws_client(account, boto3, "wafv2", region_name=region)
            ip_sets: List[Dict[str, str]] = []
            params: Dict[str, Any] = {"Scope": scope}
            while True:
                response = client.list_ip_sets(**params)
                for entry in response.get("IPSets", []):
                    ip_sets.append(
                        {
                            "id": entry["Id"],
                            "name": entry["Name"],
                            "arn": entry.get("ARN", ""),
                        }
                    )
                next_marker = response.get("NextMarker")
                if not next_marker:
                    break
                params["NextMarker"] = next_marker
            return ip_sets

        loop = asyncio.get_event_loop()
        ip_sets = await loop.run_in_executor(None, _fetch)
        self._discovered_ip_sets = ip_sets

        select = self.query_one("#ipban_select_ip_set", Select)
        if not ip_sets:
            select.set_options([])
            select.prompt = tr("No IP sets found")
            self.app.notify(
                tr("No WAF IP sets found in {region} ({scope})", region=region, scope=scope),
                severity="warning",
                markup=False,
            )
        else:
            select.set_options(
                [
                    (
                        literal(display_text(self.app, f"{s['name']} ({s['id'][:8]}...)")),
                        f"{s['id']}|{s['name']}",
                    )
                    for s in ip_sets
                ]
            )
            select.prompt = trn(
                "Select from {count} IP set(s)",
                "Select from {count} IP set(s)",
                count=len(ip_sets),
            )
            self.app.notify(
                trn(
                    "Found {count} WAF IP set(s)",
                    "Found {count} WAF IP set(s)",
                    count=len(ip_sets),
                ),
                markup=False,
            )

    async def _discover_security_groups(self, region: str, account: Any = None) -> None:
        """Fetch EC2 Security Groups from *region* and populate the dropdown."""
        import asyncio

        def _fetch() -> List[Dict[str, str]]:
            import boto3

            ec2 = aws_client(account, boto3, "ec2", region_name=region)
            sgs: List[Dict[str, str]] = []
            paginator = ec2.get_paginator("describe_security_groups")
            for page in paginator.paginate():
                for sg in page.get("SecurityGroups", []):
                    sgs.append(
                        {
                            "id": sg["GroupId"],
                            "name": sg.get("GroupName", ""),
                            "vpc": sg.get("VpcId", ""),
                        }
                    )
            return sgs

        loop = asyncio.get_event_loop()
        sgs = await loop.run_in_executor(None, _fetch)
        self._discovered_sgs = sgs

        select = self.query_one("#ipban_select_sg", Select)
        if not sgs:
            select.set_options([])
            select.prompt = tr("No security groups found")
            self.app.notify(
                tr("No security groups found in {region}", region=region),
                severity="warning",
                markup=False,
            )
        else:
            select.set_options(
                [(literal(display_text(self.app, f"{s['name']} ({s['id']})")), s["id"]) for s in sgs]
            )
            select.prompt = trn(
                "Select from {count} SG(s)", "Select from {count} SG(s)", count=len(sgs)
            )
            self.app.notify(
                trn(
                    "Found {count} security group(s)",
                    "Found {count} security group(s)",
                    count=len(sgs),
                ),
                markup=False,
            )

    async def _discover_nacls(self, region: str, account: Any = None) -> None:
        """Fetch Network ACLs from *region* and populate the dropdown."""
        import asyncio

        def _fetch() -> List[Dict[str, str]]:
            import boto3

            ec2 = aws_client(account, boto3, "ec2", region_name=region)
            nacls: List[Dict[str, str]] = []
            response = ec2.describe_network_acls()
            for acl in response.get("NetworkAcls", []):
                acl_id: str = acl["NetworkAclId"]
                vpc: str = acl.get("VpcId", "")
                is_default: bool = acl.get("IsDefault", False)
                name = ""
                for tag in acl.get("Tags", []):  # not-ui: AWS response key
                    if tag["Key"] == "Name":
                        name = tag["Value"]
                        break
                label = name or ("default" if is_default else acl_id)
                nacls.append({"id": acl_id, "name": label, "vpc": vpc})
            return nacls

        loop = asyncio.get_event_loop()
        nacls = await loop.run_in_executor(None, _fetch)
        self._discovered_nacls = nacls

        select = self.query_one("#ipban_select_nacl", Select)
        if not nacls:
            select.set_options([])
            select.prompt = tr("No NACLs found")
            self.app.notify(
                tr("No NACLs found in {region}", region=region),
                severity="warning",
                markup=False,
            )
        else:
            select.set_options(
                [(literal(display_text(self.app, f"{n['name']} ({n['id']})")), n["id"]) for n in nacls]
            )
            select.prompt = trn(
                "Select from {count} NACL(s)", "Select from {count} NACL(s)", count=len(nacls)
            )
            self.app.notify(
                trn("Found {count} NACL(s)", "Found {count} NACL(s)", count=len(nacls)),
                markup=False,
            )

    # ------------------------------------------------------------------
    # Event handlers
    # ------------------------------------------------------------------

    def on_select_changed(self, event: Select.Changed) -> None:
        """Handle method switching and auto-fill from discovery dropdowns."""
        if event.select.id == "ipban_select_method":
            method = (
                str(event.value) if event.value is not Select.NULL else None
            )
            self._set_method_fields_visible(method)

        elif event.select.id == "ipban_select_ip_set":
            # Auto-fill ID and Name from the composite value "id|name"
            if event.value is not Select.NULL and event.value:
                parts = str(event.value).split("|", 1)
                if len(parts) == 2:
                    self.query_one("#ipban_input_ip_set_id", Input).value = parts[0]
                    self.query_one("#ipban_input_ip_set_name", Input).value = parts[1]

        elif event.select.id == "ipban_select_sg":
            if event.value is not Select.NULL and event.value:
                self.query_one("#ipban_input_sg_id", Input).value = str(event.value)

        elif event.select.id == "ipban_select_nacl":
            if event.value is not Select.NULL and event.value:
                self.query_one("#ipban_input_nacl_id", Input).value = str(event.value)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Route form / table action buttons.

        Delegates the panel-level Save button to the base class, then handles
        the IP-ban-specific buttons itself.
        """
        button_id = event.button.id

        # Let the base class handle the per-panel Save dock button.
        if button_id == f"save_{self.PANEL_ID}":
            super().on_button_pressed(event)
            return

        event.stop()

        if button_id == "btn_ipban_add":
            self._handle_ipban_add()
        elif button_id == "btn_ipban_edit":
            self._handle_ipban_edit()
        elif button_id == "btn_ipban_remove":
            self._handle_ipban_remove()
        elif button_id == "btn_ipban_save":
            self._handle_ipban_save()
        elif button_id == "btn_ipban_cancel":
            self._hide_form()
        elif button_id == "btn_ipban_discover":
            self._handle_ipban_discover()


# ------------------------------------------------------------------
# Module-level helpers
# ------------------------------------------------------------------

def _entry_details(cfg: IPBanConfig, redaction=None) -> str:
    """Return a short details string for a DataTable row (redacted if given)."""
    def _id(value: str) -> str:
        return redaction.redact_identifier(value) if redaction and value else value

    def _name(value: str) -> str:
        return redaction.redact_name(value) if redaction and value else value

    if cfg.method == "waf":
        name = _name(cfg.ip_set_name) or _id(cfg.ip_set_id)
        return tr("IP Set: {name}", name=name) if name else tr("IP Set: N/A")
    if cfg.method == "security_group":
        group_id = _id(cfg.security_group_id)
        return tr("SG: {id}", id=group_id) if group_id else tr("SG: N/A")
    if cfg.method == "nacl":
        nacl_id = _id(cfg.nacl_id)
        return tr("NACL: {id}", id=nacl_id) if nacl_id else tr("NACL: N/A")
    return ""
