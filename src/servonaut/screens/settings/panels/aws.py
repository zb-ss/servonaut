"""AWS settings panel.

Covers all fields of :class:`~servonaut.config.schema.AWSConfig`:

- Provider enabled switch
- Default region (plain Input)
- EC2 cache TTL + cache/audit paths
- S3 object storage (access key, secret key via EnvVarInput, region Select,
  endpoint URL)
- Control-plane IAM role fields: default ARN, per-account ARN map, external ID
  (EnvVarInput), session name, mutate role ARN, per-account mutate ARN map
- Accounts: the primary account's label, profile and regions, and the extra
  accounts (named profiles), saved per account (see ``aws_accounts.py``)

On save the panel reloads the provider accounts (``app.rebuild_accounts``),
which also rebuilds the object-storage services, so newly saved credentials
take effect without an app restart.
"""

from __future__ import annotations

import dataclasses
import logging
from typing import Any, Dict

from textual.app import ComposeResult
from textual.containers import Vertical
from textual.widgets import Input, Select, Static, Switch

from servonaut.i18n import tr
from servonaut.screens.settings.accounts import rebuild_accounts, refresh_provider_fleet
from servonaut.screens.settings.aws_accounts import AwsAccountsSection
from servonaut.screens.settings.base import SettingsPanel, ValidationError
from servonaut.screens.settings.widgets import EnvVarInput, KeyValueEditor
from servonaut.screens.settings.forms import setting_row
from servonaut.services.object_storage_regions import (
    AWS_S3_DEFAULT_REGION,
    AWS_S3_REGIONS,
)

logger = logging.getLogger(__name__)

# AWS region options for the default_region Input hint and for
# the S3 region Select widget.  The S3 Select uses the full
# AWS_S3_REGIONS list from object_storage_regions.
_DEFAULT_REGION_HINT = "us-east-1"


class AwsPanel(SettingsPanel):
    """AWS provider settings: EC2, S3, and control-plane IAM roles."""

    PANEL_ID = "aws"
    TITLE = "AWS"  # not-ui: a product name

    # Identifiers demo mode hides; see SettingsPanel.DEMO_REDACTED_FIELDS.
    DEMO_REDACTED_FIELDS = {
        "aws_cache_path": "redact_path",
        "aws_audit_path": "redact_path",
        "aws_s3_endpoint_url": "redact_url",
        "aws_ctrl_role_arn": "redact_arn_value",
        "aws_ctrl_plane_arns": ("redact_identifier", "redact_arn_value"),
        "aws_ctrl_external_id": "redact_secret_reference",
        "aws_mutate_role_arn": "redact_arn_value",
        "aws_mutate_arns": ("redact_identifier", "redact_arn_value"),
    }

    DEFAULT_CSS = """
    AwsPanel .aws-subheader {
        padding: 1 0 0 0;
        color: $text-muted;
        text-style: bold;
    }
    AwsPanel .aws-help {
        color: $text-muted;
        padding: 0 0 1 0;
        height: auto;
    }
    AwsPanel .aws-status {
        height: auto;
        padding: 0 0 1 0;
    }
    AwsPanel #aws_ctrl_plane_arns,
    AwsPanel #aws_mutate_arns {
        height: auto;
        margin: 0 0 1 0;
    }
    """

    def form_rows(self) -> ComposeResult:
        """Yield the AWS form rows."""
        with Vertical(classes="settings-form-section"):
            yield Static(
                tr(
                    "AWS EC2 and S3 credentials. Leave blank to use the boto3 default "
                    "credential chain (env vars, ~/.aws/credentials, IAM role)."
                ),
                classes="aws-help",
            )
            yield Static("", id="aws_status_label", classes="aws-status")

            # --- Enabled switch -------------------------------------------------
            yield setting_row(
                tr("AWS enabled"),
                Switch(id="aws_enabled"),
            )
        with Vertical(classes="settings-form-section settings-provider-section"):
            # --- EC2 / instance list --------------------------------------------
            yield Static("EC2", classes="aws-subheader settings-group-title")  # not-ui: product name
            yield setting_row(
                tr("Default region"),
                Input(placeholder=_DEFAULT_REGION_HINT, id="aws_default_region"),
            )
            yield setting_row(
                tr("Cache TTL (seconds)"),
                Input(placeholder="300", id="aws_cache_ttl"),
            )
            yield setting_row(
                tr("Cache path"),
                Input(
                    placeholder="~/.servonaut/aws_cache.json",  # not-ui: default path
                    id="aws_cache_path",
                ),
            )
            yield setting_row(
                tr("Audit path"),
                Input(
                    placeholder="~/.servonaut/aws_audit.jsonl",  # not-ui: default path
                    id="aws_audit_path",
                ),
            )
        with Vertical(classes="settings-form-section settings-provider-section"):
            # --- S3 object storage ----------------------------------------------
            yield Static(tr("S3 object storage"), classes="aws-subheader settings-group-title")
            yield setting_row(
                tr("Access key"),
                EnvVarInput(
                    placeholder=tr("AKIA... or $AWS_ACCESS_KEY_ID or file:/path"),
                    password=True,
                    id="aws_s3_access_key",
                ),
            )
            yield setting_row(
                tr("Secret key"),
                EnvVarInput(
                    placeholder=tr("your-secret or $AWS_SECRET_ACCESS_KEY or file:/path"),
                    password=True,
                    id="aws_s3_secret_key",
                ),
            )
            yield setting_row(
                tr("S3 region"),
                Select(
                    [(label, code) for label, code in AWS_S3_REGIONS],
                    value=AWS_S3_DEFAULT_REGION,
                    allow_blank=False,
                    id="aws_s3_region",
                ),
            )
            yield setting_row(
                tr("S3 endpoint URL"),
                Input(
                    placeholder=tr("https://... (leave blank for AWS S3)"),
                    id="aws_s3_endpoint_url",
                ),
            )
        with Vertical(classes="settings-form-section settings-provider-section"):
            # --- Control-plane IAM roles (read) ---------------------------------
            yield Static(tr("Control-plane IAM (read)"), classes="aws-subheader settings-group-title")
            yield setting_row(
                tr("Role ARN"),
                Input(
                    placeholder=tr("arn:aws:iam::123456789:role/ReadRole (leave blank to use ambient creds)"),
                    id="aws_ctrl_role_arn",
                ),
            )
            yield Static(tr("Per-account role ARNs (account_id → role_arn):"), classes="label")
            yield KeyValueEditor(
                key_placeholder="account_id",
                value_placeholder="arn:aws:iam::...:role/...",  # not-ui: example value
                id="aws_ctrl_plane_arns",
            )
            yield setting_row(
                tr("External ID"),
                EnvVarInput(
                    placeholder=tr("ExternalId or $CTRL_PLANE_EXTERNAL_ID"),
                    id="aws_ctrl_external_id",
                ),
            )
            yield setting_row(
                tr("Session name"),
                Input(
                    placeholder="servonaut-control-plane",  # not-ui: default session name
                    id="aws_ctrl_session_name",
                ),
            )
        with Vertical(classes="settings-form-section settings-provider-section"):
            # --- Control-plane IAM roles (mutate) -------------------------------
            yield Static(tr("Control-plane IAM (mutate write path)"), classes="aws-subheader settings-group-title")
            yield setting_row(
                tr("Mutate role ARN"),
                Input(
                    placeholder=tr("arn:aws:iam::123456789:role/WriteRole (leave blank → ambient creds for writes)"),
                    id="aws_mutate_role_arn",
                ),
            )
            yield Static(tr("Per-account mutate ARNs (account_id → role_arn):"), classes="label")
            yield KeyValueEditor(
                key_placeholder="account_id",
                value_placeholder="arn:aws:iam::...:role/...",  # not-ui: example value
                id="aws_mutate_arns",
            )

        # --- Accounts (saved per account, not by the Save dock) -------------
        yield AwsAccountsSection(heading_classes="aws-subheader")

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def load(self) -> None:
        """Populate widgets from config and snapshot for dirty tracking."""
        config = self.app.config_manager.get()
        aws = config.aws
        s3 = aws.object_storage

        self.query_one("#aws_enabled", Switch).value = aws.enabled
        self.query_one("#aws_default_region", Input).value = aws.default_region
        self.query_one("#aws_cache_ttl", Input).value = str(aws.cache_ttl_seconds)
        self._show_field("aws_cache_path", aws.cache_path)
        self._show_field("aws_audit_path", aws.audit_path)

        # S3
        self.query_one("#aws_s3_access_key", EnvVarInput).value = s3.access_key
        self.query_one("#aws_s3_secret_key", EnvVarInput).value = s3.secret_key

        known_regions = {code for _, code in AWS_S3_REGIONS}
        s3_region_sel = self.query_one("#aws_s3_region", Select)
        s3_region_sel.value = (
            s3.region if s3.region in known_regions else AWS_S3_DEFAULT_REGION
        )
        self._show_field("aws_s3_endpoint_url", s3.endpoint_url)

        # Control-plane read roles
        self._show_field("aws_ctrl_role_arn", aws.control_plane_role_arn)
        self._show_field("aws_ctrl_plane_arns", dict(aws.control_plane_role_arns))
        self._show_field("aws_ctrl_external_id", aws.control_plane_external_id)
        self.query_one("#aws_ctrl_session_name", Input).value = (
            aws.assume_role_session_name
        )

        # Control-plane mutate roles
        self._show_field("aws_mutate_role_arn", aws.control_plane_mutate_role_arn)
        self._show_field("aws_mutate_arns", dict(aws.control_plane_mutate_role_arns))

        self._update_status_label(aws)
        self.query_one(AwsAccountsSection).refresh_accounts()
        self._snapshot_now()

    def close_open_form(self) -> bool:
        return self.query_one(AwsAccountsSection).close_open_form()

    def refresh_after_demo_toggle(self) -> None:
        """Re-show the redacted fields and redraw the accounts table."""
        super().refresh_after_demo_toggle()
        self.query_one(AwsAccountsSection).refresh_after_demo_toggle()

    def current_values(self) -> Dict[str, Any]:
        """Return current widget values for dirty comparison."""
        try:
            s3_region_sel = self.query_one("#aws_s3_region", Select)
            s3_region = (
                AWS_S3_DEFAULT_REGION
                if s3_region_sel.value is Select.BLANK
                else str(s3_region_sel.value)
            )
            return {
                "enabled": self.query_one("#aws_enabled", Switch).value,
                "default_region": self.query_one("#aws_default_region", Input).value.strip(),
                "cache_ttl_seconds": self.query_one("#aws_cache_ttl", Input).value.strip(),
                "cache_path": self._field_value("aws_cache_path").strip(),
                "audit_path": self._field_value("aws_audit_path").strip(),
                "s3_access_key": self.query_one("#aws_s3_access_key", EnvVarInput).value.strip(),
                "s3_secret_key": self.query_one("#aws_s3_secret_key", EnvVarInput).value.strip(),
                "s3_region": s3_region,
                "s3_endpoint_url": self._field_value("aws_s3_endpoint_url").strip(),
                "ctrl_role_arn": self._field_value("aws_ctrl_role_arn").strip(),
                "ctrl_plane_arns": str(self._field_value("aws_ctrl_plane_arns")),
                "ctrl_external_id": self._field_value("aws_ctrl_external_id").strip(),
                "ctrl_session_name": self.query_one("#aws_ctrl_session_name", Input).value.strip(),
                "mutate_role_arn": self._field_value("aws_mutate_role_arn").strip(),
                "mutate_arns": str(self._field_value("aws_mutate_arns")),
            }
        except Exception:
            return {}

    def collect(self) -> Dict[str, Any]:
        """Validate and return fields to persist.

        Raises:
            ValidationError: When cache TTL is not a non-negative integer.
        """
        cache_ttl_raw = self.query_one("#aws_cache_ttl", Input).value.strip()
        try:
            cache_ttl = int(cache_ttl_raw)
        except ValueError as exc:
            raise ValidationError(
                "aws_cache_ttl", tr("Cache TTL must be a whole number")
            ) from exc
        if cache_ttl < 0:
            raise ValidationError(
                "aws_cache_ttl", tr("Cache TTL must be zero or greater")
            )

        s3_region_sel = self.query_one("#aws_s3_region", Select)
        s3_region = (
            AWS_S3_DEFAULT_REGION
            if s3_region_sel.value is Select.BLANK
            else str(s3_region_sel.value)
        )

        ctrl_arns_raw = self._field_value("aws_ctrl_plane_arns")
        mutate_arns_raw = self._field_value("aws_mutate_arns")

        return {
            "enabled": self.query_one("#aws_enabled", Switch).value,
            "default_region": (
                self.query_one("#aws_default_region", Input).value.strip()
                or _DEFAULT_REGION_HINT
            ),
            "cache_ttl_seconds": cache_ttl,
            "cache_path": (
                self._field_value("aws_cache_path").strip()
                or "~/.servonaut/aws_cache.json"
            ),
            "audit_path": (
                self._field_value("aws_audit_path").strip()
                or "~/.servonaut/aws_audit.jsonl"
            ),
            "s3_access_key": self.query_one("#aws_s3_access_key", EnvVarInput).value.strip(),
            "s3_secret_key": self.query_one("#aws_s3_secret_key", EnvVarInput).value.strip(),
            "s3_region": s3_region,
            "s3_endpoint_url": self._field_value("aws_s3_endpoint_url").strip(),
            "ctrl_role_arn": self._field_value("aws_ctrl_role_arn").strip(),
            "ctrl_plane_arns": {str(k): str(v) for k, v in ctrl_arns_raw.items()},
            "ctrl_external_id": self._field_value("aws_ctrl_external_id").strip(),
            "ctrl_session_name": (
                self.query_one("#aws_ctrl_session_name", Input).value.strip()
                or "servonaut-control-plane"
            ),
            "mutate_role_arn": self._field_value("aws_mutate_role_arn").strip(),
            "mutate_arns": {str(k): str(v) for k, v in mutate_arns_raw.items()},
        }

    def persist(self) -> None:
        """Validate via :meth:`collect`, write through config_manager, rebuild S3."""
        fields = self.collect()
        config = self.app.config_manager.get()

        new_s3 = dataclasses.replace(
            config.aws.object_storage,
            access_key=fields["s3_access_key"],
            secret_key=fields["s3_secret_key"],
            region=fields["s3_region"],
            endpoint_url=fields["s3_endpoint_url"],
        )
        switched = fields["enabled"] != config.aws.enabled
        new_aws = dataclasses.replace(
            config.aws,
            enabled=fields["enabled"],
            # Switched off here, the user knows why AWS servers are hidden.
            off_notice_shown=config.aws.off_notice_shown or not fields["enabled"],
            default_region=fields["default_region"],
            cache_ttl_seconds=fields["cache_ttl_seconds"],
            cache_path=fields["cache_path"],
            audit_path=fields["audit_path"],
            object_storage=new_s3,
            control_plane_role_arn=fields["ctrl_role_arn"],
            control_plane_role_arns=fields["ctrl_plane_arns"],
            control_plane_external_id=fields["ctrl_external_id"],
            assume_role_session_name=fields["ctrl_session_name"],
            control_plane_mutate_role_arn=fields["mutate_role_arn"],
            control_plane_mutate_role_arns=fields["mutate_arns"],
        )
        self.app.config_manager.update(aws=new_aws)
        # Every account's services, S3 included, are built from these settings.
        if rebuild_accounts(self.app) and switched:
            # Off: the AWS servers leave the list. On: they come back, refreshed.
            refresh_provider_fleet(self.app, "aws")
        self.query_one(AwsAccountsSection).refresh_accounts()
        self._update_status_label(new_aws)
        self._finish_save(tr("AWS settings saved"))

    # ------------------------------------------------------------------
    # Side-effect helpers
    # ------------------------------------------------------------------

    def _update_status_label(self, aws_config: Any) -> None:
        """Update the status label based on the provided AWS config."""
        try:
            label = self.query_one("#aws_status_label", Static)
        except Exception:
            return
        s3 = aws_config.object_storage
        if s3.access_key or s3.secret_key:
            label.update(f"[$text-success]{tr('Status: S3 credentials configured')}[/$text-success]")
        else:
            chain = tr(
                "Status: Using boto3 default credential chain "
                "(env vars / ~/.aws/credentials / IAM role)"
            )
            label.update(f"[dim]{chain}[/dim]")

    # ------------------------------------------------------------------
    # Dirty marker refresh
    # ------------------------------------------------------------------

    def on_input_changed(self, event: Input.Changed) -> None:
        """Refresh the dirty marker on any input edit."""
        self._dirty_watch()

    def on_select_changed(self, event: Select.Changed) -> None:
        """Refresh the dirty marker on S3 region change."""
        self._dirty_watch()

    def on_switch_changed(self, event: Switch.Changed) -> None:
        """Refresh the dirty marker on enabled toggle."""
        self._dirty_watch()
