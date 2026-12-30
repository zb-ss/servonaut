"""Server actions screen for Servonaut v2.0."""

from __future__ import annotations

import asyncio
import logging
import subprocess
from collections.abc import Mapping
from dataclasses import replace
from datetime import datetime
from typing import Any, Dict, Optional, Union

from servonaut.utils.markup import escape_markup as escape
from rich.text import Text
from textual import events
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Grid, Horizontal, Vertical, VerticalScroll
from textual.content import Content
from textual.css.query import NoMatches
from textual.screen import ModalScreen
from textual.widget import Widget
from textual.widgets import (
    Button, Checkbox, Footer, Input, Label, OptionList, Select, Static,
)
from textual.widgets.option_list import Option
from textual.worker import WorkerState

from servonaut.services.ssh_host_keys import (
    OFF_OPTIONS_KEEP_KNOWN_HOSTS,
    HostKeyPolicy,
    HostKeyTarget,
    detect_host_key_problem,
    host_key_alias_options,
    identity_file_args,
    trusted_host_keys,
)
from servonaut.providers import descriptor_for
from servonaut.providers.descriptors import project_of
from servonaut.providers.rows import ssh_hints
from servonaut.services.connection_service import hinted_login
from servonaut.services.ssh_ref_keying import read_ref, ref_target
from servonaut.utils.instance_resolver import is_aws_row, is_contract_row
from servonaut.utils.ssh_utils import run_ssh
from servonaut.utils.vault_demo import learn_key_choices, learn_vault_choices, learn_vaults, vault_text
from servonaut.services.live_stats_service import LiveStatsError
from servonaut.utils.live_stats_panel import format_live_stats
from servonaut.utils.ssh_names import SSHRefusal
from servonaut.utils.markup import literal, message_content, scrub
from servonaut.i18n import tr, trc
from servonaut.utils.memory_panel import render_memory_panel
from servonaut.widgets.action_button import ActionButton, ActionRow, action_label
from servonaut.widgets._layout_refit import LayoutRefitMixin
from servonaut.widgets.busy_indicator import BusyIndicator
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.dialogs import (
    DialogActions, DialogBody, DialogFrame, DialogNotificationSpace,
)
from servonaut.widgets.tick_boxes import TickBox
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen
from servonaut.screens._busy_work import BusyJob, BusyWork
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.screens._fleet_filter import provider_label
from servonaut.screens._vault_bind import resolve_bw_ssh_key_path
from servonaut.screens._vault_blocked import unopenable_sentence
from servonaut.screens._vault_command_words import newer_on
from servonaut.services.vault.auto_bind import MATCHED_BY_KEY_FILE, MATCHED_BY_KEY_PAIR, match_ssh_key
from servonaut.services.vault import platform_support
from servonaut.screens._vault_platform_text import vault_unsupported_text
from servonaut.config.schema import (
    DEFAULT_POWER_POLL_INTERVAL_SECONDS,
    DEFAULT_POWER_POLL_TIMEOUT_SECONDS,
    MAX_POWER_POLL_INTERVAL_SECONDS,
    MAX_POWER_POLL_TIMEOUT_SECONDS,
    MIN_POWER_POLL_INTERVAL_SECONDS,
    MIN_POWER_POLL_TIMEOUT_SECONDS,
    _usable_seconds,
)
from servonaut.screens._power_adapter import (
    PowerAdapter,
    is_terminated_state,
    power_adapter,
)
from servonaut.screens._demo_resolve import (
    connection_instance,
    display_text,
    fleet_rows,
    display_username,
    hide_login,
    real_fleet_rows,
    refuse_unresolved,
    row_source,
    team_rows,
)
from servonaut.screens._provider_accounts import (
    ServerAccountMixin,
    UnknownAccountError,
    registry_for,
    row_service,
)
from servonaut.screens.power_confirm import confirm_power_action
from servonaut.utils.instance_resolver import display_name

#: Per-action one-line help shown in the detail pane on focus.
# How many findings the count looks at, and the statuses that no longer count as open.
_FINDINGS_COUNT_LIMIT = 100
_FINDINGS_SHOWN_MAX = 99
_CLOSED_FINDING_STATUSES = ("resolved", "suppressed")

# Footer keys that appear only on a wide terminal.
_WIDE_FOOTER_KEYS = ("l", "8")

# The cards stack into one column when the content column is narrower than this.
_STACK_CARDS_BELOW = 96

# Why connecting once left this machine without the server's host key, when ssh gave no reason.
_HOST_KEY_NOT_RECORDED: dict[str, str] = {
    "unreachable": tr(
        "Could not record this server's host key: Could not connect to the server. Connect to it once with SSH "
        "and check its fingerprint, or paste verified host keys below."
    ),
    "nothing recorded": tr(
        "Could not record this server's host key: the connection worked, but no host key was recorded for it. "
        "Connect to it once with SSH and check its fingerprint, or paste verified host keys below."
    ),
}

_LIVE_ALREADY_UPDATING = tr("Monitoring is already updating")

# Seconds a failed one-off sample stays on the live card before it clears.
_SAMPLE_ERROR_SECONDS = 6.0

_ACTION_HELP: dict[str, str] = {
    "btn_files": tr("Browse this computer and the server side by side, and copy files between them."),
    "btn_console": tr("Run commands and follow logs on this server."),
    "btn_ssh": tr("Open a full SSH session in a new terminal window."),
    "btn_memory": tr("Build / view the AI-queryable fact cache, notes and agent findings for this server."),
    "btn_findings": tr("Open this server's findings inbox: proactive monitoring findings and their triage."),
    "btn_logs": tr("Follow a log file in Console ({command}).", command="tail -f"),
    "btn_scan": tr("View keyword scan results collected from this server."),
    "btn_db_creds": tr("Scan this server for DB credentials and store them in your secret vault."),
    "btn_ai_analysis": tr("Analyze log text with AI (OpenAI, Anthropic, or Ollama)."),
    "btn_ban_ip": tr("Ban or unban an offending IP address via WAF, security group, or NACL."),
    "btn_manage_ssh_ref": tr("Choose, edit, or remove the Bitwarden SSH key for this server."),
    "btn_use_vault_key": tr("Bind a verified native-vault SSH key to this server."),
    "btn_local_key": tr("Set or inspect the local SSH key file mapped to this server."),
    "btn_edit_server_details": tr("Edit this custom server's host, port, username, SSH key, or options."),
    "btn_verify_ssh": tr("Run a local SSH probe and report the result."),
    "btn_ovh_reinstall": tr("Reinstall this OVH server with a new OS image."),
    "btn_ovh_resize": tr("Change the VPS model or Cloud flavor."),
    "btn_ovh_snapshots": tr("Create, restore, or delete snapshots."),
    "btn_hetzner_snapshot_create": tr("Create a billed snapshot of this server's disk."),
    "btn_ovh_firewall": tr("Manage VPS firewall rules."),
    "btn_back": tr("Return to the instance list."),
    "btn_live": tr("Start or stop live CPU, memory and disk polling over SSH."),
    "btn_live_refresh": tr("Take one CPU, memory, disk and uptime sample over SSH, without starting the poll."),
    "btn_copy_id": tr("Copy this server's instance ID to the clipboard."),
    "btn_copy_summary": tr("Copy the identity and connection details shown here."),
    "btn_share_team": tr("Share this server with one of your teams."),
}

logger = logging.getLogger(__name__)


def _tip(button_id: str) -> str:
    """The tooltip that says what an action button does."""
    return _ACTION_HELP[button_id]

#: Display names of the credential sources a binding can name.
_CREDENTIAL_SOURCE_LABELS: dict[str, str] = {
    "servonaut_vault": "Servonaut Vault",  # not-ui: product name
    "bitwarden": "Bitwarden",  # not-ui: product name
}

# The notices of a copy: confirmed, or only sent to the terminal.
_COPY_NOTICES: dict[str, tuple[str, str]] = {
    "instance_id": (
        tr("Copied the instance ID to the clipboard."),
        tr("Sent the instance ID to the terminal clipboard (via terminal)."),
    ),
    "summary": (
        tr("Copied the server summary to the clipboard."),
        tr("Sent the server summary to the terminal clipboard (via terminal)."),
    ),
}

#: Binding source of a native Servonaut Vault key.
_VAULT_SOURCE = "servonaut_vault"
_TEAM_VAULT_UNCHECKED = "the team's vault could not be checked"  # not-ui: marks the case, worded where shown


def credential_source_label(source: object) -> Optional[str]:
    """The name shown for a binding's credential source, or None if unknown."""
    return _CREDENTIAL_SOURCE_LABELS.get(source) if isinstance(source, str) else None


def scrub_for_display(app: Any, value: object) -> str:
    """Hide names held outside the displayed fleet when demo mode is on."""
    text = display_text(app, str(value))
    redactor = getattr(app, "redaction_service", None)
    if getattr(app, "demo_mode", False) and redactor is not None:
        return str(redactor.scrub_stream(text))
    return text


def log_safe(app: Any, value: object) -> str:
    """*value* for the log: one line, and demo-safe like the screen."""
    from servonaut.services.vault.display import terminal_safe

    return terminal_safe(scrub_for_display(app, value))


def _can_bind_team(row: Mapping[str, Any]) -> bool:
    """Whether this user's team role permits setting a shared key."""
    return row.get("team_role") in ("owner", "admin")


def _team_key_label(row: Mapping[str, Any]) -> str:
    """The unescaped scope label; callers scrub and escape it for display."""
    team = row.get("team_name") or row.get("team_slug") or trc("unnamed team", "team")
    return tr("Team key for {team}", team=team)


def _card_actions(*buttons: ActionButton) -> ActionRow:
    """The row of actions that belong to one card."""
    # A card row shortens its words, then drops its hints, before it wraps onto a
    # second line of buttons.
    return ActionRow(*buttons, classes="sa-card-actions", prefer_one_line=True)


def _card(card_id: str, body: Static, *buttons: ActionButton) -> Vertical:
    """An overview card: its facts, then the actions that act on them."""
    return Vertical(body, _card_actions(*buttons), id=card_id, classes="sa-section")


class VaultBindingScopeModal(ModalScreen[Optional[str]]):
    """Choose a sharing team, personal access (''), or cancel (None)."""

    DEFAULT_CLASSES = "dialog-screen"
    DEFAULT_CSS = """
    VaultBindingScopeModal #vault_scope_choices { height: auto; max-height: 12; }
    """
    BINDINGS = [Binding("escape", "cancel", tr("Cancel"), show=False)]

    def __init__(self, teams: list[dict[str, Any]]) -> None:
        super().__init__()
        self._teams = teams
        self._scopes: dict[Option, str] = {}

    def _options(self) -> list[Option]:
        options: list[Option] = []
        self._scopes.clear()
        for row in self._teams:
            name = scrub_for_display(self.app, row.get("team_name") or row["team_slug"])
            allowed = _can_bind_team(row)
            binding = row.get("credential_binding")
            has_vault_binding = isinstance(binding, Mapping) and binding.get("source") == _VAULT_SOURCE
            if not allowed:
                reason = tr("Only a team owner or admin can set the team's key.")
            elif has_vault_binding:
                reason = tr("Replaces the key everyone in {team} uses now.", team=name)
            else:
                reason = tr("Team members connect to this server with this key.")
            title = tr("Everyone in team {team}", team=name)
            option = Option(
                Text(f"{title}\n{reason}"),
                disabled=not allowed,
            )
            options.append(option)
            if allowed:
                self._scopes[option] = row["team_slug"]
        title = tr("Just me")
        reason = tr("Only you use this key; the team is not affected.")
        personal = Option(Text(f"{title}\n{reason}"))
        options.append(personal)
        self._scopes[personal] = ""
        return options

    def compose(self) -> ComposeResult:
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(tr("[bold]Who is this key for?[/bold]")),
            body=OptionList(*self._options(), id="vault_scope_choices"),
            actions=DialogActions(Button(tr("Cancel"), id="vault_scope_cancel")),
            id="vault_scope_modal",
        )

    def on_mount(self) -> None:
        # Enter alone keeps access personal; team-wide changes are deliberate.
        self.query_one(OptionList).highlighted = len(self._teams)

    def refresh_after_demo_toggle(self) -> None:
        choices = self.query_one(OptionList)
        highlighted = choices.highlighted
        choices.clear_options().add_options(self._options())
        choices.highlighted = highlighted

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        event.stop()
        scope = self._scopes.get(event.option)
        if scope is not None and not event.option.disabled:
            self.dismiss(scope)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.action_cancel()

    def action_cancel(self) -> None:
        self.dismiss(None)


class OwnKeyUpdateModal(ButtonKeysMixin, ModalScreen[bool]):
    """After a team key is set on the user's own server: also move their own binding to it?

    Keep is the default (Escape and Enter): the user's binding only changes
    on an explicit Update.
    """

    DEFAULT_CLASSES = "dialog-screen"
    BINDINGS = [
        Binding("escape", "keep", tr("Keep mine"), show=False),
        Binding("u", "press_button('own_key_update')", tr("Update mine"), show=False),
    ]

    def __init__(self, body: str) -> None:
        super().__init__()
        self._body = body

    def compose(self) -> ComposeResult:
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(tr("[bold]Also update your own key for this server?[/bold]")),
            # Logins and names come from servers and other users: inert text.
            body=DialogBody(Static(Text(self._body), id="own_key_body")),
            actions=DialogActions(
                Button(tr("Keep mine"), id="own_key_keep"),
                Button(action_label(tr("Update mine"), "u"), id="own_key_update", variant="primary"),
                id="own_key_buttons",
            ),
            id="own_key_modal",
        )

    def on_mount(self) -> None:
        self.query_one("#own_key_keep", Button).focus()

    def action_keep(self) -> None:
        self.dismiss(False)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "own_key_update")


class ConfirmSshVerifyModal(ButtonKeysMixin, ModalScreen[bool]):
    """Brief blocking confirmation for the SSH probe action.

    Returns True on Confirm, False on Cancel (including Escape).
    Per the project convention: ModalScreen for brief blocking prompts.
    Per style constraints: round $accent border, fixed height, Cancel button.
    """

    DEFAULT_CLASSES = "dialog-screen"

    BINDINGS = [
        Binding("escape", "action_cancel", tr("Cancel"), show=False),
        Binding("y", "press_button('btn_ssh_verify_confirm')", tr("Confirm"), show=False),
    ]

    def __init__(self, host: str, has_ref: bool, *, vault: bool = False) -> None:
        """Initialize the modal.

        Args:
            host: Target host name / IP (cloud-origin — must be escaped).
            has_ref: True if a BW SSH ref is stored for this instance. When
                False the modal offers "Add SSH ref" instead of the probe prompt.
            vault: True when the server is bound to a Servonaut Vault key;
                the probe then uses that key and ``has_ref`` is ignored.
        """
        super().__init__()
        self._host = host
        self._has_ref = has_ref
        self._vault = vault

    def compose(self) -> ComposeResult:
        """Compose the confirm modal."""
        safe_host = escape(self._host)
        will = tr("This will:")
        connect = tr("run {command} to test connectivity", command="ssh -o BatchMode=yes")
        if self._vault:
            intro = tr(
                "About to check SSH to [bold]{host}[/bold] with this "
                "server's Servonaut Vault key.",
                host=safe_host,
            )
            load = tr("load the key into a private, short-lived SSH agent")
            body_text = f"{intro}\n\n{will}\n  (1) {load}\n  (2) {connect}"
            confirm_label = tr("Verify")
        elif self._has_ref:
            intro = tr("About to run a local SSH probe against [bold]{host}[/bold].", host=safe_host)
            resolve = tr("resolve the Bitwarden item ref")
            report = tr("report the result to the server audit log")
            body_text = f"{intro}\n\n{will}\n  (1) {resolve}\n  (2) {connect}\n  (3) {report}"
            confirm_label = tr("Verify")
        else:
            intro = tr("No SSH ref is stored for [bold]{host}[/bold].", host=safe_host)
            question = tr(
                "Would you like to add one so Servonaut can verify "
                "SSH connectivity via Bitwarden?"
            )
            body_text = f"{intro}\n\n{question}"
            confirm_label = tr("Add SSH Ref")

        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(tr("[bold]Verify SSH[/bold]"), id="ssh_verify_modal_title"),
            body=DialogBody(Static(body_text, id="ssh_verify_modal_body")),
            actions=DialogActions(
                Button(tr("Cancel"), variant="default", id="btn_ssh_verify_cancel"),
                Button(action_label(confirm_label, "y"), variant="primary", id="btn_ssh_verify_confirm"),
                classes="ssh_verify_actions_row",
            ),
            id="ssh_verify_modal_container",
        )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Dismiss with the appropriate result."""
        if event.button.id == "btn_ssh_verify_confirm":
            self.dismiss(True)
        else:
            self.dismiss(False)

    def action_action_cancel(self) -> None:
        """Escape — dismiss False."""
        self.dismiss(False)


# Bind is held back while the dialog loads the choices it binds.
_BIND_BUTTON = ("#vault_bind_confirm",)


class VaultBindingModal(ButtonKeysMixin, ModalScreen[Optional[dict]]):
    """Pick the vault SSH key for this server from what the user can read.

    A shared server belongs to its team, so only that team's vault is offered;
    any other server is bound for the user alone. Nothing secret is shown: keys
    are listed by name and fingerprint, and the result carries identifiers only.
    """

    DEFAULT_CLASSES = "dialog-screen"
    DEFAULT_CSS = """
    #vault_bind_scope { color: $text-muted; }
    #vault_bind_trusted { margin: 1 0 0 0; }
    #vault_bind_use_trusted { margin: 0 0 1 0; }
    #vault_bind_message { color: $warning; margin: 1 0 0 0; }
    #vault_bind_match { color: $text-muted; display: none; }
    #vault_bind_busy { margin: 0; }
    #vault_bind_use_trusted.-hidden { display: none; }
    #vault_bind_fetch_host_key { margin: 0 0 1 0; }
    #vault_bind_fetch_host_key.-hidden { display: none; }
    #vault_bind_vault_actions, #vault_bind_key_actions { height: auto; margin: 0 0 1 0; }
    #vault_bind_vault_actions.-hidden, #vault_bind_key_actions.-hidden { display: none; }
    #vault_bind_create_vault, #vault_bind_import_key { width: auto; min-width: 0; }
    #vault_bind_message { display: none; }
    """
    AUTO_FOCUS = ""
    # The dialog is full of search and login fields: ctrl+ keys only.
    BINDINGS = [
        Binding("escape", "cancel", tr("Cancel"), show=False),
        Binding("ctrl+n", "press_button('vault_bind_create_vault')", tr("Create vault"), show=False),
        Binding("ctrl+o", "press_button('vault_bind_import_key')", tr("Import SSH key"), show=False),
        Binding("ctrl+t", "press_button('vault_bind_fetch_host_key')", tr("Fetch host key"), show=False),
        Binding("ctrl+s", "press_button('vault_bind_confirm')", tr("Bind"), show=False),
    ]

    def __init__(
        self,
        service: Any,
        instance: Dict[str, Any],
        own_instance: Optional[Dict[str, Any]] = None,
        *,
        default_vault_id: str | None = None,
        default_item_id: str | None = None,
    ) -> None:
        super().__init__()
        self._service = service
        self._instance = instance
        self._team = instance.get("team_slug") if instance.get("is_shared") is True else None
        self._default_vault_id = default_vault_id
        self._default_item_id = default_item_id
        # A team's first key for a server the user also lists as their own: its
        # host keys are found, and fetched, through the own row, which is where
        # connecting to it records them. A team-only server has no own row: its
        # host keys are found and fetched under the team row itself. A team key
        # that replaces another keeps the pins it already has.
        binding = instance.get("credential_binding")
        self._rebinding = bool(self._team) and isinstance(binding, Mapping) and binding.get("source") == _VAULT_SOURCE
        self._own = own_instance if self._team and not self._rebinding else None
        self._trusted_keys: list[str] = []
        # What is on screen, kept raw so a demo-mode toggle can redraw it.
        self._vault_choices: list[dict[str, str]] = []
        self._key_choices: list[dict[str, str]] = []
        self._keys_for: str | None = None
        self._keys_load_seq: int = 0
        self._message = ""
        self._match_text = ""
        # The key the dialog chose by name; the hint saying why goes once another is chosen.
        self._matched_item: str | None = None
        self._trusted_text = ""
        # Whether a first connection records the host key (accept-new), so the dialog can make one.
        self._can_fetch_host_key = False
        self._busy = BusyWork(self, "#vault_bind_busy")
        # The real login, and what the login field was given for it: in demo
        # mode the stand-in the server details show. An untouched stand-in
        # binds the real login; once the user types, the field holds theirs.
        self._login = ""
        self._login_shown = ""
        self._login_written: set[str] = set()
        self._login_edited = False
        self._creatable_vaults: list[dict[str, Any]] = []

    def compose(self) -> ComposeResult:
        login = str(self._instance.get("login_user") or self._instance.get("username") or "")
        if not login and not self._team:
            login = self._suggested_login()
        self._login = login
        rows: list[Any] = [
            Static(escape(self.scrub_for_display(self._scope_text())), id="vault_bind_scope"),
            Label(tr("Vault")),
            Input(placeholder=tr("Search vaults…"), id="vault_bind_vault_search"),
            Select([], prompt=tr("Loading vaults…"), id="vault_bind_vault", disabled=True),
            Horizontal(
                Button(action_label(tr("Create vault…"), "ctrl+n"), id="vault_bind_create_vault"),
                id="vault_bind_vault_actions",
                classes="-hidden",
            ),
            Label(tr("SSH key")),
            Input(placeholder=tr("Search keys by name or fingerprint…"), id="vault_bind_item_search"),
            Select([], prompt=tr("Choose a vault first"), id="vault_bind_item", disabled=True),
            Horizontal(
                Button(action_label(tr("Import SSH key…"), "ctrl+o"), id="vault_bind_import_key", disabled=True),
                id="vault_bind_key_actions",
                classes="-hidden",
            ),
            Static("", id="vault_bind_match"),
            Label(tr("Login user")),
            Input(value=self._login_for_display(), placeholder=tr("Login user"), id="vault_bind_login"),
        ]
        if not self._shows_host_keys:
            rows.append(Input(placeholder=tr("Verified OpenSSH host keys, comma separated (optional)"), id="vault_bind_host_keys"))
        else:
            rows.extend((
                Static(tr("Checking the host keys this machine trusts…"), id="vault_bind_trusted"),
                Button(action_label(tr("Fetch host key"), "ctrl+t"), id="vault_bind_fetch_host_key", classes="-hidden"),
            ))
            if not self._team:
                rows.append(TickBox(tr("I checked these fingerprints: pin them"), value=False, id="vault_bind_use_trusted",
                                    disabled=True, classes="-hidden"))
            rows.append(
                Input(placeholder=tr("Or paste verified OpenSSH host keys, comma separated"), id="vault_bind_host_keys"),
            )
        rows.append(Static("", id="vault_bind_message"))
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(tr("[bold]Use vault key[/bold]")),
            body=DialogBody(*rows),
            status=BusyIndicator(id="vault_bind_busy"),
            actions=DialogActions(
                Button(action_label(tr("Cancel"), "esc"), id="vault_bind_cancel"),
                Button(action_label(tr("Bind"), "ctrl+s"), variant="primary", id="vault_bind_confirm"),
                id="vault_bind_footer",
            ),
            size="large",
            id="vault_bind_modal",
        )

    def on_mount(self) -> None:
        self.run_worker(self._load_vaults(), group="vault_bind_choices", exclusive=True)
        if self._shows_host_keys:
            self.run_worker(self._load_trusted_host_keys(), group="vault_bind_host_keys")

    @property
    def _shows_host_keys(self) -> bool:
        """Whether the dialog lists the host keys this machine trusts (and can fetch them)."""
        return not self._rebinding

    def _suggested_login(self) -> str:
        """The login SSH would use for this server today, so a binding keeps it."""
        suggest = getattr(self._service, "ssh_login", None)
        try:
            login = suggest(self._instance) if callable(suggest) else None
        except Exception:  # a guess only: the field stays editable and empty
            logger.debug("Could not work out the login user for the vault binding", exc_info=True)
            return ""
        return login if isinstance(login, str) else ""

    def _login_for_display(self) -> str:
        """The value the login field shows for the real login, remembered as ours."""
        self._login_shown = display_username(self.app, self._login) or ""
        self._login_written.add(self._login_shown)
        return self._login_shown

    def _show_login(self) -> None:
        """Put the login back in its field for the current demo mode, unless the user typed one."""
        if self._login_edited:
            return
        self.query_one("#vault_bind_login", Input).value = self._login_for_display()

    def _login_value(self) -> str:
        """The login the form names: an untouched demo stand-in is the real login."""
        value = self.query_one("#vault_bind_login", Input).value.strip()
        if not self._login_edited and value == self._login_shown.strip():
            return self._login
        return value

    def _team_label(self) -> str:
        """The team's display name; its slug only when the row carries no name."""
        return str(self._instance.get("team_name") or self._team or "")

    def _scope_text(self) -> str:
        if self._team:
            return tr("Shared server in team {team}: everyone in the team uses this key.", team=self._team_label())
        return tr("Your server: the key is used only by you.")

    def action_cancel(self) -> None:
        self.dismiss(None)

    def scrub_for_display(self, value: object) -> str:
        """Demo-safe text: vault, key, host and login names are hidden in demo mode."""
        text = str(value)
        if getattr(self.app, "demo_mode", False):
            # ssh's own messages quote the login ("login@host: Permission denied").
            return vault_text(self.app, hide_login(self.app, text, self._login))
        return text

    def refresh_after_demo_toggle(self) -> None:
        """Redraw names and messages under the current demo mode, keeping the choices."""
        self._show_login()
        self._show_options("#vault_bind_vault", self._vault_choices, "vault_id")
        self._show_options("#vault_bind_item", self._key_choices, "item_id")
        self.query_one("#vault_bind_scope", Static).update(escape(self.scrub_for_display(self._scope_text())))
        self._say(self._message)
        self._show_match(self._match_text)
        if self._shows_host_keys:
            self._show_trusted(self._trusted_text)

    # Each picker's search box.
    _SEARCH_BOX = {"#vault_bind_vault": "#vault_bind_vault_search", "#vault_bind_item": "#vault_bind_item_search"}

    def _show_options(self, selector: str, choices: list[dict[str, Any]], key: str) -> list[dict[str, Any]]:
        """Offer the *choices* that match the picker's search box; return them."""
        select = self.query_one(selector, Select)
        kept = select.value
        query = self.query_one(self._SEARCH_BOX[selector], Input).value.strip().lower()
        # Searched as shown, so demo mode's hidden names cannot be probed.
        labels = [(choice, self.scrub_for_display(choice["label"])) for choice in choices]
        shown = [(choice, label) for choice, label in labels if query in label.lower()]
        # Names come from other team members: inert text, never parsed as markup.
        select.set_options([(Text(label), choice[key]) for choice, label in shown])
        if any(choice[key] == kept for choice, _ in shown):
            select.value = kept
        return [choice for choice, _ in shown]

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "vault_bind_login":
            # Our own writes echo back as Changed events; anything else is the user typing.
            if event.value not in self._login_written:
                self._login_edited = True
            return
        pickers = {
            "vault_bind_vault_search": ("#vault_bind_vault", self._vault_choices, "vault_id"),
            "vault_bind_item_search": ("#vault_bind_item", self._key_choices, "item_id"),
        }
        picker = pickers.get(event.input.id or "")
        if picker is None:
            return
        selector, choices, key = picker
        if not choices:
            return  # nothing loaded yet: the picker keeps saying what it waits for
        shown = self._show_options(selector, choices, key)
        select = self.query_one(selector, Select)
        query = event.value.strip()
        if query and not shown:
            select.prompt = (
                tr("No vaults match “{query}”", query=query)
                if key == "vault_id"
                else tr("No keys match “{query}”", query=query)
            )
        else:
            select.prompt = tr("Choose a vault") if key == "vault_id" else tr("Choose an SSH key")
        if query and len(shown) == 1 and select.value != shown[0][key]:
            select.value = shown[0][key]

    def on_input_submitted(self, event: Input.Submitted) -> None:
        targets = {"vault_bind_vault_search": "#vault_bind_vault", "vault_bind_item_search": "#vault_bind_item"}
        target = targets.get(event.input.id or "")
        if target is not None:
            event.stop()
            self.query_one(target, Select).focus()

    def _show_match(self, text: str) -> None:
        self._match_text = text
        line = self.query_one("#vault_bind_match", Static)
        line.update(escape(self.scrub_for_display(text)))
        line.display = bool(text)

    def _records_new_host_keys(self) -> bool:
        check = getattr(self._service, "records_new_host_keys", None)
        try:
            return bool(check()) if callable(check) else False
        except Exception:  # unknown: the user can still connect once or paste keys
            logger.debug("Could not read the host-key policy for the vault binding", exc_info=True)
            return False

    def _no_trusted_keys_text(self, failure: str | None) -> str:
        if failure in _HOST_KEY_NOT_RECORDED:
            return _HOST_KEY_NOT_RECORDED[failure]
        if failure:
            # ssh's own last line may lack the full stop the next sentence needs.
            reason = failure.strip().rstrip(".")
            return tr("Could not record this server's host key: {reason}. Connect to it once with SSH "
                      "and check its fingerprint, or paste verified host keys below.", reason=reason)
        if self._can_fetch_host_key:
            return tr("This machine has no host key for this server yet. Fetch host key connects to it "
                      "once, as SSH does, and records it; then check its fingerprint here. Or paste "
                      "verified host keys below.")
        return tr("This machine has no host key for this server yet: connect to it once with SSH, then "
                  "open this dialog again to check and pin its fingerprint, or paste verified host keys below.")

    async def _fetch_host_key(self) -> None:
        """Connect to the server once so its host key is recorded, then show it."""
        visit = getattr(self._service, "visit_for_host_key", None)
        if not callable(visit):
            return
        # A server of your own is visited as you connect to it, with your own login.
        target = self._own if self._own is not None else self._instance
        login = None if self._own is not None else self._login_value() or None
        self._say("")
        try:
            with self._busy.running(tr("Connecting once to record the server's host key…"),
                                    hold=(*_BIND_BUTTON, "#vault_bind_fetch_host_key")):
                failure = await visit(target, login=login)
        except Exception:
            logger.debug("Recording the host key for the vault binding failed", exc_info=True)
            failure = "unreachable"  # not-ui: a key of _HOST_KEY_NOT_RECORDED
        await self._load_trusted_host_keys(failure=failure or "nothing recorded")  # not-ui: as above
        if self._trusted_keys:
            try:
                self.query_one("#vault_bind_use_trusted" if not self._team else "#vault_bind_confirm").focus()
            except NoMatches:
                pass  # the dialog closed meanwhile

    def _missing_host_keys_text(self) -> str:
        """What pins a server of your own, given what this machine trusts for it."""
        if self._trusted_keys:
            return tr("A server of your own needs its host keys pinned: tick \"I checked these fingerprints\" "
                      "or paste verified host keys.")
        if self._can_fetch_host_key:
            return tr("A server of your own needs its host keys pinned: use Fetch host key and check its "
                      "fingerprint, or paste verified host keys.")
        return tr("A server of your own needs its host keys pinned: connect to it once with SSH first, "
                  "or paste verified host keys.")

    def _show_trusted(self, text: str) -> None:
        self._trusted_text = text
        self.query_one("#vault_bind_trusted", Static).update(escape(self.scrub_for_display(text)))

    def _say(self, text: str) -> None:
        self._message = text
        message = self.query_one("#vault_bind_message", Static)
        message.update(escape(self.scrub_for_display(text)))
        message.display = bool(text)

    def _can_create_vaults(self) -> bool:
        return all(
            callable(getattr(self._service, name, None))
            for name in ("list_vaults", "creatable_vaults", "create_vault")
        )

    def _can_import_keys(self) -> bool:
        return callable(getattr(self._service, "import_keys", None))

    async def _load_vaults(self, *, select_vault_id: str | None = None) -> None:
        select = self.query_one("#vault_bind_vault", Select)
        self._creatable_vaults = []
        try:
            with self._busy.running(tr("Loading your vaults…"), hold=_BIND_BUTTON):
                choices = await self._service.vault_choices(team=self._team)
                learn_vault_choices(self.app, choices)
                if self._can_create_vaults():
                    try:
                        vaults = await self._service.list_vaults()
                        learn_vaults(self.app, vaults)
                        creatable = await self._service.creatable_vaults(vaults)
                        if self._team:
                            creatable = [
                                opt for opt in creatable
                                if isinstance(opt, Mapping) and opt.get("team") == self._team
                            ]
                        else:
                            creatable = [
                                opt for opt in creatable
                                if isinstance(opt, Mapping) and opt.get("team") is None
                            ]
                        self._creatable_vaults = [
                            dict(opt) for opt in creatable if isinstance(opt, Mapping)
                        ]
                    except Exception:
                        logger.debug("Could not check creatable vaults from bind modal", exc_info=True)
        except Exception as exc:
            from servonaut.services.vault.errors import vault_failure_reason

            select.set_options([])
            select.prompt = tr("Vaults could not be loaded")
            self._say(unopenable_sentence(exc, newer=newer_on(self.app))
                      or tr("Could not load your vaults ({reason}).", reason=vault_failure_reason(exc)))
            return
        vault_actions = self.query_one("#vault_bind_vault_actions", Horizontal)
        create_btn = self.query_one("#vault_bind_create_vault", Button)
        vault_actions.set_class(not self._creatable_vaults, "-hidden")
        create_btn.variant = "primary" if (not choices and self._creatable_vaults) else "default"
        if not choices:
            select.prompt = tr("No vault available")
            self.query_one("#vault_bind_key_actions", Horizontal).add_class("-hidden")
            if self._team:
                team = self._team_label()
                msg = (
                    tr("Team {team} has no vault you can read yet: use Create vault below.", team=team)
                    if self._creatable_vaults
                    else tr(
                        "Team {team} has no vault you can read yet: an owner or admin must create it first.",
                        team=team,
                    )
                )
            else:
                msg = (
                    tr("No vault holds keys your own servers can use yet: use Create vault below.")
                    if self._creatable_vaults
                    else tr("No vault holds keys your own servers can use yet: create your personal vault first.")
                )
            self._say(msg)
            if self._creatable_vaults:
                self._focus_loaded(create_btn)
            return
        self._vault_choices = choices
        self._show_options("#vault_bind_vault", choices, "vault_id")
        select.prompt = tr("Choose a vault")
        select.disabled = False
        personal = [choice for choice in choices if choice.get("kind") == "personal"]
        chosen_id: str | None = None
        preferred_vault = select_vault_id or self._default_vault_id
        if preferred_vault and any(choice.get("vault_id") == preferred_vault for choice in choices):
            chosen_id = preferred_vault
            self._default_vault_id = None
        else:
            obvious = choices[0] if self._team and len(choices) == 1 else (personal[0] if not self._team and personal else None)
            if obvious is not None:
                chosen_id = obvious["vault_id"]
        if chosen_id is not None:
            if select.value != chosen_id:
                select.value = chosen_id
            elif self._keys_for != chosen_id:
                await self._load_keys(chosen_id)
        else:
            self._focus_loaded(select)

    async def _load_keys(self, vault_id: str, *, select_item_id: str | None = None) -> None:
        self._keys_load_seq += 1
        seq = self._keys_load_seq
        self._keys_for = vault_id
        self._key_choices = []
        self._matched_item = None
        self._show_match("")
        select = self.query_one("#vault_bind_item", Select)
        select.set_options([])
        select.prompt = tr("Loading SSH keys…")
        select.disabled = True
        can_import = self._can_import_keys()
        key_actions = self.query_one("#vault_bind_key_actions", Horizontal)
        import_btn = self.query_one("#vault_bind_import_key", Button)
        key_actions.set_class(not can_import, "-hidden")
        import_btn.disabled = True
        try:
            # Each key's name is decrypted locally, so a full vault takes a moment.
            with self._busy.running(
                tr("Loading this vault's SSH keys… this can take a few seconds"),
                hold=(*_BIND_BUTTON, "#vault_bind_import_key"),
            ):
                choices = await self._service.ssh_key_choices(vault_id=vault_id)
                learn_key_choices(self.app, choices)
        except Exception as exc:
            if seq != self._keys_load_seq:
                return
            from servonaut.services.vault.errors import vault_failure_reason

            select.prompt = tr("SSH keys could not be loaded")
            self._keys_for = None
            # Clear the vault so choosing it again (even the only one) retries.
            self.query_one("#vault_bind_vault", Select).clear()
            self._say(tr(
                "Could not load the SSH keys ({reason}). Choose the vault again to retry.",
                reason=vault_failure_reason(exc),
            ))
            return
        if seq != self._keys_load_seq:
            return
        if not choices:
            select.prompt = tr("No SSH key in this vault")
            self._say(
                tr("This vault has no SSH key yet: use Import SSH key below.")
                if can_import
                else tr("This vault has no SSH key yet: import an SSH key first.")
            )
            if can_import:
                import_btn.disabled = False
                import_btn.variant = "primary"
                self._focus_loaded(import_btn)
            return
        self._say("")
        self._key_choices = choices
        shown = self._show_options("#vault_bind_item", choices, "item_id")
        select.prompt = tr("Choose an SSH key")
        select.disabled = False
        if can_import:
            import_btn.disabled = False
            import_btn.variant = "default"
        preferred_item = select_item_id or self._default_item_id
        if preferred_item and any(choice["item_id"] == preferred_item for choice in shown):
            select.value = preferred_item
            self._default_item_id = None
        else:
            match = match_ssh_key(self._instance, choices)
            if match is not None and match.ambiguous:
                self._show_match(tr("Several different keys are named “{name}”: choose the right one.", name=match.name))
            elif match is not None and any(choice["item_id"] == match.item_id for choice in shown):
                self._matched_item = match.item_id
                select.value = match.item_id
                chosen = {
                    MATCHED_BY_KEY_PAIR: lambda name: tr(
                        "Chose “{name}”: it is named like the server's key pair.", name=name
                    ),
                    MATCHED_BY_KEY_FILE: lambda name: tr(
                        "Chose “{name}”: it is named like the server's key file.", name=name
                    ),
                }.get(match.matched_by, lambda name: tr("Chose “{name}”: it is named like the server.", name=name))
                self._show_match(chosen(match.name))
            elif len(choices) == 1:
                select.value = choices[0]["item_id"]
        self._focus_loaded(select)

    async def _create_vault_inline(self) -> None:
        if not self._creatable_vaults or not self._can_create_vaults():
            self._say(tr("No creatable vault is available for this scope."))
            return
        from servonaut.screens.vault import VaultCreateModal
        from servonaut.services.vault.errors import vault_failure_reason

        choice = await self.app.push_screen_wait(VaultCreateModal(list(self._creatable_vaults)))
        if not isinstance(choice, Mapping):
            return
        try:
            with self._busy.running(tr("Creating the vault…"), hold=(*_BIND_BUTTON, "#vault_bind_create_vault")):
                created = await self._service.create_vault(team=choice.get("team"), name=None, grant_policy="auto")
        except Exception as exc:
            self._say(tr("Could not create the vault ({reason}).", reason=vault_failure_reason(exc)))
            return
        self._keys_for = None
        self._say("")
        new_vault_id = created.get("vault_id") if isinstance(created, Mapping) else None
        await self._load_vaults(select_vault_id=new_vault_id if isinstance(new_vault_id, str) else None)

    async def _import_key_inline(self) -> None:
        if not self._can_import_keys():
            return
        vault_id = self.query_one("#vault_bind_vault", Select).value
        offered_vaults = {choice["vault_id"] for choice in self._vault_choices}
        if not isinstance(vault_id, str) or vault_id not in offered_vaults:
            self._say(tr("Choose a vault first."))
            return
        chosen = next((choice for choice in self._vault_choices if choice.get("vault_id") == vault_id), {})
        vault_name = chosen.get("label") or ""
        from servonaut.screens.vault_import_modal import VaultImportModal

        summary = await self.app.push_screen_wait(
            VaultImportModal(
                self._service,
                vault_id,
                session_service=getattr(self.app, "bw_session_service", None),
                vault_name=vault_name,
                team_vault=chosen.get("kind") == "team",
            )
        )
        if not isinstance(summary, Mapping):
            return
        imported_ids = [item_id for item_id in (summary.get("imported_ids") or ()) if isinstance(item_id, str)]
        if imported_ids:
            self._say("")
            await self._load_keys(vault_id, select_item_id=imported_ids[0])
        elif summary.get("duplicates") or summary.get("imported"):
            await self._load_keys(vault_id)

    async def _load_trusted_host_keys(self, failure: str | None = None) -> None:
        """Show the host keys this machine trusts for the server, or how to get them.

        *failure* says why the dialog's own connection recorded none.
        """
        import asyncio

        from servonaut.services.vault import crypto

        # The address SSH reaches (the private one behind a bastion) is the one pinned.
        destination = getattr(self._service, "ssh_destination", None)
        if callable(destination):
            host, port = destination(self._instance)
        else:
            host = self._instance.get("hostname") or self._instance.get("host") or self._instance.get("public_ip")
            port = self._instance.get("port")
        host = str(host or "")
        port = port if isinstance(port, int) and not isinstance(port, bool) else None
        try:
            with self._busy.running(tr("Reading the host keys this machine trusts…"), hold=_BIND_BUTTON):
                keys = await asyncio.to_thread(trusted_host_keys, self._instance, host, port) if host else []
                if not keys and host and self._own is not None:
                    keys = await asyncio.to_thread(trusted_host_keys, self._own, host, port)
                self._can_fetch_host_key = bool(host) and await asyncio.to_thread(self._records_new_host_keys)
        except Exception:
            keys = []
        try:
            fetch = self.query_one("#vault_bind_fetch_host_key", Button)
        except NoMatches:
            return  # the dialog closed while the keys were read
        # Only a server of your own asks to tick the fingerprints: a team's key
        # pins them unless other keys are pasted.
        box = next(iter(self.query("#vault_bind_use_trusted").results(Checkbox)), None)
        if not keys:
            self._trusted_keys = []
            if box is not None:
                box.value = False
                box.disabled = True
                box.add_class("-hidden")
            fetch.set_class(not self._can_fetch_host_key, "-hidden")
            self._show_trusted(self._no_trusted_keys_text(failure))
            if self._can_fetch_host_key:
                self.call_after_refresh(self._reveal_fetch_host_key, fetch)
            return
        fetch.add_class("-hidden")
        self._trusted_keys = list(keys)
        heading = (tr("Host keys this machine trusts for {host}, pinned for the team unless you paste others:", host=host)
                   if self._team else tr("Host keys this machine trusts for {host}:", host=host))
        self._show_trusted(heading + "\n" + "\n".join(
            f"  {crypto.ssh_public_fingerprint(key)}" for key in keys
        ))
        if box is not None:
            box.disabled = False
            box.remove_class("-hidden")

    def _reveal_fetch_host_key(self, fetch: Button) -> None:
        """Scroll the offered button into the dialog body, keeping the focused field in view.

        Left alone while a search is being typed.
        """
        focused = self.focused
        if focused is not None and focused.id in {box.lstrip("#") for box in self._SEARCH_BOX.values()}:
            return
        # Laid out by now: scroll at once, or a later scroll the user starts
        # would be undone when a deferred one finally runs.
        fetch.scroll_visible(animate=False, immediate=True)
        if focused is not None and focused is not fetch:
            focused.scroll_visible(animate=False, immediate=True)

    def _offered_fetch_host_key(self) -> Button | None:
        """The Fetch host key button, when the dialog offers it for missing keys."""
        for fetch in self.query("#vault_bind_fetch_host_key").results(Button):
            if not self._trusted_keys and not fetch.has_class("-hidden"):
                return fetch
        return None

    def _focus_loaded(self, widget: Widget) -> None:
        """Focus the control a finished load leads to, keeping an offered Fetch host key in view.

        Textual's own focus scroll centres the control a frame later. Which
        load finishes last varies, and that centring could land after the
        host keys arrived and push Fetch out of view again. So the control is
        focused without it and scrolled here, after the layout has settled:
        together with Fetch when Fetch is offered by then.
        """
        fetch = self._offered_fetch_host_key()
        widget.focus(scroll_visible=False)
        if fetch is not None:
            self.call_after_refresh(self._reveal_fetch_host_key, fetch)
        else:
            self.call_after_refresh(self._scroll_loaded_into_view, widget)

    def _scroll_loaded_into_view(self, widget: Widget) -> None:
        """Bring a control focused after a load into view, with Fetch host key if it was offered meanwhile."""
        if self.focused is not widget:
            return  # the user moved on
        fetch = self._offered_fetch_host_key()
        if fetch is not None:
            self.call_after_refresh(self._reveal_fetch_host_key, fetch)
            return
        widget.scroll_visible(animate=False, immediate=True)

    def _offer_fetch_host_key(self) -> None:
        """Put the focus on Fetch host key, when the dialog offers it for missing keys."""
        fetch = self._offered_fetch_host_key()
        if fetch is not None:
            fetch.focus()

    def on_select_changed(self, event: Select.Changed) -> None:
        # A redraw that restores the same vault is not a new choice.
        if event.select.id == "vault_bind_vault" and isinstance(event.value, str) and event.value != self._keys_for:
            self.run_worker(self._load_keys(event.value), group="vault_bind_choices", exclusive=True)
        if event.select.id == "vault_bind_item" and self._matched_item is not None and event.value != self._matched_item:
            self._matched_item = None
            self._show_match("")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "vault_bind_fetch_host_key":
            event.stop()
            self.run_worker(self._fetch_host_key(), group="vault_bind_host_keys", exclusive=True)
            return
        if event.button.id == "vault_bind_create_vault":
            event.stop()
            self.run_worker(self._create_vault_inline(), group="vault_bind_inline", exclusive=True)
            return
        if event.button.id == "vault_bind_import_key":
            event.stop()
            self.run_worker(self._import_key_inline(), group="vault_bind_inline", exclusive=True)
            return
        if event.button.id != "vault_bind_confirm":
            self.dismiss(None)
            return
        vault_id = self.query_one("#vault_bind_vault", Select).value
        item_id = self.query_one("#vault_bind_item", Select).value
        offered_vaults = {choice["vault_id"] for choice in self._vault_choices}
        offered_keys = {choice["item_id"] for choice in self._key_choices}
        if (
            not isinstance(vault_id, str) or not isinstance(item_id, str)
            or vault_id not in offered_vaults or vault_id != self._keys_for or item_id not in offered_keys
        ):
            self._say(tr("Choose a vault and an SSH key first."))
            return
        login = self._login_value()
        if not self._team and not login:
            self._say(tr("A server of your own needs the login user the key is for."))
            return
        port = self._instance.get("port", 22)
        if not self._team and (isinstance(port, bool) or not isinstance(port, int)):
            self._say(tr("This server's SSH port is not a number: fix it in Custom Servers first."))
            return
        typed = [key.strip() for key in self.query_one("#vault_bind_host_keys", Input).value.split(",") if key.strip()]
        if self._team:
            # Pasted keys win; otherwise the trusted keys shown for a server of your own.
            host_keys = typed or list(self._trusted_keys)
        else:
            use_trusted = self.query_one("#vault_bind_use_trusted", Checkbox).value
            host_keys = [*(self._trusted_keys if use_trusted else []), *typed]
        if not self._team and not host_keys:
            self._say(self._missing_host_keys_text())
            self._offer_fetch_host_key()
            return
        self.dismiss({
            "team": self._team or "",
            "vault_id": vault_id,
            "item_id": item_id,
            "login": login or None,
            "host_keys": ",".join(host_keys),
        })


class TeamTargetModal(ButtonKeysMixin, ModalScreen[Optional[dict[str, Any]]]):
    """Pick an owner/admin team when sharing a server."""

    DEFAULT_CLASSES = "dialog-screen"
    AUTO_FOCUS = "#team_target_select"
    # A Select has focus, so the key is a ctrl+ one.
    BINDINGS = [
        Binding("escape", "cancel", tr("Cancel"), show=False),
        Binding("ctrl+s", "press_button('team_target_confirm')", tr("Continue"), show=False),
    ]
    DEFAULT_CSS = """
    TeamTargetModal #team_target_modal {
        width: 72;
        max-width: 92%;
        height: auto;
        border: round $primary;
        background: transparent;
        padding: 1 2;
    }
    TeamTargetModal #team_target_title { text-style: bold; }
    TeamTargetModal #team_target_text { margin-top: 1; height: auto; }
    TeamTargetModal #team_target_select { width: 100%; margin-top: 1; }
    TeamTargetModal #team_target_cancel,
    TeamTargetModal #team_target_confirm { width: auto; min-width: 12; }
    """

    def __init__(self, teams: list[dict[str, Any]]) -> None:
        super().__init__()
        self._teams = [dict(t) for t in teams]

    def _select_options(self) -> list[tuple[Text, int]]:
        from servonaut.services.vault.display import terminal_safe

        return [
            (
                Text(terminal_safe(display_text(self.app, str(t.get("name") or t.get("slug") or "")))),
                index,
            )
            for index, t in enumerate(self._teams)
        ]

    def compose(self) -> ComposeResult:
        options = self._select_options()
        yield SafeHeader()
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(tr("[bold]Share server with a team[/bold]"), id="team_target_title"),
            body=DialogBody(
                Static(
                    tr("Choose the team where you are an owner or admin."),
                    id="team_target_text",
                )
            ),
            status=Select(
                options,
                prompt=tr("Select"),
                value=0 if options else Select.BLANK,
                allow_blank=not bool(options),
                id="team_target_select",
            ),
            actions=DialogActions(
                Button(tr("Cancel"), id="team_target_cancel"),
                Button(action_label(tr("Continue"), "ctrl+s"), variant="primary", id="team_target_confirm"),
            ),
            id="team_target_modal",
        )

    def refresh_after_demo_toggle(self) -> None:
        select = self.query_one("#team_target_select", Select)
        kept = select.value
        select.set_options(self._select_options())
        if isinstance(kept, int) and 0 <= kept < len(self._teams):
            select.value = kept

    def action_cancel(self) -> None:
        self.dismiss(None)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id != "team_target_confirm":
            self.dismiss(None)
            return
        index = self.query_one("#team_target_select", Select).value
        self.dismiss(
            self._teams[index] if isinstance(index, int) and 0 <= index < len(self._teams) else None
        )


class _ActionsBody(LayoutRefitMixin, Vertical):
    """The content column; tells the screen when its own width changes.

    The cards stack by the room this column has, and that changes when the
    navigation shows or hides without the screen itself being resized.
    """

    def on_resize(self) -> None:
        self._sync_layout()

    def _refit_for_layout(self) -> None:
        self._sync_layout()

    def _sync_layout(self) -> None:
        self._mark_layout_fitted()
        sync = getattr(self.screen, "_sync_card_layout", None)
        if sync is not None:
            self.call_after_refresh(sync)


class ServerActionsScreen(ButtonKeysMixin, ServerAccountMixin, WorkspaceScreen):
    """Screen displaying available actions for a selected EC2 instance.

    Shows server information and action buttons:
    1. Files - this computer and the server side by side
    2. Console - run commands on the server
    3. SSH Connect - Launch external SSH terminal
    4. Files (same as 1)
    5. View Scan Results - Show keyword scan results
    6. Follow log - pick a log file to follow in Console
    7. AI Analysis - AI-powered log analysis
    8. Ban IP - Open IP ban manager
    9. Back - Return to instance list
    """

    # The footer shows the four main keys and "? All keys"; Logs and Ban IP join
    # them on a wide terminal (see ``_sync_footer_keys``). Every other key works
    # but stays out of the footer.
    BINDINGS = [
        Binding("s", "action_3", "SSH", show=True),  # not-ui: product name
        Binding("c", "action_2", tr("Console"), show=True),
        Binding("b", "action_1", tr("Files"), show=True),
        Binding("t", "action_4", tr("Files"), show=False),
        Binding("1", "action_1", tr("Files"), show=False),
        Binding("2", "action_2", tr("Console"), show=False),
        Binding("3", "action_3", "SSH", show=False),  # not-ui: product name
        Binding("4", "action_4", tr("Files"), show=False),
        Binding("5", "action_5", tr("Keyword scan"), show=False),
        Binding("6", "action_6", tr("Logs"), show=False),
        Binding("7", "action_7", tr("AI analysis"), show=False),
        Binding("8", "action_8", tr("Ban IP"), show=False),
        Binding("a", "action_7", tr("AI analysis"), show=False),
        Binding("k", "manage_ssh_ref", tr("Bitwarden key"), show=False),
        Binding("e", "edit_custom_server", tr("Edit server"), show=False),
        Binding("S", "share_with_team", tr("Share with team"), show=False),
        Binding("m", "open_memory", tr("Memory"), show=False),
        Binding("d", "scan_db_creds", tr("Scan DB"), show=False),
        Binding("f", "open_findings", tr("Findings"), show=False),
        Binding("l", "action_6", tr("Logs"), show=False),
        Binding("w", "toggle_live", tr("Monitoring"), show=False),
        Binding("W", "toggle_live", tr("Monitoring"), show=False),
        Binding("R", "refresh_live", tr("Refresh stats"), show=False),
        Binding("r", "manage_ssh_ref", tr("Bitwarden key"), show=False),
        Binding("v", "verify_ssh", tr("Verify SSH"), show=False),
        Binding("u", "use_vault_key", tr("Vault key"), show=False),
        Binding("question_mark", "app.show_help", tr("All keys"), show=True),
        Binding("9", "back", tr("Back"), show=False),
        Binding("escape", "back", tr("Back"), show=False),
        # Provider cards: the key does nothing on a server whose card is not shown.
        Binding("z", "press_button('btn_ovh_resize')", tr("Resize"), show=False),
        Binding("n", "press_button('btn_ovh_snapshots')", tr("Snapshots"), show=False),
        Binding("F", "press_button('btn_ovh_firewall')", tr("Firewall"), show=False),
        Binding("I", "press_button('btn_ovh_reinstall')", tr("Reinstall OS"), show=False),
        Binding("g", "press_button('btn_power_start')", tr("Start"), show=False),
        Binding("x", "press_button('btn_power_stop')", tr("Stop"), show=False),
        Binding("X", "press_button('btn_power_reboot')", tr("Reboot"), show=False),
        Binding("L", "press_button('btn_local_key')", tr("Local key"), show=False),
        Binding("i", "press_button('btn_copy_id')", tr("Copy ID"), show=False),
        Binding("y", "press_button('btn_copy_summary')", tr("Copy summary"), show=False),
    ]

    DEFAULT_CSS = """
    ServerActionsScreen #btn_share_team {
        width: auto;
    }
    """

    # Defaults the layout hooks read before (or without) ``__init__``.
    _short_cards = False
    _sampling = False
    _sample_timer = None
    _findings_count = 0

    AUTO_FOCUS = "#btn_ssh"
    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 56
    CONTENT_NARROW_WIDTH = 105

    # The screen gets -narrow / -wide and -short / -tall classes by terminal
    # size; the stylesheet lays the action rail out two to a row only when
    # there is room for it and the detail pane beside it.
    HORIZONTAL_BREAKPOINTS = [(0, "-narrow"), (130, "-wide")]
    VERTICAL_BREAKPOINTS = [(0, "-short"), (44, "-tall")]

    def __init__(self, instance: dict) -> None:
        """Initialize server actions screen.

        Args:
            instance: Instance dictionary with connection details.
        """
        super().__init__()
        # The row as displayed: demo-mode stand-ins when demo mode is on (the
        # app redacts and restores it in place). Anything that reaches a
        # provider, SSH or a store resolves the real record through
        # ``connection_instance`` first.
        self._instance = instance
        self._reverse_dns = ""
        self._live_on = False
        self._sampling = False
        self._findings_count = 0
        # An unreported state is asked for once per card (see the read below).
        self._unreported_state_read = False
        # Whether the cards show their short form (two facts, no blank row).
        self._short_cards = False
        # Markup source of #server_info, so later additions (reverse DNS)
        # edit the text we wrote instead of reading it back from the widget.
        self._server_info_text: Content = Content("")
        # Slow work started here (binding a vault key, preparing SSH) and the
        # button that would restart it, held back until it ends.
        self._busy = BusyWork(self, "#sa_busy")
        # Source of the personal binding the vault service holds for this
        # server. Personal bindings are not part of the row (only a team's
        # shared servers carry theirs), so it is looked up after mount.
        self._vault_binding_source: Optional[str] = None

    def _can_share_with_team(self) -> bool:
        if self._instance.get("is_shared") is True:
            return False
        auth = getattr(self.app, "auth_service", None)
        return bool(
            auth is not None
            and getattr(auth, "is_authenticated", False)
            and auth.has_feature("team_workspaces")
            and getattr(self.app, "team_service", None) is not None
        )

    async def _probe_manageable_teams(self) -> None:
        from servonaut.screens._team_share import resolve_manageable_teams

        team_svc = getattr(self.app, "team_service", None)
        if team_svc is None:
            return
        try:
            manageable, _ = await resolve_manageable_teams(self.app, team_svc)
        except Exception:
            return
        if not self.is_attached:
            return
        try:
            row = self.query_one("#card_identity ActionRow", ActionRow)
            existing = next(iter(self.query("#btn_share_team")), None)
            if manageable:
                if existing is None:
                    await row.mount(
                        ActionButton(
                            tr("Share with team"),
                            "S",
                            short=tr("Share"),
                            id="btn_share_team",
                            tooltip=_tip("btn_share_team"),
                        )
                    )
            elif existing is not None:
                await existing.remove()
            self._sync_compact_buttons()
        except NoMatches:
            pass

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        if action == "press_button":
            return super().check_action(action, parameters)
        if action == "edit_custom_server" and (
            self._instance.get("is_custom") is not True or self._instance.get("is_shared") is True
        ):
            return False
        return super().check_action(action, parameters)

    def on_mount(self) -> None:
        """Focus the first action button and populate the detail pane."""
        self.query_one("#btn_ssh", Button).focus()
        if self._vault_runtime_for_lookup() is not None:
            self.run_worker(
                self._refresh_vault_binding(), group="vault_binding_lookup", exclusive=True
            )
        # Fetch reverse DNS for OVH VPS instances
        if self._instance.get('is_ovh') and self._instance.get('provider_type') == 'vps':
            if self._instance.get('public_ip'):
                self.run_worker(self._fetch_rdns(), exclusive=False)
        # Provider extras & power controls live in their own card, never in the main toolbar.
        if self._instance.get('is_ovh'):
            self.query_one("#sa-overview").mount(
                Vertical(
                    Static("[bold]OVH[/bold]", classes="sa-card-title"),  # not-ui: product name
                    _card_actions(
                        ActionButton(tr("Resize / upgrade"), "z", short=tr("Resize"), id="btn_ovh_resize", tooltip=_tip("btn_ovh_resize")),
                        ActionButton(tr("Snapshots"), "n", id="btn_ovh_snapshots", tooltip=_tip("btn_ovh_snapshots")),
                        ActionButton(tr("Firewall"), "F", id="btn_ovh_firewall", tooltip=_tip("btn_ovh_firewall")),
                        ActionButton(tr("Reinstall OS"), "I", id="btn_ovh_reinstall", role="error", tooltip=_tip("btn_ovh_reinstall")),
                    ),
                    id="sa-provider",
                    classes="sa-section",
                ),
            )
        elif (
            power := self._power_adapter()
        ) is not None and not power.is_terminated(self._instance.get("state")):
            self.query_one("#sa-overview").mount(
                Vertical(
                    Static(power.card_title(), classes="sa-card-title"),
                    _card_actions(
                        *self._power_buttons(power),
                        *([ActionButton(
                            tr("Create snapshot"), id="btn_hetzner_snapshot_create",
                            tooltip=_tip("btn_hetzner_snapshot_create"),
                        )] if self._instance.get("is_hetzner") is True else []),
                    ),
                    id="sa-provider",
                    classes="sa-section",
                ),
            )
            self.call_after_refresh(self._sync_power_buttons)
            self.call_after_refresh(self._maybe_sync_transitional_power_state)
        # A team's shared server shows no instance ID; direct ssh_key rows ignore local key overrides.
        if self._instance.get('is_shared') is True or not self._instance.get('id'):
            self.query_one("#btn_copy_id").display = False
        self._sync_local_key_button()
        if self._can_share_with_team():
            self.run_worker(
                self._probe_manageable_teams(), group="team_share_gate", exclusive=True
            )
        self._sync_compact_buttons()
        self._sync_vault_button_role()
        self.call_after_refresh(self._sync_compact_buttons)
        if getattr(self.app, "findings_service", None) is not None:
            self.run_worker(self._load_findings_count(), group="findings_count", exclusive=True)
        # Populate the cached-memory snapshot pane.
        self._render_memory_panel()

    def refresh_after_demo_toggle(self) -> None:
        """Redraw the identity and memory panes for the new demo-mode state."""
        self._render_server_info()
        self._render_memory_panel()
        for controls in self.query(WorkspaceControls):
            controls.set_context(self._workspace_context())

    def _workspace_context(self) -> str:
        name = display_name(self._instance) or self._instance.get("id") or trc("unnamed server", "server")
        return tr("Server actions · {server}", server=log_safe(self.app, name))

    def on_key(self, event) -> None:
        """Handle arrow key navigation between buttons.

        Args:
            event: Key event.
        """
        if event.key in ("up", "down"):
            # Only cycle the actions when one of them already has focus.
            # When focus is elsewhere,
            # leave arrow keys alone so that widget can handle them.
            buttons = [button for button in self.query(ActionButton) if button.display]
            if not buttons:
                return
            focused = self.focused
            if focused not in buttons:
                return
            idx = buttons.index(focused)
            if event.key == "down":
                next_idx = (idx + 1) % len(buttons)
            else:
                next_idx = (idx - 1) % len(buttons)
            buttons[next_idx].focus()
            # The overview's own scroll bindings must not also move the view.
            event.stop()
            event.prevent_default()
            self.call_after_refresh(buttons[next_idx].scroll_visible, animate=False)

    def compose(self) -> ComposeResult:
        """Compose the server actions UI (context header + action toolbar + detail workspace)."""
        yield SafeHeader()
        yield WorkspaceControls(self._workspace_context())
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            with _ActionsBody(id="sa-body", classes="workspace-content"):
                heading, identity, connection = self._server_info_sections()
                self._server_info_text = Content("\n\n").join((heading, identity, connection))
                # One row of context: name, state, provider and facts, route
                yield VerticalScroll(
                    Static(heading, id="server_context", classes="screen-title"),
                    id="sa-context",
                )
                # Toolbar: the primary actions, always one row
                yield ActionRow(
                    ActionButton(tr("← Fleet"), "esc", short=tr("← Fleet"), id="btn_back", tooltip=_tip("btn_back")),
                    Static("", classes="sa-toolbar-spacer"),
                    ActionButton(tr("Files"), "b", id="btn_files", tooltip=_tip("btn_files")),
                    ActionButton(tr("Console"), "c", id="btn_console", tooltip=_tip("btn_console")),
                    ActionButton(tr("SSH connect"), "s", id="btn_ssh", role="primary", tooltip=_tip("btn_ssh")),
                    id="action_buttons",
                    prefer_one_line=True,
                )
                # Main detail workspace
                yield Vertical(
                    VerticalScroll(
                        Horizontal(
                            Vertical(
                                Static(identity, id="server_identity"),
                                _card_actions(
                                    ActionButton(tr("Copy instance ID"), "i", short=tr("Copy ID"), id="btn_copy_id", tooltip=_tip("btn_copy_id")),
                                    ActionButton(tr("Copy summary"), "y", short=tr("Summary"), id="btn_copy_summary", tooltip=_tip("btn_copy_summary")),
                                ),
                                *(
                                    (
                                        _card_actions(
                                            ActionButton(
                                                tr("Edit server…"),
                                                "e",
                                                short=tr("Edit"),
                                                id="btn_edit_server_details",
                                                tooltip=_tip("btn_edit_server_details"),
                                            ),
                                        ),
                                    )
                                    if self._instance.get("is_custom") is True
                                    and self._instance.get("is_shared") is not True
                                    else ()
                                ),
                                id="card_identity",
                                classes="sa-section",
                            ),
                            Vertical(
                                Static(connection, id="server_info"),
                                _card_actions(
                                    *(
                                        [] if platform_support.vault_unsupported() else
                                        [ActionButton(tr("Use vault key"), "u", short=tr("Vault key"), id="btn_use_vault_key", tooltip=_tip("btn_use_vault_key"))]
                                    ),
                                    ActionButton(tr("Bitwarden key"), "r", short=tr("BW key"), id="btn_manage_ssh_ref", tooltip=_tip("btn_manage_ssh_ref")),
                                ),
                                _card_actions(
                                    ActionButton(tr("Local key…"), "L", short=trc("short button label", "Local"), id="btn_local_key", tooltip=_tip("btn_local_key")),
                                    ActionButton(tr("Verify SSH"), "v", short=tr("Verify"), id="btn_verify_ssh", tooltip=_tip("btn_verify_ssh")),
                                ),
                                id="card_network",
                                classes="sa-section",
                            ),
                            id="sa-facts",
                        ),
                        Horizontal(
                            _card(
                                "card_live",
                                Static(self._live_stats_idle_text(), id="live_stats"),
                                ActionButton(tr("Start monitoring"), "w", id="btn_live", tooltip=_tip("btn_live")),
                                ActionButton(tr("Refresh"), id="btn_live_refresh", tooltip=_tip("btn_live_refresh")),
                            ),
                            _card(
                                "card_memory",
                                Static(tr("[bold]Memory[/bold]\n\n[dim]Loading cached facts…[/dim]"), id="memory_panel"),
                                ActionButton(tr("Open memory"), "m", short=tr("Memory"), id="btn_memory", tooltip=_tip("btn_memory")),
                                ActionButton(tr("Findings"), "f", id="btn_findings", tooltip=_tip("btn_findings")),
                            ),
                            id="sa-monitoring",
                        ),
                        Vertical(
                            Static(tr("[bold]Diagnostics & security[/bold]"), classes="sa-card-title"),
                            _card_actions(
                                ActionButton(tr("Follow log"), "l", short=tr("Logs"), id="btn_logs", tooltip=_tip("btn_logs")),
                                ActionButton(tr("AI log analysis"), "7", short=tr("AI analysis"), id="btn_ai_analysis", tooltip=_tip("btn_ai_analysis")),
                                ActionButton(tr("Keyword scan"), "5", short=tr("Scan"), id="btn_scan", tooltip=_tip("btn_scan")),
                                ActionButton(tr("Scan DB"), "d", id="btn_db_creds", tooltip=_tip("btn_db_creds")),
                                ActionButton(tr("Ban IP…"), "8", id="btn_ban_ip", role="error", tooltip=_tip("btn_ban_ip")),
                            ),
                            id="sa-diagnostics",
                            classes="sa-section",
                        ),
                        id="sa-overview",
                    ),
                    # Pinned to the pane's bottom; hidden while nothing runs.
                    BusyIndicator(id="sa_busy"),
                    id="sa-detail",
                )
        yield Footer()

    def _build_server_info(self) -> Content:
        """The complete overview, also useful to non-layout consumers."""
        return Content("\n\n").join(self._server_info_sections())

    def _server_info_sections(self, short: bool = False) -> tuple[Content, Content, Content]:
        """Build the header and the two card texts from displayed records.

        With *short*, each card keeps its two most useful facts and no blank
        row after its title, so every card fits a short terminal.

        Resolve connection rules against the real record, but render only the
        displayed row and redacted connection details. Every value comes from
        a provider or the user's server list, so each is shown literally: a
        name like ``web-[b]1`` shows as typed.
        """
        def field(key: str, default: str) -> str:
            return str(self._instance.get(key) or default)

        def line(label: str, value: str | Content) -> Content:
            shown = literal(value) if isinstance(value, str) else value
            return Content.assemble(Content.styled(f"{label}:", "dim"), " ", shown)

        name = display_name(self._instance) or tr("Unnamed")
        public_ip = field("public_ip", tr("N/A"))
        identity: list[Content] = []
        network: list[Content] = []
        state: Content = self._colorize_state(self._instance.get("state", "unknown"))
        provider = field("provider", "AWS" if is_aws_row(self._instance) else tr("Unknown"))
        contract = is_contract_row(self._instance)
        hostname = ""
        if contract:
            provider = descriptor_for(self._instance).title
            hostname = ssh_hints(self._instance).hostname or ""
        facts: list[str] = []
        if self._instance.get("is_shared") is True:
            team = field("team_name", "")
            provider = provider_label(self._instance)
            state = Content.styled(tr("N/A (shared by the team)"), "dim")
            # The provider label ("Team <name>") usually names the team already.
            facts = [team] if team and team not in provider else []
            identity.append(line(tr("Team"), field("team_name", "-")))
            network.extend([
                line(tr("Host"), public_ip),
                line(tr("Port"), field("port", "22")),
                line(tr("Team login"), field("login_user", "-")),
            ])
        elif self._instance.get("is_ovh"):
            provider = "OVH"
            provider_type = self._instance.get("provider_type")
            kind = str(provider_type).upper() if provider_type else tr("UNKNOWN")
            facts = [f"{kind} {field('type', '-')}", field("region", "-")]
            identity.extend([
                line(tr("ID"), field("id", tr("unknown"))),
                line(tr("Type"), f"{kind} — {field('type', '-')}"),
                line(tr("Region"), field("region", "-")),
                line(tr("OS"), field("os", "-")),
                line(tr("RAM"), tr("{size} GB", size=field("ram_gb", "-"))),
            ])
            network.append(line(tr("Public IP"), public_ip))
            reverse_dns = self._display_reverse_dns()
            if reverse_dns:
                network.append(line(tr("Reverse DNS"), reverse_dns))
            network.append(line(tr("Private IP"), field("private_ip", tr("N/A"))))
        elif self._instance.get("is_custom"):
            provider = field("provider", trc("server kind", "custom"))
            state = Content.styled(tr("N/A (custom server)"), "dim")
            facts = [field("group", "-")]
            identity.extend([
                line(tr("ID"), field("id", tr("unknown"))),
                line(tr("Provider"), provider),
                line(tr("Group"), field("group", "-")),
            ])
            network.extend([
                line(tr("Host"), public_ip),
                line(tr("Port"), field("port", "22")),
                line(tr("Username"), field("username", "root")),
            ])
        else:
            facts = [field("type", "-"), field("region", tr("unknown"))]
            project = project_of(self._instance)
            identity.extend([
                line(tr("Instance ID"), field("id", tr("unknown"))),
                *([line(tr("Project"), project)] if project else []),
                line(tr("Type"), field("type", "-")),
                line(tr("Region"), field("region", tr("unknown"))),
            ])
            network.extend([
                line(tr("Public IP"), public_ip),
                line(tr("Private IP"), field("private_ip", tr("N/A"))),
            ])
            if hostname:
                network.append(line(tr("Hostname"), hostname))

        path = Content.styled(tr("Direct connection"), "dim")
        path_is_bastion = False
        target = public_ip
        if not any(self._instance.get(key) for key in ("is_shared", "is_custom", "is_ovh")):
            profile = self.app.connection_service.resolve_profile(connection_instance(self.app, self._instance))
            if profile and profile.bastion_host:
                bastion = str(profile.bastion_host)
                if self.app.demo_mode and self.app.redaction_service:
                    bastion = self.app.redaction_service.redact_host(bastion)
                path = message_content(tr("[dim]via[/dim] {bastion}", bastion="${bastion}"), bastion=bastion)
                path_is_bastion = True
                target = field("private_ip", tr("N/A"))
        if hostname:
            # A server without an address is reached by its host name.
            target = self.app.connection_service.get_target_host(
                self._instance,
                self.app.connection_service.resolve_profile(
                    connection_instance(self.app, self._instance)
                ),
            )
        if short:
            network = [
                Content.assemble(line(tr("Target"), target), Content.styled(" · ", "dim"), path),
                self._credential_source_line(),
            ]
        else:
            network.extend([
                Content(""), path, line(tr("Target"), target),
                self._credential_source_line(),
            ])
        if short:
            identity = identity[:2]

        route = Content.assemble(
            Content.styled(" · ", "dim"), path,
        ) if path_is_bastion else Content("")
        heading = [Content.assemble(
            literal(name, "bold"), "  ", Content.styled("● ", "dim"), state,
            Content.styled(" · ", "dim"), literal(" · ".join([provider, *facts]), "dim"),
            route, self._shared_with_suffix(),
        )]
        if self._instance.get("account_qualified"):
            heading.append(line(tr("Account"), field("account", "-")))
        gap = "\n" if short else "\n\n"
        return (
            Content("\n").join(heading),
            Content.assemble(Content.styled(tr("Identity"), "bold"), gap, Content("\n").join(identity)),
            Content.assemble(Content.styled(tr("Network · SSH"), "bold"), gap, Content("\n").join(network)),
        )

    def _shared_with_suffix(self) -> Content:
        """`` · shared with …`` naming the teams that also share this own server.

        It ends the header, which every terminal size shows, as the server
        list marks the row ``· shared``: sharing with Shift+S then shows on
        the page straight away, short terminals included.
        """
        teams = [
            str(row.get("team_name") or row["team_slug"])
            for row in self._sharing_teams()
        ]
        if not teams:
            return Content("")
        label = scrub_for_display(self.app, trc("between items of a list", ", ").join(teams))
        return Content.assemble(Content.styled(" · ", "dim"), literal(tr("shared with {teams}", teams=label)))

    def _sharing_teams(self) -> list[dict[str, Any]]:
        """The real shared row for each team also sharing this own server."""
        from servonaut.services.shared_servers import is_same_server

        own = connection_instance(self.app, self._instance)
        if own.get("is_shared") is True:
            return []
        teams: dict[str, dict[str, Any]] = {}
        for row in team_rows(self.app):
            slug = row.get("team_slug")
            if isinstance(slug, str) and slug and is_same_server(row, own):
                teams.setdefault(slug, row)
        return list(teams.values())

    def _credential_source_line(self) -> Content:
        """Describe the configured SSH credential without exposing its reference."""
        label = credential_source_label(self._binding_source()) or tr("Automatic resolution")
        if self._binding_source() == _VAULT_SOURCE:
            scope = (
                _team_key_label(self._instance)
                if self._instance.get("is_shared") is True else tr("Your key")
            )
            label += f" · {scrub_for_display(self.app, scope)}"
        for row in self._sharing_teams():
            binding = row.get("credential_binding")
            if isinstance(binding, Mapping) and binding.get("source") == _VAULT_SOURCE:
                scope = scrub_for_display(self.app, _team_key_label(row))
                label = tr("{credential}; {scope} (Servonaut Vault)", credential=label, scope=scope)
        return Content.assemble(Content.styled(tr("SSH credential:"), "dim"), " ", literal(label))

    def _binding_source(self) -> Optional[str]:
        """The credential source this screen bound or looked up, else the row's (team servers)."""
        bound = getattr(self, "_vault_binding_source", None)
        if bound:
            return bound
        binding = self._instance.get("credential_binding")
        source = binding.get("source") if isinstance(binding, dict) else None
        return source if isinstance(source, str) and source else None

    def _vault_runtime_for_lookup(self) -> Any:
        """The vault service, when a personal binding could exist and be read.

        A team's shared server carries its binding on the row. A personal
        binding is read with the unlocked vault identity; without one this
        device has no vault credential to use, so nothing is looked up.
        """
        if isinstance(self._instance.get("credential_binding"), dict):
            return None
        service = getattr(self.app, "vault_command_service", None)
        if service is None or getattr(getattr(service, "store", None), "identity", None) is None:
            return None
        return service

    async def _lookup_vault_binding_source(self) -> Optional[str]:
        """The source of this server's personal binding; None when there is none or it is unreadable."""
        service = self._vault_runtime_for_lookup()
        if service is None:
            return None
        instance = connection_instance(self.app, self._instance)
        try:
            binding = await service.personal_binding(instance)
        except Exception as exc:  # noqa: BLE001 - the panel keeps its default label
            logger.debug("Personal vault binding lookup failed: %s", type(exc).__name__)
            return None
        if not isinstance(binding, Mapping) or not binding:
            return None
        source = binding.get("source")
        # Personal bindings are native vault bindings; older answers may omit the source.
        return source if isinstance(source, str) and source else _VAULT_SOURCE

    async def _refresh_vault_binding(self) -> None:
        """Show the personal binding's source once the vault service has answered."""
        previous = self._vault_binding_source
        source = await self._lookup_vault_binding_source()
        # An answer that started before a bind on this screen must not undo it.
        if self._vault_binding_source != previous or source is None or source == previous:
            return
        self._vault_binding_source = source
        if self.is_mounted:
            self._render_server_info()

    def _colorize_state(self, state: str) -> Content:
        """Instance state, coloured when it is one the pane knows."""
        key = str(state or "").strip().lower()
        state_styles = {
            "running": "$text-success",
            "stopped": "$text-error",
            "off": "$text-error",
            "stopping": "$text-warning",
            "pending": "$text-accent",
            "starting": "$text-accent",
            "initializing": "$text-accent",
            "rebuilding": "$text-accent",
            "migrating": "$text-accent",
            "terminated": "dim",
            "shutting-down": "dim",
            "deleting": "dim",
        }
        if is_contract_row(self._instance):
            # The contract has no "stopping": this server is still on its way down.
            state_styles["shutting-down"] = "$text-warning"
        return literal(str(state), state_styles.get(key, ""))

    async def _fetch_rdns(self) -> None:
        """Fetch the VPS's reverse DNS and show it in the server info pane.

        OVH is asked about the real VPS and address: in demo mode the row
        holds stand-ins OVH has never heard of. Only what is drawn is
        redacted (see ``_display_reverse_dns``). The VPS is looked up in
        the OVH account it belongs to.
        """
        has_real = getattr(self.app, "has_real_record", None)
        if callable(has_real) and has_real(self._instance) is False:
            return  # a stand-in with no real VPS behind it is never sent to OVH
        vps_service = self._ovh_service("vps")
        if vps_service is None:
            return
        real = connection_instance(self.app, self._instance)
        vps_name = real.get('id', '')
        public_ip = real.get('public_ip', '')
        if not vps_name or not public_ip:
            return
        reverse = await vps_service.get_reverse_dns(vps_name, public_ip)
        if reverse:
            self._reverse_dns = reverse
            self._render_server_info()

    def _display_reverse_dns(self) -> str:
        reverse = getattr(self, "_reverse_dns", "")
        if reverse and self.app.demo_mode and self.app.redaction_service:
            return self.app.redaction_service.redact_hostname(reverse)
        return reverse

    def _render_server_info(self) -> None:
        """Redraw the identity pane from the row (and any reverse DNS known).

        Rebuilt from its source rather than edited in place, so a demo-mode
        toggle and a late reverse-DNS answer both land in one consistent text.
        """
        self._server_info_text = Content("\n\n").join(self._server_info_sections())
        heading, identity, connection = self._server_info_sections(self._short_cards)
        self.query_one("#server_context", Static).update(heading)
        self.query_one("#server_identity", Static).update(identity)
        self.query_one("#server_info", Static).update(connection)
        self._sync_vault_button_role()
        self._sync_power_buttons()

    # ------------------------------------------------------------------
    # Detail pane: focus help, cached memory snapshot, live stats
    # ------------------------------------------------------------------

    def _provider_for_memory(self) -> str:
        """Best-effort provider slug for memory lookups.

        Passing an empty string makes ``get_all_modules`` scan every provider
        sub-directory, so the snapshot is found regardless of which slug it was
        stored under (custom / aws / ovh / hetzner).
        """
        return ""

    def _render_memory_panel(self) -> None:
        """Render the cached server-memory snapshot into the detail pane."""
        try:
            panel = self.query_one("#memory_panel", Static)
        except Exception:  # noqa: BLE001
            return

        memory_service = getattr(self.app, "memory_service", None)
        if memory_service is None:
            panel.update(tr("[bold]Memory[/bold]\n\n[dim]Server memory is unavailable.[/dim]"))
            return

        instance_id = str(self._instance.get("id") or "")
        instance_name = self._instance.get("name") or ""
        try:
            if memory_service.is_memory_disabled(instance_id, instance_name):
                panel.update(tr(
                    "[bold]Memory[/bold]\n\n[dim]Memory is disabled for this server.[/dim]\n"
                    "[dim]Press {key} to review its settings.[/dim]",
                    key="m",
                ))
                return
        except Exception:  # noqa: BLE001
            pass

        try:
            modules = memory_service.get_all_modules(instance_id, self._provider_for_memory())
        except Exception as exc:  # noqa: BLE001
            logger.debug("get_all_modules failed for %s: %s", instance_id, exc)
            panel.update(tr(
                "[bold]Memory[/bold]\n\n[$text-warning]Could not load cached facts.[/$text-warning]\n"
                "[dim]Press {key} to open memory and try again.[/dim]",
                key="m",
            ))
            return

        text = render_memory_panel(modules, title=tr("Memory"))
        # Demo mode: the snapshot can embed paths / hostnames / versions from
        # the probed server — scrub before rendering, same posture as the
        # Memory screen and Console.
        if self.app.demo_mode and getattr(self.app, "redaction_service", None):
            text = scrub(text, self.app.redaction_service.scrub_stream)
        if self._short_cards:
            lines = [line for line in text.split("\n") if line.plain.strip()]
            text = Content("\n").join(lines[:3])
        panel.update(text)

    # ------------------------------------------------------------------
    # Live stats (opt-in, SSH-polled)
    # ------------------------------------------------------------------

    def _has_vault_key_bound(self) -> bool:
        """Whether a vault key already covers this server (own binding or a sharing team's)."""
        if self._binding_source() is not None:
            return True
        return any(
            isinstance(row.get("credential_binding"), Mapping)
            and row["credential_binding"].get("source") == _VAULT_SOURCE
            for row in self._sharing_teams()
        )

    def _sync_vault_button_role(self) -> None:
        """Highlight Use vault key only while binding a key is the real next step."""
        try:
            button = self.query_one("#btn_use_vault_key", ActionButton)
        except NoMatches:
            return
        suggested = self._vault_runtime_for_lookup() is not None and not self._has_vault_key_bound()
        button.set_role("primary" if suggested else "default")

    def _power_adapter(self) -> Optional[PowerAdapter]:
        """How this server is powered, or None when it cannot be from here."""
        # The real record: demo mode renames the providers it does not know.
        return power_adapter(self.app, connection_instance(self.app, self._instance))

    def _power_buttons(self, adapter: PowerAdapter) -> list[ActionButton]:
        """One button per action the provider offers."""
        states = adapter.button_states(self._instance.get("state"))
        buttons = []
        for op, key in (("start", "g"), ("stop", "x"), ("reboot", "X")):
            if op not in states:
                continue
            allowed, tip = states[op]
            buttons.append(ActionButton(
                adapter.action_label(op), key,
                id=f"btn_power_{op}",
                role=self._power_role(op, allowed),
                disabled=not allowed,
                tooltip=tip,
            ))
        return buttons

    @staticmethod
    def _power_role(op: str, allowed: bool) -> str:
        if op == "stop":
            return "warning"
        return "primary" if op == "start" and allowed else "default"

    def _sync_power_buttons(self) -> None:
        """Enable Start / Stop / Reboot for the current server state."""
        adapter = self._power_adapter()
        is_terminated = adapter.is_terminated if adapter is not None else is_terminated_state
        terminated = is_terminated(self._instance.get("state"))
        try:
            card = self.query_one("#sa-provider")
            card.display = not terminated
        except NoMatches:
            card = None
        if terminated or adapter is None:
            return
        for op, (allowed, tip) in adapter.button_states(self._instance.get("state")).items():
            selector = f"#btn_power_{op}"
            try:
                button = self.query_one(selector, ActionButton)
            except NoMatches:
                continue
            button.set_role(self._power_role(op, allowed))
            button.tooltip = tip
            if self._busy.holds(selector):
                self._busy.set_held_disabled(selector, not allowed)
                button.disabled = True
            else:
                button.disabled = not allowed

    def _can_override_local_key(self) -> bool:
        """Whether Local key… per-instance overrides can take effect for this server."""
        if self._instance.get("is_shared") is True:
            return False
        real = connection_instance(self.app, self._instance) or self._instance
        return not str(real.get("ssh_key") or "").strip()

    def _sync_local_key_button(self) -> None:
        try:
            self.query_one("#btn_local_key").display = self._can_override_local_key()
        except NoMatches:
            pass

    def _sync_live_button(self) -> None:
        """Show whether live polling is running on its button."""
        try:
            button = self.query_one("#btn_live", ActionButton)
        except NoMatches:
            return
        button.set_text(tr("Stop monitoring") if self._live_on else tr("Start monitoring"))
        self._sync_refresh_button()

    def sync_workspace_controls(self) -> None:
        super().sync_workspace_controls()
        self._sync_compact_buttons()
        self._sync_card_layout()

    def _sync_footer_keys(self) -> None:
        """Show Logs and Ban IP in the footer only on a wide terminal."""
        wide = self.has_class("-wide")
        changed = False
        for key in _WIDE_FOOTER_KEYS:
            bindings = self._bindings.key_to_bindings.get(key, [])
            if any(binding.show != wide for binding in bindings):
                # A new list: the one in the map may be shared with the class.
                self._bindings.key_to_bindings[key] = [replace(b, show=wide) for b in bindings]
                changed = True
        if changed:
            self.refresh_bindings()

    def _sync_card_layout(self) -> None:
        """Stack the cards only when the content is narrow; shorten them on a short terminal.

        Compact buttons follow the terminal width; the card columns follow the
        room the content column has, so 100 columns with the navigation hidden
        keeps two columns.
        """
        try:
            width = self.query_one("#sa-body").size.width
        except NoMatches:
            return
        if width <= 0:
            return
        self.set_class(width < _STACK_CARDS_BELOW, "-stack-cards")
        self._sync_footer_keys()
        short = self.has_class("-short")
        if short != self._short_cards:
            self._short_cards = short
            self._render_server_info()
            self._render_memory_panel()
            self._restore_live_idle()

    def _sync_compact_buttons(self) -> None:
        """One-row borderless buttons whenever the layout is narrow."""
        compact = self.has_class("-narrow") or self.has_class("-content-narrow")
        for button in self.query(ActionButton):
            button.compact = compact
        for row in self.query(ActionRow):
            row.fit()

    def _displayed_identity_lines(self) -> list[str]:
        """The identity card as plain text, exactly as it is displayed."""
        _, identity, _ = self._server_info_sections()
        return identity.plain.splitlines()

    def _copy_to_clipboard(self, text: str, what: str) -> None:
        from servonaut.utils.platform_utils import copy_to_clipboard

        if copy_to_clipboard(text):
            self.app.notify(_COPY_NOTICES[what][0], markup=False)
            return
        # Only the terminal's clipboard sequence ran: nothing confirms it arrived.
        self.app.copy_to_clipboard(text)
        self.app.notify(_COPY_NOTICES[what][1], markup=False)

    def action_copy_instance_id(self) -> None:
        """Copy the instance ID as displayed (so demo mode stays redacted)."""
        for line in self._displayed_identity_lines():
            label, _, value = line.partition(":")
            if label.strip() in (tr("Instance ID"), tr("ID")) and value.strip():
                self._copy_to_clipboard(value.strip(), "instance_id")
                return
        self.app.notify(tr("This server has no instance ID to copy."), severity="warning", markup=False)

    def action_copy_summary(self) -> None:
        """Copy the identity and connection details shown on the cards."""
        self._copy_to_clipboard(self._server_info_text.plain, "summary")

    def _live_stats_idle_text(self) -> str:
        """Text shown in the live-stats pane while polling is off."""
        title = tr("Live via SSH")
        off = trc("setting state", "Off")
        if self._short_cards:
            facts = tr("CPU, memory, disk, uptime")
            return f"[bold]{title}[/bold]  [dim]{off}[/dim]\n[dim]{facts}[/dim]"
        about = tr("CPU, memory, load, disk and uptime appear here.")
        start = tr("Press [b]{key}[/b] to start monitoring over SSH.", key="w")
        return f"[bold]{title}[/bold]  [dim]{off}[/dim]\n\n[dim]{about}\n{start}[/dim]"

    def action_toggle_live(self) -> None:
        """Toggle the live resource-stats poller on/off."""
        if self._live_on:
            self._stop_live_stats()
            return

        if getattr(self.app, "live_stats_service", None) is None:
            self.app.notify(
                tr("SSH monitoring is unavailable."),
                severity="warning",
                markup=False,
            )
            return
        if not self._validate_instance_connection():
            return

        self._live_on = True
        self._sync_live_button()
        try:
            self.query_one("#live_stats", Static).update(tr(
                "[bold]Live via SSH[/bold]\n\n[$text-accent]Connecting…[/$text-accent]\n[dim]Press {key} to cancel.[/dim]",
                key="w",
            ))
        except Exception:  # noqa: BLE001
            pass
        self.run_worker(
            self._live_stats_worker(),
            group="live_stats",
            exclusive=True,
        )

    def action_refresh_live(self) -> None:
        """Take one live sample without starting the poll."""
        if self._live_on or self._sampling:
            return
        if getattr(self.app, "live_stats_service", None) is None:
            self.app.notify(tr("SSH monitoring is unavailable."), severity="warning", markup=False)
            return
        if not self._validate_instance_connection():
            return
        self._cancel_sample_timer()
        self._sampling = True
        self._sync_refresh_button()
        self._set_live_text(Content.assemble(
            Content.styled(tr("Live via SSH"), "bold"), "\n\n", Content.styled(tr("Sampling…"), "$text-accent"),
        ))
        self.run_worker(self._sample_once(), group="live_sample", exclusive=True)

    async def _sample_once(self) -> None:
        """One collect() over SSH; errors show briefly, then the idle text returns."""
        service = self.app.live_stats_service
        try:
            with self._busy.running(tr("Sampling over SSH…")):
                stats = await service.collect(self._instance)
            sampled = tr("sampled {time}", time=datetime.now().strftime("%H:%M:%S"))
            text = format_live_stats(stats, note=sampled)
        except LiveStatsError as exc:
            self._show_sample_error(str(exc))
        except Exception as exc:  # noqa: BLE001 - a sample must never take the app down
            logger.warning("Live stats sample failed: %s", type(exc).__name__, exc_info=True)
            self._show_sample_error(tr("The sample failed. See the log for details."))
        else:
            self._cancel_sample_timer()
            self._set_live_text(text)
        finally:
            self._sampling = False
            if self.is_attached:
                self._sync_refresh_button()

    def _show_sample_error(self, message: str) -> None:
        """Show a failed sample's error literally, then clear it after a moment."""
        self._cancel_sample_timer()
        self._set_live_text(literal(message, "$text-error"))
        self._sample_timer = self.set_timer(_SAMPLE_ERROR_SECONDS, self._restore_live_idle)

    def _cancel_sample_timer(self) -> None:
        """A newer sample owns the pane: the old error's clear-up must not fire."""
        if self._sample_timer is not None:
            self._sample_timer.stop()
            self._sample_timer = None

    def _restore_live_idle(self) -> None:
        self._sample_timer = None
        if not self._live_on and not self._sampling:
            self._set_live_text(self._live_stats_idle_text())

    def _sync_refresh_button(self) -> None:
        """Refresh is off while a sample runs or the poll already keeps the card current."""
        try:
            button = self.query_one("#btn_live_refresh", ActionButton)
        except NoMatches:
            return
        button.disabled = self._sampling or self._live_on
        button.tooltip = _LIVE_ALREADY_UPDATING if self._live_on else _tip("btn_live_refresh")

    def _stop_live_stats(self) -> None:
        """Stop the poller and reset the pane to its idle text."""
        self._live_on = False
        self._sync_live_button()
        self.workers.cancel_group(self, "live_stats")
        try:
            self.query_one("#live_stats", Static).update(self._live_stats_idle_text())
        except Exception:  # noqa: BLE001
            pass

    async def _live_stats_worker(self) -> None:
        """Poll live resource stats over SSH until toggled off or screen left."""
        service = self.app.live_stats_service
        if service is None:
            return
        try:
            async for stats in service.watch(self._instance):
                self._set_live_text(format_live_stats(stats))
        except LiveStatsError as exc:
            self._set_live_text(Content.assemble(
                literal(str(exc), "$text-error"), "\n", Content.styled(tr("Press {key} to retry.", key="w"), "dim"),
            ))
            self._live_on = False
            self._sync_live_button()
        except Exception as exc:  # noqa: BLE001 - a poll must never take the app down
            logger.warning("Live stats poll failed: %s", type(exc).__name__, exc_info=True)
            self._set_live_text(Content.assemble(
                literal(tr("The poll failed. See the log for details."), "$text-error"),
                "\n", Content.styled(tr("Press {key} to retry.", key="w"), "dim"),
            ))
            self._live_on = False
            self._sync_live_button()

    def _set_live_text(self, markup: "str | Content") -> None:
        """Update the live-stats pane defensively (screen may be torn down)."""
        try:
            self.query_one("#live_stats", Static).update(markup)
        except Exception:  # noqa: BLE001
            pass

    def on_screen_resume(self) -> None:
        """Refresh fleet state, buttons, and open findings count on return."""
        self.on_fleet_refreshed()
        self._maybe_sync_transitional_power_state()
        if getattr(self.app, "findings_service", None) is not None:
            self.run_worker(self._load_findings_count(), group="findings_count", exclusive=True)

    def on_fleet_refreshed(self) -> None:
        """Re-bind the displayed row from ``app.instances`` and re-sync controls."""
        cur_real = connection_instance(self.app, self._instance) or self._instance
        cur_id = str(cur_real.get("id") or self._instance.get("id") or "")
        cur_src = row_source(cur_real)
        cur_prov = str(cur_real.get("provider") or self._instance.get("provider") or "").lower()
        cur_acct = str(cur_real.get("account") or "")
        cur_shared = bool(self._instance.get("is_shared"))
        if cur_id:
            for cand in getattr(self.app, "instances", None) or ():
                if not isinstance(cand, dict):
                    continue
                if bool(cand.get("is_shared")) != cur_shared:
                    continue
                cand_real = connection_instance(self.app, cand) or cand
                if row_source(cand_real) != cur_src:
                    continue
                if str(cand_real.get("id") or "") != cur_id:
                    continue
                if cur_prov and str(cand_real.get("provider") or "").lower() != cur_prov:
                    continue
                if cur_acct and cand_real.get("account") and str(cand_real.get("account")) != cur_acct:
                    continue
                self._instance = cand
                break
        if self.is_mounted:
            self._sync_local_key_button()
            self._render_server_info()

    def on_screen_suspend(self) -> None:
        """Stop live polling when navigating away (no background SSH traffic)."""
        if self._live_on:
            self._stop_live_stats()

    def on_unmount(self) -> None:
        """Ensure the poller is cancelled on teardown."""
        self._live_on = False
        try:
            self.workers.cancel_group(self, "live_stats")
        except Exception:  # noqa: BLE001
            pass

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Handle button press events.

        Args:
            event: Button pressed event.
        """
        button_id = event.button.id

        if button_id == "btn_files":
            self.action_action_1()
        elif button_id == "btn_console":
            self.action_action_2()
        elif button_id == "btn_ssh":
            self.action_action_3()
        elif button_id == "btn_scan":
            self.action_action_5()
        elif button_id == "btn_logs":
            self.action_action_6()
        elif button_id == "btn_ai_analysis":
            self.action_action_7()
        elif button_id == "btn_ban_ip":
            self.action_action_8()
        elif button_id == "btn_memory":
            self.action_open_memory()
        elif button_id == "btn_db_creds":
            self.action_scan_db_creds()
        elif button_id == "btn_findings":
            self.action_open_findings()
        elif (button_id or "").startswith("btn_ovh_") and self._refuse_if_unresolved():
            return
        elif button_id == "btn_ovh_reinstall":
            from servonaut.screens.ovh_reinstall import OVHReinstallScreen
            self.app.push_screen(OVHReinstallScreen(self._instance))
        elif button_id == "btn_ovh_resize":
            from servonaut.screens.ovh_resize import OVHResizeScreen
            self.app.push_screen(OVHResizeScreen(self._instance))
        elif button_id == "btn_ovh_snapshots":
            from servonaut.screens.ovh_snapshots import OVHSnapshotsScreen
            self.app.push_screen(OVHSnapshotsScreen(self._instance))
        elif button_id == "btn_hetzner_snapshot_create":
            self._open_hetzner_snapshot()
        elif button_id == "btn_ovh_firewall":
            from servonaut.screens.ovh_firewall import OVHFirewallScreen
            self.app.push_screen(OVHFirewallScreen(self._instance))
        elif button_id == "btn_power_start":
            self._trigger_power_action("start")
        elif button_id == "btn_power_stop":
            self._trigger_power_action("stop")
        elif button_id == "btn_power_reboot":
            self._trigger_power_action("reboot")
        elif button_id == "btn_manage_ssh_ref":
            self.action_manage_ssh_ref()
        elif button_id == "btn_local_key":
            self.action_local_key()
        elif button_id == "btn_edit_server_details":
            self.action_edit_custom_server()
        elif button_id == "btn_use_vault_key":
            self.action_use_vault_key()
        elif button_id == "btn_verify_ssh":
            self.action_verify_ssh()
        elif button_id == "btn_live":
            self.action_toggle_live()
        elif button_id == "btn_live_refresh":
            self.action_refresh_live()
        elif button_id == "btn_copy_id":
            self.action_copy_instance_id()
        elif button_id == "btn_copy_summary":
            self.action_copy_summary()
        elif button_id == "btn_share_team":
            self.action_share_with_team()
        elif button_id == "btn_back":
            self.action_back()

    def _open_hetzner_snapshot(self) -> None:
        if self._instance.get("is_hetzner") is not True or self._instance.get("is_shared") is True:
            return
        if self._refuse_if_unresolved():
            return
        real = connection_instance(self.app, self._instance)
        account = str(real.get("account") or "")

        def resolve_project():
            if account and registry_for(self.app, "hetzner") is None:
                return None
            return row_service(self.app, real)

        try:
            server_id = int(real.get("id") or "")
            service = resolve_project()
        except (UnknownAccountError, ValueError):
            service = None
        if service is None or server_id < 1:
            self.notify(tr("The snapshot source project or server is unavailable."), severity="error")
            return

        from servonaut.screens.hetzner_image_dialogs import HetznerSnapshotCreateModal

        self.app.push_screen(HetznerSnapshotCreateModal(
            account, server_id, str(real.get("name") or ""), service,
            lambda: self.is_attached and resolve_project() is service,
        ))

    def _refuse_if_unresolved(self) -> bool:
        """True (and the user is told) when demo mode cannot name the real server."""
        try:
            app = self.app
        except Exception:  # noqa: BLE001 — not attached to an app: nothing to resolve
            return False
        return refuse_unresolved(app, self._instance)

    def _validate_instance_connection(self) -> bool:
        """Validate instance has required data for connection.

        Returns:
            True if instance can be connected to, False otherwise.
        """
        if self._refuse_if_unresolved():
            return False
        import logging
        logger = logging.getLogger(__name__)

        # Only EC2 instances have a running state to check: custom servers,
        # OVH and Hetzner instances and team shared servers connect as they are.
        if is_aws_row(self._instance):
            state = self._instance.get('state', 'unknown')
            if state != 'running':
                self.app.notify(
                    tr("Instance is {state}. Only running instances can be connected to.", state=state),
                    severity="warning", markup=False,
                )
                logger.warning("Attempted connection to non-running instance: %s", state)
                return False

        # Check if we have a target IP
        public_ip = self._instance.get('public_ip')
        private_ip = self._instance.get('private_ip')
        if not public_ip and not private_ip and not ssh_hints(
            connection_instance(self.app, self._instance)
        ).hostname:
            self.app.notify(
                tr("Instance has no IP address available."),
                severity="error"
            )
            logger.error("Instance missing both public and private IP")
            return False

        return True

    def action_action_1(self) -> None:
        """Open Files for this server."""
        if not self._validate_instance_connection():
            return
        from servonaut.screens.server_tools import open_files
        open_files(self.app, self._instance)

    def action_action_2(self) -> None:
        """Open Console (Run tab) for this server."""
        if not self._validate_instance_connection():
            return
        from servonaut.screens.server_tools import open_console
        open_console(self.app, self._instance)

    def action_action_3(self) -> None:
        """SSH Connect — walk SshRefResolver chain then launch in external terminal.

        Dispatches to a worker so a double-click or rapid key press cannot
        double-launch: a press while the connection is still being prepared
        is refused rather than restarting it.  The 'ssh_connect' group is
        distinct from 'ssh_verify' so the two flows don't cancel each other.
        """
        if self._busy.holds("#btn_ssh"):
            self.app.notify(
                tr("Still preparing the SSH connection: wait for it to finish."),
                severity="warning",
                markup=False,
            )
            return
        if not self._validate_instance_connection():
            return

        self.run_worker(
            self._ssh_connect_flow(),
            group="ssh_connect",
            exclusive=True,
        )

    async def _ssh_connect_flow(self) -> None:
        """Async SSH connect: resolve credentials via three-tier chain, launch.

        Resolution order (mirrors the CLI ``servonaut ssh <id>`` surface):
          1. Personal Bitwarden ref  (requires Servonaut account)
          2. Team Bitwarden ref      (requires Servonaut Teams plan)
          3. Local ~/.ssh discovery  (existing TUI behaviour)
          4. None → notify user, stop

        BW tiers (source == 'personal' | 'team')
        ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
        ``launch_ssh_in_terminal`` spawns a detached external window — the
        ephemeral key context manager would exit before SSH finishes reading
        the key.  We therefore use ``persistent_bw_ssh_key()`` (Option A):
        the file is written to ``~/.servonaut/tmp/bw-<random>.key`` with 0600
        perms and an ``atexit`` cleanup so normal TUI exit removes it.
        ``cleanup_stale_bw_keys()`` is called by ``ServonautApp`` on startup to
        catch crash-left files older than 24 h.
        """
        # Resolving can unlock a vault key or ask Bitwarden: seconds, not instant.
        with self._busy.running(tr("Preparing the SSH connection…"), hold=("#btn_ssh",)) as job:
            await self._resolve_and_launch_ssh(job)

    async def _ssh_ref_resolver(self) -> Any:
        """The SSH credential resolver Connect and Verify share (mirrors ``servonaut ssh``)."""
        from servonaut.services.ssh_ref_resolver import SshRefResolver

        teams_supplier = None
        team_service = getattr(self.app, "team_service", None)
        if team_service is not None:
            teams: list = []
            try:
                teams = await team_service.list_teams()
            except Exception as exc:  # noqa: BLE001
                logger.warning("Could not load teams list for SSH connect: %s", exc)

            def _teams_supplier_fn() -> list:
                return teams

            teams_supplier = _teams_supplier_fn

        # Null stubs stand in for services that are unavailable.
        bw_ssh_config_service = getattr(self.app, "bw_ssh_config_service", None)
        if bw_ssh_config_service is None:
            bw_ssh_config_service = _NullBwService()
        if team_service is None:
            team_service = _NullTeamService()

        return SshRefResolver(
            bw_ssh_config_service=bw_ssh_config_service,
            team_service=team_service,
            ssh_service=self.app.ssh_service,
            teams_supplier=teams_supplier,
            vault_runtime=getattr(self.app, "vault_command_service", None),
        )

    async def _bastion_hop(self, instance: Dict[str, Any]) -> tuple[bool, Any]:
        """``(ok, hop)``: the vault lease of the bastion *instance*'s rule routes it through.

        *hop* is None when the bastion has no vault key here (the hop uses
        the user's own SSH setup, after a hint when a team's key for it needs
        this computer's vault); *ok* is False, after saying why, when the
        bastion's vault key must not be used.
        """
        from servonaut.services.ssh_credentials import VaultCredentialError, bastion_hop_hint, bastion_lease

        connection_service = self.app.connection_service
        vault_runtime = getattr(self.app, "vault_command_service", None)
        rows = fleet_rows(self.app)
        try:
            profile = connection_service.resolve_profile(instance)
            hop = await bastion_lease(
                profile, rows, vault_runtime=vault_runtime, connection_service=connection_service,
                cache=getattr(self.app, "vault_lease_cache", None),
            )
        except VaultCredentialError as exc:
            self.app.notify(scrub_for_display(self.app, str(exc)), severity="error", markup=False)
            return False, None
        if hop is None:
            hint = bastion_hop_hint(profile, rows, vault_runtime)
            if hint is not None:
                self.app.notify(scrub_for_display(self.app, hint), severity="warning", markup=False)
        return True, hop

    def _native_ssh_command(
        self,
        instance: Dict[str, Any],
        resolved: Any,
        *,
        remote_command: Optional[str] = None,
        options: tuple[str, ...] = (),
        hop: Any = None,
    ) -> Optional[list[str]]:
        """The ssh argv for a Vault or certificate credential, or None after saying why.

        It connects exactly where the pinned known_hosts entry points, through
        the resolved private agent. *options* are extra ``KEY=VALUE`` entries;
        *hop* is the bastion's own vault lease (:meth:`_bastion_hop`).
        """
        if (
            not resolved.identity_agent
            or not getattr(resolved, "identity_file", None)
            or not resolved.known_hosts_path
        ):
            self.app.notify(
                tr("The configured Vault SSH credential is incomplete."),
                severity="error",
                markup=False,
            )
            return None
        profile = self.app.connection_service.resolve_profile(instance)
        host = self.app.connection_service.get_target_host(instance, profile)
        host = host or instance.get("public_ip") or instance.get("private_ip") or instance.get("host") or instance.get("hostname")
        # Connect exactly where the pinned known_hosts entry points.
        host = getattr(resolved.lease, "target_host", None) or host
        if not host:
            self.app.notify(tr("No IP address available for this instance."), severity="error")
            return None
        try:
            proxy_args = self.app.connection_service.get_proxy_args(profile, hop=hop) if profile else []
            username = (
                resolved.login_user
                or (profile.username if profile else None)
                or instance.get("username")
                or self.app.config_manager.get().default_username
                or "ubuntu"
            )
            return self.app.ssh_service.build_ssh_command(
                host=host,
                username=username,
                remote_command=remote_command,
                proxy_args=proxy_args,
                port=getattr(resolved.lease, "target_port", None) or instance.get("port"),
                extra_options=[*self.app.connection_service.get_extra_options(instance, profile), *options],
                identity_agent=resolved.identity_agent,
                identity_file=getattr(resolved, "identity_file", None),
                certificate_file=resolved.certificate_path,
                known_hosts_file=resolved.known_hosts_path,
            )
        except SSHRefusal as exc:
            # A connection Servonaut will not start: say why, as it is.
            logger.warning("SSH launch refused: %s", exc)
            self.app.notify(str(exc), severity="error", markup=False)
            return None

    async def _resolve_and_launch_ssh(self, job: BusyJob) -> None:
        """The connect flow of :meth:`_ssh_connect_flow`; *job* is its busy line."""
        from servonaut.services.bw_resolver import (
            BwResolver,
            BwCliMissingError,
            BwSessionMissingError,
            BwItemNotFoundError,
            BwItemShapeError,
        )
        from servonaut.services.ssh_ref_resolver import resolve_target, team_key_hint
        from servonaut.utils.ephemeral_key import persistent_bw_ssh_key

        # Demo mode redacts the row we display; connect to the real record.
        instance = connection_instance(self.app, self._instance)
        name = instance.get("name") or instance.get("id", trc("unnamed server", "instance"))

        resolver = await self._ssh_ref_resolver()
        own_row = instance.get("is_shared") is not True
        own = instance

        try:
            # Without a key of the user's own, a team's key for the same
            # server is used (the connection then targets the team's row).
            instance, resolved = await resolve_target(resolver, instance, team_rows(self.app))
        except Exception as exc:  # Configured native credentials fail closed.
            logger.warning("Native Vault SSH resolution failed: %s", type(exc).__name__)
            from servonaut.services.ssh_ref_resolver import native_failure_message

            self.app.notify(
                scrub_for_display(self.app, native_failure_message(exc, own, team_rows(self.app))),
                severity="error",
                markup=False,
            )
            return

        if own_row:
            from servonaut.services.ssh_credentials import lost_team_key_hint

            lost = lost_team_key_hint(own, getattr(self.app, "vault_command_service", None))
            if lost:
                self._vault_binding_source = None
                if self.is_mounted:
                    self._render_server_info()
                note = tr("Connecting without it.")
                text = f"{lost} {note}" if resolved is not None else lost
                self.app.notify(scrub_for_display(self.app, text), severity="warning", markup=False)

        if resolved is None:
            hint = team_key_hint(
                instance, team_rows(self.app), getattr(self.app, "vault_command_service", None),
                surface="tui",
            )
            self.app.notify(
                hint or tr(
                    "No SSH key configured for this instance. Press {key} to bind a Vault key or open Local SSH keys.",
                    key="u",
                ),
                severity="warning",
                markup=False,
            )
            if (
                not hint
                and getattr(self, "is_attached", False)
                and not getattr(self.app, "demo_mode", False)
            ):
                if getattr(self.app, "vault_available", False):
                    self.action_use_vault_key()
                else:
                    from servonaut.screens.key_management import KeyManagementScreen

                    self.app.push_screen(KeyManagementScreen())
            return

        # ------------------------------------------------------------------
        # Build the SSH command depending on the resolution source
        # ------------------------------------------------------------------
        source = resolved.source
        # Only the paths that go through a connection rule's bastion lease
        # the bastion's vault key (Bitwarden, OVH, custom and Hetzner servers
        # connect directly).
        hop = None
        uses_rule_route = source in ("ca", "vault") or (
            source == "local"
            and not (
                instance.get("is_ovh") or instance.get("is_custom")
                or instance.get("is_hetzner") or instance.get("is_hetzner_robot")
            )
        )
        if uses_rule_route:
            ok, hop = await self._bastion_hop(instance)
            if not ok:
                return
        via_team = None
        if own_row and instance.get("is_shared") is True:
            via_team = instance.get("team_name") or instance.get("team_slug") or ""

        if source in ("ca", "vault"):
            ssh_cmd = self._native_ssh_command(instance, resolved, hop=hop)
            if ssh_cmd is None:
                return
            if self.app.terminal_service.launch_ssh_in_terminal(ssh_cmd):
                # The terminal is detached. The runtime owns this lease and
                # keeps its private agent alive until process shutdown/TTL.
                connected = (
                    tr("Connected (resolution tier: {tier}): {server}", tier=source, server=name)
                    if via_team is None
                    else tr(
                        "Connected with team {team}'s key (resolution tier: {tier}): {server}",
                        team=via_team, tier=source, server=name,
                    )
                )
                self.app.notify(connected, markup=False)
            else:
                terminal_error = getattr(self.app.terminal_service, "last_error", None)
                self.app.notify(
                    terminal_error
                    if isinstance(terminal_error, str) and terminal_error
                    else tr("Could not launch the terminal."),
                    severity="error",
                    markup=False,
                )
            return

        if source in ("personal", "team"):
            # BW path — resolve key body via bw CLI, write persistent tmpfile
            if not resolved.item_id:
                self.app.notify(
                    tr(
                        "Bitwarden key reference is missing its item ID — press {key} (Bitwarden key) "
                        "to select the key again, or open Secrets → Bitwarden SSH vault.",
                        key="r",
                    ),
                    severity="error",
                    markup=False,
                )
                return

            self._busy.say(job, tr("Reading the SSH key from Bitwarden…"))
            key_path = await resolve_bw_ssh_key_path(self.app, resolved.item_id)
            if key_path is None:
                return
            logger.debug(
                "Persistent BW SSH key written to %s for instance %s",
                key_path,
                instance.get("id"),
            )

            host = (
                instance.get("public_ip")
                or instance.get("private_ip")
                or instance.get("host")
                or ssh_hints(instance).hostname
                or instance.get("id", "")
            )
            username = (
                instance.get("username")
                or self.app.config_manager.get().default_username
                or "ubuntu"
            )
            port = instance.get("port")

            try:
                ssh_cmd = self.app.ssh_service.build_ssh_command(
                    host=host,
                    username=username,
                    key_path=key_path,
                    port=port,
                    # Pin a cloud instance by its alias, as every other path does.
                    extra_options=host_key_alias_options(
                        instance, self.app.connection_service.host_key_policy(),
                    ),
                )
            except SSHRefusal as exc:
                self.app.notify(str(exc), severity="error", markup=False)
                return

            tier_label = "personal" if source == "personal" else "team"
            if self.app.terminal_service.launch_ssh_in_terminal(ssh_cmd):
                self.app.notify(
                    tr("Connected via BW (resolution tier: {tier}): {server}", tier=tier_label, server=name),
                    markup=False,
                )
                logger.info(
                    "SSH connect (BW %s): host=%s, user=%s, item=%s",
                    tier_label, host, username, resolved.item_id,
                )
            else:
                terminal_error = getattr(self.app.terminal_service, "last_error", None)
                self.app.notify(
                    terminal_error
                    if isinstance(terminal_error, str) and terminal_error
                    else tr(
                        "Could not detect terminal emulator. Set '{setting}' in settings.",
                        setting="terminal_emulator",
                    ),
                    severity="error",
                    markup=False,
                )

        else:
            # source == "local" — existing per-provider logic
            try:
                if instance.get("is_ovh"):
                    options = self.app.connection_service.resolve_ovh_connection(
                        instance, resolved.local_key_path,
                    )
                    host = options["host"]
                    username = options["username"]
                    key_path = options["key_path"]
                    ssh_cmd = self.app.ssh_service.build_ssh_command(**options)

                elif instance.get("is_custom"):
                    host = instance.get("public_ip") or instance.get("private_ip")
                    username = instance.get("username") or "root"
                    port = instance.get("port", 22)
                    key_path = resolved.local_key_path or instance.get("ssh_key") or None
                    proxy_args = []
                    extra_options = self.app.connection_service.get_extra_options(instance, None)
                    ssh_cmd = self.app.ssh_service.build_ssh_command(
                        host=host, username=username, key_path=key_path,
                        proxy_args=proxy_args, port=port, extra_options=extra_options,
                    )
                    logger.info(
                        "SSH connect (custom): host=%s, user=%s, port=%s", host, username, port,
                    )

                elif instance.get("is_shared") is True:
                    # A team's shared server with no team key here: the
                    # team's login and port, a key from ~/.ssh.
                    profile = self.app.connection_service.resolve_profile(instance)
                    host = self.app.connection_service.get_target_host(instance, profile)
                    username = (
                        (profile.username if profile else None)
                        or instance.get("username")
                        or self.app.config_manager.get().default_username
                    )
                    key_path = resolved.local_key_path
                    proxy_args = (
                        self.app.connection_service.get_proxy_args(profile, hop=hop) if profile else []
                    )
                    extra_options = self.app.connection_service.get_extra_options(instance, profile)
                    ssh_cmd = self.app.ssh_service.build_ssh_command(
                        host=host, username=username, key_path=key_path,
                        proxy_args=proxy_args, port=instance.get("port"),
                        extra_options=extra_options,
                    )
                    logger.info(
                        "SSH connect (team shared): host=%s, user=%s", host, username,
                    )

                elif instance.get("is_hetzner"):
                    host = instance.get("public_ip") or instance.get("private_ip")
                    username = instance.get("username") or "root"
                    config = self.app.config_manager.get()
                    key_path = (
                        resolved.local_key_path
                        or instance.get("ssh_key")
                        or config.default_key
                        or None
                    )
                    proxy_args = []
                    extra_options = self.app.connection_service.get_extra_options(instance, None)
                    ssh_cmd = self.app.ssh_service.build_ssh_command(
                        host=host, username=username, key_path=key_path,
                        proxy_args=proxy_args, port=None, extra_options=extra_options,
                    )
                    logger.info(
                        "SSH connect (hetzner): host=%s, user=%s, key=%s",
                        host, username, key_path,
                    )

                else:
                    # AWS / generic — resolve bastion profile
                    profile = self.app.connection_service.resolve_profile(instance)
                    host = self.app.connection_service.get_target_host(instance, profile)

                    if not host:
                        self.app.notify(
                            tr("No IP address available for this instance."), severity="error",
                        )
                        return

                    proxy_args = []
                    if profile:
                        proxy_args = self.app.connection_service.get_proxy_args(profile, hop=hop)

                    username = (
                        hinted_login(instance, profile)
                        or (instance.get("username") if instance.get("is_hetzner_robot") else None)
                        or self.app.config_manager.get().default_username
                    )
                    key_path = resolved.local_key_path

                    extra_options = self.app.connection_service.get_extra_options(instance, profile)
                    ssh_cmd = self.app.ssh_service.build_ssh_command(
                        host=host, username=username, key_path=key_path,
                        proxy_args=proxy_args, port=ssh_hints(instance).port,
                        extra_options=extra_options,
                    )
                    via = profile.bastion_host if profile and profile.bastion_host else ""
                    logger.info(
                        "SSH connect: host=%s, user=%s, key=%s, proxy=%s, profile=%s",
                        host, username, key_path,
                        "yes" if proxy_args else "no",
                        profile.name if profile else "direct",
                    )

                if self.app.terminal_service.launch_ssh_in_terminal(ssh_cmd):
                    self.app.notify(
                        tr("Local SSH fallback selected (resolution tier: local): {server}", server=name),
                        severity="warning",
                        markup=False,
                    )
                    if not is_aws_row(instance):
                        self.app.notify(
                            tr("Connected via local {path}: {server}", path="~/.ssh", server=name),
                            markup=False,
                        )
                    else:
                        via_str = via if not instance.get("is_ovh") and not instance.get("is_custom") and not instance.get("is_hetzner") else ""  # noqa: E501
                        connected = (
                            tr(
                                "Connected via local {path}: {server} via {bastion}",
                                path="~/.ssh", server=name, bastion=via_str,
                            )
                            if via_str
                            else tr("Connected via local {path}: {server}", path="~/.ssh", server=name)
                        )
                        self.app.notify(connected, markup=False)
                else:
                    terminal_error = getattr(self.app.terminal_service, "last_error", None)
                    self.app.notify(
                        terminal_error
                        if isinstance(terminal_error, str) and terminal_error
                        else tr(
                            "Could not detect terminal emulator. Set '{setting}' in settings.",
                            setting="terminal_emulator",
                        ),
                        severity="error",
                        markup=False,
                    )

            except SSHRefusal as exc:
                # A connection Servonaut will not start: the message says what to fix.
                logger.warning("SSH launch refused: %s", exc)
                self.app.notify(str(exc), severity="error", markup=False)
            except Exception as exc:
                logger.error("Error launching SSH terminal: %s", exc, exc_info=True)
                self.app.notify(
                    tr("Error launching SSH: {error}", error=exc),
                    markup=False,
                    severity="error",
                )

    def action_action_4(self) -> None:
        """Open Files (same as action 1; the old SCP key)."""
        if not self._validate_instance_connection():
            return
        from servonaut.screens.server_tools import open_files
        open_files(self.app, self._instance)

    def action_action_5(self) -> None:
        """View Scan Results."""
        if self._refuse_if_unresolved():
            return
        from servonaut.screens.scan_results import ScanResultsScreen
        self.app.push_screen(ScanResultsScreen(self._instance))

    def action_action_6(self) -> None:
        """Follow a log: open Console with the log picker."""
        if not self._validate_instance_connection():
            return
        from servonaut.screens.server_tools import open_console
        open_console(self.app, self._instance, pick_log=True)

    def action_action_7(self) -> None:
        """AI Analysis — open AI log analysis screen."""
        if self._refuse_if_unresolved():
            return
        from servonaut.screens.ai_analysis import AIAnalysisScreen
        self.app.push_screen(AIAnalysisScreen(text="", instance=self._instance))

    def action_action_8(self) -> None:
        """Ban IP — open IP ban manager without pre-filling this server's own public IP."""
        if self._refuse_if_unresolved():
            return
        from servonaut.screens.ip_ban import IPBanScreen
        from servonaut.services.ip_ban_service import aws_bans_protect

        if not aws_bans_protect(self._instance):
            self.app.notify(
                tr(
                    "AWS bans protect listed AWS servers only. "
                    "Block the address on {name} itself.",
                    name=display_text(self.app, str(self._instance.get("name") or "")),
                ),
                severity="warning", markup=False,
            )
        self.app.push_screen(IPBanScreen())

    def action_local_key(self) -> None:
        """Open Local SSH keys pre-filled for overriding this server's local key."""
        if not self._can_override_local_key():
            return
        if self._refuse_if_unresolved():
            return
        from servonaut.screens.key_management import KeyManagementScreen

        real = connection_instance(self.app, self._instance)
        real_id = None if self.app.demo_mode else (str(real.get("id") or "") or None)
        self.app.push_screen(
            KeyManagementScreen(target_instance_id=real_id),
            lambda _res=None: self._render_server_info() if self.is_mounted else None,
        )

    def action_edit_custom_server(self) -> None:
        """Open Custom servers directly on the edit form for this custom server."""
        if self._instance.get("is_custom") is not True or self._instance.get("is_shared") is True:
            return
        if self._refuse_if_unresolved():
            return
        from servonaut.screens.custom_servers import CustomServersScreen

        real_name = str(connection_instance(self.app, self._instance).get("name") or "")
        self.app.push_screen(
            CustomServersScreen(edit_server_name=real_name or None),
            lambda saved_name=None: self._on_custom_server_edited(saved_name, real_name),
        )

    def _on_custom_server_edited(self, saved_name: Optional[str], previous_name: str) -> None:
        """Refresh displayed identity/connection details or leave if the server was removed."""
        if not self.is_mounted:
            return
        candidates = [c for c in (saved_name, previous_name) if isinstance(c, str) and c]
        real_rows = real_fleet_rows(self.app)
        matching_real = next(
            (
                row
                for row in real_rows
                if row.get("is_custom") is True and str(row.get("name") or "") in candidates
            ),
            None,
        )
        if matching_real is None:
            self.app.pop_screen()
            return
        target_id = str(matching_real.get("id") or "")
        shown_rows = list(getattr(self.app, "instances", []) or [])
        updated_display = next(
            (
                row
                for row in shown_rows
                if connection_instance(self.app, row).get("is_custom") is True
                and (
                    str(connection_instance(self.app, row).get("id") or "") == target_id
                    or str(connection_instance(self.app, row).get("name") or "") in candidates
                )
            ),
            None,
        )
        if updated_display is None and not (self.app.demo_mode and self.app.redaction_service):
            updated_display = matching_real
        if updated_display is not None:
            self._instance = updated_display
        self._sync_local_key_button()
        self._render_server_info()
        self._render_memory_panel()
        for controls in self.query(WorkspaceControls):
            controls.set_context(self._workspace_context())

    def _trigger_power_action(self, op: str) -> None:
        """Start, gracefully stop, or reboot the server."""
        if self._refuse_if_unresolved():
            return
        if self._instance.get("is_shared") is True:
            return
        if self._refuse_without_power_actions(op):
            return
        self.run_worker(
            self._run_power_action(op),
            group="sa_power_lifecycle",
            exclusive=True,
        )

    def _refuse_without_power_actions(self, op: str) -> bool:
        """True (and the user is told) when *op* cannot be run from here."""
        adapter = self._power_adapter()
        if adapter is not None and op in adapter.actions:
            return False
        self.app.notify(
            tr("Power actions are not available for this server."),
            severity="warning",
            markup=False,
        )
        return True

    def _power_poll_bounds(self) -> tuple[float, float]:
        """Return clamped ``(interval_seconds, timeout_seconds)`` from app configuration."""
        cfg_mgr = getattr(self.app, "config_manager", None)
        cfg = None
        if cfg_mgr is not None and callable(getattr(cfg_mgr, "get", None)):
            try:
                cfg = cfg_mgr.get()
            except Exception:  # noqa: BLE001
                cfg = None
        raw_interval = _usable_seconds(
            getattr(cfg, "power_poll_interval_seconds", None),
            DEFAULT_POWER_POLL_INTERVAL_SECONDS,
        )
        raw_timeout = _usable_seconds(
            getattr(cfg, "power_poll_timeout_seconds", None),
            DEFAULT_POWER_POLL_TIMEOUT_SECONDS,
        )
        interval = min(
            max(raw_interval, MIN_POWER_POLL_INTERVAL_SECONDS),
            MAX_POWER_POLL_INTERVAL_SECONDS,
        )
        timeout = min(
            max(raw_timeout, MIN_POWER_POLL_TIMEOUT_SECONDS),
            MAX_POWER_POLL_TIMEOUT_SECONDS,
        )
        return interval, timeout

    def _holding_power_buttons(self) -> bool:
        return any(
            self._busy.holds(f"#btn_power_{op}") for op in ("start", "stop", "reboot")
        )

    def _maybe_sync_transitional_power_state(self) -> None:
        """Read the state once when a card opens or resumes without a settled one."""
        if self.is_being_dismantled() or self._instance.get("is_shared") is True:
            return
        adapter = self._power_adapter()
        if adapter is None or not adapter.reads_state:
            return
        state = str(self._instance.get("state") or "").strip().lower()
        if not adapter.reads_on_open(state):
            return
        if self._holding_power_buttons():
            return
        if any(
            w.group == "sa_power_sync" and w.state in (WorkerState.PENDING, WorkerState.RUNNING)
            for w in self.workers
        ):
            return
        # A moving state is read again on every return; an unreported one only
        # when the card opens, which both mounting and resuming announce.
        if state not in adapter.moving_states:
            if self._unreported_state_read:
                return
            self._unreported_state_read = True
        self.run_worker(
            self._sync_transitional_power_state_once(),
            group="sa_power_sync",
            exclusive=True,
        )

    async def _sync_transitional_power_state_once(self) -> None:
        """Read current provider state once without busy-holds or toasts."""
        real = connection_instance(self.app, self._instance)
        adapter = self._power_adapter()
        if adapter is None or not real.get("id"):
            return
        try:
            svc = row_service(self.app, real)
        except Exception:  # noqa: BLE001
            return
        if svc is None or not adapter.can_read(svc):
            return
        try:
            val = await adapter.read_state(svc, real)
        except Exception as exc:  # noqa: BLE001
            logger.debug("Background transitional power sync failed: %s", type(exc).__name__)
            return
        normalized = adapter.normalize(val)
        if normalized is None or self.is_being_dismantled() or not self.is_mounted:
            return
        if self._holding_power_buttons():
            return
        if self._instance.get("state") == normalized and real.get("state") == normalized:
            return
        self._instance["state"] = normalized
        real["state"] = normalized
        self._render_server_info()
        self._sync_power_buttons()

    async def _read_or_poll_power_state(
        self,
        adapter: PowerAdapter,
        svc: Any,
        *,
        op: str,
        shown_name: str,
        real: Dict[str, Any],
    ) -> Optional[str]:
        """Read current provider state and poll until settled or timeout expires."""
        if not adapter.can_read(svc):
            return None

        async def _safe_read() -> Optional[str]:
            try:
                val = await adapter.read_state(svc, real)
            except Exception as exc:  # noqa: BLE001 - action already accepted
                logger.warning(
                    "Failed to read power state after %s for %s: %s",
                    op,
                    log_safe(self.app, shown_name),
                    log_safe(self.app, exc),
                )
                return None
            return adapter.normalize(val)

        def _apply_state(state: str) -> None:
            if state == self._instance.get("state") and real.get("state") == state:
                return
            self._instance["state"] = state
            real["state"] = state
            if self.is_mounted:
                self._render_server_info()
                self._sync_power_buttons()

        interval, timeout = self._power_poll_bounds()
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        state = await _safe_read()
        if state is not None:
            _apply_state(state)

        while state is None or adapter.keep_polling(op, state):
            remaining = deadline - loop.time()
            if remaining <= 0:
                break
            await asyncio.sleep(min(interval, remaining))
            next_state = await _safe_read()
            if next_state is None:
                continue
            state = next_state
            _apply_state(state)
        return state

    async def _run_power_action(self, op: str) -> None:
        if self._refuse_without_power_actions(op):
            return
        adapter = self._power_adapter()
        shown_name = display_name(self._instance) or str(self._instance.get("id") or trc("unnamed server", "server"))

        real = connection_instance(self.app, self._instance)
        try:
            svc = row_service(self.app, real)
        except UnknownAccountError as exc:
            self.app.notify(scrub_for_display(self.app, str(exc)), severity="error", markup=False)
            return
        if svc is None or not real.get("id"):
            self.app.notify(
                adapter.unavailable_message(shown_name),
                severity="warning",
                markup=False,
            )
            return

        consequence = adapter.confirmation(op, shown_name)
        # Two projects may each hold a server of this name.
        project = project_of(self._instance)
        if consequence is not None:
            confirmed = await confirm_power_action(
                self.app,
                action=adapter.confirm_action(op),
                server_name=shown_name,
                provider=trc("between items of a list", ", ").join(
                    filter(None, (adapter.progress_label, project))
                ),
                consequence=consequence,
            )
            if not confirmed:
                return

        holds = tuple(f"#btn_power_{action}" for action in adapter.actions)
        observed_state: Optional[str] = None
        with self._busy.running(adapter.in_progress_message(op, shown_name), hold=holds):
            try:
                await adapter.run(op, svc, real)
            except Exception as exc:  # noqa: BLE001
                self.app.notify(
                    adapter.failed_message(op, shown_name, scrub_for_display(self.app, str(exc))),
                    severity="error",
                    markup=False,
                )
                return

            # Record accepted actions before polling so Esc/cancel never drops audit entries.
            try:
                adapter.audit(op, real, self._instance)
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "Audit write failed after %s for %s: %s",
                    op,
                    log_safe(self.app, shown_name),
                    log_safe(self.app, exc),
                )

            observed_state = await self._read_or_poll_power_state(
                adapter, svc, op=op, shown_name=shown_name, real=real,
            )

        if self.is_mounted:
            self._render_server_info()
            self._sync_power_buttons()
        if adapter.settled(op, observed_state):
            msg = adapter.done_message(op, shown_name)
        elif observed_state:
            msg = adapter.unsettled_message(op, shown_name, observed_state)
        else:
            msg = adapter.accepted_message(op, shown_name)
        self.app.notify(msg, markup=False)

    def action_open_memory(self) -> None:
        """Open MemoryScreen for this instance."""
        if self._refuse_if_unresolved():
            return
        from servonaut.screens.memory import MemoryScreen
        self.app.push_screen(MemoryScreen(self._instance))

    def action_scan_db_creds(self) -> None:
        """Open the DB-credential scan → review → store surface (B2)."""
        if self._refuse_if_unresolved():
            return
        from servonaut.screens.db_credential_scan import DbCredentialScanScreen
        self.app.push_screen(DbCredentialScanScreen(self._instance))

    async def _load_findings_count(self) -> None:
        """Show how many findings are still open on this server on the Findings button."""
        service = getattr(self.app, "findings_service", None)
        instance_id = connection_instance(self.app, self._instance).get("id")
        if service is None or not instance_id:
            return
        try:
            data = await service.list_findings(instance=str(instance_id), limit=_FINDINGS_COUNT_LIMIT)
        except Exception as exc:  # noqa: BLE001 - the button keeps its plain label
            logger.debug("Findings count unavailable: %s", type(exc).__name__)
            return
        rows = data.get("findings") if isinstance(data, Mapping) else None
        if not isinstance(rows, list):
            return
        open_count = sum(
            1 for row in rows
            if isinstance(row, Mapping) and row.get("status") not in _CLOSED_FINDING_STATUSES
        )
        self._findings_count = open_count
        self._sync_findings_button()

    def _sync_findings_button(self) -> None:
        try:
            button = self.query_one("#btn_findings", ActionButton)
        except NoMatches:
            return
        count = self._findings_count
        shown = "99+" if count > _FINDINGS_SHOWN_MAX else str(count)
        label = tr("Findings {total}", total=shown) if count else tr("Findings")
        button.set_text(label, short=label)

    def action_open_findings(self) -> None:
        """Open the findings inbox scoped to this instance."""
        if self._refuse_if_unresolved():
            return
        from servonaut.screens.findings import FindingsScreen
        self.app.push_screen(FindingsScreen(instance=self._instance))

    def _display_host(self) -> str:
        """The address as shown on this screen — a demo-mode fake when redacted."""
        return (
            self._instance.get("public_ip")
            or self._instance.get("private_ip")
            or ssh_hints(self._instance).hostname
            or self._instance.get("id", "")
        )

    def action_manage_ssh_ref(self) -> None:
        """Push SshRefEditorModal directly to add/edit/delete the BW SSH ref."""
        if self._refuse_if_unresolved():
            return
        self.run_worker(
            self._manage_ssh_ref_flow(),
            group="ssh_verify",
            exclusive=True,
        )

    def action_share_with_team(self) -> None:
        """Share this server directly with a team via Teams service."""
        if self._busy.holds("#btn_share_team"):
            self.app.notify(
                tr("Sharing this server with a team is still in progress: wait for it to finish."),
                severity="warning",
                markup=False,
            )
            return
        if self._refuse_if_unresolved():
            return
        if self._instance.get("is_shared") is True:
            self.app.notify(tr("This server is already a team shared server."), severity="information")
            return
        auth = getattr(self.app, "auth_service", None)
        team_svc = getattr(self.app, "team_service", None)
        if (
            auth is None
            or not getattr(auth, "is_authenticated", False)
            or not auth.has_feature("team_workspaces")
            or team_svc is None
        ):
            self.app.notify(tr("Team workspaces are unavailable in this session."), severity="warning")
            return
        self.run_worker(self._share_with_team_flow(team_svc), group="team_share", exclusive=True)

    async def _share_with_team_flow(self, team_svc: Any) -> None:
        from servonaut.screens._team_share import share_server_with_team_flow

        def _on_shared() -> None:
            if self.is_mounted:
                self._render_server_info()

        await share_server_with_team_flow(
            self,
            self._instance,
            team_svc,
            busy=self._busy,
            hold_selector="#btn_share_team",
            on_shared=_on_shared,
        )

    def action_use_vault_key(self) -> None:
        """Bind a native-vault SSH item with the server's verified host pins."""
        # Starting again would cancel the binding midway (the worker is exclusive).
        if self._busy.holds("#btn_use_vault_key"):
            self.app.notify(
                tr("The vault key is still being bound: wait for it to finish."),
                severity="warning",
                markup=False,
            )
            return
        if self._refuse_if_unresolved():
            return

        async def flow() -> None:
            service = getattr(self.app, "vault_command_service", None)
            if service is None:
                reason = (
                    vault_unsupported_text() if platform_support.vault_unsupported()
                    else tr("Vault services are unavailable.")
                )
                self.app.notify(reason, severity="warning", markup=False)
                return
            instance = connection_instance(self.app, self._instance)
            # Set when a team's key is bound to this server of your own.
            own: Optional[dict[str, Any]] = None
            teams = self._sharing_teams()
            selected_team = ""
            if teams:
                selected_team = await self.app.push_screen_wait(
                    VaultBindingScopeModal(teams)
                )
                if selected_team is None:
                    return
                if selected_team:
                    target = self._team_binding_target(selected_team)
                    if target is None:
                        return
                    own, instance = instance, target
            server = str(instance.get("id") or "")
            if not server:
                self.app.notify(tr("This server has no usable identifier."), severity="error", markup=False)
                return
            values = await self.app.push_screen_wait(VaultBindingModal(service, instance, own_instance=own))
            if not values:
                return
            if selected_team and self._team_binding_target(
                selected_team, server=server,
            ) is None:
                return
            host_keys = [key.strip() for key in values["host_keys"].split(",") if key.strip()]
            job = self._busy.begin(tr("Binding the vault key to this server…"), hold=("#btn_use_vault_key",))
            try:
                if values["team"]:
                    # Without typed keys, the keys this machine already trusts are pinned.
                    result = await service.bind(
                        vault_id=values["vault_id"], server=server, item_id=values["item_id"],
                        team=values["team"], login=values["login"], pin_host_key=True,
                        host_keys=tuple(host_keys), own_rows=[own] if own is not None else [],
                    )
                else:
                    if not host_keys:
                        self.app.notify(
                            tr("Personal-server binding requires verified OpenSSH host keys."),
                            severity="warning",
                            markup=False,
                        )
                        return
                    from servonaut.services.vault.personal_targets import instance_provider

                    # A custom server is addressed by name (provider "custom").
                    custom = instance.get("is_custom") is True
                    provider = instance_provider(instance)
                    # Pin the address SSH reaches: the private one behind a bastion.
                    destination, port = service.ssh_destination(instance)
                    hostname = str(destination or "")
                    login = values["login"] or instance.get("username")
                    if not hostname:
                        self.app.notify(
                            tr("This server has no address to connect to, so no vault key can be bound to it."),
                            severity="warning",
                            markup=False,
                        )
                        return
                    if not isinstance(port, int) or not isinstance(login, str) or not login:
                        self.app.notify(
                            tr("The personal server needs a numeric port and login user."),
                            severity="warning",
                            markup=False,
                        )
                        return
                    result = await service.bind_personal(
                        vault_id=values["vault_id"],
                        item_id=values["item_id"],
                        provider=provider,
                        instance_id=str(instance.get("name") or "") if custom else server,
                        hostname=hostname,
                        port=port,
                        login=login,
                        host_keys=host_keys,
                    )
            except Exception as exc:
                from servonaut.services.vault.errors import HostKeysNeeded, vault_failure_reason

                if isinstance(exc, HostKeysNeeded):
                    reason = (
                        "this machine does not trust a host key for the server yet: use Fetch host key "  # not-ui: log line
                        "(or connect to it once) and check its fingerprint, or paste verified host keys"
                    )
                    notice = tr(
                        "Vault key binding failed: this machine does not trust a host key for the server yet: "
                        "use Fetch host key (or connect to it once) and check its fingerprint, "
                        "or paste verified host keys"
                    )
                else:
                    reason = vault_failure_reason(exc)
                    notice = tr("Vault key binding failed: {reason}", reason=reason)
                # Kept for later: the notice goes once it is closed.
                logger.warning(
                    "Vault key binding failed for %s: %s",
                    log_safe(self.app, display_name(instance) or "server"), log_safe(self.app, reason),
                )
                self.app.notify(notice, severity="error", markup=False)
                return
            finally:
                self._busy.end(job)
            source = result.get("source") if isinstance(result, dict) else None
            source = source if isinstance(source, str) and source else _VAULT_SOURCE
            label = credential_source_label(source) or "Servonaut Vault"  # not-ui: product name
            if values["team"]:
                self._remember_team_binding(instance, result)
                scope = _team_key_label(instance)
            else:
                self._vault_binding_source = source
                scope = tr("Your key")
            # The other SSH paths must not reuse a lease for the previous key.
            leases = getattr(self.app, "vault_lease_cache", None)
            if leases is not None:
                leases.forget(instance)
                if values["team"]:
                    leases.forget(connection_instance(self.app, self._instance))
            if self.is_mounted:
                self._render_server_info()
            scope = scrub_for_display(self.app, scope)
            message = tr("Vault key bound. {scope}: {source}.", scope=scope, source=label)
            if selected_team and self._instance.get("is_shared") is not True:
                own = await self._own_binding_after_team_bind(service, values, result)
                if own:
                    message += f" {scrub_for_display(self.app, own)}"
            self.app.notify(message, markup=False)

        self.run_worker(flow(), group="vault", exclusive=True)

    async def _own_binding_after_team_bind(
        self, service: Any, values: Mapping[str, Any], result: object,
    ) -> Optional[str]:
        """Offer to move the user's own binding to the team key just set on their own server.

        The own row connects with the user's personal binding first, so a
        team key with another key or login changes nothing for the user
        until they agree to update their own. Returns the sentence to add to
        the outcome; None when they have no personal binding or it matches.
        The update is offered only when the service lets the user's own
        servers use that team vault's keys.
        """
        from servonaut.services.vault.errors import vault_failure_reason
        from servonaut.services.vault.personal_targets import instance_provider

        own = connection_instance(self.app, self._instance)
        try:
            personal = await service.personal_binding(own)
        except Exception:  # noqa: BLE001 — unknown, so nothing is offered or claimed
            logger.debug("Could not read the own binding after a team bind", exc_info=True)
            return None
        if not isinstance(personal, Mapping):
            return None
        team = result.get("credential_binding", result) if isinstance(result, Mapping) else None
        team = team if isinstance(team, Mapping) else {}
        own_login = str(personal.get("login_user") or "")
        team_login = str(team.get("login_user") or values.get("login") or "")
        same_key = bool(team.get("public_fingerprint")) and (
            personal.get("public_fingerprint") == team.get("public_fingerprint")
        )
        kept = tr("You still connect with your own key, as {login}.", login=own_login) if own_login else (
            tr("You still connect with your own key.")
        )
        if same_key and own_login == team_login:
            return tr("You keep connecting with your key.")
        host_keys = [key for key in team.get("host_keys") or [] if isinstance(key, str) and key]
        destination, port = service.ssh_destination(own)
        if not team_login or not host_keys or not destination or not isinstance(port, int):
            return kept
        job = self._busy.begin(tr("Checking your own key for this server…"), hold=("#btn_use_vault_key",))
        try:
            refusal = await service.own_server_key_refusal_for(vault_id=values["vault_id"])
        except Exception:  # noqa: BLE001 - unknown, so the update is not offered
            logger.debug("Could not check the team vault for an own-key update", exc_info=True)
            refusal = _TEAM_VAULT_UNCHECKED
        finally:
            self._busy.end(job)
        if refusal is not None:
            not_offered = (
                tr("Updating it to the team's key was not offered: the team's vault could not be checked.")
                if refusal == _TEAM_VAULT_UNCHECKED
                else tr("Updating it to the team's key was not offered: {reason}.", reason=refusal)
            )
            return f"{kept} {not_offered}"
        current = (
            tr("You connect to this server with your own vault key, as {login}.", login=own_login)
            if own_login
            else tr("You connect to this server with your own vault key.")
        )
        team_logs_in = tr("The team key you just set logs in as {login}.", login=team_login)
        if same_key:
            question = tr(
                "Update your own binding to the login {login}? It pins the same host keys as the team key.",
                login=team_login,
            )
        elif own_login == team_login:
            question = tr("Update your own binding to the team's key? It pins the same host keys as the team key.")
        else:
            question = tr(
                "Update your own binding to the team's key and the login {login}? "
                "It pins the same host keys as the team key.",
                login=team_login,
            )
        body = f"{current} {team_logs_in}\n\n{question}"
        if not await self.app.push_screen_wait(OwnKeyUpdateModal(scrub_for_display(self.app, body))):
            return kept
        custom = own.get("is_custom") is True
        try:
            await service.bind_personal(
                vault_id=values["vault_id"], item_id=values["item_id"],
                provider=instance_provider(own),
                instance_id=str(own.get("name") or "") if custom else str(own.get("id") or ""),
                hostname=str(destination), port=port, login=team_login, host_keys=host_keys,
            )
        except Exception as exc:  # noqa: BLE001 — the team key is bound either way
            failed = tr("Your own key was not updated ({reason}).", reason=vault_failure_reason(exc))
            return f"{failed} {kept}"
        leases = getattr(self.app, "vault_lease_cache", None)
        if leases is not None:
            leases.forget(own)
        return tr("Your own key now uses the team's key, as {login}.", login=team_login)

    def _team_binding_target(
        self, slug: str, *, server: Optional[str] = None,
    ) -> Optional[dict[str, Any]]:
        """Check the selected team is still shared and the user can set its key."""
        target = next(
            (row for row in self._sharing_teams() if row["team_slug"] == slug), None,
        )
        if (
            target is not None and _can_bind_team(target)
            and (server is None or target.get("id") == server)
        ):
            return target
        self.app.notify(
            tr(
                "This team is no longer available for binding. "
                "Only a team owner or admin can set its key."
            ),
            severity="warning", markup=False,
        )
        return None

    def _remember_team_binding(
        self, target: dict[str, Any], result: object,
    ) -> None:
        """Keep the team's row current without changing the own row's credential."""
        from servonaut.screens._vault_bind import remember_team_vault_binding

        binding = remember_team_vault_binding(self.app, target, result)
        if binding is not None and self._instance.get("is_shared") is True:
            self._instance["credential_binding"] = binding

    async def _manage_ssh_ref_flow(self) -> None:
        """Fetch existing ref then open SshRefEditorModal in add or edit mode."""
        if not getattr(self.app, "bw_ssh_config_service", None):
            self.app.notify(
                tr("BW SSH service not available (sign in required)"),
                severity="warning",
                markup=False,
            )
            return

        conn = connection_instance(self.app, self._instance)
        target = ref_target(conn)

        try:
            stored = (
                await read_ref(self.app.bw_ssh_config_service, target)
                if target is not None
                else None
            )
            existing = stored.row if stored is not None else None
        except Exception as exc:
            from servonaut.services.api_client import APIError
            if (
                isinstance(exc, APIError)
                and exc.status == 500
                and exc.code == "decrypt_failed"
            ):
                # A ref IS stored, but the server couldn't decrypt it — don't
                # collapse this to "no ref" and open the editor in add mode.
                self.app.notify(
                    tr(
                        "An SSH ref is stored for this instance, but the server "
                        "could not decrypt it (the vault key or enrollment likely "
                        "changed). Re-enroll this device or re-save the ref to fix."
                    ),
                    severity="error",
                    markup=False,
                )
                return
            logger.debug("Failed to load existing SSH ref: %s", exc)
            existing = None

        from servonaut.screens.ssh_ref_editor import SshRefEditorModal
        saved = await self.app.push_screen_wait(
            SshRefEditorModal(self._instance, existing_ref=existing)
        )
        if saved:
            # Refresh SSH verify column in instance list if possible.
            if hasattr(self.app, "_refresh_ssh_verify_status"):
                self.app.run_worker(
                    self.app._refresh_ssh_verify_status(),
                    group="memory_io",
                )

    def action_verify_ssh(self) -> None:
        """Launch the Verify SSH flow: show confirm modal, then run worker."""
        if self._refuse_if_unresolved():
            return
        self.run_worker(
            self._verify_ssh_flow(),
            group="ssh_verify",
            exclusive=True,
        )

    async def _verify_ssh_flow(self) -> None:
        """Async flow: modal → BW resolve → probe → report → refresh.

        A server bound to a Servonaut Vault key is checked with that key
        instead; it needs no Bitwarden ref.
        """
        if self._binding_source() != _VAULT_SOURCE:
            looked_up = await self._lookup_vault_binding_source()
            if looked_up is not None and looked_up != self._vault_binding_source:
                self._vault_binding_source = looked_up
                if self.is_mounted:
                    self._render_server_info()
        if self._binding_source() == _VAULT_SOURCE:
            await self._verify_with_vault()
            return

        bw_service = getattr(self.app, "bw_ssh_config_service", None)
        if bw_service is None:
            self.app.notify(
                tr("SSH verify requires a Servonaut account. Sign in via Settings → Login."),
                severity="warning",
                markup=False,
            )
            return

        conn = connection_instance(self.app, self._instance)
        instance_id = conn.get("id", "")
        host = (
            conn.get("public_ip")
            or conn.get("private_ip")
            or ssh_hints(conn).hostname
            or instance_id
        )
        # The confirm dialog is on screen: it shows the row as displayed
        # (a demo-mode fake); the probe itself uses the real host above.
        shown_host = self._display_host()

        # Check if a BW ref is stored for this instance.
        try:
            target = ref_target(conn)
            stored = (
                await read_ref(bw_service, target) if target is not None else None
            )
            ref_row = stored.row if stored is not None else None
        except Exception as exc:
            from servonaut.services.api_client import APIError
            if (
                isinstance(exc, APIError)
                and exc.status == 500
                and exc.code == "decrypt_failed"
            ):
                # A ref IS stored, but the server couldn't decrypt it — don't
                # collapse this to "no ref" and reopen the editor.
                self.app.notify(
                    tr(
                        "An SSH ref is stored for this instance, but the server "
                        "could not decrypt it (the vault key or enrollment likely "
                        "changed). Re-enroll this device or re-save the ref to fix."
                    ),
                    severity="error",
                    markup=False,
                )
                return
            logger.debug("SSH verify ref lookup failed: %s", exc)
            stored = None
            ref_row = None

        has_ref = ref_row is not None

        # Push the confirm modal and await user's choice.
        confirmed = await self.app.push_screen_wait(
            ConfirmSshVerifyModal(host=shown_host, has_ref=has_ref)
        )
        if not confirmed:
            return

        # No ref stored → open SshRefEditorModal so the user can add one.
        if not has_ref:
            from servonaut.screens.ssh_ref_editor import SshRefEditorModal
            await self.app.push_screen_wait(
                SshRefEditorModal(self._instance, existing_ref=None)
            )
            return

        # Resolve BW item and run the SSH probe.
        ssh_credential_ref = ref_row.get("ssh_credential_ref", {})
        item_id: Optional[str] = ssh_credential_ref.get("item_id") if isinstance(ssh_credential_ref, dict) else None
        if item_id is None:
            # Partial row: the server confirmed a ref exists but this device
            # holds no local copy of the item id (see get_personal_instance_ref
            # fallbacks). Probe still runs with local keys; say so.
            self.app.notify(
                tr(
                    "A stored SSH ref exists but its vault item isn't available on "
                    "this device — using the local fallback (resolution tier: local) "
                    "for verification. Re-save the ref here to enable Bitwarden-backed verify."
                ),
                severity="warning",
                markup=False,
            )

        resolution_tier = "personal" if item_id is not None else "local"
        status = await self._run_ssh_probe(item_id, host)

        # Report the result to the server.
        try:
            import servonaut as _sn_pkg
            client_version = f"servonaut-cli/{getattr(_sn_pkg, '__version__', 'unknown')}"
            await bw_service.report_personal_instance_verify(
                provider=stored.key.provider,
                instance_id=stored.key.instance_id,
                status=status,
                checked_by_client=client_version,
                resolution_tier=resolution_tier,
            )
        except Exception as exc:
            from servonaut.services.api_client import APIError
            if isinstance(exc, APIError) and exc.status == 402:
                self.app.notify(
                    tr("SSH verify reporting requires a paid Servonaut plan."),
                    severity="warning",
                    markup=False,
                )
            else:
                logger.warning("SSH verify report POST failed: %s", exc)
            # Don't abort — update local state anyway.

        # Update the instance dict in memory and re-render the table.
        from datetime import datetime, timezone
        self._instance["ssh_verify_status"] = status
        if status == "verified":
            self._instance["ssh_verified_at"] = (
                datetime.now(timezone.utc).isoformat()
            )
        else:
            self._instance.pop("ssh_verified_at", None)

        # Propagate into app.instances so the table refresh picks it up.
        for inst in self.app.instances:
            if inst.get("id") == instance_id:
                inst["ssh_verify_status"] = status
                if status == "verified":
                    inst["ssh_verified_at"] = self._instance.get("ssh_verified_at")
                else:
                    inst.pop("ssh_verified_at", None)
                break

        # Surface the result.
        _status_labels = {
            "verified": tr("SSH verified successfully."),
            "not_found": tr("SSH probe: host not found or unreachable."),
            "auth_failed": tr("SSH probe: authentication failed."),
        }
        host_key_message = getattr(self, "_ssh_probe_host_key_message", None)
        if host_key_message:
            # A refused host key is reported as such, not as "unreachable".
            self.app.notify(
                host_key_message, severity="error", markup=False, timeout=20,
            )
        else:
            label = _status_labels.get(status, tr("SSH probe status: {status}", status=status))
            self.app.notify(label, markup=False)

        # Refresh the instance list table if it's behind this screen.
        try:
            from servonaut.screens.instance_list import InstanceListScreen
            for screen in self.app.screen_stack:
                if isinstance(screen, InstanceListScreen):
                    screen._update_table()
                    break
        except Exception:
            pass

    async def _verify_with_vault(self) -> None:
        """Check SSH with this server's Servonaut Vault key and say how it went."""
        import asyncio

        confirmed = await self.app.push_screen_wait(
            ConfirmSshVerifyModal(host=self._display_host(), has_ref=False, vault=True)
        )
        if not confirmed:
            return
        instance = connection_instance(self.app, self._instance)
        resolver = await self._ssh_ref_resolver()
        try:
            resolved = await resolver.resolve(instance)
        except Exception as exc:  # Configured native credentials fail closed.
            from servonaut.services.ssh_ref_resolver import native_failure_message

            self.app.notify(
                scrub_for_display(self.app, native_failure_message(exc, instance, team_rows(self.app), vault_advice=False)),
                severity="error",
                markup=False,
            )
            return
        if resolved is None or resolved.source not in ("ca", "vault"):
            self.app.notify(
                tr("This server's Servonaut Vault key could not be loaded, so SSH was not checked."),
                severity="error",
                markup=False,
            )
            return
        ok, hop = await self._bastion_hop(instance)
        if not ok:
            return
        cmd = self._native_ssh_command(
            instance, resolved, remote_command="true",
            options=("BatchMode=yes", "ConnectTimeout=5"), hop=hop,
        )
        if cmd is None:
            return
        try:
            # No terminal to prompt on; ssh's messages go to a private log.
            proc = await asyncio.to_thread(run_ssh, cmd, capture_output=True, timeout=15)
        except subprocess.TimeoutExpired:
            self.app.notify(
                tr("The SSH check with the Servonaut Vault key timed out."), severity="error", markup=False
            )
            return
        except FileNotFoundError:
            self.app.notify(tr("ssh binary not found on PATH — cannot run probe."), severity="error", markup=False)
            return
        if proc.returncode == 0:
            self.app.notify(tr("SSH verified with the Servonaut Vault key."), markup=False)
        elif proc.returncode == 255:
            self.app.notify(
                tr(
                    "SSH with the Servonaut Vault key failed: the server could not be reached, "
                    "or its host key does not match the pinned one."
                ),
                severity="error",
                markup=False,
            )
        else:
            self.app.notify(
                tr("SSH with the Servonaut Vault key failed (exit {code}).", code=proc.returncode),
                severity="error",
                markup=False,
            )

    async def _run_ssh_probe(self, item_id: Optional[str], host: str) -> str:
        """Resolve BW item and run BatchMode SSH probe. Returns status string."""
        import asyncio

        # Resolve the private key from Bitwarden (synchronous CLI call — run in thread).
        private_key_body: Optional[str] = None
        if item_id:
            try:
                from servonaut.services.bw_resolver import (
                    BwResolver,
                )
                bw_session = getattr(self.app, "bw_session_service", None)
                resolver = BwResolver(
                    session_getter=bw_session.session if bw_session is not None else None
                )
                private_key_body = await asyncio.to_thread(
                    resolver.resolve_ssh_key, item_id
                )
            except Exception as exc:
                logger.debug("BW item resolution failed for %s: %s", item_id, exc)
                return "not_found"

        # Write the key to a temp file so ssh can use it.
        import tempfile
        import os
        import stat
        if private_key_body:
            try:
                with tempfile.NamedTemporaryFile(
                    mode="w",
                    suffix=".pem",
                    delete=False,
                    prefix="servonaut_sshverify_",
                ) as tf:
                    tf.write(private_key_body)
                    tmp_key_path: Optional[str] = tf.name
                os.chmod(tmp_key_path, stat.S_IRUSR | stat.S_IWUSR)
            except Exception as exc:
                logger.debug("Temp key write failed: %s", exc)
                return "not_found"
        else:
            tmp_key_path = None

        self._ssh_probe_host_key_message = None
        try:
            conn = connection_instance(self.app, self._instance)
            host_key_policy = HostKeyPolicy.from_ssh_config(
                self.app.config_manager.get().ssh
            )
            cmd = [
                "ssh",
                "-o", "BatchMode=yes",
                "-o", "ConnectTimeout=5",
                # ``off`` keeps this probe's previous argv (no /dev/null).
                *host_key_policy.ssh_options(off_options=OFF_OPTIONS_KEEP_KNOWN_HOSTS),
            ]
            for option in host_key_alias_options(conn, host_key_policy):
                cmd += ["-o", option]
            if tmp_key_path:
                cmd += [*identity_file_args(tmp_key_path), "-o", "IdentitiesOnly=yes"]
            port = self.app.connection_service.get_target_port(conn)
            if port is not None and port != 22:
                cmd += ["-p", str(port)]
            # Use the configured username or default.
            username = (
                self._instance.get("username")
                or self.app.config_manager.get().default_username
                or "root"
            )
            # "--" ends option parsing before the destination.
            cmd += ["--", f"{username}@{host}", "true"]

            # No terminal to prompt on; ssh's messages go to a private log.
            proc = await asyncio.to_thread(
                run_ssh,
                cmd,
                capture_output=True,
                timeout=15,
            )
            rc = proc.returncode
            if rc == 0:
                return "verified"
            problem = detect_host_key_problem(
                getattr(proc, "diagnostics", "") or "", rc,
                HostKeyTarget.for_connection(host, port, instance=conn),
                host_key_policy, stdout=proc.stdout,
            )
            if problem is not None:
                self._ssh_probe_host_key_message = problem.message
            # Exit code 255: SSH layer failure (host unreachable, key mismatch)
            # Exit code 1–254: auth issues or remote command failure
            return "auth_failed" if rc != 255 else "not_found"
        except subprocess.TimeoutExpired:
            return "not_found"
        except FileNotFoundError:
            # ssh binary not on PATH
            self.app.notify(
                tr("ssh binary not found on PATH — cannot run probe."),
                severity="error",
                markup=False,
            )
            return "not_found"
        except Exception as exc:
            logger.debug("SSH probe subprocess error: %s", exc)
            return "not_found"
        finally:
            if tmp_key_path:
                try:
                    os.unlink(tmp_key_path)
                except OSError:
                    pass

    def action_back(self) -> None:
        """Navigate back to the instance list."""
        self.app.pop_screen()


# ---------------------------------------------------------------------------
# Null-object stubs used by _ssh_connect_flow when API services are absent
# ---------------------------------------------------------------------------

class _NullBwService:
    """Drop-in for BwSshConfigService when the user is not logged in.

    Every method the resolver calls returns ``None`` immediately so the
    personal tier silently passes through to the local fallback.
    """

    async def get_personal_instance_ref(
        self, provider: str, instance_id: str
    ) -> None:
        return None


class _NullTeamService:
    """Drop-in for TeamService when the user is not logged in."""

    async def get_team_server_ssh_ref(
        self, slug: str, server_id: str
    ) -> None:
        return None

    async def list_teams(self) -> list:
        return []
