"""Team Management screen for Servonaut."""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from datetime import datetime, timezone
from functools import partial
from typing import Any, List, Optional, Tuple

from rich.cells import cell_len
from rich.text import Text
from textual import events
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, ScrollableContainer, Vertical
from textual.content import Content
from textual.screen import ModalScreen
from textual.widget import Widget
from textual.widgets import Button, DataTable, Footer, Input, Select, SelectionList, Static
from textual.widgets.selection_list import Selection

from servonaut.i18n import tr, trc, trn
from servonaut.utils.markup import cell, message_content
from servonaut.services.plan_labels import billing_url
from servonaut.screens._account_refresh import refresh_account
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.screens._batch_status import failure_details
from servonaut.screens._demo_resolve import UNRESOLVED_MESSAGE, connection_instance, real_fleet_rows, refuse_unresolved
from servonaut.screens.confirm_action import ConfirmActionScreen
from servonaut.screens.bulk_action import BulkActionModal
from servonaut.screens.team_share_confirm import ShareServersConfirmModal
from servonaut.screens._vault_bind import (
    apply_vault_binding,
    format_vault_bind_error,
    remember_team_vault_binding,
)
from servonaut.widgets.action_button import action_label
from servonaut.widgets.dialogs import (
    DialogActions,
    DialogBody,
    DialogFrame,
    DialogNotificationSpace,
)
from servonaut.services.api_client import APIError, ClientUpdateRequiredError
from servonaut.services.team_sharing import (
    SHARE_ADDRESS,
    address_choices,
    already_shared,
    server_address,
    share_candidates,
    share_payload,
    shared_custom_servers,
)
from servonaut.services.team_service import ALREADY_SHARED, FAILED, SHARED, ShareResult
from servonaut.services.vault.display import markup_literal, role_label, terminal_safe
from servonaut.services.team_rules_view import (
    TITLE as AGENT_RULES_TITLE,
    agent_rules_lines,
    agent_rules_view,
)
from servonaut.utils.text_fit import cut
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.busy_indicator import BusyIndicator
from servonaut.widgets.planned_table import PlannedTable, plannable_width
from servonaut.widgets.tick_boxes import TickList
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen
from servonaut.widgets.redrawn_table import RedrawnTable

logger = logging.getLogger(__name__)

# Roles assignable via the API. Owner is set on team creation only and is
# rejected by the invite/update endpoints. See services/team_service.py and
# backend src/Entity/TeamMember.php.
_ROLE_OPTIONS: List[Tuple[str, str]] = [
    (tr("Viewer"), "viewer"),
    (tr("Member"), "member"),
    (tr("Admin"), "admin"),
]

# Team roles as they are shown, keyed by the stored value.
_ROLE_NAME = {
    "owner": tr("Owner"),
    "admin": tr("Admin"),
    "member": tr("Member"),
    "viewer": tr("Viewer"),
}
# The sections a pulled team config replaces, keyed by the config key.
_SECTION_NAME = {
    "connection_profiles": tr("Connection Profiles"),
    "connection_rules": tr("Connection Rules"),
    "scan_rules": tr("Scan Rules"),
    "custom_servers": tr("Custom Servers"),
}
# The notice after a role change: one sentence per role.
_ROLE_CHANGED = {
    "admin": lambda email: tr("{email} is now Admin.", email=email),
    "member": lambda email: tr("{email} is now Member.", email=email),
    "viewer": lambda email: tr("{email} is now Viewer.", email=email),
}

# Roles that grant MANAGE_MEMBERS on the team (can invite/remove/change role).
_MANAGE_MEMBERS_ROLES = frozenset({"owner", "admin"})
# Only the owner can promote/demote admins (MANAGE_ADMINS).
_MANAGE_ADMINS_ROLES = frozenset({"owner"})
# Shown only while a team is open.
_DETAIL_SECTIONS = (
    "team_header", "members_section", "configs_section", "servers_section",
    "agent_rules_section",
)


def _role_name(role: object) -> str:
    """The shown name of a team role; an unknown one as ``role_label`` reads it."""
    return _ROLE_NAME.get(str(role).strip().lower()) or role_label(role)


def _member_address(member: dict) -> str:
    """The e-mail address or name of a member row, ``""`` when it has neither."""
    user = member.get("user") or {}
    return member.get("invitation_email") or member.get("email") or user.get("name") or user.get("email") or ""


class _TeamBindPromptModal(ModalScreen[bool]):
    """Lightweight yes/no prompt offering to bind a team vault key after sharing."""

    DEFAULT_CLASSES = "dialog-screen"
    AUTO_FOCUS = "#team_bind_prompt_confirm"
    BINDINGS = [Binding("escape", "cancel", tr("Cancel"), show=False)]
    DEFAULT_CSS = """
    _TeamBindPromptModal #team_bind_prompt_title { text-style: bold; }
    _TeamBindPromptModal #team_bind_prompt_text { height: auto; margin-top: 1; }
    _TeamBindPromptModal #team_bind_prompt_cancel,
    _TeamBindPromptModal #team_bind_prompt_confirm { width: auto; min-width: 12; }
    """

    def __init__(self, server_label: str) -> None:
        super().__init__()
        self._server_label = server_label

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(tr("[bold]Bind team vault key[/bold]"), id="team_bind_prompt_title"),
            body=DialogBody(
                Static(
                    Content(tr(
                        "Server {server} is now shared. Bind a team vault SSH key so teammates can "
                        "connect right away?",
                        server=terminal_safe(self._server_label),
                    )),
                    id="team_bind_prompt_text",
                )
            ),
            actions=DialogActions(
                Button(tr("Not now"), id="team_bind_prompt_cancel"),
                Button(tr("Bind vault key"), variant="primary", id="team_bind_prompt_confirm"),
            ),
            id="team_bind_prompt_modal",
        )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "team_bind_prompt_confirm")

    def action_cancel(self) -> None:
        self.dismiss(False)


class TeamManagementScreen(ButtonKeysMixin, WorkspaceScreen):
    """Team management: list teams, manage members, share servers."""

    BINDINGS = [
        Binding("escape", "back", tr("Back"), show=True),
        Binding("l", "press_button('btn_team_open_login')", tr("Sign in"), show=True),
        Binding("n", "press_button('btn_create_team')", tr("Create team"), show=True),
        Binding("v", "press_button('btn_view_team')", tr("View team"), show=True),
        Binding("i", "press_button('btn_invite')", tr("Invite"), show=True),
        Binding("r", "press_button('btn_change_role')", tr("Role"), show=False),
        Binding("s", "press_button('btn_resend')", tr("Resend invite"), show=False),
        Binding("c", "press_button('btn_copy_url')", tr("Copy URL"), show=False),
        Binding("d", "press_button('btn_remove')", tr("Remove member"), show=False),
        Binding("o", "press_button('btn_connect_shared')", tr("Connect"), show=True),
        Binding("h", "press_button('btn_share')", tr("Share server"), show=True),
        Binding("a", "press_button('btn_share_all')", tr("Share all"), show=False),
        Binding("b", "press_button('btn_bind_shared_key')", tr("Bind key"), show=False),
        Binding("x", "press_button('btn_remove_server')", tr("Remove server"), show=False),
        Binding("X", "press_button('btn_remove_servers')", tr("Remove servers"), show=False),
        Binding("p", "press_button('btn_push_config')", tr("Push config"), show=True),
        Binding("u", "press_button('btn_pull_config')", tr("Pull config"), show=False),
        Binding("g", "press_button('btn_team_onboarding_go')", tr("Next step"), show=False),
        Binding("z", "press_button('btn_team_onboarding_dismiss')", tr("Dismiss"), show=False),
        # Each open form has its own submit; the mixin skips the ones whose button is not shown.
        Binding("ctrl+s", "press_button('btn_save_team')", tr("Save team"), show=False),
        Binding("ctrl+s", "press_button('btn_send_invite')", tr("Send invite"), show=False),
        Binding("ctrl+s", "press_button('btn_save_role')", tr("Save role"), show=False),
        Binding("ctrl+s", "press_button('btn_confirm_share')", tr("Share"), show=False),
        Binding("ctrl+s", "press_button('btn_confirm_push_config')", tr("Push"), show=False),
        Binding("ctrl+l", "press_button('btn_push_servers_all')", tr("Select all"), show=False),
        Binding("ctrl+n", "press_button('btn_push_servers_none')", tr("Select none"), show=False),
        Binding("ctrl+o", "press_button('btn_team_add_custom')", tr("Add custom server"), show=False),
        Binding("ctrl+t", "press_button('btn_team_conn_settings')", tr("Connection settings"), show=False),
    ]

    # Below this content width the five member buttons wrap onto a grid (see
    # the ``-content-narrow`` rules in the styles); on one row the last ones
    # were cut off. Measured on the content, so an open chat counts too.
    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 64
    CONTENT_NARROW_WIDTH = 95
    # Short terminals get tighter cards, so a card fits above the return lane.
    VERTICAL_BREAKPOINTS = [(0, "-short"), (40, "-tall")]

    DEFAULT_CSS = """
    TeamManagementScreen #no_auth_actions {
        height: auto;
        margin: 0 0 1 0;
    }
    TeamManagementScreen #btn_team_open_login,
    TeamManagementScreen #btn_team_add_custom,
    TeamManagementScreen #btn_team_conn_settings {
        width: auto;
    }
    TeamManagementScreen #btn_bind_shared_key {
        width: 1fr;
        min-width: 0;
    }
    TeamManagementScreen #team_onboarding_strip {
        height: auto;
        margin: 0 0 1 0;
        padding: 0 1;
        border: round $border-blurred;
        background: transparent;
    }
    TeamManagementScreen #team_onboarding_text {
        width: 100%;
        height: auto;
        color: $text-muted;
    }
    TeamManagementScreen .team_onboarding_actions {
        width: 100%;
        height: auto;
    }
    TeamManagementScreen #btn_team_onboarding_go,
    TeamManagementScreen #btn_team_onboarding_dismiss {
        width: auto;
        min-width: 0;
        margin: 0 1 0 0;
    }
    TeamManagementScreen #share_empty_actions,
    TeamManagementScreen #pull_config_refused_actions {
        height: auto;
        margin: 0 0 1 0;
    }
    """

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        if self._server_busy:
            return False
        # The mixin holds printable keys back while typing and hides keys
        # whose button cannot be pressed; the workspace guards the rail.
        return super().check_action(action, parameters)

    def __init__(self) -> None:
        super().__init__()
        self._current_team_slug: Optional[str] = None
        self._current_team_name: Optional[str] = None
        # Caller's role on the currently-viewed team (owner/admin/member/viewer).
        # Drives mutation-button visibility.
        self._current_team_role: Optional[str] = None
        # Cache slug -> caller_role from the list response. GET /teams/{slug}
        # doesn't echo the caller's role today, so the list is the source of truth.
        self._team_roles: dict[str, str] = {}
        # Cache member list (parallel to row index) for remove/resend/role/copy.
        self._members: list[dict] = []
        # Cache currently-shared servers — used by Share All to dedupe before POST.
        self._shared_servers: list[dict] = []
        # Cache team-shared config versions, latest first per backend ordering.
        self._team_configs: list[dict] = []
        # Holds the parsed remote payload between "Pull latest" and Apply confirm.
        self._pending_pull_payload: Optional[dict] = None
        # Team-list rows by slug: a team's agent rules are fetched by its id.
        self._teams_by_slug: dict[str, dict] = {}
        # Custom-server names the open push form offers (ticked or not).
        self._push_server_names: list[str] = []
        self._server_busy = False
        self._binding_shared_key = False
        self._loaded_team_slug: Optional[str] = None
        self._team_load_generation = 0
        self._has_team_detail = False
        self._team_seat_line = ""
        self._share_form_username = ("", "")
        self._onboarding_dismissed = False
        self._onboarding_action = "share"
        self._rendered_servers: list[dict] = []
        self._last_server_col_widths: tuple[int, ...] | None = None

    # ------------------------------------------------------------------
    # Compose
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls(tr("Teams"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            yield ScrollableContainer(
                Container(
                    Static(tr("[bold]Team management[/bold]"), id="team_mgmt_header", classes="screen-title"),
                    Static(tr("Choose a team to review its members, shared servers and configuration."), id="team_workspace_summary", classes="screen-description"),

                    # No-auth notice (shown when not authenticated)
                    Static(
                        tr("Login required to manage teams. Use Sign in below or Account / login in the sidebar."),
                        id="no_auth_notice",
                    ),
                    Horizontal(
                        Button(action_label(tr("Sign in"), "l"), variant="primary", id="btn_team_open_login"),
                        id="no_auth_actions",
                    ),

                    # --- Teams section (curved card) ---
                    Container(
                        Static(tr("[bold]Your teams[/bold]"), id="section_teams", classes="section_header"),
                        Static(tr("Select a team, then View team to open its workspace."), classes="team_section_hint"),
                        BusyIndicator(id="team_list_busy"),
                        RedrawnTable(id="teams_table"),
                        Horizontal(
                            Button(action_label(tr("Create team"), "n"), variant="primary", id="btn_create_team"),
                            Button(action_label(tr("View team"), "v"), variant="default", id="btn_view_team"),
                            classes="add_row",
                            id="team_actions_row",
                        ),
                        Container(
                            Static(tr("[bold]Create team[/bold]"), classes="section_header"),
                            Static(tr("Team name"), classes="team_field_label"),
                            Input(placeholder=tr("Team name"), id="input_team_name"),
                            Horizontal(
                                Button(action_label(tr("Save team"), "ctrl+s"), variant="primary", id="btn_save_team"),
                                Button(action_label(tr("Cancel"), "esc"), variant="default", id="btn_cancel_create_team"),
                                classes="form_actions_row",
                            ),
                            id="create_team_form",
                        ),
                        id="teams_section",
                        classes="settings_section",
                    ),

                    # --- Active team banner (shown after View Team) ---
                    Static("", id="team_header"),
                    BusyIndicator(id="team_detail_busy"),

                    Horizontal(
                        # --- Members section (curved card) ---
                        Container(
                            Static(tr("[bold]Members[/bold]"), id="section_members", classes="section_header"),
                            Static(tr("Review member roles and invitation status. Owner and admin permissions govern changes."), classes="team_section_hint"),
                            RedrawnTable(id="members_table"),
                            Horizontal(
                                Button(action_label(tr("Invite"), "i"), variant="primary", id="btn_invite"),
                                Button(action_label(tr("Change role"), "r"), variant="default", id="btn_change_role"),
                                Button(action_label(tr("Resend"), "s"), variant="default", id="btn_resend"),
                                Button(action_label(tr("Copy URL"), "c"), variant="default", id="btn_copy_url"),
                                Button(action_label(tr("Remove"), "d"), variant="error", id="btn_remove"),
                                classes="add_row",
                                id="member_actions_row",
                            ),
                            Container(
                                Static(tr("[bold]Invite member[/bold]"), classes="section_header"),
                                Static(tr("Email address"), classes="team_field_label"),
                                Input(placeholder=tr("Email"), id="input_invite_email"),
                                Static(tr("Team role"), classes="team_field_label"),
                                Select(
                                    options=_ROLE_OPTIONS,
                                    value="member",
                                    allow_blank=False,
                                    id="select_invite_role",
                                ),
                                Horizontal(
                                    Button(action_label(tr("Send invite"), "ctrl+s"), variant="primary", id="btn_send_invite"),
                                    Button(action_label(tr("Cancel"), "esc"), variant="default", id="btn_cancel_invite"),
                                    classes="form_actions_row",
                                ),
                                id="invite_form",
                            ),
                            Container(
                                Static(tr("[bold]Change role[/bold]"), id="change_role_header", classes="section_header"),
                                Static(tr("New team role"), classes="team_field_label"),
                                Select(
                                    options=_ROLE_OPTIONS,
                                    value="member",
                                    allow_blank=False,
                                    id="select_change_role",
                                ),
                                Horizontal(
                                    Button(action_label(tr("Save role"), "ctrl+s"), variant="primary", id="btn_save_role"),
                                    Button(action_label(tr("Cancel"), "esc"), variant="default", id="btn_cancel_change_role"),
                                    classes="form_actions_row",
                                ),
                                id="change_role_form",
                            ),
                            id="members_section",
                            classes="settings_section",
                        ),

                        # --- Shared Servers section (curved card) ---
                        Container(
                            Static(tr("[bold]Shared servers[/bold]"), id="section_servers", classes="section_header"),
                            Static(tr("Connect to a shared server or review the hosts available to this team."), classes="team_section_hint"),
                            Vertical(
                                Static("", id="team_onboarding_text"),
                                Horizontal(
                                    Button(action_label(tr("Share server"), "g"), variant="primary", compact=True, id="btn_team_onboarding_go"),
                                    Button(action_label(tr("Dismiss"), "z"), variant="default", compact=True, id="btn_team_onboarding_dismiss"),
                                    classes="team_onboarding_actions",
                                ),
                                id="team_onboarding_strip",
                            ),
                            BusyIndicator(id="team_servers_busy"),
                            PlannedTable(id="servers_table"),
                            Horizontal(
                                Button(action_label(tr("Connect"), "o"), variant="success", id="btn_connect_shared"),
                                Button(action_label(tr("Share server"), "h"), variant="primary", id="btn_share"),
                                Button(action_label(tr("Share all"), "a"), variant="default", id="btn_share_all"),
                                Button(action_label(tr("Bind vault key"), "b"), variant="default", id="btn_bind_shared_key"),
                                classes="add_row",
                                id="server_actions_row",
                            ),
                            Horizontal(
                                Button(action_label(tr("Remove server"), "x"), variant="error", id="btn_remove_server"),
                                Button(action_label(tr("Remove multiple"), "X"), variant="error", id="btn_remove_servers"),
                                classes="add_row",
                                id="server_remove_actions_row",
                            ),
                            Container(
                                Static(tr("[bold]Share server[/bold]"), classes="section_header"),
                                Static(tr("Server to share"), classes="team_field_label"),
                                Select(
                                    options=[(tr("(no servers available)"), Select.BLANK)],
                                    value=Select.BLANK,
                                    prompt=tr("Select"),
                                    allow_blank=True,
                                    id="select_share_instance",
                                ),
                                Horizontal(
                                    Button(action_label(tr("Add custom server"), "ctrl+o"), variant="default", id="btn_team_add_custom"),
                                    id="share_empty_actions",
                                ),
                                Select(
                                    [(tr("Public address"), "public"), (tr("Private address"), "private")],
                                    value="public",
                                    allow_blank=False,
                                    id="select_share_address",
                                ),
                                Static("", id="share_address_note"),
                                Static(tr("SSH username"), classes="team_field_label"),
                                Input(
                                    placeholder=tr("SSH username (optional — leave blank for cloud default)"),
                                    id="input_share_username",
                                ),
                                Static(tr("SSH port"), classes="team_field_label"),
                                Input(
                                    placeholder=tr("SSH port (default 22)"),
                                    id="input_share_port",
                                    type="integer",
                                ),
                                Horizontal(
                                    Button(action_label(tr("Share"), "ctrl+s"), variant="primary", id="btn_confirm_share"),
                                    Button(action_label(tr("Cancel"), "esc"), variant="default", id="btn_cancel_share"),
                                    classes="form_actions_row",
                                ),
                                id="share_server_form",
                            ),
                            id="servers_section",
                            classes="settings_section",
                        ),

                        id="team_records",
                    ),

                    Horizontal(
                        # --- Shared Configs section (curved card) ---
                        Container(
                            Static(tr("[bold]Shared configs[/bold]"), id="section_configs", classes="section_header"),
                            Static(
                                tr("[dim]Push a sanitised snapshot of your local config "
                                   "(connection profiles, scan rules, custom servers) so "
                                   "teammates can pull it as a baseline.[/dim]"),
                                id="configs_hint",
                            ),
                            RedrawnTable(id="configs_table"),
                            Horizontal(
                                Button(action_label(tr("Push current"), "p"), variant="primary", id="btn_push_config"),
                                Button(action_label(tr("Pull latest"), "u"), variant="default", id="btn_pull_config"),
                                classes="add_row",
                                id="config_actions_row",
                            ),
                            Container(
                                Static(tr("[bold]Push current config[/bold]"), classes="section_header"),
                                Static("", id="push_config_servers_label"),
                                TickList(id="push_config_servers"),
                                Horizontal(
                                    Button(action_label(tr("Select all"), "ctrl+l"), variant="default", id="btn_push_servers_all"),
                                    Button(action_label(tr("Select none"), "ctrl+n"), variant="default", id="btn_push_servers_none"),
                                    classes="form_actions_row",
                                    id="push_config_server_actions",
                                ),
                                Static("", id="push_config_profiles"),
                                Static("", id="push_config_preview"),
                                Static(tr("Description (optional)"), classes="team_field_label"),
                                Input(
                                    placeholder=tr("Description (optional — e.g. 'Adds staging bastion')"),
                                    id="input_push_description",
                                ),
                                Horizontal(
                                    Button(action_label(tr("Push"), "ctrl+s"), variant="primary", id="btn_confirm_push_config"),
                                    Button(action_label(tr("Cancel"), "esc"), variant="default", id="btn_cancel_push_config"),
                                    classes="form_actions_row",
                                ),
                                id="push_config_form",
                            ),
                            Container(
                                Static(tr("[bold]Pull latest config[/bold]"), classes="section_header"),
                                Static("", id="pull_config_preview"),
                                Static(
                                    tr("[$text-warning]Pulling REPLACES your local connection profiles, "
                                       "connection rules, scan rules, and custom servers with the "
                                       "team's version. AI / cloud-provider / personal settings are "
                                       "untouched.[/$text-warning]"),
                                    id="pull_config_warning",
                                ),
                                Horizontal(
                                    Button(action_label(tr("Open connection settings"), "ctrl+t"), variant="default", id="btn_team_conn_settings"),
                                    id="pull_config_refused_actions",
                                ),
                                Horizontal(
                                    Button(tr("Apply"), variant="warning", id="btn_confirm_pull_config"),
                                    Button(action_label(tr("Cancel"), "esc"), variant="default", id="btn_cancel_pull_config"),
                                    classes="form_actions_row",
                                ),
                                id="pull_config_form",
                            ),
                            id="configs_section",
                            classes="settings_section",
                        ),

                        # --- Agent rules section (curved card, read-only) ---
                        Container(
                            Static(
                                f"[bold]{AGENT_RULES_TITLE}[/bold]",
                                id="section_agent_rules", classes="section_header",
                            ),
                            Static("", id="agent_rules_body"),
                            id="agent_rules_section",
                            classes="settings_section",
                        ),
                        id="team_policy_records",
                    ),
                    id="team_document",
                ),
                Horizontal(
                    Button(tr("Back"), variant="default", id="btn_back"),
                    id="team_return_actions",
                ),

                id="team_management_container",
                classes="workspace-content",
            )
        yield Footer()

    # ------------------------------------------------------------------
    # Mount
    # ------------------------------------------------------------------

    def on_mount(self) -> None:
        self._setup_tables()
        self._hide_detail_section()
        self._hide_create_form()
        self._hide_invite_form()
        self._hide_change_role_form()
        self.query_one("#share_empty_actions").display = False
        self.query_one("#pull_config_refused_actions").display = False
        self.query_one("#team_onboarding_strip").display = False

        auth_svc = getattr(self.app, "auth_service", None)
        if auth_svc is None or not auth_svc.is_authenticated:
            self._show_no_auth_state()
            return

        self._hide_no_auth_notice()
        self.run_worker(self._load_teams(), exclusive=True, name="load_teams")
        # A plan or team changed elsewhere since the last check shows now.
        self.run_worker(
            refresh_account(self.app, manual=False),
            group="account_refresh",
            exclusive=True,
            exit_on_error=False,
        )

    def on_descendant_focus(self, event: events.DescendantFocus) -> None:
        """Reveal focused document controls above the fixed return row."""
        if not self.is_attached:
            return
        if self.query_one("#team_document") in event.widget.ancestors:
            self.call_after_refresh(self._reveal_document_focus, event.widget)

    def _reveal_document_focus(self, widget: Widget) -> None:
        if (not self.is_attached or self.app.screen is not self
                or self.focused is not widget or not widget.is_attached):
            return
        body = self.query_one("#team_management_container", ScrollableContainer)
        if body.display:
            body.scroll_to_widget(widget, animate=False, immediate=True)

    # ------------------------------------------------------------------
    # Table setup
    # ------------------------------------------------------------------

    def _setup_tables(self) -> None:
        teams_tbl = self.query_one("#teams_table", DataTable)
        teams_tbl.cursor_type = "row"
        teams_tbl.add_columns(tr("Name"), tr("Role"), tr("Members"))

        members_tbl = self.query_one("#members_table", DataTable)
        members_tbl.cursor_type = "row"
        members_tbl.add_columns(tr("Email"), tr("Role"), tr("Status"))

        servers_tbl = self.query_one("#servers_table", DataTable)
        servers_tbl.cursor_type = "row"
        servers_tbl.add_columns(tr("Name"), tr("Hostname"), tr("Region"), tr("Vault key"))
        if isinstance(servers_tbl, PlannedTable):
            servers_tbl.set_plan_handler(self._replan_servers_table)

        configs_tbl = self.query_one("#configs_table", DataTable)
        configs_tbl.cursor_type = "row"
        configs_tbl.add_columns(tr("Version"), tr("Description"), tr("Pushed"), tr("Pushed by"))

    # ------------------------------------------------------------------
    # Visibility helpers
    # ------------------------------------------------------------------

    def _show_no_auth_state(self) -> None:
        self.query_one("#team_workspace_summary", Static).update(tr("Sign in to view your teams and their shared access."))
        self.query_one("#no_auth_notice").display = True
        self.query_one("#no_auth_actions").display = True
        self.query_one("#section_teams").display = False
        self.query_one("#teams_table").display = False
        self.query_one("#team_actions_row").display = False
        self.call_after_refresh(self.refresh_bindings)

    def _hide_no_auth_notice(self) -> None:
        self.query_one("#no_auth_notice").display = False
        self.query_one("#no_auth_actions").display = False
        self.call_after_refresh(self.refresh_bindings)

    def _hide_detail_section(self) -> None:
        # Detail-only sections are wrapped in .settings_section cards;
        # collapse the whole card so the empty curved border doesn't render.
        for widget_id in _DETAIL_SECTIONS:
            self.query_one(f"#{widget_id}").display = False

    def _show_detail_section(self) -> None:
        for widget_id in _DETAIL_SECTIONS:
            self.query_one(f"#{widget_id}").display = True
        self.call_after_refresh(self.refresh_bindings)

    def _hide_create_form(self) -> None:
        self.query_one("#create_team_form").display = False
        self.call_after_refresh(self.refresh_bindings)

    def _show_create_form(self) -> None:
        self._close_forms_except("create_team_form")
        self.query_one("#create_team_form").display = True
        self.call_after_refresh(self.refresh_bindings)
        self.query_one("#input_team_name", Input).value = ""
        self.query_one("#input_team_name", Input).focus()

    def _hide_invite_form(self) -> None:
        self.query_one("#invite_form").display = False
        self.call_after_refresh(self.refresh_bindings)

    def _show_invite_form(self) -> None:
        self._close_forms_except("invite_form")
        self.query_one("#invite_form").display = True
        self.call_after_refresh(self.refresh_bindings)
        self.query_one("#input_invite_email", Input).value = ""
        role_select = self.query_one("#select_invite_role", Select)
        # Reset to "member" and gate the Admin option behind owner status.
        role_select.set_options(self._role_options_for_caller())
        role_select.value = "member"
        self.query_one("#input_invite_email", Input).focus()

    def _hide_change_role_form(self) -> None:
        self.query_one("#change_role_form").display = False
        self.call_after_refresh(self.refresh_bindings)

    def _hide_share_server_form(self) -> None:
        self.query_one("#share_server_form").display = False
        self.call_after_refresh(self.refresh_bindings)
        self.query_one("#share_empty_actions").display = False
        self._refresh_onboarding_strip()

    def _show_share_server_form(self, instances: list[dict]) -> None:
        """Open the share-server form populated with the user's instances.

        Builds Select options from the merged AWS + custom server list. Each
        option's label is the instance's human name (id fallback) annotated
        with the hostname so the user can disambiguate similarly-named rows;
        the value is the instance id so we can look up the source dict on
        submit without depending on label collision behaviour.
        """
        self._close_forms_except("share_server_form")
        form = self.query_one("#share_server_form")
        form.display = True
        self.call_after_refresh(self.refresh_bindings)
        # The form opens at the foot of the servers card: bring it into view
        # once laid out, so its fields and Share are not below the fold.
        self.call_after_refresh(form.scroll_visible, animate=False)
        # Clear any stale connection-detail input from a previous open so the
        # pre-fill from the next-selected instance always wins.
        self.query_one("#input_share_username", Input).value = ""
        self.query_one("#input_share_port", Input).value = ""
        # Shown again for a server with both a public and a private address.
        self.query_one("#select_share_address", Select).display = False
        self.query_one("#share_address_note", Static).display = False
        select = self.query_one("#select_share_instance", Select)
        candidates, _, _ = share_candidates(instances, self._shared_servers)
        by_id = {str(row.get("id")): row for row in candidates}
        options = [(Text(self._share_option_label(by_id[key])), key)
                   for _label, key in self._build_share_options(candidates)]
        self.query_one("#share_empty_actions").display = not bool(options)
        self._refresh_onboarding_strip()
        if not options:
            select.set_options([(tr("(no servers available)"), Select.BLANK)])
            select.value = Select.BLANK
            self.notify(tr("No servers available to share."), severity="warning")
            return
        select.set_options(options)
        # Default to the first instance with a usable hostname.
        select.value = options[0][1]
        self._prefill_share_connection_inputs(options[0][1])
        select.focus()

    def _prefill_share_connection_inputs(self, instance_id: str) -> None:
        """Pre-populate the username / port inputs from the selected instance.

        Custom servers carry ``username`` and ``port`` directly on the instance
        dict (see ``CustomServerService.to_instance_dict``); AWS instances do
        not. Leaving inputs blank → backend receives null/22 default, which the
        consumer's CLI will then fall back on per the cloud-specific default.
        """
        instances = self._share_inventory()
        instance = next((i for i in instances if str(i.get("id")) == instance_id), None)
        if instance is None:
            return
        defaults = self._share_defaults(instance)
        username = defaults.get("username") or ""
        port = defaults.get("port")
        displayed = username
        if self.app.demo_mode and self.app.redaction_service and username:
            displayed = self.app.redaction_service.redact_username(username)
        self._share_form_username = (username, displayed)
        self.query_one("#input_share_username", Input).value = displayed
        self.query_one("#input_share_port", Input).value = str(port) if port and port != 22 else ""
        self._prefill_share_address(instance, defaults)

    def _prefill_share_address(self, instance: dict, defaults: dict) -> None:
        """Offer the public or the private address of a server that has both, and say which suits."""
        select = self.query_one("#select_share_address", Select)
        note = self.query_one("#share_address_note", Static)
        public, private = address_choices(instance)
        select.display = note.display = bool(private)
        if not private:
            return
        select.set_options([
            (Text(tr("Public address ({address})", address=self._display_server_address(public))), "public"),
            (Text(tr("Private address ({address})", address=self._display_server_address(private))), "private"),
        ])
        behind_bastion = defaults.get(SHARE_ADDRESS) == private
        select.value = "private" if behind_bastion else "public"
        note.update(Text(
            tr("Your connection rules reach this server through a bastion, so its private address is "
               "chosen: members need the same rule (push it with the team config).")
            if behind_bastion else
            tr("Members connect to the address you share. Choose the private one if they reach the "
               "server through a bastion.")
        ))

    def _share_defaults(self, instance: dict) -> dict:
        """Share only a server's own login or an explicitly matched rule login."""
        from servonaut.services.team_sharing import server_share_defaults

        return server_share_defaults(getattr(self.app, "connection_service", None), instance)

    def _share_inventory(self) -> list[dict]:
        rows = real_fleet_rows(self.app)
        if rows is None:
            self.notify(UNRESOLVED_MESSAGE, severity="error", markup=False)
            return []
        return rows

    def _share_option_label(self, instance: dict) -> str:
        name = self._display_server_name(instance.get("name") or instance.get("id") or "?")
        host = self._display_server_address(server_address(instance))
        return f"{name} ({host})"

    def on_select_changed(self, event: Select.Changed) -> None:
        """React to share-form instance switches by re-prefilling connection inputs."""
        if event.select.id != "select_share_instance":
            return
        value = event.value
        if value == Select.BLANK or not isinstance(value, str):
            return
        self._prefill_share_connection_inputs(value)

    @staticmethod
    def _build_share_options(instances: list[dict]) -> List[Tuple[str, str]]:
        """Return (label, instance_id) pairs for instances with a routable IP.

        Instances with neither public nor private IP are dropped — the backend
        requires ``hostname`` and we don't want a Select entry that's guaranteed
        to fail on submit.
        """
        options: List[Tuple[str, str]] = []
        for instance in share_candidates(instances, [])[0]:
            instance_id = instance.get("id")
            if not instance_id:
                continue
            hostname = instance.get("public_ip") or instance.get("private_ip")
            if not hostname:
                continue
            name = instance.get("name") or instance_id
            label = f"{name} ({hostname})"
            options.append((label, str(instance_id)))
        return options

    def _show_change_role_form(self, member: dict) -> None:
        self._close_forms_except("change_role_form")
        form = self.query_one("#change_role_form")
        form.display = True
        self.call_after_refresh(self.refresh_bindings)
        email = self._member_display_email(member)
        display_email = (
            self.app.redaction_service.scrub_stream(email)
            if self.app.demo_mode and self.app.redaction_service
            else email
        )
        self.query_one("#change_role_header", Static).update(
            Text(tr("Change role: {email}", email=terminal_safe(display_email)), style="bold")
        )
        role_select = self.query_one("#select_change_role", Select)
        role_select.set_options(self._role_options_for_caller())
        current_role = member.get("role", "member")
        # Owner rows must not be editable via this form (server 400s anyway).
        role_select.value = current_role if current_role in {"admin", "member", "viewer"} else "member"
        role_select.focus()

    # ------------------------------------------------------------------
    # Role / permission helpers
    # ------------------------------------------------------------------

    def _can_manage_members(self) -> bool:
        """Owner or admin on the currently-viewed team."""
        return (self._current_team_role or "").lower() in _MANAGE_MEMBERS_ROLES

    def _can_manage_admins(self) -> bool:
        """Only owners can promote/demote admins."""
        return (self._current_team_role or "").lower() in _MANAGE_ADMINS_ROLES

    def _role_options_for_caller(self) -> List[Tuple[str, str]]:
        """Available roles for the current caller — drop Admin for non-owners."""
        if self._can_manage_admins():
            return list(_ROLE_OPTIONS)
        return [(label, value) for label, value in _ROLE_OPTIONS if value != "admin"]

    def _refresh_member_buttons(self) -> None:
        """Show/hide mutation buttons based on caller's role on the team."""
        can_manage = self._can_manage_members()
        for btn_id in ("btn_invite", "btn_change_role", "btn_resend", "btn_copy_url", "btn_remove"):
            self.query_one(f"#{btn_id}").display = can_manage
        # Share Server / Share All require MANAGE_MEMBERS too.
        self.query_one("#btn_share").display = can_manage
        self.query_one("#btn_share_all").display = can_manage
        self.query_one("#btn_bind_shared_key").display = can_manage and bool(getattr(self.app, "vault_available", False))
        self.query_one("#btn_remove_server").display = can_manage
        self.query_one("#btn_remove_servers").display = can_manage
        # Push Current = admin-only on the backend (hasAdminAccess). Pull is
        # readable by any member, so it stays visible regardless.
        self.query_one("#btn_push_config").display = can_manage
        if not can_manage:
            # Hide any open forms that the caller can't action anyway.
            self._hide_invite_form()
            self._hide_change_role_form()
            self._hide_share_server_form()
        self._refresh_onboarding_strip()
        self.call_after_refresh(self.refresh_bindings)

    def _refresh_onboarding_strip(self) -> None:
        strip = self.query_one("#team_onboarding_strip")
        share_open = self.query_one("#share_server_form").display is True
        vault_ready = bool(getattr(self.app, "vault_available", False))
        if (
            not self._has_team_detail
            or not self._can_manage_members()
            or not vault_ready
            or self._onboarding_dismissed
            or share_open
        ):
            strip.display = False
            return
        text = self.query_one("#team_onboarding_text", Static)
        go_btn = self.query_one("#btn_team_onboarding_go", Button)
        if not self._shared_servers:
            has_local = bool(real_fleet_rows(self.app))
            if not has_local:
                self._onboarding_action = "add_custom"
                text.update(tr("Next step: add a custom server or refresh cloud servers to share with this team."))
                go_btn.label = action_label(tr("Add custom server"), "g")
            else:
                self._onboarding_action = "share"
                text.update(tr("Next step: share a server with your team, then bind a team vault SSH key."))
                go_btn.label = action_label(tr("Share server"), "g")
            strip.display = True
            return
        unbound = any(self._is_unbound(row) for row in self._shared_servers)
        if unbound:
            self._onboarding_action = "bind"
            text.update(tr("Next step: bind a team vault SSH key so members connect without manual key files."))
            go_btn.label = action_label(tr("Bind vault key"), "g")
            strip.display = True
            return
        strip.display = False

    # ------------------------------------------------------------------
    # Member field helpers (handle backend GET shape variance)
    # ------------------------------------------------------------------

    @staticmethod
    def _member_display_email(member: dict) -> str:
        """Extract a human-readable label for a member row.

        Backend ``GET /teams/{slug}`` returns ``invitation_email`` on every row
        (pending and accepted), plus an optional ``user`` object with ``name``.
        Older shapes used ``email`` directly — we tolerate both.
        """
        return _member_address(member) or trc("member without a name", "unknown")

    @staticmethod
    def _format_seat_line(team: dict, members: list[dict]) -> str:
        """Render the "Seats: used / cap" indicator under the team name.

        Backend semantics (PR #66):
          - ``max_seats`` is derived live from the owner's Stripe Teams
            subscription seat_count, NOT the stale Team column.
          - ``used`` = accepted + pending (both reserve a seat).
          - When the owner has no active sub, ``max_seats`` is 0; we render a
            no-subscription notice so the user knows why every invite 402s.
        """
        used = len(members)
        cap = team.get("max_seats") or 0
        if cap <= 0:
            return tr("Seats: {used} (no active Teams subscription)", used=used)
        return tr("Seats: {used} / {cap}", used=used, cap=cap)

    @staticmethod
    def _format_status(member: dict) -> str:
        """Derive Status from ``is_accepted`` + ``invitation_expires_at``."""
        if member.get("is_accepted"):
            return tr("Active")
        expires = member.get("invitation_expires_at")
        if not expires:
            return tr("Invited")
        try:
            expires_dt = datetime.fromisoformat(expires.replace("Z", "+00:00"))
            remaining = expires_dt - datetime.now(timezone.utc)
            days = remaining.days
            if remaining.total_seconds() <= 0:
                return tr("Invited (expired)")
            if days >= 1:
                return tr("Invited (expires in {days}d)", days=days)
            hours = max(int(remaining.total_seconds() // 3600), 1)
            return tr("Invited (expires in {hours}h)", hours=hours)
        except (ValueError, AttributeError):
            return tr("Invited")

    # ------------------------------------------------------------------
    # Async workers
    # ------------------------------------------------------------------

    async def _load_teams(self) -> None:
        team_svc = getattr(self.app, "team_service", None)
        if team_svc is None:
            self.query_one("#team_workspace_summary", Static).update(tr("Team service is unavailable."))
            self.notify(tr("Team service not available."), severity="warning")
            return
        indicator = self.query_one("#team_list_busy", BusyIndicator)
        indicator.start(tr("Loading teams…"))
        try:
            teams = await team_svc.list_teams()
            from servonaut.screens._team_share import set_cached_teams

            set_cached_teams(self.app, team_svc, teams or [])
            self._populate_teams_table(teams)
        except ClientUpdateRequiredError as exc:
            logger.warning("Teams list refused (426): %s", exc)
            self.query_one("#team_workspace_summary", Static).update(Text(str(exc)))
            self.notify(str(exc), severity="warning", timeout=10, markup=False)
        except Exception as exc:
            logger.error("Failed to load teams: %s", exc)
            self.query_one("#team_workspace_summary", Static).update(tr("Could not load teams. Check the error notification for details."))
            self.notify(tr("Failed to load teams: {error}", error=exc), severity="error", markup=False)
        finally:
            indicator.stop()

    async def _load_team_detail(self, slug: str) -> None:
        team_svc = getattr(self.app, "team_service", None)
        if team_svc is None or self._current_team_slug not in (None, slug):
            return
        keep_view = self._current_team_slug == slug and self._has_team_detail
        positions = [(table, table.cursor_coordinate, table.scroll_offset)
                     for table in self.query(DataTable)] if keep_view else []
        if keep_view:
            self._team_load_generation += 1
            self._loaded_team_slug = None
            self._render_team_header(tr("Refreshing team details…"))
        else:
            self._invalidate_team_detail(slug)
        generation = self._team_load_generation
        indicator = self.query_one("#team_detail_busy", BusyIndicator)
        indicator.start(tr("Loading team details…"))
        try:
            team = await team_svc.get_team(slug)
            members = team.get("members", [])
            servers = await team_svc.list_shared_servers(slug)
            try:
                configs = await team_svc.list_team_configs(slug)
            except Exception:
                if keep_view:
                    raise
                logger.warning("Could not load shared configurations", exc_info=True)
                configs = []
            if generation != self._team_load_generation:
                return
            self._members, self._shared_servers, self._team_configs = members, servers, configs
            self._current_team_role = team.get("role") or self._team_roles.get(slug) or self._infer_caller_role(members)
            self._populate_members_table(members)
            self._populate_servers_table(servers)
            self._list_shared_servers(self._team_record(slug, team), servers)
            self._populate_configs_table(configs)
            self._hide_push_config_form()
            self._hide_pull_config_form()
            self._current_team_name = team.get("name", slug)
            self._team_seat_line = self._format_seat_line(team, members)
            self._has_team_detail = True
            self._loaded_team_slug = slug
            self._render_team_header()
            self._show_detail_section()
            self._restore_table_positions(positions)
            self._refresh_member_buttons()
            await self._show_agent_rules(slug, team, servers)
        except ClientUpdateRequiredError as exc:
            if generation != self._team_load_generation:
                return
            indicator.stop()
            self._loaded_team_slug = None
            if keep_view:
                self._render_team_header(str(exc))
            else:
                self._invalidate_team_detail(slug)
            self.notify(str(exc), severity="warning", timeout=10, markup=False)
        except Exception as exc:
            if generation != self._team_load_generation:
                return
            indicator.stop()
            self._loaded_team_slug = None
            if keep_view:
                self._render_team_header(tr("Could not refresh. Showing the last view; refresh before making server changes."))
            else:
                self._invalidate_team_detail(slug)
            logger.error("Failed to load team detail", exc_info=True)
            self.notify(tr("Failed to load team: {error}", error=exc), severity="error", markup=False)
        finally:
            if generation == self._team_load_generation:
                indicator.stop()

    def _render_team_header(self, status: str = "") -> None:
        name = terminal_safe(self._current_team_name or self._current_team_slug or "")
        if self.app.demo_mode and self.app.redaction_service:
            name = self.app.redaction_service.redact_name(name)
        text = Text.assemble((tr("Team: {name}", name=name), "bold"), f"\n{self._team_seat_line}")
        if self._has_team_detail:
            role = (_role_name(self._current_team_role) if self._current_team_role else "") or tr("Unknown")
            summary = tr(
                "Your role: {role}   Members: {members}   "
                "Shared servers: {servers}   Config versions: {versions}",
                role=role, members=len(self._members),
                servers=len(self._shared_servers), versions=len(self._team_configs),
            )
            text.append(f"\n{summary}")
        if status:
            text.append(f"\n{status}")
        self.query_one("#team_header", Static).update(text)

    def _restore_table_positions(self, positions: list) -> None:
        for table, cursor, offset in positions:
            if table.row_count:
                table.move_cursor(row=min(cursor.row, table.row_count - 1), column=cursor.column)
                self.call_after_refresh(table.scroll_to, x=offset.x, y=offset.y, animate=False, force=True)

    def _invalidate_team_detail(self, slug: str) -> int:
        self._team_load_generation += 1
        self._current_team_slug = slug
        self._has_team_detail = False
        self._loaded_team_slug = None
        self._current_team_role = None
        self._shared_servers = []
        self._rendered_servers = []
        self._last_server_col_widths = None
        self._members = []
        self._team_configs = []
        for selector in ("#servers_table", "#members_table", "#configs_table"):
            self.query_one(selector, DataTable).clear()
        self._hide_invite_form()
        self._hide_change_role_form()
        self._hide_share_server_form()
        self._hide_push_config_form()
        self._hide_pull_config_form()
        if not self._server_busy:
            self._hide_detail_section()
        self._refresh_member_buttons()
        return self._team_load_generation

    async def _show_agent_rules(self, slug: str, team: dict, servers: list[dict]) -> None:
        """Show what agents may do on the team's servers: what this device has, then fresh.

        Without the app's refresher (no team service) only the rules this
        device has are shown.
        """
        from servonaut.services.shared_servers import team_id_text
        from servonaut.services.team_policy import team_policy_store

        refresher = getattr(self.app, "team_policy", None)
        store = refresher.store if refresher is not None else team_policy_store()
        if self.app.demo_mode and self.app.redaction_service:
            # Server names are identifiers, as in the servers table.
            redact = self.app.redaction_service.redact_name
            servers = [dict(server, name=redact(str(server.get("name") or ""))) for server in servers]

        row = self._team_record(slug, team)
        # By id: another team may have used this slug before a rename.
        team_id = team_id_text(row) or None

        def show() -> None:
            self._render_agent_rules(agent_rules_view(
                slug, store.status(slug, team_id), servers, self._current_team_role,
            ))

        show()
        if refresher is None:
            return
        # Never raises: a failed fetch shows as the readonly fallback.
        await refresher.refresh([row])
        show()

    def _render_agent_rules(self, view: dict) -> None:
        """Show *view* (``team_rules_view.agent_rules_view``) in the agent rules card."""
        lines = agent_rules_lines(view)
        if self.app.demo_mode and self.app.redaction_service:
            lines = [self.app.redaction_service.scrub_stream(line) for line in lines]
        body = [markup_literal(line) for line in lines]
        if not view["in_force"]:
            # The fallback (and why) is the line that matters.
            body[0] = f"[$text-warning]{body[0]}[/$text-warning]"
        elif view["unusable_pattern"]:
            body = [
                f"[$text-warning]{line}[/$text-warning]" if raw.startswith("No command can run")  # not-ui: service text
                else line
                for raw, line in zip(lines, body)
            ]
        body[-1] = f"[dim]{body[-1]}[/dim]"
        self.query_one("#agent_rules_body", Static).update("\n".join(body))

    def _team_record(self, slug: str, team: dict) -> dict:
        """Team *slug* as the team list describes it, filled in from its detail *team*.

        Its id and the caller's role must reach the shared rows: Auto-bind,
        Use Vault Key and the team agent rules read them there.
        """
        record = dict(self._teams_by_slug.get(slug) or {})
        record["slug"] = slug
        if not record.get("id") and team.get("id"):
            record["id"] = team.get("id")
        record["name"] = team.get("name") or record.get("name") or slug
        if self._current_team_role:
            record["role"] = self._current_team_role
        return record

    def _list_shared_servers(self, team: dict, servers: list[dict]) -> None:
        """Make *team*'s shared servers in the server list the ones listed here.

        *team* is the full team record (``_team_record``). The other teams'
        shared servers stay as they are.
        """
        from servonaut.screens._demo_resolve import replace_instances
        from servonaut.services.shared_servers import shared_row

        slug = team["slug"]
        # The real records (the list shows them redacted in demo mode).
        current = getattr(self.app, "_instances_pristine", None)
        if not isinstance(current, list):
            current = list(getattr(self.app, "instances", None) or [])
        others = [
            row for row in current
            if row.get("is_shared") is True and row.get("team_slug") != slug
        ]
        replace_instances(
            self.app, "shared",
            others + [shared_row(server, team) for server in servers if isinstance(server, dict)],
        )

    def _selected_shared_row(self) -> Optional[dict]:
        """The server-list row of the shared server selected in the table, after saying why not."""
        from servonaut.screens._demo_resolve import real_instance_id

        if not self._shared_servers:
            self.notify(tr("This team shares no servers yet."), severity="warning")
            return None
        index = self.query_one("#servers_table", DataTable).cursor_row
        if not 0 <= index < len(self._shared_servers):
            self.notify(tr("Select a shared server first."), severity="warning")
            return None
        server_id = str(self._shared_servers[index].get("id") or "")
        for row in getattr(self.app, "instances", None) or []:
            if (
                row.get("is_shared") is True
                and row.get("team_slug") == self._current_team_slug
                and real_instance_id(self.app, row.get("id")) == server_id
            ):
                return row
        self.notify(
            tr("That server is not in the server list yet: open the team again."),
            severity="warning",
        )
        return None

    def _action_connect_shared_server(self) -> None:
        """Open the selected shared server's actions and start an SSH session to it."""
        from servonaut.screens.server_actions import ServerActionsScreen

        row = self._selected_shared_row()
        if row is None:
            return
        screen = ServerActionsScreen(row)
        self.app.push_screen(screen)
        # The connect action runs once the screen has mounted.
        self.app.call_later(screen.action_action_3)

    def _infer_caller_role(self, members: list[dict]) -> Optional[str]:
        """Fallback when GET /teams/{slug} omits a top-level ``role`` field.

        Walks the member list looking for the authenticated user's row.
        """
        auth_svc = getattr(self.app, "auth_service", None)
        my_id = getattr(auth_svc, "user_id", None) if auth_svc else None
        my_email = getattr(auth_svc, "user_email", None) if auth_svc else None
        for member in members:
            user = member.get("user") or {}
            if my_id and str(user.get("id")) == str(my_id):
                return member.get("role")
            if my_email and member.get("invitation_email") == my_email:
                return member.get("role")
        return None

    async def _do_create_team(self, name: str) -> None:
        team_svc = getattr(self.app, "team_service", None)
        if team_svc is None:
            return
        try:
            await team_svc.create_team(name)
            from servonaut.screens._team_share import clear_cached_teams

            clear_cached_teams(self.app)
            self._hide_create_form()
            self.notify(tr("Team '{team}' created.", team=name), severity="information", markup=False)
            await self._load_teams()
        except APIError as exc:
            # 403 from POST /api/v1/teams has two distinct messages from backend:
            # "Only Teams-plan subscribers can create a team workspace..." and
            # "You already own a team workspace...". Both are user-actionable —
            # surface the message verbatim rather than the generic stringified exc.
            logger.error("Failed to create team: %s", exc.message)
            self.notify(exc.message, severity="error", timeout=10, markup=False)
        except Exception as exc:
            logger.error("Failed to create team: %s", exc)
            self.notify(tr("Failed to create team: {error}", error=exc), severity="error", markup=False)

    async def _do_invite_member(self, slug: str, email: str, role: str) -> None:
        team_svc = getattr(self.app, "team_service", None)
        if team_svc is None:
            return
        try:
            response = await team_svc.invite_member(slug, email, role)
            self._hide_invite_form()
            self._notify_invite_outcome(email, response, action="Invite")
            await self._load_team_detail(slug)
        except APIError as exc:
            self._notify_member_write_error(
                exc, fallback=lambda error: tr("Failed to invite member: {error}", error=error),
            )
        except Exception as exc:
            logger.error("Failed to invite member: %s", exc)
            self.notify(tr("Failed to invite member: {error}", error=exc), severity="error", markup=False)

    async def _do_resend_invite(self, slug: str, member_id: str, email: str) -> None:
        team_svc = getattr(self.app, "team_service", None)
        if team_svc is None:
            return
        try:
            response = await team_svc.resend_invite(slug, member_id)
            self._notify_invite_outcome(email, response, action="Resend")
            await self._load_team_detail(slug)
        except APIError as exc:
            self._notify_member_write_error(
                exc, fallback=lambda error: tr("Failed to resend invite: {error}", error=error),
            )
        except Exception as exc:
            logger.error("Failed to resend invite: %s", exc)
            self.notify(tr("Failed to resend invite: {error}", error=exc), severity="error", markup=False)

    def _notify_member_write_error(self, exc: APIError, *, fallback: Callable[[str], str]) -> None:
        """Render a context-aware notification for invite/resend API errors.

        Backend may now return:
          - 402 — team owner's Teams subscription has lapsed
          - 422 — seat cap reached
          - 4xx — any other validation failure (already a member, bad email, …)
        For 402 we steer to the billing page when the caller IS the owner, and
        to "ask the owner" when they're not. The server's `message` is always
        user-readable so we surface it verbatim with appended actionable hint.
        """
        logger.error("Member write failed (%s): %s", exc.status, exc.message)
        if isinstance(exc, ClientUpdateRequiredError):
            self.notify(exc.message, severity="warning", timeout=12, markup=False)
            return
        if exc.status == 402:
            if self._can_manage_admins():
                # Owner sees the direct billing CTA.
                notice = tr(
                    "{message} Manage your subscription at {url}.",
                    message=exc.message, url=billing_url(),
                )
            else:
                notice = tr("{message} Ask the team owner to renew the Teams subscription.", message=exc.message)
            self.notify(notice, severity="warning", timeout=12, markup=False)
            return
        if exc.status == 422:
            self.notify(
                tr("{message} Remove an existing member, or upgrade the seat cap.", message=exc.message),
                severity="warning",
                timeout=12,
                markup=False,
            )
            return
        # All other 4xx — show the server's message rather than the wrapped repr.
        self.notify(fallback(exc.message), severity="error", markup=False)

    async def _do_remove_member(self, slug: str, member_id: str, email: str) -> None:
        team_svc = getattr(self.app, "team_service", None)
        if team_svc is None:
            return
        try:
            from servonaut.screens._team_share import clear_cached_teams

            await team_svc.remove_member(slug, member_id)
            clear_cached_teams(self.app)
            self.notify(tr("Removed {email}.", email=email), severity="information", markup=False)
            await self._load_team_detail(slug)
        except Exception as exc:
            logger.error("Failed to remove member: %s", exc)
            self.notify(tr("Failed to remove member: {error}", error=exc), severity="error", markup=False)

    async def _do_update_role(self, slug: str, member_id: str, email: str, role: str) -> None:
        team_svc = getattr(self.app, "team_service", None)
        if team_svc is None:
            return
        try:
            from servonaut.screens._team_share import clear_cached_teams

            await team_svc.update_role(slug, member_id, role)
            clear_cached_teams(self.app)
            self._hide_change_role_form()
            changed = _ROLE_CHANGED.get(role)
            self.notify(
                changed(email) if changed
                else tr("{email} is now {role}.", email=email, role=role.capitalize()),
                severity="information", markup=False,
            )
            await self._load_team_detail(slug)
        except Exception as exc:
            logger.error("Failed to update role: %s", exc)
            self.notify(tr("Failed to update role: {error}", error=exc), severity="error", markup=False)

    def _notify_invite_outcome(self, email: str, response: dict, *, action: str) -> None:
        """Render a context-aware notification for invite/resend responses.

        The backend returns ``email_sent: bool`` — when ``False`` the row was
        persisted with a valid token but mailer delivery failed. Steer the
        user toward "Copy URL" rather than silently claiming success.
        """
        if isinstance(response, dict) and response.get("email_sent") is False:
            if action == "Invite":  # not-ui: action id
                notice = tr(
                    "Invite recorded for {email} — email delivery failed. "
                    "Use 'Copy URL' to share the link manually.",
                    email=email,
                )
            else:
                notice = tr(
                    "Resend recorded for {email} — email delivery failed. "
                    "Use 'Copy URL' to share the link manually.",
                    email=email,
                )
            self.notify(notice, severity="warning", timeout=10, markup=False)
        else:
            notice = (
                tr("Invite sent to {email}.", email=email) if action == "Invite"  # not-ui: action id
                else tr("Invite resent to {email}.", email=email)
            )
            self.notify(notice, severity="information", markup=False)

    async def _do_push_server(self, slug: str, server_data: dict) -> None:
        team_svc = getattr(self.app, "team_service", None)
        if team_svc is None:
            return
        try:
            await team_svc.push_server(slug, server_data)
            self._hide_share_server_form()
            self.notify(
                tr("Server '{server}' shared with team.", server=server_data.get("name", "")),
                severity="information",
                markup=False,
            )
            await self._load_team_detail(slug)
            if (
                getattr(self.app, "vault_available", False)
                and getattr(self.app, "vault_command_service", None) is not None
            ):
                self.app.call_later(
                    self._offer_post_share_bind,
                    slug,
                    str(server_data.get("hostname") or ""),
                    str(server_data.get("name") or ""),
                )
        except ClientUpdateRequiredError as exc:
            logger.error("Failed to share server (%s): %s", exc.status, exc.message)
            self.notify(exc.message, severity="warning", timeout=12, markup=False)
        except APIError as exc:
            logger.error("Failed to share server (%s): %s", exc.status, exc.message)
            # Backend 409 example: "A server with this hostname is already shared."
            self.notify(tr("Failed to share server: {error}", error=exc.message), severity="error", markup=False)
        except Exception as exc:
            logger.error("Failed to share server: %s", exc)
            self.notify(tr("Failed to share server: {error}", error=exc), severity="error", markup=False)

    # ------------------------------------------------------------------
    # Table population
    # ------------------------------------------------------------------

    def _populate_teams_table(self, teams: list[dict]) -> None:
        table = self.query_one("#teams_table", DataTable)
        table.clear()

        def _s(x: str) -> str:
            # Team names are identifiers — use redact_name for deterministic substitution.
            if self.app.demo_mode and self.app.redaction_service:
                return self.app.redaction_service.redact_name(x)
            return x

        self._team_roles.clear()
        self._teams_by_slug.clear()
        owned_count = 0
        for team in teams:
            slug = team.get("slug", "")
            role = (team.get("role") or "").lower()
            if slug:
                self._team_roles[slug] = role
                self._teams_by_slug[slug] = dict(team)
            if role == "owner":
                owned_count += 1
            table.add_row(
                cell(terminal_safe(_s(team.get("name", "")))),
                cell(_role_name(role)),
                cell(terminal_safe(team.get("member_count", ""))),
                key=slug,
            )
        # Backend caps team creation at one-team-per-Teams-subscription. Hide
        # the CTA when we know the user already owns one — server still 403s
        # if they bypass the UI.
        self.query_one("#btn_create_team").display = owned_count == 0
        self.call_after_refresh(self.refresh_bindings)
        self.query_one("#team_workspace_summary", Static).update(
            trn(
                "{count} team available. Select a team and choose View team.",
                "{count} teams available. Select a team and choose View team.",
                count=len(teams),
            )
            if teams else tr("No teams yet. Create a team or ask a team owner to invite you.")
        )

    def _populate_members_table(self, members: list[dict]) -> None:
        table = self.query_one("#members_table", DataTable)
        table.clear()

        def _s(x: str) -> str:
            if self.app.demo_mode and self.app.redaction_service:
                return self.app.redaction_service.scrub_stream(x)
            return x

        for member in members:
            table.add_row(
                cell(terminal_safe(_s(self._member_display_email(member)))),
                cell(_role_name(member.get("role", ""))),
                self._format_status(member),
            )

    def _populate_configs_table(self, configs: list[dict]) -> None:
        """Render the Shared Configs version list.

        Backend ordering is latest-first; we render as-received. Description
        truncated to 40 chars to keep the row readable in narrow terminals;
        the full text shows in the push/pull preview.
        """
        table = self.query_one("#configs_table", DataTable)
        table.clear()

        def _s(x: str) -> str:
            # Descriptions are user-typed free text — scrub in demo mode.
            if self.app.demo_mode and self.app.redaction_service:
                return self.app.redaction_service.scrub_stream(x)
            return x

        for cfg in configs:
            version = cfg.get("version", "?")
            description = terminal_safe(cfg.get("description") or "")[:40]
            pushed_by = terminal_safe(self._config_author(cfg))
            if self.app.demo_mode and self.app.redaction_service:
                pushed_by = self.app.redaction_service.redact_name(pushed_by)
            created = (cfg.get("created_at") or "")[:10]  # YYYY-MM-DD portion
            table.add_row(cell(str(version)), cell(_s(description)), cell(created), cell(pushed_by), key=str(cfg.get("id", "")))

    def _config_author(self, config: dict) -> str:
        author = config.get("pushed_by")
        if isinstance(author, dict):
            return str(author.get("name") or author.get("display_name") or author.get("email") or tr("Unknown member"))
        if config.get("pushed_by_name"):
            return str(config["pushed_by_name"])
        for member in self._members:
            user = member.get("user") or {}
            user_id = user.get("id", member.get("user_id"))
            if user_id is not None and str(user_id) == str(author):
                return str(user.get("name") or user.get("email") or self._member_display_email(member))
        if isinstance(author, str) and author and not author.isdecimal():
            return author
        return tr("Former member") if author is not None else tr("Unknown member")

    def _hide_push_config_form(self) -> None:
        self.query_one("#push_config_form").display = False
        self.call_after_refresh(self.refresh_bindings)

    def _hide_pull_config_form(self) -> None:
        self.query_one("#pull_config_form").display = False
        self.call_after_refresh(self.refresh_bindings)
        self.query_one("#pull_config_refused_actions").display = False

    def _show_push_config_form(self) -> None:
        """Open the push form with every custom server listed and none ticked.

        Only the custom servers the user ticks are pushed. Connection
        profiles, connection rules and scan rules go out whole, so the
        profiles are listed by name and bastion host for review.
        """
        config_manager = getattr(self.app, "config_manager", None)
        config = config_manager.get() if config_manager is not None else None
        if config is None:
            self.notify(tr("Local config not available."), severity="error")
            return
        servers = list(config.custom_servers)
        self._push_server_names = [server.name for server in servers]
        self._render_push_config_servers(servers, selected=set())
        self._render_push_config_preview(config)
        self.query_one("#input_push_description", Input).value = ""
        self._close_forms_except("push_config_form")
        form = self.query_one("#push_config_form")
        form.display = True
        self.call_after_refresh(self.refresh_bindings)
        if servers:
            self.query_one("#push_config_servers", SelectionList).focus()
        else:
            self.query_one("#input_push_description", Input).focus()
        # The form opens at the foot of the page: bring all of it into view once
        # it is laid out, so the summary and Push are not below the fold.
        self.call_after_refresh(form.scroll_visible, top=True, animate=False)

    def _render_push_config_servers(self, servers: list, *, selected: set) -> None:
        """List the custom servers by name and host, ticking the ones named in *selected*."""
        demo = self.app.demo_mode and self.app.redaction_service

        def _name(x: str) -> str:
            return self.app.redaction_service.redact_name(x) if demo else x

        def _host(x: str) -> str:
            return self.app.redaction_service.scrub_stream(x) if demo else x

        names = [_name(server.name) for server in servers]
        # Names padded to the longest one, so the hosts line up in a column.
        width = max((cell_len(name) for name in names), default=0)
        # Pushing one of these would hide the team's row from members behind
        # a copy without the team's key: say so, and never tick it for them.
        shared = set(shared_custom_servers(servers, self._team_shared_servers()))
        listing = self.query_one("#push_config_servers", SelectionList)
        listing.clear_options()
        listing.add_options([
            Selection(
                f"{markup_literal(name + ' ' * (width - cell_len(name)))}  [dim]{markup_literal(_host(server.host))}[/dim]"
                + (f"  [dim]{tr('(already shared, with the team key)')}[/dim]"
                   if server.name in shared else ""),
                server.name,
                server.name in selected,
            )
            for name, server in zip(names, servers)
        ])
        if servers:
            listing.highlighted = 0  # so Space ticks the first row straight away
        listing.display = bool(servers)
        self.query_one("#push_config_server_actions").display = bool(servers)
        self.query_one("#push_config_servers_label", Static).update(
            tr("[bold]Custom servers[/bold] [dim]— only the ticked ones are shared[/dim]")
            if servers
            else tr("[dim]No custom servers in your config.[/dim]")
        )

    def _team_shared_servers(self) -> list[dict]:
        """The shared servers of the team on screen, or none while another team's are loaded."""
        if self._loaded_team_slug != self._current_team_slug:
            return []
        return list(self._shared_servers)

    def _names_for_display(self, names: list[str], limit: int = 8) -> str:
        """*names* as plain text, demo-safe, the first *limit* of them."""
        demo = self.app.demo_mode and self.app.redaction_service
        shown = [self.app.redaction_service.redact_name(name) if demo else name for name in names[:limit]]
        text = trc("between items of a list", ", ").join(terminal_safe(str(name)) for name in shown)
        if len(names) <= limit:
            return text
        return trn("{names} and {count} more", "{names} and {count} more", count=len(names) - limit, names=text)

    def _push_selected_servers(self) -> list[str]:
        """Names of the custom servers ticked in the push form."""
        return list(self.query_one("#push_config_servers", SelectionList).selected)

    def _render_push_config_preview(self, config) -> None:
        """Show what Push sends with the current ticks: profiles, counts, stripped paths."""
        from servonaut.services.team_config_subset import build_shareable_subset

        payload, summary = build_shareable_subset(
            config, custom_servers=self._push_selected_servers()
        )
        demo = self.app.demo_mode and self.app.redaction_service

        def _name(x: str) -> str:
            return self.app.redaction_service.redact_name(x) if demo else x

        def _host(x: str) -> str:
            return self.app.redaction_service.scrub_stream(x) if demo else x

        profiles = payload["connection_profiles"]
        if profiles:
            names = [_name(profile["name"]) for profile in profiles]
            width = max(cell_len(name) for name in names)
            lines = [tr("[bold]Connection profiles[/bold] [dim]— all of them are shared[/dim]")]
            lines += [
                f"  • {markup_literal(name + ' ' * (width - cell_len(name)))}  "
                f"[dim]{markup_literal(_host(self._profile_route(profile)))}[/dim]"
                for name, profile in zip(names, profiles)
            ]
        else:
            lines = [tr("[dim]No connection profiles in your config.[/dim]")]
        self.query_one("#push_config_profiles", Static).update("\n".join(lines))

        preview = tr(
            "Will share: [bold]{servers}[/bold] of {total} custom servers, "
            "[bold]{profiles}[/bold] connection profiles, "
            "[bold]{rules}[/bold] connection rules, "
            "[bold]{scans}[/bold] scan rules.",
            servers=summary["custom_servers"], total=len(self._push_server_names),
            profiles=summary["connection_profiles"], rules=summary["connection_rules"],
            scans=summary["scan_rules"],
        )
        if summary["stripped_paths"]:
            warning = tr(
                "[$text-warning]{total} local SSH key path(s) will be "
                "stripped — teammates must re-bind them locally.[/$text-warning]",
                total=summary["stripped_paths"],
            )
            preview = f"{preview}\n{warning}"
        self.query_one("#push_config_preview", Static).update(preview)

    @staticmethod
    def _profile_route(profile: dict) -> str:
        """How a connection profile reaches its servers, as the push sends it."""
        bastion = profile.get("bastion_host") or ""
        if bastion:
            user = profile.get("bastion_user") or ""
            return tr("bastion {host}", host=f"{user}@{bastion}" if user else bastion)
        if profile.get("proxy_command"):
            return tr("proxy command {command}", command=profile["proxy_command"])
        return tr("no bastion")

    def on_selection_list_selected_changed(self, event: SelectionList.SelectedChanged) -> None:
        """Keep the push preview in step with the ticked custom servers."""
        if event.selection_list.id != "push_config_servers":
            return
        config_manager = getattr(self.app, "config_manager", None)
        config = config_manager.get() if config_manager is not None else None
        if config is not None:
            self._render_push_config_preview(config)

    @staticmethod
    def _refused_options_lines(options: list) -> list[str]:
        """The pull preview's lines on SSH options that need the member's approval."""
        if not options:
            return []
        lines = [
            trn(
                "This team configuration sets {count} SSH option that runs programs on this "
                "computer. Servonaut will not use it, and connections that need it are refused, "
                "until you allow it in Settings > Connections.",
                "This team configuration sets {count} SSH options that run programs on this "
                "computer. Servonaut will not use them, and connections that need them are refused, "
                "until you allow each one in Settings > Connections.",
                count=len(options),
            )
        ]
        lines.extend(
            "  • " + markup_literal(terminal_safe(f"{item['where']}: {item['option']}"))
            for item in options[:5]
        )
        if len(options) > 5:
            more = trn("and {count} more", "and {count} more", count=len(options) - 5)
            lines.append(f"  {more}")
        return lines

    def _team_for_options(self) -> dict:
        """The team on screen, as ``apply_team_config`` records it."""
        record = dict(self._teams_by_slug.get(self._current_team_slug) or {})
        return {
            "id": record.get("id"), "slug": self._current_team_slug,
            "name": getattr(self, "_current_team_name", None) or record.get("name"),
        }

    def _show_pull_config_form(self, remote_payload: dict) -> None:
        from servonaut.services.team_config_subset import diff_against_local
        config_manager = getattr(self.app, "config_manager", None)
        config = config_manager.get() if config_manager is not None else None
        if config is None:
            self.notify(tr("Local config not available."), severity="error")
            return
        diff = diff_against_local(config, remote_payload, shared_servers=self._team_shared_servers())
        lines = [tr("Pull will replace these sections (current → after):")]
        for section in ("connection_profiles", "connection_rules", "scan_rules", "custom_servers"):
            d = diff[section]
            if d["local"] == d["after"]:
                line = tr(
                    "{section}: [$text-success]no change[/$text-success]",
                    section=_SECTION_NAME[section],
                )
            else:
                line = tr(
                    "{section}: [bold]{before} → {after}[/bold]",
                    section=_SECTION_NAME[section], before=d["local"], after=d["after"],
                )
            lines.append(f"  • {line}")
            removed = diff["removed"][section]
            if removed:
                note = tr("Removes yours: {names}", names=markup_literal(self._names_for_display(removed)))
                lines.append(f"      [dim]{note}[/dim]")
        skipped = diff["skipped_custom_servers"]
        if skipped:
            lines.append(tr(
                "Not added, the team already shares it (members connect with the team key): {names}",
                names=markup_literal(self._names_for_display(skipped)),
            ))
        if diff["kept_key_paths"]:
            kept_note = trn(
                "{count} entry keeps your own SSH key path: a team config never carries key paths.",
                "{count} entries keep your own SSH key paths: a team config never carries key paths.",
                count=diff["kept_key_paths"],
            )
            lines.append(f"  {kept_note}")
        lines.extend(self._refused_options_lines(diff["refused_options"]))
        self.query_one("#pull_config_preview", Static).update("\n".join(lines))
        self.query_one("#pull_config_refused_actions").display = bool(diff["refused_options"])
        self._pending_pull_payload = remote_payload
        self._close_forms_except("pull_config_form")
        form = self.query_one("#pull_config_form")
        form.display = True
        self.call_after_refresh(self.refresh_bindings)

    @staticmethod
    def _shared_key_status(server: dict, *, redactor: Any = None) -> str:
        if (server.get("ssh_ca") or {}).get("enrolled"):
            return "SSH CA"  # not-ui: product name
        binding = server.get("credential_binding")
        if isinstance(binding, dict) and binding.get("source") == "servonaut_vault":
            raw_label = str(
                binding.get("key_name")
                or binding.get("item_name")
                or binding.get("label")
                or binding.get("name")
                or ""
            ).strip()
            if raw_label and redactor is not None:
                raw_label = redactor.redact_key_name(raw_label)
            key_label = terminal_safe(raw_label) if raw_label else ""
            return tr("Bound: {key}", key=key_label) if key_label else tr("Bound")
        return tr("Not bound")

    @staticmethod
    def _is_unbound(server: dict) -> bool:
        """True when the server has neither SSH CA enrolment nor a vault key binding."""
        if (server.get("ssh_ca") or {}).get("enrolled"):
            return False
        binding = server.get("credential_binding")
        return not (isinstance(binding, dict) and binding.get("source") == "servonaut_vault")

    def _plan_server_columns(
        self, raw_rows: list[tuple[str, str, str, str]], available: int,
    ) -> tuple[tuple[int, int, int, int], bool]:
        headers = (tr("Name"), tr("Hostname"), tr("Region"), tr("Vault key"))
        widths = [
            max([cell_len(headers[i])] + [cell_len(row[i]) for row in raw_rows])
            for i in range(4)
        ]
        natural_total = sum(widths) + 8
        if available < 35 or natural_total <= available:
            return (widths[0], widths[1], widths[2], widths[3]), False

        budget = max(sum(cell_len(h) for h in headers), available - 8)
        shrink_stages = (
            (1, 15), (0, 14), (3, 12), (2, 10),
            (2, 6), (3, 9), (1, 10), (0, 6),
            (1, 8), (0, 4),
        )
        for col_idx, floor in shrink_stages:
            overflow = sum(widths) - budget
            if overflow <= 0:
                break
            lowest = min(widths[col_idx], floor)
            widths[col_idx] -= min(overflow, widths[col_idx] - lowest)
        return (widths[0], widths[1], widths[2], widths[3]), True

    def _raw_server_rows(
        self, servers: list[dict], redactor: Any = None,
    ) -> list[tuple[str, str, str, str]]:
        rows: list[tuple[str, str, str, str]] = []
        for server in servers:
            name = terminal_safe(server.get("name", ""))
            # Server names are identifiers — use redact_name for deterministic substitution.
            if redactor is not None:
                name = redactor.redact_name(name)
            # Backend field is "hostname"; tolerate legacy "host" key for back-compat.
            host = terminal_safe(server.get("hostname") or server.get("host", ""))
            # Hostnames may be IPs or DNS names — scrub_stream handles both.
            if redactor is not None:
                host = redactor.scrub_stream(host)
            region = terminal_safe(server.get("region", "") or "")
            vault_status = self._shared_key_status(server, redactor=redactor)
            rows.append((name, host, region, vault_status))
        return rows

    def _replan_servers_table(self) -> None:
        if (
            not self._rendered_servers
            or self.has_class("-chat-replace")
            or not self.query_one("#team_management_container").display
        ):
            return
        table = self.query_one("#servers_table", DataTable)
        available = plannable_width(table) if isinstance(table, DataTable) else 0
        if available < 35:
            return
        redactor = (
            self.app.redaction_service
            if (self.app.demo_mode and self.app.redaction_service)
            else None
        )
        raw_rows = self._raw_server_rows(self._rendered_servers, redactor)
        widths, _ = self._plan_server_columns(raw_rows, available)
        if widths != self._last_server_col_widths:
            self._populate_servers_table(self._rendered_servers)

    def _populate_servers_table(self, servers: list[dict]) -> None:
        self._rendered_servers = list(servers)
        table = self.query_one("#servers_table", DataTable)
        redactor = None
        if self.app.demo_mode and self.app.redaction_service:
            redactor = self.app.redaction_service
        raw_rows = self._raw_server_rows(servers, redactor)
        available = plannable_width(table) if isinstance(table, DataTable) else 0
        widths, needs_fit = self._plan_server_columns(raw_rows, available)
        self._last_server_col_widths = widths

        if isinstance(table, DataTable):
            saved_row = table.cursor_row
            table.clear(columns=True)
            table.add_columns(tr("Name"), tr("Hostname"), tr("Region"), tr("Vault key"))
        else:
            saved_row = 0
            table.clear()

        for row in raw_rows:
            if needs_fit:
                formatted = tuple(cell(cut(val, widths[idx])) for idx, val in enumerate(row))
            else:
                formatted = tuple(cell(val) for val in row)
            table.add_row(*formatted)

        if isinstance(table, DataTable) and table.row_count:
            table.move_cursor(row=min(max(saved_row, 0), table.row_count - 1))

    # ------------------------------------------------------------------
    # Button handler
    # ------------------------------------------------------------------

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if self._server_busy:
            event.stop()
            return
        button_id = event.button.id

        if button_id == "btn_create_team":
            self._show_create_form()

        elif button_id == "btn_view_team":
            self._action_view_team()

        elif button_id == "btn_save_team":
            self._submit_create_team()

        elif button_id == "btn_cancel_create_team":
            self._hide_create_form()

        elif button_id == "btn_invite":
            if self._current_team_slug:
                self._show_invite_form()
            else:
                self.notify(tr("Select a team first."), severity="warning")

        elif button_id == "btn_send_invite":
            self._submit_invite_member()

        elif button_id == "btn_cancel_invite":
            self._hide_invite_form()

        elif button_id == "btn_remove":
            self._action_remove_member()

        elif button_id == "btn_resend":
            self._action_resend_invite()

        elif button_id == "btn_copy_url":
            self._action_copy_accept_url()

        elif button_id == "btn_change_role":
            self._action_change_role()

        elif button_id == "btn_save_role":
            self._submit_change_role()

        elif button_id == "btn_cancel_change_role":
            self._hide_change_role_form()

        elif button_id == "btn_connect_shared":
            self._action_connect_shared_server()

        elif button_id == "btn_share":
            self._action_share_server()

        elif button_id == "btn_share_all":
            self._action_share_all_servers()

        elif button_id == "btn_bind_shared_key":
            self._action_bind_shared_key()

        elif button_id == "btn_team_open_login":
            from servonaut.screens.login import LoginScreen

            self.app.switch_screen(LoginScreen())

        elif button_id == "btn_team_onboarding_go":
            self._action_onboarding_go()

        elif button_id == "btn_team_onboarding_dismiss":
            self._onboarding_dismissed = True
            self._refresh_onboarding_strip()

        elif button_id == "btn_team_add_custom":
            self._open_custom_servers_add()

        elif button_id == "btn_team_conn_settings":
            self._open_connection_settings()

        elif button_id == "btn_remove_server":
            self._action_remove_shared_server()

        elif button_id == "btn_remove_servers":
            self._action_remove_shared_servers()

        elif button_id == "btn_confirm_share":
            self._submit_share_server()

        elif button_id == "btn_cancel_share":
            self._hide_share_server_form()

        elif button_id == "btn_push_config":
            self._action_push_config()

        elif button_id == "btn_confirm_push_config":
            self._submit_push_config()

        elif button_id == "btn_push_servers_all":
            self.query_one("#push_config_servers", SelectionList).select_all()

        elif button_id == "btn_push_servers_none":
            self.query_one("#push_config_servers", SelectionList).deselect_all()

        elif button_id == "btn_cancel_push_config":
            self._hide_push_config_form()

        elif button_id == "btn_pull_config":
            self._action_pull_config()

        elif button_id == "btn_confirm_pull_config":
            self._submit_pull_config()

        elif button_id == "btn_cancel_pull_config":
            self._hide_pull_config_form()
            self._pending_pull_payload = None

        elif button_id == "btn_back":
            self.action_back()

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------

    def _action_view_team(self) -> None:
        table = self.query_one("#teams_table", DataTable)
        row = table.cursor_row
        # Retrieve slug from row key
        try:
            row_key = table.get_row_at(row)
        except Exception:
            self.notify(tr("No team selected."), severity="warning")
            return

        # Use DataTable coordinate to get the slug key
        cell_key = table.coordinate_to_cell_key(table.cursor_coordinate)
        slug = cell_key.row_key.value if cell_key and cell_key.row_key else None
        if not slug:
            self.notify(tr("No team selected."), severity="warning")
            return

        if slug != self._current_team_slug or not self._has_team_detail:
            self._invalidate_team_detail(slug)
        self.run_worker(
            self._load_team_detail(slug),
            exclusive=True,
            name="load_team_detail",
        )

    def _submit_create_team(self) -> None:
        name = self.query_one("#input_team_name", Input).value.strip()
        if not name:
            self.notify(tr("Team name is required."), severity="error")
            self.query_one("#input_team_name", Input).focus()
            return
        self.run_worker(self._do_create_team(name), exclusive=True, name="create_team")

    def _submit_invite_member(self) -> None:
        if not self._current_team_slug:
            self.notify(tr("No team selected."), severity="warning")
            return
        if not self._can_manage_members():
            self.notify(tr("Only owners and admins can invite members."), severity="warning")
            return
        email = self.query_one("#input_invite_email", Input).value.strip()
        role_value = self.query_one("#select_invite_role", Select).value
        role = role_value if isinstance(role_value, str) else "member"
        if not email:
            self.notify(tr("Email is required."), severity="error")
            self.query_one("#input_invite_email", Input).focus()
            return
        self.run_worker(
            self._do_invite_member(self._current_team_slug, email, role),
            exclusive=True,
            name="invite_member",
        )

    def _selected_member(self) -> Optional[dict]:
        """Return the member dict for the currently-highlighted members table row."""
        table = self.query_one("#members_table", DataTable)
        row = table.cursor_row
        if row is None or row < 0 or row >= len(self._members):
            return None
        return self._members[row]

    def _action_remove_member(self) -> None:
        if not self._current_team_slug:
            self.notify(tr("Select a team first."), severity="warning")
            return
        if not self._can_manage_members():
            self.notify(tr("Only owners and admins can remove members."), severity="warning")
            return

        member = self._selected_member()
        if member is None:
            self.notify(tr("No member selected."), severity="warning")
            return

        if (member.get("role") or "").lower() == "owner":
            self.notify(tr("The owner cannot be removed."), severity="warning")
            return

        email = self._member_display_email(member)
        member_id = member.get("id", "")
        if not member_id:
            self.notify(tr("Cannot resolve member id; refresh the team and try again."), severity="error")
            return

        slug = self._current_team_slug
        consequences = [tr("Member will lose access to all shared servers")]
        if getattr(self.app, "vault_available", False):
            consequences.append(tr(
                "Member will lose access to your team vault, if there is one. "
                "The keys they could open are then listed there under Exposures."
            ))

        async def _confirm_and_remove() -> None:
            confirmed = await self.app.push_screen_wait(
                ConfirmActionScreen(
                    title=tr("Remove member"),
                    description=message_content(
                        tr("Remove [bold]{email}[/bold] from the team?", email="${email}"), email=email,
                    ),
                    consequences=consequences,
                    confirm_text=_member_address(member) or "unknown",  # not-ui: typed to confirm
                    action_label=tr("Remove"),
                    severity="warning",
                )
            )
            if confirmed:
                await self._do_remove_member(slug, member_id, email)

        self.run_worker(_confirm_and_remove(), exclusive=True, name="remove_member")

    def _action_resend_invite(self) -> None:
        if not self._current_team_slug:
            self.notify(tr("Select a team first."), severity="warning")
            return
        if not self._can_manage_members():
            self.notify(tr("Only owners and admins can resend invites."), severity="warning")
            return
        member = self._selected_member()
        if member is None:
            self.notify(tr("No member selected."), severity="warning")
            return
        if member.get("is_accepted"):
            self.notify(tr("This member has already accepted — nothing to resend."), severity="warning")
            return
        member_id = member.get("id", "")
        if not member_id:
            self.notify(tr("Cannot resolve member id; refresh the team and try again."), severity="error")
            return
        email = self._member_display_email(member)
        self.run_worker(
            self._do_resend_invite(self._current_team_slug, member_id, email),
            exclusive=True,
            name="resend_invite",
        )

    def _action_copy_accept_url(self) -> None:
        member = self._selected_member()
        if member is None:
            self.notify(tr("No member selected."), severity="warning")
            return
        if member.get("is_accepted"):
            self.notify(tr("This member has already accepted."), severity="warning")
            return
        accept_url = member.get("accept_url")
        if not accept_url:
            # accept_url is only populated for owners/admins on pending rows.
            if not self._can_manage_members():
                self.notify(tr("Only owners and admins can copy accept URLs."), severity="warning")
            else:
                self.notify(
                    tr("No accept URL available — refresh the team or resend the invite first."),
                    severity="warning",
                )
            return
        try:
            self.app.copy_to_clipboard(accept_url)
        except Exception as exc:  # noqa: BLE001
            logger.warning("copy_to_clipboard failed: %s", exc)
            self.notify(tr("Could not copy to clipboard: {error}", error=exc), severity="error", markup=False)
            return
        email = self._member_display_email(member)
        self.notify(
            tr("Accept URL for {email} copied to clipboard.", email=email), severity="information", markup=False,
        )

    def _action_change_role(self) -> None:
        if not self._current_team_slug:
            self.notify(tr("Select a team first."), severity="warning")
            return
        if not self._can_manage_members():
            self.notify(tr("Only owners and admins can change roles."), severity="warning")
            return
        member = self._selected_member()
        if member is None:
            self.notify(tr("No member selected."), severity="warning")
            return
        if (member.get("role") or "").lower() == "owner":
            self.notify(tr("The owner role cannot be changed via the API."), severity="warning")
            return
        if (member.get("role") or "").lower() == "admin" and not self._can_manage_admins():
            self.notify(tr("Only the owner can demote an admin."), severity="warning")
            return
        self._show_change_role_form(member)

    def _submit_change_role(self) -> None:
        if not self._current_team_slug:
            self.notify(tr("Select a team first."), severity="warning")
            return
        member = self._selected_member()
        if member is None:
            self.notify(tr("No member selected."), severity="warning")
            return
        member_id = member.get("id", "")
        if not member_id:
            self.notify(tr("Cannot resolve member id; refresh the team and try again."), severity="error")
            return
        role_value = self.query_one("#select_change_role", Select).value
        new_role = role_value if isinstance(role_value, str) else "member"
        # Server-side: only owners can assign 'admin'; mirror as a floor.
        if new_role == "admin" and not self._can_manage_admins():
            self.notify(tr("Only the owner can assign the admin role."), severity="warning")
            return
        email = self._member_display_email(member)
        self.run_worker(
            self._do_update_role(self._current_team_slug, member_id, email, new_role),
            exclusive=True,
            name="update_role",
        )

    def _action_share_server(self) -> None:
        """Open the share-server picker form."""
        if self._server_busy:
            return
        if not self._current_team_slug:
            self.notify(tr("Select a team first."), severity="warning")
            return
        if not self._can_manage_members():
            self.notify(tr("Only owners and admins can share servers."), severity="warning")
            return
        instances = self._share_inventory()
        if not instances:
            self.notify(tr("No servers available to share."), severity="warning")
            return
        self._show_share_server_form(instances)

    def _open_custom_servers_add(self) -> None:
        from servonaut.screens.custom_servers import CustomServersScreen

        self.app.push_screen(
            CustomServersScreen(open_add_form=True),
            callback=lambda _res: self._refresh_after_custom_add(),
        )

    def _refresh_after_custom_add(self) -> None:
        if not self.is_attached:
            return
        if self.query_one("#share_server_form").display:
            instances = self._share_inventory()
            if instances:
                self._show_share_server_form(instances)
                return
        self._refresh_onboarding_strip()

    def _open_connection_settings(self) -> None:
        open_settings = getattr(self.app, "open_settings_screen", None)
        if callable(open_settings):
            open_settings("connections")
            return
        from servonaut.screens.settings import SettingsScreen

        self.app.push_screen(SettingsScreen(initial_panel="connections"))

    def _action_onboarding_go(self) -> None:
        if self._onboarding_action == "add_custom":
            self._open_custom_servers_add()
        elif self._onboarding_action == "bind":
            unbound_index = next(
                (i for i, row in enumerate(self._shared_servers) if self._is_unbound(row)),
                None,
            )
            if unbound_index is not None:
                self.query_one("#servers_table", DataTable).move_cursor(row=unbound_index)
            self._action_bind_shared_key()
        else:
            self._action_share_server()

    def _matching_own_row(self, shared_row: dict) -> Optional[dict]:
        from servonaut.services.shared_servers import own_twin

        twin = own_twin(shared_row, real_fleet_rows(self.app) or [])
        return dict(twin) if twin is not None else None

    def _offer_post_share_bind(self, slug: str, hostname: str, name: str) -> None:
        if not self.is_attached or self.app.screen is not self or self._server_busy:
            return
        if self._current_team_slug != slug:
            return
        if (
            not getattr(self.app, "vault_available", False)
            or getattr(self.app, "vault_command_service", None) is None
        ):
            return
        from servonaut.screens._demo_resolve import real_instance_id

        match_idx = next(
            (
                i
                for i, s in enumerate(self._shared_servers)
                if (s.get("hostname") == hostname or s.get("host") == hostname)
                and (not name or s.get("name") == name)
                and self._is_unbound(s)
            ),
            None,
        )
        if match_idx is None:
            return
        server_id = str(self._shared_servers[match_idx].get("id") or "")
        row = next(
            (
                r
                for r in getattr(self.app, "instances", None) or []
                if r.get("is_shared") is True
                and r.get("team_slug") == slug
                and real_instance_id(self.app, r.get("id")) == server_id
            ),
            None,
        )
        if row is None:
            return
        label = self._display_server_name(self._shared_servers[match_idx].get("name") or hostname)
        self.app.push_screen(
            _TeamBindPromptModal(label),
            callback=lambda confirmed: self._start_bind_row(row) if confirmed else None,
        )

    def _action_bind_shared_key(self) -> None:
        if self._server_busy or self._binding_shared_key:
            return
        if not self._current_team_slug:
            self.notify(tr("Select a team first."), severity="warning")
            return
        if not self._can_manage_members():
            self.notify(tr("Only owners and admins can bind team vault keys."), severity="warning")
            return
        row = self._selected_shared_row()
        if row is None:
            return
        self._start_bind_row(row)

    def _start_bind_row(self, row: dict) -> None:
        if self._binding_shared_key:
            return
        if refuse_unresolved(self.app, row):
            return
        self.run_worker(self._bind_shared_server_row(row), group="vault", exclusive=True)

    async def _bind_shared_server_row(self, row: dict) -> None:
        service = getattr(self.app, "vault_command_service", None)
        if service is None:
            self.notify(tr("Vault services are unavailable."), severity="warning", markup=False)
            return
        if refuse_unresolved(self.app, row):
            return
        from servonaut.screens.server_actions import VaultBindingModal

        real = connection_instance(self.app, row)
        own = self._matching_own_row(real)
        self._binding_shared_key = True
        try:
            bind_btn = self.query_one("#btn_bind_shared_key", Button)
        except Exception:
            bind_btn = None
        if bind_btn is not None:
            bind_btn.disabled = True
        try:
            values = await self.app.push_screen_wait(VaultBindingModal(service, real, own_instance=own))
            if not values:
                return
            indicator = None
            try:
                indicator = self.query_one("#team_servers_busy", BusyIndicator)
                indicator.start(tr("Binding team vault SSH key…"))
            except Exception:
                pass
            try:
                result = await apply_vault_binding(self.app, service, real, values, own=own)
            except Exception as exc:
                self.notify(tr("Vault key binding failed: {error}", error=format_vault_bind_error(exc)), severity="error", markup=False)
                return
            finally:
                if indicator is not None:
                    indicator.stop()
            remember_team_vault_binding(self.app, real, result)
            self.notify(tr("Team vault SSH key bound."), markup=False)
            if self._current_team_slug:
                await self._load_team_detail(self._current_team_slug)
        finally:
            self._binding_shared_key = False
            if bind_btn is not None and bind_btn.is_mounted:
                bind_btn.disabled = self._server_busy

    def _action_push_config(self) -> None:
        """Open the push-config form. Only owners/admins reach this button."""
        if not self._current_team_slug:
            self.notify(tr("Select a team first."), severity="warning")
            return
        if not self._can_manage_members():
            self.notify(tr("Only owners and admins can push team configs."), severity="warning")
            return
        self._show_push_config_form()

    def _submit_push_config(self) -> None:
        if not self._current_team_slug:
            self.notify(tr("Select a team first."), severity="warning")
            return
        if not self._can_manage_members():
            self.notify(tr("Only owners and admins can push team configs."), severity="warning")
            return
        config_manager = getattr(self.app, "config_manager", None)
        config = config_manager.get() if config_manager is not None else None
        if config is None:
            self.notify(tr("Local config not available."), severity="error")
            return
        from servonaut.services.team_config_subset import build_shareable_subset
        payload, _summary = build_shareable_subset(
            config, custom_servers=self._push_selected_servers()
        )
        description = self.query_one("#input_push_description", Input).value.strip() or None
        self.run_worker(
            self._do_push_config(self._current_team_slug, payload, description),
            exclusive=True,
            name="push_team_config",
        )

    async def _do_push_config(self, slug: str, payload: dict, description: Optional[str]) -> None:
        team_svc = getattr(self.app, "team_service", None)
        if team_svc is None:
            return
        try:
            result = await team_svc.push_team_config(slug, payload, description)
            self._hide_push_config_form()
            version = result.get("version", "?") if isinstance(result, dict) else "?"
            self.notify(tr("Pushed config version {version}.", version=version), severity="information", markup=False)
            await self._load_team_detail(slug)
        except ClientUpdateRequiredError as exc:
            logger.error("Push team config failed (%s): %s", exc.status, exc.message)
            self.notify(exc.message, severity="warning", timeout=12, markup=False)
        except APIError as exc:
            logger.error("Push team config failed (%s): %s", exc.status, exc.message)
            if exc.status == 403:
                self.notify(
                    tr("Only team owners and admins can push configs."),
                    severity="error",
                )
            else:
                self.notify(tr("Push failed: {error}", error=exc.message), severity="error", markup=False)
        except Exception as exc:  # noqa: BLE001
            logger.error("Push team config failed: %s", exc)
            self.notify(tr("Push failed: {error}", error=exc), severity="error", markup=False)

    def _action_pull_config(self) -> None:
        """Fetch the team's latest config and open the apply-confirmation form."""
        if not self._current_team_slug:
            self.notify(tr("Select a team first."), severity="warning")
            return
        self.run_worker(
            self._do_pull_config(self._current_team_slug),
            exclusive=True,
            name="pull_team_config",
        )

    async def _do_pull_config(self, slug: str) -> None:
        team_svc = getattr(self.app, "team_service", None)
        if team_svc is None:
            return
        try:
            latest = await team_svc.get_latest_team_config(slug)
        except ClientUpdateRequiredError as exc:
            logger.error("Pull team config failed (%s): %s", exc.status, exc.message)
            self.notify(exc.message, severity="warning", timeout=12, markup=False)
            return
        except APIError as exc:
            logger.error("Pull team config failed (%s): %s", exc.status, exc.message)
            self.notify(tr("Pull failed: {error}", error=exc.message), severity="error", markup=False)
            return
        except Exception as exc:  # noqa: BLE001
            logger.error("Pull team config failed: %s", exc)
            self.notify(tr("Pull failed: {error}", error=exc), severity="error", markup=False)
            return
        if latest is None:
            self.notify(tr("No team config has been pushed yet."), severity="warning")
            return
        config_data = latest.get("config_data") if isinstance(latest, dict) else None
        if not isinstance(config_data, dict):
            self.notify(tr("Team config payload is malformed; cannot apply."), severity="error")
            return
        # The fetch runs in the background: closing a form the user opened since
        # would drop what they typed and send their next letters to screen keys.
        if self._another_form_is_open("pull_config_form"):
            self.notify(tr("Close the open form, then pull again."), severity="warning")
            return
        # Surface the apply preview inline; user confirms via the form's Apply button.
        self._show_pull_config_form(config_data)

    def _submit_pull_config(self) -> None:
        """Apply the previously-fetched remote payload over the local config."""
        if self._pending_pull_payload is None:
            self.notify(tr("Click 'Pull latest' first to fetch the team config."), severity="warning")
            return
        config_manager = getattr(self.app, "config_manager", None)
        config = config_manager.get() if config_manager is not None else None
        if config is None or config_manager is None:
            self.notify(tr("Local config manager not available — cannot apply."), severity="error")
            return
        from servonaut.services.team_config_apply import apply_team_config
        payload = self._pending_pull_payload
        try:
            applied = apply_team_config(
                config, payload, shared_servers=self._team_shared_servers(),
                team=self._team_for_options(),
            )
            config_manager.save(config)
        except Exception as exc:  # noqa: BLE001
            logger.error("Apply team config failed: %s", exc)
            self.notify(tr("Apply failed: {error}", error=exc), severity="error", markup=False)
            return
        self._pending_pull_payload = None
        self._hide_pull_config_form()
        skipped, kept, refused = applied
        sentences = [
            trn(
                "Team config applied; {count} entry keeps your own SSH key path.",
                "Team config applied; {count} entries keep your own SSH key paths.",
                count=kept,
            )
            if kept else tr("Team config applied.")
        ]
        if refused:
            sentences.append(trn(
                "{count} SSH option from the team needs your approval before connections that "
                "use it work: Settings > Connections.",
                "{count} SSH options from the team need your approval before connections that "
                "use them work: Settings > Connections.",
                count=refused,
            ))
        if skipped:
            names = self._names_for_display(skipped)
            sentences.append(
                tr("Not added, the team already shares it (connect with the team key): {names}.", names=names)
                if len(skipped) == 1 else
                tr("Not added, the team already shares them (connect with the team key): {names}.", names=names)
            )
        sentences.append(tr("Restart Servonaut for connection-profile changes to take full effect."))
        self.notify(
            " ".join(sentences),
            severity="information",
            timeout=10,
            markup=False,
        )

    def _action_share_all_servers(self) -> None:
        """Offer every eligible instance not yet on the team, then share the ones confirmed.

        Eligible = has a hostname (public or private IP). Dedupe uses stable
        provider ids and unambiguous host/port matches. Nothing is
        sent until the user confirms the list in ShareServersConfirmModal.
        """
        if self._server_busy:
            return
        if not self._current_team_slug:
            self.notify(tr("Select a team first."), severity="warning")
            return
        if not self._can_manage_members():
            self.notify(tr("Only owners and admins can share servers."), severity="warning")
            return
        instances = self._share_inventory()
        if not instances:
            self.notify(tr("No servers available to share."), severity="warning")
            return

        candidates, skipped_existing, skipped_no_ip = share_candidates(instances, self._shared_servers)
        to_share = [self._share_defaults(instance) for instance in candidates]

        if not to_share:
            self.notify(
                tr(
                    "Nothing to share. Already shared: {shared}. No IP: {no_address}.",
                    shared=skipped_existing, no_address=skipped_no_ip,
                ),
                severity="information",
                markup=False,
            )
            return

        slug = self._current_team_slug
        self.app.push_screen(
            ShareServersConfirmModal(
                self._current_team_name or slug,
                to_share,
                skipped_existing=skipped_existing,
                skipped_no_address=skipped_no_ip,
            ),
            callback=partial(
                self._share_all_confirmed, slug, len(to_share), skipped_existing, skipped_no_ip
            ),
        )

    def _share_all_confirmed(
        self,
        slug: str,
        offered: int,
        skipped_existing: int,
        skipped_no_ip: int,
        chosen: Optional[list[dict]],
    ) -> None:
        """Share the servers ticked in Share All's confirmation; nothing when it was cancelled."""
        if not chosen:
            return
        if slug != self._loaded_team_slug or slug != self._current_team_slug:
            self.notify(tr("Team data changed or is refreshing. Reload the team and reopen Share all."), severity="warning")
            return
        self._start_server_operation(
            partial(self._do_share_all, slug, chosen, skipped_existing, skipped_no_ip,
                    left_out=offered - len(chosen)),
            tr("Preparing to share servers…"),
        )

    async def _do_share_all(
        self,
        slug: str,
        instances: list[dict],
        skipped_existing: int,
        skipped_no_ip: int,
        *,
        left_out: int = 0,
    ) -> None:
        team_svc = getattr(self.app, "team_service", None)
        if team_svc is None:
            return
        indicator = self.query_one("#team_servers_busy", BusyIndicator)
        def sharing(number: int, total: int) -> str:
            return trn(
                "Sharing {number}/{count} server…", "Sharing {number}/{count} servers…",
                count=total, number=number,
            )

        indicator.start(sharing(1, len(instances)))

        def progress(index: int, total: int, _result: ShareResult) -> None:
            indicator.start(sharing(min(index + 1, total), total))

        results = await team_svc.push_servers(slug, [share_payload(row) for row in instances], on_progress=progress)
        succeeded = sum(result.status == SHARED for result in results)
        private = {row[SHARE_ADDRESS] for row in instances if row.get(SHARE_ADDRESS)}
        shared_private = sum(
            result.status == SHARED and result.payload.get("hostname") in private for result in results
        )
        skipped_existing += sum(result.status == ALREADY_SHARED for result in results)
        failed = [f"{self._display_server_name(result.payload.get('name', ''))} ({result.error})"
                  for result in results if result.status == FAILED]

        parts = [trn("Shared {count}", "Shared {count}", count=succeeded)]
        if shared_private:
            parts.append(trn(
                "{count} under its private address (reached through a bastion)",
                "{count} under their private address (reached through a bastion)",
                count=shared_private,
            ))
        if left_out:
            parts.append(trn("left out {count}", "left out {count}", count=left_out))
        if skipped_existing:
            parts.append(trn("skipped {count} already shared", "skipped {count} already shared",
                             count=skipped_existing))
        if skipped_no_ip:
            parts.append(trn("skipped {count} without IP", "skipped {count} without IP", count=skipped_no_ip))
        if failed:
            parts.append(trn("failed {count}", "failed {count}", count=len(failed)))
        results_text = trc("between items of a list", ", ").join(parts)
        summary = tr("Share all: {results}.", results=results_text)
        severity = "warning" if failed else "information"
        self.notify(summary, severity=severity, timeout=12 if failed else 6, markup=False)
        if failed:
            for line in failed:
                logger.warning("Share All failure detail: %s", line)
            for line in failure_details(self.app, failed):
                self.notify(line, severity="error", markup=False)
        await self._load_team_detail(slug)
        if (
            succeeded > 0
            and getattr(self.app, "vault_available", False)
            and getattr(self.app, "vault_command_service", None) is not None
        ):
            shared_candidates = [
                (
                    str(result.payload.get("hostname") or result.payload.get("host") or ""),
                    str(result.payload.get("name") or ""),
                )
                for result in results
                if result.status == SHARED
            ]
            for host_cand, name_cand in shared_candidates:
                if any(
                    (s.get("hostname") == host_cand or s.get("host") == host_cand)
                    and (not name_cand or s.get("name") == name_cand)
                    and self._is_unbound(s)
                    for s in self._shared_servers
                ):
                    self.app.call_later(self._offer_post_share_bind, slug, host_cand, name_cand)
                    break

    def _submit_share_server(self) -> None:
        """Submit the share form: build payload from selected instance."""
        if self._server_busy:
            return
        if not self._current_team_slug:
            self.notify(tr("Select a team first."), severity="warning")
            return
        if not self._can_manage_members():
            self.notify(tr("Only owners and admins can share servers."), severity="warning")
            return
        selected_value = self.query_one("#select_share_instance", Select).value
        if selected_value == Select.BLANK or not isinstance(selected_value, str):
            self.notify(tr("Pick a server to share."), severity="warning")
            return
        instance = next(
            (i for i in self._share_inventory() if str(i.get("id")) == selected_value),
            None,
        )
        if instance is None:
            self.notify(tr("Selected server is no longer in your inventory; refresh and try again."), severity="error")
            return
        if instance.get("is_shared") is True or already_shared(instance, self._shared_servers):
            self.notify(tr("This server is already shared with the team."), severity="warning")
            return
        hostname = instance.get("public_ip") or instance.get("private_ip") or ""
        _public, private = address_choices(instance)
        if private and self.query_one("#select_share_address", Select).value == "private":
            hostname = private
        if not hostname:
            # Defensive — _build_share_options should have filtered this row out,
            # but the inventory may have changed since the form was opened.
            self.notify(
                tr(
                    "Instance '{server}' has no public or private IP — cannot share.",
                    server=instance.get("name", "?"),
                ),
                severity="warning",
                markup=False,
            )
            return
        # Read connection-detail inputs. Both optional — null/22 are the
        # backend defaults and the consumer's CLI applies a cloud-specific
        # username fallback when the stored value is null.
        username = self.query_one("#input_share_username", Input).value.strip()
        raw_username, displayed_username = self._share_form_username
        if username == displayed_username:
            username = raw_username
        port_raw = self.query_one("#input_share_port", Input).value.strip()
        port: Optional[int] = None
        if port_raw:
            try:
                port = int(port_raw)
            except ValueError:
                self.notify(tr("Port must be a number between 1 and 65535."), severity="error")
                return
            if not 1 <= port <= 65535:
                self.notify(tr("Port must be between 1 and 65535."), severity="error")
                return
        # Backend contract (Api/Team/SharedServerController::create):
        #   required: name, hostname
        #   optional: instance_id, region, tags, status, username, port
        server_data: dict = {
            "name": instance.get("name") or instance.get("id", ""),
            "hostname": hostname,
        }
        if instance.get("id"):
            server_data["instance_id"] = instance["id"]
        if instance.get("region"):
            server_data["region"] = instance["region"]
        if username:
            server_data["username"] = username
        if port is not None and port != 22:
            server_data["port"] = port
        self._start_server_operation(
            partial(self._do_push_server, self._current_team_slug, server_data), tr("Sharing the server…"),
        )

    def _start_server_operation(self, operation: Callable[[], Awaitable[None]], message: str) -> None:
        """Hold the screen's controls from the first click through the final reload."""
        if self._server_busy or self._binding_shared_key:
            return
        self._server_busy = True
        focused = self.focused
        # Only the team's own controls: the rail, the workspace controls and
        # the chat keep their state, and the hold refuses navigation instead.
        content = self.query_one(".workspace-content")
        controls = [(widget, widget.disabled) for widget in content.query("Button, DataTable, Select, Input")]
        for widget, _ in controls:
            widget.disabled = True
        indicator = self.query_one("#team_servers_busy", BusyIndicator)
        indicator.start(message)
        self.call_after_refresh(indicator.scroll_visible, animate=False)

        async def run() -> None:
            try:
                await operation()
            except Exception as exc:
                logger.exception("Shared server operation failed")
                self.notify(tr("Could not update the shared servers: {error}", error=exc), severity="error", markup=False)
            finally:
                indicator.stop()
                for widget, was_disabled in controls:
                    widget.disabled = was_disabled
                self._server_busy = False
                if focused is not None and focused.is_mounted:
                    self.call_after_refresh(focused.focus)

        self.run_worker(run(), group="team_servers", exclusive=True, name="team_servers")

    def _can_remove_servers(self) -> bool:
        if self._server_busy:
            return False
        if not self._current_team_slug:
            self.notify(tr("Select a team first."), severity="warning")
        elif self._loaded_team_slug != self._current_team_slug:
            self.notify(tr("Load the selected team's shared inventory first."), severity="warning")
        elif not self._can_manage_members():
            self.notify(tr("Only owners and admins can remove shared servers."), severity="warning")
        elif not self._shared_servers:
            self.notify(tr("No shared servers to remove."), severity="information")
        else:
            return True
        return False

    def _action_remove_shared_server(self) -> None:
        if not self._can_remove_servers():
            return
        row = self.query_one("#servers_table", DataTable).cursor_row
        if not 0 <= row < len(self._shared_servers):
            self.notify(tr("Select a shared server first."), severity="warning")
            return
        slug = self._current_team_slug
        server = dict(self._shared_servers[row])
        label = self._display_server_name(server.get("name") or tr("Unnamed server"))

        async def confirm() -> None:
            if await self.app.push_screen_wait(ConfirmActionScreen(
                tr("Remove shared server"),
                tr("Remove {server} from the team's shared inventory?", server=markup_literal(label)),
                [tr("remove this server from the team's shared inventory"),
                 tr("keep your local server and its configuration")],
                "REMOVE",  # not-ui: word the user types to confirm
                tr("Remove"), severity="warning",
            )):
                self._start_server_operation(
                    partial(self._do_remove_shared_servers, slug, [server]), tr("Removing the shared server…"),
                )

        self.run_worker(confirm(), group="team_server_confirm", exclusive=True)

    def _action_remove_shared_servers(self) -> None:
        if not self._can_remove_servers():
            return
        slug = self._current_team_slug
        servers = [dict(server) for server in self._shared_servers]

        def selected(indices: list[str] | None) -> None:
            if not indices:
                return
            if slug != self._current_team_slug:
                self.notify(tr("The selected team changed. Reopen removal and try again."), severity="warning")
                return
            if slug != self._loaded_team_slug:
                self.notify(tr("Team data is not current. Reload the team before retrying removal."), severity="warning")
                return
            chosen = [servers[int(index)] for index in indices]
            self._start_server_operation(partial(self._do_remove_shared_servers, slug, chosen), tr("Removing shared servers…"))

        self.app.push_screen(BulkActionModal(
            tr("Remove shared servers"),
            tr("Remove the selected servers from the team's shared inventory. Hosts and your local configuration stay in place."),
            [(str(index), f"{server.get('name') or '?'}  {server_address(server)}")
             for index, server in enumerate(servers)],
            action_label=tr("Remove"),
            confirm_text="REMOVE",  # not-ui: word the user types to confirm
            label_builder=lambda key: f"{self._display_server_name(servers[int(key)].get('name') or '?')}  "
                                      f"{self._display_server_address(server_address(servers[int(key)]))}",
        ), callback=selected)

    async def _do_remove_shared_servers(self, slug: str, servers: list[dict]) -> None:
        service = getattr(self.app, "team_service", None)
        if service is None:
            return
        removed = 0
        failures: list[str] = []
        for index, server in enumerate(servers, start=1):
            self.query_one("#team_servers_busy", BusyIndicator).start(trn(
                "Removing {number}/{count} shared server…", "Removing {number}/{count} shared servers…",
                count=len(servers), number=index,
            ))
            failure = await self._remove_one_shared_server(service, slug, server)
            if failure is None:
                removed += 1
            else:
                failures.append(failure)
        sentences = [tr("Removed {total} shared server(s).", total=removed)]
        if failures:
            sentences.append(tr("Failed: {total}.", total=len(failures)))
        self.notify(
            " ".join(sentences),
            severity="warning" if failures else "information", markup=False,
        )
        for failure in failure_details(self.app, failures):
            self.notify(failure, severity="error", markup=False)
        await self._load_team_detail(slug)

    async def _remove_one_shared_server(self, service: Any, slug: str, server: dict) -> str | None:
        name = self._display_server_name(server.get("name") or "")
        try:
            if slug != self._loaded_team_slug or slug != self._current_team_slug:
                logger.warning("Shared server removal refused: %s: the team's inventory changed", name)
                return tr("{server}: the selected team's inventory changed; reload and try again", server=name)
            server_id = str(server.get("id") or "")
            if not server_id:
                logger.warning("Shared server removal refused: %s: the shared server has no ID", name)
                return tr("{server}: the shared server has no ID; reload and try again", server=name)
            await service.remove_shared_server(slug, server_id)
        except APIError as exc:
            if exc.status == 404:
                try:
                    remaining = await service.list_shared_servers(slug)
                except Exception as check_error:
                    logger.warning("Shared server removal could not be checked: %s", name, exc_info=check_error)
                    return tr("{server}: the team's inventory could not be checked; reload and try again", server=name)
                if not any(str(row.get("id")) == server_id for row in remaining):
                    return None
            logger.warning("Shared server removal failed: %s: %s (HTTP %s)", name, exc.message, exc.status)
            return f"{name}: {exc.message}"
        except Exception as exc:
            logger.warning("Shared server removal failed: %s", name, exc_info=exc)
            return f"{name}: {exc}"
        return None

    def _display_server_name(self, name: object) -> str:
        label = terminal_safe(name)
        if self.app.demo_mode and self.app.redaction_service:
            return self.app.redaction_service.redact_name(label)
        return label

    def _display_server_address(self, address: str) -> str:
        if self.app.demo_mode and self.app.redaction_service:
            return self.app.redaction_service.redact_host(address)
        return terminal_safe(address)

    # ------------------------------------------------------------------
    # Binding actions
    # ------------------------------------------------------------------

    def action_back(self) -> None:
        if self._server_busy:
            return
        if self._close_open_form():
            return
        self.app.pop_screen()

    def _inline_forms(self) -> tuple:
        """(form id, hide method, table to refocus) for every inline form."""
        return (
            ("create_team_form", self._hide_create_form, "teams_table"),
            ("invite_form", self._hide_invite_form, "members_table"),
            ("change_role_form", self._hide_change_role_form, "members_table"),
            ("share_server_form", self._hide_share_server_form, "servers_table"),
            ("push_config_form", self._hide_push_config_form, "configs_table"),
            ("pull_config_form", self._hide_pull_config_form, "configs_table"),
        )

    def _another_form_is_open(self, form_id: str) -> bool:
        """True when an inline form other than *form_id* is displayed."""
        return any(
            other_id != form_id and self.query_one(f"#{other_id}").display
            for other_id, _hide, _table_id in self._inline_forms()
        )

    def _close_forms_except(self, keep_form_id: str) -> None:
        """Opening a form closes the others, so Ctrl+S has one submit to press."""
        for form_id, hide, _table_id in self._inline_forms():
            if form_id == keep_form_id or not self.query_one(f"#{form_id}").display:
                continue
            hide()
            if form_id == "pull_config_form":
                self._pending_pull_payload = None

    def _close_open_form(self) -> bool:
        """Close the open inline form like its Cancel; False when none is open."""
        for form_id, hide, table_id in self._inline_forms():
            # The detail forms stay "displayed" inside a hidden detail section.
            if not all(node.display for node in self.query_one(f"#{form_id}").ancestors_with_self):
                continue
            hide()
            if form_id == "pull_config_form":
                self._pending_pull_payload = None
            self.query_one(f"#{table_id}").focus()
            return True
        return False

    def navigation_hold_reason(self) -> str | None:
        return tr("Wait for the server changes to finish before leaving.") if self._server_busy else None
