"""SSH certificate authority status and audit screen."""
from __future__ import annotations

import asyncio
import base64
import logging
from collections.abc import Callable, Coroutine, Mapping, Sequence
from typing import Any

from rich.markup import escape
from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Footer, Input, Select, Static

from servonaut.screens._busy_work import BusyWork
from servonaut.screens._ca_text import audit_text, enroll_text, report_text, status_text
from servonaut.screens._compact_actions import sync_compact_buttons
from servonaut.services.vault.ca_enrollment import BREAK_GLASS_AUTHORIZED_KEYS, MANAGED_PATHS_SUMMARY
from servonaut.services.vault.display import terminal_safe
from servonaut.services.vault.errors import (
    NO_LOCAL_IDENTITY,
    SSH_CA_SWITCHED_OFF,
    is_feature_disabled,
    loggable_failure,
    vault_failure_reason,
)
from servonaut.widgets.action_button import ActionButton, ActionRow
from servonaut.widgets.busy_indicator import BusyIndicator
from servonaut.widgets.dialogs import DialogActions, DialogBody, DialogFrame, DialogNotificationSpace
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen

_CHOOSE_TEAM_STATUS = "Choose a team to inspect its CA status."
_NO_TEAMS_HINT = "You are not in a team yet: create or join one from Team management."
_NO_SERVERS_HINT = "No shared servers in this team yet: share one from Team management."
_EVERY_ENROLLED_SERVER_LABEL = "All enrolled servers (KRL delivery and scan only)"
_NO_BREAK_GLASS = "No break-glass key"


class _EveryEnrolledServer:
    """The server picker's explicit "every enrolled server" choice.

    A blank, loading or failed picker never means every server: KRL delivery
    and the break-glass scan reach all enrolled hosts only when this is chosen.
    """

    def __repr__(self) -> str:
        return "EVERY_ENROLLED_SERVER"


_EVERY_ENROLLED_SERVER = _EveryEnrolledServer()


def _fingerprint(public_line: str) -> str:
    """Compute a displayed OpenSSH fingerprint instead of trusting wire text."""
    try:
        from servonaut.services.vault.crypto import openssh_fingerprint
        parts = public_line.split()
        if len(parts) < 2:
            raise ValueError("missing public key")
        return openssh_fingerprint(base64.b64decode(parts[1], validate=True))
    except Exception:
        return "invalid public key"


logger = logging.getLogger(__name__)


class CaEnrollmentConfirmModal(ModalScreen[str]):
    """Show verified enrollment consequences before accepting a host name."""

    BINDINGS = [Binding("escape", "cancel", "Cancel", show=True)]
    AUTO_FOCUS = "#ca_confirm_host"

    def __init__(self, summary: Mapping[str, Any]) -> None:
        super().__init__(classes="dialog-screen")
        self._summary = summary

    def compose(self) -> ComposeResult:
        params = self._summary.get("params") if isinstance(self._summary.get("params"), Mapping) else {}
        server = params.get("server") if isinstance(params.get("server"), Mapping) else {}
        hostname = terminal_safe(server.get("hostname") or self._summary.get("hostname") or "")
        principals = params.get("principals_by_login") if isinstance(params.get("principals_by_login"), Mapping) else {}
        break_glass = params.get("break_glass") if isinstance(params.get("break_glass"), Mapping) else None
        kind = str(self._summary.get("kind") or params.get("kind") or "enroll")
        roles = self._summary.get("user_ca_roles") if isinstance(self._summary.get("user_ca_roles"), Mapping) else {}
        user_cas = [_fingerprint(str(key)) for key in params.get("user_ca_public_keys") or []]
        details = [
            f"Job: {kind}",
            f"Host: {hostname}",
            "User CA fingerprints: " + (", ".join(
                f"{fingerprint} ({roles.get(fingerprint, 'not a known team CA')})" for fingerprint in user_cas
            ) or "missing"),
            f"Host CA fingerprint: {_fingerprint(str(params.get('host_ca_public_key') or ''))}",
            f"Managed paths: {MANAGED_PATHS_SUMMARY}",
            (
                f"Break-glass: {break_glass.get('public_fingerprint') or break_glass.get('item_id')} for root, from "
                f"{', '.join(map(str, break_glass.get('from_cidrs') or [])) or 'anywhere'} "
                f"(appended to {BREAK_GLASS_AUTHORIZED_KEYS})"
                if break_glass else "Break-glass: none"
            ),
        ]
        details.extend(
            f"Login {terminal_safe(login)}: {', '.join(map(terminal_safe, values))}" for login, values in principals.items()
        )
        confirm_label = {"refresh": "Refresh host", "unenroll": "Unenroll"}.get(kind, "Enroll")
        yield SafeHeader()
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(f"[bold]Confirm SSH CA {escape(kind)}[/bold]"),
            body=DialogBody(*(Static(escape(detail)) for detail in details)),
            status=Input(placeholder=f"Type {hostname}", id="ca_confirm_host"),
            actions=DialogActions(Button("Cancel", id="ca_cancel"), Button(confirm_label, id="ca_confirm")),
            id="ca_confirm_modal",
            size="standard",
        )

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id == "ca_confirm_host":
            self.dismiss(event.value.strip())

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "ca_confirm":
            self.dismiss(self.query_one("#ca_confirm_host", Input).value.strip())
        else:
            self.dismiss("")

    def action_cancel(self) -> None:
        self.dismiss("")


class CaEnableConfirmModal(ModalScreen[bool]):
    """Ask before switching on SSH certificates for a team."""

    BINDINGS = [Binding("escape", "cancel", "Cancel", show=True)]

    def __init__(self, team_label: str) -> None:
        super().__init__(classes="dialog-screen")
        self._team_label = team_label

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(f"[bold]Switch on SSH certificates for {escape(self._team_label)}?[/bold]", id="ca_enable_title"),
            body=DialogBody(Static(
                "Servonaut creates this team's user and host certificate authorities. "
                "No server changes until you enroll it."
            )),
            actions=DialogActions(
                Button("Cancel", id="ca_enable_cancel"),
                Button("Switch on", id="ca_enable_confirm", variant="warning"),
            ),
            id="ca_enable_modal",
            size="standard",
        )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "ca_enable_confirm")

    def action_cancel(self) -> None:
        self.dismiss(False)


class CaRevokeModal(ModalScreen[tuple[int, str | None] | None]):
    """Ask for a certificate serial number and optional reason to review before revoking."""

    BINDINGS = [Binding("escape", "cancel", "Cancel", show=True)]
    AUTO_FOCUS = "#ca_revoke_cancel"

    def __init__(self) -> None:
        super().__init__(classes="dialog-screen")

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static("[bold]Revoke SSH certificate[/bold]", id="ca_revoke_title"),
            body=DialogBody(
                Static("Certificate serial number"),
                Input(placeholder="Serial integer (e.g. 42)", id="ca_revoke_serial"),
                Static("Reason (optional)"),
                Input(placeholder="Compromised laptop, rotation, …", id="ca_revoke_note"),
            ),
            actions=DialogActions(
                Button("Cancel", id="ca_revoke_cancel"),
                Button("Review…", id="ca_revoke_confirm", variant="warning"),
            ),
            id="ca_revoke_modal",
            size="standard",
            severity="warning",
        )

    def _submit(self) -> None:
        raw = self.query_one("#ca_revoke_serial", Input).value.strip()
        try:
            serial = int(raw)
        except ValueError:
            serial = -1
        if serial <= 0:
            self.app.notify("Enter a positive certificate serial integer.", severity="warning")
            return
        note = self.query_one("#ca_revoke_note", Input).value.strip() or None
        self.dismiss((serial, note))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "ca_revoke_confirm":
            self._submit()
        else:
            self.dismiss(None)

    def action_cancel(self) -> None:
        self.dismiss(None)


class CaRevokeConfirmModal(ModalScreen[bool]):
    """Second confirmation showing the serial and certificate holder before irreversible KRL revocation."""

    BINDINGS = [Binding("escape", "cancel", "Cancel", show=True)]
    AUTO_FOCUS = "#ca_revoke_final_cancel"

    def __init__(
        self,
        *,
        team: str,
        serial: int,
        note: str | None = None,
        details: Mapping[str, Any] | None = None,
        lookup_status: str = "found",
    ) -> None:
        super().__init__(classes="dialog-screen")
        self._team = team
        self._serial = serial
        self._note = note
        self._details = details
        self._lookup_status = lookup_status

    def scrub_for_display(self, value: object) -> str:
        """Apply demo redaction when active so the confirmation modal never leaks real identifiers."""
        text = str(value)
        redactor = getattr(self.app, "redaction_service", None)
        if getattr(self.app, "demo_mode", False) and redactor is not None:
            return str(redactor.scrub_stream(text))
        return text

    def _raw_summary_lines(self) -> list[str]:
        lines = [
            f"Team: {self._team}",
            f"Certificate serial: #{self._serial}",
        ]
        if isinstance(self._details, Mapping):
            key_id = str(self._details.get("key_id") or "")
            principals = self._details.get("principals") or ()
            member = self._details.get("user_id")
            if key_id:
                lines.append(f"Holder / key ID: {key_id}")
            if principals:
                lines.append("Principals: " + ", ".join(str(p) for p in principals))
            if member is not None and not key_id:
                lines.append(f"Member ID: {member}")
        elif self._lookup_status == "failed":
            lines.append("Could not look up who holds this certificate.")
        elif self._lookup_status == "not_found":
            lines.append("This serial was not found in the team's issued certificate log.")
        lines.append(f"Reason: {self._note or '(none)'}")
        lines.append("Revocation adds this serial to the team KRL and cannot be undone.")
        return lines

    def compose(self) -> ComposeResult:
        summary = "\n".join(
            terminal_safe(self.scrub_for_display(line)) for line in self._raw_summary_lines()
        )
        yield SafeHeader()
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(f"[bold]Confirm revoke certificate #{self._serial}[/bold]", id="ca_revoke_final_title"),
            body=DialogBody(Static(escape(summary), id="ca_revoke_final_summary")),
            actions=DialogActions(
                Button("Cancel", id="ca_revoke_final_cancel"),
                Button("Revoke certificate", id="ca_revoke_final_confirm", variant="error"),
            ),
            id="ca_revoke_final_modal",
            size="standard",
            severity="danger",
        )

    def refresh_after_demo_toggle(self) -> None:
        """Redraw the confirmation summary when demo mode is toggled while open."""
        try:
            summary = "\n".join(
                terminal_safe(self.scrub_for_display(line)) for line in self._raw_summary_lines()
            )
            self.query_one("#ca_revoke_final_summary", Static).update(escape(summary))
        except Exception:
            pass

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "ca_revoke_final_confirm")

    def action_cancel(self) -> None:
        self.dismiss(False)


class CaScreen(WorkspaceScreen):
    """A team's SSH certificate state, with the actions that change it.

    Switching certificates on asks first; enrollment needs the host name
    typed. Policy changes stay in the CLI.
    """

    DEFAULT_CSS = """
    CaScreen #ca_hint {
        color: $text-muted;
        margin-top: 1;
    }
    CaScreen #ca_setup_bridges {
        height: auto;
        margin-top: 1;
    }
    /* What is loading or running stays in view however far the actions scroll. */
    CaScreen #ca_busy {
        dock: bottom;
    }
    """

    BINDINGS = [
        Binding("escape", "back", "Back", show=True),
        Binding("r", "refresh", "Refresh", show=True),
        Binding("s", "press('ca_enable')", "Switch on", show=False),
        Binding("a", "press('ca_audit')", "Audit", show=False),
        Binding("e", "press('ca_enroll')", "Enroll", show=False),
        Binding("k", "press('ca_krl')", "Deliver KRL", show=False),
        Binding("b", "press('ca_break_glass_scan')", "Scan break-glass use", show=False),
    ]

    # The team picker focuses itself once its teams load. Auto focus would land on
    # the first enabled button instead and scroll the pickers away on short terminals.
    AUTO_FOCUS = ""

    CHAT_REFLOW = True
    # Source estimates; native picker/action fit must qualify these boundaries.
    CHAT_MIN_CONTENT_WIDTH = 60
    CONTENT_NARROW_WIDTH = 88

    # Actions that need the team's CA; Refresh stays usable to re-check it.
    _CA_ACTION_IDS = (
        "ca_audit",
        "ca_revoke",
        "ca_enroll",
        "ca_refresh_host",
        "ca_unenroll",
        "ca_krl",
        "ca_break_glass_scan",
    )
    _PICKER_IDS = ("ca_team", "ca_server", "ca_break_glass")
    _SERVER_LIST_NOT_READY = {
        "loading": "Wait for this team's servers to load.",
        "failed": "This team's servers did not load: Refresh to try again.",
        "empty": _NO_SERVERS_HINT,
    }

    def __init__(self) -> None:
        super().__init__()
        self._status_raw = _CHOOSE_TEAM_STATUS
        # The CA status on show (team, result), redrawn once the server names load.
        self._shown_ca_status: tuple[str, Mapping[str, Any]] | None = None
        self._shown_ca_hosts: list[Mapping[str, Any]] | None = None
        # The team for which the service reported SSH certificates switched off.
        self._switched_off_team: str | None = None
        # The team whose own status says its certificates are off: it can switch them on.
        self._not_enabled_team: str | None = None
        # The team the server and break-glass pickers were last filled for.
        self._active_team = ""
        # Whether the team picker offers at least one team; Refresh lists them again otherwise.
        self._teams_listed = False
        self._teams_load_done = False
        self._needs_vault_setup = False
        self._resume_reload: str | None = None
        # Picker options as loaded, ``(value, label)``, so a demo toggle can relabel them.
        self._picker_options: dict[str, list[tuple[object, str]]] = {}
        self._hints: dict[str, str] = {}
        # "loading", "ready" (options offered), "empty" or "failed" for the active team, per picker.
        self._picker_state: dict[str, str] = {}
        # One CA action runs at a time, so another action cannot cancel an enrollment or KRL
        # delivery midway; Back waits for it too (leaving the screen cancels its workers).
        self._action_running = False
        # Loads and an action can overlap; the line shows the newest still running.
        self._busy = BusyWork(self, "#ca_busy", display=self.scrub_for_display)

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls('SSH certificate authority')
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            with Horizontal(id="ca_layout", classes="workspace-content"):
                with Vertical(id="ca_content"):
                    with Vertical(id="ca_overview"):
                        yield Static("SSH certificate authority", id="ca_title", classes="screen-title")
                        yield Static(
                            "Review a team's certificate authorities, then choose the server and recovery key for an operation.",
                            id="ca_description",
                            classes="screen-description",
                        )
                    with Horizontal(id="ca_workspace"):
                        with Vertical(id="ca_setup", classes="access_section"):
                            yield Static("[bold]Team and target[/bold]", classes="access_heading")
                            yield Static("Team", classes="access_field_label")
                            yield Select[str]([], prompt="Loading teams…", id="ca_team", disabled=True)
                            yield Static("Shared server", classes="access_field_label")
                            yield Select[str]([], prompt="Choose a team first", id="ca_server", disabled=True)
                            yield Static("Break-glass key", classes="access_field_label")
                            yield Select[str]([], prompt="Choose a team first", id="ca_break_glass", disabled=True)
                            yield Static("", id="ca_hint")
                            yield ActionRow(
                                ActionButton("Open teams", id="ca_open_teams"),
                                ActionButton("Share servers…", id="ca_share_servers"),
                                ActionButton("Open vault", id="ca_open_vault"),
                                id="ca_setup_bridges",
                            )
                        with Vertical(id="ca_report", classes="access_section"):
                            yield Static("[bold]Certificate authority status[/bold]", classes="access_heading")
                            with VerticalScroll(id="ca_status_reader"):
                                yield Static(_CHOOSE_TEAM_STATUS, id="ca_status")
                            with Vertical(id="ca_actions"):
                                yield Static("Inspect", classes="credential_action_heading")
                                with ActionRow(id="ca_inspect_actions", keep_hints=True):
                                    yield ActionButton("Switch on SSH certificates", "s", role="primary", id="ca_enable")
                                    yield ActionButton("Refresh status", "r", id="ca_refresh")
                                    yield ActionButton("Audit issuance chain", "a", id="ca_audit")
                                    yield ActionButton("Revoke certificate…", id="ca_revoke")
                                yield Static("Server operations", classes="credential_action_heading")
                                with ActionRow(id="ca_server_actions", keep_hints=True):
                                    yield ActionButton("Enroll server", "e", id="ca_enroll")
                                    yield ActionButton("Refresh host", id="ca_refresh_host")
                                    yield ActionButton("Unenroll server", role="warning", id="ca_unenroll")
                                    yield ActionButton("Deliver KRL", "k", id="ca_krl")
                                    yield ActionButton("Scan break-glass use", "b", id="ca_break_glass_scan")
                    yield BusyIndicator(id="ca_busy")
        yield Footer()

    def sync_workspace_controls(self) -> None:
        super().sync_workspace_controls()
        sync_compact_buttons(self)

    def _screen_live(self) -> bool:
        """True while the screen is attached with its composed pickers, status and action rows."""
        if self.is_being_dismantled() or not self.is_attached:
            return False
        return bool(
            self.query("#ca_team")
            and self.query("#ca_server")
            and self.query("#ca_break_glass")
            and self.query("#ca_hint")
            and self.query("#ca_status")
            and self.query("#ca_enable")
            and self.query("#ca_inspect_actions")
            and self.query("#ca_server_actions")
        )

    def on_mount(self) -> None:
        if not self._screen_live():
            return
        sync_compact_buttons(self)
        self._sync_actions()
        self._sync_setup_bridges()
        self._start_teams_load()

    def on_screen_resume(self) -> None:
        mode = self._resume_reload
        self._resume_reload = None
        if not self._screen_live():
            return
        if mode == "teams":
            self._start_teams_load()
        elif mode == "team":
            team = self._team()
            if team:
                self._load_team(
                    team,
                    keep_server=self.query_one("#ca_server", Select).value,
                    keep_break_glass=self._break_glass_item(),
                )
            else:
                self._start_teams_load()

    def _service(self) -> Any:
        return getattr(self.app, "vault_command_service", None)

    def _service_method(self, name: str) -> Callable[..., Any] | None:
        service = self._service()
        return getattr(service, name, None) if service is not None else None

    @staticmethod
    async def _call(method: Callable[..., Any], **kwargs: Any) -> Any:
        result = method(**kwargs)
        return await result if hasattr(result, "__await__") else result

    def scrub_for_display(self, value: object) -> str:
        """Return a demo-safe representation without changing service results."""
        text = str(value)
        redactor = getattr(self.app, "redaction_service", None)
        if getattr(self.app, "demo_mode", False) and redactor is not None:
            return str(redactor.scrub_stream(text))
        return text

    def _set_status(self, value: object) -> None:
        self._shown_ca_status = None
        self._shown_ca_hosts = None
        self._status_raw = str(value)
        if not self._screen_live():
            return
        self.query_one("#ca_status", Static).update(escape(self.scrub_for_display(value)))

    def _show_ca_status(
        self,
        team: str,
        result: Mapping[str, Any],
        hosts: Sequence[Mapping[str, Any]] | None = None,
    ) -> None:
        """Show *team*'s CA status in words, naming servers by their picker labels."""
        active_hosts = list(hosts) if hosts is not None else self._shown_ca_hosts
        labels = {str(value): label for value, label in self._picker_options.get("ca_server", [])}
        self._set_status(status_text(result, team=team, server_labels=labels, hosts=active_hosts))
        self._shown_ca_status = (team, result)
        self._shown_ca_hosts = active_hosts

    def refresh_after_demo_toggle(self) -> None:
        """Redraw the cached status, guidance and picker labels under the current demo redaction mode."""
        if self._shown_ca_status is not None:
            self._show_ca_status(*self._shown_ca_status)
        else:
            self._set_status(self._status_raw)
        self._render_hints()
        for picker_id, options in self._picker_options.items():
            select = self.query_one(f"#{picker_id}", Select)
            self._fill_picker(picker_id, options, prompt=select.prompt, keep=select.value)
        self._busy.redraw()

    # -- pickers ---------------------------------------------------------

    def _picked(self, picker_id: str) -> str | None:
        """The chosen id; None for a blank picker and for the every-enrolled-server choice."""
        if not self._screen_live():
            return None
        value = self.query_one(f"#{picker_id}", Select).value
        return value if isinstance(value, str) and value else None

    def _team(self) -> str:
        return self._picked("ca_team") or ""

    def _break_glass_item(self) -> str | None:
        return self._picked("ca_break_glass")

    def _chosen_servers(self) -> list[str] | None:
        """What KRL delivery and the scan target: ``[]`` for every enrolled server, None when nothing is chosen."""
        if not self._screen_live():
            return None
        if self.query_one("#ca_server", Select).value is _EVERY_ENROLLED_SERVER:
            return []
        server = self._picked("ca_server")
        return [server] if server else None

    def _fill_picker(
        self, picker_id: str, options: Sequence[tuple[object, str]], *, prompt: str, keep: object = None,
    ) -> None:
        """Offer *options* as ``(value, label)``, keeping *keep* selected while it is still offered."""
        self._picker_options[picker_id] = list(options)
        if not self._screen_live():
            return
        select = self.query_one(f"#{picker_id}", Select)
        select.prompt = prompt
        # Text, not markup: labels carry names other people chose.
        select.set_options(
            (Text(self.scrub_for_display(terminal_safe(label))), value) for value, label in options
        )
        select.disabled = not options
        if keep is not None and any(value == keep for value, _ in options):
            select.value = keep

    def _servers_text(self, servers: Sequence[str]) -> str:
        """*servers* in words, by their picker labels: ``[]`` is every enrolled server."""
        if not servers:
            return "every enrolled server"
        if len(servers) > 1:
            return f"{len(servers)} servers"
        labels = dict(self._picker_options.get("ca_server", []))
        return terminal_safe(labels.get(servers[0]) or "the server")

    def _set_picker_state(self, picker_id: str, state: str) -> None:
        self._picker_state[picker_id] = state
        self._sync_actions()
        self._sync_setup_bridges()

    def _sync_setup_bridges(self) -> None:
        if not self._screen_live():
            return
        show_teams = self._teams_load_done and not self._teams_listed
        show_share = bool(self._team()) and self._picker_state.get("ca_server") == "empty"
        show_vault = self._needs_vault_setup
        try:
            row = self.query_one("#ca_setup_bridges", ActionRow)
            self.query_one("#ca_open_teams", Button).display = show_teams
            self.query_one("#ca_share_servers", Button).display = show_share
            self.query_one("#ca_open_vault", Button).display = show_vault
            any_visible = show_teams or show_share or show_vault
            row.display = any_visible
            if any_visible:
                row.request_fit()
                sync_compact_buttons(self)
        except Exception:  # noqa: BLE001
            pass

    def _set_hint(self, picker_id: str, text: str) -> None:
        if text:
            self._hints[picker_id] = text
        else:
            self._hints.pop(picker_id, None)
        self._render_hints()

    def _render_hints(self) -> None:
        if not self._screen_live():
            return
        lines = [self._hints[picker_id] for picker_id in self._PICKER_IDS if picker_id in self._hints]
        hint = self.query_one("#ca_hint", Static)
        hint.update(escape(self.scrub_for_display("\n".join(lines))))
        hint.display = bool(lines)

    @staticmethod
    def _choice_options(rows: Any, key: str) -> list[tuple[str, str]]:
        """``(value, label)`` pairs from a service picker method's ``[{key, "label"}]`` rows."""
        options = []
        for row in rows if isinstance(rows, list) else []:
            value = row.get(key) if isinstance(row, Mapping) else None
            if isinstance(value, str) and value:
                options.append((value, str(row.get("label") or value)))
        return options

    def _start_teams_load(self) -> None:
        self._teams_listed = False
        self._teams_load_done = False
        self._sync_setup_bridges()
        self._fill_picker("ca_team", [], prompt="Loading teams…")
        self._set_hint("ca_team", "")
        self.run_worker(self._load_teams(), group="ca_teams", exclusive=True)

    async def _load_teams(self) -> None:
        if self._service() is None:
            self._teams_load_done = True
            self._fill_picker("ca_team", [], prompt="No teams")
            self._set_status("CA services are unavailable in this session.")
            self._sync_setup_bridges()
            return
        method = self._service_method("team_choices")
        if method is None:
            self._teams_load_done = True
            self._fill_picker("ca_team", [], prompt="No teams")
            self._set_hint("ca_team", "Your teams cannot be listed in this session.")
            self._sync_setup_bridges()
            return
        try:
            with self._busy.running("Loading your teams…"):
                options = self._choice_options(await self._call(method), "slug")
        except Exception as exc:
            if not self._screen_live():
                return
            self._teams_load_done = True
            self._fill_picker("ca_team", [], prompt="Teams unavailable")
            self._set_hint("ca_team", f"Could not load your teams ({vault_failure_reason(exc)}). Refresh to try again.")
            self._sync_setup_bridges()
            return
        if not self._screen_live():
            return
        self._teams_listed = bool(options)
        self._teams_load_done = True
        self._fill_picker("ca_team", options, prompt="Choose a team" if options else "No teams")
        self._set_hint("ca_team", "" if options else _NO_TEAMS_HINT)
        self._sync_setup_bridges()
        team = self.query_one("#ca_team", Select)
        if len(options) == 1:
            team.value = options[0][0]
        if options and self.focused is None:
            team.focus()

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id == "ca_server":
            self._sync_actions()
            return
        if event.select.id != "ca_team":
            return
        # Read the picker, not the event: refilling options posts a blank value before the kept one.
        team = self._team()
        if team == self._active_team:
            return
        self._active_team = team
        if self._switched_off_team is not None and team != self._switched_off_team:
            self._clear_switched_off()
        if self._not_enabled_team is not None and team != self._not_enabled_team:
            self._set_not_enabled(None)
        self._load_team(team)

    def _load_team(self, team: str, *, keep_server: object = None, keep_break_glass: object = None) -> None:
        """Load *team*'s CA status and the servers and break-glass keys it offers.

        Status and options load in their own worker groups, so a team change
        never cancels a CA action that is already writing to hosts. Actions
        that use a picker stay disabled until its options are back.
        """
        self.workers.cancel_group(self, "ca_status")
        self.workers.cancel_group(self, "ca_options")
        self._needs_vault_setup = False
        self._shown_ca_hosts = None
        self._set_hint("ca_server", "")
        self._set_hint("ca_break_glass", "")
        if not team:
            self._fill_picker("ca_server", [], prompt="Choose a team first")
            self._fill_picker("ca_break_glass", [], prompt="Choose a team first")
            self._set_picker_state("ca_server", "empty")
            self._set_picker_state("ca_break_glass", "empty")
            self._set_status(_CHOOSE_TEAM_STATUS)
            self._sync_setup_bridges()
            return
        self._fill_picker("ca_server", [], prompt="Loading servers…")
        self._fill_picker("ca_break_glass", [], prompt="Loading break-glass keys…")
        self._set_picker_state("ca_server", "loading")
        self._set_picker_state("ca_break_glass", "loading")
        self.run_worker(self._load(team), group="ca_status", exclusive=True)
        self.run_worker(
            self._load_team_options(team, keep_server, keep_break_glass), group="ca_options", exclusive=True,
        )

    async def _load_team_options(self, team: str, keep_server: object, keep_break_glass: object) -> None:
        with self._busy.running("Loading this team's servers and break-glass keys…"):
            await asyncio.gather(
                self._load_servers(team, keep_server), self._load_break_glass_keys(team, keep_break_glass),
            )

    async def _load_servers(self, team: str, keep: object) -> None:
        method = self._service_method("shared_server_choices")
        if method is None:
            self._fill_picker("ca_server", [], prompt="Servers unavailable")
            self._set_hint("ca_server", "Shared servers cannot be listed in this session.")
            self._set_picker_state("ca_server", "failed")
            return
        try:
            servers = self._choice_options(await self._call(method, team=team), "server_id")
        except Exception as exc:
            if not self._screen_live():
                return
            self._fill_picker("ca_server", [], prompt="Servers unavailable")
            self._set_hint(
                "ca_server", f"Could not load this team's servers ({vault_failure_reason(exc)}). Refresh to try again.",
            )
            self._set_picker_state("ca_server", "failed")
            return
        if not self._screen_live():
            return
        if not servers:
            self._fill_picker("ca_server", [], prompt="No shared servers")
            self._set_hint("ca_server", _NO_SERVERS_HINT)
            self._set_picker_state("ca_server", "empty")
            return
        options: list[tuple[object, str]] = [(_EVERY_ENROLLED_SERVER, _EVERY_ENROLLED_SERVER_LABEL), *servers]
        self._fill_picker("ca_server", options, prompt="Choose a server", keep=keep)
        self._set_picker_state("ca_server", "ready")
        if self._shown_ca_status is not None and self._shown_ca_status[0] == team:
            self._show_ca_status(*self._shown_ca_status)

    async def _load_break_glass_keys(self, team: str, keep: object) -> None:
        list_vaults, list_items = self._service_method("vault_choices"), self._service_method("list_items")
        if list_vaults is None or list_items is None:
            self._fill_picker("ca_break_glass", [], prompt=_NO_BREAK_GLASS)
            self._set_hint("ca_break_glass", "Break-glass keys cannot be listed in this session.")
            self._set_picker_state("ca_break_glass", "failed")
            return
        try:
            options = await self._break_glass_options(list_vaults, list_items, team)
        except Exception as exc:
            if not self._screen_live():
                return
            self._fill_picker("ca_break_glass", [], prompt=_NO_BREAK_GLASS)
            self._set_hint("ca_break_glass", f"Could not load break-glass keys ({vault_failure_reason(exc)}).")
            self._set_picker_state("ca_break_glass", "failed")
            return
        if not self._screen_live():
            return
        self._fill_picker(
            "ca_break_glass", options, prompt=_NO_BREAK_GLASS if options else "No break-glass keys in this team",
            keep=keep,
        )
        self._set_picker_state("ca_break_glass", "ready" if options else "empty")

    async def _break_glass_options(
        self, list_vaults: Callable[..., Any], list_items: Callable[..., Any], team: str,
    ) -> list[tuple[str, str]]:
        """The team vaults' live break-glass items, labelled by public fingerprint.

        Only item metadata is listed: nothing is decrypted to fill the picker.
        """
        listed_vaults = await self._call(list_vaults, team=team)
        vaults = [
            vault for vault in (listed_vaults if isinstance(listed_vaults, list) else [])
            if isinstance(vault, Mapping) and isinstance(vault.get("vault_id"), str)
        ]
        options = []
        for vault in vaults:
            listed = await self._call(list_items, vault_id=vault["vault_id"])
            rows = listed.get("data") if isinstance(listed, Mapping) else None
            for row in rows if isinstance(rows, list) else []:
                if not isinstance(row, Mapping) or row.get("type") != "break_glass" or row.get("deleted"):
                    continue
                item_id = row.get("item_id")
                if not isinstance(item_id, str) or not item_id:
                    continue
                label = f"Break-glass key {row.get('public_fingerprint') or item_id}"
                if len(vaults) > 1:
                    label += f" · {vault.get('label') or vault['vault_id']}"
                options.append((item_id, label))
        return sorted(options, key=lambda option: option[1].lower())

    # -- CA state and actions -------------------------------------------

    def _sync_actions(self) -> None:
        """Enable each CA action only while it can run on what the pickers show.

        Every action waits for a team, a switched-on CA and no other running
        action. Actions that name servers also wait for the server list (a
        list still loading or failed must never be read as "all servers"),
        and enrollment waits for the break-glass keys so a choice made before
        a refresh is not dropped while they reload.
        """
        if not self._screen_live():
            return
        servers_ready = self._picker_state.get("ca_server") == "ready"
        server_val = self.query_one("#ca_server", Select).value
        single_host = servers_ready and server_val is not _EVERY_ENROLLED_SERVER
        allowed = {
            "ca_audit": True,
            "ca_revoke": True,
            "ca_enroll": single_host and self._picker_state.get("ca_break_glass") != "loading",
            "ca_refresh_host": single_host,
            "ca_unenroll": single_host,
            "ca_krl": servers_ready,
            "ca_break_glass_scan": servers_ready,
        }
        not_enabled = bool(self._team()) and self._not_enabled_team == self._team()
        held_back = not self._team() or self._switched_off_team is not None or not_enabled or self._action_running
        for button_id in self._CA_ACTION_IDS:
            self.query_one(f"#{button_id}", Button).disabled = held_back or not allowed[button_id]
        # Offered only while the chosen team's own status says its certificates are off.
        enable = self.query_one("#ca_enable", Button)
        enable.display = not_enabled and self._switched_off_team is None
        enable.disabled = self._action_running
        self.query_one("#ca_inspect_actions", ActionRow).request_fit()
        self.query_one("#ca_server_actions", ActionRow).request_fit()

    def _set_not_enabled(self, team: str | None) -> None:
        self._not_enabled_team = team
        self._sync_actions()

    def _show_switched_off(self, team: str) -> None:
        """Present certificates the service has switched off as information, not a failure."""
        if not self._screen_live():
            return
        selected = self._team()
        if selected and selected != team:
            return  # a late answer about a team no longer selected must not hold back this one
        self._switched_off_team = team
        self._sync_actions()
        self._set_status(SSH_CA_SWITCHED_OFF)

    def _clear_switched_off(self) -> None:
        self._switched_off_team = None
        self._sync_actions()

    def _notify_failure(self, team: str, action: str, exc: Exception) -> None:
        if not self._screen_live():
            return
        if is_feature_disabled(exc, "ssh_ca"):
            self._show_switched_off(team)
            self.app.notify(SSH_CA_SWITCHED_OFF, severity="information", markup=False)
            return
        self.app.notify(f"{action} failed ({vault_failure_reason(exc)}).", severity="error", markup=False)

    def action_press(self, button_id: str) -> None:
        """Run an action from its key, as long as its button could be clicked."""
        button = self.query_one(f"#{button_id}", Button)
        if button.display and not button.disabled:
            self._run_button(button_id)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self._run_button(event.button.id)

    def _run_button(self, button_id: str | None) -> None:
        if button_id == "ca_refresh":
            self.action_refresh()
            return
        if button_id == "ca_open_teams":
            self._open_teams()
            return
        if button_id == "ca_share_servers":
            self._share_servers()
            return
        if button_id == "ca_open_vault":
            self._open_vault()
            return
        if button_id not in self._CA_ACTION_IDS and button_id != "ca_enable":
            return
        # The buttons are disabled in these cases; a press already queued must not slip through.
        team = self._team()
        if self._action_running:
            self.app.notify("Another CA action is still running.", severity="warning", markup=False)
        elif not team:
            self.app.notify("Choose a team first.", severity="warning", markup=False)
        elif button_id == "ca_enable":
            self._start_action(self._enable(team))
        elif self._not_enabled_team == team:
            self.app.notify("Switch on SSH certificates for this team first.", severity="warning", markup=False)
        elif button_id == "ca_audit":
            self._start_action(self._audit(team))
        elif button_id == "ca_revoke":
            self._start_action(self._revoke(team))
        elif self._picker_state.get("ca_server") != "ready":
            self.app.notify(self._SERVER_LIST_NOT_READY.get(
                self._picker_state.get("ca_server", ""), "Choose a team first.",
            ), severity="warning", markup=False)
        elif button_id in ("ca_enroll", "ca_refresh_host", "ca_unenroll"):
            server = self._picked("ca_server")
            if server is None:
                msg = "Choose a server to enroll first." if button_id == "ca_enroll" else "Choose a server first."
                self.app.notify(msg, severity="warning", markup=False)
            elif button_id == "ca_enroll":
                if self._picker_state.get("ca_break_glass") == "loading":
                    self.app.notify("Wait for this team's break-glass keys to load.", severity="warning", markup=False)
                else:
                    self._start_action(self._enroll(team, server, self._break_glass_item()))
            elif button_id == "ca_refresh_host":
                self._start_action(self._refresh_host(team, server))
            else:
                self._start_action(self._unenroll(team, server))
        else:
            servers = self._chosen_servers()
            if servers is None:
                self.app.notify("Choose a server, or all enrolled servers, first.", severity="warning", markup=False)
                return
            work = self._deliver_krl(team, servers) if button_id == "ca_krl" else self._scan_break_glass(team, servers)
            self._start_action(work)

    def _open_teams(self) -> None:
        from servonaut.screens.team_management import TeamManagementScreen

        self._resume_reload = "teams"
        self.app.push_screen(TeamManagementScreen())

    def _open_vault(self) -> None:
        from servonaut.screens.vault import VaultScreen

        self._resume_reload = "team"
        self.app.push_screen(VaultScreen())

    def _share_servers(self) -> None:
        team = self._team()
        if not team:
            self.app.notify("Choose a team first.", severity="warning", markup=False)
            return
        self.run_worker(self._share_servers_worker(team), group="ca_share", exclusive=True)

    async def _share_servers_worker(self, team: str) -> None:
        from servonaut.screens._demo_resolve import (
            real_fleet_rows,
            reconcile_team_memory,
            replace_instances,
        )
        from servonaut.screens._team_share import set_cached_teams
        from servonaut.screens.team_share_confirm import ShareServersConfirmModal
        from servonaut.services.shared_servers import load_shared_servers
        from servonaut.services.team_service import SHARED
        from servonaut.services.team_sharing import (
            server_share_defaults,
            share_candidates,
            share_payload,
        )

        team_svc = getattr(self.app, "team_service", None)
        if team_svc is None:
            from servonaut.screens.team_management import TeamManagementScreen

            self._resume_reload = "team"
            self.app.push_screen(TeamManagementScreen())
            return

        fleet = real_fleet_rows(self.app)
        if fleet is None:
            return
        local_servers = [row for row in fleet if not row.get("is_shared")]
        if not local_servers:
            from servonaut.screens.custom_servers import CustomServersScreen

            self._resume_reload = "team"
            self.app.push_screen(CustomServersScreen(open_add_form=True))
            return

        try:
            with self._busy.running("Checking servers to share…"):
                shared = await team_svc.list_shared_servers(team)
        except Exception as exc:
            if not self._screen_live():
                return
            self.app.notify(f"Could not read shared servers ({vault_failure_reason(exc)}).", severity="error", markup=False)
            return
        if not self._screen_live():
            return

        conn = getattr(self.app, "connection_service", None)
        defaults = [server_share_defaults(conn, row) for row in local_servers]
        to_share, skipped_existing, skipped_no_ip = share_candidates(defaults, shared or [])
        if not to_share:
            from servonaut.screens.team_management import TeamManagementScreen

            self._resume_reload = "team"
            self.app.push_screen(TeamManagementScreen())
            return

        chosen = await self.app.push_screen_wait(
            ShareServersConfirmModal(
                self._team_label(team),
                to_share,
                skipped_existing=skipped_existing,
                skipped_no_address=skipped_no_ip,
            )
        )
        if not chosen or not self._screen_live():
            return

        try:
            with self._busy.running(f"Sharing servers with {self._team_label(team)}…"):
                results = await team_svc.push_servers(team, [share_payload(row) for row in chosen])
        except Exception as exc:
            if not self._screen_live():
                return
            self.app.notify(f"Could not share servers: {vault_failure_reason(exc)}", severity="error", markup=False)
            return

        if not any(r.status == SHARED for r in results):
            if not self._screen_live():
                return
            err = next((r.error for r in results if getattr(r, "error", None)), "unknown error")
            self.app.notify(f"Could not share servers: {err}", severity="error", markup=False)
            return

        try:
            with self._busy.running("Refreshing shared inventory…"):
                shared_state = await load_shared_servers(team_svc)
                set_cached_teams(self.app, team_svc, shared_state.teams)
                replace_instances(self.app, "shared", shared_state.rows)
                reconcile_team_memory(self.app)
        except Exception:  # noqa: BLE001
            pass

        if not self._screen_live():
            return
        self.app.notify(f"Shared servers with {self._team_label(team)}.", markup=False)
        if self._team() == team:
            self._load_team(team, keep_break_glass=self._break_glass_item())

    def _start_action(self, work: Coroutine[Any, Any, None]) -> None:
        """Run one CA action, with every action held back until it ends.

        Its worker group is not exclusive, so neither another action nor a
        team change or Refresh can cancel a host write midway.
        """
        self._action_running = True
        self._sync_actions()
        self.run_worker(self._run_action(work), group="ca_action")

    async def _run_action(self, work: Coroutine[Any, Any, None]) -> None:
        try:
            await work
        finally:
            self._action_running = False
            if self._screen_live():
                self._sync_actions()

    def action_refresh(self) -> None:
        team = self._team()
        if team:
            self._load_team(
                team, keep_server=self.query_one("#ca_server", Select).value, keep_break_glass=self._break_glass_item(),
            )
        elif not self._teams_listed:
            self._start_teams_load()
        else:
            self.app.notify("Choose a team first.", severity="warning", markup=False)

    async def _load(self, team: str) -> None:
        service = self._service()
        if service is None:
            self._set_status("CA services are unavailable in this session.")
            return
        method = getattr(service, "ca_status", None)
        if method is None:
            self._set_status("CA status service is unavailable.")
            return
        try:
            with self._busy.running("Loading SSH certificate status…"):
                result = await self._call(method, team=team)
        except Exception as exc:
            if not self._screen_live():
                return
            if is_feature_disabled(exc, "ssh_ca"):
                self._needs_vault_setup = False
                self._sync_setup_bridges()
                self._show_switched_off(team)
                return
            reason = vault_failure_reason(exc)
            self._needs_vault_setup = (
                reason == NO_LOCAL_IDENTITY
                or getattr(exc, "code", "") == "no_identity"
                or "no vault identity" in reason.lower()
            )
            self._sync_setup_bridges()
            self._set_status(f"Could not load CA status ({reason}).")
            return
        if not self._screen_live():
            return
        self._needs_vault_setup = False
        self._sync_setup_bridges()
        self._clear_switched_off()
        hosts: list[Mapping[str, Any]] | None = None
        if isinstance(result, Mapping) and result.get("enabled"):
            hosts_method = self._service_method("ca_hosts")
            if hosts_method is not None:
                try:
                    hosts_payload = await self._call(hosts_method, team=team)
                    raw_hosts = hosts_payload.get("hosts") if isinstance(hosts_payload, Mapping) else None
                    if isinstance(raw_hosts, list):
                        hosts = [h for h in raw_hosts if isinstance(h, Mapping)]
                except Exception:  # noqa: BLE001
                    hosts = None
        if not self._screen_live():
            return
        if isinstance(result, Mapping):
            self._set_not_enabled(None if result.get("enabled") else team)
            self._show_ca_status(team, result, hosts=hosts)
        else:
            self._set_status(str(result) or "No CA status returned.")

    def _team_label(self, team: str) -> str:
        label = dict(self._picker_options.get("ca_team", [])).get(team) or team
        return self.scrub_for_display(terminal_safe(label))

    async def _enable(self, team: str) -> None:
        method = self._service_method("ca_enable")
        if method is None:
            self.app.notify("SSH certificates cannot be switched on in this session.", severity="warning", markup=False)
            return
        if not await self.app.push_screen_wait(CaEnableConfirmModal(self._team_label(team))) or not self._screen_live():
            return
        try:
            with self._busy.running("Switching on SSH certificates…"):
                result = await self._call(method, team=team)
        except Exception as exc:
            if not self._screen_live():
                return
            self._notify_failure(team, "Switching on SSH certificates", exc)
            return
        if not self._screen_live():
            return
        self.app.notify(f"SSH certificates are on for {self._team_label(team)}.", markup=False)
        if self._team() != team:
            return  # another team is on screen now; its status stays
        if isinstance(result, Mapping):
            self._set_not_enabled(None if result.get("enabled") else team)
            self._show_ca_status(team, result)

    async def _audit(self, team: str) -> None:
        method = self._service_method("ca_audit")
        if method is None:
            self.app.notify("CA audit service is unavailable.", severity="warning", markup=False)
            return
        try:
            with self._busy.running("Auditing the certificate issuance chain…"):
                result = await self._call(method, team=team)
        except Exception as exc:
            if not self._screen_live():
                return
            self._notify_failure(team, "CA audit", exc)
            return
        if not self._screen_live():
            return
        self._set_status(audit_text(result) if isinstance(result, Mapping) else report_text("CA audit", result))

    async def _post_action_status(self, team: str, headline: str) -> None:
        """Show *headline* immediately, then refresh CA and host status below it."""
        if not self._screen_live():
            return
        self._set_status(headline)
        status_method = self._service_method("ca_status")
        if status_method is None:
            return
        try:
            status = await self._call(status_method, team=team)
        except Exception:  # noqa: BLE001
            return
        if not self._screen_live() or not isinstance(status, Mapping) or self._team() != team:
            return
        hosts: list[Mapping[str, Any]] | None = None
        if status.get("enabled"):
            hosts_method = self._service_method("ca_hosts")
            if hosts_method is not None:
                try:
                    hosts_payload = await self._call(hosts_method, team=team)
                    raw_hosts = hosts_payload.get("hosts") if isinstance(hosts_payload, Mapping) else None
                    if isinstance(raw_hosts, list):
                        hosts = [h for h in raw_hosts if isinstance(h, Mapping)]
                except Exception:  # noqa: BLE001
                    hosts = None
        if not self._screen_live() or self._team() != team:
            return
        self._set_not_enabled(None if status.get("enabled") else team)
        labels = {str(value): label for value, label in self._picker_options.get("ca_server", [])}
        summary = status_text(status, team=team, server_labels=labels, hosts=hosts)
        self._set_status(f"{headline}\n\n{summary}")
        self._shown_ca_status = (team, status)
        self._shown_ca_hosts = hosts

    async def _enroll(
        self,
        team: str,
        server: str,
        break_glass_item: str | None = None,
        *,
        kind: str = "enroll",
    ) -> None:
        method_name = {"refresh": "ca_refresh", "unenroll": "ca_unenroll"}.get(kind, "ca_enroll")
        label = {"refresh": "CA host refresh", "unenroll": "CA unenrollment"}.get(kind, "CA enrollment")
        busy_verb = {"refresh": "Refreshing", "unenroll": "Unenrolling"}.get(kind, "Preparing to enroll")
        ssh_verb = {"refresh": "Refreshing", "unenroll": "Unenrolling"}.get(kind, "Enrolling")
        method = self._service_method(method_name)
        if method is None:
            self.app.notify(f"{label} service is unavailable.", severity="warning", markup=False)
            return

        name = self._servers_text([server])
        try:
            with self._busy.running(f"{busy_verb} {name}…") as job:

                async def confirmation(summary: Mapping[str, Any]) -> str:
                    typed = str(await self.app.push_screen_wait(CaEnrollmentConfirmModal(summary)) or "")
                    if not self._screen_live():
                        return ""
                    if typed:
                        self._busy.say(job, f"{ssh_verb} {name}… this connects over SSH and can take a minute")
                    return typed

                kwargs: dict[str, Any] = {"team": team, "server": server, "confirmation": confirmation}
                if kind == "enroll":
                    kwargs["break_glass_item_id"] = break_glass_item
                result = await self._call(method, **kwargs)
        except Exception as exc:
            if not self._screen_live():
                return
            self._notify_failure(team, label, exc)
            return
        if not self._screen_live():
            return
        headline = enroll_text(result, server=name, kind=kind) if isinstance(result, Mapping) else report_text(label, result)
        await self._post_action_status(team, headline)

    async def _refresh_host(self, team: str, server: str) -> None:
        await self._enroll(team, server, kind="refresh")

    async def _unenroll(self, team: str, server: str) -> None:
        await self._enroll(team, server, kind="unenroll")

    async def _revoke(self, team: str) -> None:
        method = self._service_method("ca_revoke")
        if method is None:
            self.app.notify("Certificate revocation service is unavailable.", severity="warning", markup=False)
            return
        choice = await self.app.push_screen_wait(CaRevokeModal())
        if not choice or not self._screen_live():
            return
        serial, note = choice
        details: Mapping[str, Any] | None = None
        lookup_status = "found"
        lookup = self._service_method("ca_certificate_summary")
        if lookup is not None:
            try:
                details = await self._call(lookup, team=team, serial=serial)
            except Exception as exc:
                details = None
                lookup_status = "failed"
                logger.warning(
                    "Certificate holder lookup failed for serial #%s (%s)",
                    serial,
                    loggable_failure(exc),
                )
            else:
                if not isinstance(details, Mapping):
                    details = None
                    lookup_status = "not_found"
        else:
            lookup_status = "failed"
        if not self._screen_live():
            return
        confirmed = await self.app.push_screen_wait(
            CaRevokeConfirmModal(
                team=team,
                serial=serial,
                note=note,
                details=details,
                lookup_status=lookup_status,
            )
        )
        if not confirmed or not self._screen_live():
            return
        try:
            with self._busy.running(f"Revoking certificate #{serial}…"):
                result = await self._call(method, team=team, serial=serial, note=note)
        except Exception as exc:
            if not self._screen_live():
                return
            self._notify_failure(team, "Certificate revocation", exc)
            return
        if not self._screen_live():
            return
        self.app.notify(f"Revoked certificate serial {serial}.", markup=False)
        await self._post_action_status(team, report_text("Certificate revoked", result))

    async def _deliver_krl(self, team: str, servers: list[str]) -> None:
        method = self._service_method("ca_deliver_krl")
        if method is None:
            self.app.notify("KRL delivery service is unavailable.", severity="warning", markup=False)
            return
        try:
            with self._busy.running(
                f"Delivering the revocation list to {self._servers_text(servers)}… "
                "this connects over SSH and can take a minute"
            ):
                result = await self._call(method, team=team, servers=servers)
        except Exception as exc:
            if not self._screen_live():
                return
            self._notify_failure(team, "KRL delivery", exc)
            return
        if not self._screen_live():
            return
        await self._post_action_status(team, report_text("Revocation list delivery", result))

    async def _scan_break_glass(self, team: str, servers: list[str]) -> None:
        method = self._service_method("ca_break_glass_scan")
        if method is None:
            self.app.notify("Break-glass scanning is unavailable.", severity="warning", markup=False)
            return
        try:
            with self._busy.running(
                f"Scanning {self._servers_text(servers)} for break-glass logins… "
                "this connects over SSH and can take a minute"
            ):
                result = await self._call(method, team=team, servers=servers or None)
        except Exception as exc:
            if not self._screen_live():
                return
            self._notify_failure(team, "Break-glass scan", exc)
            return
        if not self._screen_live():
            return
        reported = result.get("reported", 0) if isinstance(result, Mapping) else 0
        self._set_status(report_text("Break-glass scan", result))
        if reported:
            self.app.notify(
                f"Reported {reported} break-glass login(s) to the team.", severity="warning", markup=False,
            )

    def action_back(self) -> None:
        if self._action_running:
            self.app.notify("An SSH certificate action is still running: wait for it to finish.",
                            severity="warning", markup=False)
            return
        self.app.pop_screen()
