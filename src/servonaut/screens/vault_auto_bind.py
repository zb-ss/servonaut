"""Auto-bind: give each server the vault SSH key named like it, after one review.

The screen lists every server of the user's own (not a team's) with the key
from their personal vault that would be bound to it, the login and address
SSH uses, and the host keys this machine already trusts for it. Servers that
cannot be bound say why. Nothing is bound until the user has ticked that they
checked the host-key fingerprints and pressed Bind.
"""
from __future__ import annotations

import logging
from typing import Any, Callable, Mapping, Optional, Sequence

from servonaut.i18n import tr, trc, trn
from servonaut.utils.markup import escape_markup as escape
from servonaut.utils.vault_demo import learn, learn_key_choices, learn_vaults, vault_text
from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.css.query import NoMatches
from textual.geometry import Size
from textual.screen import ModalScreen
from textual.widgets import Button, Checkbox, DataTable, Footer, Select, Static

from servonaut.screens._busy_work import BusyWork
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.screens._vault_blocked import unopenable_sentence
from servonaut.screens._demo_resolve import connection_instance, display_text, replace_instances, team_rows
from servonaut.screens._vault_command_words import failure_words, newer_on, said_words
from servonaut.services.shared_servers import is_shared_row
from servonaut.services.vault import crypto
from servonaut.services.vault.app_update import needs_app_update
from servonaut.services.vault.auto_bind import (
    FETCH_FAILED,
    FETCHED,
    HOST_KEY_MISMATCH,
    NO_HOST_KEYS,
    READY,
    AutoBindRow,
    apply_auto_bind,
    fetch_host_keys_for_rows,
    plan_auto_bind,
)
from servonaut.services.vault.display import strip_terminal_controls, terminal_safe
from servonaut.services.vault.ec2_host_keys import key_family_from_public_key
from servonaut.widgets.action_button import ActionButton, ActionRow, action_label
from servonaut.widgets.busy_indicator import BusyIndicator
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.tick_boxes import TickBox
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen
from servonaut.widgets.dialogs import (
    DialogActions, DialogBody, DialogContent, DialogFrame, DialogNotificationSpace,
)
from servonaut.widgets.redrawn_table import RedrawnTable

logger = logging.getLogger(__name__)

# Held back while the review loads or the keys are being bound.
_ACTIONS = (
    "#auto_bind_apply",
    "#auto_bind_fetch_keys",
    "#auto_bind_all",
    "#auto_bind_none",
    "#auto_bind_trust",
    "#auto_bind_create_vault",
    "#auto_bind_import_key",
)

INTRO = tr(
    "Each of your servers gets the key from your personal vault that is named like its "
    "key pair (an AWS server's key pair name) or like the server. The host keys pinned are "
    "the ones this computer already trusts from earlier SSH connections. A server that "
    "already has a vault key is left alone."
)


class _AutoBindTrustCheckbox(TickBox):
    """Keep the native consent label complete when it wraps."""

    def get_content_height(self, container: Size, viewport: Size, width: int) -> int:
        return self.render().get_height(self.styles, width) if width else 0


class AutoBindFetchConfirmModal(ButtonKeysMixin, ModalScreen[bool]):
    """Confirm connecting once to record host keys."""

    DEFAULT_CLASSES = "dialog-screen"

    BINDINGS = [
        Binding("escape", "cancel", tr("Cancel")),
        # The key confirms; focus stays on Cancel so a stray Enter still cancels.
        Binding("y", "press_button('auto_bind_confirm_yes')", tr("Connect"), show=False),
    ]

    def __init__(self, message: str) -> None:
        super().__init__()
        self._message = message

    def compose(self) -> ComposeResult:
        heading = Static("")
        heading.display = False
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=heading,
            body=DialogBody(Static(escape(self._message), id="auto_bind_confirm_message")),
            actions=DialogActions(
                Button(action_label(tr("Cancel"), "esc"), id="auto_bind_confirm_no"),
                Button(action_label(tr("Connect"), "y"), variant="primary", id="auto_bind_confirm_yes"),
                id="auto_bind_confirm_actions",
            ),
            severity="warning", id="auto_bind_confirm_container",
        )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "auto_bind_confirm_yes":
            self.dismiss(True)
        elif event.button.id == "auto_bind_confirm_no":
            self.dismiss(False)

    def action_cancel(self) -> None:
        self.dismiss(False)


class _AutoBindReviewBody(DialogBody):
    """Keep the review as the initial keyboard target before confirmation."""

    def allow_focus(self) -> bool:
        return VerticalScroll.allow_focus(self)


class VaultAutoBindReviewModal(ButtonKeysMixin, ModalScreen[bool]):
    """Review host keys and fingerprints before binding."""

    DEFAULT_CLASSES = "dialog-screen"

    BINDINGS = [
        Binding("escape", "cancel", tr("Cancel")),
        # Disabled until the fingerprints are ticked or all verified: then the key does nothing.
        Binding("ctrl+s", "press_button('vault_auto_bind_review_confirm')", tr("Bind"), show=False),
    ]

    def __init__(
        self,
        rows: Sequence[AutoBindRow],
        *,
        server_name_fn: Callable[[AutoBindRow], str],
        scrub_fn: Callable[[object], str],
        team: Optional[str] = None,
        team_name: Optional[str] = None,
    ) -> None:
        super().__init__()
        self._review_rows = list(rows)
        self._server_name = server_name_fn
        self._scrub = scrub_fn
        self._team = team
        self._team_name = team_name
        self._all_verified = bool(self._review_rows) and all(row.verified for row in self._review_rows)

    def refresh_after_demo_toggle(self) -> None:
        self.refresh(recompose=True)
        self.call_after_refresh(
            lambda: self.query_one("#vault_auto_bind_review_cancel", Button).focus())

    def compose(self) -> ComposeResult:
        heading = [Static(tr("Review host keys before binding"), id="auto_bind_review_title")]
        if self._team:
            team_display = self._scrub(self._team_name or self._team)
            heading.append(Static(
                tr("Everyone in {team} will connect with these keys.", team=escape(team_display)),
                id="auto_bind_review_team_note",
            ))
        items = []
        for row in self._review_rows:
            s_name = self._scrub(self._server_name(row))
            addr = f"{row.host}:{row.port}" if row.host and row.port != 22 else (row.host or "")
            login_addr = f"{row.login}@{addr}" if row.login else addr
            fields = [Static(f"[bold]{escape(s_name)}[/bold] ({escape(self._scrub(login_addr))})")]
            if row.host_keys:
                for key in row.host_keys:
                    family = key_family_from_public_key(key)
                    try:
                        fp = crypto.ssh_public_fingerprint(key)
                    except Exception:
                        fp = tr("unknown fingerprint")
                    fields.append(Static(f"  {escape(family)} · {escape(self._scrub(fp))}"))
            source = row.verification_source or (
                tr("verified by AWS console output") if row.verified else tr("trusted by this computer")
            )
            shown_source = escape(self._scrub(source))
            # The service says "not verified" in the source it reports.
            if not row.verified or "not verified" in (row.verification_source or ""):
                heading_line = tr("Verification:")
                fields.append(Static(
                    f"  [dim]{heading_line}[/dim]\n    [dim]{shown_source}[/dim]",
                    classes="auto_bind_review_source",
                ))
            else:
                source_line = tr("Source: {source}", source=shown_source)
                fields.append(Static(
                    f"  [dim]{source_line}[/dim]",
                    classes="auto_bind_review_source",
                ))
            items.append(Vertical(*fields, classes="auto_bind_review_item"))
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Vertical(*heading),
            body=_AutoBindReviewBody(*items, id="auto_bind_review_scroll"),
            status=TickBox(
                tr("I checked these fingerprints: pin them"),
                value=self._all_verified,
                id="vault_auto_bind_review_use_trusted",
                disabled=False,
            ),
            actions=DialogActions(
                Button(action_label(tr("Cancel"), "esc"), id="vault_auto_bind_review_cancel"),
                Button(
                    action_label(tr("Bind"), "ctrl+s"), variant="primary",
                    id="vault_auto_bind_review_confirm", disabled=not self._all_verified,
                ),
                id="auto_bind_review_actions",
            ),
            size="large", id="auto_bind_review_container",
        )

    def on_checkbox_changed(self, event: Checkbox.Changed) -> None:
        if event.checkbox.id == "vault_auto_bind_review_use_trusted":
            btn = self.query_one("#vault_auto_bind_review_confirm", Button)
            btn.disabled = not (event.value or self._all_verified)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "vault_auto_bind_review_confirm":
            self.dismiss(True)
        elif event.button.id == "vault_auto_bind_review_cancel":
            self.dismiss(False)

    def action_cancel(self) -> None:
        self.dismiss(False)


class VaultAutoBindScreen(ButtonKeysMixin, WorkspaceScreen):
    """Review and bind vault SSH keys to the servers named like them."""

    CHAT_REFLOW = True
    # Leave room for two action columns and content padding.
    CHAT_MIN_CONTENT_WIDTH = 56
    # Wider content can show the complete multi-column action grid.
    CONTENT_NARROW_WIDTH = 110

    DEFAULT_CSS = """
    VaultAutoBindScreen #auto_bind_empty_bridges {
        height: auto;
        margin-top: 1;
    }
    VaultAutoBindScreen #auto_bind_empty_bridges.-hidden {
        display: none;
    }
    VaultAutoBindScreen #auto_bind_create_vault,
    VaultAutoBindScreen #auto_bind_import_key {
        width: auto;
        min-width: 0;
        margin-right: 1;
    }
    """

    BINDINGS = [
        Binding("escape", "back", tr("Back"), show=True),
        Binding("space", "toggle_row", tr("Select"), show=True),
        Binding("f", "fetch_host_keys", tr("Fetch host keys"), show=True),
        Binding("r", "reload", tr("Check again"), show=True),
        Binding("b", "press_button('auto_bind_apply')", tr("Bind selected"), show=True),
        Binding("a", "press_button('auto_bind_all')", tr("Select all"), show=True),
        Binding("n", "press_button('auto_bind_none')", tr("Select none"), show=True),
        Binding("c", "press_button('auto_bind_create_vault')", tr("Create vault"), show=False),
        Binding("p", "press_button('auto_bind_import_key')", tr("Import SSH key"), show=False),
    ]

    def __init__(self) -> None:
        super().__init__()
        self._rows: list[AutoBindRow] = []
        self._selected: set[int] = set()
        self._vault_id: Optional[str] = None
        self._team: Optional[str] = None
        self._team_name: Optional[str] = None
        self._team_role: Optional[str] = None
        self._selected_target: str = "personal"
        self._has_personal_vault: bool = True
        self._team_vault_options_raw: list[tuple[str, str, str]] = []
        self._team_vault_map: dict[str, tuple[str, str, str, str]] = {}
        self._vault_options: list[tuple[str, str]] = [(tr("Personal vault: binds for you"), "personal")]
        # Real record (by identity) -> the row as the instance list shows it,
        # so demo mode shows its stand-in names while the real ones are bound.
        self._shown_as: dict[int, Mapping[str, Any]] = {}
        self._status_raw = ""
        self._busy = BusyWork(self, "#auto_bind_busy", display=self.scrub_for_display)
        self._bridge_creatable: list[dict[str, Any]] = []

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls(tr("Auto-bind vault keys"))
        with Horizontal(id="auto_bind_layout"):
            with Horizontal(id="main-layout", classes="workspace-chat-layout"):
                yield self.workspace_sidebar()
                with Vertical(id="auto_bind_content", classes="workspace-content"):
                    with Vertical(id="auto_bind_scope"):
                        with Horizontal(id="auto_bind_heading"):
                            yield Static(tr("[bold]Auto-bind vault keys[/bold]"), id="auto_bind_title")
                            yield Select[str](
                                [(Text(tr("Personal vault: binds for you")), "personal")],
                                value="personal",
                                prompt=tr("Select vault…"),
                                id="auto_bind_vault_select",
                                allow_blank=False,
                                compact=True,
                            )
                        yield Static(INTRO, id="auto_bind_intro", markup=False)
                        with Horizontal(id="auto_bind_empty_bridges", classes="-hidden"):
                            yield Button(action_label(tr("Create vault…"), "c"), id="auto_bind_create_vault", variant="primary")
                            yield Button(action_label(tr("Import SSH key…"), "p"), id="auto_bind_import_key", variant="default")
                    yield BusyIndicator(id="auto_bind_busy")
                    yield Static("", id="auto_bind_status", markup=False)
                    with Horizontal(id="auto_bind_workspace"):
                        records = Vertical(
                            RedrawnTable(id="auto_bind_table", cursor_type="row", zebra_stripes=True),
                            id="auto_bind_records",
                        )
                        records.border_title = tr("Server matches")
                        yield records
                        review = Vertical(
                            VerticalScroll(
                                Static("", id="auto_bind_detail", markup=False),
                                id="auto_bind_detail_scroll",
                            ),
                            _AutoBindTrustCheckbox(
                                tr("I checked these host-key fingerprints: pin them"),
                                id="auto_bind_trust", compact=True,
                            ),
                            id="auto_bind_review",
                        )
                        review.border_title = tr("Host-key review")
                        yield review
                    with Horizontal(id="auto_bind_actions"):
                        with Vertical(id="auto_bind_binding_actions"):
                            yield Static(tr("Binding"), classes="credential_action_heading")
                            with ActionRow(classes="credential_binding_buttons"):
                                yield ActionButton(tr("Bind selected"), "b", role="primary", id="auto_bind_apply")
                                yield ActionButton(tr("Fetch host keys"), "f", short=tr("Fetch"), id="auto_bind_fetch_keys")
                        with Vertical(id="auto_bind_selection_actions"):
                            yield Static(tr("Selection"), classes="credential_action_heading")
                            with ActionRow(classes="credential_selection_buttons"):
                                yield ActionButton(tr("Select all"), "a", id="auto_bind_all")
                                yield ActionButton(tr("Select none"), "n", id="auto_bind_none")
                                yield ActionButton(tr("Back"), "esc", id="auto_bind_back")
        yield Footer()


    def on_mount(self) -> None:
        self._sync_compact_layout()
        table = self.query_one("#auto_bind_table", DataTable)
        table.add_columns(
            trc("column: chosen for binding", "Bind"), tr("Server"), tr("Status"), tr("Vault key"),
            tr("Matched by"), trc("column: user name for SSH", "Login"), tr("Address"),
        )
        self._sync_apply()
        self._sync_fetch()
        self.action_reload()

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id == "auto_bind_vault_select":
            if event.value != event.select.value:
                return
            val = str(event.value) if event.value is not Select.NULL else "personal"
            if val != self._selected_target:
                self._selected_target = val
                self.action_reload()

    def on_resize(self) -> None:
        self._sync_compact_layout()

    def _sync_compact_layout(self) -> None:
        """Keep the short-terminal presentation alongside content-width reflow."""
        short = self.size.height <= 32
        self.set_class(short, "-short")
        # A short terminal has no room for bordered buttons: one row each.
        for button in self.query(ActionButton):
            button.compact = short

    # ------------------------------------------------------------------
    # Display helpers
    # ------------------------------------------------------------------

    def scrub_for_display(self, value: object) -> str:
        """Demo-safe text: key names, logins and addresses are hidden in demo mode."""
        text = strip_terminal_controls(value)
        if not getattr(self.app, "demo_mode", False):
            return text
        return vault_text(self.app, display_text(self.app, text))

    def _build_picker_options(self) -> list[tuple[Text, str]]:
        options: list[tuple[Text, str]] = []
        if self._has_personal_vault:
            options.append((Text(tr("Personal vault: binds for you")), "personal"))
        for key, slug, raw_name in self._team_vault_options_raw:
            clean_name = self.scrub_for_display(raw_name)
            options.append((
                Text(tr("Team vault: {name} (binds for everyone in it)", name=clean_name)),
                key,
            ))
        return options

    def _sync_intro(self) -> None:
        try:
            intro = self.query_one("#auto_bind_intro", Static)
        except NoMatches:
            return
        if self._team:
            clean_team = self.scrub_for_display(self._team_name or self._team)
            intro.update(tr(
                "Each shared server of {team} gets the key from the team vault that is named like its "
                "key pair (an AWS server's key pair name) or like the server. The host keys pinned are "
                "the ones this computer already trusts from earlier SSH connections. A server that "
                "already has a team key is left alone.",
                team=clean_team,
            ))
        else:
            intro.update(INTRO)

    def refresh_after_demo_toggle(self) -> None:
        self._render_rows()
        self._status(self._status_raw)
        self._sync_intro()
        self._busy.redraw()
        try:
            select = self.query_one("#auto_bind_vault_select", Select)
        except NoMatches:
            return
        options = self._build_picker_options()
        new_tuples = [(str(opt[0]), opt[1]) for opt in options]
        if self._vault_options != new_tuples:
            current_val = select.value
            select.set_options(options)
            self._vault_options = new_tuples
            if current_val in {opt[1] for opt in options}:
                select.value = current_val

    def _status(self, message: str) -> None:
        self._status_raw = message
        try:
            self.query_one("#auto_bind_status", Static).update(
                Text(self.scrub_for_display(message))
            )
        except NoMatches:
            pass

    def _server_name(self, row: AutoBindRow) -> str:
        shown = self._shown_as.get(id(row.instance), row.instance)
        return str(shown.get("name") or shown.get("id") or "server")

    def _render_rows(self) -> None:
        try:
            table = self.query_one("#auto_bind_table", DataTable)
        except NoMatches:
            return
        cursor = table.cursor_row
        table.clear()
        for index, row in enumerate(self._rows):
            if index in self._selected:
                mark = "[x]"
            elif row.ready and row.result is None:
                mark = "[ ]"
            else:
                mark = ""
            key_name = row.match.name if row.match is not None else ""
            matched_by = row.match.matched_by if row.match is not None else ""
            address = f"{row.host}:{row.port}" if row.host and row.port != 22 else (row.host or "")
            # Every value comes from a provider, the vault or the user: inert text.
            table.add_row(
                Text(mark),
                Text(self._server_name(row)),
                Text(row.status_label),
                Text(self.scrub_for_display(key_name)),
                Text(matched_by),
                Text(self.scrub_for_display(row.login or "")),
                Text(self.scrub_for_display(address)),
                key=str(index),
            )
        if self._rows:
            table.move_cursor(row=min(max(cursor, 0), len(self._rows) - 1))
        self._show_detail()
        self._sync_apply()
        self._sync_fetch()

    def _can_fetch_host_keys(self) -> tuple[bool, str]:
        if self._busy.is_busy:
            return False, ""
        has_no_host_keys = any(row.status == NO_HOST_KEYS for row in self._rows)
        if not has_no_host_keys:
            return False, tr("None of the servers need a host key fetched.")
        service = self._service()
        if service is None:
            return False, tr("Vault services are unavailable.")
        records = getattr(service, "records_new_host_keys", None)
        can_record = bool(records()) if callable(records) else False
        if not can_record:
            mode = "yes"
            conn_svc = getattr(service, "connection_service", None)
            if conn_svc is not None and hasattr(conn_svc, "host_key_policy"):
                try:
                    mode = conn_svc.host_key_policy().mode
                except Exception:
                    pass
            reason = tr(
                "Connecting does not record new host keys with {setting} = {mode}: "
                "fetch them one by one with Use Vault Key, or paste verified keys.",
                setting="ssh.host_key_checking", mode=mode,
            )
            return False, reason
        return True, ""

    def _sync_fetch(self) -> None:
        try:
            btn = self.query_one("#auto_bind_fetch_keys", Button)
        except Exception:
            return
        if self._busy.holds("#auto_bind_fetch_keys"):
            return
        can_fetch, reason = self._can_fetch_host_keys()
        btn.disabled = not can_fetch
        btn.tooltip = (
            reason if not can_fetch and reason else tr("Connect once to record host keys for servers missing them (f)")
        )

    def _show_detail(self) -> None:
        detail = self.query_one("#auto_bind_detail", Static)
        table = self.query_one("#auto_bind_table", DataTable)
        if not self._rows or not 0 <= table.cursor_row < len(self._rows):
            detail.update("")
            return
        row = self._rows[table.cursor_row]
        text = f"{self._server_name(row)}: {said_words(self.app, row.status_text_for('tui'))}"
        if row.login and row.login_source:
            login_line = tr("Login: {login} (from {source})", login=row.login, source=row.login_source)
            text += f"\n{login_line}"
        for note in row.notes:
            note_line = tr("Note: {note}", note=said_words(self.app, note))
            text += f"\n{note_line}"
        if row.host_keys:
            prints = "\n".join(f"  {crypto.ssh_public_fingerprint(key)}" for key in row.host_keys)
            if row.status == READY and not row.verification_source:
                heading = tr("Host keys this computer trusts for {host}:", host=row.host)
            elif row.verification_source:
                heading = tr("Host keys for {host} ({source}):", host=row.host, source=row.verification_source)
            else:
                heading = tr("Host keys for {host}:", host=row.host)
            text += f"\n{heading}\n{prints}"
        elif row.status == NO_HOST_KEYS:
            can_fetch, reason = self._can_fetch_host_keys()
            if not can_fetch and reason:
                text += f"\n{reason}"
        detail.update(self.scrub_for_display(text))

    def _sync_apply(self) -> None:
        apply = self.query_one("#auto_bind_apply", ActionButton)
        if self._busy.holds("#auto_bind_apply"):
            return  # running work gives the button back its state when it ends
        count = len(self._selected)
        label = tr("Bind selected ({selected})", selected=count) if count else tr("Bind selected")
        if apply.words != label:
            apply.set_text(label)
        apply.disabled = count == 0
        self.refresh_bindings()

    # ------------------------------------------------------------------
    # Loading the review
    # ------------------------------------------------------------------

    def _service(self) -> Any:
        return getattr(self.app, "vault_command_service", None)

    def _servers(self) -> list[Mapping[str, Any]]:
        """The real records of the servers the instance list shows."""
        has_real = getattr(self.app, "has_real_record", None)
        self._shown_as = {}
        servers = []
        for shown in getattr(self.app, "instances", None) or []:
            if not isinstance(shown, dict):
                continue
            if callable(has_real) and has_real(shown) is False:
                continue  # a demo stand-in with no real server behind it is never bound
            real = connection_instance(self.app, shown)
            self._shown_as[id(real)] = shown
            servers.append(real)
        return servers

    def action_reload(self) -> None:
        if self._busy.is_busy:
            return
        self.run_worker(self._load, group="vault_auto_bind", exclusive=True)

    def _set_bridge_buttons(self, *, show_create: bool = False, show_import: bool = False) -> None:
        container = self.query_one("#auto_bind_empty_bridges", Horizontal)
        create_btn = self.query_one("#auto_bind_create_vault", Button)
        import_btn = self.query_one("#auto_bind_import_key", Button)
        create_btn.display = show_create
        import_btn.display = show_import
        self.refresh_bindings()
        if show_import and not show_create:
            import_btn.variant = "primary"
        else:
            create_btn.variant = "primary"
            import_btn.variant = "default"
        container.set_class(not (show_create or show_import), "-hidden")

    async def _load(self) -> None:
        service = self._service()
        if service is None:
            self._set_bridge_buttons()
            self._status(tr("Vault services are unavailable: sign in, then open the Vault screen."))
            return
        self._set_bridge_buttons()
        self._bridge_creatable = []
        with self._busy.running(tr("Finding your personal vault…"), hold=_ACTIONS) as job:
            try:
                vaults = await service.list_vaults()
                learn_vaults(self.app, vaults)
            except Exception as exc:
                self._status(tr("Could not load your vaults ({reason}).", reason=failure_words(self.app, exc)))
                return
            # Kept rather than raised: team vaults stay usable when the personal one does not check.
            personal_vault_id, personal_fault = None, None
            try:
                personal_vault_id = await service.own_personal_vault_id(vaults)
            except Exception as exc:
                personal_fault = exc

            # Team role and name come from the team's real shared rows (team_rows(self.app))
            # or live team service membership when Teams hasn't been visited yet.
            shared = team_rows(self.app)
            shared_by_slug: dict[str, list[dict[str, Any]]] = {}
            for row in shared:
                slug = row.get("team_slug")
                if slug:
                    shared_by_slug.setdefault(str(slug), []).append(row)

            teams_by_slug: dict[str, dict[str, Any]] = {}
            needs_team_lookup = any(
                v.get("kind") == "team"
                and v.get("my_grant") is not None
                and str((v.get("team") or {}).get("slug") or v.get("team_slug") or "") not in shared_by_slug
                for v in vaults
            )
            if needs_team_lookup:
                team_svc = getattr(self.app, "team_service", None) or getattr(service, "teams", None)
                if team_svc is not None and hasattr(team_svc, "list_teams"):
                    try:
                        for t in await team_svc.list_teams() or []:
                            if isinstance(t, Mapping) and t.get("slug"):
                                teams_by_slug[str(t["slug"])] = dict(t)
                    except Exception:
                        logger.debug("Could not inspect teams during auto-bind vault discovery", exc_info=True)

            for row in shared:
                learn(self.app, "team", row.get("team_name"), row.get("team_slug"))
            for row in teams_by_slug.values():
                learn(self.app, "team", row.get("name"), row.get("slug"))
            team_vault_map: dict[str, tuple[str, str, str, str]] = {}
            team_vault_options_raw: list[tuple[str, str, str]] = []
            # Why each team vault is not offered, for when nothing is.
            not_offered: list[str] = []
            for v in vaults:
                if v.get("kind") != "team":
                    continue
                team_info = v.get("team") if isinstance(v.get("team"), Mapping) else {}
                slug = str(team_info.get("slug") or v.get("team_slug") or "")
                if not slug:
                    continue
                team_shared = shared_by_slug.get(slug, [])
                team_entry = teams_by_slug.get(slug)
                label = str(
                    (team_shared[0].get("team_name") if team_shared else None)
                    or (team_entry.get("name") if team_entry else None)
                    or team_info.get("name") or v.get("label") or slug
                )
                if needs_app_update(v):
                    not_offered.append(tr(
                        "{vault}: its vault uses the new vault format; update Servonaut on this computer to open it",
                        vault=label,
                    ))
                    continue
                if v.get("my_grant") is None:
                    not_offered.append(tr("{vault}: your access to its vault is not granted yet", vault=label))
                    continue
                if team_shared:
                    real_role = str(team_shared[0].get("team_role") or "")
                elif team_entry is not None:
                    real_role = str(team_entry.get("role") or "")
                else:
                    not_offered.append(tr("{vault}: no shared servers are listed (open the team on the Teams screen)", vault=label))
                    continue
                role = real_role.lower()
                if role in {"owner", "admin"}:
                    key = f"team:{slug}"
                    team_vault_options_raw.append((key, slug, label))
                    team_vault_map[key] = (str(v["vault_id"]), slug, label, real_role)
                else:
                    not_offered.append(tr("{vault}: only a team owner or admin can bind its keys", vault=label))

            # A vault that cannot be opened is not offered; why is said when nothing else is.
            unopenable = (unopenable_sentence(personal_fault, newer=newer_on(self.app))
                          if personal_fault is not None else None)
            self._has_personal_vault = bool(personal_vault_id) or (personal_fault is not None and unopenable is None)
            self._team_vault_options_raw = team_vault_options_raw
            self._team_vault_map = team_vault_map

            options = self._build_picker_options()
            if not options:
                if callable(getattr(service, "creatable_vaults", None)):
                    try:
                        creatable = await service.creatable_vaults(vaults)
                        self._bridge_creatable = [dict(opt) for opt in creatable if isinstance(opt, Mapping)]
                    except Exception:
                        self._bridge_creatable = []
                can_create = bool(self._bridge_creatable)
                message = (
                    tr("You have no personal vault yet: use Create vault below and import your SSH keys.")
                    if can_create
                    else tr("You have no personal vault yet: create a vault and import your SSH keys into it.")
                )
                message = unopenable or message
                if not_offered:
                    reasons = trc("between list items that hold commas", "; ").join(not_offered)
                    refused = tr("Team vaults not offered: {vaults}.", vaults=reasons)
                    message = f"{message} {refused}"
                self._set_bridge_buttons(show_create=can_create)
                self._status(message)
                return

            select = self.query_one("#auto_bind_vault_select", Select)
            new_options = [(str(opt[0]), opt[1]) for opt in options]
            if self._vault_options != new_options:
                select.set_options(options)
                self._vault_options = new_options
            if self._selected_target not in {opt[1] for opt in options}:
                self._selected_target = options[0][1]
            if select.value != self._selected_target:
                select.value = self._selected_target

            if self._selected_target == "personal":
                if personal_fault is not None:
                    self._team = None
                    self._rows, self._selected = [], set()
                    self._render_rows()
                    self._status(tr(
                        "Could not load your vaults ({reason}).", reason=failure_words(self.app, personal_fault),
                    ))
                    return
                if not personal_vault_id:
                    self._status(tr(
                        "You have no personal vault yet: create a personal vault and import your SSH keys into it."
                    ))
                    return
                self._vault_id = personal_vault_id
                self._team = None
                self._team_name = None
                self._team_role = None
            else:
                self._vault_id, self._team, self._team_name, self._team_role = self._team_vault_map[self._selected_target]

            self._sync_intro()

            # Every key's name is decrypted locally to compare it.
            if self._team:
                clean_team = self.scrub_for_display(self._team_name or self._team)
                self._busy.say(job, tr("Reading the names of team vault SSH keys for {team}…", team=clean_team))
            else:
                self._busy.say(job, tr("Reading the names of your vault's SSH keys… this can take a few seconds"))
            try:
                keys = await service.ssh_key_choices(vault_id=self._vault_id, name_limit=None)
                learn_key_choices(self.app, keys)
            except Exception as exc:
                self._status(tr("Could not read your vault's SSH keys ({reason}).", reason=failure_words(self.app, exc)))
                return
            if not keys:
                can_import = bool(self._vault_id and callable(getattr(service, "import_keys", None)))
                self._set_bridge_buttons(show_import=can_import)
                if self._team:
                    clean_team = self.scrub_for_display(self._team_name or self._team)
                    self._status(
                        tr("Team vault for {team} has no SSH key yet: use Import SSH key below.", team=clean_team)
                        if can_import
                        else tr("Team vault for {team} has no SSH key yet: import keys first.", team=clean_team)
                    )
                else:
                    self._status(
                        tr("Your personal vault has no SSH key yet: use Import SSH key below.")
                        if can_import
                        else tr("Your personal vault has no SSH key yet: import keys first.")
                    )
                return
            self._busy.say(job, tr("Checking each server's vault key, login and trusted host keys…"))
            try:
                if self._team:
                    team_svc = getattr(self.app, "team_service", None) or getattr(service, "teams", None)
                    team_servers = None
                    if team_svc is not None:
                        try:
                            from servonaut.services.shared_servers import load_shared_servers
                            team_rec = None
                            if hasattr(team_svc, "list_teams"):
                                try:
                                    known_teams = await team_svc.list_teams()
                                    for t in known_teams or []:
                                        if isinstance(t, Mapping) and t.get("slug") == self._team:
                                            team_rec = dict(t)
                                            break
                                except Exception:
                                    pass
                            if team_rec is None:
                                team_rec = {
                                    "slug": self._team,
                                    "name": self._team_name or self._team,
                                    "role": self._team_role or "admin",
                                }
                            res = await load_shared_servers(team_svc, teams=[team_rec])
                            if not res.problems:
                                team_servers = list(res.rows)
                        except Exception as exc:
                            logger.warning("Could not load fresh shared servers for team %s: %s", self._team, exc)
                    all_servers = self._servers()
                    own_servers = [s for s in all_servers if not is_shared_row(s)]
                    if team_servers is not None:
                        for s in team_servers:
                            for shown in getattr(self.app, "instances", None) or []:
                                if shown.get("is_shared") and (shown.get("team_slug"), str(shown.get("id"))) == (s.get("team_slug"), str(s.get("id"))):
                                    self._shown_as[id(s)] = shown
                                    break
                        plan_input = own_servers + team_servers
                    else:
                        plan_input = all_servers
                    rows = await plan_auto_bind(service, plan_input, keys, team=self._team)
                else:
                    rows = await plan_auto_bind(service, self._servers(), keys)
            except Exception as exc:
                logger.warning("Auto-bind review failed: %s", type(exc).__name__)
                self._status(tr("Could not check your servers ({reason}).", reason=failure_words(self.app, exc)))
                return
        self._rows = rows
        self._selected = {index for index, row in enumerate(rows) if row.ready}
        self._render_rows()
        self._sync_fetch()
        ready = len(self._selected)
        if not rows:
            if self._team:
                clean_team = self.scrub_for_display(self._team_name or self._team)
                self._status(tr("Team {team} has no shared servers to bind a key to.", team=clean_team))
            else:
                self._status(tr("You have no servers of your own to bind a key to."))
        elif ready:
            self._status(trn(
                "{ready} of {count} server can get a vault key. Check their host-key fingerprints "
                "(shown for the highlighted server), tick the box and press Bind selected.",
                "{ready} of {count} servers can get a vault key. Check their host-key fingerprints "
                "(shown for the highlighted server), tick the box and press Bind selected.",
                ready=ready, count=len(rows),
            ))
        else:
            if self._team:
                clean_team = self.scrub_for_display(self._team_name or self._team)
                self._status(trn(
                    "The {count} shared server of {team} can't get a vault key automatically: see its status.",
                    "None of the {count} shared servers of {team} can get a vault key automatically: see each status.",
                    count=len(rows), team=clean_team,
                ))
            else:
                self._status(trn(
                    "Your {count} server can't get a vault key automatically: see its status.",
                    "None of your {count} servers can get a vault key automatically: see each status.",
                    count=len(rows),
                ))

    # ------------------------------------------------------------------
    # Choosing, fetching, and binding
    # ------------------------------------------------------------------

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        self._show_detail()

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        self.action_toggle_row()

    def action_toggle_row(self) -> None:
        if self._busy.is_busy or not self._rows:
            return
        index = self.query_one("#auto_bind_table", DataTable).cursor_row
        if not 0 <= index < len(self._rows):
            return
        row = self._rows[index]
        if not row.ready or row.result is not None:
            return
        self._selected.symmetric_difference_update({index})
        self._render_rows()

    def action_fetch_host_keys(self) -> None:
        can_fetch, reason = self._can_fetch_host_keys()
        if not can_fetch or self._busy.is_busy:
            if reason and any(row.status == NO_HOST_KEYS for row in self._rows):
                self._status(reason)
            return
        target_rows = [row for row in self._rows if row.status == NO_HOST_KEYS]
        if not target_rows:
            return
        n = len(target_rows)
        msg = trn(
            "Connect once to this server to read its host key? Nothing is trusted or bound until you review the keys.",
            "Connect once to each of {count} servers to read its host key? "
            "Nothing is trusted or bound until you review the keys.",
            count=n,
        )

        def on_confirmed(confirmed: bool) -> None:
            if confirmed:
                self.run_worker(
                    self._run_fetch_host_keys(target_rows),
                    group="vault_auto_bind_host_keys",
                    exclusive=True,
                )

        self.app.push_screen(AutoBindFetchConfirmModal(msg), on_confirmed)

    async def _run_fetch_host_keys(self, target_rows: list[AutoBindRow]) -> None:
        service = self._service()
        if service is None or not target_rows:
            return
        total = len(target_rows)
        with self._busy.running(tr("Fetching host keys ({position} of {total})…", position=1, total=total), hold=_ACTIONS) as job:
            def progress(index: int, row: AutoBindRow) -> None:
                self._busy.say(job, tr("Fetching host keys ({position} of {total})…", position=index, total=total))

            await fetch_host_keys_for_rows(
                service,
                target_rows,
                on_progress=progress,
                accounts=getattr(self.app, "accounts", None),
            )

        newly_ready = {i for i, row in enumerate(self._rows) if row.status == FETCHED and row.result is None}
        self._selected |= newly_ready
        self._render_rows()
        self._sync_fetch()

        fetched_count = sum(row.status == FETCHED for row in target_rows)
        failed_count = sum(row.status in {FETCH_FAILED, HOST_KEY_MISMATCH} for row in target_rows)
        message = trn(
            "Fetched host keys for {fetched} of {count} server.",
            "Fetched host keys for {fetched} of {count} servers.",
            fetched=fetched_count, count=total,
        )
        if failed_count:
            failures = tr("{failed} failed or mismatched: see status.", failed=failed_count)
            message = f"{message} {failures}"
        self._status(message)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        button = event.button.id
        if button == "auto_bind_back":
            self.action_back()
        elif button == "auto_bind_fetch_keys":
            self.action_fetch_host_keys()
        elif button == "auto_bind_all":
            self._selected = {i for i, row in enumerate(self._rows) if row.ready and row.result is None}
            self._render_rows()
        elif button == "auto_bind_none":
            self._selected.clear()
            self._render_rows()
        elif button == "auto_bind_apply":
            self._start_binding()
        elif button == "auto_bind_create_vault":
            self.run_worker(self._create_vault_bridge(), group="vault_auto_bind", exclusive=True)
        elif button == "auto_bind_import_key":
            self.run_worker(self._import_key_bridge(), group="vault_auto_bind", exclusive=True)

    async def _create_vault_bridge(self) -> None:
        service = self._service()
        if service is None or not self._bridge_creatable:
            return
        from servonaut.screens.vault import VaultCreateModal

        choice = await self.app.push_screen_wait(VaultCreateModal(list(self._bridge_creatable)))
        if not isinstance(choice, Mapping):
            return
        try:
            with self._busy.running(tr("Creating vault…"), hold=_ACTIONS):
                await service.create_vault(team=choice.get("team"), name=None, grant_policy="auto")
        except Exception as exc:
            self.app.notify(tr("Could not create the vault ({reason}).", reason=failure_words(self.app, exc)), severity="error", markup=False)
            return
        self.app.notify(tr("Vault created."), markup=False)
        self.action_reload()

    async def _import_key_bridge(self) -> None:
        service = self._service()
        if service is None or not self._vault_id:
            return
        from servonaut.screens.vault_import_modal import VaultImportModal

        summary = await self.app.push_screen_wait(
            VaultImportModal(
                service,
                self._vault_id,
                session_service=getattr(self.app, "bw_session_service", None),
                vault_name=self._team_name or self._team or tr("Personal vault"),
                team_vault=bool(self._team),
            )
        )
        if isinstance(summary, Mapping) and (summary.get("imported") or summary.get("duplicates")):
            self.action_reload()

    def _start_binding(self) -> None:
        if self._busy.is_busy or not self._selected:
            return
        chosen = [self._rows[index] for index in sorted(self._selected) if self._rows[index].ready]
        if not chosen:
            return

        needs_review = any(row.status == FETCHED or row.verified for row in chosen)
        if needs_review:
            def on_reviewed(confirmed: bool) -> None:
                if confirmed:
                    self.run_worker(self._bind(chosen, reviewed_fetched=True), group="vault_auto_bind", exclusive=True)

            self.app.push_screen(
                VaultAutoBindReviewModal(
                    chosen,
                    server_name_fn=self._server_name,
                    scrub_fn=self.scrub_for_display,
                    team=self._team,
                    team_name=self._team_name,
                ),
                on_reviewed,
            )
            return

        if not self.query_one("#auto_bind_trust", Checkbox).value:
            self._status(tr("Check the host-key fingerprints of the selected servers, then tick the box to pin them."))
            return
        self.run_worker(self._bind(chosen, reviewed_fetched=False), group="vault_auto_bind", exclusive=True)

    async def _bind(self, chosen: Sequence[AutoBindRow] | None = None, *, reviewed_fetched: bool = False) -> None:
        service = self._service()
        if chosen is None:
            chosen = [self._rows[index] for index in sorted(self._selected) if self._rows[index].ready]
        if service is None or self._vault_id is None or not chosen:
            return
        if self._team:
            clean_team = self.scrub_for_display(self._team_name or self._team)
            busy_msg = trn(
                "Binding vault keys to {team} shared servers ({count} server)…",
                "Binding vault keys to {team} shared servers ({count} servers)…",
                team=clean_team, count=len(chosen),
            )
        else:
            busy_msg = trn(
                "Binding vault keys ({count} server)…", "Binding vault keys ({count} servers)…", count=len(chosen),
            )
        with self._busy.running(busy_msg, hold=_ACTIONS) as job:
            def progress(index: int, row: AutoBindRow) -> None:
                self._busy.say(job, tr(
                    "Binding {position} of {total}: {server}…",
                    position=index + 1, total=len(chosen), server=self._server_name(row),
                ))

            await apply_auto_bind(
                service,
                chosen,
                vault_id=self._vault_id,
                team=self._team,
                reviewed_fetched=reviewed_fetched,
                on_progress=progress,
            )
        if self._team:
            for row in chosen:
                if row.result == "bound" and row.binding_result:
                    self._remember_team_binding(row.instance, row.binding_result)
        self._selected.clear()
        self.query_one("#auto_bind_trust", Checkbox).value = False
        self._render_rows()
        for row in chosen:
            if row.result not in (None, "bound"):
                # Kept for later: the row's status goes with the next review.
                logger.warning(
                    "Vault key binding failed for %s: %s",
                    terminal_safe(self._server_name(row)), terminal_safe(self.scrub_for_display(row.result)),
                )
        bound = sum(row.result == "bound" for row in chosen)
        failed = len(chosen) - bound
        message = trn(
            "Bound vault keys to {bound} of {count} server.",
            "Bound vault keys to {bound} of {count} servers.",
            bound=bound, count=len(chosen),
        )
        if failed:
            failures = tr("{failed} failed: see their status.", failed=failed)
            message = f"{message} {failures}"
        self._status(message)
        self.app.notify(message, severity="warning" if failed else "information", markup=False)

    def _remember_team_binding(self, target: Mapping[str, Any], result: object) -> None:
        """Keep the team's shared rows in app.instances current after binding."""
        if not isinstance(result, Mapping):
            return
        binding = result.get("credential_binding", result)
        if (
            not isinstance(binding, Mapping) or binding.get("source") != "servonaut_vault"
            or binding.get("valid") is not True or not binding.get("signature")
        ):
            return
        binding = dict(binding)
        rows = team_rows(self.app)
        team_slug = target.get("team_slug") or self._team
        target_id = (team_slug, str(target.get("id") or ""))
        for row in rows:
            if (row.get("team_slug"), str(row.get("id") or "")) != target_id:
                continue
            row["credential_binding"] = binding
            if binding.get("login_user"):
                row["login_user"] = binding["login_user"]
        replace_instances(self.app, "shared", rows)
        if isinstance(target, dict):
            target["credential_binding"] = binding
            if binding.get("login_user"):
                target["login_user"] = binding["login_user"]

    def action_back(self) -> None:
        # Leaving while binding stops the servers not reached yet; those bound stay bound.
        self.app.pop_screen()
