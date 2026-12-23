"""IP Ban Manager screen for Servonaut v2.0.

Each ban configuration acts in the AWS account it names. With several AWS
accounts configured the configuration picker shows that account.
"""

from __future__ import annotations

from typing import List, Optional, Tuple

from textual.app import ComposeResult
from textual.binding import Binding
from textual.content import Content
from textual.containers import Container, Horizontal, Vertical, VerticalScroll


from servonaut.screens._busy_work import BusyWork
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.widgets.busy_indicator import BusyIndicator
from servonaut.i18n import tr, trc
from servonaut.utils.markup import cell, literal, message_content
from servonaut.widgets.action_button import ActionButton, ActionRow
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen
from textual.widgets import (
    Button,
    DataTable,
    Footer,
    Input,
    RichLog,
    Select,
    Static,
)

from servonaut.screens._provider_accounts import (
    UnknownAccountError,
    account_ref,
    provider_accounts,
    shown_label,
)
from servonaut.widgets.redrawn_table import RedrawnTable

# The words for the actions the audit log records.
_AUDIT_ACTION_WORDS = {
    "ban": trc("audit action", "BAN"),
    "unban": trc("audit action", "UNBAN"),
}
# The words for the ways to ban an address, as the settings store them.
_METHOD_WORDS = {
    "waf": trc("ban method", "waf"),
    "security_group": trc("ban method", "security_group"),
    "nacl": trc("ban method", "nacl"),
}


class AmbiguousAddress(ValueError):
    """A shown stand-in address that stands for more than one real address."""


class BannedTable(RedrawnTable):
    """The banned addresses; Enter uses the selected one.

    The table consumes Enter for its own select binding, so the screen's
    ``enter`` binding never fires while it has focus. A mouse click only moves
    the cursor and must not overwrite an address being typed, so the key
    binding runs the screen action instead of reacting to the selected event.
    """

    BINDINGS = [Binding("enter", "use_selected_ip", tr("Use IP"), show=False)]

    def action_use_selected_ip(self) -> None:
        self.screen.action_use_selected_ip()


class IPBanScreen(ButtonKeysMixin, WorkspaceScreen):
    """IP Ban Manager: ban/unban IPs via WAF, security groups or NACLs."""

    DEFAULT_CSS = """
    IPBanScreen .workspace-content > BusyIndicator.read-loading {
        dock: top;
        height: 1;
    }
    """

    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 76
    CONTENT_NARROW_WIDTH = 96

    BINDINGS = [
        Binding("escape", "back", tr("Back"), show=True),
        Binding("r", "refresh_banned", tr("Refresh"), show=True),
        Binding("y", "copy_output", tr("Copy IP"), show=True),
        Binding("enter", "use_selected_ip", tr("Use IP"), show=True),
        # Both change live traffic, so each key reaches the confirm first.
        Binding("b", "press_button('btn_ban')", tr("Ban IP"), show=True),
        Binding("u", "press_button('btn_unban')", tr("Unban IP"), show=True),
    ]

    def __init__(self, prefill_ip: str = "", prefill_real_ip: str = "") -> None:
        """Initialize the IP ban screen.

        Args:
            prefill_ip: Optional IP address to pre-fill in the input field,
                as the caller displays it (a demo-mode stand-in when on).
            prefill_real_ip: The real address behind ``prefill_ip`` when the
                two differ; a ban of the untouched pre-fill targets it.
        """
        super().__init__()
        self._read_loading = BusyWork(self, "#read_loading")
        self._prefill_ip = prefill_ip
        self._prefill_real_ip = prefill_real_ip or prefill_ip
        self._selected_config: Optional[str] = None
        # The address field may hold a demo-mode stand-in. Stand-in addresses
        # come from a small range, so two real addresses can share one: the
        # real address travels with the value that was put in the field
        # (the pre-fill, or the table row picked by position), never looked
        # up by the stand-in alone.
        self._field_binding: Optional[Tuple[str, str]] = (
            (prefill_ip.strip(), self._prefill_real_ip.strip()) if prefill_ip else None
        )
        # Real addresses of the banned-IP table, in row order.
        self._banned_real: List[str] = []

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls(tr("IP ban manager"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            with Container(id="ip_ban_container", classes="workspace-content"):
                yield BusyIndicator(id="read_loading", classes="read-loading")
                yield Static(tr("IP access control"), id="ip_ban_title")
                yield Static(
                    tr("Choose a configuration and address before changing access."),
                    id="ip_ban_subtitle",
                )
                yield Static(
                    tr(
                        "No IP ban method is set up yet. Add a WAF IP set, security "
                        "group or network ACL in Settings → IP ban, then choose it here."
                    ),
                    id="ip_ban_empty_hint",
                )
                with VerticalScroll(id="ip_ban_workflow"):
                    with Horizontal(id="ip_ban_main_content"):
                        with Vertical(id="ip_ban_target"):
                            yield Static(tr("Change access"), classes="ip-ban-section-title")
                            with Horizontal(id="ip_ban_top_row"):
                                with Vertical(id="ip_ban_config_col"):
                                    yield Static(tr("Ban configuration"), classes="field_label")
                                    yield Select(
                                        options=self._get_config_options(),
                                        prompt=tr("Select a ban configuration"),
                                        id="ban_config_selector",
                                    )
                                with Vertical(id="ip_ban_input_col"):
                                    yield Static(tr("IP address to ban or unban"), classes="field_label")
                                    yield Input(
                                        placeholder=tr("e.g. 192.0.2.10"), id="ip_input",
                                        value=self._prefill_ip,
                                    )
                            yield Static(
                                tr(
                                    "Ban and unban apply to this configuration and its AWS account. "
                                    "Check both before changing access."
                                ),
                                id="ip_ban_scope_hint",
                            )
                        with Vertical(id="ip_ban_table_col"):
                            yield Static(tr("Banned addresses"), classes="ip-ban-section-title")
                            yield Static(
                                tr("Enter uses the selected IP; {key} copies it.", key="y"),
                                classes="ip-ban-help",
                            )
                            yield BannedTable(id="banned_table")
                            with ActionRow(id="ip_ban_selection_actions"):
                                yield ActionButton(
                                    tr("Use selected IP"), "enter", short=tr("Use IP"),
                                    id="ip_ban_use_selected",
                                )
                                yield ActionButton(
                                    tr("Copy selected IP"), "y", short=tr("Copy IP"),
                                    id="ip_ban_copy_selected",
                                )
                    with Vertical(id="ip_ban_audit_col"):
                        yield Static(tr("Recent audit log"), classes="ip-ban-section-title")
                        yield RichLog(id="audit_log", highlight=True, markup=True)
                with ActionRow(id="ip_ban_actions"):
                    yield ActionButton(tr("Ban IP"), "b", role="error", id="btn_ban")
                    yield ActionButton(tr("Unban IP"), "u", role="warning", id="btn_unban")
                    yield ActionButton(tr("Refresh list"), "r", short=tr("Refresh"), id="btn_refresh")
                    yield ActionButton(tr("Back"), "esc", id="btn_back")
        yield Footer()

    def on_mount(self) -> None:
        self._setup_table()
        self._load_audit_log()
        configs = self.app.ip_ban_service.get_configs()
        self.query_one("#ip_ban_empty_hint", Static).display = not configs
        selector = self.query_one("#ban_config_selector", Select)
        if len(configs) == 1:
            selector.value = configs[0].name
        if self._prefill_ip:
            self.query_one("#ip_input", Input).focus()
        else:
            selector.focus()

    def _demo_config_name(self, name: str) -> str:
        """Ban configurations are named by the operator (often after the
        site they protect); demo mode shows a pool name instead. Values
        and lookups keep the real name."""
        if self.app.demo_mode and self.app.redaction_service:
            return self.app.redaction_service.redact_name(name)
        return name

    def _get_config_options(self) -> List[tuple]:
        configs = self.app.ip_ban_service.get_configs()
        if not configs:
            return []
        return [(literal(self._config_label(c)), c.name) for c in configs]

    def _config_label(self, config) -> str:  # noqa: ANN001
        """``name (method)``; ``name (method, account)`` with several AWS accounts."""
        details = _METHOD_WORDS.get(config.method, str(config.method))
        accounts = provider_accounts(self.app, "aws")
        if len(accounts) > 1:
            account = getattr(config, "account", "") or accounts[0].label
            separator = trc("between items of a list", ", ")
            details = f"{details}{separator}{shown_label(self.app, account)}"
        return f"{self._demo_config_name(config.name)} ({details})"

    def _account_problem(self, config_name: str) -> Optional[str]:
        """Why *config_name* cannot be used: it names an unknown AWS account.

        An account removed in Settings leaves its ban configurations behind;
        they are refused with a pointer to the fix rather than sent to
        another account.
        """
        config = next(
            (c for c in self.app.ip_ban_service.get_configs() if c.name == config_name),
            None,
        )
        account = getattr(config, "account", "") if config is not None else ""
        if not account:
            return None
        try:
            account_ref(self.app, "aws", account)
        except UnknownAccountError:
            return tr(
                "'{name}' belongs to AWS account '{account}', which is not configured. "
                "Choose its account in Settings → IP ban.",
                name=self._demo_config_name(config_name),
                account=shown_label(self.app, account),
            )
        return None

    def _refuse_unknown_account(self, config_name: str) -> bool:
        """True, after telling the user, when the config's account is gone."""
        problem = self._account_problem(config_name)
        if problem is None:
            return False
        self.app.notify(problem, severity="error", markup=False)
        return True

    def _setup_table(self) -> None:
        table = self.query_one("#banned_table", DataTable)
        table.add_columns(
            tr("IP / CIDR"), trc("column heading", "Bans"),
            trc("column heading", "Config"), tr("Method"),
        )

    def _get_ban_counts(self) -> dict:
        """Count how many times each IP was banned from the audit log."""
        import json
        from collections import Counter
        from pathlib import Path

        counts: Counter = Counter()
        try:
            audit_path = Path(
                self.app.config_manager.get().ip_ban_audit_path
            ).expanduser()
            if audit_path.exists():
                entries = json.loads(audit_path.read_text())
                for entry in entries:
                    if entry.get("action") == "ban" and entry.get("success"):
                        ip = entry.get("ip_address", "")
                        if ip:
                            counts[ip] += 1
                            # Also count without CIDR suffix
                            if "/" not in ip:
                                counts[f"{ip}/32"] += counts[ip]
        except Exception:
            pass
        return dict(counts)

    def _load_audit_log(self) -> None:
        """Load recent audit log entries into the RichLog widget."""
        import json
        from pathlib import Path

        audit_log = self.query_one("#audit_log", RichLog)
        audit_log.clear()
        try:
            audit_path = Path(
                self.app.config_manager.get().ip_ban_audit_path
            ).expanduser()
            if not audit_path.exists():
                audit_log.write(tr("[dim]No audit log entries yet.[/dim]"))
                return
            entries = json.loads(audit_path.read_text())
            for entry in reversed(entries[-30:]):
                ts = entry.get('timestamp', '')[:19].replace('T', ' ')
                recorded = entry.get('action', '')
                action = _AUDIT_ACTION_WORDS.get(recorded, recorded.upper())
                ip = entry.get('ip_address', '')
                config = entry.get('config', '')
                success = entry.get('success', False)
                msg = entry.get('message', '')
                # Scrub ip, msg, and config BEFORE embedding in f-string markup.
                if self.app.demo_mode and self.app.redaction_service:
                    ip = self.app.redaction_service.redact_ip(ip)
                    msg = self.app.redaction_service.scrub_stream(msg)
                    config = self._demo_config_name(config)
                audit_log.write(Content.assemble(
                    literal(f"{ts} {action}", "$text-success" if success else "$text-error"),
                    " ",
                    message_content(
                        tr(
                            "[$text-accent]{address}[/$text-accent] via "
                            "[$text-warning]{config}[/$text-warning] — {reason}",
                            address="${address}", config="${config}", reason="${reason}",
                        ),
                        address=ip, config=config, reason=msg,
                    ),
                ))
        except Exception as e:
            audit_log.write(literal(tr("Error loading audit log: {error}", error=e), "$text-error"))

    def _get_selected_config(self) -> Optional[str]:
        selector = self.query_one("#ban_config_selector", Select)
        value = selector.value
        if value is Select.NULL:
            return None
        return value

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id == "ban_config_selector":
            config_name = event.value
            if config_name is not Select.NULL:
                self._selected_config = config_name
                self.run_worker(
                    self._load_banned_ips(config_name),
                    name="load_banned",
                    exclusive=True,
                )

    async def _load_banned_ips(self, config_name: str) -> None:
        table = self.query_one("#banned_table", DataTable)
        table.clear()
        configs = self.app.ip_ban_service.get_configs()
        method = next(
            (_METHOD_WORDS.get(c.method, str(c.method)) for c in configs if c.name == config_name),
            trc("ban method", "unknown"),
        )
        ban_counts = self._get_ban_counts()
        self._banned_real = []
        if self._refuse_unknown_account(config_name):
            return
        with self._read_loading.running(tr('Loading banned IPs…')):
            try:
                banned = await self.app.ip_ban_service.list_banned(config_name)
                # Rows are read back by position: stand-ins may repeat.
                self._banned_real = [str(ip) for ip in banned]
                for ip in banned:
                    # Look up count by CIDR or bare IP (use raw ip for lookup)
                    bare_ip = ip.split("/")[0] if "/" in ip else ip
                    count = ban_counts.get(bare_ip, 0) or ban_counts.get(ip, 0)
                    # display_ip is redacted; ip (raw) used for ban_counts lookup above.
                    display_ip = self.redact_display_ip(ip)
                    table.add_row(
                        display_ip, str(count) if count else "-",
                        cell(self._demo_config_name(config_name)), cell(method),
                    )
                if not banned:
                    self.app.notify(
                        tr(
                            "No IPs currently banned in '{name}'",
                            name=self._demo_config_name(config_name),
                        ),
                        markup=False,
                    )
            except Exception as e:
                self.app.notify(
                    tr("Error loading banned IPs: {error}", error=e), severity="error", markup=False
                )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        button_id = event.button.id
        if button_id == "btn_ban":
            self._do_ban()
        elif button_id == "btn_unban":
            self._do_unban()
        elif button_id == "btn_refresh":
            self.action_refresh_banned()
        elif button_id == "btn_back":
            self.action_back()
        elif button_id == "ip_ban_use_selected":
            self.action_use_selected_ip()
        elif button_id == "ip_ban_copy_selected":
            self.action_copy_output()

    def _input_ip(self) -> str:
        """The address to act on: the real one behind a shown stand-in.

        The value pre-filled or picked from the table carries its real
        address. A typed stand-in of a listed address maps back only when a
        single real address has that stand-in; otherwise the action is
        refused (raises ``AmbiguousAddress``) rather than guessed.
        Anything else was typed by the user and is used as typed.
        """
        ip = self.query_one("#ip_input", Input).value.strip()
        if self._field_binding is not None and ip == self._field_binding[0]:
            return self._field_binding[1]
        known = {
            real for real in self._banned_real + [self._prefill_real_ip.strip()] if real
        }
        if "/" not in ip:
            known = {real.split("/")[0] for real in known}
        candidates = {
            real for real in known if real != ip and self.redact_display_ip(real) == ip
        }
        if len(candidates) > 1:
            raise AmbiguousAddress(ip)
        return candidates.pop() if candidates else ip

    def redact_display_ip(self, ip: str) -> str:
        """*ip* as the screen shows it (a stand-in in demo mode)."""
        if not (self.app.demo_mode and self.app.redaction_service):
            return ip
        # IPv4 or IPv6, with or without a /prefix; other text is left alone.
        return self.app.redaction_service.redact_host(ip)

    def _notify_result(self, ip: str, config_name: str, result: dict) -> None:
        """Report a ban or unban; in demo mode without the real address."""
        message = str(result.get("message") or "")
        if self.app.demo_mode and self.app.redaction_service:
            bare = ip.split("/")[0]
            message = message.replace(ip, self.redact_display_ip(ip)).replace(
                bare, self.redact_display_ip(bare)
            ).replace(config_name, self._demo_config_name(config_name))
            message = self.app.redaction_service.scrub_stream(message)
        severity = "information" if result.get("success") else "error"
        self.app.notify(message, severity=severity, markup=False)

    def _input_ip_or_refuse(self) -> Optional[str]:
        try:
            return self._input_ip()
        except AmbiguousAddress:
            self.app.notify(
                tr(
                    "That address stands for more than one banned address in demo "
                    "mode, so nothing was sent. Pick the row in the table, or press "
                    "{key} to turn demo mode off.",
                    key="ctrl+shift+d",  # not-ui: key names
                ),
                severity="error",
                markup=False,
            )
            return None

    def _do_ban(self) -> None:
        config_name = self._get_selected_config()
        ip = self._input_ip_or_refuse()
        if ip is None:
            return
        if not config_name:
            self.app.notify(tr("Select a ban configuration first."), severity="warning")
            return
        if not ip:
            self.app.notify(tr("Enter an IP address to ban."), severity="warning")
            return
        if self._refuse_unknown_account(config_name):
            return
        self._confirm_change(
            tr("Ban IP"), "ban", ip, config_name,
            lambda: self.run_worker(self._ban_ip(ip, config_name), name="ban_ip", exclusive=True),
        )

    def _do_unban(self) -> None:
        config_name = self._get_selected_config()
        ip = self._input_ip_or_refuse()
        if ip is None:
            return
        if not config_name:
            self.app.notify(tr("Select a ban configuration first."), severity="warning")
            return
        if not ip:
            self.app.notify(tr("Enter an IP address to unban."), severity="warning")
            return
        if self._refuse_unknown_account(config_name):
            return
        self._confirm_change(
            tr("Unban IP"), "unban", ip, config_name,
            lambda: self.run_worker(self._unban_ip(ip, config_name), name="unban_ip", exclusive=True),
        )

    def _confirm_change(self, title: str, verb: str, ip: str, config_name: str, run) -> None:
        """Ask before a ban or unban changes live traffic; Cancel is focused."""
        from servonaut.screens.snapshot_manager import ConfirmModal

        address = self.redact_display_ip(ip)
        name = self._demo_config_name(config_name)
        if verb == "ban":
            question = tr(
                "Ban {address} using '{config}'? This changes live traffic at once.",
                address=address, config=name,
            )
        else:
            question = tr(
                "Unban {address} using '{config}'? This changes live traffic at once.",
                address=address, config=name,
            )
        message = literal(question)

        def done(confirmed: Optional[bool]) -> None:
            if confirmed:
                run()

        self.app.push_screen(ConfirmModal(title=title, message=message, danger=True), done)

    async def _ban_ip(self, ip: str, config_name: str) -> None:
        result = await self.app.ip_ban_service.ban_ip(ip, config_name)
        self._notify_result(ip, config_name, result)
        if result.get('success'):
            await self._load_banned_ips(config_name)
            self._load_audit_log()

    async def _unban_ip(self, ip: str, config_name: str) -> None:
        result = await self.app.ip_ban_service.unban_ip(ip, config_name)
        self._notify_result(ip, config_name, result)
        if result.get('success'):
            await self._load_banned_ips(config_name)
            self._load_audit_log()

    def action_refresh_banned(self) -> None:
        config_name = self._get_selected_config()
        if config_name:
            self.run_worker(
                self._load_banned_ips(config_name),
                name="load_banned",
                exclusive=True,
            )
        self._load_audit_log()

    def refresh_after_demo_toggle(self) -> None:
        """Redraw config labels, the address field, banned list and audit log."""
        selector = self.query_one("#ban_config_selector", Select)
        selected = selector.value
        selector.set_options(self._get_config_options())
        if selected is not Select.NULL:
            selector.value = selected
        field = self.query_one("#ip_input", Input)
        try:
            real = self._input_ip()
        except AmbiguousAddress:
            real = ""  # leave it: acting on it is refused until it is picked again
        if real:
            field.value = self.redact_display_ip(real)
            self._field_binding = (field.value, real)
        self.action_refresh_banned()

    def _get_selected_ip_from_table(self) -> Optional[str]:
        """Get the IP from the currently selected table row."""
        table = self.query_one("#banned_table", DataTable)
        if table.row_count == 0:
            return None
        try:
            row_data = table.get_row_at(table.cursor_row)
            return str(row_data[0]).strip() if row_data else None
        except Exception:
            return None

    def action_copy_output(self) -> None:
        """Copy the selected IP to the clipboard."""
        ip = self._get_selected_ip_from_table()
        if not ip:
            self.notify(tr("Select an IP from the table first"), severity="warning")
            return

        from servonaut.utils.platform_utils import copy_to_clipboard

        if copy_to_clipboard(ip):
            self.notify(tr("Copied {address} to clipboard", address=ip), markup=False)
        else:
            self.app.copy_to_clipboard(ip)
            self.notify(tr("Copied {address} to clipboard", address=ip), markup=False)

    def action_use_selected_ip(self) -> None:
        """Copy the selected IP into the input field (bound to its real address)."""
        table = self.query_one("#banned_table", DataTable)
        row = table.cursor_row
        if table.row_count == 0 or not 0 <= row < len(self._banned_real):
            self.notify(tr("Select an IP from the table first"), severity="warning")
            return
        # Strip CIDR suffix for the input field
        real = self._banned_real[row].split("/")[0]
        shown = self.redact_display_ip(real)
        field = self.query_one("#ip_input", Input)
        field.value = shown
        self._field_binding = (shown, real)
        field.focus()
        self.notify(tr("Selected {address}", address=shown), markup=False)

    def action_back(self) -> None:
        self.app.pop_screen()
