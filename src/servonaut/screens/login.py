"""Login screen for servonaut.dev OAuth2 device flow authentication."""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Callable, Optional
from urllib.parse import urlsplit

from servonaut.i18n import tr, trn
from servonaut.utils.markup import escape_markup as escape

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, ScrollableContainer
from textual.content import Content
from textual.screen import ModalScreen
from textual.style import Style as TextualStyle
from textual.timer import Timer
from textual.widgets import Button, Footer, Input, Static
from textual.worker import Worker

from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.screens._account_refresh import account_check_due, refresh_account
from servonaut.screens._browser import browser_window_available, launch_browser, open_browser_url
from servonaut.services import device_flow
from servonaut.services.plan_coverage import PlanCoverage
from servonaut.services.plan_labels import billing_url
from servonaut.utils.markup import inert_text, is_web_url, message_content
from servonaut.utils.endpoints import API_URL_ENV, EndpointOverrideError, endpoint_override_errors
from servonaut.utils.platform_utils import CopyOutcome, copy_text
from servonaut.widgets.busy_indicator import BusyIndicator
from servonaut.widgets.action_button import ActionButton, action_label
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.dialogs import DialogActions, DialogBody, DialogFrame, DialogNotificationSpace
from servonaut.widgets.secret_input import SecretInput
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen

logger = logging.getLogger(__name__)

# Shown with a refused SERVONAUT_API_URL, where a normal logout cannot revoke.
_LOCAL_SIGN_OUT_HINT = tr(
    "To sign out without contacting the server, use "
    "'Sign out on this device only'."
)


# Features that exist on the backend's plan mapping but haven't shipped on
# the CLI side yet. We suppress them from the login screen's "what you
# unlock" pitch and the logged-in entitlements list so users don't see
# features they can't actually use. When one of these lands, remove it
# from the set and it will start rendering in both places automatically.
_UNRELEASED_FEATURES = {
    "premium_ai",
    "team_workspaces",
}

# Entitlements that exist but should NOT appear in the consumer-facing
# Account feature list. Currently just admin-granted overrides: they are
# never plan-derived (backend only emits them via EntitlementOverride.
# custom_limits) so showing them as "✗ Dangerous AI tools" to every user
# is noise. Surface remains via auth.has_dangerous_ai_tools where it gates
# real UI (chat panel tool gate).
_ADMIN_ONLY_FEATURES = {
    "allow_dangerous_ai_tools",
}

# Human-readable feature names for the Account screen: the names in
# ``plan_labels`` (a test keeps the two in step), in the app's language.
# Unreleased features are filtered out so the user doesn't see things they
# can't use yet, even if the backend's plan map still lists them.
_FEATURE_LABELS = {
    "config_sync": tr("Config sync across machines"),
    "premium_ai": tr("Premium AI providers"),
    "team_workspaces": tr("Team workspaces"),
    "memory_sync": tr("Memory Sync (encrypted memory backup)"),
    "memory_drift": tr("Drift detection across re-probes"),
    "memory_digest": tr("Periodic email digests of memory changes"),
    "memory_team_share": tr("Share encrypted memory with team-mates"),
    "memory_ai_summary": tr("AI-generated memory summaries"),
    "memory_compliance_export": tr("Signed compliance export tarball"),
    "secrets_management": tr("Secrets management"),
    "secrets_team_shared": tr("Team-shared secrets"),
    "personal_vault": tr("Personal vault for SSH keys and secrets"),
    "team_vault": tr("Team vault shared with your team"),
    "ssh_ca": tr("SSH certificates for team servers"),
    "proactive_monitoring": tr("Proactive monitoring and findings"),
}


def _with_address(message: str, url: str) -> Content:
    """*message* with its ``${address}`` shown as a clickable web address."""
    content = message_content(message, address=url)
    shown = inert_text(url)
    start = content.plain.find(shown)
    if start < 0:
        return content
    end = start + len(shown)
    content = content.stylize("$text-accent", start, end)
    if not is_web_url(url):
        return content
    return content.stylize(TextualStyle(link=url), start, end)


class PassphraseModal(ModalScreen[Optional[str]]):
    """Prompt the user for a sync passphrase.

    When confirm=True (first-push), two inputs are shown and must match.
    Dismisses with the passphrase string, or None on cancel.
    """

    BINDINGS = [Binding("escape", "cancel", tr("Cancel"), show=True)]

    def __init__(self, confirm: bool = False, title: str = tr("Enter sync passphrase")) -> None:
        super().__init__(classes="dialog-screen")
        self._confirm = confirm
        self._title = title

    def compose(self) -> ComposeResult:
        from servonaut.services import config_crypto
        hint = trn(
            "Minimum {count} character. "
            "Warning: if you forget this passphrase, synced data cannot be recovered.",
            "Minimum {count} characters. "
            "Warning: if you forget this passphrase, synced data cannot be recovered.",
            count=config_crypto.MIN_PASSPHRASE_LEN,
        )
        widgets: list = [
            Static(hint, id="passphrase_hint"),
            SecretInput(placeholder=tr("passphrase"), id="input_passphrase"),
        ]
        if self._confirm:
            widgets.append(
                SecretInput(placeholder=tr("confirm passphrase"), id="input_passphrase_confirm")
            )
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(f"[bold $text-accent]{escape(self._title)}[/bold $text-accent]", id="passphrase_title"),
            body=DialogBody(*widgets),
            status=Static("", id="passphrase_error"),
            actions=DialogActions(
                Button(tr("OK"), variant="primary", id="btn_passphrase_ok"),
                Button(tr("Cancel"), id="btn_passphrase_cancel"),
                id="passphrase_buttons",
            ),
            id="passphrase_container",
            size="standard",
        )

    def on_mount(self) -> None:
        self.query_one("#input_passphrase", Input).focus()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id == "input_passphrase" and self._confirm:
            self.query_one("#input_passphrase_confirm", Input).focus()
            return
        self._submit()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn_passphrase_ok":
            self._submit()
        elif event.button.id == "btn_passphrase_cancel":
            self.dismiss(None)

    def _submit(self) -> None:
        from servonaut.services import config_crypto
        value = self.query_one("#input_passphrase", Input).value
        error_widget = self.query_one("#passphrase_error", Static)

        if len(value) < config_crypto.MIN_PASSPHRASE_LEN:
            too_short = trn(
                "Passphrase must be at least {count} character.",
                "Passphrase must be at least {count} characters.",
                count=config_crypto.MIN_PASSPHRASE_LEN,
            )
            error_widget.update(f"[$text-error]{too_short}[/$text-error]")
            return

        if self._confirm:
            confirm_value = self.query_one("#input_passphrase_confirm", Input).value
            if value != confirm_value:
                error_widget.update(f"[$text-error]{tr('Passphrases do not match.')}[/$text-error]")
                return

        self.dismiss(value)

    def action_cancel(self) -> None:
        self.dismiss(None)


class LoginScreen(ButtonKeysMixin, WorkspaceScreen):
    """OAuth2 device flow login screen for servonaut.dev."""

    DEFAULT_CSS = """
    LoginScreen #login_sync_row {
        height: auto;
        margin: 0;
        background: transparent;
    }
    LoginScreen #btn_login_sync_config {
        width: auto;
    }
    """

    BINDINGS = [
        Binding("escape", "back", tr("Back"), show=True),
        Binding("l", "press_button('btn_login')", tr("Log in"), show=True),
        Binding("c", "press_button('btn_cancel_login')", tr("Cancel login"), show=True),
        Binding("b", "press_button('btn_open_browser')", tr("Open browser"), show=True),
        Binding("y", "press_button('btn_copy_code')", tr("Copy code"), show=True),
        Binding("o", "press_button('btn_logout')", tr("Log out"), show=True),
        Binding("x", "press_button('btn_logout_local')", tr("Sign out here"), show=True),
        Binding("r", "press_button('btn_refresh_account')", tr("Refresh account"), show=True),
        Binding("s", "press_button('btn_login_sync_config')", tr("Config snapshots"), show=False),
    ]

    CHAT_REFLOW = True
    # Source estimates; native field/action fit must qualify these boundaries.
    CHAT_MIN_CONTENT_WIDTH = 76
    CONTENT_NARROW_WIDTH = 100

    def __init__(self, return_to: Optional[str] = None) -> None:
        """Open the login screen.

        Args:
            return_to: Optional screen slug to switch to after a successful
                login. Currently ``"memory_sync"`` (to
                MemorySyncSetupScreen) and ``"sync_config"`` (forward to
                SnapshotManagerScreen) are recognised. None (default)
                parks the user on the logged-in view.
        """
        super().__init__()
        self._polling: bool = False
        self._device_code: Optional[str] = None
        self._return_to: Optional[str] = return_to
        self._user_code: str = ""
        # The page the browser is sent to; "" when none may be opened.
        self._sign_in_url: str = ""
        self._approval_deadline: float = 0.0
        self._countdown: Optional[Timer] = None
        self._device_worker: Optional[Worker] = None
        # Seconds since an arbitrary point; replaceable so tests need not wait.
        self._clock: Callable[[], float] = time.monotonic

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls(tr('Servonaut account'))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            yield ScrollableContainer(
                Container(
                    Horizontal(
                        Static(f"[bold]{tr('Servonaut account')}[/bold]", id="login_title"),
                        Static(tr("Checking sign-in status…"), id="account_state_summary"),
                        id="account_heading",
                    ),
                    Static(
                        tr("Manage browser sign-in, your plan and the features available to this account."),
                        id="account_overview",
                    ),

                    # No httpx / service unavailable
                    Static(
                        "\n".join((
                            f"[$text-warning]{tr('Authentication is unavailable.')}[/$text-warning]",
                            tr(
                                "Install httpx to enable: [dim]{command}[/dim]",
                                command=escape("pip install 'servonaut[pro]'"),  # not-ui: a command
                            ),
                        )),
                        id="no_httpx_notice",
                        classes="login_notice"
                    ),

                    # Logged-out state
                    Container(
                        Container(
                            Static(f"[bold]{tr('Account features')}[/bold]", classes="account_section_heading"),
                            Static(
                                f"{tr('Log in to unlock cloud features:')}\n\n"
                                f"  [$text-success]✓[/$text-success] {tr('Config sync across machines')}\n"
                                "  [$text-success]✓[/$text-success] "
                                f"{tr('MCP relay — let AI agents dispatch commands to this machine')}",
                                id="login_description",
                            ),
                            classes="account_panel",
                        ),
                        Container(
                            Static(f"[bold]{tr('Browser sign-in')}[/bold]", classes="account_section_heading"),
                            Static(
                                tr(
                                    "Opens your browser to sign in or create your account, "
                                    "with a one-time code filled in. Without a browser here, "
                                    "you get an address and the code to use on any device."
                                ),
                                id="browser_sign_in_hint",
                            ),
                            Button(action_label(tr("Login with servonaut.dev"), "l"), variant="primary", id="btn_login"),
                            id="browser_sign_in_panel", classes="account_panel",
                        ),
                        id="logged_out_container",
                        classes="auth_state_container"
                    ),

                    # Browser sign-in: the browser opens on the code, and the
                    # address stays on screen for another device.
                    Container(
                        Static(f"[bold]{tr('Continue in your browser')}[/bold]", classes="account_section_heading"),
                        Static("", id="device_lead"),
                        Static("", id="device_code"),
                        BusyIndicator(id="account_authorization_busy", show_elapsed=False),
                        Horizontal(
                            Button(
                                action_label(tr("Open browser again"), "b"),
                                variant="primary",
                                id="btn_open_browser",
                            ),
                            Button(action_label(tr("Copy code"), "y"), id="btn_copy_code"),
                            Button(action_label(tr("Cancel"), "c"), id="btn_cancel_login"),
                            id="device_actions",
                        ),
                        Static("", id="device_url"),
                        id="device_flow_container",
                        classes="auth_state_container"
                    ),

                    # Logged-in state (hidden by default)
                    Container(
                        Container(
                            Static(f"[bold]{tr('Signed-in account')}[/bold]", classes="account_section_heading"),
                            Static("", id="account_info"),
                            Static("", id="plan_info"),
                            BusyIndicator(id="account_refresh_busy"),
                            Static(
                                tr(
                                    "Your team covers everything in Solo. "
                                    "You can cancel Solo at the end of this billing period."
                                ),
                                id="plan_offer",
                            ),
                            ActionButton(
                                tr("Open billing"),
                                id="btn_open_billing",
                                tooltip=tr("Opens your billing page in the browser"),
                                compact=True,
                            ),
                            Horizontal(
                                ActionButton(
                                    tr("Manage config snapshots"),
                                    "s",
                                    id="btn_login_sync_config",
                                    tooltip=tr("Push or pull encrypted config snapshots across devices"),
                                    compact=True,
                                ),
                                id="login_sync_row",
                            ),
                            id="account_info_header", classes="account_panel",
                        ),
                        Container(
                            Static("", id="entitlements_info"),
                            classes="account_panel",
                        ),
                        id="logged_in_container",
                        classes="auth_state_container"
                    ),

                    # Action row — kept outside the state containers so Back
                    # sits next to Login/Logout/Cancel uniformly. The buttons
                    # toggle visibility based on state but their position is
                    # stable, which keeps the modal's visual rhythm.
                    Horizontal(
                        Button(action_label(tr("Refresh account"), "r"), id="btn_refresh_account"),
                        Button(action_label(tr("Logout"), "o"), variant="error", id="btn_logout"),
                        Button(
                            action_label(tr("Sign out on this device only"), "x"),
                            variant="warning",
                            id="btn_logout_local",
                        ),
                        Button(tr("Back"), id="btn_back"),
                        id="login_actions",
                    ),
                    id="login_box"
                ),
                id="login_container",
                classes="workspace-content",
            )
        yield Footer()

    def on_mount(self) -> None:
        """Show appropriate state based on current auth status."""
        self._hide_all_sections()

        auth = getattr(self.app, "auth_service", None)
        if auth is None:
            self._show_no_httpx_state()
            return

        if auth.is_authenticated:
            # Validate token server-side in background; show logged-in optimistically
            self._show_logged_in_state()
            self.run_worker(self._validate_session(), exclusive=False)
            # Already-logged-in users coming via a return_to redirect
            # shouldn't get parked on this screen.
            self._maybe_redirect_after_login()
        else:
            self._show_logged_out_state()

    def _maybe_redirect_after_login(self) -> None:
        """Bounce the user to a follow-up screen if requested via ``return_to``.

        Only fires when the caller explicitly opted into a redirect — the
        plain login screen still parks on its logged-in view by default so
        the existing UX (sidebar nav, account info) is unchanged.
        """
        if self._return_to == "memory_sync":
            open_sync = getattr(self.app, "open_memory_sync", None)
            if callable(open_sync):
                open_sync()
                return
            from servonaut.screens.memory_sync_setup import MemorySyncSetupScreen
            self.app.switch_screen(MemorySyncSetupScreen())
        elif self._return_to == "sync_config":
            # Same entitlement check the sidebar nav applies — a logged-in
            # Free user shouldn't bounce into a screen that immediately
            # tells them sync is unavailable.
            auth = getattr(self.app, "auth_service", None)
            if auth and auth.has_feature("config_sync"):
                from servonaut.screens.snapshot_manager import SnapshotManagerScreen
                self.app.switch_screen(SnapshotManagerScreen())

    # ------------------------------------------------------------------
    # UI state helpers
    # ------------------------------------------------------------------

    def _hide_all_sections(self) -> None:
        """Hide every conditional section, plus every per-state action button.

        Each show_* method re-shows what its state needs.
        """
        self._stop_countdown()
        self.query_one("#account_authorization_busy", BusyIndicator).stop()
        for widget_id in (
            "no_httpx_notice",
            "logged_out_container",
            "device_flow_container",
            "logged_in_container",
            "login_sync_row",
            "btn_login_sync_config",
            "login_actions",
            "btn_back",
            "btn_refresh_account",
            "btn_logout",
            "btn_logout_local",
        ):
            self.query_one(f"#{widget_id}").display = False
        # The show_* method that follows re-shows buttons; refresh the keys after it.
        self.call_after_refresh(self.refresh_bindings)

    def _show_logged_out_state(self) -> None:
        self.query_one("#account_state_summary", Static).update(
            f"[bold]{tr('Signed out')}[/bold]  "
            f"[dim]{tr('Start browser sign-in to connect your account.')}[/dim]"
        )
        self.query_one("#logged_out_container").display = True
        # Logged-out: only Back is relevant (Login button lives inside the
        # state container above, Logout is hidden).
        self.query_one("#login_actions").display = True
        self.query_one("#btn_back").display = True

    def _show_device_flow_state(self) -> None:
        self.query_one("#account_state_summary", Static).update(
            f"[bold]{tr('Signing in')}[/bold]  "
            f"[dim]{tr('Approve the sign-in in your browser to finish.')}[/dim]"
        )
        self.query_one("#device_flow_container").display = True
        # Until the server has given a code, there is nothing to show or copy.
        for widget_id in ("device_lead", "device_code", "device_url", "btn_open_browser", "btn_copy_code"):
            self.query_one(f"#{widget_id}").display = False
        self.query_one("#account_authorization_busy", BusyIndicator).start(tr("Requesting a sign-in code"))
        # Device flow has its own Cancel button — don't show login_actions
        # so the user doesn't see a parallel Back/Logout pair.

    def _show_sign_in_code(self, verification_uri: str, *, opened: Optional[bool]) -> None:
        """The code and where to use it; *opened* is None while the browser starts."""
        self.query_one("#device_code", Static).update(message_content(
            tr("[bold]Code: {code}[/bold]", code="${code}"), code=self._user_code,
        ))
        host = urlsplit(verification_uri).netloc or verification_uri
        filled_in = bool(self._sign_in_url) and self._sign_in_url != verification_uri
        if opened is None:
            lead = message_content(tr("Opening {host} in your browser…", host="${host}"), host=host)
        elif opened and filled_in:
            lead = message_content(
                tr(
                    "Your browser opened {host} with this code already filled in. "
                    "Sign in or create your account there, then approve this sign-in.",
                    host="${host}",
                ),
                host=host,
            )
        elif opened:
            lead = message_content(
                tr(
                    "Your browser opened {host}. Sign in or create your account there, "
                    "enter this code, then approve this sign-in.",
                    host="${host}",
                ),
                host=host,
            )
        else:
            lead = _with_address(
                tr(
                    "[$text-warning]Could not open a browser on this computer.[/] "
                    "Open {address} on any device and type the code.",
                    address="${address}",
                ),
                verification_uri,
            )
        self.query_one("#device_lead", Static).update(lead)
        self.query_one("#device_url", Static).update(_with_address(
            tr("On another device? Open {address} there and type the code.", address="${address}"),
            verification_uri,
        ))
        for widget_id in ("device_lead", "device_code", "btn_copy_code"):
            self.query_one(f"#{widget_id}").display = True
        # Retrying is only worth offering where a browser opened once.
        self.query_one("#btn_open_browser").display = bool(opened)
        self.query_one("#device_url").display = bool(opened)
        self.call_after_refresh(self.refresh_bindings)
        # Laid out over the next two frames; then bring the buttons into view.
        self.call_after_refresh(self.call_after_refresh, self._reveal_sign_in_actions)

    def _reveal_sign_in_actions(self) -> None:
        """Scroll the card's buttons into view where a short terminal hides them."""
        actions = self.query_one("#device_actions")
        if not actions.display or not self.query_one("#device_flow_container").display:
            return
        container = self.query_one("#login_container")
        if not container.can_view_entire(actions):
            # At once: a deferred scroll could undo one the person starts meanwhile.
            container.scroll_to_widget(actions, animate=False, immediate=True)

    def _start_countdown(self, seconds: int) -> None:
        self._stop_countdown()
        self._approval_deadline = self._clock() + seconds
        self._show_time_left()
        self._countdown = self.set_interval(1, self._show_time_left)

    def _stop_countdown(self) -> None:
        if self._countdown is not None:
            self._countdown.stop()
            self._countdown = None

    def _show_time_left(self) -> None:
        left = max(0, int(self._approval_deadline - self._clock()))
        minutes, seconds = divmod(left, 60)
        self.query_one("#account_authorization_busy", BusyIndicator).start(tr(
            "Waiting for approval. The code is valid for {time} more.",
            time=f"{minutes}:{seconds:02d}",
        ))

    def _show_no_httpx_state(self) -> None:
        self.query_one("#account_state_summary", Static).update(
            f"[bold]{tr('Authentication unavailable')}[/bold]"
        )
        self.query_one("#no_httpx_notice").display = True
        self.query_one("#login_actions").display = True
        self.query_one("#btn_back").display = True

    def _show_logged_in_state(self) -> None:
        auth = getattr(self.app, "auth_service", None)
        if auth is None:
            return
        self.query_one("#account_state_summary", Static).update(
            f"[bold]{tr('Signed in')}[/bold]  "
            f"[dim]{tr('Your account and current plan are shown below.')}[/dim]"
        )

        email = ""
        # Try token-level email first, then entitlements
        if hasattr(auth, "_token") and auth._token:
            email = auth._token.email or ""
        entitlements = auth._get_cached_entitlements() if hasattr(auth, "_get_cached_entitlements") else None
        if not email and entitlements:
            email = entitlements.get("email", "")

        # If email is still missing, _validate_session (from on_mount) will
        # refresh the token and update the display

        plan = auth.plan
        features = auth.get_plan_features() if hasattr(auth, "get_plan_features") else {}

        feature_lines = []
        for feat, enabled in features.items():
            if feat in _UNRELEASED_FEATURES or feat in _ADMIN_ONLY_FEATURES:
                continue
            label = _FEATURE_LABELS.get(feat, feat)
            if enabled:
                feature_lines.append(f"  [$text-success]✓[/$text-success] {label}")
            else:
                feature_lines.append(f"  [dim]✗ {label}[/dim]")
        if not feature_lines:
            feature_lines = [f"  [dim]{tr('No features listed')}[/dim]"]

        if getattr(self.app, "demo_mode", False) and getattr(self.app, "redaction_service", None):
            email = self.app.redaction_service.scrub_stream(email)
        self.query_one("#account_info", Static).update(
            tr("[bold]Logged in as:[/bold] {email}", email=escape(str(email)))
            if email else tr("[bold]Logged in as:[/bold] verifying...")
        )
        self._show_plan(auth, plan)
        self.query_one("#entitlements_info", Static).update(
            "\n".join((tr("[bold]Features:[/bold]"), *feature_lines))
        )

        self.query_one("#logged_in_container").display = True
        can_sync = bool(
            auth.has_feature("config_sync")
            and getattr(self.app, "config_sync_service", None) is not None
        )
        self.query_one("#login_sync_row").display = can_sync
        self.query_one("#btn_login_sync_config").display = can_sync
        self.query_one("#login_actions").display = True
        self.query_one("#btn_refresh_account").display = True
        self.query_one("#btn_logout").display = True
        self.query_one("#btn_logout_local").display = True
        self.query_one("#btn_back").display = True

    def _start_account_refresh(self, *, manual: bool) -> None:
        self.run_worker(
            self._refresh_account(manual=manual),
            group="account_refresh",
            exclusive=True,
            exit_on_error=False,
        )

    async def _refresh_account(self, *, manual: bool) -> None:
        """Read the plan and teams again (when due, or when asked) and redraw them."""
        auth = getattr(self.app, "auth_service", None)
        if not manual and not account_check_due(auth):
            return
        busy = self.query_one("#account_refresh_busy", BusyIndicator)
        button = self.query_one("#btn_refresh_account", Button)
        busy.start(tr("Checking your plan and teams"))
        button.disabled = True
        try:
            await refresh_account(self.app, manual=manual)
        finally:
            busy.stop()
            button.disabled = False
        if self.query_one("#logged_in_container").display and auth.is_authenticated:
            self._show_logged_in_state()

    def _show_plan(self, auth, plan: str) -> None:
        """Own plan, the teams covering it, and the cancel offer when redundant."""
        coverage = getattr(auth, "plan_coverage", None)
        if not isinstance(coverage, PlanCoverage):
            coverage = PlanCoverage()
        redact = None
        redactor = getattr(self.app, "redaction_service", None)
        if getattr(self.app, "demo_mode", False) and redactor is not None:
            redact = redactor.redact_name
        line = coverage.plan_line(plan, redact=redact)
        self.query_one("#plan_info", Static).update(
            tr("[bold]Plan:[/bold] {plan}", plan=escape(line))
        )
        offer = coverage.own_subscription_redundant
        self.query_one("#plan_offer", Static).display = offer
        self.query_one("#btn_open_billing").display = offer

    async def _validate_session(self) -> None:
        """Validate the token server-side; update UI accordingly.

        If the session was revoked, clears local auth and switches to
        logged-out state. If valid, updates email from the refresh response.
        """
        auth = getattr(self.app, "auth_service", None)
        if auth is None:
            return
        refused = endpoint_override_errors((API_URL_ENV,))
        if refused:
            # The refresh would be refused before reaching the API. That is a
            # configuration error, not a revoked session: keep the session
            # shown and say which variable to fix.
            self.notify(
                f"{refused[0]} {_LOCAL_SIGN_OUT_HINT}", severity="error", markup=False,
            )
            return
        try:
            valid = await auth.validate_token()
            if not valid:
                self.notify(tr("Session was revoked. Please log in again."), severity="warning")
                self._hide_all_sections()
                self._show_logged_out_state()
                return
            # Refresh succeeded — update email if now available
            if hasattr(auth, "_token") and auth._token and auth._token.email:
                email = auth._token.email
                if getattr(self.app, "demo_mode", False) and getattr(self.app, "redaction_service", None):
                    email = self.app.redaction_service.scrub_stream(email)
                self.query_one("#account_info", Static).update(
                    tr("[bold]Logged in as:[/bold] {email}", email=escape(str(email)))
                )
        except Exception:
            return
        # A plan bought or an invitation accepted since the last check shows now.
        try:
            await self._refresh_account(manual=False)
        except Exception:  # noqa: BLE001 - a failed re-check must not take the app down
            logger.warning("Account re-check failed", exc_info=True)

    # ------------------------------------------------------------------
    # Button handlers
    # ------------------------------------------------------------------

    def on_button_pressed(self, event: Button.Pressed) -> None:
        button_id = event.button.id

        if button_id == "btn_login":
            self._start_login()
        elif button_id == "btn_cancel_login":
            self._cancel_login()
        elif button_id == "btn_open_browser":
            open_browser_url(
                self.notify, self._sign_in_url, opened_text=tr("Opened the sign-in page in your browser."),
            )
        elif button_id == "btn_copy_code":
            self._copy_code()
        elif button_id == "btn_refresh_account":
            self._start_account_refresh(manual=True)
        elif button_id == "btn_logout":
            self._confirm_logout()
        elif button_id == "btn_logout_local":
            self._confirm_local_sign_out()
        elif button_id == "btn_open_billing":
            open_browser_url(self.notify, billing_url())
        elif button_id == "btn_login_sync_config":
            from servonaut.screens.snapshot_manager import SnapshotManagerScreen
            self.app.push_screen(SnapshotManagerScreen())
        elif button_id == "btn_back":
            self.action_back()

    def _start_login(self) -> None:
        auth = getattr(self.app, "auth_service", None)
        if auth is None:
            self.notify(tr("Authentication service not available."), severity="error")
            return
        self._hide_all_sections()
        self._show_device_flow_state()
        self._polling = True
        self._device_worker = self.run_worker(self._do_device_flow(), exclusive=True, name="device_flow")

    def _cancel_login(self) -> None:
        self._polling = False
        self._device_code = None
        # Stop polling now: an approval after Cancel must not sign anyone in.
        if self._device_worker is not None:
            self._device_worker.cancel()
            self._device_worker = None
        self._hide_all_sections()
        self._show_logged_out_state()

    def _copy_code(self) -> None:
        outcome = copy_text(self.app, self._user_code)
        if outcome is CopyOutcome.COPIED:
            self.notify(tr("Code copied."), markup=False)
        elif outcome is CopyOutcome.SENT_TO_TERMINAL:
            self.notify(tr("Code sent to your terminal's clipboard."), markup=False)
        else:
            self.notify(
                tr("Could not copy the code. Type it from the screen: {code}", code=self._user_code),
                severity="warning",
                markup=False,
            )

    # ------------------------------------------------------------------
    # Async workers
    # ------------------------------------------------------------------

    async def _do_device_flow(self) -> None:
        """Start the device flow, open the browser on it, then poll for the token."""
        auth = getattr(self.app, "auth_service", None)
        if auth is None:
            return
        client_kind = getattr(self.app, "client_kind", "tui")

        try:
            flow = await auth.start_device_flow(client_kind=client_kind)
        except Exception as exc:
            logger.error("Device flow initiation failed: %s", exc)
            msg = str(exc)[:200]
            self.notify(tr("Login failed: {error}", error=msg), severity="error", markup=False)
            self._hide_all_sections()
            self._show_logged_out_state()
            return

        device_code = str(flow.get("device_code") or "")
        verification_uri = str(flow.get("verification_uri") or "")
        self._user_code = str(flow.get("user_code") or "")
        if not device_code or not self._user_code or not verification_uri:
            self.notify(
                tr("Login failed: the server did not send a sign-in code."),
                severity="error", markup=False,
            )
            self._polling = False
            self._hide_all_sections()
            self._show_logged_out_state()
            return

        self._device_code = device_code
        self._sign_in_url = device_flow.browser_url(flow)
        wait_seconds = device_flow.wait_seconds(flow)
        # A page the person did not click is opened only where it shows in a
        # browser window: a text browser would take over this terminal.
        will_open = bool(self._sign_in_url) and browser_window_available()
        self._show_sign_in_code(verification_uri, opened=None if will_open else False)
        self._start_countdown(wait_seconds)
        if will_open:
            # webbrowser can wait on helper programs; keep the screen responsive.
            opened = await asyncio.to_thread(launch_browser, self._sign_in_url)
            if not self._polling:
                return
            self._show_sign_in_code(verification_uri, opened=opened)

        if not self._polling:
            return

        success = await auth.poll_for_token(
            device_code,
            interval=device_flow.poll_interval(flow),
            max_wait_seconds=wait_seconds,
            client_kind=client_kind,
        )

        if not self._polling:
            # User cancelled while we were polling
            return

        self._polling = False
        self._hide_all_sections()
        if success:
            # Initialize paid-tier services now that we're authenticated
            init = getattr(self.app, "init_paid_services", None)
            if init:
                init()
            self._show_logged_in_state()
            self.notify(tr("Logged in successfully!"), severity="information")
            # Kick off the in-process relay listener. The app is responsible
            # for deciding applicability (plan, entitlements, external listener)
            # and surfaces its own toast on the outcome.
            on_login = getattr(self.app, "on_user_login_success", None)
            if callable(on_login):
                on_login()
            self._maybe_redirect_after_login()
        else:
            self._show_logged_out_state()
            self.notify(
                tr(
                    "Sign-in was not completed: it was denied, or the code expired. "
                    "Log in again for a new code."
                ),
                severity="warning",
            )

    async def _do_logout(self) -> None:
        auth = getattr(self.app, "auth_service", None)
        if auth is None:
            return
        try:
            await auth.logout()
            on_logout = getattr(self.app, "on_user_logout", None)
            if callable(on_logout):
                on_logout()
            self._hide_all_sections()
            self._show_logged_out_state()
            self.notify(tr("Logged out."), severity="information")
        except EndpointOverrideError as exc:
            self.notify(
                f"{tr('Logout error: {error}', error=exc)} {_LOCAL_SIGN_OUT_HINT}",
                severity="error",
                markup=False,
            )
        except Exception as exc:
            logger.error("Logout error: %s", exc)
            self.notify(tr("Logout error: {error}", error=exc), severity="error", markup=False)

    def _confirm_logout(self) -> None:
        """Ask before ending the session on the server; Cancel is focused."""
        from servonaut.screens.snapshot_manager import ConfirmModal

        def done(confirmed: Optional[bool]) -> None:
            if confirmed:
                self.run_worker(self._do_logout(), exclusive=True, name="logout")

        self.app.push_screen(
            ConfirmModal(
                title=tr("Log out"),
                message=tr("End your Servonaut session? You will need to sign in again."),
                danger=True,
            ),
            done,
        )

    def _confirm_local_sign_out(self) -> None:
        """Ask before forgetting the session without revoking it."""
        from servonaut.screens.confirm_action import ConfirmActionScreen

        self.app.push_screen(
            ConfirmActionScreen(
                title=tr("Sign out on this device only"),
                description=tr(
                    "Forget your Servonaut session here without contacting "
                    "the server, for when Logout cannot reach it."
                ),
                consequences=[
                    tr("Delete the saved session and cached plan details on this device"),
                    tr("Leave the session valid on the server until it expires"),
                ],
                confirm_text="sign out",  # not-ui: typed to confirm
                action_label=tr("Sign out here"),
                severity="warning",
            ),
            self._on_local_sign_out_confirmed,
        )

    def _on_local_sign_out_confirmed(self, confirmed: Optional[bool]) -> None:
        if not confirmed:
            return
        auth = getattr(self.app, "auth_service", None)
        if auth is None:
            return
        auth.sign_out_locally()
        on_logout = getattr(self.app, "on_user_logout", None)
        if callable(on_logout):
            on_logout()
        self._hide_all_sections()
        self._show_logged_out_state()
        self.notify(
            tr(
                "Signed out on this device. The session was not revoked and stays "
                "valid on the server until it expires."
            ),
            severity="warning",
            timeout=12,
            markup=False,
        )

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------

    def action_back(self) -> None:
        self.app.pop_screen()

