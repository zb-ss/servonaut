"""MemorySyncSetupScreen — central entry point for Memory Sync.

The single discovery + setup hub for the Memory Sync feature. Visible to
ALL users from the sidebar; the body adapts to the user's auth + tier +
configured state so a Free user gets a friendly explainer (not a modal),
a Solo user gets a "Set up" button, and a configured user gets a status
dashboard with rotate / disable actions.

The context header stays above the scrollable setup or status workspace.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any, Optional

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, Vertical, VerticalScroll
from textual.widgets import Button, Footer, LoadingIndicator, Static

from servonaut.i18n import tr, trc
from servonaut.screens._binding_guard import check_action_passthrough
from servonaut.services.plan_labels import PRICING_URL, billing_url
from servonaut.services.vault import platform_support
from servonaut.screens._vault_platform_text import vault_unsupported_text
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.screens._demo_resolve import display_fingerprint
from servonaut.utils.formatting import format_utc_timestamp
from servonaut.utils.markup import escape_markup as escape, literal, message_content
from servonaut.widgets.action_button import action_label
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen

logger = logging.getLogger(__name__)


# Plan slugs that unlock the basic Memory Sync entitlement.
_BENEFITS_SOLO = [
    ("✓", "$success", tr("Encrypted backup of every server's memory")),
    ("✓", "$success", tr("Drift detection across re-probes")),
    ("✓", "$success", tr("Up to 100 instances, 30-day history")),
    ("·", "$text-muted", tr("Team sharing, AI summaries, and signed exports — Teams plan")),
]
_BENEFITS_TEAM = [
    ("✓", "$success", tr("Encrypted backup of every server's memory")),
    ("✓", "$success", tr("Drift detection across re-probes")),
    ("✓", "$success", tr("Up to 500 instances per seat, 180-day history")),
    ("✓", "$success", tr("Share encrypted memory with team-mates")),
    ("✓", "$success", tr("AI-generated summaries with consent gating")),
    ("✓", "$success", tr("Signed compliance export tarball")),
]
_BENEFITS_FREE = [
    ("·", "$text-muted", tr("Encrypted backup of every server's memory")),
    ("·", "$text-muted", tr("Drift detection across re-probes")),
    ("·", "$text-muted", tr("AI-queryable fact cache shared across devices")),
]

# Where the key lives decides which card the screen shows.
STATE_ACTIVE_VAULT = "active_vault"
STATE_ACTIVE_MOVABLE = "active_movable"  # passphrase key, vault ready: Move button
STATE_ACTIVE_NO_VAULT = "active_no_vault"
STATE_ACTIVE_PLAIN = "active_plain"  # custody not wired (passphrase only)
STATE_LOCKED_VAULT = "locked_vault"
STATE_LOCKED_PASSPHRASE = "locked_passphrase"
STATE_SETUP_VAULT = "setup_vault"
STATE_SETUP_NEEDS_DEVICE = "setup_needs_device"
STATE_SETUP_PASSPHRASE = "setup_passphrase"
STATE_DISABLED = "disabled"  # "Disable sync" holds until the user enables it again
STATE_VAULT_RETRY = "vault_retry"  # key kept in an unlocked vault, unlock did not finish
STATE_VAULT_UNOPENABLE = "vault_unopenable"  # the personal vault has no grant for this identity
STATE_VAULT_NEEDS_UPDATE = "vault_needs_update"  # the personal vault's format is newer than this version
STATE_VAULT_KEY_MISSING = "vault_key_missing"  # the service names a key the vault does not hold

_MOVE_CONFIRM_TITLE = tr("Move key to vault")
_MOVE_CONFIRM_POINTS = (
    tr("Your Memory Sync passphrase stops working."),
    tr("Your identity recovery key becomes the only way to recover your synced memory."),
    tr("The config sync key moves separately, from Config snapshots."),
)
_MOVE_CONFIRM_MESSAGE = "\n".join([
    tr("This moves your Memory Sync key into your vault and cannot be undone."),
    "",
    *(f"- {point}" for point in _MOVE_CONFIRM_POINTS),
    "",
    tr(
        "Next you enter your recovery key (and your passphrase if Memory Sync "
        "is locked)."
    ),
])
_ROTATE_CONFIRM_MESSAGE = tr(
    "Servonaut creates a new Memory Sync key in your vault and uploads your "
    "local memory again under it. No passphrase is needed. Memory that "
    "teammates shared with you is wrapped to the new key by their devices "
    "the next time they open Memory Sync."
)
_MOVE_STEP_LABELS = {
    "preflight": tr("Checking your vault and account…"),
    "already_vault": tr("Your key is already in the vault…"),
    "recovery_check": tr("Checking your recovery key…"),
    "unlock_key": tr("Opening your Memory Sync key…"),
    "vault_item": tr("Saving the key in your vault…"),
    "switch_custody": tr("Switching the service to your vault key…"),
    "cleanup": tr("Cleaning up this device…"),
}


def compose_sync_container(*, extra_classes: str = "") -> ComposeResult:
    """Yield the shared Memory Sync heading + scrollable body container."""
    kwargs = {"classes": extra_classes} if extra_classes else {}
    yield Container(
        Container(
            Horizontal(
                Static(
                    f"[bold $text-accent]{tr('Memory Sync')}[/bold $text-accent]", id="msync_title"
                ),
                Static("", id="msync_status"),
                id="msync_heading_row",
            ),
            Static(
                tr(
                    "[dim]Encrypted, AI-queryable backup of every server's "
                    "memory across your devices.[/dim]"
                ),
                id="msync_subtitle",
            ),
            id="msync_context",
        ),
        # The body card swaps between explain / setup / locked / ready
        VerticalScroll(id="msync_body"),
        id="msync_container",
        **kwargs,
    )


def refresh_visible_sync_screen(app: Any, message: Optional[str]) -> None:
    """Forward manual-sync progress to the active screen if it is live and not dismantling."""
    if getattr(app, "is_running", True) is False:
        return
    try:
        screen = app.screen
    except Exception:
        return
    is_dismantling = getattr(screen, "is_being_dismantled", None)
    if callable(is_dismantling) and is_dismantling():
        return
    callback = getattr(screen, "refresh_memory_sync_progress", None)
    if callable(callback):
        callback(message)


def report_manual_sync_error(app: Any, exc: BaseException) -> None:
    """Log and surface an unexpected manual-sync failure without crashing the app."""
    logger.exception("Manual Memory Sync failed", exc_info=exc)
    if getattr(app, "is_running", True) is False:
        return
    from servonaut.services.memory.sync_errors import describe_sync_error

    label = describe_sync_error(exc, failure_prefix=tr("Sync failed"))
    app.notify(label, severity="error", markup=False)


class _MemorySyncContentMixin:
    """Shared Memory Sync setup/status card logic for screen and tabbed pane."""

    # Cap drain iterations so a runaway producer can't loop us forever.
    # 200 batches × 50 envelopes = 10k envelopes per click — well over a
    # full-fleet sweep (47 instances × ~12 modules = ~564 envelopes).
    _MAX_DRAIN_BATCHES = 200

    # Set while a move or rotation runs so a refresh cannot replace its card.
    _custody_busy: bool = False
    _sync_busy: bool = False
    _render_generation: int = 0

    def _refresh_parent_tab_gates(self) -> None:
        if getattr(self, "is_attached", False):
            refresh_tabs = getattr(self.screen, "refresh_tab_gates", None)
            if callable(refresh_tabs):
                refresh_tabs()

    def _render_state(self) -> None:
        if self._custody_busy:
            return
        self._render_generation += 1
        try:
            body = self.query_one("#msync_body", VerticalScroll)
            body.remove_children()

            auth = getattr(self.app, "auth_service", None)
            sync = getattr(self.app, "memory_sync_service", None)

            # 1. Not authenticated
            if auth is None or not auth.is_authenticated:
                self._set_status(tr("⚪ Sign in required"), "$text-muted")
                body.mount(self._build_logged_out_card())
                return

            # 2. Free tier (no memory_sync entitlement)
            if not auth.has_feature("memory_sync"):
                self._set_status(tr("⚪ Available with Solo plan"), "$text-muted")
                body.mount(self._build_upsell_card(auth))
                return

            # 3. Solo+ — figure out configured state
            state = self._custody_state(auth, sync)
            if state is None:
                # Only the "no key, vault not on this device" case needs the service.
                self._set_status(tr("⏳ Checking your key…"), "$accent")
                self.run_worker(
                    self._resolve_enrolment(
                        self._render_generation, body.mount(self._build_loading_card()),
                    ),
                    group="memory_custody",
                    name="msync_resolve",
                    exclusive=False,
                )
                return
            self._mount_state(body, auth, sync, state)
        finally:
            self._refresh_parent_tab_gates()
            # The cards mount after this returns; the footer then lists the keys that work.
            if getattr(self, "is_attached", False):
                self.call_after_refresh(self.screen.refresh_bindings)

    def _mount_state(self, body: VerticalScroll, auth: Any, sync: Any, state: str) -> None:
        if state in (
            STATE_ACTIVE_VAULT, STATE_ACTIVE_MOVABLE, STATE_ACTIVE_NO_VAULT, STATE_ACTIVE_PLAIN,
        ):
            if getattr(self.app, "_memory_manual_sync_in_progress", False):
                message = getattr(
                    self.app,
                    "_memory_manual_sync_message",
                    tr("Sync in progress…"),
                )
                self._set_status(f"⏳ {message}", "$accent")
            else:
                self._set_status(f"● {trc('memory sync state', 'Active')}", "$success")
            body.mount(self._build_status_card(auth, sync, state))
            return
        locked = f"⚪ {trc('memory sync state', 'Locked')}"
        if state == STATE_SETUP_VAULT:
            self._set_status(tr("⚪ Not set up yet"), "$warning")
            body.mount(self._build_vault_setup_card(auth))
        elif state == STATE_SETUP_NEEDS_DEVICE:
            self._set_status(tr("⚪ Not set up yet"), "$warning")
            body.mount(self._build_needs_device_card())
        elif state == STATE_LOCKED_VAULT:
            self._set_status(locked, "$warning")
            body.mount(self._build_locked_vault_card())
        elif state == STATE_VAULT_RETRY:
            self._set_status(locked, "$warning")
            body.mount(self._build_vault_retry_card())
        elif state == STATE_VAULT_UNOPENABLE:
            self._set_status(locked, "$warning")
            body.mount(self._build_unopenable_vault_card())
        elif state == STATE_VAULT_NEEDS_UPDATE:
            self._set_status(locked, "$warning")
            body.mount(self._build_update_needed_card())
        elif state == STATE_VAULT_KEY_MISSING:
            self._set_status(locked, "$warning")
            body.mount(self._build_missing_key_card())
        elif state == STATE_DISABLED:
            self._set_status(f"⚪ {trc('memory sync state', 'Disabled')}", "$text-muted")
            body.mount(self._build_disabled_card())
        elif state == STATE_LOCKED_PASSPHRASE:
            self._set_status(locked, "$warning")
            ready = self._vault_ready()
            body.mount(self._build_setup_card(auth, vault_hint=not ready, movable=ready))
        else:
            self._set_status(tr("⚪ Not set up yet"), "$warning")
            body.mount(self._build_setup_card(auth))

    # ------------------------------------------------------------------
    # Custody state
    # ------------------------------------------------------------------

    def _vault_ready(self) -> bool:
        vault = getattr(self.app, "vault_command_service", None)
        return vault is not None and bool(vault.is_unlocked)

    def _sync_disabled(self) -> bool:
        try:
            return self.app.config_manager.get().memory.sync_disabled is True
        except AttributeError:
            return False

    def _custody_state(self, auth: Any, sync: Any) -> Optional[str]:
        """Pick the card from local facts; ``None`` means the service must be asked.

        Nothing here touches the network: the sync service's key source, the
        "Disable sync" flag, the local marker and the key file answer every
        case except a device that holds no key. That one needs the service,
        even with an unlocked vault: the account may keep its key under a
        passphrase.
        """
        custody = getattr(self.app, "memory_key_custody", None)
        configured = sync is not None and getattr(sync, "is_configured", False)
        if configured:
            source = getattr(sync, "key_source", None)
            if source == "vault":
                return STATE_ACTIVE_VAULT
            # Nothing to move to where the vault can't work.
            if custody is None or platform_support.vault_unsupported():
                return STATE_ACTIVE_PLAIN
            # A key loaded from an item the service still keeps under a
            # passphrase is an unfinished move: offer to finish it.
            if source == "vault_pending":
                return STATE_ACTIVE_MOVABLE
            return STATE_ACTIVE_MOVABLE if self._vault_ready() else STATE_ACTIVE_NO_VAULT
        if self._sync_disabled():
            return STATE_DISABLED
        if custody is None:
            return STATE_SETUP_PASSPHRASE
        if self._marker_says_vault(custody, auth):
            if getattr(custody, "vault_needs_update", False) is True:
                return STATE_VAULT_NEEDS_UPDATE  # trying again would not help
            # An open vault may no longer hold the key the marker remembers,
            # so only a closed one is answered without looking.
            return None if self._vault_ready() else STATE_LOCKED_VAULT
        try:
            enrolled = bool(sync is not None and sync.is_enrolled_locally())
        except Exception:
            enrolled = False
        if enrolled:
            return STATE_LOCKED_PASSPHRASE
        return None

    @staticmethod
    def _marker_says_vault(custody: Any, auth: Any) -> bool:
        try:
            return bool(custody.marker_says_vault(getattr(auth, "user_id", None)))
        except Exception:
            logger.debug("custody marker unreadable", exc_info=True)
            return False

    async def _resolve_enrolment(self, generation: int, loading_mounted: Any) -> None:
        """Ask the custody where the key is kept, then draw the card.

        The service's record comes first: an account that keeps its key under
        a passphrase gets the passphrase card even with an unlocked vault. Only
        an account without a key is asked how a new one would be kept.

        Waits for the loading card to be mounted first, or a fast answer would
        be drawn and then covered by the late loading card.
        """
        await loading_mounted
        custody = getattr(self.app, "memory_key_custody", None)
        try:
            state = await self._state_from_service(custody)
        except Exception as exc:
            logger.info("Memory Sync custody check failed: %s", type(exc).__name__)
            state = None
        self._draw_resolved(generation, state)

    async def _state_from_service(self, custody: Any) -> Optional[str]:
        from servonaut.services.memory.key_custody import (
            MODE_NEEDS_VAULT_DEVICE, MODE_VAULT, ResolutionKind,
        )

        resolution = await custody.resolve()
        kind = resolution.kind
        if kind is ResolutionKind.PASSPHRASE:
            return STATE_LOCKED_PASSPHRASE
        if kind is ResolutionKind.VAULT_KEY:
            return STATE_VAULT_RETRY
        if kind is ResolutionKind.VAULT_LOCKED:
            if resolution.reason == "vault_key_missing":
                return STATE_VAULT_KEY_MISSING
            return STATE_VAULT_RETRY if self._vault_ready() else STATE_LOCKED_VAULT
        if kind is ResolutionKind.UNAVAILABLE:
            return self._state_when_unavailable(custody, resolution.reason)
        mode = await custody.enrolment_mode()
        if mode == MODE_VAULT:
            return STATE_SETUP_VAULT
        if mode == MODE_NEEDS_VAULT_DEVICE:
            return STATE_SETUP_NEEDS_DEVICE
        return STATE_SETUP_PASSPHRASE

    def _state_when_unavailable(self, custody: Any, reason: Optional[str]) -> Optional[str]:
        if reason == "personal_vault_unopenable":
            return STATE_VAULT_UNOPENABLE
        if reason == "personal_vault_needs_update":
            return STATE_VAULT_NEEDS_UPDATE
        if (reason or "").startswith("keys_me"):
            return None  # "could not check", with its own Try again
        auth = getattr(self.app, "auth_service", None)
        if self._vault_ready() and self._marker_says_vault(custody, auth):
            return STATE_VAULT_RETRY
        return None

    def _draw_resolved(self, generation: int, state: Optional[str]) -> None:
        if generation != self._render_generation or self._custody_busy or not self.is_mounted:
            return
        try:
            auth = getattr(self.app, "auth_service", None)
            sync = getattr(self.app, "memory_sync_service", None)
            if auth is not None and auth.is_authenticated and auth.has_feature("memory_sync"):
                # What this computer remembers does not outrank a vault it cannot read.
                local_state = None if state == STATE_VAULT_NEEDS_UPDATE else self._custody_state(auth, sync)
                if local_state is not None:
                    state = local_state
            body = self.query_one("#msync_body", VerticalScroll)
            body.remove_children()
            if state is None:
                self._set_status(tr("⚪ Could not check"), "$warning")
                body.mount(self._build_check_failed_card())
                return
            self._mount_state(body, auth, sync, state)
        finally:
            self._refresh_parent_tab_gates()

    def _set_status(self, text: str, color: str) -> None:
        widget = self.query_one("#msync_status", Static)
        widget.update(f"[{color}]{escape(text)}[/{color}]")

    def _build_logged_out_card(self) -> Container:
        return Container(
            Static(
                tr("[bold]Sign in to enable Memory Sync[/bold]"), classes="msync_card_title"
            ),
            Static(
                tr(
                    "Memory Sync needs your servonaut.dev account to encrypt and "
                    "store your memory snapshots. Free, Solo, and Teams plans all "
                    "support keypair enrolment — only the cloud features are tier-gated."
                ),
                classes="msync_card_body",
            ),
            Horizontal(
                Button(action_label(tr("Open login →"), "l"), variant="primary", id="msync_btn_login"),
                classes="msync_card_actions",
            ),
            classes="msync_card msync_card_primary",
        )

    def _build_upsell_card(self, auth: Any) -> Container:
        raw_plan = getattr(getattr(auth, "_token", None), "plan", None)
        plan = raw_plan if isinstance(raw_plan, str) and raw_plan else "free"
        return Container(
            Container(
                Static(
                    tr("[bold]What is Memory Sync?[/bold]"),
                    classes="msync_card_title",
                ),
                Static(
                    tr(
                        "An encrypted snapshot of every server's runtime profile — "
                        "OS, services, web stack, recent log paths, annotations — "
                        "kept in sync across the devices where you run Servonaut. "
                        "Designed so chat panels and AI agents can answer "
                        '"what\'s running on X?" instantly without an SSH '
                        "round-trip, with end-to-end encryption so even we "
                        "can't read your data."
                    ),
                    classes="msync_card_body",
                ),
                self._build_benefits_list(_BENEFITS_FREE),
                classes="msync_card",
            ),
            Container(
                Static(
                    tr("[bold]Available on Solo plan[/bold]"), classes="msync_card_title"
                ),
                Static(
                    message_content(
                        tr(
                            "You're on the [bold]{plan}[/bold] plan. Upgrade to "
                            "Solo ($9/mo) to enable Memory Sync, drift detection, and "
                            "100-instance encrypted backup. Teams ($29/seat) adds team "
                            "sharing, AI summaries, and compliance export.",
                            plan="${plan}",
                        ),
                        plan=plan,
                    ),
                    classes="msync_card_body",
                ),
                Horizontal(
                    Button(
                        action_label(tr("Open billing →"), "b"),
                        variant="primary", id="msync_btn_billing",
                    ),
                    Button(action_label(tr("Compare plans"), "c"), id="msync_btn_compare"),
                    classes="msync_card_actions",
                ),
                classes="msync_card msync_card_primary",
            ),
            classes="msync_card_stack",
        )

    def _build_setup_card(
        self, auth: Any, *, vault_hint: bool = False, movable: bool = False,
    ) -> Container:
        raw_plan = getattr(getattr(auth, "_token", None), "plan", None)
        plan = raw_plan if isinstance(raw_plan, str) and raw_plan else "solo"
        benefits = (
            _BENEFITS_TEAM if auth.has_feature("memory_team_share") else _BENEFITS_SOLO
        )
        return Container(
            Container(
                Static(
                    f"[bold]{trc('memory sync state', 'Locked')}[/bold]",
                    classes="msync_card_title",
                ),
                Static(
                    message_content(
                        tr(
                            "Your [bold]{plan}[/bold] plan includes Memory Sync. "
                            "Enter your passphrase to unlock the encrypted store on "
                            "this device. First time? You'll be asked to create a "
                            "passphrase — Servonaut wraps your private key with it "
                            "locally, so even we can't read your data. To avoid entering "
                            "it after every restart, choose “Keep unlocked for 30 days” "
                            "in the secure OS-keychain prompt. Otherwise the key stays "
                            "unlocked only for this Servonaut session.",
                            plan="${plan}",
                        ),
                        plan=plan,
                    ),
                    classes="msync_card_body",
                ),
                self._build_benefits_list(benefits),
                *self._vault_hint_widgets(vault_hint),
                Horizontal(
                    Button(
                        action_label(tr("Unlock Memory Sync"), "u"),
                        variant="primary",
                        id="msync_btn_setup",
                    ),
                    Button(action_label(tr("Learn more"), "h"), id="msync_btn_learn"),
                    *self._open_vault_buttons(vault_hint),
                    *(
                        [Button(
                            action_label(tr("Move key to vault"), "m"), id="msync_btn_move_to_vault"
                        )]
                        if movable else []
                    ),
                    classes="msync_card_actions",
                ),
                classes="msync_card msync_card_primary",
            ),
            Container(
                Static(tr("[bold]Heads-up[/bold]"), classes="msync_card_title"),
                Static(
                    tr(
                        "Your passphrase wraps the key locally — we never see it. "
                        "If you lose it, your synced data cannot be recovered "
                        "(you'd need to enrol a fresh keypair and re-probe)."
                    ),
                    classes="msync_card_body msync_card_warning",
                ),
                classes="msync_card",
            ),
            classes="msync_card_stack",
        )

    _NO_VAULT_HINT = tr(
        "Open your vault to keep this key there instead: no passphrase to "
        "remember, and your identity recovery key can restore it."
    )

    @classmethod
    def _vault_hint_widgets(cls, show: bool) -> list:
        if not show or platform_support.vault_unsupported():
            return []
        return [Static(cls._NO_VAULT_HINT, classes="msync_card_body", id="msync_vault_hint")]

    @staticmethod
    def _open_vault_buttons(show: bool) -> list:
        if not show or platform_support.vault_unsupported():
            return []
        return [Button(action_label(tr("Open vault"), "v"), id="msync_btn_open_vault")]

    def _build_loading_card(self) -> Container:
        return Container(
            LoadingIndicator(id="msync_loading"),
            Static(tr("Checking where your key is kept…"), id="msync_loading_text"),
            classes="msync_card msync_card_primary",
        )

    def _build_check_failed_card(self) -> Container:
        return Container(
            Static(tr("[bold]Could not check your key[/bold]"), classes="msync_card_title"),
            Static(
                tr(
                    "Servonaut could not check where your Memory Sync key is kept. "
                    "Try again in a moment."
                ),
                classes="msync_card_body",
            ),
            Horizontal(
                Button(tr("Try again"), variant="primary", id="msync_btn_retry"),
                classes="msync_card_actions",
            ),
            classes="msync_card msync_card_primary",
        )

    def _build_vault_card(
        self, title: str, body: str, buttons: list, benefits: Optional[list] = None,
    ) -> Container:
        children: list = [
            Static(f"[bold]{escape(title)}[/bold]", classes="msync_card_title"),
            Static(escape(body), classes="msync_card_body", id="msync_vault_body"),
        ]
        if benefits:
            children.append(self._build_benefits_list(benefits))
        children.append(Horizontal(*buttons, classes="msync_card_actions"))
        return Container(*children, classes="msync_card msync_card_primary")

    def _build_vault_setup_card(self, auth: Any) -> Container:
        benefits = (
            _BENEFITS_TEAM if auth.has_feature("memory_team_share") else _BENEFITS_SOLO
        )
        return Container(
            self._build_vault_card(
                tr("Set up Memory Sync"),
                tr("Your key will be kept in your vault. No passphrase needed."),
                [
                    Button(
                        action_label(tr("Set up Memory Sync"), "u"),
                        variant="primary", id="msync_btn_setup",
                    ),
                    Button(action_label(tr("Learn more"), "h"), id="msync_btn_learn"),
                ],
                benefits,
            ),
            Container(
                Static(tr("[bold]Heads-up[/bold]"), classes="msync_card_title"),
                Static(
                    tr(
                        "Your identity recovery key is the only way back to your synced "
                        "memory if you lose access to your vault. Keep it safe."
                    ),
                    classes="msync_card_body msync_card_warning",
                ),
                classes="msync_card",
            ),
            classes="msync_card_stack",
        )

    def _build_unsupported_vault_card(self) -> Container:
        """The account's key is in a vault that can't work here: say so, offer nothing."""
        return self._build_vault_card(trc("memory sync state", "Locked"), vault_unsupported_text(), [])

    def _build_needs_device_card(self) -> Container:
        if platform_support.vault_unsupported():
            return self._build_unsupported_vault_card()
        return self._build_vault_card(
            tr("Add this device to your vault first"),
            tr(
                "Your account has a vault, and Memory Sync keeps its key there. "
                "Add this device to your vault, then come back to set up Memory Sync."
            ),
            [Button(
                action_label(tr("Open vault"), "v"), variant="primary", id="msync_btn_open_vault"
            )],
        )

    def _build_locked_vault_card(self) -> Container:
        if platform_support.vault_unsupported():
            return self._build_unsupported_vault_card()
        return self._build_vault_card(
            trc("memory sync state", "Locked"),
            tr(
                "Your Memory Sync key is kept in your vault. Unlock or add this "
                "device to your vault to use Memory Sync here."
            ),
            [Button(
                action_label(tr("Open vault"), "v"), variant="primary", id="msync_btn_open_vault"
            )],
        )

    def _build_update_needed_card(self) -> Container:
        return self._build_vault_card(
            trc("memory sync state", "Locked"),
            tr(
                "Your personal vault uses the new vault format, so Memory Sync cannot read its key "
                "on this computer. Update Servonaut."
            ),
            [Button(
                action_label(tr("Open vault"), "v"), variant="primary", id="msync_btn_open_vault"
            )],
        )

    def _build_vault_retry_card(self) -> Container:
        return self._build_vault_card(
            trc("memory sync state", "Locked"),
            tr(
                "Your Memory Sync key is kept in your vault, which is unlocked, but "
                "Memory Sync did not unlock. Try again."
            ),
            [Button(
                action_label(tr("Try again"), "u"), variant="primary", id="msync_btn_unlock_vault"
            )],
        )

    def _build_unopenable_vault_card(self) -> Container:
        return self._build_vault_card(
            trc("memory sync state", "Locked"),
            tr(
                "Your personal vault cannot be opened with your vault identity, so "
                "Memory Sync cannot read its key. Open the Vault screen to see what "
                "you can do."
            ),
            [Button(
                action_label(tr("Open vault"), "v"), variant="primary", id="msync_btn_open_vault"
            )],
        )

    def _build_missing_key_card(self) -> Container:
        return self._build_vault_card(
            trc("memory sync state", "Locked"),
            tr(
                "A Memory Sync key is registered for your account, but it is not in "
                "your vault. Nothing was changed. If you are starting over with a new "
                "vault on another computer, finish there first."
            ),
            [
                Button(tr("Try again"), variant="primary", id="msync_btn_retry"),
                Button(action_label(tr("Open vault"), "v"), id="msync_btn_open_vault"),
            ],
        )

    def _build_disabled_card(self) -> Container:
        return self._build_vault_card(
            tr("Disabled on this device"),
            tr(
                "Memory Sync is off on this device. Your encrypted memory on the "
                "service is untouched. Enable it to unlock again."
            ),
            [Button(
                action_label(tr("Enable Memory Sync"), "e"),
                variant="primary", id="msync_btn_enable",
            )],
        )
    def _build_benefits_list(self, items: list) -> Container:
        rows = []
        for marker, color, text in items:
            rows.append(
                Static(
                    f"  [{color}]{escape(marker)}[/{color}] {escape(text)}",
                    classes="msync_benefit_row",
                )
            )
        return Container(*rows, classes="msync_benefits")

    def _refresh_status_card(self) -> None:
        """Repaint sync metrics without rebuilding the actions card."""
        sync = getattr(self.app, "memory_sync_service", None)
        status = getattr(sync, "status", None)
        if status is None:
            return
        last_sync = getattr(status, "last_sync_at", None) or trc("last sync time", "never")
        quota = getattr(status, "quota", None)
        used = soft_cap = "—"
        if quota is not None:
            used = f"{getattr(quota, 'envelopes_used', '?'):,}"
            soft_cap = f"{getattr(quota, 'envelopes_soft_cap', '?'):,}"
        values = {
            "msync_last_sync_value": format_utc_timestamp(str(last_sync)),
            "msync_quota_value": tr("{used} / {limit} envelopes", used=used, limit=soft_cap),
            "msync_pending_value": tr(
                "{number} envelope(s)", number=getattr(status, "pending_envelopes", 0)
            ),
        }
        redaction = getattr(self.app, "redaction_service", None)
        for widget_id, value in values.items():
            if getattr(self.app, "demo_mode", False) and redaction is not None:
                value = redaction.scrub_stream(value)
            try:
                self.query_one(f"#{widget_id}", Static).update(escape(value))
            except Exception:
                pass

    def refresh_memory_sync_progress(self, message: Optional[str]) -> None:
        """Reflect an app-owned manual sync while this screen is visible."""
        if not self.is_mounted:
            return
        if message is None:
            self._sync_busy = False
            self._render_state()
            return
        self._set_busy(message, track_busy=False)
        self._refresh_status_card()

    def _publish_manual_sync_progress(self, message: str) -> None:
        setattr(self.app, "_memory_manual_sync_in_progress", True)
        setattr(self.app, "_memory_manual_sync_message", message)
        self._refresh_visible_sync_screen(message)

    def _finish_manual_sync(self) -> None:
        setattr(self.app, "_memory_manual_sync_in_progress", False)
        setattr(self.app, "_memory_manual_sync_message", "")
        self._refresh_visible_sync_screen(None)

    def _refresh_visible_sync_screen(self, message: Optional[str]) -> None:
        refresh_visible_sync_screen(self.app, message)

    def _start_sync_now(self) -> None:
        if getattr(self.app, "_memory_manual_sync_in_progress", False):
            self.app.notify(
                tr("Memory Sync is already running in the background."),
                severity="information",
            )
            return
        self._publish_manual_sync_progress(tr("Scanning local memory cache…"))
        self.app.run_worker(
            self._run_sync_now_background(),
            group="memory_sync_manual",
            name="memory_sync_manual",
            exclusive=False,
            exit_on_error=False,
        )

    async def _run_sync_now_background(self) -> None:
        try:
            await self._do_sync_now()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            report_manual_sync_error(self.app, exc)
        finally:
            self._sync_busy = False
            try:
                self._finish_manual_sync()
            except Exception:
                logger.exception("Manual Memory Sync cleanup failed")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id or ""
        if bid == "msync_btn_login":
            from servonaut.screens.login import LoginScreen

            self.app.switch_screen(LoginScreen(return_to="memory_sync"))
        elif bid == "msync_btn_billing":
            self._open_url(billing_url())
        elif bid == "msync_btn_compare":
            self._open_url(PRICING_URL)
        elif bid == "msync_btn_learn":
            self._open_url("https://servonaut.dev/docs/memory-sync")
        elif bid == "msync_btn_setup":
            self.run_worker(
                self._do_setup(),
                group="memory_sync",
                name="msync_setup",
                exclusive=True,
            )
        elif bid in ("msync_btn_enable", "msync_btn_unlock_vault"):
            self.run_worker(
                self._do_enable(),
                group="memory_sync",
                name="msync_enable",
                exclusive=True,
            )
        elif bid == "msync_btn_remember":
            self.run_worker(
                self._do_remember(),
                group="memory_sync",
                name="msync_remember",
                exclusive=True,
            )
        elif bid == "msync_btn_sync_now":
            self._start_sync_now()
        elif bid == "msync_btn_rotate":
            self._start_rotate()
        elif bid == "msync_btn_move_to_vault":
            self._start_custody_worker(self._do_move_to_vault(), "msync_move_to_vault")
        elif bid == "msync_btn_open_vault":
            self._open_vault()
        elif bid == "msync_btn_retry":
            self._ask_custody_again()
            self._render_state()
        elif bid == "msync_btn_disable":
            self._confirm_then(
                tr("Disable sync"),
                tr(
                    "Stop Memory Sync and forget the saved key passphrase on this device? "
                    "You can set it up again later."
                ),
                self._do_disable,
            )
        elif bid == "msync_btn_forget":
            self._confirm_then(
                tr("Forget on this device"),
                tr("Forget the stored passphrase? You will be asked for it on the next launch."),
                self._do_forget,
            )

    def _confirm_then(self, title: str, message: str, run) -> None:
        """Ask first; Cancel is focused and nothing changes until Confirm."""
        from servonaut.screens.snapshot_manager import ConfirmModal

        def done(confirmed: Optional[bool]) -> None:
            if confirmed:
                run()

        self.app.push_screen(ConfirmModal(title=title, message=message, danger=True), done)

    def _open_vault(self) -> None:
        from servonaut.screens.vault import VaultScreen

        self.app.switch_screen(VaultScreen())

    def _start_rotate(self) -> None:
        sync = getattr(self.app, "memory_sync_service", None)
        if getattr(sync, "key_source", None) == "vault":
            self._start_custody_worker(self._do_rotate_in_vault(), "msync_rotate_vault")
            return
        self.run_worker(
            self._do_rotate(),
            group="memory_sync",
            name="msync_rotate",
            exclusive=True,
        )

    def _start_custody_worker(self, coro: Any, name: str) -> None:
        # Not exclusive: replacing a running move would cancel it mid-step.
        if self._custody_busy:
            coro.close()
            return
        self.run_worker(
            self._guarded(coro), group="memory_custody", name=name, exclusive=False,
        )

    async def _guarded(self, coro: Any) -> None:
        """Hold the busy flag from the first question to the end, whatever happens."""
        self._custody_busy = True
        try:
            await coro
        finally:
            self._custody_busy = False

    @staticmethod
    def _open_url(url: str) -> None:
        import webbrowser

        try:
            webbrowser.open(url)
        except Exception as exc:
            logger.warning("Could not open browser: %s", exc)

    def _set_sync_disabled(self, disabled: bool) -> None:
        """Persist the "Disable sync" flag; start-up and every unlock trigger honour it."""
        try:
            import dataclasses as _dc

            memory = self.app.config_manager.get().memory
            if memory.sync_disabled is disabled:
                return
            self.app.config_manager.update(memory=_dc.replace(memory, sync_disabled=disabled))
        except Exception as exc:
            logger.warning("could not save the Memory Sync disabled flag: %s", exc)

    async def _do_enable(self) -> None:
        """Clear the disabled flag, then unlock like Set up does."""
        self._set_sync_disabled(False)
        if await self._key_needs_another_card():
            self._render_state()
            return
        await self._do_setup()

    def _ask_custody_again(self) -> None:
        ask_again = getattr(getattr(self.app, "memory_key_custody", None), "ask_again", None)
        if ask_again is not None:
            ask_again()

    async def _key_needs_another_card(self) -> bool:
        """Look for a key the open vault may no longer hold, before unlocking.

        ``True`` when unlocking is not the next step: the key is gone (set up is
        offered, never done by this press) or the service could not be asked.
        """
        from servonaut.services.memory.custody_errors import custody_error_message
        from servonaut.services.memory.interfaces import VaultCustodyUnavailable
        from servonaut.services.memory.key_custody import ResolutionKind

        custody = getattr(self.app, "memory_key_custody", None)
        auth = getattr(self.app, "auth_service", None)
        if not self._vault_ready() or not self._marker_says_vault(custody, auth):
            return False
        self._ask_custody_again()
        resolution = await custody.resolve()
        if resolution.kind is ResolutionKind.NOT_ENROLLED:
            return True
        if resolution.reason == "vault_key_missing":
            return True
        if (resolution.reason or "").startswith("keys_me"):
            text = custody_error_message(VaultCustodyUnavailable(resolution.reason))
            self.app.notify(text, severity="warning", markup=False)
            return True
        return False

    def _notify_screen_sync_unlocked(self) -> None:
        if not getattr(self, "is_attached", False):
            return
        callback = getattr(self.screen, "on_memory_sync_unlocked", None)
        if callable(callback):
            callback()

    async def _do_setup(self) -> None:
        sync = getattr(self.app, "memory_sync_service", None)
        if sync is None:
            self.app.notify(tr("Memory sync service not available."), severity="error")
            return
        self._set_busy(tr("Setting up Memory Sync — fetching settings, enrolling key…"))
        succeeded = False
        try:
            await self.app.bootstrap_memory_cloud()
            succeeded = True
        except Exception as exc:
            self._show_setup_error(exc)
        finally:
            self._clear_busy()
        if not succeeded:
            return
        if sync.is_configured:
            self.app.notify(tr("Memory Sync is now active."), severity="information")
        else:
            self.app.notify(
                tr("Setup did not complete — try again from the Unlock button."),
                severity="warning",
            )
        self._render_state()
        if sync.is_configured:
            self._notify_screen_sync_unlocked()

    def _show_setup_error(self, exc: Exception) -> None:
        """Translate the raised exception into a clear, user-facing notify.

        The wording is shared with the unlock prompt that opens with a memory
        section (``describe_sync_error``); only a cancelled prompt reads
        differently here.
        """
        from servonaut.services.memory.sync_errors import describe_sync_error

        if exc.__class__.__name__ == "RuntimeError" and "cancelled" in str(exc).lower():
            label = tr("Setup cancelled.")
        else:
            label = describe_sync_error(exc, failure_prefix=tr("Setup failed"))
        # The label can carry the server's error text: never parse it as markup.
        self.app.notify(label, severity="error", timeout=8, markup=False)
        try:
            self.query_one("#msync_status", Static).update(literal(f"✗ {label}", "$error"))
        except Exception:
            pass

    def _set_busy(self, message: str, *, track_busy: bool = True) -> None:
        """Disable primary actions and show a busy indicator."""
        if track_busy:
            self._sync_busy = True
        try:
            self.query_one("#msync_status", Static).update(
                f"[$accent]⏳ {escape(message)}[/$accent]"
            )
        except Exception:
            pass
        for btn_id in (
            "msync_btn_setup",
            "msync_btn_sync_now",
            "msync_btn_rotate",
            "msync_btn_disable",
            "msync_btn_remember",
            "msync_btn_forget",
            "msync_btn_move_to_vault",
            "msync_btn_open_vault",
            "msync_btn_enable",
            "msync_btn_unlock_vault",
        ):
            try:
                self.query_one(f"#{btn_id}", Button).disabled = True
            except Exception:
                pass

    def _clear_busy(self) -> None:
        self._sync_busy = False
        for btn_id in (
            "msync_btn_setup",
            "msync_btn_sync_now",
            "msync_btn_rotate",
            "msync_btn_disable",
            "msync_btn_remember",
            "msync_btn_forget",
            "msync_btn_move_to_vault",
            "msync_btn_open_vault",
            "msync_btn_enable",
            "msync_btn_unlock_vault",
        ):
            try:
                self.query_one(f"#{btn_id}", Button).disabled = False
            except Exception:
                pass

    async def _do_sync_now(self) -> None:
        sync = getattr(self.app, "memory_sync_service", None)
        if sync is None or not sync.is_configured:
            return
        pending_before = getattr(sync.status, "pending_envelopes", 0)
        self._publish_manual_sync_progress(tr("Scanning local memory cache…"))
        try:
            queued = sync.backfill_from_local_store()
        except Exception as exc:
            self._clear_busy()
            self.app.notify(
                tr("Backfill failed: {error}", error=exc), severity="error", markup=False
            )
            return
        work_queued = pending_before + queued
        if work_queued:
            self._publish_manual_sync_progress(
                tr("Encrypting and uploading {number} envelope(s)…", number=work_queued)
            )
        else:
            self._publish_manual_sync_progress(tr("Checking the sync queue…"))
        total_accepted = 0
        total_rejected = 0
        try:
            for _ in range(self._MAX_DRAIN_BATCHES):
                result = await sync.drain_now()
                batch_accepted = len(getattr(result, "accepted", []) or [])
                batch_rejected = len(getattr(result, "rejected", []) or [])
                total_accepted += batch_accepted
                total_rejected += batch_rejected
                pending_now = getattr(sync.status, "pending_envelopes", 0)
                self._publish_manual_sync_progress(
                    tr(
                        "{uploaded} uploaded · {pending} pending",
                        uploaded=total_accepted, pending=pending_now,
                    )
                )
                if batch_accepted == 0 and batch_rejected == 0:
                    break
        except Exception as exc:
            self._clear_busy()
            self.app.notify(tr("Sync failed: {error}", error=exc), severity="error", markup=False)
            return
        self._publish_manual_sync_progress(
            tr("Upload finished · checking remote annotations and findings…")
        )
        status_after = sync.status
        pending_after = getattr(status_after, "pending_envelopes", 0)
        last_error = getattr(status_after, "last_error", None)
        halted_reason = getattr(status_after, "halted_reason", None)

        if total_accepted > 0 and total_rejected == 0:
            self.app.notify(
                tr("Synced {number} envelope(s).", number=total_accepted),
                severity="information",
            )
        elif total_accepted > 0:
            self.app.notify(
                tr(
                    "Synced {number} envelope(s); {rejected} rejected — see logs.",
                    number=total_accepted, rejected=total_rejected,
                ),
                severity="warning",
            )
        elif pending_after > 0:
            reason = halted_reason or last_error
            self.app.notify(
                tr(
                    "{number} envelope(s) queued but none uploaded — sync halted: {reason}",
                    number=pending_after, reason=reason,
                )
                if reason
                else tr(
                    "{number} envelope(s) queued but none uploaded — "
                    "sync halted: unknown error (see logs)",
                    number=pending_after,
                ),
                severity="error",
                timeout=10,
                markup=False,
            )
        else:
            self.app.notify(
                tr(
                    "Nothing to sync — local memory cache is empty. Probe a "
                    "server first from the Fleet memory screen."
                ),
                severity="information",
            )

        updated = 0
        findings_updated = 0
        mem = self.app.memory_service
        sync = self.app.memory_sync_service
        if mem is not None and sync is not None:
            for entry in mem.list_all():
                iid = entry.get("instance_id")
                if not iid:
                    continue
                name = entry.get("name", "")
                provider = entry.get("provider", "custom")
                try:
                    if await sync.pull_annotations(iid, name, provider) == "updated":
                        updated += 1
                except Exception:
                    pass
                try:
                    if await sync.pull_findings(iid, name, provider) == "updated":
                        findings_updated += 1
                except Exception:
                    pass

        if updated or findings_updated:
            if updated and findings_updated:
                message = tr(
                    "{annotations} annotation(s) and {findings} finding(s) updated from sync.",
                    annotations=updated, findings=findings_updated,
                )
            elif updated:
                message = tr("{number} annotation(s) updated from sync.", number=updated)
            else:
                message = tr("{number} finding(s) updated from sync.", number=findings_updated)
            self.app.notify(message, severity="information", markup=False)

    async def _do_rotate(self) -> None:
        sync = getattr(self.app, "memory_sync_service", None)
        if sync is None or not sync.is_configured:
            return
        from servonaut.screens.memory_keys import PassphraseEnrolModal

        old_result = await self.app.push_screen_wait(
            PassphraseEnrolModal(mode="unlock")
        )
        if old_result is None:
            return
        new_result = await self.app.push_screen_wait(PassphraseEnrolModal(mode="enrol"))
        if new_result is None:
            return
        self._set_busy(tr("Rotating keypair — this re-derives the wrap (~1s)…"))
        succeeded = False
        try:
            await sync.rotate_keypair(old_result.passphrase, new_result.passphrase)
            succeeded = True
        except Exception as exc:
            self._show_setup_error(exc)
        finally:
            self._clear_busy()
        if not succeeded:
            return
        try:
            import dataclasses as _dc
            from servonaut.services.memory import passphrase_store

            passphrase_store.clear_passphrase()
            if new_result.remember and passphrase_store.keyring_available():
                passphrase_store.store_passphrase(new_result.passphrase)
                from datetime import datetime, timedelta, timezone
                from servonaut.config.schema import DEFAULT_REMEMBER_TTL_DAYS

                expires_at = (
                    datetime.now(timezone.utc)
                    + timedelta(days=DEFAULT_REMEMBER_TTL_DAYS)
                ).isoformat()
                cfg = self.app.config_manager.get()
                updated_mem = _dc.replace(
                    cfg.memory,
                    sync_remember_device=True,
                    sync_remember_expires_at=expires_at,
                )
                self.app.config_manager.update(memory=updated_mem)
            else:
                cfg = self.app.config_manager.get()
                updated_mem = _dc.replace(
                    cfg.memory,
                    sync_remember_device=False,
                    sync_remember_expires_at="",
                )
                self.app.config_manager.update(memory=updated_mem)
        except Exception as exc:
            logger.warning("_do_rotate: keychain update failed: %s", exc)
        self.app.notify(tr("Keypair rotated."), severity="information")
        self._render_state()

    async def _do_remember(self) -> None:
        """Verify and remember the sync passphrase for automatic unlock."""
        sync = getattr(self.app, "memory_sync_service", None)
        if sync is None or not getattr(sync, "is_configured", False):
            self.app.notify(
                tr("Unlock Memory Sync before enabling auto-unlock."),
                severity="warning",
                markup=False,
            )
            return

        from servonaut.screens.memory_keys import PassphraseEnrolModal

        result = await self.app.push_screen_wait(
            PassphraseEnrolModal(mode="unlock", remember_default=True)
        )
        if result is None or not result.remember:
            return
        if not sync.can_unwrap_local(result.passphrase):
            self.app.notify(
                tr("Wrong passphrase — auto-unlock remains off."),
                severity="error",
                markup=False,
            )
            return

        if not self._store_remembered_passphrase(result.passphrase):
            return
        self.app.notify(
            tr("Auto-unlock enabled for 30 days on this device."),
            severity="information",
            markup=False,
        )
        self._render_state()

    def _store_remembered_passphrase(self, passphrase: str) -> bool:
        """Store *passphrase* in a trusted keychain and stamp its expiry."""
        from servonaut.services.memory import passphrase_store

        if not passphrase_store.keyring_available():
            self.app.notify(
                tr("No trusted OS keychain is available on this device."),
                severity="warning",
                markup=False,
            )
            return False
        if not passphrase_store.store_passphrase(passphrase):
            self.app.notify(
                tr("The OS keychain could not store the passphrase."),
                severity="error",
                markup=False,
            )
            return False

        cfg = None
        original_memory = None
        try:
            import dataclasses as _dc
            from datetime import datetime, timedelta, timezone

            from servonaut.config.schema import DEFAULT_REMEMBER_TTL_DAYS

            expires_at = (
                datetime.now(timezone.utc) + timedelta(days=DEFAULT_REMEMBER_TTL_DAYS)
            ).isoformat()
            cfg = self.app.config_manager.get()
            original_memory = cfg.memory
            updated_mem = _dc.replace(
                cfg.memory,
                sync_remember_device=True,
                sync_remember_expires_at=expires_at,
            )
            self.app.config_manager.update(memory=updated_mem)
        except Exception as exc:
            passphrase_store.clear_passphrase()
            if cfg is not None and original_memory is not None:
                cfg.memory = original_memory
            logger.warning("_do_remember: config update failed: %s", exc)
            self.app.notify(
                tr("Auto-unlock could not be enabled; no passphrase was retained."),
                severity="error",
                markup=False,
            )
            return False
        return True

    def _do_disable(self) -> None:
        sync = getattr(self.app, "memory_sync_service", None)
        if sync is None:
            return
        try:
            sync.stop()
        except Exception as exc:
            logger.warning("sync.stop failed: %s", exc)
        try:
            if hasattr(sync, "lock"):
                sync.lock()
            else:
                sync._self_pubkey = None  # type: ignore[attr-defined]
                sync._self_privkey = None  # type: ignore[attr-defined]
        except Exception:
            pass
        try:
            sync.clear_local_keypair_cache()
        except Exception as exc:
            logger.warning("_do_disable: clear_local_keypair_cache failed: %s", exc)
        # Durable: a vault-held key has no key file to remove, so without
        # the flag the next start, vault unlock or Fleet memory visit would
        # unlock Memory Sync again.
        self._set_sync_disabled(True)
        # Clear keychain passphrase and remember flag so there is no stale
        # credential left behind.
        self._do_forget(notify=False)
        self.app.notify(tr("Memory Sync disabled on this device."))
        self._render_state()

    def _do_forget(self, *, notify: bool = True) -> None:
        """Clear the stored keychain passphrase and the sync_remember_device flag."""
        try:
            from servonaut.services.memory import passphrase_store

            passphrase_store.clear_passphrase()
        except Exception as exc:
            logger.warning("_do_forget: clear_passphrase failed: %s", exc)
        try:
            import dataclasses as _dc

            cfg = self.app.config_manager.get()
            updated_mem = _dc.replace(
                cfg.memory,
                sync_remember_device=False,
                sync_remember_expires_at="",
            )
            self.app.config_manager.update(memory=updated_mem)
        except Exception as exc:
            logger.warning("_do_forget: config update failed: %s", exc)
        if notify:
            self.app.notify(
                tr("Passphrase forgotten — you will be prompted on next launch."),
                severity="information",
            )
        self._render_state()

    # ------------------------------------------------------------------
    # Vault custody actions
    # ------------------------------------------------------------------

    async def _ask_modal(self, modal: Any) -> Any:
        """Push *modal* and wait for its result.

        Uses a callback and a future rather than ``push_screen_wait`` because
        the move asks from a helper thread's request, which has no worker.
        """
        future = asyncio.get_running_loop().create_future()
        self.app.push_screen(modal, lambda result: future.done() or future.set_result(result))
        return await future

    async def _do_rotate_in_vault(self) -> None:
        from servonaut.screens.snapshot_manager import ConfirmModal

        sync = getattr(self.app, "memory_sync_service", None)
        if sync is None:
            return
        if not await self._ask_modal(
            ConfirmModal(title=tr("Rotate keypair"), message=_ROTATE_CONFIRM_MESSAGE)
        ):
            return
        self._custody_busy = True
        self._set_busy(tr("Rotating your key in the vault…"))
        try:
            result = await sync.rotate_keypair_in_vault()
        except Exception as exc:
            self._custody_busy = False
            self._clear_busy()
            self._notify_custody_failure(exc, "rotation", tr("Rotation failed"))
            self._render_state()
            return
        self._custody_busy = False
        self._clear_busy()
        self._notify_rotation_result(result)
        self._render_state()

    def _notify_rotation_result(self, result: Any) -> None:
        text = (
            tr(
                "Keypair rotated. Your new key is kept in your vault. "
                "Your previous key stays in your vault until older memory ages out."
            )
            if getattr(result, "old_item_kept", False)
            else tr("Keypair rotated. Your new key is kept in your vault.")
        )
        self.app.notify(text, severity="information", markup=False)
        upload_error = getattr(result, "upload_error", None)
        if upload_error:
            self.app.notify(
                tr("Some memory could not be uploaded again yet: {error}", error=upload_error),
                severity="warning", timeout=10, markup=False,
            )

    def _notify_custody_failure(self, exc: BaseException, context: str, prefix: str) -> None:
        from servonaut.services.memory.custody_errors import custody_error_message
        from servonaut.services.memory.sync_errors import describe_sync_error

        text = custody_error_message(exc, context) or describe_sync_error(
            exc, failure_prefix=prefix
        )
        self.app.notify(text, severity="error", timeout=8, markup=False)

    def _build_mover(self) -> Any:
        from servonaut.services.memory.custody_move import MemoryCustodyMover

        app = self.app
        parts = (
            getattr(app, "api_client", None),
            getattr(app, "auth_service", None),
            getattr(app, "memory_rate_limiter", None),
            getattr(app, "vault_command_service", None),
            getattr(app, "memory_sync_service", None),
            getattr(app, "memory_key_custody", None),
            getattr(app, "config_manager", None),
        )
        if any(part is None for part in parts):
            return None
        return MemoryCustodyMover(*parts)

    def _threaded_prompt(self, ask: Any, loop: asyncio.AbstractEventLoop) -> Any:
        """A blocking provider for the mover that shows a modal on the app loop.

        The mover runs its providers in a helper thread; this hands the
        question to the loop and waits. A cancelled prompt aborts the move.
        """
        from servonaut.services.memory.custody_move import MoveAborted

        def provider() -> str:
            answer = asyncio.run_coroutine_threadsafe(ask(), loop).result()
            if answer is None:
                raise MoveAborted()
            return answer

        return provider

    async def _ask_recovery_key(self) -> Optional[str]:
        from servonaut.screens.vault import VaultSecretPromptModal

        return await self._ask_modal(VaultSecretPromptModal(
            tr("Confirm your recovery key"),
            tr(
                "Type your identity recovery key to show you still have it. It is "
                "checked against your vault and is not stored."
            ),
        ))

    async def _ask_passphrase(self) -> Optional[str]:
        from servonaut.screens.memory_keys import PassphraseEnrolModal

        result = await self._ask_modal(PassphraseEnrolModal(mode="unlock", show_remember=False))
        return None if result is None else result.passphrase

    async def _do_move_to_vault(self) -> None:
        from servonaut.screens.snapshot_manager import ConfirmModal
        from servonaut.services.memory.custody_move import MoveAborted, MoveStopped

        if not await self._ask_modal(ConfirmModal(
            title=_MOVE_CONFIRM_TITLE, message=_MOVE_CONFIRM_MESSAGE, danger=True,
        )):
            return
        mover = self._build_mover()
        if mover is None:
            self.app.notify(
                tr("Memory Sync is not ready to move yet. Try again in a moment."),
                severity="warning", markup=False,
            )
            return
        loop = asyncio.get_running_loop()
        sync = getattr(self.app, "memory_sync_service", None)
        was_configured = bool(sync is not None and getattr(sync, "is_configured", False))
        self._custody_busy = True
        self._move_lines: list[str] = []
        self._show_move_card()
        try:
            report = await mover.run(
                self._threaded_prompt(self._ask_passphrase, loop),
                self._threaded_prompt(self._ask_recovery_key, loop),
                self._on_move_step,
            )
        except MoveAborted:
            self._finish_move()
            self.app.notify(tr("Move cancelled. Nothing was changed."), markup=False)
            return
        except MoveStopped as exc:
            self._finish_move()
            self.app.notify(exc.message, severity="error", timeout=10, markup=False)
            return
        except Exception as exc:
            logger.warning("Move to vault failed: %s", type(exc).__name__)
            self._finish_move()
            self._notify_custody_failure(exc, "default", tr("Move failed"))
            return
        self._finish_move()
        self._notify_move_report(report)
        if not was_configured and sync is not None and getattr(sync, "is_configured", False):
            self._notify_screen_sync_unlocked()

    def _finish_move(self) -> None:
        self._custody_busy = False
        self._render_state()

    def _notify_move_report(self, report: Any) -> None:
        from servonaut.services.memory.custody_move import (
            OUTCOME_ALREADY_VAULT,
            OUTCOME_NOTHING_TO_MOVE,
        )

        outcome = getattr(report, "outcome", "")
        if outcome == OUTCOME_NOTHING_TO_MOVE:
            text = tr("There was no Memory Sync key to move.")
        elif outcome == OUTCOME_ALREADY_VAULT:
            text = tr(
                "Your Memory Sync key was already in your vault. This device is up to date."
            )
        elif getattr(report, "vault_created", False):
            text = tr(
                "Your Memory Sync key is now kept in your vault. "
                "A personal vault was created for it."
            )
        else:
            text = tr("Your Memory Sync key is now kept in your vault.")
        self.app.notify(text, severity="information", timeout=8, markup=False)
        for warning in getattr(report, "warnings", []) or []:
            self.app.notify(warning, severity="warning", timeout=10, markup=False)

    def _show_move_card(self) -> None:
        self._set_status(tr("⏳ Moving your key to the vault…"), "$accent")
        body = self.query_one("#msync_body", VerticalScroll)
        body.remove_children()
        body.mount(Container(
            Static(tr("[bold]Moving your key to the vault[/bold]"), classes="msync_card_title"),
            LoadingIndicator(id="msync_move_loading"),
            Static("", id="msync_move_steps", classes="msync_card_body"),
            classes="msync_card msync_card_primary",
        ))

    def _on_move_step(self, step: str) -> None:
        label = _MOVE_STEP_LABELS.get(step, tr("Working…"))
        lines = self._move_lines
        if lines:
            lines[-1] = lines[-1].replace("· ", "✓ ", 1)
        lines.append(f"· {label}")
        try:
            self.query_one("#msync_move_steps", Static).update(escape("\n".join(lines)))
        except Exception:
            pass


class MemorySyncSetupScreen(ButtonKeysMixin, _MemorySyncContentMixin, WorkspaceScreen):
    """Setup + status hub for the Memory Sync feature."""

    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 56
    CONTENT_NARROW_WIDTH = 96

    BINDINGS = [
        Binding("escape", "back", tr("Back"), show=True),
        Binding("r", "refresh", tr("Refresh"), show=True),
        # One key per button id; the same id is built by several cards but only one shows.
        Binding("l", "press_button('msync_btn_login')", tr("Sign in"), show=True),
        Binding("b", "press_button('msync_btn_billing')", tr("Billing"), show=True),
        Binding("c", "press_button('msync_btn_compare')", tr("Compare plans"), show=True),
        Binding("u", "press_button('msync_btn_setup')", tr("Set up"), show=True),
        Binding("u", "press_button('msync_btn_unlock_vault')", tr("Unlock"), show=True),
        Binding("h", "press_button('msync_btn_learn')", tr("Learn more"), show=True),
        Binding("v", "press_button('msync_btn_open_vault')", tr("Open vault"), show=True),
        Binding("m", "press_button('msync_btn_move_to_vault')", tr("Move to vault"), show=True),
        Binding("e", "press_button('msync_btn_enable')", tr("Enable"), show=True),
        Binding("s", "press_button('msync_btn_sync_now')", tr("Sync now"), show=True),
        Binding("R", "press_button('msync_btn_rotate')", tr("Rotate keypair"), show=True),
        Binding("a", "press_button('msync_btn_remember')", tr("Auto-unlock"), show=True),
        Binding("D", "press_button('msync_btn_disable')", tr("Disable sync"), show=False),
        Binding("F", "press_button('msync_btn_forget')", tr("Forget on device"), show=False),
    ]

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        if action == "press_button":
            return super().check_action(action, parameters)
        if self.navigation_focused:
            return super().check_action(action, parameters)
        return check_action_passthrough(self, action, parameters)

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls(tr("Memory sync"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            yield from compose_sync_container(extra_classes="workspace-content")
        yield Footer()

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def on_mount(self) -> None:
        # The screen can be left or the app closed before it has finished composing;
        # Textual then dismantles it under this handler and its fields are gone.
        if self.is_being_dismantled():
            return
        self._render_state()
        prompt_unlock = getattr(self.app, "prompt_memory_sync_unlock", None)
        if prompt_unlock is not None:
            async def _unlock_then_refresh() -> None:
                sync_svc = getattr(self.app, "memory_sync_service", None)
                was_configured = bool(sync_svc and getattr(sync_svc, "is_configured", False))
                await prompt_unlock()
                if not self.is_attached:
                    return
                now_configured = bool(sync_svc and getattr(sync_svc, "is_configured", False))
                if now_configured != was_configured:
                    self.refresh_state()
                if not was_configured and now_configured:
                    refresh = getattr(self.app, "_refresh_navigation_and_tab_gates", None)
                    if callable(refresh):
                        refresh()

            self.app.run_worker(
                _unlock_then_refresh(),
                name="memory_sync_unlock_prompt",
                group="memory_reactivate",
                exclusive=True,
                exit_on_error=False,
            )

    _suspended: bool = False

    def _is_busy(self) -> bool:
        return bool(
            self._custody_busy
            or self._sync_busy
            or any(
                w.node is self
                and w.group in ("memory_sync", "memory_custody")
                and w.name != "msync_resolve"
                and w.is_running
                for w in self.workers
            )
        )

    def refresh_state(self) -> None:
        """Rebuild Memory Sync cards unless dismantling, detached, or busy."""
        if (
            self.is_being_dismantled()
            or not self.is_attached
            or not self.query("#msync_body")
            or self._is_busy()
        ):
            return
        self._render_state()

    def on_screen_suspend(self) -> None:
        super().on_screen_suspend()
        self._suspended = True

    def on_screen_resume(self) -> None:
        super().on_screen_resume()
        if not self._suspended:
            return
        self._suspended = False
        self.refresh_state()

    def action_back(self) -> None:
        self.app.pop_screen()

    def action_refresh(self) -> None:
        self._render_state()

    def refresh_after_demo_toggle(self) -> None:
        """Rebuild the status card for the new demo-mode state."""
        self._render_state()

    # ------------------------------------------------------------------
    # Status card builders kept on MemorySyncSetupScreen for CSS coverage proof
    # ------------------------------------------------------------------

    def _build_status_card(self, auth: Any, sync: Any, state: str = STATE_ACTIVE_PLAIN) -> Container:
        status = getattr(sync, "status", None)
        last_sync = "—"
        used = "—"
        soft_cap = "—"
        pending = 0
        if status is not None:
            last_sync = getattr(status, "last_sync_at", None) or trc("last sync time", "never")
            quota = getattr(status, "quota", None)
            if quota is not None:
                used = f"{getattr(quota, 'envelopes_used', '?'):,}"
                soft_cap = f"{getattr(quota, 'envelopes_soft_cap', '?'):,}"
            pending = getattr(status, "pending_envelopes", 0)

        fingerprint = "—"
        material = sync.get_key_material() if sync is not None else None
        if material is not None and getattr(material, "public_key", None):
            try:
                from servonaut.services.memory.crypto import fingerprint as fp_func
                from servonaut.services.memory.crypto import short_fingerprint

                fingerprint = short_fingerprint(display_fingerprint(self.app, fp_func(material.public_key)))
            except Exception:
                fingerprint = trc("key fingerprint", "loaded")

        # Auto-unlock status — read from config (no network needed).
        auto_unlock_label = trc("auto-unlock state", "off")
        is_remembered = False
        try:
            from servonaut.services.memory import passphrase_store

            remember_available = passphrase_store.keyring_available()
        except Exception:
            remember_available = False
        try:
            cfg = self.app.config_manager.get()
            is_remembered = bool(getattr(cfg.memory, "sync_remember_device", False))
            if is_remembered:
                auto_unlock_label = trc("auto-unlock state", "on")
                # Surface the remember TTL so the user knows when they'll be
                # asked to re-enter the passphrase.
                raw_exp = getattr(cfg.memory, "sync_remember_expires_at", "") or ""
                if raw_exp:
                    try:
                        from datetime import datetime, timezone

                        exp = datetime.fromisoformat(raw_exp)
                        if exp.tzinfo is None:
                            exp = exp.replace(tzinfo=timezone.utc)
                        days_left = (exp - datetime.now(timezone.utc)).days
                        if days_left < 0:
                            auto_unlock_label = tr("on (expired — will re-prompt)")
                        else:
                            auto_unlock_label = tr("on (re-prompt in {days}d)", days=days_left)
                    except Exception:
                        pass
            else:
                auto_unlock_label = trc("auto-unlock state", "off")
        except Exception:
            pass
        if not remember_available:
            auto_unlock_label = tr("unavailable (no supported OS keychain)")

        in_vault = state == STATE_ACTIVE_VAULT
        actions_children: list = [
            Button(
                action_label(tr("Sync all local memory"), "s"),
                variant="primary", id="msync_btn_sync_now",
            ),
            Button(action_label(tr("Rotate keypair"), "R"), id="msync_btn_rotate"),
            Button(
                action_label(tr("Disable sync"), "D"), variant="warning", id="msync_btn_disable"
            ),
        ]
        extra_notes: list = []
        if state == STATE_ACTIVE_MOVABLE:
            actions_children.append(Button(
                action_label(tr("Move key to vault"), "m"), id="msync_btn_move_to_vault"
            ))
            extra_notes.append(Static(
                tr(
                    "Your vault can keep this key, so you would not need a passphrase "
                    "any more. Moving it cannot be undone."
                ),
                classes="msync_card_body", id="msync_move_hint",
            ))
        elif state == STATE_ACTIVE_NO_VAULT:
            actions_children.append(
                Button(action_label(tr("Open vault"), "v"), id="msync_btn_open_vault")
            )
            extra_notes.append(Static(
                self._NO_VAULT_HINT, classes="msync_card_body", id="msync_vault_hint",
            ))
        if in_vault:
            pass  # no passphrase, so no forget or auto-unlock control
        elif is_remembered:
            actions_children.append(
                Button(action_label(tr("Forget on this device"), "F"), id="msync_btn_forget")
            )
        elif remember_available:
            actions_children.append(
                Button(action_label(tr("Enable auto-unlock"), "a"), id="msync_btn_remember")
            )
        if getattr(self.app, "_memory_manual_sync_in_progress", False):
            for action in actions_children:
                action.disabled = True

        return Container(
            Container(
                Static(
                    tr("[bold]Device and encrypted store[/bold]"), classes="msync_card_title"
                ),
                Vertical(
                    self._kv_row(
                        tr("Last sync"),
                        format_utc_timestamp(str(last_sync)),
                        value_id="msync_last_sync_value",
                    ),
                    self._kv_row(
                        tr("Quota used"),
                        tr("{used} / {limit} envelopes", used=used, limit=soft_cap),
                        value_id="msync_quota_value",
                    ),
                    self._kv_row(
                        tr("Pending"),
                        tr("{number} envelope(s)", number=pending),
                        value_id="msync_pending_value",
                    ),
                    *(
                        [self._kv_row(
                            trc("encryption key", "Key"), tr("kept in your vault"), value_id="msync_key_value"
                        )]
                        if in_vault else []
                    ),
                    self._kv_row(tr("Key fingerprint"), fingerprint),
                    *(
                        [] if in_vault
                        else [self._kv_row(tr("Auto-unlock"), auto_unlock_label)]
                    ),
                    classes="msync_kv_grid",
                ),
                classes="msync_card msync_card_primary",
            ),
            Container(
                Static(tr("[bold]Sync and key controls[/bold]"), classes="msync_card_title"),
                Horizontal(
                    *actions_children,
                    classes="msync_card_actions msync_configured_actions",
                ),
                *extra_notes,
                Static(
                    tr(
                        "[dim]Disabling stops the background sync loop on this "
                        "device but leaves your encrypted data intact on the "
                        "server. Turn it back on from this screen at any time.[/dim]"
                    ),
                    classes="msync_card_body",
                ),
                classes="msync_card",
            ),
            classes="msync_card_stack",
        )

    def _kv_row(
        self, label: str, value: str, *, value_id: Optional[str] = None
    ) -> Horizontal:
        return Horizontal(
            Static(f"[dim]{escape(label)}[/dim]", classes="msync_kv_label"),
            Static(escape(value), id=value_id, classes="msync_kv_value"),
            classes="msync_kv_row",
        )
