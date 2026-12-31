"""Main Textual application for Servonaut v2.0."""

from __future__ import annotations
import asyncio
import contextlib
import dataclasses
import functools
import importlib
import logging
import os
import subprocess
import sys
import threading
import time
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, Iterator, List, Optional, Set, Tuple
import weakref

from textual._event_broker import NoHandler, extract_handler_actions
from textual.app import App
from textual.binding import Binding
from textual.reactive import reactive
from textual import events
from textual.screen import ModalScreen

from servonaut.i18n import tr, trc, trn
from servonaut.runtime import DistributionKind, RuntimeLayout, detect_runtime
from servonaut.providers.descriptors import registered
from servonaut.services.plan_labels import PRICING_URL
from servonaut.services.vault.safety_numbers import numbers_masked
from servonaut.services.apt_runtime import (
    APT_RESTART_EXIT_CODE, AptBuildIdentity, AptChange, AptRuntimeMonitor, AptUpgradeState,
    apt_runtime_poll_seconds,
)
from servonaut.updates.status import UpdateCheckOutcome
from servonaut.styles import CSS_FILES, widen_parse_cache
from servonaut.styles.parse_cache import install_shared_parse_cache
from servonaut.widgets.command_palette import (
    CommandPalette,
    PlainSystemCommandsProvider,
    built_in_command,
)
from servonaut.widgets.notice_start import NoticeStartApp
from servonaut.widgets.workspace import WorkspaceScreen, WorkspaceState
from servonaut.styles.user_themes import LoadResult, ThemeError, UserTheme, load_user_themes
from servonaut.styles.themes import (
    SERVONAUT_ANSI_DARK,
    SERVONAUT_ANSI_LIGHT,
    SERVONAUT_THEMES,
    is_servonaut_theme,
    resolve_theme_name,
)

from servonaut.utils.instance_resolver import resolve_instance_from_lists
from servonaut.utils.click_policy import click_action_allowed
from servonaut.utils.lasting_notes import LastingNotes
from servonaut.utils.label_width_guard import install as install_label_width_guard
from servonaut.utils.markup import is_web_url
from servonaut.utils.markup_backstop import install as install_markup_backstop
from servonaut.utils.terminal_output import install as install_terminal_output_filter
from servonaut.utils.vault_demo import learned_names

logger = logging.getLogger(__name__)

# Maps sidebar nav ids for provider S3 screens to their provider strings.
# Used by on_sidebar_navigation_requested to resolve the ObjectStorageScreen
# provider and the corresponding service attribute in one lookup.
_S3_NAV_TO_PROVIDER: dict[str, str] = {
    "nav_aws_s3": "aws",
    "nav_ovh_s3": "ovh",
    "nav_hetzner_s3": "hetzner",
}

# Grace period the background fleet auto-scan waits after the loop starts
# before its first scan pass.  Long enough for the instance list to populate
# and to absorb rapid app relaunches without hammering the fleet; short enough
# that an overdue (persisted) scan still catches up promptly on launch.
_FLEET_AUTO_SCAN_STARTUP_GRACE_SECONDS = 90

# The desktop voice stack ships only with the packaged desktop app, whose
# build collects the whole ``servonaut.desktop`` package through its own
# PyInstaller hook. It is imported by name, and only after the runtime layout
# says this process is that app, so the standalone CLI build (which excludes
# the package) neither bundles it nor reports this import as missing.
_DESKTOP_VOICE_MODULE = "servonaut.desktop.voice"

# A scripted session of the app supplies the Memory Sync passphrase here
# instead of through the passphrase dialog. Only the app reads it: the
# standalone MCP server and the CLI do not.
MEMORY_PASSPHRASE_ENV = "SERVONAUT_MEMORY_PASSPHRASE"

if TYPE_CHECKING:
    from servonaut.config.schema import VoiceConfig
    from servonaut.services.relay_manager import RelayManager
    from servonaut.widgets.sidebar import Sidebar


def _configured_account_labels(app) -> List[str]:
    """Every account label in *app*'s config, usable or not (demo scrubbing)."""
    from servonaut.config.accounts import all_account_refs

    manager = getattr(app, "config_manager", None)
    if manager is None:
        return []
    try:
        labels = [ref.label for ref in all_account_refs(manager.get())]
        accounts = getattr(app, "accounts", None)
        if accounts is not None:
            labels.extend(accounts.registered_account_labels())
        return labels
    except Exception:  # a display helper never breaks a notification
        return []


def _configured_identities(app) -> List[str]:
    """Project ids and key identities in *app*'s config (demo scrubbing)."""
    manager = getattr(app, "config_manager", None)
    if manager is None:
        return []
    try:
        from servonaut.services.gcp.known_values import known_values

        return list(known_values(manager.get()))
    except Exception:  # a display helper never breaks a notification
        return []


def _connector_values(app) -> List:
    """What *app*'s connector accounts identify (demo scrubbing)."""
    manager = getattr(app, "config_manager", None)
    if manager is None:
        return []
    try:
        section = manager.get().connectors
        if not (section.providers or section.hidden_custom_servers or section.dismissed_matches):
            return []
        from servonaut.connectors.known_values import known_values

        return known_values(dataclasses.asdict(section))
    except Exception:  # a display helper never breaks a notification
        return []


def _note_memory_bootstrap_outcome(task: "asyncio.Future[None]") -> None:
    """Log a shared Memory Sync bootstrap that failed.

    Its callers may have stopped waiting (a cancelled worker), so the error
    is read here: logged once, never left as an unretrieved task exception.
    """
    if task.cancelled():
        return
    exc = task.exception()
    if exc is not None:
        logger.info("Memory Sync unlock did not finish: %s", exc)


def _note_memory_reactivation_outcome(task: "asyncio.Future[None]") -> None:
    """Retrieve a start-up unlock's failure so it is logged once, never left unretrieved."""
    if task.cancelled():
        return
    exc = task.exception()
    if exc is not None:
        logger.info("Memory Sync start-up unlock did not finish (%s)", type(exc).__name__)


class _PassphraseCustodyNeeded(Exception):
    """Raised by the start-up passphrase provider: this account keeps its key under a passphrase.

    Start-up must never open a passphrase dialog, so the shared bootstrap gets
    a provider that raises this instead. The caller then follows the
    remembered-passphrase path.
    """


async def _no_passphrase_at_startup(mode: str) -> str:
    raise _PassphraseCustodyNeeded(mode)


def _memory_sync_disabled(app: Any) -> bool:
    """Whether the user switched Memory Sync off on this device ("Disable sync")."""
    try:
        return app.config_manager.get().memory.sync_disabled is True
    except AttributeError:
        return False


def _memory_unlock_trigger(app: Any) -> Optional[str]:
    """Why a Memory Sync unlock may start now, or ``None``. Local state only, no network.

    ``"enrolled"``: a passphrase key file is on this device. ``"marker"``: the
    local marker says the key is kept in the vault. ``"vault"``: the vault is
    unlocked (the key may or may not be in it; the caller checks).
    """
    sync = getattr(app, "memory_sync_service", None)
    auth = getattr(app, "auth_service", None)
    if sync is None or auth is None:
        return None
    if not auth.is_authenticated or not auth.has_feature("memory_sync"):
        return None
    if _memory_sync_disabled(app):
        return None
    if sync.is_enrolled_locally():
        return "enrolled"
    custody = getattr(app, "memory_key_custody", None)
    if custody is not None and custody.marker_says_vault(getattr(auth, "user_id", None)):
        return "marker"
    vault = getattr(app, "vault_command_service", None)
    if vault is not None and vault.is_unlocked:
        return "vault"
    return None


# Framework actions no Servonaut binding or link uses. They act on any widget,
# class or screen by name, so they are refused rather than left reachable from
# an action string or link. ``screenshot`` is refused too: the palette saves
# one by calling the app directly, and no binding or link uses the action.
_GENERIC_FRAMEWORK_ACTIONS = frozenset({
    "simulate_key", "toggle", "add_class", "remove_class", "toggle_class",
    "suspend_process", "notify", "push_screen", "switch_screen", "switch_mode",
    "screenshot",
})


def _is_generic_framework_action(action: str, parameters: tuple) -> bool:
    """True for an action the app refuses to run (see the set above)."""
    return str(action).strip() in _GENERIC_FRAMEWORK_ACTIONS


# The relay's "session expired" notice is skipped this long after the
# sign-in-ended notice, which already says how to sign in again.
_SIGN_IN_NOTICE_DEDUP_SECONDS = 60


def _shown_recently(shown_at: Optional[float]) -> bool:
    """Whether a notice shown at monotonic time *shown_at* was shown just now."""
    return shown_at is not None and time.monotonic() - shown_at < _SIGN_IN_NOTICE_DEDUP_SECONDS


def _stop_vault_reset_wait(app: object) -> None:
    """End the wait for an identity reset's e-mail: the sign-in or its service is going."""
    from servonaut.screens import _vault_reset_wait

    _vault_reset_wait.stop(app)


class ServonautApp(NoticeStartApp):
    """Servonaut TUI application."""

    CSS_PATH = CSS_FILES
    TITLE = "Servonaut"  # not-ui: product name
    COMMANDS = {PlainSystemCommandsProvider}
    BINDINGS = [
        # Tooltips double as the key descriptions on the help screen.
        Binding("q", "quit_from_content", tr("Quit"), show=True, tooltip=tr("Quit Servonaut")),
        Binding("question_mark", "show_help", tr("Help"), show=True,
                tooltip=tr("This help screen")),
        Binding("f2", "toggle_chat", tr("Chat"), show=True, tooltip=tr("Show or hide the chat panel")),
        # Textual's own entry for its palette, with our words; the footer shows it on the right.
        Binding(App.COMMAND_PALETTE_BINDING, "command_palette", tr("palette"), show=False,
                priority=True, tooltip=tr("Open the command palette")),
        # Fallback for terminals/multiplexers that swallow F-keys.
        Binding("ctrl+g", "toggle_chat", tr("Chat"), show=False),
        Binding("f3", "end_chat", tr("End chat"), show=False,
                tooltip=tr("End chat and stop its reply, including while collapsed")),
        Binding("shift+f6", "focus_navigation", tr("Navigation"), show=False,
                tooltip=tr("Focus navigation; press again or {key} to return to content", key="Esc")),
        Binding("ctrl+shift+d", "toggle_demo", tr("Demo mode"), show=False,
                tooltip=tr("Demo mode: stand-ins for every identifier on screen")),
        # Fallback: many terminals (xterm.js/ttyd, some multiplexers) cannot
        # deliver ctrl+shift chords, and browsers reserve Ctrl+Shift+D.
        Binding("ctrl+e", "toggle_demo", tr("Demo mode"), show=False),
    ]

    # Service instances - created in on_mount
    config_manager = None
    aws_service = None
    cache_service = None
    ssh_service = None
    connection_service = None
    scan_service = None
    keyword_store = None
    terminal_service = None
    scp_service = None
    server_connections = None  # one shared SSH master per open server (Files)
    transfer_manager = None  # background Files transfers
    command_history = None
    custom_server_service = None
    log_viewer_service = None
    cloudtrail_service = None
    cloudwatch_service = None
    ip_ban_service = None
    memory_service = None
    live_stats_service = None
    ai_analysis_service = None
    chat_service = None
    voice_input_service = None  # local speech-to-text, optional deps
    voice_setup_service = None  # readiness probing + guided install for voice input
    voice_output_service = None  # local text-to-speech for spoken replies, optional deps
    voice_conversation_service = None  # hands-free conversation loop controller
    update_service = None
    apt_upgrade_state: reactive[AptUpgradeState | None] = reactive(None)
    bug_report_service = None
    redaction_service = None
    ovh_service = None
    hetzner_service = None
    # Every provider account (AccountRegistry); built in _init_services.
    accounts = None
    ovh_billing_service = None
    ovh_vps_service = None
    ovh_dedicated_service = None
    ovh_cloud_service = None
    ovh_ip_service = None
    ovh_snapshot_service = None
    ovh_storage_service = None
    ovh_dns_service = None
    ovh_audit = None
    auth_service = None
    api_client = None
    ai_conversations_client = None  # Wave 1 CRUD client, wired in init_paid_services
    entitlement_guard = None
    config_sync_service = None
    team_service = None
    # Fetches the teams' signed agent rules (TeamPolicyRefresher); built in
    # _init_services.
    team_policy = None
    vault_command_service = None
    # Shared by every in-app SSH path (see _wire_vault_ssh); None until the vault is set up.
    vault_lease_cache = None
    # Reactive so every mounted Sidebar follows Vault discovery, which
    # finishes after the first screen is already on display.
    vault_available = reactive(False)
    vault_update_required = reactive(False)
    # Vault ids already announced as waiting for an identity approval this session.
    _announced_blocked_vaults: set[str]
    remote_audit_service = None
    findings_service = None  # proactive-monitoring thin client (paid, gated)
    azure_service = None
    servonaut_tools = None  # shared MCP-layer implementation (chat + MCP server)
    bw_ssh_config_service = None
    bw_session_service = None
    bw_ssh_keys = None
    aws_object_storage_service = None
    hetzner_object_storage_service = None
    ovh_object_storage_service = None
    aws_audit = None

    # Memory cloud-sync layer (Stream 2 + 3 services)
    memory_rate_limiter = None
    memory_sync_service = None
    memory_key_custody = None
    memory_retrieval_service = None
    memory_settings_service = None
    fleet_service = None
    fleet_scan_service = None
    drift_service = None
    anomaly_service = None
    ai_summary_service = None
    export_service = None
    team_memory_service = None
    shared_memory_reader = None
    memory_crypto = None
    _memory_key_material = None
    _memory_bootstrap_task = None
    _memory_reactivation_task = None

    # Shared state. The mutable containers are created per app in __init__:
    # a class-level default would be one list/set shared by every instance.
    instances: List[dict]  # all fetched instances
    demo_mode: bool = False
    _instances_pristine: Optional[List[dict]] = None  # deepcopy before redaction
    # Bumped whenever the fleet is replaced; keys the demo-mode toast replacer.
    _fleet_generation: int = 0
    _demo_known_cache: Optional[tuple] = None

    # T11: instance IDs that have already triggered the first-connect memory
    # prompt in this session.  Reset every time the app restarts.
    memory_first_connect_seen: set

    # Instance IDs for which an annotation pull has already been kicked off
    # this session.  Kept separate from memory_first_connect_seen so that
    # banner-dismissal gating is untouched.
    memory_annotations_pulled_seen: set

    # Latest version found by the background update check (None = not checked yet)
    _latest_version: Optional[str] = None

    # An installer download or package-manager operation is running.
    _update_in_progress = reactive(False)
    _requested_upgrade_task: asyncio.Task[tuple[bool, str]] | None = None

    # Timestamp of the last successful auto-scan cycle (epoch seconds).
    # Zero means no cycle has ever completed.  Seeded from the persisted
    # scan-state file at loop start (``services/memory/scan_state``) so the
    # schedule and the Fleet Memory countdown survive restarts.
    _fleet_auto_scan_last_run: float = 0.0

    # True while the app-owned manual fleet scan worker is running.
    # Set before run_worker returns, cleared in the finally block of
    # _do_fleet_manual_scan.  Guards against double-spawning.
    _fleet_manual_scan_in_progress: bool = False

    # Relay connection status, reactive so widgets can bind and re-render on change.
    # Carries the RelayState enum value (starts as None until the manager inits).
    relay_state = reactive(None)
    relay_manager: Optional["RelayManager"] = None

    def __init__(
        self,
        initial_screen=None,
        config_path=None,
        *,
        runtime_layout: RuntimeLayout | None = None,
        client_kind: str = "tui",
        **kwargs,
    ) -> None:
        """Initialize the application.

        Args:
            initial_screen: Optional extra Screen instance to push on top of the
                instance list after startup (e.g., OVHSetupScreen).
            config_path: Alternative config file (``--config``); every other
                runtime file keeps its usual location under ``~/.servonaut``.
            runtime_layout: Immutable runtime layout shared by all app services.
            client_kind: How this app is shown, ``"tui"`` in a terminal or
                ``"desktop"`` in the desktop window; sign-in names it.
            **kwargs: Passed through to Textual App.__init__.
        """
        install_terminal_output_filter()
        install_markup_backstop()
        install_label_width_guard()
        super().__init__(**kwargs)
        self._announced_blocked_vaults = set()
        install_shared_parse_cache(self.stylesheet)
        widen_parse_cache(self.stylesheet)
        from servonaut import get_version
        self.sub_title = f"v{get_version()}"
        for theme in SERVONAUT_THEMES:
            self.register_theme(theme)
        self._textual_ansi_themes = (self.ansi_theme_dark, self.ansi_theme_light)
        self.user_themes: Dict[str, UserTheme] = {}
        self.user_theme_errors: Tuple[ThemeError, ...] = ()
        self._register_user_themes()
        self.instances = []
        self._team_list_cache = None
        self.workspace_state = WorkspaceState()
        # States that last, drawn above the server list (see utils/lasting_notes).
        self.lasting_notes = LastingNotes()
        # Pairs of servers listed twice whose review was closed without a choice.
        self.listed_twice_waved: set = set()
        # The connectors the list currently says are stopped.
        self.stopped_note_sources: set = set()
        self.memory_first_connect_seen = set()
        self.memory_annotations_pulled_seen = set()
        self._initial_screen = initial_screen
        self._config_path = config_path
        self.runtime_layout = runtime_layout or detect_runtime()
        self._apt_monitor = AptRuntimeMonitor.for_runtime(self.runtime_layout)
        self._apt_checking = False
        self._apt_restart_pending = False
        self._apt_notices: set[AptBuildIdentity] = set()
        self._apt_notices_pending: set[AptBuildIdentity] = set()
        self.client_kind = client_kind
        from servonaut.services.client_identity import configure_client_identity
        configure_client_identity(
            kind="desktop" if client_kind == "desktop" else "cli",
            runtime=self.runtime_layout,
        )
        self._changed_selection_editors: weakref.WeakSet[Any] = weakref.WeakSet()

    def notify(
        self,
        message: str,
        *,
        title: str = "",
        severity: str = "information",
        timeout: Optional[float] = None,
        markup: bool = True,
    ) -> None:
        """Override to scrub PII from notification messages in demo mode.

        This is a single defensive choke point that closes all 50+ call sites
        (exception messages, SSH errors, tool results, auth failures, etc.)
        without having to guard each one individually.

        Scrubbing order: message first, then title (if non-empty). Both are
        scrubbed before being passed to the Textual App.notify() base method.
        """
        if self.demo_mode and self.redaction_service is not None:
            message = self.redact_display_text(message)
            if title:
                title = self.redact_display_text(title)
        # Textual's App.notify signature uses Optional[float] for timeout;
        # pass only when non-None to avoid overriding the default.
        if timeout is not None:
            super().notify(message, title=title, severity=severity, timeout=timeout, markup=markup)
        else:
            super().notify(message, title=title, severity=severity, markup=markup)

    def redact_display_text(self, text: str) -> str:
        """*text* as demo mode may show it; unchanged outside demo mode.

        Every known real name, host and id of the fleet becomes its stand-in,
        then the stream rules run (addresses, URLs, accounts, secrets). Used
        for notifications and status lines, which often quote provider errors.
        """
        if not text or not self.demo_mode or self.redaction_service is None:
            return text
        known = self._demo_known_identifiers()
        text = numbers_masked(known.replace_known(text), tr("(hidden)"))
        swap_ids = getattr(self.redaction_service, "redact_known_ids", None)
        if swap_ids is not None:  # the vault's identifiers, not every hex string
            text = swap_ids(text)
        return self.redaction_service.scrub_stream(text)

    def _demo_known_identifiers(self):
        """Replacer for the fleet's real names, hosts and ids (demo mode).

        Provider errors quote what was sent — the real service name, host or
        id — and a bare host name has no shape rule in ``scrub_stream``, so
        every known real identifier is swapped for its stand-in first.
        Rebuilt only when the fleet changes (``replace_instances`` bumps
        ``_fleet_generation``) or a new id gets a stand-in.
        """
        from servonaut.services.report_scrubber import InventoryScrubber

        redaction = self.redaction_service
        key = (id(redaction), self._fleet_generation, redaction.stand_in_count())
        cached = self._demo_known_cache
        if cached is None or cached[0] != key:
            known = InventoryScrubber.for_fleet(
                redaction, self._instances_pristine or [],
                [*redaction.real_ids_seen(), *_configured_identities(self)],
                accounts=_configured_account_labels(self),
                connector_values=_connector_values(self),
            )
            # Building may hand out stand-ins itself; key on the count after.
            key = (id(redaction), self._fleet_generation, redaction.stand_in_count())
            cached = (key, known)
            self._demo_known_cache = cached
        return cached[1]

    def pop_screen(self):
        """Pop screen, but navigate to instances if at the root."""
        if len(self.screen_stack) <= 2:
            from servonaut.screens.instance_list import InstanceListScreen
            if not isinstance(self.screen, InstanceListScreen):
                return self.switch_screen(InstanceListScreen())
            return
        return super().pop_screen()

    def on_mount(self) -> None:
        """Initialize services and push main menu."""
        from servonaut.screens.instance_list import InstanceListScreen

        self._init_services()
        self._start_ui_stall_watchdog()
        # Background ssh runs in its own session, so closing the terminal no
        # longer hangs it up; end it (a log tail, say) before the app goes.
        try:
            from servonaut.utils.ssh_utils import install_hangup_cleanup
            install_hangup_cleanup()
        except (ValueError, OSError) as e:  # not the main thread / unsupported
            logger.debug("Hangup cleanup not installed: %s", e)
        self._warn_refused_endpoint_overrides()
        # Startup sweep for crash-left decrypted Bitwarden key files under
        # ~/.servonaut/tmp/ (>24 h old). Normal exits are covered by the
        # atexit sweeper / per-call cleanup; a crash or SIGKILL skips both,
        # so this is the advertised abnormal-exit backstop. Best-effort.
        try:
            from servonaut.utils.ephemeral_key import cleanup_stale_bw_keys
            cleanup_stale_bw_keys()
        except Exception as e:  # noqa: BLE001 — sweep must never break startup
            logger.warning("Stale BW key sweep failed: %s", e)
        # Eagerly load every account's cached instances so all screens have
        # data (stale-while-revalidate: the instance list refreshes them).
        fleet = self._cached_fleet()
        if self.demo_mode:
            from servonaut.services.redaction_service import RedactionService
            self.redaction_service = RedactionService()
            learned_names(self)
            self._register_demo_account_labels()
        # Keeps the real records aside and redacts what is listed in demo mode.
        self.replace_instances(None, fleet)
        self.push_screen(InstanceListScreen())
        if sys.platform == "darwin" and self.client_kind == "desktop":
            self.call_after_refresh(self._acknowledge_macos_startup)
        if self._apt_monitor is not None:
            self.set_interval(apt_runtime_poll_seconds(), self._queue_apt_upgrade_check)
            self._queue_apt_upgrade_check()
        self._note_aws_switched_off()
        # Push optional initial screen (e.g., OVH setup wizard launched via --setup-ovh)
        if self._initial_screen is not None:
            self.push_screen(self._initial_screen)
        # Check for updates in background. Own group is REQUIRED: other
        # on_mount workers (relay_autostart) run exclusive=True in the
        # default group and would otherwise cancel this in-flight network
        # call before it resolves, so the update button never appears. The
        # check parses remote release data; a failure there must never take
        # the TUI down with it.
        self.run_worker(
            self._check_for_update(),
            name="version_check",
            group="version_check",
            exclusive=True,
            exit_on_error=False,
        )
        # Agent MCP configs and the terminal shortcut can still name an
        # executable a change of install method removed (pipx -> desktop
        # package, or back); the macOS app also links ~/.local/bin/servonaut
        # here. Own group for the same reason as version_check.
        if self.config_manager.get().repair_stale_install_paths:
            self.run_worker(
                self._repair_stale_install_paths(),
                name="install_path_repair",
                group="install_path_repair",
                exclusive=True,
                exit_on_error=False,
            )
        # Refresh the plan and hosted-AI balance once per launch: the token's
        # cached entitlements date from sign-in, so the chat footer would
        # otherwise show stale money (or old token counters) until a chat turn.
        if self.auth_service is not None and self.auth_service.is_authenticated:
            self.run_worker(
                self._refresh_entitlements_on_start(),
                name="entitlements_refresh",
                group="entitlements_refresh",
                exclusive=True,
                exit_on_error=False,
            )
        # Decorate instances with SSH verify sidecar data (no-op if not logged in)
        self.run_worker(
            self._refresh_ssh_verify_status(),
            name="ssh_verify_sidecar",
            group="memory_io",
            exclusive=False,
        )
        # Auto-start the in-process relay listener if the user is already
        # authenticated and their plan allows it. For users who log in later
        # via LoginScreen, that screen triggers the same hook.
        self._init_relay_manager()
        if (self.auth_service is not None
                and self.auth_service.is_authenticated
                and self.relay_manager is not None):
            self.run_worker(
                self._start_relay_with_toast(),
                name="relay_autostart",
                exclusive=True,
            )
        # Reactivate Memory Sync if the user enrolled on a previous session.
        # Gated entirely on local state (no eager network calls) so it is
        # safe and fast for users who have never set up Memory Sync.
        if _memory_unlock_trigger(self) is not None:
            self.run_worker(
                self._reactivate_memory_sync(),
                name="memory_sync_autostart",
                group="memory_reactivate",
                exclusive=True,
                exit_on_error=False,
            )
        # Start background fleet auto-scan loop (sleeps first, so safe to
        # call here even before the instance list is fully populated).
        self._start_fleet_auto_scan_loop()
        self.call_after_refresh(self._start_connector_upkeep)

    def _start_connector_upkeep(self) -> None:
        """Clean up after and look after installed connectors, off the UI thread.

        Runs after the first screen is there. Without an installed connector it
        looks at two paths and starts nothing.
        """
        from servonaut.connectors import upkeep

        if upkeep.has_leftovers():
            self.run_worker(
                functools.partial(upkeep.sweep, self.config_manager),
                name="connector_sweep", group="connector_sweep", thread=True,
                exit_on_error=False,
            )
        self._look_after_connectors()
        self.set_interval(
            upkeep.interval_seconds(self.config_manager.get()),
            self._look_after_connectors,
        )

    def _look_after_connectors(self) -> None:
        from servonaut.connectors import upkeep

        upkeep.start(self.config_manager.get())

    def _warn_refused_endpoint_overrides(self) -> None:
        """Show an error for each refused ``SERVONAUT_API_URL`` / ``SERVONAUT_MCP_URL``.

        Runs after the config manager has loaded the secrets env file. Every
        request that needs a refused variable fails before anything is sent,
        so this notice gives the one reason up front rather than leaving each
        account feature to fail on its own. It names the variable, never the
        URL.
        """
        from servonaut.utils.endpoints import ACCOUNT_ENDPOINT_ENVS, endpoint_override_errors

        for message in endpoint_override_errors(ACCOUNT_ENDPOINT_ENVS):
            self.notify(
                f"{message} {tr('Requests that need it are refused until it is fixed.')}",
                severity="error",
                timeout=20,
                markup=False,
            )

    def _bind_provider_aliases(self) -> None:
        """Point the per-provider service attributes at the default accounts.

        ``aws_service``, ``ovh_*`` and ``hetzner_service`` predate extra
        accounts; they keep meaning "the provider's default account" so code
        that has no account context keeps working. Anything that acts on a
        specific account resolves it through ``self.accounts``.
        """
        accounts = self.accounts
        self.aws_service = accounts.default_service("aws") or self.aws_service
        # Control-plane client factory (STS role / region pinning), CloudTrail
        # and CloudWatch of the default AWS account.
        default_aws = accounts.aws_services()
        self.aws_client_factory = default_aws.client_factory
        self.cloudtrail_service = default_aws.cloudtrail
        self.cloudwatch_service = default_aws.cloudwatch
        self.hetzner_service = accounts.default_service("hetzner")
        self.ovh_service = accounts.default_service("ovh")
        # Object storage of the provider blocks (the primary accounts). The
        # default AWS account signs with its own credentials (its profile
        # when aws.profile is set); Hetzner and OVH need their S3 keys.
        self.aws_object_storage_service = accounts.object_storage("aws")
        self.hetzner_object_storage_service = accounts.object_storage("hetzner")
        self.ovh_object_storage_service = accounts.object_storage("ovh")
        from servonaut.services.ovh_audit import OVHAuditLogger

        # Changes in any OVH account are audited, including while the primary
        # account cannot connect and only an extra one is in use.
        self.ovh_audit = (
            OVHAuditLogger(accounts.config.ovh.ovh_audit_path)
            if accounts.accounts("ovh") else None
        )
        if self.ovh_service is None:
            self.ovh_billing_service = None
            self.ovh_vps_service = self.ovh_dedicated_service = None
            self.ovh_cloud_service = self.ovh_ip_service = None
            self.ovh_snapshot_service = self.ovh_storage_service = None
            self.ovh_dns_service = None
            return
        bundle = accounts.ovh_services()
        self.ovh_billing_service = bundle.billing
        self.ovh_vps_service = bundle.vps
        self.ovh_dedicated_service = bundle.dedicated
        self.ovh_cloud_service = bundle.cloud
        self.ovh_ip_service = bundle.ip
        self.ovh_snapshot_service = bundle.snapshot
        self.ovh_storage_service = bundle.storage
        self.ovh_dns_service = bundle.dns

    def _cached_fleet(self) -> List[dict]:
        """Every account's cached rows plus the custom servers, in table order."""
        fleet: List[dict] = []
        aws = self.provider_inventory("aws")
        if aws is not None:
            fleet.extend(aws.get_cached_instances())
        fleet.extend(self.custom_server_service.list_as_instances())
        added = (descriptor.id for descriptor in registered())
        for provider in ("ovh", "hetzner", "hetzner-robot", *added):
            inventory = self.provider_inventory(provider)
            if inventory is not None:
                fleet.extend(inventory.get_cached_instances())
        return fleet

    def _note_aws_switched_off(self) -> None:
        """Say once that cached AWS servers are hidden because AWS is switched off.

        The switch in Settings → AWS used to change nothing, so someone who
        once turned it off would otherwise find their AWS servers gone.
        """
        import dataclasses

        from servonaut.config.accounts import aws_enabled

        config = self.config_manager.get()
        if aws_enabled(config) or config.aws.off_notice_shown or self.accounts is None:
            return
        hidden = self.accounts.cached_aws_servers()
        if not hidden:
            return
        self.notify(
            trn(
                "AWS is switched off in Settings, so {count} AWS server is hidden. "
                "Switch it on in Settings → AWS to list them again.",
                "AWS is switched off in Settings, so {count} AWS servers are hidden. "
                "Switch it on in Settings → AWS to list them again.",
                count=hidden,
            ),
            severity="warning",
            timeout=20,
        )
        self.config_manager.update(aws=dataclasses.replace(config.aws, off_notice_shown=True))

    def provider_available(self, provider: str) -> bool:
        """True when *provider* has at least one account that can be used.

        Not the same as the default service being set: with the primary
        account unavailable, the provider's other accounts still work (and
        every screen then asks which account to use).
        """
        if self.accounts is not None:
            return bool(self.accounts.accounts(provider))
        return getattr(self, f"{provider}_service", None) is not None

    def provider_inventory(self, provider: str):
        """Every account of *provider* as one inventory, or None when unused.

        The inventory has the refresh surface of a single-account service
        (``fetch_instances_cached``, ``get_cached_instances``,
        ``is_cache_fresh``, ``last_fetch_error``, ``last_fetch_partial``) and
        returns rows tagged with their account. Hosts that never build the
        registry (renderer probes, test hosts) have no inventories.
        """
        if self.accounts is None:
            return None
        return self.accounts.fleet(provider)

    def _register_demo_account_labels(self) -> None:
        """Tell demo mode which account labels are real (see RedactionService)."""
        redaction = getattr(self, "redaction_service", None)
        register = getattr(redaction, "register_account_labels", None)
        if callable(register):
            register(_configured_account_labels(self))

    def rebuild_accounts(self) -> None:
        """Rebuild every provider account from the saved config.

        Called after provider settings or a setup wizard change credentials
        or accounts, so every surface (screens, chat tools, relay) moves to
        the new accounts together instead of some keeping stale services.
        """
        # Providers whose rows are re-listed here, from the new accounts' caches.
        # Also the ones removed since: their rows have to go.
        relisted = tuple(dict.fromkeys((
            "hetzner-robot", *self._connector_families,
            *(descriptor.id for descriptor in registered()),
        )))
        had = {family for family in relisted if self.accounts.fleet(family) is not None}
        incomplete = self._incomplete_families()
        self.accounts.rebuild(self.config_manager.get())
        self._note_connectors()
        for family in relisted:
            fleet = self.accounts.fleet(family)
            if family in had or fleet is not None:
                self.replace_instances(family, fleet.get_cached_instances() if fleet else [])
        self._bind_provider_aliases()
        self._register_demo_account_labels()
        tools = getattr(self, "servonaut_tools", None)
        if tools is not None and hasattr(tools, "bind_accounts"):
            tools.bind_accounts(self.accounts)
        self._list_again(incomplete)

    #: The connectors the accounts were built with.
    _connector_families: Tuple[str, ...] = ()
    _connector_generation = 0
    _connector_accounts: Optional[Tuple[Any, ...]] = None

    def _account_settings(self) -> Tuple[Any, ...]:
        """What of the ``connectors`` section the accounts are built from."""
        section = self.config_manager.get().connectors
        return section.enabled, tuple(dataclasses.asdict(item) for item in section.providers)

    def _note_connectors(self) -> None:
        from servonaut.connectors import registration

        self._connector_families = tuple(descriptor.id for descriptor in registered())
        self._connector_generation = registration.generation()
        self._connector_accounts = self._account_settings()

    async def follow_connectors(self) -> Optional[Set[str]]:
        """Move to the connectors and accounts that are saved now.

        Another program may have changed what is installed or blocked, or the
        accounts. None when nothing did, else the connectors that are gone.
        """
        from servonaut.connectors import registration

        if getattr(self, "accounts", None) is None or not registration.may_have_connectors():
            return None
        manager = self.config_manager

        def read() -> bool:
            # The section first: the sync goes by it.
            if not manager.refresh_connectors():
                return False
            registration.sync(manager.get())
            return True

        try:
            if not await asyncio.to_thread(read):
                return None  # today's accounts stay; the next refresh tries again
        except Exception as exc:  # noqa: BLE001 - the list is shown all the same
            logger.warning("The connectors could not be followed: %s", type(exc).__name__)
            return None
        if (
            registration.generation() == self._connector_generation
            and self._account_settings() == self._connector_accounts
        ):
            return None
        from servonaut.screens.settings.accounts import rebuild_accounts

        had = set(self._connector_families)
        if not rebuild_accounts(self):
            return None
        return had - set(self._connector_families)

    def _incomplete_families(self) -> List[str]:
        """The registered providers whose last listing left servers out.

        Such a listing is shown but never cached, so its rows would be gone
        after the accounts are rebuilt from the caches.
        """
        return [
            descriptor.id for descriptor in registered()
            if getattr(self.accounts.fleet(descriptor.id), "last_fetch_partial", False) is True
        ]

    def _list_again(self, families: List[str]) -> None:
        """List the servers of *families* again, in the background."""
        from servonaut.screens.settings.accounts import refresh_provider_fleet

        for family in families:
            if self.accounts.fleet(family) is not None:
                refresh_provider_fleet(self, family)

    def _init_services(self) -> None:
        """Create all service instances."""
        from servonaut.config.manager import ConfigManager
        from servonaut.services.cache_service import CacheService
        from servonaut.services.ssh_service import SSHService
        from servonaut.services.connection_service import ConnectionService
        from servonaut.services.scan_service import ScanService
        from servonaut.services.keyword_store import KeywordStore
        from servonaut.services.terminal_service import TerminalService
        from servonaut.services.scp_service import SCPService
        from servonaut.services.command_history import CommandHistoryService
        from servonaut.services.custom_server_service import CustomServerService
        from servonaut.services.log_viewer_service import LogViewerService
        from servonaut.services.ip_ban_service import IPBanService
        from servonaut.services.ai_analysis_service import AIAnalysisService
        from servonaut.services.chat_service import ChatService
        from servonaut.services.chat_tools import ChatToolExecutor

        from servonaut.services.update_service import UpdateService
        self.update_service = UpdateService(self.runtime_layout)
        self.config_manager = ConfigManager(config_path=self._config_path)
        config = self.config_manager.get()
        if self.config_manager.load_error:
            self.notify(self.config_manager.load_error, severity="error", timeout=15)
        if self.config_manager.team_options_recorded:
            self._notify_saved_team_options(self.config_manager.team_options_recorded)
        self._apply_configured_theme(config.theme)
        self.cache_service = CacheService(ttl_seconds=config.cache_ttl_seconds)
        # Every provider account and its services. The ``*_service``
        # attributes below stay the default (primary) account of each
        # provider; per-account work goes through ``self.accounts``.
        from servonaut.services.accounts import AccountRegistry
        self.accounts = AccountRegistry(
            config, aws_cache_service=self.cache_service, config_manager=self.config_manager,
        )
        # OVH and Hetzner Cloud are optional: the registry builds an account
        # only when it can connect (OVH: credentials configured; Hetzner: a
        # token resolves), so a provider without one stays None and the rest
        # of the app stays blind to it.
        self._bind_provider_aliases()
        self._note_connectors()
        # AWS audit logger — always constructed.
        from servonaut.services.aws_audit import AWSAuditLogger
        self.aws_audit = AWSAuditLogger(config.aws.audit_path)
        self.ssh_service = SSHService(self.config_manager)
        self.connection_service = ConnectionService(self.config_manager)
        self.scan_service = ScanService(self.config_manager)
        self.keyword_store = KeywordStore(config.keyword_store_path)
        self.terminal_service = TerminalService(
            preferred=config.terminal_emulator,
            data_root=self.runtime_layout.data_root,
        )
        self.scp_service = SCPService(
            ssh_config=config.ssh,
            transfer_timeout_seconds=config.mcp.transfer_timeout_seconds,
        )
        from servonaut.services.server_connections import ServerConnectionPool
        from servonaut.services.transfer_queue import TransferManager
        self.server_connections = ServerConnectionPool(self)
        self.transfer_manager = TransferManager(self)
        self.command_history = CommandHistoryService(config.command_history_path)
        self.custom_server_service = CustomServerService(self.config_manager)
        self.log_viewer_service = LogViewerService(self.config_manager)
        self.ip_ban_service = IPBanService(self.config_manager, accounts=self.accounts)
        from servonaut.services.memory import MemoryService
        from servonaut.services.memory.store import MemoryStore
        from servonaut.services.memory.redaction import default_redactor, noop_redactor
        from servonaut.services.memory.modules import build_default_probers
        _memory_redactor = (
            default_redactor if config.memory.redaction_enabled else noop_redactor
        )
        self.memory_service = MemoryService(
            store=MemoryStore(redactor=_memory_redactor),
            config=config.memory,
            probers=build_default_probers(
                log_viewer_service=self.log_viewer_service,
                ssh_service=self.ssh_service,
                connection_service=self.connection_service,
            ),
            ssh_service=self.ssh_service,
            connection_service=self.connection_service,
        )
        # Memory and log-viewer services are mutually dependent: LogsProber
        # uses LogViewerService, and LogViewerService consults memory.logs
        # for cached readable paths. Wire the back-reference here.
        self.log_viewer_service.set_memory_service(self.memory_service)
        # Demo mode: probes, storage keys and the sync queue must see the
        # real record even though the screens hand over redacted rows.
        self.memory_service.set_instance_resolver(
            self.connection_instance, self.real_instance_id,
        )
        # Scanning the fleet only needs local memory and SSH, so it is not
        # part of the cloud services that wait for a sign-in.
        from servonaut.services.memory.fleet_scan_service import FleetScanService
        self.fleet_scan_service = FleetScanService(
            self.memory_service, max_parallel=4,
        )
        from servonaut.services.live_stats_service import LiveStatsService
        self.live_stats_service = LiveStatsService(
            lambda instance: self.memory_service.make_ssh_runner(
                instance,
                timeout=self.config_manager.get().ssh.live_stats_timeout_seconds,
            ),
            config.ssh,
        )
        self.ai_analysis_service = AIAnalysisService(self.config_manager)
        self._init_voice_services(config.voice)
        # Initialize Azure if configured
        try:
            azure_config = config.azure if hasattr(config, 'azure') else None
            if azure_config and azure_config.enabled:
                from servonaut.services.azure_service import AzureService
                self.azure_service = AzureService(self.cache_service, azure_config)
        except Exception as e:
            logger.debug("Azure service init skipped: %s", e)

        # The teams' agent rules: the ones saved on this device apply at once;
        # fetched with the teams' shared servers (instance list), then again
        # each time they are due.
        from servonaut.services.team_policy import team_policy_store
        from servonaut.services.team_policy_refresh import TeamPolicyRefresher
        self.team_policy = TeamPolicyRefresher(team_policy_store(), self._signed_in_team_service)
        self.team_policy.load()

        # Build a single ServonautTools instance that both the local MCP
        # server (if running) and the built-in chat adapter dispatch through.
        # This guarantees the chat sees OVH + custom servers the same way
        # MCP does — and prevents future tool-behaviour drift between the
        # two surfaces.
        from servonaut.mcp.audit import AuditTrail
        from servonaut.mcp.guards import CommandGuard
        from servonaut.mcp.tools import ServonautTools
        self.servonaut_tools = ServonautTools(
            config_manager=self.config_manager,
            aws_service=self.aws_service,
            custom_server_service=self.custom_server_service,
            cache_service=self.cache_service,
            ssh_service=self.ssh_service,
            connection_service=self.connection_service,
            scp_service=self.scp_service,
            guard=CommandGuard(config.mcp, self.config_manager),
            audit=AuditTrail(config.mcp.audit_path, default_origin="ui"),
            ovh_service=self.ovh_service,
            hetzner_service=self.hetzner_service,
            cloudtrail_service=self.cloudtrail_service,
            cloudwatch_service=self.cloudwatch_service,
            ip_ban_service=self.ip_ban_service,
            aws_client_factory=self.aws_client_factory,
            auth_service=self.auth_service,
            memory_service=self.memory_service,
            aws_object_storage_service=self.aws_object_storage_service,
            hetzner_object_storage_service=self.hetzner_object_storage_service,
            ovh_object_storage_service=self.ovh_object_storage_service,
            account_registry=self.accounts,
            team_policy=self.team_policy,
        )
        # Bind every default-account service (OVH IPs, DNS, billing,
        # snapshots, …) the constructor is not handed, so the chat tools
        # match the MCP server's.
        self.servonaut_tools.bind_accounts(self.accounts)
        # Follows chat_tool_guard_level live (the level decides which tools
        # the model is offered at all), so a lowered level applies to the
        # next call, not after a restart. A tool that changes state still
        # asks first, with the Servonaut AI chat's dialogs (see chat_tools).
        tool_executor = ChatToolExecutor.from_config(
            self.servonaut_tools, self.config_manager,
        )
        self.chat_service = ChatService(
            self.config_manager, self.ai_analysis_service, tool_executor,
            memory_service=self.memory_service,
        )

        # Initialize paid-tier services (optional, require httpx)
        try:
            from servonaut.services.auth_service import AuthService
            self.auth_service = AuthService()
            self.auth_service.add_sign_in_ended_listener(self._on_sign_in_ended)
            self.auth_service.on_teams_updated = self._refresh_navigation_and_tab_gates
            if self.auth_service.is_authenticated:
                self.init_paid_services()
        except ImportError:
            logger.debug("httpx not installed; paid-tier services unavailable")
        except Exception as e:
            logger.debug("Paid-tier services init skipped: %s", e)

        # Bug-report service — works for anonymous users too. Backend channel
        # needs httpx; GitHub channel works regardless. Reuse the existing
        # api_client when init_paid_services already ran (signed-in user);
        # otherwise build a standalone unauthenticated APIClient.
        try:
            from servonaut.services.bug_report_service import BugReportService
            from servonaut.services.api_client import APIClient
            br_client = self.api_client if self.api_client is not None else APIClient(self.auth_service)
            self.bug_report_service = BugReportService(
                config_manager=self.config_manager,
                api_client=br_client,
                auth_service=self.auth_service,
                update_service=self.update_service,
            )
        except ImportError:
            logger.debug("httpx not installed; bug report service unavailable")
        except Exception as e:
            logger.debug("Bug report service init skipped: %s", e)

        # BwSshConfigService is constructed inside init_paid_services (called
        # above when already authenticated, and again by the login screen
        # after an in-session sign-in) so vault-backed SSH resolution becomes
        # available without a restart — same post-login re-wiring pattern as
        # set_secret_provider. The ssh_verify refresh worker is kicked off in
        # on_mount after the instance list is populated.

        # BwSessionService — purely local (shells out to the ``bw`` CLI, no API
        # client), so it is constructed unconditionally and is available even
        # before sign-in. The picker enforces the paid gate; unlock/list are
        # local-only. Holds the in-memory vault session for the app lifetime.
        try:
            from servonaut.services.bw_session_service import BwSessionService
            self.bw_session_service = BwSessionService()
        except Exception as e:
            logger.debug("BwSessionService init skipped: %s", e)

        try:
            from servonaut.services.bw_ssh_keys import BwSshKeyProvider, provider_timings
            self.bw_ssh_keys = BwSshKeyProvider(
                ref_service=lambda: getattr(self, "bw_ssh_config_service", None),
                team_service=lambda: getattr(self, "team_service", None),
                ssh_service=self.ssh_service,
                session_getter=self._bw_session_token,
                **provider_timings(self.config_manager.get().ssh),
            )
        except Exception as e:
            logger.debug("BwSshKeyProvider init skipped: %s", e)
        add_lock_listener = getattr(self.bw_session_service, "add_lock_listener", None)
        if callable(add_lock_listener):
            # Locking Bitwarden must not leave its decrypted key files behind.
            add_lock_listener(self._forget_bw_keys)
        self._wire_bw_keys()

        tools = getattr(self, "servonaut_tools", None)
        if tools is not None and callable(getattr(tools, "set_bw_session_getter", None)):
            tools.set_bw_session_getter(self._bw_session_token)

    def _forget_bw_keys(self) -> None:
        """Drop the Bitwarden key provider's ref lookups and key files (lock, sign-in/out)."""
        provider = self.bw_ssh_keys
        if provider is None:
            return
        try:
            provider.forget_refs()
            provider.forget_keys()
        except Exception as exc:  # noqa: BLE001 - cleanup must not break sign-in or sign-out
            logger.debug("Bitwarden key cleanup skipped (%s)", type(exc).__name__)

    def _bw_session_token(self) -> Optional[str]:
        """The in-memory Bitwarden session, or None. Never log it."""
        service = self.bw_session_service
        return service.session() if service is not None else None

    def _init_voice_services(self, voice_config: VoiceConfig) -> None:
        """Wire the voice services this distribution ships.

        Voice input is always constructed; the service itself reports whether
        the optional audio/STT libraries and a microphone are present, and its
        device probe is lazy so boot never waits on PortAudio. Only the
        packaged desktop app selects the desktop voice stack; every other
        distribution, the standalone CLI included, never imports it.
        """
        try:
            if self.runtime_layout.kind is DistributionKind.PACKAGED_DESKTOP:
                self._init_desktop_voice_services(voice_config)
            else:
                self._init_standard_voice_services(voice_config)
        except Exception as e:
            logger.warning("Voice services unavailable: %s", e)

    def _init_desktop_voice_services(self, voice_config: VoiceConfig) -> None:
        """Wire the isolated voice runtime bundled with the desktop app."""
        desktop_voice = importlib.import_module(_DESKTOP_VOICE_MODULE)
        # Raises when the build carries no valid voice runtime inputs; the
        # caller then leaves voice unavailable.
        runtime_mgr = desktop_voice.VoiceRuntimeManager.for_runtime(self.runtime_layout)
        model_cache = desktop_voice.VoiceModelCache(root_dir=runtime_mgr.models_root)
        # The worker gets the runtime's environment and nothing else: this
        # process holds cloud credentials and API tokens the speech engines
        # have no business seeing.
        conn = desktop_voice.VoiceConnection(
            worker_cmd=runtime_mgr.get_worker_cmd,
            env=runtime_mgr.worker_env,
            inherit_env=False,
        )
        self.voice_setup_service = desktop_voice.DesktopVoiceSetupService(
            voice_config,
            runtime_layout=self.runtime_layout,
            runtime_manager=runtime_mgr,
            model_cache=model_cache,
            connection=conn,
        )
        (
            self.voice_input_service,
            self.voice_output_service,
            self.voice_conversation_service,
        ) = desktop_voice.build_desktop_voice_services(voice_config, connection=conn)

    def _init_standard_voice_services(self, voice_config: VoiceConfig) -> None:
        """Wire the in-process voice services of the non-desktop distributions."""
        from servonaut.services.voice_engines import (
            build_voice_conversation_service,
            build_voice_input_service,
            build_voice_output_service,
        )
        from servonaut.services.voice_setup_service import build_voice_setup_service

        self.voice_input_service = build_voice_input_service(voice_config)
        self.voice_setup_service = build_voice_setup_service(
            voice_config,
            self.runtime_layout,
        )
        # Spoken replies share the laziness contract for the expensive parts:
        # the device probe and the model load both wait for first use, so
        # enabling the feature later needs no restart.
        self.voice_output_service = build_voice_output_service(voice_config)
        # The conversation loop re-resolves the capture/playback services
        # through these callables on every cycle, so a settings save that
        # rebuilds either service is picked up without rebuilding the loop.
        # Construction is cheap; nothing is probed or loaded until the loop is
        # started.
        self.voice_conversation_service = build_voice_conversation_service(
            voice_config,
            input_service=lambda: self.voice_input_service,
            output_service=lambda: self.voice_output_service,
        )

    @property
    def relay_lock_path(self) -> Path:
        """The relay lock file shared by this runtime's TUI and background listener."""
        return self.runtime_layout.data_root / "relay.lock"

    def _init_relay_manager(self) -> None:
        """Create the RelayManager the first time; subsequent calls are no-ops."""
        if self.relay_manager is not None:
            return
        try:
            from servonaut.services.relay_manager import RelayManager
        except ImportError:
            logger.debug("Relay manager unavailable (httpx-sse not installed).")
            return
        self.relay_manager = RelayManager(
            config_manager=self.config_manager,
            auth_service=self.auth_service,
            on_state_change=self._on_relay_state_change,
            lock_path=self.relay_lock_path,
            control_record_path=self.runtime_layout.data_root / "relay-control.json",
            app=self,
        )
        # Auto-populate relay URLs on first run so newly-logged-in users
        # don't trip the NOT_CONFIGURED state. Best-effort: log-only on
        # failure, RelayManager.check_applicability() will surface a
        # readable error to the UI if the URLs are still empty.
        try:
            self.relay_manager.ensure_configured()
        except Exception:
            logger.exception("ensure_configured failed; relay may be unconfigured.")
    def _on_relay_state_change(self, new_state) -> None:
        """Propagate RelayManager state to the reactive attribute + indicator widgets."""
        from servonaut.services.relay_manager import RelayState

        prior_state = self.relay_state
        self.relay_state = new_state
        # Push into any mounted RelayIndicator widgets so they re-render.
        try:
            from servonaut.widgets.relay_indicator import RelayIndicator
            for indicator in self.query(RelayIndicator):
                indicator.state = new_state
        except Exception:
            pass

        # First-time entry into SESSION_EXPIRED — surface a clear toast
        # telling the user how to recover. Without this the only signal
        # is the (small) sidebar indicator label change, which is easy
        # to miss in the middle of a chat.
        if (
            new_state is RelayState.SESSION_EXPIRED
            and prior_state is not RelayState.SESSION_EXPIRED
            and not _shown_recently(getattr(self, "_sign_in_ended_notice_at", None))
        ):
            try:
                self.notify(
                    tr(
                        "Servonaut session expired. Click the relay "
                        "indicator (sidebar) to sign in again."
                    ),
                    severity="warning",
                    timeout=12,
                    markup=False,
                )
            except Exception:
                logger.debug("Failed to surface session-expired toast", exc_info=True)
        elif (
            new_state is RelayState.UPDATE_REQUIRED
            and prior_state is not RelayState.UPDATE_REQUIRED
        ):
            try:
                from servonaut.services.client_identity import format_update_required_message

                manager = getattr(self, "relay_manager", None)
                message = (
                    getattr(manager, "update_required_message", None)
                    or format_update_required_message(runtime=self.runtime_layout)
                )
                self.notify(
                    message,
                    severity="warning",
                    timeout=12,
                    markup=False,
                )
            except Exception:
                logger.debug("Failed to surface update-required toast", exc_info=True)

    def _notify_saved_team_options(self, recorded: int) -> None:
        self.notify(
            trn(
                "{count} SSH option that runs a program was saved before this version and needs"
                " your approval: Settings > Connections.",
                "{count} SSH options that run programs were saved before this version and need"
                " your approval: Settings > Connections.",
                count=recorded,
            ),
            severity="warning", timeout=15, markup=False,
        )

    def _note_saved_team_options(self) -> None:
        """Record options saved before this version, now that an account exists."""
        try:
            recorded = self.config_manager.record_saved_team_options()
        except Exception:  # noqa: BLE001 - signing in must not fail over this
            logger.warning("Could not record saved SSH options after sign-in", exc_info=True)
            return
        if recorded:
            self._notify_saved_team_options(recorded)

    def on_user_login_success(self) -> None:
        """Called by LoginScreen after a successful device-flow completion.

        Starts account-bound background services without blocking the login
        UI. Relay startup and remembered Memory Sync reactivation are
        independent: a missing relay configuration must not prevent a
        previously enrolled device from silently unlocking.
        """
        self._note_saved_team_options()
        refresh_gates = getattr(self, "_refresh_navigation_and_tab_gates", None)
        if callable(refresh_gates):
            refresh_gates()
        if (
            getattr(self, "auth_service", None) is not None
            and self.auth_service.is_authenticated
            and not (
                self.auth_service.has_feature("personal_vault")
                or self.auth_service.has_feature("team_vault")
            )
            and callable(getattr(self, "_refresh_teams_after_login", None))
            and hasattr(self, "run_worker")
        ):
            self.run_worker(
                self._refresh_teams_after_login(),
                name="teams_login_refresh",
                group="teams_refresh",
                exclusive=True,
                exit_on_error=False,
            )
        self._init_relay_manager()
        if self.relay_manager is not None:
            self.run_worker(
                self._start_relay_with_toast(),
                name="relay_login_start",
                exclusive=True,
            )

        try:
            should_reactivate = _memory_unlock_trigger(self) is not None
        except Exception:
            should_reactivate = False
        if not should_reactivate:
            return

        self.run_worker(
            self._reactivate_memory_sync(),
            name="memory_sync_login_reactivate",
            group="memory_reactivate",
            exclusive=True,
            exit_on_error=False,
        )

    async def _refresh_teams_after_login(self) -> None:
        """Fetch team memberships after an in-session sign-in and refresh gates."""
        auth = getattr(self, "auth_service", None)
        if auth is None or not getattr(auth, "is_authenticated", False):
            return
        try:
            await auth.list_teams()
        except Exception as exc:  # noqa: BLE001 — post-login team gate refresh is best-effort
            logger.debug("Post-login team refresh failed: %s", type(exc).__name__)
            return
        refresh_gates = getattr(self, "_refresh_navigation_and_tab_gates", None)
        if callable(refresh_gates):
            refresh_gates()

    async def _start_relay_with_toast(self) -> None:
        """Background worker that starts the relay and surfaces the outcome."""
        from servonaut.services.relay_manager import RelayState
        result = await self.relay_manager.start()
        if result.state is RelayState.CONNECTING:
            self.notify(tr("Connecting to Servonaut relay…"),
                        severity="information", timeout=3)
        elif result.state is RelayState.EXTERNAL:
            self.notify(
                tr("MCP relay: using external listener (PID {pid}).", pid=result.external_owner.pid),
                severity="information", timeout=4,
                markup=False,
            )
        elif result.state is RelayState.NO_ENTITLEMENT:
            self.notify(
                tr("MCP relay disabled by your plan. Upgrade at {url}", url=PRICING_URL),
                severity="warning", timeout=6,
            )
        elif result.state is RelayState.NOT_CONFIGURED:
            self.notify(
                tr("MCP relay URLs not configured. See ~/.servonaut/config.json."),
                severity="warning", timeout=6,
            )
        elif result.state is RelayState.ERROR:
            # Long enough to read a refused-URL reason; also kept on the
            # relay status screen. The message is plain text, not markup.
            self.notify(
                tr("MCP relay failed to start: {error}", error=result.message),
                severity="error", timeout=20, markup=False,
            )

    def _refresh_navigation_and_tab_gates(self) -> None:
        """Refresh mounted sidebar auth/feature gates and FleetMemory tab gates."""
        for screen in list(getattr(self, "screen_stack", ())):
            for sidebar in screen.query("Sidebar"):
                refresh = getattr(sidebar, "refresh_auth_gates", None)
                if callable(refresh):
                    refresh()
            refresh_tabs = getattr(screen, "refresh_tab_gates", None)
            if callable(refresh_tabs):
                refresh_tabs()

    def _on_sign_in_ended(self) -> None:
        """Tell the user once that the service no longer accepts this sign-in."""
        from servonaut.screens._team_share import clear_cached_teams

        self._sign_in_ended_notice_at = time.monotonic()
        _stop_vault_reset_wait(self)
        self.vault_update_required = False
        self.vault_available = False
        if getattr(self, "vault_command_service", None) is not None:
            self.vault_command_service.has_existing_identity = False
        self._personal_vault_bound_ids = set()
        clear_cached_teams(self)
        refresh_gates = getattr(self, "_refresh_navigation_and_tab_gates", None)
        if callable(refresh_gates):
            refresh_gates()
        try:
            self.notify(
                tr("Your Servonaut sign-in has ended. Sign in again from Account / login."),
                severity="warning",
                timeout=15,
                markup=False,
            )
        except Exception:  # noqa: BLE001 - the app may be closing
            logger.debug("Could not show the sign-in-ended notice", exc_info=True)

    def on_user_logout(self) -> None:
        """Called by LoginScreen after logout — tear down all session state.

        Single source of truth for logout cleanup: relay listener, config-sync
        session, and Memory Sync key material. (Previously split across two
        same-named methods, the second of which silently shadowed the first.)
        """
        # Relay listener
        relay = getattr(self, "relay_manager", None)
        if relay is not None and hasattr(self, "run_worker"):
            self.run_worker(relay.stop(),
                            name="relay_logout_stop", exclusive=True)
        if getattr(self, "vault_command_service", None) is not None:
            _stop_vault_reset_wait(self)
            self.workers.cancel_group(self, "vault_background")
            self.vault_command_service.has_existing_identity = False
        from servonaut.screens._team_share import clear_cached_teams

        self.vault_update_required = False
        self.vault_available = False
        self._personal_vault_bound_ids = set()
        self._forget_bw_keys()
        clear_cached_teams(self)
        refresh_gates = getattr(self, "_refresh_navigation_and_tab_gates", None)
        if callable(refresh_gates):
            refresh_gates()
        # Config-sync session
        if getattr(self, "config_sync_service", None) is not None:
            self.config_sync_service.clear_session()
        # Memory Sync logout cleanup (MAJOR-2): clear the local keypair cache,
        # OS keychain passphrase, and remember flag so a different account on
        # the same OS user cannot silently reuse the prior keypair next launch.
        sync = getattr(self, "memory_sync_service", None)
        if sync is not None:
            try:
                if hasattr(sync, "lock"):
                    sync.lock()
            except Exception:
                pass
            try:
                sync.clear_local_keypair_cache()
            except Exception:
                pass
        try:
            from servonaut.services.memory import passphrase_store as _ps
            _ps.clear_passphrase()
        except Exception:
            pass
        try:
            import dataclasses as _dc
            cfg = self.config_manager.get()
            updated_mem = _dc.replace(
                cfg.memory, sync_remember_device=False, sync_remember_expires_at="",
            )
            self.config_manager.update(memory=updated_mem)
        except Exception:
            pass
        # The marker names this account's key; the next account must not read it.
        custody = getattr(self, "memory_key_custody", None)
        if custody is not None:
            custody.clear_marker()
        self._memory_leftovers_cleared = False

    def _start_ui_stall_watchdog(self) -> None:
        """Log the stack of any long freeze, which otherwise leaves no trace."""
        import threading

        from servonaut.utils.ui_stall_watchdog import UiStallWatchdog, stall_seconds_from_env

        watchdog = UiStallWatchdog(threading.get_ident(), stall_seconds=stall_seconds_from_env())
        self._ui_stall_watchdog = watchdog
        self.set_interval(1.0, watchdog.beat)
        watchdog.start()

    @contextlib.contextmanager
    def suspend(self) -> Iterator[None]:
        """Hand the terminal to another program, with the stall watchdog paused.

        The event loop waits for that program (an editor, for example), so
        the wait must not be logged as a frozen interface. An error inside
        (an editor that is not installed) is raised only after the terminal
        is given back: Textual's own suspend skips that step when the code
        it wraps raises, which left the app without its screen.
        """
        watchdog = getattr(self, "_ui_stall_watchdog", None)
        paused = watchdog.paused() if watchdog is not None else contextlib.nullcontext()
        failure: Optional[Exception] = None
        with super().suspend():
            with paused:
                try:
                    yield
                except Exception as exc:  # noqa: BLE001 - re-raised below
                    failure = exc
        if failure is not None:
            raise failure

    async def on_unmount(self) -> None:
        """Cancel the relay listener cleanly as the app exits."""
        watchdog = getattr(self, "_ui_stall_watchdog", None)
        if watchdog is not None:
            watchdog.stop()
        if self.team_policy is not None:
            self.team_policy.close()
        if self.vault_command_service is not None:
            self.vault_command_service.close()
        await self._close_file_transfers()
        from servonaut.connectors import registration

        # In a thread: stopping a connector that will not end takes seconds.
        await asyncio.to_thread(registration.shutdown)
        if self.relay_manager is not None:
            try:
                await self.relay_manager.stop(grace_seconds=1.0)
            except Exception:  # pragma: no cover - defensive
                logger.exception("Error stopping relay manager on exit")

    async def _close_file_transfers(self) -> None:
        """Stop transfers, then close the shared SSH masters. Never raises."""
        for owner, method in (
            (self.transfer_manager, "shutdown"), (self.server_connections, "close_all"),
        ):
            if owner is None:
                continue
            try:
                await getattr(owner, method)()
            except Exception:  # noqa: BLE001 - exit must finish
                logger.exception("Error closing file transfers on exit")

    async def _refresh_secrets_configs_on_boot(self) -> None:
        """Background: refresh personal + team secrets-config, re-bind provider.

        Fires from :meth:`init_paid_services` when entitled and the cache
        is cold or stale. Fully defensive — any failure leaves the cached
        provider binding already set synchronously during boot untouched.
        """
        try:
            auth = self.auth_service
            api = self.api_client
            guard = self.entitlement_guard
            if not (auth and api and guard):
                return
            allowed, _ = guard.check("secrets_management")
            if not allowed:
                return
            # Skip the network entirely when BOTH caches are already fresh.
            if (
                auth.is_secrets_cache_fresh()
                and auth.is_user_secrets_cache_fresh()
            ):
                return
            from servonaut.services.secret_provider_resolver import (
                refresh_all_secrets_configs,
                resolve_secret_provider,
            )
            slug = await auth.active_team_slug()
            await refresh_all_secrets_configs(auth, api, slug=slug)
            service = self.vault_command_service
            provider = resolve_secret_provider(
                auth, guard, native_provider=(service.native_provider if service else None),
            )
            self.ssh_service.set_secret_provider(provider)
            if getattr(self, "servonaut_tools", None) is not None:
                self.servonaut_tools.set_secret_provider(provider)
            logger.info(
                "Boot secrets-config refresh settled; provider re-bound: %s",
                provider.provider_name if provider is not None else "None",
            )
        except Exception as e:  # noqa: BLE001 — never break boot
            logger.debug("Boot secrets-config refresh failed: %s", e)

    def _start_vault_background(self) -> None:
        # Vault availability is optional. Unexpected worker errors should
        # leave unrelated authenticated services running.
        self.run_worker(
            self._run_vault_background(),
            group="vault_background",
            exclusive=True,
            exit_on_error=False,
        )

    def resume_vault_after_update_refusal(self) -> None:
        """Resume discovery and polling once a Vault refresh succeeds."""
        if self.vault_update_required:
            self._start_vault_background()

    def _announce_vault_grants(self, results: Any) -> None:
        """Say who this app's automatic grants just gave vault access to."""
        from servonaut.screens.vault import scrub_for_demo
        from servonaut.services.vault.display import granted_access_lines, no_longer_listed_lines
        from servonaut.utils.vault_demo import person_shown

        for line in granted_access_lines(results, functools.partial(person_shown, self)):
            self.notify(scrub_for_demo(self, line), title=tr("Access granted"), timeout=10, markup=False)
        # An automatic run can change a vault key: this is the only place its result is shown.
        for line in no_longer_listed_lines(results):
            self.notify(scrub_for_demo(self, line), title=tr("Vault"), timeout=10, markup=False)
        runs = [run for run in results if isinstance(run, dict)] if isinstance(results, list) else []
        for run in runs:
            vault = run.get("vault") if isinstance(run.get("vault"), dict) else {}
            vault_id = str(vault.get("vault_id") or run.get("vault_id") or "")
            if run.get("vault_blocked") is not True or vault_id in self._announced_blocked_vaults:
                continue
            self._announced_blocked_vaults.add(vault_id)
            self.notify(
                scrub_for_demo(self, tr("A team vault needs you to approve a vault identity. Open Vault and choose Process grants.")),
                title=tr("Vault"), severity="warning", timeout=10, markup=False,
            )

    async def _check_own_vault_keys(self, service) -> None:
        """Say so when the service shows other keys for us than this computer makes."""
        from servonaut.services.vault.background import check_own_keys
        from servonaut.services.vault.errors import vault_failure_reason

        result = await check_own_keys(service)
        alarm = getattr(result, "alarm", None)
        if isinstance(alarm, Exception):
            self.notify(
                vault_failure_reason(alarm), title=tr("Vault"),
                severity="error", timeout=30, markup=False,
            )

    async def _run_vault_background(self) -> None:
        """Discover native Vault support and process verified grant hints."""
        from httpx import TransportError
        from servonaut.services.api_client import APIError, ClientUpdateRequiredError, SignInEndedError
        from servonaut.services.client_identity import format_update_required_message
        from servonaut.services.vault.identity_store import IdentityStoreError
        from servonaut.services.vault.crypto import VaultCryptoError
        from servonaut.services.vault.background import poll_vault

        service = self.vault_command_service
        if service is None:
            return
        try:
            self.vault_available = await service.discover()
            self.vault_update_required = False
            if not self.vault_available:
                return
            # Discovery keeps Vault navigation available to a new device, but
            # there is nothing to poll until custody has an unlocked identity.
            # Avoid leaving an idle infinite worker behind during ordinary
            # signed-in startup.
            if not service.unlock_existing_identity():
                return
            # Beside the poll, so a slow answer about our keys delays nothing.
            self.run_worker(self._check_own_vault_keys(service), group="vault_own_keys", exit_on_error=False)
            await poll_vault(service, discovered=True, on_results=self._announce_vault_grants)
        except ClientUpdateRequiredError as exc:
            self.vault_update_required = True
            self.vault_available = False
            self.notify(
                format_update_required_message(exc, runtime=self.runtime_layout),
                title=tr("Vault"), severity="warning", timeout=12, markup=False,
            )
        except TransportError as exc:
            # An optional Vault endpoint can be temporarily unavailable while
            # the rest of an authenticated session still works. There is no
            # trusted remote state to act on, so leave Vault unavailable and
            # wait for a later explicit access or application restart.
            self.vault_available = False
            logger.debug("Vault background endpoint is unavailable: %s", type(exc).__name__)
        except SignInEndedError:
            # The sign-in-ended notice already says what to do; a second
            # warning asking for a restart would point the wrong way.
            logger.info("Vault background processing stopped: the sign-in has ended")
        except (APIError, IdentityStoreError, VaultCryptoError) as exc:
            # A locked store or unverified server state must never grant keys.
            logger.warning("Vault background processing stopped: %s", type(exc).__name__)
            if self.vault_available or self.vault_update_required:
                message = tr("Vault background access needs attention. Open Vault to review it.")
            else:
                message = tr("Vault is unavailable. Restart Servonaut to retry.")
            self.notify(
                message,
                severity="warning", markup=False,
            )

    async def _on_vault_device_pending(self, device) -> None:
        """Offer approval review over the currently active TUI screen."""
        from servonaut.screens.vault import show_pending_device

        service = self.vault_command_service
        if service is not None:
            await show_pending_device(self, service, device)

    def _on_ca_enrollment_requested(self, notice) -> None:
        """Point the user at waiting SSH CA jobs; carrying one out needs their confirmation."""
        self.notify(notice["message"], title=tr("SSH certificates"), severity="information", timeout=30, markup=False)

    def _wire_vault_ssh(self) -> None:
        """Let every in-app SSH path use a server's Servonaut Vault key.

        Memory probes, log access and keyword scans resolve their own
        connections; this hands them the current vault runtime and one lease
        cache, so a server's private agent is reused across them. A new
        runtime (after signing in again) gets a new cache: the old runtime
        closed its leases. The same services also get the Bitwarden key provider.
        """
        from servonaut.services.ssh_credentials import VaultLeaseCache

        self.vault_lease_cache = VaultLeaseCache()
        # A new sign-in may be another account: its refs and keys are not the old ones.
        self._forget_bw_keys()
        for service in (
            getattr(self, "memory_service", None),
            getattr(self, "log_viewer_service", None),
            getattr(self, "scan_service", None),
        ):
            setter = getattr(service, "set_vault_runtime", None)
            if callable(setter):
                setter(self.vault_command_service, self.vault_lease_cache)
        self._wire_bw_keys()
        # Rows are asked per build: the fleet changes while the app runs. Demo
        # mode reads the real records, never the stand-in rows on screen.
        for service in (getattr(self, "memory_service", None), getattr(self, "scan_service", None)):
            rows_setter = getattr(service, "set_connection_rows", None)
            if callable(rows_setter):
                rows_setter(self._connection_rows)

    def _wire_bw_keys(self) -> None:
        """Hand the Bitwarden key provider to the services that connect on their own.

        Called from :meth:`_wire_vault_ssh` and again once the provider is
        built, because a signed-in user's paid services are wired before it
        exists.
        """
        for service in (
            getattr(self, "memory_service", None),
            getattr(self, "log_viewer_service", None),
            getattr(self, "scan_service", None),
        ):
            bw_setter = getattr(service, "set_bw_keys", None)
            if callable(bw_setter):
                bw_setter(self.bw_ssh_keys)

    def _connection_rows(self) -> tuple:
        """``(team_rows, fleet_rows)`` for the services that connect on their own."""
        from servonaut.screens._demo_resolve import fleet_rows, team_rows

        return team_rows(self), fleet_rows(self)

    def _build_vault_service(self) -> None:
        """Build the vault service for this sign-in, where the vault can work."""
        from servonaut.services.vault import platform_support
        from servonaut.services.vault.command_service import VaultCommandService

        _stop_vault_reset_wait(self)
        if self.vault_command_service is not None:
            self.vault_command_service.close()
        if platform_support.vault_unsupported():
            self.vault_command_service = None
            logger.info(platform_support.VAULT_UNSUPPORTED_MESSAGE)
            return
        self.vault_command_service = VaultCommandService(
            self.api_client, self.auth_service, self.config_manager.get(),
            team_service=self.team_service, ssh_service=self.ssh_service,
            connection_service=self.connection_service,
        )
        self.vault_command_service.set_device_pending_callback(
            self._on_vault_device_pending,
        )
        self.vault_command_service.set_enrollment_requested_callback(
            self._on_ca_enrollment_requested,
        )
        if getattr(self, "servonaut_tools", None) is not None:
            self.servonaut_tools.set_vault_runtime(self.vault_command_service)
        self._watch_vault_unlock_for_memory(self.vault_command_service)
        self._start_vault_background()

    def init_paid_services(self) -> None:
        """Initialize paid-tier services (API client, sync, teams, etc.).

        Safe to call multiple times — overwrites existing instances.
        Called at startup if already authenticated, or after login.
        """
        try:
            from servonaut.services.api_client import APIClient
            from servonaut.services.entitlement_guard import EntitlementGuard
            from servonaut.services.config_sync_service import (
                ConfigSyncService, vault_key_items_provider,
            )
            from servonaut.services.team_service import TeamService
            from servonaut.services.remote_audit_service import RemoteAuditService
            self.api_client = APIClient(self.auth_service)
            from servonaut.services.ai_conversations import AIConversationsClient
            self.ai_conversations_client = AIConversationsClient(self.api_client)
            self.entitlement_guard = EntitlementGuard(self.auth_service)
            self.config_sync_service = ConfigSyncService(
                self.api_client, self.config_manager,
                key_items_provider=vault_key_items_provider(lambda: self.vault_command_service),
            )
            self.team_service = TeamService(self.api_client, config=self.config_manager.get())
            self._build_vault_service()
            self.remote_audit_service = RemoteAuditService(self.api_client)
            from servonaut.services.findings_service import FindingsService
            self.findings_service = FindingsService(self.api_client)
            # BwSshConfigService — needs the (fresh) api_client. Re-built on
            # every ``init_paid_services`` call so a user who starts the TUI
            # signed out and logs in via the login screen gets vault-backed
            # SSH resolution (ref editor, vault manager, verify flow, TUI
            # connect, chat-panel SSH tools) without a restart — mirrors the
            # set_secret_provider re-wiring below.
            try:
                from servonaut.services.bw_ssh_config_service import BwSshConfigService
                self.bw_ssh_config_service = BwSshConfigService(self.api_client)
                # Push the ref client into the shared ServonautTools instance
                # (chat panel + TUI-hosted tool dispatch) so vault-backed SSH
                # resolution behaves identically to the standalone MCP server
                # and the relay listener — the whole point of sharing one
                # tools instance is preventing per-surface behaviour drift.
                if getattr(self, "servonaut_tools", None) is not None:
                    self.servonaut_tools.set_bw_ssh_config_service(
                        self.bw_ssh_config_service
                    )
            except Exception as e:  # pragma: no cover - defensive
                logger.debug("BwSshConfigService init skipped: %s", e)
            vault = self.vault_command_service
            if vault is not None:
                from servonaut.services.ssh_ref_resolver import SshRefResolver
                vault.ssh_ref_resolver = SshRefResolver(
                    getattr(self, "bw_ssh_config_service", None), self.team_service,
                    self.ssh_service, teams_supplier=lambda: getattr(self, "teams", []),
                    vault_runtime=vault,
                )
                from servonaut.services.vault.background import unlock_vault_for_startup
                unlock_vault_for_startup(vault)
            self._wire_vault_ssh()
            # Step 6 — wire the active :class:`SecretProvider` into the
            # SSH service. Resolver consults auth + entitlement + cached
            # team SecretsConfig and returns None for Free / unauthed
            # sessions (SSHService falls back to legacy ~/.ssh discovery
            # in that case — zero behaviour change). Re-runs on each
            # ``init_paid_services`` call so post-login / plan-upgrade
            # transitions land the right provider without a restart.
            try:
                from servonaut.services.secret_provider_resolver import (
                    resolve_secret_provider,
                )
                provider = resolve_secret_provider(
                    self.auth_service, self.entitlement_guard,
                    native_provider=getattr(self.vault_command_service, "native_provider", None),
                )
                self.ssh_service.set_secret_provider(provider)
                # Same provider feeds the DB introspection tools (db_processlist
                # / db_top_queries) so they resolve passwords from the user's
                # selected secret store.
                if getattr(self, "servonaut_tools", None) is not None:
                    self.servonaut_tools.set_secret_provider(provider)
                logger.info(
                    "SSHService secret_provider bound: %s",
                    provider.provider_name if provider is not None else "None (legacy ~/.ssh)",
                )
            except Exception as e:  # pragma: no cover - defensive
                # Refusing to break boot if the resolver hits an
                # unexpected state — the legacy ~/.ssh path is the
                # safe default. Log loudly so we hear about it.
                logger.exception(
                    "SecretProvider wiring failed; falling back to "
                    "legacy ~/.ssh discovery: %s", e,
                )
                self.ssh_service.set_secret_provider(None)
                if getattr(self, "servonaut_tools", None) is not None:
                    self.servonaut_tools.set_secret_provider(None)
            # A2 — kick a background refresh of BOTH the personal (/me) and
            # team secrets-configs when entitled and the cache is cold/stale,
            # then re-bind the resolved provider once they settle. Non-blocking
            # (the sync binding above already gave us the cached provider), and
            # fully guarded so a missing worker manager (headless / test
            # construction) can never break boot.
            try:
                self.run_worker(
                    self._refresh_secrets_configs_on_boot(),
                    group="secrets_boot", exclusive=True, name="secrets_boot",
                )
            except Exception as e:  # pragma: no cover - defensive
                logger.debug("Boot secrets-config refresh not scheduled: %s", e)
            # Wire the hosted Servonaut AI provider now that api_client +
            # auth_service exist. The provider is keyless (OAuth bearer) and
            # gated on the ``premium_ai`` entitlement.
            if self.ai_analysis_service is not None:
                try:
                    self.ai_analysis_service.register_servonaut_provider(
                        self.api_client, self.auth_service,
                    )
                except Exception as e:  # pragma: no cover - defensive
                    logger.debug("Servonaut AI provider registration skipped: %s", e)
            # Expose the ServonautProvider directly for chat-panel streaming.
            try:
                self.servonaut_provider = self._build_servonaut_provider()
            except Exception as e:  # pragma: no cover
                logger.debug("ServonautProvider direct init skipped: %s", e)
                self.servonaut_provider = None
            # Demo mode can replay a scripted chat instead of calling the
            # gateway (recordings, screenshots, offline demos). No-op unless
            # SERVONAUT_DEMO_CHAT_REPLAY names a script.
            if self.demo_mode:
                try:
                    from servonaut.services.ai_providers.demo_replay import (
                        maybe_install_demo_chat_replay,
                    )
                    if maybe_install_demo_chat_replay(self.api_client, True) is not None:
                        self.notify(tr("Demo chat replay active"), severity="information")
                except Exception as e:  # pragma: no cover - defensive
                    logger.debug("Demo chat replay not installed: %s", e)
            # T4.5 — provider preference resolver. Pure (no I/O) — safe
            # to construct even when other paid-tier wiring fails.
            try:
                from servonaut.services.ai_provider_preference import (
                    ProviderPreferenceResolver,
                )
                self.provider_preference_resolver = ProviderPreferenceResolver(
                    self.auth_service, self.config_manager,
                )
            except Exception as e:  # pragma: no cover
                logger.debug("ProviderPreferenceResolver init skipped: %s", e)
                self.provider_preference_resolver = None
            # T6 — AI tool bridge. Confirms tool calls (single y/n /
            # typed-RUN), executes via the relay, posts results back.
            try:
                from servonaut.services.relay_executors import RelayExecutors
                from servonaut.mcp.audit import AuditTrail
                from servonaut.services.ai_tool_bridge import AIToolBridge
                from servonaut.screens.tool_confirm_modal import (
                    build_modal_confirm,
                )
                relay = RelayExecutors(
                    self.config_manager,
                    self.aws_service,
                    self.custom_server_service,
                    self.ssh_service,
                    self.connection_service,
                    self.scp_service,
                    accounts=self.accounts,
                    # Finds the teams' shared servers (and their vault keys)
                    # for Servonaut AI's tool calls, as the relay does.
                    vault_runtime=self.vault_command_service,
                    team_policy=self.team_policy,
                )
                relay.set_memory_service(self.memory_service)
                self.ai_relay_executors = relay
                cfg = self.config_manager.get()
                ai_audit = AuditTrail(cfg.mcp.audit_path)

                self.ai_tool_bridge = AIToolBridge(
                    api_client=self.api_client,
                    relay_executors=relay,
                    mcp_audit=ai_audit,
                    # The yes/no dialog offers "Allow all for this chat" for
                    # the calls it may cover (the own-key chat's rules).
                    confirm_callback=build_modal_confirm(
                        self, offer_allow_all=AIToolBridge.allow_all_applies,
                    ),
                    auth_service=self.auth_service,
                    audit_origin="ui",
                    # Inject the same ServonautTools the MCP server uses
                    # so AI-driven readonly tools (list_instances,
                    # describe_instance) execute via the local CLI
                    # surface instead of the SSH/Mercure relay.
                    servonaut_tools=getattr(self, "servonaut_tools", None),
                    ip_ban_service=getattr(self, "ip_ban_service", None),
                    # Read per call: an unanswered prompt is closed and
                    # the tool refused once this many seconds pass.
                    confirm_timeout=lambda: (
                        self.config_manager.get()
                        .ai_provider.tool_confirm_timeout_seconds
                    ),
                    readonly_commands=lambda: (
                        self.config_manager.get()
                        .ai_provider.readonly_command_allowlist
                    ),
                )
                # Demo mode: the model reasons over redacted rows and asks for
                # tools by fake id; the relay needs the real one.
                self.ai_tool_bridge.instance_id_resolver = self.real_instance_id
            except Exception as e:  # pragma: no cover
                logger.debug("AIToolBridge init skipped: %s", e)
                self.ai_tool_bridge = None
            logger.info("Paid-tier services initialized")
            for screen in list(getattr(self, "screen_stack", ())):
                for sidebar in screen.query("Sidebar"):
                    refresh = getattr(sidebar, "refresh_auth_gates", None)
                    if callable(refresh):
                        refresh()
        except ImportError:
            logger.debug("httpx not installed; paid-tier services unavailable")
        except Exception as e:
            logger.debug("Paid-tier services init failed: %s", e)
        self._init_memory_cloud_services()

    def _build_servonaut_provider(self):
        """Hosted-AI provider for chat-panel streaming.

        ``config_manager`` lets the provider send ``chat_max_tool_rounds``
        on each chat request.
        """
        from servonaut.services.ai_providers import ServonautProvider
        return ServonautProvider(
            api_client=self.api_client,
            auth_service=self.auth_service,
            config_manager=self.config_manager,
        )

    def _init_memory_cloud_services(self) -> None:
        """Wire memory cloud-sync services (Stream 2 + 3).

        Imports are deferred so missing Stream 2/3 modules don't crash the app
        when those services are not yet delivered.
        """
        if self.api_client is None or self.auth_service is None:
            return
        try:
            import servonaut.services.memory.crypto as _memory_crypto_module
            self.memory_crypto = _memory_crypto_module
        except ImportError:
            logger.debug("memory crypto module unavailable")
            return

        try:
            from servonaut.services.memory.rate_limiter import RateLimiter
            self.memory_rate_limiter = RateLimiter(
                keys_me_per_hour=self.config_manager.get().memory.keys_me_wait(),
            )
        except ImportError:
            logger.debug("RateLimiter unavailable")
            return

        try:
            from servonaut.services.memory.sync_service import MemorySyncService
            self.memory_sync_service = MemorySyncService(
                api_client=self.api_client,
                crypto=self.memory_crypto,
                memory_service=self.memory_service,
                config_manager=self.config_manager,
                auth_service=self.auth_service,
                rate_limiter=self.memory_rate_limiter,
            )
            self.memory_key_custody = self._build_memory_key_custody()
            self.memory_sync_service.set_key_custody(self.memory_key_custody)
            if self.memory_service is not None and hasattr(self.memory_service, "set_sync_service"):
                self.memory_service.set_sync_service(self.memory_sync_service)
            # No share-keyed envelope is uploaded before the shared servers
            # are listed and the shares that fold into own servers are known.
            self.memory_sync_service.hold_unfolded_shares()
            if hasattr(self.memory_sync_service, "set_key_material_listener"):
                self.memory_sync_service.set_key_material_listener(
                    self._propagate_memory_key_material
                )
            # SEC-3: gate enqueue_module on the memory_sync entitlement so an
            # enrolled-but-lapsed user's background auto-scan doesn't accumulate
            # plaintext JSONL envelopes that can never be drained to the server.
            # auth_service is guaranteed non-None here (checked at method entry).
            if hasattr(self.memory_sync_service, "set_entitlement_check"):
                self.memory_sync_service.set_entitlement_check(
                    lambda: (
                        self.auth_service is not None
                        and self.auth_service.has_feature("memory_sync")
                    )
                )
            # S-1: cross-device rotation notify — show a user-visible toast
            # when the background drain loop detects that our local keypair
            # is no longer registered on the server (another device rotated).
            if hasattr(self.memory_sync_service, "set_key_mismatch_listener"):
                def _on_key_mismatch_notify() -> None:
                    try:
                        self.notify(
                            tr(
                                "Memory Sync key changed on another device — "
                                "re-unlock from the Memory Sync screen to resume sync."
                            ),
                            severity="warning",
                            timeout=10,
                            markup=False,
                        )
                    except Exception:
                        pass
                self.memory_sync_service.set_key_mismatch_listener(
                    _on_key_mismatch_notify
                )
            if hasattr(self.memory_sync_service, "set_key_change_listener"):
                self.memory_sync_service.set_key_change_listener(
                    self._announce_member_key_change
                )
        except Exception as exc:
            logger.debug("MemorySyncService init failed: %s", exc)

        try:
            from servonaut.services.memory.ai_summary_service import AISummaryService
            self.ai_summary_service = AISummaryService(
                api_client=self.api_client,
                rate_limiter=self.memory_rate_limiter,
                auth_service=self.auth_service,
                config_manager=self.config_manager,
            )
        except Exception as exc:
            logger.debug("AISummaryService init failed: %s", exc)

        try:
            from servonaut.services.memory.retrieval_service import MemoryRetrievalService
            self.memory_retrieval_service = MemoryRetrievalService(
                api_client=self.api_client,
                crypto=self.memory_crypto,
                passphrase_provider=self._prompt_memory_passphrase,
                rate_limiter=self.memory_rate_limiter,
                key_material_provider=self._current_memory_key_material,
                user_id_provider=self.auth_service.fetch_user_id,
            )
        except Exception as exc:
            logger.debug("MemoryRetrievalService init failed: %s", exc)

        if self.memory_sync_service and self.memory_retrieval_service:
            self.memory_sync_service.set_retrieval_service(self.memory_retrieval_service)

        try:
            from servonaut.services.memory.drift_service import DriftService, AnomalyService
            self.drift_service = DriftService(
                api_client=self.api_client,
                rate_limiter=self.memory_rate_limiter,
            )
            self.anomaly_service = AnomalyService(
                api_client=self.api_client,
                rate_limiter=self.memory_rate_limiter,
            )
        except Exception as exc:
            logger.debug("DriftService/AnomalyService init failed: %s", exc)

        try:
            from servonaut.services.memory.fleet_service import FleetService
            self.fleet_service = FleetService(
                api_client=self.api_client,
                memory_service=self.memory_service,
                sync_service=self.memory_sync_service,
                rate_limiter=self.memory_rate_limiter,
            )
        except Exception as exc:
            logger.debug("FleetService init failed: %s", exc)

        try:
            from servonaut.services.memory.settings_service import MemorySettingsService
            self.memory_settings_service = MemorySettingsService(
                api_client=self.api_client,
                rate_limiter=self.memory_rate_limiter,
            )
        except Exception as exc:
            logger.debug("MemorySettingsService init failed: %s", exc)

        try:
            from servonaut.services.memory.export_service import MemoryExportService
            self.export_service = MemoryExportService(
                api_client=self.api_client,
                rate_limiter=self.memory_rate_limiter,
                auth_service=self.auth_service,
            )
        except Exception as exc:
            logger.debug("MemoryExportService init failed: %s", exc)

        try:
            from servonaut.services.memory.team_service import TeamMemoryService
            from servonaut.services.memory.team_wraps import default_pin_store
            self.team_memory_service = TeamMemoryService(
                api_client=self.api_client,
                auth_service=self.auth_service,
                crypto=self.memory_crypto,
                key_store_provider=self._current_memory_key_material,
                retrieval_service=self.memory_retrieval_service,
                cache_ttl_provider=lambda: (
                    self.config_manager.get().memory.team_memory_cache_seconds
                ),
                pin_store_provider=lambda: default_pin_store(
                    lock_wait=self.config_manager.get().memory.record_lock_wait
                ),
                future_skew_provider=lambda: (
                    self.config_manager.get().memory.team_memory_future_skew_seconds
                ),
            )
            from servonaut.services.memory.shared_view import SharedMemoryReader
            self.shared_memory_reader = SharedMemoryReader(
                self.team_memory_service,
                lambda: self.config_manager.get().memory.team_memory_cache_seconds,
                teams_provider=self.auth_service.list_teams_or_none,
            )
            if getattr(self, "servonaut_tools", None) is not None:
                self.servonaut_tools.set_shared_memory_reader(self.shared_memory_reader)
        except Exception as exc:
            logger.debug("TeamMemoryService init failed: %s", exc)

        # NOTE: Memory cloud is NOT bootstrapped at app start.  The user opts
        # in via ``MemorySyncSetupScreen`` (Vault & sync -> Memory Sync), which calls
        # :meth:`bootstrap_memory_cloud` once they explicitly hit "Set up".
        # No auto-modals, no auto network calls.

    def _build_memory_key_custody(self):
        """The writable key custody: where the Memory Sync key lives, vault first.

        The vault is read lazily because ``init_paid_services`` rebuilds
        ``vault_command_service`` on every sign-in.
        """
        from servonaut.services.memory.key_custody import DEFAULT_MARKER_PATH, MemoryKeyCustody

        return MemoryKeyCustody(
            self.api_client,
            self.auth_service,
            self.memory_rate_limiter,
            self._memory_app_keys,
            self._memory_device_signer,
            DEFAULT_MARKER_PATH,
            True,
            remote_identity_provider=self._vault_has_remote_identity,
            memory_config_provider=lambda: self.config_manager.get().memory,
            on_vault_detected=self._forget_memory_passphrase_leftovers,
        )

    def _memory_app_keys(self):
        """The vault's app-key items, or ``None`` while the vault is absent or locked."""
        vault = self.vault_command_service
        if vault is None or not vault.is_unlocked:
            return None
        return vault.app_keys

    def _memory_device_signer(self):
        from servonaut.services.vault.errors import NO_LOCAL_IDENTITY, VaultUserError

        vault = self.vault_command_service
        if vault is None:
            raise VaultUserError(NO_LOCAL_IDENTITY)
        return vault.device_signer()

    async def _vault_has_remote_identity(self) -> bool:
        from servonaut.services.vault import platform_support

        vault = self.vault_command_service
        if vault is not None:
            return await vault.has_remote_identity()
        if not platform_support.vault_unsupported() or self.api_client is None:
            return False
        # An account with a vault never gets a passphrase key, also where the
        # vault itself can't be opened: ask, without any local vault custody.
        from servonaut.services.vault.identity_client import account_has_identity

        return await account_has_identity(
            self.api_client, timeout=self.config_manager.get().vault.request_timeout_seconds,
        )

    def _forget_memory_vault_key(self, user_id: int, memory_key_retired: bool | None) -> None:
        custody = self.memory_key_custody
        if custody is not None:
            custody.vault_removed(user_id, memory_key_retired)

    def _forget_memory_passphrase_leftovers(self) -> None:
        custody = self.memory_key_custody
        if custody is not None:
            custody.forget_passphrase_leftovers(self.memory_sync_service, self.config_manager)

    def _watch_vault_unlock_for_memory(self, vault) -> None:
        """Start the Memory Sync unlock whenever *vault* goes from locked to unlocked.

        A listener hears only unlocks after it is registered, so a vault that
        is already unlocked starts the unlock right away.
        """
        vault.add_unlock_listener(self._start_memory_unlock_after_vault_unlock)
        vault.add_vault_removed_listener(self._forget_memory_vault_key)
        if vault.is_unlocked:
            self._start_memory_unlock_after_vault_unlock()

    def _start_memory_unlock_after_vault_unlock(self) -> None:
        try:
            self.run_worker(
                self._reactivate_memory_sync(),
                name="memory_sync_vault_unlock",
                group="memory_vault_unlock",
                exclusive=True,
                exit_on_error=False,
            )
        except Exception:  # noqa: BLE001 - the app may not be running yet
            logger.debug("Could not start the Memory Sync unlock after a vault unlock", exc_info=True)

    async def _after_memory_unlock(self) -> None:
        """After a vault-key unlock: drop passphrase leftovers once, retry a pending item delete."""
        sync = self.memory_sync_service
        if sync is None or sync.key_source != "vault":
            return
        if not getattr(self, "_memory_leftovers_cleared", False):
            self._forget_memory_passphrase_leftovers()
            self._memory_leftovers_cleared = True
        try:
            await sync.retry_pending_item_cleanup()
        except Exception:  # noqa: BLE001 - the next vault unlock tries again
            logger.debug("Pending Memory Sync key cleanup failed", exc_info=True)

    async def _memory_unlock_applies(self) -> bool:
        """Whether a section-open unlock may run. Never enrols a key, never raises.

        With only an unlocked vault to go on, the key must already be in it:
        a user who never set up Memory Sync must not get a key enrolled just
        because the vault is open, and must not cost a lookup at the service.
        """
        trigger = _memory_unlock_trigger(self)
        if trigger is None:
            return False
        if trigger != "vault" and not self._memory_marker_says_vault():
            return True
        # A marker can outlive its key (the vault was replaced elsewhere). Only
        # the full lookup finds that out, and the bootstrap would then enrol.
        resolution = await self._resolve_custody_quietly(quiet=trigger == "vault")
        if resolution is None:
            return trigger != "vault"
        from servonaut.services.memory.key_custody import ResolutionKind

        if trigger == "vault":
            return resolution.kind is ResolutionKind.VAULT_KEY
        # An unanswered lookup must not lead to the bootstrap either: it asks
        # again and would enrol on a "no key" answer.
        unanswered = (resolution.reason or "").startswith("keys_me")
        return resolution.kind is not ResolutionKind.NOT_ENROLLED and not unanswered

    async def _resolve_custody_quietly(self, *, quiet: bool = True):
        """The custody's local-first answer, or ``None`` when it cannot give one.

        Offline or any other failure is an answer of "nothing to do now": the
        unlock is retried at the next trigger, and the app is never taken down.
        """
        custody = getattr(self, "memory_key_custody", None)
        if custody is None:
            return None
        try:
            return await custody.resolve(quiet=quiet)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - a start-up probe must never end the app
            logger.info("Memory Sync custody check failed (%s)", type(exc).__name__)
            return None

    def _notify_vault_custody_locked(self, exc: BaseException) -> None:
        from servonaut.services.memory.custody_errors import custody_error_message

        self.notify(
            custody_error_message(exc) or tr("Memory Sync is locked."),
            severity="information", timeout=8, markup=False,
        )

    async def bootstrap_memory_cloud(
        self, passphrase_provider=None, *, quiet: bool = False
    ) -> None:
        """Bootstrap the memory cloud sync layer (user-initiated or auto-restart).

        Called from :class:`~servonaut.screens.memory_sync_setup.MemorySyncSetupScreen` when the user clicks "Set up",
        or from ``_reactivate_memory_sync`` on startup when a local keypair
        cache is present.

        Args:
            passphrase_provider: Async callable ``(mode: str) -> str`` that
                returns the passphrase.  Defaults to
                ``self._prompt_memory_passphrase`` (shows the TUI modal).
                Pass a custom coroutine factory to supply the passphrase
                silently (e.g. from the OS keychain) without opening a modal.

        ``quiet`` (start-up) makes no lookup at the service for the key's
        custody and never enrols a key.

        Idempotent — safe to call multiple times; the underlying service
        skips the network round-trip if a key is already loaded.

        Single flight: concurrent callers share one bootstrap, and a caller
        that is cancelled (e.g. its worker replaced by another in the same
        exclusive group) stops waiting without stopping the bootstrap. A
        bootstrap that failed is started afresh by the next caller.

        Exceptions are NOT swallowed — the caller catches them and shows
        the user a notify with the actual reason (wrong passphrase, backend
        down, beta-waitlisted, etc.).

        The background sync loop is spawned as a *separate* worker so this
        coroutine returns once enrolment completes — otherwise the caller
        would be stuck awaiting a forever-loop and never see the success
        notify or the screen state update.
        """
        if self.memory_sync_service is None:
            return
        task = getattr(self, "_memory_bootstrap_task", None)
        if task is None or task.done():
            provider = (
                passphrase_provider
                if passphrase_provider is not None
                else self._prompt_memory_passphrase
            )
            # The task copies this caller's context, so a passphrase modal
            # opened inside it still runs under the caller's worker.
            task = asyncio.ensure_future(self._run_memory_bootstrap(provider, quiet))
            task.add_done_callback(_note_memory_bootstrap_outcome)
            self._memory_bootstrap_task = task
        await asyncio.shield(task)

    async def _run_memory_bootstrap(self, provider, quiet: bool = False) -> None:
        """The bootstrap :meth:`bootstrap_memory_cloud` shares between callers."""
        await self.auth_service.fetch_user_id()
        if quiet:
            await self.memory_sync_service.bootstrap(
                passphrase_provider=provider, quiet_custody=True,
            )
        else:
            await self.memory_sync_service.bootstrap(
                passphrase_provider=provider,
            )
        self._propagate_memory_key_material()
        # Fetch the server-side auto_sync_enabled flag before spawning the loop.
        auto_sync = False
        try:
            if self.memory_settings_service and self.auth_service and self.auth_service.has_feature("memory_sync"):
                settings = await self.memory_settings_service.get_settings()
                auto_sync = bool(getattr(settings, "auto_sync_enabled", False))
        except Exception:
            auto_sync = False
        self._start_memory_sync_loop(auto_sync)

    def _start_memory_sync_loop(self, auto_sync_enabled: bool) -> None:
        """Spawn the long-running sync drain loop as a background worker.

        Idempotent + decoupled from setup so the setup coroutine can return
        promptly. Uses a distinct worker group from setup so cancelling a
        retry doesn't accidentally tear down the active sync loop.

        Args:
            auto_sync_enabled: Value of the server-side auto_sync_enabled flag,
                fetched from MemorySettingsService before this call.
        """
        sync = self.memory_sync_service
        if sync is None or not getattr(sync, "is_configured", False):
            return
        entitled = (
            self.auth_service is not None
            and self.auth_service.has_feature("memory_sync")
        )
        if not (auto_sync_enabled and entitled):
            return
        self.run_worker(
            sync.start_background_loop(interval_s=60),
            name="memory_sync_loop",
            group="memory_sync_background",
            exclusive=True,
        )

    async def _refresh_memory_sync_loop(self) -> None:
        """Re-evaluate the drain loop after the server-side auto_sync flag changes.

        Called by MemorySyncPanel after a successful patch_settings save.
        Re-fetches the server flag and either spawns the drain worker (if
        auto_sync_enabled AND entitled AND is_configured) or stops it.

        Stop mechanism: we use Textual's ``workers.cancel_group`` on the
        ``"memory_sync_background"`` group.  The loop was started via
        ``run_worker(..., group="memory_sync_background", exclusive=True)``
        which means it lives as a Textual worker, NOT as a bare asyncio Task
        (``_loop_task`` is only set when the coroutine is scheduled directly
        via ``asyncio.create_task``).  Calling ``sync.stop()`` sets
        ``_stopped=True`` but would NOT cancel the worker coroutine because
        the ``_loop_task`` handle is None in this path.  ``cancel_group``
        cancels the actual Textual worker and propagates CancelledError into
        ``start_background_loop``, which catches it and exits cleanly.
        """
        sync = getattr(self, "memory_sync_service", None)
        if sync is None:
            return

        entitled = (
            self.auth_service is not None
            and self.auth_service.has_feature("memory_sync")
        )
        is_configured = bool(getattr(sync, "is_configured", False))

        auto_sync = False
        try:
            if self.memory_settings_service and entitled:
                settings = await self.memory_settings_service.get_settings(force_refresh=True)
                auto_sync = bool(getattr(settings, "auto_sync_enabled", False))
        except Exception:
            auto_sync = False

        if auto_sync and entitled and is_configured:
            self._start_memory_sync_loop(auto_sync)
        else:
            # Cancel the worker group so the running loop coroutine receives
            # CancelledError on its next asyncio.sleep and exits cleanly.
            try:
                self.workers.cancel_group(self, "memory_sync_background")
            except Exception:
                pass

    def _remember_passphrase_expired(self, cfg) -> bool:
        """Return ``True`` when the remembered passphrase has passed its TTL.

        The rule (empty or malformed timestamps count as not expired) lives
        in :func:`remember_passphrase_expired`, which the standalone MCP
        server shares.
        """
        from servonaut.services.memory.remembered_passphrase import (
            remember_passphrase_expired,
        )
        return remember_passphrase_expired(
            getattr(cfg.memory, "sync_remember_expires_at", "")
        )

    def _clear_remember_device(self, *, drop_cache: bool = False) -> None:
        """Forget the device-remembered passphrase (keychain + config flags).

        Always clears the OS keychain entry and resets
        ``sync_remember_device`` / ``sync_remember_expires_at`` in config.
        When *drop_cache* is ``True`` the local passphrase-encrypted keypair
        cache (``keys.json``) is also removed — used when the stored passphrase
        no longer unwraps the cache (rotated elsewhere).  Never raises.
        """
        import logging as _log
        _logger = _log.getLogger(__name__)
        try:
            from servonaut.services.memory import passphrase_store as _ps
            _ps.clear_passphrase()
        except Exception:
            pass
        if drop_cache:
            sync = getattr(self, "memory_sync_service", None)
            if sync is not None:
                try:
                    sync.clear_local_keypair_cache()
                except Exception:
                    pass
        try:
            import dataclasses as _dc
            cfg = self.config_manager.get()
            updated_mem = _dc.replace(
                cfg.memory,
                sync_remember_device=False,
                sync_remember_expires_at="",
            )
            self.config_manager.update(memory=updated_mem)
        except Exception as exc:
            _logger.warning(
                "_clear_remember_device: could not clear remember flags: %s", exc
            )

    async def _try_silent_memory_unlock(self, *, quiet: bool = False) -> bool:
        """Attempt a no-modal keychain-based Memory Sync unlock.

        Returns ``True`` iff the sync service ends up configured.  Never shows
        a modal and never raises.  Honours the remember TTL and self-corrects
        stale state:

        - keychain unavailable / nothing stored / TTL expired → clear the
          remember flags and return ``False`` (no credential to use);
        - stored passphrase no longer unwraps the local cache (rotated on
          another device) → clear keychain + cache + flags, return ``False``;
        - transient network/backend failure with a VALID passphrase → keep the
          credential untouched and return ``False`` (retry next launch);
        - valid passphrase + successful bootstrap → return ``True``.

        ``quiet`` (start-up) keeps the bootstrap from asking the service where
        the key is kept: a start makes the calls it always made, no more.
        """
        import logging as _log
        _logger = _log.getLogger(__name__)

        sync = getattr(self, "memory_sync_service", None)
        if sync is None:
            return False
        if sync.is_configured:
            self._propagate_memory_key_material()
            return True

        cfg = self.config_manager.get()
        if not getattr(cfg.memory, "sync_remember_device", False):
            return False

        try:
            from servonaut.services.memory import passphrase_store as _ps
            if not _ps.keyring_available():
                _logger.debug(
                    "_try_silent_memory_unlock: keychain unavailable; "
                    "clearing stale remember flag"
                )
                self._clear_remember_device()
                return False
            stored_pw = _ps.get_passphrase()
            if stored_pw is None:
                _logger.debug(
                    "_try_silent_memory_unlock: no passphrase in keychain; "
                    "clearing stale remember flag"
                )
                self._clear_remember_device()
                return False
            if self._remember_passphrase_expired(cfg):
                _logger.info(
                    "_try_silent_memory_unlock: remembered passphrase expired; "
                    "clearing keychain (user will be re-prompted)"
                )
                self._clear_remember_device()
                return False
            # MAJOR-1: validate the passphrase LOCALLY before any network call
            # so a transient backend error is never mistaken for a wrong one.
            if not sync.can_unwrap_local(stored_pw):
                _logger.info(
                    "_try_silent_memory_unlock: stored passphrase no longer "
                    "unwraps local cache; clearing keychain + cache"
                )
                self._clear_remember_device(drop_cache=True)
                return False

            async def _kc_provider(mode: str) -> str:
                return stored_pw

            try:
                if quiet:
                    await self.bootstrap_memory_cloud(
                        passphrase_provider=_kc_provider, quiet=True)
                else:
                    await self.bootstrap_memory_cloud(passphrase_provider=_kc_provider)
                _logger.info("_try_silent_memory_unlock: silent reactivation succeeded")
                return True
            except Exception as exc:
                if sync.is_configured:
                    # The key loaded before a later step failed: Memory Sync
                    # is usable, so hand the key on and say what failed.
                    _logger.warning(
                        "_try_silent_memory_unlock: unlocked, but bootstrap "
                        "did not finish: %s", exc
                    )
                    self._propagate_memory_key_material()
                    return True
                # Network/backend error — passphrase WAS valid; keep the
                # credential and retry on the next launch / section open.
                _logger.warning(
                    "_try_silent_memory_unlock: transient bootstrap failure "
                    "(passphrase valid): %s; will retry later", exc
                )
                return False
        except Exception as exc:
            _logger.warning(
                "_try_silent_memory_unlock: keychain check failed: %s", exc
            )
            return False

    async def _reactivate_memory_sync(self) -> None:
        """Startup SILENT reactivation of Memory Sync (no modal).

        Runs as a background worker from ``on_mount``, after a login and after
        a vault unlock. Only attempts the non-intrusive unlocks: a key kept in
        the vault, or the keychain-based passphrase unlock. It NEVER opens a
        passphrase modal on boot. When the user has not opted into "Remember
        on this device" (or the credential is stale/expired), Memory Sync
        simply stays dormant until the user opens a memory section, at which
        point :meth:`prompt_memory_sync_unlock` offers the unlock modal in
        context.

        Early-returns quickly when reactivation is not applicable so there is
        no startup cost for users who never set up Memory Sync. Free users
        (no ``memory_sync`` entitlement) never reach the unlock path at all.

        Single flight: the three triggers (start, login, vault unlock) share
        one run, so none of them locks a service another one just unlocked.
        A failure is logged, never raised: this must not end the app.
        """
        sync = getattr(self, "memory_sync_service", None)
        if sync is None:
            return
        if sync.is_configured:
            self._propagate_memory_key_material()
            return
        task = getattr(self, "_memory_reactivation_task", None)
        if task is None or task.done():
            task = asyncio.ensure_future(self._reactivate_memory_sync_once())
            task.add_done_callback(_note_memory_reactivation_outcome)
            self._memory_reactivation_task = task
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError:
            # Replaced by another unlock in the same worker group; the shared
            # run goes on without this worker.
            logger.info("Memory Sync start-up unlock handed over to a newer unlock")
            raise

    async def _reactivate_memory_sync_once(self) -> None:
        try:
            await self._reactivate_memory_unlock()
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - start-up must never end the app
            logger.info("Memory Sync start-up unlock failed (%s)", type(exc).__name__)

    async def _reactivate_memory_unlock(self) -> None:
        trigger = _memory_unlock_trigger(self)
        if trigger is None:
            return
        if trigger == "enrolled" and not self._memory_marker_says_vault():
            # A passphrase account with a key file: today's path, no new call.
            await self._try_silent_memory_unlock(quiet=True)
            return
        if await self._unlock_memory_from_custody():
            return
        # A passphrase account: only the remembered passphrase may help.
        await self._try_silent_memory_unlock(quiet=True)

    def _memory_marker_says_vault(self) -> bool:
        custody = getattr(self, "memory_key_custody", None)
        if custody is None:
            return False
        try:
            return bool(custody.marker_says_vault(getattr(self.auth_service, "user_id", None)))
        except Exception:  # noqa: BLE001 - an unreadable marker is no marker
            return False

    async def _unlock_memory_from_custody(self) -> bool:
        """Unlock from a vault-held key; never from a lookup at the service.

        Asks the custody first (local facts, no lookup for an account with no
        key) and starts the shared bootstrap only for a key it can load.
        Returns ``True`` when Memory Sync ended up unlocked or nothing more can
        be done quietly (the key is in a vault this device cannot open, or
        there is no key). ``False`` means a passphrase key file may still
        unlock it: the caller follows the remembered passphrase.
        """
        from servonaut.services.memory.interfaces import VaultCustodyLocked
        from servonaut.services.memory.key_custody import ResolutionKind

        sync = self.memory_sync_service
        resolution = await self._resolve_custody_quietly()
        has_key_file = sync.is_enrolled_locally()
        if resolution is None or resolution.kind is ResolutionKind.UNAVAILABLE:
            return not has_key_file
        if resolution.kind is ResolutionKind.VAULT_LOCKED:
            # The Memory Sync screen explains the state; start-up stays quiet.
            logger.info("Memory Sync key is kept in the vault; the vault is locked here")
            return True
        if resolution.kind is not ResolutionKind.VAULT_KEY:
            return not has_key_file
        try:
            await self.bootstrap_memory_cloud(
                passphrase_provider=_no_passphrase_at_startup, quiet=True)
        except _PassphraseCustodyNeeded:
            return False
        except VaultCustodyLocked:
            logger.info("Memory Sync key is kept in the vault; the vault is locked here")
            return True
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - the remembered passphrase may still work
            if sync.is_configured:
                self._propagate_memory_key_material()
                await self._after_memory_unlock()
                return True
            logger.info("Memory Sync start-up unlock did not finish: %s", exc)
            return False
        await self._after_memory_unlock()
        return True

    async def prompt_memory_sync_unlock(self) -> None:
        """Unlock Memory Sync when the user opens a memory section.

        Called from the memory screens' ``on_mount`` (e.g. the fleet memory
        view) — NOT on app boot — so the passphrase modal only appears in the
        context the user navigated to.  Tries a silent keychain unlock first
        (covers the transient-failure-on-boot case), then falls back to the
        ``PassphraseEnrolModal`` in unlock mode.

        No-op when sync is already active, the user is not enrolled on this
        device, lacks the ``memory_sync`` entitlement, or already declined the
        prompt earlier this session.  A cancel is NOT an error — it just leaves
        sync dormant until the user explicitly unlocks from the Memory Sync
        screen.
        """
        sync = getattr(self, "memory_sync_service", None)
        if sync is None:
            return
        if sync.is_configured:
            # Already unlocked: make sure sharing and the reader have the key.
            self._propagate_memory_key_material()
            return
        # Don't nag: if the user dismissed the prompt this session, stay quiet.
        if getattr(self, "_memory_sync_prompt_skipped", False):
            return
        if not await self._memory_unlock_applies():
            return

        # Silent path first (also re-tries a transient boot failure).
        if await self._try_silent_memory_unlock():
            return
        if sync.is_configured:
            return
        await self._unlock_memory_sync_with_prompt()

    async def _unlock_memory_sync_with_prompt(self) -> None:
        """Ask for the passphrase until it unlocks Memory Sync or the user cancels.

        A wrong passphrase says so and opens the prompt again. Any other
        failure is reported with its reason, and the next visit to a memory
        section asks again. A cancel leaves sync dormant for this session.
        """
        from servonaut.services.memory.interfaces import VaultCustodyLocked
        from servonaut.services.memory.sync_errors import (
            WRONG_PASSPHRASE_MESSAGE,
            describe_sync_error,
            is_wrong_passphrase,
        )

        while True:
            try:
                await self.bootstrap_memory_cloud()
            except _PassphraseCustodyNeeded:
                # Joined a start-up run that found a passphrase account after
                # all: it is over, so the next round asks with the dialog.
                continue
            except VaultCustodyLocked as exc:
                # A vault key never gets a passphrase dialog.
                logger.info("prompt_memory_sync_unlock: key is kept in the vault, which is locked here")
                self._notify_vault_custody_locked(exc)
                return
            except RuntimeError:
                # User cancelled the modal — leave sync dormant, no error toast.
                self._memory_sync_prompt_skipped = True
                logger.info(
                    "prompt_memory_sync_unlock: user cancelled passphrase prompt; "
                    "sync stays dormant"
                )
                self.notify(
                    tr("Memory Sync locked — open Memory Sync to unlock."),
                    severity="information",
                    timeout=5,
                )
                return
            except Exception as exc:
                if not is_wrong_passphrase(exc):
                    logger.warning("prompt_memory_sync_unlock: unlock failed: %s", exc)
                    self.notify(
                        describe_sync_error(exc, failure_prefix=tr("Could not unlock Memory Sync")),
                        severity="error",
                        timeout=8,
                        markup=False,
                    )
                    return
                if os.environ.get(MEMORY_PASSPHRASE_ENV):
                    # No dialog to reopen: asking again would reuse the same passphrase.
                    self.notify(
                        tr(
                            "The passphrase in {variable} does not unlock Memory Sync.",
                            variable=MEMORY_PASSPHRASE_ENV,
                        ),
                        severity="error",
                        timeout=8,
                        markup=False,
                    )
                    return
                logger.info("prompt_memory_sync_unlock: wrong passphrase; asking again")
                self.notify(WRONG_PASSPHRASE_MESSAGE, severity="error", timeout=6, markup=False)
                continue
            await self._after_memory_unlock()
            self.notify(tr("Memory Sync unlocked."), severity="information", timeout=4)
            return

    def _refresh_fleet_auto_scan_loop(self) -> None:
        """Re-evaluate the fleet auto-scan loop after the config flag changes.

        Analogous to ``_refresh_memory_sync_loop``.  Reads the current config
        and either spawns the loop (when both ``enabled`` and
        ``auto_scan_enabled`` are True) or cancels the running worker group
        promptly so the loop stops within one asyncio tick rather than waiting
        up to ``auto_scan_interval_seconds``.

        Called by ``FleetMemoryScreen.action_toggle_auto_scan`` after persisting
        the new flag, and by ``MemoryPanel.persist`` so toggling auto-scan in
        Settings starts/stops the loop immediately.
        """
        cfg = self.config_manager.get().memory
        if cfg.enabled and cfg.auto_scan_enabled:
            self._start_fleet_auto_scan_loop()
        else:
            try:
                self.workers.cancel_group(self, "memory_auto_scan")
            except Exception:  # noqa: BLE001
                pass

    def _signed_in_team_service(self):
        """The team service while signed in, else None (no team rules are fetched)."""
        auth = self.auth_service
        if self.team_service is None or auth is None or not auth.is_authenticated:
            return None
        return self.team_service

    def refresh_team_policies(self, teams=None) -> None:
        """Fetch the agent rules of *teams* (team-list rows; None: every team) in the background.

        The refresher then fetches them again each time they are due.
        """
        if self.team_policy is None:
            return
        self.run_worker(
            self.team_policy.refresh(teams),
            name="team_policy_refresh",
            group="team_policy",
            exclusive=True,
            exit_on_error=False,
        )

    def _start_fleet_auto_scan_loop(self) -> None:
        """Spawn the background fleet auto-scan loop as a worker.

        No-op when ``config.memory.auto_scan_enabled`` is ``False`` or when
        either ``memory_service`` or ``fleet_scan_service`` is unavailable.
        The worker waits a short startup grace before the first scan (so the
        instance list can populate) and then catches up immediately if the
        interval has already elapsed since the persisted last run — safe to
        call in ``on_mount`` regardless of instance-list readiness.

        The worker group ``memory_auto_scan`` is exclusive and distinct from
        ``memory_refresh`` and ``memory_sync_background`` so cancelling one
        loop does not tear down the others.
        """
        cfg = self.config_manager.get().memory
        if not (cfg.enabled and cfg.auto_scan_enabled):
            return
        if self.fleet_scan_service is None or self.memory_service is None:
            return
        # Seed the in-memory marker from disk so the Fleet Memory countdown is
        # correct from the first render, before the loop's first cycle.
        try:
            from servonaut.services.memory import scan_state
            self._fleet_auto_scan_last_run = scan_state.read_last_run()
        except Exception:  # noqa: BLE001
            pass
        self.run_worker(
            self._fleet_auto_scan_loop(),
            name="fleet_auto_scan_loop",
            group="memory_auto_scan",
            exclusive=True,
        )

    async def _fleet_auto_scan_loop(self) -> None:
        """Long-running background fleet auto-scan coroutine.

        Reliability model — the last-run timestamp is persisted to disk
        (``services/memory/scan_state``) so the schedule survives the frequent,
        short-lived sessions typical of a TUI.  The loop:

        1. Waits a short startup grace so the instance list can populate and
           rapid relaunches don't hammer the fleet.
        2. If the interval has already elapsed since the persisted last run
           (or there is none), runs a catch-up scan *immediately* — rather
           than sleeping a full interval first, which with a 24 h default
           meant the scan never ran for users who never keep the app open
           that long.
        3. Otherwise sleeps only the remaining time, then scans.
        4. Between cycles sleeps a full interval; when a cycle is skipped
           because the instance list hasn't loaded yet it retries after the
           grace instead of burning a whole interval.

        Re-reads config before every cycle so operators can disable the loop
        without a restart.  Per-cycle exceptions are logged and swallowed so
        the loop survives transient SSH failures; ``asyncio.CancelledError``
        is always re-raised.
        """
        import asyncio
        import time

        from servonaut.services.memory import scan_state

        # Defensive early-out (``_start_fleet_auto_scan_loop`` already gates):
        # never burn the startup grace when the feature is disabled on entry.
        cfg = self.config_manager.get().memory
        if not (cfg.enabled and cfg.auto_scan_enabled):
            return

        # Startup grace: let the instance list populate and absorb rapid
        # relaunches before the first scan pass.
        try:
            await asyncio.sleep(_FLEET_AUTO_SCAN_STARTUP_GRACE_SECONDS)
        except asyncio.CancelledError:
            return

        while True:
            cfg = self.config_manager.get().memory
            if not (cfg.enabled and cfg.auto_scan_enabled):
                return
            interval = max(60, cfg.auto_scan_interval_seconds)

            last_run = scan_state.read_last_run()
            if last_run > 0:
                remaining = (last_run + interval) - time.time()
                if remaining > 0:
                    # Not due yet — sleep only the remaining time, then re-loop
                    # (config is re-read at the top so a mid-wait disable takes
                    # effect on the next iteration).
                    try:
                        await asyncio.sleep(remaining)
                    except asyncio.CancelledError:
                        return
                    continue

            # Due (or never run): re-check config, then run one cycle.
            cfg = self.config_manager.get().memory
            if not (cfg.enabled and cfg.auto_scan_enabled):
                return
            ran = await self._run_fleet_auto_scan_cycle(cfg.auto_scan_stale_only)

            # A skipped cycle (instances not loaded) retries after the grace;
            # a completed cycle waits the full interval.
            next_sleep = interval if ran else _FLEET_AUTO_SCAN_STARTUP_GRACE_SECONDS
            try:
                await asyncio.sleep(next_sleep)
            except asyncio.CancelledError:
                return

    async def _run_fleet_auto_scan_cycle(self, stale_only: bool) -> bool:
        """Run one background fleet auto-scan pass and refresh the UI + state.

        Probes eligible instances via ``FleetScanService`` (routing live
        progress to whichever memory screen is mounted), then persists the
        last-run timestamp and refreshes the mounted panels.

        Returns ``True`` when a scan pass actually ran (the instance list was
        loaded and the fleet was evaluated), ``False`` when it was skipped
        because the instance list has not populated yet — the caller uses this
        to decide whether to wait a full interval or retry after the grace.
        The last-run timestamp is advanced only when a pass ran, so a skipped
        cycle never moves the schedule forward.

        ``asyncio.CancelledError`` propagates so worker cancellation unwinds
        cleanly; all other exceptions are logged and treated as a completed
        (but failed) pass so the loop backs off a full interval rather than
        hammering a fleet that is currently unreachable.
        """
        import asyncio
        import time

        from servonaut.services.memory import scan_state

        if self.fleet_scan_service is None or self.memory_service is None:
            return False
        from servonaut.services.memory.team_fold import memory_fleet_rows

        instances = memory_fleet_rows(self)
        if not instances:
            logger.debug("fleet auto-scan: instances not loaded yet; will retry")
            return False

        try:
            result = await self.fleet_scan_service.scan(
                instances,
                stale_only=stale_only,
                on_progress=self._fleet_manual_scan_progress,
            )
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("fleet auto-scan cycle failed")
            # A pass ran; a transient failure must not tighten the retry loop.
            return True

        now = time.time()
        self._fleet_auto_scan_last_run = now
        scan_state.write_last_run(now)
        self._refresh_fleet_panels_after_scan(result, quiet=True)
        return True

    # ------------------------------------------------------------------
    # App-owned manual fleet scan (survives screen navigation)
    # ------------------------------------------------------------------

    def expect_team_memory_load(self, name: str) -> None:
        """Note that the inventory load *name* was started and will settle.

        While share-keyed uploads are held, they wait for every such load:
        the shared servers and each own provider's rows, since a share's
        twin can arrive from any of them. Counted, so a load restarted by an
        exclusive worker is awaited once per start.
        """
        loads = self.__dict__.setdefault("_team_memory_loads", {})
        loads[name] = loads.get(name, 0) + 1

    def settle_team_memory_load(self, name: str) -> None:
        """Note that a load started with :meth:`expect_team_memory_load` ended
        (rows arrived, it failed, or it was cancelled)."""
        loads = self.__dict__.setdefault("_team_memory_loads", {})
        if loads.get(name, 0) > 0:
            loads[name] -= 1

    def release_team_memory_hold(self) -> None:
        """Let share-keyed memory envelopes upload once every load has settled.

        Call it after a load settled and its reconcile (if any) ended. It does
        nothing while another load of this run is still outstanding.
        """
        if any(self.__dict__.get("_team_memory_loads", {}).values()):
            return
        sync = getattr(self, "memory_sync_service", None)
        release = getattr(sync, "release_share_hold", None)
        if callable(release):
            release()

    def reconcile_team_memory(self) -> bool:
        """Fold the memory of team copies into the user's own servers.

        Runs once the team's shared servers and the user's own are listed.
        A team's copy of a server the user owns is merged into the user's
        own record without losing anything (see
        :mod:`servonaut.services.memory.team_merge`); the sync service is
        told which shares are folded so nothing is uploaded for them. The
        worker has its own group so no other memory work cancels it.

        Returns whether the merge worker was started; its end lifts the hold
        on share-keyed uploads.
        """
        from servonaut.screens._demo_resolve import real_fleet_rows

        if self.memory_service is None:
            return False
        rows = real_fleet_rows(self)
        if not rows or not any(row.get("is_shared") is True for row in rows):
            return False
        self.run_worker(
            self._do_reconcile_team_memory(rows),
            name="team_memory_merge",
            group="memory_team_merge",
            exclusive=True,
            exit_on_error=False,
        )
        return True

    async def _do_reconcile_team_memory(self, rows: list) -> None:
        from servonaut.services.memory.team_fold import absorbed_share_ids
        from servonaut.services.memory.team_merge import merge_team_copies

        sync = getattr(self, "memory_sync_service", None)
        try:
            if sync is not None:
                sync.set_folded_instance_ids(absorbed_share_ids(rows))
            report = await merge_team_copies(
                self.memory_service, sync, rows,
                absent_ids=self.__dict__.setdefault("_team_memory_absent_ids", set()),
                # As saved now, not as the memory service was built.
                answers=self.config_manager.get().memory.team_server_answer_list(),
            )
        except Exception:  # noqa: BLE001 — a failed merge leaves every copy where it was
            logger.exception("Merging team copies of server memory failed")
            return
        finally:
            self.release_team_memory_hold()
        if report.copies:
            self.notify(report.message(), markup=False)

    def start_fleet_manual_scan(
        self,
        instances: list,
        *,
        stale_only: bool,
    ) -> bool:
        """Spawn the app-owned manual fleet scan worker.

        Returns ``True`` when the worker was successfully spawned, ``False``
        when a scan is already in progress (caller should notify the user).

        The worker runs in group ``memory_manual_scan`` — a dedicated group
        distinct from ``memory_auto_scan``, ``memory_refresh``,
        ``memory_fleet``, and ``memory_sync_background`` — so it is never
        cancelled by navigation or by any other worker group.
        """
        if self._fleet_manual_scan_in_progress:
            return False
        self._fleet_manual_scan_in_progress = True
        self.run_worker(
            self._do_fleet_manual_scan(list(instances), stale_only),
            name="fleet_manual_scan",
            group="memory_manual_scan",
            exclusive=True,
        )
        return True

    async def _do_fleet_manual_scan(
        self,
        instances: list,
        stale_only: bool,
    ) -> None:
        """App-owned coroutine that drives the manual fleet scan.

        Survives screen navigation because it is a worker on the *app*, not
        on any screen.  Progress callbacks and completion hooks are routed to
        whichever ``FleetMemoryScreen`` is currently mounted via duck-typing
        — they are silent no-ops when the user has navigated elsewhere.

        On completion the current screen's ``on_fleet_manual_scan_done``
        method is called (if present) so the screen can repopulate the table,
        push the summary modal, and clear its in-progress indicator.
        """
        import asyncio as _asyncio

        try:
            fleet_scan_service = getattr(self, "fleet_scan_service", None)
            if fleet_scan_service is None:
                self.notify(tr("Fleet scan service not available."), severity="error")
                return

            result = await fleet_scan_service.scan(
                instances,
                stale_only=stale_only,
                on_progress=self._fleet_manual_scan_progress,
            )
        except _asyncio.CancelledError:
            # Worker cancelled (app quit, etc.) — exit quietly.
            logger.info("Fleet manual scan cancelled")
            return
        except Exception:
            logger.exception("Fleet manual scan crashed")
            self.notify(
                tr("Fleet scan crashed — check logs for details."),
                severity="error",
                markup=False,
            )
            return
        finally:
            self._fleet_manual_scan_in_progress = False
            # Tell the current screen (if it's a Fleet Memory screen) to
            # refresh its in-progress indicator regardless of outcome.
            screen = getattr(self, "screen", None)
            set_progress = getattr(screen, "_set_progress", None)
            if callable(set_progress):
                try:
                    set_progress("")
                except Exception:
                    pass

        # Success path: notify and hand off to the screen.
        self.notify(
            tr("Fleet scan done: {summary}.", summary=result.summary_text()),
            markup=False,
        )
        self._refresh_fleet_panels_after_scan(result, quiet=False)

    def _refresh_fleet_panels_after_scan(self, result: object, *, quiet: bool) -> None:
        """Refresh whichever memory panel is mounted after a fleet scan.

        Shared by the app-owned manual scan and the background auto-scan loop
        so both update the UI identically.  Duck-typed and exception-safe: a
        no-op when the mounted screen exposes no memory hooks.

        Args:
            result: The ``FleetScanResult`` from the completed scan.
            quiet: When ``True`` (background auto-scan) the Fleet Memory screen
                is refreshed via ``on_fleet_auto_scan_done`` — which repopulates
                the table but never pushes the summary modal, so an unattended
                cycle cannot interrupt the user with a dialog.  When ``False``
                (user-initiated scan) the ``on_fleet_manual_scan_done`` hook is
                used, which surfaces the failure summary.
        """
        screen = getattr(self, "screen", None)
        hook_name = "on_fleet_auto_scan_done" if quiet else "on_fleet_manual_scan_done"
        hook = getattr(screen, hook_name, None)
        if callable(hook):
            try:
                hook(result)
            except Exception:
                logger.exception("%s raised", hook_name)
        # Instance-list memory column derives from compute_memory_status; a
        # re-render reflects freshly-probed servers immediately.  No-op on
        # screens that don't expose it (e.g. the Fleet Memory screen).
        refresh_mem = getattr(screen, "refresh_memory_status", None)
        if callable(refresh_mem):
            try:
                refresh_mem()
            except Exception:
                logger.debug("refresh_memory_status raised", exc_info=True)

    def _fleet_manual_scan_progress(self, progress: object) -> None:
        """Route a scan progress event to the currently mounted Fleet Memory screen.

        Uses duck-typing to avoid importing the screen class (which would
        create a circular import).  The call is a safe no-op when the user
        has navigated to a different screen.
        """
        screen = getattr(self, "screen", None)
        cb = getattr(screen, "_on_scan_progress", None)
        if callable(cb):
            try:
                cb(progress)
            except Exception:
                logger.debug("_fleet_manual_scan_progress: _on_scan_progress raised", exc_info=True)

    def _announce_member_key_change(self, pending: Any) -> None:
        """Toast that a catch-up skipped a team member's changed key.

        Names the server as the instance list shows it and says where to
        confirm; never the member (demo mode must not leak a real name).
        """
        demo = bool(self.demo_mode) and self.redaction_service is not None
        rows = (self._instances_pristine if demo else self.instances) or []
        row = next((r for r in rows if isinstance(r, dict) and r.get("id") == pending.instance_id), None)
        if row:
            label = str(row.get("name") or row.get("id"))
            if demo:
                label = self.redaction_service.redact_name(label)
            message = tr(
                "A team member's memory key changed, so {server} is not shared with "
                "them yet. Confirm it in Fleet memory: select the server, then {key}.",
                server=label, key="S",
            )
        else:
            message = tr(
                "A team member's memory key changed, so a server is not shared with "
                "them yet. Confirm it in Fleet memory: select the server, then {key}.",
                key="S",
            )
        self.notify(
            message,
            severity="warning",
            markup=False,
        )

    def _propagate_memory_key_material(self) -> None:
        """Mirror keypair material from MemorySyncService onto the app.

        MemoryRetrievalService needs the unwrapped keypair, but only
        MemorySyncService knows when the user has provided their passphrase.
        This runs whenever the sync service fires its key-material listener
        (the moment a key is unwrapped, and after a rotate), after bootstrap,
        and whenever an unlock entry point finds Memory Sync already unlocked.
        """
        sync = self.memory_sync_service
        if sync is None:
            return
        material = sync.get_key_material()
        if material is None:
            return
        self._memory_key_material = material
        if self.memory_retrieval_service is not None:
            self.memory_retrieval_service.set_key_material(material)
            self.memory_retrieval_service.clear_cache()

    def _current_memory_key_material(self):
        """Memory Sync's unlocked key, read live; ``None`` while it is locked.

        Sharing reads the key through this rather than a copy, so it works as
        soon as Memory Sync is unlocked and stops when Memory Sync is locked.
        """
        sync = self.memory_sync_service
        if sync is None:
            return None
        return sync.get_key_material()

    async def _prompt_memory_passphrase(self, mode: str = "enrol") -> str:
        """Return the memory encryption passphrase.

        Checks the ``SERVONAUT_MEMORY_PASSPHRASE`` env var first (for scripted
        app sessions; the standalone MCP server and CLI never read it).
        Falls back to ``PassphraseEnrolModal`` in TUI mode with
        the appropriate ``mode`` (``"enrol"`` for first-time setup,
        ``"unlock"`` when the keypair already exists server-side).

        When the user checks "Remember on this device" in the modal AND the
        OS keychain is available, the passphrase is stored in the keychain
        and ``config.memory.sync_remember_device`` is set to ``True`` so
        the startup reactivation path can silently unlock on the next launch.

        Args:
            mode: ``"enrol"`` (default — confirm field shown) or
                ``"unlock"`` (single passphrase input). The sync service
                passes ``"unlock"`` whenever ``GET /keys/me`` returns an
                existing wrapped key.

        Returns:
            Passphrase string.

        Raises:
            RuntimeError: If the user cancels the modal.
        """
        env = os.environ.get(MEMORY_PASSPHRASE_ENV)
        if env:
            return env
        from servonaut.screens.memory_keys import PassphraseEnrolModal
        result = await self.push_screen_wait(PassphraseEnrolModal(mode=mode))
        if result is None:
            raise RuntimeError(
                f"Memory keypair {mode} cancelled by user"  # not-ui: the setup screen looks for "cancelled"
            )
        # Honor the "Remember on this device" opt-in: store the passphrase
        # in the OS keychain and flag it in config for startup reactivation.
        if result.remember:
            try:
                from servonaut.services.memory import passphrase_store
                if passphrase_store.keyring_available():
                    if passphrase_store.store_passphrase(result.passphrase):
                        import dataclasses as _dc
                        from datetime import datetime, timedelta, timezone
                        from servonaut.config.schema import DEFAULT_REMEMBER_TTL_DAYS
                        expires_at = (
                            datetime.now(timezone.utc)
                            + timedelta(days=DEFAULT_REMEMBER_TTL_DAYS)
                        ).isoformat()
                        cfg = self.config_manager.get()
                        updated_mem = _dc.replace(
                            cfg.memory,
                            sync_remember_device=True,
                            sync_remember_expires_at=expires_at,
                        )
                        self.config_manager.update(memory=updated_mem)
                        logger.info(
                            "_prompt_memory_passphrase: passphrase stored in "
                            "keychain (expires %s)", expires_at
                        )
                else:
                    # The user asked to remember but there is no secure OS
                    # keychain backend on this machine — be honest rather than
                    # silently re-prompting on every launch.
                    self.notify(
                        tr(
                            "No OS keychain available on this device — couldn't "
                            "save the passphrase. You'll be asked again next time."
                        ),
                        severity="warning",
                        timeout=7,
                    )
            except Exception as exc:
                logger.warning(
                    "_prompt_memory_passphrase: keychain store failed: %s", exc
                )
        return result.passphrase

    async def unlock_memory_sync_for_summary(self) -> bool:
        """Have Memory Sync unlocked for a hosted summary; ``True`` when it is.

        A vault key unlocks silently; a passphrase account gets the usual
        dialog; a vault key with a locked vault gets the explanation and no
        dialog. Whatever stops the unlock is reported to the user here.
        """
        sync = getattr(self, "memory_sync_service", None)
        if sync is None:
            return False
        if not sync.is_configured:
            # An explicit request, so an earlier dismissal does not apply.
            self._memory_sync_prompt_skipped = False
            await self.prompt_memory_sync_unlock()
        if sync.is_configured:
            self._propagate_memory_key_material()
            return True
        if getattr(self, "_memory_sync_prompt_skipped", False):
            return False  # the user closed the dialog; already told
        from servonaut.services.memory.interfaces import VaultCustodyLocked
        from servonaut.services.memory.sync_service import VaultUnlock

        if await sync.unlock_from_vault() is VaultUnlock.VAULT_LOCKED:
            self._notify_vault_custody_locked(VaultCustodyLocked("vault_locked"))
        else:
            self.notify(
                tr("Memory Sync is locked. Open Memory Sync to unlock it, then try again."),
                severity="warning", markup=False,
            )
        return False

    async def request_memory_passphrase(self, mode: str = "unlock") -> str:
        """Ask for the Memory Sync passphrase (the hosted-summary fall-back).

        Raises:
            RuntimeError: If the user cancels the dialog.
        """
        return await self._prompt_memory_passphrase(mode)

    def pointer_gesture_started(self) -> None:
        """Start a fresh pointer-gesture window for TextArea auto-copy."""
        changed = getattr(self, "_changed_selection_editors", None)
        if changed is not None:
            changed.clear()

    def on_mouse_down(self, _event: Any) -> None:
        """Clear pre-gesture TextArea changes when a new mouse gesture begins."""
        self.pointer_gesture_started()

    def on_text_area_selection_changed(self, event: Any) -> None:
        """Record a TextArea whose selection changed since the previous TextSelected."""
        text_area = getattr(event, "text_area", None)
        if text_area is None:
            return
        changed = getattr(self, "_changed_selection_editors", None)
        if changed is None:
            changed = weakref.WeakSet()
            self._changed_selection_editors = changed
        changed.add(text_area)

    def on_text_selected(self) -> None:
        """Auto-copy selected text to clipboard when user highlights with mouse.

        Prefer the screen selection, otherwise use only the focused
        TextArea when its selection changed since the previous TextSelected.
        Clicking elsewhere leaves an older editor selection alone.
        """
        import re
        from textual.widgets import TextArea

        changed = getattr(self, "_changed_selection_editors", None)
        changed_editors = set(changed) if changed is not None else set()
        if changed is not None:
            changed.clear()

        text = self.screen.get_selected_text()
        if not text:
            focused = self.focused
            if isinstance(focused, TextArea) and focused in changed_editors:
                text = focused.selected_text

        if not text or not text.strip():
            return

        # Strip ANSI escape codes
        clean = re.sub(r'\x1b\[[0-9;]*m', '', text).strip()
        if not clean:
            return

        from servonaut.utils.platform_utils import copy_to_clipboard
        if copy_to_clipboard(clean):
            lines = len(clean.splitlines())
            message = (
                trn("Copied {count} line", "Copied {count} lines", count=lines)
                if lines > 1
                else trn("Copied {count} char", "Copied {count} chars", count=len(clean))
            )
            self.notify(message, severity="information", markup=False)
        else:
            self.copy_to_clipboard(clean)
            self.notify(tr("Copied (via terminal)"), severity="information")

    def action_show_help(self) -> None:
        """Show help screen from any context, scrolled to the active screen's topic."""
        from servonaut.screens.help import HelpScreen, topic_for_screen
        if isinstance(self.screen, HelpScreen):
            return
        self.push_screen(HelpScreen(topic=topic_for_screen(self.screen)))

    def action_toggle_chat(self) -> None:
        """Collapse or restore this screen's chat without ending its text turn."""
        from textual.css.query import NoMatches
        from servonaut.widgets.chat_panel import ChatPanel
        if not self.screen_stack or isinstance(self.screen, ModalScreen):
            return
        try:
            panel = self.screen.query_one("#chat-panel", ChatPanel)
            if panel._collapsed:
                panel.restore_panel()
            else:
                panel.collapse_panel()
        except NoMatches:
            panel = ChatPanel()
            panel._content_focus = self.focused
            host = (
                self.screen.chat_host()
                if isinstance(self.screen, WorkspaceScreen) else self.screen
            )
            host.mount(panel)
            panel.focus_input()
        if isinstance(self.screen, WorkspaceScreen):
            self.screen.call_after_refresh(self.screen.sync_workspace_controls)

    def action_end_chat(self) -> None:
        """End only the active screen's chat, respecting operation holds."""
        from servonaut.widgets.chat_panel import ChatPanel

        if (not self.screen_stack or isinstance(self.screen, ModalScreen)
                or self._navigation_hold_reason()):
            return
        panel = next(iter(self.screen.query(ChatPanel)), None)
        if panel is not None:
            panel.close_panel()

    def _active_workspace(self) -> WorkspaceScreen | None:
        """Workspace actions only target an active pilot, never a modal."""
        if not self.screen_stack:
            return None
        if isinstance(self.screen, WorkspaceScreen) and not self._navigation_hold_reason():
            return self.screen
        return None

    def action_toggle_navigation(self) -> None:
        """Choose navigation visibility for this application session."""
        from servonaut.widgets.sidebar import Sidebar

        screen = self._active_workspace()
        if screen is None:
            return
        sidebar = screen.query_one(Sidebar)
        navigation_visible = not sidebar.display
        sidebar.exit_navigation_mode()
        self.workspace_state.navigation_visible = navigation_visible
        self.workspace_state.navigation_choice_class = screen.navigation_width_class()
        screen.apply_workspace_state()

    def action_focus_navigation(self) -> None:
        """Enter the rail explicitly, or return to the previous content widget."""
        from servonaut.widgets.sidebar import Sidebar

        screen = self._active_workspace()
        if screen is None:
            return
        sidebar = screen.query_one(Sidebar)
        if sidebar.navigation_mode:
            sidebar.exit_navigation_mode()
        else:
            sidebar.enter_navigation_mode()
        screen.call_after_refresh(screen.sync_workspace_controls)

    def action_toggle_demo(self) -> None:
        """Toggle demo mode at runtime (ctrl+shift+d).

        ON  → instantiate RedactionService, redact instances in place,
              re-render every mounted screen, notify (information).
        OFF → put the real records back into the same dicts, clear
              redaction_service so guards short-circuit, re-render, notify
              (warning — "real data restored").

        Both directions work in place, so a screen holding an instance dict
        (server actions, Files, Console …) sees the change without being
        rebuilt. Every screen on the stack then re-renders through its
        ``refresh_after_demo_toggle()`` hook; screens that show redactable
        data implement it (enforced by tests/test_demo_mode_lint.py).

        Race-safety: snapshot captured once at on_mount + re-captured on
        instance-list refresh; never mutated otherwise. Mid-stream renders
        may land mid-burst — next flush tick re-syncs. Documented.
        """
        from servonaut.services.redaction_service import RedactionService

        if self.demo_mode:
            self._restore_instances_in_place()
            self.demo_mode = False
            self.redaction_service = None
            self.notify(tr("Demo mode OFF — real data restored."), severity="warning", timeout=4)
        else:
            import copy

            if self.redaction_service is None:
                self.redaction_service = RedactionService()
            learned_names(self)  # the names the vault screens have read
            self._register_demo_account_labels()
            # The list is real while demo mode is off: it is the copy to map
            # stand-ins back to, whatever changed it since the last snapshot.
            self._instances_pristine = copy.deepcopy(self.instances)
            self._fleet_generation += 1
            self.redaction_service.register_real_ids(
                row.get("id") for row in self.instances
            )
            self.redaction_service.redact_instances(self.instances)
            self.demo_mode = True
            self.notify(
                tr(
                    "Demo mode ON — open screens redrawn; reopen any dialog or "
                    "form that was already open."
                ),
                severity="information",
                timeout=6,
            )

        self._refresh_screens_after_demo_toggle()

    def replace_instances(self, source: Optional[str], rows) -> List[dict]:
        """Make fetched *rows* the fleet's *source* slice (``None``: all of it).

        The one entry point every fetch, create and setup path uses, in or
        out of demo mode: it keeps the real records aside for
        ``connection_instance`` and lists them redacted when demo mode is on.
        """
        from servonaut.screens._demo_resolve import replace_instances

        return replace_instances(self, source, rows)

    def _restore_instances_in_place(self) -> None:
        """Refill the dicts demo mode redacted from the pre-redaction snapshot.

        ``redact_instances`` rewrites the shared dicts, so every screen that
        holds one shows fakes. Rebuilding the list would leave those screens
        on the stale fake dicts; refilling the same dicts restores every
        holder. A row with no real record is kept as it is rather than
        dropped. Must run while ``redaction_service`` still maps fake ids back.
        """
        import copy

        redaction = self.redaction_service
        pristine_by_id = {
            str(row.get("id") or ""): row for row in self._instances_pristine or []
        }
        for row in self.instances:
            shown = str(row.get("id") or "")
            real_id = redaction.real_instance_id(shown) if redaction else shown
            original = pristine_by_id.get(real_id)
            if original is None:
                logger.warning("Demo mode off: no real record for a listed row")
                continue
            row.clear()
            row.update(copy.deepcopy(original))

    def _refresh_screens_after_demo_toggle(self) -> None:
        """Re-render every screen on the stack, and its status bars.

        ``App.query`` never reaches the widgets of the screens on the stack,
        so each screen is visited explicitly, bottom to top: a suspended
        screen must be right when the user returns to it, not only the one
        on top. One failing hook must not leave the others showing stale data.
        """
        from servonaut.widgets.chat_panel import ChatPanel
        from servonaut.widgets.secret_input import SecretInput
        from servonaut.widgets.status_bar import StatusBar

        for screen in list(self.screen_stack):
            for secret in screen.query(SecretInput):
                secret.refresh_after_demo_toggle()
            for panel in screen.query(ChatPanel):
                try:
                    panel.refresh_after_demo_toggle()
                except Exception as exc:  # noqa: BLE001
                    logger.warning("Demo toggle refresh failed on the chat: %s", exc)
            hook = getattr(screen, "refresh_after_demo_toggle", None)
            if callable(hook):
                try:
                    hook()
                except Exception as exc:  # noqa: BLE001
                    logger.warning(
                        "Demo toggle refresh failed on %s: %s",
                        type(screen).__name__, exc,
                    )
            try:
                for status_bar in screen.query(StatusBar):
                    status_bar._update_display()
                screen.refresh()
            except Exception as exc:  # noqa: BLE001
                logger.debug("Demo toggle repaint skipped: %s", exc)

    def resolve_instance(self, id_or_name: str) -> Optional[dict]:
        """Case-insensitive instance lookup across all providers.

        Accepts an id, a name, or an ``account/name`` reference (see
        :mod:`servonaut.utils.instance_resolver`).

        Args:
            id_or_name: Instance reference to search for.

        Returns:
            Matching instance dict, or None if not found.

        Raises:
            AmbiguousInstanceError: The reference names several servers.
        """
        aws_instances = [i for i in self.instances if not i.get("is_custom")]
        other_instances = [i for i in self.instances if i.get("is_custom")]
        return resolve_instance_from_lists(id_or_name, aws_instances, other_instances)

    # Destinations remain available from the palette on every screen, including
    # those whose sidebar has not adopted explicit keyboard navigation yet.
    _PALETTE_NAVIGATION = (
        (tr("Go to Instances"), "nav_list",
         tr("Fleet table: every server across providers")),
        (tr("Go to Custom servers"), "nav_custom_servers",
         tr("Add, edit and remove non-cloud servers")),
        (tr("Go to Local SSH keys"), "nav_keys",
         tr("Local ~/.ssh keys, overrides and agent")),
        (tr("Go to Fleet memory"), "nav_memory",
         tr("Fleet-wide server memory")),
        (tr("Go to Config sync"), "nav_sync_config",
         tr("Push or pull your config across devices")),
        (tr("Go to Memory Sync"), "nav_memory_sync",
         tr("Encrypted server-memory backup across devices")),
        (tr("Go to Secrets"), "nav_secrets",
         tr("Secrets provider and DB-credential vault")),
        (tr("Go to Vault"), "nav_vault",
         tr("Encrypted vault identities, SSH keys and secrets")),
        (tr("Go to SSH certificates"), "nav_ca",
         tr("Team SSH certificate authority and audit")),
        (tr("Go to BW SSH vault"), "nav_bw_vault",
         tr("Bitwarden SSH-key items and the servers using them")),
        (tr("Go to Connectors"), "nav_connectors",
         tr("Find, install and update provider connectors")),
        (tr("Go to Findings"), "nav_findings",
         tr("Proactive monitoring findings across the fleet")),
        (tr("Go to Agent activity"), "nav_agent_activity",
         tr("Read-only audit log of MCP, UI chat, and proactive agent calls")),
        (tr("Go to Drift events"), "nav_drift",
         tr("Configuration drift and anomaly events")),
        (tr("Go to Memory export"), "nav_memory_export",
         tr("Signed compliance export of server memory")),
        (tr("Go to Settings"), "nav_settings",
         tr("Configuration, scan rules and AI provider")),
        (tr("Go to AWS manage"), "nav_aws_manage",
         tr("Create, start, stop, reboot and terminate EC2 instances")),
        (tr("Go to AWS object storage"), "nav_aws_s3",
         tr("S3 buckets and objects")),
        (tr("Go to CloudWatch"), "nav_cloudwatch",
         tr("CloudWatch log groups and events")),
        (tr("Go to IP ban manager"), "nav_ip_ban",
         tr("Ban IPs via WAF, security groups or NACLs")),
        (tr("Go to CloudTrail"), "nav_cloudtrail",
         tr("AWS API activity and events")),
        (tr("Go to OVH manage"), "nav_ovh_manage",
         tr("Create, start, stop, reboot and delete OVH instances")),
        (tr("Go to OVH DNS zones"), "nav_ovh_dns",
         tr("OVH DNS zones and records")),
        (tr("Go to OVH IP management"), "nav_ovh_ips",
         tr("OVH IP blocks and failover IPs")),
        (tr("Go to OVH block storage"), "nav_ovh_storage",
         tr("OVH block storage volumes")),
        (tr("Go to OVH billing"), "nav_ovh_billing",
         tr("OVH invoices and consumption")),
        (tr("Go to OVH SSH keys"), "nav_ovh_ssh_keys",
         tr("SSH keys on OVH cloud projects")),
        (tr("Go to OVH object storage"), "nav_ovh_s3",
         tr("OVH Object Storage buckets")),
        (tr("Go to Hetzner manage"), "nav_hetzner_manage",
         tr("Create, start, stop, reboot and delete Hetzner servers")),
        (tr("Go to Hetzner networks"), "nav_hetzner_networks",
         tr("Manage private networks, subnets, routes and server attachments")),
        (tr("Go to Hetzner Robot"), "nav_hetzner_robot",
         tr("Inspect Robot dedicated servers and review resets")),
        (tr("Go to Hetzner SSH keys"), "nav_hetzner_ssh_keys",
         tr("Hetzner project SSH keys")),
        (tr("Go to Hetzner object storage"), "nav_hetzner_s3",
         tr("Hetzner Object Storage buckets")),
        (tr("Go to Account"), "nav_login",
         tr("Sign in to your Servonaut account")),
        (tr("Go to Teams"), "nav_teams",
         tr("Team members and shared access")),
        (tr("Go to Report a bug"), "nav_bug_report",
         tr("Send a bug report after reviewing what it contains")),
    )

    def get_system_commands(self, screen):
        """Textual command palette entries: built-ins, navigation, settings, and quick tasks."""
        from textual.app import SystemCommand
        from servonaut.screens.settings.registry import PANELS, with_connector_pages
        from servonaut.widgets.sidebar import Sidebar, _aws_switched_on, is_nav_route_visible

        yield from map(built_in_command, super().get_system_commands(screen))
        if (self._transfers_active() and type(screen).__name__ != "FilesScreen"
                and not isinstance(screen, ModalScreen)):
            yield SystemCommand(
                tr("Show transfers"), tr("Open Files with the transfer queue"),
                self._show_transfers,
            )
        if (not isinstance(screen, ModalScreen) and not self._navigation_hold_reason()
                and screen.query("#chat-panel")):
            yield SystemCommand(
                tr("End chat"),
                tr("End this chat and stop its reply, even when collapsed ({key})", key="F3"),
                self.action_end_chat,
            )
        if isinstance(screen, WorkspaceScreen) and not self._navigation_hold_reason():
            yield SystemCommand(
                tr("Toggle navigation"), tr("Show or hide the navigation pane"),
                self.action_toggle_navigation,
            )
            yield SystemCommand(
                tr("Focus navigation"),
                tr("Move to navigation; {key} returns to content", key="Esc"),
                self.action_focus_navigation,
            )
            if self.apt_upgrade_state is not None and self.apt_upgrade_state.restart_version:
                yield SystemCommand(
                    tr("Restart Servonaut"), tr("Close this window and start the installed version"),
                    self.request_apt_restart,
                )

        aws_on = _aws_switched_on(self)

        for title, target_id, help_text in self._PALETTE_NAVIGATION:
            if not is_nav_route_visible(self, target_id):
                continue
            yield SystemCommand(
                title,
                help_text,
                lambda target=target_id: self.post_message(Sidebar.NavigationRequested(target)),
            )

        if not isinstance(screen, ModalScreen) and not self._navigation_hold_reason():
            from servonaut.screens.hetzner_manager import HetznerManagerScreen

            if isinstance(screen, HetznerManagerScreen):
                yield from screen.project_workspace_commands()
            for spec in with_connector_pages(PANELS, self):
                kw = trc("between items of a list", ", ").join(spec.keywords[:5])
                desc = f"{spec.group} — {kw}" if kw else spec.group
                yield SystemCommand(
                    tr("Settings: {category}", category=spec.title),
                    desc,
                    lambda pid=spec.id: self.open_settings_screen(pid),
                )
            yield SystemCommand(
                tr("Add custom server"),
                tr("Open Custom servers and start adding a new host"),
                self._open_add_custom_server,
            )
            yield SystemCommand(
                tr("Scan all servers for keywords"),
                tr("Run configured keyword scans across all running servers"),
                self._run_global_scan,
            )
            if aws_on:
                yield SystemCommand(
                    tr("Launch AWS EC2 instance"),
                    tr("Open the EC2 instance launch wizard"),
                    self._open_aws_create_wizard,
                )
            if self.provider_available("hetzner"):
                yield SystemCommand(
                    tr("Create Hetzner Cloud server"),
                    tr("Open the Hetzner server creation wizard"),
                    self._open_hetzner_create_wizard,
                )
            if self.provider_available("ovh"):
                yield SystemCommand(
                    tr("Create OVH Public Cloud instance"),
                    tr("Open the OVH instance creation wizard"),
                    self._open_ovh_create_wizard,
                )

        # The sidebar's relay indicator opens this on a click; the palette
        # makes it reachable from the keyboard too.
        from servonaut.widgets.relay_indicator import open_relay_status

        yield SystemCommand(
            tr("Relay status"),
            tr("MCP relay connection: its state, restart and stop"),
            lambda: open_relay_status(self),
        )

    def _open_add_custom_server(self) -> None:
        if self._refuse_navigation():
            return
        from servonaut.screens.custom_servers import CustomServersScreen

        self.switch_screen(CustomServersScreen(open_add_form=True))

    def _open_aws_create_wizard(self) -> None:
        if self._refuse_navigation():
            return
        from servonaut.screens.aws_create import AWSCreateScreen

        self.push_screen(AWSCreateScreen())

    def _open_hetzner_create_wizard(self) -> None:
        if self._refuse_navigation():
            return
        from servonaut.screens.hetzner_create import HetznerCreateScreen

        self.push_screen(HetznerCreateScreen())

    def _open_ovh_create_wizard(self) -> None:
        if self._refuse_navigation():
            return
        from servonaut.screens.ovh_cloud_create import OVHCloudCreateScreen

        self.push_screen(OVHCloudCreateScreen())

    def reload_user_themes(self) -> LoadResult:
        """Scan the themes folder again and show the active theme as it now reads.

        An edited file replaces its old version and a deleted one disappears;
        if the active theme's file is gone the default takes over.
        """
        previous = set(self.user_themes)
        result = self._register_user_themes()
        self._reapply_theme_after_reload(previous)
        return result

    def reserved_theme_names(self) -> Set[str]:
        """Names a user theme may not take: every registered theme that is not a user's."""
        return set(self.available_themes) - set(self.user_themes)

    def _register_user_themes(self) -> LoadResult:
        """Scan the themes folder and register what it holds."""
        try:
            result = load_user_themes(reserved=self.reserved_theme_names())
        except Exception:  # noqa: BLE001 - a theme file must never stop the app
            logger.exception("Scanning the themes folder failed")
            result = LoadResult()
        self.apply_user_themes(result)
        return result

    def apply_user_themes(self, result: LoadResult) -> None:
        """Register the valid themes of a scan; the rest are listed in ``user_theme_errors``.

        The scan itself (:func:`load_user_themes`) can run off the main thread;
        only this registration has to happen on it.
        """
        for name in self.user_themes:
            self.unregister_theme(name)
        for loaded in result.themes:
            self.register_theme(loaded.theme)
        self.user_themes = {loaded.theme.name: loaded for loaded in result.themes}
        self.user_theme_errors = result.errors

    def finish_theme_reload(self, previous: Set[str]) -> None:
        """Show the active theme as its file now says, after :meth:`apply_user_themes`."""
        self._reapply_theme_after_reload(previous)

    def _reapply_theme_after_reload(self, previous: Set[str]) -> None:
        """Show the active theme as its file now says, or the default if it is gone."""
        active = self.theme
        if active in self.available_themes:
            if active in previous or active in self.user_themes:
                self._match_ansi_palette(active)
                self._watch_theme(active)  # Textual's own re-apply of the registered colours
            return
        if active in previous:
            self.theme = resolve_theme_name(active, self.available_themes)

    def _apply_configured_theme(self, configured: str) -> None:
        """Switch to the saved theme; TEXTUAL_THEME still wins for one run."""
        if os.environ.get("TEXTUAL_THEME"):
            self._match_ansi_palette(self.theme)
            return
        self.theme = resolve_theme_name(configured, self.available_themes)

    def watch_theme(self, theme_name: str) -> None:
        """Remember a theme picked anywhere: Settings or the command palette."""
        self._match_ansi_palette(theme_name)
        manager = self.config_manager
        if manager is None:  # still starting up
            return
        if resolve_theme_name(manager.get().theme, self.available_themes) == theme_name:
            return
        try:
            manager.update(theme=theme_name)
        except OSError as e:  # the theme still applies for this session
            logger.warning("Could not save the theme: %s", e)

    def _match_ansi_palette(self, theme_name: str) -> None:
        """Draw ANSI colours (Rich text, command output) in the theme's own hues."""
        user_theme = self.user_themes.get(theme_name)
        if user_theme is not None:
            self.ansi_theme_dark = self.ansi_theme_light = user_theme.ansi
        elif is_servonaut_theme(theme_name):
            self.ansi_theme_dark, self.ansi_theme_light = SERVONAUT_ANSI_DARK, SERVONAUT_ANSI_LIGHT
        else:
            self.ansi_theme_dark, self.ansi_theme_light = self._textual_ansi_themes

    def real_instance_id(self, instance_id: str) -> str:
        """The real id behind a demo-mode fake; identity outside demo mode."""
        if not instance_id or not self.demo_mode or self.redaction_service is None:
            return instance_id
        return self.redaction_service.real_instance_id(instance_id)

    def has_real_record(self, instance: dict) -> bool:
        """False only in demo mode, for a row whose real server is unknown."""
        if not instance or not self.demo_mode or self.redaction_service is None:
            return True
        real_id = self.redaction_service.real_instance_id(str(instance.get("id") or ""))
        return any(
            str(row.get("id") or "") == real_id for row in self._instances_pristine or []
        )

    def connection_instance(self, instance: dict) -> dict:
        """The pristine record behind a (possibly demo-redacted) instance row.

        Demo mode redacts ``app.instances`` in place so every rendering site
        is covered without a guard. The price is that the same dict feeds
        SSH/SCP command assembly, log probes, memory probes and storage keys.
        Screens keep the redacted dict for everything they render and hand
        THIS to anything that opens a connection or keys a store. Outside
        demo mode it is the same dict; in demo mode it is a copy of the
        snapshot taken before redaction, found by the row's fake id.
        """
        if not instance or not self.demo_mode or self.redaction_service is None:
            return instance
        import copy
        real_id = self.redaction_service.real_instance_id(str(instance.get("id") or ""))
        for pristine in self._instances_pristine or []:
            if str(pristine.get("id") or "") == real_id:
                return copy.deepcopy(pristine)
        logger.warning("Demo mode: no real record behind a listed row")
        return instance

    def _navigation_hold_reason(self) -> str | None:
        for screen in reversed(self.screen_stack):
            check = getattr(screen, "navigation_hold_reason", None)
            if callable(check) and (reason := check()):
                return reason
        return None

    def _refuse_navigation(self) -> bool:
        reason = self._navigation_hold_reason()
        if reason is None:
            return False
        self.notify(reason, severity="warning", markup=False)
        return True

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        if action == "quit_from_content":
            workspace = self._active_workspace()
            if workspace is not None and workspace.navigation_focused:
                return False
        if action == "end_chat":
            return bool(
                self.screen_stack and not isinstance(self.screen, ModalScreen)
                and not self._navigation_hold_reason()
                and self.screen.query("#chat-panel")
            )
        if action in {"toggle_navigation", "focus_navigation"}:
            return self._active_workspace() is not None
        if (
            action in {"quit", "quit_from_content", "command_palette"}
            and self._navigation_hold_reason()
        ):
            return False
        if _is_generic_framework_action(action, parameters):
            return False
        return super().check_action(action, parameters)

    async def action_quit_from_content(self) -> None:
        """Use the ordinary quit path for the unmodified content shortcut."""
        await self.action_quit()

    async def _broker_event(self, event_name: str, event: Any, default_namespace: Any) -> bool:
        """Run a click action from drawn text only when its widget draws that action.

        Text from outside the app can reach a widget that reads markup, and the
        action in its style would run on a click. See ``utils.click_policy``.
        """
        style = getattr(event, "style", None)
        if style is None:
            return False
        try:
            _modifiers, action = extract_handler_actions(event_name, style.meta)
        except NoHandler:
            return False
        if not click_action_allowed(action, default_namespace):
            return False
        return await super()._broker_event(event_name, event, default_namespace)

    def open_url(self, url: str, *, new_tab: bool = True) -> None:
        """Open a web address; a link may name any scheme, only http/https are opened."""
        if not is_web_url(url):
            self.notify(tr("Only web links (http/https) can be opened."), severity="warning", markup=False)
            return
        super().open_url(url, new_tab=new_tab)

    async def run_action(
        self,
        action: Any,
        default_namespace: Any = None,
        namespaces: Any = None,
    ) -> bool:
        """Run *action* unless it is a framework action the app never uses.

        Actions can be started by anything that reaches a widget's text, not
        only by key bindings, so the check covers every target (``app``,
        ``screen``, ``focused`` or the widget itself) and both forms an
        action arrives in: a string, or the parsed tuple a Rich-markup link
        produces.
        """
        if self._is_generic_action(action, default_namespace, namespaces):
            return False
        return await super().run_action(action, default_namespace, namespaces)

    def _is_generic_action(
        self, action: Any, default_namespace: Any, namespaces: Any,
    ) -> bool:
        try:
            _target, name, params = self._parse_action(
                action, self if default_namespace is None else default_namespace, namespaces,
            )
        except Exception:  # noqa: BLE001 - the framework reports malformed actions itself
            return False
        return _is_generic_framework_action(name, params)

    def _show_transfers(self) -> None:
        from servonaut.screens.server_tools import open_files

        instance = self.transfer_manager.latest_active_instance()
        if instance is not None:
            open_files(self, instance, show_transfers=True)

    def _transfers_active(self) -> bool:
        manager = self.transfer_manager
        return manager is not None and manager.has_active()

    async def action_quit(self) -> None:
        if self._refuse_navigation():
            return
        if (self._transfers_active() or self._reset_waits()) and not getattr(self, "_quit_confirmed", False):
            self._ask_before_quit()
            return
        requested_exit = getattr(self, "_macos_update_quit_code", None)
        if requested_exit is None:
            await super().action_quit()
        else:
            self.exit(return_code=requested_exit)

    def _reset_waits(self) -> bool:
        """Whether an identity reset waits for its e-mail; quitting drops its keys."""
        from servonaut.screens import _vault_reset_wait

        return _vault_reset_wait.running(self)

    def _ask_before_quit(self) -> None:
        from servonaut.screens.confirm_action import ConfirmActionScreen
        from servonaut.widgets.transfer_queue_panel import queued_text

        if isinstance(self.screen, ConfirmActionScreen):
            return
        unfinished: list[str] = []
        if self._transfers_active():
            summary = self.transfer_manager.summary()
            unfinished = [
                text for count, text in (
                    (summary.running, trn("{count} running", "{count} running", count=summary.running)),
                    (summary.queued, queued_text(summary)),
                ) if count
            ]
        said, consequences, title = [], [], tr("Quit while a reset waits")
        if unfinished:
            title = tr("Quit with unfinished transfers")
            said.append(tr(
                "Transfers are not finished: {transfers}. Quit and stop them?", transfers=" · ".join(unfinished)))
            consequences.append(tr("Stop every running and queued transfer"))
        if self._reset_waits():
            said.append(tr(
                "A vault identity reset waits for its e-mail. If you quit, confirm it anyway, then choose Recover "
                "and enter your new recovery key."))
            consequences.append(tr("Drop the keys of your new vault identity held here"))

        async def _answer(confirmed: Optional[bool]) -> None:
            if not confirmed:
                return
            self._quit_confirmed = True
            try:
                await self.action_quit()
            finally:
                self._quit_confirmed = False

        self.push_screen(
            ConfirmActionScreen(
                title=title,
                description="\n\n".join(said),
                consequences=consequences,
                confirm_text="quit",  # not-ui: typed to confirm
                action_label=tr("Quit"),
                severity="warning",
            ),
            callback=_answer,
        )

    async def _acknowledge_macos_startup(self) -> None:
        from servonaut.updates.macos_install import acknowledge_startup, consume_result, sweep_startup

        await asyncio.to_thread(acknowledge_startup, self.runtime_layout)
        result = await asyncio.to_thread(consume_result, self.runtime_layout)
        if result:
            self.notify(result, severity="warning", markup=False)
        self.run_worker(asyncio.to_thread(sweep_startup, self.runtime_layout), group="macos_startup", exit_on_error=False)

    def can_install_macos_update(self) -> bool:
        return (
            sys.platform == "darwin" and self.client_kind == "desktop" and self.update_service.macos_install_offered
        )

    def request_macos_install(self, progress: Callable[[bool], None] | None = None) -> None:
        """Wait for confirmation before preparing a normal quit and replacement."""
        if self._update_in_progress or not self.can_install_macos_update() or self._refuse_navigation():
            return
        from servonaut.screens.snapshot_manager import ConfirmModal

        def accepted(confirmed: bool) -> None:
            if confirmed:
                self.run_worker(
                    self._install_macos_after_confirmation(progress), group="macos_update", exit_on_error=False,
                )

        self.push_screen(ConfirmModal(
            tr("Install on quit"),
            tr("Servonaut will close to install the update. Save your work before continuing."),
        ), accepted)

    async def _install_macos_after_confirmation(self, progress: Callable[[bool], None] | None = None) -> None:
        from servonaut.runtime import RuntimeCapabilityError
        from servonaut.updates.macos_install import (
            INSTALL_QUIT_CODE, Installation, MacUpdateError, discard_quit_request, request_on_quit,
        )

        if self._refuse_navigation():
            return

        async def prepare() -> tuple[bool, str]:
            def download():
                installation = Installation.from_runtime(self.runtime_layout)
                if installation is None:
                    raise MacUpdateError("This installation needs a guided update.")  # not-ui: replaced by the message below
                installation.validate_offer()
                return self.update_service.stage_macos_desktop_update()

            if progress is not None:
                progress(True)
            try:
                staged = await asyncio.to_thread(download)
            except (OSError, RuntimeCapabilityError, MacUpdateError, KeyError, ValueError):
                return False, tr("Automatic installation is unavailable. Use Download and install in Updates.")
            finally:
                if progress is not None:
                    progress(False)
            if self._refuse_navigation():
                return False, ""
            request_on_quit(self.runtime_layout, staged)
            self._macos_update_quit_code = INSTALL_QUIT_CODE
            try:
                await self.action_quit()
            finally:
                self._macos_update_quit_code = None
                if self.return_code != INSTALL_QUIT_CODE:
                    discard_quit_request(self.runtime_layout)
            return True, ""

        success, message = await self._run_upgrade_once(prepare)
        if not success and message:
            self.notify(message, severity="warning", markup=False)

    def on_app_focus(self, _event: events.AppFocus) -> None:
        self._queue_apt_upgrade_check()

    def _queue_apt_upgrade_check(self) -> None:
        if self._apt_monitor is None or self._apt_checking or self._apt_restart_pending:
            return
        self._apt_checking = True
        self.run_worker(self._check_apt_upgrade(), group="apt_upgrade", exit_on_error=False)

    async def _check_apt_upgrade(self) -> None:
        try:
            self._show_apt_upgrade(await asyncio.to_thread(self._apt_monitor.check))
        finally:
            self._apt_checking = False

    def _show_apt_upgrade(self, state: AptUpgradeState | None) -> None:
        old = self.apt_upgrade_state
        self.apt_upgrade_state = state
        if state is None:
            return
        installed = state.installed
        if state.restart_version and installed is not None:
            if installed not in self._apt_notices and installed not in self._apt_notices_pending:
                self._apt_notices_pending.add(installed)
                self.run_worker(self._notify_apt_upgrade(installed), group="apt_upgrade_notice", exit_on_error=False)
        elif state.change is AptChange.REMOVED and (old is None or old.change is not AptChange.REMOVED):
            self.notify(tr("The Servonaut package was removed."), severity="warning", markup=False)

    async def _notify_apt_upgrade(self, installed: AptBuildIdentity) -> None:
        from servonaut.services.apt_runtime import package_update_notice
        from servonaut.updates.apt import refresh_apt_status

        try:
            # Join an in-flight warm-up and recheck the installation off the UI
            # thread. An inconclusive probe leaves the notice eligible to retry.
            source = await asyncio.to_thread(refresh_apt_status, self.runtime_layout)
            state = self.apt_upgrade_state
            if not source.checked or state is None or not state.restart_version or state.installed != installed:
                return
            self._apt_notices.add(installed)
            self.notify(
                package_update_notice(
                    self.runtime_layout.product_version, installed.product_version, managed_by_apt=source.managed,
                ),
                severity="information", markup=False,
            )
        finally:
            self._apt_notices_pending.discard(installed)

    def request_apt_restart(self) -> None:
        """Ask before ending this window and start a fresh package generation."""
        state = self.apt_upgrade_state
        if self._apt_restart_pending or state is None or not state.restart_version or self._refuse_navigation():
            return
        if isinstance(self.screen, ModalScreen):
            self.notify(tr("Close the current dialog before restarting Servonaut."), severity="warning", markup=False)
            return
        from servonaut.services.apt_runtime import restart_instruction
        from servonaut.screens.snapshot_manager import ConfirmModal

        self._apt_restart_pending = True

        def accepted(confirmed: bool) -> None:
            if confirmed:
                self.run_worker(self._restart_after_apt(state.installed), group="apt_restart", exit_on_error=False)
            else:
                self._apt_restart_pending = False

        self.push_screen(ConfirmModal(
            tr("Restart Servonaut"),
            tr(
                "{question}? Save your work first. "
                "This window and its active sessions will close.",
                question=restart_instruction(self.runtime_layout.product_version, state.restart_version),
            ),
        ), accepted)

    async def _restart_after_apt(self, target: AptBuildIdentity) -> None:
        try:
            if self._refuse_navigation():
                return
            state = await asyncio.to_thread(self._apt_monitor.check, force=True)
            self._show_apt_upgrade(state)
            if state is not None and state.restart_version and state.installed == target:
                self.exit(return_code=APT_RESTART_EXIT_CODE)
            else:
                self.notify(tr("The package changed. Check Settings → Updates before restarting."), severity="warning", markup=False)
        finally:
            self._apt_restart_pending = False

    def action_command_palette(self) -> None:
        if self._refuse_navigation():
            return
        if self.use_command_palette and not CommandPalette.is_open(self):
            self.push_screen(CommandPalette.for_commands())

    def search_themes(self) -> None:
        """Show the list of themes; picking one changes the app's theme."""
        self.push_screen(CommandPalette.for_themes())

    def open_settings_screen(self, panel_id: Optional[str] = None) -> None:
        """Show Settings, opened on *panel_id* (e.g. ``"ai_provider"``) if given.

        Replaces the current view, as the sidebar's Settings entry does. When a
        Settings screen is already open, even under other screens (Help, a
        management screen), those are closed and that Settings screen switches
        category in place, so its unsaved edits and their prompt are kept.
        """
        if self._refuse_navigation():
            return
        from servonaut.screens.settings import SettingsScreen

        stack = self.screen_stack
        existing = next(
            (screen for screen in reversed(stack) if isinstance(screen, SettingsScreen)),
            None,
        )
        if existing is None:
            self.switch_screen(SettingsScreen(initial_panel=panel_id))
            return
        for _ in range(len(stack) - 1 - stack.index(existing)):
            self.pop_screen()
        if panel_id:
            existing.show_panel(panel_id)

    def on_sidebar_navigation_requested(self, message: "Sidebar.NavigationRequested") -> None:
        """Handle navigation events from the sidebar."""
        if self._refuse_navigation():
            return
        target_id = message.target_id
        if not target_id:
            return
        if isinstance(self.screen, WorkspaceScreen):
            for sidebar in self.screen.query("Sidebar"):
                sidebar.exit_navigation_mode()
            
        if target_id == "nav_list":
            from servonaut.screens.instance_list import InstanceListScreen
            self.switch_screen(InstanceListScreen())
        elif target_id == "nav_keys":
            from servonaut.screens.key_management import KeyManagementScreen
            self.switch_screen(KeyManagementScreen())
        elif target_id == "nav_memory":
            self._open_fleet_memory_tab("fleet")
        elif target_id == "nav_settings":
            from servonaut.screens.settings import SettingsScreen
            self.switch_screen(SettingsScreen())
        elif target_id == "nav_custom_servers":
            from servonaut.screens.custom_servers import CustomServersScreen
            self.switch_screen(CustomServersScreen())
        elif target_id == "nav_cloudtrail":
            from servonaut.screens.cloudtrail_browser import CloudTrailBrowserScreen
            self.switch_screen(CloudTrailBrowserScreen())
        elif target_id == "nav_ip_ban":
            from servonaut.screens.ip_ban import IPBanScreen
            self.switch_screen(IPBanScreen())
        elif target_id == "nav_cloudwatch":
            from servonaut.screens.cloudwatch_browser import CloudWatchBrowserScreen
            self.switch_screen(CloudWatchBrowserScreen())
        elif target_id == "nav_update":
            if self.apt_upgrade_state is not None and self.apt_upgrade_state.restart_version:
                self.request_apt_restart()
            else:
                self._run_update()
        elif target_id == "nav_ovh_dns":
            from servonaut.screens.ovh_dns import OVHDNSScreen
            self.switch_screen(OVHDNSScreen())
        elif target_id == "nav_ovh_ips":
            from servonaut.screens.ovh_ip_management import OVHIPManagementScreen
            self.switch_screen(OVHIPManagementScreen())
        elif target_id == "nav_ovh_storage":
            from servonaut.screens.ovh_storage import OVHStorageScreen
            self.switch_screen(OVHStorageScreen())
        elif target_id == "nav_ovh_billing":
            from servonaut.screens.ovh_billing import OVHBillingScreen
            self.switch_screen(OVHBillingScreen())
        elif target_id == "nav_ovh_ssh_keys":
            from servonaut.screens.ovh_ssh_keys import OVHSSHKeysScreen
            self.switch_screen(OVHSSHKeysScreen())
        elif target_id == "nav_login":
            from servonaut.screens.login import LoginScreen
            self.switch_screen(LoginScreen())
        elif target_id == "nav_teams":
            auth = getattr(self, 'auth_service', None)
            if not auth or not auth.has_feature("team_workspaces"):
                self.notify(
                    tr("Team management requires a Teams subscription."),
                    severity="warning",
                )
                return
            from servonaut.screens.team_management import TeamManagementScreen
            self.switch_screen(TeamManagementScreen())
        elif target_id == "nav_sync_config":
            auth = getattr(self, "auth_service", None)
            if not auth or not auth.is_authenticated:
                from servonaut.screens.login import LoginScreen
                self.notify(
                    tr("Sign in to manage config snapshots."),
                    severity="information",
                )
                self.switch_screen(LoginScreen(return_to="sync_config"))
                return
            if not auth.has_feature("config_sync"):
                self.notify(
                    tr("Config sync requires a Solo or Teams subscription."),
                    severity="warning",
                )
                return
            from servonaut.screens.snapshot_manager import SnapshotManagerScreen
            self.switch_screen(SnapshotManagerScreen())
        elif target_id == "nav_memory_sync":
            self.open_memory_sync()
        elif target_id == "nav_secrets":
            from servonaut.screens.secrets import SecretsScreen
            self.switch_screen(SecretsScreen())
        elif target_id == "nav_vault":
            from servonaut.screens.vault import VaultScreen
            self.switch_screen(VaultScreen())
        elif target_id == "nav_ca":
            from servonaut.screens.ca import CaScreen
            self.switch_screen(CaScreen())
        elif target_id == "nav_bw_vault":
            from servonaut.screens.bw_vault_manager import BwVaultManagerScreen
            self.switch_screen(BwVaultManagerScreen())
        elif target_id == "nav_findings":
            # Visible to everyone — the screen adapts (sign-in card,
            # upgrade card, or the findings inbox).
            from servonaut.screens.findings import FindingsScreen
            self.switch_screen(FindingsScreen())
        elif target_id == "nav_connectors":
            from servonaut.screens.connectors import ConnectorsScreen
            self.switch_screen(ConnectorsScreen())
        elif target_id == "nav_drift":
            self._open_fleet_memory_tab("drift")
        elif target_id == "nav_memory_export":
            self._open_fleet_memory_tab("export")
        elif target_id == "nav_agent_activity":
            from servonaut.screens.agent_activity import AgentActivityScreen
            self.switch_screen(AgentActivityScreen())
        elif target_id == "nav_bug_report":
            if self.bug_report_service is None:
                self.notify(
                    tr(
                        "Bug reporting requires httpx. Install with: {command}",
                        command="pip install 'servonaut[pro]'",  # not-ui: a command
                    ),
                    severity="warning",
                    markup=False,
                )
                return
            from servonaut.screens.bug_report import BugReportScreen
            self.push_screen(BugReportScreen())
        elif target_id == "nav_hetzner_robot":
            from servonaut.screens.hetzner_robot import HetznerRobotScreen

            self.switch_screen(HetznerRobotScreen())
        elif target_id == "nav_hetzner_manage":
            if not self.provider_available("hetzner"):
                self._say_hetzner_unavailable()
                return
            from servonaut.screens.hetzner_manager import HetznerManagerScreen
            self.switch_screen(HetznerManagerScreen())
        elif target_id == "nav_hetzner_networks":
            if not self.provider_available("hetzner"):
                self._say_hetzner_unavailable()
                return
            from servonaut.screens.hetzner_networks import HetznerNetworksScreen
            self.switch_screen(HetznerNetworksScreen())
        elif target_id == "nav_hetzner_ssh_keys":
            if not self.provider_available("hetzner"):
                self._say_hetzner_unavailable()
                return
            from servonaut.screens.hetzner_ssh_keys import HetznerSSHKeysScreen
            self.switch_screen(HetznerSSHKeysScreen())
        elif target_id == "nav_ovh_manage":
            if not self.provider_available("ovh"):
                self.notify(
                    tr(
                        "OVHcloud is not configured. Visit Settings → OVHcloud to "
                        "set up credentials."
                    ),
                    severity="warning", markup=False,
                )
                return
            from servonaut.screens.ovh_manager import OVHManagerScreen
            self.switch_screen(OVHManagerScreen())
        elif target_id == "nav_aws_manage":
            from servonaut.screens.aws_manager import AWSManagerScreen
            self.switch_screen(AWSManagerScreen())
        elif target_id in _S3_NAV_TO_PROVIDER:
            provider = _S3_NAV_TO_PROVIDER[target_id]
            svc = getattr(self, f"{provider}_object_storage_service", None)
            if svc is None:
                from servonaut.screens._provider_accounts import object_storage_problem

                self.notify(
                    object_storage_problem(self, provider) or tr(
                        "{provider} Object Storage is not configured. "
                        "Visit Settings to add credentials.",
                        provider=provider.upper(),
                    ),
                    severity="warning", markup=False,
                )
                return
            from servonaut.screens.object_storage import ObjectStorageScreen
            self.switch_screen(ObjectStorageScreen(provider=provider))
        elif target_id == "nav_quit":
            self.exit()

    def _say_hetzner_unavailable(self) -> None:
        """Say why a Hetzner page can't open."""
        from servonaut.screens._provider_accounts import hetzner_token_problem

        self.notify(
            hetzner_token_problem(self) or tr(
                "Hetzner is not configured. Visit Settings → Hetzner "
                "to set up a token."
            ),
            severity="warning", markup=False,
        )

    def open_memory_sync(self, *, push: bool = False) -> None:
        """Open standalone MemorySyncSetupScreen, refreshing if already on it."""
        from servonaut.screens.memory_sync_setup import MemorySyncSetupScreen

        screen = getattr(self, "screen", None)
        if isinstance(screen, MemorySyncSetupScreen):
            screen.refresh_state()
            return
        target = MemorySyncSetupScreen()
        if push:
            self.push_screen(target)
        else:
            self.switch_screen(target)

    def _open_fleet_memory_tab(self, tab: str) -> None:
        """Show FleetMemoryScreen on *tab*, switching tabs in place if already active."""
        from servonaut.screens.fleet_memory import FleetMemoryScreen

        screen = getattr(self, "screen", None)
        if isinstance(screen, FleetMemoryScreen):
            screen.activate_tab(tab)
            if tab == "fleet" and not getattr(screen, "_scanning", False):
                screen._launch_populate()
            return
        self.switch_screen(FleetMemoryScreen(initial_tab=tab))

    def _run_global_scan(self) -> None:
        """Confirm then run keyword scan across every server not known to be stopped."""
        from servonaut.screens.scan_confirm import GlobalScanConfirmModal
        from servonaut.services.scan_service import is_scannable

        instances = self.instances
        if not instances:
            self.notify(tr("No instances loaded. Load instances first."), severity="warning")
            return

        targets = [i for i in instances if is_scannable(i)]
        if not targets:
            self.notify(tr("No running servers to scan."), severity="warning")
            return

        def _on_confirm(confirmed: Optional[bool]) -> None:
            if not confirmed:
                return
            self.notify(
                trn(
                    "Starting keyword scan across {count} server...",
                    "Starting keyword scan across {count} servers...",
                    count=len(targets),
                ),
                severity="information",
            )
            self.run_worker(
                self._do_global_scan(),
                name="global_scan",
                group="global_scan",
                exclusive=True,
            )

        self.push_screen(GlobalScanConfirmModal(len(targets)), callback=_on_confirm)

    async def _do_global_scan(self) -> None:
        """Worker: scan every server not known to be stopped for keywords.

        Custom servers have no power state, so they are always attempted; one
        that cannot be reached is named in the summary instead of silently
        counting as "nothing found".
        """
        from servonaut.services.scan_service import ScanConnectionError, is_scannable

        instances = self.instances
        if not instances:
            self.notify(tr("No instances loaded. Load instances first."), severity="warning")
            return

        targets = [i for i in instances if is_scannable(i)]
        if not targets:
            self.notify(tr("No running servers to scan."), severity="warning")
            return

        total = len(targets)
        scanned = 0
        unreachable: List[str] = []
        for idx, instance in enumerate(targets, 1):
            name = instance.get('name') or instance.get('id', tr("unknown"))
            self.notify(
                tr("Scanning {index}/{total}: {server}...", index=idx, total=total, server=name),
                severity="information", markup=False,
            )
            try:
                # Demo mode redacts the row; connect to and key by the real one.
                results = await self.scan_service.scan_server(
                    self.connection_instance(instance),
                    self.ssh_service, self.connection_service,
                )
            except ScanConnectionError as e:
                unreachable.append(name)
                # ssh's own message names the real host and user; demo mode
                # shows only the reason category.
                reason = e.describe(redact=bool(self.demo_mode))
                self.notify(
                    tr("Could not connect to {server}: {reason}", server=name, reason=reason),
                    severity="warning", markup=False,
                )
                continue
            except Exception as e:
                # markup=False: a host-key message carries "[host]:port".
                self.notify(
                    tr("Scan failed for {server}: {error}", server=name, error=e),
                    severity="error", markup=False,
                )
                continue
            if results:
                self.keyword_store.save_results(self.real_instance_id(instance['id']), results)
                scanned += 1

        summary = trn(
            "Scan complete. {scanned}/{count} server scanned.",
            "Scan complete. {scanned}/{count} servers scanned.",
            count=total, scanned=scanned,
        )
        if unreachable:
            names = trc("between items of a list", ", ").join(unreachable)
            summary = f"{summary} {tr('Could not connect to: {servers}.', servers=names)}"
        self.notify(summary, severity="warning" if unreachable else "information", markup=False)

    async def _refresh_entitlements_on_start(self) -> None:
        """Fetch current entitlements, then redraw any open chat footer."""
        try:
            await self.auth_service.fetch_entitlements()
        except Exception as exc:  # noqa: BLE001 — a stale footer must never take the TUI down
            logger.debug("Startup entitlements refresh failed: %s", type(exc).__name__)
            return
        has_feature = getattr(self.auth_service, "has_feature", None)
        list_teams = getattr(self.auth_service, "list_teams", None)
        if (
            getattr(self.auth_service, "is_authenticated", False)
            and callable(has_feature)
            and callable(list_teams)
            and not (has_feature("personal_vault") or has_feature("team_vault"))
        ):
            try:
                await list_teams()
            except Exception as exc:  # noqa: BLE001 — startup gate refresh is best-effort
                logger.debug("Startup team refresh failed: %s", type(exc).__name__)
        from servonaut.widgets.chat_panel import ChatPanel

        refresh_gates = getattr(self, "_refresh_navigation_and_tab_gates", None)
        if callable(refresh_gates):
            refresh_gates()
        for screen in list(self.screen_stack):
            for panel in screen.query(ChatPanel):
                panel._update_quota_footer()

    async def _repair_stale_install_paths(self) -> None:
        """Repoint agent MCP entries left naming a removed install, then say so."""
        from servonaut.mcp.registration_repair import repair_on_launch

        try:
            message = await asyncio.to_thread(repair_on_launch, self.runtime_layout)
        except Exception as e:  # noqa: BLE001 — a repair must never break startup
            logger.warning("Install path repair failed: %s", e)
            return
        if message:
            self.notify(message, severity="information", timeout=20, markup=False)

    async def _check_for_update(self) -> None:
        """Check PyPI for a newer version in the background."""
        from servonaut.updates.apt import is_apt_probe_candidate, refresh_apt_status
        from servonaut.updates.layout import UpdateLayout
        from servonaut.updates.launch import refresh_ready

        if is_apt_probe_candidate(self.runtime_layout):
            try:
                apt_status = await asyncio.to_thread(refresh_apt_status, self.runtime_layout)
            except Exception as exc:  # noqa: BLE001 — incomplete evidence falls back to download guidance
                logger.debug("Background APT installation check failed: %s", exc)
                apt_status = None
            if apt_status is not None and apt_status.managed:
                return

        try:
            layout = await asyncio.to_thread(UpdateLayout.detect)
            prefs = await asyncio.to_thread(layout.store.preferences) if layout else None
        except (OSError, ValueError, RuntimeError):
            layout, prefs = None, None
        if layout is not None:
            await self._show_generation_update()
            if os.environ.get("SERVONAUT_SKIP_AUTO_APPLY") != "1":
                self.set_interval(prefs.status_poll_seconds, self._queue_generation_status)
                self.set_interval(
                    prefs.tui_refresh_interval_seconds,
                    lambda: self.run_worker(
                        asyncio.to_thread(refresh_ready, layout.store), group="update_validation",
                        exclusive=True, exit_on_error=False,
                    ),
                )
            return
        if self._rechecks_updates_while_running():
            self.update_service.add_check_observer(self._on_update_check_recorded)
            self._update_observer_active = True
            await self._recheck_for_update(0)
            return
        await self._check_legacy_update()

    def _rechecks_updates_while_running(self) -> bool:
        return (
            getattr(self.runtime_layout, "kind", None) is DistributionKind.PACKAGED_DESKTOP
            and os.environ.get("SERVONAUT_SKIP_AUTO_APPLY") != "1"
        )

    async def _recheck_for_update(self, failures: int) -> None:
        from servonaut.services.update_recheck import check_incomplete

        try:
            await asyncio.to_thread(self.update_service.check_for_update)
            incomplete = check_incomplete(self.update_service.last_check_result)
        except Exception as exc:  # noqa: BLE001 — a failed check only brings the next one forward
            logger.debug("Background update recheck failed: %s", exc)
            incomplete = True
        self._schedule_update_recheck(failures + 1 if incomplete else 0)

    def _schedule_update_recheck(self, failures: int) -> None:
        from servonaut.services.update_recheck import RecheckSchedule
        from servonaut.updates.state import Preferences

        # A frozen build has no preferences store, so the dataclass defaults are the configuration.
        delay = RecheckSchedule.from_preferences(Preferences()).next_delay(failures)
        self.set_timer(delay, lambda: self._queue_update_recheck(failures))

    def _queue_update_recheck(self, failures: int) -> None:
        # A callable, not a coroutine: a worker that never starts (the app is
        # closing, or a newer recheck replaced it) then leaves nothing unawaited.
        self.run_worker(functools.partial(self._recheck_for_update, failures), group="update_recheck",
                        exclusive=True, exit_on_error=False)

    def _on_update_check_recorded(self) -> None:
        """Bring the sidebar and notice in line with a check, whoever started it."""
        # Decide the thread up front: call_from_thread re-raises errors from the
        # callback, so catching its RuntimeError would run the callback twice.
        if getattr(self, "_loop", None) is None or self._thread_id == threading.get_ident():
            self._reconcile_update_offer()
            return
        try:
            self.call_from_thread(self._reconcile_update_offer)
        except Exception as exc:  # noqa: BLE001 — a failed redraw must not break the check
            logger.debug("Update offer reconcile failed: %s", exc)

    def _reconcile_update_offer(self) -> None:
        from servonaut.services.update_service import UpdateCheckResult

        service = self.update_service
        result = service.last_check_result
        if result is None:
            return
        if result is UpdateCheckResult.OFFLINE:
            # A network failure keeps a confirmed offer, unless the service
            # withdrew it because its manifest is no longer trusted.
            if service.latest_version is None and self._latest_version is not None:
                self._retract_update_offer()
            return
        latest = service.latest_version if result is UpdateCheckResult.UPDATE_AVAILABLE else None
        if latest is None:
            if self._latest_version is not None:
                self._retract_update_offer()
            return
        announced = getattr(self, "_announced_update", None) == latest
        self._latest_version = latest
        self._show_update_button(latest)
        if announced:
            return
        self._announced_update = latest
        self.notify(
            tr(
                "Update available: v{latest} (you have v{current})",
                latest=latest, current=service.current_version,
            ),
            severity="information",
            timeout=8,
        )

    async def _check_legacy_update(self) -> None:
        # With the check observer registered, a first find is announced there;
        # a requested check that re-finds the announced version notifies once more.
        observed = getattr(self, "_update_observer_active", False)
        before = getattr(self, "_announced_update", None)
        latest = await asyncio.to_thread(self.update_service.check_for_update)
        if latest:
            self._latest_version = latest
            self._show_update_button(latest)
            if observed and before != latest:
                return
            self.notify(
                tr(
                    "Update available: v{latest} (you have v{current})",
                    latest=latest, current=self.update_service.current_version,
                ),
                severity="information",
                timeout=8,
            )

    def _retract_update_offer(self) -> None:
        """Drop an offer a completed check no longer confirms."""
        self._latest_version = None
        self._announced_update = None
        state = getattr(self, "apt_upgrade_state", None)
        if state is not None and state.restart_version:
            return  # a pending "Restart to update" is not an offer
        from textual.widgets import Button

        for screen in self.screen_stack:
            try:
                screen.query_one("#nav_update", Button).add_class("hidden")
            except Exception:  # noqa: BLE001 — a screen without the sidebar has nothing to hide
                continue

    def _queue_generation_status(self) -> None:
        self.run_worker(self._show_generation_update(), group="update_status",
                        exclusive=True, exit_on_error=False)

    async def request_update_check(self) -> UpdateCheckOutcome:
        """Report whether a requested check started, without waiting for discovery."""
        from servonaut.updates.apt import is_apt_probe_candidate, refresh_apt_status
        from servonaut.updates.builder import queue_update_check
        from servonaut.updates.layout import UpdateLayout
        from servonaut.updates.status import read_update_status

        if os.environ.get("SERVONAUT_SKIP_AUTO_APPLY") == "1":
            return "skipped"
        if is_apt_probe_candidate(self.runtime_layout):
            try:
                apt_status = await asyncio.to_thread(refresh_apt_status, self.runtime_layout)
            except Exception as exc:  # noqa: BLE001 — incomplete evidence falls back
                logger.debug("Requested APT installation check failed: %s", exc)
                apt_status = None
            if apt_status is not None and apt_status.managed:
                return "skipped"
        try:
            layout = await asyncio.to_thread(UpdateLayout.detect)
            snapshot = await asyncio.to_thread(read_update_status, self.runtime_layout)
        except (OSError, ValueError, RuntimeError):
            return "failed"
        if layout is not None and snapshot.state != "managed_elsewhere":
            return await asyncio.to_thread(queue_update_check, layout.store, snapshot.installed_version)
        job = self._check_legacy_update()
        try:
            self.run_worker(job, group="update_check_requested", exclusive=True, exit_on_error=False)
        except RuntimeError:
            job.close()
            return "failed"
        return "queued"

    async def _show_generation_update(self) -> None:
        """Reflect the background updater's local state in a running session."""
        from servonaut.updates.status import mark_update_presented, public_version, read_update_status

        snapshot = await asyncio.to_thread(read_update_status, self.runtime_layout)
        if snapshot.state == "managed_elsewhere":
            if not getattr(self, "_legacy_generation_update", False):
                self._legacy_generation_update = True
                await self._check_legacy_update()
            return
        self._legacy_generation_update = False
        target = public_version(snapshot.target_version)
        current = public_version(snapshot.installed_version)
        if target is None or current is None or target <= current or snapshot.ready_for_other_channel:
            if getattr(self, "_last_generation_offer", None) is not None:
                self.screen.query("#nav_update").add_class("hidden")
                self._last_generation_offer = None
                self._last_generation_presentation = None
                self._latest_version = None
            return
        ready = snapshot.state == "ready"
        preparing = snapshot.state in ("offered", "building")
        offer = (snapshot.target_version, ready)
        if (ready or preparing) and getattr(self, "_last_generation_offer", None) != offer:
            self._last_generation_offer = offer
            self._latest_version = snapshot.target_version
            self._show_update_button(snapshot.target_version)
            version = snapshot.target_version
            if not ready:
                message = tr("Servonaut {version} is being prepared", version=version)
            elif snapshot.postponed_until:
                message = tr("{version} is ready and postponed", version=version)
            else:
                message = tr(
                    "{version} is ready · starts the next time you open Servonaut", version=version,
                )
            self.notify(message, markup=False)
        if (ready or preparing) and getattr(self, "_last_generation_presentation", None) != snapshot.target_version:
            if await asyncio.to_thread(mark_update_presented, snapshot.target_version):
                self._last_generation_presentation = snapshot.target_version

    def _show_update_button(self, version: str) -> None:
        """Reveal the update button on the current screen's sidebar."""
        if self.apt_upgrade_state is not None and self.apt_upgrade_state.change is not AptChange.UNCHANGED:
            return
        from textual.widgets import Button
        try:
            btn = self.screen.query_one("#nav_update", Button)
            btn.label = tr("Update to v{version}", version=version)
            btn.disabled = self._update_in_progress or self._update_worker_running()
            btn.remove_class("hidden")
        except Exception:
            pass
        self._sync_covered_sidebars()

    def _sync_covered_sidebars(self) -> None:
        """Let sidebars on screens below the current one show the offer too.

        A modal, or any screen without the update button, can be current when a
        background check finds a release; the screen underneath is still mounted.
        """
        from servonaut.widgets.sidebar import Sidebar

        for screen in self.screen_stack:
            if screen is self.screen:
                continue
            for sidebar in screen.query(Sidebar):
                sidebar._sync_update_button()

    def _update_worker_running(self) -> bool:
        return any(
            worker.name == "update" and not worker.is_finished for worker in self.workers
        )

    def _run_update(self) -> None:
        """Open Updates or start the existing manual upgrade from the sidebar."""
        if self._update_in_progress or self._update_worker_running():
            self.notify(tr("An update is already running."), severity="information")
            return
        self._set_update_button_disabled(True)
        # A dedicated, non-exclusive group: an exclusive worker in the default
        # group would cancel unrelated workers (relay start, scans) as well.
        self.run_worker(
            self._do_update(),
            name="update",
            group="self_update",
            exit_on_error=False,
        )

    async def _do_update(self) -> None:
        """Worker: resolve the installation before routing the sidebar action."""
        from servonaut.updates.layout import UpdateLayout

        try:
            if (not getattr(self, "_legacy_generation_update", False)
                    and await asyncio.to_thread(UpdateLayout.detect) is not None):
                self._open_update_settings()
                return
            if not self._latest_version:
                self.notify(tr("Already up to date!"), severity="information")
                return
            self.notify(tr("Updating Servonaut..."), severity="information")
            success, message = await self.run_requested_upgrade()
            severity = "information" if success else "error"
            # The message can quote package-manager output, which is not markup.
            self.notify(message, severity=severity, timeout=10, markup=False)
        finally:
            if not self._update_in_progress:
                self._set_update_button_disabled(False)

    def _open_update_settings(self) -> None:
        """Show Settings > Updates for the update worker, unless that closes a dialog."""
        if any(isinstance(screen, ModalScreen) for screen in self.screen_stack):
            self.notify(tr("Close the open dialog, then choose Update again."))
            return
        self.open_settings_screen("updates")

    async def run_requested_upgrade(self) -> tuple[bool, str]:
        """Run a manual update through the owning install."""
        return await self._run_upgrade_once(self._upgrade_owning_install)

    async def run_requested_download(self) -> tuple[bool, str]:
        """Download the verified installer for a frozen build."""
        return await self._run_upgrade_once(self.update_service.run_upgrade)

    async def _run_upgrade_once(
        self, operation: Callable[[], Awaitable[tuple[bool, str]]],
    ) -> tuple[bool, str]:
        if self._update_in_progress:
            return False, tr("An update is already running.")
        self._update_in_progress = True
        self._set_update_button_disabled(True)
        task = asyncio.create_task(self._finish_requested_upgrade(operation))
        self._requested_upgrade_task = task
        return await asyncio.shield(task)

    async def _finish_requested_upgrade(
        self, operation: Callable[[], Awaitable[tuple[bool, str]]],
    ) -> tuple[bool, str]:
        try:
            return await operation()
        except Exception:
            logger.exception("Manual update failed")
            return False, tr("Could not run the update. Try again or update Servonaut manually.")
        finally:
            self._requested_upgrade_task = None
            self._update_in_progress = False
            self._set_update_button_disabled(self._update_worker_running())

    async def _upgrade_owning_install(self) -> tuple[bool, str]:
        from servonaut.updates.layout import UpdateLayout

        layout = await asyncio.to_thread(UpdateLayout.detect)
        if layout is None or layout.generation is None:
            return await self.update_service.run_upgrade()
        try:
            prefs = await asyncio.to_thread(layout.store.preferences)
            result = await asyncio.to_thread(
                subprocess.run, [str(layout.launcher), "--update"], cwd=layout.store.root,
                capture_output=True, text=True, timeout=prefs.upgrade_timeout,
            )
        except (OSError, subprocess.SubprocessError):
            return False, tr("Could not run the pipx update command.")
        lines = result.stdout.strip().splitlines()
        return result.returncode == 0, lines[-1] if lines else tr("The pipx update command finished.")

    def _set_update_button_disabled(self, disabled: bool) -> None:
        """Toggle the sidebar update button on every screen in the stack."""
        from textual.css.query import NoMatches
        from textual.widgets import Button

        for screen in self.screen_stack:
            try:
                screen.query_one("#nav_update", Button).disabled = disabled
            except NoMatches:
                continue

    async def _refresh_ssh_verify_status(self) -> None:
        """Fetch ssh_verify_status sidecar data and decorate self.instances.

        Defensive — if the call fails (not logged in, 402 Free tier, network),
        silently leaves instances un-decorated. The TUI column gracefully
        renders "—" for missing data.
        """
        if self.bw_ssh_config_service is None:
            return
        try:
            rows = await self.bw_ssh_config_service.list_personal_instances()
        except Exception as exc:
            logger.debug("Failed to load SSH verify status sidecar: %s", exc)
            return
        from servonaut.services.ssh_ref_keying import ref_target, rollup_index

        by_key = rollup_index(rows)
        for inst in self.instances:
            target = ref_target(self.connection_instance(inst))
            sidecar = next(
                (
                    by_key[key]
                    for key in (target.keys if target is not None else ())
                    if key in by_key
                ),
                None,
            )
            if sidecar:
                inst["ssh_verify_status"] = sidecar.get("ssh_verify_status")
                inst["ssh_verified_at"] = sidecar.get("ssh_verified_at")
        # Trigger instance table refresh if the list screen is mounted
        try:
            from servonaut.screens.instance_list import InstanceListScreen
            if isinstance(self.screen, InstanceListScreen):
                self.screen._update_table()
        except Exception:
            pass
