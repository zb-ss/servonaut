"""Console screen: a Run tab for commands and one tab per followed log.

Runs commands and follows logs. Every tab is a
``ConsoleTab`` fed by one ``StreamController`` (process + reader thread), so
closing a tab, leaving the screen or unmounting it stops that tab's SSH
process, thread and timers.
"""

from __future__ import annotations

import asyncio
import inspect
import logging
import os
from typing import Any, Callable, Dict, List, Optional, Tuple

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.content import Content
from textual.css.query import NoMatches
from textual.events import Key, Resize
from textual.widgets import (
    Button,
    ContentSwitcher,
    Footer,
    Input,
    Label,
    Static,
    Tab,
    Tabs,
    TextArea,
)

from servonaut.i18n import tr, trc, trn
from servonaut.screens._close_when_shown import CloseWhenShownMixin
from servonaut.screens._demo_resolve import (
    connection_instance,
    display_text,
    fleet_rows,
    hide_login,
    real_instance_id,
    refuse_unresolved,
    team_rows,
)
from servonaut.screens.log_picker import (
    ADD_PATH_SENTINEL,
    EDIT_PATH_SENTINEL,
    REMOVE_PATH_SENTINEL,
    AddPathModal,
    LogPickerModal,
    ManagePathsModal,
)
from servonaut.screens.server_tools import open_files
from servonaut.services.bw_key_notice import BW_KEY_UNAVAILABLE, bw_key_notice, uses_bw_key
from servonaut.services.connection_service import hinted_login
from servonaut.services.console_session import (
    WorkingFolder,
    cd_probe_command,
    full_screen_program,
    parse_cd,
    prompt_text,
    wrap_command,
)
from servonaut.services.shared_servers import shared_login
from servonaut.services.ssh_host_keys import (
    HostKeyPolicy,
    HostKeyTarget,
    detect_host_key_problem,
)
from servonaut.services.ssh_stream import StreamController
from servonaut.utils.instance_resolver import display_name
from servonaut.utils.markup import literal, message_content, single_line_text
from servonaut.utils.output_filter import is_shell_noise
from servonaut.utils.remote_shell import shell_quote
from servonaut.utils.ssh_names import SSHRefusal
from servonaut.utils.ssh_utils import is_ssh_login_refusal
from servonaut.widgets.console_tab import PAUSE_MARK, ConsoleTab
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen

logger = logging.getLogger(__name__)

RUN_TAB_ID = "console_run_tab"
RUN_PANE_ID = "console_run_tab-pane"
WORKER_GROUP = "console"

TAB_TITLE_MAX = 20
BADGE_CAP = 999

RUN_HINT = tr(
    "Enter run · ↑↓ history · {saved_key} saved commands · {save_key} save · "
    "{tab_key} run in a new tab · Esc to the output",
    saved_key="Ctrl+R", save_key="Ctrl+S", tab_key="Ctrl+T",
)
RUN_HINT_NARROW = tr(
    "Enter run · ↑↓ history · {saved_key} saved · {tab_key} new tab · Esc output",
    saved_key="Ctrl+R", tab_key="Ctrl+T",
)

# Filled in with the program's name where it is shown.
FULL_SCREEN_MESSAGE = tr(
    "{name} needs a real terminal and is not run here. "
    "Use SSH connect to open an SSH session.",
    name="{name}",
)
BUSY_MESSAGE = tr(
    "A command is still running. {stop_key} stops it; "
    "{tab_key} runs this one in a new tab.",
    stop_key="Ctrl+C", tab_key="Ctrl+T",
)

# Actions bound to a letter (or Ctrl+W): inert while a text field has focus so
# typing 'l' types 'l' and Ctrl+W deletes a word.
_TEXT_FIELD_GUARDED = frozenset({
    "follow_log", "filter_output", "next_match", "prev_match", "toggle_pause",
    "close_tab", "copy_all", "copy_mode", "send_to_ai", "ssh", "manage_paths",
})
# Actions that only make sense while the Run tab (and its input) is showing.
_RUN_ONLY = frozenset({
    "show_command_picker", "save_command", "new_tab_command", "history_prev",
    "history_next",
})

# (label, key hint, narrow label) of the per-tab tool buttons.
_TOOLS = {
    "console_pause": (tr("Pause"), "p", tr("Pause")),
    "console_copy": (tr("Copy all"), "y", trc("verb", "Copy")),
    "console_select": (trc("verb", "Select"), "v", trc("verb", "Select")),
    "console_send_ai": (tr("Send to AI"), "a", tr("AI")),
    "console_clear": (trc("verb", "Clear"), None, trc("verb", "Clear")),
}
_BUTTON_ACTIONS = {
    "console_server": "switch_server",
    "console_open_files": "open_files",
    "console_follow_log": "follow_log",
    "console_pause": "toggle_pause",
    "console_copy": "copy_all",
    "console_select": "copy_mode",
    "console_send_ai": "send_to_ai",
    "console_clear": "clear_output",
    "console_close_tab": "close_tab",
    "console_ssh_connect": "ssh",
}
# Buttons that leave the output focused so the letter keys keep working.
_REFOCUS_OUTPUT = frozenset({
    "console_pause", "console_copy", "console_select", "console_send_ai",
    "console_clear",
})


def exit_line(code: Optional[int], duration: float, stopped: bool) -> Tuple[str, str]:
    """``(text, kind)`` for a finished command; kind is ok/error/stopped."""
    seconds = f"{duration:.1f}"
    if stopped:
        return tr("■ stopped · {seconds} s", seconds=seconds), "stopped"
    if code is None:  # nobody stopped it and it has no exit code: it failed
        return tr("✗ failed · {seconds} s", seconds=seconds), "error"
    if code == 0:
        return tr("✓ exit {code} · {seconds} s", code=code, seconds=seconds), "ok"
    return tr("✗ exit {code} · {seconds} s", code=code, seconds=seconds), "error"


class _Refused(Exception):
    """A connection Servonaut will not start; the message says why."""


class _ConsoleTabHeader(Tab):
    """A tab whose width change moves the underline along with the tabs after it.

    Tabs places its underline from a callback that can run before the screen
    lays out a relabelled tab. A badge or pause mark on an earlier tab then
    leaves the underline short of the active tab. The new width is known when
    this tab is resized, so it asks Tabs to place the underline again then.
    """

    def on_resize(self, event: Resize) -> None:
        del event
        self.post_message(Tab.Relabelled(self))


def _int_setting(config: Any, name: str, default: int) -> int:
    value = getattr(config, name, default)
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else default


class ConsoleScreen(CloseWhenShownMixin, WorkspaceScreen):
    """Run commands and follow logs on one server."""

    CHAT_REFLOW = True
    # The tab row, borders and padding (6) plus about 58 columns of output.
    CHAT_MIN_CONTENT_WIDTH = 64
    # The tab row and tool buttons switch to short labels below this width.
    CONTENT_NARROW_WIDTH = 110

    BINDINGS = [
        # Tooltips double as the key descriptions on the help screen.
        Binding("ctrl+tab,ctrl+pagedown", "next_tab", tr("Next tab"), show=False,
                tooltip=tr(
                    "Show the next tab ({page_key} where the terminal has no {tab_key})",
                    page_key="Ctrl+PageDown", tab_key="Ctrl+Tab",
                )),
        Binding("ctrl+shift+tab,ctrl+pageup", "prev_tab", tr("Previous tab"), show=False,
                tooltip=tr("Show the previous tab")),
        Binding("l", "follow_log", tr("Follow log"), show=True,
                tooltip=tr("Follow a log file in a new tab")),
        Binding("m", "manage_paths", tr("Manage paths"), show=False,
                tooltip=tr("Manage custom log paths")),
        Binding("slash", "filter_output", trc("verb", "Filter"), show=True,
                tooltip=tr("Highlight matching lines in this tab; the stream keeps running")),
        Binding("n", "next_match", tr("Next match"), show=False,
                tooltip=tr("Jump to the next filter match")),
        Binding("N", "prev_match", tr("Previous match"), show=False,
                tooltip=tr("Jump to the previous filter match")),
        Binding("p", "toggle_pause", tr("Pause"), show=True,
                tooltip=tr("Pause or resume this tab's stream")),
        Binding("ctrl+w", "close_tab", tr("Close tab"), show=True,
                tooltip=tr("Close this tab and stop its stream")),
        Binding("y", "copy_all", tr("Copy all"), show=True,
                tooltip=tr("Copy what this tab shows to the clipboard")),
        Binding("v", "copy_mode", trc("verb", "Select"), show=True,
                tooltip=tr("Copy mode: the output in a text area you can select from")),
        Binding("a", "send_to_ai", tr("Send to AI"), show=True,
                tooltip=tr("Send what this tab shows to AI analysis")),
        Binding("s", "ssh", "SSH", show=True,  # not-ui: protocol name
                tooltip=tr("Open an SSH session in a terminal window")),
        Binding("ctrl+o", "open_files", tr("Open in Files"), show=False,
                tooltip=tr("Open Files at the working folder")),
        Binding("ctrl+r", "show_command_picker", tr("Picker"), show=False,
                tooltip=tr("Pick a saved or recent command")),
        Binding("ctrl+s", "save_command", tr("Save command"), show=False,
                tooltip=tr("Save the current command to favourites")),
        Binding("ctrl+t", "new_tab_command", tr("Run in a new tab"), show=False,
                tooltip=tr("Run the typed command in its own tab, for commands that never end")),
        Binding("up", "history_prev", tr("Previous"), show=False,
                tooltip=tr("Previous command in the history")),
        Binding("down", "history_next", tr("Next"), show=False,
                tooltip=tr("Next command in the history")),
        Binding("ctrl+c", "stop", tr("Stop"), show=False, priority=True,
                tooltip=tr("Stop the running command or stream of this tab")),
        Binding("escape", "escape", tr("Back"), show=True,
                tooltip=tr("Close the filter, leave the command input, or go back")),
    ]

    def __init__(
        self,
        instance: dict,
        *,
        working_folder: Optional[str] = None,
        follow_path: Optional[str] = None,
        pick_log: bool = False,
        stream_factory: Optional[Callable[..., Any]] = None,
    ) -> None:
        super().__init__()
        self._instance = instance
        self._initial = {
            "working_folder": working_folder,
            "follow_path": follow_path,
            "pick_log": pick_log,
        }
        self._stream_factory = stream_factory
        self._scrub_app: Any = None

        self._panes: Dict[str, ConsoleTab] = {}
        self._follow_tabs: Dict[str, str] = {}  # remote path -> tab id
        self._static_tabs: set = set()
        self._counter = 0
        self._empty_timers: Dict[str, Any] = {}
        self._probes: List[Any] = []
        self._working = WorkingFolder()
        self._run_busy = False
        self._ai_screen_pushed = False
        self._picker_open = False
        self._log_picker: Optional[LogPickerModal] = None  # while the picker is open
        self._logs_probed = False
        self._available_logs: List[str] = []
        self._discovered_logs: List[str] = []
        self._history: List[str] = []
        self._history_index = 0
        self._narrow = False
        self._tearing_down = False
        self._leaving = False

        # Connection of the Run tab (resolved on first use).
        self._connection: Optional[dict] = None
        self._profile = None
        self._host = None
        self._proxy_args: List[str] = []
        self._extra_options: List[str] = []
        self._username: Optional[str] = None
        self._key_path = None
        self._port: Optional[int] = None
        self._identity: Optional[dict] = None
        self._base_conn: Optional[dict] = None
        self._resolved: dict = {}
        self._login_refused = False
        self._bw_key_reason: Any = None

    # ------------------------------------------------------------------
    # Identity and display helpers
    # ------------------------------------------------------------------

    @property
    def server_id(self) -> Optional[str]:
        """The real id of this screen's server (demo mode shows stand-ins)."""
        try:
            resolved = connection_instance(self.app, self._instance)
        except Exception:  # noqa: BLE001 - no app yet
            resolved = self._instance
        if isinstance(resolved, dict):
            return resolved.get("id")
        return None

    def _connection_instance(self) -> dict:
        return connection_instance(self.app, self._instance)

    def _server_label(self) -> str:
        real = self._connection_instance() or self._instance
        name = display_name(real) or str(real.get("id") or trc("unnamed server", "server"))
        return single_line_text(display_text(self.app, name))

    def _prompt(self) -> str:
        folder = self._working.path
        shown = display_text(self.app, folder) if folder else None
        return prompt_text(self._server_label(), shown)

    def _scrub(self, text: str) -> str:
        """Demo-mode scrubbing; also safe on a reader thread (no ``self.app``)."""
        app = self._scrub_app
        if app is None:
            return text
        text = hide_login(app, text, self._username)
        service = getattr(app, "redaction_service", None)
        if getattr(app, "demo_mode", False) and service is not None:
            return service.scrub_stream(text)
        return text

    def _make_controller(self, argv: List[str], *, scrub: bool = True) -> Any:
        """A stream controller; ``scrub=False`` for output the screen parses (never shown raw)."""
        factory = self._stream_factory or StreamController
        return factory(argv, scrub=self._scrub if scrub else None)

    def _spawn(self, coro: Any, name: str) -> None:
        self.run_worker(coro, name=name, group=WORKER_GROUP, exclusive=False, exit_on_error=False)

    # ------------------------------------------------------------------
    # Layout
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        run_tab = self._make_pane(RUN_TAB_ID, trc("console tab title", "Run"), kind="run")
        yield SafeHeader()
        yield WorkspaceControls(tr("Console · {server}", server=self._server_label()))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            with Vertical(id="console_container", classes="workspace-content"):
                with Horizontal(id="console_title_row"):
                    yield Static(tr("Console"), id="console_title", markup=False)
                    yield Button(
                        literal(f"{self._server_label()} ▾"), id="console_server", compact=True,
                        tooltip=tr("Switch to another server"),
                    )
                    yield Static("", id="console_title_gap")
                    yield Button(tr("Open in Files"), id="console_open_files", compact=True,
                                 tooltip=tr("Open Files at the working folder · {key}", key="Ctrl+O"))
                    yield Static("Ctrl+O", id="console_open_files_hint", markup=False)  # not-ui: key name
                with Horizontal(id="console_tab_row"):
                    yield Tabs(_ConsoleTabHeader(trc("console tab title", "Run"), id=RUN_TAB_ID), id="console_tabs")
                    yield Button(tr("+ Follow log"), id="console_follow_log", compact=True,
                                 tooltip=tr("Follow a log file in a new tab · {key}", key="l"))
                    with Horizontal(id="console_tools"):
                        for button_id, (label, key, _short) in _TOOLS.items():
                            yield Button(self._tool_label(label, key), id=button_id,
                                         compact=True, classes="console-tool")
                        yield Button(tr("Close tab"), id="console_close_tab", compact=True,
                                     classes="console-tool",
                                     tooltip=tr("Close this tab · {key}", key="Ctrl+W"))
                with ContentSwitcher(initial=RUN_PANE_ID, id="console_switcher"):
                    yield run_tab
                with Vertical(id="console_run_area"):
                    with Horizontal(id="console_input_row"):
                        yield Label(literal(self._prompt()), id="console_prompt")
                        yield Input(placeholder=tr("command"), id="console_input")
                        yield Button(tr("SSH connect"), id="console_ssh_connect", compact=True,
                                     tooltip=tr("Open an SSH session in a terminal window"))
                    yield Static(RUN_HINT, id="console_run_hint", markup=False)
        yield Footer()

    @staticmethod
    def _tool_label(label: str, key: Optional[str]) -> str:
        return f"{label} · {key}" if key else label

    def _typing(self) -> bool:
        """A text field has focus: a letter typed goes into it, so no letter is advertised."""
        return isinstance(self.focused, (Input, TextArea))

    def on_descendant_focus(self) -> None:
        self._update_tools()

    def on_descendant_blur(self) -> None:
        self._update_tools()

    def _colours_enabled(self) -> bool:
        try:
            return bool(getattr(self.app.config_manager.get(), "console_colours", True))
        except Exception:  # noqa: BLE001 - stand-in app
            return True

    def on_screen_resume(self) -> None:
        # A change made in Settings applies when the Console is shown again.
        base = getattr(super(), "on_screen_resume", None)
        if callable(base):
            base()
        for pane in self._panes.values():
            pane.sync_colours()

    def _make_pane(self, tab_id: str, title: str, *, kind: str, full_path: str = "") -> ConsoleTab:
        config = None
        try:
            config = self.app.config_manager.get()
        except Exception:  # noqa: BLE001 - stand-in app
            config = None
        pane = ConsoleTab(
            tab_id, title, kind=kind, full_path=full_path, scrub=self._scrub,
            max_lines=_int_setting(config, "log_viewer_max_lines", 5000),
            colours=self._colours_enabled,
        )
        pane.id = f"{tab_id}-pane"
        self._panes[tab_id] = pane
        return pane

    def on_resize(self, event: Resize) -> None:
        self.call_after_refresh(self._apply_narrow_labels)

    def _set_layout_class(self, name: str, enabled: bool) -> None:
        """Switch the labels in the same step as the width class.

        The workspace flips ``-content-narrow`` in a deferred layout pass that
        can run after a resize callback of this screen; relying on the resize
        left the short labels in place after the screen grew again.
        """
        changed = self.has_class(name) != enabled
        super()._set_layout_class(name, enabled)
        if changed and name == "-content-narrow":
            self._apply_narrow_labels()

    def _set_label(self, button: Any, label: Any) -> None:
        """Set a button's label and lay out again: a Button's auto width follows it.

        *button* is a widget or a selector.
        """
        widget = self.query_one(button, Button) if isinstance(button, str) else button
        widget.label = label
        widget.refresh(layout=True)

    def _apply_narrow_labels(self) -> None:
        """Short labels when the content area is narrow."""
        if not self.is_attached:
            return
        narrow = self.has_class("-content-narrow")
        self._narrow = narrow
        try:
            self._set_label("#console_follow_log", "+" if narrow else tr("+ Follow log"))
            self._set_label("#console_open_files", tr("Files") if narrow else tr("Open in Files"))
            self.query_one("#console_run_hint", Static).update(RUN_HINT_NARROW if narrow else RUN_HINT)
            self._set_label("#console_close_tab", tr("Close") if narrow else tr("Close tab"))
        except NoMatches:
            return
        self._update_tools()

    # ------------------------------------------------------------------
    # Mount, unmount, requests
    # ------------------------------------------------------------------

    async def on_mount(self) -> None:
        if self.is_being_dismantled():
            return
        self._scrub_app = self.app
        self.query_one("#console_ssh_connect", Button).display = False
        self._load_history()
        run = self._panes[RUN_TAB_ID]
        run.write_line(
            tr(
                "Run commands on {server}. Each command is its own SSH run; "
                "{command} sets the working folder.",
                server=self._server_label(), command="cd",
            ),
            kind="muted",
        )
        self._warn_missing_profile(run)
        self._update_tools()
        self._apply_narrow_labels()
        self.query_one("#console_input", Input).focus()
        self.apply_request(**self._initial)

    async def on_unmount(self) -> None:
        await self._stop_everything()

    def apply_request(
        self,
        *,
        working_folder: Optional[str] = None,
        follow_path: Optional[str] = None,
        pick_log: bool = False,
    ) -> None:
        """Handle a request from the launcher (Files, fleet list, server page)."""
        if working_folder:
            self._show_tab(RUN_TAB_ID)
            self._spawn(self._set_folder_from_request(working_folder), "console_folder")
        if follow_path:
            self._spawn(self._follow(follow_path), "console_follow")
        if pick_log:
            self._spawn(self._open_log_picker(), "console_picker")
        if not follow_path and not pick_log:
            self._show_tab(RUN_TAB_ID)

    def _load_history(self) -> None:
        history = getattr(self.app, "command_history", None)
        if history:
            self._history = list(history.get_instance_history(self.server_id))
        self._history_index = len(self._history)

    def _warn_missing_profile(self, run: ConsoleTab) -> None:
        try:
            missing = self._detect_missing_profile()
        except Exception:  # noqa: BLE001 - a display-only warning must not break mount
            logger.debug("missing-profile check failed", exc_info=True)
            return
        if missing:
            run.write_line(
                tr(
                    "Warning: Connection profile '{profile}' not found. Connecting directly "
                    "(no bastion). Add the profile in Settings if this server requires a jump host.",
                    profile=missing,
                ),
                kind="error",
            )

    def _detect_missing_profile(self) -> Optional[str]:
        """The profile a matching connection rule names when it does not exist."""
        from servonaut.utils.match_utils import matches_conditions

        config = self.app.config_manager.get()
        for rule in config.connection_rules:
            if matches_conditions(self._instance, rule.match_conditions):
                exists = any(p.name == rule.profile_name for p in config.connection_profiles)
                return None if exists else rule.profile_name
        return None

    async def _stop_everything(self) -> None:
        """Stop every tab's process, reader thread and timer. Safe to repeat."""
        self._tearing_down = True
        for timer in list(self._empty_timers.values()):
            timer.stop()
        self._empty_timers.clear()
        for probe in list(self._probes):
            await asyncio.to_thread(probe.stop)
        self._probes.clear()
        for pane in list(self._panes.values()):
            await pane.stop()

    def refresh_after_demo_toggle(self) -> None:
        """Re-render every tab, the labels and the prompt after a demo-mode toggle."""
        for pane in list(self._panes.values()):
            pane.refresh_after_demo_toggle()
        if not self.is_attached:
            return
        try:
            self.query_one(WorkspaceControls).set_context(
                tr("Console · {server}", server=self._server_label())
            )
            self._set_label("#console_server", literal(f"{self._server_label()} ▾"))
        except NoMatches:
            return
        self._update_prompt()
        for tab_id in self._panes:
            self._relabel(tab_id)

    # ------------------------------------------------------------------
    # Tabs
    # ------------------------------------------------------------------

    @property
    def _tabs(self) -> Tabs:
        return self.query_one("#console_tabs", Tabs)

    @property
    def _switcher(self) -> ContentSwitcher:
        return self.query_one("#console_switcher", ContentSwitcher)

    def _active_tab_id(self) -> str:
        return self._tabs.active or RUN_TAB_ID

    def _active(self) -> ConsoleTab:
        return self._panes.get(self._active_tab_id()) or self._panes[RUN_TAB_ID]

    def _run_active(self) -> bool:
        return self._active_tab_id() == RUN_TAB_ID

    def _tab_label(self, pane: ConsoleTab) -> Content:
        text = str(display_text(self.app, pane.title))
        if pane.paused:
            text += f" {PAUSE_MARK}"
        if pane.unread:
            text += f" +{pane.unread}" if pane.unread <= BADGE_CAP else f" +{BADGE_CAP}+"
        return literal(text)

    def _relabel(self, tab_id: str) -> None:
        pane = self._panes.get(tab_id)
        if pane is None or not self.is_attached:
            return
        tab = self._tabs.get_tab(tab_id)
        if tab is not None:
            tab.label = self._tab_label(pane)

    def on_console_tab_state_changed(self, message: ConsoleTab.StateChanged) -> None:
        message.stop()
        self._relabel(message.tab_id)
        if message.tab_id == self._active_tab_id():
            self._update_tools()

    def on_tabs_tab_activated(self, event: Tabs.TabActivated) -> None:
        event.stop()
        tab_id = event.tab.id or RUN_TAB_ID
        if tab_id != self._active_tab_id():
            return  # a late message for a tab that is no longer the active one
        self._show_tab(tab_id, from_tabs=True)

    def _show_tab(self, tab_id: str, *, from_tabs: bool = False) -> None:
        """Make *tab_id* the visible tab (Tabs, pane, tools and input row)."""
        if tab_id not in self._panes or not self.is_attached:
            return
        if self._tabs.get_tab(tab_id) is None:  # its Tab is still being added
            return
        if not from_tabs and self._tabs.active != tab_id:
            self._tabs.active = tab_id
        self._switcher.current = self._panes[tab_id].id
        for other_id, pane in self._panes.items():
            pane.set_visible(other_id == tab_id)
        self._relabel(tab_id)
        run = tab_id == RUN_TAB_ID
        self.query_one("#console_run_area").display = run
        self._update_tools()
        if run:
            self.query_one("#console_input", Input).focus()
        else:
            self._panes[tab_id].output.focus()

    def _update_tools(self) -> None:
        if not self.is_attached:
            return
        pane = self._active()
        typing = self._typing()
        for button_id, (label, key, short) in _TOOLS.items():
            key = None if typing else key
            try:
                button = self.query_one(f"#{button_id}", Button)
            except NoMatches:
                return
            if button_id == "console_pause":
                word = trc("verb", "Resume") if pane.paused else tr("Pause")
                self._set_label(button, word if self._narrow else self._tool_label(word, key))
            else:
                self._set_label(button, short if self._narrow else self._tool_label(label, key))
        try:
            self.query_one("#console_close_tab", Button).display = not self._run_active()
        except NoMatches:
            return

    async def _add_stream_tab(
        self, title: str, *, full_path: str = "", follow_key: Optional[str] = None,
    ) -> ConsoleTab:
        self._counter += 1
        tab_id = f"console_tab_{self._counter}"
        pane = self._make_pane(tab_id, title, kind="stream", full_path=full_path)
        if follow_key is not None:
            # Registered before the first await so a second request for the
            # same path finds this tab instead of adding another.
            self._follow_tabs[follow_key] = tab_id
        await self._switcher.add_content(pane)
        await self._tabs.add_tab(_ConsoleTabHeader(self._tab_label(pane), id=tab_id))
        self._show_tab(tab_id)
        return pane

    def action_next_tab(self) -> None:
        self._tabs.action_next_tab()

    def action_prev_tab(self) -> None:
        self._tabs.action_previous_tab()

    def action_close_tab(self) -> None:
        self._spawn(self._close_tab(self._active_tab_id()), "console_close")

    async def _close_tab(self, tab_id: str) -> None:
        if tab_id == RUN_TAB_ID:
            self.notify(tr("The Run tab cannot be closed."), severity="warning", markup=False)
            return
        pane = self._panes.get(tab_id)
        if pane is None:
            return
        timer = self._empty_timers.pop(tab_id, None)
        if timer is not None:
            timer.stop()
        await pane.stop()
        self._panes.pop(tab_id, None)
        self._static_tabs.discard(tab_id)
        for path, mapped in list(self._follow_tabs.items()):
            if mapped == tab_id:
                del self._follow_tabs[path]
        if self._switcher.current == pane.id:
            self._switcher.current = RUN_PANE_ID
        await self._tabs.remove_tab(tab_id)
        await pane.remove()
        if self._tabs.active:
            self._show_tab(self._tabs.active, from_tabs=True)

    # ------------------------------------------------------------------
    # Key gating
    # ------------------------------------------------------------------

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        if self.is_attached:
            if action in _TEXT_FIELD_GUARDED and isinstance(self.focused, (Input, TextArea)):
                return None
            if action in _RUN_ONLY and not self._run_active():
                return False
            if action in ("history_prev", "history_next"):
                focused = self.focused
                if getattr(focused, "id", None) != "console_input":
                    return False
        return super().check_action(action, parameters)

    def on_key(self, event: Key) -> None:
        """'+' adds a custom log path (not expressible as a binding)."""
        if event.character != "+" or self.navigation_focused:
            return
        if isinstance(self.focused, (Input, TextArea)):
            return
        self.action_add_path()
        event.prevent_default()

    def action_escape(self) -> None:
        pane = self._active()
        focused = self.focused
        if pane.filter_open:
            pane.close_filter()
            if self._run_active():
                self.query_one("#console_input", Input).focus()
            return
        if getattr(focused, "id", None) == "console_input":
            pane.output.focus()
            return
        self.action_back()

    def action_back(self) -> None:
        if self._leaving:  # a second Esc while the streams stop must not pop another screen
            return
        self._leaving = True
        self._spawn(self._leave(), "console_leave")

    async def _leave(self) -> None:
        popped = False
        try:
            await self._stop_everything()
            # Under a modal or the palette opened meanwhile, it leaves once shown again.
            if self.is_attached:
                self.pop_when_shown()
                popped = True
        finally:
            if not popped and self.is_attached:
                # The Console stays: it must accept new commands again.
                self._leaving = False
                self._tearing_down = False

    async def on_button_pressed(self, event: Button.Pressed) -> None:
        button_id = event.button.id or ""
        action = _BUTTON_ACTIONS.get(button_id)
        if action is None:
            return
        event.stop()
        result = getattr(self, f"action_{action}")()
        if inspect.isawaitable(result):
            await result
        if button_id in _REFOCUS_OUTPUT and self.is_attached:
            self._active().output.focus()

    # ------------------------------------------------------------------
    # Per-tab tools
    # ------------------------------------------------------------------

    def action_toggle_pause(self) -> None:
        pane = self._active()
        if not (pane.running or pane.paused):
            self.notify(tr("Nothing is streaming in this tab."), severity="warning", markup=False)
            return
        pane.toggle_pause()
        self._update_tools()
        self.notify(tr("Streaming paused") if pane.paused else tr("Streaming resumed"), markup=False)

    def action_clear_output(self) -> None:
        self._active().clear()

    def action_copy_all(self) -> None:
        self._active().copy_all()

    def action_filter_output(self) -> None:
        self._active().open_filter()

    def action_next_match(self) -> None:
        self._active().next_match()

    def action_prev_match(self) -> None:
        self._active().prev_match()

    def _pause_for_modal(self, pane: ConsoleTab) -> bool:
        """Hold the tab's stream while a screen covers it; True if already paused."""
        controller = pane.controller
        was_paused = bool(controller and controller.paused)
        if controller is not None and controller.running and not was_paused:
            controller.pause()
        return was_paused

    def _resume_after_modal(self, pane: ConsoleTab, was_paused: bool) -> None:
        controller = pane.controller
        if controller is not None and not was_paused and controller.paused:
            controller.resume()

    def action_copy_mode(self) -> None:
        pane = self._active()
        text = pane.visible_text()
        if not text:
            self.notify(tr("Nothing to copy"), severity="warning", markup=False)
            return
        from servonaut.screens.copy_mode import CopyModeScreen

        was_paused = self._pause_for_modal(pane)
        self.app.push_screen(
            CopyModeScreen(text, title=tr("Console — copy mode")),
            callback=lambda _: self._resume_after_modal(pane, was_paused),
        )

    def action_send_to_ai(self) -> None:
        if self._ai_screen_pushed:
            self.notify(tr("AI analysis already open"), severity="warning", markup=False)
            return
        pane = self._active()
        text = pane.visible_text()
        if not text:
            self.notify(tr("No output to analyze"), severity="warning", markup=False)
            return
        from servonaut.screens.ai_analysis import AIAnalysisScreen

        # Cap to the last N lines so a huge buffer cannot block the text area.
        max_lines = _int_setting(self.app.config_manager.get(), "log_viewer_tail_lines", 1000)
        text = "\n".join(text.split("\n")[-max_lines:])
        self._ai_screen_pushed = True
        was_paused = self._pause_for_modal(pane)

        def _dismissed(_result: object) -> None:
            self._ai_screen_pushed = False
            self._resume_after_modal(pane, was_paused)

        self.app.push_screen(
            AIAnalysisScreen(text=text, instance=self._instance), callback=_dismissed,
        )

    def action_stop(self) -> None:
        pane = self._active()
        controller = pane.controller
        if controller is None or not controller.running:
            self.notify(tr("Nothing is running in this tab."), severity="warning", markup=False)
            return
        self._spawn(self._stop_controller(controller), "console_stop")

    async def _stop_controller(self, controller: Any) -> None:
        # The tab's own timer then sees the end and prints the exit line.
        await asyncio.to_thread(controller.stop)

    # ------------------------------------------------------------------
    # Open in Files, server switcher, SSH
    # ------------------------------------------------------------------

    def action_open_files(self) -> None:
        open_files(self.app, self._instance, remote_path=self._working.path)

    def action_switch_server(self) -> None:
        from servonaut.screens.server_picker import ServerPickerModal

        rows = [row for row in (getattr(self.app, "instances", None) or []) if isinstance(row, dict)]
        self.app.push_screen(
            ServerPickerModal(rows, self._instance.get("id")),
            callback=self._on_server_picked,
        )

    def _streaming_count(self) -> int:
        return sum(1 for pane in self._panes.values() if pane.running)

    def _on_server_picked(self, row: Optional[dict]) -> None:
        if not row or str(row.get("id")) == str(self._instance.get("id")):
            return
        if not self._streaming_count():
            self._switch_to(row)
            return
        from servonaut.screens.confirm_action import ConfirmActionScreen

        def _confirmed(ok: Optional[bool]) -> None:
            if ok:
                self._switch_to(row)

        self.app.push_screen(
            ConfirmActionScreen(
                title=tr("Switch server"),
                description=message_content(
                    tr(
                        "Leave {server} and open the Console on {target}.",
                        server="${server}", target="${target}",
                    ),
                    server=self._server_label(),
                    target=display_text(self.app, str(row.get("name") or row.get("id"))),
                ),
                consequences=[tr("Stop every running command and followed log on this server")],
                confirm_text="stop",
                action_label=tr("Stop and switch"),
                severity="warning",
            ),
            callback=_confirmed,
        )

    def _switch_to(self, row: dict) -> None:
        # Popping unmounts this screen, which stops every stream.
        app = self.app
        app.pop_screen()
        app.push_screen(ConsoleScreen(row))

    def action_ssh(self) -> None:
        self._spawn(self._open_ssh_session(), "console_ssh")

    async def _open_ssh_session(self) -> None:
        """Start the same external SSH session the server page starts.

        The connect flow lives on the server page (credential tiers, vault,
        bastion), so that page is opened on top of the Console, which keeps
        its streams, and its SSH action is run.
        """
        from servonaut.screens.server_actions import ServerActionsScreen

        app = self.app
        screen = ServerActionsScreen(self._instance)
        await app.push_screen(screen)
        screen.action_action_3()

    # ------------------------------------------------------------------
    # Run tab: input, history, picker
    # ------------------------------------------------------------------

    def _update_prompt(self) -> None:
        try:
            self.query_one("#console_prompt", Label).update(literal(self._prompt()))
        except NoMatches:
            return

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if "console-filter-input" in event.input.classes:
            event.stop()
            self._active().output.focus()
            return
        if event.input.id != "console_input":
            return
        event.stop()
        self._submit(new_tab=False)

    def action_new_tab_command(self) -> None:
        self._submit(new_tab=True)

    def _submit(self, *, new_tab: bool) -> None:
        command_input = self.query_one("#console_input", Input)
        command = command_input.value.strip()
        if not command:
            return
        run = self._panes[RUN_TAB_ID]
        ssh_button = self.query_one("#console_ssh_connect", Button)
        program = full_screen_program(command)
        target = parse_cd(command)
        if program is None and new_tab and target is not None:
            self.notify(tr("{command} changes the Run folder: press Enter to run it.", command="cd"), severity="warning", markup=False)
            return
        if program is None and not new_tab and self._run_busy:
            self.notify(BUSY_MESSAGE, severity="warning", markup=False)
            return
        command_input.value = ""
        self._remember(command)
        ssh_button.display = False
        if program is not None:
            run.write_line(f"{self._prompt()} {command}", kind="prompt")
            run.write_line(FULL_SCREEN_MESSAGE.replace("{name}", program), kind="error")
            ssh_button.display = True
            run.output.focus()
            return
        if new_tab:
            self._spawn(self._run_in_new_tab(command), "console_new_tab")
            return
        self._run_busy = True
        run.write_line(f"{self._prompt()} {command}", kind="prompt")
        if target is not None:
            self._spawn(self._change_folder(target), "console_cd")
        else:
            self._spawn(self._run_in_tab(run, command, is_run=True), "console_run")

    def _remember(self, command: str) -> None:
        if not self._history or self._history[-1] != command:
            self._history.append(command)
        self._history_index = len(self._history)
        history = getattr(self.app, "command_history", None)
        if history:
            history.add_to_history(self.server_id, command)

    def action_history_prev(self) -> None:
        if self._history and self._history_index > 0:
            self._history_index -= 1
            self._set_input(self._history[self._history_index])

    def action_history_next(self) -> None:
        if not self._history:
            return
        if self._history_index < len(self._history) - 1:
            self._history_index += 1
            self._set_input(self._history[self._history_index])
        else:
            self._history_index = len(self._history)
            self._set_input("")

    def _set_input(self, value: str) -> None:
        command_input = self.query_one("#console_input", Input)
        command_input.value = value
        command_input.cursor_position = len(value)

    def action_show_command_picker(self) -> None:
        history = getattr(self.app, "command_history", None)
        if not history:
            return
        from servonaut.screens.command_picker import CommandPickerModal

        def _on_pick(command: Optional[str]) -> None:
            if command:
                self._set_input(command)
                self.query_one("#console_input", Input).focus()

        self.app.push_screen(
            CommandPickerModal(
                saved_commands=history.get_saved_commands(),
                recent_commands=list(reversed(history.get_global_history())),
            ),
            callback=_on_pick,
        )

    def action_save_command(self) -> None:
        history = getattr(self.app, "command_history", None)
        if not history:
            return
        command = self.query_one("#console_input", Input).value.strip()
        if not command:
            self.notify(tr("Enter a command first"), severity="warning", markup=False)
            return
        from servonaut.screens.command_picker import SaveCommandModal

        def _on_name(name: Optional[str]) -> None:
            if name:
                history.save_command(name, command)
                self.notify(tr("Saved: {name}", name=name), markup=False)
                self.query_one("#console_input", Input).focus()

        self.app.push_screen(SaveCommandModal(command), callback=_on_name)

    # ------------------------------------------------------------------
    # Connection (connection setup)
    # ------------------------------------------------------------------

    def _prepare_connection(self) -> None:
        """Resolve host, login, key and proxy of this server, once."""
        if self._connection is not None:
            return
        app = self.app
        conn = self._connection_instance()
        profile = app.connection_service.resolve_profile(conn)
        self._profile = profile
        self._host = app.connection_service.get_target_host(conn, profile)
        self._proxy_args = list(app.connection_service.get_proxy_args(profile)) if profile else []
        self._extra_options = list(app.connection_service.get_extra_options(conn, profile))
        self._port = app.connection_service.get_target_port(conn)
        config = app.config_manager.get()
        if conn.get("is_shared") is True:
            self._username = shared_login(conn, profile, config.default_username)
            self._key_path = app.ssh_service.get_key_path(conn["id"])
        elif conn.get("is_custom"):
            self._username = conn.get("username") or "root"
            self._key_path = conn.get("ssh_key") or conn.get("key_name") or None
        else:
            self._username = hinted_login(conn, profile) or config.default_username
            self._key_path = app.ssh_service.get_key_path(conn["id"])
            if not self._key_path and conn.get("key_name"):
                self._key_path = app.ssh_service.discover_key(conn["key_name"])
        self._connection = conn

    async def _apply_vault(self) -> None:
        """Use the server's Vault key, or its Bitwarden key, if it has one.

        Raises:
            VaultCredentialError: the server's vault credential cannot be used.
        """
        if self._identity is not None and not self._should_resolve_again():
            return
        self._login_refused = False
        from servonaut.services.ssh_credentials import resolve_with_vault, ssh_identity_kwargs

        if self._base_conn is None:
            self._base_conn = {
                "host": self._host, "username": self._username, "key_path": self._key_path,
                "proxy_args": list(self._proxy_args), "port": self._port,
                "extra_options": list(self._extra_options), "profile": self._profile,
            }
        app = self.app
        resolved = await resolve_with_vault(
            dict(self._base_conn),
            self._connection or self._connection_instance(),
            vault_runtime=getattr(app, "vault_command_service", None),
            connection_service=app.connection_service,
            cache=getattr(app, "vault_lease_cache", None),
            team_rows=team_rows(app),
            rows=fleet_rows(app),
            bw_keys=getattr(app, "bw_ssh_keys", None),
        )
        self._bw_key_reason = resolved.get(BW_KEY_UNAVAILABLE)
        self._resolved = dict(resolved)
        self._host = resolved["host"]
        self._username = resolved["username"]
        self._key_path = resolved.get("key_path")
        self._proxy_args = list(resolved.get("proxy_args") or [])
        self._port = resolved.get("port")
        self._identity = {k: v for k, v in ssh_identity_kwargs(resolved).items() if v}

    def _should_resolve_again(self) -> bool:
        """Whether the next command resolves the connection again.

        After ssh refused the login while the Bitwarden key was missing or
        used (so unlocking Bitwarden takes effect without reopening the
        screen), or when the Bitwarden key file it holds is gone.
        """
        used_bw_key = uses_bw_key(self._resolved)
        if self._login_refused and (self._bw_key_reason or used_bw_key):
            return True
        return used_bw_key and not os.path.isfile(str(self._key_path or ""))

    def _drop_refused_key(self) -> None:
        """After ssh refused the login with the Bitwarden key, have it read again."""
        key_refused = getattr(getattr(self.app, "bw_ssh_keys", None), "key_refused", None)
        if callable(key_refused):
            key_refused(self._resolved)

    async def _build_run_argv(self, remote_command: str) -> List[str]:
        """The ssh argv that runs *remote_command* on this server.

        Raises:
            _Refused: the connection is one Servonaut will not start.
        """
        from servonaut.services.ssh_credentials import VaultCredentialError

        if refuse_unresolved(self.app, self._instance):
            raise _Refused("")
        try:
            self._prepare_connection()
            await self._apply_vault()
        except (VaultCredentialError, SSHRefusal) as exc:
            raise _Refused(str(exc)) from exc
        try:
            return self.app.ssh_service.build_ssh_command(
                host=self._host,
                username=self._username,
                key_path=self._key_path,
                remote_command=remote_command,
                proxy_args=self._proxy_args,
                port=self._port,
                extra_options=self._extra_options,
                **(self._identity or {}),
            )
        except SSHRefusal as exc:
            raise _Refused(str(exc)) from exc

    def _refusal(self, pane: ConsoleTab, exc: _Refused) -> None:
        message = self._scrub(str(exc))
        if message:
            pane.write_line(message, kind="error")
            self.notify(message, severity="error", markup=False)

    # ------------------------------------------------------------------
    # Run tab: commands
    # ------------------------------------------------------------------

    def _login_command(self, command: str) -> str:
        """Wrap *command* in the working folder and an interactive login shell.

        bash -ic sources .bashrc fully, including nvm/rbenv/pyenv blocks that
        are guarded by the non-interactive check.
        """
        return f"bash -ic {shell_quote(wrap_command(self._working.path, command))}"  # not-ui: command

    async def _run_in_new_tab(self, command: str) -> None:
        pane = await self._add_stream_tab(command[:TAB_TITLE_MAX])
        pane.write_line(f"{self._prompt()} {command}", kind="prompt")
        await self._run_in_tab(pane, command, is_run=False)

    async def _run_in_tab(self, pane: ConsoleTab, command: str, *, is_run: bool) -> None:
        started = False
        try:
            try:
                argv = await self._build_run_argv(self._login_command(command))
            except _Refused as exc:
                self._refusal(pane, exc)
                return
            if self.is_being_dismantled() or self._tearing_down:
                return
            controller = self._make_controller(argv)

            def _ended(code: Optional[int], duration: float, stopped: bool) -> None:
                self._finish_command(pane, controller, code, duration, stopped)
                if is_run:
                    self._run_busy = False

            pane.attach(controller, on_end=_ended, stream_stderr=True)
            started = True
        except Exception as exc:  # noqa: BLE001 - the tab shows it; the screen lives on
            logger.error("Console command failed to start: %s", exc, exc_info=True)
            pane.write_line(self._scrub(tr("Error: {error}", error=exc)), kind="error")
        finally:
            # Once the tab has the controller, its end handler releases the Run tab.
            if is_run and not started:
                self._run_busy = False

    def _finish_command(
        self, pane: ConsoleTab, controller: Any, code: Optional[int], duration: float,
        stopped: bool,
    ) -> None:
        saw_stdout = pane.saw_stdout
        self._report_stderr(pane, controller, code, saw_stdout, streamed=True)
        text, kind = exit_line(code, duration, stopped)
        pane.write_line(text, kind="muted" if kind == "stopped" else kind)
        pane.write_line("", kind="plain")

    def _report_stderr(
        self, pane: ConsoleTab, controller: Any, code: Optional[int], saw_stdout: bool,
        *, streamed: bool = False,
    ) -> int:
        """Show the command's stderr and ssh's own messages; returns lines shown.

        ``streamed`` means the tab already showed the stderr lines live.
        """
        diagnostics = str(getattr(controller, "diagnostics", "") or "")
        full = str(getattr(controller, "stderr_text", "") or "")
        stderr = full[len(diagnostics):] if full.startswith(diagnostics) else full
        shown = 0
        for line in ([] if streamed else stderr.splitlines()):
            if not line.strip() or is_shell_noise(line):
                continue
            pane.write_line(line, kind="error")
            shown += 1
        for line in diagnostics.splitlines():
            if line.strip():
                pane.write_line(line, kind="error")
                shown += 1
        if is_ssh_login_refusal(diagnostics):
            self._login_refused = True
            self._drop_refused_key()
            notice = bw_key_notice(self._bw_key_reason)
            if notice:
                pane.write_line(self._scrub(notice), kind="error")
                shown += 1
        shown += self._report_host_key_problem(pane, diagnostics, code, saw_stdout)
        return shown

    def _report_host_key_problem(
        self, pane: ConsoleTab, diagnostics: str, code: Optional[int], saw_stdout: bool,
    ) -> int:
        """Explain a refused host key, with the command that clears a stale one."""
        try:
            problem = detect_host_key_problem(
                diagnostics, code,
                HostKeyTarget.for_connection(
                    self._host or "", self._port, instance=self._connection, profile=self._profile,
                ),
                HostKeyPolicy.from_ssh_config(self.app.config_manager.get().ssh),
                stdout=saw_stdout,
            )
        except Exception:  # noqa: BLE001 - an explanation is optional
            logger.debug("host key check failed", exc_info=True)
            return 0
        if problem is None:
            return 0
        pane.write_line(self._scrub(problem.message), kind="error")
        return 1

    # ------------------------------------------------------------------
    # Run tab: working folder
    # ------------------------------------------------------------------

    async def _probe_folder(self, target: str) -> Optional[str]:
        """Enter *target* from the working folder on the server; its absolute path.

        Errors are written to the Run tab. Returns None when it cannot be entered.
        """
        run = self._panes[RUN_TAB_ID]
        try:
            argv = await self._build_run_argv(cd_probe_command(self._working.path, target))
        except _Refused as exc:
            self._refusal(run, exc)
            return None
        if self.is_being_dismantled() or self._tearing_down:
            return None
        # The folder is read back and used in later commands, so demo-mode
        # scrubbing must not rewrite it; write_line scrubs whatever is shown.
        controller = self._make_controller(argv, scrub=False)
        self._probes.append(controller)
        lines: List[str] = []
        try:
            controller.start()
            for _ in range(600):  # about 30 s
                batch = controller.drain(1000)
                lines.extend(batch.lines)
                if batch.ended:
                    break
                await asyncio.sleep(0.05)
            else:
                run.write_line(
                    tr("{command}: timed out", command=f"cd {target}"),  # not-ui: command
                    kind="error",
                )
                return None
            code = controller.returncode
            path = next((ln.strip() for ln in reversed(lines) if ln.strip()), "")
            if code == 0 and path.startswith("/"):
                return path
            shown = self._report_stderr(run, controller, code, bool(lines))
            if not shown:
                run.write_line(
                    tr("{command}: could not enter {folder}", command="cd", folder=target or "~"),
                    kind="error",
                )
            return None
        finally:
            await asyncio.to_thread(controller.stop)
            if controller in self._probes:
                self._probes.remove(controller)

    async def _change_folder(self, target: str) -> None:
        run = self._panes[RUN_TAB_ID]
        try:
            path = await self._probe_folder(target)
            if path is not None and not self._tearing_down:
                run.write_line(self._working.set(path), kind="muted")
                self._update_prompt()
            run.write_line("", kind="plain")
        finally:
            self._run_busy = False

    async def _set_folder_from_request(self, folder: str) -> None:
        if self._run_busy:
            self.notify(BUSY_MESSAGE, severity="warning", markup=False)
            return
        self._run_busy = True
        try:
            path = await self._probe_folder(folder)
            run = self._panes[RUN_TAB_ID]
            if path is None:
                self.notify(tr("Could not open that folder on the server."), severity="warning", markup=False)
            elif not self._tearing_down:
                run.write_line(self._working.set(path), kind="muted")
                self._update_prompt()
        finally:
            self._run_busy = False

    # ------------------------------------------------------------------
    # Log tabs: probing and the picker
    # ------------------------------------------------------------------

    def _set_follow_busy(self, busy: bool) -> None:
        try:
            button = self.query_one("#console_follow_log", Button)
        except NoMatches:
            return
        button.loading = busy
        button.disabled = busy

    async def _ensure_logs_probed(self) -> bool:
        if self._logs_probed:
            return True
        run = self._panes[RUN_TAB_ID]
        service = self.app.log_viewer_service
        self._set_follow_busy(True)
        try:
            available = await service.probe_log_paths(
                self._connection_instance(), self.app.ssh_service,
                self.app.connection_service, rows=fleet_rows(self.app),
            )
        except SSHRefusal as exc:
            logger.warning("Log probe refused: %s", exc)
            self._refusal(run, _Refused(str(exc)))
            return False
        except Exception as exc:  # noqa: BLE001 - shown to the user
            logger.error("Error probing log paths: %s", exc)
            self.notify(self._scrub(tr("Error probing logs: {error}", error=exc)), severity="error", markup=False)
            return False
        finally:
            self._set_follow_busy(False)
        self._available_logs = list(available or [])
        self._logs_probed = True
        if not self._available_logs:
            self.notify(tr("No readable log files found"), severity="warning", markup=False)
        self._spawn(self._background_scan(), "console_scan")
        return True

    async def _background_scan(self) -> None:
        """Scan remote directories in the background for more log files."""
        try:
            discovered = await self.app.log_viewer_service.scan_log_directories(
                self._connection_instance(), self.app.ssh_service,
                self.app.connection_service, rows=fleet_rows(self.app),
            )
        except Exception as exc:  # noqa: BLE001 - best effort
            logger.debug("Background scan failed: %s", exc)
            return
        self._discovered_logs = list(discovered or [])
        if self._log_picker is not None:
            self._log_picker.set_discovered_logs(self._discovered_logs)
        extra = len(set(self._discovered_logs) - set(self._available_logs))
        if extra > 0:
            self.notify(
                trn(
                    "Discovered {count} additional log file",
                    "Discovered {count} additional log files",
                    count=extra,
                ),
                markup=False,
            )

    def action_follow_log(self) -> None:
        self._spawn(self._open_log_picker(), "console_picker")

    async def _open_log_picker(self) -> None:
        if self._picker_open:
            return
        self._picker_open = True
        try:
            if not await self._ensure_logs_probed():
                self._picker_open = False
                return
            if self.is_being_dismantled():
                self._picker_open = False
                return
            current = next((p for p, t in self._follow_tabs.items() if t == self._active_tab_id()), None)
            service = self.app.log_viewer_service
            self._log_picker = LogPickerModal(
                available_logs=self._available_logs,
                discovered_logs=self._discovered_logs,
                current_log=current,
                classify_fn=service.classify_log_file,
                instance=self._instance,
                log_viewer_service=service,
            )
            self.app.push_screen(self._log_picker, callback=self._on_log_picked)
        except Exception:
            self._picker_open = False
            raise

    def action_manage_paths(self) -> None:
        instance_id = real_instance_id(self.app, self._instance.get("id", ""))
        paths = self.app.log_viewer_service.get_custom_paths(instance_id)
        self.app.push_screen(
            ManagePathsModal(custom_paths=paths, instance=self._instance),
            callback=self._on_log_picked,
        )

    def action_add_path(self) -> None:
        self.app.push_screen(AddPathModal(), callback=self._on_path_added)

    def _on_log_picked(self, result: Optional[str]) -> None:
        """Handle the log picker's result.

        None cancels; ADD_PATH_SENTINEL opens the add-file dialog;
        ``adddir:<dir>`` scans a directory; ``browse:<path>`` saves a custom
        path and follows it; EDIT/REMOVE sentinels edit or remove a custom
        path; any other string is a log to follow.
        """
        self._picker_open = False
        self._log_picker = None
        if result is None:
            return
        if result == ADD_PATH_SENTINEL:
            self.action_add_path()
        elif result.startswith("adddir:"):
            self._spawn(self._add_directory(result[len("adddir:"):]), "console_adddir")
        elif result.startswith("browse:"):
            self._save_and_follow(result[len("browse:"):])
        elif result.startswith(EDIT_PATH_SENTINEL):
            parts = result[len(EDIT_PATH_SENTINEL):].split("\n", 1)
            if len(parts) == 2:
                self._edit_custom_path(parts[0], parts[1])
        elif result.startswith(REMOVE_PATH_SENTINEL):
            self._remove_custom_path(result[len(REMOVE_PATH_SENTINEL):])
        else:
            self._spawn(self._follow(result), "console_follow")

    def _custom_paths(self) -> List[str]:
        instance_id = real_instance_id(self.app, self._instance.get("id", ""))
        return self.app.log_viewer_service.get_custom_paths(instance_id)

    def _store_custom_paths(self, paths: List[str]) -> None:
        instance_id = real_instance_id(self.app, self._instance.get("id", ""))
        self.app.log_viewer_service.set_custom_paths(instance_id, paths)

    def _save_and_follow(self, path: str) -> None:
        existing = self._custom_paths()
        if path not in existing:
            existing.append(path)
            self._store_custom_paths(existing)
        if path not in self._available_logs:
            self._available_logs.append(path)
        self._spawn(self._follow(path), "console_follow")

    def _on_path_added(self, result: Optional[str]) -> None:
        if result is None:
            return
        existing = self._custom_paths()
        if result not in existing:
            existing.append(result)
            self._store_custom_paths(existing)
            self.notify(tr("Added custom path: {path}", path=result), markup=False)
        if result not in self._available_logs:
            self._available_logs.append(result)
        self._spawn(self._follow(result), "console_follow")

    def _edit_custom_path(self, old_path: str, new_path: str) -> None:
        existing = self._custom_paths()
        if old_path in existing:
            existing[existing.index(old_path)] = new_path
            self._store_custom_paths(existing)
        if old_path in self._available_logs:
            self._available_logs[self._available_logs.index(old_path)] = new_path
        elif new_path not in self._available_logs:
            self._available_logs.append(new_path)
        old_tab = self._follow_tabs.get(old_path)
        if old_tab:
            self._spawn(self._refollow(old_tab, new_path), "console_refollow")
        self.notify(tr("Updated: {name}", name=new_path.split('/')[-1]), markup=False)

    async def _refollow(self, old_tab: str, new_path: str) -> None:
        await self._close_tab(old_tab)
        await self._follow(new_path)

    def _remove_custom_path(self, path: str) -> None:
        existing = self._custom_paths()
        if path in existing:
            existing.remove(path)
            self._store_custom_paths(existing)
            self.notify(tr("Removed: {path}", path=path), markup=False)
        if path in self._available_logs:
            self._available_logs.remove(path)

    async def _add_directory(self, directory: str) -> None:
        """Scan a remote directory and add its log files to the picker's list."""
        self.notify(tr("Scanning directory: {directory}...", directory=directory), markup=False)
        try:
            discovered = await self.app.log_viewer_service.add_custom_directory(
                self._connection_instance(), directory, self.app.ssh_service,
                self.app.connection_service, rows=fleet_rows(self.app),
            )
        except Exception as exc:  # noqa: BLE001 - shown to the user
            logger.error("Error adding directory %s: %s", directory, exc)
            self.notify(
                tr("Error scanning {directory}: {error}", directory=directory, error=exc),
                severity="error", markup=False,
            )
            return
        new_paths = [p for p in discovered if p not in self._available_logs]
        self._available_logs.extend(new_paths)
        for path in new_paths:
            if path not in self._discovered_logs:
                self._discovered_logs.append(path)
        if new_paths:
            self.notify(
                trn(
                    "Added {count} log file from {directory}",
                    "Added {count} log files from {directory}",
                    count=len(new_paths), directory=directory,
                ),
                markup=False,
            )
        else:
            self.notify(
                tr("No log files found in {directory}", directory=directory),
                severity="warning", markup=False,
            )

    # ------------------------------------------------------------------
    # Log tabs: following
    # ------------------------------------------------------------------

    async def _follow(self, path: str) -> None:
        """Follow *path* in its own tab, or show the tab that already follows it."""
        existing = self._follow_tabs.get(path)
        if existing and existing in self._panes:
            self._show_tab(existing)
            return
        if self.is_being_dismantled() or self._tearing_down:
            return
        title = os.path.basename(path.rstrip("/")) or path
        pane = await self._add_stream_tab(title, full_path=path, follow_key=path)
        await self._start_log_stream(pane, path)

    async def _start_log_stream(self, pane: ConsoleTab, path: str) -> None:
        from servonaut.services.ssh_credentials import VaultCredentialError, ssh_identity_kwargs

        service = self.app.log_viewer_service
        static = service.classify_log_file(path) in ("compressed", "rotated")
        if static:
            self._static_tabs.add(pane.tab_id)
        config = self.app.config_manager.get()
        read_cmd = service.get_read_command(path, _int_setting(config, "log_viewer_tail_lines", 1000))
        try:
            conn = await service.resolve_connection(
                self._connection_instance(), self.app.ssh_service, self.app.connection_service,
                team_rows=team_rows(self.app), rows=fleet_rows(self.app),
            )
            self._bw_key_reason = conn.get(BW_KEY_UNAVAILABLE)
            argv = self.app.ssh_service.build_ssh_command(
                host=conn["host"],
                username=conn["username"],
                key_path=conn["key_path"],
                proxy_args=conn["proxy_args"],
                remote_command=read_cmd,
                port=conn["port"],
                extra_options=conn.get("extra_options") or [],
                **{k: v for k, v in ssh_identity_kwargs(conn).items() if v},
            )
        except (VaultCredentialError, SSHRefusal) as exc:
            self._refusal(pane, _Refused(str(exc)))
            return
        if self.is_being_dismantled() or self._tearing_down or pane.tab_id not in self._panes:
            return
        logger.debug("Starting log stream for %s", path)
        controller = self._make_controller(argv)

        def _ended(code: Optional[int], duration: float, stopped: bool) -> None:
            self._finish_log(pane, controller, stopped)

        pane.attach(controller, on_end=_ended)
        self._empty_timers[pane.tab_id] = self.set_timer(
            3.0, lambda: self._check_empty_output(pane),
        )

    def _check_empty_output(self, pane: ConsoleTab) -> None:
        """Hint when no log output has arrived after the initial delay."""
        self._empty_timers.pop(pane.tab_id, None)
        if pane.tab_id not in self._panes or not pane.running:
            return
        if pane.lines or pane.tab_id in self._static_tabs:
            return
        pane.write_line(tr("No output received — file may be empty or inactive."), kind="error")
        pane.write_line(
            tr("New lines will appear here as they are written to the log."), kind="muted",
        )

    def _finish_log(self, pane: ConsoleTab, controller: Any, stopped: bool) -> None:
        """A log stream ended: stopped by the user, EOF of a static file, or an error."""
        if stopped:
            pane.write_line(tr("■ stopped"), kind="muted")
            return
        diagnostics = str(getattr(controller, "diagnostics", "") or "")
        full = str(getattr(controller, "stderr_text", "") or "")
        errors = [
            line for line in full.splitlines()
            if line.strip() and not line.startswith("Warning:")  # not-ui: ssh output
        ]
        if errors:
            pane.write_line(tr("SSH error: {error}", error=errors[-1]), kind="error")
            if is_ssh_login_refusal(diagnostics or full):
                notice = bw_key_notice(self._bw_key_reason)
                if notice:
                    pane.write_line(self._scrub(notice), kind="error")
        if pane.tab_id in self._static_tabs:
            if len(pane.lines) > 0 and not errors:
                ending = tr("End of file")
                pane.write_line(f"--- {ending} ---", kind="muted")
            elif not errors:
                pane.write_line(tr("File is empty (0 lines)"), kind="error")
