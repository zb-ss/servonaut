"""SecretsSetupScreen — guided Bitwarden onboarding in the TUI (Layer B1).

The graphical twin of ``servonaut secrets setup``. Both surfaces drive the
SAME stateless helpers in :mod:`servonaut.services.bws_onboarding` and the
SAME ``PUT /api/v1/me/secrets-config`` client method, so the flow is
identical: install bws → set the token → PICK a project by name (no UUID
paste) → TEST the connection → save the personal SecretsConfig.

Security invariants (carried from the CLI + provider):
- The bws access token is read from an env var and never rendered,
  logged, or persisted — only its env-var NAME + the project_id are saved.
- Any bws-side error text is already token-scrubbed by the helper layer.
- Every user-controlled string is escaped before interpolation into Rich
  markup.
"""
from __future__ import annotations

import asyncio
import logging
import os
import signal

from typing import List, Optional

from servonaut.i18n import tr, trn
from servonaut.utils.markup import escape_markup as escape
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import (
    Button,
    Footer,
    Input,
    OptionList,
    Static,
)
from textual.widgets.option_list import Option

from servonaut.screens._busy_work import BusyWork
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.widgets.action_button import action_label
from servonaut.widgets.busy_indicator import BusyIndicator
from servonaut.widgets.dialogs import (
    DialogActions,
    DialogBody,
    DialogFrame,
    DialogNotificationSpace,
)
from servonaut.services import bws_onboarding as bws
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen

logger = logging.getLogger(__name__)


def _signal_bws_proc(proc: asyncio.subprocess.Process, sig: int) -> None:
    """Signal *proc* and its POSIX process group so child installers exit cleanly."""
    if os.name == "posix":
        pid = getattr(proc, "pid", None)
        if isinstance(pid, int) and not isinstance(pid, bool) and pid > 0:
            try:
                os.killpg(pid, sig)
                return
            except (ProcessLookupError, PermissionError, OSError):
                pass
    try:
        if sig == signal.SIGTERM:
            proc.terminate()
        else:
            proc.kill()
    except ProcessLookupError:
        pass


class BwsInstallConfirmModal(ButtonKeysMixin, ModalScreen[bool]):
    """Confirm running the external package manager command to install ``bws``."""

    BINDINGS = [
        Binding("escape", "cancel", tr("Cancel"), show=True),
        Binding("y", "press_button('bws_install_confirm')", tr("Install"), show=False),
    ]
    AUTO_FOCUS = "#bws_install_cancel"

    def __init__(self, command: str) -> None:
        super().__init__(classes="dialog-screen")
        self._command = command

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(tr("[bold]Install Bitwarden Secrets CLI (bws)?[/bold]"), id="bws_install_title"),
            body=DialogBody(
                Static(
                    "\n".join((
                        tr("Servonaut will download and install bws by running:"),
                        f"  {self._command}",
                        "",
                        tr("Proceed?"),
                    )),
                    markup=False,
                ),
            ),
            actions=DialogActions(
                Button(tr("Cancel"), id="bws_install_cancel"),
                Button(action_label(tr("Install bws"), "y"), id="bws_install_confirm", variant="warning"),
            ),
            id="bws_install_modal",
            size="compact",
            severity="warning",
        )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "bws_install_confirm")

    def action_cancel(self) -> None:
        self.dismiss(False)


class SecretsSetupScreen(ButtonKeysMixin, WorkspaceScreen):
    """Guided bws onboarding wizard.

    Stateful only in the sense that it remembers the token env-var name
    and the currently-selected project between button presses; all real
    work happens in background workers over the shared service layer.
    """

    DEFAULT_CSS = """
    SecretsSetupScreen .workspace-content > BusyIndicator.read-loading {
        dock: top;
        height: 1;
    }
    """

    CHAT_REFLOW = True
    # Body padding and scrollbar plus the List projects / Test connection /
    # Save row at the global button minimum with its margins.
    CHAT_MIN_CONTENT_WIDTH = 62
    # Readiness and the project picker stack before either becomes cramped.
    CONTENT_NARROW_WIDTH = 92

    BINDINGS = [
        Binding("escape", "back", tr("Back"), show=True),
        # An Input has focus here, so the keys are ctrl+ keys.
        Binding("ctrl+n", "press_button('setup_install_bws')", tr("Install bws"), show=True),
        Binding("ctrl+l", "press_button('list_projects')", tr("List projects"), show=True),
        Binding("ctrl+t", "press_button('test_conn')", tr("Test connection"), show=True),
        Binding("ctrl+s", "press_button('save')", tr("Save"), show=True),
        Binding("ctrl+o", "press_button('setup_open_login')", tr("Open login"), show=False),
    ]

    def __init__(self) -> None:
        super().__init__()
        self._read_loading = BusyWork(self, "#read_loading")
        self._selected_project_id: str = ""
        self._installing_bws: bool = False

    # ------------------------------------------------------------------
    # Compose
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls(tr("Secrets setup"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            with Container(id="secrets_setup_container", classes="workspace-content"):
                yield BusyIndicator(id="read_loading", classes="read-loading")
                with Vertical(classes="secrets_setup_heading"):
                    yield Static(tr("Connect Bitwarden"), id="secrets_setup_title", classes="screen-title")
                    yield Static(
                        tr(
                            "Choose a project, verify access, then save your personal store. "
                            "Your access token stays in your environment."
                        ),
                        id="secrets_setup_subtitle",
                        classes="screen-description",
                    )
                with VerticalScroll(id="secrets_setup_body"):
                    with Horizontal(id="secrets_setup_workspace"):
                        with Vertical(id="secrets_setup_readiness"):
                            yield Static(tr("Before you connect"), classes="secrets_section_title")
                            yield Static("", id="setup_preflight")
                            yield Button(action_label(tr("Install bws"), "ctrl+n"), id="setup_install_bws")
                        with Vertical(id="secrets_setup_project"):
                            yield Static(tr("Personal secret store"), classes="secrets_section_title")
                            yield Static(tr("Token environment variable name"), classes="setup_label")
                            yield Input(
                                value=bws.DEFAULT_TOKEN_ENV_VAR,
                                id="token_env",
                                placeholder=bws.DEFAULT_TOKEN_ENV_VAR,
                            )
                            yield Static(
                                tr("Enter the variable name, not the token value."),
                                classes="secrets_setup_note",
                            )
                            yield Static(tr("Choose a project"), classes="secrets_section_title")
                            yield OptionList(id="project_list")
                with Vertical(id="secrets_setup_actions"):
                    with VerticalScroll(id="secrets_setup_feedback"):
                        yield Static("", id="setup_status")
                    with Horizontal(id="setup_buttons"):
                        yield Button(action_label(tr("List projects"), "ctrl+l"), id="list_projects", variant="primary")
                        yield Button(action_label(tr("Test connection"), "ctrl+t"), id="test_conn")
                        yield Button(action_label(tr("Save"), "ctrl+s"), id="save", variant="success")
                        yield Button(action_label(tr("Open login"), "ctrl+o"), id="setup_open_login")
                        yield Button(tr("Back"), id="setup_back")
        yield Footer()

    def on_mount(self) -> None:
        self._render_preflight()
        self._sync_bridge_buttons()
        self.call_after_refresh(self._sync_bridge_buttons)

    def on_screen_resume(self) -> None:
        self._render_preflight()
        self._sync_bridge_buttons()

    def _bws_install_plan(self) -> tuple[Optional[List[str]], Optional[list[str]]]:
        """Return ``(install_cmd, app_argv)`` when auto-install is supported in this runtime."""
        install_cmd = bws.bws_install_command()
        if install_cmd is None:
            return None, None
        from servonaut.runtime import (
            RuntimeCapabilityError,
            detect_runtime,
            validate_launch_argv,
        )

        runtime = getattr(self.app, "runtime_layout", None)
        if runtime is None:
            runtime = detect_runtime()
        try:
            argv = list(
                validate_launch_argv(
                    runtime.current_app_argv("secrets", "install", "bws", "--yes"),
                    runtime=runtime,
                )
            )
        except RuntimeCapabilityError:
            return None, None
        return install_cmd, argv

    def _sync_bridge_buttons(
        self,
        *,
        installed: bool | None = None,
        can_auto_install: bool | None = None,
    ) -> None:
        if installed is None:
            installed = bws.bws_installed()
        if can_auto_install is None:
            install_cmd, argv = (None, None) if installed else self._bws_install_plan()
            can_auto_install = bool(install_cmd and argv)
        auth = getattr(self.app, "auth_service", None)
        show_login = auth is None or getattr(auth, "is_authenticated", None) is False
        try:
            self.query_one("#setup_install_bws", Button).display = not installed and can_auto_install
        except Exception:  # noqa: BLE001
            pass
        try:
            self.query_one("#setup_open_login", Button).display = show_login
        except Exception:  # noqa: BLE001
            pass

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _token_env(self) -> str:
        try:
            raw = self.query_one("#token_env", Input).value.strip()
        except Exception:  # noqa: BLE001 - widget not mounted yet
            raw = ""
        return raw or bws.DEFAULT_TOKEN_ENV_VAR

    def _set_status(self, message: str, *, error: bool = False) -> None:
        # Demo mode: scrub IP/host/path identifiers from the status line
        # (bws error text can echo a project host / path).
        if self.app.demo_mode and self.app.redaction_service:
            message = self.app.redaction_service.scrub_stream(message)
        colour = "$text-error" if error else "$text-success"
        try:
            self.query_one("#setup_status", Static).update(
                f"[{colour}]{escape(message)}[/{colour}]"
            )
        except Exception:  # noqa: BLE001
            pass

    def _render_preflight(self) -> None:
        """Show the install/token/entitlement readiness up front."""
        lines = []
        entitled = self._entitled()
        installed = bws.bws_installed()
        install_cmd, argv = (None, None) if installed else self._bws_install_plan()
        can_auto_install = bool(install_cmd and argv)
        token_env = self._token_env()
        token_ok = bws.token_is_set(token_env)
        # Demo mode: a custom token env-var name may embed a path. Scrubbed
        # before escaping, which would stop it matching.
        shown_env = token_env
        if self.app.demo_mode and self.app.redaction_service:
            shown_env = self.app.redaction_service.scrub_stream(token_env)
        lines.append(
            tr("✓ Entitled to secrets management")
            if entitled
            else tr("✗ Secrets management requires a Solo or Teams plan")
        )
        if installed:
            bws_line = tr("✓ bws CLI installed")
        elif can_auto_install:
            bws_line = tr(
                "✗ bws CLI installed — click Install bws or run `{command}`",
                command="servonaut secrets install bws",  # not-ui: a command to type
            )
        else:
            bws_line = tr("✗ bws CLI installed — install bws manually and add it to PATH")
        lines.append(bws_line)
        lines.append(
            tr("✓ {name} set in environment", name=escape(shown_env)) if token_ok
            else tr("✗ {name} set in environment — export it, then List projects", name=escape(shown_env))
        )
        text = "\n".join(lines)
        try:
            self.query_one("#setup_preflight", Static).update(text)
        except Exception:  # noqa: BLE001
            pass
        self._sync_bridge_buttons(installed=installed, can_auto_install=can_auto_install)

    def _entitled(self) -> bool:
        guard = getattr(self.app, "entitlement_guard", None)
        if guard is None:
            return False
        try:
            allowed, _ = guard.check("secrets_management")
            return bool(allowed)
        except Exception:  # noqa: BLE001
            return False

    # ------------------------------------------------------------------
    # Events
    # ------------------------------------------------------------------

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "token_env":
            self._render_preflight()

    def on_option_list_option_selected(
        self, event: OptionList.OptionSelected,
    ) -> None:
        if event.option_list.id == "project_list":
            self._selected_project_id = str(event.option.id or "")
            self._set_status(tr("Selected project {project}.", project=self._selected_project_id))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "list_projects":
            self.run_worker(
                self._list_projects_worker(),
                group="secrets_setup", exclusive=True, name="secrets_setup_list",
            )
        elif event.button.id == "test_conn":
            self.run_worker(
                self._test_connection_worker(),
                group="secrets_setup", exclusive=True, name="secrets_setup_test",
            )
        elif event.button.id == "save":
            self.run_worker(
                self._save_worker(),
                group="secrets_setup", exclusive=True, name="secrets_setup_save",
            )
        elif event.button.id == "setup_install_bws":
            if self._installing_bws:
                return
            self._installing_bws = True
            self.run_worker(
                self._install_bws_worker(),
                group="secrets_setup_bws", exclusive=False, name="secrets_setup_install_bws",
            )
        elif event.button.id == "setup_open_login":
            self._open_login()
        elif event.button.id == "setup_back":
            self.action_back()

    def _open_login(self) -> None:
        from servonaut.screens.login import LoginScreen

        self.app.switch_screen(LoginScreen())

    async def _install_bws_worker(self) -> None:
        try:
            install_cmd, command = self._bws_install_plan()
            if not install_cmd or not command:
                msg = tr("Automatic bws install is unavailable on this platform.")
                self._set_status(msg, error=True)
                self.notify(msg, severity="warning", markup=False)
                self._render_preflight()
                return
            confirmed = await self.app.push_screen_wait(
                BwsInstallConfirmModal(" ".join(install_cmd))
            )
            if not confirmed:
                return
            proc: asyncio.subprocess.Process | None = None
            extra_kwargs = {"start_new_session": True} if os.name == "posix" else {}
            with self._read_loading.running(tr("Installing bws…"), hold=("#setup_install_bws",)):
                try:
                    proc = await asyncio.create_subprocess_exec(
                        *command,
                        stdin=asyncio.subprocess.DEVNULL,
                        stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.PIPE,
                        **extra_kwargs,
                    )
                    stdout, stderr = await proc.communicate()
                except asyncio.CancelledError:
                    if proc is not None and proc.returncode is None:
                        _signal_bws_proc(proc, signal.SIGTERM)
                        try:
                            await asyncio.wait_for(proc.wait(), timeout=2.0)
                        except (asyncio.TimeoutError, ProcessLookupError):
                            _signal_bws_proc(proc, signal.SIGKILL)
                            try:
                                await proc.wait()
                            except ProcessLookupError:
                                pass
                        except asyncio.CancelledError:
                            _signal_bws_proc(proc, signal.SIGKILL)
                            raise
                    raise
                except OSError as exc:
                    failed = tr("Failed to install bws: {error}", error=exc)
                    self._set_status(failed, error=True)
                    self.notify(failed, severity="error", markup=False)
                    return
                if proc.returncode != 0:
                    detail = (stderr or stdout or b"").decode("utf-8", errors="replace").strip()
                    if detail:
                        msg = tr("bws install failed: {reason}", reason=detail.splitlines()[-1])
                    else:
                        msg = tr("bws install failed: exit code {code}", code=proc.returncode)
                    self._set_status(msg, error=True)
                    self.notify(msg, severity="error", markup=False)
                else:
                    self._set_status(tr("bws CLI installed."), error=False)
                    self.notify(tr("bws CLI installed."), severity="information")
            self._render_preflight()
        finally:
            self._installing_bws = False

    def action_back(self) -> None:
        self.app.pop_screen()

    # ------------------------------------------------------------------
    # Workers
    # ------------------------------------------------------------------

    async def _list_projects_worker(self) -> None:
        if not self._entitled():
            self._set_status(
                tr("Secrets management requires a Solo or Teams plan."), error=True,
            )
            return
        token_env = self._token_env()
        option_list = self.query_one("#project_list", OptionList)
        option_list.clear_options()
        self._selected_project_id = ""
        with self._read_loading.running(tr('Loading projects…')):
            try:
                projects = await bws.list_bws_projects(token_env)
            except bws.BwsOnboardingError as exc:
                self._set_status(str(exc), error=True)
                return
            if not projects:
                self._set_status(
                    tr(
                        "No projects visible to this token — create one and grant "
                        "the machine account access."
                    ),
                    error=True,
                )
                return
            for p in projects:
                label = f"{p.name or tr('(unnamed)')}  [{p.id}]"
                option_list.add_option(Option(escape(label), id=p.id))
            self._set_status(trn(
                "Found {count} project. Select one, then Test connection.",
                "Found {count} projects. Select one, then Test connection.",
                count=len(projects),
            ))

    async def _test_connection_worker(self) -> None:
        if not self._selected_project_id:
            self._set_status(tr("Select a project first."), error=True)
            return
        token_env = self._token_env()
        try:
            count = await bws.bws_test_connection(
                self._selected_project_id, token_env,
            )
        except bws.BwsOnboardingError as exc:
            self._set_status(str(exc), error=True)
            return
        self._set_status(trn(
            "Connection OK — resolved {count} secret. Ready to Save.",
            "Connection OK — resolved {count} secrets. Ready to Save.",
            count=count,
        ))

    async def _save_worker(self) -> None:
        self._sync_bridge_buttons()
        if not self._selected_project_id:
            self._set_status(tr("Select a project first."), error=True)
            return
        auth = getattr(self.app, "auth_service", None)
        api = getattr(self.app, "api_client", None)
        if auth is None or api is None:
            self._sync_bridge_buttons()
            self._set_status(tr("Sign in first."), error=True)
            return
        token_env = self._token_env()
        # Re-validate before persisting — never save an unverified config.
        try:
            await bws.bws_test_connection(self._selected_project_id, token_env)
        except bws.BwsOnboardingError as exc:
            self._set_status(tr("Not saved — {reason}", reason=exc), error=True)
            return
        config = {
            "project_id": self._selected_project_id,
            "token_env_var": token_env,
        }
        try:
            body = await api.put_user_secrets_config("bitwarden", config)
        except Exception as exc:  # noqa: BLE001 - APIError et al.
            self._set_status(tr("Failed to save: {error}", error=exc), error=True)
            return
        if isinstance(body, dict) and body.get("provider"):
            auth.apply_user_secrets_config(body)
        else:
            auth.apply_user_secrets_config(
                {"provider": "bitwarden", "config": config, "updated_at": ""}
            )
        self._rebind_provider()
        self._set_status(tr(
            "Saved. Bitwarden is now your personal secret store. "
            "The token stays in your environment."
        ))
        self.notify(tr("Personal secret store configured."), severity="information")

    def _rebind_provider(self) -> None:
        """Re-resolve + bind the provider so it's active without a restart."""
        try:
            from servonaut.services.secret_provider_resolver import (
                resolve_secret_provider,
            )
            auth = self.app.auth_service
            guard = self.app.entitlement_guard
            ssh = getattr(self.app, "ssh_service", None)
            provider = resolve_secret_provider(auth, guard)
            if ssh is not None:
                ssh.set_secret_provider(provider)
            tools = getattr(self.app, "servonaut_tools", None)
            if tools is not None:
                tools.set_secret_provider(provider)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Failed to rebind provider after setup: %s", exc)
