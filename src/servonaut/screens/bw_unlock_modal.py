"""Bitwarden unlock modal — state-aware ``bw unlock`` prompt.

Brief blocking interaction (a single password field), so it is a
:class:`~textual.screen.ModalScreen`, mirroring the Memory Sync unlock UX. The
body is state-aware: it asks :class:`BwSessionService.status` first and shows the
install / login guidance / unlock form / auto-dismiss path accordingly.

Security: the master password is read from a ``password=True`` Input and handed
straight to :meth:`BwSessionService.unlock` (env, never argv). It is never logged
or echoed.
"""

from __future__ import annotations

import logging
from typing import Optional

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Static

from servonaut.screens._close_when_shown import CloseWhenShownMixin
from servonaut.i18n import tr
from servonaut.services.bw_errors import BwError
from servonaut.services.bw_session_service import BwAuthState, BwSessionService
from servonaut.widgets.dialogs import (
    DialogActions, DialogBody, DialogFrame, DialogNotificationSpace,
)
from servonaut.widgets.secret_input import SecretInput
from servonaut.widgets.tick_boxes import TickBox

logger = logging.getLogger(__name__)

#: Who can use the keys once Bitwarden is unlocked; shown wherever the user unlocks.
BW_UNLOCK_SCOPE_NOTE = tr(
    "Unlocking also lets the app's AI chat and relay tools connect with your "
    "Bitwarden SSH keys until the app quits."
)
_CLI_DOCS_URL = "https://bitwarden.com/help/cli/"
_CLI_COMMAND = "bw"
_LOGIN_COMMAND = "bw login"  # not-ui: command


class BwUnlockModal(CloseWhenShownMixin, ModalScreen[bool]):
    """Prompt the user to unlock their Bitwarden vault.

    Dismisses ``True`` once a session is held (either it was already unlocked, or
    the user unlocked successfully), ``False`` on cancel / unusable state.
    """

    BINDINGS = [
        Binding("escape", "cancel", tr("Cancel")),
        Binding("enter", "unlock", tr("Unlock"), show=False),
    ]

    DEFAULT_CSS = ""  # Shared frame rules plus state-body rules in secrets.tcss.

    def __init__(self, session_service: Optional[BwSessionService] = None) -> None:
        super().__init__(classes="dialog-screen")
        self._svc = session_service

    def _service(self) -> Optional[BwSessionService]:
        return self._svc or getattr(self.app, "bw_session_service", None)

    def compose(self) -> ComposeResult:
        yield DialogNotificationSpace()
        actions = DialogActions()
        actions.display = False
        yield DialogFrame(
            heading=Static(
                tr("[bold $text-accent]Unlock Bitwarden vault[/bold $text-accent]"),
                id="bw_unlock_title",
            ),
            body=DialogBody(
                Vertical(
                    Static(tr("[dim]Checking Bitwarden status…[/dim]")),
                    id="bw_unlock_body",
                ),
            ),
            actions=actions,
            id="bw_unlock_container",
        )

    def on_mount(self) -> None:
        self.run_worker(self._load_state(), group="bw_session", exclusive=True)

    async def _load_state(self) -> None:
        """Resolve the bw auth state and render the matching body."""
        svc = self._service()
        if svc is None:
            self._render_unavailable()
            return

        try:
            state = await svc.status()
        except Exception as exc:  # noqa: BLE001 — status() is defensive, but never crash the modal
            logger.debug("bw status failed in unlock modal: %s", exc)
            self._render_unavailable()
            return

        if state is BwAuthState.UNLOCKED:
            self.dismiss_when_shown(True)
            return
        if state is BwAuthState.NOT_INSTALLED:
            self._render_not_installed()
            return
        if state is BwAuthState.UNAUTHENTICATED:
            self._render_unauthenticated()
            return
        self._render_locked()

    # ------------------------------------------------------------------
    # state renderers
    # ------------------------------------------------------------------

    def _body(self) -> Vertical:
        body = self.query_one("#bw_unlock_body", Vertical)
        body.remove_children()
        return body

    def _render_unavailable(self) -> None:
        self._body().mount(
            Static(
                tr("Bitwarden session service is unavailable. Sign in to Servonaut and try again."),
            ),
            Horizontal(Button(tr("Close"), variant="default", id="bw_close_btn"), classes="bw_unlock_actions"),
        )

    def _render_not_installed(self) -> None:
        self._body().mount(
            Static(tr(
                "The Bitwarden CLI (`{command}`) is not installed or not on your PATH.",
                command=_CLI_COMMAND,
            )),
            Static(tr("[dim]Install it from {url}[/dim]", url=_CLI_DOCS_URL)),
            Horizontal(Button(tr("Close"), variant="default", id="bw_close_btn"), classes="bw_unlock_actions"),
        )

    def _render_unauthenticated(self) -> None:
        self._body().mount(
            Static(tr("You are not logged in to Bitwarden.")),
            Static(tr(
                "[dim]Run `{command}` in your terminal once (email + master password "
                "+ 2FA). Servonaut handles unlock, not login.[/dim]",
                command=_LOGIN_COMMAND,
            )),
            Horizontal(Button(tr("Close"), variant="default", id="bw_close_btn"), classes="bw_unlock_actions"),
        )

    def _render_locked(self) -> None:
        self._body().mount(
            Static(tr("Enter your Bitwarden master password to unlock the vault for this session.")),
            Static(f"[dim]{BW_UNLOCK_SCOPE_NOTE}[/dim]", id="bw_unlock_scope"),
            SecretInput(placeholder=tr("Master password"), id="bw_master_pw"),
            TickBox(
                tr("Remember on this device (coming soon)"),
                value=False,
                disabled=True,
                id="bw_remember",
            ),
            Horizontal(
                Button(tr("Cancel"), variant="default", id="bw_cancel_btn"),
                Button(tr("Unlock"), variant="primary", id="bw_unlock_btn"),
                classes="bw_unlock_actions",
            ),
        )
        self.call_after_refresh(self._focus_master_password)

    def _focus_master_password(self) -> None:
        if not self.is_mounted or not self.is_current:
            return
        try:
            self.query_one("#bw_master_pw", Input).focus()
        except Exception:  # noqa: BLE001
            pass

    # ------------------------------------------------------------------
    # actions
    # ------------------------------------------------------------------

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id == "bw_master_pw":
            self.action_unlock()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        btn_id = event.button.id
        if btn_id in {"bw_cancel_btn", "bw_close_btn"}:
            self.dismiss(False)
        elif btn_id == "bw_unlock_btn":
            self.action_unlock()

    def action_cancel(self) -> None:
        self.dismiss(False)

    def action_unlock(self) -> None:
        """Kick off the unlock worker (no-op when the form isn't shown)."""
        try:
            self.query_one("#bw_master_pw", Input)
        except Exception:  # noqa: BLE001 — form not rendered (install/login state)
            return
        self.run_worker(self._do_unlock(), group="bw_session", exclusive=True)

    async def _do_unlock(self) -> None:
        svc = self._service()
        if svc is None:
            self.app.notify(tr("Bitwarden session service unavailable."), severity="error", markup=False)
            return

        master_password = self.query_one("#bw_master_pw", Input).value
        if not master_password:
            self.app.notify(tr("Master password is required."), severity="warning", markup=False)
            return

        try:
            await svc.unlock(master_password)
        except BwError as exc:
            self.app.notify(exc.message, severity="error", markup=False)
            return
        except Exception as exc:  # noqa: BLE001
            self.app.notify(tr("Unlock failed: {error}", error=exc), severity="error", markup=False)
            return

        self.app.notify(tr("Bitwarden vault unlocked for this session."), markup=False)
        self.dismiss_when_shown(True)
