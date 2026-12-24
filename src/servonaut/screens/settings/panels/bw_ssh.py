"""Bitwarden SSH vault settings panel.

Configures personal Bitwarden vault wiring: which vault URL the CLI queries
when resolving per-instance SSH credential refs, and an optional default
collection ID. The config lives server-side at ``/api/v1/me/ssh-config`` —
not in ``config.json`` — so persistence goes through
``bw_ssh_config_service.put_personal_config`` rather than
``config_manager.update``.

402 from the API means the feature requires a paid plan; the panel surfaces
an upgrade notice and leaves the form open so the user can note their input.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, Optional

from servonaut.utils.markup import escape_markup as escape
from textual import events
from textual.app import ComposeResult
from textual.containers import Container, Horizontal, VerticalGroup
from textual.css.query import NoMatches
from textual.widgets import Button, Input, Static

from servonaut.i18n import tr, trc
from servonaut.screens.bw_unlock_modal import BW_UNLOCK_SCOPE_NOTE
from servonaut.services.plan_labels import PRICING_URL
from servonaut.screens.settings.base import SettingsPanel, ValidationError
from servonaut.screens.settings.forms import setting_row
from servonaut.widgets.sidebar import is_nav_route_visible
from servonaut.widgets._layout_refit import LayoutRefitMixin

logger = logging.getLogger(__name__)


class _VaultFormActions(LayoutRefitMixin, Horizontal):
    """Keep the inline action captions intact at the actual form width."""

    def on_resize(self, event: events.Resize) -> None:
        self._apply_width(event.size.width)

    def _refit_for_layout(self) -> None:
        self._apply_width(self._size.width)

    def _apply_width(self, width: int) -> None:
        self._mark_layout_fitted()
        # Two equal columns need Cancel's 6 cells, borders/line padding, and a gap.
        self.set_class(width < 21, "-stacked")


class BwSshPanel(SettingsPanel):
    """Bitwarden SSH vault wiring — vault_url + default_collection_id.

    Unlike other panels this one persists via the cloud API (PUT
    ``/api/v1/me/ssh-config``) rather than ``config_manager``.  The panel
    follows the same SettingsPanel contract: status section for current state,
    an inline edit form that can be shown/hidden, a Save button that triggers
    an async worker, and Cancel to hide the form without saving.
    """

    PANEL_ID = "bw_ssh"
    TITLE = tr("Bitwarden SSH vault")

    # Identifiers demo mode hides; see SettingsPanel.DEMO_REDACTED_FIELDS.
    DEMO_REDACTED_FIELDS = {
        "bw_ssh_vault_url": "redact_url",
        "bw_ssh_default_collection_id": "redact_identifier",
        "bw_ssh_vault_folder": "redact_name",
    }

    DEFAULT_CSS = """
    BwSshPanel .bw-status-row {
        height: auto;
        margin: 0 0 1 0;
    }
    BwSshPanel .bw-form {
        height: auto;
        border: round $primary;
        padding: 1 2;
        margin: 1 0;
    }
    BwSshPanel .bw-form-actions {
        height: auto;
        margin: 1 0 0 0;
    }
    BwSshPanel .bw-actions-row {
        height: auto;
        margin: 0 0 1 0;
    }
    BwSshPanel #btn_bw_open_vault {
        width: auto;
    }
    """

    def __init__(self) -> None:
        super().__init__()
        # Cached server response from get_personal_config; None = not yet loaded.
        self._bw_ssh_config: Optional[Dict[str, Any]] = None

    def form_rows(self) -> ComposeResult:
        """Yield the vault-wiring status, action button, and inline edit form."""
        with VerticalGroup(classes="settings-access-context"):
            intro = tr("Set up vault wiring to resolve per-instance SSH keys from your Bitwarden vault.")
            yield Static(
                f"[dim]{intro}[/dim]",
                classes="note",
            )
            yield Static(
                f"[dim]{BW_UNLOCK_SCOPE_NOTE}[/dim]",
                id="bw_unlock_scope",
                classes="note",
            )
        with VerticalGroup(classes="settings-access-status"):
            yield Static(
                f"[dim]{tr('Not configured.')}[/dim]",
                id="bw_ssh_status",
                classes="bw-status-row",
            )
            yield Static(
                f"[dim]{tr('Bitwarden CLI: checking…')}[/dim]",
                id="bw_session_status",
                classes="bw-status-row",
            )
            yield Horizontal(
                Button(tr("Edit"), id="btn_bw_ssh_edit", variant="default"),
                Button(tr("Unlock now"), id="btn_bw_unlock", variant="default"),
                Button(tr("Open SSH vault"), id="btn_bw_open_vault", variant="default"),
                classes="bw-actions-row",
            )
        yield Container(
            Static(f"[bold]{tr('Edit vault wiring')}[/bold]", classes="section_header"),
            setting_row(
                tr("Vault URL"),
                Input(
                    id="bw_ssh_vault_url",
                    placeholder="https://vault.bitwarden.com",  # not-ui: example address
                ),
            ),
            setting_row(
                tr("Default Collection ID (optional)"),
                Input(
                    id="bw_ssh_default_collection_id",
                    placeholder="",
                ),
            ),
            setting_row(
                tr("Vault folder"),
                Input(
                    id="bw_ssh_vault_folder",
                    placeholder="Servonaut",  # not-ui: default folder name
                ),
            ),
            _VaultFormActions(
                Button(tr("Save"), id="btn_bw_ssh_save", variant="primary"),
                Button(tr("Cancel"), id="btn_bw_ssh_cancel", variant="default"),
                classes="bw-form-actions",
            ),
            id="bw_ssh_vault_form",
            classes="bw-form",
        )

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def on_mount(self) -> None:
        """Hide the form immediately, then kick off the async config fetch."""
        try:
            self._hide_form()
        except Exception:
            pass
        self._sync_vault_button_visibility()
        self._load_bw_ssh_config()
        self._refresh_session_status()

    def _sync_vault_button_visibility(self) -> None:
        """Show Open SSH vault only when the user is signed in and entitled."""
        try:
            self.query_one("#btn_bw_open_vault", Button).display = is_nav_route_visible(
                self.app, "nav_bw_vault"
            )
        except Exception:
            pass

    def load(self) -> None:
        """Snapshot current widget state (no config.json fields to load here).

        The real population happens via the async worker initiated in
        :meth:`on_mount`.  ``_snapshot_now`` is called here so the base
        class dirty-tracker has a baseline; it will always reflect "empty
        form" until the worker populates the inputs and we snapshot again.
        """
        self._sync_vault_button_visibility()
        self._snapshot_now()

    def current_values(self) -> Dict[str, Any]:
        """Return current form values for dirty comparison."""
        try:
            vault_url = self._field_value("bw_ssh_vault_url").strip()
            collection_id = self._field_value("bw_ssh_default_collection_id").strip()
            vault_folder = self._field_value("bw_ssh_vault_folder").strip()
        except Exception:
            return {}
        return {
            "vault_url": vault_url,
            "default_collection_id": collection_id,
            "vault_folder": vault_folder,
        }

    def collect(self) -> Dict[str, Any]:
        """Validate form fields and return values to persist.

        Raises:
            ValidationError: When vault URL is empty or not http/https.
        """
        vault_url = self._field_value("bw_ssh_vault_url").strip()
        if not vault_url:
            raise ValidationError("bw_ssh_vault_url", tr("Vault URL is required."))
        if not (vault_url.startswith("http://") or vault_url.startswith("https://")):
            raise ValidationError(
                "bw_ssh_vault_url",
                tr("Vault URL must start with http:// or https://"),
            )
        collection_id = (
            self._field_value("bw_ssh_default_collection_id").strip() or None
        )
        return {"vault_url": vault_url, "default_collection_id": collection_id}

    def persist(self) -> None:
        """Validate via :meth:`collect` then launch the async save worker.

        Unlike other panels, the actual write is async (API call).  Collect
        validates inputs eagerly; the worker handles the network path.
        """
        # The vault folder is a local-only discovery preference — persist it
        # first (no paid plan / API required) so it survives even if the
        # server-side vault wiring save returns 402.
        self._persist_vault_folder()
        fields = self.collect()
        self.run_worker(
            self._do_save_bw_ssh_config(
                vault_url=fields["vault_url"],
                collection_id=fields.get("default_collection_id"),
            ),
            group="settings_bw_ssh",
            exclusive=True,
        )

    def _persist_vault_folder(self) -> None:
        """Write the vault folder name to the local config (no API call)."""
        try:
            folder = self._field_value("bw_ssh_vault_folder").strip() or "Servonaut"  # not-ui: stored folder name
        except Exception:
            return
        try:
            self.app.config_manager.update(bw_vault_folder=folder)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Failed to persist vault folder: %s", exc)

    # ------------------------------------------------------------------
    # Button overrides (panel-specific buttons beyond the base Save)
    # ------------------------------------------------------------------

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Handle Edit / Cancel in addition to the base Save logic."""
        button_id = event.button.id or ""
        if button_id == "btn_bw_ssh_save":
            event.stop()
            event.prevent_default()
            self.query_one(f"#save_{self.PANEL_ID}", Button).press()
            return
        if button_id == "btn_bw_ssh_edit":
            event.stop()
            self._show_form()
            return
        if button_id == "btn_bw_ssh_cancel":
            event.stop()
            self._hide_form()
            return
        if button_id == "btn_bw_unlock":
            event.stop()
            self.run_worker(
                self._do_unlock_now(),
                group="settings_bw_ssh",
                exclusive=True,
            )
            return
        if button_id == "btn_bw_open_vault":
            event.stop()
            if not is_nav_route_visible(self.app, "nav_bw_vault"):
                return
            from servonaut.screens.bw_vault_manager import BwVaultManagerScreen

            self.app.push_screen(BwVaultManagerScreen())
            return
        # Delegate the panel Save button + any other buttons to the base class.
        super().on_button_pressed(event)

    async def _do_unlock_now(self) -> None:
        """Push the unlock modal, then refresh the session status line."""
        from servonaut.screens.bw_unlock_modal import BwUnlockModal

        svc = getattr(self.app, "bw_session_service", None)
        if svc is None:
            self.app.notify(
                tr("Bitwarden session service unavailable."),
                severity="warning",
                markup=False,
            )
            return
        await self.app.push_screen_wait(BwUnlockModal(svc))
        await self._do_refresh_session_status()

    # ------------------------------------------------------------------
    # Local Bitwarden CLI session status
    # ------------------------------------------------------------------

    def _refresh_session_status(self) -> None:
        """Kick off a background refresh of the bw session status line."""
        self.run_worker(
            self._do_refresh_session_status(),
            group="settings_bw_ssh",
            name="bw_session_status",
            exclusive=False,
        )

    async def _do_refresh_session_status(self) -> None:
        """Query :class:`BwSessionService` and update the status Static."""
        from servonaut.services.bw_session_service import BwAuthState

        try:
            status_widget = self.query_one("#bw_session_status", Static)
        except Exception:
            return

        svc = getattr(self.app, "bw_session_service", None)
        if svc is None:
            status_widget.update(f"[dim]{tr('Bitwarden CLI: unavailable.')}[/dim]")
            return

        try:
            state = await svc.status()
        except Exception as exc:  # noqa: BLE001
            logger.debug("bw session status refresh failed: %s", exc)
            status_widget.update(f"[dim]{tr('Bitwarden CLI: unknown.')}[/dim]")
            return

        messages = {
            BwAuthState.NOT_INSTALLED: tr("[$text-warning]Bitwarden CLI not installed.[/$text-warning]"),
            BwAuthState.UNAUTHENTICATED: tr(
                "[$text-warning]Not logged in.[/$text-warning] Run `bw login` in your terminal."
            ),
            BwAuthState.LOCKED: tr("[$text-warning]Vault locked.[/$text-warning] Use “Unlock now”."),
            BwAuthState.UNLOCKED: tr("[$text-success]Vault unlocked for this session.[/$text-success]"),
        }
        status_widget.update(messages.get(state, f"[dim]{tr('Bitwarden CLI: unknown.')}[/dim]"))

    # ------------------------------------------------------------------
    # Async load
    # ------------------------------------------------------------------

    def _load_bw_ssh_config(self) -> None:
        """Kick off a background fetch of the personal BW SSH config."""
        svc = getattr(self.app, "bw_ssh_config_service", None)
        if svc is None:
            return
        self.query_one("#bw_ssh_status", Static).update(
            f"[dim]{tr('Loading vault configuration…')}[/dim]"
        )
        self.run_worker(
            self._do_load_bw_ssh_config(),
            group="settings_bw_ssh",
            name="bw_ssh_load",
            exclusive=True,
        )

    async def _do_load_bw_ssh_config(self) -> None:
        """Fetch the current config from the API and refresh the status line."""
        from servonaut.services.api_client import APIError  # avoid import cycle

        svc = getattr(self.app, "bw_ssh_config_service", None)
        if svc is None:
            return
        try:
            config = await svc.get_personal_config()
        except APIError as exc:
            logger.warning("BW SSH config load failed: %s", exc)
            self._show_load_error(exc)
            return
        except Exception as exc:
            logger.warning("BW SSH config load failed: %s", exc)
            self._show_load_error(exc)
            return
        self._bw_ssh_config = config
        self._refresh_bw_ssh_status()

    def _show_load_error(self, exc: Exception) -> None:
        """Finish loading feedback with a literal, demo-safe failure message."""
        try:
            status = self.query_one("#bw_ssh_status", Static)
        except NoMatches:
            return
        message = tr("Could not load vault configuration: {error}", error=exc)
        redact = getattr(self.app, "redact_display_text", None)
        if callable(redact):
            message = redact(message)
        status.update(f"[$text-error]{escape(message)}[/$text-error]")

    # ------------------------------------------------------------------
    # Async save
    # ------------------------------------------------------------------

    async def _do_save_bw_ssh_config(
        self,
        vault_url: str,
        collection_id: Optional[str],
    ) -> None:
        """PUT the vault wiring to the API, handle 402 → upgrade notice."""
        from servonaut.services.api_client import APIError  # avoid import cycle
        from servonaut.services.bw_ssh_config_service import BITWARDEN_PM_PROVIDER

        svc = getattr(self.app, "bw_ssh_config_service", None)
        if svc is None:
            self.app.notify(
                tr("Bitwarden SSH config service unavailable."),
                severity="error",
                markup=False,
            )
            return
        try:
            result = await svc.put_personal_config(
                vault_url=vault_url,
                default_collection_id=collection_id,
                provider=BITWARDEN_PM_PROVIDER,
            )
        except APIError as exc:
            if exc.status == 402:
                self.app.notify(
                    tr(
                        "Personal SSH vault config requires a paid plan. Upgrade at {url}",
                        url=PRICING_URL,
                    ),
                    severity="warning",
                    markup=False,
                )
                # Keep form open so the user can review their input.
                return
            logger.error("BW SSH config save failed: %s", exc)
            self.app.notify(str(exc), severity="error", markup=False)
            return
        except Exception as exc:
            logger.error("BW SSH config save failed: %s", exc)
            self.app.notify(str(exc), severity="error", markup=False)
            return

        self._bw_ssh_config = result
        self._hide_form()
        self._refresh_bw_ssh_status()
        self._finish_save(tr("Bitwarden SSH vault config saved."))

    # ------------------------------------------------------------------
    # Form show / hide
    # ------------------------------------------------------------------

    def _show_form(self) -> None:
        """Reveal the inline form and pre-populate from the cached config."""
        cfg = self._bw_ssh_config
        inner: Dict[str, Any] = cfg.get("config") or {} if cfg else {}

        try:
            vault_url_input = self.query_one("#bw_ssh_vault_url", Input)
        except Exception:
            return

        self._show_field("bw_ssh_vault_url", inner.get("vault_url", "") if inner else "")
        self._show_field(
            "bw_ssh_default_collection_id",
            (inner.get("default_collection_id") or "") if inner else "",
        )
        # Folder pre-fill is independent — a missing widget must not abort the
        # vault/collection population above.
        try:
            from servonaut.utils.bw_folder import resolved_bw_vault_folder
            self._show_field("bw_ssh_vault_folder", resolved_bw_vault_folder(self.app))
        except Exception:
            pass

        try:
            self.query_one("#bw_ssh_vault_form").display = True
        except Exception:
            pass
        self.call_after_refresh(vault_url_input.focus)
        self._snapshot_now()

    def _hide_form(self) -> None:
        """Collapse the inline form without making an API call."""
        try:
            self.query_one("#bw_ssh_vault_form").display = False
        except Exception:
            pass

    # ------------------------------------------------------------------
    # Status line refresh
    # ------------------------------------------------------------------

    def refresh_after_demo_toggle(self) -> None:
        """The status line shows the vault URL, which demo mode hides."""
        super().refresh_after_demo_toggle()
        self._refresh_bw_ssh_status()

    def _refresh_bw_ssh_status(self) -> None:
        """Update the status Static from the cached ``_bw_ssh_config``."""
        try:
            status = self.query_one("#bw_ssh_status", Static)
        except Exception:
            return

        cfg = self._bw_ssh_config
        if cfg is None:
            hint = tr("Not configured. Set up vault wiring to resolve per-instance SSH keys.")
            status.update(f"[dim]{hint}[/dim]")
            return

        inner: Dict[str, Any] = cfg.get("config") or {}
        vault_url: str = inner.get("vault_url", "")
        updated_at: str = cfg.get("updated_at", "")

        # Demo-mode: redact vault_url (may reveal self-hosted infra endpoint).
        if getattr(self.app, "demo_mode", False) and getattr(
            self.app, "redaction_service", None
        ):
            vault_url = "[redacted]"

        url_display = escape(vault_url) if vault_url else f"[dim]{trc('vault URL', 'unknown')}[/dim]"
        if updated_at:
            ts_display = escape(str(updated_at))
            status.update(
                tr(
                    "[$text-success]Configured.[/$text-success] Vault: {url} · Updated {time}",
                    url=url_display,
                    time=ts_display,
                )
            )
        else:
            status.update(
                tr("[$text-success]Configured.[/$text-success] Vault: {url}", url=url_display)
            )

    # ------------------------------------------------------------------
    # Dirty tracking (override: snapshot after form toggles)
    # ------------------------------------------------------------------

    def on_input_changed(self, event: Input.Changed) -> None:
        """Refresh the dirty marker when the user edits either form field."""
        self._dirty_watch()
