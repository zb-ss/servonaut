"""Google Cloud settings panel.

One switch and the accounts. The panel's Save button saves only the switch;
an account is saved from its own form (see ``gcp_accounts.py``).
"""

from __future__ import annotations

import asyncio
from dataclasses import replace
from typing import Any, Dict

from textual.app import ComposeResult
from textual.containers import Vertical
from textual.widgets import LoadingIndicator, Static, Switch

from servonaut.i18n import tr
from servonaut.screens.settings.accounts import rebuild_accounts, refresh_provider_fleet
from servonaut.screens.settings.base import SettingsPanel
from servonaut.screens.settings.forms import setting_row
from servonaut.screens.settings.gcp_accounts import (
    GcpAccountsSection,
    package_missing_sentence,
)
from servonaut.services.gcp import auth


class GcpPanel(SettingsPanel):
    """Switching Google Cloud on, and its accounts."""

    PANEL_ID = "gcp"
    TITLE = tr("Google Cloud")

    DEFAULT_CSS = """
    GcpPanel #gcp_intro,
    GcpPanel #gcp_package_warning {
        height: auto;
        padding: 0 1;
    }
    GcpPanel #gcp_intro {
        color: $text-muted;
    }
    GcpPanel #gcp_package_warning {
        color: $warning;
    }
    GcpPanel #gcp_package_loading {
        height: 1;
    }
    """

    def form_rows(self) -> ComposeResult:
        with Vertical(classes="settings-form-section"):
            yield setting_row(tr("Enabled"), Switch(value=False, id="gcp_enabled"))
            if auth.sign_in_available():
                yield Static(
                    tr(
                        "Lists the Compute Engine servers of the projects you name. "
                        "Servonaut never creates or deletes anything there. Start, stop "
                        "and reset run only when you ask for them."
                    ),
                    id="gcp_intro",
                )
            else:
                yield LoadingIndicator(id="gcp_package_loading")
                yield Static("", id="gcp_package_warning", markup=False)
        yield GcpAccountsSection(heading_classes="settings-group-title")

    def on_mount(self) -> None:
        super().on_mount()
        if self.query("#gcp_package_warning"):
            # Working out the install command may run a program.
            self.run_worker(self._show_install_hint(), group="gcp_hint", exit_on_error=False)

    async def _show_install_hint(self) -> None:
        try:
            command = await asyncio.to_thread(auth.install_hint)
        except Exception:  # noqa: BLE001 - the warning still says what is missing
            command = ""
        self.query_one("#gcp_package_warning", Static).update(package_missing_sentence(command))
        self.query_one("#gcp_package_loading").display = False

    def load(self) -> None:
        gcp = self.app.config_manager.get().gcp
        self.query_one("#gcp_enabled", Switch).value = gcp.enabled is True
        self.query_one(GcpAccountsSection).refresh_accounts()
        self._snapshot_now()

    def close_open_form(self) -> bool:
        return self.query_one(GcpAccountsSection).close_open_form()

    def refresh_after_demo_toggle(self) -> None:
        self.query_one(GcpAccountsSection).refresh_after_demo_toggle()

    def current_values(self) -> Dict[str, Any]:
        return {"enabled": self.query_one("#gcp_enabled", Switch).value}

    def on_switch_changed(self, event: Switch.Changed) -> None:
        self._dirty_watch()

    def collect(self) -> Dict[str, Any]:
        return self.current_values()

    def persist(self) -> None:
        enabled = self.collect()["enabled"]
        block = self.app.config_manager.get().gcp
        self.app.config_manager.update(gcp=replace(block, enabled=enabled))
        if rebuild_accounts(self.app):
            refresh_provider_fleet(self.app, "gcp")
        section = self.query_one(GcpAccountsSection)
        section.clear_test()
        section.refresh_accounts()
        self._finish_save(
            tr("Google Cloud is switched on.")
            if enabled
            else tr("Google Cloud is switched off. Its servers leave the server list.")
        )
