"""Azure settings panel.

One switch and the accounts. The panel's Save button saves only the switch;
an account is saved from its own form (see ``azure_accounts.py``).
"""

from __future__ import annotations

import asyncio
from dataclasses import replace
from typing import Any, Dict

from textual.app import ComposeResult
from textual.containers import Vertical
from textual.widgets import LoadingIndicator, Static, Switch

from servonaut.config.azure_accounts import SIGN_IN_MACHINE, azure_accounts
from servonaut.i18n import tr
from servonaut.screens.settings.accounts import rebuild_accounts, refresh_provider_fleet
from servonaut.screens.settings.azure_accounts import (
    AzureAccountsSection,
    package_missing_sentence,
)
from servonaut.screens.settings.base import SettingsPanel
from servonaut.screens.settings.forms import setting_row
from servonaut.services.azure import auth


class AzurePanel(SettingsPanel):
    """Switching Azure on, and its accounts."""

    PANEL_ID = "azure"
    TITLE = "Azure"  # not-ui: a product name

    DEFAULT_CSS = """
    AzurePanel #azure_intro,
    AzurePanel #azure_package_warning {
        height: auto;
        padding: 0 1;
    }
    AzurePanel #azure_intro {
        color: $text-muted;
    }
    AzurePanel #azure_package_warning {
        color: $warning;
    }
    AzurePanel #azure_package_loading {
        height: 1;
    }
    """

    def form_rows(self) -> ComposeResult:
        with Vertical(classes="settings-form-section"):
            yield setting_row(tr("Enabled"), Switch(value=False, id="azure_enabled"))
            yield Static(
                tr(
                    "Lists virtual machines and starts, stops and restarts them. "
                    "Servonaut never creates or deletes anything there."
                ),
                id="azure_intro",
            )
            yield LoadingIndicator(id="azure_package_loading")
            yield Static("", id="azure_package_warning", markup=False)
        yield AzureAccountsSection(heading_classes="settings-group-title")

    def on_mount(self) -> None:
        super().on_mount()
        self._show_package_warning()

    def _show_package_warning(self) -> None:
        """Only an account that uses this computer's login needs the library."""
        warning = self.query_one("#azure_package_warning", Static)
        loading = self.query_one("#azure_package_loading")
        config = self.app.config_manager.get()
        needed = not auth.sign_in_available() and any(
            account.sign_in == SIGN_IN_MACHINE for account in azure_accounts(config)
        )
        warning.display = loading.display = needed
        if needed:
            # Working out the install command may run a program.
            self.run_worker(
                self._show_install_hint(), group="azure_hint", exclusive=True,
                exit_on_error=False,
            )

    async def _show_install_hint(self) -> None:
        try:
            command = await asyncio.to_thread(auth.install_hint)
        except Exception:  # noqa: BLE001 - the warning still says what is missing
            command = ""
        self.query_one("#azure_package_warning", Static).update(package_missing_sentence(command))
        self.query_one("#azure_package_loading").display = False

    def on_contract_accounts_section_saved(self) -> None:
        self._show_package_warning()

    def load(self) -> None:
        azure = self.app.config_manager.get().azure
        self.query_one("#azure_enabled", Switch).value = azure.enabled is True
        self.query_one(AzureAccountsSection).refresh_accounts()
        self._snapshot_now()

    def close_open_form(self) -> bool:
        return self.query_one(AzureAccountsSection).close_open_form()

    def refresh_after_demo_toggle(self) -> None:
        self.query_one(AzureAccountsSection).refresh_after_demo_toggle()

    def current_values(self) -> Dict[str, Any]:
        return {"enabled": self.query_one("#azure_enabled", Switch).value}

    def on_switch_changed(self, event: Switch.Changed) -> None:
        self._dirty_watch()

    def collect(self) -> Dict[str, Any]:
        return self.current_values()

    def persist(self) -> None:
        enabled = self.collect()["enabled"]
        block = self.app.config_manager.get().azure
        self.app.config_manager.update(azure=replace(block, enabled=enabled))
        if rebuild_accounts(self.app):
            refresh_provider_fleet(self.app, "azure")
        section = self.query_one(AzureAccountsSection)
        section.clear_test()
        section.refresh_accounts()
        self._finish_save(
            tr("Azure is switched on.")
            if enabled
            else tr("Azure is switched off. Its servers leave the server list.")
        )
