"""Mount the vault, certificate, key and secrets screens and print their text.

Run as a child process: see ``tests/i18n/_child.py``. ``VALUES`` holds what
comes from outside the app; it is shown as it is in every language. The words of
the vault service stay English for now: ``SERVICE_WORDS``, allowed in tables and
texts, never as a column title or on a button.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

from tests.i18n._child import page_texts, screen_texts, warnings

from textual.app import App

from servonaut.config.schema import AppConfig
from servonaut.screens import bw_vault_manager, ca, vault, vault_auto_bind
from servonaut.screens._ca_revoke_modal import CaRevokeModal
from servonaut.screens.bw_dir_picker import BwDirPickerModal
from servonaut.screens.bw_item_picker import BwItemPickerModal
from servonaut.screens.bw_key_import import BwKeyImportModal
from servonaut.screens.bw_passphrase_modal import BwPassphraseModal
from servonaut.screens.bw_unlock_modal import BwUnlockModal
from servonaut.screens.key_management import KeyManagementScreen
from servonaut.screens.secrets import SecretsScreen
from servonaut.screens.secrets_clear_modal import ConfirmClearCacheModal
from servonaut.screens.secrets_list import SecretsListScreen
from servonaut.screens.secrets_setup import BwsInstallConfirmModal, SecretsSetupScreen
from servonaut.screens.ssh_ref_editor import SshRefEditorModal
from servonaut.screens.vault_import_modal import VaultImportModal
from servonaut.screens.vault_rename_key_modal import VaultRenameKeyModal
from servonaut.services import bws_onboarding
from servonaut.services.bw_session_service import BwAuthState
from servonaut.services.vault import display
from tests._vault_target_harness import VAULT_A, FakeVaultService, settle, vault_screen

SERVER = {"id": "i-1", "name": "web-1", "provider": "aws", "username": "deploy"}
MEMBER = {"user_id": "u-1", "display_name": "work laptop"}
VALUES = [
    "web-1", "i-1", "deploy", "work laptop", "SVRK1-AAAA-BBBB-CCCC-DDDD",
    "Bitwarden", "CloudWatch", "CloudTrail", "AWS", "OVH", "Hetzner",
]
# What the fake vault service answers, and the words the real one adds.
SERVICE_WORDS = [
    *display._ROLE_LABELS.values(), *display._MEMBER_STATUS_LABELS.values(),
    *display._DEVICE_STATUS_LABELS.values(),
    *display.member_approval_lines(MEMBER, "12345 67890", True),
    display.approval_title(MEMBER, True),
    "Personal", "Platform team", "Waiting team", "build box", "old box", "linux", "Pending",
    "Owner of 11", "Pending of 11", "Sam Roe", "Deploy key", "Spare key", "shared", "Key 1", "Key 2", "Key 3",
    "ssh_key", "SHA256:fp", "SHA256:o", "SHA256:m", "11-k", "d-1", "d-2", "d-3", "e-1", "e-2", VAULT_A,
]


class _Host(App):
    """The parts of the real app that these screens read."""

    demo_mode = False
    redaction_service = None

    def __init__(self) -> None:
        super().__init__()
        self.config_manager = MagicMock()
        self.config_manager.get.return_value = AppConfig()
        self.auth_service = MagicMock()
        self.entitlement_guard = MagicMock()
        self.entitlement_guard.check.return_value = (True, "OK")
        self.api_client = MagicMock()
        self.ssh_service = MagicMock()
        self.ssh_service.list_available_keys.return_value = []
        self.bw_session_service = MagicMock()
        self.bw_session_service.status = AsyncMock(return_value=BwAuthState.LOCKED)
        self.vault_command_service = FakeVaultService()
        self.vault_available = True
        self.instances = [SERVER]


def _dialogs() -> dict[str, object]:
    device = {"device_id": "d-1", "name": "work laptop", "platform": "linux"}
    return {
        "reveal": vault.VaultRevealModal({"item_id": "i-1", "plaintext": {"value": "web-1"}}),
        "secret prompt": vault.VaultSecretPromptModal("", ""),
        "recovery key": vault.VaultRecoveryConfirmModal("SVRK1-AAAA-BBBB-CCCC-DDDD"),
        "safety number": vault.VaultSasConfirmModal("12345 67890"),
        "member": vault.VaultMemberApprovalModal(MEMBER, "12345 67890", True, "web-1"),
        "pending device": vault.VaultPendingDeviceModal(device),
        "resolve exposure": vault.VaultExposureActionModal(rotation=False),
        "rotate exposed key": vault.VaultExposureActionModal(rotation=True),
        "imported reference": vault.VaultImportedReferenceModal([{"name": "web-1"}, {}]),
        "imported key and server": vault.VaultImportedTeamBindingModal(None),
        "create vault": vault.VaultCreateModal([{"kind": "personal", "label": "web-1"}]),
        "bind key": vault.VaultServerTargetModal([("web-1", SERVER)]),
        "bind team key": vault.VaultServerTargetModal([("web-1", SERVER)], team_mode=True),
        "add device": vault.VaultAddDeviceModal("work laptop", key_file_missing=False),
        "add device again": vault.VaultAddDeviceModal("work laptop", key_file_missing=True),
        "fetch host keys": vault_auto_bind.AutoBindFetchConfirmModal(""),
        "import key": VaultImportModal(None, "v-1", vault_name="web-1", allow_break_glass=True),
        "rename key": VaultRenameKeyModal("web-1"),
        "turn on certificates": ca.CaEnableConfirmModal("web-1"),
        "revoke certificate": ca.CaRevokeConfirmModal(team="web-1", serial=7),
        "revoke unknown certificate": ca.CaRevokeConfirmModal(
            team="web-1", serial=7, lookup_status="not_found",
        ),
        "choose certificate": CaRevokeModal(),
        "ssh reference": SshRefEditorModal(SERVER),
        "clear secrets": ConfirmClearCacheModal(personal_config_cached=True),
        "install tool": BwsInstallConfirmModal("web-1"),
        "folder": BwDirPickerModal(),
        "item": BwItemPickerModal(folder_name="web-1"),
        "import from folder": BwKeyImportModal(Path("/nonexistent")),
        "passphrase": BwPassphraseModal("web-1"),
        "unlock": BwUnlockModal(),
        "attach reference": bw_vault_manager._BwRefServerPickerModal(
            [SERVER], item_name="web-1", mode="attach",
        ),
        "manage reference": bw_vault_manager._BwRefServerPickerModal(
            [SERVER], item_name="", mode="manage",
        ),
        "target vault": bw_vault_manager._VaultTargetPickerModal([{"label": "web-1"}, {}]),
    }


def _screens() -> dict[str, object]:
    return {
        "auto-bind": vault_auto_bind.VaultAutoBindScreen(),
        "certificates": ca.CaScreen(),
        "ssh keys": KeyManagementScreen(),
        "secrets": SecretsScreen(),
        "secrets list": SecretsListScreen(),
        "bitwarden keys": bw_vault_manager.BwVaultManagerScreen(),
    }


async def _vault_views(app: App, pilot) -> dict[str, dict]:
    """The Vault screen with each of its five lists."""
    await app.push_screen(vault.VaultScreen())
    await settle(app, pilot)
    shown = {}
    for view in ("vaults", "items", "devices", "roster", "exposures"):
        await vault_screen(app).run_action(view)
        await settle(app, pilot)
        shown[f"vault {view}"] = page_texts(vault_screen(app))
    await app.pop_screen()
    return shown


async def _setup_views(app: App, pilot) -> dict[str, dict]:
    """The setup page with the tool installed, installable from here, and only by hand."""
    states = {
        "installed": (True, None),
        "installable": (False, ["cargo", "install", "bws"]),
        "by hand": (False, None),
    }
    shown = {}
    for name, (installed, command) in states.items():
        with (
            patch.object(bws_onboarding, "bws_installed", return_value=installed),
            patch.object(bws_onboarding, "bws_install_command", return_value=command),
        ):
            screen = SecretsSetupScreen()
            await app.push_screen(screen)
            await pilot.pause()
            shown[f"secrets setup, {name}"] = {**page_texts(screen), **screen_texts(screen)}
            await app.pop_screen()
    return shown


async def _collect() -> dict[str, object]:
    app = _Host()
    shown: dict[str, object] = {}
    async with app.run_test(size=(160, 50)) as pilot:
        for name, screen in {**_dialogs(), **_screens()}.items():
            await app.push_screen(screen)
            await pilot.pause()
            shown[name] = {**page_texts(screen), **screen_texts(screen)}
            await app.pop_screen()
        shown.update(await _setup_views(app, pilot))
        shown.update(await _vault_views(app, pilot))
    return {
        "dialogs": shown, "values": VALUES, "service_words": SERVICE_WORDS, "warnings": warnings,
    }


print(json.dumps(asyncio.run(_collect())))
