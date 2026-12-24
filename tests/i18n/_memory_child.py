"""Mount the memory screens and dialogs and print their text.

Run as a child process: see ``tests/i18n/_child.py``. The screens open in the
real app with the seeded fleet and memory of the screenshot tests. ``VALUES`` holds what
comes from outside the app; it is shown as it is in every language.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any
from unittest.mock import MagicMock

from tests.i18n._child import page_texts, screen_texts, warnings

import time_machine
from textual.app import App
from textual.containers import VerticalScroll
from textual.widgets import DataTable

from servonaut.config.schema import AppConfig
from servonaut.screens import fleet_memory, memory_sync_setup
from servonaut.screens.fleet_memory import FleetMemoryScreen, FleetScanSummaryModal
from servonaut.screens.memory import MemoryScreen, PinKeyModal, SimpleConfirmModal
from servonaut.screens.memory_authored import MemoryFindingScreen
from servonaut.screens.memory_consent_modal import MemoryInjectionConsentModal
from servonaut.screens.memory_export import MemoryExportScreen
from servonaut.screens.memory_key_change import MemberKeyChangeScreen
from servonaut.screens.memory_keys import PassphraseEnrolModal
from servonaut.screens.memory_share import PurgeCopiesModal, ShareInstanceScreen
from servonaut.screens.memory_summary import AIEnhanceConsentModal, MemorySummaryScreen
from servonaut.services.aws_service import AWSService
from servonaut.services.memory import passphrase_store
from servonaut.services.memory.crypto import assess_passphrase
from servonaut.services.memory.team_wraps import KeyChange
from servonaut.services.memory.trust_notices import FINDINGS_READER_NOTICE
from servonaut.services.update_service import UpdateService
from servonaut.utils.text_fit import cut_id
from servonaut.widgets.memory_panes import MemoryDriftPane
from tests.snapshots import _harness, test_memory_bulk_share, test_memory_share
from tests.test_memory_sync_ui import _SetupSyncStub

VALUES = [
    *_harness.FLEET_NAMES, *(row["id"] for row in _harness.AWS_ROWS),
    *(cut_id(row["id"], fleet_memory._ID_CAP) for row in _harness.OVH_ROWS + _harness.HETZNER_ROWS),
    *(finding[part] for finding in _harness.FINDINGS for part in ("title", "body")),
    *_harness.NOTES.splitlines(), "custom-web-1",
    "Team A", "alice", "bob", "Lee", "web-1", "db-1", "stopped-1", "vps-1", "login refused",
    "Servonaut", "AWS", "OVH", "Hetzner", "Ollama", "OpenAI", "CloudWatch", "CloudTrail",
]


def _facts() -> list[str]:
    """The seeded facts as the table of one server's memory lists them."""
    shown = []
    for module, observed in _harness._MEMORY_MODULES.items():
        shown += [module, *observed]
        for value in observed.values():
            shown.append(", ".join(value) if isinstance(value, list) else str(value))
    return shown


# Texts of the memory service, which stay English for now, and stored data.
SERVICE_WORDS = [
    *_facts(), "agent", "deploy", "aws", "ovh", "hetzner", "colo", FINDINGS_READER_NOTICE,
    *assess_passphrase("").requirements,
]


def _dialogs() -> dict[str, object]:
    change = KeyChange("team-a", 2, "Lee", "ab" * 32, "cd" * 32, "2026-10-30T10:15:00Z")
    failed = [{"instance": "db-1", "reason": "login refused"}]
    return {
        "scan summary": FleetScanSummaryModal(["web-1"], failed, ["stopped-1"]),
        "scan summary, nothing": FleetScanSummaryModal([], []),
        "pin a value": PinKeyModal("os", "kernel", "6.1"),
        "confirm": SimpleConfirmModal("web-1"),
        "memory in prompts": MemoryInjectionConsentModal(),
        "memory in prompts, changed": MemoryInjectionConsentModal(update=True, destination="Ollama"),
        "new passphrase": PassphraseEnrolModal(mode="enrol"),
        "unlock": PassphraseEnrolModal(mode="unlock"),
        "export": MemoryExportScreen(),
        "purge copies": PurgeCopiesModal(),
        "AI summary": AIEnhanceConsentModal(["ollama"]),
        "summary": MemorySummaryScreen(title="web-1", summary="web-1", source_label="Ollama"),
        "finding": MemoryFindingScreen(
            _harness.FINDINGS[0], _harness.FINDINGS, instance=dict(_harness.FOCUS_SERVER), threshold=0.5,
        ),
        "low finding": MemoryFindingScreen(
            _harness.FINDINGS[2], _harness.FINDINGS, instance=dict(_harness.FOCUS_SERVER), threshold=0.5,
        ),
        "changed key, share": MemberKeyChangeScreen([change]),
        "changed key, share again": MemberKeyChangeScreen([change], again=True),
        "changed key, catch up": MemberKeyChangeScreen([change], mode="catch_up"),
    }


def _shown(screen: Any) -> dict[str, list[str]]:
    return {**page_texts(screen), **screen_texts(screen)}


async def _fleet_shown(screen: Any) -> dict[str, list[str]]:
    # The drift tab is not converted yet.
    await screen.query(MemoryDriftPane).remove()
    return _shown(screen)


async def _idle(pilot: Any) -> None:
    """Wait until no loading of a memory screen is running any more."""
    await _harness.wait_until(
        pilot, lambda: not any(w.group.startswith("memory") for w in pilot.app.workers), "the loading",
    )
    await pilot.pause()


async def _server_memory(pilot: Any) -> dict[str, dict]:
    """One server's memory: with nothing yet, probed, and with notes and findings."""
    app, shown = pilot.app, {}
    empty = next(row for row in app.instances if row["name"] == "web-1")
    for name, server in (("server memory, empty", empty), ("server memory", _harness.FOCUS_SERVER)):
        await app.push_screen(MemoryScreen(dict(server)))
        await _idle(pilot)
        shown[name] = _shown(app.screen)
        await app.pop_screen()
    _harness.seed_authored(app.memory_service)
    await app.push_screen(MemoryScreen(dict(_harness.FOCUS_SERVER)))
    findings = app.screen.query_one("#memory-findings-table", DataTable)
    await _harness.wait_until(pilot, lambda: findings.row_count == 2, "the findings")
    shown["server memory, notes"] = _shown(app.screen)
    await app.pop_screen()
    return shown


async def _sync_states(pilot: Any) -> dict[str, dict]:
    """The Memory Sync page in each state a key can be in."""
    app, shown = pilot.app, {}
    states = {name: value for name, value in vars(memory_sync_setup).items() if name.startswith("STATE_")}
    app.memory_sync_service = _SetupSyncStub()
    app.auth_service = MagicMock(is_authenticated=False)
    screen = memory_sync_setup.MemorySyncSetupScreen()
    await app.push_screen(screen)
    await pilot.pause()
    shown["memory sync, signed out"] = _shown(screen)
    app.auth_service = MagicMock(is_authenticated=True, plan="free")
    app.auth_service.has_feature.return_value = False
    screen._render_state()
    await pilot.pause()
    shown["memory sync, no plan"] = _shown(screen)
    app.auth_service.has_feature.return_value = True
    body = screen.query_one("#msync_body", VerticalScroll)
    for name, state in states.items():
        await body.remove_children()
        screen._mount_state(body, app.auth_service, app.memory_sync_service, state)
        await pilot.pause()
        shown[f"memory sync, {name}"] = _shown(screen)
    await app.pop_screen()
    return shown


async def _shared(pilot: Any) -> dict[str, dict]:
    """The forms that share memory with a team, and the fleet that shows it."""
    app, shown = pilot.app, {}
    app.auth_service = test_memory_share._Entitled(app.auth_service)
    app.team_memory_service = test_memory_share._TeamMemory()
    await app.push_screen(ShareInstanceScreen(dict(test_memory_share._INSTANCE)))
    await _idle(pilot)
    shown["share one server"] = _shown(app.screen)
    await app.pop_screen()
    await test_memory_share._fleet_memory_shared(pilot)
    shown["fleet memory, shared"] = await _fleet_shown(app.screen)
    await app.pop_screen()
    shown["share several servers"] = _shown(await test_memory_bulk_share._open_form(pilot))
    await app.pop_screen()
    return shown


class _Host(App):
    """The parts of the real app that the dialogs read; starts much faster than it."""

    demo_mode = False
    redaction_service = None

    def __init__(self) -> None:
        super().__init__()
        self.config_manager = MagicMock()
        self.config_manager.get.return_value = AppConfig()
        self.instances = []


async def _dialog_texts() -> dict[str, dict]:
    app, shown = _Host(), {}
    async with app.run_test(size=(160, 50)) as pilot:
        for name, dialog in _dialogs().items():
            await app.push_screen(dialog)
            await pilot.pause()
            shown[name] = _shown(dialog)
            await app.pop_screen()
    return shown


async def _collect() -> dict[str, object]:
    shown = await _dialog_texts()
    app = _harness.SnapshotApp()
    async with app.run_test(size=(160, 50)) as pilot:
        await _harness.wait_for_fleet(pilot)
        shown.update(await _server_memory(pilot))
        for tab in ("fleet", "export"):
            await app.push_screen(FleetMemoryScreen(initial_tab=tab))
            await _idle(pilot)
            shown[f"fleet memory, {tab}"] = await _fleet_shown(app.screen)
            await app.pop_screen()
        shown.update(await _shared(pilot))
        shown.update(await _sync_states(pilot))
    return {
        "dialogs": shown, "values": VALUES, "service_words": SERVICE_WORDS, "warnings": warnings,
    }


async def _seeded(_self: object, force_refresh: bool = False) -> list:
    del force_refresh
    return [dict(row) for row in _harness.AWS_ROWS]


# Nothing here may reach the network or the credential store.
UpdateService.check_for_update = lambda _self: None
AWSService.fetch_instances_cached = _seeded
passphrase_store.keyring_available = lambda: False

with time_machine.travel(_harness.FROZEN_NOW, tick=False):
    _harness.seed_home()
    print(json.dumps(asyncio.run(_collect())))
