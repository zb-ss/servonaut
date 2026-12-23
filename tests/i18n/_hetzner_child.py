"""Mount every Hetzner page, empty-handed and with an entry open, and print its text.

Run as a child process: see ``tests/i18n/_child.py``.
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

from tests.i18n._child import page_texts, screen_texts, warnings

from textual.screen import ModalScreen, Screen
from textual.widgets import DataTable

from servonaut.app import ServonautApp
from servonaut.screens._hetzner_recovery_acknowledgement import acknowledge_cloud_receipt, release_cloud_receipt
from servonaut.screens.hetzner_create import HetznerCreateScreen
from servonaut.screens.hetzner_disposable_cleanup import HetznerDisposableCleanupScreen
from servonaut.screens.hetzner_dns import HetznerDNSScreen
from servonaut.screens.hetzner_firewalls import HetznerFirewallsScreen
from servonaut.screens.hetzner_floating_ips import HetznerFloatingIPsScreen
from servonaut.screens.hetzner_images import HetznerImagesScreen
from servonaut.screens.hetzner_load_balancers import HetznerLoadBalancersScreen
from servonaut.screens.hetzner_manager import HetznerManagerScreen
from servonaut.screens.hetzner_networks import HetznerNetworksScreen
from servonaut.screens.hetzner_placement_groups import HetznerPlacementGroupsScreen
from servonaut.screens.hetzner_robot import HetznerRobotScreen
from servonaut.screens.hetzner_setup import HetznerSetupScreen
from servonaut.screens.hetzner_ssh_keys import HetznerSSHKeysScreen
from servonaut.screens.hetzner_storage_boxes import HetznerStorageBoxesScreen
from servonaut.screens.hetzner_volumes import HetznerVolumesScreen
from tests.i18n._hetzner_samples import IMAGE, MARKER, SERVICE_WORDS, VALUES, Host


# Pages that show the details of an entry when it is chosen in the table.
OPENED = {
    "dns", "firewalls", "floating ips", "images", "load balancers", "networks", "robot", "storage boxes",
    "volumes",
}


def _screens() -> dict[str, Any]:
    return {
        "create": HetznerCreateScreen,
        "create from image": lambda: HetznerCreateScreen(source_image=IMAGE),
        "cleanup": HetznerDisposableCleanupScreen, "dns": HetznerDNSScreen,
        "firewalls": HetznerFirewallsScreen, "floating ips": HetznerFloatingIPsScreen, "images": HetznerImagesScreen,
        "load balancers": HetznerLoadBalancersScreen, "manager": HetznerManagerScreen,
        "networks": HetznerNetworksScreen,
        "placement groups": HetznerPlacementGroupsScreen, "robot": HetznerRobotScreen,
        "setup": HetznerSetupScreen,
        "setup, second project": lambda: HetznerSetupScreen(add_extra=True, show_label=True),
        "ssh keys": HetznerSSHKeysScreen, "ssh keys, add": lambda: HetznerSSHKeysScreen(open_add_form=True),
        "storage boxes": HetznerStorageBoxesScreen, "volumes": HetznerVolumesScreen,
    }


def _shown(screen: Screen) -> dict[str, list[str]]:
    return {**page_texts(screen), **screen_texts(screen)}


async def _idle(app: ServonautApp, pilot: Any) -> None:
    """Wait until the page that was just opened has loaded its lists."""
    for _ in range(200):
        await pilot.pause()
        if all(worker.is_finished for worker in app.workers):
            await pilot.pause()
            return
    # The worker that opened a question runs until it is answered.
    if not isinstance(app.screen, ModalScreen):
        raise TimeoutError(f"{type(app.screen).__name__} is still loading")


async def _holds(app: ServonautApp, pilot: Any) -> dict[str, dict]:
    """The two questions about a request whose outcome is unknown."""
    service = SimpleNamespace(
        prepare_cloud_recovery_acknowledgement=AsyncMock(return_value={
            "confirmation_target": "web-1", "evidence": {"observed_ids": [801]},
            "overview": {
                "source_server": {"id": 801, "observation": "not_found"},
                "recorded_server": {"id": 801, "placement_group_id": 121, "marker_matches": False},
                "observed_resources": [{"id": 801, "name": "web-1"}],
            },
        }),
        prepare_cloud_recovery_release=AsyncMock(return_value={"confirmation_target": "web-1", "release": {}}),
    )
    shown = {}
    for name, ask in (("acknowledge hold", acknowledge_cloud_receipt), ("release hold", release_cloud_receipt)):
        base = app.screen
        app.run_worker(ask(base, service, "snapshot", 801, MARKER, lambda: True), name=name)
        while app.screen is base:
            await pilot.pause()
        shown[name] = _shown(app.screen)
        app.screen.dismiss(False)
        await pilot.pause()
    return shown


async def _collect() -> dict[str, object]:
    app = Host()
    shown: dict[str, object] = {}
    async with app.run_test(size=(160, 50)) as pilot:
        for name, make in _screens().items():
            page = make()
            await app.push_screen(page)
            await _idle(app, pilot)
            shown[name] = _shown(page)
            if name in OPENED:
                page.query(DataTable).first().focus()
                await pilot.press("enter")
                await _idle(app, pilot)
                shown[f"{name}, opened"] = _shown(app.screen)
            while app.screen is not page:
                await app.pop_screen()
            await app.pop_screen()
        shown.update(await _holds(app, pilot))
    return {
        "dialogs": shown, "values": VALUES, "service_words": SERVICE_WORDS, "warnings": warnings,
    }


if __name__ == "__main__":
    print(json.dumps(asyncio.run(_collect())))
