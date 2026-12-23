"""Mount the OVH, AWS and database screens, press their buttons and print the text.

Run as a child process with one of ``PARTS``: see ``tests/i18n/_child.py``. Every page is opened with one
entry chosen in each of its tables. Then each button is pressed on a fresh page: the
form it opens is sent empty and filled in, and a question it asks is answered with yes.
"""

from __future__ import annotations

import asyncio
import json
import sys
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

from tests.i18n._child import page_texts, screen_texts, warnings

from textual.screen import ModalScreen, Screen
from textual.widgets import Button, DataTable, Input, Select

from servonaut.app import ServonautApp
from servonaut.screens import cloudtrail_browser
from servonaut.screens.aws_create import AWSCreateScreen
from servonaut.screens.aws_manager import AWSManagerScreen
from servonaut.screens.cloudtrail_browser import CloudTrailBrowserScreen
from servonaut.screens.cloudwatch_browser import CloudWatchBrowserScreen
from servonaut.screens.db_coverage_view import DbCoverageScreen
from servonaut.screens.db_credential_scan import DbCredentialScanScreen
from servonaut.screens.db_fleet_scan import DbFleetScanScreen
from servonaut.screens.ip_ban import IPBanScreen
from servonaut.screens.ovh_billing import OVHBillingScreen
from servonaut.screens.ovh_cloud_create import OVHCloudCreateScreen
from servonaut.screens.ovh_dns import OVHDNSScreen
from servonaut.screens.ovh_firewall import OVHFirewallScreen
from servonaut.screens.ovh_ip_management import OVHIPManagementScreen
from servonaut.screens.ovh_manager import OVHManagerScreen
from servonaut.screens.ovh_reinstall import OVHReinstallScreen
from servonaut.screens.ovh_resize import OVHResizeScreen
from servonaut.screens.ovh_setup import OVHSetupScreen
from servonaut.screens.ovh_snapshots import OVHSnapshotsScreen
from servonaut.screens.ovh_ssh_keys import OVHSSHKeysScreen
from servonaut.screens.ovh_storage import OVHStorageScreen
from servonaut.services import ovh_service, secret_provider_resolver
from servonaut.utils.platform_utils import set_clipboard_writer
from tests.i18n._cloud_samples import (
    ABUSE, AWS_ROW, CLOUD_ROW, GEO, KEY, SERVICE_WORDS, VALUES, VPS_ROW, Host,
)

PAGES: dict[str, Callable[[], Screen]] = {
    "aws create": AWSCreateScreen, "aws manager": AWSManagerScreen,
    "cloudtrail": CloudTrailBrowserScreen, "cloudwatch": CloudWatchBrowserScreen,
    "db coverage": DbCoverageScreen,
    "db scan": lambda: DbCredentialScanScreen(dict(AWS_ROW)),
    "db fleet scan": lambda: DbFleetScanScreen([dict(AWS_ROW), dict(VPS_ROW)]),
    "ip ban": IPBanScreen,
    "ovh billing": OVHBillingScreen, "ovh create": OVHCloudCreateScreen, "ovh dns": OVHDNSScreen,
    "ovh firewall": lambda: OVHFirewallScreen(dict(VPS_ROW)), "ovh ips": OVHIPManagementScreen,
    "ovh manager": OVHManagerScreen, "ovh manager, running server": OVHManagerScreen,
    "ovh reinstall": lambda: OVHReinstallScreen(dict(VPS_ROW)),
    "ovh resize": lambda: OVHResizeScreen(dict(VPS_ROW)),
    "ovh setup": OVHSetupScreen,
    "ovh setup, second account": lambda: OVHSetupScreen(add_extra=True, show_label=True),
    "ovh snapshots, cloud": lambda: OVHSnapshotsScreen(dict(CLOUD_ROW)),
    "ovh snapshots, vps": lambda: OVHSnapshotsScreen(dict(VPS_ROW)),
    "ovh ssh keys": OVHSSHKeysScreen, "ovh storage": OVHStorageScreen,
}
_OVH = [name for name in PAGES if name.startswith("ovh")]
# The pages are divided among several processes: each page takes a few seconds.
PARTS = {
    **{f"aws{number}": [name for name in PAGES if name not in _OVH][number - 1::2] for number in (1, 2)},
    **{f"ovh{number}": _OVH[number - 1::4] for number in (1, 2, 3, 4)},
}
# The pages opened with the cursor on the second entry of their table.
SECOND_ENTRY = {"ovh manager, running server"}
# Actions that have a key but no button.
KEYS = {"cloudwatch": ("copy_output", "ip_info"), "cloudtrail": ("copy_output",)}
# What a person could type into a field, by a part of the field's id.
TYPED = {
    "sequence": "5", "size": "10", "ttl": "600", "port": "443", "source": "10.0.0.0/8", "protocol": "tcp",
    "action": "permit", "type": "A", "target": "9.9.9.9", "hostname": "mail.example.net", "rdns": "mail.example.net",
    "ip": "9.9.9.14", "public_key": KEY, "filter": "", "search": "",
}


async def _idle(app: ServonautApp, pilot: Any) -> None:
    """Wait until the page that was just opened or used has finished its work."""
    asked = 0
    for _ in range(200):
        await pilot.pause()
        if all(worker.is_finished for worker in app.workers):
            await pilot.pause()
            return
        # The worker that opened a question runs until it is answered.
        asked = asked + 1 if isinstance(app.screen, ModalScreen) else 0
        if asked == 5:
            return
    raise TimeoutError(f"{type(app.screen).__name__} is still working")


def _buttons(page: Screen) -> dict[str, Button]:
    """The buttons a person can press now, without the ones that only lead to another page."""
    return {
        button.id: button for button in page.query(".workspace-content Button").results(Button)
        if button.id and button.region.area and not button.disabled
        and not any(word in button.id for word in ("back", "cancel", "open", "roots"))
    }


def _shown(app: Host) -> dict[str, list[str]]:
    notices, app.notices = app.notices, []
    if type(app.screen) is Screen:
        # The page closed itself; only its last notice is left.
        return {"statics": notices}
    texts = {**page_texts(app.screen), **screen_texts(app.screen)}
    return {**texts, "statics": texts["statics"] + notices}


def _type(page: Screen) -> None:
    for field in page.query(Input):
        if field.region.area and not field.value:
            known = (text for part, text in TYPED.items() if part in (field.id or ""))
            field.value = next(known, "web-2")


async def _open(app: Host, pilot: Any, name: str) -> Screen:
    app.start_over()
    page = PAGES[name]()
    await app.push_screen(page)
    await _idle(app, pilot)
    for select in page.query(Select):
        values = [value for _, value in select._options if value is not Select.NULL]
        if select.value is Select.NULL and values:
            select.value = values[0]
            await _idle(app, pilot)
    for table in page.query(DataTable):
        # Enter on a server in a provider's list opens the server's own page.
        if table.row_count and table.region.area and "_mgr_" not in (table.id or ""):
            table.focus()
            await pilot.press("enter")
            await _idle(app, pilot)
        elif name in SECOND_ENTRY:
            table.move_cursor(row=1)
            await _idle(app, pilot)
    return page


async def _close(app: ServonautApp, pilot: Any, page: Screen) -> None:
    while page in app.screen_stack:
        await app.pop_screen()
    await _idle(app, pilot)


async def _press(app: Host, pilot: Any, page: Screen, button: Button, name: str, shown: dict) -> None:
    """Press *button*; answer the question it asks with yes."""
    button.press()
    await _idle(app, pilot)
    shown[name] = _shown(app)
    if app.screen is page or page not in app.screen_stack:
        return
    if isinstance(app.screen, ModalScreen):
        kind = type(app.screen).__name__
        app.screen.dismiss("web-2" if "Prompt" in kind or "Value" in kind else True)
        await _idle(app, pilot)
        shown[f"{name}, yes"] = _shown(app)
    while page in app.screen_stack and app.screen is not page:
        await app.pop_screen()


async def _walk(app: Host, pilot: Any, name: str, shown: dict) -> None:
    page = await _open(app, pilot, name)
    shown[name] = _shown(app)
    first = list(_buttons(page))
    for pressed in first:
        if app.screen is not page or pressed not in _buttons(page):
            # The button before this one closed the page or opened a form.
            await _close(app, pilot, page)
            page = await _open(app, pilot, name)
        if pressed not in _buttons(page):
            shown.setdefault("not pressed", {"statics": []})["statics"].append(f"{name}, {pressed}")
            continue
        await _press(app, pilot, page, _buttons(page)[pressed], f"{name}, {pressed}", shown)
        for sent in [key for key in _buttons(page) if key not in first]:
            for state in ("empty", "filled"):
                if state == "filled":
                    _type(page)
                    await _idle(app, pilot)
                button = _buttons(page).get(sent)
                if button is not None and app.screen is page:
                    await _press(app, pilot, page, button, f"{name}, {pressed}, {sent}, {state}", shown)
    for action in KEYS.get(name, ()):
        await app.run_action(f"screen.{action}")
        await _idle(app, pilot)
        shown[f"{name}, {action}"] = _shown(app)
    await _close(app, pilot, page)


async def _other_filter_value(app: Host, pilot: Any, shown: dict) -> None:
    """Every filter of CloudTrail asks for a value that is not in its menu."""
    page = await _open(app, pilot, "cloudtrail")
    page.query_one("#ct_btn_fetch", Button).press()
    await _idle(app, pilot)
    for menu, _ in cloudtrail_browser._FILTER_FIELDS:
        page.query_one(f"#{menu}", Select).value = cloudtrail_browser._TYPE_A_VALUE
        await _idle(app, pilot)
        shown[f"cloudtrail, {menu}"] = _shown(app)
        app.screen.dismiss(None)
        await _idle(app, pilot)
    await _close(app, pilot, page)


async def _collect(part: str) -> dict[str, object]:
    app = Host()
    shown: dict[str, object] = {}
    async with app.run_test(size=(160, 50)) as pilot:
        for name in PARTS[part]:
            await _walk(app, pilot, name, shown)
        if "cloudtrail" in PARTS[part]:
            await _other_filter_value(app, pilot, shown)
    return {"dialogs": shown, "values": VALUES, "service_words": SERVICE_WORDS, "warnings": warnings}


if __name__ == "__main__":
    # Nothing outside the test is reached: neither OVH nor the secret store of the person running it.
    ovh_service.OVHService = lambda *_args, **_options: Host.shared_ovh
    store = SimpleNamespace(provider_name="local", list_secrets=AsyncMock(return_value=["db/web-1"]))
    secret_provider_resolver.resolve_secret_provider = lambda *_args: store
    set_clipboard_writer(lambda _text: True)
    CloudWatchBrowserScreen._fetch_ip_geo = AsyncMock(return_value=GEO)
    CloudWatchBrowserScreen._fetch_abuse_info = AsyncMock(return_value=ABUSE)
    print(json.dumps(asyncio.run(_collect(sys.argv[1]))))
