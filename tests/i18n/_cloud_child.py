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
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

from tests.i18n._child import warnings

from textual.screen import Screen
from textual.widgets import Button, Select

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
    ABUSE, AWS_ROW, BANS, CLOUD_ROW, GEO, KEY, SERVICE_WORDS, VALUES, VPS_ROW, Host,
)
from tests.i18n._crawl import Pages, close_page, idle, open_page, shown_now, walk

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


CLOUD = Pages(
    PAGES, second_entry=frozenset({"ovh manager, running server"}),
    answers={"FilterValueModal": "web-2", "_DbLabelPromptModal": "web-2"},
    keys={"cloudwatch": ("cw_btn_fetch", "copy_output", "ip_info"), "cloudtrail": ("ct_btn_fetch", "copy_output")},
    forms=frozenset({"aws create", "ovh create"}),
    typed={
        "sequence": "5", "size": "10", "ttl": "600", "port": "443", "source": "10.0.0.0/8", "protocol": "tcp",
        "action": "permit", "type": "A", "target": "9.9.9.9", "hostname": "mail.example.net", "rdns": "mail.example.net",
        "ip": "10.0.0.14", "public_key": KEY, "filter": "", "search": "",
    },
)


async def _other_filter_value(app: Host, pilot: Any, shown: dict) -> None:
    """Every filter of CloudTrail asks for a value that is not in its menu."""
    page = await open_page(CLOUD, app, pilot, "cloudtrail")
    page.query_one("#ct_btn_fetch", Button).press()
    await idle(app, pilot)
    for menu, _ in cloudtrail_browser._FILTER_FIELDS:
        page.query_one(f"#{menu}", Select).value = cloudtrail_browser._TYPE_A_VALUE
        await idle(app, pilot)
        shown[f"cloudtrail, {menu}"] = shown_now(app)
        app.screen.dismiss(None)
        await idle(app, pilot)
    await close_page(app, pilot, page)


async def _collect(part: str) -> dict[str, object]:
    app = Host()
    shown: dict[str, object] = {}
    async with app.run_test(size=(160, 50)) as pilot:
        for name in PARTS[part]:
            await walk(CLOUD, app, pilot, name, shown)
        if "cloudtrail" in PARTS[part]:
            await _other_filter_value(app, pilot, shown)
    return {"dialogs": shown, "values": VALUES, "service_words": SERVICE_WORDS, "warnings": warnings}


if __name__ == "__main__":
    # Nothing outside the test is reached: neither OVH nor the secret store of the person running it.
    ovh_service.OVHService = lambda *_args, **_options: Host.shared_ovh
    store = SimpleNamespace(provider_name="local", list_secrets=AsyncMock(return_value=["db/web-1"]))
    secret_provider_resolver.resolve_secret_provider = lambda *_args: store
    set_clipboard_writer(lambda _text: False)  # the app keeps the text instead
    CloudWatchBrowserScreen._fetch_ip_geo = AsyncMock(return_value=GEO)
    CloudWatchBrowserScreen._fetch_abuse_info = AsyncMock(return_value=ABUSE)
    with TemporaryDirectory() as folder:
        Host.audit_path = f"{folder}/bans.json"
        Path(Host.audit_path).write_text(json.dumps(BANS), encoding="utf-8")
        print(json.dumps(asyncio.run(_collect(sys.argv[1]))))
