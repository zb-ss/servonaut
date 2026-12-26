"""Every value the services report has its own words on the AWS, OVH and database screens.

The screens look the words up in tables. A value without an entry would be shown
as the service spells it, whatever the language.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from unittest.mock import AsyncMock, Mock

import pytest

from servonaut.config.schema import AppConfig, IPBanConfig
from servonaut.screens import aws_manager, cloudwatch_browser, db_coverage_view, db_fleet_scan, ip_ban, ovh_manager
from servonaut.services.db_coverage import DbCoverageRow
from servonaut.services.db_fleet_scan_service import FleetDbScanRow
from servonaut.services.ip_ban_service import IPBanService

FOUND = {"label": "main"}


@pytest.mark.parametrize("has_profile", [True, False])
@pytest.mark.parametrize("secret_present", [True, False])
def test_every_coverage_status_has_words(has_profile: bool, secret_present: bool) -> None:
    row = DbCoverageRow("i-1", "web-1", has_profile, "db/web-1", secret_present)
    assert row.status in db_coverage_view._STATUS_LABELS


@pytest.mark.parametrize(("row", "words"), [
    (FleetDbScanRow("i-1", "web-1", True), "vaulted"),
    (FleetDbScanRow("i-1", "web-1", False, error="refused"), "not scanned"),
    (FleetDbScanRow("i-1", "web-1", False), "none found"),
    (FleetDbScanRow("i-1", "web-1", False, [FOUND]), "1 found"),
    (FleetDbScanRow("i-1", "web-1", False, [FOUND, FOUND]), "2 found"),
])
def test_every_scan_result_has_words(row: FleetDbScanRow, words: str) -> None:
    assert db_fleet_scan._status_text(row) == words
    assert row.candidates or row.status in db_fleet_scan._STATUS_WORDS


def test_every_recorded_ban_action_has_words(tmp_path: Path) -> None:
    trail = tmp_path / "audit.json"
    config = AppConfig(
        ip_ban_audit_path=str(trail),
        ip_ban_configs=[IPBanConfig(name="ban-1", method="waf", region="us-east-1", ip_set_id="set-1", ip_set_name="set-1")],
    )
    service = IPBanService(Mock(get=Mock(return_value=config)))
    answer = AsyncMock(return_value={"success": True, "message": ""})
    service._strategies = dict.fromkeys(service._strategies, Mock(ban_ip=answer, unban_ip=answer))

    asyncio.run(service.ban_ip("9.9.9.9", "ban-1"))
    asyncio.run(service.unban_ip("9.9.9.9", "ban-1"))

    recorded = {entry["action"] for entry in json.loads(trail.read_text())}
    assert recorded == set(ip_ban._AUDIT_ACTION_WORDS)


def test_every_address_filter_has_words() -> None:
    assert set(cloudwatch_browser.CloudWatchBrowserScreen._IP_FILTERS) == set(cloudwatch_browser._IP_FILTER_WORDS)


def test_every_kind_of_ovh_server_has_words() -> None:
    kinds = ovh_manager._SUPPORTS_START_STOP | ovh_manager._SUPPORTS_REBOOT | ovh_manager._SUPPORTS_DELETE
    assert set(ovh_manager._KIND_WORD) == set(ovh_manager._PRODUCT_LABELS) == kinds


@pytest.mark.parametrize("manager", [aws_manager, ovh_manager])
def test_every_power_action_has_words(manager) -> None:
    actions = {"start_instance", "stop_instance", "reboot_instance"}
    assert set(manager._POWER_TEXT) == actions
    # Starting a server interrupts nothing, so it does not ask first.
    assert set(manager._CONFIRM_POWER) == actions - {"start_instance"}


def test_every_power_action_ovh_cannot_run_has_a_reason() -> None:
    assert set(ovh_manager._UNSUPPORTED_POWER) == set(ovh_manager._POWER_TEXT)


def test_every_way_to_ban_has_its_own_words() -> None:
    assert set(ip_ban._METHOD_WORDS) == set(IPBanService.STRATEGIES)
