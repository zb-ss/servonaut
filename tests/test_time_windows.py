"""The time windows asked of AWS are right on a computer that isn't on UTC."""
from __future__ import annotations

import asyncio
import json
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from servonaut.screens.cloudtrail_browser import CloudTrailBrowserScreen
from servonaut.screens.cloudwatch_browser import CloudWatchBrowserScreen
from servonaut.services import rds_metrics_service
from servonaut.services.cloudtrail_service import CloudTrailService
from servonaut.services.ip_ban_service import IPBanService
from tests.test_mcp_tools import make_tools

pytestmark = pytest.mark.skipif(not hasattr(time, "tzset"), reason="the local zone can't be changed here")

_SOURCE = Path(__file__).resolve().parent.parent / "src"
_HOUR = timedelta(hours=1)


@pytest.fixture(autouse=True)
def away_from_utc(monkeypatch):
    """A local zone far from UTC, with a part of an hour in its offset."""
    monkeypatch.setenv("TZ", "Pacific/Chatham")
    time.tzset()
    assert time.localtime().tm_gmtoff != 0
    yield
    monkeypatch.undo()
    time.tzset()


def _assert_window(start: datetime, end: datetime, length: timedelta) -> None:
    """The window ends now and is *length* long, both ends carrying their zone."""
    assert start.utcoffset() == end.utcoffset() == timedelta(0)
    assert abs(end.timestamp() - time.time()) < 60
    assert abs((end - start - length).total_seconds()) < 1


def test_the_code_has_no_time_without_a_zone_for_utc():
    found = [
        f"{path.relative_to(_SOURCE.parent).as_posix()}:{number}"
        for path in sorted(_SOURCE.rglob("*.py"))
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
        if "utcnow()" in line or "utcfromtimestamp(" in line
    ]

    assert not found, "Use datetime.now(timezone.utc):\n" + "\n".join(found)


@pytest.mark.parametrize("tool, arguments", [
    ("cloudwatch_get_log_events", {"log_group": "app"}),
    ("cloudwatch_top_ips", {"log_group": "app"}),
])
def test_log_tools_ask_for_the_last_hours(tool, arguments):
    tools = make_tools()
    tools._cloudwatch_service = MagicMock()
    tools._cloudwatch_service.get_log_events = AsyncMock(return_value=[])
    tools._cloudwatch_service.normalize_filter_pattern = lambda pattern: pattern

    asyncio.run(getattr(tools, tool)(hours_back=1, **arguments))

    _, start, end, *_ = tools._cloudwatch_service.get_log_events.call_args.args
    _assert_window(start, end, _HOUR)


def test_the_insights_tool_asks_for_the_last_hours():
    tools = make_tools()
    tools._cloudwatch_service = MagicMock()
    tools._cloudwatch_service.run_insights_query = AsyncMock(return_value={"status": "Failed"})

    asyncio.run(tools.cloudwatch_insights(log_group="app", query="fields @message", hours_back=1))

    _, _, start, end, *_ = tools._cloudwatch_service.run_insights_query.call_args.args
    _assert_window(start, end, _HOUR)


def test_the_audit_events_tool_asks_for_the_last_hours():
    tools = make_tools()
    tools._cloudtrail_service = MagicMock()
    tools._cloudtrail_service.lookup_events = AsyncMock(return_value=[])

    asyncio.run(tools.cloudtrail_lookup_events(hours_back=1))

    start = tools._cloudtrail_service.lookup_events.call_args.kwargs["start_time"]
    assert start.utcoffset() == timedelta(0)
    assert abs(start.timestamp() + 3600 - time.time()) < 60


def test_the_log_screen_asks_for_the_last_minutes():
    screen = MagicMock()
    fetch = screen._cloudwatch.return_value.get_log_events = AsyncMock(side_effect=RuntimeError("stop"))

    asyncio.run(CloudWatchBrowserScreen._fetch_events(screen, "eu-west-1", "app", 60, ""))

    _assert_window(fetch.call_args.kwargs["start_time"], fetch.call_args.kwargs["end_time"], _HOUR)


def test_the_audit_events_screen_asks_for_the_last_minutes():
    screen = MagicMock()
    fetch = screen._cloudtrail.return_value.lookup_page = AsyncMock(side_effect=RuntimeError("stop"))

    asyncio.run(CloudTrailBrowserScreen._fetch_events(screen, "eu-west-1", 60, "", "", ""))

    _assert_window(fetch.call_args.kwargs["start_time"], fetch.call_args.kwargs["end_time"], _HOUR)


def test_audit_events_without_a_window_and_without_a_time(monkeypatch):
    client = MagicMock()
    client.lookup_events.return_value = {"Events": [
        {"EventName": "untimed"},
        {"EventName": "older", "EventTime": datetime(2026, 1, 1, tzinfo=timezone.utc)},
        {"EventName": "newer", "EventTime": datetime(2026, 1, 2, tzinfo=timezone.utc)},
    ]}
    config = SimpleNamespace(cloudtrail_default_region="eu-west-1", cloudtrail_default_lookback_hours=1)
    service = CloudTrailService(SimpleNamespace(get=lambda: config))
    monkeypatch.setattr(service, "_client", lambda *args: client)

    events = asyncio.run(service.lookup_events())

    _assert_window(client.lookup_events.call_args.kwargs["StartTime"],
                   client.lookup_events.call_args.kwargs["EndTime"], _HOUR)
    assert [event["event_name"] for event in events] == ["newer", "older", "untimed"]


def test_database_metrics_cover_the_last_hours(monkeypatch):
    client = MagicMock()
    client.get_metric_statistics.return_value = {"Datapoints": []}
    monkeypatch.setattr(rds_metrics_service, "aws_client", lambda *args, **kwargs: client)

    asyncio.run(rds_metrics_service.RDSMetricsService().fetch("db-1", window_hours=1))

    asked = client.get_metric_statistics.call_args.kwargs
    _assert_window(asked["StartTime"], asked["EndTime"], _HOUR)


def test_the_block_record_says_its_zone_beside_older_entries(tmp_path):
    record = tmp_path / "bans.json"
    record.write_text(json.dumps([{"timestamp": "2026-01-01T10:00:00.000001", "action": "ban"}]))
    service = IPBanService.__new__(IPBanService)
    service._config_manager = SimpleNamespace(get=lambda: SimpleNamespace(ip_ban_audit_path=str(record)))
    service._config_account = lambda name: ""

    service._audit_log("ban", "9.9.9.9", "edge", {"success": True})

    older, newer = json.loads(record.read_text())
    assert older["timestamp"] == "2026-01-01T10:00:00.000001"
    written = datetime.fromisoformat(newer["timestamp"])
    assert written.utcoffset() == timedelta(0) and abs(written.timestamp() - time.time()) < 60
    # The history table shows the first 19 characters of both.
    assert [entry["timestamp"][:19].index("T") for entry in (older, newer)] == [10, 10]
