"""format_utc_timestamp and its use on the Memory Sync status card."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from servonaut.screens.memory_sync_setup import MemorySyncSetupScreen
from servonaut.utils.formatting import format_utc_timestamp

RAW = "2026-12-01T14:02:28.795276+00:00"
SHOWN = "2026-12-01 14:02:28 UTC"


@pytest.mark.parametrize(
    "value, expected",
    [
        (RAW, SHOWN),
        ("2026-12-01T15:02:28+01:00", SHOWN),
        ("2026-12-01T14:02:28Z", SHOWN),
        ("2026-12-01T14:02:28", SHOWN),
        ("never", "never"),
    ],
)
def test_format_utc_timestamp(value, expected):
    assert format_utc_timestamp(value) == expected


def test_status_card_build_shows_clean_last_sync():
    sync = SimpleNamespace(
        status=SimpleNamespace(last_sync_at=RAW, quota=None, pending_envelopes=0),
        get_key_material=lambda: None,
    )
    rows = {}

    def kv_row(label, value, *, value_id=None):
        rows[value_id] = value
        return MemorySyncSetupScreen._kv_row(None, label, value, value_id=value_id)

    stub = SimpleNamespace(app=SimpleNamespace(), _kv_row=kv_row)
    MemorySyncSetupScreen._build_status_card(stub, None, sync)
    assert rows["msync_last_sync_value"] == SHOWN


def test_status_card_refresh_shows_clean_last_sync():
    sync = SimpleNamespace(status=SimpleNamespace(last_sync_at=RAW, quota=None, pending_envelopes=0))
    seen = {}

    class _Target:
        def update(self, text):
            seen["text"] = text

    def query_one(selector, _cls=None):
        if selector == "#msync_last_sync_value":
            return _Target()
        return SimpleNamespace(update=lambda text: None)

    stub = SimpleNamespace(
        app=SimpleNamespace(memory_sync_service=sync, demo_mode=False),
        query_one=query_one,
    )
    MemorySyncSetupScreen._refresh_status_card(stub)
    assert seen["text"] == SHOWN
