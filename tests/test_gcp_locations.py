"""The file that remembers where each Google Cloud server is."""

from __future__ import annotations

import json
import os
import stat

import pytest

from servonaut.services.gcp.client import Location
from servonaut.services.gcp.locations import LocationStore
from tests.gcp_api_fakes import DB_ID, LAB, LAB_ID, SHOP, WEB_ID, ZONE_B, ZONE_C

WEB = Location(SHOP, ZONE_B, WEB_ID)
DB = Location(SHOP, ZONE_C, DB_ID)
OTHER = Location(LAB, ZONE_B, LAB_ID)


def test_a_new_process_reads_what_was_listed(tmp_path) -> None:
    path = tmp_path / "locations.json"
    LocationStore(path).replace({WEB_ID: WEB}, keep=())

    assert LocationStore(path).get(WEB_ID) == WEB
    assert json.loads(path.read_text()) == {WEB_ID: [SHOP, ZONE_B]}


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
def test_the_file_is_private(tmp_path) -> None:
    path = tmp_path / "locations.json"
    LocationStore(path).add({WEB_ID: WEB})

    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_a_listing_keeps_only_what_was_not_read(tmp_path) -> None:
    path = tmp_path / "locations.json"
    LocationStore(path).replace({WEB_ID: WEB, LAB_ID: OTHER}, keep=())

    LocationStore(path).replace({DB_ID: DB}, keep={LAB})

    stored = LocationStore(path)
    assert stored.get(WEB_ID) is None
    assert stored.get(DB_ID) == DB
    assert stored.get(LAB_ID) == OTHER


def test_a_forgotten_server_stays_forgotten(tmp_path) -> None:
    path = tmp_path / "locations.json"
    store = LocationStore(path)
    store.add({WEB_ID: WEB, DB_ID: DB})

    store.forget(WEB_ID)

    assert store.get(WEB_ID) is None
    assert LocationStore(path).get(DB_ID) == DB


@pytest.mark.parametrize("content", [
    "not json", "[]", "null",
    json.dumps({WEB_ID: "example-shop"}),
    json.dumps({WEB_ID: ["../secrets", ZONE_B]}),
    json.dumps({WEB_ID: [SHOP, "../zone"]}),
    json.dumps({WEB_ID: [None, ZONE_B]}),
    json.dumps({"..": [SHOP, ZONE_B]}),
])
def test_a_broken_file_is_ignored_and_rewritten(tmp_path, content) -> None:
    path = tmp_path / "locations.json"
    path.write_text(content)
    store = LocationStore(path)

    assert store.get(WEB_ID) is None
    assert store.get("..") is None
    store.add({DB_ID: DB})

    assert json.loads(path.read_text()) == {DB_ID: [SHOP, ZONE_C]}


def test_a_file_that_cannot_be_written_is_not_an_error(tmp_path) -> None:
    blocked = tmp_path / "file"
    blocked.write_text("")
    store = LocationStore(blocked / "locations.json")

    store.add({WEB_ID: WEB})

    assert store.get(WEB_ID) == WEB
