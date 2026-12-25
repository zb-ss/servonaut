"""The file that remembers where servers are and when they were acted on."""

from __future__ import annotations

import json

import pytest

from servonaut.services.azure import locations
from servonaut.services.azure.locations import AzureLocationStore, Place

SUB = "11111111-aaaa-bbbb-cccc-111111111111"  # leak-guard:allow, a made-up ID
VM_A = "55555555-aaaa-bbbb-cccc-555555555555"  # leak-guard:allow, a made-up ID
VM_B = "66666666-aaaa-bbbb-cccc-666666666666"  # leak-guard:allow, a made-up ID
WEB = Place(SUB, "web-rg", "web-1")
DB = Place(SUB, "db-rg", "db-1")


@pytest.fixture
def path(tmp_path):
    return tmp_path / "azure_locations.json"


def test_a_missing_file_knows_nothing(path) -> None:
    store = AzureLocationStore(path)
    assert store.get(VM_A) is None
    assert store.acted_since(0) == {}
    assert not path.exists()


def test_places_reach_another_process(path) -> None:
    AzureLocationStore(path).add(VM_A.upper(), WEB)
    assert AzureLocationStore(path).get(VM_A) == WEB


def test_action_times_reach_another_process(path) -> None:
    first, second = AzureLocationStore(path), AzureLocationStore(path)
    first.add(VM_A, WEB)
    second.add(VM_B, DB)
    second.mark_acted(VM_A, 100.0)
    assert first.acted_since(100.0) == {VM_A: WEB}
    assert first.acted_since(100.1) == {}
    assert first.get(VM_B) == DB


def test_an_unknown_server_is_not_marked(path) -> None:
    store = AzureLocationStore(path)
    store.mark_acted(VM_A, 100.0)
    assert store.acted_since(0) == {}


def test_a_listing_replaces_the_places_and_keeps_action_times(path) -> None:
    store = AzureLocationStore(path)
    store.add(VM_A, WEB)
    store.add(VM_B, DB)
    store.mark_acted(VM_A, 100.0)
    moved = Place(SUB, "other-rg", "web-1")
    store.replace({VM_A.upper(): moved})
    assert store.get(VM_B) is None
    assert store.acted_since(50.0) == {VM_A: moved}
    store.add(VM_A, WEB)
    assert store.acted_since(50.0) == {VM_A: WEB}


def test_a_file_another_process_removed_is_not_brought_back(path) -> None:
    store = AzureLocationStore(path)
    store.add(VM_A, WEB)
    AzureLocationStore(path).forget()
    store.add(VM_B, DB)
    assert store.get(VM_A) is None


def test_forget_drops_the_file(path) -> None:
    store = AzureLocationStore(path)
    store.add(VM_A, WEB)
    store.forget()
    assert store.get(VM_A) is None
    assert not path.exists()


@pytest.mark.parametrize("text", ["{", "[1]", "null", '"x"'])
def test_a_broken_file_reads_as_empty(path, text: str) -> None:
    path.write_text(text, encoding="utf-8")
    assert AzureLocationStore(path).get(VM_A) is None


@pytest.mark.parametrize("entry", [
    None,
    ["x"],
    {"subscription": "x", "resource_group": "web-rg", "name": "web-1"},
    {"subscription": SUB, "resource_group": "../x", "name": "web-1"},
    {"subscription": SUB, "resource_group": "web-rg", "name": ".."},
    {"subscription": SUB, "resource_group": "web-rg", "name": 5},
])
def test_an_unusable_entry_is_skipped(path, entry: object) -> None:
    good = {"subscription": SUB, "resource_group": "db-rg", "name": "db-1", "acted_at": "soon"}
    path.write_text(json.dumps({VM_A: entry, VM_B: good, "x": good}), encoding="utf-8")
    store = AzureLocationStore(path)
    assert store.get(VM_A) is None
    assert store.get("x") is None
    assert store.get(VM_B) == DB
    assert store.acted_since(0) == {}


def test_what_cannot_be_written_is_remembered(path, monkeypatch, caplog) -> None:
    def refuse(*_args: object, **_kwargs: object) -> None:
        raise OSError("read-only")

    store = AzureLocationStore(path)
    store.add(VM_A, WEB)
    monkeypatch.setattr(locations, "write_json_atomic", refuse)
    store.mark_acted(VM_A, 100.0)
    store.add(VM_B, DB)
    assert store.acted_since(0) == {VM_A: WEB}
    assert store.get(VM_B) == DB
    assert "Failed to save" in caplog.text


def test_no_log_line_names_the_file(tmp_path, caplog) -> None:
    """The file is named after the account's label."""
    folder = tmp_path / "locations-shop.json"
    folder.mkdir()
    store = AzureLocationStore(folder)
    with caplog.at_level("DEBUG"):
        store.get(VM_A)
        store.replace({VM_A: Place(SUB, "rg", "web-1")})
        store.forget()
    assert len(caplog.records) >= 3
    assert "shop" not in caplog.text
