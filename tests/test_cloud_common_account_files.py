"""The files kept per account, and dropping servers from a cache."""

from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest

from servonaut.services.cache_service import CacheService
from servonaut.services.cloud_common import account_files

TAG = "example-project"


def row(name: str, project: str) -> dict:
    return {"name": name, "tags": {TAG: project}}


def write_cache(path: Path, **extra) -> Path:
    data = {
        "timestamp": "2026-01-01T00:00:00",
        "instances": [row("web-1", "shop"), row("web-2", "blog"), {"name": "web-3"}],
        **extra,
    }
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def test_an_account_file_sits_beside_the_server_cache(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(CacheService, "CACHE_PATH", tmp_path / "cache.json")

    path = account_files.account_file("example_cache.json", "staging")

    assert path == tmp_path / "example_cache.staging.json"


def test_only_the_rows_of_the_named_values_are_dropped(tmp_path) -> None:
    path = write_cache(tmp_path / "cache.json", problem="shop cannot be read")

    account_files.drop_rows_by_tag(path, TAG, {"shop"})

    data = json.loads(path.read_text(encoding="utf-8"))
    assert [item["name"] for item in data["instances"]] == ["web-2", "web-3"]
    assert data["timestamp"] == "2026-01-01T00:00:00"
    assert "problem" not in data


def test_a_missing_cache_is_left_missing(tmp_path, caplog) -> None:
    account_files.drop_rows_by_tag(tmp_path / "none.json", TAG, {"shop"})

    assert not list(tmp_path.iterdir())
    assert not caplog.records


@pytest.mark.parametrize("content", [
    "{not json", "[]", '{"other": 1}', '{"instances": ["text"]}',
    '{"instances": [{"tags": null}]}', "[" * 100_000,
])
def test_a_cache_that_cannot_be_rewritten_is_deleted(tmp_path, content) -> None:
    path = tmp_path / "cache.json"
    path.write_text(content, encoding="utf-8")

    account_files.drop_rows_by_tag(path, TAG, {"shop"})

    assert not path.exists()


def test_a_cache_that_cannot_be_saved_is_deleted(tmp_path, monkeypatch) -> None:
    path = write_cache(tmp_path / "cache.json")

    def refuse(*args, **kwargs):
        raise PermissionError("no")

    monkeypatch.setattr(account_files, "write_json_atomic", refuse)

    account_files.drop_rows_by_tag(path, TAG, {"shop"})

    assert not path.exists()


def test_deleting_a_missing_file_is_quiet(tmp_path, caplog) -> None:
    account_files.delete_file(tmp_path / "none.json")

    assert not caplog.records


def test_a_file_that_cannot_be_deleted_is_logged_without_its_path(tmp_path, caplog) -> None:
    folder = tmp_path / "private-label"
    folder.mkdir()

    with caplog.at_level(logging.WARNING):
        account_files.delete_file(folder)

    assert "Failed to delete" in caplog.text
    assert "private-label" not in caplog.text
