"""What stays cached of Google Cloud servers when the accounts change."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from servonaut.config.gcp_accounts import configured_gcp_accounts
from servonaut.config.schema import AppConfig, GCPAccount, GCPConfig
from servonaut.providers.cached import CachedProvider
from servonaut.services.cache_service import CacheService
from servonaut.services.gcp.accounts import forget_unlisted

_WRITTEN = "2026-01-01T00:00:00"
_FILES = ("gcp_cache.lab.json", "gcp_cache.lab.json.listing", "gcp_locations.lab.json")


@pytest.fixture(autouse=True)
def _cache_directory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(CacheService, "CACHE_PATH", tmp_path / "cache.json")


def _accounts(*projects: str, label: str = "lab", **lab: object) -> list:
    extra = GCPAccount(label=label, project_ids=list(projects), **lab)
    gcp = GCPConfig(enabled=True, project_ids=["example-shop"], accounts=[extra])
    return configured_gcp_accounts(AppConfig(gcp=gcp))


def _write(directory: Path) -> None:
    rows = [
        {"id": name, "native_id": name, "tags": {"gcp-project": name}}
        for name in ("example-lab", "example-tools")
    ]
    data = {"timestamp": _WRITTEN, "instances": rows, "problem": "old words", "extra": 1}
    (directory / "gcp_cache.lab.json").write_text(json.dumps(data), encoding="utf-8")
    for name in _FILES[1:]:
        (directory / name).write_text("{}", encoding="utf-8")


def _left(directory: Path) -> list:
    return [name for name in _FILES if (directory / name).exists()]


@pytest.mark.parametrize("after", [
    configured_gcp_accounts(AppConfig()),
    _accounts("example-lab", "example-tools", label="renamed"),
], ids=["removed", "renamed"])
def test_a_label_that_is_gone_loses_its_files(tmp_path: Path, after: list) -> None:
    _write(tmp_path)
    forget_unlisted(_accounts("example-lab", "example-tools"), after)
    assert _left(tmp_path) == []


def test_a_dropped_project_takes_only_its_servers(tmp_path: Path) -> None:
    _write(tmp_path)
    forget_unlisted(_accounts("example-lab", "example-tools"), _accounts("example-lab"))
    data = json.loads((tmp_path / "gcp_cache.lab.json").read_text(encoding="utf-8"))
    assert [row["id"] for row in data.pop("instances")] == ["example-lab"]
    assert data == {"timestamp": _WRITTEN, "extra": 1}
    assert _left(tmp_path) == ["gcp_cache.lab.json", "gcp_locations.lab.json"]


def test_a_failed_listing_shows_no_server_of_a_dropped_project(tmp_path: Path) -> None:
    class Failing:
        async def list_servers(self) -> None:
            raise ConnectionError("no answer")

    _write(tmp_path)
    forget_unlisted(_accounts("example-lab", "example-tools"), _accounts("example-lab"))
    provider = CachedProvider(
        "gcp", Failing(), cache_path=tmp_path / "gcp_cache.lab.json",
        cache_ttl_seconds=60, capabilities=frozenset(),
    )
    rows = asyncio.run(provider.fetch_instances_cached(force_refresh=True))
    assert [row["id"] for row in rows] == ["example-lab"]


def test_another_sign_in_or_zone_keeps_the_cache(tmp_path: Path) -> None:
    _write(tmp_path)
    before = (tmp_path / "gcp_cache.lab.json").read_bytes()
    forget_unlisted(
        _accounts("example-lab"),
        _accounts("example-lab", sign_in="key_file", zones=["europe-west1-b"]),
    )
    assert (tmp_path / "gcp_cache.lab.json").read_bytes() == before
    assert _left(tmp_path) == list(_FILES)


def test_a_file_that_cannot_be_changed_never_stops_a_save(tmp_path: Path) -> None:
    # A directory in a file's place can be neither read nor deleted.
    for name in _FILES:
        (tmp_path / name).mkdir()
    both = _accounts("example-lab", "example-tools")
    forget_unlisted(both, _accounts("example-lab"))
    forget_unlisted(both, configured_gcp_accounts(AppConfig()))
    assert _left(tmp_path) == list(_FILES)
