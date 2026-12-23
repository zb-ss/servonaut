"""Instance caches written without a ``provider`` key still read as AWS."""

from __future__ import annotations

import shutil
from pathlib import Path

from servonaut.providers.descriptors import AWS, row_family
from servonaut.services.accounts.registry import row_provider
from servonaut.services.aws_service import AWSService
from servonaut.services.cache_service import CacheService
from servonaut.utils.instance_resolver import is_aws_row

FIXTURE = Path(__file__).parent / "fixtures" / "aws_cache_legacy.json"


def test_every_cached_row_is_recognised_as_aws_and_left_untagged(tmp_path: Path) -> None:
    cache_path = tmp_path / "cache.json"
    shutil.copyfile(FIXTURE, cache_path)

    rows = AWSService(CacheService(cache_path=cache_path)).get_cached_instances()

    assert [row["name"] for row in rows] == ["web-1", "db-1", ""]
    for row in rows:
        assert is_aws_row(row)
        assert row_family(row) == AWS
        assert row_provider(row) == AWS
        assert "provider" not in row
