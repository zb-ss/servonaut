"""Memory records of a contract provider's servers, filed and synced."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from servonaut.services.api_client import APIClient
from servonaut.services.memory.provider import (
    index_entry_provider,
    instance_provider,
    provider_for_sync_record,
)
from servonaut.services.memory.rate_limiter import RateLimiter
from servonaut.services.memory.store import MemoryStore
from servonaut.services.memory.sync_service import MemorySyncService

from .contract_fakes import registered_fake  # noqa: F401

ROBOT_ID = "hetzner-robot-v2-0123456789abcdef0123-123456"


def _sync_service(index_rows) -> tuple:
    api = MagicMock(spec=APIClient)
    api.post = AsyncMock(return_value={})
    memory_service = MagicMock()
    memory_service.is_memory_disabled.return_value = False
    memory_service.list_all.return_value = index_rows
    service = MemorySyncService(
        api_client=api, crypto=MagicMock(), memory_service=memory_service,
        config_manager=MagicMock(), auth_service=MagicMock(), rate_limiter=RateLimiter(),
    )
    return service, api


@pytest.mark.parametrize("instance_id, sent, filed", [
    ("i-0123456789abcdef0", "aws", "aws"),
    ("vps-1", "ovh", "ovh"),
    ("52345", "hetzner", "hetzner"),
    (ROBOT_ID, "custom", "hetzner-robot"),
    ("custom-web", "custom", "custom"),
    ("custom-examplecloud-1", "custom", "custom"),
    ("examplecloud-123", "shared", "shared"),
    # No registered family begins these.
    ("othercloud-123", "custom", "custom"),
    ("examplecloud", "custom", "custom"),
])
def test_other_records_are_filed_as_before(
    instance_id, sent, filed, registered_fake,  # noqa: F811
) -> None:
    assert provider_for_sync_record(instance_id, sent) == filed


def test_a_record_sent_as_custom_returns_to_its_family(registered_fake) -> None:  # noqa: F811
    assert provider_for_sync_record("examplecloud-123", "custom") == "examplecloud"
    entry = {"instance_id": "examplecloud-123", "provider": "custom"}
    assert index_entry_provider(entry) == "examplecloud"


def test_without_the_provider_the_record_stays_custom() -> None:
    assert provider_for_sync_record("examplecloud-123", "custom") == "custom"


@pytest.mark.asyncio
async def test_pulled_notes_are_filed_under_the_family(registered_fake) -> None:  # noqa: F811
    service, api = _sync_service([])
    row = {"id": "examplecloud-123", "name": "web-1", "provider": "examplecloud"}
    await service.upsert_instance(row)
    assert api.post.call_args.kwargs["json"]["provider"] == "examplecloud"
    service._retrieval_service = SimpleNamespace(get_module=AsyncMock(
        return_value=SimpleNamespace(
            plaintext={"content": "Fixture note"}, probed_at=None, created_at=None,
        ),
    ))
    service._apply_remote_annotations = MagicMock(return_value="updated")

    assert await service.pull_annotations("examplecloud-123", provider="custom") == "updated"

    service._apply_remote_annotations.assert_called_once_with(
        "examplecloud-123", "examplecloud", "Fixture note", None,
    )


@pytest.mark.asyncio
async def test_an_id_with_a_dot_is_synced(
    tmp_path: Path, registered_fake,  # noqa: F811
) -> None:
    row = {"id": "examplecloud-node.lab", "name": "web-1", "provider": "examplecloud"}
    service, api = _sync_service([
        {"instance_id": row["id"], "name": "web-1", "provider": "examplecloud"},
    ])

    assert await service.upsert_all_instances() == {row["id"]: "ok"}
    sent = api.post.call_args.kwargs["json"]
    assert (sent["instance_id"], sent["provider"]) == (row["id"], "examplecloud")

    store = MemoryStore(tmp_path)
    store.write_annotations(row["id"], "Fixture note", instance_provider(row))
    assert "Fixture note" in store.read_annotations(row["id"], "examplecloud")
    assert (tmp_path / "examplecloud" / row["id"]).is_dir()
