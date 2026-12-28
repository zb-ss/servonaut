"""The drift screen finds memory by provider folder when the index has no row."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from servonaut.screens.memory_drift import resolve_drift_target_detail

_ROBOT_ID = "hetzner-robot-v2-0123456789abcdef0123-1"


class _UnindexedMemory:
    """Memory present in one provider folder, with no index entry."""

    def __init__(self, provider: str) -> None:
        self._provider = provider

    def list_all(self) -> list:
        return []

    def get_all_modules(self, instance_id: str, provider: str) -> dict:
        return {"os": {"name": "linux"}} if provider == self._provider else {}


@pytest.mark.parametrize("instance_id, provider", [
    (_ROBOT_ID, "hetzner-robot"),
    ("i-0abc1234", "aws"),
    ("gcp-1234567890123456789", "gcp"),
])
def test_drift_lookup_finds_memory_in_the_provider_folder(instance_id: str, provider: str) -> None:
    app = SimpleNamespace(instances=[], memory_service=_UnindexedMemory(provider))

    server, memory, reason = resolve_drift_target_detail(app, instance_id)

    assert server is None
    assert reason == "memory_only"
    assert memory is not None and memory["real_provider"] == provider
