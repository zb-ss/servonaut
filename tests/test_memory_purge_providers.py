"""``memory purge`` clears memory filed under any built-in provider."""

from __future__ import annotations

import argparse
from pathlib import Path

import pytest

from servonaut.cli.memory import _cmd_purge
from servonaut.config.schema import MemoryConfig
from servonaut.services.memory.service import MemoryService
from servonaut.services.memory.store import MemoryStore


@pytest.mark.parametrize("provider", [
    "aws", "custom", "ovh", "gcp", "azure", "hetzner", "hetzner-robot", "shared",
])
def test_purge_removes_the_instance_folder(tmp_path: Path, provider: str) -> None:
    service = MemoryService(
        store=MemoryStore(root=tmp_path), config=MemoryConfig(enabled=True), probers=[]
    )
    service.write_annotation_draft("web-1", "notes", provider)
    folder = tmp_path / provider / "web-1"
    assert folder.is_dir()

    args = argparse.Namespace(all=False, instance="web-1", yes=True)

    assert _cmd_purge(args, service) == 0
    assert not folder.exists()
