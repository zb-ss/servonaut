"""``memory purge`` clears memory filed under any built-in provider."""

from __future__ import annotations

import argparse
import shutil
import threading
from pathlib import Path

import pytest

from servonaut.cli.memory import _cmd_purge
from servonaut.config.schema import MemoryConfig
from servonaut.services.memory.service import MemoryService
from servonaut.services.memory.store import MemoryStore, RecordLockTimeout


def _service(root: Path) -> MemoryService:
    return MemoryService(
        store=MemoryStore(root=root), config=MemoryConfig(enabled=True), probers=[]
    )


def _purge(service: MemoryService, instance_id: str) -> int:
    return _cmd_purge(argparse.Namespace(all=False, instance=instance_id, yes=True), service)


@pytest.mark.parametrize("provider", [
    "aws", "custom", "ovh", "gcp", "azure", "hetzner", "hetzner-robot", "shared",
])
def test_purge_removes_the_instance_folder(tmp_path: Path, provider: str) -> None:
    service = _service(tmp_path)
    service.write_annotation_draft("web-1", "notes", provider)
    folder = tmp_path / provider / "web-1"
    assert folder.is_dir()

    args = argparse.Namespace(all=False, instance="web-1", yes=True)

    assert _cmd_purge(args, service) == 0
    assert not folder.exists()


# A custom server's label is free text, and names the folder its memory is in.
@pytest.mark.parametrize("label", ["My VPS", "rented box (old)", "dc/rack 2"])
def test_purge_finds_the_folder_of_a_free_text_label(tmp_path: Path, label: str) -> None:
    service = _service(tmp_path)
    # As a probe files it (notes refuse a label holding "/").
    service._store.save_module("custom-web-1", "os", {"module": "os"}, label)
    service.update_index("custom-web-1", "web-1", label, [])
    folder = tmp_path / label.lower() / "custom-web-1"
    assert folder.is_dir()

    assert _purge(service, "custom-web-1") == 0
    assert not folder.exists()
    assert service.list_all() == []


def _outside(tmp_path: Path) -> Path:
    kept = tmp_path / "outside" / "custom-web-1"
    kept.mkdir(parents=True)
    (kept / "keep.txt").write_text("keep")
    return kept


@pytest.mark.parametrize("linked", ["label", "server", "nested"])
def test_purge_never_follows_a_link(tmp_path: Path, linked: str) -> None:
    kept = _outside(tmp_path)
    root = tmp_path / "memory"
    root.mkdir()
    if linked == "label":
        (root / "my vps").symlink_to(kept.parent)
    elif linked == "server":
        (root / "my vps").mkdir()
        (root / "my vps" / "custom-web-1").symlink_to(kept)
    else:
        (root / "dc").symlink_to(tmp_path)
    service = _service(root)
    label = "dc/outside" if linked == "nested" else "My VPS"
    service.update_index("custom-web-1", "web-1", label, [])

    assert _purge(service, "custom-web-1") == 0
    assert (kept / "keep.txt").read_text() == "keep"


@pytest.mark.parametrize("label", ["..", "../outside", "{outside}"])
def test_purge_stays_inside_the_memory_root(tmp_path: Path, label: str) -> None:
    kept = _outside(tmp_path)
    beside_root = tmp_path / "custom-web-1"
    beside_root.mkdir()
    service = _service(tmp_path / "memory")
    service.update_index(
        "custom-web-1", "web-1", label.format(outside=kept.parent), [])

    assert _purge(service, "custom-web-1") == 0
    assert (kept / "keep.txt").read_text() == "keep"
    assert beside_root.is_dir()


def _held_by_another_process(root: Path, instance_id: str):
    """Hold *instance_id*'s record lock as a second store does; returns the release."""
    holding, release = threading.Event(), threading.Event()

    def hold() -> None:
        with MemoryStore(root=root).annotation_lock(instance_id):
            holding.set()
            release.wait(10)

    thread = threading.Thread(target=hold)
    thread.start()
    assert holding.wait(5)

    def done() -> None:
        release.set()
        thread.join(5)

    return done


def test_purge_waits_for_the_record_lock_and_then_fails(tmp_path: Path) -> None:
    service = _service(tmp_path)
    service.write_annotation_draft("web-1", "notes", "custom")
    service._store.set_record_lock_wait(0.1, 0.01)
    release = _held_by_another_process(tmp_path, "web-1")
    try:
        with pytest.raises(RecordLockTimeout):
            service.purge("web-1")
    finally:
        release()
    assert (tmp_path / "custom" / "web-1").is_dir()


def test_a_locked_record_is_reported_and_not_counted(tmp_path: Path, capsys) -> None:
    service = _service(tmp_path)
    service.write_annotation_draft("web-1", "notes", "custom")
    service._store.set_record_lock_wait(0.1, 0.01)
    release = _held_by_another_process(tmp_path, "web-1")
    try:
        code = _purge(service, "web-1")
    finally:
        release()

    out = capsys.readouterr()
    assert code != 0
    assert "Purged memory for 0 instance(s)." in out.out
    assert "web-1" in out.err and "another process" in out.err


def test_a_folder_that_cannot_be_deleted_does_not_stop_the_rest(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    service = _service(tmp_path)
    for instance_id in ("web-1", "web-2"):
        service.write_annotation_draft(instance_id, "notes", "custom")
        service.update_index(instance_id, instance_id, "custom", [])
    real = shutil.rmtree

    def refuse(path, *args, **kwargs):
        if Path(path).name == "web-1":
            raise PermissionError(13, "Permission denied", str(path))
        real(path, *args, **kwargs)

    monkeypatch.setattr(shutil, "rmtree", refuse)

    code = _cmd_purge(argparse.Namespace(all=True, instance=None, yes=True), service)

    out = capsys.readouterr()
    assert code != 0
    assert "Purged memory for 1 instance(s)." in out.out
    assert "web-1" in out.err and "Permission denied" in out.err
    assert str(tmp_path) not in out.err
    assert not (tmp_path / "custom" / "web-2").exists()


@pytest.fixture
def two_servers(tmp_path: Path) -> MemoryService:
    """Memory of two servers whose ids are not their names."""
    service = _service(tmp_path)
    for instance_id, name, label in (
        ("custom-web-1", "web-1", "colo"), ("i-0000000000000002", "db-1", "aws"),
    ):
        service._store.save_module(instance_id, "os", {"module": "os"}, label)
        service.update_index(instance_id, name, label, ["os"])
    return service


def _stored(service: MemoryService) -> list[str]:
    return sorted(row["instance_id"] for row in service.list_all())


@pytest.mark.parametrize("reference", ["web-1", "WEB-1", "custom/web-1", "custom-web-1"])
def test_purge_finds_a_server_by_its_name(tmp_path: Path, two_servers, reference: str) -> None:
    assert _purge(two_servers, reference) == 0

    assert _stored(two_servers) == ["i-0000000000000002"]
    assert not (tmp_path / "colo" / "custom-web-1").exists()
    assert (tmp_path / "aws" / "i-0000000000000002").is_dir()


@pytest.mark.parametrize("reference", ["nobody", "aws/db-1"])
def test_purge_says_when_nothing_was_stored(two_servers, capsys, reference: str) -> None:
    assert _purge(two_servers, reference) != 0

    said = capsys.readouterr()
    assert reference in said.err
    assert "Purged" not in said.out or "Purged memory for 0" in said.out
    assert _stored(two_servers) == ["custom-web-1", "i-0000000000000002"]


def test_purge_deletes_nothing_when_two_servers_have_the_name(two_servers, capsys) -> None:
    two_servers._store.save_module("4200003", "os", {"module": "os"}, "hetzner")
    two_servers.update_index("4200003", "web-1", "hetzner", ["os"])

    assert _purge(two_servers, "web-1") != 0

    said = capsys.readouterr().err
    assert "custom/web-1" in said and "4200003" in said
    assert _stored(two_servers) == ["4200003", "custom-web-1", "i-0000000000000002"]


def test_the_question_names_the_server_behind_a_name(two_servers, monkeypatch, capsys) -> None:
    monkeypatch.setattr("builtins.input", lambda _prompt: "no")

    _cmd_purge(argparse.Namespace(all=False, instance="web-1", yes=False), two_servers)

    assert "web-1 (custom-web-1)" in capsys.readouterr().err
    assert len(_stored(two_servers)) == 2
