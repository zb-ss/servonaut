"""Records, the supervisor file and the private folders."""

from __future__ import annotations

import dataclasses
import json
import os
import stat
from pathlib import Path

import pytest

from servonaut.connectors import supervisor
from servonaut.connectors.store import (
    ConnectorStore,
    Record,
    StoreError,
    default_root,
    new_uid,
)
from servonaut.utils.file_lock import FileLock

posix_only = pytest.mark.skipif(os.name != "posix", reason="POSIX modes and links")

_UID = "0123456789abcdef0123456789abcdef"


def _record(**changes) -> Record:
    values = {
        "family": "examplecloud", "id": "acme/examplecloud", "title": "ExampleCloud",
        "version": "1.0.0", "origin": "folder", "path": "/srv/examplecloud",
        "python": "/srv/examplecloud/.venv/bin/python", "module": "example_connector",
        "manifest_sha256": "a" * 64, "added_at": "2026-01-01T00:00:00Z",
    }
    return Record(**{**values, **changes})


@pytest.fixture
def store(tmp_path):
    return ConnectorStore(tmp_path / "data" / "connectors", 1.0)


def _root(tmp_path) -> Path:
    return tmp_path / "data" / "connectors"


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def test_the_default_root_is_below_the_data_folder():
    assert default_root() == Path.home() / ".servonaut" / "connectors"


# -- records --------------------------------------------------------------


def test_reading_an_empty_store_writes_nothing(store, tmp_path):
    assert store.records() == []
    assert not (tmp_path / "data").exists()


def test_add_replace_and_remove(store):
    store.add(_record())
    store.add(_record(family="other", id="acme/other"))
    store.add(_record(version="1.1.0"))
    assert {r.family: r.version for r in store.records()} == {
        "other": "1.0.0", "examplecloud": "1.1.0",
    }
    assert store.record("examplecloud").version == "1.1.0"
    assert store.remove("examplecloud") is True
    assert store.remove("examplecloud") is False
    assert store.record("examplecloud") is None


@pytest.mark.parametrize("changes", [
    {"family": "aws", "id": "acme/aws"}, {"family": "../x", "id": "acme/../x"},
    {"id": "acme/other"}, {"title": "a\nb"}, {"version": "1"}, {"origin": "index"},
    {"path": "relative"}, {"python": "python3"}, {"module": "a.b"}, {"module": "-c"},
    {"manifest_sha256": "x"}, {"added_at": 7},
])
def test_an_unusable_record_is_neither_saved_nor_read(store, tmp_path, changes):
    with pytest.raises(StoreError):
        store.add(_record(**changes))
    store.add(_record(family="good", id="acme/good"))
    path = _root(tmp_path) / "installed.json"
    data = json.loads(path.read_text())
    data["connectors"] += [dataclasses.asdict(_record(**changes)), 5, {"family": "half"}]
    path.write_text(json.dumps(data))
    assert [r.family for r in store.records()] == ["good"]


def test_a_change_keeps_the_entries_it_does_not_understand(store, tmp_path):
    store.add(_record())
    path = _root(tmp_path) / "installed.json"
    data = json.loads(path.read_text())
    newer = {"family": "later", "origin": "index"}
    data["connectors"].append(newer)
    path.write_text(json.dumps(data))
    store.remove("examplecloud")
    assert json.loads(path.read_text())["connectors"] == [newer]


@pytest.mark.parametrize("content", [
    b"not json", b"[]", b'{"connectors": 3}', b"\xff\xfe",
    pytest.param(b"[" * 100_000, id="deep"),
])
def test_a_broken_file_reads_as_empty_and_is_not_overwritten(store, tmp_path, content):
    store.add(_record())
    path = _root(tmp_path) / "installed.json"
    path.write_bytes(content)
    assert store.records() == []
    for change in (lambda: store.add(_record()), lambda: store.remove("examplecloud")):
        with pytest.raises(StoreError, match="can't be read"):
            change()
    assert path.read_bytes() == content


def test_a_change_waits_for_the_lock_only_so_long(tmp_path):
    store = ConnectorStore(_root(tmp_path), 0.1)
    store.add(_record())
    other = FileLock(_root(tmp_path) / "lock")
    assert other.try_acquire()
    try:
        with pytest.raises(StoreError):
            store.remove("examplecloud")
    finally:
        other.release()


# -- the supervisor file ---------------------------------------------------


def test_the_supervisor_file_is_the_packaged_script(store, tmp_path):
    path = store.supervisor_file()
    assert path.parent == _root(tmp_path) / "supervisor"
    assert path.read_bytes() == Path(supervisor.__file__).read_bytes()
    before = path.stat().st_mtime_ns, path.stat().st_ino
    assert store.supervisor_file() == path
    assert (path.stat().st_mtime_ns, path.stat().st_ino) == before


def test_a_changed_supervisor_file_is_written_again(store):
    path = store.supervisor_file()
    good = path.read_bytes()
    path.write_bytes(b"raise SystemExit('changed')")
    assert store.supervisor_file().read_bytes() == good


@posix_only
def test_a_link_in_place_of_the_supervisor_file_is_replaced(store, tmp_path):
    path = store.supervisor_file()
    elsewhere = tmp_path / "elsewhere.py"
    elsewhere.write_bytes(path.read_bytes())
    path.unlink()
    path.symlink_to(elsewhere)
    assert not store.supervisor_file().is_symlink()
    assert elsewhere.exists()


# -- private folders -------------------------------------------------------


def test_new_uids_are_accepted(store):
    assert store.private_home("examplecloud", new_uid()).is_dir()
    assert new_uid() != new_uid()


@posix_only
def test_private_folders_are_for_the_user_only(store, tmp_path):
    old = os.umask(0)
    try:
        home = store.private_home("examplecloud", _UID)
    finally:
        os.umask(old)
    assert home == _root(tmp_path) / "homes" / "examplecloud" / _UID
    for folder in (home / "tmp", home, *home.parents[:3]):
        assert _mode(folder) == 0o700, folder
    home.chmod(0o755)
    store.private_home("examplecloud", _UID)
    assert _mode(home) == 0o700


@pytest.mark.parametrize("uid", [
    "", "..", "../" + _UID, _UID + "/x", _UID.upper(), _UID[:-1], _UID + "\n",
    "11111111-1111-1111-1111-111111111111", None,
])
def test_a_uid_the_app_did_not_make_is_refused(store, tmp_path, uid):
    for use in (store.private_home, store.remove_home):
        with pytest.raises(StoreError):
            use("examplecloud", uid)
    assert not (tmp_path / "data").exists()


@pytest.mark.parametrize("family", ["", "..", "a/b", "aws", "Upper"])
def test_a_family_no_connector_can_have_is_refused(store, family):
    with pytest.raises(StoreError):
        store.private_home(family, _UID)


@posix_only
@pytest.mark.parametrize("level", [0, 1, 2, 3, 4])
def test_a_link_on_the_way_is_neither_used_nor_removed(store, tmp_path, level):
    home = _root(tmp_path) / "homes" / "examplecloud" / _UID
    linked = [_root(tmp_path), home.parents[1], home.parent, home, home / "tmp"][level]
    outside = tmp_path / "outside"
    # What the link leads to looks like the real thing, with a file to lose.
    target = outside / home.relative_to(linked) if level < 3 else outside
    target.mkdir(parents=True)
    (target / "keep").write_text("kept")
    linked.parent.mkdir(parents=True)
    linked.symlink_to(outside, target_is_directory=True)
    with pytest.raises(StoreError, match="link"):
        store.private_home("examplecloud", _UID)
    if level < 4:
        with pytest.raises(StoreError, match="link"):
            store.remove_home("examplecloud", _UID)
    assert (target / "keep").read_text() == "kept"


@posix_only
def test_removing_a_folder_leaves_what_its_links_point_at(store, tmp_path):
    home = store.private_home("examplecloud", _UID)
    spare = store.private_home("examplecloud", new_uid())
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep").write_text("kept")
    (home / "out").symlink_to(outside, target_is_directory=True)
    store.remove_home("examplecloud", _UID)
    store.remove_home("examplecloud", _UID)
    assert not home.exists() and spare.exists()
    assert (outside / "keep").read_text() == "kept"
