"""Release folders: names, holding, removal, the sweep and the digest."""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from servonaut.connectors.install import releases

_NAME = "1.0.0-" + "a" * 16
_OTHER = "1.1.0-" + "b" * 16


def _release(root: Path, name: str = _NAME, family: str = "madecloud") -> Path:
    folder = releases.release_path(root, family, name)
    (folder / "venv" / "lib").mkdir(parents=True)
    (folder / "venv" / "lib" / "a.py").write_text("A = 1\n")
    if os.name != "nt":
        for parent in (folder.parent.parent, folder.parent):
            parent.chmod(0o700)
    return folder


def test_names_and_paths_are_checked(tmp_path):
    for family, name in (("..", _NAME), ("madecloud", ".."), ("a/b", _NAME),
                         ("madecloud", "1.0.0")):
        with pytest.raises(ValueError):
            releases.release_path(tmp_path, family, name)


def test_a_taken_name_is_not_used_again(tmp_path):
    first = releases.new_release_name(tmp_path, "madecloud", "1.0.0", "a" * 64, "b" * 64)
    _release(tmp_path, first)

    second = releases.new_release_name(tmp_path, "madecloud", "1.0.0", "a" * 64, "b" * 64)

    assert first == "1.0.0-aaaaaaaabbbbbbbb" != second
    assert releases.release_path(tmp_path, "madecloud", second)


def test_a_held_release_stays_until_it_is_let_go(tmp_path):
    folder = _release(tmp_path)

    with releases.hold(tmp_path, "madecloud", _NAME):
        with releases.hold(tmp_path, "madecloud", _NAME):  # two may hold it
            assert not releases.remove_release(tmp_path, "madecloud", _NAME)
        assert not releases.remove_release(tmp_path, "madecloud", _NAME)
        releases.sweep(tmp_path, set())
        assert (folder / "venv" / "lib" / "a.py").exists()

    assert releases.remove_release(tmp_path, "madecloud", _NAME)
    assert [p.name for p in folder.parent.iterdir()] == [".gate"]


def test_a_release_that_is_gone_can_not_be_held(tmp_path):
    with pytest.raises(FileNotFoundError):
        with releases.hold(tmp_path, "madecloud", _NAME):
            pass


_HOLDER = """
import sys
from pathlib import Path
from servonaut.connectors.install import releases
with releases.hold(Path(sys.argv[1]), "madecloud", sys.argv[2]):
    print("held", flush=True)
    sys.stdin.read()
"""


def test_another_process_holds_it_until_it_dies(tmp_path):
    folder = _release(tmp_path)
    environment = {**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)}
    holder = subprocess.Popen(
        [sys.executable, "-c", _HOLDER, str(tmp_path), _NAME], env=environment,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    )
    try:
        assert holder.stdout.readline().strip() == "held"
        assert not releases.remove_release(tmp_path, "madecloud", _NAME)
        assert folder.exists()
    finally:
        holder.kill()
        holder.wait(30)

    assert releases.remove_release(tmp_path, "madecloud", _NAME)
    assert not folder.exists()


def test_the_sweep_keeps_what_a_record_names(tmp_path):
    kept, unnamed = _release(tmp_path), _release(tmp_path, _OTHER)
    half = kept.with_name(".gone-0a1b2c3d")
    half.mkdir()
    staging = releases.new_staging(tmp_path)
    (staging / "partial").write_text("x")

    releases.sweep(tmp_path, {("madecloud", _NAME)})

    assert kept.exists()
    assert not unnamed.exists() and not half.exists() and not staging.exists()


def test_a_release_that_can_not_be_renamed_is_left_whole(tmp_path, monkeypatch):
    folder = _release(tmp_path)

    def _open_file(source, target):
        raise PermissionError("in use")

    monkeypatch.setattr(releases, "rename_folder", _open_file)

    assert not releases.remove_release(tmp_path, "madecloud", _NAME)
    assert (folder / "venv" / "lib" / "a.py").exists()


def test_read_only_files_are_removed(tmp_path):
    folder = _release(tmp_path)
    (folder / "venv" / "lib" / "a.py").chmod(0o400)

    assert releases.remove_release(tmp_path, "madecloud", _NAME)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes and links")
def test_removal_changes_nothing_outside_the_tree(tmp_path):
    outside = tmp_path / "outside"
    outside.write_text("x")
    outside.chmod(0o400)
    folder = _release(tmp_path)
    locked = folder / "venv" / "lib" / "locked"
    locked.mkdir()
    (locked / "link").symlink_to(outside)
    (locked / "file").write_text("x")
    locked.chmod(0o500)

    assert releases.remove_release(tmp_path, "madecloud", _NAME)

    assert list(folder.parent.iterdir()) == [folder.parent / ".gate"]
    assert stat.S_IMODE(outside.stat().st_mode) == 0o400


def test_holding_leaves_no_files(tmp_path):
    folder = _release(tmp_path)
    holders = folder.with_name(folder.name + ".use")

    for _ in range(50):
        with releases.hold(tmp_path, "madecloud", _NAME):
            pass

    assert list(holders.iterdir()) == []


def test_two_holders_stay_protected_and_a_crashed_one_is_cleared(tmp_path):
    folder = _release(tmp_path)
    holders = folder.with_name(folder.name + ".use")
    with releases.hold(tmp_path, "madecloud", _NAME):
        pass
    (holders / "left-by-a-crash").write_bytes(b"")
    (holders / "left-by-a-crash").chmod(0o600)

    with releases.hold(tmp_path, "madecloud", _NAME):
        assert not (holders / "left-by-a-crash").exists()
        with releases.hold(tmp_path, "madecloud", _NAME):
            assert len(list(holders.iterdir())) == 2
        assert len(list(holders.iterdir())) == 1
        assert not releases.remove_release(tmp_path, "madecloud", _NAME)


def test_a_path_past_the_windows_limit(tmp_path):
    deep = tmp_path / "staging"
    path = releases.long_path(deep.joinpath(*["long-folder-name"] * 20))
    os.makedirs(path)

    assert releases.remove_tree(deep)


def test_the_digest_sees_every_change(tmp_path):
    folder = _release(tmp_path) / "venv"
    seen = {releases.tree_digest(folder)}
    file = folder / "lib" / "a.py"

    file.write_text("A = 2\n")
    seen.add(releases.tree_digest(folder))
    file.rename(folder / "lib" / "b.py")
    seen.add(releases.tree_digest(folder))
    (folder / "added").write_bytes(b"")
    seen.add(releases.tree_digest(folder))

    assert len(seen) == 4


@pytest.mark.skipif(sys.platform == "win32", reason="making a link needs a right")
def test_a_link_is_counted_and_not_followed(tmp_path):
    folder = _release(tmp_path) / "venv"
    outside = tmp_path / "outside"
    outside.mkdir()
    before = releases.tree_digest(folder)
    (folder / "link").symlink_to(outside)
    linked = releases.tree_digest(folder)
    (outside / "file").write_text("x")

    assert before != linked == releases.tree_digest(folder)
    assert releases.remove_release(tmp_path, "madecloud", _NAME)
    assert (outside / "file").exists()


def test_a_record_that_does_not_read(tmp_path):
    releases.write_record(tmp_path, {"id": "community/madecloud"})
    assert releases.read_record(tmp_path) == {"id": "community/madecloud"}

    for damaged in (b"nonsense", b"[]", b'{"id": 1}'):
        (tmp_path / releases.RECORD_FILE).write_bytes(damaged)
        assert releases.read_record(tmp_path) is None


@pytest.mark.parametrize("name", ["staging", "releases", "family"])
def test_the_sweep_deletes_nothing_through_a_link(tmp_path, name):
    root, elsewhere = tmp_path / "root", tmp_path / "elsewhere"
    kept = elsewhere / "madecloud" / _NAME if name == "releases" else elsewhere / _NAME
    kept.mkdir(parents=True)
    releases.private_folder(root)
    link = root / name
    if name == "family":
        releases.private_folder(root / "releases")
        link = root / "releases" / "madecloud"
    link.symlink_to(elsewhere, target_is_directory=True)

    releases.sweep(root, set())

    assert kept.is_dir()


def test_the_python_sweep_leaves_a_folder_set_aside(tmp_path):
    root = releases.private_folder(tmp_path / "root")
    aside = releases.private_folder(root / "python") / f".aside-{'0' * 8}-cpython-3.12.1-x"
    aside.mkdir()

    releases.sweep_pythons(root, set(), set())

    assert aside.is_dir()


# -- what a managed Python held ---------------------------------------------


def _managed(root, name="cpython-3.12.1-x", *, note=True):
    pythons = releases.private_folder(releases.private_folder(root) / "python")
    folder = releases.private_folder(pythons / name)
    (folder / "bin").mkdir()
    (folder / "bin" / "python3").write_text("made up")
    if note:
        releases.note_python(folder)
    return folder


def _environment_of(tmp_path, folder):
    """An environment made from *folder*, as its ``pyvenv.cfg`` says."""
    venv = tmp_path / "venv"
    (venv / "bin").mkdir(parents=True)
    (venv / "pyvenv.cfg").write_text(f"home = {folder / 'bin'}\n")
    return venv / "bin" / "python"


def test_what_a_managed_python_held(tmp_path):
    root = tmp_path / "root"
    folder = _managed(root)
    note = folder.with_name(f".tree-{folder.name}.json")
    interpreter = _environment_of(tmp_path, folder)

    def state():
        found = releases.python_state(folder)
        assert releases.shared_python_state(root, interpreter) == found
        return found

    assert state() == releases.UNCHANGED
    (folder / "bin" / "python3").write_text("made uP")
    assert state() == releases.CHANGED
    shutil.rmtree(folder)
    assert state() == releases.CHANGED  # gone altogether
    for damaged in (b"nonsense", b"{}", b'{"sha256": 1}'):
        note.write_bytes(damaged)
        assert state() == releases.UNKNOWN


def test_an_environment_of_no_managed_python_is_not_known(tmp_path):
    root = tmp_path / "root"
    _managed(root)

    interpreter = _environment_of(tmp_path, tmp_path / "elsewhere")

    assert releases.shared_python_state(root, interpreter) == releases.UNKNOWN


def test_the_python_sweep_takes_the_note_with_the_folder(tmp_path):
    root = releases.private_folder(tmp_path / "root")
    unused = _managed(root, "cpython-3.12.1-x")
    kept = _managed(root, "cpython-3.12.2-x")
    gone_but_used = _managed(root, "cpython-3.12.3-x")
    orphan = _managed(root, "cpython-3.12.4-x")
    interpreter = _environment_of(tmp_path, gone_but_used)
    shutil.rmtree(gone_but_used)
    shutil.rmtree(orphan)

    releases.sweep_pythons(root, {"3.12.2"}, {str(interpreter)})

    assert not unused.exists() and kept.is_dir()
    assert sorted(p.name for p in kept.parent.glob(".tree-*")) == [
        ".tree-cpython-3.12.2-x.json", ".tree-cpython-3.12.3-x.json",
    ]
