"""The unit suite runs against a throwaway home and cannot write the real one."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

import pytest

from . import _home_isolation


def _under(path: Path, root: Path) -> bool:
    try:
        Path(path).resolve().relative_to(Path(root).resolve())
    except ValueError:
        return False
    return True


def test_home_is_the_session_throwaway_directory() -> None:
    isolation = _home_isolation.current()
    assert Path.home() == isolation.temp_home
    assert Path(os.path.expanduser("~")) == isolation.temp_home
    if isolation.real_home is not None:
        assert Path.home() != isolation.real_home
        # A temporary folder below the real home (``TMPDIR``) is somebody's choice.
        if not _under(Path(tempfile.gettempdir()), isolation.real_home):
            assert not _under(Path.home(), isolation.real_home)


def test_home_isolation_removes_inherited_runner_command_files(monkeypatch, tmp_path) -> None:
    command_files = {"GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY", "GITHUB_ENV"}
    for name in command_files:
        monkeypatch.setenv(name, str(tmp_path / name))

    _home_isolation._point_environment_at(_home_isolation.current().temp_home)

    assert command_files.isdisjoint(os.environ)


def test_import_time_runtime_paths_resolve_inside_the_throwaway_home() -> None:
    from servonaut.config import manager
    from servonaut.services import auth_service, relay_lock, ssh_service
    from servonaut.services.cache_service import CacheService
    from servonaut.services.memory import store

    paths = [
        manager.CONFIG_DIR,
        manager.CONFIG_PATH,
        manager.BACKUP_DIR,
        auth_service.AUTH_FILE,
        relay_lock.DEFAULT_LOCK_PATH,
        ssh_service.PROVIDER_KEYS_DIR,
        CacheService.CACHE_PATH,
        store.MEMORY_ROOT,
    ]
    temp_home = _home_isolation.current().temp_home
    outside = [path for path in paths if not _under(path, temp_home)]
    assert outside == []


def test_guard_refuses_a_write_under_the_real_home() -> None:
    if not _home_isolation.is_armed():
        pytest.skip("no real home directory to guard")
    real_home = _home_isolation.current().real_home
    probe = real_home / f".servonaut-test-guard-probe-{uuid.uuid4().hex}"
    try:
        with _home_isolation.expect_refused_writes() as refused:
            with pytest.raises(PermissionError):
                probe.write_text("must not be written")
            with pytest.raises(PermissionError):
                probe.mkdir()
        assert not probe.exists()
        assert [event for event, _ in refused] == ["open", "os.mkdir"]
    finally:
        if probe.is_dir():
            probe.rmdir()
        elif probe.exists():
            probe.unlink()


def test_guard_allows_writes_to_temporary_directories(tmp_path) -> None:
    target = tmp_path / "allowed.txt"
    target.write_text("ok")
    assert target.read_text() == "ok"


# -- homes that killed runs left behind, always in a folder of the test's own ---

_DAY = 24 * 60 * 60


@pytest.fixture(scope="module")
def ended_pid() -> int:
    child = subprocess.Popen([sys.executable, "-c", ""])
    child.wait()
    return child.pid


def _home(folder: Path, name: str, pid: int, age: float = 2 * _DAY, marker=None) -> Path:
    home = folder / f"{_home_isolation._HOME_PREFIX}{name}"
    (home / ".config").mkdir(parents=True)
    if marker is None:
        marker = json.dumps({
            "kind": _home_isolation._MARKER_KIND, "pid": pid, "started": time.time() - age,
        })
    (home / _home_isolation._MARKER_NAME).write_text(marker, encoding="utf-8")
    return home


def _link(path: Path, target: Path) -> None:
    try:
        path.symlink_to(target, target_is_directory=target.is_dir())
    except (OSError, NotImplementedError):
        pytest.skip("links can't be made here")


def test_an_old_home_of_an_ended_run_is_removed(tmp_path, ended_pid) -> None:
    old = _home(tmp_path, "old", ended_pid)

    _home_isolation.remove_stale_homes(tmp_path)

    assert not old.exists()


def test_a_home_that_may_be_in_use_or_is_not_ours_stays(tmp_path, ended_pid) -> None:
    kind = _home_isolation._MARKER_KIND
    kept = [
        _home(tmp_path, "fresh", ended_pid, age=_DAY - 600),
        _home(tmp_path, "running", os.getpid()),
        _home(tmp_path, "damaged", ended_pid, marker="{not json"),
        _home(tmp_path, "other-kind", ended_pid,
              marker=json.dumps({"kind": "x", "pid": ended_pid, "started": 0})),
        _home(tmp_path, "no-time", ended_pid,
              marker=json.dumps({"kind": kind, "pid": ended_pid, "started": "0"})),
        _home(tmp_path, "no-process", 0),
    ]
    unmarked = tmp_path / f"{_home_isolation._HOME_PREFIX}unmarked"
    unmarked.mkdir()
    os.utime(unmarked, (0, 0))
    other_name = _home(tmp_path, "renamed", ended_pid)
    other_name = other_name.rename(tmp_path / "somebody-elses-folder")
    nested = _home(tmp_path / "deeper", "old", ended_pid)

    _home_isolation.remove_stale_homes(tmp_path)

    assert all(path.is_dir() for path in [*kept, unmarked, other_name, nested])


@pytest.mark.skipif(os.name != "posix", reason="owners are compared on POSIX only")
def test_a_home_of_another_user_stays(tmp_path, ended_pid, monkeypatch) -> None:
    home = _home(tmp_path, "theirs", ended_pid)
    somebody = os.getuid() + 1
    monkeypatch.setattr(os, "getuid", lambda: somebody)

    _home_isolation.remove_stale_homes(tmp_path)

    assert home.is_dir()


def test_links_are_not_followed(tmp_path, ended_pid) -> None:
    scanned, outside = tmp_path / "scanned", tmp_path / "outside"
    scanned.mkdir()
    linked_to = _home(outside, "target", ended_pid)
    link = scanned / f"{_home_isolation._HOME_PREFIX}link"
    _link(link, linked_to)
    old = _home(scanned, "old", ended_pid)
    _link(old / "inside", linked_to)
    marked_by_link = scanned / f"{_home_isolation._HOME_PREFIX}marker-link"
    marked_by_link.mkdir()
    _link(
        marked_by_link / _home_isolation._MARKER_NAME,
        linked_to / _home_isolation._MARKER_NAME,
    )

    _home_isolation.remove_stale_homes(scanned)

    assert not old.exists()
    assert link.is_symlink() and marked_by_link.is_dir()
    assert (linked_to / _home_isolation._MARKER_NAME).is_file()


def test_one_start_removes_only_a_few(tmp_path, ended_pid) -> None:
    limit = _home_isolation._REMOVED_PER_START
    for number in range(limit + 3):
        _home(tmp_path, str(number), ended_pid)

    _home_isolation.remove_stale_homes(tmp_path)
    assert len(list(tmp_path.iterdir())) == 3

    _home_isolation.remove_stale_homes(tmp_path)
    assert list(tmp_path.iterdir()) == []


def test_an_error_on_one_home_leaves_the_rest_to_be_removed(
    tmp_path, ended_pid, monkeypatch,
) -> None:
    stuck = _home(tmp_path, "stuck", ended_pid)
    others = [_home(tmp_path, str(number), ended_pid) for number in range(3)]
    real = shutil.rmtree

    def remove(path, **options):
        if Path(path) == stuck:
            raise PermissionError("made up")
        real(path, **options)

    monkeypatch.setattr(shutil, "rmtree", remove)

    _home_isolation.remove_stale_homes(tmp_path)

    assert stuck.is_dir() and not any(path.exists() for path in others)


_START = """
import json, sys
from tests import _home_isolation as isolation

if sys.argv[1] == "broken":
    def broken(folder):
        raise OSError("made up")

    isolation.remove_stale_homes = broken
home = isolation.isolate().temp_home
print(json.dumps([str(home), (home / isolation._MARKER_NAME).read_text()]))
"""


@pytest.mark.parametrize("sweep", ["works", "broken"])
def test_a_start_marks_its_home_and_tidies_up(tmp_path, ended_pid, sweep) -> None:
    old = _home(tmp_path, "old", ended_pid)
    temporary = dict.fromkeys(("TMPDIR", "TEMP", "TMP"), str(tmp_path))

    done = subprocess.run(
        [sys.executable, "-c", _START, sweep],
        cwd=Path(__file__).resolve().parents[1], env={**os.environ, **temporary},
        capture_output=True, text=True, check=True, timeout=60,
    )

    home, marker = json.loads(done.stdout)
    assert done.stderr == ""
    assert Path(home).parent.resolve() == tmp_path.resolve()
    assert json.loads(marker)["pid"] > 0 and not Path(home).exists()
    assert old.exists() == (sweep == "broken")


@pytest.mark.skipif(os.name == "nt", reason="links need extra rights there")
def test_guard_judges_an_endless_chain_of_links_by_its_own_place(tmp_path) -> None:
    for index in range(1_200):
        os.symlink(f"link-{index + 1:04d}", tmp_path / f"link-{index:04d}")

    first = _home_isolation._canonical(str(tmp_path / "link-0000"))

    # Python versions differ in how far they follow; none may end in an error.
    assert Path(first).parent == Path(os.path.realpath(tmp_path))
    (tmp_path / "link-0000").unlink()
    assert not os.path.lexists(tmp_path / "link-0000")
