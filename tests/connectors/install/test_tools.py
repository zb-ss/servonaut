"""Putting the pinned installer and Python in place, with made-up archives."""

from __future__ import annotations

import errno
import hashlib
import io
import json
import os
import shutil
import stat
import sys
import tarfile
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

import pytest

from servonaut.connectors.install import releases, tools
from servonaut.connectors.install.pins import PythonPin, UvPin
from servonaut.connectors.install.tools import (
    StepFailed,
    ToolError,
    ToolLimits,
    _interpreter,
    _uv_name,
    ensure_python,
    ensure_uv,
    has_hash,
)

_BINARY = b"made-up uv"  # never run: the tests stand in for every process
_MEMBER = f"uv-made-up/{_uv_name()}"
_LIMITS = ToolLimits(max_archive_bytes=10**6, max_member_bytes=10**5, download_seconds=5)
_VERSION = "3.12.14"
_PYTHON_URL = (
    "https://github.com/x/y/releases/download/20270101/cpython-3.12.14%2B20270101-made-up.tar.gz"
)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _tar(*members) -> bytes:
    """``(name, content)`` for a file, ``(name, None, target)`` for a link."""
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:gz") as archive:
        for name, content, *link in members:
            info = tarfile.TarInfo(name)
            if link:
                info.type, info.linkname = tarfile.SYMTYPE, link[0]
                archive.addfile(info)
            else:
                info.size = len(content)
                archive.addfile(info, io.BytesIO(content))
    return stream.getvalue()


def _zip(*members) -> bytes:
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        for name, content, *link in members:
            info = zipfile.ZipInfo(name)
            info.external_attr = (stat.S_IFLNK if link else stat.S_IFREG) << 16
            archive.writestr(info, link[0] if link else content)
    return stream.getvalue()


def _pin(archive: bytes, ending: str = ".tar.gz", **changes) -> UvPin:
    values = {
        "url": f"https://github.com/x/y/releases/download/1/uv{ending}",
        "sha256": _sha(archive), "member": _MEMBER, "binary_sha256": _sha(_BINARY),
        **changes,
    }
    return UvPin(**values)


class _Fetch:
    """Serves *files*; it checks nothing, so the tools have to."""

    def __init__(self, files: dict) -> None:
        self.files = files
        self.asked: list = []

    def __call__(self, url, destination, *, sha256, max_bytes, deadline_seconds):
        self.asked.append(url)
        content = self.files[url]
        if isinstance(content, Exception):
            raise content
        destination.write_bytes(content)


@pytest.fixture
def work(tmp_path) -> Path:
    folder = tmp_path / "work"
    folder.mkdir()
    return folder


def _uv(tmp_path, work, archive, pin, bundled=None):
    fetch = _Fetch({pin.url: archive})
    path = ensure_uv(
        tmp_path / "root", work, "0.1.0", pin, bundled=bundled, fetch=fetch, limits=_LIMITS,
    )
    return path, fetch


def _uv_fails(tmp_path, work, archive, pin) -> str:
    with pytest.raises(ToolError) as caught:
        _uv(tmp_path, work, archive, pin)
    assert not list((tmp_path / "root" / "tools").rglob(_uv_name()))
    return caught.value.code


@pytest.mark.parametrize("build, ending", [(_tar, ".tar.gz"), (_zip, ".zip")])
def test_the_one_member_is_put_in_place(tmp_path, work, build, ending):
    archive = build((_MEMBER, _BINARY), ("uv-made-up/uvx", b"other"))

    path, _ = _uv(tmp_path, work, archive, _pin(archive, ending))

    assert path.read_bytes() == _BINARY and path.name == _uv_name()
    assert path.parent.name == f"uv-0.1.0-{_sha(_BINARY)[:16]}"
    assert [item.name for item in path.parent.iterdir()] == [_uv_name()]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes")
def test_only_the_user_can_run_the_binary(tmp_path, work):
    archive = _tar((_MEMBER, _BINARY))

    path, _ = _uv(tmp_path, work, archive, _pin(archive))

    assert stat.S_IMODE(path.stat().st_mode) == 0o700


def test_a_stored_binary_is_used_until_it_changes(tmp_path, work):
    archive = _tar((_MEMBER, _BINARY))
    path, _ = _uv(tmp_path, work, archive, _pin(archive))

    assert _uv(tmp_path, work, archive, _pin(archive))[1].asked == []
    path.write_bytes(b"changed")
    again, fetch = _uv(tmp_path, work, archive, _pin(archive))

    assert fetch.asked and again.read_bytes() == _BINARY


def test_the_bundled_binary_only_when_it_is_the_pinned_one(tmp_path, work):
    archive = _tar((_MEMBER, _BINARY))
    bundled = tmp_path / "bundled-uv"
    bundled.write_bytes(_BINARY)

    path, fetch = _uv(tmp_path, work, archive, _pin(archive), bundled)
    assert path == bundled and not fetch.asked

    bundled.write_bytes(b"another build")
    path, fetch = _uv(tmp_path, work, archive, _pin(archive), bundled)
    assert path != bundled and fetch.asked


@pytest.mark.parametrize("build, ending", [(_tar, ".tar.gz"), (_zip, ".zip")])
@pytest.mark.parametrize("members", [
    [("uv-made-up/other", _BINARY)],
    [(_MEMBER, _BINARY), ("../escape", b"x")],
    [(_MEMBER, _BINARY), ("/absolute", b"x")],
    [(_MEMBER, _BINARY), ("uv-made-up/link", None, "/etc/hosts")],
    [(_MEMBER, None, "/bin/true")],
    [(_MEMBER, b"x" * (10**5 + 1))],
    [(_MEMBER, b"not the pinned binary")],
], ids=["wrong-member", "leaves", "absolute", "other-link", "link", "large", "binary"])
def test_an_archive_that_is_not_as_pinned(tmp_path, work, build, ending, members):
    archive = build(*members)

    assert _uv_fails(tmp_path, work, archive, _pin(archive, ending)) == "tool_wrong_file"
    assert not (tmp_path / "escape").exists() and not (work / _uv_name()).exists()


def test_a_changed_byte_in_the_archive(tmp_path, work):
    archive = _tar((_MEMBER, _BINARY))
    changed = archive[:-1] + bytes([archive[-1] ^ 1])
    assert _uv_fails(tmp_path, work, changed, _pin(archive)) == "tool_wrong_file"


@pytest.mark.parametrize("failure", [OSError("closed"), ValueError("too large")])
def test_a_download_that_fails(tmp_path, work, failure):
    assert _uv_fails(tmp_path, work, failure, _pin(b"x")) == "tool_download_failed"


def test_a_full_disk_stays_a_full_disk(tmp_path, work):
    with pytest.raises(OSError) as caught:
        _uv(tmp_path, work, OSError(errno.ENOSPC, "No space left"), _pin(b"x"))
    assert caught.value.errno == errno.ENOSPC


def test_only_the_file_with_these_bytes_counts(tmp_path):
    (tmp_path / "file").write_bytes(_BINARY)
    assert has_hash(tmp_path / "file", _sha(_BINARY))
    assert not has_hash(tmp_path / "file", _sha(b"other"))
    assert not has_hash(tmp_path / "missing", _sha(_BINARY))
    assert not has_hash(tmp_path, _sha(_BINARY))


def test_a_disk_that_fills_up_while_extracting(tmp_path, work, monkeypatch):
    archive = _tar((_MEMBER, _BINARY))

    class _Full(io.RawIOBase):
        def read(self, size=-1):
            raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(tarfile.TarFile, "extractfile", lambda *args: _Full())
    with pytest.raises(OSError) as caught:
        _uv(tmp_path, work, archive, _pin(archive))

    assert caught.value.errno == errno.ENOSPC
    assert not (work / _uv_name()).exists()


def test_a_link_is_not_the_file(tmp_path):
    (tmp_path / "file").write_bytes(_BINARY)
    try:
        os.symlink(tmp_path / "file", tmp_path / "link")
    except OSError:
        pytest.skip("this system does not let the test make a link")
    assert not has_hash(tmp_path / "link", _sha(_BINARY))


# -- Python -----------------------------------------------------------------


class _Uv:
    """A stand-in for ``uv`` and for the interpreters it installs."""

    def __init__(self, *, installs: str = _VERSION, fails: bool = False) -> None:
        self.installs, self.fails = installs, fails
        self.installed: list = []
        self.environment: dict = {}

    def __call__(self, command, env):
        if command[1:3] != ["python", "install"]:
            return Path(command[0]).read_text() + "\n"
        self.environment, self.command = dict(env), list(command)
        address = urllib.parse.urlsplit(env["UV_PYTHON_INSTALL_MIRROR"])
        mirrored = Path(urllib.request.url2pathname(address.path))
        self.installed.append(sorted(
            path.relative_to(mirrored).as_posix()
            for path in mirrored.rglob("*") if path.is_file()
        ))
        if self.fails:
            raise StepFailed("exit status 2")
        folder = Path(env["UV_PYTHON_INSTALL_DIR"]) / f"cpython-{command[3]}-made-up"
        interpreter = _interpreter(folder)
        interpreter.parent.mkdir(parents=True)
        interpreter.write_text(self.installs)
        return ""


def _python(tmp_path, work, run, *, archive=b"made-up python", url=_PYTHON_URL, uv=_BINARY):
    program = tmp_path / "uv"
    program.write_bytes(uv)
    fetch = _Fetch({url: archive})
    path = ensure_python(
        tmp_path / "root", work, _VERSION, PythonPin(url, _sha(b"made-up python")),
        uv=program, uv_sha256=_sha(_BINARY), fetch=fetch, run=run, limits=_LIMITS,
    )
    return path, fetch


def test_uv_installs_from_the_folder_it_is_given(tmp_path, work):
    run = _Uv()

    path, _ = _python(tmp_path, work, run)

    folder = tmp_path / "root" / "python" / f"cpython-{_VERSION}-made-up"
    assert path == _interpreter(folder)
    assert run.installed == [["20270101/cpython-3.12.14+20270101-made-up.tar.gz"]]
    assert not (work / "mirror").exists()


def test_the_byte_code_is_made_with_the_install(tmp_path, work):
    """Nothing may write into the shared Python later, so it has to be there."""
    run = _Uv()

    _python(tmp_path, work, run)

    assert run.command[1:] == ["python", "install", _VERSION, "--compile-bytecode"]


def test_uv_writes_nothing_outside_and_reads_no_configuration(tmp_path, work):
    run = _Uv()

    _python(tmp_path, work, run)

    assert run.environment == {
        "UV_PYTHON_INSTALL_MIRROR": (work / "mirror").as_uri(),
        "UV_PYTHON_INSTALL_DIR": str(tmp_path / "root" / "python"),
        "UV_PYTHON_INSTALL_BIN": "0",
        "UV_PYTHON_INSTALL_REGISTRY": "0",
        "UV_NO_CONFIG": "1",
    }


def test_a_working_python_is_left_alone(tmp_path, work):
    _python(tmp_path, work, _Uv())
    run = _Uv()

    _, fetch = _python(tmp_path, work, run)

    assert not fetch.asked and not run.installed


def _broken(tmp_path) -> Path:
    broken = tmp_path / "root" / "python" / f"cpython-{_VERSION}-made-up"
    interpreter = _interpreter(broken)
    interpreter.parent.mkdir(parents=True)
    (broken / "left-over").write_text("half")
    interpreter.write_text("3.11.0")
    return broken


@pytest.mark.parametrize("run, kwargs", [
    (_Uv(), {"archive": b"changed"}), (_Uv(fails=True), {}),
    (_Uv(installs="3.12.13"), {}),
], ids=["download", "install", "result"])
def test_the_old_folder_stays_when_no_new_one_comes(tmp_path, work, run, kwargs):
    broken = _broken(tmp_path)

    with pytest.raises(ToolError):
        _python(tmp_path, work, run, **kwargs)

    assert (broken / "left-over").read_text() == "half"
    assert _interpreter(broken).read_text() == "3.11.0"
    assert [p.name for p in broken.parent.iterdir()] == [broken.name]


class _NoAnswer(_Uv):
    """A version check that does not run, the first *times*."""

    def __init__(self, times: int, error: Exception) -> None:
        super().__init__()
        self.times, self.error, self.checks = times, error, 0

    def __call__(self, command, env):
        if command[1:3] != ["python", "install"]:
            self.checks += 1
            if self.checks <= self.times:
                raise self.error
        return super().__call__(command, env)


def _did_not_run() -> StepFailed:
    error = StepFailed("stopped for its time")
    error.ran = False
    return error


@pytest.mark.parametrize("error", [_did_not_run(), OSError(11, "no process")])
def test_a_check_that_did_not_run_touches_nothing(tmp_path, work, error):
    _python(tmp_path, work, _Uv())
    run = _NoAnswer(2, error)

    with pytest.raises(ToolError) as caught:
        _python(tmp_path, work, run)

    assert caught.value.code == "python_failed" and run.checks == 2 and not run.installed
    assert list((tmp_path / "root" / "python").glob(f"cpython-{_VERSION}-*/**/python*"))


def test_a_check_that_runs_the_second_time(tmp_path, work):
    _python(tmp_path, work, _Uv())
    run = _NoAnswer(1, _did_not_run())

    _, fetch = _python(tmp_path, work, run)

    assert run.checks == 2 and not fetch.asked


def test_a_python_folder_that_is_a_link_is_not_used(tmp_path, work):
    elsewhere = tmp_path / "elsewhere"
    interpreter = _interpreter(elsewhere)
    interpreter.parent.mkdir(parents=True)
    interpreter.write_text(_VERSION)
    pythons = tmp_path / "root" / "python"
    pythons.mkdir(parents=True)
    try:
        (pythons / f"cpython-{_VERSION}-linked").symlink_to(elsewhere, target_is_directory=True)
    except OSError:
        pytest.skip("this system does not let the test make a link")

    path, fetch = _python(tmp_path, work, _Uv())

    assert fetch.asked and path.parent != interpreter.parent
    assert interpreter.read_text() == _VERSION


def test_a_rename_that_fails_moves_the_others_back(tmp_path, work, monkeypatch):
    pythons = tmp_path / "root" / "python"
    for name in (f"cpython-{_VERSION}-one", f"cpython-{_VERSION}-two"):
        interpreter = _interpreter(pythons / name)
        interpreter.parent.mkdir(parents=True)
        interpreter.write_text("3.11.0")
    real = os.rename

    def _second_fails(source, target):
        if str(source).endswith("-two"):
            raise PermissionError("in use")
        real(source, target)

    monkeypatch.setattr(os, "rename", _second_fails)

    with pytest.raises(PermissionError):
        _python(tmp_path, work, _Uv())

    assert sorted(p.name for p in pythons.iterdir()) == [
        f"cpython-{_VERSION}-one", f"cpython-{_VERSION}-two",
    ]


def test_a_folder_that_does_not_work_is_replaced(tmp_path, work):
    broken = _broken(tmp_path)

    path, _ = _python(tmp_path, work, _Uv())

    assert path.read_text() == _VERSION and not (broken / "left-over").exists()


@pytest.mark.parametrize("run, kwargs, code", [
    (_Uv(fails=True), {}, "python_failed"),
    (_Uv(installs="3.12.13"), {}, "python_failed"),
    (_Uv(), {"archive": b"changed"}, "tool_wrong_file"),
    (_Uv(), {"uv": b"changed"}, "tool_wrong_file"),
    (_Uv(), {"url": "https://github.com/x/python.tar.gz"}, "tool_wrong_file"),
    (_Uv(), {"url": "https://github.com/releases/download/%2E%2E/x"}, "tool_wrong_file"),
])
def test_python_that_can_not_be_put_in_place(tmp_path, work, run, kwargs, code):
    with pytest.raises(ToolError) as caught:
        _python(tmp_path, work, run, **kwargs)
    assert caught.value.code == code
    if code == "tool_wrong_file":
        assert not run.installed


def test_a_folder_set_aside_by_a_killed_install_comes_back(tmp_path, work):
    interpreter, _ = _python(tmp_path, work, _Uv())
    folder = next((tmp_path / "root" / "python").glob(f"cpython-{_VERSION}-*"))
    folder.rename(folder.with_name(f".aside-{'0' * 8}-{folder.name}"))
    run = _Uv()

    found, fetch = _python(tmp_path, work, run)

    assert found == interpreter and not fetch.asked and not run.installed
    assert [p.name for p in folder.parent.iterdir()] == [folder.name]


# -- the note of what a Python held -----------------------------------------


class _Killed(BaseException):
    """The app is gone: nothing after it runs, no clean-up either."""


def _folder(tmp_path) -> Path:
    return tmp_path / "root" / "python" / f"cpython-{_VERSION}-made-up"


def _again(tmp_path, run, **kwargs):
    """Another install, in a staging folder of its own."""
    work = tmp_path / f"work-{len(list(tmp_path.glob('work-*')))}"
    work.mkdir()
    return _python(tmp_path, work, run, **kwargs)


def _notes(tmp_path) -> list:
    return sorted(p.name for p in (tmp_path / "root" / "python").glob(".tree-*"))


def test_a_new_python_is_noted_beside_its_folder(tmp_path, work):
    _python(tmp_path, work, _Uv())

    assert releases.python_state(_folder(tmp_path)) == releases.UNCHANGED
    assert _notes(tmp_path) == [f".tree-cpython-{_VERSION}-made-up.json"]
    assert sorted(p.name for p in _folder(tmp_path).rglob("*") if p.is_file()) == [
        _interpreter(_folder(tmp_path)).name,
    ]


def test_a_python_found_without_a_note_gets_none(tmp_path, work):
    interpreter = _interpreter(_folder(tmp_path))
    interpreter.parent.mkdir(parents=True)
    interpreter.write_text(_VERSION)

    _, fetch = _python(tmp_path, work, _Uv())

    assert not fetch.asked and _notes(tmp_path) == []
    assert releases.python_state(_folder(tmp_path)) == releases.UNKNOWN


def test_a_changed_python_is_replaced_and_not_run_before(tmp_path, work):
    _python(tmp_path, work, _Uv())
    (_folder(tmp_path) / "added").write_text("x")
    run = _NoAnswer(0, OSError())

    path, fetch = _again(tmp_path, run)

    assert fetch.asked and run.installed and run.checks == 1  # of the new one only
    assert path.read_text() == _VERSION and not (path.parents[1] / "added").exists()
    assert releases.python_state(_folder(tmp_path)) == releases.UNCHANGED
    assert [p.name for p in (tmp_path / "root" / "python").glob(".aside-*")] == []
    assert len(_notes(tmp_path)) == 1


def test_a_changed_python_stays_as_it_was_when_no_new_one_comes(tmp_path, work):
    _python(tmp_path, work, _Uv())
    (_folder(tmp_path) / "added").write_text("x")

    with pytest.raises(ToolError):
        _again(tmp_path, _Uv(fails=True))

    assert (_folder(tmp_path) / "added").exists()
    assert releases.python_state(_folder(tmp_path)) == releases.CHANGED


def test_the_note_comes_back_with_its_folder(tmp_path, work):
    """One that does not answer as it should is set aside, then put back."""
    _python(tmp_path, work, _Uv())

    class _Silent(_Uv):
        def __call__(self, command, env):
            if command[1:3] != ["python", "install"]:
                return "nothing"
            return super().__call__(command, env)

    with pytest.raises(ToolError):
        _again(tmp_path, _Silent(fails=True))

    assert releases.python_state(_folder(tmp_path)) == releases.UNCHANGED


def test_a_note_of_a_folder_that_is_gone_is_not_taken_over(tmp_path, work, monkeypatch):
    """A kill after uv made the folder: the old note says nothing about it."""
    _python(tmp_path, work, _Uv())
    shutil.rmtree(_folder(tmp_path))
    monkeypatch.setattr(tools, "_put_back", lambda *args: None)

    class _KilledAfter(_Uv):
        def __call__(self, command, env):
            found = super().__call__(command, env)
            if command[1:3] == ["python", "install"]:
                raise _Killed
            return found

    with pytest.raises(_Killed):
        _again(tmp_path, _KilledAfter())

    assert _folder(tmp_path).is_dir() and _notes(tmp_path) == []


@pytest.mark.parametrize("step", [
    "note moved", "folder moved", "installed", "noted", "folder put back",
])
def test_a_kill_between_two_steps_leaves_no_note_of_another_folder(
    tmp_path, work, monkeypatch, step,
):
    _python(tmp_path, work, _Uv())
    folder = _folder(tmp_path)
    original = releases.tree_digest(folder)  # what the first note holds
    (folder / "added").write_text("x")  # changed, so it is replaced
    old = releases.tree_digest(folder)
    real_rename = os.rename

    def kill(*_args, **_kwargs):
        raise _Killed

    def rename(source, target):
        aside = ".aside-"
        if step == "note moved" and aside in str(target):
            raise _Killed
        real_rename(source, target)
        if step == "folder moved" and aside in str(target):
            raise _Killed
        if step == "folder put back" and aside in str(source):
            raise _Killed

    # A killed process runs no handler.
    if step != "folder put back":
        monkeypatch.setattr(tools, "_put_back", lambda *args: None)
    if step in ("note moved", "folder moved"):
        real_move = releases.move_python_note
        moves: list = []

        def move(source, target):
            if moves:
                return  # the way back is a handler's
            moves.append(1)
            real_move(source, target)

        monkeypatch.setattr(releases, "move_python_note", move)
    monkeypatch.setattr(os, "rename", rename)
    if step == "installed":
        monkeypatch.setattr(releases, "note_python", kill)
    if step == "noted":
        monkeypatch.setattr(releases, "forget_python", kill)  # of the one aside

    with pytest.raises(_Killed):
        _again(tmp_path, _Uv(fails=step == "folder put back"))
    monkeypatch.undo()
    tools.put_back_asides(folder.parent)

    state = releases.python_state(folder)
    if step == "noted":
        assert state == releases.UNCHANGED  # the new one, with its own note
        assert releases.tree_digest(folder) != old
    elif step == "folder moved":
        assert state == releases.CHANGED and releases.tree_digest(folder) == old
    else:
        assert state == releases.UNKNOWN
    for note in folder.parent.glob(".tree-*"):
        beside = folder.parent / note.name[len(".tree-") : -len(".json")]
        if beside.exists():
            assert json.loads(note.read_text())["sha256"] in (original, releases.tree_digest(beside))
