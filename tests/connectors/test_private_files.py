"""Files and folders only the user can read."""

from __future__ import annotations

import os
import stat

import pytest

from servonaut.connectors import private_files
from servonaut.connectors.private_files import (
    UnsafePathError,
    check_folder,
    private_folder,
    read_plain_file,
    write_file,
)

_POSIX = pytest.mark.skipif(os.name == "nt", reason="POSIX")


def _linked(tmp_path):
    (tmp_path / "target").write_bytes(b"secret")
    try:
        (tmp_path / "link").symlink_to(tmp_path / "target")
    except OSError:
        pytest.skip("this system does not let the test make a link")
    return tmp_path / "link"


def test_a_link_is_not_read(tmp_path):
    assert read_plain_file(_linked(tmp_path), 100) is None


@_POSIX
def test_a_link_put_there_after_the_look_is_not_opened(tmp_path, monkeypatch):
    link = _linked(tmp_path)
    monkeypatch.setattr(private_files, "_is_link_like", lambda info: False)

    assert read_plain_file(link, 100) is None


@_POSIX
def test_only_a_regular_file_is_read(tmp_path):
    os.mkfifo(tmp_path / "pipe")

    assert read_plain_file(tmp_path / "pipe", 100) is None


def test_a_file_over_the_limit_is_not_read(tmp_path):
    (tmp_path / "file").write_bytes(b"x" * 11)

    assert read_plain_file(tmp_path / "file", 10) is None
    assert read_plain_file(tmp_path / "file", 11) == b"x" * 11


@_POSIX
def test_a_written_file_and_its_name_reach_the_disk(tmp_path, monkeypatch):
    done: list = []
    sync, replace = os.fsync, os.replace

    def _fsync(handle):
        done.append("folder" if stat.S_ISDIR(os.fstat(handle).st_mode) else "file")
        sync(handle)

    def _replace(source, target):
        done.append("rename")
        replace(source, target)

    monkeypatch.setattr(private_files.os, "fsync", _fsync)
    monkeypatch.setattr(private_files.os, "replace", _replace)

    write_file(tmp_path / "file", b"x")

    assert done == ["file", "rename", "folder"]


@pytest.mark.parametrize("refusals, written", [(2, True), (3, False)])
def test_a_file_that_is_open_for_a_moment_is_replaced_later(
    tmp_path, monkeypatch, refusals, written,
):
    real, asked = os.replace, []

    def _busy(source, target):
        asked.append(target)
        if len(asked) <= refusals:
            raise PermissionError("in use")
        real(source, target)

    monkeypatch.setattr(private_files.os, "replace", _busy)
    monkeypatch.setattr(private_files, "_REPLACE_ATTEMPTS", 3)
    monkeypatch.setattr(private_files, "_REPLACE_PAUSE_SECONDS", 0)

    if written:
        write_file(tmp_path / "file", b"x")
    else:
        with pytest.raises(PermissionError):
            write_file(tmp_path / "file", b"x")

    assert [p.name for p in tmp_path.iterdir()] == (["file"] if written else [])


@_POSIX
def test_a_folder_of_another_user_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(private_files.os, "geteuid", lambda: tmp_path.stat().st_uid + 1)

    with pytest.raises(UnsafePathError, match="another user"):
        check_folder(tmp_path)


@_POSIX
def test_a_folder_others_can_read_is_closed(tmp_path):
    folder = tmp_path / "folder"
    folder.mkdir(mode=0o755)
    folder.chmod(0o755)

    private_folder(folder)

    assert stat.S_IMODE(folder.stat().st_mode) == 0o700


def test_a_link_is_not_read_where_open_would_follow_it(tmp_path, monkeypatch):
    link = _linked(tmp_path)
    monkeypatch.delattr(private_files.os, "O_NOFOLLOW", raising=False)

    assert read_plain_file(link, 100) is None
