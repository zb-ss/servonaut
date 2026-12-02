"""RemoteListing: parsing, symlinks, literal names, portable listing, sudo retry, refusals."""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from servonaut.services.remote_listing import (
    RemoteCredentialError, RemoteListing, RemoteLoginRefusedError, _listing_error, parse_ls_mtime,
)
from servonaut.services.remote_session import RemoteSession

_LS = (
    "total 8\n"
    "drwxr-xr-x 3 root root 4096 Jan  1 00:00 .\n"
    "drwxr-xr-x 3 root root 4096 Jan  1 00:00 ..\n"
    "-rw-r--r-- 1 root root   12 Mar 14 09:30 note.txt\n"
    "drwxr-xr-x 2 root root 4096 Dec  5  2024 shared\n"
)


def _session() -> RemoteSession:
    ssh = MagicMock()
    ssh.get_key_path.return_value = "/keys/web1"
    connection = MagicMock()
    connection.resolve_profile.return_value = None
    connection.get_target_host.return_value = "192.0.2.10"
    connection.get_target_port.return_value = 22
    connection.get_extra_options.return_value = []
    return RemoteSession(
        instance={"id": "i-1", "name": "web-1"}, ssh_service=ssh,
        connection_service=connection, username="deploy", app_getter=lambda: SimpleNamespace(),
    )


class _Script:
    """Replaces ``session.run`` with canned (stdout, error) answers; records commands."""

    def __init__(self, session, *answers):
        self.answers = list(answers)
        self.calls = []
        session.run = self

    def __call__(self, command, **kwargs):
        self.calls.append((command, kwargs))
        return self.answers.pop(0)


def test_ls_parsing_gives_sorted_entries_with_modified():
    session = _session()
    _Script(session, (_LS, None))
    entries = RemoteListing(session).list("/srv/")
    assert [e["name"] for e in entries] == ["shared", "note.txt"]
    shared, note = entries
    assert {"name", "type", "size", "permissions", "path", "symlink", "modified"} <= set(note)
    assert set(note) - {"mtime", "size_bytes"} == {
        "name", "type", "size", "permissions", "path", "symlink", "modified",
    }
    assert note["size_bytes"] == 12 and isinstance(note["mtime"], float)
    assert shared["size_bytes"] == 4096 and isinstance(shared["mtime"], float)
    assert note["modified"] == "Mar 14 09:30" and shared["modified"] == "Dec 5 2024"
    assert note["path"] == "/srv/note.txt" and note["size"] == "12" and note["type"] == "file"


_NOW = datetime(2026, 12, 2, 12, 0, tzinfo=timezone.utc)


def _stamp(*args) -> float:
    return datetime(*args, tzinfo=timezone.utc).timestamp()


@pytest.mark.parametrize("text, expected", [
    ("Dec 2 10:14", _stamp(2026, 12, 2, 10, 14)),
    ("Dec  2 10:14", _stamp(2026, 12, 2, 10, 14)),
    ("Mar 15 2025", _stamp(2025, 3, 15)),
    ("2026-01-02 03:04", _stamp(2026, 1, 2, 3, 4)),
    # Later than tomorrow with no year: it is last year's file.
    ("Dec 20 10:14", _stamp(2025, 12, 20, 10, 14)),
    # Within a day ahead (a clock a little off) stays this year.
    ("Dec 3 08:00", _stamp(2026, 12, 3, 8, 0)),
    ("", None),
    ("garbage", None),
    ("Foo 2 10:14", None),
    ("Feb 30 2025", None),
    ("Dec 2", None),
])
def test_parse_ls_mtime(text, expected):
    assert parse_ls_mtime(text, _NOW) == expected


def test_parse_ls_mtime_without_now_uses_the_clock():
    assert parse_ls_mtime("Jan 1 2000") == _stamp(2000, 1, 1)


def test_portable_listing_entries_carry_no_sort_numbers():
    session = _session()
    listing = RemoteListing(session, literal_paths=True)
    entries = listing._parse_portable_listing("servonaut-paths-v1\0file\0a\0" "0\0", "/srv")
    assert "mtime" not in entries[0] and "size_bytes" not in entries[0]


def test_file_symlinks_are_retyped_with_one_extra_call():
    session = _session()
    output = _LS + "lrwxrwxrwx 1 root root 4 Jan 1 00:00 current -> /etc/hosts\n"
    script = _Script(session, (output, None), ("current\n", None))
    entries = {e["name"]: e for e in RemoteListing(session).list("/srv")}
    assert entries["current"]["type"] == "file" and entries["current"]["symlink"] is True
    assert len(script.calls) == 2


def test_failed_symlink_resolution_keeps_the_listing():
    session = _session()
    output = "total 1\nlrwxrwxrwx 1 root root 4 Jan 1 00:00 current -> /x\n"
    _Script(session, (output, None), ("", "boom"))
    entries = RemoteListing(session).list("/srv")
    assert entries[0]["type"] == "directory"


def test_literal_listing_decodes_names_and_asks_for_binary_reads():
    session = _session()
    output = "total 1\n-rw-r--r-- 1 root root 4 Jan 1 00:00 a\\ b\\n\n"
    script = _Script(session, (output, None))
    entries = RemoteListing(session, literal_paths=True).list("/srv")
    assert entries[0]["name"] == "a b\n"
    assert script.calls[0][1] == {"binary": True, "full_error": True}
    assert "LC_TIME=C ls -lab ." in script.calls[0][0]


def test_non_literal_listing_reads_text_and_the_last_error_line():
    session = _session()
    script = _Script(session, (_LS, None))
    RemoteListing(session).list("/srv")
    assert script.calls[0][1] == {"binary": False, "full_error": False}
    # English month names whatever the server's language: the Modified sort parses them.
    assert script.calls[0][0].startswith("env LC_TIME=C ls -la ")


def test_portable_nul_listing_when_ls_has_no_b_option():
    session = _session()
    records = "\0".join([
        "servonaut-paths-v1", "directory", "sub dir", "0", "file", "a\nb", "1", "file", ".", "0", "",
    ])
    script = _Script(
        session, ("", "ls: invalid option -- 'b'"), (records, None),
    )
    entries = RemoteListing(session, literal_paths=True).list("/srv")
    assert [(e["name"], e["type"], e["symlink"]) for e in entries] == [
        ("sub dir", "directory", False), ("a\nb", "file", True),
    ]
    assert all(e["modified"] == "" and e["size"] == "?" for e in entries)
    assert "servonaut-paths-v1" in script.calls[1][0]


def test_invalid_portable_output_is_rejected():
    session = _session()
    _Script(session, ("", "ls: invalid option -- 'b'"), ("garbage", None))
    with pytest.raises(RuntimeError, match="invalid folder listing"):
        RemoteListing(session, literal_paths=True).list("/srv")


def test_permission_denied_retries_once_with_sudo():
    session = _session()
    script = _Script(session, ("", "ls: Permission denied"), (_LS, None))
    entries = RemoteListing(session).list("/mnt/efs")
    assert len(entries) == 2
    # env before sudo: a sudo rule that allows ls need not allow env.
    assert script.calls[1][0].startswith("env LC_TIME=C sudo -n ls -la ")


def test_permission_denied_without_sudo_keeps_the_original_message():
    session = _session()
    _Script(session, ("", "ls: Permission denied"), ("", "sudo: a password is required"))
    with pytest.raises(RuntimeError, match="ls: Permission denied") as info:
        RemoteListing(session).list("/mnt/efs")
    assert not isinstance(info.value, RemoteLoginRefusedError)


def test_a_refused_login_is_not_retried_with_sudo():
    session = _session()
    refused = _listing_error("deploy@web-1: Permission denied (publickey).", 255)
    script = _Script(session, ("", refused))
    with pytest.raises(RemoteLoginRefusedError):
        RemoteListing(session).list("/srv")
    assert len(script.calls) == 1 and session.login_refused is True


def test_a_refused_login_names_why_the_bitwarden_key_was_not_used():
    session = _session()
    session.bw_key_reason = "BwSessionMissingError"
    refused = _listing_error("deploy@web-1: Permission denied (publickey).", 255)
    _Script(session, ("", refused))
    with pytest.raises(RemoteCredentialError, match="Bitwarden is locked"):
        RemoteListing(session).list("/srv")


def test_remote_permission_denied_with_exit_2_is_not_a_login_refusal():
    session = _session()
    error = _listing_error("ls: cannot open directory: Permission denied", 2)
    _Script(session, ("", error), ("", error))
    with pytest.raises(RuntimeError) as info:
        RemoteListing(session).list("/srv")
    assert not isinstance(info.value, RemoteLoginRefusedError)
    assert session.login_refused is False


def test_not_a_directory_for_a_file_in_literal_mode():
    session = _session()
    _Script(session, ("-rw-r--r-- 1 root root 4 Jan 1 00:00 /srv/file\n", None))
    with pytest.raises(RuntimeError, match="Not a directory"):
        RemoteListing(session, literal_paths=True).list("/srv/file")


def test_entries_with_path_separators_or_dots_are_dropped():
    listing = RemoteListing(_session())
    out = "total 1\n-rw-r--r-- 1 root root 1 Jan 1 00:00 ..\n-rw-r--r-- 1 root root 1 Jan 1 00:00 ok\n"
    assert [e["name"] for e in listing._parse_ls_output(out, "/srv")] == ["ok"]


def test_list_async_resolves_first_and_drops_a_refused_key():
    session = _session()
    order = []

    async def ensure():
        order.append("resolve")

    session.ensure_resolved = ensure
    session.drop_refused_key = lambda: order.append("drop")

    def refuse(command, **kwargs):
        session.login_refused = True
        return "", _listing_error("deploy@web-1: Permission denied (publickey).", 255)

    session.run = refuse
    with pytest.raises(RemoteLoginRefusedError):
        asyncio.run(RemoteListing(session).list_async("/srv"))
    assert order == ["resolve", "drop"]

    order.clear()
    session.run = lambda command, **kwargs: (_LS, None)
    assert len(asyncio.run(RemoteListing(session).list_async("/srv"))) == 2
    assert order == ["resolve"]


def test_listing_error_carries_the_exit_code():
    error = _listing_error("x", 255)
    assert str(error) == "x" and error.returncode == 255
