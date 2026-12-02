"""Remote file operations: commands run for real in a local POSIX shell."""

import asyncio
import os
import subprocess

import pytest

from servonaut.services import remote_file_ops as ops

HOSTILE = [
    "plain", "with space", "it's", 'dq"name', "$HOME", "$(touch pwned)", "`touch pwned`",
    "semi;touch pwned", "new\nline", "-rf", "-n", "ünï★", "back\\slash", "*", "a&&b",
]


def sh(command: str) -> subprocess.CompletedProcess:
    return subprocess.run(command, shell=True, capture_output=True, text=True)


def listing(root) -> list:
    return sorted(os.listdir(root))


@pytest.fixture
def root(tmp_path):
    base = tmp_path / "root"
    base.mkdir()
    (tmp_path / "outside").write_text("keep")
    return base


@pytest.mark.parametrize("name", HOSTILE)
def test_mkdir_creates_only_that_entry(root, name):
    path = f"{root}/{name}"
    assert sh(ops.mkdir_command(path)).returncode == 0
    assert listing(root) == [name]
    assert os.path.isdir(path)
    assert sh(ops.mkdir_command(path)).returncode != 0  # exists


@pytest.mark.parametrize("name", HOSTILE)
def test_rename_moves_only_that_entry(root, name):
    (root / "old").write_text("x")
    (root / "bystander").write_text("y")
    assert sh(ops.rename_command(f"{root}/old", f"{root}/{name}")).returncode == 0
    assert listing(root) == sorted(["bystander", name])
    assert not (root / "pwned").exists()


@pytest.mark.parametrize("name", HOSTILE)
def test_rename_source_with_hostile_name(root, name):
    os.mkdir(f"{root}/{name}")
    assert sh(ops.rename_command(f"{root}/{name}", f"{root}/renamed")).returncode == 0
    assert listing(root) == ["renamed"]


def test_rename_refuses_existing_target(root):
    (root / "a").write_text("a")
    (root / "b").write_text("b")
    result = sh(ops.rename_command(f"{root}/a", f"{root}/b"))
    assert result.returncode != 0
    assert "already exists" in result.stderr
    assert (root / "b").read_text() == "b" and (root / "a").exists()


@pytest.mark.parametrize("name", HOSTILE)
def test_delete_removes_only_that_entry(root, name):
    os.mkdir(f"{root}/{name}")
    (root / name / "inner").write_text("z")
    (root / "keep").write_text("k")
    (root / "keep2").mkdir()
    assert sh(ops.delete_command([f"{root}/{name}"])).returncode == 0
    assert listing(root) == ["keep", "keep2"]
    assert (root.parent / "outside").exists()


def test_delete_several(root):
    for n in ("a b", "-x", "c"):
        (root / n).write_text("")
    (root / "stay").write_text("")
    assert sh(ops.delete_command([f"{root}/a b", f"{root}/-x", f"{root}/c"])).returncode == 0
    assert listing(root) == ["stay"]


@pytest.mark.parametrize(
    "path", ["", "/", "//", ".", "..", "relative/x", "/a/..", "/a/.", "/a/../b", "~/x", "/a\0b"],
)
def test_delete_and_rename_refuse_unsafe(path):
    with pytest.raises(ValueError):
        ops.delete_command([path])
    with pytest.raises(ValueError):
        ops.rename_command(path, "/ok/new")
    with pytest.raises(ValueError):
        ops.rename_command("/ok/old", path)


def test_delete_needs_paths():
    with pytest.raises(ValueError):
        ops.delete_command([])


def test_delete_one_unsafe_among_safe_builds_nothing():
    with pytest.raises(ValueError):
        ops.delete_command(["/tmp/x", "/"])


def test_mkdir_refuses_unsafe():
    for bad in ("", "/", "rel", "/a/..", "/a\0"):
        with pytest.raises(ValueError):
            ops.mkdir_command(bad)


def test_name_validation():
    assert ops.join_name("/srv", "new dir") == "/srv/new dir"
    assert ops.join_name("/", "x") == "/x"
    for bad in ("", ".", "..", "a/b", "a\0b"):
        with pytest.raises(ValueError):
            ops.join_name("/srv", bad)


def test_resolve_folder(root):
    out = sh(ops.resolve_folder_command(f"{root}/../root"))
    assert out.stdout.strip() == os.path.realpath(root)
    (root / "-dash dir").mkdir()
    out = sh(f"cd {root} && " + ops.resolve_folder_command("./-dash dir"))
    assert out.stdout.strip().endswith("-dash dir")
    (root / "file").write_text("")
    assert sh(ops.resolve_folder_command(f"{root}/file")).returncode != 0


def test_resolve_home_uses_login_home():
    out = sh(ops.resolve_folder_command("~"))
    assert out.returncode == 0
    assert os.path.realpath(out.stdout.strip()) == os.path.realpath(os.environ["HOME"])


def run_stat(root, names):
    result = sh(ops.stat_command([f"{root}/{n}" for n in names]))
    assert result.returncode == 0, result.stderr
    return ops.parse_stat(result.stdout)


def test_stat_many_hostile_and_missing(root):
    (root / "new\nline").write_text("12345")
    (root / "-rf").mkdir()
    (root / "sp ace").write_text("")
    found = run_stat(root, ["new\nline", "-rf", "sp ace", "gone"])
    assert found[f"{root}/new\nline"].size == 5
    assert found[f"{root}/new\nline"].is_dir is False
    assert found[f"{root}/-rf"].is_dir is True
    assert found[f"{root}/sp ace"].size == 0
    assert f"{root}/gone" not in found
    assert found[f"{root}/sp ace"].mtime > 0


def test_stat_bsd_fallback(root, tmp_path, monkeypatch):
    shim = tmp_path / "bin"
    shim.mkdir()
    (shim / "stat").write_text(
        '#!/bin/sh\n[ "$1" = "-c" ] && { echo "stat: illegal option -- c" >&2; exit 1; }\n'
        '[ "$1" = "-f" ] && { echo "7 1700000000"; exit 0; }\nexit 1\n'
    )
    (shim / "stat").chmod(0o755)
    (root / "f").write_text("")
    monkeypatch.setenv("PATH", f"{shim}:{os.environ['PATH']}")
    found = run_stat(root, ["f"])
    assert found[f"{root}/f"] == ops.RemoteStat(7, 1700000000, False)


def test_parse_stat_cases():
    gnu = "/a b\x00123 1700000000\x00f\x00/d\x004096 1700000001\x00d\x00"
    assert ops.parse_stat(gnu) == {
        "/a b": ops.RemoteStat(123, 1700000000, False),
        "/d": ops.RemoteStat(4096, 1700000001, True),
    }
    assert ops.parse_stat("") == {}
    with pytest.raises(ops.RemoteOpError):
        ops.parse_stat("/a\x00123 1\x00")


def test_summary_and_size(root):
    sub = root / "folder with 'q'"
    (sub / "deep").mkdir(parents=True)
    (sub / "a\nb").write_text("x" * 5000)
    (sub / "deep" / "c").write_text("y")
    out = sh(ops.summary_command(str(sub)))
    count, total = ops.parse_summary(out.stdout)
    assert count == 2
    assert total >= 5000 and total % 1024 == 0
    size_dir = ops.parse_size(sh(ops.size_command(str(sub), True)).stdout, True)
    assert size_dir == total
    size_file = ops.parse_size(sh(ops.size_command(str(sub / "a\nb"), False)).stdout, False)
    assert size_file == 5000


def test_parse_summary_errors():
    assert ops.parse_summary("3\n12\n") == (3, 12288)
    for bad in ("", "x\ny", "1"):
        with pytest.raises(ops.RemoteOpError):
            ops.parse_summary(bad)
    with pytest.raises(ops.RemoteOpError):
        ops.parse_size("", False)


@pytest.mark.parametrize("path,expected", [
    ("/var/log/syslog", True), ("/var/log/nginx/error", True), ("/srv/app.log", True),
    ("/srv/app.log.1", True), ("/srv/a.out", True), ("/srv/a.err", True),
    ("/srv/app.txt", False), ("/srv/logfile", False), ("/srv/catalog", False),
    ("/var/logs/x", False),
])
def test_is_log_like(path, expected):
    assert ops.is_log_like(path) is expected


class FakeConn:
    def __init__(self, stdout="", error=None):
        self.stdout, self.error, self.commands = stdout, error, []

    async def run(self, command, *, timeout=None):
        self.commands.append(command)
        return self.stdout, self.error


def test_async_helpers():
    conn = FakeConn("/srv/x\n")
    assert asyncio.run(ops.resolve_folder(conn, "~/x")) == "/srv/x"
    asyncio.run(ops.make_folder(conn, "/srv/y"))
    asyncio.run(ops.rename(conn, "/srv/y", "/srv/z"))
    asyncio.run(ops.delete(conn, ["/srv/z"]))
    assert len(conn.commands) == 4
    assert asyncio.run(ops.stat_many(conn, [])) == {}


def test_async_failures():
    conn = FakeConn(error="warning\nmkdir: cannot create directory: File exists\n")
    with pytest.raises(ops.RemoteOpError, match="File exists"):
        asyncio.run(ops.make_folder(conn, "/srv/y"))
    assert asyncio.run(ops.summarise(conn, "/srv")) is None
    assert asyncio.run(ops.current_size(conn, "/srv/f", False)) is None
    ok = FakeConn("2\n4\n")
    assert asyncio.run(ops.summarise(ok, "/srv")) == (2, 4096)
    assert asyncio.run(ops.current_size(FakeConn("9\n"), "/srv/f", False)) == 9
    bad = FakeConn("relative\n")
    with pytest.raises(ops.RemoteOpError):
        asyncio.run(ops.resolve_folder(bad, "x"))


def test_ssh_level_failures_are_marked_as_connection_failures():
    class Failure(str):
        returncode = 255

    class Conn:
        def __init__(self, error):
            self.error = error

        async def run(self, command, timeout=None):
            return "", self.error

    with pytest.raises(ops.RemoteOpError) as lost:
        asyncio.run(ops.resolve_folder(Conn(Failure("Connection refused")), "/srv"))
    assert lost.value.connection_failed
    with pytest.raises(ops.RemoteOpError) as timed_out:
        asyncio.run(ops.resolve_folder(Conn("Connection timed out"), "/srv"))
    assert timed_out.value.connection_failed
    with pytest.raises(ops.RemoteOpError) as missing:
        asyncio.run(ops.resolve_folder(Conn("cd: no such directory"), "/srv"))
    assert not missing.value.connection_failed


def test_delete_passes_its_own_timeout_and_reports_a_timeout_as_still_deleting():
    class Recording(FakeConn):
        async def run(self, command, *, timeout=None):
            self.timeout = timeout
            return self.stdout, self.error

    conn = Recording()
    asyncio.run(ops.delete(conn, ["/srv/z"], 600.0))
    assert conn.timeout == 600.0
    slow = Recording(error="Connection timed out")
    with pytest.raises(ops.RemoteDeleteTimeout, match="still deleting"):
        asyncio.run(ops.delete(slow, ["/srv/z"], 1.0))
    # Other commands keep reporting a timeout as a lost connection.
    with pytest.raises(ops.RemoteOpError) as caught:
        asyncio.run(ops.make_folder(slow, "/srv/y"))
    assert caught.value.connection_failed
