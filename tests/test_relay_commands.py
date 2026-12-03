"""Remote command builders for the relay and the on-server copy."""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import sys
import time

import pytest

from servonaut.services import relay_commands as rc
from servonaut.utils.remote_shell import shell_word

HOSTILE = [
    "two words", "it's", "$HOME", "`id`", "$(touch pwned)", "-rf",
    "semi;colon", "glob[1]*",
]
PARTIAL = rc.PARTIAL_PREFIX + "0123456789abcdef"


def _script(command: str) -> str:
    argv = shlex.split(command)
    assert argv[:2] == ["/bin/sh", "-c"]
    return argv[2]


def _tokens(command: str) -> list:
    return shlex.split(_script(command))


def _builders(name: str):
    return {
        "pack": rc.pack_command(f"/src/{name}"),
        "receive": rc.receive_command(f"/dst/{name}", PARTIAL),
        "commit": rc.commit_command("/dst", PARTIAL, name),
        "stage": rc.stage_copy_command(f"/src/{name}", "/dst", PARTIAL),
        "move": rc.move_in_place_command(f"/src/{name}", "/dst"),
        "discard": rc.discard_command(f"/dst/{name}", PARTIAL),
    }


@pytest.mark.parametrize("name", HOSTILE)
def test_names_are_single_quoted_words_after_double_dash(name):
    pdir = f"/dst/{name}/{PARTIAL}"
    expected = {
        "pack": [name],
        "receive": [pdir],
        "commit": [f"/dst/{PARTIAL}/{name}", f"/dst/{name}"],
        "stage": [f"/src/{name}", f"/dst/{PARTIAL}"],
        "move": [f"/src/{name}", f"/dst/{name}"],
        "discard": [pdir],
    }
    builders = _builders(name)
    builders["commit"] = rc.commit_command("/dst", PARTIAL, name)
    for kind, command in builders.items():
        tokens = _tokens(command)
        assert "--" in tokens, kind
        # operands are whole words that follow a "--" (a leading "-" is anchored)
        operands = {
            tokens[j].removesuffix("/.").removesuffix("/")
            for i, token in enumerate(tokens) if token == "--"
            for j in (i + 1, i + 2) if j < len(tokens)
        }
        for word in expected[kind]:
            assert word in operands or "./" + word in operands, (kind, word, operands)


def test_hostile_name_never_outside_quotes():
    command = rc.pack_command("/src/$(touch pwned)")
    script = _script(command)
    assert "'./$(touch pwned)'" in script
    assert "tar -C /src -cf - -- './$(touch pwned)'" in script


def test_leading_dash_name_is_anchored():
    assert "-- ./-rf" in _script(rc.pack_command("/src/-rf"))


@pytest.mark.parametrize("name", [".", "..", "", "a/b", "a\0b"])
def test_unsafe_names_are_refused(name):
    with pytest.raises(ValueError):
        rc.commit_command("/dst", PARTIAL, name)
    if name in (".", ".."):
        with pytest.raises(ValueError):
            rc.pack_command("/src/" + name)
    with pytest.raises(ValueError):
        rc.staged_path("/dst", PARTIAL, name)


def test_unsafe_paths_are_refused():
    with pytest.raises(ValueError):
        rc.pack_command("relative/dir")
    with pytest.raises(ValueError):
        rc.pack_command("/")
    with pytest.raises(ValueError):
        rc.pack_command("/a/../b")
    with pytest.raises(ValueError):
        rc.receive_command("dst", PARTIAL)
    with pytest.raises(ValueError):
        rc.move_in_place_command("/", "/dst")
    with pytest.raises(ValueError):
        rc.stage_copy_command("/", "/", PARTIAL)
    with pytest.raises(ValueError):
        rc.stage_copy_command("/", "/dst", PARTIAL)
    with pytest.raises(ValueError):
        rc.receive_command("/dst", "plain")
    with pytest.raises(ValueError):
        rc.discard_command("/dst", "../x")


def test_partial_name_shape_and_uniqueness():
    first, second = rc.partial_name(), rc.partial_name()
    assert first.startswith(rc.PARTIAL_PREFIX)
    assert len(first) == len(rc.PARTIAL_PREFIX) + 16
    assert first != second
    assert rc.partial_path("/dst/", first) == f"/dst/{first}"
    assert rc.staged_path("/dst", first, "a") == f"/dst/{first}/a"


@pytest.mark.parametrize("root", ["/", "//"])
def test_root_is_a_valid_destination_folder_only(root):
    pdir = f"/{PARTIAL}"
    assert rc.partial_path(root, PARTIAL) == pdir
    assert rc.staged_path(root, PARTIAL, "a") == f"{pdir}/a"
    assert f"mkdir -m 700 -- {pdir} || exit 1" in _script(rc.receive_command(root, PARTIAL))
    assert _tokens(rc.discard_command(root, PARTIAL))[-1] == pdir
    commit = _tokens(rc.commit_command(root, PARTIAL, "a"))
    assert f"{pdir}/a" in commit and "/a" in commit
    assert "mv" in commit and commit[commit.index("mv") + 3 :][:2] == [f"{pdir}/a", "/a"]
    move = _tokens(rc.move_in_place_command("/src/a", root))
    assert "/a" in move
    stage = _script(rc.stage_copy_command("/src/a", root, PARTIAL))
    assert f"cp -a -- /src/a {pdir}/;" in stage
    for command in (rc.receive_command(root, PARTIAL), rc.commit_command(root, PARTIAL, "a")):
        assert "rm -rf -- /;" not in _script(command) and "rm -rf -- / " not in _script(command)


def test_receive_command_shape():
    script = _script(rc.receive_command("/dst", PARTIAL))
    assert f"mkdir -m 700 -- /dst/{PARTIAL} || exit 1" in script
    assert "tar -C" in script and "-xpof -" in script
    assert "trap" in script


# --- real execution -----------------------------------------------------------

needs_sh = pytest.mark.skipif(
    sys.platform == "win32" or shutil.which("tar") is None or not os.path.exists("/bin/sh"),
    reason="needs /bin/sh and tar",
)


def _sh(command: str, stdin: bytes = b"", env=None):
    return subprocess.run(
        command, shell=True, input=stdin, capture_output=True, env=env, timeout=30,
    )


def _transfer(src_path, dest_dir, name):
    packed = _sh(rc.pack_command(str(src_path)))
    assert packed.returncode == 0, packed.stderr
    received = _sh(rc.receive_command(str(dest_dir), PARTIAL), packed.stdout)
    assert received.returncode == 0, received.stderr
    return _sh(rc.commit_command(str(dest_dir), PARTIAL, name))


@needs_sh
def test_file_arrives_with_bytes_mode_and_mtime(tmp_path):
    src, dst = tmp_path / "src", tmp_path / "dst"
    src.mkdir(), dst.mkdir()
    f = src / "a.bin"
    f.write_bytes(os.urandom(2048))
    f.chmod(0o640)
    os.utime(f, (1_600_000_000, 1_600_000_000))
    done = _transfer(f, dst, "a.bin")
    assert done.returncode == 0, done.stderr
    out = dst / "a.bin"
    assert out.read_bytes() == f.read_bytes()
    assert out.stat().st_mode & 0o777 == 0o640
    assert int(out.stat().st_mtime) == 1_600_000_000
    assert [p.name for p in dst.iterdir()] == ["a.bin"]


@needs_sh
def test_folder_tree_arrives_whole(tmp_path):
    src, dst = tmp_path / "src", tmp_path / "dst"
    (src / "tree" / "sub").mkdir(parents=True)
    dst.mkdir()
    (src / "tree" / "one.txt").write_text("1")
    (src / "tree" / "sub" / "two.txt").write_text("2")
    assert _transfer(src / "tree", dst, "tree").returncode == 0
    assert (dst / "tree" / "one.txt").read_text() == "1"
    assert (dst / "tree" / "sub" / "two.txt").read_text() == "2"
    assert [p.name for p in dst.iterdir()] == ["tree"]


@needs_sh
@pytest.mark.parametrize("name", HOSTILE)
def test_hostile_name_arrives_literally(tmp_path, name):
    src, dst = tmp_path / "src", tmp_path / "dst"
    src.mkdir(), dst.mkdir()
    (src / name).write_text("data")
    done = _transfer(src / name, dst, name)
    assert done.returncode == 0, done.stderr
    assert (dst / name).read_text() == "data"
    assert not list(tmp_path.rglob("pwned*"))


@needs_sh
def test_truncated_stream_fails_and_leaves_no_partial(tmp_path):
    src, dst = tmp_path / "src", tmp_path / "dst"
    src.mkdir(), dst.mkdir()
    (src / "big").write_bytes(os.urandom(100_000))
    packed = _sh(rc.pack_command(str(src / "big"))).stdout
    result = _sh(rc.receive_command(str(dst), PARTIAL), packed[:5000])
    assert result.returncode != 0
    assert list(dst.iterdir()) == []


@needs_sh
def test_discard_removes_partial(tmp_path):
    dst = tmp_path / "dst"
    dst.mkdir()
    (dst / PARTIAL).mkdir()
    (dst / PARTIAL / "x").write_text("x")
    assert _sh(rc.discard_command(str(dst), PARTIAL)).returncode == 0
    assert list(dst.iterdir()) == []


@needs_sh
def test_commit_replaces_existing_file(tmp_path):
    src, dst = tmp_path / "src", tmp_path / "dst"
    src.mkdir(), dst.mkdir()
    (src / "f").write_text("new")
    (dst / "f").write_text("old")
    assert _transfer(src / "f", dst, "f").returncode == 0
    assert (dst / "f").read_text() == "new"


@needs_sh
def test_commit_merges_folder_into_existing_folder(tmp_path):
    src, dst = tmp_path / "src", tmp_path / "dst"
    (src / "d").mkdir(parents=True)
    (dst / "d").mkdir(parents=True)
    (src / "d" / "new").write_text("n")
    (dst / "d" / "keep").write_text("k")
    assert _transfer(src / "d", dst, "d").returncode == 0
    assert (dst / "d" / "new").read_text() == "n"
    assert (dst / "d" / "keep").read_text() == "k"
    assert sorted(p.name for p in dst.iterdir()) == ["d"]


@needs_sh
def test_file_onto_folder_fails_and_keeps_destination(tmp_path):
    src, dst = tmp_path / "src", tmp_path / "dst"
    src.mkdir()
    (dst / "x").mkdir(parents=True)
    (dst / "x" / "inner").write_text("i")
    (src / "x").write_text("file")
    done = _transfer(src / "x", dst, "x")
    assert done.returncode == 1
    assert b"A folder with this name already exists" in done.stderr
    assert (dst / "x" / "inner").read_text() == "i"


@needs_sh
def test_folder_onto_file_fails_and_keeps_destination(tmp_path):
    src, dst = tmp_path / "src", tmp_path / "dst"
    (src / "x").mkdir(parents=True)
    dst.mkdir()
    (dst / "x").write_text("file")
    done = _transfer(src / "x", dst, "x")
    assert done.returncode == 1
    assert b"A file with this name already exists" in done.stderr
    assert (dst / "x").read_text() == "file"


@needs_sh
def test_second_mkdir_of_same_partial_fails(tmp_path):
    dst = tmp_path / "dst"
    dst.mkdir()
    (dst / PARTIAL).mkdir()
    (dst / PARTIAL / "keep").write_text("k")
    result = _sh(rc.receive_command(str(dst), PARTIAL), b"")
    assert result.returncode != 0
    assert (dst / PARTIAL / "keep").read_text() == "k"


@needs_sh
def test_stage_copy_then_commit(tmp_path):
    src, dst = tmp_path / "src", tmp_path / "dst"
    (src / "d").mkdir(parents=True)
    dst.mkdir()
    (src / "d" / "f").write_text("v")
    staged = _sh(rc.stage_copy_command(str(src / "d"), str(dst), PARTIAL))
    assert staged.returncode == 0, staged.stderr
    assert (dst / PARTIAL / "d" / "f").exists()
    assert _sh(rc.commit_command(str(dst), PARTIAL, "d")).returncode == 0
    assert (dst / "d" / "f").read_text() == "v"
    assert (src / "d" / "f").exists()
    assert [p.name for p in dst.iterdir()] == ["d"]


@needs_sh
def test_move_in_place_moves_and_removes_source(tmp_path):
    src, dst = tmp_path / "src", tmp_path / "dst"
    src.mkdir(), dst.mkdir()
    (src / "f").write_text("v")
    assert _sh(rc.move_in_place_command(str(src / "f"), str(dst))).returncode == 0
    assert (dst / "f").read_text() == "v"
    assert not (src / "f").exists()


@needs_sh
def test_move_in_place_merges_folder_and_removes_source(tmp_path):
    src, dst = tmp_path / "src", tmp_path / "dst"
    (src / "d").mkdir(parents=True)
    (dst / "d").mkdir(parents=True)
    (src / "d" / "a").write_text("a")
    (dst / "d" / "b").write_text("b")
    assert _sh(rc.move_in_place_command(str(src / "d"), str(dst))).returncode == 0
    assert sorted(p.name for p in (dst / "d").iterdir()) == ["a", "b"]
    assert not (src / "d").exists()


@needs_sh
def test_move_in_place_conflict_keeps_source(tmp_path):
    src, dst = tmp_path / "src", tmp_path / "dst"
    src.mkdir()
    (dst / "x").mkdir(parents=True)
    (src / "x").write_text("f")
    done = _sh(rc.move_in_place_command(str(src / "x"), str(dst)))
    assert done.returncode == 1
    assert (src / "x").read_text() == "f"


@needs_sh
def test_missing_find_is_reported_with_its_own_text(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "tar").symlink_to(shutil.which("tar"))
    dst = tmp_path / "dst"
    dst.mkdir()
    result = _sh(rc.receive_command(str(dst), PARTIAL), env={"PATH": str(bin_dir)})
    assert result.returncode == rc.FIND_MISSING_EXIT != rc.TAR_MISSING_EXIT
    assert rc.FIND_MISSING_TEXT.encode() in result.stderr
    assert list(dst.iterdir()) == []
    assert rc.missing_tool_text(rc.FIND_MISSING_EXIT) == "find is not installed"
    assert rc.missing_tool_text(rc.TAR_MISSING_EXIT) == "tar is not installed"
    assert rc.missing_tool_text(1) == ""


@needs_sh
def test_commit_refuses_a_destination_link_and_keeps_everything(tmp_path):
    src, dst = tmp_path / "src", tmp_path / "dst"
    src.mkdir()
    (dst / "real").mkdir(parents=True)
    (dst / "x").symlink_to("real")
    (src / "x").write_text("new")
    done = _transfer(src / "x", dst, "x")
    assert done.returncode == 1
    assert b"A link with this name already exists; remove it first" in done.stderr
    assert (dst / "x").is_symlink() and list((dst / "real").iterdir()) == []
    # the staged copy is still there for the caller to discard
    assert (dst / PARTIAL / "x").read_text() == "new"
    assert _sh(rc.discard_command(str(dst), PARTIAL)).returncode == 0


@needs_sh
@pytest.mark.parametrize("kind", ["file", "folder"])
def test_move_in_place_refuses_a_destination_link_and_keeps_source(tmp_path, kind):
    src, dst = tmp_path / "src", tmp_path / "dst"
    src.mkdir()
    (dst / "real").mkdir(parents=True)
    (dst / "x").symlink_to("real")
    if kind == "folder":
        (src / "x").mkdir()
        (src / "x" / "f").write_text("f")
    else:
        (src / "x").write_text("f")
    done = _sh(rc.move_in_place_command(str(src / "x"), str(dst)))
    assert done.returncode == 1
    assert b"A link with this name already exists" in done.stderr
    assert (src / "x").exists() and list((dst / "real").iterdir()) == []


@needs_sh
def test_missing_tar_is_reported(tmp_path):
    env = {"PATH": ""}
    for command in (
        rc.pack_command(str(tmp_path / "f")),
        rc.receive_command(str(tmp_path), PARTIAL),
    ):
        result = _sh(command, env=env)
        assert result.returncode == rc.TAR_MISSING_EXIT
        assert rc.TAR_MISSING_TEXT.encode() in result.stderr
    assert list(tmp_path.iterdir()) == []


@needs_sh
@pytest.mark.parametrize("kind", ["file", "folder"])
def test_top_level_link_is_refused_by_pack_and_stage(tmp_path, kind):
    src, dst = tmp_path / "src", tmp_path / "dst"
    src.mkdir()
    dst.mkdir()
    target = src / "real"
    target.mkdir() if kind == "folder" else target.write_text("x")
    (src / "link").symlink_to("real")
    pack = _sh(rc.pack_command(str(src / "link")))
    assert pack.returncode == 1 and b"is a link" in pack.stderr and pack.stdout == b""
    stage = _sh(rc.stage_copy_command(str(src / "link"), str(dst), PARTIAL))
    assert stage.returncode == 1 and list(dst.iterdir()) == []


@needs_sh
def test_receive_drops_setuid_and_setgid_bits(tmp_path):
    src, dst = tmp_path / "src", tmp_path / "dst"
    (src / "d").mkdir(parents=True)
    dst.mkdir()
    program = src / "d" / "prog"
    program.write_text("x")
    program.chmod(0o6755)
    packed = _sh(rc.pack_command(str(src / "d")))
    assert packed.returncode == 0
    received = _sh(rc.receive_command(str(dst), PARTIAL), stdin=packed.stdout)
    assert received.returncode == 0
    mode = (dst / PARTIAL / "d" / "prog").stat().st_mode
    assert mode & 0o6000 == 0 and mode & 0o755 == 0o755


@needs_sh
def test_partial_folder_is_private_while_the_stream_is_still_extracting(tmp_path):
    """tar restores setuid bits as it extracts, so nobody else may enter the folder yet."""
    dst = tmp_path / "dst"
    dst.mkdir()
    # Hold the stream open: the script has made the folder and waits for stdin.
    proc = subprocess.Popen(
        "umask 022; " + rc.receive_command(str(dst), PARTIAL), shell=True,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    try:
        partial = dst / PARTIAL
        for _ in range(200):
            if partial.exists():
                break
            time.sleep(0.05)
        assert partial.stat().st_mode & 0o777 == 0o700
    finally:
        proc.kill()
        proc.communicate()


def test_stage_copy_creates_a_private_partial_folder():
    assert "mkdir -m 700 -- " in _script(rc.stage_copy_command("/src/a", "/dst", PARTIAL))


@needs_sh
def test_committed_entry_keeps_its_own_mode(tmp_path):
    src, dst = tmp_path / "src", tmp_path / "dst"
    src.mkdir()
    dst.mkdir()
    (src / "f").write_text("x")
    (src / "f").chmod(0o644)
    assert _transfer(src / "f", dst, "f").returncode == 0
    assert (dst / "f").stat().st_mode & 0o777 == 0o644


@needs_sh
def test_a_failing_find_rejects_the_copy(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake = bin_dir / "find"
    fake.write_text("#!/bin/sh\nexit 1\n")
    fake.chmod(0o755)
    src, dst = tmp_path / "src", tmp_path / "dst"
    src.mkdir()
    dst.mkdir()
    (src / "f").write_text("x")
    packed = _sh(rc.pack_command(str(src / "f")))
    env = {"PATH": f"{bin_dir}:{os.environ['PATH']}"}
    result = _sh(rc.receive_command(str(dst), PARTIAL), packed.stdout, env=env)
    assert result.returncode != 0
    assert b"could not check the copy for device files" in result.stderr
    assert list(dst.iterdir()) == []


@needs_sh
def test_an_at_sign_name_is_packed_as_a_file_not_an_archive(tmp_path):
    src, dst = tmp_path / "src", tmp_path / "dst"
    src.mkdir()
    dst.mkdir()
    (src / "backup").write_text("plain")
    (src / "@backup").write_text("at")
    assert "-- ./@backup" in _script(rc.pack_command(str(src / "@backup")))
    assert _transfer(src / "@backup", dst, "@backup").returncode == 0
    assert (dst / "@backup").read_text() == "at"
    assert not (dst / "backup").exists()


def test_same_folder_probe_asks_for_the_partial_beside_the_source():
    script = _script(rc.same_folder_probe_command("/data/a b.bin", PARTIAL))
    assert f"[ -e /data/{PARTIAL} ] || [ -L /data/{PARTIAL} ]" in script
    with pytest.raises(ValueError):
        rc.same_folder_probe_command("/data/a", "other")


@needs_sh
def test_same_folder_probe_runs(tmp_path):
    (tmp_path / "a").write_text("x")
    command = rc.same_folder_probe_command(str(tmp_path / "a"), PARTIAL)
    assert _sh(command).stdout.strip() == b"absent"
    (tmp_path / PARTIAL).mkdir()
    assert _sh(command).stdout.strip() == b"exists"


# --- pre-flight, nested probe, entry count, merge guard -------------------------

NOT_ROOT = pytest.mark.skipif(
    hasattr(os, "geteuid") and os.geteuid() == 0, reason="root reads every folder",
)


def test_preflight_builders_shape():
    mark = _script(rc.preflight_mark_command("/dst", PARTIAL))
    assert mark == f"mkdir -m 700 -- /dst/{PARTIAL}"
    assert _script(rc.preflight_unmark_command("/dst", PARTIAL)) == f"rmdir -- /dst/{PARTIAL}"
    hostile = _tokens(rc.preflight_mark_command("/dst/it's $(id)", PARTIAL))
    assert hostile[-2:] == ["--", f"/dst/it's $(id)/{PARTIAL}"]
    with pytest.raises(ValueError):
        rc.preflight_mark_command("/dst", "plain")


def test_probe_for_a_folder_also_searches_inside_the_source():
    script = _script(rc.same_folder_probe_command("/data/a b", PARTIAL, True))
    assert f"find '/data/a b' -name {PARTIAL} -prune -print -quit" in script
    assert "-xdev" not in script
    assert "if ! hit=$(find" in script
    plain = _script(rc.same_folder_probe_command("/data/a", PARTIAL))
    assert "find" not in plain


def test_count_command_shape():
    script = _script(rc.count_command("/data/a b"))
    assert "find '/data/a b'" in script and "wc -l" in script and "exit 1" in script


def _flight(source, target_dir, is_dir=True):
    """Pre-flight as the job runs it; the probe's result. The marker is gone afterwards."""
    mark = _sh(rc.preflight_mark_command(str(target_dir), PARTIAL))
    assert mark.returncode == 0, mark.stderr
    probe = _sh(rc.same_folder_probe_command(str(source), PARTIAL, is_dir))
    assert _sh(rc.preflight_unmark_command(str(target_dir), PARTIAL)).returncode == 0
    assert not (target_dir / PARTIAL).exists()
    return probe


@needs_sh
@pytest.mark.parametrize("case, answer", [
    ("inside", b"inside"), ("beside", b"exists"), ("unrelated", b"absent"),
])
def test_preflight_sees_shared_storage_through_a_real_filesystem(tmp_path, case, answer):
    """Two 'servers' on one disk: the target's marker is seen from the source or not."""
    outbox = tmp_path / "outbox"
    (outbox / "tree" / "sub").mkdir(parents=True)
    (tmp_path / "elsewhere").mkdir()
    target = {
        "inside": outbox / "tree" / "sub", "beside": outbox, "unrelated": tmp_path / "elsewhere",
    }[case]
    probe = _flight(outbox / "tree", target)
    assert probe.returncode == 0 and probe.stdout.strip() == answer


@needs_sh
def test_preflight_marker_collision_fails(tmp_path):
    (tmp_path / PARTIAL).mkdir()
    assert _sh(rc.preflight_mark_command(str(tmp_path), PARTIAL)).returncode != 0


@needs_sh
@NOT_ROOT
def test_probe_fails_closed_on_an_unreadable_subfolder(tmp_path):
    tree = tmp_path / "tree"
    (tree / "locked").mkdir(parents=True)
    (tmp_path / "elsewhere").mkdir()
    (tree / "locked").chmod(0o000)
    try:
        probe = _flight(tree, tmp_path / "elsewhere")
    finally:
        (tree / "locked").chmod(0o755)
    assert probe.returncode != 0
    assert probe.stdout.strip() != b"absent"
    assert rc.PROBE_UNCLEAR_TEXT.encode() in probe.stderr


@needs_sh
def test_count_matches_for_a_complete_copy(tmp_path):
    src, dst = tmp_path / "src", tmp_path / "dst"
    (src / "tree" / "sub").mkdir(parents=True)
    dst.mkdir()
    (src / "tree" / "sub" / "f").write_text("x")
    packed = _sh(rc.pack_command(str(src / "tree")))
    assert _sh(rc.receive_command(str(dst), PARTIAL), packed.stdout).returncode == 0
    held = _sh(rc.count_command(str(src / "tree")))
    arrived = _sh(rc.count_command(str(dst / PARTIAL / "tree")))
    assert (held.returncode, arrived.returncode) == (0, 0)
    assert int(held.stdout) == int(arrived.stdout) == 3


@needs_sh
def test_count_differs_when_a_socket_was_skipped(tmp_path, monkeypatch):
    import socket

    src, dst = tmp_path / "src", tmp_path / "dst"
    (src / "tree").mkdir(parents=True)
    dst.mkdir()
    (src / "tree" / "f").write_text("x")
    monkeypatch.chdir(src / "tree")  # a short relative path: socket paths are length-limited
    sock = socket.socket(socket.AF_UNIX)
    try:
        sock.bind("s")
        packed = _sh(rc.pack_command(str(src / "tree")))
        if packed.returncode != 0:
            pytest.skip("this tar fails on a socket instead of skipping it")
        received = _sh(rc.receive_command(str(dst), PARTIAL), packed.stdout)
        assert received.returncode == 0, received.stderr
    finally:
        sock.close()
    held = int(_sh(rc.count_command(str(src / "tree"))).stdout)
    arrived = int(_sh(rc.count_command(str(dst / PARTIAL / "tree"))).stdout)
    assert (held, arrived) == (3, 2)


@needs_sh
@NOT_ROOT
def test_count_fails_closed_on_an_unreadable_subfolder(tmp_path):
    (tmp_path / "tree" / "locked").mkdir(parents=True)
    (tmp_path / "tree" / "locked").chmod(0o000)
    try:
        result = _sh(rc.count_command(str(tmp_path / "tree")))
    finally:
        (tmp_path / "tree" / "locked").chmod(0o755)
    assert result.returncode != 0
    assert rc.COUNT_FAILED_TEXT.encode() in result.stderr


def _merge_setup(tmp_path):
    src, dst, outside = tmp_path / "src", tmp_path / "dst", tmp_path / "outside"
    (src / "d").mkdir(parents=True)
    (dst / "d").mkdir(parents=True)
    outside.mkdir()
    return src, dst, outside


def _merge(via, src, dst):
    if via == "commit":
        return _transfer(src / "d", dst, "d")
    return _sh(rc.move_in_place_command(str(src / "d"), str(dst)))


@needs_sh
@pytest.mark.parametrize("via", ["commit", "move"])
def test_merge_refuses_to_write_through_a_file_link(tmp_path, via):
    src, dst, outside = _merge_setup(tmp_path)
    (outside / "secret").write_text("original")
    (dst / "d" / "f").symlink_to(outside / "secret")
    (src / "d" / "f").write_text("new")
    done = _merge(via, src, dst)
    assert done.returncode == 1
    assert rc.LINK_IN_TARGET_TEXT.encode() in done.stderr
    assert (outside / "secret").read_text() == "original"
    kept = src / "d" / "f" if via == "move" else dst / PARTIAL / "d" / "f"
    assert kept.read_text() == "new"


@needs_sh
@pytest.mark.parametrize("via", ["commit", "move"])
def test_merge_refuses_a_folder_link_before_any_change(tmp_path, via):
    src, dst, outside = _merge_setup(tmp_path)
    (dst / "d" / "sub").symlink_to(outside)
    (src / "d" / "aaa").write_text("a")  # would be copied before the link is reached
    (src / "d" / "sub").mkdir()
    (src / "d" / "sub" / "x").write_text("x")
    done = _merge(via, src, dst)
    assert done.returncode == 1
    assert rc.LINK_IN_TARGET_TEXT.encode() in done.stderr
    assert list(outside.iterdir()) == []
    assert sorted(p.name for p in (dst / "d").iterdir()) == ["sub"]  # nothing merged
    if via == "move":
        assert (src / "d" / "sub" / "x").exists()


@needs_sh
@pytest.mark.parametrize("via", ["commit", "move"])
def test_merge_still_works_when_links_do_not_collide(tmp_path, via):
    src, dst, outside = _merge_setup(tmp_path)
    (dst / "d" / "other").symlink_to(outside)
    (src / "d" / "new").write_text("n")
    (src / "d" / "inner").mkdir()
    (src / "d" / "inner" / "g").write_text("g")
    done = _merge(via, src, dst)
    assert done.returncode == 0, done.stderr
    assert (dst / "d" / "new").read_text() == "n"
    assert (dst / "d" / "inner" / "g").read_text() == "g"
    assert (dst / "d" / "other").is_symlink() and list(outside.iterdir()) == []
