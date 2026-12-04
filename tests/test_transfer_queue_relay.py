"""Relay and on-server items in the transfer queue, with fake runners and connections."""
import asyncio
import re
from types import SimpleNamespace

import pytest

from servonaut.services import relay_commands, remote_file_ops, transfer_commands, transfer_relay
from servonaut.services.transfer_commands import TransferOptions
from servonaut.services.transfer_queue import TransferItem, TransferManager, TransferRequest
from servonaut.services.transfer_relay import RelayResult
from tests.test_transfer_queue import (  # noqa: F401 - env is a fixture used below
    FakeConn, FakePool, FakeRunner, download, env, manager, until, upload,
)

SRC = {"id": "i-src", "name": "db-1"}
DST = {"id": "i-dst", "name": "web-1"}
OPTIONS = {
    "i-src": {"host": "10.1.1.1", "username": "srcuser", "key_path": "/k/src.pem", "extra_options": ["Tag=src"]},
    "i-dst": {"host": "10.2.2.2", "username": "dstuser", "key_path": "/k/dst.pem", "extra_options": ["Tag=dst"]},
}


class RelayConn(FakeConn):
    def __init__(self, shared=()):
        super().__init__()
        self.commands = []
        self.timeouts = []
        self.errors = {}
        self.probe_answer = relay_commands.PROBE_ABSENT
        self.probe_answers = []  # consumed first, one per probe
        self.count_answer = "1"
        self.hold = {}  # ("probe" | "count", call number) -> Event the call waits for
        self.reached = []
        self.calls = {"probe": 0, "count": 0}
        self.shared = list(shared)

    async def _held(self, kind):
        self.calls[kind] += 1
        gate = self.hold.get((kind, self.calls[kind]))
        if gate is not None:
            self.reached.append((kind, self.calls[kind]))
            await gate.wait()

    async def run(self, command, *, timeout=None):
        self.commands.append(command)
        self.timeouts.append(timeout)
        for marker, error in self.errors.items():
            if marker in command:
                return "", error
        if "wc -l" in command:
            await self._held("count")
            return self.count_answer + "\n", None
        if "exists" in command and "absent" in command:
            await self._held("probe")
            answer = self.probe_answers.pop(0) if self.probe_answers else self.probe_answer
            return answer + "\n", None
        return "", None

    def shared_command_options(self):
        return list(self.shared)


class RelayPool(FakePool):
    def __init__(self):
        super().__init__()
        self.shared = {}

    async def acquire(self, instance):
        self.acquired.append(instance["id"])
        return self.conns.setdefault(instance["id"], RelayConn(self.shared.get(instance["id"], ())))


class FakeRelayRunner:
    def __init__(self, result=None, hold=False):
        self.result = result or ok_result()
        self.argvs = []
        self.bytes_relayed = 0
        self.terminated = False
        self.gate = asyncio.Event()
        if not hold:
            self.gate.set()

    async def run(self, source_argv, destination_argv):
        self.argvs.append((source_argv, destination_argv))
        await self.gate.wait()
        return self.result

    def terminate(self):
        self.terminated = True
        self.gate.set()


def ok_result():
    return RelayResult(0, 0, "", "", None)


def failed(leg, code=1, stderr="boom"):
    src = (code, stderr) if leg == "source" else (0, "")
    dst = (code, stderr) if leg == "destination" else (0, "")
    return RelayResult(src[0], dst[0], src[1], dst[1], leg)


class SshBuilder:
    def build_ssh_command(self, host, username, key_path=None, remote_command=None,
                          proxy_args=None, port=None, extra_options=None, **kw):
        options = [part for opt in extra_options or [] for part in ("-o", opt)]
        return ["ssh", "-i", key_path, f"{username}@{host}", *options, remote_command]


@pytest.fixture
def renv(env, monkeypatch):
    env.pool = env.app.server_connections = RelayPool()
    env.app.ssh_service = SshBuilder()

    async def resolved(app, conn):
        return TransferOptions(options=dict(OPTIONS.get(conn["id"], {})))

    monkeypatch.setattr(transfer_commands, "resolved_transfer_options", resolved)
    env.src = env.pool.conns.setdefault("i-src", RelayConn())
    env.dst = env.pool.conns.setdefault("i-dst", RelayConn())
    return env


def relay_manager(env, runners, scp_runners=()):
    queue, scp = iter(runners), iter(scp_runners)
    return TransferManager(
        env.app, clock=env.clock, runner_factory=lambda: next(scp),
        relay_runner_factory=lambda: next(queue),
    )


def relay_request(name="a.bin", move=False, is_dir=False, size=100):
    return TransferRequest(
        "relay", DST, "web-1", f"/data/{name}", "/srv/in", name, is_dir=is_dir, size=size,
        delete_source_after=move, source_instance=SRC, source_server_name="db-1",
    )


def in_place_request(name="a.bin", move=False):
    return TransferRequest(
        "in_place", DST, "web-1", f"/data/{name}", "/srv/in", name, size=10,
        delete_source_after=move,
    )


def partial_of(command):
    return re.search(r"\.servonaut-partial-[0-9a-f]{16}", command).group(0)


async def finish(mgr):
    await until(lambda: not mgr.has_active())
    await until(lambda: not mgr._workers)


@pytest.mark.asyncio
async def test_relay_builds_each_leg_from_its_own_server(renv):
    runner = FakeRelayRunner()
    mgr = relay_manager(renv, [runner])
    (item,) = mgr.enqueue([relay_request()])
    await finish(mgr)
    source_argv, destination_argv = runner.argvs[0]
    for argv in (source_argv, destination_argv):
        assert ["-o", "ForwardAgent=no"] == argv[argv.index("ForwardAgent=no") - 1:argv.index("ForwardAgent=no") + 1]
        assert argv[argv.index("RequestTTY=no") - 1] == "-o"
    joined_src, joined_dst = " ".join(source_argv), " ".join(destination_argv)
    assert "srcuser@10.1.1.1" in joined_src and "/k/src.pem" in joined_src
    assert "dstuser@10.2.2.2" in joined_dst and "/k/dst.pem" in joined_dst
    for leaked in ("10.2.2.2", "dstuser", "dst.pem", "Tag=dst"):
        assert leaked not in joined_src
    for leaked in ("10.1.1.1", "srcuser", "src.pem", "Tag=src"):
        assert leaked not in joined_dst
    assert source_argv[-1] == relay_commands.pack_command("/data/a.bin")
    assert "ssh" not in destination_argv[-1].split() and "scp" not in destination_argv[-1].split()
    assert item.state == "done"


@pytest.mark.asyncio
async def test_commit_runs_on_the_destination_after_the_stream(renv):
    runner = FakeRelayRunner(hold=True)
    mgr = relay_manager(renv, [runner])
    (item,) = mgr.enqueue([relay_request()])
    await until(lambda: runner.argvs)
    # only the pre-flight marker so far; the commit waits for the stream
    assert [("mkdir" in c, "rmdir" in c) for c in renv.dst.commands] == [(True, False), (False, True)]
    runner.gate.set()
    await finish(mgr)
    partial = partial_of(runner.argvs[0][1][-1])
    assert renv.dst.commands == [
        relay_commands.preflight_mark_command("/srv/in", partial),
        relay_commands.preflight_unmark_command("/srv/in", partial),
        relay_commands.commit_command("/srv/in", partial, "a.bin"),
    ]
    probe = relay_commands.same_folder_probe_command("/data/a.bin", partial)
    assert renv.src.commands == [probe, probe]  # before the stream and after it
    assert item.state == "done" and item.bytes_done == 100


@pytest.mark.asyncio
async def test_shared_options_stay_with_their_own_server(renv):
    renv.src.shared, renv.dst.shared = ["ControlPath=/s/src"], ["ControlPath=/s/dst"]
    runner = FakeRelayRunner()
    mgr = relay_manager(renv, [runner])
    mgr.enqueue([relay_request()])
    await finish(mgr)
    source_argv, destination_argv = runner.argvs[0]
    assert "ControlPath=/s/src" in source_argv and "ControlPath=/s/dst" not in source_argv
    assert "ControlPath=/s/dst" in destination_argv and "ControlPath=/s/src" not in destination_argv


@pytest.mark.asyncio
async def test_progress_follows_the_relayed_bytes_and_is_capped(renv):
    runner = FakeRelayRunner(hold=True)
    mgr = relay_manager(renv, [runner])
    (item,) = mgr.enqueue([relay_request(size=100)])
    await until(lambda: runner.argvs)
    renv.clock.now = 1.0
    runner.bytes_relayed = 40
    await until(lambda: item.bytes_done == 40)
    assert item.speed_bps == pytest.approx(40.0)
    renv.clock.now = 2.0
    runner.bytes_relayed = 90
    await until(lambda: item.bytes_done == 90)
    assert item.speed_bps == pytest.approx(45.0)
    runner.bytes_relayed = 5000
    await until(lambda: item.bytes_done == 100)
    assert item.percent == 100
    runner.gate.set()
    await finish(mgr)


@pytest.mark.asyncio
async def test_a_folders_total_is_measured_on_the_source(renv):
    renv.src.sizes["/data/tree"] = 4096
    runner = FakeRelayRunner(hold=True)
    mgr = relay_manager(renv, [runner])
    (item,) = mgr.enqueue([relay_request("tree", is_dir=True, size=None)])
    await until(lambda: runner.argvs)
    assert item.total_bytes == 4096
    runner.gate.set()
    await finish(mgr)


@pytest.mark.asyncio
async def test_source_leg_failure_names_the_source(renv):
    mgr = relay_manager(renv, [FakeRelayRunner(failed("source", 1, "tar: denied\nPermission denied"))])
    (item,) = mgr.enqueue([relay_request(move=True)])
    await finish(mgr)
    assert item.state == "failed" and item.error == "db-1: Permission denied"
    assert item.error_details == "tar: denied\nPermission denied"
    assert len(renv.dst.commands) == 3 and "rm -rf" in renv.dst.commands[-1]
    assert not any("mv -f" in c or "cp -a" in c for c in renv.dst.commands)
    assert renv.src.deleted == []


@pytest.mark.asyncio
async def test_destination_leg_failure_names_the_destination(renv):
    mgr = relay_manager(renv, [FakeRelayRunner(failed("destination", 1, "No space left on device"))])
    (item,) = mgr.enqueue([relay_request()])
    await finish(mgr)
    assert item.error == "web-1: No space left on device"
    assert item.error_details == "No space left on device"


@pytest.mark.asyncio
@pytest.mark.parametrize("leg, server", [("source", "db-1"), ("destination", "web-1")])
async def test_a_missing_tar_is_named(renv, leg, server):
    mgr = relay_manager(renv, [FakeRelayRunner(failed(leg, 127, "tar is not installed"))])
    (item,) = mgr.enqueue([relay_request()])
    await finish(mgr)
    assert item.error == f"{server}: tar is not installed"


@pytest.mark.asyncio
@pytest.mark.parametrize("leg, server", [("source", "db-1"), ("destination", "web-1")])
async def test_a_missing_find_is_named(renv, leg, server):
    code = relay_commands.FIND_MISSING_EXIT
    mgr = relay_manager(renv, [FakeRelayRunner(failed(leg, code, "find is not installed"))])
    (item,) = mgr.enqueue([relay_request()])
    await finish(mgr)
    assert item.error == f"{server}: find is not installed"


@pytest.mark.asyncio
async def test_a_file_changing_during_the_copy_fails_the_item_clearly(renv):
    stderr = "tar: /data/a.bin: file changed as we read it"
    mgr = relay_manager(renv, [FakeRelayRunner(failed("source", 1, stderr))])
    (item,) = mgr.enqueue([relay_request(move=True)])
    await finish(mgr)
    assert item.state == "failed"
    assert item.error == (
        "db-1: a file changed while it was being copied; "
        "try again when it is not being written"
    )
    assert item.error_details == stderr
    assert renv.src.deleted == []


@pytest.mark.asyncio
@pytest.mark.parametrize("configured, expected", [(None, transfer_relay.COMMIT_NO_LIMIT_SECONDS), (900, 900)])
async def test_the_commit_has_the_transfer_timeout_or_no_limit(renv, configured, expected):
    renv.app.config_manager = SimpleNamespace(get=lambda: SimpleNamespace(
        ssh=renv.ssh, mcp=SimpleNamespace(transfer_timeout_seconds=configured),
    ))
    mgr = relay_manager(renv, [FakeRelayRunner()])
    mgr.enqueue([relay_request()])
    await finish(mgr)
    (commit_index,) = [i for i, c in enumerate(renv.dst.commands) if "mv -f" in c]
    assert renv.dst.timeouts[commit_index] == expected


@pytest.mark.asyncio
@pytest.mark.parametrize("configured, expected", [(None, transfer_relay.COMMIT_NO_LIMIT_SECONDS), (900, 900)])
async def test_the_storage_probes_have_the_transfer_timeout_or_no_limit(renv, configured, expected):
    """A folder probe walks the whole source tree: the default command limit would refuse big trees."""
    renv.app.config_manager = SimpleNamespace(get=lambda: SimpleNamespace(
        ssh=renv.ssh, mcp=SimpleNamespace(transfer_timeout_seconds=configured),
    ))
    mgr = relay_manager(renv, [FakeRelayRunner()])
    mgr.enqueue([relay_request()])
    await finish(mgr)
    assert len(renv.src.timeouts) == 2  # before the stream and after it
    assert renv.src.timeouts == [expected, expected]


@pytest.mark.asyncio
async def test_a_failed_commit_discards_and_keeps_the_source(renv):
    renv.dst.errors["mv -f"] = "mv: cannot move: Disk quota exceeded"
    mgr = relay_manager(renv, [FakeRelayRunner()])
    (item,) = mgr.enqueue([relay_request(move=True)])
    await finish(mgr)
    assert item.state == "failed" and item.error == "web-1: mv: cannot move: Disk quota exceeded"
    assert "rm -rf" in renv.dst.commands[-1] and "mv -f" not in renv.dst.commands[-1]
    assert renv.src.deleted == []


@pytest.mark.asyncio
async def test_a_move_deletes_the_source_after_commit_and_size_check(renv):
    renv.src.sizes["/data/a.bin"] = 100
    renv.dst.sizes["/srv/in/a.bin"] = 100
    mgr = relay_manager(renv, [FakeRelayRunner()])
    (item,) = mgr.enqueue([relay_request(move=True)])
    await finish(mgr)
    assert item.state == "done"
    assert renv.src.deleted == ["/data/a.bin"] and renv.dst.deleted == []
    assert any("mv -f" in command for command in renv.dst.commands)


@pytest.mark.asyncio
async def test_a_size_mismatch_keeps_the_source(renv):
    renv.src.sizes["/data/a.bin"] = 100
    renv.dst.sizes["/srv/in/a.bin"] = 99
    mgr = relay_manager(renv, [FakeRelayRunner()])
    (item,) = mgr.enqueue([relay_request(move=True)])
    await finish(mgr)
    assert item.state == "failed"
    assert item.error == "Copied, but the original could not be removed: the copy could not be verified"
    assert renv.src.deleted == []


@pytest.mark.asyncio
async def test_a_delete_error_names_the_source_server(renv, monkeypatch):
    renv.src.sizes["/data/a.bin"] = renv.dst.sizes["/srv/in/a.bin"] = 100

    async def refuse(conn, paths, timeout=None):
        raise remote_file_ops.RemoteOpError("Permission denied")

    monkeypatch.setattr(remote_file_ops, "delete", refuse)
    mgr = relay_manager(renv, [FakeRelayRunner()])
    (item,) = mgr.enqueue([relay_request(move=True)])
    await finish(mgr)
    assert item.error == "Copied, but the original could not be removed: db-1: Permission denied"


@pytest.mark.asyncio
async def test_cancel_ends_the_relay_and_keeps_the_source(renv):
    renv.src.sizes["/data/a.bin"] = renv.dst.sizes["/srv/in/a.bin"] = 100
    runner = FakeRelayRunner(hold=True)
    mgr = relay_manager(renv, [runner])
    (item,) = mgr.enqueue([relay_request(move=True)])
    await until(lambda: runner.argvs)
    mgr.cancel(item.id)
    await finish(mgr)
    assert runner.terminated and item.state == "cancelled"
    assert renv.src.deleted == []
    partial = partial_of(runner.argvs[0][1][-1])
    assert renv.dst.commands[-1] == relay_commands.discard_command("/srv/in", partial)
    assert not any("mv -f" in command for command in renv.dst.commands)
    assert item.error_details == "Cancelled while copying. Nothing was put in place on web-1."


@pytest.mark.asyncio
async def test_cancel_names_the_hidden_folder_when_it_could_not_be_removed(renv):
    renv.dst.errors["rm -rf"] = "rm: cannot remove: Input/output error"
    runner = FakeRelayRunner(hold=True)
    mgr = relay_manager(renv, [runner])
    (item,) = mgr.enqueue([relay_request()])
    await until(lambda: runner.argvs)
    mgr.cancel(item.id)
    await finish(mgr)
    partial = partial_of(runner.argvs[0][1][-1])
    assert partial in item.error_details and "/srv/in on web-1" in item.error_details


@pytest.mark.asyncio
async def test_retry_uses_a_new_partial_folder(renv):
    first, second = FakeRelayRunner(failed("destination", 1, "boom")), FakeRelayRunner()
    mgr = relay_manager(renv, [first, second])
    (item,) = mgr.enqueue([relay_request()])
    await finish(mgr)
    assert item.state == "failed"
    mgr.retry(item.id)
    await finish(mgr)
    assert item.state == "done"
    assert partial_of(first.argvs[0][1][-1]) != partial_of(second.argvs[0][1][-1])


@pytest.mark.asyncio
async def test_both_pool_references_are_held_then_released(renv):
    runner = FakeRelayRunner(hold=True)
    mgr = relay_manager(renv, [runner])
    mgr.enqueue([relay_request()])
    await until(lambda: runner.argvs)
    assert sorted(renv.pool.acquired) == ["i-dst", "i-src"] and renv.pool.released == []
    runner.gate.set()
    await finish(mgr)
    assert sorted(renv.pool.released) == ["i-dst", "i-src"]


@pytest.mark.asyncio
async def test_a_missing_connection_names_that_server(renv):
    async def none(instance):
        return None

    renv.pool.acquire = none
    mgr = relay_manager(renv, [FakeRelayRunner()])
    (item,) = mgr.enqueue([relay_request()])
    await finish(mgr)
    assert item.error == "db-1: no connection to the server"


@pytest.mark.asyncio
async def test_in_place_copy_runs_on_the_server_without_a_relay(renv):
    relay_runners, scp = [], FakeRunner()
    mgr = TransferManager(
        renv.app, clock=renv.clock, runner_factory=lambda: scp,
        relay_runner_factory=lambda: relay_runners.append(1),
    )
    (item,) = mgr.enqueue([in_place_request()])
    await finish(mgr)
    command = scp.commands[0]
    partial = partial_of(command[-1])
    assert command[-1] == relay_commands.stage_copy_command("/data/a.bin", "/srv/in", partial)
    assert "-o" in command and "ForwardAgent=no" in command
    assert renv.dst.commands == [relay_commands.commit_command("/srv/in", partial, "a.bin")]
    assert relay_runners == [] and item.state == "done"
    assert item.staging_path == f"/srv/in/{partial}/a.bin"


@pytest.mark.asyncio
async def test_in_place_failure_discards_and_names_the_server(renv):
    scp = FakeRunner(result=(1, "", "cp: No space left on device"))
    mgr = relay_manager(renv, [], [scp])
    (item,) = mgr.enqueue([in_place_request()])
    await finish(mgr)
    assert item.error == "web-1: cp: No space left on device"
    assert len(renv.dst.commands) == 1 and "rm -rf" in renv.dst.commands[0]


@pytest.mark.asyncio
async def test_in_place_move_runs_mv_and_never_deletes(renv):
    scp = FakeRunner()
    mgr = relay_manager(renv, [], [scp])
    (item,) = mgr.enqueue([in_place_request(move=True)])
    await finish(mgr)
    assert scp.commands[0][-1] == relay_commands.move_in_place_command("/data/a.bin", "/srv/in")
    assert renv.dst.commands == [] and renv.dst.deleted == [] and item.state == "done"


def test_destination_path_is_posix_for_relay_and_in_place():
    for direction in ("relay", "in_place"):
        item = TransferItem("t", direction, DST, "web-1", "/x", "/srv/in/", "a b", False)
        assert item.destination_path == "/srv/in/a b"


@pytest.mark.asyncio
async def test_uploads_and_downloads_still_use_scp(renv, tmp_path):
    up, down = FakeRunner(), FakeRunner()
    mgr = relay_manager(renv, [], [up, down])
    a, b = mgr.enqueue([upload(tmp_path), download()])
    await finish(mgr)
    assert (a.state, b.state) == ("done", "done")
    assert up.commands[0][1] == "up" and down.commands[0][1] == "down"
    assert renv.dst.commands == [] and not renv.pool.conns["i-dst"].deleted


@pytest.mark.asyncio
@pytest.mark.parametrize("move", [False, True])
async def test_shared_storage_fails_the_item_before_commit_and_delete(renv, move):
    renv.src.sizes["/data/a.bin"] = renv.dst.sizes["/srv/in/a.bin"] = 100
    renv.src.probe_answer = relay_commands.PROBE_EXISTS
    runner = FakeRelayRunner()
    mgr = relay_manager(renv, [runner])
    (item,) = mgr.enqueue([relay_request(move=move)])
    await finish(mgr)
    assert item.state == "failed"
    assert item.error == relay_commands.SAME_FOLDER_TEXT
    assert not any("mv -f" in command for command in renv.dst.commands)
    assert renv.src.deleted == []
    probe = renv.src.commands[0]
    assert "-e /data/.servonaut-partial-" in probe
    assert runner.argvs == []  # the pre-flight refused: nothing was streamed


@pytest.mark.asyncio
@pytest.mark.parametrize("move", [False, True])
async def test_a_failed_probe_fails_the_item_with_the_servers_text(renv, move):
    renv.src.errors["absent"] = "Connection closed by host"
    mgr = relay_manager(renv, [FakeRelayRunner()])
    (item,) = mgr.enqueue([relay_request(move=move)])
    await finish(mgr)
    assert item.state == "failed" and item.error == "db-1: Connection closed by host"
    assert not any("mv -f" in command for command in renv.dst.commands)
    assert renv.src.deleted == []


# --- pre-flight, second probe, entry count, cancel, leftovers -------------------


def committed(conn):
    return any("mv -f" in c or "cp -a" in c for c in conn.commands)


def folder_move(renv):
    renv.src.sizes["/data/tree"] = 4096
    return relay_request("tree", move=True, is_dir=True, size=None)


@pytest.mark.asyncio
@pytest.mark.parametrize("move", [False, True])
async def test_a_target_inside_the_source_is_refused_before_anything_is_streamed(renv, move):
    renv.src.probe_answer = relay_commands.PROBE_INSIDE
    renv.src.sizes["/data/tree"] = 4096
    runner = FakeRelayRunner()
    mgr = relay_manager(renv, [runner])
    (item,) = mgr.enqueue([relay_request("tree", move=move, is_dir=True, size=None)])
    await finish(mgr)
    assert item.state == "failed"
    assert item.error == relay_commands.INSIDE_SOURCE_TEXT == "The target folder is inside the source folder"
    assert runner.argvs == []
    assert not committed(renv.dst) and renv.src.deleted == []
    # only the marker was made and removed on the target
    assert [("mkdir -m 700" in c, "rmdir" in c) for c in renv.dst.commands] == [(True, False), (False, True)]
    probe = renv.src.commands[0]
    assert "find /data/tree -name .servonaut-partial-" in probe


@pytest.mark.asyncio
async def test_a_target_inside_the_source_after_the_stream_is_refused_too(renv):
    renv.src.probe_answers = [relay_commands.PROBE_ABSENT, relay_commands.PROBE_INSIDE]
    mgr = relay_manager(renv, [FakeRelayRunner()])
    (item,) = mgr.enqueue([folder_move(renv)])
    await finish(mgr)
    assert item.state == "failed" and item.error == relay_commands.INSIDE_SOURCE_TEXT
    assert not committed(renv.dst) and renv.src.deleted == []
    assert "rm -rf" in renv.dst.commands[-1]


@pytest.mark.asyncio
@pytest.mark.parametrize("answer", ["", "maybe", "absent exists"])
async def test_a_probe_answer_other_than_absent_refuses(renv, answer):
    renv.src.probe_answer = answer
    runner = FakeRelayRunner()
    mgr = relay_manager(renv, [runner])
    (item,) = mgr.enqueue([relay_request(move=True)])
    await finish(mgr)
    assert item.state == "failed" and item.error.startswith("db-1: ")
    assert runner.argvs == [] and not committed(renv.dst) and renv.src.deleted == []


@pytest.mark.asyncio
async def test_a_probe_that_raises_refuses(renv):
    async def broken(command, *, timeout=None):
        raise asyncio.TimeoutError()

    renv.src.run = broken
    runner = FakeRelayRunner()
    mgr = relay_manager(renv, [runner])
    (item,) = mgr.enqueue([relay_request(move=True)])
    await finish(mgr)
    assert item.state == "failed" and runner.argvs == [] and not committed(renv.dst)


@pytest.mark.asyncio
async def test_a_marker_that_already_exists_fails_the_item_before_streaming(renv):
    renv.dst.errors["mkdir -m 700"] = "mkdir: cannot create directory: File exists"
    runner = FakeRelayRunner()
    mgr = relay_manager(renv, [runner])
    (item,) = mgr.enqueue([relay_request()])
    await finish(mgr)
    assert item.error == "web-1: mkdir: cannot create directory: File exists"
    assert runner.argvs == [] and renv.src.commands == []


@pytest.mark.asyncio
async def test_a_leftover_marker_is_named(renv):
    renv.dst.errors["rmdir"] = "rmdir: failed to remove: Input/output error"
    runner = FakeRelayRunner()
    mgr = relay_manager(renv, [runner])
    (item,) = mgr.enqueue([relay_request()])
    await finish(mgr)
    assert item.state == "failed" and runner.argvs == []
    assert "A hidden folder .servonaut-partial-" in item.error_details
    assert "/srv/in on web-1" in item.error_details


@pytest.mark.asyncio
async def test_a_count_mismatch_keeps_the_folder_and_commits_nothing(renv):
    renv.src.count_answer = "5"
    renv.dst.count_answer = "4"
    mgr = relay_manager(renv, [FakeRelayRunner()])
    (item,) = mgr.enqueue([folder_move(renv)])
    await finish(mgr)
    assert item.state == "failed"
    assert item.error == (
        "Only 4 of 5 entries arrived (a socket or other special file cannot be copied); "
        "the originals are kept"
    )
    assert not committed(renv.dst) and renv.src.deleted == []
    assert "rm -rf" in renv.dst.commands[-1]
    assert "find /data/tree" in renv.src.commands[-1] and "wc -l" in renv.src.commands[-1]
    assert "/srv/in/.servonaut-partial-" in renv.dst.commands[-2] and "/tree" in renv.dst.commands[-2]


@pytest.mark.asyncio
async def test_matching_counts_let_a_folder_move_finish(renv):
    renv.src.count_answer = renv.dst.count_answer = "7"
    mgr = relay_manager(renv, [FakeRelayRunner()])
    (item,) = mgr.enqueue([folder_move(renv)])
    await finish(mgr)
    assert item.state == "done" and renv.src.deleted == ["/data/tree"]


@pytest.mark.asyncio
async def test_a_copy_is_not_counted(renv):
    mgr = relay_manager(renv, [FakeRelayRunner()])
    renv.src.sizes["/data/tree"] = 1
    (item,) = mgr.enqueue([relay_request("tree", is_dir=True, size=None)])
    await finish(mgr)
    assert item.state == "done"
    assert not any("wc -l" in c for c in renv.src.commands + renv.dst.commands)


@pytest.mark.asyncio
@pytest.mark.parametrize("side", ["src", "dst"])
async def test_a_count_error_fails_closed(renv, side):
    getattr(renv, side).errors["wc -l"] = "find: Permission denied"
    mgr = relay_manager(renv, [FakeRelayRunner()])
    (item,) = mgr.enqueue([folder_move(renv)])
    await finish(mgr)
    assert item.state == "failed" and "Permission denied" in item.error
    assert not committed(renv.dst) and renv.src.deleted == []


@pytest.mark.asyncio
async def test_a_count_that_is_not_a_number_fails_closed(renv):
    renv.src.count_answer = "many"
    mgr = relay_manager(renv, [FakeRelayRunner()])
    (item,) = mgr.enqueue([folder_move(renv)])
    await finish(mgr)
    assert item.state == "failed" and not committed(renv.dst) and renv.src.deleted == []


@pytest.mark.asyncio
@pytest.mark.parametrize("kind, call", [("probe", 2), ("count", 1)])
async def test_a_cancel_during_a_check_ends_the_move_without_commit_or_delete(renv, kind, call):
    renv.src.count_answer = renv.dst.count_answer = "3"
    gate = asyncio.Event()
    renv.src.hold[(kind, call)] = gate
    mgr = relay_manager(renv, [FakeRelayRunner()])
    (item,) = mgr.enqueue([folder_move(renv)])
    await until(lambda: renv.src.reached)
    mgr.cancel(item.id)
    gate.set()
    await finish(mgr)
    assert item.state == "cancelled"
    assert not committed(renv.dst) and renv.src.deleted == []
    assert "rm -rf" in renv.dst.commands[-1]
    assert item.error_details == "Cancelled while copying. Nothing was put in place on web-1."


@pytest.mark.asyncio
async def test_a_failed_stream_names_a_partial_folder_that_could_not_be_removed(renv):
    renv.dst.errors["rm -rf"] = "rm: cannot remove: Input/output error"
    runner = FakeRelayRunner(failed("destination", 1, "No space left on device"))
    mgr = relay_manager(renv, [runner])
    (item,) = mgr.enqueue([relay_request()])
    await finish(mgr)
    partial = partial_of(runner.argvs[0][1][-1])
    assert item.error == "web-1: No space left on device"
    assert item.error_details.startswith("No space left on device\n")
    assert f"A hidden folder {partial} may remain in /srv/in on web-1 and can be deleted." in item.error_details


@pytest.mark.asyncio
async def test_a_failed_commit_names_a_partial_folder_that_could_not_be_removed(renv):
    renv.dst.errors["mv -f"] = "mv: cannot move: Disk quota exceeded"
    renv.dst.errors["rm -rf"] = "rm: cannot remove: Input/output error"
    mgr = relay_manager(renv, [FakeRelayRunner()])
    (item,) = mgr.enqueue([relay_request(move=True)])
    await finish(mgr)
    assert item.error == "web-1: mv: cannot move: Disk quota exceeded"
    assert "may remain in /srv/in on web-1" in item.error_details


@pytest.mark.asyncio
async def test_a_refusal_after_the_stream_names_a_partial_folder_that_could_not_be_removed(renv):
    renv.src.probe_answers = [relay_commands.PROBE_ABSENT, relay_commands.PROBE_EXISTS]
    renv.dst.errors["rm -rf"] = "rm: cannot remove: Input/output error"
    mgr = relay_manager(renv, [FakeRelayRunner()])
    (item,) = mgr.enqueue([relay_request(move=True)])
    await finish(mgr)
    assert item.error == relay_commands.SAME_FOLDER_TEXT
    assert "may remain in /srv/in on web-1" in item.error_details


@pytest.mark.asyncio
async def test_no_leftover_text_when_the_partial_folder_was_removed(renv):
    mgr = relay_manager(renv, [FakeRelayRunner(failed("destination", 1, "boom"))])
    (item,) = mgr.enqueue([relay_request()])
    await finish(mgr)
    assert "may remain" not in item.error_details
