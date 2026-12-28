"""The app-level transfer queue, with a fake scp runner, pool and clock."""
import asyncio
from types import SimpleNamespace

import pytest

from servonaut.services import remote_file_ops, transfer_commands
from servonaut.services.transfer_commands import TransferOptions
from servonaut.services.transfer_conflicts import ConflictAnswer
from servonaut.services.transfer_queue import TransferManager, TransferRequest

SERVER = {"id": "i-1", "name": "web-1", "public_ip": "9.9.9.9"}
OTHER = {"id": "i-2", "name": "web-2", "public_ip": "9.9.9.8"}


class FakeConn:
    def __init__(self):
        self.sizes = {}
        self.deleted = []


class FakePool:
    def __init__(self):
        self.conns = {}
        self.acquired = []
        self.released = []

    async def acquire(self, instance):
        self.acquired.append(instance["id"])
        return self.conns.setdefault(instance["id"], FakeConn())

    async def release(self, instance_id):
        self.released.append(instance_id)


class FakeRunner:
    def __init__(self, result=(0, "", ""), hold=False):
        self.result, self.hold = result, hold
        self.commands = []
        self.terminated = False
        self.gate = asyncio.Event()
        if not hold:
            self.gate.set()

    async def run(self, command):
        self.commands.append(command)
        await self.gate.wait()
        if self.terminated:
            raise asyncio.CancelledError
        return self.result

    def terminate(self):
        self.terminated = True
        self.gate.set()


class FakeScp:
    def build_upload_command(self, local_path, remote_path, **kw):
        return ["scp", "up", local_path, remote_path, *(["-r"] if kw.get("recursive") else [])]

    def build_download_command(self, remote_path, local_path, **kw):
        return ["scp", "down", remote_path, local_path, *(["-r"] if kw.get("recursive") else [])]


class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


@pytest.fixture
def env(monkeypatch):
    pool = FakePool()
    ssh = SimpleNamespace(transfer_concurrency=1, transfer_poll_seconds=0.01)
    app = SimpleNamespace(
        server_connections=pool,
        scp_service=FakeScp(),
        config_manager=SimpleNamespace(get=lambda: SimpleNamespace(ssh=ssh)),
        bw_ssh_keys=None,
        instances=[],
        run_worker=lambda coro, **kw: asyncio.ensure_future(coro),
    )
    app.run_worker = _worker(app)

    async def resolved(app_, conn):
        return TransferOptions(options={})

    monkeypatch.setattr(transfer_commands, "resolved_transfer_options", resolved)

    async def size(conn, path, is_dir):
        return conn.sizes.get(path)

    async def delete(conn, paths, timeout=None):
        conn.deleted.extend(paths)

    monkeypatch.setattr(remote_file_ops, "current_size", size)
    monkeypatch.setattr(remote_file_ops, "delete", delete)
    return SimpleNamespace(app=app, pool=pool, ssh=ssh, clock=Clock())


def _worker(app):
    def run_worker(coro, **kwargs):
        app.worker_kwargs = kwargs
        task = asyncio.ensure_future(coro)
        task.is_cancelled_flag = False
        return task

    return run_worker


def manager(env, runners):
    queue = iter(runners)
    return TransferManager(env.app, clock=env.clock, runner_factory=lambda: next(queue))


def upload(tmp_path, name="a.txt", content=b"12345", **kw):
    path = tmp_path / name
    path.write_bytes(content)
    return TransferRequest(
        "upload", SERVER, "web-1", str(path), "/srv/in", name, size=len(content), **kw,
    )


def download(name="b.txt", size=100, **kw):
    return TransferRequest("download", SERVER, "web-1", f"/srv/{name}", "/tmp/dl", name, size=size, **kw)


async def until(predicate, timeout=2.0):
    loop = asyncio.get_running_loop()
    end = loop.time() + timeout
    while not predicate():
        assert loop.time() < end, "condition not reached"
        await asyncio.sleep(0.005)


@pytest.mark.asyncio
async def test_runs_in_the_transfers_worker_group(env, tmp_path):
    mgr = manager(env, [FakeRunner()])
    mgr.enqueue([upload(tmp_path)])
    await until(lambda: not mgr.has_active())
    assert env.app.worker_kwargs["group"] == "transfers"
    assert env.app.worker_kwargs["exclusive"] is False
    assert env.app.worker_kwargs["exit_on_error"] is False


@pytest.mark.asyncio
async def test_items_run_in_order_one_at_a_time(env, tmp_path):
    first, second = FakeRunner(hold=True), FakeRunner()
    mgr = manager(env, [first, second])
    a, b = mgr.enqueue([upload(tmp_path, "a.txt"), upload(tmp_path, "b.txt")])
    await until(lambda: first.commands)
    assert (a.state, b.state) == ("running", "queued")
    assert not second.commands
    first.gate.set()
    await until(lambda: not mgr.has_active())
    assert (a.state, b.state) == ("done", "done")
    assert "a.txt" in first.commands[0][2] and "b.txt" in second.commands[0][2]


@pytest.mark.asyncio
async def test_concurrency_comes_from_config(env, tmp_path):
    env.ssh.transfer_concurrency = 2
    runners = [FakeRunner(hold=True), FakeRunner(hold=True), FakeRunner()]
    mgr = manager(env, runners)
    items = mgr.enqueue([upload(tmp_path, n) for n in ("a", "b", "c")])
    await until(lambda: runners[0].commands and runners[1].commands)
    assert [i.state for i in items] == ["running", "running", "queued"]
    for runner in runners:
        runner.gate.set()
    await until(lambda: not mgr.has_active())


@pytest.mark.asyncio
async def test_upload_progress_comes_from_polled_destination_size(env, tmp_path):
    runner = FakeRunner(hold=True)
    mgr = manager(env, [runner])
    (item,) = mgr.enqueue([upload(tmp_path, content=b"x" * 1000)])
    await until(lambda: runner.commands)
    conn = env.pool.conns["i-1"]
    from servonaut.services.transfer_queue import _Progress

    progress = _Progress(env.clock())
    conn.sizes["/srv/in/a.txt"] = 250
    env.clock.now = 1.0
    await mgr._poll_once(item, conn, progress)
    assert item.bytes_done == 250 and item.percent == 25
    assert item.speed_bps == 250
    conn.sizes["/srv/in/a.txt"] = 5000  # more than the source: clamped
    env.clock.now = 2.0
    await mgr._poll_once(item, conn, progress)
    assert item.bytes_done == 1000
    assert 250 < item.speed_bps < 750 + 1
    assert mgr.summary().percent == 100
    runner.gate.set()
    await until(lambda: not mgr.has_active())


@pytest.mark.asyncio
async def test_download_progress_uses_os_stat(env, tmp_path):
    runner = FakeRunner(hold=True)
    mgr = manager(env, [runner])
    request = download()
    request.destination_dir = str(tmp_path)
    (item,) = mgr.enqueue([request])
    await until(lambda: runner.commands)
    (tmp_path / "b.txt").write_bytes(b"x" * 40)
    from servonaut.services.transfer_queue import _Progress

    env.clock.now = 2.0
    await mgr._poll_once(item, env.pool.conns["i-1"], _Progress(0.0))
    assert item.bytes_done == 40 and item.percent == 40 and item.speed_bps == 20
    runner.gate.set()
    await until(lambda: not mgr.has_active())
    assert item.bytes_done == 100 and item.state == "done"


@pytest.mark.asyncio
async def test_progress_loop_runs_while_the_process_runs(env, tmp_path):
    runner = FakeRunner(hold=True)
    mgr = manager(env, [runner])
    (item,) = mgr.enqueue([upload(tmp_path, content=b"x" * 10)])
    await until(lambda: runner.commands)
    env.pool.conns["i-1"].sizes["/srv/in/a.txt"] = 4
    await until(lambda: item.bytes_done == 4)
    runner.gate.set()
    await until(lambda: item.state == "done")
    assert item.bytes_done == 10


@pytest.mark.asyncio
async def test_unknown_total_has_no_percent(env):
    runner = FakeRunner(hold=True)
    mgr = manager(env, [runner])
    request = TransferRequest("upload", SERVER, "web-1", "/nonexistent/file", "/srv", "file", size=None)
    (item,) = mgr.enqueue([request])
    await until(lambda: runner.commands)
    assert item.total_bytes is None and item.percent is None
    assert mgr.summary().percent is None
    runner.gate.set()
    await until(lambda: item.state == "done")


@pytest.mark.asyncio
async def test_folder_total_is_measured_before_start(env, tmp_path):
    folder = tmp_path / "dir"
    folder.mkdir()
    (folder / "x").write_bytes(b"1234")
    (folder / "y").write_bytes(b"123456")
    runner = FakeRunner(hold=True)
    mgr = manager(env, [runner])
    (item,) = mgr.enqueue([TransferRequest("upload", SERVER, "web-1", str(folder), "/srv", "dir", is_dir=True)])
    await until(lambda: runner.commands)
    assert item.total_bytes == 10
    assert "-r" in runner.commands[0]
    runner.gate.set()
    await until(lambda: item.state == "done")


@pytest.mark.asyncio
async def test_pause_holds_queued_items_but_running_ones_finish(env, tmp_path):
    first, second = FakeRunner(hold=True), FakeRunner()
    mgr = manager(env, [first, second])
    a, b = mgr.enqueue([upload(tmp_path, "a"), upload(tmp_path, "b")])
    await until(lambda: first.commands)
    mgr.pause_all()
    assert mgr.paused and mgr.summary().paused
    first.gate.set()
    await until(lambda: a.state == "done")
    await asyncio.sleep(0.05)
    assert b.state == "queued" and not second.commands
    mgr.resume_all()
    assert not mgr.summary().paused
    await until(lambda: b.state == "done")


@pytest.mark.asyncio
async def test_failure_keeps_a_one_line_error_and_full_details(env, tmp_path):
    runner = FakeRunner(result=(1, "", "debug noise\nscp: /srv/in/a.txt: Permission denied\n"))
    mgr = manager(env, [runner])
    (item,) = mgr.enqueue([upload(tmp_path)])
    await until(lambda: item.state == "failed")
    assert item.error == "scp: /srv/in/a.txt: Permission denied"
    assert "debug noise" in item.error_details
    assert mgr.summary().failed == 1 and not mgr.has_active()


@pytest.mark.asyncio
async def test_retry_requeues_a_failed_item(env, tmp_path):
    mgr = manager(env, [FakeRunner(result=(1, "", "Permission denied")), FakeRunner()])
    (item,) = mgr.enqueue([upload(tmp_path)])
    await until(lambda: item.state == "failed")
    mgr.retry(item.id)
    assert item.error == "" and item.bytes_done == 0
    await until(lambda: item.state == "done")
    mgr.retry(item.id)  # done items are not retried
    assert item.state == "done"


@pytest.mark.asyncio
async def test_clear_done_clears_failed_and_cancelled_but_keeps_active(env, tmp_path):
    held = FakeRunner(hold=True)
    mgr = manager(env, [FakeRunner(), FakeRunner(result=(1, "", "no")), held])
    a, b, c, d = mgr.enqueue([upload(tmp_path, "a"), upload(tmp_path, "b"), upload(tmp_path, "c"), upload(tmp_path, "d")])
    await until(lambda: held.commands)
    mgr.cancel(d.id)
    mgr.clear_done()
    assert mgr.items == [c]
    held.gate.set()


@pytest.mark.asyncio
async def test_summary_counts_and_direction(env, tmp_path):
    first = FakeRunner(hold=True)
    mgr = manager(env, [first, FakeRunner()])
    assert mgr.summary().direction is None and not mgr.has_active()
    mgr.enqueue([upload(tmp_path, "a"), download("b")])
    await until(lambda: first.commands)
    summary = mgr.summary()
    assert (summary.running, summary.queued) == (1, 1)
    assert summary.direction == "mixed"
    assert mgr.latest_active_instance() == SERVER
    first.gate.set()
    await until(lambda: not mgr.has_active())
    assert mgr.summary().done == 2 and mgr.latest_active_instance() is None


@pytest.mark.asyncio
async def test_percent_is_over_active_items_with_known_totals(env, tmp_path):
    first = FakeRunner(hold=True)
    mgr = manager(env, [first, FakeRunner(hold=True)])
    a, b = mgr.enqueue([upload(tmp_path, "a", b"x" * 100), upload(tmp_path, "b", b"x" * 100)])
    await until(lambda: first.commands)
    a.bytes_done = 50
    assert mgr.summary().percent == 25
    assert mgr.summary().direction == "upload"
    first.gate.set()
    await until(lambda: b.state == "running")
    for runner in list(mgr._runners.values()):
        runner.gate.set()
    await until(lambda: not mgr.has_active())


@pytest.mark.asyncio
async def test_subscribers_are_called_and_can_unsubscribe(env, tmp_path):
    calls = []
    mgr = manager(env, [FakeRunner()])
    unsubscribe = mgr.subscribe(lambda: calls.append(1))
    mgr.enqueue([upload(tmp_path)])
    assert calls
    await until(lambda: not mgr.has_active())
    unsubscribe()
    count = len(calls)
    mgr.clear_done()
    assert len(calls) == count


@pytest.mark.asyncio
async def test_a_failing_subscriber_does_not_stop_the_transfer(env, tmp_path):
    mgr = manager(env, [FakeRunner()])

    def boom():
        raise RuntimeError("listener")

    mgr.subscribe(boom)
    (item,) = mgr.enqueue([upload(tmp_path)])
    await until(lambda: item.state == "done")


@pytest.mark.asyncio
async def test_pool_reference_is_held_per_server_and_released_after(env, tmp_path):
    first = FakeRunner(hold=True)
    mgr = manager(env, [first, FakeRunner()])
    a, b = mgr.enqueue([upload(tmp_path, "a"), upload(tmp_path, "b")])
    await until(lambda: first.commands)
    assert env.pool.acquired == ["i-1"] and env.pool.released == []
    first.gate.set()
    await until(lambda: not mgr.has_active())
    await until(lambda: env.pool.released == ["i-1"])
    assert env.pool.acquired == ["i-1"]


@pytest.mark.asyncio
async def test_move_deletes_the_local_source_only_after_a_verified_copy(env, tmp_path):
    runner = FakeRunner()
    mgr = manager(env, [runner])
    request = upload(tmp_path, content=b"12345", delete_source_after=True)
    env.pool.conns["i-1"] = conn = FakeConn()
    conn.sizes["/srv/in/a.txt"] = 5
    (item,) = mgr.enqueue([request])
    await until(lambda: item.state in ("done", "failed"))
    assert item.state == "done"
    assert not (tmp_path / "a.txt").exists()


@pytest.mark.asyncio
async def test_move_keeps_the_source_when_the_copy_is_short(env, tmp_path):
    mgr = manager(env, [FakeRunner()])
    request = upload(tmp_path, content=b"12345", delete_source_after=True)
    env.pool.conns["i-1"] = conn = FakeConn()
    conn.sizes["/srv/in/a.txt"] = 3
    (item,) = mgr.enqueue([request])
    await until(lambda: item.state in ("done", "failed"))
    assert item.state == "failed"
    assert item.error.startswith("Copied, but the original could not be removed")
    assert (tmp_path / "a.txt").exists()


@pytest.mark.asyncio
async def test_move_after_failed_scp_never_deletes(env, tmp_path):
    mgr = manager(env, [FakeRunner(result=(1, "", "Permission denied"))])
    (item,) = mgr.enqueue([upload(tmp_path, delete_source_after=True)])
    await until(lambda: item.state == "failed")
    assert item.error == "Permission denied"
    assert (tmp_path / "a.txt").exists()


@pytest.mark.asyncio
async def test_download_move_deletes_the_remote_source(env, tmp_path):
    mgr = manager(env, [FakeRunner()])
    conn = env.pool.conns["i-1"] = FakeConn()
    conn.sizes["/srv/b.txt"] = 6
    (tmp_path / "b.txt").write_bytes(b"123456")
    request = download(size=6, delete_source_after=True)
    request.destination_dir = str(tmp_path)
    (item,) = mgr.enqueue([request])
    await until(lambda: item.state in ("done", "failed"))
    assert item.state == "done"
    assert conn.deleted == ["/srv/b.txt"]


@pytest.mark.asyncio
async def test_shutdown_terminates_the_process_and_releases_the_pool(env, tmp_path):
    runner = FakeRunner(hold=True)
    mgr = manager(env, [runner, FakeRunner()])
    mgr.enqueue([upload(tmp_path, "a"), upload(tmp_path, "b")])
    await until(lambda: runner.commands)
    await mgr.shutdown()
    assert runner.terminated
    assert env.pool.released == ["i-1"]
    assert not mgr._tasks
    mgr.enqueue([upload(tmp_path, "c")])  # a closed manager starts nothing new
    await asyncio.sleep(0.05)
    states = {i.name: i.state for i in mgr.items}
    assert states == {"a": "failed", "b": "queued", "c": "queued"}


@pytest.mark.asyncio
async def test_shutdown_never_raises(env, tmp_path):
    runner = FakeRunner(hold=True)

    def explode():
        raise RuntimeError("gone")

    runner.terminate = explode

    async def failing_release(instance_id):
        raise RuntimeError("pool down")

    env.pool.release = failing_release
    mgr = manager(env, [runner])
    mgr.enqueue([upload(tmp_path)])
    await until(lambda: runner.commands)
    await mgr.shutdown()
    runner.gate.set()


def test_remembered_answer_starts_empty_and_can_be_set(env):
    mgr = TransferManager(env.app)
    assert mgr.remembered_conflict_answer is None
    mgr.remembered_conflict_answer = ConflictAnswer.SKIP_EXISTING
    assert mgr.remembered_conflict_answer is ConflictAnswer.SKIP_EXISTING


@pytest.mark.asyncio
async def test_cancel_a_queued_item_never_starts_it(env, tmp_path):
    first, second = FakeRunner(hold=True), FakeRunner()
    mgr = manager(env, [first, second])
    a, b = mgr.enqueue([upload(tmp_path, "a"), upload(tmp_path, "b")])
    await until(lambda: first.commands)
    mgr.cancel(b.id)
    assert b.state == "cancelled" and mgr.summary().cancelled == 1
    first.gate.set()
    await until(lambda: a.state == "done")
    assert not second.commands and not mgr.has_active()


@pytest.mark.asyncio
async def test_cancel_a_running_item_stops_the_process_and_says_a_partial_file_may_remain(env, tmp_path):
    runner = FakeRunner(hold=True)
    mgr = manager(env, [runner])
    (item,) = mgr.enqueue([upload(tmp_path)])
    await until(lambda: runner.commands)
    mgr.cancel(item.id)
    await until(lambda: not mgr._workers)
    assert runner.terminated and item.state == "cancelled"
    assert "partly copied file may remain" in item.error_details
    summary = mgr.summary()
    assert summary.running == 0 and summary.failed == 0 and not mgr.has_active()
    assert mgr._active_per_server.get(SERVER["id"], 0) == 0


@pytest.mark.asyncio
async def test_a_cancelled_move_never_deletes_its_source(env, tmp_path):
    runner = FakeRunner(hold=True, result=(0, "", ""))
    mgr = manager(env, [runner])
    request = upload(tmp_path, delete_source_after=True)
    (item,) = mgr.enqueue([request])
    await until(lambda: runner.commands)
    mgr.cancel(item.id)
    runner.terminated = False  # the process exited by itself with success
    await asyncio.sleep(0.05)
    assert (tmp_path / "a.txt").exists() and item.state == "cancelled"


@pytest.mark.asyncio
async def test_a_failed_burst_raises_one_toast(env, tmp_path):
    notes = []
    env.app.notify = lambda text, **kw: notes.append(text)
    env.ssh.transfer_failure_toast_window_seconds = 0.05
    mgr = manager(env, [FakeRunner(result=(1, "", "no")) for _ in range(3)])
    items = mgr.enqueue([upload(tmp_path, n) for n in "abc"])
    await until(lambda: all(i.state == "failed" for i in items))
    await until(lambda: notes)
    await asyncio.sleep(0.1)
    assert notes == ["3 transfers failed \u2014 see the queue"]


@pytest.mark.asyncio
async def test_a_single_failure_toast_names_the_file(env, tmp_path):
    notes = []
    env.app.notify = lambda text, **kw: notes.append(text)
    env.ssh.transfer_failure_toast_window_seconds = 0.02
    mgr = manager(env, [FakeRunner(result=(1, "", "Permission denied"))])
    mgr.enqueue([upload(tmp_path)])
    await until(lambda: notes)
    assert notes == ["Transfer failed: a.txt: Permission denied"]


def test_timeout_message_names_the_setting():
    import asyncio as aio

    from servonaut.services.transfer_queue import SubprocessScpRunner, TRANSFER_TIMEOUT_SETTING

    async def go():
        runner = SubprocessScpRunner(timeout=0.05)
        return await runner.run(["sleep", "5"])

    code, _out, err = aio.run(go())
    assert code == 1 and "timed out after 0.05s" in err and TRANSFER_TIMEOUT_SETTING in err


def test_default_runner_reads_the_timeout_from_the_config(env):
    env.app.config_manager = SimpleNamespace(get=lambda: SimpleNamespace(
        ssh=env.ssh, mcp=SimpleNamespace(transfer_timeout_seconds=42),
    ))
    mgr = TransferManager(env.app)
    assert mgr._default_runner()._timeout == 42


def test_unshared_poll_factor_comes_from_the_config(env):
    env.ssh.transfer_unshared_poll_factor = 7
    mgr = TransferManager(env.app)
    item = SimpleNamespace(direction="upload")
    assert mgr._poll_factor(item, SimpleNamespace(shared=False)) == 7
    assert mgr._poll_factor(item, SimpleNamespace(shared=True)) == 1


@pytest.mark.asyncio
async def test_a_move_cannot_be_cancelled_while_its_copy_is_verified(env, tmp_path, monkeypatch):
    gate = asyncio.Event()
    entered = asyncio.Event()

    async def gated_size(conn, path, is_dir):
        entered.set()
        await gate.wait()
        return 5

    monkeypatch.setattr(remote_file_ops, "current_size", gated_size)
    mgr = manager(env, [FakeRunner()])
    (item,) = mgr.enqueue([upload(tmp_path, delete_source_after=True)])
    item.total_bytes = 5
    await asyncio.wait_for(entered.wait(), 10)
    assert item.state == "finishing"
    mgr.cancel(item.id)  # refused: the copy is complete, only the original is left
    assert item.state == "finishing"
    mgr.retry(item.id)
    gate.set()
    await until(lambda: item.state == "done")
    assert not (tmp_path / "a.txt").exists()
    assert mgr.summary().running == 0 and not mgr.has_active()


@pytest.mark.asyncio
async def test_retry_is_refused_while_the_worker_of_the_item_is_alive(env, tmp_path):
    runner = FakeRunner(hold=True)
    mgr = manager(env, [runner])
    (item,) = mgr.enqueue([upload(tmp_path)])
    await until(lambda: runner.commands)
    mgr.cancel(item.id)
    item.state = "cancelled"
    mgr.retry(item.id)
    assert item.state == "cancelled"
    await until(lambda: not mgr._workers)


@pytest.mark.asyncio
async def test_a_moves_remote_delete_uses_the_allowance_and_a_timeout_is_not_a_failure(env, tmp_path, monkeypatch):
    seen = []

    async def size(conn, path, is_dir):
        return 6

    async def slow_delete(conn, paths, timeout=None):
        seen.append(timeout)
        raise remote_file_ops.RemoteDeleteTimeout()

    monkeypatch.setattr(remote_file_ops, "current_size", size)
    monkeypatch.setattr(remote_file_ops, "delete", slow_delete)
    env.ssh.remote_delete_timeout_seconds = 321
    mgr = manager(env, [FakeRunner()])
    (tmp_path / "b.txt").write_bytes(b"123456")
    request = download(size=6, delete_source_after=True)
    request.destination_dir = str(tmp_path)
    (item,) = mgr.enqueue([request])
    await until(lambda: item.state in ("done", "failed"))
    assert item.state == "done" and seen == [321.0]
    assert item.note == "removing original"


@pytest.mark.asyncio
async def test_a_stop_asked_while_the_process_starts_is_honoured(monkeypatch):
    from servonaut.services.transfer_queue import SubprocessScpRunner

    runner = SubprocessScpRunner()
    runner.terminate()  # before any process exists
    code, _out, _err = await runner.run(["sleep", "5"])
    assert code != 0


@pytest.mark.asyncio
async def test_pool_bookkeeping_uses_the_real_id_fixed_at_enqueue(env, tmp_path):
    real = dict(SERVER)
    env.app.connection_instance = lambda row: real
    shown = dict(SERVER, id="demo-1")
    release = asyncio.Event()
    runner = FakeRunner(hold=True)
    mgr = manager(env, [runner])
    request = upload(tmp_path)
    request.instance = shown
    (item,) = mgr.enqueue([request])
    assert item.server_key == SERVER["id"]
    await until(lambda: runner.commands)
    shown["id"] = "another-stand-in"  # demo mode redrew the live row
    runner.gate.set()
    await until(lambda: item.state == "done")
    await until(lambda: env.pool.released == [SERVER["id"]])
    assert not mgr._held and release is not None


@pytest.mark.asyncio
async def test_two_items_of_one_server_acquire_the_pool_once(env, tmp_path):
    env.ssh.transfer_concurrency = 2
    first, second = FakeRunner(), FakeRunner()
    mgr = manager(env, [first, second])
    a, b = mgr.enqueue([upload(tmp_path, "a"), upload(tmp_path, "b")])
    await until(lambda: a.state == "done" and b.state == "done")
    assert env.pool.acquired == [SERVER["id"]]
    assert env.pool.released == [SERVER["id"]]
