"""The relay runner, driven with fake processes."""
from __future__ import annotations

import asyncio
import os

import pytest

from servonaut.services.transfer_relay import RELAY_CHUNK_BYTES, SubprocessRelayRunner


class _Reader:
    def __init__(self, chunks, proc, hold=False):
        self._chunks = list(chunks)
        self._proc = proc
        self._hold = hold

    async def read(self, _n=-1):
        if self._chunks:
            await asyncio.sleep(0)
            return self._chunks.pop(0)
        if self._hold:
            await self._proc.exited.wait()
        return b""


class _Writer:
    def __init__(self, error=None):
        self.data = b""
        self.closed = False
        self.error = error

    def write(self, chunk):
        if self.error:
            raise self.error
        self.data += chunk

    async def drain(self):
        await asyncio.sleep(0)

    def close(self):
        self.closed = True


class FakeProc:
    """A process that exits with `code` once its stdin closed (or at once without stdin)."""

    def __init__(self, out=(), err=(), code=0, stdin=None, hold_out=False, hang=False):
        self.exited = asyncio.Event()
        self.returncode = None
        self._code = code
        self.killed = False
        self.stdin = stdin
        self._hang = hang
        self.stdout = _Reader(out, self, hold=hold_out)
        self.stderr = _Reader(err, self, hold=True)

    async def wait(self):
        if self._hang:
            await self.exited.wait()
            return self.returncode
        # A broken stdin means the process is already gone, as with a real ssh.
        while (self.stdin is not None and not self.stdin.closed
               and not self.stdin.error and not self.killed):
            await asyncio.sleep(0)
        if self.returncode is None:
            self.returncode = self._code
            self.exited.set()
        return self.returncode

    def kill(self):
        self.killed = True
        self.returncode = -9
        self.exited.set()


def _runner(procs, timeout=None):
    queue = list(procs)

    async def spawn(*_args, **_kwargs):
        return queue.pop(0)

    return SubprocessRelayRunner(timeout, spawn=spawn)


async def _until(condition, seconds=5.0):
    """Poll *condition* until it holds; fail after *seconds*."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + seconds
    while not condition():
        assert loop.time() < deadline, "condition not reached"
        await asyncio.sleep(0)


def _run(runner):
    return runner.run(["ssh", "src"], ["ssh", "dst"])


@pytest.mark.asyncio
async def test_bytes_reach_destination_and_are_counted():
    chunks = [b"a" * 10, b"b" * 20, b"c" * 5]
    stdin = _Writer()
    runner = _runner([FakeProc(out=chunks), FakeProc(stdin=stdin)])
    result = await _run(runner)
    assert stdin.data == b"".join(chunks)
    assert runner.bytes_relayed == 35
    assert stdin.closed
    assert (result.failed_leg, result.source_returncode, result.destination_returncode) == (None, 0, 0)
    assert RELAY_CHUNK_BYTES == 65536


@pytest.mark.asyncio
async def test_count_grows_per_chunk():
    seen = []
    stdin = _Writer()
    runner = _runner([FakeProc(out=[b"x" * 4, b"y" * 6]), FakeProc(stdin=stdin)])
    original = stdin.write

    def write(chunk):
        original(chunk)
        seen.append(runner.bytes_relayed)

    stdin.write = write
    await _run(runner)
    assert seen == [0, 4]  # each chunk is counted once it was drained
    assert runner.bytes_relayed == 10


@pytest.mark.asyncio
async def test_source_failure_kills_destination_and_keeps_stderr():
    stdin = _Writer()
    source = FakeProc(out=[b"abc"], err=[b"tar: boom"], code=2)
    destination = FakeProc(stdin=stdin)
    result = await _run(_runner([source, destination]))
    assert result.failed_leg == "source"
    assert result.source_returncode == 2
    assert "tar: boom" in result.source_stderr
    assert destination.killed
    assert not stdin.closed


@pytest.mark.asyncio
async def test_destination_write_error_kills_source():
    source = FakeProc(out=[b"abc", b"def"], hold_out=True, hang=True)
    destination = FakeProc(stdin=_Writer(error=BrokenPipeError()), err=[b"no space"], code=1)
    result = await _run(_runner([source, destination]))
    assert result.failed_leg == "destination"
    assert source.killed


@pytest.mark.asyncio
async def test_destination_exit_after_stream_fails_destination():
    destination = FakeProc(stdin=_Writer(), code=1, err=[b"denied"])
    result = await _run(_runner([FakeProc(out=[b"abc"]), destination]))
    assert result.failed_leg == "destination"
    assert result.destination_returncode == 1
    assert "denied" in result.destination_stderr


@pytest.mark.asyncio
async def test_destination_exiting_first_kills_source():
    source = FakeProc(out=[], hold_out=True, hang=True)
    destination = FakeProc(stdin=_Writer(), code=1)
    destination.returncode = 1
    destination.exited.set()
    destination.stdin.closed = True
    result = await _run(_runner([source, destination]))
    assert result.failed_leg == "destination"
    assert source.killed


@pytest.mark.asyncio
async def test_terminate_during_copy_kills_both():
    source = FakeProc(out=[b"abc"], hold_out=True, hang=True)
    stdin = _Writer()
    destination = FakeProc(stdin=stdin, hang=True)
    runner = _runner([source, destination])
    task = asyncio.ensure_future(_run(runner))
    await _until(lambda: stdin.data == b"abc")  # the stream is running
    runner.terminate()
    result = await asyncio.wait_for(task, 10)
    assert source.killed and destination.killed
    assert result.failed_leg is not None


@pytest.mark.asyncio
async def test_terminate_before_start_kills_both():
    source = FakeProc(out=[], hold_out=True, hang=True)
    destination = FakeProc(stdin=_Writer(), hang=True)
    runner = _runner([source, destination])
    runner.terminate()
    result = await asyncio.wait_for(_run(runner), 10)
    assert source.killed and destination.killed
    assert result.failed_leg is not None


@pytest.mark.asyncio
async def test_timeout_kills_both():
    source = FakeProc(out=[], hold_out=True, hang=True)
    destination = FakeProc(stdin=_Writer(), hang=True)
    result = await _run(_runner([source, destination], timeout=0.05))
    assert result.timed_out
    assert result.failed_leg == "destination"
    assert (result.source_returncode, result.destination_returncode) == (1, 1)
    assert "timed out after 0.05s" in result.destination_stderr
    assert "mcp.transfer_timeout_seconds" in result.destination_stderr
    assert source.killed and destination.killed


@pytest.mark.asyncio
async def test_cancel_kills_both():
    source = FakeProc(out=[], hold_out=True, hang=True)
    destination = FakeProc(stdin=_Writer(), hang=True)
    runner = _runner([source, destination])
    task = asyncio.ensure_future(_run(runner))
    await _until(lambda: runner._destination is destination)  # both processes started
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert source.killed and destination.killed


@pytest.mark.asyncio
async def test_no_file_is_written(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    await _run(_runner([FakeProc(out=[b"abc"]), FakeProc(stdin=_Writer())]))
    assert os.listdir(tmp_path) == []


@pytest.mark.asyncio
@pytest.mark.parametrize("destination_script", ["head -c 200000 >/dev/null; exit 2", "exec sleep 30"])
async def test_real_processes_do_not_hang_when_destination_stops_early(destination_script):
    """A killed source with unread output must not keep the runner waiting."""
    runner = SubprocessRelayRunner(timeout=2)
    source = ["sh", "-c", "head -c 40000000 /dev/zero"]
    destination = ["sh", "-c", destination_script]
    result = await asyncio.wait_for(runner.run(source, destination), timeout=20)
    assert result.failed_leg == "destination" or result.timed_out
