"""StreamController: process + reader thread + bounded buffer."""

import subprocess
import sys
import time

from servonaut.services import ssh_stream
from servonaut.services.ssh_stream import StreamController


def _py(code):
    return [sys.executable, "-u", "-c", code]


def _collect(controller, timeout=10.0):
    lines = []
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        batch = controller.drain(100)
        lines.extend(batch.lines)
        if batch.ended:
            return lines, True
        time.sleep(0.02)
    return lines, False


def _wait(predicate, timeout=10.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return False


def test_constants():
    assert ssh_stream.FLUSH_INTERVAL == 0.10
    assert ssh_stream.MAX_LINES_PER_FLUSH == 10


def test_lines_in_order_scrubbed_and_exit_code():
    controller = StreamController(
        _py("print('a 1.2.3.4'); print('b'); import sys; sys.exit(3)"),
        scrub=lambda text: text.replace("1.2.3.4", "x.x.x.x"),
    )
    controller.start()
    lines, ended = _collect(controller)
    assert ended
    assert lines == ["a x.x.x.x", "b"]
    assert controller.returncode == 3
    assert controller.duration is not None and controller.duration >= 0
    assert controller.running is False
    assert controller.stopped_by_user is False
    frozen = controller.duration
    time.sleep(0.05)
    assert controller.duration == frozen
    controller.stop()


def test_stderr_is_captured_and_scrubbed():
    controller = StreamController(
        _py("import sys; print('out'); print('err 9.9.9.9', file=sys.stderr)"),
        scrub=lambda text: text.replace("9.9.9.9", "host"),
    )
    controller.start()
    lines, ended = _collect(controller)
    assert ended and lines == ["out"]
    assert "err host" in controller.stderr_text
    assert "9.9.9.9" not in controller.stderr_text


def test_invalid_utf8_is_replaced():
    controller = StreamController(
        _py("import sys; sys.stdout.buffer.write(b'ok \\xff\\n'); sys.stdout.flush()"),
    )
    controller.start()
    lines, ended = _collect(controller)
    assert ended
    assert lines == ["ok �"]


def test_pause_holds_lines_and_resume_releases():
    controller = StreamController(_py("print('one'); print('two')"))
    controller.start()
    controller.pause()
    assert controller.paused
    assert _wait(lambda: controller._eof)
    batch = controller.drain(10)
    assert batch.lines == [] and batch.ended is False
    controller.resume()
    batch = controller.drain(10)
    assert batch.lines == ["one", "two"]
    assert batch.ended is True


def test_drain_respects_max_lines():
    controller = StreamController(_py("[print(i) for i in range(5)]"))
    controller.start()
    assert _wait(lambda: controller._eof)
    first = controller.drain(2)
    assert first.lines == ["0", "1"] and first.ended is False
    rest = controller.drain(10)
    assert rest.lines == ["2", "3", "4"] and rest.ended is True


def test_stop_terminates_never_ending_process_and_joins_thread():
    spawned = []

    def spawn(*args, **kwargs):
        process = subprocess.Popen(*args, **kwargs)
        spawned.append(process)
        return process

    controller = StreamController(
        _py("import time\nwhile True:\n print('tick'); time.sleep(0.05)"),
        spawn=spawn,
    )
    controller.start()
    assert _wait(lambda: controller.drain(1).lines)
    controller.stop()
    assert spawned[0].poll() is not None
    assert controller._reader is not None and not controller._reader.is_alive()
    assert controller.stopped_by_user is True
    assert controller.running is False
    assert controller.returncode is None
    assert controller.drain(10).ended is True


def test_stop_is_idempotent_and_safe_before_start():
    controller = StreamController(_py("print('x')"))
    controller.stop()
    controller.stop()
    controller.start()  # a stopped controller never spawns
    assert controller._process is None

    other = StreamController(_py("import time; time.sleep(30)"))
    other.start()
    other.stop()
    other.stop()


class _StubbornProcess:
    """Ignores terminate(); only kill() ends it."""

    def __init__(self):
        self.killed = False
        self.terminated = False
        self.stdout = _Pipe(self)
        self.stderr = _Pipe(self, always_empty=True)
        self.stdin = None
        self.returncode = None

    def poll(self):
        return self.returncode

    def terminate(self):
        self.terminated = True

    def kill(self):
        self.killed = True
        self.returncode = -9

    def wait(self, timeout=None):
        if self.returncode is None:
            if timeout is None:
                raise AssertionError("wait without timeout would hang")
            time.sleep(min(timeout, 0.05))
            if self.returncode is None:
                raise subprocess.TimeoutExpired("stubborn", timeout)
        return self.returncode


class _Pipe:
    def __init__(self, process, always_empty=False):
        self._process = process
        self._empty = always_empty

    def readline(self):
        while not self._empty and not self._process.killed:
            time.sleep(0.01)
        return b""

    def close(self):
        pass


def test_process_ignoring_terminate_is_killed():
    process = _StubbornProcess()
    controller = StreamController(["ssh", "web-1"], spawn=lambda *a, **k: process)
    controller.start()
    controller.stop(timeout=0.1)
    assert process.terminated and process.killed
    assert not controller._reader.is_alive()


def test_buffer_bound_drops_oldest_lines():
    controller = StreamController(
        _py("[print(i) for i in range(20)]"), max_buffered_lines=5,
    )
    controller.start()
    controller.pause()
    assert _wait(lambda: controller._eof)
    controller.resume()
    batch = controller.drain(100)
    assert batch.lines == [str(i) for i in range(15, 20)]
    assert controller.dropped == 15


def test_spawn_failure_ends_stream_with_message():
    def spawn(*args, **kwargs):
        raise FileNotFoundError("no such program")

    controller = StreamController(["nonexistent"], spawn=spawn)
    controller.start()
    batch = controller.drain(10)
    assert batch.ended is True
    assert "Error starting stream" in controller.stderr_text
    controller.stop()


def test_stderr_lines_stream_separately_from_stdout():
    controller = StreamController(_py("import sys; print('out'); print('bad', file=sys.stderr)"))
    controller.start()
    out, errors, ended = [], [], False
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and not ended:
        batch = controller.drain(100)
        out.extend(batch.lines)
        errors.extend(batch.errors)
        ended = batch.ended
        time.sleep(0.02)
    assert ended and out == ["out"] and errors == ["bad"]
