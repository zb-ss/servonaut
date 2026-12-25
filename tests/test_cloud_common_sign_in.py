"""The sign-in thread that callers share."""

from __future__ import annotations

import asyncio
import os
import subprocess
import sys
import threading

import pytest

from servonaut.services.cloud_common.sign_in_thread import (
    SharedSignIn,
    SignInInterrupted,
    SignInTimeout,
)

TIMEOUT = 10.0
THREAD = "test-sign-in"


class Library:
    """A sign-in that returns ``session-<n>`` once its gate is open."""

    def __init__(self, *, held: bool = False) -> None:
        self.gates: list = []
        self.previous: list = []
        self.errors: dict = {}
        self.held = held
        self.started = threading.Semaphore(0)
        self.running = 0
        self.most_at_once = 0

    def __call__(self, previous):
        self.previous.append(previous)
        number = len(self.previous)
        gate = threading.Event()
        if not self.held:
            gate.set()
        self.gates.append(gate)
        self.running += 1
        self.most_at_once = max(self.most_at_once, self.running)
        self.started.release()
        try:
            assert gate.wait(TIMEOUT)
            if number in self.errors:
                raise self.errors[number]
            return f"session-{number}"
        finally:
            self.running -= 1

    async def wait_started(self) -> None:
        # Off the event loop: a blocked loop would keep the caller from starting it.
        assert await asyncio.to_thread(self.started.acquire, True, TIMEOUT)


def shared(library, *, timeout: float = TIMEOUT, is_valid=lambda session: True) -> SharedSignIn:
    return SharedSignIn(library, is_valid=is_valid, timeout_seconds=timeout, thread_name=THREAD)


def sign_in_threads() -> list:
    return [thread for thread in threading.enumerate() if thread.name == THREAD]


async def waiting_for(library, sign_in, count: int = 1) -> list:
    """*count* callers, once the sign-in they wait for runs."""
    tasks = [asyncio.create_task(sign_in.session()) for _ in range(count)]
    await library.wait_started()
    await asyncio.sleep(0.05)
    return tasks


def test_callers_share_one_sign_in() -> None:
    library = Library(held=True)
    sign_in = shared(library)

    async def run() -> list:
        tasks = await waiting_for(library, sign_in, 5)
        library.gates[0].set()
        return await asyncio.gather(*tasks)

    assert asyncio.run(run()) == ["session-1"] * 5
    assert library.previous == [None]


def test_a_valid_session_is_kept_and_an_invalid_one_is_handed_back() -> None:
    library = Library()
    stale: set = set()
    sign_in = shared(library, is_valid=lambda session: session not in stale)

    assert asyncio.run(sign_in.session()) == "session-1"
    assert asyncio.run(sign_in.session()) == "session-1"
    stale.add("session-1")

    assert asyncio.run(sign_in.session()) == "session-2"
    assert library.previous == [None, "session-1"]


def test_forget_signs_in_again_from_nothing() -> None:
    library = Library()
    sign_in = shared(library)
    asyncio.run(sign_in.session())

    sign_in.forget()

    assert asyncio.run(sign_in.session()) == "session-2"
    assert library.previous == [None, None]


def test_an_error_reaches_every_caller_and_drops_the_session() -> None:
    library = Library(held=True)
    library.errors[1] = ValueError("refused")
    sign_in = shared(library)

    async def run() -> list:
        tasks = await waiting_for(library, sign_in, 3)
        library.gates[0].set()
        return await asyncio.gather(*tasks, return_exceptions=True)

    assert [str(error) for error in asyncio.run(run())] == ["refused"] * 3
    library.held = False
    assert asyncio.run(sign_in.session()) == "session-2"
    assert library.previous == [None, None]


def test_a_sign_in_older_than_forget_is_neither_kept_nor_handed_to_newer_callers() -> None:
    library = Library(held=True)
    sign_in = shared(library)

    async def run() -> tuple:
        older = await waiting_for(library, sign_in)
        sign_in.forget()
        newer = asyncio.create_task(sign_in.session())
        await asyncio.sleep(0.05)
        assert len(library.previous) == 1  # never two at once
        library.gates[0].set()
        first = await older[0]
        await library.wait_started()
        library.gates[1].set()
        return first, await newer

    assert asyncio.run(run()) == ("session-1", "session-2")
    assert asyncio.run(sign_in.session()) == "session-2"
    assert library.most_at_once == 1


def test_the_result_of_an_older_sign_in_is_not_stored() -> None:
    library = Library(held=True)
    sign_in = shared(library)

    async def run() -> str:
        tasks = await waiting_for(library, sign_in)
        sign_in.forget()
        library.gates[0].set()
        return await tasks[0]

    assert asyncio.run(run()) == "session-1"
    library.held = False
    assert asyncio.run(sign_in.session()) == "session-2"


def test_a_cancelled_caller_does_not_cancel_the_sign_in_of_the_others() -> None:
    library = Library(held=True)
    sign_in = shared(library)

    async def run() -> str:
        leaving, staying = await waiting_for(library, sign_in, 2)
        leaving.cancel()
        with pytest.raises(asyncio.CancelledError):
            await leaving
        library.gates[0].set()
        return await staying

    assert asyncio.run(run()) == "session-1"
    assert len(library.previous) == 1


def test_a_hanging_sign_in_times_out_and_holds_one_thread() -> None:
    library = Library(held=True)
    sign_in = shared(library, timeout=0.05)
    before = len(sign_in_threads())

    try:
        # Each call has its own event loop, as separate commands have.
        for _ in range(2):
            with pytest.raises(SignInTimeout):
                asyncio.run(sign_in.session())
        running = sign_in_threads()
        assert len(running) == before + 1
        assert all(thread.daemon for thread in running)
    finally:
        library.gates[0].set()
    for thread in sign_in_threads():
        thread.join(TIMEOUT)

    assert asyncio.run(sign_in.session()) == "session-1"
    assert len(library.previous) == 1


def test_a_timeout_raised_by_the_library_is_not_called_the_callers() -> None:
    library = Library()
    library.errors[1] = TimeoutError("the library's own")

    with pytest.raises(TimeoutError, match="the library's own"):
        asyncio.run(shared(library).session())


def test_a_sign_in_that_dies_does_not_block_the_next_one(monkeypatch) -> None:
    class Stop(BaseException):
        pass

    escaped: list = []
    monkeypatch.setattr(threading, "excepthook", lambda args: escaped.append(args.exc_type))
    library = Library()
    library.errors[1] = Stop()
    sign_in = shared(library)

    with pytest.raises(SignInInterrupted):
        asyncio.run(sign_in.session())
    for thread in sign_in_threads():
        thread.join(TIMEOUT)

    assert escaped == [Stop]
    assert asyncio.run(sign_in.session()) == "session-2"


def test_the_sign_in_does_not_use_the_loops_executor(monkeypatch) -> None:
    sign_in = shared(Library())

    async def run() -> str:
        def refuse(*args):
            raise AssertionError("the sign-in used the default executor")

        monkeypatch.setattr(asyncio.get_running_loop(), "run_in_executor", refuse)
        return await sign_in.session()

    assert asyncio.run(run()) == "session-1"


def test_the_program_can_quit_while_a_sign_in_hangs() -> None:
    script = """
import asyncio, threading
from servonaut.services.cloud_common.sign_in_thread import SharedSignIn, SignInTimeout

sign_in = SharedSignIn(
    lambda previous: threading.Event().wait(), is_valid=bool,
    timeout_seconds=0.05, thread_name="hanging",
)
try:
    asyncio.run(sign_in.session())
except SignInTimeout:
    print("timed out")
"""
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(sys.path))

    result = subprocess.run(
        [sys.executable, "-c", script], env=env, capture_output=True, text=True,
        check=True, timeout=30,
    )

    assert result.stdout.strip() == "timed out"
