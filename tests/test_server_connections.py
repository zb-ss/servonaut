"""The per-server shared SSH connection pool (fake master and session, no ssh)."""
from __future__ import annotations

import asyncio
from subprocess import CalledProcessError
from types import SimpleNamespace

import pytest

from servonaut.config.schema import SSHConfig
from servonaut.services import server_connections as sc


class FakeMaster:
    instances: list = []
    open_error = None
    open_result = True

    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.is_open = False
        self.alive = True
        self.open_calls = 0
        self.close_calls = 0
        self.lost = 0
        FakeMaster.instances.append(self)

    async def open(self, build_argv):
        self.open_calls += 1
        self.argv = build_argv(["ControlMaster=yes"])
        if FakeMaster.open_error:
            raise FakeMaster.open_error
        self.is_open = FakeMaster.open_result
        return FakeMaster.open_result

    def socket_alive(self):
        return self.alive

    def mark_lost(self):
        self.lost += 1
        self.is_open = False

    def command_options(self):
        return ["ControlMaster=no", "ControlPath=/sock"]

    async def close(self, build_argv):
        self.close_calls += 1
        self.is_open = False


class FakeSession:
    def __init__(self):
        self.provider = None
        self.commands = []

    def set_shared_options(self, provider):
        self.provider = provider

    async def ensure_resolved(self):
        return None

    def build_command(self, remote_command, extra_options=()):
        shared = self.provider() if self.provider else []
        return ["ssh", *shared, *extra_options, remote_command or ""]

    def run(self, remote_command, *, binary=False, full_error=False, timeout=None):
        self.commands.append(self.build_command(remote_command))
        return "ok", None


@pytest.fixture
def pool(monkeypatch):
    FakeMaster.instances = []
    FakeMaster.open_error = None
    FakeMaster.open_result = True
    monkeypatch.setattr(sc, "ControlMaster", FakeMaster)
    monkeypatch.setattr(sc, "build_remote_session", lambda app, instance: FakeSession())
    monkeypatch.setattr(sc, "multiplexing_supported", lambda: True)
    monkeypatch.setattr(sc, "RemoteListing", lambda session, literal_paths=False: SimpleNamespace(session=session))
    config = SimpleNamespace(
        ssh=SSHConfig(shared_connection_persist_seconds=42, connect_timeout=9),
        memory=SimpleNamespace(ssh_control_socket_dir="/run/sv"),
    )
    app = SimpleNamespace(config_manager=SimpleNamespace(get=lambda: config))
    return sc.ServerConnectionPool(app)


INSTANCE = {"id": "i-1", "name": "web-1"}


def test_two_acquires_open_one_master(pool):
    async def go():
        first = await pool.acquire(INSTANCE)
        second = await pool.acquire(INSTANCE)
        assert first is second
        assert len(FakeMaster.instances) == 1 and FakeMaster.instances[0].open_calls == 1
        assert FakeMaster.instances[0].kwargs == {
            "persist_seconds": 42, "connect_timeout": 9, "socket_dir": "/run/sv",
        }
    asyncio.run(go())


def test_commands_reuse_the_master_and_release_closes_it(pool):
    async def go():
        conn = await pool.acquire(INSTANCE)
        await pool.acquire(INSTANCE)
        for _ in range(3):
            assert await conn.run("ls") == ("ok", None)
        master = FakeMaster.instances[0]
        assert master.open_calls == 1 and conn.shared
        assert all("ControlPath=/sock" in cmd for cmd in conn.session.commands)
        await pool.release("i-1")
        assert master.close_calls == 0
        await pool.release("i-1")
        assert master.close_calls == 1
        again = await pool.acquire(INSTANCE)
        assert again is not conn and len(FakeMaster.instances) == 2
    asyncio.run(go())


def test_unsupported_platform_runs_direct(pool, monkeypatch):
    monkeypatch.setattr(sc, "multiplexing_supported", lambda: False)

    async def go():
        conn = await pool.acquire(INSTANCE)
        await conn.run("ls")
        assert not conn.shared and FakeMaster.instances == []
        assert conn.session.commands == [["ssh", "ls"]]
        await pool.release("i-1")
    asyncio.run(go())


@pytest.mark.parametrize("failure", [
    CalledProcessError(255, "ssh"), asyncio.TimeoutError(), OSError("no ssh"), "refused",
])
def test_failing_open_falls_back(pool, failure):
    if failure == "refused":
        FakeMaster.open_result = False
    else:
        FakeMaster.open_error = failure

    async def go():
        conn = await pool.acquire(INSTANCE)
        await conn.run("ls")
        assert not conn.shared
        assert conn.session.commands == [["ssh", "ls"]]
    asyncio.run(go())


def test_vanished_socket_reopens_with_a_backoff(pool, monkeypatch):
    from servonaut.services import server_connections

    now = [1000.0]
    monkeypatch.setattr(server_connections.time, "monotonic", lambda: now[0])

    async def go():
        conn = await pool.acquire(INSTANCE)
        master = FakeMaster.instances[0]
        now[0] += conn._reopen_backoff + 1
        master.alive = False
        await conn.run("ls")
        assert master.lost == 1 and master.open_calls == 2
        master.alive = False
        await conn.run("ls")
        assert master.open_calls == 2  # too soon: no new login per command
        assert conn.session.commands[-1] == ["ssh", "ls"]
        now[0] += conn._reopen_backoff + 1
        master.alive = False
        await conn.run("ls")
        assert master.open_calls == 3  # a later idle expiry is reopened again
    asyncio.run(go())


def test_failed_acquire_does_not_leak_a_reference(pool, monkeypatch):
    def boom(app, instance):
        raise RuntimeError("no session")

    monkeypatch.setattr(sc, "build_remote_session", boom)

    async def go():
        with pytest.raises(RuntimeError):
            await pool.acquire(INSTANCE)
        assert pool._entries == {}
    asyncio.run(go())


def test_close_all_swallows_errors(pool):
    async def go():
        await pool.acquire(INSTANCE)
        await pool.acquire({"id": "i-2"})

        async def broken(build_argv):
            raise RuntimeError("boom")

        for master in FakeMaster.instances:
            master.close = broken
        await pool.close_all()
        assert pool._entries == {}
    asyncio.run(go())


def test_ssh_config_validation_falls_back():
    config = SSHConfig(shared_connection_persist_seconds=0, transfer_poll_seconds=float("nan"), transfer_concurrency=0)
    assert config.shared_connection_persist_seconds == 60
    assert config.transfer_poll_seconds == 1.0
    assert config.transfer_concurrency == 1
    assert SSHConfig(transfer_concurrency=3).transfer_concurrency == 3


def test_reopen_backoff_and_new_settings_are_validated():
    config = SSHConfig(
        shared_connection_reopen_backoff_seconds=0, remote_delete_timeout_seconds=float("inf"),
        transfer_unshared_poll_factor=0, transfer_failure_toast_window_seconds=-1,
    )
    assert config.shared_connection_reopen_backoff_seconds == 15.0
    assert config.remote_delete_timeout_seconds == 600.0
    assert config.transfer_unshared_poll_factor == 10
    assert config.transfer_failure_toast_window_seconds == 1.0
    assert SSHConfig(transfer_failure_toast_window_seconds=0).transfer_failure_toast_window_seconds == 0


def test_the_pool_passes_the_configured_reopen_backoff(pool):
    pool._app.config_manager.get().ssh.shared_connection_reopen_backoff_seconds = 33

    async def go():
        conn = await pool.acquire(INSTANCE)
        assert conn._reopen_backoff == 33
    asyncio.run(go())


def _refusing_session(reason):
    class Refusing(FakeSession):
        bw_key_reason = reason
        login_refused = False
        dropped = 0

        def drop_refused_key(self):
            self.dropped += 1

        def run(self, remote_command, **kw):
            from servonaut.services.remote_listing import _listing_error
            return "", _listing_error("deploy@web-1: Permission denied (publickey).", 255)

    return Refusing()


def test_login_refusal_on_the_first_command_is_classified_like_a_listing():
    from servonaut.services.bw_key_notice import bw_key_notice

    session = _refusing_session("locked")
    conn = sc.ServerConnection(session)

    async def go():
        return await conn.run("pwd")

    _out, error = asyncio.run(go())
    assert session.login_refused and session.dropped == 1
    assert error == bw_key_notice("locked") and error.returncode == 255


def test_login_refusal_without_a_key_reason_keeps_ssh_text_but_flags_it():
    session = _refusing_session(None)
    conn = sc.ServerConnection(session)
    _out, error = asyncio.run(conn.run("pwd"))
    assert "Permission denied" in error and session.login_refused and session.dropped == 1


def test_a_cancelled_open_closes_the_half_open_master_and_gives_back_the_reference(pool):
    gate = asyncio.Event()
    original = FakeMaster.open

    async def slow_open(self, build_argv):
        await gate.wait()
        return await original(self, build_argv)

    async def go():
        FakeMaster.open = slow_open
        try:
            task = asyncio.ensure_future(pool.acquire(INSTANCE))
            await asyncio.sleep(0.05)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        finally:
            FakeMaster.open = original
        assert FakeMaster.instances[0].close_calls == 1
        assert pool._entries == {}
    asyncio.run(go())


def test_a_caller_cancelled_at_the_lock_gives_its_reference_back(pool):
    async def go():
        conn = await pool.acquire(INSTANCE)
        entry = pool._entries["i-1"]
        await entry.lock.acquire()
        task = asyncio.ensure_future(pool.acquire(INSTANCE))
        await asyncio.sleep(0.02)
        assert entry.refs == 2
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        entry.lock.release()
        assert entry.refs == 1 and conn is entry.connection
    asyncio.run(go())
