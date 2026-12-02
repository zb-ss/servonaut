"""RemoteSession: command building, shared options, re-resolution and refused keys."""
from __future__ import annotations

import os
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from servonaut.services.remote_session import (
    RemoteSession, build_remote_session, resolve_login_username,
)


def _connection_service(extra=None):
    service = MagicMock()
    service.resolve_profile.return_value = None
    service.get_target_host.return_value = "192.0.2.10"
    service.get_target_port.return_value = 2222
    service.get_extra_options.return_value = list(extra or ["-o", "ConnectTimeout=5"])
    service.get_proxy_args.return_value = []
    return service


def _ssh():
    ssh = MagicMock()
    ssh.get_key_path.return_value = "/keys/web1"
    ssh.discover_key.return_value = None
    ssh.build_ssh_command.side_effect = lambda **kw: ["ssh", kw["host"], kw["remote_command"]]
    return ssh


def _session(app=None, **kwargs) -> RemoteSession:
    instance = {"id": "i-1", "name": "web-1", "public_ip": "192.0.2.10"}
    return RemoteSession(
        instance=instance, ssh_service=_ssh(), connection_service=_connection_service(),
        username="deploy", app_getter=lambda: app or SimpleNamespace(), **kwargs,
    )


def test_build_command_matches_what_the_tree_always_built():
    session = _session()
    session.build_command("ls -la /srv")
    kwargs = session.ssh_service.build_ssh_command.call_args.kwargs
    assert kwargs == {
        "host": "192.0.2.10", "username": "deploy", "key_path": "/keys/web1",
        "remote_command": "ls -la /srv", "proxy_args": [], "port": 2222,
        "extra_options": ["-o", "ConnectTimeout=5"],
    }


def test_shared_options_and_extra_options_are_appended_in_order():
    session = _session()
    session.set_shared_options(lambda: ["-o", "ControlPath=/tmp/c"])
    session.build_command("true", extra_options=["-q"])
    options = session.ssh_service.build_ssh_command.call_args.kwargs["extra_options"]
    assert options == ["-o", "ConnectTimeout=5", "-o", "ControlPath=/tmp/c", "-q"]
    session.set_shared_options(None)
    session.build_command("true")
    options = session.ssh_service.build_ssh_command.call_args.kwargs["extra_options"]
    assert options == ["-o", "ConnectTimeout=5"]


def test_connection_options_override_the_resolved_connection():
    session = _session(connection_options={
        "host": "9.9.9.9", "username": "ops", "key_path": "/k", "port": 22,
        "proxy_args": ["-J", "bastion"], "extra_options": ["-v"], "identity_agent": "/agent",
    })
    session.build_command("true")
    kwargs = session.ssh_service.build_ssh_command.call_args.kwargs
    assert (kwargs["host"], kwargs["username"], kwargs["key_path"]) == ("9.9.9.9", "ops", "/k")
    assert kwargs["proxy_args"] == ["-J", "bastion"] and kwargs["extra_options"] == ["-v"]
    assert kwargs["identity_agent"] == "/agent"


def test_default_timeout_comes_from_the_ssh_config():
    from servonaut.config.schema import SSHConfig
    assert _session().connection_timeout == SSHConfig().connect_timeout + SSHConfig().listing_allowance_seconds
    assert _session(connection_timeout=7).connection_timeout == 7


def test_should_resolve_again_rules(tmp_path, monkeypatch):
    session = _session()
    assert session.should_resolve_again() is False  # nothing resolved yet
    session._base_conn = {}
    assert session.should_resolve_again() is False
    session.bw_key_reason = "BwSessionMissingError"
    session.login_refused = True
    assert session.should_resolve_again() is True
    session.bw_key_reason = None
    assert session.should_resolve_again() is False
    monkeypatch.setattr("servonaut.services.remote_session.uses_bw_key", lambda resolved: True)
    session.key_path = str(tmp_path / "missing")
    session.login_refused = False
    assert session.should_resolve_again() is True  # the Bitwarden key file is gone
    present = tmp_path / "key"
    present.write_text("x")
    session.key_path = str(present)
    assert session.should_resolve_again() is False
    session.login_refused = True
    assert session.should_resolve_again() is True


def test_refused_bitwarden_key_is_dropped_so_it_is_read_again():
    provider = MagicMock()
    session = _session(app=SimpleNamespace(bw_ssh_keys=provider))
    session.resolved = {"key_path": "/tmp/bw"}
    session.drop_refused_key()
    provider.key_refused.assert_called_once_with({"key_path": "/tmp/bw"})
    _session(app=SimpleNamespace()).drop_refused_key()  # no provider: nothing to do


def test_run_returns_stdout_and_a_returncode_carrying_error(monkeypatch):
    session = _session()
    results = iter([
        SimpleNamespace(returncode=0, stdout="ok", stderr=""),
        SimpleNamespace(
            returncode=255, stdout="", stderr="Warning: x\nline one\nssh: refused",
        ),
    ])
    monkeypatch.setattr("servonaut.services.remote_session.run_ssh", lambda *a, **k: next(results))
    assert session.run("true") == ("ok", None)
    _, error = session.run("true")
    assert str(error) == "ssh: refused" and error.returncode == 255
    results = iter([SimpleNamespace(
        returncode=1, stdout="", stderr="Warning: x\nline one\nline two",
    )])
    _, error = session.run("true", full_error=True)
    assert str(error) == "line one\nline two"


def test_run_reads_bytes_when_binary_and_reports_timeouts(monkeypatch):
    seen = {}

    def fake(cmd, **kwargs):
        seen.update(kwargs)
        return SimpleNamespace(returncode=0, stdout=b"a\xff", stderr=b"")

    monkeypatch.setattr("servonaut.services.remote_session.run_ssh", fake)
    stdout, error = _session().run("true", binary=True, timeout=3)
    assert error is None and stdout == "a\udcff"
    assert seen["text"] is False and seen["timeout"] == 3

    import subprocess

    def timeout(*a, **k):
        raise subprocess.TimeoutExpired("ssh", 1)

    monkeypatch.setattr("servonaut.services.remote_session.run_ssh", timeout)
    assert _session().run("true") == ("", "Connection timed out")


def test_resolve_login_username_rules():
    config = SimpleNamespace(default_username="ec2-user")
    connection = MagicMock()
    connection.resolve_profile.return_value = None
    app = SimpleNamespace(
        config_manager=SimpleNamespace(get=lambda: config), connection_service=connection,
    )
    assert resolve_login_username(app, {"is_custom": True, "username": "ops"}) == "ops"
    assert resolve_login_username(app, {"is_custom": True}) == "root"
    assert resolve_login_username(app, {"id": "i-1"}) == "ec2-user"
    connection.resolve_profile.return_value = SimpleNamespace(username="admin")
    assert resolve_login_username(app, {"id": "i-1"}) == "admin"


def test_build_remote_session_carries_username_and_timeout():
    config = SimpleNamespace(
        default_username="ec2-user",
        ssh=SimpleNamespace(connect_timeout=10, listing_allowance_seconds=5),
    )
    app = SimpleNamespace(
        config_manager=SimpleNamespace(get=lambda: config),
        connection_service=_connection_service(), ssh_service=_ssh(),
    )
    session = build_remote_session(app, {"id": "custom-1", "is_custom": True, "username": "ops", "ssh_key": "/k"})
    assert (session.username, session.connection_timeout, session.key_path) == ("ops", 15, "/k")
    assert session.app is app
