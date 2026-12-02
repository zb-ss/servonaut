"""Bitwarden keys on the Console Run and log tabs and on quick connect.

Without a Bitwarden ref every screen builds the ssh command it builds today;
with a readable key it uses the key file; the Bitwarden cause is shown only
when ssh then refuses the login.
"""
from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from servonaut.screens.console import ConsoleScreen
from servonaut.screens.instance_list import InstanceListScreen
from servonaut.services.log_viewer_service import LogViewerService
from servonaut.services.ssh_credentials import VaultLeaseCache
from servonaut.utils.ssh_names import SSHRefusal
from tests._bw_fixtures import key_provider, no_ref_provider, unavailable_provider
from tests.test_ssh_host_keys import _run_stream, _ssh_popen

BW_KEY = "/tmp/bw-test"
LOCKED = (
    "Bitwarden is locked, so this server's Bitwarden key was not used. "
    "Unlock it under Settings > Bitwarden SSH and retry."
)
REFUSED = "deploy@web-1: Permission denied (publickey)."

OWN = {
    "id": "i-abc123", "name": "web-1", "provider": "aws", "public_ip": "192.0.2.10",
    "private_ip": "10.0.0.5", "region": "eu-west-2", "key_name": "prod-key",
}
KEY_FILE = "/home/user/.ssh/prod-key.pem"
CONN = {
    "host": "192.0.2.10", "username": "ec2-user", "key_path": KEY_FILE,
    "proxy_args": ["-J", "jump"], "port": 2222, "extra_options": ["-o", "ConnectTimeout=5"],
}
KWARGS = (
    "host", "username", "key_path", "proxy_args", "port", "extra_options",
    "identity_agent", "identity_file", "certificate_file", "known_hosts_file",
)


def _lease(tmp_path, certificate=False):
    agent = tmp_path / "agent.sock"
    agent.touch()
    return SimpleNamespace(
        source="vault", identity_agent=str(agent), identity_file=str(tmp_path / "key.pub"),
        certificate_path=str(tmp_path / "cert.pub") if certificate else None,
        known_hosts_path=str(tmp_path / "known_hosts"),
        login_user="deploy", target_host="192.0.2.10", target_port=22,
    )


def _runtime(lease):
    runtime = MagicMock()
    runtime.agent_key_ttl_seconds = 3600
    runtime.resolve_ssh = AsyncMock(return_value=lease)
    return runtime


@pytest.fixture(params=["local_key", "no_key", "vault_lease", "ca_lease"])
def scenario(request, tmp_path):
    """(conn, vault runtime) for one connection type."""
    conn = dict(CONN)
    runtime = None
    if request.param == "no_key":
        conn["key_path"] = None
    elif request.param == "vault_lease":
        runtime = _runtime(_lease(tmp_path))
    elif request.param == "ca_lease":
        runtime = _runtime(_lease(tmp_path, certificate=True))
        conn["key_path"] = None
    return conn, runtime


def _app(runtime=None, provider=None):
    app = MagicMock(spec=[])
    app.demo_mode = False
    app.redaction_service = None
    app.instances = [OWN]
    app.vault_command_service = runtime
    app.vault_lease_cache = VaultLeaseCache()
    app.connection_service = MagicMock(resolve_profile=MagicMock(return_value=None))
    app.ssh_service = MagicMock()
    app.ssh_service.get_key_path.return_value = None
    app.ssh_service.discover_key.return_value = None
    app.ssh_service.build_ssh_command.return_value = ["ssh"]
    app.terminal_service = MagicMock()
    app.terminal_service.launch_ssh_in_terminal.return_value = True
    app.notify = MagicMock()
    if provider is not None:
        app.bw_ssh_keys = provider
    return app


def _with_app(obj, app):
    return patch.object(type(obj), "app", new_callable=lambda: property(lambda self: app))


def _built(app) -> dict:
    kwargs = app.ssh_service.build_ssh_command.call_args.kwargs
    return {name: kwargs.get(name) for name in KWARGS}


# --- the three callers -----------------------------------------------------

def _console(conn):
    screen = ConsoleScreen(dict(OWN))
    screen._connection = dict(OWN)
    screen._host, screen._username, screen._key_path = conn["host"], conn["username"], conn["key_path"]
    screen._proxy_args, screen._port, screen._extra_options = conn["proxy_args"], conn["port"], conn["extra_options"]
    return screen


def _run_console(conn, app) -> ConsoleScreen:
    screen = _console(conn)
    with _with_app(screen, app):
        asyncio.run(screen._build_run_argv("uptime"))
    return screen


def _run_quick_connect(conn, app) -> None:
    screen = object.__new__(InstanceListScreen)
    with _with_app(screen, app), patch.object(screen, "_maybe_show_memory_prompt"), \
            patch.object(screen, "_maybe_pull_annotations"):
        asyncio.run(screen._launch_ssh(dict(OWN), dict(OWN), {**conn, "profile": None}))


def _log_service(runtime, provider, conn):
    config = MagicMock()
    config.get.return_value = SimpleNamespace(default_username="ec2-user", log_viewer_tail_lines=100)
    service = LogViewerService(config)
    service.set_vault_runtime(runtime, VaultLeaseCache())
    if provider is not None:
        service.set_bw_keys(provider)
    connection_service = MagicMock(resolve_profile=MagicMock(return_value=None))
    connection_service.get_target_host.return_value = conn["host"]
    connection_service.get_proxy_args.return_value = []
    connection_service.get_extra_options.return_value = conn["extra_options"]
    return service, connection_service


def _run_log_tab(conn, runtime, provider):
    service, connection_service = _log_service(runtime, provider, conn)
    app = _app(runtime)
    app.log_viewer_service = service
    app.connection_service = connection_service
    app.config_manager = service._config_manager
    app.ssh_service.get_key_path.return_value = conn["key_path"]
    app.ssh_service.discover_key.return_value = conn["key_path"]
    app.ssh_service.build_ssh_command.side_effect = SSHRefusal("stop here")
    screen = ConsoleScreen(dict(OWN))
    screen.notify = MagicMock()
    with _with_app(screen, app):
        asyncio.run(screen._start_log_stream(MagicMock(), "/var/log/syslog"))
    return screen, app


class TestUnchangedWithoutARef:
    def test_console_run(self, scenario):
        conn, runtime = scenario
        plain = _app(runtime)
        with_provider = _app(runtime, no_ref_provider())
        _run_console(conn, plain)
        _run_console(conn, with_provider)
        assert _built(plain) == _built(with_provider)
        assert not hasattr(plain, "bw_ssh_keys")

    def test_quick_connect(self, scenario):
        conn, runtime = scenario
        plain = _app(runtime)
        with_provider = _app(runtime, no_ref_provider())
        with_empty_refs = _app(runtime)
        with_empty_refs.bw_ssh_config_service = SimpleNamespace(
            get_personal_instance_ref=AsyncMock(return_value=None),
        )
        _run_quick_connect(conn, plain)
        _run_quick_connect(conn, with_provider)
        _run_quick_connect(conn, with_empty_refs)
        assert _built(plain) == _built(with_provider) == _built(with_empty_refs)

    def test_log_tab(self, scenario):
        conn, runtime = scenario
        _, plain = _run_log_tab(conn, runtime, None)
        _, with_provider = _run_log_tab(conn, runtime, no_ref_provider())
        assert _built(plain) == _built(with_provider)


# --- a readable Bitwarden key ------------------------------------------------

class TestBitwardenKey:
    def test_console_run_uses_the_key(self):
        app = _app(None, key_provider(BW_KEY))
        _run_console(CONN, app)
        assert _built(app)["key_path"] == BW_KEY

    def test_quick_connect_uses_the_key(self):
        app = _app(None)
        app.bw_ssh_config_service = SimpleNamespace(
            get_personal_instance_ref=AsyncMock(
                return_value={
                    "ssh_credential_provider": "bitwarden_pm",
                    "ssh_credential_ref": {"item_id": "33333333-3333-4333-8333-333333333333"},
                }
            )
        )
        with patch("servonaut.services.bw_resolver.BwResolver.resolve_ssh_key", return_value="KEY\n"), \
                patch("servonaut.utils.ephemeral_key.persistent_bw_ssh_key", return_value=BW_KEY):
            _run_quick_connect(CONN, app)
        assert _built(app)["key_path"] == BW_KEY

    def test_log_tab_uses_the_key(self):
        _, app = _run_log_tab(CONN, None, key_provider(BW_KEY))
        assert _built(app)["key_path"] == BW_KEY

    @pytest.mark.parametrize("run", ["console", "quick"])
    def test_a_vault_lease_wins(self, tmp_path, run):
        lease = _lease(tmp_path)
        app = _app(_runtime(lease), key_provider(BW_KEY))
        if run == "console":
            _run_console(CONN, app)
        else:
            app.bw_ssh_config_service = SimpleNamespace(
                get_personal_instance_ref=AsyncMock(
                    return_value={
                        "ssh_credential_provider": "bitwarden_pm",
                        "ssh_credential_ref": {"item_id": "33333333-3333-4333-8333-333333333333"},
                    }
                )
            )
            _run_quick_connect(CONN, app)
        built = _built(app)
        assert built["identity_agent"] == lease.identity_agent
        assert built["key_path"] != BW_KEY

    def test_log_tab_vault_lease_wins(self, tmp_path):
        lease = _lease(tmp_path)
        _, app = _run_log_tab(CONN, _runtime(lease), key_provider(BW_KEY))
        assert _built(app)["identity_agent"] == lease.identity_agent
        assert _built(app)["key_path"] != BW_KEY


# --- Run tab: the cause, only when ssh refuses ----------------------------

def _run_ssh(reason, log, returncode):
    """Run a command whose ssh logs *log*; return the screen and what its tab shows."""
    screen = ConsoleScreen(dict(OWN))
    screen._bw_key_reason = reason
    pane = MagicMock()
    popen = _ssh_popen(log + "\n" if log else "", returncode)
    controller, seen = _run_stream(popen, ["ssh", "deploy@web-1", "uptime"])
    try:
        with _with_app(screen, _app()):
            screen._report_stderr(pane, controller, returncode, bool(seen))
    finally:
        controller.stop()
    return screen, pane


def _shown(pane) -> list[str]:
    return [call.args[0] for call in pane.write_line.call_args_list]


class TestRunNotice:
    def test_refused_login_names_the_bitwarden_cause(self):
        _, pane = _run_ssh("BwSessionMissingError", REFUSED, 255)
        assert LOCKED in _shown(pane)

    def test_a_working_connection_shows_nothing(self):
        _, pane = _run_ssh("BwSessionMissingError", "", 0)
        assert not any("Bitwarden" in line for line in _shown(pane))

    def test_without_a_reason_a_refusal_is_as_today(self):
        _, pane = _run_ssh(None, REFUSED, 255)
        assert not any("Bitwarden" in line for line in _shown(pane))
        assert REFUSED in _shown(pane)


# --- log tab: the notice follows the end of the stream -----------------------

def _log_end(reason, stderr):
    screen = ConsoleScreen({"name": "web-1"})
    screen._bw_key_reason = reason
    pane = MagicMock()
    controller = SimpleNamespace(diagnostics="", stderr_text=stderr)
    with _with_app(screen, _app()):
        screen._finish_log(pane, controller, False)
    return _shown(pane)


class TestLogTabNotice:
    def test_notice_follows_the_ssh_error_line(self):
        lines = _log_end("BwSessionMissingError", "deploy@web-1: Permission denied (publickey).")
        assert lines[0].startswith("SSH error:")
        assert lines[1] == LOCKED

    def test_no_notice_when_the_stream_works(self):
        assert not any("Bitwarden" in str(line) for line in _log_end("BwSessionMissingError", ""))

    def test_no_notice_without_a_reason(self):
        assert not any("Bitwarden" in str(line) for line in _log_end(None, "Permission denied (publickey)."))

    def test_start_stream_keeps_the_reason(self):
        screen, _ = _run_log_tab(CONN, None, unavailable_provider())
        assert screen._bw_key_reason == "BwSessionMissingError"


# --- quick connect with a locked Bitwarden vault ------------------------------

def test_quick_connect_with_locked_bitwarden_notifies_and_stops():
    from servonaut.services.bw_resolver import BwSessionMissingError

    app = _app()
    app.bw_ssh_config_service = SimpleNamespace(
        get_personal_instance_ref=AsyncMock(
            return_value={
                "ssh_credential_provider": "bitwarden_pm",
                "ssh_credential_ref": {"item_id": "33333333-3333-4333-8333-333333333333"},
            }
        )
    )
    with patch(
        "servonaut.services.bw_resolver.BwResolver.resolve_ssh_key",
        side_effect=BwSessionMissingError("locked"),
    ):
        _run_quick_connect(CONN, app)
    app.terminal_service.launch_ssh_in_terminal.assert_not_called()
    assert app.notify.call_args.args[0] == (
        "Bitwarden vault is locked. Run 'bw unlock' and export BW_SESSION, then retry."
    )
    assert app.notify.call_args.kwargs.get("severity") == "error"


# --- the Run tab's next command after unlocking --------------------------------

def _apply_console(screen, app) -> None:
    with _with_app(screen, app):
        asyncio.run(screen._apply_vault())


def _refuse_in_console(screen, app) -> None:
    """ssh refuses the Run tab's next command (its private log says so)."""
    pane = MagicMock()
    controller, seen = _run_stream(_ssh_popen(REFUSED + "\n", 255), ["ssh", "deploy@web-1", "uptime"])
    try:
        with _with_app(screen, app):
            screen._report_stderr(pane, controller, 255, bool(seen))
    finally:
        controller.stop()


def _bw_key_provider(key_path):
    provider = key_provider(key_path)

    async def apply(conn, instance):
        return {**conn, "key_path": key_path, "key_source": "bw_personal",
                "bw_item_id": "33333333-3333-4333-8333-333333333333"}

    provider.apply.side_effect = apply
    provider.key_refused = MagicMock()
    return provider


def test_console_next_command_after_a_refusal_and_unlocking_uses_the_key():
    screen = _console(CONN)
    _apply_console(screen, _app(None, unavailable_provider()))
    assert screen._bw_key_reason == "BwSessionMissingError"
    _refuse_in_console(screen, _app(None, unavailable_provider()))
    provider = key_provider(BW_KEY)
    _apply_console(screen, _app(None, provider))
    assert screen._key_path == BW_KEY and screen._bw_key_reason is None
    assert provider.apply.await_args.args[0]["key_path"] == KEY_FILE


def test_console_does_not_resolve_before_every_command_while_a_reason_is_set():
    screen = _console(CONN)
    provider = unavailable_provider()
    _apply_console(screen, _app(None, provider))
    _apply_console(screen, _app(None, provider))
    assert provider.apply.await_count == 1


def test_console_keeps_a_used_key_for_later_commands(tmp_path):
    key = tmp_path / "bw-test"
    key.write_text("key")
    screen = _console(CONN)
    provider = key_provider(str(key))
    _apply_console(screen, _app(None, provider))
    _apply_console(screen, _app(None, provider))
    assert provider.apply.await_count == 1


def test_console_drops_a_refused_bitwarden_key_and_reads_it_again(tmp_path):
    key = tmp_path / "bw-key"
    key.write_text("key")
    provider = _bw_key_provider(str(key))
    app = _app(None, provider)
    screen = _console(CONN)
    _apply_console(screen, app)
    _refuse_in_console(screen, app)
    provider.key_refused.assert_called_once()
    assert provider.key_refused.call_args.args[0]["bw_item_id"] == "33333333-3333-4333-8333-333333333333"
    _apply_console(screen, app)
    assert provider.apply.await_count == 2


def test_console_resolves_again_when_the_key_file_is_gone(tmp_path):
    key = tmp_path / "bw-key"
    key.write_text("key")
    provider = _bw_key_provider(str(key))
    screen = _console(CONN)
    _apply_console(screen, _app(None, provider))
    key.unlink()  # forget_keys ran
    _apply_console(screen, _app(None, provider))
    assert provider.apply.await_count == 2
