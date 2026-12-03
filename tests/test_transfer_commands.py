"""scp command building and failure text for the transfer queue."""
from types import SimpleNamespace

import pytest

from servonaut.config.schema import SSHConfig
from servonaut.services import transfer_commands as tc
from servonaut.services.bw_key_notice import BW_KEY_UNAVAILABLE
from servonaut.services.scp_service import SCPService


class FakeConnections:
    def __init__(self, proxy=None, port=22):
        self.proxy, self.port = proxy or [], port

    def resolve_profile(self, conn):
        return SimpleNamespace(username="deploy") if conn.get("profile") else None

    def get_target_host(self, conn, profile):
        return conn["public_ip"]

    def get_target_port(self, conn):
        return conn.get("port") or self.port

    def get_proxy_args(self, profile):
        return list(self.proxy)

    def get_extra_options(self, conn, profile):
        return []


def make_app(connections=None, key="/keys/web.pem"):
    config = SimpleNamespace(default_username="ubuntu", ssh=SSHConfig())
    return SimpleNamespace(
        connection_service=connections or FakeConnections(),
        ssh_service=SimpleNamespace(get_key_path=lambda _id: key, discover_key=lambda _n: None),
        config_manager=SimpleNamespace(get=lambda: config),
        scp_service=SCPService(ssh_config=config.ssh),
        vault_command_service=None, vault_lease_cache=None, bw_ssh_keys=None,
        instances=[],
    )


CONN = {"id": "i-1", "name": "web-1", "public_ip": "9.9.9.9", "is_custom": False}


def test_plain_upload_targets_user_and_host():
    cmd = tc.command_for(make_app(), "upload", tc.transfer_options(make_app(), CONN).options, "/tmp/a.txt", "/srv/")
    assert cmd[0] == "scp"
    assert cmd[-1].startswith("ubuntu@9.9.9.9:")
    assert "-i" in cmd and "/keys/web.pem" in cmd
    assert "-r" not in cmd


def test_download_puts_remote_first():
    cmd = tc.command_for(make_app(), "download", tc.transfer_options(make_app(), CONN).options, "/tmp/", "/srv/a.txt")
    assert cmd[-1] == "/tmp/"
    assert cmd[-2].startswith("ubuntu@9.9.9.9:")


def test_custom_server_uses_its_own_user_key_and_port():
    conn = {**CONN, "is_custom": True, "username": "root", "ssh_key": "/keys/own", "port": 2222}
    cmd = tc.command_for(make_app(), "upload", tc.transfer_options(make_app(), conn).options, "/tmp/a", "/srv")
    assert "-P" in cmd and cmd[cmd.index("-P") + 1] == "2222"
    assert "/keys/own" in cmd and cmd[-1].startswith("root@9.9.9.9:")


def test_bastion_proxy_args_are_passed():
    app = make_app(FakeConnections(proxy=["-J", "jump@10.0.0.5"]))
    conn = {**CONN, "profile": True}
    cmd = tc.command_for(app, "upload", tc.transfer_options(app, conn).options, "/tmp/a", "/srv")
    assert "-J" in cmd and "jump@10.0.0.5" in cmd
    assert cmd[-1].startswith("deploy@9.9.9.9:")


def test_recursive_folder_adds_r_before_operands():
    cmd = tc.command_for(make_app(), "upload", tc.transfer_options(make_app(), CONN).options, "/tmp/dir", "/srv", recursive=True)
    assert "-r" in cmd and cmd.index("-r") < cmd.index("--")


@pytest.fixture
def resolver(monkeypatch):
    def install(extra):
        async def fake(options, conn, **kwargs):
            return {**options, **extra}

        monkeypatch.setattr("servonaut.services.ssh_credentials.resolve_with_vault", fake)
    return install


@pytest.mark.asyncio
async def test_vault_identity_replaces_the_key(resolver):
    resolver({"identity_agent": "/run/agent.sock", "identity_file": "/run/id.pub", "key_path": None})
    app = make_app()
    cmd = tc.command_for(
        app, "upload", (await tc.resolved_transfer_options(app, CONN)).options, "/tmp/a", "/srv",
    )
    assert "/run/id.pub" in " ".join(cmd) or "/run/agent.sock" in " ".join(cmd)
    assert "/keys/web.pem" not in cmd


@pytest.mark.asyncio
async def test_bitwarden_key_missing_gives_a_notice_on_refused_login(resolver):
    resolver({BW_KEY_UNAVAILABLE: "BwSessionMissingError"})
    app = make_app()
    resolved = await tc.resolved_transfer_options(app, CONN)
    stderr = "ubuntu@9.9.9.9: Permission denied (publickey)."
    text = tc.describe_failure(app, resolved, 255, "", stderr)
    assert "Bitwarden is locked" in text


@pytest.mark.asyncio
async def test_without_bitwarden_reason_the_stderr_is_kept(resolver):
    resolver({})
    app = make_app()
    resolved = await tc.resolved_transfer_options(app, CONN)
    assert tc.describe_failure(app, resolved, 1, "", "scp: /srv/x: No such file") == "scp: /srv/x: No such file"
    assert tc.describe_failure(app, resolved, 1, "", "") == "Unknown error"


def test_last_error_line_takes_the_final_nonblank_line():
    assert tc.last_error_line("warn\n\nPermission denied\n\n") == "Permission denied"
    assert tc.last_error_line("") == "Transfer failed"


def test_ssh_failed_checks_exit_255():
    assert tc.ssh_failed(SimpleNamespace(returncode=255))
    assert not tc.ssh_failed(SimpleNamespace(returncode=1))
    assert not tc.ssh_failed(None)


def test_refusal_exception_text_is_kept_as_is():
    from servonaut.utils.ssh_names import SSHRefusal

    assert tc.describe_exception(make_app(), None, SSHRefusal("not allowed")) == "not allowed"


def test_relay_leg_options_come_before_the_profiles_and_the_shared_ones():
    from servonaut.services.ssh_service import SSHService

    app = make_app()
    app.ssh_service = SSHService(app.config_manager)
    options = {
        "host": "9.9.9.9", "username": "deploy", "key_path": "/keys/web.pem",
        "proxy_args": [], "port": 22, "extra_options": ["Tag=profile"],
    }
    argv = tc.relay_leg_command(app, options, "true", ["ControlPath=/s/x"])
    assert tc.RELAY_SSH_OPTIONS == ("ForwardAgent=no", "RequestTTY=no")
    wanted = ("ForwardAgent=no", "RequestTTY=no", "Tag=profile", "ControlPath=/s/x")
    positions = [argv.index(option) for option in wanted]
    assert positions == sorted(positions)
    assert argv[-1] == "true"


def test_describe_failure_with_ssh_only_exit_codes_ignores_exit_1():
    text = "Permission denied (publickey)."
    assert tc.describe_failure(make_app(), None, 1, "", text, exit_codes=(255,)) == text
