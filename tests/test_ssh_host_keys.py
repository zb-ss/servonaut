"""Host-key verification on every ssh/scp command Servonaut builds.

Covers the ``ssh.host_key_checking`` setting, the options each call site
emits per mode (``off`` keeping each command's previous host-key options),
the owner-only known_hosts file, pinning cloud instances by alias, and
turning OpenSSH's refusal output into a message that names the host and the
recovery command, without trusting text a remote command could print.
"""
from __future__ import annotations

import asyncio
import io
import json
import logging
import os
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import threading
from pathlib import Path
from types import SimpleNamespace
from typing import Iterator, List, Optional
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from servonaut.cli import servers as cli_servers
from servonaut.config.manager import ConfigManager
from servonaut.config.schema import (
    CONFIG_VERSION,
    AppConfig,
    ConnectionProfile,
    MemoryConfig,
    ScanRule,
    SSHConfig,
)
from servonaut.screens.console import ConsoleScreen
from servonaut.screens.server_actions import ServerActionsScreen
from servonaut.services import ssh_host_keys
from servonaut.services.connection_service import ConnectionService
from servonaut.services.memory.interfaces import ModuleProberInterface, ModuleResult
from servonaut.services.memory.service import HOST_KEY_BUILD_REASON, MemoryService
from servonaut.services.memory.store import MemoryStore
from servonaut.services.scan_service import ScanService
from servonaut.services.scp_service import SCPService
from servonaut.services.ssh_host_keys import (
    HOST_KEY_CHANGED,
    HOST_KEY_UNKNOWN,
    HOST_KEY_UNVERIFIED,
    OFF_OPTIONS_KEEP_KNOWN_HOSTS,
    HostKeyPolicy,
    HostKeyTarget,
    HostKeyVerificationError,
    detect_host_key_problem,
    host_key_alias,
)
from servonaut.services.ssh_service import SSHService
from servonaut.services.ssh_stream import StreamController
from servonaut.utils.remote_shell import posix_command
from servonaut.utils.ssh_utils import SSHOutput, run_ssh_subprocess
from tests._console_support import console_argv
from tests.contract_fakes import registered_fake  # noqa: F401

# Captured before the autouse fixture in conftest replaces it per test.
_REAL_SERVONAUT_KNOWN_HOSTS_PATH = ssh_host_keys.servonaut_known_hosts_path

MODES = ("accept-new", "yes", "off")
VERIFYING_MODES = ("accept-new", "yes")
KEYED_BASTION = ConnectionProfile(
    name="keyed", bastion_host="bastion.example.com",
    bastion_user="ec2-user", bastion_key="/keys/bastion.pem",
)
KEYLESS_BASTION = ConnectionProfile(
    name="keyless", bastion_host="bastion.example.com",
    bastion_user="ubuntu", ssh_port=2222,
)
AWS_INSTANCE = {
    "id": "i-0123456789abcdef0", "name": "web-1", "state": "running",
    "region": "us-east-1", "public_ip": "10.0.0.5", "private_ip": "10.0.0.5",
    "key_name": "",
}
AWS_ALIAS = "aws:us-east-1:i-0123456789abcdef0"


# ---------------------------------------------------------------------------
# Fixtures and helpers
# ---------------------------------------------------------------------------

def _use_home(home: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    """Point the home directory (and both known_hosts files) at *home*."""
    home.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setattr(
        ssh_host_keys, "servonaut_known_hosts_path", _REAL_SERVONAUT_KNOWN_HOSTS_PATH,
    )
    return SimpleNamespace(
        home=home,
        servonaut=home / ".servonaut" / "known_hosts",
        user=home / ".ssh" / "known_hosts",
    )


@pytest.fixture
def known_hosts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    """Servonaut's and the user's known_hosts files under a temporary home."""
    return _use_home(tmp_path / "home", monkeypatch)


@pytest.fixture
def posix_hop(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make the bastion-hop form independent of the machine running the tests."""
    monkeypatch.setattr("servonaut.services.connection_service.get_os", lambda: "linux")


def _expected_options(mode: str, files: SimpleNamespace) -> List[str]:
    if mode == "off":
        return ["-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]
    return [
        "-o", f"StrictHostKeyChecking={mode}",
        "-o", f'UserKnownHostsFile="{files.servonaut}" "{files.user}"',
        "-o", "UpdateHostKeys=no",
    ]


def _config_manager(mode: str = "accept-new", **config_fields) -> MagicMock:
    manager = MagicMock()
    manager.get.return_value = AppConfig(
        ssh=SSHConfig(host_key_checking=mode), **config_fields,
    )
    return manager


def _policy(mode: str = "accept-new") -> HostKeyPolicy:
    return HostKeyPolicy.from_ssh_config(SSHConfig(host_key_checking=mode))


def _destination(profile: ConnectionProfile) -> str:
    """The bastion hop's ``user@host`` for *profile*."""
    return f"{profile.bastion_user}@{profile.bastion_host}"


def _contains_run(argv: List[str], run: List[str]) -> bool:
    """True when *run* appears as a contiguous slice of *argv*."""
    return any(argv[i:i + len(run)] == run for i in range(len(argv) - len(run) + 1))


def _proxy_command(proxy_args: List[str]) -> str:
    """The hop's command line for ``sh``: the ProxyCommand without its login-shell wrap."""
    assert proxy_args[0] == "-o" and proxy_args[1].startswith("ProxyCommand=")
    return _unwrap_login_shell(proxy_args[1][len("ProxyCommand="):])


def _unwrap_login_shell(command: str) -> str:
    """The hop inside ``/bin/sh -c 'exec ...'``; fails unless *command* is exactly that wrap."""
    words = shlex.split(command)
    assert len(words) == 3 and words[:2] == ["/bin/sh", "-c"], command
    assert words[2].startswith("exec "), command
    assert command == posix_command(words[2])
    return words[2][len("exec "):]


# The hop writes to the caller's private log when one is named (see SshLog).
HOP_LOG_ARGS = '${SERVONAUT_SSH_LOG:+-E "$SERVONAUT_SSH_LOG"}'


def _expand_proxy_command(command: str, host: str = "10.0.0.5", port: str = "22") -> List[str]:
    """What OpenSSH runs for a ProxyCommand (with no log named): expand its
    tokens, then ``sh`` splits it."""
    assert command.startswith(f"ssh {HOP_LOG_ARGS} ")
    tokens = {"%": "%", "h": host, "p": port}
    expanded = re.sub(r"%(.)", lambda m: tokens[m.group(1)], command.replace(f" {HOP_LOG_ARGS}", ""))
    return shlex.split(expanded)


# Login shells OpenSSH may run a ProxyCommand with; those not installed are skipped.
LOGIN_SHELLS = ("sh", "bash", "dash", "zsh", "fish", "tcsh")
# A key path holding a space, both quotes, a backslash, "$" and "%".
ODD_KEY_BASTION = ConnectionProfile(
    name="odd", bastion_host="bastion.example.com",
    bastion_user="ec2-user", bastion_key="/keys/my key's \\dir \"$HOME\" %1.pem",
)


def _run_proxy_command_as_openssh(
    command: str, shell: str, tmp_path: Path, log: Optional[str],
    host: str = "10.0.0.5", port: str = "22",
) -> List[str]:
    """The arguments the hop's ssh gets when OpenSSH runs *command* with *shell*.

    OpenSSH expands the ``%`` tokens, then runs ``$SHELL -c "exec <command>"``.
    A fake ``ssh`` first on PATH prints its arguments, one per line.
    """
    fake = tmp_path / "bin" / "ssh"
    fake.parent.mkdir(exist_ok=True)
    fake.write_text('#!/bin/sh\nfor arg in "$@"; do printf "%s\\n" "$arg"; done\n')
    fake.chmod(0o755)
    tokens = {"%": "%", "h": host, "p": port}
    expanded = re.sub(r"%(.)", lambda m: tokens[m.group(1)], command)
    env = {
        "PATH": f"{fake.parent}{os.pathsep}{os.environ.get('PATH', '')}",
        "HOME": str(tmp_path),  # no startup file of the user's own
        "SHELL": shell,
    }
    if log:
        env["SERVONAUT_SSH_LOG"] = log
    result = subprocess.run(
        [shell, "-c", f"exec {expanded}"],
        capture_output=True, text=True, env=env, timeout=30,
    )
    assert result.returncode == 0, result.stderr
    return ["ssh", *result.stdout.splitlines()]


def _proxy_command_argv(proxy_args: List[str]) -> List[str]:
    return _expand_proxy_command(_proxy_command(proxy_args))


def _without_log(argv: List[str]) -> List[str]:
    """*argv* without the ``-E <private log>`` that unattended runs add."""
    argv = list(argv)
    if len(argv) > 2 and argv[1] == "-E":
        del argv[1:3]
    return argv


def _write_ssh_log(argv: List[str], text: str) -> None:
    """Play ssh: write *text* to the private log named by ``-E``."""
    argv = [str(a) for a in argv]
    if "-E" in argv:
        Path(argv[argv.index("-E") + 1]).write_text(text)


def _ssh_run(diagnostics: str = "", returncode: int = 255, stdout=b"", stderr=b""):
    """A fake ``subprocess.run``: ssh logs *diagnostics* privately and exits."""
    def run(argv, *args, **kwargs):
        _write_ssh_log(argv, diagnostics)
        return SimpleNamespace(returncode=returncode, stdout=stdout, stderr=stderr)
    return MagicMock(side_effect=run)


def _host_key_values(argv: List[str]) -> Iterator[str]:
    """Yield every host-key option value, including a ProxyCommand hop's."""
    for index, arg in enumerate(argv):
        if arg.startswith(("StrictHostKeyChecking=", "UserKnownHostsFile=", "HostKeyAlias=")):
            yield arg
        if arg == "-o" and index + 1 < len(argv) and argv[index + 1].startswith("ProxyCommand="):
            yield from _host_key_values(shlex.split(argv[index + 1][len("ProxyCommand="):]))


def _run(coro):
    return asyncio.run(coro)


def _changed_stderr(host: str, offending_file: str) -> str:
    """OpenSSH's refusal of a changed host key (as printed by OpenSSH 10)."""
    return (
        "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n"
        "@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n"
        "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n"
        "IT IS POSSIBLE THAT SOMEONE IS DOING SOMETHING NASTY!\n"
        "Someone could be eavesdropping on you right now (man-in-the-middle attack)!\n"
        "It is also possible that a host key has just been changed.\n"
        "The fingerprint for the ED25519 key sent by the remote host is\n"
        "SHA256:c2VydmVyLWV4YW1wbGUta2V5LWZpbmdlcnByaW50.\n"
        "Please contact your system administrator.\n"
        f"Add correct host key in {offending_file} to get rid of this message.\n"
        f"Offending ED25519 key in {offending_file}:1\n"
        "  remove with:\n"
        f"  ssh-keygen -f '{offending_file}' -R '{host}'\n"
        f"Host key for {host} has changed and you have requested strict checking.\n"
        "Host key verification failed.\n"
    )


def _unknown_stderr(host: str) -> str:
    """OpenSSH's refusal of an unknown host under StrictHostKeyChecking=yes."""
    return (
        f"No ED25519 host key is known for {host} and you have requested strict checking.\n"
        "Host key verification failed.\n"
    )


def _detect(stderr: str, returncode: Optional[int] = 255, *, target=None, policy=None,
            stdout=b""):
    return detect_host_key_problem(
        stderr, returncode, target or HostKeyTarget.for_connection("10.0.0.5"),
        policy or _policy(), stdout=stdout,
    )


# ---------------------------------------------------------------------------
# Config validation
# ---------------------------------------------------------------------------

class TestHostKeyCheckingSetting:
    def test_default_is_accept_new(self):
        assert SSHConfig().host_key_checking == "accept-new"
        assert AppConfig().ssh.host_key_checking == "accept-new"

    @pytest.mark.parametrize(
        "raw, expected",
        [("accept-new", "accept-new"), ("yes", "yes"), ("off", "off"),
         (" YES ", "yes"), ("Accept-New", "accept-new")],
    )
    def test_supported_values(self, raw, expected):
        assert SSHConfig(host_key_checking=raw).host_key_checking == expected

    @pytest.mark.parametrize("raw", ["no", "strict", "", None, 1, False, ["off"]])
    def test_unsupported_value_falls_back_to_verifying_default(self, raw, caplog):
        with caplog.at_level(logging.WARNING, logger="servonaut.config.schema"):
            config = SSHConfig(host_key_checking=raw)
        # Never "off": a typo must not disable verification.
        assert config.host_key_checking == "accept-new"
        assert "host_key_checking" in caplog.text

    @pytest.mark.parametrize(
        "ssh_section, expected",
        [({"host_key_checking": "yes"}, "yes"),
         ({"host_key_checking": "off"}, "off"),
         ({"host_key_checking": "bogus"}, "accept-new"),
         ({}, "accept-new")],
    )
    def test_config_file_value_is_loaded_and_validated(self, tmp_path, ssh_section, expected):
        path = tmp_path / "config.json"
        path.write_text(json.dumps({"version": CONFIG_VERSION, "ssh": ssh_section}))
        loaded = ConfigManager(config_path=path).load()
        assert loaded.ssh.host_key_checking == expected


# ---------------------------------------------------------------------------
# The shared helper
# ---------------------------------------------------------------------------

class TestHostKeyPolicy:
    @pytest.mark.parametrize("mode", MODES)
    def test_options_per_mode(self, known_hosts, mode):
        assert _policy(mode).ssh_options() == _expected_options(mode, known_hosts)

    def test_servonaut_file_is_listed_first_so_new_keys_land_there(self, known_hosts):
        value = _policy().ssh_options()[3]
        assert value.index(str(known_hosts.servonaut)) < value.index(str(known_hosts.user))

    def test_off_can_keep_a_commands_previous_options(self, known_hosts):
        assert _policy("off").ssh_options(off_options=OFF_OPTIONS_KEEP_KNOWN_HOSTS) == [
            "-o", "StrictHostKeyChecking=no",
        ]

    def test_paths_follow_home_and_are_absolute(self, tmp_path, monkeypatch):
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.setenv("USERPROFILE", str(tmp_path))
        assert _REAL_SERVONAUT_KNOWN_HOSTS_PATH() == tmp_path / ".servonaut" / "known_hosts"
        assert ssh_host_keys.user_known_hosts_path() == tmp_path / ".ssh" / "known_hosts"

    def test_quotes_and_backslashes_are_escaped(self):
        assert ssh_host_keys.ssh_config_word('/srv/a"b\\c') == '"/srv/a\\"b\\\\c"'

    @pytest.mark.parametrize("expansions, escaped", [(1, "%%"), (2, "%%%%")])
    def test_percent_is_escaped_once_per_expansion(self, expansions, escaped):
        word = ssh_host_keys.ssh_config_word("/srv/100%/kh", expansions=expansions)
        assert word == f'"/srv/100{escaped}/kh"'

    def test_environment_reference_cannot_be_passed_literally(self):
        assert ssh_host_keys.ssh_config_word("/srv/${HOME}/kh") is None

    @pytest.mark.real_ssh_process  # runs the real client only to evaluate its configuration
    @pytest.mark.skipif(shutil.which("ssh") is None, reason="OpenSSH client not installed")
    @pytest.mark.parametrize("home_name", ["home dir", "100% home", 'q"uote\\home'])
    def test_openssh_reads_both_files_under_an_unusual_home(
        self, tmp_path, monkeypatch, home_name,
    ):
        files = _use_home(tmp_path / home_name, monkeypatch)
        resolved = subprocess.run(
            ["ssh", "-F", "/dev/null", "-G", *_policy().ssh_options(), "host.example.invalid"],
            capture_output=True, text=True, timeout=10, check=True,
        ).stdout.splitlines()
        assert "stricthostkeychecking accept-new" in resolved
        assert f"userknownhostsfile {files.servonaut} {files.user}" in resolved
        assert "updatehostkeys false" in resolved


# ---------------------------------------------------------------------------
# Servonaut's known_hosts file
# ---------------------------------------------------------------------------

@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission bits")
class TestKnownHostsFile:
    def test_created_owner_only_on_first_command(self, known_hosts):
        assert not known_hosts.servonaut.parent.exists()
        SSHService(_config_manager()).build_ssh_command("10.0.0.5", "deploy")
        assert stat.S_IMODE(known_hosts.servonaut.stat().st_mode) == 0o600
        assert stat.S_IMODE(known_hosts.servonaut.parent.stat().st_mode) == 0o700
        assert known_hosts.servonaut.read_text() == ""

    def test_scp_creates_it_too(self, known_hosts):
        SCPService().build_download_command("/etc/hosts", "/tmp/hosts", "10.0.0.5", "deploy")
        assert stat.S_IMODE(known_hosts.servonaut.stat().st_mode) == 0o600

    def test_existing_owner_only_file_is_used_untouched(self, known_hosts):
        known_hosts.servonaut.parent.mkdir(parents=True)
        known_hosts.servonaut.write_text("10.0.0.5 ssh-ed25519 AAAA\n")
        os.chmod(known_hosts.servonaut, 0o644)
        options = _policy().ssh_options()
        assert known_hosts.servonaut.read_text() == "10.0.0.5 ssh-ed25519 AAAA\n"
        assert stat.S_IMODE(known_hosts.servonaut.stat().st_mode) == 0o644
        assert str(known_hosts.servonaut) in options[3]

    @pytest.mark.parametrize("mode_bits", [0o620, 0o602, 0o666])
    def test_file_writable_by_others_is_not_used(self, known_hosts, mode_bits):
        known_hosts.servonaut.parent.mkdir(parents=True)
        known_hosts.servonaut.write_text("")
        os.chmod(known_hosts.servonaut, mode_bits)
        assert _policy().ssh_options()[3] == f'UserKnownHostsFile="{known_hosts.user}"'

    def test_symlink_is_not_used(self, known_hosts, tmp_path):
        target = tmp_path / "elsewhere"
        target.write_text("")
        os.chmod(target, 0o600)
        known_hosts.servonaut.parent.mkdir(parents=True)
        known_hosts.servonaut.symlink_to(target)
        assert _policy().ssh_options()[3] == f'UserKnownHostsFile="{known_hosts.user}"'

    def test_file_owned_by_someone_else_is_not_used(self, known_hosts, monkeypatch):
        known_hosts.servonaut.parent.mkdir(parents=True)
        known_hosts.servonaut.write_text("")
        os.chmod(known_hosts.servonaut, 0o600)
        monkeypatch.setattr(os, "geteuid", lambda: os.getuid() + 1)
        assert _policy().ssh_options()[3] == f'UserKnownHostsFile="{known_hosts.user}"'

    def test_off_mode_creates_nothing(self, known_hosts):
        SSHService(_config_manager("off")).build_ssh_command("10.0.0.5", "deploy")
        assert not known_hosts.servonaut.exists()


# ---------------------------------------------------------------------------
# Every call site carries the options
# ---------------------------------------------------------------------------

class TestSshAndScpBuilders:
    @pytest.mark.parametrize("mode", MODES)
    def test_ssh_command_leads_with_host_key_options(self, known_hosts, mode):
        argv = SSHService(_config_manager(mode)).build_ssh_command("10.0.0.5", "deploy")
        expected = _expected_options(mode, known_hosts)
        assert argv[1:1 + len(expected)] == expected

    @pytest.mark.parametrize("mode", MODES)
    def test_scp_commands_lead_with_host_key_options(self, known_hosts, mode):
        scp = SCPService(SSHConfig(host_key_checking=mode))
        expected = _expected_options(mode, known_hosts)
        upload = scp.build_upload_command("/tmp/a", "/srv/a", "10.0.0.5", "deploy")
        download = scp.build_download_command("/srv/a", "/tmp/a", "10.0.0.5", "deploy")
        assert upload[1:1 + len(expected)] == expected
        assert download[1:1 + len(expected)] == expected

    def test_off_reproduces_previous_ssh_argv(self, known_hosts):
        argv = SSHService(_config_manager("off")).build_ssh_command(
            host="10.0.0.5", username="deploy", key_path="/keys/web-1.pem",
            remote_command="uptime", proxy_args=["-o", "ProxyCommand=nc %h %p"],
            port=2222, extra_options=["Ciphers=+aes128-cbc"],
        )
        assert argv == [
            "ssh", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
            "-o", "ServerAliveInterval=30", "-o", "ServerAliveCountMax=5",
            "-o", "TCPKeepAlive=yes", "-o", "ConnectTimeout=15",
            "-p", "2222", "-o", "Ciphers=+aes128-cbc", "-o", "ProxyCommand=nc %h %p",
            "-o", "IdentitiesOnly=yes", "-i", "/keys/web-1.pem",
            # The end-of-options marker applies in every mode.
            "--", "deploy@10.0.0.5", "uptime",
        ]

    def test_off_reproduces_previous_scp_argv(self, known_hosts):
        argv = SCPService(SSHConfig(host_key_checking="off")).build_upload_command(
            local_path="/tmp/app.tar", remote_path="/srv/app.tar", host="10.0.0.5",
            username="deploy", key_path="/keys/web-1.pem", port=2222,
        )
        assert argv == [
            "scp", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
            "-o", "ServerAliveInterval=30", "-o", "ServerAliveCountMax=5",
            "-o", "TCPKeepAlive=yes", "-o", "ConnectTimeout=15", "-P", "2222",
            "-o", "IdentitiesOnly=yes", "-i", "/keys/web-1.pem",
            # The end-of-options marker applies in every mode.
            "--", "/tmp/app.tar", "deploy@10.0.0.5:/srv/app.tar",
        ]

    def test_extra_options_cannot_weaken_host_key_checking(self, known_hosts):
        argv = SSHService(_config_manager()).build_ssh_command(
            "10.0.0.5", "deploy", extra_options=["StrictHostKeyChecking=no"],
        )
        # OpenSSH honours the first value of an option.
        first = next(a for a in argv if a.startswith("StrictHostKeyChecking="))
        assert first == "StrictHostKeyChecking=accept-new"


class TestHostKeyAlias:
    @pytest.mark.parametrize("instance, alias", [
        (AWS_INSTANCE, AWS_ALIAS),
        ({"id": "vps-1a2b3c4d.vps.ovh.net", "region": "GRA11", "is_ovh": True},
         "ovh:GRA11:vps-1a2b3c4d.vps.ovh.net"),
        ({"id": "project-1/instance-2", "region": "SBG5", "is_ovh": True},
         "ovh:SBG5:project-1/instance-2"),
        ({"id": "4711", "region": "fsn1", "is_hetzner": True}, "hetzner:fsn1:4711"),
        ({"id": "4711", "region": "", "is_hetzner": True}, "hetzner::4711"),
        ({"id": "4711", "region": "fsn1 *,!", "is_hetzner": True}, "hetzner:fsn1____:4711"),
    ])
    def test_cloud_instances_get_a_stable_alias(self, instance, alias):
        assert host_key_alias(instance) == alias

    @pytest.mark.parametrize("instance", [
        {"id": "custom-web-1", "is_custom": True, "region": ""},
        {"id": "i-0123456789abcdef0", "is_custom": True},
        {"id": "examplecloud-1234", "provider": "examplecloud", "region": "westeurope"},
        {"id": "", "is_hetzner": True},
        None,
    ])
    def test_custom_and_unknown_servers_keep_their_host_name(self, instance):
        assert host_key_alias(instance) is None

    @pytest.mark.parametrize("instance, alias", [
        ({**AWS_INSTANCE, "provider": "aws"}, AWS_ALIAS),
        ({"id": "hetzner-robot-v2-0123456789abcdef0123-7", "region": "FSN1-DC14",
          "provider": "hetzner-robot", "is_hetzner_robot": True},
         "hetzner-robot:FSN1-DC14:hetzner-robot-v2-0123456789abcdef0123-7"),
        # A team's share of an EC2 instance keeps the alias its key is stored under.
        ({**AWS_INSTANCE, "provider": "Team Ops", "is_shared": True}, AWS_ALIAS),
        ({"id": "gcp-1234", "provider": "gcp", "region": "europe-west1-b"}, "gcp:gcp-1234"),
        ({"id": "azure-1234", "provider": "azure", "region": "westeurope"}, "azure:azure-1234"),
    ])
    def test_stored_aliases_do_not_move(self, instance, alias):
        assert host_key_alias(instance) == alias

    @pytest.mark.parametrize("label, alias", [
        # A registered provider pins under its own name; any other not at all.
        ("gcp", f"gcp:{AWS_INSTANCE['id']}"), ("azure", f"azure:{AWS_INSTANCE['id']}"), ("examplecloud", None),
    ])
    def test_another_providers_ec2_shaped_id_is_not_pinned_as_aws(self, label, alias):
        assert host_key_alias({**AWS_INSTANCE, "provider": label}) == alias

    def test_alias_comes_first_among_per_host_options(self, known_hosts):
        profile = ConnectionProfile(name="p", extra_ssh_options=["HostKeyAlias=override"])
        extras = ConnectionService(_config_manager()).get_extra_options(AWS_INSTANCE, profile)
        assert extras == [f"HostKeyAlias={AWS_ALIAS}", "HostKeyAlias=override"]

    def test_off_adds_no_alias(self, known_hosts):
        assert ConnectionService(_config_manager("off")).get_extra_options(AWS_INSTANCE) == []

    @pytest.mark.real_ssh_process  # runs the real client only to evaluate its configuration
    @pytest.mark.skipif(shutil.which("ssh") is None, reason="OpenSSH client not installed")
    def test_openssh_pins_the_instance_by_alias(self, known_hosts):
        manager = _config_manager()
        argv = SSHService(manager).build_ssh_command(
            "10.0.0.5", "deploy",
            extra_options=ConnectionService(manager).get_extra_options(AWS_INSTANCE),
        )
        resolved = subprocess.run(
            [argv[0], "-F", "/dev/null", "-G", *argv[1:]],
            capture_output=True, text=True, timeout=10, check=True,
        ).stdout.splitlines()
        assert f"hostkeyalias {AWS_ALIAS}" in resolved

    def test_a_name_reported_in_lower_case_is_still_this_server(self, known_hosts):
        instance = {"id": "vm-1", "region": "GRA7", "is_ovh": True}
        target = HostKeyTarget.for_connection("10.0.0.5", instance=instance)
        reported = target.name.lower()
        assert reported != target.name
        changed = _detect(_changed_stderr(reported, str(known_hosts.servonaut)), target=target)
        assert (changed.kind, changed.host) == (HOST_KEY_CHANGED, reported)
        unknown = _detect(_unknown_stderr(reported), target=target)
        assert (unknown.kind, unknown.host) == (HOST_KEY_UNKNOWN, reported)

    def test_alias_is_the_expected_name_and_in_the_recovery_command(self, known_hosts):
        target = HostKeyTarget.for_connection("10.0.0.5", instance=AWS_INSTANCE)
        problem = _detect(_changed_stderr(AWS_ALIAS, str(known_hosts.servonaut)), target=target)
        assert problem.kind == HOST_KEY_CHANGED
        assert problem.recovery_command == (
            f"ssh-keygen -R {AWS_ALIAS} -f ~/.servonaut/known_hosts"
        )


class TestBastionHop:
    @pytest.mark.parametrize("mode", VERIFYING_MODES)
    def test_keyed_hop_carries_host_key_options(self, known_hosts, mode):
        args = ConnectionService(_config_manager(mode)).get_proxy_args(KEYED_BASTION)
        hop = _expand_proxy_command(_proxy_command(args))
        assert hop[:3] == ["ssh", "-i", "/keys/bastion.pem"]
        assert _contains_run(hop, _expected_options(mode, known_hosts))
        assert hop[-4:] == ["-W", "[10.0.0.5]:22", "--", _destination(KEYED_BASTION)]

    @pytest.mark.parametrize("mode", VERIFYING_MODES)
    def test_keyless_hop_becomes_proxy_command_with_options(self, known_hosts, posix_hop, mode):
        args = ConnectionService(_config_manager(mode)).get_proxy_args(KEYLESS_BASTION)
        hop = _expand_proxy_command(_proxy_command(args))
        assert "-J" not in args
        assert _contains_run(hop, _expected_options(mode, known_hosts))
        assert "-i" not in hop
        assert hop[-6:] == ["-p", "2222", "-W", "[10.0.0.5]:22", "--", _destination(KEYLESS_BASTION)]

    def test_hop_forwards_an_ipv6_target(self, known_hosts, posix_hop):
        args = ConnectionService(_config_manager()).get_proxy_args(KEYLESS_BASTION)
        # "-W %h:%p" would give ssh "fd00::5:22", which it rejects.
        hop = _expand_proxy_command(_proxy_command(args), host="fd00::5", port="22")
        assert hop[hop.index("-W") + 1] == "[fd00::5]:22"

    @pytest.mark.parametrize("shell", LOGIN_SHELLS)
    @pytest.mark.parametrize("log", ["/tmp/servonaut ssh.log", None])
    @pytest.mark.parametrize("profile", [KEYLESS_BASTION, KEYED_BASTION, ODD_KEY_BASTION], ids=["keyless", "keyed", "odd-key"])
    def test_any_login_shell_runs_the_hop_as_sh_reads_it(self, tmp_path, known_hosts, posix_hop, shell, log, profile):
        # OpenSSH runs a ProxyCommand with the user's $SHELL. zsh read the
        # log parameter as one word "-E <path>"; fish and tcsh could not
        # parse it at all, so every hop failed under them.
        path = shutil.which(shell)
        if path is None:
            if os.environ.get("SERVONAUT_REQUIRE_LOGIN_SHELLS") == "1":
                pytest.fail(f"{shell} is not installed")
            pytest.skip(f"{shell} is not installed")
        if shell == "tcsh" and profile is ODD_KEY_BASTION:
            # So a key path or bastion_user holding one still fails under tcsh.
            pytest.skip("tcsh reads a backslash in double quotes literally")
        command = ConnectionService(_config_manager()).get_proxy_args(profile)[1][len("ProxyCommand="):]
        expected = _expand_proxy_command(_unwrap_login_shell(command))
        if log:
            expected[1:1] = ["-E", log]
        assert _run_proxy_command_as_openssh(command, path, tmp_path, log) == expected

    def test_keyless_hop_without_user_lets_ssh_choose(self, known_hosts, posix_hop):
        profile = ConnectionProfile(name="p", bastion_host="bastion.example.com")
        hop = _proxy_command_argv(ConnectionService(_config_manager()).get_proxy_args(profile))
        assert hop[-1] == "bastion.example.com"

    @pytest.mark.real_ssh_process  # runs the real client only to evaluate its configuration
    @pytest.mark.skipif(shutil.which("ssh") is None, reason="OpenSSH client not installed")
    def test_hop_reads_known_hosts_under_a_percent_home(self, tmp_path, monkeypatch, posix_hop):
        files = _use_home(tmp_path / "100% home", monkeypatch)
        profile = ConnectionProfile(
            name="k", bastion_host="bastion.example.com",
            bastion_key=str(files.home / "keys" / "b%1.pem"),
        )
        args = ConnectionService(_config_manager()).get_proxy_args(profile)
        hop = _expand_proxy_command(_proxy_command(args))
        # The hop's own ssh then reads its options: -G shows what it resolves.
        resolved = subprocess.run(
            ["ssh", "-F", "/dev/null", "-G", *hop[1:hop.index("-W")], "bastion.example.com"],
            capture_output=True, text=True, timeout=10, check=True,
        ).stdout.splitlines()
        assert f"userknownhostsfile {files.servonaut} {files.user}" in resolved
        # ssh expands "%" in identity files too, so the key goes escaped.
        key = str(files.home / "keys" / "b%1.pem").replace("%", "%%")
        assert _contains_run(hop, ["-o", f'IdentityFile="{key}"'])

    def test_numbers_in_the_hop_are_integers(self, known_hosts, posix_hop):
        manager = _config_manager()
        manager.get.return_value.ssh.server_alive_interval = "30; touch /tmp/pwned"
        manager.get.return_value.ssh.connect_timeout = "15"
        profile = ConnectionProfile(name="p", bastion_host="bastion.example.com", ssh_port="2222")
        command = _proxy_command(ConnectionService(manager).get_proxy_args(profile))
        assert ";" not in command and "pwned" not in command
        assert "-o ServerAliveInterval=30 " in command
        assert "-o ConnectTimeout=15 " in command
        assert " -p 2222 " in command

    def test_off_keeps_the_previous_keyed_hop_options(self, known_hosts, posix_hop):
        args = ConnectionService(_config_manager("off")).get_proxy_args(KEYED_BASTION)
        assert args == [
            "-o",
            # The private log, "[%h]:%p" (IPv6), "--" and the sh wrap apply in every mode.
            "ProxyCommand=" + posix_command(
                f"exec ssh {HOP_LOG_ARGS} -i /keys/bastion.pem -o StrictHostKeyChecking=no "
                "-o IdentitiesOnly=yes -o ServerAliveInterval=30 -o ServerAliveCountMax=5 "
                "-o TCPKeepAlive=yes -o ConnectTimeout=15 -W '[%h]:%p' -- "
                + _destination(KEYED_BASTION)
            ),
        ]

    def test_off_reproduces_previous_proxy_jump(self, known_hosts, posix_hop):
        args = ConnectionService(_config_manager("off")).get_proxy_args(KEYLESS_BASTION)
        assert args == ["-J", f"{_destination(KEYLESS_BASTION)}:2222"]

    def test_windows_keeps_proxy_jump(self, known_hosts, monkeypatch):
        monkeypatch.setattr("servonaut.services.connection_service.get_os", lambda: "windows")
        args = ConnectionService(_config_manager()).get_proxy_args(KEYLESS_BASTION)
        assert args == ["-J", f"{_destination(KEYLESS_BASTION)}:2222"]

    def test_raw_proxy_command_is_used_verbatim(self, known_hosts):
        profile = ConnectionProfile(name="raw", proxy_command="nc -X 5 -x proxy:1080 %h %p")
        args = ConnectionService(_config_manager()).get_proxy_args(profile)
        assert args == ["-o", "ProxyCommand=nc -X 5 -x proxy:1080 %h %p"]


class _ProbeApp:
    """Just enough app for ServerActionsScreen._run_ssh_probe."""

    def __init__(self, mode: str) -> None:
        self.config_manager = _config_manager(mode, default_username="deploy")
        self.connection_service = ConnectionService(self.config_manager)
        self.notifications: List[dict] = []

    def notify(self, message, *, severity="information", markup=True, timeout=None):
        self.notifications.append({"message": message, "severity": severity})


def _probe_screen(app: _ProbeApp, instance: Optional[dict] = None) -> ServerActionsScreen:
    patched = type("ProbeScreen", (ServerActionsScreen,), {"app": property(lambda self: app)})
    screen = patched.__new__(patched)
    screen._instance = instance or {"id": "custom-web-1", "name": "web-1", "username": "deploy"}
    return screen


def _completed(returncode: int = 0, stdout=b"", stderr=b"") -> SimpleNamespace:
    return SimpleNamespace(returncode=returncode, stdout=stdout, stderr=stderr)


class TestVerifySshProbe:
    def _run_probe(self, mode: str, instance: Optional[dict] = None):
        screen = _probe_screen(_ProbeApp(mode), instance)
        with patch("servonaut.screens.server_actions.subprocess.run", return_value=_completed()) as run:
            assert _run(screen._run_ssh_probe(None, "10.0.0.5")) == "verified"
        call = run.call_args
        return SimpleNamespace(args=(_without_log(call.args[0]),), kwargs=call.kwargs)

    @pytest.mark.parametrize("mode", VERIFYING_MODES)
    def test_probe_carries_host_key_options(self, known_hosts, mode):
        argv = self._run_probe(mode).args[0]
        assert argv[:5] == ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5"]
        assert argv[5:11] == _expected_options(mode, known_hosts)

    def test_probe_ends_options_before_the_destination(self, known_hosts):
        argv = self._run_probe("accept-new").args[0]
        assert argv[-3:] == ["--", "deploy@10.0.0.5", "true"]

    def test_probe_pins_a_cloud_instance_by_alias(self, known_hosts):
        argv = self._run_probe("accept-new", dict(AWS_INSTANCE, username="deploy")).args[0]
        assert _contains_run(argv, ["-o", f"HostKeyAlias={AWS_ALIAS}"])

    def test_probe_runs_without_a_controlling_terminal(self, known_hosts):
        assert self._run_probe("accept-new").kwargs["start_new_session"] is True

    def test_off_keeps_the_previous_host_key_options(self, known_hosts):
        assert self._run_probe("off").args[0] == [
            "ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5",
            "-o", "StrictHostKeyChecking=no", "--", "deploy@10.0.0.5", "true",
        ]


class TestCliVerifyProbe:
    def test_default_policy_verifies(self, known_hosts):
        with patch("servonaut.cli.servers.subprocess.run", return_value=_completed()) as run:
            cli_servers._run_ssh_probe("/keys/web-1.pem", "deploy", "10.0.0.5", None, 5)
        assert _contains_run(run.call_args.args[0], _expected_options("accept-new", known_hosts))
        assert run.call_args.args[0][1] == "-E"  # ssh's messages go to a private log

    @pytest.mark.parametrize("mode", VERIFYING_MODES)
    def test_configured_policy_is_used(self, known_hosts, mode):
        with patch("servonaut.cli.servers.subprocess.run", return_value=_completed()) as run:
            cli_servers._run_ssh_probe(
                "/keys/web-1.pem", "deploy", "10.0.0.5", 2222, 5, _policy(mode), AWS_INSTANCE,
            )
        argv = _without_log(run.call_args.args[0])
        assert _contains_run(argv, _expected_options(mode, known_hosts))
        assert _contains_run(argv, ["-o", f"HostKeyAlias={AWS_ALIAS}"])
        assert argv[1:3] == ["-p", "2222"]

    def test_off_keeps_the_probes_previous_accept_new(self, known_hosts):
        # This probe verified host keys before the setting existed.
        with patch("servonaut.cli.servers.subprocess.run", return_value=_completed()) as run:
            cli_servers._run_ssh_probe(
                "/keys/web-1.pem", "deploy", "10.0.0.5", None, 5, _policy("off"),
            )
        assert _without_log(run.call_args.args[0]) == [
            "ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5",
            "-o", "StrictHostKeyChecking=accept-new",
            "-i", "/keys/web-1.pem", "--", "deploy@10.0.0.5", "true",
        ]


async def _console_argv(mode: str, instance: Optional[dict] = None) -> List[str]:
    """The ssh argv the Console Run tab builds for ``uptime`` under *mode*."""
    return await console_argv(
        instance or {
            "id": "custom-web-1", "name": "web-1", "state": "running",
            "public_ip": "10.0.0.5", "private_ip": "10.0.0.5", "key_name": "",
        },
        config_manager=_config_manager(mode, default_username="deploy"),
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", MODES)
async def test_console_argv_carries_host_key_options(known_hosts, mode):
    argv = await _console_argv(mode)
    expected = _expected_options(mode, known_hosts)
    assert argv[1:1 + len(expected)] == expected


@pytest.mark.asyncio
async def test_console_pins_a_cloud_instance_by_alias(known_hosts):
    argv = await _console_argv("accept-new", AWS_INSTANCE)
    assert _contains_run(argv, ["-o", f"HostKeyAlias={AWS_ALIAS}"])


def _scan_service(mode: str):
    manager = _config_manager(
        mode, default_username="deploy", default_scan_paths=["/srv/app"],
        scan_rules=[ScanRule(name="all", match_conditions={}, scan_commands=["uptime"])],
    )
    return ScanService(manager), SSHService(manager), ConnectionService(manager)


_SCAN_INSTANCE = {
    "id": "custom-web-1", "name": "web-1", "state": "running",
    "public_ip": "10.0.0.5", "private_ip": "10.0.0.5", "key_name": "",
}


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", MODES)
async def test_scan_runs_unattended_with_host_key_options(known_hosts, mode):
    scan, ssh, connection = _scan_service(mode)
    ok = SimpleNamespace(returncode=0, stdout="output", stderr="")
    with patch("servonaut.services.scan_service.subprocess.run", return_value=ok) as run:
        await scan.scan_server(_SCAN_INSTANCE, ssh, connection)
    # The connection check, then one path and one command.
    assert len(run.call_args_list) == 3
    expected = _expected_options(mode, known_hosts)
    for call in run.call_args_list:
        argv = _without_log(call.args[0])
        assert argv[1:1 + len(expected)] == expected
        assert _contains_run(argv, ["-o", "BatchMode=yes"])
        assert call.kwargs["start_new_session"] is True


@pytest.mark.asyncio
async def test_background_ssh_runs_without_a_controlling_terminal(monkeypatch):
    seen = {}

    async def fake_exec(*args, **kwargs):
        seen.update(kwargs)
        process = MagicMock()
        process.communicate = AsyncMock(return_value=(b"out", b"err"))
        process.returncode = 255
        process._transport = None
        return process

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    output = await run_ssh_subprocess(["ssh", "--", "deploy@10.0.0.5", "true"])
    assert seen["start_new_session"] is True
    stdout, stderr = output  # still unpacks as the pair callers expect
    assert (stdout, stderr, output.returncode) == (b"out", b"err", 255)


class TestNoTildeInHostKeyOptions:
    """OpenSSH expands ``~`` from the password database, not ``$HOME``."""

    @pytest.mark.parametrize("mode", MODES)
    def test_every_built_argv_uses_absolute_paths(self, tmp_path, monkeypatch, posix_hop, mode):
        files = _use_home(tmp_path / "home", monkeypatch)
        manager = _config_manager(mode, default_username="deploy")
        ssh = SSHService(manager)
        connection = ConnectionService(manager)
        scp = SCPService(SSHConfig(host_key_checking=mode))
        keyed = ConnectionProfile(
            name="k", bastion_host="bastion.example.com", bastion_key="~/.ssh/bastion.pem",
        )
        argvs = [
            ssh.build_ssh_command("10.0.0.5", "deploy", key_path="~/.ssh/web-1.pem",
                                  proxy_args=connection.get_proxy_args(keyed),
                                  extra_options=connection.get_extra_options(AWS_INSTANCE)),
            ssh.build_ssh_command("10.0.0.5", "deploy",
                                  proxy_args=connection.get_proxy_args(KEYLESS_BASTION)),
            scp.build_upload_command("/tmp/a", "/srv/a", "10.0.0.5", "deploy"),
        ]
        with patch("servonaut.cli.servers.subprocess.run", return_value=_completed()) as run:
            cli_servers._run_ssh_probe(
                "/keys/web-1.pem", "deploy", "10.0.0.5", None, 5, _policy(mode),
            )
        argvs.append(run.call_args.args[0])
        with patch("servonaut.screens.server_actions.subprocess.run", return_value=_completed()) as run:
            _run(_probe_screen(_ProbeApp(mode))._run_ssh_probe(None, "10.0.0.5"))
        argvs.append(run.call_args.args[0])

        values = [value for argv in argvs for value in _host_key_values(argv)]
        assert values, "no host-key options found"
        assert all("~" not in value for value in values), values
        if mode != "off":
            assert any(str(files.user) in value for value in values)


# ---------------------------------------------------------------------------
# Recognising a refused host key
# ---------------------------------------------------------------------------

class TestDetectHostKeyProblem:
    def test_changed_key_names_host_and_exact_recovery_command(self, known_hosts):
        target = HostKeyTarget.for_connection("10.0.0.5", 2222)
        problem = _detect(_changed_stderr("[10.0.0.5]:2222", str(known_hosts.servonaut)),
                          target=target)
        assert problem.kind == HOST_KEY_CHANGED
        assert problem.host == "[10.0.0.5]:2222"
        assert problem.recovery_command == (
            "ssh-keygen -R '[10.0.0.5]:2222' -f ~/.servonaut/known_hosts"
        )
        assert "[10.0.0.5]:2222 has changed" in problem.message
        assert problem.recovery_command in problem.message
        assert problem.reason_code == "ssh_host_key_changed"

    def test_messages_do_not_reveal_the_home_directory(self, known_hosts):
        problem = _detect(_changed_stderr("10.0.0.5", str(known_hosts.servonaut)))
        for text in (problem.message, problem.agent_message):
            assert str(known_hosts.home) not in text
            assert "~/.servonaut/known_hosts" in text

    def test_agent_message_asks_a_person_to_verify_first(self, known_hosts):
        problem = _detect(_changed_stderr("10.0.0.5", str(known_hosts.servonaut)))
        assert "Do not remove the stored key automatically" in problem.agent_message
        assert "a person must first verify" in problem.agent_message
        assert problem.recovery_command in problem.agent_message

    def test_stale_key_in_users_file_is_removed_from_that_file(self, known_hosts):
        problem = _detect(_changed_stderr("10.0.0.5", str(known_hosts.user)))
        assert problem.recovery_command == "ssh-keygen -R 10.0.0.5 -f ~/.ssh/known_hosts"

    def test_bastion_refusal_names_the_bastion(self, known_hosts):
        target = HostKeyTarget.for_connection("10.0.0.5", profile=KEYLESS_BASTION)
        problem = _detect(
            _changed_stderr("[bastion.example.com]:2222", str(known_hosts.servonaut)),
            target=target,
        )
        assert problem.kind == HOST_KEY_CHANGED
        assert problem.host == "[bastion.example.com]:2222"

    def test_fqdn_trailing_dot_is_kept(self, known_hosts):
        target = HostKeyTarget.for_connection("web-1.example.com.")
        problem = _detect(
            _changed_stderr("web-1.example.com.", str(known_hosts.servonaut)), target=target,
        )
        assert problem.recovery_command.startswith("ssh-keygen -R web-1.example.com. ")

    def test_older_openssh_wording(self, known_hosts):
        stderr = (
            "@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n"
            f"Offending ECDSA key in {known_hosts.user}:7\n"
            "  remove with:\n"
            f'  ssh-keygen -f "{known_hosts.user}" -R "10.0.0.5"\n'
            "ECDSA host key for 10.0.0.5 has changed and you have "
            "requested strict checking.\n"
            "Host key verification failed.\n"
        )
        problem = _detect(stderr)
        assert problem.kind == HOST_KEY_CHANGED
        assert problem.known_hosts_file == str(known_hosts.user)

    def test_unknown_host_in_strict_mode(self, known_hosts):
        target = HostKeyTarget.for_connection("10.0.0.5", 2222)
        problem = _detect(_unknown_stderr("[10.0.0.5]:2222"), target=target)
        assert problem.kind == HOST_KEY_UNKNOWN
        assert problem.recovery_command is None
        assert '"yes"' in problem.message and "accept-new" in problem.message
        assert "~/.servonaut/known_hosts" in problem.message

    def test_bare_verification_failure_names_the_target(self, known_hosts):
        target = HostKeyTarget.for_connection("10.0.0.5", 2222)
        problem = _detect("Host key verification failed.\n", target=target)
        assert problem.kind == HOST_KEY_UNVERIFIED
        assert "verification failed for [10.0.0.5]:2222" in problem.message

    def test_warning_without_refusal_is_not_a_problem(self):
        # With verification off, ssh prints the banner and connects anyway.
        stderr = (
            "@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n"
            "Password authentication is disabled to avoid man-in-the-middle attacks.\n"
        )
        assert _detect(stderr) is None

    @pytest.mark.parametrize("stderr", [
        "", "deploy@10.0.0.5: Permission denied (publickey).\n",
        "ssh: connect to host 10.0.0.5 port 22: Connection refused\n",
    ])
    def test_other_failures_are_not_host_key_problems(self, stderr):
        assert _detect(stderr) is None


class TestSpoofedRefusals:
    """A remote command can print OpenSSH's text; it must not steer the user."""

    @pytest.mark.parametrize("returncode", [0, 1, 128, None])
    def test_only_sshs_own_failure_counts(self, known_hosts, returncode):
        stderr = _changed_stderr("10.0.0.5", str(known_hosts.servonaut))
        assert _detect(stderr, returncode) is None

    def test_output_on_stdout_means_the_remote_command_ran(self, known_hosts):
        stderr = _changed_stderr("10.0.0.5", str(known_hosts.servonaut))
        assert _detect(stderr, stdout=b"deploy finished\n") is None

    def test_another_hosts_name_gets_no_removal_command(self, known_hosts):
        # A nested ssh on the server (or a hostile one) reports another host.
        stderr = _changed_stderr("db-primary", str(known_hosts.user))
        problem = _detect(stderr)
        assert problem.kind == HOST_KEY_UNVERIFIED
        assert problem.recovery_command is None
        assert "db-primary" not in problem.message
        assert "ssh-keygen" not in problem.agent_message
        assert "verification failed for 10.0.0.5" in problem.message

    def test_a_file_this_connection_did_not_use_gets_no_removal_command(self, known_hosts):
        stderr = _changed_stderr("10.0.0.5", "/srv/deploy/.ssh/known_hosts")
        problem = _detect(stderr)
        assert problem.kind == HOST_KEY_UNVERIFIED
        assert problem.recovery_command is None
        assert "/srv/deploy" not in problem.message

    def test_unknown_host_report_for_another_host_is_unverified(self, known_hosts):
        problem = _detect(_unknown_stderr("db-primary"))
        assert problem.kind == HOST_KEY_UNVERIFIED
        assert "db-primary" not in problem.message

    def test_mcp_reports_spoofed_text_without_a_command(self, known_hosts):
        from servonaut.mcp.guards import GuardLevel
        from tests.test_mcp_tools import make_tools

        tools = make_tools(guard_level=GuardLevel.DANGEROUS)
        # ssh's own log names another host: a nested ssh, not this connection.
        stderr = _changed_stderr("db-primary", str(known_hosts.user))
        with patch("servonaut.mcp.tools.run_ssh_subprocess",
                   new=AsyncMock(return_value=SSHOutput(b"", stderr.encode(), 255, stderr))):
            result = _run(tools.run_command("i-abc123", "uptime", transport="ssh"))
        assert result.startswith("Error: SSH host key verification failed for 54.123.45.67")
        assert "db-primary" not in result and "ssh-keygen" not in result

    def test_mcp_ignores_refusal_text_a_remote_command_printed(self, known_hosts):
        from servonaut.mcp.guards import GuardLevel
        from tests.test_mcp_tools import make_tools

        tools = make_tools(guard_level=GuardLevel.DANGEROUS)
        # The remote command printed it and exited 255; ssh's log is empty.
        stderr = _changed_stderr("54.123.45.67", str(known_hosts.servonaut)).encode()
        with patch("servonaut.mcp.tools.run_ssh_subprocess",
                   new=AsyncMock(return_value=SSHOutput(b"", stderr, 255, ""))):
            result = _run(tools.run_command("i-abc123", "uptime", transport="ssh"))
        assert "SSH host key" not in result
        assert "STDERR:" in result  # shown as the command's own output

    def test_mcp_ignores_a_remote_commands_exit_status(self, known_hosts):
        from servonaut.mcp.guards import GuardLevel
        from tests.test_mcp_tools import make_tools

        tools = make_tools(guard_level=GuardLevel.DANGEROUS)
        stderr = _changed_stderr("54.123.45.67", str(known_hosts.servonaut))
        with patch("servonaut.mcp.tools.run_ssh_subprocess",
                   new=AsyncMock(return_value=SSHOutput(b"", stderr.encode(), 1, stderr))):
            result = _run(tools.run_command("i-abc123", "uptime", transport="ssh"))
        assert "has changed, so the connection was refused" not in result

    def test_relay_reports_spoofed_text_without_a_command(self, known_hosts):
        from servonaut.models.relay_messages import CommandType
        from tests.test_relay_executors import make_executors, make_request

        executors = make_executors()
        stderr = _changed_stderr("db-primary", str(known_hosts.user))
        with patch("servonaut.services.relay_executors.run_ssh_subprocess",
                   new=AsyncMock(return_value=SSHOutput(b"", stderr.encode(), 255, stderr))):
            response = _run(executors.execute(make_request(
                cmd_type=CommandType.RUN_COMMAND, payload={"command": "uptime"},
            )))
        assert response.status == "error"
        assert "db-primary" not in response.error_message
        assert "ssh-keygen" not in response.error_message


# ---------------------------------------------------------------------------
# Surfaces that capture ssh stderr report the clear message
# ---------------------------------------------------------------------------

class TestMcpRunCommand:
    def test_changed_key_is_reported_without_ssm_fallback(self, known_hosts):
        from servonaut.mcp.guards import GuardLevel
        from tests.test_mcp_tools import make_tools

        tools = make_tools(guard_level=GuardLevel.DANGEROUS)
        tools._connection_service.resolve_profile.return_value = KEYED_BASTION
        # The bastion hop's refusal also prints "Connection closed", which
        # alone would read as an unreachable host.
        stderr = _changed_stderr("bastion.example.com", str(known_hosts.servonaut))
        stderr += "Connection closed by UNKNOWN port 65535\n"
        ssm = MagicMock()
        with patch("servonaut.mcp.tools.run_ssh_subprocess",
                   new=AsyncMock(return_value=SSHOutput(b"", stderr.encode(), 255, stderr))), \
                patch("servonaut.services.ssm_service.SSMService", ssm):
            result = _run(tools.run_command("i-abc123", "uptime", transport="auto"))

        assert result.startswith("Error: SSH host key for bastion.example.com has changed")
        assert "a person must first verify" in result
        assert "ssh-keygen -R bastion.example.com -f ~/.servonaut/known_hosts" in result
        assert str(known_hosts.home) not in result
        ssm.assert_not_called()
        audit = tools._audit.log.call_args
        assert audit.args[3] is False
        assert audit.args[4] == "ssh_host_key_changed"

    def test_runs_in_batch_mode(self, known_hosts):
        from servonaut.mcp.guards import GuardLevel
        from tests.test_mcp_tools import make_tools

        tools = make_tools(guard_level=GuardLevel.DANGEROUS)
        with patch("servonaut.mcp.tools.run_ssh_subprocess",
                   new=AsyncMock(return_value=SSHOutput(b"ok\n", b"", 0))):
            _run(tools.run_command("i-abc123", "uptime", transport="ssh"))
        extra = tools._ssh_service.build_ssh_command.call_args.kwargs["extra_options"]
        assert extra[0] == "BatchMode=yes"

    def test_get_logs_reports_it_too(self, known_hosts):
        from servonaut.mcp.guards import GuardLevel
        from tests.test_mcp_tools import make_tools

        tools = make_tools(guard_level=GuardLevel.DANGEROUS)
        stderr = _changed_stderr("54.123.45.67", str(known_hosts.servonaut))
        with patch("servonaut.mcp.tools.run_ssh_subprocess",
                   new=AsyncMock(return_value=SSHOutput(b"", stderr.encode(), 255, stderr))):
            result = _run(tools.get_logs("i-abc123", "/var/log/syslog", 10))
        assert "SSH host key for 54.123.45.67 has changed" in result


def test_mcp_transfer_file_replaces_the_banner_with_the_explanation(known_hosts):
    from servonaut.mcp.guards import GuardLevel
    from tests.test_mcp_tools import make_tools

    tools = make_tools(guard_level=GuardLevel.DANGEROUS)
    stderr = _changed_stderr("54.123.45.67", str(known_hosts.servonaut))
    tools._scp_service.execute_transfer = AsyncMock(return_value=(255, "", stderr))
    result = _run(tools.transfer_file("i-abc123", "/tmp/app.tar", "/srv/app.tar", "upload"))
    lines = result.splitlines()
    assert lines[0] == "Transfer failed (exit 255)"
    assert lines[1].startswith("SSH host key for 54.123.45.67 has changed")
    assert "@@@" not in result and str(known_hosts.home) not in result
    extra = tools._scp_service.build_upload_command.call_args.kwargs["extra_options"]
    assert extra[0] == "BatchMode=yes"


def test_relay_run_command_reports_changed_key(known_hosts):
    from servonaut.models.relay_messages import CommandType
    from tests.test_relay_executors import make_executors, make_request

    executors = make_executors()
    stderr = _changed_stderr("54.1.2.3", str(known_hosts.servonaut))
    with patch("servonaut.services.relay_executors.run_ssh_subprocess",
               new=AsyncMock(return_value=SSHOutput(b"", stderr.encode(), 255, stderr))):
        response = _run(executors.execute(make_request(
            cmd_type=CommandType.RUN_COMMAND, payload={"command": "uptime"},
        )))
    assert response.status == "error"
    assert "SSH host key for 54.1.2.3 has changed" in response.error_message
    assert "a person must first verify" in response.error_message
    assert str(known_hosts.home) not in response.error_message
    extra = executors._ssh_service.build_ssh_command.call_args.kwargs["extra_options"]
    assert extra[0] == "BatchMode=yes"


class _ConsoleApp:
    def __init__(self) -> None:
        self.demo_mode = False
        self.redaction_service = None
        self.config_manager = _config_manager()
        self.bw_ssh_keys = None

    @staticmethod
    def call_from_thread(callback, *args):
        return callback(*args)


def _console(host: str, port: Optional[int]) -> ConsoleScreen:
    app = _ConsoleApp()
    patched = type("Console", (ConsoleScreen,), {"app": property(lambda self: app)})
    screen = patched({"id": "custom-web-1", "name": "web-1"})
    screen._host, screen._port = host, port
    screen._connection, screen._profile, screen._username = None, None, "deploy"
    return screen


def _written(pane: MagicMock) -> List[str]:
    return [call.args[0] for call in pane.write_line.call_args_list]


def test_console_explains_a_changed_key(known_hosts):
    screen = _console("web-1.example.com", 2222)
    pane = MagicMock()

    screen._report_host_key_problem(
        pane, _changed_stderr("[web-1.example.com]:2222", str(known_hosts.servonaut)), 255, False,
    )

    shown = pane.write_line.call_args.args[0]
    # Written as literal text: Rich would otherwise read "[web-1.example.com]" as a style tag.
    assert shown.startswith("SSH host key for [web-1.example.com]:2222 has changed")
    assert pane.write_line.call_args.kwargs["kind"] == "error"
    assert "@@@" not in shown


class _FakeProcess:
    """A finished ssh process for a StreamController."""

    def __init__(self, stderr: str, returncode: int, stdout: bytes = b"") -> None:
        self.stdout = io.BytesIO(stdout)
        self.stderr = io.BytesIO(stderr.encode())
        self.stdin = None
        self.returncode = None
        self._exit = returncode

    def wait(self, timeout=None) -> int:
        self.returncode = self._exit
        return self._exit

    def poll(self):
        return self.returncode


def _ssh_popen(diagnostics: str, returncode: int, *, stdout: bytes = b"", stderr: str = ""):
    """A fake Popen: ssh logs *diagnostics* privately, the remote prints the rest."""
    def popen(argv, *args, **kwargs):
        _write_ssh_log(argv, diagnostics)
        return _FakeProcess(stderr, returncode, stdout=stdout)
    return MagicMock(side_effect=popen)


def _run_stream(popen: MagicMock, argv: List[str]):
    """Run *argv* on a StreamController over the fake *popen* until it ended."""
    controller = StreamController(argv, spawn=popen)
    controller.start()
    seen: List[str] = []
    deadline = 100
    while deadline:
        batch = controller.drain()
        seen.extend(batch.lines)
        if batch.ended:
            break
        deadline -= 1
        threading.Event().wait(0.02)
    assert deadline, "the stream did not end"
    return controller, seen


def test_console_run_reports_a_refused_key(known_hosts):
    screen = _console("10.0.0.5", None)
    pane = MagicMock()
    banner = _changed_stderr("10.0.0.5", str(known_hosts.servonaut))
    popen = _ssh_popen(banner, 255)

    controller, seen = _run_stream(popen, ["ssh", "--", "deploy@10.0.0.5", "uptime"])
    try:
        screen._report_stderr(pane, controller, 255, bool(seen))
        errors = _written(pane)
        # ssh's own messages still reach the screen, from the private log.
        assert any("Host key verification failed." in e for e in errors)
        assert any(e.startswith("SSH host key for 10.0.0.5 has changed") for e in errors)
        assert "ssh-keygen -R 10.0.0.5 -f ~/.servonaut/known_hosts" in errors[-1]
        assert popen.call_args.kwargs["start_new_session"] is True
        log_path = popen.call_args.args[0][2]
        assert popen.call_args.args[0][1] == "-E"
    finally:
        controller.stop()
    assert not Path(log_path).exists()


def test_console_ignores_the_text_from_a_command_that_ran(known_hosts):
    screen = _console("10.0.0.5", None)
    pane = MagicMock()
    banner = _changed_stderr("10.0.0.5", str(known_hosts.servonaut))

    controller, seen = _run_stream(
        _ssh_popen(banner, 255, stdout=b"deploying\n"), ["ssh", "--", "deploy@10.0.0.5", "deploy.sh"],
    )
    try:
        assert seen == ["deploying"]
        screen._report_stderr(pane, controller, 255, True)
    finally:
        controller.stop()

    assert not any(e.startswith("SSH host key for") for e in _written(pane))


def test_console_ignores_refusal_text_a_remote_command_printed(known_hosts):
    screen = _console("10.0.0.5", None)
    pane = MagicMock()
    forged = _changed_stderr("10.0.0.5", str(known_hosts.servonaut))

    controller, seen = _run_stream(
        _ssh_popen("", 255, stderr=forged), ["ssh", "--", "deploy@10.0.0.5", "exit 255"],
    )
    try:
        screen._report_stderr(pane, controller, 255, bool(seen))
    finally:
        controller.stop()

    assert not any(e.startswith("SSH host key for") for e in _written(pane))


@pytest.mark.asyncio
async def test_scan_stops_on_a_changed_key(known_hosts):
    scan, ssh, connection = _scan_service("accept-new")
    refused = _ssh_run(_changed_stderr("10.0.0.5", str(known_hosts.servonaut)), stdout="", stderr="")
    with patch("servonaut.services.scan_service.subprocess.run", refused) as run:
        with pytest.raises(HostKeyVerificationError) as raised:
            await scan.scan_server(_SCAN_INSTANCE, ssh, connection)
    assert run.call_count == 1  # the remaining scans would be refused too
    assert "SSH host key for 10.0.0.5 has changed" in str(raised.value)


@pytest.mark.asyncio
async def test_scan_ignores_refusal_text_a_remote_command_printed(known_hosts):
    scan, ssh, connection = _scan_service("accept-new")
    forged = _ssh_run("", stdout="", stderr=_changed_stderr("10.0.0.5", str(known_hosts.servonaut)))
    connected = _ssh_run("", returncode=0, stdout="", stderr="")

    def run(argv, *args, **kwargs):
        # The connection check (remote command ``true``) succeeds; the scan
        # commands then print forged refusal text and exit 255.
        fake = connected if argv[-1] == "true" else forged
        return fake(argv, *args, **kwargs)

    with patch("servonaut.services.scan_service.subprocess.run", MagicMock(side_effect=run)):
        assert await scan.scan_server(_SCAN_INSTANCE, ssh, connection) == []


class _RunnerProber(ModuleProberInterface):
    """Runs one command through the real SSH runner, like the real probers."""

    name = "os"
    ttl_seconds = 3600

    async def probe(self, ssh_runner) -> ModuleResult:
        stdout, _stderr, _rc = await ssh_runner("uname -a")
        return ModuleResult(
            module=self.name, instance_id="", observed={"uname": stdout},
            probed_at="", ttl_seconds=self.ttl_seconds, partial=True,
        )


def test_memory_build_reports_changed_key_and_keeps_snapshot(tmp_path, known_hosts):
    manager = _config_manager(default_username="deploy")
    store = MemoryStore(root=tmp_path / "memory")
    service = MemoryService(
        store=store, config=MemoryConfig(), probers=[_RunnerProber()],
        ssh_service=SSHService(manager), connection_service=ConnectionService(manager),
    )
    banner = _changed_stderr(AWS_ALIAS, str(known_hosts.servonaut))

    async def spawn_ssh(*argv, **kwargs):
        _write_ssh_log(list(argv), banner)
        process = MagicMock()
        process.communicate = AsyncMock(return_value=(b"", b""))
        process.returncode = 255
        process.wait = AsyncMock(return_value=255)
        process._transport = None
        return process

    with patch("servonaut.utils.ssh_utils.asyncio.create_subprocess_exec",
               side_effect=spawn_ssh) as spawn:
        report = _run(service.build_report(dict(AWS_INSTANCE, provider="aws")))

    assert report.overall_reason == HOST_KEY_BUILD_REASON
    assert report.failures[0].reason == "ssh_host_key_changed"
    # The report reaches MCP clients and hosted AI too.
    assert f"ssh-keygen -R {AWS_ALIAS}" in report.failures[0].message
    assert "a person must first verify" in report.failures[0].message
    assert not report.successes
    assert store.get_all_modules(AWS_INSTANCE["id"], "aws") == {}
    assert f"HostKeyAlias={AWS_ALIAS}" in spawn.call_args.args


def test_mcp_memory_build_explains_changed_key(known_hosts):
    from servonaut.mcp.guards import GuardLevel
    from servonaut.services.memory.service import BuildReport, ModuleBuildFailure
    from tests.test_mcp_tools import make_tools

    tools = make_tools(guard_level=GuardLevel.DANGEROUS)
    message = "SSH host key for 10.0.0.5 has changed ..."
    tools._memory_service = MagicMock()
    tools._memory_service.build_report = AsyncMock(return_value=BuildReport(
        failures=[ModuleBuildFailure("ssh", "ssh_host_key_changed", message)],
        overall_reason=HOST_KEY_BUILD_REASON,
    ))
    payload = json.loads(_run(tools.build_server_memory("i-abc123")))
    assert payload["reason"] == HOST_KEY_BUILD_REASON
    assert payload["message"] == message


def test_verify_probe_reports_changed_key_instead_of_unreachable(known_hosts):
    app = _ProbeApp("accept-new")
    screen = _probe_screen(app)
    refused = _ssh_run(_changed_stderr("10.0.0.5", str(known_hosts.servonaut)))
    with patch("servonaut.screens.server_actions.subprocess.run", refused):
        status = _run(screen._run_ssh_probe(None, "10.0.0.5"))
    assert status == "not_found"  # the reported status set is unchanged
    assert screen._ssh_probe_host_key_message.startswith(
        "SSH host key for 10.0.0.5 has changed"
    )


def test_cli_probe_prints_the_recovery_command(known_hosts, capsys):
    refused = _ssh_run(_changed_stderr("10.0.0.5", str(known_hosts.servonaut)))
    with patch("servonaut.cli.servers.subprocess.run", refused):
        rc = cli_servers._run_ssh_probe("/keys/web-1.pem", "deploy", "10.0.0.5", None, 5)
    assert rc == 255
    assert "ssh-keygen -R 10.0.0.5 -f ~/.servonaut/known_hosts" in capsys.readouterr().err


def test_transfer_explains_a_changed_key(known_hosts):
    from servonaut.services import transfer_commands

    app = SimpleNamespace(
        demo_mode=False, redaction_service=None, config_manager=_config_manager(),
        bw_ssh_keys=None,
    )
    resolved = transfer_commands.TransferOptions(
        options={}, host_key_target=HostKeyTarget.for_connection("web-1.example.com", 2222),
    )
    stderr = _changed_stderr("[web-1.example.com]:2222", str(known_hosts.servonaut))

    text = transfer_commands.describe_failure(app, resolved, 255, "", stderr)

    assert text.startswith("SSH host key for [web-1.example.com]:2222 has changed")
    assert "@@@" not in text
    assert "ssh-keygen -R '[web-1.example.com]:2222'" in text


# ---------------------------------------------------------------------------
# Every MCP ssh path reports a refused key the same way
# ---------------------------------------------------------------------------

def _mcp_tools():
    from servonaut.mcp.guards import GuardLevel
    from tests.test_mcp_tools import make_tools

    return make_tools(guard_level=GuardLevel.DANGEROUS)


def _refused_output(host: str, known_hosts: SimpleNamespace) -> SSHOutput:
    banner = _changed_stderr(host, str(known_hosts.servonaut))
    return SSHOutput(b"", banner.encode(), 255, banner)


def test_mcp_get_server_info_reports_a_refused_key(known_hosts):
    tools = _mcp_tools()
    with patch("servonaut.mcp.tools.run_ssh_subprocess",
               new=AsyncMock(return_value=_refused_output("54.123.45.67", known_hosts))):
        result = _run(tools.get_server_info("i-abc123"))
    assert result.startswith("Error: SSH host key for 54.123.45.67 has changed")
    assert "a person must first verify" in result
    assert "@@@" not in result and str(known_hosts.home) not in result
    audit = tools._audit.log.call_args
    assert audit.args[3] is False and audit.args[4] == "ssh_host_key_changed"


def test_mcp_incident_tools_report_a_refused_key(known_hosts):
    tools = _mcp_tools()
    with patch("servonaut.mcp.tools.run_ssh_subprocess",
               new=AsyncMock(return_value=_refused_output("54.123.45.67", known_hosts))):
        result = _run(tools.journal_errors("i-abc123"))
    assert result.startswith("Error: SSH host key for 54.123.45.67 has changed")
    assert "a person must first verify" in result
    assert str(known_hosts.home) not in result


def test_mcp_fleet_snapshot_lists_refused_keys_in_full(known_hosts):
    tools = _mcp_tools()
    with patch("servonaut.mcp.tools.run_ssh_subprocess",
               new=AsyncMock(return_value=_refused_output("54.123.45.67", known_hosts))):
        result = _run(tools.fleet_health_snapshot())
    assert "ssh_host_key_changed" in result
    note = next(line for line in result.splitlines() if "has changed" in line)
    assert note.startswith("web-server-prod: SSH host key for 54.123.45.67 has changed")
    assert "ssh-keygen -R 54.123.45.67 -f ~/.servonaut/known_hosts" in note


# ---------------------------------------------------------------------------
# scp has no private log, and legacy scp exits 1
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("returncode", [1, 255])
def test_mcp_transfer_reports_legacy_and_sftp_scp_refusals(known_hosts, returncode):
    tools = _mcp_tools()
    stderr = _changed_stderr("54.123.45.67", str(known_hosts.servonaut))
    tools._scp_service.execute_transfer = AsyncMock(return_value=(returncode, "", stderr))
    result = _run(tools.transfer_file("i-abc123", "/tmp/app.tar", "/srv/app.tar", "upload"))
    assert "SSH host key for 54.123.45.67 has changed" in result
    assert "@@@" not in result


def test_mcp_transfer_other_failures_pass_scp_output_through(known_hosts):
    tools = _mcp_tools()
    tools._scp_service.execute_transfer = AsyncMock(
        return_value=(1, "", "scp: /srv/app.tar: Permission denied\n"),
    )
    result = _run(tools.transfer_file("i-abc123", "/tmp/app.tar", "/srv/app.tar", "upload"))
    assert result == "Transfer failed (exit 1)\nscp: /srv/app.tar: Permission denied\n"


def test_relay_transfer_reports_a_legacy_scp_refusal(known_hosts):
    from servonaut.models.relay_messages import CommandType
    from servonaut.services.relay_executors import _TRANSFERS_DIR
    from tests.test_relay_executors import make_executors, make_request

    executors = make_executors()
    stderr = _changed_stderr("54.1.2.3", str(known_hosts.servonaut))
    executors._scp_service.execute_transfer = AsyncMock(return_value=(1, "", stderr))
    response = _run(executors.execute(make_request(
        cmd_type=CommandType.TRANSFER_FILE,
        payload={"local_path": str(_TRANSFERS_DIR / "app.tar"),
                 "remote_path": "/srv/app.tar", "direction": "download"},
    )))
    assert response.status == "error"
    assert "SSH host key for 54.1.2.3 has changed" in response.error_message
    assert "@@@" not in response.error_message


def test_transfer_reports_a_legacy_scp_refusal(known_hosts):
    from servonaut.services import transfer_commands

    app = SimpleNamespace(
        demo_mode=False, redaction_service=None, config_manager=_config_manager(),
        bw_ssh_keys=None,
    )
    resolved = transfer_commands.TransferOptions(
        options={}, host_key_target=HostKeyTarget.for_connection("10.0.0.5"),
    )
    stderr = _changed_stderr("10.0.0.5", str(known_hosts.servonaut))
    # Legacy scp exits 1 where sftp-based scp exits 255.
    text = transfer_commands.describe_failure(app, resolved, 1, "", stderr)
    assert text.startswith("SSH host key for 10.0.0.5 has changed")


def test_scp_transfer_runs_without_a_terminal_and_names_the_hop_log(known_hosts):
    with patch("servonaut.utils.ssh_utils.subprocess.run",
               return_value=SimpleNamespace(returncode=0, stdout="", stderr="")) as run:
        _run(SCPService().execute_transfer(["scp", "--", "/tmp/a", "deploy@10.0.0.5:/tmp/a"]))
    kwargs = run.call_args.kwargs
    assert run.call_args.args[0][0] == "scp"  # scp has no -E of its own
    assert kwargs["start_new_session"] is True
    assert kwargs["env"]["SERVONAUT_SSH_LOG"]  # for a bastion hop's ssh


# ---------------------------------------------------------------------------
# Identity files, unusual paths and untrusted known_hosts
# ---------------------------------------------------------------------------

class TestIdentityFiles:
    def test_plain_key_path_uses_dash_i(self, known_hosts):
        argv = SSHService(_config_manager()).build_ssh_command(
            "10.0.0.5", "deploy", key_path="/keys/web-1.pem",
        )
        assert _contains_run(argv, ["-o", "IdentitiesOnly=yes", "-i", "/keys/web-1.pem"])

    @pytest.mark.parametrize("build", ["ssh", "scp"])
    def test_percent_in_a_key_path_is_escaped(self, known_hosts, build):
        if build == "ssh":
            argv = SSHService(_config_manager()).build_ssh_command(
                "10.0.0.5", "deploy", key_path="/keys/100%h.pem",
            )
        else:
            argv = SCPService().build_upload_command(
                "/tmp/a", "/srv/a", "10.0.0.5", "deploy", key_path="/keys/100%h.pem",
            )
        # "-i" would be expanded ("%h" becoming the host name).
        assert _contains_run(argv, ["-o", 'IdentityFile="/keys/100%%h.pem"'])
        assert "-i" not in argv


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission bits")
class TestUntrustedKnownHosts:
    def _make_untrusted(self, files: SimpleNamespace) -> None:
        files.servonaut.parent.mkdir(parents=True, exist_ok=True)
        files.servonaut.write_text("")
        os.chmod(files.servonaut, 0o666)

    def test_accept_new_becomes_yes_so_the_users_file_is_not_written(self, known_hosts):
        self._make_untrusted(known_hosts)
        options = _policy("accept-new").ssh_options()
        assert options[1] == "StrictHostKeyChecking=yes"
        assert options[3] == f'UserKnownHostsFile="{known_hosts.user}"'

    def test_refusal_explains_the_untrusted_file(self, known_hosts):
        self._make_untrusted(known_hosts)
        problem = _detect(_unknown_stderr("10.0.0.5"))
        assert problem.kind == HOST_KEY_UNKNOWN
        assert "~/.servonaut/known_hosts is not safe to use" in problem.message
        assert "ssh.host_key_checking is" not in problem.message

    def test_group_writable_data_directory_is_tightened(self, known_hosts):
        known_hosts.servonaut.parent.mkdir(parents=True)
        os.chmod(known_hosts.servonaut.parent, 0o775)
        options = _policy().ssh_options()
        assert stat.S_IMODE(known_hosts.servonaut.parent.stat().st_mode) == 0o755
        assert str(known_hosts.servonaut) in options[3]

    def test_directory_owned_by_someone_else_is_refused(self, known_hosts, monkeypatch):
        known_hosts.servonaut.parent.mkdir(parents=True)
        real_stat = Path.stat

        def foreign_directory(path, *args, **kwargs):
            info = real_stat(path, *args, **kwargs)
            if path == known_hosts.servonaut.parent:
                return os.stat_result((info.st_mode, info.st_ino, info.st_dev, info.st_nlink,
                                       info.st_uid + 1, info.st_gid, info.st_size,
                                       info.st_atime, info.st_mtime, info.st_ctime))
            return info

        monkeypatch.setattr(Path, "stat", foreign_directory)
        assert _policy().ssh_options()[1] == "StrictHostKeyChecking=yes"

    def test_home_openssh_cannot_take_literally_refuses_every_host(self, tmp_path, monkeypatch):
        _use_home(tmp_path / "${HOME}", monkeypatch)
        options = _policy().ssh_options()
        # Never an empty UserKnownHostsFile, which OpenSSH rejects outright.
        assert options == [
            "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=none",
            "-o", "UpdateHostKeys=no",
        ]
        problem = _detect("Host key verification failed.\n")
        assert "cannot pass a known_hosts path to OpenSSH" in problem.message


# ---------------------------------------------------------------------------
# Running unattended ssh
# ---------------------------------------------------------------------------

def test_ssh_output_survives_copy_and_pickle():
    import copy
    import pickle

    output = SSHOutput(b"out", b"err", 255, "Host key verification failed.")
    for clone in (copy.copy(output), copy.deepcopy(output), pickle.loads(pickle.dumps(output))):
        assert tuple(clone) == (b"out", b"err")
        assert (clone.returncode, clone.diagnostics) == (255, "Host key verification failed.")


@pytest.mark.asyncio
async def test_run_ssh_subprocess_reads_sshs_own_messages_from_a_private_log(monkeypatch):
    seen = {}

    async def fake_exec(*argv, **kwargs):
        seen["argv"], seen["kwargs"] = argv, kwargs
        _write_ssh_log(list(argv), "Host key verification failed.\n")
        process = MagicMock()
        process.communicate = AsyncMock(return_value=(b"", b"remote says hi\n"))
        process.returncode = 255
        process._transport = None
        return process

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    output = await run_ssh_subprocess(["ssh", "--", "deploy@10.0.0.5", "true"])
    log_path = seen["argv"][2]
    assert list(seen["argv"][:2]) == ["ssh", "-E"]
    assert seen["kwargs"]["env"]["SERVONAUT_SSH_LOG"] == log_path
    assert output.diagnostics == "Host key verification failed.\n"
    # ssh's messages still come first on stderr for display and classification.
    assert output[1] == b"Host key verification failed.\nremote says hi\n"
    assert not Path(log_path).exists()


@pytest.mark.asyncio
async def test_run_ssh_subprocess_check_error_carries_the_log(monkeypatch):
    from servonaut.utils.ssh_utils import SSHCalledProcessError

    async def fake_exec(*argv, **kwargs):
        _write_ssh_log(list(argv), "Host key verification failed.\n")
        process = MagicMock()
        process.communicate = AsyncMock(return_value=(b"", b""))
        process.returncode = 255
        process._transport = None
        return process

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    with pytest.raises(SSHCalledProcessError) as raised:
        await run_ssh_subprocess(["ssh", "--", "deploy@10.0.0.5", "true"], check=True)
    assert raised.value.diagnostics == "Host key verification failed.\n"


def test_windows_runs_ssh_without_a_console(monkeypatch):
    from servonaut.utils import ssh_utils

    monkeypatch.setattr(ssh_utils.os, "name", "nt")
    assert ssh_utils.background_process_kwargs() == {"creationflags": 0x08000000}


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX signals")
def test_tracked_processes_are_ended_on_exit():
    from servonaut.utils import ssh_utils

    process = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        **ssh_utils.background_process_kwargs(),
    )
    ssh_utils.track_background_process(process)
    ssh_utils.terminate_background_processes()
    assert process.wait(timeout=5) != 0


@pytest.mark.skipif(not hasattr(signal, "SIGHUP"), reason="no SIGHUP on this platform")
def test_hangup_ends_tracked_processes_then_hangs_up_as_before(monkeypatch):
    from servonaut.utils import ssh_utils

    installed = {}
    previous = MagicMock()
    monkeypatch.setattr(ssh_utils, "_HANGUP_CLEANUP_INSTALLED", False)
    monkeypatch.setattr(ssh_utils.signal, "getsignal", lambda signum: previous)
    monkeypatch.setattr(ssh_utils.signal, "signal",
                        lambda signum, handler: installed.setdefault("handler", handler))
    terminate = MagicMock()
    monkeypatch.setattr(ssh_utils, "terminate_background_processes", terminate)

    ssh_utils.install_hangup_cleanup()
    installed["handler"](1, None)

    terminate.assert_called_once()
    previous.assert_called_once_with(1, None)


def test_trusted_host_keys_reads_servonaut_and_user_known_hosts_including_hashed(tmp_path, monkeypatch):
    from servonaut.services import ssh_host_keys

    if shutil.which("ssh-keygen") is None:
        pytest.skip("ssh-keygen is not installed")
    own = tmp_path / "own_known_hosts"
    user = tmp_path / "user_known_hosts"
    key_one = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHm1Vi6P5lT5QHixEuipi6eQH4U65pW+1+DjkQutBJZk"
    key_two = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICx/t9nRWkRxMml0iunlsAKMRQ5/iQQaey4bd9NIOOKt"
    own.write_text(f"[127.0.0.1]:2222 {key_one}\n@cert-authority * {key_two}\n", encoding="ascii")
    user.write_text(f"[127.0.0.1]:2222 {key_two}\nother.example {key_one}\n", encoding="ascii")
    subprocess.run(["ssh-keygen", "-H", "-f", str(user)], check=True, capture_output=True)
    for path in (own, user):
        path.chmod(0o600)
    monkeypatch.setattr(ssh_host_keys, "servonaut_known_hosts_path", lambda: own)
    monkeypatch.setattr(ssh_host_keys, "user_known_hosts_path", lambda: user)

    keys = ssh_host_keys.trusted_host_keys({"id": "shared-1", "is_shared": True}, "127.0.0.1", 2222)

    assert keys == [key_one, key_two]
    assert ssh_host_keys.trusted_host_keys({}, "unknown.example", 22) == []


class TestRegisteredProviderAlias:
    ROW = {
        "id": "examplecloud-101", "provider": "examplecloud", "region": "eu-1",
        "public_ip": "9.9.9.9",
    }

    def test_the_name_holds_neither_region_nor_address(
        self, registered_fake,  # noqa: F811
    ):
        alias = "examplecloud:examplecloud-101"
        assert host_key_alias(self.ROW) == alias
        moved = {**self.ROW, "region": "somewhere else", "public_ip": "1.1.1.1", "port": 2222}
        assert host_key_alias(moved) == alias
        assert host_key_alias({**self.ROW, "id": "examplecloud-a b"}) == "examplecloud:examplecloud-a_b"
        assert HostKeyTarget.for_connection("9.9.9.9", 2222, instance=self.ROW).name == alias

    def test_custom_and_shared_rows_stay_as_they_were(self, registered_fake):  # noqa: F811
        assert host_key_alias({**self.ROW, "is_custom": True}) is None
        assert host_key_alias({**self.ROW, "is_shared": True}) is None

    def test_ids_that_differ_only_in_case_have_different_names(self, registered_fake):  # noqa: F811
        # OpenSSH writes and compares a known_hosts name in lower case.
        names = [
            host_key_alias({**self.ROW, "id": f"examplecloud-{native}"})
            for native in ("db1", "DB1", "Db1")
        ]
        assert names == [name.lower() for name in names]
        assert len(set(names)) == 3
        assert names[0] == "examplecloud:examplecloud-db1"

    @pytest.mark.real_ssh_process  # runs the real client only to evaluate its configuration
    @pytest.mark.skipif(shutil.which("ssh") is None, reason="OpenSSH client not installed")
    def test_openssh_keeps_the_name_as_it_is(self, known_hosts, registered_fake):  # noqa: F811
        row = {**self.ROW, "id": "examplecloud-VM.Prod_01"}
        options = ssh_host_keys.host_key_alias_options(row, _policy())
        resolved = subprocess.run(
            ["ssh", "-F", "/dev/null", "-G", "-o", *options, "9.9.9.9"],
            capture_output=True, text=True, timeout=10, check=True,
        ).stdout.splitlines()
        assert f"hostkeyalias {host_key_alias(row)}" in resolved

    @pytest.mark.real_ssh_process  # runs ssh-keygen to read a known_hosts file
    @pytest.mark.skipif(shutil.which("ssh-keygen") is None, reason="OpenSSH not installed")
    def test_a_moved_server_is_checked_against_the_key_already_trusted(
        self, known_hosts, registered_fake,  # noqa: F811
    ):
        key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
        known_hosts.servonaut.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        known_hosts.servonaut.write_text(f"examplecloud:examplecloud-101 {key}\n")
        known_hosts.servonaut.chmod(0o600)
        assert ssh_host_keys.trusted_host_keys(self.ROW, "1.1.1.1", 2222) == [key]
