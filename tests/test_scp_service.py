import pytest
"""Tests for SCP service."""

import subprocess

from servonaut.services.scp_service import SCPService
from servonaut.config.schema import SSHConfig


class TestSCPService:

    def setup_method(self):
        self.scp_service = SCPService()


class TestBuildUploadCommand(TestSCPService):

    @pytest.mark.parametrize('direction', ['upload', 'download'])
    @pytest.mark.parametrize('modern', [True, False])
    def test_recursive_flag_preserves_paths_and_precedes_operands(self, monkeypatch, direction, modern):
        from servonaut.utils import scp_client
        monkeypatch.setattr(scp_client, '_answers', {'scp': modern})
        build = getattr(self.scp_service, f'build_{direction}_command')
        kwargs = dict(local_path='/tmp/folder with spaces', remote_path="/srv/it's [a]", host='web-1', username='deploy')
        recursive = build(**kwargs, recursive=True)
        plain = build(**kwargs)
        assert recursive.index('-r') < recursive.index('--')
        assert [arg for arg in recursive if arg != '-r'] == plain
        assert recursive[-2:] == plain[-2:]

    def test_basic(self):
        cmd = self.scp_service.build_upload_command(
            local_path='/tmp/file.txt',
            remote_path='/home/ec2-user/',
            host='9.9.9.9',
            username='ec2-user',
        )
        assert cmd[0] == 'scp'
        assert 'StrictHostKeyChecking=accept-new' in cmd
        assert '/tmp/file.txt' in cmd
        assert 'ec2-user@9.9.9.9:/home/ec2-user/' in cmd  # leak-guard:allow (AWS default account, not a personal path)

    def test_includes_keepalive_options(self):
        """SCP base args carry the same keepalive options as SSH."""
        cmd = self.scp_service.build_upload_command(
            local_path='/tmp/file.txt',
            remote_path='/home/ec2-user/',  # leak-guard:allow (AWS default account, not a personal path)
            host='9.9.9.9',
            username='ec2-user',
        )
        assert 'ServerAliveInterval=30' in cmd
        assert 'ServerAliveCountMax=5' in cmd
        assert 'TCPKeepAlive=yes' in cmd
        assert 'ConnectTimeout=15' in cmd

    def test_custom_ssh_config_values_flow_through(self):
        """Custom SSHConfig values are reflected in SCP base args."""
        custom_ssh = SSHConfig(
            server_alive_interval=120,
            server_alive_count_max=2,
            tcp_keepalive=False,
            connect_timeout=10,
        )
        svc = SCPService(ssh_config=custom_ssh)
        cmd = svc.build_upload_command(
            local_path='/tmp/f', remote_path='/remote',
            host='9.9.9.9', username='user',
        )
        assert 'ServerAliveInterval=120' in cmd
        assert 'ServerAliveCountMax=2' in cmd
        assert 'TCPKeepAlive=no' in cmd
        assert 'ConnectTimeout=10' in cmd

    def test_with_key(self):
        cmd = self.scp_service.build_upload_command(
            local_path='/tmp/file.txt',
            remote_path='/home/ec2-user/',
            host='9.9.9.9',
            username='ec2-user',
            key_path='/path/to/key.pem',
        )
        assert '-i' in cmd
        assert '/path/to/key.pem' in cmd
        assert 'IdentitiesOnly=yes' in cmd

    def test_with_proxy_jump(self):
        cmd = self.scp_service.build_upload_command(
            local_path='/tmp/file.txt',
            remote_path='/home/ec2-user/',
            host='10.0.1.1',
            username='ec2-user',
            proxy_jump='bastion@jump.example.com',
        )
        assert '-J' in cmd
        assert 'bastion@jump.example.com' in cmd

    def test_proxy_args_takes_precedence(self):
        cmd = self.scp_service.build_upload_command(
            local_path='/tmp/file.txt',
            remote_path='/home/ec2-user/',
            host='10.0.1.1',
            username='ec2-user',
            proxy_jump='ignored@host',
            proxy_args=['-o', 'ProxyCommand=ssh -W %h:%p bastion'],
        )
        assert '-J' not in cmd
        assert 'ProxyCommand=ssh -W %h:%p bastion' in cmd

    def test_a_vault_lease_looks_up_the_pinned_name_not_the_cloud_alias(self):
        # The lease pins the host its key names; another alias would look up
        # a name its known_hosts file does not hold (as build_ssh_command does).
        extra = ['HostKeyAlias=aws:eu-west-2:i-0123456789abcdef0', 'ServerAliveInterval=5']
        leased = self.scp_service.build_upload_command(
            local_path='/tmp/a', remote_path='/srv/a', host='9.9.9.9', username='deploy',
            extra_options=extra, identity_agent='/tmp/agent.sock', identity_file='/tmp/key.pub',
            known_hosts_file='/tmp/vault-known-hosts', port=2222,
        )
        plain = self.scp_service.build_upload_command(
            local_path='/tmp/a', remote_path='/srv/a', host='9.9.9.9', username='deploy',
            extra_options=extra,
        )

        assert [arg for arg in leased if arg.startswith('HostKeyAlias=')] == ['HostKeyAlias=[9.9.9.9]:2222']
        assert 'ServerAliveInterval=5' in leased
        assert 'HostKeyAlias=aws:eu-west-2:i-0123456789abcdef0' in plain

    def test_a_team_ca_lease_keeps_the_host_name_its_certificate_is_checked_against(self, tmp_path):
        # ssh checks a host certificate's principals against HostKeyAlias; the
        # CA signs host names, never [host]:port (as build_ssh_command does).
        known_hosts = tmp_path / 'team.known_hosts'
        known_hosts.write_text('@cert-authority [9.9.9.9]:2222 ssh-ed25519 AAAA\n', encoding='ascii')
        leased = self.scp_service.build_upload_command(
            local_path='/tmp/a', remote_path='/srv/a', host='9.9.9.9', username='deploy',
            extra_options=['HostKeyAlias=server-1'], identity_agent='/tmp/agent.sock',
            identity_file='/tmp/key.pub', certificate_file='/tmp/key-cert.pub',
            known_hosts_file=str(known_hosts), port=2222,
        )

        assert not [arg for arg in leased if arg.startswith('HostKeyAlias=')]

    @pytest.mark.real_ssh_process  # runs the real client only to evaluate its configuration
    def test_native_vault_transfer_uses_only_verified_host_key_policy(self):
        command = self.scp_service.build_upload_command(
            local_path='/tmp/file.txt',
            remote_path='/srv/file.txt',
            host='web-1.example.net',
            username='deploy',
            identity_agent='/tmp/servonaut-agent.sock',
            identity_file='/tmp/servonaut-agent-key.pub',
            certificate_file='/tmp/device-cert.pub',
            known_hosts_file='/tmp/vault-known-hosts',
        )

        assert '-i' not in command
        assert 'StrictHostKeyChecking=accept-new' not in command
        assert 'UserKnownHostsFile=/tmp/vault-known-hosts' in command
        assert 'StrictHostKeyChecking=yes' in command
        assert 'IdentityAgent=/tmp/servonaut-agent.sock' in command
        assert 'IdentityFile=/tmp/servonaut-agent-key.pub' in command
        assert 'CertificateFile=/tmp/device-cert.pub' in command

        # scp has no -G mode. Its target options are parsed by ssh, so prove
        # the equivalent OpenSSH configuration with the exact scp -o prefix.
        option_end = command.index('--')
        probe = subprocess.run(
            [
                'ssh', '-F', '/dev/null', '-G', *command[1:option_end],
                'deploy@web-1.example.net',  # leak-guard:allow — example host
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        effective = dict(
            line.split(' ', 1) for line in probe.stdout.splitlines() if ' ' in line
        )
        assert effective['stricthostkeychecking'] == 'true'
        assert effective['userknownhostsfile'] == '/tmp/vault-known-hosts'


class TestBuildDownloadCommand(TestSCPService):

    def test_basic(self):
        cmd = self.scp_service.build_download_command(
            remote_path='/var/log/app.log',
            local_path='/tmp/',
            host='9.9.9.9',
            username='ec2-user',
        )
        assert cmd[0] == 'scp'
        assert 'ec2-user@9.9.9.9:/var/log/app.log' in cmd
        assert '/tmp/' in cmd

    def test_argument_order(self):
        upload = self.scp_service.build_upload_command(
            local_path='/local',
            remote_path='/remote',
            host='9.9.9.9',
            username='user',
        )
        download = self.scp_service.build_download_command(
            remote_path='/remote',
            local_path='/local',
            host='9.9.9.9',
            username='user',
        )
        # Upload: ... local user@host:remote
        assert upload[-2] == '/local'
        assert upload[-1] == 'user@9.9.9.9:/remote'
        # Download: ... user@host:remote local
        assert download[-2] == 'user@9.9.9.9:/remote'
        assert download[-1] == '/local'


class TestSCPServiceDefaults:

    def test_default_constructor_uses_ssh_config_defaults(self):
        """SCPService() with no args uses SSHConfig() defaults."""
        svc = SCPService()
        assert svc._ssh_config.server_alive_interval == 30
        assert svc._ssh_config.server_alive_count_max == 5
        assert svc._ssh_config.tcp_keepalive is True
        assert svc._ssh_config.connect_timeout == 15
        assert svc._transfer_timeout_seconds == 300

    def test_custom_transfer_timeout_stored(self):
        svc = SCPService(transfer_timeout_seconds=600)
        assert svc._transfer_timeout_seconds == 600
