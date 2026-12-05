"""SCP service for file transfer operations."""

from __future__ import annotations
import asyncio
import logging
import os
import subprocess
from typing import List, Optional, Tuple

from servonaut.services.interfaces import SCPServiceInterface
from servonaut.services.ssh_host_keys import (
    HostKeyPolicy, identity_file_args, pinned_alias_options, pinned_host_key_options,
)
from servonaut.utils import scp_client
from servonaut.utils.ssh_names import check_ssh_target
from servonaut.utils.ssh_option_policy import raise_if_refused
from servonaut.utils.ssh_utils import run_ssh
from servonaut.config.schema import SSHConfig

logger = logging.getLogger(__name__)

_SCP = "scp"


class SCPService(SCPServiceInterface):
    """SCP service implementing file transfer operations.

    Uses same ProxyJump pattern as SSH for bastion support.
    Uses IdentitiesOnly=yes when a key is specified to prevent auth failures.

    Args:
        ssh_config: SSH keepalive / timeout / host-key settings. Defaults to
            ``SSHConfig()`` (30 s keepalive interval, 5 retries, 15 s
            connect timeout, ``accept-new`` host keys) so existing
            ``SCPService()`` callers keep working without any change.
        transfer_timeout_seconds: Subprocess timeout for a single SCP
            transfer. Defaults to 300 s. Pass
            ``config.mcp.transfer_timeout_seconds`` from construction
            sites that are aware of the MCP config.
    """

    def __init__(
        self,
        ssh_config: Optional[SSHConfig] = None,
        transfer_timeout_seconds: int = 300,
    ) -> None:
        self._ssh_config = ssh_config if ssh_config is not None else SSHConfig()
        self._transfer_timeout_seconds = transfer_timeout_seconds
        # Ask the client about -s now, off the thread that draws the screen.
        scp_client.warm_up(_SCP)

    def build_upload_command(
        self,
        local_path: str,
        remote_path: str,
        host: str,
        username: str,
        key_path: Optional[str] = None,
        proxy_jump: Optional[str] = None,
        proxy_args: Optional[List[str]] = None,
        port: Optional[int] = None,
        extra_options: Optional[List[str]] = None,
        identity_agent: Optional[str] = None,
        identity_file: Optional[str] = None,
        certificate_file: Optional[str] = None,
        known_hosts_file: Optional[str] = None,
        *,
        recursive: bool = False,
    ) -> List[str]:
        """Build SCP upload command.

        Format: scp [options] local user@host:remote

        Args:
            local_path: Local file/directory path.
            remote_path: Remote destination path.
            host: Target hostname or IP.
            username: SSH username.
            key_path: Path to SSH key (optional if using agent).
            proxy_jump: ProxyJump string (user@host).
            proxy_args: List of SSH proxy arguments (takes precedence over proxy_jump).
            extra_options: Extra ``-o KEY=VALUE`` entries for the target connection.
            identity_agent: Explicit private-agent socket for a native Vault
                key. The environment is never modified.
            identity_file: Public key corresponding to the private-agent
                identity, used to select it under ``IdentitiesOnly=yes``.
            certificate_file: Public OpenSSH certificate for the agent key.
            known_hosts_file: Verified Vault host-key pins. When set, the
                configurable host-key policy is deliberately omitted.
            recursive: Copy a folder and its contents when explicitly requested.

        Returns:
            List of command arguments for subprocess.
        """
        raise_if_refused(extra_options, proxy_args)
        check_ssh_target(host, username)
        sftp = scp_client.supports_sftp_flag(_SCP)
        cmd = self._build_base_args(
            key_path, proxy_jump, proxy_args, port, extra_options,
            identity_agent, identity_file, certificate_file, known_hosts_file,
            sftp=sftp, host=host,
        )
        # "--" keeps a path that starts with "-" from being read as an scp
        # option (such as "-oProxyCommand=...", which runs a local program).
        if recursive:
            cmd.append('-r')
        cmd.append('--')
        cmd.append(scp_client.local_operand(local_path))
        cmd.append(f'{username}@{host}:{self._remote_path(remote_path, sftp=sftp, download=False)}')
        logger.debug("Built SCP upload command: %s", ' '.join(cmd))
        return cmd

    def build_download_command(
        self,
        remote_path: str,
        local_path: str,
        host: str,
        username: str,
        key_path: Optional[str] = None,
        proxy_jump: Optional[str] = None,
        proxy_args: Optional[List[str]] = None,
        port: Optional[int] = None,
        extra_options: Optional[List[str]] = None,
        identity_agent: Optional[str] = None,
        identity_file: Optional[str] = None,
        certificate_file: Optional[str] = None,
        known_hosts_file: Optional[str] = None,
        *,
        recursive: bool = False,
    ) -> List[str]:
        """Build SCP download command.

        Format: scp [options] user@host:remote local

        Args:
            remote_path: Remote file/directory path.
            local_path: Local destination path.
            host: Target hostname or IP.
            username: SSH username.
            key_path: Path to SSH key (optional if using agent).
            proxy_jump: ProxyJump string (user@host).
            proxy_args: List of SSH proxy arguments (takes precedence over proxy_jump).
            extra_options: Extra ``-o KEY=VALUE`` entries for the target connection.
            identity_agent: Explicit private-agent socket for a native Vault
                key. The environment is never modified.
            identity_file: Public key corresponding to the private-agent
                identity, used to select it under ``IdentitiesOnly=yes``.
            certificate_file: Public OpenSSH certificate for the agent key.
            known_hosts_file: Verified Vault host-key pins. When set, the
                configurable host-key policy is deliberately omitted.
            recursive: Copy a folder and its contents when explicitly requested.

        Returns:
            List of command arguments for subprocess.
        """
        raise_if_refused(extra_options, proxy_args)
        check_ssh_target(host, username)
        sftp = scp_client.supports_sftp_flag(_SCP)
        cmd = self._build_base_args(
            key_path, proxy_jump, proxy_args, port, extra_options,
            identity_agent, identity_file, certificate_file, known_hosts_file,
            sftp=sftp, host=host,
        )
        if recursive:
            cmd.append('-r')
        cmd.append('--')  # see build_upload_command
        cmd.append(f'{username}@{host}:{self._remote_path(remote_path, sftp=sftp, download=True)}')
        cmd.append(scp_client.local_operand(local_path))
        logger.debug("Built SCP download command: %s", ' '.join(cmd))
        return cmd

    async def execute_transfer(self, command: List[str]) -> Tuple[int, str, str]:
        """Execute SCP transfer command.

        Runs in executor to avoid blocking the event loop.

        Args:
            command: Command list from build_upload_command or build_download_command.

        Returns:
            Tuple of (returncode, stdout, stderr).
        """
        logger.info("Executing SCP transfer: %s", ' '.join(command))
        loop = asyncio.get_event_loop()

        timeout = self._transfer_timeout_seconds
        try:
            result = await loop.run_in_executor(
                None,
                # No terminal to prompt on; a bastion hop logs privately.
                lambda: run_ssh(
                    command,
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                    stdin=subprocess.DEVNULL,
                )
            )

            if result.returncode == 0:
                logger.info("SCP transfer completed successfully")
            else:
                logger.error("SCP transfer failed with code %d: %s", result.returncode, result.stderr)

            return result.returncode, result.stdout, result.stderr

        except subprocess.TimeoutExpired:
            logger.error("SCP transfer timed out after %d seconds", timeout)
            return 1, '', f'Transfer timed out after {timeout}s (raise mcp.transfer_timeout_seconds for large files)'
        except Exception as e:
            logger.error("SCP transfer error: %s", e)
            return 1, '', str(e)

    @staticmethod
    def _remote_path(remote_path: str, *, sftp: bool, download: bool) -> str:
        """The remote path as the local client needs it (see ``utils.scp_client``)."""
        remote_path = scp_client.remote_path_value(remote_path)
        if not sftp:
            return scp_client.legacy_remote_path(remote_path)
        # Over SFTP the client reads a download source as a pattern: escape what
        # a pattern reads specially. An upload target is taken as written.
        return scp_client.sftp_source_pattern(remote_path) if download else remote_path

    def _build_base_args(
        self,
        key_path: Optional[str],
        proxy_jump: Optional[str],
        proxy_args: Optional[List[str]] = None,
        port: Optional[int] = None,
        extra_options: Optional[List[str]] = None,
        identity_agent: Optional[str] = None,
        identity_file: Optional[str] = None,
        certificate_file: Optional[str] = None,
        known_hosts_file: Optional[str] = None,
        sftp: bool = False,
        host: Optional[str] = None,
    ) -> List[str]:
        """Build base SCP command arguments.

        Args:
            key_path: SSH key path.
            proxy_jump: ProxyJump string.
            proxy_args: List of SSH proxy arguments (takes precedence over proxy_jump).
            extra_options: Extra ``-o KEY=VALUE`` entries for the target connection.
            host: The target as the pinned ``known_hosts_file`` names it.

        Returns:
            List of base command arguments.
        """
        # OpenSSH honours the first value of an option. A Vault lease must
        # omit the configurable policy: emitting ``accept-new`` or ordinary
        # known-hosts paths first would defeat the verified pin file.
        if known_hosts_file:
            cmd = ['scp', *pinned_host_key_options(known_hosts_file)]
            if host:
                # As in SSHService.build_ssh_command: a HostName override
                # cannot move the lookup off the pinned name.
                cmd.extend(pinned_alias_options(known_hosts_file, host, port))
        else:
            cmd = ['scp', *HostKeyPolicy.from_ssh_config(self._ssh_config).ssh_options()]

        # SSH keepalive options — same values as build_ssh_command, guarding
        # against NAT/firewall drops during long transfers.
        _tcp_ka = 'yes' if self._ssh_config.tcp_keepalive else 'no'
        cmd.extend([
            '-o', f'ServerAliveInterval={self._ssh_config.server_alive_interval}',
            '-o', f'ServerAliveCountMax={self._ssh_config.server_alive_count_max}',
            '-o', f'TCPKeepAlive={_tcp_ka}',
            '-o', f'ConnectTimeout={self._ssh_config.connect_timeout}',
        ])

        # Add non-default port (SCP uses -P uppercase, unlike SSH's -p)
        if port is not None and port != 22:
            cmd.extend(['-P', str(port)])

        # Apply per-host extras (e.g. legacy algorithm negotiation). As in
        # SSHService.build_ssh_command: a Vault lease pins the host its key
        # names, so another HostKeyAlias (a cloud server's, or a user's own)
        # would look up a name the lease's file does not hold.
        if extra_options:
            for opt in extra_options:
                option_name = opt.split("=", 1)[0].strip().casefold() if opt else ""
                if known_hosts_file and option_name == "hostkeyalias":
                    continue
                if opt:
                    cmd.extend(['-o', opt])

        # Add proxy arguments (proxy_args takes precedence over proxy_jump)
        if proxy_args:
            cmd.extend(proxy_args)
        elif proxy_jump:
            cmd.extend(['-J', proxy_jump])

        # Add identity file with IdentitiesOnly to prevent "Too many auth failures"
        if key_path:
            expanded = os.path.expanduser(key_path)
            cmd.extend(['-o', 'IdentitiesOnly=yes', *identity_file_args(expanded)])
        elif identity_agent:
            cmd.extend(['-o', f'IdentityAgent={identity_agent}', '-o', 'IdentitiesOnly=yes'])
            if identity_file:
                cmd.extend(['-o', f'IdentityFile={os.path.expanduser(identity_file)}'])
            if certificate_file:
                cmd.extend(['-o', f'CertificateFile={certificate_file}'])

        # With -s the path travels as data and no remote shell reads it.
        if sftp:
            cmd.append('-s')

        return cmd
