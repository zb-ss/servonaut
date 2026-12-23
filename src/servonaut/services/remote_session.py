"""One server's SSH connection details, shared by remote listings and file panes.

Moved out of ``widgets/remote_tree.py`` so the tree and the Files panes
resolve the login (profile, vault / Bitwarden key, proxy, port) and build
their ``ssh`` commands in exactly one place.
"""

from __future__ import annotations

import asyncio
import logging
import os
import subprocess
from typing import Callable, List, Optional, Sequence, TYPE_CHECKING

from servonaut.config.schema import SSHConfig
from servonaut.services.bw_key_notice import BW_KEY_UNAVAILABLE, uses_bw_key
from servonaut.services.connection_service import hinted_login
from servonaut.services.remote_listing import _listing_error
from servonaut.services.shared_servers import shared_login
from servonaut.utils.ssh_utils import run_ssh

if TYPE_CHECKING:
    from servonaut.services.connection_service import ConnectionService
    from servonaut.services.ssh_service import SSHService

logger = logging.getLogger(__name__)


class RemoteSession:
    """Connection details of one server plus the way to run a command on it."""

    def __init__(
        self,
        *,
        instance: dict,
        ssh_service: "SSHService",
        connection_service: "ConnectionService",
        username: str,
        app_getter: Callable[[], object],
        connection_options: Optional[dict] = None,
        connection_timeout: Optional[int] = None,
        bw_key_reason: Optional[str] = None,
    ) -> None:
        self.instance = instance
        self.ssh_service = ssh_service
        self.connection_service = connection_service
        self.username = username
        self._app_getter = app_getter
        self.connection_timeout = (
            connection_timeout if connection_timeout is not None
            else SSHConfig().connect_timeout + SSHConfig().listing_allowance_seconds
        )
        self.bw_key_reason = bw_key_reason
        self._vault_lock = asyncio.Lock()
        self._shared_options: Optional[Callable[[], List[str]]] = None
        # The connection before the vault / Bitwarden resolution (set by the
        # first one), the last resolution, and whether ssh then refused the login.
        self._base_conn: Optional[dict] = None
        self.resolved: dict = {}
        self.login_refused = False

        # Resolve connection details once
        self.profile = connection_service.resolve_profile(instance)
        self.host = connection_service.get_target_host(instance, self.profile)
        self.proxy_args: List[str] = []
        if self.profile:
            self.proxy_args = connection_service.get_proxy_args(self.profile)
        self.extra_options: List[str] = connection_service.get_extra_options(
            instance, self.profile
        )
        self.port: Optional[int] = connection_service.get_target_port(instance)
        if connection_options is not None:
            self.key_path = connection_options.get('key_path')
        elif instance.get('is_custom'):
            self.key_path = instance.get('ssh_key') or instance.get('key_name') or None
        else:
            self.key_path = ssh_service.get_key_path(instance['id'])
            if not self.key_path and instance.get('key_name'):
                self.key_path = ssh_service.discover_key(instance['key_name'])
        # The server's vault credential, applied before the first command
        # (None until then): identity arguments for the ssh builder.
        self.identity: Optional[dict] = None
        if connection_options is not None:
            self.host = connection_options['host']
            self.username = connection_options['username']
            self.key_path = connection_options.get('key_path')
            self.proxy_args = list(connection_options.get('proxy_args') or [])
            self.port = connection_options.get('port')
            self.extra_options = list(connection_options.get('extra_options') or [])
            self.identity = {
                key: connection_options[key] for key in (
                    'identity_agent', 'identity_file', 'certificate_file', 'known_hosts_file',
                ) if connection_options.get(key)
            }

    @property
    def app(self):
        return self._app_getter()

    def set_shared_options(self, provider: Optional[Callable[[], List[str]]]) -> None:
        """Add ``provider()`` (e.g. ControlMaster options) to every built command."""
        self._shared_options = provider

    def drop_refused_key(self) -> None:
        """After ssh refused the login with the server's Bitwarden key, have it read again."""
        provider = getattr(self.app, "bw_ssh_keys", None)
        key_refused = getattr(provider, "key_refused", None)
        if callable(key_refused):
            key_refused(self.resolved)

    async def ensure_resolved(self) -> None:
        """Use the server's Servonaut Vault key, or its Bitwarden key, if it has one.

        Resolved once per session, except when the Bitwarden part needs another
        look (see ``should_resolve_again``), serialised by the session lock.

        Raises:
            RuntimeError: the server's vault credential cannot be used.
        """
        async with self._vault_lock:
            await self._apply_vault()

    async def _apply_vault(self) -> None:
        if self.identity is not None and not self.should_resolve_again():
            return
        from servonaut.screens._demo_resolve import fleet_rows, team_rows
        from servonaut.services.ssh_credentials import (
            VaultCredentialError, resolve_with_vault, ssh_identity_kwargs,
        )

        self.login_refused = False
        if self._base_conn is None:
            self._base_conn = {
                "host": self.host, "username": self.username, "key_path": self.key_path,
                "proxy_args": list(self.proxy_args), "port": self.port,
                "extra_options": list(self.extra_options), "profile": self.profile,
            }
        app = self.app
        try:
            resolved = await resolve_with_vault(
                dict(self._base_conn),
                self.instance,
                vault_runtime=getattr(app, "vault_command_service", None),
                connection_service=self.connection_service,
                cache=getattr(app, "vault_lease_cache", None),
                team_rows=team_rows(app),
                rows=fleet_rows(app),
                bw_keys=getattr(app, "bw_ssh_keys", None),
            )
        except VaultCredentialError as exc:
            raise RuntimeError(str(exc)) from exc
        self.host = resolved["host"]
        self.username = resolved["username"]
        self.key_path = resolved.get("key_path")
        self.proxy_args = list(resolved.get("proxy_args") or [])
        self.port = resolved.get("port")
        self.bw_key_reason = resolved.get(BW_KEY_UNAVAILABLE)
        self.resolved = dict(resolved)
        self.identity = {key: value for key, value in ssh_identity_kwargs(resolved).items() if value}

    def should_resolve_again(self) -> bool:
        """Whether the next command resolves the connection again.

        Only the session's own resolution (no caller-supplied connection
        options) is redone: after ssh refused the login while the Bitwarden
        key was missing or used, or when the Bitwarden key file it holds is
        gone (Bitwarden locked, signed out, the ref edited). A working one
        stays cached.
        """
        if self._base_conn is None:
            return False
        used_bw_key = uses_bw_key(self.resolved)
        if self.login_refused and (self.bw_key_reason or used_bw_key):
            return True
        return used_bw_key and not os.path.isfile(str(self.key_path or ""))

    def build_command(
        self, remote_command: Optional[str], extra_options: Sequence[str] = (),
    ) -> List[str]:
        """The ``ssh`` command line running *remote_command* on this server."""
        options = list(self.extra_options)
        if self._shared_options is not None:
            options.extend(self._shared_options())
        options.extend(extra_options)
        return self.ssh_service.build_ssh_command(
            host=self.host,
            username=self.username,
            key_path=self.key_path,
            remote_command=remote_command,
            proxy_args=self.proxy_args,
            port=self.port,
            extra_options=options,
            **(self.identity or {}),
        )

    def run(
        self, remote_command: str, *, binary: bool = False, full_error: bool = False,
        timeout: Optional[float] = None,
    ) -> tuple:
        """Run a remote command. Returns ``(stdout, error_or_None)``.

        A non-None second element is a cleaned, user-facing error string; the
        caller decides whether to retry (e.g. with sudo) or surface it. When
        the command ran, the string's ``returncode`` is its exit code (255:
        ssh itself failed). ``binary`` reads bytes (literal names must not be
        decoded by the platform) and ``full_error`` keeps every stderr line
        instead of the last.
        """
        ssh_cmd = self.build_command(remote_command)
        try:
            # No terminal to prompt on; ssh's messages go to a private log
            # and come back at the start of stderr.
            result = run_ssh(
                ssh_cmd,
                capture_output=True,
                text=not binary,
                timeout=timeout if timeout is not None else self.connection_timeout,
                stdin=subprocess.DEVNULL,
            )
        except subprocess.TimeoutExpired:
            return "", "Connection timed out"
        except Exception as e:  # noqa: BLE001
            return "", str(e)

        stdout = result.stdout.decode('utf-8', errors='surrogateescape') if isinstance(result.stdout, bytes) else result.stdout
        stderr = result.stderr.decode('utf-8', errors='replace') if isinstance(result.stderr, bytes) else result.stderr
        if result.returncode != 0:
            stderr = stderr.strip()
            # Extract the meaningful last line (skip SSH warnings).
            stderr_lines = [
                line for line in stderr.splitlines()
                if not line.startswith("Warning:")
            ]
            detail = '\n'.join(stderr_lines) if full_error else (stderr_lines[-1] if stderr_lines else stderr)
            return "", _listing_error(detail or "ls failed", result.returncode)

        return stdout, None


def resolve_login_username(app, instance: dict) -> str:
    """The login name for *instance*: a custom server's own, a shared server's, else the profile's."""
    config = app.config_manager.get()
    if instance.get('is_custom'):
        return instance.get('username') or 'root'
    if instance.get('is_shared') is True:
        return shared_login(
            instance, app.connection_service.resolve_profile(instance), config.default_username,
        )
    profile = app.connection_service.resolve_profile(instance)
    return hinted_login(instance, profile) or config.default_username


def build_remote_session(
    app, instance: dict, *, connection_options: Optional[dict] = None,
    bw_key_reason: Optional[str] = None,
) -> RemoteSession:
    """Build a :class:`RemoteSession` for *instance* using *app*'s services."""
    # Imported late: the screens package imports the widgets that import this module.
    from servonaut.screens._demo_resolve import connection_instance

    # Demo mode redacts the row on screen; connect to the real record.
    instance = connection_instance(app, instance)
    config = app.config_manager.get()
    return RemoteSession(
        instance=instance,
        ssh_service=app.ssh_service,
        connection_service=app.connection_service,
        username=resolve_login_username(app, instance),
        app_getter=lambda: app,
        connection_options=connection_options,
        connection_timeout=config.ssh.connect_timeout + config.ssh.listing_allowance_seconds,
        bw_key_reason=bw_key_reason,
    )
