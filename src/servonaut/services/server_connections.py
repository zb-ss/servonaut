"""One shared SSH connection per server that the Files screen has open.

Listing, size polling and remote file operations used to open an SSH
connection each, which through a bastion is two handshakes per command. The
pool gives every open server one OpenSSH master (see ``ssh_mux``) and counts
its users; the last release closes it. Where multiplexing is unsupported, or
the master cannot be opened, every command simply runs on its own connection
and the first real command reports the real error.
"""
from __future__ import annotations

import asyncio
import logging
import time
from subprocess import CalledProcessError
from typing import Any, Dict, Optional

from servonaut.config.schema import SSHConfig
from servonaut.services.bw_key_notice import bw_key_notice
from servonaut.services.remote_listing import RemoteListing, _listing_error
from servonaut.services.remote_session import RemoteSession, build_remote_session
from servonaut.services.ssh_host_keys import SSH_FAILURE_EXIT_CODE
from servonaut.services.ssh_mux import ControlMaster, multiplexing_supported
from servonaut.utils.ssh_utils import is_ssh_own_login_refusal

logger = logging.getLogger(__name__)

_OPEN_FAILURES = (CalledProcessError, asyncio.TimeoutError, OSError, RuntimeError)


class ServerConnection:
    """A server's session, its listing helper and (when it opened) its master."""

    def __init__(
        self, session: RemoteSession, master: Optional[ControlMaster] = None,
        *, reopen_backoff_seconds: Optional[float] = None,
    ) -> None:
        self.session = session
        # Shortest pause between two attempts to reopen a lost master
        # (ssh.shared_connection_reopen_backoff_seconds).
        self._reopen_backoff = (
            reopen_backoff_seconds if reopen_backoff_seconds is not None
            else SSHConfig().shared_connection_reopen_backoff_seconds
        )
        self.listing = RemoteListing(session, literal_paths=True)
        self._master = master
        self._lock = asyncio.Lock()
        self._next_reopen_at = 0.0
        self.shared = False

    @property
    def master(self) -> Optional[ControlMaster]:
        return self._master

    async def open(self) -> bool:
        """Try to start the master; False (and direct commands) when that is not possible."""
        master = self._master
        if master is None or not multiplexing_supported():
            return False
        self._next_reopen_at = time.monotonic() + self._reopen_backoff
        try:
            await self.session.ensure_resolved()
            opened = await master.open(self._argv_for_options)
        except _OPEN_FAILURES as exc:
            logger.debug("Shared SSH connection not opened (%s); using one connection per command", type(exc).__name__)
            return False
        if not opened:
            logger.debug("Shared SSH connection not available; using one connection per command")
            return False
        self.shared = True
        self.session.set_shared_options(self._shared_options)
        return True

    def _argv_for_options(self, options: list) -> list:
        return self.session.build_command(None, extra_options=options)

    def _shared_options(self) -> list:
        master = self._master
        if master is not None and master.is_open and master.socket_alive():
            return master.command_options()
        return []

    def shared_command_options(self) -> list:
        """The ssh options that join this server's open master ([] when none is open)."""
        return self._shared_options()

    async def ensure_master(self) -> None:
        """Reopen the master when it ended (ControlPersist expires when idle).

        A lost master is retried at most once per reopen backoff, so
        an unreachable server is not asked for a new login on every command.
        """
        master = self._master
        if master is None or (self.shared and master.is_open and master.socket_alive()):
            return
        async with self._lock:
            if master.is_open and master.socket_alive():
                return
            if self.shared:
                master.mark_lost()
                self.shared = False
            now = time.monotonic()
            if now < self._next_reopen_at:
                return
            self._next_reopen_at = now + self._reopen_backoff
            await self.open()

    async def _ensure_master_alive(self) -> None:
        await self.ensure_master()

    async def run(self, remote_command: str, *, timeout: Optional[float] = None) -> tuple:
        """Run *remote_command*; returns ``(stdout, error_or_None)`` like ``RemoteSession.run``."""
        await self.session.ensure_resolved()
        await self._ensure_master_alive()
        stdout, error = await asyncio.to_thread(self.session.run, remote_command, timeout=timeout)
        return stdout, self._classify_refusal(error) if error else error

    def _classify_refusal(self, error: str) -> str:
        """Treat a login refusal here as the listing does: flag it and name the Bitwarden key.

        The first command of a connection is not a listing, so without this
        the refusal would reach the user as ssh's raw line and the refused key
        would never be read again.
        """
        returncode = getattr(error, "returncode", None)
        if not is_ssh_own_login_refusal(error, ssh_failed=returncode == SSH_FAILURE_EXIT_CODE):
            return error
        session = self.session
        session.login_refused = True
        session.drop_refused_key()
        notice = bw_key_notice(session.bw_key_reason)
        if not notice:
            return error
        return _listing_error(notice, returncode if returncode is not None else SSH_FAILURE_EXIT_CODE)

    async def close(self) -> None:
        """End the master. Never raises."""
        master = self._master
        self.shared = False
        self.session.set_shared_options(None)
        if master is None:
            return
        try:
            await master.close(self._argv_for_options)
        except Exception as exc:  # noqa: BLE001 - ControlPersist ends it anyway
            logger.debug("Closing the shared SSH connection failed (%s)", type(exc).__name__)


class _Entry:
    def __init__(self) -> None:
        self.connection: Optional[ServerConnection] = None
        self.refs = 0
        self.lock = asyncio.Lock()


class ServerConnectionPool:
    """Ref-counted shared connections, one per server."""

    def __init__(self, app: Any) -> None:
        self._app = app
        self._entries: Dict[str, _Entry] = {}

    @staticmethod
    def _key(app: Any, instance: dict) -> str:
        from servonaut.screens._demo_resolve import connection_instance

        real = connection_instance(app, instance) or instance
        return str(real.get("id", ""))

    def _build(self, instance: dict) -> ServerConnection:
        config = self._app.config_manager.get()
        master = ControlMaster(
            persist_seconds=config.ssh.shared_connection_persist_seconds,
            connect_timeout=config.ssh.connect_timeout,
            socket_dir=self._socket_dir(config),
        ) if multiplexing_supported() else None
        return ServerConnection(
            build_remote_session(self._app, instance), master,
            reopen_backoff_seconds=config.ssh.shared_connection_reopen_backoff_seconds,
        )

    @staticmethod
    def _socket_dir(config: Any) -> str:
        value = getattr(getattr(config, "memory", None), "ssh_control_socket_dir", "")
        return value if isinstance(value, str) else ""

    async def acquire(self, instance: dict) -> ServerConnection:
        """The server's connection, opened by the first caller; counts one more user."""
        key = self._key(self._app, instance)
        entry = self._entries.setdefault(key, _Entry())
        entry.refs += 1
        built: Optional[ServerConnection] = None
        try:
            async with entry.lock:
                if entry.connection is None:
                    built = self._build(instance)
                    await built.open()
                    entry.connection = built
                    built = None  # the entry owns it now
                return entry.connection
        except BaseException:
            # Also a cancelled caller (the lock wait or the master handshake).
            entry.refs -= 1
            if entry.refs <= 0 and self._entries.get(key) is entry:
                self._entries.pop(key, None)
            if built is not None:
                # Remove the half-open master and its socket folder, even when cancelled.
                await asyncio.shield(built.close())
            raise

    async def release(self, instance_id: str) -> None:
        """One user fewer; the last one closes the master and forgets the connection."""
        entry = self._entries.get(instance_id)
        if entry is None:
            return
        entry.refs -= 1
        if entry.refs > 0:
            return
        async with entry.lock:
            if entry.refs > 0:
                return
            self._entries.pop(instance_id, None)
            if entry.connection is not None:
                await entry.connection.close()

    async def close_all(self) -> None:
        """Close every master. Never raises."""
        entries, self._entries = list(self._entries.values()), {}
        for entry in entries:
            try:
                if entry.connection is not None:
                    await entry.connection.close()
            except Exception as exc:  # noqa: BLE001
                logger.debug("Closing a shared SSH connection failed (%s)", type(exc).__name__)
