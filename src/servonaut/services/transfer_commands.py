"""Building scp commands for one server, and explaining why one failed.

The non-UI half of a file transfer: pick host, user, key,
proxy and port for a connection record, apply the server's vault or Bitwarden
credential, build the scp argv through ``app.scp_service`` and turn a failed
run into one readable line (host-key refusal, Bitwarden key notice, ...).
Everything takes the app and the connection record; nothing here touches a
screen.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, List, Optional, Sequence

from servonaut.utils.demo_display import fleet_rows, team_rows
from servonaut.services.bw_key_notice import BW_KEY_UNAVAILABLE, bw_key_notice, uses_bw_key
from servonaut.services.connection_service import hinted_login
from servonaut.services.ssh_host_keys import (
    SCP_REFUSAL_EXIT_CODES,
    SSH_FAILURE_EXIT_CODE,
    HostKeyPolicy,
    HostKeyTarget,
    detect_host_key_problem,
)
from servonaut.utils.ssh_names import SSHRefusal
from servonaut.utils.ssh_utils import is_ssh_own_login_refusal

logger = logging.getLogger(__name__)

# First on the command line: OpenSSH keeps the first value of an option.
RELAY_SSH_OPTIONS = ('ForwardAgent=no', 'RequestTTY=no')


@dataclass
class TransferOptions:
    """Resolved connection options for one server plus what the failure text needs."""

    options: dict
    host_key_target: Optional[HostKeyTarget] = None
    bw_key_reason: Any = None
    bw_resolved: dict = field(default_factory=dict)


def ssh_failed(error: BaseException | None) -> bool:
    """Whether *error* is ssh failing on its own (exit 255), not a remote command."""
    return getattr(error, "returncode", None) == SSH_FAILURE_EXIT_CODE


def transfer_options(app: Any, conn: dict) -> TransferOptions:
    """Host, user, key, proxy, port and options for *conn* (local keys).

    Custom servers use their own username, key and port, as the other connect
    paths do; everything else takes the username from the connection profile
    or the configured default.
    """
    connection_service = app.connection_service
    profile = connection_service.resolve_profile(conn)

    if conn.get('is_shared') is True:
        from servonaut.services.shared_servers import shared_login

        username = shared_login(conn, profile, app.config_manager.get().default_username)
        key_path = None
    elif conn.get('is_custom'):
        username = conn.get('username') or 'root'
        key_path = conn.get('ssh_key') or None
    else:
        username = (
            hinted_login(conn, profile)
            or app.config_manager.get().default_username
        )
        key_path = None
    # Per-instance / default key, then ~/.ssh discovery.
    key_path = key_path or app.ssh_service.get_key_path(conn['id'])
    if not key_path and conn.get('key_name'):
        key_path = app.ssh_service.discover_key(conn['key_name'])

    options = {
        'host': connection_service.get_target_host(conn, profile),
        'username': username,
        'key_path': key_path,
        'proxy_args': connection_service.get_proxy_args(profile) if profile else [],
        'port': connection_service.get_target_port(conn),
        'extra_options': connection_service.get_extra_options(conn, profile),
    }
    target = HostKeyTarget.for_connection(
        options['host'], options['port'], instance=conn, profile=profile,
    )
    return TransferOptions(options=options, host_key_target=target)


async def resolved_transfer_options(app: Any, conn: dict) -> TransferOptions:
    """:func:`transfer_options` with the server's vault / Bitwarden credential applied.

    Raises:
        VaultCredentialError: the server's vault credential cannot be used.
    """
    from servonaut.services.ssh_credentials import resolve_with_vault, ssh_identity_kwargs

    base = transfer_options(app, conn)
    options = base.options
    resolved = await resolve_with_vault(
        options, conn,
        vault_runtime=getattr(app, "vault_command_service", None),
        connection_service=app.connection_service,
        cache=getattr(app, "vault_lease_cache", None),
        team_rows=team_rows(app),
        rows=fleet_rows(app),
        bw_keys=getattr(app, "bw_ssh_keys", None),
    )
    result = TransferOptions(
        options=options,
        host_key_target=base.host_key_target,
        bw_key_reason=resolved.get(BW_KEY_UNAVAILABLE),
        # Kept for a refused login (see bw_auth_notice); never splatted into a builder.
        bw_resolved=dict(resolved),
    )
    if resolved.get("identity_agent") is None:
        # No vault key for the server: its hop may still use the bastion's,
        # and its key may be the server's Bitwarden one.
        options = {**options, "proxy_args": resolved.get("proxy_args", options.get("proxy_args"))}
        if uses_bw_key(resolved):
            options["key_path"] = resolved.get("key_path")
        result.options = options
        return result
    result.options = {
        **{key: resolved.get(key) for key in options},
        **{key: value for key, value in ssh_identity_kwargs(resolved).items() if value},
    }
    result.host_key_target = HostKeyTarget.for_connection(
        result.options['host'], result.options['port'], instance=conn,
        profile=app.connection_service.resolve_profile(conn),
    )
    return result


def command_for(
    app: Any, direction: str, options: dict, local_path: str, remote_path: str,
    *, recursive: bool = False,
) -> List[str]:
    """The scp argv for *options* in *direction* ('upload' or 'download')."""
    if recursive:
        options = {**options, 'recursive': True}
    if direction == "upload":
        return app.scp_service.build_upload_command(
            local_path=local_path, remote_path=remote_path, **options,
        )
    return app.scp_service.build_download_command(
        remote_path=remote_path, local_path=local_path, **options,
    )


def relay_leg_command(
    app: Any, options: dict, remote_command: str, shared_options: Sequence[str] = (),
) -> List[str]:
    """The ssh argv for one leg of a server-to-server copy."""
    extra = [*RELAY_SSH_OPTIONS, *(options.get('extra_options') or []), *shared_options]
    return app.ssh_service.build_ssh_command(
        remote_command=remote_command, **{**options, 'extra_options': extra},
    )


def bw_auth_notice(
    app: Any, resolved: Optional[TransferOptions], error_text: str, *, ssh_failed: bool,
) -> Optional[str]:
    """The Bitwarden cause when ssh refused the login and the server's Bitwarden key was not used.

    *ssh_failed*: ssh or scp exited with its own failure code; with it, only
    ssh's own refusal line counts (a remote error can contain the same words).
    A refusal of the server's Bitwarden key also has it read again on the next
    transfer (which resolves again).
    """
    if not is_ssh_own_login_refusal(error_text or "", ssh_failed=ssh_failed):
        return None
    key_refused = getattr(getattr(app, "bw_ssh_keys", None), "key_refused", None)
    if callable(key_refused):
        key_refused((resolved.bw_resolved if resolved else None) or {})
    return bw_key_notice(resolved.bw_key_reason if resolved else None)


def describe_exception(app: Any, resolved: Optional[TransferOptions], error: BaseException) -> str:
    """The text for a transfer that raised instead of exiting nonzero."""
    raw = str(error)
    if isinstance(error, SSHRefusal):
        # A connection Servonaut will not start: say why, as it is.
        return raw
    return bw_auth_notice(app, resolved, raw, ssh_failed=ssh_failed(error)) or raw


def describe_failure(
    app: Any, resolved: Optional[TransferOptions], returncode: int, stdout: str, stderr: str,
    *, exit_codes: Sequence[int] = SCP_REFUSAL_EXIT_CODES,
) -> str:
    """The text for a transfer whose scp exited nonzero.

    A refused host key gets the one-line explanation instead of OpenSSH's full
    warning banner; a refused Bitwarden login gets the key notice.
    """
    target = resolved.host_key_target if resolved else None
    # scp has no private log; legacy scp exits 1.
    problem = target and detect_host_key_problem(
        stderr or "", returncode, target,
        HostKeyPolicy.from_ssh_config(app.config_manager.get().ssh),
        stdout=stdout, exit_codes=exit_codes,
    )
    if problem:
        return problem.message
    notice = bw_auth_notice(
        app, resolved, stderr or '', ssh_failed=returncode in exit_codes,
    )
    return notice or stderr or 'Unknown error'


def last_error_line(text: str) -> str:
    """The last non-empty line of *text*, for a one-line failure."""
    lines = [line.strip() for line in (text or "").splitlines() if line.strip()]
    return lines[-1] if lines else "Transfer failed"
