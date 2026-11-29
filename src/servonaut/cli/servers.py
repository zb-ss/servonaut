"""CLI subcommand handlers for ``servonaut servers``.

Currently exposes one action: ``servonaut servers verify <id>``

The verify flow probes whether the configured Bitwarden Password Manager SSH
key can actually SSH into a managed instance, then POSTs the outcome to the
server-side audit endpoint.  Three outcomes per the locked wire contract:

- ``verified``   — ``bw get item`` returns the key AND ``ssh -o BatchMode=yes``
                   connects successfully.
- ``not_found``  — ``bw get item`` reports the item does not exist in the vault.
- ``auth_failed``— ``bw get item`` returns the key but ``ssh`` exits non-zero.
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import re
import subprocess
import sys
from typing import Any, Dict, List, Optional, Tuple

from servonaut.utils.ssh_names import SSHRefusal
from servonaut.utils.ssh_option_policy import raise_if_refused
from servonaut.services.bw_resolver import (
    BwResolver,
    BwCliMissingError,
    BwSessionMissingError,
)
from servonaut.services.connection_service import (
    ConnectionService,
    profile_route,
    rule_username,
)
from servonaut.services.ssh_ref_keying import RefKey, read_ref, ref_target
from servonaut.services.ssh_host_keys import (
    OFF_OPTIONS_ACCEPT_NEW,
    HostKeyPolicy,
    HostKeyTarget,
    detect_host_key_problem,
    host_key_alias_options,
    identity_file_args,
)
from servonaut.utils.instance_resolver import AmbiguousInstanceError, resolve_unique
from servonaut.utils.ssh_utils import run_ssh
from servonaut.utils.ephemeral_key import ephemeral_ssh_key

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Exit codes
# ---------------------------------------------------------------------------
_EXIT_SUCCESS = 0
_EXIT_VERIFY_FAILED = 1   # BW or SSH probe returned a non-verified status
_EXIT_FATAL = 2           # No ref stored / BW CLI missing / session locked / not logged in

# There is no CLI command that links a Bitwarden SSH key to a server; the TUI's
# SSH Ref editor does it (``k`` on the instance list). Team refs are shared
# per team and are set by a team admin.
_LINK_PERSONAL_REF_HINT = (
    "Link a Bitwarden SSH key in the Servonaut TUI first "
    "(run `servonaut`, select the server, press k)."
)
_LINK_TEAM_REF_HINT = "A team admin needs to link a Bitwarden SSH key for this server first."

# UUID-v4 regex for detecting team SharedServer ids.
_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)


# ---------------------------------------------------------------------------
# Async wrapper
# ---------------------------------------------------------------------------

def _run_async(coro: Any) -> Any:
    """Run *coro* synchronously via ``asyncio.run``."""
    return asyncio.run(coro)


# ---------------------------------------------------------------------------
# Headless service initialisation
# ---------------------------------------------------------------------------

def _init_headless_services() -> Tuple[Any, Any, Any, Any, Any, Any]:
    """Initialise services needed by ``servers verify``.

    Returns:
        ``(config_manager, auth_service, api_client,
           bw_ssh_config_service, team_service, custom_server_service)``
    """
    from servonaut.config.manager import ConfigManager
    from servonaut.services.auth_service import AuthService
    from servonaut.services.api_client import APIClient
    from servonaut.services.bw_ssh_config_service import BwSshConfigService
    from servonaut.services.team_service import TeamService
    from servonaut.services.custom_server_service import CustomServerService

    config_manager = ConfigManager()
    auth_service = AuthService()
    api_client = APIClient(auth_service)
    bw_ssh_config_service = BwSshConfigService(api_client)
    team_service = TeamService(api_client)
    custom_server_service = CustomServerService(config_manager)

    return (
        config_manager,
        auth_service,
        api_client,
        bw_ssh_config_service,
        team_service,
        custom_server_service,
    )


# ---------------------------------------------------------------------------
# Instance resolution helpers
# ---------------------------------------------------------------------------

async def _load_all_instances(
    config: Any,
    custom_server_service: Any,
    reference: str,
) -> List[Dict[str, Any]]:
    """Every server *reference* could mean is among these rows.

    Every account's cached servers (AWS, OVH, Hetzner) and the custom ones,
    plus each account never listed on this machine, read once (see
    ``CachedFleet.checked_rows``). An account whose servers could not be
    checked gets a note on stderr.
    """
    from servonaut.services.accounts.headless import CachedFleet

    checked = await CachedFleet.from_config(config, custom_server_service).checked_rows(reference)
    for note in checked.notes:
        print(note, file=sys.stderr)
    return checked.rows


def _find_instance(
    id_or_name: str,
    instances: List[Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    """The instance *id_or_name* names (id, name or ``<account>/<name>``).

    Raises:
        AmbiguousInstanceError: The reference names several servers.
    """
    return resolve_unique(id_or_name, instances)


# ---------------------------------------------------------------------------
# SSH probe
# ---------------------------------------------------------------------------

def _run_ssh_probe(
    key_path: str,
    user: str,
    host: str,
    port: Optional[int],
    timeout: int,
    host_key_policy: Optional[HostKeyPolicy] = None,
    instance: Optional[Dict[str, Any]] = None,
    route: Optional[Dict[str, Any]] = None,
) -> int:
    """Run ``ssh -o BatchMode=yes ... true`` and return the exit code.

    Treats :class:`subprocess.TimeoutExpired` as a connection failure (returns
    255 — same as ssh's own timeout exit code — so the caller maps it to
    ``auth_failed`` without crashing). A refused host key is printed to
    stderr with the command that clears a stale key.

    Args:
        host_key_policy: The configured host-key policy; the default
            (``accept-new``) when None.
        instance: The probed instance, so a cloud instance is pinned by
            its alias; None for a team server.
        route: The instance's connection-rule route (``profile_route``):
            its proxy arguments and extra options, the alias included.
            None for a team server, which only gets the alias options.
    """
    policy = host_key_policy or HostKeyPolicy.from_ssh_config(None)
    if route is not None:
        raise_if_refused(route["extra_options"], route["proxy_args"])
    cmd = [
        "ssh",
        "-o", "BatchMode=yes",
        "-o", f"ConnectTimeout={timeout}",
        # This probe verified keys before the setting existed, so "off"
        # keeps what it sent then.
        *policy.ssh_options(off_options=OFF_OPTIONS_ACCEPT_NEW),
    ]
    if route is None:
        extra_options, proxy_args = host_key_alias_options(instance, policy), []
    else:
        extra_options, proxy_args = route["extra_options"], route["proxy_args"]
    # The order SSHService.build_ssh_command uses for `servonaut ssh`: OpenSSH
    # takes the first value of an option, so the probe tests the same path.
    for option in extra_options:
        cmd += ["-o", option]
    cmd += proxy_args
    cmd += [*identity_file_args(key_path), "--", f"{user}@{host}", "true"]
    if port is not None and port != 22:
        # Insert -p <port> right after "ssh"
        cmd[1:1] = ["-p", str(port)]
    try:
        # ssh's own messages go to a private log a remote command cannot write.
        result = run_ssh(
            cmd,
            capture_output=True,
            timeout=timeout + 5,
        )
    except subprocess.TimeoutExpired:
        logger.debug("SSH probe timed out for %s@%s:%s", user, host, port)
        return 255
    problem = detect_host_key_problem(
        getattr(result, "diagnostics", "") or "",
        result.returncode,
        HostKeyTarget.for_connection(
            host, port, instance=instance, profile=route["profile"] if route else None,
        ),
        policy,
        stdout=result.stdout,
    )
    if problem is not None:
        print(problem.message, file=sys.stderr)
    return result.returncode


# ---------------------------------------------------------------------------
# Personal probe
# ---------------------------------------------------------------------------

async def _probe_personal(
    bw_ssh_cfg: Any,
    bw_resolver: Any,
    instance: Dict[str, Any],
    host: str,
    user: str,
    port: Optional[int],
    timeout: int,
    host_key_policy: Optional[HostKeyPolicy] = None,
    route: Optional[Dict[str, Any]] = None,
) -> Optional[Tuple[str, RefKey]]:
    """Probe personal instance.

    Returns ``(status, key)``, where ``key`` is the route key the ref was read
    from (the report must go to the same key), or None if no ref is stored.

    ``None`` means the caller should exit with a friendly "no ref stored" message
    rather than POSTing anything.

    Raises :class:`BwCliMissingError` or :class:`BwSessionMissingError` when
    the BW CLI is unusable — the caller handles these without POSTing.
    """
    from servonaut.services.bw_resolver import BwItemNotFoundError
    from servonaut.services.bw_ssh_config_service import (
        STATUS_VERIFIED,
        STATUS_NOT_FOUND,
        STATUS_AUTH_FAILED,
    )

    target = ref_target(instance)
    if target is None:
        return None

    stored = await read_ref(bw_ssh_cfg, target)
    if stored is None:
        return None
    ref = stored.row

    item_id = ref["ssh_credential_ref"]["item_id"]

    try:
        key_body = bw_resolver.resolve_ssh_key(item_id)
    except BwItemNotFoundError:
        return STATUS_NOT_FOUND, stored.key
    except (BwCliMissingError, BwSessionMissingError):
        raise

    with ephemeral_ssh_key(key_body) as key_path:
        rc = _run_ssh_probe(
            key_path, user, host, port, timeout, host_key_policy, instance,
            route,
        )

    return (STATUS_VERIFIED if rc == 0 else STATUS_AUTH_FAILED), stored.key


# ---------------------------------------------------------------------------
# Team probe
# ---------------------------------------------------------------------------

async def _probe_team(
    team_svc: Any,
    bw_resolver: Any,
    slug: str,
    server_id: str,
    host: str,
    user: str,
    port: Optional[int],
    timeout: int,
    host_key_policy: Optional[HostKeyPolicy] = None,
) -> str:
    """Probe a team SharedServer.  Always returns a status string.

    Raises :class:`BwCliMissingError` or :class:`BwSessionMissingError` for
    unusable BW CLI — caller handles without POSTing.
    """
    from servonaut.services.bw_resolver import BwItemNotFoundError
    from servonaut.services.bw_ssh_config_service import (
        STATUS_VERIFIED,
        STATUS_NOT_FOUND,
        STATUS_AUTH_FAILED,
    )

    ref = await team_svc.get_team_server_ssh_ref(slug, server_id)
    if ref is None:
        return None  # type: ignore[return-value]  # caller checks for None

    item_id = ref["ssh_credential_ref"]["item_id"]

    try:
        key_body = bw_resolver.resolve_ssh_key(item_id)
    except BwItemNotFoundError:
        return STATUS_NOT_FOUND
    except (BwCliMissingError, BwSessionMissingError):
        raise

    with ephemeral_ssh_key(key_body) as key_path:
        rc = _run_ssh_probe(
            key_path, user, host, port, timeout, host_key_policy,
        )

    return STATUS_VERIFIED if rc == 0 else STATUS_AUTH_FAILED


# ---------------------------------------------------------------------------
# Resolve connection details for an instance
# ---------------------------------------------------------------------------

def _resolve_host(host_override: Optional[str], route: Dict[str, Any]) -> Optional[str]:
    """Return the effective target host. None if neither override nor IP are available.

    Without ``--host`` it is the route's: the private address through a
    bastion, else the public one.
    """
    if host_override:
        return host_override
    return route["host"] or None


def _resolve_user(
    instance: Dict[str, Any], user_override: Optional[str], profile: Any = None,
) -> str:
    """Return the effective SSH username.

    Priority: ``--user`` > the matching connection rule's username (not for
    a custom server) > the instance's username > ``ec2-user``.
    """
    if user_override:
        return user_override
    return rule_username(instance, profile) or instance.get("username") or "ec2-user"


def _resolve_port(instance: Dict[str, Any], port_override: Optional[int]) -> Optional[int]:
    """Return the SSH port: ``--port``, else the port saved with the server."""
    if port_override is not None:
        return port_override
    saved = instance.get("port")
    try:
        return int(saved) if saved else None
    except (TypeError, ValueError):
        return None


# ---------------------------------------------------------------------------
# Main verify handler
# ---------------------------------------------------------------------------

async def _cmd_verify(args: Any) -> int:
    """Async body of ``servers verify``."""
    from servonaut import __version__
    from servonaut.services.accounts import UnknownAccountError
    from servonaut.services.accounts.headless import (
        check_configured_reference,
        with_ovh_login,
    )
    from servonaut.services.bw_ssh_config_service import STATUS_VERIFIED

    checked_by_client = f"servonaut-cli/{__version__}"

    (
        config_manager,
        auth_service,
        api_client,
        bw_ssh_cfg,
        team_svc,
        custom_server_service,
    ) = _init_headless_services()

    if not auth_service.is_authenticated:
        print(
            "Not logged in. Run `servonaut login` first.",
            file=sys.stderr,
        )
        return _EXIT_FATAL

    config = config_manager.get()
    host_key_policy = HostKeyPolicy.from_ssh_config(config.ssh)

    instance_arg: str = args.instance
    host_override: Optional[str] = getattr(args, "host", None)
    user_override: Optional[str] = getattr(args, "user", None)
    port_override: Optional[int] = getattr(args, "port", None)
    timeout: int = getattr(args, "timeout", 5)

    bw_resolver = BwResolver()

    # ------------------------------------------------------------------
    # Resolution: personal first, then teams
    # ------------------------------------------------------------------

    # Determine whether this looks like a team SharedServer UUID.
    is_uuid = bool(_UUID_RE.match(instance_arg))

    personal_instance: Optional[Dict[str, Any]] = None
    team_slug: Optional[str] = None
    team_server_id: Optional[str] = None

    try:
        check_configured_reference(config, instance_arg)
        all_instances = await _load_all_instances(config, custom_server_service, instance_arg)
        personal_instance = _find_instance(instance_arg, all_instances)
    except (AmbiguousInstanceError, UnknownAccountError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return _EXIT_FATAL

    if not is_uuid:
        # Must be a personal instance id/name — look it up in cached lists.
        if personal_instance is None:
            print(
                f"Instance not found: {instance_arg!r}",
                file=sys.stderr,
            )
            return _EXIT_FATAL
    else:
        # UUID: try personal first (provider unknown — try each allowed provider).
        # The instance list was searched above; if found use its provider.
        if personal_instance is None:
            # Not in local cache by uuid — try team lookup.
            try:
                teams = await team_svc.list_teams()
            except Exception as exc:  # noqa: BLE001
                logger.debug("Could not list teams: %s", exc)
                teams = []

            for team in teams:
                slug = team.get("slug") or team.get("team_slug", "")
                if not slug:
                    continue
                ref = await team_svc.get_team_server_ssh_ref(slug, instance_arg)
                if ref is not None:
                    team_slug = slug
                    team_server_id = instance_arg
                    break

    # ------------------------------------------------------------------
    # Determine host/user for the probe
    # ------------------------------------------------------------------

    route: Optional[Dict[str, Any]] = None
    if personal_instance is not None:
        personal_instance = with_ovh_login(personal_instance, config)
        # The matching connection rule routes the probe as it routes `ssh`.
        route = profile_route(personal_instance, ConnectionService.for_config(config))
        host = _resolve_host(host_override, route)
        user = _resolve_user(personal_instance, user_override, route["profile"])
        port = _resolve_port(personal_instance, port_override)
        label = (
            f"{personal_instance.get('name') or personal_instance.get('id')} "
            f"({personal_instance.get('provider', 'unknown')}/{personal_instance.get('id')})"
        )
    elif team_slug is not None:
        host = host_override
        user = user_override or "root"
        port = port_override
        label = f"team:{team_slug}/{team_server_id}"
    else:
        # UUID not in any local cache and not in any team — no ref stored.
        print(
            f"No SSH ref stored for instance {instance_arg!r}. {_LINK_PERSONAL_REF_HINT}",
            file=sys.stderr,
        )
        return _EXIT_FATAL

    if host is None:
        print(
            f"No target host available for {instance_arg!r}. "
            "Pass --host to override.",
            file=sys.stderr,
        )
        return _EXIT_FATAL

    # ------------------------------------------------------------------
    # Run the appropriate probe
    # ------------------------------------------------------------------

    status: Optional[str] = None

    try:
        if personal_instance is not None:
            probed = await _probe_personal(
                bw_ssh_cfg, bw_resolver,
                personal_instance, host, user, port, timeout,
                host_key_policy, route,
            )
            if probed is None:
                print(
                    f"No SSH ref stored for {label}. {_LINK_PERSONAL_REF_HINT}",
                    file=sys.stderr,
                )
                return _EXIT_FATAL
            # POST result
            status, ref_key = probed
            await bw_ssh_cfg.report_personal_instance_verify(
                ref_key.provider, ref_key.instance_id, status,
                checked_by_client=checked_by_client,
            )
        else:
            # Team path
            status = await _probe_team(
                team_svc, bw_resolver,
                team_slug, team_server_id,  # type: ignore[arg-type]
                host, user, port, timeout,
                host_key_policy,
            )
            if status is None:
                print(
                    f"No SSH ref stored for {label}. {_LINK_TEAM_REF_HINT}",
                    file=sys.stderr,
                )
                return _EXIT_FATAL
            await team_svc.report_team_server_ssh_verify(
                team_slug, team_server_id,  # type: ignore[arg-type]
                status,
                checked_by_client=checked_by_client,
            )

    except SSHRefusal as exc:
        # Nothing was started, and nothing is reported as the key's result.
        print(f"[FAIL] {exc}", file=sys.stderr)
        return _EXIT_FATAL
    except BwCliMissingError as exc:
        print(
            f"Bitwarden CLI not found: {exc.message}",
            file=sys.stderr,
        )
        return _EXIT_FATAL
    except BwSessionMissingError as exc:
        print(
            f"Bitwarden vault is locked: {exc.message}\n"
            "Run `bw unlock` and export BW_SESSION, then retry.",
            file=sys.stderr,
        )
        return _EXIT_FATAL

    # ------------------------------------------------------------------
    # Human-readable summary
    # ------------------------------------------------------------------

    if status == STATUS_VERIFIED:
        print(f"[OK] Verified: {label}")
        return _EXIT_SUCCESS
    else:
        print(f"[FAIL] {status}: {label}")
        return _EXIT_VERIFY_FAILED


# ---------------------------------------------------------------------------
# Parser registration
# ---------------------------------------------------------------------------

def add_servers_parser(subparsers: argparse._SubParsersAction) -> None:
    """Register the ``servers`` subcommand group with a ``verify`` action."""
    servers = subparsers.add_parser("servers", help="Manage servers and SSH access.")
    servers_sub = servers.add_subparsers(dest="servers_command")

    verify = servers_sub.add_parser(
        "verify",
        help="Probe whether the configured BW SSH key actually opens this server.",
    )
    verify.add_argument("instance", help="Instance id or name.")
    verify.add_argument(
        "--host",
        default=None,
        help=(
            "Override target host (default: instance.public_ip or private_ip; "
            "the private one through a connection rule's bastion)."
        ),
    )
    verify.add_argument(
        "--user", "-u",
        default=None,
        help="Override SSH username.",
    )
    verify.add_argument(
        "--port", "-p",
        type=int,
        default=None,
        help="Override SSH port.",
    )
    verify.add_argument(
        "--timeout",
        type=int,
        default=5,
        help="SSH connection timeout in seconds (default: 5).",
    )


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def handle_servers_command(args: Any) -> int:
    """Dispatch ``servers`` sub-subcommands.  Returns an integer exit code."""
    servers_command = getattr(args, "servers_command", None)
    if servers_command is None:
        print(
            "Error: specify a servers subcommand. Use --help for usage.",
            file=sys.stderr,
        )
        return _EXIT_FATAL

    if servers_command == "verify":
        return _run_async(_cmd_verify(args))

    print(
        f"Error: unknown servers subcommand {servers_command!r}",
        file=sys.stderr,
    )
    return _EXIT_FATAL
