"""Connection service for profile resolution and proxy configuration."""

from __future__ import annotations
import logging
import os
import shlex
from typing import Any, Mapping, Optional, List

from servonaut.providers.rows import ssh_hints
from servonaut.services.interfaces import ConnectionServiceInterface, SSHConnectionOptions
from servonaut.services.ssh_host_keys import (
    OFF_OPTIONS_KEEP_KNOWN_HOSTS,
    HostKeyPolicy,
    host_key_alias_options,
    identity_file_args,
    pinned_hop_alias_value,
    pinned_host_key_option_values,
    proxy_command_word,
    ssh_config_word,
)
from servonaut.utils.ssh_utils import SSH_LOG_ENV
from servonaut.config.manager import ConfigManager
from servonaut.config.schema import ConnectionProfile, SSHConfig
from servonaut.utils.match_utils import matches_conditions
from servonaut.utils.platform_utils import get_os
from servonaut.utils.remote_shell import posix_command
from servonaut.utils.ssh_names import SSHNameError, check_ssh_host, check_ssh_user, shown
from servonaut.utils.ssh_option_policy import (
    RefusedOption,
    bastion_name_message,
    judge_entries,
    judge_proxy_command,
    option_entries,
    proxy_command_entry,
)

logger = logging.getLogger(__name__)


def _int_setting(value: object, default: int) -> int:
    """Return *value* as an int, or *default* when it is not a number."""
    try:
        return int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return default


def _keepalive_words(ssh_cfg: SSHConfig, defaults: SSHConfig) -> List[str]:
    """The hop's keepalive and timeout options, numbers coerced to integers."""
    interval = _int_setting(ssh_cfg.server_alive_interval, defaults.server_alive_interval)
    count_max = _int_setting(ssh_cfg.server_alive_count_max, defaults.server_alive_count_max)
    timeout = _int_setting(ssh_cfg.connect_timeout, defaults.connect_timeout)
    return [
        '-o', f'ServerAliveInterval={interval}',
        '-o', f'ServerAliveCountMax={count_max}',
        '-o', f"TCPKeepAlive={'yes' if ssh_cfg.tcp_keepalive else 'no'}",
        '-o', f'ConnectTimeout={timeout}',
    ]


def _hop_option(name: str, value: str) -> List[str]:
    """``-o NAME="value"`` for a path the outer ssh and then the hop's ssh expand."""
    word = ssh_config_word(value, expansions=2)
    if word is None:
        raise ValueError(f"the bastion's vault {name} path cannot be passed to ssh")
    return ['-o', shlex.quote(f'{name}={word}')]


def _vault_hop_words(
    hop: Any, profile: ConnectionProfile, ssh_cfg: SSHConfig, defaults: SSHConfig,
) -> List[str]:
    """The hop's options after ``ssh``: the bastion's vault key, its pins and its login.

    Like a leased target (see ``SSHService.build_ssh_command``): the signed
    pins come first so no configurable host-key option can weaken them, and
    the hop logs in with the lease's agent, public identity, certificate and
    login. It dials the bastion as *profile* names it, so an ssh_config alias
    still routes it (its HostName, Port or ProxyJump), and checks the host
    key against the pins written for the bound address.
    """
    target_port = _int_setting(getattr(hop, 'target_port', None), 22)
    words = [
        word
        for value in (
            *pinned_host_key_option_values(str(hop.known_hosts_path), expansions=2),
            pinned_hop_alias_value(str(hop.target_host), target_port),
        )
        for word in ('-o', shlex.quote(value))
    ]
    words += [
        *_hop_option('IdentityAgent', str(hop.identity_agent)),
        '-o', 'IdentitiesOnly=yes',
        *_hop_option('IdentityFile', os.path.expanduser(str(hop.identity_file))),
    ]
    certificate = getattr(hop, 'certificate_path', None)
    if isinstance(certificate, str) and certificate:
        words.extend(_hop_option('CertificateFile', certificate))
    words.extend(_keepalive_words(ssh_cfg, defaults))
    port = _int_setting(profile.ssh_port, 22)
    if port != 22:
        words.extend(['-p', str(port)])
    # The bound login: the vault key is authorized for it, not bastion_user.
    login = getattr(hop, 'login_user', None) or profile.bastion_user
    host = str(profile.bastion_host)
    destination = f'{login}@{host}' if isinstance(login, str) and login else host
    words.extend(['-W', "'[%h]:%p'", '--', proxy_command_word(destination)])
    return words


def _ovh_account_config(config, instance: dict):
    """The OVH settings of the account *instance* belongs to (primary if unknown)."""
    from servonaut.config.accounts import ovh_accounts

    label = str(instance.get("account") or "").lower()
    if label:
        for ref, effective in ovh_accounts(config):
            if ref.key == label:
                return effective
    return config.ovh


def profile_route(instance: dict, connection_service: "ConnectionService") -> dict:
    """The connection profile's part of reaching *instance*.

    Applies the first matching connection rule: the target host (the private
    address through a bastion), the proxy arguments for the bastion hop, and
    the extra ssh options (the host-key alias first, then the profile's and
    the server's own). Every surface that opens ssh to a server routes it
    this way; the username, key and port stay each surface's own.

    Returns:
        ``profile`` (None for a direct connection), ``host``,
        ``proxy_args`` and ``extra_options``.
    """
    profile = connection_service.resolve_profile(instance)
    return {
        'profile': profile,
        'host': connection_service.get_target_host(instance, profile),
        'proxy_args': connection_service.get_proxy_args(profile) if profile else [],
        'extra_options': connection_service.get_extra_options(instance, profile),
    }


def rule_username(instance: dict, profile: Optional[ConnectionProfile]) -> Optional[str]:
    """The matching connection rule's username for *instance*, as the TUI applies it.

    It outranks a cloud server's provider or account default; a custom
    server keeps the username saved with it.
    """
    if profile is None or instance.get('is_custom'):
        return None
    return profile.username or None


def hinted_login(
    instance: Mapping[str, Any], profile: Optional[ConnectionProfile],
) -> Optional[str]:
    """The login for a row that no provider-specific rule covers, or None.

    The matching connection rule's username wins over the one the server's
    provider suggests. None leaves the choice to the surface's default.
    """
    rule = profile.username if profile else None
    return rule or ssh_hints(instance).username or None


def server_connection(
    instance: dict, connection_service: "ConnectionService", ssh_service,
    default_username: str,
) -> dict:
    """SSH parameters for one server row of any provider.

    Shared by the MCP tools and the relay, so every headless surface
    connects to AWS, OVH, Hetzner and custom servers the same way. The
    services are passed in, so each surface keeps its own instances.

    Returns:
        ``host``, ``username``, ``key_path``, ``proxy_args``, ``profile``,
        ``port`` and ``extra_options``.
    """
    route = profile_route(instance, connection_service)
    profile = route['profile']

    if instance.get('is_shared') is True:
        # A team's shared server: the port, and a login the share names,
        # come from the team's record. The team's key (vault, SSH
        # certificate or Bitwarden reference) replaces the user's own key and
        # login when it applies, as the local tier of ``servonaut ssh`` does.
        username = instance.get('username') or default_username or 'root'
        key_path = ssh_service.get_key_path(instance.get('id', ''))
        port = instance.get('port') or None
    elif instance.get('is_ovh'):
        # The defaults of the OVH account the server belongs to.
        options = connection_service.resolve_ovh_connection(instance)
        username = options['username']
        key_path = options['key_path']
        port = None
    elif instance.get('is_hetzner_robot'):
        username = rule_username(instance, profile) or instance.get('username') or 'root'
        key_path = ssh_service.get_key_path(instance.get('id', ''), account_default=instance.get('ssh_key'))
        port = None
    elif instance.get('is_hetzner'):
        # Hetzner rows carry their project's SSH defaults (the key resolved
        # via $ENV_VAR/file: at probe time). Stock images have no non-root
        # user, so the fallback is the operator's default, then root.
        username = instance.get('username') or default_username or 'root'
        key_path = instance.get('ssh_key') or None
        port = None
    elif instance.get('is_custom'):
        username = instance.get('username') or default_username or 'root'
        key_path = instance.get('ssh_key') or instance.get('key_name') or None
        port = instance.get('port') or None
    else:
        username = hinted_login(instance, profile) or default_username
        key_path = ssh_service.get_key_path(instance.get('id', ''))
        if not key_path and instance.get('key_name'):
            key_path = ssh_service.discover_key(instance['key_name'])
        # No provider rule covers this row, so only a hint can name a port.
        port = ssh_hints(instance).port

    return {
        'host': route['host'], 'username': username, 'key_path': key_path,
        'proxy_args': route['proxy_args'], 'profile': profile, 'port': port,
        'extra_options': route['extra_options'],
    }


class ConnectionService(ConnectionServiceInterface):
    """Connection service for resolving connection profiles and bastion configuration.

    Implements match condition evaluation with AND logic for all conditions.
    """

    def __init__(self, config_manager: ConfigManager) -> None:
        """Initialize connection service.

        Args:
            config_manager: Configuration manager instance.
        """
        self._config_manager = config_manager

    @classmethod
    def for_config(cls, config) -> "ConnectionService":
        """A service over an already loaded config (one-shot CLI commands)."""
        from types import SimpleNamespace

        return cls(SimpleNamespace(get=lambda: config))

    def resolve_ovh_connection(
        self, instance: dict, fallback_key: Optional[str] = None,
    ) -> SSHConnectionOptions:
        """Use the same OVH defaults for interactive SSH and background reads.

        The defaults come from the OVH account the server belongs to, so an
        extra account's key and username apply to its own servers.
        """
        from servonaut.services.ovh_service import OVHService

        config = self._config_manager.get()
        ovh = _ovh_account_config(config, instance)
        return {
            "host": instance.get("public_ip") or instance.get("private_ip") or "",
            "username": ovh.default_username or OVHService.default_username(
                instance.get("provider_type", "vps"),
            ),
            "key_path": (
                config.instance_keys.get(instance.get("id", ""))
                or ovh.default_ssh_key or config.default_key or fallback_key
            ),
            "proxy_args": [],
            "port": None,
            "extra_options": self.get_extra_options(instance, None),
        }

    def resolve_profile(self, instance: dict) -> Optional[ConnectionProfile]:
        """Find the first matching connection profile for an instance.

        Evaluates connection rules in order. Returns the first profile
        whose match conditions are satisfied.

        Args:
            instance: Instance dictionary.

        Returns:
            Matching ConnectionProfile, or None if no rules match (direct connection).
        """
        config = self._config_manager.get()
        for rule in config.connection_rules:
            if matches_conditions(instance, rule.match_conditions):
                # Find the profile by name
                for profile in config.connection_profiles:
                    if profile.name == rule.profile_name:
                        logger.info(
                            "Instance %s matched rule '%s', using profile '%s'",
                            instance.get('id'),
                            rule.name,
                            profile.name
                        )
                        return profile
                logger.warning(
                    "Connection rule '%s' references missing profile '%s'",
                    rule.name,
                    rule.profile_name
                )
        logger.debug(
            "No connection rules matched for instance %s, using direct connection",
            instance.get('id')
        )
        return None

    def get_proxy_jump_string(
        self,
        profile: ConnectionProfile,
        key_path: Optional[str] = None
    ) -> Optional[str]:
        """Build ProxyJump string from profile. Returns None if no bastion configured.

        Format: [user@]host[:port]
        If profile has proxy_command instead, return None (handled separately).

        Args:
            profile: Connection profile with bastion config.
            key_path: SSH key path for bastion (optional, not used in ProxyJump string).

        Returns:
            ProxyJump string (user@host or user@host:port), or None if no bastion.
        """
        if not profile.bastion_host:
            return None

        parts = []
        if profile.bastion_user:
            parts.append(f"{profile.bastion_user}@")
        parts.append(profile.bastion_host)
        port = _int_setting(profile.ssh_port, 22)
        if port != 22:
            parts.append(f":{port}")

        proxy_jump = ''.join(parts)
        logger.debug("Built ProxyJump string: %s", proxy_jump)
        return proxy_jump

    def get_proxy_args(self, profile: ConnectionProfile, *, hop: Any = None) -> List[str]:
        """Build SSH proxy arguments for bastion connection.

        The bastion hop is a second ssh process. OpenSSH applies
        command-line ``-o`` options only to the final host, never to a
        ``-J`` jump host, so while host keys are verified the hop is spelled
        out as a ProxyCommand carrying the same host-key options as the
        target. ``-J`` remains for ``ssh.host_key_checking = "off"`` (the
        previous argv) and on Windows, where OpenSSH does not run a
        ProxyCommand through a POSIX shell; there the jump host follows the
        user's own ssh configuration. A ``bastion_key`` or a vault *hop*
        always uses the ProxyCommand form, the only way to give the hop its
        own key. A raw ``proxy_command`` is used verbatim.

        Args:
            profile: Connection profile with bastion config.
            hop: The bastion's own vault lease (``ssh_credentials.bastion_lease``):
                the hop then logs in with the bastion's vault key and checks
                its signed host-key pins. Without one the hop uses the
                user's own SSH setup (agent, ssh_config, ``bastion_key``).

        Returns:
            List of SSH arguments for proxy, or empty list if no bastion.
        """
        if not profile:
            return []

        # Use explicit proxy_command if set. The entry judged is the entry run.
        entry = proxy_command_entry(profile.proxy_command)
        if entry is not None:
            refused = judge_proxy_command(
                profile.proxy_command,
                where=f"the connection profile '{shown(profile.name)}'",
                team_options=self._ssh_config().team_options,
            )
            if refused is not None:
                return ['-o', refused]
            logger.debug("Using explicit ProxyCommand: %s", entry)
            return ['-o', entry]

        if not profile.bastion_host:
            return []

        # The names reach a shell through the hop's ProxyCommand and can come
        # from a team, so a name with shell syntax is refused here.
        for what, value, check in (
            ('host', profile.bastion_host, check_ssh_host),
            ('user', profile.bastion_user, check_ssh_user),
        ):
            try:
                check(value)
            except SSHNameError:
                return ['-o', RefusedOption(bastion_name_message(profile.name, what, value))]

        ssh_cfg = self._ssh_config()
        policy = HostKeyPolicy.from_ssh_config(ssh_cfg)
        if hop is not None and get_os() == 'windows':
            logger.info(
                "The bastion %s has a Servonaut Vault key, but OpenSSH on Windows cannot run the "
                "hop that would use it: the hop uses your own SSH setup.", profile.bastion_host,
            )
            hop = None
        if profile.bastion_key or hop is not None or self._hop_uses_proxy_command(policy):
            proxy_cmd = self._bastion_proxy_command(profile, ssh_cfg, policy, hop=hop)
            logger.debug("Using ProxyCommand for the bastion hop: %s", proxy_cmd)
            return ['-o', f'ProxyCommand={proxy_cmd}']

        jump = self.get_proxy_jump_string(profile)
        if jump:
            logger.debug("Using ProxyJump: %s", jump)
            return ['-J', jump]

        return []

    def _ssh_config(self) -> SSHConfig:
        """Return ``config.ssh``, or the defaults when config is unavailable."""
        try:
            return self._config_manager.get().ssh
        except Exception:
            return SSHConfig()

    def host_key_policy(self) -> HostKeyPolicy:
        """The host-key policy every command for this configuration uses."""
        return HostKeyPolicy.from_ssh_config(self._ssh_config())

    @staticmethod
    def _hop_uses_proxy_command(policy: HostKeyPolicy) -> bool:
        """True when a key-less bastion hop must carry the host-key options."""
        return policy.verifies_host_keys and get_os() != 'windows'

    @staticmethod
    def _bastion_proxy_command(
        profile: ConnectionProfile,
        ssh_cfg: SSHConfig,
        policy: HostKeyPolicy,
        *,
        hop: Any = None,
    ) -> str:
        """Return the ProxyCommand that reaches the target via the bastion.

        The outer ssh percent-expands the string and runs it with the user's
        login shell (``$SHELL``), which may be zsh, fish or tcsh. The hop is
        written for ``sh`` and, outside Windows, the login shell only starts
        ``sh`` with it (``posix_command``). Every inserted value is
        escaped for the expansion and for ``sh``; numbers are coerced to
        integers so a config value cannot add shell text. In ``off`` mode
        the hop keeps its previous host-key options:
        ``StrictHostKeyChecking=no`` without ``/dev/null``.
        """
        hop_command = ConnectionService._bastion_hop_command(profile, ssh_cfg, policy, hop=hop)
        if get_os() == 'windows':
            return hop_command
        # Both exec, so no shell stays between ssh and the hop's ssh.
        return posix_command(f'exec {hop_command}')

    @staticmethod
    def _bastion_hop_command(
        profile: ConnectionProfile,
        ssh_cfg: SSHConfig,
        policy: HostKeyPolicy,
        *,
        hop: Any = None,
    ) -> str:
        """The hop's ``ssh`` command line, as ``sh`` reads it."""
        defaults = SSHConfig()
        # When the calling process names a private log (see
        # ssh_utils.SshLog), the hop writes its own messages there too;
        # unset (interactive sessions), the hop reports on stderr as before.
        # Only sh splits this into "-E" and the path, hence the wrap above.
        parts = ['ssh', f'${{{SSH_LOG_ENV}:+-E "${SSH_LOG_ENV}"}}']
        if hop is not None:
            return ' '.join([*parts, *_vault_hop_words(hop, profile, ssh_cfg, defaults)])
        if profile.bastion_key:
            key_expanded = os.path.expanduser(profile.bastion_key)
            # Escaped for both expansions (this ProxyCommand, then the hop).
            parts.extend(
                shlex.quote(arg)
                for arg in identity_file_args(key_expanded, expansions=2)
            )
        parts.extend(
            shlex.quote(arg)
            for arg in policy.ssh_options(
                off_options=OFF_OPTIONS_KEEP_KNOWN_HOSTS, expansions=2,
            )
        )
        if profile.bastion_key:
            parts.extend(['-o', 'IdentitiesOnly=yes'])
        # Without a key of its own (bastion_key) or the bastion's vault key,
        # the hop uses the user's own setup: their agent, ssh_config and
        # default keys. It is never given the target's vault agent, which
        # holds only the target's key and would hide the user's agent.
        # Keepalives so long operations are not reaped by the gateway
        # firewall before the inner connection completes.
        parts.extend(_keepalive_words(ssh_cfg, defaults))
        port = _int_setting(profile.ssh_port, 22)
        if port != 22:
            parts.extend(['-p', str(port)])
        # A keyed hop has always defaulted to ec2-user; a key-less hop keeps
        # what -J did and lets ssh choose the user when none is configured.
        bastion_user = profile.bastion_user or ('ec2-user' if profile.bastion_key else '')
        destination = (
            f'{bastion_user}@{profile.bastion_host}' if bastion_user
            else profile.bastion_host
        )
        # "[%h]:%p", quoted for the shell as OpenSSH's own -J does, so an
        # IPv6 target is forwarded correctly. "--" ends option parsing, so
        # the destination cannot be read as an ssh option.
        parts.extend(['-W', "'[%h]:%p'", '--', proxy_command_word(destination)])
        return ' '.join(parts)

    def get_extra_options(
        self,
        instance: dict,
        profile: Optional[ConnectionProfile] = None,
    ) -> List[str]:
        """Merge extra SSH ``-o KEY=VALUE`` entries from profile and custom server.

        A cloud instance's ``HostKeyAlias`` comes first (see
        ``ssh_host_keys.host_key_alias``), then profile options, so
        custom-server overrides can refine them (OpenSSH uses the first
        matching value).

        Args:
            instance: Instance dictionary (may include ``extra_ssh_options``
                for custom servers).
            profile: Resolved connection profile, or None for direct connections.

        Returns:
            Flat list of ``KEY=VALUE`` strings (without the leading ``-o``).
        """
        # The host-key alias comes first so no per-host entry can replace it.
        extras: List[str] = host_key_alias_options(instance, self.host_key_policy())
        team_options = self._ssh_config().team_options
        if profile and profile.extra_ssh_options:
            extras.extend(judge_entries(
                option_entries(profile.extra_ssh_options),
                where=f"the connection profile '{shown(profile.name)}'",
                team_options=team_options,
            ))
        instance_extras = option_entries(instance.get('extra_ssh_options'))
        if instance_extras:
            name = shown(str(instance.get('name') or instance.get('id') or ''))
            if instance.get('is_shared') is True:
                # A team's record of a server is always the team's.
                team = str(instance.get('team_name') or '')
                extras.extend(judge_entries(
                    instance_extras,
                    where=f"team {shown(team)}'s record of the server '{name}'" if team
                    else f"a team's record of the server '{name}'",
                    team_options=team_options, shared_team=team,
                ))
            else:
                extras.extend(judge_entries(
                    instance_extras, where=f"the custom server '{name}'",
                    team_options=team_options,
                ))
        return extras

    def get_target_host(
        self,
        instance: dict,
        profile: Optional[ConnectionProfile] = None
    ) -> str:
        """Get the target host for connection.

        If through bastion, use private IP. Direct connection uses public IP.
        A server with no address at all is reached by the host name its
        provider suggests.

        Args:
            instance: Instance dictionary.
            profile: Connection profile (uses bastion_host to determine routing).

        Returns:
            IP address or hostname to connect to.
        """
        if profile and profile.bastion_host:
            # Connection through bastion — prefer private IP
            private_ip = instance.get('private_ip')
            public_ip = instance.get('public_ip')
            host = private_ip if private_ip else (public_ip or '')
            logger.debug(
                "Bastion connection: target=%s (private=%s, public=%s)",
                host, private_ip, public_ip
            )
        else:
            # Direct connection — prefer public IP, fall back to private
            public_ip = instance.get('public_ip')
            private_ip = instance.get('private_ip')
            host = public_ip if public_ip else (private_ip or '')
            logger.debug(
                "Direct connection: target=%s (public=%s, private=%s)",
                host, public_ip, private_ip
            )
        return host or ssh_hints(instance).hostname or ''

    def get_target_port(self, instance: dict) -> Optional[int]:
        """Get the SSH port for the target host.

        Custom and team shared servers carry their own ``port``, and a
        contract provider may suggest one; every other provider listens on the
        SSH default. A bastion's port is not returned here: it lives on
        the connection profile and :meth:`get_proxy_args` emits it.

        Args:
            instance: Instance dictionary.

        Returns:
            The server's own port, or None for the SSH default. Callers pass
            it straight to ``build_ssh_command`` / ``build_*_command``, which
            omit the flag for None and 22.
        """
        if not (instance.get('is_custom') or instance.get('is_shared') is True):
            return ssh_hints(instance).port
        return instance.get('port') or None
