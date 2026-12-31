"""Configuration schema definitions for Servonaut v2.0."""

from __future__ import annotations

import hmac
import logging
import math
import os
from collections.abc import Collection, Iterator
from dataclasses import dataclass, field
from secrets import token_bytes
from typing import Any, List, Dict, Optional, Tuple

from .secrets import resolve_secret

logger = logging.getLogger(__name__)

CONFIG_VERSION = 8
_RECOVERY_ALIAS_KEY = token_bytes(32)

# Known :class:`SecretProviderInterface` implementations the CLI
# recognises. Any value outside this set, however received (server
# bug, malicious downgrade attack, future provider added on the
# server before the CLI ships a matching release), gets coerced
# down to the always-safe ``"local"`` fallback with a WARNING log.
# Defence-in-depth: even if the server is compromised it cannot
# trick the CLI into instantiating an arbitrary provider name
# downstream.
_KNOWN_SECRET_PROVIDERS: frozenset = frozenset({"local", "bitwarden"})

# Speech-to-text model sizes this release is known to work with. Unlike
# the secret providers above this is NOT a closed set — the transcription
# backend also accepts the larger sizes, the English-only variants and a
# path to a locally converted model — so it only drives a WARNING. The
# value is never rewritten: config is serialised wholesale on every save,
# so coercing here would delete the user's choice from disk.
_KNOWN_VOICE_MODEL_SIZES: frozenset = frozenset({
    "tiny", "tiny.en", "base", "base.en", "small", "small.en",
    "medium", "medium.en", "large-v2", "large-v3",
    "distil-small.en", "distil-medium.en", "distil-large-v3",
})

# Values accepted by ``SSHConfig.host_key_checking``: ``accept-new`` trusts a
# host on first use and refuses a changed key, ``yes`` accepts known hosts
# only, ``off`` disables verification. Public because the host-key policy
# that turns the setting into ssh options enforces the same set.
HOST_KEY_CHECKING_MODES: tuple = ("accept-new", "yes", "off")
DEFAULT_HOST_KEY_CHECKING = "accept-new"


def normalize_host_key_checking(value: Any) -> str:
    """Return *value* as a supported host-key mode, or the default.

    Case and surrounding whitespace are ignored. Anything else falls back to
    the verifying default rather than to ``off``: a typo in the config must
    never silently disable host-key verification.
    """
    if isinstance(value, str):
        candidate = value.strip().lower()
        if candidate in HOST_KEY_CHECKING_MODES:
            return candidate
    logger.warning(
        "SSHConfig: host_key_checking %r is not one of %s; using %r.",
        value, ", ".join(HOST_KEY_CHECKING_MODES), DEFAULT_HOST_KEY_CHECKING,
    )
    return DEFAULT_HOST_KEY_CHECKING


# Bounds for the spoken-reply playback rate. Outside this window the
# synthesis either drags unusably or degrades into noise, so — unlike the
# advisory checks above — an out-of-range value IS clamped: an absurd rate
# is not a preference worth preserving, it is a broken feature. Public
# because the settings panel and the output service enforce the same
# window; a single definition keeps the three surfaces in lockstep.
TTS_SPEED_MIN = 0.5
TTS_SPEED_MAX = 2.0

# Bounds for the conversation-mode knobs. Same stance as the playback
# rate: outside these windows the values do not express a different
# preference, they break the feature — an endpoint window near zero cuts
# every utterance mid-word, and an unbounded idle window is an open
# microphone with no way home. Out-of-range values are therefore clamped
# (with a log line), not preserved. The silence and idle bounds are
# public because the settings panel exposes those fields and must enforce
# the same windows as the clamp; the min-speech bounds are public only
# for the clamp itself and its tests — ``vad_min_speech_ms`` is a
# deliberate config-file-only knob with no settings-panel field.
VAD_SILENCE_MS_MIN = 200
VAD_SILENCE_MS_MAX = 3000
VAD_MIN_SPEECH_MS_MIN = 50
VAD_MIN_SPEECH_MS_MAX = 2000
CONVERSATION_IDLE_SECONDS_MIN = 10
CONVERSATION_IDLE_SECONDS_MAX = 600


@dataclass
class ScanRule:
    """Rule for scanning instance filesystems based on instance attributes.

    Attributes:
        name: Descriptive name for the rule
        match_conditions: Dictionary of conditions to match instances
            Example: {"name_contains": "web", "region": "us-east-1"}
        scan_paths: List of paths to scan on matching instances
        scan_commands: List of commands to run on matching instances
    """
    name: str
    match_conditions: Dict[str, str]
    scan_paths: List[str] = field(default_factory=list)
    scan_commands: List[str] = field(default_factory=list)


@dataclass
class ConnectionProfile:
    """SSH connection profile defining bastion/proxy configuration.

    Attributes:
        name: Profile identifier
        bastion_host: Bastion host address (optional)
        bastion_user: Username for bastion connection (optional)
        bastion_key: SSH key for bastion (optional)
        username: SSH username for the target host (optional, overrides default_username)
        proxy_command: Custom ProxyCommand for SSH (optional)
        ssh_port: SSH port to use (default: 22)
        extra_ssh_options: Extra ``-o KEY=VALUE`` pairs applied to the target
            SSH connection. Each entry is the ``KEY=VALUE`` string without the
            leading ``-o``. Useful for legacy hosts that need, e.g.,
            ``HostKeyAlgorithms=+ssh-rsa`` or custom ``ServerAliveInterval``.
    """
    name: str
    bastion_host: Optional[str] = None
    bastion_user: Optional[str] = None
    bastion_key: Optional[str] = None
    username: Optional[str] = None
    proxy_command: Optional[str] = None
    ssh_port: int = 22
    extra_ssh_options: List[str] = field(default_factory=list)


@dataclass
class ConnectionRule:
    """Rule for applying connection profiles to instances.

    Attributes:
        name: Descriptive name for the rule
        match_conditions: Dictionary of conditions to match instances
            Example: {"region": "us-west-2", "name_contains": "private"}
        profile_name: Name of ConnectionProfile to apply
    """
    name: str
    match_conditions: Dict[str, str]
    profile_name: str


@dataclass
class CustomServer:
    """Non-AWS custom server definition.

    Attributes:
        name: Unique server name/identifier
        host: Hostname or IP address
        username: SSH username (default: root)
        ssh_key: Path to SSH key file
        port: SSH port (default: 22)
        provider: Provider label (e.g., 'DigitalOcean', 'Hetzner')
        group: Optional grouping label
        tags: Arbitrary key-value metadata
        extra_ssh_options: Extra ``-o KEY=VALUE`` pairs applied to the target
            SSH/SCP connection. Useful for legacy hosts requiring
            ``HostKeyAlgorithms=+ssh-rsa`` or similar overrides.
    """
    name: str
    host: str
    username: str = "root"
    ssh_key: str = ""
    port: int = 22
    provider: str = ""
    group: str = ""
    tags: Dict[str, str] = field(default_factory=dict)
    extra_ssh_options: List[str] = field(default_factory=list)


@dataclass
class IPBanConfig:
    """Configuration for an IP ban method.

    Attributes:
        name: Unique identifier for this ban configuration
        method: Ban method - 'waf', 'security_group', or 'nacl'
        region: AWS region (defaults to us-east-1 if empty)
        ip_set_id: WAF IP set ID (WAF only)
        ip_set_name: WAF IP set name (WAF only)
        waf_scope: WAF scope - 'REGIONAL' or 'CLOUDFRONT' (WAF only)
        security_group_id: Security group ID (security_group only)
        nacl_id: Network ACL ID (nacl only)
        rule_number_start: Starting rule number for NACL entries (nacl only)
        account: Label of the AWS account the IP set / security group / NACL
            lives in. Empty means the default AWS account.
    """
    name: str
    method: str  # 'waf', 'security_group', 'nacl'
    region: str = ""
    account: str = ""
    # WAF-specific
    ip_set_id: str = ""
    ip_set_name: str = ""
    waf_scope: str = "REGIONAL"  # REGIONAL or CLOUDFRONT
    # Security Group-specific
    security_group_id: str = ""
    # NACL-specific
    nacl_id: str = ""
    rule_number_start: int = 100


@dataclass
class DBProfile:
    """Database connection profile for the ``db_processlist`` / ``db_top_queries`` tools.

    The credential never lives in this dataclass. ``password_secret`` is the
    *name* of a secret in the user's active secret store (LocalProvider or
    Bitwarden — whichever ``resolve_secret_provider`` returns); the tool
    resolves it at call time and passes it to the on-box DB client via an
    environment variable (``MYSQL_PWD`` / ``PGPASSWORD``), never on argv.

    Attributes:
        instance: Instance id or name this profile applies to (matched
            case-insensitively against both, like ``_find_instance``).
        engine: ``"mysql"`` (covers MariaDB) or ``"postgres"``.
        host: DB host as seen *from the box* (usually ``127.0.0.1`` or an
            RDS endpoint reachable from the instance).
        port: DB port (3306 mysql / 5432 postgres).
        user: DB username.
        password_secret: Name of the password secret in the active secret
            store. Empty means "no password" (socket / trust / IAM auth).
        database: Optional default database to connect to.
    """
    instance: str
    engine: str = "mysql"  # mysql | postgres
    host: str = "127.0.0.1"
    port: int = 3306
    user: str = "root"
    password_secret: str = ""
    database: str = ""
    # App/site label — the discriminator when one instance hosts several DBs
    # (e.g. multiple websites, each with its own DB). Derived from the config
    # path at scan time; "" means the instance's single/default DB. A profile
    # is unique per (instance, label).
    label: str = ""


# Commands that only read: the default for the MCP standard tier.
DEFAULT_READONLY_COMMANDS: Tuple[str, ...] = (
    "ls", "cat", "grep", "ps", "df", "du", "top", "free",
    "uptime", "whoami", "hostname", "uname", "date", "w",
    "netstat", "ss", "ip", "ifconfig", "ping", "dig", "nslookup",
    "head", "tail", "wc", "sort", "find", "file", "stat",
)

# The hosted AI's default is shorter: name lookups and pings send a name of
# the model's choosing to an outside server, so they ask first.
DEFAULT_CHAT_READONLY_COMMANDS: Tuple[str, ...] = tuple(
    name for name in DEFAULT_READONLY_COMMANDS
    if name not in ("dig", "nslookup", "ping")
)


@dataclass
class AIProviderConfig:
    """AI provider configuration.

    Attributes:
        provider: Default provider when no explicit preference applies. One of
            ``"openai"``, ``"anthropic"``, ``"ollama"``, ``"gemini"``,
            ``"servonaut"``.
        api_key: Per-provider API key (supports ``$ENV_VAR`` syntax). Not used
            by the ``servonaut`` provider — that one auths via OAuth bearer.
        model: Override of the per-provider default model. Empty string means
            "use provider default".
        base_url: Override of the per-provider base URL (e.g. Ollama's
            ``http://localhost:11434``). Empty string means "use provider
            default".
        max_tokens: Maximum tokens to request per response.
        temperature: Sampling temperature.
        provider_preference: Explicit preference set by the user (e.g. via the
            T4.5 first-run modal). One of the same string values as ``provider``
            or ``None`` to fall back to the auto-resolution decision tree.
        local_fallback_provider: Provider name to fall back to when Servonaut
            AI is unavailable (T10). Default ``None`` disables automatic
            fallback — privacy-preserving default. Set to ``"ollama"`` for
            on-device prompts or any of the other provider names.
        dismissed_banners: Banner IDs the user has dismissed forever. Examples:
            ``"ai.banner.paying_twice"``, ``"ai.banner.capability"``. The list
            is consulted by the T4.5 banner gating in
            ``ProviderPreferenceResolver``.
        stream_silence_timeout_seconds: Hosted Servonaut AI only. How long a
            streamed reply may stay silent (no event, not even a keep-alive
            ping) before the connection is treated as lost. The service pings
            every ~15 s. Accepted range 20–600 s; values outside it are
            clamped. Time spent answering a tool prompt or running a tool is
            not counted.
        tool_confirm_timeout_seconds: How long a tool confirmation prompt
            stays open, in the Servonaut AI chat and in the chat with your own
            provider keys. Once it passes, the prompt closes and the tool is
            not run. For Servonaut AI the service waits about 60 s for a tool
            result by default, so keep this below that; when the service
            pauses the reply while the tools run, its own time limit applies
            instead.
    """
    provider: str = "openai"  # openai, anthropic, ollama, gemini, servonaut
    api_key: str = ""  # legacy single-key field; kept for backward compat
    model: str = ""  # empty = use provider default
    base_url: str = ""  # for Ollama: http://localhost:11434
    max_tokens: int = 4096
    temperature: float = 0.3
    # T4.5 — provider preference / coexistence with existing local providers.
    provider_preference: Optional[str] = None
    # T10 — opt-in client-side fallback. Default None = no automatic fallback.
    local_fallback_provider: Optional[str] = None
    # T4.5 — banner IDs the user has dismissed forever (e.g. paying-twice,
    # capability). Persisted across CLI restarts.
    dismissed_banners: List[str] = field(default_factory=list)
    # v4 — per-provider API keys. Replaces the shared `api_key` field for
    # cloud providers so detection can correctly distinguish "OpenAI is
    # configured" from "Anthropic is configured". The legacy `api_key`
    # remains as a fallback for the currently selected provider only.
    # ``ollama_api_key`` is for Ollama Cloud (https://ollama.com) — local
    # Ollama installs leave it empty and the provider sends no auth header.
    openai_api_key: str = ""
    anthropic_api_key: str = ""
    gemini_api_key: str = ""
    ollama_api_key: str = ""
    stream_silence_timeout_seconds: float = 35.0
    tool_confirm_timeout_seconds: float = 50.0
    # Commands the hosted AI may run through ``ssh_exec_readonly`` without
    # asking. A name you add here runs with any arguments. Anything else asks
    # first, like ``run_command``. A value that is not a list of strings
    # counts as empty, so every command asks.
    readonly_command_allowlist: List[str] = field(
        default_factory=lambda: list(DEFAULT_CHAT_READONLY_COMMANDS)
    )

    def key_for(self, provider_name: str) -> str:
        """Return the configured API key for *provider_name*.

        Per-provider fields take precedence; the legacy ``api_key`` is
        consulted only when the per-provider field is empty AND the legacy
        field was last saved for that exact provider (``self.provider ==
        provider_name``). This avoids leaking a stale OpenAI key into an
        Anthropic detection check, which is exactly the bug this field
        split was added to fix.

        Ollama is a special case: the legacy ``api_key`` field was never
        populated for Ollama (local installs need no auth), so we skip the
        legacy fallback for it entirely.
        """
        name = (provider_name or "").strip().lower()
        per_provider = {
            "openai": self.openai_api_key,
            "anthropic": self.anthropic_api_key,
            "gemini": self.gemini_api_key,
            "ollama": self.ollama_api_key,
        }.get(name, "")
        if per_provider:
            return per_provider
        if name == "ollama":
            return ""
        if self.api_key and (self.provider or "").strip().lower() == name:
            return self.api_key
        return ""


@dataclass(repr=False)
class ObjectStorageConfig:
    """S3-compatible object storage credentials and endpoint configuration.

    Shared by :class:`AWSConfig`, :class:`HetznerConfig`, and
    :class:`OVHConfig`.  Both ``access_key`` and ``secret_key`` support
    ``$ENV_VAR`` and ``file:`` prefix syntax via
    :func:`servonaut.config.secrets.resolve_secret`.  The RAW (possibly
    ``$ENV_VAR``) value is stored in this dataclass; callers must resolve
    at construction time before passing to the service layer.

    Attributes:
        access_key: S3 access key ID. Supports ``$ENV_VAR``/``file:`` prefix.
        secret_key: S3 secret access key. Supports ``$ENV_VAR``/``file:`` prefix.
        region: AWS region or provider-specific region (e.g. ``"us-east-1"``).
            Empty string defers to the provider's SDK default.
        endpoint_url: Custom S3-compatible endpoint (e.g. Hetzner Object Storage,
            OVH Object Storage).  Empty string → use boto3 default (AWS S3).
    """

    access_key: str = ""  # supports $ENV_VAR and file: prefix
    secret_key: str = ""  # supports $ENV_VAR and file: prefix
    region: str = ""
    endpoint_url: str = ""

    def __repr__(self) -> str:
        """Custom repr that redacts secrets to prevent log leaks."""
        ak_repr = "'<set>'" if self.access_key else "''"
        sk_repr = "'<set>'" if self.secret_key else "''"
        return (
            f"ObjectStorageConfig(access_key={ak_repr}, secret_key={sk_repr}, "
            f"region={self.region!r}, endpoint_url={self.endpoint_url!r})"
        )


# Account labels name each provider account on screen and in qualified server
# references ("prod/web-1"), so they must stay short, unambiguous and safe in
# a file name (per-account caches are named after them).
ACCOUNT_LABEL_MAX_LENGTH = 32


@dataclass
class AWSAccount:
    """An additional AWS account, reached through a named profile.

    The provider block itself (:class:`AWSConfig`) is the primary account;
    entries in ``AWSConfig.accounts`` are the extra ones.

    Attributes:
        label: Name shown for this account and used in ``label/name``
            server references. Unique across every provider.
        profile: Named profile in the AWS shared config / credentials files.
            Required: an extra account never falls back to the ambient
            credential chain, which would silently load the primary account
            a second time.
        regions: Regions to list instances from. Empty means every region
            the account has enabled.
    """

    label: str = ""
    profile: str = ""
    regions: List[str] = field(default_factory=list)


@dataclass(repr=False)
class HetznerAccount:
    """An additional Hetzner Cloud project (each API token is one project).

    Attributes:
        label: Name shown for this project and used in ``label/name``
            server references. Unique across every provider.
        api_token: Project API token. Supports ``$ENV_VAR`` and ``file:``.
            Required: an extra project never falls back to ``$HCLOUD_TOKEN``
            or the hcloud CLI token file, which belong to the primary one.
        default_hetzner_ssh_key: SSH key name registered in THIS project,
            used when creating servers here.
        default_local_ssh_key: Local private key for SSH into this
            project's servers. Empty inherits the provider default.
        default_username: SSH username. Empty inherits the provider default.
        object_storage: S3 credentials for this project's object storage.
        recovery_project_id: Local identity of this configured project for
            paid-operation recovery across credential changes.
    """

    label: str = ""
    api_token: str = ""  # supports $ENV_VAR and file:/path/to/token
    default_hetzner_ssh_key: str = ""
    default_local_ssh_key: str = ""
    default_username: str = ""
    object_storage: ObjectStorageConfig = field(default_factory=ObjectStorageConfig)
    recovery_project_id: str | None = ""

    @property
    def recovery_scope_id(self) -> str:
        if getattr(self, "_recovery_identity_unverified", False):
            return ""
        return self.recovery_project_id or ""

    def __repr__(self) -> str:
        """Redact the API token so the account never leaks into a log line."""
        token_repr = "'<set>'" if self.api_token else "''"
        return (
            f"HetznerAccount(label={self.label!r}, api_token={token_repr}, "
            f"default_hetzner_ssh_key={self.default_hetzner_ssh_key!r}, "
            f"default_local_ssh_key={self.default_local_ssh_key!r}, "
            f"default_username={self.default_username!r}, "
            f"object_storage={self.object_storage!r})"
        )


@dataclass(repr=False)
class OVHAccount:
    """An additional OVHcloud account (its own API credentials).

    Attributes:
        label: Name shown for this account and used in ``label/name``
            server references. Unique across every provider.
        endpoint: OVH API endpoint (``ovh-eu``, ``ovh-ca``, ``ovh-us``, ...).
        application_key / application_secret / consumer_key: Classic
            3-key auth. Secrets support ``$ENV_VAR`` and ``file:``.
        client_id / client_secret: OAuth2 service account (alternative).
            One complete credential set is required: an extra account never
            falls back to ``ovh.conf`` or ``OVH_*`` variables, which belong
            to the primary account.
        cloud_project_ids: Public Cloud projects of this account to list.
        include_dedicated / include_vps / include_cloud: Resource types.
        default_ssh_key: Local private key for this account's servers.
            Empty inherits the provider default.
        default_username: SSH username. Empty = automatic per server type.
        object_storage: S3 credentials for this account's object storage.
    """

    label: str = ""
    endpoint: str = "ovh-eu"
    application_key: str = ""
    application_secret: str = ""  # supports $ENV_VAR
    consumer_key: str = ""  # supports $ENV_VAR
    client_id: str = ""
    client_secret: str = ""  # supports $ENV_VAR
    cloud_project_ids: List[str] = field(default_factory=list)
    include_dedicated: bool = True
    include_vps: bool = True
    include_cloud: bool = True
    default_ssh_key: str = ""
    default_username: str = ""
    object_storage: ObjectStorageConfig = field(default_factory=ObjectStorageConfig)

    def __repr__(self) -> str:
        """Redact every credential so the account never leaks into a log line."""
        def shown(value: str) -> str:
            return "'<set>'" if value else "''"

        return (
            f"OVHAccount(label={self.label!r}, endpoint={self.endpoint!r}, "
            f"application_key={shown(self.application_key)}, "
            f"application_secret={shown(self.application_secret)}, "
            f"consumer_key={shown(self.consumer_key)}, "
            f"client_id={shown(self.client_id)}, "
            f"client_secret={shown(self.client_secret)}, "
            f"cloud_project_ids={self.cloud_project_ids!r}, "
            f"include_dedicated={self.include_dedicated!r}, "
            f"include_vps={self.include_vps!r}, "
            f"include_cloud={self.include_cloud!r}, "
            f"default_ssh_key={self.default_ssh_key!r}, "
            f"default_username={self.default_username!r}, "
            f"object_storage={self.object_storage!r})"
        )


@dataclass(repr=False)
class AWSConfig:
    """AWS provider configuration for EC2 management and S3 object storage.

    Attributes:
        enabled: Whether the AWS provider is active. Switched off, no AWS
            server is listed or fetched and the AWS tools are unavailable.
        off_notice_shown: Whether the user has been told, once, that their
            cached AWS servers are hidden because the switch is off.
        default_region: Default AWS region used when no region is specified.
        cache_ttl_seconds: TTL for the on-disk EC2 instance cache.
        cache_path: On-disk cache file path.
        audit_path: JSONL audit trail path for mutating EC2 operations.
        object_storage: S3 object storage credentials and endpoint override.
        control_plane_role_arn: Default IAM role ARN that Servonaut assumes (via
            STS) for control-plane reads (SGs, WAF, ELB, logs, metrics). Empty
            ("") means use the ambient credential chain (env / shared config /
            host instance profile) exactly as before — no behaviour change.
        control_plane_role_arns: Per-account override mapping ``account_id ->
            role_arn``. Looked up first by the ``account`` argument; falls back
            to ``control_plane_role_arn`` when the account is absent or unset.
        control_plane_external_id: Optional STS ``ExternalId`` passed on
            AssumeRole (confused-deputy hardening). Supports ``$ENV_VAR`` /
            ``file:`` prefixes resolved at use time.
        assume_role_session_name: ``RoleSessionName`` used on AssumeRole; shows
            up in CloudTrail so control-plane reads are attributable.
    """

    enabled: bool = True
    # True once the user was told their cached AWS servers are hidden because
    # the switch is off (the switch used to change nothing), or switched it
    # off themselves in Settings.
    off_notice_shown: bool = False
    default_region: str = "us-east-1"
    cache_ttl_seconds: int = 300
    cache_path: str = "~/.servonaut/aws_cache.json"
    audit_path: str = "~/.servonaut/aws_audit.jsonl"
    object_storage: ObjectStorageConfig = field(default_factory=ObjectStorageConfig)
    control_plane_role_arn: str = ""
    control_plane_role_arns: Dict[str, str] = field(default_factory=dict)
    control_plane_external_id: str = ""  # supports $ENV_VAR / file: prefix
    assume_role_session_name: str = "servonaut-control-plane"
    # Separate write-capable role for the aws_call mutate path. The control-
    # plane read role is intentionally read-only (the backstop), so mutations
    # must NOT assume it — when no mutate role is set, the aws_call write path
    # falls back to the ambient credential chain instead of the read role.
    control_plane_mutate_role_arn: str = ""
    control_plane_mutate_role_arns: Dict[str, str] = field(default_factory=dict)
    # Primary account. Empty ``label`` shows as "aws"; empty ``profile`` keeps
    # the ambient credential chain (env / shared config / instance profile).
    label: str = ""
    profile: str = ""
    regions: List[str] = field(default_factory=list)
    # Extra accounts, each reached through its own named profile.
    accounts: List[AWSAccount] = field(default_factory=list)

    def __repr__(self) -> str:
        """Custom repr that redacts any nested secrets."""
        ext_repr = "'<set>'" if self.control_plane_external_id else "''"
        return (
            f"AWSConfig(enabled={self.enabled!r}, "
            f"default_region={self.default_region!r}, "
            f"cache_ttl_seconds={self.cache_ttl_seconds!r}, "
            f"cache_path={self.cache_path!r}, "
            f"audit_path={self.audit_path!r}, "
            f"control_plane_role_arn={self.control_plane_role_arn!r}, "
            f"control_plane_role_arns={self.control_plane_role_arns!r}, "
            f"control_plane_external_id={ext_repr}, "
            f"assume_role_session_name={self.assume_role_session_name!r}, "
            f"label={self.label!r}, profile={self.profile!r}, "
            f"regions={self.regions!r}, accounts={self.accounts!r}, "
            f"object_storage={self.object_storage!r})"
        )


@dataclass
class GCPAccount:
    """An additional Google Cloud account.

    The provider block itself (:class:`GCPConfig`) is the first account;
    entries in ``GCPConfig.accounts`` are the extra ones.

    Attributes:
        label: Name shown for this account and used in ``label/name``
            server references. Unique across every provider.
        project_ids: Projects whose servers are listed.
        sign_in: ``"machine"`` (this machine's Google login) or
            ``"key_file"``. Empty means ``"key_file"`` when a path is set.
        credentials_path: Key file on this device. Never synced.
        zones: Zones to list servers from. Empty means every zone.
        default_username: SSH username. Empty uses the app's default.
    """

    label: str = ""
    project_ids: List[str] = field(default_factory=list)
    sign_in: str = ""
    credentials_path: str = ""
    zones: List[str] = field(default_factory=list)
    default_username: str = ""


@dataclass
class GCPConfig:
    """Google Cloud Compute Engine configuration.

    ``label`` to ``default_username`` and the four fields kept from earlier
    releases describe the first account (see :class:`GCPAccount`); the rest
    applies to every account.
    """
    enabled: bool = False
    project_ids: List[str] = field(default_factory=list)
    credentials_path: str = ""  # path to a key file on this device
    zones: List[str] = field(default_factory=list)  # empty = all zones
    label: str = ""  # empty shows as "gcp"
    default_username: str = ""
    sign_in: str = ""  # "machine", "key_file" or empty
    accounts: List[GCPAccount] = field(default_factory=list)
    request_timeout_seconds: float = 20.0
    sign_in_timeout_seconds: float = 30.0
    operation_wait_seconds: float = 5.0
    listing_timeout_seconds: float = 60.0  # one listing of all projects
    page_size: int = 500  # Google allows 1 to 500
    max_parallel_projects: int = 4


@dataclass
class AzureConfig:
    """Azure VM configuration."""
    enabled: bool = False
    subscription_ids: List[str] = field(default_factory=list)
    resource_groups: List[str] = field(default_factory=list)


DEFAULT_HEARTBEAT_REJECTION_ALERT_AFTER = 3


# Seconds of an agent call's window kept back for running the tool after a
# late yes (``relay.agent_confirm_reserve_seconds``).
DEFAULT_AGENT_CONFIRM_RESERVE_SECONDS = 15.0


@dataclass
class RelayConfig:
    """Mercure relay listener configuration.

    ``base_url`` is the servonaut.dev REST API where the listener posts
    heartbeats and fetches the short-lived Mercure subscriber JWT.
    ``mercure_url`` is the Mercure hub itself — on production, the hub
    is mounted at the apex domain's ``/.well-known/mercure`` path (no
    dedicated subdomain). A typical production ``relay`` block in
    ``~/.servonaut/config.json``:

    * base_url    = ``https://api.servonaut.dev``
    * mercure_url = ``https://servonaut.dev/.well-known/mercure``
    """
    base_url: str = ""            # e.g. https://api.servonaut.dev
    mercure_url: str = ""         # e.g. https://servonaut.dev/.well-known/mercure
    heartbeat_interval: int = 30
    # Heartbeat 401/403s on a still-valid session (a refresh did not cure
    # them) before the listener reports that the relay is not delivering:
    # one relay.log event, a warning, and the TUI indicator leaves
    # "connected". The listener keeps retrying either way, refreshing the
    # session on every Nth rejected heartbeat only. Minimum 1.
    heartbeat_rejection_alert_after: int = DEFAULT_HEARTBEAT_REJECTION_ALERT_AFTER
    # Maximum guard tier a headless `servonaut connect` listener may
    # auto-approve when executing AI-chat tool calls dispatched over the
    # relay (no human is present to confirm). One of: "readonly",
    # "standard", "dangerous". Tools above this tier are refused with
    # status="denied". "dangerous" additionally requires the
    # allow_dangerous_ai_tools entitlement — the config alone never
    # unlocks it. The default is read-only: a headless run runs the reading
    # tools until this is raised.
    ai_tool_auto_approve: str = "readonly"
    # While the app is open, a call of an AI agent above the tier is asked
    # about on screen. The question has to end early enough to run the tool
    # and post its result before the service stops waiting; this many seconds
    # of the call's window are kept back for that.
    agent_confirm_reserve_seconds: float = DEFAULT_AGENT_CONFIRM_RESERVE_SECONDS

    def __post_init__(self) -> None:
        self.agent_confirm_reserve_seconds = _usable_seconds(
            self.agent_confirm_reserve_seconds,
            DEFAULT_AGENT_CONFIRM_RESERVE_SECONDS,
        )


# Defaults of the ``ssh.bw_*`` config keys (Bitwarden SSH key and ref timings).
DEFAULT_BW_REF_MEMO_TTL_SECONDS = 60.0
DEFAULT_MUTATION_CONFIRM_TTL_SECONDS = 300
DEFAULT_HETZNER_ACTION_REQUEST_TIMEOUT_SECONDS = 15.0
DEFAULT_BW_FAILED_REF_LOOKUP_MEMO_SECONDS = 15.0
DEFAULT_BW_REF_LOOKUP_TIMEOUT_SECONDS = 5.0
DEFAULT_BW_KEY_FILE_TTL_SECONDS = 600.0

# Accepted (minimum, maximum) of each ``ssh.bw_*`` timing, in seconds.
BW_SSH_TIMING_RANGES_SECONDS = {
    'bw_ref_memo_ttl_seconds': (1.0, 3600.0),
    'bw_failed_ref_lookup_memo_seconds': (1.0, 600.0),
    'bw_ref_lookup_timeout_seconds': (0.5, 60.0),
    'bw_key_file_ttl_seconds': (10.0, 86400.0),
    'bw_superseded_key_grace_seconds': (10.0, 86400.0),
}


def _seconds_in_range(value: Any, minimum: float, maximum: float) -> bool:
    """True for a finite, non-bool number within ``minimum``..``maximum``."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    # No math.isfinite(): it overflows on a huge int, and NaN and infinity
    # already fail the range comparison.
    return minimum <= value <= maximum


@dataclass
class SSHConfig:
    """SSH keepalive and connection timeout settings.

    Applied to every SSH/SCP command Servonaut builds, guarding against
    idle connections being reaped by NAT gateways, cloud firewalls, or
    sshd's own ``ClientAliveInterval``. Values are emitted as ``-o``
    options on every command; ``extra_ssh_options`` on a profile or
    custom server can refine them further.

    Attributes:
        server_alive_interval: Seconds between SSH keepalive packets sent
            to the server (``ServerAliveInterval``). 0 disables keepalives.
        server_alive_count_max: Number of keepalive packets that may go
            unacknowledged before the client treats the connection as dead
            (``ServerAliveCountMax``). With defaults the client waits
            30 × 5 = 150 s before giving up.
        tcp_keepalive: Enable TCP-level keepalive (``TCPKeepAlive``). Most
            NAT devices still drop idle connections despite TCP KA; the SSH
            application-layer keepalive above is therefore the primary
            protection.
        connect_timeout: Seconds before giving up on the initial TCP
            connection (``ConnectTimeout``). 0 means OS default, which can
            block for minutes on an unreachable host.
        listing_allowance_seconds: Extra time for a file-browser listing after
            the initial connection deadline. May be zero; must be finite.
        shared_connection_persist_seconds: ``ControlPersist`` of the shared
            connection the Files screen keeps per open server. Minimum 1.
        transfer_poll_seconds: How often a running transfer's destination
            size is read to show its progress. Must be finite and above 0.
        transfer_concurrency: How many transfers run at once. Minimum 1.
        transfer_unshared_poll_factor: How many times longer the progress poll
            waits when an upload has no shared connection (each read is then
            a full login). Minimum 1.
        transfer_failure_toast_window_seconds: Failed transfers within this
            many seconds share one toast. May be zero (one toast each).
        shared_connection_reopen_backoff_seconds: Shortest pause between two
            attempts to reopen a lost shared connection. Must be finite and
            above 0.
        remote_delete_timeout_seconds: How long one remote delete may run
            before the Files screen stops waiting (a large folder can take
            minutes). Must be finite and above 0.
        bw_ref_memo_ttl_seconds: How long a server's SSH-ref lookup, hit or
            miss, is reused by the in-app Bitwarden key provider and the MCP
            tools. Only the opaque ref pointer is remembered, never key
            material. Range 1 to 3600.
        bw_failed_ref_lookup_memo_seconds: How long a ref lookup that the
            Servonaut API failed is not retried, so a degraded API does not
            cost a timeout per connection. Range 1 to 600.
        bw_ref_lookup_timeout_seconds: The longest one Servonaut API ref
            lookup or roll-up read may take before the key provider treats
            it as failed. Range 0.5 to 60.
        bw_key_file_ttl_seconds: How often the key provider reads a key
            through ``bw`` again. It is a re-read interval, not a bound on
            time on disk. Range 10 to 86400.
        bw_superseded_key_grace_seconds: How long a key file replaced by a
            rotated key is kept. None (the default) means the same as
            ``bw_key_file_ttl_seconds``. Range 10 to 86400.
        host_key_checking: How host keys are verified (one of
            ``HOST_KEY_CHECKING_MODES``). ``accept-new`` records a host's
            key on first connect and refuses a changed one; ``yes`` accepts
            known hosts only; ``off`` skips verification entirely. An
            unrecognised value falls back to ``accept-new`` with a warning.
        team_options: SSH options that arrived in a team configuration and
            run a program or load a library on this computer (or are not
            recognised). One item per option text: ``option`` (lower-cased
            name, ``=``, value), ``team``, ``team_name`` and ``allowed``.
            An option listed here is refused until its item is allowed; only
            the JSON value ``true`` allows. Written when a team configuration
            is applied; it is never part of what a team receives.
        team_options_checked: True once the options saved before this list
            existed have been looked at (see ``baseline_existing_options``).
    """
    server_alive_interval: int = 30
    server_alive_count_max: int = 5
    tcp_keepalive: bool = True
    connect_timeout: int = 15
    listing_allowance_seconds: float = 15.0
    shared_connection_persist_seconds: int = 60
    transfer_poll_seconds: float = 1.0
    transfer_concurrency: int = 1
    transfer_unshared_poll_factor: int = 10
    transfer_failure_toast_window_seconds: float = 1.0
    shared_connection_reopen_backoff_seconds: float = 15.0
    remote_delete_timeout_seconds: float = 600.0
    # Live monitoring needs time for both the handshake and the remote sample.
    live_stats_timeout_seconds: float = 20.0
    live_stats_interval_seconds: float = 3.0
    bw_ref_memo_ttl_seconds: float = DEFAULT_BW_REF_MEMO_TTL_SECONDS
    bw_failed_ref_lookup_memo_seconds: float = DEFAULT_BW_FAILED_REF_LOOKUP_MEMO_SECONDS
    bw_ref_lookup_timeout_seconds: float = DEFAULT_BW_REF_LOOKUP_TIMEOUT_SECONDS
    bw_key_file_ttl_seconds: float = DEFAULT_BW_KEY_FILE_TTL_SECONDS
    bw_superseded_key_grace_seconds: Optional[float] = None
    host_key_checking: str = DEFAULT_HOST_KEY_CHECKING
    team_options: List[dict] = field(default_factory=list)
    team_options_checked: bool = False

    def __post_init__(self) -> None:
        """Coerce ``host_key_checking`` into a supported mode."""
        self.host_key_checking = normalize_host_key_checking(self.host_key_checking)
        value = self.listing_allowance_seconds
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
            logger.warning('SSHConfig: invalid listing allowance; using the default')
            self.listing_allowance_seconds = self.__dataclass_fields__['listing_allowance_seconds'].default
        self._validate_transfer_settings()
        for name, (minimum, maximum) in BW_SSH_TIMING_RANGES_SECONDS.items():
            timing = getattr(self, name)
            if timing is None and name == 'bw_superseded_key_grace_seconds':
                continue
            if not _seconds_in_range(timing, minimum, maximum):
                logger.warning('SSHConfig: invalid %s; using the default', name)
                setattr(self, name, self.__dataclass_fields__[name].default)

    def _validate_transfer_settings(self) -> None:
        """Replace an unusable shared-connection or transfer value by its default."""
        def is_number(value: object) -> bool:
            return not isinstance(value, bool) and isinstance(value, (int, float)) and math.isfinite(value)

        checks = {
            'shared_connection_persist_seconds': lambda v: is_number(v) and v >= 1,
            'transfer_poll_seconds': lambda v: is_number(v) and v > 0,
            'transfer_concurrency': lambda v: not isinstance(v, bool) and isinstance(v, int) and v >= 1,
            'transfer_unshared_poll_factor': lambda v: not isinstance(v, bool) and isinstance(v, int) and v >= 1,
            'transfer_failure_toast_window_seconds': lambda v: is_number(v) and v >= 0,
            'shared_connection_reopen_backoff_seconds': lambda v: is_number(v) and v > 0,
            'remote_delete_timeout_seconds': lambda v: is_number(v) and v > 0,
        }
        for name, is_valid in checks.items():
            if not is_valid(getattr(self, name)):
                logger.warning('SSHConfig: invalid %s; using the default', name)
                setattr(self, name, self.__dataclass_fields__[name].default)

    def bw_superseded_key_grace(self) -> float:
        """Seconds a superseded Bitwarden key file is kept: the explicit value, else the key re-read interval."""
        grace = self.bw_superseded_key_grace_seconds
        return self.bw_key_file_ttl_seconds if grace is None else grace


@dataclass
class VoiceConfig:
    """Voice input (speech-to-text) settings for the chat panel.

    Transcription runs entirely on the local machine — audio never leaves
    the box — so the knobs here trade accuracy against CPU and model
    download size rather than cost. The feature degrades to unavailable
    when its optional dependencies are missing; these settings are still
    loaded and saved so a later install picks up the user's choices.

    Attributes:
        enabled: Whether the microphone control is offered at all. Defaults
            to off: the feature needs a few hundred megabytes of packages
            and model weights, so it is opted into from the Voice Input
            settings panel rather than fetched on the chance it is wanted.
            While off, the chat panel shows no microphone control and
            nothing is ever downloaded.
        engine: Which speech-to-text engine to run. ``whisper`` records
            then transcribes; ``nemotron`` decodes as you speak and shows
            words live, at the cost of a larger model download. An
            unrecognised value falls back to ``whisper`` rather than
            leaving the feature unusable.
        model_size: Whisper model to load. Ignored by the streaming engine,
            which is published in one size. Larger models are more accurate
            but slower and bigger to download. ``distil-small.en`` is
            English-only and roughly twice as fast as ``small``. Values
            outside :data:`_KNOWN_VOICE_MODEL_SIZES` are logged and used
            as-is, so a size added by a newer backend still works.
        nemotron_latency_ms: Streaming chunk size. Smaller shows words
            sooner and costs a little accuracy; every published variant is
            the same download size, so this is a free choice. Values off
            the published list snap to the nearest one.
        language: Spoken language hint as an ISO 639-1 code. ``"auto"``
            lets the model detect it, which costs an extra pass over the
            first seconds of audio and misfires on short utterances —
            pin the language when it is known.
        input_device: Name of the capture device to record from. ``None``
            uses the system default, which is what almost every user
            wants; set it only when the default picks the wrong mic.
        max_recording_seconds: Hard cap on a single recording. Guards
            against a toggle-style control being left on indefinitely and
            filling memory with unwanted audio.
        auto_submit: Send the transcript as soon as it is ready instead of
            leaving it in the input box to review. Off by default:
            recognition mistakes reach the assistant unedited with this on,
            and the assistant can run tools.
        tts_enabled: Read assistant replies aloud. Off by default for the
            same reason as ``enabled``: speech synthesis needs its own
            packages and a ~126 MB model download, so it is opted into
            from the settings panel. Synthesis runs entirely on the local
            machine — reply text is never sent to a speech API.
        tts_voice: Voice the replies are spoken in, as a Kokoro voice name
            (e.g. ``af_heart``). The value is kept as given; an
            unrecognised name falls back to the default voice at playback
            time rather than failing, so a hand-edited config cannot take
            spoken replies down.
        tts_speed: Playback rate multiplier; larger is faster. Clamped to
            0.5–2.0, because rates outside that window are not intelligible
            speech.
        output_device: Name of the playback device replies are spoken
            through. ``None`` uses the system default, which is what almost
            every user wants; set it only when the default picks the wrong
            output (a muted HDMI sink, say).
        conversation_mode: Hands-free conversation loop: the microphone
            stays open between turns, each finished utterance is handed to
            the chat automatically, and the reply is spoken before
            listening resumes. Off by default for the same reason
            ``auto_submit`` is — recognised speech reaches the assistant
            unedited — plus one of its own: an always-open microphone is
            something to opt into knowingly, never a surprise.
            Independent of ``auto_submit``, which keeps governing plain
            push-to-talk dictation.
        vad_silence_ms: Trailing silence that ends a spoken turn, in
            milliseconds. Shorter makes the assistant answer sooner but
            clips people who pause to think mid-sentence; longer never
            clips but makes every exchange feel laggy. Clamped to
            200–3000: below that even a comma-length breath ends the
            turn, above it the wait stops reading as turn-taking at all.
        vad_min_speech_ms: Speech shorter than this, in milliseconds, is
            ignored as a blip — a cough or a keyboard clack does not open
            a turn. Higher filters more noise but starts swallowing short
            real answers ("yes"); lower hears everything, including the
            chair creaking. Clamped to 50–2000.
        conversation_idle_seconds: How long the loop keeps listening with
            no speech before dropping back to idle. This bounds the
            open-microphone period — walking away must not leave a hot
            mic behind indefinitely. Larger values suit slow back-and-
            forth over a long task; smaller values close the mic sooner.
            Clamped to 10–600.
        barge_in: Let speaking over the assistant interrupt it
            (headphones mode). While a reply is being read aloud the
            microphone stays open for voice-activity detection only —
            nothing is transcribed — and sustained speech cuts playback
            short and returns the loop to listening. Off by default, and
            meant to be used WITH HEADPHONES: on speakers the microphone
            hears the assistant's own voice, which reads as barging in
            and makes replies interrupt themselves. While off, the
            microphone stays fully closed whenever the assistant is
            thinking or speaking.
    """
    enabled: bool = False
    engine: str = "whisper"
    model_size: str = "small"
    nemotron_latency_ms: int = 320
    language: str = "en"
    input_device: Optional[str] = None
    max_recording_seconds: int = 60
    auto_submit: bool = False
    tts_enabled: bool = False
    tts_voice: str = "af_heart"
    tts_speed: float = 1.0
    output_device: Optional[str] = None
    conversation_mode: bool = False
    vad_silence_ms: int = 800
    vad_min_speech_ms: int = 250
    conversation_idle_seconds: int = 60
    barge_in: bool = False

    def __post_init__(self) -> None:
        """Log an unrecognised ``model_size`` without rewriting it.

        Raising would take the whole config load down, and replacing the
        value would destroy the user's choice on the next save, so an
        unfamiliar size is passed through: if the backend really cannot
        load it, that surfaces as an error on the first dictation.

        The clamped fields are the exception to the pass-through rule:
        ``tts_speed``, ``vad_silence_ms``, ``vad_min_speech_ms`` and
        ``conversation_idle_seconds`` are forced into their supported
        windows (each with a log line, so the edit is not silently undone
        without a trace), because an out-of-range value there produces a
        broken feature rather than a different preference.
        """
        if self.model_size not in _KNOWN_VOICE_MODEL_SIZES:
            logger.warning(
                "VoiceConfig: model_size %r is not one of the sizes this "
                "release knows (%s); using it as given.",
                self.model_size, sorted(_KNOWN_VOICE_MODEL_SIZES),
            )
        try:
            speed = float(self.tts_speed)
        except (TypeError, ValueError):
            logger.warning(
                "VoiceConfig: tts_speed %r is not a number; using 1.0.",
                self.tts_speed,
            )
            speed = 1.0
        if not math.isfinite(speed):
            # NaN slips through a min/max clamp (every comparison against
            # it is False) and json.load accepts the literal, so a
            # hand-edited config can deliver it. Not a rate at all — fall
            # back rather than "clamp".
            logger.warning(
                "VoiceConfig: tts_speed %s is not a finite number; using 1.0.",
                speed,
            )
            speed = 1.0
        clamped = min(max(speed, TTS_SPEED_MIN), TTS_SPEED_MAX)
        if clamped != speed:
            logger.warning(
                "VoiceConfig: tts_speed %s is outside %s–%s; clamping to %s.",
                speed, TTS_SPEED_MIN, TTS_SPEED_MAX, clamped,
            )
        self.tts_speed = clamped

        # The conversation-mode timing knobs are clamped for the same
        # reason as tts_speed: an out-of-range value is a broken loop
        # (instant endpoints, or an unbounded hot mic), not a preference.
        self.vad_silence_ms = self._clamped_int(
            "vad_silence_ms", self.vad_silence_ms,
            VAD_SILENCE_MS_MIN, VAD_SILENCE_MS_MAX, 800,
        )
        self.vad_min_speech_ms = self._clamped_int(
            "vad_min_speech_ms", self.vad_min_speech_ms,
            VAD_MIN_SPEECH_MS_MIN, VAD_MIN_SPEECH_MS_MAX, 250,
        )
        self.conversation_idle_seconds = self._clamped_int(
            "conversation_idle_seconds", self.conversation_idle_seconds,
            CONVERSATION_IDLE_SECONDS_MIN, CONVERSATION_IDLE_SECONDS_MAX, 60,
        )

    @staticmethod
    def _clamped_int(name: str, value, low: int, high: int, default: int) -> int:
        """Coerce *value* into an int inside [low, high], logging any fix.

        A non-numeric value (including NaN, which ``int()`` refuses) falls
        back to *default* rather than raising — a hand-edited config must
        never take the whole config load down.
        """
        try:
            number = int(value)
        except (TypeError, ValueError):
            logger.warning(
                "VoiceConfig: %s %r is not a number; using %s.",
                name, value, default,
            )
            return default
        clamped = min(max(number, low), high)
        if clamped != number:
            logger.warning(
                "VoiceConfig: %s %s is outside %s–%s; clamping to %s.",
                name, number, low, high, clamped,
            )
        return clamped


@dataclass
class MCPConfig:
    """MCP server configuration."""
    guard_level: str = "standard"  # readonly, standard, dangerous
    command_blocklist: List[str] = field(default_factory=lambda: [
        r"rm\s+-rf", r"\bdd\b", r"\bmkfs\b", r"\bshutdown\b",
        r"\breboot\b", r"\bfdisk\b", r"\bparted\b", r"\bhalt\b",
        r":\(\)\{", r"\bsudo\s+rm\b",
    ])
    command_allowlist: List[str] = field(
        default_factory=lambda: list(DEFAULT_READONLY_COMMANDS)
    )
    audit_path: str = "~/.servonaut/mcp_audit.jsonl"
    max_output_lines: int = 500
    # Opt-in: allow destructive verbs (delete/terminate/destroy/purge) through
    # the generic aws_call passthrough. Default OFF — destructive ops are
    # refused entirely. When ON they still require the dangerous guard tier,
    # mutate=true, AND a mandatory two-phase confirmation token, and the most
    # unrecoverable ops stay refused regardless (see _AWS_NEVER_DESTRUCTIVE).
    allow_destructive_aws_call: bool = False
    # Configurable SSH command timeout for MCP run_command. Raise this for
    # long-running but healthy commands (e.g. builds, bulk migrations) that
    # the default 60 s cap would abort prematurely. A timeout is surfaced as
    # a distinct "timed out" message; it does NOT trigger the SSM fallback.
    command_timeout_seconds: int = 60
    # Configurable SCP transfer timeout. Large files or slow links may need
    # more than the default 300 s; set higher rather than retrying blind.
    transfer_timeout_seconds: int = 300
    # mcp_tool_call: how long one call on the hosted MCP server (connect,
    # initialize, tools/call) may take. The hosted server frees a closed
    # event stream's connection slot only a moment later, so a call made
    # right after the previous one can be refused for the connection limit;
    # it is retried every hosted_connect_retry_interval_seconds until
    # hosted_connect_retry_seconds have passed since that session closed
    # (0 turns the retry off).
    hosted_call_timeout_seconds: float = 30.0
    hosted_connect_retry_seconds: float = 5.0
    hosted_connect_retry_interval_seconds: float = 0.5
    # db_setup_scan holds each discovered DB password in memory under a
    # staging token until db_setup_save commits it. Tokens expire after this
    # many seconds, and at most db_staging_max_tokens are held at once (the
    # oldest is dropped first). A fleet DB scan stages its batch in a store of
    # its own, so this cap does not limit how many boxes it can cover.
    db_staging_ttl_seconds: int = 900
    db_staging_max_tokens: int = 50
    # On a team's shared servers, how long (in milliseconds, for all of the
    # team's blocked patterns together) checking one command may take. A
    # command that takes longer is refused, so a slow pattern cannot hang the
    # tools; raising this never lets a command through that a pattern blocks.
    team_pattern_timeout_ms: int = 100


@dataclass
class OVHConfig:
    """OVHcloud API configuration.

    Attributes:
        enabled: Whether OVH provider is active
        endpoint: OVH API endpoint (ovh-eu, ovh-us, ovh-ca, etc.)
        application_key: OVH application key (classic 3-key auth)
        application_secret: OVH application secret (supports $ENV_VAR)
        consumer_key: OVH consumer key (supports $ENV_VAR)
        client_id: OAuth2 service account client ID
        client_secret: OAuth2 service account client secret (supports $ENV_VAR)
        cloud_project_ids: List of Public Cloud project IDs to include
        include_dedicated: Whether to fetch dedicated servers
        include_vps: Whether to fetch VPS instances
        include_cloud: Whether to fetch Public Cloud instances
    """
    enabled: bool = False
    endpoint: str = "ovh-eu"
    # Classic 3-key auth
    application_key: str = ""
    application_secret: str = ""  # supports $ENV_VAR
    consumer_key: str = ""  # supports $ENV_VAR
    # OAuth2 service account (alternative auth)
    client_id: str = ""
    client_secret: str = ""  # supports $ENV_VAR
    # SSH defaults
    default_ssh_key: str = ""  # default SSH key for all OVH instances
    default_username: str = ""  # override default username (empty = auto by provider type)
    # Filters
    cloud_project_ids: List[str] = field(default_factory=list)
    include_dedicated: bool = True
    include_vps: bool = True
    include_cloud: bool = True
    # Audit
    ovh_audit_path: str = "~/.servonaut/ovh_audit.json"
    # Cost alerts
    cost_alert_threshold: float = 0.0   # monthly alert threshold in currency, 0 = disabled
    cost_alert_currency: str = "EUR"
    # Object storage credentials (OVH Object Storage, S3-compatible).
    # Independent of cloud product — a user can have OVH Object Storage
    # without any OVH Public Cloud instances.
    object_storage: ObjectStorageConfig = field(default_factory=ObjectStorageConfig)
    # The fields above are the primary account; empty ``label`` shows as
    # "ovh". Extra accounts carry their own credentials.
    label: str = ""
    accounts: List[OVHAccount] = field(default_factory=list)


@dataclass(repr=False)
class HetznerConfig:
    """Hetzner Cloud API configuration.

    Token resolution chain (highest priority first), evaluated in
    :class:`servonaut.services.hetzner_service.HetznerService`:

    1. ``api_token`` field below — supports ``$ENV_VAR`` and
       ``file:/path/to/token`` syntax via
       :func:`servonaut.config.secrets.resolve_secret`.
    2. ``$HCLOUD_TOKEN`` environment variable (the canonical envvar the
       Hetzner SDK / Terraform / hcloud CLI all use).
    3. ``~/.config/hcloud/token`` file fallback (the canonical path
       ``hcloud`` CLI writes its bearer token to).
    4. Service refuses to initialise (raises ``HetznerNotConfiguredError``).

    Attributes:
        enabled: Whether the Hetzner provider is active. Defaults to
            ``False`` so a fresh CLI install never tries to talk to
            Hetzner unless the user opts in.
        api_token: Hetzner Cloud API token (Read+Write scope). Supports
            ``$ENV_VAR`` and ``file:`` prefixes. Stripped before any
            config-sync upload (see SENSITIVE_FIELDS in
            :mod:`servonaut.services.config_sync_service`).
        default_hetzner_ssh_key: Name (or numeric ID as a string) of an
            SSH key registered ON Hetzner Cloud. Used as the
            ``ssh_keys`` argument when creating a server so the CLI
            doesn't need a per-call ``--ssh-key`` flag. NOT a local
            file path — it is a Hetzner-side identifier.
        default_local_ssh_key: Local on-disk private-key path used by
            the CLI / TUI when SSH-ing INTO a Hetzner-created server.
            Falls back to ``AppConfig.default_key`` when empty.
            Supports ``$ENV_VAR`` and ``file:`` prefixes for the path
            string, but is NEVER dereferenced — the literal string is
            what gets passed to ``ssh -i``.
        default_username: SSH username for instances created via this
            provider. Defaults to ``"root"`` because Hetzner Cloud
            images (Ubuntu, Debian, Fedora, Rocky, etc.) all ship with
            root as the only pre-provisioned account; cloud-init
            doesn't seed a dedicated low-priv user.
        default_image: Image name for ``hetzner create`` when the user
            doesn't pass ``--image``. Empty disables the default and
            forces the user to choose.
        default_server_type: Server type for ``hetzner create`` when
            the user doesn't pass ``--type``. Empty disables.
        default_location: Datacentre location (``fsn1`` / ``nbg1`` /
            ``hel1`` / ``ash`` / ``hil``).
        cache_ttl_seconds: TTL for the on-disk Hetzner instance cache.
            300s mirrors the OVH provider.
        cache_path: On-disk cache file (instances). Defaults to
            ``~/.servonaut/hetzner_cache.json``.
        audit_path: JSONL audit trail of mutating operations
            (create/delete server, create SSH key). Distinct from the
            generic MCP audit log so operators can rotate it
            independently.
        cost_alert_threshold: Optional monthly EUR ceiling. ``0.0``
            disables the alert; the field exists so the CLI can warn
            before a stray demo fleet eats the budget.
        require_ssh_keys_on_create: When ``True`` (default), a
            ``hetzner create`` call without any SSH keys configured —
            neither ``--ssh-key`` flag nor ``default_hetzner_ssh_key``
            — is rejected. This avoids the footgun where Hetzner
            spawns a server with a random root password the user
            never sees, leaving a billed unreachable box.
        image_request_timeout_seconds: Timeout for an individual Hetzner action request.
        image_action_wait_seconds: Maximum time to watch a submitted action.
        image_action_poll_interval_seconds: Pause between action status reads.
        recovery_project_id: Local identity of the primary project for
            paid-operation recovery across credential changes.
    """
    enabled: bool = False
    api_token: str = ""  # supports $ENV_VAR and file:/path/to/token
    # Hetzner-side identifier. NOT dereferenced through resolve_secret.
    default_hetzner_ssh_key: str = ""
    # Local on-disk path used by ssh -i when connecting to created servers.
    default_local_ssh_key: str = ""
    default_username: str = "root"
    default_image: str = "ubuntu-22.04"
    # Hetzner deprecates server types per-location every ~18 months
    # (https://docs.hetzner.cloud/changelog#2025-09-24-per-location-server-types).
    # ``cx23`` is the current cheapest non-deprecated x86 type in fsn1
    # at the time of writing (~€0.0077/hr). When this default rots,
    # users can either:
    #
    #   1. Override per-call: ``servonaut hetzner create demo --type=cx33``
    #   2. Update ``hetzner.default_server_type`` in
    #      ``~/.servonaut/config.json`` to the current cheapest type
    #      shown by ``servonaut hetzner server-types``.
    #
    # We deliberately do not auto-discover the cheapest type at runtime
    # because the choice has cost/privacy implications the user should
    # see explicitly.
    default_server_type: str = "cx23"
    default_location: str = "fsn1"
    cache_ttl_seconds: int = 300
    cache_path: str = "~/.servonaut/hetzner_cache.json"
    audit_path: str = "~/.servonaut/hetzner_audit.jsonl"
    cost_alert_threshold: float = 0.0
    require_ssh_keys_on_create: bool = True
    image_request_timeout_seconds: float = 15.0
    image_action_wait_seconds: float = 30.0
    image_action_poll_interval_seconds: float = 1.0
    storage_box_request_timeout_seconds: float = 15.0
    object_storage: ObjectStorageConfig = field(default_factory=ObjectStorageConfig)
    # The token above is the primary project; empty ``label`` shows as
    # "hetzner". Extra projects carry their own tokens.
    label: str = ""
    accounts: List[HetznerAccount] = field(default_factory=list)
    recovery_project_id: str | None = ""
    recovery_retired_projects: dict[str, str | None] = field(default_factory=dict)

    @property
    def recovery_scope_id(self) -> str:
        if getattr(self, "_recovery_identity_unverified", False):
            return ""
        return self.recovery_project_id or ""

    @property
    def recovery_alias_project_ids(self) -> tuple[str, ...]:
        return getattr(self, "_recovery_alias_project_ids", ())

    def observe_recovery_aliases(self, aliases: tuple[str, ...], credential: str) -> None:
        """Bind alias equivalence to the credential observed during registry rebuild."""
        self._recovery_alias_project_ids = aliases
        self._recovery_alias_credential_proof = hmac.digest(
            _RECOVERY_ALIAS_KEY, credential.encode("utf-8"), "sha256"
        )

    def recovery_aliases_match_credential(self, credential: str) -> bool:
        if not self.recovery_alias_project_ids:
            return True
        proof = hmac.digest(_RECOVERY_ALIAS_KEY, credential.encode("utf-8"), "sha256")
        return hmac.compare_digest(self._recovery_alias_credential_proof, proof)

    def image_action_wait_budget(self) -> tuple[float, float]:
        """Return the bounded status watch and poll interval in seconds."""
        wait_default = type(self).image_action_wait_seconds
        poll_default = type(self).image_action_poll_interval_seconds
        return (
            _usable_seconds(self.image_action_wait_seconds, wait_default) or wait_default,
            _usable_seconds(
                self.image_action_poll_interval_seconds, poll_default,
            ) or poll_default,
        )

    def image_request_timeout(self) -> float:
        """Return a finite, positive timeout for individual action requests."""
        default = type(self).image_request_timeout_seconds
        return _usable_seconds(self.image_request_timeout_seconds, default) or default

    def storage_box_request_timeout(self) -> float:
        default = type(self).storage_box_request_timeout_seconds
        return _usable_seconds(self.storage_box_request_timeout_seconds, default) or default

    def __repr__(self) -> str:
        """Custom repr that redacts the API token to prevent log leaks.

        Auto-generated dataclass ``__repr__`` would otherwise emit the
        live ``api_token`` value into any caller that interpolates the
        config into a log line / exception message. Returning a fixed
        ``'***'`` placeholder when the token is non-empty preserves
        debuggability ("is the token set?") without leaking material.
        """
        token_repr = "'<set>'" if self.api_token else "''"
        return (
            f"HetznerConfig(enabled={self.enabled!r}, api_token={token_repr}, "
            f"default_hetzner_ssh_key={self.default_hetzner_ssh_key!r}, "
            f"default_local_ssh_key={self.default_local_ssh_key!r}, "
            f"default_username={self.default_username!r}, "
            f"default_image={self.default_image!r}, "
            f"default_server_type={self.default_server_type!r}, "
            f"default_location={self.default_location!r}, "
            f"cache_ttl_seconds={self.cache_ttl_seconds!r}, "
            f"cache_path={self.cache_path!r}, "
            f"audit_path={self.audit_path!r}, "
            f"cost_alert_threshold={self.cost_alert_threshold!r}, "
            f"require_ssh_keys_on_create={self.require_ssh_keys_on_create!r}, "
            f"label={self.label!r}, accounts={self.accounts!r}, "
            f"object_storage={self.object_storage!r})"
        )


@dataclass
class HetznerRobotAccount:
    """Dedicated-server web-service login for one optional Robot account."""

    label: str = ""
    username: str = field(default="", repr=False)
    password: str = field(default="", repr=False)
    default_local_ssh_key: str = ""
    default_username: str = ""


@dataclass
class HetznerRobotConfig(HetznerRobotAccount):
    """Opt-in Robot login, independent of the Hetzner Cloud project."""

    enabled: bool = False
    accounts: List[HetznerRobotAccount] = field(default_factory=list)
    cache_path: str = "~/.servonaut/hetzner_robot_cache.json"
    cache_ttl_seconds: int = 300
    audit_path: str = "~/.servonaut/hetzner_robot_audit.jsonl"
    request_timeout_seconds: float = 15.0
    reset_review_ttl_seconds: float = 300.0


# Server-level staleness threshold: the fleet/instances "Stale" badge flips
# once the *whole snapshot* (newest probe) is older than this.  Deliberately
# decoupled from per-module TTLs — volatile modules (containers 30 min, disk
# 1 h) intentionally re-probe fast and must not drag the whole-server badge.
DEFAULT_SNAPSHOT_STALE_SECONDS = 7 * 86400  # 7 days

# Re-prompt threshold for the first-connect "Build memory" banner: a server
# that already has memory is only re-prompted once its snapshot is older than
# this (servers with no memory at all are always prompted).
DEFAULT_FIRST_CONNECT_REPROMPT_SECONDS = 14 * 86400  # 14 days

# Default interval for the background fleet auto-scan loop.  24 hours keeps
# the fleet memory reasonably fresh without hammering SSH on short-lived
# instances.  Users can override via config.memory.auto_scan_interval_seconds.
DEFAULT_AUTO_SCAN_INTERVAL_SECONDS = 86400  # 24 hours

# How long a "Remember on this device" passphrase stays valid before the user
# is asked to re-enter it.  Silent reactivation stops working once the stored
# passphrase is older than this, balancing convenience against the risk of an
# indefinitely-remembered credential on a shared or lost machine.
DEFAULT_REMEMBER_TTL_DAYS = 30

# Hosted summaries are asynchronous. These config-backed defaults keep the
# polling cadence adjustable without changing the client implementation.
DEFAULT_AI_SUMMARY_POLL_INTERVAL_SECONDS = 2.0
DEFAULT_AI_SUMMARY_POLL_TIMEOUT_SECONDS = 75.0
DEFAULT_RECORD_LOCK_TIMEOUT_SECONDS = 5.0
DEFAULT_RECORD_LOCK_POLL_SECONDS = 0.05
DEFAULT_TEAM_WRAP_RETRY_SECONDS = 5.0
DEFAULT_TEAM_WRAP_MAX_WAIT_SECONDS = 30.0


DEFAULT_CUSTODY_CHECK_INTERVAL_HOURS = 24.0
DEFAULT_VAULT_KEY_RECHECK_SECONDS = 60.0
DEFAULT_KEYS_ME_PER_HOUR = 20
DEFAULT_POWER_POLL_INTERVAL_SECONDS = 2.0
MIN_POWER_POLL_INTERVAL_SECONDS = 0.2
MAX_POWER_POLL_INTERVAL_SECONDS = 30.0
DEFAULT_POWER_POLL_TIMEOUT_SECONDS = 90.0
MIN_POWER_POLL_TIMEOUT_SECONDS = 1.0
MAX_POWER_POLL_TIMEOUT_SECONDS = 300.0
DEFAULT_TEAM_MEMORY_CONTEXT_TIMEOUT_SECONDS = 3.0
DEFAULT_TEAM_MEMORY_READ_TIMEOUT_SECONDS = 10.0
#: Longest a process without the app waits to upload the findings it saved.
DEFAULT_FINDINGS_UPLOAD_TIMEOUT_SECONDS = 15.0
DEFAULT_TEAM_MEMORY_CONTEXT_MAX_BYTES = 24_000
#: Most bytes of one server's notes (own, or one sharer's copy) in an AI request.
DEFAULT_NOTES_CONTEXT_MAX_BYTES = 4_000


def _usable_seconds(value: Any, default: float) -> float:
    """*value* as seconds when it is a finite, non-negative number, else *default*."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    return float(value) if math.isfinite(value) and value >= 0 else default


def mutation_confirm_ttl_seconds() -> float:
    """Seconds allowed for a newly issued local mutation confirmation."""
    default = DEFAULT_MUTATION_CONFIRM_TTL_SECONDS
    try:
        configured = float(os.environ.get("SERVONAUT_MUTATION_CONFIRM_TTL_SECONDS", default))
    except ValueError:
        return default
    return _usable_seconds(configured, default) or default

# User-editable prompt for the optional client-side enhancement path.
DEFAULT_MEMORY_AI_ENHANCEMENT_PROMPT = (
    "Improve the supplied deterministic server-memory summary as concise, "
    "operator-friendly Markdown. Preserve every uncertainty, stale-data marker, "
    "and safety warning. Do not invent facts, request tools, or propose commands "
    "that are not supported by the supplied summary."
)


def _answer_text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def _answer_port(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 65535 else 0


@dataclass
class TeamServerAnswer:
    """The user's answer to "is this team's shared server the same server?".

    Asked when a team's server is treated as one of the user's own only
    because both use the same private address or local name (these repeat
    across networks). Saved per own server and per team server, together with
    what identified the team's server when it was answered: a team that later
    shares another server at that address is asked again.

    An answer saved without the identity of the team's server
    (``shared_instance_id`` empty) matches nothing and counts as unanswered:
    asking again is the safe side.

    Attributes:
        server_id: The id of the user's own server.
        team_slug: The team the answer is about.
        same_server: ``True`` when it is the same server (the notice goes
            away); ``False`` when it is a different one (the team's memory
            is no longer shown or sent for this server).
        team_id: The team's id when the team list gave one (a slug can pass
            to another team); ``""`` otherwise.
        shared_instance_id: The server id the team recorded for its server.
        shared_host: The host the team's server was shared with.
        shared_port: The port the team's server was shared with.
    """

    server_id: str = ""
    team_slug: str = ""
    same_server: bool = True
    team_id: str = ""
    shared_instance_id: str = ""
    shared_host: str = ""
    shared_port: int = 0

    @property
    def key(self) -> Tuple[str, str, str]:
        """What a new answer replaces: own server, team and team server."""
        return (self.server_id, self.team_slug, self.shared_instance_id)


@dataclass
class MemoryConfig:
    """Configuration for the server memory subsystem.

    Controls which modules are active, TTL overrides, redaction, and
    per-server opt-outs.

    JSON shape example (inside ``~/.servonaut/config.json``)::

        {
          "memory": {
            "enabled": true,
            "default_ttl_overrides": {
              "services": 1800
            },
            "snapshot_stale_seconds": 604800,
            "first_connect_reprompt_seconds": 1209600,
            "disabled_modules": ["containers"],
            "redaction_enabled": true,
            "per_server_overrides": {
              "i-critical-prod": { "memory_disabled": true }
            },
            "auto_scan_enabled": false,
            "auto_scan_interval_seconds": 86400,
            "auto_scan_stale_only": true
          }
        }

    Attributes:
        enabled: Master switch — when ``False`` no probes run and no
            memory is read or written.
        default_ttl_overrides: Per-module TTL overrides in seconds.
            Keys are module names (e.g. ``"services"``); values are seconds.
            Overrides the module's built-in default TTL.
        disabled_modules: Module names that are globally disabled.
            Probers for these modules are skipped entirely.
        redaction_enabled: When ``True`` raw probe output is passed through
            the redaction layer before being written to disk.
        per_server_overrides: Per-instance override dict.
            Each key is an instance ID; the value is a dict that may include:
            ``memory_disabled`` (bool) to opt a single server out of probing.
        snapshot_stale_seconds: Server-level staleness threshold in seconds.
            The fleet/instances "Stale" badge flips once the whole snapshot
            (newest probe) is older than this. Independent of per-module TTLs.
        first_connect_reprompt_seconds: Age in seconds beyond which a server
            that already has memory is re-prompted by the first-connect
            "Build memory" banner. Servers with no memory are always prompted.
        auto_scan_enabled: When ``True`` the background fleet auto-scan loop
            runs on startup (after ``_init_services``) and re-scans on every
            ``auto_scan_interval_seconds`` tick.  Requires ``enabled=True``.
        auto_scan_interval_seconds: Interval between background fleet scans in
            seconds.  Minimum enforced at runtime: 60 s.  Defaults to 24 h.
        auto_scan_stale_only: When ``True`` the auto-scan loop probes only
            instances whose memory is stale or missing, skipping fresh ones.
            Set to ``False`` to force a full fleet re-probe on every tick.
        vault_rate_limit_max_wait_seconds: How long a probe waits, once per
            server, for the Servonaut service's ``Retry-After`` after the
            service refused a vault key lookup. A longer ask (or a second
            refusal) fails the server as rate limited.
        vault_rate_limit_jitter_seconds: Random extra pause (up to this long)
            added to that wait so servers refused together do not all retry
            at the same moment.
        ssh_max_connections_per_bastion: Most SSH handshakes in progress at
            once through one bastion (``host`` and port), shared by every
            concurrent build. With connection sharing it gates opening each
            server's master; an open master no longer counts.
        ssh_max_connections_per_server: Most connections one server's build
            opens at once where connections cannot be shared (Windows).
        ssh_master_connect_timeout_seconds: Time a build's shared master
            connection may take to log in.
        ssh_control_persist_seconds: How long an idle master outlives its
            build when it could not be closed explicitly.
        ssh_close_timeout_seconds: Time ``ssh -O exit`` may take to end a
            build's shared connection; past it the connection ends by itself
            after ``ssh_control_persist_seconds`` of idleness.
        ssh_connect_retry_backoff_seconds: Pause before the one retry of a
            dropped connection; two failures before any answer make the
            server unreachable.
        team_memory_cache_seconds: How long the list of servers a team shares
            is reused before the Servonaut service is asked again. ``0`` asks
            every time.
        team_memory_context_timeout_seconds: The longest an AI request waits
            for the memory teammates share before it is sent without it.
        team_memory_read_timeout_seconds: The longest an explicit read (an MCP
            tool, ``memory show``) waits for the memory teammates share.
        findings_upload_timeout_seconds: The longest the standalone MCP server
            (and ``servonaut connect``) waits to upload a finding it just
            saved; what is not uploaded in time stays on this computer and is
            uploaded by a later run. ``0`` leaves every upload for later.
        team_memory_in_ai_context: Keeps memory teammates share out of the
            prompts Servonaut's own AI sends (chat, ``servonaut ai chat
            --instance``) and out of what its AI tool calls read. External MCP
            clients that ask for it explicitly still get it.
        team_memory_context_max_bytes: The most bytes of teammates' memory
            (modules and finding titles, all servers together) one AI request
            carries. A module that does not fit is left out, and when the
            request is too large teammates' memory is dropped before any of
            your own.
        notes_context_max_bytes: The most bytes of one server's notes that
            one AI request carries: your own notes, and each sharer's copy
            (which also counts against ``team_memory_context_max_bytes``).
            Longer notes are cut. Notes are given up late when a request is
            too large: after teammates' memory and every probed module.
        team_memory_future_skew_seconds: How far ahead of now a team's shared
            copy may claim to have been probed before the stamp is replaced by
            the current time (so it cannot outrank a newer local snapshot).
        ssh_control_socket_dir: Directory for each build's private socket
            folder. Empty means the system temp directory (``TMPDIR``) when a
            socket path fits there, else ``/tmp`` when that is usable; with
            neither, connections are not shared. A configured directory is
            used as is, and refused (no sharing) when it contains a space or
            ``%``, is missing, or is too long (Unix sockets hold about 100
            bytes).
        team_wrap_retry_seconds: Pause before the one retry of a team memory
            write (a catch-up post for team members, or one server of a bulk
            share) that the service refused as rate limited without saying
            how long to wait.
        team_wrap_max_wait_seconds: Longest pause honoured before that
            retry; a longer ask gives up: for a catch-up upload the next sync
            asks again, and a bulk share stops and sends no more servers.
        record_lock_timeout_seconds: How long a change to one server's notes
            or findings waits for another Servonaut process (the app, the
            CLI, an MCP server) that is writing the same record, before it
            fails as a failed write and the change is kept for a retry.
        record_lock_poll_seconds: How often that wait looks again.
        custody_check_interval_hours: Longest a device that unlocks Memory
            Sync from a local key file goes without asking the service where
            the key is kept (it may have moved to the vault). ``0`` asks on
            every start.
        vault_key_recheck_seconds: How long a headless process (MCP server,
            relay) waits before it looks for the key in the vault again after
            a failed attempt.
        keys_me_per_hour: How many key lookups (``GET /keys/me``) this client
            makes per hour; the service allows 20. Not a positive whole
            number falls back to the default.
    """

    enabled: bool = True
    default_ttl_overrides: Dict[str, int] = field(default_factory=dict)
    disabled_modules: List[str] = field(default_factory=list)
    redaction_enabled: bool = True
    per_server_overrides: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    snapshot_stale_seconds: int = DEFAULT_SNAPSHOT_STALE_SECONDS
    first_connect_reprompt_seconds: int = DEFAULT_FIRST_CONNECT_REPROMPT_SECONDS
    # Agent findings feature flags (Piece 2).
    # findings_sync_enabled gates ONLY the cloud push of agent findings;
    # local save / recall / injection never check it. Default True now that the
    # findings module is live in production — findings sync when Memory Sync is
    # configured, like probe modules and annotations. Set False to keep findings
    # local-only while still syncing other memory.
    findings_sync_enabled: bool = True
    # Client-side auto-inject confidence gate: findings with a confidence
    # score below this threshold are omitted from the injected context block.
    findings_confidence_threshold: float = 0.6
    # Maximum characters budgeted for the findings title index when building
    # a summary or injector context block.
    findings_index_char_cap: int = 1200
    # Lines of a server's notes the Memory screen shows before it says how
    # many more there are (the whole text opens with ``a``).
    notes_preview_lines: int = 12

    # ------------------------------------------------------------------
    # Auto-scan / auto-sync feature flags (ADDITIVE — no migration needed)
    # ------------------------------------------------------------------
    auto_scan_enabled: bool = False
    auto_scan_interval_seconds: int = DEFAULT_AUTO_SCAN_INTERVAL_SECONDS
    auto_scan_stale_only: bool = True

    # ------------------------------------------------------------------
    # Device passphrase remember flag (ADDITIVE — no migration needed)
    # ------------------------------------------------------------------
    # When True, the Memory Sync passphrase has been stored in the OS
    # keychain (via opt-in "Remember on this device" in the unlock modal).
    # Used by _reactivate_memory_sync to decide whether to attempt a
    # silent keychain-based bootstrap on startup.  The actual passphrase
    # is NEVER stored in this config file — only this boolean flag.
    sync_remember_device: bool = False
    # Set by "Disable sync" on the Memory Sync screen: no start-up, login,
    # vault-unlock or section-open unlock runs until the user enables it
    # again there. Without it a vault-held key would unlock again at once.
    sync_disabled: bool = False
    # Optional client-side AI enhancement. The exact provider is selected and
    # consented per request; this prompt is operator-configurable.
    ai_enhancement_prompt: str = DEFAULT_MEMORY_AI_ENHANCEMENT_PROMPT

    # Asynchronous hosted-summary retrieval tuning.
    ai_summary_poll_interval_seconds: float = DEFAULT_AI_SUMMARY_POLL_INTERVAL_SECONDS
    ai_summary_poll_timeout_seconds: float = DEFAULT_AI_SUMMARY_POLL_TIMEOUT_SECONDS

    # ISO-8601 UTC timestamp (e.g. ``"2026-07-25T12:00:00+00:00"``) after which
    # the remembered passphrase is considered expired.  Silent reactivation
    # refuses to use the keychain passphrase past this instant and the user is
    # asked to re-enter it the next time they open a memory section.  Empty
    # string means "no expiry recorded" (legacy / not remembered).  Refreshed
    # every time the passphrase is successfully (re-)stored.
    sync_remember_expires_at: str = ""

    # ------------------------------------------------------------------
    # Fleet-scan connection behaviour (ADDITIVE — no migration needed)
    # ------------------------------------------------------------------
    # Longest a probe waits for the Servonaut service's Retry-After after it
    # refused a vault lookup (once per server); a longer ask fails the server
    # at once as rate limited.
    vault_rate_limit_max_wait_seconds: float = 20.0
    vault_rate_limit_jitter_seconds: float = 2.0
    # Connections a fleet scan may open through one bastion (all builds share
    # the cap), and per server when connections cannot be shared (Windows).
    ssh_max_connections_per_bastion: int = 4
    ssh_max_connections_per_server: int = 4
    # A build shares one master connection per server (not on Windows): the
    # time its own handshake may take (the 5 s probe deadline is for commands)
    # and how long an idle master outlives its build if it is never closed.
    ssh_master_connect_timeout_seconds: float = 20.0
    ssh_control_persist_seconds: float = 30.0
    # Pause before the one retry of a connection that dropped before any
    # command of the build had answered.
    ssh_connect_retry_backoff_seconds: float = 1.0
    ssh_close_timeout_seconds: float = 5.0
    ssh_control_socket_dir: str = ""
    # How long a team's list of shared servers is reused (see above).
    team_memory_cache_seconds: float = 60.0
    team_memory_future_skew_seconds: float = 300.0
    team_memory_context_timeout_seconds: float = DEFAULT_TEAM_MEMORY_CONTEXT_TIMEOUT_SECONDS
    team_memory_read_timeout_seconds: float = DEFAULT_TEAM_MEMORY_READ_TIMEOUT_SECONDS
    findings_upload_timeout_seconds: float = DEFAULT_FINDINGS_UPLOAD_TIMEOUT_SECONDS
    team_memory_in_ai_context: bool = True
    team_memory_context_max_bytes: int = DEFAULT_TEAM_MEMORY_CONTEXT_MAX_BYTES
    notes_context_max_bytes: int = DEFAULT_NOTES_CONTEXT_MAX_BYTES

    # Rate-limited team memory writes: catch-up wraps after an upload and the
    # servers of a bulk share (see the docstring).
    team_wrap_retry_seconds: float = DEFAULT_TEAM_WRAP_RETRY_SECONDS
    team_wrap_max_wait_seconds: float = DEFAULT_TEAM_WRAP_MAX_WAIT_SECONDS

    # Wait for another process holding the same server's record (see above).
    record_lock_timeout_seconds: float = DEFAULT_RECORD_LOCK_TIMEOUT_SECONDS
    record_lock_poll_seconds: float = DEFAULT_RECORD_LOCK_POLL_SECONDS

    # Where the Memory Sync key is kept (see the docstring).
    custody_check_interval_hours: float = DEFAULT_CUSTODY_CHECK_INTERVAL_HOURS
    vault_key_recheck_seconds: float = DEFAULT_VAULT_KEY_RECHECK_SECONDS
    keys_me_per_hour: int = DEFAULT_KEYS_ME_PER_HOUR

    # Answers to "is this team's shared server the same server?" (see
    # ``TeamServerAnswer``). Only the app writes them; headless processes read.
    team_server_answers: List[TeamServerAnswer] = field(default_factory=list)

    def __post_init__(self) -> None:
        """Turn answers read from JSON into dataclasses; drop malformed entries."""
        answers: List[TeamServerAnswer] = []
        for entry in self.team_server_answers if isinstance(self.team_server_answers, list) else []:
            if isinstance(entry, TeamServerAnswer):
                answers.append(entry)
            elif isinstance(entry, dict):
                server_id, slug = entry.get("server_id"), entry.get("team_slug")
                same = entry.get("same_server")
                if (
                    isinstance(server_id, str) and server_id and isinstance(slug, str) and slug
                    and isinstance(same, bool)
                ):
                    answers.append(TeamServerAnswer(
                        server_id, slug, same,
                        team_id=_answer_text(entry.get("team_id")),
                        shared_instance_id=_answer_text(entry.get("shared_instance_id")),
                        shared_host=_answer_text(entry.get("shared_host")),
                        shared_port=_answer_port(entry.get("shared_port")),
                    ))
        self.team_server_answers = answers

    # ------------------------------------------------------------------
    # Same-server answers
    # ------------------------------------------------------------------

    def team_server_answer_list(self) -> List[TeamServerAnswer]:
        """A copy of the saved answers (the readers match them against each team server)."""
        return list(self.team_server_answers)

    def set_team_server_answer(self, answer: TeamServerAnswer) -> None:
        """Save *answer*, replacing an earlier one for the same servers."""
        self.clear_team_server_answer(answer)
        self.team_server_answers.append(answer)

    def clear_team_server_answer(self, answer: TeamServerAnswer) -> None:
        """Forget the answer for the same servers as *answer* (asked again if still matched)."""
        self.team_server_answers = [a for a in self.team_server_answers if a.key != answer.key]

    # ------------------------------------------------------------------
    # Helpers used by MemoryService / MemoryStore
    # ------------------------------------------------------------------

    def record_lock_wait(self) -> tuple[float, float]:
        """The validated ``(timeout, poll)`` seconds for the record lock.

        A value that is not a finite, non-negative number (a hand-edited
        config) falls back to its default; the poll is never zero.
        """
        timeout = _usable_seconds(
            self.record_lock_timeout_seconds, DEFAULT_RECORD_LOCK_TIMEOUT_SECONDS
        )
        poll = _usable_seconds(self.record_lock_poll_seconds, DEFAULT_RECORD_LOCK_POLL_SECONDS)
        return timeout, poll or DEFAULT_RECORD_LOCK_POLL_SECONDS

    def custody_check_interval_seconds(self) -> float:
        """The validated custody check interval in seconds.

        A value that is not a finite, non-negative number (a hand-edited
        config) falls back to the default.
        """
        hours = _usable_seconds(
            self.custody_check_interval_hours, DEFAULT_CUSTODY_CHECK_INTERVAL_HOURS
        )
        return hours * 3600.0

    def vault_key_recheck_wait(self) -> float:
        """The validated pause in seconds before a headless vault key retry."""
        return _usable_seconds(
            self.vault_key_recheck_seconds, DEFAULT_VAULT_KEY_RECHECK_SECONDS
        )

    def team_memory_context_wait(self) -> float:
        """The validated seconds an AI request waits for team-shared memory."""
        return _usable_seconds(
            self.team_memory_context_timeout_seconds,
            DEFAULT_TEAM_MEMORY_CONTEXT_TIMEOUT_SECONDS,
        )

    def team_memory_read_wait(self) -> float:
        """The validated seconds an explicit read waits for team-shared memory."""
        return _usable_seconds(
            self.team_memory_read_timeout_seconds,
            DEFAULT_TEAM_MEMORY_READ_TIMEOUT_SECONDS,
        )

    def findings_upload_wait(self) -> float:
        """The validated seconds a saved finding's upload is waited for."""
        return _usable_seconds(
            self.findings_upload_timeout_seconds,
            DEFAULT_FINDINGS_UPLOAD_TIMEOUT_SECONDS,
        )

    def team_memory_ai_context_enabled(self) -> bool:
        """Whether team-shared memory goes into AI context.

        Fails closed: only a real ``True`` (the default, also what an absent
        key gives) enables it, so a hand-edited ``"false"``, ``0`` or
        ``null`` keeps teammates' memory out of prompts.
        """
        return self.team_memory_in_ai_context is True

    def team_memory_context_budget(self) -> int:
        """The validated byte budget of teammates' memory in one AI request
        (a positive whole number, else the default)."""
        value = self.team_memory_context_max_bytes
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            return DEFAULT_TEAM_MEMORY_CONTEXT_MAX_BYTES
        return value

    def notes_context_budget(self) -> int:
        """The validated byte cap of one server's notes in one AI request
        (a positive whole number, else the default)."""
        value = self.notes_context_max_bytes
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            return DEFAULT_NOTES_CONTEXT_MAX_BYTES
        return value

    def keys_me_wait(self) -> int:
        """The validated key lookups per hour (a positive whole number)."""
        value = self.keys_me_per_hour
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            return DEFAULT_KEYS_ME_PER_HOUR
        return value

    def team_wrap_wait(self) -> tuple[float, float]:
        """The validated ``(retry, max_wait)`` seconds for a rate-limited team write.

        A value that is not a finite, non-negative number (a hand-edited
        config) falls back to its default.
        """
        return (
            _usable_seconds(self.team_wrap_retry_seconds, DEFAULT_TEAM_WRAP_RETRY_SECONDS),
            _usable_seconds(self.team_wrap_max_wait_seconds, DEFAULT_TEAM_WRAP_MAX_WAIT_SECONDS),
        )

    def is_module_enabled(self, instance_id: str, module: str) -> bool:
        """Return ``True`` if *module* should be probed for *instance_id*.

        A module is disabled if either:
        - it appears in ``disabled_modules``, or
        - the instance has ``"memory_disabled": true`` in
          ``per_server_overrides``.

        Args:
            instance_id: Instance identifier.
            module: Module name (e.g. ``"runtimes"``).
        """
        if module in self.disabled_modules:
            return False
        server_override = self.per_server_overrides.get(instance_id, {})
        if server_override.get("memory_disabled", False):
            return False
        return True

    def is_module_disabled_for(self, instance_id: str) -> bool:
        """Return ``True`` if the entire server is opted out of memory.

        Args:
            instance_id: Instance identifier.
        """
        server_override = self.per_server_overrides.get(instance_id, {})
        return bool(server_override.get("memory_disabled", False))

    def is_instance_disabled(self, instance_id: str, instance_name: str = "") -> bool:
        """Return ``True`` if *instance_id* or *instance_name* is opted out.

        This avoids ambiguity when an instance is registered by name in
        ``per_server_overrides`` but the caller only has the cloud ID, or
        vice-versa.  Both keys are checked; either match disables the instance.

        Args:
            instance_id: Unique cloud identifier (e.g. ``"i-abc123"``).
            instance_name: Human-readable name (e.g. ``"prod-web"``).  When
                empty the name check is skipped.
        """
        if self.is_module_disabled_for(instance_id):
            return True
        if instance_name and self.is_module_disabled_for(instance_name):
            return True
        return False


@dataclass
class SecretsConfig:
    """Effective secrets-management configuration for one team scope.

    This is the dataclass shape the CLI uses everywhere — both for the
    server-supplied team config (cached under
    :pyattr:`AuthToken.secrets_config`) and for the always-available
    LocalProvider fallback when no team config is in play.

    The server-side contract is:

    Wire format from ``GET /api/v1/teams/{id}/secrets-config``::

        {
          "provider": "bitwarden",
          "config":   { "project_id": "...", "token_env_var": "BWS_ACCESS_TOKEN" },
          "updated_at": "2026-05-16T16:00:00Z"
        }

    Notes on each field:

    - ``provider`` — short identifier matching the value
      :pyattr:`SecretProviderInterface.provider_name` returns. Today:
      ``"local"`` (always available) or ``"bitwarden"`` (Teams-only).
    - ``config`` — provider-specific blob. Schema varies per provider.
      Kept as ``Dict[str, Any]`` so we don't have to ship a CLI release
      every time we add a new key on the server side.
    - ``updated_at`` — server-side wall-clock of the last admin change,
      ISO-8601 string. Compared against the CLI's cache timestamp so
      we can surface "team config changed since last fetch" without
      polling the audit log.
    """

    provider: str = "local"
    config: Dict[str, Any] = field(default_factory=dict)
    updated_at: str = ""

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @classmethod
    def local_default(cls) -> "SecretsConfig":
        """Construct the always-available LocalProvider config.

        Used as the fallback when no team config is present (the
        endpoint returned 404) and at first-run before the entitlement
        cache has been hydrated. Equivalent to the on-disk shape an
        endpoint COULD return for a local-only team, but we don't
        round-trip through the network for it.
        """
        return cls(provider="local", config={}, updated_at="")

    @classmethod
    def from_wire(cls, payload: Dict[str, Any]) -> "SecretsConfig":
        """Parse the JSON response from ``/api/v1/teams/{slug}/secrets-config``.

        Defensive against unknown keys and shape drift — the contract
        is locked but the backend may grow new optional keys before
        the CLI ships a matching release. Unknown keys are ignored;
        missing keys fall back to the LocalProvider defaults.

        Provider allowlist: only ``"local"`` and ``"bitwarden"`` are
        accepted (the MVP-locked set in
        :data:`_KNOWN_SECRET_PROVIDERS`). Anything else coerces down
        to ``"local"`` with a WARNING — protects against a server
        sending a provider name the CLI doesn't know how to instantiate
        safely (or, in the worst case, a malicious string that downstream
        code would try to dispatch on).
        """
        raw_provider = str(payload.get("provider", "local")) or "local"
        if raw_provider in _KNOWN_SECRET_PROVIDERS:
            provider = raw_provider
        else:
            logger.warning(
                "SecretsConfig.from_wire: provider %r not in known set %s; "
                "coercing to 'local' for safety. Server may have rolled out "
                "a new provider before this CLI release supports it; check "
                "for a CLI update.",
                raw_provider, sorted(_KNOWN_SECRET_PROVIDERS),
            )
            provider = "local"
        raw_config = payload.get("config")
        config: Dict[str, Any] = (
            dict(raw_config) if isinstance(raw_config, dict) else {}
        )
        updated_at = str(payload.get("updated_at", "") or "")
        return cls(provider=provider, config=config, updated_at=updated_at)

    def to_wire(self) -> Dict[str, Any]:
        """Inverse of :meth:`from_wire` for tests / debug dumps.

        Production code rarely needs this — the CLI is a consumer, not
        an emitter, of the wire format — but the symmetry is useful
        for round-trip tests pinning the parse path.
        """
        return {
            "provider": self.provider,
            "config": dict(self.config),
            "updated_at": self.updated_at,
        }


@dataclass
class VaultConfig:
    """Local native-vault policy; server policy still controls access."""

    strict_verification: bool = False
    auto_grant: bool = True
    allow_file_key_store: bool = False
    agent_key_ttl_seconds: int = 3600
    poll_after_seconds: int = 300
    approval_poll_initial_seconds: float = 2.0
    approval_poll_max_seconds: float = 10.0
    request_timeout_seconds: float = 30.0
    # How long one read of an own server's vault key binding is reused; 0 reads every time.
    binding_read_cache_seconds: float = 60.0
    # The pause after the service refuses a binding read (429 without a Retry-After, or 401).
    binding_read_backoff_seconds: float = 60.0
    # How often the Vault screen looks for an opened identity-confirmation link.
    identity_confirmation_check_seconds: float = 30.0
    # How long a question about handed-over entries waits for the names of vaults and members.
    name_lookup_seconds: float = 5.0

    def __post_init__(self) -> None:
        for name in ("strict_verification", "auto_grant", "allow_file_key_store"):
            if type(getattr(self, name)) is not bool:
                raise ValueError(f"vault.{name} must be a boolean")
        for name in ("agent_key_ttl_seconds", "poll_after_seconds"):
            value = getattr(self, name)
            if type(value) is not int or value <= 0:
                raise ValueError(f"vault.{name} must be a positive integer")
        for name in (
            "approval_poll_initial_seconds", "approval_poll_max_seconds",
            "request_timeout_seconds", "binding_read_backoff_seconds",
            "identity_confirmation_check_seconds", "name_lookup_seconds",
        ):
            value = getattr(self, name)
            if type(value) not in (int, float) or not 0 < value < float("inf"):
                raise ValueError(f"vault.{name} must be a positive finite number")
        value = self.binding_read_cache_seconds
        if type(value) not in (int, float) or not 0 <= value < float("inf"):
            raise ValueError("vault.binding_read_cache_seconds must be a finite number of 0 or more")
        if self.approval_poll_initial_seconds > self.approval_poll_max_seconds:
            raise ValueError("vault approval polling maximum is below its initial delay")


def _text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def _mapping(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _texts(value: Any) -> Dict[str, str]:
    return {key: item for key, item in _mapping(value).items() if isinstance(item, str)}


def _entries(value: Any, cls: type) -> list:
    return [item for item in value if isinstance(item, cls)] if isinstance(value, list) else []


def _leaf_texts(value: Any) -> Iterator[str]:
    """Every text in *value*, however deeply a list or table holds it."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, (dict, list)):
        for item in value.values() if isinstance(value, dict) else value:
            yield from _leaf_texts(item)


def _resolved(value: str) -> str:
    """*value* as the connector gets it: a ``$VAR`` or ``file:`` reference is read."""
    try:
        return resolve_secret(value, warn_unreadable=False)
    except (ValueError, RuntimeError):  # a binary file, an unknown ``~user``
        return ""


@dataclass
class ConnectorAccount:
    """One account of a connector, with what its manifest's settings ask for.

    Attributes:
        uid: Set once when the account is saved; names its private folder.
        label: Unique across every provider.
        settings: Values of ``text``, ``url``, ``choice``, ``list`` and ``bool``
            settings, by key.
        secrets: Values of ``secret`` settings: the secret, ``$ENV_VAR`` or
            ``file:/path``.
        paths: Values of ``file`` settings.
        allow_proxy_password: Whether a proxy address that holds a user name
            or password may be passed to this account's connector.

    Which settings are secret is the manifest's word, not this file's, so the
    ``repr`` shows no value at all.
    """

    uid: str = ""
    label: str = ""
    settings: Dict[str, Any] = field(default_factory=dict)
    secrets: Dict[str, str] = field(default_factory=dict)
    paths: Dict[str, str] = field(default_factory=dict)
    allow_proxy_password: bool = False

    def __post_init__(self) -> None:
        self.uid = _text(self.uid)
        self.label = _text(self.label)
        self.settings = _mapping(self.settings)
        self.secrets = _texts(self.secrets)
        self.paths = _texts(self.paths)
        self.allow_proxy_password = self.allow_proxy_password is True

    def __repr__(self) -> str:
        return (
            f"ConnectorAccount(uid={self.uid!r}, label={self.label!r}, "
            f"settings={sorted(self.settings)}, secrets={sorted(self.secrets)}, "
            f"paths={sorted(self.paths)}, "
            f"allow_proxy_password={self.allow_proxy_password!r})"
        )

    def secret_values(self, secret_keys: Optional[Collection[str]]) -> Tuple[str, ...]:
        """The values to remove from anything that is shown or logged.

        Args:
            secret_keys: The settings the manifest marks as secret; None when
                the manifest can't be read, and every value counts as secret.
        """
        if secret_keys is None:
            held: list = [self.settings, self.secrets, self.paths]
        else:
            held = [self.secrets, [self.settings.get(key) for key in secret_keys]]
        found = (_resolved(value) for value in _leaf_texts(held))
        return tuple(dict.fromkeys(value for value in found if value))


@dataclass
class ConnectorProviderConfig:
    """The accounts of one connector family."""

    family: str = ""
    enabled: bool = True
    accounts: List[ConnectorAccount] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.family = _text(self.family)
        # A switch that is not true or false counts as off.
        self.enabled = self.enabled is True
        self.accounts = _entries(self.accounts, ConnectorAccount)


@dataclass
class HiddenCustomServer:
    """A server added by hand that a connector lists too, and is not shown."""

    name: str = ""
    family: str = ""
    server_id: str = ""

    def __post_init__(self) -> None:
        self.name = _text(self.name)
        self.family = _text(self.family)
        self.server_id = _text(self.server_id)


@dataclass
class ConnectorsConfig:
    """Connectors: their accounts and the limits they run under.

    The limits are read through ``servonaut.connectors.limits.limits_from``,
    which replaces an unusable number and keeps each within its bounds. The
    whole section stays on this computer and is never synced.
    """

    enabled: bool = True  # off: installed connectors are ignored
    providers: List[ConnectorProviderConfig] = field(default_factory=list)
    hidden_custom_servers: List[HiddenCustomServer] = field(default_factory=list)
    dismissed_matches: List[str] = field(default_factory=list)
    pass_proxy_settings: bool = True

    start_timeout_seconds: float = 20.0
    call_timeout_seconds: float = 20.0
    listing_timeout_seconds: float = 60.0
    power_timeout_seconds: float = 30.0
    tool_call_timeout_seconds: float = 60.0
    test_timeout_seconds: float = 30.0
    write_timeout_seconds: float = 5.0
    idle_stop_seconds: float = 300.0
    stop_grace_seconds: float = 2.0
    quit_grace_seconds: float = 0.5
    kill_grace_seconds: float = 2.0
    exit_drain_seconds: float = 0.5
    shutdown_timeout_seconds: float = 5.0
    restart_limit: int = 3
    restart_window_seconds: float = 300.0
    restart_backoff_seconds: float = 2.0
    restart_backoff_max_seconds: float = 60.0
    restart_suspend_seconds: float = 600.0
    max_running_processes: int = 8
    max_concurrent_calls: int = 4
    slow_start_warning_seconds: float = 5.0
    max_message_bytes: int = 8_388_608
    max_junk_lines: int = 50
    max_unsolicited_messages_per_minute: int = 600
    stderr_keep_bytes: int = 65_536
    max_stderr_bytes_per_minute: int = 4_194_304
    stderr_tail_lines: int = 20
    stderr_line_max_chars: int = 400
    max_page_servers: int = 500
    max_listing_pages: int = 100
    max_listing_servers: int = 20_000
    max_listing_bytes: int = 33_554_432
    max_listing_problems: int = 50
    max_cursor_chars: int = 1024
    max_retry_after_seconds: int = 3600
    max_tools: int = 64
    tool_arguments_max_bytes: int = 65_536
    tool_output_max_chars: int = 20_000
    tool_info_max_chars: int = 8000
    max_open_tool_confirmations: int = 16
    setting_value_max_chars: int = 2048
    setting_list_max_items: int = 64

    # The marketplace and installing from it.
    market_enabled: bool = True  # off: nothing is fetched or installed
    market_refresh_seconds: int = 21_600
    market_retry_seconds: int = 900  # after a failed refresh
    market_fetch_timeout_seconds: float = 30.0
    market_fetch_deadline_seconds: float = 120.0
    package_download_seconds: float = 600.0
    tool_download_seconds: float = 900.0
    package_index_url: str = "https://pypi.org/simple"
    install_min_free_bytes: int = 524_288_000
    install_command_seconds: float = 1800.0
    install_stall_seconds: float = 300.0
    install_total_seconds: float = 3600.0
    wheel_max_files: int = 5000
    wheel_max_unpacked_bytes: int = 67_108_864
    lock_max_pins: int = 500
    tool_max_archive_bytes: int = 67_108_864
    tool_max_binary_bytes: int = 134_217_728

    def __post_init__(self) -> None:
        self.enabled = self.enabled is True
        self.market_enabled = self.market_enabled is True
        self.pass_proxy_settings = self.pass_proxy_settings is True
        # A family written twice is one family with all those accounts.
        by_family: Dict[str, ConnectorProviderConfig] = {}
        for provider in _entries(self.providers, ConnectorProviderConfig):
            first = by_family.setdefault(provider.family, provider)
            if first is not provider:
                first.accounts = [*first.accounts, *provider.accounts]
        self.providers = list(by_family.values())
        self.hidden_custom_servers = _entries(self.hidden_custom_servers, HiddenCustomServer)
        self.dismissed_matches = _entries(self.dismissed_matches, str)


@dataclass
class AppConfig:
    """Main application configuration.

    Attributes:
        version: Config schema version (current: 3)
        default_key: Default SSH key path for all instances
        instance_keys: Instance-specific SSH key mappings {instance_id: key_path}
        default_username: Default SSH username (default: ec2-user)
        cache_ttl_seconds: Instance cache TTL in seconds (default: 300)
        account_retry_seconds: With several accounts of a provider, how long
            an account that failed to answer a server lookup is left alone
            before it is asked again (default: 30)
        account_check_timeout_seconds: How long a CLI server lookup waits,
            in all, for the accounts it lists because they were never listed
            on this machine; each of their API requests gets as long. An
            account not listed in time is noted and left alone for its cache
            TTL; 0 lists none of them (default: 10)
        default_scan_paths: Default paths to scan on all instances
        scan_rules: List of conditional scan rules
        connection_profiles: List of SSH connection profiles
        connection_rules: List of rules for applying profiles
        custom_servers: List of non-AWS custom servers
        terminal_emulator: Terminal emulator preference (default: auto)
        keyword_store_path: Path to keyword store file
        theme: Colour theme name, any registered Textual theme (default:
            servonaut). Legacy ``dark``/``light`` read as the Servonaut pair.
        language: Language of the interactive interface, read once at start-up
            (default: en). ``SERVONAUT_LANGUAGE`` overrides it.
        files_sort: The order of each Files pane, by side (``local`` and
            ``remote``), as "<column> <direction>" such as "modified
            descending". A missing or unreadable entry means Name ascending.
        console_colours: Show the colours a server sends in Console output.
            Off draws every line plain.
        repair_stale_install_paths: On launch, repoint coding-agent MCP
            entries and the terminal shortcut that still name a removed
            Servonaut install at the running one, and in the macOS desktop
            app link ~/.local/bin/servonaut to it when nothing is there
            (default: True)
    """
    version: int = CONFIG_VERSION
    default_key: str = ""
    instance_keys: Dict[str, str] = field(default_factory=dict)
    default_username: str = "ec2-user"
    cache_ttl_seconds: int = 3600
    account_retry_seconds: int = 30
    account_check_timeout_seconds: int = 10
    # Batch sharing honours Retry-After only within this wait budget. Set
    # retries to zero to leave throttled shares for the next manual attempt.
    team_share_rate_limit_wait_seconds: float = 30.0
    team_share_rate_limit_retries: int = 1
    team_share_rate_limit_default_wait_seconds: float = 5.0
    batch_failure_detail_limit: int = 3
    default_scan_paths: List[str] = field(default_factory=lambda: ["~/"])
    scan_rules: List[ScanRule] = field(default_factory=list)
    connection_profiles: List[ConnectionProfile] = field(default_factory=list)
    connection_rules: List[ConnectionRule] = field(default_factory=list)
    custom_servers: List[CustomServer] = field(default_factory=list)
    terminal_emulator: str = "auto"
    keyword_store_path: str = "~/.servonaut/keywords.json"
    command_history_path: str = "~/.servonaut/command_history.json"
    max_command_history: int = 50
    theme: str = "servonaut"
    language: str = "en"
    # Local-only UI preference, written once when the Files screen closes.
    # Additive: an absent key reads as {} (Name ascending), so no migration.
    files_sort: Dict[str, str] = field(default_factory=dict)
    log_viewer_default_paths: List[str] = field(default_factory=lambda: [
        "/var/log/syslog",
        "/var/log/auth.log",
        "/var/log/messages",
        "/var/log/nginx/access.log",
        "/var/log/nginx/error.log",
        "/var/log/apache2/access.log",
        "/var/log/apache2/error.log",
        "/var/log/mysql/error.log",
        "/var/log/postgresql/postgresql-main.log",
    ])
    log_viewer_custom_paths: Dict[str, List[str]] = field(default_factory=dict)
    # Per-instance extra root paths for the DB-credential scan {instance_id:
    # [roots]}. Empty → the scanner's built-in default roots. Lets operators
    # point the scan at app installs outside the standard web roots (or beyond
    # the default depth) — e.g. a second/third app under a custom directory.
    db_scan_roots: Dict[str, List[str]] = field(default_factory=dict)
    log_viewer_scan_directories: List[str] = field(default_factory=lambda: ["/var/log"])
    log_viewer_scan_max_depth: int = 2
    log_viewer_max_lines: int = 10000
    log_viewer_tail_lines: int = 100
    console_colours: bool = True
    cloudtrail_default_region: str = ""
    cloudtrail_max_events: int = 500
    cloudtrail_default_lookback_hours: int = 24
    cloudtrail_default_lookback_minutes: int = 0
    cloudwatch_default_region: str = ""
    cloudwatch_max_events: int = 500
    cloudwatch_log_group_prefix: str = ""
    abuseipdb_api_key: str = ""
    ip_ban_configs: List[IPBanConfig] = field(default_factory=list)
    ip_ban_audit_path: str = "~/.servonaut/ip_ban_audit.json"
    db_profiles: List[DBProfile] = field(default_factory=list)
    ai_provider: AIProviderConfig = field(default_factory=AIProviderConfig)
    ai_chunk_size: int = 100000
    ai_system_prompt: str = (
        "You are a server log analyst. Analyze the following log output and provide: "
        "1) A summary of what's happening, 2) Any errors or warnings found, "
        "3) Potential issues or security concerns, 4) Recommended actions."
    )
    mcp: MCPConfig = field(default_factory=MCPConfig)
    relay: RelayConfig = field(default_factory=RelayConfig)
    ovh: OVHConfig = field(default_factory=OVHConfig)
    hetzner: HetznerConfig = field(default_factory=HetznerConfig)
    hetzner_robot: HetznerRobotConfig = field(default_factory=HetznerRobotConfig)
    aws: AWSConfig = field(default_factory=AWSConfig)
    gcp: GCPConfig = field(default_factory=GCPConfig)
    azure: AzureConfig = field(default_factory=AzureConfig)
    chat_history_path: str = "~/.servonaut/chats"
    chat_max_history_messages: int = 20
    chat_system_prompt: str = ""
    chat_max_tool_iterations: int = 10
    # Hosted Servonaut AI only: max agentic tool rounds per chat turn,
    # sent as ``max_tool_rounds`` on the chat request and clamped
    # server-side. None = use the server's default. Local/user-keyed
    # providers use ``chat_max_tool_iterations`` above instead.
    chat_max_tool_rounds: Optional[int] = None
    chat_tool_guard_level: str = "standard"  # readonly, standard, dangerous
    # Own-key chat: the highest tool tier that runs without asking
    # (readonly asks for everything that changes state; standard runs
    # state-changing tools unasked but still wants the typed RUN for a
    # dangerous one; dangerous runs everything the guard level allows).
    # Never widens chat_tool_guard_level. Invalid values mean "readonly".
    chat_tool_auto_approve: str = "readonly"
    # When True (default), tool-result rows are persisted in the local
    # chat session so they re-appear when the session is reloaded — useful
    # for debugging "what did the model see?". Toggle off if the noise
    # outweighs the value; transient render still happens during the
    # current turn either way.
    chat_keep_tool_results: bool = True
    # Controls whether every chat turn pre-flights a curated <CONTEXT>
    # block of local server memory and sends it to the AI provider so
    # the model can answer "what's running on srv-X?" from cache
    # instead of rediscovering via tool calls.  Two related fields:
    #
    #   chat_inject_server_memory_decision — tri-state.
    #     "unset"   : user hasn't been asked yet → first chat with an
    #                 in-scope instance pushes the consent modal and
    #                 NO memory is injected on that turn.
    #     "allowed" : explicit user opt-in (modal accepted OR Settings
    #                 toggle flipped on).
    #     "denied"  : explicit user opt-out (modal declined OR Settings
    #                 toggle flipped off).
    #
    #   chat_inject_server_memory — legacy bool kept for back-compat
    #     with already-saved configs and the existing Settings switch.
    #     Source of truth is `_decision`; the bool mirrors it
    #     ("allowed" => True, anything else => False) when saving.
    #
    # Defaults are both safe: a fresh install or upgrade lands at
    # decision="unset" + bool=False, so memory never leaves the box
    # until the user actually says yes.
    chat_inject_server_memory: bool = False
    chat_inject_server_memory_decision: str = "unset"
    # Which wording of the memory consent holds where the current one is not
    # accepted (see services/memory/memory_consent.py). Below 2: the earlier
    # wording (probed facts and findings only), which the user accepted;
    # 2: none (the user never accepted the earlier one, or replaced it).
    chat_inject_server_memory_version: int = 0
    # Where the current wording was accepted for: "servonaut" (Servonaut AI),
    # an own provider by name ("openai", ...), or "*" (every destination,
    # accepted in Settings). A chat sent elsewhere asks once first.
    chat_inject_server_memory_destinations: List[str] = field(default_factory=list)
    # Destinations the user was asked about and declined (not asked again).
    chat_inject_server_memory_declined_destinations: List[str] = field(default_factory=list)
    sync_encryption_enabled: bool = True
    # Switching install method (pipx <-> desktop package) removes the old
    # executable that agent MCP configs and the terminal shortcut still name.
    # The launch-time repair only rewrites entries whose command is gone.
    repair_stale_install_paths: bool = True
    memory: MemoryConfig = field(default_factory=MemoryConfig)
    vault: VaultConfig = field(default_factory=VaultConfig)
    # SSH keepalive and timeout settings applied to every SSH/SCP command.
    # Additive default — old configs without this key load cleanly (uses
    # SSHConfig() defaults) and no config migration is required.
    ssh: SSHConfig = field(default_factory=SSHConfig)
    # T11: first-connect memory-build prompt gating.
    # Counts how many times the user has dismissed the post-connect banner
    # asking "Build memory for <server>? [y]".  After three dismissals the
    # banner is suppressed globally; the ``servonaut memory reset-prompts``
    # command resets it back to 0 so users can re-enable the nudge later.
    memory_first_connect_dismissed_count: int = 0
    # Bitwarden SSH vault picker: the local vault folder the item picker scopes
    # its listing to (auto-created on first use). Local-only preference — the
    # server-side ``/api/v1/me/ssh-config`` contract is unchanged; this drives
    # only the client-side discovery UX. Additive default, no migration needed.
    bw_vault_folder: str = "Servonaut"
    # Local speech-to-text settings for the chat panel's microphone control.
    # Additive default — old configs without this key load cleanly (uses
    # VoiceConfig() defaults) and no config migration is required.
    voice: VoiceConfig = field(default_factory=VoiceConfig)
    # Provider power action verification polling interval & timeout (seconds).
    power_poll_interval_seconds: float = DEFAULT_POWER_POLL_INTERVAL_SECONDS
    power_poll_timeout_seconds: float = DEFAULT_POWER_POLL_TIMEOUT_SECONDS
    # Local to this computer; an absent section reads as no connectors.
    connectors: ConnectorsConfig = field(default_factory=ConnectorsConfig)

    def db_profile_for(
        self, instance_id: str, instance_name: str = "",
    ) -> Optional["DBProfile"]:
        """Return the :class:`DBProfile` matching an instance, or ``None``.

        Matches ``profile.instance`` case-insensitively against either the
        instance id or its name — same dual-key matching the rest of the
        tool surface uses so a profile keyed by name still resolves when the
        caller passes an id (and vice versa).
        """
        targets = {
            (instance_id or "").strip().lower(),
            (instance_name or "").strip().lower(),
        }
        targets.discard("")
        for profile in self.db_profiles:
            if (profile.instance or "").strip().lower() in targets:
                return profile
        return None

    def db_profiles_for(
        self, instance_id: str, instance_name: str = "",
    ) -> List["DBProfile"]:
        """Return ALL :class:`DBProfile` s for an instance (multi-DB support).

        One instance can host several DBs (e.g. multiple websites), each stored
        under its own ``label``. Order is preserved. Empty list when none.
        """
        targets = {
            (instance_id or "").strip().lower(),
            (instance_name or "").strip().lower(),
        }
        targets.discard("")
        return [
            p for p in self.db_profiles
            if (p.instance or "").strip().lower() in targets
        ]

    def db_profile_by_label(
        self, instance_id: str, label: str, instance_name: str = "",
    ) -> Optional["DBProfile"]:
        """Resolve one instance's DB profile by an app/site label.

        Matching is forgiving so a user can name the website loosely:
        exact (case-insensitive) first, then a unique prefix, then a unique
        substring. Returns ``None`` when there is no match or the loose match
        is ambiguous (>1 profile) — callers should list the options.
        """
        needle = (label or "").strip().lower()
        candidates = self.db_profiles_for(instance_id, instance_name)
        if not needle:
            return candidates[0] if len(candidates) == 1 else None
        exact = [p for p in candidates if (p.label or "").strip().lower() == needle]
        if len(exact) == 1:
            return exact[0]
        if exact:
            return None  # duplicate exact labels — ambiguous
        prefix = [p for p in candidates if (p.label or "").strip().lower().startswith(needle)]
        if len(prefix) == 1:
            return prefix[0]
        substr = [p for p in candidates if needle in (p.label or "").strip().lower()]
        if len(substr) == 1:
            return substr[0]
        return None
