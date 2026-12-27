"""Configuration manager for loading, saving, and validating app configuration."""

from __future__ import annotations

import copy
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass, field, fields, replace
from datetime import datetime
from pathlib import Path
from typing import Dict, Any, List, Optional, Tuple
import glob
import io
import json
import logging
import math
import os
import re
import stat
from uuid import uuid4

from .schema import (
    AIProviderConfig,
    AppConfig,
    AWSAccount,
    AWSConfig,
    AzureConfig,
    ConnectorAccount,
    ConnectorProviderConfig,
    ConnectorsConfig,
    CustomServer,
    DBProfile,
    GCPAccount,
    GCPConfig,
    HetznerAccount,
    HetznerConfig,
    HetznerRobotAccount,
    HetznerRobotConfig,
    HiddenCustomServer,
    IPBanConfig,
    MCPConfig,
    MemoryConfig,
    ObjectStorageConfig,
    OVHAccount,
    OVHConfig,
    RelayConfig,
    ScanRule,
    ConnectionProfile,
    ConnectionRule,
    SSHConfig,
    VoiceConfig,
    VaultConfig,
    CONFIG_VERSION,
    MIN_POWER_POLL_INTERVAL_SECONDS,
    MAX_POWER_POLL_INTERVAL_SECONDS,
    MIN_POWER_POLL_TIMEOUT_SECONDS,
    MAX_POWER_POLL_TIMEOUT_SECONDS,
)
from .migration import migrate_to_latest
from .hetzner_identity import (
    HCLOUD_DEFAULT_TOKEN_PATH,
    PROJECT_ID_FIELD,
    RETIRED_PROJECTS_FIELD,
    ensure_project_ids,
    hetzner_block,
    preserve_project_fields,
    project_identity_history,
    project_scope_settings,
    valid_project_id,
    verify_project_ids,
)
from .paths import normalize_config_paths
from .secrets import is_secret_ref, load_secrets_env
from servonaut.utils.file_lock import FileLock

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class SavedRobotAccess:
    """Robot settings and guard read directly from one saved config revision."""

    settings: HetznerRobotConfig = field(repr=False)
    guard_level: str
    revision: tuple[int, int, int]


def _coerce(cls: type, data: Any, label: str) -> Any:
    """Build a config dataclass from a dict, dropping keys not in the schema.

    A field removed from the schema in a newer release would otherwise crash
    ``cls(**data)`` when reading an older on-disk config. That crash makes the
    whole load fall back to defaults, and the next save overwrites the user's
    real config — silent data loss. Unknown keys are logged and dropped so the
    rest of the config still loads.

    Args:
        cls: The config dataclass to construct.
        data: Raw dict from the on-disk config (may be empty or None).
        label: Human-readable section name, used only for the warning log.

    Returns:
        An instance of ``cls`` — defaults when ``data`` is empty.
    """
    if not data:
        return cls()
    valid = {f.name for f in fields(cls)}
    unknown = set(data) - valid
    if unknown:
        logger.warning("Ignoring unknown %s config keys: %s", label, sorted(unknown))
        data = {k: v for k, v in data.items() if k in valid}
    return cls(**data)


def _coerce_provider(cls: type, data: Any, label: str, account_cls: type) -> Any:
    """Build a provider config block whose ``accounts`` list holds dataclasses.

    The block and each extra account may carry an ``object_storage`` dict;
    both are converted before the dataclass is built. A malformed account
    entry (not a dict) is dropped with a warning rather than failing the
    whole load, for the same reason ``_coerce`` drops unknown keys.
    """
    raw = dict(data or {})
    if 'object_storage' in raw:
        raw['object_storage'] = _coerce(
            ObjectStorageConfig, raw['object_storage'], f'{label}.object_storage'
        )
    accounts = []
    entries = raw.get('accounts')
    # A hand-edited value that is not a list reads as no extra accounts.
    for index, entry in enumerate(entries if isinstance(entries, list) else []):
        if not isinstance(entry, dict):
            logger.warning("Ignoring malformed %s.accounts[%d] entry", label, index)
            continue
        entry = dict(entry)
        if 'object_storage' in entry:
            entry['object_storage'] = _coerce(
                ObjectStorageConfig, entry['object_storage'],
                f'{label}.accounts[{index}].object_storage',
            )
        accounts.append(_coerce(account_cls, entry, f'{label}.accounts[{index}]'))
    if 'accounts' in raw:
        raw['accounts'] = accounts
    return _coerce(cls, raw, label)


def _coerce_entries(cls: type, data: Any, label: str) -> list:
    """The dicts of *data* as *cls*; anything else in it is left out."""
    entries = data if isinstance(data, list) else []
    kept = [
        _coerce(cls, entry, f'{label}[{index}]')
        for index, entry in enumerate(entries) if isinstance(entry, dict)
    ]
    if len(kept) != len(entries):
        # Never the values: they may be credentials.
        logger.warning("Ignoring malformed %s entries", label)
    return kept


def _with_connector_accounts(entry: Any) -> Any:
    if not isinstance(entry, dict):
        return entry
    accounts = _coerce_entries(
        ConnectorAccount, entry.get('accounts'), 'connectors.providers.accounts',
    )
    return {**entry, 'accounts': accounts}


# What the file held when a ``connectors`` section was read or written, kept on
# the section itself so that it follows a config that is replaced or reloaded.
_ON_DISK = "_on_disk"


def _remember_connectors(section: ConnectorsConfig) -> None:
    setattr(section, _ON_DISK, asdict(section))


def _coerce_connectors(data: Any) -> ConnectorsConfig:
    """The ``connectors`` section; a broken value never fails the load."""
    block = dict(data) if isinstance(data, dict) else {}
    providers = block.get('providers')
    block['providers'] = _coerce_entries(
        ConnectorProviderConfig,
        [_with_connector_accounts(e) for e in providers] if isinstance(providers, list) else [],
        'connectors.providers',
    )
    block['hidden_custom_servers'] = _coerce_entries(
        HiddenCustomServer, block.get('hidden_custom_servers'), 'connectors.hidden_custom_servers',
    )
    return _coerce(ConnectorsConfig, block, 'connectors')


CONFIG_DIR = Path.home() / '.servonaut'
CONFIG_PATH = CONFIG_DIR / 'config.json'
# Backups of the default config. A manager keeps backups beside its own file.
BACKUP_DIR = CONFIG_DIR / 'backups'
BACKUP_PREFIX = 'config-'
BACKUP_SUFFIX = '.json'
MAX_BACKUPS = 5
# The copy taken before a schema upgrade, named by the schema it came from
# (``pre-upgrade-v4-<stamp>.json``). The prefix keeps it out of the save
# rotation, so the saves that follow an upgrade never prune the only copy of
# the pre-upgrade config.
UPGRADE_BACKUP_PREFIX = 'pre-upgrade-'
MAX_UPGRADE_BACKUPS = 3
BACKUP_KIND_SAVE = 'save'
BACKUP_KIND_UPGRADE = 'pre-upgrade'
_BACKUP_STAMP_FORMAT = '%Y%m%dT%H%M%S'
_UPGRADE_BACKUP_VERSION_RE = re.compile(r'^pre-upgrade-v(\d+)-')
# Older releases wrote the pre-upgrade copy beside config.json, always named
# ``<config stem>.v1.bak.<stamp>`` whatever the schema was.
_LEGACY_UPGRADE_BACKUP_INFIX = '.v1.bak.'

# Legacy paths (pre-consolidation, v1)
_LEGACY_CONFIG = Path.home() / '.ec2_ssh_config.json'
_LEGACY_CACHE = Path.home() / '.ec2_ssh_cache.json'
_LEGACY_KEYWORDS = Path.home() / '.ec2_ssh_keywords.json'
_LEGACY_LOG_DIR = Path.home() / '.ec2_ssh_logs'

# Legacy paths (ec2-ssh era, v2.0–2.1)
_LEGACY_EC2SSH_DIR = Path.home() / '.ec2-ssh'
_DEFAULT_CONFIG_LOCK_WAIT_SECONDS = 1.0
_DEFAULT_CONFIG_LOCK_POLL_SECONDS = 0.05


def _config_lock_seconds() -> tuple[float, float]:
    def read(variable: str, default: float, minimum: float, maximum: float) -> float:
        value = os.environ.get(variable)
        if value is None:
            return default
        try:
            seconds = float(value)
        except ValueError:
            return default
        return seconds if minimum <= seconds <= maximum else default

    return (
        read('SERVONAUT_CONFIG_LOCK_WAIT_SECONDS', _DEFAULT_CONFIG_LOCK_WAIT_SECONDS, 0.0, 30.0),
        read('SERVONAUT_CONFIG_LOCK_POLL_SECONDS', _DEFAULT_CONFIG_LOCK_POLL_SECONDS, 0.01, 1.0),
    )


def _write_json_secure(target: Path, data: Any) -> None:
    """Write *data* as JSON to *target* atomically with mode ``0o600``.

    Args:
        target: Destination path.
        data: JSON-serialisable object.
    """
    _write_bytes_secure(target, json.dumps(data, indent=2).encode("utf-8"))


def _write_bytes_secure(
    target: Path, payload: bytes, *, before_replace: Callable[[], None] | None = None,
) -> None:
    """Write *payload* to *target* atomically with mode ``0o600``.

    Creates a sibling temp file, writes into it, fsyncs, then renames it
    over *target* so callers never see a partially-written file. The file
    is restricted to owner read/write (``0o600``) from the moment it is
    created.

    Args:
        target: Destination path.
        payload: Bytes to write.
        before_replace: Optional revision check after staging the new file.
    """
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target.parent / f".{target.name}.tmp_{os.getpid()}"
    # Unlink any pre-existing file at tmp_path first so O_EXCL (via
    # O_NOFOLLOW) cannot race with a pre-planted symlink left from a
    # previous crashed run.
    try:
        tmp_path.unlink(missing_ok=True)
    except OSError:
        pass
    # O_NOFOLLOW: refuse to open if tmp_path is a symlink — prevents a
    # pre-planted symlink from redirecting the write to an arbitrary file.
    # getattr fallback covers platforms that lack O_NOFOLLOW (Windows).
    _O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(
        str(tmp_path),
        os.O_WRONLY | os.O_CREAT | os.O_TRUNC | _O_NOFOLLOW,
        0o600,
    )
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        if before_replace is not None:
            before_replace()
        os.replace(str(tmp_path), str(target))
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    # Re-apply perms: pre-existing file preserves its old mode on some
    # platforms after an os.replace over it.
    os.chmod(str(target), 0o600)


def _sync_config_directory(path: Path) -> bool:
    """Commit the rename before using a newly allocated paid-operation identity."""
    if os.name == "nt":
        return True
    try:
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError as exc:
        logger.warning("Cannot confirm durable Hetzner recovery settings: %s", exc)
        return False
    return True


def _read_private_identity_file(path: Path, size: int = -1) -> str:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "r", encoding="ascii") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode):
            return ""
        if os.name != "nt" and (info.st_uid != os.geteuid() or info.st_mode & 0o077):
            return ""
        return handle.read(size)


def _version_from_backup_name(path: Path) -> Optional[int]:
    """Schema version encoded in a ``pre-upgrade-v<N>-…`` backup name."""
    match = _UPGRADE_BACKUP_VERSION_RE.match(path.name)
    return int(match.group(1)) if match else None


def _version_from_backup_content(path: Path) -> Optional[int]:
    """Schema version stored in a backup file (1 when it has no ``version`` key)."""
    try:
        data = json.loads(path.read_bytes())
    except (OSError, UnicodeDecodeError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    try:
        return int(data.get('version', 1))
    except (TypeError, ValueError):
        return None


def _is_regular_file(path: Path) -> bool:
    """True for a regular file; False for a symlink, directory or missing path."""
    try:
        return stat.S_ISREG(path.lstat().st_mode)
    except OSError:
        return False


def _restrict_to_owner(path: Path) -> None:
    """Best-effort ``chmod 0600`` for a regular file group or others can access.

    Symlinks are skipped, and the mode is changed through a descriptor
    opened with ``O_NOFOLLOW`` so a swapped-in link is never followed.
    """
    # Windows reports every file as 0o666 and has no owner-only mode bits.
    if os.name == "nt" or not _is_regular_file(path) or not hasattr(os, "fchmod"):
        return
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(path), flags)
        try:
            mode = os.fstat(fd).st_mode
            if stat.S_ISREG(mode) and mode & 0o077:
                os.fchmod(fd, 0o600)
                logger.info(
                    "Restricted %s to owner read/write (was %o)", path, stat.S_IMODE(mode)
                )
        finally:
            os.close(fd)
    except OSError as exc:
        logger.warning("Could not restrict permissions on %s: %s", path, exc)


def _parse_config_bytes(payload: bytes) -> Any:
    """Parse config.json content exactly as ``load()`` reads the file.

    Text mode with the default encoding, like ``open(path, 'r')``: a UTF-8
    byte-order mark stays in the text and is rejected by the JSON parser.

    Raises:
        ValueError: The content is not valid JSON text (includes
            ``UnicodeDecodeError`` and ``json.JSONDecodeError``).
    """
    with io.TextIOWrapper(io.BytesIO(payload)) as fh:
        return json.load(fh)


def _discard_unprotected_robot_passwords(data: Any) -> bool:
    """Clear invalid Robot passwords while retaining the rest of the saved settings."""
    robot = data.get("hetzner_robot") if isinstance(data, dict) else None
    if not isinstance(robot, dict):
        return False
    extras = robot.get("accounts")
    accounts = [robot, *(extras if isinstance(extras, list) else ())]
    changed = False
    for account in accounts:
        if not isinstance(account, dict):
            continue
        password = account.get("password", "")
        if password != "" and (not isinstance(password, str) or not is_secret_ref(password)):
            account["password"] = ""
            changed = True
    return changed


def _mtime(path: Path) -> float:
    """Modification time without following symlinks; 0 when unreadable."""
    try:
        return path.lstat().st_mtime
    except OSError:
        return 0.0


def describe_backup(entry: Dict[str, Any]) -> str:
    """Short label for a ``list_backups()`` entry, e.g. ``pre-upgrade v4``."""
    if entry.get("kind") != BACKUP_KIND_UPGRADE:
        return "on save"
    version = entry.get("from_version")
    return BACKUP_KIND_UPGRADE if version is None else f"{BACKUP_KIND_UPGRADE} v{version}"


def _ensure_config_dir() -> None:
    """Create ~/.servonaut/ directory if it doesn't exist."""
    CONFIG_DIR.mkdir(exist_ok=True)


def _migrate_legacy_paths() -> None:
    """Migrate files from old locations to ~/.servonaut/.

    Handles two migration paths:
    1. Scattered v1 files (~/.ec2_ssh_*) → ~/.servonaut/
    2. ec2-ssh era directory (~/.ec2-ssh/) → ~/.servonaut/
    """
    if CONFIG_PATH.exists():
        return

    import shutil

    # Migration path 1: ec2-ssh consolidated dir → servonaut
    if _LEGACY_EC2SSH_DIR.exists() and _LEGACY_EC2SSH_DIR.is_dir():
        _ensure_config_dir()
        logger.info("Migrating ~/.ec2-ssh/ to %s", CONFIG_DIR)
        for item in _LEGACY_EC2SSH_DIR.iterdir():
            dest = CONFIG_DIR / item.name
            if item.is_dir():
                if dest.exists():
                    # Merge directory contents
                    for sub in item.iterdir():
                        shutil.move(str(sub), str(dest / sub.name))
                    item.rmdir()
                else:
                    shutil.move(str(item), str(dest))
            else:
                shutil.move(str(item), str(dest))
            logger.info("Moved %s → %s", item, dest)
        # Remove old dir if empty
        try:
            _LEGACY_EC2SSH_DIR.rmdir()
        except OSError:
            pass
        return

    # Migration path 2: scattered v1 files → servonaut
    if not _LEGACY_CONFIG.exists():
        return

    _ensure_config_dir()
    logger.info("Migrating legacy config files to %s", CONFIG_DIR)

    # Move config
    shutil.move(str(_LEGACY_CONFIG), str(CONFIG_PATH))
    logger.info("Moved %s → %s", _LEGACY_CONFIG, CONFIG_PATH)

    # Move cache
    if _LEGACY_CACHE.exists():
        dest = CONFIG_DIR / 'cache.json'
        shutil.move(str(_LEGACY_CACHE), str(dest))
        logger.info("Moved %s → %s", _LEGACY_CACHE, dest)

    # Move keywords
    if _LEGACY_KEYWORDS.exists():
        dest = CONFIG_DIR / 'keywords.json'
        shutil.move(str(_LEGACY_KEYWORDS), str(dest))
        logger.info("Moved %s → %s", _LEGACY_KEYWORDS, dest)

    # Move logs directory contents
    if _LEGACY_LOG_DIR.exists() and _LEGACY_LOG_DIR.is_dir():
        new_log_dir = CONFIG_DIR / 'logs'
        new_log_dir.mkdir(exist_ok=True)
        for item in _LEGACY_LOG_DIR.iterdir():
            dest = new_log_dir / item.name
            shutil.move(str(item), str(dest))
        _LEGACY_LOG_DIR.rmdir()
        logger.info("Moved %s → %s", _LEGACY_LOG_DIR, new_log_dir)


class ConfigManager:
    """Manages application configuration with automatic migration and validation.

    Handles loading, saving, validation, and migration of configuration files.
    Provides singleton-like behavior with cached configuration.

    Example:
        config_manager = ConfigManager()
        config = config_manager.get()
        config_manager.update(cache_ttl_seconds=600)
    """

    def __init__(self, config_path: Optional[Path] = None, *, allow_read_only: bool = False) -> None:
        """Initialize the configuration manager.

        Args:
            config_path: Alternative config file to read and write instead of
                ``~/.servonaut/config.json`` (the TUI's ``--config`` flag).
                Its local backups are kept in a ``backups`` directory beside
                it; every other runtime file keeps its usual location.
            allow_read_only: Keep readable settings when startup writes fail.
        """
        self._config: Optional[AppConfig] = None
        self._load_error: Optional[str] = None
        self.team_options_recorded = 0
        self._left_alone = False
        self._allow_read_only = allow_read_only
        self._config_path = Path(config_path).expanduser() if config_path else CONFIG_PATH
        self._prepare_config_path(use_default=config_path is None)
        load_secrets_env()

    def _prepare_config_path(self, *, use_default: bool) -> None:
        try:
            _migrate_legacy_paths()
            _ensure_config_dir()
        except OSError:
            if not self._allow_read_only:
                raise
            if use_default and not self._config_path.exists():
                for previous in (_LEGACY_EC2SSH_DIR / self._config_path.name, _LEGACY_CONFIG):
                    if previous.is_file():
                        self._config_path = previous
                        break
            logger.warning("Configuration storage is unwritable. Continuing with readable settings.")

    def load(self) -> AppConfig:
        """Load configuration from disk.

        Automatically migrates v1 config to v2 if needed.
        Returns default config if file doesn't exist.

        Returns:
            AppConfig instance
        """
        if not self._config_path.exists() and not self._uses_hetzner_identity():
            return self._load_locked(write=False)
        try:
            lock = self._config_lock()
            lock.acquire(*_config_lock_seconds())
        except OSError as exc:
            logger.warning("Cannot lock configuration storage. Reading settings without updates: %s", exc)
            return self._load_locked(write=False)
        try:
            return self._load_locked(write=lock.is_interprocess)
        finally:
            lock.release()

    def _config_lock(self) -> FileLock:
        path = self._config_path
        # All config writers use record locks on POSIX, including mounts
        # that reject flock but support POSIX file record locks.
        return FileLock(
            path.with_name(f".{path.name}.lock"),
            posix_record_lock=True,
            allow_process_only=True,
        )

    def _primary_recovery_path(self) -> Path:
        path = self._config_path
        return path.with_name(f".{path.name}.hetzner-project")

    @staticmethod
    def _has_configured_hetzner_identity(config: HetznerConfig) -> bool:
        return bool(
            config.enabled or config.api_token or config.accounts
            or config.recovery_project_id or config.recovery_retired_projects
        )

    def _uses_hetzner_identity(self, config: HetznerConfig | None = None) -> bool:
        if config and self._has_configured_hetzner_identity(config):
            return True
        return (
            os.path.lexists(self._primary_recovery_path())
            or bool(os.environ.get("HCLOUD_TOKEN"))
            or Path(HCLOUD_DEFAULT_TOKEN_PATH).expanduser().is_file()
        )

    def _load_locked(self, *, write: bool, archive_upgrade: bool = True) -> AppConfig:
        if not self._config_path.exists():
            logger.info("No config file found at %s, using defaults", self._config_path)
            self._config = AppConfig()
            _remember_connectors(self._config.connectors)
            if self._uses_hetzner_identity():
                primary_id = self._primary_recovery_id("", create=write)
                self._config.hetzner.recovery_project_id = primary_id or None
                verify_project_ids(
                    self._config.hetzner, primary_id,
                    durable=bool(primary_id) and _sync_config_directory(self._config_path),
                )
            # A new install has nothing saved before options were recorded.
            self._config.ssh.team_options_checked = True
            return self._config

        # Older releases wrote config.json (which holds credentials) and its
        # pre-upgrade copies readable by every local user.
        for path in (self._config_path, *self._legacy_upgrade_backups()):
            _restrict_to_owner(path)

        try:
            raw_data = _parse_config_bytes(self._config_path.read_bytes())
            if _discard_unprotected_robot_passwords(raw_data):
                logger.warning("Ignored an unprotected Robot password. Set a protected reference in Hetzner settings.")

            # Check if migration needed (any version below CONFIG_VERSION,
            # or no version key at all = v1).
            if self._needs_migration(raw_data):
                raw_data = self._migrate(raw_data, write=write, archive=archive_upgrade)

            # Deserialize to AppConfig
            config = self._deserialize(raw_data)
            self._config = self._initialize_hetzner_identity(
                config,
                raw_data,
                write=(
                    write
                    and str(config.version) == str(CONFIG_VERSION)
                    and not self._config_path.is_symlink()
                ),
            )

            # Fix legacy keyword_store_path if still pointing to old location
            if self._config.keyword_store_path in (
                '~/.ec2_ssh_keywords.json',
                '~/.ec2-ssh/keywords.json',
            ):
                self._config.keyword_store_path = '~/.servonaut/keywords.json'
                if write:
                    self._save_startup_changes(self._config)

            # Upgrade ai_chunk_size from old default (4000) to new default (100000)
            if self._config.ai_chunk_size == 4000:
                self._config.ai_chunk_size = 100000
                if write:
                    self._save_startup_changes(self._config)

            # A config this release left as it was (a version it cannot
            # upgrade) is not rewritten for this either; its options are
            # still recorded in memory.
            self._left_alone = self._needs_migration(raw_data)
            self._baseline_team_options(write=write and not self._left_alone)

            # Validate and warn
            warnings = self._validate(self._config)
            for warning in warnings:
                logger.warning(warning)

            return self._config

        except json.JSONDecodeError as e:
            self._load_error = (
                f"Config file has invalid JSON (line {e.lineno}, col {e.colno}): {e.msg}. "
                f"Using default settings — your saved configuration was NOT loaded. "
                f"Fix {self._config_path} or delete it to start fresh."
            )
            logger.error("Config JSON parse error: %s", self._load_error)
            self._config = AppConfig()
            _remember_connectors(self._config.connectors)
            return self._config
        except Exception as e:
            self._load_error = (
                f"Failed to load config: {e}. "
                f"Using default settings — your saved configuration was NOT loaded."
            )
            logger.error("Config load error: %s", self._load_error)
            self._config = AppConfig()
            _remember_connectors(self._config.connectors)
            return self._config

    def _primary_recovery_id(self, configured: Any, *, create: bool) -> str:
        """Read or establish the private primary slot shared with ambient CLI use."""
        path = self._primary_recovery_path()
        try:
            identity = _read_private_identity_file(path, 33)
        except FileNotFoundError:
            if not create:
                return configured if valid_project_id(configured) else ""
            if configured != "" and not valid_project_id(configured):
                return ""
            identity = configured or uuid4().hex
            try:
                _write_bytes_secure(path, identity.encode("ascii"))
                if not _sync_config_directory(path):
                    return ""
            except OSError:
                logger.warning("Could not persist the primary Hetzner recovery project identity.")
                return ""
        except (OSError, UnicodeError):
            return ""
        return identity if valid_project_id(identity) and configured in ("", identity) else ""

    def _identity_history_path(self) -> Path:
        return self._primary_recovery_path().with_suffix(".hetzner-project-history")

    def _read_identity_history(self, primary_id: str) -> dict:
        try:
            saved = json.loads(_read_private_identity_file(self._identity_history_path()))
        except (OSError, ValueError):
            return {}
        if not isinstance(saved, dict) or saved.get(PROJECT_ID_FIELD) != primary_id:
            return {}
        history = saved.get(RETIRED_PROJECTS_FIELD)
        return history if isinstance(history, dict) else {}

    def _persist_identity_history(self, data: dict, primary_id: str) -> bool:
        history = project_identity_history(data)
        if not primary_id or not history or history == self._read_identity_history(primary_id):
            return True
        path = self._identity_history_path()
        try:
            _write_json_secure(path, {PROJECT_ID_FIELD: primary_id, RETIRED_PROJECTS_FIELD: history})
        except OSError as exc:
            logger.warning("Could not persist Hetzner recovery project history: %s", exc)
            return False
        return _sync_config_directory(path)

    def _initialize_hetzner_identity(self, config: AppConfig, raw_data: dict, *, write: bool) -> AppConfig:
        if not self._uses_hetzner_identity(config.hetzner):
            return config
        had_anchor = os.path.lexists(self._primary_recovery_path())
        configured_id = config.hetzner.recovery_project_id
        primary_id = self._primary_recovery_id(configured_id, create=False)
        legacy_write = had_anchor and configured_id == ""
        if legacy_write and any(account.recovery_project_id == "" for account in config.hetzner.accounts):
            logger.warning(
                "Hetzner project identities are missing after a legacy config write. "
                "Restore settings with the original identities before recovering paid operations."
            )
        previous = self._legacy_identity_source(primary_id) if legacy_write else None
        durable = _sync_config_directory(self._config_path)
        if not self._has_configured_hetzner_identity(config.hetzner) and not (
            previous and hetzner_block(previous).get(RETIRED_PROJECTS_FIELD)
        ):
            # An ambient CLI token uses the private anchor without changing
            # the disabled Hetzner block in the user's saved settings.
            if write and durable and not had_anchor:
                primary_id = self._primary_recovery_id(configured_id, create=True)
            config.hetzner.recovery_project_id = primary_id or None
            verify_project_ids(config.hetzner, primary_id, durable=durable)
            return config

        if write and not had_anchor and configured_id == "":
            primary_id = uuid4().hex
        updated = copy.deepcopy(raw_data) if write else raw_data
        try:
            if write and durable and ensure_project_ids(
                updated, primary_id, previous, allow_new_ids=bool(primary_id) and (
                    not had_anchor or valid_project_id(configured_id)
                ),
            ):
                backup = self._create_backup()
                durable = backup is not None and _sync_config_directory(backup)
                if durable:
                    _write_json_secure(self._config_path, updated)
                    durable = _sync_config_directory(self._config_path)
                    config = self._deserialize(updated)
        except OSError:
            logger.warning("Could not persist Hetzner recovery project identities.")
            durable = False
        if durable and write:
            durable = self._commit_config_recovery_identity(updated, primary_id, create_anchor=True)
        elif durable:
            history = project_identity_history(updated)
            durable = had_anchor and (not history or history == self._read_identity_history(primary_id))
        verify_project_ids(config.hetzner, primary_id, durable=durable)
        return config

    def _commit_config_recovery_identity(self, data: dict, primary_id: str, *, create_anchor: bool) -> bool:
        # Write the config first. An interruption before the config write
        # leaves no anchor to be mistaken for an older release's config
        # rewrite. Once the config is durable, its UUID can recreate the anchor.
        if not primary_id:
            return os.path.lexists(self._primary_recovery_path())
        return (
            (create_anchor or os.path.lexists(self._primary_recovery_path()))
            and self._primary_recovery_id(primary_id, create=create_anchor) == primary_id
            and self._persist_identity_history(data, primary_id)
        )

    def _legacy_identity_source(self, primary_id: str) -> dict:
        # History can reserve previously used labels, but cannot prove a
        # legacy account still names the same provider project.
        return {"hetzner": {RETIRED_PROJECTS_FIELD: self._read_identity_history(primary_id)}}

    def _migrate(self, raw_data: Dict[str, Any], *, write: bool, archive: bool) -> Dict[str, Any]:
        """Upgrade *raw_data* to CONFIG_VERSION, backing up and rewriting config.json.

        A version no migration step recognises (``"abc"``, ``"5.0"``, ``1``)
        would otherwise be "migrated" to itself and rewritten on every
        launch; that config is loaded as-is with a warning instead.
        """
        from_version = raw_data.get('version', 1)
        migrated = migrate_to_latest(raw_data)
        if self._needs_migration(migrated):
            logger.warning(
                "Config %s has version %r, which is not a schema version this "
                "release can upgrade; loading it as-is",
                self._config_path, from_version,
            )
            return raw_data
        logger.info("Migrating config from v%s to v%d...", from_version, CONFIG_VERSION)
        if not write:
            return migrated
        if archive:
            self._create_upgrade_backup(from_version)
        # Save migrated config immediately with 0o600 permissions.
        try:
            _write_json_secure(self._config_path, migrated)
        except OSError:
            if not self._allow_read_only:
                raise
            logger.warning("Could not save the migrated configuration. Using it for this session.")
        else:
            logger.info("Migration complete")
        return migrated

    def _save_startup_changes(self, config: AppConfig) -> None:
        try:
            self._save_locked(config)
        except OSError:
            if not self._allow_read_only:
                raise
            logger.warning("Could not save the startup settings changes. Using them for this session.")

    def record_saved_team_options(self) -> int:
        """Run the one-time step now (after a sign-in); returns how many options it recorded.

        The step otherwise runs when a process loads the config, so a session
        that signs in would keep running options saved earlier until restart.
        """
        self.get()
        before = self.team_options_recorded
        try:
            lock = self._config_lock()
            with lock.hold(*_config_lock_seconds()):
                self._baseline_team_options(write=lock.is_interprocess and not self._left_alone)
        except OSError:
            self._baseline_team_options(write=False)
        return self.team_options_recorded - before

    def _baseline_team_options(self, *, write: bool) -> None:
        """Once per config: record saved SSH options a team may have supplied.

        Nothing recorded where a pulled profile came from before the list
        existed (see ``utils.ssh_option_policy.baseline_existing_options``).
        ``self.team_options_recorded`` says how many items were added, for
        a notice at start-up. A config that cannot be written (read-only
        directory) still loads, with the options recorded in memory.
        """
        config = self._config
        if config is None:
            return
        from servonaut.services import auth_service
        from servonaut.utils.ssh_option_policy import baseline_existing_options

        was_checked = config.ssh.team_options_checked
        recorded = baseline_existing_options(config, auth_service.AUTH_FILE)
        self.team_options_recorded += recorded
        if not write or (not recorded and config.ssh.team_options_checked == was_checked):
            return
        # Written in place, with no backup of its own: only the recorded
        # options and the flag are new, and an upgrade has just kept a copy.
        try:
            data = _parse_config_bytes(self._config_path.read_bytes())
            _discard_unprotected_robot_passwords(data)
            ssh = data.setdefault("ssh", {})
            ssh["team_options_checked"] = config.ssh.team_options_checked
            ssh["team_options"] = config.ssh.team_options
            _write_json_secure(self._config_path, data)
        except (AttributeError, OSError, TypeError, ValueError) as exc:
            logger.warning("Could not record the SSH options saved before this version: %s", exc)

    def save(self, config: AppConfig, *, from_sync: bool = False) -> None:
        """Save configuration to disk.

        Rotates a local backup of the previous config before writing so the
        user can recover from accidental overwrites (e.g. a sync pull that
        wipes data). Keeps MAX_BACKUPS most recent backups.

        The file is written atomically (temp → rename) with mode ``0o600``
        so credentials stored in config.json are never world-readable, even
        briefly during the write.

        Args:
            config: AppConfig instance to save
            from_sync: True when the source cannot establish local project recovery identities
        """
        try:
            lock = self._config_lock()
            with lock.hold(*_config_lock_seconds()):
                if lock.is_interprocess:
                    self._save_locked(config, from_sync=from_sync)
                else:
                    saved = self._save_without_identity_updates(config)
                    config.hetzner = saved.hetzner
                self._config = config
        except Exception as e:
            logger.error("Error saving config: %s", e)
            raise

    def _keep_outside_connectors(self, config: AppConfig) -> None:
        """Take over what another process wrote into ``connectors``.

        ``servonaut connector`` writes this one section while the app is open.
        When the app has not changed it since it was read, the file's is the
        newer one; otherwise what the app holds wins.
        """
        try:
            self._take_connectors(config, self._read_identity_source())
        except OSError as exc:
            logger.warning("Could not read the saved connector settings: %s", exc)

    @staticmethod
    def _take_connectors(config: AppConfig, data: dict) -> None:
        """Put the ``connectors`` of *data* into *config*, unless it has a change of its own."""
        section = config.connectors
        if getattr(section, _ON_DISK, None) != asdict(section):
            return
        stored = data.get("connectors")
        if isinstance(stored, dict):
            found = _coerce_connectors(stored)
            if asdict(found) != asdict(section):
                config.connectors = found
                _remember_connectors(found)

    def refresh_connectors(self) -> bool:
        """Read the ``connectors`` section again, and nothing else.

        For a running process: no other setting is touched, an unsaved change
        stays, nothing is written and no lock is waited for.

        Returns:
            False when the file can't be read or parsed; everything then stays
            as it was.
        """
        config = self.get()
        try:
            data = _parse_config_bytes(self._config_path.read_bytes())
        except FileNotFoundError:
            return True
        except (OSError, ValueError, RecursionError) as exc:
            logger.warning("Could not read the saved connector settings: %s", type(exc).__name__)
            return False
        if not isinstance(data, dict):
            return False
        self._take_connectors(config, data)
        return True

    @staticmethod
    def _require_same_project_scope(data: dict, saved: dict) -> None:
        if project_scope_settings(data) != project_scope_settings(saved):
            raise OSError("Hetzner recovery settings require cross-process locking.")

    def _stores_project_fields(self, data: dict, previous: dict) -> bool:
        current = hetzner_block(data)
        saved = hetzner_block(previous)
        for block in (current, saved):
            if any(block.get(field) for field in ("enabled", "api_token", "accounts", RETIRED_PROJECTS_FIELD)):
                return True
        if saved.get(PROJECT_ID_FIELD):
            return True
        identity = current.get(PROJECT_ID_FIELD)
        # The primary UUID projected from an ambient token's anchor is a
        # runtime setting. An ordinary save must not make it a configured slot.
        return bool(identity and identity != self._primary_recovery_id("", create=False))

    def _save_without_identity_updates(
        self, config: AppConfig, *, changes: dict[str, Any] | None = None,
    ) -> AppConfig:
        revision, previous = self._config_revision()
        self._keep_outside_connectors(config)
        data = self._serialize(config)
        if not self._stores_project_fields(data, previous):
            self._remove_unsaved_project_fields(data)
        needs_upgrade = bool(previous) and self._needs_migration(previous)
        if previous and changes is not None:
            # Apply the migration to the saved revision before overlaying the
            # user's changes. Some migrations reset values from older releases.
            base = self._migrate(previous, write=False, archive=False) if needs_upgrade else previous
            data = {**base, **{key: data[key] for key in changes}}
        self._require_same_project_scope(data, previous)
        preserve_project_fields(data, previous)
        _discard_unprotected_robot_passwords(data)
        saved = self._deserialize(migrate_to_latest(copy.deepcopy(data)))
        if needs_upgrade and not self._needs_migration(data):
            self._create_upgrade_backup(previous.get("version", 1))
        else:
            self._create_backup()
        self._write_config_revision(json.dumps(data, indent=2).encode("utf-8"), revision)
        _remember_connectors(config.connectors)
        return self._initialize_hetzner_identity(saved, data, write=False)

    def _raw_config_bytes(self) -> bytes | None:
        try:
            return self._config_path.read_bytes()
        except FileNotFoundError:
            return None

    def _config_revision(self) -> tuple[bytes | None, dict]:
        revision = self._raw_config_bytes()
        if revision is None:
            return None, {}
        try:
            data = _parse_config_bytes(revision)
        except ValueError:
            data = None
        if not isinstance(data, dict):
            raise OSError("Replacing unreadable settings requires cross-process locking.")
        return revision, data

    def _write_config_revision(self, payload: bytes, revision: bytes | None) -> None:
        def verify_revision() -> None:
            if self._raw_config_bytes() != revision:
                raise OSError("The saved settings changed during this write. Reload them and try again.")

        _write_bytes_secure(self._config_path, payload, before_replace=verify_revision)

    @staticmethod
    def _remove_unsaved_project_fields(data: dict) -> None:
        data["hetzner"].pop(PROJECT_ID_FIELD, None)
        data["hetzner"].pop(RETIRED_PROJECTS_FIELD, None)

    def _save_locked(self, config: AppConfig, *, from_sync: bool = False) -> None:
        self._keep_outside_connectors(config)
        data = self._serialize(config)
        previous = self._read_identity_source()
        if not self._stores_project_fields(data, previous):
            self._remove_unsaved_project_fields(data)
            self._create_backup()
            _write_json_secure(self._config_path, data)
            _remember_connectors(config.connectors)
            return
        primary = hetzner_block(previous or data).get(PROJECT_ID_FIELD, "")
        known_version = str(config.version) == str(CONFIG_VERSION)
        had_anchor = os.path.lexists(self._primary_recovery_path())
        primary_id = self._primary_recovery_id(primary, create=False)
        if known_version and not had_anchor and primary == "":
            primary_id = uuid4().hex
        legacy_write = bool(previous) and had_anchor and primary == ""
        if legacy_write:
            previous["hetzner"] = {
                **hetzner_block(previous), RETIRED_PROJECTS_FIELD: self._read_identity_history(primary_id),
            }
        ensure_project_ids(
            data, primary_id, previous, from_sync=from_sync or legacy_write,
            allow_new_ids=bool(primary_id) and known_version and (
                not had_anchor or not previous or valid_project_id(primary)
            ),
        )
        self._create_backup()
        _write_json_secure(self._config_path, data)
        _remember_connectors(config.connectors)
        durable = (
            _sync_config_directory(self._config_path)
            and self._commit_config_recovery_identity(data, primary_id, create_anchor=known_version)
        )
        config.hetzner.recovery_project_id = data["hetzner"][PROJECT_ID_FIELD]
        config.hetzner.recovery_retired_projects = data["hetzner"].get(RETIRED_PROJECTS_FIELD, {})
        for account, saved in zip(config.hetzner.accounts, data["hetzner"]["accounts"]):
            account.recovery_project_id = saved[PROJECT_ID_FIELD]
        verify_project_ids(config.hetzner, primary_id, durable=durable)

    def _read_identity_source(self) -> dict:
        try:
            data = _parse_config_bytes(self._config_path.read_bytes())
        except (FileNotFoundError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    # ------------------------------------------------------------------
    # Local backup rotation
    # ------------------------------------------------------------------

    def _backup_dir(self) -> Path:
        """Directory holding the local backups of this manager's config file.

        Derived from the managed file rather than the module-level default,
        so saving an alternative config can neither copy it into nor prune
        the backups of the default one.
        """
        return self._config_path.parent / "backups"

    def _create_backup(self, *, prune: bool = True) -> Optional[Path]:
        """Copy the current config.json into the backups dir with a timestamp.

        No-op if config.json does not exist yet (first save). Failures are
        logged but not raised — a backup failure must not block normal saves.

        Args:
            prune: Trim the rotation to MAX_BACKUPS afterwards. A restore
                defers this until its own write succeeds, so the backup being
                restored cannot be pruned away first.
        """
        payload = self._read_config_bytes()
        if payload is None:
            return None
        backup_path = self._write_backup(BACKUP_PREFIX, payload)
        if backup_path is not None and prune:
            self._prune_backups()
        return backup_path

    def _create_upgrade_backup(self, from_version: Any) -> Optional[Path]:
        """Keep a copy of config.json before a schema upgrade rewrites it.

        A config whose exact bytes are already kept is not copied again, so a
        migration that fails (or never advances the version) cannot add a
        copy on every launch. Only the MAX_UPGRADE_BACKUPS newest are kept.

        Args:
            from_version: The on-disk schema version (``version`` key; 1 when absent).
        """
        payload = self._read_config_bytes()
        if payload is None:
            return None
        for existing in self._backup_files(UPGRADE_BACKUP_PREFIX):
            try:
                if existing.read_bytes() == payload:
                    return existing
            except OSError:
                continue
        try:
            label = f"v{int(from_version)}"
        except (TypeError, ValueError):
            label = "unknown"
        backup_path = self._write_backup(f"{UPGRADE_BACKUP_PREFIX}{label}-", payload)
        if backup_path is not None:
            self._prune(self._backup_files(UPGRADE_BACKUP_PREFIX), MAX_UPGRADE_BACKUPS)
        return backup_path

    def _read_config_bytes(self) -> Optional[bytes]:
        """Current config.json content, or None when absent or unreadable (logged)."""
        if not self._config_path.exists():
            return None
        try:
            payload = self._config_path.read_bytes()
        except OSError as exc:
            logger.warning("Failed to read config for backup: %s", exc)
            return None
        try:
            data = _parse_config_bytes(payload)
        except ValueError:
            return payload
        if _discard_unprotected_robot_passwords(data):
            return json.dumps(data, indent=2).encode("utf-8")
        return payload

    def _write_backup(self, prefix: str, payload: bytes) -> Optional[Path]:
        """Write *payload* to ``<backup dir>/<prefix><stamp>.json``, owner-only.

        Returns:
            The backup path, or None when the write failed (logged, never raised).
        """
        try:
            backup_dir = self._backup_dir()
            backup_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            timestamp = datetime.now().strftime(_BACKUP_STAMP_FORMAT)
            backup_path = backup_dir / f"{prefix}{timestamp}{BACKUP_SUFFIX}"
            # Avoid collisions within the same second
            counter = 1
            while backup_path.exists() or backup_path.is_symlink():
                backup_path = backup_dir / f"{prefix}{timestamp}-{counter}{BACKUP_SUFFIX}"
                counter += 1
            _write_bytes_secure(backup_path, payload)
            logger.info("Created config backup: %s", backup_path)
            return backup_path
        except OSError as exc:
            logger.warning("Failed to create config backup: %s", exc)
            return None

    def _backup_files(self, prefix: str) -> List[Path]:
        """Regular files ``<backup dir>/<prefix>*.json``, newest first."""
        backup_dir = self._backup_dir()
        if not backup_dir.is_dir():
            return []
        found = [
            path for path in backup_dir.glob(f"{prefix}*{BACKUP_SUFFIX}")
            if _is_regular_file(path)
        ]
        return sorted(found, key=_mtime, reverse=True)

    def _prune_backups(self) -> None:
        """Delete old save backups, keeping the MAX_BACKUPS most recent.

        Pre-upgrade backups use a different prefix and their own cap.
        """
        self._prune(self._backup_files(BACKUP_PREFIX), MAX_BACKUPS)

    @staticmethod
    def _prune(newest_first: List[Path], keep: int) -> None:
        """Delete every path in *newest_first* after the first *keep*."""
        for old in newest_first[keep:]:
            try:
                old.unlink()
            except OSError as exc:
                logger.warning("Could not remove old backup %s: %s", old, exc)

    def list_backups(self) -> List[Dict[str, Any]]:
        """Return metadata for every restorable config backup, newest first.

        Covers the save rotation, pre-upgrade copies, and the pre-upgrade
        copies older releases left beside config.json. Only regular files
        are listed; symlinks are ignored. Listing never changes any file.

        Each entry: {path, timestamp (datetime), size_bytes, kind,
        from_version}. ``kind`` is ``BACKUP_KIND_SAVE`` or
        ``BACKUP_KIND_UPGRADE``; ``from_version`` is the schema version a
        pre-upgrade copy came from (None for save backups or when unknown).
        """
        candidates = [
            (path, BACKUP_KIND_SAVE, None)
            for path in self._backup_files(BACKUP_PREFIX)
        ]
        candidates += [
            (path, BACKUP_KIND_UPGRADE, _version_from_backup_name(path))
            for path in self._backup_files(UPGRADE_BACKUP_PREFIX)
        ]
        candidates += [
            (path, BACKUP_KIND_UPGRADE, _version_from_backup_content(path))
            for path in self._legacy_upgrade_backups()
        ]

        out: List[Dict[str, Any]] = []
        for path, kind, from_version in candidates:
            try:
                info = path.lstat()
            except OSError:
                continue
            out.append({
                "path": path,
                "timestamp": datetime.fromtimestamp(info.st_mtime),
                "size_bytes": info.st_size,
                "kind": kind,
                "from_version": from_version,
            })
        out.sort(key=lambda entry: entry["timestamp"], reverse=True)
        return out

    def _legacy_upgrade_backups(self) -> List[Path]:
        """Pre-upgrade copies older releases wrote beside config.json (regular files only)."""
        folder = self._config_path.parent
        pattern = glob.escape(self._config_path.stem) + _LEGACY_UPGRADE_BACKUP_INFIX + "*"
        return [path for path in folder.glob(pattern) if _is_regular_file(path)]

    def restore_backup(self, backup_path: Path) -> AppConfig:
        """Restore config.json from a listed backup file.

        The backup is read and test-loaded first, then the current config is
        itself backed up so the restore is reversible (you'll see the
        pre-restore state in the backup list). Nothing is written when
        either step fails.

        Args:
            backup_path: Path of an entry returned by ``list_backups()``.

        Returns:
            Freshly loaded AppConfig.

        Raises:
            FileNotFoundError: If backup_path doesn't exist.
            ValueError: If backup_path is not a listed backup, or its
                content is not a loadable config.
            OSError: If the current config could not be backed up first.
        """
        backup_path = Path(backup_path).expanduser()
        if not backup_path.exists():
            raise FileNotFoundError(f"Backup not found: {backup_path}")
        resolved = backup_path.resolve()
        listed = {entry["path"].resolve() for entry in self.list_backups()}
        if resolved not in listed:
            raise ValueError(
                f"Refusing to restore from a path outside the config backups: {backup_path}"
            )

        lock = self._config_lock()
        with lock.hold(*_config_lock_seconds()):
            payload = resolved.read_bytes()
            self._check_restorable(payload, resolved)
            if lock.is_interprocess:
                self._restore_locked(payload)
            else:
                self._restore_without_identity_updates(payload)
            logger.info("Restored config from %s", resolved)
            self._prune_backups()
            # A pre-upgrade backup already preserves the original bytes.
            return self._load_locked(
                write=lock.is_interprocess,
                archive_upgrade=not resolved.name.startswith(UPGRADE_BACKUP_PREFIX),
            )

    def _restore_without_identity_updates(self, payload: bytes) -> None:
        revision, previous = self._config_revision()
        data = _parse_config_bytes(payload)
        self._require_same_project_scope(data, previous)
        original_hetzner = copy.deepcopy(hetzner_block(data))
        preserve_project_fields(data, previous)
        sanitized = _discard_unprotected_robot_passwords(data)
        self._back_up_before_restore()
        if sanitized or hetzner_block(data) != original_hetzner:
            payload = json.dumps(data, indent=2).encode("utf-8")
        self._write_config_revision(payload, revision)

    def _restore_locked(self, payload: bytes) -> None:
        self._back_up_before_restore()
        data = _parse_config_bytes(payload)
        sanitized = _discard_unprotected_robot_passwords(data)
        previous = self._read_identity_source()
        primary = hetzner_block(previous or data).get(PROJECT_ID_FIELD, "")
        primary_id = self._primary_recovery_id(primary, create=False)
        if previous and primary == "" and primary_id:
            previous["hetzner"] = {
                **hetzner_block(previous), RETIRED_PROJECTS_FIELD: self._read_identity_history(primary_id),
            }
        changed = self._stores_project_fields(data, previous) and ensure_project_ids(
            data, primary_id, previous, restoring=True,
        )
        if changed or sanitized:
            _write_json_secure(self._config_path, data)
        else:
            _write_bytes_secure(self._config_path, payload)
        if primary_id:
            _sync_config_directory(self._config_path)

    def _back_up_before_restore(self) -> None:
        if self._config_path.exists() and self._create_backup(prune=False) is None:
            raise OSError(
                f"Could not back up the current config at {self._config_path}; "
                "nothing was changed"
            )

    def _check_restorable(self, payload: bytes, source: Path) -> None:
        """Raise ValueError unless *payload* loads as a config, as ``load()`` would."""
        try:
            data = _parse_config_bytes(payload)
        except ValueError:
            data = None
        if not isinstance(data, dict):
            raise ValueError(f"Backup is not a valid config file: {source}")
        _discard_unprotected_robot_passwords(data)
        try:
            self._deserialize(migrate_to_latest(copy.deepcopy(data)))
        except Exception as exc:  # re-raised: whatever would make load() fall back to defaults
            raise ValueError(f"Backup is not a valid config file: {source} ({exc})") from exc

    def get(self) -> AppConfig:
        """Get current configuration (cached).

        Returns:
            AppConfig instance
        """
        if self._config is None:
            self._config = self.load()
        return self._config

    def read_saved_memory_remember(self) -> Tuple[bool, str]:
        """``(remembered, expires_at)`` for the Memory Sync passphrase, as saved now.

        ``get()`` keeps what was read at start-up, so a process that never
        saves (the standalone MCP server) uses this to notice that the app
        has since ticked "Remember on this device". Read-only: nothing is
        migrated, written or replaced. Falls back to the loaded values when
        the file cannot be read.
        """
        memory = self.get().memory
        fallback = (bool(memory.sync_remember_device), memory.sync_remember_expires_at or "")
        try:
            raw = _parse_config_bytes(self._config_path.read_bytes())
        except (OSError, ValueError):
            return fallback
        section = raw.get("memory") if isinstance(raw, dict) else None
        if not isinstance(section, dict):
            return (False, "")
        return (
            section.get("sync_remember_device") is True,
            str(section.get("sync_remember_expires_at") or ""),
        )

    def read_saved_memory(self) -> MemoryConfig:
        """The ``memory`` section as saved now, read-only.

        ``get()`` keeps what was read at start-up; a process that keeps
        running while the app changes settings (the standalone MCP server)
        reads the opt-outs, the findings gate and the redaction switch here
        before it uploads. Nothing is migrated, written or replaced. Falls
        back to the loaded section when the file cannot be read.
        """
        try:
            raw = _parse_config_bytes(self._config_path.read_bytes())
        except (OSError, ValueError):
            return self.get().memory
        section = raw.get("memory") if isinstance(raw, dict) else None
        if not isinstance(section, dict):
            return MemoryConfig()
        try:
            return _coerce(MemoryConfig, section, "memory")
        except (TypeError, ValueError):
            return self.get().memory

    def read_saved_robot_access(self) -> SavedRobotAccess | None:
        """Read Robot opt-in and the MCP guard without reloading other services."""
        try:
            with self._config_path.open("rb") as config_file:
                raw = _parse_config_bytes(config_file.read())
                version = os.fstat(config_file.fileno())
            current = self._config_path.stat()
            revision = (version.st_dev, version.st_ino, version.st_mtime_ns)
            if revision != (current.st_dev, current.st_ino, current.st_mtime_ns):
                return None
            if not isinstance(raw, dict):
                return None
            _discard_unprotected_robot_passwords(raw)
            robot, mcp = raw.get("hetzner_robot"), raw.get("mcp", {})
            if not isinstance(robot, dict) or not isinstance(mcp, dict):
                return None
            guard = mcp.get("guard_level", MCPConfig().guard_level)
            if not isinstance(guard, str):
                return None
            settings = _coerce_provider(HetznerRobotConfig, robot, "hetzner_robot", HetznerRobotAccount)
        except (OSError, TypeError, ValueError):
            return None
        return SavedRobotAccess(settings, guard, revision)

    def read_current_robot_access(self) -> SavedRobotAccess | None:
        """Return saved Robot access only while it matches the active local settings."""
        saved = self.read_saved_robot_access()
        if saved is None or saved.settings.enabled is not True:
            return None
        active = normalize_config_paths({"hetzner_robot": asdict(self.get().hetzner_robot)})
        on_disk = normalize_config_paths({"hetzner_robot": asdict(saved.settings)})
        if on_disk != active:
            return None
        return saved

    @property
    def load_error(self) -> Optional[str]:
        """Return the error message from the last load attempt, or None if OK."""
        return self._load_error

    def update(self, **kwargs: Any) -> AppConfig:
        """Update configuration fields and save.

        Args:
            **kwargs: Field names and values to update

        Returns:
            Updated AppConfig instance

        Example:
            config_manager.update(cache_ttl_seconds=600, theme='light')
        """
        # Get valid field names from AppConfig
        valid_fields = {f.name for f in fields(AppConfig)}

        changes = {}
        for key, value in kwargs.items():
            if key not in valid_fields:
                logger.warning("Unknown config field '%s', ignoring", key)
                continue
            changes[key] = value

        self.get()
        lock = self._config_lock()
        with lock.hold(*_config_lock_seconds()):
            config = self.get()
            updated = replace(config, **changes)
            written: Iterable[str] = changes
            if lock.is_interprocess:
                self._save_locked(updated)
            else:
                updated = self._save_without_identity_updates(updated, changes=changes)
                written = [field.name for field in fields(AppConfig)]
            for key in {*written, "connectors"}:  # the save may have taken it over
                setattr(config, key, getattr(updated, key))
            return config

    def update_connectors(self, change: Callable[[ConnectorsConfig], None]) -> ConnectorsConfig:
        """Change the ``connectors`` section and save it.

        *change* is applied to what the file holds, unless this process has an
        unsaved change of its own, so that what ``servonaut connector`` wrote
        meanwhile is kept. A failed save leaves the loaded config as it was.

        Returns:
            The section as saved.
        """
        self.get()
        lock = self._config_lock()
        with lock.hold(*_config_lock_seconds()):
            config = self.get()
            self._keep_outside_connectors(config)
            section = copy.deepcopy(config.connectors)
            change(section)
            updated = replace(config, connectors=section)
            if lock.is_interprocess:
                self._save_locked(updated)
            else:
                updated = self._save_without_identity_updates(updated)
            config.connectors = updated.connectors
            return config.connectors

    def _validate(self, config: AppConfig) -> List[str]:
        """Validate configuration and return list of warnings.

        Args:
            config: AppConfig instance to validate

        Returns:
            List of warning messages (empty if valid)
        """
        warnings = []

        # Check version
        if config.version != CONFIG_VERSION:
            warnings.append(
                f"Config version mismatch: found {config.version}, "
                f"expected {CONFIG_VERSION}"
            )

        # Validate cache TTL
        if config.cache_ttl_seconds < 0:
            warnings.append("cache_ttl_seconds is negative, should be >= 0")
        for name in ("account_retry_seconds", "account_check_timeout_seconds"):
            value = getattr(config, name)
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                warnings.append(f"{name} is not a number ({value!r}); its default is used")
            elif value < 0:
                warnings.append(f"{name} is negative, should be >= 0")

        for name, low, high in (
            ("power_poll_interval_seconds", MIN_POWER_POLL_INTERVAL_SECONDS, MAX_POWER_POLL_INTERVAL_SECONDS),
            ("power_poll_timeout_seconds", MIN_POWER_POLL_TIMEOUT_SECONDS, MAX_POWER_POLL_TIMEOUT_SECONDS),
        ):
            value = getattr(config, name)
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
                warnings.append(f"{name} is not a finite number ({value!r}); its default is used")
            elif not (low <= value <= high):
                warnings.append(f"{name} ({value}) outside [{low}, {high}]; clamped at runtime")

        # Validate SSH port in connection profiles
        for profile in config.connection_profiles:
            if not (1 <= profile.ssh_port <= 65535):
                warnings.append(
                    f"Invalid SSH port {profile.ssh_port} in profile "
                    f"'{profile.name}', should be 1-65535"
                )

        # Validate connection rules reference existing profiles
        profile_names = {p.name for p in config.connection_profiles}
        for rule in config.connection_rules:
            if rule.profile_name not in profile_names:
                warnings.append(
                    f"Connection rule '{rule.name}' references unknown "
                    f"profile '{rule.profile_name}'"
                )

        # Validate default_key exists if set
        if config.default_key:
            key_path = Path(config.default_key).expanduser()
            if not key_path.exists():
                warnings.append(
                    f"default_key path does not exist: {config.default_key}"
                )

        return warnings

    def _needs_migration(self, raw_data: Dict[str, Any]) -> bool:
        """Check whether the on-disk config is older than ``CONFIG_VERSION``.

        Args:
            raw_data: Raw configuration dictionary

        Returns:
            True if migration is needed (no ``version`` key, or a version
            lower than current), False otherwise.
        """
        try:
            on_disk = int(raw_data.get('version', 0) or 0)
        except (TypeError, ValueError):
            on_disk = 0
        return on_disk < CONFIG_VERSION

    def _serialize(self, config: AppConfig) -> Dict[str, Any]:
        """Convert AppConfig to JSON-serializable dictionary.

        User-entered SSH key paths are collapsed to ``~/…`` literals when they
        live under the current user's home directory, so the resulting config
        is portable across machines, usernames, and OSes (the read path already
        expands ``~`` per-OS). Paths outside home are left untouched.

        Args:
            config: AppConfig instance

        Returns:
            Dictionary ready for JSON serialization
        """
        robot = config.hetzner_robot
        if any(account.password and not is_secret_ref(account.password) for account in (robot, *robot.accounts)):
            raise ValueError("Hetzner Robot passwords must use a protected secret reference.")
        data = asdict(config)
        normalize_config_paths(data)
        return data

    def _deserialize(self, raw_data: Dict[str, Any]) -> AppConfig:
        """Convert dictionary to AppConfig instance.

        Args:
            raw_data: Raw configuration dictionary

        Returns:
            AppConfig instance
        """
        # Convert nested dicts to dataclass instances. ``_coerce`` drops keys
        # that are no longer in the schema so a field removed in a newer
        # release doesn't crash the load — a crash here falls back to defaults
        # and the next save silently overwrites the user's real config.
        scan_rules = [
            _coerce(ScanRule, r, 'scan_rules')
            for r in raw_data.get('scan_rules', [])
        ]
        connection_profiles = [
            _coerce(ConnectionProfile, p, 'connection_profiles')
            for p in raw_data.get('connection_profiles', [])
        ]
        connection_rules = [
            _coerce(ConnectionRule, r, 'connection_rules')
            for r in raw_data.get('connection_rules', [])
        ]
        custom_servers = [
            _coerce(CustomServer, s, 'custom_servers')
            for s in raw_data.get('custom_servers', [])
        ]
        ip_ban_configs = [
            _coerce(IPBanConfig, c, 'ip_ban_configs')
            for c in raw_data.get('ip_ban_configs', [])
        ]
        db_profiles = [
            _coerce(DBProfile, p, 'db_profiles')
            for p in raw_data.get('db_profiles', [])
        ]
        ai_provider = _coerce(AIProviderConfig, raw_data.get('ai_provider', {}), 'ai_provider')
        mcp = _coerce(MCPConfig, raw_data.get('mcp', {}), 'mcp')
        relay = _coerce(RelayConfig, raw_data.get('relay', {}), 'relay')

        # Nested object_storage blocks and extra-account lists are converted
        # before the provider dataclass is built.
        ovh = _coerce_provider(OVHConfig, raw_data.get('ovh', {}), 'ovh', OVHAccount)
        hetzner = _coerce_provider(
            HetznerConfig, raw_data.get('hetzner', {}), 'hetzner', HetznerAccount
        )
        robot_data = raw_data.get('hetzner_robot')
        robot = _coerce_provider(
            HetznerRobotConfig, robot_data if isinstance(robot_data, dict) else {}, 'hetzner_robot', HetznerRobotAccount,
        )
        aws = _coerce_provider(AWSConfig, raw_data.get('aws', {}), 'aws', AWSAccount)

        gcp = _coerce_provider(GCPConfig, raw_data.get('gcp', {}), 'gcp', GCPAccount)
        azure = _coerce(AzureConfig, raw_data.get('azure', {}), 'azure')
        memory = _coerce(MemoryConfig, raw_data.get('memory', {}), 'memory')
        vault = _coerce(VaultConfig, raw_data.get('vault', {}), 'vault')
        ssh_config = _coerce(SSHConfig, raw_data.get('ssh', {}), 'ssh')
        voice = _coerce(VoiceConfig, raw_data.get('voice', {}), 'voice')

        # Build AppConfig with converted objects, filtering out unknown keys
        valid_fields = {f.name for f in fields(AppConfig)}
        config_dict = {k: v for k, v in raw_data.items() if k in valid_fields}
        # A hand-edited files_sort that is not {side: "column direction"} must
        # not fail the load; keep the readable entries only.
        raw_sort = config_dict.get('files_sort')
        config_dict['files_sort'] = (
            {k: v for k, v in raw_sort.items() if isinstance(k, str) and isinstance(v, str)}
            if isinstance(raw_sort, dict) else {}
        )
        # Anything but a real boolean reads as the default (colours on).
        if not isinstance(config_dict.get('console_colours'), bool):
            config_dict['console_colours'] = True
        if not isinstance(config_dict.get('language'), str):
            config_dict['language'] = "en"
        config_dict['scan_rules'] = scan_rules
        config_dict['connection_profiles'] = connection_profiles
        config_dict['connection_rules'] = connection_rules
        config_dict['custom_servers'] = custom_servers
        config_dict['ip_ban_configs'] = ip_ban_configs
        config_dict['db_profiles'] = db_profiles
        config_dict['ai_provider'] = ai_provider
        config_dict['mcp'] = mcp
        config_dict['relay'] = relay
        config_dict['ovh'] = ovh
        config_dict['hetzner'] = hetzner
        config_dict['hetzner_robot'] = robot
        config_dict['aws'] = aws
        config_dict['gcp'] = gcp
        config_dict['azure'] = azure
        config_dict['memory'] = memory
        config_dict['vault'] = vault
        config_dict['ssh'] = ssh_config
        config_dict['voice'] = voice
        config_dict['connectors'] = _coerce_connectors(raw_data.get('connectors'))
        _remember_connectors(config_dict['connectors'])

        # Warn about dropped keys for debugging
        unknown_keys = set(raw_data.keys()) - valid_fields
        if unknown_keys:
            logger.warning("Ignoring unknown config keys: %s", unknown_keys)

        return AppConfig(**config_dict)
