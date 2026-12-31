"""What is started for one account of a connector, and with what.

The command comes from the install record alone. The environment is built from
nothing: the settings the manifest declares, and a short fixed list of the
app's own variables. Secrets travel in that environment only, never in the
command.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import ntpath
import os
import secrets
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, List, Mapping, Optional, Tuple
from urllib.parse import unquote, urlsplit

from servonaut.config.schema import ConnectorAccount
from servonaut.config.secrets import resolve_secret
from servonaut.connectors import rules
from servonaut.connectors.interpreter import is_own_interpreter
from servonaut.connectors.limits import HostLimits
from servonaut.connectors.manifest import Manifest, Setting
from servonaut.connectors.store import Record, outdated_message, release_of
from servonaut.connectors.transport import start_command

if TYPE_CHECKING:  # loaded only for an install from the list
    from servonaut.connectors.install.releases import ReleaseRef
    from servonaut.connectors.market.gate import Verdict

_LOCALE = ("LANG", "LC_ALL", "LC_CTYPE")
PROXY_VARIABLES = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY")
CERTIFICATE_VARIABLES = ("SSL_CERT_FILE", "SSL_CERT_DIR")
_WINDOWS_COPIED = (
    "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "PATHEXT", "PROGRAMDATA", "USERNAME",
)
# A new key in every process: a fingerprint only has to match itself, and must
# not help anyone guess the secrets it covers.
_FINGERPRINT_KEY = secrets.token_bytes(32)
# What every system takes: one variable may be 32,767 characters on Windows and
# 128 KiB on Linux; macOS allows about 1 MiB for command and environment.
_MAX_VARIABLE_BYTES = 32_000
_MAX_ENVIRONMENT_BYTES = 524_288


class LaunchError(Exception):
    """Why a connector can't be started for this account.

    Attributes:
        code: ``record_outdated``, ``interpreter_missing``,
            ``interpreter_own``, ``setting_invalid``, ``connector_blocked``,
            ``connector_not_listed`` or ``connector_unchecked``.
    """

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class LaunchSpec:
    """One connector process to start; a ``ProcessSpec`` for the transport."""

    family: str
    account: str
    uid: str
    argv: Tuple[str, ...]
    env: Mapping[str, str] = field(repr=False)
    cwd: Path
    secrets: Tuple[str, ...] = field(repr=False)  # to remove from anything shown
    hosts: Tuple[str, ...]
    fingerprint: str
    manifest: Manifest = field(repr=False)  # what the started one is checked against
    notices: Tuple[str, ...] = ()  # for the user: what was not passed on
    release: Optional["ReleaseRef"] = None  # to be held while the process runs


def build_command(record: Record) -> Tuple[str, ...]:
    """The connector's command.

    Raises:
        LaunchError: The recorded interpreter is not there, or is the app's own.
    """
    python = record.python
    again = (
        "Add the connector again." if record.install is None
        else "Remove the connector and install it again."
    )
    # Not resolved: a virtual environment's interpreter is a link, and only
    # the link finds the environment's packages.
    if not (os.path.isabs(python) and os.path.isfile(python) and os.access(python, os.X_OK)):
        raise LaunchError(
            "interpreter_missing",
            f"The Python that runs {record.title} is missing. {again}",
        )
    if is_own_interpreter(python):
        raise LaunchError(
            "interpreter_own",
            f"{record.title} is set to run with the Python of Servonaut itself, which "
            f"no connector may. {again}",
        )
    return start_command(python, "-m", record.module)


def _invalid(account: ConnectorAccount, setting: Setting, problem: str) -> LaunchError:
    """An error that names the account and the setting, never the value."""
    return LaunchError(
        "setting_invalid",
        f"{setting.label} of account {account.label!r} {problem}. "
        "Correct it in the account's settings.",
    )


def _not_passable(name: str, value: str) -> Optional[str]:
    """Why ``name=value`` can't be a variable on every system; None when it can.

    Found here, because the start would fail with an error that holds the value.
    """
    unusable = "holds a character that can't be passed on"
    if "\0" in value:
        return unusable
    try:
        size = len(f"{name}={value}".encode("utf-8"))
    except UnicodeEncodeError:  # half of a surrogate pair
        return unusable
    return "is too large to be passed on" if size > _MAX_VARIABLE_BYTES else None


def _stored(account: ConnectorAccount, setting: Setting) -> Any:
    if setting.kind == "secret":
        return account.secrets.get(setting.key)
    if setting.kind == "file":
        return account.paths.get(setting.key)
    return account.settings.get(setting.key)


def _resolved_secret(account: ConnectorAccount, setting: Setting, value: str) -> str:
    try:
        resolved = resolve_secret(value, warn_unreadable=False)
    except (ValueError, RuntimeError):  # a binary file, an unknown ``~user``
        # Not chained: the cause holds a byte of the file or the user's name.
        raise _invalid(account, setting, "names a file that can't be read") from None
    if not resolved:
        raise _invalid(
            account, setting,
            "has no value: its variable is not set, or its file is missing or empty",
        )
    return resolved


def _list_text(
    account: ConnectorAccount, setting: Setting, value: Any, limits: HostLimits,
) -> str:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise _invalid(account, setting, "is not a list")
    if len(value) > limits.setting_list_max_items:
        raise _invalid(account, setting, "has too many items")
    if any(len(item) > limits.setting_value_max_chars for item in value):
        raise _invalid(account, setting, "has an item that is too long")
    # Unescaped, so that a character that can't be passed on is still seen.
    return json.dumps(value, ensure_ascii=False)


def _text_value(
    account: ConnectorAccount, setting: Setting, value: Any, limits: HostLimits,
) -> str:
    if not isinstance(value, str):
        raise _invalid(account, setting, "is not text")
    if setting.kind == "secret":
        # A resolved secret may be a whole key file, so it has no length limit.
        value = _resolved_secret(account, setting, value)
    elif len(value) > limits.setting_value_max_chars:
        raise _invalid(account, setting, "is too long")
    if setting.kind == "choice" and value not in setting.choices:
        raise _invalid(account, setting, "is not one of the choices")
    if setting.kind == "url" and not rules.is_url(value):
        raise _invalid(account, setting, "is not an address starting with https:// or http://")
    if setting.kind == "file":
        value = os.path.expanduser(value)
        if not os.path.isabs(value):
            raise _invalid(account, setting, "is not a full path")
    return value


def _encoded(
    account: ConnectorAccount, setting: Setting, limits: HostLimits,
) -> Optional[str]:
    """The environment value of *setting*; None when the account has none."""
    value = _stored(account, setting)
    if value is None or value == "" or value == []:
        if setting.required:
            raise _invalid(account, setting, "is missing")
        return None
    if setting.kind == "bool":
        if not isinstance(value, bool):
            raise _invalid(account, setting, "is not on or off")
        return "true" if value else "false"
    if setting.kind == "list":
        text = _list_text(account, setting, value, limits)
    else:
        text = _text_value(account, setting, value, limits)
    problem = _not_passable(setting.env, text)
    if problem:
        raise _invalid(account, setting, problem)
    return text


def folder_variables(home: Path, os_name: str) -> Dict[str, str]:
    """What makes *home* the home and the temporary folder of a process."""
    temporary = str(home / "tmp")
    if os_name != "nt":
        return {"HOME": str(home), "TMPDIR": temporary}
    drive, path = ntpath.splitdrive(str(home))
    return {
        "HOME": str(home), "TMPDIR": temporary, "TEMP": temporary, "TMP": temporary,
        "USERPROFILE": str(home), "HOMEDRIVE": drive, "HOMEPATH": path,
        "APPDATA": str(home / "AppData" / "Roaming"),
        "LOCALAPPDATA": str(home / "AppData" / "Local"),
    }


def system_variables(parent_env: Mapping[str, str], os_name: str) -> Dict[str, str]:
    """The fixed ``PATH`` and the few variables of ours that are copied."""
    copied = _LOCALE + (_WINDOWS_COPIED if os_name == "nt" else ())
    env = {name: parent_env[name] for name in copied if name in parent_env}
    if os_name == "nt":
        root = parent_env.get("SYSTEMROOT", r"C:\Windows")
        env["PATH"] = f"{ntpath.join(root, 'System32')};{root}"
    else:
        env["PATH"] = os.defpath
    return env


def _proxy_secrets(address: str) -> List[str]:
    """What of a proxy address with a user name or password must never show."""
    found = [address]
    try:
        parts = urlsplit(address if "://" in address else f"http://{address}")
    except ValueError:
        return found
    found.append(parts.netloc.rpartition("@")[0])
    if parts.password:
        found += [parts.password, unquote(parts.password)]
    return [value for value in found if value]


def _network_variables(
    account: ConnectorAccount, limits: HostLimits,
    parent_env: Mapping[str, str], os_name: str,
) -> Tuple[Dict[str, str], List[str], List[str]]:
    """Proxy and certificate variables, what of them is secret, and notices."""
    env: Dict[str, str] = {}
    hidden: List[str] = []
    notices: List[str] = []
    if not limits.pass_proxy_settings:
        return env, hidden, notices
    names = PROXY_VARIABLES + CERTIFICATE_VARIABLES
    if os_name != "nt":  # Windows names have no case
        names += tuple(name.lower() for name in PROXY_VARIABLES)
    for name in names:
        value = parent_env.get(name)
        if value is None:
            continue
        # Anything before an "@" may be a user name or password.
        if name.upper() in PROXY_VARIABLES and "@" in value:
            hidden += _proxy_secrets(value)
            if not account.allow_proxy_password:
                notices.append(
                    f"{name} holds a user name or password, so account "
                    f"{account.label!r} started without it. To pass it on, allow "
                    "the proxy password for this account."
                )
                continue
        problem = _not_passable(name, value)
        if problem:
            notices.append(f"{name} {problem}, so account {account.label!r} started without it.")
            continue
        env[name] = value
    return env, hidden, notices


def _hosts(manifest: Manifest, account: ConnectorAccount) -> Tuple[str, ...]:
    """The manifest's hosts, each ``{key}`` replaced by that address's host."""
    found = []
    for host in manifest.hosts:
        if not host.startswith("{"):
            found.append(host)
            continue
        value = account.settings.get(host[1:-1])  # none for an optional one left out
        if value:
            found.append(urlsplit(value).hostname)
    return tuple(dict.fromkeys(found))


def _fingerprint(record: Record, manifest: Manifest, env: Mapping[str, str]) -> str:
    """Changes when a running process no longer matches what would be started."""
    described = [asdict(record), asdict(manifest), sorted(env.items())]
    text = json.dumps(described, default=sorted)  # ``default``: the capability set
    return hmac.new(_FINGERPRINT_KEY, text.encode("ascii"), hashlib.sha256).hexdigest()


def _check_size(account: ConnectorAccount, env: Mapping[str, str]) -> None:
    """The variables together; each one was already small enough."""
    size = sum(
        len(f"{name}={value}".encode("utf-8", "surrogateescape"))
        for name, value in env.items()
    )
    if size > _MAX_ENVIRONMENT_BYTES:
        raise LaunchError(
            "setting_invalid",
            f"The settings of account {account.label!r} are together too large to be "
            "passed on. Make them shorter.",
        )


def _check_record(record: Record, manifest: Manifest) -> None:
    """Only the manifest that was added is run under this record."""
    changed = outdated_message(record, manifest)
    if changed:
        raise LaunchError("record_outdated", changed)


def _check_verdict(record: Record, verdict: Optional["Verdict"], keeping: bool) -> None:
    """What the signed list says about an install from it has to allow this.

    Without an answer nothing of it runs. *keeping* asks what a running process
    should be, which only a verdict that stops it takes away.
    """
    if record.install is None:
        return
    if verdict is None:
        raise LaunchError(
            "connector_unchecked",
            f"{record.title} has not been checked against the list of connectors.",
        )
    if verdict.stops or not (verdict.starts or keeping):
        raise LaunchError(*verdict.problem(record))


def build_spec(
    record: Record, manifest: Manifest, account: ConnectorAccount, limits: HostLimits,
    parent_env: Mapping[str, str], home: Path, *, os_name: str = os.name,
    verdict: Optional["Verdict"] = None, keeping: bool = False,
    require_settings: bool = True,
) -> LaunchSpec:
    """The process of one account. Nothing is started and nothing is written.

    Args:
        parent_env: The app's own environment, of which only the listed
            variables are copied.
        home: The account's private folder, from ``ConnectorStore.private_home``.
        verdict: Of the signed list, needed for an install from it. It is not
            part of the fingerprint: a warning or an old list restarts nothing.
        keeping: Ask for what may go on running, not for a start.
        require_settings: Without it a setting that is missing or unusable is
            left out, to see whether a new version starts at all.

    Raises:
        LaunchError: The record, the interpreter, a setting or the verdict of
            the list stands against it.
    """
    _check_verdict(record, verdict, keeping)
    _check_record(record, manifest)
    argv = build_command(record)
    network, hidden, notices = _network_variables(account, limits, parent_env, os_name)
    env = {**system_variables(parent_env, os_name), **network}
    env.update(folder_variables(home, os_name))
    secret_keys = set()
    for setting in manifest.settings:
        try:
            value = _encoded(account, setting, limits)
        except LaunchError:
            if require_settings:
                raise
            value = None
        if setting.kind == "secret":
            secret_keys.add(setting.key)
        if value is not None:
            # A manifest can't name a variable the app sets itself.
            env.setdefault(setting.env, value)
    _check_size(account, env)
    hidden += account.secret_values(secret_keys)
    return LaunchSpec(
        family=record.family, account=account.label, uid=account.uid, argv=argv,
        env=env, cwd=home, secrets=tuple(dict.fromkeys(hidden)),
        hosts=_hosts(manifest, account),
        fingerprint=_fingerprint(record, manifest, env), manifest=manifest,
        notices=tuple(notices), release=release_of(record),
    )
