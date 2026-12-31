"""What of the connector accounts tells whose they are, for hiding it.

Families and setting names are not known beforehand, and the config does not
say what a setting is, so every text a connector account holds counts as
identifying. Each value comes with a kind, which says how it is hidden.

:func:`known_values` reads the config and the environment only, so demo mode
can call it on the UI thread. :func:`report_values` and :func:`summaries` also
read files and belong to bug reports. Nothing here starts a connector, imports
its code or loads the ``mcp`` package.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any, Dict, Iterator, List, Mapping, Tuple
from urllib.parse import unquote, urlsplit

from servonaut.config.accounts import account_cache_path
from servonaut.config.secrets import resolve_secret
from servonaut.connectors.hand_added import dismissed_parts
from servonaut.connectors.manifest import ManifestError, load_manifest
from servonaut.connectors.store import ConnectorStore, Record, default_root

logger = logging.getLogger(__name__)

# The kinds of value.
ACCOUNT = "account"  # an account label
ID = "id"  # an account's or a server's id
NAME = "name"  # a server's name
HOST = "host"
URL = "url"
PATH = "path"
TEXT = "text"  # any other setting
SECRET = "secret"
CACHE_FILE = "cache_file"  # a file named after an account
CONNECTOR = "connector"  # the name of a connector that is not a reviewed one

Value = Tuple[str, str]

_PROXIES = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")
# A shorter line of a secret of several lines is punctuation or a common word.
_SECRET_LINE_MIN = 8
# Words a setting may hold that name nobody and that addresses and the app's
# own sentences use: replacing them would garble every message.
_PLAIN_WORDS = frozenset({
    "account", "accounts", "all", "any", "api", "auto", "cloud", "config",
    "connector", "error", "failed", "file", "host", "http", "https", "instance",
    "instances", "key", "list", "listed", "name", "none", "off", "path", "port",
    "provider", "region", "running", "server", "servers", "ssh", "state",
    "status", "stopped", "token", "type", "unknown", "url", "user", "yes",
})
# A shorter number is a count, a port or a limit; a longer one may be an id.
_ID_DIGITS_MIN = 6


def known_values(section: Mapping[str, Any]) -> List[Value]:
    """What the ``connectors`` config section (as a mapping) identifies.

    Every account counts, whether or not its connector is switched on or
    usable. No file is read.
    """
    found: List[Value] = []
    for provider in _tables(section, "providers"):
        family = str(provider.get("family") or "")
        for account in _tables(provider, "accounts"):
            found.extend(_account_values(family, account))
    for hidden in _tables(section, "hidden_custom_servers"):
        found.append((NAME, str(hidden.get("name") or "")))
        found.append((ID, str(hidden.get("server_id") or "")))
    for text in _texts(section.get("dismissed_matches")):
        found.append((TEXT, text))
        parts = dismissed_parts(text)
        if parts:  # the name may be of a server that is not configured any more
            found.extend(((NAME, parts[0]), (ID, parts[2])))
    if found:
        found.extend(_proxy_values())
    return [(kind, value) for kind, value in found if value]


def report_values(section: Mapping[str, Any]) -> List[Value]:
    """:func:`known_values`, plus what only files tell.

    That is the content of ``file:`` secrets, and where developer copies are
    and what they are called.
    """
    found = known_values(section)
    for provider in _tables(section, "providers"):
        for account in _tables(provider, "accounts"):
            for reference in _texts(account.get("secrets")):
                found.extend(_secret(_file_secret(reference)))
    for record in _records():
        found.extend(((PATH, record.path), (PATH, record.python)))
        if record.origin == "folder":
            found.extend(((CONNECTOR, record.family), (CONNECTOR, record.title)))
    return found


def summaries(section: Mapping[str, Any]) -> List[Dict[str, Any]]:
    """Per configured connector, what a bug report may say: no name, no value."""
    records = {record.family: record for record in _records()}
    found = []
    for provider in _tables(section, "providers"):
        record = records.get(str(provider.get("family") or ""))
        summary: Dict[str, Any] = {
            "enabled": provider.get("enabled") is True,
            "accounts": len(list(_tables(provider, "accounts"))),
        }
        if record is None:
            summary["installed"] = False
        else:
            summary.update(_installed_summary(record))
        found.append(summary)
    return found


def _installed_summary(record: Record) -> Dict[str, Any]:
    name = "connector:local" if record.origin == "folder" else record.family
    summary: Dict[str, Any] = {"connector": name, "origin": record.origin}
    try:
        manifest = load_manifest(Path(record.path) / "connector.toml")
    except (ManifestError, OSError, ValueError) as exc:
        summary["problem"] = getattr(exc, "code", "manifest_unreadable")
    else:
        summary["version"] = manifest.version
        summary["capabilities"] = sorted(manifest.capabilities)
    return summary


def _records() -> List[Record]:
    try:
        # Reading takes no lock, so no wait is configured.
        return ConnectorStore(default_root(), lock_timeout_seconds=0).records()
    except (OSError, ValueError, RuntimeError) as exc:
        logger.warning("Connector records could not be read: %s", type(exc).__name__)
        return []


def _account_values(family: str, account: Mapping[str, Any]) -> Iterator[Value]:
    label = str(account.get("label") or "").strip()
    yield ACCOUNT, label
    if label and family:
        yield from _cache_files(family, label)
    yield ID, str(account.get("uid") or "")
    for text in _texts(account.get("settings")):
        yield from _setting(text)
    for text in _texts(account.get("paths")):
        yield PATH, text
    for text in _texts(account.get("secrets")):
        yield from _secret_setting(text)


def _cache_files(family: str, label: str) -> Iterator[Value]:
    """The names of the account's server list cache and its listing record."""
    name = Path(account_cache_path(f"{family}_cache.json", label.lower())).name
    yield CACHE_FILE, name
    yield CACHE_FILE, f"{name}.listing"


def _setting(text: str) -> Iterator[Value]:
    text = text.strip()
    if "://" in text:
        yield URL, text
        yield from _address_parts(text)
    elif text.startswith("~") or os.path.isabs(text):
        yield PATH, text
    elif not _names_nobody(text):
        yield TEXT, text


def _names_nobody(text: str) -> bool:
    short_number = text.isdigit() and len(text) < _ID_DIGITS_MIN
    return short_number or text.lower() in _PLAIN_WORDS


def _address_parts(address: str) -> Iterator[Value]:
    try:
        parts = urlsplit(address)
        host, password = parts.hostname, parts.password
    except ValueError:  # brackets that do not close
        return
    if host:
        yield HOST, host
    if password:
        yield from _secret(password)
        yield from _secret(unquote(password))


def _secret_setting(text: str) -> Iterator[Value]:
    """A secret as written: itself, or the variable or file that holds it."""
    if text.startswith("$"):
        yield TEXT, text[1:]
        yield from _secret(os.environ.get(text[1:], ""))
    elif text.startswith("file:"):
        yield PATH, text[len("file:"):]
    else:
        yield from _secret(text)


def _file_secret(reference: str) -> str:
    """The content of a ``file:`` secret; "" for anything else or unreadable."""
    if not reference.startswith("file:"):
        return ""
    try:
        # Only a plain file: reading a pipe or a device would never end.
        if not Path(reference[len("file:"):]).expanduser().is_file():
            return ""
        return resolve_secret(reference, warn_unreadable=False)
    except (OSError, ValueError, RuntimeError):  # binary, or an unknown ``~user``
        return ""


def _secret(value: str) -> Iterator[Value]:
    value = value.strip()
    if not value:
        return
    yield SECRET, value
    lines = value.splitlines()
    if len(lines) > 1:  # a log may quote one line of a key file
        yield from (
            (SECRET, line.strip()) for line in lines if len(line.strip()) >= _SECRET_LINE_MIN
        )


def _proxy_values() -> Iterator[Value]:
    """The password of a proxy, which a connector account may be given."""
    for name in (*_PROXIES, *(name.lower() for name in _PROXIES)):
        address = os.environ.get(name, "")
        if "@" in address:
            yield SECRET, address
            yield from _address_parts(address if "://" in address else f"http://{address}")


def _tables(table: Mapping[str, Any], key: str) -> Iterator[Mapping[str, Any]]:
    value = table.get(key) if isinstance(table, Mapping) else None
    for item in value if isinstance(value, list) else ():
        if isinstance(item, Mapping):
            yield item


def _texts(value: Any) -> Iterator[str]:
    """Every text in *value*, however a list or table holds it."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, (Mapping, list, tuple)):
        for item in value.values() if isinstance(value, Mapping) else value:
            yield from _texts(item)
