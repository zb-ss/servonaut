"""Read ``connector.toml``, as far as the helper relies on it.

``manifest = load(folder_of_the_package)``. The app and the contract checks
apply every rule of the format; this reports what would stop the connector.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from servonaut_connector._errors import SetupError

CONTRACT = 1
CAPABILITIES = ("list", "state", "power.start", "power.stop", "power.reboot", "tools")
KINDS = ("text", "secret", "url", "choice", "list", "bool", "file")
_NAME = r"[a-z0-9]+(-[a-z0-9]+)*"
_DENIED_ENV = frozenset((
    "PATH", "HOME", "USER", "USERNAME", "LOGNAME", "SHELL", "TERM", "LANG",
    "LANGUAGE", "TMPDIR", "TEMP", "TMP", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
    "NO_PROXY", "SSH_AUTH_SOCK", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC",
    "PATHEXT", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA",
    "HOMEDRIVE", "HOMEPATH",
))
_DENIED_PREFIXES = ("LC_", "LD_", "DYLD_", "PYTHON", "SERVONAUT_", "SSL_")


@dataclass(frozen=True)
class Setting:
    key: str
    label: str
    kind: str
    env: str
    required: bool


@dataclass(frozen=True)
class Manifest:
    family: str
    title: str
    version: str
    capabilities: tuple[str, ...]
    settings: dict[str, Setting]
    tools: dict[str, str]  # name to effect
    hosts: tuple[str, ...]


def load(folder: Path) -> Manifest:
    """The manifest in ``folder``, the package's own folder."""
    path = folder / "connector.toml"
    try:
        data = tomllib.loads(path.read_bytes().decode("utf-8"))
    except FileNotFoundError:
        raise SetupError(
            f"There is no {path}. Put connector.toml next to the package's __init__.py."
        ) from None
    except (OSError, ValueError) as error:
        raise SetupError(f"{path} can't be read as TOML: {error}") from None
    return _Reader(path, data).manifest()


class _Reader:
    def __init__(self, path: Path, data: dict[str, Any]) -> None:
        self._path = path
        self._data = data

    def _wrong(self, field: str, rule: str) -> SetupError:
        return SetupError(f"{self._path}: '{field}' is not right. {rule}")

    def _text(self, table: dict, key: str, field: str, pattern: str = r"[^\x00-\x1f]+") -> str:
        value = table.get(key)
        if not isinstance(value, str) or not re.fullmatch(pattern, value):
            raise self._wrong(field, f"Write a text that matches {pattern}.")
        return value

    def manifest(self) -> Manifest:
        data = self._data
        if data.get("contract") != CONTRACT or isinstance(data.get("contract"), bool):
            raise self._wrong("contract", f"This helper speaks contract {CONTRACT}.")
        identifier = self._text(data, "id", "id", f"{_NAME}/{_NAME}")
        family = self._text(data, "family", "family", _NAME)
        if identifier.partition("/")[2] != family:
            raise self._wrong("family", "It must be the part of 'id' after the '/'.")
        settings = self._settings()
        capabilities = self._capabilities()
        return Manifest(
            family=family, capabilities=capabilities, settings=settings,
            title=self._text(data, "title", "title"),
            version=self._text(data, "version", "version", r"[0-9]+\.[0-9]+\.[0-9]+"),
            tools=self._tools(capabilities), hosts=self._hosts(settings),
        )

    def _capabilities(self) -> tuple[str, ...]:
        value = self._data.get("capabilities")
        known = isinstance(value, list) and all(item in CAPABILITIES for item in value)
        if not known or "list" not in value or len(set(value)) != len(value):
            raise self._wrong(
                "capabilities", f"Use 'list' and any of: {', '.join(CAPABILITIES[1:])}.",
            )
        return tuple(value)

    def _tables(self, key: str) -> list[dict]:
        value = self._data.get(key, [])
        if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
            raise self._wrong(key, f"Write each entry as a [[{key}]] table.")
        return value

    def _settings(self) -> dict[str, Setting]:
        found: dict[str, Setting] = {}
        for number, table in enumerate(self._tables("settings")):
            setting = self._setting(table, f"settings[{number}]")
            if setting.key in found or setting.env in {item.env for item in found.values()}:
                raise self._wrong(f"settings[{number}]", "Its key and env must be its own.")
            found[setting.key] = setting
        return found

    def _setting(self, table: dict, where: str) -> Setting:
        kind = self._text(table, "kind", f"{where}.kind", "|".join(KINDS))
        env = self._text(table, "env", f"{where}.env", r"[A-Z][A-Z0-9_]{0,63}")
        if env in _DENIED_ENV or env.startswith(_DENIED_PREFIXES):
            raise self._wrong(f"{where}.env", f"The app sets {env} itself. Use another name.")
        required = table.get("required", False)
        if not isinstance(required, bool):
            raise self._wrong(f"{where}.required", "Write true or false.")
        return Setting(
            key=self._text(table, "key", f"{where}.key", r"[a-z][a-z0-9_]{0,31}"),
            label=self._text(table, "label", f"{where}.label"),
            kind=kind, env=env, required=required,
        )

    def _tools(self, capabilities: tuple[str, ...]) -> dict[str, str]:
        found: dict[str, str] = {}
        for number, table in enumerate(self._tables("tools")):
            where = f"tools[{number}]"
            name = self._text(table, "name", f"{where}.name", r"[a-z][a-z0-9_]{0,30}")
            if name.startswith("servonaut_") or name in found:
                raise self._wrong(f"{where}.name", "Use a name of its own, without servonaut_.")
            found[name] = self._text(table, "effect", f"{where}.effect", "read|write")
        if bool(found) != ("tools" in capabilities):
            raise self._wrong("tools", "Declare tools and the capability 'tools' together.")
        return found

    def _hosts(self, settings: dict[str, Setting]) -> tuple[str, ...]:
        value = self._data.get("hosts")
        if not isinstance(value, list) or not value or not all(isinstance(v, str) for v in value):
            raise self._wrong("hosts", "List every host the connector contacts.")
        for host in value:
            if host.startswith("{"):
                setting = settings.get(host[1:-1])
                if setting is None or setting.kind != "url" or not host.endswith("}"):
                    raise self._wrong("hosts", f"{host} must name a setting of kind url.")
            elif not re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", host):
                raise self._wrong("hosts", f"'{host}' is not a host name in lower case.")
        return tuple(value)
