"""Read ``connector.toml`` and check every field of the format.

``manifest = load(folder_of_the_package)``. The size is checked first, then
the file as TOML, then the fields in a fixed order; the first that is wrong is
reported. Unknown keys are ignored.
"""

from __future__ import annotations

import tomllib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from servonaut_connector import _format
from servonaut_connector._errors import SetupError

CONTRACT = 1
CAPABILITIES = ("list", "state", "power.start", "power.stop", "power.reboot", "tools")
KINDS = ("text", "secret", "url", "choice", "list", "bool", "file")
_MAX_BYTES = 65_536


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
        with path.open("rb") as stream:
            raw = stream.read(_MAX_BYTES + 1)
        if len(raw) > _MAX_BYTES:
            raise SetupError(f"{path} is larger than {_MAX_BYTES} bytes. Make it smaller.")
        data = tomllib.loads(raw.decode("utf-8"))
    except FileNotFoundError:
        raise SetupError(
            f"There is no {path}. Put connector.toml next to the package's __init__.py."
        ) from None
    except (OSError, ValueError, RecursionError) as error:
        raise SetupError(f"{path} can't be read as TOML: {error}") from None
    return _Reader(path, data).manifest()


class _Reader:
    def __init__(self, path: Path, data: dict[str, Any]) -> None:
        self._path = path
        self._data = data

    def _wrong(self, field: str, hint: str) -> SetupError:
        return SetupError(f"{self._path}: '{field}' is missing or not right. {hint}")

    def _take(
        self, table: dict, key: str, check: Callable[[Any], bool], field: str, hint: str,
    ) -> Any:
        """``table[key]`` if it passes ``check``; an absent key is checked as None."""
        value = table.get(key)
        if not check(value):
            raise self._wrong(field, hint)
        return value

    def manifest(self) -> Manifest:
        # The order of these lines is the order in which failures are reported.
        self._contract()
        family = self._family()
        title = self._text(self._data, "title", "title", 64)
        version = self._about()
        capabilities = self._capabilities()
        self._runtime()
        settings = self._settings()
        return Manifest(
            family=family, title=title, version=version, capabilities=capabilities,
            settings=settings, tools=self._tools("tools" in capabilities),
            hosts=self._hosts(settings),
        )

    def _contract(self) -> None:
        value = self._data.get("contract")
        if type(value) is not int or value != CONTRACT:
            raise self._wrong("contract", f"This helper speaks contract {CONTRACT}.")

    def _family(self) -> str:
        identifier = self._take(
            self._data, "id", _format.is_connector_id, "id",
            'Write your publisher name, "/" and the family, for example "community/acme".',
        )
        family = identifier.partition("/")[2]
        self._take(
            self._data, "family", lambda value: value == family, "family",
            "It must be the part of 'id' after the '/'.",
        )
        if _format.is_reserved_family(family):
            raise self._wrong(
                "family", f"'{family}' is kept for the app. Use the provider's own name.",
            )
        return family

    def _about(self) -> str:
        """The fields that describe the connector; gives the version."""
        version = self._take(
            self._data, "version", _format.is_version, "version",
            'Write three numbers without leading zeros, for example "1.0.0".',
        )
        self._text(self._data, "summary", "summary", 200)
        self._take(
            self._data, "license",
            lambda v: _format.matches(v, r"[A-Za-z0-9][A-Za-z0-9.+-]{0,63}"),
            "license", 'Write one SPDX identifier, for example "MIT".',
        )
        self._take(
            self._data, "source", _format.is_link, "source",
            'Write an https address, for example "https://github.com/acme/connector".',
        )
        return version

    def _text(self, table: dict, key: str, field: str, limit: int) -> str:
        return self._take(
            table, key, lambda value: _format.is_text(value, limit), field,
            f"Write one line of 1 to {limit} characters, without two spaces in a row.",
        )

    def _capabilities(self) -> tuple[str, ...]:
        def fits(value: Any) -> bool:
            return (
                isinstance(value, list) and all(item in CAPABILITIES for item in value)
                and "list" in value and len(set(value)) == len(value)
            )

        return tuple(self._take(
            self._data, "capabilities", fits, "capabilities",
            f"Use 'list' and any of: {', '.join(CAPABILITIES[1:])}.",
        ))

    def _runtime(self) -> None:
        runtime = self._take(
            self._data, "runtime", lambda v: isinstance(v, dict), "runtime",
            "Add a [runtime] table with 'python' and 'module'.",
        )
        self._take(
            runtime, "python", lambda v: _format.matches(v, r">=3\.(?:0|[1-9][0-9]?)"),
            "runtime.python", 'Write the oldest Python, for example ">=3.11".',
        )
        self._take(
            runtime, "module", lambda v: _format.matches(v, r"[a-z][a-z0-9_]{0,63}"),
            "runtime.module", 'Write your package\'s name, for example "servonaut_acme".',
        )

    def _tables(self, key: str, maximum: int) -> list[dict]:
        value = self._data.get(key, [])
        if not (
            isinstance(value, list) and len(value) <= maximum
            and all(isinstance(item, dict) for item in value)
        ):
            raise self._wrong(key, f"Write at most {maximum} [[{key}]] tables.")
        return value

    def _settings(self) -> dict[str, Setting]:
        found: dict[str, Setting] = {}
        for number, table in enumerate(self._tables("settings", 32)):
            setting = self._setting(table, f"settings[{number}]")
            if setting.key in found or setting.env in {item.env for item in found.values()}:
                raise self._wrong("settings", f"settings[{number}]: use its own key and env.")
            found[setting.key] = setting
        return found

    def _setting(self, table: dict, where: str) -> Setting:
        def take(key: str, check: Callable[[Any], bool], hint: str) -> Any:
            return self._take(table, key, check, "settings", f"{where}.{key}: {hint}")

        def text(key: str, limit: int) -> str:
            return take(key, lambda v: _format.is_text(v, limit), f"one line, at most {limit}.")

        kind = take("kind", lambda v: v in KINDS, f"one of {', '.join(KINDS)}.")
        required = take(
            "required", lambda v: v is None or isinstance(v, bool), "true or false.",
        )
        if "help" in table:
            text("help", 200)
        key = take(
            "key", lambda v: _format.matches(v, r"[a-z][a-z0-9_]{0,31}"),
            'lower-case letters, digits and "_", for example "token".',
        )
        label = text("label", 64)
        env = take("env", _is_env_name, 'an own variable name, for example "ACME_TOKEN".')
        self._choices(table, kind, where)
        return Setting(key=key, label=label, kind=kind, env=env, required=bool(required))

    def _choices(self, table: dict, kind: str, where: str) -> None:
        """A ``choice`` setting lists its choices; no other kind may."""
        if kind != "choice":
            if "choices" in table:
                raise self._wrong("settings", f"{where}: only kind 'choice' has choices.")
            return

        def fits(value: Any) -> bool:
            return (
                isinstance(value, list) and 1 <= len(value) <= 32
                and all(_format.is_text(item, 64) for item in value)
                and len(set(value)) == len(value)
            )

        hint = f"{where}.choices: 1 to 32 different texts."
        self._take(table, "choices", fits, "settings", hint)

    def _tools(self, declares_tools: bool) -> dict[str, str]:
        found: dict[str, str] = {}

        def is_name(value: Any) -> bool:
            return (
                _format.matches(value, r"[a-z][a-z0-9_]{0,30}")
                and not value.startswith("servonaut_") and value not in found
            )

        for number, table in enumerate(self._tables("tools", 64)):
            where = f"tools[{number}]"
            name = self._take(
                table, "name", is_name, "tools",
                f'{where}.name: a name of its own, for example "resize".',
            )
            found[name] = self._take(
                table, "effect", lambda v: v in ("read", "write"),
                "tools", f'{where}.effect: "read" or "write".',
            )
        if bool(found) != declares_tools:
            raise self._wrong("tools", "Declare [[tools]] and the capability 'tools' together.")
        return found

    def _hosts(self, settings: dict[str, Setting]) -> tuple[str, ...]:
        urls = {f"{{{item.key}}}" for item in settings.values() if item.kind == "url"}

        def fits(value: Any) -> bool:
            return (
                isinstance(value, list) and 1 <= len(value) <= 32
                and all(isinstance(item, str) for item in value)
                and len(set(value)) == len(value)
                and all(item in urls or _format.is_host(item) for item in value)
            )

        return tuple(self._take(
            self._data, "hosts", fits, "hosts",
            'List every host name the connector contacts, for example ["api.acme.com"] '
            "(no IP address, no port). {key} stands for the host of a url setting.",
        ))


def _is_env_name(value: object) -> bool:
    return (
        isinstance(value, str)
        and _format.matches(value, r"[A-Z][A-Z0-9_]{0,63}")
        and value not in _format.ENV_DENIED
        and not value.startswith(_format.ENV_DENIED_PREFIXES)
    )
