"""Read and check a connector's manifest, ``connector.toml``.

Reading is only reading: nothing of the connector is imported or run, and a
link that leads out of the manifest's folder is not followed.

A manifest is checked for its size, then as TOML, then field by field in a
fixed order, and the first failure is reported. Unknown keys are ignored.
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
import sys
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Callable, Dict, FrozenSet, List, Mapping, Optional, Tuple

from servonaut.connectors import rules

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover - exercised on Python 3.10 only
    import tomli as tomllib

MANIFEST_MAX_BYTES = 65_536

TOO_LARGE = "manifest_too_large"
UNREADABLE = "manifest_unreadable"
INVALID = "manifest_invalid"

_PYTHON_RE = re.compile(r">=3\.(?:0|[1-9][0-9]?)")
#: The shape of ``[runtime] module``; an install record holds the same.
MODULE_NAME_RE = re.compile(r"[a-z][a-z0-9_]{0,63}")
_SETTING_KEY_RE = re.compile(r"[a-z][a-z0-9_]{0,31}")
_ENV_RE = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
_TOOL_NAME_RE = re.compile(r"[a-z][a-z0-9_]{0,30}")
_TOML_POSITION = re.compile(r"\(at line [0-9]+, column [0-9]+\)")


class ManifestError(ValueError):
    """A manifest that is not used.

    Attributes:
        code: ``manifest_too_large``, ``manifest_unreadable`` or
            ``manifest_invalid``.
        field: The first field that is wrong, for ``manifest_invalid``.
    """

    def __init__(self, code: str, message: str, field: Optional[str] = None) -> None:
        super().__init__(message)
        self.code = code
        self.field = field


@dataclass(frozen=True)
class Setting:
    """One thing the user sets for an account."""

    key: str
    label: str
    kind: str
    env: str
    required: bool = False
    help: str = ""
    choices: Tuple[str, ...] = ()


@dataclass(frozen=True)
class ToolDecl:
    """One agent tool the connector offers."""

    name: str
    effect: str


@dataclass(frozen=True)
class Manifest:
    """What a connector says about itself."""

    contract: int
    id: str
    family: str
    title: str
    version: str
    summary: str
    license: str
    source: str
    capabilities: FrozenSet[str]
    python_requires: str
    module: str
    settings: Tuple[Setting, ...]
    tools: Tuple[ToolDecl, ...]
    hosts: Tuple[str, ...]
    sha256: str = ""  # of the file it was read from


def load_manifest(path: Path) -> Manifest:
    """Read the manifest at *path*.

    Raises:
        ManifestError: The file can't be read or is not a valid manifest.
    """
    return parse_manifest(_read_bytes(Path(path)))


def parse_manifest(data: bytes) -> Manifest:
    """Read a manifest from its bytes.

    Raises:
        ManifestError: *data* is not a valid manifest.
    """
    manifest = _build(_parse_toml(data))
    return replace(manifest, sha256=hashlib.sha256(data).hexdigest())


def _unreadable(message: str) -> ManifestError:
    return ManifestError(UNREADABLE, message)


def _invalid(field: str) -> ManifestError:
    return ManifestError(
        INVALID, f"The field '{field}' in connector.toml is missing or wrong.", field,
    )


def _resolve_inside_folder(path: Path) -> Path:
    resolved = path.resolve(strict=True)
    if not resolved.is_relative_to(path.parent.resolve(strict=True)):
        raise _unreadable("connector.toml is a link out of its folder. Use a real file.")
    return resolved


def _read_bytes(path: Path) -> bytes:
    """At most one byte more than a manifest may have, from a regular file."""
    # Non-blocking, so that a pipe with this name can't stall the app.
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        resolved = _resolve_inside_folder(path)
        # An opener, so that the descriptor is closed when opening then fails.
        with open(resolved, "rb", opener=lambda name, _: os.open(name, flags)) as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise _unreadable("connector.toml is not a regular file.")
            return stream.read(MANIFEST_MAX_BYTES + 1)
    except (OSError, RuntimeError) as exc:
        # RuntimeError: a link loop, before Python 3.13.
        raise _unreadable(
            "connector.toml could not be read. Check that the file is there and readable."
        ) from exc


def _parse_toml(data: bytes) -> Dict[str, Any]:
    if len(data) > MANIFEST_MAX_BYTES:
        raise ManifestError(
            TOO_LARGE, f"connector.toml is larger than {MANIFEST_MAX_BYTES} bytes.",
        )
    try:
        return tomllib.loads(data.decode("utf-8"))
    except UnicodeDecodeError as exc:
        raise _unreadable("connector.toml is not UTF-8 text.") from exc
    except RecursionError as exc:
        raise _unreadable("connector.toml is nested too deeply.") from exc
    except ValueError as exc:
        # Only the position: the parser's text may quote the file.
        found = _TOML_POSITION.search(str(exc))
        where = f" {found.group()}" if found else ""
        raise _unreadable(f"connector.toml is not valid TOML{where}.") from exc


def _take(table: Mapping[str, Any], key: str, check: Callable[[Any], bool],
          field: str = "") -> Any:
    """``table[key]`` if it passes *check*; an absent key is checked as None."""
    value = table.get(key)
    if not check(value):
        raise _invalid(field or key)
    return value


def _build(data: Mapping[str, Any]) -> Manifest:
    # The order of these lines is the order in which failures are reported.
    contract = _take(data, "contract", _is_contract)
    connector_id = _take(data, "id", rules.is_connector_id)
    family = _take(data, "family", lambda value: _is_family(value, connector_id))
    title = _take(data, "title", lambda value: rules.is_text(value, 64))
    version = _take(data, "version", rules.is_version)
    summary = _take(data, "summary", lambda value: rules.is_text(value, 200))
    license_id = _take(data, "license", rules.is_license)
    source = _take(data, "source", rules.is_link)
    capabilities = frozenset(_take(data, "capabilities", _are_capabilities))
    python_requires, module = _runtime(data)
    settings = _settings(data)
    tools = _tools(data, "tools" in capabilities)
    return Manifest(
        contract=contract, id=connector_id, family=family, title=title,
        version=version, summary=summary, license=license_id, source=source,
        capabilities=capabilities, python_requires=python_requires, module=module,
        settings=settings, tools=tools, hosts=_hosts(data, settings),
    )


def _is_contract(value: object) -> bool:
    # ``True`` is an int in Python and is not the number 1 here.
    return type(value) is int and 1 <= value <= 999


def _is_family(value: object, connector_id: str) -> bool:
    family = connector_id.partition("/")[2]
    return value == family and not rules.is_reserved_family(family)


def _is_array(value: object, minimum: int, maximum: int) -> bool:
    return isinstance(value, list) and minimum <= len(value) <= maximum


def _are_different_texts(values: List[Any]) -> bool:
    return all(isinstance(item, str) for item in values) and len(set(values)) == len(values)


def _are_capabilities(value: object) -> bool:
    return (
        _is_array(value, 1, 16)
        and _are_different_texts(value)
        and "list" in value
        and rules.CAPABILITIES.issuperset(value)
    )


def _full_match(pattern: "re.Pattern[str]") -> Callable[[object], bool]:
    return lambda value: isinstance(value, str) and pattern.fullmatch(value) is not None


def _runtime(data: Mapping[str, Any]) -> Tuple[str, str]:
    runtime = _take(data, "runtime", lambda value: isinstance(value, dict))
    python_requires = _take(runtime, "python", _full_match(_PYTHON_RE), "runtime.python")
    module = _take(runtime, "module", _full_match(MODULE_NAME_RE), "runtime.module")
    return python_requires, module


def _tables(data: Mapping[str, Any], key: str, maximum: int) -> List[Dict[str, Any]]:
    """The optional array of tables *key*; absent means empty."""
    items = data.get(key, [])
    if not _is_array(items, 0, maximum) or not all(isinstance(item, dict) for item in items):
        raise _invalid(key)
    return items


def _settings(data: Mapping[str, Any]) -> Tuple[Setting, ...]:
    settings = tuple(_setting(table) for table in _tables(data, "settings", 32))
    for names in ([item.key for item in settings], [item.env for item in settings]):
        if len(set(names)) != len(names):
            raise _invalid("settings")
    return settings


def _setting(table: Mapping[str, Any]) -> Setting:
    def take(key: str, check: Callable[[Any], bool]) -> Any:
        return _take(table, key, check, "settings")

    kind = take("kind", lambda value: isinstance(value, str) and value in rules.SETTING_KINDS)
    required = table.get("required", False)
    if not isinstance(required, bool):
        raise _invalid("settings")
    help_text = take("help", lambda value: rules.is_text(value, 200)) if "help" in table else ""
    return Setting(
        key=take("key", _full_match(_SETTING_KEY_RE)),
        label=take("label", lambda value: rules.is_text(value, 64)),
        kind=kind,
        env=take("env", _is_env_name),
        required=required,
        help=help_text,
        choices=_choices(table, kind),
    )


def _is_env_name(value: object) -> bool:
    return _full_match(_ENV_RE)(value) and not rules.is_env_name_denied(value)


def _choices(table: Mapping[str, Any], kind: str) -> Tuple[str, ...]:
    """The choices of a ``choice`` setting; no other kind may have the key."""
    if kind != "choice":
        if "choices" in table:
            raise _invalid("settings")
        return ()
    values = table.get("choices")
    if not (
        _is_array(values, 1, 32)
        and all(rules.is_text(value, 64) for value in values)
        and _are_different_texts(values)
    ):
        raise _invalid("settings")
    return tuple(values)


def _tools(data: Mapping[str, Any], declares_tools: bool) -> Tuple[ToolDecl, ...]:
    tools = tuple(_tool(table) for table in _tables(data, "tools", 64))
    if len({tool.name for tool in tools}) != len(tools) or bool(tools) != declares_tools:
        raise _invalid("tools")
    return tools


def _tool(table: Mapping[str, Any]) -> ToolDecl:
    name = _take(table, "name", _full_match(_TOOL_NAME_RE), "tools")
    if name.startswith(rules.RESERVED_TOOL_PREFIX):
        raise _invalid("tools")
    effect = _take(
        table, "effect",
        lambda value: isinstance(value, str) and value in rules.TOOL_EFFECTS, "tools",
    )
    return ToolDecl(name=name, effect=effect)


def _hosts(data: Mapping[str, Any], settings: Tuple[Setting, ...]) -> Tuple[str, ...]:
    """Host names, or ``{key}`` for the host of a ``url`` setting."""
    placeholders = {f"{{{item.key}}}" for item in settings if item.kind == "url"}
    values = data.get("hosts")
    if not (
        _is_array(values, 1, 32)
        and _are_different_texts(values)
        and all(value in placeholders or rules.is_host(value) for value in values)
    ):
        raise _invalid("hosts")
    return tuple(values)
