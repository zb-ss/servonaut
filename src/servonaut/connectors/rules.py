"""The fixed rules of connector format v1 that more than one reader needs.

The manifest reader, the reader of the signed connector index and the check of
a provider's title have to agree, so the characters a text may not hold, the
reserved names and the shapes of the shared fields are written down here once.
They are part of the format and are not settings.

This module imports the standard library only, so that any layer can use it.
"""

from __future__ import annotations

import re
from typing import FrozenSet, Iterable, Sequence, Tuple
from urllib.parse import urlsplit

# Code points no text may hold: controls, direction marks, invisible
# characters, every space but U+0020, surrogates, private use and
# non-characters. Fixed numbers, so that every program gives the same answer
# whatever Unicode version it knows.
_FORBIDDEN_RANGES: Tuple[Tuple[int, int], ...] = (
    (0x0000, 0x001F), (0x007F, 0x00A0), (0x00AD, 0x00AD), (0x034F, 0x034F),
    (0x061C, 0x061C), (0x115F, 0x1160), (0x1680, 0x1680), (0x17B4, 0x17B5),
    (0x180B, 0x180F), (0x2000, 0x200F), (0x2028, 0x202F), (0x205F, 0x206F),
    (0x2800, 0x2800), (0x3000, 0x3000), (0x3164, 0x3164), (0xD800, 0xF8FF),
    (0xFDD0, 0xFDEF), (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF), (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFFF), (0x13430, 0x1343F), (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A), (0xE0000, 0xE0FFF), (0xF0000, 0x10FFFF),
    # The last two code points of every other plane.
    *((plane + 0xFFFE, plane + 0xFFFF) for plane in range(0x10000, 0xF0000, 0x10000)),
)


def _character_class(ranges: Tuple[Tuple[int, int], ...], keep: str = "") -> str:
    """A pattern for one code point of *ranges* that is not in *keep*."""
    parts = "".join(f"\\U{low:08x}-\\U{high:08x}" for low, high in ranges)
    exception = f"(?![{re.escape(keep)}])" if keep else ""
    return f"{exception}[{parts}]"


#: One code point that a single line of text may not hold.
FORBIDDEN_IN_TEXT = re.compile(_character_class(_FORBIDDEN_RANGES))
#: The same for text of several lines, which may hold line feeds.
FORBIDDEN_IN_LINES = re.compile(_character_class(_FORBIDDEN_RANGES, keep="\n"))

#: Families no connector may take: providers and words of the app, then the
#: first word of every agent tool built into the app.
RESERVED_FAMILIES: FrozenSet[str] = frozenset((
    "aws", "ec2", "amazon", "ovh", "ovhcloud", "hetzner", "hetzner-robot",
    "custom", "shared", "team", "servonaut", "unknown", "all", "i", "vps",
    "gcp", "azure",
    "api", "auth", "block", "build", "check", "cloudtrail", "cloudwatch",
    "connector", "connectors", "db", "describe", "disk", "docker", "enrich",
    "fleet", "get", "ip", "journal", "list", "mcp", "pending", "rds", "recall",
    "refresh", "relay", "remember", "run", "s3", "security", "server",
    "service", "tls", "transfer", "waf", "web", "whoami",
))

CAPABILITIES: FrozenSet[str] = frozenset(
    ("list", "state", "power.start", "power.stop", "power.reboot", "tools")
)
SETTING_KINDS: FrozenSet[str] = frozenset(
    ("text", "secret", "url", "choice", "list", "bool", "file")
)
TOOL_EFFECTS: FrozenSet[str] = frozenset(("read", "write"))
#: A connector tool can't look like one of the calls every connector answers.
RESERVED_TOOL_PREFIX = "servonaut_"
#: The longest tool name an agent is offered. Some model APIs refuse a request
#: with a name over 64 characters, and clients put their own prefix before it,
#: so one long name would break every tool of a session.
AGENT_TOOL_NAME_MAX = 48

#: Environment names a setting can't be passed as: the app sets or copies them,
#: or they change how the process is loaded.
ENV_DENIED: FrozenSet[str] = frozenset((
    "PATH", "HOME", "USER", "USERNAME", "LOGNAME", "SHELL", "TERM", "LANG",
    "LANGUAGE", "TMPDIR", "TEMP", "TMP", "HTTP_PROXY", "HTTPS_PROXY",
    "ALL_PROXY", "NO_PROXY", "SSH_AUTH_SOCK", "SYSTEMROOT", "SYSTEMDRIVE",
    "WINDIR", "COMSPEC", "PATHEXT", "USERPROFILE", "APPDATA", "LOCALAPPDATA",
    "PROGRAMDATA", "HOMEDRIVE", "HOMEPATH",
))
ENV_DENIED_PREFIXES: Tuple[str, ...] = (
    "LC_", "LD_", "DYLD_", "PYTHON", "SERVONAUT_", "SSL_",
)

# Patterns are matched against the whole value (``fullmatch``), and name their
# digits and letters: ``\d`` would also match digits of other scripts.
_NAME = r"[a-z0-9]+(?:-[a-z0-9]+)*"
_NAME_RE = re.compile(_NAME)
_NAME_MAX = 32
_NUMBER = r"(?:0|[1-9][0-9]{0,5})"
_VERSION_RE = re.compile(rf"{_NUMBER}\.{_NUMBER}\.{_NUMBER}")
_LICENSE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+-]{0,63}")
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
# At least two labels; the last starts with a letter, so no IP address.
_HOST = rf"(?:{_LABEL}\.)+(?=[a-z]){_LABEL}"
_HOST_RE = re.compile(_HOST)
_HOST_MAX = 253
_LINK_RE = re.compile(rf"https://(?P<host>{_HOST})(?P<path>(?:/[A-Za-z0-9._~-]+)*)")
_LINK_MAX = 200
#: A wheel's one top-level package, ``[runtime] module`` in a manifest.
MODULE_NAME_RE = re.compile(r"[a-z][a-z0-9_]{0,63}")
#: Names Windows opens as devices, also with an ending.
WINDOWS_DEVICE_NAMES = frozenset(
    ("con", "prn", "aux", "nul", "conin$", "conout$", "clock$")
    # Windows counts the superscript digits one to three as digits here.
    + tuple(f"{port}{number}" for port in ("com", "lpt") for number in "0123456789\u00b9\u00b2\u00b3")
)
#: Where an installed connector came from: a developer's folder, which nobody
#: reviewed, or the signed list.
ORIGIN_FOLDER = "folder"
ORIGIN_INDEX = "index"
_SETTING_KEY_RE = re.compile(r"[a-z][a-z0-9_]{0,31}")
_TOOL_NAME_RE = re.compile(r"[a-z][a-z0-9_]{0,30}")


def is_text(value: object, max_length: int) -> bool:
    """Whether *value* is a single line of 1 to *max_length* code points."""
    return (
        isinstance(value, str)
        and 0 < len(value) <= max_length
        and not FORBIDDEN_IN_TEXT.search(value)
        and value == value.strip(" ")
        and "  " not in value
    )


def is_lines(value: object, max_length: int) -> bool:
    """Like :func:`is_text`, for text that may have several lines."""
    return (
        isinstance(value, str)
        and 0 < len(value) <= max_length
        and not FORBIDDEN_IN_LINES.search(value)
        and value == value.strip(" \n")
    )


def is_name(value: object) -> bool:
    """Whether *value* can be a publisher or a family."""
    return (
        isinstance(value, str)
        and len(value) <= _NAME_MAX
        and _NAME_RE.fullmatch(value) is not None
    )


def is_connector_id(value: object) -> bool:
    """Whether *value* is ``<publisher>/<family>``."""
    if not isinstance(value, str):
        return False
    publisher, slash, family = value.partition("/")
    return bool(slash) and is_name(publisher) and is_name(family)


def is_reserved_family(family: str) -> bool:
    """Whether *family* is a reserved name, or one followed by ``-`` and more."""
    return family in RESERVED_FAMILIES or any(
        family.startswith(f"{name}-") for name in RESERVED_FAMILIES
    )


def is_version(value: object) -> bool:
    """Whether *value* is ``N.N.N``."""
    return isinstance(value, str) and _VERSION_RE.fullmatch(value) is not None


def is_license(value: object) -> bool:
    """Whether *value* looks like one SPDX identifier."""
    return isinstance(value, str) and _LICENSE_RE.fullmatch(value) is not None


def is_host(value: object) -> bool:
    """Whether *value* is a lower-case host name of at least two labels."""
    return (
        isinstance(value, str)
        and len(value) <= _HOST_MAX
        and _HOST_RE.fullmatch(value) is not None
    )


def is_link(value: object) -> bool:
    """Whether *value* is a plain ``https`` address without query or user."""
    if not isinstance(value, str) or len(value) > _LINK_MAX:
        return False
    found = _LINK_RE.fullmatch(value)
    if found is None or not is_host(found["host"]):
        return False
    return not {".", ".."} & set(found["path"].split("/"))


def is_url(value: object) -> bool:
    """Whether *value* is an ``https`` or ``http`` address with a host.

    What a person enters for a ``url`` setting. Plain ``http`` is let through:
    a provider's API may run in the user's own network.
    """
    if not isinstance(value, str) or not value.isprintable() or " " in value:
        return False
    try:
        parts = urlsplit(value)
        parts.port  # raises for one that is no number
    except ValueError:
        return False
    return parts.scheme in ("https", "http") and bool(parts.hostname)


def is_setting_key(value: object) -> bool:
    """Whether *value* can be the key of a setting."""
    return isinstance(value, str) and _SETTING_KEY_RE.fullmatch(value) is not None


def is_tool_name(value: object) -> bool:
    """Whether *value* can name a tool of a connector's own."""
    return (
        isinstance(value, str)
        and _TOOL_NAME_RE.fullmatch(value) is not None
        and not value.startswith(RESERVED_TOOL_PREFIX)
    )


def are_different_texts(values: Sequence[object]) -> bool:
    """Whether *values* holds texts only, each of them once."""
    return all(isinstance(item, str) for item in values) and len(set(values)) == len(values)


def are_capabilities(value: object) -> bool:
    """Whether *value* is a list of known capabilities with ``list`` among them."""
    return (
        isinstance(value, list)
        and 1 <= len(value) <= 16
        and are_different_texts(value)
        and "list" in value
        and CAPABILITIES.issuperset(value)
    )


def are_hosts(value: object, url_keys: Iterable[str]) -> bool:
    """Whether *value* names hosts, or ``{key}`` for one of the *url_keys*."""
    placeholders = {f"{{{key}}}" for key in url_keys}
    return (
        isinstance(value, list)
        and 1 <= len(value) <= 32
        and are_different_texts(value)
        and all(item in placeholders or is_host(item) for item in value)
    )


def is_env_name_denied(name: str) -> bool:
    """Whether a setting can't be passed as the variable *name*."""
    return name in ENV_DENIED or name.startswith(ENV_DENIED_PREFIXES)
