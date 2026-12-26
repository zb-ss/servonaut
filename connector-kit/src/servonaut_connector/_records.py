"""One server, as the contract knows it."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, fields
from typing import Any

from servonaut_connector._errors import SetupError
from servonaut_connector._format import _FORBIDDEN
from servonaut_connector._scrub import Scrubber

STATES = ("running", "stopped", "pending", "shutting-down", "terminated", "unknown")
STATE_RULE = (
    f"state must be one of {', '.join(STATES)}. "
    "Translate the provider's word with connector.states({...})."
)
_CUT = {"name": 255, "type": 128, "region": 128}
_ID_MAX = 512
_MAX_TAGS = 100
_TAG_KEY_MAX = 512
_TAG_VALUE_MAX = 1024
_OPTIONAL_TEXT = ("type", "region", "public_ip", "private_ip", "hostname", "ssh_username")
# An id is put into request paths, so nothing that could change the path, and
# nothing the app refuses as invisible.
_INVISIBLE = "".join(f"\\U{low:08x}-\\U{high:08x}" for low, high in _FORBIDDEN)
_UNSAFE_IN_ID = re.compile(rf"[\x20?#\\{_INVISIBLE}]|%2[eEfF]")
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_HOSTNAME = re.compile(rf"{_LABEL}(?:\.{_LABEL})*\.?")
_HOSTNAME_MAX = 253
_SSH_USERNAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}")


def _is_ip(value: str) -> bool:
    if "%" in value:  # a zone id may hold anything and means nothing elsewhere
        return False
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _is_hostname(value: str) -> bool:
    return len(value) <= _HOSTNAME_MAX and _HOSTNAME.fullmatch(value) is not None


# The fields that are left out when they don't fit: name, test, what is wrong.
_RULES: tuple[tuple[str, Callable[[Any], bool], str], ...] = (
    ("public_ip", _is_ip, "is not an IP address"),
    ("private_ip", _is_ip, "is not an IP address"),
    ("hostname", _is_hostname, "is not a host name"),
    ("ssh_username", lambda v: _SSH_USERNAME.fullmatch(v) is not None, "is not a user name"),
    ("ssh_port", lambda v: 1 <= v <= 65535, "is not a port from 1 to 65535"),
)


@dataclass(frozen=True)
class Fault:
    """One value of a server that can't be sent as it is."""

    field: str
    problem: str
    value: Any


def id_problem(value: str) -> str | None:
    """Why ``value`` can't be used as a server's id; ``None`` when it can.

    One rule for the listing, for state reads and for power actions.
    """
    if not value:
        return "is empty"
    if len(value) > _ID_MAX:
        return f"is longer than {_ID_MAX} characters"
    if _UNSAFE_IN_ID.search(value) or any(part in (".", "..") for part in value.split("/")):
        return (
            "holds a space, '?', '#', '\\', an encoded dot or slash, a '.' or '..' part "
            "or an invisible or control character; encode the id"
        )
    return None


@dataclass(frozen=True, kw_only=True)
class Server:
    """One server of the account. ``id`` is the provider's permanent id.

    ``Server(id=str(item["id"]), name=item["name"], state="running")``

    A wrong type is an error at once. A wrong value doesn't cost the listing:
    an address, host name, port or user name that doesn't fit is left out, a
    long ``name``, ``type`` or ``region`` is cut, and a server whose id can't
    be used is left out and the listing is reported as incomplete. In your
    tests (the ``kit`` fixture) each of these is an error.
    """

    id: str
    name: str = ""
    state: str = "unknown"
    type: str | None = None
    region: str | None = None
    public_ip: str | None = None
    private_ip: str | None = None
    hostname: str | None = None
    ssh_username: str | None = None
    ssh_port: int | None = None
    tags: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.id, str):
            raise SetupError("Server: id must be text. Write str(...).")
        if self.name is None:
            object.__setattr__(self, "name", "")
        self._check_texts()
        if self.state not in STATES:
            raise SetupError(f"Server: {STATE_RULE}")
        if self.ssh_port is not None and type(self.ssh_port) is not int:
            raise SetupError("Server: ssh_port must be a whole number.")
        self._check_tags()

    def _check_texts(self) -> None:
        for key in ("name", *_OPTIONAL_TEXT):
            value = getattr(self, key)
            if value is not None and not isinstance(value, str):
                raise SetupError(f"Server: {key} must be text, not {type(value).__name__}.")

    def _check_tags(self) -> None:
        tags = {} if self.tags is None else self.tags
        if not isinstance(tags, Mapping):
            raise SetupError("Server: tags must be a table of text to text.")
        tags = {key: "" if value is None else value for key, value in tags.items()}
        if not all(isinstance(k, str) and isinstance(v, str) for k, v in tags.items()):
            raise SetupError("Server: tags must be a table of text to text.")
        object.__setattr__(self, "tags", tags)

    def _record(self, secrets: Scrubber) -> tuple[dict | None, list[Fault]]:
        """The fields to send, within the contract and without secrets.

        ``None`` instead of the fields when the server must be left out. The
        list names every value that was left out or cut.
        """
        problem = id_problem(self.id)
        if problem:
            return None, [Fault("id", problem, self.id)]
        values = {item.name: getattr(self, item.name) for item in fields(self)}
        values = {key: value for key, value in values.items() if _is_given(key, value)}
        values = secrets.data(values)
        if values["id"] != self.id:
            return None, [Fault("id", "holds a secret value", values["id"])]
        faults = _drop_wrong(values) + _cut_long(values)
        if "tags" in values:
            fitting = [
                (key, value) for key, value in values["tags"].items()
                if len(key) <= _TAG_KEY_MAX and len(value) <= _TAG_VALUE_MAX
            ]
            values["tags"] = dict(fitting[:_MAX_TAGS])
        return values, faults


def _is_given(key: str, value: Any) -> bool:
    """Providers often send ``""`` where they have nothing to say."""
    if value is None or value == {}:
        return False
    return not (value == "" and key in _OPTIONAL_TEXT)


def _drop_wrong(values: dict) -> list[Fault]:
    faults = []
    for key, fits, problem in _RULES:
        if key in values and not fits(values[key]):
            faults.append(Fault(key, problem, values.pop(key)))
    return faults


def _cut_long(values: dict) -> list[Fault]:
    faults = []
    for key, limit in _CUT.items():
        if len(values.get(key, "")) > limit:
            faults.append(Fault(key, f"is longer than {limit} characters", values[key]))
            values[key] = values[key][:limit]
    return faults
