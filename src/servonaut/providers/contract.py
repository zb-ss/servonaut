"""The provider contract: what a provider backend returns and may be asked.

A backend serves one account. It lists servers and, where its provider allows,
reads a server's state and starts, stops or reboots it. Caching, the fallback
to cached rows and account tagging are not its job (see
:mod:`servonaut.providers.cached`).

Records come from code this app did not write, so every field is checked and
cleaned (:func:`validate_listing`) before anything is shown or saved. A record
that does not fit is left out and reported; it never breaks the listing.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Mapping, Optional, Protocol, Tuple

from servonaut.providers.descriptors import FAMILY_MAX_LENGTH, FAMILY_RE
from servonaut.utils.invisible_text import visible_text

__all__ = [
    "CONTRACT_VERSION",
    "FAMILY_MAX_LENGTH",
    "FAMILY_RE",
    "SERVER_ID_RE",
    "SERVER_STATES",
    "ErrorCode",
    "ListingProblem",
    "PowerAction",
    "ProviderBackend",
    "ProviderError",
    "RecordProblem",
    "ServerListing",
    "ServerRecord",
    "check_listing",
    "clean_text",
    "server_id",
    "validate_listing",
    "validate_record",
]

CONTRACT_VERSION = 1
SERVER_ID_RE = r"^[A-Za-z0-9][A-Za-z0-9._-]*$"
SERVER_STATES = ("running", "stopped", "pending", "shutting-down", "terminated", "unknown")

# Limits of the contract itself, not settings.
_SERVER_ID_MAX_LENGTH = 128
_NATIVE_ID_MAX_LENGTH = 512
_NAME_MAX_LENGTH = 255
_SHORT_TEXT_MAX_LENGTH = 128
_HOSTNAME_MAX_LENGTH = 253
_MAX_TAGS = 100
_TAG_KEY_MAX_LENGTH = 512
_TAG_VALUE_MAX_LENGTH = 1024
_HASH_LENGTH = 32

_HOSTNAME_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_HOSTNAME_RE = re.compile(rf"{_HOSTNAME_LABEL}(?:\.{_HOSTNAME_LABEL})*\.?")
_SSH_USERNAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}")
# Controls a terminal acts on, bidirectional controls that reorder what is
# shown, and lone surrogates, which cannot be written out at all.
_UNSAFE_RE = re.compile(
    "[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\ud800-\udfff]"
)


class PowerAction(str, Enum):
    START = "start"
    STOP = "stop"
    REBOOT = "reboot"


class ErrorCode(str, Enum):
    AUTH_FAILED = "auth_failed"
    PERMISSION_DENIED = "permission_denied"
    RATE_LIMITED = "rate_limited"
    NOT_FOUND = "not_found"
    CONFLICT = "conflict"
    INVALID_SETTINGS = "invalid_settings"
    UNSUPPORTED = "unsupported"
    PROVIDER_UNAVAILABLE = "provider_unavailable"
    INTERNAL = "internal"


class ProviderError(Exception):
    """A provider call that failed, with a short message for people."""

    def __init__(
        self, code: ErrorCode, message: str, *, retry_after_seconds: Optional[float] = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.retry_after_seconds = retry_after_seconds


class RecordProblem(ValueError):
    """Why one server record cannot be used."""


@dataclass(frozen=True)
class ServerRecord:
    """One server as a backend reports it; ``id`` is the provider's own."""

    id: str
    name: str
    state: str
    type: str = ""
    region: str = ""
    public_ip: Optional[str] = None
    private_ip: Optional[str] = None
    hostname: Optional[str] = None
    ssh_username: Optional[str] = None
    ssh_port: Optional[int] = None
    tags: Mapping[str, str] = field(default_factory=dict)

    @classmethod
    def from_mapping(cls, data: Any) -> "ServerRecord":
        """A record from plain data, such as a decoded reply.

        Fields this version does not know are ignored. Nothing is checked
        here and nothing raises: a missing or wrong value stays in the record
        for :func:`validate_listing` to report and leave out.
        """
        values: Mapping[str, Any] = data if isinstance(data, Mapping) else {}
        optional = {
            name: values[name]
            for name in (
                "type", "region", "public_ip", "private_ip", "hostname",
                "ssh_username", "ssh_port", "tags",
            )
            # An explicit null means the same as an absent field.
            if values.get(name) is not None
        }
        return cls(
            id=values.get("id"), name=values.get("name"), state=values.get("state"),
            **optional,
        )


@dataclass(frozen=True)
class ListingProblem:
    """Something a listing could not report; *scope* says what (may be empty)."""

    scope: str
    code: ErrorCode
    message: str


@dataclass(frozen=True)
class ServerListing:
    servers: Tuple[ServerRecord, ...]
    # False when some part of the account was not listed. A listing that
    # failed altogether is raised as ProviderError instead.
    complete: bool
    problems: Tuple[ListingProblem, ...] = ()


class ProviderBackend(Protocol):
    """One account of one provider. A backend bounds its own calls in time."""

    async def list_servers(self) -> ServerListing: ...

    async def server_state(self, native_id: str) -> str: ...

    async def power(self, native_id: str, action: PowerAction) -> None: ...


def clean_text(text: str) -> str:
    """*text* without control and invisible characters.

    Two names that look the same must compare the same.
    """
    return visible_text(_UNSAFE_RE.sub("", text))


def server_id(family: str, native_id: str) -> str:
    """The app-wide id of a server: ``<family>-<native id>``.

    A native id that cannot appear in a server id (too long, or with other
    characters) is replaced by a hash of it.
    """
    candidate = f"{family}-{native_id}"
    if (
        len(candidate) <= _SERVER_ID_MAX_LENGTH
        and re.fullmatch(SERVER_ID_RE, candidate)
        and ".." not in candidate
    ):
        return candidate
    digest = hashlib.sha256(native_id.encode("utf-8")).hexdigest()[:_HASH_LENGTH]
    return f"{family}-x{digest}"


def validate_record(record: ServerRecord) -> ServerRecord:
    """A checked and cleaned copy of *record*.

    Raises:
        RecordProblem: A field does not fit the contract.
    """
    if not isinstance(record, ServerRecord):
        raise RecordProblem("An entry that is not a server record is not listed.")
    # The native id is used in API calls, so it is refused rather than cleaned.
    native = record.id
    if not (
        isinstance(native, str)
        and 0 < len(native) <= _NATIVE_ID_MAX_LENGTH
        and not _UNSAFE_RE.search(native)
    ):
        raise RecordProblem("A server with an invalid id is not listed.")
    state = _text(record.state, "state", _SHORT_TEXT_MAX_LENGTH)
    if state not in SERVER_STATES:
        raise _invalid("state")
    return ServerRecord(
        id=native,
        # Blanks at either end cannot be seen, so they cannot tell two names apart.
        name=_text(record.name, "name", _NAME_MAX_LENGTH).strip(),
        state=state,
        type=_text(record.type, "type", _SHORT_TEXT_MAX_LENGTH),
        region=_text(record.region, "region", _SHORT_TEXT_MAX_LENGTH),
        public_ip=_ip_address(record.public_ip, "public_ip"),
        private_ip=_ip_address(record.private_ip, "private_ip"),
        hostname=_matching(record.hostname, "hostname", _HOSTNAME_RE, _HOSTNAME_MAX_LENGTH),
        ssh_username=_matching(record.ssh_username, "ssh_username", _SSH_USERNAME_RE),
        ssh_port=_port(record.ssh_port),
        tags=_tags(record.tags),
    )


def validate_listing(family: str, listing: ServerListing) -> ServerListing:
    """*listing* with every record checked; bad ones are reported instead.

    Leaving a record out does not make the listing incomplete. Its problem
    does not name it: the id of a server that is not listed is unknown to
    whatever hides server ids. Two ids that differ only in case are both kept
    and reported.

    Raises:
        ProviderError: The backend did not return a listing at all.
    """
    return check_listing(family, listing)[0]


def check_listing(
    family: str, listing: ServerListing,
) -> Tuple[ServerListing, Tuple[ListingProblem, ...]]:
    """:func:`validate_listing`, plus the problem of every record it rejected.

    A repeated entry is not one of those: its server is still listed.

    Raises:
        ProviderError: See :func:`validate_listing`.
    """
    if not isinstance(listing, ServerListing) or not isinstance(listing.servers, (tuple, list)):
        raise ProviderError(ErrorCode.INTERNAL, "The provider did not return a server list.")
    problems = _checked_problems(listing.problems)
    servers: List[ServerRecord] = []
    rejected: List[ListingProblem] = []
    # Lower-cased server id -> the server ids listed under it.
    seen: Dict[str, List[str]] = {}
    for entry in listing.servers:
        try:
            record = validate_record(entry)
        except RecordProblem as exc:
            rejected.append(ListingProblem("", ErrorCode.INTERNAL, str(exc)))
            problems.append(rejected[-1])
            continue
        full_id = server_id(family, record.id)
        alike = seen.setdefault(full_id.lower(), [])
        if full_id in alike:
            problems.append(ListingProblem(
                record.id, ErrorCode.CONFLICT,
                "Listed more than once; only the first entry is kept.",
            ))
            continue
        if alike:
            problems.append(ListingProblem(
                record.id, ErrorCode.CONFLICT,
                "Its server id differs from {other} only in case.".format(other=alike[0]),
            ))
        alike.append(full_id)
        servers.append(record)
    # Anything but a plain True is treated as incomplete: the cache stays.
    checked = ServerListing(tuple(servers), listing.complete is True, tuple(problems))
    return checked, tuple(rejected)


# ---------------------------------------------------------------------------
# Field rules
# ---------------------------------------------------------------------------


def _invalid(name: str) -> RecordProblem:
    return RecordProblem("Not listed because its {field} is not valid.".format(field=name))


def _text(value: Any, name: str, limit: int) -> str:
    if not isinstance(value, str):
        raise _invalid(name)
    text = clean_text(value)
    if len(text) > limit:
        raise _invalid(name)
    return text


def _optional_text(value: Any, name: str, limit: int) -> Optional[str]:
    """Like :func:`_text`; None and an empty string mean no value."""
    if value is None:
        return None
    return _text(value, name, limit) or None


def _matching(
    value: Any, name: str, pattern: "re.Pattern[str]", limit: int = _SHORT_TEXT_MAX_LENGTH,
) -> Optional[str]:
    text = _optional_text(value, name, limit)
    if text is not None and not pattern.fullmatch(text):
        raise _invalid(name)
    return text


def _ip_address(value: Any, name: str) -> Optional[str]:
    text = _optional_text(value, name, _SHORT_TEXT_MAX_LENGTH)
    if text is None:
        return None
    # A zone id may hold any text and means nothing outside one machine.
    if "%" in text:
        raise _invalid(name)
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        raise _invalid(name) from None


def _port(value: Any) -> Optional[int]:
    if value is None:
        return None
    if type(value) is not int or not 1 <= value <= 65535:
        raise _invalid("ssh_port")
    return value


def _tags(value: Any) -> Dict[str, str]:
    """The tags within the limits; a tag beyond one never costs the server."""
    if not isinstance(value, Mapping):
        raise _invalid("tags")
    tags: Dict[str, str] = {}
    for key, text in value.items():
        if not isinstance(key, str) or not isinstance(text, str):
            raise _invalid("tags")
        key, text = clean_text(key), clean_text(text)
        if (
            len(tags) < _MAX_TAGS
            and len(key) <= _TAG_KEY_MAX_LENGTH
            and len(text) <= _TAG_VALUE_MAX_LENGTH
        ):
            tags[key] = text
    return tags


def _checked_problems(problems: Any) -> List[ListingProblem]:
    """The backend's own problems, cleaned; anything else is dropped."""
    if not isinstance(problems, (tuple, list)):
        return []
    checked: List[ListingProblem] = []
    for problem in problems:
        if not isinstance(problem, ListingProblem):
            continue
        try:
            code = ErrorCode(problem.code)
        except ValueError:
            code = ErrorCode.INTERNAL
        scope = problem.scope if isinstance(problem.scope, str) else ""
        message = problem.message if isinstance(problem.message, str) else ""
        checked.append(ListingProblem(clean_text(scope), code, clean_text(message)))
    return checked
