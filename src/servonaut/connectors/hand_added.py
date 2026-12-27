"""Servers added by hand that a connector lists too.

Recognises such pairs, and says which hand-added servers a listing leaves out
because the user hid them. Nothing here reads a file, resolves a name or
writes a setting.

The rows are a connector's, so nothing in them is trusted: a value of the
wrong kind or size is skipped, and the work grows only with the number of rows.

Hidden means left out of what a listing shows, never gone: a lookup must go
through every row.
"""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Callable, Dict, FrozenSet, List, Mapping, Optional, Sequence, Set, Tuple

from servonaut.connectors import rules

if TYPE_CHECKING:
    from servonaut.config.schema import ConnectorsConfig

Row = Mapping[str, Any]

_DEFAULT_SSH_PORT = 22
_PORT_MAX = 65_535
# The longest values the provider contract lets a listed server carry.
_HOST_MAX = 253
_NAME_MAX = 255
_USERNAME_MAX = 64
_ID_MAX = 512
_ADDRESS_FIELDS = ("public_ip", "private_ip", "hostname")
# Endings of names that mean another machine in every network (reserved or
# customary for private use).
_LOCAL_SUFFIXES = (".local", ".localhost", ".localdomain", ".internal", ".lan", ".home.arpa")


@dataclass(frozen=True)
class Pair:
    """A hand-added server and a connector's server that look like one machine.

    ``row_name`` and ``row_username`` are the connector's words: show them as
    literal text.

    Attributes:
        name: Name of the hand-added server.
        family: The connector's family.
        server_id: App-wide id of the connector's server.
        address: Host of the hand-added server, as the user wrote it.
        matched: Which field of the connector's server holds that address.
        port: The SSH port both use.
        username: User name of the hand-added server.
        row_name: Name the connector gives the server.
        row_username: User name the connector suggests, or an empty text.
    """

    name: str
    family: str
    server_id: str
    address: str
    matched: str
    port: int
    username: str
    row_name: str
    row_username: str

    @property
    def differences(self) -> Tuple[str, ...]:
        """What to look at before hiding: ``name``, ``username``.

        The port is never one of them: servers on different ports are no pair.
        """
        found = []
        if _folded(self.name) != _folded(self.row_name):
            found.append("name")
        if self.row_username and self.row_username != self.username:
            found.append("username")
        return tuple(found)


def dismissed_key(name: str, family: str, server_id: str) -> str:
    """One pair as one text, for ``dismissed_matches``.

    A JSON list: whatever a name holds is quoted, so no name can pass for the
    end of one part and the start of the next, as it could with a separator.
    """
    return json.dumps([name, family, server_id], separators=(",", ":"))


def dismissed_parts(key: str) -> Optional[Tuple[str, str, str]]:
    """``(name, family, server_id)`` of :func:`dismissed_key`, or None."""
    try:
        parts = json.loads(key)
    except (ValueError, TypeError, RecursionError):
        return None
    if not isinstance(parts, list) or len(parts) != 3:
        return None
    if not all(isinstance(part, str) for part in parts):
        return None
    return parts[0], parts[1], parts[2]


def _text(value: Any, longest: int) -> str:
    return value if isinstance(value, str) and len(value) <= longest else ""


def _folded(value: Any) -> str:
    # Not ``casefold``: it makes different names equal (a sharp s and "ss").
    return _text(value, _NAME_MAX).strip().lower()


def _is_local_name(name: str) -> bool:
    """Whether the host name *name* can mean another machine elsewhere."""
    last = name.rsplit(".", 1)[-1]
    # A last label of digits is a short or odd way to write an address.
    return "." not in name or last.isdigit() or name.endswith(_LOCAL_SUFFIXES)


def _address(value: Any) -> Optional[Tuple[str, bool]]:
    """``(comparable form, is private)`` of a host or address; None for none."""
    text = _text(value, _HOST_MAX).strip()
    text = text[:-1] if text.endswith(".") else text
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    if not text:
        return None
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        name = text.lower()
        return name, _is_local_name(name)
    address = getattr(address, "ipv4_mapped", None) or address
    if address.is_unspecified:
        return None
    # Not ``is_private``: shared ranges (100.64/10) repeat between networks too.
    return str(address), not address.is_global


def _port(value: Any) -> Optional[int]:
    """The SSH port a row means; None when it holds no port."""
    if value is None:
        return _DEFAULT_SSH_PORT
    if isinstance(value, str) and len(value) <= 5 and value.isdecimal():
        value = int(value)
    return value if type(value) is int and 0 < value <= _PORT_MAX else None


def _families(section: Any) -> FrozenSet[str]:
    """The connector families that are switched on."""
    providers = getattr(section, "providers", None)
    if getattr(section, "enabled", None) is not True or not isinstance(providers, list):
        return frozenset()
    return frozenset(
        item.family for item in providers
        if item.enabled and item.family and not rules.is_reserved_family(item.family)
    )


def _is_own_custom(row: Row) -> bool:
    """A server added by hand on this computer, not a team's copy of one."""
    return row.get("is_custom") is True and row.get("is_shared") is not True


def _connector_key(row: Row, families: FrozenSet[str]) -> Optional[Tuple[str, str]]:
    """``(family, server id)`` of a connector's row; None for any other row."""
    family, server_id = row.get("provider"), _text(row.get("id"), _ID_MAX)
    if row.get("is_custom") or row.get("is_shared") or not server_id:
        return None
    return (family, server_id) if isinstance(family, str) and family in families else None


def _row_addresses(row: Row) -> Dict[str, Tuple[str, bool]]:
    """``{address: (field, is private)}`` of a connector's row."""
    found: Dict[str, Tuple[str, bool]] = {}
    for field in _ADDRESS_FIELDS:
        address = _address(row.get(field))
        if address is not None:
            found.setdefault(address[0], (field, address[1]))
    return found


def _matched_field(custom: Row, row: Row) -> Optional[str]:
    """The field of *row* that makes it the same server as *custom*, or None."""
    own = _address(custom.get("public_ip"))
    port = _port(custom.get("port"))
    if own is None or port is None or port != _port(row.get("port")):
        return None
    match = _row_addresses(row).get(own[0])
    if match is None:
        return None
    name = _folded(custom.get("name"))
    if own[1] and (not name or name != _folded(row.get("name"))):
        return None
    return match[0]


def hidden_custom_ids(rows: Sequence[Row], section: "ConnectorsConfig") -> Set[str]:
    """The ids of :func:`hidden_twins`."""
    return set(hidden_twins(rows, section))


def hidden_twins(rows: Sequence[Row], section: "ConnectorsConfig") -> Dict[str, str]:
    """``{hand-added id: id of the connector's server listed in its place}``.

    The keys are the ids of the hand-added servers in *rows* that a listing leaves out.

    One is left out only while the connector's server it was hidden for is in
    *rows* too, its connector is switched on, and the two still match. A
    hand-added server that changed, or a connector's server that now is
    another machine, is shown again.
    """
    entries = getattr(section, "hidden_custom_servers", None)
    families = _families(section)
    if not isinstance(entries, list) or not entries or not families:
        return {}
    hidden: Dict[str, List[Tuple[str, str]]] = {}
    for entry in entries:
        hidden.setdefault(entry.name, []).append((entry.family, entry.server_id))
    twins = {key: row for row in rows if (key := _connector_key(row, families))}
    found: Dict[str, str] = {}
    for row in rows:
        if not _is_own_custom(row):
            continue
        for key in hidden.get(_text(row.get("name"), _NAME_MAX), ()):
            if key in twins and _matched_field(row, twins[key]):
                found[str(row.get("id"))] = key[1]
    return found


def drop_hidden(
    rows: Sequence[Row], hidden: Set[str],
    real_id: Callable[[str], str] = lambda shown: shown,
) -> List[Any]:
    """*rows* in their order, without the hand-added servers in *hidden*.

    Args:
        hidden: From :func:`hidden_custom_ids`.
        real_id: The id behind a shown one, where rows are shown redacted.
    """
    if not hidden:
        return list(rows)
    return [
        row for row in rows
        if not (_is_own_custom(row) and real_id(str(row.get("id"))) in hidden)
    ]


def _by_address(
    rows: Sequence[Row], families: FrozenSet[str],
) -> Dict[Tuple[str, int], List[Tuple[Tuple[str, str], str, Row]]]:
    """The connectors' rows by ``(address, port)``: what keeps matching linear."""
    index: Dict[Tuple[str, int], List[Tuple[Tuple[str, str], str, Row]]] = {}
    for row in rows:
        key, port = _connector_key(row, families), _port(row.get("port"))
        if key is None or port is None:
            continue
        for address, (field, _private) in _row_addresses(row).items():
            index.setdefault((address, port), []).append((key, field, row))
    return index


def _pair(custom: Row, key: Tuple[str, str], matched: str, port: int, row: Row) -> Pair:
    return Pair(
        name=str(custom.get("name")),
        family=key[0],
        server_id=key[1],
        address=str(custom.get("public_ip")),
        matched=matched,
        port=port,
        username=str(custom.get("username") or ""),
        row_name=_text(row.get("name"), _NAME_MAX),
        row_username=_text(row.get("username"), _USERNAME_MAX),
    )


def find_pairs(
    custom_rows: Sequence[Row], rows: Sequence[Row], section: "ConnectorsConfig",
) -> List[Pair]:
    """The pairs to offer: in the order of *custom_rows*, then of *rows*.

    Left out are pairs the user keeps both of (``dismissed_matches``) and
    hand-added servers that are hidden now.
    """
    families = _families(section)
    if not families:
        return []
    index = _by_address(rows, families)
    dismissed = set(section.dismissed_matches)
    hidden = hidden_custom_ids([*custom_rows, *rows], section)
    pairs: List[Pair] = []
    for custom in custom_rows:
        own = _address(custom.get("public_ip"))
        port = _port(custom.get("port"))
        if not _is_own_custom(custom) or str(custom.get("id")) in hidden:
            continue
        if own is None or port is None:
            continue
        name = _folded(custom.get("name"))
        seen: Set[Tuple[str, str]] = set()
        for key, matched, row in index.get((own[0], port), ()):
            if own[1] and (not name or name != _folded(row.get("name"))):
                continue
            if key in seen or dismissed_key(str(custom.get("name")), *key) in dismissed:
                continue
            seen.add(key)
            pairs.append(_pair(custom, key, matched, port, row))
    return pairs
