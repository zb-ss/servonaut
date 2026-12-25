"""The reader of the signed connector index, format v1.

Two signed files come from the marketplace: ``keys.json`` says which keys may
sign, ``index.json`` lists the connectors. The reader takes their bytes, the
time and what it remembers, and returns what may be used with what to remember
next, or refuses the whole file with one of the format's error names.

It reads no file, opens no connection and has no clock or settings of its own,
so a fetched file and a stored copy are judged by the same code. A refused file
changes nothing.

A wrong connector entry does not refuse the file: a connector is dropped, a
version is dropped, or a version with a wrong detail is reduced to its number
and hashes, so that it stays known and can't be installed.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from collections import Counter
from dataclasses import replace
from datetime import datetime, timezone
from typing import Any, FrozenSet, List, Mapping, NamedTuple, Optional, Set, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from servonaut.connectors import rules
from servonaut.connectors.manifest import ToolDecl
from servonaut.connectors.market.model import (
    Block,
    Connector,
    Dropped,
    FileResult,
    HeldKeys,
    IndexSetting,
    IndexView,
    InstalledVersion,
    Publisher,
    ReaderSettings,
    Recheck,
    RefreshResult,
    Refused,
    Release,
    State,
    Version,
)

# The numbers of the format; they are not settings.
INDEX_MAX_BYTES = 2_097_152
KEYS_MAX_BYTES = 65_536
_MAX_NUMBER = 9_007_199_254_740_991  # 2^53 - 1
_MAX_DEPTH = 16
_MAX_SIGNATURES = 8
_MAX_KEYS = 8
_MAX_VERSIONS = 200
_INDEX_LIFE_SECONDS = 31 * 86_400
_KEYS_LIFE_SECONDS = 731 * 86_400
_CLOCK_ALLOWANCE_SECONDS = 86_400
_INDEX_TYPE = "servonaut.connectors.index"
_KEYS_TYPE = "servonaut.connectors.keys"
_LABELS = ("official", "reviewed", "verified")
# A sign and the digits of _MAX_NUMBER; longer ones are not even converted.
_MAX_NUMBER_CHARS = len(str(_MAX_NUMBER)) + 1

_KEY_RE = re.compile(r"[a-z][a-z0-9_]{0,63}")
_KEY_ID_RE = re.compile(r"[0-9a-f]{16}")
_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_COMMIT_RE = re.compile(r"[0-9a-f]{40}")
_BASE64_RE = re.compile(r"[A-Za-z0-9_-]+")
_DATE_RE = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z"
)

# A point is weak when, without its top bit, it is not below the field's prime
# or is one of the points of order 1, 2, 4 or 8. The library accepts forgeries
# that use them, so they are refused before it is asked.
_PRIME = 2**255 - 19
_WEAK_POINTS = frozenset(
    int.from_bytes(bytes.fromhex(line), "little") for line in (
        "00" * 32,
        "01" + "00" * 31,
        "ec" + "ff" * 30 + "7f",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    )
)


# -- canonical JSON -------------------------------------------------------


def _no_number(_text: str) -> Any:
    raise ValueError("only whole numbers")


def _whole_number(text: str) -> int:
    if len(text) > _MAX_NUMBER_CHARS:
        raise ValueError("number too long")
    return int(text)


def _check_values(value: Any) -> None:
    """Keys, numbers and depth of the whole document, also of unknown fields."""
    stack = [(value, 1)]
    while stack:
        item, depth = stack.pop()
        if isinstance(item, (dict, list)):
            if depth > _MAX_DEPTH:
                raise ValueError("nested too deeply")
            if isinstance(item, dict):
                if not all(_KEY_RE.fullmatch(key) for key in item):
                    raise ValueError("not a key of this format")
                item = item.values()
            stack.extend((child, depth + 1) for child in item)
        elif type(item) is int and abs(item) > _MAX_NUMBER:
            raise ValueError("number too large")


def _parse_canonical(data: bytes) -> Any:
    """The value *data* is the one spelling of; ValueError for anything else."""
    try:
        value = json.loads(
            data.decode("utf-8"), parse_int=_whole_number,
            parse_float=_no_number, parse_constant=_no_number,
        )
        _check_values(value)
        written = json.dumps(
            value, ensure_ascii=False, separators=(",", ":"), allow_nan=False,
        ).encode("utf-8")  # fails for an escaped lone surrogate
    except RecursionError:
        raise ValueError("nested too deeply") from None
    if written != data:
        raise ValueError("not the canonical spelling")
    return value


# -- envelope and signatures ----------------------------------------------


class _Signed(NamedTuple):
    payload: bytes
    key_id: str  # of the signature that verified

    def sha256(self) -> str:
        return hashlib.sha256(self.payload).hexdigest()


def _from_base64(value: object, length: Optional[int] = None) -> Optional[bytes]:
    """The bytes of unpadded base64url with one spelling; None for anything else."""
    if not isinstance(value, str) or not _BASE64_RE.fullmatch(value) or len(value) % 4 == 1:
        return None
    raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != value:
        return None
    return raw if length is None or len(raw) == length else None


def _is_weak_point(point: bytes) -> bool:
    number = int.from_bytes(point, "little") & ((1 << 255) - 1)
    return number >= _PRIME or number in _WEAK_POINTS


def _verifies(public_key: bytes, signature: bytes, payload: bytes) -> bool:
    if _is_weak_point(signature[:32]):
        return False
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, payload)
    except (InvalidSignature, ValueError):
        return False
    return True


def _signature(entry: Any) -> Tuple[str, bytes]:
    if isinstance(entry, dict):
        key_id = entry.get("key_id")
        signature = _from_base64(entry.get("signature"), 64)
        if isinstance(key_id, str) and _KEY_ID_RE.fullmatch(key_id) and signature:
            return key_id, signature
    raise Refused("envelope_invalid")


def _envelope(value: Any) -> Tuple[bytes, List[Tuple[str, bytes]]]:
    if not isinstance(value, dict):
        raise Refused("envelope_invalid")
    payload = _from_base64(value.get("payload"))
    entries = value.get("signatures")
    if not payload or not isinstance(entries, list) or not 1 <= len(entries) <= _MAX_SIGNATURES:
        raise Refused("envelope_invalid")
    return payload, [_signature(entry) for entry in entries]


def _open_signed(data: bytes, limit: int, trusted: Mapping[str, bytes]) -> _Signed:
    """The payload of the file *data*, signed by one of the *trusted* keys."""
    if len(data) > limit:
        raise Refused("too_large")
    try:
        value = _parse_canonical(data)
    except ValueError:
        raise Refused("envelope_unreadable") from None
    payload, signatures = _envelope(value)
    named = [(key_id, signature) for key_id, signature in signatures if key_id in trusted]
    if not named:
        raise Refused("unknown_key")
    for key_id, signature in named:
        if _verifies(trusted[key_id], signature, payload):
            return _Signed(payload, key_id)
    raise Refused("bad_signature")


def _read_payload(payload: bytes, kind: str) -> Mapping[str, Any]:
    """The verified payload as an object of type *kind* and schema 1."""
    try:
        value = _parse_canonical(payload)
    except ValueError:
        raise Refused("payload_unreadable") from None
    if not isinstance(value, dict) or value.get("type") != kind:
        raise Refused("wrong_type")
    schema = value.get("schema")
    if type(schema) is not int or schema != 1:  # ``True`` is not 1
        raise Refused("unsupported_schema")
    return value


# -- fields both files have -------------------------------------------------


def _is_number(value: object, maximum: int = _MAX_NUMBER) -> bool:
    """A whole number from 1 to *maximum*; ``True`` is not one."""
    return type(value) is int and 1 <= value <= maximum


def _seconds(value: object) -> Optional[int]:
    """``YYYY-MM-DDTHH:MM:SSZ`` of the years 2020 to 2099 as Unix time, or None."""
    found = _DATE_RE.fullmatch(value) if isinstance(value, str) else None
    if found is None or not 2020 <= int(found[1]) <= 2099:
        return None
    try:
        moment = datetime(*(int(part) for part in found.groups()), tzinfo=timezone.utc)
    except ValueError:  # a day, hour or second that does not exist
        return None
    return int(moment.timestamp())


def _life(payload: Mapping[str, Any], longest: int) -> Tuple[int, int]:
    """``issued_at`` and ``expires_at``, in order and not too far apart."""
    issued, expires = _seconds(payload.get("issued_at")), _seconds(payload.get("expires_at"))
    if issued is None or expires is None or not issued < expires <= issued + longest:
        raise Refused("payload_invalid")
    return issued, expires


def _check_issued(issued: int, now: int) -> None:
    if issued - now > _CLOCK_ALLOWANCE_SECONDS:
        raise Refused("not_yet_valid")


# -- the key list -----------------------------------------------------------


class _KeyList(NamedTuple):
    held: HeldKeys
    life: Tuple[int, int]
    restart: Optional[Tuple[int, int]]  # (since_version, sequence)


def _key(entry: Any, recovery: Mapping[str, bytes]) -> Tuple[str, bytes]:
    if isinstance(entry, dict):
        raw = _from_base64(entry.get("public_key"), 32)
        if (
            raw is not None and not _is_weak_point(raw) and raw not in recovery.values()
            and entry.get("key_id") == hashlib.sha256(raw).hexdigest()[:16]
        ):
            return entry["key_id"], raw
    raise Refused("payload_invalid")


def _restart(value: Any, version: int) -> Optional[Tuple[int, int]]:
    if value is None:
        return None
    if isinstance(value, dict):
        since, sequence = value.get("since_version"), value.get("sequence")
        if _is_number(since, version) and _is_number(sequence):
            return since, sequence
    raise Refused("payload_invalid")


def _key_list(data: bytes, settings: ReaderSettings) -> _KeyList:
    """The signature and the fields of a key list, without state or clock."""
    signed = _open_signed(data, KEYS_MAX_BYTES, settings.recovery_keys)
    payload = _read_payload(signed.payload, _KEYS_TYPE)
    version, entries = payload.get("version"), payload.get("keys")
    life = _life(payload, _KEYS_LIFE_SECONDS)
    if not (_is_number(version) and isinstance(entries, list) and len(entries) <= _MAX_KEYS
            and "restart" in payload):
        raise Refused("payload_invalid")
    keys = [_key(entry, settings.recovery_keys) for entry in entries]
    if len(dict(keys)) != len(keys):
        raise Refused("payload_invalid")
    held = HeldKeys(version, signed.sha256(), payload["expires_at"], dict(keys))
    return _KeyList(held, life, _restart(payload["restart"], version))


def read_keys(data: bytes, now: int, state: State, settings: ReaderSettings) -> State:
    """Check ``keys.json`` and return what to remember.

    Args:
        data: The file as served; the caller may stop reading one byte past
            ``KEYS_MAX_BYTES``.
        now: The caller's clock, as Unix time.

    Raises:
        Refused: The list is not used and *state* stays; the index is then not
            to be read.
    """
    listed = _key_list(data, settings)
    issued, expires = listed.life
    _check_issued(issued, now)
    if now >= expires:
        raise Refused("expired")
    version, before = listed.held.version, state.keys.version if state.keys else 0
    if version < max(before, settings.min_keys_version):
        raise Refused("replayed")
    if state.keys and version == before and listed.held.payload_sha256 != state.keys.payload_sha256:
        raise Refused("conflicting")
    sequence, digest = state.sequence, state.index_sha256
    # Applied once: by a reader that had not yet seen the list bringing it.
    if listed.restart and before < listed.restart[0]:
        sequence, digest = listed.restart[1], None
    return State(listed.held, sequence, digest)


def stored_keys(data: bytes, settings: ReaderSettings) -> HeldKeys:
    """What a stored key list says, whatever the time and the state say now.

    For a caller that keeps the accepted file and not the keys, so that editing
    its store can't add a key.

    Raises:
        Refused: The file was never genuine or is damaged.
    """
    return _key_list(data, settings).held


# -- blocks ----------------------------------------------------------------


def _are_blocked_versions(value: Any) -> bool:
    if value == ["*"]:
        return True
    return (
        isinstance(value, list)
        and 1 <= len(value) <= _MAX_VERSIONS
        and all(map(rules.is_version, value))
        and rules.are_different_texts(value)
    )


def _block(entry: Any) -> Block:
    if isinstance(entry, dict) and rules.is_connector_id(entry.get("id")):
        versions, action = entry.get("versions"), entry.get("action")
        family = _family_of(entry["id"])
        if (
            entry.get("family") == family
            and rules.is_text(entry.get("title"), 64)
            and _are_blocked_versions(versions)
            and isinstance(action, str)
            and rules.is_text(entry.get("reason"), 300)
            and _seconds(entry.get("since")) is not None
        ):
            return Block(
                entry["id"], family, entry["title"], tuple(versions),
                # An action this reader does not know is the stricter one.
                "warn" if action == "warn" else "disable",
                entry["reason"], entry["since"],
            )
    raise Refused("payload_invalid")


def _blocks(payload: Mapping[str, Any]) -> Tuple[Block, ...]:
    """Every block, or a refusal: a skipped one would leave something running."""
    entries = payload.get("blocked")
    if not isinstance(entries, list):
        raise Refused("payload_invalid")
    return tuple(_block(entry) for entry in entries)


def stored_blocks(data: bytes, keys: HeldKeys) -> Tuple[Block, ...]:
    """The blocks of a stored index that the keys held now don't verify.

    *keys* are those of the list under which it was accepted
    (:func:`stored_keys`); the time and the numbers are not looked at. Nothing
    but the blocks may be taken from such a copy.

    Raises:
        Refused: The file was never genuine or is damaged.
    """
    signed = _open_signed(data, INDEX_MAX_BYTES, keys.trusted)
    return _blocks(_read_payload(signed.payload, _INDEX_TYPE))


# -- connector entries -------------------------------------------------------


class _Wrong(Exception):
    """The first wrong field of a connector or version entry."""

    def __init__(self, field: str, error: str = "connector_invalid") -> None:
        super().__init__(field)
        self.field = field
        self.error = error


def _require(passes: bool, field: str) -> None:
    if not passes:
        raise _Wrong(field)


def _is_sha256(value: object) -> bool:
    return isinstance(value, str) and _SHA256_RE.fullmatch(value) is not None


def _id_of(entry: Any) -> Optional[str]:
    value = entry.get("id") if isinstance(entry, dict) else None
    return value if rules.is_connector_id(value) else None


def _family_of(connector_id: str) -> str:
    return connector_id.partition("/")[2]


def _is_prefixed(family: str, others: Set[str]) -> bool:
    """Whether *family* is one of *others* followed by ``-`` and more."""
    return any(family[:end] in others for end, char in enumerate(family) if char == "-")


def _check_publisher(publisher: Any, label: Any) -> None:
    _require(isinstance(publisher, dict), "publisher")
    _require(rules.is_text(publisher.get("name"), 64), "publisher.name")
    _require(rules.is_link(publisher.get("url")), "publisher.url")
    domain = publisher.get("verified_domain", ...)
    _require(domain is None or rules.is_host(domain), "publisher.verified_domain")
    _require(isinstance(label, str) and label in _LABELS, "label")
    _require(label != "verified" or domain is not None, "publisher.verified_domain")


def _check_entry(entry: Any) -> None:
    """The fields of a connector, in the format's order."""
    _require(isinstance(entry, dict), "entry")
    connector_id = _id_of(entry)
    _require(connector_id is not None, "id")
    _require(entry.get("family") == _family_of(connector_id), "family")
    _require(rules.is_text(entry.get("title"), 64), "title")
    _require(rules.is_text(entry.get("summary"), 200), "summary")
    _check_publisher(entry.get("publisher"), entry.get("label"))
    _require(rules.is_link(entry.get("source")), "source")
    _require(rules.is_license(entry.get("license")), "license")
    successor = entry.get("successor", ...)
    _require(successor is None or (
        rules.is_connector_id(successor) and successor != connector_id
    ), "successor")
    versions = entry.get("versions")
    _require(isinstance(versions, list) and 1 <= len(versions) <= _MAX_VERSIONS, "versions")


class _Names(NamedTuple):
    """What the whole file says about names, for the rules across entries."""

    ids: "Counter[str]"
    families: Set[str]
    reserved: FrozenSet[str]


def _names(entries: List[Any], blocked: Tuple[Block, ...], reserved: FrozenSet[str]) -> _Names:
    ids = Counter(found for found in map(_id_of, entries) if found)
    families = set(reserved) | {block.family for block in blocked}
    families.update(map(_family_of, ids))
    return _Names(ids, families, reserved)


def _check_name(connector_id: str, names: _Names) -> None:
    family = _family_of(connector_id)
    if names.ids[connector_id] > 1:
        raise _Wrong("id", "connector_duplicate")
    if family in names.reserved:
        raise _Wrong("family", "family_reserved")
    if _is_prefixed(family, names.families):
        raise _Wrong("family", "family_prefix")


def _connector(entry: Mapping[str, Any], versions: Tuple[Version, ...]) -> Connector:
    publisher = entry["publisher"]
    return Connector(
        id=entry["id"], family=entry["family"], title=entry["title"],
        summary=entry["summary"],
        publisher=Publisher(
            publisher["name"], publisher["url"], publisher["verified_domain"],
        ),
        label=entry["label"], source=entry["source"], license=entry["license"],
        successor=entry["successor"], versions=versions,
    )


def _connectors(
    entries: List[Any], names: _Names, origin: str,
) -> Tuple[Tuple[Connector, ...], Tuple[Dropped, ...]]:
    connectors: List[Connector] = []
    dropped: List[Dropped] = []
    for number, entry in enumerate(entries):
        at = f"connectors[{number}]"
        try:
            _check_entry(entry)
            _check_name(entry["id"], names)
            versions, problems = _versions(entry, at, origin)
        except _Wrong as wrong:
            dropped.append(Dropped(at, wrong.error, wrong.field))
            continue
        dropped.extend(problems)
        connectors.append(_connector(entry, versions))
    return tuple(connectors), tuple(dropped)


# -- version entries ---------------------------------------------------------


def _number_of(entry: Any) -> Optional[str]:
    value = entry.get("version") if isinstance(entry, dict) else None
    return value if rules.is_version(value) else None


def _identity(entry: Any) -> Version:
    """The number and both hashes, without which nothing is known of a version."""
    _require(isinstance(entry, dict), "entry")
    _require(_number_of(entry) is not None, "version")
    if "wheel" not in entry:
        for key in ("wheel_sha256", "lock_sha256"):
            _require(_is_sha256(entry.get(key)), key)
        return Version(entry["version"], entry["wheel_sha256"], entry["lock_sha256"])
    hashes = []
    for key in ("wheel", "lock"):
        _require(isinstance(entry.get(key), dict), key)
        _require(_is_sha256(entry[key].get("sha256")), f"{key}.sha256")
        hashes.append(entry[key]["sha256"])
    return Version(entry["version"], *hashes)


def _versions(
    connector: Mapping[str, Any], at: str, origin: str,
) -> Tuple[Tuple[Version, ...], List[Dropped]]:
    entries = connector["versions"]
    numbers = Counter(found for found in map(_number_of, entries) if found)
    versions: List[Version] = []
    problems: List[Dropped] = []
    for number, entry in enumerate(entries):
        where = f"{at}.versions[{number}]"
        if numbers[_number_of(entry)] > 1:
            problems.append(Dropped(where, "version_duplicate", "version"))
            continue
        try:
            version = _identity(entry)
        except _Wrong as wrong:
            problems.append(Dropped(where, "version_invalid", wrong.field))
            continue
        if "wheel" in entry:
            folder = f"{origin}/packages/{connector['id']}/{version.version}/"
            try:
                release = _release(entry, folder)
            except _Wrong as wrong:
                problems.append(Dropped(where, "version_reduced", wrong.field))
            else:
                version = Version(
                    version.version, version.wheel_sha256, version.lock_sha256, release,
                )
        versions.append(version)
    _require(bool(versions), "versions")
    return tuple(versions), problems


def _objects(value: Any, most: int, key: str, field: str) -> List[dict]:
    """A list of at most *most* objects with a different text under *key*."""
    _require(isinstance(value, list) and len(value) <= most, field)
    _require(all(isinstance(item, dict) for item in value), field)
    _require(rules.are_different_texts([item.get(key) for item in value]), field)
    return value


def _settings(value: Any) -> Tuple[IndexSetting, ...]:
    settings = []
    for item in _objects(value, 32, "key", "settings"):
        kind, required = item.get("kind"), item.get("required")
        _require(
            rules.is_setting_key(item["key"]) and rules.is_text(item.get("label"), 64)
            and isinstance(kind, str) and kind in rules.SETTING_KINDS
            and isinstance(required, bool),
            "settings",
        )
        settings.append(IndexSetting(item["key"], item["label"], kind, required))
    return tuple(settings)


def _tools(value: Any, declared: bool) -> Tuple[ToolDecl, ...]:
    tools = []
    for item in _objects(value, 64, "name", "tools"):
        effect = item.get("effect")
        _require(
            rules.is_tool_name(item["name"])
            and isinstance(effect, str) and effect in rules.TOOL_EFFECTS,
            "tools",
        )
        tools.append(ToolDecl(item["name"], effect))
    _require(bool(tools) == declared, "tools")
    return tuple(tools)


def _module(url: Any, folder: str, version: str) -> str:
    """The package in the wheel address, which has to be the expected one."""
    end = f"-{version}-py3-none-any.whl"
    _require(isinstance(url, str) and url.startswith(folder) and url.endswith(end), "wheel.url")
    module = url[len(folder):-len(end)]
    _require(rules.MODULE_NAME_RE.fullmatch(module) is not None, "wheel.url")
    return module


def _release(entry: Mapping[str, Any], folder: str) -> Release:
    """The details of a full version, checked in the format's order."""
    contract = entry.get("contract")
    _require(_is_number(contract, 999), "contract")
    _require(rules.is_version(entry.get("min_app_version")), "min_app_version")
    commit = entry.get("source_commit")
    _require(isinstance(commit, str) and bool(_COMMIT_RE.fullmatch(commit)), "source_commit")
    capabilities = entry.get("capabilities")
    _require(rules.are_capabilities(capabilities), "capabilities")
    settings = _settings(entry.get("settings"))
    tools = _tools(entry.get("tools"), "tools" in capabilities)
    hosts = entry.get("hosts")
    _require(rules.are_hosts(hosts, [s.key for s in settings if s.kind == "url"]), "hosts")
    for key in ("reviewed_at", "published_at"):
        _require(_seconds(entry.get(key)) is not None, key)
    _require("notes" not in entry or rules.is_lines(entry["notes"], 1000), "notes")
    wheel, lock = entry["wheel"], entry["lock"]
    module = _module(wheel.get("url"), folder, entry["version"])
    _require(_is_number(wheel.get("size"), 16_777_216), "wheel.size")
    _require(lock.get("url") == f"{folder}requirements.lock", "lock.url")
    _require(_is_number(lock.get("size"), 1_048_576), "lock.size")
    return Release(
        contract=contract, min_app_version=entry["min_app_version"],
        source_commit=commit, capabilities=frozenset(capabilities),
        settings=settings, tools=tools, hosts=tuple(hosts),
        reviewed_at=entry["reviewed_at"], published_at=entry["published_at"],
        notes=entry.get("notes", ""), module=module,
        wheel_url=wheel["url"], wheel_size=wheel["size"],
        lock_url=lock["url"], lock_size=lock["size"],
    )


def _listed(entries: List[Any]) -> FrozenSet[InstalledVersion]:
    """Read apart from what is shown: a hidden connector still vouches."""
    rows: List[InstalledVersion] = []
    for entry in entries:
        connector_id = _id_of(entry)
        versions = entry.get("versions") if connector_id else None
        for item in versions if isinstance(versions, list) else ():
            try:
                known = _identity(item)
            except _Wrong:
                continue
            rows.append(InstalledVersion(
                connector_id, known.version, known.wheel_sha256, known.lock_sha256,
            ))
    taken = Counter((row.id, row.version) for row in rows)
    return frozenset(row for row in rows if taken[(row.id, row.version)] == 1)


# -- the index and what is asked of it ------------------------------------------


def _held_keys(state: State, settings: ReaderSettings) -> "Tuple[HeldKeys, int]":
    """The held key list, if this build may use it, and when it expires."""
    keys = state.keys
    if keys is None or keys.version < settings.min_keys_version:
        raise Refused("no_key_list")
    expires = _seconds(keys.expires_at)
    if expires is None:
        raise Refused("key_list_expired")
    return keys, expires


def _check_order(sequence: int, digest: str, state: State) -> None:
    if sequence < state.sequence:
        raise Refused("replayed")
    if sequence == state.sequence and state.index_sha256 not in (None, digest):
        raise Refused("conflicting")


def read_index(
    data: bytes, now: int, state: State, settings: ReaderSettings,
) -> Tuple[State, IndexView]:
    """Check ``index.json``, fetched or stored, and say what to remember.

    A stored copy is usable for installs, updates and the recheck exactly while
    this accepts it; asking changes nothing unless the caller keeps the state.

    Args:
        data: The file as served; the caller may stop reading one byte past
            ``INDEX_MAX_BYTES``.
        now: The caller's clock, as Unix time.
        state: With the key list accepted before.

    Raises:
        Refused: The index is not used and *state* stays.
    """
    keys, keys_expire = _held_keys(state, settings)
    if now >= keys_expire:
        raise Refused("key_list_expired")
    signed = _open_signed(data, INDEX_MAX_BYTES, keys.trusted)
    payload = _read_payload(signed.payload, _INDEX_TYPE)
    sequence, entries = payload.get("sequence"), payload.get("connectors")
    life = _life(payload, _INDEX_LIFE_SECONDS)
    if not _is_number(sequence) or not isinstance(entries, list):
        raise Refused("payload_invalid")
    blocked = _blocks(payload)
    issued, expires = life
    _check_issued(issued, now)
    if now >= expires:
        raise Refused("expired")
    digest = signed.sha256()
    _check_order(sequence, digest, state)
    names = _names(entries, blocked, settings.reserved_families)
    connectors, dropped = _connectors(entries, names, settings.origin)
    view = IndexView(
        sequence, payload["issued_at"], payload["expires_at"], signed.key_id,
        connectors, blocked, dropped, _listed(entries),
    )
    return State(keys, sequence, digest), view


def _issued_at(data: bytes, state: State, settings: ReaderSettings) -> int:
    """When the verified index says it was issued."""
    keys, _ = _held_keys(state, settings)
    signed = _open_signed(data, INDEX_MAX_BYTES, keys.trusted)
    return _life(_read_payload(signed.payload, _INDEX_TYPE), _INDEX_LIFE_SECONDS)[0]


def browse(data: bytes, now: int, state: State, settings: ReaderSettings) -> IndexView:
    """What a stored index may still show when only the time is against it.

    A copy that :func:`read_index` calls expired, or whose key list it calls
    expired, can have more wrong with it: the time is checked first. So all
    checks run once more as of the moment the index was issued, when no time
    can fail, and only a copy that passes then is shown, marked
    ``out_of_date``. An index issued after its key list ran out has no such
    moment. Such a view is for showing: nothing is installed or rechecked by it.

    Raises:
        Refused: The copy fails for more than its age.
    """
    try:
        return read_index(data, now, state, settings)[1]
    except Refused as refused:
        if refused.error not in ("expired", "key_list_expired"):
            raise
    issued = _issued_at(data, state, settings)
    view = read_index(data, issued, state, settings)[1]
    return replace(view, out_of_date=True)


def refresh(
    keys: Optional[bytes], index: Optional[bytes], now: int, state: State,
    settings: ReaderSettings,
) -> RefreshResult:
    """Read the key list and then the index, with one clock reading.

    None stands for a file that could not be fetched. Without an accepted key
    list the index is not read; an accepted list is kept either way.
    """
    not_read = FileResult("not_read")
    if keys is None:
        return RefreshResult(state, FileResult("not_fetched"), not_read)
    try:
        state = read_keys(keys, now, state, settings)
    except Refused as refused:
        return RefreshResult(state, FileResult("refused", refused.error), not_read)
    accepted = FileResult("accepted")
    if index is None:
        return RefreshResult(state, accepted, FileResult("not_fetched"))
    try:
        state, view = read_index(index, now, state, settings)
    except Refused as refused:
        return RefreshResult(state, accepted, FileResult("refused", refused.error))
    return RefreshResult(state, accepted, accepted, view)


def recheck(view: IndexView, installed: InstalledVersion) -> Recheck:
    """What an accepted index says about one installed version.

    Ask only a view that :func:`read_index` gives now. Without one there is no
    answer, and the blocks known before stay in force.
    """
    actions = {
        block.action for block in view.blocked
        if block.id == installed.id
        and (block.versions == ("*",) or installed.version in block.versions)
    }
    blocked = "disable" if "disable" in actions else ("warn" if actions else None)
    return Recheck(installed in view.listed, blocked)
