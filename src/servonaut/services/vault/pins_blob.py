"""What a new computer is given about keys and vaults that are trusted already.

The approving computer turns its local trust anchors into the pins of a device
approval; the new one reads them strictly and merges them with what it may still
hold.  Nothing here ever lowers a stored value: what cannot be merged is kept as
it is here and returned as a conflict for a person to decide.  Sealing the bytes
is :func:`.crypto_v2.seal_pins`; no file is read or written here.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping
from dataclasses import dataclass, field, replace
from typing import Any

from . import crypto, crypto_v2
from .ca_pins import _RETIRED_KEPT
from .chain import VaultRefused, require
from .identity_keys import is_exposed

_HASH_BYTES = 32


@dataclass(frozen=True)
class LocalAnchors:
    """The stored trust anchors, in the shape of the local state.

    ``identity_pins`` maps ``"<user id>"`` to the current fingerprint and
    ``"<user id>:<fingerprint>"`` to each trusted one.  ``keys_pins`` maps
    ``"<user id>:<identity fingerprint>"`` to ``{suite: keys fingerprint}``.
    ``vault_heads`` and ``vault_heads_v2`` map a vault id to ``version``,
    ``record_hash`` and, in the second, ``format``.  ``ca_teams`` is the team
    map of the SSH CA pins.  Hashes and fingerprints are hex.
    """

    identity_pins: Mapping[str, str] = field(default_factory=dict)
    keys_pins: Mapping[str, Mapping[str, str]] = field(default_factory=dict)
    vault_heads: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)
    vault_heads_v2: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)
    ca_teams: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)
    #: The hex fingerprint of the identity of ours that is marked as exposed.
    exposed: str | None = None


@dataclass(frozen=True)
class BuiltPins:
    """The plaintext to seal, and how many earlier identities did not fit."""

    plain: bytes
    left_out: int


@dataclass(frozen=True)
class Conflict:
    """A handed-over entry that contradicts what is stored here.

    *kind* is ``identity``, ``keys``, ``vault`` or ``ca`` and *name* the user id,
    vault id or team.  *askable* is false where a person's yes could only lower
    what is stored.
    """

    kind: str
    name: str
    here: str
    handed_over: str
    askable: bool = True
    #: Set where a ``ca`` question is about the host CA too: one answer takes or leaves both.
    host_here: str | None = None
    host_handed_over: str | None = None
    #: Earlier identities of the member, not stored here, that a yes to the shown one also takes.
    earlier: int = 0
    #: ``identity``: the newer keys each of the two identities has, where one is known.
    keys_here: str | None = None
    keys_handed_over: str | None = None
    #: ``keys``: the identity whose two sets of newer keys differ.
    fingerprint: str | None = None


@dataclass(frozen=True)
class Merged:
    anchors: LocalAnchors
    conflicts: tuple[Conflict, ...]


# --- Local state to pins ----------------------------------------------------


def _check(condition: object) -> None:
    require(condition, "pins_invalid")


def _hash(value: Any) -> bytes:
    _check(isinstance(value, str) and len(value) == 2 * _HASH_BYTES)
    try:
        raw = bytes.fromhex(value)
    except ValueError:
        raise VaultRefused("pins_invalid") from None
    _check(raw.hex() == value)
    return raw


def _user(value: str) -> int:
    _check(value.isascii() and value.isdigit() and not value.startswith("0"))
    return int(value)


def _positive(value: Any) -> int:
    _check(type(value) is int and value >= 1)
    return value


def _text(value: Any) -> str:
    _check(isinstance(value, str) and value)
    return value


def _identity_pins(anchors: LocalAnchors) -> list[crypto_v2.IdentityPin]:
    current: dict[int, bytes] = {}
    known: set[tuple[int, bytes]] = set()
    for name, value in anchors.identity_pins.items():
        user, _, fingerprint = name.partition(":")
        user_id, raw = _user(user), _hash(value)
        if not fingerprint:
            _check(":" not in name)
            current[user_id] = raw
        else:
            _check(fingerprint == value)
        known.add((user_id, raw))
    keys: dict[tuple[int, bytes], tuple[crypto_v2.KeysPin, ...]] = {}
    for name, suites in anchors.keys_pins.items():
        user, _, fingerprint = name.partition(":")
        owner = (_user(user), _hash(fingerprint))
        _check(owner in known and isinstance(suites, Mapping))
        keys[owner] = tuple(
            crypto_v2.KeysPin(_text(suite), _hash(suites[suite]))
            for suite in sorted(suites, key=lambda suite: _text(suite).encode("utf-8"))
        )
    return [
        crypto_v2.IdentityPin(user_id, raw, current.get(user_id) == raw, keys.get((user_id, raw), ()))
        for user_id, raw in sorted(known)
    ]


def _head(vault_id: str, entry: Any, vault_format: int | None = None) -> crypto_v2.VaultHeadPin:
    _check(isinstance(entry, Mapping))
    return crypto_v2.VaultHeadPin(
        vault_id,
        _positive(entry.get("version")),
        _hash(entry.get("record_hash")),
        vault_format or _positive(entry.get("format")),
    )


def stored_head(vault_id: str, old: Any, new: Any) -> crypto_v2.VaultHeadPin | None:
    """The highest of a vault's two stored heads, or ``None``.

    *old* is the entry of ``vault_heads`` and *new* that of ``vault_heads_v2``.
    Entries that cannot both be true are refused like unreadable ones.
    """
    first = None if old is None else _head(vault_id, old, 1)
    second = None if new is None else _head(vault_id, new)
    if first is None or second is None:
        return first or second
    if first.version == second.version:
        _check(first.record_hash == second.record_hash)
        return second
    if first.version < second.version:
        return second
    # An older app moved the first entry on, which only format 1 allows.
    _check(second.format == 1)
    return first


def _ca_pin(slug: str, entry: Any) -> crypto_v2.CaPin:
    _check(isinstance(entry, Mapping))
    retired = entry.get("retired_user_ca_fingerprints", [])
    _check(isinstance(retired, list))
    generation = entry.get("user_ca_generation")
    _check(generation is None or (type(generation) is int and generation >= 0))
    coming = entry.get("user_ca_next_fingerprint")
    return crypto_v2.CaPin(
        _text(slug),
        _text(entry.get("user_ca_fingerprint")),
        _text(entry.get("host_ca_fingerprint")),
        generation,
        None if coming is None else _text(coming),
        tuple(sorted({_text(value) for value in retired}, key=lambda value: value.encode("utf-8"))),
    )


def export_pins(anchors: LocalAnchors, *, bundle_fingerprint: bytes | None = None) -> crypto_v2.Pins:
    """The stored anchors in the order the writer keeps.

    The mark of the pins is about the identity whose bundle they go with.
    Anything unreadable here is this computer's own state.
    """
    try:
        return _export(anchors, bundle_fingerprint)
    except (
        VaultRefused, crypto.VaultCryptoError, AttributeError, TypeError, ValueError, OverflowError
    ):
        raise VaultRefused("local_state") from None


def _export(anchors: LocalAnchors, bundle_fingerprint: bytes | None) -> crypto_v2.Pins:
    # Read even where no bundle goes along, so an unreadable mark is always noticed.
    marked = is_exposed(anchors.exposed, bundle_fingerprint or b"")
    vault_ids = sorted({*anchors.vault_heads, *anchors.vault_heads_v2}, key=lambda name: _text(name).encode())
    pins = crypto_v2.Pins(
        marked,
        tuple(_identity_pins(anchors)),
        tuple(
            stored_head(vault_id, anchors.vault_heads.get(vault_id), anchors.vault_heads_v2.get(vault_id))
            for vault_id in vault_ids
        ),
        tuple(
            _ca_pin(slug, anchors.ca_teams[slug])
            for slug in sorted(anchors.ca_teams, key=lambda slug: _text(slug).encode("utf-8"))
        ),
    )
    crypto_v2.encode_pins(pins)  # Ids and numbers must be ones the layout can hold.
    return pins


def build_pins(anchors: LocalAnchors, *, bundle_fingerprint: bytes) -> BuiltPins:
    """The pins plaintext, checked with the reader of the other computer.

    Over the size limit, earlier identities are left out first, from the end of
    the list.  If the rest still does not fit, nothing is built.
    """
    require(isinstance(bundle_fingerprint, bytes), "local_state")
    pins = export_pins(anchors, bundle_fingerprint=bundle_fingerprint)
    try:
        kept, left_out = _fit(pins)
        plain = crypto_v2.encode_pins(kept)
        read_pins(plain)  # A value the other computer would refuse looks like tampering there.
    except VaultRefused as exc:
        if exc.code == "pins_too_large":
            raise
        raise VaultRefused("local_state") from None
    except (crypto.VaultCryptoError, TypeError, ValueError, OverflowError):
        raise VaultRefused("local_state") from None
    return BuiltPins(plain, left_out)


def _fit(pins: crypto_v2.Pins) -> tuple[crypto_v2.Pins, int]:
    size = len(crypto_v2.encode_pins(pins))
    empty = len(crypto_v2.encode_pins(crypto_v2.Pins(False)))
    dropped: set[int] = set()
    for index in range(len(pins.identities) - 1, -1, -1):
        if size <= crypto_v2.MAX_PINS_PLAIN_BYTES:
            break
        pin = pins.identities[index]
        if not pin.current:
            size -= len(crypto_v2.encode_pins(crypto_v2.Pins(False, (pin,)))) - empty
            dropped.add(index)
    require(size <= crypto_v2.MAX_PINS_PLAIN_BYTES, "pins_too_large")
    kept = tuple(pin for index, pin in enumerate(pins.identities) if index not in dropped)
    return replace(pins, identities=kept), len(dropped)


# --- Strict reading ---------------------------------------------------------


def _once(values: list) -> None:
    _check(len(values) == len(set(values)))


def read_pins(plain: bytes) -> crypto_v2.Pins:
    """Read handed-over pins, refusing the whole value for anything unexpected.

    Keys of a suite this version does not know are left out; a vault head of a
    newer format is kept as it is.
    """
    try:
        pins = crypto_v2.decode_pins(plain)
    except (crypto.VaultCryptoError, TypeError):
        raise VaultRefused("pins_invalid") from None
    _once([(pin.user_id, pin.fingerprint) for pin in pins.identities])
    _once([pin.user_id for pin in pins.identities if pin.current])
    for pin in pins.identities:
        _check(pin.user_id >= 1)
        _once([key.suite for key in pin.keys])
    _once([head.vault_id for head in pins.vault_heads])
    _check(all(head.version >= 1 for head in pins.vault_heads))
    _once([ca.team_slug for ca in pins.ca_pins])
    for ca in pins.ca_pins:
        _check(ca.team_slug and ca.user_ca_fingerprint and ca.host_ca_fingerprint)
        _once(list(ca.retired_user_ca_fingerprints))
        _check(all(ca.retired_user_ca_fingerprints))
    return replace(pins, identities=tuple(
        replace(pin, keys=tuple(key for key in pin.keys if key.suite == crypto_v2.SUITE))
        for pin in pins.identities
    ))


# --- Merging on the new computer --------------------------------------------


def merge_pins(
    anchors: LocalAnchors,
    pins: crypto_v2.Pins,
    *,
    bundle_fingerprint: bytes,
    accepted: Collection[Conflict] = (),
) -> Merged:
    """Merge strictly read pins into what this computer already holds.

    A conflicting entry is left as it is here.  *accepted* holds the conflicts
    for which a person chose the handed-over value; an answer counts only while
    both values are still the ones that were shown.  *bundle_fingerprint* is
    that of the identity which came with the pins; a mark for another one ends.
    """
    require(isinstance(bundle_fingerprint, bytes), "local_state")
    export_pins(anchors)  # What is stored here must be readable before it is merged.
    conflicts: list[Conflict] = []

    def refused(conflict: Conflict) -> bool:
        if conflict.askable and conflict in accepted:
            return False
        conflicts.append(conflict)
        return True

    identities = dict(anchors.identity_pins)
    keys = {name: dict(suites) for name, suites in anchors.keys_pins.items()}
    _merge_identities(identities, keys, pins, refused)
    old = {vault_id: dict(entry) for vault_id, entry in anchors.vault_heads.items()}
    new = {vault_id: dict(entry) for vault_id, entry in anchors.vault_heads_v2.items()}
    for head in pins.vault_heads:
        _merge_head(anchors, head, old, new, refused)
    teams = {slug: dict(entry) for slug, entry in anchors.ca_teams.items()}
    for ca in pins.ca_pins:
        _merge_ca(teams, ca, refused)
    marked = pins.exposed or is_exposed(anchors.exposed, bundle_fingerprint)
    exposed = bundle_fingerprint.hex() if marked else None
    merged = LocalAnchors(identities, keys, old, new, teams, exposed)
    return Merged(merged, tuple(conflicts))


def _merge_identities(identities: dict, keys: dict, pins: crypto_v2.Pins, refused) -> None:
    users: dict[int, list[crypto_v2.IdentityPin]] = {}
    for pin in pins.identities:
        users.setdefault(pin.user_id, []).append(pin)
    for user_id, entries in users.items():
        name = str(user_id)
        here = identities.get(name)
        offered = {pin.fingerprint.hex() for pin in entries}
        theirs = next((pin.fingerprint.hex() for pin in entries if pin.current), None)
        if here is not None and theirs != here and f"{name}:{theirs}" in identities:
            theirs = None  # The approving computer is behind: the current one stays.
        # Without a current one handed over, a yes would change nothing.
        if here is not None and theirs is not None and here not in offered:
            # The approving computer has never seen what is pinned here.
            earlier = sum(
                1 for pin in entries
                if pin.fingerprint.hex() != theirs and f"{name}:{pin.fingerprint.hex()}" not in identities)
            if refused(Conflict(
                    "identity", name, here, theirs, earlier=earlier,
                    keys_here=next(iter(keys.get(f"{name}:{here}", {}).values()), None),
                    keys_handed_over=next((
                        key.keys_fingerprint.hex() for pin in entries if pin.fingerprint.hex() == theirs
                        for key in pin.keys), None))):
                continue
        clash = _keys_clash(keys, user_id, entries)
        if clash is not None and refused(clash):
            continue
        for pin in entries:
            fingerprint = pin.fingerprint.hex()
            identities[f"{name}:{fingerprint}"] = fingerprint
            for key in pin.keys:
                keys.setdefault(f"{name}:{fingerprint}", {})[key.suite] = key.keys_fingerprint.hex()
        if theirs is not None:
            if here is not None:
                identities[f"{name}:{here}"] = here
            identities[name] = theirs


def _keys_clash(keys: dict, user_id: int, entries: list[crypto_v2.IdentityPin]) -> Conflict | None:
    for pin in entries:
        stored = keys.get(f"{user_id}:{pin.fingerprint.hex()}", {})
        for key in pin.keys:
            here = stored.get(key.suite)
            if here is not None and here != key.keys_fingerprint.hex():
                # One identity has one set of keys: a yes could only replace a pin.
                return Conflict(
                    "keys", str(user_id), here, key.keys_fingerprint.hex(), askable=False,
                    fingerprint=pin.fingerprint.hex())
    return None


def _merge_head(
    anchors: LocalAnchors, head: crypto_v2.VaultHeadPin, old: dict, new: dict, refused
) -> None:
    here = stored_head(
        head.vault_id, anchors.vault_heads.get(head.vault_id), anchors.vault_heads_v2.get(head.vault_id))
    if here is not None:
        if head.version < here.version:
            if head.format > here.format:
                # The higher version here is of an older format than the lower one there.
                refused(Conflict("vault", head.vault_id, _shown(here), _shown(head), askable=False))
            return
        same_version = head.version == here.version
        if same_version and head == here:
            return
        if head.format < here.format:
            refused(Conflict("vault", head.vault_id, _shown(here), _shown(head), askable=False))
            return
        if same_version and refused(Conflict("vault", head.vault_id, _shown(here), _shown(head))):
            return
    entry = {"version": head.version, "record_hash": head.record_hash.hex()}
    new[head.vault_id] = {**entry, "format": head.format}
    if head.format == 1:
        old[head.vault_id] = entry
    elif here is not None and head.version == here.version:
        # An accepted other hash: the format 1 entry of this version is gone.
        if old.get(head.vault_id, {}).get("version") == head.version:
            del old[head.vault_id]


def _shown(head: crypto_v2.VaultHeadPin) -> str:
    return f"version {head.version}, format {head.format}, record {head.record_hash.hex()}"


def _merge_ca(teams: dict, ca: crypto_v2.CaPin, refused) -> None:
    """Continue an SSH CA pin the way a rollover does; never go back.

    The user CA and the host CA are judged on their own.  The team's entry
    changes only if neither is refused.  The announced next user CA is never
    taken over: it lets a later change through unasked, so each computer learns
    it by itself.
    """
    here = teams.get(ca.team_slug)
    if here is None:
        teams[ca.team_slug] = _ca_entry(
            {}, replace(ca, next_user_ca_fingerprint=None), list(ca.retired_user_ca_fingerprints))
        return
    mine = _ca_pin(ca.team_slug, here)
    my_retired = here.get("retired_user_ca_fingerprints", [])
    # Stored ones come last: they are the ones kept when the list is full.
    retired = [key for key in ca.retired_user_ca_fingerprints if key not in my_retired] + list(my_retired)
    ours, theirs = mine.user_ca_generation, ca.user_ca_generation
    known = ours is not None and theirs is not None
    # A yes to a generation that is not newer could only lower what is stored.
    askable = not (known and theirs <= ours)
    same_user = ca.user_ca_fingerprint == mine.user_ca_fingerprint
    # An approving computer that still has a retired key is behind: ours stays.
    take_user = not same_user and ca.user_ca_fingerprint not in my_retired
    kept = True
    # A user CA that cannot change blocks the whole entry, so no question about the
    # host CA is put beside it: a yes to it would change nothing.
    blocked = False
    user = Conflict("ca", ca.team_slug, mine.user_ca_fingerprint, ca.user_ca_fingerprint, askable)
    host_differs = ca.host_ca_fingerprint != mine.host_ca_fingerprint
    if same_user and known and ours != theirs:
        kept, blocked = not refused(replace(user, askable=False)), True
    elif take_user and not (mine.user_ca_fingerprint in ca.retired_user_ca_fingerprints and askable):
        if askable and host_differs:
            user = replace(user, host_here=mine.host_ca_fingerprint, host_handed_over=ca.host_ca_fingerprint)
            host_differs = False
        kept = not refused(user)
        blocked = not askable
    if host_differs and not blocked:
        # A computer that still has a retired user CA is behind for the host CA too.
        host = Conflict(
            "ca_host", ca.team_slug, mine.host_ca_fingerprint, ca.host_ca_fingerprint,
            ca.user_ca_fingerprint not in my_retired,
        )
        kept = not refused(host) and kept
    if not kept:
        return
    if take_user:
        # The one announced here was announced for the user CA that goes.
        merged = replace(
            ca, user_ca_generation=ours if theirs is None else theirs, next_user_ca_fingerprint=None)
        retired.append(mine.user_ca_fingerprint)
    else:
        merged = replace(mine, host_ca_fingerprint=ca.host_ca_fingerprint)
        if same_user:
            merged = replace(merged, user_ca_generation=theirs if ours is None else ours)
    teams[ca.team_slug] = _ca_entry(here, merged, retired)


def _ca_entry(here: Mapping[str, Any], ca: crypto_v2.CaPin, retired: list[str]) -> dict[str, Any]:
    # Fields this version does not know are kept.
    known = {"retired_user_ca_fingerprints", "user_ca_generation", "user_ca_next_fingerprint"}
    entry = {name: value for name, value in here.items() if name not in known}
    entry.update(user_ca_fingerprint=ca.user_ca_fingerprint, host_ca_fingerprint=ca.host_ca_fingerprint)
    if ca.user_ca_generation is not None:
        entry["user_ca_generation"] = ca.user_ca_generation
    if ca.next_user_ca_fingerprint is not None:
        entry["user_ca_next_fingerprint"] = ca.next_user_ca_fingerprint
    kept = [key for key in dict.fromkeys(retired) if key != ca.user_ca_fingerprint]
    if kept:
        entry["retired_user_ca_fingerprints"] = kept[-_RETIRED_KEPT:]
    return entry
