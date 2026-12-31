"""What this computer remembers for vault format 2.

New top-level keys of the state file, which stays at ``v`` 1: apps that do not
know them write them back unchanged.  Every write goes through ``update``, so
processes that write at once lose nothing, and nothing here ever lowers a stored
value.  A key that does not have its shape is ``local_state`` for whoever needs
that key; nothing else is affected.
"""
from __future__ import annotations

import base64
import enum
import logging
import re
from collections.abc import Callable, Collection, Iterable, Mapping
from dataclasses import replace
from datetime import date
from typing import Any

from . import crypto, crypto_v2, key_holders
from .chain import (
    FIRST_SIGHT,
    AcceptedRecord,
    FORMAT_ONE,
    FORMAT_TWO,
    KnownHead,
    OwnIdentity,
    TrustedIdentity,
    VaultRefused,
    VerifiedChain,
    VerifiedRecoveryKey,
    VerifiedVersion,
    require,
)
from .formats import recovery_keys_digest
from .held_identities import HeldIdentities
from .identity_keys import is_exposed, learned_exposed
from .pins_blob import LocalAnchors, Merged, stored_head
from .recovery_key_v2 import (
    KnownRecoveryKey,
    RemovalOwed,
    RotationOwed,
    listed_recovery_keys,
    require_note,
)
from .recovery_trust import AcceptedRecovery, Baseline, Binding
from .rewrap_rule import Seen
from .roster_pins import IdentityPinChangedError

logger = logging.getLogger(__name__)

_HEADS_V1, _HEADS = "vault_heads", "vault_heads_v2"
_KEYS_PINS, _OWN_KEYS, _EXPOSED = "keys_pins", "own_keys", "exposed"
_ITEMS, _COMPROMISED, _DISCARDED = "items_seen", "compromised", "discarded_vaults"
_NEWER_ACCOUNTS = "newer_accounts"
# Beside the identity pins, not in them: an older app reads those.
_IDENTITY_IDS = "identity_ids"
_COMPROMISED_SIGNING, _EXPOSED_SIGNING = "compromised_signing_keys", "exposed_signing_keys"
_REMOVED, _HAD_KEY, _OWED = "removed_recovery_keys", "had_recovery_key", "recovery_owed"
_REGISTERED, _REMOVAL = "registered_recovery_keys", "removal_owed"
# A change of the vault key that was sent and not answered yet.
_SENT = "sent_key_changes"
_CONFIRMATION = "device_confirmation_owed"
# The name a teammate had when their identity was first seen here.
_PIN_NAMES = "pin_names"
# The day a teammate's identity was first pinned here; none for pins from before this was noted.
_PIN_DAYS = "pin_days"
# Name and address of a pinned teammate, apart.
_PIN_PARTS = "pin_parts"
# The identities a vault key was sealed to from here, per vault and account.
_NAMED = "named_recipients"
# The day of the first verified read of a vault here, and whom it showed.
_FIRST_READS = "first_vault_reads"
# The pins that signed something over an identity id: proof that they claim it.
_ID_PROOFS = "identity_id_proofs"
_KNOWN = "known_recovery_keys"
# Recovery keys a vault listed here, with the vault's format then, and those that later vanished.
_LISTED, _GONE = "listed_recovery_keys", "gone_recovery_keys"
# Why a key among the gone ones is there although it never vanished: its removal was refused, with the day.
_REFUSED = "refused_removals"
# Of the removed keys: the day the service accepted a removal, and the day it refused to repeat one.
_CONFIRMED, _AGAIN = "confirmed_removals", "removals_refused_again"
# A key the person gave a new vault key although it had been removed, with the day they said so.
_KEPT = "kept_after_removal"
# The person said this vault stays without a recovery key.
_UNWANTED = "recovery_key_not_wanted"
# Label and public-key digest of a removed key this computer had verified, to name its paper later.
_REPLACED = "replaced_recovery_keys"
# Recovery keys whose registration was refused: the person was told to throw the paper away.
_THROWN = "thrown_away_recovery_keys"
# The public keys the latest removal of a key was for, noted before it is sent.  It ends with the wish to
# remove the key: with a yes to keep it, and with a refusal, after which it is asked about.
_REMOVED_AS = "removed_recovery_key_digests"
# Whom this computer had pinned when it first found itself without access to a vault.
_BASELINE = "recovery_baseline"
# What a recovery went on with, per vault and account.
_ACCEPTED = "recovery_accepted"
# Identities a person approved here by safety number, whichever vault it was for.
_COMPARED_HERE = "identities_compared_here"
#: How long after an access the note of an earlier loss counts again when access is lost anew.
#: A newer note would list whoever was first seen in between, so only an access that lasted
#: this long makes those identities known.
_NOTE_COUNTS_AGAIN_DAYS = 30
#: Everything kept about one vault, which goes when it is discarded.
_PER_VAULT = (
    _HEADS_V1, _HEADS, _ITEMS, _REMOVED, _HAD_KEY, _OWED, _REGISTERED, _REMOVAL, _KNOWN, _LISTED, _GONE, _REFUSED,
    _CONFIRMED, _AGAIN, _KEPT, _SENT, _FIRST_READS,
    _UNWANTED, _REPLACED, _THROWN, _REMOVED_AS, _BASELINE, _ACCEPTED, _NAMED,
    key_holders.SECTION)

#: The answers with status 503 that say the service did nothing.
_SWITCHED_OFF = frozenset({"feature_disabled", "vault_read_only"})
#: Confirmations owed by one account; the oldest goes first.
_MAX_DEVICE_NOTES = 16
#: Why the note of whom this computer knew was taken.
_WHY_NOTED = ("first_sight", "no_grant")
#: How the giver of a recovery came to be accepted.
_ACCEPTED_BY = ("yes", "tag", "known")

_HEX32 = re.compile(r"[0-9a-f]{64}")
_DAY = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")


def clearly_refused(status: int, code: str) -> bool:
    """Whether an answer to a change clearly says that nothing was done.

    A request that timed out does not say so, nor does a failing server,
    unless it says that the feature is switched off.
    """
    if not isinstance(status, int):
        return False
    if status == 503:
        return code in _SWITCHED_OFF
    return 400 <= status < 500 and status != 408


def removal_refused(status: int, code: str) -> bool:
    """The same for a removal, which "not found" does not settle: the key may stand."""
    return clearly_refused(status, code) and status != 404


class SeenWrite(enum.Enum):
    """Why what was seen of an item was not stored."""

    #: A higher revision is stored already.
    OLDER = "older"
    #: The same revision is stored with other content or another author; it stays.
    CONTRADICTS = "contradicts"


def _damaged() -> VaultRefused:
    return VaultRefused("local_state")


def _check(condition: object) -> None:
    require(condition, "local_state")


def _name(value: object) -> str:
    """An id of a caller, used as a key of the file."""
    require(isinstance(value, str) and bool(value), "unverified")
    return value


def _hex(value: object) -> str:
    """A 32-byte value of a caller, as it is stored."""
    require(isinstance(value, bytes) and len(value) == crypto.FINGERPRINT_BYTES, "unverified")
    return value.hex()


def _bytes32(value: object) -> bytes:
    _check(isinstance(value, str) and _HEX32.fullmatch(value) is not None)
    return bytes.fromhex(value)


def _table(state: Mapping[str, Any], key: str) -> dict[str, Any]:
    """A top-level map, empty if the file does not have it yet."""
    value = state.get(key, {})
    _check(isinstance(value, dict))
    return value


def _record(table: Mapping[str, Any], name: str) -> dict[str, Any]:
    value = table.get(name, {})
    _check(isinstance(value, dict))
    return value


def _entry(table: Mapping[str, Any], name: str) -> Any:
    """The entry under *name*, ``None`` if there is none.  ``null`` is damage."""
    if name not in table:
        return None
    _check(table[name] is not None)
    return table[name]


def _strings(value: object) -> list[str]:
    _check(isinstance(value, list) and all(isinstance(entry, str) for entry in value))
    return value


def _discarded(state: Mapping[str, Any], vault_id: str) -> bool:
    return vault_id in _strings(state.get(_DISCARDED, []))


def _head_of(state: Mapping[str, Any], vault_id: str) -> KnownHead | None:
    """The newest head stored under either key."""
    old = _entry(_table(state, _HEADS_V1), vault_id)
    new = _entry(_table(state, _HEADS), vault_id)
    try:
        head = stored_head(vault_id, old, new)
    except VaultRefused:
        raise _damaged() from None
    if head is None:
        return None
    require(head.format <= FORMAT_TWO, "update_app")
    return KnownHead(head.version, head.record_hash, head.format)


def _rotation_owed(vault_id: str, user_id: int, entry: object) -> RotationOwed:
    _check(isinstance(entry, dict))
    version, escrow_id = entry.get("version"), entry.get("escrow_id")
    _check(type(version) is int and version >= 1 and isinstance(escrow_id, str) and bool(escrow_id))
    return RotationOwed(vault_id, version, escrow_id, _bytes32(entry.get("keys_digest")), user_id)


def _removal_owed(vault_id: str, user_id: int, entry: object) -> RemovalOwed:
    _check(isinstance(entry, dict))
    version = entry.get("version")
    _check(type(version) is int and version >= 1)
    escrow_ids = _strings(entry.get("escrow_ids"))
    _check(bool(escrow_ids) and all(escrow_ids))
    removed_at = _entry(entry, "removed_at")
    _check(removed_at is None or (type(removed_at) is int and removed_at >= 1))
    return RemovalOwed(vault_id, version, user_id, frozenset(escrow_ids), removed_at)


#: No version of this computer to settle with, and nothing known that one was sealed to.
_NOTHING_MADE: tuple[int | None, frozenset[str]] = (None, frozenset())


def _noted_change(chain: VerifiedChain, stored: Mapping[str, Any]) -> tuple[int, frozenset[str]] | None:
    """The noted change of a removal note, if *chain* holds that very version."""
    made = stored.get("made")
    if made is None:
        return None
    _check(isinstance(made, dict))
    wanted = (made.get("version"), made.get("record_hash"))
    if not any((version.version, base64.b64encode(version.record_hash).decode()) == wanted
               for version in chain.versions):
        return None
    return int(made["version"]), frozenset(_strings(made.get("sealed_ids")))


def _settle_removal(
    state: dict[str, Any], chain: VerifiedChain, user_id: int, listed: Collection[str] | None,
    made: tuple[int | None, frozenset[str]],
) -> None:
    account = _account(user_id)
    notes = _record(_table(state, _REMOVAL), chain.vault_id)
    stored = _entry(notes, account)
    if stored is None:
        return
    version, sealed_ids = made if made != _NOTHING_MADE else (_noted_change(chain, stored) or _NOTHING_MADE)
    note = _removal_owed(chain.vault_id, user_id, stored)
    gone = listed is not None and not note.escrow_ids & set(listed)
    if note.removed_at is None:
        if gone:
            stored["removed_at"] = chain.head.version
        return
    if note.escrow_ids & sealed_ids:
        return
    if version is not None and version > max(note.version, note.removed_at):
        del notes[account]


def _account(user_id: object) -> str:
    require(type(user_id) is int and user_id >= 1, "unverified")
    return str(user_id)


def _note_to_keep(kept: RotationOwed | None, new: RotationOwed) -> RotationOwed:
    """The one place that decides between two notes of one vault: the higher version.

    At the same version the later one wins: it names the key a recovery was
    last tried with.
    """
    return new if kept is None or new.version >= kept.version else kept


def _seen(entry: object) -> Seen:
    _check(isinstance(entry, dict))
    revision, author = entry.get("revision"), entry.get("author_identity_id")
    _check(type(revision) is int and revision >= 1)
    _check("author_identity_id" in entry and (author is None or (isinstance(author, str) and bool(author))))
    public = entry.get("public_sha256")
    return Seen(
        revision, _bytes32(entry.get("ciphertext_sha256")), author, None if public is None else _bytes32(public))


def _merge_seen(stored: Seen, new: Seen) -> Seen | SeenWrite:
    if new.revision != stored.revision:
        return new if new.revision > stored.revision else SeenWrite.OLDER
    authors = {stored.author_identity_id, new.author_identity_id} - {None}
    publics = {stored.public_sha256, new.public_sha256} - {None}
    if new.ciphertext_sha256 != stored.ciphertext_sha256 or len(authors) > 1 or len(publics) > 1:
        return SeenWrite.CONTRADICTS
    # What one record knows and the other does not is added, never taken away.
    return Seen(stored.revision, stored.ciphertext_sha256, next(iter(authors), None), next(iter(publics), None))


class Format2State(HeldIdentities):
    """The new records of the state file.  The class that holds the file inherits this."""

    load: Callable[[], dict[str, Any]]
    update: Callable[[Callable[[dict[str, Any]], None]], None]

    # --- vault heads -------------------------------------------------------

    def known_head(self, vault_id: str) -> Any:
        """What to pass to ``verify_chain`` as ``known``: the stored head, or ``FIRST_SIGHT``.

        A discarded vault is not new: the service showing it again is refused.
        """
        state = self.load()
        require(not _discarded(state, _name(vault_id)), "vault_removed")
        head = _head_of(state, vault_id)
        return FIRST_SIGHT if head is None else head

    def record_known_head(
        self, vault_id: str, head: KnownHead, *, known: Any, also: key_holders.Note | None = None,
    ) -> None:
        """Store ``chain.known_head``.  Never an older version or format, never another record.

        *known* is what the chain was verified against.  If something else is
        stored by now, another writer was first (``head_moved``): read the
        vault again.  Only against that one is a head a contradiction.

        A head of the first format goes under both keys.  From the second on
        only the new one moves: an older app is shown the first format's part.
        """
        _name(vault_id)
        require(isinstance(head, KnownHead), "unverified")
        require(head.format <= FORMAT_TWO, "update_app")
        require(known is FIRST_SIGHT or isinstance(known, KnownHead), "unverified")
        checked_against = None if known is FIRST_SIGHT else known

        def record(state: dict[str, Any]) -> None:
            require(not _discarded(state, vault_id), "vault_removed")
            here = _head_of(state, vault_id)
            require(here in (checked_against, head), "head_moved")
            if here is not None:
                require(head.format >= here.format, "format_step_back")
                same = (head.version, head.record_hash) == (here.version, here.record_hash)
                require(head.version > here.version or same, "rolled_back")
            entry = {"version": head.version, "record_hash": head.record_hash.hex()}
            table = _table(state, _HEADS)
            table[vault_id] = {**_record(table, vault_id), **entry, "format": head.format}
            state[_HEADS] = table
            if head.format == FORMAT_ONE:
                old = _table(state, _HEADS_V1)
                old[vault_id] = {**_record(old, vault_id), **entry}
                state[_HEADS_V1] = old
            if also is not None:  # who holds this head's key, in the same write
                also(state)

        self.update_once_accepted(record)

    # --- keys of other people ----------------------------------------------

    def pinned_keys(self, user_id: int, identity_fingerprint: bytes, *, suite: str = crypto_v2.SUITE) -> bytes | None:
        """The pinned keys fingerprint of that identity of that person, or ``None``."""
        pins = _record(_table(self.load(), _KEYS_PINS), _pin_name(user_id, identity_fingerprint))
        return None if suite not in pins else _bytes32(pins[suite])

    def pin_keys(
        self, user_id: int, identity_fingerprint: bytes, keys_fingerprint: bytes, *,
        suite: str = crypto_v2.SUITE,
    ) -> None:
        """Pin at first sight; another value for a pinned one is refused, never stored.

        The identity must be pinned already.  Pins of earlier identities stay,
        as their identity pins do.
        """
        name = _pin_name(user_id, identity_fingerprint)
        _hex(keys_fingerprint)
        _name(suite)
        self.update_identities(lambda state: _pin_keys_in(state, name, suite, keys_fingerprint))

    def pin_approved(
        self, pins_change: Callable[[dict[str, str]], None], user_id: int, identity_fingerprint: bytes,
        keys_fingerprint: bytes | None,
    ) -> None:
        """Store what a person said yes to, the identity and its keys, in one write.

        *pins_change* writes the identity pin.  Another keys fingerprint than the
        stored one refuses, and so does ``None`` where one is stored: then
        neither is written.
        """
        name = _pin_name(user_id, identity_fingerprint)

        def pin(state: dict[str, Any]) -> None:
            pins_change(state.setdefault("identity_pins", {}))
            if keys_fingerprint is None:
                require(crypto_v2.SUITE not in _record(_table(state, _KEYS_PINS), name), "keys_changed")
            else:
                _pin_keys_in(state, name, crypto_v2.SUITE, keys_fingerprint)

        self.update_identities(pin)

    # --- the identity ids of pinned people ---------------------------------

    def bound_identity_ids(self, user_id: int, identity_fingerprint: bytes) -> frozenset[str]:
        """The ids stored for that pin: ``bound_ids`` of ``trust_identity``."""
        name = _pin_name(user_id, identity_fingerprint)
        table = _table(self.load(), _IDENTITY_IDS)
        _strings(list(table.values()))
        return frozenset(identity_id for identity_id, bound in table.items() if bound == name)

    def bind_identity_ids(
        self, identities: Iterable[TrustedIdentity], *, approved: Iterable[TrustedIdentity] = (),
        proven: Iterable[TrustedIdentity] = (), held_back: Collection[str] = (),
    ) -> frozenset[str]:
        """Store the ids of the pinned identities of one read; return those a person must approve.

        A pin takes the id it is first seen with, unless the id is *held_back*.
        Another one joins it only if it is *approved*; two new ones for one pin
        are both returned.  An id that another pin holds, or that two pins claim
        at once, is returned too: an id is chosen by the service, so this is a
        question and never a refusal.  An approval is of one id under one pin,
        and moves the id there.  A returned identity must not be used.

        *proven* are the pins that signed something over the id, verified with
        keys pinned before.  Such a pin takes the id without a question from one
        that never did; between two that did, it is a question.
        """
        entries, granted, signed = list(identities), list(approved), list(proven)
        require(all(isinstance(identity, TrustedIdentity) for identity in (*entries, *granted, *signed)),
                "unverified")

        def pair(identity: TrustedIdentity) -> tuple[str, str, int, str]:
            return (_name(identity.identity_id), _pin_name(identity.user_id, identity.fingerprint),
                    identity.user_id, identity.fingerprint.hex())

        pairs = {pair(identity) for identity in (*entries, *signed)}
        proofs_now = {pair(identity)[:2] for identity in signed}
        yes = frozenset(pair(identity)[:2] for identity in granted)
        later = frozenset(held_back)
        waiting: set[str] = set()
        asked: frozenset[str] | None = None  # what this read was told waits

        def bind(state: dict[str, Any]) -> None:
            waiting.clear()
            table = _table(state, _IDENTITY_IDS)
            _strings(list(table.values()))
            proofs = _table(state, _ID_PROOFS)
            pins = _table(state, "identity_pins")
            for _, name, user_id, fingerprint in pairs:
                require(name in pins or pins.get(str(user_id)) == fingerprint, "unverified")
            before = dict(table)
            for identity_id, name in sorted(proofs_now):
                stored = _entry(proofs, identity_id)
                claimers = [] if stored is None else _strings(stored)
                if name not in claimers:
                    claimers = [*claimers, name]
                    proofs[identity_id] = claimers
                    state[_ID_PROOFS] = proofs
                if table.get(identity_id) not in claimers:
                    table[identity_id] = name
            # What a pin held before this read and still holds; a proof of an
            # earlier identity in the same read does not count against its own.
            taken = {pin for identity_id, pin in before.items() if table.get(identity_id) == pin}
            new: dict[str, str] = {}
            for identity_id, name, _, _ in sorted(pairs):
                bound = table.get(identity_id)
                if bound == name:
                    continue
                if (identity_id, name) not in yes:
                    rivals = {other for other, pin, _, _ in pairs
                              if pin == name and (other, pin) not in proofs_now}
                    claims = {pin for other, pin, _, _ in pairs if other == identity_id}
                    if (bound is not None or identity_id in later or len(claims) > 1
                            or name in taken or len(rivals) > 1):
                        waiting.add(identity_id)
                        continue
                new[identity_id] = name
            if asked is not None and waiting - asked:
                raise IdentityPinChangedError("another identity holds this id by now")
            if new or table != before:
                state[_IDENTITY_IDS] = {**table, **new}

        self.update_identities(bind)
        asked = frozenset(waiting)
        return asked

    def identity_id_proven(self, identity: TrustedIdentity) -> bool:
        """Whether this pin holds the id and has signed something over it."""
        name = _pin_name(identity.user_id, identity.fingerprint)
        state = self.load()
        claimers = _entry(_table(state, _ID_PROOFS), _name(identity.identity_id))
        holder = _entry(_table(state, _IDENTITY_IDS), identity.identity_id)
        return holder == name and claimers is not None and name in _strings(claimers)

    def identity_id_holder(self, identity_id: str) -> tuple[int, bytes] | None:
        """The pin an id is bound to, as user id and identity fingerprint."""
        table = _table(self.load(), _IDENTITY_IDS)
        _strings(list(table.values()))
        name = _entry(table, _name(identity_id))
        if name is None:
            return None
        user_id, _, fingerprint = name.partition(":")
        _check(user_id.isdigit())
        return int(user_id), _bytes32(fingerprint)

    def known_name(self, user_id: int) -> str | None:
        """What this computer first called a teammate; ``None``: it never noted a name."""
        name = _entry(_table(self.load(), _PIN_NAMES), _account(user_id))
        _check(name is None or (isinstance(name, str) and bool(name)))
        return name

    def pin_names(self) -> dict[int, str]:
        table = _table(self.load(), _PIN_NAMES)
        _check(all(key.isdigit() and isinstance(name, str) for key, name in table.items()))
        return {int(key): name for key, name in table.items()}

    def first_seen(self, user_id: int) -> date | None:
        """The day this computer first pinned them; ``None``: not noted."""
        day = _entry(_table(self.load(), _PIN_DAYS), _account(user_id))
        _check(day is None or (isinstance(day, str) and _DAY.fullmatch(day) is not None))
        return None if day is None else date.fromisoformat(day)

    def pin_parts(self) -> dict[int, tuple[str, str]]:
        table = _table(self.load(), _PIN_PARTS)
        _check(all(key.isdigit() and len(_strings(value)) == 2 for key, value in table.items()))
        return {int(key): (value[0], value[1]) for key, value in table.items()}

    def has_seen_vault(self, vault_id: str) -> bool:
        """Whether a head of this vault is stored; says nothing about the head."""
        state = self.load()
        return any(_entry(_table(state, key), _name(vault_id)) is not None for key in (_HEADS_V1, _HEADS))

    def first_read(self, vault_id: str) -> tuple[date, frozenset[int]] | None:
        """The day of the first read of this vault and whom it showed; ``None``: known from before."""
        entry = _entry(_table(self.load(), _FIRST_READS), _name(vault_id))
        if entry is None:
            return None
        _check(isinstance(entry, dict))
        day, user_ids = entry.get("day"), entry.get("user_ids")
        _check(isinstance(day, str) and _DAY.fullmatch(day) is not None and isinstance(user_ids, list)
               and all(type(user_id) is int for user_id in user_ids))
        return date.fromisoformat(day), frozenset(user_ids)

    def note_first_read(self, vault_id: str, *, day: str, user_ids: Collection[int]) -> None:
        _name(vault_id)
        _name(day)

        def record(state: dict[str, Any]) -> None:
            table = _table(state, _FIRST_READS)
            if vault_id not in table and not _discarded(state, vault_id):
                table[vault_id] = {"day": day, "user_ids": sorted(user_ids)}
                state[_FIRST_READS] = table

        self.update(record)

    def remember_names(
        self, names: Mapping[int, str], *, first_pinned: Iterable[int] = (), day: str = "",
        parts: Mapping[int, tuple[str, str]] | None = None,
    ) -> None:
        """Note the names of pinned teammates, and the day of those pinned just now.  The first one stays."""
        new = {_account(user_id): _name(name) for user_id, name in names.items()}
        days = {_account(user_id): day for user_id in first_pinned}
        apart = {_account(user_id): list(value) for user_id, value in (parts or {}).items()}

        def record(state: dict[str, Any]) -> None:
            table = _table(state, _PIN_NAMES)
            added = {account: name for account, name in new.items() if account not in table}
            if added:
                state[_PIN_NAMES] = {**table, **added}
            split = {account: apart[account] for account in added if account in apart}
            if split:  # only with the name they belong to
                state[_PIN_PARTS] = {**_table(state, _PIN_PARTS), **split}
            noted = _table(state, _PIN_DAYS)
            fresh = {account: value for account, value in days.items() if account not in noted}
            if fresh:
                state[_PIN_DAYS] = {**noted, **fresh}

        if new or days:
            self.update_identities(record)

    # --- our own keys ------------------------------------------------------

    def published_keys(self, identity_fingerprint: bytes) -> bytes | None:
        """The fingerprint of our keys record as first read back, for this identity only."""
        entry = _entry(_table(self.load(), _OWN_KEYS), _hex(identity_fingerprint))
        if entry is None:
            return None
        _check(isinstance(entry, dict))
        require(entry.get("suite") == crypto_v2.SUITE, "update_app")
        return _bytes32(entry.get("keys_fingerprint"))

    def record_published_keys(
        self, identity_fingerprint: bytes, keys_fingerprint: bytes, *, read_back_at: str,
    ) -> None:
        """Store our keys record once it was read back good.  A reset starts an entry of its own."""
        name, shown = _hex(identity_fingerprint), _hex(keys_fingerprint)
        _name(read_back_at)

        def record(state: dict[str, Any]) -> None:
            table = _table(state, _OWN_KEYS)
            entry = _record(table, name)
            if entry:
                require(entry.get("suite") == crypto_v2.SUITE, "update_app")
                require(_bytes32(entry.get("keys_fingerprint")) == keys_fingerprint, "own_keys_differ")
                return
            table[name] = {"suite": crypto_v2.SUITE, "keys_fingerprint": shown, "first_read_at": read_back_at}
            state[_OWN_KEYS] = table

        self.update(record)

    # --- the exposed mark --------------------------------------------------

    def exposed_mark(self, identity_fingerprint: bytes) -> str | None:
        """The stored mark about this identity: ``kept`` and ``anchors.exposed`` of the rules."""
        return _mark_in(self.load(), _hex(identity_fingerprint))

    def is_identity_exposed(self, identity_fingerprint: bytes, *, signing_key: bytes) -> bool:
        """Whether this identity, or the signing key it holds, was ever marked."""
        if _hex(signing_key) in _marks(self.load(), _EXPOSED_SIGNING):
            return True
        return is_exposed(self.exposed_mark(identity_fingerprint), identity_fingerprint)

    def learn_exposed(self, identity_fingerprint: bytes, wire: Any, *, signing_key: bytes) -> bool:
        """Apply ``learned_exposed`` to our identity object; say whether it is exposed.

        Marks are only added, so no writer can lose one: neither a slower one
        nor one that still holds the identity from before a reset.
        """
        mine = _hex(identity_fingerprint)
        held = _hex(signing_key)
        exposed = False

        def learn(state: dict[str, Any]) -> None:
            nonlocal exposed
            marked = learned_exposed(_mark_in(state, mine), identity_fingerprint, wire)
            keys = _marks(state, _EXPOSED_SIGNING)
            if held in keys:
                marked = mine
            exposed = marked is not None
            if marked is not None and held not in keys:
                state[_EXPOSED_SIGNING] = [*keys, held]
            if marked is not None and _mark_in(state, mine) is None:
                state[_EXPOSED] = [*state.get(_EXPOSED, []), marked]

        self.update(learn)
        return exposed

    def mark_exposed(self, identity_fingerprint: bytes, *, signing_key: bytes) -> None:
        """For a bundle handed to this computer that says so."""
        self.learn_exposed(
            identity_fingerprint, {"fingerprint": _hex(identity_fingerprint), "bundle_sent_v1": True},
            signing_key=signing_key)

    # --- items -------------------------------------------------------------

    def items_seen(self, vault_id: str) -> dict[str, Seen]:
        entries = _record(_table(self.load(), _ITEMS), _name(vault_id))
        return {item_id: _seen(entry) for item_id, entry in entries.items()}

    def record_items_seen(self, vault_id: str, seen: Mapping[str, Seen]) -> dict[str, SeenWrite]:
        """Store what ``seen_record`` returned, by item id.  Returns what was not stored, and why."""
        _name(vault_id)
        new = dict(seen)
        for item_id, entry in new.items():
            _name(item_id)
            require(isinstance(entry, Seen) and type(entry.revision) is int and entry.revision >= 1, "unverified")
            _hex(entry.ciphertext_sha256)
        refused: dict[str, SeenWrite] = {}

        def record(state: dict[str, Any]) -> None:
            refused.clear()
            if not new or _discarded(state, vault_id):
                return
            table = _table(state, _ITEMS)
            entries = _record(table, vault_id)
            for item_id, entry in new.items():
                stored = _entry(entries, item_id)
                merged = entry if stored is None else _merge_seen(_seen(stored), entry)
                if isinstance(merged, SeenWrite):
                    refused[item_id] = merged
                    continue
                kept = dict(stored or {})
                if stored is not None and merged.revision != stored["revision"]:
                    # A digest is of one revision.
                    kept.pop("public_sha256", None)
                entries[item_id] = {
                    **kept, "revision": merged.revision,
                    "ciphertext_sha256": merged.ciphertext_sha256.hex(),
                    "author_identity_id": merged.author_identity_id,
                }
                if merged.public_sha256 is not None:
                    entries[item_id]["public_sha256"] = merged.public_sha256.hex()
            table[vault_id] = entries
            state[_ITEMS] = table

        self.update(record)
        return refused

    def forget_items(self, vault_id: str) -> None:
        """Drop the item records of a vault that is gone."""
        _name(vault_id)

        def forget(state: dict[str, Any]) -> None:
            _table(state, _ITEMS).pop(vault_id, None)

        self.update(forget)

    def forget_item(self, vault_id: str, item_id: str) -> None:
        """Drop the record of one item, once the service accepted its deletion."""
        _name(vault_id)
        _name(item_id)

        def forget(state: dict[str, Any]) -> None:
            _drop_entry(state, _ITEMS, vault_id, item_id)

        self.update(forget)

    # --- compromised identities --------------------------------------------

    #: Reports that could not be stored: fingerprints and signing keys, for this process.
    _unstored_reports: tuple[frozenset[str], frozenset[str]] = (frozenset(), frozenset())

    def compromised_identities(self) -> frozenset[bytes]:
        """The fingerprints of every identity ever seen marked compromised."""
        stored = frozenset(_strings(self.load().get(_COMPROMISED, [])))
        return frozenset(map(_bytes32, stored | self._unstored_reports[0]))

    def compromised_signing_keys(self) -> frozenset[bytes]:
        """Their signing keys, so that new identity keys or a new id do not wash the mark off."""
        stored = frozenset(_strings(self.load().get(_COMPROMISED_SIGNING, [])))
        return frozenset(map(_bytes32, stored | self._unstored_reports[1]))

    def remember_compromised(
        self, identity_fingerprints: Iterable[bytes], *, signing_keys: Iterable[bytes]
    ) -> None:
        new = [_hex(value) for value in identity_fingerprints]
        keys = [_hex(value) for value in signing_keys]

        def record(state: dict[str, Any]) -> None:
            _add(state, _COMPROMISED, new)
            _add(state, _COMPROMISED_SIGNING, keys)

        self.update(record)

    def note_reported(self, identity_fingerprints: Iterable[bytes], *, signing_keys: Iterable[bytes]) -> None:
        """``remember_compromised`` for a report seen in a read: writes only what is new, never stops it."""
        fingerprints, keys = list(identity_fingerprints), list(signing_keys)
        state = self.load()
        if {_hex(value) for value in fingerprints} <= set(_strings(state.get(_COMPROMISED, []))) \
                and {_hex(value) for value in keys} <= set(_strings(state.get(_COMPROMISED_SIGNING, []))):
            return
        try:
            self.remember_compromised(fingerprints, signing_keys=keys)
        except Exception as exc:  # noqa: BLE001 - a read never fails over this; the next one tries again
            known = self._unstored_reports
            unstored = (known[0] | {_hex(value) for value in fingerprints},
                        known[1] | {_hex(value) for value in keys})
            if unstored != known:
                self._unstored_reports = unstored
                logger.warning(
                    "A report about a vault identity could not be stored (%s); it counts until this app closes.",
                    type(exc).__name__)

    # --- vault recovery keys -----------------------------------------------

    def removed_recovery_keys(self, vault_id: str) -> frozenset[str]:
        return frozenset(_strings(_table(self.load(), _REMOVED).get(_name(vault_id), [])))

    def remember_removed_recovery_key(self, vault_id: str, escrow_id: str, *, confirmed_on: str = "") -> None:
        """Never seal to this key again; *confirmed_on* is the day the service accepted the removal."""
        _name(vault_id)
        _name(escrow_id)

        def record(state: dict[str, Any]) -> None:
            if not _discarded(state, vault_id):
                table = _table(state, _REMOVED)
                _add(table, vault_id, [escrow_id])
                state[_REMOVED] = table
                _keep_trace(state, vault_id, escrow_id, confirmed_on)
                _drop_entry(state, _REGISTERED, vault_id, escrow_id)
                _drop_entry(state, _KNOWN, vault_id, escrow_id)
                _drop_entry(state, _LISTED, vault_id, escrow_id)
                _drop_gone(state, vault_id, escrow_id)
                _drop_mark(state, _AGAIN, vault_id, escrow_id)
                _drop_mark(state, _KEPT, vault_id, escrow_id)
                if confirmed_on:
                    _set_mark(state, _CONFIRMED, vault_id, escrow_id, confirmed_on)

        self.update(record)

    def note_removed_as(self, vault_id: str, escrow_id: str, keys_digest: bytes | None) -> None:
        """Before a removal: which public keys it is for; what an earlier one was for no longer counts.

        Another key listed under the same id later is not the one that was to go.
        ``None``: they can't be read, or the vault is of the first format.
        """
        _name(vault_id)
        _name(escrow_id)
        require(keys_digest is None or (isinstance(keys_digest, bytes) and len(keys_digest) == 32), "unverified")
        if keys_digest is None and escrow_id not in _record(_table(self.load(), _REMOVED_AS), vault_id):
            return

        def record(state: dict[str, Any]) -> None:
            if keys_digest is None:
                _drop_mark(state, _REMOVED_AS, vault_id, escrow_id)
            elif not _discarded(state, vault_id):
                _set_mark(state, _REMOVED_AS, vault_id, escrow_id, keys_digest.hex())

        self.update(record)

    def removed_as(self, vault_id: str) -> dict[str, bytes]:
        """The noted public keys of removals, by recovery key; not every removal has them."""
        entries = _record(_table(self.load(), _REMOVED_AS), _name(vault_id))
        return {escrow_id: _bytes32(digest) for escrow_id, digest in entries.items()}

    def replaced_recovery_keys(self, vault_id: str) -> dict[str, tuple[str, bytes, str]]:
        """Removed keys this computer had verified: label, public-key digest and the day, if known."""
        entries = _record(_table(self.load(), _REPLACED), _name(vault_id))
        said: dict[str, tuple[str, bytes, str]] = {}
        for escrow_id, entry in entries.items():
            _check(isinstance(entry, dict))
            label, day = entry.get("label"), entry.get("removed")
            _check(isinstance(label, str) and isinstance(day, str))
            said[escrow_id] = (label, _bytes32(entry.get("keys_digest")), day)
        return said

    def removal_confirmed_on(self, vault_id: str, escrow_id: str) -> str:
        """The day the service accepted the removal; empty when this computer does not know."""
        return str(_record(_table(self.load(), _CONFIRMED), _name(vault_id)).get(_name(escrow_id), ""))

    def removals_refused_again(self, vault_id: str) -> frozenset[str]:
        """Removed keys that are listed and that the service refused to remove once more."""
        return frozenset(_record(_table(self.load(), _AGAIN), _name(vault_id)))

    def recovery_keys_kept_after_removal(self, vault_id: str) -> dict[str, str]:
        return {key: str(day) for key, day in _record(_table(self.load(), _KEPT), _name(vault_id)).items()}

    def vaults_with_kept_removals(self) -> list[str]:
        return sorted(vault_id for vault_id, entries in _table(self.load(), _KEPT).items() if entries)

    def keep_removed_recovery_key(self, vault_id: str, escrow_id: str, *, day: str) -> None:
        """The person wants a removed key to have the new vault key after all."""
        _name(vault_id)
        _name(escrow_id)
        _name(day)

        def record(state: dict[str, Any]) -> None:
            if _discarded(state, vault_id):
                return
            removed = _table(state, _REMOVED)
            removed[vault_id] = [entry for entry in _strings(removed.get(vault_id, [])) if entry != escrow_id]
            state[_REMOVED] = removed
            _drop_mark(state, _AGAIN, vault_id, escrow_id)
            _drop_mark(state, _REMOVED_AS, vault_id, escrow_id)
            _drop_gone(state, vault_id, escrow_id)  # or the next change would ask a second time
            _set_mark(state, _KEPT, vault_id, escrow_id, day)
            # No change of the vault key is owed for a key that is kept.
            table = _table(state, _REMOVAL)
            notes = _record(table, vault_id)
            for account, stored in list(notes.items()):
                _check(isinstance(stored, dict))
                left = [entry for entry in _strings(stored.get("escrow_ids")) if entry != escrow_id]
                if left:
                    stored["escrow_ids"] = left
                else:
                    del notes[account]

        self.update(record)

    def gone_recovery_keys(self, vault_id: str) -> frozenset[str]:
        """Keys this vault listed here before and then no longer did."""
        return frozenset(_strings(_table(self.load(), _GONE).get(_name(vault_id), [])))

    def note_listed_recovery_keys(self, vault_id: str, listed: Collection[str], *, vault_format: int) -> None:
        """Remember what a complete, verified vault lists, and which keys it no longer does.

        A key listed under an earlier format that is missing went with the upgrade.
        """
        _name(vault_id)
        now = {_name(escrow_id) for escrow_id in listed}

        def settled(state: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
            gone = _strings(_table(state, _GONE).get(vault_id, []))
            before = _record(_table(state, _LISTED), vault_id)
            kept = {escrow_id: vault_format for escrow_id in sorted(now - set(gone))}
            vanished = [escrow_id for escrow_id, then in before.items() if escrow_id not in now and then == vault_format]
            # A key kept after a removal has vanished too, also without a read in between.
            vanished += [
                escrow_id for escrow_id in _record(_table(state, _KEPT), vault_id)
                if escrow_id not in now and before.get(escrow_id, vault_format) == vault_format]
            return kept, list(dict.fromkeys([*gone, *vanished]))

        def ended(state: dict[str, Any]) -> list[tuple[str, str]]:
            """Marks about keys that are not listed as usable any more.

            That a key was kept after a removal outlasts a read without it; it ends
            where the key went with an upgrade.
            """
            before = _record(_table(state, _LISTED), vault_id)
            upgraded = [(_KEPT, escrow_id) for escrow_id in _record(_table(state, _KEPT), vault_id)
                        if escrow_id not in now and before.get(escrow_id, vault_format) != vault_format]
            return upgraded + [(key, escrow_id) for key in (_REFUSED, _AGAIN)
                               for escrow_id in _record(_table(state, key), vault_id) if escrow_id not in now]

        def differs(state: dict[str, Any]) -> bool:
            kept, gone = settled(state)
            return (kept != _record(_table(state, _LISTED), vault_id)
                    or gone != _strings(_table(state, _GONE).get(vault_id, [])) or bool(ended(state)))

        if not differs(self.load()):
            return

        def record(state: dict[str, Any]) -> None:
            if not _discarded(state, vault_id):
                kept, gone = settled(state)
                for key, escrow_id in ended(state):
                    _drop_mark(state, key, vault_id, escrow_id)
                for key, value in ((_LISTED, kept), (_GONE, gone)):
                    table = _table(state, key)
                    table[vault_id] = value
                    state[key] = table

        self.update(record)

    def accept_gone_recovery_key(self, vault_id: str, escrow_id: str) -> None:
        """The person wants a key that had vanished; it counts as listed from the next read."""
        _name(vault_id)
        _name(escrow_id)

        def record(state: dict[str, Any]) -> None:
            _drop_gone(state, vault_id, escrow_id)
            _drop_mark(state, _REMOVED_AS, vault_id, escrow_id)

        self.update(record)

    def refused_recovery_removals(self, vault_id: str) -> dict[str, str]:
        """The keys still to be removed because the service refused it, with the day it did."""
        entries = _record(_table(self.load(), _REFUSED), _name(vault_id))
        return {escrow_id: str(day) for escrow_id, day in entries.items()}

    def refused_removal_vaults(self) -> list[str]:
        return sorted(vault_id for vault_id, entries in _table(self.load(), _REFUSED).items() if entries)

    def mark_removal_refused(self, vault_id: str, escrow_id: str, *, day: str) -> None:
        """The person wanted this key removed and the service said no.

        It no longer counts as removed; like a key that vanished and came back,
        it gets no new vault key before somebody said to keep it.  A key that
        already counted as removed stays so: only the refusal is noted.
        """
        _name(vault_id)
        _name(escrow_id)

        def record(state: dict[str, Any]) -> None:
            if _discarded(state, vault_id):
                return
            _drop_mark(state, _REMOVED_AS, vault_id, escrow_id)
            if escrow_id in _strings(_table(state, _REMOVED).get(vault_id, [])):
                _set_mark(state, _AGAIN, vault_id, escrow_id, day)
                return
            _drop_entry(state, _LISTED, vault_id, escrow_id)
            for key, value in ((_GONE, None), (_REFUSED, day)):
                table = _table(state, key)
                if value is None:
                    _add(table, vault_id, [escrow_id])
                else:
                    table[vault_id] = {**_record(table, vault_id), escrow_id: value}
                state[key] = table

        self.update(record)

    def end_refused_removals(self, vault_id: str) -> None:
        """An upgrade removes every recovery key: nothing is left to ask or say about them."""
        for escrow_id in self.refused_recovery_removals(vault_id):
            self.accept_gone_recovery_key(vault_id, escrow_id)
        marked = [(_AGAIN, key) for key in self.removals_refused_again(vault_id)]
        marked += [(_KEPT, key) for key in self.recovery_keys_kept_after_removal(vault_id)]
        if marked:
            self.update(lambda state: [_drop_mark(state, key, vault_id, escrow_id) for key, escrow_id in marked])

    def known_recovery_keys(self, vault_id: str) -> dict[str, KnownRecoveryKey]:
        """The recovery keys this computer verified, by id: ``known`` of the rules."""
        entries = _record(_table(self.load(), _KNOWN), _name(vault_id))
        return {escrow_id: _known_key(entry) for escrow_id, entry in entries.items()}

    def remember_known_recovery_key(self, key: VerifiedRecoveryKey, *, day: str) -> None:
        """For a key made here or whose record verified under the owner; the first one stays."""
        require(isinstance(key, VerifiedRecoveryKey) and key.owner_verified, "unverified")
        _name(day)
        vault_id, escrow_id = key.vault_id, key.escrow_id
        digest = recovery_keys_digest(key.public_key, key.proof_public_key)

        def record(state: dict[str, Any]) -> None:
            if _discarded(state, vault_id) or escrow_id in _strings(_table(state, _REMOVED).get(vault_id, [])):
                return
            table = _table(state, _KNOWN)
            entries = _record(table, vault_id)
            stored = _entry(entries, escrow_id)
            before = None if stored is None else _known_key(stored)
            if before is not None and before.keys_digest != digest:
                return
            entries[escrow_id] = {
                **(stored or {}), "label": key.label, "keys_digest": digest.hex(),
                "first_verified": day if before is None else before.first_verified,
            }
            table[vault_id] = entries
            state[_KNOWN] = table

        self.update(record)

    def registered_recovery_keys(self, vault_id: str) -> dict[str, bytes]:
        """Recovery keys made on this computer that are not yet proven to have the vault key.

        By id, with the digest of the public keys made here.
        """
        entries = _record(_table(self.load(), _REGISTERED), _name(vault_id))
        return {escrow_id: _registered(entry) for escrow_id, entry in entries.items()}

    def registered_owner_tags(self, vault_id: str) -> dict[str, bytes]:
        """Of those keys, by id: the owner tag each was registered with, where one is noted."""
        entries = _record(_table(self.load(), _REGISTERED), _name(vault_id))
        return {
            escrow_id: _bytes32(entry["owner_tag"]) for escrow_id, entry in entries.items()
            if "owner_tag" in _record(entries, escrow_id)}

    def sent_kept_keys(self, vault_id: str) -> frozenset[str]:
        """Of the kept keys, those a request with the vault key sealed to them went out for."""
        entries = _record(_table(self.load(), _REGISTERED), _name(vault_id))
        sent = {escrow_id: _record(entries, escrow_id).get("sent", False) for escrow_id in entries}
        _check(all(isinstance(mark, bool) for mark in sent.values()))
        return frozenset(escrow_id for escrow_id, mark in sent.items() if mark)

    def mark_kept_keys_sent(self, vault_id: str, escrow_ids: Iterable[str]) -> None:
        """Before the request: from now on the service may hold the vault key sealed to these."""
        _name(vault_id)
        ids = [_name(escrow_id) for escrow_id in escrow_ids]

        def mark(state: dict[str, Any]) -> None:
            table = _table(state, _REGISTERED)
            entries = _record(table, vault_id)
            if found := [escrow_id for escrow_id in ids if escrow_id in entries]:
                for escrow_id in found:
                    entries[escrow_id] = {**_record(entries, escrow_id), "sent": True}
                table[vault_id] = entries
                state[_REGISTERED] = table

        self.update(mark)

    def remember_registered_recovery_key(
        self, key: VerifiedRecoveryKey, *, version: int | None = None, tag: bytes | None = None,
    ) -> None:
        """For a key made here (``MadeRecoveryKey.facts``), before its grant is sent."""
        require(isinstance(key, VerifiedRecoveryKey) and key.owner_verified, "unverified")
        vault_id, escrow_id = key.vault_id, key.escrow_id
        digest = recovery_keys_digest(key.public_key, key.proof_public_key)

        def record(state: dict[str, Any]) -> None:
            if _discarded(state, vault_id) or escrow_id in _strings(_table(state, _REMOVED).get(vault_id, [])):
                return
            table = _table(state, _REGISTERED)
            entries = _record(table, vault_id)
            if _entry(entries, escrow_id) is None:
                entries[escrow_id] = {
                    "keys_digest": digest.hex(), **({} if version is None else {"version": version}),
                    **({} if tag is None else {"owner_tag": tag.hex()})}
                table[vault_id] = entries
                state[_REGISTERED] = table

        self.update(record)

    def unlisted_recovery_key_note(self, vault_id: str, escrow_id: str) -> tuple[int | None, bool]:
        """Of a kept key: the vault version it was made at, and whether "not listed" was said."""
        entries = _record(_table(self.load(), _REGISTERED), _name(vault_id))
        entry = _record(entries, _name(escrow_id))
        version, said = entry.get("version"), entry.get("unlisted_said", False)
        _check(version is None or type(version) is int)
        _check(isinstance(said, bool))
        return version, said

    def note_unlisted_said(self, vault_id: str, escrow_id: str) -> None:
        _name(vault_id)
        _name(escrow_id)

        def record(state: dict[str, Any]) -> None:
            table = _table(state, _REGISTERED)
            entries = _record(table, vault_id)
            entry = _entry(entries, escrow_id)
            if entry is not None:
                entries[escrow_id] = {**entry, "unlisted_said": True}
                table[vault_id] = entries
                state[_REGISTERED] = table

        self.update(record)

    def throw_away_recovery_key(self, vault_id: str, escrow_id: str) -> None:
        """The registration was refused: the kept note goes, and that the paper was to go is kept."""
        _name(vault_id)
        _name(escrow_id)

        def record(state: dict[str, Any]) -> None:
            if not _discarded(state, vault_id):
                _add_to(state, _THROWN, vault_id, [escrow_id])
            _drop_entry(state, _REGISTERED, vault_id, escrow_id)

        self.update(record)

    def thrown_away_recovery_keys(self, vault_id: str) -> frozenset[str]:
        return frozenset(_strings(_table(self.load(), _THROWN).get(_name(vault_id), [])))

    def forget_registered_recovery_key(self, vault_id: str, escrow_id: str) -> None:
        """Once its grant is proven."""
        _name(vault_id)
        _name(escrow_id)

        def forget(state: dict[str, Any]) -> None:
            _drop_entry(state, _REGISTERED, vault_id, escrow_id)

        self.update(forget)

    def had_recovery_key(self, vault_id: str) -> bool | None:
        """``None``: nothing is known here."""
        value = _entry(_table(self.load(), _HAD_KEY), _name(vault_id))
        _check(value is None or isinstance(value, bool))
        return value

    def recovery_key_unwanted(self, vault_id: str) -> bool:
        value = _entry(_table(self.load(), _UNWANTED), _name(vault_id))
        return value is not None and _strings(value) is not None

    def unwanted_warned(self, vault_id: str) -> frozenset[str]:
        """The listed keys already warned about since the person said they want none."""
        value = _entry(_table(self.load(), _UNWANTED), _name(vault_id))
        return frozenset(() if value is None else _strings(value))

    def note_unwanted_warned(self, vault_id: str, escrow_ids: Collection[str]) -> None:
        _name(vault_id)
        ids = [_name(escrow_id) for escrow_id in escrow_ids]

        def record(state: dict[str, Any]) -> None:
            table = _table(state, _UNWANTED)
            stored = _entry(table, vault_id)
            if stored is not None:
                table[vault_id] = sorted({*_strings(stored), *ids})
                state[_UNWANTED] = table

        self.update(record)

    def mark_recovery_key_unwanted(self, vault_id: str, unwanted: bool) -> None:
        """The person's word that this vault stays without a recovery key, or its end."""
        _name(vault_id)
        if not unwanted and not self.recovery_key_unwanted(vault_id):
            return

        def record(state: dict[str, Any]) -> None:
            if _discarded(state, vault_id):
                return
            table = _table(state, _UNWANTED)
            if unwanted:
                table[vault_id] = []  # said anew: what was warned about before counts again
            else:
                table.pop(vault_id, None)
            state[_UNWANTED] = table

        self.update(record)

    def recovery_reminder_vaults(self) -> list[str]:
        """Vaults with a note that may be worth a line about their recovery key, or about a recovery."""
        state = self.load()
        owed = [vault_id for vault_id, had in _table(state, _HAD_KEY).items() if had is True]
        half = [vault_id for vault_id, entries in _table(state, _REGISTERED).items() if entries]
        return sorted({*owed, *half, *_table(state, _UNWANTED), *_table(state, _OWED)})

    def restore_had_recovery_key(self, vault_id: str, had: bool | None) -> None:
        """Put back what was noted before an upgrade that the service refused."""
        if had is not None:
            self.record_had_recovery_key(vault_id, had)
            return
        _name(vault_id)

        def forget(state: dict[str, Any]) -> None:
            table = _table(state, _HAD_KEY)
            table.pop(vault_id, None)
            state[_HAD_KEY] = table

        self.update(forget)

    def report_marks(self, vault_id: str) -> tuple[frozenset[bytes], frozenset[bytes], Any]:
        """Everything noted about reports, from one reading of the file."""
        state = self.load()
        fingerprints, keys = (
            frozenset(_strings(state.get(table, []))) | unstored
            for table, unstored in zip((_COMPROMISED, _COMPROMISED_SIGNING), self._unstored_reports))
        return (
            frozenset(map(_bytes32, fingerprints)), frozenset(map(_bytes32, keys)),
            self.reported_grant_note(vault_id, state),
        )

    def record_had_recovery_key(self, vault_id: str, had: bool) -> None:
        """Noted at an upgrade, or a person's answer; the last one said counts."""
        _name(vault_id)
        require(isinstance(had, bool), "unverified")

        def record(state: dict[str, Any]) -> None:
            if not _discarded(state, vault_id):
                table = _table(state, _HAD_KEY)
                table[vault_id] = had
                state[_HAD_KEY] = table

        self.update(record)

    def rotation_owed(self, vault_id: str, user_id: int) -> RotationOwed | None:
        """The note of this account; another account's recovery asks nothing of it."""
        entry = _entry(_record(_table(self.load(), _OWED), _name(vault_id)), _account(user_id))
        return None if entry is None else _rotation_owed(vault_id, user_id, entry)

    def owe_rotation(self, note: RotationOwed, *, also: Callable[[dict[str, Any]], None] | None = None) -> None:
        """Write the note of a recovery, before the request is sent; *also* goes into the same write."""
        require(isinstance(note, RotationOwed), "unverified")
        require_note(note)
        vault_id, account, digest = note.vault_id, _account(note.user_id), note.keys_digest.hex()

        def record(state: dict[str, Any]) -> None:
            if _discarded(state, vault_id):
                return
            table = _table(state, _OWED)
            notes = _record(table, vault_id)
            stored = _entry(notes, account)
            kept = None if stored is None else _rotation_owed(vault_id, note.user_id, stored)
            if _note_to_keep(kept, note) is note:
                notes[account] = {
                    **(stored or {}), "version": note.version, "escrow_id": note.escrow_id, "keys_digest": digest}
                table[vault_id] = notes
                state[_OWED] = table
            if also is not None:
                also(state)

        self.update(record)

    def sent_key_change(self, vault_id: str, user_id: int) -> tuple[int, str, float] | None:
        """Number, record hash and time of sending of a version this account sent and has not seen answered."""
        entry = _entry(_record(_table(self.load(), _SENT), _name(vault_id)), _account(user_id))
        if entry is None:
            return None
        version = entry.get("version")
        _check(type(version) is int)
        sent_at = entry.get("sent_at")
        return version, str(entry.get("record_hash")), float(sent_at) if type(sent_at) in (int, float) else 0.0

    def named_recipients(self, vault_id: str, user_id: int) -> frozenset[str]:
        """Whom this account sealed the key of this vault to from here."""
        entry = _entry(_record(_table(self.load(), _NAMED), _name(vault_id)), _account(user_id))
        return frozenset() if entry is None else frozenset(_strings(entry))

    def note_named_recipients(self, vault_id: str, user_id: int, marks: Collection[str]) -> None:
        _name(vault_id)
        account = _account(user_id)

        def record(state: dict[str, Any]) -> None:
            if not _discarded(state, vault_id):
                _add_named(state, vault_id, account, marks)

        self.update(record)

    def note_sent_key_change(
        self, vault_id: str, *, user_id: int, version: int, record_hash: str, sent_at: float,
        named: Collection[str] = (),
    ) -> None:
        """Write what is about to be sent, before the request; raises if it cannot be kept."""
        _name(vault_id)
        _name(record_hash)
        require(type(version) is int and version >= 1, "unverified")
        account = _account(user_id)

        def record(state: dict[str, Any]) -> None:
            require(not _discarded(state, vault_id), "local_state")
            table = _table(state, _SENT)
            notes = _record(table, vault_id)
            notes[account] = {"version": version, "record_hash": record_hash, "sent_at": sent_at}
            if named:
                notes[account]["named"] = sorted(named)
            table[vault_id] = notes
            state[_SENT] = table

        self.update(record)

    def forget_sent_key_change(self, vault_id: str, *, user_id: int, took: bool = False) -> None:
        """Drop the note; if the change *took* effect, those it was sealed to are noted in the same write."""
        _name(vault_id)
        account = _account(user_id)

        def forget(state: dict[str, Any]) -> None:
            table = _table(state, _SENT)
            notes = _record(table, vault_id)
            sent = notes.pop(account, None)
            if sent is None:
                return
            if took and isinstance(sent, dict) and "named" in sent:
                _add_named(state, vault_id, account, _strings(sent["named"]))
            table[vault_id] = notes
            if not notes:
                del table[vault_id]
            state[_SENT] = table

        self.update(forget)

    def removal_note_vaults(self, user_id: int) -> list[str]:
        """The vaults whose key still has to be changed after a removal made here."""
        account = _account(user_id)
        table = _table(self.load(), _REMOVAL)
        return sorted(vault_id for vault_id in table if account in _record(table, vault_id))

    def removal_rotation_owed(self, vault_id: str, user_id: int) -> RemovalOwed | None:
        entry = _entry(_record(_table(self.load(), _REMOVAL), _name(vault_id)), _account(user_id))
        return None if entry is None else _removal_owed(vault_id, user_id, entry)

    def owe_removal_rotation(
        self, vault_id: str, escrow_id: str, *, version: int, user_id: int
    ) -> None:
        """Write the note of a removal, before the request is sent."""
        _name(vault_id)
        _name(escrow_id)
        account = _account(user_id)
        require(type(version) is int and version >= 1, "unverified")

        def record(state: dict[str, Any]) -> None:
            if _discarded(state, vault_id):
                return
            table = _table(state, _REMOVAL)
            notes = _record(table, vault_id)
            stored = _entry(notes, account)
            before = None if stored is None else _removal_owed(vault_id, user_id, stored)
            ids = {escrow_id} if before is None else {escrow_id, *before.escrow_ids}
            # What was seen gone before says nothing about this removal.
            later = {name: value for name, value in (stored or {}).items() if name not in ("removed_at", "made")}
            notes[account] = {
                **later, "escrow_ids": sorted(ids),
                "version": version if before is None else max(version, before.version),
            }
            table[vault_id] = notes
            state[_REMOVAL] = table

        self.update(record)

    def forget_removal_rotation(
        self, vault_id: str, escrow_id: str, *, user_id: int, status: int, code: str
    ) -> None:
        """For a removal the service refused while the key still stands.

        Only what ``removal_refused`` accepts says that; a lost answer or any
        other one leaves the note.
        """
        _name(vault_id)
        _name(escrow_id)
        account = _account(user_id)
        require(removal_refused(status, code), "unverified")

        def forget(state: dict[str, Any]) -> None:
            table = _table(state, _REMOVAL)
            notes = _record(table, vault_id)
            stored = _entry(notes, account)
            if stored is None:
                return
            left = _removal_owed(vault_id, user_id, stored).escrow_ids - {escrow_id}
            if left:
                notes[account] = {**stored, "escrow_ids": sorted(left)}
            else:
                del notes[account]

        self.update(forget)

    def note_removal_change(
        self, vault_id: str, *, user_id: int, version: int, record_hash: str, sealed_ids: Collection[str],
    ) -> None:
        """Keep with a removal note what the change about to be sent is sealed to.

        A later read that finds this version can then settle the note, also
        when the answer or the read after it got lost.
        """
        _name(vault_id)
        _name(record_hash)
        require(type(version) is int and version >= 1, "unverified")
        account = _account(user_id)
        sealed = sorted(_name(escrow_id) for escrow_id in sealed_ids)
        if _entry(_record(_table(self.load(), _REMOVAL), vault_id), account) is None:
            return

        def record(state: dict[str, Any]) -> None:
            stored = _entry(_record(_table(state, _REMOVAL), vault_id), account)
            if stored is not None:
                stored["made"] = {"version": version, "record_hash": record_hash, "sealed_ids": sealed}

        self.update(record)

    def settle_noted_removal(self, chain: VerifiedChain, *, user_id: int, records: Iterable[Any] | None) -> None:
        """Settle a removal note whose change is in *chain*, by the same rule as in the run that sent it."""
        require(isinstance(chain, VerifiedChain), "unverified")
        account = _account(user_id)
        stored = _entry(_record(_table(self.load(), _REMOVAL), chain.vault_id), account)
        if stored is None or _noted_change(chain, stored) is None:
            return
        listed = None if records is None else listed_recovery_keys(records)
        self.update_once_accepted(lambda state: _settle_removal(state, chain, user_id, listed, _NOTHING_MADE))

    def settle_rotation(
        self, chain: VerifiedChain, *, me: OwnIdentity, records: Iterable[Any] | None,
        made_here: VerifiedVersion | None = None, sealed_ids: Collection[str] | None = None,
    ) -> None:
        """Drop the notes of a vault that *chain* settles.

        A recovery's note goes with any newer version.  For a removal, first the
        head is noted at which *records*, the vault's recovery keys as listed,
        no longer hold what was removed (``None``: they were not read).  The note
        of the account of *me* then goes with a version above that one that this
        computer made (*made_here*, of the rotation the service accepted, with
        *sealed_ids*, the recovery keys it was sealed to): of no other version
        is it known what it was sealed to.
        """
        require(isinstance(chain, VerifiedChain) and isinstance(me, OwnIdentity), "unverified")
        require(made_here is None or isinstance(made_here, VerifiedVersion), "unverified")
        require(made_here is None or sealed_ids is not None, "unverified")
        made = _NOTHING_MADE
        if made_here is not None and any(
            (version.version, version.record_hash) == (made_here.version, made_here.record_hash)
            for version in chain.versions
        ):
            made = (made_here.version, frozenset(sealed_ids or ()))
        elif sealed_ids is not None:
            made = (None, frozenset(sealed_ids))
        listed = None if records is None else listed_recovery_keys(records)
        account = _account(me.user_id)

        def settle(state: dict[str, Any]) -> None:
            notes = _record(_table(state, _OWED), chain.vault_id)
            for name in list(notes):
                _check(name.isdigit())
                if chain.head.version > _rotation_owed(chain.vault_id, int(name), _entry(notes, name)).version:
                    del notes[name]
                    if name == account and chain.head.creator_identity_id == me.identity_id:
                        _close_baseline(state, chain.vault_id, name, date.today().isoformat())
            _settle_removal(state, chain, me.user_id, listed, made)

        self.update(settle)

    # --- whom this computer knew before it lost access ----------------------

    def note_baseline(
        self, vault_id: str, user_id: int, *, why: str, listed: Collection[tuple[str, int, bytes]], day: str,
        lost: bool = True,
    ) -> None:
        """Note which of *listed* (id, user id, fingerprint) are pinned now.

        At the first sight of a vault only those approved here by safety number count.  A stored
        note stays; one closed by an access since is open again, unchanged, when
        access is *lost* within :data:`_NOTE_COUNTS_AGAIN_DAYS`.  Call before the
        read that shows the identities pins anybody.
        """
        _name(vault_id)
        account = _account(user_id)
        require(why in _WHY_NOTED and _DAY.fullmatch(_name(day)) is not None, "unverified")
        shown = [(_name(identity_id), _pin_name(person, fingerprint), person, fingerprint.hex())
                 for identity_id, person, fingerprint in listed]

        def record(state: dict[str, Any]) -> None:
            table = _table(state, _BASELINE)
            notes = _record(table, vault_id)
            if _discarded(state, vault_id):
                return
            if account in notes:
                stored = notes[account]
                if not lost or not isinstance(stored, dict) or "opened" not in stored:
                    return
                if _counts_again(stored["opened"], day):
                    still = {key: value for key, value in stored.items() if key != "opened"}
                    table[vault_id] = {**notes, account: still}
                    state[_BASELINE] = table
                    return
            pins = _table(state, "identity_pins")
            compared = state.get(_COMPARED_HERE)
            compared = compared if isinstance(compared, list) else []
            known = {
                identity_id: _known_entry(state, pin_name, fingerprint)
                for identity_id, pin_name, person, fingerprint in shown
                if fingerprint in (pins.get(str(person)), pins.get(pin_name))
                and (why != "first_sight" or pin_name in compared)
            }
            table[vault_id] = {**notes, account: {"day": day, "why": why, "known": known}}
            state[_BASELINE] = table

        self.update(record)

    def baseline(self, vault_id: str, user_id: int) -> Baseline | None:
        """The note, or ``None``.  One that does not have its shape lists nobody."""
        entry = _record(_table(self.load(), _BASELINE), _name(vault_id)).get(_account(user_id))
        if not isinstance(entry, dict):
            return None
        day, why, known = entry.get("day"), entry.get("why"), entry.get("known")
        if not isinstance(day, str) or why not in _WHY_NOTED or not isinstance(known, dict):
            return None
        return Baseline(day, why, {
            identity_id: (value["fingerprint"], value["keys"]) for identity_id, value in known.items()
            if isinstance(value, dict) and isinstance(value.get("fingerprint"), str)
            and isinstance(value.get("keys"), str)
        })

    def add_to_baseline(self, vault_id: str, user_id: int, identity: tuple[str, int, bytes]) -> None:
        """Add an identity the person approved by its safety number, if there is a note."""
        account = _account(user_id)
        _name(vault_id)
        identity_id, person, fingerprint = identity
        pin_name, shown = _pin_name(person, fingerprint), fingerprint.hex()
        _name(identity_id)

        def record(state: dict[str, Any]) -> None:
            table = _table(state, _BASELINE)
            notes = _record(table, vault_id)
            note = notes.get(account)
            if not isinstance(note, dict) or not isinstance(note.get("known"), dict):
                return
            entry = _known_entry(state, pin_name, shown)
            table[vault_id] = {**notes, account: {**note, "known": {**note["known"], identity_id: entry}}}
            state[_BASELINE] = table

        self.update(record)

    def close_baseline(self, vault_id: str, user_id: int, *, day: str) -> None:
        """Note the day access was back, unless a key change after a recovery is still owed."""
        _name(vault_id)
        account = _account(user_id)

        def close(state: dict[str, Any]) -> None:
            if _entry(_record(_table(state, _OWED), vault_id), account) is None:
                _close_baseline(state, vault_id, account, day)

        self.update(close)

    def note_compared_identity(self, user_id: int, fingerprint: bytes) -> None:
        """Remember an identity approved here by safety number."""
        name = _pin_name(user_id, fingerprint)
        self.update(lambda state: _add(state, _COMPARED_HERE, [name]))

    # --- what a recovery went on with ---------------------------------------

    def recovery_accepted(self, vault_id: str, user_id: int) -> AcceptedRecovery | None:
        """The note of this account's last recovery; one that does not have its shape says nothing."""
        entry = _record(_table(self.load(), _ACCEPTED), _name(vault_id)).get(_account(user_id))
        return _accepted_recovery(vault_id, entry)

    def take_recognised(self, vault_id: str, user_id: int) -> tuple[str, ...]:
        """The safety numbers the last recovery still has to say; they are handed out once."""
        accepted = self.recovery_accepted(vault_id, user_id)
        if accepted is None or not accepted.say:
            return ()

        taken: list[str] = []

        def take(state: dict[str, Any]) -> None:
            taken.clear()  # the change can run twice
            entry = _record(_table(state, _ACCEPTED), _name(vault_id)).get(_account(user_id))
            if _accepted_recovery(vault_id, entry) != accepted:  # gone or changed: nothing is written back
                return
            note_accepted(state, user_id, replace(accepted, say=()))
            taken.extend(accepted.say)

        self.update(take)
        return tuple(taken)

    def accepted_records(self, vault_id: str, user_id: int) -> tuple[AcceptedRecord, ...]:
        """The version records of this vault this account accepted at a recovery."""
        accepted = self.recovery_accepted(vault_id, user_id)
        return () if accepted is None else accepted.records

    def drop_recovery_accepted(
        self, vault_id: str, user_id: int, *, only: tuple[AcceptedRecord, ...] | None = None,
    ) -> None:
        """Drop the note of a recovery; with *only*, just the note that holds those records."""
        _name(vault_id)
        account = _account(user_id)

        def drop(state: dict[str, Any]) -> None:
            if only is not None:
                entry = _record(_table(state, _ACCEPTED), vault_id).get(account)
                stored = _accepted_recovery(vault_id, entry)
                if stored is None or stored.records != only:
                    return
            _drop_account(state, _ACCEPTED, vault_id, account)

        self.update_once_accepted(drop)

    # --- adding this computer ----------------------------------------------

    def device_confirmations_owed(self, user_id: int) -> frozenset[str]:
        """The device ids of this account whose stored keys the service has not yet accepted."""
        entry = _entry(_table(self.load(), _CONFIRMATION), _account(user_id))
        return frozenset(() if entry is None else _strings(entry))

    def owe_device_confirmation(self, device_id: str, *, user_id: int) -> None:
        """Written together with the keys of a computer that was just added.

        Kept by account and device id: the service chooses the ids.
        """
        _name(device_id)
        account = _account(user_id)
        self.update(lambda state: _note_confirmation(state, account, device_id))

    def local_anchors(self, identity_fingerprint: bytes) -> LocalAnchors:
        """What this computer trusts, as handed to a computer being added (SSH CA pins apart)."""
        state = self.load()
        return LocalAnchors(
            identity_pins=_table(state, "identity_pins"), keys_pins=_table(state, _KEYS_PINS),
            vault_heads=_table(state, _HEADS_V1), vault_heads_v2=_table(state, _HEADS),
            exposed=_mark_in(state, _hex(identity_fingerprint)),
        )

    def store_handover(
        self, merge: Callable[[LocalAnchors], Merged], *, identity_fingerprint: bytes, user_id: int,
        device_id: str | None,
    ) -> Merged:
        """Take over what an approving computer handed over, and owe the confirmation, in one write.

        Without *device_id* nothing is owed: a person accepted further entries.

        *merge* gets what is stored, read inside the lock.  SSH CA pins have their
        own file and are not part of this.
        """
        if device_id is not None:
            _name(device_id)
        account, mine = _account(user_id), _hex(identity_fingerprint)
        done: list[Merged] = []

        def record(state: dict[str, Any]) -> None:
            merged = merge(LocalAnchors(
                identity_pins=_table(state, "identity_pins"), keys_pins=_table(state, _KEYS_PINS),
                vault_heads=_table(state, _HEADS_V1), vault_heads_v2=_table(state, _HEADS),
                exposed=_mark_in(state, mine),
            ))
            anchors = merged.anchors
            for key, table in (("identity_pins", anchors.identity_pins), (_KEYS_PINS, anchors.keys_pins)):
                if table:
                    state[key] = dict(table)
            for key, heads in ((_HEADS_V1, anchors.vault_heads), (_HEADS, anchors.vault_heads_v2)):
                kept = {name: head for name, head in heads.items() if not _discarded(state, name)}
                if kept:
                    state[key] = kept
            if device_id is not None:
                _note_confirmation(state, account, device_id)
            done.append(merged)

        self.update(record)
        return done[-1]

    def forget_device_confirmation(self, device_id: str, *, user_id: int) -> None:
        """At ``CONFIRMED``, or once the keys of that device are deleted."""
        _name(device_id)
        account = _account(user_id)

        def forget(state: dict[str, Any]) -> None:
            table = _table(state, _CONFIRMATION)
            stored = _entry(table, account)
            if stored is None:
                return
            left = [owed for owed in _strings(stored) if owed != device_id]
            if left:
                table[account] = left
            else:
                del table[account]

        self.update(forget)

    # --- accounts that have used the newer format --------------------------

    def newer_account(self, user_id: int) -> bool:
        return _account(user_id) in _strings(self.load().get(_NEWER_ACCOUNTS, []))

    def note_newer_account(self, user_id: int) -> None:
        if not self.newer_account(user_id):
            self.update(lambda state: _add(state, _NEWER_ACCOUNTS, [_account(user_id)]))

    # --- discarded vaults --------------------------------------------------

    def was_discarded(self, vault_id: str) -> bool:
        return _discarded(self.load(), _name(vault_id))

    def discard_vault(self, vault_id: str) -> None:
        """Remember the id for good and drop everything else kept about the vault."""
        _name(vault_id)

        self.update(lambda state: discard_in(state, vault_id))


def _add_named(state: dict[str, Any], vault_id: str, account: str, marks: Collection[str]) -> None:
    table = _table(state, _NAMED)
    accounts = _record(table, vault_id)
    stored = _entry(accounts, account)
    accounts[account] = sorted({*(() if stored is None else _strings(stored)), *marks})
    table[vault_id] = accounts
    state[_NAMED] = table


def _note_confirmation(state: dict[str, Any], account: str, device_id: str) -> None:
    table = _table(state, _CONFIRMATION)
    stored = _entry(table, account)
    owed = [] if stored is None else _strings(stored)
    if device_id not in owed:
        table[account] = [*owed, device_id][-_MAX_DEVICE_NOTES:]
        state[_CONFIRMATION] = table


def _known_entry(state: Mapping[str, Any], pin_name: str, fingerprint: str) -> dict[str, str]:
    """What the note keeps of one pinned identity."""
    keys = _record(_table(state, _KEYS_PINS), pin_name).get(crypto_v2.SUITE, "")
    return {"fingerprint": fingerprint, "keys": keys if isinstance(keys, str) else ""}


def _counts_again(opened: object, day: str) -> bool:
    """Whether a note closed on *opened* still counts on *day*; an unreadable day keeps the note."""
    try:
        return (date.fromisoformat(day) - date.fromisoformat(str(opened))).days < _NOTE_COUNTS_AGAIN_DAYS
    except ValueError:
        return True


def _close_baseline(state: dict[str, Any], vault_id: str, account: str, day: str) -> None:
    table = state.get(_BASELINE)
    notes = table.get(vault_id) if isinstance(table, dict) else None
    note = notes.get(account) if isinstance(notes, dict) else None
    if isinstance(note, dict) and "opened" not in note:
        notes[account] = {**note, "opened": day}


def _drop_account(state: dict[str, Any], key: str, vault_id: str, account: str) -> None:
    """Take one account's entry out of a vault's table; no empty entry stays."""
    table = state.get(key)
    notes = table.get(vault_id) if isinstance(table, dict) else None
    if not isinstance(notes, dict) or account not in notes:
        return
    del notes[account]
    if not notes:
        del table[vault_id]


def note_accepted(state: dict[str, Any], user_id: int, accepted: AcceptedRecovery) -> None:
    """Write the note of a recovery into *state*; a later recovery writes a new one in its place."""
    binding = accepted.binding
    table = _table(state, _ACCEPTED)
    notes = _record(table, binding.vault_id)
    notes[_account(user_id)] = {
        "escrow_id": binding.escrow_id, "version": binding.version, "head_hash": accepted.head_hash.hex(),
        "sealed_key_sha256": binding.sealed_key_sha256.hex(),
        "giver": {
            "identity_id": binding.giver_id, "fingerprint": binding.fingerprint.hex(),
            "keys_fingerprint": "" if binding.keys_fingerprint is None else binding.keys_fingerprint.hex(),
            "by": accepted.by, "reported": accepted.reported,
        },
        "records": [
            {"version": record.version, "record_hash": record.record_hash.hex(), "identity_id": record.identity_id,
             "sig_public_key": record.sig_public_key.hex(), "by": accepted.by}
            for record in accepted.records
        ],
        "day": accepted.day, "second_factor_only": accepted.second_factor_only, "say": list(accepted.say),
    }
    table[binding.vault_id] = notes
    state[_ACCEPTED] = table


def _accepted_recovery(vault_id: str, entry: object) -> AcceptedRecovery | None:
    try:
        giver = entry["giver"]
        keys = giver["keys_fingerprint"]
        _check(type(entry["version"]) is int and giver["by"] in _ACCEPTED_BY and type(giver["reported"]) is bool)
        binding = Binding(
            vault_id, _name(entry["escrow_id"]), _name(giver["identity_id"]), _bytes32(giver["fingerprint"]),
            None if keys == "" else _bytes32(keys), entry["version"], _bytes32(entry["sealed_key_sha256"]))
        records = tuple(
            AcceptedRecord(
                vault_id, record["version"], _bytes32(record["record_hash"]), _name(record["identity_id"]),
                _bytes32(record["sig_public_key"]))
            for record in entry["records"])
        _check(all(type(record.version) is int for record in records))
        return AcceptedRecovery(
            binding, _bytes32(entry["head_hash"]), giver["by"], giver["reported"], _name(entry["day"]), records,
            entry.get("second_factor_only") is True, tuple(_name(number) for number in entry.get("say", ())))
    except (KeyError, TypeError, VaultRefused):
        return None


def discard_in(state: dict[str, Any], vault_id: str) -> None:
    """Apply a discard to *state*, for a change that drops other records of the vault too."""
    _add(state, _DISCARDED, [vault_id])
    for key in _PER_VAULT:
        # Damage elsewhere must not keep a vault from being discarded.
        if isinstance(state.get(key), dict):
            state[key].pop(vault_id, None)


def _known_key(entry: object) -> KnownRecoveryKey:
    _check(isinstance(entry, dict))
    label, day = entry.get("label"), entry.get("first_verified")
    _check(isinstance(label, str) and bool(label) and isinstance(day, str) and bool(day))
    return KnownRecoveryKey(label, day, _bytes32(entry.get("keys_digest")))


def _registered(entry: object) -> bytes:
    _check(isinstance(entry, dict))
    return _bytes32(entry.get("keys_digest"))


def _keep_trace(state: dict[str, Any], vault_id: str, escrow_id: str, day: str) -> None:
    """Before the notes of a removed key go: what its paper can be recognised by."""
    known = _record(_table(state, _KNOWN), vault_id).get(escrow_id)
    table = _table(state, _REPLACED)
    entries = _record(table, vault_id)
    before = entries.get(escrow_id)
    if isinstance(known, dict):
        label, digest = known.get("label"), known.get("keys_digest")
    elif isinstance(before, dict) and day:  # a removal confirmed after it was first noted
        label, digest = before.get("label"), before.get("keys_digest")
    else:
        return
    entries[escrow_id] = {"label": label, "keys_digest": digest, "removed": day}
    table[vault_id] = entries
    state[_REPLACED] = table


def _add_to(state: dict[str, Any], key: str, vault_id: str, values: list[str]) -> None:
    table = _table(state, key)
    _add(table, vault_id, values)
    state[key] = table


def _drop_entry(state: dict[str, Any], key: str, vault_id: str, name: str) -> None:
    """Take one record out of a vault's table."""
    table = _table(state, key)
    entries = _record(table, vault_id)
    if entries.pop(name, None) is not None:
        table[vault_id] = entries


def _drop_gone(state: dict[str, Any], vault_id: str, escrow_id: str) -> None:
    _drop_mark(state, _REFUSED, vault_id, escrow_id)
    table = _table(state, _GONE)
    stored = _strings(table.get(vault_id, []))
    if escrow_id in stored:
        table[vault_id] = [entry for entry in stored if entry != escrow_id]


def _set_mark(state: dict[str, Any], key: str, vault_id: str, name: str, day: str) -> None:
    table = _table(state, key)
    table[vault_id] = {**_record(table, vault_id), name: day}
    state[key] = table


def _drop_mark(state: dict[str, Any], key: str, vault_id: str, name: str) -> None:
    """Like ``_drop_entry``, and no empty entry stays for the vault."""
    _drop_entry(state, key, vault_id, name)
    table = _table(state, key)
    if table.get(vault_id) == {}:
        del table[vault_id]


def _add(container: dict[str, Any], key: str, values: list[str]) -> None:
    """Add to a list that only ever grows."""
    stored = _strings(container.get(key, []))
    added = [value for value in dict.fromkeys(values) if value not in stored]
    if added:
        container[key] = [*stored, *added]


def _marks(state: Mapping[str, Any], key: str) -> list[str]:
    """A stored list of 32-byte marks."""
    marks = _strings(state.get(key, []))
    _check(all(_HEX32.fullmatch(mark) for mark in marks))
    return marks


def _mark_in(state: Mapping[str, Any], mine: str) -> str | None:
    marks = _marks(state, _EXPOSED)
    return mine if mine in marks else None


def _pin_keys_in(state: dict[str, Any], name: str, suite: str, keys_fingerprint: bytes) -> None:
    require(name in _table(state, "identity_pins"), "unverified")
    table = _table(state, _KEYS_PINS)
    pins = _record(table, name)
    if suite in pins:
        require(_bytes32(pins[suite]) == keys_fingerprint, "keys_changed")
    table[name] = {**pins, suite: _hex(keys_fingerprint)}
    state[_KEYS_PINS] = table


def _pin_name(user_id: int, identity_fingerprint: bytes) -> str:
    require(type(user_id) is int and user_id >= 1, "unverified")
    return f"{user_id}:{_hex(identity_fingerprint)}"
