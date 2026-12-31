"""What every read of a vault teaches about the people in it.

Their published keys are checked and pinned, their identity ids are bound to
the identity pinned for them, and our own entry may show that our identity is
exposed.  All but the last only when this app takes part in the second vault
format.
"""
from __future__ import annotations

from collections.abc import Callable, Collection, Iterable, Mapping
from datetime import date
from typing import Any

from ..format2_switch import Format2Switch
from . import crypto_v2
from . import safety_numbers
from .identity_map import identities_of
from .chain import TrustedIdentity, trust_identity
from .display import member_label
from .identity_keys import PeerState, peer_keys
from .own_keys import learn_own_mark
from .reported_holder import reported_identity_ids
from .roster_pins import RosterPins, decode_b64


class RosterKeys:
    def __init__(self, switch: Format2Switch, store: Any, pins: RosterPins, state: Any) -> None:
        self._switch = switch
        self._store = store
        self._pins = pins
        self._state = state
        # (identity id, user id, fingerprint) of identities a person has to approve
        # first.  The set is one for all vaults, and a pin is user AND keys.
        self._waiting: set[tuple[str, str, str]] = set()
        # Identities whose keys were pinned before the read that showed them
        # last, and that it does not show as reported: only their signatures say
        # anything about an id.
        self._known: set[tuple[str, str, str]] = set()

    def waits(self, identity: Mapping[str, Any]) -> bool:
        """Whether a pinned identity came under another id and is not approved."""
        return self._name(identity) in self._waiting

    def approve(self, identity: Mapping[str, Any]) -> None:
        """A person said yes to *identity* under its new id."""
        if not self._switch.ready:
            return
        trusted = self._trusted(identity)
        if self._state.bind_identity_ids([trusted], approved=[trusted]):
            return
        self._waiting.discard(self._name(identity))

    def waits_under(self, vault: Mapping[str, Any], identity_ids: Iterable[str]) -> bool:
        """Whether the identity the vault lists under one of these ids waits."""
        identities = identities_of(vault)
        if not isinstance(identities, Mapping):
            return False
        listed = (identities.get(identity_id) for identity_id in identity_ids)
        return any(isinstance(identity, Mapping) and self.waits(identity) for identity in listed)

    def disputed_under(self, vault: Mapping[str, Any], identity_ids: Iterable[str]) -> bool:
        """Whether one of these identities waits under an ID seen with another pin."""
        identities = identities_of(vault)
        if not isinstance(identities, Mapping):
            return False
        listed = (identities.get(identity_id) for identity_id in identity_ids)
        return any(isinstance(identity, Mapping) and self.other_holder(identity) is not None for identity in listed)

    def unlisted(self, vault: Mapping[str, Any], identity: Mapping[str, Any]) -> bool:
        """Whether a team roster shows an identity the vault's identities do not hold.

        Only that map is checked and pinned at a read, and it names every current
        member; nothing is sealed to an identity that is not in it.
        """
        if not self._switch.ready or str(vault.get("scope", "")).startswith("user:"):
            return False
        identities = identities_of(vault)
        held = identities.get(str(identity.get("identity_id"))) if isinstance(identities, Mapping) else None
        return not isinstance(held, Mapping) or self._name(held) != self._name(identity)

    def other_holder(self, identity: Mapping[str, Any]) -> int | None:
        """The user of the other pin this computer saw the identity's id with, if there is one.

        It may be the same user, seen with other keys.
        """
        if not self.waits(identity):
            return None
        holder = self._state.identity_id_holder(str(identity.get("identity_id")))
        if holder is None or (holder[0], holder[1].hex()) == (identity.get("user_id"), identity.get("fingerprint")):
            return None
        return holder[0]

    def known_name(self, user_id: int) -> str | None:
        return self._state.known_name(user_id) if self._switch.ready else None

    def wants_proof(self, identity: Mapping[str, Any]) -> bool:
        """Whether a signature by *identity* would still say something about its id."""
        if not self._switch.ready or self._name(identity) not in self._known:
            return False
        return not self._state.identity_id_proven(self._trusted(identity))

    def prove(self, identity: Mapping[str, Any]) -> None:
        """A record naming this id verified with keys pinned before the read."""
        if not self.wants_proof(identity):
            return
        trusted = self._trusted(identity)
        if trusted.identity_id not in self._state.bind_identity_ids([], proven=[trusted]):
            self._waiting.discard(self._name(identity))

    def holder_number(self, identity: Mapping[str, Any]) -> str:
        """The safety number of the other pin an ID was first seen with; empty if none."""
        if self.other_holder(identity) is None:
            return ""
        user_id, fingerprint = self._state.identity_id_holder(str(identity.get("identity_id")))
        return safety_numbers.of_pinned(self._switch, self._state, user_id, fingerprint).number

    def see(
        self, vault: Mapping[str, Any], *, personal: bool,
        pinned_before: Collection[str] = (), signed: Collection[str] = (), users_before: Collection[str] = (),
    ) -> frozenset[str]:
        """Take in one verified read; return the ids that must not be used yet.

        *pinned_before* are the listed ids whose keys were pinned before this
        read, *signed* those of them that a record of this read was verified
        with.  Raises when what the service shows of a pinned person's keys or
        ids contradicts what is stored: that stops the vault being read.
        """
        identities = identities_of(vault)
        if not isinstance(identities, Mapping):
            return frozenset()
        local = getattr(self._store, "identity", None)
        own_id = None if local is None else local.identity_id
        if own_id is not None:
            learn_own_mark(self._state, local, identities.get(own_id))
        if not self._switch.ready or personal:
            return frozenset()
        # A reported identity's signature may come from whoever has the lost device.
        doubted = self.reported(vault, identities)
        for key, wire in identities.items():
            if isinstance(wire, Mapping):
                self._known.discard(self._name(wire))
                if key in pinned_before and key not in doubted:
                    self._known.add(self._name(wire))
        people = [
            (wire, self._trusted(wire)) for key, wire in identities.items()
            if key != own_id and isinstance(wire, Mapping) and str(wire.get("identity_id")) == str(key)
            and self._pins.is_pinned(wire)
        ]
        # All of one read together: two new ids for one pin must both be asked about.
        # Only the identity a roster entry names takes an id from the read
        # alone; an earlier one takes it from a signature or not at all.
        named = self._named(vault)
        proven = [trusted for _, trusted in people if trusted.identity_id in set(signed) - doubted]
        current = [trusted for _, trusted in people if trusted.identity_id in named]
        waiting = self._state.bind_identity_ids(
            current, proven=proven, held_back=self._held_back(vault, identities, current))
        self._waiting -= {self._name(wire) for wire, _ in people}
        self._waiting |= {self._name(wire) for wire, trusted in people if trusted.identity_id in waiting}
        known = {trusted.user_id for _, trusted in people}
        self._note_names(vault, known, {user_id for user_id in known if str(user_id) not in users_before})
        if self._switch.usable():
            listed = self._listed(vault)
            for wire, trusted in people:
                if trusted.identity_id not in waiting:
                    self._pin_keys(wire, trusted, listed)
        return waiting

    def remember_reports(self, vault: Mapping[str, Any], identities: Mapping[str, Any]) -> None:
        """Keep every report this read shows about somebody else: a later answer may leave it out.

        Call once the listed keys were checked against their fingerprints, and
        before anything uses the answer.  Our own identity is ``learn_own_mark``'s,
        and left out so that one wrong answer cannot make all we signed unreadable here.
        """
        if not self._switch.ready:
            return
        listed = reported_identity_ids(vault)
        local = getattr(self._store, "identity", None)
        own = None if local is None else (local.identity_id, getattr(local, "fingerprint", None))
        seen = [
            wire for key, wire in identities.items()
            if isinstance(wire, Mapping) and (str(key) in listed or wire.get("trust_status") == "compromised")
            and (own is None or (str(key) != own[0] and wire.get("fingerprint") != own[1]))
        ]
        if seen:
            self._state.note_reported(
                [bytes.fromhex(wire["fingerprint"]) for wire in seen],
                signing_keys=[decode_b64(wire["sig_public_key"], "sig_public_key") for wire in seen])

    def _marks(self, vault: Mapping[str, Any]) -> tuple[set[str], frozenset[bytes]]:
        """What this computer noted about reports: fingerprints and signing keys, from one read of its file."""
        vault_id = str(vault.get("vault_id"))
        if self._switch.ready:  # reports are only kept with the newer protection on
            fingerprints, signing, note = self._state.report_marks(vault_id)
            marked = {mark.hex() for mark in fingerprints}
        else:
            marked, signing, note = set(), frozenset(), self._state.reported_grant_note(vault_id)
        # A note written for another account on this computer is not about this one.
        user_id = getattr(getattr(self._store, "identity", None), "user_id", None)
        if note is not None and (user_id is None or note.get("user_id", user_id) == user_id):
            marked.add(str(note.get("fingerprint")))
        return marked, signing

    def reported(
        self, vault: Mapping[str, Any], identities: Mapping[str, Any], marks: tuple | None = None,
    ) -> set[str]:
        """The listed ids that count as reported: now, or ever seen so under these keys.

        Their signatures prove nothing and they are given no key.
        """
        marked, signing = self._marks(vault) if marks is None else marks
        return reported_identity_ids(vault) | {
            str(key) for key, wire in identities.items()
            if isinstance(wire, Mapping)
            and (wire.get("trust_status") == "compromised" or wire.get("fingerprint") in marked
                 or (signing and _signing_key(wire) in signing))
        }

    def gone(self, vault: Mapping[str, Any], marks: tuple | None = None) -> dict[str, str]:
        """The identity ids no approval brings back: ``compromised``, ``retired`` or ``erased``.

        The copy on a member's row, the copy in the identity list and what this
        computer remembers are all asked; if one says so, it counts.  Of two rows
        for one user the stricter one counts for both.
        """
        identities = identities_of(vault)
        rows = [entry for entry in vault.get("roster") or () if isinstance(entry, Mapping)
                and isinstance(entry.get("identity"), Mapping)]
        copies = [(str(key), wire) for key, wire in (identities or {}).items() if isinstance(wire, Mapping)]
        copies += [(str(entry["identity"].get("identity_id")), entry["identity"]) for entry in rows]
        marks = self._marks(vault) if marks is None else marks
        found: dict[str, str] = {}
        for identity_id, wire in copies:
            if identity_id in self.reported(vault, {identity_id: wire}, marks):
                found[identity_id] = "compromised"
            elif wire.get("trust_status") in ("retired", "erased"):
                found.setdefault(identity_id, wire["trust_status"])
        for identity_id in reported_identity_ids(vault):
            found[identity_id] = "compromised"
        by_user: dict[str, list[str]] = {}
        for entry in rows:
            by_user.setdefault(str(entry.get("user_id")), []).append(str(entry["identity"].get("identity_id")))
        for identity_ids in by_user.values():
            states = sorted({found[key] for key in identity_ids if key in found}, key="compromised".__ne__)
            if states:
                found.update({key: found.get(key, states[0]) for key in identity_ids})
        return found

    def may_be_given_a_key(self, vault: Mapping[str, Any], wire: Mapping[str, Any]) -> bool:
        """The one rule for sealing a vault key to a person: nobody reported gets one.

        *wire* is the identity as the roster or the identity list shows it.  Both
        are asked, so that one cannot hide what the other says.
        """
        return self.gate(vault)(wire)

    def gate(self, vault: Mapping[str, Any]) -> Callable[[Mapping[str, Any]], bool]:
        """``may_be_given_a_key`` for a run over many people: the noted reports are read once."""
        marks = self._marks(vault)
        identities = identities_of(vault)

        # With the newer format on, retired and erased count too, and every copy of a row.
        barred = self.gone(vault, marks) if self._switch.ready else {}

        def may(wire: Mapping[str, Any]) -> bool:
            identity_id = str(wire.get("identity_id"))
            if identity_id in barred:
                return False
            record = identities.get(identity_id) if isinstance(identities, Mapping) else None
            return all(
                identity_id not in self.reported(vault, {identity_id: shown}, marks)
                for shown in (wire, record) if isinstance(shown, Mapping))

        return may

    @staticmethod
    def _named(vault: Mapping[str, Any]) -> dict[str, tuple[Any, Any, Any]]:
        """The identities roster entries name: id to the entry's user, and that identity's user and keys."""
        named = {}
        for entry in vault.get("roster") or ():
            identity = entry.get("identity") if isinstance(entry, Mapping) else None
            if isinstance(identity, Mapping):
                named[str(identity.get("identity_id"))] = (
                    entry.get("user_id"), identity.get("user_id"), identity.get("fingerprint"))
        return named

    def _held_back(
        self, vault: Mapping[str, Any], identities: Mapping[str, Any], current: list[TrustedIdentity],
    ) -> set[str]:
        """The ids that must not be taken unasked: the read does not add up.

        All of them if a pinned person's named identity is missing or differs,
        or one key set appears under two users.  One of them if another identity
        still in use has its user or its keys.
        """
        listed = [wire for wire in identities.values() if isinstance(wire, Mapping)]
        owners: dict[Any, set[Any]] = {}
        for wire in listed:
            owners.setdefault(wire.get("fingerprint"), set()).add(wire.get("user_id"))
        pinned = {str(name).partition(":")[0] for name in self._state.load().get("identity_pins", {})}
        incomplete = any(len(users) > 1 for users in owners.values())
        for identity_id, (entry_user, user_id, fingerprint) in self._named(vault).items():
            if str(entry_user) not in pinned:
                continue
            held = identities.get(identity_id)
            incomplete = incomplete or not isinstance(held, Mapping) or (
                entry_user, user_id, fingerprint) != (user_id, held.get("user_id"), held.get("fingerprint"))
        if incomplete:
            return {trusted.identity_id for trusted in current}
        in_use = [wire for wire in listed if wire.get("status", "active") in ("active", "pending_reset")]
        return {
            trusted.identity_id for trusted in current
            if any(
                str(wire.get("identity_id")) != trusted.identity_id and (
                    wire.get("user_id") == trusted.user_id
                    or wire.get("fingerprint") == trusted.fingerprint.hex())
                for wire in in_use)
        }

    def _note_names(self, vault: Mapping[str, Any], pinned: set[int], first_pinned: set[int]) -> None:
        names, parts = {}, {}
        for entry in vault.get("roster") or ():
            if not isinstance(entry, Mapping) or entry.get("user_id") not in pinned:
                continue
            if any(str(entry.get(key) or "").strip() for key in ("display_name", "name", "email")):
                names[entry["user_id"]] = member_label(entry)
                if self._switch.ready:
                    parts[entry["user_id"]] = (
                        str(entry.get("display_name") or entry.get("name") or ""), str(entry.get("email") or ""))
        self._state.remember_names(names, first_pinned=first_pinned, day=date.today().isoformat(), parts=parts)

    def _pin_keys(self, wire: Mapping[str, Any], trusted: TrustedIdentity, listed: Mapping[str, Any]) -> None:
        pinned = self._state.pinned_keys(trusted.user_id, trusted.fingerprint)
        roster = {"listed": listed[trusted.identity_id]} if trusted.identity_id in listed else {}
        seen = peer_keys(wire, trusted, pinned=pinned, **roster)
        if seen.state is PeerState.FIRST_SIGHT:
            keys = crypto_v2.keys_fingerprint(
                trusted.fingerprint, seen.identity.kem_public_key, seen.identity.dsa_public_key
            )
            self._state.pin_keys(trusted.user_id, trusted.fingerprint, keys)

    @staticmethod
    def _listed(vault: Mapping[str, Any]) -> dict[str, Any]:
        """The keys each roster entry shows, by identity id (``None``: it shows none)."""
        roster = vault.get("roster")
        entries = (entry.get("identity") for entry in roster or () if isinstance(entry, Mapping))
        return {
            str(identity.get("identity_id")): identity.get("keys_v2")
            for identity in entries if isinstance(identity, Mapping)
        }

    def _trusted(self, wire: Mapping[str, Any]) -> TrustedIdentity:
        # The id is checked for the whole read at once by ``bind_identity_ids``.
        return trust_identity(
            wire, user_id=wire["user_id"], pinned=self._pins.verify_identity(wire), bound_ids=frozenset(),
        )

    @staticmethod
    def _name(identity: Mapping[str, Any]) -> tuple[str, str, str]:
        return str(identity.get("identity_id")), str(identity.get("user_id")), str(identity.get("fingerprint"))


def _signing_key(wire: Mapping[str, Any]) -> bytes | None:
    try:
        return decode_b64(wire.get("sig_public_key"), "sig_public_key")
    except Exception:  # noqa: BLE001 - an identity without a readable key has no marked one
        return None
