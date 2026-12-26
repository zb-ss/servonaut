"""What every read of a vault teaches about the people in it.

Their published keys are checked and pinned, their identity ids are bound to
the identity pinned for them, and our own entry may show that our identity is
exposed.  All but the last only when this app takes part in the second vault
format.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from ..format2_switch import Format2Switch
from . import crypto_v2
from .chain import TrustedIdentity, trust_identity
from .identity_keys import PeerState, peer_keys
from .own_keys import learn_own_mark
from .roster_pins import RosterPins


class RosterKeys:
    def __init__(self, switch: Format2Switch, store: Any, pins: RosterPins, state: Any) -> None:
        self._switch = switch
        self._store = store
        self._pins = pins
        self._state = state
        # (identity id, user id, fingerprint) of identities a person has to approve
        # first.  The set is one for all vaults, and a pin is user AND keys.
        self._waiting: set[tuple[str, str, str]] = set()

    def waits(self, identity: Mapping[str, Any]) -> bool:
        """Whether a pinned identity came under another id and is not approved."""
        return self._name(identity) in self._waiting

    def approve(self, identity: Mapping[str, Any]) -> None:
        """A person said yes to *identity* under its new id."""
        trusted = self._trusted(identity)
        if self._state.bind_identity_ids([trusted], approved=[trusted]):
            return
        self._waiting.discard(self._name(identity))

    def waits_under(self, vault: Mapping[str, Any], identity_ids: Iterable[str]) -> bool:
        """Whether the identity the vault lists under one of these ids waits."""
        identities = vault.get("identities")
        if not isinstance(identities, Mapping):
            return False
        listed = (identities.get(identity_id) for identity_id in identity_ids)
        return any(isinstance(identity, Mapping) and self.waits(identity) for identity in listed)

    def unlisted(self, vault: Mapping[str, Any], identity: Mapping[str, Any]) -> bool:
        """Whether a team roster shows an identity the vault's identities do not hold.

        Only that map is checked and pinned at a read, and it names every current
        member; nothing is sealed to an identity that is not in it.
        """
        if not self._switch.ready or str(vault.get("scope", "")).startswith("user:"):
            return False
        identities = vault.get("identities")
        held = identities.get(str(identity.get("identity_id"))) if isinstance(identities, Mapping) else None
        return not isinstance(held, Mapping) or self._name(held) != self._name(identity)

    def other_holder(self, identity: Mapping[str, Any]) -> int | None:
        """The other user for whom this computer had seen the identity's id, if there is one."""
        if not self.waits(identity):
            return None
        holder = self._state.identity_id_holder(str(identity.get("identity_id")))
        return None if holder is None or holder[0] == identity.get("user_id") else holder[0]

    def see(self, vault: Mapping[str, Any], *, personal: bool) -> frozenset[str]:
        """Take in one verified read; return the ids that must not be used yet.

        Raises when what the service shows of a pinned person's keys or ids
        contradicts what is stored: that stops the vault being read.
        """
        identities = vault.get("identities")
        if not isinstance(identities, Mapping):
            return frozenset()
        local = getattr(self._store, "identity", None)
        own_id = None if local is None else local.identity_id
        if own_id is not None:
            learn_own_mark(self._state, local, identities.get(own_id))
        if not self._switch.ready or personal:
            return frozenset()
        people = [
            (wire, self._trusted(wire)) for key, wire in identities.items()
            if key != own_id and isinstance(wire, Mapping) and str(wire.get("identity_id")) == str(key)
            and self._pins.is_pinned(wire)
        ]
        # All of one read together: two new ids for one pin must both be asked about.
        waiting = self._state.bind_identity_ids([trusted for _, trusted in people])
        self._waiting -= {self._name(wire) for wire, _ in people}
        self._waiting |= {self._name(wire) for wire, trusted in people if trusted.identity_id in waiting}
        if self._switch.usable():
            listed = self._listed(vault)
            for wire, trusted in people:
                if trusted.identity_id not in waiting:
                    self._pin_keys(wire, trusted, listed)
        return waiting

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
