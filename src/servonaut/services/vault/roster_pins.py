"""Verified TOFU pins for Team Vault roster identities.

Pins are deliberately keyed by user id, rather than an identity id supplied by
the service.  An identity reset therefore requires an explicit confirmation
before a client can start encrypting a vault key to the replacement identity.
"""
from __future__ import annotations

import base64
from collections.abc import Awaitable, Callable, Mapping
from typing import Any

from . import crypto


# For a change of pin that no person was shown, such as this computer's own identity.
_ANY = object()


class IdentityPinChangedError(crypto.IntegrityError):
    """Raised when a verified identity differs from its persisted TOFU pin."""


#: How a change to the pins is written; by default the pins alone, with a keys pin beside them.
Store = Callable[[Callable[[dict[str, str]], None]], None]


def decode_b64(value: Any, field: str) -> bytes:
    """Decode a strict padded base64 wire field."""
    if not isinstance(value, str):
        raise crypto.VaultCryptoError(f"{field} must be a base64 string")
    try:
        return base64.b64decode(value, validate=True)
    except (ValueError, TypeError) as exc:
        raise crypto.VaultCryptoError(f"{field} is not valid base64") from exc


class RosterPins:
    """Validate remote identities and maintain their local trust anchors.

    ``load``, ``save`` and ``update`` operate on a plain
    ``{str(user_id): fingerprint}`` mapping.  This makes the class usable with
    the protected local state store as well as an in-memory test fixture,
    without teaching crypto about files.

    A store that other processes write passes ``update``, which runs a change
    on the stored pins while nothing else can write them.  Without it the
    changed mapping is handed to ``save``.
    """

    def __init__(
        self,
        load: Callable[[], Mapping[str, str]],
        save: Callable[[dict[str, str]], None] | None = None,
        *,
        update: Callable[[Callable[[dict[str, str]], None]], None] | None = None,
    ) -> None:
        if (save is None) == (update is None):
            raise TypeError("pass either save or update")
        self._load = load
        self._save = save
        self._update = update or self._update_by_saving

    def snapshot(self) -> dict[str, str]:
        """The stored pins, to tell whether they changed."""
        return dict(self._load())

    def verify_identity(self, identity: Mapping[str, Any]) -> bytes:
        """Verify an identity's self signature and return its raw fingerprint."""
        try:
            identity_id = str(identity["identity_id"])
            raw_user_id = identity["user_id"]
            if isinstance(raw_user_id, bool) or not isinstance(raw_user_id, int) or raw_user_id < 1:
                raise ValueError("user_id must be a positive integer")
            user_id = raw_user_id
            signing_key = decode_b64(identity["sig_public_key"], "sig_public_key")
            encryption_key = decode_b64(identity["enc_public_key"], "enc_public_key")
            fingerprint = bytes.fromhex(str(identity["fingerprint"]))
            signature = decode_b64(identity["self_signature"], "self_signature")
        except (KeyError, TypeError, ValueError) as exc:
            raise crypto.VaultCryptoError("identity has an invalid wire shape") from exc
        if not crypto.verify_identity(
            identity_id,
            user_id,
            signing_key,
            encryption_key,
            fingerprint,
            signature,
        ):
            raise crypto.IntegrityError("identity fingerprint or self-signature is invalid")
        return fingerprint

    def observe(
        self,
        identity: Mapping[str, Any],
        *,
        confirm_changed: bool = False,
        shown: object = _ANY,
        store: Store | None = None,
    ) -> bytes:
        """Verify and pin an identity, requiring consent for a changed pin.

        *shown* is the current pin the person saw being replaced, ``None`` when
        there was none: the consent does not cover any other one.
        """
        fingerprint = self.verify_identity(identity)
        user_id = str(self._user_id(identity))
        encoded = fingerprint.hex()

        def pin(pins: dict[str, str]) -> None:
            previous = pins.get(user_id)
            consented = confirm_changed and (shown is _ANY or previous == shown)
            if previous is not None and previous != encoded and not consented:
                raise IdentityPinChangedError(
                    "identity fingerprint changed; compare the safety number and confirm it"
                )
            pins[user_id] = encoded
            # Keep every explicitly trusted historic identity.  A version chain
            # may legitimately be signed by a retired identity after its user
            # has reset; replacing the current pin must not make that history
            # unverifiable.
            pins[f"{user_id}:{encoded}"] = encoded

        (store or self._update)(pin)
        return fingerprint

    def current(self, identity: Mapping[str, Any]) -> str | None:
        """The fingerprint currently pinned for the identity's user."""
        return self._load().get(str(self._user_id(identity)))

    async def observe_if_accepted(
        self, identity: Mapping[str, Any], ask: Callable[[bool], Awaitable[bool]], *, changed: bool,
        store: Store | None = None,
    ) -> bool:
        """Pin *identity* if the person accepts it; return whether they did.

        When another writer changed the pin while they decided, they are asked
        once more, now about a change.
        """
        for last_try in (False, True):
            shown = self.current(identity)
            if not await ask(changed):
                break
            try:
                self.observe(identity, confirm_changed=changed, shown=shown, store=store)
            except IdentityPinChangedError:
                if last_try:
                    raise
                changed = True
                continue
            return True
        return False

    def approve_retired(self, identity: Mapping[str, Any], store: Store | None = None) -> bytes:
        """Explicitly approve an earlier identity of a user, by its history key only.

        What the identity signed is trusted afterwards, but it does not become
        the user's current identity: the current pin ``"{user_id}"`` is neither
        created nor replaced.
        """
        fingerprint = self.verify_identity(identity)
        user_id = str(self._user_id(identity))
        encoded = fingerprint.hex()

        def approve(pins: dict[str, str]) -> None:
            pins[f"{user_id}:{encoded}"] = encoded

        (store or self._update)(approve)
        return fingerprint

    def _update_by_saving(self, change: Callable[[dict[str, str]], None]) -> None:
        current = dict(self._load())
        pins = dict(current)
        change(pins)
        if pins != current:
            assert self._save is not None
            self._save(pins)

    def is_pinned(self, identity: Mapping[str, Any]) -> bool:
        """Return whether a verified identity matches its local pin."""
        fingerprint = self.verify_identity(identity)
        user_id = str(self._user_id(identity))
        pins = self._load()
        return (
            pins.get(user_id) == fingerprint.hex()
            or pins.get(f"{user_id}:{fingerprint.hex()}") == fingerprint.hex()
        )

    def is_unapproved_change(self, identity: Mapping[str, Any]) -> bool:
        """Return whether the user is pinned, but not to this identity.

        A user that was never pinned is not a change (trust on first use), and
        a historic identity kept by an earlier approval is not one either.
        """
        has_pin = self._load().get(str(self._user_id(identity))) is not None
        return has_pin and not self.is_pinned(identity)

    def differs_from_current(self, identity: Mapping[str, Any]) -> bool:
        """Return whether the user has a current pin and it is not this identity.

        Unlike :meth:`is_unapproved_change` a history key does not count: an
        earlier identity that was approved is still not the user's current one.
        """
        current = self._load().get(str(self._user_id(identity)))
        return current is not None and current != self.verify_identity(identity).hex()

    @staticmethod
    def _user_id(identity: Mapping[str, Any]) -> int:
        value = identity.get("user_id")
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise crypto.VaultCryptoError("identity user_id has an invalid wire shape")
        return value
