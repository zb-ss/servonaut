"""Verified, signed client for Team Vault state.

The HTTP transport signs requests; this layer verifies the untrusted server's
identity, version-chain and grant records before exposing a vault key.
"""
from __future__ import annotations

import base64
import logging
import re
import secrets
import time
import uuid
from collections.abc import Awaitable, Callable, Collection, Iterator, Mapping
from dataclasses import dataclass, field
from contextlib import contextmanager
from datetime import date
from typing import TYPE_CHECKING, Any
from urllib.parse import urlencode

from ..api_client import LONG_TIMEOUT_SECONDS, APIError
from ..format2_switch import switch_of
from . import before_create, crypto, key_holders
from .identity_map import identities_of
from .app_update import is_reduced
from .display import NOT_ELIGIBLE_REASON, own_identity_reported, terminal_safe
from .errors import (
    AWAITING_ACCESS_MESSAGE,
    KEYS_UNREADABLE, NEWER_VAULT_ONLY, NO_LOCAL_IDENTITY, OWN_IDENTITY_REPLACED, OWN_IDENTITY_REPORTED, VaultAppUpdateNeeded, VaultUserError,
    vault_format_message,
)
from .local_state import VaultHeadMovedError
from . import newer_grants
from . import safety_numbers
from .chain import FORMAT_ONE, FORMAT_TWO, VaultRefused, VerifiedChain
from .formats import TWO
from .format2_state import clearly_refused
from .newer_vault import own_identity, read_newer, recovered_elsewhere, refusal, takes_newer_path
from .roster_keys import RosterKeys
from .removed_keys import note_listed
from .reported_holder import ReportedGrant, reported_grant, signed_key_refusal
from .roster_pins import IdentityPinChangedError, RosterPins, decode_b64
from .safety_numbers import Numbers
from .start_over import DiscardPreview, RemovalCounts, parse_preview, parse_removed
from .vault_reader import VaultReader


if TYPE_CHECKING:
    from .own_keys import OwnKeys

logger = logging.getLogger(__name__)

# A request about something inside one vault; the vault itself is not one of them.
_BELOW_A_VAULT = re.compile(r"(?P<vault>/api/v1/vaults/[0-9a-fA-F-]{36})/")

# Fingerprints already reported as differing from their pin, so a vault read in a loop logs once.
_REPORTED_CHANGED: set[str] = set()

_DAY = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")


class VaultStateError(crypto.IntegrityError):
    """Raised when a remote vault cannot be safely used."""


class VaultNoAccessError(VaultStateError, VaultUserError):
    """This computer was given no key of the vault; the text says how to get access."""


class VaultItemNotTrustedError(VaultStateError):
    """An item carries no signature that is trusted: its signers have an unapproved changed identity."""


class VaultKeyChangeUnknown(VaultUserError):
    """The answer to a change of the vault key was lost: it may or may not have gone through."""


class VaultRecoveryUnknown(VaultUserError):
    """The answer to a recovery was lost: it may or may not have gone through."""


class VaultKeyChangeSuperseded(VaultUserError):
    """The answer to a change of the vault key was lost, and somebody else changed the key meanwhile."""


class VaultRotationBlockedError(VaultStateError, VaultUserError):
    """A key rotation was refused because an item's signer is not trusted; the message is safe to show.

    ``vault_id`` is set by the caller that knows which vault was refused.
    """

    vault_id: str | None = None
    # The item that was fetched and refused, when one was.
    item_id: str | None = None


class VaultChangedMeanwhileError(VaultStateError, VaultUserError):
    """The vault changed while its key was being rotated, so the rotation did not run."""

    def __init__(
        self, message: str | None = None, *, item_id: str | None = None, differed: str = "", ahead: bool = False,
    ) -> None:
        #: The item a refusal was about, and what differed between the two reads of the vault.
        self.item_id, self.differed = item_id, differed
        #: That item is listed with a newer vault key than the vault itself.
        self.ahead = ahead
        super().__init__(message or (
            "the vault changed at the same moment, for example because another computer rotated its key. "
            "Look at the vault again, and rotate if it is still needed"
        ))


@dataclass(frozen=True)
class PendingIdentity:
    """A vault identity this computer has not approved, found in a verified vault response."""

    user_id: int
    identity_id: str
    fingerprint: str
    retired: bool
    blocks_vault: bool
    # The pin that was current when this identity was listed: what approving it replaces.
    replaces: str | None = field(default=None, compare=False)
    # The keys are the pinned ones, under an identity id not seen with them.
    registered_again: bool = field(default=False, compare=False)
    # With that: the other user this computer had seen this identity id for.
    seen_for: int | None = field(default=None, compare=False)
    #: With that: the safety number of the keys the ID was first seen with.
    seen_number: str = field(default="", compare=False)
    # Reported as lost or compromised: only its grant to this person can be approved.
    reported: bool = False
    #: An earlier identity that was reported: approving it lets this computer read what it signed.
    was_reported: bool = False
    #: An earlier identity that was replaced and never reported: the day, ``""`` if unknown.
    replaced: str | None = None
    #: What the question about them shows; ``None`` with the newer format off.
    numbers: Numbers | None = field(default=None, compare=False)

    @property
    def safety_number(self) -> str:
        if self.numbers is not None:
            return self.numbers.number
        return safety_numbers.plain(bytes.fromhex(self.fingerprint)).number

    @property
    def keys_fingerprint(self) -> bytes | None:
        return None if self.numbers is None else self.numbers.keys_fingerprint


_APPROVAL_HINT = (
    "Compare its safety number and approve it with Process grants on the Vault screen "
    "or `servonaut vault grants process`"
)
_APPROVAL_NEEDED_CURRENT = (
    "this vault cannot be opened on this computer yet: a member's changed vault identity rotated "
    "the vault key or granted your access, and it is not approved here. " + _APPROVAL_HINT
)
_APPROVAL_NEEDED_REGISTERED_AGAIN = (
    "this vault cannot be opened on this computer yet: a member's vault identity was registered again, with the "
    "same keys, and this computer has not approved that. Once the member confirms that they did this, approve it "
    "with Process grants on the Vault screen or `servonaut vault grants process`"
)
_APPROVAL_NEEDED_DISPUTED_ID = (
    "this vault cannot be opened on this computer yet: a member's vault identity came under an ID that this "
    "computer first saw for another identity, and it is not approved here. " + _APPROVAL_HINT
)
_APPROVAL_NEEDED_EARLIER = (
    "this vault cannot be opened on this computer yet: an earlier vault identity of a member rotated "
    "the vault key or granted your access, and this computer never approved it. " + _APPROVAL_HINT
)


class VaultIdentityApprovalNeeded(VaultStateError, VaultUserError):
    """The vault is closed on this computer until the listed identities are approved; the text is safe to show.

    The message names no member, only what to do.
    """

    def __init__(self, vault_id: str, identities: Any) -> None:
        self.vault_id = vault_id
        self.identities: tuple[PendingIdentity, ...] = tuple(identities)
        numbers = [getattr(identity, "numbers", None) for identity in self.identities]
        if numbers and all(said is not None and said.state is safety_numbers.State.WRONG for said in numbers):
            super().__init__(f"this vault cannot be opened on this computer. {safety_numbers.WRONG_SENTENCE}")
        elif any(identity.seen_for is not None for identity in self.identities):
            super().__init__(_APPROVAL_NEEDED_DISPUTED_ID)
        elif self.identities and all(identity.registered_again for identity in self.identities):
            super().__init__(_APPROVAL_NEEDED_REGISTERED_AGAIN)
        elif any(not identity.retired for identity in self.identities):
            super().__init__(_APPROVAL_NEEDED_CURRENT)
        else:
            super().__init__(_APPROVAL_NEEDED_EARLIER)


class VaultRecoveryUnfinished(VaultIdentityApprovalNeeded):
    """The service shows a recovery of ours from elsewhere whose key change is owed; the text is safe to show.

    It takes the place of *stop*, the reason the read gave, and keeps the
    identities that wait there: approving them still leads on.
    """

    def __init__(self, vault_id: str, stop: BaseException) -> None:
        waiting = getattr(stop, "identities", ())
        super().__init__(vault_id, waiting)
        said = (
            "The service shows this vault as recovered with its recovery key, with its key not changed yet. "
            f"Finish with `servonaut vault escrow recover --vault {terminal_safe(vault_id)}`.")
        self.args = (f"{str(stop).rstrip('.')}. {said}" if waiting else said,)


class VaultReportedHolderApprovalNeeded(VaultIdentityApprovalNeeded):
    """The only way into a team vault is a grant from a reported identity, not yet approved."""

    def __init__(self, vault_id: str, identities: Any) -> None:
        super().__init__(vault_id, identities)
        self.args = (
            "the access you were given comes from a member whose vault identity was reported as lost or "
            "compromised; compare their safety number and approve it with Process grants on the Vault "
            "screen or `servonaut vault grants process`",
        )


class VaultHolderReportedError(VaultStateError, VaultUserError):
    """A reported identity's grant that cannot be accepted; the text says why."""

    def __init__(self, why: str) -> None:
        super().__init__(
            "the access you were given comes from a vault identity that was reported as lost or "
            f"compromised, so it is not accepted: {why}"
        )


class VaultKeyReportedError(VaultStateError, VaultUserError):
    """A version of the key was made with a reported identity; the text says what is left to do."""


class VaultKeyChangeDue(VaultStateError, VaultUserError):
    """Nothing is written with a key that was taken from a reported identity."""

    def __init__(self, vault_id: str) -> None:
        super().__init__(key_change_note(vault_id))


def key_change_note(vault_id: str) -> str:
    """What is said about a vault until its key was changed."""
    return (
        "Access to this vault came from a member whose vault identity was reported. Change the vault key "
        f"now: `servonaut vault rotate --vault {vault_id}`. Until then nothing is written to it and nobody "
        "is given access."
    )


class VaultItemSignerNotApproved(VaultItemNotTrustedError, VaultUserError):
    """An item was saved with a vault identity this computer has not approved; the text is safe to show."""

    def __init__(self, *, registered_again: bool = False, disputed_id: bool = False) -> None:
        if disputed_id:
            super().__init__(
                "this item was saved with a vault identity under an ID that this computer first saw for another "
                "identity; compare its safety number and approve it with Process grants on the Vault screen "
                "or `servonaut vault grants process`"
            )
            return
        if registered_again:
            super().__init__(
                "this item was saved with a vault identity that was registered again, with the same keys, and "
                "this computer has not approved that; once the member confirms that they did this, approve it "
                "with Process grants on the Vault screen or `servonaut vault grants process`"
            )
            return
        super().__init__(
            "this item was saved with a vault identity that is not approved on this computer; "
            "compare its safety number and approve it with Process grants on the Vault screen "
            "or `servonaut vault grants process`"
        )


class VaultIdentityMissingError(VaultStateError, VaultUserError):
    """No unlocked local identity: a state error that also tells the user what to do."""


def _uuid(value: str, field: str) -> str:
    try:
        parsed = uuid.UUID(value)
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError(f"{field} must be a canonical UUID") from exc
    if str(parsed) != value:
        raise ValueError(f"{field} must be a lowercase canonical UUID")
    return value


def _positive_int(value: Any, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise VaultStateError(f"{field} must be a positive integer")
    return value


class VaultChainAheadError(VaultStateError):
    """The signed chain is longer than the answer's ``current_version``."""


def is_personal_scope(vault: Mapping[str, Any]) -> bool:
    """Whether the vault belongs to one user, by its signed scope."""
    return str(vault.get("scope", "")).startswith("user:")


def _made_and_newest(vault: Mapping[str, Any], record_hash: str) -> tuple[bool, int]:
    """Whether the verified versions hold this record, and the newest number."""
    rows = [row for row in vault.get("versions") or () if isinstance(row, Mapping)]
    return (any(row.get("record_hash") == record_hash for row in rows),
            max((int(row.get("version", 0)) for row in rows), default=0))


def require_readable(vault: Mapping[str, Any]) -> None:
    """A vault the service hands on reduced, to an app that cannot read it, opens nothing: update."""
    if is_reduced(vault):
        raise VaultAppUpdateNeeded(vault_format_message("vault_format_2", missing_library=False))


def require_current_grant(vault: Mapping[str, Any]) -> None:
    """Call after ``open_my_grant``, before the key it gave is used to seal anything."""
    grant = vault.get("my_grant")
    if not isinstance(grant, Mapping) or grant.get("version") != vault.get("current_version"):
        raise VaultStateError("your access is for an earlier vault key; try again")


def _usable_user_id(value: Any) -> bool:
    return type(value) is int and value > 0


def _stands_for_nobody(row: Mapping[str, Any]) -> bool:
    """A row with no usable user id and nothing anybody could be given access by."""
    return not _usable_user_id(row.get("user_id")) and row.get("status") == NOT_ELIGIBLE_REASON \
        and row.get("identity") is None and row.get("grant") is None


def _value(identity: Any, name: str) -> Any:
    if isinstance(identity, Mapping):
        return identity[name]
    return getattr(identity, name)


def _as_listed(identity: Mapping[str, Any]) -> tuple[str, int, bytes]:
    """Id, user and fingerprint of an identity object whose self-signature verified."""
    return str(identity.get("identity_id")), identity.get("user_id"), crypto.identity_fingerprint(
        decode_b64(identity["sig_public_key"], "sig_public_key"),
        decode_b64(identity["enc_public_key"], "enc_public_key"))


def current_identity(store: Any) -> Any:
    """Read unlocked local identity material from the identity-store boundary."""
    for name in ("current_identity", "identity", "current"):
        candidate = getattr(store, name, None)
        if callable(candidate):
            return candidate()
        if candidate is not None:
            return candidate
    has_file = getattr(store, "has_persisted_identity", None)
    unread = callable(has_file) and has_file() is True
    raise VaultIdentityMissingError(KEYS_UNREADABLE if unread else NO_LOCAL_IDENTITY)


def identity_signing_seed(identity: Any) -> bytes:
    return bytes(_value(identity, "signing_seed"))


def identity_encryption_secret(identity: Any) -> bytes:
    return bytes(_value(identity, "encryption_secret_key"))


def identity_encryption_public(identity: Any) -> bytes:
    return crypto.x25519_public(identity_encryption_secret(identity))


def identity_fingerprint(identity: Any) -> bytes:
    value = _value(identity, "fingerprint")
    return bytes.fromhex(value) if isinstance(value, str) else bytes(value)


class TeamVaultClient:
    """Fetch, create and verify native vaults without making UI decisions."""

    def __init__(self, api: Any, identity_store: Any, pins: RosterPins, state: Any) -> None:
        self._switch = switch_of(api)
        self.roster = RosterKeys(self._switch, identity_store, pins, state)
        self._reader = VaultReader(state, pins)
        # Vaults whose last read was of the newer format: the verified chain,
        # None while that read has not passed.
        self._newer: dict[str, VerifiedChain | None] = {}
        # Vaults with a key change on its way, and what became of ones whose answer was lost.
        self._sending: set[str] = set()
        self._earlier_changes: dict[str, str] = {}
        # The same, until a command has told the person.
        self._untold_changes: dict[str, str] = {}
        # Publishes and checks our keys before a new vault; set by who owns both.
        self.own_keys: OwnKeys | None = None
        # The last answer that verified, kept only while the newer format is on.
        self._verified: dict[str, Mapping[str, Any]] = {}
        self._api = api
        self._identity_store = identity_store
        self._pins = pins
        self._state = state
        # Of a read that stopped at who made a version: the answer, and the chain a recovery asks under.
        self._stopped: dict[str, Mapping[str, Any]] = {}
        #: Vaults whose latest read showed a recovery of ours from elsewhere with the key not changed.
        self._unfinished: set[str] = set()
        # By vault, the identities a read saw that was not accepted; none of them is stored.
        self._held_back: dict[str, list] = {}
        #: Per vault, the identities the latest read of the newer format believed as makers.
        self._makers_read: dict[str, frozenset[str]] = {}
        self._recovering: dict[str, VerifiedChain] = {}

    def _signer(self) -> Any:
        return self._identity_store.signer()

    def refuse_change(self, method: str, path: str) -> None:
        """Of a vault read the newer way the vault key is not changed here.

        Nothing at all is asked of a vault that was removed for good.
        """
        if not path.startswith("/api/v1/vaults/"):
            return
        parts = path.split("/")
        # Refused before anything is sent, so nothing is said about what the service holds.
        self._refuse_removed(parts[4].partition("?")[0], "vault_discarded")
        # Removing a vault needs no key.
        if method == "GET" or parts[5:] == ["discard"] or parts[4] not in self._newer:
            return
        chain = self._newer[parts[4]]
        if chain is None and parts[5:6] == ["escrow"] and len(parts) == 8 \
                and parts[7] in ("recovery-challenge", "recover"):
            chain = self._recovering.get(parts[4])
        # Looking up who uses an item changes nothing, and deleting one needs no key.
        if parts[5:] == ["items", "usage"]:
            return
        # Removing a recovery key needs none either.
        if method == "DELETE" and len(parts) == 7 and parts[5] in ("items", "escrow") and chain is not None:
            return
        uses_key = (method == "PUT" and len(parts) == 7 and parts[5] == "items") or method == "POST" and (
            parts[5:] in (["grants"], ["escrow"]) or (len(parts) == 8 and parts[5] == "recipients" and parts[7] == "approve")
            or (len(parts) == 8 and parts[5] == "escrow" and parts[7] in ("recovery-challenge", "recover")))
        changes_key = (
            method == "POST" and parts[5:] == ["rotate"] and chain is not None and chain.format == FORMAT_TWO)
        if not ((uses_key or changes_key) and chain is not None and not chain.update_needed and self._switch.usable()):
            raise refusal(self._switch)

    def _refuse_removed(self, vault_id: str, code: str = "vault_removed") -> None:
        """A removed vault is not read or written.

        The default *code* is for an answer of the service that shows it again.
        """
        if vault_id and self._state.was_discarded(vault_id) is True:
            raise VaultRefused(code)

    def last_verified(self, vault_id: str) -> Mapping[str, Any] | None:
        """The answer this vault was last verified with, while the newer format is on."""
        return self._verified.get(vault_id)

    def _note_first_read(self, vault: Mapping[str, Any]) -> None:
        """Who was on a team vault when this computer first read it: none of them was added since."""
        shown = [entry.get("user_id") for entry in vault.get("roster") or () if isinstance(entry, Mapping)]
        if is_personal_scope(vault):
            return
        try:
            self._state.note_first_read(
                str(vault.get("vault_id")), day=date.today().isoformat(),
                user_ids={user_id for user_id in shown if type(user_id) is int})
        except OSError as exc:  # without the note this computer just says less
            logger.warning("The first reading of a vault was not noted: %s", type(exc).__name__)

    def _note_newer_account(self) -> None:
        """Remember that this account has a vault of the newer format."""
        user_id = self._signed_in_user()
        if user_id is None:
            return
        try:
            self._state.note_newer_account(user_id)
        except OSError as exc:  # without the note a later vault may be made the older way
            logger.warning("A vault of the newer format was not noted: %s", type(exc).__name__)

    def _keep_verified(self, vault: Mapping[str, Any], *, first: bool = False) -> None:
        if self._switch.ready:
            if first:
                self._note_first_read(vault)
            self._verified[str(vault.get("vault_id"))] = vault
            self._settle_sent_change(vault)

    async def send_key_change(
        self, vault_id: str, version: int, record_hash: bytes, send: Callable[[], Awaitable[Any]],
        *, named: Collection[str] = (),
    ) -> Any:
        """Send the request that changes a vault key; ``None`` if only a later read showed it went through.

        It is noted before it is sent.  After a lost answer the vault is read
        once; what that cannot settle the next read of the vault does.
        """
        user_id = self._signed_in_user()
        if not self._switch.ready or user_id is None:
            return await send()
        sent = base64.b64encode(record_hash).decode()
        self._state.note_sent_key_change(
            vault_id, user_id=user_id, version=version, record_hash=sent, sent_at=time.time(),
            **({"named": named} if named else {}))
        self._sending.add(vault_id)
        try:
            try:
                answer = await send()
            except APIError as exc:
                if clearly_refused(exc.status, exc.code):
                    self._forget_sent_change(vault_id, user_id)
                    raise
                return await self._after_lost_answer(vault_id, user_id, version, sent, exc)
            except Exception as exc:
                return await self._after_lost_answer(vault_id, user_id, version, sent, exc)
            self._forget_sent_change(vault_id, user_id, took=True)
            return answer
        finally:
            self._sending.discard(vault_id)

    async def _after_lost_answer(
        self, vault_id: str, user_id: int, version: int, sent: str, lost: Exception,
    ) -> None:
        unknown = VaultKeyChangeUnknown(
            "The answer to the change of the vault key was lost, and it is not known yet whether it went "
            "through. It is looked up the next time the vault is read.")
        try:
            vault = await self.get_vault(vault_id)
        except Exception:
            raise unknown from lost
        made, number = _made_and_newest(vault, sent)
        if not made and number < version:
            raise unknown from lost
        self._forget_sent_change(vault_id, user_id, took=made)
        if not made:
            raise VaultKeyChangeSuperseded(
                "The answer to the change of the vault key was lost, and the key was changed by somebody else "
                "meanwhile. Look at the vault and repeat the change if it is still wanted.") from lost
        self._note_outcome(vault_id, "The answer to the change of the vault key was lost; it went through.")

    def _settle_sent_change(self, vault: Mapping[str, Any]) -> None:
        """Find out what became of a change whose answer was lost, and say it once."""
        vault_id = str(vault.get("vault_id"))
        user_id = self._signed_in_user()
        if user_id is None or vault_id in self._sending:
            return
        sent = self._state.sent_key_change(vault_id, user_id)
        if sent is None:
            return
        made, number = _made_and_newest(vault, sent[1])
        # The request of another process may still be on its way: that is not settled yet.
        if not made and number < sent[0] and 0 <= time.time() - sent[2] < LONG_TIMEOUT_SECONDS:
            return
        self._forget_sent_change(vault_id, user_id, took=made)
        if made:
            said = "went through"
        elif number >= sent[0]:
            said = "did not go through: the key was changed by somebody else meanwhile"
        else:
            said = "did not go through"
        self._note_outcome(vault_id, f"An earlier change of the vault key, whose answer was lost, {said}.")
        logger.warning("Vault %s: %s", vault_id, self._earlier_changes[vault_id])

    def _forget_sent_change(self, vault_id: str, user_id: int, *, took: bool = False) -> None:
        """A note that cannot be dropped must not hide what the request answered; a later read drops it."""
        try:
            self._state.forget_sent_key_change(vault_id, user_id=user_id, took=took)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Could not drop the note of a sent vault key change (%s)", type(exc).__name__)

    def _note_outcome(self, vault_id: str, said: str) -> None:
        self._earlier_changes[vault_id] = self._untold_changes[vault_id] = said

    def take_earlier_change(self, vault_id: str) -> str | None:
        """What became of a change with a lost answer; told once."""
        return self._earlier_changes.pop(vault_id, None)

    def take_untold_changes(self) -> dict[str, str]:
        """By vault, what nobody was told yet about changes with a lost answer."""
        told, self._untold_changes = self._untold_changes, {}
        return told

    def removal_change_owed(self, vault_id: str) -> bool:
        """Whether a recovery key was removed here and the vault key still has to be changed."""
        chain = self._newer.get(vault_id)
        user_id = self._signed_in_user()
        return (chain is not None and chain.format == FORMAT_TWO and user_id is not None
                and self._state.removal_rotation_owed(vault_id, user_id) is not None)

    def newer_chain(self, vault_id: str) -> VerifiedChain | None:
        """The verified chain, if the last read of this vault was of the newer format."""
        return self._newer.get(vault_id)

    def stopped_makers(self, vault_id: str) -> frozenset[str] | None:
        """The makers that read believed; ``None``: it did not get to the versions."""
        return self._makers_read.get(vault_id)

    def recovery_waiting(self, vault_id: str) -> bool:
        """Whether a recovery still waits for its key change, by this computer's note or the last read."""
        if vault_id in self._unfinished:
            return True
        me = own_identity(self)
        note = None if me is None else self._state.rotation_owed(vault_id, me.user_id)
        chain = self._newer.get(vault_id)
        return note is not None and (chain is None or note.version == chain.head.version)

    def stopped_read(self, vault_id: str) -> Mapping[str, Any] | None:
        """The answer whose last reading stopped at who made one of its versions."""
        return self._stopped.get(vault_id)

    @contextmanager
    def recovering(self, chain: VerifiedChain | None) -> Iterator[None]:
        """Allow the two requests of a recovery, and nothing else, under a provisionally read *chain*."""
        if chain is None:
            yield
            return
        self._recovering[chain.vault_id] = chain
        try:
            yield
        finally:
            del self._recovering[chain.vault_id]

    def require_may_write(self, vault: Mapping[str, Any], *, writes_with_key: bool = True) -> None:
        """Call after the vault was verified, before anything is written to it.

        Refuses while the key was last changed by someone who may no longer do
        that, while a change of the key is owed, and for an exposed identity.
        """
        if not self._switch.ready:
            return
        vault_id = str(vault["vault_id"])
        chain = self._newer.get(vault_id)
        if vault_id not in self._newer:
            chain = self._verified_chain(vault, vault_id)
        if chain is None:
            raise refusal(self._switch)
        newer_grants.require_write(self, vault, chain, writes_with_key=writes_with_key)

    def _verified_chain(self, vault: Mapping[str, Any], vault_id: str) -> VerifiedChain:
        """The chain of a vault of the first format, for the check before a write."""
        identities = {} if is_personal_scope(vault) else identities_of(vault, {})
        creators = {
            str(identity_id) for identity_id, identity in identities.items()
            if isinstance(identity, Mapping) and self._pins.is_pinned(identity) and not self.roster.waits(identity)
        }
        return self._reader.read(
            vault, vault_id=vault_id, identities=identities, trusted_ids=creators,
            me=own_identity(self), sent_header=self._switch.usable())

    async def _signed(self, method: str, path: str, payload: Mapping[str, Any] | None = None) -> dict[str, Any]:
        self.refuse_change(method, path)
        try:
            return await self._api.request_signed(
                method, path, json=dict(payload or {}), device=self._signer()
            )
        except APIError as exc:
            await self.say_who_waits(path, exc)
            raise

    async def say_who_waits(self, path: str, exc: APIError) -> None:
        """Raise the sentence for a member who has no vault key yet, where that is why *path* was refused.

        The vault is read only after such a refusal, so a request that goes through costs nothing more.
        """
        below = _BELOW_A_VAULT.match(path)
        if below is None or exc.status != 403 or exc.code != "forbidden":
            return
        try:
            vault = await self._api.request_signed(
                "GET", below["vault"], json={}, device=self._signer())
            # Only a member: a viewer never gets a key, and owners and admins are not kept waiting.
            waits = (vault.get("kind") == "team" and vault.get("my_grant") is None
                     and vault.get("my_role") == "member")
        except Exception as unread:  # noqa: BLE001 - the refusal itself is said then
            logger.debug("Could not read a vault after a refusal (%s)", type(unread).__name__)
            return
        if waits:
            raise VaultUserError(AWAITING_ACCESS_MESSAGE) from exc

    async def list_vaults(self) -> list[dict[str, Any]]:
        cursor: str | None = None
        seen: set[str] = set()
        vaults: list[dict[str, Any]] = []
        while True:
            path = "/api/v1/vaults" if cursor is None else f"/api/v1/vaults?{urlencode({'cursor': cursor})}"
            response = await self._signed("GET", path)
            data = response.get("data", [])
            if not isinstance(data, list):
                raise VaultStateError("vault list has an invalid response shape")
            vaults.extend(dict(vault) for vault in data if isinstance(vault, Mapping))
            meta = response.get("meta", {})
            next_cursor = meta.get("next_cursor") if isinstance(meta, Mapping) else None
            if next_cursor is None:
                return vaults
            if not isinstance(next_cursor, str) or not next_cursor or next_cursor in seen:
                raise VaultStateError("vault list cursor is invalid")
            seen.add(next_cursor)
            cursor = next_cursor

    async def fetch_vault(self, vault_id: str) -> dict[str, Any]:
        """The signed GET only: the response is not verified."""
        _uuid(vault_id, "vault_id")
        vault = await self._signed("GET", f"/api/v1/vaults/{vault_id}")
        if str(vault.get("vault_id")) != vault_id:
            raise VaultStateError("vault response names another vault")
        self._leave_out_rows_for_nobody(vault)
        return vault

    def _leave_out_rows_for_nobody(self, vault: dict[str, Any]) -> None:
        """Take out of the member list what stands for nobody with access, so that nothing reads it."""
        roster = vault.get("roster")
        if self._switch.ready and isinstance(roster, list):
            kept = [row for row in roster if not (isinstance(row, Mapping) and _stands_for_nobody(row))]
            if len(kept) != len(roster):
                vault["roster"] = kept

    async def discard_preview(self, vault_id: str) -> DiscardPreview:
        """What removing the personal vault would take; nothing changes."""
        _uuid(vault_id, "vault_id")
        return parse_preview(await self._signed("GET", f"/api/v1/vaults/{vault_id}/discard"), vault_id)

    async def discard_vault(
        self, vault_id: str, *, version: int, recovery_key_lost: bool, signature: bytes,
    ) -> RemovalCounts:
        """Remove the personal vault; *signature* covers :func:`crypto.discard_message`."""
        _uuid(vault_id, "vault_id")
        answer = await self._signed("POST", f"/api/v1/vaults/{vault_id}/discard", {
            "version": version, "recovery_key_lost": recovery_key_lost,
            "signature": base64.b64encode(signature).decode("ascii"),
        })
        return parse_removed(answer, vault_id)

    async def get_vault(
        self, vault_id: str, *, confirm_changed_identities: bool = False
    ) -> dict[str, Any]:
        vault = await self.fetch_vault(vault_id)
        try:
            self.verify_vault(vault, confirm_changed_identities=confirm_changed_identities)
        except VaultChainAheadError:
            # A read that overlaps a rotation looks like this; the next one is settled.
            vault = await self.fetch_vault(vault_id)
            self.verify_vault(vault, confirm_changed_identities=confirm_changed_identities)
        return vault

    def _active_identity_ids(self, vault: Mapping[str, Any]) -> set[str]:
        """Identity ids of the current roster plus the unlocked local identity."""
        active = {
            str(entry.get("identity", {}).get("identity_id"))
            for entry in ([] if is_personal_scope(vault) else vault.get("roster", []))
            if isinstance(entry, Mapping) and isinstance(entry.get("identity"), Mapping)
        }
        local_identity = getattr(self._identity_store, "identity", None)
        if local_identity is not None:
            active.add(str(_value(local_identity, "identity_id")))
        return active

    def _candidates(self, vault: Mapping[str, Any]) -> dict[str, tuple[PendingIdentity, Mapping[str, Any]]]:
        """Identities that may be offered for approval.  Pure: writes no pin, records nothing."""
        identities = identities_of(vault, {})
        # A personal vault never offers an identity for approval.
        if is_personal_scope(vault) or not isinstance(identities, Mapping):
            return {}
        active = self._active_identity_ids(vault)
        local_identity = getattr(self._identity_store, "identity", None)
        local_id = str(_value(local_identity, "identity_id")) if local_identity is not None else None
        creators = {
            str(version.get("creator_identity_id"))
            for version in vault.get("versions", []) if isinstance(version, Mapping)
        }
        grant = vault.get("my_grant")
        granter = str(grant.get("granter_identity_id")) if isinstance(grant, Mapping) else None
        found: dict[str, tuple[PendingIdentity, Mapping[str, Any]]] = {}
        for key, identity in identities.items():
            if not isinstance(identity, Mapping):
                continue
            fingerprint = self._pins.verify_identity(identity)
            if str(identity.get("identity_id")) != str(key) or str(key) == local_id:
                continue
            registered_again = self.roster.waits(identity)
            if registered_again:
                retired = str(key) not in active
            elif str(key) in active:
                if not self._is_offered_current(vault, str(key), identity):
                    continue
                if not self._pins.differs_from_current(identity):
                    continue
                retired = False
            else:
                if self._pins.is_pinned(identity):
                    continue
                retired = True
            reported = not self.roster.may_be_given_a_key(vault, identity)
            if reported and not retired:
                continue  # approving it would pin it and let it be given a key
            replaced = self._replaced_on(vault, identity) if retired else None
            found[str(key)] = (
                PendingIdentity(
                    user_id=int(identity["user_id"]),
                    identity_id=str(key),
                    fingerprint=fingerprint.hex(),
                    retired=retired,
                    blocks_vault=str(key) in creators or str(key) == granter,
                    registered_again=registered_again,
                    was_reported=reported and replaced is None,
                    replaced=replaced,
                    seen_for=self.roster.other_holder(identity),
                    seen_number=self.roster.holder_number(identity),
                    replaces=None if retired else self._pins.current(identity),
                    numbers=self._numbers_of(vault, identity),
                ),
                identity,
            )
        return found

    def _numbers_of(self, vault: Mapping[str, Any], identity: Mapping[str, Any]) -> Numbers | None:
        if not self._switch.ready:
            return None
        listed = safety_numbers.roster_form(vault, str(identity.get("identity_id")))
        return safety_numbers.of_listed(self, identity, listed=listed)

    def _replaced_on(self, vault: Mapping[str, Any], identity: Mapping[str, Any]) -> str | None:
        """For an earlier identity that was replaced without any report; ``None`` for any other.

        Somebody else's counts only when the service says it was replaced; an
        earlier one of our own always was.  Only said with the newer format on.
        """
        if not self._switch.ready:
            return None
        state = self.roster.gone(vault).get(str(identity.get("identity_id")))
        own = identity.get("user_id") == self._signed_in_user()
        if state == "compromised" or not (state or own):
            return None
        day = str(identity.get("retired_at") or "")[:10]
        return day if _DAY.fullmatch(day) else ""

    @staticmethod
    def _is_offered_current(vault: Mapping[str, Any], identity_id: str, identity: Mapping[str, Any]) -> bool:
        """A current identity is offered only when exactly one roster entry agrees with the identity map."""
        if identity.get("grantable") is not True:
            return False
        matching = [
            entry for entry in vault.get("roster", [])
            if isinstance(entry, Mapping) and isinstance(entry.get("identity"), Mapping)
            and str(entry["identity"].get("identity_id")) == identity_id
        ]
        if len(matching) != 1:
            return False
        entry = matching[0]
        embedded = entry["identity"]
        return (
            entry.get("user_id") == identity.get("user_id")
            and str(embedded.get("fingerprint")) == str(identity.get("fingerprint"))
            and embedded.get("grantable") is True
        )

    def pending_identities(self, vault: Mapping[str, Any]) -> list[PendingIdentity]:
        """Identities waiting for approval, those that close the vault first."""
        pending = [item for item, _identity in self._candidates(vault).values()]
        return sorted(pending, key=lambda item: (not item.blocks_vault, item.user_id, item.identity_id))

    def is_untrusted_signer(
        self, vault: Mapping[str, Any], identity: Mapping[str, Any], active_ids: set[str] | None = None
    ) -> bool:
        """Whether what *identity* signed is not trusted here: a changed current identity or an unapproved earlier one."""
        if self._pins.is_unapproved_change(identity) or self.roster.waits(identity):
            return True
        active = self._active_identity_ids(vault) if active_ids is None else active_ids
        return str(identity.get("identity_id")) not in active and not self._pins.is_pinned(identity)

    def approve_identity(self, vault: Mapping[str, Any], pending: PendingIdentity) -> None:
        """Pin an identity after the person approved it, re-derived from the vault response.

        Only the identity the response itself lists as waiting is pinned, and only
        when its account and its fingerprint are the ones that were shown.
        """
        if pending.reported:
            self._approve_reported_grant(vault, pending)
            return
        found = self._candidates(vault).get(str(pending.identity_id))
        if found is None or (found[0].user_id, found[0].fingerprint) != (pending.user_id, pending.fingerprint):
            raise VaultStateError("identity is not waiting for approval")
        current, identity = found
        if current.numbers is not None and not current.numbers.approvable:
            raise VaultStateError("identity is not waiting for approval")
        if current.keys_fingerprint != pending.keys_fingerprint:
            raise IdentityPinChangedError("the keys of this identity changed; compare the safety number again")
        store = None
        if self._switch.ready:
            from .identity_approval import Shown, pin_store  # it reaches back into this module

            store = pin_store(self, Shown(
                current.user_id, current.identity_id, bytes.fromhex(current.fingerprint), current.numbers))
        # One seen for the first time by a read that stopped is not stored yet.
        unstored = current.registered_again and not self._pins.is_pinned(identity)
        if unstored or not current.registered_again:
            if current.retired:
                self._pins.approve_retired(identity, store=store)
            else:
                self._pins.observe(identity, confirm_changed=True, shown=pending.replaces, store=store)
        elif current.keys_fingerprint is not None:
            # Pinned under the earlier id already: only the keys are new here.
            self._state.pin_keys(current.user_id, bytes.fromhex(current.fingerprint), current.keys_fingerprint)
        self.roster.approve(identity)  # one yes: the pin and the id it came under
        self._add_to_known(vault, identity)

    def _add_to_known(self, vault: Mapping[str, Any], identity: Mapping[str, Any]) -> None:
        """A safety number the person compared counts as knowing that identity."""
        self.note_compared(identity)
        user_id = self._signed_in_user() if self._switch.ready else None
        if user_id is not None:
            self._state.add_to_baseline(str(vault.get("vault_id")), user_id, _as_listed(identity))

    def _judge_reported_grant(self, vault: Mapping[str, Any], user_id: int) -> ReportedGrant | None:
        note = self.reported_grant_note(str(vault.get("vault_id")))
        identities = identities_of(vault)
        # With the newer protection on, an identity seen reported before stays reported.
        remembered = self.roster.reported(vault, identities) \
            if self._switch.ready and isinstance(identities, Mapping) else ()
        return reported_grant(
            vault, user_id=user_id, note=note, fingerprint_of=self._pins.verify_identity, remembered=remembered)

    def _reported_numbers(self, vault: Mapping[str, Any], identity_id: str) -> Numbers | None:
        """The numbers of the reported identity a grant came from.

        Its yes accepts that one grant and pins nothing, so a listed record that
        does not check out leaves the identity's own number to compare.
        """
        record = (identities_of(vault) or {}).get(identity_id)
        numbers = self._numbers_of(vault, record) if isinstance(record, Mapping) else None
        return numbers if numbers is not None and numbers.approvable else None

    def _approve_reported_grant(self, vault: Mapping[str, Any], pending: PendingIdentity) -> None:
        """Write the note that accepts this grant, judged again on *vault* as it is now."""
        self.verify_vault(vault)
        user_id = int(_value(current_identity(self._identity_store), "user_id"))
        verdict = self._judge_reported_grant(vault, user_id)
        if verdict is None or verdict.refusal is not None or (
                verdict.user_id, verdict.fingerprint) != (pending.user_id, pending.fingerprint):
            raise VaultChangedMeanwhileError()
        numbers = self._reported_numbers(vault, verdict.identity_id)
        if (None if numbers is None else numbers.keys_fingerprint) != pending.keys_fingerprint:
            raise VaultChangedMeanwhileError()
        self._note_reported_grant(vault, verdict)

    def _note_reported_grant(self, vault: Mapping[str, Any], verdict: ReportedGrant) -> None:
        user_id = int(_value(current_identity(self._identity_store), "user_id"))
        self._state.set_reported_grant_note(str(vault["vault_id"]), {
            "user_id": user_id, "reported_user_id": verdict.user_id, "identity_id": verdict.identity_id,
            "fingerprint": verdict.fingerprint, "version": verdict.version,
        })

    def _signed_in_user(self) -> int | None:
        identity = getattr(self._identity_store, "identity", None)
        return None if identity is None else int(_value(identity, "user_id"))

    def _is_for_this_account(self, stored: Mapping[str, Any]) -> bool:
        """What was stored for another account does not count; what cannot be read counts for everyone."""
        user_id = self._signed_in_user()
        return user_id is None or stored.get("user_id", user_id) == user_id

    def reported_grant_note(self, vault_id: str) -> Mapping[str, Any] | None:
        note = self._state.reported_grant_note(vault_id)
        return note if note is not None and self._is_for_this_account(note) else None

    def key_change_due(self, vault_id: str) -> bool:
        """Whether this vault's key still has to be changed; see ``reported_holder``."""
        return self.reported_grant_note(vault_id) is not None

    def require_own_not_reported(self, vault: Mapping[str, Any], identity: Any) -> None:
        """Before a vault key is sealed to this computer's own identity."""
        identities = identities_of(vault, {})
        record = identities.get(str(_value(identity, "identity_id"))) if vault else None
        trust = record.get("trust_status") if isinstance(record, Mapping) else None
        reported = own_identity_reported(vault, _value(identity, "user_id"), trust)
        if not reported and self._switch.ready:  # what was seen reported before
            own = {
                "identity_id": str(_value(identity, "identity_id")),
                "fingerprint": identity_fingerprint(identity).hex(),
                "sig_public_key": base64.b64encode(
                    crypto.public_from_seed(identity_signing_seed(identity))).decode(),
            }
            reported = not self.roster.may_be_given_a_key(vault, own)
            if reported and self.roster.gone(vault).get(own["identity_id"]) == "retired":
                raise VaultUserError(OWN_IDENTITY_REPLACED)
        if reported:
            raise VaultUserError(OWN_IDENTITY_REPORTED)

    def key_change_due_ids(self) -> list[str]:
        return [vault_id for vault_id in self._state.reported_grant_vault_ids() if self.key_change_due(vault_id)]

    def require_no_key_change_due(self, vault_id: str) -> None:
        """Call after the vault was verified, before anything is written with its key."""
        if self.key_change_due(vault_id):
            raise VaultKeyChangeDue(vault_id)

    def confirmed_access(self, vault_id: str) -> set[str] | None:
        """Who was let in since this vault's key was taken back; None when nobody has to be asked."""
        mark = self._state.ask_before_access(vault_id)
        if mark is None or not self._is_for_this_account(mark):
            return None
        return set(mark["confirmed"])

    def confirm_access(self, vault_id: str, fingerprint: bytes) -> None:
        user_id = self._signed_in_user()
        if user_id is not None:
            self._state.confirm_access(vault_id, user_id, fingerprint.hex())

    def approved_by_me(
        self, vault_id: str, entry: Mapping[str, Any], fingerprint: bytes,
        *, vault: Mapping[str, Any] | None = None,
    ) -> bool:
        """Whether this person approved the identity of *entry* themself, on any of their computers.

        Only the recorded signature of this person's current identity over
        exactly this member and safety number says so.  For an approval of the
        newer format, which covers the member's keys record too, *vault* is the
        read that lists them; nothing is pinned by asking.
        """
        identity = getattr(self._identity_store, "identity", None)
        approval = entry.get("approval")
        if identity is None or not isinstance(approval, Mapping):
            return False
        own_id = str(_value(identity, "identity_id"))
        signature = approval.get("approval_signature")
        if approval.get("approver_identity_id") != own_id or not isinstance(signature, str):
            return False
        try:
            message = crypto.recipient_approval_message(
                vault_id, int(entry["user_id"]), str(entry["identity"]["identity_id"]), fingerprint, own_id,
            )
            own_key = crypto.public_from_seed(identity_signing_seed(identity))
            signed = decode_b64(signature, "approval_signature")
            if crypto.verify(own_key, message, signed):
                return True
            if vault is None or not self._switch.ready:
                return False
            member = newer_grants.recipient(self, vault, entry, pin=False)
            if member is None or member.fingerprint != fingerprint:
                return False
            return crypto.verify(own_key, TWO.approval_message(vault_id, member, own_id), signed)
        except Exception:  # noqa: BLE001 - anything unreadable is not this person's approval
            return False

    def _settle_key_change(self, vault: Mapping[str, Any], records: list[dict[str, Any]]) -> None:
        """Drop the note once a newer key version signed with this person's identity was verified."""
        vault_id = str(vault.get("vault_id"))
        note = self.reported_grant_note(vault_id)
        identity = getattr(self._identity_store, "identity", None)
        if note is None or identity is None:
            return
        own_id = str(_value(identity, "identity_id"))
        if note.get("damaged"):
            # Its version is unknown. The exception ends where this person signed
            # both the current key and their own grant of it.
            grant = vault.get("my_grant")
            settled = bool(records) and records[-1]["creator_identity_id"] == own_id \
                and isinstance(grant, Mapping) and str(grant.get("granter_identity_id")) == own_id
        else:
            settled = any(
                record["version"] > note["version"] and record["creator_identity_id"] == own_id
                for record in records
            )
        if settled:
            self._state.settle_reported_grant(vault_id, int(_value(identity, "user_id")), note)

    def access_blockers(self, vault: Mapping[str, Any]) -> list[PendingIdentity]:
        """Identities that keep this vault closed on this computer; real integrity faults propagate."""
        try:
            self.verify_vault(vault)
        except VaultIdentityApprovalNeeded as exc:
            if isinstance(exc, VaultRecoveryUnfinished) and not exc.identities:
                raise  # no approval leads on from here
            return list(exc.identities)
        if isinstance(vault.get("my_grant"), Mapping):
            try:
                self.open_my_grant(vault, for_newer=True)
            except VaultIdentityApprovalNeeded as exc:
                return list(exc.identities)
            except Exception as exc:  # the operation that needs the key reports it
                logger.debug("Vault grant could not be opened: %s", type(exc).__name__)
        return []

    def _blocking(self, vault: Mapping[str, Any], identity_ids: set[str] | None = None) -> list[PendingIdentity]:
        found = [item for item, _identity in self._candidates(vault).values() if item.blocks_vault]
        if identity_ids is not None:
            found = [item for item in found if item.identity_id in identity_ids]
        return sorted(found, key=lambda item: (item.user_id, item.identity_id))

    def verify_vault(
        self, vault: Mapping[str, Any], *, confirm_changed_identities: bool = False
    ) -> tuple[int, bytes]:
        """Verify all referenced identities and the complete version chain.

        What the read learns about other people's identities is stored together
        with the head once the vault was accepted; a read that stops stores none
        of it.

        A current identity that is unconfirmed or differs from its pin is left
        untrusted instead of failing the vault.
        """
        vault_id = str(vault.get("vault_id", ""))
        self._held_back.pop(vault_id, None)
        # Filled by the first pass that gets there, so that a second one does not ask again.
        first: list[bool] = []
        for last_try in (False, True):
            with self._state.holding_identities() as held:
                try:
                    return self._read_vault(
                        vault, first=first, confirm_changed_identities=confirm_changed_identities)
                except (IdentityPinChangedError, VaultHeadMovedError, VaultRefused) as exc:
                    # Another copy of the app stored an identity or a head meanwhile: read against that.
                    moved = not isinstance(exc, VaultRefused) or exc.code == "head_moved"
                    if last_try or not moved:
                        self._held_back[vault_id] = list(held)
                        raise
                except Exception:
                    self._held_back[vault_id] = list(held)
                    raise

    @contextmanager
    def identities_of_stop(self, vault_id: str) -> Iterator[None]:
        """Show the identities as the last read of this vault saw them, if it stopped.

        For what goes on from such a read.  None of them is stored by this.
        """
        held = self._held_back.get(vault_id)
        if held is None:
            yield
            return
        with self._state.seeing_identities(held):
            yield

    def _read_vault(
        self, vault: Mapping[str, Any], *, first: list[bool], confirm_changed_identities: bool,
    ) -> tuple[int, bytes]:
        vault_id = str(vault.get("vault_id", ""))
        scope = str(vault.get("scope", ""))
        versions = vault.get("versions")
        identities = identities_of(vault, {})
        if not vault_id or not scope or not isinstance(versions, list) or not isinstance(identities, Mapping):
            raise VaultStateError("vault is missing its verifiable state")
        self._refuse_removed(vault_id)
        self._leave_out_rows_for_nobody(vault)
        if self._switch.ready:  # every later rule compares user ids and reads identities in this one form
            for entry in vault.get("roster") or ():
                if isinstance(entry, Mapping) and not (
                    _usable_user_id(entry.get("user_id")) and isinstance(entry.get("identity") or {}, Mapping)
                ):
                    raise VaultRefused("server_fault")
        personal = is_personal_scope(vault)
        # A team answer may leave the label out; a personal one may not.
        if personal != (vault.get("kind") == "personal"):
            raise VaultStateError("vault kind does not match its signed scope")
        active_identity_ids = self._active_identity_ids(vault)
        local_identity = getattr(self._identity_store, "identity", None)
        local_id = str(_value(local_identity, "identity_id")) if local_identity is not None else None
        # Checked before the loop below, so that no pin is written for a refused vault.
        self._check_local_entry(identities, local_identity, local_id)
        if personal:
            identities = {}  # The unlocked identity is its only signer: nothing listed is used or pinned.
        # Asked before this read pins anything.
        users_before = {str(name).partition(":")[0] for name in self._state.load().get("identity_pins", {})}
        pinned_before = {
            str(identity_id): identity for identity_id, identity in identities.items()
            if isinstance(identity, Mapping) and str(identity_id) != local_id and self._pins.is_pinned(identity)
        }
        signing_keys: dict[str, bytes] = {}
        for identity in identities.values():
            if not isinstance(identity, Mapping):
                raise VaultStateError("vault identity has an invalid shape")
            self._pins.verify_identity(identity)
        # Before the loop below pins anybody.
        self._note_whom_we_knew(vault, vault_id, identities, local_id)
        # Before anything uses the answer, so that a report holds even if the rest fails.
        self.roster.remember_reports(vault, identities)
        reported = set() if personal else self.roster.reported(vault, identities)
        for identity_id, identity in identities.items():
            is_active = str(identity_id) in active_identity_ids
            # A reported identity is never pinned at first sight, whatever else the answer says.
            doubted = str(identity_id) in reported
            if is_active and identity.get("grantable") is True \
                    and (not doubted or self._pins.is_pinned(identity)):
                try:
                    # The unlocked local identity is its own trust anchor: after
                    # a reset on this machine the custody material, not an old
                    # pin, decides what this client trusts for itself.
                    self._pins.observe(
                        identity,
                        confirm_changed=confirm_changed_identities
                        or self._matches_local_identity(identity, local_identity),
                    )
                except IdentityPinChangedError:
                    # A current member whose identity no longer matches this
                    # client's pin (they set up a new one) keeps the old pin and
                    # is not trusted to sign the chain until its safety number
                    # is approved, but must not block the vault for everyone
                    # else.
                    fingerprint = str(identity.get("fingerprint"))
                    if fingerprint not in _REPORTED_CHANGED:
                        _REPORTED_CHANGED.add(fingerprint)
                        logger.warning(
                            "Vault identity %s differs from this client's pin for its user; "
                            "approve its safety number before it is trusted.", identity_id,
                        )
                    continue
            elif not self._pins.is_pinned(identity):
                if not is_active:
                    # An earlier identity this computer never approved stays
                    # untrusted: it signs no chain version, grant or item here.
                    if str(identity.get("identity_id")) != str(identity_id):
                        raise VaultStateError("vault identity has an invalid shape")
                    continue
                # A current member whose identity is not grantable yet
                # (unconfirmed) or any more (compromised) is neither pinned
                # nor trusted to sign the chain, but must not block the vault
                # for everyone else.
                continue
            signing_keys[str(identity_id)] = decode_b64(identity["sig_public_key"], "sig_public_key")
        # Asked before this read stores a head.
        if not first:
            first.append(self._switch.ready and not self._state.has_seen_vault(vault_id))
        if takes_newer_path(vault, switch=self._switch, state=self._state):
            self._newer[vault_id] = None
            self._stopped.pop(vault_id, None)
            self._makers_read.pop(vault_id, None)
            self._unfinished.discard(vault_id)
            elsewhere = not personal and recovered_elsewhere(vault, local_id)
            try:
                chain = self._newer[vault_id] = read_newer(
                    self, vault, vault_id=vault_id, identities=identities, pinned_before=pinned_before,
                    trusted=signing_keys)
            except (VaultIdentityApprovalNeeded, VaultKeyReportedError, crypto.UnknownSignerError) as stop:
                self._stopped[vault_id] = vault
                if elsewhere:
                    self._unfinished.add(vault_id)
                    raise VaultRecoveryUnfinished(vault_id, stop) from stop
                raise
            if elsewhere:  # it opens here, and its key still has to be changed
                self._unfinished.add(vault_id)
            self._state.store_held_identities()
            if not chain.update_needed:
                note_listed(self._state, vault, vault_format=2)
                self._note_newer_account()
            self._keep_verified(vault, first=first[0])
            return chain.head.version, chain.head.record_hash
        self._newer.pop(vault_id, None)
        records: list[dict[str, Any]] = []
        for wire in versions:
            if not isinstance(wire, Mapping):
                raise VaultStateError("vault version has an invalid shape")
            records.append(
                {
                    "vault_id": vault_id,
                    "scope": scope,
                    "version": _positive_int(wire["version"], "version.version"),
                    "public_key": decode_b64(wire["public_key"], "version.public_key"),
                    "prev_hash": decode_b64(wire["prev_hash"], "version.prev_hash"),
                    "record_hash": decode_b64(wire["record_hash"], "version.record_hash"),
                    "creator_identity_id": str(wire["creator_identity_id"]),
                    "signature": decode_b64(wire["signature"], "version.signature"),
                }
            )
        signed = {
            identity_id for identity_id, identity in pinned_before.items()
            if any(self._signed_version(record, identity_id, identity) for record in records)
        }
        for held_back in self.roster.see(
            vault, personal=personal, pinned_before=frozenset(pinned_before), signed=signed,
            users_before=frozenset(users_before),
        ):
            signing_keys.pop(held_back, None)
        if local_identity is not None and (personal or local_id in identities):
            # The unlocked identity's key comes from this computer. For a
            # personal vault it is the only trust anchor; a reset whose
            # historical signing key is unavailable fails closed.
            signing_keys[local_id] = crypto.public_from_seed(identity_signing_seed(local_identity))
        # Twice: another process may record a head while this one checks.
        for last_try in (False, True):
            previous = self._state.load().get("vault_heads", {}).get(vault_id)
            highest = checked_against = None
            if isinstance(previous, Mapping):
                checked_against = (previous.get("version"), previous.get("record_hash"))
                highest = (_positive_int(previous["version"], "stored vault version"), bytes.fromhex(str(previous["record_hash"])))
            missing = {record["creator_identity_id"] for record in records} - signing_keys.keys()
            if missing:
                self._raise_approval_needed(vault, vault_id, records, signing_keys, highest, missing)
                why = signed_key_refusal(vault, missing, later=self._switch.ready)
                if why is not None:
                    crypto.require_linked_chain(records, signing_keys, highest)  # a broken chain says so first
                    raise VaultKeyReportedError(why)
                self._raise_unknown_signer(vault, records, signing_keys, highest)
            head = crypto.verify_version_chain(records, signing_keys, highest)
            current_version = _positive_int(vault.get("current_version"), "vault.current_version")
            if current_version != head[0]:
                fault = VaultChainAheadError if head[0] > current_version else VaultStateError
                raise fault("vault current version does not match its signed chain")
            try:
                self._state.record_vault_head(
                    vault_id, head[0], head[1].hex(), checked_against,
                    also=key_holders.noting(vault_id, vault, head[0]))
            except VaultHeadMovedError:
                if last_try:
                    raise
                continue
            break
        self._state.store_held_identities()
        self._settle_key_change(vault, records)
        note_listed(self._state, vault, vault_format=1)
        self._keep_verified(vault, first=first[0])
        return head

    @staticmethod
    def _signed_version(record: Mapping[str, Any], identity_id: str, identity: Mapping[str, Any]) -> bool:
        """Whether *identity*'s key signed this version record over its listed id."""
        if record["creator_identity_id"] != identity_id or str(identity.get("identity_id")) != identity_id:
            return False
        try:
            message = crypto.version_message(
                record["vault_id"], record["scope"], record["version"], record["public_key"],
                record["prev_hash"], identity_id,
            )
            return crypto.verify(
                decode_b64(identity["sig_public_key"], "sig_public_key"), message, record["signature"])
        except (crypto.VaultCryptoError, KeyError, TypeError, ValueError):
            return False  # the chain check says what is wrong with it

    @staticmethod
    def _raise_unknown_signer(
        vault: Mapping[str, Any], records: list[dict[str, Any]], signing_keys: Mapping[str, bytes],
        highest: tuple[int, bytes] | None,
    ) -> None:
        """Say apart "who signed the current version is not known" from a chain that is wrong."""
        if not records or records[-1]["creator_identity_id"] in signing_keys:
            return
        count = crypto.require_linked_chain(records, signing_keys, highest)
        if _positive_int(vault.get("current_version"), "vault.current_version") != count:
            raise VaultStateError("vault current version does not match its signed chain")
        raise crypto.UnknownSignerError("vault version creator is not pinned")

    def _check_local_entry(
        self, identities: Mapping[str, Any], local_identity: Any, local_id: str | None
    ) -> None:
        """Refuse a listed identity that carries the local identity's id but is not that identity."""
        for identity_id, identity in identities.items():
            if local_id is None or not isinstance(identity, Mapping):
                continue
            if local_id not in (str(identity_id), str(identity.get("identity_id"))):
                continue
            if str(identity_id) != local_id or not self._matches_local_identity(identity, local_identity):
                raise VaultStateError("vault lists another key or user for the local identity")

    def _raise_approval_needed(
        self,
        vault: Mapping[str, Any],
        vault_id: str,
        records: list[dict[str, Any]],
        signing_keys: Mapping[str, bytes],
        highest: tuple[int, bytes] | None,
        missing: set[str],
    ) -> None:
        """Raise the approval error when approving the creators is all that is missing; else do nothing.

        The chain is checked provisionally with the candidates' keys, which live
        only in a local dict: nothing is recorded or pinned.  Any real fault
        (forked, rolled back, bad signature) raises exactly as it would without
        the candidates.
        """
        candidates = self._candidates(vault)
        if not missing <= candidates.keys():
            return
        provisional = {
            **signing_keys,
            **{
                identity_id: decode_b64(identity["sig_public_key"], "sig_public_key")
                for identity_id, (_pending, identity) in candidates.items() if identity_id in missing
            },
        }
        head = crypto.verify_version_chain(records, provisional, highest)
        if _positive_int(vault.get("current_version"), "vault.current_version") != head[0]:
            raise VaultStateError("vault current version does not match its signed chain")
        raise VaultIdentityApprovalNeeded(vault_id, self._blocking(vault))

    @staticmethod
    def _matches_local_identity(identity: Mapping[str, Any], local_identity: Any) -> bool:
        """True only when a service-supplied identity equals the unlocked custody identity."""
        if local_identity is None:
            return False
        try:
            if str(identity.get("identity_id")) != str(_value(local_identity, "identity_id")):
                return False
            return (
                decode_b64(identity["sig_public_key"], "sig_public_key")
                == crypto.public_from_seed(identity_signing_seed(local_identity))
                and decode_b64(identity["enc_public_key"], "enc_public_key")
                == identity_encryption_public(local_identity)
                and identity.get("user_id") == _value(local_identity, "user_id")
            )
        except (AttributeError, KeyError, TypeError):
            return False

    def _note_whom_we_knew(
        self, vault: Mapping[str, Any], vault_id: str, identities: Mapping[str, Any], local_id: str | None,
    ) -> None:
        """At the first sight of a vault, and when it shows no grant of its current key for us.

        A later recovery asks which identities this computer knew by then.
        """
        user_id = self._signed_in_user() if self._switch.ready else None
        if user_id is None:  # no signed read without an identity
            return
        grant = vault.get("my_grant")
        # A recovery from elsewhere that still owes its key change counts as a loss of access.
        live = isinstance(grant, Mapping) and grant.get("version") == vault.get("current_version") \
            and not recovered_elsewhere(vault, local_id)
        first = not self._state.has_seen_vault(vault_id)
        if live and not first:
            return
        self._state.note_baseline(
            vault_id, user_id, why="first_sight" if first else "no_grant", day=date.today().isoformat(), lost=not live,
            listed=[_as_listed(identity) for key, identity in identities.items()
                    if str(key) != local_id and str(identity.get("identity_id")) == str(key)
                    and _usable_user_id(identity.get("user_id"))])

    def require_openable(self, vault: Mapping[str, Any]) -> None:
        """Say "update Servonaut" where the service hands this app a vault it cannot read."""
        if not self._switch.ready:  # an app that reads the newer format judges such an answer itself
            require_readable(vault)

    def require_access(self, vault: Mapping[str, Any]) -> None:
        """Say how to get access where the service lists no key of *vault* for this person."""
        if vault.get("my_grant") is not None:
            return
        from .onboarding import no_access_sentence  # imported here: it sits above this module

        if sentence := no_access_sentence(vault, self._switch):
            raise VaultNoAccessError(sentence)

    def open_my_grant(
        self, vault: Mapping[str, Any], identity: Any | None = None, *, for_newer: bool = False,
    ) -> bytes:
        """Verify and decrypt this client's grant for the current vault version.

        The key of a vault of the newer format is only handed out to a caller
        that says it can use it there (*for_newer*).
        """
        self.require_openable(vault)
        identity = current_identity(self._identity_store) if identity is None else identity
        # Bind the grant to the same complete, verified vault state used by
        # item reads.  In particular, personal-vault responses omit identity
        # maps, so their local signer anchor is established only here from
        # custody, never from a server-supplied public key.
        self.verify_vault(vault)
        self.require_access(vault)
        newer = str(vault.get("vault_id")) in self._newer
        chain = self._newer.get(str(vault.get("vault_id")))
        if newer and not (
            for_newer and chain is not None and chain.format == FORMAT_TWO
            and not chain.update_needed and self._switch.usable()
        ):
            raise refusal(self._switch)
        grant = vault.get("my_grant")
        versions = vault.get("versions")
        identities = identities_of(vault, {})
        if not isinstance(grant, Mapping) or not isinstance(versions, list) or not isinstance(identities, Mapping):
            raise VaultStateError("vault does not contain a usable local grant")
        version_number = _positive_int(grant.get("version"), "grant.version")
        version = next(
            (
                item for item in versions
                if isinstance(item, Mapping)
                and _positive_int(item.get("version"), "version.version") == version_number
            ),
            None,
        )
        if not isinstance(version, Mapping):
            raise VaultStateError("grant references an unknown vault version")
        granter_id = str(grant["granter_identity_id"])
        granter = identities.get(granter_id)
        needs_approval = accepted_before = False
        verdict = None
        if is_personal_scope(vault):
            local_identity = current_identity(self._identity_store)
            if granter_id != str(_value(local_identity, "identity_id")):
                raise VaultStateError("personal vault grant signer is not the local identity")
            granter_key = crypto.public_from_seed(identity_signing_seed(local_identity))
        else:
            if not isinstance(granter, Mapping):
                raise VaultStateError("grant signer identity is missing")
            verdict = self._judge_reported_grant(vault, int(_value(identity, "user_id")))
            # Pinned here before the report: it still opens, the key is compared with the version anyway.
            accepted_before = (
                self._switch.ready and granter_id in self.roster.reported(vault, identities)
                and self._pins.is_pinned(granter) and not self.roster.waits(granter))
            if accepted_before and not newer and verdict is not None and verdict.refusal is None \
                    and not verdict.approved:
                self._note_reported_grant(vault, verdict)  # nothing is written until the key is changed
            if accepted_before:
                verdict = None
            note = self.reported_grant_note(str(vault.get("vault_id")))
            if verdict is None and not accepted_before and note is not None \
                    and note.get("fingerprint") == self._pins.verify_identity(granter).hex():
                # Its grant was accepted as a reported one; the answer no longer says so.
                raise VaultChangedMeanwhileError()
            if newer and verdict is None and not accepted_before and granter_id in self.roster.reported(vault, identities):
                raise refusal(self._switch)  # nothing lists them, so there is nothing to accept
            if newer and verdict is not None and verdict.refusal:
                raise VaultHolderReportedError(verdict.refusal)
            if verdict is not None and verdict.refusal is None:
                # A pin from before is not enough: only the approval noted for this grant is.
                needs_approval = not verdict.approved
            elif not self._pins.is_pinned(granter):
                if verdict is not None:
                    raise VaultHolderReportedError(verdict.refusal)
                if granter_id not in self._candidates(vault):
                    raise VaultStateError("grant signer identity is not pinned")
                # The signature is still checked below with the granter's own
                # key; only a valid one is reported as waiting for approval.
                needs_approval = True
            granter_key = decode_b64(granter["sig_public_key"], "granter.sig_public_key")
        opened: bytes | None = None
        if newer:
            # Opened and compared before the signer is taken for anything.
            opened = newer_grants.open_key(self, vault, chain, None if is_personal_scope(vault) else granter)
        else:
            sealed = decode_b64(grant["sealed_private_key"], "grant.sealed_private_key")
            version_key = decode_b64(version["public_key"], "version.public_key")
            message = crypto.grant_message(
                str(vault["vault_id"]), str(vault["scope"]), version_number, version_key,
                int(_value(identity, "user_id")), str(_value(identity, "identity_id")),
                identity_fingerprint(identity), sealed, granter_id,
            )
            if not crypto.verify(
                granter_key,
                message,
                decode_b64(grant["signature"], "grant.signature"),
            ):
                raise VaultStateError("vault grant signature is invalid")
        if needs_approval and verdict is not None and verdict.refusal is None:
            raise VaultReportedHolderApprovalNeeded(str(vault["vault_id"]), [PendingIdentity(
                user_id=verdict.user_id, identity_id=granter_id, fingerprint=verdict.fingerprint,
                retired=False, blocks_vault=True, reported=True,
                numbers=self._reported_numbers(vault, granter_id),
            )])
        if not is_personal_scope(vault) and not needs_approval and not accepted_before:
            self.roster.prove(granter)
        if needs_approval:
            raise VaultIdentityApprovalNeeded(str(vault["vault_id"]), self._blocking(vault, {granter_id}))
        if opened is None:
            opened = crypto.open_grant(
                sealed, identity_encryption_public(identity), identity_encryption_secret(identity), version_key)
        if self._switch.ready and version_number == vault.get("current_version"):
            # The vault opens here: the note of an earlier loss of access is closed.
            self._state.close_baseline(
                str(vault["vault_id"]), int(_value(identity, "user_id")), day=date.today().isoformat())
        return opened

    def note_compared(self, identity: Mapping[str, Any]) -> None:
        """Remember an identity whose safety number a person compared here."""
        if self._switch.ready:
            _, user_id, fingerprint = _as_listed(identity)
            self._state.note_compared_identity(user_id, fingerprint)

    async def create_personal(self, name: str, identity: Any | None = None) -> dict[str, Any]:
        identity = current_identity(self._identity_store) if identity is None else identity
        return await self._create("/api/v1/vault/personal", name, None, identity)

    async def create_team(
        self,
        team_slug: str,
        team_id: str,
        name: str,
        *,
        grant_policy: str = "auto",
        identity: Any | None = None,
    ) -> dict[str, Any]:
        if grant_policy not in {"auto", "approval"}:
            raise ValueError("grant_policy must be auto or approval")
        identity = current_identity(self._identity_store) if identity is None else identity
        return await self._create(
            f"/api/v1/teams/{team_slug}/vaults", name, grant_policy, identity,
            scope=f"team:{team_id}",
        )

    async def _create(
        self,
        path: str,
        name: str,
        grant_policy: str | None,
        identity: Any,
        *,
        scope: str | None = None,
    ) -> dict[str, Any]:
        if self._switch.ready:
            self.require_own_not_reported({}, identity)
        if await before_create.keys_first(self, identity) and await newer_grants.creates_newer(self, identity):
            scope = scope or f"user:{int(_value(identity, 'user_id'))}"
            vault_id, record, own_grant = newer_grants.new_vault(None, scope, identity)
            newer_payload: dict[str, Any] = {
                "vault_id": vault_id, "name": name, "version": record, "grants": [own_grant]}
            if grant_policy is not None:
                newer_payload["grant_policy"] = grant_policy
            return await self._signed("POST", path, newer_payload)
        if grant_policy is None and self._switch.ready \
                and self._state.newer_account(int(_value(identity, "user_id"))) is True:
            raise VaultUserError(NEWER_VAULT_ONLY)
        vault_id = str(uuid.uuid4())
        vault_secret = secrets.token_bytes(32)
        vault_public = crypto.x25519_public(vault_secret)
        scope = scope or f"user:{int(_value(identity, 'user_id'))}"
        version_message = crypto.version_message(
            vault_id, scope, 1, vault_public, crypto.ZERO_HASH, str(_value(identity, "identity_id"))
        )
        version = {
            "version": 1,
            "public_key": base64.b64encode(vault_public).decode(),
            "prev_hash": base64.b64encode(crypto.ZERO_HASH).decode(),
            "signature": base64.b64encode(crypto.sign(identity_signing_seed(identity), version_message)).decode(),
        }
        sealed = crypto.seal(vault_secret, identity_encryption_public(identity))
        grant_message = crypto.grant_message(
            vault_id, scope, 1, vault_public, int(_value(identity, "user_id")),
            str(_value(identity, "identity_id")), identity_fingerprint(identity), sealed,
            str(_value(identity, "identity_id")),
        )
        grant = {
            "recipient_user_id": int(_value(identity, "user_id")),
            "recipient_identity_id": str(_value(identity, "identity_id")),
            "sealed_private_key": base64.b64encode(sealed).decode(),
            "signature": base64.b64encode(crypto.sign(identity_signing_seed(identity), grant_message)).decode(),
        }
        payload: dict[str, Any] = {"vault_id": vault_id, "name": name, "version": version, "grants": [grant]}
        if grant_policy is not None:
            payload["grant_policy"] = grant_policy
        return await self._signed("POST", path, payload)
