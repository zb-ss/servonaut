"""Adding a computer in the second vault format, for both computers.

The new computer registers its keys behind a commitment, the approving one
pins them, both show a six digit code and only then is the identity handed
over.  Each step takes what the service shows as untrusted input and returns a
value that only that check can make.  Nothing is sent, stored or timed here:
the caller passes the answers, the time and the limit.

A refusal says what the caller has to do next in ``action``.
"""

from __future__ import annotations

import base64
import enum
import hashlib
import hmac
import os
import re
import uuid
from collections.abc import Mapping
from dataclasses import InitVar, dataclass, field, replace
from typing import Any

from . import crypto, crypto_v2, hybrid_kem, pins_blob
from .chain import Checked, OwnIdentity, VaultRefused, require, wire_bytes, wire_text
from .identity_keys import is_exposed, learned_exposed

FORMAT = 2
ACTIVATION_METHOD = "recovery_key"
_DEVICE_ID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")


class Action(enum.Enum):
    NONE = "none"
    #: Discard the keys and the code; register again with fresh ones.
    REGISTER_AGAIN = "register_again"
    #: Reject the registration as not matching (``sas_mismatch``).
    REJECT_MISMATCH = "reject_mismatch"
    #: Store nothing and revoke this computer as ``retired``.
    REVOKE_RETIRED = "revoke_retired"
    #: Withdraw this computer's request (``cancelled``): storing failed.
    CANCEL = "cancel"
    #: Ask nothing more; this request is finished.
    STOP = "stop"
    #: Remove this computer as ``retired``, then delete its stored keys.
    REMOVE_AND_DELETE = "remove_and_delete"


_TEXTS = {
    "approval_unavailable": "this install cannot add a computer in this vault format; use the recovery key",
    "approval_not_offered": "this service cannot add a device from this version yet; use the recovery key",
    "handover_not_offered": (
        "this service cannot approve a new device from this version yet; use the recovery key on the new one"),
    "format1_approval": "one of the two computers would hand over without the newer protection; update it",
    "identity_exposed": "your identity was handed over without the newer protection; make a new identity first",
    "registration_invalid": "the new computer's request cannot be verified",
    "registration_changed": "the new computer's request changed during the approval; someone may be interfering",
    "registration_over": "this request can no longer be approved; start again",
    "identity_invalid": "your identity shown by the service cannot be verified",
    "code_mismatch": "the codes do not match; someone may be interfering",
    "approval_invalid": "what was handed over cannot be verified; someone may be interfering",
    "approval_changed": "what was handed over changed; someone may be interfering",
    "approval_over": "the time to add this computer has passed",
    "storing_failed": "the keys could not be stored on this computer",
    "out_of_order": "this step of adding a computer is not possible now",
}


class DeviceRefused(VaultRefused):
    """A step of adding a computer that must not happen."""

    contradictions = frozenset({
        "format1_approval", "registration_invalid", "registration_changed", "identity_invalid",
        "code_mismatch", "approval_invalid", "approval_changed",
    })

    def __init__(self, code: str, action: Action = Action.NONE) -> None:
        self.code = code
        self.identity_id = None
        self.action = action
        Exception.__init__(self, _TEXTS[code])


def _require(condition: object, code: str, action: Action = Action.NONE) -> None:
    if not condition:
        raise DeviceRefused(code, action)


# Values that stand for a check carry this; nothing else can build them.
_CHECKED = object()


def _clear(secret: bytearray) -> None:
    """Overwrite, then drop: a later use finds nothing."""
    secret[:] = bytes(len(secret))
    secret.clear()


def _digits(code: str) -> str:
    return "".join(character for character in code if character in "0123456789")


def _made_here(token: object) -> None:
    _require(token is _CHECKED, "out_of_order")


def _b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def require_format2(wire_format: Any, *, exposed_sender: bool = False) -> None:
    """Never take part in a format 1 approval, and never send an exposed identity.

    *wire_format* is what the service says about the registration or the
    approval; anything but 2 is refused.
    """
    _require(type(wire_format) is int and wire_format == FORMAT, "format1_approval")
    _require(exposed_sender is False, "identity_exposed")


def _require_library() -> None:
    _require(hybrid_kem.is_usable(), "approval_unavailable")


@dataclass(frozen=True)
class _DeviceKeys:
    sig_public_key: bytes
    enc_public_key: bytes
    kem_public_key: bytes


@dataclass(frozen=True)
class _ShownIdentity:
    identity_id: str
    user_id: int
    sig_public_key: bytes
    enc_public_key: bytes
    fingerprint: bytes
    self_signature: bytes
    exposed: bool


def _shown_identity(wire: Any, user_id: int) -> _ShownIdentity:
    """The identity object, its self-signature checked, for this account only."""
    try:
        _require(isinstance(wire, Mapping), "identity_invalid")
        shown = _ShownIdentity(
            wire_text(wire.get("identity_id")),
            user_id,
            wire_bytes(wire.get("sig_public_key"), crypto.KEY_BYTES),
            wire_bytes(wire.get("enc_public_key"), crypto.KEY_BYTES),
            bytes.fromhex(wire_text(wire.get("fingerprint"))),
            wire_bytes(wire.get("self_signature"), crypto.SIGNATURE_BYTES),
            learned_exposed(None, bytes.fromhex(wire_text(wire.get("fingerprint"))), wire) is not None,
        )
        _require(type(wire.get("user_id")) is int and wire.get("user_id") == user_id, "identity_invalid")
        verified = crypto.verify_identity(
            shown.identity_id, user_id, shown.sig_public_key, shown.enc_public_key,
            shown.fingerprint, shown.self_signature,
        )
    except DeviceRefused:
        raise
    except (VaultRefused, ValueError):
        raise DeviceRefused("identity_invalid") from None
    _require(verified, "identity_invalid")
    return shown


def _require_identity(own: OwnIdentity, shown: _ShownIdentity) -> None:
    """The opened keys are those of the identity the service shows, signed by itself."""
    _require(
        # The signature covers the identity id and the user id, so both are compared by it.
        isinstance(own, OwnIdentity)
        and hmac.compare_digest(own.fingerprint, shown.fingerprint)
        and crypto.verify_identity(
            own.identity_id, own.user_id, own.sig_public_key, own.enc_public_key,
            shown.fingerprint, shown.self_signature,
        ),
        "identity_invalid",
    )


# --- The hand-over, as the new computer sees it ------------------------------


class Stage(enum.Enum):
    WAITING = "waiting"
    READ = "read"
    STORED = "stored"
    CONFIRMED = "confirmed"
    OVER = "over"


@dataclass(frozen=True)
class HandOver:
    """Where the hand-over stands on the new computer.  Only :class:`Joining` moves it.

    After a read, the approval may be read again until any other signed request
    was sent; so keys are stored first, and then ``GET /api/v1/vault/devices``
    is the request that shows the service this computer goes on.  The computer
    is added for good only at ``CONFIRMED``.
    """

    stage: Stage = Stage.WAITING
    content: bytes | None = None
    #: The recovery key was used: the activation is itself the signed request that goes on.
    recovery: bool = False

    def may_read(self, *, now: float, limit: float) -> bool:
        return not self.recovery and self.stage in (Stage.WAITING, Stage.READ) and now < limit

    @property
    def may_send_other_requests(self) -> bool:
        return self.stage in (Stage.STORED, Stage.CONFIRMED)

    @property
    def must_confirm(self) -> bool:
        """Whether the confirming request is still owed, also after the limit."""
        return self.stage is Stage.STORED and not self.recovery


class Withdrawal(enum.Enum):
    DONE = "done"
    #: Too late to cancel: remove this computer's own device as ``retired``.
    REMOVE_INSTEAD = "remove_instead"
    TRY_LATER = "try_later"


class Confirmation(enum.Enum):
    CONFIRMED = "confirmed"
    #: The service no longer has this computer: it was not added.
    DEVICE_GONE = "device_gone"
    TRY_LATER = "try_later"


def confirmation_outcome(status: int, code: str | None, *, sent_as: int, noted_for: int) -> Confirmation:
    """What an answer to the confirming request means.

    *sent_as* is the account the request was sent with and *noted_for* the one
    the note belongs to: another account is told the computer is not its own.
    """
    if 200 <= status < 300:
        return Confirmation.CONFIRMED
    if type(sent_as) is not int or sent_as != noted_for:
        return Confirmation.TRY_LATER
    # Keys are deleted on this answer, so it takes the service's own word for it.
    # Only the signature check says this, and it answers 403.
    if status == 403 and code in ("device_not_active", "device_not_owned"):
        return Confirmation.DEVICE_GONE
    return Confirmation.TRY_LATER


def withdrawal_outcome(status: int, code: str | None) -> Withdrawal:
    """What an answer to ``cancelled`` means; a repeated one says ``device_not_active``."""
    if 200 <= status < 300 or (status == 403 and code == "device_not_active"):
        return Withdrawal.DONE
    if (status, code) in ((409, "approval_in_progress"), (404, "not_found")):
        return Withdrawal.REMOVE_INSTEAD
    return Withdrawal.TRY_LATER


# --- The new computer --------------------------------------------------------


@dataclass(frozen=True)
class NewKeys:
    """The device keys to store.  The KEM key is not among them."""

    device_id: str
    signing_seed: bytearray = field(repr=False)
    encryption_secret_key: bytearray = field(repr=False)


@dataclass(frozen=True)
class Received(Checked):
    """Everything to store, all of it checked.  Merge the pins before storing."""

    identity: OwnIdentity
    bundle: bytes = field(repr=False)
    device: NewKeys
    pins: crypto_v2.Pins
    #: Set if either computer knows the identity as exposed.
    exposed: bool
    token: InitVar[object] = None

    def __post_init__(self, token: object) -> None:
        _made_here(token)


class Joining:
    """One registration of this computer, from its keys to the received identity.

    It reveals for one approver only.  Any refusal ends it: the keys cannot be
    used for a second comparison.
    """

    def __init__(self, user_id: int) -> None:
        _require_library()
        _require(type(user_id) is int and user_id >= 1, "identity_invalid")
        self._user_id = user_id
        # Writable, so that the end of the registration can wipe them.
        self.keys = NewKeys(str(uuid.uuid4()), bytearray(os.urandom(32)), bytearray(os.urandom(32)))
        self._kem_seed = bytearray(os.urandom(32))
        self._nonce = bytearray(os.urandom(32))
        self._public = _DeviceKeys(
            crypto.public_from_seed(bytes(self.keys.signing_seed)),
            crypto.x25519_public(bytes(self.keys.encryption_secret_key)),
            hybrid_kem.public_key(bytes(self._kem_seed)),
        )
        self._commitment = crypto_v2.device_commitment(
            self.keys.device_id, self._public.sig_public_key, self._public.enc_public_key,
            self._public.kem_public_key, bytes(self._nonce),
        )
        self._handover = HandOver()
        self._approver_nonce: bytes | None = None
        self._identity: _ShownIdentity | None = None
        self._code: str | None = None

    def __reduce__(self) -> Any:
        # A second copy would answer a second approver with the same nonce.
        raise TypeError("a registration cannot be copied or serialised")

    def __copy__(self) -> Joining:
        raise TypeError("a registration cannot be copied or serialised")

    def __deepcopy__(self, memo: dict) -> Joining:
        raise TypeError("a registration cannot be copied or serialised")

    @property
    def handover(self) -> HandOver:
        return self._handover

    def registration(self, *, name: str, platform: str, client: str) -> dict[str, Any]:
        _require(not self.over, "registration_over", Action.REGISTER_AGAIN)
        message = crypto_v2.device_registration_message(
            self.keys.device_id, self._user_id, self._public.sig_public_key,
            self._public.enc_public_key, self._public.kem_public_key, self._commitment,
        )
        return {
            "device_id": self.keys.device_id, "name": name, "platform": platform, "client": client,
            "device_sig_public_key": _b64(self._public.sig_public_key),
            "device_enc_public_key": _b64(self._public.enc_public_key),
            "format": FORMAT,
            "device_kem_public_key": _b64(self._public.kem_public_key),
            "commitment": _b64(self._commitment),
            "registration_signature": _b64(crypto.sign(bytes(self.keys.signing_seed), message)),
        }

    @property
    def over(self) -> bool:
        return self.handover.stage is Stage.OVER

    def _require_unstored(self) -> None:
        """Once the keys are stored, no answer of the service changes the registration."""
        _require(self.handover.stage not in (Stage.STORED, Stage.CONFIRMED), "out_of_order")

    def _end(self, code: str, action: Action) -> DeviceRefused:
        self.abandon()
        return DeviceRefused(code, action)

    def reveal(self, approval: Any, identity: Any) -> tuple[dict[str, str] | None, str]:
        """Answer a challenge: the reveal body and the code to show.

        Asked again with the same challenge, the body is ``None`` once the
        service says the nonce arrived.
        """
        _require(not self.over, "registration_over", Action.REGISTER_AGAIN)
        self._require_unstored()
        state = approval.get("state") if isinstance(approval, Mapping) else None
        allowed = ("challenged",) if self._approver_nonce is None else ("challenged", "revealed", "approved")
        if state not in allowed:
            if state == "pending" and self._approver_nonce is None:
                raise DeviceRefused("out_of_order")
            raise self._end("registration_over", Action.REGISTER_AGAIN)
        if self._approver_nonce is None:
            try:
                nonce = wire_bytes(approval.get("approver_nonce"), 32)
                shown = _shown_identity(identity, self._user_id)
            except DeviceRefused:
                raise self._end("identity_invalid", Action.REGISTER_AGAIN) from None
            except VaultRefused:
                raise self._end("registration_over", Action.REGISTER_AGAIN) from None
            self._approver_nonce, self._identity = nonce, shown
            self._code = crypto_v2.sas(
                self.keys.device_id, shown.fingerprint, self._public.sig_public_key,
                self._public.enc_public_key, self._public.kem_public_key, bytes(self._nonce), nonce,
            )
        elif state != "approved" and approval.get("approver_nonce") != _b64(self._approver_nonce):
            raise self._end("registration_over", Action.REGISTER_AGAIN)
        body = None if state != "challenged" else {"device_nonce": _b64(self._nonce)}
        return body, self._code

    def receive(self, approval: Any, *, asked_at: float, limit: float) -> Received:
        """Open what the approving computer sent and check all of it.

        *asked_at* is when the request that brought *approval* was sent: an
        answer that was asked for in time counts, however late it is handled.
        """
        _require(not self.over, "registration_over", Action.REGISTER_AGAIN)
        # After the recovery key an emptied answer is expected and says nothing about time.
        _require(not self.handover.recovery, "out_of_order")
        _require(self._approver_nonce is not None, "out_of_order")
        _require(isinstance(approval, Mapping) and approval.get("state") == "approved", "out_of_order")
        _require(self.handover.stage in (Stage.WAITING, Stage.READ), "out_of_order")
        if not self.handover.may_read(now=asked_at, limit=limit):
            # What was read in time can still be stored.
            if self.handover.stage is Stage.WAITING:
                raise self._end("approval_over", Action.STOP)
            raise DeviceRefused("approval_over", Action.STOP)
        # An empty answer is a bundle the service has wiped, not another format.
        if approval.get("sealed_bundle") is None and approval.get("pins_blob") is None:
            if self.handover.stage is Stage.WAITING:
                raise self._end("approval_over", Action.STOP)
            raise DeviceRefused("approval_over", Action.STOP)
        try:
            content, parts = self._parts(approval)
            self._read(content)
            return self._open(*parts)
        except DeviceRefused as exc:
            raise self._end(exc.code, exc.action) from None
        except (VaultRefused, crypto.VaultCryptoError, TypeError, ValueError):
            raise self._end("approval_invalid", Action.REVOKE_RETIRED) from None

    def _read(self, content: bytes) -> None:
        """Note a read that returned the bundle; *content* stands for all of it."""
        _require(
            self.handover.content in (None, content), "approval_changed", Action.REVOKE_RETIRED
        )
        self._handover = HandOver(Stage.READ, content)

    def recovery_wrap_fetched(self) -> None:
        """Fetching the recovery wrap counts as a read for the service."""
        _require(self.handover.stage in (Stage.WAITING, Stage.READ), "out_of_order")
        self._handover = replace(self.handover, stage=Stage.READ)

    def stored(self) -> None:
        """Everything that was received is stored.

        Something must have been received: what :meth:`receive` read, or the
        identity of an activation.
        """
        _require(
            self.handover.stage is Stage.READ
            and (self.handover.content is not None or self.handover.recovery),
            "out_of_order",
        )
        self._handover = replace(self.handover, stage=Stage.STORED)
        self._wipe()

    def confirmed(self) -> None:
        """The service accepted the signature of a request sent after storing."""
        _require(self.handover.stage in (Stage.STORED, Stage.CONFIRMED), "out_of_order")
        self._handover = replace(self.handover, stage=Stage.CONFIRMED)

    def storing_failed(self, *, activated: bool = False) -> Action:
        """An active computer cannot cancel its request any more: it retires."""
        _require(self.handover.stage in (Stage.WAITING, Stage.READ), "out_of_order")
        self.abandon()
        return Action.REVOKE_RETIRED if activated else Action.CANCEL

    def cancel(self) -> Action:
        """The person cancels: what to do about it, depending on how far this got."""
        stage, activated = self.handover.stage, self.handover.recovery
        if stage is Stage.OVER:
            return Action.NONE
        self.abandon()
        if stage in (Stage.STORED, Stage.CONFIRMED):
            return Action.REMOVE_AND_DELETE
        return Action.REVOKE_RETIRED if activated else Action.CANCEL

    def abandon(self) -> None:
        """This registration is finished, for whatever reason."""
        self._handover = replace(self.handover, stage=Stage.OVER)
        self._wipe()

    def _wipe(self) -> None:
        """Zero what this registration holds; the caller has its own copy of the keys."""
        for secret in (self._kem_seed, self._nonce, self.keys.signing_seed, self.keys.encryption_secret_key):
            _clear(secret)

    def _parts(self, approval: Mapping[str, Any]) -> tuple[bytes, tuple[bytes, bytes, bytes, str]]:
        _require(
            approval.get("pins_blob") is not None, "format1_approval", Action.REVOKE_RETIRED
        )
        sealed = wire_bytes(approval.get("sealed_bundle"))
        _require(len(sealed) == crypto_v2.SEALED_BUNDLE_BYTES, "format1_approval", Action.REVOKE_RETIRED)
        endorsement = wire_bytes(approval.get("endorsement_signature"), crypto.SIGNATURE_BYTES)
        blob = wire_bytes(approval.get("pins_blob"))
        approver = wire_text(approval.get("approver_device_id"))
        parts = (sealed, endorsement, blob, approver)
        content = crypto.msg("device-hand-over", sealed, endorsement, blob, approver.encode("utf-8"))
        return hashlib.sha256(content).digest(), parts

    def _open(self, sealed: bytes, endorsement: bytes, blob: bytes, approver: str) -> Received:
        shown = self._identity
        device_id, kem = self.keys.device_id, self._public.kem_public_key
        bundle = crypto_v2.open_bundle(
            sealed, bytes(self._kem_seed), device_id=device_id, identity_id=shown.identity_id,
            user_id=shown.user_id,
        )
        signing_seed, encryption_secret_key = crypto.decode_bundle(bundle)
        own = OwnIdentity(shown.identity_id, shown.user_id, signing_seed, encryption_secret_key)
        # The fingerprint that was part of the code, and the signature over these keys.
        try:
            _require_identity(own, shown)
        except DeviceRefused:
            raise DeviceRefused("approval_invalid", Action.REVOKE_RETIRED) from None
        message = crypto_v2.endorsement_message(
            own.identity_id, own.user_id, device_id, self._public.sig_public_key,
            self._public.enc_public_key, kem,
        )
        _require(
            crypto.verify(own.sig_public_key, message, endorsement),
            "approval_invalid", Action.REVOKE_RETIRED,
        )
        key = crypto_v2.pins_key(signing_seed, encryption_secret_key, own.identity_id, device_id, kem)
        aad = crypto_v2.pins_aad(
            own.identity_id, own.user_id, device_id, kem, approver, self._commitment,
            self._approver_nonce, sealed,
        )
        pins = pins_blob.read_pins(crypto_v2.open_pins(key, blob, aad))
        return Received(own, bundle, self.keys, pins, pins.exposed or shown.exposed, _CHECKED)

    def activation(self, own: OwnIdentity, identity: Any) -> dict[str, str]:
        """The endorsement of this computer with a bundle opened by the recovery key.

        *own* comes from that bundle and *identity* is the identity object of the
        service, which must be about the same keys.
        """
        _require(not self.over, "registration_over", Action.REGISTER_AGAIN)
        self._require_unstored()
        try:
            _require_identity(own, _shown_identity(identity, self._user_id))
        except DeviceRefused:
            raise self._end("identity_invalid", Action.REGISTER_AGAIN) from None
        self.recovery_wrap_fetched()
        self._handover = replace(self.handover, recovery=True)
        _clear(self._kem_seed)
        message = crypto_v2.endorsement_message(
            own.identity_id, own.user_id, self.keys.device_id, self._public.sig_public_key,
            self._public.enc_public_key, self._public.kem_public_key,
        )
        return {"endorsement_signature": own.sign(message), "method": ACTIVATION_METHOD}


# --- The approving computer --------------------------------------------------


@dataclass(frozen=True)
class _Registration:
    device_id: str
    keys: _DeviceKeys
    commitment: bytes


def _registration(wire: Any, user_id: int) -> _Registration:
    """The request as shown, complete in format 2 and signed by its own key."""
    device = wire.get("device") if isinstance(wire, Mapping) else None
    _require(isinstance(device, Mapping), "registration_invalid")
    require_format2(FORMAT if device.get("device_kem_public_key") is not None else 1)
    try:
        registration = _Registration(
            wire_text(device.get("device_id")),
            _DeviceKeys(
                wire_bytes(device.get("device_sig_public_key"), crypto.KEY_BYTES),
                wire_bytes(device.get("device_enc_public_key"), crypto.KEY_BYTES),
                wire_bytes(device.get("device_kem_public_key"), hybrid_kem.PUBLIC_KEY_BYTES),
            ),
            wire_bytes(wire.get("commitment"), 32),
        )
        keys = registration.keys
        message = crypto_v2.device_registration_message(
            registration.device_id, user_id, keys.sig_public_key, keys.enc_public_key,
            keys.kem_public_key, registration.commitment,
        )
        signature = wire_bytes(wire.get("registration_signature"), crypto.SIGNATURE_BYTES)
        verified = crypto.verify(keys.sig_public_key, message, signature)
    except (VaultRefused, ValueError):
        raise DeviceRefused("registration_invalid") from None
    _require(verified, "registration_invalid")
    return registration


@dataclass(frozen=True)
class PinnedRegistration(Checked):
    """A request whose keys and commitment are fixed before its one challenge."""

    registration: _Registration
    own: OwnIdentity
    approver_device_id: str
    pins: pins_blob.BuiltPins = field(repr=False)
    token: InitVar[object] = None
    _spent: list = field(repr=False, compare=False, default_factory=list)

    def __post_init__(self, token: object) -> None:
        _made_here(token)

    @property
    def device_id(self) -> str:
        return self.registration.device_id

    def challenge(self) -> Challenge:
        _require(not self._spent, "registration_over")
        self._spent.append(True)
        return Challenge(self, os.urandom(32), _CHECKED)


def pin_registration(
    wire: Any,
    *,
    device_id: str,
    own: OwnIdentity,
    anchors: pins_blob.LocalAnchors,
    approver_device_id: str,
    exposed: bool,
) -> PinnedRegistration:
    """Check the request the person chose, as first read from the service.

    *own* is the unlocked identity of the approving computer, *exposed* what it
    keeps about it, *anchors* what it trusts and *approver_device_id* its own
    device.  Everything that can fail on this computer alone fails here, before
    a code is shown.
    """
    _require_library()
    require(
        isinstance(approver_device_id, str) and _DEVICE_ID.fullmatch(approver_device_id) is not None,
        "local_state",
    )
    _require(exposed is False and not is_exposed(anchors.exposed, own.fingerprint), "identity_exposed")
    built = pins_blob.build_pins(anchors, bundle_fingerprint=own.fingerprint)
    registration = _registration(wire, own.user_id)
    _require(registration.device_id == device_id, "registration_invalid")
    # A nonce before our challenge means the one comparison was used already.
    _require(
        wire.get("state") == "pending" and wire.get("device_nonce") is None, "registration_over"
    )
    return PinnedRegistration(registration, own, approver_device_id, built, _CHECKED)


@dataclass(frozen=True)
class Challenge(Checked):
    pinned: PinnedRegistration
    approver_nonce: bytes
    token: InitVar[object] = None
    _spent: list = field(repr=False, compare=False, default_factory=list)

    def __post_init__(self, token: object) -> None:
        _made_here(token)

    @property
    def body(self) -> dict[str, str]:
        return {
            "approver_nonce": _b64(self.approver_nonce),
            "commitment": _b64(self.pinned.registration.commitment),
        }

    def compare(self, wire: Any) -> Comparison:
        """Check the revealed request against the pinned one and make the code."""
        pinned, own = self.pinned.registration, self.pinned.own
        _require(not self._spent, "registration_over")
        _require(isinstance(wire, Mapping) and wire.get("state") == "revealed", "out_of_order")
        try:
            shown = _registration(wire, own.user_id)
            nonce = wire_bytes(wire.get("device_nonce"), 32)
        except VaultRefused:
            raise DeviceRefused("registration_changed", Action.REJECT_MISMATCH) from None
        keys = pinned.keys
        commitment = crypto_v2.device_commitment(
            pinned.device_id, keys.sig_public_key, keys.enc_public_key, keys.kem_public_key, nonce
        )
        _require(
            shown == pinned and hmac.compare_digest(commitment, pinned.commitment),
            "registration_changed", Action.REJECT_MISMATCH,
        )
        code = crypto_v2.sas(
            pinned.device_id, own.fingerprint, keys.sig_public_key, keys.enc_public_key,
            keys.kem_public_key, nonce, self.approver_nonce,
        )
        self._spent.append(True)
        return Comparison(self, code, _CHECKED)


@dataclass(frozen=True)
class Approval:
    """The body of the approve request, and how many earlier identities did not fit."""

    body: dict[str, str]
    left_out: int


class Comparison(Checked):
    """One code to compare, once."""

    def __init__(self, challenge: Challenge, code: str, token: object = None) -> None:
        _made_here(token)
        self._challenge = challenge
        self._used = False
        self.code = code

    def approve(self, confirmed_code: str, *, exposed: bool) -> Approval:
        """Hand over to the computer whose code the person confirmed.

        *confirmed_code* is what the person confirmed on both screens and
        *exposed* what is known now.
        """
        _require(not self._used, "registration_over")
        self._used = True
        _require(
            isinstance(confirmed_code, str) and _digits(confirmed_code) == _digits(self.code),
            "code_mismatch", Action.REJECT_MISMATCH,
        )
        # Learnt since the code was shown: nothing is wrong with the other computer.
        _require(exposed is False, "identity_exposed", Action.STOP)
        request = self._challenge.pinned
        own, pinned, built = request.own, request.registration, request.pins
        keys = pinned.keys
        try:
            sealed = crypto_v2.seal_bundle(
                crypto.encode_bundle(own.signing_seed, own.encryption_secret_key), keys.kem_public_key,
                device_id=pinned.device_id, identity_id=own.identity_id, user_id=own.user_id,
            )
            key = crypto_v2.pins_key(
                own.signing_seed, own.encryption_secret_key, own.identity_id, pinned.device_id,
                keys.kem_public_key,
            )
            aad = crypto_v2.pins_aad(
                own.identity_id, own.user_id, pinned.device_id, keys.kem_public_key,
                request.approver_device_id, pinned.commitment, self._challenge.approver_nonce, sealed,
            )
        except crypto.VaultCryptoError:
            raise DeviceRefused("registration_invalid", Action.REJECT_MISMATCH) from None
        endorsement = crypto_v2.endorsement_message(
            own.identity_id, own.user_id, pinned.device_id, keys.sig_public_key,
            keys.enc_public_key, keys.kem_public_key,
        )
        body = {
            "sealed_bundle": _b64(sealed),
            "endorsement_signature": own.sign(endorsement),
            "pins_blob": _b64(crypto_v2.seal_pins(key, built.plain, aad)),
        }
        return Approval(body, built.left_out)
