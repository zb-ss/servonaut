"""Adding this computer in the second vault format: what is sent, stored and timed.

The checks are in :mod:`.device_approval`.  The order here is what keeps a stop
at any point harmless: the pins and the note "confirmation owed" first, then the
SSH CA pins, then the keys, and only then another signed request.  A note
without keys for its device is dropped at the next start.
"""
from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from collections.abc import Awaitable, Callable, Iterator, Mapping
from dataclasses import replace
from typing import Any

from ..api_client import APIError
from ..format2_switch import Format2Switch
from ..memory.crypto import secure_zero
from ..retry_after import retry_after_seconds
from . import pins_blob
from .ca_pins import CaPinStore
from .chain import VaultRefused
from .device_approval import Action, Confirmation, DeviceRefused, Joining, Received, Withdrawal
from .device_approval import confirmation_outcome, withdrawal_outcome
from .errors import (
    COMPUTER_NOT_ADDED,
    NOT_CONFIRMED_SIGN_IN,
    NOT_CONFIRMED_UPDATE,
    NOT_CONFIRMED_YET,
    VaultUserError,
    is_transport_failure,
)
from .identity_store import IdentityStore, LocalDevice, LocalIdentity
from .state_lock import state_lock

logger = logging.getLogger(__name__)

_DEVICES = "/api/v1/vault/devices"
_MINE = _DEVICES + "/me/approval"
#: Answers after which asking again in this run is of no use, and what to do then.
_STOP_ASKING = {401: NOT_CONFIRMED_SIGN_IN, 426: NOT_CONFIRMED_UPDATE}


class NewComputer:
    """One computer being added, from its registration to the service's confirmation."""

    def __init__(
        self, switch: Format2Switch, api: Any, identity_client: Any, store: IdentityStore, state: Any,
        *, user_id: Callable[[], Awaitable[int]], account: Callable[[], Any], timeout: float,
        first_pause: float, longest_pause: float,
        stored: Callable[[], None], removed: Callable[[str], None],
        ca_pins: CaPinStore | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self._switch, self._api, self._identity_client = switch, api, identity_client
        self._store, self._state = store, state
        self._user_id, self._account = user_id, account
        self._timeout, self._first_pause, self._longest_pause = timeout, first_pause, longest_pause
        self._stored, self._removed = stored, removed
        self._ca_pins = ca_pins
        self._clock, self._sleep = clock, sleep
        self._joining: Joining | None = None
        self._device: LocalDevice | None = None
        self._ttl = 0.0
        self._asked_at = 0.0
        self._limit: float | None = None
        self._code: str | None = None
        self._asking = asyncio.Lock()
        self._stop_asking: str | None = None
        #: Device ids this run has sent the confirming request for.
        self._asked: set[str] = set()
        self._owner = 0

    @property
    def active(self) -> bool:
        """Whether a registration of this format is under way."""
        return self._joining is not None

    # --- registering -------------------------------------------------------

    async def add(self, *, name: str, platform: str, client: str) -> dict[str, Any] | None:
        """Register in the newer format; None where today's way applies.

        That is with the switch off and on an install without the library.

        Raises:
            DeviceRefused: the service cannot take part, so nothing is registered.
        """
        if not (self._switch.ready and self._switch.usable()):
            return None
        user_id = await self._user_id()
        status = await self._identity_client.status()
        settings = status.get("settings") if isinstance(status, Mapping) else None
        ttl = settings.get("device_approval_ttl_seconds") if isinstance(settings, Mapping) else None
        if (not isinstance(settings, Mapping) or not isinstance(settings.get("format2"), Mapping)
                or type(ttl) not in (int, float) or ttl <= 0):
            raise DeviceRefused("approval_unavailable")
        self._drop()
        self._stop_asking = None  # the person may have signed in again meanwhile
        self._owner = user_id
        joining = Joining(user_id)
        self._joining, self._ttl = joining, float(ttl)
        self._device = LocalDevice(
            joining.keys.device_id, joining.keys.signing_seed, joining.keys.encryption_secret_key)
        try:
            registered = await self._signed(
                "POST", _DEVICES, json=joining.registration(name=name, platform=platform, client=client))
            identity = registered.get("identity") if isinstance(registered, Mapping) else None
            approval = registered.get("approval") if isinstance(registered, Mapping) else None
            if not isinstance(identity, dict) or not isinstance(approval, Mapping):
                raise VaultUserError("pending-device registration response is malformed")
        except BaseException:
            await self.cancel()
            raise
        return {
            "device_id": joining.keys.device_id, "expires_at": approval.get("expires_at"),
            "identity": identity, "state": approval.get("state"),
        }

    # --- waiting -----------------------------------------------------------

    async def poll(self, *, identity: Mapping[str, Any]) -> dict[str, Any]:
        """One read of the approval, and the reveal when it was challenged.

        A service that cannot be reached leaves the request waiting; any other
        failure ends it.
        """
        joining = self._require()
        asked_at = self._clock()
        try:
            approval = await self._signed("GET", _MINE)
            state = approval.get("state") if isinstance(approval, Mapping) else None
            if state == "approved" and self._code is not None:
                self._asked_at = asked_at
                if self._limit is None:
                    self._limit = asked_at + self._ttl
                return {"state": state, "approval": approval}
            if state == "pending" and self._code is None:
                return {"state": state}
            body, self._code = joining.reveal(approval, identity)
            if body is not None:
                approval = await self._signed("POST", _MINE + "/reveal", json=body)
                state = approval.get("state") if isinstance(approval, Mapping) else None
            # "approved" is only reported together with what was handed over.
            state = state if state in ("challenged", "revealed") else "revealed"
            return {"state": state, "safety_number": self._code}
        except DeviceRefused as exc:
            await self._end(exc)
            raise
        except Exception as exc:
            if not (is_transport_failure(exc) or (
                    isinstance(exc, APIError) and (exc.status == 429 or exc.status >= 500))):
                await self.cancel()
                raise
            answer = {"state": "unreachable", "retry_after": retry_after_seconds(exc)}
            if self._code is not None:
                answer["safety_number"] = self._code
            return answer

    # --- storing -----------------------------------------------------------

    async def finish(self, *, approval: Mapping[str, Any]) -> dict[str, Any]:
        """Check what was handed over, store it, and have the service confirm the computer.

        The answer says ``confirmed``; only then was the computer added.
        """
        joining = self._require()
        try:
            received = joining.receive(
                approval, asked_at=self._asked_at,
                limit=self._limit if self._limit is not None else self._asked_at)
        except DeviceRefused as exc:
            await self._end(exc)
            raise
        user_id = received.identity.user_id
        identity = LocalIdentity(
            received.identity.identity_id, user_id, received.identity.signing_seed,
            received.identity.encryption_secret_key,
            LocalDevice(received.device.device_id, received.device.signing_seed,
                        received.device.encryption_secret_key),
        )
        try:
            conflicts = self._store_all(identity, received)
        except Exception as exc:
            await self._give_up(identity, joining, exc)
            if isinstance(exc, OSError):
                raise VaultUserError(
                    f"this computer's vault keys could not be saved: {exc.strerror or type(exc).__name__}"
                ) from exc
            raise
        joining.stored()
        device_id, fingerprint = identity.device.device_id, identity.fingerprint
        try:
            outcome = await self._settle(identity.device, user_id, retry=True)
        except Exception as exc:  # the keys are stored: nothing here may undo that
            logger.debug("A computer's confirmation is still owed: %s", type(exc).__name__)
            outcome = Confirmation.TRY_LATER
        # Only now: a person who stops during the confirmation removes the computer.
        self._drop()
        if outcome is Confirmation.DEVICE_GONE:
            raise VaultUserError(COMPUTER_NOT_ADDED)
        answer: dict[str, Any] = {
            "device_id": device_id, "fingerprint": fingerprint, "confirmed": outcome is Confirmation.CONFIRMED,
        }
        if outcome is not Confirmation.CONFIRMED:
            answer["next_step"] = self._stop_asking or NOT_CONFIRMED_YET
        if conflicts:
            answer["entries_left_out"] = conflicts
        return answer

    def _store_all(self, identity: LocalIdentity, received: Received) -> int:
        """Pins and note, SSH CA pins, keys; returns how many entries contradicted ours."""
        pins = received.pins
        with self._storing():
            if received.exposed:
                self._state.mark_exposed(identity.fingerprint_raw, signing_key=identity.signing_public_key)
            merged = self._state.store_handover(
                lambda here: pins_blob.merge_pins(
                    here, replace(pins, ca_pins=()), bundle_fingerprint=identity.fingerprint_raw),
                identity_fingerprint=identity.fingerprint_raw, user_id=identity.user_id,
                device_id=identity.device.device_id,
            )
            conflicts = len(merged.conflicts)
            if pins.ca_pins:
                only_ca = replace(pins, identities=(), vault_heads=())
                refused: list[Any] = []

                def merge(teams: dict[str, Any]) -> Mapping[str, Any]:
                    result = pins_blob.merge_pins(
                        pins_blob.LocalAnchors(ca_teams=teams), only_ca,
                        bundle_fingerprint=identity.fingerprint_raw)
                    refused.extend(result.conflicts)
                    return result.anchors.ca_teams

                (self._ca_pins or CaPinStore()).merge_teams(merge)
                conflicts += len(refused)
            self._store.save(identity)
        return conflicts

    async def _give_up(self, identity: LocalIdentity, joining: Joining, exc: Exception) -> None:
        """Nothing is left of this computer: the note first, so that nothing confirms it."""
        with contextlib.suppress(Exception):
            self._state.forget_device_confirmation(identity.device.device_id, user_id=identity.user_id)
        for secret in (identity.signing_seed, identity.encryption_secret_key,
                       identity.device.signing_seed, identity.device.encryption_secret_key):
            if isinstance(secret, bytearray):
                secure_zero(secret)
        joining.storing_failed()
        try:  # in case the failure came after the file was written
            self._store.wipe_device(identity.device.device_id)
        except Exception as again:
            logger.debug("Could not delete the keys of a failed adding: %s", type(again).__name__)
        if isinstance(exc, VaultRefused) and exc.code == "pins_invalid":
            await self._retire()
        else:
            await self._withdraw()
        self._drop()

    @contextlib.contextmanager
    def _storing(self) -> Iterator[None]:
        """Keep a start of another process from judging a note whose keys are being written."""
        with state_lock(self._store.path.with_name("device-joining")):
            yield

    # --- the confirmation --------------------------------------------------

    async def before_signed(self, method: str, path: str, device_id: str) -> None:
        """The confirming request goes before any other one of a computer that still owes it."""
        if (method, path) == ("GET", _DEVICES) or self._stop_asking is not None:
            return
        user_id = self._account()
        try:
            if type(user_id) is not int or device_id not in self._state.device_confirmations_owed(user_id):
                return
            local = self._store.identity
        except Exception as exc:  # the request reports its own trouble
            logger.debug("Could not read what this computer owes: %s", type(exc).__name__)
            return
        if local is None or local.device.device_id != device_id:
            return
        try:
            outcome = await self._settle(local.device, user_id, retry=False)
        except Exception as exc:  # the note stays; the request reports its own trouble
            logger.debug("A computer's confirmation is still owed: %s", type(exc).__name__)
            return
        if outcome is Confirmation.DEVICE_GONE:
            raise VaultUserError(COMPUTER_NOT_ADDED)

    async def confirm_owed(self, *, retry: bool = True) -> None:
        """Ask for what could not get confirmed earlier.  Never raises.

        Without *retry* (after a command) one attempt is made, and none for a
        computer this run has asked about already.
        """
        if not self._switch.ready:
            return
        try:
            user_id = await self._user_id()
            for device_id in sorted(self._state.device_confirmations_owed(user_id)):
                with self._storing():
                    if self._store.stored_device_id() != device_id:
                        # Stopped before the keys were written, or they are gone.
                        self._state.forget_device_confirmation(device_id, user_id=user_id)
                        continue
                local = self._store.identity
                if (local is not None and local.device.device_id == device_id
                        and (retry or device_id not in self._asked)):
                    await self._settle(local.device, user_id, retry=retry)
        except Exception as exc:  # the note stays for the next start
            logger.debug("A computer's confirmation is still owed: %s", type(exc).__name__)

    async def _settle(self, device: LocalDevice, user_id: int, *, retry: bool) -> Confirmation:
        """Ask until the answer settles it or the pauses are used up, and act on it.

        The lock is held for one attempt at a time, so that no other request
        waits out the pauses.
        """
        pause = self._first_pause
        while True:
            outcome = await self._attempt(device, user_id)
            if not (retry and outcome is Confirmation.TRY_LATER and self._stop_asking is None
                    and 0 < pause <= self._longest_pause):
                return outcome
            await self._sleep(pause)
            pause *= 2

    async def _attempt(self, device: LocalDevice, user_id: int) -> Confirmation:
        device_id = device.device_id
        async with self._asking:
            if device_id not in self._state.device_confirmations_owed(user_id):
                # Settled meanwhile by another request.
                kept = self._store.stored_device_id() == device_id
                return Confirmation.CONFIRMED if kept else Confirmation.DEVICE_GONE
            self._asked.add(device_id)
            outcome = await self._ask(device, user_id)
            if outcome is Confirmation.CONFIRMED:
                self._state.forget_device_confirmation(device_id, user_id=user_id)
                self._stored()
            elif outcome is Confirmation.DEVICE_GONE:
                self._delete_keys(device_id, user_id)
            return outcome

    async def _ask(self, device: LocalDevice, user_id: int) -> Confirmation:
        status, code = 200, None
        # The account the request goes out with: a sign-out in between proves nothing.
        before = self._account()
        try:
            await self._api.request_signed("GET", _DEVICES, device=device, timeout=self._timeout)
        except APIError as exc:
            status, code = exc.status, exc.code
            self._stop_asking = _STOP_ASKING.get(status, self._stop_asking)
        except Exception as exc:  # offline or anything else: the keys stay
            logger.debug("The new computer was not confirmed: %s", type(exc).__name__)
            return Confirmation.TRY_LATER
        else:
            self._stop_asking = None
        sent_as = before if before == self._account() else None
        return confirmation_outcome(status, code, sent_as=sent_as, noted_for=user_id)

    def _delete_keys(self, device_id: str, user_id: int) -> None:
        self._store.wipe_device(device_id)
        self._state.forget_device_confirmation(device_id, user_id=user_id)
        self._removed(device_id)

    # --- giving up ---------------------------------------------------------

    async def cancel(self) -> None:
        """Do what the stage of this registration asks for, then forget it."""
        joining = self._joining
        if joining is None:
            return
        action = joining.cancel()
        try:
            if action is Action.CANCEL:
                await self._withdraw()
            elif action is Action.REVOKE_RETIRED:
                await self._retire()
            elif action is Action.REMOVE_AND_DELETE:
                # The person's own stop: the keys go whether or not the service
                # can be told.  It drops an unconfirmed computer by itself.
                try:
                    await self._retire()
                finally:
                    self._delete_keys(joining.keys.device_id, self._owner)
        finally:
            if self._joining is joining:
                self._drop()

    async def _end(self, refused: DeviceRefused) -> None:
        """Do what a refusal asks for, then forget the registration."""
        if refused.action is Action.REGISTER_AGAIN:
            await self._withdraw()
        elif refused.action is Action.REVOKE_RETIRED:
            await self._retire()
        self._drop()

    async def _withdraw(self) -> None:
        status, code = 200, None
        try:
            await self._signed("POST", f"{_DEVICES}/{self._device.device_id}/reject", json={"reason": "cancelled"})
        except APIError as exc:  # its text is never shown
            status, code = exc.status, exc.code
        except Exception as exc:  # it runs out by itself
            logger.debug("Could not withdraw the pending vault device: %s", type(exc).__name__)
            return
        if withdrawal_outcome(status, code) is Withdrawal.REMOVE_INSTEAD:
            await self._retire()

    async def _retire(self) -> None:
        """Remove this computer's own device, as far as the service can be told."""
        try:
            await self._signed("DELETE", f"{_DEVICES}/{self._device.device_id}", json={"reason": "retired"})
        except Exception as exc:
            logger.debug("Could not remove this computer's device: %s", type(exc).__name__)

    # --- helpers -----------------------------------------------------------

    async def _signed(self, method: str, path: str, **body: Any) -> Any:
        if self._device is None:
            raise VaultUserError("no computer is being added")
        return await self._api.request_signed(method, path, device=self._device, timeout=self._timeout, **body)

    def _require(self) -> Joining:
        if self._joining is None:
            raise VaultUserError("no computer is being added")
        return self._joining

    def _drop(self) -> None:
        if self._joining is not None:
            self._joining.abandon()
        if self._device is not None:
            secure_zero(self._device.signing_seed)
            secure_zero(self._device.encryption_secret_key)
        self._joining, self._device, self._code, self._limit = None, None, None, None
