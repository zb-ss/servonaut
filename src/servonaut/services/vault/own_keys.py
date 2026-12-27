"""Our own identity: publishing its newer keys, comparing them, and the exposed mark.

Every identity read may show that our identity was handed over without the
newer protection; that is recorded whether or not this app takes part in the
second vault format.  Publishing and comparing happen only when it does.
Nothing here may stop an app from starting or change what a command answered.
"""
from __future__ import annotations

import asyncio
import enum
import logging
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from ..api_client import APIError
from ..format2_switch import Format2Switch
from . import crypto
from .chain import OwnIdentity, VaultRefused
from .identity_keys import OwnRecord, check_own_record, own_keys
from .roster_pins import decode_b64

logger = logging.getLogger(__name__)

_KEYS_PATH = "/api/v1/vault/identity/me/keys"
_ALARMS = frozenset({"own_keys_differ", "own_keys_vanished"})
#: The longest one comparison with publishing may take: it is never what was asked for.
CHECK_SECONDS = 10.0


class OwnKeysState(enum.Enum):
    #: This app takes no part, or there is nothing to compare with yet.
    SKIPPED = "skipped"
    #: Our keys are on the service and are the ones this computer makes.
    PUBLISHED = "published"
    #: Not (or not rightly) published, and this is not the moment to do it.
    NOT_PUBLISHED = "not_published"
    #: The service did not answer in a usable way; the next start tries again.
    UNAVAILABLE = "unavailable"
    #: The service shows another identity than the one unlocked here.
    NOT_THIS_IDENTITY = "not_this_identity"
    #: The service shows other keys than ours, or ours are gone.
    ALARM = "alarm"


@dataclass(frozen=True)
class OwnKeysResult:
    state: OwnKeysState
    #: The refusal behind ``ALARM``, for the error tables.
    alarm: VaultRefused | None = None


def learn_own_mark(state: Any, local: Any, wire: Any, *, held: bytes | None = None) -> None:
    """Record that our identity is exposed, if *wire* (our identity object) says so.

    While locked (*local* is ``None``) only for keys whose fingerprint is *held*,
    the one of the identity stored on this computer: a mark is for good, and the
    service must not choose whom it is put on.  Best effort: a read never fails
    because of this.
    """
    if not isinstance(wire, Mapping):
        return
    try:
        if local is not None:
            signing_key, fingerprint = local.signing_public_key, local.fingerprint_raw
        else:
            signing_key = decode_b64(wire.get("sig_public_key"), "sig_public_key")
            fingerprint = crypto.identity_fingerprint(
                signing_key, decode_b64(wire.get("enc_public_key"), "enc_public_key")
            )
            if held is None or fingerprint != held:
                return
        state.learn_exposed(fingerprint, wire, signing_key=signing_key)
    except Exception as exc:  # recording only; the next read learns it again
        logger.debug("Could not record the identity's state: %s", type(exc).__name__)


#: What one look settles for the rest of the process.
_FINAL = frozenset({OwnKeysState.PUBLISHED, OwnKeysState.ALARM, OwnKeysState.NOT_THIS_IDENTITY})


class OwnKeys:
    """Publish our keys once, and compare them at every start."""

    def __init__(
        self, switch: Format2Switch, api: Any, identity_client: Any, store: Any, state: Any,
    ) -> None:
        self._switch = switch
        self._api = api
        self._identity_client = identity_client
        self._store = store
        self._state = state
        # Where one identity stands, by id and fingerprint: a reset or a start over
        # in the same process makes another one, which is checked anew.
        self._result: tuple[tuple[str, bytes], OwnKeysResult] | None = None
        self._checking = asyncio.Lock()

    @property
    def allows_format2(self) -> bool:
        """Whether this run saw the unlocked identity's keys published and right."""
        known = self._kept()
        return known is not None and known.state is OwnKeysState.PUBLISHED

    def _unlocked(self) -> tuple[str, bytes] | None:
        local = getattr(self._store, "identity", None)
        return None if local is None else (local.identity_id, local.fingerprint_raw)

    def _kept(self) -> OwnKeysResult | None:
        """The kept result, if it is about the identity unlocked now."""
        if self._result is None or self._result[0] != self._unlocked():
            return None
        return self._result[1]

    def observe(self, response: Any) -> None:
        """Take note of one read of ``identity/me``."""
        if isinstance(response, Mapping):
            local = getattr(self._store, "identity", None)
            held = None
            if local is None:
                stored = getattr(self._store, "stored_fingerprint", None)
                held = None if stored is None else stored()
            learn_own_mark(self._state, local, response.get("identity"), held=held)

    async def check(self, *, timeout: float = CHECK_SECONDS) -> OwnKeysResult:
        """Compare our published keys and publish them if that is due.  Never raises.

        Keys that are published, and an alarm, are kept for this process; anything
        else is tried again by the next call.  A second caller waits for the one
        that is at it.
        """
        async with self._checking:
            known = self._kept()
            if known is not None:
                return known
            about = self._unlocked()
            try:
                result = await asyncio.wait_for(self._check(), timeout)
            except VaultRefused as exc:
                result = self._refused(exc)
            except Exception as exc:  # an optional step: whatever fails, nothing changes
                logger.debug("Own vault keys were not checked: %s", type(exc).__name__)
                return OwnKeysResult(OwnKeysState.UNAVAILABLE)
            if about is not None and result.state in _FINAL:
                self._result = (about, result)
            return result

    @staticmethod
    def _refused(exc: VaultRefused) -> OwnKeysResult:
        if exc.code == "not_this_identity":
            logger.info("Own vault keys were not checked: the identity was changed elsewhere")
            return OwnKeysResult(OwnKeysState.NOT_THIS_IDENTITY)
        if exc.code in _ALARMS:
            logger.error("Own vault keys: %s", exc.code)
            return OwnKeysResult(OwnKeysState.ALARM, exc)
        logger.warning("Own vault keys were not checked: %s", exc.code)
        return OwnKeysResult(OwnKeysState.UNAVAILABLE)

    async def _check(self) -> OwnKeysResult:
        local = getattr(self._store, "identity", None)
        if local is None or not self._switch.ready or not self._switch.usable():
            return OwnKeysResult(OwnKeysState.SKIPPED)
        mine = OwnIdentity(
            local.identity_id, local.user_id, bytes(local.signing_seed), bytes(local.encryption_secret_key)
        )
        response = await self._identity_client.status()
        wire = response.get("identity") if isinstance(response, Mapping) else None
        if not isinstance(wire, Mapping):
            return OwnKeysResult(OwnKeysState.SKIPPED)
        learn_own_mark(self._state, local, wire)
        published = self._state.published_keys(mine.fingerprint)
        record = check_own_record(mine, wire, published=published)
        if record is not OwnRecord.PUBLISHED:
            if not self._may_publish(response, wire, local, mine):
                return OwnKeysResult(OwnKeysState.NOT_PUBLISHED)
            wire = await self._publish(mine)
            if wire is None or check_own_record(mine, wire, published=published) is not OwnRecord.PUBLISHED:
                return OwnKeysResult(OwnKeysState.NOT_PUBLISHED)
        self._state.record_published_keys(
            mine.fingerprint, bytes.fromhex(wire["keys_v2"]["keys_fingerprint"]),
            read_back_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        )
        return OwnKeysResult(OwnKeysState.PUBLISHED)

    def _may_publish(self, response: Mapping[str, Any], wire: Mapping[str, Any], local: Any, mine: OwnIdentity) -> bool:
        """A confirmed identity, on an active computer, while the service takes keys; never an exposed one."""
        settings = response.get("settings")
        format2 = settings.get("format2") if isinstance(settings, Mapping) else None
        devices = response.get("devices")
        return (
            isinstance(format2, Mapping) and format2.get("publish_keys_enabled") is True
            and wire.get("trust_status") == "confirmed"
            and isinstance(devices, list) and any(
                isinstance(device, Mapping) and device.get("device_id") == local.device.device_id
                and device.get("status") == "active" for device in devices
            )
            and not self._state.is_identity_exposed(mine.fingerprint, signing_key=mine.sig_public_key)
        )

    async def _publish(self, mine: OwnIdentity) -> Any:
        """Send our keys and read the identity back; ``None`` if the service did not take them."""
        record = own_keys(mine, exposed=False).record
        try:
            await self._api.request_signed("PUT", _KEYS_PATH, json=record, device=self._store.signer())
        except APIError as exc:
            if exc.code == "identity_exposed":
                self._state.mark_exposed(mine.fingerprint, signing_key=mine.sig_public_key)
            # Keys that are there already may be ours, sent by another computer.
            if exc.code != "identity_keys_exist":
                logger.info("Own vault keys were not published: %s", exc.code)
                return None
        response = await self._identity_client.status()
        return response.get("identity") if isinstance(response, Mapping) else None
