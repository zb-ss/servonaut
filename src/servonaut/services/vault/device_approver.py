"""Approving another computer in the second vault format.

The checks are in :mod:`.device_approval`.  A request is challenged once per
run, and everything that can fail on this computer alone fails before a code is
shown.
"""
from __future__ import annotations

from collections.abc import Awaitable, Callable, Mapping
from dataclasses import replace
from typing import Any

from ..format2_switch import Format2Switch
from .ca_pins import CaPinStore
from .chain import OwnIdentity
from .device_approval import Action, DeviceRefused, pin_registration
from .errors import VaultDeviceRejected, VaultUserError, vault_format_message
from .identity_store import IdentityStore

_DEVICES = "/api/v1/vault/devices"
NOT_CONFIRMED_CODE = "device safety number was not confirmed; registration was rejected"


class Approver:
    """One approval at a time, of a computer registered in the newer format."""

    def __init__(
        self, switch: Format2Switch, api: Any, identity_client: Any, store: IdentityStore, state: Any,
        *, timeout: float, ca_pins: CaPinStore | None = None,
    ) -> None:
        self._switch, self._api, self._identity_client = switch, api, identity_client
        self._store, self._state = store, state
        self._timeout, self._ca_pins = timeout, ca_pins
        self._challenged: set[str] = set()

    @property
    def active(self) -> bool:
        """With the switch on this app takes no part in the older approval."""
        return self._switch.ready

    async def approve(
        self, device_id: str, *,
        revealed: Callable[[str], Awaitable[Mapping[str, Any]]],
        confirm: Callable[[str], Awaitable[bool]],
    ) -> dict[str, Any]:
        """Hand this identity and its trusted entries to *device_id*.

        *revealed* waits until the new computer showed its value and *confirm*
        asks the person whether both screens show the code.

        Raises:
            DeviceRefused: nothing was handed over.
        """
        if not self._switch.usable():
            raise DeviceRefused("approval_unavailable")
        status = await self._identity_client.status()
        settings = status.get("settings") if isinstance(status, Mapping) else None
        if not isinstance(settings, Mapping) or not isinstance(settings.get("format2"), Mapping):
            raise DeviceRefused("handover_not_offered")
        signer = self._store.signer()
        local = self._store.identity
        own = OwnIdentity(
            local.identity_id, local.user_id, bytes(local.signing_seed), bytes(local.encryption_secret_key))
        exposed = self._exposed(own, status)
        anchors = replace(
            self._state.local_anchors(own.fingerprint),
            ca_teams=(self._ca_pins or CaPinStore()).teams())
        if device_id in self._challenged:
            raise DeviceRefused("registration_over")
        # Marked before the first read, so that two runs cannot both challenge.
        self._challenged.add(device_id)
        try:
            first = await self._signed("GET", f"{_DEVICES}/{device_id}/approval", signer)
            shown = first.get("device") if isinstance(first, Mapping) else None
            if isinstance(shown, Mapping) and shown.get("device_kem_public_key") is None:
                raise VaultUserError(vault_format_message("new_device_outdated", missing_library=False))
            challenge = pin_registration(
                first, device_id=device_id, own=own, anchors=anchors,
                approver_device_id=signer.device_id, exposed=exposed,
            ).challenge()
        except BaseException:  # nothing was sent: the request can be approved later
            self._challenged.discard(device_id)
            raise
        await self._signed(
            "POST", f"{_DEVICES}/{device_id}/approval/challenge", signer, challenge.body)
        second = await revealed(device_id)
        try:
            comparison = challenge.compare(second)
        except DeviceRefused as exc:
            if exc.action is Action.REJECT_MISMATCH:
                await self._reject(device_id)
            raise
        if not await confirm(comparison.code):
            await self._reject(device_id)
            raise VaultDeviceRejected(NOT_CONFIRMED_CODE)
        approval = comparison.approve(
            comparison.code, exposed=self._exposed(own, await self._identity_client.status()))
        result = await self._signed("POST", f"{_DEVICES}/{device_id}/approve", signer, approval.body)
        answer = dict(result) if isinstance(result, Mapping) else {}
        answer.pop("pins_left_out", None)  # this computer's own count, or nothing
        if approval.left_out:
            answer["pins_left_out"] = approval.left_out
        return answer

    def _exposed(self, own: OwnIdentity, status: Any) -> bool:
        """What is known now, from the service's identity object and from here."""
        wire = status.get("identity") if isinstance(status, Mapping) else None
        key = own.sig_public_key
        self._state.learn_exposed(own.fingerprint, wire, signing_key=key)
        return self._state.is_identity_exposed(own.fingerprint, signing_key=key)

    async def _reject(self, device_id: str) -> None:
        await self._identity_client.reject_device(device_id, reason="sas_mismatch")

    async def _signed(self, method: str, path: str, signer: Any, body: Any = None) -> Any:
        return await self._api.request_signed(
            method, path, device=signer, json=body, timeout=self._timeout)
