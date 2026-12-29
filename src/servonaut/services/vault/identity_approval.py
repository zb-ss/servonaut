"""What a yes to a vault identity does, wherever it is given.

What a question shows is fixed before it is asked, and the yes pins and
approves exactly that.
"""

from __future__ import annotations

import base64
import inspect
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, replace
from typing import Any

from servonaut.services.api_client import APIError

from . import crypto, crypto_v2
from .chain import VaultRefused
from .identity_keys import NOT_GIVEN
from .identity_map import identities_of
from .roster_pins import IdentityPinChangedError, Store
from .safety_numbers import Numbers, State, of_listed, roster_form
from .team_vault_client import VaultChangedMeanwhileError, identity_signing_seed

_KEYS_MOVED = "the keys of this identity are not the ones that were shown; compare the safety number again"


@dataclass(frozen=True)
class Shown:
    """One question about one identity: whom it is about and the numbers it shows."""

    user_id: int
    identity_id: str
    fingerprint: bytes
    numbers: Numbers

    @property
    def keys_fingerprint(self) -> bytes | None:
        return self.numbers.keys_fingerprint


class ShownNumber(str):
    """The number a question is asked with; ``numbers`` holds all that it shows.

    ``again`` says that the same identity was asked about a moment ago.
    """

    numbers: Numbers
    again: bool

    def __new__(cls, numbers: Numbers, *, again: bool = False) -> ShownNumber:
        said = super().__new__(cls, numbers.number)
        said.numbers, said.again = numbers, again
        return said

    def __reduce__(self) -> tuple[Any, ...]:
        """A copy is made from the numbers, not from the text, without the checked keys: they cannot be serialised."""
        return _said_again, (replace(self.numbers, recipient=None), self.again)


def _said_again(numbers: Numbers, again: bool) -> ShownNumber:
    return ShownNumber(numbers, again=again)


def shown_of(client: Any, vault: Mapping[str, Any], identity: Mapping[str, Any]) -> Shown:
    """What a question about *identity* shows, from the read *vault* that the question is about."""
    fingerprint = client._pins.verify_identity(identity)
    identity_id = str(identity.get("identity_id"))
    wire, listed = identity, NOT_GIVEN
    if client._switch.ready:
        record = (identities_of(vault) or {}).get(identity_id)
        if isinstance(record, Mapping):
            wire, listed = record, roster_form(vault, identity_id)
    numbers = of_listed(client, wire, listed=listed)
    if wire is not identity and client._pins.verify_identity(wire) != fingerprint:
        numbers = Numbers("", state=State.WRONG, reason="identity_mismatch")
    return Shown(identity["user_id"], identity_id, fingerprint, numbers)


async def send_approval(client: Any, vault_id: str, user_id: int, body: dict[str, str]) -> None:
    """Send an approval.  Keys that changed under it make the vault a changed one, to be read again.

    Nothing is taken from the refusal itself.
    """
    try:
        await client._signed("POST", f"/api/v1/vaults/{vault_id}/recipients/{user_id}/approve", body)
    except APIError as exc:
        if not (client._switch.ready and exc.status == 409 and exc.code == "identity_mismatch"):
            raise
        raise VaultChangedMeanwhileError() from exc


async def listed_now(client: Any, vault_id: str, shown: Shown) -> tuple[Mapping[str, Any], Shown | None]:
    """The vault the service answers when asked again after a yes, and what it lists for *shown*.

    Only to compare with: nothing is stored or pinned.  ``None`` when that
    identity is not listed as that identity any more.
    """
    fresh = await client.fetch_vault(vault_id)
    record = (identities_of(fresh) or {}).get(shown.identity_id)
    if not isinstance(record, Mapping):
        return fresh, None
    now = shown_of(client, fresh, record)
    return fresh, now if now.fingerprint == shown.fingerprint else None


def same_as_shown(now: Shown | None, shown: Shown) -> bool:
    return now is not None and now.keys_fingerprint == shown.keys_fingerprint


def pin_store(client: Any, shown: Shown) -> Store:
    """Write the identity pin and the keys that were shown together, or neither."""
    def store(pins_change: Callable[[dict[str, str]], None]) -> None:
        try:
            client._state.pin_approved(pins_change, shown.user_id, shown.fingerprint, shown.keys_fingerprint)
        except VaultRefused as exc:
            if exc.code != "keys_changed":
                raise
            raise IdentityPinChangedError(_KEYS_MOVED) from exc

    return store


def approval_body(shown: Shown, vault_id: str, approver: Any) -> dict[str, str]:
    """The request that records a yes, made from what was shown and from nothing else."""
    approver_id = str(approver.identity_id)
    about = (vault_id, shown.user_id, shown.identity_id, shown.fingerprint)
    body = {"identity_id": shown.identity_id, "fingerprint": shown.fingerprint.hex()}
    if shown.keys_fingerprint is None:
        message = crypto.recipient_approval_message(*about, approver_id)
    else:
        message = crypto_v2.recipient_approval_message(*about, shown.keys_fingerprint, approver_id)
        body["keys_fingerprint"] = shown.keys_fingerprint.hex()
    signature = crypto.sign(identity_signing_seed(approver), message)
    return {**body, "approval_signature": base64.b64encode(signature).decode()}


def keeping_a_no(answer: Callable[..., Any]) -> Callable[..., Awaitable[Any]]:
    """*answer*, except that a safety number that got a no is not shown again."""
    refused: set[tuple[Any, str, str]] = set()

    async def asked(entry: Mapping[str, Any], number: str, changed: bool) -> Any:
        key = (entry.get("user_id"), str((entry.get("identity") or {}).get("identity_id")), number)
        if key in refused:
            return False
        accepted = answer(entry, number, changed)
        if inspect.isawaitable(accepted):
            accepted = await accepted
        if accepted is not True:
            refused.add(key)
        return accepted

    return asked


def given_already(approved: list[Mapping[str, Any]], entry: Mapping[str, Any]) -> bool:
    """Whether the yes for this very identity was given and sent among *approved* rows."""
    def named(row: Mapping[str, Any]) -> tuple[Any, ...]:
        identity = row.get("identity") or {}
        return row.get("user_id"), identity.get("identity_id"), identity.get("fingerprint")

    return any(named(row) == named(entry) for row in approved)


async def approve_if_accepted(
    client: Any, vault: Mapping[str, Any], identity: Mapping[str, Any],
    answer: Callable[[ShownNumber, bool], Any], *, changed: bool,
    send: Callable[[Shown], Awaitable[None]] | None = None,
    moved: Callable[[], None] | None = None,
) -> Shown | None:
    """Pin *identity* on a yes, send what the yes is for, then keep its id as approved.

    *answer* shows the number; only ``True`` is a yes.  Returns what was
    approved, or ``None``: after a no, and where there is no number to show.
    When *send* fails the id is not kept, so the person is asked again.
    """
    shown: Shown | None = None
    asked = False

    async def yes_to(current: Shown, is_changed: bool) -> bool:
        nonlocal asked
        if not current.numbers.approvable:
            return False
        accepted = answer(ShownNumber(current.numbers, again=asked), is_changed)
        asked = True
        if inspect.isawaitable(accepted):
            accepted = await accepted
        return accepted is True

    async def ask(is_changed: bool) -> bool:
        nonlocal shown
        current = shown_of(client, vault, identity)
        for question in range(2):  # once more where the listed keys changed meanwhile
            if question and not current.numbers.approvable:
                break  # what is listed by now cannot be approved
            if not await yes_to(current, is_changed):
                return False
            if current.keys_fingerprint is None:  # no published keys shown, so none to compare
                now: Shown | None = current
            else:
                _fresh, now = await listed_now(client, str(vault.get("vault_id")), current)
            if same_as_shown(now, current):
                shown = current
                return True
            if now is None:
                return False
            current = now
        if moved is not None:
            moved()
        return False

    def pin_both(pins_change: Callable[[dict[str, str]], None]) -> None:
        pin_store(client, shown)(pins_change)

    store = pin_both if client._switch.ready else None
    if not await client._pins.observe_if_accepted(identity, ask, changed=changed, store=store):
        return None
    if send is not None:
        await send(shown)
    client.roster.approve(identity)
    client.note_compared(identity)
    return shown
