"""Upgrading a vault to the newer format.

The vault is read and reviewed, a person says yes, and everything is read and
reviewed again: the request goes out only if the second review is the one that
was agreed to.  The rules of the review are in :mod:`.format_upgrade`; this
module gathers what they judge and sends what they allow.  Nothing is upgraded
without somebody to say yes, and nothing is retried on its own.
"""

from __future__ import annotations

import asyncio
import inspect
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from datetime import date
from typing import TYPE_CHECKING, Any

from servonaut.services.api_client import LONG_TIMEOUT_SECONDS, APIError

from . import key_change_items, newer_grants, rotation2
from .chain import OwnIdentity, VaultRefused, VerifiedRecoveryKey
from .crypto import VaultCryptoError
from .display import key_change_not_allowed, key_change_required, member_label, terminal_safe
from .format_upgrade import (
    Caller,
    Person,
    StepRefused,
    UpgradeReview,
    UpgradeSend,
    agree,
    agreed_upgrade,
    review_upgrade,
)
from .formats import ONE, TWO
from .grant_processor import ACCESS_STATUSES
from .identity_keys import OwnRecord, check_own_record, peer_keys
from .identity_map import identities_of
from .key_change_questions import KeyChangeAnswer, KeyChangeQuestion, answer_of
from .newer_vault import own_identity
from .removed_keys import live_keys, short_id, still_listed
from .reported_holder import approval_stands
from .roster_pins import IdentityPinChangedError
from .state_note import not_noted
from .team_vault_client import (
    VaultRotationBlockedError,
    VaultStateError,
    VaultUserError,
    current_identity,
    is_personal_scope,
    require_current_grant,
)

if TYPE_CHECKING:
    from .rotation import RotationService

_NOT_UPGRADED = "The vault was not upgraded: "
_MEMBER_ROLES = frozenset({"member", "admin", "owner"})
_REPORTED = "compromised"

#: Somebody who says yes or no to what was reviewed.
Confirm = Callable[["Overview"], Any]


@dataclass(frozen=True)
class Overview:
    """What a person is shown before the yes: the review and whom its ids mean."""

    review: UpgradeReview
    #: User id to a name that is safe to show.
    names: Mapping[int, str]
    #: Device id to name, for the caller's own devices.
    devices: Mapping[str, str]
    #: Members the service names who are not in the member list.
    unlisted: tuple[int, ...] = ()
    #: Why the items cannot be wrapped again, if they cannot.
    items_problem: str | None = None
    reported_items_note: str | None = None
    personal: bool = False
    vault_name: str = ""
    #: Recipients whose identity this computer had never seen.
    unseen: frozenset[int] = frozenset()

    @property
    def vault(self) -> str:
        """The vault as a person knows it, the id behind the name."""
        called = f'"{self.vault_name}"' if self.vault_name else "this vault"
        if self.personal:
            called = "your personal vault"
        return f"{called} ({terminal_safe(self.review.vault_id)})"

    def name(self, user_id: int) -> str:
        return self.names.get(user_id) or f"user {user_id}"


@dataclass
class _Read:
    """One complete reading of the vault."""

    run: Any
    overview: Overview
    items: list[dict[str, Any]]
    old_key: bytes
    #: The listed identity of each recipient, pinned when the upgrade is sent.
    wires: Mapping[int, Mapping[str, Any]] = field(default_factory=dict)


class _Answers:
    """What was answered while reading, so that reading again asks nothing new."""

    def __init__(self, ask: KeyChangeAnswer | None) -> None:
        self._ask = ask
        self._given: list[tuple[KeyChangeQuestion, Any]] = []
        self.closed = False

    @property
    def ask(self) -> KeyChangeAnswer | None:
        return None if self._ask is None else self._answer

    async def _answer(self, question: KeyChangeQuestion) -> Any:
        for asked, answer in self._given:
            if asked == question:
                return answer
        if self.closed:
            raise StepRefused("review_changed")
        answer = await answer_of(self._ask, question)
        self._given.append((question, answer))
        return answer


async def review(service: RotationService, vault_id: str, *, devices: Any) -> Overview:
    """What an upgrade of this vault would do.  Nothing is asked, sent or changed."""
    try:
        return (await _read(service, vault_id, devices=devices, ask=None, hold_items=True)).overview
    except VaultRefused as refused:
        raise _plain(refused) from refused


async def upgrade(
    service: RotationService, vault_id: str, *, devices: Any, confirm: Confirm,
    ask: KeyChangeAnswer | None = None,
) -> dict[str, Any] | None:
    """Upgrade the vault if *confirm* says yes to its review; ``None`` if it does not.

    *ask* answers the questions about single items; without it a vault that
    has one is not upgraded.
    """
    answers = _Answers(ask)
    try:
        first = await _read(service, vault_id, devices=devices, ask=answers.ask)
        blockers = first.overview.review.blockers
        if blockers:
            raise StepRefused(blockers[0])
        said = confirm(first.overview)
        if inspect.isawaitable(said):
            said = await said
        if said is not True:
            return None
        consent = agree(first.overview.review)
        answers.closed = True
        now = await _read(service, vault_id, devices=devices, ask=answers.ask)
        send = agreed_upgrade(consent, now.overview.review)
        return service._with_earlier(send.vault_id, await _send(service, now, send))
    except VaultRotationBlockedError as blocked:
        said = VaultRotationBlockedError(_NOT_UPGRADED + _reworded(str(blocked)))
        said.item_id = blocked.item_id
        raise said from blocked
    except VaultRefused as refused:
        raise _plain(refused) from refused


def _reworded(said: str) -> str:
    """A sentence about a key change, said about the upgrade."""
    for before, after in (
        ("Key rotation did not run: ", ""),
        ("The vault key was not changed: ", ""),
        ("rotate again", "upgrade again"),
        ("change the vault key again", "upgrade again"),
        ("`servonaut vault rotate --vault", "`servonaut vault upgrade --vault"),
        # Nothing is held back while a vault is only not upgraded.
        (" Until somebody has answered, the vault takes no item changes and no new members.", ""),
    ):
        said = said.replace(before, after)
    return said


def _plain(refused: VaultRefused) -> VaultUserError:
    return VaultUserError(f"{_NOT_UPGRADED}{refused}.")


# --- Reading -------------------------------------------------------------------


async def _read(
    service: RotationService, vault_id: str, *, devices: Any, ask: KeyChangeAnswer | None,
    hold_items: bool = False,
) -> _Read:
    from .rotation import _ReadWaits

    client = service._vaults
    if not (client._switch.ready and client._switch.usable()):
        raise StepRefused("kem_unavailable")
    seen = set(client._state.load().get("identity_pins", {}))
    vault = await client.get_vault(vault_id)
    vault_id = str(vault["vault_id"])
    if rotation2.takes(client, vault_id):
        raise StepRefused("already_upgraded")
    _require_offered(vault)
    old_key = client.open_my_grant(vault)
    require_current_grant(vault)
    me = own_identity(client)
    if me is None:
        raise VaultUserError(f"{_NOT_UPGRADED}unlock your vault identity first.")
    chain = key_change_items.chain_for(client, vault)
    _require_nothing_owed(service, vault, me)
    identity = current_identity(client._identity_store)
    run = rotation2._Run(service, client, vault, chain, me, ask)

    waits = _ReadWaits()
    rows = rotation2._live(await service._all_item_metadata(vault_id, waits))
    said: list[str] = []
    items: list[dict[str, Any]] = []
    problem = None
    try:
        items = await key_change_items.items_for_change(
            service, vault, rows, old_key=old_key, waits=waits, ask=ask, said=said)
    except VaultRotationBlockedError as exc:
        if not hold_items:
            raise
        problem = _reworded(str(exc))

    record, exposed = await _own_record(client, me)
    people, wires = _people(run, identity)
    owned, device_names = await _devices(devices)
    found = review_upgrade(
        chain,
        caller=Caller(me, _my_role(vault, me), record, exposed),
        people=people,
        item_types=[str(row.get("type")) for row in rows],
        listed_recovery_keys=[str(row.get("escrow_id")) for row in live_keys(vault)],
        verified_recovery_keys=_verified_recovery_keys(run),
        own_devices_outdated=owned,
        service_hint=vault.get("format_upgrade"),
    )
    names = {
        entry["user_id"]: terminal_safe(member_label(entry))
        for entry in _roster(vault) if type(entry.get("user_id")) is int
    }
    hint = vault.get("format_upgrade")
    hinted = (hint.get("members_without_keys") or ()) if isinstance(hint, Mapping) else ()
    overview = Overview(
        found, names, device_names,
        tuple(sorted(user_id for user_id in hinted if type(user_id) is int and user_id not in names)),
        problem, said[0] if said else None, is_personal_scope(vault),
        terminal_safe(str(vault.get("name") or "")),
        frozenset(entry.user_id for entry in found.recipients
                  if entry.user_id != me.user_id and str(entry.user_id) not in seen),
    )
    return _Read(run, overview, items, old_key, wires)


def _require_offered(vault: Mapping[str, Any]) -> None:
    hint = vault.get("format_upgrade")
    if not isinstance(hint, Mapping) or hint.get("enabled") is not True:
        raise StepRefused("upgrades_unavailable")
    permissions = vault.get("permissions")
    if not isinstance(permissions, Mapping) or permissions.get("rotate") is not True:
        raise VaultUserError(_NOT_UPGRADED + key_change_not_allowed(vault, reported=False))


def _require_nothing_owed(service: Any, vault: Mapping[str, Any], me: OwnIdentity) -> None:
    """An upgrade is never the way to make a change of the key that is owed.

    Each refusal names what is owed, and what stops that change too, so that
    nobody is sent back and forth.
    """
    client = service._vaults
    vault_id, state = str(vault["vault_id"]), client._state
    if state.sent_key_change(vault_id, me.user_id) is not None:
        raise VaultUserError(
            f"{_NOT_UPGRADED}the answer to an earlier change of the vault key was lost, and it is not known "
            f"yet whether it went through. Try again in {LONG_TIMEOUT_SECONDS // 60} minutes.")
    if client.key_change_due(vault_id):
        owed = "its key was taken from an identity reported as lost or compromised and has to be changed"
    elif state.removal_rotation_owed(vault_id, me.user_id) is not None:
        owed = "a recovery key was removed on this computer and the vault key has to be changed"
    elif state.rotation_owed(vault_id, me.user_id) is not None:
        owed = "a recovery of this vault is not finished: its key has to be changed"
    elif key_change_required(vault):
        owed = "the vault key is due to be changed"
    else:
        return
    said = f"{_NOT_UPGRADED}{owed} first: `servonaut vault rotate --vault {terminal_safe(vault_id)}`."
    stopped = _what_stops_the_change(service, vault)
    if stopped is not None:
        said = f"{said} That change is stopped as well: {_reason(stopped)}"
    raise VaultUserError(said)


def _what_stops_the_change(service: Any, vault: Mapping[str, Any]) -> str | None:
    """Why the owed key change would not run, as far as the recovery keys say."""
    listed = still_listed(service._vaults, vault)
    if listed is not None:
        return listed
    try:
        service._checked_escrows(vault, current_identity(service._vaults._identity_store))
    except VaultStateError as blocked:
        return str(blocked)
    return None


def _reason(said: str) -> str:
    for start in ("Key rotation did not run: ", "The vault key was not changed: "):
        said = said.removeprefix(start)
    return said


async def _own_record(client: Any, me: OwnIdentity) -> tuple[OwnRecord, bool]:
    """Our published keys as the service shows them now, and whether they are exposed."""
    response = await client._api.get("/api/v1/vault/identity/me")
    wire = response.get("identity") if isinstance(response, Mapping) else None
    if not isinstance(wire, Mapping):
        raise VaultRefused("malformed")
    client._state.learn_exposed(me.fingerprint, wire, signing_key=me.sig_public_key)
    record = check_own_record(me, wire, published=client._state.published_keys(me.fingerprint))
    return record, newer_grants._exposed(client, me)


def _roster(vault: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    if is_personal_scope(vault):
        return []
    return [entry for entry in vault.get("roster") or () if isinstance(entry, Mapping)]


def _my_role(vault: Mapping[str, Any], me: OwnIdentity) -> str:
    if is_personal_scope(vault):
        return "owner"
    for entry in _roster(vault):
        if entry.get("user_id") == me.user_id:
            return str(entry.get("role"))
    return str(vault.get("role"))


def _people(run: Any, identity: Any) -> tuple[list[Person], dict[int, Mapping[str, Any]]]:
    """Everybody on the roster, with their keys checked.  Nothing is pinned."""
    client, vault = run.client, run.vault
    listed_identities = identities_of(vault) or {}
    confirmed = client.confirmed_access(run.vault_id)
    people: list[Person] = []
    wires: dict[int, Mapping[str, Any]] = {}
    for entry in _roster(vault):
        user_id, role = entry.get("user_id"), str(entry.get("role"))
        status = str(entry.get("status", ""))
        if type(user_id) is not int:
            raise VaultRefused("malformed")
        facts: dict[str, Any] = {"user_id": user_id, "role": role, "has_access": status == "granted"}
        shown = entry.get("identity")
        if user_id == run.me.user_id or role not in _MEMBER_ROLES or not isinstance(shown, Mapping):
            people.append(Person(**facts))
            continue
        listed = listed_identities.get(str(shown.get("identity_id")))
        if client.roster.unlisted(vault, shown) or not isinstance(listed, Mapping):
            people.append(Person(**facts, problem="identity_unlisted"))
            continue
        if not client.roster.may_be_given_a_key(vault, shown) or shown.get("grantable") is not True or (
            status not in ACCESS_STATUSES and status != "awaiting_update"
        ):
            people.append(Person(**facts, grantable=False))
            continue
        try:
            awaiting = (
                client.roster.waits(listed) or status in {"awaiting_approval", "identity_changed"}
                or client._pins.differs_from_current(listed)
                or not approval_stands(vault, entry.get("approval"))
                or (confirmed is not None and client._pins.verify_identity(listed).hex() not in confirmed
                    and not client.approved_by_me(run.vault_id, entry, client._pins.verify_identity(listed)))
            )
            if awaiting:
                people.append(Person(**facts, awaiting_approval=True))
                continue
            trusted = newer_grants.trusted(client, listed)
            if trusted.user_id != user_id:
                raise VaultRefused("malformed")
            keys = peer_keys(
                listed, trusted, pinned=client._state.pinned_keys(user_id, trusted.fingerprint),
                listed=shown.get("keys_v2"))
        except VaultRefused as refused:
            # Published keys that are gone are never taken for an app to be updated.
            if refused.code == "keys_vanished":
                raise
            people.append(Person(**facts, problem=refused.code))
            continue
        except (IdentityPinChangedError, VaultCryptoError):
            people.append(Person(**facts, problem="identity_invalid"))
            continue
        people.append(Person(**facts, keys=keys))
        wires[user_id] = listed
    return people, wires


async def _devices(devices: Any) -> tuple[list[str], dict[str, str]]:
    """The caller's active devices that have not run an app with the newer format."""
    outdated: list[str] = []
    names: dict[str, str] = {}
    for row in await devices():
        device_id = row.get("device_id")
        if not isinstance(device_id, str) or row.get("status") != "active":
            continue
        names[device_id] = terminal_safe(str(row.get("name") or device_id))
        seen = row.get("max_vault_format")
        if type(seen) is not int or seen < 2:
            outdated.append(device_id)
    return outdated, names


def _verified_recovery_keys(run: Any) -> list[VerifiedRecoveryKey]:
    """The recovery keys whose records verify under the owner; the others stay unnamed."""
    verified = []
    owners = rotation2._owners(run)
    for row in live_keys(run.vault):
        for owner in owners:
            try:
                verified.append(ONE.verify_recovery_key(row, vault_id=run.vault_id, owner=owner))
                break
            except VaultRefused:
                continue
    return verified


# --- Sending --------------------------------------------------------------------


async def _send(service: RotationService, read: _Read, send: UpgradeSend) -> dict[str, Any]:
    run, client = read.run, read.run.client
    vault_id = send.vault_id
    made = TWO.new_version(
        vault_id=vault_id, scope=str(run.vault["scope"]), creator=run.me, previous=run.chain.head,
        previous_key=read.old_key)
    grants = [
        TWO.seal_grant(made.vault_key, made.facts, recipient.identity, run.me) for recipient in send.recipients
    ]
    rewraps = []
    for item in read.items:
        await asyncio.sleep(0)
        rewraps.append(rotation2._rewrap(run, item, read.old_key, made.vault_key, made.facts))
    for recipient in send.recipients:
        wire = read.wires.get(recipient.user_id)
        if wire is None:
            continue
        client._pins.observe(wire)
        if recipient.first_sight:
            client._state.pin_keys(
                recipient.user_id, recipient.identity.fingerprint, recipient.identity.keys_fingerprint)
    # Noted before the request: a stop after it must not leave this unknown.
    client._state.record_had_recovery_key(vault_id, bool(send.removed_recovery_keys))
    await _post(client, run, vault_id, made.facts.record_hash, {
        "expected_version": send.version, "version": made.record, "grants": grants,
        "escrow_grants": [], "item_rewraps": rewraps,
    })
    unnoted = await rotation2._settle_after(run, made.facts, [])
    try:
        client._state.end_refused_removals(vault_id)  # an upgrade removes every recovery key
    except Exception as exc:  # noqa: BLE001 - the upgrade was made
        unnoted = not_noted(exc)
    result = _done(read, made.facts.version)
    if unnoted:
        result["state_note"] = unnoted
    return result


async def _post(client: Any, run: Any, vault_id: str, record_hash: bytes, body: dict[str, Any]) -> None:
    from .rotation import _changed_meanwhile, _coverage_refusal

    try:
        await client.send_key_change(
            vault_id, body["version"]["version"], record_hash,
            lambda: client._signed("POST", f"/api/v1/vaults/{vault_id}/rotate", body))
    except APIError as exc:
        if _changed_meanwhile(exc):
            raise VaultUserError(
                f"{_NOT_UPGRADED}somebody else changed the vault meanwhile. Look at it again with "
                f"`servonaut vault upgrade --vault {terminal_safe(vault_id)} --dry-run`.") from exc
        if exc.code == "feature_disabled":
            raise StepRefused("upgrades_unavailable") from exc
        refusal = _coverage_refusal(run.vault, exc)
        if refusal is None:
            raise
        raise VaultUserError(_NOT_UPGRADED + _reworded(refusal)) from exc


def _done(read: _Read, version: int) -> dict[str, Any]:
    overview, found = read.overview, read.overview.review
    result: dict[str, Any] = {
        "vault_id": found.vault_id,
        "vault": overview.vault,
        "version": version,
        "recipients": [overview.name(entry.user_id) for entry in found.recipients],
        "lost_access": [overview.name(user_id) for user_id in found.loses_access],
        "update_needed": [overview.name(user_id) for user_id in _behind(found)],
        "own_devices_to_update": [overview.devices.get(key, key) for key in found.own_devices_outdated],
        "removed_recovery_keys": [_recovery_key_name(entry) for entry in found.removed_recovery_keys],
    }
    if overview.reported_items_note:
        result["reported_items_note"] = overview.reported_items_note
    return result


def _behind(found: UpgradeReview) -> tuple[int, ...]:
    """Who has to update Servonaut: for access, or for a device."""
    return tuple(sorted(set(found.without_keys) | set(found.members_with_outdated_devices)))


def _recovery_key_name(entry: Any) -> str:
    if entry.label is None:
        return f"one without a readable name (id {short_id(entry.escrow_id)})"
    return f'"{terminal_safe(entry.label)}"'


# --- Sentences -------------------------------------------------------------------


_UNUSABLE = "their keys cannot be checked here"
_NO_RECOVERY_KEY = "After the upgrade no vault recovery key opens this vault."
_UNSEEN = " (never seen on this computer before; compare their safety number if you are not sure)"
#: Names said in one line afterwards; the review lists everybody.
_NAMED = 5


def _together(names: list[str]) -> str:
    return names[0] if len(names) == 1 else f"{', '.join(names[:-1])} and {names[-1]}"


def _some(names: list[str]) -> str:
    more = len(names) - _NAMED
    return ", ".join(names[:_NAMED]) + (f" and {more} more" if more > 0 else "")


def grave(overview: Overview) -> list[tuple[str, str]]:
    """The warnings one yes does not cover, each as a sentence that names the people."""
    found, name = overview.review, overview.name
    accepted = []
    if "sole_holder" in found.warnings:
        holders = _together([name(entry.user_id) for entry in found.recipients] or ["nobody"])
        accepted.append(("sole_holder", (
            "No other owner or admin can open this vault afterwards; it can be opened by "
            f"{holders}. {_NO_RECOVERY_KEY}")))
    if "members_lose_access" in found.warnings:
        losing = _together([name(user_id) for user_id in found.loses_access])
        accepted.append(("members_lose_access", f"{losing} can open this vault today and cannot afterwards."))
    return accepted


def describe(overview: Overview) -> list[str]:
    """Everything to be shown before the yes; what weighs most comes last, next to the question."""
    found, name = overview.review, overview.name
    lines = [f"Upgrading {overview.vault} to the newer format cannot be undone."]

    def listed(title: str, entries: Any) -> None:
        if entries:
            lines.append(title)
            lines.extend(f"  {entry}" for entry in entries)

    listed("Who can open the vault afterwards:", [
        name(entry.user_id)
        + (" (cannot open it today)" if entry.first_access else "")
        + (_UNSEEN if entry.user_id in overview.unseen else "")
        for entry in found.recipients])
    listed("No access until they update Servonaut:", [name(user_id) for user_id in found.without_keys])
    listed("Also named by the service and not in the member list:",
           [f"user {user_id}" for user_id in overview.unlisted])
    listed("Their keys cannot be used:", [f"{name(user_id)}: {_UNUSABLE}" for user_id, _ in found.unusable_keys])
    listed("Waiting for an approval; run `servonaut vault grants process` first to include them:",
           [name(user_id) for user_id in found.awaiting_approval])
    listed("Cannot be given the key as they are listed:", [name(user_id) for user_id in found.not_grantable])
    listed("Members with a device that cannot open this vault until it is updated:",
           [name(user_id) for user_id in found.members_with_outdated_devices])
    listed("Your devices that cannot open this vault until they are updated:",
           [overview.devices.get(key, key) for key in found.own_devices_outdated])
    if overview.personal:  # the devices concerned are listed just above
        lines.append(
            "This is your personal vault: your other computers with an older Servonaut cannot open it until they "
            "are updated, and Memory Sync and config sync stop on them until then.")
    if found.named_secrets or found.emergency_keys:
        lines.append(
            f"WARNING: this vault holds {found.named_secrets} named secret(s) and {found.emergency_keys} "
            "emergency key(s). Make sure the people who need them can still open it.")
    if "service_differs" in found.warnings:
        lines.append(
            "The service says something else about this upgrade than what was checked here; the lines here are "
            "what was checked, with the service's higher numbers.")
    if overview.reported_items_note:
        lines.append(overview.reported_items_note)
    listed("LOSE ACCESS: they can open it today and cannot afterwards:",
           [name(user_id) for user_id in found.loses_access])
    if "sole_holder" in found.warnings:
        lines.append(
            "WARNING: you would be the only person who can open this vault. Better wait until a second owner "
            f"or admin has updated Servonaut. {_NO_RECOVERY_KEY}")
    listed("These vault recovery keys will be removed and will no longer open the vault:",
           [_recovery_key_name(entry) for entry in found.removed_recovery_keys])
    if "sole_holder" not in found.warnings:
        lines.append(_NO_RECOVERY_KEY)
    if overview.items_problem:
        lines.append(overview.items_problem)
    listed("This upgrade cannot be done now:", [StepRefused.texts[code] for code in found.blockers])
    return lines


def describe_done(result: Mapping[str, Any]) -> list[str]:
    """What an upgrade changed."""
    lines = [f"Upgraded {result['vault']} to the newer format (key version {result['version']}).",
             f"Can open it: {_some(result['recipients'])}."]
    for key, title in (
        ("lost_access", "Lost access"),
        ("update_needed", "Have to update Servonaut"),
        ("own_devices_to_update", "Your devices to update"),
    ):
        if result.get(key):
            lines.append(f"{title}: {_some(result[key])}.")
    if result.get("removed_recovery_keys"):
        lines.append(
            "Removed vault recovery keys, which open this vault no longer: "
            f"{_some(result['removed_recovery_keys'])}. No vault recovery key can open it now.")
    else:
        lines.append("No vault recovery key can open it.")
    for key in ("reported_items_note", "earlier_change", "state_note"):
        if result.get(key):
            lines.append(str(result[key]))
    return lines
