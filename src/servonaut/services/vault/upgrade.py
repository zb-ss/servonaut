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
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from datetime import date
from typing import TYPE_CHECKING, Any

from servonaut.services.api_client import LONG_TIMEOUT_SECONDS, APIError

from . import (
    first_recipients, key_change_items, key_holders, name_marks, newer_grants, review_code, rotation2,
    safety_numbers,
)
from .chain import OwnIdentity, VaultRefused, VerifiedRecoveryKey
from .crypto import VaultCryptoError
from .display import (
    key_change_not_allowed,
    key_change_required,
    member_label,
    quoted_person,
    unquoted,
    role_label,
    shown_text,
    terminal_safe,
    no_longer_listed_sentence,
)
from .errors import add_done_before, vault_failure_reason
from .first_recipients import NEW_FOR, new_since
from .format2_state import clearly_refused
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
from .items import ITEM_TYPES
from .key_change_questions import KeyChangeAnswer, KeyChangeQuestion, answer_of
from .newer_vault import own_identity
from .recovery_line import NONE_OPENS
from .removed_keys import live_keys, short_id, still_listed
from .reported_holder import approval_stands
from .roster_pins import IdentityPinChangedError
from .state_note import disk_failed, not_noted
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
_UPGRADED = "The vault was upgraded."
_MEMBER_ROLES = frozenset({"member", "admin", "owner"})
_MANAGER_ROLES = frozenset({"owner", "admin"})
_REPORTED = "compromised"
#: How long a person counts as new on this computer: a month covers the gap between
#: looking at a vault and upgrading it, and ends before the mark is on everybody for good.
_NOT_WRITTEN = (
    "this computer could not read or write its vault notes ({reason}). Nothing was sent: free the space or "
    "repair the file, then try again."
)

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
    #: Name and address inside quotation marks, by user id.
    quoted: Mapping[int, str] = field(default_factory=dict)
    #: Since when this computer knows the vault, while that is too short to tell who is new.
    known_since: str = ""
    #: What a person should look at before they trust a name, by user id.
    marks: Mapping[int, tuple[str, ...]] = field(default_factory=dict)
    #: Names as they came, before anything was cut: of the vault, people and devices.
    in_full: Mapping[str, Any] = field(default_factory=dict)
    #: Team role by user id.  Not part of what is agreed to: it is not in ``reviewed()``.
    roles: Mapping[int, str] = field(default_factory=dict)
    #: The id of the person asking.
    own: int = 0
    #: Whether the vault holds an SSH key; true as well where that cannot be told.
    holds_ssh_keys: bool = True

    @property
    def vault(self) -> str:
        """The vault as a person knows it, the id behind the name."""
        called = f'"{self.vault_name}"' if self.vault_name else "this vault"
        if self.personal:
            called = "your personal vault"
        return f"{called} ({terminal_safe(self.review.vault_id)})"

    def name(self, user_id: int) -> str:
        """The user id first, then what somebody else chose, in quotation marks."""
        return _numbered(user_id, self.quoted.get(user_id, ""))

    def reviewed(self) -> tuple[Any, ...]:
        """Everything a review code is made of."""
        return (
            self.review, dict(self.marks), dict(self.in_full), list(self.unlisted), self.items_problem,
            # Without the roles: a sentence worded after them is not part of what is agreed to either.
            self.reported_items_note, describe(replace(self, roles={})),
        )

    def code(self) -> str:
        return review_code.make(self.reviewed())

    def agreed_by(self, code: str) -> bool:
        return review_code.matches(code, self.reviewed())

    def recipients(self) -> list[dict[str, Any]]:
        """Who gets the key, for a program to check."""
        rows = []
        for entry in self.review.recipients:
            numbers = safety_numbers.covering(entry.identity.fingerprint, entry.identity.keys_fingerprint)
            rows.append({
                "user_id": entry.user_id, "name": self.names.get(entry.user_id) or f"user {entry.user_id}",
                "safety_number": numbers.number, "safety_number_older": numbers.older or None,
                "marks": list(self.marks.get(entry.user_id, ())),
            })
        return rows


def _numbered(user_id: int, quoted: str) -> str:
    return f"user {user_id} {quoted}" if quoted else f"user {user_id}"


def _person(entry: Mapping[str, Any]) -> str:
    """The one way an upgrade names somebody of the member list."""
    return _numbered(entry["user_id"], quoted_person(_full_name(entry), str(entry.get("email") or "")))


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
    except Exception as exc:
        if not disk_failed(exc):
            raise
        raise _not_written(exc) from exc


async def upgrade(
    service: RotationService, vault_id: str, *, devices: Any, confirm: Confirm,
    ask: KeyChangeAnswer | None = None,
) -> dict[str, Any] | None:
    """Upgrade the vault if *confirm* says yes to its review; ``None`` if it does not.

    *ask* answers the questions about single items; without it a vault that
    has one is not upgraded.
    """
    answers = _Answers(ask)
    sent: list[bool] = []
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
        return service._with_earlier(send.vault_id, await _send(service, now, send, sent))
    except VaultRotationBlockedError as blocked:
        said = VaultRotationBlockedError(_NOT_UPGRADED + _reworded(str(blocked)))
        said.item_id = blocked.item_id
        raise said from blocked
    except VaultRefused as refused:
        raise _plain(refused) from refused
    except Exception as exc:
        if sent or not disk_failed(exc):
            raise
        raise _not_written(exc) from exc


def _not_written(exc: Exception) -> VaultUserError:
    return VaultUserError(_NOT_UPGRADED + _NOT_WRITTEN.format(reason=vault_failure_reason(exc).rstrip(".")))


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


class AlreadyUpgraded(VaultUserError):
    """The vault has the newer format: there is nothing to do, and nothing failed."""


def _plain(refused: VaultRefused) -> VaultUserError:
    done = getattr(refused, "code", None) == "already_upgraded"
    return (AlreadyUpgraded if done else VaultUserError)(f"{_NOT_UPGRADED}{refused}.")


# --- Reading -------------------------------------------------------------------


async def _read(service: RotationService, vault_id: str, **how: Any) -> _Read:
    """The vault judged; read once more when it changed meanwhile, as for a key change."""
    from .rotation import _changed_meanwhile, _twice_differed

    try:
        return await _read_once(service, vault_id, **how)
    except Exception as exc:
        if not _changed_meanwhile(exc):
            raise
    try:
        return await _read_once(service, vault_id, **how)
    except Exception as exc:
        if not _changed_meanwhile(exc):
            raise
        said = _twice_differed(exc)
        if said is None:
            raise _moved(vault_id) from exc
        raise VaultUserError(_NOT_UPGRADED + _reworded(said)) from exc


class ChangedMeanwhile(VaultUserError):
    """Somebody else changed the vault while this ran."""


def _moved(vault_id: str) -> VaultUserError:
    return ChangedMeanwhile(
        f"{_NOT_UPGRADED}somebody else changed the vault meanwhile. Look at it again with "
        f"`servonaut vault upgrade --vault {terminal_safe(vault_id)} --dry-run`.")


async def _read_once(
    service: RotationService, vault_id: str, *, devices: Any, ask: KeyChangeAnswer | None,
    hold_items: bool = False,
) -> _Read:
    from .rotation import _ReadWaits

    client = service._vaults
    if not (client._switch.ready and client._switch.usable()):
        if not client._switch.ready:  # a vault that is upgraded already asks for a newer app, not another library
            client.require_openable(await client.fetch_vault(vault_id))
        raise StepRefused("kem_unavailable")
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
    # In our own order everywhere: the code of a review must not depend on the order of an answer.
    rows = sorted(
        rotation2._live(await service._all_item_metadata(vault_id, waits)), key=lambda row: str(row.get("item_id")))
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

    item_types = [str(row.get("type")) for row in rows]
    record, exposed = await _own_record(client, me)
    people, wires = _people(run, identity)
    owned, device_names, device_full = await _devices(devices)
    found = _reviewed(
        vault, chain,
        caller=Caller(me, _my_role(vault, me), record, exposed),
        people=sorted(people, key=lambda person: person.user_id),
        item_types=item_types,
        listed_recovery_keys=[str(row.get("escrow_id")) for row in live_keys(vault)],
        verified_recovery_keys=_verified_recovery_keys(run),
        own_devices_outdated=owned,
        service_hint=vault.get("format_upgrade"),
    )
    rows = sorted(
        (entry for entry in _roster(vault) if type(entry.get("user_id")) is int), key=lambda entry: entry["user_id"])
    first = None if is_personal_scope(vault) else client._state.first_read(vault_id)
    names = {entry["user_id"]: member_label(entry) for entry in rows}
    hint = vault.get("format_upgrade")
    hinted = (hint.get("members_without_keys") or ()) if isinstance(hint, Mapping) else ()
    overview = Overview(
        found, names, device_names,
        tuple(sorted(user_id for user_id in hinted if type(user_id) is int and user_id not in names)),
        problem, said[0] if said else None, is_personal_scope(vault),
        unquoted(shown_text(vault.get("name") or "")),
        quoted={entry["user_id"]: quoted_person(_full_name(entry), str(entry.get("email") or "")) for entry in rows},
        known_since=_day(first[0]) if first is not None and _today() - first[0] < NEW_FOR else "",
        marks=_marks(client, rows, me.user_id, frozenset() if first is None else first[1]),
        in_full={
            "vault": str(vault.get("name") or ""), "devices": device_full,
            "people": [[entry["user_id"], _full_name(entry), str(entry.get("email") or "")] for entry in rows],
        },
        roles={entry["user_id"]: str(entry.get("role") or "") for entry in rows},
        own=me.user_id,
        holds_ssh_keys=_may_hold_ssh_keys(item_types, found),
    )
    return _Read(run, overview, items, old_key, wires)


def _may_hold_ssh_keys(item_types: list[str], found: UpgradeReview) -> bool:
    """An emergency key is an SSH key too, and an item of an unknown type may be one."""
    return found.emergency_keys > 0 or any(
        kind in ("ssh_key", "break_glass") or kind not in ITEM_TYPES for kind in item_types)


def _reviewed(vault: Mapping[str, Any], chain: Any, **facts: Any) -> UpgradeReview:
    """The review; somebody who would drop out of it is named, with the way out."""
    try:
        return review_upgrade(chain, **facts)
    except StepRefused as refused:
        if refused.code != "access_unaccounted":
            raise
        entry = next((row for row in _roster(vault) if row.get("user_id") == refused.user_id), {})
        who = f"{_person({**entry, 'user_id': refused.user_id})} ({shown_text(role_label(entry.get('role')))})"
        raise VaultUserError(
            f"{_NOT_UPGRADED}{who} can open this vault now and would be missing from the review. Change the vault "
            f"key first with `servonaut vault rotate --vault {terminal_safe(vault.get('vault_id'))}`, which leaves "
            "them out, or have them made a member of the team, then upgrade again.") from refused


def _full_name(entry: Mapping[str, Any]) -> str:
    return str(entry.get("display_name") or entry.get("name") or "")


def _day(day: date) -> str:
    return f"{day.day} {day:%b}"


def _marks(
    client: Any, rows: list[Mapping[str, Any]], own_id: int, first_shown: frozenset[int],
) -> dict[int, tuple[str, ...]]:
    """New on this computer, or reading like somebody else: said in front of the person."""
    listed = [(entry["user_id"], name_marks.forms(_full_name(entry), str(entry.get("email") or "")))
              for entry in rows]
    known = name_marks.known_people(client._state.pin_names(), client._state.pin_parts())
    marks: dict[int, tuple[str, ...]] = {}
    for user_id, person in listed:
        if user_id == own_id:
            continue
        said = []
        first = new_since(client._state, user_id, first_shown, _today())
        if first is not None:
            said.append(f"new on this computer since {_day(first)}")
        said.extend(name_marks.alike(user_id, person, [*listed, *known]))
        if said:
            marks[user_id] = tuple(said)
    return marks


def _today() -> date:
    return date.today()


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
    may = client.roster.gate(vault)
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
        if not may(shown) or shown.get("grantable") is not True or (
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
                    and not client.approved_by_me(
                    run.vault_id, entry, client._pins.verify_identity(listed), vault=vault))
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


async def _devices(devices: Any) -> tuple[list[str], dict[str, str], dict[str, str]]:
    """The caller's active devices that have not run an app with the newer format."""
    outdated: list[str] = []
    names: dict[str, str] = {}
    in_full: dict[str, str] = {}
    for row in await devices():
        device_id = row.get("device_id")
        if not isinstance(device_id, str) or row.get("status") != "active":
            continue
        in_full[device_id] = str(row.get("name") or device_id)
        names[device_id] = shown_text(in_full[device_id], "a device")
        seen = row.get("max_vault_format")
        if type(seen) is not int or seen < 2:
            outdated.append(device_id)
    return outdated, names, in_full


def _device_lines(overview: Overview) -> list[str]:
    """Our devices to update by name; an id only the service knows is never shown."""
    outdated = overview.review.own_devices_outdated
    named = [overview.devices[key] for key in outdated if key in overview.devices]
    more = len(outdated) - len(named)
    if more:
        named.append(f"{'one more device' if more == 1 else f'{more} more devices'} the service names")
    return named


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


async def _send(service: RotationService, read: _Read, send: UpgradeSend, sent: list[bool]) -> dict[str, Any]:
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
    named = tuple(
        first_recipients.mark(one.user_id, one.identity.fingerprint, one.identity.keys_fingerprint)
        for one in send.recipients if one.identity.identity_id != run.me.identity_id)
    gone = key_holders.no_longer_listed(client._state, run.vault, read.overview.own)
    # Noted before the request: a stop after it must not leave this unknown.
    had = client._state.had_recovery_key(vault_id)
    client._state.record_had_recovery_key(vault_id, bool(send.removed_recovery_keys))
    try:
        await _post(client, run, vault_id, made.facts.record_hash, {
            "expected_version": send.version, "version": made.record, "grants": grants,
            "escrow_grants": [], "item_rewraps": rewraps,
        }, sent, named)
    except VaultUserError as refused:
        cause = refused.__cause__
        if isinstance(cause, APIError) and clearly_refused(cause.status, cause.code):
            _put_back(client, vault_id, had, str(refused), cause)
        raise
    except APIError as exc:
        if clearly_refused(exc.status, exc.code):  # a clear no: nothing was upgraded
            _put_back(client, vault_id, had, _NOT_UPGRADED + vault_failure_reason(exc), exc)
        raise
    try:
        unnoted = await rotation2._settle_after(run, made.facts, [])
    except BaseException as exc:  # stopped by the person: the upgrade stands
        add_done_before(exc, [_UPGRADED])
        raise
    try:
        client._state.end_refused_removals(vault_id)  # an upgrade removes every recovery key
    except Exception as exc:  # noqa: BLE001 - the upgrade was made
        unnoted = not_noted(exc)
    key_holders.note_change(
        client._state, run.vault, made.facts.version, [one.user_id for one in send.recipients])
    result = _done(read, made.facts.version)
    if gone:
        result["no_longer_listed"] = gone
    result["recovery_keys_line"] = NONE_OPENS  # an upgrade removes every recovery key
    result["recovery_key_owed"] = read.overview.review.makes_recovery_key
    if unnoted:
        result["state_note"] = unnoted
    return result


def _put_back(client: Any, vault_id: str, had: bool | None, refusal: str, cause: APIError) -> None:
    """Take back what was noted before a refused upgrade; if that fails, the refusal is still what is said."""
    try:
        client._state.restore_had_recovery_key(vault_id, had)
    except Exception as exc:  # noqa: BLE001 - only a failing disk is answered here
        if not disk_failed(exc):
            raise
        raise VaultUserError(
            f"{refusal.rstrip('.')}. This computer could not put its note about the vault recovery key back "
            f"({vault_failure_reason(exc).rstrip('.')}): free the space or repair the file.") from cause


async def _post(
    client: Any, run: Any, vault_id: str, record_hash: bytes, body: dict[str, Any], sent: list[bool],
    named: tuple[str, ...],
) -> None:
    from .rotation import _changed_meanwhile, _coverage_refusal

    def request() -> Any:
        sent.append(True)
        return client._signed("POST", f"/api/v1/vaults/{vault_id}/rotate", body)

    try:
        await client.send_key_change(vault_id, body["version"]["version"], record_hash, request, named=named)
    except APIError as exc:
        if _changed_meanwhile(exc):
            raise _moved(vault_id) from exc
        if exc.code == "feature_disabled":
            raise VaultUserError(f"{_NOT_UPGRADED}{StepRefused.texts['upgrades_unavailable']}.") from exc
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
        "own_user_id": overview.own,
        "personal": overview.personal,
        "recipient_details": overview.recipients(),
        "lost_access_user_ids": list(found.loses_access),
        "lost_access": [overview.name(user_id) for user_id in found.loses_access],
        "update_needed": [overview.name(user_id) for user_id in _behind(found)],
        "own_devices_to_update": _device_lines(overview),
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
    return f'"{unquoted(shown_text(entry.label))}"'


# --- Sentences -------------------------------------------------------------------


_UNUSABLE = "their keys cannot be checked here"
_NO_RECOVERY_KEY = "After the upgrade no vault recovery key opens this vault."
#: Said instead for a personal vault: it follows the identity.
_IDENTITY_KEY_OPENS = "Your identity recovery key opens it if you lose every device."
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


def _sole_holder_words(overview: Overview) -> str:
    """Who is left to open the vault where no other owner or admin will be able to."""
    alone = sum(role in _MANAGER_ROLES for role in overview.roles.values()) <= 1
    nobody_else = len(overview.review.recipients) <= 1  # the person asking is one of them
    if alone:
        rest = " Nobody else can open this vault after this." if nobody_else else ""
        return f"you are the only owner or admin.{rest}"
    who = "person" if nobody_else else "owner or admin"
    return (f"you would be the only {who} who can open this vault. Better wait until a second owner or admin "
            "has updated Servonaut.")


def describe(overview: Overview) -> list[str]:
    """Everything to be shown before the yes; what weighs most comes last, next to the question."""
    found, name = overview.review, overview.name
    lines = [f"Upgrading {overview.vault} to the newer format cannot be undone."]

    def listed(title: str, entries: Any) -> None:
        if entries:
            lines.append(title)
            lines.extend(f"  {entry}" for entry in entries)

    listed("Who can open the vault afterwards:", [
        "".join(f"[{mark}] " for mark in (
            *overview.marks.get(entry.user_id, ()), *(["cannot open it today"] if entry.first_access else [])))
        + ("You" if entry.user_id == overview.own and not overview.quoted.get(entry.user_id) else name(entry.user_id))
        for entry in found.recipients])
    if overview.known_since:
        lines.append(
            f"This computer has known this vault only since {overview.known_since}, so it cannot say who was added "
            "before that.")
    listed("No access until they update Servonaut, also if they can open it today:",
           [name(user_id) for user_id in found.without_keys])
    listed("Also named by the service and not in the member list:",
           [f"user {user_id}" for user_id in overview.unlisted])
    listed("Their keys cannot be used:", [f"{name(user_id)}: {_UNUSABLE}" for user_id, _ in found.unusable_keys])
    listed("Waiting for an approval; run `servonaut vault grants process` first to include them:",
           [name(user_id) for user_id in found.awaiting_approval])
    listed("Cannot be given the key as they are listed:", [name(user_id) for user_id in found.not_grantable])
    listed("Members with a device that cannot open this vault until it is updated:",
           [name(user_id) for user_id in found.members_with_outdated_devices])
    listed("Your devices that cannot open this vault until they are updated:",
           _device_lines(overview))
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
        lines.append(f"WARNING: {_sole_holder_words(overview)} {_NO_RECOVERY_KEY}")
    listed("These vault recovery keys will be removed and will no longer open the vault:",
           [_recovery_key_name(entry) for entry in found.removed_recovery_keys])
    if found.makes_recovery_key:
        lines.append(
            "No recovery key opens the vault after this until a new one is made, with `servonaut vault escrow "
            f'setup --vault {terminal_safe(found.vault_id)} --label "Recovery key"`.')
    elif "sole_holder" not in found.warnings:
        lines.append(_IDENTITY_KEY_OPENS if overview.personal else _NO_RECOVERY_KEY)
    if overview.items_problem:
        lines.append(overview.items_problem)
    listed("This upgrade cannot be done now:", [StepRefused.texts[code] for code in found.blockers])
    return lines


def _with_you(result: Mapping[str, Any]) -> list[str]:
    """Who can open it, the reader as "you": somebody with a name keeps it."""
    own = _numbered(result.get("own_user_id") or 0, "")
    return ["you" if name == own else name for name in result["recipients"]]


def describe_done(result: Mapping[str, Any]) -> list[str]:
    """What an upgrade changed."""
    lines = [f"Upgraded {result['vault']} to the newer format (key version {result['version']}).",
             f"Can open it: {_some(_with_you(result))}."]
    for key, title in (
        ("lost_access", "Lost access"),
        ("update_needed", "Have to update Servonaut"),
        ("own_devices_to_update", "Your devices to update"),
    ):
        if result.get(key):
            lines.append(f"{title}: {_some(result[key])}.")
    removed = result.get("removed_recovery_keys")
    if removed:
        then = "" if result.get("personal") else " No vault recovery key can open it now."
        lines.append(f"Removed vault recovery keys, which open this vault no longer: {_some(removed)}.{then}")
    if result.get("personal"):
        lines.append(_IDENTITY_KEY_OPENS)
    elif not removed:
        lines.append("No vault recovery key can open it.")
    if gone := no_longer_listed_sentence(result.get("no_longer_listed")):
        lines.append(gone)
    for key in ("reported_items_note", "earlier_change", "state_note"):
        if result.get(key):
            lines.append(str(result[key]))
    return lines
