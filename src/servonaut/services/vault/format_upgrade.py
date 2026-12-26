"""Upgrading a vault to the second format: what a person is told and agrees to.

The review is built from verified records and pinned people only.  What the
service says about an upgrade is a hint: where it differs, that is said, and it
can only make the answer stricter.  A yes belongs to exactly one review.
Nothing is sent or stored here.
"""

from __future__ import annotations

import enum
from collections.abc import Collection, Iterable, Mapping
from dataclasses import InitVar, dataclass
from typing import Any

from . import hybrid_kem
from .chain import (
    FORMAT_ONE,
    FORMAT_TWO,
    Checked,
    OwnIdentity,
    TrustedIdentity,
    VaultRefused,
    VerifiedChain,
    VerifiedRecoveryKey,
)
from .identity_keys import OwnRecord, PeerKeys, PeerState

_MEMBER_ROLES = frozenset({"member", "admin", "owner"})
_MANAGER_ROLES = frozenset({"admin", "owner"})
_NAMED_SECRET, _EMERGENCY_KEY = "secret", "break_glass"


class StepRefused(VaultRefused):
    """A step of an upgrade or a recovery that must not happen."""

    contradictions = frozenset({"older_format"})

    texts = {
        "already_upgraded": "this vault has the newer format already",
        "upgrades_unavailable": "this service does not offer the upgrade",
        "cannot_upgrade": "only an owner or admin can upgrade this vault",
        "kem_unavailable": "this install cannot use the newer keys",
        "own_keys_missing": "your keys are not published yet",
        "identity_exposed": "your identity was handed over without the newer protection; make a new identity first",
        "recovery_key_owner_only": "this vault has a recovery key, so only its owner can upgrade it",
        "review_changed": "something changed since you looked at it; review the upgrade again",
        "review_blocked": "this upgrade cannot be done now",
        "older_format": "this vault has the newer format; nothing of the older one is used for it",
        "not_checked": "this value was not checked",
        "update_needed": "update the app before changing this vault",
    }

    def __init__(self, code: str) -> None:
        self.code = code
        self.identity_id = None
        Exception.__init__(self, self.texts[code])


def _require(condition: object, code: str) -> None:
    if not condition:
        raise StepRefused(code)


_CHECKED = object()


@dataclass(frozen=True)
class Person:
    """One person of the vault's roster, after their identity and keys were checked.

    *keys* comes from :func:`.identity_keys.peer_keys`; *problem* is the code it
    refused with.  Both are ``None`` for a person who has no identity yet.
    """

    user_id: int
    role: str
    keys: PeerKeys | None = None
    problem: str | None = None
    awaiting_approval: bool = False
    grantable: bool = True


@dataclass(frozen=True)
class Caller:
    me: OwnIdentity
    role: str
    own_record: OwnRecord
    exposed: bool


@dataclass(frozen=True)
class Recipient:
    user_id: int
    role: str
    identity: TrustedIdentity


@dataclass(frozen=True)
class RemovedRecoveryKey:
    escrow_id: str
    #: ``None`` if its record could not be verified.
    label: str | None


@dataclass(frozen=True)
class UpgradeReview(Checked):
    """What happens if this vault is upgraded now.  User ids, never names."""

    vault_id: str
    version: int
    record_hash: bytes
    #: Who can open the vault afterwards, the caller included.
    recipients: tuple[Recipient, ...]
    without_keys: tuple[int, ...]
    #: ``(user id, refusal code)`` of people whose keys cannot be used.
    unusable_keys: tuple[tuple[int, str], ...]
    awaiting_approval: tuple[int, ...]
    not_grantable: tuple[int, ...]
    own_devices_outdated: tuple[str, ...]
    members_with_outdated_devices: tuple[int, ...]
    named_secrets: int
    emergency_keys: int
    removed_recovery_keys: tuple[RemovedRecoveryKey, ...]
    #: Whether this computer registers a new recovery key right afterwards.
    makes_recovery_key: bool
    blockers: tuple[str, ...]
    warnings: tuple[str, ...]
    token: InitVar[object] = None

    def __post_init__(self, token: object) -> None:
        _require(token is _CHECKED, "not_checked")


@dataclass(frozen=True)
class Consent(Checked):
    """A person's yes to one review."""

    review: UpgradeReview
    token: InitVar[object] = None

    def __post_init__(self, token: object) -> None:
        _require(token is _CHECKED, "not_checked")


def _ids(hint: Mapping[str, Any], name: str, kind: type) -> set | None:
    """A list of the service's hint; ``None`` if it says that it does not know."""
    value = hint.get(name)
    if value is None:
        return None
    if not isinstance(value, list):
        return set()
    return {entry for entry in value if type(entry) is kind}


def _sort_people(people: Iterable[Person], me: OwnIdentity) -> tuple:
    """Who gets the new key, and why the others do not."""
    recipients: list[Recipient] = []
    without, unusable, waiting, barred = [], [], [], []
    seen: set[int] = set()
    for person in people:
        _require(isinstance(person, Person) and person.user_id not in seen, "not_checked")
        seen.add(person.user_id)
        if person.role not in _MEMBER_ROLES or person.user_id == me.user_id:
            continue
        if person.problem is not None:
            unusable.append((person.user_id, person.problem))
        elif not person.grantable:
            barred.append(person.user_id)
        elif person.awaiting_approval:
            waiting.append(person.user_id)
        elif person.keys is None:
            continue  # no identity yet: there is nothing they could lose
        elif person.keys.state is PeerState.NO_KEYS:
            without.append(person.user_id)
        else:
            identity = person.keys.identity
            _require(identity.user_id == person.user_id and identity.has_keys, "not_checked")
            recipients.append(Recipient(person.user_id, person.role, identity))
    recipients.sort(key=lambda entry: entry.user_id)
    return recipients, *(tuple(sorted(group)) for group in (without, unusable, waiting, barred))


def review_upgrade(
    chain: VerifiedChain,
    *,
    caller: Caller,
    people: Iterable[Person],
    item_types: Iterable[str],
    listed_recovery_keys: Collection[str],
    verified_recovery_keys: Iterable[VerifiedRecoveryKey] = (),
    own_devices_outdated: Collection[str] = (),
    service_hint: Any = None,
) -> UpgradeReview:
    """Everything a person has to know before an upgrade.

    *listed_recovery_keys* are the ids the vault object lists, all of which the
    upgrade removes; *item_types* the types of the live items, from a list whose
    signatures were checked.  *service_hint* is the vault's ``format_upgrade``.
    """
    _require(isinstance(chain, VerifiedChain) and isinstance(caller, Caller), "not_checked")
    me = caller.me
    hint = service_hint if isinstance(service_hint, Mapping) else {}
    recipients, without, unusable, waiting, barred = _sort_people(people, me)
    if caller.own_record is OwnRecord.PUBLISHED and caller.exposed is False and hybrid_kem.is_usable():
        recipients = sorted(
            [*recipients, Recipient(me.user_id, caller.role, me.with_keys)], key=lambda entry: entry.user_id
        )
    types = list(item_types)
    secrets, emergency = types.count(_NAMED_SECRET), types.count(_EMERGENCY_KEY)
    labels = {key.escrow_id: key.label for key in verified_recovery_keys
              if key.vault_id == chain.vault_id and key.format == FORMAT_ONE}
    removed = tuple(RemovedRecoveryKey(escrow_id, labels.get(escrow_id))
                    for escrow_id in sorted(set(listed_recovery_keys)))
    hinted_keys = _ids(hint, "format1_escrow_ids", str)
    if hinted_keys:
        known = {entry.escrow_id for entry in removed}
        removed += tuple(RemovedRecoveryKey(escrow_id, None) for escrow_id in sorted(hinted_keys - known))
    hinted_devices = _ids(hint, "own_devices_outdated", str) or set()
    outdated = tuple(sorted(set(own_devices_outdated) | hinted_devices))
    member_devices = tuple(sorted(_ids(hint, "members_with_outdated_devices", int) or set()))

    others = [entry for entry in recipients if entry.user_id != me.user_id]
    found_sole = not any(entry.role in _MANAGER_ROLES for entry in others)
    sole = found_sole or hint.get("sole_holder_after_upgrade") is True
    blockers = _blockers(chain, caller, hint, removed)
    differs = _differs(hint, without, listed_recovery_keys, secrets, emergency, found_sole, own_devices_outdated)
    warnings = tuple(code for code, applies in (
        ("members_without_keys", without),
        ("members_keys_unusable", unusable),
        ("members_awaiting_approval", waiting),
        ("members_not_grantable", barred),
        ("own_devices_outdated", outdated),
        ("members_devices_outdated", member_devices),
        ("holds_secrets_or_emergency_keys", secrets or emergency),
        ("sole_holder", sole),
        ("recovery_keys_removed", removed),
        ("service_differs", differs),
    ) if applies)
    head = chain.head
    return UpgradeReview(
        chain.vault_id, head.version, head.record_hash, tuple(recipients), without, unusable, waiting,
        barred, outdated, member_devices, secrets, emergency, removed,
        bool(removed) and caller.role == "owner", blockers, warnings, _CHECKED,
    )


def _blockers(
    chain: VerifiedChain, caller: Caller, hint: Mapping[str, Any], removed: tuple
) -> tuple[str, ...]:
    if chain.head.personal:
        _require(chain.scope == f"user:{caller.me.user_id}", "not_checked")
    return tuple(code for code, applies in (
        ("already_upgraded", chain.format != FORMAT_ONE or chain.update_needed),
        ("upgrades_unavailable", hint.get("enabled") is not True),
        ("cannot_upgrade", caller.role not in _MANAGER_ROLES),
        ("kem_unavailable", not hybrid_kem.is_usable()),
        ("own_keys_missing", caller.own_record is not OwnRecord.PUBLISHED),
        ("identity_exposed", caller.exposed is not False),
        ("recovery_key_owner_only", removed and caller.role != "owner"),
    ) if applies)


def _differs(
    hint: Mapping[str, Any], without: tuple, listed: Collection[str], secrets: int, emergency: int,
    sole: bool, outdated: Collection[str],
) -> bool:
    """Whether the service says something else than the verified facts.  Unknown is not a difference."""
    said_without = _ids(hint, "members_without_keys", int)
    said_keys = _ids(hint, "format1_escrow_ids", str)
    said_own = _ids(hint, "own_devices_outdated", str)
    pairs = (
        (said_without, set(without)),
        (said_keys, set(listed)),
        (said_own, set(outdated)),
        (hint.get("named_secrets"), secrets),
        (hint.get("break_glass_keys"), emergency),
        (hint.get("sole_holder_after_upgrade"), sole),
    )
    return any(said is not None and said != found for said, found in pairs)


def agree(review: UpgradeReview) -> Consent:
    _require(isinstance(review, UpgradeReview), "not_checked")
    _require(not review.blockers, "review_blocked")
    return Consent(review, _CHECKED)


def require_consent(consent: Consent, review_now: UpgradeReview) -> None:
    """Right before the upgrade is sent: the yes must be to what is true now."""
    _require(isinstance(consent, Consent) and isinstance(review_now, UpgradeReview), "not_checked")
    _require(not review_now.blockers, "review_blocked")
    _require(consent.review == review_now, "review_changed")


def require_no_step_back(vault_format: int, value_format: int) -> None:
    """Nothing of an older format is made or used for a vault that has moved on."""
    _require(type(value_format) is int and value_format >= vault_format, "older_format")


class Owed(enum.Enum):
    NOTHING = "nothing"
    REGISTER = "register"
    #: Registered, but the current vault key was never given to it.
    GRANT = "grant"


def owed_recovery_key(
    chain: VerifiedChain,
    *,
    me: OwnIdentity,
    is_owner: bool,
    had_recovery_key: bool | None,
    verified_recovery_keys: Iterable[VerifiedRecoveryKey],
    granted: Collection[str] | None = None,
) -> Owed:
    """What an upgraded vault still owes its owner; asked at every opening.

    *had_recovery_key* is what this computer noted at the upgrade, ``None`` on a
    computer that did not see it, which asks too.  *granted* are the ids the
    service accepted a grant for, if known.
    """
    _require(isinstance(chain, VerifiedChain) and isinstance(me, OwnIdentity), "not_checked")
    upgraded = chain.format >= FORMAT_TWO and any(version.format == FORMAT_ONE for version in chain.versions)
    if not upgraded or is_owner is not True or had_recovery_key is False:
        return Owed.NOTHING
    mine = [key.escrow_id for key in verified_recovery_keys
            if key.vault_id == chain.vault_id and key.format == FORMAT_TWO
            and key.owner_identity_id == me.identity_id]
    if not mine:
        return Owed.REGISTER
    if granted is not None and not any(escrow_id in granted for escrow_id in mine):
        return Owed.GRANT
    return Owed.NOTHING
