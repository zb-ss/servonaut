"""Whether a vault this user holds no key for can still be opened by anything.

Pure functions and records over what the service sends and the identity status
of ``VaultCommandService.status``: no requests and no local changes. The service
field and capability names are each read in one function here.
"""
from __future__ import annotations

import base64
import binascii
import re
import unicodedata
import uuid
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from typing import Any, Optional

from servonaut.services.format2_switch import Format2Switch

from .app_update import NEEDS_UPDATE, asks_wrongly, needs_app_update
from .display import terminal_safe

# Who can still open the vault, the most useful answer first. A personal vault
# only knows ``escrow`` and ``locked_out``.
ANOTHER_ADMIN = "another_admin"
ESCROW = "escrow"
OWNER_ESCROW = "owner_escrow"
HELD_BY_MEMBER = "held_by_member"
LOCKED_OUT = "locked_out"
VIA_OWNER = "via_owner"
_STATES = frozenset({ANOTHER_ADMIN, ESCROW, OWNER_ESCROW, HELD_BY_MEMBER, LOCKED_OUT, VIA_OWNER})
_PERSONAL_STATES = frozenset({ESCROW, LOCKED_OUT})
# The roles the service tells who can still open a team vault.
_MANAGER_ROLES = frozenset({"owner", "admin"})
_WAITING_ROLES = frozenset({"owner", "admin", "member"})
# A key holder with this roster status cannot simply be made an admin.
_SUPPORT_STATUS = "identity_compromised"
# What the preview of a removal may say stands in its way.
STILL_OPENABLE = "vault_still_openable"
RECOVERY_KEY_EXISTS = "recovery_key_exists"
_BLOCKERS = frozenset({None, STILL_OPENABLE, RECOVERY_KEY_EXISTS})
_FINGERPRINT = re.compile(r"SHA256:[A-Za-z0-9+/=]{1,64}")
# Typed instead of a name that cannot be typed back exactly.
CONFIRM_PHRASE = "START OVER"
_MAX_TYPED_NAME = 64
# Printable characters that show as empty space.
_BLANK_LOOKALIKES = frozenset("\u115f\u1160\u2800\u3164\uffa0")
_ANSWER_WORDS = frozenset({"y", "yes", "n", "no"})


@dataclass(frozen=True)
class AccessRecovery:
    """What the service says can still open a vault the caller has no grant for."""

    state: str
    escrow_ids: tuple[str, ...] = ()
    member_user_ids: tuple[int, ...] = ()


@dataclass(frozen=True)
class Offer:
    """Whether the vault may be replaced by an empty one, and why not."""

    # "start_over", "needs_lost_statement" or "not_offered".
    kind: str
    reason: Optional[str] = None


def parse_access_recovery(value: object) -> Optional[AccessRecovery]:
    """The service's ``access_recovery``; ``None`` when it is missing, unknown or malformed."""
    if not isinstance(value, Mapping):
        return None
    state = value.get("state")
    if not isinstance(state, str) or state not in _STATES:
        return None
    escrow_ids = value.get("escrow_ids", [])
    member_ids = value.get("member_user_ids", [])
    if not isinstance(escrow_ids, list) or not all(_is_uuid(item) for item in escrow_ids):
        return None
    if not isinstance(member_ids, list) or not all(_is_user_id(item) for item in member_ids):
        return None
    return AccessRecovery(state, tuple(escrow_ids), tuple(member_ids))


def _is_uuid(value: object) -> bool:
    if not isinstance(value, str):
        return False
    try:
        uuid.UUID(value)
    except ValueError:
        return False
    return True


def _is_user_id(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 1


def can_discard(vault: Mapping[str, Any]) -> bool:
    """Whether this service announces that it can remove the vault."""
    capabilities = vault.get("capabilities")
    return isinstance(capabilities, list) and "discard_vault" in capabilities


def held_ssh_keys(items_by_type: Mapping[str, int]) -> bool:
    """Whether a vault with these items held keys whose public half servers may still accept."""
    return any(items_by_type.get(item_type) for item_type in ("ssh_key", "break_glass"))


def shows_newer_format(vault: Mapping[str, Any]) -> bool:
    """Whether the answer, a list row included, is of a vault of the newer format."""
    versions = vault.get("versions")
    return vault.get("format", 1) != 1 or (isinstance(versions, list) and any(
        isinstance(row, Mapping) and row.get("key_commitment") is not None for row in versions))


def is_closed(vault: Mapping[str, Any], switch: Optional[Format2Switch] = None) -> bool:
    """Whether this user cannot open *vault*.

    A personal vault can carry a grant and still be closed: the service sets
    ``access_recovery`` when an earlier identity signed the current version.
    Of a personal vault of the newer format that this app reads, that word is
    not taken: only a missing grant closes it here, and reading it says the rest.
    """
    if vault.get("my_grant") is None:
        return True
    if vault.get("kind") != "personal" or vault.get("access_recovery") is None:
        return False
    return not shows_newer_format(vault) or needs_app_update(vault, switch)


def is_closed_personal(vault: Mapping[str, Any], switch: Optional[Format2Switch] = None) -> bool:
    """Whether *vault* is a personal vault that nothing may pick or work on."""
    return vault.get("kind") == "personal" and is_closed(vault, switch)


def key_change_out_of_reach(vault: Mapping[str, Any], switch: Optional[Format2Switch] = None) -> bool:
    """Whether changing the key of *vault* is no step for this user yet: getting access comes first."""
    return is_closed(vault, switch) and (vault.get("kind") == "personal" or vault.get("my_role") in _MANAGER_ROLES)


def offer(
    vault: Mapping[str, Any], status: Mapping[str, Any], switch: Optional[Format2Switch] = None,
) -> Offer:
    """Whether starting over may be offered for *vault*; anything unclear means no."""
    reason = _refusal(vault, status, switch)
    if reason is not None:
        return Offer("not_offered", reason)
    return _what_is_offered(vault)


def offer_after_reading(vault: Mapping[str, Any], status: Mapping[str, Any]) -> Offer:
    """:func:`offer` for a vault this computer has just checked that it cannot open."""
    reason = _removal_refusal(vault, status)
    if reason is not None:
        return Offer("not_offered", reason)
    return _what_is_offered(vault)


def _what_is_offered(vault: Mapping[str, Any]) -> Offer:
    if personal_state(vault) == ESCROW:
        return Offer("needs_lost_statement")
    return Offer("start_over")


def personal_state(vault: Mapping[str, Any]) -> Optional[str]:
    """``escrow`` or ``locked_out`` for a personal vault; ``None`` when the service does not say."""
    recovery = parse_access_recovery(vault.get("access_recovery"))
    if recovery is None or recovery.state not in _PERSONAL_STATES:
        return None
    return recovery.state


def only_recovery_key_opens(vault: Mapping[str, Any], switch: Optional[Format2Switch] = None) -> bool:
    """Whether the service says that a recovery key is all that still opens *vault* for its owner."""
    recovery = parse_access_recovery(vault.get("access_recovery"))
    return recovery is not None and recovery.state == ESCROW and is_closed(vault, switch)


def team_state(vault: Mapping[str, Any]) -> Optional[str]:
    """What an owner or admin is told can still open a team vault they hold no key for."""
    recovery = parse_access_recovery(vault.get("access_recovery"))
    role = vault.get("my_role")
    if recovery is None or role not in _MANAGER_ROLES:
        return None
    # An owner is never sent to the owner.
    if recovery.state in {OWNER_ESCROW, VIA_OWNER} and role == "owner":
        return None
    return recovery.state


def needs_holder_names(vault: Mapping[str, Any]) -> bool:
    """Whether explaining *vault* takes member names, which only the single vault carries."""
    return (
        vault.get("kind") == "team" and vault.get("my_grant") is None
        and not vault.get("roster") and team_state(vault) == HELD_BY_MEMBER
    )


def _refusal(
    vault: Mapping[str, Any], status: Mapping[str, Any], switch: Optional[Format2Switch],
) -> Optional[str]:
    if vault.get("kind") != "personal":
        return "not_personal"
    # A newer Servonaut can still open it: it is never removed from here.
    if needs_app_update(vault, switch):
        return NEEDS_UPDATE
    if not is_closed(vault, switch):
        return "has_grant"
    return _removal_refusal(vault, status)


def _removal_refusal(vault: Mapping[str, Any], status: Mapping[str, Any]) -> Optional[str]:
    if personal_state(vault) is None:
        return "state_unknown"
    identity_reason = _identity_refusal(status)
    if identity_reason is not None:
        return identity_reason
    return None if can_discard(vault) else "capability_missing"


def _identity_refusal(status: Mapping[str, Any]) -> Optional[str]:
    remote = status.get("remote") if isinstance(status, Mapping) else None
    if not isinstance(remote, Mapping):
        return "identity_not_ready"
    if remote.get("pending_reset") is not None:
        return "reset_pending"
    identity = remote.get("identity")
    confirmed = isinstance(identity, Mapping) and identity.get("trust_status") == "confirmed"
    return None if confirmed and status.get("local_identity") else "identity_not_ready"


def vault_state(
    vault: Mapping[str, Any], switch: Optional[Format2Switch] = None, *, faults: bool = False,
) -> str:
    """One word code for whether this user can open *vault*.

    ``open``, ``cannot_open``, ``recovery_key``, ``held_by_member``,
    ``waiting``, ``no_access`` or ``needs_update``; with *faults* also
    ``service_fault``, for a caller that has a word for it.
    """
    if faults and asks_wrongly(vault, switch):
        return "service_fault"
    if needs_app_update(vault, switch):
        return NEEDS_UPDATE
    if not is_closed(vault, switch):
        return "open"
    if vault.get("kind") == "personal":
        # Its recovery key cannot open it yet.
        return "cannot_open"
    words = {
        LOCKED_OUT: "cannot_open", ESCROW: "recovery_key", OWNER_ESCROW: "recovery_key",
        HELD_BY_MEMBER: "held_by_member", VIA_OWNER: "cannot_open",
    }
    word = words.get(team_state(vault) or "")
    if word is not None:
        return word
    return "waiting" if vault.get("my_role") in _WAITING_ROLES else "no_access"


def holder_names(vault: Mapping[str, Any]) -> list[Optional[str]]:
    """The members who still hold the vault's key, by name from its roster.

    ``None`` stands for a member the roster does not name. Members who need
    support are left out while somebody else holds the key. The names come from
    the service: escape them before showing them.
    """
    holders = _holders(vault)
    usable = [entry for entry in holders if not _needs_support(entry)]
    return [_member_name(entry) for entry in usable or holders]


def holders_need_support(vault: Mapping[str, Any]) -> bool:
    """Whether every listed key holder is one that support has to help with."""
    holders = _holders(vault)
    return bool(holders) and all(_needs_support(entry) for entry in holders)


def _holders(vault: Mapping[str, Any]) -> list[Optional[Mapping[str, Any]]]:
    """The roster entry of each member named as a key holder; ``None`` without one."""
    recovery = parse_access_recovery(vault.get("access_recovery"))
    if recovery is None:
        return []
    roster = vault.get("roster")
    entries = {
        entry["user_id"]: entry
        for entry in (roster if isinstance(roster, list) else [])
        if isinstance(entry, Mapping) and _is_user_id(entry.get("user_id"))
    }
    return [entries.get(user_id) for user_id in recovery.member_user_ids]


def _needs_support(entry: Optional[Mapping[str, Any]]) -> bool:
    return entry is not None and entry.get("status") == _SUPPORT_STATUS


def _member_name(entry: Optional[Mapping[str, Any]]) -> Optional[str]:
    for key in ("display_name", "name", "email"):
        value = entry.get(key) if entry is not None else None
        if isinstance(value, str) and value.strip():
            return value
    return None


# -- removing a personal vault and starting over ------------------------------


class UnreadableAnswer(ValueError):
    """The service's answer about a removal is not what it has to be; nothing is guessed."""


@dataclass(frozen=True)
class RemovalCounts:
    """What a removal takes, or took, with the vault."""

    items: int
    credential_bindings: int
    open_exposures: int
    config_snapshots: int
    memory_key_retired: bool


@dataclass(frozen=True)
class DiscardPreview:
    """``GET …/discard``: what a removal would take now, and what stands in its way."""

    vault_id: str
    version: int
    record_hash: str
    blocked_by: Optional[str]
    escrow_ids: tuple[str, ...]
    mfa_required: bool
    would_remove: RemovalCounts
    items_by_type: Mapping[str, int]
    ssh_key_fingerprints: tuple[str, ...]


def parse_preview(data: object, vault_id: str) -> DiscardPreview:
    """The preview for *vault_id*, read strictly."""
    body = _own_answer(data, vault_id)
    version, record_hash = body.get("version"), body.get("record_hash")
    _require(_is_count(version) and version >= 1 and _is_hash(record_hash))
    blocked_by = body.get("blocked_by", "")
    _require(blocked_by is None or (isinstance(blocked_by, str) and blocked_by in _BLOCKERS))
    escrow_ids, mfa = body.get("escrow_ids"), body.get("mfa_required")
    _require(isinstance(escrow_ids, list) and all(_is_uuid(item) for item in escrow_ids))
    _require(isinstance(mfa, bool))
    by_type, fingerprints = body.get("items_by_type"), body.get("ssh_key_fingerprints")
    _require(isinstance(by_type, Mapping) and all(
        isinstance(key, str) and _is_count(value) for key, value in by_type.items()))
    _require(isinstance(fingerprints, list) and all(
        isinstance(value, str) and _FINGERPRINT.fullmatch(value) for value in fingerprints))
    return DiscardPreview(
        vault_id, version, record_hash, blocked_by, tuple(escrow_ids), mfa,
        _counts(body.get("would_remove")), dict(by_type), tuple(fingerprints),
    )


def parse_removed(data: object, vault_id: str) -> RemovalCounts:
    """The counts of a successful removal of *vault_id*."""
    body = _own_answer(data, vault_id)
    _require(body.get("discarded") is True)
    return _counts(body.get("removed"))


def _require(condition: object) -> None:
    if not condition:
        raise UnreadableAnswer("the service's answer about the vault could not be read")


def _own_answer(data: object, vault_id: str) -> Mapping[str, Any]:
    _require(isinstance(data, Mapping) and data.get("vault_id") == vault_id)
    return data


def _is_count(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _is_hash(value: object) -> bool:
    if not isinstance(value, str):
        return False
    try:
        return len(base64.b64decode(value, validate=True)) == 32
    except (binascii.Error, ValueError):
        return False


def _counts(value: object) -> RemovalCounts:
    _require(isinstance(value, Mapping))
    numbers = [value.get(name) for name in ("items", "credential_bindings", "open_exposures", "config_snapshots")]
    retired = value.get("memory_key_retired")
    _require(all(_is_count(number) for number in numbers) and isinstance(retired, bool))
    return RemovalCounts(*numbers, retired)


def _can_be_typed_as_seen(name: str) -> bool:
    """Plain text whose every character is what it looks like, and no answer to a yes/no question."""
    return (
        name.isprintable() and unicodedata.normalize("NFKC", name) == name
        and not _BLANK_LOOKALIKES.intersection(name) and name.casefold() not in _ANSWER_WORDS
    )


def confirm_word(name: object) -> str:
    """What has to be typed to remove the vault called *name*."""
    typeable = (
        isinstance(name, str) and 0 < len(name) <= _MAX_TYPED_NAME
        and name == name.strip() and terminal_safe(name) == name
        and _can_be_typed_as_seen(name)
    )
    return name if typeable else CONFIRM_PHRASE


@dataclass(frozen=True)
class StartOverReview:
    """What the person reads before confirming. Names come from the service: escape them."""

    vault_id: str
    vault_name: str
    confirm_word: str
    version: int
    record_hash: str
    # What removing it gives up, each needing the person's statement:
    # "recovery_key" (one may exist), "recovered" (this identity holds a key it
    # cannot use yet). Empty when there is nothing to give up.
    give_up: tuple[str, ...]
    # A recent second factor is missing for the recovery-key statement.
    mfa_required: bool
    would_remove: RemovalCounts
    items_by_type: Mapping[str, int]
    ssh_key_fingerprints: tuple[str, ...]
    # The user's own servers whose key goes; ``None`` when they could not be read.
    servers: Optional[tuple[str, ...]]
    # The names do not add up to the service's count.
    servers_may_be_incomplete: bool
    # Labels of the vault's recovery keys: where a person may have kept one.
    recovery_key_labels: tuple[str, ...]
    can_create_new_vault: bool
    # When a request to remove it was sent that got no answer and may still be
    # carried out (seconds since 1970); None when there is none.
    earlier_request_unanswered: Optional[int]
    # The rest is of a vault of the newer format, which this computer cannot check.
    newer: bool = False
    # Each asked about by itself: ``(id, public key, label)``.
    recovery_keys: tuple[tuple[str, str, str], ...] = ()
    # A recovery was started on this computer and its result is not known.
    recovery_started: bool = False
    # Why no new vault can follow, beside the plan: ``identity_exposed`` or ``newer_unavailable``.
    new_vault_blocker: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        newer = data.pop("newer")
        for name in ("recovery_keys", "recovery_started", "new_vault_blocker"):
            data.pop(name)
        if newer:
            data["checked"] = False
        return data


@dataclass(frozen=True)
class StartOverConfirmation:
    """The person's own answers to a review, and what that review showed.

    Only ``lost_keys`` has a default, and it stands for no answer at all.
    """

    vault_id: str
    version: int
    record_hash: str
    would_remove: RemovalCounts
    items_by_type: Mapping[str, int]
    ssh_key_fingerprints: tuple[str, ...]
    give_up: tuple[str, ...]
    recovery_key_labels: tuple[str, ...]
    typed_name: str
    # "I give it up": everything the review's ``give_up`` names.
    gives_up: bool
    create_new_vault: bool
    # The keys of ``StartOverReview.recovery_keys`` the person answered they no longer have.
    lost_keys: tuple[tuple[str, str, str], ...] = ()


@dataclass(frozen=True)
class StartOverResult:
    """The old vault is gone; what was taken with it and whether there is a new one."""

    vault_id: str
    # "removed", or "already_removed" when an earlier run or another computer did it.
    outcome: str
    # ``None`` when the service's answer did not arrive.
    removed: Optional[RemovalCounts]
    # "created", "not_asked", "not_in_plan", "failed", "identity_reported" (the
    # vault identity was reported meanwhile, so another try cannot help), or
    # "exists": another personal vault was made meanwhile, named below.
    new_vault: str
    new_vault_id: Optional[str] = None
    new_vault_error: Optional[str] = None
    new_vault_name: Optional[str] = None
    new_vault_closed: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
