"""Verified Team Vault key rotation and exposure resolution."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
import secrets
import time
from collections.abc import Awaitable, Callable, Collection, Mapping, Sequence
from typing import Any
from urllib.parse import urlencode

from servonaut.services.api_client import APIError
from servonaut.services.retry_after import is_rate_limited, retry_after_seconds

from . import crypto, first_recipients, key_change_items, key_holders, recovery_key_admin, rotation2
from . import left_out as left_out_holders
from .identity_approval import (
    Shown,
    approval_body,
    approve_if_accepted,
    given_already,
    keeping_a_no,
    send_approval,
)
from .identity_map import identities_of
from .display import (
    UNKNOWN_STATUS_REASON,
    UNLISTED_IDENTITY_REASON,
    command_word,
    key_change_not_allowed,
    may_change_vault_key,
    own_identity_reported,
    terminal_safe,
)
from .change_record import ChangeRecord, KeyChange
from .errors import (
    CONTACT_URL, KEY_CHANGED, add_done_before, done_before, key_change_of, note_key_change, say_key_changed,
    vault_failure_reason,
)
from .grant_processor import ACCESS_STATUSES, NO_ACCESS_STATUSES, Approval
from .reported_holder import (
    approval_stands,
    others_wait_sentence,
    reported_identity_ids,
    saved_under,
    saved_under_sentence,
)
from .items import APP_KEY_TYPES
from .key_change_questions import KeyChangeAnswer, about_recovery_key, answer_of
from .held_back import NOT_ELIGIBLE, REPORTED, UNCONFIRMED, held_back, holds_key
from .recovery_key_v2 import RecoveryKeyQuestion
from .recovery_keys import keys_of_reported_identities, recovery_key_grant, signature_valid
from .state_note import disk_failed, not_noted
from .format2_state import clearly_refused
from .removed_keys import (
    RecoveryKeyAnswer, Revocation, describe, excluded_ids, listed_twice, live_keys, may_remove, quoted_label,
    remove_command, returned_keys, revocation, still_listed, unreadable_sentence,
)
from .roster_pins import decode_b64
from .team_vault_client import (
    TeamVaultClient,
    VaultChangedMeanwhileError,
    VaultItemNotTrustedError,
    VaultItemSignerNotApproved,
    VaultKeyChangeSuperseded,
    VaultRotationBlockedError,
    VaultStateError,
    _uuid,
    current_identity,
    identity_encryption_public,
    identity_signing_seed,
    is_personal_scope,
    require_current_grant,
)

logger = logging.getLogger(__name__)


# A list row that carries all of these (and public_fingerprint, which may be null) can be checked as it is.
_SIGNED_ROW_FIELDS = (
    "nonce", "content_signature", "ciphertext_sha256", "wrapped_item_key", "wrap_signature", "type", "key_version",
    "author_identity_id", "wrapper_identity_id", "revision",
)
_UNREADABLE_LIST = (
    "Key rotation did not run: the vault's item list has an entry this computer cannot read. "
    "Nothing was changed. Please send this message with Report a bug."
)
_NOT_VERIFIED = "Key rotation did not run: vault item {item} could not be verified on this computer. Nothing was changed."
# The service's refusals of a rotation whose inputs are no longer current.
_CHANGED_CODES = frozenset({"item_set_changed", "version_conflict", "concurrent_change"})
_ASK_TEAM = " Ask your team who saved it."
_REMOVE = (
    " If nobody needs it, remove it with `servonaut vault delete {item} --vault {vault} --unverified`, "
    "then rotate again."
)
_REPORT = " Please send this message with Report a bug."
_OLDER_COPY = (
    " The service answered with an older copy of it. Try again later; if it stays, please send this message "
    "with Report a bug."
)
_NAME_MAX = 80
# A vault holds at most 2,000 items and the service allows 300 reads a minute,
# so one rotation never needs more waiting than this in total.
_READ_WAIT_BUDGET_SECONDS = 420.0
_MIN_READ_WAIT_SECONDS = 1.0
_DEFAULT_READ_WAIT_SECONDS = 15.0
# The largest item list a rotation reads: a vault holds at most 2,000 live items,
# and ten times that many rows leaves room for deleted ones.
_MAX_LIVE_ITEMS = 2000
_MAX_LISTED_ROWS = 20_000
# A refusal whose inputs did not change is repeated this long without fetching the items again.
_REFUSAL_SECONDS = 3600.0


class _ReadWaits:
    """The time one rotation may spend waiting on the service's read limit."""

    def __init__(self) -> None:
        self._left = _READ_WAIT_BUDGET_SECONDS

    async def read(self, call: Callable[[], Awaitable[dict[str, Any]]]) -> dict[str, Any]:
        while True:
            try:
                return await call()
            except Exception as exc:
                if not is_rate_limited(exc):
                    raise
                asked = retry_after_seconds(exc)
                wait = max(_DEFAULT_READ_WAIT_SECONDS if asked is None else asked, _MIN_READ_WAIT_SECONDS)
                if wait > self._left:
                    raise
            self._left -= wait
            await asyncio.sleep(wait)


def _changed_meanwhile(exc: Exception) -> bool:
    return isinstance(exc, VaultChangedMeanwhileError) or getattr(exc, "code", None) in _CHANGED_CODES


def listed_member_name(vault: Mapping[str, Any], identity: Mapping[str, Any]) -> str | None:
    """The roster's name for an identity's user, safe to show; None when it has none."""
    for entry in vault.get("roster", []):
        if isinstance(entry, Mapping) and entry.get("user_id") == identity.get("user_id"):
            name = entry.get("display_name") or entry.get("name")
            if name:
                return terminal_safe(name)[:_NAME_MAX]
    return None


def _twice_ahead(first: BaseException, second: BaseException) -> str | None:
    """Names the item an attempt found listed with a newer vault key than the vault."""
    named, other = (second, first) if getattr(second, "ahead", False) else (first, second)
    if not getattr(named, "ahead", False):
        return None
    twice = getattr(other, "ahead", False) and other.item_id == named.item_id
    said = f"The vault key was not changed: {key_change_items.ahead_of_the_vault(named.item_id, twice=twice)}"
    if twice:
        return said
    if not getattr(other, "ahead", False):
        return f"{said} The other attempt found that the vault had changed."
    return f"{said} The other attempt found the same of item {terminal_safe(other.item_id)}."


def _twice_differed(exc: BaseException) -> str | None:
    """Names the item when a second read of the vault differed about it too; no removal is advised."""
    if not getattr(exc, "differed", ""):
        return None
    return (
        f"The vault key was not changed: vault item {terminal_safe(exc.item_id)} could not be judged, because "
        f"{exc.differed} differed between two reads of the vault, twice. Look at the vault again; if this stays, "
        "send this message with Report a bug.")


def _in_team(vault: Mapping[str, Any], identity: Mapping[str, Any]) -> bool:
    return any(
        isinstance(entry, Mapping) and entry.get("user_id") == identity.get("user_id")
        for entry in vault.get("roster", [])
    )


def signer_advice(
    vaults: TeamVaultClient, vault: Mapping[str, Any], item_id: str, item: Mapping[str, Any]
) -> str | None:
    """How to approve the identity *item* waits for, safe to show; None when it waits for none."""
    identities = identities_of(vault, {})
    signers = (identities.get(str(item.get(field))) for field in ("author_identity_id", "wrapper_identity_id"))
    signer = next(
        (entry for entry in signers if isinstance(entry, Mapping) and vaults.is_untrusted_signer(vault, entry)), None,
    )
    if signer is None:
        return None
    name = listed_member_name(vault, signer) or "a member"
    if vaults.roster.other_holder(signer) is not None:
        return (
            f"vault item {item_id} was saved by {name}, whose vault identity is under an ID that this computer "
            "first saw for another identity. Compare its safety number, approve it with Process grants or "
            "`servonaut vault grants process`, then rotate again."
        )
    if vaults.roster.waits(signer):
        return (
            f"vault item {item_id} was saved by {name}, whose vault identity was registered again and is not "
            f"approved on this computer. Once {name} confirms that they did this, approve it with Process grants "
            "or `servonaut vault grants process`, then rotate again."
        )
    if str(signer.get("identity_id")) not in vaults._candidates(vault):
        return (
            f"vault item {item_id} was saved by {name}, whose new identity cannot be approved yet because "
            f"it is not confirmed. After {name} confirms it, approve its safety number with Process grants or "
            "`servonaut vault grants process`, then rotate again."
        )
    if signer.get("identity_id") in vaults._active_identity_ids(vault):
        return (
            f"vault item {item_id} was saved by {name}, whose new identity is not approved on this "
            "computer. Approve their new safety number with Process grants or "
            "`servonaut vault grants process`, then rotate again."
        )
    if not _in_team(vault, signer):
        return (
            f"vault item {item_id} was saved by somebody who is no longer in this team and whose identity this "
            "computer never approved. Approve that identity's safety number with Process grants or "
            "`servonaut vault grants process`, then rotate again."
        )
    return (
        f"vault item {item_id} was saved with an earlier identity of {name} that this computer never "
        "approved. Approve its safety number with Process grants or `servonaut vault grants process`, "
        "then rotate again."
    )


_REPORTED_KEY = (
    "It was registered with a vault identity that was reported as lost or stolen; the Servonaut service keeps "
    "such a key when it is older than the report."
)
_NEVER_APPROVED = (
    "It was registered with a vault identity that was reported as lost or stolen, and this computer never "
    "approved that identity."
)
_APPROVE_TO_KEEP = (
    "To keep the key, first approve that identity with Process grants or `servonaut vault grants process`, only "
    "if its safety number is confirmed over a channel you trust, then change the vault key again."
)
_CANNOT_APPROVE = "It cannot be approved: that member has to set up a new vault identity first."


class _NotDecided(VaultRotationBlockedError):
    """Nobody said what happens to a recovery key; asked again at the next change."""


def _is_current_owner(vault: Mapping[str, Any], identity_id: str) -> bool:
    return any(
        str((entry.get("identity") or {}).get("identity_id")) == identity_id
        for entry in vault.get("roster", []) if isinstance(entry, Mapping) and entry.get("role") == "owner")


def _reported_owner_refusal(is_current: bool, grantable: bool) -> str:
    """Why a key change stops at a recovery key of a reported identity nobody approved here."""
    if is_current and grantable:
        return (
            "Key rotation did not run: an escrow key belongs to a member whose new identity was reported "
            "as lost or stolen and is not approved on this computer. Approve it with Process grants or "
            "`servonaut vault grants process` only if that member confirms its safety number over a channel "
            "you trust, then rotate again."
        )
    if is_current:  # the service offers no approval for it
        return (
            "Key rotation did not run: an escrow key belongs to a member whose new identity was reported "
            "as lost or stolen and is not approved on this computer. It cannot be approved: that member "
            "has to set up a new vault identity first."
        )
    return (
        "Key rotation did not run: an escrow key belongs to an earlier identity of the vault owner that was "
        "reported as lost or stolen and is not approved on this computer. Approving it only lets the key "
        "change go through: compare its safety number and approve it with Process grants or "
        "`servonaut vault grants process`, then rotate again."
    )


def _live_rows(metadata: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The listed items to re-wrap, once each, after checking the fields a rotation relies on."""
    by_id: dict[str, dict[str, Any]] = {}
    for row in metadata:
        try:
            by_id.setdefault(_uuid(row.get("item_id"), "item_id"), row)
        except ValueError as exc:
            raise VaultRotationBlockedError(_UNREADABLE_LIST) from exc
    live = [row for row in by_id.values() if row.get("deleted") is not True]
    for row in live:
        numbers = (row.get("revision"), row.get("key_version"))
        if not isinstance(row.get("type"), str) or any(type(value) is not int or value < 1 for value in numbers):
            raise VaultRotationBlockedError(_UNREADABLE_LIST)
    return live

#: What to do about a member the service will not give the new vault key to, by its reason.
_COVERAGE = {
    "not_eligible": "a member may no longer receive the vault key. Try again.",
    "identity_mismatch": "a member's vault identity changed meanwhile. Try again.",
    "approval_required": (
        "a member's new identity is waiting for approval. Approve its safety number with "
        "`servonaut vault grants process`, then change the vault key again."
    ),
    "identity_unconfirmed": (
        "a member has not confirmed their vault identity yet. Ask them to confirm it, then try again."
    ),
    "identity_compromised": (
        "a member's vault identity is reported as compromised. They have to reset it first."
    ),
    "identity_keys_missing": (
        "a member's vault identity has no keys for this vault yet. Ask them to update Servonaut and open it, "
        "then try again."
    ),
}


def _holds_version(vault: Mapping[str, Any], version: int, public_key: bytes) -> bool:
    """Whether this verified read of the vault was made after the change to this very version."""
    listed = base64.b64encode(public_key).decode()
    return any(isinstance(row, Mapping) and row.get("version") == version and row.get("public_key") == listed
               for row in vault.get("versions") or ())


#: What this client adds to the answer to a key change, for its people and its own next steps.
_OWN_FINDINGS = frozenset({
    "earlier_change", "first_recipients", "no_longer_listed", "others_wait_note", "recovery_key_change_notes",
    "recovery_keys_line",
    "reported_items_note", "reported_recovery_keys", "state_note", "unnamed_holders_note", "vault",
})


def _add_left_out(
    result: dict[str, Any], vault: Mapping[str, Any], left_out: list[dict[str, Any]], *, newer_rule: bool,
) -> None:
    """Put who this app gave no key to into the answer's ``skipped``; only a list of the service's is read."""
    answered = result.get("skipped")
    if not isinstance(answered, list):
        result.pop("skipped", None)  # nothing that can be said
        if left_out:
            result["skipped"] = list(left_out)
    elif newer_rule:  # the service's rows, under the names of the verified list
        if answered or left_out:
            result["skipped"] = [*left_out_holders.answered_rows(answered, vault, left_out), *left_out]
    elif left_out:
        result["skipped"] = [*answered, *left_out]


def _coverage_refusal(vault: Mapping[str, Any], exc: APIError, *, reported: Collection[str] = ()) -> str | None:
    """What to say when the service finds the new key sealed to too few or the wrong ones; else None."""
    left_out = _recovery_keys_left_out(vault, exc, reported)
    if left_out is not None or exc.code != "grant_coverage":
        return left_out
    details = exc.details if isinstance(exc.details, Mapping) else {}
    if details.get("missing_self") is True:
        advice = (
            "the service does not take this computer's vault identity for yours. Run "
            "`servonaut vault status`, then try again."
        )
    else:
        reason = details.get("reason")
        advice = _COVERAGE.get(reason if isinstance(reason, str) else "",
                               "the service did not accept who receives the new key. Try again.")
    return f"The vault key was not changed: {advice}"


def _recovery_keys_left_out(
    vault: Mapping[str, Any], exc: APIError, reported: Collection[str] = (),
) -> str | None:
    """What to say when the service refuses a key change that leaves recovery keys out; else None."""
    details = exc.details if isinstance(exc.details, Mapping) else {}
    missing = details.get("missing_escrow_ids")
    if not isinstance(missing, list) or not missing:
        return None
    wanted = {str(item) for item in missing}
    refused = "The vault key was not changed: the new key has to be sealed to "
    rows = [row for row in live_keys(vault) if str(row.get("escrow_id")) in wanted]
    if len(rows) > 1 and any(str(row.get("owner_identity_id")) in reported for row in rows):
        # Removing one alone would be refused for the others: all are named at once.
        advice = (
            "Remove each with its command, which changes the vault key too: "
            + ", ".join(remove_command(vault, str(row.get("escrow_id"))) for row in rows) + "."
            if may_remove(vault) else "Ask the team's owner to remove them.")
        return f"{refused}{' and '.join(describe(row) for row in rows)} too, and this computer does not seal them. {advice}"
    for row in live_keys(vault):
        if str(row.get("escrow_id")) not in wanted:
            continue
        advice = (
            f"Remove it with {remove_command(vault, str(row.get('escrow_id')))}, which changes the vault key too."
            if may_remove(vault) else "Ask the team's owner to remove it."
        )
        return f"{refused}{describe(row)} too, and this computer does not seal it. {advice}"
    # A key this vault's list shows as removed, or not at all: no command here reaches it.
    return (
        f"{refused}a vault recovery key that its list does not show as usable. Nothing on this computer can "
        f"remove it; contact support at {CONTACT_URL}."
    )


def _id_and_key(row: Mapping[str, Any]) -> tuple[str, str]:
    return str(row.get("escrow_id")), str(row.get("enc_public_key"))


def after_removal(vault_id: str, removed: Sequence[str], exc: Exception | None) -> str:
    """Why the change stopped, and that the keys it was to leave out are removed already.

    *exc* is ``None`` where the person stopped it.
    """
    keys = " and ".join(removed)
    said = f"{keys[0].upper()}{keys[1:]} {'was' if len(removed) == 1 else 'were'} already removed"
    refused = isinstance(exc, VaultRotationBlockedError) or (
        isinstance(exc, APIError) and clearly_refused(exc.status, exc.code))
    if key_change_of(exc) is KeyChange.OVERTAKEN:  # nobody can tell which of the two came first
        them = "it" if len(removed) == 1 else "them"
        then = f"and that change may still have given {them} the vault key, so change it again"
    elif refused:
        then = "and the vault key still has to be changed"
    else:
        then = "and if the vault key was not changed, change it"
    reason = "" if exc is None else vault_failure_reason(exc).strip().rstrip(".")
    command = f"`servonaut vault rotate --vault {command_word(vault_id)}`"
    # Such a reason names its own first step; the key change alone would stop there again.
    run = "" if isinstance(exc, rotation2.OtherKeysNotRemovedError) else f": run {command}"
    return f"{reason[:1].upper()}{reason[1:]}{'. ' if reason else ''}{said}, {then}{run}."


def removed_and_changed(removed: Sequence[str]) -> str:
    """That the vault key was changed, and which recovery keys were removed before."""
    if not removed:
        return KEY_CHANGED
    keys = " and ".join(removed)
    was = "was" if len(removed) == 1 else "were"
    return f"{keys[0].upper()}{keys[1:]} {was} removed, and the vault key was changed."


class RotationService:
    """Rotate a vault once, preserving ciphertext and rewrapping only item keys."""

    def __init__(self, vaults: TeamVaultClient, items: Any, *, strict_verification: bool = False) -> None:
        self._vaults = vaults
        self._items = items
        self._strict = strict_verification
        # Per vault: digest of what decided a refusal, when it was made, its text and the item it named.
        self._refusals: dict[str, tuple[str, float, str, str | None]] = {}

    async def rotate(
        self, vault_id: str, *, approval: Approval | None = None, recovery_key: RecoveryKeyAnswer | None = None,
        ask: KeyChangeAnswer | None = None, typed: Mapping[str, bytes] | None = None, unattended: bool = False,
        turned_down: Mapping[str, bytes] | None = None, record: ChangeRecord | None = None,
    ) -> dict[str, Any]:
        """Give the vault a new key version; tried once more when the vault changed meanwhile.

        *typed* are the recovery keys of the newer format whose printed key was
        just typed, by the digest of their public keys, and *turned_down* those
        the person said no to.  *record* gets what was done at the service,
        however the change ends.

        Raises:
            VaultChangedMeanwhileError: It changed on the second attempt too.
        """
        waits = _ReadWaits()
        # Approvals given in either attempt: a no afterwards does not take them back.
        approved: list[Mapping[str, Any]] = []
        kept = dict(typed or {})  # and what either attempt is shown
        reported_answers: dict[tuple[str, ...], bool] = {}
        # A no given before stands, and one of the first attempt in the second.
        answered = {
            RecoveryKeyQuestion(escrow_id, None, None, "owner_unknown", keys_digest=digest): False
            for escrow_id, digest in (turned_down or {}).items()}
        record = ChangeRecord() if record is None else record
        if approval is not None and key_change_items.switched_on(self._vaults):
            approval = keeping_a_no(approval)
        try:
            try:
                return self._with_earlier(vault_id, await self._rotate_once(
                    vault_id, approval=approval, recovery_key=recovery_key, ask=ask, waits=waits, approved=approved,
                    typed=kept, reported_answers=reported_answers, answered=answered,
                    record=record, unattended=unattended))
            except Exception as exc:
                if record.key is KeyChange.MADE or not _changed_meanwhile(exc):
                    raise
                first = exc
            try:
                return self._with_earlier(vault_id, await self._rotate_once(
                    vault_id, approval=approval, recovery_key=recovery_key, ask=ask, waits=waits, approved=approved,
                    typed=kept, reported_answers=reported_answers, answered=answered,
                    record=record, unattended=unattended))
            except Exception as exc:
                if _changed_meanwhile(exc):
                    raise VaultChangedMeanwhileError(_twice_ahead(first, exc) or _twice_differed(exc)) from exc
                raise
        except BaseException as exc:
            if isinstance(exc, Exception) and record.key is KeyChange.MADE:  # nothing after it may hide the change
                logger.warning("After the vault key was changed: %s", type(exc).__name__)
                return self._with_earlier(vault_id, record.result_without(not_noted(exc)))
            names, advice = record.removed_names(), record.paper_may_be_void()
            note_key_change(exc, record.key)  # what is said next goes by it
            if not isinstance(exc, Exception):  # stopped by the person
                if record.key is KeyChange.MADE:
                    say_key_changed(exc, [*record.taken_back, removed_and_changed(names)])
                else:
                    add_done_before(exc, [
                        *record.taken_back, *([after_removal(vault_id, names, None)] if names else [])])
                    if advice:
                        exc.done_before = (*done_before(exc), rotation2.DO_NOT_RESET)  # type: ignore[attr-defined]
                raise
            if not names and not record.taken_back and not advice:
                raise
            said = after_removal(vault_id, names, exc) if names else vault_failure_reason(exc)
            if advice:
                said = f"{said.rstrip('.')}. {rotation2.DO_NOT_RESET}"
            stopped = VaultRotationBlockedError(" ".join([*record.taken_back, said]))
            note_key_change(stopped, record.key)
            raise stopped from exc

    def _with_earlier(self, vault_id: str, result: dict[str, Any]) -> dict[str, Any]:
        made = getattr(self._vaults, "take_earlier_change", lambda _vault_id: None)(vault_id)
        if made is None:
            return result
        return {**result, "earlier_change": made}

    async def _rotate_once(
        self, vault_id: str, *, approval: Approval | None, recovery_key: RecoveryKeyAnswer | None,
        ask: KeyChangeAnswer | None, waits: _ReadWaits, approved: list[Mapping[str, Any]],
        typed: dict[str, bytes], reported_answers: dict[tuple[str, ...], bool],
        answered: dict[RecoveryKeyQuestion, bool], record: ChangeRecord, unattended: bool = False,
    ) -> dict[str, Any]:
        vault = await self._vaults.get_vault(vault_id)
        if not may_change_vault_key(vault):
            # Such a vault allows nothing, and the reason is this app, not the person.
            getattr(self._vaults, "require_openable", lambda _vault: None)(vault)
            local = getattr(self._vaults._identity_store, "identity", None)
            reported = own_identity_reported(vault, getattr(local, "user_id", None))
            raise VaultRotationBlockedError(key_change_not_allowed(vault, reported=reported))
        if twice := listed_twice(vault):  # before any question or removal
            raise VaultRotationBlockedError(twice)
        if rotation2.takes(self._vaults, vault_id):
            return await rotation2.rotate_once(
                self, vault, approval=approval, ask=ask, waits=waits, approved=approved, typed=typed,
                answered=answered, record=record, unattended=unattended)
        old_key = self._vaults.open_my_grant(vault)
        require_current_grant(vault)
        # Before any recovery key is sealed to; a yes counts from here on.
        stopped = still_listed(self._vaults, vault) or await returned_keys(self._vaults, vault, recovery_key)
        if stopped is not None:
            raise VaultRotationBlockedError(stopped)
        identity = current_identity(self._vaults._identity_store)
        state = getattr(self._vaults, "_state", None)
        # Compared before anything is sent: a read after the change notes the new holders.
        gone = key_holders.no_longer_listed(state, vault, identity.user_id)
        old_version = int(vault["current_version"])
        old_record = self._version(vault, old_version)
        new_key = secrets.token_bytes(32)
        new_public = crypto.x25519_public(new_key)
        new_version = old_version + 1
        previous_hash = decode_b64(old_record["record_hash"], "version.record_hash")
        version_signature = crypto.sign(
            identity_signing_seed(identity),
            crypto.version_message(vault_id, str(vault["scope"]), new_version, new_public, previous_hash, str(identity.identity_id)),
        )
        metadata = await self._all_item_metadata(vault_id, waits)
        digest = self._refusal_digest(vault, metadata, identity)
        newer_rule = key_change_items.switched_on(self._vaults)
        if not (newer_rule and ask):  # who can answer now is not told what was refused before
            await self._repeat_refusal(vault, vault_id, digest, waits)
        said: list[str] = []
        unnamed: str | None = None
        try:
            # Items first: a refusal must come before any approval is asked or sent.
            items = await key_change_items.items_for_change(
                self, vault, _live_rows(metadata), old_key=old_key, waits=waits, ask=ask, said=said,
            ) if newer_rule else await self._trusted_items(vault, vault_id, metadata, waits)
            declined: dict[str, str] = {}
            if newer_rule and ask is not None:
                declined = await self._decide_reported(vault, identity, ask, reported_answers)
            # Checked before anything is asked or sent; the grants are made after the approvals.
            self._checked_escrows(vault, identity, declined=declined)
            waiting: list[str] = []
            left_out: list[dict[str, Any]] = []
            held_for_approval: list[Mapping[str, Any]] = []
            grants = await self._recipient_grants(
                vault, new_version, new_public, new_key, identity, approval, waiting, left_out,
                held_for_approval=held_for_approval, approved=approved)
            escrow_grants = self._escrow_grants(
                vault, new_version, new_public, new_key, identity, declined=declined)
            if newer_rule:  # the last question, from what is about to be sent
                left_out, unnamed = await self._name_left_out(
                    vault, grants, ask, left_out, held_for_approval, approved)
        except _NotDecided:
            raise  # not a finding about the vault: nothing to repeat without asking
        except VaultRotationBlockedError as exc:
            self._refusals[vault_id] = (digest, time.monotonic(), str(exc), exc.item_id)
            raise
        self._refusals.pop(vault_id, None)
        item_rewraps = []
        for item in items:
            await asyncio.sleep(0)
            item_rewraps.append(self._rewrap_item(vault, item, old_key, new_key, new_public, identity))
        note = self._vaults.reported_grant_note(vault_id)
        reported_items = None if note is None else saved_under_sentence(
            saved_under(items, str(note.get("identity_id"))),
        )
        if newer_rule:  # says whose items by their author, with their names
            reported_items = said[0] if said else None
        sent_hash = crypto.record_hash(
            crypto.version_message(
                vault_id, str(vault["scope"]), new_version, new_public, previous_hash, str(identity.identity_id)),
            version_signature)
        met = None
        if newer_rule:  # from what is about to be sent
            met = first_recipients.judge(
                self._vaults, vault, first_recipients.sealed_to(grants, str(identity.identity_id)), newer=False,
                approved=approved)
        # Kept for the case that the notes cannot be read once the service has answered.
        reported = self._reported_ids(vault)
        unremoved = await self._remove_declined(vault, declined, record)
        try:
            async def send() -> dict[str, Any]:
                record.key = KeyChange.SENT
                return await self._vaults._signed(
                    "POST", f"/api/v1/vaults/{vault_id}/rotate",
                    {
                        "expected_version": old_version,
                        "version": {
                            "version": new_version,
                            "public_key": base64.b64encode(new_public).decode(),
                            "prev_hash": base64.b64encode(previous_hash).decode(),
                            "signature": base64.b64encode(version_signature).decode(),
                        },
                        "grants": grants,
                        "escrow_grants": escrow_grants,
                        "item_rewraps": item_rewraps,
                    },
                )

            noted = getattr(self._vaults, "send_key_change", None)
            named = {"named": met.marks} if met and met.marks else {}
            result = await (send() if noted is None else noted(vault_id, new_version, sent_hash, send, **named))
            record.made(
                current_version=new_version, vault={key: vault.get(key) for key in ("vault_id", "name", "kind")})
            # This client's own findings are never taken from the service.
            result = {key: value for key, value in result.items() if key not in _OWN_FINDINGS} if isinstance(
                result, Mapping) else {"current_version": new_version}
        except VaultKeyChangeSuperseded:
            record.key = KeyChange.OVERTAKEN
            raise
        except APIError as exc:
            if clearly_refused(exc.status, exc.code):
                record.key = KeyChange.NOT_SENT
            refusal = _coverage_refusal(vault, exc, reported=self._reported_by_now(reported, vault)[0])
            if refusal is None:
                raise
            raise VaultRotationBlockedError(refusal) from exc

        unnoted, changed = await self._settle_note(vault_id, sealed_to_recovery_keys=bool(escrow_grants))
        reported, unread = self._reported_by_now(reported, vault, changed)
        if met is not None:
            result["first_recipients"] = met.first
        if notes := [note for note in (*unremoved, unnoted or unread) if note]:
            result["state_note"] = " ".join(notes)
        # A read from before the change says nothing about what is listed since.
        now = changed if changed is not None and _holds_version(changed, new_version, new_public) else None
        # The rows that were sealed to: whatever is listed under these ids by now, they got the new key.
        if escrow_grants and (keys := keys_of_reported_identities(
                vault, {grant["escrow_id"] for grant in escrow_grants}, reported, now=now)):
            result["reported_recovery_keys"] = keys
        if reported_items:
            result["reported_items_note"] = reported_items
        others = others_wait_sentence(waiting)
        if others:
            result["others_wait_note"] = others
        if unnamed:
            result["unnamed_holders_note"] = unnamed
        _add_left_out(result, vault, left_out, newer_rule=newer_rule)
        if gone:
            result["no_longer_listed"] = gone
        key_holders.note_change(
            state, vault, new_version, [grant.get("recipient_user_id") for grant in grants], result)
        # Which vault this was, from the vault read before the change.
        result["vault"] = {key: vault.get(key) for key in ("vault_id", "name", "kind")}
        return result

    def _reported_ids(self, vault: Mapping[str, Any]) -> set[str]:
        """The identities that count as reported: listed so anywhere now, or remembered as such."""
        listed = reported_identity_ids(vault)
        remembered = getattr(getattr(self._vaults, "roster", None), "reported", None)
        return listed if remembered is None else listed | remembered(vault, identities_of(vault) or {})

    def _reported_by_now(
        self, before: set[str], *reads: Mapping[str, Any] | None,
    ) -> tuple[set[str], str | None]:
        """*before* and what was reported since, by these *reads* of the vault and this computer's notes.

        Notes that cannot be read must not hide what the service answered: they are named in the second value.
        """
        found, unread = set(before), None
        for vault in reads:
            if vault is None:
                continue
            found |= reported_identity_ids(vault)
            try:
                found |= self._reported_ids(vault)
            except Exception as exc:  # noqa: BLE001 - the request was answered already
                logger.info("Could not read what is reported by now (%s)", type(exc).__name__)
                unread = unread or not_noted(exc)
        return found, unread

    async def _decide_reported(
        self, vault: Mapping[str, Any], identity: Any, ask: KeyChangeAnswer, answers: dict[tuple[str, ...], bool],
    ) -> dict[str, str]:
        """Ask about each recovery key of a reported identity that would get the new vault key.

        Only a key of an identity approved on this computer can be kept, so
        that nothing is sealed to a key nobody compared.  Returns the ids to
        remove, each with its public key: a no is for that key, whatever else
        its record says by then.  Nothing is sent here.
        """
        refused = {(asked[0], asked[2]) for asked, kept in answers.items() if not kept}
        excluded = excluded_ids(self._vaults, str(vault["vault_id"]))
        remove = {
            key[0]: key[1] for key in map(_id_and_key, live_keys(vault)) if key in refused and key[0] not in excluded}
        may = may_remove(vault)
        for row, owner in self._reported_escrows(vault, identity):
            escrow_id = str(row["escrow_id"])
            if escrow_id in remove:
                continue
            if not signature_valid(str(vault["vault_id"]), row, decode_b64(owner["sig_public_key"], "sig_public_key")):
                raise VaultStateError(f"escrow signature is invalid: {describe(row)}")
            approved = is_personal_scope(vault) or not self._vaults.is_untrusted_signer(vault, owner)
            # An answer is for what was shown: another record under the same id is asked about again.
            shown = (escrow_id, *(str(row.get(key)) for key in ("owner_identity_id", "enc_public_key", "label")))
            if shown not in answers or (answers[shown] and not approved):
                label = str(row.get("label") or "")  # its signature was just checked
                how = "" if approved else " " + (
                    _CANNOT_APPROVE if _is_current_owner(vault, str(owner["identity_id"]))
                    and owner.get("grantable") is not True else _APPROVE_TO_KEEP)
                question = about_recovery_key(
                    RecoveryKeyQuestion(escrow_id, label, None, problem="owner_compromised", known_label=label),
                    _REPORTED_KEY if approved else _NEVER_APPROVED + how, may_remove=may, may_keep=approved)
                if not may and not approved:  # nothing this person can answer
                    raise _NotDecided(
                        f"The vault key was not changed: {' '.join(question.lines)} Or ask the team's owner to "
                        "remove it.")
                answer = await answer_of(ask, question)
                if not (answer is True and approved) and not (answer is False and may):
                    if not may:
                        left = "Ask the team's owner to remove it."
                    elif approved:
                        left = "Nothing was decided about it."
                    else:
                        left = f"{_NEVER_APPROVED}{how} Or remove it with {remove_command(vault, escrow_id)}."
                    raise _NotDecided(f"The vault key was not changed: {question.lines[0]} {left}")
                answers[shown] = answer
            if not answers[shown]:
                remove[escrow_id] = shown[2]
        return remove

    def _reported_escrows(
        self, vault: Mapping[str, Any], identity: Any,
    ) -> list[tuple[Mapping[str, Any], Mapping[str, Any]]]:
        """The keys to be sealed to whose registering identity is reported, each with that identity."""
        identities = identities_of(vault) or {}
        reported = self._reported_ids(vault)
        excluded = excluded_ids(self._vaults, str(vault["vault_id"]))
        found = []
        for row in vault.get("escrow", []):
            if (not isinstance(row, Mapping) or str(row.get("escrow_id")) in excluded
                    or revocation(row) is not Revocation.LIVE):
                continue
            owner_id = str(row.get("owner_identity_id"))
            if owner_id not in reported:
                continue
            if is_personal_scope(vault):
                owner = identities.get(owner_id) if owner_id == str(identity.identity_id) else None
            else:
                owner = self._escrow_owner(vault, owner_id, identity)
            if isinstance(owner, Mapping):
                found.append((row, owner))
        return found

    async def _remove_declined(
        self, vault: Mapping[str, Any], declined: Mapping[str, str], record: ChangeRecord,
    ) -> list[str]:
        """Remove what the person did not keep; the sentences about removals that could not be noted."""
        unnoted = []
        rows = {str(row.get("escrow_id")): row for row in live_keys(vault)}
        for escrow_id, public_key in declined.items():
            await self._require_as_decided(vault, escrow_id, public_key)
            row = rows.get(escrow_id, {"escrow_id": escrow_id})
            removal = record.removal(escrow_id, describe(row), quoted_label(row.get("label")))
            try:
                note = await recovery_key_admin.send_removal(
                    self._vaults, str(vault["vault_id"]), escrow_id, removal=removal,
                    keys_digest=None)  # of the newer format only
            except recovery_key_admin.RemovalRefused as exc:
                raise VaultRotationBlockedError(f"The vault key was not changed: {exc}") from exc
            except APIError as exc:
                raise VaultRotationBlockedError(
                    "The vault key was not changed: a recovery key could not be removed. Remove it with "
                    f"{remove_command(vault, escrow_id)}.") from exc
            if note:
                unnoted.append(note)
        return unnoted

    async def _require_as_decided(self, vault: Mapping[str, Any], escrow_id: str, public_key: str) -> None:
        """Before each removal: the vault still opens here, and the key is the one the person turned down.

        Raises:
            VaultRotationBlockedError: The vault can't be opened here any more.
            VaultChangedMeanwhileError: The vault key or this recovery key is another one by now.
        """
        now = await recovery_key_admin.readable_vault(self._vaults, str(vault["vault_id"]))
        recovery_key_admin.require_opens_here(self._vaults, now)
        listed = [key for key in map(_id_and_key, live_keys(now)) if key[0] == escrow_id]
        if now.get("current_version") != vault.get("current_version") or listed not in ([(escrow_id, public_key)], []):
            raise VaultChangedMeanwhileError()

    async def _name_left_out(
        self, vault: Mapping[str, Any], grants: list[dict[str, Any]], ask: KeyChangeAnswer | None,
        left_out: list[dict[str, Any]], held_for_approval: list[Mapping[str, Any]],
        approved: list[Mapping[str, Any]],
    ) -> tuple[list[dict[str, Any]], str | None]:
        """Ask about everybody with access who gets no grant.

        Returns the result rows with them in, and the line about holders no row names.
        """
        found = left_out_holders.unkeyed(self._vaults, vault, grants, held_for_approval=held_for_approval)
        count = left_out_holders.unnamed_holders(vault, grants, found)
        unnamed = left_out_holders.unnamed_line(count)
        if (found or unnamed) and ask is not None:
            own_id = str(current_identity(self._vaults._identity_store).identity_id)
            question = left_out_holders.question(
                str(vault["vault_id"]), [], found, key_change_items.named_person,
                nobody_else=all(grant.get("recipient_identity_id") == own_id for grant in grants), unnamed=unnamed,
                unnamed_count=count)
            if await answer_of(ask, question) is not True:
                raise VaultRotationBlockedError(left_out_holders.refusal(approved))
        return left_out_holders.replace_rows(left_out, found), unnamed

    async def _settle_note(
        self, vault_id: str, *, sealed_to_recovery_keys: bool,
    ) -> tuple[str | None, Mapping[str, Any] | None]:
        """Read the changed vault once where that can say something; what could not be noted, and the vault.

        A note asking for this change is dropped, and an identity that was
        reported meanwhile is seen: its recovery keys got the new key too.
        """
        try:
            if not sealed_to_recovery_keys and not self._vaults.key_change_due(vault_id):
                return None, None
            changed = await self._vaults.get_vault(vault_id)
            self._vaults.verify_vault(changed)
        except Exception as exc:  # noqa: BLE001 - the change was made; the next reading settles it
            logger.info("Could not read the changed vault yet (%s)", type(exc).__name__)
            return not_noted(exc) if disk_failed(exc) else None, None
        return None, changed

    def _refusal_digest(self, vault: Mapping[str, Any], metadata: list[dict[str, Any]], identity: Any) -> str:
        """A digest of everything that decides whether a rotation is refused."""
        inputs = [
            metadata,
            *(vault.get(key) for key in ("scope", "current_version", "versions", "identities", "roster", "escrow")),
            str(identity.identity_id),
            self._vaults._pins.snapshot(),
            self._vaults._state.load().get("item_revisions", {}),
        ]
        return hashlib.sha256(json.dumps(inputs, sort_keys=True, default=str).encode()).hexdigest()

    async def _repeat_refusal(
        self, vault: Mapping[str, Any], vault_id: str, digest: str, waits: _ReadWaits
    ) -> None:
        """Raise the last refusal again while nothing that decided it has changed."""
        previous = self._refusals.get(vault_id)
        if previous is None:
            return
        refused_digest, refused_at, message, item_id = previous
        if refused_digest != digest or time.monotonic() - refused_at >= _REFUSAL_SECONDS:
            return
        # The list row need not show that the item it named has changed, so that one is read again.
        if item_id is not None and await self._verifies_now(vault, vault_id, item_id, waits):
            del self._refusals[vault_id]
            return
        raise VaultRotationBlockedError(message)

    async def _verifies_now(
        self, vault: Mapping[str, Any], vault_id: str, item_id: str, waits: _ReadWaits
    ) -> bool:
        try:
            item = await waits.read(lambda: self._items.get_item(vault_id, item_id))
            if str(item.get("item_id")) != item_id:
                return False
            self._items.verify_for_rewrap(vault, item)
        except VaultChangedMeanwhileError:
            raise  # says nothing about the item: the change is tried again
        except VaultStateError:
            return False
        return True

    async def _trusted_items(
        self, vault: Mapping[str, Any], vault_id: str, metadata: list[dict[str, Any]],
        waits: _ReadWaits | None = None,
    ) -> list[dict[str, Any]]:
        """Return the live items to re-wrap, each with both signatures checked here.

        Re-wrapping signs an item with this admin's identity, so an item that
        does not verify stops the rotation and is named.
        """
        waits = waits or _ReadWaits()
        items: list[dict[str, Any]] = []
        for row in _live_rows(metadata):
            await asyncio.sleep(0)  # Rows that carry their signatures wait for nothing, so give way here.
            items.append(await self._checked_item(vault, vault_id, row, waits))
        return items

    async def _checked_item(
        self, vault: Mapping[str, Any], vault_id: str, row: Mapping[str, Any], waits: _ReadWaits
    ) -> dict[str, Any]:
        """The list row when it verifies as it is, else the complete item, verified."""
        if "public_fingerprint" in row and all(row.get(field) for field in _SIGNED_ROW_FIELDS):
            try:
                self._items.verify_for_rewrap(vault, row)
                return dict(row)
            except VaultItemNotTrustedError:
                pass  # The complete item decides.
        item_id = row["item_id"]
        try:
            item = await waits.read(lambda: self._items.get_item(vault_id, item_id))
        except VaultStateError as exc:
            raise self._blocked(self._not_verified(vault, vault_id, row, row), item_id) from exc
        if str(item.get("item_id")) != item_id:
            # Removal is not advised: the answer says nothing about the listed item.
            raise self._blocked(_NOT_VERIFIED.format(item=item_id) + _REPORT, item_id)
        if item.get("revision") != row["revision"]:
            raise VaultChangedMeanwhileError()
        try:
            self._items.verify_for_rewrap(vault, item)
        except VaultItemNotTrustedError as exc:
            raise self._blocked(self._refusal(vault, vault_id, row, item, exc), item_id) from exc
        return item

    @staticmethod
    def _blocked(message: str, item_id: str) -> VaultRotationBlockedError:
        error = VaultRotationBlockedError(message)
        error.item_id = item_id
        return error

    def _not_verified(
        self, vault: Mapping[str, Any], vault_id: str, row: Mapping[str, Any], item: Mapping[str, Any]
    ) -> str:
        item_id = row["item_id"]
        text = _NOT_VERIFIED.format(item=item_id)
        # Removal is advised only where the removal command accepts it.
        if self._items.is_older_copy(item_id, row["revision"]):
            return text + _OLDER_COPY
        if row["type"] in APP_KEY_TYPES or self._items.is_signed_app_key(vault, item_id, item):
            return text + _REPORT  # These keys are never removed by hand.
        if not is_personal_scope(vault):
            text += _ASK_TEAM
        return text + _REMOVE.format(item=item_id, vault=terminal_safe(vault_id))

    def _refusal(
        self, vault: Mapping[str, Any], vault_id: str, row: Mapping[str, Any], item: Mapping[str, Any],
        reason: Exception,
    ) -> str:
        """Why an item stopped the rotation and what to do; safe to show."""
        advice = None
        if isinstance(reason, VaultItemSignerNotApproved):
            advice = signer_advice(self._vaults, vault, row["item_id"], item)
        if advice is None:
            return self._not_verified(vault, vault_id, row, item)
        return f"Key rotation did not run: {advice}"

    async def first_recipients(self, vault: Mapping[str, Any]) -> list[dict[str, Any]]:
        """Who a key change made now would seal the key to for the first time.

        From *vault* as read: nothing is sealed, pinned, asked or stored.  A
        change asked for now would seal to the same people.
        """
        if not key_change_items.switched_on(self._vaults) or not may_change_vault_key(vault):
            return []
        identity = current_identity(self._vaults._identity_store)
        recipients = await self._recipients(vault, identity, None, [], None, None, look=True)
        return first_recipients.judge(
            self._vaults, vault, first_recipients.sealed_to(
                [{"recipient_identity_id": row["identity_id"]} for row in recipients], str(identity.identity_id)),
            newer=rotation2.takes(self._vaults, str(vault["vault_id"]))).first

    async def list_exposures(
        self, vault_id: str, *, status: str = "open", cursor: str | None = None, limit: int = 50
    ) -> dict[str, Any]:
        if status not in {"open", "resolved", "all"} or not 1 <= limit <= 200:
            raise ValueError("invalid exposure list options")
        query = urlencode({"status": status, "limit": limit, **({"cursor": cursor} if cursor else {})})
        return await self._vaults._signed("GET", f"/api/v1/vaults/{vault_id}/exposures?{query}")

    async def resolve_exposure(
        self, vault_id: str, exposure_id: str, *, resolution: str, note: str = ""
    ) -> dict[str, Any]:
        if resolution not in {"rotated", "accepted_risk", "not_deployed"} or len(note) > 500:
            raise ValueError("invalid exposure resolution")
        return await self._vaults._signed(
            "POST", f"/api/v1/vaults/{vault_id}/exposures/{exposure_id}/resolve",
            {"resolution": resolution, "note": note},
        )

    async def _all_item_metadata(self, vault_id: str, waits: _ReadWaits) -> list[dict[str, Any]]:
        cursor: str | None = None
        seen: set[str] = set()
        result: list[dict[str, Any]] = []
        listed = live = 0
        while True:
            response = await waits.read(lambda: self._items.list_items(vault_id, cursor=cursor, limit=500))
            data = response.get("data", [])
            if not isinstance(data, list):
                raise VaultStateError("rotation item list has an invalid shape")
            # An empty page counts as a row, so that a list of empty pages ends too.
            listed += max(len(data), 1)
            live += sum(1 for row in data if isinstance(row, Mapping) and row.get("deleted") is not True)
            if live > _MAX_LIVE_ITEMS or listed > _MAX_LISTED_ROWS:
                raise VaultRotationBlockedError(_UNREADABLE_LIST)
            result.extend(dict(item) for item in data if isinstance(item, Mapping))
            meta = response.get("meta", {})
            next_cursor = meta.get("next_cursor") if isinstance(meta, Mapping) else None
            if next_cursor is None:
                return result
            if not isinstance(next_cursor, str) or not next_cursor or next_cursor in seen:
                raise VaultStateError("rotation item list cursor is invalid")
            seen.add(next_cursor)
            cursor = next_cursor

    async def _recipient_grants(
        self, vault: Mapping[str, Any], version: int, public_key: bytes, vault_key: bytes,
        identity: Any, approval: Approval | None, waiting: list[str] | None = None,
        left_out: list[dict[str, Any]] | None = None, *,
        held_for_approval: list[Mapping[str, Any]] | None = None, approved: list[Mapping[str, Any]] | None = None,
    ) -> list[dict[str, Any]]:
        """The grants of the new key; names those left to be asked about in *waiting*."""
        async def approve(of: Mapping[str, Any], entry: Mapping[str, Any], shown: Shown, by: Any) -> None:
            await self._approve_recipient(of, entry, shown, by)
            if approved is not None:
                approved.append(entry)

        recipients = await self._recipients(
            vault, identity, approval, [] if waiting is None else waiting, left_out, approve,
            held_for_approval=held_for_approval, approved=approved)
        grants: list[dict[str, Any]] = []
        for recipient in recipients:
            fingerprint_value = recipient["fingerprint"]
            fingerprint = bytes.fromhex(fingerprint_value) if isinstance(fingerprint_value, str) else bytes(fingerprint_value)
            sealed = crypto.seal(vault_key, decode_b64(recipient["enc_public_key"], "recipient.enc_public_key"))
            message = crypto.grant_message(
                str(vault["vault_id"]), str(vault["scope"]), version, public_key, int(recipient["user_id"]),
                str(recipient["identity_id"]), fingerprint, sealed, str(identity.identity_id),
            )
            grants.append({"recipient_user_id": int(recipient["user_id"]), "recipient_identity_id": str(recipient["identity_id"]), "sealed_private_key": base64.b64encode(sealed).decode(), "signature": base64.b64encode(crypto.sign(identity_signing_seed(identity), message)).decode()})
        return grants

    async def _recipients(
        self, vault: Mapping[str, Any], identity: Any, approval: Approval | None, waiting: list[str],
        left_out: list[dict[str, Any]] | None, approve: Callable[..., Awaitable[None]] | None, *,
        held_for_approval: list[Mapping[str, Any]] | None = None,
        approved: list[Mapping[str, Any]] | None = None, look: bool = False,
    ) -> list[Mapping[str, Any]]:
        """Who gets the new key, oneself first; *approve* records an approval a person just gave.

        With *look* nothing is pinned.
        """
        own_id = str(identity.identity_id)
        own = {"identity_id": own_id, "user_id": identity.user_id, "enc_public_key": base64.b64encode(identity_encryption_public(identity)).decode(), "fingerprint": identity.fingerprint, "grantable": True}
        recipients: list[Mapping[str, Any]] = [own]
        pins = self._vaults._pins
        # A personal vault has one recipient: its owner.
        roster = [] if is_personal_scope(vault) else vault.get("roster", [])
        vault_id = str(vault["vault_id"])
        # A key taken back from a reported identity goes to nobody else at once:
        # the roster's word about them is what that identity could have shaped.
        taken_back = self._vaults.key_change_due(vault_id)
        confirmed = self._vaults.confirmed_access(vault_id)
        may = self._vaults.roster.gate(vault)
        for entry in roster:
            if not isinstance(entry, Mapping):
                continue
            recipient = entry.get("identity")
            if isinstance(recipient, Mapping) and str(recipient.get("identity_id")) == own_id:
                continue
            if str(entry.get("role")) not in {"member", "admin", "owner"} or entry.get("status") == NOT_ELIGIBLE:
                if left_out is not None and holds_key(entry):
                    left_out.append(held_back(entry, NOT_ELIGIBLE))
                continue
            if not isinstance(recipient, Mapping):
                continue
            # Before anything is pinned or asked about them.
            reported = not may(recipient) or entry.get("status") == REPORTED
            if reported or recipient.get("grantable") is not True:
                had_access = holds_key(entry) or (reported and entry.get("status") in ACCESS_STATUSES)
                if left_out is not None and had_access:
                    reason = REPORTED if reported else UNCONFIRMED
                    if reported and key_change_items.switched_on(self._vaults):
                        reason = left_out_holders.why_barred(self._vaults, vault, entry)[0]
                    left_out.append(held_back(entry, reason))
                continue
            if self._vaults.roster.waits(recipient):
                continue
            if self._vaults.roster.unlisted(vault, recipient):
                if left_out is not None:
                    left_out.append({"user_id": entry.get("user_id"), "reason": UNLISTED_IDENTITY_REASON})
                continue
            status = str(entry.get("status", ""))
            if status not in ACCESS_STATUSES:
                # Whatever else is known: a state new to this version gets nothing and is reported.
                if status not in NO_ACCESS_STATUSES and left_out is not None:
                    left_out.append({"user_id": entry.get("user_id"), "reason": UNKNOWN_STATUS_REASON})
                continue
            if taken_back:
                if held_for_approval is not None:
                    held_for_approval.append(entry)
                waiting.append(listed_member_name(vault, recipient) or "a member")
                continue
            doubtful = not approval_stands(vault, entry.get("approval")) or (
                confirmed is not None and pins.verify_identity(recipient).hex() not in confirmed
                and not self._vaults.approved_by_me(
                    vault_id, entry, pins.verify_identity(recipient), vault=vault)
            )
            changed = status == "identity_changed" or pins.differs_from_current(recipient)
            # A roster recipient awaiting approval, or whose identity differs
            # from its pin, is never sealed to merely because local strict
            # verification is disabled, and is not pinned before the approver
            # accepts: an approver may compare the safety number and create the
            # signed server approval below; until then it is excluded entirely.
            if changed or doubtful or status == "awaiting_approval":
                fingerprint = pins.verify_identity(recipient)
                # A yes of an earlier attempt of this call stands while the pin does: nothing is asked or sent twice.
                stands = key_change_items.switched_on(self._vaults) and given_already(approved or [], entry) \
                    and not pins.differs_from_current(recipient)
                if not stands and (approval is None or not await approve_if_accepted(
                    self._vaults, vault, recipient,
                    lambda number, is_changed: approval(entry, number, is_changed),
                    changed=changed, send=lambda shown: approve(vault, entry, shown, identity),
                )):
                    if held_for_approval is not None:
                        held_for_approval.append(entry)
                    if doubtful:
                        waiting.append(listed_member_name(vault, recipient) or "a member")
                    continue
                self._vaults.confirm_access(vault_id, fingerprint)
            elif not look:
                pins.observe(recipient)
            recipients.append(recipient)
        return recipients

    async def _approve_recipient(
        self, vault: Mapping[str, Any], entry: Mapping[str, Any], shown: Shown, identity: Any,
    ) -> None:
        await send_approval(
            self._vaults, str(vault["vault_id"]), entry["user_id"],
            approval_body(shown, str(vault["vault_id"]), identity))

    def _checked_escrows(
        self, vault: Mapping[str, Any], identity: Any, *,
        declined: Collection[str] = (),
    ) -> list[tuple[str, bytes]]:
        """The escrow keys a rotation seals to, as ``(escrow_id, key)``, each checked against its owner."""
        personal = is_personal_scope(vault)
        # A personal vault's escrow belongs to the unlocked identity, whose key is on this computer.
        own_key = crypto.public_from_seed(identity_signing_seed(identity)) if personal else None
        checked: list[tuple[str, bytes]] = []
        # Whoever calls: a removed or vanished key is never sealed to.
        excluded = excluded_ids(self._vaults, str(vault["vault_id"])) | set(declined)
        for escrow in vault.get("escrow", []):
            if not isinstance(escrow, Mapping) or str(escrow.get("escrow_id")) in excluded:
                continue
            state = revocation(escrow)
            if state is Revocation.REMOVED:
                continue
            if state is Revocation.UNREADABLE:
                raise VaultRotationBlockedError(unreadable_sentence(vault, escrow))
            if personal:
                owner_key = own_key if str(escrow.get("owner_identity_id")) == str(identity.identity_id) else None
            else:
                owner_key = self._escrow_owner_key(vault, escrow, identity)
            if owner_key is None:
                continue
            enc_key = decode_b64(escrow["enc_public_key"], "escrow.enc_public_key")
            if not signature_valid(str(vault["vault_id"]), escrow, owner_key):
                raise VaultStateError(f"escrow signature is invalid: {describe(escrow)}")
            checked.append((str(escrow["escrow_id"]), enc_key))
        return checked

    def _escrow_owner_key(
        self, vault: Mapping[str, Any], escrow: Mapping[str, Any], identity: Any, *, keep: Collection[str] = (),
    ) -> bytes | None:
        """The signing key a team vault's recovery key was registered with, once that identity is approved here.

        None for a key of somebody who does not own the vault: the service drops
        those at a rotation. The owner's keys stay valid when the owner sets up a
        new identity, so it is the person who counts, not the current identity.

        A team has one owner: where that is the reader, only keys of the reader's
        account count, whoever else the roster lists as owner.

        A reported identity's key counts like any other: the service decides
        which recovery keys a report revokes, and refuses a key change that
        leaves a live one out. While a key taken back has to be changed, only the
        reader's own account counts, never a reported identity, and an earlier
        identity only when it is approved on this computer.
        """
        owner = self._escrow_owner(vault, str(escrow.get("owner_identity_id")), identity)
        if owner is None:
            return None
        owner_id = str(owner["identity_id"])
        is_current = _is_current_owner(vault, owner_id)
        if self._vaults.is_untrusted_signer(vault, owner):
            remove = "" if not may_remove(vault) else (
                f" If the key is not wanted, remove {describe(escrow)} with "
                f"{remove_command(vault, str(escrow.get('escrow_id')))}."
            )
            if owner_id in self._reported_ids(vault):
                raise VaultRotationBlockedError(
                    _reported_owner_refusal(is_current, owner.get("grantable") is True) + remove)
            whose = "a member whose new identity is" if is_current else "an earlier identity of the vault owner that is"
            raise VaultRotationBlockedError(
                f"Key rotation did not run: an escrow key belongs to {whose} "
                "not approved on this computer. Approve its safety number with Process grants "
                f"or `servonaut vault grants process`, then rotate again.{remove}"
            )
        return decode_b64(owner["sig_public_key"], "owner.sig_public_key")

    def _escrow_owner(
        self, vault: Mapping[str, Any], owner_id: str, identity: Any,
    ) -> Mapping[str, Any] | None:
        """The owner identity a team vault's recovery key counts for; None for anybody else's key."""
        owners = [entry for entry in vault.get("roster", []) if isinstance(entry, Mapping) and entry.get("role") == "owner"]
        identities = identities_of(vault)
        owner = identities.get(owner_id) if isinstance(identities, Mapping) else None
        if not isinstance(owner, Mapping) or str(owner.get("identity_id")) != owner_id:
            if _is_current_owner(vault, owner_id):
                raise VaultStateError("trusted escrow owner identity is missing")
            return None
        owner_users = {entry.get("user_id") for entry in owners}
        if identity.user_id in owner_users:
            owner_users = {identity.user_id}
        if owner.get("user_id") not in owner_users:
            return None
        self._vaults._pins.verify_identity(owner)
        note = self._vaults.reported_grant_note(str(vault["vault_id"]))
        if note is not None:
            if owner_id in reported_identity_ids(vault):
                return None
            if owner_id != str(identity.identity_id) and (
                owner.get("user_id") != identity.user_id or owner_id == note.get("identity_id")
                or owner.get("trust_status") == "compromised" or not self._vaults._pins.is_pinned(owner)
            ):
                return None
        return owner

    def _escrow_grants(
        self, vault: Mapping[str, Any], version: int, public_key: bytes, vault_key: bytes, identity: Any, *,
        declined: Collection[str] = (),
    ) -> list[dict[str, Any]]:
        return [
            recovery_key_grant(vault, version, public_key, vault_key, escrow_id, enc_key, identity)
            for escrow_id, enc_key in self._checked_escrows(vault, identity, declined=declined)
        ]

    def _rewrap_item(self, vault: Mapping[str, Any], item: Mapping[str, Any], old_key: bytes, new_key: bytes, new_public: bytes, identity: Any) -> dict[str, Any]:
        old_record = self._version(vault, int(item["key_version"]))
        wrapped = decode_b64(item["wrapped_item_key"], "item.wrapped_item_key")
        item_key = crypto.open_sealed(wrapped, decode_b64(old_record["public_key"], "version.public_key"), old_key)
        new_wrapped = crypto.seal(item_key, new_public)
        ciphertext_hash = decode_b64(item["ciphertext_sha256"], "item.ciphertext_sha256")
        message = crypto.item_wrap_message_from_hash(str(vault["vault_id"]), str(item["item_id"]), int(item["revision"]), int(vault["current_version"]) + 1, new_wrapped, ciphertext_hash, str(identity.identity_id))
        return {"item_id": str(item["item_id"]), "revision": int(item["revision"]), "wrapped_item_key": base64.b64encode(new_wrapped).decode(), "wrap_signature": base64.b64encode(crypto.sign(identity_signing_seed(identity), message)).decode()}

    @staticmethod
    def _version(vault: Mapping[str, Any], number: int) -> Mapping[str, Any]:
        for record in vault.get("versions", []):
            if int(record.get("version", 0)) == number:
                return record
        raise VaultStateError("vault version is missing")
